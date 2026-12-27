// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::timestamp_tests::{timestamp_allocator, timestamp_records, timestamp_set};
use super::*;
use crate::timestamping as ts;

pub(super) fn logical_request(a: &mut Owner, id: u64, op: Op) -> (Request, Receiver<Result<Reply>>) {
    a.execute(id, Op::Flags(F_SETFL, 0)).unwrap();
    let (reply, rx) = mpsc::sync_channel(1);
    (Request { id, op: Op::Wait(Box::new(op), None), reply, deadline: None, send: None, closing: None, waiter: None }, rx)
}
pub(super) fn advance(a: &mut Owner, b: &mut Owner) { pump(a, b); b.advance_clock(210_000); b.endpoint.on_timeout(b.now(), BUDGET).unwrap(); pump(a, b); }
fn zc_ranges(o: &Owner, id: u64) -> Vec<(u32, u32)> { o.sockets[&id].completions.iter().filter_map(Completion::range).collect() }

#[test]
fn a_partial_send_leaves_the_reset_for_poll_and_so_error() {
    let bytes = vec![7u8; BYTES + 1];
    for (fin, error) in [(false, ECONNRESET), (true, EPIPE)] {
        let (mut a, mut b, c, srv, _) = pair();
        if fin {
            b.execute(srv, Op::Shutdown(SHUT_WR)).unwrap();
            pump(&mut a, &mut b);
        }
        let (mut req, rx) = logical_request(&mut a, c, Op::Send(vec![(bytes.as_ptr() as usize, bytes.len())], 0));
        assert!(!a.service(&mut req));
        let accepted = req.send.as_ref().unwrap().accepted;
        assert!(accepted > 0 && accepted < bytes.len());
        b.endpoint.abort(cid_of(&b, srv)).unwrap();
        pump(&mut a, &mut b);
        assert!(a.service(&mut req));
        assert_eq!(rx.recv().unwrap().unwrap().value as usize, accepted);
        assert_ne!(a.execute(c, Op::Ready).unwrap().value & EPOLLERR, 0);
        assert_eq!(a.execute(c, Op::Get(SOL_SOCKET, SO_ERROR)).unwrap().value, error);
        assert_eq!(a.execute(c, Op::Ready).unwrap().value & EPOLLERR, 0);
        assert_eq!(a.execute(c, Op::Write(vec![1])).unwrap_err(), EPIPE);
    }
}

#[test]
fn logical_large_iov_partial_timeout_and_nonblock_override() {
    let (mut a, mut b, c, srv, _) = pair();
    a.execute(c, Op::Set(SOL_SOCKET, SO_SNDBUF, 1000)).unwrap(); a.execute(c, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
    let rep = ts::SOFTWARE | ts::OPT_ID | ts::OPT_ID_TCP | ts::OPT_TSONLY;
    timestamp_set(&mut a, c, rep | ts::TX_SCHED | ts::TX_SOFTWARE | ts::TX_ACK);
    let bytes: Vec<u8> = (0..150000).map(|n| (n % 251) as u8).collect();
    let srcs = vec![(0, 0), (bytes.as_ptr() as usize, 71003), (bytes[71003..].as_ptr() as usize, bytes.len() - 71003)];
    let (mut req, rx) = logical_request(&mut a, c, Op::Send(srcs, MSG_ZEROCOPY | MSG_MORE | MSG_EOR));
    let (mut got, mut done) = (Vec::new(), false);
    for turn in 0..300 {
        done = a.service(&mut req);
        if turn == 0 { assert!(!done); timestamp_set(&mut a, c, rep); }
        advance(&mut a, &mut b); while let Ok(r) = b.execute(srv, Op::Read(BYTES)) { got.extend(r.bytes); }
        if done { break; }
        assert!(a.sockets[&c].completions.is_empty() && a.sockets[&c].zc_reserved == 1 && a.sockets[&c].timestamps.reserved() == 3);
    }
    a.advance_clock(210_000); a.endpoint.on_timeout(a.now(), BUDGET).unwrap(); advance(&mut a, &mut b);
    while let Ok(r) = b.execute(srv, Op::Read(BYTES)) { got.extend(r.bytes); } advance(&mut a, &mut b);
    let recs = timestamp_records(&a, c);
    assert!(done && rx.recv().unwrap().unwrap().value == 150000 && got == bytes && recs.len() == 3 && (0..3).all(|s| recs.iter().any(|r| r.0 == s && r.1 == 149999 && r.2 > 0)) && zc_ranges(&a, c) == [(0, 0)]);

    // Partial timeout retains observed last byte; per-send override + O_NONBLOCK toggle mid-send.
    let (mut a, mut b, c, _, _) = pair();
    a.execute(c, Op::Set(SOL_SOCKET, SO_SNDBUF, 1000)).unwrap(); a.execute(c, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
    timestamp_set(&mut a, c, rep | ts::TX_SCHED | ts::TX_SOFTWARE | ts::TX_ACK);
    let (mut req, rx) = logical_request(&mut a, c, Op::Send(vec![(bytes.as_ptr() as usize, bytes.len())], MSG_EOR | MSG_ZEROCOPY));
    let dl = MonotonicTime::Real(Instant::now() + std::time::Duration::from_secs(1)); req.deadline = Some(dl);
    assert!(!a.service(&mut req) && req.send.as_ref().unwrap().accepted == 4344); advance(&mut a, &mut b);
    let before = timestamps::realtime(); timestamp_set(&mut a, c, 0); req.deadline = Some(MonotonicTime::Real(Instant::now()));
    assert!(a.service(&mut req) && rx.recv().unwrap().unwrap().value == 4344 && zc_ranges(&a, c) == [(0, 0)] && timestamp_records(&a, c).iter().all(|r| r.1 == 4343 && r.2 > 0 && r.2 <= before));

    let (mut a, mut b, c, srv, _) = pair(); timestamp_set(&mut a, c, rep | ts::TX_ACK);
    let (mut req, rx) = logical_request(&mut a, c, Op::SendTo(vec![(bytes.as_ptr() as usize, bytes.len())], 0, None, Some(ts::TX_SCHED | ts::TX_SOFTWARE)));
    assert!(!a.service(&mut req)); advance(&mut a, &mut b); b.execute(srv, Op::Read(BYTES)).unwrap();
    a.execute(c, Op::Flags(F_SETFL, O_NONBLOCK)).unwrap(); assert!(a.service(&mut req));
    let n = rx.recv().unwrap().unwrap().value as u32; advance(&mut a, &mut b); b.execute(srv, Op::Read(BYTES)).unwrap(); advance(&mut a, &mut b);
    let recs = timestamp_records(&a, c); assert!(n as usize > BYTES && recs.len() == 2 && recs.iter().all(|r| r.0 <= 1 && r.1 == n - 1));
}

#[test]
fn logical_faults_max_count_close_later_page_fault_and_lowat() {
    const SPACE: usize = 45 * 1448;
    let (page, bytes) = (unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize, vec![9u8; 150000]);
    assert_eq!(send::max_rw_count(), (i32::MAX as usize) & !(page - 1));
    for mode in 0..3 {
        let (mut a, _, c, _, _) = pair();
        let (mut req, rx) = logical_request(&mut a, c, Op::Send(vec![(bytes.as_ptr() as usize, bytes.len())], 0));
        assert!(!a.service(&mut req));
        match mode {
            0 => { a.execute(c, Op::Shutdown(SHUT_WR)).unwrap(); assert!(a.service(&mut req)); }
            1 => { a.pending.push_back(req); a.execute(c, Op::Close).unwrap(); }
            _ => { a.pending.push_back(req); a.enable_egress(1, None).unwrap(); let (_tx, ch) = mpsc::sync_channel(1); a.run(ch, &std::sync::atomic::AtomicBool::new(true)); }
        }
        assert_eq!(rx.recv().unwrap().unwrap().value, SPACE as i32);
    }
    let (mut a, mut b, c, srv, _) = pair();
    timestamp_set(&mut a, c, ts::TX_SCHED | ts::TX_SOFTWARE | ts::TX_ACK | ts::SOFTWARE | ts::OPT_ID | ts::OPT_ID_TCP | ts::OPT_TSONLY);
    a.execute(c, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
    unsafe {
        let huge = send::max_rw_count() + page;
        let hp = libc::mmap(ptr::null_mut(), huge, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        assert!(hp != MAP_FAILED && LogicalSend::new(&a, c, vec![(hp as usize, huge)], 0, None, None).unwrap().total_for_test() == send::max_rw_count() && libc::munmap(hp, huge) == 0);
        let len = BYTES + page * 2; let p = libc::mmap(ptr::null_mut(), len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        ptr::write_bytes(p, 35, BYTES + page); assert_eq!(libc::mprotect(p.add(BYTES + page), page, PROT_NONE), 0);
        let (mut req, rx) = logical_request(&mut a, c, Op::Send(vec![(p as usize, BYTES + page), (p.add(BYTES + page) as usize, page)], MSG_ZEROCOPY | MSG_EOR));
        assert!(!a.service(&mut req) && req.send.as_ref().unwrap().accepted == SPACE); advance(&mut a, &mut b);
        let mut got = Vec::new(); while got.len() < SPACE { if let Ok(r) = b.execute(srv, Op::Read(SPACE - got.len())) { got.extend(r.bytes); } else { advance(&mut a, &mut b); } }
        advance(&mut a, &mut b); assert!(got == vec![35; SPACE] && a.service(&mut req) && rx.recv().unwrap().unwrap().value == SPACE as i32);
        advance(&mut a, &mut b); assert!(b.execute(srv, Op::Read(BYTES)).unwrap_err() == EAGAIN && timestamp_records(&a, c).iter().all(|r| r.1 == SPACE as u32 - 1) && zc_ranges(&a, c) == [(0, 0)] && libc::munmap(p, len) == 0);
    }

    // Option change preserves deferred completion capacity under allocator failure; sndbuf_limited ignores lowat.
    let (mut a, mut b, c, _, _) = pair();
    a.execute(c, Op::Set(SOL_SOCKET, SO_SNDBUF, 1000)).unwrap(); a.execute(c, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
    timestamp_set(&mut a, c, ts::TX_SCHED | ts::TX_SOFTWARE | ts::TX_ACK | ts::SOFTWARE | ts::OPT_TSONLY);
    a.sockets.get_mut(&c).unwrap().completions.push_back(Completion::ZeroCopy(10, 10)); a.recount_timestamp_charge(c);
    let (mut req, _) = logical_request(&mut a, c, Op::Send(vec![(bytes.as_ptr() as usize, bytes.len())], MSG_ZEROCOPY));
    assert!(!a.service(&mut req)); let (cap, charge) = (a.sockets[&c].completions.capacity(), a.timestamp_charge());
    timestamp_allocator::failing(|| a.execute(c, Op::Set(IPPROTO_TCP, TCP_INQ, 1))).unwrap();
    assert!(a.sockets[&c].completions.capacity() == cap && a.timestamp_charge() == charge); advance(&mut a, &mut b);
    let mut send = req.send.take().unwrap();
    assert!(timestamp_allocator::failing(|| a.finish_send(c, &mut send, Err(EAGAIN))).unwrap().value == 4344 && timestamp_records(&a, c).len() == 3 && a.sockets[&c].zc_reserved == 0);

    for lowat in [false, true] {
        let (mut a, mut b, c, srv, _) = pair(); a.execute(c, Op::Write(vec![0; 20000])).unwrap(); advance(&mut a, &mut b); advance(&mut a, &mut b);
        b.execute(srv, Op::Read(BYTES)).unwrap(); advance(&mut a, &mut b);
        a.execute(c, Op::Set(SOL_SOCKET, SO_SNDBUF, if lowat { 4608 } else { 1000 })).unwrap(); a.execute(c, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap();
        if lowat { a.execute(c, Op::Set(IPPROTO_TCP, TCP_NOTSENT_LOWAT, 4344)).unwrap(); }
        assert!(a.execute(c, Op::Send(vec![(bytes.as_ptr() as usize, 4344)], MSG_EOR)).unwrap().value == 4344 && a.execute(c, Op::Send(vec![(1, 1)], MSG_MORE | MSG_EOR)).unwrap_err() == EAGAIN);
        let Handle::Connection(cid) = a.sockets[&c].handle else { unreachable!() };
        let mut pkt = [0; 1480]; while a.endpoint.poll_transmit(a.now(), &mut pkt, 32).unwrap().packet.is_some() {}
        a.advance_clock(20_000); a.endpoint.on_timeout(a.now(), BUDGET).unwrap();
        let lim = a.endpoint.transport_info(cid).unwrap().sndbuf_limited_us; assert!(if lowat { lim == 0 } else { lim >= 20_000 });
    }
}
