// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::timestamp_tests::{timestamp_allocator, timestamp_records, timestamp_set};
use super::*;
use crate::timestamping as ts;

pub(super) fn logical_request(a: &mut Owner, id: u64, op: Op) -> (Request, Receiver<Result<Reply>>) {
    a.execute(id, Op::Flags(F_SETFL, 0)).unwrap();
    let (reply, rx) = mpsc::sync_channel(1);
    (
        Request { id, op: Op::Wait(Box::new(op), None), reply, deadline: None, send: None, closing: None },
        rx,
    )
}

pub(super) fn advance(a: &mut Owner, b: &mut Owner) {
    pump(a, b);
    b.advance_clock(210_000);
    b.endpoint.on_timeout(b.now(), BUDGET).unwrap();
    pump(a, b);
}

pub(super) fn read_exactly(a: &mut Owner, b: &mut Owner, id: u64, len: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    for _ in 0..8 {
        match b.execute(id, Op::Read(len - bytes.len())) {
            Ok(reply) => bytes.extend(reply.bytes),
            Err(e) => assert_eq!(e, EAGAIN),
        }
        if bytes.len() == len {
            return bytes;
        }
        advance(a, b);
    }
    panic!("read {} of {len} bytes", bytes.len());
}

fn zc_ranges(o: &Owner, id: u64) -> Vec<(u32, u32)> {
    o.sockets[&id].completions.iter().filter_map(Completion::range).collect()
}

#[test]
fn logical_large_iov_tiny_buffer_progress_single_timestamp_and_zerocopy() {
    let (mut a, mut b, client, server, _) = pair();
    a.execute(client, Op::Set(SOL_SOCKET, SO_SNDBUF, 1000)).unwrap();
    a.execute(client, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
    let report = ts::SOFTWARE | ts::OPT_ID | ts::OPT_ID_TCP | ts::OPT_TSONLY;
    timestamp_set(&mut a, client, report | ts::TX_SCHED | ts::TX_SOFTWARE | ts::TX_ACK);
    let bytes: Vec<u8> = (0..150000).map(|n| (n % 251) as u8).collect();
    let sources = vec![(0, 0), (bytes.as_ptr() as usize, 71003), (bytes[71003..].as_ptr() as usize, bytes.len() - 71003)];
    let (mut request, rx) = logical_request(&mut a, client, Op::Send(sources, MSG_ZEROCOPY | MSG_MORE | MSG_EOR));
    let (mut received, mut finished) = (Vec::new(), false);
    for turn in 0..300 {
        finished = a.service(&mut request);
        if turn == 0 {
            assert!(!finished);
            timestamp_set(&mut a, client, report);
        }
        advance(&mut a, &mut b);
        while let Ok(r) = b.execute(server, Op::Read(BYTES)) {
            received.extend(r.bytes);
        }
        if finished {
            break;
        }
        let s = &a.sockets[&client];
        assert!(s.completions.is_empty() && s.zc_next == 1 && s.zc_reserved == 1 && s.timestamps.reserved() == 3);
    }
    assert!(finished && rx.recv().unwrap().unwrap().value == bytes.len() as i32);
    a.advance_clock(210_000);
    a.endpoint.on_timeout(a.now(), BUDGET).unwrap();
    advance(&mut a, &mut b);
    while let Ok(r) = b.execute(server, Op::Read(BYTES)) {
        received.extend(r.bytes);
    }
    assert_eq!(received, bytes);
    advance(&mut a, &mut b);
    let records = timestamp_records(&a, client);
    assert_eq!(records.len(), 3, "{records:?}");
    for stage in 0..3 {
        assert_eq!(records.iter().filter(|r| r.0 == stage && r.1 == 149999 && r.2 > 0).count(), 1);
    }
    assert_eq!((zc_ranges(&a, client), a.sockets[&client].zc_reserved), (vec![(0, 0)], 0));
}

#[test]
fn logical_partial_timeout_retains_observed_last_byte_and_original_deadline() {
    let (mut a, mut b, client, _, _) = pair();
    a.execute(client, Op::Set(SOL_SOCKET, SO_SNDBUF, 1000)).unwrap();
    a.execute(client, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
    timestamp_set(&mut a, client, ts::TX_SCHED | ts::TX_SOFTWARE | ts::TX_ACK | ts::SOFTWARE | ts::OPT_ID | ts::OPT_ID_TCP | ts::OPT_TSONLY);
    let bytes = vec![7; 150000];
    let (mut req, rx) = logical_request(&mut a, client, Op::Send(vec![(bytes.as_ptr() as usize, bytes.len())], MSG_EOR | MSG_ZEROCOPY));
    let deadline = Instant::now() + std::time::Duration::from_secs(1);
    req.deadline = Some(deadline);
    assert!(!a.service(&mut req));
    let n = req.send.as_ref().unwrap().accepted;
    assert_eq!(n, 4380);
    advance(&mut a, &mut b);
    assert!(a.sockets[&client].completions.is_empty() && req.deadline == Some(deadline));
    let before = timestamps::realtime();
    timestamp_set(&mut a, client, 0);
    req.deadline = Some(Instant::now());
    assert!(a.service(&mut req));
    assert_eq!(rx.recv().unwrap().unwrap().value, n as i32);
    assert_eq!(zc_ranges(&a, client), [(0, 0)]);
    let records = timestamp_records(&a, client);
    assert!(records.len() == 3 && records.iter().all(|r| r.1 == n as u32 - 1 && r.2 > 0 && r.2 <= before));
}

#[test]
fn logical_fault_short_return_epipe_close_and_owner_stop() {
    const SPACE: usize = 44 * 1460;
    let (mut a, mut b, client, server, _) = pair();
    let bytes = vec![9; 150000];
    assert_eq!(a.execute(client, Op::Send(vec![(bytes.as_ptr() as usize, bytes.len())], 0)).unwrap().value, SPACE as i32);
    assert_eq!(a.execute(client, Op::Send(vec![(1, 1)], 0)).unwrap_err(), EAGAIN);
    advance(&mut a, &mut b);
    assert_eq!(read_exactly(&mut a, &mut b, server, SPACE).len(), SPACE);
    advance(&mut a, &mut b);
    assert_eq!(a.execute(client, Op::Send(vec![(bytes.as_ptr() as usize, 713), (1, 999)], MSG_EOR)).unwrap_err(), EFAULT);
    advance(&mut a, &mut b);
    assert_eq!(b.execute(server, Op::Read(BYTES)).unwrap_err(), EAGAIN);
    for mode in 0..3 {
        let (mut a, _, client, _, _) = pair();
        let (mut req, rx) = logical_request(&mut a, client, Op::Send(vec![(bytes.as_ptr() as usize, bytes.len())], 0));
        assert!(!a.service(&mut req));
        match mode {
            0 => { a.execute(client, Op::Shutdown(SHUT_WR)).unwrap(); assert!(a.service(&mut req)); }
            1 => { a.pending.push_back(req); a.execute(client, Op::Close).unwrap(); }
            _ => {
                a.pending.push_back(req);
                a.enable_egress(1, None).unwrap();
                let (_tx, ch) = mpsc::sync_channel(1);
                a.run(ch, -1, &std::sync::atomic::AtomicBool::new(true));
            }
        }
        assert_eq!(rx.recv().unwrap().unwrap().value, SPACE as i32);
    }
}

#[test]
fn logical_max_count_page_fault_override_and_nonblock_change() {
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    assert_eq!(send::max_rw_count(), (i32::MAX as usize) & !(page - 1));
    let (mut a, mut b, client, server, _) = pair();
    unsafe {
        let p = libc::mmap(ptr::null_mut(), page * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        assert_ne!(p, MAP_FAILED);
        assert_eq!(libc::mprotect(p.add(page), page, PROT_NONE), 0);
        assert_eq!(a.execute(client, Op::Send(vec![(p as usize, page * 2)], 0)).unwrap_err(), EFAULT);
        assert_eq!(libc::munmap(p, page * 2), 0);
        let huge = send::max_rw_count() + page;
        let p = libc::mmap(ptr::null_mut(), huge, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        assert_ne!(p, MAP_FAILED);
        let send = LogicalSend::new(&a, client, vec![(p as usize, huge)], 0, None, None).unwrap();
        assert_eq!(send.total_for_test(), send::max_rw_count());
        assert!(a.execute(client, Op::Send(vec![(p as usize, huge)], 0)).unwrap().value > 0);
        assert_eq!(libc::munmap(p, huge), 0);
    }
    let (mut a, mut b2, c2, s2, _) = pair();
    let _ = (&mut b, server);
    timestamp_set(&mut a, c2, ts::TX_ACK | ts::SOFTWARE | ts::OPT_ID | ts::OPT_ID_TCP | ts::OPT_TSONLY);
    let bytes = vec![3; 150000];
    let (mut req, rx) = logical_request(&mut a, c2, Op::SendTo(vec![(bytes.as_ptr() as usize, bytes.len())], 0, None, Some(ts::TX_SCHED | ts::TX_SOFTWARE)));
    assert!(!a.service(&mut req));
    advance(&mut a, &mut b2);
    b2.execute(s2, Op::Read(BYTES)).unwrap();
    a.execute(c2, Op::Flags(F_SETFL, O_NONBLOCK)).unwrap();
    assert!(a.service(&mut req));
    let n = rx.recv().unwrap().unwrap().value as usize;
    assert!(n > BYTES && n < bytes.len());
    advance(&mut a, &mut b2);
    b2.execute(s2, Op::Read(BYTES)).unwrap();
    advance(&mut a, &mut b2);
    let records = timestamp_records(&a, c2);
    assert!(records.len() == 2 && records.iter().all(|r| r.0 <= 1 && r.1 == n as u32 - 1));
}

#[test]
fn logical_later_copy_fault_preserves_only_prior_admitted_chunk_and_metadata() {
    const SPACE: usize = 44 * 1460;
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    let len = BYTES + page * 2;
    for vector in [false, true] {
        let (mut a, mut b, client, server, _) = pair();
        timestamp_set(&mut a, client, ts::TX_SCHED | ts::TX_SOFTWARE | ts::TX_ACK | ts::SOFTWARE | ts::OPT_ID | ts::OPT_ID_TCP | ts::OPT_TSONLY);
        a.execute(client, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
        unsafe {
            let p = libc::mmap(ptr::null_mut(), len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            assert_ne!(p, MAP_FAILED);
            ptr::write_bytes(p, 35, BYTES + page);
            assert_eq!(libc::mprotect(p.add(BYTES + page), page, PROT_NONE), 0);
            let sources = if vector { vec![(p as usize, BYTES + page), (p.add(BYTES + page) as usize, page)] } else { vec![(p as usize, len)] };
            let (mut req, reply) = logical_request(&mut a, client, Op::Send(sources, MSG_ZEROCOPY | MSG_EOR));
            assert!(!a.service(&mut req) && req.send.as_ref().unwrap().accepted == SPACE);
            let cookie = a.timestamp_cookie;
            advance(&mut a, &mut b);
            assert_eq!(read_exactly(&mut a, &mut b, server, SPACE), vec![35; SPACE]);
            advance(&mut a, &mut b);
            assert!(a.sockets[&client].completions.is_empty() && a.service(&mut req));
            assert_eq!((reply.recv().unwrap().unwrap().value, a.timestamp_cookie), (SPACE as i32, cookie));
            advance(&mut a, &mut b);
            assert_eq!(b.execute(server, Op::Read(BYTES)).unwrap_err(), EAGAIN);
            let records = timestamp_records(&a, client);
            assert!(records.len() == 3 && records.iter().all(|r| r.1 == SPACE as u32 - 1));
            assert_eq!(zc_ranges(&a, client), [(0, 0)]);
            assert_eq!(libc::munmap(p, len), 0);
        }
    }
}

#[test]
fn logical_option_change_preserves_deferred_completion_reservations() {
    let (mut a, mut b, client, _, _) = pair();
    a.execute(client, Op::Set(SOL_SOCKET, SO_SNDBUF, 1000)).unwrap();
    a.execute(client, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
    let flags = ts::TX_SCHED | ts::TX_SOFTWARE | ts::TX_ACK | ts::SOFTWARE | ts::OPT_TSONLY;
    timestamp_set(&mut a, client, flags);
    a.sockets.get_mut(&client).unwrap().completions.push_back(Completion::ZeroCopy(10, 10));
    a.recount_timestamp_charge(client);
    let bytes = vec![1; 150000];
    let (mut req, _reply) = logical_request(&mut a, client, Op::Send(vec![(bytes.as_ptr() as usize, bytes.len())], MSG_ZEROCOPY));
    assert!(!a.service(&mut req));
    let Handle::Connection(cid) = a.sockets[&client].handle else { unreachable!() };
    let (progress, charge, cap) = (a.endpoint.send_progress(cid).unwrap(), a.timestamp_charge(), a.sockets[&client].completions.capacity());
    timestamp_allocator::failing(|| a.execute(client, Op::Set(IPPROTO_TCP, TCP_INQ, 1))).unwrap();
    let s = &a.sockets[&client];
    assert!(s.inq && s.completions.len() == 1 && s.completions[0].range() == Some((10, 10)) && s.completions.capacity() == cap && cap >= 5);
    assert_eq!((a.timestamp_charge(), s.timestamps.reserved(), s.zc_reserved, a.endpoint.send_progress(cid).unwrap()), (charge, 3, 1, progress));
    timestamp_set(&mut a, client, flags);
    let cap = a.sockets[&client].completions.capacity();
    assert_eq!(a.timestamp_charge(), charge);
    advance(&mut a, &mut b);
    let charge = a.timestamp_charge();
    timestamp_allocator::failing(|| a.execute(client, Op::Set(IPPROTO_TCP, TCP_INQ, 0))).unwrap();
    assert_eq!(a.timestamp_charge(), charge);
    let mut send = req.send.take().unwrap();
    assert_eq!(timestamp_allocator::failing(|| a.finish_send(client, &mut send, Err(EAGAIN))).unwrap().value, 4380);
    assert_eq!((timestamp_records(&a, client).len(), a.sockets[&client].completions.capacity(), a.sockets[&client].zc_reserved), (3, cap, 0));
    assert!(zc_ranges(&a, client).contains(&(0, 0)));
}

#[test]
fn logical_zero_progress_backpressure_counts_byte_capacity_not_lowat() {
    for lowat in [false, true] {
        let (mut a, mut b, client, server, _) = pair();
        a.execute(client, Op::Write(vec![0; 20000])).unwrap();
        advance(&mut a, &mut b);
        advance(&mut a, &mut b);
        assert_eq!(b.execute(server, Op::Read(BYTES)).unwrap().bytes.len(), 20000);
        advance(&mut a, &mut b);
        a.execute(client, Op::Set(SOL_SOCKET, SO_SNDBUF, 1000)).unwrap();
        a.execute(client, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap();
        if lowat {
            a.execute(client, Op::Set(IPPROTO_TCP, TCP_NOTSENT_LOWAT, 4380)).unwrap();
            a.execute(client, Op::Set(SOL_SOCKET, SO_SNDBUF, 4608)).unwrap();
        }
        let bytes = vec![1; 4380];
        assert_eq!(a.execute(client, Op::Send(vec![(bytes.as_ptr() as usize, bytes.len())], MSG_EOR)).unwrap().value, 4380);
        assert_eq!(a.execute(client, Op::Send(vec![(1, 1)], MSG_MORE | MSG_EOR)).unwrap_err(), EAGAIN);
        let Handle::Connection(cid) = a.sockets[&client].handle else { unreachable!() };
        let drain_tx = |a: &mut Owner| {
            let mut pkt = [0; 1480];
            while a.endpoint.poll_transmit(a.now(), &mut pkt, 32).unwrap().packet.is_some() {}
        };
        if lowat {
            drain_tx(&mut a);
            assert_eq!(a.execute(client, Op::Send(vec![(bytes.as_ptr() as usize, bytes.len())], 0)).unwrap().value, 4380);
        }
        drain_tx(&mut a);
        assert_eq!(a.endpoint.transport_info(cid).unwrap().notsent_bytes, 0);
        a.advance_clock(20_000);
        a.endpoint.on_timeout(a.now(), BUDGET).unwrap();
        let limited = a.endpoint.transport_info(cid).unwrap().sndbuf_limited_us;
        assert!(if lowat { limited == 0 } else { limited >= 20_000 }, "{limited}");
    }
}
