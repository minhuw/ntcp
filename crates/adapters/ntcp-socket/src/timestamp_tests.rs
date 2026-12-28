// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::large_write_tests::advance;
use super::*;
use crate::timestamping as ts;

pub(super) fn timestamp_set(o: &mut Owner, id: u64, flags: u32) { o.execute(id, Op::Set(SOL_SOCKET, ts::OLD, flags as i32)).unwrap(); }
pub(in crate::runtime) fn timestamp_records(o: &Owner, id: u64) -> Vec<(u32, u32, u64, u64, usize)> {
    o.sockets[&id].completions.iter().filter_map(|c| match c {
        Completion::Timestamp { stamp, error, payload, .. } => {
            let ns = |at| u64::from_ne_bytes(stamp[at..at + 8].try_into().unwrap()) * 1_000_000_000 + u64::from_ne_bytes(stamp[at + 8..at + 16].try_into().unwrap());
            Some((u32::from_ne_bytes(error[8..12].try_into().unwrap()), u32::from_ne_bytes(error[12..16].try_into().unwrap()), ns(0), ns(32), payload.len()))
        }
        _ => None,
    }).collect()
}
fn ack_round(a: &mut Owner, b: &mut Owner) { a.advance_clock(10_000); advance(a, b); }
fn poll_one(a: &mut Owner) -> (ntcp::Transmit, Vec<u8>, Vec<u8>) {
    let mut bytes = [0; 1480];
    let tx = a.endpoint.poll_transmit(a.now(), &mut bytes, 32).unwrap().packet.unwrap();
    let frame = ip_packet(a, tx, &bytes[..tx.len]);
    (tx, bytes[..tx.len].to_vec(), frame)
}

pub(super) mod timestamp_allocator {
    use std::alloc::{GlobalAlloc, Layout, System};
    use crate::test_support::held;
    use std::cell::Cell;
    std::thread_local! { static FAIL: Cell<bool> = const { Cell::new(false) }; }
    struct Allocator;
    #[global_allocator]
    static ALLOCATOR: Allocator = Allocator;
    unsafe impl GlobalAlloc for Allocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 { if FAIL.try_with(Cell::get).unwrap_or(false) { std::ptr::null_mut() } else { held::change(0, layout.size()); unsafe { System.alloc(layout) } } }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) { held::change(layout.size(), 0); unsafe { System.dealloc(ptr, layout) } }
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 { if FAIL.try_with(Cell::get).unwrap_or(false) { std::ptr::null_mut() } else { held::change(layout.size(), size); unsafe { System.realloc(ptr, layout, size) } } }
    }
    pub(crate) fn failing<T>(f: impl FnOnce() -> T) -> T {
        struct Reset; impl Drop for Reset { fn drop(&mut self) { FAIL.set(false); } }
        FAIL.set(true); let _reset = Reset; f()
    }
}

#[test]
fn timestamp_runtime_phases_partial_per_send_budget_and_errorqueue() {
    let (mut a, mut b, c, srv, _) = pair();
    let fl = ts::TX_SCHED | ts::TX_SOFTWARE | ts::TX_ACK | ts::SOFTWARE | ts::OPT_ID;
    timestamp_set(&mut a, c, fl); a.execute(c, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
    a.execute(c, Op::WriteFlags(b"first".to_vec(), MSG_MORE | MSG_ZEROCOPY)).unwrap();
    timestamp_set(&mut a, c, 0); timestamp_set(&mut a, c, fl | ts::OPT_ID_TCP);
    a.execute(c, Op::Write(b"second".to_vec())).unwrap(); ack_round(&mut a, &mut b);
    let recs = timestamp_records(&a, c);
    assert!(b.execute(srv, Op::Read(99)).unwrap().bytes == b"firstsecond" && recs.len() == 6 && matches!(a.sockets[&c].completions.front(), Some(Completion::ZeroCopy(0, 0))));
    for id in [u32::MAX, 5] { for st in 0..3 { assert_eq!(recs.iter().filter(|r| r.0 == st && r.1 == id && r.2 > 0 && r.3 == 0 && r.4 > 0).count(), 1); } }

    let (mut a, mut b, c, _, _) = pair();
    a.execute(c, Op::Set(SOL_SOCKET, SO_SNDBUF, 1000)).unwrap(); a.execute(c, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
    timestamp_set(&mut a, c, ts::TX_ACK | ts::SOFTWARE | ts::OPT_ID | ts::OPT_ID_TCP | ts::OPT_TSONLY);
    let n = a.execute(c, Op::WriteFlags(vec![7; 10000], MSG_ZEROCOPY)).unwrap().value as u32;
    assert!(n > 0 && n < 10000 && a.execute(c, Op::WriteFlags(vec![1], MSG_ZEROCOPY)).unwrap_err() == EAGAIN && a.execute(c, Op::WriteFlags(vec![], MSG_ZEROCOPY)).unwrap().value == 0);
    ack_round(&mut a, &mut b); assert_eq!(timestamp_records(&a, c).iter().map(|r| (r.0, r.1, r.4)).collect::<Vec<_>>(), [(2, n - 1, 0)]);
    let data = [9u8; 3]; a.execute(c, Op::SendTo(vec![(data.as_ptr() as usize, 3)], 0, None, Some(ts::TX_SCHED))).unwrap(); ack_round(&mut a, &mut b);
    assert_eq!((timestamp_records(&a, c).last().map(|r| (r.0, r.1)), a.execute(c, Op::SendTo(vec![], 0, None, Some(ts::SOFTWARE))).unwrap_err()), (Some((1, n + 2)), EINVAL));
    a.execute(c, Op::Set(SOL_SOCKET, SO_RCVBUF, 1)).unwrap();
    timestamp_set(&mut a, c, ts::TX_HARDWARE | ts::RAW_HARDWARE | ts::OPT_ID | ts::OPT_TSONLY);
    while a.execute(c, Op::Write(vec![8])).is_ok() {}
    let Handle::Connection(cid) = a.sockets[&c].handle else { unreachable!() };
    let before = a.endpoint.send_progress(cid).unwrap();
    assert_eq!((a.execute(c, Op::Write(vec![8])).unwrap_err(), a.endpoint.send_progress(cid).unwrap()), (ENOBUFS, before));
    a.execute(c, Op::Close).unwrap(); assert_eq!(a.endpoint.next_tx_timestamp(cid).unwrap(), None);

    // Payload/control EFAULT leaves queue intact; all truncation caps + ts::NEW cmsg type.
    let (mut a, mut b, c, _, _) = pair();
    timestamp_set(&mut a, c, ts::TX_SOFTWARE | ts::SOFTWARE | ts::OPT_ID);
    a.execute(c, Op::Write(b"timestamp payload".to_vec())).unwrap(); ack_round(&mut a, &mut b);
    a.execute(c, Op::Set(SOL_SOCKET, ts::NEW, (ts::SOFTWARE | ts::OPT_ID) as i32)).unwrap();
    let orig = a.sockets[&c].completions.front().unwrap().clone();
    let Completion::Timestamp { payload, .. } = &orig else { unreachable!() };
    let (mut m, mut v, mut out): (msghdr, _, _) = (unsafe { std::mem::zeroed() }, iovec { iov_base: std::ptr::dangling_mut::<c_void>(), iov_len: payload.len() }, vec![0; payload.len()]);
    (m.msg_iov, m.msg_iovlen) = (&mut v, 1); assert_eq!(a.execute(c, Op::ErrorQueueTo(&mut m as *mut _ as usize)).unwrap_err(), EFAULT);
    (v.iov_base, m.msg_control, m.msg_controllen) = (out.as_mut_ptr().cast(), std::ptr::dangling_mut::<c_void>(), 112);
    assert_eq!(a.execute(c, Op::ErrorQueueTo(&mut m as *mut _ as usize)).unwrap_err(), EFAULT);
    for cap in [0usize, 15, 16, 48, 111, 112] {
        let s = a.sockets.get_mut(&c).unwrap(); s.completions.clear(); s.completions.push_back(orig.clone()); a.recount_timestamp_charge(c);
        let mut ctrl = [0u8; 120]; (m.msg_control, m.msg_controllen, v.iov_len) = (ctrl.as_mut_ptr().cast(), cap, if cap % 2 == 0 { 0 } else { out.len() });
        let rep = a.execute(c, Op::ErrorQueueTo(&mut m as *mut _ as usize)).unwrap();
        assert_eq!((rep.value as usize, m.msg_flags & MSG_CTRUNC != 0, m.msg_flags & MSG_TRUNC != 0), (v.iov_len, cap < 112, v.iov_len == 0));
        if cap >= 16 { assert_eq!(i32::from_ne_bytes(ctrl[12..16].try_into().unwrap()), ts::NEW); }
    }
}

/// All phases of a send share its packet, which counts until the last of them has been read, or the socket closed.
#[test]
fn a_packet_kept_for_the_error_queue_counts_until_its_last_reference_goes() {
    for close in [false, true] {
        let (mut a, mut b, c, _, _) = pair();
        timestamp_set(&mut a, c, ts::TX_SCHED | ts::TX_SOFTWARE | ts::TX_ACK | ts::SOFTWARE | ts::OPT_ID);
        for _ in 0..8 { a.execute(c, Op::Write(vec![7; 1000])).unwrap(); ack_round(&mut a, &mut b); }
        a.events();
        let records = timestamp_records(&a, c); assert_eq!(records.len(), 24);
        let mut kept: usize = records.iter().filter(|r| r.0 == 0).map(|r| r.4).sum(); assert!(kept >= 8 * 1040);
        let others = a.endpoint.buffer_bytes() - kept;
        if close { a.execute(c, Op::Close).unwrap(); a.events(); assert!(a.endpoint.buffer_bytes() <= others); continue; }
        for (i, r) in records.iter().enumerate() {
            let mut m: msghdr = unsafe { std::mem::zeroed() };
            a.execute(c, Op::ErrorQueueTo(&mut m as *mut _ as usize)).unwrap(); a.events();
            if i % 3 == 2 { kept -= r.4; }
            assert_eq!(a.endpoint.buffer_bytes(), others + kept, "{i}");
        }
        assert_eq!(kept, 0);
    }
}

/// Random sends, reads of the error queue, options, closes, and lack of room of both kinds. At each step the count is what
/// the sockets hold, each packet once, and the endpoint knows it after `events`.
#[test]
fn kept_packets_are_counted_once_whatever_happens() {
    let (mut kept_most, mut lost, mut closes, mut records) = (0, 0, 0, 0);
    for seed in 1..=150u64 {
        let mut x = seed.wrapping_mul(0x9e3779b97f4a7c15) | 1;
        let mut random = move |n: usize| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; (x >> 24) as usize % n };
        let (mut a, mut b, c, srv, l) = pair();
        let base = ts::SOFTWARE | ts::OPT_ID;
        let mut open = vec![(c, srv)];
        timestamp_set(&mut a, c, ts::TX_SCHED | ts::TX_SOFTWARE | ts::TX_ACK | base);
        let mut filled = 0;
        for step in 0..120 {
            if open.is_empty() || (open.len() < 4 && random(12) == 0) {
                let c = new(&mut a, SOCK_NONBLOCK);
                if a.execute(c, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err() != EINPROGRESS { a.execute(c, Op::Close).unwrap(); continue; }
                pump(&mut a, &mut b);
                let Ok(accepted) = b.execute(l, Op::Accept(SOCK_NONBLOCK)) else { a.execute(c, Op::Close).unwrap(); continue };
                let _ = a.execute(c, Op::Set(SOL_SOCKET, ts::OLD, (ts::TX_SCHED | ts::TX_ACK | base) as i32));
                open.push((c, accepted.value as u64));
            }
            let i = random(open.len());
            let (c, srv) = open[i];
            match random(12) {
                0..=4 => { let _ = a.execute(c, Op::Write(vec![7; 1 + random(4000)])); }
                5 | 6 => { ack_round(&mut a, &mut b); while b.execute(srv, Op::Read(BYTES)).is_ok_and(|r| r.value > 0) {} }
                7 => { for _ in 0..random(6) { let mut m: msghdr = unsafe { std::mem::zeroed() }; if a.execute(c, Op::ErrorQueueTo(&mut m as *mut _ as usize)).is_err() { break; } records += 1; } }
                8 => { let f = [ts::TX_SCHED | ts::TX_SOFTWARE | ts::TX_ACK, ts::TX_ACK, 0, ts::TX_ACK | ts::OPT_TSONLY][random(4)]; let _ = a.execute(c, Op::Set(SOL_SOCKET, ts::OLD, (f | base) as i32)); }
                9 => { a.sockets.get_mut(&c).unwrap().receive_capacity = [1, 3000, 60000][random(3)]; }
                10 => { if filled == 0 { let room = a.endpoint.buffer_room(); let room = room - random(3000).min(room); let t = a.endpoint.take(room).unwrap(); a.endpoint.settle(t, 0, room); filled = room; lost += 1; } else { a.endpoint.settle(ntcp::Taken::default(), filled, 0); filled = 0; } }
                _ => { if random(2) == 0 { let on = random(2) as i32; a.execute(c, Op::SetLinger(on, 0)).unwrap(); a.execute(c, Op::Close).unwrap(); let _ = b.execute(srv, Op::Close); open.swap_remove(i); closes += 1; } }
            }
            let (count, charged, held) = a.recount_kept_packets();
            assert_eq!(count, held, "seed {seed} step {step}");
            assert!(charged >= count, "seed {seed} step {step}: {charged} known, {count} held");
            assert!(a.endpoint.buffer_bytes() <= a.defaults.max_buffer_bytes);
            a.events();
            let (count, charged, held) = a.recount_kept_packets();
            assert_eq!((count, charged), (held, held), "seed {seed} step {step} after events");
            kept_most = kept_most.max(held);
        }
        for (c, _) in open { a.execute(c, Op::Close).unwrap(); }
        a.events();
        assert_eq!(a.recount_kept_packets(), (0, 0, 0), "seed {seed}: all closed");
    }
    eprintln!("at most {kept_most} octets, {lost} times without room, {closes} closes, {records} records read");
    assert!(kept_most > 0 && lost > 0 && closes > 0 && records > 0);
}

/// The program can't tell whether the limit or its own SO_RCVBUF left no room for the packet: no record, no
/// EPOLLERR, and a read of the error queue answers at once. Later sends get theirs, with the right number.
#[test]
fn a_timestamp_lost_at_a_full_limit_is_lost_as_at_a_full_receive_buffer() {
    for limit in [false, true] {
        let (mut a, mut b, c, _, _) = pair();
        timestamp_set(&mut a, c, ts::TX_SCHED | ts::TX_SOFTWARE | ts::TX_ACK | ts::SOFTWARE | ts::OPT_ID | ts::OPT_ID_TCP);
        a.execute(c, Op::Write(b"lost".to_vec())).unwrap();
        let (capacity, room) = (a.sockets[&c].receive_capacity, a.endpoint.buffer_room());
        if limit { let all = a.endpoint.take(room).unwrap(); a.endpoint.settle(all, 0, room); } else { a.sockets.get_mut(&c).unwrap().receive_capacity = 1; }
        ack_round(&mut a, &mut b); a.events();
        let mut m: msghdr = unsafe { std::mem::zeroed() };
        assert_eq!((timestamp_records(&a, c), a.execute(c, Op::Ready).unwrap().value & EPOLLERR), (vec![], 0), "{limit}");
        assert_eq!(a.execute(c, Op::ErrorQueueTo(&mut m as *mut _ as usize)).unwrap_err(), EAGAIN, "{limit}");
        assert_eq!(a.sockets[&c].timestamps.reserved(), 0, "{limit}");
        if limit { a.endpoint.settle(ntcp::Taken::default(), room, 0); } else { a.sockets.get_mut(&c).unwrap().receive_capacity = capacity; }
        a.execute(c, Op::Write(b"kept".to_vec())).unwrap(); ack_round(&mut a, &mut b); a.events();
        let records = timestamp_records(&a, c);
        assert!(records.len() == 3 && records.iter().all(|r| r.1 == 7 && r.4 >= 44), "{limit} {records:?}");
        assert_ne!(a.execute(c, Op::Ready).unwrap().value & EPOLLERR, 0);
    }
}

#[test]
fn timestamp_runtime_hw_rx_tx_listener_epochs_tsonly_and_alloc_limits() {
    let (mut a, mut b, c, srv, _) = pair();
    timestamp_set(&mut b, srv, ts::RX_SOFTWARE | ts::RX_HARDWARE | ts::SOFTWARE | ts::RAW_HARDWARE | ts::OPT_RX_FILTER);
    timestamp_set(&mut a, c, ts::TX_HARDWARE | ts::TX_SOFTWARE | ts::OPT_TX_SWHW | ts::SOFTWARE | ts::RAW_HARDWARE | ts::OPT_TSONLY);
    a.execute(c, Op::Write(b"abcdef".to_vec())).unwrap();
    let (cp, (tx, tcp, _)) = (ClockPair::sample(&mut a).unwrap(), poll_one(&mut a));
    a.drain_timestamps(cp); a.software_transmitted(tx.tx_timestamp, 1234567890);
    let dev = ntcp::TimestampClock::DeviceTicks { identity: 7, units_per_second: Some(1_000_000_000) };
    let stamps = ntcp::RxPacketTimestamps { software: Some(ntcp::RxTimestamp { value: 2_000_000_010, clock: ntcp::TimestampClock::RealtimeNanoseconds }), hardware: Some(ntcp::RxTimestamp { value: 3_000_000_020, clock: dev }) };
    b.input_stamped(b.now(), tx.ip, 0, &tcp, stamps).unwrap();
    let exp = ts::timestamps(Some(2_000_000_010), Some(3_000_000_020)).to_vec();
    assert_eq!((b.execute(srv, Op::RxTimestamp(2)).unwrap().bytes, b.execute(srv, Op::Peek(2)).unwrap().bytes), (exp.clone(), b"ab".to_vec()));
    b.execute(srv, Op::Read(2)).unwrap(); assert_eq!(b.execute(srv, Op::RxTimestamp(4)).unwrap().bytes, exp);
    ack_round(&mut a, &mut b);
    a.endpoint.report_tx_timestamp(tx.tx_timestamp.unwrap(), ntcp::TxTimestampSource::Hardware, 4_000_000_030, ntcp::TxTimestampClock::DeviceTicks { identity: 7, units_per_second: Some(1_000_000_000) }).unwrap();
    let cp = ClockPair::sample(&mut a).unwrap(); a.drain_timestamps(cp);
    let r = timestamp_records(&a, c); assert_eq!((r.len(), r[0].2, r[1].3), (2, 1234567890, 4_000_000_030));
    timestamp_set(&mut b, srv, ts::SOFTWARE | ts::RAW_HARDWARE | ts::OPT_RX_FILTER);
    assert!(b.execute(srv, Op::RxTimestamp(4)).unwrap().bytes.is_empty());

    // Listener snapshot, SYN ID base, TSONLY toggle (incl. starve), 127 ZC cap & interleave.
    let (mut a, mut b) = (owner(2), owner(3)); let (l, c) = (new(&mut b, SOCK_NONBLOCK), new(&mut a, SOCK_NONBLOCK));
    timestamp_set(&mut b, l, ts::RX_SOFTWARE | ts::SOFTWARE | ts::OPT_RX_FILTER);
    b.execute(l, Op::Bind("10.73.0.3:16379".parse().unwrap())).unwrap(); b.execute(l, Op::Listen(4)).unwrap();
    assert_eq!(a.execute(c, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINPROGRESS);
    timestamp_set(&mut a, c, ts::TX_SOFTWARE | ts::SOFTWARE | ts::OPT_ID | ts::OPT_TSONLY);
    pump(&mut a, &mut b); timestamp_set(&mut b, l, 0); a.execute(c, Op::Write(b"before accept".to_vec())).unwrap(); pump(&mut a, &mut b);
    let ch = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    assert!(!b.execute(ch, Op::RxTimestamp(13)).unwrap().bytes.is_empty() && timestamp_records(&a, c)[0].1 == 13 && a.execute(c, Op::Set(SOL_SOCKET, 37, (ts::TX_SOFTWARE | ts::TX_HARDWARE) as i32)).unwrap_err() == EOPNOTSUPP);

    for (init_ts, final_ts, starve) in [(true, false, false), (false, true, false), (true, false, true)] {
        let (mut a, mut b, c, _, _) = pair(); let f = ts::TX_HARDWARE | ts::TX_ACK | ts::SOFTWARE | ts::RAW_HARDWARE;
        timestamp_set(&mut a, c, f | if init_ts { ts::OPT_TSONLY } else { 0 }); a.execute(c, Op::Write(b"real retained packet".to_vec())).unwrap();
        let ((tx, tcp, frame), cap) = (poll_one(&mut a), a.sockets[&c].receive_capacity);
        if starve { a.sockets.get_mut(&c).unwrap().receive_capacity = 1; }
        a.timestamp_packet(tx.tx_timestamp, &frame); a.sockets.get_mut(&c).unwrap().receive_capacity = cap;
        timestamp_set(&mut a, c, f | if final_ts { ts::OPT_TSONLY } else { 0 }); b.input(b.now(), tx.ip, 0, &tcp).unwrap(); ack_round(&mut a, &mut b);
        a.endpoint.report_tx_timestamp(tx.tx_timestamp.unwrap(), ntcp::TxTimestampSource::Hardware, 123, ntcp::TxTimestampClock::RealtimeNanoseconds).unwrap();
        let cp = ClockPair::sample(&mut a).unwrap(); timestamp_allocator::failing(|| a.drain_timestamps(cp));
        let r = timestamp_records(&a, c);
        if starve { assert!(r.is_empty()); } else { assert!(r.len() == 2 && r.iter().all(|x| (x.4 == 0) == final_ts)); }
    }
    let (mut a, _, c, _, _) = pair(); timestamp_set(&mut a, c, ts::TX_HARDWARE | ts::OPT_TSONLY); a.execute(c, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
    for n in 1..=127 { a.sockets.get_mut(&c).unwrap().completions.push_back(Completion::ZeroCopy(n, n)); } a.recount_timestamp_charge(c);
    assert_eq!(a.execute(c, Op::WriteFlags(vec![1], MSG_ZEROCOPY)).unwrap_err(), ENOBUFS);
    a.sockets.get_mut(&c).unwrap().zc_next = 128; a.execute(c, Op::WriteFlags(vec![1], MSG_ZEROCOPY)).unwrap();
    assert_eq!((a.sockets[&c].completions.len(), a.sockets[&c].completions.back().unwrap().range()), (127, Some((127, 128))));
    let (mut a, mut b, c, _, _) = pair(); timestamp_set(&mut a, c, ts::TX_SOFTWARE | ts::OPT_TSONLY); a.execute(c, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
    a.execute(c, Op::WriteFlags(vec![1], MSG_ZEROCOPY)).unwrap(); pump(&mut a, &mut b);
    a.write_timestamp(c, vec![2], MSG_ZEROCOPY, Some(0)).unwrap(); a.write_timestamp(c, vec![3], MSG_ZEROCOPY, Some(0)).unwrap();
    assert_eq!((a.sockets[&c].completions.len(), a.sockets[&c].completions.back().unwrap().range()), (3, Some((1, 2))));
}

mod partial {
    use super::*;
    use ntcp::wire::{self, ACK, PSH, SYN};

    struct PartialFixture { owner: Owner, id: u64, cid: ConnectionId, ip: ntcp::IpMetadata, incoming: wire::Header, iss: u32 }
    impl PartialFixture {
        fn new(window: u16) -> Self {
            let local = IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1));
            let mut sc = SocketConfig::new("mock-ts-partial", local, 128 << 20);
            sc.io.prefix = Some(32);
            sc.io.egress_capacity = 2;
            sc.io.gso = Some(ntcp::GsoLimits { max_bytes: 65536, max_segments: 16 });
            let ep = &mut sc.tcp;
            ep.max_connections = 128;
            ep.max_listeners = 128;
            ep.max_control_packets = 128;
            ep.max_buffer_bytes = 32 * 1024 * 1024;
            ep.reuse_time_wait = true;
            ep.preallocate_connections = 1;
            let c = &mut ep.connection;
            (c.receive_capacity, c.mss, c.initial_window, c.congestion_algorithm) =
                (8 * 1024 * 1024, 1460, ntcp::InitialWindow::Iw10, ntcp::CongestionAlgorithm::Cubic);
            (c.cubic_hystart, c.cubic_fast_convergence, c.timestamps, c.sack, c.rack, c.tlp, c.prr, c.prr_pacing, c.ecn) =
                (true, true, true, true, true, true, true, false, false);
            (c.rto_min_us, c.abort_with_ack, c.output_group_flush, c.send_ip_payload_limit) =
                (200_000, true, true, 65515);
            (c.adaptive_ack, c.delayed_ack_us, c.time_wait_us, c.pmtud) = (true, 200_000, 60_000_000, None);
            let st = std::sync::Arc::new(std::sync::Mutex::new(crate::test_support::MockIoState {
                layer: Some(ntcp_io::PacketLayer::Ethernet),
                mtu: Some(1500),
                max_packet_len: Some(65549),
                ..Default::default()
            }));
            let mut a = Owner::mock_owner(&sc, st, [2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2], [42; 32]).unwrap();
            a.test_now = Some(0);
            let id = new(&mut a, SOCK_NONBLOCK); assert_eq!(a.execute(id, Op::Connect("192.0.2.1:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
            let mut bytes = [0; 2048]; let tx = a.endpoint.poll_transmit(0, &mut bytes, BUDGET).unwrap().packet.unwrap();
            let syn = wire::parse(tx.ip, &bytes[..tx.len]).unwrap(); let (iss, syn_ts) = (syn.header.sequence, syn.options.timestamps.unwrap().0);
            let incoming = wire::Header { source_port: 8080, destination_port: syn.header.source_port, sequence: 0, acknowledgment: iss.wrapping_add(1), flags: SYN | ACK, ae: false, window, urgent_pointer: 0 };
            let (ip, mut opts) = (ntcp::IpMetadata { source: tx.ip.destination, destination: tx.ip.source }, [2, 4, 3, 232, 4, 2, 8, 10, 0, 0, 2, 188, 0, 0, 0, 0, 1, 3, 3, 7]);
            opts[12..16].copy_from_slice(&syn_ts.to_be_bytes()); let n = wire::encode(ip, incoming, &opts, &[], &mut bytes).unwrap();
            a.test_now = Some(10000); a.input(10000, ip, 0, &bytes[..n]).unwrap(); a.events();
            let Handle::Connection(cid) = a.sockets[&id].handle else { panic!() };
            let mut f = Self { owner: a, id, cid, ip, incoming, iss }; assert!(f.drain().is_empty());
            f.owner.execute(id, Op::Set(SOL_SOCKET, SO_SNDBUF, 1000)).unwrap();
            timestamp_set(&mut f.owner, id, ts::TX_SCHED | ts::TX_SOFTWARE | ts::TX_ACK | ts::SOFTWARE | ts::OPT_ID); f
        }
        fn drain(&mut self) -> Vec<(u32, usize, bool)> {
            let mut out = Vec::new();
            for _ in 0..BUDGET {
                let (mut bytes, cp) = ([0; 2048], ClockPair::sample(&mut self.owner).unwrap());
                let Some(tx) = self.owner.endpoint.poll_transmit(self.owner.now(), &mut bytes, BUDGET).unwrap().packet else { self.owner.events(); return out; };
                let p = wire::parse(tx.ip, &bytes[..tx.len]).unwrap();
                if !p.payload.is_empty() { out.push((p.header.sequence.wrapping_sub(self.iss), p.payload.len(), p.header.flags & PSH != 0)); }
                let frame = ip_packet(&self.owner, tx, &bytes[..tx.len]);
                self.owner.timestamp_packet(tx.tx_timestamp, &frame); self.owner.drain_timestamps(cp); self.owner.software_transmitted(tx.tx_timestamp, timestamps::realtime());
            }
            panic!("output did not quiesce")
        }
        fn ack(&mut self, now: u64, data: u32) {
            let (h, mut bytes, mut opts) = (wire::Header { sequence: 1, acknowledgment: self.iss.wrapping_add(1 + data), flags: ACK, window: 92, ..self.incoming }, [0; 2048], [1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0]);
            opts[4..8].copy_from_slice(&800u32.to_be_bytes()); let n = wire::encode(self.ip, h, &opts, &[], &mut bytes).unwrap();
            self.owner.test_now = Some(now); self.owner.input(now, self.ip, 0, &bytes[..n]).unwrap(); self.owner.events();
            let cp = ClockPair::sample(&mut self.owner).unwrap(); self.owner.drain_timestamps(cp);
        }
    }

    #[test]
    fn timestamp_partial_admission_phases_and_rounded_readiness() {
        let bytes = vec![0x55; 10000];
        let send = |f: &mut PartialFixture, len| f.owner.execute(f.id, Op::Send(vec![(bytes.as_ptr() as usize, len)], 0)).map(|r| r.value);
        let mut f = PartialFixture::new(2000);
        assert!(send(&mut f, 10000).unwrap() == 3952 && f.drain().len() == 2 && timestamp_records(&f.owner, f.id).is_empty() && f.owner.execute(f.id, Op::Ready).unwrap().value & EPOLLOUT == 0);
        f.ack(20000, 988); assert_eq!((f.owner.endpoint.send_admission_room(f.cid, None).unwrap(), send(&mut f, 10000).unwrap()), (988, 988));
        f.owner.execute(f.id, Op::Set(SOL_SOCKET, SO_SNDBUF, 3000)).unwrap(); assert_ne!(f.owner.execute(f.id, Op::Ready).unwrap().value & EPOLLOUT, 0);
        for (win, req, tail) in [(2000u16, 2964usize, vec![(1977, 988, true)]), (2 * 988, 10000, vec![(1977, 988, false), (2965, 988, true)])] {
            let mut f = PartialFixture::new(win); let acc = send(&mut f, req).unwrap() as u32;
            assert!(f.drain().len() == 2 && timestamp_records(&f.owner, f.id).is_empty());
            f.ack(20000, 1976); assert!(f.drain() == tail && timestamp_records(&f.owner, f.id).len() == 2);
            f.ack(30000, acc); let last = timestamp_records(&f.owner, f.id);
            assert!(last.len() == 3 && (0..3).all(|s| last.iter().any(|r| r.0 == s && r.1 == acc - 1 && r.2 > 0 && r.4 > 0)));
        }
    }
}
