// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::large_write_tests::advance;
use super::*;
use crate::timestamping as ts;

pub(super) fn timestamp_set(o: &mut Owner, id: u64, flags: u32) {
    o.execute(id, Op::Set(SOL_SOCKET, ts::OLD, flags as i32)).unwrap();
}

pub(super) fn timestamp_records(o: &Owner, id: u64) -> Vec<(u32, u32, u64, u64, usize)> {
    o.sockets[&id]
        .completions
        .iter()
        .filter_map(|c| match c {
            Completion::Timestamp { stamp, error, payload, .. } => {
                let ns = |at| {
                    u64::from_ne_bytes(stamp[at..at + 8].try_into().unwrap()) * 1_000_000_000
                        + u64::from_ne_bytes(stamp[at + 8..at + 16].try_into().unwrap())
                };
                Some((
                    u32::from_ne_bytes(error[8..12].try_into().unwrap()),
                    u32::from_ne_bytes(error[12..16].try_into().unwrap()),
                    ns(0),
                    ns(32),
                    payload.len(),
                ))
            }
            _ => None,
        })
        .collect()
}

fn ack_round(a: &mut Owner, b: &mut Owner) {
    a.advance_clock(10_000);
    advance(a, b);
}

fn poll_one(a: &mut Owner) -> (ntcp::Transmit, Vec<u8>, Vec<u8>) {
    let mut bytes = [0; 1480];
    let tx = a.endpoint.poll_transmit(a.now(), &mut bytes, 32).unwrap().packet.unwrap();
    let frame = ip_packet(a, tx, &bytes[..tx.len]);
    (tx, bytes[..tx.len].to_vec(), frame)
}

#[test]
fn timestamp_runtime_phases_ids_reset_and_zero_copy_interleave() {
    let (mut a, mut b, client, server, _) = pair();
    let flags = ts::TX_SCHED | ts::TX_SOFTWARE | ts::TX_ACK | ts::SOFTWARE | ts::OPT_ID;
    timestamp_set(&mut a, client, flags);
    a.execute(client, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
    a.execute(client, Op::WriteFlags(b"first".to_vec(), MSG_MORE | MSG_ZEROCOPY)).unwrap();
    timestamp_set(&mut a, client, 0);
    timestamp_set(&mut a, client, flags | ts::OPT_ID_TCP);
    a.execute(client, Op::Write(b"second".to_vec())).unwrap();
    ack_round(&mut a, &mut b);
    assert_eq!(b.execute(server, Op::Read(99)).unwrap().bytes, b"firstsecond");
    let records = timestamp_records(&a, client);
    assert_eq!(records.len(), 6);
    for id in [u32::MAX, 5] {
        for stage in 0..3 {
            assert_eq!(records.iter().filter(|r| r.0 == stage && r.1 == id && r.2 > 0 && r.3 == 0 && r.4 > 0).count(), 1);
        }
    }
    assert!(matches!(a.sockets[&client].completions.front(), Some(Completion::ZeroCopy(0, 0))));
    assert!(a.sockets[&client].readiness_generations[2] >= 7);
    let Handle::Connection(cid) = a.sockets[&client].handle else { unreachable!() };
    assert!(a.endpoint.transport_info(cid).unwrap().rtt_us.unwrap() > 0);
}

#[test]
fn timestamp_runtime_partial_failed_zero_per_send_and_budget() {
    let (mut a, mut b, client, _, _) = pair();
    a.execute(client, Op::Set(SOL_SOCKET, SO_SNDBUF, 1000)).unwrap();
    timestamp_set(&mut a, client, ts::TX_ACK | ts::SOFTWARE | ts::OPT_ID | ts::OPT_ID_TCP | ts::OPT_TSONLY);
    a.execute(client, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
    let n = a.execute(client, Op::WriteFlags(vec![7; 10000], MSG_ZEROCOPY)).unwrap().value as u32;
    assert!(n > 0 && n < 10000);
    assert_eq!(a.execute(client, Op::WriteFlags(vec![1], MSG_ZEROCOPY)).unwrap_err(), EAGAIN);
    assert_eq!(a.execute(client, Op::WriteFlags(vec![], MSG_ZEROCOPY)).unwrap().value, 0);
    assert_eq!((a.sockets[&client].zc_next, a.sockets[&client].timestamps.reserved()), (1, 1));
    ack_round(&mut a, &mut b);
    assert_eq!(timestamp_records(&a, client).iter().map(|r| (r.0, r.1, r.4)).collect::<Vec<_>>(), [(2, n - 1, 0)]);
    let data = [9u8; 3];
    a.execute(client, Op::SendTo(vec![(data.as_ptr() as usize, 3)], 0, None, Some(ts::TX_SCHED))).unwrap();
    ack_round(&mut a, &mut b);
    assert_eq!(timestamp_records(&a, client).last().map(|r| (r.0, r.1)), Some((1, n + 2)));
    assert_eq!(a.execute(client, Op::SendTo(vec![], 0, None, Some(ts::SOFTWARE))).unwrap_err(), EINVAL);
    a.execute(client, Op::Set(SOL_SOCKET, SO_RCVBUF, 1)).unwrap();
    timestamp_set(&mut a, client, ts::TX_HARDWARE | ts::RAW_HARDWARE | ts::OPT_ID | ts::OPT_TSONLY);
    let mut accepted = 0;
    loop {
        match a.execute(client, Op::Write(vec![8])) {
            Ok(_) => { accepted += 1; assert!(accepted < 128); }
            Err(ENOBUFS) => break,
            other => panic!("unexpected {other:?}"),
        }
    }
    assert!(accepted > 0);
    let Handle::Connection(cid) = a.sockets[&client].handle else { unreachable!() };
    let before = a.endpoint.send_progress(cid).unwrap();
    assert_eq!(a.execute(client, Op::Write(vec![8])).unwrap_err(), ENOBUFS);
    assert_eq!(a.endpoint.send_progress(cid).unwrap(), before);
    a.execute(client, Op::Close).unwrap();
    assert_eq!(a.endpoint.next_tx_timestamp(cid).unwrap(), None);
}

#[test]
fn timestamp_runtime_payload_fault_control_fault_and_all_truncations() {
    let (mut a, mut b, client, _, _) = pair();
    timestamp_set(&mut a, client, ts::TX_SOFTWARE | ts::SOFTWARE | ts::OPT_ID);
    a.execute(client, Op::Write(b"timestamp payload".to_vec())).unwrap();
    ack_round(&mut a, &mut b);
    a.execute(client, Op::Set(SOL_SOCKET, ts::NEW, (ts::SOFTWARE | ts::OPT_ID) as i32)).unwrap();
    let original = a.sockets[&client].completions.front().unwrap().clone();
    let Completion::Timestamp { payload, .. } = &original else { unreachable!() };
    assert!(payload.ends_with(b"timestamp payload"));
    let mut m: msghdr = unsafe { std::mem::zeroed() };
    let mut v = iovec { iov_base: std::ptr::dangling_mut::<c_void>(), iov_len: payload.len() };
    m.msg_iov = &mut v;
    m.msg_iovlen = 1;
    assert_eq!(a.execute(client, Op::ErrorQueueTo(&mut m as *mut _ as usize)).unwrap_err(), EFAULT);
    assert_eq!(a.sockets[&client].completions.front(), Some(&original));
    let mut out = vec![0; payload.len()];
    v.iov_base = out.as_mut_ptr().cast();
    m.msg_control = std::ptr::dangling_mut::<c_void>();
    m.msg_controllen = 112;
    assert_eq!(a.execute(client, Op::ErrorQueueTo(&mut m as *mut _ as usize)).unwrap_err(), EFAULT);
    assert_eq!(a.sockets[&client].completions.front(), Some(&original));
    for cap in [0usize, 1, 15, 16, 47, 48, 63, 64, 111, 112, 120] {
        let s = a.sockets.get_mut(&client).unwrap();
        s.completions.clear();
        s.completions.push_back(original.clone());
        a.recount_timestamp_charge(client);
        let mut control = [0u8; 120];
        m.msg_control = control.as_mut_ptr().cast();
        m.msg_controllen = cap;
        v.iov_len = if cap % 2 == 0 { 0 } else { out.len() };
        let reply = a.execute(client, Op::ErrorQueueTo(&mut m as *mut _ as usize)).unwrap();
        assert_eq!((reply.value as usize, m.msg_flags & MSG_CTRUNC != 0, m.msg_flags & MSG_TRUNC != 0), (v.iov_len, cap < 112, v.iov_len == 0));
        if cap >= 16 {
            assert_eq!(i32::from_ne_bytes(control[12..16].try_into().unwrap()), ts::NEW);
        }
        assert!(a.sockets[&client].completions.is_empty());
        assert_eq!(a.execute(client, Op::ErrorQueueTo(&mut m as *mut _ as usize)).unwrap_err(), EAGAIN);
    }
}

#[test]
fn timestamp_runtime_injected_hardware_rx_last_byte_and_tx_after_ack() {
    let (mut a, mut b, client, server, _) = pair();
    timestamp_set(&mut b, server, ts::RX_SOFTWARE | ts::RX_HARDWARE | ts::SOFTWARE | ts::RAW_HARDWARE | ts::OPT_RX_FILTER);
    timestamp_set(&mut a, client, ts::TX_HARDWARE | ts::TX_SOFTWARE | ts::OPT_TX_SWHW | ts::SOFTWARE | ts::RAW_HARDWARE | ts::OPT_TSONLY);
    a.execute(client, Op::Write(b"abcdef".to_vec())).unwrap();
    let cp = ClockPair::sample(&mut a).unwrap();
    let (tx, tcp, _) = poll_one(&mut a);
    a.drain_timestamps(cp);
    a.software_transmitted(tx.tx_timestamp, 1234567890);
    let dev_clock = ntcp::TimestampClock::DeviceTicks { identity: 7, units_per_second: Some(1_000_000_000) };
    let stamps = ntcp::RxPacketTimestamps {
        software: Some(ntcp::RxTimestamp { value: 2_000_000_010, clock: ntcp::TimestampClock::RealtimeNanoseconds }),
        hardware: Some(ntcp::RxTimestamp { value: 3_000_000_020, clock: dev_clock }),
    };
    b.input_stamped(b.now(), tx.ip, 0, &tcp, stamps).unwrap();
    let expected = ts::timestamps(Some(2_000_000_010), Some(3_000_000_020));
    assert_eq!(b.execute(server, Op::RxTimestamp(2)).unwrap().bytes, expected);
    assert_eq!(b.execute(server, Op::Peek(2)).unwrap().bytes, b"ab");
    assert_eq!(b.execute(server, Op::RxTimestamp(2)).unwrap().bytes, expected);
    b.execute(server, Op::Read(2)).unwrap();
    assert_eq!(b.execute(server, Op::RxTimestamp(4)).unwrap().bytes, expected);
    ack_round(&mut a, &mut b);
    a.endpoint.report_tx_timestamp(tx.tx_timestamp.unwrap(), ntcp::TxTimestampSource::Hardware, 4_000_000_030, ntcp::TxTimestampClock::DeviceTicks { identity: 7, units_per_second: Some(1_000_000_000) }).unwrap();
    let cp = ClockPair::sample(&mut a).unwrap();
    a.drain_timestamps(cp);
    let r = timestamp_records(&a, client);
    assert_eq!((r.len(), r[0].2, r[0].3, r[1].2, r[1].3), (2, 1234567890, 0, 0, 4_000_000_030));
    timestamp_set(&mut b, server, ts::SOFTWARE | ts::RAW_HARDWARE | ts::OPT_RX_FILTER);
    assert!(b.execute(server, Op::RxTimestamp(4)).unwrap().bytes.is_empty());
}

#[test]
fn timestamp_runtime_listener_snapshot_generation_and_syn_id_bases() {
    let (mut a, mut b) = (owner(2), owner(3));
    let listener = new(&mut b, SOCK_NONBLOCK);
    timestamp_set(&mut b, listener, ts::RX_SOFTWARE | ts::SOFTWARE | ts::OPT_RX_FILTER);
    b.execute(listener, Op::Bind("10.73.0.3:16379".parse().unwrap())).unwrap();
    b.execute(listener, Op::Listen(4)).unwrap();
    let Handle::Listener(lid) = b.sockets[&listener].handle else { unreachable!() };
    assert_eq!(b.endpoint.listener_rx_timestamp_capacity(lid).unwrap(), timestamps::PHASES);
    let client = new(&mut a, SOCK_NONBLOCK);
    assert_eq!(a.execute(client, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINPROGRESS);
    pump(&mut a, &mut b);
    timestamp_set(&mut b, listener, 0);
    a.execute(client, Op::Write(b"before accept".to_vec())).unwrap();
    pump(&mut a, &mut b);
    let child = b.execute(listener, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    assert_eq!(b.sockets[&child].timestamps.options.flags, ts::RX_SOFTWARE | ts::SOFTWARE | ts::OPT_RX_FILTER);
    assert!(!b.execute(child, Op::RxTimestamp(13)).unwrap().bytes.is_empty());
    timestamp_set(&mut b, child, ts::OPT_ID | ts::OPT_ID_TCP | ts::TX_SOFTWARE | ts::SOFTWARE | ts::OPT_TSONLY);
    b.execute(child, Op::Write(vec![1, 2, 3])).unwrap();
    pump(&mut a, &mut b);
    assert_eq!(timestamp_records(&b, child)[0].1, 2);

    for tcp_id in [false, true] {
        let (mut a, mut b) = (owner(2), owner(3));
        let l = new(&mut b, SOCK_NONBLOCK);
        b.execute(l, Op::Bind("10.73.0.3:16379".parse().unwrap())).unwrap();
        b.execute(l, Op::Listen(4)).unwrap();
        let c = new(&mut a, SOCK_NONBLOCK);
        a.execute(c, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap();
        assert_eq!(a.execute(c, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINPROGRESS);
        timestamp_set(&mut a, c, ts::TX_SOFTWARE | ts::SOFTWARE | ts::OPT_ID | ts::OPT_TSONLY | if tcp_id { ts::OPT_ID_TCP } else { 0 });
        pump(&mut a, &mut b);
        a.execute(c, Op::Write(vec![1, 2, 3])).unwrap();
        pump(&mut a, &mut b);
        assert_eq!(timestamp_records(&a, c)[0].1, if tcp_id { 2 } else { 3 });
        a.sockets.get_mut(&c).unwrap().completions.clear();
        a.recount_timestamp_charge(c);
        timestamp_set(&mut a, c, ts::TX_SOFTWARE | ts::OPT_TSONLY);
        a.execute(c, Op::Write(vec![4])).unwrap();
        pump(&mut a, &mut b);
        let (mut ctrl, mut msg): ([u8; 128], msghdr) = ([0; 128], unsafe { std::mem::zeroed() });
        msg.msg_control = ctrl.as_mut_ptr().cast();
        msg.msg_controllen = 128;
        a.execute(c, Op::ErrorQueueTo(&mut msg as *mut _ as usize)).unwrap();
        assert_eq!((msg.msg_controllen, i32::from_ne_bytes(ctrl[8..12].try_into().unwrap())), (48, SOL_IP));
        timestamp_set(&mut a, c, ts::SOFTWARE | ts::OPT_TSONLY);
        a.execute(c, Op::Write(vec![5])).unwrap();
        pump(&mut a, &mut b);
        assert!(a.sockets[&c].completions.is_empty());
        assert_eq!(a.execute(c, Op::Set(SOL_SOCKET, 37, (ts::TX_SOFTWARE | ts::TX_HARDWARE) as i32)).unwrap_err(), EOPNOTSUPP);
    }
}

pub(super) mod timestamp_allocator {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;
    std::thread_local! { static FAIL: Cell<Option<usize>> = const { Cell::new(None) }; }
    struct Allocator;
    #[global_allocator]
    static ALLOCATOR: Allocator = Allocator;
    unsafe impl GlobalAlloc for Allocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if should_fail() { std::ptr::null_mut() } else { unsafe { System.alloc(layout) } }
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) { unsafe { System.dealloc(ptr, layout) } }
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
            if should_fail() { std::ptr::null_mut() } else { unsafe { System.realloc(ptr, layout, size) } }
        }
    }
    fn should_fail() -> bool {
        FAIL.try_with(|r| match r.get() {
            None => false,
            Some(0) => true,
            Some(n) => { r.set(Some(n - 1)); false }
        }).unwrap_or(false)
    }
    pub(crate) fn failing<T>(f: impl FnOnce() -> T) -> T { fail_after(0, f) }
    pub(crate) fn fail_after<T>(count: usize, f: impl FnOnce() -> T) -> T {
        struct Reset;
        impl Drop for Reset { fn drop(&mut self) { FAIL.set(None); } }
        FAIL.set(Some(count));
        let _reset = Reset;
        f()
    }
}

#[test]
fn timestamp_runtime_epochs_tsonly_toggles_and_fin_last_byte() {
    let (mut a, mut b, client, _, _) = pair();
    let flags = ts::TX_SCHED | ts::TX_HARDWARE | ts::TX_ACK | ts::SOFTWARE | ts::RAW_HARDWARE | ts::OPT_ID | ts::OPT_ID_TCP | ts::OPT_TSONLY;
    timestamp_set(&mut a, client, flags);
    a.execute(client, Op::Write(b"first".to_vec())).unwrap();
    let (tx, tcp, frame) = poll_one(&mut a);
    a.timestamp_packet(tx.tx_timestamp, &frame);
    let cp = ClockPair::sample(&mut a).unwrap();
    a.drain_timestamps(cp);
    assert_eq!(timestamp_records(&a, client)[0].1, 4);
    timestamp_set(&mut a, client, ts::OPT_TSONLY);
    a.endpoint.report_tx_timestamp(tx.tx_timestamp.unwrap(), ntcp::TxTimestampSource::Hardware, 17, ntcp::TxTimestampClock::RealtimeNanoseconds).unwrap();
    let cp = ClockPair::sample(&mut a).unwrap();
    a.drain_timestamps(cp);
    assert_eq!(timestamp_records(&a, client)[1].1, 0);
    timestamp_set(&mut a, client, flags);
    b.input(b.now(), tx.ip, 0, &tcp).unwrap();
    ack_round(&mut a, &mut b);
    assert_eq!(timestamp_records(&a, client).iter().map(|r| (r.0, r.1)).collect::<Vec<_>>(), [(1, 4), (0, 0), (2, u32::MAX)]);
    timestamp_set(&mut a, client, 0);
    assert_eq!(timestamp_records(&a, client)[2].1, u32::MAX);

    for (init_ts, final_ts, starve) in [(true, false, false), (false, true, false), (true, false, true), (true, true, true)] {
        let (mut a, mut b, client, _, _) = pair();
        let f = ts::TX_HARDWARE | ts::TX_ACK | ts::SOFTWARE | ts::RAW_HARDWARE;
        timestamp_set(&mut a, client, f | if init_ts { ts::OPT_TSONLY } else { 0 });
        a.execute(client, Op::Write(b"real retained packet".to_vec())).unwrap();
        let (tx, tcp, frame) = poll_one(&mut a);
        let cap = a.sockets[&client].receive_capacity;
        if starve { a.sockets.get_mut(&client).unwrap().receive_capacity = 1; }
        a.timestamp_packet(tx.tx_timestamp, &frame);
        a.sockets.get_mut(&client).unwrap().receive_capacity = cap;
        timestamp_set(&mut a, client, f | if final_ts { ts::OPT_TSONLY } else { 0 });
        b.input(b.now(), tx.ip, 0, &tcp).unwrap();
        ack_round(&mut a, &mut b);
        a.endpoint.report_tx_timestamp(tx.tx_timestamp.unwrap(), ntcp::TxTimestampSource::Hardware, 123, ntcp::TxTimestampClock::RealtimeNanoseconds).unwrap();
        let cp = ClockPair::sample(&mut a).unwrap();
        timestamp_allocator::failing(|| a.drain_timestamps(cp));
        let r = timestamp_records(&a, client);
        if starve && !final_ts {
            assert!(r.is_empty());
        } else {
            assert_eq!((r.len(), r[0].0, r[1].0), (2, 2, 0));
            for c in &a.sockets[&client].completions {
                let Completion::Timestamp { payload, .. } = c else { unreachable!() };
                assert_eq!(&payload[..], if final_ts { &[][..] } else { &frame[..] });
            }
        }
        assert_eq!(a.sockets[&client].timestamps.reserved(), 0);
        let queued = a.sockets[&client].completions.clone();
        timestamp_set(&mut a, client, f | if final_ts { 0 } else { ts::OPT_TSONLY });
        assert_eq!(a.sockets[&client].completions, queued);
    }

    let (mut a, mut b, client, _, _) = pair();
    let f = ts::TX_ACK | ts::OPT_ID | ts::OPT_ID_TCP | ts::OPT_TSONLY;
    timestamp_set(&mut a, client, f);
    let Handle::Connection(cid) = a.sockets[&client].handle else { unreachable!() };
    let first = a.endpoint.send_progress(cid).unwrap().next_write_sequence;
    a.execute(client, Op::WriteFlags(vec![1, 2, 3], MSG_MORE)).unwrap();
    a.execute(client, Op::Shutdown(SHUT_WR)).unwrap();
    timestamp_set(&mut a, client, 0);
    timestamp_set(&mut a, client, f);
    let base = a.endpoint.send_progress(cid).unwrap().next_write_sequence;
    ack_round(&mut a, &mut b);
    let r = timestamp_records(&a, client);
    assert_eq!((r.len(), r[0].1), (1, first.wrapping_add(2).wrapping_sub(base)));
}

#[test]
fn timestamp_runtime_alloc_failure_joint_127_and_zc_coalescing() {
    let (mut a, _, client, _, _) = pair();
    timestamp_set(&mut a, client, ts::TX_HARDWARE | ts::RAW_HARDWARE | ts::OPT_TSONLY);
    a.execute(client, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
    a.reserve_completion(client, true, 0, None).unwrap();
    let q = &mut a.sockets.get_mut(&client).unwrap().completions;
    *q = VecDeque::with_capacity(4);
    for n in 1..=3 { q.push_back(Completion::ZeroCopy(n, n)); }
    a.recount_timestamp_charge(client);
    let Handle::Connection(cid) = a.sockets[&client].handle else { unreachable!() };
    let (before, cookie) = (a.endpoint.send_progress(cid).unwrap(), a.timestamp_cookie);
    assert_eq!(timestamp_allocator::failing(|| a.reserve_completion(client, true, MSG_ZEROCOPY, None)), Err(ENOBUFS));
    assert_eq!((a.endpoint.send_progress(cid).unwrap(), a.timestamp_cookie, a.sockets[&client].zc_next), (before, cookie, 0));
    a.execute(client, Op::WriteFlags(vec![1], MSG_ZEROCOPY)).unwrap();
    let cap = a.sockets[&client].completions.capacity();
    assert!(cap >= 5);
    let (tx, _, _) = poll_one(&mut a);
    a.endpoint.report_tx_timestamp(tx.tx_timestamp.unwrap(), ntcp::TxTimestampSource::Hardware, 123, ntcp::TxTimestampClock::RealtimeNanoseconds).unwrap();
    let cp = ClockPair::sample(&mut a).unwrap();
    timestamp_allocator::failing(|| a.drain_timestamps(cp));
    assert_eq!((a.sockets[&client].completions.len(), a.sockets[&client].completions.capacity()), (5, cap));

    // 127 boundary and ZC coalescing.
    let (mut a, _, client, _, _) = pair();
    timestamp_set(&mut a, client, ts::TX_HARDWARE | ts::OPT_TSONLY);
    a.execute(client, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
    let Handle::Connection(cid) = a.sockets[&client].handle else { unreachable!() };
    for n in 1..=127 { a.sockets.get_mut(&client).unwrap().completions.push_back(Completion::ZeroCopy(n, n)); }
    a.recount_timestamp_charge(client);
    let (before, cookie) = (a.endpoint.send_progress(cid).unwrap(), a.timestamp_cookie);
    assert_eq!(a.execute(client, Op::WriteFlags(vec![1], MSG_ZEROCOPY)).unwrap_err(), ENOBUFS);
    assert_eq!((a.endpoint.send_progress(cid).unwrap(), a.timestamp_cookie, a.sockets[&client].timestamps.reserved(), a.sockets[&client].zc_next), (before, cookie, 0, 0));
    a.sockets.get_mut(&client).unwrap().zc_next = 128;
    a.execute(client, Op::WriteFlags(vec![1], MSG_ZEROCOPY)).unwrap();
    assert_eq!((a.sockets[&client].completions.len(), a.sockets[&client].completions.back().unwrap().range(), a.sockets[&client].timestamps.reserved()), (127, Some((127, 128)), 1));
    assert_eq!(a.reserve_completion(client, true, MSG_ZEROCOPY, Some(0)), Ok(true));
    a.sockets.get_mut(&client).unwrap().zc_next = 999;
    assert_eq!(a.reserve_completion(client, true, MSG_ZEROCOPY, Some(0)), Err(ENOBUFS));

    // Packet alloc failure preserves TSONLY completion.
    let (mut a, _, client, _, _) = pair();
    timestamp_set(&mut a, client, ts::TX_HARDWARE | ts::OPT_TSONLY);
    a.execute(client, Op::Write(vec![42])).unwrap();
    let (tx, _, frame) = poll_one(&mut a);
    let before = a.timestamp_charge();
    timestamp_allocator::failing(|| a.timestamp_packet(tx.tx_timestamp, &frame));
    assert_eq!(a.timestamp_charge(), before);
    a.endpoint.report_tx_timestamp(tx.tx_timestamp.unwrap(), ntcp::TxTimestampSource::Hardware, 123, ntcp::TxTimestampClock::RealtimeNanoseconds).unwrap();
    let cp = ClockPair::sample(&mut a).unwrap();
    timestamp_allocator::failing(|| a.drain_timestamps(cp));
    assert!(timestamp_records(&a, client)[0].4 == 0 && a.timestamp_charge() < before);

    // Interleaved timestamp prevents ZC coalescing.
    let (mut a, mut b, client, _, _) = pair();
    timestamp_set(&mut a, client, ts::TX_SOFTWARE | ts::OPT_TSONLY);
    a.execute(client, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
    a.execute(client, Op::WriteFlags(vec![1], MSG_ZEROCOPY)).unwrap();
    pump(&mut a, &mut b);
    assert!(a.sockets[&client].completions.len() == 2 && matches!(a.sockets[&client].completions.back(), Some(Completion::Timestamp { .. })));
    a.write_timestamp(client, vec![2], MSG_ZEROCOPY, Some(0)).unwrap();
    assert_eq!((a.sockets[&client].completions.len(), a.sockets[&client].completions.front().unwrap().range(), a.sockets[&client].completions.back().unwrap().range()), (3, Some((0, 0)), Some((1, 1))));
    a.write_timestamp(client, vec![3], MSG_ZEROCOPY, Some(0)).unwrap();
    assert_eq!((a.sockets[&client].completions.len(), a.sockets[&client].completions.back().unwrap().range()), (3, Some((1, 2))));
}

#[cfg(feature = "packet-test")]
mod partial {
    use super::*;
    use ntcp::wire::{self, ACK, PSH, SYN};

    struct PartialFixture {
        owner: Owner,
        id: u64,
        cid: ConnectionId,
        ip: ntcp::IpMetadata,
        incoming: wire::Header,
        iss: u32,
    }

    impl PartialFixture {
        fn new(window: u16) -> Self {
            let mut a = Owner::packet(crate::packet_profile::profile("upstream,local=192.168.0.1").unwrap()).unwrap();
            a.test_now = Some(0);
            let id = new(&mut a, SOCK_NONBLOCK);
            assert_eq!(a.execute(id, Op::Connect("192.0.2.1:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
            let mut bytes = [0; 2048];
            let tx = a.endpoint.poll_transmit(0, &mut bytes, BUDGET).unwrap().packet.unwrap();
            let syn = wire::parse(tx.ip, &bytes[..tx.len]).unwrap();
            let (iss, syn_ts) = (syn.header.sequence, syn.options.timestamps.unwrap().0);
            let incoming = wire::Header { source_port: 8080, destination_port: syn.header.source_port, sequence: 0, acknowledgment: iss.wrapping_add(1), flags: SYN | ACK, window, urgent_pointer: 0 };
            let ip = ntcp::IpMetadata { source: tx.ip.destination, destination: tx.ip.source };
            let mut opts = [2, 4, 3, 232, 4, 2, 8, 10, 0, 0, 2, 188, 0, 0, 0, 0, 1, 3, 3, 7];
            opts[12..16].copy_from_slice(&syn_ts.to_be_bytes());
            let n = wire::encode(ip, incoming, &opts, &[], &mut bytes).unwrap();
            a.test_now = Some(10000);
            a.input(10000, ip, 0, &bytes[..n]).unwrap();
            a.events();
            let Handle::Connection(cid) = a.sockets[&id].handle else { panic!() };
            let mut f = Self { owner: a, id, cid, ip, incoming, iss };
            assert!(f.drain().is_empty());
            f.owner.execute(id, Op::Set(SOL_SOCKET, SO_SNDBUF, 1000)).unwrap();
            assert_eq!(f.owner.execute(id, Op::Get(SOL_SOCKET, SO_SNDBUF)).unwrap().value, 4608);
            timestamp_set(&mut f.owner, id, ts::TX_SCHED | ts::TX_SOFTWARE | ts::TX_ACK | ts::SOFTWARE | ts::OPT_ID);
            let info = f.owner.endpoint.transport_info(cid).unwrap();
            assert_eq!((info.mss, info.max_send_window, info.send_capacity, info.send_space), (988, u32::from(window), 4608, 3952));
            f
        }

        fn drain(&mut self) -> Vec<(u32, usize, bool)> {
            let mut out = Vec::new();
            for _ in 0..BUDGET {
                let mut bytes = [0; 2048];
                let cp = ClockPair::sample(&mut self.owner).unwrap();
                let Some(tx) = self.owner.endpoint.poll_transmit(self.owner.now(), &mut bytes, BUDGET).unwrap().packet else {
                    self.owner.events();
                    return out;
                };
                let p = wire::parse(tx.ip, &bytes[..tx.len]).unwrap();
                if !p.payload.is_empty() {
                    out.push((p.header.sequence.wrapping_sub(self.iss), p.payload.len(), p.header.flags & PSH != 0));
                }
                let frame = ip_packet(&self.owner, tx, &bytes[..tx.len]);
                self.owner.timestamp_packet(tx.tx_timestamp, &frame);
                self.owner.drain_timestamps(cp);
                self.owner.software_transmitted(tx.tx_timestamp, timestamps::realtime());
            }
            panic!("output did not quiesce");
        }

        fn ack(&mut self, now: u64, data: u32) {
            let h = wire::Header { sequence: 1, acknowledgment: self.iss.wrapping_add(1 + data), flags: ACK, window: 92, ..self.incoming };
            let mut bytes = [0; 2048];
            let mut opts = [1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0];
            opts[4..8].copy_from_slice(&800u32.to_be_bytes());
            let n = wire::encode(self.ip, h, &opts, &[], &mut bytes).unwrap();
            self.owner.test_now = Some(now);
            self.owner.input(now, self.ip, 0, &bytes[..n]).unwrap();
            self.owner.events();
            let cp = ClockPair::sample(&mut self.owner).unwrap();
            self.owner.drain_timestamps(cp);
        }
    }

    #[test]
    fn timestamp_partial_admission_phases_and_rounded_readiness() {
        let bytes = vec![0x55; 10000];
        let send = |f: &mut PartialFixture, len: usize| {
            f.owner.execute(f.id, Op::Send(vec![(bytes.as_ptr() as usize, len)], 0)).map(|r| r.value)
        };
        // First flight leaves SWS-held segments and no premature timestamps.
        let mut f = PartialFixture::new(2000);
        assert_eq!(send(&mut f, 10000).unwrap(), 3952);
        let pkts = f.drain();
        assert_eq!(pkts.iter().map(|p| (p.0, p.1)).collect::<Vec<_>>(), [(1, 988), (989, 988)]);
        let info = f.owner.endpoint.transport_info(f.cid).unwrap();
        assert_eq!((info.send_used, info.notsent_bytes), (3952, 1976));
        assert!(timestamp_records(&f.owner, f.id).is_empty());
        // Rounded readiness tracks send_space C, not SO_SNDBUF B.
        assert_eq!((f.owner.endpoint.send_admission_room(f.cid, None).unwrap(), f.owner.execute(f.id, Op::Ready).unwrap().value & EPOLLOUT), (0, 0));
        assert_eq!(send(&mut f, 10000), Err(EAGAIN));
        f.ack(20000, 988);
        assert_eq!((f.owner.endpoint.send_admission_room(f.cid, None).unwrap(), f.owner.execute(f.id, Op::Ready).unwrap().value & EPOLLOUT), (988, 0));
        assert_eq!(send(&mut f, 10000).unwrap(), 988);
        assert_eq!(f.owner.execute(f.id, Op::Ready).unwrap().value & EPOLLOUT, 0);
        f.owner.execute(f.id, Op::Set(SOL_SOCKET, SO_SNDBUF, 3000)).unwrap();
        let info = f.owner.endpoint.transport_info(f.cid).unwrap();
        assert_eq!((f.owner.execute(f.id, Op::Get(SOL_SOCKET, SO_SNDBUF)).unwrap().value, info.send_capacity, info.send_space), (6000, 6000, 5928));
        assert!(f.owner.endpoint.send_admission_room(f.cid, None).unwrap() == 5928 - 3952 && f.owner.execute(f.id, Op::Ready).unwrap().value & EPOLLOUT != 0);

        // Controlled prefix and exact 2*MSS window both emit all 3 phases for last byte.
        for (win, req, tail_exp) in [(2000u16, 2964usize, vec![(1977, 988, true)]), (2 * 988, 10000, vec![(1977, 988, false), (2965, 988, true)])] {
            let mut f = PartialFixture::new(win);
            let accepted = send(&mut f, req).unwrap() as u32;
            assert_eq!(f.drain().iter().map(|p| (p.0, p.1)).collect::<Vec<_>>(), [(1, 988), (989, 988)]);
            assert!(timestamp_records(&f.owner, f.id).is_empty());
            f.ack(20000, 1976);
            assert_eq!(f.drain(), tail_exp);
            let first = timestamp_records(&f.owner, f.id);
            assert!(first.len() == 2 && first.iter().all(|r| r.1 == accepted - 1 && r.2 > 0 && r.4 > 0));
            f.ack(30000, accepted);
            let last = timestamp_records(&f.owner, f.id);
            assert!(last.len() == 3 && (0..3).all(|s| last.iter().filter(|r| r.0 == s && r.1 == accepted - 1 && r.2 > 0 && r.4 > 0).count() == 1));
            assert_eq!(f.owner.endpoint.transport_info(f.cid).unwrap().send_used, 0);
        }
    }
}
