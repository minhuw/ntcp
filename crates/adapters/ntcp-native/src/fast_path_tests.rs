// Unit and regression tests for native fast paths: SlotQueue/CoreSlots,
// same-clock empty_reader invalidation, event draining, plain-TCP ingress,
// offer_fresh/TSO egress, and lazy scratch restoration on receive error.
use super::*;
use crate::test_support::{
    BUDGET, CLIENT_MAC, FEW_FRAMES, FastPathHarness, SERVER_MAC, Stepped, TestIo, dpdk_tso_caps, drain_all_events,
    make_pattern, ones_complement_checksum, parse_eth_ipv4_tcp, read_all_len, tight_buffer_memory, tso_caps,
};
use ntcp_io::{PacketLayer, RX_BURST_MAX, TxCompletion};
use std::collections::VecDeque;

fn ip_pair(add_nop_opts: bool) -> FastPathHarness {
    FastPathHarness::builder()
        .layer(PacketLayer::Ip)
        .port(9100)
        .add_ipv4_nop_options(add_nop_opts)
        .connect(false)
        .build_with(
            |cfg| {
                cfg.tcp.max_connections = 4;
                cfg.tcp.connection.send_capacity = 4096;
                cfg.tcp.connection.send_capacity_max = 0;
            },
            |cfg| {
                cfg.tcp.max_connections = 4;
                cfg.tcp.connection.send_capacity = 4096;
                cfg.tcp.connection.send_capacity_max = 0;
            },
        )
}

fn eth_pair(ipv6: bool, arp: bool, add_nop_opts: bool) -> FastPathHarness {
    let mut b = FastPathHarness::builder()
        .port(9100)
        .burst(false)
        .arp(arp)
        .add_ipv4_nop_options(add_nop_opts)
        .connect(false);
    if ipv6 {
        b = b.ipv6();
    }
    b.build_with(
        |cfg| {
            cfg.tcp.max_connections = 4;
            cfg.tcp.connection.send_capacity = 4096;
            cfg.tcp.connection.send_capacity_max = 0;
        },
        |cfg| {
            cfg.tcp.max_connections = 4;
            cfg.tcp.connection.send_capacity = 4096;
            cfg.tcp.connection.send_capacity_max = 0;
        },
    )
}

#[test]
fn submission_counts_preserve_u64_overflow() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    for (frames, segments) in [(u64::MAX, u64::MAX), (u64::MAX, 0), (0, u64::MAX - 1)] {
        for (added_frames, added_segments) in [(1, 1), (1, 4), (2, 0)] {
            let mut submitted = frames;
            let mut delta = segments.wrapping_sub(frames);
            let (mut exp_frames, mut exp_segs) = (frames, segments);
            let expected = catch_unwind(AssertUnwindSafe(|| {
                exp_segs += added_segments;
                exp_frames += added_frames;
            }));
            let actual = catch_unwind(AssertUnwindSafe(|| {
                if added_segments == 0 {
                    driver::count_non_tcp_frames(&mut submitted, &mut delta, added_frames);
                } else {
                    driver::count_tcp_frame(&mut submitted, &mut delta, added_segments);
                }
            }));
            assert_eq!(actual.is_err(), expected.is_err());
            assert_eq!(submitted, exp_frames);
            assert_eq!(submitted.wrapping_add(delta), exp_segs);
        }
    }
}

fn check_slot_queue_invariants(q: &SlotQueue, oracle: &VecDeque<usize>) {
    assert_eq!(q.len(), oracle.len());
    assert_eq!(q.is_empty(), oracle.is_empty());
    let mut listed = Vec::new();
    let mut at = q.head;
    while at != END {
        listed.push(at);
        at = q.next[at];
    }
    assert!(listed.iter().copied().eq(oracle.iter().copied()));
    assert_eq!(q.tail, oracle.back().copied().unwrap_or(END));
    for (slot, &next) in q.next.iter().enumerate() {
        assert_eq!(
            slot == q.tail || next != END,
            oracle.contains(&slot),
            "membership of slot {slot}"
        );
    }
}

#[test]
fn slot_queue_differential_model() {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next_rng = || -> u64 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    let mut empty_q = SlotQueue::new(0).unwrap();
    assert!(empty_q.is_empty() && empty_q.len() == 0 && empty_q.pop().is_none());

    for slots in [1usize, 2, 4, 16, 64] {
        let mut q = SlotQueue::new(slots).unwrap();
        let mut oracle = VecDeque::new();
        check_slot_queue_invariants(&q, &oracle);
        for step in 0..2_000 {
            match next_rng() % 10 {
                0..=5 => {
                    let slot = if !oracle.is_empty() && next_rng().is_multiple_of(4) {
                        oracle[0]
                    } else {
                        (next_rng() as usize) % slots
                    };
                    q.push(slot);
                    if !oracle.contains(&slot) {
                        oracle.push_back(slot);
                    }
                }
                6..=8 => assert_eq!(q.pop(), oracle.pop_front(), "slots={slots} step={step}"),
                _ => {
                    while let Some(expected) = oracle.pop_front() {
                        assert_eq!(q.pop(), Some(expected));
                    }
                    assert_eq!(q.pop(), None);
                }
            }
            check_slot_queue_invariants(&q, &oracle);
        }
        while let Some(expected) = oracle.pop_front() {
            assert_eq!(q.pop(), Some(expected));
        }
        assert_eq!(q.pop(), None);
        check_slot_queue_invariants(&q, &oracle);
    }
}

#[test]
fn slot_queue_partial_drains_requeue_behind_waiting_slots() {
    let mut q = SlotQueue::new(4).unwrap();
    for slot in 0..4 {
        q.push(slot);
    }
    for expected in (0..4).cycle().take(64) {
        for slot in 0..4 {
            q.push(slot);
        }
        assert_eq!(q.len(), 4);
        assert_eq!(q.pop(), Some(expected));
        q.push(expected);
    }
    for slot in 0..4 {
        assert_eq!(q.pop(), Some(slot));
    }
    assert_eq!(q.pop(), None);
}

#[test]
fn core_slots_generation_reuse_and_displacement() {
    let mut pair = ip_pair(false);
    for round in 0..6 {
        let (c, s) = pair.connect_extra();
        let (old_slot, old_gen) = (c.slot(), c.generation());
        assert_eq!(pair.client.conn_id(old_slot), c);
        pair.client.abort(c).unwrap();
        pair.server.abort(s).unwrap();
        for step in 0..200 {
            if pair.client.connections[old_slot].value.is_none()
                && pair.server.connections[s.slot()].value.is_none()
            {
                break;
            }
            pair.step(1_000);
            drain_all_events(&mut pair.client);
            drain_all_events(&mut pair.server);
            assert!(step < 199, "round {round}: slot was not reclaimed");
        }
        assert_eq!(pair.client.core_slots.displaced, 0);
        assert!(matches!(pair.client.connection_info(c), Err(Error::InvalidHandle)));
        assert!(old_gen >= 1);
    }
}

fn prime_empty_reader(net: &mut Network<TestIo>, id: ConnId) {
    let mut buf = [0u8; 32];
    for _ in 0..2 {
        assert!(matches!(
            net.try_read(id, &mut buf),
            Err(Error::WouldBlock(BlockReason::Receive))
        ));
        if net.empty_reader == Some(id) {
            return;
        }
    }
    panic!("empty_reader was not populated for {id:?}");
}

#[test]
fn empty_reader_invalidated_by_shutdown_write_same_clock() {
    let mut pair = ip_pair(false);
    let (_c, s) = pair.connect_extra();
    let mut buf = [0u8; 64];

    prime_empty_reader(&mut pair.server, s);
    assert!(matches!(
        pair.server.try_read(s, &mut buf),
        Err(Error::WouldBlock(BlockReason::Receive))
    ));
    assert_eq!(pair.server.empty_reader, Some(s));

    pair.server.shutdown_write(s).unwrap();
    assert_eq!(pair.server.empty_reader, None);

    prime_empty_reader(&mut pair.server, s);
    let same_now = pair.now;
    pair.server.push_step(s, same_now);
    assert_eq!((pair.server.now(), pair.server.empty_reader), (same_now, None));

    assert!(matches!(
        pair.server.try_read(s, &mut buf),
        Err(Error::WouldBlock(BlockReason::Receive))
    ));
    assert_eq!(pair.server.empty_reader, None);
    assert_eq!(pair.server.connection_info(s).unwrap().state, State::FinWait1);
    assert_eq!(
        pair.server.connections[s.slot()].value.as_ref().unwrap().state,
        State::FinWait1
    );
}

#[test]
fn empty_reader_invalidated_by_close_abort_stop_and_slot_reuse_same_clock() {
    let mut buf = [0u8; 32];

    // (a) close at same clock
    {
        let mut pair = ip_pair(false);
        let (_c, s) = pair.connect_extra();
        prime_empty_reader(&mut pair.server, s);
        pair.server.close(s).unwrap();
        assert_eq!(pair.server.empty_reader, None);
        assert!(matches!(pair.server.try_read(s, &mut buf), Err(Error::InvalidHandle)));
    }

    // (b) abort at same clock + release/reclaim + slot reuse
    {
        let mut pair = ip_pair(false);
        let (c, s) = pair.connect_extra();
        prime_empty_reader(&mut pair.client, c);
        pair.client.abort(c).unwrap();
        assert_eq!(pair.client.empty_reader, None);
        assert!(matches!(pair.client.try_read(c, &mut buf), Err(Error::InvalidHandle)));

        let old_slot = c.slot();
        pair.server.abort(s).unwrap();
        for _ in 0..100 {
            if pair.client.connections[old_slot].value.is_none() {
                break;
            }
            pair.step(1_000);
            drain_all_events(&mut pair.client);
            drain_all_events(&mut pair.server);
        }
        assert!(pair.client.connections[old_slot].value.is_none());
        let (c2, s2) = pair.connect_extra();
        assert_eq!((c2.slot(), c2.generation()), (old_slot, c.generation() + 1));
        assert!(matches!(pair.client.try_read(c, &mut buf), Err(Error::InvalidHandle)));

        pair.server.write_whole(s2, b"reused", WriteOptions::default());
        pair.server.push_step(s2, pair.now);
        pair.client.drive_step(pair.now, BUDGET);
        match pair.client.try_read(c2, &mut buf).unwrap() {
            ReadOutcome::Data { len, .. } => assert_eq!(&buf[..len], b"reused"),
            other => panic!("expected Data on reused slot, got {other:?}"),
        }
    }

    // (c) stop() at same clock
    {
        let mut pair = ip_pair(false);
        let (_c, s) = pair.connect_extra();
        prime_empty_reader(&mut pair.server, s);
        pair.server.stop();
        assert_eq!(pair.server.empty_reader, None);
        assert!(matches!(pair.server.try_read(s, &mut buf), Err(Error::Stopped)));
    }

    // (d) set_receive_buffer and push at same clock
    {
        let mut pair = ip_pair(false);
        let (_c, s) = pair.connect_extra();
        prime_empty_reader(&mut pair.server, s);
        pair.server.set_receive_buffer(s, 32 * 1024).unwrap();
        assert_eq!(pair.server.empty_reader, None);

        prime_empty_reader(&mut pair.server, s);
        pair.server.write_whole(s, b"x", WriteOptions::default());
        pair.server.push_step(s, pair.now);
        assert_eq!(pair.server.empty_reader, None);
    }
}

/// All that a reader gets: the data, and then the end of the stream or an error.
fn read_out(net: &mut Network<TestIo>, id: ConnId) -> (Vec<u8>, core::result::Result<(), String>) {
    let (mut got, mut buf) = (vec![], [0; 700]);
    loop {
        match net.try_read_len(id, &mut buf) {
            Ok(0) => return (got, Ok(())),
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(e) => return (got, Err(format!("{e:?}"))),
        }
    }
}

/// A client in `want` that has not read `data` nor the FIN of the peer. The first half came on the fast path if
/// the client had not closed before. Whatever the client sent since is lost, 500 octets among it.
fn with_the_peers_fin_unread(want: State, data: &[u8]) -> FastPathHarness {
    let mut h = FastPathHarness::new();
    let (c, s, now) = (h.c, h.s, h.now);
    let ours = |h: &mut FastPathHarness, close: bool| {
        h.client.write_whole(c, &[9; 500], WriteOptions::default());
        if close { h.client.shutdown_write(c).unwrap(); }
        h.client.drive_step(now, BUDGET);
        h.to_server.borrow_mut().clear();
    };
    if want == State::Closing { ours(&mut h, true); }
    let (first, last) = data.split_at(data.len() / 2);
    for (part, fin) in [(first, false), (last, true)] {
        h.server.write_whole(s, part, WriteOptions::default());
        if fin { h.server.shutdown_write(s).unwrap(); } else { h.server.push_step(s, now); }
        h.server.drive_step(now, BUDGET);
        h.client.drive_step(now, BUDGET);
        h.to_server.borrow_mut().clear();
    }
    if want != State::Closing { ours(&mut h, want == State::LastAck); }
    assert_eq!(h.client.connection_info(c).unwrap().state, want);
    h
}

/// The peer resets the connection, or never answers again.
fn end_by(h: &mut FastPathHarness, reason: CloseReason) {
    if reason == CloseReason::Reset {
        h.server.abort(h.s).unwrap();
        for _ in 0..4 { h.now += 1; h.server.drive_step(h.now, BUDGET); h.client.drive_step(h.now, BUDGET); }
    } else {
        while h.client.connection_info(h.c).unwrap().state != State::Closed {
            h.now = h.client.next_deadline().unwrap().max(h.now + 1);
            h.client.drive_step(h.now, BUDGET);
            h.to_server.borrow_mut().clear();
        }
    }
    let info = h.client.connection_info(h.c).unwrap();
    assert_eq!((info.state, info.reason), (State::Closed, Some(reason)));
}

/// Once the FIN of the peer is here, a reader gets the data and the end of the stream, whatever ends the
/// connection then. The reason, the event and every write tell of the reset or the timeout.
#[test]
fn after_the_peers_fin_a_reader_gets_the_end_whatever_ends_the_connection() {
    for want in [State::CloseWait, State::Closing, State::LastAck] {
        for reason in [CloseReason::Reset, CloseReason::TimedOut] {
            let data = make_pattern(2_000, 7, 1);
            let mut h = with_the_peers_fin_unread(want, &data);
            let c = h.c;
            end_by(&mut h, reason);
            let events = drain_all_events(&mut h.client);
            assert!(events.contains(&Event::Closed { connection: c, reason: Some(reason) }), "{events:?}");
            assert!(events.contains(&Event::Readable(c)), "{events:?}");
            assert_eq!(read_out(&mut h.client, c), (data, Ok(())), "{want:?}, {reason:?}");
            assert!(matches!(h.client.try_read(c, &mut [0; 8]), Ok(ReadOutcome::Eof)));
            assert!(matches!(h.client.try_read_frames(c, &mut [None]), Ok(ReadFramesOutcome::Eof)));
            assert!(matches!(h.client.try_write(c, b"x", WriteOptions::default()), Err(Error::ConnectionClosed(Some(r))) if r == reason));
        }
    }
}

/// Without the FIN of the peer, or with a gap before it, the stream was cut: a reader gets what is there, and
/// then the error.
#[test]
fn a_stream_that_was_cut_ends_with_an_error() {
    for fin_beyond_a_gap in [false, true] {
        for reason in [CloseReason::Reset, CloseReason::TimedOut] {
            let mut h = FastPathHarness::new();
            let (c, s, data) = (h.c, h.s, make_pattern(3_500, 7, 1));
            h.server.write_whole(s, &data, WriteOptions::default());
            if fin_beyond_a_gap { h.server.shutdown_write(s).unwrap(); } else { h.server.push_step(s, h.now); }
            h.server.drive_step(h.now, BUDGET);
            let there = {
                let mut sent = h.to_client.borrow_mut();
                let last = parse_eth_ipv4_tcp(sent.back().unwrap()).unwrap().1;
                assert_eq!((sent.len(), last & 1 != 0), (3, fin_beyond_a_gap));
                if fin_beyond_a_gap { drop(sent.remove(1)); parse_eth_ipv4_tcp(&sent[0]).unwrap().2.len() } else { data.len() }
            };
            h.client.drive_step(h.now, BUDGET);
            h.client.write_whole(c, &[9; 500], WriteOptions::default());
            h.client.push_step(c, h.now);
            h.to_server.borrow_mut().clear();
            assert_eq!(h.client.connection_info(c).unwrap().state, State::Established);
            end_by(&mut h, reason);
            let error = format!("{:?}", Error::ConnectionClosed(Some(reason)));
            assert_eq!(read_out(&mut h.client, c), (data[..there].to_vec(), Err(error)), "{fin_beyond_a_gap}, {reason:?}");
        }
    }
}

/// An abort of our own may drop what is unread. So it is an error for a reader, also after the peer's FIN.
#[test]
fn an_abort_of_our_own_is_not_the_end_of_the_stream() {
    let data = make_pattern(2_000, 7, 1);
    // By the application, which has no connection to read from any more.
    let mut h = with_the_peers_fin_unread(State::CloseWait, &data);
    h.client.abort(h.c).unwrap();
    assert_eq!(read_out(&mut h.client, h.c), (vec![], Err("InvalidHandle".into())));
    // By the network itself, as when it runs out of memory in a hand-over.
    let mut h = with_the_peers_fin_unread(State::CloseWait, &data);
    let core = h.client.connections[h.c.slot()].value.as_ref().unwrap().core;
    h.client.endpoint.abort(core).unwrap();
    assert_eq!(read_out(&mut h.client, h.c), (data, Err("ConnectionClosed(Some(Aborted))".into())));
}

/// Both applications have closed in order, and the peer has forgotten the connection. It answers a second ACK
/// of its FIN with a reset. Whoever reads only after that still gets the data and the end of the stream, and
/// hears of a normal close.
#[test]
fn a_reset_in_time_wait_is_nothing_to_a_late_reader() {
    for repeated in ["nothing", "the FIN", "its ACK"] {
        let mut h = FastPathHarness::new();
        let (c, s, data) = (h.c, h.s, make_pattern(2_000, 7, 1));
        h.client.shutdown_write(c).unwrap();
        for _ in 0..4 { h.step(1_000); }
        h.server.write_whole(s, &data, WriteOptions::default());
        h.server.shutdown_write(s).unwrap();
        h.server.drive_step(h.now, BUDGET);
        let fin = h.to_client.borrow().back().unwrap().clone();
        h.client.drive_step(h.now, BUDGET);
        if repeated == "the FIN" {
            h.to_client.borrow_mut().push_back(fin);
            h.now += 1;
            h.client.drive_step(h.now, BUDGET);
        }
        let ack = h.to_server.borrow().back().unwrap().clone();
        if repeated == "its ACK" { h.to_server.borrow_mut().push_back(ack); }
        assert_eq!(h.client.connection_info(c).unwrap().state, State::TimeWait);
        h.server.drive_step(h.now, BUDGET);
        let resets = h.to_client.borrow().iter().filter(|f| parse_eth_ipv4_tcp(f).unwrap().1 & 4 != 0).count();
        assert_eq!((h.server.connection_info(s).unwrap().reason, resets), (Some(CloseReason::Normal), usize::from(repeated != "nothing")));
        h.client.drive_step(h.now, BUDGET);
        let info = h.client.connection_info(c).unwrap();
        assert_eq!((info.state, info.reason), (if resets == 0 { State::TimeWait } else { State::Closed }, Some(CloseReason::Normal)));
        assert!(drain_all_events(&mut h.client).contains(&Event::Closed { connection: c, reason: Some(CloseReason::Normal) }));
        assert_eq!(read_out(&mut h.client, c), (data, Ok(())), "repeated: {repeated}");
    }
}

#[test]
fn empty_reader_invalidated_by_same_clock_peer_data_fin_and_rst() {
    let mut buf = [0u8; 64];

    // (a) Peer data at SAME clock
    {
        let mut pair = ip_pair(false);
        let (c, s) = pair.connect_extra();
        pair.client.write_whole(c, b"first", WriteOptions::default());
        pair.client.push_step(c, pair.now);
        pair.server.drive_step(pair.now, BUDGET);
        match pair.server.try_read(s, &mut buf).unwrap() {
            ReadOutcome::Data { len, .. } => assert_eq!(&buf[..len], b"first"),
            other => panic!("expected first chunk, got {other:?}"),
        }
        assert_eq!(pair.server.empty_reader, Some(s));

        let same_now = pair.now;
        pair.client.write_whole(c, b"second", WriteOptions::default());
        pair.client.push_step(c, same_now);
        pair.server.drive_step(same_now, BUDGET);
        assert_eq!((pair.server.now(), pair.server.empty_reader), (same_now, None));
        match pair.server.try_read(s, &mut buf).unwrap() {
            ReadOutcome::Data { len, .. } => assert_eq!(&buf[..len], b"second"),
            other => panic!("expected second chunk, got {other:?}"),
        }
    }

    // (b) Peer FIN at SAME clock -> immediate Eof
    {
        let mut pair = ip_pair(false);
        let (c, s) = pair.connect_extra();
        prime_empty_reader(&mut pair.server, s);
        let same_now = pair.now;
        pair.client.shutdown_write(c).unwrap();
        pair.client.push_step(c, same_now);
        pair.server.drive_step(same_now, BUDGET);
        assert_eq!((pair.server.now(), pair.server.empty_reader), (same_now, None));
        assert_eq!(pair.server.try_read(s, &mut buf).unwrap(), ReadOutcome::Eof);
    }

    // (c) Peer RST at SAME clock -> immediate ConnectionClosed(Reset)
    {
        let mut pair = ip_pair(false);
        let (c, s) = pair.connect_extra();
        prime_empty_reader(&mut pair.server, s);
        let same_now = pair.now;
        pair.client.abort(c).unwrap();
        pair.client.drive_step(same_now, BUDGET);
        pair.server.drive_step(same_now, BUDGET);
        assert_eq!((pair.server.now(), pair.server.empty_reader), (same_now, None));
        assert!(matches!(
            pair.server.try_read(s, &mut buf),
            Err(Error::ConnectionClosed(Some(CloseReason::Reset)))
        ));
    }
}

#[test]
fn core_writable_observation_preserves_queued_native_readable() {
    let mut pair = ip_pair(false);
    let (_, id) = pair.connect_extra();
    let net = &mut pair.server;
    assert!(net.ready.is_empty() && !net.endpoint.has_events());

    let c = net.conn_mut(id).unwrap();
    assert!(c.read_waiting && c.pending_events == 0);
    let core = c.core;
    c.pending_events |= READABLE;
    net.ready.push(id.slot());

    net.endpoint.set_send_buffer(core, 8192).unwrap();
    assert_eq!(net.endpoint.stream_state(core).unwrap().readable_bytes(), 0);
    assert!(net.endpoint.has_events());
    net.collect_core_events();
    assert!(!net.endpoint.has_events());

    assert_eq!(net.drain_events(&mut []), DrainReport { written: 0, more: true });
    assert_eq!(net.ready.head, id.slot());
    let mut out = [Event::NetworkStopped];
    let report = net.drain_events(&mut out);
    assert_eq!(&out[..report.written], &[Event::Readable(id)]);
    assert!(!report.more && !net.conn(id).unwrap().read_waiting);
    assert_eq!(net.drain_events(&mut out), DrainReport::default());
}

#[test]
fn closed_event_uses_reason_refreshed_in_the_same_state() {
    let mut pair = ip_pair(false);
    let id = pair.client.connect(pair.peer_addr).unwrap();
    let c = pair.client.conn_mut(id).unwrap();
    let open = Seen { state: State::Established, reason: None, unread: false };
    c.refresh(open, false);
    let closed = Seen { state: State::Closed, ..open };
    c.refresh(closed, false);
    let reset = Seen { reason: Some(CloseReason::Reset), ..closed };
    c.refresh(reset, false);
    assert_eq!(pair.client.next_connection_event(id.slot(), |_, id| id), Some(Event::Connected(id)));
    assert_eq!(
        pair.client.next_connection_event(id.slot(), |_, id| id),
        Some(Event::Closed { connection: id, reason: reset.reason })
    );
    pair.client.conn_mut(id).unwrap().refresh(reset, false);
    assert_eq!(pair.client.next_connection_event(id.slot(), |_, id| id), Some(Event::Readable(id)));
    assert_eq!(pair.client.next_connection_event(id.slot(), |_, id| id), None);
}

#[test]
fn events_idle_reader_skip_armed_writer_and_close_reasons() {
    let mut pair = ip_pair(false);
    let (c, s) = pair.connect_extra();
    let mut buf = [0u8; 128];
    let mut single = [Event::NetworkStopped; 1];

    // (a) Empty drain_events fast path
    assert_eq!(pair.client.drain_events(&mut single), DrainReport::default());

    // (b) Idle-reader ready-queue skip
    assert!(matches!(
        pair.client.try_read(c, &mut buf),
        Err(Error::WouldBlock(BlockReason::Receive))
    ));
    pair.client.write_whole(c, b"hello", WriteOptions::default());
    pair.step(1_000);
    assert!(drain_all_events(&mut pair.server).contains(&Event::Readable(s)));
    assert_eq!(read_all_len(&mut pair.server, s), b"hello");

    let now = pair.tick(1_000);
    let drive_rep = pair.client.drive(now, BUDGET).unwrap();
    assert!(!drive_rep.events_pending && pair.client.ready.is_empty());
    assert_eq!(pair.client.drain_events(&mut single), DrainReport::default());

    // (c) Armed writer wakeup
    let chunk = [0xABu8; 512];
    loop {
        match pair.client.try_write(c, &chunk, WriteOptions::default()) {
            Ok(_) => {}
            Err(Error::WouldBlock(BlockReason::SendBuffer)) => break,
            Err(e) => panic!("unexpected write error: {e:?}"),
        }
    }
    let mut got_writable = false;
    for _ in 0..30 {
        pair.step(1_000);
        let _ = read_all_len(&mut pair.server, s);
        drain_all_events(&mut pair.server);
        if drain_all_events(&mut pair.client).contains(&Event::Writable(c)) {
            got_writable = true;
            break;
        }
    }
    assert!(got_writable, "armed writer did not receive Event::Writable");

    // (d) CloseWait via peer FIN
    assert!(matches!(
        pair.server.try_read(s, &mut buf),
        Err(Error::WouldBlock(BlockReason::Receive))
    ));
    pair.client.shutdown_write(c).unwrap();
    pair.step(1_000);
    assert_eq!(drain_all_events(&mut pair.server), vec![Event::Readable(s)]);
    assert_eq!(pair.server.connection_info(s).unwrap().state, State::CloseWait);
    assert_eq!(pair.server.try_read(s, &mut buf).unwrap(), ReadOutcome::Eof);

    // (e) Peer RST -> Closed(Reset), drained one event at a time
    let (c2, s2) = pair.connect_extra();
    pair.client.abort(c2).unwrap();
    pair.step(1_000);
    let mut server_closed = Vec::new();
    loop {
        let rep = pair.server.drain_events(&mut single);
        if rep.written == 1 {
            server_closed.push(single[0]);
        }
        if !rep.more {
            break;
        }
    }
    assert!(server_closed.contains(&Event::Closed {
        connection: s2,
        reason: Some(CloseReason::Reset),
    }));
    assert_eq!(pair.server.connection_info(s2).unwrap().reason, Some(CloseReason::Reset));

    // (f) Normal close -> Closed(Normal)
    let (c3, s3) = pair.connect_extra();
    pair.client.shutdown_write(c3).unwrap();
    pair.step(1_000);
    drain_all_events(&mut pair.server);
    pair.server.shutdown_write(s3).unwrap();
    for _ in 0..10 {
        pair.step(1_000);
        if let Some(Event::Closed { connection, reason }) = drain_all_events(&mut pair.server)
            .into_iter()
            .find(|e| matches!(e, Event::Closed { .. }))
        {
            assert_eq!((connection, reason), (s3, Some(CloseReason::Normal)));
            return;
        }
    }
    panic!("server did not reach Closed(Normal)");
}

fn run_burst_workload(pair: &mut FastPathHarness) -> (Vec<u8>, Vec<u8>, Counters, Counters) {
    let (c, s) = pair.connect_extra();
    let (mut c_sent, mut s_recv, mut s_sent, mut c_recv) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());

    for i in 0..12u8 {
        let msg_c: Vec<u8> = (0..(40 + usize::from(i) * 17))
            .map(|k| i.wrapping_mul(31).wrapping_add(k as u8))
            .collect();
        let msg_s: Vec<u8> = (0..(25 + usize::from(i) * 19))
            .map(|k| i.wrapping_mul(17).wrapping_add(k as u8).wrapping_add(7))
            .collect();
        let wr_c = pair.client.try_write(c, &msg_c, WriteOptions::default()).unwrap();
        c_sent.extend_from_slice(&msg_c[..wr_c.accepted]);
        if i % 2 == 0 {
            pair.client.push_step(c, pair.now);
        }
        let wr_s = pair.server.try_write(s, &msg_s, WriteOptions::default()).unwrap();
        s_sent.extend_from_slice(&msg_s[..wr_s.accepted]);
        if i % 2 == 1 {
            pair.server.push_step(s, pair.now);
        }
        pair.step(1_000);
        pair.step(1_000);
        s_recv.extend_from_slice(&read_all_len(&mut pair.server, s));
        c_recv.extend_from_slice(&read_all_len(&mut pair.client, c));
        drain_all_events(&mut pair.client);
        drain_all_events(&mut pair.server);
    }
    for _ in 0..6 {
        pair.step(1_000);
        s_recv.extend_from_slice(&read_all_len(&mut pair.server, s));
        c_recv.extend_from_slice(&read_all_len(&mut pair.client, c));
        drain_all_events(&mut pair.client);
        drain_all_events(&mut pair.server);
    }
    assert_eq!((&s_recv, &c_recv), (&c_sent, &s_sent));

    let now = pair.tick(1_000);
    let quiet_c = pair.client.drive(now, BUDGET).unwrap();
    let quiet_s = pair.server.drive(now, BUDGET).unwrap();
    assert_eq!((quiet_c.transmitted, quiet_s.transmitted), (0, 0));
    assert!(!quiet_c.more_work && !quiet_s.more_work);
    (s_recv, c_recv, pair.client.stack_counters(), pair.server.stack_counters())
}

#[test]
fn ingress_plain_tcp_fast_and_option_paths_deliver_streams() {
    for mut pair in [
        eth_pair(false, false, false),
        eth_pair(false, false, true),
        ip_pair(false),
        ip_pair(true),
        eth_pair(true, false, false),
    ] {
        let (_, _, cc, sc) = run_burst_workload(&mut pair);
        assert_eq!((cc.discarded, sc.discarded), (0, 0));
    }
}

#[test]
fn ingress_ethernet_fast_path_preserves_drop_reasons() {
    let mut pair = eth_pair(false, false, false);
    pair.server.set_drop_feed(16).unwrap();
    let (_c, _s) = pair.connect_extra();

    let make_eth_v4 = |dst_mac: [u8; 6], bogus_csum: bool| {
        let mut f = vec![0u8; if bogus_csum { 54 } else { 60 }];
        f[..6].copy_from_slice(&dst_mac);
        f[6..12].copy_from_slice(&CLIENT_MAC);
        f[12..14].copy_from_slice(&ntcp_ethernet::ETHERTYPE_IPV4.to_be_bytes());
        f[14] = 0x45;
        f[16..18].copy_from_slice(&40u16.to_be_bytes());
        f[23] = 6;
        f[26..30].copy_from_slice(&[10, 99, 0, 1]);
        f[30..34].copy_from_slice(&[10, 99, 0, 2]);
        let csum = if bogus_csum { 0xdead } else { ones_complement_checksum(&f[14..34]) };
        f[24..26].copy_from_slice(&csum.to_be_bytes());
        f
    };
    pair.to_server
        .borrow_mut()
        .push_back(make_eth_v4([0x02, 0xde, 0xad, 0xbe, 0xef, 0x00], false));
    pair.to_server
        .borrow_mut()
        .push_back(make_eth_v4(SERVER_MAC, true));

    let now = pair.tick(1_000);
    assert_eq!(pair.server.drive(now, BUDGET).unwrap().discarded, 2);
    let mut reasons = Vec::new();
    pair.server.drain_drop_events(|ev| reasons.push(ev.reason));
    assert_eq!(reasons, vec![ntcp::DropReason::OtherHost, ntcp::DropReason::IpCsum]);
}

#[test]
fn egress_offer_fresh_blocked_retry_and_arp_resolution() {
    let mut pair = eth_pair(false, false, false);
    let (c, s) = pair.connect_extra();
    let payload = b"blocked-offer-fresh-retry-payload-0123456789";
    pair.client.write_whole(c, payload, WriteOptions::default());

    pair.client_stats.tx_blocked.set(true);
    let push_rep = pair.client.push(c, pair.now).unwrap();
    assert_eq!((push_rep.transmitted, push_rep.tx_blocked, pair.client.tx_pending), (0, true, 1));
    assert!(pair.client.stack_counters().backend_backpressure >= 1);

    let now = pair.tick(1_000);
    let blocked_drive = pair.client.drive(now, BUDGET).unwrap();
    assert_eq!((blocked_drive.transmitted, blocked_drive.tx_blocked, pair.client.tx_pending), (0, true, 1));

    pair.client_stats.tx_blocked.set(false);
    pair.step(1_000);
    assert_eq!(pair.client.tx_pending, 0);
    assert_eq!(read_all_len(&mut pair.server, s), payload);

    let mut arp_pair = eth_pair(false, true, false);
    let (ac, asrv) = arp_pair.connect_extra();
    let msg = b"arp-resolved-offer-fresh";
    arp_pair.client.write_whole(ac, msg, WriteOptions::default());
    arp_pair.client.push_step(ac, arp_pair.now);
    arp_pair.step(1_000);
    assert_eq!(read_all_len(&mut arp_pair.server, asrv), msg);
}

#[test]
fn drive_receive_error_restores_lazy_scratch() {
    let mut pair = ip_pair(false);
    let (orig_rx, orig_done) = (pair.server.rx.len(), pair.server.completed.len());
    assert!(orig_rx > 0 && orig_done > 0);
    let (_c, _s) = pair.connect_extra();
    pair.to_server.borrow_mut().push_back(vec![0u8; 20]);
    pair.server_stats.fail_after_receives.set(Some(1));
    let now = pair.tick(1_000);
    assert!(matches!(pair.server.drive(now, BUDGET), Err(Error::Backend(_))));
    assert_eq!((pair.server.rx.len(), pair.server.completed.len()), (orig_rx, orig_done));
}

#[test]
fn tso_enabled_network_uses_offer_fresh_for_single_segment_and_tso_for_multi_segment() {
    let build_tso_pair = || {
        let h = FastPathHarness::builder()
            .port(9100)
            .burst(false)
            .client_tso(Some(tso_caps(1500, true)))
            .connect(false)
            .build();
        assert!(h.client.segmentation.is_some());
        h
    };
    let read_expected = |pair: &mut FastPathHarness, s: ConnId, expected: usize| {
        let mut out = Vec::new();
        for _ in 0..32 {
            pair.step(1_000);
            out.extend_from_slice(&read_all_len(&mut pair.server, s));
            if out.len() >= expected {
                break;
            }
        }
        out
    };

    // (a) <= 1 wire MSS stays scalar via offer_fresh; multi-MSS uses TSO.
    {
        let mut pair = build_tso_pair();
        let (c, s) = pair.connect_extra();
        pair.client.set_nodelay(c, true).unwrap();

        for data in [&[0x41u8; 64][..], &[0x42u8; 1448][..]] {
            let before_s = pair.client_stats.scalar_transmits.get();
            let before_a = pair.client_stats.tso_calls.get();
            pair.client.write_whole(c, data, WriteOptions::default());
            assert_eq!(pair.client.push(c, pair.now).unwrap().transmitted, 1);
            assert_eq!(pair.client_stats.scalar_transmits.get(), before_s + 1);
            assert_eq!(pair.client_stats.tso_calls.get(), before_a);
            assert_eq!(pair.client.stack_counters().segmented, 0);
            assert_eq!(read_expected(&mut pair, s, data.len()), data);
        }

        let bulk: Vec<u8> = (0..6144).map(|i| (i % 251) as u8).collect();
        pair.client.write_whole(c, &bulk, WriteOptions::default());
        assert!(pair.client.push(c, pair.now).unwrap().transmitted >= 2);
        assert!(pair.client_stats.tso_calls.get() >= 1 && pair.client.stack_counters().segmented >= 1);
        assert_eq!(read_expected(&mut pair, s, bulk.len()), bulk);

        let (seg_after, agg_after) =
            (pair.client.stack_counters().segmented, pair.client_stats.tso_calls.get());
        let rpc2 = [0x43u8; 128];
        pair.client.write_whole(c, &rpc2, WriteOptions::default());
        assert_eq!(pair.client.push(c, pair.now).unwrap().transmitted, 1);
        assert_eq!(
            (pair.client_stats.tso_calls.get(), pair.client.stack_counters().segmented),
            (agg_after, seg_after)
        );
        assert_eq!(read_expected(&mut pair, s, rpc2.len()), rpc2);
    }

    // (b) Blocked-TX proof: small write captures scalar offer_fresh, multi-MSS captures TransmitGroup.
    {
        let mut pair = build_tso_pair();
        let (c, s) = pair.connect_extra();
        pair.client.set_nodelay(c, true).unwrap();

        let small = b"blocked-small-under-tso";
        pair.client.write_whole(c, small, WriteOptions::default());
        pair.client_stats.tx_blocked.set(true);
        let rep = pair.client.push(c, pair.now).unwrap();
        assert_eq!((rep.transmitted, rep.tx_blocked), (0, true));
        let pending = pair.client.tx.iter().find_map(|sl| sl.pending.as_ref()).unwrap();
        assert!(pending.is_scalar() && pending.has_context() && !pending.has_group());
        pair.client_stats.tx_blocked.set(false);
        assert_eq!(read_expected(&mut pair, s, small.len()), small);
        assert_eq!(pair.client_stats.tso_calls.get(), 0);

        let large: Vec<u8> = (0..4096).map(|i| (i % 199) as u8).collect();
        pair.client.write_whole(c, &large, WriteOptions::default());
        pair.client_stats.tx_blocked.set(true);
        let rep = pair.client.push(c, pair.now).unwrap();
        assert_eq!((rep.transmitted, rep.tx_blocked), (0, true));
        let pending = pair.client.tx.iter().find_map(|sl| sl.pending.as_ref()).unwrap();
        assert!(!pending.is_scalar() && pending.has_group());
        pair.client_stats.tx_blocked.set(false);
        assert_eq!(read_expected(&mut pair, s, large.len()), large);
        assert!(pair.client_stats.tso_calls.get() >= 1 && pair.client.stack_counters().segmented >= 1);
    }
}

/// A writer refused on the fast path still waits when a loss hands its connection to the cold
/// path, and the ACK that repairs the loss puts the connection back on the fast path. A reply
/// written before `Writable` is drained takes the room again: the fast ACKs of that reply owe the
/// writer its event as if it had never left.
#[test]
fn writer_waiting_across_the_cold_path_is_woken_by_fast_acks() {
    let mut h = FastPathHarness::builder().build_with(
        |cfg| cfg.tcp.connection.receive_capacity = 262_144,
        |cfg| {
            cfg.tcp.connection.send_capacity = 65_536;
            cfg.tcp.connection.send_capacity_max = 0;
        },
    );
    h.client.set_nodelay(h.c, true).unwrap();
    h.server.set_nodelay(h.s, true).unwrap();
    h.graduate_adaptive_ack();
    h.warm_cwnd(100_000, false);
    drain_all_events(&mut h.server);
    let block = [7u8; 65_536];
    let mut out = [Event::NetworkStopped; 4];

    // The full buffer cuts the write short, and its first segment is lost.
    assert!(h.server.try_write(h.s, &block, WriteOptions::default()).unwrap().accepted < block.len());
    let now = h.tick(10);
    h.server.drive_step(now, BUDGET);
    h.to_client.borrow_mut().pop_front().unwrap();
    h.step(500);
    assert!(!h.server_fast_ok());

    // The repair is acknowledged together with a request, which is drained first.
    h.client.write_whole(h.c, b"request", WriteOptions::default());
    h.step(500);
    let report = h.server.drain_events(&mut out);
    assert_eq!((&out[..report.written], report.more), (&[Event::Readable(h.s)][..], true));
    assert_eq!(h.read_server_str(), b"request");
    assert_eq!(h.server.try_write(h.s, &block[..48_000], WriteOptions::default()).unwrap().accepted, 48_000);
    assert!(h.server_fast_ok());
    assert_eq!(drain_all_events(&mut h.server), []);

    let mut woken = false;
    for _ in 0..40 {
        h.step(500);
        h.read_client_str();
        woken |= drain_all_events(&mut h.server).contains(&Event::Writable(h.s));
    }
    assert_eq!(h.server.transport_info(h.s).unwrap().send_used, 0);
    assert!(h.server_fast_ok() && woken, "the empty send buffer never woke its writer");
}

/// A full buffer cuts a write short, and the retry of its tail finds that cwnd has outgrown the
/// buffer and grows it. The growth gives the waiting writer room, so its event is due at once, not
/// with the next ACK.
#[test]
fn send_buffer_growth_in_a_write_wakes_the_waiting_writer() {
    let mut h = FastPathHarness::builder().build_with(
        |cfg| {
            cfg.tcp.connection.receive_capacity = 1 << 20;
            cfg.tcp.connection.receive_capacity_max = 1 << 20;
        },
        |cfg| {
            cfg.tcp.connection.send_capacity = 65_536;
            cfg.tcp.connection.send_capacity_max = 1 << 20;
        },
    );
    h.client.set_nodelay(h.c, true).unwrap();
    h.server.set_nodelay(h.s, true).unwrap();
    h.graduate_adaptive_ack();
    let block = [7u8; 100_000];

    // Writes the buffer takes whole raise cwnd past it: only a writer that waits has it grown.
    let space = h.server.transport_info(h.s).unwrap().send_space;
    for _ in 0..12 {
        assert_eq!(h.server.try_write(h.s, &block[..65_000], WriteOptions::default()).unwrap().accepted, 65_000);
        for _ in 0..12 {
            let now = h.tick(200);
            h.client.drive_step(now, FEW_FRAMES);
            h.server.drive_step(now, BUDGET);
            h.read_client_str();
        }
    }
    let info = h.server.transport_info(h.s).unwrap();
    assert!(info.send_space == space && info.cwnd as usize > space && info.send_used == 0);
    assert_eq!(drain_all_events(&mut h.server), []);

    assert_eq!(h.server.try_write(h.s, &block, WriteOptions::default()).unwrap().accepted, space);
    let tail = &block[space..];
    assert_eq!(h.server.try_write(h.s, tail, WriteOptions::default()).unwrap().accepted, tail.len());
    let info = h.server.transport_info(h.s).unwrap();
    assert!(h.server_fast_ok() && info.send_used == block.len() && info.send_space > 2 * block.len());
    assert_eq!(drain_all_events(&mut h.server), [Event::Writable(h.s)]);
}

/// Buffer memory grants a write a part of the storage that it needs, in whole chunks and ledgers. The write takes all
/// that this storage holds, as no event would tell its writer of room left over. It takes no more than the send buffer.
#[test]
fn write_cut_short_by_memory_fills_the_storage_it_was_granted() {
    let block = make_pattern(200_000, 7, 1);
    // An auto-tuned connection lowers its send buffer to what it takes, but not below the room in an open chunk.
    for (what, buffer, most, opened, shared) in [
        ("fixed buffer", 262_144, 0, false, false),
        ("buffer full before the storage", 100_000, 0, false, false),
        ("auto-tuned", 262_144, 1 << 22, true, false),
        ("shared data", 100_000, 0, false, true),
    ] {
        let mut cut = 0;
        for spare in (if shared { 512..=16_384 } else { 4_096..=163_840 }).step_by(if shared { 512 } else { 4_096 }) {
            let mut h = FastPathHarness::builder().burst(false).server_chunks(65_536, 64).build_with(
                |cfg| cfg.tcp.connection.receive_capacity = 262_144,
                |cfg| (cfg.tcp.connection.send_capacity, cfg.tcp.connection.send_capacity_max) = (buffer, most),
            );
            if opened {
                let (_, other) = h.connect_extra();
                h.server.write_whole(other, b"opens a chunk", WriteOptions::default());
            }
            // One shared segment is queued, so the budget governs all further growth.
            assert_eq!(h.server.try_write_shared(h.s, &mut Payload::from_vec(vec![1])).unwrap().accepted, 1);
            drain_all_events(&mut h.server);
            let high = h.server.endpoint.buffer_bytes() + spare;
            h.server.endpoint.share_buffer_memory(&tight_buffer_memory(h.server.endpoint.reserve_bytes(), high - 1, high, high), 0).unwrap();
            let write = |h: &mut FastPathHarness, data: &[u8]| {
                if !shared { return h.server.try_write(h.s, data, WriteOptions::default()); }
                h.server.try_write_shared(h.s, &mut Payload::from_vec(data.to_vec()))
            };
            let info = h.server.transport_info(h.s).unwrap();
            let wanted = block.len().min(info.send_space - info.send_used);
            let taken = write(&mut h, &block).map_or(0, |receipt| receipt.accepted);
            let (charged, case) = (h.server.endpoint.buffer_bytes(), format!("{what}, {spare} to spare: {taken} taken"));
            assert!(taken <= wanted && charged <= high, "{case}");
            assert_eq!(h.server.endpoint.memory_throttled_writes(), u64::from(taken < wanted), "{case}");
            cut += usize::from(taken != 0 && taken < wanted);
            let rest = write(&mut h, &block[taken..]);
            // New memory is no room left over: a ledger that the first write outgrew is free again.
            assert!(
                matches!(rest, Err(Error::WouldBlock(BlockReason::SendBuffer))) || h.server.endpoint.buffer_bytes() > charged,
                "{case}, then {rest:?}"
            );
            assert_eq!(drain_all_events(&mut h.server), [], "{case}");
            // A writer that got something hears of the room that acknowledgments make, whether memory was short or only its
            // send buffer. For one of shared data that memory cut short the stack asks whether a chunk fits, too: left out.
            if taken == 0 || rest.is_ok() || shared && taken < wanted { continue; }
            let told = (0..20).any(|_| {
                h.step(100);
                h.read_client_str();
                drain_all_events(&mut h.server).contains(&Event::Writable(h.s))
            });
            assert!(told, "{case}, and its writer is never told");
        }
        assert!(cut > 4, "{what}: memory cut {cut} writes");
    }
}

/// A burst is out, in TSO groups or in jumbo segments, when a delayed ACK the device refuses takes
/// its connection off the fast path, and the next reply, one small segment, brings it back together
/// with the burst. The reply is then the newer flight, and when the burst is lost both must still
/// reach the cold path, oldest first, for repair.
#[test]
fn small_reply_that_regraduates_a_burst_leaves_it_repairable() {
    for (mtu, tso, write_turn) in [
        (1_500, Some(dpdk_tso_caps()), false),
        (1_500, Some(dpdk_tso_caps()), true),
        (9_000, None, false),
        (9_000, None, true),
    ] {
        let mut h = FastPathHarness::builder().mtu(mtu).server_tso(tso).server_chunks(65_536, 256).build_with(
            |cfg| cfg.tcp.connection.receive_capacity = 262_144,
            |cfg| {
                cfg.tcp.connection.send_capacity = 262_144;
                cfg.tcp.connection.send_capacity_max = 0;
                // Due well before the burst's tail probe.
                (cfg.tcp.connection.adaptive_ack, cfg.tcp.connection.delayed_ack_us) = (false, 10_000);
            },
        );
        h.client.set_nodelay(h.c, true).unwrap();
        h.server.set_nodelay(h.s, true).unwrap();
        h.graduate_adaptive_ack();
        h.warm_cwnd(100_000, false);
        drain_all_events(&mut h.server);
        let (burst, reply) = (make_pattern(40_000, 7, 1), make_pattern(200, 3, 5));
        assert_eq!(h.server.try_write(h.s, &burst, WriteOptions::default()).unwrap().accepted, burst.len());
        h.server.push_step(h.s, h.now);
        assert_eq!(h.server.stack_counters().segmented != 0, tso.is_some());
        h.to_client.borrow_mut().clear();

        let now = h.tick(20);
        h.client.write_turn(h.c, b"request", true, || now).unwrap();
        h.server.drive_step(now, BUDGET);
        assert_eq!(h.read_server_str(), b"request");
        h.server_stats.fast_path_tx_block_remaining.set(1);
        for _ in 0..1_000 {
            if !h.server_fast_ok() { break; }
            let now = h.tick(100);
            h.server.drive_step(now, BUDGET);
        }
        assert!(!h.server_fast_ok() && h.server.transport_info(h.s).unwrap().total_retrans == 0);

        let now = h.now;
        if write_turn {
            assert_eq!(h.server.write_turn(h.s, &reply, true, || now).unwrap().0, reply.len());
        } else {
            assert_eq!(h.server.try_write(h.s, &reply, WriteOptions::default()).unwrap().accepted, reply.len());
            h.server.push_step(h.s, now);
        }
        assert!(h.server_fast_ok());
        let mut got = Vec::new();
        for _ in 0..400 {
            h.step(5_000);
            got.extend_from_slice(&h.read_client_str());
        }
        assert_eq!(got.len(), burst.len() + reply.len(), "mtu={mtu} write_turn={write_turn}: the lost burst was not repaired");
        assert!(got == [burst, reply].concat());
    }
}

/// The handoff of a lost flight to the cold path waits for buffer memory. A write refused in that
/// time, or cut short before it, waits as at any full buffer: no event while the handoff is out,
/// and `Writable` once it is through.
#[test]
fn writer_waiting_on_a_blocked_handoff_is_woken_when_it_is_through() {
    for waits_before in [false, true] {
        let mut h = FastPathHarness::builder().connect(false).port(7040).build_with(
            |cfg| cfg.tcp.connection.receive_capacity = 262_144,
            |cfg| {
                cfg.tcp.connection.adaptive_ack = false;
                cfg.tcp.connection.send_capacity = 8_192;
                cfg.tcp.connection.send_capacity_max = 0;
            },
        );
        let pairs = h.connect_n(1, false);
        let (c, s) = pairs[0];
        h.graduate_zero_cold_tx(&pairs);
        drain_all_events(&mut h.server);
        let core_slot = h.server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;

        let block = [7u8; 16_384];
        let offered = if waits_before { &block[..] } else { &block[..1_000] };
        let sent = h.server.try_write(s, offered, WriteOptions::default()).unwrap().accepted;
        assert_eq!(sent < offered.len(), waits_before);
        h.server.push_step(s, h.now);
        h.to_client.borrow_mut().clear();
        let base = h.server.endpoint.buffer_bytes();
        let shared = tight_buffer_memory(h.server.endpoint.reserve_bytes(), base + 512, base + 1_024, base + 2_048);
        h.server.endpoint.share_buffer_memory(&shared, 0).unwrap();
        for _ in 0..400 {
            if h.server.is_fast_path_handoff_pending(core_slot) { break; }
            let now = h.tick(1_000);
            h.server.drive_step(now, BUDGET);
        }
        assert!(h.server.is_fast_path_handoff_pending(core_slot));

        assert!(matches!(
            h.server.try_write(s, b"more", WriteOptions::default()),
            Err(Error::WouldBlock(BlockReason::SendBuffer))
        ));
        assert_eq!(drain_all_events(&mut h.server), [], "waits_before={waits_before}: nothing to write into yet");

        h.server.endpoint.leave_buffer_memory();
        let (mut got, mut woken) = (0, false);
        for _ in 0..400 {
            h.step(5_000);
            got += read_all_len(&mut h.client, c).len();
            woken |= drain_all_events(&mut h.server).contains(&Event::Writable(s));
        }
        assert_eq!(got, sent);
        assert!(woken, "waits_before={waits_before}: the refused writer was never woken");
    }
}

/// What each way to write answers.
fn write_answers(net: &mut Network<TestIo>, id: ConnId) -> Vec<String> {
    let now = net.now;
    let slices = [std::io::IoSlice::new(b"la"), std::io::IoSlice::new(b"te")];
    vec![
        format!("{:?}", net.try_write(id, b"late", WriteOptions::default())),
        format!("{:?}", net.write_turn(id, b"late", true, || now)),
        format!("{:?}", net.write_turn(id, &[0; 4_000], true, || now)),
        format!("{:?}", net.write_turn_vectored(id, &slices, true, || now)),
        format!("{:?}", net.try_write_vectored(id, &slices)),
        format!("{:?}", net.try_write_shared(id, &mut Payload::from_vec(b"late".to_vec()))),
    ]
}

/// A shutdown while memory pressure keeps the connection from the cold path takes effect for the
/// caller at once and for the peer after all that was written before it.
#[test]
fn shutdown_write_waits_for_a_blocked_handoff() {
    let refused = {
        let mut h = FastPathHarness::builder().build();
        h.server.shutdown_write(h.s).unwrap();
        write_answers(&mut h.server, h.s)
    };
    assert!(refused.iter().all(|r| r.starts_with("Err")), "{refused:?}");

    for (then, waits) in [
        ("drive", true),
        ("shut down again", true),
        ("push", true),
        ("push", false),
        ("close", true),
        ("abort", true),
    ] {
        let mut h = FastPathHarness::builder().connect(false).port(7040).build_with(
            |_| {},
            |cfg| cfg.tcp.connection.adaptive_ack = false,
        );
        let pairs = h.connect_n(1, false);
        let (c, s) = pairs[0];
        h.graduate_zero_cold_tx(&pairs);
        let core_slot = h.server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        let now = h.now;
        assert_eq!(h.server.write_turn(s, &[7; 1_000], true, || now).unwrap().0, 1_000);
        let base = h.server.endpoint.buffer_bytes();
        let shared = tight_buffer_memory(h.server.endpoint.reserve_bytes(), base + 512, base + 1_024, base + 2_048);
        h.server.endpoint.share_buffer_memory(&shared, 0).unwrap();
        assert!(matches!(h.server.set_nodelay(s, true), Err(Error::NoMemory)));
        assert!(h.server.is_fast_path_handoff_pending(core_slot));
        if waits {
            // This writer would be woken once the handoff is through.
            let refused = h.server.try_write(s, b"late", WriteOptions::default());
            assert!(matches!(refused, Err(Error::WouldBlock(BlockReason::SendBuffer))));
        }
        drain_all_events(&mut h.server);

        h.server.shutdown_write(s).unwrap();
        assert_eq!(write_answers(&mut h.server, s), refused, "{then}");
        // `readiness` leaves a waiting writer too. Without one, and without time for a timeout, the
        // connection is fit for the fast path again after "push".
        assert!(!waits || !h.server.readiness(s).unwrap().writable);
        for _ in 0..if then == "push" { 0 } else { 5 } {
            let now = h.tick(1_000);
            assert!(!h.server.drive(now, BUDGET).unwrap().more_work, "{then}");
            assert!(h.server.next_deadline().unwrap() > now, "{then}: a caller would spin");
        }
        assert!(h.server.is_fast_path_handoff_pending(core_slot));
        assert_eq!(write_answers(&mut h.server, s), refused, "{then}");
        match then {
            "shut down again" => h.server.shutdown_write(s).unwrap(),
            "close" => h.server.close(s).unwrap(),
            "abort" => h.server.abort(s).unwrap(),
            _ => {}
        }
        h.server.endpoint.leave_buffer_memory();
        if then == "push" {
            // Completes the handoff before a drive carries the shutdown out.
            h.server.push_step(s, h.now);
            assert!(!h.server.is_fast_path_handoff_pending(core_slot));
            assert!(!waits || !h.server.readiness(s).unwrap().writable);
        }
        let mut events = drain_all_events(&mut h.server);
        assert_eq!(write_answers(&mut h.server, s), refused, "{then}");

        let (mut got, mut end) = (0, None);
        for _ in 0..400 {
            h.step(5_000);
            events.extend(drain_all_events(&mut h.server));
            match h.client.try_read_len(c, &mut [0; 2_048]) {
                Ok(0) => { end = Some("EOF"); break }
                Ok(n) => got += n,
                Err(Error::WouldBlock(_)) => {}
                Err(_) => { end = Some("reset"); break }
            }
        }
        let wanted = if then == "abort" { "reset" } else { "EOF" };
        assert_eq!((got, end), (1_000, Some(wanted)), "{then}");
        assert!(!events.contains(&Event::Writable(s)), "{then}: {events:?}");
        if !matches!(then, "close" | "abort") {
            h.server.shutdown_write(s).unwrap();
            h.client.write_whole(c, b"half open", WriteOptions::default());
            h.step(5_000);
            assert_eq!(read_all_len(&mut h.server, s), b"half open");
        }
    }
}

/// Two requests that arrive swapped leave the receiver a report of the gap that the second one has
/// closed again. The next departure settles it, also when it is a TSO group.
#[test]
fn tso_group_settles_the_report_of_a_closed_gap() {
    let mut h = FastPathHarness::builder().burst(false).server_tso(Some(dpdk_tso_caps())).build_with(
        |cfg| cfg.tcp.connection.receive_capacity = 262_144,
        |cfg| {
            cfg.tcp.connection.send_capacity = 262_144;
            cfg.tcp.connection.send_capacity_max = 0;
        },
    );
    h.client.set_nodelay(h.c, true).unwrap();
    h.server.set_nodelay(h.s, true).unwrap();
    let reply = make_pattern(131_072, 7, 1);
    assert_eq!(h.server.try_write(h.s, &reply, WriteOptions::default()).unwrap().accepted, reply.len());
    let mut got = Vec::new();
    h.step(100);
    got.extend_from_slice(&h.read_client_str());
    h.client.drive_step(h.now, BUDGET);
    for request in [b"first ", b"second"] {
        h.client.write_turn(h.c, request, true, || h.now).unwrap();
    }
    let frames = h.to_server.borrow().len();
    h.to_server.borrow_mut().swap(frames - 2, frames - 1);
    let groups = h.server.stack_counters().segmented;
    let now = h.tick(100);
    h.server.drive_step(now, BUDGET);
    assert!(h.server.stack_counters().segmented > groups);
    // The group's cumulative ACK is all the report the client still needs.
    h.client.drive_step(now, BUDGET);
    assert_eq!(h.client.transport_info(h.c).unwrap().unacked, 0);
    assert_eq!(h.read_server_str(), b"first second");
    for _ in 0..200 {
        h.step(1_000);
        got.extend_from_slice(&h.read_client_str());
    }
    assert!(got == reply);
}

/// The application cuts its send buffer below what it has in flight, and the flight goes back to
/// the fast path with the smaller limit. The limit is for new bytes: when the flight is lost, the
/// cold path must still take it back for repair.
#[test]
fn send_buffer_cut_below_the_flight_leaves_it_repairable() {
    let mut h = FastPathHarness::builder().build_with(
        |cfg| cfg.tcp.connection.receive_capacity = 262_144,
        |cfg| {
            cfg.tcp.connection.send_capacity = 262_144;
            cfg.tcp.connection.send_capacity_max = 0;
        },
    );
    h.client.set_nodelay(h.c, true).unwrap();
    h.server.set_nodelay(h.s, true).unwrap();
    h.graduate_adaptive_ack();
    h.warm_cwnd(60_000, false);
    drain_all_events(&mut h.server);
    let burst = make_pattern(40_000, 7, 1);
    assert_eq!(h.server.try_write(h.s, &burst, WriteOptions::default()).unwrap().accepted, burst.len());
    h.server.push_step(h.s, h.now);
    h.to_client.borrow_mut().clear();

    h.server.set_send_buffer(h.s, 8_192).unwrap();
    assert!(h.server_fast_ok());
    let mut got = Vec::new();
    for _ in 0..400 {
        h.step(5_000);
        got.extend_from_slice(&h.read_client_str());
    }
    assert_eq!(got.len(), burst.len(), "the lost burst was not repaired");
    assert!(got == burst);
}

/// Nothing known loses the record of a flight, so the test drops one itself. Without it the handoff
/// can never succeed: the connection must fail in the open, not wait for memory for ever.
#[test]
fn flight_without_its_record_ends_the_connection() {
    for all in [false, true] {
        let mut h = FastPathHarness::new();
        h.server.set_nodelay(h.s, true).unwrap();
        h.graduate_adaptive_ack();
        let core_slot = h.server_core_slot();
        let snd_una = h.server.endpoint.fast_path_slot_hot(core_slot).unwrap().snd_una;
        for reply in [b"first ", b"second"] {
            assert_eq!(h.server.try_write(h.s, reply, WriteOptions::default()).unwrap().accepted, reply.len());
            let now = h.tick(10);
            h.server.push_step(h.s, now);
        }
        h.to_client.borrow_mut().clear();
        let now = h.tick(10);
        h.client.write_turn(h.c, b"unread", true, || now).unwrap();
        h.server.drive_step(now, BUDGET);
        {
            let fp = h.server.fast_path.as_deref_mut().unwrap();
            let (ring, fifo) = (fp.retx_ring.as_mut().unwrap(), &mut fp.conn_tx_fifo[core_slot as usize]);
            assert_eq!(ring.live_count(), 2);
            ring.retire_conn_acked(fifo, snd_una.wrapping_add(if all { 12 } else { 6 }), 1);
            assert_eq!(ring.live_count(), if all { 0 } else { 1 });
        }

        if all {
            // The timer of the flight asks for the handoff when its PTO is due; a call does at once.
            let _ = h.server.set_nodelay(h.s, true);
        }
        let mut events = drain_all_events(&mut h.server);
        for _ in 0..100 {
            h.step(5_000);
            events.extend(drain_all_events(&mut h.server));
        }
        assert!(
            events.contains(&Event::Closed { connection: h.s, reason: Some(CloseReason::Aborted) }),
            "all={all}: {events:?}, handoff pending: {}",
            h.server.is_fast_path_handoff_pending(core_slot),
        );
        assert_eq!(h.server.stack_counters().drops[ntcp::DropReason::FastPathFlightMismatch], 1);
        assert!(!h.server.is_fast_path_handoff_pending(core_slot) && h.server.fast_path_stats().retx_ring_live == 0);
        assert_eq!(h.server.fast_path_stats().sync_pending_flows, 0);
        assert!(matches!(h.client.try_read(h.c, &mut [0; 16]), Err(Error::ConnectionClosed(Some(CloseReason::Reset)))));
    }
}

/// The IPv4 frame `frame` in two fragments, the first with `first` octets of IP payload.
pub(crate) fn two_fragments(frame: &[u8], first: usize) -> [Vec<u8>; 2] {
    let (header, payload) = (&frame[..34], &frame[34..]);
    [(0, &payload[..first], 0x2000u16), (first, &payload[first..], 0)].map(|(at, part, more)| {
        let mut f = [header, part].concat();
        f[16..18].copy_from_slice(&(20 + part.len() as u16).to_be_bytes());
        f[18..20].copy_from_slice(&77u16.to_be_bytes());
        f[20..22].copy_from_slice(&(more | (at / 8) as u16).to_be_bytes());
        f[24..26].fill(0);
        let sum = ones_complement_checksum(&f[14..34]);
        f[24..26].copy_from_slice(&sum.to_be_bytes());
        f
    })
}

/// A request waits unread in the adapter while newer input reaches the stack another way. The
/// stack must get the unread request first. With the newer input in its queue it refuses the
/// request, and until the application reads, every write is refused and every segment dropped.
///
/// The way here is a segment in two IP fragments. The second one, which completes it, doesn't
/// carry the ports by which the driver finds the connection.
#[test]
fn a_reassembled_datagram_does_not_overtake_unread_fast_path_data() {
    let mut h = FastPathHarness::graduated(|_| {}, |_| {}, false, 7050);
    let (one, two) = (make_pattern(100, 3, 1), make_pattern(200, 5, 2));
    let now = h.tick(1_000);
    for data in [&b"w"[..], &one, &two] {
        h.client.write_turn(h.c, data, true, || now).unwrap();
    }
    let frames: Vec<_> = h.to_server.borrow_mut().drain(..).collect();
    assert_eq!(frames.len(), 3);
    let [start, end] = two_fragments(&frames[2], 80);
    // The first fragment takes the connection off the fast path; the read brings it back.
    for frame in [start, frames[0].clone()] {
        h.to_server.borrow_mut().push_back(frame);
        h.server.drive_step(now, BUDGET);
    }
    assert_eq!(h.read_server_str(), b"w");
    assert!(h.server_fast_ok());
    for frame in [frames[1].clone(), end] {
        h.to_server.borrow_mut().push_back(frame);
        let now = h.tick(10);
        h.server.drive_step(now, BUDGET);
    }
    assert_eq!(h.server.reassembly_counters().completed, 1);

    let now = h.tick(10);
    let reply = h.server.write_turn(h.s, b"reply", true, || now).map(|(accepted, _)| accepted);
    assert!(matches!(reply, Ok(5)), "a write with room and memory is refused: {reply:?}");
    assert_eq!(h.read_server_str(), [one, two].concat());
}

/// As above. The way here is a FIN without data, which the backend lends to the driver, after the
/// stack has taken the connection off the fast path during memory pressure.
#[test]
fn a_lent_fin_does_not_overtake_unread_fast_path_data() {
    let mut h = FastPathHarness::graduated(|_| {}, |_| {}, false, 7051);
    h.server_stats.lend_frames.set(true);
    let now = h.tick(1_000);
    h.client.write_turn(h.c, b"request", true, || now).unwrap();
    h.server.drive_step(now, BUDGET);
    assert_eq!(h.server.fast_path_unread_rx_bytes(h.s.slot()), 7);
    let base = h.server.endpoint.buffer_bytes();
    let shared = tight_buffer_memory(h.server.endpoint.reserve_bytes(), base / 4, base / 2, base + (1 << 20));
    h.server.endpoint.share_buffer_memory(&shared, 0).unwrap();
    assert!(h.server.endpoint.memory_pressure() && h.server_fast_ok());
    let _ = h.server.endpoint.fast_path_invalidate_slot(h.server_core_slot());
    assert!(!h.server_fast_ok());
    h.server.endpoint.leave_buffer_memory();

    h.client.shutdown_write(h.c).unwrap();
    let now = h.tick(10);
    h.client.drive_step(now, BUDGET);
    assert_eq!(h.to_server.borrow().len(), 1);
    h.server.drive_step(now, BUDGET);
    let now = h.tick(10);
    let reply = h.server.write_turn(h.s, b"reply", true, || now).map(|(accepted, _)| accepted);
    assert!(matches!(reply, Ok(5)), "a write with room and memory is refused: {reply:?}");
    let mut buf = [0; 64];
    assert_eq!(h.server.try_read_len(h.s, &mut buf).unwrap(), 7);
    assert_eq!(&buf[..7], b"request");
    assert!(matches!(h.server.try_read(h.s, &mut buf), Ok(ReadOutcome::Eof)));
}

/// The handoff of an unread request waits for memory. Newer input is dropped until then, with a
/// reason, whichever way it comes: from a receive burst as the fast path expects it, from a burst
/// with IP options, or completed by a fragment. The application reads all octets in order.
#[test]
fn newer_input_is_dropped_and_counted_while_the_handoff_of_unread_data_waits() {
    let mut h = FastPathHarness::graduated(|_| {}, |_| {}, false, 7052);
    let (one, two) = (make_pattern(100, 3, 1), make_pattern(200, 5, 2));
    let now = h.tick(1_000);
    for data in [&b"w"[..], &one, &two] {
        h.client.write_turn(h.c, data, true, || now).unwrap();
    }
    let frames: Vec<_> = h.to_server.borrow_mut().drain(..).collect();
    let plain = frames[2].clone();
    let [start, end] = two_fragments(&plain, 80);
    let mut options = [&plain[..34], &[1; 4], &plain[34..]].concat();
    options[14] = 0x46;
    options[16..18].copy_from_slice(&(plain.len() as u16 - 14 + 4).to_be_bytes());
    options[24..26].fill(0);
    let sum = ones_complement_checksum(&options[14..38]);
    options[24..26].copy_from_slice(&sum.to_be_bytes());
    let deliver = |h: &mut FastPathHarness, frame: Vec<u8>| {
        h.to_server.borrow_mut().push_back(frame);
        let now = h.tick(10);
        h.server.drive_step(now, BUDGET);
    };
    deliver(&mut h, start);
    deliver(&mut h, frames[0].clone());
    assert_eq!(h.read_server_str(), b"w");
    assert!(h.server_fast_ok());

    // A reply is on its way, for which the handoff needs memory, and the next request is unread.
    let now = h.tick(10);
    h.server.write_turn(h.s, &[7; 1_000], true, || now).unwrap();
    h.to_client.borrow_mut().clear();
    deliver(&mut h, frames[1].clone());
    assert_eq!(h.server.fast_path_unread_rx_bytes(h.s.slot()), one.len());
    let base = h.server.endpoint.buffer_bytes();
    let shared = tight_buffer_memory(h.server.endpoint.reserve_bytes(), base + 512, base + 1_024, base + 2_048);
    h.server.endpoint.share_buffer_memory(&shared, 0).unwrap();
    for _ in 0..400 {
        if h.server.is_fast_path_handoff_pending(h.server_core_slot()) { break; }
        let now = h.tick(1_000);
        h.server.drive_step(now, BUDGET);
    }
    assert!(h.server.is_fast_path_handoff_pending(h.server_core_slot()));
    for (way, frame) in [plain, options, end].into_iter().enumerate() {
        deliver(&mut h, frame);
        let dropped = h.server.stack_counters().drops[ntcp::DropReason::FastPathSyncPending];
        assert_eq!(dropped, way as u64 + 1, "way {way}");
        assert_eq!(h.server.transport_info(h.s).unwrap().receive_used, one.len(), "way {way}");
    }
    assert_eq!(h.server.reassembly_counters().completed, 1);

    h.server.endpoint.leave_buffer_memory();
    for _ in 0..200 {
        h.step(10_000);
    }
    assert_eq!(h.client.transport_info(h.c).unwrap().unacked, 0);
    assert_eq!(h.read_server_str(), [one, two].concat());
}

/// The stack charges short segments on their way more than the fast path does, so a send queue
/// filled there doesn't fit as a whole, and the handoff waits for room. The ACK that makes the
/// room may be among the packets retained while a frame waited for the device: it has to reach
/// the stack before the handoff is through.
#[test]
fn a_retained_ack_makes_the_room_that_the_handoff_waits_for() {
    let mut h = FastPathHarness::graduated(
        |_| {},
        |cfg| {
            cfg.tcp.connection.send_capacity_max = 0;
            cfg.retained_receive_packets = Some(1);
        },
        false,
        7053,
    );
    let (core, core_slot) = (h.server_core(), h.server_core_slot());
    let data = make_pattern(300_000, 7, 3);
    let mut sent = 0;
    let now = h.tick(1_000);
    for _ in 0..4 {
        sent += h.server.write_turn(h.s, &data[sent..sent + 100], true, || now).unwrap().0;
    }
    assert_eq!((sent, h.to_client.borrow().len()), (400, 4));
    while let Ok(receipt) = h.server.try_write(h.s, &data[sent..], WriteOptions::default()) {
        sent += receipt.accepted;
    }

    // The device is full. The connection leaves the fast path, and its next frame waits.
    h.server_stats.tx_blocked.set(true);
    assert!(!h.server.sync_fast_path_conn_to_cold(core));
    assert!(h.server.is_fast_path_handoff_pending(core_slot));
    assert!(!h.server.fast_path_state_unsynced(core_slot));
    let now = h.tick(10);
    h.server.drive_step(now, BUDGET);
    assert!(h.server.endpoint.is_output_reserved(core));

    // The ACK of the short segments takes the only place, and a request has to wait behind it.
    for _ in 0..2 {
        let now = h.tick(20_000);
        h.client.drive_step(now, BUDGET);
    }
    let now = h.now;
    h.client.write_turn(h.c, b"next", true, || now).unwrap();
    assert_eq!(h.to_server.borrow().len(), 2);
    h.server.drive_step(now, BUDGET);
    assert_eq!((h.server.retained.len(), h.to_server.borrow().len()), (1, 1));

    h.server_stats.tx_blocked.set(false);
    let (mut got, mut request) = (Vec::new(), Vec::new());
    for _ in 0..400 {
        h.step(1_000);
        got.extend(h.read_client_str());
        request.extend(h.read_server_str());
    }
    assert_eq!((got.len(), &request[..]), (sent, &b"next"[..]));
    assert!(got == data[..sent]);
    assert!(!h.server.is_fast_path_handoff_pending(core_slot));
}

fn core_slot(h: &FastPathHarness, s: ConnId) -> u32 {
    h.server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32
}

/// The server sends `data`, which gets lost. Returns when its probe is due.
fn lost_reply(h: &mut FastPathHarness, s: ConnId, data: &[u8]) -> u64 {
    let now = h.now;
    h.server.write_turn(s, data, true, || now).unwrap();
    h.to_client.borrow_mut().clear();
    h.server.endpoint.fast_path_flight_pto_deadline(core_slot(h, s)).unwrap()
}

/// Nothing is sent before `due`, and then one frame, the probe.
fn assert_probed_at(h: &mut FastPathHarness, due: u64) {
    let before = h.server.fast_path_stats().pto_promotions;
    h.server.drive_step(due - 1, BUDGET);
    assert_eq!((h.to_client.borrow().len(), h.server.fast_path_stats().pto_promotions), (0, before));
    assert_eq!(h.server.next_deadline(), Some(due));
    h.server.drive_step(due, BUDGET);
    assert_eq!((h.to_client.borrow().len(), h.server.fast_path_stats().pto_promotions), (1, before + 1));
}

/// More connections than one drive hands to the cold path lose a reply at about the same time.
#[test]
fn probes_that_are_due_together_go_out_once_each() {
    const CONNECTIONS: usize = 70;
    let many = |cfg: &mut NetworkConfig| cfg.tcp.max_connections = CONNECTIONS;
    let mut h = FastPathHarness::builder().connect(false).port(7060).build_with(many, many);
    let pairs = h.connect_n(CONNECTIONS, true);
    let mut due = Vec::new();
    for &(_, s) in &pairs {
        h.tick(10);
        due.push(lost_reply(&mut h, s, b"lost"));
    }
    let (first, last) = (*due.iter().min().unwrap(), *due.iter().max().unwrap());
    h.server.drive_step(first - 1, BUDGET);
    assert!(h.to_client.borrow().is_empty() && h.server.next_deadline() == Some(first));

    let (before, mut drives) = (h.server.fast_path_stats().pto_promotions, 0);
    while h.server.next_deadline().is_some_and(|at| at <= last) {
        h.server.drive_step(last, BUDGET);
        drives += 1;
        assert!(drives < 20, "a caller would spin");
    }
    let mut probed: Vec<_> = h.to_client.borrow().iter().map(|f| u16::from_be_bytes([f[36], f[37]])).collect();
    let mut clients: Vec<_> = pairs.iter().map(|&(c, _)| h.client.connection_info(c).unwrap().local.port()).collect();
    probed.sort_unstable();
    clients.sort_unstable();
    assert_eq!(probed, clients);
    assert_eq!(h.server.fast_path_stats().pto_promotions - before, CONNECTIONS as u64);
}

/// The client acknowledges each reply only with its next request, over many times the PTO. As long
/// as it goes on nothing is probed. Then it falls silent, and the last reply is, on time.
#[test]
fn a_reply_that_the_next_request_acknowledges_is_not_probed() {
    let mut h = FastPathHarness::graduated(|cfg| cfg.tcp.connection.delayed_ack_us = 200_000, |_| {}, false, 7061);
    for _ in 0..50 {
        let now = h.tick(100_000);
        h.client.write_turn(h.c, b"ping", true, || now).unwrap();
        h.server.drive_step(now, BUDGET);
        assert_eq!(h.read_server_str(), b"ping");
        h.server.write_turn(h.s, b"pong", true, || now).unwrap();
        h.client.drive_step(now, BUDGET);
        assert_eq!(h.read_client_str(), b"pong");
        assert!(h.to_server.borrow().is_empty(), "the client acknowledged without a request");
    }
    assert!(h.server_fast_ok() && h.server.fast_path_stats().pto_promotions == 0);
    let due = h.server.endpoint.fast_path_flight_pto_deadline(h.server_core_slot()).unwrap();
    assert_probed_at(&mut h, due);
}

/// The stack takes a connection off the fast path by itself. Its reply is with the adapter still.
#[test]
fn the_reply_of_a_parked_connection_is_probed_on_time() {
    let mut h = FastPathHarness::graduated(|_| {}, |_| {}, false, 7062);
    h.tick(1_000);
    let (slot, s) = (h.server_core_slot(), h.s);
    let due = lost_reply(&mut h, s, b"lost");
    assert!(h.server.endpoint.fast_path_invalidate_slot(slot).is_none());
    assert!(h.server.endpoint.fast_path_slot_sync_pending(slot));
    assert_probed_at(&mut h, due);
}

/// An abort drops the reply from the adapter at once, and from the stack with the next drive. If the
/// probe is due by then, the drive sends the reset and does not miss the reply.
#[test]
fn an_aborted_connection_is_not_probed() {
    let mut h = FastPathHarness::graduated(|_| {}, |_| {}, false, 7064);
    h.tick(1_000);
    let s = h.s;
    let due = lost_reply(&mut h, s, b"lost");
    let before = h.server.fast_path_stats().pto_promotions;
    h.server.abort(s).unwrap();
    h.server.drive_step(due, BUDGET);
    let flags: Vec<u8> = h.to_client.borrow().iter().map(|f| f[47]).collect();
    assert!(matches!(flags[..], [reset] if reset & 0x04 != 0), "{flags:x?}");
    assert_eq!(h.server.fast_path_stats().pto_promotions, before);
    assert_eq!(h.server.stack_counters().drops[ntcp::DropReason::FastPathFlightMismatch], 0);
    assert!(h.server.next_deadline().is_none_or(|at| at > due));
}

/// A connection is aborted with a reply in flight, and the next one gets its slot.
#[test]
fn a_connection_is_not_probed_for_the_one_before_it() {
    let mut h = FastPathHarness::graduated(|_| {}, |cfg| cfg.tcp.max_connections = 1, false, 7063);
    h.tick(1_000);
    let (slot, s) = (h.server_core_slot(), h.s);
    let old = lost_reply(&mut h, s, b"lost");
    h.server.abort(s).unwrap();
    for _ in 0..4 {
        h.step(1_000);
        drain_all_events(&mut h.client);
        drain_all_events(&mut h.server);
    }
    (h.c, h.s) = h.connect_extra();
    h.exchange_transparent_rpc(b"init", b"rdy!");
    assert!(h.server_fast_ok() && h.server_core_slot() == slot);
    h.to_client.borrow_mut().clear();

    let (before, s) = (h.server.fast_path_stats().pto_promotions, h.s);
    h.tick(50_000);
    let due = lost_reply(&mut h, s, b"lost, too");
    assert!(h.now < old && old < due);
    h.server.drive_step(old, BUDGET);
    assert!(h.server_fast_ok() && h.server.fast_path_stats().pto_promotions == before);
    assert_probed_at(&mut h, due);
}

/// The number of places for packets that wait limits neither a burst nor what one ACK covers.
#[test]
fn a_network_with_few_connections_takes_whole_bursts() {
    const CONNS: usize = 3;
    for (places, completion) in [
        (None, TxCompletion::NextPoll),
        (None, TxCompletion::Synchronous),
        (Some(1), TxCompletion::NextPoll),
    ] {
        let mut h = FastPathHarness::builder().connect(false).port(7065).server_completion(completion).build_with(
            |cfg| cfg.tcp.max_connections = CONNS,
            |cfg| (cfg.tcp.max_connections, cfg.retained_receive_packets) = (CONNS, places),
        );
        let pairs = h.connect_n(CONNS, true);
        let (now, bursts) = (h.tick(100), h.server_stats.rx_burst_calls.get());
        for i in 0..RX_BURST_MAX {
            let sent = h.client.write_turn(pairs[i % CONNS].0, &[i as u8; 100], true, || now).unwrap();
            assert_eq!((sent.0, h.to_server.borrow().len()), (100, i + 1));
        }

        assert_eq!(h.server.drive(now, BUDGET).unwrap().received, RX_BURST_MAX);
        assert_eq!(h.server_stats.rx_burst_calls.get(), bursts + 1);
        for (n, &(_, s)) in pairs.iter().enumerate() {
            let sent: Vec<u8> = (n..RX_BURST_MAX).step_by(CONNS).flat_map(|i| [i as u8; 100]).collect();
            assert_eq!(read_all_len(&mut h.server, s), sent);
        }
        // Behind a device that sends at the next poll, the ACKs wait for a reply until then.
        h.server.drive_step(now, BUDGET);
        let mut acked: Vec<_> = h.to_client.borrow().iter().map(|f| f[36..38].to_vec()).collect();
        acked.sort();
        assert_eq!(acked.len(), CONNS, "one ACK per connection: {acked:?}");
        acked.dedup();
        assert_eq!(acked.len(), CONNS);
        h.client.drive_step(now, BUDGET);
        for &(c, _) in &pairs {
            assert_eq!(h.client.transport_info(c).unwrap().unacked, 0);
        }
    }
}
