// Connections that stay on the fast path while the application is behind: window updates after
// reads, and delayed ACKs that come due.
use super::*;
use crate::test_support::{BUDGET, FastPathHarness, Stepped, make_pattern, read_all_frames, read_all_len, us_to_ticks};

const DELACK_US: u64 = 10_000;

/// A warmed-up pair whose server delays ACKs by `DELACK_US`, or by the adaptive 40 ms.
fn pair(adaptive: bool, timestamps: bool, port: u16) -> FastPathHarness {
    let mut h = FastPathHarness::graduated(
        |cfg| cfg.tcp.connection.timestamps = timestamps,
        |cfg| {
            cfg.tcp.connection.timestamps = timestamps;
            if adaptive {
                cfg.tcp.connection.adaptive_ack = true;
                cfg.tcp.connection.delayed_ack_us = 200_000;
            }
        },
        false,
        port,
    );
    // Replies use up the quick ACKs, so that the next request without a reply is delayed.
    for _ in 0..20 {
        h.exchange_transparent_rpc(b"ping", b"pong");
    }
    assert!(h.server_fast_ok());
    h
}

/// (ACK number, payload length) of the frames the server sent and the client has not taken.
fn sent_by_server(h: &FastPathHarness) -> Vec<(u32, usize)> {
    h.to_client
        .borrow()
        .iter()
        .map(|f| {
            let tcp = &f[34..];
            let ip_len = usize::from(u16::from_be_bytes([f[16], f[17]]));
            (u32::from_be_bytes(tcp[8..12].try_into().unwrap()), ip_len - 20 - usize::from(tcp[12] >> 4) * 4)
        })
        .collect()
}

/// The client sends `data` and the server's application reads it without replying.
fn request_without_reply(h: &mut FastPathHarness, data: &[u8]) {
    let at = h.tick(1_000);
    h.client.write_turn(h.c, data, true, || at).unwrap();
    h.server.drive_step(at, BUDGET);
    assert_eq!(h.read_server_str(), data);
}

/// Such a request, whose ACK the server delays. Returns when it is due.
fn delayed_ack_due(h: &mut FastPathHarness) -> u64 {
    request_without_reply(h, b"no reply");
    assert_eq!(sent_by_server(h), []);
    let due = h.server.next_deadline().unwrap();
    assert!(due >= h.now + us_to_ticks(&h.server, DELACK_US));
    due
}

/// The windows, in octets, of the frames the server sent and the client has not taken.
fn windows_sent_by_server(h: &FastPathHarness) -> Vec<u32> {
    let shift = h.server.transport_info(h.s).unwrap().receive_window_scale;
    let field = |f: &Vec<u8>| u32::from(u16::from_be_bytes([f[34 + 14], f[34 + 15]]));
    h.to_client.borrow().iter().map(|f| field(f) << shift).collect()
}

/// A pair whose client has filled the server's 16 KiB window; the server holds it unread and fast,
/// and has said so. Returns the octets the client has sent so far.
fn pair_with_closed_window(port: u16) -> (FastPathHarness, Vec<u8>) {
    let mut h = FastPathHarness::graduated(
        |_| {},
        |cfg| {
            cfg.tcp.connection.receive_capacity = 16_384;
            cfg.tcp.connection.receive_capacity_max = 0;
        },
        false,
        port,
    );
    let data = make_pattern(40_000, 7, 3);
    assert_eq!(h.client.try_write(h.c, &data, WriteOptions::default()).unwrap().accepted, data.len());
    for _ in 0..40 {
        let now = h.tick(100);
        h.client.push_step(h.c, now);
        h.client.drive_step(now, BUDGET);
        h.server.drive_step(now, BUDGET);
    }
    let now = h.now;
    h.client.drive_step(now, BUDGET);
    assert!(h.server_fast_ok() && h.to_client.borrow().is_empty() && h.to_server.borrow().is_empty());
    assert_eq!(h.client.transport_info(h.c).unwrap().unacked, 0);
    (h, data)
}

#[test]
fn a_read_that_opens_the_window_sends_the_update() {
    for (i, frames) in [false, true].into_iter().enumerate() {
        let (mut h, data) = pair_with_closed_window(7320 + i as u16);
        let exits0 = exits(&h);
        let mut got = if frames { read_all_frames(&mut h.server, h.s) } else { h.read_server_str() };
        assert!(got.len() > 8_000 && got == data[..got.len()]);

        // The peer has data and waits for the window, so the update is due now, once.
        assert_eq!(h.server.next_deadline(), Some(h.now), "frames {frames}: the read opened the window and nobody says so");
        let now = h.now;
        h.server.drive_step(now, BUDGET);
        assert_eq!(windows_sent_by_server(&h), [16_384]);
        h.server.drive_step(now, BUDGET);
        assert_eq!(windows_sent_by_server(&h).len(), 1);
        assert!(h.server_fast_ok() && exits(&h) == exits0);

        // No persist timer is needed for the rest.
        for _ in 0..40 {
            h.step(100);
            got.extend(if frames { read_all_frames(&mut h.server, h.s) } else { h.read_server_str() });
        }
        assert!(got == data, "frames {frames}: {} of {}", got.len(), data.len());
        assert_eq!(exits(&h), exits0);
    }
}

#[test]
fn reads_update_the_window_only_when_they_double_it() {
    let (mut h, data) = pair_with_closed_window(7322);
    let (mut buf, mut got, mut updates) = ([0u8; 500], Vec::new(), Vec::new());
    while let Ok(n) = h.server.try_read_len(h.s, &mut buf) {
        got.extend_from_slice(&buf[..n]);
        let now = h.now;
        h.server.drive_step(now, BUDGET);
        updates.extend(windows_sent_by_server(&h));
        h.to_client.borrow_mut().clear();
    }
    assert!(got == data[..got.len()]);
    // Receiver silly window avoidance (RFC 9293, MUST-39).
    assert!(updates.len() >= 2 && updates[0] >= 1_448, "{updates:?}");
    assert!(updates.windows(2).all(|w| w[1] >= 2 * w[0]), "{updates:?}");
    assert!(updates.last().unwrap() * 2 > 16_384, "{updates:?}");
    assert!(h.server_fast_ok());
}

#[test]
fn a_reply_that_opens_the_window_makes_the_update_unnecessary() {
    let (mut h, _) = pair_with_closed_window(7323);
    h.read_server_str();
    let now = h.now;
    h.server.write_turn(h.s, b"reply", true, || now).unwrap();
    h.server.drive_step(now, BUDGET);
    h.server.drive_step(now, BUDGET);
    assert_eq!(windows_sent_by_server(&h), [16_384]);
    assert_eq!(sent_by_server(&h)[0].1, 5);
    assert!(h.server_fast_ok());
}

fn exits(h: &FastPathHarness) -> u64 { h.server.fast_path_stats().total_exits() }

#[test]
fn a_due_delayed_ack_leaves_from_the_fast_path() {
    for (i, (adaptive, timestamps)) in [(false, false), (false, true), (true, false), (true, true)].into_iter().enumerate() {
        let mut h = pair(adaptive, timestamps, 7300 + i as u16);
        let exits0 = exits(&h);
        let due = delayed_ack_due(&mut h);
        h.server.drive_step(due - 1, BUDGET);
        assert_eq!(sent_by_server(&h), []);

        // One pure ACK in the drive in which it is due, and the connection stays.
        let rcv_nxt = h.server.endpoint.fast_path_slot_hot(h.server_core_slot()).unwrap().rcv_nxt;
        h.server.drive_step(due, BUDGET);
        assert_eq!(sent_by_server(&h), [(rcv_nxt, 0)], "adaptive {adaptive}, timestamps {timestamps}");
        assert!(h.server_fast_ok(), "a due delayed ACK took the connection off the fast path");
        assert_eq!(exits(&h), exits0);
        assert_eq!(h.server.next_deadline(), None);
        h.client.drive_step(due, BUDGET);
        assert_eq!(h.client.transport_info(h.c).unwrap().unacked, 0);

        // The reply that comes after all is a fast one.
        h.now = due;
        let (now, writes) = (h.tick(1_000), h.server.fast_path_stats().tx_fast_writes);
        h.server.write_turn(h.s, b"late", true, || now).unwrap();
        h.client.drive_step(now, BUDGET);
        assert_eq!((h.read_client_str().as_slice(), h.server.fast_path_stats().tx_fast_writes), (&b"late"[..], writes + 1));
        assert_eq!(exits(&h), exits0);
    }
}

#[test]
fn after_a_due_delayed_ack_the_next_segments_are_acked_at_once() {
    // As the stack's own timer does: the application stopped replying, so back to quick ACKs.
    let mut h = pair(true, true, 7310);
    let exits0 = exits(&h);
    let due = delayed_ack_due(&mut h);
    h.server.drive_step(due, BUDGET);
    h.client.drive_step(due, BUDGET);
    h.now = due;
    for _ in 0..4 {
        request_without_reply(&mut h, b"next");
        assert_eq!(sent_by_server(&h).len(), 1, "the ACK after an expired delay must not be delayed");
        let now = h.now;
        h.client.drive_step(now, BUDGET);
        assert_eq!(h.client.transport_info(h.c).unwrap().unacked, 0);
    }
    assert!(h.server_fast_ok() && exits(&h) == exits0);
}

#[test]
fn a_due_delayed_ack_waits_for_transmit_budget() {
    let mut h = pair(false, true, 7311);
    let due = delayed_ack_due(&mut h);
    let report = h.server.drive(due, WorkBudget::new(64, 0, 64, 64)).unwrap();
    assert!(report.more_work && sent_by_server(&h).is_empty());
    assert_eq!(h.server.next_deadline(), Some(due));
    h.server.drive_step(due, BUDGET);
    assert_eq!(sent_by_server(&h).len(), 1);
    assert!(h.server_fast_ok());
}

#[test]
fn a_due_delayed_ack_the_device_refuses_leaves_the_fast_path_and_is_sent() {
    let mut h = pair(false, true, 7312);
    let (exits0, slot) = (exits(&h), h.server_core());
    let due = delayed_ack_due(&mut h);
    h.server_stats.fast_path_tx_block_remaining.set(1);
    h.server.drive_step(due, BUDGET);
    assert!(!h.server_fast_ok() && exits(&h) == exits0 + 1);
    assert_eq!(
        h.server.endpoint.fast_path_conn_state(slot).unwrap().last_exit_reason,
        Some(FastPathExitReason::TxFallback)
    );
    h.server.drive_step(due, BUDGET);
    assert_eq!(sent_by_server(&h).len(), 1);
    h.client.drive_step(due, BUDGET);
    assert_eq!(h.client.transport_info(h.c).unwrap().unacked, 0);
}

#[test]
fn a_delayed_ack_pushed_out_of_the_ring_is_sent_and_the_connection_stays() {
    use crate::fast_path_core::rings::{FAST_PATH_DELACK_MIN_SLOTS, FastPathDelayedAckRing};
    let mut h = FastPathHarness::graduated(|_| {}, |cfg| cfg.tcp.connection.delayed_ack_us = 200_000, false, 7313);
    let (c2, s2) = h.connect_extra();
    let first = (h.c, h.s);
    for (c, s) in [(c2, s2), first] {
        (h.c, h.s) = (c, s);
        for _ in 0..3 {
            h.exchange_transparent_rpc(b"ping", b"pong");
        }
        assert!(h.server_fast_ok());
    }
    *h.server.fast_path.as_deref_mut().unwrap().delack_ring.get_or_init().unwrap() =
        FastPathDelayedAckRing::try_new_with_capacity(FAST_PATH_DELACK_MIN_SLOTS).unwrap();
    let exits0 = exits(&h);
    request_without_reply(&mut h, b"waits");
    let now = h.tick(10);
    h.server.drive_step(now, BUDGET);
    assert_eq!(h.server.fast_path.as_ref().unwrap().delack_ring.live_count(), 1);
    // The other connection's requests and replies move the ring's tail once around.
    for _ in 0..FAST_PATH_DELACK_MIN_SLOTS {
        let now = h.tick(10);
        h.client.write_turn(c2, b"ping", true, || now).unwrap();
        h.server.drive_step(now, BUDGET);
        assert_eq!(read_all_len(&mut h.server, s2), b"ping");
        let now = h.tick(10);
        h.server.drive_step(now, BUDGET);
        h.server.write_turn(s2, b"pong", true, || now).unwrap();
        h.client.drive_step(now, BUDGET);
        assert_eq!(read_all_len(&mut h.client, c2), b"pong");
    }
    let now = h.now;
    h.server.drive_step(now, BUDGET);
    h.client.drive_step(now, BUDGET);
    assert_eq!(h.client.transport_info(h.c).unwrap().unacked, 0, "the ACK pushed out is not lost");
    assert!(h.server_fast_ok(), "a full ring of delayed ACKs took the connection off the fast path");
    assert_eq!(exits(&h), exits0);
}

/// (ACK number, flags) of the frames the server sent and the client has not taken.
fn flags_sent_by_server(h: &FastPathHarness) -> Vec<(u32, u8)> {
    h.to_client.borrow().iter().map(|f| (u32::from_be_bytes(f[42..46].try_into().unwrap()), f[47])).collect()
}

const FIN: u8 = 1;
const RST: u8 = 4;

/// The client sends `data`, which the server's application leaves unread.
fn unread_request(h: &mut FastPathHarness, data: &[u8]) {
    let at = h.tick(1_000);
    h.client.write_turn(h.c, data, true, || at).unwrap();
    h.server.drive_step(at, BUDGET);
}

#[test]
fn a_due_delayed_ack_of_a_parked_connection_is_sent() {
    let mut h = pair(false, true, 7330);
    let slot = h.server_core_slot();
    {
        let fast_path = h.server.fast_path.as_deref_mut().unwrap();
        (fast_path.min_pto_us, fast_path.pto_deferred_until) = (200_000, 0);
    }
    let now = h.tick(1_000);
    h.server.write_turn(h.s, b"in flight", true, || now).unwrap();
    h.to_client.borrow_mut().clear();
    let due = delayed_ack_due(&mut h);
    let rcv_nxt = h.server.endpoint.fast_path_slot_hot(slot).unwrap().rcv_nxt;

    // The stack takes the connection off the fast path by itself; the adapter holds its flight.
    assert!(h.server.endpoint.fast_path_invalidate_slot(slot).is_none());
    assert!(h.server.endpoint.fast_path_slot_sync_pending(slot));
    h.server.drive_step(due, BUDGET);
    h.server.drive_step(due, BUDGET);
    assert!(sent_by_server(&h).iter().any(|&(ack, _)| ack == rcv_nxt), "the due ACK of a parked connection is lost");
}

#[test]
fn closing_with_unread_data_resets() {
    // RFC 9293, SHLD-3, as on the general path.
    for (i, len) in [100usize, 1_000].into_iter().enumerate() {
        let mut h = pair(false, true, 7331 + i as u16);
        unread_request(&mut h, &make_pattern(len, 3, 1));
        assert!(h.server_fast_ok());
        h.server.close(h.s).unwrap();
        let now = h.tick(100);
        h.server.drive_step(now, BUDGET);
        let flags: Vec<u8> = flags_sent_by_server(&h).iter().map(|&(_, f)| f & (FIN | RST)).collect();
        assert_eq!(flags, [RST], "{len} octets unread at close");
        assert_eq!(h.server.stack_counters().drops[ntcp::DropReason::FastPathRxRewind], 0);
    }
}

#[test]
fn unread_data_nobody_received_ends_the_connection() {
    // A retry would find the same, so waiting for one holds the connection for ever.
    let mut h = pair(false, true, 7333);
    let (slot, core) = (h.server_core_slot(), h.server_core());
    let fast_path = h.server.fast_path.as_deref_mut().unwrap();
    fast_path.push_pending_fast_rx_frame(h.s.slot(), ntcp_io::RxFrame::from_vec(vec![0; 1 << 20]));
    let synced = h.server.sync_fast_path_conn_to_cold(core);
    assert!(synced && !h.server.is_fast_path_handoff_pending(slot), "a handoff that cannot succeed is retried");
    assert!(h.server.endpoint.fast_path_slot_is_closed(slot));
    assert_eq!(h.server.stack_counters().drops[ntcp::DropReason::FastPathRxRewind], 1);
}

#[test]
fn unread_data_stays_readable_while_memory_blocks_the_handoff() {
    for (i, frames) in [false, true].into_iter().enumerate() {
        let mut h = pair(false, true, 7334 + i as u16);
        let (slot, core) = (h.server_core_slot(), h.server_core());
        let now = h.tick(1_000);
        h.server.write_turn(h.s, b"in flight", true, || now).unwrap();
        h.to_client.borrow_mut().clear();
        let data = make_pattern(3_000, 7, 5);
        for part in data.chunks(1_000) {
            unread_request(&mut h, part);
        }
        assert!(h.server_fast_ok());
        let limit = h.server.config.tcp.max_buffer_bytes;
        h.server.endpoint.set_embedding_charge(limit);
        assert!(!h.server.sync_fast_path_conn_to_cold(core));
        assert!(h.server.endpoint.fast_path_slot_sync_pending(slot) && h.server.is_fast_path_handoff_pending(slot));
        assert_eq!(h.server.transport_info(h.s).unwrap().receive_used, data.len());

        // Reads go on across the blocked handoff and past its end.
        let mut got = vec![0; 1_500];
        assert_eq!(h.server.try_read_len(h.s, &mut got).unwrap(), 1_500);
        assert!(h.server.readiness(h.s).unwrap().readable);
        h.server.endpoint.set_embedding_charge(0);
        let now = h.tick(1_000);
        h.server.drive_step(now, BUDGET);
        assert!(!h.server.is_fast_path_handoff_pending(slot));
        let mut rest = if frames { read_all_frames(&mut h.server, h.s) } else { h.read_server_str() };
        got.append(&mut rest);
        assert!(got == data, "frames {frames}: {} of {}", got.len(), data.len());
        assert_eq!(h.server.transport_info(h.s).unwrap().receive_used, 0);
        assert_eq!(h.server.stack_counters().drops[ntcp::DropReason::FastPathRxRewind], 0);
    }
}

#[test]
fn a_window_update_is_not_lost_when_the_connection_leaves() {
    // Between the read and the drive that would send the update: by the adapter, by the stack, and
    // with the read itself on a parked connection.
    for (i, exit) in ["adapter", "stack", "parked"].into_iter().enumerate() {
        let (mut h, data) = pair_with_closed_window(7340 + i as u16);
        let (slot, core) = (h.server_core_slot(), h.server_core());
        if exit == "parked" {
            let now = h.now;
            h.server.write_turn(h.s, b"in flight", true, || now).unwrap();
            h.to_client.borrow_mut().clear();
            let limit = h.server.config.tcp.max_buffer_bytes;
            h.server.endpoint.set_embedding_charge(limit);
            assert!(!h.server.sync_fast_path_conn_to_cold(core));
        }
        let mut got = h.read_server_str();
        assert!(got.len() > 8_000, "{exit}: {}", got.len());
        match exit {
            "adapter" => assert!(h.server.sync_fast_path_conn_to_cold(core)),
            "stack" => assert!(h.server.endpoint.fast_path_invalidate_slot(slot).is_some()),
            _ => h.server.endpoint.set_embedding_charge(0),
        }
        let now = h.now;
        for _ in 0..2 {
            h.server.drive_step(now, BUDGET);
        }
        assert_eq!(windows_sent_by_server(&h).last(), Some(&16_384), "{exit}: the window update is lost");
        for _ in 0..40 {
            h.step(100);
            got.extend(h.read_server_str());
        }
        assert!(got == data, "{exit}: {} of {}", got.len(), data.len());
    }
}
