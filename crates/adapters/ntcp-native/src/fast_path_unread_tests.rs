// Connections that stay on the fast path while the application is behind: window updates after
// reads, and delayed ACKs that come due.
use super::*;
use crate::test_support::{BUDGET, FastPathHarness, Stepped, drain_all_events, make_pattern, read_all_frames, read_all_len, refuse, us_to_ticks};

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
    // The ACK of the last segment may be a delayed one.
    for _ in 0..40 + DELACK_US / 100 {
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
fn a_due_delayed_ack_the_device_refuses_while_handoff_is_blocked_is_retried() {
    let mut h = pair(false, true, 7319);
    let slot = h.server_core_slot();
    let now = h.tick(1_000);
    h.server.write_turn(h.s, b"in flight", true, || now).unwrap();
    h.to_client.borrow_mut().clear();
    let due = delayed_ack_due(&mut h);
    let rcv_nxt = h.server.endpoint.fast_path_slot_hot(slot).unwrap().rcv_nxt;

    // Fill buffer memory so handoff to cold blocks, and make the backend refuse the first pure ACK.
    let limit = h.server.config.tcp.max_buffer_bytes;
    h.server.endpoint.set_embedding_charge(limit - h.server.endpoint.buffer_bytes());
    h.server_stats.fast_path_tx_block_remaining.set(1);
    let report = h.server.drive(due, BUDGET).unwrap();
    assert!(report.tx_blocked && report.more_work);
    assert!(sent_by_server(&h).is_empty());
    assert!(h.server.endpoint.fast_path_slot_sync_pending(slot));

    // Once the TX ring unblocks, the parked connection must still emit its pure ACK without needing memory.
    h.server.drive_step(due, BUDGET);
    assert!(
        sent_by_server(&h).iter().any(|&(ack, _)| ack == rcv_nxt),
        "refused due ACK of a memory-blocked parked connection was lost"
    );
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

/// The stack parks a connection with data in both places and nothing in flight, after its segments
/// arrived and before the drive that would see to their ACK. No timer but the adapter's is left for it.
#[test]
fn an_ack_owed_when_the_stack_parks_a_connection_is_sent_in_time() {
    for (i, (next_poll, segments)) in [(false, 1), (true, 1), (true, 2)].into_iter().enumerate() {
        let mut h = FastPathHarness::graduated(|_| {}, |_| {}, next_poll, 7395 + i as u16);
        for _ in 0..20 {
            h.exchange_transparent_rpc(b"ping", b"pong");
        }
        let (slot, data) = (h.server_core_slot(), make_pattern(3_800, 7, 1));
        leave(&mut h);
        unread_request(&mut h, &data[..1_000]);
        reply(&mut h, b"back");
        for _ in 0..4 {
            h.step(20_000);
        }
        assert!(h.server_fast_ok() && unread_in(&h) == (1_000, 0) && h.to_client.borrow().is_empty());

        let arrival = h.tick(1_000);
        for part in data[1_000..].chunks(1_400).take(segments) {
            h.client.write_turn(h.c, part, true, || arrival).unwrap();
        }
        h.server.drive_step(arrival, BUDGET);
        assert_eq!(sent_by_server(&h), []);
        let rcv_nxt = h.server.endpoint.fast_path_slot_hot(slot).unwrap().rcv_nxt;
        assert!(h.server.endpoint.fast_path_invalidate_slot(slot).is_none());
        assert!(h.server.endpoint.fast_path_slot_sync_pending(slot));

        // At once for every second full segment (RFC 5681, section 4.2), otherwise when the delay is over.
        let due = arrival + if segments == 2 { 0 } else { us_to_ticks(&h.server, DELACK_US) };
        assert!(h.server.next_deadline().is_some_and(|at| at <= due), "next poll {next_poll}, {segments} segments: nobody wakes for the ACK");
        for _ in 0..3 {
            h.server.drive_step(due, BUDGET);
        }
        assert!(sent_by_server(&h).iter().any(|&(ack, _)| ack == rcv_nxt), "next poll {next_poll}, {segments} segments: the ACK is lost");
        assert!(h.read_server_str() == data[..1_000 + segments * 1_400]);
    }
}

/// The server's flight crosses one or more small requests. Its application does nothing, the
/// client sends nothing else and the server runs out of buffer memory before the ACK can leave.
#[test]
fn a_parked_ack_needs_no_buffer_memory() {
    let mut late = Vec::new();
    for segments in [1, 2, 4] {
        let mut h = pair(false, true, 7_340 + segments as u16);
        let slot = h.server_core_slot();
        reply(&mut h, &[5; 1_000]);
        h.to_client.borrow_mut().clear();
        let arrival = h.tick(10);
        for _ in 0..segments {
            h.client.write_turn(h.c, &[7; 42], true, || arrival).unwrap();
        }
        assert_eq!(h.to_server.borrow().len(), segments);
        // Two or more would normally be acknowledged even before memory runs out.
        let budget = if segments == 1 { BUDGET } else { WorkBudget::new(64, 0, 64, 64) };
        h.server.drive_step(arrival, budget);
        assert!(h.server_fast_ok() && sent_by_server(&h).is_empty());
        let hot = *h.server.endpoint.fast_path_slot_hot(slot).unwrap();
        assert!(hot.has_flight() && hot.hot_flags & ntcp::FAST_PATH_FLAG_ACK_PENDING != 0);
        let limit = h.server.config.tcp.max_buffer_bytes;
        h.server.endpoint.set_embedding_charge(limit - h.server.endpoint.buffer_bytes());
        assert!(matches!(h.server.endpoint.set_nagle(h.server_core(), false), Err(EndpointError::FastPathPending)));
        let due = arrival + us_to_ticks(&h.server, DELACK_US);
        while h.now < due && sent_by_server(&h).is_empty() {
            h.now = h.server.next_deadline().map_or(due, |at| at.clamp(h.now + 1, due));
            h.server.drive_step(h.now, BUDGET);
        }
        assert!(h.server.endpoint.fast_path_slot_sync_pending(slot));
        if sent_by_server(&h).is_empty() {
            late.push(segments);
            continue;
        }
        assert_eq!(sent_by_server(&h), [(hot.rcv_nxt, 0)]);
        assert_eq!(&h.to_client.borrow()[0][38..42], &hot.snd_nxt.to_be_bytes());
    }
    assert!(late.is_empty(), "no ACK by the delay for {late:?} segments");
}

#[test]
fn a_parked_ack_is_not_repeated_after_handover() {
    let mut h = pair(false, true, 7_345);
    let slot = h.server_core_slot();
    reply(&mut h, &[5; 1_000]);
    h.to_client.borrow_mut().clear();
    unread_request(&mut h, &[7; 42]);
    let limit = h.server.config.tcp.max_buffer_bytes;
    h.server.endpoint.set_embedding_charge(limit - h.server.endpoint.buffer_bytes());
    // Here the hand-over starts before the end of the burst deals with the ACK.
    assert!(matches!(h.server.set_nodelay(h.s, true), Err(Error::NoMemory)));
    let charged = h.server.endpoint.buffer_bytes();
    let due = h.tick(DELACK_US);
    h.server.drive_step(due, BUDGET);
    assert!(h.server.endpoint.fast_path_slot_sync_pending(slot));
    assert_eq!(h.server.endpoint.buffer_bytes(), charged);
    let ack = h.server.endpoint.fast_path_slot_hot(slot).unwrap().rcv_nxt;
    assert_eq!(sent_by_server(&h), [(ack, 0)]);

    h.server.endpoint.set_embedding_charge(0);
    for _ in 0..3 {
        let now = h.tick(DELACK_US);
        h.server.drive_step(now, BUDGET);
    }
    assert!(!h.server.endpoint.fast_path_slot_sync_pending(slot));
    // A loss probe may repeat data. Only one pure ACK may leave.
    assert_eq!(sent_by_server(&h).into_iter().filter(|&(_, len)| len == 0).count(), 1);
}

#[test]
fn a_parked_ack_uses_the_new_next_hop() {
    for serviced in [false, true] {
        let mut h = pair(false, true, 7_346);
        let slot = h.server_core_slot();
        reply(&mut h, &[5; 1_000]);
        h.to_client.borrow_mut().clear();
        unread_request(&mut h, &[7; 42]);
        let due = h.now + us_to_ticks(&h.server, DELACK_US);
        let limit = h.server.config.tcp.max_buffer_bytes;
        h.server.endpoint.set_embedding_charge(limit - h.server.endpoint.buffer_bytes());
        assert!(matches!(h.server.endpoint.set_nagle(h.server_core(), false), Err(EndpointError::FastPathPending)));
        let now = h.tick(100);
        h.server.drive_step(now, BUDGET);
        assert!(h.server.endpoint.fast_path_slot_sync_pending(slot));
        let mac = [2, 0, 0, 0, 0, 0x33];
        h.server.host.set_link_ethernet_macs(h.server.ingress.link(), crate::test_support::SERVER_MAC, Some(mac)).unwrap();
        if serviced {
            let now = h.tick(100);
            h.server.drive_step(now, BUDGET);
        }
        assert!(sent_by_server(&h).is_empty());
        h.server.drive_step(due, BUDGET);
        assert!(h.server.endpoint.fast_path_slot_sync_pending(slot));
        assert_eq!(sent_by_server(&h).len(), 1, "serviced {serviced}");
        assert_eq!(&h.to_client.borrow()[0][..6], &mac);
    }
}

/// Lose a reply, then read the entire next request and close before the burst has finished.
fn close_after_burst_read(segments: usize, full: bool, abort: bool) {
    let mut h = FastPathHarness::graduated(
        |cfg| {
            cfg.tcp.connection.rto_min_us = 1_000_000;
            cfg.tcp.connection.tlp = false;
        },
        |cfg| cfg.tcp.connection.rto_min_us = 1_000_000,
        false,
        7_347,
    );
    for _ in 0..20 {
        h.exchange_transparent_rpc(b"ping", b"pong");
    }
    reply(&mut h, &[5; 1_000]);
    h.to_client.borrow_mut().clear();
    let arrival = h.tick(10);
    for _ in 0..segments {
        h.client.write_turn(h.c, &[7; 42], true, || arrival).unwrap();
    }
    assert_eq!(h.to_server.borrow().len(), segments);
    h.server.drive_step(arrival, BUDGET);
    let slot = h.server_core_slot();
    let hot = *h.server.endpoint.fast_path_slot_hot(slot).unwrap();
    assert!(hot.fast_ok() && hot.has_flight() && sent_by_server(&h).is_empty());
    assert_eq!(h.server.try_read_len(h.s, &mut [0; 84]).unwrap(), 42 * segments);
    if full {
        let limit = h.server.config.tcp.max_buffer_bytes;
        h.server.endpoint.set_embedding_charge(limit - h.server.endpoint.buffer_bytes());
    }
    if abort {
        h.server.abort(h.s).unwrap();
    } else {
        h.server.close(h.s).unwrap();
        assert_eq!(h.server.endpoint.fast_path_slot_sync_pending(slot), full);
    }
    let due = arrival + us_to_ticks(&h.server, DELACK_US);
    h.server.drive_step(arrival, BUDGET);
    while h.now < due {
        h.now = h.server.next_deadline().map_or(due, |at| at.clamp(h.now + 1, due));
        h.server.drive_step(h.now, BUDGET);
    }
    let frames = flags_sent_by_server(&h);
    if abort {
        assert!(matches!(frames.as_slice(), [(_, flags)] if flags & RST != 0), "{frames:?}");
        return;
    }
    assert!(
        matches!(frames.as_slice(), [(ack, flags)] if *ack == hot.rcv_nxt && flags & 0x10 != 0),
        "{segments} segments, full {full}: {frames:?}"
    );
    if full {
        assert!(h.server.endpoint.fast_path_slot_sync_pending(slot));
        assert_eq!(sent_by_server(&h), [(hot.rcv_nxt, 0)]);
        h.server.endpoint.set_embedding_charge(0);
        for _ in 0..3 {
            let now = h.tick(DELACK_US);
            h.server.drive_step(now, BUDGET);
        }
        assert!(!h.server.endpoint.fast_path_slot_sync_pending(slot));
        assert_eq!(flags_sent_by_server(&h).iter().filter(|&&(_, flags)| flags == 0x10).count(), 1);
    }
}

#[test]
fn close_after_read_preserves_the_bursts_delayed_ack() {
    close_after_burst_read(1, false, false);
    close_after_burst_read(1, true, true);
    close_after_burst_read(1, true, false);
}

/// The synchronous ACK for two small segments waited for the read in this same burst.
#[test]
fn close_after_read_preserves_the_ack_for_two_small_segments() {
    close_after_burst_read(2, true, false);
}

/// The first reply in the queue belongs to another connection. Count only frames for the
/// target, whose outstanding flight cannot be handed over after the budget fills.
fn pending_reply_ack(
    next_poll: bool, segments: usize, buffered: bool, tx: usize, early: bool, split: bool, call: &str,
) -> Option<u64> {
    use std::io::IoSlice;
    let mut h = FastPathHarness::graduated(
        |cfg| {
            cfg.tcp.connection.rto_min_us = 1_000_000;
            cfg.tcp.connection.tlp = false;
        },
        |cfg| cfg.tcp.connection.rto_min_us = 1_000_000,
        next_poll,
        7_348,
    );
    for _ in 0..20 {
        h.exchange_transparent_rpc(b"ping", b"pong");
    }
    let target = (h.c, h.s);
    let other = h.connect_extra();
    for (c, s) in [other, target] {
        (h.c, h.s) = (c, s);
        for _ in 0..3 {
            h.exchange_transparent_rpc(b"ping", b"pong");
        }
        assert!(h.server_fast_ok());
    }
    reply(&mut h, &[5; 1_000]);
    h.to_client.borrow_mut().clear();
    let arrival = h.tick(10);
    for i in 0..segments {
        if split && i == 1 {
            h.server.drive_step(arrival, BUDGET);
            h.server.drive_step(arrival, BUDGET);
            assert!(sent_by_server(&h).is_empty());
            h.tick(DELACK_US / 2);
        }
        h.client.write_turn(h.c, &[7; 42], true, || h.now).unwrap();
    }
    let (port, ack) = {
        let incoming = h.to_server.borrow();
        assert_eq!(incoming.len(), if split { 1 } else { segments });
        let tcp = &incoming.back().unwrap()[34..];
        (u16::from_be_bytes(tcp[..2].try_into().unwrap()), u32::from_be_bytes(tcp[4..8].try_into().unwrap()).wrapping_add(42))
    };
    h.server.drive_step(h.now, BUDGET);
    let slot = h.server_core_slot();
    assert!(h.server_fast_ok() && h.server.endpoint.fast_path_slot_hot(slot).unwrap().has_flight());
    if call != "unread" {
        assert_eq!(h.server.try_read_len(h.s, &mut [0; 84]).unwrap(), 42 * segments);
    }
    if tx == 1 && call != "parked" {
        assert_eq!(h.server.try_write(other.1, b"first", WriteOptions::default()).unwrap().accepted, 5);
    }
    if buffered {
        assert_eq!(h.server.try_write(h.s, b"x", WriteOptions::default()).unwrap().accepted, 1);
    }
    let fill = |h: &mut FastPathHarness| {
        let server = &mut h.server;
        let room = server.config.tcp.max_buffer_bytes - server.endpoint.buffer_bytes();
        server.endpoint.set_embedding_charge(room + server.icmp_charge);
        assert_eq!(server.endpoint.buffer_room(), 0);
        let core = server.connections[target.1.slot()].value.as_ref().unwrap().core;
        assert!(matches!(server.endpoint.set_nagle(core, false), Err(EndpointError::FastPathPending)));
    };
    if early { fill(&mut h); }
    let before_call = h.to_client.borrow().len();
    let (server, s, now) = (&mut h.server, h.s, h.now);
    let bufs = [IoSlice::new(b"ab"), IoSlice::new(b"cd")];
    match call {
        "parked" => {
            let core = server.connections[s.slot()].value.as_ref().unwrap().core;
            assert!(!server.sync_fast_path_conn_to_cold(core));
            assert!(server.endpoint.fast_path_slot_sync_pending(slot));
            assert!(server.fast_path.as_ref().unwrap().has_tx_slot(slot));
            assert_eq!(server.try_write(other.1, b"first", WriteOptions::default()).unwrap().accepted, 5);
        }
        "close" | "queued close" => server.close(s).unwrap(),
        "shutdown" => server.shutdown_write(s).unwrap(),
        "abort" => server.abort(s).unwrap(),
        "nodelay" => assert!(matches!(server.set_nodelay(s, true), Err(Error::NoMemory))),
        "send cap" => assert!(matches!(server.set_send_buffer(s, 65536), Err(Error::NoMemory))),
        "receive cap" => assert!(matches!(server.set_receive_buffer(s, 65536), Err(Error::NoMemory))),
        "push" => { let _ = server.push(s, now).unwrap(); }
        "read" => assert!(server.try_read_len(s, &mut [0; 1]).is_err()),
        "readiness" => { server.readiness(s).unwrap(); }
        "try write" => assert!(server.try_write(s, b"x", WriteOptions::default()).is_err()),
        "try vectored" => assert!(server.try_write_vectored(s, &bufs).is_err()),
        "write turn" => assert!(server.write_turn(s, b"x", true, || now).is_err()),
        "write vectored" => assert!(server.write_turn_vectored(s, &bufs, true, || now).is_err()),
        "shared" => assert!(server.try_write_shared(s, &mut Payload::from_vec(vec![1])).is_err()),
        "time" => server.advance_time(now).unwrap(),
        "cancel" => server.cancel_timestamps(s).unwrap(),
        "unread" | "queued" | "no tx" | "queued no tx" | "close after no tx" => {}
        _ => unreachable!(),
    }
    let report = h.server.drive(now, WorkBudget::new(64, tx, 64, 64)).unwrap();
    if call == "parked" {
        assert_eq!(report.transmitted, 1);
        let frames = h.to_client.borrow();
        let frame = frames.back().unwrap();
        assert_ne!(frame[36..38], port.to_be_bytes());
        assert!(frame.ends_with(b"first"));
        assert!(h.server.fast_path.as_ref().unwrap().has_tx_slot(slot));
    }
    if call == "close after no tx" { h.server.close(s).unwrap(); }
    if !early {
        if tx == 1 && buffered {
            assert_eq!(report.transmitted, 1);
            assert_ne!(h.to_client.borrow().back().unwrap()[36..38], port.to_be_bytes());
            assert!(h.server.fast_path.as_ref().unwrap().conn_has_pending_tx(slot));
        }
        fill(&mut h);
    }
    if call == "abort" {
        // A synchronous receiver may already have acknowledged the second segment on arrival.
        assert!(matches!(&flags_sent_by_server(&h)[before_call..], [(_, flags)] if flags & RST != 0));
        return Some(0);
    }
    let end = arrival + us_to_ticks(&h.server, 500_001);
    let mut first = None;
    loop {
        h.server.drive_step(h.now, BUDGET);
        for frame in h.to_client.borrow().iter().filter(|f| f[36..38] == port.to_be_bytes()) {
            assert_ne!(frame[47] & 0x10, 0);
            assert_eq!(u32::from_be_bytes(frame[42..46].try_into().unwrap()), ack);
            if first.is_some() {
                assert_ne!(frame[47], 0x10, "a second pure ACK after a reply");
            }
            first.get_or_insert(h.now - arrival);
        }
        h.client.drive_step(h.now, BUDGET);
        if h.now == end { break; }
        h.now = h.server.next_deadline().map_or(end, |due| due.clamp(h.now + 1, end));
    }
    first
}

/// Both drives can transmit. A competing reply gets the only slot in the first drive,
/// and the server runs out of memory before it can send the target's buffered reply.
#[test]
fn two_small_segments_keep_their_deadline_behind_another_reply() {
    assert_eq!(pending_reply_ack(false, 2, true, 1, false, false, "unread"), Some(DELACK_US));
}

#[test]
fn a_parked_reply_keeps_its_ack_when_the_flush_passes_it_by() {
    assert_eq!(pending_reply_ack(false, 1, true, 1, true, false, "parked"), Some(DELACK_US));
}

#[test]
fn a_buffered_reply_keeps_the_bursts_ack_due() {
    let mut late = Vec::new();
    for next_poll in [false, true] {
        for segments in [1, 2] {
            let mut run = |buffered, tx, early, split, call| {
                let wait = pending_reply_ack(next_poll, segments, buffered, tx, early, split, call);
                if wait.is_none_or(|t| t > DELACK_US) {
                    late.push((next_poll, segments, buffered, tx, early, split, call, wait));
                }
            };
            for buffered in [false, true] {
                for tx in [0, 1, 64] {
                    for early in [true, false] {
                        run(buffered, tx, early, false, "unread");
                        if segments == 2 {
                            run(buffered, tx, early, true, "unread");
                        }
                    }
                }
            }
            // After reading the burst, before its ACK is armed, with the flight still here.
            for call in [
                "close", "shutdown", "abort", "nodelay", "send cap", "receive cap", "push", "read",
                "readiness", "try write", "try vectored", "write turn", "write vectored", "shared",
                "queued", "no tx", "queued no tx", "close after no tx", "queued close", "time", "cancel",
            ] {
                let buffered = call.starts_with("queued") || call == "close after no tx";
                run(buffered, if call.ends_with("no tx") { 0 } else { 64 }, true, false, call);
            }
        }
    }
    assert!(late.is_empty(), "late (next poll, segments, buffered, budget, early pressure, split, call, wait): {late:?}");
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
    let queue = &mut fast_path.pending_fast_rx[h.s.slot()];
    queue.charged = queue.memory();
    let taken = h.server.endpoint.take(queue.charged).unwrap();
    h.server.endpoint.settle(taken, 0, queue.charged);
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
    // with the read itself on a parked connection. Or in that drive, as the device refuses it.
    for (i, exit) in ["adapter", "stack", "parked", "device"].into_iter().enumerate() {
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
            "device" => h.server_stats.fast_path_tx_block_remaining.set(1),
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

/// The stack ends the fast path by itself, and only then the application reads what the adapter
/// holds. The stack does not see that read.
#[test]
fn a_read_after_the_stack_ended_the_fast_path_sends_the_window_update() {
    for (i, (frames, part)) in [(false, false), (true, false), (false, true)].into_iter().enumerate() {
        let (mut h, data) = pair_with_closed_window(7344 + i as u16);
        let slot = h.server_core_slot();
        assert!(h.server.endpoint.fast_path_invalidate_slot(slot).is_some());
        let mut got = if part {
            let mut out = vec![0; 12_000];
            assert_eq!(h.server.try_read_len(h.s, &mut out).unwrap(), out.len());
            out
        } else if frames {
            read_all_frames(&mut h.server, h.s)
        } else {
            h.read_server_str()
        };
        assert!(got.len() > 8_000);
        let now = h.now;
        assert_eq!(h.server.next_deadline(), Some(now), "frames {frames}, part {part}: the read opened the window and nobody says so");
        for _ in 0..2 {
            h.server.drive_step(now, BUDGET);
        }
        let window = *windows_sent_by_server(&h).last().unwrap() as usize;
        assert!(window > 8_000 && window <= 16_384 - unread_in(&h).0, "frames {frames}, part {part}: {window}");
        for _ in 0..40 {
            h.step(100);
            got.extend(h.read_server_str());
        }
        assert!(got == data, "frames {frames}, part {part}: {} of {}", got.len(), data.len());
    }
}

/// Octets the server's application can read: in the stack, and with the adapter.
fn unread_in(h: &FastPathHarness) -> (usize, usize) {
    let stream = h.server.endpoint.stream_state(h.server_core()).unwrap();
    (stream.readable_bytes(), h.server.fast_path_unread_rx_bytes(h.s.slot()))
}

fn leave(h: &mut FastPathHarness) {
    let core = h.server_core();
    assert!(h.server.sync_fast_path_conn_to_cold(core) && !h.server_fast_ok());
}

fn reply(h: &mut FastPathHarness, data: &[u8]) {
    let now = h.tick(10);
    assert_eq!(h.server.write_turn(h.s, data, true, || now).unwrap().0, data.len());
}

fn last_reject(h: &FastPathHarness) -> Option<FastPathGraduateRejectReason> {
    h.server.endpoint.fast_path_conn_state(h.server_core()).unwrap().last_graduate_reject
}

/// A connection on the fast path with 2,000 octets unread in the stack and 1,300 with the adapter.
fn pair_with_data_in_both_places(timestamps: bool, port: u16) -> (FastPathHarness, Vec<u8>) {
    let mut h = pair(false, timestamps, port);
    let data = make_pattern(3_300, 11, 4);
    leave(&mut h);
    unread_request(&mut h, &data[..1_000]);
    unread_request(&mut h, &data[1_000..2_000]);
    reply(&mut h, b"back");
    assert!(h.server_fast_ok(), "refused: {:?}", last_reject(&h));
    unread_request(&mut h, &data[2_000..2_100]);
    unread_request(&mut h, &data[2_100..]);
    // The next drive moves the burst's last frame off the ring.
    let now = h.tick(10);
    h.server.drive_step(now, BUDGET);
    assert_eq!((unread_in(&h), h.server_fast_ok()), ((2_000, 1_300), true));
    (h, data)
}

#[test]
fn a_write_brings_a_connection_with_unread_data_back() {
    for (i, timestamps) in [false, true].into_iter().enumerate() {
        let mut h = pair(false, timestamps, 7350 + i as u16);
        let data = make_pattern(2_600, 5, 9);
        leave(&mut h);
        unread_request(&mut h, &data[..1_200]);
        unread_request(&mut h, &data[1_200..2_400]);
        let writes = h.server.fast_path_stats().tx_fast_writes;
        reply(&mut h, b"reply");
        assert!(h.server_fast_ok(), "2,400 unread octets keep the connection off: {:?}", last_reject(&h));
        assert_eq!(h.server.fast_path_stats().tx_fast_writes, writes + 1);

        // The next request is a fast one, and read after the older ones.
        unread_request(&mut h, &data[2_400..]);
        assert_eq!(unread_in(&h), (2_400, 200));
        assert!(h.server.readiness(h.s).unwrap().readable);
        assert!(h.read_server_str() == data && h.server_fast_ok());
        assert!(matches!(h.server.try_read_len(h.s, &mut [0; 8]), Err(Error::WouldBlock(BlockReason::Receive))));
        let now = h.tick(1_000);
        h.client.drive_step(now, BUDGET);
        assert_eq!(h.read_client_str(), b"reply");
    }
}

#[test]
fn a_read_brings_a_connection_with_unread_data_back() {
    // An application that answers many requests with one write reads far more often than it writes.
    for (i, frames) in [false, true].into_iter().enumerate() {
        let mut h = pair(false, true, 7352 + i as u16);
        let data = make_pattern(3_000, 5, 9);
        leave(&mut h);
        for part in data.chunks(1_000) {
            unread_request(&mut h, part);
        }
        let mut got = Vec::new();
        if frames {
            let mut out = [None];
            assert!(matches!(h.server.try_read_frames(h.s, &mut out), Ok(crate::ReadFramesOutcome::Data { .. })));
            got.extend_from_slice(out[0].as_ref().unwrap());
        } else {
            let mut out = [0; 300];
            assert_eq!(h.server.try_read_len(h.s, &mut out).unwrap(), 300);
            got.extend_from_slice(&out);
        }
        assert!(h.server_fast_ok(), "the read left the connection off: {:?}", last_reject(&h));
        got.extend(if frames { read_all_frames(&mut h.server, h.s) } else { h.read_server_str() });
        assert!(got == data && h.server_fast_ok());
    }
}

#[test]
fn bytes_stay_in_order_over_exits_and_returns_with_partial_reads() {
    let mut returns = [0u64; 2];
    for seed in 1..=8u64 {
        let mut h = pair(seed % 2 == 0, seed % 3 != 0, 7360 + seed as u16);
        let slot = h.server_core_slot();
        let limit = h.server.config.tcp.max_buffer_bytes;
        let data = make_pattern(400_000, 13, seed as usize);
        let (mut sent, mut got, mut replies) = (0usize, Vec::new(), 0usize);
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut random = |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 33) as usize % n
        };
        for _ in 0..1_500 {
            let unread = unread_in(&h).0 + unread_in(&h).1;
            let was_fast = h.server_fast_ok();
            match random(13) {
                0..=3 => {
                    let most = [120, 1_400][random(2)];
                    let end = data.len().min(sent + 1 + random(most));
                    let now = h.tick(10);
                    if let Ok((n, _)) = h.client.write_turn(h.c, &data[sent..end], true, || now) {
                        sent += n;
                    }
                }
                4 if h.to_server.borrow().len() > 1 => {
                    // Out of order, which leaves a gap for one drive at least.
                    let first = h.to_server.borrow_mut().pop_front().unwrap();
                    h.to_server.borrow_mut().push_back(first);
                }
                5..=7 => {
                    let mut out = vec![0; 1 + random(2_000)];
                    match h.server.try_read_len(h.s, &mut out) {
                        Ok(n) => got.extend_from_slice(&out[..n]),
                        Err(Error::WouldBlock(_)) => assert_eq!(unread, 0, "seed {seed}: WouldBlock with {unread} octets unread"),
                        Err(error) => panic!("seed {seed}: {error:?}"),
                    }
                }
                8 => {
                    let mut out = [None, None];
                    match h.server.try_read_frames(h.s, &mut out) {
                        Ok(_) => out.iter().flatten().for_each(|f| got.extend_from_slice(f)),
                        Err(Error::WouldBlock(_)) => assert_eq!(unread, 0, "seed {seed}: WouldBlock with {unread} octets unread"),
                        Err(error) => panic!("seed {seed}: {error:?}"),
                    }
                }
                9 | 10 => {
                    let now = h.tick(10);
                    if let Ok((n, _)) = h.server.write_turn(h.s, b"reply", true, || now) {
                        replies += n;
                    }
                }
                11 => match random(3) {
                    0 => drop(h.server.sync_fast_path_conn_to_cold(h.server_core())),
                    1 => drop(h.server.endpoint.fast_path_invalidate_slot(slot)),
                    _ => {
                        let charge = if random(2) == 0 { limit } else { 0 };
                        h.server.endpoint.set_embedding_charge(charge);
                    }
                },
                _ => h.step(200),
            }
            if !was_fast && h.server_fast_ok() {
                returns[usize::from(unread_in(&h).0 != 0)] += 1;
            }
            assert!(got == data[..got.len()], "seed {seed}: wrong bytes before {}", got.len());
        }
        h.server.endpoint.set_embedding_charge(0);
        let mut back = 0;
        for _ in 0..400 {
            if sent < data.len() && let Ok(w) = h.client.try_write(h.c, &data[sent..], WriteOptions::default()) {
                sent += w.accepted;
            }
            h.step(5_000);
            got.extend(h.read_server_str());
            back += h.read_client_str().len();
        }
        assert_eq!((got.len(), back), (data.len(), replies), "seed {seed}");
        assert!(got == data);
        assert_eq!(h.server.stack_counters().drops[ntcp::DropReason::FastPathRxRewind], 0, "seed {seed}");
    }
    assert!(returns[1] >= 50, "returns without and with unread data in the stack: {returns:?}");
}

/// (Right window edge, window in octets) of each frame the server sent and the client has not taken.
fn edges_sent_by_server(h: &FastPathHarness) -> Vec<(u32, u32)> {
    sent_by_server(h).iter().zip(windows_sent_by_server(h)).map(|(&(ack, _), w)| (ack.wrapping_add(w), w)).collect()
}

#[test]
fn the_window_and_the_charge_count_unread_data_in_both_places() {
    let mut h = FastPathHarness::graduated(
        |_| {},
        |cfg| {
            cfg.tcp.connection.receive_capacity = 65_536;
            cfg.tcp.connection.receive_capacity_max = 0;
        },
        false,
        7370,
    );
    let data = make_pattern(30_000, 3, 8);
    let (base, mut edge) = (h.server.endpoint.buffer_bytes(), None::<u32>);
    let mut check = |h: &FastPathHarness, unread: usize| {
        for (e, w) in edges_sent_by_server(h) {
            assert!(edge.is_none_or(|old| e.wrapping_sub(old) < 1 << 31), "the right edge moved back with {unread} unread");
            assert!(w as usize <= 65_536 - unread, "{w} offered with {unread} unread");
            edge = Some(e);
        }
    };
    leave(&mut h);
    let send = |h: &mut FastPathHarness, data: &[u8]| {
        for part in data.chunks(1_000) {
            unread_request(h, part);
            // The ACKs, for the client's congestion window.
            let now = h.now;
            h.client.drive_step(now, BUDGET);
        }
    };
    send(&mut h, &data[..20_000]);
    for sent in [20_000, 25_000, 30_000] {
        reply(&mut h, b"reply");
        assert!(h.server_fast_ok(), "refused: {:?}", last_reject(&h));
        assert_eq!(unread_in(&h), (20_000, sent - 20_000));
        check(&h, sent);
        assert!(h.server.endpoint.buffer_bytes() >= base + 20_000);
        let now = h.tick(100);
        h.client.drive_step(now, BUDGET);
        if sent < data.len() {
            send(&mut h, &data[sent..sent + 5_000]);
        }
    }
    assert!(h.read_server_str() == data && h.server_fast_ok());
    // Only the queue's own storage stays, and a second time adds nothing.
    let read = h.server.endpoint.buffer_bytes();
    assert!(read < base + 10_000, "{read} of {base} are still charged");
    let now = h.tick(100_000);
    h.client.drive_step(now, BUDGET);
    h.server.drive_step(now, BUDGET);
    leave(&mut h);
    send(&mut h, &data[..20_000]);
    reply(&mut h, b"reply");
    assert!(h.server_fast_ok() && unread_in(&h) == (20_000, 0));
    assert!(h.read_server_str() == data[..20_000]);
    assert_eq!(h.server.endpoint.buffer_bytes(), read);
    reply(&mut h, b"reply");
    assert_eq!(edges_sent_by_server(&h).last().unwrap().1, 65_536);
}

#[test]
fn an_exit_with_data_in_both_places_loses_nothing() {
    for (i, exit) in ["adapter", "stack", "pressure", "pressure with a flight"].into_iter().enumerate() {
        let (mut h, data) = pair_with_data_in_both_places(true, 7371 + i as u16);
        let slot = h.server_core_slot();
        let exits0 = exits(&h);
        let now = h.now;
        h.client.drive_step(now, BUDGET);
        h.server.drive_step(now, BUDGET);
        if exit == "pressure with a flight" {
            reply(&mut h, b"in flight");
        }
        assert!(h.server_fast_ok() && unread_in(&h) == (2_000, 1_300));
        let limit = h.server.config.tcp.max_buffer_bytes;
        match exit {
            "adapter" => leave(&mut h),
            "stack" => assert!(h.server.endpoint.fast_path_invalidate_slot(slot).is_none()),
            _ => {
                h.server.endpoint.set_embedding_charge(limit);
                assert!(h.server.endpoint.fast_path_invalidate_slot(slot).is_none());
            }
        }
        assert_eq!(h.server.transport_info(h.s).unwrap().receive_used, data.len(), "{exit}");
        let mut got = vec![0; 700];
        assert_eq!(h.server.try_read_len(h.s, &mut got).unwrap(), 700, "{exit}");
        for _ in 0..3 {
            let now = h.tick(1_000);
            h.server.drive_step(now, BUDGET);
        }
        got.extend(h.read_server_str());
        assert!(got == data, "{exit}: {} of {}", got.len(), data.len());
        h.server.endpoint.set_embedding_charge(0);
        for _ in 0..20 {
            h.step(20_000);
        }
        assert!(exits(&h) > exits0, "{exit}");
        // Healthy, and on the fast path again after the next exchange.
        h.client.write_turn(h.c, b"next", true, || h.now).unwrap();
        h.step(1_000);
        assert_eq!(h.read_server_str(), b"next", "{exit}");
        reply(&mut h, b"done");
        assert!(h.server_fast_ok(), "{exit}: {:?}", last_reject(&h));
        assert_eq!(h.server.stack_counters().drops[ntcp::DropReason::FastPathRxRewind], 0);
    }
}

#[test]
fn close_abort_and_shutdown_with_data_in_both_places() {
    for (i, call) in ["close", "abort", "shutdown"].into_iter().enumerate() {
        let (mut h, data) = pair_with_data_in_both_places(true, 7375 + i as u16);
        let now = h.now;
        h.client.drive_step(now, BUDGET);
        h.to_client.borrow_mut().clear();
        match call {
            "close" => h.server.close(h.s).unwrap(),
            "abort" => h.server.abort(h.s).unwrap(),
            _ => h.server.shutdown_write(h.s).unwrap(),
        }
        for _ in 0..2 {
            let now = h.tick(10);
            h.server.drive_step(now, BUDGET);
        }
        let flags = flags_sent_by_server(&h).iter().fold(0, |all, &(_, f)| all | f & (FIN | RST));
        assert_eq!(flags, if call == "shutdown" { FIN } else { RST }, "{call}");
        assert_eq!(h.server.stack_counters().drops[ntcp::DropReason::FastPathRxRewind], 0, "{call}");
        if call == "shutdown" {
            assert!(h.read_server_str() == data, "the read side stays open");
        }
    }
}

#[test]
fn fin_and_reset_from_the_peer_with_data_in_both_places() {
    for (i, reset) in [false, true].into_iter().enumerate() {
        let (mut h, data) = pair_with_data_in_both_places(true, 7378 + i as u16);
        if reset { h.client.abort(h.c).unwrap() } else { h.client.shutdown_write(h.c).unwrap() }
        for _ in 0..3 {
            h.step(100);
        }
        assert_eq!(h.server.stack_counters().drops[ntcp::DropReason::FastPathRxRewind], 0);
        if reset {
            assert!(h.server.endpoint.fast_path_slot_is_closed(h.server_core_slot()));
            continue;
        }
        let (mut got, mut buf) = (Vec::new(), [0; 700]);
        loop {
            match h.server.try_read_len(h.s, &mut buf).unwrap() {
                0 => break,
                n => got.extend_from_slice(&buf[..n]),
            }
        }
        assert!(got == data, "the end of the stream came after {} of {}", got.len(), data.len());
    }
}

#[test]
fn a_read_of_the_stacks_data_sends_the_window_update() {
    let mut h = FastPathHarness::graduated(
        |_| {},
        |cfg| {
            cfg.tcp.connection.receive_capacity = 16_384;
            cfg.tcp.connection.receive_capacity_max = 0;
        },
        false,
        7380,
    );
    let data = make_pattern(40_000, 7, 3);
    leave(&mut h);
    assert_eq!(h.client.try_write(h.c, &data, WriteOptions::default()).unwrap().accepted, data.len());
    for _ in 0..40 {
        let now = h.tick(100);
        h.client.push_step(h.c, now);
        h.client.drive_step(now, BUDGET);
        h.server.drive_step(now, BUDGET);
    }
    // Nothing more fits. A window of less than one segment keeps the connection off, so the first
    // read gets it back, and a later one has to open the window.
    assert!(unread_in(&h).0 > 8_000);
    let (mut got, mut buf, mut steps) = (Vec::new(), [0; 2_000], 0);
    while got.len() < data.len() {
        match h.server.try_read_len(h.s, &mut buf) {
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(Error::WouldBlock(_)) => h.step(100),
            Err(error) => panic!("{error:?}"),
        }
        let now = h.tick(10);
        h.server.drive_step(now, BUDGET);
        h.client.drive_step(now, BUDGET);
        steps += 1;
        assert!(steps < 400, "the peer waits for a window update after {} octets", got.len());
    }
    assert!(got == data && h.server_fast_ok());
}

#[test]
fn out_of_order_data_still_keeps_a_connection_off() {
    let mut h = pair(false, true, 7381);
    let data = make_pattern(3_000, 5, 1);
    leave(&mut h);
    unread_request(&mut h, &data[..1_000]);
    let now = h.tick(1_000);
    h.client.write_turn(h.c, &data[1_000..2_000], true, || now).unwrap();
    let late = h.to_server.borrow_mut().pop_front().unwrap();
    unread_request(&mut h, &data[2_000..]);
    reply(&mut h, b"reply");
    assert!(!h.server_fast_ok());
    assert_eq!(last_reject(&h), Some(FastPathGraduateRejectReason::ReceiveQueueOrSack));

    // The gap fills, and the next write gets it back.
    h.to_server.borrow_mut().push_back(late);
    h.step(1_000);
    h.step(1_000);
    reply(&mut h, b"reply");
    assert!(h.server_fast_ok(), "refused: {:?}", last_reject(&h));
    assert!(h.read_server_str() == data);
}

#[test]
fn a_pure_ack_brings_a_connection_with_unread_data_back() {
    let mut h = FastPathHarness::builder().connect(false).port(7382).build_with(
        |cfg| {
            cfg.tcp.max_connections = 8;
            cfg.tcp.connection.delayed_ack_us = 0;
            cfg.tcp.connection.adaptive_ack = false;
        },
        |cfg| cfg.tcp.max_connections = 8,
    );
    // The first connection stays fast; without one an ACK triggers no try.
    let (_, (c, s)) = { let pairs = h.connect_n(2, true); (pairs[0], pairs[1]) };
    let core = h.server.connections[s.slot()].value.as_ref().unwrap().core;
    let fast = |h: &FastPathHarness| h.server.endpoint.fast_path_slot_hot(core.index() as u32).unwrap().fast_ok();
    let now = h.tick(500);
    h.client.write_turn(c, b"unread", true, || now).unwrap();
    h.server.write_turn(s, b"reply", true, || now).unwrap();
    assert!(h.server.sync_fast_path_conn_to_cold(core) && !fast(&h));
    let request = h.to_server.borrow_mut().pop_front().unwrap();
    h.client.drive_step(now, BUDGET);
    let ack = h.to_server.borrow_mut().pop_front().unwrap();
    assert!(h.to_server.borrow().is_empty());

    h.to_server.borrow_mut().push_back(request);
    h.server.drive_step(now, BUDGET);
    assert!(!fast(&h), "data must not trigger a try");
    h.to_server.borrow_mut().push_back(ack);
    let now = h.tick(10);
    h.server.drive_step(now, BUDGET);
    assert!(fast(&h), "refused: {:?}", h.server.endpoint.fast_path_conn_state(core).unwrap().last_graduate_reject);
    assert_eq!(h.server.endpoint.fast_path_unread(core.index() as u32), 6);
    assert_eq!(read_all_len(&mut h.server, s), b"unread");
}

/// Newer data in the stack than with the adapter, which no way in may lead to: a return would have
/// the reads swap the two.
#[test]
fn a_return_is_refused_while_older_data_waits_with_the_adapter() {
    let data = make_pattern(900, 5, 1);
    // 400 octets in a frame of their own.
    let mut h = pair(false, false, 7389);
    unread_request(&mut h, &data[..400]);
    a_return_is_refused(h, &data);
    // And in a chunk that small payloads share, once what came before it is read.
    let mut h = pair(false, false, 7388);
    let before = make_pattern(256, 3, 2);
    for part in before.chunks(64).chain(data[..400].chunks(50)) {
        unread_request(&mut h, part);
        let now = h.now;
        h.client.drive_step(now, BUDGET);
    }
    // The next drive moves the last one off the ring.
    let now = h.tick(10);
    h.server.drive_step(now, BUDGET);
    let mut got = [0; 256];
    assert!(h.server.try_read_len(h.s, &mut got).unwrap() == 256 && got[..] == before);
    let fast_path = h.server.fast_path.as_ref().unwrap();
    assert!(!fast_path.small_rx[h.s.slot()].is_active() && fast_path.fast_rx_slots[h.s.slot()].payload_len == 0);
    assert!(fast_path.pending_fast_rx[h.s.slot()].frames.len() < 4);
    a_return_is_refused(h, &data);
}

/// With the first 400 octets of `data` unread with the adapter.
fn a_return_is_refused(mut h: FastPathHarness, data: &[u8]) {
    let (slot, core) = (h.server_core_slot(), h.server_core());
    assert!(h.server.endpoint.fast_path_invalidate_slot(slot).is_some() && !h.server_fast_ok());
    let now = h.tick(1_000);
    h.client.write_turn(h.c, &data[400..], true, || now).unwrap();
    let frame = h.to_server.borrow_mut().pop_front().unwrap();
    let ip = ntcp::IpMetadata { source: [10, 99, 0, 1].into(), destination: [10, 99, 0, 2].into() };
    h.server.endpoint.input(now, ip, &frame[34..]).unwrap();
    // The ACK leaves, so that nothing else stands against a return.
    let now = h.tick(DELACK_US + 1_000);
    h.server.drive_step(now, BUDGET);
    assert_eq!((unread_in(&h), h.server_fast_ok()), ((500, 400), false));

    let refused = |h: &FastPathHarness| h.server.fast_path_stats().graduate_reject_count(FastPathGraduateRejectReason::PendingFastState);
    let before = refused(&h);
    h.server.maybe_graduate_fast_path(core);
    assert!(!h.server_fast_ok());
    assert_eq!(refused(&h), before + 1);
    assert!(h.read_server_str() == data);
}

const FRAME: u32 = 2_368;

/// A pair whose server lends device frames of `FRAME` octets and offers `window`.
fn pair_with_device_frames(window: usize, port: u16) -> FastPathHarness {
    let mut h = FastPathHarness::builder().port(port).server_rx_truesize(FRAME).build_with(
        |_| {},
        |cfg| {
            cfg.tcp.connection.receive_capacity = window;
            cfg.tcp.connection.receive_capacity_max = 0;
        },
    );
    h.graduate_adaptive_ack();
    h
}

/// The client sends `data` in requests of `size` octets, which the application does not read. Up to
/// where the client may not send any more.
fn unread_requests(h: &mut FastPathHarness, data: &[u8], size: usize) -> usize {
    let mut sent = 0;
    for part in data.chunks(size) {
        let now = h.tick(10);
        sent += h.client.write_turn(h.c, part, true, || now).unwrap().0;
        for _ in 0..200 {
            h.server.drive_step(h.now, BUDGET);
            h.client.drive_step(h.now, BUDGET);
            if h.client.transport_info(h.c).unwrap().notsent_bytes == 0 {
                break;
            }
            h.tick(1_000);
        }
        if h.client.transport_info(h.c).unwrap().notsent_bytes != 0 {
            break;
        }
    }
    // The last one may have waited for an ACK. One drive takes it, the next moves it off the ring.
    for _ in 0..2 {
        let now = h.tick(10);
        h.server.drive_step(now, BUDGET);
    }
    sent
}

/// Small payloads that wait give their device frames back at once and share chunks on the heap,
/// which grow with what waits, up to a frame's size, and are charged in full.
#[test]
fn small_payloads_that_wait_share_chunks_on_the_heap() {
    for (i, frames) in [false, true].into_iter().enumerate() {
        let mut h = pair_with_device_frames(262_144, 7520 + i as u16);
        let slot = h.s.slot();
        let promoted = h.server_stats.rx_promote_calls.get();
        let data = make_pattern(16_301, 7, 5);
        assert_eq!(unread_requests(&mut h, &data[..16_000], 40), 16_000);
        assert_eq!(h.server_stats.rx_promote_calls.get(), promoted, "a small payload that waits kept its device frame");
        let sizes = |h: &FastPathHarness| {
            let queue = &h.server.fast_path.as_ref().unwrap().pending_fast_rx[slot];
            let sizes: Vec<_> = queue.frames.iter().map(ntcp_io::RxFrame::truesize).collect();
            assert_eq!((queue.truesize as usize, queue.bytes), (sizes.iter().sum(), queue.frames.iter().map(ntcp_io::RxFrame::len).sum()));
            sizes
        };
        let grown = sizes(&h);
        let frame = FRAME as usize;
        assert!(grown[..5] == [256, 512, 1_024, 2_048, frame] && grown[5..].iter().all(|&s| s == frame), "{grown:?}");
        // Six payloads found room in the pool's buffer.
        assert_eq!((grown.len(), unread_in(&h)), (10, (0, 16_000)));
        assert_eq!(h.server.transport_info(h.s).unwrap().receive_used, 16_000);

        // A payload that keeps its frame. This one is on the heap and has room for the octet behind it.
        assert_eq!(unread_requests(&mut h, &data[16_000..], 300), 301);
        assert_eq!((h.server_stats.rx_promote_calls.get(), &sizes(&h)[10..]), (promoted + 1, &[frame][..]));
        assert!(h.server_fast_ok());

        let mut got = Vec::new();
        if frames {
            got = read_all_frames(&mut h.server, h.s);
        }
        while got.len() < data.len() {
            for size in [2, 38] {
                let mut out = [0; 38];
                let n = h.server.try_read_len(h.s, &mut out[..size]).unwrap();
                got.extend_from_slice(&out[..n]);
            }
        }
        assert!(got == data);
        assert!(matches!(h.server.try_read_len(h.s, &mut [0; 8]), Err(Error::WouldBlock(BlockReason::Receive))));
        let fast_path = h.server.fast_path.as_ref().unwrap();
        assert!(!fast_path.conn_has_pending_rx(slot) && fast_path.pending_fast_rx[slot].truesize == 0);
    }
}

/// With all of the pool's buffers taken, a small payload still gives its device frame back: one that
/// waits, and what a read leaves of one.
#[test]
fn small_payloads_that_find_the_pool_empty_go_to_the_heap() {
    for (i, in_the_burst) in [false, true].into_iter().enumerate() {
        let mut h = pair_with_device_frames(65_536, 7540 + i as u16);
        let pool = &mut h.server.fast_path.as_deref_mut().unwrap().small_rx_pool;
        let taken: Vec<_> = core::iter::from_fn(|| pool.pop()).collect();
        let promoted = h.server_stats.rx_promote_calls.get();
        let data = make_pattern(42, 7, 1);
        unread_request(&mut h, &data);
        if !in_the_burst {
            let now = h.tick(10);
            h.server.drive_step(now, BUDGET);
        }
        assert_eq!(h.server.fast_path.as_ref().unwrap().active_fast_rx_live, usize::from(in_the_burst));
        let mut got = [0; 42];
        assert_eq!(h.server.try_read_len(h.s, &mut got[..2]).unwrap(), 2);
        assert!(unread_in(&h) == (0, 40) && h.server.readiness(h.s).unwrap().readable);
        assert_eq!(h.server.try_read_len(h.s, &mut got[2..]).unwrap(), 40);
        assert!(got[..] == data && h.server_fast_ok());
        assert_eq!(h.server_stats.rx_promote_calls.get(), promoted, "in the burst {in_the_burst}");
        let fast_path = h.server.fast_path.as_deref_mut().unwrap();
        assert!(!fast_path.conn_has_pending_rx(h.s.slot()));
        taken.into_iter().for_each(|slot| fast_path.small_rx_pool.push(slot));
    }
}

/// Without memory for a chunk, a small payload keeps its device frame, and none is lost.
#[test]
fn a_small_payload_that_finds_no_memory_keeps_its_frame() {
    let mut h = pair_with_device_frames(65_536, 7550);
    let data = make_pattern(400, 7, 3);
    // As many as the pool's buffer takes.
    assert_eq!(unread_requests(&mut h, &data[..240], 40), 240);
    let promoted = h.server_stats.rx_promote_calls.get();
    let refused = refuse::during(|size| size == crate::fast_path::SMALL_RX_BYTES, || {
        assert_eq!(unread_requests(&mut h, &data[240..280], 40), 40);
    });
    assert_eq!((refused, h.server_stats.rx_promote_calls.get()), (1, promoted + 1));
    assert_eq!((unread_in(&h), h.server_fast_ok()), ((0, 280), true));
    assert_eq!(unread_requests(&mut h, &data[280..], 40), 120);
    assert!(h.read_server_str() == data);
}

/// `try_read` names the octets it gives, wherever they waited: in the burst, in the pool's buffer or
/// in chunks, and whether a read takes a part of that, all of it or more.
#[test]
fn a_read_names_the_octets_it_gives() {
    for (i, (requests, in_the_burst)) in [(1, true), (1, false), (6, false), (60, false)].into_iter().enumerate() {
        let mut h = pair_with_device_frames(65_536, 7551 + i as u16);
        let (slot, data) = (h.s.slot(), make_pattern(requests * 40, 7, i));
        let fast_path = h.server.fast_path.as_ref().unwrap();
        let mut at = h.server.connections[slot].value.as_ref().unwrap().read_cursor + fast_path.native_to_core[slot].read_cursor_delta;
        if in_the_burst {
            unread_request(&mut h, &data);
        } else {
            assert_eq!(unread_requests(&mut h, &data, 40), data.len());
        }
        assert_eq!(h.server.fast_path.as_ref().unwrap().active_fast_rx_live, usize::from(in_the_burst));
        let mut got = Vec::new();
        for size in [2, 38, 2, 300].into_iter().cycle() {
            let mut out = [0; 300];
            match h.server.try_read(h.s, &mut out[..size]) {
                Ok(ReadOutcome::Data { len, range, .. }) => {
                    assert_eq!((range.start, range.end), (at, at + len as u64), "{requests} requests, {size} asked for after {}", got.len());
                    (at, got) = (range.end, [&got, &out[..len]].concat());
                }
                Err(Error::WouldBlock(BlockReason::Receive)) => break,
                other => panic!("{other:?}"),
            }
        }
        assert!(got == data);
    }
}

/// However many small payloads wait, the window shrinks by what they take, its right edge stays or
/// moves on, and the peer has to stop at the end. The heap they take stays in proportion.
#[test]
fn the_window_bounds_the_small_payloads_that_wait() {
    for (i, size) in [1, 38, 255].into_iter().enumerate() {
        const WINDOW: usize = 32_768;
        let mut h = pair_with_device_frames(WINDOW, 7522 + i as u16);
        let data = make_pattern(3 * WINDOW, 3, 8);
        let (mut sent, mut edge) = (0, None::<u32>);
        let (slot, requests) = (h.s.slot(), 16);
        let mut most = 0;
        for _ in 0..4_096 {
            let taken = unread_requests(&mut h, &data[sent..data.len().min(sent + requests * size)], size);
            sent += taken;
            let before = h.now;
            let _ = h.server.write_turn(h.s, b"reply", true, || before);
            let unread = unread_in(&h).0 + unread_in(&h).1;
            for (e, w) in edges_sent_by_server(&h) {
                assert!(edge.is_none_or(|old| e.wrapping_sub(old) < 1 << 31), "{size}: the right edge moved back with {unread} unread");
                assert!(w as usize <= WINDOW - unread.min(WINDOW), "{size}: {w} offered with {unread} unread");
                edge = Some(e);
            }
            let queue = &h.server.fast_path.as_ref().unwrap().pending_fast_rx[slot];
            assert!(queue.truesize as usize <= 3 * queue.bytes + 256, "{size}: {} octets take {}", queue.bytes, queue.truesize);
            most = most.max(queue.truesize);
            let now = h.tick(100);
            h.client.drive_step(now, BUDGET);
            h.read_client_str();
            if h.client.transport_info(h.c).unwrap().notsent_bytes != 0 || taken < requests * size {
                break;
            }
        }
        assert!(sent < data.len(), "{size}: nothing stops the peer");
        assert!(most > 0, "{size}: nothing waited in a chunk");
        let mut got = Vec::new();
        for _ in 0..100 {
            got.extend(h.read_server_str());
            h.step(10_000);
        }
        assert!(got == data[..sent], "{size}: {} of {sent}", got.len());
    }
}

/// What waits in chunks goes the ways all unread data goes: to the stack in order, or away with a
/// connection that ends.
#[test]
fn an_exit_or_an_end_with_payloads_in_chunks() {
    for (i, way) in ["exit", "return", "close", "abort", "peer's FIN", "peer's reset"].into_iter().enumerate() {
        let mut h = pair_with_device_frames(65_536, 7525 + i as u16);
        let data = make_pattern(4_000, 9, i);
        let idle = h.server.endpoint.buffer_bytes();
        assert_eq!(unread_requests(&mut h, &data[..3_900], 50), 3_900, "{way}");
        assert_eq!((unread_in(&h), h.server_fast_ok()), ((0, 3_900), true), "{way}");
        assert!(h.server.readiness(h.s).unwrap().readable, "{way}");
        let base = h.server.endpoint.buffer_bytes();
        match way {
            "exit" | "return" => {
                let segment_size = |h: &FastPathHarness| h.server.transport_info(h.s).unwrap().received_mss;
                let before = segment_size(&h);
                leave(&mut h);
                assert_eq!(unread_in(&h), (3_900, 0));
                assert_eq!(segment_size(&h), before, "a chunk was taken for a segment");
                let charged = h.server.endpoint.buffer_bytes();
                assert!((idle + 3_900..=base).contains(&charged), "{idle} {base} {charged}: not charged once");
                if way == "return" {
                    reply(&mut h, b"back");
                    assert!(h.server_fast_ok(), "refused: {:?}", last_reject(&h));
                }
                assert_eq!(unread_requests(&mut h, &data[3_900..], 100), 100, "{way}");
                let got = h.read_server_str();
                assert!(got == data, "{way}: {} of {} octets", got.len(), data.len());
            }
            "close" | "abort" => {
                if way == "close" { h.server.close(h.s).unwrap() } else { h.server.abort(h.s).unwrap() }
                let now = h.tick(10);
                h.server.drive_step(now, BUDGET);
                assert!(flags_sent_by_server(&h).iter().any(|&(_, f)| f & RST != 0), "{way}");
            }
            _ => {
                if way == "peer's FIN" { h.client.shutdown_write(h.c).unwrap() } else { h.client.abort(h.c).unwrap() }
                let now = h.tick(10);
                h.client.drive_step(now, BUDGET);
                h.server.drive_step(now, BUDGET);
                let mut got = vec![0; 5_000];
                match h.server.try_read_len(h.s, &mut got) {
                    Ok(n) => assert!(got[..n] == data[..3_900] || n == 0 && way != "peer's FIN", "{way}: {n}"),
                    Err(error) => assert_eq!(way, "peer's reset", "{error:?}"),
                }
            }
        }
        let fast_path = h.server.fast_path.as_ref().unwrap();
        assert!(!fast_path.conn_has_pending_rx(h.s.slot()), "{way}");
        assert_eq!(h.server.stack_counters().drops[ntcp::DropReason::FastPathRxRewind], 0, "{way}");
    }
}

/// A prune cuts the window's ceiling to two segments. What was offered before may not be taken back,
/// and the fast path cannot offer more than its ceiling, so the connection stays off until the peer
/// has used it up.
#[test]
fn after_a_prune_the_offered_window_keeps_the_connection_off_for_a_while() {
    let mut h = FastPathHarness::builder().port(7383).server_rx_truesize(2_368).build_with(
        |_| {},
        |cfg| {
            cfg.tcp.connection.receive_capacity = 65_536;
            cfg.tcp.connection.receive_capacity_max = 80_000;
            cfg.tcp.connection.delayed_ack_us = DELACK_US;
        },
    );
    h.graduate_adaptive_ack();
    let small = |h: &FastPathHarness| h.server.fast_path_stats().graduate_reject_count(FastPathGraduateRejectReason::WindowOrCwndSmall);
    let collapsed = |h: &FastPathHarness| h.server.stack_counters().rcv_collapsed;
    leave(&mut h);
    let (mut data, mut sent) = (Vec::new(), 0);
    // Small requests, whose buffers fill receive memory past `receive_capacity_max` long before
    // the window, so `clamp_window` hits `receive_max`, clamps `rcv_ssthresh`, and collapses.
    while collapsed(&h) == 0 {
        let part = make_pattern(64, 3, sent);
        data.extend_from_slice(&part);
        unread_request(&mut h, &part);
        let now = h.now;
        h.client.drive_step(now, BUDGET);
        sent += 1;
        assert!(sent < 1_000, "no prune");
    }
    let refused = small(&h);
    let mut got = vec![0; data.len() / 2];
    assert_eq!(h.server.try_read_len(h.s, &mut got).unwrap(), got.len());
    reply(&mut h, b"reply");
    assert!(!h.server_fast_ok());
    assert_eq!((last_reject(&h), small(&h)), (Some(FastPathGraduateRejectReason::WindowOrCwndSmall), refused + 1));

    // An application that keeps up does not shorten it: only octets from the peer do.
    let mut octets = 0;
    while !h.server_fast_ok() {
        assert_eq!(last_reject(&h), Some(FastPathGraduateRejectReason::WindowOrCwndSmall));
        h.read_server_str();
        unread_request(&mut h, &make_pattern(64, 3, sent));
        reply(&mut h, b"reply");
        let now = h.now;
        h.client.drive_step(now, BUDGET);
        octets += 64;
        assert!(octets < 100_000, "never back");
    }
    assert!(octets > 20_000, "back after {octets} octets");
}

/// A pair whose server holds `segments` of 300 octets unread; the client may send more.
fn pair_with_waiting_segments(segments: usize, rx_truesize: u32, port: u16) -> (FastPathHarness, Vec<u8>) {
    let large = |cfg: &mut NetworkConfig| {
        (cfg.tcp.connection.receive_capacity, cfg.tcp.connection.receive_capacity_max) = (1 << 20, 1 << 20);
        (cfg.tcp.connection.send_capacity, cfg.tcp.connection.send_capacity_max) = (1 << 20, 1 << 20);
        cfg.tcp.max_buffer_bytes = 16 << 20;
    };
    let mut h = FastPathHarness::builder().port(port).server_rx_truesize(rx_truesize).build_with(large, large);
    h.graduate_adaptive_ack();
    let mut data = Vec::new();
    waiting_segments(&mut h, &mut data, segments);
    (h, data)
}

fn waiting_segments(h: &mut FastPathHarness, data: &mut Vec<u8>, segments: usize) {
    for _ in 0..segments {
        let part = make_pattern(300, 5, data.len());
        data.extend_from_slice(&part);
        let now = h.tick(10);
        assert_eq!(h.client.write_turn(h.c, &part, true, || now).unwrap().0, 300);
        h.server.drive_step(now, BUDGET);
        h.client.drive_step(now, BUDGET);
        // The client's congestion window may hold it back until the delayed ACK.
        for _ in 0..200 {
            if h.client.transport_info(h.c).unwrap().notsent_bytes == 0 {
                break;
            }
            h.step(1_000);
            let now = h.now;
            h.client.drive_step(now, BUDGET);
        }
        assert_eq!(h.client.transport_info(h.c).unwrap().notsent_bytes, 0);
        let now = h.now;
        h.server.drive_step(now, BUDGET);
    }
}

fn depth_exits(h: &FastPathHarness) -> u64 {
    h.server.fast_path_stats().rx_fallbacks[FastPathRxFallbackReason::RxQueueDepthLimit.index()]
}

#[test]
fn waiting_segments_beyond_the_limit_go_to_the_stack() {
    for (i, frames) in [false, true].into_iter().enumerate() {
        let (mut h, mut data) = pair_with_waiting_segments(1_024, 512, 7384 + i as u16);
        assert_eq!(unread_in(&h), (0, data.len()));
        waiting_segments(&mut h, &mut data, 1);
        assert!(h.server_fast_ok(), "left with {:?}", h.server.connection_fast_path_state(h.s).unwrap().last_exit_reason);
        assert_eq!(unread_in(&h), (1_024 * 300, 300));

        // Again and again, with replies and reads between.
        let mut got = vec![0; 100_001];
        assert_eq!(h.server.try_read_len(h.s, &mut got).unwrap(), got.len());
        reply(&mut h, b"reply");
        let exits0 = exits(&h);
        waiting_segments(&mut h, &mut data, 1_500);
        assert!(h.server_fast_ok() && unread_in(&h).0 > 1_024 * 300);
        got.extend(if frames { read_all_frames(&mut h.server, h.s) } else { h.read_server_str() });
        assert!(got == data, "frames {frames}: {} of {}", got.len(), data.len());
        assert_eq!((exits(&h), depth_exits(&h)), (exits0, 0));
        h.step(100_000);
        assert_eq!(h.read_client_str(), b"reply");
        assert_eq!(h.client.transport_info(h.c).unwrap().unacked, 0);
    }
}

/// Over its memory limit the queue needs the general path, which collapses and prunes it.
#[test]
fn waiting_segments_over_the_memory_limit_leave() {
    let (mut h, mut data) = pair_with_waiting_segments(1_024, 4_096, 7386);
    waiting_segments(&mut h, &mut data, 1);
    assert_eq!(depth_exits(&h), 1);
    assert!(h.server.endpoint.fast_path_keeps_unread(h.server_core_slot()));
    assert!(h.read_server_str() == data);
}

#[test]
fn waiting_segments_under_memory_pressure_stay_and_are_kept() {
    let (mut h, mut data) = pair_with_waiting_segments(1_024, 512, 7387);
    let limit = h.server.config.tcp.max_buffer_bytes;
    h.server.endpoint.set_embedding_charge(limit);
    let part = make_pattern(300, 5, data.len());
    data.extend_from_slice(&part);
    unread_request(&mut h, &part);
    assert!(h.server.endpoint.memory_pressure() && h.server_fast_ok());
    let kept = 1_024 * 300;
    assert!(unread_in(&h).0 + unread_in(&h).1 >= kept);
    h.server.endpoint.set_embedding_charge(0);
    let mut got = h.read_server_str();
    assert!(got.len() >= kept);
    for _ in 0..40 {
        h.step(50_000);
        got.extend(h.read_server_str());
    }
    assert!(got == data, "{} of {}", got.len(), data.len());
    assert_eq!(h.server.stack_counters().drops[ntcp::DropReason::FastPathRxRewind], 0);
}

/// Off the fast path a segment arrives whose ACK the stack delays, and the read that takes it
/// brings the connection back with a reply in flight. The stack's timer is the only one that knows
/// of the ACK, so the flight must not silence it.
#[test]
fn an_ack_owed_at_a_return_with_data_in_flight_is_sent_in_time() {
    for (i, (nextpoll, read)) in [(false, 4_000), (false, 300), (true, 4_000), (true, 300)].into_iter().enumerate() {
        let mut h = FastPathHarness::graduated(|_| {}, |_| {}, nextpoll, 7_360 + i as u16);
        for _ in 0..20 {
            h.exchange_transparent_rpc(b"ping", b"pong");
        }
        let now = h.tick(10);
        h.server.write_turn(h.s, b"in flight", true, || now).unwrap();
        let core = h.server_core();
        assert!(h.server.sync_fast_path_conn_to_cold(core));
        h.to_client.borrow_mut().clear();
        let start = h.tick(1_000);
        h.client.write_turn(h.c, &[7; 1_000], true, || start).unwrap();
        h.server.drive_step(start, BUDGET);
        assert!(h.to_client.borrow().is_empty(), "the ACK is delayed");
        let mut buf = vec![0; read];
        assert_eq!(h.server.try_read_len(h.s, &mut buf).unwrap(), read.min(1_000));
        let hot = h.server.endpoint.fast_path_slot_hot(h.server_core_slot()).unwrap();
        assert!(hot.fast_ok() && hot.has_flight(), "nextpoll {nextpoll} read {read}: it is back");
        let rcv_nxt = hot.rcv_nxt;
        while h.to_client.borrow().is_empty() && h.now < start + 500_000 {
            h.now = h.server.next_deadline().expect("an ACK is owed").max(h.now + 1);
            let now = h.now;
            h.server.drive_step(now, BUDGET);
        }
        let waited = h.now - start;
        assert!(waited <= 40_000, "nextpoll {nextpoll} read {read}: the ACK took {waited} us");
        let ack = h.to_client.borrow()[0][42..46].try_into().map(u32::from_be_bytes).unwrap();
        assert_eq!(ack, rcv_nxt);
    }
}

/// The stack parks a connection with unread data in both places, with a flight or without, and the
/// application calls before any drive. No call may answer `FastPathPending`: nobody would wake the
/// caller. With memory for the handover every call works; without, a refused writer is woken later.
#[test]
fn calls_on_a_connection_parked_with_unread_data() {
    type Call = fn(&mut Network<crate::test_support::TestIo>, ConnId) -> Result<usize>;
    fn pushed((accepted, push): (usize, Option<TimedPush>)) -> Result<usize> {
        push.map_or(Ok(accepted), |(_, report)| report.map(|_| accepted))
    }
    let writes: [(&str, Call); 6] = [
        ("try_write", |net, id| net.try_write(id, b"late", WriteOptions::default()).map(|r| r.accepted)),
        ("write_turn", |net, id| { let now = net.now; pushed(net.write_turn(id, b"late", true, || now)?) }),
        ("write_turn, long", |net, id| { let now = net.now; pushed(net.write_turn(id, &[0; 4_000], true, || now)?) }),
        ("write_turn_vectored", |net, id| {
            let now = net.now;
            pushed(net.write_turn_vectored(id, &[std::io::IoSlice::new(b"la"), std::io::IoSlice::new(b"te")], true, || now)?)
        }),
        ("try_write_vectored", |net, id| {
            net.try_write_vectored(id, &[std::io::IoSlice::new(b"la"), std::io::IoSlice::new(b"te")]).map(|r| r.accepted)
        }),
        ("try_write_shared", |net, id| net.try_write_shared(id, &mut Payload::from_vec(b"late".to_vec())).map(|r| r.accepted)),
    ];
    let others: [(&str, Call); 10] = [
        ("push", |net, id| { let now = net.now; net.push(id, now).map(|_| 0) }),
        ("read", |net, id| net.try_read_len(id, &mut [0; 700])),
        ("read, all", |net, id| net.try_read_len(id, &mut [0; 8_000])),
        ("readiness", |net, id| net.readiness(id).map(|r| usize::from(r.readable))),
        ("shutdown_write", |net, id| net.shutdown_write(id).map(|()| 0)),
        ("close", |net, id| net.close(id).map(|()| 0)),
        ("abort", |net, id| net.abort(id).map(|()| 0)),
        ("set_nodelay", |net, id| net.set_nodelay(id, true).map(|()| 0)),
        ("set_send_buffer", |net, id| net.set_send_buffer(id, 60_000).map(|()| 0)),
        ("set_receive_buffer", |net, id| net.set_receive_buffer(id, 60_000).map(|()| 0)),
    ];
    let mut port = 7_400;
    for (memory, flight) in [(true, false), (true, true), (false, false), (false, true)] {
        for (is_write, &(label, call)) in writes.iter().map(|c| (true, c)).chain(others.iter().map(|c| (false, c))) {
            port += 1;
            let (mut h, data) = pair_with_data_in_both_places(true, port);
            if flight {
                reply(&mut h, b"in flight");
            }
            let slot = h.server_core_slot();
            assert!(h.server.endpoint.fast_path_invalidate_slot(slot).is_none());
            assert!(h.server.endpoint.fast_path_slot_sync_pending(slot));
            if !memory {
                let limit = h.server.config.tcp.max_buffer_bytes;
                h.server.endpoint.set_embedding_charge(limit);
            }
            drain_all_events(&mut h.server);
            let answer = call(&mut h.server, h.s);
            let blocked = h.server.is_fast_path_handoff_pending(slot);
            let case = format!("{label}, memory {memory}, flight {flight}, blocked {blocked}: {answer:?}");
            assert!(!matches!(answer, Err(Error::Tcp(ntcp::EndpointError::FastPathPending))), "{case}");
            assert!(answer.is_ok() || !memory, "{case}");
            assert!(!(memory && blocked), "{case}");
            let waits = h.server.connections[h.s.slot()].value.as_ref().unwrap().write_waiting.is_some();
            if is_write && blocked {
                assert!(matches!(answer, Err(Error::WouldBlock(BlockReason::SendBuffer))) && waits, "{case}");
            }

            h.server.endpoint.set_embedding_charge(0);
            let mut events = Vec::new();
            for _ in 0..40 {
                h.step(5_000);
                events.extend(drain_all_events(&mut h.server));
            }
            assert!(!h.server.is_fast_path_handoff_pending(slot), "{case}");
            assert_eq!(h.server.stack_counters().drops[ntcp::DropReason::FastPathRxRewind], 0, "{case}");
            if is_write && answer.is_err() {
                assert!(events.contains(&Event::Writable(h.s)), "{case}: the writer is never woken");
            }
            if !matches!(label, "close" | "abort") {
                let read = if label.starts_with("read,") || label == "read" { answer.unwrap_or(0) } else { 0 };
                assert!(h.read_server_str() == data[read..], "{case}");
            }
        }
    }
}

/// A marked read that goes the ordinary way leaves out nothing the long one does. Two equal pairs
/// take the same random steps, one of them reading the long way whenever a connection is marked.
/// After each step they agree on the octets, the mark, the ACKs and window updates queued and sent,
/// and the next deadline.
#[test]
fn a_marked_read_does_the_same_the_ordinary_way_and_the_long_way() {
    let (mut ordinary, mut empty, mut updates) = (0, 0, 0);
    for seed in 0..48_usize {
        let build = || {
            let mut h = FastPathHarness::graduated(
                |_| {},
                |cfg| {
                    cfg.tcp.connection.receive_capacity = [16_384, 65_535, 262_144][seed % 3];
                    cfg.tcp.connection.receive_capacity_max = 0;
                },
                seed % 2 == 1,
                7_500 + seed as u16,
            );
            for _ in 0..20 {
                h.exchange_transparent_rpc(b"ping", b"pong");
            }
            h
        };
        let mut pairs = [build(), build()];
        let (slot, core_slot) = (pairs[0].s.slot(), pairs[0].server_core_slot());
        let data = make_pattern(8_000, 7, seed);
        let mut random = seed as u64 + 1;
        for step in 0..160 {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            let (action, n) = (random % 16, (random >> 8) as usize);
            let seen = [0, 1].map(|long| {
                let h = &mut pairs[long];
                let marked = |h: &FastPathHarness| h.server.fast_path.as_ref().unwrap().pending_fast_rx[slot].long_read;
                let queued = |h: &FastPathHarness| h.server.fast_path.as_ref().unwrap().pending_imm_acks.clone();
                let mut got = Vec::new();
                match action {
                    0..=4 => {
                        let now = h.tick(50);
                        let _ = h.client.write_turn(h.c, &data[..1 + n % [120, 1_400][seed / 2 % 2]], true, || now);
                        h.server.drive_step(now, BUDGET);
                    }
                    5..=10 => {
                        // Marked without anything unread, as if the mark had outlived the data.
                        if action == 10 && h.server_fast_ok() && !marked(h) {
                            let fast_path = h.server.fast_path.as_deref_mut().unwrap();
                            fast_path.pending_fast_rx[slot].long_read = true;
                            fast_path.pending_fast_rx_count += 1;
                        }
                        got.resize([2, 100, 700, 1_400, 6_000][n % 5], 0);
                        let (short, before) = (marked(h) && !h.server.endpoint.fast_path_long_read_needed(core_slot), queued(h).len());
                        let read = if !marked(h) {
                            h.server.try_read_len(h.s, &mut got).unwrap_or(0)
                        } else if long == 1 {
                            h.server.try_read_fast_rx_long(slot, h.s.generation, &mut got).unwrap_or(0)
                        } else {
                            h.server.try_read_fast_rx(h.s, &mut got).unwrap_or(0)
                        };
                        got.truncate(read);
                        if long == 0 {
                            ordinary += usize::from(short && read != 0);
                            empty += usize::from(short && read == 0);
                            updates += queued(h).len() - before;
                        }
                    }
                    11..=13 => {
                        let now = h.tick(10);
                        let _ = h.server.write_turn(h.s, b"reply", true, || now);
                    }
                    14 => h.step([100, 3_000, 45_000][n % 3]),
                    _ if n % 2 == 0 => drop(h.server.endpoint.fast_path_invalidate_slot(core_slot)),
                    _ => assert!(h.server.sync_fast_path_conn_to_cold(h.server_core())),
                }
                let sent: Vec<_> = h.to_client.borrow().iter().cloned().collect();
                let cursor = h.server.fast_path.as_ref().unwrap().native_to_core[slot].read_cursor_delta;
                let count = h.server.fast_path.as_ref().unwrap().pending_fast_rx_count;
                ((got, marked(h), count, cursor), queued(h), sent, h.server.next_deadline(), (h.server_fast_ok(), unread_in(h)))
            });
            assert!(seen[0] == seen[1], "seed {seed}, step {step}, action {action}:\n{:?}\n{:?}", seen[0], seen[1]);
        }
    }
    assert!(ordinary > 500 && empty > 20 && updates > 20, "{ordinary} {empty} {updates}");
}

/// Only a lack of memory may leave a handover pending, as input is dropped until it is through. With
/// unread data in both places and a flight, a record that is missing with the adapter ends the
/// connection at the first handover: once counted, nothing pending, the application told.
#[test]
fn a_contradiction_ends_a_connection_with_unread_data_instead_of_waiting() {
    use ntcp::DropReason::{FastPathFlightMismatch, FastPathRxRewind};
    for (i, (missing, parked)) in [("flight", false), ("flight", true), ("unread", false), ("unread", true)].into_iter().enumerate() {
        let case = format!("{missing}, parked {parked}");
        let (mut h, data) = pair_with_data_in_both_places(true, 7_480 + i as u16);
        reply(&mut h, b"in flight");
        h.to_client.borrow_mut().clear();
        let (slot, core, conn_slot) = (h.server_core_slot(), h.server_core(), h.s.slot());
        if parked {
            assert!(h.server.endpoint.fast_path_invalidate_slot(slot).is_none());
            assert!(h.server.endpoint.fast_path_slot_sync_pending(slot));
        }
        let fast_path = h.server.fast_path.as_deref_mut().unwrap();
        if missing == "flight" {
            fast_path.retx_ring.as_mut().unwrap().commit_detach_conn_fifo(&mut fast_path.conn_tx_fifo[slot as usize]);
        } else {
            assert!(fast_path.pending_fast_rx[conn_slot].pop_front().is_some() && fast_path.conn_has_pending_rx(conn_slot));
        }
        drain_all_events(&mut h.server);

        assert!(h.server.sync_fast_path_conn_to_cold(core), "{case}: refused with memory free");
        assert!(!h.server.is_fast_path_handoff_pending(slot) && !h.server.endpoint.fast_path_slot_sync_pending(slot), "{case}");
        assert!(h.server.endpoint.fast_path_slot_is_closed(slot), "{case}");
        let fast_path = h.server.fast_path.as_ref().unwrap();
        assert!(fast_path.conn_tx_fifo[slot as usize].is_empty() && !fast_path.conn_has_pending_rx(conn_slot), "{case}");
        let now = h.tick(10);
        h.server.drive_step(now, BUDGET);
        let drops = h.server.stack_counters().drops;
        let expected = if missing == "flight" { (1, 0) } else { (0, 1) };
        assert_eq!((drops[FastPathFlightMismatch], drops[FastPathRxRewind]), expected, "{case}");
        assert_eq!(flags_sent_by_server(&h).iter().filter(|&&(_, f)| f & RST != 0).count(), 1, "{case}");
        assert!(drain_all_events(&mut h.server).iter().any(|e| matches!(e, Event::Closed { .. })), "{case}");
        // What is read before the error is the start of the stream, never something past a gap.
        let (mut got, mut buf) = (Vec::new(), [0; 700]);
        while let Ok(n @ 1..) = h.server.try_read_len(h.s, &mut buf) {
            got.extend_from_slice(&buf[..n]);
        }
        assert!(data.starts_with(&got), "{case}");
    }
}

/// What a read leaves is news, also of a connection that left the fast path while the stack had no memory for its
/// unread data.
#[test]
fn what_a_read_leaves_off_the_fast_path_is_due() {
    let mut h = FastPathHarness::graduated(|_| {}, |_| {}, false, 7_950);
    h.exchange_transparent_rpc(b"ping", b"pong");
    h.client.write_whole(h.c, b"unread", WriteOptions::default());
    for _ in 0..2 { h.step(1_000); }
    let slot = h.server_core_slot();
    let limit = h.server.config.tcp.max_buffer_bytes;
    h.server.endpoint.set_embedding_charge(limit);
    assert!(h.server.endpoint.fast_path_invalidate_slot(slot).is_some());
    let now = h.now;
    h.server.drive_step(now, BUDGET);
    drain_all_events(&mut h.server);
    assert!(!h.server_fast_ok() && h.server.next_deadline().is_none_or(|at| at > now));

    assert_eq!(h.server.try_read_len(h.s, &mut [0; 2]).unwrap(), 2);
    assert_eq!(h.server.next_deadline(), Some(now));
    assert_eq!(h.server.try_read_len(h.s, &mut [0; 64]).unwrap(), 4);
    assert!(h.server.next_deadline().is_none_or(|at| at > now));
}

/// The paths that hold an ACK back for the reader: the fast path, and the stack's own.
const PATHS: [bool; 2] = [true, false];

/// `pair` with timestamps, on the fast path or kept off it by a keepalive.
fn pair_on(fast: bool, adaptive: bool, port: u16) -> FastPathHarness {
    let mut h = pair(adaptive, true, port);
    if !fast {
        let core = h.server_core();
        h.server.endpoint.set_keepalive(core, Some(ntcp::KeepaliveConfig::default())).unwrap();
        h.server.sync_fast_path_conn_to_cold(core);
        for _ in 0..4 {
            h.exchange_transparent_rpc(b"ping", b"pong");
        }
    }
    assert_eq!(h.server_fast_ok(), fast);
    h
}

/// `unread_request`, and the next drive, which sends what the arrival asked for.
fn small_unread(h: &mut FastPathHarness, data: &[u8]) {
    unread_request(h, data);
    let now = h.now;
    h.server.drive_step(now, BUDGET);
}

#[test]
fn a_due_ack_for_several_unread_segments_keeps_the_connection_off_the_fast_path() {
    let mut h = pair_on(false, false, 7699);
    small_unread(&mut h, b"first");
    let due = h.server.next_deadline().unwrap();
    small_unread(&mut h, b"second");
    // Let the delay expire while the stack has no transmit budget.
    h.server.drive_step(due, WorkBudget::new(64, 0, 64, 64));
    assert!(sent_by_server(&h).is_empty());
    let core = h.server_core();
    h.server.endpoint.set_keepalive(core, None).unwrap();
    h.server.maybe_graduate_fast_path(core);
    assert!(!h.server_fast_ok(), "the ACK is due now and cannot wait for a reader");
    h.server.drive_step(due, BUDGET);
    assert_eq!(sent_by_server(&h).len(), 1);
    h.client.drive_step(due, BUDGET);
    assert_eq!(h.client.transport_info(h.c).unwrap().unacked, 0);
}

#[test]
fn small_segments_left_unread_are_acked_by_the_answer() {
    for (i, fast) in PATHS.into_iter().enumerate() {
        for (j, adaptive) in [false, true].into_iter().enumerate() {
            let case = format!("fast {fast}, adaptive {adaptive}");
            let mut h = pair_on(fast, adaptive, 7600 + (2 * i + j) as u16);
            for query in [b"first ", b"second", b"third "] {
                small_unread(&mut h, query);
                assert_eq!(sent_by_server(&h), [], "{case}");
            }
            // One query is read and answered, two are still unread. The answer acknowledges all.
            let mut query = [0; 6];
            assert_eq!((h.server.try_read_len(h.s, &mut query).unwrap(), &query), (6, b"first "));
            let now = h.now;
            h.server.write_turn(h.s, b"answer", true, || now).unwrap();
            h.server.drive_step(now, BUDGET);
            assert_eq!(sent_by_server(&h).iter().map(|&(_, len)| len).collect::<Vec<_>>(), [6], "{case}");
            h.client.drive_step(now, BUDGET);
            assert_eq!(h.client.transport_info(h.c).unwrap().unacked, 0, "{case}");
            assert_eq!(h.read_server_str(), b"secondthird ");
            h.server.drive_step(now, BUDGET);
            assert_eq!((sent_by_server(&h), h.server_fast_ok()), (vec![], fast), "{case}: nothing is owed any more");
        }
    }
}

#[test]
fn the_read_that_takes_the_last_small_segment_asks_for_the_ack() {
    for (i, fast) in PATHS.into_iter().enumerate() {
        for (j, whole) in [false, true].into_iter().enumerate() {
            let case = format!("fast {fast}, one read {whole}");
            let mut h = pair_on(fast, false, 7610 + (2 * i + j) as u16);
            small_unread(&mut h, b"first");
            small_unread(&mut h, b"second");
            let now = h.now;
            if !whole {
                let mut part = [0; 7];
                assert_eq!(h.server.try_read_len(h.s, &mut part).unwrap(), 7);
                h.server.drive_step(now, BUDGET);
                assert_eq!(sent_by_server(&h), [], "{case}: some of it is unread");
            }
            assert_eq!(h.read_server_str().len(), if whole { 11 } else { 4 });
            h.server.drive_step(now, BUDGET);
            assert_eq!(sent_by_server(&h).iter().map(|&(_, len)| len).collect::<Vec<_>>(), [0], "{case}");
            h.client.drive_step(now, BUDGET);
            assert_eq!(h.client.transport_info(h.c).unwrap().unacked, 0, "{case}");
            assert_eq!(h.server_fast_ok(), fast, "{case}");
        }
    }
}

/// RFC 5681, section 4.2: at the latest 500 ms after the first segment that is not acknowledged.
#[test]
fn an_ack_that_waits_for_the_reader_is_due_with_the_first_segment() {
    for (i, fast) in PATHS.into_iter().enumerate() {
        for (j, adaptive) in [false, true].into_iter().enumerate() {
            let case = format!("fast {fast}, adaptive {adaptive}");
            let mut h = pair_on(fast, adaptive, 7620 + (2 * i + j) as u16);
            small_unread(&mut h, b"first");
            let due = h.server.next_deadline().unwrap();
            assert!(due > h.now + us_to_ticks(&h.server, 3_000), "{case}");
            for query in [b"second", b"third "] {
                small_unread(&mut h, query);
                assert_eq!(h.server.next_deadline(), Some(due), "{case}: a later segment moved the time");
            }
            h.server.drive_step(due - 1, BUDGET);
            assert_eq!(sent_by_server(&h), [], "{case}");
            h.server.drive_step(due, BUDGET);
            h.server.drive_step(due, BUDGET);
            assert_eq!(sent_by_server(&h).iter().map(|&(_, len)| len).collect::<Vec<_>>(), [0], "{case}");
            h.client.drive_step(due, BUDGET);
            assert_eq!(h.client.transport_info(h.c).unwrap().unacked, 0, "{case}");
            assert_eq!(h.read_server_str(), b"firstsecondthird ");
        }
    }
}

/// How a connection that owes the ACK of one segment comes to the fast path.
#[derive(Clone, Copy, Debug)]
enum Move {
    /// The segment is unread, or was read before.
    Unread,
    Read,
    /// The read that takes it brings the connection back.
    WithTheRead,
    /// An answer is in flight.
    Flight,
    /// The segment was read with an answer in flight, whose ACK arrives. The stack leaves this move to
    /// us, and we make it with the next read.
    AfterTheAck,
}

/// The first segment's time comes along, whoever kept it before: a second one that arrives just before
/// it doesn't put it off.
#[test]
fn an_ack_owed_at_a_move_to_the_fast_path_stays_due_with_its_segment() {
    let mut late = Vec::new();
    for (i, way) in [Move::Unread, Move::Read, Move::WithTheRead, Move::Flight, Move::AfterTheAck].into_iter().enumerate() {
        for (j, adaptive) in [false, true].into_iter().enumerate() {
            let mut h = pair_on(false, adaptive, 7660 + (2 * i + j) as u16);
            let core = h.server_core();
            if matches!(way, Move::Flight | Move::AfterTheAck) {
                let now = h.tick(1_000);
                // Two segments, which the client acknowledges at once.
                h.server.write_turn(h.s, &[7; 2_000], true, || now).unwrap();
                h.server.drive_step(now, BUDGET);
            }
            let answer = std::mem::take(&mut *h.to_client.borrow_mut());
            small_unread(&mut h, b"first ");
            let delay = h.server.endpoint.fast_path_delayed_ack_us(core.index() as u32);
            let due = h.now + us_to_ticks(&h.server, u64::from(delay));
            // With a flight that is the probe's time.
            assert!(h.server.next_deadline() == Some(due) || !answer.is_empty(), "{way:?}, adaptive {adaptive}");
            if matches!(way, Move::Read | Move::AfterTheAck) {
                assert_eq!(h.read_server_str(), b"first ");
            }
            h.server.endpoint.set_keepalive(core, None).unwrap();
            match way {
                Move::Unread | Move::Read | Move::Flight => h.server.maybe_graduate_fast_path(core),
                Move::WithTheRead => assert_eq!(h.read_server_str(), b"first "),
                Move::AfterTheAck => {
                    h.to_client.borrow_mut().extend(answer);
                    let now = h.tick(10);
                    h.client.drive_step(now, BUDGET);
                    h.server.drive_step(now, BUDGET);
                }
            }
            assert!(h.now < due && sent_by_server(&h).is_empty(), "{way:?}, adaptive {adaptive}: nothing is due yet");
            assert!(h.server_fast_ok() || matches!(way, Move::AfterTheAck), "{way:?}, adaptive {adaptive}: it is back");

            h.now = due - 1;
            h.client.write_turn(h.c, b"second", true, || due - 1).unwrap();
            // The client may have sent the first one again.
            let second = h.to_server.borrow_mut().pop_back().unwrap();
            *h.to_server.borrow_mut() = [second].into();
            h.server.drive_step(due - 1, BUDGET);
            while sent_by_server(&h).is_empty() {
                let now = h.server.next_deadline().expect("an ACK is owed").max(h.server.now);
                h.server.drive_step(now, BUDGET);
            }
            if h.server.now > due {
                late.push(format!("{way:?}, adaptive {adaptive}: {} us", h.server.now - due));
            }
            assert!(h.read_server_str().ends_with(b"second"));
            assert!(h.server_fast_ok() || !matches!(way, Move::AfterTheAck), "{way:?}, adaptive {adaptive}: it is back");
        }
    }
    assert!(late.is_empty(), "later than the first segment's time: {late:#?}");
}

/// RFC 5681, section 4.2: a sender whose path carries only small segments gets an ACK for every second
/// one, too. Its window may be no larger than that.
#[test]
fn a_sender_of_small_full_sized_segments_is_acked_though_its_data_is_unread() {
    for (i, fast) in PATHS.into_iter().enumerate() {
        let small = |cfg: &mut NetworkConfig| cfg.tcp.connection.mss = 128;
        let mut h = FastPathHarness::graduated(small, |_| {}, false, 7650 + i as u16);
        let core = h.server_core();
        // The general path measures the size.
        h.server.endpoint.set_keepalive(core, Some(ntcp::KeepaliveConfig::default())).unwrap();
        h.server.sync_fast_path_conn_to_cold(core);
        let data = make_pattern(1_024, 7, 5);
        let now = h.tick(1_000);
        h.client.write_turn(h.c, &data, true, || now).unwrap();
        let mut got = Vec::new();
        for _ in 0..8 {
            h.step(1_000);
            got.extend(h.read_server_str());
        }
        assert_eq!(got, data);
        if fast {
            h.server.endpoint.set_keepalive(core, None).unwrap();
        }
        for _ in 0..4 {
            h.exchange_transparent_rpc(b"ping", b"pong");
        }
        assert_eq!(h.server_fast_ok(), fast);

        small_unread(&mut h, &data[..256]);
        assert_eq!(sent_by_server(&h).iter().map(|&(_, len)| len).collect::<Vec<_>>(), [0], "fast {fast}");
        assert_eq!(h.read_server_str(), data[..256]);
    }
}

/// The time of an ACK that an answer has carried is not that of the next one.
#[test]
fn after_an_answer_the_delay_starts_anew() {
    for (i, fast) in PATHS.into_iter().enumerate() {
        let mut h = pair_on(fast, false, 7640 + i as u16);
        small_unread(&mut h, b"first ");
        let due = h.server.next_deadline().unwrap();
        small_unread(&mut h, b"second");
        assert_eq!(h.read_server_str(), b"first second");
        let now = h.now;
        h.server.write_turn(h.s, b"answer", true, || now).unwrap();
        h.server.drive_step(now, BUDGET);
        h.client.drive_step(now, BUDGET);
        assert_eq!(h.read_client_str(), b"answer");

        small_unread(&mut h, b"third");
        h.to_client.borrow_mut().clear();
        h.server.drive_step(due, BUDGET);
        assert_eq!(sent_by_server(&h).iter().filter(|&&(_, len)| len == 0).count(), 0, "fast {fast}: due with the first one");
        let later = h.now + us_to_ticks(&h.server, DELACK_US);
        assert!(later > due);
        h.server.drive_step(later, BUDGET);
        h.server.drive_step(later, BUDGET);
        assert_eq!(sent_by_server(&h).iter().filter(|&&(_, len)| len == 0).count(), 1, "fast {fast}");
    }
}

/// RFC 9293, section 3.8.6.3 (SHLD-19): at least every second full-sized segment. The limit stays that of
/// a default segment when larger ones have been measured: the sender's may have become smaller since.
#[test]
fn more_than_a_default_segment_is_acked_though_unread() {
    for (i, fast) in PATHS.into_iter().enumerate() {
        for (j, (len, waits)) in [(268, true), (269, false), (1_400, false)].into_iter().enumerate() {
            for measured in [false, true] {
                let case = format!("fast {fast}, two segments of {len}, larger ones measured {measured}");
                // The general path measures the size.
                let mut h = pair_on(false, false, 7630 + (3 * i + j) as u16);
                let core = h.server_core();
                if measured {
                    let full = make_pattern(8_000, 7, 5);
                    let now = h.tick(1_000);
                    h.client.write_turn(h.c, &full, true, || now).unwrap();
                    let mut got = Vec::new();
                    for _ in 0..8 {
                        h.step(1_000);
                        got.extend(h.read_server_str());
                    }
                    assert_eq!(got, full);
                }
                assert_eq!(h.server.endpoint.transport_info(core).unwrap().received_mss > 1_000, measured, "{case}");
                if fast {
                    h.server.endpoint.set_keepalive(core, None).unwrap();
                }
                for _ in 0..4 {
                    h.exchange_transparent_rpc(b"ping", b"pong");
                }
                assert_eq!(h.server_fast_ok(), fast, "{case}");

                let data = make_pattern(2 * len, 7, 3);
                small_unread(&mut h, &data[..len]);
                assert_eq!(sent_by_server(&h), [], "{case}");
                small_unread(&mut h, &data[len..]);
                assert_eq!(sent_by_server(&h).len(), usize::from(!waits), "{case}");
                assert_eq!(h.read_server_str(), data);
            }
        }
    }
}

/// The ACK for one segment, owed as the connection comes to the fast path, is due when it was, whatever
/// arrives there: with a flight or without, and with that segment read or not.
#[test]
fn a_move_to_the_fast_path_keeps_the_first_segments_time() {
    for (i, (read, flight)) in [(false, false), (true, false), (false, true), (true, true)].into_iter().enumerate() {
        let case = format!("first segment read {read}, flight {flight}");
        let mut h = pair_on(false, false, 7660 + i as u16);
        if flight {
            let now = h.now;
            h.server.write_turn(h.s, b"news", true, || now).unwrap();
            h.server.drive_step(now, BUDGET);
        }
        small_unread(&mut h, b"first ");
        h.to_client.borrow_mut().clear();
        let due = h.server.next_deadline().unwrap();
        if read {
            assert_eq!(h.read_server_str(), b"first ");
        }
        let core = h.server_core();
        h.server.endpoint.set_keepalive(core, None).unwrap();
        h.server.maybe_graduate_fast_path(core);
        assert!(h.server_fast_ok(), "{case}");

        // `unread_request` lets 1 ms pass.
        h.now = due - us_to_ticks(&h.server, 1_100);
        small_unread(&mut h, b"second");
        assert_eq!(sent_by_server(&h), [], "{case}");
        assert_eq!(h.server.next_deadline(), Some(due), "{case}");
        h.server.drive_step(due, BUDGET);
        h.server.drive_step(due, BUDGET);
        assert_eq!(sent_by_server(&h).iter().map(|&(_, len)| len).collect::<Vec<_>>(), [0], "{case}");
    }
}

/// Two small segments in one burst. Without a delay, and with quick ACKs on, nothing waits for the reader.
#[test]
fn small_unread_segments_are_acked_at_once_without_a_delay_and_with_quick_acks() {
    for (i, quick) in [false, true].into_iter().enumerate() {
        let mut h = if quick {
            let mut h = pair_on(true, true, 7670);
            // Longer than the RTO: the receiver goes back to quick ACKs.
            h.tick(3_000_000);
            h
        } else {
            FastPathHarness::graduated(|_| {}, |cfg| cfg.tcp.connection.delayed_ack_us = 0, false, 7671)
        };
        let now = h.tick(1_000);
        for query in [b"first ", b"second"] {
            h.client.write_turn(h.c, query, true, || now).unwrap();
        }
        h.server.drive_step(now, BUDGET);
        h.server.drive_step(now, BUDGET);
        assert!(h.server_fast_ok(), "case {i}");
        let acks = sent_by_server(&h);
        assert!(!acks.is_empty() && acks.iter().all(|&(_, len)| len == 0), "quick {quick}: {acks:?}");
        h.client.drive_step(now, BUDGET);
        assert_eq!(h.client.transport_info(h.c).unwrap().unacked, 0, "quick {quick}");
    }
}

/// The read that takes the last octet asks for the ACK also if it takes frames: from the small slot, from
/// the queue, and of a connection that came to the fast path with both segments unread.
#[test]
fn a_frame_read_that_takes_the_last_small_segment_asks_for_the_ack() {
    for (i, (len, moved)) in [(20, false), (200, false), (20, true)].into_iter().enumerate() {
        let case = format!("two segments of {len}, unread before the move {moved}");
        let mut h = pair_on(!moved, false, 7680 + i as u16);
        let data = make_pattern(2 * len, 7, 3);
        small_unread(&mut h, &data[..len]);
        small_unread(&mut h, &data[len..]);
        if moved {
            let core = h.server_core();
            h.server.endpoint.set_keepalive(core, None).unwrap();
            h.server.maybe_graduate_fast_path(core);
        }
        assert!(h.server_fast_ok(), "{case}");
        assert_eq!(sent_by_server(&h), [], "{case}");
        assert_eq!(read_all_frames(&mut h.server, h.s), data, "{case}");
        let now = h.now;
        h.server.drive_step(now, BUDGET);
        assert_eq!(sent_by_server(&h).iter().map(|&(_, len)| len).collect::<Vec<_>>(), [0], "{case}");
    }
}

/// A FIN behind segments whose ACK waits for their reader is answered at once.
#[test]
fn a_fin_does_not_wait_for_the_reader_of_small_segments() {
    for (i, fast) in PATHS.into_iter().enumerate() {
        for (j, adaptive) in [false, true].into_iter().enumerate() {
            let case = format!("fast {fast}, adaptive {adaptive}");
            let mut h = pair_on(fast, adaptive, 7690 + (2 * i + j) as u16);
            small_unread(&mut h, b"first ");
            small_unread(&mut h, b"second");
            assert_eq!(sent_by_server(&h), [], "{case}");
            h.client.shutdown_write(h.c).unwrap();
            let now = h.now;
            h.client.drive_step(now, BUDGET);
            h.server.drive_step(now, BUDGET);
            h.server.drive_step(now, BUDGET);
            assert_eq!(sent_by_server(&h).iter().map(|&(_, len)| len).collect::<Vec<_>>(), [0], "{case}");
            assert_eq!(h.read_server_str(), b"first second", "{case}");
        }
    }
}

/// What one unread device frame counts against the budget.
const EACH: usize = FRAME as usize + ntcp::FAST_PATH_RX_ENTRY_TRUESIZE;

/// What waits with the adapter counts against the budget from the end of its burst until it is read,
/// or gone with its connection. The stack counts no more for it.
#[test]
fn unread_data_is_charged_until_it_is_read_or_gone() {
    for (i, way) in ["read", "frames", "in parts", "leave", "close", "abort"].into_iter().enumerate() {
        let mut h = pair_with_device_frames(262_144, 8_110 + i as u16);
        let charged = |h: &FastPathHarness| h.server.endpoint.buffer_bytes();
        let base = charged(&h);
        let data = make_pattern(900, 7, 5);
        assert_eq!(unread_requests(&mut h, &data, 300), 900, "{way}");
        assert_eq!((unread_in(&h), charged(&h)), ((0, 900), base + 3 * EACH), "{way}");
        match way {
            "read" => assert!(h.read_server_str() == data),
            "frames" => assert!(read_all_frames(&mut h.server, h.s) == data),
            "in parts" => {
                for (octets, left) in [(100, 3), (300, 2), (200, 1), (299, 1), (1, 0)] {
                    assert_eq!(h.server.try_read_len(h.s, &mut vec![0; octets]).unwrap(), octets);
                    assert_eq!(charged(&h), base + left * EACH, "after {octets}");
                }
            }
            "leave" => {
                leave(&mut h);
                assert_eq!(unread_in(&h), (900, 0));
                let now = charged(&h);
                assert!((base + 3 * FRAME as usize..=base + 3 * EACH).contains(&now), "{base} {now}");
                continue;
            }
            _ => {
                if way == "close" { h.server.close(h.s).unwrap() } else { h.server.abort(h.s).unwrap() }
                let now = h.tick(10);
                h.server.drive_step(now, BUDGET);
                assert!(charged(&h) <= base, "{way}: {base} {}", charged(&h));
                continue;
            }
        }
        assert_eq!(charged(&h), base, "{way}");
    }
}

/// A pair on the fast path whose server has a budget of 1 MiB, with pressure only at its end, so that
/// nothing but the budget itself keeps the connection from receiving.
fn pair_with_a_full_budget(connections: usize, port: u16) -> (FastPathHarness, Vec<(ConnId, ConnId)>) {
    let mut h = FastPathHarness::builder().port(port).server_rx_truesize(FRAME).build_with(
        |_| {},
        |cfg| {
            (cfg.tcp.connection.receive_capacity, cfg.tcp.connection.receive_capacity_max) = (262_144, 0);
            cfg.tcp.max_buffer_bytes = LIMIT;
            (cfg.tcp.buffer_low_bytes, cfg.tcp.buffer_pressure_bytes) = (Some(LIMIT - 1), Some(LIMIT));
        },
    );
    h.graduate_adaptive_ack();
    let mut pairs = vec![(h.c, h.s)];
    for _ in 1..connections {
        let pair = h.connect_extra();
        h.graduate_zero_cold_tx(&[pair]);
        pairs.push(pair);
    }
    let fast = |id: ConnId| {
        let core = h.server.connections[id.slot()].value.as_ref().unwrap().core;
        h.server.endpoint.fast_path_slot_hot(core.index() as u32).is_some_and(|hot| hot.fast_ok())
    };
    assert!(pairs.iter().all(|&(_, s)| fast(s)));
    (h, pairs)
}

const LIMIT: usize = 1 << 20;

/// Leaves room for `octets` in the server's ordinary budget (below reserves).
fn leave_room(h: &mut FastPathHarness, octets: usize) {
    h.server.endpoint.set_embedding_charge(0);
    let room = h.server.endpoint.buffer_room();
    h.server.endpoint.set_embedding_charge(room - octets);
    assert_eq!(h.server.endpoint.buffer_room(), octets);
}

/// `count` segments of 300 octets of `data` leave the client of `pair` at once.
fn segments_at_once(h: &mut FastPathHarness, c: ConnId, data: &[u8]) {
    let now = h.now;
    h.client.set_nodelay(c, true).unwrap();
    for part in data.chunks(300) {
        assert_eq!(h.client.write_turn(c, part, true, || now).unwrap().0, part.len());
    }
    assert_eq!(h.client.transport_info(c).unwrap().notsent_bytes, 0);
}

/// Of a burst that doesn't fit, the server takes what there is room for, and the first segment in any
/// case. It acknowledges no octet that it doesn't keep, so the peer sends the others again.
#[test]
fn a_burst_at_the_limit_loses_nothing_that_was_acknowledged() {
    for (i, frames) in [0, 1, 2, 5, 8, 12].into_iter().enumerate() {
        for less in [0, 1] {
            let (mut h, _) = pair_with_a_full_budget(1, 8_120 + 2 * i as u16 + less as u16);
            let room = (frames * EACH).saturating_sub(less);
            let fit = room / EACH;
            leave_room(&mut h, room);
            let acknowledged = |h: &FastPathHarness| {
                let core = h.client.connections[h.c.slot()].value.as_ref().unwrap().core;
                h.client.endpoint.acknowledged(core).unwrap()
            };
            let before = acknowledged(&h);
            let data = make_pattern(8 * 300, 7, 5);
            h.tick(1_000);
            let c = h.c;
            segments_at_once(&mut h, c, &data);
            for step in 0..4 {
                let now = h.tick(if step == 0 { 0 } else { 100 });
                h.server.drive_step(now, BUDGET);
                h.client.drive_step(now, BUDGET);
                let charged = h.charged();
                assert!(charged <= LIMIT, "room for {room}: {} beyond", charged - LIMIT);
                let (stack, adapter) = unread_in(&h);
                assert!(acknowledged(&h) - before <= (stack + adapter) as u64, "room for {room}");
                assert!(stack + adapter >= fit.clamp(1, 8) * 300, "room for {room}: {stack} + {adapter}");
            }
            leave_room(&mut h, LIMIT / 2);
            let mut got = Vec::new();
            for _ in 0..200 {
                got.extend(h.read_server_str());
                if got.len() >= data.len() { break; }
                h.step(20_000);
            }
            assert!(got == data, "room for {room}: {} of {}", got.len(), data.len());
        }
    }
}

/// Each connection with nothing unread gets its one segment at a full limit, whatever the others of
/// the burst took before, and none gets a second one. The first refusal takes a connection off the fast
/// path, where the stack keeps to the same rule.
#[test]
fn at_the_limit_each_connection_gets_one_segment() {
    for (i, (segments, refused)) in [(1, 0), (3, 3)].into_iter().enumerate() {
        let (mut h, pairs) = pair_with_a_full_budget(3, 8_134 + i as u16);
        leave_room(&mut h, 0);
        h.tick(1_000);
        let data = make_pattern(segments * 300, 7, 5);
        for &(c, _) in &pairs {
            segments_at_once(&mut h, c, &data);
        }
        for _ in 0..2 {
            let now = h.tick(10);
            h.server.drive_step(now, BUDGET);
        }
        for &(_, s) in &pairs {
            assert_eq!(read_all_len(&mut h.server, s), data[..300], "{segments} segments");
        }
        let no_memory = FastPathRxFallbackReason::NoMemory.index();
        assert_eq!(h.server.fast_path_stats().rx_fallbacks[no_memory], refused, "{segments} segments");
    }
}

/// A segment without data needs no memory, and is taken as ever.
#[test]
fn an_ack_at_the_limit_stays_on_the_fast_path() {
    let (mut h, _) = pair_with_a_full_budget(1, 8_136);
    let now = h.tick(1_000);
    h.server.write_turn(h.s, b"reply", true, || now).unwrap();
    h.client.drive_step(now, BUDGET);
    leave_room(&mut h, 0);
    assert_eq!(h.read_client_str(), b"reply");
    let now = h.tick(300_000);
    h.client.drive_step(now, BUDGET);
    h.server.drive_step(now, BUDGET);
    assert_eq!((h.server.transport_info(h.s).unwrap().unacked, h.server_fast_ok()), (0, true));
    assert_eq!(h.server.fast_path_stats().rx_fallbacks[FastPathRxFallbackReason::NoMemory.index()], 0);
}

/// Until its end, what a burst brought keeps its room: nobody can take it between the drive and the
/// charge. What was read by then is free again, and a writer that waits for it hears of it.
#[test]
fn a_burst_keeps_its_room_until_its_end() {
    for (i, read) in [false, true].into_iter().enumerate() {
        let (mut h, _) = pair_with_a_full_budget(1, 8_137 + i as u16);
        leave_room(&mut h, 5 * EACH);
        h.tick(1_000);
        let c = h.c;
        segments_at_once(&mut h, c, &make_pattern(4 * 300, 7, 5));
        let now = h.now;
        h.server.drive_step(now, BUDGET);
        assert_eq!(h.server.endpoint.buffer_room(), EACH, "read {read}");
        if read { assert_eq!(h.read_server_str().len(), 1_200); }
        assert_eq!(h.server.endpoint.buffer_room(), EACH, "read {read}");
        let now = h.tick(10);
        h.server.drive_step(now, BUDGET);
        assert_eq!(h.server.endpoint.buffer_room(), if read { 5 * EACH } else { EACH }, "read {read}");
    }
}

/// The adapter holds a short request inline, where it counts nothing. The frame that it becomes on its
/// way to the stack is counted before the move, which is therefore not refused, however full the budget.
#[test]
fn a_small_unread_request_moves_at_a_full_limit() {
    let mut h = pair(false, true, 7_398);
    let (core, data) = (h.server_core(), make_pattern(256, 7, 3));
    unread_request(&mut h, &data);
    let limit = fill_the_budget(&mut h);
    let before = h.server.endpoint.buffer_bytes();
    assert!(h.server.sync_fast_path_conn_to_cold(core));
    assert_eq!(unread_in(&h), (data.len(), 0));
    // The octets, 64 for the frame, and the first four places of the queue at 24 each, paid from the reserve.
    assert_eq!(h.server.endpoint.buffer_bytes(), before + 256 + 64 + 4 * 24);
    assert!(h.server.endpoint.buffer_bytes() <= limit);
    assert_eq!(h.read_server_str(), data);
}

/// An application may write its reply before it reads what else has come. With nothing queued it always
/// gets one segment, also if a small request that it leaves unread has to move for that.
#[test]
fn a_reply_passes_a_small_unread_request_at_a_full_limit() {
    let mut h = pair(false, true, 7_399);
    let (request, reply) = (make_pattern(100, 7, 3), make_pattern(5_000, 5, 9));
    unread_request(&mut h, &request);
    fill_the_budget(&mut h);
    let (mut sent, mut got) = (0, Vec::new());
    // Four segments, one at a time, each acknowledged after 40 ms at the latest.
    for _ in 0..200 {
        if sent < reply.len() && let Ok(write) = h.server.try_write(h.s, &reply[sent..], crate::WriteOptions::default()) {
            sent += write.accepted;
        }
        h.step(1_000);
        got.extend(h.read_client_str());
    }
    assert!(got == reply, "{} of {}", got.len(), reply.len());
    assert_eq!(h.read_server_str(), request);
}

/// Leaves no ordinary room in the server's budget, keeping only reserves. Gives the limit.
fn fill_the_budget(h: &mut FastPathHarness) -> usize {
    let now = h.tick(10);
    h.server.drive_step(now, BUDGET);
    let limit = h.server.config.tcp.max_buffer_bytes;
    h.server.endpoint.set_embedding_charge(0);
    let room = h.server.endpoint.buffer_room();
    h.server.endpoint.set_embedding_charge(room);
    assert_eq!(h.server.endpoint.buffer_room(), 0);
    limit
}

#[test]
fn three_hundred_connections_at_full_limit_send_and_receive_one_segment() {
    const N: usize = 300;
    const LIMIT_300: usize = 2 << 20;
    const PAYLOAD_LEN: usize = 1_448;
    for (idx, pressure_eq_limit) in [false, true].into_iter().enumerate() {
        let mut h = FastPathHarness::builder()
            .port(8_160 + idx as u16)
            .server_rx_truesize(FRAME)
            .build_with(
                |cfg| {
                    cfg.tcp.max_connections = N + 8;
                    cfg.tcp.max_buffer_bytes = 32 << 20;
                },
                |cfg| {
                    cfg.tcp.max_connections = N + 8;
                    cfg.tcp.max_buffer_bytes = LIMIT_300;
                    if pressure_eq_limit {
                        cfg.tcp.buffer_low_bytes = Some(LIMIT_300 - 1);
                        cfg.tcp.buffer_pressure_bytes = Some(LIMIT_300);
                    }
                },
            );
        let mut pairs = Vec::with_capacity(N);
        pairs.push((h.c, h.s));
        while pairs.len() < N {
            let batch = (N - pairs.len()).min(32);
            let mut clients = Vec::with_capacity(batch);
            for _ in 0..batch {
                clients.push(h.client.connect(h.peer_addr).unwrap());
            }
            let mut accepted = Vec::with_capacity(batch);
            for _ in 0..200 {
                let now = h.tick(1_000);
                h.client.drive_step(now, BUDGET);
                h.server.drive_step(now, BUDGET);
                while let Ok(s) = h.server.accept(h.listener) {
                    accepted.push(s);
                }
                if accepted.len() == batch {
                    break;
                }
            }
            assert_eq!(accepted.len(), batch, "pressure_eq_limit={pressure_eq_limit}: accept stalled");
            for (&c, &s) in clients.iter().zip(&accepted) {
                h.client.set_nodelay(c, true).unwrap();
                h.server.set_nodelay(s, true).unwrap();
                pairs.push((c, s));
            }
            drain_all_events(&mut h.client);
            drain_all_events(&mut h.server);
        }
        // Finish all handshake ACKs so every connection is idle and Established.
        for _ in 0..10 {
            let now = h.tick(1_000);
            h.client.drive_step(now, BUDGET);
            h.server.drive_step(now, BUDGET);
        }
        // Fill all ordinary room on the server so buffer_room() == 0.
        let room = h.server.endpoint.buffer_room();
        h.server.endpoint.set_embedding_charge(h.server.icmp_charge + room);
        assert_eq!(h.server.endpoint.buffer_room(), 0);

        // All 300 connections simultaneously receive one segment and send one segment.
        let c2s = make_pattern(PAYLOAD_LEN, 11, 3);
        let s2c = make_pattern(PAYLOAD_LEN, 17, 5);
        for &(c, _) in &pairs {
            let w = h.client.try_write(c, &c2s, crate::WriteOptions::default()).unwrap();
            assert_eq!(w.accepted, PAYLOAD_LEN);
        }
        let mut s_written = vec![0usize; N];
        for (k, &(_, s)) in pairs.iter().enumerate() {
            let w = h.server.try_write(s, &s2c, crate::WriteOptions::default()).unwrap();
            assert!(w.accepted > 0, "pressure_eq_limit={pressure_eq_limit}: conn {k} stalled on first send");
            s_written[k] = w.accepted;
            let charged = h.charged();
            assert!(
                charged <= LIMIT_300,
                "pressure_eq_limit={pressure_eq_limit}: after write {k}, charged {charged} > limit {LIMIT_300}"
            );
        }
        // Pump traffic while holding all 300 segments simultaneously in server RX before reading,
        // and verify charged never exceeds LIMIT_300 at any step!
        let mut s_got = vec![Vec::new(); N];
        let mut c_got = vec![Vec::new(); N];
        for step in 0..80 {
            let now = h.tick(1_000);
            h.client.drive_step(now, BUDGET);
            h.server.drive_step(now, BUDGET);
            let charged = h.charged();
            assert!(
                charged <= LIMIT_300,
                "pressure_eq_limit={pressure_eq_limit}: step {step}, charged {charged} > limit {LIMIT_300}"
            );
            // After all 300 connections have had a chance to hold 1 RX + 1 TX at once (step >= 10),
            // start draining reads on both sides and finishing any remaining bytes.
            if step >= 10 {
                for (k, &(c, s)) in pairs.iter().enumerate() {
                    c_got[k].extend(read_all_len(&mut h.client, c));
                    s_got[k].extend(read_all_len(&mut h.server, s));
                    if s_written[k] < PAYLOAD_LEN
                        && let Ok(w) = h.server.try_write(s, &s2c[s_written[k]..], crate::WriteOptions::default())
                    {
                        s_written[k] += w.accepted;
                    }
                }
            }
            if c_got.iter().all(|v| v.len() == PAYLOAD_LEN) && s_got.iter().all(|v| v.len() == PAYLOAD_LEN) {
                break;
            }
        }
        for k in 0..N {
            assert_eq!(c_got[k], s2c, "pressure_eq_limit={pressure_eq_limit}: client {k} missing server data");
            assert_eq!(s_got[k], c2s, "pressure_eq_limit={pressure_eq_limit}: server {k} missing client data");
        }
    }
}

#[test]
fn open_refused_when_reserve_does_not_fit_and_close_returns_reserve() {
    const CAP_CONNS: usize = 4;
    let (exact_limit, per_conn_reserve) = {
        let probe = FastPathHarness::builder()
            .port(8_162)
            .connect(false)
            .server_rx_truesize(FRAME)
            .build_with(
                |cfg| cfg.tcp.max_connections = CAP_CONNS + 4,
                |cfg| cfg.tcp.max_connections = CAP_CONNS + 4,
            );
        (
            probe.budget_beside_stores(CAP_CONNS),
            probe.server.config.tcp.connection_reserve(probe.server.config.rx_frame_charge(&probe.server.io)),
        )
    };
    let mut h = FastPathHarness::builder()
        .port(8_163)
        .connect(false)
        .server_rx_truesize(FRAME)
        .build_with(
            |cfg| {
                cfg.tcp.max_connections = CAP_CONNS + 4;
                cfg.tcp.max_buffer_bytes = 8 << 20;
            },
            |cfg| {
                cfg.tcp.max_connections = CAP_CONNS + 4;
                cfg.tcp.max_buffer_bytes = exact_limit;
            },
        );
    assert_eq!(h.server.buffer_reserve_bytes(), 0);

    // Open CAP_CONNS connections: all fit with their reserves.
    let mut pairs = Vec::new();
    for _ in 0..CAP_CONNS {
        let c = h.client.connect(h.peer_addr).unwrap();
        let mut s = None;
        for _ in 0..20 {
            let now = h.tick(1_000);
            h.client.drive_step(now, BUDGET);
            h.server.drive_step(now, BUDGET);
            if let Ok(id) = h.server.accept(h.listener) {
                s = Some(id);
                break;
            }
        }
        pairs.push((c, s.expect("accepted")));
    }
    assert_eq!(
        h.server.buffer_reserve_bytes(),
        ntcp::EndpointConfig::network_reserve() + CAP_CONNS * per_conn_reserve
    );
    assert_eq!(h.server.endpoint.buffer_room(), 0);
    assert_eq!(h.server.stack_counters().memory_refused_opens, 0);

    // One more open (active connect AND passive SYN) is refused and counted in memory_refused_opens.
    let peer_on_client = std::net::SocketAddr::new(h.client.config.local_address, 9999);
    assert!(matches!(h.server.connect(peer_on_client), Err(crate::Error::NoMemory)));
    assert_eq!(h.server.stack_counters().memory_refused_opens, 1);

    let extra_c = h.client.connect(h.peer_addr).unwrap();
    let now = h.tick(1_000);
    h.client.drive_step(now, BUDGET);
    h.server.drive_step(now, BUDGET);
    assert_eq!(h.server.stack_counters().memory_refused_opens, 2);
    h.client.abort(extra_c).unwrap();
    let now = h.tick(1_000);
    h.client.drive_step(now, BUDGET);
    h.server.drive_step(now, BUDGET);

    // Closing and reclaiming one connection returns its reserve so a fresh connection fits.
    let (c0, s0) = pairs.remove(0);
    h.client.abort(c0).unwrap();
    h.server.abort(s0).unwrap();
    for _ in 0..10 {
        let now = h.tick(1_000);
        h.client.drive_step(now, BUDGET);
        h.server.drive_step(now, BUDGET);
        drain_all_events(&mut h.client);
        drain_all_events(&mut h.server);
    }
    assert_eq!(
        h.server.buffer_reserve_bytes(),
        ntcp::EndpointConfig::network_reserve() + (CAP_CONNS - 1) * per_conn_reserve,
        "abort/reclaim must return the closed connection's reserve"
    );

    let c_new = h.client.connect(h.peer_addr).unwrap();
    let mut s_new = None;
    for _ in 0..20 {
        let now = h.tick(1_000);
        h.client.drive_step(now, BUDGET);
        h.server.drive_step(now, BUDGET);
        if let Ok(id) = h.server.accept(h.listener) {
            s_new = Some(id);
            break;
        }
    }
    let s_new = s_new.expect("reopened connection must fit after reserve is returned");
    pairs.push((c_new, s_new));
    assert_eq!(
        h.server.buffer_reserve_bytes(),
        ntcp::EndpointConfig::network_reserve() + CAP_CONNS * per_conn_reserve
    );

    // Closing all connections returns NETWORK_RESERVE too.
    for (c, s) in pairs {
        h.client.abort(c).unwrap();
        h.server.abort(s).unwrap();
    }
    for _ in 0..10 {
        let now = h.tick(1_000);
        h.client.drive_step(now, BUDGET);
        h.server.drive_step(now, BUDGET);
        drain_all_events(&mut h.client);
        drain_all_events(&mut h.server);
    }
    assert_eq!(h.server.buffer_reserve_bytes(), 0);
}

/// Says which seed it was if its run panics, wherever that is.
struct Seed(u64);
impl Drop for Seed {
    fn drop(&mut self) {
        if std::thread::panicking() { eprintln!("seed {}", self.0); }
    }
}

/// One of the connections of the randomized multi-connection traffic test: what each end has written, read, and closed.
struct Both {
    ends: [ConnId; 2],
    client_port: u16,
    sent: [usize; 2],
    got: [usize; 2],
    shut: [bool; 2],
    closed: [bool; 2],
    server_acked_last: bool,
    /// Sequence number behind the client's last octet that went to the server.
    data_end: Option<u32>,
    /// Highest ACK number the server sent.
    acked: Option<u32>,
    ack_due: Option<u64>,
}

impl Both {
    fn client_sent(&mut self, end: u32) {
        self.server_acked_last = false;
        if self.data_end.is_none_or(|last| end.wrapping_sub(last) as i32 > 0) { self.data_end = Some(end); }
    }

    /// Takes a frame with an ACK or a RST as the server sends it. It counts even if it gets lost.
    fn server_sent(&mut self, f: &[u8]) {
        self.server_acked_last = true;
        let ack = u32::from_be_bytes(f[42..46].try_into().unwrap());
        if f[47] & 0x10 != 0 && self.acked.is_none_or(|last| ack.wrapping_sub(last) as i32 > 0) { self.acked = Some(ack); }
        if f[47] & 0x04 != 0 || !self.owes_ack() { self.ack_due = None; }
    }

    /// Whether the server has sent no ACK yet for some of the client's data. A duplicate owes none again.
    fn owes_ack(&self) -> bool {
        self.data_end.is_some_and(|end| self.acked.is_none_or(|acked| end.wrapping_sub(acked) as i32 > 0))
    }
}

/// Fixed overrides for `run_random_traffic`; `None` fields are drawn from the seed.
#[derive(Clone, Copy, Default)]
struct TrafficOverrides {
    n_conns: Option<usize>,
    tight: Option<bool>,
    lossy: Option<bool>,
    concurrent_peer: bool,
}

/// Runs one randomized `1..=64`-connection traffic simulation seeded by `seed`, drawing memory regime (tight vs ample),
/// packet loss (`0` vs `1/16`), TCP timestamps, SACK, autocorking, device frames vs heap copies, TSO/chunk pool,
/// TX ring backpressure, shared memory group, and connection count from `seed`.
fn run_random_traffic(seed: u64, data: &[u8], ov: TrafficOverrides) {
    let _seed = Seed(seed);
    let mut state = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    state = (state ^ (state >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    state = (state ^ (state >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    state = (state ^ (state >> 31)) | 1;
    let mut random = move |n: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 33) as usize % n
    };
    let tight = ov.tight.unwrap_or_else(|| random(2) == 0);
    let lossy = ov.lossy.unwrap_or_else(|| random(2) == 0);
    let timestamps = random(2) == 0;
    let sack = random(2) == 0;
    let autocorking = random(2) == 0;
    let frames = random(2) == 0;
    let tso = ov.tight.is_none() && random(2) == 0;
    let chunk_size = [4_096, 16_384, 65_536][random(3)];
    let chunk_limit = 2 + random(4);
    let pressure_band = random(2) == 0;
    let backpressure = ov.tight.is_none() && random(2) == 0;
    let retained_cap = (backpressure && random(2) == 0).then(|| 1 + random(4));
    let send_cap = [16_384, 65_536, 131_072][random(3)];
    let fixed_sndbuf = ov.tight.is_none() && random(2) == 0;
    let shared = ov.tight.is_none() && tight && random(2) == 0;
    let extra_frac = if ov.tight.is_none() { random(400) } else { 0 };
    let n_conns = ov.n_conns.unwrap_or_else(|| match random(3) {
        0 => 1 + random(4),
        1 => 1 + random(16),
        _ => 1 + random(64),
    });

    let build = |limit: Option<(usize, usize, usize)>, flows: Option<crate::SharedFlows>| {
        let b = FastPathHarness::builder().port(8_170).connect(false).server_flows(flows);
        let b = if frames { b.server_rx_truesize(FRAME) } else { b };
        let b = if tso {
            b.server_tso(Some(crate::test_support::default_bulk_tso_caps(true))).server_chunks(chunk_size, chunk_limit)
        } else { b };
        let apply = |cfg: &mut NetworkConfig| {
            cfg.tcp.max_connections = n_conns + 8;
            cfg.tcp.autocorking = autocorking;
            cfg.tcp.connection.timestamps = timestamps;
            cfg.tcp.connection.sack = sack;
            cfg.tcp.connection.rack &= sack;
            cfg.tcp.connection.tlp &= sack;
            cfg.tcp.connection.send_capacity = send_cap;
            if fixed_sndbuf { cfg.tcp.connection.send_capacity_max = 0; }
            cfg.tcp.connection.delayed_ack_us = 1_000;
            cfg.tcp.connection.nagle = false;
        };
        b.build_with(apply, |cfg| {
            apply(cfg);
            if let Some(cap) = retained_cap { cfg.retained_receive_packets = Some(cap); }
            let Some((limit, low, pressure)) = limit else { return };
            cfg.tcp.max_buffer_bytes = limit;
            (cfg.tcp.buffer_low_bytes, cfg.tcp.buffer_pressure_bytes) = (Some(low), Some(pressure));
        })
    };
    let (limit, flows) = if tight {
        let probe = build(None, None);
        let chunk = probe.server.io.tx_chunk_source().chunk_size();
        let extra = 3 * probe.server.config.rx_frame_charge(&probe.server.io) + chunk * extra_frac / 100;
        let base = probe.budget_beside_stores(n_conns);
        let limit = base + extra;
        let (low, pressure) = if pressure_band { (limit - 1, limit) } else { (base + extra * 3 / 4, limit) };
        let flows = shared.then(|| {
            let stores = probe.server.config.fixed_stores(&probe.server.io).unwrap();
            let mk = |extra_group: usize| {
                let high = limit + stores + extra_group;
                let mem = ntcp::BufferMemory {
                    low: if pressure_band { high - 1 } else { stores + extra_group + low },
                    pressure: if pressure_band { high } else { stores + extra_group + pressure },
                    high,
                };
                let limits = crate::SharedFlowLimits {
                    memory_batch_bytes: 1,
                    ..crate::SharedFlowLimits::new(2, 4, 2_048, 4, mem)
                };
                crate::SharedFlows::new(crate::FlowOwnership::ByAddress, limits).unwrap()
            };
            let group_overhead = mk(1 << 20).buffer_memory().buffer_bytes();
            mk(group_overhead)
        });
        (Some((limit, low, pressure)), flows)
    } else {
        (None, None)
    };
    let mut h = build(limit, flows.clone());
    let peer = flows.as_ref().map(|f| f.join(1, std::net::IpAddr::from([10, 99, 0, 3]), 1500, 0).unwrap());
    let max_charged = limit.map_or_else(
        || h.server.config.tcp.max_buffer_bytes - h.server.config.fixed_stores(&h.server.io).unwrap(),
        |(lim, _, _)| lim,
    );

    // Peer thread coordination for SharedFlows (used only when `ov.concurrent_peer` is true;
    // commit seeds stay single-threaded and deterministic). `peer_stop` is separate from `peer_phase`
    // so an unwinding panic can never race with the peer thread resetting `peer_phase` to idle.
    let peer_stop = std::sync::atomic::AtomicBool::new(false);
    let peer_phase = std::sync::atomic::AtomicU8::new(0);
    let peer_returned = std::sync::atomic::AtomicU64::new(0);
    let peer_span_ns = std::sync::atomic::AtomicU64::new(20_000);
    let peer_drive_ns = std::cell::Cell::new(50_000u64);
    let peer_sync_ns = std::cell::Cell::new(5_000u64);
    let peer_pkt = if tso { chunk_size.min(16_384) } else { FRAME as usize };
    let det_held = std::cell::RefCell::new(Vec::new());
    let with_peer = |h: &mut FastPathHarness,
                     random: &mut dyn FnMut(usize) -> usize,
                     active: bool,
                     is_sync_op: bool,
                     op: &mut dyn FnMut(&mut FastPathHarness)| {
        if !active {
            op(h);
            return;
        }
        if !ov.concurrent_peer {
            if let (Some(f), Some(p)) = (&flows, &peer) {
                let mut held = det_held.borrow_mut();
                let want = random(8);
                while held.len() < want {
                    match f.buffer_memory().take_packet(peer_pkt) {
                        Some(t) => held.push(t),
                        None => break,
                    }
                }
                op(h);
                if random(2) == 0 {
                    let mut n = 0usize;
                    while let Some(t) = held.pop() {
                        f.buffer_memory().return_packet(t);
                        n += 1;
                    }
                    if n != 0 { p.wake_memory_waiters(); }
                }
            } else {
                op(h);
            }
            return;
        }
        use std::sync::atomic::Ordering;
        let had_pending = h.server.fast_path.as_ref().is_some_and(|fp| !fp.handoff.is_empty());
        let span_cell = if is_sync_op { &peer_sync_ns } else { &peer_drive_ns };
        peer_span_ns.store(span_cell.get(), Ordering::Relaxed);
        peer_phase.store(1, Ordering::Release);
        while peer_phase.load(Ordering::Acquire) != 2 { std::hint::spin_loop(); }
        peer_returned.store(0, Ordering::Release);
        peer_phase.store(3, Ordering::Release);
        let t0 = std::time::Instant::now();
        op(h);
        let dt = (t0.elapsed().as_nanos() as u64).clamp(500, 5_000_000);
        span_cell.set(dt);
        let _ = peer_phase.compare_exchange(3, 5, Ordering::AcqRel, Ordering::Acquire);
        while peer_phase.load(Ordering::Acquire) != 0 { std::hint::spin_loop(); }
        if peer_returned.load(Ordering::Acquire) != 0
            && let Some(fp) = h.server.fast_path.as_ref()
            && !fp.handoff.is_empty()
        {
            let woken = h.server.flows.as_ref().is_some_and(|fl| fl.handoff_memory_woken());
            if is_sync_op && !had_pending && h.server.endpoint.buffer_room() > fp.handoff_blocked_room {
                assert!(woken, "lost handoff memory wake: peer returned credit between room sample and wait registration");
            }
            if !woken && h.server.endpoint.buffer_room() <= fp.handoff_blocked_room {
                // Only slots genuinely blocked on memory (not kept on the fast path by
                // `stay_with_unsent` to drain `conn_unsent_tx`, which sets `was_kept` and
                // later raises `FLAG_NEWS` via `clear_unsent` for the next post-receive retry)
                // wait for a SharedFlows memory wake. Retry with `sync_conn_fast_state_to_cold_at`
                // rather than `sync_fast_path_conn_to_cold`, which injects `ApiControl` and
                // overrides `stay_with_unsent`.
                let pending: Vec<u32> = fp
                    .handoff
                    .pending_slots()
                    .iter()
                    .copied()
                    .filter(|&core_slot| {
                        !fp.handoff.was_kept(core_slot)
                            && fp.core_to_native.get(core_slot as usize).is_some_and(|cmeta| {
                                cmeta.active
                                    && h.server.connections.get(cmeta.conn_slot as usize).is_some_and(|s| s.value.is_some())
                            })
                    })
                    .collect();
                for core_slot in pending {
                    assert!(
                        !h.server.sync_conn_fast_state_to_cold_at(core_slot, h.server.now).unwrap(),
                        "a blocked handoff fits by now, but no wake, room or other change had it retried"
                    );
                }
            }
        }
    };
    let step = |h: &mut FastPathHarness,
                all: &mut [Both],
                random: &mut dyn FnMut(usize) -> usize,
                us,
                drop_pkts: bool,
                drive_peer: bool| {
        let now = h.tick(us);
        if drop_pkts { h.to_server.borrow_mut().retain(|_| random(16) != 0); }
        if !all.is_empty() {
            for f in h.to_server.borrow().iter() {
                if f.len() >= 54 {
                    let ip_len = usize::from(u16::from_be_bytes([f[16], f[17]]));
                    let hdr = 20 + usize::from(f[46] >> 4) * 4;
                    if ip_len > hdr {
                        let sport = u16::from_be_bytes([f[34], f[35]]);
                        if let Some(b) = all.iter_mut().find(|b| b.client_port == sport) {
                            let seq = u32::from_be_bytes(f[38..42].try_into().unwrap());
                            b.client_sent(seq.wrapping_add((ip_len - hdr) as u32));
                        }
                    }
                }
            }
        }
        let tx0 = h.to_client.borrow().len();
        with_peer(h, random, drive_peer, false, &mut |h| { h.server.drive_step(now, BUDGET); });
        if !all.is_empty() {
            for f in h.to_client.borrow().iter().skip(tx0) {
                if f.len() >= 54 && (f[47] & (0x10 | 0x04)) != 0 {
                    let dport = u16::from_be_bytes([f[36], f[37]]);
                    if let Some(b) = all.iter_mut().find(|b| b.client_port == dport) { b.server_sent(f); }
                }
            }
        }
        if drop_pkts { h.to_client.borrow_mut().retain(|_| random(16) != 0); }
        h.client.drive_step(now, BUDGET);
        drain_all_events(&mut h.client);
        drain_all_events(&mut h.server);
    };
    let read = |h: &mut FastPathHarness, b: &mut Both, end: usize, most: usize| {
        if b.closed[end] { return 0; }
        let net = if end == 0 { &mut h.client } else { &mut h.server };
        let mut out = vec![0; most];
        match net.try_read_len(b.ends[end], &mut out) {
            Ok(n) => {
                assert!(out[..n] == data[b.got[end]..][..n], "wrong octets behind {}", b.got[end]);
                b.got[end] += n;
                n
            }
            Err(Error::WouldBlock(_)) => 0,
            Err(e) => panic!("unexpected read error on end {end}: {e:?}"),
        }
    };
    // What the others hold may leave no room for its reserve. Then it's refused, and counted.
    let open = |h: &mut FastPathHarness, all: &mut [Both], random: &mut dyn FnMut(usize) -> usize| {
        let c = match h.client.connect(h.peer_addr) {
            Ok(c) => c,
            // Under lossy churn, >8 recently-closed connections may still be completing
            // FIN/ACK teardown within the `n_conns + 8` client slot table. Never skip on
            // lossless links or endpoint `LimitReached` when native slots remain free.
            Err(Error::Capacity)
                if lossy
                    && !all.is_empty()
                    && h.client.free_connections.is_empty()
                    && h.client
                        .connections
                        .iter()
                        .filter(|e| {
                            e.value
                                .as_ref()
                                .is_some_and(|c| c.close_requested || c.abort_requested)
                        })
                        .count()
                        > 8 =>
            {
                return None;
            }
            Err(e) => panic!("unexpected connect error: {e:?}"),
        };
        let client_port = h.client.connection_info(c).unwrap().local.port();
        let refused = h.server.stack_counters().memory_refused_opens;
        for _ in 0..5_000 {
            let us = if !lossy
                && (h.to_server.borrow().len() > BUDGET.receive
                    || h.to_client.borrow().len() > BUDGET.receive)
            {
                100
            } else {
                1_000
            };
            step(h, all, random, us, false, false);
            if let Ok(s) = h.server.accept(h.listener) {
                return Some(Both {
                    ends: [c, s], client_port, sent: [0; 2], got: [0; 2],
                    shut: [false; 2], closed: [false; 2],
                    server_acked_last: true, data_end: None, acked: None, ack_due: None,
                });
            }
            if h.server.stack_counters().memory_refused_opens != refused {
                h.client.abort(c).unwrap();
                return None;
            }
        }
        panic!("neither opened nor refused");
    };

    let empty = h.server.endpoint.buffer_bytes();
    let client_empty = h.client.endpoint.buffer_bytes();
    let mut all: Vec<Both> = Vec::with_capacity(n_conns);
    for _ in 0..n_conns {
        let new = open(&mut h, &mut all, &mut random).expect("the limit is for all of them");
        all.push(new);
    }
    let mut block_steps = 0usize;
    let mut no_progress_retried = 0u64;
    struct PeerStop<'a>(&'a std::sync::atomic::AtomicBool);
    impl Drop for PeerStop<'_> {
        fn drop(&mut self) { self.0.store(true, std::sync::atomic::Ordering::Release); }
    }
    std::thread::scope(|scope| {
        let _stop_peer = PeerStop(&peer_stop);
        if ov.concurrent_peer && let (Some(f), Some(p)) = (&flows, &peer) {
            let stop = &peer_stop;
            let phase = &peer_phase;
            let returned = &peer_returned;
            let span_ns = &peer_span_ns;
            let mut pstate = seed.wrapping_mul(0x517c_c1b7_2722_0a95) | 1;
            scope.spawn(move || {
                use std::sync::atomic::Ordering;
                let mut held = Vec::new();
                while !stop.load(Ordering::Acquire) {
                    match phase.load(Ordering::Acquire) {
                        1 => {
                            pstate ^= pstate << 13; pstate ^= pstate >> 7; pstate ^= pstate << 17;
                            let want = 1 + ((pstate >> 33) as usize % 32);
                            while held.len() < want && !stop.load(Ordering::Acquire) {
                                match f.buffer_memory().take_packet(peer_pkt) {
                                    Some(t) => held.push(t),
                                    None => break,
                                }
                            }
                            phase.store(2, Ordering::Release);
                        }
                        3 => {
                            pstate ^= pstate << 13; pstate ^= pstate >> 7; pstate ^= pstate << 17;
                            let span = span_ns.load(Ordering::Relaxed).max(500);
                            let wait_ns = (pstate >> 33) % span;
                            let t0 = std::time::Instant::now();
                            while (t0.elapsed().as_nanos() as u64) < wait_ns {
                                if stop.load(Ordering::Acquire) || phase.load(Ordering::Acquire) != 3 { break; }
                                std::hint::spin_loop();
                            }
                            if !stop.load(Ordering::Acquire) && phase.load(Ordering::Acquire) == 3 {
                                let mut n = 0u64;
                                while let Some(t) = held.pop() {
                                    f.buffer_memory().return_packet(t);
                                    n += 1;
                                }
                                if n != 0 {
                                    p.wake_memory_waiters();
                                    returned.fetch_add(n, Ordering::Release);
                                }
                            }
                            phase.store(0, Ordering::Release);
                        }
                        5 => {
                            phase.store(0, Ordering::Release);
                        }
                        _ => std::hint::spin_loop(),
                    }
                }
                for t in held { f.buffer_memory().return_packet(t); }
                p.wake_memory_waiters();
            });
        }
        for _ in 0..200 {
            // Handle newly-arrived server reads before new writes (like an event loop draining Readable events).
            for b in &mut all {
                if !b.closed[1] && !b.server_acked_last && random(2) == 0 {
                    let got_now = read(&mut h, b, 1, 8_192);
                    if got_now != 0 && b.got[1] == b.sent[0] && b.sent[1] != 0 && random(3) == 0 {
                        let s = b.ends[1];
                        with_peer(&mut h, &mut random, flows.is_some(), true, &mut |h| { h.server.close(s).unwrap(); });
                        b.shut[1] = true;
                        b.closed[1] = true;
                        b.shut[0] = true;
                        if b.owes_ack() && block_steps == 0
                            && h.client.transport_info(b.ends[0]).is_ok_and(|ti| ti.send_used != 0)
                        {
                            b.ack_due = Some(h.now + us_to_ticks(&h.server, 5_000));
                        }
                    }
                }
            }
            for _ in 0..1 + random(24) {
                if all.is_empty() { break; }
                let (k, end) = (random(all.len()), random(2));
                let b = &mut all[k];
                if b.closed[end] { continue; }
                match random(8) {
                    0..=3 if !b.shut[end] => {
                        // Occasionally send a streaming burst (several short segments then fill send buffer until WouldBlock).
                        let burst = random(6) == 0;
                        let writes = if burst { 64 } else { 1 };
                        let mut hit_full = false;
                        for w_idx in 0..writes {
                            let most = if burst && w_idx < 4 { 200 } else { [200, 1_448, 6_000, 16_384][random(4)] };
                            let len = (1 + random(most)).min(data.len() - b.sent[end]);
                            if len == 0 { break; }
                            let ti = (end == 1).then(|| h.server.transport_info(b.ends[1]).unwrap());
                            let idle = ti.is_some_and(|ti| ti.send_used == 0 && (ov.tight.is_some() || (!shared && ti.receive_used == 0)));
                            let tx0 = if end == 1 { h.to_client.borrow().len() } else { 0 };
                            let net = if end == 0 { &mut h.client } else { &mut h.server };
                            let taken = net.try_write(b.ends[end], &data[b.sent[end]..][..len], WriteOptions::default());
                            assert!(!idle || taken.is_ok(), "nothing queued, but {taken:?}");
                            match taken {
                                Ok(w) => {
                                    b.sent[end] += w.accepted;
                                    if burst && w_idx < 4 || random(2) == 0 { let _ = net.push(b.ends[end], h.now); }
                                    if end == 1 {
                                        for f in h.to_client.borrow().iter().skip(tx0) {
                                            if f.len() >= 54 && (f[47] & (0x10 | 0x04)) != 0
                                                && u16::from_be_bytes([f[36], f[37]]) == b.client_port
                                            {
                                                b.server_sent(f);
                                            }
                                        }
                                    }
                                    if w.accepted < len { hit_full = true; break; }
                                }
                                Err(Error::WouldBlock(_)) => { hit_full = true; break; }
                                Err(e) => panic!("unexpected write error on end {end}: {e:?}"),
                            }
                        }
                        if burst && hit_full {
                            if end == 1 && backpressure && block_steps == 0 && random(2) == 0 {
                                block_steps = if !lossy && !tight { 1 + random(2) } else { 2 + random(3) };
                                h.server_stats.tx_blocked.set(true);
                                h.server_stats.fast_path_tx_block_remaining.set(1 + random(8));
                            }
                            if random(2) == 0 {
                                let net = if end == 0 { &mut h.client } else { &mut h.server };
                                net.shutdown_write(b.ends[end]).unwrap();
                                b.shut[end] = true;
                            }
                        }
                    }
                    4..=6 => {
                        let most = if random(2) == 0 { 8_192 } else { 1 + random(4_000) };
                        let got_now = read(&mut h, b, end, most);
                        // Server-initiated close right after reading a client request (still on fast path, before client FIN)
                        // or closing right after reading the peer's final bytes.
                        let ready_close = (b.shut[1 - end] && b.got[end] == b.sent[1 - end] && random(3) == 0)
                            || (end == 1 && got_now != 0 && b.got[1] == b.sent[0] && b.sent[1] != 0 && random(2) == 0);
                        if ready_close {
                            if end == 0 {
                                h.client.close(b.ends[0]).unwrap();
                            } else {
                                let s = b.ends[1];
                                with_peer(&mut h, &mut random, flows.is_some(), true, &mut |h| { h.server.close(s).unwrap(); });
                            }
                            b.shut[end] = true;
                            b.closed[end] = true;
                            if end == 1 {
                                // Client sends no further data after server-initiated close (avoids normal TCP RST).
                                b.shut[0] = true;
                                if b.owes_ack() && block_steps == 0
                                    && h.client.transport_info(b.ends[0]).is_ok_and(|ti| ti.send_used != 0)
                                {
                                    b.ack_due = Some(h.now + us_to_ticks(&h.server, 5_000));
                                }
                            }
                        }
                    }
                    7 if random(3) == 0 && !b.shut[end] => {
                        if end == 0 {
                            h.client.shutdown_write(b.ends[0]).unwrap();
                        } else {
                            let s = b.ends[1];
                            with_peer(&mut h, &mut random, flows.is_some(), true, &mut |h| { h.server.shutdown_write(s).unwrap(); });
                        }
                        b.shut[end] = true;
                    }
                    _ => {}
                }
                assert!(h.charged() <= max_charged);
            }
            h.server.assert_charge_balanced();
            if backpressure && block_steps == 0 && random(8) == 0 {
                block_steps = if !lossy && !tight { 1 + random(2) } else { 2 + random(3) };
                h.server_stats.tx_blocked.set(true);
                h.server_stats.fast_path_tx_block_remaining.set(1 + random(8));
            }
            if block_steps != 0 { for b in &mut all { b.ack_due = None; } }
            let mut us = [50, 250, 1_000][random(3)];
            if !lossy
                && (block_steps != 0
                    || h.to_server.borrow().len() > BUDGET.receive
                    || h.to_client.borrow().len() > BUDGET.receive)
            {
                us = us.min(100);
            }
            let (ht0, room0, waiting0) = (
                h.server.fast_path.as_ref().map_or(0, |fp| fp.handoff_tries),
                h.server.endpoint.buffer_room(),
                h.server.fast_path.as_ref().map_or(0, |fp| fp.handoff.pending_slots().len()),
            );
            step(&mut h, &mut all, &mut random, us, lossy, flows.is_some());
            let ht1 = h.server.fast_path.as_ref().map_or(0, |fp| fp.handoff_tries);
            if waiting0 >= 2 && room0 == 0 && h.server.endpoint.buffer_room() == 0 && us < 5_000 && ht1 > ht0 + 2 * waiting0 as u64 {
                no_progress_retried += 1;
            }
            if block_steps != 0 {
                block_steps -= 1;
                if block_steps == 0 {
                    h.server_stats.tx_blocked.set(false);
                    h.server_stats.fast_path_tx_block_remaining.set(0);
                }
            }
            if block_steps == 0 {
                for b in &mut all {
                    if let Some(due) = b.ack_due && !b.closed[0] {
                        if h.client.transport_info(b.ends[0]).unwrap().send_used == 0 {
                            b.ack_due = None;
                        } else if h.now >= due {
                            panic!("RFC 9293 MUST-40: data already read by server went unacked >5ms after close");
                        }
                    }
                }
            }
            while let Some(k) = all.iter().position(|b| b.shut == [true; 2] && b.got == [b.sent[1], b.sent[0]] && b.ack_due.is_none()) {
                let b = all.swap_remove(k);
                if !b.closed[0] { h.client.close(b.ends[0]).unwrap(); }
                if !b.closed[1] { h.server.close(b.ends[1]).unwrap(); }
            }
            if all.len() < n_conns && block_steps == 0 && random(4) == 0 && let Some(new) = open(&mut h, &mut all, &mut random) {
                all.push(new);
            }
        }
    });
    if let (Some(f), Some(p)) = (&flows, &peer) {
        for t in det_held.borrow_mut().drain(..) { f.buffer_memory().return_packet(t); }
        p.wake_memory_waiters();
    }
    assert!(no_progress_retried <= 20, "blocked handoffs spun without new room ({no_progress_retried} drives)");
    h.server_stats.tx_blocked.set(false);
    h.server_stats.tx_block_remaining.set(0);
    h.server_stats.fast_path_tx_block_remaining.set(0);
    // Nothing is lost any more, and all is read. Nobody stands still.
    let mut last_progress = h.now;
    let mut last_got: usize = all.iter().map(|b| b.got[0] + b.got[1]).sum();
    let mut drain_steps = 0usize;
    while all.iter().any(|b| b.got != [b.sent[1], b.sent[0]]) {
        drain_steps += 1;
        assert!(drain_steps <= 50_000, "drain exceeded step ceiling (ts={timestamps} sack={sack} tight={tight} lossy={lossy})");
        let us = if h.to_server.borrow().is_empty() && h.to_client.borrow().is_empty() {
            let dl = [h.client.next_deadline(), h.server.next_deadline()].into_iter().flatten().min();
            dl.map(|at| at.saturating_sub(h.now).max(1_000)).unwrap_or(10_000)
        } else {
            100
        };
        step(&mut h, &mut all, &mut random, us, false, false);
        for b in &mut all { for end in 0..2 { while read(&mut h, b, end, 8_192) != 0 {} } }
        let got: usize = all.iter().map(|b| b.got[0] + b.got[1]).sum();
        if got != last_got { (last_got, last_progress) = (got, h.now); }
        assert!(
            h.now - last_progress < us_to_ticks(&h.server, 120_000_000),
            "stands still (ts={timestamps} sack={sack} tight={tight} lossy={lossy} bp={backpressure}): {:?}",
            all.iter().filter(|b| b.got != [b.sent[1], b.sent[0]]).map(|b| (b.sent, b.got)).collect::<Vec<_>>()
        );
    }
    if !lossy {
        let (cc, sc) = (h.client.stack_counters(), h.server.stack_counters());
        let resource_drops = |c: &Counters| {
            c.drops[ntcp::DropReason::ProtoMem]
                + c.drops[ntcp::DropReason::MemoryRefused]
                + c.drops[ntcp::DropReason::SocketRcvbuff]
                + c.drops[ntcp::DropReason::SocketBacklog]
                + c.drops[ntcp::DropReason::FastPathSyncPending]
                + c.drops[ntcp::DropReason::FastPathRxRewind]
                + c.drops[ntcp::DropReason::TcpOfoQueuePrune]
        };
        if !tight && retained_cap.is_none() {
            assert_eq!(
                (resource_drops(&cc), resource_drops(&sc)),
                (0, 0),
                "clean ample link dropped packets for memory/backlog: client={} server={}",
                resource_drops(&cc), resource_drops(&sc)
            );
        }
        if resource_drops(&cc) == 0 {
            assert_eq!(
                (sc.timeouts, sc.retransmitted_segments, sc.sack_recoveries + sc.reno_recoveries),
                (0, 0, 0),
                "lossless link server stalled (ts={timestamps} sack={sack} tight={tight} cork={autocorking} frames={frames} n={n_conns}): \
                 client=(to={}, retx={}, tlp={}) server=(to={}, retx={}, tlp={})",
                cc.timeouts, cc.retransmitted_segments, cc.loss_probes,
                sc.timeouts, sc.retransmitted_segments, sc.loss_probes
            );
        }
        if resource_drops(&sc) == 0 {
            assert_eq!(
                (cc.timeouts, cc.retransmitted_segments, cc.sack_recoveries + cc.reno_recoveries),
                (0, 0, 0),
                "lossless link client stalled (ts={timestamps} sack={sack} tight={tight} cork={autocorking} frames={frames} bp={backpressure} n={n_conns}): \
                 client=(to={}, retx={}, tlp={}) server=(to={}, retx={}, tlp={})",
                cc.timeouts, cc.retransmitted_segments, cc.loss_probes,
                sc.timeouts, sc.retransmitted_segments, sc.loss_probes
            );
        }
    }
    // All that they held comes back with them.
    for b in &all {
        if !b.closed[0] {
            if b.closed[1] { h.client.close(b.ends[0]).unwrap(); } else { h.client.abort(b.ends[0]).unwrap(); }
        }
        if !b.closed[1] {
            if b.closed[0] { h.server.close(b.ends[1]).unwrap(); } else { h.server.abort(b.ends[1]).unwrap(); }
        }
    }
    for _ in 0..200 { step(&mut h, &mut all, &mut random, 1_000_000, false, false); }
    assert_eq!((h.server.endpoint.buffer_bytes(), h.server.buffer_reserve_bytes()), (empty, 0));
    assert_eq!(h.server.free_connections.len(), h.server.connections.len());
    assert_eq!((h.client.endpoint.buffer_bytes(), h.client.buffer_reserve_bytes()), (client_empty, 0));
    assert_eq!(h.client.free_connections.len(), h.client.connections.len());
}

/// The server has the reserves of 64 connections and three segments for all of them together. They write, read, shut
/// down, close and are replaced at random, and frames are lost. The charge never passes the limit, a connection that
/// has nothing queued always takes a write, and all that was accepted arrives.
#[test]
fn sixty_four_connections_share_three_segments() {
    let data = make_pattern(1 << 20, 13, 7);
    let ov = TrafficOverrides { n_conns: Some(64), tight: Some(true), lossy: Some(true), concurrent_peer: false };
    for seed in 1..=200u64 {
        run_random_traffic(seed, &data, ov);
    }
}

/// Commit-gate fixed-seed slices of the randomized traffic simulation (~15 s CPU total across the four).
fn random_traffic_slice(seeds: std::ops::RangeInclusive<u64>) {
    let data = make_pattern(1 << 20, 13, 7);
    for seed in seeds {
        run_random_traffic(seed, &data, TrafficOverrides::default());
    }
}

#[test] fn random_traffic_1() { random_traffic_slice(1..=8); }
#[test] fn random_traffic_2() { random_traffic_slice(9..=16); }
#[test] fn random_traffic_3() { random_traffic_slice(17..=24); }
#[test] fn random_traffic_4() { random_traffic_slice(25..=32); }

/// Deep-only fresh-seed search over randomized settings; runs for `NTCP_RANDOM_TRAFFIC_SECS` seconds (default 10 s).
#[test]
#[ignore = "deep random traffic search"]
fn random_traffic_search() {
    let secs: u64 = std::env::var("NTCP_RANDOM_TRAFFIC_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(10);
    let mut seed: u64 = std::env::var("NTCP_RANDOM_TRAFFIC_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or_else(|| {
        use std::hash::{BuildHasher, Hasher};
        std::collections::hash_map::RandomState::new().build_hasher().finish().max(1)
    });
    let data = make_pattern(1 << 20, 13, 7);
    let ov = TrafficOverrides { concurrent_peer: true, ..TrafficOverrides::default() };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    let mut runs = 0u64;
    while runs == 0 || std::time::Instant::now() < deadline {
        run_random_traffic(seed, &data, ov);
        seed = seed.wrapping_add(1).max(1);
        runs += 1;
    }
    eprintln!("random_traffic_search: {runs} seeds passed in {secs}s");
}

/// Bursts that are read whole before the next drive leave nothing behind that a later read, in the middle of
/// a full budget, could take for a part of its promise. A writer would get that room a second time.
#[test]
fn bursts_read_whole_before_the_next_drive_leave_no_promise_behind() {
    for (port, bursts) in [(8_400, 0), (8_401, 1), (8_402, 40)] {
        let (mut h, pairs) = pair_with_a_full_budget(4, port);
        let (a, sa) = pairs[0];
        for _ in 0..bursts {
            h.tick(1_000);
            let data = make_pattern(600, 7, 5);
            segments_at_once(&mut h, a, &data);
            let now = h.now;
            h.server.drive_step(now, BUDGET);
            assert_eq!(read_all_len(&mut h.server, sa), data);
            for _ in 0..3 { h.step(20_000); }
        }
        leave_room(&mut h, 33 * EACH);
        h.tick(1_000);
        segments_at_once(&mut h, a, &make_pattern(900, 7, 5));
        for &(c, _) in &pairs[1..] { segments_at_once(&mut h, c, &make_pattern(3_000, 7, 5)); }
        let now = h.now;
        h.server.drive_step(now, BUDGET);
        let promised = h.server.endpoint.fast_path_promised();
        assert_eq!(promised, 33 * EACH);
        assert_eq!(h.server.try_read_len(sa, &mut [0; 350]).unwrap(), 350);
        assert_eq!(h.server.endpoint.fast_path_promised(), promised - EACH, "after {bursts} bursts");
        let _ = h.server.try_write(pairs[1].1, &make_pattern(200_000, 3, 7), crate::WriteOptions::default());
        let now = h.tick(10);
        h.server.drive_step(now, BUDGET);
        assert!(h.server.endpoint.buffer_bytes() <= h.server.config.tcp.max_buffer_bytes);
    }
}

/// The promise for a first segment looks at the limit itself. With all below it taken, reserves too, the segment is
/// refused, and comes again once there is room.
#[test]
fn a_first_segment_is_not_promised_beyond_the_limit() {
    let (mut h, pairs) = pair_with_a_full_budget(1, 8_403);
    let rest = LIMIT - h.charged();
    let taken = h.server.endpoint.take_first(rest).unwrap();
    h.server.endpoint.settle_embedding(taken, h.server.icmp_charge + rest);
    let data = make_pattern(300, 7, 5);
    segments_at_once(&mut h, pairs[0].0, &data);
    let now = h.tick(10);
    h.server.drive_step(now, BUDGET);
    assert_eq!((unread_in(&h), h.charged()), ((0, 0), LIMIT));
    h.server.endpoint.set_embedding_charge(0);
    for _ in 0..2_000 { h.step(1_000); }
    assert_eq!(h.read_server_str(), data);
}

/// 64 connections at the least limit for them, or with three segments more. After random traffic all is read and
/// acknowledged, and one closes. The next SYN gets its place, although none of the others has closed.
#[test]
fn a_connection_that_closes_makes_room_for_another_after_random_traffic() {
    const N: usize = 64;
    let data = make_pattern(1 << 20, 13, 7);
    let build = |limit: usize| FastPathHarness::builder().port(9_470).connect(false).server_rx_truesize(FRAME)
        .build_with(|cfg| cfg.tcp.max_connections = N + 8, |cfg| {
            (cfg.tcp.max_connections, cfg.tcp.connection.nagle, cfg.tcp.max_buffer_bytes) = (N + 8, false, limit);
        });
    let least = { let h = build(8 << 20); h.server.config.buffer_budget(N, &h.server.io).unwrap() };
    let step = |h: &mut FastPathHarness, us| {
        h.step(us);
        drain_all_events(&mut h.client);
        drain_all_events(&mut h.server);
    };
    let open = |h: &mut FastPathHarness| {
        let c = h.client.connect(h.peer_addr).unwrap();
        for _ in 0..2_000 {
            step(h, 10_000);
            if let Ok(s) = h.server.accept(h.listener) { return (c, s); }
        }
        let limit = h.server.config.tcp.max_buffer_bytes;
        panic!("not open after 20 s: {} octets of {limit}, {} set aside", h.server.endpoint.buffer_bytes(), h.server.buffer_reserve_bytes());
    };
    for seed in 1..=4u64 {
        let mut h = build(least + if seed % 2 == 0 { 3 * EACH } else { 0 });
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut random = move |n: usize| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; (x >> 33) as usize % n };
        let pairs: Vec<_> = (0..N).map(|_| open(&mut h)).collect();
        // What each end has sent and read.
        let mut octets = vec![[[0usize; 2]; 2]; N];
        let read = |h: &mut FastPathHarness, k: usize, octets: &mut Vec<[[usize; 2]; 2]>, most: usize| {
            let mut out = vec![0; most];
            octets[k][0][1] += h.client.try_read_len(pairs[k].0, &mut out).unwrap_or(0);
            octets[k][1][1] += h.server.try_read_len(pairs[k].1, &mut out).unwrap_or(0);
        };
        for _ in 0..300 {
            for _ in 0..1 + random(24) {
                let most = [200, 1_448, 6_000][random(3)];
                let (k, len) = (random(N), 1 + random(most));
                match random(4) {
                    0 => octets[k][0][0] += h.client.try_write(pairs[k].0, &data[..len], WriteOptions::default()).map_or(0, |w| w.accepted),
                    1 => octets[k][1][0] += h.server.try_write(pairs[k].1, &data[..len], WriteOptions::default()).map_or(0, |w| w.accepted),
                    _ => read(&mut h, k, &mut octets, 1 + len),
                }
            }
            let us = [50, 1_000, 5_000][random(3)];
            step(&mut h, us);
        }
        let mut steps = 0;
        while octets.iter().any(|[c, s]| c[0] != s[1] || s[0] != c[1]) {
            step(&mut h, 10_000);
            for k in 0..N { read(&mut h, k, &mut octets, 1 << 16); }
            steps += 1;
            assert!(steps < 12_000, "seed {seed}: not all arrived after two minutes");
        }
        for _ in 0..200 { step(&mut h, 10_000); }
        let (c, s) = pairs[0];
        h.client.close(c).unwrap();
        h.server.close(s).unwrap();
        for _ in 0..200 { step(&mut h, 10_000); }
        open(&mut h);
    }
}

/// The receive capacity that a server which tunes it starts with.
const TUNED_FROM: usize = 65_536;

fn tuned_pair(timestamps: bool, port: u16) -> FastPathHarness {
    FastPathHarness::graduated(
        // Room for all it sends, so that only the windows hold the client back.
        |cfg| (cfg.tcp.connection.timestamps, cfg.tcp.connection.send_capacity) = (timestamps, 8 * TUNED_FROM),
        |cfg| {
            cfg.tcp.connection.timestamps = timestamps;
            (cfg.tcp.connection.receive_capacity, cfg.tcp.connection.receive_capacity_max) = (TUNED_FROM, 16 * TUNED_FROM);
        },
        false,
        port,
    )
}

/// Runs until the client has to wait for the application, which after each arrival has read `halves` halves of all
/// that came. It reads in one call, as what is unread then counts. Returns the most octets that the server offered
/// beyond what was read. `first` is the sequence number of the first octet.
fn send_what_fits(h: &mut FastPathHarness, first: u32, got: &mut Vec<u8>, halves: usize, frames: bool) -> usize {
    let mut offered = 0;
    // Each step brings one of fewer than 200 segments, or waits for an ACK or a window.
    for _ in 0..500 {
        let now = h.tick(1_000);
        h.server.drive_step(now, BUDGET);
        for (edge, _) in edges_sent_by_server(h) {
            offered = offered.max(edge.wrapping_sub(first) as usize - got.len());
        }
        let (read, unread) = (got.len(), h.server.transport_info(h.s).unwrap().receive_used);
        let end = read.max((read + unread) * halves / 2);
        if end > read && frames {
            let mut out = [const { None }; BUDGET.receive];
            assert!(matches!(h.server.try_read_frames(h.s, &mut out), Ok(crate::ReadFramesOutcome::Data { .. })));
            out.iter().flatten().for_each(|frame| got.extend_from_slice(frame));
        } else if end > read {
            got.resize(end, 0);
            assert_eq!(h.server.try_read_len(h.s, &mut got[read..]).unwrap(), end - read);
        }
        assert_eq!(got.len(), end);
        let now = h.tick(1_000);
        h.client.drive_step(now, BUDGET);
        if h.to_server.borrow().is_empty() {
            match h.server.next_deadline() {
                Some(at) => h.now = h.now.max(at),
                None => return offered,
            }
        }
    }
    panic!("no end after {} octets", got.len());
}

/// The client sends 4 times `TUNED_FROM` octets to an application that reads by each of `halves` in turn, and then
/// the rest. Returns how many came before that, the receive capacity by then, and the most offered beyond what was read.
fn tuned_transfer(h: &mut FastPathHarness, halves: &[usize], frames: bool) -> (usize, usize, usize) {
    let left = |h: &FastPathHarness| (exits(h), h.server.fast_path_stats().rx_fallbacks);
    let (data, mut got, now, left0) = (make_pattern(4 * TUNED_FROM, 7, 3), Vec::new(), h.now, left(h));
    h.client.write_whole(h.c, &data, WriteOptions::default());
    h.client.push_step(h.c, now);
    let first = u32::from_be_bytes(h.to_server.borrow()[0][38..42].try_into().unwrap());
    let offered = halves.iter().map(|&halves| send_what_fits(h, first, &mut got, halves, frames)).max().unwrap();
    assert_eq!(left(h), left0, "left the fast path");
    let info = h.server.transport_info(h.s).unwrap();
    let came = got.len() + info.receive_used;
    send_what_fits(h, first, &mut got, 2, frames);
    assert!(got == data, "{} of {}", got.len(), data.len());
    (came, info.receive_capacity, offered)
}

/// An application that never has read more than what it still has to gives no reason to offer the client more.
fn capacity_stays(mut h: FastPathHarness, halves: &[usize]) {
    let info = h.server.transport_info(h.s).unwrap();
    let (came, capacity, offered) = tuned_transfer(&mut h, halves, false);
    let case = format!("timestamps {}, halves read {halves:?}, {came} came, {offered} offered beyond", info.timestamps_negotiated);
    assert!(came > TUNED_FROM - 1_460, "the client did not use the window: {case}");
    assert_eq!(capacity, TUNED_FROM, "{case}");
    // The window field counts units, and may round up.
    assert!(offered < TUNED_FROM + (1 << info.receive_window_scale), "{case}");
}

#[test]
fn unread_octets_leave_a_tuned_receive_capacity_alone() {
    capacity_stays(tuned_pair(true, 7_730), &[0]);
}

#[test]
fn a_reader_that_falls_behind_leaves_a_tuned_receive_capacity_alone() {
    // It first reads when the window is used up, and then half of it at once.
    for (i, timestamps) in [false, true].into_iter().enumerate() {
        capacity_stays(tuned_pair(timestamps, 7_731 + i as u16), &[0, 1]);
    }
}

#[test]
fn unread_octets_leave_a_locked_receive_capacity_alone() {
    for (i, halves) in [&[0][..], &[0, 1]].into_iter().enumerate() {
        let mut h = tuned_pair(true, 7_733 + i as u16);
        h.server.set_receive_buffer(h.s, TUNED_FROM).unwrap();
        assert!(h.server_fast_ok());
        capacity_stays(h, halves);
    }
}

#[test]
fn a_reader_that_keeps_up_raises_a_tuned_receive_capacity() {
    for (i, (timestamps, frames)) in [(false, false), (false, true), (true, false), (true, true)].into_iter().enumerate() {
        let (_, capacity, offered) = tuned_transfer(&mut tuned_pair(timestamps, 7_735 + i as u16), &[2], frames);
        assert!(capacity > TUNED_FROM && offered > TUNED_FROM, "timestamps {timestamps}, frames {frames}: {capacity}, {offered}");
    }
}

/// From when the client sends until it has the answer.
const ROUND_US: u64 = 10_000;

/// Payload lengths of the frames the client sent and the server has not taken.
fn sizes_sent_by_client(h: &FastPathHarness) -> Vec<usize> {
    let len = |f: &Vec<u8>| usize::from(u16::from_be_bytes([f[16], f[17]])) - 20 - usize::from(f[46] >> 4) * 4;
    h.to_server.borrow().iter().map(len).collect()
}

/// The server's application takes the `len` octets of `segments` segments, which are all there is, in one read.
fn read_at_once(h: &mut FastPathHarness, len: usize, segments: usize, frames: bool) -> Vec<u8> {
    let mut got = vec![0; len];
    if frames {
        let mut out: Vec<_> = (0..segments).map(|_| None).collect();
        let read = h.server.try_read_frames(h.s, &mut out);
        assert!(matches!(read, Ok(crate::ReadFramesOutcome::Data { bytes, .. }) if bytes == len));
        got.clear();
        out.iter().flatten().for_each(|frame| got.extend_from_slice(frame));
    } else {
        assert_eq!(h.server.try_read_len(h.s, &mut got).unwrap(), len);
    }
    assert_eq!(unread_in(h), (0, 0));
    got
}

/// The client sends `requests` of `size` octets at once, and the server takes, reads and answers one per drive.
fn pipelined_requests(h: &mut FastPathHarness, requests: usize, size: usize) {
    let (data, now) = (make_pattern(size, 7, 3), h.now);
    for _ in 0..requests {
        assert_eq!(h.client.write_turn(h.c, &data, true, || now).unwrap().0, size);
    }
    assert_eq!(sizes_sent_by_client(h), vec![size; requests], "not sent at once");
    let now = h.tick(ROUND_US / 2);
    for _ in 0..requests {
        h.server.drive_step(now, WorkBudget::new(1, 64, 64, 64));
        assert!(read_at_once(h, size, 1, false) == data);
        assert_eq!(h.server.write_turn(h.s, b"ok", true, || now).unwrap().0, 2);
    }
    let now = h.tick(ROUND_US / 2);
    h.client.drive_step(now, BUDGET);
    assert_eq!(h.read_client_str().len(), 2 * requests);
    // Its ACK of the answers goes ahead of what it sends next.
    h.server.drive_step(now, BUDGET);
    assert!(h.to_server.borrow().is_empty());
}

/// One round trip: the client sends a segment of each of `sizes` at once, the server takes all of them in one drive,
/// on the fast path, and its application then reads all of it with one call. Returns the largest window offered.
fn round_trip(h: &mut FastPathHarness, sizes: &[usize], reply: &[u8], frames: bool) -> usize {
    let left = |h: &FastPathHarness| {
        let stats = h.server.fast_path_stats();
        (exits(h), stats.rx_fallbacks, stats.rx_native_non_fast, stats.rx_slot_fallback)
    };
    let (data, now, left0) = (make_pattern(sizes.iter().sum(), 7, 3), h.now, left(h));
    let mut rest = &data[..];
    for &size in sizes {
        let (part, after) = rest.split_at(size);
        assert_eq!(h.client.write_turn(h.c, part, true, || now).unwrap().0, size);
        rest = after;
    }
    assert_eq!(sizes_sent_by_client(h), sizes, "not sent at once");
    let now = h.tick(ROUND_US / 2);
    h.server.drive_step(now, BUDGET);
    assert_eq!((unread_in(h), left(h)), ((0, data.len()), left0), "not received on the fast path");
    assert!(read_at_once(h, data.len(), sizes.len(), frames) == data);
    if !reply.is_empty() {
        assert_eq!(h.server.write_turn(h.s, reply, true, || now).unwrap().0, reply.len());
    }
    // What reading leaves to do, such as a window update, is due at once.
    if h.server.next_deadline().is_some_and(|at| at <= now) {
        h.server.drive_step(now, BUDGET);
    }
    assert!(h.server_fast_ok() && left(h) == left0);
    let offered = windows_sent_by_server(h).into_iter().max().unwrap_or(0);
    let now = h.tick(ROUND_US / 2);
    h.client.drive_step(now, BUDGET);
    assert_eq!(h.read_client_str(), reply);
    offered as usize
}

/// A pair whose server tunes a receive capacity of `capacity`, and whose client has sent enough requests that it may
/// send 32 KiB at once. The next octet it sends has a sequence number of `start` modulo 32 KiB: segments without
/// timestamps, and small ones, are only looked at for tuning when they cross a multiple of that.
fn pair_for_bursts(timestamps: bool, capacity: usize, start: u32, port: u16) -> FastPathHarness {
    let mut wait = 4;
    for _ in 0..2 {
        let base = |cfg: &mut NetworkConfig| {
            let c = &mut cfg.tcp.connection;
            (c.timestamps, c.adaptive_ack, c.delayed_ack_us) = (timestamps, false, DELACK_US);
        };
        let mut h = FastPathHarness::builder().port(port).connect(false).build_with(
            |cfg| {
                base(cfg);
                // Its congestion window opens although it sends less than that allows.
                cfg.tcp.connection.congestion_algorithm = ntcp::CongestionAlgorithm::Reno;
                cfg.tcp.connection.ratelimited_increase = false;
            },
            |cfg| {
                base(cfg);
                (cfg.tcp.connection.receive_capacity, cfg.tcp.connection.receive_capacity_max) = (capacity, 16 * capacity);
            },
        );
        h.step(wait);
        (h.c, h.s) = h.connect_extra();
        h.exchange_transparent_rpc(b"init", b"rdy!");
        // Less than what makes a receiver offer more: 10 segments per round trip.
        for requests in [10, 3] {
            pipelined_requests(&mut h, requests, if timestamps { 1_448 } else { 1_460 });
        }
        assert!(h.server_fast_ok());
        assert_eq!(h.server.transport_info(h.s).unwrap().receive_capacity, capacity);
        let next = h.server.endpoint.fast_path_slot_hot(h.server_core_slot()).unwrap().rcv_nxt;
        let off = start.wrapping_sub(next) % 32_768;
        if off == 0 {
            return h;
        }
        // The first sequence number goes up by one every 4 us (RFC 9293, 3.4.1).
        wait += 4 * u64::from(off);
    }
    panic!("the first sequence number does not follow the clock");
}

/// The client sends `segments`, (how many, of what size), once per round trip. They are more than the receiver has
/// measured before, and the application leaves nothing unread, so the client is to be offered more than at first,
/// whatever its sequence numbers are. Returns the cases where it is not.
fn stuck_with_bursts(timestamps: bool, capacity: usize, segments: &[(usize, usize)], port: u16) -> Vec<String> {
    let sizes: Vec<usize> = segments.iter().flat_map(|&(count, size)| vec![size; count]).collect();
    let mut stuck = Vec::new();
    for start in [0, 8_192, 16_384, 24_576] {
        for frames in [false, true] {
            let mut h = pair_for_bursts(timestamps, capacity, start, port);
            for _ in 0..12 {
                round_trip(&mut h, &sizes, b"", frames);
            }
            // By now no window update waits for more to be read.
            let offered = round_trip(&mut h, &[100], b"ok", frames);
            let info = h.server.transport_info(h.s).unwrap();
            assert!(info.timestamps_negotiated == timestamps && info.rtt_us.is_some_and(|us| us != 0));
            if info.receive_capacity <= capacity || offered <= capacity {
                let now = info.receive_capacity;
                stuck.push(format!("{segments:?} from {start}, frames {frames}: {now} of {capacity}, offered {offered}"));
            }
        }
    }
    stuck
}

#[test]
fn a_few_full_segments_per_round_trip_raise_a_tuned_receive_capacity() {
    // One segment more than the 10 that the receiver starts from.
    let stuck = stuck_with_bursts(true, 32_768, &[(11, 1_448)], 7_740);
    assert!(stuck.is_empty(), "{stuck:#?}");
}

#[test]
fn bursts_of_32_kib_without_timestamps_raise_a_tuned_receive_capacity() {
    let mut stuck = stuck_with_bursts(false, TUNED_FROM, &[(32, 1_024)], 7_741);
    stuck.extend(stuck_with_bursts(false, TUNED_FROM, &[(64, 512)], 7_742));
    assert!(stuck.is_empty(), "{stuck:#?}");
}

#[test]
fn bursts_of_small_segments_raise_a_tuned_receive_capacity() {
    let mut stuck = stuck_with_bursts(true, TUNED_FROM, &[(64, 512)], 7_743);
    stuck.extend(stuck_with_bursts(true, TUNED_FROM, &[(62, 512), (1, 1_024)], 7_744));
    stuck.extend(stuck_with_bursts(true, TUNED_FROM, &[(1, 1_024), (62, 512)], 7_745));
    assert!(stuck.is_empty(), "{stuck:#?}");
}
