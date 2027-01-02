// Senders on the fast path that can't send what they have: they wait outside
// `FastPathState::unsent_tx_conns`, where nobody looks at them, until something lets them send.
use super::*;
use crate::test_support::{
    summed_memory,
    AS_A_CHUNK_GOES, BUDGET, CLIENT_MAC, FastPathHarness, NO_DEVICE, Queue, SERVER_MAC, Stepped, TestChunkPool, TestIo, TestIoStats, default_bulk_tso_caps,
    drain_all_events, group_beside_stores, make_pattern, read_all_len, refuse, tight_buffer_memory, us_to_ticks,
};
use std::{cell::RefCell, rc::Rc, sync::{Arc, atomic::Ordering}};

type Pairs = Vec<(ConnId, ConnId)>;

/// How many of the server's connections take turns to send and how many wait, once it is certain
/// that nobody waits who could send.
#[track_caller]
fn turns(h: &FastPathHarness) -> (usize, usize) {
    h.server.check_unsent_turns();
    let fast_path = h.server.fast_path.as_ref().unwrap();
    (fast_path.unsent_tx_conns.len(), fast_path.unsent_tx_waiting)
}

fn core_slot(h: &FastPathHarness, s: ConnId) -> u32 {
    h.server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32
}

fn fast_ok(h: &FastPathHarness, s: ConnId) -> bool {
    h.server.endpoint.fast_path_slot_hot(core_slot(h, s)).is_some_and(|hot| hot.fast_ok())
}

fn unsent(h: &FastPathHarness, s: ConnId) -> usize {
    h.server.fast_path.as_ref().unwrap().conn_unsent_tx_len(core_slot(h, s))
}

fn acknowledged(h: &FastPathHarness, s: ConnId) -> u64 {
    let core = h.server.connections[s.slot()].value.as_ref().unwrap().core;
    h.server.endpoint.send_progress(core).unwrap().acknowledged
}

fn exits(h: &FastPathHarness) -> u64 { h.server.fast_path_stats().total_exits() }

/// The client ports of the frames the server sent and the client has not taken.
fn receivers(h: &FastPathHarness) -> Vec<u16> {
    h.to_client.borrow().iter().map(|f| u16::from_be_bytes([f[36], f[37]])).collect()
}

fn client_port(h: &FastPathHarness, c: ConnId) -> u16 { h.client.connection_info(c).unwrap().local.port() }

/// `n` pairs on the fast path, without Nagle. The clients acknowledge each segment at once, so that
/// no probe comes due while one is on its way.
fn pairs(
    n: usize,
    port: u16,
    client: impl FnOnce(&mut NetworkConfig),
    server: impl FnOnce(&mut NetworkConfig),
) -> (FastPathHarness, Pairs) {
    let mut h = FastPathHarness::builder().connect(false).port(port).build_with(
        |cfg| {
            cfg.tcp.max_connections = n;
            (cfg.tcp.connection.adaptive_ack, cfg.tcp.connection.delayed_ack_us) = (false, 0);
            client(cfg);
        },
        |cfg| {
            cfg.tcp.max_connections = n;
            cfg.tcp.connection.send_capacity = 262_144;
            server(cfg);
        },
    );
    let pairs = h.connect_n(n, true);
    (h.c, h.s) = pairs[0];
    assert!(pairs.iter().all(|&(_, s)| fast_ok(&h, s)));
    (h, pairs)
}

#[track_caller]
fn send(h: &mut FastPathHarness, s: ConnId, data: &[u8]) {
    h.server.write_whole(s, data, WriteOptions::default());
    let now = h.now;
    h.server.push_step(s, now);
}

/// `n` pairs whose servers have sent of `data` what cwnd allows. Nothing has arrived yet.
fn waiting_senders(n: usize, data: &[u8], port: u16) -> (FastPathHarness, Pairs) {
    let (mut h, pairs) = pairs(n, port, |_| {}, |_| {});
    for &(_, s) in &pairs {
        send(&mut h, s, data);
        assert!(unsent(&h, s) != 0 && fast_ok(&h, s));
    }
    assert_eq!(turns(&h), (0, n));
    (h, pairs)
}

/// The client takes everything that is on its way.
fn deliver(h: &mut FastPathHarness) {
    let now = h.now;
    while !h.to_client.borrow().is_empty() {
        h.client.drive_step(now, BUDGET);
    }
}

fn timeouts(h: &FastPathHarness) -> (u64, u64) {
    (h.server.fast_path_stats().pto_promotions, h.server.endpoint.loss_counters().timeouts)
}

/// Steps on until each client has all of `data`, of which it has read `got`. That must not take a
/// timeout.
#[track_caller]
fn finish(h: &mut FastPathHarness, pairs: &[(ConnId, ConnId)], data: &[u8], got: Vec<Vec<u8>>) {
    finish_with(BUDGET, h, pairs, data, got);
}

/// `finish`, where the clients drive with `budget`.
#[track_caller]
fn finish_with(
    budget: WorkBudget,
    h: &mut FastPathHarness,
    pairs: &[(ConnId, ConnId)],
    data: &[u8],
    mut got: Vec<Vec<u8>>,
) {
    let before = timeouts(h);
    got.resize(pairs.len(), Vec::new());
    for _ in 0..400 {
        let now = h.tick(100);
        h.client.drive_step(now, budget);
        for (&(c, _), got) in pairs.iter().zip(&mut got) {
            got.extend(read_all_len(&mut h.client, c));
        }
        h.server.drive_step(now, BUDGET);
        turns(h);
        if got.iter().all(|got| got.len() >= data.len())
            && pairs.iter().all(|&(_, s)| h.server.transport_info(s).unwrap().unacked == 0)
        {
            break;
        }
    }
    for got in &got {
        assert!(got == data, "{} of {}", got.len(), data.len());
    }
    assert_eq!((timeouts(h), turns(h)), (before, (0, 0)));
}

#[test]
fn an_ack_brings_a_waiting_sender_back() {
    let data = make_pattern(100_000, 7, 3);
    let (mut h, pairs) = waiting_senders(1, &data, 7_600);
    let exits0 = exits(&h);
    // Until then there is nothing to do for it.
    let now = h.now;
    let idle = h.server.drive(now, BUDGET).unwrap();
    assert!(!idle.more_work && idle.transmitted == 0 && h.server.next_deadline() > Some(now));
    assert_eq!(turns(&h), (0, 1));

    // The drive that receives the ACKs sends, and it waits again.
    let now = h.tick(100);
    h.client.drive_step(now, BUDGET);
    let got = h.read_client_str();
    let sent = h.server.drive(now, BUDGET).unwrap().transmitted;
    assert!(sent * 1_448 >= got.len(), "{sent} segments after {} octets arrived", got.len());
    assert_eq!(turns(&h), (0, 1));

    finish(&mut h, &pairs, &data, vec![got]);
    assert_eq!(exits(&h), exits0);
}

/// The window can open without anything acknowledged: the client reads older data while what fills
/// the rest of the window is still on its way.
#[test]
fn a_window_update_brings_a_waiting_sender_back() {
    let small_window = |cfg: &mut NetworkConfig| {
        cfg.tcp.connection.receive_capacity = 16_384;
        cfg.tcp.connection.receive_capacity_max = 0;
    };
    let (mut h, pairs) = pairs(1, 7_601, small_window, |_| {});
    let (data, exits0) = (make_pattern(60_000, 7, 3), exits(&h));
    let (s, unread) = (h.s, 11_000);
    send(&mut h, s, &data[..unread]);
    for _ in 0..4 {
        h.step(100);
    }
    assert_eq!((h.server.transport_info(s).unwrap().unacked, turns(&h)), (0, (0, 0)));

    send(&mut h, s, &data[unread..]);
    assert_eq!(turns(&h), (0, 1));
    let on_the_way = std::mem::take(&mut *h.to_client.borrow_mut());
    let sent = unread + on_the_way.iter().map(|f| f.len() - 54).sum::<usize>();
    assert!(!on_the_way.is_empty() && sent < 16_384 + 1_448, "the window is the limit");

    let got = h.read_client_str();
    assert_eq!(got.len(), unread);
    let now = h.tick(10);
    h.client.drive_step(now, BUDGET);
    let acknowledged0 = acknowledged(&h, s);
    let report = h.server.drive(now, BUDGET).unwrap();
    assert_eq!((report.received, acknowledged(&h, s)), (1, acknowledged0));
    assert!(report.transmitted != 0, "the window opened and nobody sent");

    let later = std::mem::replace(&mut *h.to_client.borrow_mut(), on_the_way);
    h.to_client.borrow_mut().extend(later);
    // An ACK for the whole window at once would announce less than a segment, which ends the fast path.
    finish_with(WorkBudget::new(2, 64, 64, 64), &mut h, &pairs, &data, vec![got]);
    assert_eq!(exits(&h), exits0);
}

/// Another active connection keeps burst input running when the first leaves the fast path.
/// Only a still-live probe may follow the outstanding segments back onto it.
#[test]
fn a_window_update_cannot_revive_an_expired_probe_on_the_fast_path() {
    check_reopened_window(2, Reopen::Original);
}

#[test]
fn a_smaller_window_keeps_the_full_tail_probe_on_the_general_path() {
    check_reopened_window(1, Reopen::Smaller);
}

#[test]
fn a_smaller_window_keeps_the_full_tail_probe_with_burst_input() {
    check_reopened_window(2, Reopen::Smaller);
}

#[test]
fn a_window_that_exactly_fits_the_flight_allows_a_fast_return() {
    check_reopened_window(2, Reopen::Exact);
}

#[test]
fn a_live_flight_can_return_to_the_fast_path_without_tail_probes() {
    check_reopened_window(2, Reopen::WithoutTlp);
}

fn set_ack_window(h: &FastPathHarness, ack: &[u8], wire: u16) -> Vec<u8> {
    let client = h.client.connection_info(h.c).unwrap();
    let ip = ntcp::IpMetadata { source: client.local.ip(), destination: client.peer.ip() };
    let mut frame = ack.to_vec();
    let end = 14 + usize::from(u16::from_be_bytes([frame[16], frame[17]]));
    let tcp = &mut frame[34..end];
    tcp[14..16].copy_from_slice(&wire.to_be_bytes());
    tcp[16..18].fill(0);
    let sum = ntcp::wire::checksum(ip, tcp).unwrap();
    tcp[16..18].copy_from_slice(&sum.to_be_bytes());
    frame
}

fn loss_triple(h: &FastPathHarness) -> (u64, u64, u64) {
    let loss = h.server.endpoint.loss_counters();
    (loss.loss_probes, loss.timeouts, loss.retransmitted_segments)
}

#[derive(Eq, PartialEq)]
enum Reopen { Original, Smaller, Exact, WithoutTlp }

fn check_reopened_window(n: usize, window: Reopen) {
    use crate::test_support::parse_eth_ipv4_tcp;

    let tlp = window != Reopen::WithoutTlp;
    let offsets: &[i64] = if window == Reopen::Original { &[-1, 0] } else { &[-1] };
    for &offset in offsets {
        let (mut h, _) = pairs(n, 7_651, |cfg| {
            // A fixed receive buffer negotiates a scale that can express three MSS exactly.
            if window == Reopen::Exact { cfg.tcp.connection.receive_capacity_max = 0; }
        }, |cfg| cfg.tcp.connection.tlp = tlp);
        let s = h.s;
        let before = acknowledged(&h, s);
        let hot = h.server.endpoint.fast_path_slot_hot(h.server_core_slot()).unwrap();
        let (start, mss) = (hot.snd_nxt, usize::from(hot.mss));
        let data = make_pattern(4 * mss, 7, 3);
        send(&mut h, s, &data);
        let sent = h.server.connection_fast_path_state(s).unwrap();
        assert!(sent.fast_ok && sent.flight_bytes as usize == data.len());
        let mut lost = h.to_client.borrow_mut().split_off(1);
        assert_eq!(lost.len(), 3);
        let now = h.tick(100);
        h.client.drive_step(now, BUDGET);
        assert_eq!(h.to_server.borrow().len(), 1);

        // Close on the client's ACK, then change only its window and checksum.
        let mut update = h.to_server.borrow_mut().pop_front().unwrap();
        h.to_server.borrow_mut().push_back(set_ack_window(&h, &update, 0));
        let at = h.tick(100);
        h.server.drive_step(at, BUDGET);
        let off = h.server.connection_fast_path_state(s).unwrap();
        assert!(!off.fast_ok && h.server.fast_path_active_flows() == n - 1);
        let info = h.server.transport_info(s).unwrap();
        assert_eq!(info.unacked, 3);
        assert_eq!(acknowledged(&h, s), before + mss as u64);
        let interval =
            2 * info.rtt_us.unwrap() + h.server.config().tcp.connection.tlp_timer_margin_us;
        let pto = at + us_to_ticks(&h.server, interval);
        let rto = at + us_to_ticks(&h.server, info.rto_us);
        assert!(pto + 1 < rto);
        assert_eq!(h.server.next_deadline(), Some(rto));

        assert!(info.window_scaling_negotiated && info.send_window_scale > 0);
        let unit = 1 << info.send_window_scale;
        let flight = data.len() - mss;
        if window == Reopen::Exact {
            assert_eq!(flight % unit, 0);
            update = set_ack_window(&h, &update, (flight / unit) as u16);
        } else if window == Reopen::Smaller {
            let wire = mss.div_ceil(unit);
            assert!((mss..2 * mss).contains(&(wire * unit)));
            update = set_ack_window(&h, &update, wire as u16);
        }
        // No intervening timer drive, even when the update arrives exactly at the PTO.
        let open = pto.checked_add_signed(offset).unwrap();
        let live = tlp && open < pto;
        let (due, index, expected) = if live { (pto, 2, (1, 0)) } else { (rto, 0, (0, 1)) };
        let (want, _, payload) = parse_eth_ipv4_tcp(&lost[index]).unwrap();
        let pos = (index + 1) * mss;
        assert_eq!((want, payload), (start.wrapping_add(pos as u32), &data[pos..pos + mss]));

        h.to_server.borrow_mut().push_back(update);
        h.server.drive_step(open, BUDGET);
        let back = h.server.connection_fast_path_state(s).unwrap();
        assert_eq!(acknowledged(&h, s), before + mss as u64);
        let graduate = !tlp || (live && window != Reopen::Smaller);
        assert_eq!(back.fast_ok, graduate);
        assert_eq!(back.graduations, sent.graduations + u32::from(graduate));
        if graduate {
            let limits = h.server.endpoint.fast_path_tx_limits(h.server_core_slot(), open).unwrap();
            assert_eq!(limits.flight_bytes as usize, flight);
            if window == Reopen::Exact {
                assert_eq!(limits.snd_wnd, limits.flight_bytes);
            } else {
                assert!(limits.snd_wnd > limits.flight_bytes);
            }
        }
        // With TLP disabled the fast timer may still wake up, but must send no probe.
        if !tlp { h.server.drive_step(pto, BUDGET); }
        assert_eq!(h.server.next_deadline(), Some(due));
        if !live {
            h.server.drive_step(rto - 1, BUDGET);
        }
        assert!(h.to_client.borrow().is_empty());
        h.server.drive_step(due, BUDGET);
        let loss = h.server.endpoint.loss_counters();
        assert_eq!((loss.loss_probes, loss.timeouts), expected, "open {open}, PTO {pto}");
        assert_eq!(h.to_client.borrow().len(), 1);
        let retry = h.to_client.borrow_mut().pop_front().unwrap();
        let (seq, _, bytes) = parse_eth_ipv4_tcp(&retry).unwrap();
        assert_eq!((seq, bytes), (want, payload));
        if tlp {
            assert_eq!(h.server.fast_path_stats().pto_promotions, u64::from(graduate));
        }
        // With no other active connection the update goes directly to the stack.
        let refused = n == 2 && !graduate;
        assert_eq!(back.graduate_rejects, off.graduate_rejects + u32::from(refused));
        if refused {
            assert_eq!(back.last_graduate_reject, Some(FastPathGraduateRejectReason::SendOrFlightIneligible));
        }

        // Deliver the two delayed originals before the retry with its newer timestamp.
        h.server.drive_step(due + 1, BUDGET);
        assert!(h.to_client.borrow().is_empty());
        lost.remove(index).unwrap();
        lost.push_back(retry);
        h.to_client.borrow_mut().extend(lost);
        h.now = due + 1;
        deliver(&mut h);
        assert_eq!(h.read_client_str(), data);
        h.server.drive_step(h.now, BUDGET);
        assert_eq!(acknowledged(&h, s), before + data.len() as u64);
    }
}

/// Close on an ACK, reopen with the same ACK or with the entire flight covered, then service the
/// timer. The window may shrink to one scaled MSS. The first retry still covers the original segment.
#[test]
fn reopened_window_timer_matrix() {
    use crate::test_support::parse_eth_ipv4_tcp;
    use ntcp::{DropReason, EndpointError, InputDisposition};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Path { Regular, Fast, OpenWhileParked, OpenAfterHandoff, Accept, Discard }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Ack { Unchanged, Advancing, FullOnReopen }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Timing {
        Early, AtPto, AfterPto, MissedPto, AtRto, AfterRto, Tied, TiedLate,
        HandoffAfterPto, HandoffAtRto, HandoffAfterTie,
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Retry { Head, Tail, Quiet }
    use Ack::*;
    use Path::*;
    use Retry::*;
    use Timing::*;

    fn run(path: Path, ack: Ack, small: bool, timing: Timing, retry: Retry) {
        let parked = matches!(path, OpenWhileParked | OpenAfterHandoff);
        let delayed = matches!(path, Accept | Discard);
        let tied = matches!(timing, Tied | TiedLate | HandoffAfterTie);
        let late_handoff = matches!(timing, HandoffAfterPto | HandoffAtRto | HandoffAfterTie);
        // Without ACK progress a delayed departure can place the PTO exactly on the original RTO.
        // Also exercise ties produced by the RFC 8985 cap on a longer interval.
        let exact = tied && delayed && ack == Unchanged;
        let margin = if tied && !exact { 250_000 } else { 2_000 };
        let (mut h, _) = pairs(1, 7_653, |_| {}, |cfg| {
            cfg.tcp.connection.rto_min_us = 200_000;
            cfg.tcp.connection.tlp_timer_margin_us = margin;
        });
        let (s, core, slot) = (h.s, h.server_core(), h.server_core_slot());
        let client = h.client.connection_info(h.c).unwrap();
        let ip = ntcp::IpMetadata { source: client.local.ip(), destination: client.peer.ip() };
        // Keep a real ACK at SND.UNA for pure window updates.
        send(&mut h, s, b"a");
        let now = h.tick(100);
        h.client.drive_step(now, BUDGET);
        let mut update = h.to_server.borrow().front().unwrap().clone();
        h.server.drive_step(now, BUDGET);
        assert_eq!(h.read_client_str(), b"a");
        let initial = h.server.send_progress(s).unwrap();
        let start = initial.next_write_sequence;
        let mss = usize::from(h.server.endpoint.fast_path_slot_hot(slot).unwrap().mss);
        let data = make_pattern(4 * mss, 7, 3);
        let first = usize::from(ack != Unchanged);
        let sent = h.now;
        let n = if delayed { 3 } else { 4 };
        if delayed || path == Regular {
            assert!(h.server.endpoint.fast_path_invalidate_slot(slot).is_some());
            assert_eq!(h.server.endpoint.write(core, &data[..n * mss]), Ok(n * mss));
            h.server.drive_step(sent, BUDGET);
            assert!(!fast_ok(&h, s));
        } else {
            send(&mut h, s, &data);
            assert!(fast_ok(&h, s));
        }
        assert_eq!(h.to_client.borrow().len(), n);
        let mut originals = h.to_client.borrow_mut().split_off(first);
        let now = h.tick(100);
        if first != 0 {
            h.client.drive_step(now, BUDGET);
            update = h.to_server.borrow_mut().pop_back().unwrap();
        }
        assert!(h.to_server.borrow().is_empty());
        let closed = set_ack_window(&h, &update, 0);
        let arrival = h.tick(100);
        let mut departure = sent;
        let mut close = arrival;
        if delayed {
            // Only the stack can reserve fresh output. Input cannot see the fourth segment until
            // the device has released it. A discarded fresh segment counts as lost on departure.
            let info = h.server.transport_info(s).unwrap();
            let interval = us_to_ticks(&h.server, 2 * info.rtt_us.unwrap() + margin);
            let head = sent + us_to_ticks(&h.server, info.rto_us);
            let endpoint = &mut h.server.endpoint;
            assert_eq!(endpoint.next_deadline(), Some((sent + interval).min(head)));
            assert_eq!(endpoint.write(core, &data[3 * mss..]), Ok(mss));
            let mut buf = [0; 2048];
            let (poll, attempt) = endpoint.poll_reserved_transmit_for(now, core, &mut buf, 1).unwrap();
            let (packet, attempt) = (poll.packet.unwrap(), attempt.unwrap());
            let tail = ntcp::wire::parse(packet.ip, &buf[..packet.len]).unwrap();
            assert_eq!((tail.header.sequence, tail.payload), (start.wrapping_add((3 * mss) as u32), &data[3 * mss..]));
            assert_eq!(endpoint.input(arrival, ip, &closed[34..]), Err(EndpointError::OutputReserved));
            assert!(endpoint.is_output_reserved(core));
            assert_eq!((endpoint.acknowledged(core), endpoint.next_deadline()), (Ok(initial.acknowledged), None));
            endpoint.advance_clock(now).unwrap();
            departure = if exact { head - interval } else { h.tick(5_000) };
            assert!(departure > arrival);
            let endpoint = &mut h.server.endpoint;
            let reason = DropReason::NeighQueueFull;
            if path == Discard {
                assert!(endpoint.discard_unsubmitted(departure, attempt, None, reason).unwrap());
            } else {
                assert!(endpoint.accept_transmit(departure, attempt).unwrap());
                // The other full-size segments supply the Ethernet and IPv4 envelope.
                let mut frame = originals.back().unwrap().clone();
                frame[34..].copy_from_slice(&buf[..packet.len]);
                originals.push_back(frame);
            }
            assert!(!endpoint.is_output_reserved(core));
            assert_eq!(endpoint.drop_counts().get(reason), u64::from(path == Discard));
            assert_eq!(endpoint.acknowledged(core), Ok(initial.acknowledged));
            assert_eq!(endpoint.next_deadline(), Some((departure + interval).min(head)));
            close = departure + 1;
            assert_eq!(endpoint.input(close, ip, &closed[34..]), Ok(InputDisposition::Processed));
            // Collect the events raised outside a drive before checking the adapter's timer.
            h.server.drive_step(close, BUDGET);
        } else {
            if parked { leave_room(&mut h, 2_048); }
            h.to_server.borrow_mut().push_back(closed);
            h.server.drive_step(close, BUDGET);
        }
        assert_eq!(acknowledged(&h, s), initial.acknowledged + (first * mss) as u64);
        assert_eq!(hand_over_waits(&h, s), parked);
        assert_eq!(h.server.endpoint.fast_path_slot_sync_pending(slot), parked);
        assert!(!fast_ok(&h, s) && h.to_client.borrow().is_empty());
        let info = h.server.transport_info(s).unwrap();
        assert_eq!(info.unacked, (4 - first) as u32);
        let (srtt, rto_interval) = if parked {
            let hot = h.server.endpoint.fast_path_slot_hot(slot).unwrap();
            assert_eq!((hot.peer_wnd_wire, hot.flight_bytes() as usize), (0, (4 - first) * mss));
            let srtt = u64::from(hot.srtt_ticks);
            (srtt, srtt + us_to_ticks(&h.server, 200_000).max(4 * u64::from(hot.rttvar_ticks)))
        } else {
            (us_to_ticks(&h.server, info.rtt_us.unwrap()), us_to_ticks(&h.server, info.rto_us))
        };
        let head = if first == 0 { sent } else { close };
        let progress = if first == 0 { departure } else { close };
        let rto = head + rto_interval;
        let raw = progress + 2 * srtt + us_to_ticks(&h.server, margin);
        let pto = raw.min(rto);
        assert_eq!((raw == rto, pto == rto), (exact, tied));
        if path == OpenAfterHandoff {
            h.server.endpoint.set_embedding_charge(0);
            h.server.drive_step(close + 1, BUDGET);
        }
        if path != OpenWhileParked {
            assert!(!hand_over_waits(&h, s));
            assert_eq!(h.server.next_deadline(), Some(rto));
        }
        let open = match timing {
            AtPto => pto,
            AfterPto => pto + 1,
            _ => pto - 2,
        };
        assert!(open > close + 1);
        if ack == FullOnReopen {
            h.to_client.borrow_mut().append(&mut originals);
            h.client.drive_step(open - 1, BUDGET);
            update = h.to_server.borrow_mut().pop_back().unwrap();
            h.to_server.borrow_mut().clear();
        }
        assert!(info.window_scaling_negotiated && info.send_window_scale > 0);
        let unit = 1 << info.send_window_scale;
        let wide = usize::from(u16::from_be_bytes([update[48], update[49]]));
        assert!(wide * unit >= 4 * mss);
        let wire = if small { mss.div_ceil(unit) } else { wide };
        if small { assert!((mss..2 * mss).contains(&(wire * unit))); }
        h.to_server.borrow_mut().push_back(set_ack_window(&h, &update, wire as u16));
        h.server.drive_step(open, BUDGET);
        // Every partial reopen here repeats SND.UNA. While parked that loses the original
        // PTO, but a clean closed handoff can still preserve it until the window opens.
        let due = if path == OpenWhileParked || matches!(timing, AtPto | AfterPto) { rto } else { pto };
        let service = match timing {
            Early => pto,
            MissedPto | HandoffAfterPto => pto + 1,
            AtRto | HandoffAtRto => rto,
            AfterRto | TiedLate | HandoffAfterTie => rto + 1,
            _ => due,
        };
        if path == OpenWhileParked {
            if ack != FullOnReopen {
                assert!(hand_over_waits(&h, s));
                assert_eq!(h.server.endpoint.fast_path_slot_hot(slot).unwrap().peer_wnd_wire, wire as u16);
            }
            h.server.endpoint.set_embedding_charge(0);
            // Isolate the handoff from timer service, even if the original PTO is already due.
            let handoff = if late_handoff { service } else { open + 1 };
            h.server.drive_step(handoff, WorkBudget { timers: 0, ..BUDGET });
        }
        assert!(!hand_over_waits(&h, s) && !h.server.endpoint.fast_path_slot_sync_pending(slot));
        let covered = if ack == FullOnReopen { 4 } else { first };
        assert_eq!(acknowledged(&h, s), initial.acknowledged + (covered * mss) as u64);
        assert_eq!(h.server.transport_info(s).unwrap().unacked, (4 - covered) as u32);
        if retry == Quiet {
            assert_eq!(h.server.next_deadline(), None);
            h.server.drive_step(rto + 1, BUDGET);
        } else {
            assert_eq!(h.server.next_deadline(), Some(due));
            if service < due {
                // Poll at the original service time too, including a delayed handoff past PTO.
                h.server.drive_step(service, BUDGET);
                assert_eq!(h.server.next_deadline(), Some(due));
            }
            if !late_handoff || service < due { h.server.drive_step(due - 1, BUDGET); }
        }
        assert!(h.to_client.borrow().is_empty());
        assert_eq!(loss_triple(&h), (0, 0, 0));
        if retry != Quiet {
            let service = service.max(due);
            h.server.drive_step(service, BUDGET);
            assert_eq!(loss_triple(&h), (u64::from(retry == Tail), u64::from(retry == Head), 1));
            assert_eq!(h.to_client.borrow().len(), 1);
            let frame = h.to_client.borrow_mut().pop_front().unwrap();
            let (seq, _, bytes) = parse_eth_ipv4_tcp(&frame).unwrap();
            let pos = if retry == Tail { 3 * mss } else { first * mss };
            assert_eq!((seq, bytes.len()), (start.wrapping_add(pos as u32), mss));
            assert_eq!(bytes, &data[pos..pos + mss]);
            h.server.drive_step(service + 1, BUDGET);
            assert!(h.to_client.borrow().is_empty());
            originals.retain(|f| parse_eth_ipv4_tcp(f).unwrap().0 != seq);
            originals.push_back(frame);
            h.to_client.borrow_mut().append(&mut originals);
            h.now = service + 1;
            for _ in 0..500 {
                h.step(1_000);
                if h.server.transport_info(s).unwrap().unacked == 0 { break; }
            }
        }
        assert_eq!(h.read_client_str(), data);
        assert_eq!(acknowledged(&h, s), initial.acknowledged + data.len() as u64);
        let info = h.server.transport_info(s).unwrap();
        assert_eq!((info.unacked, info.send_used), (0, 0));
    }

    for (path, ack, small, timing, retry) in [
        (Regular, Unchanged, false, Early, Tail),
        (Regular, Unchanged, true, AtPto, Head),
        (Regular, Advancing, false, AfterPto, Head),
        (Regular, Advancing, true, MissedPto, Tail),
        (Regular, Advancing, false, AtRto, Head),
        (Regular, Unchanged, false, AfterRto, Head),
        (Regular, Advancing, false, Tied, Tail),
        (Regular, Advancing, false, TiedLate, Tail),
        (Regular, FullOnReopen, false, Early, Quiet),
        (Fast, Unchanged, false, Early, Tail),
        (Fast, Advancing, true, Early, Tail),
        (Fast, Advancing, false, AtPto, Head),
        (Fast, Advancing, true, AtRto, Head),
        (Fast, Advancing, false, Tied, Tail),
        (Fast, FullOnReopen, false, AtPto, Quiet),
        (OpenAfterHandoff, Unchanged, false, Early, Tail),
        (OpenAfterHandoff, Advancing, true, Early, Tail),
        (OpenAfterHandoff, Advancing, false, AtPto, Head),
        (OpenAfterHandoff, FullOnReopen, false, AfterPto, Quiet),
        (OpenWhileParked, Unchanged, false, Early, Head),
        (OpenWhileParked, Advancing, true, HandoffAfterPto, Head),
        (OpenWhileParked, Advancing, false, HandoffAtRto, Head),
        (OpenWhileParked, Advancing, false, HandoffAfterTie, Head),
        (OpenWhileParked, FullOnReopen, false, Early, Quiet),
        (Accept, Unchanged, false, Early, Tail),
        (Accept, Unchanged, true, Tied, Tail),
        (Accept, Advancing, false, AtPto, Head),
        (Accept, FullOnReopen, false, Early, Quiet),
        (Discard, Unchanged, false, Early, Tail),
        (Discard, Unchanged, true, Tied, Tail),
        (Discard, Advancing, false, AtRto, Head),
    ] {
        run(path, ack, small, timing, retry);
    }
}

/// A pair whose server has sent 100 octets and a full segment, and holds back a tail of 60 behind
/// them (RFC 896).
fn held_back_by_nagle(data: &[u8], port: u16) -> (FastPathHarness, Pairs, usize) {
    let (mut h, pairs) = pairs(1, port, |_| {}, |_| {});
    let s = h.s;
    h.server.set_nodelay(s, false).unwrap();
    assert!(fast_ok(&h, s));
    let mss = h.server.transport_info(s).unwrap().mss as usize;
    let now = h.now;
    assert_eq!(h.server.write_turn(s, &data[..100], true, || now).unwrap().0, 100);
    send(&mut h, s, &data[100..160 + mss]);
    assert_eq!((h.to_client.borrow().len(), unsent(&h, s), turns(&h)), (2, 60, (0, 1)));
    (h, pairs, mss)
}

#[test]
fn more_data_brings_a_waiting_sender_back() {
    let data = make_pattern(20_000, 7, 3);
    let (mut h, pairs, mss) = held_back_by_nagle(&data, 7_602);
    let (s, written, exits0) = (h.s, 160 + mss, exits(&h));
    // Still less than a segment.
    h.server.write_whole(s, &data[written..written + 40], WriteOptions::default());
    let now = h.now;
    assert_eq!(h.server.drive(now, BUDGET).unwrap().transmitted, 0);
    assert_eq!((unsent(&h, s), turns(&h)), (100, (0, 1)));
    // Now a whole one. Nobody pushes, so it takes a turn of the drive.
    h.server.write_whole(s, &data[written + 40..written + mss], WriteOptions::default());
    assert_eq!(turns(&h), (1, 0));
    assert_eq!(h.server.drive(now, BUDGET).unwrap().transmitted, 1);
    assert_eq!((unsent(&h, s), turns(&h)), (60, (0, 1)));

    h.server.write_whole(s, &data[written + mss..], WriteOptions::default());
    finish(&mut h, &pairs, &data, vec![]);
    assert_eq!(exits(&h), exits0);
}

/// The send buffer limits the flight, too. When it grows, what waited can go without an ACK.
#[test]
fn a_larger_send_buffer_brings_a_waiting_sender_back() {
    let (mut h, pairs) = pairs(1, 7_603, |_| {}, |cfg| {
        cfg.tcp.connection.send_capacity = 16_384;
        cfg.tcp.connection.send_capacity_min = 4_096;
    });
    let (s, slot, data) = (h.s, core_slot(&h, h.s), make_pattern(60_000, 7, 3));
    let cap = |h: &mut FastPathHarness, cap| {
        std::mem::replace(&mut h.server.fast_path.as_deref_mut().unwrap().conn_send_cap[slot as usize], cap)
    };
    // As if the buffer had been larger when all of this was written. No write finds it full, so
    // cwnd outgrows it.
    let small = cap(&mut h, data.len() as u32);
    for _ in 0..8 {
        send(&mut h, s, &data);
        while h.server.transport_info(s).unwrap().unacked != 0 {
            deliver(&mut h);
            assert!(!h.read_client_str().is_empty());
            h.step(100);
        }
        h.read_client_str();
    }
    let written = small as usize + 500;
    send(&mut h, s, &data[..written]);
    cap(&mut h, small);
    let now = h.now;
    let limits = h.server.endpoint.fast_path_tx_limits(slot, now).unwrap();
    assert!(limits.flight_bytes == limits.send_capacity && small < limits.snd_wnd.min(limits.cwnd), "{limits:?}");
    assert_eq!(h.server.drive(now, BUDGET).unwrap().transmitted, 0);
    assert_eq!((unsent(&h, s), turns(&h)), (500, (0, 1)));

    // As a write does that finds it full.
    assert!(h.server.grow_fast_send_cap(s.slot(), slot, 500).unwrap() > small);
    assert_eq!(turns(&h), (1, 0));
    assert_eq!(h.server.drive(now, BUDGET).unwrap().transmitted, 1);
    assert_eq!(unsent(&h, s), 0);
    finish(&mut h, &pairs, &data[..written], vec![]);
}

/// The send buffer grows on the general path, too, and the stack puts the connection back by itself.
/// A writer then gets the room there is now, not what there was when the connection left.
#[test]
fn a_buffer_that_grew_off_the_fast_path_counts_after_the_stacks_own_return() {
    for turn in [false, true] {
        let (mut h, _) = pairs(1, 7_606, |cfg| {
            (cfg.tcp.connection.receive_capacity, cfg.tcp.connection.receive_capacity_max) = (1 << 20, 1 << 20);
        }, |cfg| {
            (cfg.tcp.connection.send_capacity, cfg.tcp.connection.send_capacity_max) = (65_536, 1 << 20);
        });
        let (s, core, data) = (h.s, h.server_core(), make_pattern(1 << 20, 7, 3));
        let limits = |h: &FastPathHarness| {
            let fast_path = h.server.fast_path.as_ref().unwrap();
            (fast_path.conn_send_cap[core.index()] as usize, h.server.endpoint.fast_path_send_space(core).unwrap() as usize)
        };
        let empty = |h: &mut FastPathHarness| {
            for _ in 0..100 {
                h.step(200);
                h.read_client_str();
                if h.server.transport_info(h.s).unwrap().send_used == 0 { break; }
            }
            assert!(h.server.transport_info(h.s).unwrap().send_used == 0 && fast_ok(h, h.s));
        };
        // Writes that leave some room, so only cwnd grows.
        for _ in 0..12 {
            send(&mut h, s, &data[..65_000]);
            empty(&mut h);
        }
        // A writer that waits keeps it off until the buffer is empty.
        assert!(h.server.try_write(s, &data, WriteOptions::default()).unwrap().accepted < data.len());
        h.server.set_nodelay(s, true).unwrap();
        while h.server.try_write(s, &data, WriteOptions::default()).is_ok() {}
        assert!(!fast_ok(&h, s));
        empty(&mut h);
        let (old, now) = limits(&h);
        assert!(old < now, "{old} {now}");

        let mut taken = 0;
        if turn {
            while taken < now {
                let (accepted, _) = h.server.write_turn(s, &data[..1_000.min(now - taken)], true, || h.now).unwrap();
                assert_ne!(accepted, 0, "{taken} of {now}");
                taken += accepted;
            }
        } else {
            taken = h.server.try_write(s, &data, WriteOptions::default()).unwrap().accepted;
        }
        assert_eq!((taken, limits(&h).0, fast_ok(&h, s)), (now, now, true), "{old}");
    }
}

/// Calls that change a limit take the connection off the fast path first, and what waits goes along.
#[test]
fn calls_that_change_a_limit_take_a_waiting_sender_along() {
    let data = make_pattern(3_000, 7, 3);
    let (mut h, pairs, mss) = held_back_by_nagle(&data, 7_604);
    let s = h.s;
    h.server.set_nodelay(s, true).unwrap();
    assert_eq!((unsent(&h, s), turns(&h)), (0, (0, 0)));
    let now = h.now;
    assert_eq!(h.server.drive(now, BUDGET).unwrap().transmitted, 1, "the tail goes without an ACK");
    h.server.write_whole(s, &data[160 + mss..], WriteOptions::default());
    finish(&mut h, &pairs, &data, vec![]);

    let data = make_pattern(100_000, 7, 3);
    let (mut h, pairs) = waiting_senders(1, &data, 7_605);
    let s = h.s;
    h.server.set_send_buffer(s, 300_000).unwrap();
    assert_eq!((unsent(&h, s), turns(&h)), (0, (0, 0)));
    finish(&mut h, &pairs, &data, vec![]);
}

/// For a new route or path MTU the stack takes connections off the fast path by itself and tells
/// nobody. They are parked with their flights then, and have to be handed over to go on.
#[test]
fn a_waiting_sender_the_stack_parks_is_handed_over() {
    let data = make_pattern(60_000, 7, 3);
    for (port, all) in [(7_606, false), (7_607, true)] {
        let (mut h, pairs) = waiting_senders(3, &data, port);
        let parked = pairs[1].1;
        assert!(h.server.next_deadline() > Some(h.now));
        if all {
            h.server.endpoint.fast_path_invalidate_all();
        } else {
            assert!(h.server.endpoint.fast_path_invalidate_slot(core_slot(&h, parked)).is_none());
        }
        assert!(h.server.endpoint.fast_path_slot_sync_pending(core_slot(&h, parked)));
        assert_eq!((turns(&h), h.server.next_deadline()), ((0, 3), Some(h.now)), "all {all}");

        let now = h.now;
        h.server.drive_step(now, BUDGET);
        assert_eq!(turns(&h), (0, if all { 0 } else { 2 }));
        for &(_, s) in &pairs {
            assert_eq!(fast_ok(&h, s), !all && s != parked);
            assert!(!h.server.endpoint.fast_path_slot_sync_pending(core_slot(&h, s)));
        }
        assert!(h.server.next_deadline() > Some(now));
        // One that we take off ourselves is no reason to look at the others.
        assert!(h.server.sync_fast_path_conn_to_cold(h.server_core()));
        assert!(!h.server.has_staged_fast_path_tx());
        finish(&mut h, &pairs, &data, vec![]);
    }
}

/// Another sender may start to wait before anybody looks for the one the stack parked.
#[test]
fn a_parked_sender_is_not_forgotten_when_another_starts_to_wait() {
    let data = make_pattern(60_000, 7, 3);
    let (mut h, pairs) = pairs(2, 7_640, |_| {}, |_| {});
    let (parked, other) = (pairs[0].1, pairs[1].1);
    send(&mut h, parked, &data);
    assert!(h.server.endpoint.fast_path_invalidate_slot(core_slot(&h, parked)).is_none());
    send(&mut h, other, &data);
    assert_eq!((turns(&h), h.server.next_deadline()), ((0, 2), Some(h.now)));

    let now = h.now;
    h.server.drive_step(now, BUDGET);
    assert_eq!((turns(&h), fast_ok(&h, parked), fast_ok(&h, other)), ((0, 1), false, true));
    finish(&mut h, &pairs, &data, vec![]);
}

/// So it does for want of memory, and then the handover itself is refused. Nobody asks again before
/// there is memory, and the retry takes the unsent data along.
#[test]
fn a_waiting_sender_without_memory_is_handed_over_later() {
    const MEMORY: usize = 256 * 1024;
    let (mut h, pairs) = pairs(2, 7_608, |_| {}, |cfg| cfg.tcp.max_buffer_bytes = MEMORY);
    let data = make_pattern(30_000, 7, 3);
    for &(_, s) in &pairs {
        send(&mut h, s, &data);
    }
    assert_eq!(turns(&h), (0, 2));
    h.server.endpoint.set_embedding_charge(MEMORY);
    h.server.endpoint.fast_path_invalidate_all();
    assert_eq!((turns(&h), h.server.next_deadline()), ((0, 2), Some(h.now)));
    for _ in 0..3 {
        let now = h.tick(10);
        assert!(!h.server.drive(now, BUDGET).unwrap().more_work);
        assert!(h.server.next_deadline() > Some(now));
        for &(_, s) in &pairs {
            assert!(h.server.is_fast_path_handoff_pending(core_slot(&h, s)) && unsent(&h, s) != 0);
        }
    }
    assert_eq!(turns(&h), (0, 2));

    h.server.endpoint.set_embedding_charge(0);
    assert_eq!(h.server.next_deadline(), Some(h.now));
    let now = h.now;
    h.server.drive_step(now, BUDGET);
    assert_eq!((turns(&h), pairs.iter().map(|&(_, s)| unsent(&h, s)).sum()), ((0, 0), 0usize));
    finish(&mut h, &pairs, &data, vec![]);
}

/// Memory can be used up without pressure. Then the handover of one that the stack parks is refused
/// while another waits on the fast path all along. The parked one is looked for once, not in every
/// drive, and whoever sleeps until `next_deadline` doesn't spin.
#[test]
fn a_parked_sender_without_memory_is_looked_for_once() {
    const MEMORY: usize = 256 * 1024;
    let (mut h, pairs) = pairs(2, 7_614, |_| {}, |cfg| {
        (cfg.tcp.max_buffer_bytes, cfg.tcp.buffer_pressure_bytes) = (MEMORY, Some(MEMORY));
    });
    let data = make_pattern(30_000, 7, 3);
    for &(_, s) in &pairs {
        send(&mut h, s, &data);
    }
    let (parked, other) = (core_slot(&h, pairs[0].1), pairs[1].1);
    // Fill ordinary room without entering pressure (pressure == ordinary_high).
    let room = h.server.endpoint.buffer_room();
    h.server.endpoint.set_embedding_charge(h.server.icmp_charge + room);
    assert_eq!((h.server.endpoint.buffer_room(), h.server.endpoint.memory_pressure()), (0, false));
    assert!(h.server.endpoint.fast_path_invalidate_slot(parked).is_none());
    assert_eq!((turns(&h), h.server.next_deadline()), ((0, 2), Some(h.now)));
    for _ in 0..3 {
        let now = h.tick(10);
        let more_work = h.server.drive(now, BUDGET).unwrap().more_work;
        // Refused before its flight was taken, so it stays parked.
        assert!(h.server.is_fast_path_handoff_pending(parked) && h.server.endpoint.fast_path_slot_sync_pending(parked));
        assert!(fast_ok(&h, other) && unsent(&h, other) != 0);
        assert!(h.server.next_deadline() > Some(now) && !more_work, "{:?} at {now}", h.server.next_deadline());
    }
    assert_eq!(turns(&h), (0, 2));

    h.server.endpoint.set_embedding_charge(0);
    assert_eq!(h.server.next_deadline(), Some(h.now));
    let now = h.now;
    h.server.drive_step(now, BUDGET);
    assert_eq!((turns(&h), unsent(&h, pairs[0].1), fast_ok(&h, other)), ((0, 1), 0, true));
    finish(&mut h, &pairs, &data, vec![]);
}

/// A handoff can wait for room in the send buffer while the link refuses a frame of the connection.
/// The ACKs that make the room are set aside then, and have to get through once the frame is gone.
#[test]
fn an_ack_that_was_set_aside_completes_the_handoff() {
    let mut h = FastPathHarness::builder().connect(false).port(7_609).build_with(
        |cfg| (cfg.tcp.connection.adaptive_ack, cfg.tcp.connection.delayed_ack_us) = (false, 0),
        |cfg| {
            cfg.tcp.autocorking = false;
            cfg.tcp.connection.send_capacity = 16_384;
            cfg.tcp.connection.send_capacity_min = 4_096;
            (cfg.tcp.connection.adaptive_ack, cfg.tcp.connection.delayed_ack_us) = (false, 0);
        },
    );
    h.server.endpoint.enable_tx_chunk_source(Box::new(ntcp_io::HeapChunkSource::new(4_096))).unwrap();
    (h.c, h.s) = h.connect_extra();
    let (s, slot, core) = (h.s, h.server_core_slot(), h.server_core());
    assert_eq!(h.server.endpoint.write(core, b"p").unwrap(), 1);
    let now = h.now;
    h.server.push_step(s, now);
    let now = h.tick(1_000);
    h.client.drive_step(now, BUDGET);
    assert_eq!(h.read_client_str(), b"p");
    h.step(250_000);
    h.graduate_adaptive_ack();
    h.client.set_nodelay(h.c, true).unwrap();
    h.server.set_nodelay(s, true).unwrap();
    h.to_client.borrow_mut().clear();

    // The flight takes the one chunk there is memory for.
    let data = make_pattern(4_095 + 5 * 17, 7, 3);
    let (flight, rest) = data.split_at(4_095);
    let now = h.now;
    for part in flight.chunks(256) {
        assert_eq!(h.server.write_turn(s, part, true, || now).unwrap().0, part.len());
    }
    for part in rest.chunks(17) {
        h.server.write_whole(s, part, WriteOptions::default());
    }
    // The fast path can have released the warmup tail. Leave exactly one flight of room.
    assert!(h.server.endpoint.fast_path_open_tx_tail::<()>(|| unreachable!()).is_ok());
    let mut store = h.server.endpoint.tx_store_mut();
    let (pad, _) = store.append_to_tail_and_dup(b"p");
    store.release_drop(pad);
    let base = h.server.endpoint.buffer_bytes();
    let shared = tight_buffer_memory(h.server.endpoint.reserve_bytes(), base / 2, base, base + rest.len());
    h.server.endpoint.share_buffer_memory(&shared, 0).unwrap();
    // The probe comes due, and the link refuses it.
    h.server_stats.tx_blocked.set(true);
    let now = h.tick(5_000_000);
    // The exact stack copy and the spill are both 85 bytes. Only the spill gets its block.
    thread_local! { static FIRST: std::cell::Cell<bool> = const { std::cell::Cell::new(true) }; }
    refuse::during(|n| n == 85 && FIRST.replace(false), || h.server.drive_step(now, BUDGET));
    assert!(h.server.is_fast_path_handoff_pending(slot) && !h.server.fast_path_state_unsynced(slot));
    assert!(h.server.endpoint.has_output_reservations());
    assert_eq!((unsent(&h, s), turns(&h).0 + turns(&h).1), (rest.len(), 1));

    let now = h.tick(100);
    deliver(&mut h);
    let mut got = h.read_client_str();
    assert_eq!(got.len(), flight.len());
    h.server.drive_step(now, BUDGET);
    assert!(!h.server.retained.is_empty() && h.server.is_fast_path_handoff_pending(slot));
    assert_eq!(turns(&h), (0, 1));

    h.server_stats.tx_blocked.set(false);
    for _ in 0..20 {
        let now = h.tick(100);
        h.server.drive_step(now, BUDGET);
        turns(&h);
        h.client.drive_step(now, BUDGET);
        got.extend(h.read_client_str());
    }
    assert!(got == data, "{} of {}", got.len(), data.len());
    assert!(h.server.retained.is_empty() && !h.server.is_fast_path_handoff_pending(slot));
    assert_eq!(turns(&h), (0, 0));
}

/// A sender that only has to keep its pace doesn't wait for an event: it keeps its place, and its
/// deadline is the network's.
#[test]
fn a_sender_that_keeps_its_pace_keeps_its_turn() {
    let (mut h, pairs) = pairs(1, 7_610, |_| {}, |cfg| {
        cfg.tcp.connection.pacing = Some(ntcp::PacingConfig {
            rate_gain_percent: 100,
            max_bytes_per_second: Some(10_000_000),
            max_burst_segments: 4,
            initial_window_burst: false,
        });
    });
    let (s, data) = (h.s, make_pattern(100_000, 7, 3));
    send(&mut h, s, &data);
    let mut paced = 0;
    while turns(&h) == (1, 0) {
        let due = h.server.next_deadline().unwrap();
        assert!(due > h.now);
        h.now = due;
        assert!(h.server.drive(due, BUDGET).unwrap().transmitted != 0);
        paced += 1;
    }
    // Until cwnd is full.
    assert!(paced != 0 && turns(&h) == (0, 1));
    let now = h.tick(10);
    h.client.drive_step(now, BUDGET);
    let got = h.read_client_str();
    h.server.drive_step(now, BUDGET);
    assert_eq!(turns(&h), (1, 0), "the ACKs leave only the pace to wait for");
    finish(&mut h, &pairs, &data, vec![got]);
}

/// Nor does it keep those behind it from sending.
#[test]
fn a_sender_that_keeps_its_pace_holds_up_nobody() {
    let (mut h, pairs) = pairs(2, 7_641, |_| {}, |cfg| {
        cfg.tcp.connection.pacing = Some(ntcp::PacingConfig {
            rate_gain_percent: 100,
            max_bytes_per_second: Some(10_000_000),
            max_burst_segments: 4,
            initial_window_burst: false,
        });
    });
    let data = make_pattern(100_000, 7, 3);
    send(&mut h, pairs[0].1, &data);
    let on_the_way = std::mem::take(&mut *h.to_client.borrow_mut());
    h.server.write_whole(pairs[1].1, &data, WriteOptions::default());
    let (now, second) = (h.now, client_port(&h, pairs[1].0));
    assert_eq!(turns(&h), (2, 0));
    h.server.drive_step(now, BUDGET);
    let sent = receivers(&h);
    assert!(!sent.is_empty() && sent.iter().all(|&port| port == second), "{sent:?}");
    h.to_client.borrow_mut().extend(on_the_way);
    finish(&mut h, &pairs, &data, vec![]);
}

/// After an RTO without a transmission the next one needs a new cwnd (RFC 5681, section 4.1), and
/// for that a connection leaves the fast path. That comes with time, when nobody looks at one that
/// waits, so it has to do so only once it can send.
#[test]
fn time_alone_does_not_move_a_waiting_sender() {
    // At 110 ms the idle check (SRTT + 201 ms from send) precedes the probe
    // (2*SRTT + 2 ms from the partial ACK). At 90 ms the probe is already due.
    const RTT_US: u64 = 110_000;
    let (mut h, pairs) = pairs(
        1,
        7_613,
        |cfg| {
            // Less than cwnd.
            cfg.tcp.connection.receive_capacity = 8_192;
            cfg.tcp.connection.receive_capacity_max = 0;
        },
        |_| {},
    );
    let (s, slot, data) = (h.s, core_slot(&h, h.s), make_pattern(60_000, 7, 3));
    // Until the RTT is known.
    for _ in 0..40 {
        send(&mut h, s, b"round");
        let now = h.tick(RTT_US);
        deliver(&mut h);
        h.read_client_str();
        h.server.drive_step(now, BUDGET);
    }
    let exits0 = exits(&h);
    send(&mut h, s, &data);
    assert_eq!((turns(&h), fast_ok(&h, s)), ((0, 1), true));

    // Half of the flight arrives and stays unread, so the window shrinks by what is acknowledged.
    let now = h.tick(RTT_US);
    let half = h.to_client.borrow().len() / 2;
    let later = h.to_client.borrow_mut().split_off(half);
    let acknowledged0 = acknowledged(&h, s);
    deliver(&mut h);
    assert_eq!(h.server.drive(now, BUDGET).unwrap().transmitted, 0);
    assert!(half != 0 && acknowledged(&h, s) > acknowledged0);
    assert_eq!(turns(&h), (0, 1));

    let rto = h.server.transport_info(s).unwrap().rto_us;
    let now = h.tick(rto - RTT_US + 1_000);
    assert!(h.server.endpoint.fast_path_tx_limits(slot, now).unwrap().idle_restart_due);
    assert_eq!(h.server.drive(now, BUDGET).unwrap().transmitted, 0);
    assert!(h.server.next_deadline() > Some(now));
    assert_eq!((turns(&h), fast_ok(&h, s), exits(&h)), ((0, 1), true, exits0));

    h.to_client.borrow_mut().extend(later);
    finish(&mut h, &pairs, &data, vec![]);
    assert_eq!(exits(&h), exits0 + 1);
}

/// Turns go round. One that comes back goes behind the others, and nobody is passed over.
#[test]
fn a_sender_that_comes_back_goes_to_the_end() {
    let data = make_pattern(100_000, 7, 3);
    let (mut h, pairs) = pairs(3, 7_611, |_| {}, |_| {});
    let ports: Vec<_> = pairs.iter().map(|&(c, _)| client_port(&h, c)).collect();
    // The first has used up its cwnd when the others begin.
    send(&mut h, pairs[0].1, &data);
    let on_the_way = std::mem::take(&mut *h.to_client.borrow_mut());
    for &(_, s) in &pairs[1..] {
        h.server.write_whole(s, &data, WriteOptions::default());
    }
    assert_eq!(turns(&h), (2, 1));
    let mut order = Vec::new();
    let mut turn = |h: &mut FastPathHarness| {
        let now = h.tick(10);
        assert_eq!(h.server.drive(now, WorkBudget::new(64, 1, 64, 64)).unwrap().transmitted, 1);
        order.push(ports.iter().position(|&p| [p] == *receivers(h)).unwrap());
        h.to_client.borrow_mut().drain(..).collect::<Vec<_>>()
    };
    let mut later = turn(&mut h);
    *h.to_client.borrow_mut() = on_the_way;
    deliver(&mut h);
    for _ in 0..7 {
        later.extend(turn(&mut h));
    }
    assert_eq!(order, [1, 2, 1, 0, 2, 1, 0, 2]);
    h.to_client.borrow_mut().extend(later);
    finish(&mut h, &pairs, &data, vec![]);
}

/// However many wait, an ACK is for one of them, and what else happens is for none.
#[test]
fn an_ack_brings_back_nobody_else() {
    const N: usize = 40;
    let data = make_pattern(20_000, 7, 3);
    let (mut h, mut pairs) = waiting_senders(N, &data, 7_612);
    let frames = std::mem::take(&mut *h.to_client.borrow_mut());
    for &(c, _) in [&pairs[7], &pairs[N - 1], &pairs[0]] {
        let port = client_port(&h, c);
        let own = frames.iter().filter(|f| u16::from_be_bytes([f[36], f[37]]) == port).cloned();
        *h.to_client.borrow_mut() = own.collect();
        let now = h.tick(10);
        h.client.drive_step(now, BUDGET);
        assert!(h.server.drive(now, BUDGET).unwrap().transmitted != 0);
        assert!(receivers(&h).iter().all(|&p| p == port));
        // What was left of its data fits, so it is through.
        assert_eq!(unsent(&h, pairs.iter().find(|p| p.0 == c).unwrap().1), 0);
        let now = h.now;
        h.client.drive_step(now, BUDGET);
        h.server.drive_step(now, BUDGET);
    }
    assert_eq!(turns(&h), (0, N - 3));
    // One that ends is not in the way of the others either.
    let (c, s) = pairs.remove(20);
    let port = client_port(&h, c);
    h.server.abort(s).unwrap();
    assert_eq!(turns(&h), (0, N - 4));
    let done = [7, N - 2, 0].map(|i| client_port(&h, pairs[i].0));
    *h.to_client.borrow_mut() = frames
        .into_iter()
        .filter(|f| {
            let to = u16::from_be_bytes([f[36], f[37]]);
            to != port && !done.contains(&to)
        })
        .collect();
    finish(&mut h, &pairs, &data, vec![]);
}

/// Whatever ends a connection takes it out, and the next one in its slot starts from nothing.
#[test]
fn a_waiting_sender_that_ends_leaves_nothing_behind() {
    let data = make_pattern(100_000, 7, 3);
    for (i, end) in ["abort", "close", "reset", "abort while parked", "close without memory"].into_iter().enumerate() {
        const MEMORY: usize = 1 << 20;
        // One place, so that the next connection gets the same.
        let (mut h, pairs) = pairs(1, 7_620 + i as u16, |cfg| cfg.tcp.max_connections = 2, |cfg| cfg.tcp.max_buffer_bytes = MEMORY);
        let (c, s, slot) = (h.c, h.s, core_slot(&h, h.s));
        send(&mut h, s, &data);
        assert_eq!(turns(&h), (0, 1), "{end}");
        let now = h.now;
        match end {
            "abort" => h.server.abort(s).unwrap(),
            "close" => h.server.close(s).unwrap(),
            "reset" => {
                h.client.abort(c).unwrap();
                h.client.drive_step(now, BUDGET);
                h.server.drive_step(now, BUDGET);
                assert_eq!(turns(&h), (0, 0));
                h.server.close(s).unwrap();
            }
            "abort while parked" => {
                h.server.endpoint.fast_path_invalidate_all();
                h.server.abort(s).unwrap();
            }
            _ => {
                h.server.endpoint.set_embedding_charge(MEMORY);
                h.server.close(s).unwrap();
                h.server.drive_step(now, BUDGET);
                assert_eq!((turns(&h), unsent(&h, s) != 0), ((0, 1), true));
                h.server.endpoint.set_embedding_charge(0);
                h.server.drive_step(now, BUDGET);
            }
        }
        assert_eq!(turns(&h), (0, 0), "{end}");
        if end.starts_with("close") {
            finish(&mut h, &pairs, &data, vec![]);
            h.client.close(c).unwrap();
        }
        for _ in 0..200 {
            drain_all_events(&mut h.server);
            drain_all_events(&mut h.client);
            h.step(1_000);
            if h.server.connections[s.slot()].value.is_none() {
                break;
            }
        }
        assert!(h.server.connections[s.slot()].value.is_none(), "{end}: not reclaimed");
        h.to_client.borrow_mut().clear();
        h.to_server.borrow_mut().clear();

        (h.c, h.s) = h.connect_extra();
        assert_eq!((core_slot(&h, h.s), turns(&h)), (slot, (0, 0)), "{end}");
        h.graduate_adaptive_ack();
        let (pair, s) = ([(h.c, h.s)], h.s);
        send(&mut h, s, &data);
        assert_eq!(turns(&h), (0, 1), "{end}");
        finish(&mut h, &pair, &data, vec![]);
    }
}

/// Random steps of three connections that send: after each, nobody waits who could send. In the end
/// everything has arrived.
#[test]
fn nobody_waits_who_could_send() {
    const MEMORY: usize = 1 << 20;
    let stream = make_pattern(1 << 20, 7, 3);
    let (mut waited, mut came_back, mut handoffs) = (0, 0, 0);
    for seed in 0..90usize {
        let (mut h, pairs) = pairs(
            3,
            7_700 + seed as u16,
            |cfg| {
                cfg.tcp.connection.receive_capacity = [4_096, 16_384, 65_535][seed % 3];
                cfg.tcp.connection.receive_capacity_max = 0;
            },
            |cfg| {
                cfg.tcp.max_buffer_bytes = MEMORY;
                if seed % 4 == 3 {
                    cfg.tcp.connection.pacing = Some(ntcp::PacingConfig {
                        rate_gain_percent: 100,
                        max_bytes_per_second: Some(10_000_000),
                        max_burst_segments: 4,
                        initial_window_burst: false,
                    });
                }
            },
        );
        let (mut sent, mut got) = ([0; 3], [0; 3]);
        let mut random = seed as u64 + 1;
        let read = |h: &mut FastPathHarness, got: &mut [usize; 3], i: usize| {
            let bytes = read_all_len(&mut h.client, pairs[i].0);
            assert!(stream[got[i]..].starts_with(&bytes), "seed {seed}, connection {i}");
            got[i] += bytes.len();
        };
        for step in 0..300 {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            let (action, i, n) = (random % 20, (random >> 8) as usize % 3, (random >> 16) as usize);
            let (c, s) = pairs[i];
            let before = turns(&h);
            let now = h.tick([0, 10, 100, 3_000][n % 4]);
            match action {
                0..=4 => {
                    let len = [1, 60, 1_000, 1_448, 5_000, 20_000][n % 6].min(stream.len() - sent[i]);
                    if let Ok(receipt) = h.server.try_write(s, &stream[sent[i]..][..len], WriteOptions::default()) {
                        sent[i] += receipt.accepted;
                    }
                    if n % 7 < 4 {
                        let _ = h.server.push(s, now);
                    }
                }
                5 => drop(h.server.push(s, now)),
                6..=9 => {
                    // Some of what is on its way arrives.
                    let len = h.to_client.borrow().len();
                    let later = h.to_client.borrow_mut().split_off(len.min(n % 12));
                    h.client.drive_step(now, BUDGET);
                    h.to_client.borrow_mut().extend(later);
                }
                10 | 11 => read(&mut h, &mut got, i),
                12..=15 => h.server.drive_step(now, WorkBudget::new(64, [0, 1, 2, 64][n % 4], 64, 64)),
                16 => {
                    // An ACK that comes with data.
                    let _ = h.client.write_turn(c, b"from the client", true, || now);
                    h.server.drive_step(now, BUDGET);
                    read_all_len(&mut h.server, s);
                }
                17 => {
                    let _ = if n % 5 == 0 { h.server.set_send_buffer(s, 4_096 << (n % 6)) } else { h.server.set_nodelay(s, n % 2 == 0) };
                }
                18 => match n % 5 {
                    0 => h.server.endpoint.fast_path_invalidate_all(),
                    1 => h.server.endpoint.set_embedding_charge(MEMORY),
                    2 | 3 => h.server.endpoint.set_embedding_charge(0),
                    _ => drop(h.server.endpoint.fast_path_invalidate_slot(core_slot(&h, s))),
                },
                _ => {
                    h.server_stats.fast_path_tx_block_remaining.set(n % 3);
                    h.server_stats.tx_block_remaining.set(n / 3 % 3);
                }
            }
            let after = turns(&h);
            waited += usize::from(after.1 != 0);
            came_back += usize::from(after.1 < before.1);
            handoffs += usize::from(h.server.fast_path_has_handoff_pending());
            // Whoever can send makes the network say so.
            let fast_path = h.server.fast_path.as_ref().unwrap();
            assert!(fast_path.unsent_tx_conns.is_empty() || h.server.next_deadline().is_some(), "seed {seed}, step {step}");
        }
        h.server.endpoint.set_embedding_charge(0);
        h.server_stats.fast_path_tx_block_remaining.set(0);
        h.server_stats.tx_block_remaining.set(0);
        for _ in 0..4_000 {
            if got == sent {
                break;
            }
            let now = h.tick(1_000);
            h.server.drive_step(now, BUDGET);
            turns(&h);
            h.client.drive_step(now, BUDGET);
            for i in 0..3 {
                read(&mut h, &mut got, i);
            }
        }
        assert_eq!(got, sent, "seed {seed}");
    }
    assert!(waited > 1_000 && came_back > 100 && handoffs > 100, "{waited} {came_back} {handoffs}");
}

/// An application that has much to send: it writes until the send buffer is full, and then again
/// only after it has heard `Writable`.
struct Writer<'a> {
    s: ConnId,
    data: &'a [u8],
    written: usize,
    waits: bool,
}

impl<'a> Writer<'a> {
    fn new(h: &mut FastPathHarness, s: ConnId, data: &'a [u8]) -> Self {
        let mut writer = Self { s, data, written: 0, waits: false };
        writer.write(h);
        assert!(writer.waits, "the send buffer takes everything");
        writer
    }

    #[track_caller]
    fn write(&mut self, h: &mut FastPathHarness) {
        while !self.waits && self.written < self.data.len() {
            match h.server.try_write(self.s, &self.data[self.written..], WriteOptions::default()) {
                Ok(receipt) => {
                    self.written += receipt.accepted;
                    let progress = h.server.send_progress(self.s).unwrap();
                    let queued = (progress.queued_end - progress.acknowledged) as usize;
                    let capacity = h.server.transport_info(self.s).unwrap().send_capacity;
                    assert!(queued <= capacity, "{queued} of {capacity}");
                }
                Err(Error::WouldBlock(_)) => self.waits = true,
                Err(err) => panic!("{err:?}"),
            }
        }
        let now = h.now;
        h.server.push_step(self.s, now);
    }
}

/// Takes the events of the server. Whoever of `writers` hears `Writable` writes on.
#[track_caller]
fn hear(h: &mut FastPathHarness, writers: &mut [Writer<'_>]) {
    let events = drain_all_events(&mut h.server);
    for writer in writers {
        if events.iter().any(|e| matches!(e, Event::Writable(id) if *id == writer.s)) {
            writer.waits = false;
            writer.write(h);
        }
    }
}

/// A round trip: the client takes and acknowledges what is on its way, then the server drives and
/// its application has its turn.
#[track_caller]
fn round(h: &mut FastPathHarness, writer: &mut Writer<'_>, got: &mut Vec<u8>) {
    let now = h.tick(100);
    h.client.drive_step(now, BUDGET);
    got.extend(h.read_client_str());
    let now = h.tick(100);
    h.client.drive_step(now, BUDGET);
    h.server.drive_step(now, BUDGET);
    hear(h, std::slice::from_mut(writer));
    turns(h);
}

/// The stack parks a connection for want of memory before anybody hands it over. Until then it knows
/// nothing of the unsent data, so its empty queue is no reason to tell the writer to go on.
#[test]
fn a_writer_waits_while_the_stack_has_its_connection_parked() {
    const MEMORY: usize = 1 << 20;
    let (mut h, _) = pairs(1, 7_806, |_| {}, |cfg| cfg.tcp.max_buffer_bytes = MEMORY);
    let (c, s, data) = (h.c, h.s, make_pattern(1_000_000, 7, 3));
    let mut writer = Writer::new(&mut h, s, &data);
    // Something to read, so that the connection has an event in any case.
    let now = h.now;
    h.client.write_whole(c, b"x", WriteOptions::default());
    h.client.push_step(c, now);
    h.server.drive_step(now, BUDGET);
    h.server.endpoint.set_embedding_charge(MEMORY);
    assert!(matches!(h.server.endpoint.set_nagle(h.server_core(), false), Err(EndpointError::FastPathPending)));
    assert!(!fast_ok(&h, s) && unsent(&h, s) != 0);
    let events = drain_all_events(&mut h.server);
    assert!(matches!(events[..], [Event::Readable(_)]), "{events:?}");
    assert!(!h.server.readiness(s).unwrap().writable);

    h.server.endpoint.set_embedding_charge(0);
    let mut got = Vec::new();
    while got.len() < data.len() {
        round(&mut h, &mut writer, &mut got);
        assert!(h.now < us_to_ticks(&h.server, 10_000_000), "stands still at {}", got.len());
    }
    assert!(got == data);
}

/// While memory is too short for a handoff every write is refused. The stack's queue has room then, but
/// only because the adapter still has what belongs there. So nobody may hear of room, neither a writer
/// that waits nor an application that only asks, and both hear `Writable` when the handoff is through.
#[test]
fn nobody_hears_of_room_while_a_handoff_is_blocked() {
    const MEMORY: usize = 1 << 20;
    let data = make_pattern(600_000, 7, 3);
    // Without any room the connection stays parked, beside another one on the fast path or alone. With
    // some the stack takes over what is in flight and a part of the rest, so that nobody is parked or
    // on the fast path.
    let cases = [(2, 0), (1, 0), (1, 4_096)].into_iter().flat_map(|case| [(case, false), (case, true)]);
    for (i, ((n, room), only_asks)) in cases.enumerate() {
        let (mut h, pairs) = pairs(n, 7_880 + i as u16, |_| {}, |cfg| {
            (cfg.tcp.max_buffer_bytes, cfg.tcp.buffer_pressure_bytes) = (MEMORY, Some(MEMORY));
            cfg.tcp.connection.send_capacity_max = 0;
        });
        let (s, core) = (h.s, h.server_core());
        // The one that only asks has had all of its writes taken.
        let mut writer = (!only_asks).then(|| Writer::new(&mut h, s, &data));
        let sent = if room == 0 { 131_072 } else { 163_840 };
        if only_asks {
            send(&mut h, s, &data[..sent]);
        }
        // Leave room for the lists. Only the writer that filled the buffer needs
        // another chunk for the ring flights.
        let room = if !only_asks && room != 0 { room + h.server.endpoint.tx_store().chunk_size() } else { room };
        let case = format!("{n} connections, room for {room}, only asks {only_asks}");
        leave_room(&mut h, room);
        let queued = unsent(&h, s);
        assert!(!h.server.sync_fast_path_conn_to_cold(core), "{case}");
        let slot = core_slot(&h, s);
        assert_eq!(h.server.endpoint.fast_path_slot_sync_pending(slot), room == 0, "{case}");
        let left = unsent(&h, s);
        assert!((1..=queued).contains(&left), "{case}: {left} of {queued}");
        assert_eq!(left == queued, room == 0, "{case}");
        assert_eq!(pairs.iter().filter(|&&(_, s)| fast_ok(&h, s)).count(), n - 1, "{case}");

        for _ in 0..3 {
            assert!(!h.server.readiness(s).unwrap().writable, "{case}");
            if !only_asks {
                let write = h.server.try_write(s, b"x", WriteOptions::default());
                assert!(matches!(write, Err(Error::WouldBlock(BlockReason::SendBuffer))), "{case}: {write:?}");
            }
            let now = h.tick(20_000);
            h.server.drive_step(now, BUDGET);
            let events = drain_all_events(&mut h.server);
            assert!(h.server.is_fast_path_handoff_pending(slot) && !events.contains(&Event::Writable(s)), "{case}: {events:?}");
        }
        // The memory is back, but the handoff is not through before the next turn.
        h.server.endpoint.set_embedding_charge(0);
        let events = drain_all_events(&mut h.server);
        assert!(h.server.is_fast_path_handoff_pending(slot) && !events.contains(&Event::Writable(s)), "{case}: {events:?}");
        assert!(!h.server.readiness(s).unwrap().writable, "{case}");

        if let Some(writer) = &mut writer {
            let mut got = Vec::new();
            while got.len() < data.len() {
                round(&mut h, writer, &mut got);
                assert!(h.now < us_to_ticks(&h.server, 10_000_000), "{case}: stands still at {}", got.len());
            }
            assert!(got == data, "{case}");
        } else {
            let now = h.tick(20_000);
            h.server.drive_step(now, BUDGET);
            let events = drain_all_events(&mut h.server);
            assert!(!h.server.is_fast_path_handoff_pending(slot) && events.contains(&Event::Writable(s)), "{case}: {events:?}");
            h.server.write_whole(s, &data[sent..sent + 10_000], WriteOptions::default());
            finish(&mut h, &pairs[..1], &data[..sent + 10_000], vec![]);
        }
    }
}

/// When the last stack flight is acknowledged the stack can return a connection to the fast path by
/// itself, while its handoff is blocked and the adapter still has unsent data. If the memory is gone
/// again before the next drive, every write is refused, so the fast path may not tell of room either.
#[test]
fn a_blocked_handoff_leaves_no_room_back_on_the_fast_path() {
    for (alone, port) in [(false, 7_890), (true, 7_891)] { blocked_handoff_leaves_no_room(alone, port); }
}

fn blocked_handoff_leaves_no_room(alone: bool, port: u16) {
    const MEMORY: usize = 1 << 20;
    let data = make_pattern(110_000, 7, 3);
    // Small segments make the stack grow its flight records. The last ACK frees them,
    // but the rest of the first chunk needs more records than that.
    let (mut h, pairs) = pairs(1, port, |_| {}, |cfg| {
        (cfg.tcp.max_buffer_bytes, cfg.tcp.buffer_pressure_bytes) = (MEMORY, Some(MEMORY));
        cfg.tcp.connection.mss = 512;
        cfg.tcp.connection.send_capacity_max = 0;
    });
    let (s, core, slot) = (h.s, h.server_core(), core_slot(&h, h.s));
    // Grow cwnd so the stack can send its whole prefix before any ACK makes room for more.
    let warmup = &data[..65_536];
    send(&mut h, s, warmup);
    finish(&mut h, &pairs, warmup, vec![]);
    send(&mut h, s, &data[..1_000]);
    h.server.write_whole(s, &data[1_000..100_000], WriteOptions::default());
    let queued = unsent(&h, s);
    leave_room(&mut h, 8_192);
    assert!(!h.server.sync_fast_path_conn_to_cold(core));
    let left = unsent(&h, s);
    assert!(!h.server.fast_path_state_unsynced(slot) && (1..queued).contains(&left));
    let other = (!alone).then(|| h.fill_for_good());
    if alone { h.server.endpoint.set_embedding_charge(usize::MAX); }
    let now = h.tick(100);
    h.server.drive_step(now, BUDGET);
    assert_eq!(h.server.transport_info(s).unwrap().notsent_bytes, left);
    assert_eq!(h.server.endpoint.buffer_room(), 0);
    // Earlier ACKs would let the stack refill the queue as it drains. Deliver only
    // the cumulative ACK and withhold TX so the returning sender keeps its suffix.
    let now = h.tick(100);
    h.client.drive_step(now, BUDGET);
    let got = h.read_client_str();
    assert_eq!(got.len() + left, 100_000);
    let last = h.to_server.borrow().len().checked_sub(1).expect("no ACK for the prefix");
    h.to_server.borrow_mut().drain(..last);
    h.server.drive_step(now, WorkBudget { transmit: 0, receive: 1, ..BUDGET });
    assert_eq!((h.server.transport_info(s).unwrap().send_used, unsent(&h, s)), (left, left));
    assert!(fast_ok(&h, s) && hand_over_waits(&h, s), "alone {alone}");
    drop(other);
    h.server.endpoint.set_embedding_charge(0);
    h.server.endpoint.set_embedding_charge(usize::MAX);
    assert!(fast_ok(&h, s) && h.server.is_fast_path_handoff_pending(slot) && unsent(&h, s) != 0,
        "alone {alone}: fast {}, waits {}, {} unsent, {} arrived", fast_ok(&h, s), h.server.is_fast_path_handoff_pending(slot), unsent(&h, s), got.len());

    for _ in 0..3 {
        for _ in 0..2 {
            assert!(!h.server.readiness(s).unwrap().writable);
        }
        let write = h.server.try_write(s, b"x", WriteOptions::default());
        assert!(matches!(write, Err(Error::WouldBlock(BlockReason::SendBuffer))), "{write:?}");
        let now = h.tick(20_000);
        h.server.drive_step(now, BUDGET);
        let events = drain_all_events(&mut h.server);
        assert!(h.server.is_fast_path_handoff_pending(slot) && !events.contains(&Event::Writable(s)), "{events:?}");
    }
    h.server.endpoint.set_embedding_charge(0);
    let now = h.tick(20_000);
    h.server.drive_step(now, BUDGET);
    let events = drain_all_events(&mut h.server);
    assert!(!h.server.is_fast_path_handoff_pending(slot) && events.contains(&Event::Writable(s)), "{events:?}");
    h.server.write_whole(s, &data[100_000..], WriteOptions::default());
    finish(&mut h, &pairs, &data, vec![got]);
}

/// For a new route or path MTU the stack parks a connection with data in flight, and without unsent data
/// the adapter hands it over only at its next ACK or PTO. A write does so at once and is taken, so an
/// application that asks first need not wait either.
#[test]
fn a_parked_connection_that_can_be_handed_over_is_writable() {
    let data = make_pattern(10_000, 7, 3);
    let (mut h, pairs) = pairs(1, 7_891, |_| {}, |_| {});
    let (c, s, slot) = (h.c, h.s, core_slot(&h, h.s));
    // Unread data goes along and stays readable.
    let now = h.now;
    h.client.write_whole(c, b"request", WriteOptions::default());
    h.client.push_step(c, now);
    h.server.drive_step(now, BUDGET);
    send(&mut h, s, &data[..100]);
    assert_eq!((h.server.transport_info(s).unwrap().unacked, unsent(&h, s)), (1, 0));
    h.server.endpoint.fast_path_invalidate_all();
    assert!(h.server.endpoint.fast_path_slot_sync_pending(slot));

    let ready = h.server.readiness(s).unwrap();
    assert!(ready.writable && ready.readable, "{ready:?}");
    assert!(!h.server.endpoint.fast_path_slot_sync_pending(slot) && !h.server.is_fast_path_handoff_pending(slot));
    send(&mut h, s, &data[100..]);
    assert_eq!(h.read_server_str(), b"request");
    finish(&mut h, &pairs, &data, vec![]);
}

/// Without memory that handoff is refused, after a walk through all flights. An application that goes on
/// asking does not repeat it: the next drive after there is memory does, also if no other connection
/// keeps the fast path going.
#[test]
fn asking_for_readiness_starts_a_handoff_only_once() {
    const MEMORY: usize = 1 << 20;
    let data = make_pattern(10_000, 7, 3);
    for n in [1, 2] {
        let (mut h, pairs) = pairs(n, 7_892 + n as u16, |_| {}, |cfg| {
            (cfg.tcp.max_buffer_bytes, cfg.tcp.buffer_pressure_bytes) = (MEMORY, Some(MEMORY));
        });
        let (s, slot) = (h.s, core_slot(&h, h.s));
        send(&mut h, s, &data[..100]);
        let charged = h.charged();
        h.server.endpoint.set_embedding_charge(MEMORY - charged);
        assert!(h.server.endpoint.fast_path_invalidate_slot(slot).is_none());
        assert!(h.server.endpoint.fast_path_slot_sync_pending(slot) && !h.server.is_fast_path_handoff_pending(slot));

        for _ in 0..3 {
            assert!(!h.server.readiness(s).unwrap().writable, "{n}");
            assert!(h.server.is_fast_path_handoff_pending(slot), "{n}");
            assert_eq!(pairs.iter().filter(|&&(_, s)| fast_ok(&h, s)).count(), n - 1);
            let now = h.tick(20_000);
            h.server.drive_step(now, BUDGET);
            let events = drain_all_events(&mut h.server);
            assert!(h.server.is_fast_path_handoff_pending(slot) && !events.contains(&Event::Writable(s)), "{n}: {events:?}");
        }
        h.server.endpoint.set_embedding_charge(0);
        assert!(!h.server.readiness(s).unwrap().writable && h.server.is_fast_path_handoff_pending(slot), "{n}");
        assert_eq!(h.server.next_deadline(), Some(h.now), "{n}");
        let now = h.now;
        h.server.drive_step(now, BUDGET);
        let events = drain_all_events(&mut h.server);
        assert!(!h.server.is_fast_path_handoff_pending(slot) && events.contains(&Event::Writable(s)), "{n}: {events:?}");
        assert!(h.server.readiness(s).unwrap().writable, "{n}");
        send(&mut h, s, &data[100..]);
        finish(&mut h, &pairs[..1], &data, vec![]);
    }
}

/// `n` pairs on the fast path whose server takes aggregates, and the pool that all of its chunks come
/// from, those of the adapter and those of the stack.
fn pairs_with_chunks(
    n: usize,
    port: u16,
    chunk: usize,
    client: impl FnOnce(&mut NetworkConfig),
    server: impl FnOnce(&mut NetworkConfig),
) -> (FastPathHarness, Pairs, Arc<TestChunkPool>) {
    let mut h = FastPathHarness::builder()
        .connect(false)
        .port(port)
        .server_tso(Some(default_bulk_tso_caps(true)))
        .server_chunks(chunk, 4_096)
        .build_with(
            |cfg| {
                (cfg.tcp.connection.adaptive_ack, cfg.tcp.connection.delayed_ack_us) = (false, 0);
                client(cfg);
            },
            |cfg| {
                (cfg.tcp.connection.send_capacity, cfg.tcp.connection.send_capacity_max) = (262_144, 0);
                server(cfg);
            },
        );
    let pairs = h.connect_n(n, true);
    (h.c, h.s) = pairs[0];
    assert!(pairs.iter().all(|&(_, s)| fast_ok(&h, s)));
    let pool = h.server_pool.clone().unwrap();
    (h, pairs, pool)
}

fn allow(pool: &TestChunkPool, chunks: usize) { pool.limit.store(chunks, Ordering::Release) }

fn is_dry(pool: &TestChunkPool) -> bool { pool.live() >= pool.limit.load(Ordering::Acquire) }

#[test]
fn tx_chunk_refusals_count_only_when_the_heap_refuses_too() {
    let data = [7; 8_192];
    let (mut h, pairs, pool) = pairs_with_chunks(2, 8_122, data.len(), |_| {}, |_| {});
    let counts = |h: &FastPathHarness| {
        let c = h.server.stack_counters();
        (c.fast_path_tx_chunk_refusals, c.stack_tx_chunk_refusals)
    };

    // Reclaim supplies the only chunk, which stays in flight on the other connection.
    allow(&pool, 1);
    h.server.io.reclaimable_chunks.push(pool.try_alloc_chunk().unwrap());
    let holder = pairs[1].1;
    send(&mut h, holder, &data);
    assert!(is_dry(&pool) && h.server_stats.reclaimed_chunks.get() == 1);
    assert_eq!(counts(&h), (0, 0));

    // This time the fast path fails after reclaim, then the stack asks once. Neither gets a heap chunk.
    let refused = refuse::during(|n| n == 8_192, || {
        let write = h.server.try_write(h.s, &data, WriteOptions::default());
        assert!(matches!(write, Err(Error::WouldBlock(BlockReason::SendBuffer))));
        assert_eq!(counts(&h), (1, 1));
        let admission = h.server.endpoint.prepare_write_admission(h.server_core(), data.len(), None, Default::default());
        assert_eq!(admission, Err(ntcp::Error::WouldBlock.into()));
        assert_eq!(counts(&h), (1, 2));
    });
    assert_eq!(refused, 3);

    // The device is still dry, but the heap takes the hand-over.
    let core = h.server.open_core(holder).unwrap();
    assert!(h.server.sync_fast_path_conn_to_cold(core));
    assert_eq!(counts(&h), (1, 2));
}

#[test]
fn a_full_buffer_budget_does_not_count_as_a_tx_chunk_refusal() {
    let (mut h, _, pool) = pairs_with_chunks(1, 8_123, 8_192, |_| {}, full_budget);
    allow(&pool, 1);
    // Use the first segment grant before testing a refusal for lack of budget.
    assert_eq!(h.server.try_write_shared(h.s, &mut Payload::from_vec(vec![1])).unwrap().accepted, 1);
    leave_room(&mut h, 0);
    let write = h.server.try_write(h.s, &[7; 8_192], WriteOptions::default());
    assert!(matches!(write, Err(Error::WouldBlock(BlockReason::SendBuffer))));
    let c = h.server.stack_counters();
    assert_eq!(c.memory_throttled_writes, 1);
    assert_eq!((c.fast_path_tx_chunk_refusals, c.stack_tx_chunk_refusals), (0, 0));
    assert_eq!(pool.refusals.load(Ordering::Relaxed), 0);
}

/// How a sender comes to leave the fast path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Exit {
    /// A call for which the stack has to have everything.
    Call,
    /// A write that finds no device chunk stays on the fast path.
    Write,
    /// A lost segment.
    Loss,
    /// The stack takes the connection off, and has it parked until we hand it over.
    Stack,
    Close,
}

/// One case of `a_hand_over_does_not_wait_for_a_chunk`.
#[track_caller]
fn hand_over_when_dry(i: usize, exit: Exit, n: usize) {
    const CHUNK: usize = 2_048;
    const CHUNKS: usize = 63;
    let case = format!("{exit:?}, {n} connections");
    let (mut h, pairs, pool) = pairs_with_chunks(n, 7_830 + i as u16, CHUNK, |_| {}, |_| {});
    allow(&pool, pool.live() + CHUNKS);
    let before = exits(&h);
    let idle = h.server.endpoint.buffer_bytes();
    let each = CHUNKS * CHUNK / n;
    let more = if exit == Exit::Write { 1_000 } else { 0 };
    let data = make_pattern(each + more, 7, 3);
    for &(_, s) in &pairs {
        send(&mut h, s, &data[..each]);
    }
    assert!(is_dry(&pool) && pairs.iter().all(|&(_, s)| fast_ok(&h, s) && unsent(&h, s) != 0), "{case}");

    for &(c, s) in &pairs {
        match exit {
            Exit::Call => assert!(h.server.set_nodelay(s, true).is_ok(), "{case}"),
            Exit::Write => {
                let written = h.server.try_write(s, &data[each..], WriteOptions::default());
                assert!(written.as_ref().is_ok_and(|r| r.accepted == more), "{case}: {written:?}");
            }
            Exit::Loss => {
                let port = client_port(&h, c);
                let first = receivers(&h).iter().position(|&p| p == port).unwrap();
                h.to_client.borrow_mut().remove(first).unwrap();
            }
            Exit::Stack => {
                let slot = core_slot(&h, s);
                let _ = h.server.endpoint.fast_path_invalidate_slot(slot);
                assert!(h.server.endpoint.fast_path_slot_sync_pending(slot), "{case}");
            }
            Exit::Close => h.server.close(s).unwrap(),
        }
    }
    if exit == Exit::Write {
        // The extra write is now fast. Hand over explicitly while the pool is still dry.
        assert_eq!(exits(&h), before, "{case}");
        for &(_, s) in &pairs {
            let core = h.server.open_core(s).unwrap();
            assert!(h.server.sync_fast_path_conn_to_cold(core));
        }
    }
    if exit != Exit::Close {
        finish(&mut h, &pairs, &data, vec![]);
        assert!(exits(&h) >= before + n as u64, "{case}: {}", exits(&h));
    } else {
        let mut got = vec![Vec::new(); n];
        for _ in 0..400 {
            h.step(100);
            for (&(c, _), got) in pairs.iter().zip(&mut got) {
                got.extend(read_all_len(&mut h.client, c));
            }
        }
        assert!(got.iter().all(|got| *got == data), "{case}: {:?} of {each}", got.iter().map(Vec::len).collect::<Vec<_>>());
    }
    // The stack keeps the chunk that it filled last, and each connection its ledgers.
    let charge = h.server.endpoint.buffer_bytes();
    assert!(pool.live() <= 1 && charge < idle + each, "{case}: {} chunks, charge {idle} to {charge}", pool.live());
}

/// What a few senders have in flight and unsent may hold every chunk of the device. If they leave the
/// fast path then, only their hand-over lets go of chunks, so it can't wait for one.
#[test]
fn a_hand_over_does_not_wait_for_a_chunk() {
    for (i, exit) in [Exit::Call, Exit::Write, Exit::Loss, Exit::Stack, Exit::Close].into_iter().enumerate() {
        for n in [1, 3] {
            hand_over_when_dry(i, exit, n);
        }
    }
}

/// How an application writes, and how much of it is taken.
type WriteCall = fn(&mut FastPathHarness, ConnId, &[u8]) -> crate::Result<usize>;

/// Everybody of `writers` writes on, `piece` octets at a time, whenever it hears that it can. Gives how many events
/// they got until nobody heard anything any more.
#[track_caller]
fn write_until_quiet(h: &mut FastPathHarness, writers: &mut [Writer<'_>], way: WriteCall, piece: usize) -> usize {
    let mut heard = 0;
    loop {
        for writer in writers.iter_mut().filter(|w| !w.waits && w.written < w.data.len()) {
            while !writer.waits && writer.written < writer.data.len() {
                let left = &writer.data[writer.written..];
                match way(h, writer.s, &left[..piece.min(left.len())]) {
                    Ok(0) | Err(Error::WouldBlock(_)) => writer.waits = true,
                    Ok(written) => writer.written += written,
                    Err(err) => panic!("{err:?}"),
                }
            }
            let now = h.now;
            h.server.push_step(writer.s, now);
        }
        let events = drain_all_events(&mut h.server);
        if events.is_empty() {
            return heard;
        }
        for writer in writers.iter_mut().filter(|w| events.contains(&Event::Writable(w.s))) {
            heard += 1;
            writer.waits = false;
        }
        assert!(heard <= 20 * writers.len(), "{heard} events for {} writers, {} exits", writers.len(), exits(h));
    }
}

/// `n` writers wait for a chunk, each behind `flight` octets that are on their way. If a write brought its
/// connection back nevertheless, it would leave again, and the memory that it gave up in between would wake the
/// next writer. An application that takes events until there are none would never get on. So one wake-up of all is
/// one event for each, and nobody comes back.
#[track_caller]
fn writers_come_to_rest(port: u16, n: usize, nodelay: bool, flight: usize, way: WriteCall, piece: usize) {
    const CHUNK: usize = 8 * 1_448;
    let case = format!("{n} writers of {piece}, {flight} in flight, nodelay {nodelay}, port {port}");
    let data = make_pattern(flight + 60_000, 7, 3);
    let (mut h, mut pairs, pool) = pairs_with_chunks(
        n + 1,
        port,
        CHUNK,
        |cfg| {
            cfg.tcp.max_connections = n + 1;
            (cfg.tcp.connection.receive_capacity, cfg.tcp.connection.receive_capacity_max) = (1 << 20, 0);
        },
        |cfg| cfg.tcp.max_connections = n + 1,
    );
    // It is idle and stays on the fast path.
    let (_, idle) = pairs.pop().unwrap();
    let opens = make_pattern(200_000, 5, 1);
    for &(_, s) in &pairs {
        // This opens cwnd for what is to be in flight.
        send(&mut h, s, &opens);
    }
    finish(&mut h, &pairs, &opens, vec![]);
    for &(_, s) in &pairs {
        if !nodelay {
            h.server.set_nodelay(s, false).unwrap();
        }
        send(&mut h, s, &data[..flight]);
        assert!(unsent(&h, s) == 0 && fast_ok(&h, s), "{case}");
    }
    allow(&pool, 0);
    // Hand over the flights before refusing storage for new writes.
    for &(_, s) in &pairs {
        let core = h.server.connections[s.slot()].value.as_ref().unwrap().core;
        assert!(h.server.sync_fast_path_conn_to_cold(core) && !fast_ok(&h, s), "{case}");
    }
    // Otherwise one writer could use this room, come back on push, then wait for a hand-over.
    fill_tail(&mut h);
    let mut writers: Vec<_> = pairs.iter().map(|&(_, s)| Writer { s, data: &data, written: flight, waits: false }).collect();
    refuse::during(|size| size == CHUNK, || { write_until_quiet(&mut h, &mut writers, way, piece); });
    assert!(writers.iter().all(|w| w.waits && w.written < data.len() && !fast_ok(&h, w.s)) && fast_ok(&h, idle), "{case}");

    let before = (exits(&h), returns(&h));
    // Memory comes back, which wakes all who wait for it.
    h.server.endpoint.set_embedding_charge(1);
    h.server.endpoint.set_embedding_charge(0);
    let mut heard = 0;
    refuse::during(|size| size == CHUNK, || heard = write_until_quiet(&mut h, &mut writers, way, piece));
    assert_eq!((heard, exits(&h), returns(&h)), (n, before.0, before.1), "{case}");

    allow(&pool, 4_096);
    let mut got = vec![Vec::new(); n];
    while got.iter().any(|got| got.len() < data.len()) {
        h.step(100);
        for (&(c, _), got) in pairs.iter().zip(&mut got) {
            got.extend(read_all_len(&mut h.client, c));
        }
        write_until_quiet(&mut h, &mut writers, way, piece);
        assert!(h.now < us_to_ticks(&h.server, 1_000_000), "{case}: {:?}", got.iter().map(Vec::len).collect::<Vec<_>>());
    }
    assert!(got.iter().all(|got| *got == data), "{case}");
}

/// What the connections have in flight fills its chunks to the last octet, so that a hand-over leaves no room.
#[test]
fn writers_that_wait_for_a_chunk_do_not_keep_each_other_busy() {
    for (i, n) in [2, 5].into_iter().enumerate() {
        writers_come_to_rest(7_850 + i as u16, n, true, 8 * 1_448, WAYS[0], usize::MAX);
    }
}

/// A short write has a slot of its own on the fast path only if nothing keeps it back. With something in flight it
/// may need a chunk as well, even if the return itself needs none.
#[test]
fn short_writes_that_wait_for_a_chunk_do_not_keep_each_other_busy() {
    let cases = [
        // Nagle holds it back.
        (false, 1_448, 100),
        // It is more than a segment holds.
        (true, 1_448, 1_449),
        (true, 1_448, 1_460),
        // What is in flight goes to chunks, and it has to follow.
        (true, 65_536, 100),
    ];
    for (i, (nodelay, flight, piece)) in cases.into_iter().enumerate() {
        for (j, way) in WAYS[..2].iter().enumerate() {
            writers_come_to_rest(7_970 + (2 * i + j) as u16, 2, nodelay, flight, *way, piece);
        }
    }
}

/// A device miss after reclaim must not force the writer off the fast path. Its chunks
/// remain charged while queued or retained for retransmission.
#[test]
fn heap_writes_stay_on_the_fast_path_and_pay_for_each_chunk() {
    const CHUNK: usize = 8_192;
    let data = make_pattern(3 * CHUNK, 7, 3);
    for (i, (write, copies)) in [(WAYS[0], 0), (WAYS[2], 1)].into_iter().enumerate() {
        let (mut h, pairs, pool) = pairs_with_chunks(1, 8_180 + i as u16, CHUNK, |_| {}, |_| {});
        let s = h.s;
        allow(&pool, 0);
        let (before, page) = (h.server.endpoint.buffer_bytes(), h.server.endpoint.tx_store().arena().growth_bytes());
        let original = (exits(&h), returns(&h));
        for (k, bytes) in data.chunks(CHUNK).enumerate() {
            assert_eq!(write(&mut h, s, bytes).unwrap(), CHUNK);
            assert_eq!(h.server.endpoint.buffer_bytes(), before + page + (k + 1) * CHUNK);
            assert_eq!(unsent(&h, s), (k + 1) * CHUNK);
        }
        assert_eq!(pool.live(), 0);
        allow(&pool, copies);
        let now = h.now;
        h.server.push_step(s, now);
        assert_eq!(h.server.stack_counters().segmentation_refused != 0, copies == 0);
        assert_eq!(h.server.stack_counters().fast_path_tx_chunk_refusals, 0);
        // Ten scalar segments go to the resend ring and release one full chunk. An
        // aggregate keeps its original spans in the retransmit table until the ACK.
        assert_eq!(unsent(&h, s), data.len() - 10 * 1_448);
        assert_eq!(h.server.endpoint.tx_store().arena().chunk_bytes(), (2 + copies) * CHUNK);
        finish(&mut h, &pairs, &data, vec![]);
        assert_eq!(h.server.endpoint.tx_store().arena().chunk_bytes(), 0);
        assert_eq!((exits(&h), returns(&h)), original);
        assert!(fast_ok(&h, s));
    }
}

/// A pair whose server is off the fast path, and beside it one that stays on it. From now on the device has no
/// chunk. The stack's open chunk has `room` for more if that is not 0.
fn off_without_a_chunk(port: u16, room: usize) -> (FastPathHarness, Pairs, Arc<TestChunkPool>) {
    const CHUNK: usize = 8_192;
    let (mut h, pairs, pool) = pairs_with_chunks(2, port, CHUNK, |_| {}, |_| {});
    let (s, core) = (h.s, h.server_core());
    if room != 0 {
        let first = make_pattern(CHUNK - room, 7, 3);
        let _ = h.server.endpoint.fast_path_invalidate_slot(core_slot(&h, s));
        assert_eq!(h.server.endpoint.write(core, &first), Ok(first.len()));
        finish(&mut h, &pairs[..1], &first, vec![]);
    }
    let _ = h.server.endpoint.fast_path_invalidate_slot(core_slot(&h, s));
    assert!(!fast_ok(&h, s) && fast_ok(&h, pairs[1].1));
    allow(&pool, pool.live());
    (h, pairs, pool)
}

fn returns(h: &FastPathHarness) -> u64 { h.server.endpoint.fast_path_graduations() }

/// The third needs a chunk on the fast path however short it is.
const WAYS: [WriteCall; 3] = [
    |h, s, data| h.server.try_write(s, data, WriteOptions::default()).map(|r| r.accepted),
    |h, s, data| {
        let now = h.now;
        h.server.write_turn(s, data, true, || now).map(|(written, _)| written)
    },
    |h, s, data| h.server.try_write_vectored(s, &[io::IoSlice::new(&data[..100]), io::IoSlice::new(&data[100..])]).map(|r| r.accepted),
];

/// A connection stays off the fast path for a write that would find no chunk there, and the general path takes in
/// the same call what it has room for. Once the device has chunks again, the next write brings it back.
#[test]
fn a_write_brings_its_connection_back_once_there_is_a_chunk_for_it() {
    let data = make_pattern(60_000, 7, 3);
    for (i, write) in WAYS.into_iter().enumerate() {
        for (j, room) in [0, 5_000].into_iter().enumerate() {
            let case = format!("way {i}, room {room}");
            let (mut h, pairs, pool) = off_without_a_chunk(7_852 + (2 * i + j) as u16, room);
            let (s, before) = (h.s, (exits(&h), returns(&h)));
            if room != 0 {
                h.server.endpoint.set_cork(h.server_core(), true).unwrap();
                refuse::during(|n| n == 8_192, || assert_eq!(write(&mut h, s, &data).unwrap(), room, "{case}"));
            }
            refuse::during(|n| n == 8_192, || {
                let refused = write(&mut h, s, &data[room..]);
                assert!(matches!(refused, Err(Error::WouldBlock(BlockReason::SendBuffer))), "{case}: {refused:?}");
            });
            assert!(!fast_ok(&h, s) && (exits(&h), returns(&h)) == before && is_dry(&pool), "{case}");

            if room != 0 { h.server.endpoint.set_cork(h.server_core(), false).unwrap(); }
            allow(&pool, 4_096);
            let now = h.now;
            h.server.push_step(s, now);
            let mut got = Vec::new();
            while !drain_all_events(&mut h.server).contains(&Event::Writable(s)) {
                h.step(100);
                got.extend(h.read_client_str());
                assert!(h.now < us_to_ticks(&h.server, 1_000_000), "{case}");
            }
            assert_eq!((fast_ok(&h, s), returns(&h)), (false, before.1), "{case}");
            assert_eq!(write(&mut h, s, &data[room..]).unwrap(), data.len() - room, "{case}");
            assert!(fast_ok(&h, s) && (exits(&h), returns(&h)) == (before.0, before.1 + 1), "{case}");
            let now = h.now;
            h.server.push_step(s, now);
            finish(&mut h, &pairs[..1], &data, vec![got]);
        }
    }
}

/// With nothing in flight a short write goes to a slot of its own on the fast path. So it brings its connection back
/// also when the device has no chunk. One in pieces goes to a chunk.
#[test]
fn a_write_that_needs_no_chunk_brings_its_connection_back() {
    let data = make_pattern(1_000, 7, 3);
    let (mut h, pairs, pool) = off_without_a_chunk(7_858, 0);
    let (s, before) = (h.s, (exits(&h), returns(&h)));
    let attempts = || pool.allocs.load(Ordering::Relaxed) + pool.refusals.load(Ordering::Relaxed);
    let tried = attempts();
    let refused = refuse::during(|n| n == 8_192, || h.server.write_whole(s, &data, WriteOptions::default()));
    assert_eq!((refused, attempts()), (0, tried));
    assert!(fast_ok(&h, s));
    let now = h.now;
    h.server.push_step(s, now);
    assert!(fast_ok(&h, s) && (exits(&h), returns(&h)) == (before.0, before.1 + 1) && is_dry(&pool));
    finish(&mut h, &pairs[..1], &data, vec![]);

    let (mut h, pairs, pool) = off_without_a_chunk(7_859, 0);
    let (s, before) = (h.s, (exits(&h), returns(&h)));
    assert_eq!(WAYS[2](&mut h, s, &data).unwrap(), data.len());
    assert!(fast_ok(&h, s) && (exits(&h), returns(&h)) == (before.0, before.1 + 1) && is_dry(&pool));
    assert_eq!(unsent(&h, s), data.len());
    let now = h.now;
    h.server.push_step(s, now);
    finish(&mut h, &pairs[..1], &data, vec![]);

    // A refused writer waits for Writable before it can graduate, but it can retry at once.
    let (mut h, pairs, pool) = off_without_a_chunk(7_860, 0);
    let (s, before) = (h.s, (exits(&h), returns(&h)));
    let refused = refuse::during(|n| n == 8_192, || {
        let write = WAYS[2](&mut h, s, &data);
        assert!(matches!(write, Err(Error::WouldBlock(BlockReason::SendBuffer))), "{write:?}");
    });
    assert_ne!(refused, 0);
    assert!(!fast_ok(&h, s) && (exits(&h), returns(&h)) == before && is_dry(&pool));
    assert_eq!(h.server.transport_info(s).unwrap().send_used, 0);
    assert_eq!(WAYS[2](&mut h, s, &data).unwrap(), data.len());
    assert!(is_dry(&pool));
    let now = h.now;
    h.server.push_step(s, now);
    finish(&mut h, &pairs[..1], &data, vec![]);
}

/// Only the device can tell whether there is a chunk, and it tells of an error only once. So that stops the network
/// here as well.
#[test]
fn a_device_error_shows_when_a_write_asks_for_a_chunk() {
    let data = make_pattern(60_000, 7, 3);
    let vectored: WriteCall = |h, s, data| {
        let now = h.now;
        let slices = [&data[..100], &data[100..]].map(io::IoSlice::new);
        h.server.write_turn_vectored(s, &slices, true, || now).map(|(written, _)| written)
    };
    for (i, write) in WAYS.into_iter().chain([vectored]).enumerate() {
        // A short one asks if something is in flight.
        for (j, (flight, len)) in [(0, data.len()), (1_000, 200)].into_iter().enumerate() {
            let case = format!("way {i}, {flight} in flight");
            let (mut h, pairs, _) = off_without_a_chunk(7_980 + (2 * i + j) as u16, 0);
            let s = h.s;
            if flight != 0 {
                send(&mut h, s, &data[..flight]);
                let core = h.server_core();
                assert!(h.server.sync_fast_path_conn_to_cold(core) && !fast_ok(&h, s), "{case}");
            }
            drain_all_events(&mut h.server);
            // Use the last space in the shared tail so this return has to ask the device.
            let mut pool = h.server.endpoint.tx_store_mut();
            let left = pool.tail_remaining();
            if left != 0 {
                let (span, _) = pool.append_to_tail_and_dup(&vec![0; left]);
                pool.release_drop(span);
            }
            h.server_stats.fail_reclaim.set(true);
            let written = write(&mut h, s, &data[..len]);
            assert!(matches!(written, Err(Error::Stopped)) && h.server.is_stopped(), "{case}: {written:?}");
            assert_eq!(h.server.next_deadline(), None, "{case}");
            assert_eq!(h.server.failure().unwrap().to_string(), "injected transmit failure");
            let events = drain_all_events(&mut h.server);
            let closed = |s: ConnId| events.iter().any(|e| matches!(e, Event::Closed { connection, .. } if *connection == s));
            assert!(events.contains(&Event::NetworkStopped) && pairs.iter().all(|&(_, s)| closed(s)), "{case}: {events:?}");
        }
    }
}

/// The device tells of an error only once, and a return that looks for chunks may be the one that hears of it.
#[test]
fn a_device_error_shows_whoever_brings_a_connection_back() {
    type ComeBack = fn(&mut FastPathHarness, ConnId) -> crate::Result<()>;
    let ways: [(&str, ComeBack); 5] = [
        ("read", |h, s| h.server.try_read_len(s, &mut [0; 8]).map(|n| assert_eq!(n, 1))),
        ("push", |h, s| {
            let now = h.now;
            h.server.push(s, now).map(drop)
        }),
        ("set_nodelay", |h, s| h.server.set_nodelay(s, true)),
        // A write asks for its first chunk before the return.
        ("write", |h, s| WAYS[0](h, s, &[b'y'; 100]).map(drop)),
        // One that says nothing new. The drive itself doesn't ask the device.
        ("ACK", |h, _| {
            let now = h.tick(1);
            h.server.drive(now, WorkBudget { reclaim: 0, ..BUDGET }).map(drop)
        }),
    ];
    for (i, (way, come_back)) in ways.into_iter().enumerate() {
        let (mut h, pairs, pool) = pairs_with_chunks(2, 8_000 + i as u16, 8_192, |_| {}, |_| {});
        let (c, s, now) = (h.c, h.s, h.now);
        h.client.write_whole(c, b"x", WriteOptions::default());
        h.client.push_step(c, now);
        send(&mut h, s, b"o");
        let now = h.tick(10);
        h.client.drive_step(now, BUDGET);
        let ack = h.to_server.borrow().back().unwrap().clone();
        h.server.drive_step(now, BUDGET);
        send(&mut h, s, &make_pattern(10_000, 7, 3));
        allow(&pool, 0);
        let core = h.server_core();
        assert!(h.server.sync_fast_path_conn_to_cold(core) && !fast_ok(&h, s), "{way}");
        drain_all_events(&mut h.server);
        h.to_server.borrow_mut().push_back(ack);
        // Data for the other one, which is on the fast path. In the same drive as the ACK it comes after the failure.
        h.client.write_whole(pairs[1].0, b"y", WriteOptions::default());
        h.client.push_step(pairs[1].0, now);

        // Returning the flights can free their chunks. Keep the device limit at zero and exhaust the tail.
        fill_tail(&mut h);
        assert_eq!(h.server.endpoint.tx_store().tail_remaining(), 0);
        let calls = h.server_stats.reclaim_calls.get();
        h.server_stats.fail_reclaim.set(true);
        let answer = come_back(&mut h, s);
        assert_eq!(h.server_stats.reclaim_calls.get(), calls + 1, "{way}");
        assert!(!h.server_stats.fail_reclaim.get(), "{way}");
        let expected = match way {
            "write" => matches!(answer, Err(Error::Stopped)),
            "ACK" => matches!(answer, Err(Error::Backend(_))),
            // These have done what they were asked for.
            _ => answer.is_ok(),
        };
        assert!(expected && h.server.is_stopped(), "{way}: {answer:?}");
        if answer.is_ok() {
            assert_eq!(h.server.next_deadline(), Some(h.server.now()), "{way}");
            if way == "push" {
                assert!(matches!(h.server.drive(now, BUDGET), Err(Error::Stopped)));
                assert_eq!(h.server.next_deadline(), None);
            }
        } else {
            assert_eq!(h.server.next_deadline(), None, "{way}");
        }
        assert_eq!(h.server.failure().unwrap().to_string(), "injected transmit failure");
        let events = drain_all_events(&mut h.server);
        let closed = |s: ConnId| events.iter().any(|e| matches!(e, Event::Closed { connection, .. } if *connection == s));
        assert!(events.contains(&Event::NetworkStopped) && pairs.iter().all(|&(_, s)| closed(s)), "{way}: {events:?}");
        assert_eq!(events.len(), 1 + pairs.len(), "{way}: {events:?}");
        assert_eq!(h.server.next_deadline(), None);
    }
}

/// With pacing a write needs a chunk on the fast path, however short it is.
#[test]
fn a_paced_write_asks_for_a_chunk_however_short_it_is() {
    for (i, write) in WAYS.into_iter().enumerate() {
        for free in [0, 1] {
            let case = format!("way {i}, {free} chunks");
            let (mut h, _, pool) = pairs_with_chunks(2, 8_010 + (2 * i + free) as u16, 8_192, |_| {}, |cfg| {
                cfg.tcp.connection.pacing = Some(ntcp::PacingConfig::default());
            });
            let s = h.s;
            let _ = h.server.endpoint.fast_path_invalidate_slot(core_slot(&h, s));
            allow(&pool, pool.live() + free);
            let before = (exits(&h), returns(&h));
            let mut written = Ok(0);
            refuse::during(|n| n == 8_192, || written = write(&mut h, s, &[b'x'; 100]));
            if free == 0 {
                assert!(matches!(written, Err(Error::WouldBlock(BlockReason::SendBuffer))), "{case}: {written:?}");
            }
            assert_eq!((written.unwrap_or(0), fast_ok(&h, s)), (100 * free, free == 1), "{case}");
            assert_eq!((exits(&h), returns(&h)), (before.0, before.1 + free as u64), "{case}");
        }
    }
}

/// While others have data in flight, the open chunk stays open even if nobody uses it any more. A write that stays off
/// the fast path can have it.
#[test]
fn a_write_that_stays_off_gets_the_open_chunk_that_nobody_uses() {
    const CHUNK: usize = 8_192;
    let data = make_pattern(3 * CHUNK + 5_000, 7, 3);
    for (i, write) in WAYS.into_iter().enumerate() {
        let (mut h, pairs, pool) = pairs_with_chunks(3, 8_020 + i as u16, CHUNK, |_| {}, |_| {});
        let kept = |h: &FastPathHarness| h.server.endpoint.tx_store().arena().live();
        // The second one fills a chunk, and nothing of it arrives. The third one begins another, and all of it arrives.
        send(&mut h, pairs[1].1, &data[..CHUNK]);
        let held = std::mem::take(&mut *h.to_client.borrow_mut());
        send(&mut h, pairs[2].1, &data[..CHUNK - 5_000]);
        let now = h.tick(10);
        h.client.drive_step(now, BUDGET);
        h.server.drive_step(now, BUDGET);
        // The first writer stays off because it holds more than cwnd. The shared tail has 5,000 octets left.
        let (s, core) = (h.s, h.server_core());
        assert!(h.server.sync_fast_path_conn_to_cold(core));
        assert_eq!(h.server.endpoint.write(core, &data[..3 * CHUNK]), Ok(3 * CHUNK));
        let now = h.now;
        h.server.push_step(s, now);
        allow(&pool, pool.live());
        assert_eq!(kept(&h), 5, "way {i}");
        assert_eq!(write(&mut h, s, &data[3 * CHUNK..]).unwrap(), 5_000, "way {i}");
        assert!(!fast_ok(&h, s) && kept(&h) == 5 && is_dry(&pool), "way {i}");

        allow(&pool, 4_096);
        h.to_client.borrow_mut().extend(held);
        h.server.push_step(s, now);
        finish(&mut h, &pairs[..1], &data, vec![]);
        finish(&mut h, &pairs[1..2], &data[..CHUNK], vec![]);
    }
}

/// Connections share the chunk that the stack fills last. A hand-over can leave room in a new one, and
/// nobody gave that room back. A writer that waits for room hears of it nevertheless, whether the new
/// chunk comes from the device or the heap. Only a copy from the retransmit ring or a pending slot
/// opens a chunk. When both sources refuse, the writer gets the room left there and no more.
#[test]
fn a_writer_hears_of_room_that_a_hand_over_leaves() {
    const MSS: usize = 1_448;
    const CHUNK: usize = 5 * MSS;
    let data = make_pattern(60_000, 7, 3);
    let cases = [
        (5_000, false, MSS), (5_000, true, MSS), (5_000, true, 0),
        (60_000, false, MSS), (60_000, true, MSS), (60_000, true, 0),
        (5_000, false, 0), (60_000, false, 0),
    ];
    for (i, (sent, dry, copied)) in cases.into_iter().enumerate() {
        let (mut h, pairs, pool) = pairs_with_chunks(2, 7_845 + i as u16, CHUNK, |_| {}, |_| {});
        let (sender, writer) = (pairs[0].1, pairs[1].1);
        let _ = h.server.endpoint.fast_path_invalidate_slot(core_slot(&h, writer));
        let core = h.server.connections[writer.slot()].value.as_ref().unwrap().core;
        h.server.endpoint.set_cork(core, true).unwrap();
        let slot = core_slot(&h, sender);
        let (ring, pending) = if sent < CHUNK { (copied, 0) } else { (0, copied) };
        if ring != 0 {
            assert_eq!(h.server.write_turn(sender, &data[..ring], true, || h.now).unwrap().0, ring);
        }
        send(&mut h, sender, &data[ring..sent - pending]);
        if pending != 0 {
            h.server.fast_path.as_deref_mut().unwrap()
                .try_alloc_and_store_pending_tx(sender, slot, &data[sent - pending..sent], pending, h.now).unwrap();
        }
        // All is in flight, or as much as fills two chunks to the last octet.
        assert_eq!(sent - h.server.fast_path_pending_tx_bytes(sender, slot), sent.min(2 * CHUNK));
        assert_eq!(h.server.fast_path.as_ref().unwrap().retx_ring.live_count(), u16::from(ring != 0));
        allow(&pool, pool.live());
        // The writer fills the stack's chunk, and there is no other.
        let mut written = 0;
        let refused = refuse::during(|n| n == CHUNK, || loop {
            assert!(written < data.len());
            match h.server.try_write(writer, &data[written..], WriteOptions::default()) {
                Ok(receipt) => written += receipt.accepted,
                Err(Error::WouldBlock(BlockReason::SendBuffer)) => break,
                Err(err) => panic!("{err:?}"),
            }
        });
        assert!(refused > 0 && fast_ok(&h, sender) && !fast_ok(&h, writer));
        drain_all_events(&mut h.server);

        assert_eq!(h.server.endpoint.tx_store().tail_remaining(), 0);
        assert!(!h.server.slot_write_waiting_ready(writer.slot()));
        let live = h.server.endpoint.tx_store().arena().live();
        let allocs = pool.allocs.load(Ordering::Relaxed);
        if !dry {
            allow(&pool, 4_096);
        }
        // Observe the tail before a return to the fast path could fill it again.
        let sender_core = h.server.open_core(sender).unwrap();
        assert!(h.server.sync_fast_path_conn_to_cold(sender_core));
        let store = h.server.endpoint.tx_store();
        assert_eq!(store.arena().live(), live + usize::from(copied != 0));
        assert_eq!(pool.allocs.load(Ordering::Relaxed), allocs + usize::from(!dry && copied != 0));
        let room = store.tail_remaining();
        assert_eq!(h.server.slot_write_waiting_ready(writer.slot()), copied != 0);
        let events = drain_all_events(&mut h.server);
        if copied == 0 {
            // Moving references alone leaves the writer blocked.
            assert_eq!(room, 0);
            assert!(!events.contains(&Event::Writable(writer)), "sent {sent}: {events:?}");
        } else {
            assert_eq!(room, CHUNK - copied);
            assert!(events.contains(&Event::Writable(writer)), "sent {sent}, dry {dry}: {events:?}");
        }
        if copied == 0 && dry {
            refuse::during(|n| n == CHUNK, || {
                let retry = h.server.try_write(writer, &data[written..], WriteOptions::default());
                assert!(matches!(retry, Err(Error::WouldBlock(BlockReason::SendBuffer))));
            });
        } else {
            let mut more = 0;
            refuse::during(|n| n == CHUNK, || {
                if copied == 0 {
                    // Without an ACK, follow the sender's timers and any immediate work until
                    // the writer wakes. The stack arms its memory retry for 2 to 201 ms.
                    assert!(h.to_server.borrow().is_empty());
                    let by = h.now + us_to_ticks(&h.server, 201_000);
                    let mut due = h.server.next_deadline();
                    loop {
                        h.now = due.expect("no writer retry").max(h.now + 1);
                        assert!(h.now <= by, "sent {sent}: writer still blocked");
                        let report = h.server.drive(h.now, BUDGET).unwrap();
                        assert_eq!(report.received, 0);
                        if drain_all_events(&mut h.server).contains(&Event::Writable(writer)) { break; }
                        due = if report.more_work { Some(h.now) } else { h.server.next_deadline() };
                    }
                }
                more = h.server.try_write(writer, &data[written..], WriteOptions::default()).unwrap().accepted;
            });
            assert_eq!(more, if dry { room } else { data.len() - written }, "sent {sent}, dry {dry}");
            written += more;
        }
        h.server.endpoint.set_cork(core, false).unwrap();
        allow(&pool, 4_096);
        send(&mut h, writer, &data[written..]);
        send(&mut h, sender, &data[sent..]);
        finish(&mut h, &pairs, &data, vec![]);
    }
}

/// What was handed over like that is in none of the device's chunks, and a backend that takes an
/// aggregate copies it into one first. The other senders hold all that there are and let go of none,
/// because their peers don't read. Still everything arrives.
#[test]
fn what_was_handed_over_leaves_while_others_hold_every_chunk() {
    const CHUNK: usize = 4_096;
    let data = make_pattern(400_000, 7, 3);
    let (mut h, pairs, pool) = pairs_with_chunks(3, 7_840, CHUNK, |cfg| {
        (cfg.tcp.connection.receive_capacity, cfg.tcp.connection.receive_capacity_max) = (20_000, 0);
    }, |_| {});
    let ((c, s), others) = (pairs[0], &pairs[1..]);
    allow(&pool, pool.live() + 60);
    // Their windows close.
    for &(_, s) in others {
        send(&mut h, s, &data[..40_000]);
    }
    for _ in 0..20 {
        h.step(100);
    }
    let mut written = 60_000;
    send(&mut h, s, &data[..written]);
    // They write whatever finds a chunk.
    let mut taken = [40_000; 2];
    let mut fill = |h: &mut FastPathHarness| {
        for (&(_, s), taken) in others.iter().zip(&mut taken) {
            refuse::during(|n| n == CHUNK, || {
                while let Ok(receipt) = h.server.try_write(s, &data[*taken..*taken + 1_000], WriteOptions::default()) {
                    *taken += receipt.accepted;
                }
            });
        }
    };
    fill(&mut h);
    assert!(is_dry(&pool) && fast_ok(&h, s) && others.iter().all(|&(_, s)| !fast_ok(&h, s)));

    let (before, mut got) = (timeouts(&h), Vec::new());
    h.server.set_nodelay(s, true).unwrap();
    fill(&mut h);
    assert!(is_dry(&pool), "{} of {}", pool.live(), pool.limit.load(Ordering::Acquire));
    for _ in 0..400 {
        let now = h.tick(100);
        h.client.drive_step(now, BUDGET);
        got.extend(read_all_len(&mut h.client, c));
        h.client.drive_step(now, BUDGET);
        h.server.drive_step(now, BUDGET);
        fill(&mut h);
        if got.len() == written && written < 200_000 {
            assert!(is_dry(&pool));
            if let Ok(receipt) = h.server.try_write(s, &data[written..written + 20_000], WriteOptions::default()) {
                written += receipt.accepted;
                h.server.push_step(s, now);
            }
        }
    }
    assert!(written > 60_000 && got == data[..written], "{} of {written}", got.len());
    assert_eq!(timeouts(&h), before);
    assert_ne!(h.server.stack_counters().segmentation_refused, 0);
}

// Connections whose hand-over finds no memory for good, because others keep the budget full.

const FULL: usize = 256 * 1024;

/// `n` senders that have written `data`, of which only a part is in flight, as aggregates or not. Then the
/// budget is full, and stays so.
fn senders_without_memory(n: usize, data: &[u8], port: u16, aggregates: bool, server: impl FnOnce(&mut NetworkConfig)) -> (FastPathHarness, Pairs) {
    let server = |cfg: &mut NetworkConfig| {
        cfg.tcp.max_buffer_bytes = FULL;
        server(cfg);
    };
    let (mut h, pairs) = if aggregates {
        let (h, pairs, _) = pairs_with_chunks(n, port, 16_384, |_| {}, server);
        (h, pairs)
    } else {
        pairs(n, port, |_| {}, server)
    };
    for &(_, s) in &pairs {
        send(&mut h, s, data);
        assert!(fast_ok(&h, s));
    }
    h.server.endpoint.set_embedding_charge(FULL);
    (h, pairs)
}

/// One millisecond. Devices pad a bare ACK to 60 octets.
fn step_padded(h: &mut FastPathHarness) {
    let now = h.tick(1_000);
    h.client.drive_step(now, BUDGET);
    for frame in h.to_server.borrow_mut().iter_mut() {
        frame.resize(frame.len().max(60), 0);
    }
    h.server.drive_step(now, BUDGET);
    assert!(h.to_client.borrow().iter().all(|frame| frame.len() >= 60));
}

/// Steps until each client has all of `data`, of which it has read `got`, and the server knows. Gives how
/// many milliseconds that took. The server charges nothing on top meanwhile.
#[track_caller]
fn arrive_without_memory(h: &mut FastPathHarness, pairs: &[(ConnId, ConnId)], data: &[u8], mut got: Vec<Vec<u8>>, ms: u64) -> u64 {
    let charged = h.server.endpoint.buffer_bytes();
    got.resize(pairs.len(), Vec::new());
    for t in 1..=ms {
        step_padded(h);
        for (&(c, _), got) in pairs.iter().zip(&mut got) {
            got.extend(read_all_len(&mut h.client, c));
            assert!(data.starts_with(got), "at {}", got.len());
        }
        assert!(h.server.endpoint.buffer_bytes() <= charged, "{} charged, {charged} before, data {}", h.server.endpoint.buffer_bytes(), data.len());
        if got.iter().all(|got| got.len() == data.len()) && pairs.iter().all(|&(_, s)| h.server.transport_info(s).unwrap().unacked == 0) {
            return t;
        }
    }
    panic!("after {ms} ms: {:?} of {}", got.iter().map(Vec::len).collect::<Vec<_>>(), data.len());
}

/// What is acknowledged needs no memory in the stack, and what was never sent can leave from where it is.
#[test]
fn a_sender_gets_on_while_the_budget_stays_full() {
    for (i, (n, len)) in [(1usize, 10_000usize), (1, 100_000), (3, 60_000)].into_iter().enumerate() {
        for aggregates in [false, true] {
            let data = make_pattern(len, 7, 3);
            let (mut h, pairs) = senders_without_memory(n, &data, 7_900 + 2 * i as u16 + u16::from(aggregates), aggregates, |_| {});
            let before = timeouts(&h);
            arrive_without_memory(&mut h, &pairs, &data, vec![], 200);
            assert_eq!(timeouts(&h), before);
        }
    }

    // Without timestamps a bare ACK is short enough to be padded. One that the device can't show in place comes
    // another way.
    let data = make_pattern(60_000, 7, 3);
    for (port, views) in [(7_906, true), (7_927, false)] {
        let (mut h, pairs) = senders_without_memory(1, &data, port, true, |cfg| cfg.tcp.connection.timestamps = false);
        h.server.io.rx_views = views;
        arrive_without_memory(&mut h, &pairs, &data, vec![], 200);
    }
}

/// Quote the first packet while the original flights are still out of the client's reach.
fn retain_ptb(h: &mut FastPathHarness) -> std::collections::VecDeque<Vec<u8>> {
    let flights = std::mem::take(&mut *h.to_client.borrow_mut());
    let report = crate::test_support::build_eth_icmpv4_ptb_frame(
        SERVER_MAC, CLIENT_MAC, [10, 99, 0, 254], [10, 99, 0, 2], 1_280, &flights[0],
    );
    h.to_server.borrow_mut().push_back(report);
    h.server.drive_step(h.now, BUDGET);
    let slot = h.server_core_slot();
    assert!(h.server.fast_path.as_ref().unwrap().handoff.has_pending_ptb(slot));
    assert!(h.server.endpoint.fast_path_slot_sync_pending(slot) && h.to_client.borrow().is_empty());
    flights
}

// The first send list reserves eight 56-byte entries. The payload already has storage.
fn first_send_list(size: usize) -> bool { size == 8 * 56 }

/// An ACK ends a timeout that waits for the hand-over, but not the wait of an ACK of ours. While a report
/// that the path takes less waits as well, no data is sent: only the stack can cut it.
#[test]
fn what_waits_for_a_hand_over_without_memory() {
    let data = make_pattern(65_536, 7, 3);
    for (port, ours) in [(7_907, false), (7_908, true)] {
        let (mut h, _) = senders_without_memory(1, &data, port, false, |_| {});
        let slot = core_slot(&h, h.s);
        h.server.fast_path.as_deref_mut().unwrap().mark_handoff_pending(slot, true, ours);
        let before = h.server.endpoint.fast_path_slot_hot(slot).unwrap().snd_una;
        step_padded(&mut h);
        let hot = *h.server.endpoint.fast_path_slot_hot(slot).unwrap();
        assert!(hot.snd_una != before && hot.has_flight());
        assert_eq!(h.server.fast_path.as_ref().unwrap().handoff.is_pto_latched(slot), ours);
    }

    for (port, lost, aggregates) in [(7_909, true, false), (7_911, false, false), (7_912, true, true)] {
        let (mut h, _) = senders_without_memory(1, &data, port, aggregates, |cfg| {
            cfg.tcp.connection.pmtud = Some(ntcp::PmtudConfig::new(1_500));
        });
        let (core, slot, s) = (h.server_core(), h.server_core_slot(), h.s);
        let kept = unsent(&h, s);
        let mut flights = retain_ptb(&mut h);
        let pending = |h: &FastPathHarness| h.server.fast_path.as_ref().unwrap().handoff.has_pending_ptb(slot);
        assert!(kept > 0);
        assert_eq!(h.server.endpoint.path_mtu_info(core).unwrap().unwrap().current_mtu, 1_500);
        if !lost { h.to_client.borrow_mut().append(&mut flights); }

        // Without a send list only the original flights may reach the client.
        let mut refused = 0;
        for _ in 0..1_000 {
            refused += refuse::during(first_send_list, || step_padded(&mut h));
            assert!(h.to_client.borrow().iter().all(|frame| frame.len() <= 66));
            assert!(hand_over_waits(&h, s) && unsent(&h, s) == kept);
        }
        assert_eq!(refused > 0, !lost);
        assert_eq!(h.server.endpoint.fast_path_slot_hot(slot).unwrap().has_flight(), lost);
        assert_eq!(pending(&h), lost);
        if lost {
            // Room for the flights and only part of the suffix. Apply the report before
            // the first repair, even though the rest of the hand-over still has to wait.
            let copy = if aggregates { 0 } else { h.server.endpoint.tx_store().chunk_size() };
            leave_room(&mut h, copy + 3 * 1_024);
            assert_eq!(h.server.next_deadline(), Some(h.now));
            h.server.drive_step(h.now, BUDGET);
            assert!(hand_over_waits(&h, s) && (1..kept).contains(&unsent(&h, s)));
            assert!(!pending(&h));
            assert_eq!(h.server.endpoint.path_mtu_info(core).unwrap().unwrap().current_mtu, 1_280);
            let frames = h.to_client.borrow();
            let (seq, _, payload) = crate::test_support::parse_eth_ipv4_tcp(&frames[0]).unwrap();
            assert_eq!(seq, crate::test_support::parse_eth_ipv4_tcp(&flights[0]).unwrap().0);
            assert!(!payload.is_empty() && data.starts_with(payload));
        }
        let mut got = Vec::new();
        for _ in 0..1_000 {
            if lost { assert!(h.to_client.borrow().iter().all(|frame| frame.len() <= 14 + 1_280)); }
            step_padded(&mut h);
            got.extend(read_all_len(&mut h.client, h.c));
            if got.len() >= data.len() && h.server.transport_info(s).unwrap().unacked == 0 { break; }
        }
        assert!(got == data, "lost {lost}, aggregates {aggregates}, {} arrived", got.len());
        assert!(!hand_over_waits(&h, s) && h.server.transport_info(s).unwrap().unacked == 0);
    }
}

/// The last ACK puts the quoted packet behind the send window. The next data is new,
/// even if it replaces the originals in the same drive and the hand-over still waits.
#[test]
fn the_last_ack_makes_a_retained_ptb_stale() {
    use crate::test_support::parse_eth_ipv4_tcp;
    let data = make_pattern(65_536, 7, 3);
    for (port, pmtud) in [(7_913, true), (7_914, false)] {
        let (mut h, pairs) = senders_without_memory(1, &data, port, false, |cfg| {
            cfg.tcp.connection.pmtud = pmtud.then(|| ntcp::PmtudConfig::new(1_500));
        });
        let (core, slot, s) = (h.server_core(), h.server_core_slot(), h.s);
        let mtu = |h: &FastPathHarness| h.server.endpoint.path_mtu_info(core).unwrap().map(|m| m.current_mtu);
        let initial = acknowledged(&h, s);
        let sent = data.len() - unsent(&h, s);
        assert!((1..data.len()).contains(&sent));
        let mut flights = retain_ptb(&mut h);
        let first = parse_eth_ipv4_tcp(&flights[0]).unwrap().0;
        assert_eq!(mtu(&h), pmtud.then_some(1_500));
        h.to_client.borrow_mut().append(&mut flights);
        deliver(&mut h);
        // Keep only the cumulative ACK so no earlier ACK can invalidate the quote.
        let last = h.to_server.borrow().len().checked_sub(1).expect("no ACK for the original flight");
        h.to_server.borrow_mut().drain(..last);
        assert_eq!(acknowledged(&h, s), initial);

        // Without PMTUD the sender can return to the fast path even if the stack
        // still cannot get its send list. Stop at the first outgoing payload.
        let mut next = sent;
        for _ in 0..1_000 {
            if pmtud {
                step_padded(&mut h);
            } else {
                refuse::during(first_send_list, || step_padded(&mut h));
            }
            assert_eq!(acknowledged(&h, s) - initial, sent as u64);
            assert!(!h.server.fast_path.as_ref().unwrap().handoff.has_pending_ptb(slot));
            for frame in h.to_client.borrow().iter() {
                let (seq, _, payload) = parse_eth_ipv4_tcp(frame).unwrap();
                if payload.is_empty() { continue; }
                assert_eq!(seq, first.wrapping_add(next as u32));
                assert_eq!(payload, &data[next..next + payload.len()]);
                next += payload.len();
            }
            if next > sent { break; }
        }
        assert!(next > sent, "no new payload, PMTUD {pmtud}");
        assert_eq!(mtu(&h), pmtud.then_some(1_500));
        if !pmtud { assert!(h.server.endpoint.fast_path_stays_with_unsent(slot)); }
        finish(&mut h, &pairs, &data, vec![]);
        assert_eq!(acknowledged(&h, s) - initial, data.len() as u64);
        assert!(!hand_over_waits(&h, s) && h.server.transport_info(s).unwrap().unacked == 0);
        assert_eq!(mtu(&h), pmtud.then_some(1_500));
    }
}

/// The final ACK can arrive while unread data still prevents the stack from
/// taking the connection. Its next retry must retire the stale PTB, even if
/// the unsent queue needs another allocation before it can follow.
#[test]
fn a_deferred_hand_over_rechecks_the_quote_after_the_last_ack() {
    let (mut h, pairs) = pairs(1, 7_919, |_| {}, |cfg| {
        cfg.tcp.max_buffer_bytes = FULL;
        cfg.tcp.connection.pmtud = None;
    });
    let (c, s, slot) = (h.c, h.s, h.server_core_slot());
    let request = make_pattern(1_000, 5, 9);
    let now = h.tick(100);
    h.client.write_turn(c, &request, true, || now).unwrap();
    h.server.drive_step(now, BUDGET);
    h.server.drive_step(now, BUDGET);
    deliver(&mut h);

    let data = make_pattern(65_536, 7, 3);
    let initial = acknowledged(&h, s);
    send(&mut h, s, &data);
    let queued = unsent(&h, s);
    assert!((1..data.len()).contains(&queued));
    h.server.endpoint.set_embedding_charge(FULL);
    let rx_list = |size| size == 4 * std::mem::size_of::<ntcp_io::RxFrame>();
    let pending = |h: &FastPathHarness| h.server.fast_path.as_ref().unwrap().handoff.has_pending_ptb(slot);
    assert!(refuse::during(rx_list, || {
        let mut flights = retain_ptb(&mut h);
        h.to_client.borrow_mut().append(&mut flights);
    }) > 0);
    deliver(&mut h);
    let last = h.to_server.borrow().len().checked_sub(1).expect("missing cumulative ACK");
    h.to_server.borrow_mut().drain(..last);
    assert!(refuse::during(rx_list, || step_padded(&mut h)) > 0);
    assert_eq!(acknowledged(&h, s) - initial, (data.len() - queued) as u64);
    assert!(pending(&h) && h.server.endpoint.fast_path_slot_sync_pending(slot));

    // Once the receive list fits, the existing chunks can make progress even
    // while the stack cannot allocate its first send list.
    let mut read = false;
    let refused = refuse::during(first_send_list, || {
        for _ in 0..1_000 {
            step_padded(&mut h);
            if !read && !h.server.endpoint.fast_path_slot_sync_pending(slot) {
                assert!(h.read_server_str() == request);
                h.server.endpoint.set_embedding_charge(FULL);
                read = true;
            }
            if unsent(&h, s) < queued { break; }
        }
    });
    assert!(read && refused > 0 && unsent(&h, s) < queued);
    assert!(!pending(&h));
    finish(&mut h, &pairs, &data, vec![]);
    assert_eq!(acknowledged(&h, s) - initial, data.len() as u64);
}

fn fill_tail(h: &mut FastPathHarness) {
    // No room for a copy of the flight in the shared tail.
    let mut store = h.server.endpoint.tx_store_mut();
    if store.tail_remaining() != 0 {
        let (pad, _) = store.append_to_tail_and_dup(&vec![0; store.tail_remaining()]);
        store.release_drop(pad);
    }
}

/// A retained PTB applies to the flights as soon as the stack owns them, even if it
/// can take only part of the unsent data and must wait for ACKs to take the rest.
#[test]
fn a_retained_ptb_precedes_output_during_a_partial_hand_over() {
    let data = make_pattern(65_536, 7, 3);
    let (mut h, _) = senders_without_memory(1, &data, 7_912, false, |cfg| {
        cfg.tcp.connection.pmtud = Some(ntcp::PmtudConfig::new(1_500));
    });
    let (s, core, slot) = (h.s, h.server_core(), h.server_core_slot());
    let (queued, acked) = (unsent(&h, s), acknowledged(&h, s));
    let flights = std::mem::take(&mut *h.to_client.borrow_mut());
    let report = crate::test_support::build_eth_icmpv4_ptb_frame(
        SERVER_MAC, CLIENT_MAC, [10, 99, 0, 254], [10, 99, 0, 2], 1_280, &flights[0],
    );
    h.to_server.borrow_mut().push_back(report);
    h.server.drive_step(h.now, BUDGET);
    let pending = |h: &FastPathHarness| h.server.fast_path.as_ref().unwrap().handoff.has_pending_ptb(slot);
    assert!(pending(&h) && h.server.endpoint.fast_path_slot_sync_pending(slot));
    assert!(h.to_client.borrow().is_empty() && unsent(&h, s) == queued);
    assert_eq!(h.server.endpoint.path_mtu_info(core).unwrap().unwrap().current_mtu, 1_500);

    // The tail is full. Allow one chunk for the ring flights and room for the first lists.
    assert_eq!(h.server.endpoint.tx_store().tail_remaining(), 0);
    let chunk = h.server.endpoint.tx_store().chunk_size();
    leave_room(&mut h, chunk + 3 * 1_024);
    h.server.drive_step(h.now, BUDGET);
    assert!(hand_over_waits(&h, s) && (1..queued).contains(&unsent(&h, s)));
    assert_eq!(h.server.endpoint.path_mtu_info(core).unwrap().unwrap().current_mtu, 1_280);
    assert!(!pending(&h) && h.to_client.borrow().iter().any(|frame| frame.len() > 66));

    let mut got = Vec::new();
    for _ in 0..1_000 {
        assert!(h.to_client.borrow().iter().all(|frame| frame.len() <= 14 + 1_280));
        if acknowledged(&h, s) == acked + data.len() as u64 { break; }
        step_padded(&mut h);
        got.extend(read_all_len(&mut h.client, h.c));
    }
    assert!(got == data, "{} of {} arrived", got.len(), data.len());
    assert_eq!(acknowledged(&h, s) - acked, data.len() as u64);
    assert!(!hand_over_waits(&h, s));
}

/// A small write waits for the ACK of the one before, and then for a budget that is full by now. What is
/// spilled lies in no chunk of the device.
#[test]
fn a_small_write_gets_on_while_the_budget_stays_full() {
    let (mut h, pairs) = pairs(1, 7_910, |_| {}, |cfg| cfg.tcp.max_buffer_bytes = FULL);
    let s = h.s;
    h.server.set_nodelay(s, false).unwrap();
    assert!(fast_ok(&h, s));
    send(&mut h, s, b"one");
    h.server.write_whole(s, b"two", WriteOptions::default());
    let now = h.now;
    h.server.push_step(s, now);
    assert!(fast_ok(&h, s) && h.to_client.borrow().len() == 1);
    fill_tail(&mut h);
    h.server.endpoint.set_embedding_charge(FULL);
    assert!(matches!(h.server.endpoint.set_nagle(h.server_core(), false), Err(EndpointError::FastPathPending)));
    assert!(h.server.set_nodelay(s, true).is_err());
    arrive_without_memory(&mut h, &pairs, b"onetwo", vec![], 50);
}

/// The stack doesn't have the flights of a parked connection, so what is lost is sent again from here: one
/// segment at the RTO, and the next holes as the ACKs show them.
#[test]
fn a_sender_without_memory_sends_again_what_was_lost() {
    let data = make_pattern(60_000, 7, 3);
    let losses: [fn(usize) -> bool; 3] = [|k| k == 0, |k| k < 4, |k| k % 3 == 0];
    for (i, lost) in losses.into_iter().enumerate() {
        for aggregates in [false, true] {
            let (mut h, pairs) = senders_without_memory(1, &data, 7_920 + 2 * i as u16 + u16::from(aggregates), aggregates, |_| {});
            let (before, mut k) = (timeouts(&h), 0);
            h.to_client.borrow_mut().retain(|_| (!lost(k), k += 1).0);
            let took = arrive_without_memory(&mut h, &pairs, &data, vec![], 400);
            assert!((195..=300).contains(&took), "{took} ms");
            assert_eq!(timeouts(&h).1 - before.1, 1);
        }
    }

    // The first segment lies in two chunks. The device takes nothing when the RTO is over, so it is tried again
    // soon, not one more RTO later.
    let (mut h, pairs, _) = pairs_with_chunks(1, 7_926, 1_000, |_| {}, |cfg| cfg.tcp.max_buffer_bytes = FULL);
    let s = h.s;
    send(&mut h, s, &data);
    h.server.endpoint.set_embedding_charge(FULL);
    h.to_client.borrow_mut().pop_front();
    h.server_stats.tx_blocked.set(true);
    for _ in 0..250 { step_padded(&mut h); }
    h.server_stats.tx_blocked.set(false);
    let took = arrive_without_memory(&mut h, &pairs, &data, vec![], 400);
    assert!(took <= 50, "{took} ms");
}

/// The device fails when a parked connection sends again: because its timer is due, or because an ACK shows the next
/// hole, whichever way that comes in. The drive in which this happens tells of it, also if another member gives memory
/// back at that moment, so that the next ACK hands the connection over and nothing waits any more. `failure` has the
/// error as the device gave it, also if it fails once more, in another way, before the drive ends.
#[test]
fn a_device_error_ends_the_drive_that_sends_for_a_parked_connection() {
    let data = make_pattern(60_000, 7, 3);
    let mut silent = Vec::new();
    let ways = ["timer", "ACK", "ACK out of place", "ACK from another member", "ACKs from another member, and memory", "ACK, and it fails again"];
    for (i, way) in ways.into_iter().enumerate() {
        let (another, memory) = (way.contains("another member"), way.contains("memory"));
        let limits = group_beside_stores(SharedFlowLimits { memory_batch_bytes: 1, ..SharedFlowLimits::new(2, 64, 2_048, 64, summed_memory(2, &ntcp::EndpointConfig { max_buffer_bytes: FULL, ..Default::default() })) });
        let flows = SharedFlows::new(FlowOwnership::ByAddress, limits).unwrap();
        let mut h = FastPathHarness::builder().connect(false).port(8_040 + i as u16).server_flows(another.then(|| flows.clone())).build_with(
            |cfg| (cfg.tcp.connection.adaptive_ack, cfg.tcp.connection.delayed_ack_us) = (false, 0),
            |cfg| (cfg.tcp.max_buffer_bytes, cfg.tcp.connection.send_capacity) = (FULL, 262_144),
        );
        let pairs = h.connect_n(2, true);
        // With memory only one waits for its hand-over.
        for &(_, s) in &pairs[..if memory { 1 } else { 2 }] { send(&mut h, s, &data); }
        if memory {
            let io = TestIo::new(&Queue::default(), &Queue::default(), TestIoStats::new());
            let config = NetworkConfig { local_address: [10, 99, 0, 3].into(), ..h.server.config.clone() };
            let mut other = Network::with_shared_flows(config, io, [5; 32], 0, None, &flows, 1).unwrap();
            other.endpoint.set_embedding_charge(2 * FULL);
            h.server_stats.as_it_fails.set(Some(Box::new(move || {
                other.endpoint.set_embedding_charge(0);
                other.endpoint.take_memory_returned();
            })));
        } else {
            h.server.endpoint.set_embedding_charge(usize::MAX);
        }
        if way.contains("again") {
            let stats = h.server_stats.clone();
            h.server_stats.as_it_fails.set(Some(Box::new(move || stats.fail_reclaim.set(true))));
        }
        h.server.io.rx_views = way != "ACK out of place";
        let mut k = 0;
        h.to_client.borrow_mut().retain(|_| (k >= 4, k += 1).0);
        // The first hole takes a timeout, the others show in the ACKs that follow.
        while way != "timer" && timeouts(&h).1 == 0 { step_padded(&mut h); }
        assert!(way == "timer" || h.server.fast_path_has_handoff_pending(), "{way}");
        drain_all_events(&mut h.server);
        let start = h.now;
        h.server_stats.fail_transmit.set(true);
        let answer = loop {
            let now = h.tick(1_000);
            h.client.drive_step(now, BUDGET);
            if another {
                for frame in h.to_server.borrow_mut().drain(..) {
                    let handoff = crate::flows::Handoff {
                        #[cfg(feature = "arrival-log")]
                        poll_stamp: None,
                        timestamps: Default::default(), tcp_segment_size: None, fragment: false, reassembled: None, syn: false,
                        ack: true, rst: false, held: false, redirected: false, pending_cookie: false, cookie_hops: 0,
                    };
                    for _ in 0..if memory { 2 } else { 1 } {
                        assert!(h.server.flows.as_ref().unwrap().hand_off(0, &frame[14..], handoff));
                    }
                }
            }
            let answer = h.server.drive(now, BUDGET);
            if h.server.is_stopped() { break answer; }
            assert!(h.now - start < us_to_ticks(&h.server, 300_000), "{way}: the device was not asked");
        };
        assert_eq!(h.now - start < us_to_ticks(&h.server, 10_000), way != "timer", "{way}");
        assert_eq!(h.server.fast_path_has_handoff_pending(), !memory, "{way}");
        if !matches!(answer, Err(Error::Backend(_))) { silent.push(way); }
        assert_eq!(h.server.failure().unwrap().raw_os_error(), Some(NO_DEVICE), "{way}");
        let events = drain_all_events(&mut h.server);
        let closed = |s: ConnId| events.iter().filter(|e| matches!(e, Event::Closed { connection, .. } if *connection == s)).count();
        assert!(events.contains(&Event::NetworkStopped) && pairs.iter().all(|&(_, s)| closed(s) == 1), "{way}: {events:?}");
        assert!(matches!(h.server.drive(h.now, BUDGET), Err(Error::Stopped)), "{way}");
    }
    assert!(silent.is_empty(), "nothing said of it: {silent:?}");
}

/// A packet that is longer than a place in the inbox was allocated by the member that handed it over, out of the group's
/// limit. Once its owner has looked at it, that room is free again.
#[test]
fn a_long_packet_from_another_member_leaves_no_room_behind() {
    let limits = crate::SharedFlowLimits::new(2, 64, 2_048, 64, crate::test_support::summed_memory(2, &Default::default()));
    let flows = crate::SharedFlows::new(crate::FlowOwnership::ByAddress, limits).unwrap();
    let mut h = FastPathHarness::builder().port(8_060).server_flows(Some(flows.clone())).build();
    let memory = flows.buffer_memory().clone();
    let handoff = crate::flows::Handoff {
        #[cfg(feature = "arrival-log")]
        poll_stamp: None,
        timestamps: Default::default(), tcp_segment_size: None, fragment: false, reassembled: None, syn: false,
        ack: false, rst: false, held: false, redirected: false, pending_cookie: false, cookie_hops: 0,
    };
    let (before, inboxes) = (memory.buffer_bytes(), 2 * 65 * 2_048);
    assert_eq!(before, inboxes + h.server.endpoint.buffer_share());
    // Nobody can read it, which is all the same for its memory.
    assert!(h.server.flows.as_ref().unwrap().hand_off(0, &[0; 3_000], handoff));
    assert_eq!((memory.buffer_bytes(), flows.inbox_bytes()), (before + 3_000, 3_000));
    let now = h.tick(10);
    h.server.drive_step(now, BUDGET);
    assert_eq!((h.server.stack_counters().handoffs_received, flows.inbox_bytes()), (1, 0));
    assert_eq!(memory.buffer_bytes(), inboxes + h.server.endpoint.buffer_share());
}

/// A peer that aborts ends the connection, whether or not there is memory.
#[test]
fn a_sender_without_memory_hears_a_reset() {
    let data = make_pattern(60_000, 7, 3);
    let (mut h, _) = senders_without_memory(1, &data, 7_952, true, |_| {});
    let (c, s) = (h.c, h.s);
    h.client.abort(c).unwrap();
    for _ in 0..3 { step_padded(&mut h); }
    assert_eq!(h.server.transport_info(s).unwrap().state, ntcp::State::Closed);
    let fast_path = h.server.fast_path.as_ref().unwrap();
    assert_eq!((fast_path.unsent_tx_total_bytes, fast_path.chunk_retx.live_count(), fast_path.handoff.is_empty()), (0, 0, true));
}

/// The path gets longer than the RTO, so whatever is sent once more is sent for nothing, and can't be timed.
/// Once the RTO has grown beyond it, a round trip is timed, although the connection goes back to the fast path
/// after each flight.
#[test]
fn a_sender_without_memory_learns_a_longer_round_trip() {
    let data = make_pattern(100_000, 7, 3);
    let (mut h, _) = senders_without_memory(1, &data, 7_928, false, |_| {});
    leave_room(&mut h, 0);
    let mut ways: [std::collections::VecDeque<(u64, Vec<u8>)>; 2] = Default::default();
    let mut got = Vec::new();
    for ms in 0..30_000 {
        let now = h.tick(1_000);
        for (way, queue) in ways.iter_mut().zip([&h.to_client, &h.to_server]) {
            let mut queue = queue.borrow_mut();
            way.extend(queue.drain(..).map(|frame| (ms + 250, frame)));
            while way.front().is_some_and(|(at, _)| *at <= ms) { queue.push_back(way.pop_front().unwrap().1); }
        }
        h.client.drive_step(now, BUDGET);
        got.extend(read_all_len(&mut h.client, h.c));
        h.server.drive_step(now, BUDGET);
        if h.server.endpoint.buffer_room() != 0 {
            leave_room(&mut h, 0);
        }
        if got.len() == data.len() { break; }
    }
    assert!(got == data, "{}", got.len());
    assert!(timeouts(&h).1 <= 3, "{:?}", timeouts(&h));
}

/// Each timeout doubles the RTO, and progress ends that. A peer that never answers ends the connection, as
/// it does on the general path, and nothing of it is left.
#[test]
fn a_sender_without_memory_whose_peer_is_gone_backs_off_and_ends() {
    let data = make_pattern(60_000, 7, 3);
    for (port, back) in [(7_930, true), (7_931, false)] {
        let (mut h, pairs) = senders_without_memory(1, &data, port, true, |cfg| cfg.tcp.connection.user_timeout_us = 5_000_000);
        let (s, start) = (h.s, h.now);
        let mut sent = Vec::new();
        h.to_client.borrow_mut().clear();
        while h.server.transport_info(s).is_ok_and(|t| t.state != ntcp::State::Closed) {
            step_padded(&mut h);
            let ms = (h.now - start) / us_to_ticks(&h.server, 1_000);
            assert!(ms < 5_100, "{sent:?}");
            if !h.to_client.borrow().is_empty() {
                sent.push(ms);
                if back && sent.len() == 3 { break; }
                assert_eq!(h.to_client.borrow_mut().drain(..).count(), 1);
            }
        }
        let gaps: Vec<_> = sent.windows(2).map(|w| w[1] - w[0]).collect();
        let doubled = |ms: u64, of: u64| (of..of + 25).contains(&ms);
        assert!(doubled(gaps[0], 400) && doubled(gaps[1], 800), "{sent:?}");
        if back {
            arrive_without_memory(&mut h, &pairs, &data, vec![], 300);
        } else {
            assert!(doubled(gaps[2], 1_600) && sent.len() == 4, "{sent:?}");
            let fast_path = h.server.fast_path.as_ref().unwrap();
            assert_eq!((fast_path.unsent_tx_total_bytes, fast_path.chunk_retx.live_count(), fast_path.handoff.is_empty()), (0, 0, true));
            assert!(drain_all_events(&mut h.server).iter().any(|e| matches!(e, Event::Closed { connection, .. } if *connection == s)));
        }
    }
}

/// The window of the peer closes on a parked connection. It asks for it, since the ACK that opens it can be
/// lost.
#[test]
fn a_sender_without_memory_asks_for_a_window() {
    let data = make_pattern(60_000, 7, 3);
    for (port, lose) in [(7_940, false), (7_941, true)] {
        let (mut h, pairs) = pairs(1, port, |cfg| {
            (cfg.tcp.connection.receive_capacity, cfg.tcp.connection.receive_capacity_max) = (16_384, 0);
            // Without timestamps the question is short enough to be padded.
            cfg.tcp.connection.timestamps = !lose;
        }, |cfg| cfg.tcp.max_buffer_bytes = FULL);
        let (s, slot) = (h.s, core_slot(&h, h.s));
        send(&mut h, s, &data);
        h.server.endpoint.set_embedding_charge(FULL);
        for _ in 0..50 { step_padded(&mut h); }
        assert!(h.server.endpoint.fast_path_slot_sync_pending(slot) && unsent(&h, s) != 0);
        assert!(!h.server.endpoint.fast_path_slot_hot(slot).unwrap().has_flight());
        let got = vec![read_all_len(&mut h.client, h.c)];
        if lose {
            let now = h.tick(1);
            h.client.drive_step(now, BUDGET);
            assert!(!h.to_server.borrow().is_empty());
            h.to_server.borrow_mut().clear();
        }
        let took = arrive_without_memory(&mut h, &pairs, &data, got, 2_000);
        assert!(lose || took < 100, "{took} ms");
    }
}

/// The fast path can't send what an application has written, and the stack has no room for it. The caller sleeps until
/// a frame arrives or something comes due, and the peer has nothing to say, so only the next try wakes it.
#[test]
fn a_sender_without_memory_wakes_its_caller_to_try_again() {
    let data = make_pattern(65_536, 7, 3);
    let (mut h, _) = pairs(1, 7_942, |_| {}, |cfg| (cfg.tcp.max_buffer_bytes, cfg.tcp.buffer_pressure_bytes) = (FULL, Some(FULL)));
    let (s, start) = (h.s, h.now);
    h.server.write_whole(s, &data, WriteOptions::default());
    // Less room than the data takes, but no pressure.
    h.server.endpoint.set_embedding_charge(FULL - h.charged() - 8_192);
    assert!(fast_ok(&h, s));
    let slot = core_slot(&h, s);
    assert!(!h.server.sync_conn_fast_state_to_cold_with_reason(slot, start, ntcp::FastPathExitReason::TxFallback).unwrap());
    assert!(!fast_ok(&h, s) && unsent(&h, s) == data.len() && h.to_client.borrow().is_empty());
    let mut got = Vec::new();
    while got.len() < data.len() {
        if h.to_server.borrow().is_empty() {
            h.now = h.server.next_deadline().expect("nobody wakes the caller").max(h.now);
        }
        assert!(h.now - start < us_to_ticks(&h.server, 50_000), "{} of {}", got.len(), data.len());
        let now = h.now;
        h.server.drive_step(now, BUDGET);
        deliver(&mut h);
        got.extend(h.read_client_str());
    }
    assert!(got == data);
}

/// The application of the peer pauses for longer than the user timeout. What is left of its window has no room
/// for a segment, but it answers whenever it is asked, so the connection stays.
#[test]
fn a_sender_without_memory_outlasts_a_pause_of_its_peer() {
    let data = make_pattern(60_000, 7, 3);
    for (port, limit) in [(7_944, 300_000_000), (7_945, 5_000_000)] {
        let (mut h, pairs) = pairs(1, port, |cfg| {
            (cfg.tcp.connection.receive_capacity, cfg.tcp.connection.receive_capacity_max) = (16_384, 0);
        }, |cfg| (cfg.tcp.max_buffer_bytes, cfg.tcp.connection.user_timeout_us) = (FULL, limit));
        let s = h.s;
        send(&mut h, s, &data);
        h.server.endpoint.set_embedding_charge(FULL);
        for _ in 0..32_000 { h.step(10_000); }
        assert_eq!(h.server.transport_info(s).unwrap().state, ntcp::State::Established);
        let got = vec![read_all_len(&mut h.client, h.c)];
        // The questions left the RTO as it was.
        let took = arrive_without_memory(&mut h, &pairs, &data, got, 2_000);
        assert!(took < 300, "{took} ms");
    }
}

/// The way out is lost while a connection is parked, and found again.
#[test]
fn a_sender_without_memory_looks_for_a_new_way_out() {
    let data = make_pattern(60_000, 7, 3);
    for (port, lose) in [(7_950, false), (7_951, true)] {
        let (mut h, pairs) = senders_without_memory(1, &data, port, true, |_| {});
        let slot = core_slot(&h, h.s);
        let _ = h.server.endpoint.fast_path_invalidate_slot(slot);
        if lose { h.to_client.borrow_mut().pop_front(); }
        let took = arrive_without_memory(&mut h, &pairs, &data, vec![], 400);
        assert!(lose || took < 100, "{took} ms");
    }
}

/// What a program calls needs the stack, which has no room for the octets before a FIN. They leave first.
#[test]
fn a_sender_without_memory_can_be_shut_down_closed_or_aborted() {
    let data = make_pattern(100_000, 7, 3);
    for (port, then) in [(7_960, "shutdown"), (7_961, "close"), (7_962, "abort")] {
        for back in [false, true] {
            let (mut h, _) = senders_without_memory(1, &data, port + 10 * u16::from(back), true, |_| {});
            let (c, s, slot) = (h.c, h.s, core_slot(&h, h.s));
            assert!(matches!(h.server.endpoint.set_nagle(h.server_core(), false), Err(EndpointError::FastPathPending)));
            let mut got = Vec::new();
            while back && !h.server.endpoint.fast_path_stays_with_unsent(slot) {
                step_padded(&mut h);
                got.extend(read_all_len(&mut h.client, c));
                assert!(got.len() < data.len(), "{then}");
            }
            assert!(unsent(&h, s) != 0, "{then}");
            match then {
                "shutdown" => h.server.shutdown_write(s).unwrap(),
                "close" => h.server.close(s).unwrap(),
                _ => h.server.abort(s).unwrap(),
            }
            for _ in 0..100 {
                step_padded(&mut h);
                got.extend(read_all_len(&mut h.client, c));
            }
            let state = h.client.transport_info(c).unwrap().state;
            if then == "abort" {
                assert_eq!(state, ntcp::State::Closed);
                assert!(data.starts_with(&got) && got.len() < data.len());
            } else {
                assert_eq!(state, ntcp::State::CloseWait, "{then} {back}: {} arrived", got.len());
                assert!(got == data, "{then} {back}: {}", got.len());
            }
        }
    }
}

/// A sender without memory is on the fast path only to send what the stack has no room for. It takes no write there,
/// neither while some of that is left nor when all of it is on its way: the budget has no room for more, and after a
/// shutdown the stream has ended, also if there is memory again and only the next try of the hand-over is missing.
#[test]
fn a_sender_without_memory_takes_no_write() {
    let data = make_pattern(60_000, 7, 3);
    for (i, write) in WAYS.into_iter().enumerate() {
        let cases = [(false, false), (true, false), (true, true)].into_iter().flat_map(|c| [(c, false), (c, true)]);
        for (j, ((shut, memory), alone)) in cases.enumerate() {
            let case = format!("way {i}, shut {shut}, memory {memory}, alone {alone}");
            // Without aggregates, so that the last segments lie in the ring, as what a short write sends.
            let (mut h, _) = senders_without_memory(1, &data, 9_050 + (6 * i + j) as u16, false, |_| {});
            // Something else lies in the same chunk and stays, so that what is acknowledged frees nothing.
            let stays = (!alone).then(|| h.server.endpoint.tx_store_mut().append_to_tail_and_dup(b"x").0);
            let (mut other, mut filled) = ((!alone).then(|| h.fill_for_good()), 0);
            let (c, s, slot) = (h.c, h.s, core_slot(&h, h.s));
            assert!(matches!(h.server.endpoint.set_nagle(h.server_core(), false), Err(EndpointError::FastPathPending)));
            if shut { h.server.shutdown_write(s).unwrap(); }
            let (mut got, mut tries) = (Vec::new(), [0; 2]);
            for _ in 0..100 {
                if alone && tries == [0; 2] || alone && !memory { h.fill_again(&mut filled); }
                step_padded(&mut h);
                if let Some(other) = &mut other { other.set_embedding_charge(usize::MAX); }
                got.extend(read_all_len(&mut h.client, c));
                if !h.server.endpoint.fast_path_stays_with_unsent(slot) { continue; }
                tries[usize::from(unsent(&h, s) == 0)] += 1;
                if memory {
                    if let Some(other) = &mut other { other.set_embedding_charge(0); }
                    h.server.endpoint.set_embedding_charge(0);
                } else if alone {
                    h.fill_again(&mut filled);
                }
                let answer = write(&mut h, s, &[b'x'; 200]);
                let refused = match answer {
                    Err(Error::WouldBlock(BlockReason::SendBuffer)) => !shut,
                    Err(Error::Tcp(ntcp::EndpointError::Connection(ntcp::Error::InvalidState))) => shut,
                    _ => false,
                };
                assert!(refused, "{case}, tries {tries:?}: {answer:?}");
            }
            // With memory the refused write has handed it over. A server alone has room again for what its peer
            // acknowledges, and the hand-over goes through with that.
            assert!(tries[0] != 0 && (memory || alone || tries[1] != 0) && got == data, "{case}: tries {tries:?}, {} arrived", got.len());
            let state = h.client.transport_info(c).unwrap().state;
            assert_eq!(state, if shut { ntcp::State::CloseWait } else { ntcp::State::Established }, "{case}");
            if let Some(stays) = stays { h.server.endpoint.tx_store_mut().release_drop(stays); }
        }
    }
}

fn hand_over_waits(h: &FastPathHarness, s: ConnId) -> bool { h.server.is_fast_path_handoff_pending(core_slot(h, s)) }

fn waiting(h: &FastPathHarness, pairs: &Pairs) -> usize { pairs.iter().filter(|&&(_, s)| hand_over_waits(h, s)).count() }

fn tries(h: &FastPathHarness) -> u64 { h.server.fast_path.as_ref().unwrap().handoff_tries }

/// Whether some connection is to be tried again for a reason of its own.
fn news(h: &FastPathHarness) -> bool { h.server.fast_path.as_ref().unwrap().handoff.has_news() }

/// Leaves `room` octets in the ordinary budget (below reserves), beside what the server itself has charged.
fn leave_room(h: &mut FastPathHarness, room: usize) {
    h.server.endpoint.set_embedding_charge(0);
    let avail = h.server.endpoint.buffer_room();
    h.server.endpoint.set_embedding_charge(avail - room);
    assert_eq!(h.server.endpoint.buffer_room(), room);
}

/// Leaves room for blocks of `octets` in all, with the arena page they may need. The budget is asked before the
/// heap, so with less than that the heap wouldn't be.
fn leave_room_for_blocks(h: &mut FastPathHarness, octets: usize) {
    let page = h.server.endpoint.tx_store().arena().growth_bytes();
    leave_room(h, page + octets);
}

/// For a single sender, the ring slots, octets in flight in chunks and octets still to send.
fn native_tx_queues(h: &FastPathHarness) -> (u16, usize, usize) {
    let fp = h.server.fast_path.as_ref().unwrap();
    (fp.retx_ring.live_count(), fp.chunk_retx.conn_bytes(h.server_core_slot()), unsent(h, h.s))
}

/// Before the first ACK, the device still holds the chunk shared by the flight and the unsent suffix.
#[test]
fn only_the_lists_grow_when_chunks_change_hands() {
    const CHUNK: usize = 64 * 1024;
    let (mut h, pairs, pool) = pairs_with_chunks(1, 8_124, CHUNK, |_| {}, |cfg| {
        cfg.tcp.max_connections = 1;
        full_budget(cfg);
    });
    let (s, core) = (h.s, h.server_core());
    let data: Vec<_> = (0..(2 * CHUNK / 4) as u32).flat_map(u32::to_le_bytes).collect();
    h.server_stats.hold_chunks.set(true);
    send(&mut h, s, &data);
    let (slots, flight, queued) = native_tx_queues(&h);
    assert!(fast_ok(&h, s) && slots == 0 && flight > 0 && flight < CHUNK);
    assert_eq!(flight + queued, data.len());
    let check_chunks = |h: &FastPathHarness| {
        let store = h.server.endpoint.tx_store();
        assert_eq!((store.arena().chunk_bytes(), store.arena().held(), store.tail_remaining()), (data.len(), 0, 0));
        assert_eq!((pool.live(), pool.allocs.load(Ordering::Relaxed)), (2, 2));
        assert!(!h.server.io.device_chunks.is_empty() && h.to_server.borrow().is_empty());
        h.server.assert_charge_balanced();
    };
    check_chunks(&h);
    leave_room(&mut h, 0);
    let charged = h.charged();
    assert_eq!(refuse::peak(|| h.server.sync_fast_path_conn_to_cold(core)), (false, 0));
    assert!(hand_over_waits(&h, s) && h.server.endpoint.fast_path_slot_sync_pending(h.server_core_slot()));
    assert_eq!(native_tx_queues(&h), (0, flight, queued));
    assert_eq!((h.server.endpoint.transport_info(core).unwrap().send_used, h.charged()), (0, charged));
    check_chunks(&h);

    // Room for the lists but too little for even one more chunk.
    leave_room(&mut h, CHUNK - 1);
    let charged = h.charged();
    assert_eq!(refuse::peak(|| h.server.sync_fast_path_conn_to_cold(core)), (true, 0));
    assert!(!hand_over_waits(&h, s) && charged < h.charged() && h.charged() < charged + CHUNK);
    assert_eq!(native_tx_queues(&h), (0, 0, 0));
    let stack = h.server.endpoint.transport_info(core).unwrap();
    assert_eq!((stack.send_used, stack.notsent_bytes), (data.len(), queued));
    check_chunks(&h);
    h.server.endpoint.set_embedding_charge(0);
    h.server_stats.hold_chunks.set(false);
    finish(&mut h, &pairs, &data, vec![]);
    assert_eq!((pool.live(), h.server.endpoint.tx_store().arena().chunk_bytes()), (0, 0));
}

/// The one spare device chunk fills halfway through the fifth slot. Refuse its heap continuation.
#[test]
fn a_hand_over_refused_at_its_last_copy_leaves_none_behind() {
    const SLOT: usize = 1_000;
    const RING: usize = 5 * SLOT;
    const CHUNK: usize = RING - SLOT / 2;
    let (mut h, _, pool) = pairs_with_chunks(1, 8_129, CHUNK, |_| {}, |_| {});
    let (s, core) = (h.s, h.server_core());
    let data = make_pattern(RING + 3 * CHUNK, 7, 3);
    for part in data[..RING].chunks(SLOT) {
        assert_eq!(h.server.write_turn(s, part, true, || h.now).unwrap().0, SLOT);
    }
    send(&mut h, s, &data[RING..]);
    let (slots, flight, queued) = native_tx_queues(&h);
    assert_eq!(slots, 5);
    assert!(flight > 0 && queued > 0 && flight + queued == 3 * CHUNK);
    assert_eq!((pool.live(), h.server.endpoint.tx_store().tail_remaining()), (3, 0));
    h.to_client.borrow_mut().clear(); // The stack must retransmit the bytes it takes over.

    let limit = pool.limit.load(Ordering::Acquire);
    allow(&pool, pool.live() + 1);
    let allocs = pool.allocs.load(Ordering::Relaxed);
    // TestChunkPool uses CHUNK + 1 for a device buffer. The heap fallback asks for exactly CHUNK.
    let refused = refuse::during(|size| size == CHUNK, || assert!(!h.server.sync_fast_path_conn_to_cold(core)));
    assert_eq!((pool.allocs.load(Ordering::Relaxed), pool.refusals.load(Ordering::Relaxed), refused), (allocs + 1, 1, 1));
    assert_eq!(h.server.stack_counters().stack_tx_chunk_refusals, 1);
    assert!(hand_over_waits(&h, s));
    assert_eq!(native_tx_queues(&h), (slots, flight, queued));
    assert_eq!(h.server.endpoint.transport_info(core).unwrap().send_used, 0);
    assert_eq!((pool.live(), h.server.endpoint.tx_store().arena().chunk_bytes()), (3, 3 * CHUNK));
    h.server.assert_charge_balanced();

    allow(&pool, limit);
    let before = pool.allocs.load(Ordering::Relaxed);
    assert!(h.server.sync_fast_path_conn_to_cold(core) && !hand_over_waits(&h, s));
    assert_eq!(native_tx_queues(&h), (0, 0, 0));
    let stack = h.server.endpoint.transport_info(core).unwrap();
    // send_used includes a charge for extra short segments. Count the stream bytes themselves.
    let progress = h.server.endpoint.stream_state(core).unwrap().send_progress();
    assert_eq!(((progress.queued_end - progress.acknowledged) as usize, stack.notsent_bytes), (data.len(), queued));
    // Only the ring needs new storage. Copying all three spans would leave the same tail.
    assert_eq!(pool.allocs.load(Ordering::Relaxed) - before, 2);
    assert_eq!((pool.live(), h.server.endpoint.tx_store().tail_remaining()), (3 + 2, 2 * CHUNK - RING));
    h.server.assert_charge_balanced();
    h.pump_server_to_client(&data, 80, 20_000);
    drop(h);
    assert_eq!(pool.live(), 0);
}

/// A shared write forces the hand-over with a tail still open. Its lease survives the caller's copy.
#[test]
fn handed_over_chunks_and_a_shared_write_are_released_once() {
    const CHUNK: usize = 32 * 1024;
    let (mut h, pairs, pool) = pairs_with_chunks(1, 8_125, CHUNK, |_| {}, |_| {});
    let (s, data) = (h.s, make_pattern(3 * CHUNK / 4, 7, 3));
    send(&mut h, s, &data);
    assert!(0 < unsent(&h, s) && unsent(&h, s) < data.len());
    let released = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = released.clone();
    let mut tail = Payload::from_vec(b"tail".to_vec()).with_release(move || { count.fetch_add(1, Ordering::Relaxed); });
    assert_eq!(h.server.try_write_shared(s, &mut tail).unwrap().accepted, 4);
    drop(tail);
    assert_eq!(released.load(Ordering::Relaxed), 0);
    assert_eq!(native_tx_queues(&h), (0, 0, 0));
    assert_eq!((pool.allocs.load(Ordering::Relaxed), h.server.endpoint.tx_store().tail_remaining()), (1, CHUNK - data.len()));
    finish(&mut h, &pairs, &[data.as_slice(), b"tail"].concat(), vec![]);
    assert_eq!(released.load(Ordering::Relaxed), 1);
    drop(h);
    assert_eq!((pool.live(), released.load(Ordering::Relaxed)), (0, 1));
}

/// A try to hand a connection over gathers all of its flights. So one that was refused is tried again for a reason:
/// there is more room in the budget, its own peer has done something, or 10 ms are over. That the network is driven is
/// none, nor is a frame for somebody else, and one that closes waits like the others.
#[test]
fn a_refused_hand_over_is_tried_again_for_a_reason() {
    const N: usize = 3;
    let data = make_pattern(2 * 65_536 / N, 7, 3);
    for (port, frames, close) in [(8_060, false, false), (8_061, true, false), (8_062, false, true)] {
        let case = format!("frames {frames}, close {close}");
        let (mut h, pairs) = senders_without_memory(N, &data, port, true, |_| {});
        if close {
            for &(_, s) in &pairs { h.server.close(s).unwrap(); }
        }
        // Nothing comes back from their peers. That lets their probes come due, once.
        let mut flights = std::mem::take(&mut *h.to_client.borrow_mut());
        let now = h.tick(20_000);
        h.server.drive_step(now, BUDGET);
        assert_eq!(waiting(&h, &pairs), N, "{case}");

        // More room than there was is a reason, once: it isn't enough for any of them.
        let before = tries(&h);
        leave_room(&mut h, 1_024);
        for _ in 0..150 {
            if frames {
                // Of a type that nobody takes.
                let mut frame = [SERVER_MAC, CLIENT_MAC].concat();
                frame.extend([0x88, 0xb5]);
                frame.resize(60, 0);
                h.to_server.borrow_mut().push_back(frame);
            }
            let now = h.tick(100);
            assert_eq!(h.server.drive(now, BUDGET).unwrap().received, usize::from(frames), "{case}");
        }
        assert_eq!((tries(&h) - before, waiting(&h, &pairs)), (2 * N as u64, N), "{case}: the room, and 10 ms after that");

        // An ACK is about one of them: it is tried before the ACK is taken, and with what that leaves.
        let first = client_port(&h, pairs[0].0);
        flights.retain(|f| u16::from_be_bytes([f[36], f[37]]) == first);
        flights.truncate(1);
        h.to_client.borrow_mut().append(&mut flights);
        let now = h.tick(100);
        h.client.drive_step(now, BUDGET);
        assert_eq!(h.to_server.borrow().len(), 1, "{case}");
        let before = tries(&h);
        h.server.drive_step(now, BUDGET);
        assert_eq!((tries(&h) - before, waiting(&h, &pairs)), (2, N), "{case}");

        // Room is about all of them.
        h.server.endpoint.set_embedding_charge(0);
        assert_eq!(h.server.next_deadline(), Some(h.now), "{case}");
        let now = h.now;
        h.server.drive_step(now, BUDGET);
        assert_eq!(waiting(&h, &pairs), 0, "{case}");
    }
}

/// One that is refused takes nothing away from the others: neither the end of their 10 ms, nor the room that was made
/// since their last try.
#[test]
fn a_refused_hand_over_leaves_the_others_their_reason() {
    let data = make_pattern(60_000, 7, 3);
    let went = [(8_063, false), (8_064, true)].map(|(port, pushes)| {
        // With small chunks the larger flight needs more send entries. Its push must
        // really be refused, without already moving a prefix into the stack.
        let (mut h, pairs, _) = pairs_with_chunks(3, port, 1_024, |_| {}, |cfg| cfg.tcp.max_buffer_bytes = FULL);
        let (small, large, idle) = (pairs[0].1, pairs[1].1, pairs[2].1);
        send(&mut h, small, &data[..5_000]);
        send(&mut h, large, &data);
        // Neither client sees the flights until both retry triggers have been exercised.
        h.server.endpoint.set_embedding_charge(FULL);
        let now = h.tick(20_000);
        h.server.drive_step(now, BUDGET);
        assert!(hand_over_waits(&h, small) && hand_over_waits(&h, large));

        // The time is over, and the application pushes before the next drive.
        let now = h.tick(10_000);
        assert_eq!(h.server.fast_path.as_ref().unwrap().handoff_retry_at, Some(now));
        if pushes {
            assert!(!h.server.push(idle, now).unwrap().tx_blocked && h.server.push(large, now).unwrap().tx_blocked);
            assert_eq!(h.server.fast_path.as_ref().unwrap().handoff_retry_at, Some(now));
        }
        let before = tries(&h);
        h.server.drive_step(now, BUDGET);
        assert_eq!(tries(&h) - before, 2, "pushes {pushes}");

        // It does so while the room grows, until that is enough for one of them.
        let room = (1..100).map(|k| 1_024 * k).find(|&room| {
            leave_room(&mut h, room);
            let now = h.tick(10);
            assert!(!pushes || h.server.push(large, now).unwrap().tx_blocked);
            assert!(h.server.endpoint.fast_path_slot_sync_pending(core_slot(&h, large)));
            assert_eq!(h.server.endpoint.buffer_room(), room);
            assert_eq!(h.server.next_deadline(), Some(h.server.now()));
            let before = tries(&h);
            h.server.drive_step(now, BUDGET);
            assert_eq!(tries(&h) - before, 2, "pushes {pushes}, room {room}");
            !hand_over_waits(&h, small)
        });
        assert!(hand_over_waits(&h, large));

        let mut got = [Vec::new(), Vec::new()];
        let done = |h: &FastPathHarness| waiting(h, &pairs) == 0
            && [small, large].iter().all(|&s| h.server.transport_info(s).unwrap().unacked == 0);
        for _ in 0..400 {
            step_padded(&mut h);
            for (got, &(c, _)) in got.iter_mut().zip(&pairs) { got.extend(read_all_len(&mut h.client, c)); }
            if got[0].len() == 5_000 && got[1].len() == data.len() && done(&h) { break; }
        }
        assert!(got[0] == data[..5_000] && got[1] == data && done(&h));
        room
    });
    assert!(went[0].is_some() && went[0] == went[1], "{went:?}");
}

/// A blocked push can move a prefix into the stack. Compare retries with the same
/// room left for them, after replacing what that prefix used.
#[test]
fn a_partial_hand_over_retries_both_senders_when_room_returns() {
    let data = make_pattern(60_000, 7, 3);
    let short = make_pattern(5_000, 3, 7);
    let streams = [&short[..], &data[..]];
    let went = [(8_204, false), (8_205, true)].map(|(port, push)| {
        let (mut h, mut pairs, _) = pairs_with_chunks(3, port, 4_096, |_| {}, |cfg| cfg.tcp.max_buffer_bytes = FULL);
        let (_, idle) = pairs.pop().unwrap();
        let (small, large) = (pairs[0].1, pairs[1].1);
        let initial = [small, large].map(|s| acknowledged(&h, s));
        for (&(_, s), bytes) in pairs.iter().zip(streams) { send(&mut h, s, bytes); }
        h.to_client.borrow_mut().clear(); // Lose both flights.
        h.server.endpoint.set_embedding_charge(FULL);
        h.now = h.server.next_deadline().unwrap();
        h.server.drive_step(h.now, BUDGET);
        assert_eq!(waiting(&h, &pairs), 2);

        let client = client_port(&h, pairs[0].0);
        let core = h.server.connections[large.slot()].value.as_ref().unwrap().core;
        let room = (1_024..=data.len()).step_by(1_024).find(|&room| {
            leave_room(&mut h, room);
            let queued = unsent(&h, large);
            if push {
                // The idle connection sends nothing, but the extra room makes both hand-overs ready to retry.
                let before = tries(&h);
                let pushed = h.server.push(idle, h.now).unwrap();
                assert!(!pushed.tx_blocked && pushed.more_work);
                assert_eq!((pushed.transmitted, tries(&h)), (0, before));
                let pushed = h.server.push(large, h.now).unwrap();
                assert!(pushed.tx_blocked && pushed.more_work);
            }
            let left = unsent(&h, large);
            let partial = left < queued;
            if partial {
                let progress = h.server.endpoint.stream_state(core).unwrap().send_progress();
                assert!(left > 0 && hand_over_waits(&h, large));
                assert_eq!(progress.acknowledged, initial[1]);
                assert_eq!((progress.queued_end - progress.acknowledged) as usize + left, data.len());
                assert!(h.server.endpoint.buffer_room() < room);
                leave_room(&mut h, room);
            }
            assert_eq!(h.server.endpoint.buffer_room(), room);
            assert_eq!(h.server.next_deadline(), Some(h.now));
            assert!(!receivers(&h).contains(&client));
            let before = tries(&h);
            h.server.drive_step(h.now, BUDGET);
            assert_eq!(tries(&h) - before, 2);
            let sent = h.to_client.borrow().iter().zip(receivers(&h)).any(|(frame, port)| {
                port == client && !crate::test_support::parse_eth_ipv4_tcp(frame).unwrap().2.is_empty()
            });
            assert_eq!(sent, !hand_over_waits(&h, small));
            if push { assert_eq!(sent, partial); }
            sent
        }).expect("the small sender never sent");
        assert!(hand_over_waits(&h, large));

        h.server.endpoint.set_embedding_charge(0);
        let mut got = [Vec::new(), Vec::new()];
        for _ in 0..4_000 {
            step_padded(&mut h);
            for (got, &(c, _)) in got.iter_mut().zip(&pairs) { got.extend(read_all_len(&mut h.client, c)); }
            if pairs.iter().enumerate().all(|(i, &(_, s))| acknowledged(&h, s) - initial[i] == streams[i].len() as u64)
                && waiting(&h, &pairs) == 0 { break; }
        }
        for (i, &(_, s)) in pairs.iter().enumerate() {
            assert!(got[i] == streams[i], "sender {i}, {} arrived", got[i].len());
            assert_eq!(acknowledged(&h, s) - initial[i], streams[i].len() as u64);
            assert!(!hand_over_waits(&h, s) && h.server.transport_info(s).unwrap().unacked == 0);
        }
        room
    });
    assert_eq!(went[0], went[1]);
}

/// A second refusal without pressure must not lose the extra room available to the first one.
#[test]
fn a_refused_hand_over_leaves_the_others_their_room() {
    let data = make_pattern(20_000, 7, 3);
    let (mut h, pairs) = pairs(2, 8_087, |_| {}, |cfg| {
        (cfg.tcp.max_buffer_bytes, cfg.tcp.buffer_pressure_bytes) = (FULL, Some(FULL));
    });
    for &(_, s) in &pairs { send(&mut h, s, &data); }
    h.server.endpoint.set_embedding_charge(FULL);
    for (&(_, s), pressure) in pairs.iter().zip([true, false]) {
        assert_eq!(h.server.endpoint.memory_pressure(), pressure);
        let (slot, now) = (core_slot(&h, s), h.now);
        assert!(!h.server.sync_conn_fast_state_to_cold_at(slot, now).unwrap());
        assert_eq!(h.server.fast_path.as_ref().unwrap().handoff_blocked_room, 0, "refused with pressure {pressure}");
        leave_room(&mut h, 1_024);
    }
}

/// A hand-over that was refused for lack of a fresh TX chunk must retry immediately once another
/// connection opens a shared `tx_pool` chunk with spare tail room, even if `buffer_room()` ended up
/// at or below the earlier `handoff_blocked_room`; connections that still do not fit must record
/// the new tail headroom and not spin on subsequent drives.
#[test]
fn a_refused_hand_over_retries_once_another_connection_opens_a_tx_chunk_tail() {
    let chunk = 16_384;
    let (mut h, pairs, _) = pairs_with_chunks(3, 8_088, chunk, |_| {}, |cfg| {
        cfg.tcp.max_buffer_bytes = 512 << 10;
    });
    let [(_, s0), (_, s1), (_, s2)] = pairs[..] else { unreachable!() };
    let (slot0, slot1, slot2) = (core_slot(&h, s0), core_slot(&h, s1), core_slot(&h, s2));
    let small = make_pattern(500, 7, 3);
    let mid = make_pattern(1_400, 5, 9);
    let now = h.now;
    assert_eq!(h.server.write_turn(s0, &small, true, || now).unwrap().0, small.len());
    // Multiple MSS-sized fast-path writes stay in `retx_ring` (copied flights, not chunk-backed):
    // s1 (14,000 B) leaves 2,384 B of tail in a 16,384 B chunk — enough for s0 (500 B), not s2 (4,200 B).
    for _ in 0..10 {
        assert_eq!(h.server.write_turn(s1, &mid, true, || now).unwrap().0, mid.len());
    }
    for _ in 0..3 {
        assert_eq!(h.server.write_turn(s2, &mid, true, || now).unwrap().0, mid.len());
    }
    assert!(fast_ok(&h, s0) && fast_ok(&h, s1) && fast_ok(&h, s2));
    assert_eq!(h.server.endpoint.tx_store().tail_remaining(), 0);

    // Leave enough room for ledgers/entries, but less than one 16 KiB TX chunk.
    leave_room(&mut h, 12_000);
    assert!(!h.server.sync_conn_fast_state_to_cold_at(slot0, now).unwrap());
    assert!(!h.server.sync_conn_fast_state_to_cold_at(slot2, now).unwrap());
    assert!(hand_over_waits(&h, s0) && hand_over_waits(&h, s2));
    let blocked_room = h.server.fast_path.as_ref().unwrap().handoff_blocked_room;
    let retry_at = h.server.fast_path.as_ref().unwrap().handoff_retry_at.unwrap();
    assert_eq!(blocked_room, 12_000);
    assert!(!h.server.work_pending());

    // Transiently free room so `s1` hands off and allocates a shared 16 KiB chunk, leaving
    // `buffer_room() <= blocked_room` alongside 2,384 B of open tail in `tx_pool`.
    leave_room(&mut h, chunk + 11_000);
    assert!(h.server.sync_conn_fast_state_to_cold_at(slot1, now).unwrap());
    assert!(!hand_over_waits(&h, s1));
    assert!(h.server.endpoint.buffer_room() <= blocked_room);
    assert_eq!(h.server.endpoint.tx_store().tail_remaining(), chunk - 10 * mid.len());

    // Before the 10 ms fallback timer, the server must see ready work, finish `s0`'s handoff into
    // the shared tail, and leave `s2` parked without spinning on further drives.
    let before_deadline = h.tick(100);
    assert!(before_deadline < retry_at);
    assert!(h.server.work_pending(), "open tx_pool tail must make blocked handoff runnable");
    h.server.drive_step(before_deadline, BUDGET);
    assert!(!hand_over_waits(&h, s0), "s0 must hand off into the shared tx_pool tail immediately");
    assert!(hand_over_waits(&h, s2));
    let tries_after = tries(&h);
    let next = h.tick(100);
    assert!(next < h.server.fast_path.as_ref().unwrap().handoff_retry_at.unwrap());
    assert!(!h.server.work_pending(), "still-blocked s2 must not spin after recording new tail");
    h.server.drive_step(next, BUDGET);
    assert_eq!(tries(&h), tries_after);
}

/// A 14,000-byte copied ring handoff with an empty tail and 8 KiB chunks needs 2 TX-arena slots
/// (deficit = 1 with 1 free slot, charging an extra arena page). When another connection drops its
/// last arena reference to a device-held chunk, free slots rise 1 -> 2 without changing
/// `buffer_room()`, `tail_remaining()`, or `memory_pressure()`; the blocked handoff must retry
/// immediately rather than waiting for the 10 ms timer.
#[test]
fn a_refused_hand_over_retries_once_a_device_held_chunk_frees_a_second_arena_slot() {
    let chunk = 8_192;
    let (mut h, pairs, _) = pairs_with_chunks(
        3,
        8_089,
        chunk,
        |cfg| cfg.tcp.connection.receive_capacity = 1 << 20,
        |cfg| {
            cfg.tcp.max_buffer_bytes = 2 << 20;
            cfg.tcp.connection.send_capacity = 1 << 20;
            cfg.tcp.connection.send_capacity_max = 0;
        },
    );
    let [(c0, s0), (c1, s1), (_, s2)] = pairs[..] else { unreachable!() };
    let slot0 = core_slot(&h, s0);

    // Hold transmitted chunks on the device so releasing `s1`'s last `ChunkRef` frees an arena slot
    // without returning buffer bytes (`ChunkArena::release_last` keeps `held` charged).
    h.server_stats.hold_chunks.set(true);
    let one_chunk = make_pattern(chunk, 3, 7);
    let now = h.now;
    assert_eq!(h.server.try_write(s1, &one_chunk, WriteOptions::default()).unwrap().accepted, chunk);
    h.server.push_step(s1, now);
    // Fill 62 more full 8 KiB chunks on `s2` so the single 64-slot arena page has 63 live / 1 free
    // slot and an empty tail.
    let fill = make_pattern(62 * chunk, 5, 11);
    assert_eq!(h.server.try_write(s2, &fill, WriteOptions::default()).unwrap().accepted, fill.len());
    {
        let store = h.server.endpoint.tx_store();
        assert_eq!((store.arena().capacity(), store.arena().live(), store.tail_remaining()), (64, 63, 0));
    }

    // Queue 14,000 B of copied fast-path flights on `s0` (needs ceil(14,000 / 8,192) = 2 chunks).
    let seg = make_pattern(1_400, 9, 13);
    for _ in 0..10 {
        assert_eq!(h.server.write_turn(s0, &seg, true, || now).unwrap().0, seg.len());
    }
    assert!(fast_ok(&h, s0));

    // Drop `s0`'s frames so `c0` doesn't ACK them; let `c1` receive `s1`'s chunk and queue its ACK.
    let c0_port = h.client.connection_info(c0).unwrap().local.port();
    h.to_client.borrow_mut().retain(|f| f.len() < 38 || u16::from_be_bytes([f[36], f[37]]) != c0_port);
    let now = h.tick(100);
    h.client.drive_step(now, BUDGET);
    assert_eq!(read_all_len(&mut h.client, c1).len(), chunk);
    assert!(!h.to_server.borrow().is_empty(), "c1 ACK for s1 must be queued");

    // Leave room for 2 chunks + s0's ledgers/entries, but less than an extra arena page.
    let page_cost = ntcp_buffer::ChunkArena::new().growth_bytes();
    assert!(page_cost >= 2_048, "unexpectedly small arena page cost: {page_cost}");
    let room_for_two_chunks = 2 * chunk + 3_500;
    leave_room(&mut h, room_for_two_chunks);
    assert!(!h.server.sync_conn_fast_state_to_cold_at(slot0, now).unwrap());
    assert!(hand_over_waits(&h, s0));
    let retry_at = h.server.fast_path.as_ref().unwrap().handoff_retry_at.unwrap();
    let room_before = h.server.endpoint.buffer_room();
    let tail_before = h.server.endpoint.tx_store().tail_remaining();
    let pressure_before = h.server.endpoint.memory_pressure();
    assert_eq!(room_before, room_for_two_chunks);
    assert_eq!(tail_before, 0);
    assert_eq!(h.server.endpoint.tx_store().arena().live(), 63);
    assert_eq!(h.server.fast_path.as_ref().unwrap().handoff_blocked_arena_free, 1);

    // Deliver `c1`'s ACK to `s1` before the 10 ms fallback timer: `s1` drops its last arena ref
    // while the device still holds the chunk, freeing a 2nd arena slot with room/tail/pressure
    // unchanged. `post_rx_retry` must immediately complete `s0`'s handoff in the same drive.
    let before_deadline = h.tick(100);
    assert!(before_deadline < retry_at);
    h.server.drive_step(before_deadline, BUDGET);
    assert_eq!(pressure_before, h.server.endpoint.memory_pressure());
    assert!(
        !hand_over_waits(&h, s0),
        "s0 must hand off once free arena slots rise 1 -> 2 (room_before={room_before} room_after={} held={} live={})",
        h.server.endpoint.buffer_room(),
        h.server.endpoint.tx_store().arena().held(),
        h.server.endpoint.tx_store().arena().live(),
    );
    assert_eq!(h.server.endpoint.tx_store().arena().held(), chunk);

    // Release device-held chunks before harness drop checks that all chunk bytes came back.
    h.server_stats.hold_chunks.set(false);
    let after = h.tick(1);
    h.server.drive_step(after, BUDGET);
    assert_eq!(h.server.endpoint.tx_store().arena().held(), 0);
}

/// A 11,200-byte copied ring handoff with 2,048-byte chunks and 100 bytes of open tail needs
/// 7 send entries (`1 + ceil(11,100 / 2,048)`, triggering 16-entry growth), whereas draining that
/// 100-byte tail (`100 -> 0`) needs only 6 send entries (8 entries, saving 448 B) while allocating
/// the same 6 chunks. Draining the tail via another connection leaves `buffer_room()`, `arena_free`,
/// and `memory_pressure()` unchanged, yet must immediately wake and complete the blocked handoff.
#[test]
fn a_refused_hand_over_retries_once_another_connection_drains_a_small_tx_chunk_tail() {
    let chunk = 2_048;
    let (mut h, pairs, _) = pairs_with_chunks(2, 8_090, chunk, |_| {}, |cfg| {
        cfg.tcp.max_buffer_bytes = 512 << 10;
    });
    let [(_, s0), (_, s1)] = pairs[..] else { unreachable!() };
    let slot0 = core_slot(&h, s0);
    let now = h.now;

    // Open one 2,048-byte chunk on `s1` leaving exactly 100 bytes of tail and 63 free arena slots.
    let primer = make_pattern(chunk - 100, 3, 5);
    assert_eq!(h.server.try_write(s1, &primer, WriteOptions::default()).unwrap().accepted, primer.len());
    h.server.push_step(s1, now);
    assert_eq!(h.server.endpoint.tx_store().tail_remaining(), 100);
    assert_eq!(h.server.endpoint.tx_store().arena().live(), 1);

    // Queue 11,200 B of copied fast-path flights on `s0` (8 x 1,400 B).
    let seg = make_pattern(1_400, 7, 11);
    for _ in 0..8 {
        assert_eq!(h.server.write_turn(s0, &seg, true, || now).unwrap().0, seg.len());
    }
    assert!(fast_ok(&h, s0));

    // 6 chunks (12,288 B) + 8-entry SendBuffer (448 B) + RACK/ledger growth fits at `tail = 0`,
    // while 16-entry growth (+448 B) at `tail = 100` pushes the cost above this room.
    leave_room(&mut h, 6 * chunk + 2_800);
    assert!(!h.server.sync_conn_fast_state_to_cold_at(slot0, now).unwrap());
    assert!(hand_over_waits(&h, s0));
    let retry_at = h.server.fast_path.as_ref().unwrap().handoff_retry_at.unwrap();
    let room_before = h.server.endpoint.buffer_room();
    let live_before = h.server.endpoint.tx_store().arena().live();
    let pressure_before = h.server.endpoint.memory_pressure();
    assert_eq!(h.server.endpoint.tx_store().tail_remaining(), 100);
    assert!(!h.server.work_pending());

    // Drain the 100-byte tail on `s1` in place (`tail_continues` -> zero new chunks, entries, or room change).
    assert_eq!(h.server.try_write(s1, &[0x55; 100], WriteOptions::default()).unwrap().accepted, 100);
    h.server.push_step(s1, now);
    assert_eq!(h.server.endpoint.tx_store().tail_remaining(), 0);
    assert_eq!(h.server.endpoint.buffer_room(), room_before);
    assert_eq!(h.server.endpoint.tx_store().arena().live(), live_before);
    assert_eq!(h.server.endpoint.memory_pressure(), pressure_before);

    // Before the 10 ms fallback timer, draining the tail must make `s0` runnable and complete handoff.
    let before_deadline = h.tick(100);
    assert!(before_deadline < retry_at);
    assert!(h.server.work_pending(), "draining tx_pool tail 100 -> 0 must make blocked handoff runnable");
    h.server.drive_step(before_deadline, BUDGET);
    assert!(!hand_over_waits(&h, s0), "s0 must hand off once 100 -> 0 tail drain cuts entries 7 -> 6");
}

/// Multi-waiter tail return (`0 -> 100 -> 0`): waiter A (`s0`) refuses at `tail = 0`, another
/// connection opens `tail = 100` where waiter B (`s1`) refuses (7 entries vs 6 at `tail = 0`),
/// and then the tail drains `100 -> 0` without changing `buffer_room()`, `arena_free`, or
/// `memory_pressure()`. A single-value `Option<usize>` (`get_or_insert`) keeps `Some(0)` and
/// misses waiter B's wake; `BlockedTail::Multiple` must wake immediately, complete `s1`, and
/// collapse the remaining waiter `s0` back to `BlockedTail::One(0)` with zero spinning.
#[test]
fn a_refused_hand_over_retries_when_tail_returns_to_an_earlier_waiters_value() {
    let chunk = 2_048;
    let (mut h, pairs, _) = pairs_with_chunks(3, 8_091, chunk, |_| {}, |cfg| {
        cfg.tcp.max_buffer_bytes = 512 << 10;
    });
    let [(_, s0), (_, s1), (_, s2)] = pairs[..] else { unreachable!() };
    let (slot0, slot1) = (core_slot(&h, s0), core_slot(&h, s1));
    let now = h.now;
    let tries = |h: &FastPathHarness| h.server.fast_path.as_ref().unwrap().handoff_tries;

    // Queue 22,400 B on `s0` (waiter A: needs 11 chunks, stays blocked throughout) and 11,200 B
    // on `s1` (waiter B: needs 7 entries at `tail = 100`, 6 entries at `tail = 0`).
    let seg = make_pattern(1_400, 7, 13);
    for _ in 0..16 {
        assert_eq!(h.server.write_turn(s0, &seg, true, || now).unwrap().0, seg.len());
    }
    for _ in 0..8 {
        assert_eq!(h.server.write_turn(s1, &seg, true, || now).unwrap().0, seg.len());
    }
    assert!(fast_ok(&h, s0) && fast_ok(&h, s1));

    // Drain any handshake tail on `s2` so `s0` (waiter A) refuses at `tail = 0`.
    let initial_tail = h.server.endpoint.tx_store().tail_remaining();
    if initial_tail != 0 {
        let pad = make_pattern(initial_tail, 1, 2);
        assert_eq!(h.server.try_write(s2, &pad, WriteOptions::default()).unwrap().accepted, initial_tail);
        h.server.push_step(s2, now);
    }
    assert_eq!(h.server.endpoint.tx_store().tail_remaining(), 0);

    // Waiter A (`s0`) refuses at `tail = 0` with `target_room` (fits `s1` at `tail = 0`, not `s0`).
    let target_room = 6 * chunk + 2_800;
    leave_room(&mut h, target_room);
    assert!(!h.server.sync_conn_fast_state_to_cold_at(slot0, now).unwrap());
    assert!(hand_over_waits(&h, s0));

    // `s2` opens a 2,048-byte chunk leaving `tail = 100`, then tighten room back to `target_room`
    // (`== handoff_blocked_room`) so `s1` (waiter B) refuses at `tail = 100`.
    leave_room(&mut h, target_room + chunk + 1_024);
    let primer = make_pattern(chunk - 100, 3, 5);
    assert_eq!(h.server.try_write(s2, &primer, WriteOptions::default()).unwrap().accepted, primer.len());
    h.server.push_step(s2, now);
    assert_eq!(h.server.endpoint.tx_store().tail_remaining(), 100);
    leave_room(&mut h, target_room);
    assert!(!h.server.sync_conn_fast_state_to_cold_at(slot1, now).unwrap());
    assert!(hand_over_waits(&h, s1));

    let retry_at = h.server.fast_path.as_ref().unwrap().handoff_retry_at.unwrap();
    let room_before = h.server.endpoint.buffer_room();
    let live_before = h.server.endpoint.tx_store().arena().live();
    let pressure_before = h.server.endpoint.memory_pressure();

    // `s2` drains the 100-byte tail in place (`100 -> 0`): room, arena_free, and pressure stay
    // unchanged, and tail returns to waiter A's value (0) while differing from waiter B's (100).
    assert_eq!(h.server.try_write(s2, &[0x55; 100], WriteOptions::default()).unwrap().accepted, 100);
    h.server.push_step(s2, now);
    assert_eq!(h.server.endpoint.tx_store().tail_remaining(), 0);
    assert_eq!(h.server.endpoint.buffer_room(), room_before);
    assert_eq!(h.server.endpoint.tx_store().arena().live(), live_before);
    assert_eq!(h.server.endpoint.memory_pressure(), pressure_before);

    // Before the 10 ms fallback timer, waiter B (`s1`) must wake and hand off immediately,
    // while waiter A (`s0`) remains parked at `tail = 0` with zero further spinning.
    let before_deadline = h.tick(100);
    assert!(before_deadline < retry_at);
    assert!(
        h.server.handoff_retry_ready(h.server.fast_path.as_ref().unwrap()),
        "tail return 0 -> 100 -> 0 must mark handoff_retry_ready for waiter B refused at 100"
    );
    assert!(h.server.work_pending());
    h.server.drive_step(before_deadline, BUDGET);
    assert!(!hand_over_waits(&h, s1), "waiter B (s1) must hand off once tail drains 100 -> 0");
    assert!(hand_over_waits(&h, s0), "waiter A (s0) stays parked");

    let tries_after = tries(&h);
    let next = h.tick(100);
    assert!(next < h.server.fast_path.as_ref().unwrap().handoff_retry_at.unwrap());
    assert!(
        !h.server.handoff_retry_ready(h.server.fast_path.as_ref().unwrap()),
        "remaining waiter A must collapse to One(0) and not spin"
    );
    assert_eq!(
        h.server.fast_path.as_ref().unwrap().handoff_blocked_tail,
        crate::fast_path::BlockedTail::One(h.server.endpoint.tx_store().tail_remaining()),
    );
    h.server.drive_step(next, BUDGET);
    assert_eq!(tries(&h), tries_after);
}

/// When another connection lets go of the last octets in the open TX chunk, nothing changes that a refused
/// hand-over waits for: the idle chunk still counts as in use, and its tail is as long as before. But it is the
/// room that is missing. So the drive that leaves the chunk idle must hand over, before the 10 ms fallback timer
/// and with no memory from elsewhere.
#[test]
fn a_refused_hand_over_takes_the_room_of_a_tx_chunk_whose_last_octets_go_out() {
    another_connection_leaves_the_tx_chunk_idle(8_092, false, 8_192, true);
}

/// The same where the octets stay in the chunk until their ACK, and without memory pressure.
#[test]
fn a_refused_hand_over_takes_the_room_of_a_tx_chunk_whose_last_octets_are_acknowledged() {
    another_connection_leaves_the_tx_chunk_idle(8_093, true, 0, true);
}

/// If even that chunk is too little, the hand-over is tried once more and then waits again.
#[test]
fn a_refused_hand_over_does_not_spin_on_an_idle_tx_chunk_that_is_too_little() {
    another_connection_leaves_the_tx_chunk_idle(8_094, false, 0, false);
}

fn another_connection_leaves_the_tx_chunk_idle(port: u16, aggregates: bool, room: usize, fits: bool) {
    let high = 512 << 10;
    let (mut h, pairs) = if aggregates {
        let (h, pairs, _) = pairs_with_chunks(2, port, 16_384, |_| {}, |cfg| {
            (cfg.tcp.max_buffer_bytes, cfg.tcp.buffer_pressure_bytes) = (high, Some(high));
        });
        (h, pairs)
    } else {
        pairs(2, port, |_| {}, |cfg| cfg.tcp.max_buffer_bytes = high)
    };
    let [(c0, s0), (c1, s1)] = pairs[..] else { unreachable!() };
    let (slot0, slot1, c1_port) = (core_slot(&h, s0), core_slot(&h, s1), client_port(&h, c1));
    // What `s0` has fills its chunks. The open one is `s1`'s alone.
    let chunk = h.server.endpoint.tx_store().chunk_size();
    let data = make_pattern(65_536, 7, 3);
    send(&mut h, s0, &data);
    assert_eq!(h.server.endpoint.tx_store().tail_remaining(), 0);
    send(&mut h, s1, &data[..chunk - 100]);
    assert!(unsent(&h, s0) != 0 && fast_ok(&h, s1));
    leave_room(&mut h, room);
    assert_eq!(h.server.endpoint.memory_pressure(), !aggregates);
    let now = h.now;
    assert!(!h.server.sync_conn_fast_state_to_cold_at(slot0, now).unwrap());
    // The next drive looks after what the stack has parked.
    h.server.drive_step(now, BUDGET);
    let retry_at = h.server.fast_path.as_ref().unwrap().handoff_retry_at.unwrap();

    // Only `c1` acknowledges, until `s1` has nothing left in the chunk.
    let in_chunk = |h: &FastPathHarness| unsent(h, s1) + h.server.fast_path.as_ref().unwrap().chunk_retx.conn_bytes(slot1);
    while in_chunk(&h) != 0 {
        assert!(hand_over_waits(&h, s0) && !h.server.work_pending());
        assert_eq!((h.server.endpoint.buffer_room(), h.server.endpoint.tx_store().tail_remaining()), (room, 100));
        h.to_client.borrow_mut().retain(|f| u16::from_be_bytes([f[36], f[37]]) == c1_port);
        let now = h.tick(100);
        h.client.drive_step(now, BUDGET);
        read_all_len(&mut h.client, c1);
        h.server.drive_step(now, BUDGET);
    }
    assert!(h.now < retry_at);
    assert_eq!(hand_over_waits(&h, s0), !fits, "the idle chunk is not handed on, room for {}", h.server.endpoint.buffer_room());
    if !fits {
        assert_eq!(h.server.endpoint.buffer_room(), room + chunk);
        let before = tries(&h);
        for _ in 0..3 {
            assert!(!h.server.work_pending());
            let now = h.tick(100);
            h.server.drive_step(now, BUDGET);
        }
        assert!(h.now < retry_at && tries(&h) == before);
    }

    // What went to `c0` is lost. All of it still arrives.
    h.server.endpoint.set_embedding_charge(0);
    let mut got = Vec::new();
    for _ in 0..1_000 {
        let now = h.tick(5_000);
        h.client.drive_step(now, BUDGET);
        got.extend(read_all_len(&mut h.client, c0));
        h.server.drive_step(now, BUDGET);
        if got.len() == data.len() { break; }
    }
    assert!(got == data, "{} arrived", got.len());
}

/// When `fast_path_inject_unsent` (`SendWriteKind::Copy`) takes only the prefix of a pending TX
/// slot that fits in the open `tx_pool` tail (because `buffer_room() < chunk_size`), spilling the
/// remaining suffix into an exact-sized heap chunk makes it immediately injectable via
/// `drain_unsent_tx_to_cold` (`SendWriteKind::Shared`). The handoff must complete in the same call
/// instead of stranding in `handoff_pending` with `handoff_retry_ready == false` until the 10 ms
/// fallback timer.
#[test]
fn pending_tx_cold_spill_drains_immediately_after_short_copy() {
    let mut h = FastPathHarness::builder()
        .connect(false)
        .port(8_247)
        .server_chunks(8_192, 4)
        .build_with(
            |cfg| (cfg.tcp.connection.adaptive_ack, cfg.tcp.connection.delayed_ack_us) = (false, 0),
            |cfg| {
                cfg.tcp.autocorking = false;
                cfg.tcp.connection.send_capacity = 16_384;
                cfg.tcp.connection.send_capacity_min = 4_096;
                (cfg.tcp.connection.adaptive_ack, cfg.tcp.connection.delayed_ack_us) = (false, 0);
            },
        );
    (h.c, h.s) = h.connect_extra();
    let (s, slot, core) = (h.s, h.server_core_slot(), h.server_core());
    assert_eq!(h.server.endpoint.write(core, b"p").unwrap(), 1);
    let now = h.now;
    h.server.push_step(s, now);
    let now = h.tick(1_000);
    h.client.drive_step(now, BUDGET);
    assert_eq!(h.read_client_str(), b"p");
    h.step(250_000);
    h.graduate_adaptive_ack();
    h.client.set_nodelay(h.c, true).unwrap();
    h.server.set_nodelay(s, true).unwrap();
    h.to_client.borrow_mut().clear();

    let data = make_pattern(1_500 + 900, 7, 3);
    let (flight, pending) = data.split_at(1_500);
    let now = h.now;
    for part in flight.chunks(750) {
        assert_eq!(h.server.write_turn(s, part, true, || now).unwrap().0, part.len());
    }
    assert_eq!(h.server.try_write(s, pending, WriteOptions::default()).unwrap().accepted, pending.len());
    assert!(h.server.fast_path.as_ref().unwrap().conn_has_pending_tx(slot));
    assert_eq!(unsent(&h, s), 0);

    // Leave `1_500 + 775` bytes in the open 8 KiB chunk so syncing `flight` leaves 775 bytes in
    // the tail: `fast_path_inject_unsent` copies 775 of the 900 pending bytes (`tail -> 0`) and
    // cannot allocate a new 8 KiB chunk (`room < 8_192`), leaving 125 bytes to spill into an
    // exact-sized heap chunk that `drain_unsent_tx_to_cold` can immediately inject.
    assert!(h.server.endpoint.fast_path_open_tx_tail::<()>(|| unreachable!()).is_ok());
    let pad_len = 8_192 - (flight.len() + 775);
    let mut store = h.server.endpoint.tx_store_mut();
    let (pad, _) = store.append_to_tail_and_dup(&vec![0u8; pad_len]);
    store.release_drop(pad);
    assert_eq!(h.server.endpoint.tx_store().tail_remaining(), flight.len() + 775);

    leave_room(&mut h, 5_000);
    assert!(h.server.endpoint.buffer_room() < 8_192);

    assert!(
        h.server.sync_conn_fast_state_to_cold_at(slot, now).unwrap(),
        "spilled pending_tx suffix must drain immediately instead of stranding in handoff_pending"
    );
    assert_eq!(h.server.endpoint.tx_store().tail_remaining(), 0);
    assert!(!hand_over_waits(&h, s));
    assert_eq!(unsent(&h, s), 0);
    assert_eq!(h.server.fast_path.as_ref().unwrap().handoff_retry_at, None);

    h.server.endpoint.set_embedding_charge(0);
    let mut got = Vec::new();
    for _ in 0..40 {
        h.step(1_000);
        got.extend(h.read_client_str());
        if got.len() >= data.len() { break; }
    }
    assert_eq!(got, data);
}

/// The members of a group share one budget, so memory that another one gives back is a reason as well.
#[test]
fn a_refused_hand_over_goes_through_once_another_member_gives_memory_back() {
    let limits = group_beside_stores(SharedFlowLimits { memory_batch_bytes: 1, ..SharedFlowLimits::new(2, 64, 2_048, 64, summed_memory(2, &ntcp::EndpointConfig { max_buffer_bytes: FULL, ..Default::default() })) });
    let flows = SharedFlows::new(FlowOwnership::ByAddress, limits).unwrap();
    let mut h = FastPathHarness::builder().connect(false).port(8_068).server_flows(Some(flows.clone())).build_with(
        |cfg| (cfg.tcp.connection.adaptive_ack, cfg.tcp.connection.delayed_ack_us) = (false, 0),
        |cfg| (cfg.tcp.max_buffer_bytes, cfg.tcp.connection.send_capacity) = (FULL, 262_144),
    );
    let pairs = h.connect_n(1, true);
    let s = pairs[0].1;
    let io = TestIo::new(&Queue::default(), &Queue::default(), TestIoStats::new());
    let config = NetworkConfig { local_address: [10, 99, 0, 3].into(), ..h.server.config.clone() };
    let mut other = Network::with_shared_flows(config, io, [5; 32], 0, None, &flows, 1).unwrap();

    send(&mut h, s, &make_pattern(60_000, 7, 3));
    other.endpoint.set_embedding_charge(2 * FULL);
    assert!(matches!(h.server.endpoint.set_nagle(h.server_core(), false), Err(EndpointError::FastPathPending)));
    let now = h.tick(100);
    let report = h.server.drive(now, BUDGET).unwrap();
    h.server.assert_charge_balanced();
    assert!(hand_over_waits(&h, s) && h.server.next_deadline() > Some(now));
    assert!(!report.more_work && !h.server.work_pending());
    // The other member can run between the drive deciding there is no more work and checking that decision.
    // Replay that order exactly, without relying on thread timing.
    other.endpoint.set_embedding_charge(0);
    other.drive_step(now, BUDGET);
    assert_eq!(h.server.next_deadline(), Some(now));
    assert!(h.server.work_pending() && h.server.timer_deadline() != Some(now));
    #[cfg(debug_assertions)]
    h.server.check_idle_report();
    h.server.drive_step(now, BUDGET);
    assert!(!hand_over_waits(&h, s));
}

/// Once the last octet that was kept on the fast path is acknowledged, the stack needs no room for the connection. The
/// drive that takes this ACK hands it over, and a writer goes on at once. Otherwise each sender would pause for up to
/// 10 ms for every send buffer. Under pressure a request to the stack parks the connection first; without it, only the
/// hand-over does.
#[test]
fn a_refused_hand_over_goes_through_with_the_last_ack() {
    for (i, len) in (20_000..100_000).step_by(10_000).enumerate() {
        for pressure in [false, true] {
            let case = format!("{len}, pressure {pressure}");
            let data = make_pattern(len, 7, 3);
            let (mut h, pairs) = senders_without_memory(1, &data, 8_070 + 2 * i as u16 + u16::from(pressure), false, |cfg| {
                if pressure { cfg.tcp.buffer_low_bytes = Some(1); } else { cfg.tcp.buffer_pressure_bytes = Some(FULL); }
            });
            fill_tail(&mut h);
            if pressure {
                assert!(matches!(h.server.endpoint.set_nagle(h.server_core(), false), Err(EndpointError::FastPathPending)));
            } else {
                leave_room(&mut h, 1_024);
            }
            let s = h.s;
            while h.server.try_write(s, b"x", WriteOptions::default()).is_ok() {}
            drain_all_events(&mut h.server);
            arrive_without_memory(&mut h, &pairs, &data, vec![], 200);
            assert_eq!(h.server.endpoint.memory_pressure(), pressure, "{case}");
            assert!(!hand_over_waits(&h, s) && !news(&h), "{case}");
            assert!(drain_all_events(&mut h.server).contains(&Event::Writable(s)), "{case}");
        }
    }
}

/// A request to the stack parks a connection kept on the fast path for lack of room after it sends something.
/// What is in flight then may fit where the rest didn't, so it is tried at once, but only once. Otherwise it would
/// stand still until its ACK, with most of its cwnd unused.
#[test]
fn a_refused_hand_over_is_tried_again_once_the_stack_parks_it() {
    // Leave space for one ring flight in the open chunk. Only the larger budget covers
    // its lists, and neither covers the first unsent range before that flight leaves.
    let data = make_pattern(120_000, 7, 3);
    for (port, room, fits) in [(8_066, 1_024, false), (8_067, 4_096, true)] {
        let (mut h, pairs) = senders_without_memory(1, &data, port, false, |_| {});
        let (slot, silent) = (core_slot(&h, h.s), WorkBudget { transmit: 0, ..BUDGET });
        assert!(matches!(h.server.endpoint.set_nagle(h.server_core(), false), Err(EndpointError::FastPathPending)));
        // All that was in flight is acknowledged, and nothing leaves yet.
        while !h.server.endpoint.fast_path_stays_with_unsent(slot) {
            let now = h.tick(100);
            h.client.drive_step(now, BUDGET);
            h.server.drive_step(now, silent);
        }
        leave_room(&mut h, room);
        let now = h.tick(100);
        h.server.drive_step(now, silent);
        assert!(h.server.endpoint.memory_pressure() && h.server.endpoint.fast_path_stays_with_unsent(slot));

        assert!(h.to_client.borrow().is_empty());
        h.server.drive_step(now, WorkBudget { transmit: 1, ..BUDGET });
        assert_eq!(h.to_client.borrow().len(), 1);
        assert_eq!(h.server.endpoint.buffer_room(), room);
        let queued = unsent(&h, h.s);
        assert!(matches!(h.server.endpoint.set_nagle(h.server_core(), false), Err(EndpointError::FastPathPending)));
        assert!(h.server.endpoint.fast_path_slot_sync_pending(slot));
        let before = tries(&h);
        for _ in 0..5 { h.server.drive_step(now, BUDGET); }
        assert_eq!((tries(&h) - before, h.to_client.borrow().len() > 1), (1, fits), "{room}");
        assert_eq!(h.server.endpoint.fast_path_slot_sync_pending(slot), !fits);
        let left = unsent(&h, h.s);
        assert!((1..=queued).contains(&left), "{room}: {left} of {queued}");
        assert_eq!(left < queued, fits, "{room}");
        finish(&mut h, &pairs, &data, vec![]);
    }
}

/// The octets of a short write find no memory anywhere: neither cwnd nor the budget has room for them, and the heap
/// refuses. A round of tries goes on past their connection, and the next one comes 10 ms later.
#[test]
fn a_round_goes_on_past_octets_in_a_slot_that_find_no_memory() {
    let data = make_pattern(20_000, 7, 3);
    let (mut h, pairs) = pairs(2, 8_086, |_| {}, |cfg| {
        (cfg.tcp.max_buffer_bytes, cfg.tcp.buffer_pressure_bytes) = (FULL, Some(FULL));
    });
    let (first, second) = (pairs[0].1, pairs[1].1);
    // Round trips of 20 ms, so that no probe comes due before.
    for _ in 0..10 {
        for s in [first, second] { send(&mut h, s, b"x"); }
        let now = h.tick(20_000);
        h.client.drive_step(now, BUDGET);
        h.server.drive_step(now, BUDGET);
    }
    let now = h.now;
    for s in [first, second] {
        let limits = h.server.endpoint.fast_path_tx_limits(core_slot(&h, s), now).unwrap();
        for segment in data[..limits.cwnd as usize].chunks(limits.mss.into()) {
            h.server.write_turn(s, segment, true, || now).unwrap();
        }
    }
    leave_room_for_blocks(&mut h, 1_700);

    // The second of two short writes pushes the first. The heap has a block for the younger octets, not for the older.
    let receipt = h.server.try_write(first, &data[..1_000], WriteOptions::default()).unwrap();
    assert_eq!(receipt.accepted, 1_000);
    let refused = refuse::during(|size| size == 1_000, || {
        assert_eq!(h.server.write_turn(first, &data[..700], true, || now).unwrap().0, 700);
    });
    let core = h.server.connections[second.slot()].value.as_ref().unwrap().core;
    assert!(!h.server.sync_fast_path_conn_to_cold(core));
    assert_eq!((refused, waiting(&h, &pairs)), (1, 2));
    assert_eq!(h.server.fast_path_pending_tx_bytes(first, core_slot(&h, first)), 1_700);

    let (now, before) = (h.tick(10_000), tries(&h));
    let refused = refuse::during(|size| size == 1_700, || {
        assert_eq!(h.server.retry_pending_fast_path_handoffs(now, false).unwrap(), 0);
    });
    assert_eq!((refused, tries(&h) - before, waiting(&h, &pairs)), (1, 2, 2));
    let due = h.server.next_deadline().unwrap();
    assert_eq!(due - now, us_to_ticks(&h.server, 10_000));
    h.server.endpoint.set_embedding_charge(0);
    h.server.drive_step(due, BUDGET);
    assert_eq!((waiting(&h, &pairs), h.server.fast_path.as_ref().unwrap().handoff_retry_at), (0, None));
}

/// The very first hand-over can be refused while nobody else waits, and the heap has no block for what the connection has
/// in a slot. It is tried again after 10 ms, like any other. That is so if the stack refuses the flights, and if it takes
/// them and only a part of the rest.
#[test]
fn a_refused_hand_over_has_a_deadline_without_memory_for_a_slot() {
    // The ring flight fits in the tail. The larger budget also covers the lists for
    // part of the queue. Both leave room for the heap to be asked for the slot.
    const CHUNK: usize = 16_384;
    let end = 3 * CHUNK;
    let data = make_pattern(end + 1_000, 7, 3);
    for (port, room, parked) in [(8_088, 1_024, true), (8_089, 4_096, false)] {
        let (mut h, pairs, _) = pairs_with_chunks(1, port, CHUNK, |_| {}, full_budget);
        let (c, s, slot) = (h.c, h.s, core_slot(&h, h.s));
        // Round trips of 20 ms, so that no probe comes due before.
        for _ in 0..10 {
            send(&mut h, s, b"x");
            let now = h.tick(20_000);
            h.client.drive_step(now, BUDGET);
            h.server.drive_step(now, BUDGET);
        }
        assert_eq!(read_all_len(&mut h.client, c), b"xxxxxxxxxx");
        // One segment is in flight, more is written, and the octets of a short write wait behind that.
        send(&mut h, s, &data[..1_000]);
        h.server.write_whole(s, &data[1_000..end], WriteOptions::default());
        leave_room(&mut h, room);
        let (now, fast_path) = (h.now, h.server.fast_path.as_deref_mut().unwrap());
        assert!(fast_path.conn_has_unsent_tx(slot));
        fast_path.try_alloc_and_store_pending_tx(s, slot, &data[end..], 1_000, now).unwrap();

        let refused = refuse::during(|size| size == 1_000, || {
            assert!(!h.server.sync_conn_fast_state_to_cold_at(slot, now).unwrap());
        });
        assert_eq!((refused, waiting(&h, &pairs), slots(&h)), (1, 1, (1, 0)), "{room}");
        let left = unsent(&h, s);
        assert_eq!(h.server.endpoint.fast_path_slot_sync_pending(slot), parked, "{room}");
        assert!((1..=end - 1_000).contains(&left), "{room}: {left} left");
        assert_eq!(left == end - 1_000, parked, "{room}");
        assert_eq!(h.server.fast_path_pending_tx_bytes(s, slot), left + 1_000);
        let retry_at = Some(now + us_to_ticks(&h.server, 10_000));
        assert_eq!(h.server.fast_path.as_ref().unwrap().handoff_retry_at, retry_at, "{room}");
        assert!(h.server.next_deadline() <= retry_at && (!parked || h.server.next_deadline() == retry_at), "{room}");
        h.server.endpoint.set_embedding_charge(0);
        finish(&mut h, &pairs, &data, vec![Vec::new()]);
    }
}

#[test]
fn a_sub_mss_window_gets_a_prefix_when_the_first_span_does_not_fit() {
    const CHUNK: usize = 64 * 1024;
    let (mut h, pairs, pool) = pairs_with_chunks(1, 8_218, CHUNK, |cfg| {
        (cfg.tcp.connection.receive_capacity, cfg.tcp.connection.receive_capacity_max) = (2_304, 0);
    }, full_budget);
    let s = h.s;
    let limits = h.server.endpoint.fast_path_tx_limits(h.server_core_slot(), h.now).unwrap();
    let lead = limits.snd_wnd as usize - 1_000;
    let data: Vec<_> = (0..).flat_map(u32::to_le_bytes).take(lead + CHUNK).collect();
    send(&mut h, s, &data[..lead]);
    let write = h.server.try_write(s, &data[lead..], WriteOptions::default()).unwrap();
    assert_eq!(write.accepted, CHUNK);
    assert_eq!(native_tx_queues(&h), (1, 0, CHUNK));

    // The ACK clears the only flight and leaves too little window for a full segment.
    let now = h.tick(100);
    h.client.drive_step(now, BUDGET);
    let window = {
        let frames = h.to_server.borrow();
        let frame = ntcp_ethernet::parse_ethernet(&frames[0]).unwrap();
        let tcp = ntcp_ip::PlainTcp::parse_header_only(frame.payload).unwrap();
        let ack = ntcp::wire::parse(tcp.ip(), tcp.payload()).unwrap();
        usize::from(ack.header.window) << h.server.transport_info(s).unwrap().send_window_scale
    };
    assert!(window > 0 && window < usize::from(limits.mss) && window < limits.max_snd_wnd as usize / 2);
    leave_room(&mut h, 4_096);
    let limit = h.server.buffer_memory().high - h.server.buffer_reserve_bytes();
    h.server.drive_step(now, BUDGET);
    assert_eq!(acknowledged(&h, s), write.range.start);
    assert!(h.server.stack_counters().buffer_bytes <= limit);

    // Allow a handoff retry, the sender's SWS override and the ACK, without a read or more room.
    for delay in [10_000, 500_000, 100] {
        h.step(delay);
        assert!(h.server.stack_counters().buffer_bytes <= limit);
    }
    let progress = h.server.send_progress(s).unwrap();
    let acked = (progress.acknowledged - write.range.start) as usize;
    assert!((1..=window).contains(&acked), "{acked} bytes acknowledged with {window} bytes of window");
    assert_eq!(progress.queued_end, write.range.end);
    assert_eq!(h.server.transport_info(s).unwrap().notsent_bytes, CHUNK - acked);

    h.server.endpoint.set_embedding_charge(0);
    finish(&mut h, &pairs, &data, vec![]);
    assert_eq!(acknowledged(&h, s), write.range.end);
    assert_eq!((unsent(&h, s), pool.live(), h.server.endpoint.tx_store().arena().chunk_bytes()), (0, 0, 0));
}

/// Pressure cuts the send buffer to the flights and a prefix of the first unsent range.
/// Even when memory is plentiful again, the suffix waits for ACKs to make send space.
#[test]
fn a_refused_hand_over_goes_through_as_the_send_buffer_empties() {
    let data = make_pattern(196_608, 7, 3);
    let server = |cfg: &mut NetworkConfig| {
        (cfg.tcp.max_buffer_bytes, cfg.tcp.connection.send_capacity_max) = (2 * FULL, 4 << 20);
        (cfg.tcp.buffer_low_bytes, cfg.tcp.buffer_pressure_bytes) = (Some(FULL + 65_536), Some(FULL + 80_000));
    };
    let (mut h, pairs, pool) = pairs_with_chunks(1, 8_065, 65_536, |_| {}, server);
    let (s, core, slot) = (h.s, h.server_core(), core_slot(&h, h.s));
    let initial = acknowledged(&h, s);
    send(&mut h, s, &data);
    let queued = unsent(&h, s);
    let flight = data.len() - queued;
    assert!(flight > 0 && flight < pool.chunk_size);
    // Leave a page for the ten segments' records, well inside the pressure region.
    leave_room(&mut h, 4_096);
    let allocs = pool.allocs.load(Ordering::Acquire);
    let through = h.server.sync_fast_path_conn_to_cold(core);
    let left = unsent(&h, s);
    let info = h.server.endpoint.transport_info(core).unwrap();
    assert!(!through && h.server.endpoint.memory_pressure());
    assert_eq!(h.server.endpoint.send_capacity(core).unwrap(), data.len() - left);
    assert_eq!(pool.allocs.load(Ordering::Acquire), allocs);
    assert!(left < queued && data.len() - left < pool.chunk_size);
    assert_eq!((info.state, info.send_used, info.notsent_bytes), (ntcp::State::Established, data.len() - left, queued - left));
    assert!(matches!(h.server.try_write(s, b"x", WriteOptions::default()), Err(Error::WouldBlock(BlockReason::SendBuffer))));
    h.server.endpoint.set_embedding_charge(0);
    let now = h.tick(100);
    h.server.drive_step(now, BUDGET);
    assert!(unsent(&h, s) == left && hand_over_waits(&h, s) && !h.server.fast_path_state_unsynced(slot));
    assert!(h.server.endpoint.buffer_room() > left && !h.server.endpoint.memory_pressure());

    // The first ACKs free octets, but not the chunk that they lie in.
    let (start, chunks) = (h.now, h.server.endpoint.buffer_bytes());
    let now = h.tick(100);
    h.client.drive_step(now, BUDGET);
    h.server.drive_step(now, BUDGET);
    assert_eq!(acknowledged(&h, s) - initial, flight as u64);
    assert_eq!(unsent(&h, s), left - flight);
    assert!(h.server.endpoint.buffer_bytes() >= chunks);
    finish(&mut h, &pairs, &data, vec![]);
    assert_eq!(acknowledged(&h, s) - initial, data.len() as u64);
    assert_eq!((unsent(&h, s), hand_over_waits(&h, s), pool.live()), (0, false, 0));
    assert!(h.now - start < us_to_ticks(&h.server, 5_000) && !news(&h), "{} of 10 ms", h.now - start);
}

#[test]
fn a_timed_out_partial_hand_over_releases_its_wait() {
    let data = make_pattern(196_608, 7, 3);
    for n in [1, 2] {
        let limits = group_beside_stores(SharedFlowLimits { memory_batch_bytes: 1, ..SharedFlowLimits::new(2, 64, 2_048, 64,
            ntcp::BufferMemory { low: 6 * FULL, pressure: 7 * FULL, high: 8 * FULL }) });
        let flows = SharedFlows::new(FlowOwnership::ByAddress, limits).unwrap();
        let mut h = FastPathHarness::builder().connect(false).port(8_168).server_flows(Some(flows.clone()))
            .server_tso(Some(default_bulk_tso_caps(true))).server_chunks(65_536, 4_096).build_with(
                |cfg| (cfg.tcp.connection.adaptive_ack, cfg.tcp.connection.delayed_ack_us) = (false, 0),
                |cfg| {
                    cfg.tcp.max_buffer_bytes = 2 * FULL;
                    cfg.tcp.connection.send_capacity = 262_144;
                    cfg.tcp.connection.send_capacity_max = 4 << 20;
                },
            );
        let pairs = h.connect_n(n, true);
        let first = pairs[0].1;
        let slot = core_slot(&h, first);
        let io = TestIo::new(&Queue::default(), &Queue::default(), TestIoStats::new());
        let config = NetworkConfig { local_address: [10, 99, 0, 3].into(), ..h.server.config.clone() };
        let _other = Network::with_shared_flows(config, io, [5; 32], 0, None, &flows, 1).unwrap();
        let memory = flows.buffer_memory();
        for &(_, s) in &pairs { send(&mut h, s, &data); }

        // Leave a page per connection for the flights. Under pressure only a prefix follows them.
        let common = memory.buffer_memory().high - memory.buffer_bytes();
        let held = memory.take_packet(common - n * 4_096).unwrap();
        for &(_, s) in &pairs {
            let core = h.server.connections[s.slot()].value.as_ref().unwrap().core;
            let queued = unsent(&h, s);
            assert!(!h.server.sync_fast_path_conn_to_cold(core));
            let left = unsent(&h, s);
            assert!(0 < left && left < queued && queued < data.len());
            assert!(hand_over_waits(&h, s) && !h.server.fast_path_state_unsynced(core.index() as u32));
            if s == first { h.server.endpoint.set_user_timeout(core, 5_000).unwrap(); }
        }
        assert!(memory.memory_pressure());
        memory.return_packet(held);
        let now = h.tick(100);
        h.server.drive_step(now, BUDGET);
        assert!(!memory.memory_pressure());
        h.server.close(first).unwrap();
        assert_eq!(waiting(&h, &pairs), n);
        assert!(memory.handoff_waiting(0));

        // Take the room back so the timeout frees less than would trigger a retry. Neither client answers.
        let held = memory.take_packet(memory.buffer_memory().high - memory.buffer_bytes()).unwrap();
        h.to_client.borrow_mut().clear();
        let fp = h.server.fast_path.as_ref().unwrap();
        let (retry_at, room) = (fp.handoff_retry_at.unwrap(), fp.handoff_blocked_room);
        assert_ne!(room, usize::MAX);
        let before = tries(&h);
        let mut closed = 0;
        while h.server.connections[first.slot()].value.is_some() {
            let now = h.tick(1_000);
            assert!(now < retry_at);
            h.server.drive_step(now, BUDGET);
            for event in drain_all_events(&mut h.server) {
                if let Event::Closed { connection, reason } = event {
                    assert_eq!((connection, reason), (first, Some(CloseReason::TimedOut)));
                    closed += 1;
                }
            }
        }
        assert_eq!(closed, 1);
        assert_eq!(tries(&h), before);
        assert!(!h.server.is_fast_path_handoff_pending(slot));
        if let Some(&(_, other)) = pairs.get(1) {
            assert_eq!(h.server.connection_info(other).unwrap().state, State::Established);
            assert!(hand_over_waits(&h, other) && memory.handoff_waiting(0));
            let fp = h.server.fast_path.as_ref().unwrap();
            assert_eq!((fp.handoff_retry_at, fp.handoff_blocked_room), (Some(retry_at), room));
            h.server.abort(other).unwrap();
        }
        let fp = h.server.fast_path.as_ref().unwrap();
        assert!(fp.handoff.is_empty());
        assert!(!memory.handoff_waiting(0));
        assert_eq!((fp.handoff_retry_at, fp.handoff_blocked_room), (None, usize::MAX));
        memory.return_packet(held);
    }
}

/// To hand a connection over takes a copy of each flight that lies in several chunks. While the budget has no room for
/// them, none is made: neither for an ACK of its peer nor for a try after 10 ms.
#[test]
fn a_refused_hand_over_copies_nothing() {
    for (alone, port) in [(false, 8_069), (true, 9_069)] { refused_hand_over_copies_nothing(alone, port); }
}

fn refused_hand_over_copies_nothing(alone: bool, port: u16) {
    let data = make_pattern(100_000, 7, 3);
    let (mut h, pairs, _) = pairs_with_chunks(1, port, 4_096, |_| {}, |cfg| cfg.tcp.max_buffer_bytes = FULL);
    let (c, s) = pairs[0];
    send(&mut h, s, &data);
    let (mut other, mut filled) = ((!alone).then(|| h.fill_for_good()), 0);
    if alone { h.fill_again(&mut filled); }
    assert!(matches!(h.server.endpoint.set_nagle(h.server_core(), false), Err(EndpointError::FastPathPending)));
    let slot = core_slot(&h, s);
    let in_flight = |h: &FastPathHarness| h.server.endpoint.fast_path_slot_hot(slot).unwrap().flight_bytes();
    let (mut flight, mut acks, before) = (in_flight(&h), 0, tries(&h));
    assert!(flight > 2 * 4_096);
    for _ in 0..30 {
        let now = h.tick(1_000);
        h.client.drive_step(now, WorkBudget { receive: 1, ..BUDGET });
        read_all_len(&mut h.client, c);
        if alone { h.fill_again(&mut filled); }
        h.server.drive_step(now, BUDGET);
        if let Some(other) = &mut other { other.set_embedding_charge(usize::MAX); }
        // What the last ACKs free is room for the little that is left.
        let left = in_flight(&h);
        if !alone && left <= 2 * 4_096 { break; }
        acks += usize::from(left != 0 && left < flight);
        flight = left;
        // Where they would be copied to.
        // A server alone may try with what its peer has acknowledged.
        let copied = h.server.fast_path.as_ref().unwrap().handoff_payload_scratch.capacity();
        assert!(copied == 0 || alone && h.server.endpoint.buffer_room() != 0, "alone {alone}: {copied} octets copied without room");
        if left == 0 || copied != 0 { break; }
    }
    assert!(acks > 1 && tries(&h) - before > acks as u64, "{acks} ACKs, {} tries", tries(&h) - before);
}

/// The same ten segments take exactly one extra chunk when the stack has to copy the payload.
/// Find the first byte at which each path succeeds, including the refusal just below it.
#[test]
fn a_refused_hand_over_goes_through_with_the_least_room_that_the_stack_needs() {
    // All of it is in flight.
    let data = make_pattern(14_000, 7, 3);
    let least = [(8_090, false), (8_091, true)].map(|(port, stack)| {
        let (mut h, pairs) = senders_without_memory(1, &data, port, true, |_| {});
        let initial = acknowledged(&h, h.s);
        let (slot, now) = (core_slot(&h, h.s), h.now);
        assert!(matches!(h.server.endpoint.set_nagle(h.server_core(), false), Err(EndpointError::FastPathPending)));
        assert!(h.server.endpoint.fast_path_slot_sync_pending(slot) && unsent(&h, h.s) == 0);
        let room = (0..FULL).find(|&room| {
            leave_room(&mut h, room);
            if !stack { return h.server.sync_conn_fast_state_to_cold_at(slot, now).unwrap(); }
            let hot = h.server.endpoint.fast_path_slot_hot(slot).unwrap();
            let (seq_start, seq_end, seg_mss) = (hot.snd_una, hot.snd_nxt, hot.mss);
            let flight = ntcp::FastPathFlightSlice { seq_start, seq_end, payload: &data, tx_instant: now, seg_mss };
            h.server.endpoint.fast_path_inject_flights(slot, &[flight]) == ntcp::FastPathInjectOutcome::Done
        }).unwrap();
        assert!(!h.server.endpoint.fast_path_slot_sync_pending(slot));
        assert_eq!(h.server.endpoint.transport_info(h.server_core()).unwrap().send_used, data.len());
        if stack {
            // Direct injection bypassed the adapter. Retire its originals only after the stack took the copy.
            h.server.fast_path.as_deref_mut().unwrap().discard_chunk_retx_for_core(slot, &mut h.server.endpoint);
        }
        h.server.endpoint.set_embedding_charge(0);
        finish(&mut h, &pairs, &data, vec![]);
        assert_eq!(acknowledged(&h, h.s) - initial, data.len() as u64);
        room
    });
    // Ten segments grow the ledgers to 32 RACK records and 32/2 + 4 SACK ranges, with eight send entries.
    let lists = 32 * 64 + 20 * 8 + 8 * 56;
    assert_eq!(least, [lists, lists + 16_384]);
}

/// The stack fills one chunk after the other for all connections. A writer that finds the last one full, and no other,
/// is refused. Later another connection's write takes a new chunk, and nobody tells the writer of the room in it. A
/// read of its own connection finds it ready, and that is due at once, also if the read only meets the end again.
#[test]
fn a_read_that_finds_its_own_writer_ready_is_due() {
    const CHUNKS: usize = 4_096;
    let data = make_pattern(60_000, 7, 3);
    for end in [false, true] {
        let mut h = FastPathHarness::builder()
            .connect(false)
            .port(7_896)
            .server_tso(Some(default_bulk_tso_caps(true)))
            .server_chunks(8_192, CHUNKS)
            .build_with(
                |cfg| (cfg.tcp.connection.adaptive_ack, cfg.tcp.connection.delayed_ack_us) = (false, 0),
                |cfg| (cfg.tcp.connection.send_capacity, cfg.tcp.connection.send_capacity_max) = (262_144, 0),
            );
        let pairs = h.connect_n(2, true);
        let ((client, writer), (_, busy)) = (pairs[0], pairs[1]);
        if end {
            h.client.shutdown_write(client).unwrap();
        } else {
            h.client.write_whole(client, b"unread", WriteOptions::default());
        }
        h.step(100);
        if end {
            assert_eq!(h.server.try_read_len(writer, &mut [0; 64]).unwrap(), 0);
        }
        // Both leave the fast path, and the busy one stays off it because it has more to send than it may.
        send(&mut h, busy, &data);
        h.server.set_nodelay(busy, true).unwrap();
        let core = h.server.connections[writer.slot()].value.as_ref().unwrap().core;
        assert!(h.server.sync_fast_path_conn_to_cold(core));

        let pool = h.server_pool.clone().unwrap();
        pool.limit.store(pool.live(), Ordering::Release);
        refuse::during(|n| n == 8_192, || while h.server.try_write(writer, &data, WriteOptions::default()).is_ok() {});
        let now = h.now;
        while h.server.drive(now, BUDGET).unwrap().more_work {}
        drain_all_events(&mut h.server);

        // Both `send` and the read come without a drive.
        pool.limit.store(CHUNKS, Ordering::Release);
        send(&mut h, busy, b"short");
        assert_eq!(h.server.try_read_len(writer, &mut [0; 64]).unwrap(), if end { 0 } else { 6 });
        assert_eq!(h.server.next_deadline(), Some(now), "end: {end}");
        let report = h.server.drive(now, BUDGET).unwrap();
        assert!(report.events_pending && !report.more_work && h.server.next_deadline().is_none_or(|at| at > now), "{report:?}");
        // The drive has told of the writer, so another read of the end makes nothing due.
        assert!(!end || h.server.try_read_len(writer, &mut [0; 64]).unwrap() == 0);
        assert!(h.server.next_deadline().is_none_or(|at| at > now), "end: {end}");
        let events = drain_all_events(&mut h.server);
        assert!(events.contains(&Event::Writable(writer)), "end: {end}, {events:?}");
        assert_ne!(h.server.try_write(writer, &data, WriteOptions::default()).unwrap().accepted, 0);
    }
}

// Short writes that wait in a slot of `FastPathState::pending_tx_bufs` while neither the stack nor the heap has memory
// for them.

fn full_budget(cfg: &mut NetworkConfig) {
    (cfg.tcp.max_buffer_bytes, cfg.tcp.buffer_pressure_bytes) = (FULL, Some(FULL));
}

/// Fills cwnd with the first octets of `data`, so that the next short write waits in a slot. Gives how many it took.
fn fill_cwnd(h: &mut FastPathHarness, s: ConnId, data: &[u8]) -> usize {
    let now = h.now;
    let limits = h.server.endpoint.fast_path_tx_limits(core_slot(h, s), now).unwrap();
    for segment in data[..limits.cwnd as usize].chunks(limits.mss.into()) {
        assert_eq!(h.server.write_turn(s, segment, true, || now).unwrap().0, segment.len());
    }
    limits.cwnd as usize
}

/// `fill_cwnd` after ten round trips of 20 ms with an `x` each, so that no probe is due before a refused hand-over is
/// tried again.
fn fill_cwnd_far_away(h: &mut FastPathHarness, s: ConnId, data: &[u8]) -> usize {
    for _ in 0..10 {
        send(h, s, b"x");
        let now = h.tick(20_000);
        h.client.drive_step(now, BUDGET);
        h.server.drive_step(now, BUDGET);
    }
    fill_cwnd(h, s, data)
}

/// Which slots are taken, and how many of them the next drive flushes.
fn slots(h: &FastPathHarness) -> (u32, u8) {
    let fast_path = h.server.fast_path.as_ref().unwrap();
    (fast_path.pending_tx_mask.iter().map(|word| word.count_ones()).sum(), fast_path.pending_tx_live)
}

/// A millisecond in which the heap has no block of a size that `hit` picks. Gives how often one was asked for.
fn step_without(h: &mut FastPathHarness, hit: fn(usize) -> bool, pairs: &Pairs, got: &mut [Vec<u8>]) -> usize {
    let refused = refuse::during(hit, || step_padded(h));
    for (&(c, _), got) in pairs.iter().zip(got) {
        got.extend(read_all_len(&mut h.client, c));
    }
    refused
}

/// A drive ends although octets of a short write can go nowhere, and the next one is due when their hand-over is tried
/// again. They keep nobody else's in a slot. It stays like that for as long as there is no memory.
#[test]
fn a_drive_ends_while_octets_in_a_slot_find_no_memory() {
    let data = make_pattern(20_000, 7, 3);
    let (mut h, pairs) = pairs(3, 8_100, |_| {}, full_budget);
    let first = pairs[0].1;
    let sent = fill_cwnd_far_away(&mut h, first, &data);
    let whole = [&b"xxxxxxxxxx"[..], &data[..sent + 1_000]].concat();
    leave_room_for_blocks(&mut h, 1_200);
    for (i, &(_, s)) in pairs.iter().enumerate() {
        let bytes = if i == 0 { &data[sent..sent + 1_000] } else { &data[..100] };
        assert_eq!(h.server.try_write(s, bytes, WriteOptions::default()).unwrap().accepted, bytes.len());
    }
    assert_eq!(slots(&h), (3, 3));

    let now = h.now;
    let refused = refuse::during(|size| size == 1_000, || h.server.drive_step(now, BUDGET));
    assert_eq!((refused, hand_over_waits(&h, first), slots(&h)), (1, true, (1, 0)));
    assert_eq!(h.server.next_deadline(), Some(now + us_to_ticks(&h.server, 10_000)));
    let queued = h.server.send_progress(first).unwrap();
    assert_eq!((queued.queued_end - queued.acknowledged) as usize, sent + 1_000);

    let mut got = vec![Vec::new(); 3];
    let refused: usize = (0..60).map(|_| step_without(&mut h, |size| size == 1_000, &pairs, &mut got)).sum();
    assert!(refused < 100, "{refused}");
    assert!(whole.starts_with(&got[0]) && got[0].len() == whole.len() - 1_000 && slots(&h) == (1, 0), "{}", got[0].len());
    h.server.endpoint.set_embedding_charge(0);
    for _ in 0..30 { step_without(&mut h, |_| false, &pairs, &mut got); }
    assert!(got[0] == whole && slots(&h) == (0, 0), "{} of {}", got[0].len(), whole.len());
    assert!(got[1..].iter().all(|got| got == &data[..100]) && waiting(&h, &pairs) == 0);
}

/// The stack has taken all but the last octets, which find no memory anywhere. The ACKs of the peer reach it all the
/// same, and make the room for them.
#[test]
fn acks_reach_the_stack_while_octets_in_a_slot_find_no_memory() {
    let data = make_pattern(20_000, 7, 3);
    let (mut h, pairs, _) = pairs_with_chunks(1, 8_101, 16_384, |_| {}, full_budget);
    let (s, core, slot) = (h.s, h.server_core(), core_slot(&h, h.s));
    let sent = fill_cwnd_far_away(&mut h, s, &data);
    let mut whole = [&b"xxxxxxxxxx"[..], &data[..sent]].concat();
    leave_room(&mut h, 24_000);
    for segment in data[sent..sent + 2_896].chunks(1_448) {
        assert_eq!(h.server.try_write(s, segment, WriteOptions::default()).unwrap().accepted, segment.len());
        whole.extend(segment);
    }
    let refused = refuse::during(|size| size == 992, || assert!(!h.server.sync_fast_path_conn_to_cold(core)));
    assert_eq!((refused, slots(&h), h.server.endpoint.fast_path_slot_sync_pending(slot)), (1, (1, 0), false));

    let (mut got, before) = (vec![Vec::new()], timeouts(&h));
    let refused: usize = (0..20).map(|_| step_without(&mut h, |size| size == 992, &pairs, &mut got)).sum();
    assert!(got[0] == whole && refused < 100, "{} of {}, refused {refused}", got[0].len(), whole.len());
    assert_eq!((timeouts(&h), slots(&h), waiting(&h, &pairs)), (before, (0, 0), 0));
}

/// The octets in a slot reach the peer before its connection ends, once there is memory. An abort, a reset or a peer that
/// is gone ends it without them. Nothing is left in the slot then, and the next connection in the same place never sends
/// what was in it.
#[test]
fn a_slot_without_memory_is_free_once_its_connection_has_ended() {
    let data = make_pattern(20_000, 7, 3);
    for (i, end) in ["shutdown", "close", "abort", "reset", "timeout"].into_iter().enumerate() {
        // One place, so that the next connection gets the same.
        let (mut h, pairs) = pairs(1, 8_102 + i as u16, |cfg| cfg.tcp.max_connections = 2, |cfg| {
            full_budget(cfg);
            cfg.tcp.connection.user_timeout_us = 5_000_000;
        });
        let ((c, s), slot) = (pairs[0], core_slot(&h, h.s));
        let sent = fill_cwnd_far_away(&mut h, s, &data);
        let whole = [&b"xxxxxxxxxx"[..], &data[..sent + 1_000]].concat();
        leave_room(&mut h, 1_024);
        h.server.write_whole(s, &data[sent..sent + 1_000], WriteOptions::default());
        let now = h.now;
        refuse::during(|size| size == 1_000, || {
            h.server.drive_step(now, BUDGET);
            assert_eq!(slots(&h), (1, 0), "{end}");
            match end {
                "shutdown" => h.server.shutdown_write(s).unwrap(),
                "close" => h.server.close(s).unwrap(),
                "abort" => h.server.abort(s).unwrap(),
                "reset" => h.client.abort(c).unwrap(),
                _ => {}
            }
        });

        let mut got = vec![Vec::new()];
        match end {
            "shutdown" | "close" => {
                let refused: usize = (0..30).map(|_| step_without(&mut h, |size| size == 1_000, &pairs, &mut got)).sum();
                assert!(refused < 100 && slots(&h) == (1, 0), "{end}: {refused} {:?}", slots(&h));
                h.server.endpoint.set_embedding_charge(0);
                for _ in 0..30 { step_without(&mut h, |_| false, &pairs, &mut got); }
                assert_eq!(h.client.transport_info(c).unwrap().state, ntcp::State::CloseWait, "{end}");
                assert!(got[0] == whole, "{end}: {} of {}", got[0].len(), whole.len());
                h.client.close(c).unwrap();
            }
            "abort" => {}
            "reset" => for _ in 0..3 { step_without(&mut h, |size| size == 1_000, &pairs, &mut got); },
            _ => while h.server.transport_info(s).unwrap().state != ntcp::State::Closed {
                let ms = (h.now - now) / us_to_ticks(&h.server, 1_000);
                assert_eq!((slots(&h), ms < 5_100), ((1, 0), true), "{ms} ms");
                h.to_client.borrow_mut().clear();
                refuse::during(|size| size == 1_000, || step_padded(&mut h));
            }
        }
        assert_eq!((slots(&h), hand_over_waits(&h, s)), ((0, 0), false), "{end}");

        h.server.endpoint.set_embedding_charge(0);
        if !matches!(end, "close" | "abort") { h.server.close(s).unwrap(); }
        for _ in 0..200 {
            drain_all_events(&mut h.server);
            drain_all_events(&mut h.client);
            h.step(1_000);
            if h.server.connections[s.slot()].value.is_none() { break; }
        }
        assert!(h.server.connections[s.slot()].value.is_none(), "{end}: not reclaimed");
        h.to_client.borrow_mut().clear();
        h.to_server.borrow_mut().clear();
        (h.c, h.s) = h.connect_extra();
        assert_eq!((core_slot(&h, h.s), slots(&h)), (slot, (0, 0)), "{end}");
        h.graduate_adaptive_ack();
        // A hand-over looks for what its connection has in a slot.
        let (s, core) = (h.s, h.server_core());
        h.server.write_whole(s, b"new", WriteOptions::default());
        assert!(slots(&h) == (1, 1) && h.server.sync_fast_path_conn_to_cold(core), "{end}");
        for _ in 0..3 { h.step(1_000); }
        assert_eq!((h.read_client_str(), slots(&h)), (b"new".to_vec(), (0, 0)), "{end}");
    }
}

/// A write that comes behind octets in a slot joins them there if there is no memory for either. Nothing more is taken
/// until they have left.
#[test]
fn a_write_joins_the_octets_in_a_slot_that_find_no_memory() {
    let data = make_pattern(20_000, 7, 3);
    let (mut h, pairs) = pairs(1, 8_107, |_| {}, full_budget);
    let s = h.s;
    let sent = fill_cwnd_far_away(&mut h, s, &data);
    let whole = [&b"xxxxxxxxxx"[..], &data[..sent + 1_700]].concat();
    leave_room_for_blocks(&mut h, 1_700);
    h.server.write_whole(s, &data[sent..sent + 1_000], WriteOptions::default());
    let now = h.now;
    let refused = refuse::during(|size| matches!(size, 700 | 1_000 | 1_700), || {
        let (written, pushed) = h.server.write_turn(s, &data[sent + 1_000..sent + 1_700], true, || now).unwrap();
        assert!(written == 700 && pushed.unwrap().1.unwrap().tx_blocked);
        assert!(matches!(h.server.try_write(s, b"later", WriteOptions::default()), Err(Error::WouldBlock(_))));
    });
    assert!(refused >= 2 && slots(&h) == (1, 0), "{refused} {:?}", slots(&h));

    h.server.endpoint.set_embedding_charge(0);
    let mut got = vec![Vec::new()];
    for _ in 0..30 { step_without(&mut h, |_| false, &pairs, &mut got); }
    assert!(got[0] == whole && slots(&h) == (0, 0), "{} of {}", got[0].len(), whole.len());
    assert!(drain_all_events(&mut h.server).contains(&Event::Writable(s)));
}

const SLOTS: usize = crate::fast_path::FAST_PATH_PENDING_TX_SLOTS;
const WIDE: WorkBudget = WorkBudget::new(1_024, 1_024, 1_024, 1_024);

/// All slots are held, by as many connections with a full cwnd of `data` in flight, which is given as well, and 1,000
/// octets more. The last pair has nothing to send.
fn hold_every_slot(port: u16, data: &[u8]) -> (FastPathHarness, Pairs, usize) {
    let limit = 4 << 20;
    let (mut h, pairs) = pairs(SLOTS + 1, port, |_| {}, |cfg| {
        (cfg.tcp.max_buffer_bytes, cfg.tcp.buffer_pressure_bytes, cfg.tcp.autocorking) = (limit, Some(limit), true);
    });
    let sent = pairs[..SLOTS].iter().map(|&(_, s)| fill_cwnd(&mut h, s, data)).max().unwrap();
    h.server.endpoint.set_embedding_charge(h.server.endpoint.buffer_room() - 1_024);
    for &(_, s) in &pairs[..SLOTS] { h.server.write_whole(s, &data[sent..sent + 1_000], WriteOptions::default()); }
    let now = h.now;
    refuse::during(|size| size == 1_000, || h.server.drive_step(now, WIDE));
    assert_eq!(slots(&h), (SLOTS as u32, 0));
    (h, pairs, sent)
}

/// Slots whose octets find no memory are missing to everybody else. If they are all, a write that would wait in one goes
/// out at once.
#[test]
fn a_write_goes_out_at_once_while_no_slot_is_free() {
    let data = make_pattern(20_000, 7, 3);
    let (mut h, mut pairs, sent) = hold_every_slot(8_108, &data);
    let ((c, s), now) = (pairs.pop().unwrap(), h.now);

    // There is memory again, but no hand-over has been tried since. The device still has the first of these.
    h.server.endpoint.set_embedding_charge(0);
    h.server.tx_completion = ntcp_io::TxCompletion::NextPoll;
    for bytes in data[..200].chunks(100) {
        assert_eq!(h.server.write_turn(s, bytes, true, || now).unwrap().0, 100);
    }
    assert_eq!((slots(&h), receivers(&h).iter().filter(|&&port| port == client_port(&h, c)).count()), ((SLOTS as u32, 0), 2));
    // One that ends leaves its slot to the next write. That another one ends doesn't touch it.
    h.server.abort(pairs.pop().unwrap().1).unwrap();
    assert_eq!(h.server.write_turn(s, &data[200..300], true, || now).unwrap().0, 100);
    assert_eq!(slots(&h), (SLOTS as u32, 1));
    h.server.abort(pairs.pop().unwrap().1).unwrap();
    assert_eq!((slots(&h), fast_ok(&h, s)), ((SLOTS as u32 - 1, 1), true));

    // The clients take in 64 frames per drive.
    let (mut got, mut other) = (vec![Vec::new(); pairs.len()], Vec::new());
    for _ in 0..50 {
        let now = h.tick(100);
        h.client.drive_step(now, WIDE);
        h.server.drive_step(now, WIDE);
        for (&(c, _), got) in pairs.iter().zip(&mut got) { got.extend(read_all_len(&mut h.client, c)); }
        other.extend(read_all_len(&mut h.client, c));
    }
    assert!(got.iter().all(|got| *got == data[..sent + 1_000]) && other == data[..300] && slots(&h) == (0, 0), "{:?} {}", slots(&h), other.len());
}

/// A short write never goes past an older one that waits in a slot, and neither is lost, whichever of the two the heap has
/// no block for, and whether it has one again at once or goes on refusing.
#[test]
fn a_write_does_not_pass_the_octets_in_a_slot() {
    let data = make_pattern(20_000, 7, 3);
    let refusals: [fn(usize) -> bool; 2] = [|size| size == 1_000, |size| size == 700];
    for (i, (hit, ms)) in refusals.into_iter().flat_map(|hit| [(hit, 0), (hit, 30)]).enumerate() {
        let (mut h, pairs) = pairs(1, 8_110 + i as u16, |_| {}, full_budget);
        let s = h.s;
        let sent = fill_cwnd_far_away(&mut h, s, &data);
        let whole = [&b"xxxxxxxxxx"[..], &data[..sent + 1_700]].concat();
        // The older spill must fit with its arena page when only the younger block is refused.
        leave_room_for_blocks(&mut h, 1_700);
        h.server.write_whole(s, &data[sent..sent + 1_000], WriteOptions::default());
        let now = h.now;
        let refused = refuse::during(hit, || {
            let (written, pushed) = h.server.write_turn(s, &data[sent + 1_000..sent + 1_700], true, || now).unwrap();
            assert!(written == 700 && pushed.unwrap().1.unwrap().tx_blocked, "{i}");
        });
        assert_eq!(refused, 1);

        let mut got = vec![Vec::new()];
        for _ in 0..ms { step_without(&mut h, |size| matches!(size, 700 | 1_000 | 1_700), &pairs, &mut got); }
        h.server.endpoint.set_embedding_charge(0);
        for _ in 0..30 { step_without(&mut h, |_| false, &pairs, &mut got); }
        assert!(got[0] == whole, "{i}: {} of {} octets, the first wrong one at {:?}", got[0].len(), whole.len(),
            got[0].iter().zip(&whole).position(|(a, b)| a != b));
        assert_eq!((slots(&h), waiting(&h, &pairs)), ((0, 0), 0), "{i}");
    }
}

/// A slot stays behind the older queue when unread data, ring flights or the lists block a hand-over.
/// Once the queue changes hands the stack may take just a prefix of the slot. No push or drive fails.
#[test]
fn octets_in_a_slot_outlast_a_refused_hand_over() {
    let data = make_pattern(20_000, 7, 3);
    // The ring copy fills ten segments. Its chunk and the lists (32 RACK records, 20 SACK ranges,
    // eight send entries) must fit together. The older spill already owns a chunk of its own.
    let flight = 10 * 1_448;
    let lists = 32 * 64 + 20 * 8 + 8 * 56;
    let tail = 504; // Keep the original split of the youngest segment, with 944 still in its slot.
    let chunk = flight + tail;
    for (i, (why, chunk, room, left)) in [
        ("unread", 16_384, 37 + 1_448, (1_400, 1_448)),
        ("flights", 16_384, 1_448, (1_400, 1_448)),
        ("lists", chunk, chunk + lists - 1, (1_400, 1_448)),
        ("slot", chunk, chunk + lists + (1_448 - tail), (0, 1_448 - tail)),
    ].into_iter().enumerate() {
        let (mut h, pairs, _) = pairs_with_chunks(1, 8_114 + i as u16, chunk, |_| {}, full_budget);
        let (c, s, slot) = (h.c, h.s, core_slot(&h, h.s));
        if why == "unread" {
            let now = h.now;
            h.client.write_whole(c, &[7; 37], WriteOptions::default());
            h.client.push_step(c, now);
            h.server.drive_step(now, BUDGET);
        }
        let initial = acknowledged(&h, s);
        let sent = fill_cwnd_far_away(&mut h, s, &data);
        assert_eq!(sent, flight);
        let whole = [&b"xxxxxxxxxx"[..], &data[..sent + 2_848]].concat();
        leave_room_for_blocks(&mut h, 2_848);
        h.server.write_whole(s, &data[sent..sent + 1_400], WriteOptions::default());
        let now = h.now;
        // The heap has a block for the older octets only, and none for the 37 that wait to be read.
        let each = 1 + usize::from(why == "unread");
        let refused = refuse::during(|size| matches!(size, 37 | 1_448), || {
            let (written, pushed) = h.server.write_turn(s, &data[sent + 1_400..sent + 2_848], true, || now).unwrap();
            assert!(written == 1_448 && pushed.unwrap().1.unwrap().tx_blocked, "{why}");
        });
        assert_eq!((refused, unsent(&h, s), slots(&h)), (each, 1_400, (1, 0)), "{why}");

        leave_room_for_blocks(&mut h, room);
        let before = tries(&h);
        // The peer is silent, so nothing makes room.
        let refused = refuse::during(|size| matches!(size, 37 | 944 | 1_448), || for _ in 0..3 {
            let now = h.tick(10_000);
            h.server.drive_step(now, BUDGET);
            let pushed = h.server.push(s, now).unwrap();
            assert!(pushed.tx_blocked && pushed.more_work, "{why}");
            let queued = unsent(&h, s);
            let held = h.server.fast_path_pending_tx_bytes(s, slot) - queued;
            assert_eq!((queued, held, slots(&h)), (left.0, left.1, (1, 0)), "{why}");
            assert!(hand_over_waits(&h, s), "{why}");
            assert_eq!(h.server.send_progress(s).unwrap().queued_end - initial, whole.len() as u64, "{why}");
        });
        assert!(refused >= 6 * each && tries(&h) - before >= 6, "{why}: {refused}, {}", tries(&h) - before);
        // Without memory for what is unread, the stack isn't even asked.
        assert_eq!(h.server.endpoint.fast_path_slot_sync_pending(slot), matches!(why, "flights" | "lists"), "{why}");

        h.server.endpoint.set_embedding_charge(0);
        let mut got = vec![Vec::new()];
        for _ in 0..30 { step_without(&mut h, |_| false, &pairs, &mut got); }
        assert!(got[0] == whole && slots(&h) == (0, 0), "{why}: {} of {}", got[0].len(), whole.len());
        assert_eq!((acknowledged(&h, s) - initial, waiting(&h, &pairs)), (whole.len() as u64, 0), "{why}");
        assert_eq!(h.read_server_str(), if why == "unread" { vec![7; 37] } else { vec![] });
    }
}

/// A short transfer of the older spill must leave its suffix ahead of the younger slot on every retry.
#[test]
fn octets_in_a_slot_wait_behind_a_partly_handed_over_queue() {
    const MSS: usize = 1_448;
    const FLIGHT: usize = 10 * MSS;
    const CHUNK: usize = 1_150;
    const TAIL_PREFIX: usize = 13 * CHUNK - FLIGHT;
    const OLDER: usize = 1_400;
    const YOUNGER: usize = 1_000;
    let (mut h, pairs, pool) = pairs_with_chunks(1, 8_126, CHUNK, |_| {}, |cfg| {
        full_budget(cfg);
        cfg.tcp.autocorking = false;
    });
    let (s, core, slot) = (h.s, h.server_core(), h.server_core_slot());
    let initial = acknowledged(&h, s);
    let data = make_pattern(FLIGHT + OLDER + YOUNGER, 7, 3);
    let (older, younger) = data[FLIGHT..].split_at(OLDER);
    // Fill cwnd in eleven packets across 13 chunks (`13 + ENTRY_SPLIT_SPARE(2) == 15`, filling
    // `SendBuffer`'s 16-slot `VecDeque` capacity of 15) so draining the older spill needs
    // 16 -> 32 entry growth until memory opens; the extra flight record also costs some send space.
    for part in data[..MSS].chunks(MSS / 2).chain(data[MSS..FLIGHT].chunks(MSS)) {
        let now = h.now;
        assert_eq!(h.server.write_turn(s, part, true, || now).unwrap().0, part.len());
    }
    assert!(fast_ok(&h, s));
    // Room for the 13 chunks (flights + `TAIL_PREFIX` older octets), 16-slot cold lists, and only
    // the older spill chunk (not the 16 -> 32 send-entry growth or the younger write).
    allow(&pool, 0);
    let lists = 32 * 64 + 20 * 8 + 16 * 56;
    leave_room_for_blocks(&mut h, 13 * CHUNK + lists + older.len() - TAIL_PREFIX);
    h.server.write_whole(s, older, WriteOptions::default());
    let now = h.now;
    let refused = refuse_first_chunk::<CHUNK>(|| {
        let (written, pushed) = h.server.write_turn(s, younger, true, || now).unwrap();
        assert!(written == younger.len() && pushed.unwrap().1.unwrap().tx_blocked);
    });
    let queued = unsent(&h, s);
    assert_eq!((refused, queued, slots(&h)), (1, older.len() - TAIL_PREFIX, (1, 0)));

    // The flights are in the stack now. Limit its send space before it takes a reference to the spill.
    h.server.endpoint.set_send_buffer(core, FLIGHT + MSS).unwrap();
    h.server.endpoint.set_embedding_charge(0);
    let info = h.server.endpoint.transport_info(core).unwrap();
    let prefix = info.send_space - info.send_used;
    assert!((1..queued).contains(&prefix));
    let suffix = &older[TAIL_PREFIX + prefix..];
    let refused = refuse::during(|size| size == YOUNGER, || for _ in 0..3 {
        let now = h.tick(100);
        h.server.drive_step(now, BUDGET);
        let pushed = h.server.push(s, now).unwrap();
        assert!(pushed.tx_blocked && pushed.more_work && hand_over_waits(&h, s));
        let fp = h.server.fast_path.as_ref().unwrap();
        let spans = &fp.conn_unsent_tx[slot as usize].spans;
        assert_eq!((spans.len(), unsent(&h, s)), (1, suffix.len()));
        assert_eq!(spans[0].bytes(h.server.endpoint.tx_store()), suffix);
        let held = usize::from(fp.core_to_native[slot as usize].held_tx_idx.unwrap());
        assert_eq!(&fp.pending_tx_bufs[held][..usize::from(fp.pending_tx_meta[held].held_len)], younger);
        assert_eq!(h.server.fast_path_pending_tx_bytes(s, slot), suffix.len() + younger.len());
        let progress = h.server.send_progress(s).unwrap();
        assert_eq!((progress.acknowledged, progress.queued_end), (initial, initial + data.len() as u64));
    });
    assert!(refused >= 3);
    finish(&mut h, &pairs, &data, vec![]);
    assert_eq!(acknowledged(&h, s) - initial, data.len() as u64);
    assert_eq!((unsent(&h, s), slots(&h), waiting(&h, &pairs)), (0, (0, 0), 0));
}

// Refuse the fast path's heap fallback once. The stack still needs storage for the way back.
fn refuse_first_chunk<const SIZE: usize>(call: impl FnOnce()) -> usize {
    thread_local! { static FIRST: std::cell::Cell<bool> = const { std::cell::Cell::new(true) }; }
    FIRST.set(true);
    refuse::during(|n| n == SIZE && FIRST.replace(false), call)
}

/// In one turn the stack can take the older octets of a short write and have no room for all of the younger ones. What is
/// left is tried again after 10 ms, though the hand-over itself went through.
#[test]
fn a_write_that_the_stack_takes_in_part_is_tried_again() {
    let data = make_pattern(20_000, 7, 3);
    let (mut h, pairs, pool) = pairs_with_chunks(1, 8_121, 16_384, |_| {}, full_budget);
    let (s, slot) = (h.s, core_slot(&h, h.s));
    let sent = fill_cwnd_far_away(&mut h, s, &data);
    let whole = [&b"xxxxxxxxxx"[..], &data[..sent + 2_400]].concat();
    // Without a device or heap chunk the older ones can't wait here, so the stack gets them on their own.
    allow(&pool, 0);
    // Room for one chunk plus cold lists: what is in flight, the older octets, and the prefix of
    // the younger ones that fits in the open tail, leaving no room to spill the remaining suffix.
    let lists = 32 * 64 + 20 * 8 + 8 * 56;
    leave_room_for_blocks(&mut h, 16_384 + lists);
    h.server.write_whole(s, &data[sent..sent + 1_000], WriteOptions::default());
    let now = h.now;
    let refused = refuse_first_chunk::<16_384>(|| {
        let (written, pushed) = h.server.write_turn(s, &data[sent + 1_000..sent + 2_400], true, || now).unwrap();
        assert!(written == 1_400 && pushed.unwrap().1.unwrap().tx_blocked);
    });
    assert_eq!(refused, 1);
    let held = h.server.fast_path_pending_tx_bytes(s, slot);
    assert!(
        hand_over_waits(&h, s)
            && !h.server.endpoint.fast_path_slot_sync_pending(slot)
            && unsent(&h, s) == 0
            && slots(&h) == (1, 0)
            && (1..1_400).contains(&held),
        "expected empty unsent queue and partial held suffix in (0, 1400), got unsent={}, slots={:?}, held={held}",
        unsent(&h, s),
        slots(&h),
    );
    let retry_at = Some(now + us_to_ticks(&h.server, 10_000));
    assert_eq!(h.server.fast_path.as_ref().unwrap().handoff_retry_at, retry_at);
    h.server.endpoint.set_embedding_charge(0);
    finish(&mut h, &pairs, &whole, vec![Vec::new()]);
}

/// If the device fails in the middle of a hand-over, the network ends. What the connection has in a slot still counts as
/// written then, so an application that asks how far it got hears the right number.
#[test]
fn octets_in_a_slot_count_after_the_device_has_failed() {
    let (mut h, _) = pairs(1, 8_119, |_| {}, |_| {});
    let (c, s, slot, now) = (h.c, h.s, core_slot(&h, h.s), h.now);
    // The frame stays with the device until it is read, or a hand-over takes it along.
    h.client.write_whole(c, &[7; 1_000], WriteOptions::default());
    h.client.push_step(c, now);
    h.server.drive_step(now, BUDGET);
    h.server.write_whole(s, &[1; 700], WriteOptions::default());
    let written = h.server.send_progress(s).unwrap();
    assert_eq!((written.queued_end - written.acknowledged, slots(&h)), (700, (1, 1)));
    h.server_stats.fail_promote_slot.set(Some(0));
    assert!(matches!(h.server.sync_conn_fast_state_to_cold_at(slot, now), Err(Error::Backend(_))));
    assert_eq!(h.server.send_progress(s).unwrap(), written);
}

/// If slots that are held leave none free, and the heap has no block either, a short write that can't go out has no place.
/// So it is refused, and nothing of it is taken. Its writer hears of it when there is room.
#[test]
fn a_write_that_finds_no_place_is_refused() {
    let data = make_pattern(20_000, 7, 3);
    // Also if the clock went back, so that the push would have failed in any case.
    for (port, back) in [(8_118, 0), (8_120, 1)] {
        let (mut h, mut pairs, sent) = hold_every_slot(port, &data);
        let (c, s) = pairs.pop().unwrap();
        assert_eq!(fill_cwnd(&mut h, s, &data), sent);
        let now = h.now;
        let refused = refuse::during(|size| matches!(size, 100 | 1_000), || {
            assert!(matches!(h.server.write_turn(s, &data[sent..sent + 100], true, || now - back), Err(Error::WouldBlock(_))));
        });
        let queued = h.server.send_progress(s).unwrap();
        assert_eq!((refused, (queued.queued_end - queued.acknowledged) as usize), (1, sent));
        assert!(!drain_all_events(&mut h.server).contains(&Event::Writable(s)));

        h.server.endpoint.set_embedding_charge(0);
        let (mut got, mut other, mut told) = (vec![Vec::new(); pairs.len()], Vec::new(), false);
        for _ in 0..50 {
            let now = h.tick(1_000);
            h.client.drive_step(now, WIDE);
            h.server.drive_step(now, WIDE);
            if !told && drain_all_events(&mut h.server).contains(&Event::Writable(s)) {
                told = true;
                send(&mut h, s, &data[sent..sent + 100]);
            }
            for (&(c, _), got) in pairs.iter().zip(&mut got) { got.extend(read_all_len(&mut h.client, c)); }
            other.extend(read_all_len(&mut h.client, c));
        }
        assert!(told && other == data[..sent + 100], "{told} {} of {}", other.len(), sent + 100);
        assert!(got.iter().all(|got| *got == data[..sent + 1_000]) && slots(&h) == (0, 0), "{:?}", slots(&h));
    }
}

/// What an aborted connection had in flight and unsent is dropped at once: none of its chunks waits for the connection
/// to be reclaimed.
#[test]
fn an_abort_gives_every_chunk_back_at_once() {
    let (mut h, pairs, _) = pairs_with_chunks(1, 8_061, 2_048, |_| {}, |_| {});
    let kept = |h: &FastPathHarness| h.server.endpoint.tx_store().arena().live();
    send(&mut h, pairs[0].1, &make_pattern(40_000, 7, 3));
    let slot = core_slot(&h, pairs[0].1);
    assert!(h.server.fast_path.as_ref().unwrap().conn_has_chunk_retx(slot) && unsent(&h, pairs[0].1) != 0 && kept(&h) != 0);
    h.server.abort(pairs[0].1).unwrap();
    assert_eq!(kept(&h), 0);
}

/// A return to the fast path copies what is in flight. If it has a chunk for the first segments only, it gives those up
/// again, and the connection goes on in the stack.
#[test]
fn a_return_that_runs_out_of_chunks_half_way_leaves_nothing_behind() {
    const PIECE: usize = 3_000;
    let data = make_pattern(3 * PIECE, 7, 3);
    let (mut h, pairs, pool) = pairs_with_chunks(1, 8_140, 4_096, |_| {}, |_| {});
    let (s, core) = (pairs[0].1, h.server_core());
    let slot = core_slot(&h, s);
    let _ = h.server.endpoint.fast_path_invalidate_slot(slot);
    for piece in data.chunks(PIECE) {
        assert_eq!(h.server.endpoint.write(core, piece), Ok(PIECE));
        let now = h.now;
        h.server.drive_step(now, BUDGET);
    }
    assert!(!fast_ok(&h, s) && h.server.transport_info(s).unwrap().unacked >= 3);

    // The stack gives back all but its open chunk first. So there is one for three segments that need three.
    allow(&pool, 2);
    let live = h.server.endpoint.tx_store().arena().live();
    let before = returns(&h);
    let refused = refuse_first_chunk::<4_096>(|| h.server.maybe_graduate_fast_path(core));
    assert_eq!(refused, 1);
    let fast_path = h.server.fast_path.as_ref().unwrap();
    assert!(returns(&h) == before + 1 && !fast_ok(&h, s), "the return didn't begin, or found every chunk it needs");
    assert!(!fast_path.conn_has_chunk_retx(slot));
    assert_eq!(h.server.endpoint.tx_store().arena().live(), live);
    allow(&pool, 4_096);
    finish(&mut h, &pairs, &data, vec![]);
}

/// Two connections in the stack with `data` in flight each, in chunks that both of them hold, so that the return of
/// one frees none.
fn two_with_chunks_in_common(port: u16, data: &[u8], server: impl FnOnce(&mut NetworkConfig)) -> (FastPathHarness, Pairs, Arc<TestChunkPool>) {
    let (mut h, pairs, pool) = pairs_with_chunks(2, port, 4_096, |_| {}, server);
    let cores: Vec<_> = pairs.iter().map(|&(_, s)| h.server.connections[s.slot()].value.as_ref().unwrap().core).collect();
    for core in &cores { let _ = h.server.endpoint.fast_path_invalidate_slot(core.index() as u32); }
    for piece in data.chunks(2_000) {
        for &core in &cores { assert_eq!(h.server.endpoint.write(core, piece), Ok(piece.len())); }
        let now = h.now;
        h.server.drive_step(now, BUDGET);
    }
    for &(_, s) in &pairs { assert!(!fast_ok(&h, s) && h.server.transport_info(s).unwrap().unacked >= 4); }
    (h, pairs, pool)
}

/// As a connection returns to the fast path, another member takes all the room there is. What is in flight has room
/// already by then, on whichever side it ends up, and the connection goes on. Before, it was reset.
#[test]
fn a_return_goes_on_after_another_member_took_the_rest_of_the_room() {
    let data = make_pattern(8_000, 7, 3);
    for (n, (chunks, arrived)) in [(2, false), (1, false), (2, true), (1, true)].into_iter().enumerate() {
        let (mut h, pairs, pool) = two_with_chunks_in_common(8_150 + n as u16, &data, |_| {});
        let (s, core) = (pairs[0].1, h.server.connections[pairs[0].1.slot()].value.as_ref().unwrap().core);
        // The client may have all of it, and its ACKs are still on their way.
        if arrived { deliver(&mut h); }
        let (base, set_aside) = (h.server.endpoint.buffer_bytes(), h.server.endpoint.reserve_bytes());
        let shared = tight_buffer_memory(set_aside, base, base + 40_000, base + 40_000);
        h.server.endpoint.share_buffer_memory(&shared, 0).unwrap();
        let other = Rc::new(RefCell::new(ntcp::Endpoint::new(ntcp::EndpointConfig::default(), [1; 32], 0, |_| true).unwrap()));
        other.borrow_mut().share_buffer_memory(&shared, 1).unwrap();

        // It gets the first chunk. Then the room is gone, and in the second round both sources refuse.
        allow(&pool, pool.live() + chunks);
        let taker = other.clone();
        AS_A_CHUNK_GOES.set(Some(Box::new(move || {
            let mut taker = taker.borrow_mut();
            let room = taker.buffer_room();
            assert!(room != 0);
            taker.set_embedding_charge(room);
        })));
        let before = returns(&h);
        let refused = refuse_first_chunk::<4_096>(|| h.server.maybe_graduate_fast_path(core));
        assert_eq!(refused, usize::from(chunks == 1));
        assert!(AS_A_CHUNK_GOES.take().is_none() && returns(&h) == before + 1, "the return didn't begin");
        assert_eq!(h.server.transport_info(s).unwrap().state, ntcp::State::Established, "{chunks} chunks");
        assert_eq!(fast_ok(&h, s), chunks == 2);
        assert!(!h.server.is_fast_path_handoff_pending(core.index() as u32));
        // The claim is no more than what is used, and the group is still full of what the other took.
        let held = h.server.endpoint.buffer_bytes() + h.server.endpoint.reserve_bytes();
        assert!(h.server.endpoint.buffer_share() - held <= 1, "{} of {held} used", h.server.endpoint.buffer_share());
        assert_eq!(shared.buffer_bytes(), h.server.endpoint.buffer_share() + other.borrow().buffer_share());
        allow(&pool, 4_096);
        finish(&mut h, &pairs, &data, vec![]);
    }
}

/// With only data in flight, shutdown can hand it over and return without another drive.
fn shutdown_with_only_flights(port: u16, chunks: bool) {
    let (mut h, pairs, pool) = pairs_with_chunks(1, port, 8_192, |_| {}, |_| {});
    let (s, slot) = (h.s, core_slot(&h, h.s));
    let data = make_pattern(if chunks { 8_192 } else { 1_000 }, 7, 3);
    send(&mut h, s, &data);
    let fast = h.server.fast_path.as_ref().unwrap();
    assert_eq!((!fast.conn_tx_fifo[slot as usize].is_empty(), fast.conn_has_chunk_retx(slot)), (!chunks, chunks));
    assert!(unsent(&h, s) == 0 && !fast.has_tx_slot(slot));

    let base = h.server.endpoint.buffer_bytes();
    let shared = tight_buffer_memory(h.server.endpoint.reserve_bytes(), base, base + 64_000, base + 64_000);
    h.server.endpoint.share_buffer_memory(&shared, 0).unwrap();
    h.server.shutdown_write(s).unwrap();
    assert!(!fast_ok(&h, s) && !hand_over_waits(&h, s));
    let held = h.server.endpoint.buffer_bytes() + h.server.endpoint.reserve_bytes();
    let share = h.server.endpoint.buffer_share();
    assert!((held..=held + 1).contains(&share), "{share} claimed for {held} held");

    finish(&mut h, &pairs, &data, vec![]);
    drop(h);
    assert_eq!(pool.live(), 0);
}

#[test]
fn shutdown_returns_unused_room_for_ring_flights() {
    shutdown_with_only_flights(8_154, false);
}

#[test]
fn shutdown_returns_unused_room_for_chunk_flights() {
    shutdown_with_only_flights(8_155, true);
}

/// Another member takes every free byte as the stack copies the ring prefix. All the unsent
/// ranges must go with the connection, even when the lists have to grow again.
#[test]
fn unsent_octets_leave_with_their_connection_whoever_takes_the_rest_of_the_room() {
    let data = make_pattern(30_000, 7, 3);
    for (port, fragmented) in [(8_148, true), (8_149, false)] {
        let (mut h, pairs, pool) = pairs_with_chunks(2, port, 4_096, |_| {}, |_| {});
        let (s, core, slot, now) = (h.s, h.server_core(), h.server_core_slot(), h.now);
        let initial = [s, pairs[1].1].map(|id| acknowledged(&h, id));
        let cwnd = h.server.endpoint.fast_path_tx_limits(slot, now).unwrap().cwnd as usize;
        // Interleave both streams in the same chunks. Half-chunk writes behind cwnd need fewer entries.
        let (prefix, rest) = data.split_at(1_000);
        for &(_, s) in &pairs {
            assert_eq!(h.server.write_turn(s, prefix, true, || now).unwrap().0, prefix.len());
        }
        let (small, bulk) = rest.split_at(if fragmented { rest.len() } else { cwnd });
        for piece in small.chunks(prefix.len()).chain(bulk.chunks(pool.chunk_size / 2)) {
            for &(_, s) in &pairs { h.server.write_whole(s, piece, WriteOptions::default()); }
        }
        h.server.drive_step(now, BUDGET);
        let queued = unsent(&h, s);
        let end = h.server.send_progress(s).unwrap().queued_end;
        assert_eq!(end - initial[0], data.len() as u64);
        assert!(fast_ok(&h, s) && queued >= 3 * pool.chunk_size, "{queued} unsent");
        let fp = h.server.fast_path.as_ref().unwrap();
        let ring = fp.retx_ring.as_ref().unwrap().flights(&fp.conn_tx_fifo[slot as usize]);
        assert!(ring.map(|flight| flight.payload).eq([prefix]));
        fill_tail(&mut h);
        let allocs = pool.allocs.load(Ordering::Acquire);
        let base = h.server.endpoint.buffer_bytes();
        let limit = base + 2 * data.len();
        let shared = tight_buffer_memory(h.server.endpoint.reserve_bytes(), base, limit, limit);
        h.server.endpoint.share_buffer_memory(&shared, 0).unwrap();
        let other = Rc::new(RefCell::new(ntcp::Endpoint::new(Default::default(), [1; 32], 0, |_| true).unwrap()));
        other.borrow_mut().share_buffer_memory(&shared, 1).unwrap();
        let (taker, group) = (other.clone(), shared.clone());
        AS_A_CHUNK_GOES.set(Some(Box::new(move || {
            let mut taker = taker.borrow_mut();
            let room = taker.buffer_room();
            assert!(room != 0);
            taker.set_embedding_charge(room);
            // Check now, before the stack returns the opening ledgers.
            assert_eq!(group.buffer_bytes(), group.buffer_memory().high);
        })));
        let through = h.server.sync_fast_path_conn_to_cold(core);
        assert!(AS_A_CHUNK_GOES.take().is_none(), "the ring copy did not ask for a chunk");
        assert_eq!(pool.allocs.load(Ordering::Acquire) - allocs, 1);
        assert_eq!(shared.buffer_bytes(), h.server.endpoint.buffer_share() + other.borrow().buffer_share());
        let left = unsent(&h, s);
        let info = h.server.endpoint.transport_info(core).unwrap();
        assert!(through && left == 0 && !hand_over_waits(&h, s), "{left} of {queued} left behind");
        assert_eq!((info.state, info.notsent_bytes), (ntcp::State::Established, queued));
        let progress = h.server.endpoint.send_progress(core).unwrap();
        assert_eq!((progress.acknowledged, progress.queued_end), (initial[0], end));
        let held = h.server.endpoint.buffer_bytes() + h.server.endpoint.reserve_bytes();
        assert!(h.server.endpoint.buffer_share() - held <= 1);
        h.server.assert_charge_balanced();
        other.borrow_mut().set_embedding_charge(0);
        other.borrow_mut().take_memory_returned();
        finish(&mut h, &pairs, &data, vec![]);
        for (&(_, id), start) in pairs.iter().zip(initial) { assert_eq!(acknowledged(&h, id) - start, data.len() as u64); }
        drop(h);
        assert_eq!(pool.live(), 0);
    }
}

/// Alone nobody can take the room away. But a try that finds no chunk has used up the open one, so the way back can
/// cost one more than the way there. Before, the connection was reset if there was no room for that.
#[test]
fn a_return_needs_room_for_the_way_back() {
    let data = make_pattern(8_500, 7, 3);
    // Whether it returned with this much room.
    let try_with = |room: usize| {
        let (mut h, pairs, pool) = two_with_chunks_in_common(8_160, &data, |cfg| {
            (cfg.tcp.max_buffer_bytes, cfg.tcp.buffer_pressure_bytes) = (FULL, Some(FULL));
        });
        let (s, core) = (pairs[0].1, h.server.connections[pairs[0].1.slot()].value.as_ref().unwrap().core);
        leave_room(&mut h, room);
        allow(&pool, pool.live() + 1);
        let before = returns(&h);
        let refused = refuse_first_chunk::<4_096>(|| h.server.maybe_graduate_fast_path(core));
        let returned = returns(&h) != before;
        assert_eq!(refused, usize::from(returned));
        // The flights are all in the stack, and nothing waits for memory.
        assert!(!fast_ok(&h, s) && !h.server.is_fast_path_handoff_pending(core.index() as u32), "room for {room}");
        assert!(!h.server.fast_path.as_ref().unwrap().conn_has_chunk_retx(core.index() as u32));
        assert_eq!(h.server.transport_info(s).unwrap().state, ntcp::State::Established);
        h.server.assert_charge_balanced();
        allow(&pool, 4_096);
        h.server.endpoint.set_embedding_charge(0);
        finish(&mut h, &pairs, &data, vec![]);
        returned
    };
    let first = (0..24).position(|k| try_with(k * 1_000)).unwrap() * 1_000;
    let (mut no, mut yes) = (first - 1_000, first);
    while yes - no > 1 {
        let room = (no + yes) / 2;
        if try_with(room) { yes = room } else { no = room }
    }
    // The least room at which it returns, and a little more.
    for more in [1, 64, 500, 4_000, 20_000] { assert!(try_with(yes + more), "{yes} + {more}"); }
}

#[test]
fn fast_budget_shared_chunk_keeps_its_charge_in_both_release_orders() {
    for fast_opens in [true, false] {
        for fast_drops in [true, false] {
            let (mut h, pairs, pool) = pairs_with_chunks(2, 8_147, 8_192, |_| {}, |_| {});
            let (fast, cold) = (pairs[0].1, pairs[1].1);
            let core = h.server.connections[cold.slot()].value.as_ref().unwrap().core;
            assert!(h.server.sync_fast_path_conn_to_cold(core));
            for on_fast in [fast_opens, !fast_opens] {
                if on_fast {
                    assert_eq!(h.server.try_write(fast, &[1; 4096], WriteOptions::default()).unwrap().accepted, 4096);
                } else {
                    assert_eq!(h.server.endpoint.write(core, &[2; 4096]), Ok(4096));
                }
                assert_eq!((pool.live(), h.server.endpoint.tx_store().arena().live()), (1, 1));
            }
            let charged = h.server.endpoint.buffer_bytes();
            h.server.abort(if fast_drops { fast } else { cold }).unwrap();
            h.server.maintain_connections().unwrap();
            assert_eq!((pool.live(), h.server.endpoint.tx_store().arena().live()), (1, 1));
            let retained = h.server.endpoint.buffer_bytes();
            assert!(retained + 8192 > charged);
            h.server.abort(if fast_drops { cold } else { fast }).unwrap();
            h.server.maintain_connections().unwrap();
            assert_eq!((pool.live(), h.server.endpoint.tx_store().arena().live()), (0, 0));
            assert!(h.server.endpoint.buffer_bytes() + 8192 <= retained);
        }
    }
}

#[test]
fn fast_budget_refused_append_and_device_failure_release_the_partial_copy() {
    for failure in [false, true] {
        let (mut h, _, pool) = pairs_with_chunks(1, 8_148, 4_096, |_| {}, |_| {});
        let (s, initial) = (h.s, h.server.endpoint.buffer_bytes());
        let page = h.server.endpoint.tx_store().arena().growth_bytes();
        assert_eq!(h.server.try_write(s, &[3; 4096], WriteOptions::default()).unwrap().accepted, 4096);
        assert_eq!(h.server.endpoint.buffer_bytes(), initial + page + 4096);
        allow(&pool, 2);
        h.server_stats.fail_reclaim.set(failure);
        let mut result = None;
        refuse::during(|n| n == 4_096, || result = Some(h.server.try_write(s, &[4; 8192], WriteOptions::default())));
        let result = result.unwrap();
        if failure {
            assert!(result.is_err() && h.server.is_stopped());
            assert_eq!(h.server.endpoint.buffer_bytes(), initial + page + 4096);
            assert_eq!(h.server.endpoint.tx_store().arena().live(), 1);
        } else {
            assert!(h.server.endpoint.buffer_bytes() <= h.server.config.tcp.max_buffer_bytes);
            h.server.abort(s).unwrap();
            h.server.maintain_connections().unwrap();
            assert_eq!(h.server.endpoint.tx_store().arena().live(), 0);
        }
        drop(h);
        assert_eq!(pool.live(), 0);
    }
}

#[test]
fn fast_budget_ack_wakes_a_stack_writer_in_the_same_drive() {
    const SIZE: usize = 8 * 1_448;
    let (mut h, pairs, pool) = pairs_with_chunks(2, 8_141, SIZE, |_| {}, |cfg| {
        (cfg.tcp.max_buffer_bytes, cfg.tcp.buffer_pressure_bytes) = (FULL, Some(FULL));
    });
    let (sender, writer) = (pairs[0].1, pairs[1].1);
    let initial = acknowledged(&h, sender);
    send(&mut h, sender, &[7; SIZE]);
    let slot = core_slot(&h, sender);
    assert!(h.server.fast_path.as_ref().unwrap().conn_has_chunk_retx(slot));
    let _ = h.server.endpoint.fast_path_invalidate_slot(core_slot(&h, writer));
    h.server.endpoint.set_embedding_charge(0);
    while !drain_all_events(&mut h.server).is_empty() {}
    allow(&pool, pool.live());
    let data = [9; SIZE];
    let mut written = 0;
    refuse::during(|n| n == SIZE, || loop {
        match h.server.try_write(writer, &data, WriteOptions::default()) {
            Ok(receipt) => written += receipt.accepted,
            Err(Error::WouldBlock(BlockReason::SendBuffer)) => break,
            err => panic!("{err:?}"),
        }
    });
    while !drain_all_events(&mut h.server).is_empty() {}
    let room = h.server.endpoint.buffer_room();
    h.server.endpoint.set_embedding_charge(room);
    allow(&pool, 4_096);
    assert!(fast_ok(&h, sender) && !fast_ok(&h, writer));
    assert!(!drain_all_events(&mut h.server).contains(&Event::Writable(writer)));
    let now = h.tick(10);
    h.client.drive_step(now, BUDGET);
    let before = exits(&h);
    h.server.drive_step(now, BUDGET);
    let events = drain_all_events(&mut h.server);
    assert!(fast_ok(&h, sender) && exits(&h) == before && acknowledged(&h, sender) == initial + SIZE as u64);
    assert!(events.contains(&Event::Writable(writer)), "{events:?} after {written} bytes");
    assert!(h.server.endpoint.buffer_room() >= SIZE);
    assert!(h.server.try_write(writer, &data, WriteOptions::default()).is_ok());
}

#[test]
fn fast_budget_return_keeps_the_original_flights_when_full() {
    let (mut h, pairs, _) = pairs_with_chunks(1, 8_142, 4_096, |_| {}, |cfg| {
        (cfg.tcp.max_buffer_bytes, cfg.tcp.buffer_pressure_bytes) = (FULL, Some(FULL));
    });
    let (s, core) = (h.s, h.server_core());
    let _ = h.server.endpoint.fast_path_invalidate_slot(core_slot(&h, s));
    let data = make_pattern(3_000, 7, 3);
    assert_eq!(h.server.endpoint.write(core, &data), Ok(data.len()));
    let now = h.now;
    h.server.drive_step(now, BUDGET);
    assert!(!fast_ok(&h, s) && h.server.transport_info(s).unwrap().unacked > 0);
    leave_room(&mut h, 0);
    let before = returns(&h);
    h.server.maybe_graduate_fast_path(core);
    assert_eq!(returns(&h), before);
    assert!(!fast_ok(&h, s) && h.server.transport_info(s).unwrap().state == ntcp::State::Established);
    assert_eq!((h.server.endpoint.buffer_room(), h.charged() + h.server.buffer_reserve_bytes()), (0, FULL));
    h.server.endpoint.set_embedding_charge(0);
    finish(&mut h, &pairs, &data, vec![]);
}

#[test]
fn fast_budget_pending_slot_survives_a_full_handoff() {
    let (mut h, pairs) = pairs(1, 8_143, |_| {}, |cfg| {
        (cfg.tcp.max_buffer_bytes, cfg.tcp.buffer_pressure_bytes) = (FULL, Some(FULL));
    });
    let (s, core) = (h.s, h.server_core());
    let mut data = vec![7; 1_000];
    send(&mut h, s, &data);
    let tail = [9; 100];
    assert_eq!(h.server.try_write(s, &tail, WriteOptions::default()).unwrap().accepted, tail.len());
    data.extend_from_slice(&tail);
    let slot = core_slot(&h, s);
    assert!(h.server.fast_path.as_ref().unwrap().has_tx_slot(slot));
    leave_room(&mut h, 0);
    assert!(!h.server.sync_fast_path_conn_to_cold(core));
    assert!(h.server.fast_path.as_ref().unwrap().has_tx_slot(slot));
    assert_eq!((h.server.endpoint.buffer_room(), h.charged() + h.server.buffer_reserve_bytes()), (0, FULL));
    let now = h.now;
    h.server.drive_step(now, BUDGET);
    assert!(matches!(h.server.try_write(s, b"z", WriteOptions::default()), Err(Error::WouldBlock(_))));
    assert_eq!((h.server.endpoint.buffer_room(), h.charged() + h.server.buffer_reserve_bytes()), (0, FULL));
    h.server.endpoint.set_embedding_charge(0);
    finish(&mut h, &pairs, &data, vec![]);
}

#[test]
fn fast_budget_charge_lasts_until_abort_or_drop() {
    for abort in [false, true] {
        let (mut h, _, pool) = pairs_with_chunks(1, 8_144 + u16::from(abort), 4_096, |_| {}, |_| {});
        let (s, initial) = (h.s, h.server.endpoint.buffer_bytes());
        let page = h.server.endpoint.tx_store().arena().growth_bytes();
        send(&mut h, s, &[8; 3_000]);
        assert_eq!(h.server.endpoint.buffer_bytes(), initial + page + 4_096);
        if abort {
            h.server.abort(s).unwrap();
            assert_eq!(h.server.endpoint.tx_store().arena().live(), 0);
            assert!(h.server.endpoint.buffer_bytes() <= initial + page);
        }
        drop(h);
        assert_eq!(pool.live(), 0);
    }
}

#[test]
fn fast_budget_flush_skips_a_blocked_slot_and_sleeps() {
    let (mut h, pairs) = pairs(2, 8_146, |_| {}, |cfg| {
        (cfg.tcp.max_buffer_bytes, cfg.tcp.buffer_pressure_bytes) = (FULL, Some(FULL));
    });
    let ((_, a), (peer, b)) = (pairs[0], pairs[1]);
    let (core, slot) = (h.server_core(), core_slot(&h, a));
    send(&mut h, a, b"first");
    let held = std::mem::take(&mut *h.to_client.borrow_mut());
    assert_eq!(h.server.try_write(a, b"second", WriteOptions::default()).unwrap().accepted, 6);
    leave_room(&mut h, 0);
    assert!(!h.server.sync_fast_path_conn_to_cold(core));
    assert!(h.server.fast_path.as_ref().unwrap().has_tx_slot(slot));
    assert_eq!(h.server.try_write(b, b"other", WriteOptions::default()).unwrap().accepted, 5);
    let now = h.now;
    h.server.drive_step(now, BUDGET);
    h.client.drive_step(now, BUDGET);
    assert_eq!(read_all_len(&mut h.client, peer), b"other");
    assert!(h.server.fast_path.as_ref().unwrap().has_tx_slot(slot));
    drain_all_events(&mut h.server);
    let idle = h.server.drive(now, BUDGET).unwrap();
    assert!(!idle.more_work || h.server.next_deadline().is_none_or(|at| at > now), "{idle:?}");
    h.server.endpoint.set_embedding_charge(0);
    h.to_client.borrow_mut().extend(held);
    finish(&mut h, &pairs[..1], b"firstsecond", vec![]);
}

#[test]
fn a_full_pending_slot_falls_back_before_sampling_the_clock() {
    for (port, pending) in [(8_150, 1_448), (8_151, 2_896)] {
        let (mut h, pairs) = pairs(1, port, |_| {}, |cfg| {
            (cfg.tcp.max_buffer_bytes, cfg.tcp.buffer_pressure_bytes) = (FULL, Some(FULL));
        });
        let (s, now) = (h.s, h.now);
        let mut accepted = vec![1; 1_000];
        send(&mut h, s, &accepted);
        for part in make_pattern(pending, 7, 3).chunks(1_448) {
            let n = h.server.try_write(s, part, WriteOptions::default()).unwrap().accepted;
            assert_eq!(n, part.len());
            accepted.extend_from_slice(&part[..n]);
        }
        let fp = h.server.fast_path.as_ref().unwrap();
        let slot = fp.pending_tx_slot_for_core(core_slot(&h, s)).unwrap();
        assert_eq!(usize::from(fp.pending_tx_meta[slot].len), pending);
        leave_room(&mut h, 0);
        let new = [9; 1_448];
        let mut sampled = false;
        let result = h.server.write_turn(s, &new, true, || {
            sampled = true;
            now - 1
        });
        if pending == 1_448 {
            let (n, push) = result.unwrap();
            assert!(sampled && matches!(push, Some((_, Err(Error::TimeWentBackwards)))));
            assert_eq!(n, new.len());
            accepted.extend_from_slice(&new[..n]);
        } else {
            assert!(matches!(result, Err(Error::WouldBlock(BlockReason::SendBuffer))));
            assert!(!sampled && hand_over_waits(&h, s));
        }
        h.server.endpoint.set_embedding_charge(0);
        finish(&mut h, &pairs, &accepted, vec![]);
    }
}

/// Under pressure a writer keeps its fast queue until something actually asks for a hand-over.
/// A paused reader then holds it up; when it reads, every accepted octet must still arrive.
#[test]
fn a_pending_fast_writer_resumes_when_its_peer_reads() {
    let data = make_pattern(131_072, 7, 3);
    let (mut h, pairs, _) = pairs_with_chunks(1, 8_157, 65_536, |cfg| {
        (cfg.tcp.connection.receive_capacity, cfg.tcp.connection.receive_capacity_max) = (16_384, 0);
    }, |cfg| cfg.tcp.max_buffer_bytes = FULL);
    let (s, core) = (h.s, h.server_core());
    send(&mut h, s, &data);
    leave_room(&mut h, 0);
    assert!(h.server.endpoint.memory_pressure() && fast_ok(&h, s));
    assert!(!h.server.sync_fast_path_conn_to_cold(core) && hand_over_waits(&h, s));
    assert!(h.server.endpoint.fast_path_slot_sync_pending(core.index() as u32));
    for _ in 0..1_000 { step_padded(&mut h); }
    assert!(hand_over_waits(&h, s) && unsent(&h, s) != 0);
    let got = vec![read_all_len(&mut h.client, h.c)];
    arrive_without_memory(&mut h, &pairs, &data, got, 2_000);
    assert!(!hand_over_waits(&h, s));
}

/// Each growth needs a fresh chunk. Both tuned senders are above their minimum, but only one has its share.
#[test]
fn fast_writers_under_pressure_get_their_share() {
    let (mut h, pairs, _) = pairs_with_chunks(4, 8_158, 8_192, |_| {}, |cfg| {
        cfg.tcp.max_buffer_bytes = FULL;
        cfg.tcp.connection.send_capacity_max = 1 << 20;
    });
    let (small, large) = (pairs[0].1, pairs[1].1);
    let data = make_pattern(FULL / 4, 7, 3);
    h.server.write_whole(small, &data[..8_192], WriteOptions::default());
    h.server.write_whole(large, &data, WriteOptions::default());
    let before = exits(&h);
    leave_room(&mut h, 32_768);
    assert!(h.server.endpoint.memory_pressure());
    assert!(pairs.iter().all(|&(_, s)| fast_ok(&h, s)));
    let more = &data[..8_192];
    assert_eq!(h.server.try_write(small, more, WriteOptions::default()).unwrap().accepted, more.len());
    assert!(h.server.try_write_fast_path_buffered(large, more).is_none());
    assert_eq!((unsent(&h, small), unsent(&h, large)), (16_384, data.len()));
    assert_eq!(exits(&h), before);
}

/// The device takes no staged copy, and a hand-over has no room for a copy of what waits. Each segment
/// leaves out of its chunk instead. A short write waits in a place of its own, and moves to the stack: it
/// is the one segment that a connection with nothing queued always gets.
#[test]
fn accepted_octets_leave_although_the_device_takes_no_staged_copy() {
    const LIMIT: usize = 211_616;
    for (port, len) in [(8_159, 131_072), (8_168, 1_157)] {
        // The client reads only at the end, so it has room for all that the server can hold.
        let (mut h, _) = pairs(1, port, |cfg| cfg.tcp.connection.receive_capacity = LIMIT, |cfg| {
            cfg.tcp.connection.send_capacity_max = 0;
            (cfg.tcp.max_buffer_bytes, cfg.tcp.buffer_pressure_bytes, cfg.tcp.buffer_low_bytes) = (LIMIT, Some(LIMIT), Some(LIMIT - 1));
        });
        h.server_stats.fast_path_tx_reject_remaining.set(usize::MAX);
        let data = make_pattern(len + 4_096, 7, 3);
        h.server.write_whole(h.s, &data[..len], WriteOptions::default());
        h.server.endpoint.set_embedding_charge(LIMIT - h.charged());
        let more = h.server.try_write(h.s, &data[len..], WriteOptions::default());
        let accepted = len + more.map_or(0, |write| write.accepted);
        for _ in 0..100 { h.step(1_000); }
        let got = h.read_client_str();
        assert!(got == data[..accepted], "{} of {accepted}", got.len());
    }
}

/// A device that refuses a staged copy now and then takes the same segment out of its chunk. Every octet
/// goes out once and in order, and nobody leaves the fast path for it.
#[test]
fn a_refused_staged_copy_leaves_once_and_in_order() {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut random = |below: usize| {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % below as u64) as usize
    };
    let data = make_pattern(400_000, 7, 3);
    let mut refused = 0;
    for round in 0..8 {
        let (mut h, _) = pairs(1, 8_160 + round, |_| {}, |_| {});
        let (mut sent, mut next, mut got, before) = (0, None, Vec::new(), exits(&h));
        while got.len() < data.len() {
            let part = data.len().min(sent + 1 + random(6_000));
            if unsent(&h, h.s) != 0 || sent == 0 {
                sent += h.server.try_write(h.s, &data[sent..part], WriteOptions::default()).map_or(0, |write| write.accepted);
            } else if sent < data.len() {
                h.server.write_whole(h.s, &data[sent..data.len().min(sent + 30_000)], WriteOptions::default());
                sent = data.len().min(sent + 30_000);
            }
            // A short write that waits in a place of its own still leaves the fast path if it is refused.
            let refuse = if unsent(&h, h.s) == 0 { 0 } else { random(3) };
            h.server_stats.fast_path_tx_reject_remaining.set(refuse);
            let now = h.tick(100);
            h.server.drive_step(now, BUDGET);
            refused += refuse - h.server_stats.fast_path_tx_reject_remaining.replace(0);
            for frame in h.to_client.borrow().iter() {
                let seq = u32::from_be_bytes(frame[38..42].try_into().unwrap());
                let len = u32::from(u16::from_be_bytes([frame[16], frame[17]])) - 20 - u32::from(frame[46] >> 4) * 4;
                assert!(len == 0 || next.is_none_or(|next| next == seq), "round {round}: {seq} instead of {next:?}");
                if len != 0 { next = Some(seq.wrapping_add(len)); }
            }
            deliver(&mut h);
            got.extend(h.read_client_str());
            assert!(h.now < us_to_ticks(&h.server, 10_000_000), "round {round}: {} of {}", got.len(), data.len());
        }
        assert!(got == data);
        assert_eq!((exits(&h) - before, timeouts(&h)), (0, (0, 0)), "round {round}");
    }
    assert!(refused > 50, "{refused}");
}

/// Octets of the flights of `slot` that a hand-over has to join, because they lie in several chunks.
fn to_join(h: &FastPathHarness, slot: u32) -> usize {
    let (chunks, mut nodes) = (&h.server.fast_path.as_ref().unwrap().chunk_retx, Vec::new());
    chunks.collect_conn_nodes(slot, &mut nodes);
    chunks.joined_bytes(&nodes)
}

fn joining_buffer(h: &FastPathHarness) -> usize { h.server.fast_path.as_ref().unwrap().handoff_payload_scratch.capacity() }

/// Even a flight spanning chunks needs only the lists. One byte short parks the connection until
/// the ACKs arrive. With less room than the old join alone it goes through without any scratch.
#[test]
fn a_hand_over_asks_for_the_buffer_that_joins_its_flights() {
    let data = make_pattern(14_000, 7, 3);
    let (mut h, pairs, _) = pairs_with_chunks(1, 8_200, 4_096, |_| {}, |cfg| {
        (cfg.tcp.max_buffer_bytes, cfg.tcp.buffer_pressure_bytes) = (FULL, Some(FULL));
    });
    let (s, slot) = (h.s, core_slot(&h, h.s));
    send(&mut h, s, &data);
    let join = to_join(&h, slot);
    assert!(join > 4_096 && unsent(&h, s) == 0, "{join}");
    // Ten segments need 32 RACK records and 20 SACK ranges. Four chunks fit the eight send entries.
    let lists = 32 * 64 + 20 * 8 + 8 * 56;
    leave_room(&mut h, lists - 1);
    let (charged, now) = (h.charged(), h.now);
    let ((done, kept), peak) = refuse::peak(|| refuse::kept(|| h.server.sync_conn_fast_state_to_cold_at(slot, now).unwrap()));
    assert!(!done && kept == 0 && peak == 0 && h.charged() == charged && !h.server.endpoint.memory_pressure());
    assert!(!fast_ok(&h, s) && h.server.endpoint.fast_path_slot_sync_pending(slot) && hand_over_waits(&h, s));
    arrive_without_memory(&mut h, &pairs, &data, vec![], 200);
    assert!(!hand_over_waits(&h, s) && joining_buffer(&h) == 0);

    let (mut h, pairs, pool) = pairs_with_chunks(1, 8_201, 4_096, |_| {}, |cfg| cfg.tcp.max_buffer_bytes = FULL);
    let (s, slot, now) = (h.s, core_slot(&h, h.s), h.now);
    send(&mut h, s, &data);
    assert!(to_join(&h, slot) == join && lists < join);
    leave_room(&mut h, lists);
    let (charged, allocs) = (h.charged(), pool.allocs.load(Ordering::Acquire));
    let (done, peak) = refuse::peak(|| h.server.sync_conn_fast_state_to_cold_at(slot, now).unwrap());
    assert!(done && !h.server.fast_path_state_unsynced(slot) && !hand_over_waits(&h, s));
    assert_eq!((peak, joining_buffer(&h), pool.allocs.load(Ordering::Acquire)), (0, 0, allocs));
    // Staging replaces the two RACK records and four SACK ranges allocated at open.
    assert_eq!(h.charged() - charged, lists - (2 * 64 + 4 * 8));
    assert_eq!(h.server.endpoint.transport_info(h.server_core()).unwrap().send_used, data.len());
    h.server.endpoint.set_embedding_charge(0);
    h.server.assert_charge_balanced();
    finish(&mut h, &pairs, &data, vec![]);
}

/// The return to the fast path takes all that is unacknowledged through a buffer. It is left out if that buffer would
/// bring pressure on the others, and the connection goes on in the stack.
#[test]
fn a_return_to_the_fast_path_takes_only_what_nobody_misses() {
    const PRESSURE: usize = FULL / 2;
    let (mut h, pairs, _) = pairs_with_chunks(1, 8_202, 4_096, |_| {}, |cfg| {
        (cfg.tcp.max_buffer_bytes, cfg.tcp.buffer_pressure_bytes, cfg.tcp.buffer_low_bytes) = (FULL, Some(PRESSURE), Some(PRESSURE / 2));
    });
    let (s, core) = (h.s, h.server_core());
    let _ = h.server.endpoint.fast_path_invalidate_slot(core_slot(&h, s));
    let data = make_pattern(2_900, 7, 3);
    assert_eq!(h.server.endpoint.write(core, &data), Ok(data.len()));
    let now = h.now;
    h.server.drive_step(now, BUDGET);
    let unacked = h.server.transport_info(s).unwrap().unacked as usize;
    assert!(!fast_ok(&h, s) && unacked != 0);
    let spare = |h: &mut FastPathHarness, octets: usize| {
        h.server.endpoint.set_embedding_charge(0);
        let left = h.server.endpoint.buffer_room() + h.server.buffer_reserve_bytes() - (FULL - PRESSURE);
        h.server.endpoint.set_embedding_charge(left - octets);
    };
    let before = returns(&h);
    for (octets, comes) in [(data.len() - 1, false), (data.len(), true)] {
        spare(&mut h, octets);
        let charged = h.charged();
        h.server.maybe_graduate_fast_path(core);
        assert_eq!((returns(&h) - before, fast_ok(&h, s)), (u64::from(comes), comes), "{octets} octets to spare");
        // The buffer is gone again. What is left is the chunk that the flights lie in now.
        assert_eq!(h.charged() - charged, if comes { 4_096 } else { 0 });
        assert!(comes || h.server.stack_counters().memory_pressures == 0);
        h.server.assert_charge_balanced();
    }
    h.server.endpoint.set_embedding_charge(0);
    finish(&mut h, &pairs, &data, vec![]);
}

/// A small write in pieces is joined in a buffer of one segment, which stays and counts. Without room for it the write
/// goes the general way, where at a full limit a part of it may be taken, as of any write.
#[test]
fn a_write_in_pieces_asks_once_for_the_buffer_that_joins_it() {
    let (mut h, pairs) = pairs(1, 8_203, |_| {}, |cfg| (cfg.tcp.max_buffer_bytes, cfg.tcp.buffer_pressure_bytes) = (FULL, Some(FULL)));
    let (s, segment) = (h.s, FAST_PATH_RETX_SLOT_BYTES);
    let write = |h: &mut FastPathHarness| {
        let now = h.now;
        let slices = [std::io::IoSlice::new(b"in "), std::io::IoSlice::new(b"pieces")];
        let taken = h.server.write_turn_vectored(s, &slices, true, || now).unwrap().0;
        h.server.assert_charge_balanced();
        taken
    };
    leave_room(&mut h, segment - 1);
    let first = write(&mut h);
    assert!((3..=9).contains(&first) && joining_buffer(&h) == 0, "{first}");
    h.server.endpoint.set_embedding_charge(0);
    for _ in 0..2 {
        assert_eq!((write(&mut h), joining_buffer(&h)), (9, segment));
    }
    let data = [&b"in pieces"[..first], b"in piecesin pieces"].concat();
    finish(&mut h, &pairs, &data, vec![]);
}

/// Flights in many chunks, frames that get lost, and a budget that stays full: everybody goes on all the same.
#[test]
fn nobody_stands_still_for_want_of_a_buffer_that_joins_flights() {
    for seed in 0..12u16 {
        let (n, len) = (1 + usize::from(seed % 3), [14_000, 30_000, 60_000, 90_000][usize::from(seed / 3)]);
        let data = make_pattern(len, 7, 3);
        let (mut h, pairs, _) = pairs_with_chunks(n, 8_210 + seed, 4_096, |_| {}, |cfg| cfg.tcp.max_buffer_bytes = 2 * FULL);
        for &(_, s) in &pairs { send(&mut h, s, &data); }
        assert!(pairs.iter().any(|&(_, s)| to_join(&h, core_slot(&h, s)) != 0));
        h.server.endpoint.set_embedding_charge(2 * FULL);
        h.server.endpoint.fast_path_invalidate_all();
        // Every third frame of what is under way is lost.
        let mut k = 0;
        h.to_client.borrow_mut().retain(|_| { k += 1; k % 3 != usize::from(seed) % 3 });
        arrive_without_memory(&mut h, &pairs, &data, vec![], 5_000);
        assert_eq!(joining_buffer(&h), 0);
    }
}

/// The most that is really allocated at any moment inside a hand-over, against the room there was, also if the
/// device keeps the chunks.
#[test]
fn a_hand_over_allocates_no_more_than_the_room() {
    const LIMIT: usize = 1 << 20;
    let (mut worst, mut done, mut refused) = (isize::MIN, 0, 0);
    for len in [14_000, 60_000, 200_000] {
        for (chunk, keeps) in [(4_096, false), (16_384, false), (16_384, true)] {
            for step in 0..45 {
                let mut h = FastPathHarness::builder().connect(false).port(8_510)
                    .server_tso(Some(default_bulk_tso_caps(true))).server_chunks(chunk, 4_096)
                    .build_with(
                        |cfg| (cfg.tcp.connection.adaptive_ack, cfg.tcp.connection.delayed_ack_us) = (false, 0),
                        |cfg| {
                            (cfg.tcp.connection.send_capacity, cfg.tcp.connection.send_capacity_max) = (262_144, 0);
                            (cfg.tcp.max_buffer_bytes, cfg.tcp.buffer_pressure_bytes, cfg.tcp.buffer_low_bytes) = (LIMIT, Some(LIMIT), Some(LIMIT - 1));
                        },
                    );
                let (c, s) = h.connect_n(1, true)[0];
                let (mut left, mut got) = (400_000, 0);
                while got < 400_000 {
                    if left != 0 && let Ok(w) = h.server.try_write(s, &vec![0; left], WriteOptions::default()) { left -= w.accepted; }
                    h.step(1_000);
                    got += read_all_len(&mut h.client, c).len();
                }
                for _ in 0..3 { h.step(1_000); }
                h.server_stats.hold_chunks.set(keeps);
                h.server.write_whole(s, &make_pattern(len, 7, 3), WriteOptions::default());
                let now = h.now;
                h.server.push_step(s, now);
                let room = step * len / 20;
                h.server.endpoint.set_embedding_charge(0);
                let all = h.server.endpoint.buffer_room();
                h.server.endpoint.set_embedding_charge(all - room.min(all));
                let free = (LIMIT - h.charged()) as isize;
                let ((), out) = refuse::peak(|| { let _ = h.server.sync_conn_fast_state_to_cold_at(core_slot(&h, s), now).unwrap(); });
                let left = !h.server.endpoint.fast_path_slot_hot(core_slot(&h, s)).is_some_and(|hot| hot.fast_ok()) && !h.server.is_fast_path_handoff_pending(core_slot(&h, s));
                if left { done += 1 } else { refused += 1 }
                worst = worst.max(out - free);
                assert!(h.charged() <= LIMIT);
                h.server.assert_charge_balanced();
                h.server.endpoint.set_embedding_charge(0);
                h.server_stats.hold_chunks.set(false);
            }
        }
    }
    assert!(worst <= 0, "{worst} octets beyond the room");
    assert!(done > 10 && refused > 10, "done {done}, refused {refused}");
}

/// The same for a return that copies all that is unacknowledged and takes chunks for it.
#[test]
fn a_return_of_a_whole_flight_allocates_no_more_than_the_room() {
    const LIMIT: usize = 1 << 20;
    let (mut worst, mut done, mut refused, mut ended) = (isize::MIN, 0, 0, 0);
    for len in [2_900, 14_000, 40_000, 80_000] {
        for (chunk, keeps) in [(4_096, false), (16_384, false), (16_384, true)] {
            if chunk == 4_096 && len > 14_000 { continue; }
            for step in 0..60 {
                let mut h = FastPathHarness::builder().connect(false).port(8_540)
                    .server_tso(Some(default_bulk_tso_caps(true))).server_chunks(chunk, 4_096)
                    .build_with(
                        |cfg| (cfg.tcp.connection.adaptive_ack, cfg.tcp.connection.delayed_ack_us) = (false, 0),
                        |cfg| {
                            (cfg.tcp.connection.send_capacity, cfg.tcp.connection.send_capacity_max) = (262_144, 0);
                            (cfg.tcp.max_buffer_bytes, cfg.tcp.buffer_pressure_bytes, cfg.tcp.buffer_low_bytes) = (LIMIT, Some(LIMIT), Some(LIMIT - 1));
                        },
                    );
                let (c, s) = h.connect_n(1, true)[0];
                let (mut left, mut got) = (400_000, 0);
                while got < 400_000 {
                    if left != 0 && let Ok(w) = h.server.try_write(s, &vec![0; left], WriteOptions::default()) { left -= w.accepted; }
                    h.step(1_000);
                    got += read_all_len(&mut h.client, c).len();
                }
                for _ in 0..3 { h.step(1_000); }
                let core = h.server.connections[s.slot()].value.as_ref().unwrap().core;
                let _ = h.server.endpoint.fast_path_invalidate_slot(core_slot(&h, s));
                h.server_stats.hold_chunks.set(keeps);
                let data = make_pattern(len, 7, 3);
                assert_eq!(h.server.endpoint.write(core, &data), Ok(len));
                let now = h.now;
                h.server.drive_step(now, BUDGET);
                let fast = |h: &FastPathHarness| h.server.endpoint.fast_path_slot_hot(core_slot(h, s)).is_some_and(|hot| hot.fast_ok());
                assert!(!fast(&h));
                let room = step * len / 15;
                h.server.endpoint.set_embedding_charge(0);
                let all = h.server.endpoint.buffer_room();
                h.server.endpoint.set_embedding_charge(all - room.min(all));
                let free = (LIMIT - h.charged()) as isize;
                let ((), out) = refuse::peak(|| { h.server.connections[s.slot()].value.as_mut().unwrap().write_waiting = None; h.server.maybe_graduate_fast_path(core); });
                if fast(&h) { done += 1 } else {
                    refused += 1;
                }
                worst = worst.max(out - free);
                assert!(h.charged() <= LIMIT, "{len} {chunk} {step}");
                h.server.assert_charge_balanced();
                h.server.endpoint.set_embedding_charge(0);
                h.server_stats.hold_chunks.set(false);
                // The data still arrives, and nobody has ended the connection.
                let mut got = Vec::new();
                for _ in 0..500 {
                    h.step(1_000);
                    got.extend(read_all_len(&mut h.client, c));
                    if got.len() == len { break; }
                }
                ended += usize::from(got != data);
            }
        }
    }
    assert!(worst <= 0 && ended == 0, "{worst} octets beyond the room, {ended} without all data");
    assert!(done > 10 && refused > 10, "done {done}, refused {refused}");
}

/// A buffer that is too small goes before the larger one comes, so a step has room for as much as its buffer had.
#[test]
fn a_larger_buffer_comes_only_after_the_smaller_one_has_gone() {
    let mut h = FastPathHarness::builder().connect(false).port(8_541).build();
    let endpoint = &mut h.server.endpoint;
    let mut buffer = Vec::new();
    assert!(crate::fast_path_core::scratch_with_room(endpoint, &mut buffer, 1_000, ntcp::Endpoint::take));
    let rest = endpoint.buffer_room() - 500;
    let taken = endpoint.take(rest).unwrap();
    endpoint.settle(taken, 0, rest);
    let (there, peak) = refuse::peak(|| crate::fast_path_core::scratch_with_room(endpoint, &mut buffer, 1_460, ntcp::Endpoint::take));
    assert_eq!((there, buffer.capacity(), peak, endpoint.buffer_room()), (true, 1_460, 460, 40));
    crate::fast_path_core::free_scratch(endpoint, &mut buffer);
    endpoint.settle(ntcp::Taken::default(), rest, 0);
}

/// The one connection of a server fills the window while the program doesn't read, until there is no memory
/// for more and the window is taken back; the later segments behind the first refused one are lost on the way.
/// Then the program reads and answers. The answer keeps the connection
/// on the fast path, but the peer sends its ACK from the old right edge, so the stack has to take it, and
/// finds no memory for the answer. The ACK has to count nevertheless. If it doesn't, the peer's first
/// repeat only brings it again, and its data wait for the second one.
#[test]
fn an_ack_from_beyond_a_smaller_window_ends_the_wait_for_memory() {
    use crate::test_support::parse_eth_ipv4_tcp;

    fn check(room: usize, tlp: bool) -> (u64, u64) {
        let (mut h, pairs) = pairs(1, 7_650, |cfg| cfg.tcp.connection.tlp = tlp, |_| {});
        let ((c, s), data) = (pairs[0], make_pattern(40_000, 7, 3));
        // Others hold the rest of the memory all along.
        let free = h.server.endpoint.buffer_room();
        h.server.endpoint.set_embedding_charge(free - room);
        let now = h.now;
        let request = h.client.send_progress(c).unwrap();
        h.client.write_whole(c, &data, WriteOptions::default());
        h.client.push_step(c, now);
        // Drop frames behind the first refused segment before the server sees them.
        let step_lost_after_refusal = |h: &mut FastPathHarness| {
            let now = h.tick(500);
            h.client.drive_step(now, BUDGET);
            let mut frames: VecDeque<_> = h.to_server.borrow_mut().drain(..).collect();
            let mut drove = false;
            while let Some(frame) = frames.pop_front() {
                if h.server.stack_counters().drops[ntcp::DropReason::ProtoMem] != 0 {
                    break;
                }
                h.to_server.borrow_mut().push_back(frame);
                h.server.drive_step(now, BUDGET);
                drove = true;
            }
            if !drove {
                h.server.drive_step(now, BUDGET);
            }
        };
        for _ in 0..3 { step_lost_after_refusal(&mut h); }

        // The advancing ACK closes the window. Only the head timeout is visible until it reopens.
        let info = h.client.transport_info(c).unwrap();
        assert!(info.unacked > 1);
        let rto = h.now + us_to_ticks(&h.client, info.rto_us);
        let interval = 2 * info.rtt_us.unwrap() + h.client.config().tcp.connection.tlp_timer_margin_us;
        let pto = h.now + us_to_ticks(&h.client, interval);
        assert!(pto < rto);
        assert_eq!(h.client.next_deadline(), Some(rto));
        step_lost_after_refusal(&mut h);

        let begin = h.now;
        assert!(
            h.server.stack_counters().drops[ntcp::DropReason::ProtoMem] > 0,
            "no memory refusal with room for {room} octets"
        );
        let mut got = read_all_len(&mut h.server, s);
        assert!(got.len() < data.len(), "there was room for all");
        h.server.push_step(s, begin);
        h.server.write_whole(s, &[7; 100], WriteOptions::default());
        h.server.push_step(s, begin);
        assert!(fast_ok(&h, s));

        // Look between the two drives of the first step. Only the ACK of the answer can find
        // the hand-over blocked here, before the client repeats any data.
        let now = h.tick(500);
        h.client.drive_step(now, BUDGET);
        {
            let frames = h.to_server.borrow();
            assert_eq!(frames.len(), 1, "room {room}");
            let (seq, flags, payload) = parse_eth_ipv4_tcp(&frames[0]).unwrap();
            assert!(flags & ntcp::wire::ACK != 0 && payload.is_empty());
            let hot = h.server.endpoint.fast_path_slot_hot(core_slot(&h, s)).unwrap();
            let ceiling = u32::from(hot.rcv_wnd_wire) << h.server.transport_info(s).unwrap().receive_window_scale;
            let ahead = seq.wrapping_sub(hot.rcv_nxt);
            assert!(ahead > ceiling && ahead < 1 << 31, "ACK {ahead} ahead, window at most {ceiling}, room {room}");
        }
        let reason = ntcp::DropReason::FastPathSyncPending;
        let before = h.server.stack_counters().drops[reason];
        let acked = acknowledged(&h, s);
        h.server.drive_step(now, BUDGET);
        assert!(h.server.stack_counters().drops[reason] > before, "no blocked hand-over with room for {room} octets");
        assert_eq!(acknowledged(&h, s), acked + 100, "room {room}");
        assert_eq!(h.client.endpoint.loss_counters().retransmitted_segments, 0);

        // Nothing a tick early. At expiry the probe repeats the tail, the timeout the head.
        let due = h.client.next_deadline().unwrap();
        assert!(due > h.now);
        h.client.drive_step(due - 1, BUDGET);
        assert!(h.to_server.borrow().is_empty());
        h.now = due;
        h.client.drive_step(h.now, BUDGET);
        {
            let frames = h.to_server.borrow();
            assert_eq!(frames.len(), 1);
            let (seq, _, payload) = parse_eth_ipv4_tcp(&frames[0]).unwrap();
            assert_eq!(h.client.now(), if tlp { pto } else { rto }, "room {room}, tlp {tlp}");
            let mss = info.mss as usize;
            let start = if tlp { (data.len() - 1) / mss * mss } else { got.len() };
            let expected = &data[start..(start + mss).min(data.len())];
            assert_eq!(seq, request.next_write_sequence.wrapping_add(start as u32));
            assert_eq!(payload, expected);
        }
        h.server.drive_step(h.now, BUDGET);

        // Keep the 250 ms delivery bound through receipt of the last ACK.
        let limit = begin + us_to_ticks(&h.server, 250_000);
        got.extend(read_all_len(&mut h.server, s));
        while got.len() < data.len() || h.client.transport_info(c).unwrap().unacked != 0 {
            h.step(500);
            assert!(h.now < limit, "room {room}, tlp {tlp}");
            got.extend(read_all_len(&mut h.server, s));
        }
        assert_eq!(got, data);
        assert_eq!(read_all_len(&mut h.client, c), [7; 100]);

        // Nothing left in either direction, even when another RTO has passed.
        let quiet = h.tick(info.rto_us);
        for (net, id) in [(&mut h.client, c), (&mut h.server, s)] {
            let info = net.transport_info(id).unwrap();
            assert_eq!((info.unacked, info.send_used, info.receive_used), (0, 0, 0));
            let report = net.drive(quiet, BUDGET).unwrap();
            assert_eq!((report.received, report.transmitted), (0, 0));
        }
        let loss = h.client.endpoint.loss_counters();
        let expected = if tlp { (0, 1) } else { (1, 0) };
        assert_eq!((loss.timeouts, loss.loss_probes), expected, "room {room}, tlp {tlp}");
        let acks = (h.client.send_progress(c).unwrap().acknowledged, acknowledged(&h, s));
        assert_eq!(acks, (request.acknowledged + data.len() as u64, acked + 100));
        acks
    }

    assert_eq!(check(8_000, false), check(8_000, true), "room 8000");
    check(12_000, true);
    check(20_000, true);
}

#[test]
fn parked_retry_tail_into_a_smaller_window() {
    check_parked_retry(ParkedRetry::Tail, true);
}

#[test]
fn parked_retry_head_after_an_ack_of_the_persist_probe() {
    check_parked_retry(ParkedRetry::AfterPersist, true);
}

#[test]
fn parked_retry_first_head_into_a_smaller_window() {
    check_parked_retry(ParkedRetry::FirstHead, false);
}

#[test]
fn parked_retry_ordinary_resend_cannot_repeat_beyond_the_window() {
    check_parked_retry(ParkedRetry::RepeatedHead, true);
}

#[test]
fn parked_retry_head_after_a_smaller_reopen_before_handoff() {
    check_parked_retry(ParkedRetry::OpenHandoff, true);
}

#[test]
fn parked_retry_persist_does_not_spend_the_first_head_retry() {
    check_parked_retry(ParkedRetry::PersistHead, true);
    check_parked_retry(ParkedRetry::PersistHead, false);
    check_parked_retry(ParkedRetry::AdvancedHead, false);
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ParkedRetry {
    Tail,
    OpenHandoff,
    AfterPersist,
    FirstHead,
    RepeatedHead,
    PersistHead,
    AdvancedHead,
}

fn check_parked_retry(case: ParkedRetry, tlp: bool) {
    use crate::test_support::parse_eth_ipv4_tcp;
    use ParkedRetry::*;

    let tail = case == Tail;
    let full_segment = matches!(case, Tail | OpenHandoff | AfterPersist);
    let advance = matches!(case, AfterPersist | AdvancedHead);
    let parked_send = !matches!(case, Tail | OpenHandoff | FirstHead);
    let latched = matches!(case, PersistHead | RepeatedHead);
    let (mut h, _) = pairs(
        1,
        7_655,
        |cfg| {
            // For the smallest windows, at least one additional unit must lie outside.
            if !full_segment {
                cfg.tcp.connection.receive_capacity_max = 0;
            }
        },
        |cfg| cfg.tcp.connection.tlp = tlp,
    );
    let (s, slot) = (h.s, h.server_core_slot());
    let hot = h.server.endpoint.fast_path_slot_hot(slot).unwrap();
    let (start, mss) = (hot.snd_nxt, usize::from(hot.mss));
    let data = make_pattern(4 * mss, 7, 3);
    let acked = acknowledged(&h, s);
    send(&mut h, s, &data);
    assert!(fast_ok(&h, s));
    let mut originals = h.to_client.borrow_mut().split_off(1);
    assert_eq!(originals.len(), 3);
    let check = |h: &FastPathHarness, i: usize, n: usize| {
        let frames = h.to_client.borrow();
        assert_eq!(frames.len(), 1);
        let (seq, _, bytes) = parse_eth_ipv4_tcp(&frames[0]).unwrap();
        let pos = i * mss;
        assert_eq!((seq, bytes.len()), (start.wrapping_add(pos as u32), n));
        assert_eq!(bytes, &data[pos..pos + n]);
    };
    let now = h.tick(100);
    h.client.drive_step(now, BUDGET);
    let mut ack = h.to_server.borrow_mut().pop_front().unwrap();
    leave_room(&mut h, 2_048);
    h.to_server.borrow_mut().push_back(set_ack_window(&h, &ack, 0));
    let mut base = h.tick(100);
    h.server.drive_step(base, BUDGET);
    let hot = h.server.endpoint.fast_path_slot_hot(slot).unwrap();
    assert!(hand_over_waits(&h, s) && h.server.endpoint.fast_path_slot_sync_pending(slot));
    assert_eq!(
        (hot.peer_wnd_wire, hot.flight_bytes() as usize),
        (0, 3 * mss)
    );
    let shift =
        (hot.hot_flags & ntcp::FAST_PATH_PEER_SCALE_MASK) >> ntcp::FAST_PATH_PEER_SCALE_SHIFT;
    let unit = 1 << shift;
    let wire = if full_segment { mss.div_ceil(unit) } else { 1 };
    let room = wire * unit;
    assert!(if full_segment {
        (mss..2 * mss).contains(&room)
    } else {
        2 * room <= mss
    });
    let step = us_to_ticks(&h.server, 100);
    let ordinary = case == RepeatedHead;
    let cfg = &h.server.config().tcp.connection;
    let rto = u64::from(hot.srtt_ticks)
        + us_to_ticks(&h.server, cfg.rto_min_us).max(4 * u64::from(hot.rttvar_ticks));
    if parked_send {
        if ordinary {
            h.to_server.borrow_mut().push_back(set_ack_window(&h, &ack, 1));
            h.server.drive_step(base + step, BUDGET);
        }
        // Both PTO and RTO promotions use the latch. With TLP disabled the RTO
        // drive below sets it itself. Only ACK progress can clear it while parked.
        if latched && tlp {
            h.server
                .fast_path
                .as_deref_mut()
                .unwrap()
                .mark_handoff_pending(slot, true, false);
        }
        base += rto;
        h.server.drive_step(base, BUDGET);
        check(&h, 1, mss);
        assert_eq!(loss_triple(&h), (0, u64::from(ordinary), 1));
        if advance {
            originals.pop_front().unwrap();
            h.client.drive_step(base + step / 4, BUDGET);
            ack = h.to_server.borrow_mut().pop_front().unwrap();
        } else {
            h.to_client.borrow_mut().clear();
        }
        h.to_server.borrow_mut().push_back(set_ack_window(&h, &ack, 0));
        h.server.drive_step(base + step / 2, BUDGET);
        if advance {
            base += step / 2;
        }
        assert!(h.server.endpoint.fast_path_slot_sync_pending(slot));
        assert_eq!(
            h.server
                .endpoint
                .fast_path_slot_hot(slot)
                .unwrap()
                .peer_wnd_wire,
            0
        );
    }
    if case == OpenHandoff {
        h.to_server
            .borrow_mut()
            .push_back(set_ack_window(&h, &ack, wire as u16));
        h.server.drive_step(base + step / 2, BUDGET);
        assert!(h.server.endpoint.fast_path_slot_sync_pending(slot));
        assert_eq!(
            h.server
                .endpoint
                .fast_path_slot_hot(slot)
                .unwrap()
                .peer_wnd_wire,
            wire as u16
        );
    }
    let pending = |h: &FastPathHarness| {
        h.server
            .fast_path
            .as_ref()
            .unwrap()
            .handoff
            .is_pto_latched(slot)
    };
    assert_eq!(pending(&h), latched);
    h.server.endpoint.set_embedding_charge(0);
    h.server.drive_step(base + step, BUDGET);
    assert!(!pending(&h));
    assert!(!hand_over_waits(&h, s) && !h.server.endpoint.fast_path_slot_sync_pending(slot));
    let info = h.server.transport_info(s).unwrap();
    let head = 1 + usize::from(advance);
    assert_eq!(acknowledged(&h, s), acked + (head * mss) as u64);
    assert!(info.window_scaling_negotiated && info.send_window_scale > 0);
    assert_eq!(u32::from(info.send_window_scale), shift);
    let interval_rto = if ordinary { 2 * rto } else { rto };
    assert_eq!(us_to_ticks(&h.server, info.rto_us), interval_rto);
    let rto = base + interval_rto;
    let interval = 2 * info.rtt_us.unwrap() + h.server.config().tcp.connection.tlp_timer_margin_us;
    let due = if tail {
        base + us_to_ticks(&h.server, interval)
    } else {
        rto
    };
    let open = base + 2 * step;
    assert!(open < due && (!tail || due + step < rto));
    if case != OpenHandoff {
        assert_eq!(h.server.next_deadline(), Some(rto));
        h.to_server
            .borrow_mut()
            .push_back(set_ack_window(&h, &ack, wire as u16));
        h.server.drive_step(open, BUDGET);
    }
    assert!(!fast_ok(&h, s));
    assert_eq!(h.server.next_deadline(), Some(due));
    h.server.drive_step(due - 1, BUDGET);
    assert!(h.to_client.borrow().is_empty());
    h.server.drive_step(due, BUDGET);
    check(
        &h,
        if tail { 3 } else { head },
        if ordinary { room } else { mss },
    );
    let after = loss_triple(&h);
    assert_eq!(
        after,
        (
            u64::from(tail),
            u64::from(ordinary) + u64::from(!tail),
            1 + u64::from(parked_send)
        )
    );
    let retry = h.to_client.borrow_mut().pop_front().unwrap();
    if full_segment {
        // A late probe on the full reopen would move the retransmission timeout again.
        let deadline = Some(due + if tail { interval_rto } else { 2 * interval_rto });
        assert_eq!(h.server.next_deadline(), deadline);
        h.to_server.borrow_mut().push_back(ack);
        h.server.drive_step(due + step, BUDGET);
        assert!(h.to_client.borrow().is_empty());
        assert_eq!(loss_triple(&h), after);
        assert_eq!(h.server.next_deadline(), deadline);
    }
    // The repeated head covers only the window prefix. Its original carries the rest.
    if ordinary {
        originals.push_front(retry);
    } else {
        originals.remove(if tail { originals.len() - 1 } else { 0 }).unwrap();
        originals.push_back(retry);
    }
    h.to_client.borrow_mut().append(&mut originals);
    finish_parked_retry(&mut h, due + step, acked, &data);
}

fn finish_parked_retry(h: &mut FastPathHarness, now: u64, acked: u64, data: &[u8]) {
    h.now = now;
    finish(h, &[(h.c, h.s)], data, Vec::new());
    assert_eq!(acknowledged(h, h.s), acked + data.len() as u64);
    let info = h.server.transport_info(h.s).unwrap();
    assert_eq!((info.unacked, info.send_used), (0, 0));
}

/// A parked send into a closed window restarts the head timeout. It cannot start a tail probe.
#[test]
fn parked_window_probe_does_not_renew_a_tail_probe() {
    check_parked_window(true, false, false);
}

#[test]
fn parked_window_probe_does_not_renew_a_tail_probe_after_another_close() {
    check_parked_window(true, false, true);
}

#[test]
fn parked_window_keeps_the_probe_from_an_advancing_ack() {
    check_parked_window(false, false, false);
}

#[test]
fn parked_window_ack_after_persist_restarts_only_the_head_rto() {
    check_parked_window(true, true, true);
}

fn check_parked_window(persist: bool, advance: bool, reclose: bool) {
    use crate::test_support::parse_eth_ipv4_tcp;

    let (mut h, _) = pairs(1, 7_652, |_| {}, |_| {});
    let (s, slot) = (h.s, h.server_core_slot());
    let mss = usize::from(h.server.endpoint.fast_path_slot_hot(slot).unwrap().mss);
    let acked = acknowledged(&h, s);
    let data = make_pattern(4 * mss, 7, 3);
    send(&mut h, s, &data);
    let mut lost = h.to_client.borrow_mut().split_off(1);
    assert!(fast_ok(&h, s) && lost.len() == 3);
    let check_frame = |h: &FastPathHarness, i: usize| {
        let frames = h.to_client.borrow();
        assert_eq!(frames.len(), 1);
        let (seq, _, bytes) = parse_eth_ipv4_tcp(&frames[0]).unwrap();
        let (want, _, payload) = parse_eth_ipv4_tcp(&lost[i]).unwrap();
        assert_eq!((seq, bytes), (want, payload));
    };
    let now = h.tick(100);
    h.client.drive_step(now, BUDGET);
    let mut ack = h.to_server.borrow_mut().pop_front().unwrap();
    h.to_server.borrow_mut().push_back(set_ack_window(&h, &ack, 0));
    leave_room(&mut h, 2_048);
    let closed = h.tick(100);
    h.server.drive_step(closed, BUDGET);
    let hot = h.server.endpoint.fast_path_slot_hot(slot).unwrap();
    assert!(hand_over_waits(&h, s) && h.server.endpoint.fast_path_slot_sync_pending(slot));
    assert_eq!((hot.peer_wnd_wire, hot.flight_bytes() as usize), (0, 3 * mss));
    assert_eq!(acknowledged(&h, s), acked + mss as u64);
    assert!(h.to_client.borrow().is_empty());

    // The live RTT estimate is still with the adapter. Check it against the stack after hand-over.
    let cfg = &h.server.config().tcp.connection;
    let rto = u64::from(hot.srtt_ticks) + us_to_ticks(&h.server, cfg.rto_min_us).max(4 * u64::from(hot.rttvar_ticks));
    let step = us_to_ticks(&h.server, 100);
    let mut progress = closed;
    let mut head = closed;
    if persist {
        head += rto;
        h.server.drive_step(head, BUDGET);
        assert!(h.server.endpoint.fast_path_slot_sync_pending(slot));
        check_frame(&h, 0);
        assert_eq!(loss_triple(&h), (0, 0, 1));
        if advance {
            h.client.drive_step(head + step / 4, BUDGET);
            ack = h.to_server.borrow_mut().pop_front().unwrap();
            progress = head + step / 2;
        } else {
            h.to_client.borrow_mut().clear();
        }
        // The answer forces another refused hand-over, even if it acknowledges nothing new.
        let before = tries(&h);
        h.to_server.borrow_mut().push_back(set_ack_window(&h, &ack, 0));
        h.server.drive_step(head + step / 2, BUDGET);
        assert!(tries(&h) > before && h.server.endpoint.fast_path_slot_sync_pending(slot));
        head = head.max(progress);
    }
    let mut handoff = head + step;
    if reclose {
        // Reopening and closing again cannot postpone the head beyond its send or ACK.
        let open = handoff;
        h.to_server.borrow_mut().push_back(ack.clone());
        h.server.drive_step(open, BUDGET);
        assert_ne!(h.server.endpoint.fast_path_slot_hot(slot).unwrap().peer_wnd_wire, 0);
        h.to_server.borrow_mut().push_back(set_ack_window(&h, &ack, 0));
        h.server.drive_step(open + step / 2, BUDGET);
        handoff = open + step;
    }
    let n = if advance { 2 } else { 3 };
    assert!(h.server.endpoint.fast_path_slot_sync_pending(slot));
    assert_eq!(h.server.endpoint.fast_path_slot_hot(slot).unwrap().peer_wnd_wire, 0);
    h.server.endpoint.set_embedding_charge(0);
    h.server.drive_step(handoff, BUDGET);
    assert!(!hand_over_waits(&h, s) && !h.server.endpoint.fast_path_slot_sync_pending(slot));
    let info = h.server.transport_info(s).unwrap();
    assert_eq!((info.unacked, us_to_ticks(&h.server, info.rto_us)), (n, rto));
    let rto = head + rto;
    assert_eq!(h.server.next_deadline(), Some(rto));
    let interval = 2 * info.rtt_us.unwrap() + h.server.config().tcp.connection.tlp_timer_margin_us;
    let live = !persist;
    let pto = head + us_to_ticks(&h.server, interval);
    let open = handoff + step;
    assert!(open < pto && pto < rto);
    let room = usize::from(u16::from_be_bytes([ack[48], ack[49]])) << info.send_window_scale;
    assert!(room >= n as usize * mss);
    h.to_server.borrow_mut().push_back(ack);
    h.server.drive_step(open, BUDGET);
    assert_eq!(acknowledged(&h, s), acked + (4 - u64::from(n)) * mss as u64);
    let due = if live { pto } else { rto };
    assert_eq!(h.server.next_deadline(), Some(due));
    if !live { h.server.drive_step(pto, BUDGET); }
    h.server.drive_step(due - 1, BUDGET);
    assert!(h.to_client.borrow().is_empty());
    assert_eq!(loss_triple(&h), (0, 0, u64::from(persist)));
    h.server.drive_step(due, BUDGET);
    let index = if live { 2 } else { usize::from(advance) };
    check_frame(&h, index);
    assert_eq!(loss_triple(&h), (u64::from(live), u64::from(!live), 1 + u64::from(persist)));
    lost.remove(index).unwrap();
    if advance { lost.pop_front().unwrap(); }
    lost.push_back(h.to_client.borrow_mut().pop_front().unwrap());
    h.to_client.borrow_mut().append(&mut lost);
    finish_parked_retry(&mut h, due, acked, &data);
}

#[test]
fn parked_persist_ns_reopen_after_handoff_keeps_the_probe_rto() {
    check_parked_persist_reopen(PersistReopen::AfterHandoff);
}

#[test]
fn parked_persist_ns_reopen_before_handoff_keeps_the_probe_rto() {
    check_parked_persist_reopen(PersistReopen::WhileParked);
}

#[test]
fn parked_persist_ack_arms_only_the_exact_ack_rto() {
    check_parked_persist_reopen(PersistReopen::AfterProgress);
    check_parked_persist_reopen(PersistReopen::LateService);
}

#[test]
fn parked_blocked_persist_handoff_restarts_rto_on_pure_reopen() {
    check_parked_persist_reopen(PersistReopen::BlockedAtCap);
}

#[test]
fn parked_blocked_persist_ns_handoff_cancels_the_tied_tail_probe() {
    check_parked_persist_reopen(PersistReopen::InspectedBeforeCap);
    check_parked_persist_reopen(PersistReopen::BlockedBeforeCap);
}

#[derive(PartialEq, Eq)]
enum PersistReopen {
    AfterHandoff, WhileParked, AfterProgress, LateService,
    BlockedAtCap, InspectedBeforeCap, BlockedBeforeCap,
}

fn check_parked_persist_reopen(case: PersistReopen) {
    use crate::test_support::parse_eth_ipv4_tcp;
    use PersistReopen::*;

    let ns = |cfg: &mut NetworkConfig| cfg.tcp.connection.timebase.units_per_second = 1_000_000_000;
    let (mut h, _) = pairs(1, 7_654, ns, |cfg| {
        ns(cfg);
        cfg.tcp.connection.rto_min_us = 200_000;
    });
    let (s, slot) = (h.s, h.server_core_slot());

    // Save a real ACK at SND.UNA. Closing the window must not advance the head timer.
    send(&mut h, s, b"a");
    let now = h.tick(100);
    h.client.drive_step(now, BUDGET);
    let mut ack = h.to_server.borrow().front().unwrap().clone();
    h.server.drive_step(now, BUDGET);
    assert_eq!(h.read_client_str(), b"a");
    let initial = h.server.send_progress(s).unwrap();
    let mss = usize::from(h.server.endpoint.fast_path_slot_hot(slot).unwrap().mss);
    let advance = matches!(case, AfterProgress | LateService);
    let n = if advance { 2 } else { 1 };
    let data = make_pattern(n * mss, 7, 3);
    let whole = h.tick(100);
    if !advance { h.now += 999; }
    let sent = h.now;
    send(&mut h, s, &data);
    let fp = h.server.fast_path.as_ref().unwrap();
    let first = fp.conn_tx_fifo[slot as usize].head;
    assert_eq!(fp.retx_ring.as_ref().unwrap().flight_slice(first).tx_instant, sent);
    assert!(fast_ok(&h, s));
    assert_eq!(h.to_client.borrow().len(), n);
    h.to_client.borrow_mut().clear();
    leave_room(&mut h, 1_024);
    h.to_server.borrow_mut().push_back(set_ack_window(&h, &ack, 0));
    h.server.drive_step(sent + 100_000, BUDGET);
    let hot = h.server.endpoint.fast_path_slot_hot(slot).unwrap();
    assert!(hand_over_waits(&h, s) && h.server.endpoint.fast_path_slot_sync_pending(slot));
    assert_eq!((hot.peer_wnd_wire, hot.flight_bytes() as usize), (0, data.len()));
    assert_eq!(acknowledged(&h, s), initial.acknowledged);
    let cfg = &h.server.config().tcp.connection;
    let rto = u64::from(hot.srtt_ticks) + us_to_ticks(&h.server, cfg.rto_min_us).max(4 * u64::from(hot.rttvar_ticks));
    assert!(cfg.tlp && us_to_ticks(&h.server, cfg.peer_max_ack_delay_us) > rto);

    // With one flight the parked timer sees whole microseconds. Its persist probe can
    // therefore precede the exact single-packet PTO cap in the retransmission ring.
    assert_eq!(u64::from(hot.last_tx_us) * 1_000, whole);
    let probe = whole + rto;
    h.server.endpoint.advance_clock(probe - 1).unwrap();
    assert_eq!(h.server.endpoint.fast_path_parked_timer(slot, false), ntcp::FastPathParkedTimer::Waits);
    if matches!(case, BlockedAtCap | InspectedBeforeCap | BlockedBeforeCap) {
        let cap = sent + rto;
        assert_eq!(cap - probe, 999);
        let selected = case != InspectedBeforeCap;
        if selected {
            // Only Due reaches the device. Refuse that attempt without recording a parked send.
            let before = h.server.stack_counters().backend_backpressure;
            h.server_stats.tx_block_remaining.set(1);
            h.server.drive_step(if case == BlockedAtCap { cap } else { probe }, BUDGET);
            assert_eq!(h.server_stats.tx_block_remaining.get(), 0);
            assert_eq!(h.server.stack_counters().backend_backpressure, before + 1);
            assert!(hand_over_waits(&h, s) && h.server.endpoint.fast_path_slot_sync_pending(slot));
            assert_eq!(h.server.endpoint.fast_path_slot_hot(slot).unwrap().peer_wnd_wire, 0);
            assert!(h.to_client.borrow().is_empty());
            assert_eq!(loss_triple(&h), (0, 0, 0));
        }
        h.server.endpoint.set_embedding_charge(0);
        let (open, budget) = if case == BlockedAtCap {
            // Skip cold timers so they can't reselect a persist lost at handoff before RX.
            h.to_server.borrow_mut().push_back(ack);
            (cap + 100_000, WorkBudget { timers: 0, ..BUDGET })
        } else {
            // Fit both steps inside the gap, with no cold timer or output service between them.
            let promotions = h.server.fast_path_stats().pto_promotions;
            assert!(h.server.sync_conn_fast_state_to_cold_at(slot, probe + 500).unwrap());
            assert_eq!(h.server.fast_path_stats().pto_promotions, promotions + u64::from(selected));
            assert!(!hand_over_waits(&h, s) && !h.server.endpoint.fast_path_slot_sync_pending(slot));
            let end = 14 + usize::from(u16::from_be_bytes([ack[16], ack[17]]));
            let tcp = ntcp_ip::PlainTcp::parse_header_only(&ack[14..end]).unwrap();
            let open = probe + 600;
            assert_eq!(h.server.endpoint.input(open, tcp.ip(), tcp.payload()), Ok(ntcp::InputDisposition::Processed));
            (open, BUDGET)
        };
        h.server.drive_step(open, budget);
        assert!(!hand_over_waits(&h, s) && !h.server.endpoint.fast_path_slot_sync_pending(slot));
        assert_eq!(acknowledged(&h, s), initial.acknowledged);
        assert_eq!(h.server.transport_info(s).unwrap().unacked, 1);
        // Mere inspection preserves the live tie. Selection cancels it and restarts the head.
        let due = if selected { open + rto } else { cap };
        let deadline = h.server.next_deadline();
        if selected { h.server.drive_step(open.max(cap), BUDGET); }
        assert_eq!((deadline, loss_triple(&h), h.to_client.borrow().len()), (Some(due), (0, 0, 0), 0));
        h.server.drive_step(due - 1, BUDGET);
        assert!(h.to_client.borrow().is_empty());
        h.server.drive_step(due, BUDGET);
        assert_eq!(loss_triple(&h), (u64::from(!selected), u64::from(selected), 1));
        assert_eq!(h.to_client.borrow().len(), 1);
        return finish_parked_retry(&mut h, due, initial.acknowledged, &data);
    }
    h.server.drive_step(probe, BUDGET);
    assert_eq!(loss_triple(&h), (0, 0, 1));
    assert_eq!(h.to_client.borrow().len(), 1);
    {
        let frames = h.to_client.borrow();
        let (seq, _, bytes) = parse_eth_ipv4_tcp(&frames[0]).unwrap();
        assert_eq!((seq, bytes), (initial.next_write_sequence, &data[..mss]));
    }
    let (open, due) = if advance {
        // A sub-microsecond ACK anchors the head exactly, even across a late pure reopen.
        let at_ack = probe / 1_000 * 1_000 + if case == LateService { 50_000 } else { 50_999 };
        h.client.drive_step(probe + 25_000, BUDGET);
        ack = h.to_server.borrow_mut().pop_front().unwrap();
        h.to_server.borrow_mut().push_back(set_ack_window(&h, &ack, 0));
        h.server.drive_step(at_ack, BUDGET);
        let hot = h.server.endpoint.fast_path_slot_hot(slot).unwrap();
        assert_eq!((hot.peer_wnd_wire, hot.flight_bytes() as usize), (0, mss));
        assert_eq!(acknowledged(&h, s), initial.acknowledged + mss as u64);
        (at_ack + 100_000_000, at_ack + rto)
    } else {
        h.to_client.borrow_mut().clear();
        let open = probe + 500;
        if case == AfterHandoff {
            h.server.endpoint.set_embedding_charge(0);
            h.server.drive_step(open - 100, BUDGET);
            assert!(!hand_over_waits(&h, s));
            assert_eq!(h.server.next_deadline(), Some(probe + rto));
        }
        (open, probe + rto)
    };
    h.to_server.borrow_mut().push_back(ack);
    h.server.drive_step(open, BUDGET);
    if case != AfterHandoff {
        assert!(hand_over_waits(&h, s) && h.server.endpoint.fast_path_slot_sync_pending(slot));
        assert_ne!(h.server.endpoint.fast_path_slot_hot(slot).unwrap().peer_wnd_wire, 0);
        h.server.endpoint.set_embedding_charge(0);
        h.server.drive_step(open + 100, BUDGET);
    }
    assert!(!hand_over_waits(&h, s) && !h.server.endpoint.fast_path_slot_sync_pending(slot));
    assert_eq!(h.server.transport_info(s).unwrap().unacked, 1);
    assert!(h.to_client.borrow().is_empty());
    let offset = (n - 1) * mss;
    assert_eq!(acknowledged(&h, s), initial.acknowledged + offset as u64);
    if !advance {
        let deadline = h.server.next_deadline();
        let cap = sent + rto;
        assert_eq!(cap - probe, 999);
        h.server.drive_step(cap, BUDGET);
        assert_eq!((deadline, loss_triple(&h), h.to_client.borrow().len()), (Some(due), (0, 0, 1), 0));
    }
    assert_eq!(h.server.next_deadline(), Some(due));
    h.server.drive_step(due - 1, BUDGET);
    assert!(h.to_client.borrow().is_empty());
    let service = if case == LateService { open + rto } else { due };
    h.server.drive_step(service, BUDGET);
    assert_eq!(loss_triple(&h), (0, 1, 2));
    let frames = h.to_client.borrow();
    assert_eq!(frames.len(), 1);
    let (seq, _, bytes) = parse_eth_ipv4_tcp(&frames[0]).unwrap();
    assert_eq!((seq, bytes), (initial.next_write_sequence.wrapping_add(offset as u32), &data[offset..]));
    drop(frames);
    finish_parked_retry(&mut h, service, initial.acknowledged, &data);
}
