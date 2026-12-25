use super::*;
use crate::connection::test_support::{commit_reserved, select_and_commit};
use crate::test_support::make_seg;

fn ck(b: &[u8]) -> wire::FastOpenCookie { wire::FastOpenCookie::new(b).unwrap() }
fn cparse(b: &[u8]) -> wire::Segment<'_> { wire::parse(ip(tuple()), b).unwrap() }
fn prep_tfo(a: &mut Connection, c: &[u8], mss: u16, data: &[u8]) -> usize {
    let mut cache = crate::fast_open::FastOpen::new().unwrap();
    cache.learn(0, tuple().local.ip(), tuple().remote.ip(), ck(c), Some(mss));
    a.prepare_fast_open(cache.get(0, 100, tuple().local.ip(), tuple().remote.ip()), data).unwrap()
}
fn client(iss: u32, size: usize) -> Connection {
    let mut cfg = config(8192, 536); (cfg.timestamps, cfg.sack) = (true, true);
    let mut a = Connection::active(tuple(), cfg, iss, 0).unwrap(); assert_eq!(prep_tfo(&mut a, &[7; 8], 536, &vec![42; size]), size); a
}
fn peer_seg(seq: u32, ack: u32, flags: u8, wnd: u16, opts: wire::Options, data: &[u8]) -> wire::Segment<'_> { make_seg(tuple().remote.port(), tuple().local.port(), seq, ack, flags, wnd, opts, data) }
fn loc_seg(seq: u32, flags: u8, opts: wire::Options, data: &[u8]) -> wire::Segment<'_> { make_seg(tuple().local.port(), tuple().remote.port(), seq, 0, flags, 8192, opts, data) }
fn synack_with_payload(a: &mut Connection, acked: u32, now: u64, data: &[u8]) {
    let opts = wire::Options { mss: Some(536), sack_permitted: true, timestamps: Some((0, a.timestamp_value(0))), fast_open: Some(ck(&[8; 8])), ..Default::default() };
    a.input(now, &peer_seg(999, a.iss.wrapping_add(1 + acked).0, SYN | ACK, 8192, opts, data)).unwrap();
}
fn synack(a: &mut Connection, acked: u32, now: u64) { synack_with_payload(a, acked, now, &[]); }
fn selected_packet(a: &mut Connection, now: &mut u64, res: bool) -> Option<Vec<u8>> {
    let mut b = vec![0; 2048]; let n = a.transmit_selected(*now, &mut b, res).unwrap()?;
    if res { commit_reserved(a, *now + 10); } *now += 100; b.truncate(n); Some(b)
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-3
//= type=test
//= reason=Deliberate capacity-bound deviation from literal single-packet wording: rejected or partially acknowledged SYN data is repaired starting in the first ACK up to newly learned peer MSS, effective path MSS, peer rwnd, and negotiated cwnd, with any remaining bytes sent sequentially as window and ACKs allow (verified by fast_open_connection_tests, public_first_ack_capacity_conflicts_and_receiver_driven_completion, and native_rejected_syn_repair_uses_first_ack_and_negotiated_capacity). Emitting all unacknowledged SYN data in a single first ACK would violate TCP MSS, rwnd, and cwnd limits.
//# 4. The client sends an ACK acknowledging the SYN and the server data. If the client's data is not
//# acknowledged, the client retransmits the data in the ACK packet.
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//# 1. Send a SYN packet.
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//# 2. Advance to SYN-SENT state and update SND.NXT to include the data accordingly.
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//# 2. Send an ACK packet. Set acknowledgment number to RCV.NXT and include the data after SND.UNA if
//# data is available.
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//# 3. Advance to the ESTABLISHED state.
#[test]
fn syn_data_ack_bounds_wrap_partial_retry_and_flush() {
    for iss in [100, u32::MAX - 4] {
        for acked in [0, 3, 12] {
            let mut a = client(iss, 12);
            assert_eq!(a.transmit(0, &mut [0; 19]), Err(Error::OutputTooSmall));
            let bytes = packet(&mut a, 0);
            let syn = cparse(&bytes);
            assert_eq!((syn.header.sequence, syn.header.flags & (SYN | ACK | PSH), syn.payload, a.flight(), a.state(), a.snd_nxt, a.data_flight(), a.last_output_range, a.flush().unwrap()),
                (iss, SYN, &[42; 12][..], 13, State::SynSent, Seq(iss.wrapping_add(13)), 12, Some(TxStreamRange { start: 0, end: 12 }), 0));
            synack_with_payload(&mut a, acked, 1000, b"response");
            let mut resp = [0; 8];
            assert_eq!((a.read(&mut resp), &resp, a.congestion.ack_history(), a.state(), a.transport_info().syn_data_fully_acked, a.acknowledged),
                (Ok(8), b"response", Some((Seq(iss), Seq(iss).wrapping_add(1 + acked))), State::Established, acked == 12, acked as u64));
            let rbytes = packet(&mut a, 1000);
            let repair = cparse(&rbytes);
            assert_eq!((repair.header.flags & (SYN | ACK), repair.header.acknowledgment, repair.payload.len(), repair.header.flags & PSH != 0),
                (ACK, 1008, 12 - acked as usize, acked != 12));
            if acked != 12 { assert!(repair.header.sequence == iss.wrapping_add(1 + acked) && a.sample.is_none()); }
        }
        let mut a = client(iss, 12); packet(&mut a, 0); synack(&mut a, 13, 1000);
        assert_eq!((a.state(), a.acknowledged, a.send.len(), a.fast_open_learned.is_none()), (State::SynSent, 0, 12, true));
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-7.1
//= type=test
//# The TFO protocol deals with this problem by falling back to the regular TCP handshake and
//# retransmitting the SYN without data or cookie options after the initial SYN timeout.
#[test]
fn timeout_bare_syn_retains_data_and_karn() {
    let mut a = client(u32::MAX - 2, 12); packet(&mut a, 0);
    let dl = a.next_deadline().unwrap(); a.timeout(dl).unwrap();
    let bytes = packet(&mut a, dl); let syn = cparse(&bytes);
    assert!(syn.header.flags & SYN != 0 && syn.payload.is_empty() && syn.options.fast_open.is_none() && a.send.len() == 12 && a.sample.is_none());
    synack(&mut a, 0, dl + 1000);
    let rbytes = packet(&mut a, dl + 1000); let repair = cparse(&rbytes);
    assert_eq!((repair.payload, repair.header.flags & PSH != 0), (&[42; 12][..], true));
    let mut b = client(100, 12);
    b.transmit_selected(0, &mut [0; 2048], true).unwrap().unwrap();
    let mut d = b.last_departure.unwrap();
    assert!(d.syn && d.stream && d.start == 100);
    b.accept_reserved_output(10_000, &mut d, 0, 12, true).unwrap();
    assert_eq!(b.rack.head_transmission(Seq(101)).unwrap().0, Seq(113));
    synack(&mut b, 12, 30_000);
    assert_eq!((b.rtt.srtt(), b.acknowledged), (Some(20_000), 12));
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//# a. If the SYN packet does not have enough option space for the Fast Open option, abort TFO and fall
//# back to the regular 3WHS.
#[test]
fn option_lengths_small_path_and_timestamp_credit() {
    for len in [4, 8, 12, 16] {
        let mut a = client(100, 0); prep_tfo(&mut a, &[1; 16][..len], 536, &[1; 496]);
        let bytes = packet(&mut a, 0); let syn = cparse(&bytes);
        assert!(syn.options.fast_open.unwrap().as_bytes().len() == len && syn.options.sack_permitted && syn.raw_options.len() + syn.payload.len() <= 536);
    }
    let mut a = client(100, 12); a.config.timestamp_bytes_per_tick = 1;
    assert!(cparse(&packet(&mut a, 0)).payload.is_empty() && (a.send.len(), a.snd_nxt) == (12, Seq(101)));
    let mut a = client(100, 12); a.send_ip_payload_limit = 44;
    let bytes = packet(&mut a, 0); let syn = cparse(&bytes);
    assert!(syn.payload.is_empty() && syn.options.fast_open.is_none() && bytes.len() <= 44);
    synack(&mut a, 0, 1000);
    let abytes = packet(&mut a, 1000); let ack = cparse(&abytes);
    assert_eq!((ack.header.flags & (SYN | ACK), ack.payload), (ACK, &[42; 12][..]));
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-3
//= type=test
//= reason=Deliberate capacity-bound deviation from literal single-packet wording: rejected or partially acknowledged SYN data is repaired starting in the first ACK up to newly learned peer MSS, effective path MSS, peer rwnd, and negotiated cwnd, with any remaining bytes sent sequentially as window and ACKs allow (verified by fast_open_connection_tests, public_first_ack_capacity_conflicts_and_receiver_driven_completion, and native_rejected_syn_repair_uses_first_ack_and_negotiated_capacity). Emitting all unacknowledged SYN data in a single first ACK would violate TCP MSS, rwnd, and cwnd limits.
//# 4. The client sends an ACK acknowledging the SYN and the server data. If the client's data is not
//# acknowledged, the client retransmits the data in the ACK packet.
fn repair_obeys_negotiated_window(reserved: bool) {
    for iss in [100, u32::MAX - 100] {
        for acked in [0, 13] {
            let (mut a, mut now) = (client(iss, 496), 0);
            selected_packet(&mut a, &mut now, reserved).unwrap();
            let opts = wire::Options { mss: Some(64), timestamps: Some((0, a.timestamp_value(0))), sack_permitted: true, ..Default::default() };
            a.input(1000, &peer_seg(999, iss.wrapping_add(1 + acked), SYN | ACK, 8192, opts, &[])).unwrap();
            assert_eq!((a.mss, a.congestion.cwnd()), (52, 208));
            now = 2000;
            let mut sent = 0;
            while let Some(b) = selected_packet(&mut a, &mut now, reserved) {
                let p = cparse(&b);
                assert_eq!(p.header.sequence, iss.wrapping_add(1 + acked + sent));
                sent += p.payload.len() as u32;
            }
            assert_eq!((sent, a.fast_open_retry), (208, Some((Seq(iss.wrapping_add(1 + acked + 208)), Seq(iss.wrapping_add(497))))));
            let (seq, ack) = (a.receive.next(), a.snd_una.wrapping_add(52));
            inject_sack(&mut a, now, seq, ack, ACK, 8192, &[], &[]);
            now += 100;
            let (credit, mut resumed) = (a.congestion.cwnd().saturating_sub(156), 0);
            while let Some(b) = selected_packet(&mut a, &mut now, reserved) { resumed += cparse(&b).payload.len() as u32; }
            assert!(resumed == credit.min(496 - acked - 208) && a.sample.is_none());
        }
    }
}

#[test]
fn scalar_fast_open_repair_stops_at_negotiated_cwnd() { repair_obeys_negotiated_window(false); }

#[test]
fn reserved_fast_open_repair_stops_at_negotiated_cwnd() { repair_obeys_negotiated_window(true); }

#[test]
fn deferred_tfo_push_flush_clipping_and_simultaneous_open() {
    for retained in [0, 6] {
        let mut a = client(u32::MAX - 4, 12);
        if retained != 0 { a.config.timestamp_bytes_per_tick = 7; assert_eq!(cparse(&packet(&mut a, 0)).payload.len(), retained); a.config.timestamp_bytes_per_tick = 1 << 20; }
        assert_eq!((a.flush(), a.write_with_push(b"replacement!", false)), (Ok(12 - retained), Ok(12)));
        if retained == 0 { assert_eq!(cparse(&packet(&mut a, 0)).header.flags & PSH, 0); }
        synack(&mut a, 0, 1000); assert!(!a.send.pushed(0, a.send.len()) && cparse(&packet(&mut a, 1000)).header.flags & PSH == 0);
    }
    for (res, acked) in [(false, 0u32), (true, 3), (false, 12)] {
        let (mut a, mut now) = (client(100, 12), 0); a.nagle = false; a.write_with_push(b"later", false).unwrap();
        assert_eq!(cparse(&selected_packet(&mut a, &mut now, res).unwrap()).header.flags & PSH, 0);
        synack(&mut a, acked, 1000); let rem = 12 - acked as usize; now = 2000;
        let ob = selected_packet(&mut a, &mut now, res).unwrap(); let out = cparse(&ob);
        assert!(a.send.pushed(0, rem) == (rem != 0) && !a.send.pushed(rem, a.send.len() - rem) && (out.header.flags & PSH != 0, out.payload.len()) == (rem != 0, rem));
    }
    for clipped in [false, true] {
        let mut a = client(u32::MAX - 4, 12); a.nagle = false; a.finish_send(12, true, true, false);
        if clipped { a.config.timestamp_bytes_per_tick = 7; }
        assert_eq!(cparse(&packet(&mut a, 0)).payload.len(), if clipped { 6 } else { 12 });
        a.config.timestamp_bytes_per_tick = 1 << 20; a.write_with_push(b"later", false).unwrap(); a.snd_wnd = 13; assert_eq!(a.flush(), Ok(5));
        a.write_with_push(b"after", false).unwrap(); a.set_buffer_capacities(8, 8192, usize::MAX).unwrap(); synack(&mut a, 3, 1000);
        assert!(a.send.pushed(8, 1) && !a.send.pushed(9, 5) && (cparse(&packet(&mut a, 1000)).header.flags & PSH != 0) == !clipped);
        if clipped { assert_ne!(cparse(&packet(&mut a, 2000)).header.flags & PSH, 0); }
    }
    let mut a = client(u32::MAX - 4, 12); packet(&mut a, 0); a.input(100, &peer_seg(999, 0, SYN, 8192, Default::default(), &[])).unwrap(); packet(&mut a, 200);
    synack(&mut a, 3, 1000); let mut b = client(100, 12); b.terminal(CloseReason::Reset);
    assert!(!a.deferred_tfo_push && a.send.pushed(0, a.send.len()) && !b.deferred_tfo_push && !client(100, 0).deferred_tfo_push);
}

#[test]
fn passive_syn_data_guards_and_crossing_syn_dsack() {
    for (seq, flags, ts, state, retry) in [(100, SYN, Some((10, 0)), State::SynReceived, true), (100, SYN, Some((9, 0)), State::SynReceived, false), (100, SYN, None, State::SynReceived, false), (102, SYN, Some((10, 0)), State::Closed, false), (101, SYN | RST, None, State::Closed, false)] {
        let mut cfg = config(8192, 536); cfg.timestamps = true;
        let mut b = Connection::passive(reverse(tuple()), cfg, 900, 0, &loc_seg(100, SYN, wire::Options { timestamps: Some((10, 0)), ..Default::default() }, &[])).unwrap();
        packet(&mut b, 10); b.input(20, &loc_seg(seq, flags, wire::Options { timestamps: ts, ..Default::default() }, b"abc")).unwrap();
        assert_eq!((b.state, b.syn_pending, b.receive_used), (state, retry, 0));
    }
    let mut b = Connection::passive(reverse(tuple()), config(8192, 536), 900, 0, &loc_seg(100, SYN, Default::default(), b"abc")).unwrap();
    packet(&mut b, 10); b.input(20, &loc_seg(101, RST, Default::default(), &[])).unwrap();
    assert_eq!((b.state(), b.terminal_readable_bytes()), (State::Closed, 0));
    for (payload, early) in [(b"".as_slice(), true), (b"early".as_slice(), false), (b"early".as_slice(), true)] {
        let (mut a, mut cfg) = (client(u32::MAX, 5), config(8192, 536)); cfg.fast_open_early_response = true;
        let bytes = packet(&mut a, 0); let mut syn = cparse(&bytes); syn.payload = payload;
        let mut b = Connection::passive_with_receive(reverse(tuple()), cfg, 900, 0, &syn, early, Default::default(), Default::default()).unwrap();
        b.passive_fast_open(None, early); assert!(!b.transport_info().syn_data_acked);
        let rbytes = packet(&mut b, 0);
        assert_eq!((wire::parse(ip(reverse(tuple())), &rbytes).unwrap().header.acknowledgment, b.transport_info().syn_data_acked),
            (u32::MAX.wrapping_add(1 + if early { payload.len() as u32 } else { 0 }), early && !payload.is_empty()));
        if payload.is_empty() { b.write(b"hi").unwrap(); assert_eq!(b.transmit(1, &mut [0; 2048]).unwrap().is_some(), early); }
    }
    let mut a = client(u32::MAX - 4, 496); let mut b = Connection::active(reverse(tuple()), a.config.clone(), 900, 0).unwrap();
    let (a_syn, b_syn) = (packet(&mut a, 0), packet(&mut b, 0));
    a.input(10, &wire::parse(ip(b.tuple()), &b_syn).unwrap()).unwrap(); b.input(10, &cparse(&a_syn)).unwrap();
    let (a_sa, b_sa) = (packet(&mut a, 20), packet(&mut b, 20));
    assert_eq!((b.receive_used, wire::parse(ip(b.tuple()), &b_sa).unwrap().header.acknowledgment), (0, (u32::MAX - 4).wrapping_add(1)));
    a.input(30, &wire::parse(ip(b.tuple()), &b_sa).unwrap()).unwrap(); b.input(30, &cparse(&a_sa)).unwrap();
    let rbytes = packet(&mut a, 40); let retry = cparse(&rbytes); b.input(50, &retry).unwrap();
    assert_eq!((retry.payload, b.read(&mut [0; 512])), (&[42; 496][..], Ok(496)));
    for (irs, sack, fo) in [(1234, true, true), (u32::MAX, false, true), (u32::MAX, true, false)] {
        let setup = || {
            let mut cfg = config(8192, 1460); (cfg.delayed_ack_us, cfg.sack, cfg.timestamps) = (0, sack, true);
            let mut a = Connection::active(tuple(), cfg, 0, 0).unwrap();
            prep_tfo(&mut a, &[0xab, 0xcd, 0x12, 0x34], 1460, &[42; 1000]); packet(&mut a, 0);
            let opts = wire::Options { mss: Some(1040), window_scale: Some(6), sack_permitted: sack, timestamps: Some((7, 0)), fast_open: fo.then(|| ck(&[0x87, 0x65, 0x43, 0x21])), ..Default::default() };
            let mut peer = peer_seg(irs, 0, SYN, 14600, opts, &[43; 500]);
            a.input(5_000, &peer).unwrap(); assert_eq!(a.receive_used, if fo { 0 } else { 500 }); packet(&mut a, 5_000);
            peer.header.flags = SYN | ACK; peer.header.acknowledgment = 1001; peer.payload = if fo { &[] } else { &[43; 500] }; (a, peer)
        };
        for (seq, ack, flags, ts) in [(irs.wrapping_add(1), 1001, SYN | ACK, Some((7, 0))), (irs, 1002, SYN | ACK, Some((7, 0))), (irs, 1001, SYN | ACK, Some((6, 0)))] {
            let (mut a, mut bad) = setup(); (bad.header.sequence, bad.header.acknowledgment, bad.header.flags, bad.options.timestamps) = (seq, ack, flags, ts);
            a.input(50_000, &bad).unwrap(); assert_eq!(a.state(), State::SynReceived);
        }
        let (mut a, peer) = setup(); a.sack_omit = true; a.input(50_000, &peer).unwrap();
        assert_eq!((a.state(), cparse(&packet(&mut a, 50_000)).options.sack_blocks[0]),
            (State::Established, if !sack { None } else if fo { Some((irs, irs.wrapping_add(1))) } else { Some((0, 500)) }));
    }
}

#[test]
fn refused_syn_copy_is_bare_and_keeps_fast_open() {
    let mut a = client(100, 12); let first = packet(&mut a, 0);
    assert_eq!((cparse(&first).payload.len(), cparse(&first).options.fast_open), (12, Some(ck(&[7; 8]))));
    a.input(10, &peer_seg(999, 50, ACK, 64, Default::default(), &[])).unwrap(); assert_eq!(cparse(&packet(&mut a, 10)).header.flags, RST);
    // Like Linux tcp_send_syn_data, no SYN copy repeats the cookie or the data.
    let again = packet(&mut a, 10); let s = cparse(&again); assert_eq!((s.header.flags & (SYN | ACK), s.header.sequence, s.payload.len(), s.options.fast_open), (SYN, 100, 0, None));
    synack(&mut a, 0, 20); let ack = packet(&mut a, 20);
    assert_eq!((a.state(), cparse(&ack).payload, a.syn_timed_out, a.congestion.cwnd()), (State::Established, &[42; 12][..], false, 4 * 524));
    assert_eq!(a.fast_open_learned, Some((Some(ck(&[8; 8])), Some(536))));
}

#[test]
fn syn_timeout_icmp_ptb_pending_writer_and_resegmentation() {
    for (res, acked) in [(false, 0u32), (true, 3)] {
        let (mut a, mut bytes) = (client(100, 12), [0; 2048]);
        for now in [0, 1_000_000] {
            if now != 0 { a.timeout(now).unwrap(); }
            let n = a.transmit_selected(now, &mut bytes, res).unwrap().unwrap(); let plen = cparse(&bytes[..n]).payload.len();
            assert_eq!(plen, if now == 0 { 12 } else { 0 });
            if res { let mut d = a.last_departure.unwrap(); a.accept_reserved_output(now, &mut d, 0, plen, true).unwrap(); }
        }
        synack(&mut a, acked, 1_100_000); assert_eq!((a.rto_deadline, a.rto(), a.rtt.srtt()), (Some(4_100_000), 3_000_000, None));
    }
    let mut a = client(100, 12); a.set_handshake_retransmission_limit(core::num::NonZeroU8::new(2));
    for (retry, now) in [(0, 0), (1, 1_000_000), (2, 3_000_000)] { if retry != 0 { a.timeout(now).unwrap(); } packet(&mut a, now); assert_eq!(a.committed_syn_retransmissions, retry); }
    a.timeout(7_000_000).unwrap(); assert_eq!(a.reason, Some(CloseReason::TimedOut));
    let mut a = client(100, 12); packet(&mut a, 0);
    assert!(!a.network_error(1, 99, NetworkError::SoftUnreachable).unwrap() && !a.network_error(2, 114, NetworkError::SoftUnreachable).unwrap() && a.network_error(3, 100, NetworkError::SoftUnreachable).unwrap());
    for ack in [100, 101, 113, 114] { let mut c = client(100, 12); packet(&mut c, 0); c.input(1, &peer_seg(99, ack, RST | ACK, 0, Default::default(), &[])).unwrap(); assert_eq!(c.state() == State::Closed, (101..=113).contains(&ack)); }
    use crate::{CorrelatedPmtu, CorrelatedSegment, PmtuFeedback};
    for cur in [false, true] {
        let tpl = client(100, 200); let mut cfg = tpl.config.clone(); cfg.pmtud = Some(crate::PmtudConfig::new(1500));
        let mut c = Connection::active(tuple(), cfg, 100, 0).unwrap(); c.fast_open = tpl.fast_open; c.fast_open_initial = 200; c.write(&[42; 200]).unwrap();
        let size = packet(&mut c, 0).len() as u32 + 20; assert!(!c.pmtu_feedback(0, 99, size, 20, 68).unwrap());
        let fb = c.correlated_pmtu_feedback(1, CorrelatedPmtu { segment: CorrelatedSegment { start: 100, end: 301, ip_packet_len: size, ip_header_len: 20 }, quoted_packet_len: size, candidate_mtu: 68, current_path: cur, path_estimate: cur.then(|| c.path_mtu_info().unwrap().current_mtu) }, None).unwrap().feedback;
        let rb = packet(&mut c, 2); let r = cparse(&rb);
        assert!(matches!(fb, PmtuFeedback::Decreased { .. }) == cur && c.ptb_idle() && r.header.flags & SYN != 0 && r.payload.is_empty());
    }
    for (units, pending, tail, idle) in [(1_000_000, true, true, false), (1_000_000_000, true, true, true), (1_000_000, false, false, false)] {
        let (mut c, ticks) = (client(100, 12), |us| us * (units / 1_000_000));
        (c.config.adaptive_ack, c.config.timestamps, c.config.timebase.units_per_second, c.ack_ato) = (true, false, units, ticks(40_000));
        c.set_fast_open_write_pending(pending).unwrap(); packet(&mut c, 0); synack(&mut c, 12, ticks(200));
        assert_eq!((c.ack_engine_initialized, c.fast_open_write_pending), (pending, false));
        if tail { c.write(b"fresh").unwrap(); c.transmit_selected(ticks(201), &mut [0; 2048], true).unwrap().unwrap(); let mut d = c.last_departure.take().unwrap(); c.accept_reserved_output(ticks(202), &mut d, 0, 5, true).unwrap(); assert_eq!(c.ack_interactive, pending); }
        else { packet(&mut c, ticks(201)); }
        let (next, ack, arr) = (c.receive.next(), if idle { c.snd_una } else { c.snd_nxt }, if idle { ticks(200) + c.rto() + 1 } else { ticks(300) });
        inject(&mut c, arr, next, ack, ACK, 8192, b"response"); assert_eq!(c.ack_pending, !(pending && tail && !idle));
        c.terminal(CloseReason::Reset); assert_eq!(c.set_fast_open_write_pending(true), Err(Error::InvalidState));
    }
    for res in [false, true] {
        let (mut cfg, iss, mut buf) = (config(16384, 1460), u32::MAX - 500, vec![0; 4096]); (cfg.timestamps, cfg.sack, cfg.rack) = (false, true, true);
        let mut a = Connection::active(tuple(), cfg, iss, 0).unwrap(); assert_eq!(prep_tfo(&mut a, &[7; 8], 1460, &[42; 1420]), 1420);
        select_and_commit(&mut a, 0, &mut buf, res).unwrap();
        a.input(10_000, &peer_seg(999, iss.wrapping_add(101), SYN | ACK, 65535, wire::Options { mss: Some(1000), sack_permitted: true, ..Default::default() }, &[])).unwrap();
        for len in [1000, 320] { let n = select_and_commit(&mut a, 10_000, &mut buf, res).unwrap(); assert_eq!(cparse(&buf[..n]).payload.len(), len); }
        let i = a.transport_info(); assert_eq!((i.unacked, i.retransmitted, i.ledger_valid), (2, 2, true));
        inject(&mut a, 20_000, Seq(1000), Seq(iss.wrapping_add(1421)), ACK, 65535, &[]); assert_eq!((a.acknowledged, a.transport_info().unacked), (1420, 0));
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-3
//= type=test
//= reason=Early-response data before handshake completion is bounded by min(initial_window, cwnd, peer window) using the RFC 5681 initial congestion window override across both Reno and CUBIC, independent of configured RFC 5681 vs IW10 settings and peer MSS boundaries.
//# The maximum amount is governed by TCP's congestion control [RFC5681].
#[test]
fn fast_open_initial_window_respects_congestion_control_matrix() {
    for alg in [CongestionAlgorithm::Reno, CongestionAlgorithm::Cubic] {
        for iw in [InitialWindow::Rfc5681, InitialWindow::Iw10] {
            for (mss, expected_iw) in [(536u16, 2144u32), (1200, 3600), (1460, 4380), (2500, 5000)] {
                // SYN occupies 1 sequence octet of peer rwnd while in SYN-RECEIVED.
                for peer_wnd in [65_535u16, mss + 1] {
                    let mut cfg = config(65_535, mss);
                    cfg.fast_open_early_response = true;
                    cfg.congestion_algorithm = alg;
                    cfg.initial_window = iw;
                    cfg.nagle = false;
                    let syn = loc_seg(
                        100,
                        SYN,
                        wire::Options { mss: Some(mss), ..Default::default() },
                        b"GET /",
                    );
                    let mut syn = syn;
                    syn.header.window = peer_wnd;
                    let mut server = Connection::passive_with_receive(
                        reverse(tuple()),
                        cfg,
                        900,
                        0,
                        &syn,
                        true,
                        Default::default(),
                        Default::default(),
                    )
                    .unwrap();
                    assert_eq!(server.congestion.cwnd(), expected_iw);
                    let synack_bytes = packet(&mut server, 0);
                    let sa = wire::parse(ip(reverse(tuple())), &synack_bytes).unwrap();
                    assert_eq!(sa.header.flags & (SYN | ACK), SYN | ACK);
                    assert_eq!(sa.header.acknowledgment, 106);

                    let body = vec![0x5a; 32_768];
                    let queued = server.write(&body).unwrap();
                    assert!(queued >= expected_iw as usize);

                    let mut sent = 0u32;
                    let mut buf = vec![0u8; usize::from(mss) + 128];
                    while let Some(n) = server.transmit(1_000, &mut buf).unwrap() {
                        let seg = wire::parse(ip(reverse(tuple())), &buf[..n]).unwrap();
                        assert_eq!(seg.header.flags & SYN, 0);
                        sent += seg.payload.len() as u32;
                    }
                    let expected_cap = expected_iw.min(u32::from(peer_wnd) - 1);
                    assert_eq!(sent, expected_cap, "alg={alg:?} iw={iw:?} mss={mss} peer_wnd={peer_wnd}");
                    assert_eq!(server.state(), State::SynReceived);
                }
            }
        }
    }
}

/// The peer has taken only a part of the data of the SYN, and its window is full. It takes an ACK only at its
/// RCV.NXT, which is our SND.UNA, also after a timeout.
#[test]
fn an_ack_has_the_number_of_the_missing_syn_data_while_the_window_is_closed() {
    for rto in [false, true] {
        for iss in [100, u32::MAX - 100] {
            let (mut a, mut now) = (client(iss, 496), 0);
            packet(&mut a, now);
            let opts = wire::Options { mss: Some(64), timestamps: Some((0, a.timestamp_value(0))), sack_permitted: true, ..Default::default() };
            a.input(1000, &peer_seg(999, iss.wrapping_add(1), SYN | ACK, 52, opts, &[])).unwrap();
            now += 2000;
            while selected_packet(&mut a, &mut now, false).is_some() {}
            if rto {
                while a.sack_post_rto.is_none() {
                    now = a.next_deadline().unwrap(); a.timeout(now).unwrap();
                    while selected_packet(&mut a, &mut now, false).is_some() {}
                }
            }
            let (seq, ack) = (a.receive.next(), a.snd_una.wrapping_add(52));
            inject_sack(&mut a, now, seq, ack, ACK, 0, &[], &[]);
            assert!(selected_packet(&mut a, &mut now, false).is_none());
            assert!(a.sack_post_rto.is_some() == rto && a.fast_open_retry.is_some() && a.snd_nxt.after(ack));
            inject_sack(&mut a, now, seq, ack, ACK, 0, b"data", &[]);
            now = a.ack_deadline.unwrap_or(now).max(now); a.timeout(now).unwrap();
            let bytes = packet(&mut a, now); let p = cparse(&bytes);
            assert_eq!((p.header.sequence, p.header.acknowledgment, p.payload.len()), (ack.0, seq.wrapping_add(4).0, 0), "rto {rto}");
        }
    }
}

/// A tail loss probe is due, but the tail lies beyond the window, and what was sent again of the SYN's data fills that.
/// The peer takes an ACK up to the end of its window, where the data begin that were not sent again.
#[test]
fn an_ack_has_the_number_of_the_missing_syn_data_while_the_window_forbids_a_probe() {
    for iss in [100, u32::MAX - 100] {
        let (mut cfg, mut now) = (config(8192, 536), 2000);
        (cfg.timestamps, cfg.sack, cfg.rack, cfg.tlp) = (true, true, true, true);
        let mut a = Connection::active(tuple(), cfg, iss, 0).unwrap(); assert_eq!(prep_tfo(&mut a, &[7; 8], 536, &[42; 496]), 496);
        packet(&mut a, 0);
        let opts = wire::Options { mss: Some(64), timestamps: Some((0, a.timestamp_value(0))), sack_permitted: true, ..Default::default() };
        a.input(1000, &peer_seg(999, iss.wrapping_add(1), SYN | ACK, 52, opts, &[])).unwrap();
        while selected_packet(&mut a, &mut now, false).is_some() {}
        let (seq, ack) = (a.receive.next(), a.snd_una.wrapping_add(52));
        inject_sack(&mut a, now, seq, ack, ACK, 52, &[], &[]);
        while selected_packet(&mut a, &mut now, false).is_some() {}
        now = a.tlp_deadline.unwrap(); a.timeout(now).unwrap();
        assert!(selected_packet(&mut a, &mut now, false).is_none());
        inject_sack(&mut a, now, seq, ack, ACK, 52, b"data", &[]);
        now = a.ack_deadline.unwrap_or(now).max(now); a.timeout(now).unwrap();
        let end = ack.wrapping_add(52);
        assert!(a.tlp_pending && a.snd_una == ack && a.snd_nxt.after(end));
        let bytes = packet(&mut a, now); let p = cparse(&bytes);
        assert_eq!((p.header.sequence, p.header.acknowledgment, p.payload.len()), (end.0, seq.wrapping_add(4).0, 0));
    }
}
