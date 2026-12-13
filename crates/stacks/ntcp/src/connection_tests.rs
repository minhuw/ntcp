use super::*;
use alloc::{vec, vec::Vec};

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-8
//= type=test
//# The RACK reordering timer, the TLP PTO timer, the RTO, and Zero
//# Window Probe (ZWP) timer [RFC793] are mutually exclusive and are used
//# in different scenarios.
//= https://www.rfc-editor.org/rfc/rfc8985#section-8
//= type=test
//# When arming a RACK reordering timer or TLP
//# PTO timer, the sender SHOULD cancel any other pending timers.
fn selected_loss_timer_transition_matrix_and_independent_ack() {
    let (mut a, _) = tlp_baseline_pair(0);
    assert_eq!(a.loss_timer, None);
    a.write(&[1; 4000]).unwrap();
    tx_n(&mut a, 100_000, 4);
    assert_eq!((a.loss_timer, a.rto_deadline), (Some((LossTimer::Pto, 300_000)), Some(400_000)));
    a.ack_deadline = Some(150_000);
    assert_eq!(a.next_deadline(), Some(150_000));
    a.timeout(150_000).unwrap();
    assert!(a.ack_pending && a.loss_timer == Some((LossTimer::Pto, 300_000)));
    packet(&mut a, 150_000);
    rack_sack(&mut a, 200_000, 0, &[(3000, 4000)]);
    assert_eq!((a.loss_timer, a.tlp_deadline), (Some((LossTimer::Rack, 225_000)), None));
    a.timeout(225_000).unwrap();
    assert_eq!(a.loss_timer, Some((LossTimer::Rto, 400_000)));
    small_tx(&mut a, 225_000, 19);
    assert_eq!(a.loss_timer, Some((LossTimer::Rto, 400_000)));
    packet(&mut a, 225_000);
    let (rto, rto_expiry, una) = (a.rto(), 225_000 + a.rto(), a.snd_una);
    ack_a(&mut a, 226_000, una, 0);
    assert_eq!((a.loss_timer, a.persist_deadline), (Some((LossTimer::Rto, rto_expiry)), None));
    let cwnd = a.congestion.cwnd();
    a.timeout(rto_expiry).unwrap();
    assert!(a.probe_pending && a.loss_timer.is_none());
    packet(&mut a, rto_expiry);
    assert_eq!((a.congestion.cwnd(), a.loss_timer), (cwnd, Some((LossTimer::Rto, rto_expiry + 2 * rto))));
    let high = a.snd_nxt;
    ack_a(&mut a, rto_expiry + 1, high, 0);
    assert_eq!(a.loss_timer, None);
    a.write(b"x").unwrap();
    let (kind, expiry) = a.loss_timer.unwrap();
    assert_eq!(kind, LossTimer::Zwp);
    a.timeout(expiry).unwrap();
    small_tx(&mut a, expiry, 19);
    assert_eq!(a.loss_timer, None);
    packet(&mut a, expiry);
    assert_eq!(a.loss_timer.unwrap().0, LossTimer::Zwp);
    let high = a.snd_nxt;
    ack_a(&mut a, expiry + 1, high, 64);
    assert_eq!(a.loss_timer, None);
    a.shutdown().unwrap();
    packet(&mut a, expiry + 2);
    assert_eq!((a.state, a.loss_timer), (State::FinWait1, a.tlp_deadline.map(|d| (LossTimer::Pto, d))));
    assert!(a.tlp_deadline.is_some());
    a.time_wait();
    assert_eq!((a.loss_timer, a.next_deadline()), (None, a.time_wait_deadline));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.2
//= type=test
//# Second, when there is no SRTT estimate available, the PTO SHOULD be 1
//# second.
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
//= type=test
//# If either one of these two conditions is not met, then the sender
//# MUST skip sending a loss probe and MUST proceed to re-arm the RTO
//# timer, as specified at the end of this section.
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
//= type=test
//# After attempting to send a loss probe, regardless of whether a loss
//# probe was sent, the sender MUST re-arm the RTO timer, not the PTO
//# timer, if the FlightSize is not zero.
fn pto_arming_is_independent_of_expiry_gates_and_restores_rto() {
    for gate in 0..4 {
        let (mut a, _) = tlp_baseline_pair(0);
        if gate == 0 { a.rtt = RttEstimator::new(1_000_000); a.tlp_fresh_rtt = false; }
        a.write(&[1; 1000]).unwrap();
        packet(&mut a, 100_000);
        if gate == 1 { a.tlp_fresh_rtt = false; }
        if gate == 2 { a.tlp_end = Some((a.snd_una, a.snd_nxt, true)); }
        let expiry = a.tlp_deadline.unwrap();
        assert_eq!(expiry, if gate == 0 { 1_100_000 } else { 300_000 });
        if gate == 3 { a.snd_wnd = 0; }
        let (now, rto) = (expiry + 1_000_000, a.rto());
        a.timeout(now).unwrap();
        assert!(!a.tlp_pending && !a.retx_pending);
        assert_eq!((a.rto(), a.loss_timer), (rto, Some((LossTimer::Rto, now + rto))));
        no_tx(&mut a, now);
    }
    let (mut a, _) = tlp_baseline_pair(0);
    a.tlp_end = Some((a.snd_una, a.snd_una.wrapping_add(1), true));
    a.write(&[1; 1000]).unwrap();
    packet(&mut a, 100_000);
    a.rto_deadline = Some(150_000);
    a.schedule_tlp();
    assert_eq!(a.loss_timer, Some((LossTimer::Pto, 150_000)));
    a.timeout(150_000).unwrap();
    assert!(!a.tlp_pending && a.loss_timer == Some((LossTimer::Rto, 450_000)));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-9.4
//= type=test
//# To mitigate this
//# complication, before sending a TLP loss probe retransmission, the
//# sender should attempt to wait long enough that the receiver has sent
//# any delayed ACKs that it is withholding.
fn pto_peer_ack_budget_covers_delayed_and_stretched_short_packets() {
    for stretched in [false, true] {
        let (mut a, _) = tlp_pair_with_peer_delay(0, 499_999);
        a.config.rto_min_us = 1_000_000;
        a.rtt = RttEstimator::new(1_000_000);
        a.rtt.sample(100_000);
        a.set_nagle(false);
        a.write(&[1; 300]).unwrap();
        packet(&mut a, 100_000);
        if stretched { a.write(&[2; 300]).unwrap(); packet(&mut a, 100_001); }
        assert!(a.loss_timer.unwrap().1 >= 600_000);
        a.timeout(599_999).unwrap();
        assert!(!a.tlp_pending);
        let ack = a.snd_nxt;
        ack_a(&mut a, 600_000, ack, 16_000);
        assert_eq!((a.loss_timer, a.tlp_end), (None, None));
    }
}

#[test]
fn full_mss_flight_partial_sack_preserves_two_srtt_pto_and_rto_fallback() {
    for iss in [0, u32::MAX - 1999] {
        for acknowledged in [0, 1] {
            let (mut a, _) = tlp_pair_with_peer_delay(iss, 499_999);
            let base = a.snd_una;
            a.write(&[0x55; 4000]).unwrap();
            tx_n(&mut a, 100_000, 4);
            assert_eq!(a.loss_timer, Some((LossTimer::Pto, 300_000)));
            let next = a.receive.next();
            inject_sack(&mut a, 200_000, next, base.wrapping_add(acknowledged), ACK, 65_535, b"", &[(base.wrapping_add(3999).0, base.wrapping_add(4000).0)]);
            assert_eq!((a.rack.counts().sacked, a.rack.ack_sample, a.rack.deadline), (0, None, None));
            assert!(a.sack_recovery.is_none() && !a.rack.has_short_transmission(a.mss as u32));
            let (pto, rto) = (if acknowledged == 0 { 300_000 } else { 400_000 }, a.rto());
            assert_eq!(a.loss_timer, Some((LossTimer::Pto, pto)));
            a.timeout(pto - 1).unwrap();
            assert!(!a.tlp_pending);
            a.timeout(pto).unwrap();
            assert!(a.tlp_pending && !a.retx_pending && a.loss_timer == Some((LossTimer::Rto, pto + rto)));
            small_tx(&mut a, pto, 22);
            assert!(a.tlp_pending);
            let b1 = packet(&mut a, pto);
            let s1 = seg_a(&b1);
            assert_eq!((s1.header.sequence, s1.payload), (base.wrapping_add(3000).0, &[0x55; 1000][..]));
            assert_eq!(a.rack.head_transmission(base.wrapping_add(3000)), Some((base.wrapping_add(4000), pto)));
            assert_eq!(a.loss_timer, Some((LossTimer::Rto, pto + rto)));
            a.timeout(pto + rto).unwrap();
            let b2 = packet(&mut a, pto + rto);
            let s2 = seg_a(&b2);
            assert_eq!((s2.header.sequence, s2.payload), (base.wrapping_add(acknowledged).0, &[0x55; 1000][acknowledged as usize..]));
            assert!(a.rack.valid());
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//# An implementation MUST manage the retransmission timer(s) in such a way that a segment
//# is never retransmitted too early, i.e., less than one RTO after the previous
//# transmission of that segment.
//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//= reason=First-send arming, advancing-ACK restart, running new-data nonrestart, earliest wire-span retry, output rollback and last-emission age are asserted; window probing/selected timer transitions are separately covered.
//# The following is the RECOMMENDED algorithm for managing the
//# retransmission timer:
//= https://www.rfc-editor.org/rfc/rfc6298#section-1
//= type=test
//= reason=Default/configured >=1s timer evidence plus explicitly selected subsecond compatibility departure; asserts no early retry, per-copy boundaries, ACK restart and failed-output preservation. Sampling cadence and estimator bounds are separately tested; not universal MUST conformance for subsecond floors.
//# However, a TCP MUST NOT be more aggressive than the following algorithms allow.
//= https://www.rfc-editor.org/rfc/rfc6928#section-2
//= type=test
//= reason=Inherited timer evidence; IW10 ACK restart/fallback and causal-round sampling are separately tested. Approved subsecond compatibility is separately excepted, not universal inherited RFC6298 conformance.
//# Implementations must also follow RFC 6298 [RFC6298] in order to avoid spurious RTO as described in Section 9.
fn rto_variable_packets_partial_ack_fresh_tail_and_failed_output() {
    for iss in [100, u32::MAX - 3] {
        for floor in [100_000, 1_000_000] {
            for mode in 0..3 {
                let mut cfg = config(64, 8);
                cfg.rto_min_us = floor;
                cfg.sack = mode != 0;
                cfg.rack = mode == 2;
                let (mut a, _) = pair(cfg, iss);
                a.set_nagle(false);
                a.write(b"abcde").unwrap();
                packet(&mut a, 40);
                let partial = a.snd_una.wrapping_add(2);
                ack_a(&mut a, 50, partial, 64);
                let expiry = a.rto_deadline.unwrap();
                a.write(b"fgh").unwrap();
                packet(&mut a, expiry - 1);
                assert_eq!(a.loss_timer, Some((LossTimer::Rto, expiry)));
                a.timeout(expiry - 1).unwrap();
                assert!(!a.retx_pending);
                let old_rto = a.rto();
                a.timeout(expiry).unwrap();
                let before = (a.loss_timer, a.now, a.rack.head_transmission(partial), a.sample);
                small_tx(&mut a, expiry + 1, 22);
                assert_eq!((a.loss_timer, a.now, a.rack.head_transmission(partial), a.sample), before);
                let b1 = packet(&mut a, expiry + 1);
                let s1 = seg_a(&b1);
                assert_eq!((s1.payload, s1.header.sequence), (&b"cde"[..], partial.0));
                assert!(expiry + 1 - 40 >= old_rto);
                let tail = partial.wrapping_add(3);
                assert_eq!(a.rack.head_transmission(tail).unwrap().1, expiry - 1);
                ack_a(&mut a, expiry + 2, tail, 64);
                let (expiry2, interval) = (a.loss_timer.unwrap().1, a.rto());
                a.timeout(expiry2 - 1).unwrap();
                assert!(!a.retx_pending);
                a.timeout(expiry2).unwrap();
                let b2 = packet(&mut a, expiry2);
                assert_eq!(seg_a(&b2).payload, b"fgh");
                assert!(expiry2 - (expiry - 1) >= interval);
            }
        }
    }
}

#[test]
fn sack_fallback_partial_ack_refill_preserves_fresh_tail_timer_ledger() {
    for iss in [100, u32::MAX - 255] {
        for exercise_overflow in [false, true] {
            let cfg = ConnectionConfig { sack: true, rack: true, prr: true, initial_window: InitialWindow::Iw10, ..config(512, 128) };
            let (mut a, _) = pair(cfg, iss);
            let bytes: usize = 512;
            let usage = bytes + crate::rack::ENTRY_BYTES * (bytes - bytes.div_ceil(128));
            a.set_send_buffer(usage);
            a.set_nagle(false);
            let base = a.snd_una;
            a.write(b"abcd").unwrap();
            packet(&mut a, 100);
            for _ in 4..bytes { a.write(b"x").unwrap(); packet(&mut a, 100); }
            let (end, congestion) = (a.data_high(), a.congestion.clone());
            if exercise_overflow {
                for offset in (5..bytes as u32).step_by(2) {
                    sack_ack(&mut a, 200, base, &[(base.wrapping_add(offset).0, base.wrapping_add(offset + 1).0)]);
                    if a.sack_fallback.is_some() { break; }
                }
            }
            if a.sack_fallback.is_none() {
                a.scoreboard.clear();
                (a.sack_fallback, a.sack_guard, a.sack_recovery, a.sack_post_rto, a.prr, a.rack.deadline) = (Some(end), Some(end), None, None, None, None);
                a.congestion.cancel_sack_recovery();
            }
            a.congestion = congestion;
            assert!(a.rack.valid());
            let partial = base.wrapping_add(2);
            sack_ack(&mut a, 300, partial, &[(partial.0, end.0)]);
            assert_eq!(a.rack.head_transmission(partial), Some((base.wrapping_add(4), 100)));
            assert_eq!(crate::rack::tests::original_packet(&a.rack, partial), Some((base, base.wrapping_add(4), 100, false)));
            let head = base.wrapping_add(257);
            sack_ack(&mut a, 301, head, &[(head.0, end.0)]);
            assert_eq!((a.send.len(), a.sack_fallback), (255, Some(end)));
            assert!(a.scoreboard.ranges().is_empty() && a.prr.is_none() && a.sack_recovery.is_none() && !a.rack_enabled());
            let expiry = a.rto_deadline.unwrap();
            for i in 0..257 {
                let sent = expiry - 257 + i;
                a.write(b"y").unwrap();
                let wire = packet(&mut a, sent);
                let seg = seg_a(&wire);
                let start = end.wrapping_add(i as u32);
                assert_eq!((seg.header.sequence, seg.payload), (start.0, &b"y"[..]));
                assert!(a.rack.valid() && a.rack.head_transmission(start) == Some((start.wrapping_add(1), sent)));
            }
            assert_eq!((a.send.len(), a.transport_info().send_used, a.rto_deadline), (bytes, usage, Some(expiry)));
            assert_eq!(a.write(b"z"), Err(Error::WouldBlock));
            let tail = a.data_high().wrapping_add(u32::MAX);
            a.timeout(expiry).unwrap();
            let b1 = packet(&mut a, expiry);
            let s1 = seg_a(&b1);
            assert_eq!((s1.header.sequence, s1.payload), (head.0, &b"x"[..]));
            assert_eq!(a.rack.head_transmission(head), Some((head.wrapping_add(1), expiry)));
            assert_eq!(a.rack.head_transmission(tail), Some((tail.wrapping_add(1), expiry - 1)));
            assert!(a.rack.valid() && a.prr.is_none());
            sack_ack(&mut a, expiry + 1, end, &[]);
            assert!(a.sack_fallback.is_none() && a.rack_enabled() && a.prr.is_none());
            assert_eq!(a.rack.head_transmission(end), Some((end.wrapping_add(1), expiry - 257)));
            let (next_expiry, interval) = (a.rto_deadline.unwrap(), a.rto());
            a.timeout(next_expiry - 1).unwrap();
            assert!(!a.retx_pending);
            a.timeout(next_expiry).unwrap();
            let b2 = packet(&mut a, next_expiry);
            let s2 = seg_a(&b2);
            assert_eq!((s2.header.sequence, s2.payload), (end.0, &b"y"[..]));
            assert!(next_expiry - (expiry - 257) >= interval && a.rack.valid());
            assert_eq!(a.rack.head_transmission(tail), Some((tail.wrapping_add(1), expiry - 1)));
        }
    }
}

#[test]
fn pto_new_data_fin_and_closing_ack_keep_loss_timer() {
    for close_wait in [false, true] {
        let (mut a, _) = tlp_baseline_pair(0);
        if close_wait { a.state = State::CloseWait; }
        a.write(b"closing").unwrap();
        a.shutdown().unwrap();
        packet(&mut a, 100_000);
        assert_eq!(a.state, if close_wait { State::LastAck } else { State::FinWait1 });
        assert_eq!(a.loss_timer.unwrap().0, LossTimer::Pto);
        if !close_wait { a.state = State::Closing; }
        let ack = a.snd_una.wrapping_add(1);
        ack_a(&mut a, 110_000, ack, 16_000);
        let (kind, expiry) = a.loss_timer.unwrap();
        assert_eq!(kind, LossTimer::Pto);
        a.timeout(expiry).unwrap();
        let b1 = packet(&mut a, expiry);
        assert_eq!((seg_a(&b1).payload, a.loss_timer.unwrap().0), (&b"losing"[..], LossTimer::Rto));
    }
}

#[test]
fn rto_reference_cannot_retransmit_fresh_data_or_fin_or_starve_ack_timer() {
    for fin in [false, true] {
        let (mut a, _) = pair(config(64, 8), 100);
        if fin { a.shutdown().unwrap(); } else { a.write(b"abc").unwrap(); }
        packet(&mut a, 40);
        let rto = a.rto();
        (a.rto_deadline, a.ack_deadline) = (Some(50), Some(50));
        a.select_loss_timer();
        a.timeout(50).unwrap();
        assert!(a.ack_pending && !a.retx_pending);
        assert_eq!((a.rto(), a.loss_timer), (rto, Some((LossTimer::Rto, 40 + rto))));
        packet(&mut a, 50);
        a.timeout(40 + rto - 1).unwrap();
        assert!(!a.retx_pending);
        a.timeout(40 + rto).unwrap();
        assert!(a.retx_pending);
        let b1 = packet(&mut a, 40 + rto);
        let s1 = seg_a(&b1);
        if fin { assert_ne!(s1.header.flags & FIN, 0); } else { assert_eq!(s1.payload, b"abc"); }
    }
}

#[test]
fn tiny_rtt_keeps_rack_and_tlp_active() {
    for minimum in 0..=5 {
        let cfg = ConnectionConfig { sack: true, rack: true, tlp: true, peer_max_ack_delay_us: 0, initial_window: InitialWindow::Iw10, ..config(16_000, 1000) };
        let (mut a, _) = pair(cfg, 0);
        a.write(&[1; 8000]).unwrap();
        tx_n(&mut a, 100_000, 8);
        rack_sack(&mut a, 100_000 + minimum, 1000, &[]);
        assert!(a.rack_enabled() && a.rack.valid() && a.loss_timer.unwrap().0 == LossTimer::Pto);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.4
//= type=test
//= reason=Successful original validity, failure rollback, persist/challenge exclusion, partial ACK coverage and original packet caps are asserted at the wire boundary, including wrap and retransmit_beyond_window both false and true.
//# 4)  On first retransmission, or if the sequence number is out of
//# window by less than 2^Rcv.Wind.Shift, then do normal
//# retransmission(s) without regard to the receiver window as long
//# as the original segment was in window when it was sent.
fn scaled_retry_wire_commit_partial_ack_and_persist_are_independent() {
    for iss in [100, u32::MAX - 4] {
        for beyond_window in [false, true] {
            let (mut a, _) = pair(config(65_536, 8), iss);
            a.config.retransmit_beyond_window = beyond_window;
            assert!(a.scaling && a.peer_scale == 1);
            a.write(b"abcdefghijklmnop").unwrap();
            tx_n(&mut a, 40, 2);
            let una = a.snd_una;
            let original = a.rack.original_retry_span(una, a.snd_nxt).unwrap();
            assert!(original.originally_in_window && original.original_end == una.wrapping_add(8) && original.successful_retries == 0);
            ack_a(&mut a, 50, una, 0);
            let persist = a.loss_timer.unwrap().1;
            a.timeout(persist).unwrap();
            let b1 = packet(&mut a, persist);
            assert_eq!((seg_a(&b1).payload, a.rack.original_retry_span(una, a.snd_nxt).unwrap()), (&b"a"[..], original));
            ack_a(&mut a, persist + 1, una, 1);
            a.retx_pending = true;
            a.send_ip_payload_limit = 24;
            small_tx(&mut a, persist + 2, 23);
            assert_eq!(a.rack.original_retry_span(una, a.snd_nxt).unwrap(), original);
            a.challenge_ack_pending = true;
            let b2 = packet(&mut a, persist + 2);
            assert!(seg_a(&b2).payload.is_empty() && a.rack.original_retry_span(una, a.snd_nxt).unwrap() == original);
            let b3 = packet(&mut a, persist + 3);
            let s3 = seg_a(&b3);
            assert_eq!((s3.header.sequence, s3.payload), (una.0, &b"abcd"[..]));
            let prefix = a.rack.original_retry_span(una, a.snd_nxt).unwrap();
            assert_eq!((prefix.successful_retries, prefix.retry_end), (1, una.wrapping_add(4)));
            let suffix = a.rack.original_retry_span(una.wrapping_add(4), a.snd_nxt).unwrap();
            assert_eq!((suffix.successful_retries, suffix.original_start, suffix.original_end), (0, una, una.wrapping_add(8)));
            a.send_ip_payload_limit = 65_535;
            ack_a(&mut a, persist + 4, una.wrapping_add(2), 1);
            a.retx_pending = true;
            let b4 = packet(&mut a, persist + 5);
            assert_eq!((seg_a(&b4).payload, retries_at(&a, a.snd_una)), (&b"cd"[..], 2));
            ack_a(&mut a, persist + 6, una.wrapping_add(4), 1);
            a.retx_pending = true;
            let b5 = packet(&mut a, persist + 7);
            assert_eq!((seg_a(&b5).payload, retries_at(&a, a.snd_una), retries_at(&a, una.wrapping_add(8))), (&b"efgh"[..], 1, 0));
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.4
//= type=test
//= reason=With retransmit_beyond_window both false and true, first/original-valid retries and strict sub-scale SEG.SEQ distance are asserted through wrap at scales0/1/14. Subsequent far retries, originally invalid spans and missing ledger are clipped to the latest window. Only unscaled opt-in can bypass it; zero window still requires separate persist.
//# 5)  Subsequent retransmissions MAY only be sent if they are within
//# the window announced by the most recent <ACK>.
fn scaled_retry_strict_sequence_distance_and_conservative_fallbacks() {
    for iss in [100, u32::MAX - 20000] {
        for beyond_window in [false, true] {
            for scale in [0, 1, 14] {
                let (mut a, _) = pair(config(131_072, 32_768), iss);
                (a.peer_scale, a.snd_wnd) = (scale, 65_536);
                a.write(&[0x55; 32_768]).unwrap();
                packet(&mut a, 40);
                let (una, high) = (a.snd_una, a.snd_nxt);
                (a.config.retransmit_beyond_window, a.snd_wnd) = (beyond_window, 1);
                a.rack.commit_original_window(una, high, false);
                assert_eq!((a.retry_limit(una, 32_768), a.retry_limit(una.wrapping_add(20_000), 16)), (1, 0));
                a.rack.commit_original_window(una, high, true);
                assert_eq!((a.retry_limit(una, 32_768), a.retry_limit(una.wrapping_add(20_000), 16)), (32_768, 16));
                a.rack.commit_retry_span(una, high);
                let (edge, unit) = (una.wrapping_add(1), 1u32 << scale);
                for distance in [unit - 1, unit, unit + 1] {
                    assert_eq!(a.retry_limit(edge.wrapping_add(distance), 16), if distance < unit { 16 } else { 0 });
                }
                assert_eq!(a.retry_limit(una, 32_768), 32_768);
                a.scaling = false;
                assert_eq!(a.retry_limit(una, 32_768), if beyond_window { 32_768 } else { 1 });
                a.scaling = true;
                a.rack.commit_original_window(una, high, false);
                assert_eq!((a.retry_limit(una, 32_768), a.retry_limit(una.wrapping_add(20_000), 16)), (1, 0));
                a.rack.abandon(high);
                assert!(a.rack.original_retry_span(una, high).is_none() && a.retry_limit(una, 32_768) == 1);
                a.config.retransmit_beyond_window = true;
                assert_eq!((a.retry_limit(una, 32_768), a.retry_limit(una.wrapping_add(20_000), 16)), (1, 0));
                a.scaling = false;
                assert_eq!(a.retry_limit(una, 32_768), 32_768);
                a.snd_wnd = 0;
                assert_eq!(a.retry_limit(una, 32_768), 0);
            }
        }
    }
}

#[test]
fn rack_retransmission_echo_normalizes_secret_timestamp_offset() {
    for granularity in [TimestampGranularity::Milliseconds, TimestampGranularity::Microseconds] {
        for sack in [false, true] {
            for offset in [42, u32::MAX - 250] {
                for echo_tick in [granularity.tick(200_000) as u32, granularity.tick(300_000) as u32, granularity.tick(300_000) as u32 + 1] {
                    let cfg = ConnectionConfig { timestamps: true, timestamp_granularity: granularity, sack, rack: sack, ..config(64, 20) };
                    let (mut a, _) = pair(cfg, 100);
                    a.set_timestamp_offset(offset);
                    a.set_nagle(false);
                    a.rack = Rack::with_capacity(a.config.send_capacity + 2).unwrap();
                    a.rack.sample(100_000, 30);
                    let base = a.snd_una;
                    a.write(b"a").unwrap();
                    packet(&mut a, 200_000);
                    a.write(b"b").unwrap();
                    packet(&mut a, 210_000);
                    (a.snd_wnd, a.retx_pending) = (1, true);
                    let b1 = packet(&mut a, 300_000);
                    let s1 = seg_a(&b1);
                    assert_eq!((s1.payload, s1.options.timestamps.unwrap().0), (&b"a"[..], (granularity.tick(300_000) as u32).wrapping_add(offset)));
                    let next = a.receive.next();
                    timestamp_input(&mut a, 400_000, next, base.wrapping_add(1), ACK, Some((400, echo_tick.wrapping_add(offset))), b"");
                    assert_eq!((a.snd_una, a.rack.ack_sample), (base.wrapping_add(1), None));
                    a.rack.detect(400_000, true, Some(100_000));
                    assert_eq!(a.rack.lowest_lost(a.mss as u32), (echo_tick == granularity.tick(300_000) as u32).then_some((base.wrapping_add(1), base.wrapping_add(2))));
                }
            }
        }
    }
}

#[test]
fn scaled_reno_and_newreno_entry_use_original_valid_window() {
    for algorithm in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
        for iss in [100, u32::MAX - 20] {
            let cfg = ConnectionConfig { recovery_algorithm: algorithm, initial_window: InitialWindow::Iw10, ..config(65_536, 8) };
            let (mut a, _) = primed_pair(cfg, iss);
            a.write(b"abcdefghijklmnopqrstuvwx").unwrap();
            for now in 40..43 { packet(&mut a, now); }
            let una = a.snd_una;
            for now in 50..54 { ack_a(&mut a, now, una, 1); }
            assert!(a.retx_pending);
            let before = a.rack.original_retry_span(una, a.snd_nxt).unwrap();
            small_tx(&mut a, 54, 27);
            assert_eq!(a.rack.original_retry_span(una, a.snd_nxt).unwrap(), before);
            let b1 = packet(&mut a, 54);
            let s1 = seg_a(&b1);
            assert_eq!((s1.header.sequence, s1.payload, retries_at(&a, una)), (una.0, &b"abcdefgh"[..], 1));
            if algorithm == RecoveryAlgorithm::NewReno {
                ack_a(&mut a, 55, una.wrapping_add(8), 1);
                let b2 = packet(&mut a, 56);
                assert_eq!((seg_a(&b2).payload, retries_at(&a, a.snd_una)), (&b"ijklmnop"[..], 1));
            }
        }
    }
}

#[test]
fn scaled_sack_entry_nextseg_rescue_and_post_rto_commit_exact_coverage() {
    for iss in [100, u32::MAX - 500] {
        let mut a = sack_flight(128, iss, 8);
        a.peer_scale = 1;
        let una = a.snd_una;
        sack_ack(&mut a, 200, una, &[(una.wrapping_add(128).0, una.wrapping_add(256).0), (una.wrapping_add(384).0, una.wrapping_add(768).0)]);
        for (now, offset) in [(201, 0), (202, 256)] {
            a.snd_wnd = 2;
            let seq = una.wrapping_add(offset);
            let before = a.rack.original_retry_span(seq, a.snd_nxt).unwrap();
            assert_eq!(before.successful_retries, 0);
            small_tx(&mut a, now, 147);
            assert_eq!(a.rack.original_retry_span(seq, a.snd_nxt).unwrap(), before);
            let b1 = packet(&mut a, now);
            let s1 = seg_a(&b1);
            assert_eq!((s1.header.sequence, s1.payload, retries_at(&a, seq)), (seq.0, &[0x77; 128][..], 1));
        }
        let next = a.receive.next();
        inject_sack(&mut a, 210, next, una.wrapping_add(384), ACK, 1, &[], &[]);
        let b2 = packet(&mut a, 211);
        let s2 = seg_a(&b2);
        assert_eq!((s2.header.sequence, s2.payload, a.sack_recovery.unwrap().rescue_rxt, retries_at(&a, una.wrapping_add(896))), (una.wrapping_add(896).0, &[0x77; 128][..], Some(a.snd_nxt), 1));

        let mut a = sack_flight(128, iss, 8);
        a.peer_scale = 1;
        let (una, deadline) = (a.snd_una, a.rto_deadline.unwrap());
        a.timeout(deadline).unwrap();
        a.snd_wnd = 2;
        let b3 = packet(&mut a, deadline);
        assert_eq!(seg_a(&b3).payload, &[0x77; 128]);
        let ranges = [(384, 512), (640, 768), (896, 1024)].map(|(l, r)| (una.wrapping_add(l).0, una.wrapping_add(r).0));
        sack_ack(&mut a, deadline + 1, una.wrapping_add(256), &ranges);
        for (time, offset) in [(2, 256), (3, 512)] {
            a.snd_wnd = 2;
            let b4 = packet(&mut a, deadline + time);
            let (s4, seq) = (seg_a(&b4), una.wrapping_add(offset));
            assert_eq!((s4.header.sequence, s4.payload, retries_at(&a, seq)), (seq.0, &[0x77; 128][..], 1));
        }
    }
}

#[test]
fn scaled_tlp_tail_retry_commits_but_zero_window_persist_does_not() {
    for iss in [100, u32::MAX - 1999] {
        let (mut a, _) = tlp_baseline_pair(iss);
        a.write(&[0x55; 4000]).unwrap();
        tx_n(&mut a, 100_000, 4);
        let (base, tail, pto) = (a.send_base, a.send_base.wrapping_add(3000), a.tlp_deadline.unwrap());
        a.timeout(pto).unwrap();
        a.snd_wnd = 2;
        let before = a.rack.original_retry_span(tail, a.snd_nxt).unwrap();
        small_tx(&mut a, pto, 1019);
        assert_eq!(a.rack.original_retry_span(tail, a.snd_nxt).unwrap(), before);
        let b1 = packet(&mut a, pto);
        let s1 = seg_a(&b1);
        assert_eq!((s1.header.sequence, s1.payload, retries_at(&a, tail), a.retry_limit(tail, 1000)), (tail.0, &[0x55; 1000][..], 1, 0));
        ack_a(&mut a, pto + 1, base, 0);
        let (before, deadline) = (a.rack.original_retry_span(base, a.snd_nxt).unwrap(), a.loss_timer.unwrap().1);
        a.timeout(deadline).unwrap();
        let b2 = packet(&mut a, deadline);
        assert_eq!((seg_a(&b2).payload, a.rack.original_retry_span(base, a.snd_nxt).unwrap()), (&[0x55; 1][..], before));
    }
}
fn config(capacity: usize, mss: u16) -> ConnectionConfig {
    ConnectionConfig {
        // Fixed-time equation/admission oracles intentionally bypass pacing.
        prr_pacing: false,
        send_capacity: capacity,
        receive_capacity: capacity,
        mss,
        ..ConnectionConfig::default()
    }
}

fn tuple() -> Tuple {
    Tuple {
        local: "192.0.2.1:1000".parse().unwrap(),
        remote: "192.0.2.2:2000".parse().unwrap(),
    }
}

fn reverse(tuple: Tuple) -> Tuple {
    Tuple {
        local: tuple.remote,
        remote: tuple.local,
    }
}

fn ip(tuple: Tuple) -> IpMetadata {
    IpMetadata {
        source: tuple.local.ip(),
        destination: tuple.remote.ip(),
    }
}

fn packet(connection: &mut Connection, now: Instant) -> Vec<u8> {
    let mut out = vec![0; 65535];
    let length = connection
        .transmit(now, &mut out)
        .unwrap()
        .expect("packet ready");
    out.truncate(length);
    out
}

fn deliver(from: &mut Connection, to: &mut Connection, now: Instant) -> Vec<u8> {
    let bytes = packet(from, now);
    let segment = wire::parse(ip(from.tuple()), &bytes).unwrap();
    to.input(now, &segment).unwrap();
    bytes
}

fn pair(cfg: ConnectionConfig, iss: u32) -> (Connection, Connection) {
    let mut a = Connection::active(tuple(), cfg.clone(), iss, 0).unwrap();
    let bytes = packet(&mut a, 0);
    let syn = wire::parse(ip(tuple()), &bytes).unwrap();
    let mut b = Connection::passive(reverse(tuple()), cfg, 900, 10, &syn).unwrap();
    deliver(&mut b, &mut a, 20);
    deliver(&mut a, &mut b, 30);
    assert_eq!(a.state(), State::Established);
    assert_eq!(b.state(), State::Established);
    assert!(a.take_events().connected);
    assert!(b.take_events().connected);
    (a, b)
}

fn seg_a(bytes: &[u8]) -> wire::Segment<'_> { wire::parse(ip(tuple()), bytes).unwrap() }
fn seg_b(bytes: &[u8]) -> wire::Segment<'_> { wire::parse(ip(reverse(tuple())), bytes).unwrap() }
fn seg_of<'a>(c: &Connection, bytes: &'a [u8]) -> wire::Segment<'a> { wire::parse(ip(c.tuple()), bytes).unwrap() }
fn tx_n(c: &mut Connection, now: Instant, n: usize) -> Vec<Vec<u8>> { (0..n).map(|_| packet(c, now)).collect() }
fn ack_a(c: &mut Connection, now: Instant, ack: Seq, wnd: u16) { let s = c.receive.next(); inject(c, now, s, ack, ACK, wnd, b""); }
fn ack_f(c: &mut Connection, now: Instant, ack: Seq, flags: u8, wnd: u16) { let s = c.receive.next(); inject(c, now, s, ack, flags, wnd, b""); }
fn no_tx(c: &mut Connection, now: Instant) { assert_eq!(c.transmit(now, &mut [0; 2048]), Ok(None)); }
fn small_tx(c: &mut Connection, now: Instant, n: usize) { assert_eq!(c.transmit(now, &mut vec![0; n]), Err(Error::OutputTooSmall)); }
fn retries_at(c: &Connection, seq: Seq) -> u32 { c.rack.original_retry_span(seq, c.snd_nxt).unwrap().successful_retries }
fn read_eq(c: &mut Connection, expected: &[u8]) { let mut out = vec![0; expected.len().max(1)]; assert_eq!(c.read(&mut out), Ok(expected.len())); assert_eq!(&out[..expected.len()], expected); }
fn hdr_b(seq: u32, ack: u32, flags: u8, window: u16) -> Header {
    Header { source_port: 2000, destination_port: 1000, sequence: seq, acknowledgment: ack, flags, window, urgent_pointer: 0 }
}
fn raw_in(to: &mut Connection, now: Instant, h: Header, opts: &[u8], data: &[u8]) {
    let m = ip(reverse(to.tuple()));
    let mut buf = vec![0; 64 + data.len()];
    let n = wire::encode(m, h, opts, data, &mut buf).unwrap();
    to.input(now, &wire::parse(m, &buf[..n]).unwrap()).unwrap();
}
fn pair_cfg(a_cfg: ConnectionConfig, b_cfg: ConnectionConfig, iss: u32, t1: u64, t2: u64) -> (Connection, Connection) {
    let mut a = Connection::active(tuple(), a_cfg, iss, 0).unwrap();
    let syn = packet(&mut a, 0);
    let mut b = Connection::passive(reverse(tuple()), b_cfg, 900, t1, &seg_a(&syn)).unwrap();
    deliver(&mut b, &mut a, t2);
    deliver(&mut a, &mut b, t2);
    (a, b)
}

#[test]
fn settled_receive_growth_uses_its_credit_even_on_close() {
    let (_, mut receiver) = pair(ConnectionConfig::default(), 0);
    let seq = receiver.receive.next();
    let ack = receiver.snd_una;
    inject(&mut receiver, 40, seq, ack, ACK, 65535, &[1; 1000]);
    let charged = receiver.receive.storage();
    assert_eq!(receiver.settle_receive_charge(), Some((0, charged)));
    assert_eq!(receiver.read(&mut [0; 1000]), Ok(1000));
    assert_eq!(receiver.settle_receive_charge(), None);
    let prepaid = receiver.receive_forward();

    let seq = receiver.receive.next();
    inject(&mut receiver, 50, seq, ack, ACK, 65535, &[2; 100]);
    let storage = receiver.receive.storage();
    assert!(storage < charged);
    assert_eq!(receiver.receive_forward(), prepaid);
    receiver.state = State::Closed;
    assert_eq!(receiver.settle_receive_charge(), None);
    assert_eq!(receiver.receive_forward(), charged - storage);
    assert_eq!(receiver.settle_receive_charge(), Some((charged, storage)));
    assert_eq!(receiver.receive_forward(), 0);
    assert_eq!(receiver.settle_receive_charge(), None);
}

#[test]
fn read_settles_previously_uncharged_receive_storage() {
    let (_, mut receiver) = pair(ConnectionConfig::default(), 0);
    let seq = receiver.receive.next();
    let ack = receiver.snd_una;
    inject(&mut receiver, 40, seq, ack, ACK, 65535, &[1; 5000]);
    let allocated = receiver.receive.storage();
    // A partial read keeps the whole frame. The connection has not yet
    // settled its insertion, so reading can increase the endpoint charge.
    let (count, _, storage) = receiver.consume_stream(&mut [0; 1]);
    assert_eq!((count, storage), (1, allocated));
    assert_eq!(receiver.settle_receive_storage(storage), Some((0, allocated)));
    let (count, _, spare) = receiver.consume_stream(&mut [0; 4999]);
    assert_eq!((count, spare), (4999, allocated - 5000));
    assert_eq!(receiver.settle_receive_storage(spare), Some((allocated, spare + RECEIVE_FORWARD)));
    assert_eq!(receiver.settle_receive_charge(), None);
}

#[path = "connection_persist_idle_restart_tests.rs"]
mod persist_idle_restart;

#[path = "connection_sender_metadata_tests.rs"]
mod sender_metadata;

#[path = "connection_pto_margin_tests.rs"]
mod pto_margin;

#[path = "connection_adaptive_ack_tests.rs"]
mod adaptive_ack_tests;

#[path = "connection_statistics_tests.rs"]
mod statistics;

#[path = "connection_persist_reopen_tests.rs"]
mod persist_reopen;

#[path = "fast_open_connection_tests.rs"]
mod fast_open_tests;

#[path = "connection_early_response_tests.rs"]
mod early_response;

#[path = "connection_early_ack_handoff_tests.rs"]
mod early_ack_handoff;

#[path = "connection_handshake_limit_tests.rs"]
mod handshake_limit;

#[path = "connection_syn_echo_tests.rs"]
mod syn_echo;

#[path = "connection_syn_deferral_tests.rs"]
mod syn_deferral;

#[path = "connection_ecn_prr_tests.rs"]
mod ecn_prr;

#[test]
fn transport_info_cubic_ecn_epoch_lifecycle() {
    for (enabled, timeout) in [(false, false), (true, false), (true, true)] {
        let cfg = ConnectionConfig { ecn: enabled, initial_window: InitialWindow::Iw10, congestion_algorithm: CongestionAlgorithm::Cubic, sack: true, rack: true, prr: true, ..config(8192, 1000) };
        let (_, mut a) = pair(cfg, 0);
        assert!(!a.transport_info().ecn_response);
        a.write(&[1; 4000]).unwrap();
        tx_n(&mut a, 40, 4);
        assert_eq!((a.transport_info().cwnd, a.transport_info().ecn_response), (10000, false));
        let base = a.snd_una;
        ack_f(&mut a, 50, base.wrapping_add(1000), ACK | ECE, 8192);
        assert_eq!((a.transport_info().ecn_response, a.prr.is_some()), (enabled, enabled));
        if !enabled { continue; }
        let ti = a.transport_info();
        assert_eq!((ti.cwnd, ti.ssthresh, a.data_flight(), a.ecn_cwr_pending), (5000, 7000, 3000, true));
        if timeout {
            a.timeout(a.rto_deadline.unwrap()).unwrap();
            assert!(a.transport_info().loss && !a.transport_info().ecn_response);
            continue;
        }
        ack_a(&mut a, 60, base.wrapping_add(4000), 8192);
        assert!(a.transport_info().ecn_response);
        a.write(&[2; 1000]).unwrap();
        let b1 = packet(&mut a, 61);
        assert_ne!(seg_of(&a, &b1).header.flags & CWR, 0);
        assert!(!a.ecn_cwr_pending && a.transport_info().ecn_response);
        ack_a(&mut a, 70, base.wrapping_add(5000), 8192);
        assert!(!a.transport_info().ecn_response);
    }
}

#[test]
fn transport_info_ecn_epoch_ends_on_recovery_exit() {
    for (recovery, sack) in [(RecoveryAlgorithm::Reno, false), (RecoveryAlgorithm::NewReno, false), (RecoveryAlgorithm::NewReno, true)] {
        for iss in [100, u32::MAX - 5999] {
            let cfg = ConnectionConfig { ecn: true, initial_window: InitialWindow::Iw10, congestion_algorithm: CongestionAlgorithm::Cubic, recovery_algorithm: recovery, sack, ..config(32_000, 1000) };
            let (mut a, _) = pair(cfg, iss);
            let (base, next) = (a.snd_una, a.receive.next());
            a.write(&[1; 6000]).unwrap();
            tx_n(&mut a, 40, 6);
            let ack = base.wrapping_add(3000);
            ack_f(&mut a, 50, ack, ACK | ECE, 32_000);
            assert!(a.transport_info().ecn_response);
            a.write(&[2; 1000]).unwrap();
            packet(&mut a, 60);
            let end = base.wrapping_add(7000);
            assert_eq!(a.snd_nxt, end);
            if sack { inject_sack(&mut a, 70, next, ack, ACK, 32_000, &[], &[(base.wrapping_add(4000).0, end.0)]); }
            else { for _ in 0..3 { ack_a(&mut a, 70, ack, 32_000); } }
            let info = a.transport_info();
            assert!(info.recovery && info.ecn_response);
            ack_a(&mut a, 80, end, 32_000);
            let info = a.transport_info();
            assert!(!info.recovery && !info.loss && !info.ecn_response, "{recovery:?}, sack={sack}, iss={iss}");
            assert_eq!(a.transport_info(), info);
        }
    }
}

#[test]
fn transport_info_ecn_epoch_ends_on_fin_only_ack() {
    for iss in [100, u32::MAX - 4000] {
        let cfg = ConnectionConfig { ecn: true, initial_window: InitialWindow::Iw10, congestion_algorithm: CongestionAlgorithm::Cubic, ..config(8192, 1000) };
        let (mut a, _) = pair(cfg, iss);
        let base = a.snd_una;
        a.write(&[1; 4000]).unwrap();
        tx_n(&mut a, 40, 4);
        ack_f(&mut a, 50, base.wrapping_add(1000), ACK | ECE, 8192);
        let end = base.wrapping_add(4000);
        ack_a(&mut a, 60, end, 8192);
        assert!(a.transport_info().ecn_response && a.send_base == end);
        a.shutdown().unwrap();
        let b1 = packet(&mut a, 70);
        let fin = seg_of(&a, &b1);
        assert!(fin.header.flags & FIN != 0 && fin.payload.is_empty());
        ack_a(&mut a, 80, end.wrapping_add(1), 8192);
        assert_eq!((a.state(), a.send_base, a.snd_una, a.transport_info().ecn_response), (State::FinWait2, end, end.wrapping_add(1), false));
    }
}

#[test]
fn transport_info_notsent_tracks_original_payload_across_wrap_ack_retry_and_fin() {
    for iss in [100, u32::MAX - 3] {
        let (mut a, _) = pair(ConnectionConfig { nagle: false, ..config(64, 8) }, iss);
        a.write(&[7; 16]).unwrap();
        assert_eq!(a.transport_info().notsent_bytes, 16);
        let before = a.transport_info();
        small_tx(&mut a, 40, 20);
        assert_eq!(a.transport_info(), before);
        packet(&mut a, 40);
        assert_eq!(a.transport_info().notsent_bytes, 8);
        let ack = a.send_base.wrapping_add(3);
        ack_a(&mut a, 50, ack, 64);
        assert_eq!((a.transport_info().send_used, a.transport_info().notsent_bytes), (13, 8));
        a.retx_pending = true;
        let retry = packet(&mut a, 60);
        assert_eq!((seg_a(&retry).header.sequence, a.transport_info().notsent_bytes), (ack.0, 8));
        packet(&mut a, 70);
        assert_eq!(a.transport_info().notsent_bytes, 0);
        a.shutdown().unwrap();
        packet(&mut a, 80);
        assert_eq!(a.transport_info().notsent_bytes, 0);
        let end = a.snd_nxt;
        ack_a(&mut a, 90, end, 64);
        assert_eq!(a.transport_info().send_used, 0);
        let done = a.transport_info().busy_time_us;
        a.update_time(100_000).unwrap();
        assert_eq!(a.transport_info().busy_time_us, done);
    }
}

#[test]
fn transport_info_receive_idle_clock_only_new_accepted_payload_resets() {
    let (mut a, _) = pair(config(64, 8), 100);
    a.update_time(1_000_020).unwrap();
    assert_eq!(a.transport_info().last_data_recv_ms, 1000);
    let (next, ack) = (a.receive.next(), a.snd_una);
    inject(&mut a, 1_010_020, next, ack, ACK, 64, &[]);
    assert_eq!(a.transport_info().last_data_recv_ms, 1010);
    inject(&mut a, 1_020_020, next, ack, ACK, 64, b"abc");
    assert_eq!(a.transport_info().last_data_recv_ms, 0);
    inject(&mut a, 1_030_020, next, ack, ACK, 64, b"abc");
    inject(&mut a, 1_040_020, next.wrapping_add(1000), ack, ACK, 64, b"bad");
    assert_eq!(a.transport_info().last_data_recv_ms, 20);
    inject(&mut a, 1_050_020, next.wrapping_add(8), ack, ACK, 64, b"ooo");
    assert_eq!((a.transport_info().last_data_recv_ms, a.readable_bytes()), (0, 3));
    assert_eq!(a.read(&mut [0; 3]), Ok(3));
    assert_eq!(a.transport_info_at(1_060_020).last_data_recv_ms, 10);
    inject(&mut a, 1_060_020, next.wrapping_add(3), ack, ACK, 64, b"defgh");
    assert_eq!(a.read(&mut [0; 8]), Ok(8));
    inject(&mut a, 1_070_020, next.wrapping_add(11), ack, ACK | FIN, 64, &[]);
    assert_eq!((a.transport_info().last_data_recv_ms, a.readable_bytes(), a.read(&mut [0; 3]), a.transport_info().busy_time_us), (10, 0, Ok(0), 0));
}

#[test]
fn transport_info_rwnd_and_busy_accrue_real_intervals_in_both_caller_units() {
    for scale in [1, 1000] {
        let mut cfg = ConnectionConfig { nagle: false, ..config(4096, 1000) };
        cfg.timebase.units_per_second = 1_000_000 * scale;
        let (mut a, _) = pair(cfg, 100);
        let (start, ack) = (100 * scale, a.snd_una);
        ack_a(&mut a, start, ack, 0);
        assert_eq!(a.transport_info_at(start + 50_000 * scale).rwnd_limited_us, 0);
        a.write(&[1; 1000]).unwrap();
        assert_eq!(a.transport_info_at(start + 100_000 * scale).rwnd_limited_us, 100_000);
        ack_a(&mut a, start + 200_000 * scale, ack, 2000);
        assert_eq!(a.transport_info().rwnd_limited_us, 200_000);
        packet(&mut a, start + 200_000 * scale);
        let ack = a.snd_nxt;
        ack_a(&mut a, start + 230_000 * scale, ack, 10);
        a.write(&[2; 1000]).unwrap();
        ack_a(&mut a, start + 330_000 * scale, ack, 2000);
        let info = a.transport_info();
        assert_eq!((info.rwnd_limited_us, info.busy_time_us, info.sndbuf_limited_us), (300_000, 330_000, 0));
        packet(&mut a, start + 330_000 * scale);
        let ack = a.snd_nxt;
        ack_a(&mut a, start + 350_000 * scale, ack, 2000);
        assert_eq!(a.transport_info().busy_time_us, 350_000);
        a.update_time(start + 450_000 * scale).unwrap();
        assert_eq!(a.transport_info().busy_time_us, 350_000);
    }
}

#[test]
fn upstream_rwnd_limited_reopen_event_orders() {
    for probe_first in [false, true] {
        let cfg = ConnectionConfig {
            timestamps: true, sack: true, rack: true, prr: true, tlp: true,
            initial_window: InitialWindow::Iw10, rto_min_us: 200_000, peer_max_ack_delay_us: 200_000,
            delayed_ack_us: 0, recovery_algorithm: RecoveryAlgorithm::Reno, ..config(65_536, 1460)
        };
        let mut a = Connection::active(tuple(), cfg, 100, 0).unwrap();
        packet(&mut a, 0);
        raw_in(&mut a, 10_000, hdr_b(900, 101, SYN | ACK, 0), &[2, 4, 3, 232, 1, 1, 4, 2], &[]);
        packet(&mut a, 10_000);
        assert!(!a.timestamps && !a.scaling && a.transport_info().rwnd_limited_us == 0);
        a.write(&[1; 1000]).unwrap();
        assert_eq!((a.transport_info_at(110_000).rwnd_limited_us, a.loss_timer), (100_000, Some((LossTimer::Zwp, 210_000))));
        if probe_first {
            a.timeout(210_000).unwrap();
            let b1 = packet(&mut a, 210_000);
            let p = seg_a(&b1);
            assert_eq!((p.header.sequence, p.payload.len(), a.snd_nxt, a.congestion.cwnd()), (100, 0, Seq(101), 10_000));
        }
        inject(&mut a, 210_000, Seq(901), Seq(101), ACK, 2000, &[]);
        assert_eq!((a.snd_wnd, a.probe_pending, a.transport_info().rwnd_limited_us), (2000, false, 200_000));
        let b2 = packet(&mut a, 210_000);
        let d1 = seg_a(&b2);
        assert_eq!((d1.header.sequence, d1.payload.len(), d1.header.flags), (101, 1000, PSH | ACK));
        let first_ack_at = 240_000;
        inject(&mut a, first_ack_at, Seq(901), Seq(1101), ACK, 10, &[]);
        a.write(&[2; 1000]).unwrap();
        no_tx(&mut a, first_ack_at);
        inject(&mut a, first_ack_at + 100_000, Seq(901), Seq(1101), ACK, 2000, &[]);
        let info = a.transport_info();
        assert_eq!((info.rwnd_limited_us, info.busy_time_us), (300_000, first_ack_at + 90_000));
        let b3 = packet(&mut a, first_ack_at + 100_000);
        let d2 = seg_a(&b3);
        assert_eq!((d2.header.sequence, d2.payload.len(), d2.header.flags), (1101, 1000, PSH | ACK));
        inject(&mut a, first_ack_at + 120_000, Seq(901), Seq(2101), ACK, 2000, &[]);
        assert_eq!(a.transport_info().busy_time_us, first_ack_at + 110_000);
    }
}

#[test]
fn transport_info_zero_window_standalone_fin_accrues_until_window_opens() {
    for iss in [100, u32::MAX] {
        for scale in [1, 1000] {
            let mut cfg = config(64, 8);
            cfg.timebase.units_per_second = 1_000_000 * scale;
            let (mut a, _) = pair(cfg, iss);
            let (start, ack) = (100 * scale, a.snd_una);
            ack_a(&mut a, start, ack, 0);
            a.shutdown().unwrap();
            assert_eq!(a.send.len(), 0);
            let (now, ticks, events, open) = (a.now, a.transport_ticks, a.events.clone(), start + 100_000 * scale);
            let info = a.transport_info_at(open);
            assert_eq!((info.busy_time_us, info.rwnd_limited_us, info.notsent_bytes, info.sndbuf_limited_us), (100_000, 100_000, 0, 0));
            assert_eq!(a.transport_info_at(open), info);
            assert_eq!((a.now, a.transport_ticks, &a.events), (now, ticks, &events));
            a.update_time(open).unwrap();
            assert_eq!(a.transport_info(), info);
            ack_a(&mut a, open, ack, 1);
            let b1 = packet(&mut a, open);
            let fin = seg_a(&b1);
            assert!(fin.header.flags == ACK | FIN && fin.payload.is_empty());
            let end = a.snd_nxt;
            assert_eq!(end, ack.wrapping_add(1));
            assert_eq!(a.transport_info_at(open + 10_000 * scale).rwnd_limited_us, 100_000);
            ack_a(&mut a, open + 10_000 * scale, end, 1);
            let done = a.transport_info();
            assert_eq!((done.busy_time_us, done.rwnd_limited_us, done.notsent_bytes), (110_000, 100_000, 0));
            a.update_time(open + 110_000 * scale).unwrap();
            assert_eq!((a.transport_info().busy_time_us, a.transport_info().rwnd_limited_us), (done.busy_time_us, done.rwnd_limited_us));
        }
    }
}

#[test]
fn transport_info_standalone_fin_window_limitation_matches_recovery_gates() {
    for iss in [100, u32::MAX - 5_000] {
        let (mut a, _) = pair(ConnectionConfig { initial_window: InitialWindow::Iw10, nagle: false, ..config(32_768, 1_000) }, iss);
        a.write(&[1; 10_000]).unwrap();
        tx_n(&mut a, 40, 10);
        assert_eq!(a.flight(), a.congestion.cwnd());
        a.shutdown().unwrap();
        a.snd_wnd = a.flight();
        let info = a.transport_info_at(100_040);
        assert_eq!((info.busy_time_us, info.rwnd_limited_us, info.notsent_bytes), (100_010, 100_000, 0));
        a.prr = Some(Prr::new(a.rack.diagnostic_packet_counts().unacked));
        assert_eq!(a.transport_info_at(100_040).rwnd_limited_us, 0);
        a.snd_wnd += 1;
        no_tx(&mut a, 40);
        a.snd_wnd -= 1;
        a.prr.as_mut().unwrap().acknowledge(1, 0, 5, false);
        assert_eq!((a.prr.unwrap().credit(), a.transport_info_at(100_040).rwnd_limited_us), (1, 100_000));
        a.sack_recovery = Some(SackRecovery { recovery_point: a.snd_nxt, high_rxt: a.snd_una, rescue_rxt: None, entry_pending: false, pipe: a.flight() });
        assert_eq!(a.transport_info_at(100_040).rwnd_limited_us, 100_000);
        a.sack_recovery.as_mut().unwrap().entry_pending = true;
        assert_eq!(a.transport_info_at(100_040).rwnd_limited_us, 0);
        a.prr = None;
        assert_eq!(a.transport_info_at(100_040).rwnd_limited_us, 100_000);
        a.sack_recovery = None;
        a.snd_wnd += 1;
        let b1 = packet(&mut a, 40);
        let fin = seg_a(&b1);
        assert!(fin.header.flags == ACK | FIN && fin.payload.is_empty());
        assert_eq!(a.transport_info_at(100_040).rwnd_limited_us, 0);
    }
}

#[test]
fn transport_info_sndbuf_requires_application_backpressure_and_send_starvation() {
    let (mut a, _) = pair(ConnectionConfig { nagle: false, ..config(16, 8) }, 100);
    a.update_time(100).unwrap();
    assert_eq!(a.write(&[1; 24]), Ok(16));
    assert_eq!(a.transport_info_at(200).sndbuf_limited_us, 0);
    tx_n(&mut a, 200, 2);
    assert_eq!(a.write(&[2]), Err(Error::WouldBlock));
    let info = a.transport_info_at(20_200);
    assert_eq!((info.busy_time_us, info.sndbuf_limited_us, info.rwnd_limited_us), (20_100, 20_000, 0));
    let partial = a.send_base.wrapping_add(3);
    ack_a(&mut a, 20_200, partial, 64);
    assert_eq!(a.transport_info_at(40_200).sndbuf_limited_us, 20_000);
    assert_eq!(a.write(&[2; 3]), Ok(3));
    packet(&mut a, 20_200);
    assert_eq!(a.transport_info_at(40_200).sndbuf_limited_us, 40_000);
    let end = a.snd_nxt;
    ack_a(&mut a, 40_200, end, 64);
    assert_eq!(a.transport_info_at(100_000).busy_time_us, 40_100);
}

#[test]
fn transport_info_congestion_exhaustion_is_not_rwnd_or_sndbuf_limitation() {
    let (mut a, _) = pair(ConnectionConfig { nagle: false, ..config(128, 8) }, 100);
    a.update_time(100).unwrap();
    assert_eq!(a.write(&[1; 129]), Ok(128));
    let cwnd = a.congestion.cwnd();
    while a.flight() < cwnd { packet(&mut a, 100); }
    let ack = a.snd_una;
    ack_a(&mut a, 100, ack, 0);
    let info = a.transport_info_at(100_100);
    assert_eq!((info.busy_time_us, info.rwnd_limited_us, info.sndbuf_limited_us), (100_000, 0, 0));
    assert!(info.notsent_bytes > 0);
}

#[test]
fn transport_info_busy_through_last_caller_tick() {
    for scale in [1, 1000] {
        let mut cfg = config(64, 8);
        cfg.timebase.units_per_second = 1_000_000 * scale;
        let mut a = Connection::active(tuple(), cfg, 100, 0).unwrap();
        packet(&mut a, 0);
        inject(&mut a, 0, Seq(900), Seq(101), SYN | ACK, 64, &[]);
        a.write(b"busy").unwrap();
        a.update_time(u64::MAX - 2).unwrap();
        a.update_time(u64::MAX - 1).unwrap();
        assert_eq!(a.transport_ticks[0], u64::MAX - 1);
        assert_eq!((a.transport_info_at(0).busy_time_us, a.transport_info_at(u64::MAX).busy_time_us), ((u64::MAX - 1) / scale, u64::MAX / scale));
        assert_eq!(a.update_time(0), Err(Error::TimeWentBackwards));
        a.update_time(u64::MAX).unwrap();
        a.update_time(u64::MAX).unwrap();
        assert_eq!(a.transport_ticks[0], u64::MAX);
    }
}

#[test]
fn transport_info_sampling_is_read_only_and_preserves_fractional_caller_ticks() {
    let mut cfg = config(64, 8);
    cfg.timebase.units_per_second = 1_000_000_000;
    let (mut a, _) = pair(cfg, 100);
    a.write(&[1; 8]).unwrap();
    let (now, ticks, events) = (a.now, a.transport_ticks, a.events.clone());
    let info = crate::allocation_tests::fail_after(0, || a.transport_info_at(now + 2500));
    assert_eq!((info.busy_time_us, a.transport_info_at(now + 2500)), (2, info));
    assert_eq!((a.now, a.transport_ticks, &a.events), (now, ticks, &events));
    for delta in 1..=2500 { a.update_time(now + delta).unwrap(); }
    assert_eq!((a.transport_info().busy_time_us, a.transport_ticks[0]), (2, 2500));
    a.abort();
    a.update_time(now + 1_000_000).unwrap();
    assert_eq!((a.transport_info().busy_time_us, a.transport_info_at(u64::MAX).last_data_recv_ms), (2, u32::MAX));
}

#[test]
fn receive_resize_allocates_nothing_and_sets_the_syn_offer() {
    let mut c = Connection::active(tuple(), ConnectionConfig { send_capacity: 1024, receive_capacity: 1, mss: 64, ..ConnectionConfig::default() }, 100, 0).unwrap();
    let charge = c.buffer_charge();
    let (result, failed) = crate::allocation_tests::fail_after(0, || (c.set_buffer_capacities(1024, 262144, 0), SendBuffer::new(1).is_err()));
    assert_eq!((result, failed, c.buffer_charge(), c.buffer_capacities(), c.syn_window, c.local_scale), (Ok(()), true, charge, (1024, 262144), 65535, 3));
}

#[test]
fn resize_before_first_syn_updates_offer_but_successful_output_freezes_it() {
    for passive in [false, true] {
        for failed_output in [false, true] {
            for (receive, window, scale) in [(32, 32, 0), (262144, 65535, 3)] {
                let cfg = ConnectionConfig { send_capacity: 1024, receive_capacity: 1024, mss: 64, ..ConnectionConfig::default() };
                let mut peer = Connection::active(reverse(tuple()), cfg.clone(), 900, 0).unwrap();
                let syn_b = packet(&mut peer, 0);
                let mut c = if passive { Connection::passive(tuple(), cfg, 100, 0, &seg_b(&syn_b)).unwrap() } else { Connection::active(tuple(), cfg, 100, 0).unwrap() };
                if failed_output {
                    c.set_buffer_capacities(1024, 131072, usize::MAX).unwrap();
                    assert_eq!((c.transmit(0, &mut []), c.snd_nxt), (Err(Error::OutputTooSmall), c.iss));
                }
                c.set_buffer_capacities(1024, receive, usize::MAX).unwrap();
                let b1 = packet(&mut c, 0);
                let offer = seg_of(&c, &b1);
                assert_eq!((offer.header.window, offer.options.window_scale), (window, Some(scale)));
                let edge = c.advertised_edge;
                c.set_buffer_capacities(1024, 16, usize::MAX).unwrap();
                c.set_buffer_capacities(1024, 524288, usize::MAX).unwrap();
                assert_eq!((c.advertised_edge, c.local_scale), (edge, scale));
                c.timeout(c.rto_deadline.unwrap()).unwrap();
                let now = c.now;
                let b2 = packet(&mut c, now);
                let retry = seg_of(&c, &b2);
                assert_eq!((retry.header.window, retry.options.window_scale), (window, Some(scale)));
            }
        }
    }
}

#[test]
fn pre_syn_resize_preserves_accepted_handshake_payload() {
    for fin in [false, true] {
        let cfg = ConnectionConfig { send_capacity: 1024, receive_capacity: 1024, mss: 64, ..ConnectionConfig::default() };
        let mut peer = Connection::active(reverse(tuple()), cfg.clone(), 900, 0).unwrap();
        let syn_b = packet(&mut peer, 0);
        let mut syn = seg_b(&syn_b);
        syn.payload = b"accepted handshake payload";
        if fin { syn.header.flags |= FIN; }
        let mut c = Connection::passive(tuple(), cfg, 100, 0, &syn).unwrap();
        let next = c.receive.next();
        for receive in [8, 32, 262144] {
            c.set_buffer_capacities(1024, receive, usize::MAX).unwrap();
            assert_eq!((c.receive.next(), c.receive_used, c.syn_window as usize), (next, syn.payload.len(), receive.min(65535)));
        }
        let b1 = packet(&mut c, 0);
        let offer = seg_of(&c, &b1);
        assert_eq!((offer.header.window, offer.options.window_scale), (65535, Some(3)));
        inject(&mut c, 10, next, Seq(101), ACK, 1024, b"");
        read_eq(&mut c, syn.payload);
    }
}

#[test]
fn live_buffer_resize_is_atomic_and_preserves_recovery_and_window_promises() {
    let cfg = ConnectionConfig { send_capacity: 128, receive_capacity: 128, mss: 32, nagle: false, rack: true, sack: true, ..ConnectionConfig::default() };
    let (mut a, mut b) = pair(cfg, u32::MAX - 40);
    a.write(b"abcdefghijklmnopqrstuvwxyz").unwrap();
    deliver(&mut a, &mut b, 40);
    let (scale, promised, next) = (b.local_scale, b.advertised_edge, b.receive.next());
    let before_rack = alloc::format!("{:?}", a.rack);
    let (snd_una, data_high, base) = (a.snd_una, a.data_high(), a.send_base.0);
    a.scoreboard.update(snd_una, data_high, &[Some((base + 2, base + 4)), None, None, None]);
    let before_sack = a.scoreboard.ranges().to_vec();
    crate::allocation_tests::fail_after(0, || a.set_buffer_capacities(256, 256, usize::MAX)).unwrap();
    assert_eq!((a.buffer_capacities(), a.send.len(), a.scoreboard.ranges()), ((256, 256), 26, before_sack.as_slice()));
    assert_eq!(alloc::format!("{:?}", a.rack), before_rack);
    a.set_buffer_capacities(4, 4, usize::MAX).unwrap();
    assert_eq!(a.write(b"!"), Err(Error::WouldBlock));
    assert!(!a.take_events().writable);
    for (adv, len, writable) in [(10, 16, false), (13, 3, true)] {
        a.with_local_tx(|a, pool| a.accept_ack(pool, a.send_base.wrapping_add(adv), false, None, a.snd_wnd, false, 0));
        assert_eq!((a.send.len(), a.take_events().writable), (len, writable));
    }
    b.set_buffer_capacities(4, 4, usize::MAX).unwrap();
    assert_eq!((b.advertised_edge, b.receive.next(), b.receive_window()), (promised, next, promised.distance_from(next)));
    b.set_buffer_capacities(256, 262144, usize::MAX).unwrap();
    assert_eq!(b.local_scale, scale);
    read_eq(&mut b, b"abcdefghijklmnopqrstuvwxyz");
    assert_eq!((b.local_scale, b.advertised_window(false)), (scale, u16::MAX));
}

#[test]
fn resizing_scaled_receive_credit_keeps_negotiated_scale_and_old_edge() {
    let cfg = ConnectionConfig { send_capacity: 1024, receive_capacity: 131072, mss: 32, nagle: false, ..ConnectionConfig::default() };
    let (mut a, mut b) = pair(cfg, u32::MAX - 12);
    assert_eq!(b.local_scale, 2);
    a.write(b"abcdefghijklmnopqrstuvwxyz").unwrap();
    deliver(&mut a, &mut b, 40);
    let (edge, clamp) = (b.advertised_edge, b.receive_capacity);
    b.set_buffer_capacities(1024, 4, usize::MAX).unwrap();
    b.immediate_ack();
    let b1 = packet(&mut b, 50);
    assert_eq!((b.advertised_edge, b.local_scale), (edge, 2));
    assert!(window_bound(&b, clamp).at_or_after(b.advertised_edge) && (u32::from(seg_of(&b, &b1).header.window) << 2) <= b.receive_window());
    read_eq(&mut b, b"abcdefghijklmnopqrstuvwxyz");
    b.set_buffer_capacities(1024, 262144, usize::MAX).unwrap();
    let b2 = packet(&mut b, 60);
    assert_eq!((b.local_scale, seg_of(&b, &b2).header.window), (2, u16::MAX));
    assert!(b.advertised_edge.after(edge) && window_bound(&b, b.receive_capacity).at_or_after(b.advertised_edge));
}

#[test]
fn caller_units_wire_rtt_and_timer_equivalence() {
    for granularity in [TimestampGranularity::Milliseconds, TimestampGranularity::Microseconds] {
        for rack in [false, true] {
            let trace = |scale: u64| {
                let cfg = ConnectionConfig {
                    timestamps: true, timestamp_granularity: granularity,
                    timebase: CallerTimebase { units_per_second: 1_000_000 * scale, ..CallerTimebase::default() },
                    sack: true, rack, tlp: rack, nagle: false, peer_max_ack_delay_us: 0, rto_min_us: 200_000,
                    keepalive: Some(KeepaliveConfig { idle_us: 7_200_000_000, interval_us: 75_000_000, probes: 9, send_garbage: false }),
                    ..config(16_000, 1000)
                };
                let start = (u64::from(u32::MAX) - 100) * granularity.tick_us();
                let at = |us| (start + us) * scale;
                let mut a = Connection::active(tuple(), cfg.clone(), 100, at(0)).unwrap();
                let syn_b = packet(&mut a, at(0));
                let mut b = Connection::passive(reverse(tuple()), cfg, 900, at(50_000), &seg_a(&syn_b)).unwrap();
                let (synack, ack) = (deliver(&mut b, &mut a, at(100_000)), deliver(&mut a, &mut b, at(100_000)));
                assert_eq!((a.rtt.srtt(), a.transport_info().rtt_us, a.rto()), (Some(100_000 * scale), Some(100_000), 300_000 * scale));
                a.write(&[1; 1976]).unwrap();
                let first = deliver(&mut a, &mut b, at(100_001));
                assert_eq!(b.ack_deadline, Some(at(300_001)));
                let (data_rto, pto) = (a.rto_deadline.unwrap() / scale, a.tlp_deadline.map(|t| t / scale));
                let (second, data_ack) = (deliver(&mut a, &mut b, at(100_001)), deliver(&mut b, &mut a, at(200_001)));
                let info = a.transport_info();
                assert_eq!((info.rtt_us, info.rttvar_us, info.rto_us), (Some(100_000), 37_500, 250_000));
                a.set_keepalive(Some(KeepaliveConfig { idle_us: 100, interval_us: 50, probes: 2, send_garbage: false })).unwrap();
                assert_eq!(a.keepalive_deadline, Some(at(200_101)));
                a.timeout(at(200_101)).unwrap();
                let keepalive = packet(&mut a, at(200_101));
                assert_eq!(a.keepalive_deadline, Some(at(200_151)));
                a.set_keepalive(None).unwrap();
                a.write(b"timeout").unwrap();
                assert_eq!(a.sws_deadline, Some(at(700_101)));
                a.set_user_timeout(123).unwrap();
                a.set_application_timeout(Some(321)).unwrap();
                assert_eq!((a.user_deadline(), a.application_deadline(), a.next_deadline()), (Some(at(200_224)), Some(at(200_422)), Some(at(200_224))));
                (a.challenge_ack_start, a.challenge_ack_sent) = (Some(at(200_101)), a.config.challenge_ack_limit);
                a.refresh_challenge_budget(at(1_200_100));
                assert_eq!(a.challenge_ack_sent, a.config.challenge_ack_limit);
                a.refresh_challenge_budget(at(1_200_101));
                assert_eq!(a.challenge_ack_sent, 0);
                a.update_time(at(200_102)).unwrap();
                assert_eq!(a.update_time(at(200_101)), Err(Error::TimeWentBackwards));
                a.time_wait();
                assert_eq!(a.time_wait_deadline, Some(at(120_200_102)));
                (vec![syn_b, synack, ack, first, second, data_ack, keepalive], info, data_rto, pto)
            };
            assert_eq!(trace(1), trace(1000));
        }
    }
}

#[test]
fn nanoseconds_preserve_sub_microsecond_rtt_and_rack_window() {
    for rack in [false, true] {
        let cfg = ConnectionConfig {
            sack: true, rack, tlp: rack, peer_max_ack_delay_us: 0,
            timebase: CallerTimebase { units_per_second: 1_000_000_000, ..CallerTimebase::default() },
            ..config(16_000, 1000)
        };
        let (mut a, _) = pair_cfg(cfg.clone(), cfg, 100, 0, 500);
        assert_eq!((a.rtt.srtt(), a.rtt.variance(), a.transport_info().rtt_us, a.rack_enabled()), (Some(500), 250, Some(0), rack));
        a.write(&[1; 2000]).unwrap();
        tx_n(&mut a, 1000, 2);
        rack_sack(&mut a, 1500, 0, &[(1000, 2000)]);
        assert_eq!((a.rack.ack_sample, a.rack_enabled(), a.rack.deadline), (Some(500), rack, rack.then_some(1625)));
    }
}

#[test]
fn caller_units_syn_timeout_guard_and_persist_cap() {
    for scale in [1, 1000] {
        let cfg = ConnectionConfig {
            timebase: CallerTimebase { units_per_second: 1_000_000 * scale, ..CallerTimebase::default() },
            rto_min_us: 200_000, user_timeout_us: 1, ..config(64, 8)
        };
        let mut a = Connection::active(tuple(), cfg.clone(), 100, 0).unwrap();
        assert_eq!(a.user_deadline(), Some(180_000_000 * scale));
        packet(&mut a, 0);
        a.timeout(1_000_000 * scale).unwrap();
        let syn_b = packet(&mut a, 1_000_000 * scale);
        let mut b = Connection::passive(reverse(tuple()), cfg, 900, 1_000_000 * scale, &seg_a(&syn_b)).unwrap();
        deliver(&mut b, &mut a, 1_100_000 * scale);
        deliver(&mut a, &mut b, 1_100_000 * scale);
        assert_eq!(a.rto(), 3_000_000 * scale);
        a.set_user_timeout(u64::MAX).unwrap();
        a.write(b"a").unwrap();
        deliver(&mut a, &mut b, 1_100_000 * scale);
        b.timeout(1_300_000 * scale).unwrap();
        deliver(&mut b, &mut a, 1_300_000 * scale);
        assert_eq!(a.rto(), 600_000 * scale);
        a.write(b"b").unwrap();
        let ack = a.snd_una;
        ack_a(&mut a, 1_300_000 * scale, ack, 0);
        (a.persist_interval, a.probe_pending) = (40_000_000 * scale, true);
        packet(&mut a, 1_300_000 * scale);
        assert_eq!(a.persist_interval, 60_000_000 * scale);
    }
}

#[test]
fn caller_ticks_timestamp_wakeup_wrap_paws_and_overflow() {
    for scale in [1, 1000] {
        for granularity in [TimestampGranularity::Milliseconds, TimestampGranularity::Microseconds] {
            let cfg = ConnectionConfig {
                timestamps: true, timestamp_granularity: granularity, timestamp_bytes_per_tick: 1,
                timebase: CallerTimebase { units_per_second: 1_000_000 * scale, ..CallerTimebase::default() },
                ..config(64, 8)
            };
            let period = granularity.tick_us() * scale;
            let wrap = (1u64 << 32) * period;
            let mut a = Connection::active(tuple(), cfg.clone(), 100, wrap - period).unwrap();
            packet(&mut a, wrap - period);
            a.syn_pending = true;
            assert_eq!((a.next_deadline(), a.timestamp_value(wrap - period), a.timestamp_value(wrap)), (Some(wrap), u32::MAX, 0));
            a.update_time(wrap).unwrap();
            assert_eq!(a.update_time(wrap - 1), Err(Error::TimeWentBackwards));
            (a.timestamps, a.state, a.snd_una, a.ts_recent, a.ts_recent_at) = (true, State::Established, a.snd_nxt, 100, wrap);
            let (next, ack) = (a.receive.next(), a.snd_una);
            timestamp_input(&mut a, wrap + PAWS_RECENT_EXPIRY_US * scale - 1, next, ack, ACK, Some((99, 0)), b"");
            assert_eq!(a.ts_recent, 100);
            timestamp_input(&mut a, wrap + PAWS_RECENT_EXPIRY_US * scale, next, ack, ACK, Some((99, 0)), b"");
            assert_eq!(a.ts_recent, 99);
            let mut end = Connection::active(tuple(), cfg, 100, u64::MAX - 1).unwrap();
            packet(&mut end, u64::MAX - 1);
            end.syn_pending = true;
            end.set_user_timeout(u64::MAX).unwrap();
            end.set_application_timeout(Some(u64::MAX)).unwrap();
            assert_eq!((end.rto_deadline, end.next_deadline(), end.user_deadline(), end.application_deadline()), (Some(u64::MAX), Some(u64::MAX), Some(u64::MAX), Some(u64::MAX)));
            end.time_wait();
            assert_eq!(end.time_wait_deadline, Some(u64::MAX));
        }
    }
}

// Establish actual cumulative progress beyond ISS, retaining the original
// congestion window so each recovery scenario still starts at its chosen IW.
fn prime_newreno(sender: &mut Connection) {
    let congestion = sender.congestion.clone();
    sender.write(b"x").unwrap();
    packet(sender, sender.now + 1);
    let next = sender.receive.next();
    let end = sender.snd_nxt;
    let window = (sender.snd_wnd >> sender.peer_scale) as u16;
    inject(sender, sender.now + 1, next, end, ACK, window, b"");
    sender.congestion = congestion;
    sender.congestion.observe_ack(end);
}

fn primed_pair(cfg: ConnectionConfig, iss: u32) -> (Connection, Connection) {
    let (mut a, mut b) = pair(cfg, iss);
    let congestion = a.congestion.clone();
    a.write(b"x").unwrap();
    deliver(&mut a, &mut b, 31);
    b.immediate_ack();
    deliver(&mut b, &mut a, 32);
    a.congestion = congestion;
    a.congestion.observe_ack(a.snd_una);
    (a, b)
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
//= type=test
//= reason=Initial ssthresh is the maximum serial-safe window; real initial-guard and first-loss traces assert it and its reduction.
//# The initial value of ssthresh SHOULD be set arbitrarily high (e.g., to the size of the largest
//# possible advertised window), but ssthresh MUST be reduced in response to congestion.
//= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
//= type=test
//= reason=Inclusive initial ISS is stored as exclusive ISS+1; unknown ACK history retains the strict initial guard, while real handshake history permits the optional section4.1 exception. Loss-epoch equality and timeout guards are retained.
//# When the TCP protocol control block is initialized, recover is set to the initial send sequence
//# number.
//= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
//= type=test
//= reason=Unknown-history initial and retained loss-epoch third-duplicate suppression leaves threshold unchanged; initial validated handshake history enables the optional section4.1 exception. Active-recovery RTO and ECN shared epochs remain guarded.
//# When the third duplicate ACK is received, the TCP sender first checks the value of recover to
//# see if the Cumulative Acknowledgment field covers more than recover. If so, the value of
//# recover is incremented to the value of the highest sequence number transmitted by the TCP so
//# far. The TCP then enters fast retransmit (step 2 of Section 3.2 of [RFC5681]). If not, the TCP
//# does not enter fast retransmit and does not reset ssthresh.
//= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
//= type=test
//= reason=Basic NewReno uses exclusive boundaries requiring strictly greater cumulative ACK. The optional section4.1 heuristic applies only to the initial boundary with validated ACK history; retained loss boundaries remain strict, including after RTO and wrap.
//# Because the acknowledgment field contains the sequence number that the sender next expects to
//# receive, the acknowledgment "ack_number" covers more than recover when ack_number - 1 >
//# recover; i.e., at least one byte more of data is acknowledged beyond the highest byte that was
//# outstanding when fast retransmit was last entered.
//= https://www.rfc-editor.org/rfc/rfc6582#section-6
//= type=test
//= reason=Basic NewReno uses exclusive boundaries requiring strictly greater cumulative ACK. The optional section4.1 heuristic applies only to the initial boundary with validated ACK history; retained loss boundaries remain strict, including after RTO and wrap.
//# Entry into fast recovery is only possible when the Cumulative Acknowledgment field covers more
//# than the state variable recover.
fn newreno_initial_boundary_and_loss_epoch_are_distinct() {
    for iss in [100, u32::MAX - 1, u32::MAX] {
        for algorithm in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
            let (mut a, _) = pair(ConnectionConfig { recovery_algorithm: algorithm, ..config(128, 4) }, iss);
            a.congestion = Congestion::new(4, algorithm, a.config.initial_window, Seq(iss));
            assert_eq!(a.congestion.ssthresh(), 0x7fff_ffff);
            a.write(&[1; 32]).unwrap();
            tx_n(&mut a, 40, 4);
            let base = a.snd_una;
            for _ in 0..3 { ack_a(&mut a, 50, base, 128); }
            assert_eq!(a.retx_pending, algorithm == RecoveryAlgorithm::Reno);
            if algorithm == RecoveryAlgorithm::Reno { continue; }
            assert_eq!(a.congestion.ssthresh(), 0x7fff_ffff);
            ack_a(&mut a, 60, base.wrapping_add(1), 128);
            for _ in 0..3 { ack_a(&mut a, 70, base.wrapping_add(1), 128); }
            assert!(a.retx_pending && a.congestion.ssthresh() == 8);
            let end = a.snd_nxt;
            packet(&mut a, 80);
            ack_a(&mut a, 90, end, 128);
            assert_eq!(a.congestion.cwnd(), 8);
            tx_n(&mut a, 100, 2);
            let threshold = a.congestion.ssthresh();
            for _ in 0..3 { ack_a(&mut a, 110, end, 128); }
            assert!(!a.retx_pending && a.congestion.ssthresh() == threshold);
            let deadline = a.rto_deadline.unwrap();
            a.timeout(deadline).unwrap();
            packet(&mut a, deadline);
            let threshold = a.congestion.ssthresh();
            for _ in 0..3 { ack_a(&mut a, deadline + 1, end, 128); }
            assert!(!a.retx_pending && a.congestion.ssthresh() == threshold);
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6582#section-1
//= type=test
//= reason=Local receive-SACK permission is directional. Actual ACK scoreboard evidence selects RFC6675; absent evidence ordinary NewReno repairs two holes, for local sack=true/peer sack=false with RACK/PRR on or off. Limited Transmit still requires new SACK if permitted; existing first-flight directional SACK tests remain intact.
//# This document applies to TCP connections that are unable to use the TCP Selective
//# Acknowledgment (SACK) option, either because the option is not locally supported or because the
//# TCP peer did not indicate a willingness to use SACK.
fn unavailable_sack_feedback_uses_newreno_without_bilateral_permission() {
    for (rack, prr) in [(false, false), (true, false), (true, true)] {
        for iss in [100, u32::MAX - 20] {
            let cfg = ConnectionConfig { sack: true, rack, prr, initial_window: InitialWindow::Iw10, ..config(128, 4) };
            let (mut a, mut b) = pair_cfg(cfg.clone(), ConnectionConfig { sack: false, ..cfg }, iss, 10, 20);
            assert!(a.sack_receive && !a.sack_send);
            a.write(b"x").unwrap();
            deliver(&mut a, &mut b, 31);
            b.immediate_ack();
            deliver(&mut b, &mut a, 32);
            a.write(&[0x55; 40]).unwrap();
            let flight = tx_n(&mut a, 40, 10);
            let (base, cwnd) = (a.snd_una, a.congestion.cwnd());
            for (i, bytes) in flight.iter().enumerate().skip(1) {
                if i == 2 { continue; }
                b.input(50, &seg_a(bytes)).unwrap();
                let ack = deliver(&mut b, &mut a, 50);
                assert!(seg_b(&ack).options.sack_blocks.iter().all(Option::is_none));
                if a.duplicate_acks <= 2 { assert!(!a.limited_pending && a.congestion.cwnd() == cwnd); }
            }
            assert!(a.congestion.in_fast_recovery() && a.sack_recovery.is_none() && a.prr.is_some() == prr);
            let r1 = deliver(&mut a, &mut b, 60);
            assert_eq!(seg_a(&r1).header.sequence, base.0);
            deliver(&mut b, &mut a, 61);
            assert!(a.congestion.in_fast_recovery() && a.retx_pending);
            let r2 = deliver(&mut a, &mut b, 62);
            assert_eq!(seg_a(&r2).header.sequence, base.wrapping_add(8).0);
            deliver(&mut b, &mut a, 63);
            assert!(!a.congestion.in_recovery() && a.flight() == 0);
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.3
//= type=test
//= reason=NewReno/SACK/RACK entries without PRR and covering ACK exits give cwnd2000 below ssthresh4000; first next MSS ACK leaves cwnd unchanged, second grows by one MSS; RTO restores slow start. No global PRR/half-flight claim.
//# has been successfully retransmitted, cwnd MUST be set to no more than ssthresh and congestion
//# avoidance MUST be used to further increase cwnd.
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.3
//= type=test
//= reason=NewReno/SACK/RACK entries without PRR and covering ACK exits give cwnd2000 below ssthresh4000; first next MSS ACK leaves cwnd unchanged, second grows by one MSS; RTO restores slow start. No global PRR/half-flight claim.
//# Finally, after all loss in the given window of segments has been successfully retransmitted,
//# cwnd MUST be set to no more than ssthresh and congestion avoidance MUST be used to further
//# increase cwnd.
fn enhanced_exit_uses_avoidance_below_threshold_until_rto() {
    for mode in 0..3 {
        for iss in [100, u32::MAX - 20] {
            let cfg = ConnectionConfig { sack: mode != 0, rack: mode >= 2, prr: mode == 3, initial_window: InitialWindow::Iw10, ..config(8192, 1000) };
            let (mut a, _) = pair(cfg, iss);
            prime_newreno(&mut a);
            a.write(&[1; 8000]).unwrap();
            tx_n(&mut a, 100_000, 8);
            let (base, end, seq) = (a.snd_una, a.snd_nxt, a.receive.next());
            if mode == 0 {
                for _ in 0..3 { ack_a(&mut a, 200_000, base, 8192); }
            } else {
                inject_sack(&mut a, 200_000, seq, base, ACK, 8192, b"", &[(base.wrapping_add(1000).0, end.0)]);
                if a.sack_recovery.is_none() { a.timeout(a.rack.deadline.unwrap()).unwrap(); }
                assert!(a.sack_recovery.is_some() && a.prr.is_some() == (mode == 3));
            }
            let now = a.now + 1;
            packet(&mut a, now);
            ack_a(&mut a, now + 1, end, 8192);
            assert!(!a.congestion.in_recovery() && (a.congestion.cwnd(), a.congestion.ssthresh()) == (2000, 4000));
            a.write(&[2; 4000]).unwrap();
            tx_n(&mut a, now + 2, 2);
            ack_a(&mut a, now + 100_002, end.wrapping_add(1000), 8192);
            assert_eq!(a.congestion.cwnd(), 2000);
            ack_a(&mut a, now + 100_003, end.wrapping_add(2000), 8192);
            assert_eq!(a.congestion.cwnd(), 3000);
            tx_n(&mut a, now + 100_004, 2);
            let deadline = a.rto_deadline.unwrap();
            a.timeout(deadline).unwrap();
            assert_eq!(a.congestion.cwnd(), 1000);
            packet(&mut a, deadline);
            let una = a.snd_una;
            ack_a(&mut a, deadline + 1, una.wrapping_add(1000), 8192);
            assert_eq!(a.congestion.cwnd(), 2000);
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
//= type=test
//= reason=Actual bounded flight output followed one RTT later by delayed or one-byte divided ACKs: exact cumulative byte ledger and at most one SMSS increase for each of three flights, including wrap.
//# * SHOULD increment cwnd per equation (2) once per RTT
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
//= type=test
//= reason=Actual bounded flight output followed one RTT later by delayed or one-byte divided ACKs: exact cumulative byte ledger and at most one SMSS increase for each of three flights, including wrap.
//# * MUST NOT increment cwnd by more than SMSS bytes
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
//= type=test
//= reason=Actual bounded flight output followed one RTT later by delayed or one-byte divided ACKs: exact cumulative byte ledger and at most one SMSS increase for each of three flights, including wrap.
//# Note that during congestion avoidance, cwnd MUST NOT be
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
//= type=test
//= reason=Connection ACK parsing frees only new cumulative payload bytes, with one-byte division and delayed cumulative ACK byte ledger through wrap; data_flight_excludes_control_and_retains_sacked_payload separately excludes FIN ACK growth and SACK-only release.
//# where N is the number of previously unacknowledged bytes acknowledged in the incoming ACK.
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
//= type=test
//= reason=Actual bounded flight output followed one RTT later by delayed or one-byte divided ACKs: exact cumulative byte ledger and at most one SMSS increase for each of three flights, including wrap.
//# The RECOMMENDED way to increase cwnd during congestion avoidance is to count the number of
//# bytes that have been acknowledged by ACKs for new data. (A drawback of this implementation is
//# that it requires maintaining an additional state variable.) When the number of bytes
//# acknowledged reaches cwnd, then cwnd can be incremented by up to SMSS bytes. Note that during
//# congestion avoidance, cwnd MUST NOT be increased by more than SMSS bytes per RTT. This method
//# both allows TCPs to increase cwnd by one segment per RTT in the face of delayed ACKs and
//# provides robustness against ACK Division attacks.
fn congestion_avoidance_rtt_flights_resist_delayed_and_divided_acks() {
    for divided in [false, true] {
        let (mut a, _) = pair(config(32768, 1000), u32::MAX - 2000);
        prime_newreno(&mut a);
        a.write(&[1; 4000]).unwrap();
        tx_n(&mut a, 100_000, 4);
        let d = a.rto_deadline.unwrap();
        a.timeout(d).unwrap();
        packet(&mut a, d);
        let base = a.snd_una;
        ack_a(&mut a, d + 100_000, base.wrapping_add(1000), 32768);
        assert_eq!((a.congestion.cwnd(), a.congestion.ssthresh()), (2000, 2000));
        ack_a(&mut a, d + 100_001, base.wrapping_add(4000), 32768);
        let mut now = d + 100_002;
        for _ in 0..3 {
            let (cwnd, before) = (a.congestion.cwnd(), a.acknowledged());
            a.write(&vec![2; cwnd as usize]).unwrap();
            let base = a.snd_una;
            let mut outputs = 0;
            while let Some(n) = a.transmit(now, &mut [0; 2048]).unwrap() { assert!(n > 20); outputs += 1; }
            assert_eq!((outputs, a.data_flight()), (cwnd / 1000, cwnd));
            no_tx(&mut a, now + 99_999);
            now += 100_000;
            let (step, mut covered) = (if divided { 1 } else { 2000 }, 0);
            while covered < cwnd {
                covered = (covered + step).min(cwnd);
                ack_a(&mut a, now, base.wrapping_add(covered), 32768);
                assert_eq!((a.acknowledged() - before, a.data_flight(), a.congestion.cwnd()), (u64::from(covered), cwnd - covered, cwnd + if covered == cwnd { 1000 } else { 0 }));
            }
            now += 1;
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5681#section-2
//= type=test
//= reason=Integrated outstanding-data, empty-payload, SYN/FIN, cumulative-equality and unchanged/nonzero-window predicate matrix; advancing and data-bearing ACKs reset duplicate count, and the third eligible duplicate repairs current UNA.
//# DUPLICATE ACKNOWLEDGMENT: An acknowledgment is considered a "duplicate" in the following
//# algorithms when (a) the receiver of the ACK has outstanding data, (b) the incoming
//# acknowledgment carries no data, (c) the SYN and FIN bits are both off, (d) the acknowledgment
//# number is equal to the greatest acknowledgment received on the given connection (TCP.UNA from
//# [RFC793]) and (e) the advertised window in the incoming acknowledgment equals the advertised
//# window in the last incoming acknowledgment.
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
//= type=test
//= reason=Integrated advancing/ineligible ACK reset trace denies premature retransmission and checks repair sequence at the third eligible duplicate after reset. Initial NewReno guard is separately asserted, not waived as a duplicate-eligibility exception.
//# The fast retransmit algorithm uses the arrival of 3 duplicate ACKs (as defined in section 2,
//# without any intervening ACKs which move SND.UNA) as an indication that a segment has been lost.
//# After receiving 3 duplicate ACKs, TCP performs a retransmission of what appears to be the
//# missing segment, without waiting for the retransmission timer to expire.
fn duplicate_ack_eligibility_and_intervening_advancement_reset() {
    for variant in 0..8 {
        let (mut a, _) = pair(config(128, 4), 100);
        prime_newreno(&mut a);
        if variant == 7 { a.shutdown().unwrap(); packet(&mut a, 40); assert_eq!((a.flight(), a.data_flight()), (1, 0)); }
        else if variant != 0 { a.write(&[1; 16]).unwrap(); tx_n(&mut a, 40, 4); }
        let (seq, una) = (a.receive.next(), a.snd_una);
        let (ack, flags, window, payload): (_, _, _, &[u8]) = match variant {
            1 => (una, ACK, 128, b"data"), 2 => (una, ACK | SYN, 128, b""), 3 => (una, ACK | FIN, 128, b""),
            4 => (una.wrapping_add(u32::MAX), ACK, 128, b""), 5 => (una, ACK, 127, b""), 6 => (una, ACK, 0, b""),
            _ => (una, ACK, 128, b""),
        };
        inject(&mut a, 50, seq, ack, flags, window, payload);
        assert!(!a.retx_pending && a.duplicate_acks == 0);
    }
    let (mut a, _) = pair(config(128, 4), u32::MAX - 7);
    prime_newreno(&mut a);
    a.write(&[1; 16]).unwrap();
    tx_n(&mut a, 40, 4);
    let (seq, una) = (a.receive.next(), a.snd_una);
    for _ in 0..2 { ack_a(&mut a, 50, una, 128); }
    ack_a(&mut a, 60, una.wrapping_add(1), 128);
    assert_eq!(a.duplicate_acks, 0);
    for _ in 0..2 { ack_a(&mut a, 70, una.wrapping_add(1), 128); }
    assert!(!a.retx_pending);
    inject(&mut a, 71, seq, una.wrapping_add(1), ACK, 128, b"x");
    assert_eq!(a.duplicate_acks, 0);
    for count in 1..=3 {
        ack_a(&mut a, 80, una.wrapping_add(1), 128);
        assert_eq!(a.retx_pending, count == 3);
    }
    let retry = packet(&mut a, 81);
    assert_eq!(seg_a(&retry).header.sequence, una.wrapping_add(1).0);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
//= type=test
//= reason=Non-SACK and SACK receivers immediately emit cumulative ACKs after only part of an existing gap is filled, and after full fill; each input produces at most one committed ACK.
//# In addition, a TCP receiver SHOULD send an immediate ACK when the incoming segment fills in all
//# or part of a gap in the sequence space.
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
//= type=test
//= reason=Non-SACK and SACK receivers immediately emit cumulative ACKs after only part of an existing gap is filled, and after full fill; each input produces at most one committed ACK.
//# To provide feedback to senders recovering from losses, the receiver SHOULD send an immediate
//# ACK when it receives a data segment that fills in all or part of a gap in the sequence space.
fn partial_gap_ack_is_immediate_and_output_is_coalesced() {
    for sack in [false, true] {
        let (mut a, _) = pair(ConnectionConfig { sack, ..config(128, 8) }, 100);
        let (base, ack) = (a.receive.next(), a.snd_nxt);
        for (off, data, immediate) in [(8, &b"ijkl"[..], true), (0, &b"ab"[..], true), (2, &b"cd"[..], true), (4, &b"efgh"[..], true), (12, &b"mn"[..], false)] {
            inject(&mut a, 40, base.wrapping_add(off), ack, ACK, 128, data);
            assert_eq!(a.ack_pending, immediate);
            if !immediate { a.timeout(200_040).unwrap(); }
            let now = a.now;
            let b1 = packet(&mut a, now);
            assert_eq!(seg_a(&b1).header.acknowledgment, a.receive.next().0);
            no_tx(&mut a, now);
            a.timeout(now).unwrap();
            no_tx(&mut a, now);
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5681#section-2
//= type=test
//= reason=Separate payload FlightSize from transport sequence-space flight: SYN0/FIN0 payload accounting, SACK-only preservation, divided cumulative release and unchanged cwnd on FIN-only ACK are directly asserted through wrap. RFC9937 PRR snapshots unsacked payload and includes the triggering ACK delivery.
//# FLIGHT SIZE: The amount of data that has been sent but not yet cumulatively acknowledged.
fn data_flight_excludes_control_and_retains_sacked_payload() {
    let mut a = Connection::active(tuple(), sack_config(128), u32::MAX, 0).unwrap();
    packet(&mut a, 0);
    assert_eq!((a.flight(), a.data_flight()), (1, 0));
    let (mut a, _) = pair(ConnectionConfig { initial_window: InitialWindow::Iw10, ..sack_config(128) }, u32::MAX - 100);
    a.write(&[1; 512]).unwrap();
    a.shutdown().unwrap();
    tx_n(&mut a, 40, 4);
    let (base, end) = (a.snd_una, a.data_high());
    assert_eq!((a.flight(), a.data_flight()), (513, 512));
    sack_ack(&mut a, 50, base, &[(base.wrapping_add(128).0, end.0)]);
    assert_eq!((a.flight(), a.data_flight(), a.send.len(), a.congestion.ssthresh()), (513, 512, 512, 256));
    sack_ack(&mut a, 60, base.wrapping_add(1), &[]);
    assert_eq!((a.flight(), a.data_flight(), a.send.len()), (512, 511, 511));
    sack_ack(&mut a, 70, end, &[]);
    assert_eq!((a.flight(), a.data_flight()), (1, 0));
    let cwnd = a.congestion.cwnd();
    sack_ack(&mut a, 80, end.wrapping_add(1), &[]);
    assert_eq!((a.flight(), a.data_flight(), a.congestion.cwnd()), (0, 0, cwnd));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
//= type=test
//= reason=Actual fourth eligible duplicate grants one fresh SMSS, with sequence and payload assertions; exhausted cwnd and rwnd independently deny further output.
//# When previously unsent data is available and the new value of cwnd and the receiver's
//# advertised window allow, a TCP SHOULD send 1*SMSS bytes of previously unsent data.
fn fourth_duplicate_grants_fresh_mss_only_with_both_windows() {
    for window in [20, 24, 128] {
        let (mut a, _) = primed_pair(config(128, 4), 100);
        a.write(&[1; 32]).unwrap();
        tx_n(&mut a, 40, 4);
        let (una, end) = (a.snd_una, a.snd_nxt);
        ack_a(&mut a, 49, una, window);
        for _ in 0..3 { ack_a(&mut a, 50, una, window); }
        packet(&mut a, 51);
        let fresh = packet(&mut a, 51);
        assert_eq!((seg_a(&fresh).header.sequence, a.flight()), (end.0, 20));
        no_tx(&mut a, 51);
        ack_a(&mut a, 52, una, window);
        assert_eq!(a.congestion.cwnd(), 24);
        if window == 20 { no_tx(&mut a, 53); }
        else {
            let f2 = packet(&mut a, 53);
            let s2 = seg_a(&f2);
            assert_eq!((s2.header.sequence, s2.payload.len()), (end.wrapping_add(4).0, 4));
            no_tx(&mut a, 53);
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.3
//= type=test
//= reason=Ordinary Reno/NewReno wire retransmissions, successive flights and wrap assert both window/threshold reductions; lost-fast-retransmission RTO uses bounded prior threshold rather than unchanged flight. Repeat RTO retains threshold. RACK lost-retransmission response is separately asserted in rack_replacement_loss_renews_response_without_cumulative_progress.
//# Loss in two successive windows of data, or the loss of a retransmission, should be taken as two
//# indications of congestion and, therefore, cwnd (and ssthresh) MUST be lowered twice in this
//# case.
fn successive_loss_windows_and_lost_fast_retransmission_reduce_twice() {
    for algorithm in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
        for lost_retransmission in [false, true] {
            for iss in [100, u32::MAX - 20] {
                let (mut a, _) = pair(ConnectionConfig { recovery_algorithm: algorithm, initial_window: InitialWindow::Iw10, ..config(128, 4) }, iss);
                prime_newreno(&mut a);
                a.write(&[1; 40]).unwrap();
                tx_n(&mut a, 40, 10);
                let (una, end) = (a.snd_una, a.snd_nxt);
                for _ in 0..3 { ack_a(&mut a, 50, una, 128); }
                assert_eq!((a.congestion.cwnd(), a.congestion.ssthresh()), (32, 20));
                packet(&mut a, 51);
                if lost_retransmission {
                    let d = a.rto_deadline.unwrap();
                    a.timeout(d).unwrap();
                    assert_eq!((a.congestion.cwnd(), a.congestion.ssthresh()), (4, 10));
                    packet(&mut a, d);
                    a.timeout(a.rto_deadline.unwrap()).unwrap();
                    assert_eq!(a.congestion.ssthresh(), 10);
                } else {
                    ack_a(&mut a, 60, end, 128);
                    let cwnd = a.congestion.cwnd();
                    assert_eq!(cwnd, if algorithm == RecoveryAlgorithm::Reno { 20 } else { 8 });
                    a.write(&[2; 40]).unwrap();
                    tx_n(&mut a, 70, cwnd as usize / 4);
                    ack_a(&mut a, 80, end.wrapping_add(1), 128);
                    for _ in 0..3 { ack_a(&mut a, 90, end.wrapping_add(1), 128); }
                    assert!(a.retx_pending && a.congestion.ssthresh() < 20 && a.congestion.cwnd() < 32);
                    assert_eq!(a.congestion.ssthresh(), ((cwnd - 1) / 2).max(8));
                }
            }
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
//= type=test
//= reason=Actual output counts after delayed data, piggyback reply and deadline/second-packet races; partial_gap_ack_is_immediate_and_output_is_coalesced covers gap and partial-fill immediate feedback. No receive-credit update is counted as a data ACK.
//# A TCP receiver MUST NOT generate more than one ACK for every incoming segment, other than to
//# update the offered window as the receiving application consumes new data (see [RFC813] and page
//# 42 of [RFC793]).
fn ack_output_coalesces_duplex_piggyback_and_timer_races() {
    for piggyback in [false, true] {
        let (mut a, _) = pair(config(128, 8), 100);
        let (next, ack) = (a.receive.next(), a.snd_nxt);
        inject(&mut a, 40, next, ack, ACK, 128, b"ab");
        assert_eq!(a.ack_deadline, Some(200_040));
        if piggyback { a.write(b"reply").unwrap(); } else { a.timeout(200_040).unwrap(); }
        let now = a.now;
        let b1 = packet(&mut a, now);
        assert_eq!(seg_a(&b1).header.acknowledgment, next.wrapping_add(2).0);
        no_tx(&mut a, now);
        a.timeout(200_040).unwrap();
        no_tx(&mut a, 200_040);
        let (next, ack) = (a.receive.next(), a.snd_nxt);
        inject(&mut a, 200_050, next, ack, ACK, 128, b"cd");
        inject(&mut a, 400_050, next.wrapping_add(2), ack, ACK, 128, b"ef");
        a.timeout(400_050).unwrap();
        packet(&mut a, 400_050);
        no_tx(&mut a, 400_050);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=Positive-window ECE no-growth remains in ecn_duplicate_entry_below_threshold_and_covering_ack_exit. Narrow SHOULD departure: only zero-cwnd/zero-flight NewReno full exit restores RFC6582 option1 to avoid a permanent no-ACK/no-RTO deadlock, with an RTO-length ECN send pause. This test traces partial-zero, actual full covering ACK with ECE, queued write, denied pre-pause output, and fresh CWR data after pause.
//# The sending TCP SHOULD NOT increase the congestion window in response to the receipt of an ECN-Echo ACK packet.
fn newreno_partial_zero_full_ece_restarts_after_ecn_pause() {
    for iss in [100, u32::MAX - 20] {
        for ece in [false, true] {
            let (mut a, mut b) = primed_pair(ConnectionConfig { initial_window: InitialWindow::Iw10, ..config(128, 4) }, iss);
            a.write(&[0x55; 40]).unwrap();
            let flight = tx_n(&mut a, 40, 10);
            for (count, bytes) in flight[1..9].iter().enumerate() {
                b.input(50, &seg_a(bytes)).unwrap();
                let ack = packet(&mut b, 50);
                if count < 3 { a.input(50, &seg_b(&ack)).unwrap(); }
            }
            deliver(&mut a, &mut b, 60);
            deliver(&mut b, &mut a, 61);
            assert_eq!((a.congestion.cwnd(), a.data_flight()), (0, 4));
            deliver(&mut a, &mut b, 62);
            b.timeout(200_062).unwrap();
            let ack_b = packet(&mut b, 200_062);
            let ack = seg_b(&ack_b);
            let end = Seq(ack.header.acknowledgment);
            assert_eq!(end, a.snd_nxt);
            inject(&mut a, 200_062, Seq(ack.header.sequence), end, ACK | if ece { ECE } else { 0 }, ack.header.window, b"");
            assert!(!a.congestion.in_recovery() && (a.congestion.cwnd(), a.congestion.ssthresh(), a.flight(), a.rto_deadline) == (8, 20, 0, None));
            a.write(b"live").unwrap();
            let now = if ece {
                let pause = a.ecn_pause.unwrap();
                assert!(a.rare_timers.get() && a.next_deadline() <= Some(pause));
                no_tx(&mut a, pause - 1);
                assert_eq!(a.congestion.cwnd(), 8);
                a.timeout(pause).unwrap();
                pause
            } else { 200_063 };
            let f1 = deliver(&mut a, &mut b, now);
            let s1 = seg_a(&f1);
            assert_eq!((s1.header.sequence, s1.payload), (end.0, &b"live"[..]));
            assert_ne!(s1.header.flags & CWR, 0);
        }
    }
}

fn opening_for_close(cfg: ConnectionConfig, iss: u32, simultaneous: bool) -> (Connection, Vec<u8>) {
    let mut peer = Connection::active(reverse(tuple()), cfg.clone(), 900, 0).unwrap();
    let bytes = packet(&mut peer, 0);
    let syn = wire::parse(ip(reverse(tuple())), &bytes).unwrap();
    let connection = if simultaneous {
        let mut connection = Connection::active(tuple(), cfg, iss, 0).unwrap();
        packet(&mut connection, 0);
        connection.input(10, &syn).unwrap();
        connection
    } else {
        Connection::passive(tuple(), cfg, iss, 10, &syn).unwrap()
    };
    (connection, bytes)
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
//= type=test
//= reason=on_timeout stores exclusive highest_sent and clears recovery; timeout_marker_boundaries_and_wrap directly asserts active flag clear and marker replacement. newreno_partial_ack_wire_timer_and_exit_boundaries asserts active wire RTO at exact expiry.
//# After a retransmit timeout, record the highest sequence number transmitted in the variable recover, and exit the fast recovery procedure if applicable.
//= https://www.rfc-editor.org/rfc/rfc6582#section-3.1
//= type=test
//= reason=No-SACK NewReno wire entry, partial-ACK continuation, full-ACK exit and active-recovery RTO exit are asserted by newreno_partial_ack_wire_timer_and_exit_boundaries. timeout_marker_boundaries_and_wrap asserts timeout marker replacement; initial guard and strict admission are asserted by newreno_initial_boundary_and_loss_epoch_are_distinct.
//# The NewReno modification applies to the fast recovery procedure that begins when three duplicate ACKs are received and ends when either a retransmission timeout occurs or an ACK arrives that acknowledges all of the data up to and including the data that was outstanding when the fast recovery procedure began.
//= https://www.rfc-editor.org/rfc/rfc6582#section-5
//= type=test
//= reason=newreno_partial_ack_wire_timer_and_exit_boundaries asserts immediate ACK pending and no delayed deadline for OOO pure data and hole-fill partial ACKs, with other pure-data holes still outstanding.
//# [RFC5681] specifies that "Out-of-order data segments SHOULD be acknowledged
//# immediately, in order to accelerate loss recovery".
//= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
//= type=test
//= reason=NewReno partial ACK schedules retx_pending; committed output starts at snd_una. newreno_partial_ack_wire_timer_and_exit_boundaries asserts each missing sequence/payload, continued recovery and failed-output rollback, including wrap.
//# In this case, retransmit the first unacknowledged segment.
//= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
//= type=test
//= reason=No-SACK IW10 wire trace: partial ACK head retransmission, pure-data hole fills, first/later advancing ACK timer restart, stale duplicate nonrestart, output rollback, full-ACK zero/nonzero flight burst cap and active recovery RTO; controller timeout_marker_boundaries_and_wrap asserts replaced exclusive marker.
//# For the first partial ACK that arrives during fast recovery, also reset the
//# retransmit timer.
//= https://www.rfc-editor.org/rfc/rfc6582#section-5
//= type=test
//= reason=newreno_partial_ack_wire_timer_and_exit_boundaries receives pure-data hole fills while another hole remains, asserts ack_pending and ack_deadline=None despite delayed ACK enabled, and immediately emits cumulative partial ACKs.
//# Echoing [RFC5681], our recommendation is that the data receiver send an
//# immediate acknowledgment for an out-of-order segment, even when that
//# out-of-order segment fills a hole in the buffer.
//= https://www.rfc-editor.org/rfc/rfc6582#section-6
//= type=test
//= reason=Selected full-ACK option1 cwnd=min(ssthresh,max(FlightSize,SMSS)+SMSS). Lost-duplicate-ACK wire trace newreno_partial_ack_wire_timer_and_exit_boundaries polls to exhaustion: two fresh MSS at zero flight, one at residual one-MSS flight.
//# In Section 3.2, step 3 above, it is noted that implementations should take
//# measures to avoid a possible burst of data when leaving fast recovery, in case
//# the amount of new data that the sender is eligible to send due to the new value
//# of the congestion window is large.
//= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
//= type=test
//= reason=newreno_partial_ack_wire_timer_and_exit_boundaries asserts no fresh output with flight>=cwnd, one fresh MSS with credit, rwnd/SWS suppression then permission, MSS payload bounds and failed-output rollback.
//# Send a new segment if permitted by the new value of cwnd.
//= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
//= type=test
//= reason=No-SACK NewReno RFC5681 section3.2 layer: duplicate_ack_eligibility_and_intervening_advancement_reset, limited_transmit_is_one_packet_per_duplicate_and_excluded_from_threshold, fourth_duplicate_grants_fresh_mss_only_with_both_windows and wire partial/exit traces assert eligibility, exclusions, inflation and bounded output. Initial guard and zero partial deflation have dedicated tests; this is not a global enhanced-PRR/half-flight assertion.
//# The procedures specified in Section 3.2 of [RFC5681] are followed, with the modifications
//# listed below.
fn newreno_partial_ack_wire_timer_and_exit_boundaries() {
    for iss in [100, u32::MAX - 20] {
        for (send_credit, limit_window, timeout_exit) in [(false, false, false), (true, false, false), (true, true, false), (false, false, true)] {
            let fresh_bytes = if send_credit { 4 } else { 0 };
            let (mut a, mut b) = primed_pair(ConnectionConfig { initial_window: InitialWindow::Iw10, ..config(128, 4) }, iss);
            a.set_nagle(false);
            let data: Vec<u8> = (0..80).collect();
            a.write(&data).unwrap();
            let base = a.snd_una;
            let flight = tx_n(&mut a, 40, 10);
            let original_end = a.snd_nxt;
            for i in [1, 3, 5, 7, 8, 9] {
                b.input(50, &seg_a(&flight[i])).unwrap();
                assert!(b.ack_pending && b.ack_deadline.is_none());
                let ack = packet(&mut b, 50);
                if i <= 5 { a.input(50, &seg_b(&ack)).unwrap(); }
            }
            assert!(a.congestion.in_recovery() && (a.flight(), a.congestion.cwnd()) == (40, 32));
            if timeout_exit {
                let b1 = packet(&mut a, 60);
                assert_eq!(seg_a(&b1).payload, &data[..4]);
                let (deadline, una) = (a.rto_deadline.unwrap(), a.snd_una);
                ack_a(&mut a, 61, una, 128);
                assert_eq!(a.rto_deadline, Some(deadline));
                a.timeout(deadline - 1).unwrap();
                assert!(a.congestion.in_recovery());
                no_tx(&mut a, deadline - 1);
                a.timeout(deadline).unwrap();
                assert!(!a.congestion.in_recovery() && a.congestion.cwnd() == 4);
                small_tx(&mut a, deadline, 19);
                assert!(a.retx_pending);
                let b2 = packet(&mut a, deadline);
                let s2 = seg_a(&b2);
                assert_eq!((s2.header.sequence, s2.payload, a.snd_nxt, a.rto_deadline), (base.0, &data[..4], original_end, Some(deadline + a.rto())));
                continue;
            }
            for (index, now) in [(0, 60), (2, 80), (4, 100), (6, 120)] {
                let before = (a.snd_nxt, a.rto_deadline, a.retx_pending, a.now);
                small_tx(&mut a, now, 19);
                assert_eq!((a.snd_nxt, a.rto_deadline, a.retx_pending, a.now), before);
                let b1 = deliver(&mut a, &mut b, now);
                let s1 = seg_a(&b1);
                assert_eq!((s1.header.sequence, s1.payload, a.rto_deadline), (base.wrapping_add(index * 4).0, &data[index as usize * 4..index as usize * 4 + 4], Some(now + a.rto())));
                if index == 2 || index == 4 { assert!(a.flight() >= a.congestion.cwnd()); no_tx(&mut a, now); }
                if index == 6 && fresh_bytes != 0 {
                    if limit_window {
                        let una = a.snd_una;
                        ack_a(&mut a, now, una, 18);
                        assert_eq!(a.snd_wnd, 18);
                        no_tx(&mut a, now);
                        ack_a(&mut a, now, una, 20);
                        assert_eq!(a.snd_wnd, 20);
                    }
                    let (deadline, high) = (a.rto_deadline, a.snd_nxt);
                    small_tx(&mut a, now, 19);
                    assert_eq!((a.snd_nxt, a.rto_deadline), (high, deadline));
                    let f1 = packet(&mut a, now);
                    let sf = seg_a(&f1);
                    assert_eq!((sf.header.sequence, sf.payload, a.rto_deadline), (original_end.0, &data[40..40 + fresh_bytes], deadline));
                }
                assert!(b.ack_pending && b.ack_deadline.is_none());
                let ack_b = deliver(&mut b, &mut a, now + 1);
                let covered = if index == 6 { 40 } else { index * 4 + 8 };
                assert_eq!((seg_b(&ack_b).header.acknowledgment, a.acknowledged()), (base.wrapping_add(covered).0, 1 + covered as u64));
                if index != 6 {
                    assert_eq!((a.flight(), a.congestion.cwnd(), a.congestion.in_recovery(), a.rto_deadline), (40 - covered, 32 - covered + (index / 2 + 1) * 4, true, Some(now + 1 + a.rto())));
                    let (deadline, una) = (a.rto_deadline, a.snd_una);
                    ack_a(&mut a, now + 2, una.wrapping_add(u32::MAX), 128);
                    assert_eq!(a.rto_deadline, deadline);
                }
            }
            assert!(!a.congestion.in_recovery() && (a.flight(), a.congestion.cwnd()) == (fresh_bytes as u32, 8));
            let (deadline, una) = (a.rto_deadline, a.snd_una);
            ack_a(&mut a, 125, una, 128);
            assert_eq!(a.rto_deadline, deadline);
            let (mut sent, mut out, mut next_data) = (0, [0; 128], 40 + fresh_bytes);
            while let Some(n) = a.transmit(130, &mut out).unwrap() {
                let s = seg_a(&out[..n]);
                assert_eq!((s.header.sequence, s.payload), (base.wrapping_add(next_data as u32).0, &data[next_data..next_data + 4]));
                next_data += 4;
                sent += 1;
            }
            assert_eq!((sent, a.flight()), (if fresh_bytes == 4 { 1 } else { 2 }, 8));
        }
    }
}

#[test]
// Lost ACKs can validly deflate cwnd to zero; hole retransmission must
// still progress independently of fresh-data credit.
//= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
//= type=test
//= reason=Actual ten-segment loss trace with lost duplicate ACKs yields literal32-36+4=0, not an MSS floor. Partial hole repair ignores fresh-data credit; lost repair RTO restores one-MSS progress. Controller signed-expression vectors cover positive remainder and negative saturation. newreno_partial_zero_full_ece_restarts_after_ecn_pause covers zero/full-ECE liveness with an explicitly scoped RFC3168 SHOULD departure.
//# Deflate the congestion window by the amount of new data acknowledged by the Cumulative
//# Acknowledgment field. If the partial ACK acknowledges at least one SMSS of new data, then add
//# back SMSS bytes to the congestion window.
fn newreno_nearly_full_partial_ack_zero_window_progress() {
    for iss in [100, u32::MAX - 20] {
        for delivered_duplicates in [3, 8] {
            let (mut a, mut b) = primed_pair(ConnectionConfig { initial_window: InitialWindow::Iw10, ..config(128, 4) }, iss);
            a.write(&[0x55; 40]).unwrap();
            let flight = tx_n(&mut a, 40, 10);
            for (count, bytes) in flight[1..9].iter().enumerate() {
                b.input(50, &seg_a(bytes)).unwrap();
                let ack = packet(&mut b, 50);
                if count < delivered_duplicates { a.input(50, &seg_b(&ack)).unwrap(); }
            }
            let cwnd = a.congestion.cwnd();
            assert_eq!((a.flight(), cwnd), (40, if delivered_duplicates == 3 { 32 } else { 52 }));
            deliver(&mut a, &mut b, 60);
            deliver(&mut b, &mut a, 61);
            assert_eq!((a.acknowledged(), a.flight(), a.congestion.in_recovery(), a.congestion.cwnd()), (37, 4, true, if delivered_duplicates == 3 { 0 } else { 20 }));
            if delivered_duplicates == 3 {
                assert_eq!(cwnd as i64 - 36 + 4, 0);
                let b1 = packet(&mut a, 62);
                assert_eq!((seg_a(&b1).payload, a.congestion.cwnd()), (&[0x55; 4][..], 0));
                no_tx(&mut a, 63);
                let d = a.rto_deadline.unwrap();
                a.timeout(d).unwrap();
                assert!(!a.congestion.in_recovery() && a.congestion.cwnd() == 4);
                deliver(&mut a, &mut b, d);
                b.timeout(d + 200_000).unwrap();
                deliver(&mut b, &mut a, d + 200_000);
                assert_eq!(a.flight(), 0);
                continue;
            }
            let b1 = deliver(&mut a, &mut b, 62);
            assert_eq!(seg_a(&b1).payload, &[0x55; 4]);
            b.timeout(200_062).unwrap();
            deliver(&mut b, &mut a, 200_062);
            assert!(!a.congestion.in_recovery());
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//= reason=Passive and simultaneous-open SYN-ACK RTO, wrap and failed output; first data exactly now+3s, fresh unambiguous data sample releases guard and next output arms now+1s. Active role separately covered by tlp_small_rto_floor_preserves_initial_and_syn_timeout_guard.
//# (5.7) If the timer expires awaiting the ACK of a SYN segment and the TCP
//# implementation is using an RTO less than 3 seconds, the RTO MUST be
//# re-initialized to 3 seconds when data transmission begins (i.e., after the
//# three-way handshake completes).
fn synack_timeout_roles_first_data_and_fresh_sample_guard() {
    for simultaneous in [false, true] {
        for iss in [100, u32::MAX] {
            let (mut a, _) = opening_for_close(config(64, 8), iss, simultaneous);
            let lost = packet(&mut a, 20);
            assert_eq!(seg_a(&lost).header.flags & (SYN | ACK), SYN | ACK);
            let deadline = 1_000_020;
            assert_eq!(a.rto_deadline, Some(deadline));
            a.timeout(deadline - 1).unwrap();
            no_tx(&mut a, deadline - 1);
            a.timeout(deadline).unwrap();
            let before = (a.snd_nxt, a.rto_deadline, a.syn_pending, a.now);
            small_tx(&mut a, deadline, 19);
            assert_eq!((a.snd_nxt, a.rto_deadline, a.syn_pending, a.now), before);
            packet(&mut a, deadline);
            assert!(!a.syn_delivered && (a.rto(), a.rto_deadline) == (2_000_000, Some(3_000_020)));
            ack_a(&mut a, deadline + 10, Seq(iss).wrapping_add(1), 64);
            assert_eq!((a.state(), a.syn_timed_out, a.rto()), (State::Established, true, 3_000_000));
            a.write(b"abcdefgh").unwrap();
            let b1 = packet(&mut a, deadline + 20);
            assert_eq!((seg_a(&b1).payload, a.rto_deadline), (&b"abcdefgh"[..], Some(deadline + 20 + 3_000_000)));
            let end = a.snd_nxt;
            ack_a(&mut a, deadline + 100_020, end, 64);
            assert_eq!((a.syn_timed_out, a.rto(), a.rto_deadline), (false, 1_000_000, None));
            a.write(b"fresh").unwrap();
            packet(&mut a, deadline + 100_030);
            assert_eq!(a.rto_deadline, Some(deadline + 1_100_030));
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.4
//= type=test
//= reason=Passive and simultaneous CLOSE before/after SYN-ACK, transactional output, wrap, and separate SYN/FIN ACK boundaries.
//# If no SENDs have been issued and there is no pending data to send, then form a
//# FIN segment and send it, and enter FIN-WAIT-1 state; otherwise, queue for
//# processing after entering ESTABLISHED state.
fn syn_received_close_commits_early_fin_without_completing_handshake() {
    for simultaneous in [false, true] {
        for synack_sent in [false, true] {
            for iss in [100, u32::MAX - 1, u32::MAX] {
                for both in [false, true] {
                    let (mut a, _) = opening_for_close(config(64, 8), iss, simultaneous);
                    if synack_sent { packet(&mut a, 20); }
                    a.shutdown().unwrap();
                    assert!(!a.handshake_complete() && a.state() == State::SynReceived);
                    if !synack_sent {
                        let before = (a.now, a.snd_nxt, a.syn_pending, a.rto_deadline);
                        small_tx(&mut a, 20, 19);
                        assert_eq!((a.now, a.snd_nxt, a.syn_pending, a.rto_deadline), before);
                        let b1 = packet(&mut a, 20);
                        let synack = seg_a(&b1);
                        assert_eq!((synack.header.flags & (SYN | ACK | FIN), synack.header.sequence), (SYN | ACK, iss));
                        assert!(synack.payload.is_empty());
                    }
                    let before = (a.now, a.snd_nxt, a.state, a.fin_sequence, a.rto_deadline, a.sample);
                    small_tx(&mut a, 30, 19);
                    assert_eq!((a.now, a.snd_nxt, a.state, a.fin_sequence, a.rto_deadline, a.sample), before);
                    let b2 = packet(&mut a, 30);
                    let fin = seg_a(&b2);
                    assert_eq!((fin.header.flags & (SYN | ACK | FIN), fin.header.sequence), (ACK | FIN, iss.wrapping_add(1)));
                    assert!(fin.payload.is_empty() && !a.handshake_complete() && !a.synchronized() && !a.events_pending());
                    assert_eq!((a.state(), a.snd_nxt, a.read(&mut [0; 1])), (State::FinWait1, Seq(iss.wrapping_add(2)), Err(Error::WouldBlock)));
                    no_tx(&mut a, 31);
                    inject(&mut a, 32, Seq(901), Seq(iss), ACK, 64, b"bad");
                    assert!(!a.handshake_complete());
                    packet(&mut a, 32);
                    inject(&mut a, 33, Seq(901), Seq(iss.wrapping_add(3)), ACK, 64, b"bad");
                    assert!(!a.handshake_complete());
                    packet(&mut a, 33);
                    inject(&mut a, 40, Seq(901), Seq(iss.wrapping_add(if both { 2 } else { 1 })), ACK, 64, b"");
                    assert!(a.handshake_complete() && a.synchronized());
                    assert_eq!((a.state(), a.acknowledged()), (if both { State::FinWait2 } else { State::FinWait1 }, 0));
                    let ev = a.take_events();
                    assert!(ev.connected && !ev.writable && ev.acknowledged.is_none());
                    if !both {
                        inject(&mut a, 50, Seq(901), Seq(iss.wrapping_add(2)), ACK, 64, b"");
                        assert_eq!(a.state(), State::FinWait2);
                        assert!(!a.take_events().connected);
                    }
                    assert!(a.handshake_complete());
                    a.abort();
                    assert!(a.reset_pending() && a.handshake_complete());
                    packet(&mut a, 60);
                    assert!(!a.reset_pending());
                }
            }
        }
    }
}

#[test]
fn syn_received_close_peer_fin_completes_handshake_and_read_half() {
    for iss in [100, u32::MAX] {
        for simultaneous in [false, true] {
            for acknowledges_fin in [false, true] {
                let (mut a, _) = opening_for_close(config(64, 8), iss, simultaneous);
                a.shutdown().unwrap();
                packet(&mut a, 20);
                packet(&mut a, 30);
                assert!(!a.handshake_complete());
                inject(&mut a, 40, Seq(901), Seq(iss.wrapping_add(if acknowledges_fin { 2 } else { 1 })), ACK | FIN, 64, b"reply");
                assert!(a.handshake_complete() && a.acknowledged() == 0);
                assert_eq!(a.state(), if acknowledges_fin { State::TimeWait } else { State::Closing });
                let ev = a.take_events();
                assert!(ev.connected && ev.half_closed);
                read_eq(&mut a, b"reply");
                assert_eq!(a.read(&mut [0; 8]), Ok(0));
                let b1 = packet(&mut a, 41);
                let ack = seg_a(&b1);
                assert_eq!((ack.header.flags & (ACK | SYN | FIN), ack.header.sequence, ack.header.acknowledgment), (ACK, iss.wrapping_add(2), 907));
                if !acknowledges_fin {
                    inject(&mut a, 50, Seq(907), Seq(iss.wrapping_add(2)), ACK, 64, b"");
                    assert_eq!(a.state(), State::TimeWait);
                    assert!(!a.take_events().connected);
                }
                assert!(a.time_wait_valid(50));
            }
        }
    }
}

#[test]
fn syn_received_close_send_history_survives_flush_and_empty_send() {
    for simultaneous in [false, true] {
        for mode in 0..3 {
            let (mut a, _) = opening_for_close(config(64, 8), 100, simultaneous);
            match mode {
                0 => assert_eq!(a.write(b"queued"), Ok(6)),
                1 => { assert_eq!(a.write(b"discard"), Ok(7)); a.snd_wnd = 0; assert_eq!(a.flush(), Ok(7)); }
                _ => assert_eq!(a.write(b""), Ok(0)),
            }
            assert!(a.send_issued);
            a.shutdown().unwrap();
            let b1 = packet(&mut a, 20);
            assert!(seg_a(&b1).payload.is_empty());
            no_tx(&mut a, 30);
            assert_eq!(a.state(), State::SynReceived);
            inject(&mut a, 40, Seq(901), Seq(101), ACK, 64, b"");
            let b2 = packet(&mut a, 50);
            let fin = seg_a(&b2);
            assert_eq!((fin.payload, fin.header.flags & FIN, fin.header.sequence, a.fin_sequence), (if mode == 0 { &b"queued"[..] } else { &b""[..] }, FIN, 101, Some(Seq(if mode == 0 { 107 } else { 101 }))));
        }
    }
    let (_, syn_bytes) = opening_for_close(config(64, 8), 100, false);
    let mut a = Connection::active(tuple(), config(64, 8), 100, 0).unwrap();
    a.write(b"prior").unwrap();
    packet(&mut a, 0);
    a.input(10, &seg_b(&syn_bytes)).unwrap();
    a.snd_wnd = 0;
    assert_eq!(a.flush(), Ok(5));
    a.snd_wnd = 64;
    a.shutdown().unwrap();
    packet(&mut a, 20);
    no_tx(&mut a, 30);
    assert_eq!(a.state(), State::SynReceived);
    inject(&mut a, 40, Seq(901), Seq(101), ACK, 64, b"");
    packet(&mut a, 50);
    assert_eq!(a.state(), State::FinWait1);

    let (mut a, _) = opening_for_close(config(64, 8), 100, false);
    a.with_local_tx(|a, pool| a.send.write(pool, &[0; 64]));
    assert_eq!(a.write(b"failed"), Err(Error::WouldBlock));
    assert!(!a.send_issued);
    a.snd_wnd = 0;
    a.flush().unwrap();
    a.snd_wnd = 64;
    a.shutdown().unwrap();
    assert_eq!(a.write(b"late"), Err(Error::InvalidState));
    assert!(!a.send_issued);
    packet(&mut a, 20);
    packet(&mut a, 30);
    assert_eq!(a.state(), State::FinWait1);
}

#[test]
fn early_fin_retransmits_syn_until_ack_then_retransmits_fin() {
    for simultaneous in [false, true] {
        let mut cfg = config(64, 8);
        cfg.user_timeout_us = 1_000_000;
        let (mut a, syn_bytes) = opening_for_close(cfg, u32::MAX, simultaneous);
        a.set_application_timeout(Some(200_000_000)).unwrap();
        a.shutdown().unwrap();
        packet(&mut a, 20);
        packet(&mut a, 30);
        assert_eq!((a.user_deadline(), a.application_deadline()), (Some(a.progress_at + 180_000_000), Some(a.application_progress_at + 200_000_000)));
        for duplicate in [true, false] {
            let now = if duplicate { a.input(40, &seg_b(&syn_bytes)).unwrap(); 40 }
            else { let end = a.rto_deadline.unwrap(); a.timeout(end).unwrap(); end };
            assert!(a.syn_pending && !a.handshake_complete());
            let before = (a.now, a.snd_nxt, a.syn_pending, a.rto_deadline);
            small_tx(&mut a, now, 19);
            assert_eq!((a.now, a.snd_nxt, a.syn_pending, a.rto_deadline), before);
            let b1 = packet(&mut a, now);
            let synack = seg_a(&b1);
            assert_eq!((synack.header.flags & (SYN | ACK | FIN), synack.header.sequence, a.snd_nxt, a.state()), (SYN | ACK, u32::MAX, Seq(1), State::FinWait1));
            assert!(synack.payload.is_empty() && a.rto_deadline.is_some());
        }
        let now = a.now + 10;
        inject(&mut a, now, Seq(901), Seq(0), ACK, 64, b"");
        assert!(a.handshake_complete() && a.syn_delivered && a.syn_timed_out);
        assert_eq!((a.state(), a.acknowledged(), a.rto(), a.rto_deadline, a.user_deadline()), (State::FinWait1, 0, 3_000_000, Some(now + 3_000_000), Some(now + 1_000_000)));
        a.user_timeout_us = 300_000_000;
        let end = a.rto_deadline.unwrap();
        a.timeout(end).unwrap();
        assert!(!a.syn_pending);
        let b2 = packet(&mut a, end);
        let fin = seg_a(&b2);
        assert_eq!((fin.header.flags & (SYN | ACK | FIN), fin.header.sequence), (ACK | FIN, 0));
        assert!(fin.payload.is_empty());
        inject(&mut a, end + 10, Seq(901), Seq(1), ACK, 64, b"");
        assert_eq!(a.state(), State::FinWait2);
    }
    let (mut a, _) = opening_for_close(config(64, 8), 100, false);
    a.shutdown().unwrap();
    packet(&mut a, 20);
    packet(&mut a, 30);
    a.timeout(a.user_deadline().unwrap()).unwrap();
    assert_eq!((a.close_reason(), a.handshake_complete(), a.next_deadline(), a.reset_pending()), (Some(CloseReason::TimedOut), false, None, false));
}

#[test]
fn early_fin_timestamp_validation_and_simultaneous_synack_preserve_negotiation() {
    for simultaneous in [false, true] {
        let cfg = ConnectionConfig { timestamps: true, sack: true, ..config(131072, 1460) };
        let mut peer = Connection::active(reverse(tuple()), cfg.clone(), 900, 0).unwrap();
        let syn_b = packet(&mut peer, 0);
        let syn = seg_b(&syn_b);
        let mut a = if simultaneous {
            let mut a = Connection::active(tuple(), cfg, 100, 0).unwrap();
            deliver(&mut a, &mut peer, 0);
            a.input(10, &syn).unwrap();
            a
        } else { Connection::passive(tuple(), cfg, 100, 10, &syn).unwrap() };
        a.shutdown().unwrap();
        let synack_b = packet(&mut a, 20);
        let synack = seg_a(&synack_b);
        let fin_b = packet(&mut a, 30);
        let fin = seg_a(&fin_b);
        assert!(fin.options.timestamps.is_some() && fin.options.window_scale.is_none() && !fin.options.sack_permitted);
        assert_eq!((a.snd_wnd, a.peer_scale), (65535, 2));
        assert!(a.scaling && a.timestamps && a.sack_receive && a.sack_send);
        a.input(40, &syn).unwrap();
        let retry_b = packet(&mut a, 40);
        let retry = seg_a(&retry_b);
        assert_eq!((retry.header.flags & (SYN | ACK | FIN), retry.options.window_scale, retry.options.timestamps, retry.options.sack_permitted, retry.header.window), (SYN | ACK, synack.options.window_scale, synack.options.timestamps, true, synack.header.window));
        inject(&mut a, 50, Seq(901), Seq(101), ACK, 1, b"bad");
        assert!(!a.handshake_complete());
        raw_in(&mut a, 60, hdr_b(901, 101, ACK, 1), &[1, 1, 8, 10, 255, 255, 255, 255, 0, 0, 0, 0], b"bad");
        assert!(!a.handshake_complete() && (a.snd_wnd, a.readable_bytes()) == (65535, 0));
        packet(&mut a, 60);
        if !simultaneous { peer.input(10_000, &synack).unwrap(); }
        let comp_b = deliver(&mut peer, &mut a, 10_010);
        assert_eq!((seg_b(&comp_b).header.flags & SYN != 0, a.handshake_complete(), a.state(), a.snd_una, a.acknowledged()), (simultaneous, true, State::FinWait1, Seq(101), 0));
        assert!(a.take_events().connected && (a.snd_wnd, a.peer_scale) == (if simultaneous { 65535 } else { 131072 }, 2));
        raw_in(&mut a, 11_000, hdr_b(901, 102, ACK, 10), &[1, 1, 8, 10, 0, 0, 0, 11, 0, 0, 0, 0], b"x");
        assert_eq!((a.state(), a.snd_wnd, a.read(&mut [0; 1])), (State::FinWait2, 10 << 2, Ok(1)));
        assert!(!a.take_events().connected);
    }
}

#[test]
fn early_fin_retains_handshake_receive_and_reset_rules() {
    for simultaneous in [false, true] {
        let cfg = config(64, 8);
        let metadata = ip(reverse(tuple()));
        let mut buf = [0; 64];
        let h = Header { urgent_pointer: 4, ..hdr_b(900, 0, SYN | PSH | URG, 64) };
        let sz = wire::encode(metadata, h, &[], b"abc", &mut buf).unwrap();
        let syn = wire::parse(metadata, &buf[..sz]).unwrap();
        let mut a = if simultaneous {
            let mut a = Connection::active(tuple(), cfg, 100, 0).unwrap();
            packet(&mut a, 0);
            a.input(10, &syn).unwrap();
            a
        } else { Connection::passive(tuple(), cfg, 100, 10, &syn).unwrap() };
        a.shutdown().unwrap();
        packet(&mut a, 20);
        packet(&mut a, 30);
        assert_eq!((a.state(), a.readable_bytes(), a.urgent_remaining(), a.read(&mut [0; 3]), a.events_pending()), (State::FinWait1, 0, 0, Err(Error::WouldBlock), false));
        inject(&mut a, 40, Seq(904), Seq(101), ACK, 64, b"");
        assert!(a.handshake_complete() && a.state() == State::FinWait1);
        let ev = a.take_events();
        assert!(ev.connected && ev.readable && ev.pushed && (ev.urgent, a.urgent_remaining(), a.read(&mut [0; 3])) == (Some(3), 3, Ok(3)));

        let (mut a, _) = opening_for_close(config(64, 8), 100, simultaneous);
        a.shutdown().unwrap();
        packet(&mut a, 20);
        packet(&mut a, 30);
        inject(&mut a, 40, Seq(902), Seq(102), RST | ACK, 64, b"bad");
        assert_eq!((a.state(), a.handshake_complete()), (State::FinWait1, false));
        let b1 = packet(&mut a, 40);
        assert_eq!(seg_a(&b1).header.flags & (RST | SYN | FIN | ACK), ACK);
        inject(&mut a, 50, Seq(901), Seq(102), RST | ACK, 64, b"bad");
        assert_eq!((a.close_reason(), a.handshake_complete(), a.reset_pending(), a.next_deadline(), a.take_events().closed), (Some(CloseReason::Reset), false, false, None, if simultaneous { Some(CloseReason::Reset) } else { None }));
    }
}

#[test]
fn syn_received_close_zero_window_defers_fin_but_not_synack() {
    for simultaneous in [false, true] {
        let (mut a, _) = opening_for_close(config(64, 8), 100, simultaneous);
        a.snd_wnd = 0;
        a.shutdown().unwrap();
        let b1 = packet(&mut a, 20);
        assert_eq!(seg_a(&b1).header.flags & (SYN | ACK | FIN), SYN | ACK);
        no_tx(&mut a, 30);
        assert_eq!(a.state(), State::SynReceived);
        inject(&mut a, 40, Seq(901), Seq(101), ACK, 0, b"");
        assert!(a.handshake_complete() && a.state() == State::Established && a.persist_deadline.is_some());
        no_tx(&mut a, 50);
        inject(&mut a, 60, Seq(901), Seq(101), ACK, 64, b"");
        let b2 = packet(&mut a, 70);
        let fin = seg_a(&b2);
        assert_eq!((fin.header.flags & (SYN | ACK | FIN), fin.header.sequence, a.state()), (ACK | FIN, 101, State::FinWait1));
    }
}

#[test]
fn send_state_matrix_preserves_queue_on_rejection() {
    for state in [State::Closed, State::SynSent, State::SynReceived, State::Established, State::FinWait1, State::FinWait2, State::CloseWait, State::Closing, State::LastAck, State::TimeWait] {
        let (mut a, _) = pair(config(4, 4), 100);
        a.state = state;
        let allowed = matches!(state, State::SynSent | State::SynReceived | State::Established | State::CloseWait);
        let before = (a.send.len(), a.snd_una, a.snd_nxt, a.acknowledged());
        if allowed {
            assert_eq!((a.write(b"abc"), a.write(b"de"), a.write(b"f")), (Ok(3), Ok(1), Err(Error::WouldBlock)));
            let mut queued = [0; 4];
            assert_eq!(a.send.copy(a.local_tx.as_ref().unwrap().arena(), 0, &mut queued), 4);
            assert_eq!((&queued, a.snd_una, a.snd_nxt, a.acknowledged()), (b"abcd", before.1, before.2, before.3));
        } else {
            assert_eq!(a.write(b"late"), Err(Error::InvalidState));
            assert_eq!((a.send.len(), a.snd_una, a.snd_nxt, a.acknowledged()), before);
        }
        assert_eq!(a.state(), state);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.4
//= type=test
//= reason=Unpushed writes flush before FIN; read half remains available.
//# Close also implies push function.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.3
//= type=test
//= reason=CLOSE-WAIT drains accepted bytes then returns EOF (0), the nonblocking API equivalent of closing notification.
//# Since the remote side has already sent FIN, RECEIVEs must be satisfied by data already
//# on hand, but not yet delivered to the user. If no text is awaiting delivery, the RECEIVE
//# will get an "error: connection closing" response. Otherwise, any remaining data can be
//# used to satisfy the RECEIVE.
fn shutdown_pushes_unpushed_fifo_and_close_wait_drains_before_eof() {
    let (mut a, mut b) = pair(config(64, 4), u32::MAX - 2);
    a.set_nagle(false);
    a.write_with_push(b"abc", false).unwrap();
    a.write_with_push(b"def", false).unwrap();
    a.shutdown().unwrap();
    let f1 = deliver(&mut a, &mut b, 40);
    let s1 = seg_a(&f1);
    assert_eq!((s1.payload, s1.header.flags & FIN), (&b"abcd"[..], 0));
    let f2 = deliver(&mut a, &mut b, 50);
    let s2 = seg_a(&f2);
    assert_eq!((s2.payload, s2.header.flags & FIN != 0, b.state()), (&b"ef"[..], true, State::CloseWait));
    assert!(b.take_events().half_closed);
    for expected in [b"ab", b"cd", b"ef"] { read_eq(&mut b, expected); }
    assert_eq!((b.read(&mut [0; 2]), b.write(b"reply")), (Ok(0), Ok(5)));
    deliver(&mut b, &mut a, 60);
    read_eq(&mut a, b"repl");
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//= reason=Focused edge test covers duplicate-prefix and out-of-window suffix trimming, wrap and zero-window rejection.
//# If a segment's contents straddle the boundary between old and new, only the new parts
//# are processed.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//= reason=Rejected input leaves receive state unchanged and replies with current ACK; invalid RST is silent.
//# If an incoming segment is not acceptable, an acknowledgment should be sent in reply
//# (unless the RST bit is set, if so drop the segment and return):
//# <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK> o After sending the acknowledgment, drop the
//# unacceptable segment and return.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
//= type=test
//= reason=Output ACK field is the receive frontier; established reply flags and sequence are explicitly checked.
//# If the ACK control bit is set, this field contains the value of the next sequence number
//# the sender of the segment is expecting to receive. Once a connection is established,
//# this is always sent.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
//= type=test
//= reason=Ordinary shared acceptability check follows PAWS; outside-window old-data D-SACK path reports evidence without admitting text or metadata.
//# R2)  If the segment is outside the window, reject it (normal TCP
//# processing).
fn receive_acceptability_edges_trim_duplicates_and_wrap() {
    for next in [Seq(901), Seq(u32::MAX - 1)] {
        for (offset, payload, flags, used, readable, reply) in [
            (u32::MAX - 1, &b"xxAB"[..], ACK, 2, 2, true), (30, &b"WXYZ"[..], ACK, 2, 0, true),
            (32, &b"bad"[..], ACK, 0, 0, true), (u32::MAX - 3, &b"old"[..], ACK, 0, 0, true),
            (32, &b"bad"[..], RST | ACK, 0, 0, false),
        ] {
            let (mut a, _) = pair(config(32, 8), 100);
            a.receive.reset_start(next).unwrap();
            a.advertised_edge = next.wrapping_add(32);
            let ack = a.snd_una;
            inject(&mut a, 40, next.wrapping_add(offset), ack, flags, 32, payload);
            assert_eq!((a.state(), a.receive_used, a.readable_bytes(), a.receive.next()), (State::Established, used, readable, next.wrapping_add(readable as u32)));
            let mut out = [0; 64];
            let pkt = a.transmit(40, &mut out).unwrap();
            assert_eq!(pkt.is_some(), reply);
            if let Some(len) = pkt {
                let s = seg_a(&out[..len]);
                assert_eq!((s.header.flags, s.header.sequence, s.header.acknowledgment, s.payload.is_empty()), (ACK, a.snd_nxt.0, a.receive.next().0, true));
            }
            if readable != 0 { read_eq(&mut a, b"AB"); }
        }
        for (offset, payload, reply) in [(0, &b""[..], false), (1, &b""[..], true), (0, &b"bad"[..], true)] {
            let (mut a, _) = pair(config(32, 8), 100);
            a.receive.reset_start(next).unwrap();
            a.advertised_edge = next;
            let ack = a.snd_una;
            inject(&mut a, 40, next.wrapping_add(offset), ack, ACK, 32, payload);
            assert_eq!((a.receive.next(), a.receive_used, a.ack_pending, a.state()), (next, 0, reply, State::Established));
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
//= type=test
//= reason=Both initial-window policies, active and passive handshakes: accept_ack suppresses congestion growth for SYN ACK; test compares unchanged active/passive cwnd after handshake. No claim about IW formula correctness.
//# As specified in [RFC3390], the SYN/ACK and the acknowledgment of the SYN/ACK MUST NOT
//# increase the size of the congestion window.
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
//= type=test
//= reason=set_mss scales cwnd by new/old MSS on a decrease; negotiated/path/timestamp vectors assert exact byte ratio. No claim that discovery itself is supplied by TCP.
//# When initial congestion windows of more than one segment are implemented along with Path
//# MTU Discovery [RFC1191], and the MSS being used is found to be too large, the congestion
//# window cwnd SHOULD be reduced to prevent large bursts of smaller segments.
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
//= type=test
//= reason=set_mss scales cwnd by new/old MSS on a decrease; negotiated/path/timestamp vectors assert exact byte ratio. No claim that discovery itself is supplied by TCP.
//# Specifically, cwnd SHOULD be reduced by the ratio of the old segment size to the new
//# segment size.
//= https://www.rfc-editor.org/rfc/rfc6928#section-12
//= type=test
//= reason=No monitoring-backed default deployment is claimed: InitialWindow default and ConnectionConfig default select Rfc5681, and test explicitly asserts this. Iw10 is only explicit opt-in; deployment monitoring remains owed by the enabling actor outside this implementation audit; bounded cache/fallback is implemented.
//# An increased initial window MUST NOT be turned on by default on systems without such
//# monitoring capabilities.
//= https://www.rfc-editor.org/rfc/rfc6928#section-2
//= type=test
//= reason=IW10 is optional and InitialWindow::default is Rfc5681; config default assertion confirms opt-in. This permission does not discharge IW10 fallback/monitoring obligations. Default RFC5681 arithmetic is covered by default_initial_window_piecewise_boundaries and initial_window_uses_negotiated_effective_mss.
//# This increase is optional: a TCP MAY start with an initial window that is smaller than
//# 10 segments.
//= https://www.rfc-editor.org/rfc/rfc6928#section-2
//= type=test
//= reason=Explicit InitialWindow::Iw10 computes min(10*MSS,max(2*MSS,14600)) with conservative integer cap. Tests assert representative small/normal/jumbo/overflow vectors, negotiated MSS/path/options and initial handshake value. Default RFC5681 arithmetic is covered separately by default_initial_window_piecewise_boundaries and initial_window_uses_negotiated_effective_mss.
//# min (10*MSS, max (2*MSS, 14600)) (1)
//= https://www.rfc-editor.org/rfc/rfc6928#section-2
//= type=test
//= reason=IW10 first data-flight bound and handshake no-growth: negotiation test checks cwnd after active/passive handshake; idle/data-RTO trace emits exactly ten MSS before blocking. IW10 first-retry relaxation and bounded loss fallback are covered separately; no deployment monitoring claim.
//# This change applies to the initial window of the connection in the first round-trip time
//# (RTT) of data transmission during or following the TCP three-way handshake. Neither the
//# SYN/ACK nor its ACK in the three-way handshake should increase the initial window size.
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
//= type=test
//= reason=Negotiated MSS, timestamp overhead and path limits select the piecewise default window; actual first-flight output is bounded, including failed encoding.
//# IW, the initial value of cwnd, MUST be set using the following guidelines as an upper bound.
//= https://www.rfc-editor.org/rfc/rfc6928#section-1
//= type=test
//= reason=Settable Rfc5681/Iw10 selection with default-disabled IW10; deployment monitoring/application interactions remain enabling-actor obligations explicitly excluded from this implementation audit, not satisfied. No evidence for IW>10 is claimed.
//# We recommend that all TCP implementations have a settable TCP IW parameter, as long as there is a reasonable effort to monitor for possible interactions with other Internet applications and services as described in Section 12. Furthermore, Section 10 details why 10 segments may be an appropriate value, and while that value may continue to rise in the future, this document does not include any supporting evidence for values of IW larger than 10.
fn initial_window_uses_negotiated_effective_mss() {
    assert_eq!(ConnectionConfig::default().initial_window, InitialWindow::Rfc5681);
    for policy in [InitialWindow::Rfc5681, InitialWindow::Iw10] {
        for (configured, peer, timestamps, path_limit, effective, default_iw, iw10) in [
            (1_000, 1_000, false, 65_515, 1_000, 4_000, 10_000), (1_460, 1_460, false, 65_515, 1_460, 4_380, 14_600),
            (3_000, 3_000, false, 65_515, 3_000, 6_000, 14_600), (8_000, 8_000, false, 65_515, 8_000, 16_000, 16_000),
            (3_000, 1_000, false, 65_515, 1_000, 4_000, 10_000), (3_000, 1_460, false, 65_515, 1_460, 4_380, 14_600),
            (1_000, 3_000, false, 65_515, 1_000, 4_000, 10_000), (1_095, 1_095, false, 65_515, 1_095, 4_380, 10_950),
            (1_096, 1_096, false, 65_515, 1_096, 3_288, 10_960), (2_190, 2_190, false, 65_515, 2_190, 6_570, 14_600),
            (2_191, 2_191, false, 65_515, 2_191, 4_382, 14_600), (3_000, 1_460, true, 65_515, 1_448, 4_344, 14_480),
            (3_000, 3_000, true, 1_032, 1_000, 4_000, 10_000),
        ] {
            let cfg = ConnectionConfig { initial_window: policy, nagle: false, timestamps, send_ip_payload_limit: path_limit, ..config(65_536, configured) };
            let peer_cfg = ConnectionConfig { initial_window: policy, timestamps, ..config(65_536, peer) };
            let mut a = Connection::active(tuple(), cfg, 100, 0).unwrap();
            let syn_b = packet(&mut a, 0);
            let mut b = Connection::passive(reverse(tuple()), peer_cfg, 900, 10, &seg_a(&syn_b)).unwrap();
            let passive_iw = b.congestion.cwnd();
            deliver(&mut b, &mut a, 20);
            deliver(&mut a, &mut b, 30);
            assert_eq!((a.mss, a.congestion.cwnd(), b.congestion.cwnd()), (effective, if policy == InitialWindow::Iw10 { iw10 } else { default_iw }, passive_iw));
            assert_eq!(a.congestion.cwnd(), a.initial_window());
            a.write(&vec![7; 2 * a.initial_window() as usize]).unwrap();
            small_tx(&mut a, 40, 19);
            let (mut sent, mut out) = (0, vec![0; 65_535]);
            while let Some(sz) = a.transmit(40, &mut out).unwrap() {
                let s = seg_a(&out[..sz]);
                assert!(s.payload.len() <= effective);
                sent += s.payload.len();
            }
            assert!(sent <= a.initial_window() as usize && sent / effective == a.initial_window() as usize / effective);
            if policy == InitialWindow::Rfc5681 { assert_eq!(sent, a.initial_window() as usize); }
            let (before, lowered) = (a.congestion.cwnd(), effective / 2);
            a.lower_mss(lowered as u16 + if timestamps { 12 } else { 0 }).unwrap();
            assert_eq!((a.mss, a.congestion.cwnd()), (lowered, (before as u64 * lowered as u64 / effective as u64) as u32));
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
//= type=test
//= reason=Default RFC5681 SYN/SYNACK timeout reduces to one effective MSS. Opt-in IW10 preserves IW after one committed SYN retry and reduces only after more than one; failed output does not count. This is an inference policy, not proof of physical loss.
//# Further, if the SYN or SYN/ACK is lost, the initial window used by a sender after a
//# correctly transmitted SYN MUST be one segment consisting of at most SMSS bytes.
//= https://www.rfc-editor.org/rfc/rfc6928#section-2
//= type=test
//= reason=IW10 retains its initial window after a first potentially spurious SYN timeout; only successfully encoded retransmissions count. More than one committed SYN/SYNACK retry reduces to one MSS; failed output and both endpoint roles tested. This is conservative inference, not physical loss proof.
//# For this reason, it is RECOMMENDED that implementations refrain from resetting the initial window to 1 segment, unless there have been more than one SYN or SYN/ACK retransmissions or true loss detection has been made.
fn initial_window_syn_loss_and_output_retries_remain_conservative() {
    for policy in [InitialWindow::Rfc5681, InitialWindow::Iw10] {
        for lose_synack in [false, true] {
            for retries in [1, 2] {
                let cfg = ConnectionConfig { initial_window: policy, ..config(65_536, 3_000) };
                let peer_cfg = ConnectionConfig { mss: 1_000, ..cfg.clone() };
                let mut a = Connection::active(tuple(), cfg, 100, 0).unwrap();
                let initial = a.congestion.cwnd();
                small_tx(&mut a, 0, 19);
                assert_eq!((a.congestion.cwnd(), a.rto_deadline), (initial, None));
                let syn_b = packet(&mut a, 0);
                let mut b = Connection::passive(reverse(tuple()), peer_cfg, 900, 10, &seg_a(&syn_b)).unwrap();
                if lose_synack { packet(&mut b, 10); }
                let sender = if lose_synack { &mut b } else { &mut a };
                let (mut now, mut retry_bytes) = (0, Vec::new());
                for retry in 1..=retries {
                    now = sender.rto_deadline.unwrap();
                    sender.timeout(now).unwrap();
                    let before = sender.syn_retransmissions;
                    small_tx(sender, now, 19);
                    assert_eq!(sender.syn_retransmissions, before);
                    retry_bytes = packet(sender, now);
                    assert_eq!((sender.syn_retransmissions, sender.congestion.cwnd()), (retry, if policy == InitialWindow::Iw10 && retry == 1 { sender.initial_window() } else { sender.mss as u32 }));
                }
                if lose_synack { a.input(now + 10, &seg_b(&retry_bytes)).unwrap(); } else { deliver(&mut b, &mut a, now + 10); }
                deliver(&mut a, &mut b, now + 20);
                let (selected, reduced) = (if policy == InitialWindow::Iw10 { 10_000 } else { 4_000 }, policy == InitialWindow::Rfc5681 || retries > 1);
                assert_eq!(a.congestion.cwnd(), if !lose_synack && reduced { 1_000 } else { selected });
                assert_eq!(b.congestion.cwnd(), if lose_synack && reduced { 1_000 } else { selected });
            }
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
//= type=test
//= reason=Both Reno/NewReno and default/IW10 retain a one-effective-MSS loss window. Helper verifies cwnd reset and ACK-driven transition; IW10 wire test asserts exactly one retransmission and no second output.
//# Furthermore, upon a timeout (as specified in [RFC2988]) cwnd MUST be set to no more than
//# the loss window, LW, which equals 1 full-sized segment (regardless of the value of IW).
//= https://www.rfc-editor.org/rfc/rfc6928#section-2
//= type=test
//= reason=Selected IW10 restart choice uses min(current cwnd, IW10); helper covers grown and reduced cwnd and changing MSS, and wire idle trace asserts burst limited to ten MSS. iw10_transmit_idle_restart_and_data_rto covers the last-data idle trigger despite received requests and emitted pure ACKs; this evidence is the optional window value only.
//# Optionally, a TCP MAY set the restart window to the minimum of the value used for the
//# initial window and the current value of cwnd (in other words, using a larger value for
//# the restart window should never increase the size of cwnd).
//= https://www.rfc-editor.org/rfc/rfc6928#section-2
//= type=test
//= reason=IW10 first data-flight bound and handshake no-growth: negotiation test checks cwnd after active/passive handshake; idle/data-RTO trace emits exactly ten MSS before blocking. IW10 first-retry relaxation and bounded loss fallback are covered separately; no deployment monitoring claim.
//# This change applies to the initial window of the connection in the first round-trip time
//# (RTT) of data transmission during or following the TCP three-way handshake. Neither the
//# SYN/ACK nor its ACK in the three-way handshake should increase the initial window size.
//= https://www.rfc-editor.org/rfc/rfc6928#section-2
//= type=test
//= reason=IW10 loss window remains one effective MSS; helper and wire trace assert timeout reduction, one retransmit and denied next output.
//# These changes do NOT change the loss window, which must remain 1 segment of MSS bytes
//# (to permit the lowest possible window size in the case of severe congestion).
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.1
//= type=test
//= reason=Default and IW10 restart after idle despite a received request and emitted pure ACK; failed output preserves cwnd and successful data stays within RW.
//# Therefore, a TCP SHOULD set cwnd to no more than RW before beginning transmission
//# if the TCP has not sent data in an interval exceeding the retransmission timeout.
fn iw10_transmit_idle_restart_and_data_rto() {
    for (policy, mss) in [(InitialWindow::Rfc5681, 1_000), (InitialWindow::Rfc5681, 1_460), (InitialWindow::Iw10, 1_000), (InitialWindow::Iw10, 1_460)] {
        let (mut a, mut b) = pair(ConnectionConfig { initial_window: policy, nagle: false, ..config(65_536, mss) }, 100);
        let iw = a.initial_window();
        a.write(&vec![1; mss as usize]).unwrap();
        deliver(&mut a, &mut b, 40);
        b.immediate_ack();
        deliver(&mut b, &mut a, 50);
        assert!(a.congestion.cwnd() > iw);
        let (now, grown) = (50 + a.rto(), a.congestion.cwnd());
        b.write(&[9]).unwrap();
        deliver(&mut b, &mut a, now);
        a.immediate_ack();
        let ack = packet(&mut a, now);
        assert!(seg_a(&ack).payload.is_empty() && (a.last_sent, a.congestion.cwnd()) == (40, grown));
        a.write(&vec![2; 2 * iw as usize]).unwrap();
        small_tx(&mut a, now, 19);
        assert_eq!(a.congestion.cwnd(), grown);
        let (mut sent, mut out) = (0, vec![0; 65_535]);
        while let Some(sz) = a.transmit(now, &mut out).unwrap() { sent += seg_a(&out[..sz]).payload.len(); }
        assert_eq!((sent, a.congestion.cwnd()), (iw as usize, iw));
        a.timeout(a.rto_deadline.unwrap()).unwrap();
        assert_eq!(a.congestion.cwnd(), mss as u32);
        let now = a.now;
        let retry = packet(&mut a, now);
        assert_eq!((seg_a(&retry).payload.len(), a.congestion.cwnd()), (mss as usize, mss as u32));
        assert_eq!(a.transmit(now, &mut out).unwrap(), None);
    }
}

fn inject(
    to: &mut Connection,
    now: Instant,
    seq: Seq,
    ack: Seq,
    flags: u8,
    window: u16,
    payload: &[u8],
) {
    let mut bytes = vec![0; 20 + payload.len()];
    let metadata = ip(reverse(to.tuple()));
    let header = Header {
        source_port: to.tuple.remote.port(),
        destination_port: to.tuple.local.port(),
        sequence: seq.0,
        acknowledgment: ack.0,
        flags,
        window,
        urgent_pointer: 0,
    };
    let size = wire::encode(metadata, header, &[], payload, &mut bytes).unwrap();
    let segment = wire::parse(metadata, &bytes[..size]).unwrap();
    to.input(now, &segment).unwrap();
}

#[allow(clippy::too_many_arguments)]
fn inject_sack(
    to: &mut Connection,
    now: Instant,
    seq: Seq,
    ack: Seq,
    flags: u8,
    window: u16,
    payload: &[u8],
    blocks: &[(u32, u32)],
) {
    let mut options = vec![];
    if to.timestamps {
        options.extend_from_slice(&[1, 1, 8, 10]);
        options.extend_from_slice(&((now / 1_000) as u32).to_be_bytes());
        options.extend_from_slice(&to.ts_recent.to_be_bytes());
    }
    if !blocks.is_empty() {
        options.extend_from_slice(&[1, 1, 5, (2 + 8 * blocks.len()) as u8]);
        for &(left, right) in blocks {
            options.extend_from_slice(&left.to_be_bytes());
            options.extend_from_slice(&right.to_be_bytes());
        }
    }
    let metadata = ip(reverse(to.tuple()));
    let mut bytes = vec![0; 60 + payload.len()];
    let size = wire::encode(
        metadata,
        Header {
            source_port: to.tuple.remote.port(),
            destination_port: to.tuple.local.port(),
            sequence: seq.0,
            acknowledgment: ack.0,
            flags,
            window,
            urgent_pointer: 0,
        },
        &options,
        payload,
        &mut bytes,
    )
    .unwrap();
    to.input(now, &wire::parse(metadata, &bytes[..size]).unwrap())
        .unwrap();
}

fn rack_flight(iss: u32) -> Connection {
    let cfg = ConnectionConfig {
        sack: true,
        rack: true,
        prr: true,
        initial_window: InitialWindow::Iw10,
        ..config(65_536, 1000)
    };
    let mut a = Connection::active(tuple(), cfg.clone(), iss, 0).unwrap();
    let bytes = packet(&mut a, 0);
    let syn = wire::parse(ip(tuple()), &bytes).unwrap();
    let mut b = Connection::passive(reverse(tuple()), cfg, 900, 0, &syn).unwrap();
    deliver(&mut b, &mut a, 100_000);
    deliver(&mut a, &mut b, 100_000);
    a.write(&[0x55; 10_000]).unwrap();
    for _ in 0..10 {
        packet(&mut a, 100_000);
    }
    assert_eq!(a.transport_info().unacked, 10);
    a
}

#[test]
fn reordered_ack_delivers_fresh_sack_once_and_commits_only_successful_output() {
    for iss in [0, u32::MAX - 4999] {
        for rack in [false, true] {
            let mut a = rack_flight(iss);
            a.config.rack = rack;
            rack_sack(&mut a, 200_000, 4000, &[(7000, 8000)]);
            assert!(a.prr.is_none());
            if rack { a.timeout(225_000).unwrap(); assert!(a.prr.is_some()); }
            let (delivered_before, base) = (a.prr.map_or(0, |p| p.counters().1), a.iss.wrapping_add(1));
            let (storage, window, timer) = ((a.snd_una, a.send_base, a.send.len(), a.snd_nxt), (a.snd_wnd, a.wl1, a.wl2, a.max_snd_wnd), a.rto_deadline);
            inject_sack(&mut a, 226_000, Seq(901), base.wrapping_add(3000), ACK | ECE, 1, &[], &[(base.wrapping_add(5000).0, base.wrapping_add(7000).0)]);
            assert!(a.ecn_feedback());
            assert_eq!(((a.snd_una, a.send_base, a.send.len(), a.snd_nxt), (a.snd_wnd, a.wl1, a.wl2, a.max_snd_wnd), a.rto_deadline, a.congestion.ssthresh()), (storage, window, timer, 3000));
            assert_eq!(a.scoreboard.ranges(), &[(base.wrapping_add(5000), base.wrapping_add(8000))]);
            let (prr, recovery) = (a.prr.unwrap(), a.sack_recovery.unwrap());
            assert!(prr.counters().1 == delivered_before + 2 && prr.credit() > 0 && recovery.pipe == a.recovery_pipe(recovery.high_rxt));
            small_tx(&mut a, 226_000, 20);
            assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit(), a.sack_recovery.unwrap().high_rxt), (prr.counters(), prr.credit(), recovery.high_rxt));
            rack_sack(&mut a, 227_000, 3000, &[(5000, 7000)]);
            assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit(), a.rack.ack_sample), (prr.counters(), prr.credit(), None));
            let (_, bytes) = prr_packet(&mut a, 227_000);
            assert!(bytes > 0 && bytes <= a.mss && a.prr.unwrap().counters().2 == 1);
            let committed = a.prr.unwrap();
            rack_sack(&mut a, 228_000, 3000, &[(5000, 7000)]);
            assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit()), (committed.counters(), committed.credit()));
            rack_sack(&mut a, 229_000, 8000, &[]);
            assert_eq!((a.prr.unwrap().counters().1, a.scoreboard.ranges().is_empty(), a.send.len()), (delivered_before + 3, true, 2000));
        }
    }
}

#[test]
fn reordered_ack_wire_dsack_classification_and_live_trim_are_independent() {
    for iss in [0, u32::MAX - 4999] {
        let mut a = rack_flight(iss);
        a.config.rack = false;
        rack_sack(&mut a, 200_000, 4000, &[]);
        let (state, adaptation, base) = ((a.snd_una, a.send_base, a.send.len()), a.rack.adaptation(), a.iss.wrapping_add(1));
        rack_sack(&mut a, 201_000, 3000, &[(3100, 3900)]);
        assert_eq!((a.rack.adaptation(), a.scoreboard.ranges().is_empty(), a.rack.ack_sample), (adaptation, true, None));
        rack_sack(&mut a, 202_000, 3000, &[(3500, 4500)]);
        assert_eq!((a.scoreboard.ranges(), a.rack.adaptation()), (&[(base.wrapping_add(4000), base.wrapping_add(4500))][..], adaptation));
        rack_sack(&mut a, 203_000, 3000, &[(3200, 3300), (3100, 3900)]);
        assert_eq!((a.rack.adaptation().0, a.rack.ack_sample, (a.snd_una, a.send_base, a.send.len())), (adaptation.0 + 1, None, state));
        let mut b = rack_flight(iss);
        b.config.rack = false;
        rack_sack(&mut b, 200_000, 4000, &[]);
        let adaptation = b.rack.adaptation();
        rack_sack(&mut b, 201_000, 3000, &[(2000, 2500)]);
        assert_eq!((b.rack.adaptation().0, b.scoreboard.ranges().is_empty(), b.rack.ack_sample, (b.snd_una, b.send_base, b.send.len())), (adaptation.0 + 1, true, None, state));
    }
}

#[test]
fn reordered_ack_sack_security_bounds_and_fallback_remain_gated() {
    for iss in [0, u32::MAX - 4999] {
        let mut a = rack_flight(iss);
        a.config.rack = false;
        rack_sack(&mut a, 200_000, 4000, &[]);
        let (base, state) = (a.iss.wrapping_add(1), (a.snd_una, a.send_base, a.send.len(), a.snd_wnd));
        for (i, block) in [(5000, 5000), (7000, 5000), (5000, 10_001), (5000 + (1 << 31), 7000), (2000, 5000)].into_iter().enumerate() {
            rack_sack(&mut a, 201_000 + i as u64, 3000, &[block]);
            assert!(a.scoreboard.ranges().is_empty() && a.prr.is_none() && a.rack.ack_sample.is_none());
        }
        let seq = a.receive.next();
        for (i, ack) in [a.snd_nxt.wrapping_add(1), a.snd_una.wrapping_add(0u32.wrapping_sub(a.max_snd_wnd + 1))].into_iter().enumerate() {
            inject_sack(&mut a, 202_000 + i as u64, seq, ack, ACK | ECE, 1, &[], &[(base.wrapping_add(5000).0, base.wrapping_add(7000).0)]);
            assert!(a.scoreboard.ranges().is_empty() && a.prr.is_none());
        }
        assert_eq!((a.snd_una, a.send_base, a.send.len(), a.snd_wnd), state);
        a.sack_fallback = Some(a.data_high());
        rack_sack(&mut a, 203_000, 3000, &[(5000, 7000)]);
        assert!(a.scoreboard.ranges().is_empty() && a.prr.is_none() && a.sack_fallback == Some(a.data_high()));
    }
}

#[test]
fn reordered_ack_scoreboard_overflow_cancels_recovery_without_delivery() {
    for iss in [0, u32::MAX - 4999] {
        let mut a = rack_flight(iss);
        a.config.rack = false;
        rack_sack(&mut a, 200_000, 4000, &[(7000, 8000)]);
        rack_sack(&mut a, 201_000, 3000, &[(5000, 7000)]);
        assert!(a.prr.is_some());
        let state = (a.snd_una, a.send_base, a.send.len(), a.snd_nxt);
        a.scoreboard = Scoreboard::with_capacity(2).unwrap();
        rack_sack(&mut a, 202_000, 3000, &[(5000, 5001), (7000, 7001)]);
        assert!(a.scoreboard.ranges().is_empty() && a.prr.is_none() && a.sack_recovery.is_none());
        assert_eq!((a.sack_fallback, (a.snd_una, a.send_base, a.send.len(), a.snd_nxt)), (Some(a.data_high()), state));
        rack_sack(&mut a, 203_000, 3000, &[(5000, 7000)]);
        assert!(a.scoreboard.ranges().is_empty() && a.prr.is_none());
    }
}

#[test]
fn reordered_ack_does_not_enable_sack_on_default_connection() {
    for iss in [0, u32::MAX - 4999] {
        let (mut a, _) = pair(config(16_384, 1000), iss);
        assert!(!a.sack_receive && !a.config.sack);
        a.write(&[0x55; 4000]).unwrap();
        tx_n(&mut a, 100_000, 4);
        rack_sack(&mut a, 200_000, 1000, &[]);
        let state = (a.snd_una, a.send_base, a.send.len(), a.snd_wnd, a.congestion.cwnd());
        rack_sack(&mut a, 201_000, 0, &[(2000, 4000)]);
        assert_eq!((a.snd_una, a.send_base, a.send.len(), a.snd_wnd, a.congestion.cwnd()), state);
        assert!(a.scoreboard.ranges().is_empty() && a.sack_recovery.is_none() && a.prr.is_none() && a.duplicate_acks == 0);
    }
}

// Independent RFC9937 equation oracle, in packets as Linux's
// tcp_cwnd_reduction, for every ACK and successful packet in the strict
// traces. The boundary ACK exits the epoch; it cannot grant PRR output
// afterward. RTO/overflow/persist cancellation is separate.
fn strict_ack(a: &mut Connection, now: u64, ack: u32, blocks: &[(u32, u32)]) {
    let una = a.snd_una;
    let unsacked = oracle_unsacked_packets(a);
    let before = a.prr;
    let old_pipe = a.rack.pipe();
    let sackd = a.flight() - a.scoreboard.unsacked_bytes(una, a.data_high());
    let old_threshold = a.congestion.ssthresh();
    rack_sack(a, now, ack, blocks);
    if let Some(p) = a.prr {
        let (fs, delivered, out) = p.counters();
        let new_sackd = a.flight() - a.scoreboard.unsacked_bytes(a.snd_una, a.data_high());
        let bytes =
            i64::from(a.snd_una.distance_from(una)) + i64::from(new_sackd) - i64::from(sackd);
        assert!(bytes >= 0);
        let delta = unsacked - oracle_unsacked_packets(a);
        let new_episode = before.is_none() || a.congestion.ssthresh() != old_threshold;
        let (before_delivered, before_out) = if new_episode {
            (0, 0)
        } else {
            let (_, d, o) = before.unwrap().counters();
            (d, o)
        };
        assert_eq!(delivered, before_delivered + u64::from(delta));
        assert_eq!(out, before_out);
        if new_episode {
            assert_eq!(fs, unsacked);
        } else {
            assert_eq!(fs, before.unwrap().counters().0);
        }
        let byte_pipe = a.sack_recovery.unwrap().pipe;
        let pipe = a.prr_in_flight();
        let target = a.congestion.ssthresh().div_ceil(a.mss as u32);
        if delta == 0 {
            assert_eq!(p.credit(), before.map_or(0, |p| p.credit()));
        } else {
            let safe = a.snd_una != una
                && !a.retx_pending
                && byte_pipe >= old_pipe.saturating_sub(bytes as u32);
            let mut expected = if pipe > target {
                (delivered * u64::from(target))
                    .div_ceil(u64::from(fs))
                    .saturating_sub(out)
            } else {
                delivered
                    .saturating_sub(out)
                    .max(u64::from(delta))
                    .saturating_add(u64::from(safe))
                    .min(u64::from(target - pipe))
            };
            if out == 0 && expected == 0 {
                expected = 1;
            }
            assert_eq!(u64::from(p.credit()), expected);
            assert_eq!(a.congestion.cwnd(), (pipe + p.credit()) * a.mss as u32);
        }
    }
}

// Transmission units with a byte neither cumulatively acknowledged nor
// SACKed, from the RACK ledger's per-unit tally (rack_equivalence_tests
// checks it against the reference ledger); prr_active_delivery_matches_
// signed_scoreboard_delta asserts explicit packet counts.
fn oracle_unsacked_packets(a: &Connection) -> u32 {
    let c = a.rack.diagnostic_packet_counts();
    c.unacked - c.sacked
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9937#section-5
//= type=test
//= reason=PRR uses the ssthresh target; strict_ack covers loss and cubic_ecn_prr covers eligible ECN and SafeACK credit. Optional ECN PRR is omitted/cancelled if the post-MSS logical target differs from ssthresh, preserving direct CUBIC below the threshold floor.
//# PRR MAY be used in conjunction with any congestion control algorithm
//# that intends to make a multiplicative decrease in its sending rate
//# over approximately the time scale of one round-trip time, as long as
//# the current volume of in-flight data is limited by a congestion
//# window (cwnd) and the target volume of in-flight data during that
//# reduction is a fixed value given by ssthresh.
//= https://www.rfc-editor.org/rfc/rfc9937#section-6.1
//= type=test
//= reason=include_entry_delivery is called only for ACK-driven new episodes; later ACKs leave the denominator fixed. A new congestion response completes and replaces the old episode, not a mutation of its denominator.
//# Upon entering fast
//# recovery, PRR initializes RecoverFS, and RecoverFS remains constant
//# during a given fast recovery episode.
fn rfc9937_entry_excludes_prior_sack_and_includes_current_cumulative_and_sack() {
    for iss in [0, u32::MAX - 4999] {
        let mut a = rack_flight(iss);
        a.config.rack = false;
        strict_ack(&mut a, 200_000, 0, &[(8000, 9000)]);
        assert!(a.prr.is_none());
        strict_ack(&mut a, 201_000, 1000, &[(4000, 10_000)]);
        assert_eq!(a.prr.unwrap().counters(), (9, 6, 0));
        let fs = a.prr.unwrap().counters().0;
        strict_ack(&mut a, 202_000, 2000, &[(4000, 10_000)]);
        assert_eq!(a.prr.unwrap().counters().0, fs);
        assert_eq!(a.prr.unwrap().counters(), (9, 7, 0));
        strict_ack(&mut a, 203_000, 10_000, &[]);
        assert!(a.prr.is_none());
        assert_eq!(a.congestion.cwnd(), a.congestion.ssthresh());
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
//= type=test
//= reason=Current entry ACK is processed; ending ACK clears PRR without running its per-ACK steps, before ordinary output. No deferred causative ACK replay; timer/default trace asserts that separately.
//# On every ACK starting or during fast recovery, excluding the ACK that
//# concludes a PRR episode, PRR executes the following steps.
//= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
//= type=test
//= reason=strict_ack independently checks per-ACK byte window and credit; shrinking nonzero rwnd clips committed output without consuming unsent credit. Normal supported TCP window range is bounded by MAX_WINDOW.
//# cwnd = inflight + SndCnt
//= https://www.rfc-editor.org/rfc/rfc9937#section-6.3
//= type=test
//= reason=Committed active-PRR payload increments out by actual bytes; timer-entry reservations charge accepted fragments and discard unused admission after the repair. Failed encoding changes neither. Strict mode cancels PRR before persist; legacy probe bypass is excluded.
//# On any data transmission or retransmission, PRR executes the
//# following:
//#
//#    prr_out += (data sent)
//= https://www.rfc-editor.org/rfc/rfc9937#section-6.4
//= type=test
//= reason=Ending ACK sets cwnd to episode target even with short output or window stall; no-SACK completion independently asserts target and unchanged episode counters.
//# On the completion of a PRR episode, PRR executes the following:
//#
//#    cwnd = ssthresh
fn rfc9937_safe_ack_short_output_window_stall_and_ending_ack() {
    for iss in [0, u32::MAX - 4999] {
        let mut a = rack_flight(iss);
        a.write(&[0x66; 10_000]).unwrap();
        strict_ack(&mut a, 200_000, 0, &[(7000, 10_000)]);
        assert_eq!(a.prr.unwrap().credit(), 3);
        prr_packet(&mut a, 200_000);
        strict_ack(&mut a, 201_000, 1000, &[(7000, 10_000)]);
        assert_eq!((a.prr.unwrap().credit(), a.congestion.cwnd()), (4, 4000));
        let una = a.snd_una;
        ack_a(&mut a, 202_000, una, 250);
        let before = a.prr.unwrap();
        small_tx(&mut a, 202_000, 20);
        assert_eq!(a.prr.unwrap().counters(), before.counters());
        a.send_ip_payload_limit = 270;
        let mut small = [0; 270];
        let size = a.transmit(202_000, &mut small).unwrap().unwrap();
        assert_eq!((seg_a(&small[..size]).payload.len(), a.prr.unwrap().counters(), a.prr.unwrap().credit()), (250, (10, 4, 2), before.credit() - 1));
        strict_ack(&mut a, 203_000, 10_000, &[]);
        assert!(a.prr.is_none() && a.congestion.cwnd() == 5000);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
//= type=test
//= reason=Nonzero delivery only; failure consumes nothing, successful short output prevents another floor. This test injects the equation state then exercises real transactional output; timer entry has a separate bounded first-repair contract.
//# if (prr_out is 0 AND SndCnt is 0) {
//#    // Force a fast retransmit upon entering recovery
//#    SndCnt = SMSS
//# }
fn rfc9937_forced_credit_failed_and_short_output_does_not_force_again() {
    let mut a = rack_flight(0);
    strict_ack(&mut a, 200_000, 0, &[(7000, 8000)]);
    a.timeout(225_000).unwrap();
    a.prr.as_mut().unwrap().acknowledge(1, 5, 5, false);
    let before = a.prr.unwrap();
    assert_eq!(before.credit(), 1);
    small_tx(&mut a, 225_000, 20);
    strict_ack(&mut a, 226_000, 0, &[(7000, 8000)]);
    assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit()), (before.counters(), 1));
    a.send_ip_payload_limit = 270;
    let mut small = [0; 270];
    let size = a.transmit(226_000, &mut small).unwrap().unwrap();
    assert_eq!((seg_a(&small[..size]).payload.len(), a.prr.unwrap().credit(), a.prr.unwrap().counters().2), (250, 0, 1));
    a.prr.as_mut().unwrap().acknowledge(1, 6, 2, false);
    assert_eq!(a.prr.unwrap().credit(), 0);
}

#[test]
fn rfc9937_negotiated_sack_bare_duplicates_do_not_estimate_delivery() {
    for iss in [0, u32::MAX - 4999] {
        let mut a = rack_flight(iss);
        a.config.rack = false;
        rack_sack(&mut a, 200_000, 1000, &[]);
        for _ in 0..3 { rack_sack(&mut a, 201_000, 1000, &[]); }
        assert!(a.prr.is_some() && a.sack_recovery.is_none() && (a.prr.unwrap().counters(), a.prr.unwrap().credit()) == ((9, 0, 0), 0));
        no_tx(&mut a, 201_000);
        rack_sack(&mut a, 202_000, 1000, &[(7000, 8000)]);
        assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit(), a.congestion.cwnd()), ((9, 1, 0), 1, 8000));
        assert_eq!(prr_packet(&mut a, 202_000), (a.iss.wrapping_add(1001).0, 1000));
        assert_eq!(a.prr.unwrap().counters(), (9, 1, 1));
        rack_sack(&mut a, 203_000, 10_000, &[]);
        assert!(a.prr.is_none() && a.congestion.cwnd() == 4500);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
//= type=test
//= reason=Repeated extraneous duplicates cannot increase delivered above the 10-packet episode RecoverFS; capped ACK preserves counters, credit and cwnd, through wrap.
//# As a mitigation, if not using SACK, then PRR
//# disallows incrementing DeliveredData when the total bytes delivered
//# in a PRR episode would exceed the estimated data outstanding upon
//# entering recovery (RecoverFS).
fn rfc9937_no_sack_wire_delivery_cap_zero_ack_and_completion() {
    for iss in [0, u32::MAX - 4999] {
        for zero_window in [false, true] {
            let cfg = ConnectionConfig { prr: true, initial_window: InitialWindow::Iw10, ..config(65_536, 1000) };
            let (mut a, mut b) = pair_cfg(cfg.clone(), cfg, iss, 0, 100_000);
            a.write(&[0x55; 1000]).unwrap();
            deliver(&mut a, &mut b, 100_001);
            b.immediate_ack();
            deliver(&mut b, &mut a, 100_002);
            assert!(!a.sack_receive && !a.sack_send);
            a.write(&[0x55; 10_000]).unwrap();
            tx_n(&mut a, 100_003, 10);
            let (base, window) = (a.snd_una, (a.snd_wnd >> a.peer_scale) as u16);
            for _ in 0..3 { ack_a(&mut a, 200_000, base, window); }
            assert!(a.sack_recovery.is_none() && a.prr.is_some());
            assert_eq!((a.prr.unwrap().counters(), a.congestion.cwnd()), ((10, 1, 0), (6 + a.prr.unwrap().credit()) * 1000));
            let before = a.prr.unwrap();
            small_tx(&mut a, 200_000, 20);
            assert_eq!(a.prr.unwrap().counters(), before.counters());
            a.send_ip_payload_limit = 270;
            let mut small = [0; 270];
            let sz = a.transmit(200_000, &mut small).unwrap().unwrap();
            let retry = seg_a(&small[..sz]);
            assert_eq!((retry.header.sequence, retry.payload.len(), a.prr.unwrap().counters().2, a.rack.pipe(), a.prr.unwrap().credit()), (base.0, 250, 1, 9250, 0));
            a.send_ip_payload_limit = 1500;
            no_tx(&mut a, 200_000);
            let prior_cwnd = a.congestion.cwnd();
            ack_a(&mut a, 200_001, base.wrapping_add(1000), window);
            assert_eq!((a.prr.unwrap().counters().1, a.prr.unwrap().credit(), a.congestion.cwnd()), (2, 0, 6000));
            assert!(prior_cwnd > 6000);
            for _ in 0..20 { ack_a(&mut a, 200_002, base.wrapping_add(1000), window); }
            assert_eq!(a.prr.unwrap().counters().1, 10);
            let (before, cwnd) = (a.prr.unwrap(), a.congestion.cwnd());
            ack_a(&mut a, 200_003, base.wrapping_add(1000), window);
            assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit(), a.congestion.cwnd()), (before.counters(), before.credit(), cwnd));
            assert_eq!(a.prr.unwrap().counters(), (10, 10, 1));
            if zero_window {
                ack_a(&mut a, 200_004, base.wrapping_add(1000), 0);
                assert!(a.prr.is_none() && !a.congestion.in_recovery() && a.congestion.cwnd() == a.congestion.ssthresh());
                let deadline = a.rto_deadline.unwrap();
                a.timeout(deadline).unwrap();
                assert!(a.probe_pending);
                small_tx(&mut a, deadline, 20);
                let b1 = packet(&mut a, deadline);
                assert_eq!(seg_a(&b1).payload.len(), 1);
                ack_a(&mut a, deadline + 1, base.wrapping_add(1000), window);
                for _ in 0..3 { ack_a(&mut a, deadline + 2, base.wrapping_add(1000), window); }
                assert!(a.prr.is_none() && !a.congestion.in_recovery());
                continue;
            }
            ack_a(&mut a, 200_004, base.wrapping_add(10_000), window);
            assert!(a.prr.is_none() && a.congestion.cwnd() == a.congestion.ssthresh());
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9937#section-5
//= type=test
//= reason=Opt-in prr=true/rack=true composes PRR with modified RACK loss recovery; lost-copy ACK and timer detection preserve the active episode and target. Default prr=false is not evidence of enabling PRR by default.
//# Because of the
//# performance properties of RACK-TLP, including resilience to tail
//# loss, reordering, and lost retransmissions, it is RECOMMENDED that
//# PRR is implemented together with RACK-TLP loss recovery [RFC8985].
//= https://www.rfc-editor.org/rfc/rfc9937#section-6.1
//= type=test
//= reason=Rfc9937 only: lost retransmission detection preserves initial episode counters; entry and no-SACK traces independently assert initialization on actual congestion responses.
//# At the beginning of a congestion control response episode initiated
//# by the congestion control algorithm, a data sender using PRR MUST
//# initialize the PRR state.
//= https://www.rfc-editor.org/rfc/rfc9937#section-6.4
//= type=test
//= reason=Lost-copy ACK/timer detection alone does not initiate a congestion response or end active PRR; boundary ACK traces separately assert completion and unchanged ending counters.
//# A PRR episode ends upon either completing fast recovery or before
//# initiating a new PRR episode due to a new congestion control response
//# episode.
fn rfc9937_lost_retransmission_ack_and_timer_preserve_episode() {
    for iss in [0, u32::MAX - 4999] {
        let mut a = rack_flight(iss);
        strict_ack(&mut a, 200_000, 0, &[(7000, 10_000)]);
        for _ in 0..3 { prr_packet(&mut a, 200_000); }
        strict_ack(&mut a, 300_000, 0, &[(1000, 2000), (7000, 10_000)]);
        assert_eq!((a.prr.unwrap().counters(), a.congestion.ssthresh()), ((10, 4, 3), 5000));
        let before = a.prr.unwrap();
        strict_ack(&mut a, 300_001, 0, &[(1000, 2000), (7000, 10_000)]);
        assert_eq!((a.prr.unwrap().counters(), a.congestion.ssthresh()), (before.counters(), 5000));
        prr_packet(&mut a, 300_001);
        strict_ack(&mut a, 301_000, 0, &[(1000, 2000), (6000, 10_000)]);
        assert_eq!(prr_packet(&mut a, 301_000).0, a.iss.wrapping_add(3001).0);
        strict_ack(&mut a, 450_000, 0, &[(1000, 2000), (3000, 4000), (6000, 10_000)]);
        let (deadline, before_timer) = (a.rack.deadline.unwrap(), a.prr.unwrap());
        assert_eq!((a.congestion.ssthresh(), a.rack.pipe()), (5000, 1000));
        assert!(a.rack.counts().retransmitted > 0);
        a.timeout(deadline).unwrap();
        assert_eq!((a.congestion.ssthresh(), a.prr.unwrap().counters(), a.prr.unwrap().credit(), a.rack.pipe()), (5000, before_timer.counters(), before_timer.credit(), 0));
    }
}

#[test]
fn rfc9937_ecn_echo_does_not_repeat_loss_response_or_mint_credit() {
    let mut a = rack_flight(0);
    (a.ecn_sent_setup, a.ecn_peer_setup, a.ecn_peer_plain) = (true, true, false);
    assert!(a.ecn_feedback());
    strict_ack(&mut a, 200_000, 0, &[(7000, 10_000)]);
    let (before, target, cwnd, una) = (a.prr.unwrap(), a.congestion.ssthresh(), a.congestion.cwnd(), a.snd_una);
    for now in 201_000..201_004 {
        ack_f(&mut a, now, una, ACK | ECE, 65_535);
        assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit(), a.congestion.ssthresh(), a.congestion.cwnd()), (before.counters(), before.credit(), target, cwnd));
    }
    prr_packet(&mut a, 201_004);
    strict_ack(&mut a, 201_005, 1000, &[(7000, 10_000)]);
    assert_eq!(a.prr.unwrap().credit(), 4);
}

#[test]
fn strict_prr_default_timer_entry_and_current_ack_epoch() {
    assert!(!ConnectionConfig::default().prr);
    for iss in [0, u32::MAX - 4999] {
        let mut a = rack_flight(iss);
        strict_ack(&mut a, 200_000, 0, &[(7000, 8000)]);
        assert!(a.prr.is_none());
        a.timeout(225_000).unwrap();
        assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit(), a.congestion.cwnd()), ((9, 0, 0), 1, a.rack.pipe() + 1000));
        assert!(a.congestion.recovery_target() > a.congestion.cwnd());
        assert_eq!(prr_packet(&mut a, 225_000), (iss.wrapping_add(1), 1000));
        assert_eq!(a.prr.unwrap().counters(), (9, 0, 1));
        no_tx(&mut a, 225_000);
        strict_ack(&mut a, 226_000, 0, &[(7000, 8000)]);
        assert_eq!(a.prr.unwrap().credit(), 0);
        strict_ack(&mut a, 227_000, 0, &[(7000, 9000)]);
        assert_eq!(a.prr.unwrap().counters().1, 1);
        prr_packet(&mut a, 227_000);
        assert_eq!(a.prr.unwrap().counters().2, 2);
        strict_ack(&mut a, 228_000, 8000, &[(8000, 9000)]);
        assert_eq!(a.prr.unwrap().counters().1, 8);
        a.timeout(a.rto_deadline.unwrap()).unwrap();
        assert!(a.prr.is_none());

        let mut a = rack_flight(iss);
        a.config.rack = false;
        strict_ack(&mut a, 200_000, 1000, &[(4000, 10_000)]);
        assert_eq!(a.prr.unwrap().counters(), (10, 7, 0));
        prr_packet(&mut a, 200_000);
        strict_ack(&mut a, 200_001, 1000, &[(4000, 10_000)]);
    }
}

#[test]
fn strict_prr_zero_window_cancels_epoch_before_persist_and_rearms_rto() {
    for iss in [0, u32::MAX - 4999] {
        let mut a = rack_flight(iss);
        strict_ack(&mut a, 200_000, 0, &[(7000, 10_000)]);
        while a.prr.unwrap().credit() != 0 { prr_packet(&mut a, 200_000); }
        let (point, target, una) = (a.sack_recovery.unwrap().recovery_point, a.congestion.ssthresh(), a.snd_una);
        ack_a(&mut a, 201_000, una, 0);
        assert!(a.prr.is_none() && a.sack_recovery.is_none());
        assert_eq!((a.sack_guard, a.congestion.cwnd(), a.rack.deadline, a.persist_deadline), (Some(point), target, None, None));
        let persist = a.rto_deadline.unwrap();
        a.timeout(persist).unwrap();
        small_tx(&mut a, persist, 20);
        assert!(a.probe_pending);
        let b1 = packet(&mut a, persist);
        assert!(seg_a(&b1).payload.len() == 1 && a.rto_deadline.is_some() && a.persist_deadline.is_none());
        ack_a(&mut a, persist + 1, una, 0);
        assert!(a.user_deadline().is_none());
        ack_a(&mut a, persist + 2, una, 65_535);
        assert!(a.persist_deadline.is_none() && a.rto_deadline.is_some() && a.prr.is_none() && !a.start_sack_recovery());
        let rto = a.rto_deadline.unwrap();
        a.timeout(rto).unwrap();
        let b2 = packet(&mut a, rto);
        assert_eq!(seg_a(&b2).payload.len(), 1);
    }
}

#[test]
fn strict_prr_full_minimal_isolated_and_burst_loss_traces() {
    for iss in [0, u32::MAX - 4999] {
        for losses in [&[0][..], &[0, 3][..], &[0, 1][..], &[0, 1, 2][..], &[0, 1, 2, 3, 4][..]] {
            let mut final_windows = Vec::new();
            for reordered in [false, true] {
                let mut a = rack_flight(iss);
                a.write(&[0x66; 20_000]).unwrap();
                let (base, mut received, mut pending, mut now) = (a.send_base, [false; 30_000], Vec::new(), 200_000u64);
                let (mut active_outputs, mut voluntary, mut undone, mut below_target, mut target) = (0, 0u64, 0u64, false, 0u32);
                for i in 0..10 { if !losses.contains(&i) { pending.push((i * 1000, (i + 1) * 1000, 0u64)); } }
                if reordered { let orig = pending.remove(0); pending.insert(3, orig); }
                for (i, ev) in pending.iter_mut().enumerate() { ev.2 = 200_000 + i as u64 * 1000; }
                let mut index = 0;
                while index < pending.len() {
                    let (left, right, arrival) = pending[index];
                    index += 1;
                    now = now.max(arrival);
                    a.timeout(now).unwrap();
                    received[left..right].fill(true);
                    let ack = received.iter().take_while(|&&r| r).count();
                    let (mut blocks, mut j) = (Vec::new(), ack);
                    while j < received.len() {
                        if !received[j] { j += 1; continue; }
                        let l = j;
                        while j < received.len() && received[j] { j += 1; }
                        blocks.push((l as u32, j as u32));
                    }
                    assert!(blocks.len() <= 4);
                    let boundary = a.sack_recovery.map_or(usize::MAX, |r| r.recovery_point.distance_from(base) as usize);
                    if ack >= boundary {
                        let before_pipe = a.rack.pipe();
                        let delivered = a.scoreboard.unsacked_bytes(a.snd_una, base.wrapping_add(boundary as u32));
                        let (final_pipe, (_, epoch_delivery, epoch_out)) = (before_pipe - delivered, a.prr.unwrap().counters());
                        let remaining = u64::from(target.saturating_sub(final_pipe));
                        strict_ack(&mut a, now, ack as u32, &blocks);
                        assert!(a.prr.is_none() && (a.congestion.cwnd(), a.rack.pipe()) == (target, final_pipe));
                        let (mut handoff_output, mut handoff_packets, mut output) = (0u64, 0u64, [0; 1500]);
                        while let Some(sz) = a.transmit(now, &mut output).unwrap() {
                            handoff_output += seg_a(&output[..sz]).payload.len() as u64;
                            handoff_packets += 1;
                        }
                        assert!(handoff_output <= remaining);
                        let delivered = u64::from(delivered) / 1000;
                        voluntary += delivered.saturating_sub(handoff_packets);
                        undone += handoff_packets.saturating_sub(delivered);
                        assert_eq!(voluntary - undone, epoch_delivery + delivered - epoch_out - handoff_packets);
                        final_windows.push((a.rack.pipe(), target));
                        assert_eq!((a.rack.pipe(), a.flight(), a.congestion.cwnd()), (target, target, target), "losses={losses:?}");
                        break;
                    }
                    let before_delivery = a.prr.map_or(0, |p| p.counters().1);
                    strict_ack(&mut a, now, ack as u32, &blocks);
                    if a.prr.is_some() {
                        let ack_delivery = a.prr.unwrap().counters().1 - before_delivery;
                        target = a.congestion.ssthresh();
                        below_target |= a.rack.pipe() < target;
                        let before_out = a.prr.unwrap().counters().2;
                        loop {
                            let before = a.prr.unwrap();
                            let attempt = a.transmit(now, &mut [0; 20]);
                            assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit()), (before.counters(), before.credit()));
                            if attempt == Ok(None) { break; }
                            assert_eq!(attempt, Err(Error::OutputTooSmall));
                            let wire = packet(&mut a, now);
                            let s = seg_a(&wire);
                            let bytes = s.payload.len();
                            assert!(bytes > 0 && bytes <= a.mss && before.credit() != 0 && a.prr.unwrap().counters().2 == before.counters().2 + 1);
                            let sent = Seq(s.header.sequence).distance_from(base) as usize;
                            pending.push((sent, sent + bytes, now + 100_000));
                            active_outputs += 1;
                            assert!(a.prr.unwrap().counters().2 <= a.prr.unwrap().counters().1);
                        }
                        let actual = a.prr.unwrap().counters().2 - before_out;
                        voluntary += ack_delivery.saturating_sub(actual);
                        undone += actual.saturating_sub(ack_delivery);
                    } else {
                        let mut output = [0; 1500];
                        while let Some(sz) = a.transmit(now, &mut output).unwrap() {
                            let s = seg_a(&output[..sz]);
                            if !s.payload.is_empty() {
                                let sent = Seq(s.header.sequence).distance_from(base) as usize;
                                pending.push((sent, sent + s.payload.len(), now + 100_000));
                            }
                        }
                    }
                    assert!(now < 1_000_000);
                }
                assert!(a.prr.is_none() && active_outputs > 0 && below_target, "losses={losses:?}");
                if losses.len() < 5 { assert!(voluntary > undone, "losses={losses:?}, reordered={reordered}"); } else { assert_eq!(voluntary, undone); }
            }
            assert_eq!((final_windows.len(), final_windows[0]), (2, final_windows[1]));
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-9.2
//= type=test
//= reason=Strict PRR with modified RACK recovery: reordered originals, committed retransmissions and repeated copy loss exercise Rack::pipe and both credit branches. This is not literal RFC6675 Scoreboard::pipe evidence; the non-RACK ACK-driven trace covers that composition separately.
//# Therefore, the algorithm [RFC6675]
//# MUST NOT be used with RACK-TLP; instead, a modified recovery
//# algorithm that carefully addresses such a case is needed.
//= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
//= type=test
//= reason=Uses selected estimator, not raw cumulative flight, in packets as Linux's tcp_packets_in_flight: RACK's packet tally excludes lost and SACKed packets and restores committed copies; every packet here is one SMSS, so the asserted byte pipe is the packet count times 1000. RFC6675/non-SACK estimators have separate exact tests.
//# inflight = (estimated volume of in-flight data)
fn strict_prr_rack_pipe_reordered_originals_and_lost_retransmissions() {
    for iss in [0, u32::MAX - 4999] {
        let mut a = rack_flight(iss);
        strict_ack(&mut a, 200_000, 0, &[(7000, 8000)]);
        assert_eq!(a.rack.pipe(), 9000);
        a.timeout(225_000).unwrap();
        assert_eq!((a.rack.pipe(), a.prr_in_flight(), a.prr.unwrap().credit()), (2000, 2, 1));
        strict_ack(&mut a, 226_000, 0, &[(3000, 4000), (7000, 8000)]);
        assert!(a.transport_info().reordering > 3 && a.rack.pipe() == 2000);
        prr_packet(&mut a, 226_000);
        assert_eq!(a.rack.pipe(), 3000);
        strict_ack(&mut a, 227_000, 0, &[(3000, 5000), (7000, 8000)]);
        assert_eq!(a.rack.pipe(), 3000);
        prr_packet(&mut a, 227_000);
        assert_eq!(a.rack.pipe(), 4000);

        let mut a = rack_flight(iss);
        strict_ack(&mut a, 200_000, 0, &[(7000, 10_000)]);
        assert_eq!(a.rack.pipe(), 0);
        for _ in 0..3 { prr_packet(&mut a, 200_000); }
        assert_eq!(a.rack.pipe(), 3000);
        strict_ack(&mut a, 300_000, 0, &[(1000, 2000), (7000, 10_000)]);
        assert_eq!((a.congestion.ssthresh(), a.rack.pipe(), a.prr_in_flight()), (5000, 1000, 1));
        assert_eq!(prr_packet(&mut a, 300_000).0, a.iss.wrapping_add(1).0);
        assert_eq!(a.rack.pipe(), 2000);
        strict_ack(&mut a, 400_000, 2000, &[(7000, 10_000)]);
        assert_eq!((a.congestion.ssthresh(), a.rack.pipe()), (5000, 0));
        assert_eq!(prr_packet(&mut a, 400_000).0, a.iss.wrapping_add(2001).0);
        assert_eq!(a.rack.pipe(), 1000);

        let mut a = rack_flight(iss);
        a.write(&[0x66; 10_000]).unwrap();
        strict_ack(&mut a, 200_000, 0, &[(3000, 10_000)]);
        while a.prr.unwrap().credit() != 0 { prr_packet(&mut a, 200_000); }
        assert_eq!(a.rack.pipe(), 5000);
        strict_ack(&mut a, 300_000, 0, &[(1000, 2000), (3000, 10_000)]);
        assert_eq!((a.congestion.ssthresh(), a.rack.pipe(), a.prr.unwrap().counters(), a.prr.unwrap().credit()), (5000, 3000, (10, 8, 5), 2));
        assert_eq!(prr_packet(&mut a, 300_000).1, 1000);
        a.timeout(a.rto_deadline.unwrap()).unwrap();
        assert!(a.prr.is_none());
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9937#section-5
//= type=test
//= reason=Selected RFC6675 SACK, RACK and non-SACK NewReno compositions are covered separately by strict_prr_rack_pipe_reordered_originals_and_lost_retransmissions and rfc9937_no_sack_wire_delivery_cap_zero_ack_and_completion; no FACK claim.
//# Thus, PRR MAY be used in
//# conjunction with the loss detection algorithms specified or described
//# in the following documents: Reno [RFC5681], NewReno [RFC6582], SACK
//# [RFC6675], Forward Acknowledgment (FACK) [FACK], and Recent
//# Acknowledgment Tail Loss Probe (RACK-TLP) [RFC8985].
//= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
//= type=test
//= reason=rack=false, negotiated SACK and valid byte ledger: literal Scoreboard::pipe values and successful committed HighRxt are asserted for RFC 6675 selection, independently of the RACK estimator. PRR's own inflight counts packets (Linux tcp_packets_in_flight), as the strict_ack oracle checks.
//# To
//# calculate inflight, connections with SACK enabled and using [RFC6675]
//# loss detection MAY use the "pipe" algorithm as specified in
//# [RFC6675].
fn strict_prr_nonrack_ack_driven_entry_and_scoreboard_pipe() {
    for iss in [0, u32::MAX - 4999] {
        for (acks, delivered, pipe, recover_fs, whole) in [
            (vec![vec![(9000, 9001)], vec![(9000, 9002)], vec![(9000, 9003)]], 0, 9997, 10, Some(vec![(8000, 9003)])),
            (vec![vec![(3000, 3001), (6000, 6001), (9000, 9001)]], 0, 6997, 10, Some(vec![(2000, 3001), (6000, 6001), (9000, 9001)])),
            (vec![vec![(7000, 8000)], vec![(7000, 9000)], vec![(7000, 10_000)]], 1, 0, 8, None),
        ] {
            let mut a = rack_flight(iss);
            a.config.rack = false;
            let (base, point) = (a.snd_una, a.data_high());
            for (index, blocks) in acks.iter().enumerate() {
                assert!(a.sack_recovery.is_none());
                strict_ack(&mut a, 200_000 + index as u64, 0, blocks);
                if index + 1 < acks.len() { assert!(a.prr.is_none() && a.sack_recovery.is_none()); }
            }
            let (mut now, rec) = (200_000 + acks.len() as u64, a.sack_recovery.unwrap());
            assert!(rec.entry_pending && (rec.recovery_point, rec.high_rxt, rec.rescue_rxt, rec.pipe, a.recovery_pipe(base), a.congestion.ssthresh(), a.prr.unwrap().counters()) == (point, base, None, pipe, pipe, 5000, (recover_fs, delivered, 0)));
            let (mut delivered, mut last) = (delivered, acks.last().unwrap().clone());
            if let Some(blocks) = whole {
                assert_eq!(a.prr.unwrap().credit(), 0);
                no_tx(&mut a, now);
                assert!(a.sack_recovery.unwrap().entry_pending);
                strict_ack(&mut a, now, 0, &blocks);
                (delivered, last, now) = (1, blocks, now + 1);
            }
            let pipe = a.sack_recovery.unwrap().pipe;
            assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit()), ((recover_fs, delivered, 0), 1));
            small_tx(&mut a, now, 20);
            let retry = a.sack_recovery.unwrap();
            assert!(retry.entry_pending && (retry.high_rxt, retry.rescue_rxt, retry.pipe, a.prr.unwrap().counters(), a.prr.unwrap().credit()) == (base, None, pipe, (recover_fs, delivered, 0), 1));
            assert_eq!(prr_packet(&mut a, now), (base.0, 1000));
            let (committed, end) = (a.sack_recovery.unwrap(), base.wrapping_add(1000));
            assert!(!committed.entry_pending && (committed.high_rxt, committed.rescue_rxt, committed.recovery_point, committed.pipe, a.recovery_pipe(end), a.prr.unwrap().counters(), a.prr.unwrap().credit()) == (end, Some(end), point, pipe + 1000, pipe + 1000, (recover_fs, delivered, 1), 0));
            no_tx(&mut a, now);
            strict_ack(&mut a, now + 1, 0, &last);
            assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit(), a.sack_recovery.unwrap().pipe), ((recover_fs, delivered, 1), 0, pipe + 1000));
            no_tx(&mut a, now + 1);
            assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit()), ((recover_fs, delivered, 1), 0));
            strict_ack(&mut a, now + 2, 10_000, &[]);
            assert!(a.sack_recovery.is_none() && a.prr.is_none() && (a.snd_una, a.congestion.cwnd(), a.recovery_pipe(end)) == (point, 5000, 0));
            no_tx(&mut a, now + 2);
        }
    }
}

#[test]
fn strict_prr_capacity_backed_ledger_preserves_credit_past_old_limit() {
    let mut a = rack_flight(0);
    strict_ack(&mut a, 200_000, 0, &[(3000, 10_000)]);
    for _ in 0..3 { prr_packet(&mut a, 200_000); }
    for _ in 0..256 {
        if a.prr.unwrap().credit() == 0 { a.prr.as_mut().unwrap().acknowledge(1, 0, 5, false); }
        a.write(&[0x66]).unwrap();
        let before = a.prr.unwrap();
        let bytes = packet(&mut a, 200_000);
        assert_eq!(seg_a(&bytes).payload.len(), 1);
        assert!(before.credit() != 0 && before.counters().2 < before.counters().1 && a.rack.valid() && a.prr.unwrap().counters().2 == before.counters().2 + 1);
    }
    assert!(a.prr.is_some());
}

#[test]
fn rack_single_sacked_segment_uses_same_rtt_window_for_four_and_ten_packets() {
    for iss in [100, u32::MAX - 4999] {
        for (segments, sacked_index) in [(4, 3), (10, 7)] {
            let cfg = ConnectionConfig { sack: true, rack: true, prr: true, initial_window: InitialWindow::Iw10, ..config(65_536, 1000) };
            let (mut a, _) = pair_cfg(cfg.clone(), cfg, iss, 0, 100_000);
            a.write(&vec![0x55; segments * 1000]).unwrap();
            tx_n(&mut a, 100_000, segments);
            rack_sack(&mut a, 200_000, 0, &[(sacked_index * 1000, (sacked_index + 1) * 1000)]);
            assert_eq!((a.rtt.srtt(), a.rack.deadline, a.next_deadline()), (Some(100_000), Some(225_000), Some(225_000)));
            a.timeout(224_999).unwrap();
            assert!(!a.transport_info().recovery);
            no_tx(&mut a, 224_999);
            a.timeout(225_000).unwrap();
            assert!(a.transport_info().recovery);
            let b1 = packet(&mut a, 225_000);
            let r = seg_a(&b1);
            assert_eq!((r.header.sequence, r.payload.len()), (iss.wrapping_add(1), 1000));
        }
    }
}

fn rack_sack(a: &mut Connection, now: u64, ack_offset: u32, blocks: &[(u32, u32)]) {
    let base = a.iss.wrapping_add(1);
    let blocks: Vec<_> = blocks
        .iter()
        .map(|&(l, r)| (base.wrapping_add(l).0, base.wrapping_add(r).0))
        .collect();
    inject_sack(
        a,
        now,
        a.receive.next(),
        base.wrapping_add(ack_offset),
        ACK,
        65_535,
        &[],
        &blocks,
    );
}

#[test]
fn cubic_two_rtt_samples_cap_pto_before_rto() {
    for peer_delay in [0, 200_000, 499_999] {
        let cfg = ConnectionConfig {
            sack: true, rack: true, prr: true, tlp: true, timestamps: true,
            initial_window: InitialWindow::Iw10, congestion_algorithm: CongestionAlgorithm::Cubic,
            peer_max_ack_delay_us: peer_delay, rto_min_us: 200_000, ..config(65_536, 1000)
        };
        let mut peer = Connection::active(tuple(), ConnectionConfig { timestamps: false, ..cfg.clone() }, 0, 0).unwrap();
        let syn_b = packet(&mut peer, 0);
        let mut sender = Connection::passive(reverse(tuple()), cfg, 0, 0, &seg_a(&syn_b)).unwrap();
        let synack_b = packet(&mut sender, 0);
        peer.input(100_000, &seg_of(&sender, &synack_b)).unwrap();
        deliver(&mut peer, &mut sender, 100_000);
        assert!(!sender.timestamps);
        assert_eq!((sender.rtt.srtt(), sender.rtt.variance(), sender.rto()), (Some(100_000), 50_000, 300_000));
        sender.write(&[0x55; 1000]).unwrap();
        packet(&mut sender, 100_000);
        rack_sack(&mut sender, 200_000, 1000, &[]);
        assert_eq!((sender.rtt.srtt(), sender.rtt.variance(), sender.rto(), sender.congestion.cwnd()), (Some(100_000), 37_500, 250_000, 10_000));
        sender.write(&[0x66; 1000]).unwrap();
        packet(&mut sender, 200_000);
        let pto = 200_000 + (200_000 + peer_delay).min(250_000);
        assert_eq!((sender.rto_deadline, sender.loss_timer), (Some(450_000), Some((LossTimer::Pto, pto))));
        sender.timeout(pto - 1).unwrap();
        assert!(!sender.tlp_pending);
        sender.timeout(pto).unwrap();
        assert!(sender.tlp_pending && !sender.retx_pending);
        let probe_b = packet(&mut sender, pto);
        let probe = seg_of(&sender, &probe_b);
        assert_eq!((probe.header.sequence, probe.payload.len(), sender.congestion.cwnd(), sender.rto(), sender.loss_timer), (1001, 1000, 10_000, 250_000, Some((LossTimer::Rto, pto + 250_000))));
        sender.timeout(pto + 250_000).unwrap();
        assert!(sender.retx_pending && (sender.congestion.cwnd(), sender.rto()) == (1000, 500_000));
        let retry_b = packet(&mut sender, pto + 250_000);
        let retry = seg_of(&sender, &retry_b);
        assert_eq!((retry.header.sequence, retry.payload.len(), sender.rtt.srtt(), sender.rtt.variance()), (1001, 1000, Some(100_000), 37_500));
    }
}

fn tlp_baseline_pair(iss: u32) -> (Connection, Connection) {
    tlp_pair_with_peer_delay(iss, 0)
}

fn tlp_pair_with_peer_delay(iss: u32, peer_max_ack_delay_us: u64) -> (Connection, Connection) {
    let cfg = ConnectionConfig {
        sack: true,
        rack: true,
        prr: true,
        tlp: true,
        // This helper fixes the RFC8985 baseline for recovery/ECT/PRR
        // equation traces. Default-margin behavior has independent real
        // wire tests in pto_margin, plus socket/packetdrill regressions.
        tlp_timer_margin_us: 0,
        peer_max_ack_delay_us,
        rto_min_us: 200_000,
        ..config(65_536, 1000)
    };
    let mut a = Connection::active(tuple(), cfg.clone(), iss, 0).unwrap();
    let bytes = packet(&mut a, 0);
    let syn = wire::parse(ip(tuple()), &bytes).unwrap();
    let mut b = Connection::passive(reverse(tuple()), cfg, 900, 0, &syn).unwrap();
    deliver(&mut b, &mut a, 100_000);
    deliver(&mut a, &mut b, 100_000);
    assert_eq!(a.rto(), 300_000);
    assert!(a.tlp_fresh_rtt);
    (a, b)
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-9.3
//= type=test
//= reason=Partial/repeated SACK does not mint retransmission credit after initial entry output.
//# A segment marked
//# as lost by RACK-TLP MUST NOT be retransmitted until congestion
//# control deems this appropriate.
fn tlp_partial_sack_then_full_tail_delivery_cannot_inflate_prr_credit() {
    for iss in [0, u32::MAX - 1999] {
        let (mut a, _) = tlp_baseline_pair(iss);
        let base = a.send_base;
        a.write(&[0x55; 4000]).unwrap();
        tx_n(&mut a, 100_000, 4);
        rack_sack(&mut a, 200_000, 0, &[(3500, 4000)]);
        assert!(a.prr.is_none());
        a.timeout(300_000).unwrap();
        let b1 = packet(&mut a, 300_000);
        let p = seg_a(&b1);
        assert_eq!((p.header.sequence, p.payload.len()), (base.wrapping_add(3000).0, 1000));
        rack_sack(&mut a, 400_000, 0, &[(3000, 4000)]);
        assert!(a.sack_recovery.is_some() && (a.prr.unwrap().counters().1, a.prr.unwrap().credit()) == (1, 1));
        let b2 = packet(&mut a, 400_000);
        let r = seg_a(&b2);
        assert_eq!((r.header.sequence, r.payload.len(), a.prr.unwrap().credit()), (base.0, 1000, 0));
        rack_sack(&mut a, 400_001, 0, &[(0, 500), (3000, 4000)]);
        assert_eq!((a.prr.unwrap().counters().1, a.prr.unwrap().counters().2, a.prr.unwrap().credit()), (1, 1, 0));
        no_tx(&mut a, 400_001);
        rack_sack(&mut a, 400_002, 0, &[(0, 500), (3000, 4000)]);
        assert_eq!(a.prr.unwrap().counters(), (4, 1, 1));
        no_tx(&mut a, 400_002);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.4.2
//= type=test
//= reason=Asserts TLP reduction and recovery of later original loss without a second same-flight reduction.
//# The sender then
//# SHOULD invoke a congestion control response equivalent to a fast
//# recovery.
//= https://www.rfc-editor.org/rfc/rfc8985#section-9.3
//= type=test
//= reason=Later original loss in the already-reduced TLP flight starts recovery without a second reduction.
//# If multiple original transmissions or retransmissions were lost in a
//# window, the congestion control specified in [RFC5681] only reacts
//# once per window.
fn tlp_repaired_loss_epoch_never_bars_recovery_of_later_original_loss() {
    for iss in [0, u32::MAX - 4999] {
        let cfg = ConnectionConfig { sack: true, rack: true, prr: true, tlp: true, peer_max_ack_delay_us: 0, rto_min_us: 200_000, initial_window: InitialWindow::Iw10, ..config(65_536, 1000) };
        let (mut a, _) = pair_cfg(cfg.clone(), cfg, iss, 0, 100_000);
        let base = a.send_base;
        a.write(&[0x55; 4000]).unwrap();
        tx_n(&mut a, 100_000, 4);
        let pto = a.tlp_deadline.unwrap();
        assert_eq!(pto, 302_000);
        a.timeout(pto).unwrap();
        packet(&mut a, pto);
        a.write(&[0x66; 6000]).unwrap();
        tx_n(&mut a, pto + 1, 6);
        assert_eq!(a.snd_nxt, base.wrapping_add(10_000));
        rack_sack(&mut a, pto + 100_001, 5000, &[]);
        assert!(a.tlp_end.is_none() && !a.congestion.in_recovery() && a.sack_recovery.is_none());
        assert_eq!((a.congestion.cwnd(), a.congestion.ssthresh()), (5000, 5000));
        rack_sack(&mut a, pto + 200_001, 5000, &[(6000, 10_000)]);
        assert!(a.sack_recovery.is_some() && (a.rack.counts().lost, a.congestion.ssthresh()) == (1, 5000));
        let b1 = packet(&mut a, pto + 200_001);
        let p = seg_a(&b1);
        assert_eq!((p.header.sequence, p.payload), (base.wrapping_add(5000).0, &[0x66; 1000][..]));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
//= type=test
//= reason=Immediate SACK of partly retransmitted original cannot replenish freshness.
//# Second, the sender has obtained an RTT measurement since the last
//# loss probe transmission or the start of the connection, whichever
//# was later.
fn tlp_options_clipped_suffix_full_sack_cannot_grant_fresh_rtt() {
    for iss in [0, u32::MAX - 1999] {
        let (mut a, _) = tlp_baseline_pair(iss);
        a.send_ip_payload_limit = 1020;
        let base = a.send_base;
        a.write(&[0x55; 4000]).unwrap();
        tx_n(&mut a, 100_000, 4);
        let next = a.receive.next();
        inject_sack(&mut a, 200_000, next.wrapping_add(1000), base, ACK, 65_535, &[0x66; 100], &[]);
        assert_eq!(a.tlp_deadline, Some(300_000));
        a.timeout(300_000).unwrap();
        let b1 = packet(&mut a, 300_000);
        let p = seg_a(&b1);
        assert_eq!((p.header.sequence, p.payload.len(), p.options.sack_blocks[0].is_some(), a.tlp_fresh_rtt, a.sample.is_none()), (base.wrapping_add(3012).0, 988, true, false, true));
        rack_sack(&mut a, 300_001, 0, &[(3000, 4000)]);
        assert!(a.rack.ack_sample.is_none() && !a.tlp_fresh_rtt && a.sack_recovery.is_none());
        assert_eq!((a.rtt.srtt(), a.rack.deadline, a.tlp_deadline), (Some(100_000), None, None));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
//= type=test
//= reason=Checks tail retransmission, output retry state, RTO fallback and no repeated probe.
//# If such an unsent segment is not available, then the sender SHOULD
//# retransmit the highest-sequence segment sent so far and set
//# TLP.is_retrans to true.
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
//= type=test
//= reason=Output-too-small does not change RACK retransmitted counts or probe state; successful output does.
//# The sender MUST follow the RACK transmission procedures in the "Upon
//# Transmitting a Data Segment" section upon sending either a
//# retransmission or a new data loss probe.
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.1
//= type=test
//= reason=RTO after pending/committed probe clears episode and preserves last-resort recovery.
//# Reset TLP.is_retrans and TLP.end_seq when initiating a connection,
//# fast recovery, or RTO recovery.
fn tlp_four_packets_partial_byte_sack_output_retry_and_rto_sequence() {
    for iss in [0, u32::MAX - 1999] {
        let (mut a, _) = tlp_baseline_pair(iss);
        let base = a.send_base;
        a.write(&[0x55; 4000]).unwrap();
        for i in 0..4 {
            let b1 = packet(&mut a, 100_000);
            let p = seg_a(&b1);
            assert_eq!((p.header.sequence, p.payload), (base.wrapping_add(i * 1000).0, &[0x55; 1000][..]));
        }
        assert_eq!(a.tlp_deadline, Some(300_000));
        rack_sack(&mut a, 200_000, 0, &[(3999, 4000)]);
        assert!(a.sack_recovery.is_none() && (a.rack.counts().sacked, a.rack.deadline, a.tlp_deadline) == (0, None, Some(300_000)));
        a.timeout(300_000).unwrap();
        let before = (a.snd_nxt, a.sample, a.tlp_end, a.tlp_flight, a.tlp_fresh_rtt, a.rto_deadline, a.congestion.cwnd(), a.rack.counts().retransmitted);
        small_tx(&mut a, 300_000, 19);
        assert!(a.tlp_pending && before == (a.snd_nxt, a.sample, a.tlp_end, a.tlp_flight, a.tlp_fresh_rtt, a.rto_deadline, a.congestion.cwnd(), a.rack.counts().retransmitted));
        let b1 = packet(&mut a, 300_000);
        let p = seg_a(&b1);
        assert_eq!((p.header.sequence, p.payload), (base.wrapping_add(3000).0, &[0x55; 1000][..]));
        assert_eq!((a.rto_deadline, a.congestion.cwnd(), a.tlp_deadline, a.tlp_fresh_rtt, a.rack.counts().retransmitted, a.limited_sent, a.limited_pending), (Some(600_000), 4000, None, false, 1, 0, false));
        no_tx(&mut a, 300_001);
        rack_sack(&mut a, 400_000, 0, &[(3999, 4000)]);
        assert_eq!(a.tlp_deadline, None);
        a.timeout(599_999).unwrap();
        no_tx(&mut a, 599_999);
        a.timeout(600_000).unwrap();
        assert_eq!((a.tlp_end, a.congestion.cwnd(), a.rto()), (None, 1000, 600_000));
        let b2 = packet(&mut a, 600_000);
        assert_eq!((seg_a(&b2).header.sequence, seg_a(&b2).payload.len()), (base.0, 1000));
        rack_sack(&mut a, 1_100_000, 1000, &[(3999, 4000)]);
        for offset in [1000, 2000] {
            let b3 = packet(&mut a, 1_100_000);
            assert_eq!((seg_a(&b3).header.sequence, seg_a(&b3).payload.len()), (base.wrapping_add(offset).0, 1000));
        }
        rack_sack(&mut a, 1_200_000, 3000, &[(3999, 4000)]);
        let b4 = packet(&mut a, 1_200_000);
        assert_eq!((seg_a(&b4).header.sequence, seg_a(&b4).payload), (base.wrapping_add(3000).0, &[0x55; 1000][..]));
        rack_sack(&mut a, 1_300_000, 4000, &[]);
        assert_eq!((a.flight(), a.rto_deadline, a.tlp_deadline), (0, None, None));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
//= type=test
//= reason=At full cwnd one new segment probe increases flight by one MSS and a second output is blocked.
//# When the PTO timer expires, the sender MUST check whether both of the
//# following conditions are met before sending a loss probe:
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
//= type=test
//= reason=Asserts new-data choice, one MSS cwnd overcommit, flight charge and no loss response for its ACK.
//# If both conditions are met, then the sender SHOULD transmit a
//# previously unsent data segment, if one exists and the receive window
//# allows, and increment the FlightSize accordingly.
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
//= type=test
//= reason=Blocks a second output while probe is outstanding despite additional unsent data.
//# First, there is no other previous loss probe still in flight.
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.4.2
//= type=test
//= reason=New-data probe ACK clears episode without threshold reduction.
//# TLP_process_ack(ACK):
//# If TLP.end_seq is not None AND ACK's ack. number >= TLP.end_seq:
//# If not TLP.is_retrans:
//# TLP.end_seq = None    /* TLP of new data delivered */
//# Else if ACK has a DSACK option matching TLP.end_seq:
//# TLP.end_seq = None    /* Case 1, above */
//# Else If ACK's ack. number > TLP.end_seq:
//# TLP.end_seq = None    /* Repaired the single loss */
//# (Invoke congestion control to react to
//# the loss event the probe has repaired)
//# Else If ACK is a DupAck without any SACK option:
//# TLP.end_seq = None     /* Case 2, above */
//= https://www.rfc-editor.org/rfc/rfc8985#section-9.3
//= type=test
//= reason=Checks full-window overcommit, flight=5000 for cwnd=4000, no second output and cumulative ACK exit.
//# The only exception -- the only way in which RACK-TLP modulates the
//# congestion control algorithm -- is that one outstanding loss probe
//# can be sent even if the congestion window is fully used.  However,
//# this temporary overcommit is accounted for and credited in the in-
//# flight data tracked for congestion control, so that congestion
//# control will erase the overcommit upon the next ACK.
fn tlp_prefers_new_data_beyond_cwnd_and_ack_is_not_loss() {
    for iss in [0, u32::MAX - 1999] {
        let (mut a, _) = tlp_baseline_pair(iss);
        let base = a.send_base;
        a.write(&[0x55; 6000]).unwrap();
        tx_n(&mut a, 100_000, 4);
        no_tx(&mut a, 100_000);
        a.timeout(300_000).unwrap();
        let b1 = packet(&mut a, 300_000);
        let p = seg_a(&b1);
        assert_eq!((a.last_output_ecn(), p.header.sequence, p.payload.len(), p.header.flags & CWR, a.flight()), (2, base.wrapping_add(4000).0, 1000, 0, 5000));
        assert_eq!((a.tlp_end, a.rto_deadline), (Some((base.wrapping_add(4000), base.wrapping_add(5000), false)), Some(600_000)));
        no_tx(&mut a, 300_001);
        let threshold = a.congestion.ssthresh();
        rack_sack(&mut a, 400_000, 5000, &[]);
        assert!(a.tlp_end.is_none() && a.congestion.ssthresh() == threshold && !a.congestion.in_recovery());
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
//= type=test
//= reason=No fresh RTT after retransmitted probe, no second PTO; a new sampled flight permits another.
//# When the PTO timer expires, the sender MUST check whether both of the
//# following conditions are met before sending a loss probe:
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.4.2
//= type=test
//= reason=Checks equality, matching and unrelated DSACK, bare DupACK, later ACK loss reduction and fresh-sample gate.
//# If the TLP
//# sender does not receive such an indication, then it MUST assume that
//# the original data segment, the TLP retransmission, or a corresponding
//# ACK was lost for congestion control purposes.
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
//= type=test
//= reason=Retransmitted probe does not yield a new ordinary RTT sample; new unambiguous data ACK restores freshness.
//# Second, the sender has obtained an RTT measurement since the last
//# loss probe transmission or the start of the connection, whichever
//# was later.
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.4.2
//= type=test
//= reason=Checks retransmission equality, DSACK match/unrelated, DupACK and beyond-end loss.
//# TLP_process_ack(ACK):
//# If TLP.end_seq is not None AND ACK's ack. number >= TLP.end_seq:
//# If not TLP.is_retrans:
//# TLP.end_seq = None    /* TLP of new data delivered */
//# Else if ACK has a DSACK option matching TLP.end_seq:
//# TLP.end_seq = None    /* Case 1, above */
//# Else If ACK's ack. number > TLP.end_seq:
//# TLP.end_seq = None    /* Repaired the single loss */
//# (Invoke congestion control to react to
//# the loss event the probe has repaired)
//# Else If ACK is a DupAck without any SACK option:
//# TLP.end_seq = None     /* Case 2, above */
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=First-fresh CWR tests cover RTO, Reno/NewReno fast retransmit, SACK and RACK/PRR reductions; TLP repaired-loss trace asserts CWR only after actual reduction. ECN and idle tests plus shared successful fresh-data commit cover other causes and failed encoding.
//# When an ECN-Capable TCP sender reduces its congestion window for any reason (because of a retransmit timeout, a Fast Retransmit, or in response to an ECN Notification), the TCP sender sets the CWR flag in the TCP header of the first new data packet sent after the window reduction.
fn tlp_retransmit_ack_equality_dsack_dupack_and_single_loss_response() {
    for iss in [0, u32::MAX - 1999] {
        for case in 0..4 {
            let (mut a, _) = tlp_baseline_pair(iss);
            a.write(&[0x55; 4000]).unwrap();
            tx_n(&mut a, 100_000, 4);
            a.timeout(300_000).unwrap();
            let probe = packet(&mut a, 300_000);
            assert_eq!((a.last_output_ecn(), seg_a(&probe).header.flags & CWR), (0, 0));
            let threshold = a.congestion.ssthresh();
            rack_sack(&mut a, 400_000, 4000, match case { 1 => &[(3000, 4000)][..], 3 => &[(2000, 3000)][..], _ => &[] });
            assert_eq!((a.congestion.ssthresh(), a.tlp_end.is_none(), a.tlp_fresh_rtt), (threshold, case == 1, false));
            if case == 2 { rack_sack(&mut a, 400_001, 4000, &[]); assert_eq!(a.tlp_end, None); }
            a.write(&[0x66; 1000]).unwrap();
            packet(&mut a, 400_002);
            assert_eq!(a.loss_timer.unwrap().0, LossTimer::Pto);
            rack_sack(&mut a, 500_002, 5000, &[]);
            assert_eq!((a.tlp_end, a.congestion.ssthresh(), a.congestion.in_recovery(), a.tlp_fresh_rtt, a.tlp_deadline), (None, if case == 0 || case == 3 { 2000 } else { threshold }, false, true, None));
            a.write(&[0x77; 1000]).unwrap();
            let fresh = packet(&mut a, 500_003);
            assert_eq!((a.last_output_ecn(), seg_a(&fresh).header.flags & CWR != 0, a.ecn_cwr_pending, a.tlp_deadline.is_some()), (2, case == 0 || case == 3, false, true));
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-1
//= type=test
//= reason=Opt-in packet-level feedback enters RACK recovery and retransmits earlier losses.
//# This document presents RACK-TLP, a TCP loss detection algorithm that
//# improves upon the widely implemented duplicate acknowledgment
//# (DupAck) counting approach described in [RFC5681] and [RFC6675]; it
//# is RECOMMENDED as an alternative to that earlier approach.
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.1
//= type=test
//= reason=Feedback-triggered fast recovery clears probe episode.
//# Reset TLP.is_retrans and TLP.end_seq when initiating a connection,
//# fast recovery, or RTO recovery.
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.4.1
//= type=test
//= reason=Actual packet delivery of tail probe solicits SACK and causes earlier losses, threshold reduction and retransmission.
//# More specifically, RACK_detect_loss() (Step 5) would mark those
//# earlier segments as lost.  Then the sender would trigger a fast
//# recovery to recover those losses.
fn tlp_packet_feedback_detects_earlier_losses_and_enters_rack_recovery() {
    for iss in [0, u32::MAX - 1999] {
        let (mut a, mut b) = tlp_baseline_pair(iss);
        let base = a.send_base;
        a.write(&[0x55; 4000]).unwrap();
        tx_n(&mut a, 100_000, 4);
        a.timeout(300_000).unwrap();
        let probe = deliver(&mut a, &mut b, 300_000);
        assert_eq!(seg_a(&probe).header.sequence, base.wrapping_add(3000).0);
        let ack = deliver(&mut b, &mut a, 400_000);
        let fb = seg_b(&ack);
        assert_eq!((fb.header.acknowledgment, fb.options.sack_blocks[0]), (base.0, Some((base.wrapping_add(3000).0, base.wrapping_add(4000).0))));
        assert!(a.sack_recovery.is_some() && (a.tlp_end, a.tlp_deadline, a.congestion.ssthresh(), a.rack.counts().lost) == (None, None, 2000, 3));
        let b1 = packet(&mut a, 400_000);
        let p = seg_a(&b1);
        assert_eq!((p.header.sequence, p.payload), (base.0, &[0x55; 1000][..]));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.2
//= type=test
//= reason=Checks advancing ACK reschedule and cancellation for full SACK, zero window and invalid ledger.
//# The sender SHOULD start or
//# restart a loss probe PTO timer after transmitting new data (that was
//# not itself a loss probe) or upon receiving an ACK that cumulatively
//# acknowledges new data unless it is already in fast recovery, RTO
//# recovery, or segments have been SACKed (i.e., RACK.segs_sacked is not
//# zero).
fn tlp_zero_window_complete_sack_and_recovery_cancel_probe() {
    for mode in 0..4 {
        let (mut a, _) = tlp_baseline_pair(0);
        a.write(&[0x55; 4000]).unwrap();
        tx_n(&mut a, 100_000, 4);
        a.timeout(300_000).unwrap();
        assert!(a.tlp_pending);
        match mode {
            0 => { inject_sack(&mut a, 300_001, Seq(901), Seq(1), ACK, 0, &[], &[]); assert!(a.persist_deadline.is_none() && a.loss_timer.unwrap().0 == LossTimer::Rto); }
            1 => { rack_sack(&mut a, 300_001, 0, &[(3000, 4000)]); assert_eq!((a.rack.counts().sacked, a.rack.deadline), (1, Some(325_001))); }
            2 => { rack_sack(&mut a, 300_001, 1000, &[]); assert_eq!(a.tlp_deadline, Some(525_001)); }
            _ => { a.rack.abandon(a.data_high()); a.arm_work(); }
        }
        assert!(!a.tlp_pending && a.tlp_end.is_none());
        if mode != 2 { assert_eq!(a.tlp_deadline, None); }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6298#section-2
//= type=test
//= reason=Active lost SYN with negotiated SACK/RACK/TLP and configured 200ms floor.
//# (2.1) Until a round-trip time (RTT) measurement has been made for a segment sent
//# between the sender and receiver, the sender SHOULD set RTO <- 1 second, though the
//# "backing off" on repeated retransmission discussed in (5.5) still applies.
//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//= reason=Partial evidence only; TODO remains. Active lost SYN with negotiated SACK/RACK/TLP and configured 200ms floor.
//# (5.7) If the timer expires awaiting the ACK of a SYN segment and the TCP
//# implementation is using an RTO less than 3 seconds, the RTO MUST be re-initialized to
//# 3 seconds when data transmission begins (i.e., after the three-way handshake
//# completes).
//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//= reason=Partial evidence only; TODO remains. Active lost SYN with negotiated SACK/RACK/TLP and configured 200ms floor.
//# (5.1) Every time a packet containing data is sent (including a retransmission), if the
//# timer is not running, start it running so that it will expire after RTO seconds (for
//# the current value of RTO).
//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//= reason=Active lost SYN with negotiated SACK/RACK/TLP and configured 200ms floor.
//# Note that after retransmitting, once a new RTT measurement is obtained (which can only
//# happen when new data has been sent and acknowledged), the computations outlined in
//# Section 2 are performed, including the computation of RTO, which may result in
//# "collapsing" RTO back down after it has been subject to exponential back off (rule
//# 5.5).
fn tlp_small_rto_floor_preserves_initial_and_syn_timeout_guard() {
    let cfg = ConnectionConfig { sack: true, rack: true, tlp: true, peer_max_ack_delay_us: 0, rto_min_us: 200_000, ..config(65_536, 1000) };
    let mut a = Connection::active(tuple(), cfg.clone(), 0, 0).unwrap();
    assert_eq!(a.rto(), 1_000_000);
    packet(&mut a, 0);
    a.timeout(1_000_000).unwrap();
    let syn_b = packet(&mut a, 1_000_000);
    assert!(!a.syn_delivered && (a.rto(), a.rto_deadline) == (2_000_000, Some(3_000_000)));
    let mut b = Connection::passive(reverse(tuple()), cfg, 900, 1_000_000, &seg_a(&syn_b)).unwrap();
    deliver(&mut b, &mut a, 1_100_000);
    deliver(&mut a, &mut b, 1_100_000);
    assert_eq!((a.state(), a.rto(), a.tlp_fresh_rtt), (State::Established, 3_000_000, false));
    a.write(&[0x55; 1000]).unwrap();
    deliver(&mut a, &mut b, 1_100_000);
    assert_eq!((a.rto_deadline, a.tlp_deadline), (Some(4_100_000), Some(2_100_000)));
    b.timeout(1_300_000).unwrap();
    deliver(&mut b, &mut a, 1_300_000);
    assert_eq!((a.syn_timed_out, a.tlp_fresh_rtt, a.rto()), (false, true, 600_000));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
//= type=test
//= reason=Failed output preserves sample/probe state and subsequent RTO emits the first outstanding packet.
//# After attempting to send a loss probe, regardless of whether a loss
//# probe was sent, the sender MUST re-arm the RTO timer, not the PTO
//# timer, if the FlightSize is not zero.
fn tlp_failed_output_falls_back_to_rto_without_consuming_a_probe() {
    let (mut a, _) = tlp_baseline_pair(0);
    a.write(&[0x55; 5000]).unwrap();
    tx_n(&mut a, 100_000, 4);
    a.timeout(300_000).unwrap();
    small_tx(&mut a, 300_000, 19);
    assert_eq!((a.snd_nxt, a.flight(), a.tlp_end, a.tlp_flight, a.tlp_pending, a.tlp_fresh_rtt), (Seq(4001), 4000, None, None, true, true));
    a.timeout(600_000).unwrap();
    assert_eq!((a.tlp_pending, a.tlp_end, a.rack.counts().retransmitted, a.rto()), (false, None, 0, 600_000));
    let b1 = packet(&mut a, 600_000);
    let p = seg_a(&b1);
    assert_eq!((p.header.sequence, p.payload, a.tlp_deadline), (1, &[0x55; 1000][..], None));
}

#[test]
fn tlp_fin_tail_wire_retry_ack_and_backoff() {
    for iss in [0, u32::MAX - 500] {
        for mode in 0..4 {
            for acknowledge in [false, true] {
                let (mut a, _) = tlp_baseline_pair(iss);
                let (base, payload) = (a.send_base, match mode { 0 => 0, 2 => 4000, _ => 500 });
                if payload != 0 { a.write(&vec![0x55; payload]).unwrap(); }
                if mode == 2 { tx_n(&mut a, 100_000, 4); }
                a.shutdown().unwrap();
                let b0 = packet(&mut a, 100_000);
                let orig = seg_a(&b0);
                assert!(orig.header.flags & FIN != 0 && orig.payload.len() == if mode == 1 || mode == 3 { 500 } else { 0 });
                let fin = base.wrapping_add(payload as u32);
                if mode == 3 { rack_sack(&mut a, 110_000, 500, &[]); }
                let (pto, rto, cwnd, nxt, acked) = (a.tlp_deadline.unwrap(), a.rto(), a.congestion.cwnd(), a.snd_nxt, a.acknowledged);
                assert_eq!(a.loss_timer, Some((LossTimer::Pto, pto)));
                a.timeout(pto - 1).unwrap();
                no_tx(&mut a, pto - 1);
                a.timeout(pto).unwrap();
                let before = (a.now, a.sample, a.tlp_end, a.tlp_flight, a.tlp_fresh_rtt, a.rto_deadline, a.fin_sent_at, a.rack.counts().retransmitted);
                small_tx(&mut a, pto, 19);
                assert!(a.tlp_pending && before == (a.now, a.sample, a.tlp_end, a.tlp_flight, a.tlp_fresh_rtt, a.rto_deadline, a.fin_sent_at, a.rack.counts().retransmitted));
                let b1 = packet(&mut a, pto);
                let probe = seg_a(&b1);
                assert_eq!((probe.header.sequence, probe.payload.len(), probe.header.flags & FIN != 0), (if mode == 1 { base.0 } else { fin.0 }, if mode == 1 { 500 } else { 0 }, true));
                assert_eq!((a.snd_nxt, a.acknowledged, a.rack.counts().retransmitted, a.tlp_end, a.tlp_fresh_rtt, a.sample.is_none(), a.congestion.cwnd(), a.rto(), a.loss_timer), (nxt, acked, u32::from(mode == 1), Some((Seq(probe.header.sequence), nxt, true)), false, true, cwnd, rto, Some((LossTimer::Rto, pto + rto))));
                no_tx(&mut a, pto + 1);
                if acknowledge {
                    rack_sack(&mut a, pto + 10_000, payload as u32 + 1, &[]);
                    assert_eq!((a.state, a.acknowledged, a.flight(), a.loss_timer, a.tlp_fresh_rtt), (State::FinWait2, payload as u64, 0, None, mode == 2));
                    if mode == 0 || mode == 3 { assert_eq!(a.congestion.cwnd(), cwnd); }
                    assert!(!a.tlp_ack(nxt, false, true, &[Some((probe.header.sequence, nxt.0)), None, None, None], true));
                    assert_eq!((a.tlp_end, a.acknowledged), (None, payload as u64));
                } else {
                    a.timeout(pto + rto - 1).unwrap();
                    assert!(!a.retx_pending);
                    a.timeout(pto + rto).unwrap();
                    assert!(a.retx_pending && (a.rto(), a.tlp_end) == (rto * 2, None));
                    let b2 = packet(&mut a, pto + rto);
                    let retry = seg_a(&b2);
                    assert_eq!((retry.header.sequence, a.rto_deadline), (a.snd_una.0, Some(pto + rto * 3)));
                    if mode != 2 { assert_ne!(retry.header.flags & FIN, 0); }
                }
            }
        }
    }
}

#[test]
fn tlp_fin_failed_probe_restores_rto_and_charges_timestamp_sequence_space() {
    let (mut a, _) = tlp_baseline_pair(u32::MAX);
    (a.timestamps, a.config.timestamp_bytes_per_tick) = (true, 1);
    a.shutdown().unwrap();
    packet(&mut a, 100_000);
    assert_eq!(a.timestamp_bytes, 1);
    let pto = a.tlp_deadline.unwrap();
    a.timeout(pto).unwrap();
    a.timestamp_tick = a.config.timestamp_granularity.tick_in(pto, a.config.timebase);
    a.timestamp_bytes = 1;
    let before = (a.now, a.fin_sent_at, a.tlp_fresh_rtt, a.snd_nxt, a.rto_deadline);
    assert_eq!(a.transmit(pto, &mut [0; 1500]), Err(Error::TimestampBudgetExceeded));
    assert_eq!((a.now, a.fin_sent_at, a.tlp_fresh_rtt, a.snd_nxt, a.rto_deadline), before);
    assert!(a.tlp_pending && a.tlp_end.is_none());
    let rto = a.rto_deadline.unwrap();
    a.timeout(rto).unwrap();
    assert!(a.retx_pending && !a.tlp_pending && a.rto() == 600_000);
    let b1 = packet(&mut a, rto);
    let s = seg_a(&b1);
    assert!(s.header.sequence == 0 && s.header.flags & FIN != 0 && s.payload.is_empty());
    assert_eq!((a.timestamp_bytes, a.rack.counts().retransmitted), (1, 0));
}

#[test]
fn tlp_fin_gates_and_application_timeout_origin() {
    for gate in ["freshness", "zero-window", "fin-outside-window"] {
        let (mut a, _) = tlp_baseline_pair(0);
        if gate == "fin-outside-window" { a.write(&[0x55; 4000]).unwrap(); tx_n(&mut a, 100_000, 4); }
        a.shutdown().unwrap();
        packet(&mut a, 100_000);
        let pto = a.tlp_deadline.unwrap();
        match gate {
            "freshness" => a.tlp_fresh_rtt = false,
            "zero-window" => { let una = a.snd_una; ack_a(&mut a, 100_001, una, 0); assert_eq!(a.tlp_deadline, None); }
            _ => a.snd_wnd = 4000,
        }
        a.timeout(pto).unwrap();
        no_tx(&mut a, pto);
        assert!(a.tlp_end.is_none() && (a.tlp_fresh_rtt || gate == "freshness"));
    }
    let (mut a, _) = tlp_pair_with_peer_delay(0, 200_000);
    a.timeout(2_100_000).unwrap();
    a.set_application_timeout(Some(3_000_000)).unwrap();
    a.shutdown().unwrap();
    packet(&mut a, 2_100_000);
    assert_eq!(a.application_deadline(), Some(5_100_000));
    for retry in [2_400_000, 2_700_000, 3_300_000] {
        a.timeout(retry).unwrap();
        let b1 = packet(&mut a, retry);
        assert!(seg_a(&b1).header.flags & FIN != 0 && a.application_deadline() == Some(5_100_000));
    }
    a.timeout(5_099_999).unwrap();
    assert_ne!(a.state, State::Closed);
    a.timeout(5_100_000).unwrap();
    assert_eq!(a.reason, Some(CloseReason::TimedOut));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.2
//= type=test
//= reason=Asserts capped tie, no RTO backoff and successful probe RTO rearm, not the unestimated RTT branch.
//# Summarizing these considerations in pseudocode form, a sender SHOULD
//# use the following logic to select the duration of a PTO:
//= https://www.rfc-editor.org/rfc/rfc8985#section-4
//= type=test
//= reason=Asserts default-off TLP and rejects all TLP/RACK/SACK invalid combinations.
//# TLP requires RACK.
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.2
//= type=test
//= reason=Directly asserts cap tie and RTO rearm after successful probe.
//# TLP_calc_PTO():
//# If SRTT is available:
//# PTO = 2 * SRTT
//# If FlightSize is one segment:
//# PTO += TLP.max_ack_delay
//# Else:
//# PTO = 1 sec
//#
//# If Now() + PTO > TCP_RTO_expiration():
//# PTO = TCP_RTO_expiration() - Now()
fn tlp_opt_in_rto_floor_validation_fresh_rtt_and_capped_pto() {
    assert!(!ConnectionConfig::default().tlp && ConnectionConfig::default().rto_min_us == 1_000_000);
    for (sack, rack) in [(false, false), (true, false), (false, true)] {
        assert!(matches!(Connection::active(tuple(), ConnectionConfig { tlp: true, peer_max_ack_delay_us: 0, sack, rack, ..config(4096, 1000) }, 0, 0), Err(Error::InvalidArgument)));
    }
    for floor in [0, 60_000_001, u64::MAX] {
        assert!(matches!(Connection::active(tuple(), ConnectionConfig { rto_min_us: floor, ..config(4096, 1000) }, 0, 0), Err(Error::InvalidArgument)));
    }
    let (mut a, _) = tlp_baseline_pair(0);
    a.tlp_fresh_rtt = false;
    a.write(&[0x55; 1000]).unwrap();
    packet(&mut a, 100_000);
    assert_eq!(a.tlp_deadline, Some(300_000));
    (a.tlp_fresh_rtt, a.rto_deadline) = (true, Some(150_000));
    a.schedule_tlp();
    assert_eq!(a.tlp_deadline, Some(150_000));
    a.timeout(150_000).unwrap();
    assert!(a.tlp_pending && !a.retx_pending && a.rto() == 300_000);
    packet(&mut a, 150_000);
    assert_eq!((a.rto_deadline, a.congestion.cwnd()), (Some(450_000), 4000));
}

#[test]
fn prr_active_delivery_matches_signed_scoreboard_delta() {
    for iss in [0, u32::MAX - 4999] {
        let mut a = rack_flight(iss);
        rack_sack(&mut a, 200_000, 0, &[(7000, 8000)]);
        a.timeout(225_000).unwrap();
        assert!(a.prr.is_some());
        for (ack, blocks, expected, packets) in [
            (0, vec![(7500, 8500), (8000, 9000)], 1000, 1), (0, vec![], 0, 0), (0, vec![(7000, 9000)], 0, 0),
            (1000, vec![(7000, 9000)], 1000, 1), (8000, vec![(8000, 9000)], 6000, 6), (9000, vec![], 0, 0), (9000, vec![(9500, 9750)], 250, 0),
        ] {
            let una = a.snd_una;
            let (sackd, delivered) = (a.flight() - a.scoreboard.unsacked_bytes(una, a.data_high()), a.prr.unwrap().counters().1);
            rack_sack(&mut a, 226_000, ack, &blocks);
            let new_sackd = a.flight() - a.scoreboard.unsacked_bytes(a.snd_una, a.data_high());
            let signed = i64::from(a.snd_una.distance_from(una)) + i64::from(new_sackd) - i64::from(sackd);
            assert_eq!((signed, a.prr.unwrap().counters().1 - delivered), (expected, packets));
            assert!(a.rack.valid() && a.sack_recovery.is_some());
        }
        a.timeout(a.rto_deadline.unwrap()).unwrap();
        assert!(a.prr.is_none() && a.sack_recovery.is_none());

        let mut a = rack_flight(iss);
        rack_sack(&mut a, 200_000, 0, &[(7000, 8000)]);
        a.timeout(225_000).unwrap();
        assert!(a.prr.is_some());
        for i in 0..=(a.scoreboard.admitted_entries() / 2) as u32 { rack_sack(&mut a, 226_000, 0, &[(i * 2, i * 2 + 1)]); }
        assert!(a.rack.valid() && a.prr.is_none() && a.sack_recovery.is_none() && a.sack_fallback.is_some() && a.scoreboard.ranges().is_empty());
    }
}

#[test]
fn prr_entry_snapshots_flight_after_advancing_ack() {
    for iss in [0, u32::MAX - 4999] {
        let mut a = rack_flight(iss);
        a.config.rack = false;
        let nxt = a.snd_nxt;
        rack_sack(&mut a, 200_000, 1000, &[(4000, 10_000)]);
        assert!(a.sack_recovery.unwrap().entry_pending && (a.snd_nxt, a.snd_una, a.prr.unwrap().counters().0) == (nxt, a.iss.wrapping_add(1001), 10));
        rack_sack(&mut a, 300_000, 10_000, &[]);
        assert!(a.prr.is_none() && !a.start_sack_recovery());
    }
}

// Every ordinary output poll checks cumulative actual packets and pre-poll
// allowance: one packet of up to SMSS per credit.
fn prr_packet(a: &mut Connection, now: u64) -> (u32, usize) {
    let before = a.prr.unwrap();
    assert_eq!(a.transmit(now, &mut [0; 20]), Err(Error::OutputTooSmall));
    assert_eq!(a.prr.unwrap().counters(), before.counters());
    assert_eq!(a.prr.unwrap().credit(), before.credit());
    let bytes = packet(a, now);
    let segment = wire::parse(ip(tuple()), &bytes).unwrap();
    let count = segment.payload.len();
    assert!(count > 0);
    assert!(before.credit() != 0 && count <= a.mss);
    assert!(Seq(segment.header.sequence).distance_from(a.snd_una) + count as u32 <= a.snd_wnd);
    assert_eq!(a.prr.unwrap().counters().2, before.counters().2 + 1);
    assert_eq!(a.prr.unwrap().credit(), before.credit() - 1);
    (segment.header.sequence, count)
}

#[test]
fn prr_short_output_takes_a_whole_packet_of_credit() {
    for iss in [0, u32::MAX - 4999] {
        let mut a = rack_flight(iss);
        a.rack.commit_original_window(a.snd_una, a.snd_una.wrapping_add(1000), false);
        rack_sack(&mut a, 200_000, 0, &[(1000, 7000)]);
        a.timeout(225_000).unwrap();
        assert_eq!(a.prr.unwrap().credit(), 2);
        let una = a.snd_una;
        let w = (250 >> a.peer_scale) as u16; ack_a(&mut a, 225_000, una, w);
        assert_eq!(a.snd_wnd, 250);
        assert_eq!((prr_packet(&mut a, 225_000), a.prr.unwrap().counters().2), ((una.0, 250), 1));
        ack_a(&mut a, 225_000, una, 65_535);
        assert_eq!((prr_packet(&mut a, 225_000), a.prr.unwrap().credit()), ((una.wrapping_add(250).0, 750), 0));
        a.write(&[0x66; 1250]).unwrap();
        rack_sack(&mut a, 226_000, 0, &[(1000, 7500)]);
        assert_eq!(a.prr.unwrap().credit(), 0);
        no_tx(&mut a, 226_000);
        rack_sack(&mut a, 226_000, 0, &[(1000, 8000)]);
        assert_eq!((a.prr_in_flight(), a.prr.unwrap().credit()), (4, 1));
        let nxt = a.snd_nxt;
        assert_eq!((prr_packet(&mut a, 226_000), a.prr.unwrap().credit()), ((nxt.0, 1000), 0));
        rack_sack(&mut a, 226_000, 0, &[(1000, 9000)]);
        assert_eq!(a.prr.unwrap().credit(), 1);
        let w = ((a.flight() + 126) >> a.peer_scale) as u16; ack_a(&mut a, 226_000, una, w);
        assert_eq!(a.snd_wnd - a.flight(), 126);
        assert_eq!((prr_packet(&mut a, 226_000), a.prr.unwrap().credit()), ((nxt.wrapping_add(1000).0, 126), 0));
        let before = a.prr.unwrap().counters();
        no_tx(&mut a, 226_000);
        assert_eq!(a.prr.unwrap().counters(), before);
        rack_sack(&mut a, 226_000, 0, &[(1000, 10_000)]);
        assert_eq!((a.prr.unwrap().credit(), prr_packet(&mut a, 226_000)), (1, (nxt.wrapping_add(1126).0, 124)));
    }
}

#[test]
fn prr_short_tail_delivery_repairs_lost_full_segments_whole() {
    for iss in [0, u32::MAX - 4999] {
        let cfg = ConnectionConfig { sack: true, rack: true, prr: true, nagle: false, initial_window: InitialWindow::Iw10, ..config(65_536, 1000) };
        let (mut a, _) = pair_cfg(cfg.clone(), cfg, iss, 0, 100_000);
        a.write(&[0x55; 9400]).unwrap();
        let base = a.snd_una;
        tx_n(&mut a, 100_000, 10);
        assert_eq!(a.data_flight(), 9400);
        strict_ack(&mut a, 200_000, 0, &[(7000, 9400)]);
        assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit()), ((10, 3, 0), 3));
        let repairs: Vec<_> = crate::connection::test_support::drain_wire(&mut a, 200_000, 1500, 2000).into_iter().filter(|&(_, l, _)| l != 0).map(|(s, l, _)| (Seq(s).distance_from(base), l)).collect();
        assert_eq!((repairs, a.prr.unwrap().counters(), a.rack.lowest_lost(1000)), (vec![(0, 1000), (1000, 1000), (2000, 1000)], (10, 3, 3), Some((base.wrapping_add(3000), base.wrapping_add(4000)))));
    }
}

#[test]
fn prr_target_rounds_byte_target_up_to_whole_packets() {
    let mut a = rack_flight(0);
    strict_ack(&mut a, 200_000, 0, &[(7000, 10_000)]);
    assert_eq!((a.congestion.recovery_target(), a.prr_target()), (5000, 5));
    a.mss = 1500; assert_eq!(a.prr_target(), 4);
    a.mss = 6000; assert_eq!(a.prr_target(), 1);
}

#[test]
fn prr_stall_resume_catches_unstalled_active_epoch() {
    for iss in [0, u32::MAX - 4999] {
        for rwnd_stall in [false, true] {
            let mut results = vec![];
            for stalled in [false, true] {
                let mut a = rack_flight(iss);
                rack_sack(&mut a, 200_000, 0, &[(1000, 7000)]);
                a.timeout(225_000).unwrap();
                prr_packet(&mut a, 225_000);
                let (stalled_window, boundary) = ((a.flight() >> a.peer_scale) as u16, a.sack_recovery.unwrap().recovery_point);
                if !stalled || rwnd_stall { a.write(&[0x66; 3000]).unwrap(); }
                if stalled && rwnd_stall { let una = a.snd_una; ack_a(&mut a, 225_000, una, stalled_window); }
                for right in [8000, 9000] {
                    let (base, seq, una) = (a.iss.wrapping_add(1), a.receive.next(), a.snd_una);
                    inject_sack(&mut a, 226_000, seq, una, ACK, if stalled && rwnd_stall { stalled_window } else { 65_535 }, &[], &[(base.wrapping_add(1000).0, base.wrapping_add(right).0)]);
                    if stalled { no_tx(&mut a, 226_000); assert_eq!(a.prr.unwrap().counters().2, 1); }
                    else { for _ in 0..if right == 8000 { 2 } else { 1 } { assert_eq!(prr_packet(&mut a, 226_000).1, 1000); } }
                }
                if stalled {
                    assert_eq!((a.prr.unwrap().credit(), a.prr.unwrap().counters().1 - a.prr.unwrap().counters().2), (3, 7));
                    if rwnd_stall { let una = a.snd_una; ack_a(&mut a, 226_000, una, 65_535); } else { a.write(&[0x66; 3000]).unwrap(); }
                    for _ in 0..3 { assert_eq!(prr_packet(&mut a, 226_000).1, 1000); }
                }
                assert_eq!((a.sack_recovery.unwrap().recovery_point, a.sack_recovery.unwrap().entry_pending, a.prr.unwrap().credit()), (boundary, false, 0));
                no_tx(&mut a, 226_000);
                results.push((a.prr.unwrap().counters(), a.snd_nxt, a.rack.pipe()));
            }
            assert_eq!(results[0], results[1]);
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//= reason=Checks next_deadline, deferred entry and emitted retransmission after timer expiry.
//# For timely loss detection, it is RECOMMENDED that the
//# sender install a reordering timer.
//= https://www.rfc-editor.org/rfc/rfc8985#section-9.3
//= type=test
//= reason=Exercises RACK timer recovery, unique delivery credit and PRR output gating.
//# The Proportional Rate
//# Reduction (PRR) algorithm [RFC6937] is RECOMMENDED for the specific
//# congestion control actions taken upon the losses detected by RACK-
//# TLP.
//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//= reason=Services deadline and confirms deferred recovery and output selection.
//# When an ACK
//# is received or the RACK reordering timer expires, call
//# RACK_detect_loss_and_arm_timer().
fn rack_shift_timer_loss_and_reordered_sack_counts() {
    for iss in [0, u32::MAX - 4999] {
        for low in [3000, 5000] {
            let mut a = rack_flight(iss);
            rack_sack(&mut a, 200_000, 0, &[(7000, 8000)]);
            assert_eq!((a.rack.deadline, a.next_deadline(), a.transport_info().recovery), (Some(225_000), Some(225_000), false));
            a.timeout(227_000).unwrap();
            let before = a.transport_info();
            assert_eq!((before.recovery, before.lost, before.reordering), (true, 7, 3));
            small_tx(&mut a, 227_000, 20);
            assert_eq!(a.transport_info(), before);
            let b1 = packet(&mut a, 227_000);
            assert_eq!((seg_a(&b1).header.sequence, a.transport_info().lost, a.transport_info().retransmitted), (iss.wrapping_add(1), 7, 1));
            rack_sack(&mut a, 229_000, 0, &[(low, low + 1000), (7000, 8000)]);
            assert_eq!((a.transport_info().lost, a.transport_info().reordering), (6, if low == 3000 { 5 } else { 3 }));
            let b2 = packet(&mut a, 229_000);
            assert_eq!((seg_a(&b2).header.sequence, a.transport_info().retransmitted), (iss.wrapping_add(1001), 2));
            rack_sack(&mut a, 229_000, 0, &[(low, low + 1000), (7000, 8000)]);
            assert_eq!(a.prr.unwrap().credit(), 0);
            rack_sack(&mut a, 231_000, 0, &[(low, low + 2000), (7000, 8000)]);
            assert_eq!(a.transport_info().lost, 5);
            rack_sack(&mut a, 233_000, 0, &[(low, low + 2000), (7000, 9000)]);
            rack_sack(&mut a, 235_000, 0, &[(low, low + 2000), (7000, 10_000)]);
            rack_sack(&mut a, 335_000, 10_000, &[]);
            let i = a.transport_info();
            assert_eq!((i.recovery, i.unacked, i.sacked, i.lost, i.retransmitted), (false, 0, 0, 0, 0));
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//= reason=Same-ACK DSACK growth takes precedence at fast/RTO exit; 16 real DSACK-free RTO exits decay persistence across wrap.
//# Else if exiting Fast or RTO recovery:
//# RACK.reo_wnd_persist -= 1
//# If RACK.reo_wnd_persist <= 0:
//# RACK.reo_wnd_mult = 1
fn rack_dsack_exit_precedence_and_sixteen_rto_exits() {
    for iss in [0, u32::MAX - 4999] {
        for rto_exit in [false, true] {
            let mut a = rack_flight(iss);
            rack_sack(&mut a, 200_000, 0, &[(7000, 8000)]);
            a.timeout(225_000).unwrap();
            packet(&mut a, 225_000);
            let mut now = 325_000;
            if rto_exit {
                now = a.rto_deadline.unwrap();
                a.timeout(now).unwrap();
                packet(&mut a, now);
                assert!(a.sack_post_rto.is_some());
            }
            rack_sack(&mut a, now + 100_000, 10_000, &[(0, 1000)]);
            assert!(a.sack_recovery.is_none() && a.sack_post_rto.is_none() && a.rack.adaptation() == (2, 16));
            now += 100_001;
            for round in 1..=16 {
                a.write(&[0x55; 1000]).unwrap();
                packet(&mut a, now);
                now = a.rto_deadline.unwrap();
                a.timeout(now).unwrap();
                assert!(a.sack_post_rto.is_some());
                packet(&mut a, now);
                now += 100_000;
                rack_sack(&mut a, now, 10_000 + round * 1000, &[]);
                assert!(a.sack_post_rto.is_none() && a.rack.adaptation() == (if round == 16 { 1 } else { 2 }, 16 - round as u8));
                rack_sack(&mut a, now + 1, 10_000 + round * 1000, &[]);
                assert_eq!(a.rack.adaptation().1, 16 - round as u8);
                now += 2;
            }
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//= reason=Original out-of-order delivery establishes reordering before three additional complete segments are newly SACKed by one ACK; recovery waits until the reordering deadline.
//# Otherwise, if some reordering has been observed, then RACK does not
//# trigger fast recovery based on DupThresh.
fn rack_observed_reordering_three_sacks_wait_for_window() {
    for iss in [0, u32::MAX - 4999] {
        let mut a = rack_flight(iss);
        rack_sack(&mut a, 200_000, 0, &[(7000, 8000)]);
        rack_sack(&mut a, 201_000, 0, &[(4000, 5000), (7000, 8000)]);
        assert!(a.transport_info().reordering > 3 && a.transport_info().sacked == 2);
        rack_sack(&mut a, 202_000, 0, &[(4000, 5000), (6000, 10_000)]);
        assert_eq!((a.transport_info().sacked, a.transport_info().lost, a.transport_info().recovery, a.rack.deadline), (5, 0, false, Some(227_000)));
        a.timeout(226_999).unwrap();
        assert!(!a.transport_info().recovery);
        a.timeout(227_000).unwrap();
        assert_eq!((a.transport_info().recovery, a.transport_info().lost), (true, 5));
        let b1 = packet(&mut a, 227_000);
        assert_eq!(seg_a(&b1).header.sequence, iss.wrapping_add(1));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-9.2
//= type=test
//= reason=Packet feedback loses two retransmissions on separate ACKs and selects them again below HighRxt, with PRR both enabled and disabled.
//# Therefore, the algorithm [RFC6675]
//# MUST NOT be used with RACK-TLP; instead, a modified recovery
//# algorithm that carefully addresses such a case is needed.
//= https://www.rfc-editor.org/rfc/rfc8985#section-9.3
//= type=test
//= reason=Without active PRR, reduce once per committed-copy window; active PRR preserves its target. Output failure commits no transmission or credit.
//# In the absence of PRR [RFC6937], when RACK-TLP detects a lost
//# retransmission, the congestion control MUST trigger an additional
//# congestion response per the aforementioned principle in [RFC5681].
//= https://www.rfc-editor.org/rfc/rfc8985#section-9.3
//= type=test
//# If multiple original transmissions or retransmissions were lost in a
//# window, the congestion control specified in [RFC5681] only reacts
//# once per window.
fn rack_lost_retransmissions_select_again_and_reduce_once_per_window() {
    for iss in [0, u32::MAX - 4999] {
        for (configured, prr) in [(false, false), (true, false), (true, true)] {
            let mut a = rack_flight(iss);
            a.config.prr = prr;
            rack_sack(&mut a, 200_000, 0, &[(7000, 8000)]);
            a.timeout(225_000).unwrap();
            for (now, offset) in [(225_000, 0), (226_000, 1000), (227_000, 2000)] {
                if offset != 0 { rack_sack(&mut a, now, 0, &[(7000, 8000 + offset)]); }
                let b1 = packet(&mut a, now);
                assert_eq!(seg_a(&b1).header.sequence, iss.wrapping_add(1 + offset));
            }
            assert_eq!((a.congestion.ssthresh(), a.prr.is_some()), (5000, prr));
            a.config.prr = configured;
            rack_sack(&mut a, 326_000, 0, &[(1000, 2000), (7000, 10_000)]);
            assert_eq!((a.congestion.cwnd(), a.congestion.ssthresh()), if prr { ((a.prr_in_flight() + a.prr.unwrap().credit()) * 1000, 5000) } else { (2500, 2500) });
            let send_credit = a.recovery_credit(a.sack_recovery.unwrap());
            assert_eq!(send_credit, if prr { 1000 } else { 1500 });
            let (before, credit) = (a.transport_info(), a.prr.map(|p| p.credit()));
            small_tx(&mut a, 326_000, 20);
            assert_eq!((a.transport_info(), a.prr.map(|p| p.credit())), (before, credit));
            let b2 = packet(&mut a, 326_000);
            let s2 = seg_a(&b2);
            assert!(s2.payload.len() as u32 <= send_credit && s2.header.sequence == iss.wrapping_add(1));
            rack_sack(&mut a, 426_000, 2000, &[(7000, 10_000)]);
            assert_eq!(a.congestion.ssthresh(), if prr { 5000 } else { 2500 });
            let b3 = packet(&mut a, 426_000);
            assert_eq!(seg_a(&b3).header.sequence, iss.wrapping_add(2001));
            rack_sack(&mut a, 427_000, 2000, &[(7000, 10_000)]);
            assert_eq!(a.congestion.ssthresh(), if prr { 5000 } else { 2500 });
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-9.3
//= type=test
//= reason=Loss of a committed replacement triggers another response only without active PRR; active PRR keeps its target. Covers unchanged cumulative hole/SND.NXT, wrap, timestamp ties and failed encoding.
//# In the absence of PRR [RFC6937], when RACK-TLP detects a lost
//# retransmission, the congestion control MUST trigger an additional
//# congestion response per the aforementioned principle in [RFC5681].
fn rack_replacement_loss_renews_response_without_cumulative_progress() {
    for iss in [0, u32::MAX - 4999] {
        for (configured, prr) in [(false, false), (true, false), (true, true)] {
            for same_timestamp in [false, true] {
                let mut a = rack_flight(iss);
                a.config.prr = prr;
                rack_sack(&mut a, 200_000, 0, &[(7000, 8000)]);
                a.timeout(225_000).unwrap();
                for (now, offset) in [(225_000, 0), (226_000, 1000), (227_000, 2000)] {
                    if offset != 0 { rack_sack(&mut a, now, 0, &[(7000, 8000 + offset)]); }
                    a.snd_wnd = 2;
                    let b1 = packet(&mut a, now);
                    assert_eq!((retries_at(&a, a.iss.wrapping_add(1 + offset)), seg_a(&b1).header.sequence), (1, iss.wrapping_add(1 + offset)));
                }
                assert_eq!(a.prr.is_some(), prr);
                a.config.prr = configured;
                let flight = (a.snd_una, a.snd_nxt);
                rack_sack(&mut a, 326_000, 0, &[(1000, 2000), (7000, 10_000)]);
                assert_eq!(a.congestion.ssthresh(), if prr { 5000 } else { 2500 });
                let (copies, credit) = (alloc::format!("{:?}", a.rack), a.prr.map(|p| p.credit()));
                small_tx(&mut a, 326_000, 20);
                assert_eq!((alloc::format!("{:?}", a.rack), a.prr.map(|p| p.credit())), (copies, credit));
                rack_sack(&mut a, 326_000, 0, &[(1000, 2000), (7000, 10_000)]);
                assert_eq!(a.congestion.ssthresh(), if prr { 5000 } else { 2500 });
                a.snd_wnd = 2;
                let b2 = packet(&mut a, 326_000);
                assert_eq!((retries_at(&a, a.snd_una), seg_a(&b2).header.sequence), (2, iss.wrapping_add(1)));
                let sent = if same_timestamp { 326_000 } else { 327_000 };
                rack_sack(&mut a, sent, 0, &[(1000, 3000), (7000, 10_000)]);
                let b3 = packet(&mut a, sent);
                assert_eq!(seg_a(&b3).header.sequence, iss.wrapping_add(3001));
                rack_sack(&mut a, sent + 100_000, 0, &[(1000, 4000), (7000, 10_000)]);
                assert_eq!(((a.snd_una, a.snd_nxt), (a.congestion.cwnd(), a.congestion.ssthresh())), (flight, if prr { ((a.prr_in_flight() + a.prr.unwrap().credit()) * 1000, 5000) } else { (2000, 2000) }));
                a.snd_wnd = 2;
                let b4 = packet(&mut a, sent + 100_000);
                assert_eq!((retries_at(&a, a.snd_una), seg_a(&b4).header.sequence), (3, iss.wrapping_add(1)));
            }
        }
    }
}

#[test]
fn fresh_burst_push_uses_normal_window_not_limited_credit() {
    for push in [false, true] {
        let mut a = rack_flight(0);
        rack_sack(&mut a, 200_000, 10_000, &[]);
        a.congestion = Congestion::new(1000, RecoveryAlgorithm::NewReno, InitialWindow::Iw10, Seq(u32::MAX));
        a.write_with_push(&[0x55; 15_000], push).unwrap();
        for i in 0..10 {
            if i == 9 { small_tx(&mut a, 200_000, 20); }
            let b1 = packet(&mut a, 200_000);
            assert_eq!(seg_a(&b1).header.flags & PSH != 0, push && i == 9);
        }
        for (now, right) in [(201_000, 12_000), (202_000, 13_000)] {
            rack_sack(&mut a, now, 10_000, &[(11_000, right)]);
            let b1 = packet(&mut a, now);
            assert_eq!(seg_a(&b1).header.flags & PSH, 0);
        }
        rack_sack(&mut a, 203_000, 13_000, &[]);
        for i in 0..2 {
            let b1 = packet(&mut a, 203_000);
            assert_eq!(seg_a(&b1).header.flags & PSH != 0, push && i == 1);
        }
    }
}

#[test]
fn recovery_burst_push_preserves_explicit_control_and_unsent_suffix() {
    for (iss, holes) in [(0, 1), (0, 2), (u32::MAX - 12_000, 1), (u32::MAX - 12_000, 2)] {
        for push in [false, true] {
            for unsent in [false, true] {
                let mut a = rack_flight(iss);
                rack_sack(&mut a, 200_000, 10_000, &[]);
                a.write_with_push(&[0x55; 6000], push).unwrap();
                tx_n(&mut a, 200_000, 6);
                if unsent { a.write_with_push(&[0x66; 1000], push).unwrap(); }
                rack_sack(&mut a, 300_000, 10_000, &[(10_000 + holes * 1000, 16_000)]);
                for i in 0..holes {
                    small_tx(&mut a, 300_000, 20);
                    let b1 = packet(&mut a, 300_000);
                    let s = seg_a(&b1);
                    assert_eq!((s.header.sequence, s.payload.len(), s.header.flags & PSH != 0), (a.iss.wrapping_add(10_001 + i * 1000).0, 1000, push && !unsent && holes > 1 && i + 1 == holes));
                }
                assert_eq!(a.send.pushed(5999, 1), push);
            }
        }
    }
}

#[test]
fn rack_shift_three_sacks_nofack_and_cumulative_delivery() {
    for iss in [0, u32::MAX - 4999] {
        let mut a = rack_flight(iss);
        rack_sack(&mut a, 200_000, 0, &[(2000, 3000)]);
        rack_sack(&mut a, 201_000, 0, &[(2000, 3000), (6000, 7000)]);
        rack_sack(&mut a, 202_000, 0, &[(2000, 3000), (6000, 7000), (8000, 9000)]);
        assert_eq!(a.transport_info().lost, 6);
        packet(&mut a, 202_000);
        rack_sack(&mut a, 209_000, 0, &[(2000, 4000), (6000, 7000), (8000, 9000)]);
        assert_eq!((a.transport_info().lost, a.transport_info().reordering), (5, 6));
        packet(&mut a, 209_000);
        assert_eq!(a.prr.unwrap().credit(), 0);
        rack_sack(&mut a, 209_000, 0, &[(2000, 4000), (6000, 7000), (8000, 9000)]);
        assert_eq!(a.prr.unwrap().credit(), 0);
        rack_sack(&mut a, 219_000, 0, &[(2000, 4000), (6000, 7000), (8000, 10_000)]);
        assert_eq!(a.transport_info().lost, 5);
        rack_sack(&mut a, 302_000, 1000, &[(2000, 4000), (6000, 7000), (8000, 10_000)]);
        assert_eq!(a.transport_info().lost, 4);
        rack_sack(&mut a, 319_000, 4000, &[(6000, 7000), (8000, 10_000)]);
        assert_eq!(a.transport_info().lost, 3);
        rack_sack(&mut a, 329_000, 7000, &[(8000, 10_000)]);
        rack_sack(&mut a, 429_000, 10_000, &[]);
        let i = a.transport_info();
        assert_eq!((i.unacked, i.sacked, i.lost, i.retransmitted, i.recovery), (0, 0, 0, 0, false));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-9.3
//= type=test
//= reason=After initial MSS consumes PRR credit, further timer-marked loss cannot emit without new delivery credit.
//# A segment marked
//# as lost by RACK-TLP MUST NOT be retransmitted until congestion
//# control deems this appropriate.
fn rack_mixed_immediate_deferred_loss_timer_cannot_mint_prr_entry_credit() {
    for iss in [0, u32::MAX - 1999] {
        let (mut a, _) = tlp_baseline_pair(iss);
        a.config.tlp = false;
        a.write(&[0x55; 4000]).unwrap();
        for now in [100_000, 200_000, 300_000, 300_000] { packet(&mut a, now); }
        rack_sack(&mut a, 400_000, 0, &[(3000, 4000)]);
        assert_eq!((a.rack.counts().lost, a.rack.deadline, a.sack_recovery.unwrap().entry_pending, a.prr.unwrap().credit()), (2, Some(425_000), true, 1));
        packet(&mut a, 400_000);
        assert_eq!((a.sack_recovery.unwrap().entry_pending, a.prr.unwrap().credit()), (false, 0));
        let window = a.congestion.cwnd();
        a.timeout(425_000).unwrap();
        assert_eq!((a.congestion.cwnd(), a.rack.counts().lost, a.prr.unwrap().credit()), (window, 3, 0));
        no_tx(&mut a, 425_000);
    }
}

#[test]
fn rack_ack_splits_preserve_active_prr_beyond_old_ledger_limit() {
    for iss in [0, u32::MAX - 99] {
        let (mut a, _) = tlp_baseline_pair(iss);
        a.set_nagle(false);
        let base = a.send_base;
        a.write(&[0x55; 2]).unwrap();
        packet(&mut a, 100_000);
        for _ in 0..255 { a.write(&[0x55; 1]).unwrap(); packet(&mut a, 100_000); }
        assert_eq!(a.rack.counts().unacked, 256);
        assert!(a.start_sack_recovery());
        rack_sack(&mut a, 200_000, 1, &[(256, 257)]);
        assert!(a.rack.valid() && a.prr.is_some());
        assert_eq!((a.snd_una, a.flight(), a.scoreboard.unsacked_bytes(a.snd_una, a.data_high()), a.rack.head_transmission(a.snd_una).unwrap().1), (base.wrapping_add(1), 256, 255, 100_000));
    }
}

#[test]
fn rack_partial_sack_credit_rto_ecn_and_peer_fallback() {
    let mut a = rack_flight(0);
    rack_sack(&mut a, 200_000, 0, &[(7501, 7999)]);
    assert_eq!((a.transport_info().sacked, a.rack.deadline), (0, None));
    a.timeout(225_000).unwrap();
    assert!(!a.transport_info().recovery);
    rack_sack(&mut a, 300_000, 0, &[(7000, 8000)]);
    a.timeout(a.rack.deadline.unwrap()).unwrap();
    packet(&mut a, 350_000);
    assert_eq!(a.transport_info().sacked, 1);
    rack_sack(&mut a, 400_000, 7999, &[]);
    assert_eq!(a.prr.unwrap().credit(), 3);

    let mut a = rack_flight(0);
    assert!(a.congestion.on_ecn(a.snd_una, a.flight(), a.data_high()));
    let threshold = a.congestion.ssthresh();
    rack_sack(&mut a, 200_000, 0, &[(7000, 8000)]);
    a.timeout(225_000).unwrap();
    assert_eq!(a.congestion.ssthresh(), threshold);
    packet(&mut a, 225_000);
    let rto = a.rto_deadline.unwrap();
    a.timeout(rto).unwrap();
    assert!(a.prr.is_none() && (a.transport_info().sacked, a.congestion.cwnd()) == (0, 1000));
    packet(&mut a, rto);
    assert!(a.transport_info().lost > 0);

    let (mut a, mut b) = pair(ConnectionConfig { sack: false, rack: true, prr: true, ..config(4096, 1000) }, 0);
    assert!(!a.rack_enabled());
    a.write(&[1; 1000]).unwrap();
    deliver(&mut a, &mut b, 100);
    b.immediate_ack();
    deliver(&mut b, &mut a, 200);
    assert!(a.transport_info().unacked == 0 && a.prr.is_none());
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-4
//= type=test
//= reason=Peer without negotiated SACK uses NewReno selection with RFC9937 accounting in packets, not RACK detection.
//# The connection MUST use selective acknowledgment (SACK) options
//# [RFC2018], and the sender MUST keep SACK scoreboard information
//# on a per-connection basis ("SACK scoreboard" has the same meaning
//# here as in [RFC6675], Section 3).
//= https://www.rfc-editor.org/rfc/rfc6582#section-1
//= type=test
//= reason=No-SACK NewReno only; initial guard, literal partial deflation, wire repair and RTO have dedicated assertions, not a global enhanced-recovery claim.
//# This document applies to TCP connections that are unable to use the TCP Selective
//# Acknowledgment (SACK) option, either because the option is not locally supported or
//# because the TCP peer did not indicate a willingness to use SACK.
fn rack_peer_without_sack_uses_newreno_selection_with_packet_prr() {
    let cfg = ConnectionConfig { sack: true, rack: true, prr: true, ..config(65_536, 1000) };
    let (mut a, b) = pair_cfg(cfg.clone(), ConnectionConfig { sack: false, ..cfg }, 0, 0, 100_000);
    assert!(a.sack_receive && !a.sack_send);
    prime_newreno(&mut a);
    a.write(&[1; 4000]).unwrap();
    tx_n(&mut a, 100_010, 4);
    let ack = a.snd_una;
    inject_sack(&mut a, 199_999, b.snd_nxt, ack, ACK, 32_768, &[], &[]);
    let window = (a.snd_wnd >> a.peer_scale) as u16;
    for now in 200_000..200_003 { inject_sack(&mut a, now, b.snd_nxt, ack, ACK, window, &[], &[]); }
    assert!(a.retx_pending && a.prr.is_some() && !a.rack_enabled() && a.prr.unwrap().counters().1 == 1);
    let b1 = packet(&mut a, 200_003);
    assert_eq!(seg_a(&b1).header.sequence, ack.0);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc2018#section-2
//= type=test
//# It MUST NOT be sent on non-SYN segments.
//= https://www.rfc-editor.org/rfc/rfc2018#section-4
//= type=test
//= reason=All active/passive permission combinations, both directions and timestamp modes inject kind 4 on accepted non-SYN OOO data. ACK wire output retains only SYN-negotiated kind-5 permission; disabled directions retain data but emit no SACK.
//# If the data receiver has not received a SACK-Permitted option for a given
//# connection, it MUST NOT send SACK options on that connection.
fn sack_negotiation_directional_and_disabled_layout() {
    assert!(!ConnectionConfig::default().sack);
    for active in [false, true] {
        for passive in [false, true] {
            for timestamps in [false, true] {
                let cfg = ConnectionConfig { sack: active, timestamps, ..config(1024, 128) };
                let mut a = Connection::active(tuple(), cfg.clone(), 100, 0).unwrap();
                small_tx(&mut a, 0, 8);
                assert!(!a.sack_receive);
                let syn_b = packet(&mut a, 0);
                assert_eq!((&syn_b[20..24], &syn_b[syn_b.len() - 4..]), (&[2, 4, 0, 128][..], &[1, 3, 3, 0][..]));
                if active { assert_eq!(&syn_b[24..28], if timestamps { &[4, 2, 8, 10][..] } else { &[1, 1, 4, 2][..] }); }
                let syn = seg_a(&syn_b);
                assert_eq!((syn.options.sack_permitted, syn_b.len()), (active, 28 + if timestamps { 12 } else { 4 * usize::from(active) }));
                let mut b = Connection::passive(reverse(tuple()), ConnectionConfig { sack: passive, ..cfg }, 900, 10, &syn).unwrap();
                let r1 = deliver(&mut b, &mut a, 20);
                assert_eq!(seg_b(&r1).options.sack_permitted, active && passive);
                let ack_b = deliver(&mut a, &mut b, 30);
                let ack = seg_a(&ack_b);
                assert!(ack.header.flags & SYN == 0 && !ack.options.sack_permitted);
                a.write(b"data").unwrap();
                let d_b = packet(&mut a, 31);
                let data = seg_a(&d_b);
                assert!(data.payload == b"data" && !data.options.sack_permitted);
                assert_eq!(((a.sack_receive, a.sack_send), (b.sack_receive, b.sack_send)), ((active, active && passive), (active && passive, active && passive)));
                for receiver in [&mut a, &mut b] {
                    let (permission, next, metadata) = (receiver.sack_send, receiver.receive.next(), ip(reverse(receiver.tuple())));
                    let mut options = vec![1; 4];
                    if timestamps {
                        options.extend_from_slice(&[1, 1, 8, 10, 0, 0, 0, 0]);
                        options.extend_from_slice(&receiver.ts_recent.to_be_bytes());
                    }
                    let mut buf = [0; 128];
                    let len = wire::encode(metadata, Header { source_port: receiver.tuple.remote.port(), destination_port: receiver.tuple.local.port(), sequence: next.wrapping_add(10).0, acknowledgment: receiver.snd_una.0, flags: ACK, window: 1024, urgent_pointer: 0 }, &options, b"ooo", &mut buf).unwrap();
                    buf[20..24].copy_from_slice(&[4, 2, 1, 1]);
                    buf[16..18].fill(0);
                    let csum = wire::checksum(metadata, &buf[..len]).unwrap();
                    buf[16..18].copy_from_slice(&csum.to_be_bytes());
                    let injected = wire::parse(metadata, &buf[..len]).unwrap();
                    assert!(injected.options.sack_permitted && injected.header.flags & SYN == 0);
                    receiver.input(40, &injected).unwrap();
                    let expected_blk = Some((next.wrapping_add(10).0, next.wrapping_add(13).0));
                    assert!(receiver.accepted_metadata && receiver.sack_send == permission && receiver.receive.sack_blocks(4)[0] == expected_blk);
                    let b1 = packet(receiver, 41);
                    let ack = seg_of(receiver, &b1);
                    assert_eq!((ack.header.acknowledgment, ack.options.sack_blocks[0]), (next.0, permission.then_some((next.wrapping_add(10).0, next.wrapping_add(13).0))));
                    assert!(ack.options.sack_blocks[1..].iter().all(Option::is_none));
                }
            }
        }
    }
}

#[test]
fn sack_passive_without_scale_and_repeated_syn() {
    let metadata = ip(tuple());
    let mut buf = [0; 64];
    let len = wire::encode(metadata, Header { source_port: 1000, destination_port: 2000, sequence: 100, acknowledgment: 0, flags: SYN, window: 1024, urgent_pointer: 0 }, &[2, 4, 0, 128, 1, 1, 4, 2], &[], &mut buf).unwrap();
    let syn = wire::parse(metadata, &buf[..len]).unwrap();
    let mut b = Connection::passive(reverse(tuple()), ConnectionConfig { sack: true, ..config(1024, 128) }, 900, 10, &syn).unwrap();
    let reply = packet(&mut b, 20);
    assert_eq!(&reply[20..], &[2, 4, 0, 128, 1, 1, 4, 2]);
    b.input(30, &syn).unwrap();
    assert!(packet(&mut b, 40) == reply && b.sack_receive && b.sack_send);
}

#[test]
fn sack_syn_path_budget_validated() {
    for sack in [false, true] {
        for timestamps in [false, true] {
            let bound = match (timestamps, sack) { (true, true) => 44, (true, false) => 40, (false, true) => 32, (false, false) => 28 };
            let mut cfg = ConnectionConfig { sack, timestamps, nagle: false, send_ip_payload_limit: bound - 1, ..config(1024, 128) };
            assert!(matches!(Connection::active(tuple(), cfg.clone(), 100, 0), Err(Error::InvalidArgument)));
            cfg.send_ip_payload_limit = bound;
            let mut a = Connection::active(tuple(), cfg.clone(), 100, 0).unwrap();
            let syn_b = packet(&mut a, 0);
            let exp_len = if timestamps && sack { 40 } else { bound as usize };
            assert_eq!(syn_b.len(), exp_len);
            let mut b = Connection::passive(reverse(tuple()), cfg, 900, 10, &seg_a(&syn_b)).unwrap();
            assert_eq!(deliver(&mut b, &mut a, 20).len(), exp_len);
            deliver(&mut a, &mut b, 30);
            let payload = usize::from(bound) - 20 - if timestamps { 12 } else { 0 };
            assert_eq!(a.mss, payload);
            a.write(&[7; 32]).unwrap();
            let d_b = deliver(&mut a, &mut b, 40);
            let data = seg_a(&d_b);
            assert_eq!((d_b.len(), data.payload, data.raw_options.len()), (bound as usize, vec![7; payload].as_slice(), if timestamps { 12 } else { 0 }));
            a.lower_mss(if timestamps { 16 } else { 4 }).unwrap();
            assert_eq!((a.mss, packet(&mut a, 50).len()), (4, 24 + if timestamps { 12 } else { 0 }));
        }
    }
}

#[test]
fn sack_disabled_ignores_peer_kind5() {
    let (mut a, _) = pair(config(1024, 128), 100);
    prime_newreno(&mut a);
    a.write(&[1; 512]).unwrap();
    for now in 40..44 { packet(&mut a, now); }
    let (una, next, timer) = (a.snd_una, a.receive.next(), a.rto_deadline);
    for now in 50..53 { inject_sack(&mut a, now, next, una, ACK, 1024, &[], &[(una.wrapping_add(128).0, una.wrapping_add(512).0)]); }
    assert!(a.retx_pending && (a.rto_deadline, a.send.len()) == (timer, 512));
    let b1 = packet(&mut a, 60);
    let s = seg_a(&b1);
    assert!(s.header.sequence == una.0 && s.options.sack_blocks.iter().all(Option::is_none));
}

#[test]
fn sack_simultaneous_open_and_syn_retransmit() {
    for timestamps in [false, true] {
        let cfg = ConnectionConfig { sack: true, timestamps, ..config(1024, 128) };
        let mut a = Connection::active(tuple(), cfg.clone(), 100, 0).unwrap();
        let mut b = Connection::active(reverse(tuple()), cfg, 900, 0).unwrap();
        let (a_syn, b_syn) = (packet(&mut a, 0), packet(&mut b, 0));
        let mut expected = vec![2, 4, 0, 128];
        if timestamps { expected.extend_from_slice(&[4, 2, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0]); } else { expected.extend_from_slice(&[1, 1, 4, 2]); }
        expected.extend_from_slice(&[1, 3, 3, 0]);
        assert_eq!((&a_syn[20..], &b_syn[20..]), (expected.as_slice(), expected.as_slice()));
        let deadline = a.rto_deadline.unwrap();
        a.timeout(deadline).unwrap();
        let retry = packet(&mut a, deadline);
        let mut retry_options = expected.clone();
        if timestamps { retry_options[8..12].copy_from_slice(&((deadline / 1_000) as u32).to_be_bytes()); }
        assert_eq!(&retry[20..], retry_options);
        a.input(deadline + 10, &seg_b(&b_syn)).unwrap();
        b.input(deadline + 10, &seg_a(&a_syn)).unwrap();
        let (a_reply, b_reply) = (packet(&mut a, deadline + 20), packet(&mut b, deadline + 20));
        if timestamps { expected[8..12].copy_from_slice(&(((deadline + 20) / 1_000) as u32).to_be_bytes()); }
        assert_eq!((&a_reply[20..], &b_reply[20..]), (expected.as_slice(), expected.as_slice()));
        assert!(seg_a(&a_reply).options.sack_permitted);
        a.input(deadline + 30, &seg_b(&b_reply)).unwrap();
        b.input(deadline + 30, &seg_a(&a_reply)).unwrap();
        assert_eq!((a.state, b.state), (State::Established, State::Established));
        assert!(a.sack_send && a.sack_receive && b.sack_send && b.sack_receive);
        let b1 = deliver(&mut a, &mut b, deadline + 40);
        assert!(!seg_a(&b1).options.sack_permitted);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6675#section-4
//= type=test
//= reason=SMSS 128 remains the loss threshold with a piggybacked-SACK budget of 116; 240 and 256 SACKed bytes do not outrank fresh data, but 257 do. Failed encoding does not advance recovery markers.
//# (1.c) IsLost (S2) returns true.
fn sack_nextseg_piggyback_budget_does_not_change_loss_threshold() {
    for covered in [240, 256, 257] {
        let mut a = sack_flight(128, 100, 12);
        let (una, point) = (a.snd_una, a.data_high());
        let tail = (una.wrapping_add(1024).0, una.wrapping_add(1024 + covered).0);
        sack_ack(&mut a, 200, una, &[(una.wrapping_add(128).0, una.wrapping_add(896).0), tail]);
        packet(&mut a, 201);
        a.write(&[9; 128]).unwrap();
        let next = a.receive.next();
        inject_sack(&mut a, 210, next.wrapping_add(1), una.wrapping_add(896), ACK, 8192, &[1], &[tail]);
        assert_eq!(a.scoreboard.is_lost(a.snd_una, 128), covered > 256);
        let (rec, nxt, deadline) = (a.sack_recovery.unwrap(), a.snd_nxt, a.rto_deadline);
        small_tx(&mut a, 211, 8);
        let u = a.sack_recovery.unwrap();
        assert_eq!((a.snd_nxt, a.rto_deadline, u.high_rxt, u.rescue_rxt, u.pipe), (nxt, deadline, rec.high_rxt, rec.rescue_rxt, rec.pipe));
        let b1 = packet(&mut a, 211);
        let s = seg_a(&b1);
        assert!(s.payload.len() == 116 && s.options.sack_blocks[0].is_some());
        assert_eq!((s.header.sequence, a.sack_recovery.unwrap().recovery_point), (if covered > 256 { a.snd_una.0 } else { point.0 }, point));
        if covered <= 256 { assert_eq!((s.payload, a.snd_nxt, a.sack_recovery.unwrap().high_rxt), (&[9; 116][..], point.wrapping_add(116), rec.high_rxt)); }
        else { assert_eq!((a.snd_nxt, a.sack_recovery.unwrap().high_rxt), (point, a.snd_una.wrapping_add(116))); }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=One SACK ACK leaves pipe 256 under cwnd 512; successive pulls send two packets and stop at credit or window limits. Options clip packets without lowering SMSS credit; failed output preserves pending work and accounting.
//# (3.3) If (cwnd - pipe) >= 1 SMSS, there exists previously unsent data, and
//# the receiver's advertised window allows, transmit up to 1 SMSS of data
//# starting with the octet HighData+1 and update HighData to reflect this
//# transmission, then return to (3.2).
//= https://www.rfc-editor.org/rfc/rfc3042#section-2
//= type=test
//= reason=Non-RACK/non-PRR RFC6675 profile: two-MSS SACK delivery permits two outputs on one ACK, not Reno one-packet credit. Assert total sequence-space flight <= cwnd+2*SMSS, peer-window bound and exhaustion with/without outgoing SACK option clipping.
//# The amount of outstanding data would remain less than or equal to the congestion window
//# plus 2 segments. In other words, the sender can only send two segments beyond the
//# congestion window (cwnd).
//= https://www.rfc-editor.org/rfc/rfc3042#section-2
//= type=test
//= reason=Peer window with one-MSS headroom limits repeated SetPipe admission to one packet; every matrix case checks total flight <= peer window.
//# The receiver's advertised window allows the transmission of the segment.
fn sack_limited_transmit_repeats_setpipe_on_same_ack() {
    for (piggyback, window, queued, packets) in [(false, 8192, 1024, 2), (true, 8192, 1024, 2), (false, 640, 1024, 1), (false, 8192, 640, 1)] {
        let (mut a, _) = pair(sack_config(128), 100);
        a.write(&vec![1; queued]).unwrap();
        for now in 40..44 { packet(&mut a, now); }
        let (una, end, next) = (a.snd_una, a.snd_nxt, a.receive.next());
        assert_eq!((a.flight(), a.congestion.cwnd()), (512, 512));
        inject_sack(&mut a, 50, if piggyback { next.wrapping_add(1) } else { next }, una, ACK, window, if piggyback { &[1] } else { &[] }, &[(una.wrapping_add(128).0, una.wrapping_add(384).0)]);
        assert_eq!((a.recovery_pipe(una), a.duplicate_acks, a.limited_pending), (256, 1, true));
        let budget = if piggyback { 116 } else { 128 };
        for i in 0..packets {
            let before = (a.snd_nxt, a.limited_sent, a.limited_end, a.rto_deadline);
            small_tx(&mut a, 51, 8);
            assert!(a.limited_pending && (a.snd_nxt, a.limited_sent, a.limited_end, a.rto_deadline) == before);
            let b1 = packet(&mut a, 51);
            let s = seg_a(&b1);
            assert_eq!((s.header.sequence, s.payload.len(), a.limited_sent, a.limited_end), (end.wrapping_add(i * budget).0, budget as usize, (i + 1) * budget, Some(a.snd_nxt)));
        }
        assert!(!a.limited_pending);
        no_tx(&mut a, 52);
        assert!(a.duplicate_acks == 1 && a.recovery_pipe(una) <= a.congestion.cwnd() && a.flight() <= a.snd_wnd && a.flight() <= a.congestion.cwnd() + 2 * a.mss as u32);
    }
}

fn sack_config(mss: u16) -> ConnectionConfig {
    ConnectionConfig {
        sack: true,
        nagle: false,
        delayed_ack_us: 0,
        ..config(8192, mss)
    }
}

fn sack_ack(a: &mut Connection, now: Instant, ack: Seq, blocks: &[(u32, u32)]) {
    inject_sack(a, now, a.receive.next(), ack, ACK, 8192, &[], blocks);
}

fn sack_flight(mss: u16, iss: u32, segments: usize) -> Connection {
    let (mut a, mut b) = pair(sack_config(mss), iss);
    // Grow cwnd through real cumulative acknowledgments, not test-only setters.
    for round in 0..segments {
        a.write(&vec![0x55; mss as usize]).unwrap();
        deliver(&mut a, &mut b, 40 + round as u64 * 2);
        deliver(&mut b, &mut a, 41 + round as u64 * 2);
        b.read(&mut vec![0; mss as usize]).unwrap();
    }
    a.write(&vec![0x77; mss as usize * segments]).unwrap();
    for i in 0..segments {
        packet(&mut a, 100 + i as u64);
    }
    a
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc2018#section-4
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Enabled receiver emits kind 5 after SYN permission; reordered data yields SACK and gap fill removes it.
//# If the data receiver has received a SACK-Permitted option on the SYN for
//# this connection, the data receiver MAY elect to generate SACK options as
//# described below.
//= https://www.rfc-editor.org/rfc/rfc2018#section-4
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Ordinary reordered arrivals schedule immediate ACKs, output includes retained ranges; tests parse emitted ACKs.
//# If the data receiver generates SACK options under any circumstance, it
//# SHOULD generate them under all permitted circumstances.
//= https://www.rfc-editor.org/rfc/rfc2018#section-4
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Ordinary reordered arrivals schedule immediate ACKs, output includes retained ranges; tests parse emitted ACKs.
//# If sent at all, SACK options SHOULD be included in all ACKs which do not ACK
//# the highest sequence number in the data receiver's queue.
//= https://www.rfc-editor.org/rfc/rfc2018#section-4
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Ordinary reordered arrivals schedule immediate ACKs, output includes retained ranges; tests parse emitted ACKs.
//# The receiver SHOULD send an ACK for every valid segment that arrives
//# containing new data, and each of these "duplicate" ACKs SHOULD bear a SACK
//# option.
//= https://www.rfc-editor.org/rfc/rfc2018#section-3
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Wire ACK remains cumulative across SACK reports and advances to end only after gap fill.
//# When missing segments are received, the data receiver acknowledges the data
//# normally by advancing the left window edge in the Acknowledgement Number
//# Field of the TCP header. The SACK option does not change the meaning of the
//# Acknowledgement Number field.
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
//= type=test
//= reason=Receiver ACK scheduling applies regardless of sender recovery choice; SACK receive trace polls immediate ACK after reordered data and full gap fill and checks cumulative sequence. Partial-only gap fill is asserted by partial_gap_ack_is_immediate_and_output_is_coalesced.
//# A TCP receiver SHOULD send an immediate duplicate ACK when an out- of-order segment
//# arrives.
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
//= type=test
//= reason=Receiver scheduling after reorder/full gap fill is directly observed in SACK wire trace, with expected cumulative ACK sequence. Applies regardless of local sender recovery profile; partial-only gap fill is asserted by partial_gap_ack_is_immediate_and_output_is_coalesced.
//# Out-of-order data segments SHOULD be acknowledged immediately, in order to accelerate
//# loss recovery.
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
//= type=test
//= reason=Receiver scheduling after reorder/full gap fill is directly observed in SACK wire trace, with expected cumulative ACK sequence. Applies regardless of local sender recovery profile; partial-only gap fill is asserted by partial_gap_ack_is_immediate_and_output_is_coalesced.
//# To trigger the fast retransmit algorithm, the receiver SHOULD send an immediate
//# duplicate ACK when it receives a data segment above a gap in the sequence space.
//= https://www.rfc-editor.org/rfc/rfc2883#section-2
//= type=test
//= reason=D-SACK alters option contents only; cumulative ACK still follows receive frontier and ACK scheduling remains normal TCP.
//# This document does not make any changes to TCP's use of the
//# cumulative acknowledgement field, or to the TCP receiver's decision
//# of *when* to send an acknowledgement packet.
//= https://www.rfc-editor.org/rfc/rfc2883#section-2
//= type=test
//= reason=Existing SACK negotiation gates duplicate reports, no separate D-SACK capability flag or handshake option.
//# The use of D-SACK does not require separate negotiation between a TCP
//# sender and receiver that have already negotiated SACK capability.
//= https://www.rfc-editor.org/rfc/rfc2883#section-4
//= type=test
//= reason=Planning/retry does not consume pending report; successful SACK-bearing ACK consumes it once. Second identical report requires fresh duplicate recording.
//# (2) Each duplicate contiguous sequence of data received is reported
//# in at most one D-SACK block.  (I.e., the receiver sends two identical
//# D-SACK blocks in subsequent packets only if the receiver receives two
//# duplicate segments.)
//= https://www.rfc-editor.org/rfc/rfc2883#section-4
//= type=test
//= reason=Pending raw duplicate occupies first block, ahead of containing/other ordinary SACK ranges; option budget may decline duplicate report, not mislabel an ordinary block as DSACK.
//# When D-SACK is used, the
//# first block of the SACK option should be a D-SACK block specifying
//# the sequence numbers for the duplicate segment that triggers the
//# acknowledgement.
fn sack_receiver_reorder_gap_fill_and_dsack_transaction() {
    for iss in [100, u32::MAX - 20] {
        let (mut a, mut b) = pair(sack_config(128), iss);
        a.write(&[1; 384]).unwrap();
        let (first, second, third) = (packet(&mut a, 40), packet(&mut a, 41), packet(&mut a, 42));
        let start = seg_a(&first).header.sequence;
        b.input(50, &seg_a(&second)).unwrap();
        let a1 = packet(&mut b, 51);
        let s1 = seg_b(&a1);
        assert_eq!((s1.header.acknowledgment, s1.options.sack_blocks[0]), (start, Some((start.wrapping_add(128), start.wrapping_add(256)))));
        b.input(52, &seg_a(&third)).unwrap();
        packet(&mut b, 53);
        b.input(54, &seg_a(&third)).unwrap();
        small_tx(&mut b, 55, 20);
        let a2 = packet(&mut b, 55);
        assert_eq!(seg_b(&a2).options.sack_blocks[..2], [Some((start.wrapping_add(256), start.wrapping_add(384))), Some((start.wrapping_add(128), start.wrapping_add(384)))]);
        b.immediate_ack();
        let a3 = packet(&mut b, 56);
        assert_eq!(seg_b(&a3).options.sack_blocks[0], Some((start.wrapping_add(128), start.wrapping_add(384))));
        b.input(57, &seg_a(&first)).unwrap();
        let a4 = packet(&mut b, 58);
        let s4 = seg_b(&a4);
        assert!(s4.header.acknowledgment == start.wrapping_add(384) && s4.options.sack_blocks.iter().all(Option::is_none));
        b.read(&mut [0; 384]).unwrap();
        b.input(59, &seg_a(&first)).unwrap();
        assert!(!b.accepted_metadata);
        let a5 = packet(&mut b, 60);
        assert_eq!(seg_b(&a5).options.sack_blocks[0], Some((start, start.wrapping_add(128))));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc2018#section-4
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Output uses available TCP/path option budget; tests assert 4 ordinary slots or 3 with timestamps, payload clipping and failed-output rollback.
//# * The data receiver SHOULD include as many distinct SACK blocks as possible
//# in the SACK option.
fn sack_options_budget_ts_payload_fin_and_failed_output() {
    for timestamps in [false, true] {
        let (mut a, _) = pair(ConnectionConfig { timestamps, send_ip_payload_limit: 160, ..sack_config(128) }, 100);
        let (next, una) = (a.receive.next(), a.snd_una);
        for (i, offset) in [10, 30, 50, 70].into_iter().enumerate() {
            inject_sack(&mut a, 1000 + i as u64, next.wrapping_add(offset), una, ACK, 8192, &[1; 5], &[]);
            packet(&mut a, 1000 + i as u64);
        }
        inject_sack(&mut a, 2000, next.wrapping_add(70), una, ACK, 8192, &[1; 5], &[]);
        a.write(&[2; 128]).unwrap();
        a.shutdown().unwrap();
        let before = (a.snd_nxt, a.fin_sequence, a.now, a.rto_deadline, a.last_ack_sent);
        small_tx(&mut a, 3000, 20);
        assert_eq!((a.snd_nxt, a.fin_sequence, a.now, a.rto_deadline, a.last_ack_sent), before);
        let b1 = packet(&mut a, 3000);
        let s1 = seg_a(&b1);
        assert!(b1.len() <= 160 && (s1.options.sack_blocks.iter().flatten().count(), s1.payload.len(), s1.header.flags & (FIN | PSH)) == (if timestamps { 3 } else { 4 }, a.mss - if timestamps { 28 } else { 36 }, 0));
        let b2 = packet(&mut a, 4000);
        let s2 = seg_a(&b2);
        assert_eq!((s2.header.flags & (FIN | PSH), a.fin_sequence), (FIN | PSH, Some(Seq(s2.header.sequence).wrapping_add(s2.payload.len() as u32))));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Validated negotiated ACKs, including reordered ACKs, update live in-flight ranges; malformed/future/DSACK-only blocks cannot count as fresh delivery.
//# Upon the receipt of any ACK containing SACK information, the scoreboard MUST
//# be updated via the Update () routine.
//= https://www.rfc-editor.org/rfc/rfc2883#section-4.3
//= type=test
//= reason=Wrapped prior-cycle D-SACK below UNA or within already-SACKed data remains advisory during RACK/PRR recovery: no send storage release, UNA advance, congestion undo, new delivery or RTT credit. Reordering adaptation is bounded; duplicate reports cannot authenticate a sequence cycle.
//# TCP senders receiving D-SACK blocks should be aware that a segment
//# reported as a duplicate segment could possibly have been from a prior
//# cycle through the sequence number space.
fn sack_invalid_future_out_of_bounds_ack_and_dsack_are_not_delivery() {
    let mut a = sack_flight(128, 100, 6);
    let (una, end, next, timer) = (a.snd_una, a.data_high(), a.receive.next(), a.rto_deadline);
    for (i, (ack, block)) in [
        (end.wrapping_add(1), (una.wrapping_add(128).0, end.0)),
        (una.wrapping_add(0u32.wrapping_sub(a.max_snd_wnd + 1)), (una.wrapping_add(128).0, end.0)),
        (una, (una.wrapping_add(128).0, end.wrapping_add(1).0)), (una, (end.0, una.0)),
        (una, (una.0, una.0)), (una, (una.wrapping_add(1 << 31).0, end.0)), (una, (una.wrapping_add(u32::MAX - 9).0, una.0)),
    ].into_iter().enumerate() {
        inject_sack(&mut a, 200 + i as u64, next, ack, ACK, 8192, &[], &[block]);
        assert!(a.duplicate_acks == 0 && a.sack_recovery.is_none() && a.scoreboard.pipe(una, end, una, 128) == end.distance_from(una));
    }
    assert_eq!((a.rto_deadline, a.send.len()), (timer, 768));
    let blks = [(una.wrapping_add(140).0, una.wrapping_add(150).0), (una.wrapping_add(128).0, una.wrapping_add(256).0)];
    sack_ack(&mut a, 220, una, &blks);
    assert_eq!(a.duplicate_acks, 1);
    sack_ack(&mut a, 221, una, &blks);
    assert_eq!((a.duplicate_acks, a.send.len()), (1, 768));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6675#section-4
//= type=test
//= reason=Negotiated non-RACK/non-PRR SACK; full-budget and piggybacked-SACK regressions exercise lost/new/speculative/rescue priority. IsLost uses SMSS independently of output clipping; markers commit only after encoding.
//# NextSeg () MUST return the
//# sequence number range of the next segment that is to be
//# transmitted, per the following rules:
//= https://www.rfc-editor.org/rfc/rfc2018#section-8
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Only validated cumulative ACK calls SendBuffer::acknowledge; test asserts 1024 bytes retained across selective recovery and zero only after full ACK.
//# Since the data receiver may later discard data reported in a SACK option,
//# the sender MUST NOT discard data before it is acknowledged by the
//# Acknowledgment Number field in the TCP header.
//= https://www.rfc-editor.org/rfc/rfc6675#section-4
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Update/IsLost/SetPipe are byte-range scoreboard functions; NextSeg is in poll-driven output selection, not a literal function. Focused scoreboard reference and priority tests provide behavioral evidence.
//# For the purposes of the algorithm defined in this document, the scoreboard
//# SHOULD implement the following functions:
//= https://www.rfc-editor.org/rfc/rfc6675#section-4
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. SACK updates never release send bytes; cumulative ACK is the release path and is asserted separately.
//# Note: SACK information is advisory and therefore SACKed data MUST NOT be
//# removed from the TCP's retransmission buffer until the data is cumulatively
//# acknowledged [RFC2018].
//= https://www.rfc-editor.org/rfc/rfc6675#section-4
//= type=test
//= reason=Negotiated non-RACK/non-PRR SACK; lowest_hole uses SMSS for IsLost and output is clipped to the packet budget. Integrated 240/256/257-byte SACK cases verify the strict loss threshold and fresh-data priority with SMSS 128 and budget 116.
//# (1) If there exists a smallest unSACKed sequence number 'S2' that meets the
//# following three criteria for determining loss, the sequence range of one
//# segment of up to SMSS octets starting with S2 MUST be returned.
//= https://www.rfc-editor.org/rfc/rfc6675#section-4
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. No remaining permitted candidate yields Ok(None); rescue test separately denies repeated rescue.
//# (5) If the conditions for each of (1), (2), (3), and (4) are not met, then
//# NextSeg () MUST indicate failure, and no segment is returned.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Exclusive recovery boundary is cumulatively ACKed; recovery terminates, send storage releases and cwnd is deflated.
//# (A) An incoming cumulative ACK for a sequence number greater than
//# RecoveryPoint signals the end of loss recovery, and the loss recovery phase
//# MUST be terminated.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Output uses scoreboard lowest/tail-hole selection and fails without a candidate; test checks multiple output ranges then Ok(None).
//# (C.1) The scoreboard MUST be queried via NextSeg () for the sequence number
//# range of the next segment to transmit (if any), and the given segment sent.
//= https://www.rfc-editor.org/rfc/rfc2018#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Equivalent byte-range strategy skips SACKed intervals in retransmission selection; test sends only missing offsets 0 and 256. RTO intentionally clears advice.
//# After the SACKed bit is turned on (as the result of processing a received
//# SACK option), the data sender will skip that segment during any later
//# retransmission.
//= https://www.rfc-editor.org/rfc/rfc2018#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Byte buffer is retained across SACKs and released only by cumulative ACK.
//# A segment will not be dequeued and its buffer freed until the left window
//# edge is advanced over it.
//= https://www.rfc-editor.org/rfc/rfc6675#section-4
//= type=test
//= reason=Negotiated non-RACK/non-PRR SACK; lowest_hole uses SMSS for IsLost and output is clipped to the packet budget. Integrated 240/256/257-byte SACK cases verify the strict loss threshold and fresh-data priority with SMSS 128 and budget 116.
//# (1.a) S2 is greater than HighRxt.
//= https://www.rfc-editor.org/rfc/rfc6675#section-4
//= type=test
//= reason=Negotiated non-RACK/non-PRR SACK; lowest_hole uses SMSS for IsLost and output is clipped to the packet budget. Integrated 240/256/257-byte SACK cases verify the strict loss threshold and fresh-data priority with SMSS 128 and budget 116.
//# (1.b) S2 is less than the highest octet covered by any received SACK.
//= https://www.rfc-editor.org/rfc/rfc6675#section-4
//= type=test
//= reason=Negotiated non-RACK/non-PRR SACK; lowest_hole uses SMSS for IsLost and output is clipped to the packet budget. Integrated 240/256/257-byte SACK cases verify the strict loss threshold and fresh-data priority with SMSS 128 and budget 116.
//# (1.c) IsLost (S2) returns true.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Entry records fixed data_high boundary; cumulative ACK at exclusive boundary ends recovery.
//# (4.1) RecoveryPoint = HighData When the TCP sender receives a cumulative ACK
//# for this data octet, the loss recovery phase is terminated.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. entry_pending retransmits snd_una regardless of advisory SACK, bounded by real data high, output and peer window; sack_entry_retransmits_sacked_head_transactionally checks committed exclusive HighRxt/RescueRxt and SetPipe after success, not failure.
//# (4.3) Retransmit the first data segment presumed dropped -- the segment
//# starting with sequence number HighACK + 1. To prevent repeated
//# retransmission of the same data or a premature rescue retransmission, set
//# both HighRxt and RescueRxt to the highest sequence number in the
//# retransmitted segment.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Entry initializes pipe from scoreboard and successful entry retransmission recomputes SetPipe with committed HighRxt, including when advisory SACK covers the head.
//# (4.4) Run SetPipe () Set a "pipe" variable to the number of outstanding
//# octets currently "in the pipe"; this is the data which has been sent by the
//# TCP sender but for which no cumulative or selective acknowledgment has been
//# received and the data has not been determined to have been dropped in the
//# network. It is assumed that the data is still traversing the network path.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. No candidate returns no segment; multiloss and rescue tests assert Ok(None).
//# If NextSeg () returns failure (no data to send), return without sending
//# anything (i.e., terminate steps C.1 -- C.5).
//= https://www.rfc-editor.org/rfc/rfc6675#section-6
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Optional timer variant uses the shared successful-retransmission commit path. sack_multiloss_selective_recovery_and_transactional_entry asserts exact send_time+rto after both retransmissions, failed-output stability and nonadvancing-SACK nonrestart; sack_rto_discards_advice_retransmits_head_and_guards_epoch checks entry and expiry.
//# Therefore, we give implementers the latitude to use the standard
//# [RFC6298]-style RTO management or, optionally, a more careful variant that
//# re-arms the RTO timer on each retransmission that is sent during recovery
//# MAY be used.
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.3
//= type=test
//= reason=Recommendation to employ multi-loss recovery: default NewReno handles partial ACKs; opt-in negotiated SACK repairs multiple holes. These tests evidence algorithm selection and multi-loss repair only, not every section4.3 general bound (TODOs remain).
//# We RECOMMEND that TCP implementors employ some form of advanced loss recovery that can
//# cope with multiple losses in a window of data. The algorithms detailed in [RFC3782] and
//# [RFC3517] conform to the general principles outlined above. We note that while these are
//# not the only two algorithms that conform to the above general principles these two
//# algorithms have been vetted by the community and are currently on the Standards Track.
fn sack_multiloss_selective_recovery_and_transactional_entry() {
    for iss in [100, u32::MAX - 1000] {
        let mut a = sack_flight(128, iss, 8);
        let (una, point) = (a.snd_una, a.data_high());
        let blks = [(una.wrapping_add(128).0, una.wrapping_add(256).0), (una.wrapping_add(384).0, point.0)];
        sack_ack(&mut a, 200, una, &blks);
        let (rec, orig_dl) = (a.sack_recovery.unwrap(), a.rto_deadline);
        assert!(rec.entry_pending && rec.high_rxt == una);
        small_tx(&mut a, 201, 8);
        assert!(a.rto_deadline == orig_dl && a.sack_recovery.unwrap().entry_pending && a.sack_recovery.unwrap().rescue_rxt.is_none());
        let b1 = packet(&mut a, 201);
        let f1 = seg_a(&b1);
        assert_eq!((f1.header.sequence, f1.payload.len(), a.rto_deadline, a.sack_recovery.unwrap().high_rxt), (una.0, 128, Some(201 + a.rto()), una.wrapping_add(128)));
        let first_dl = a.rto_deadline;
        small_tx(&mut a, 202, 8);
        assert_eq!(a.rto_deadline, first_dl);
        let b2 = packet(&mut a, 202);
        let f2 = seg_a(&b2);
        assert_eq!((f2.header.sequence, f2.payload.len(), a.rto_deadline), (una.wrapping_add(256).0, 128, Some(202 + a.rto())));
        let second_dl = a.rto_deadline;
        sack_ack(&mut a, 203, una, &blks);
        assert_eq!((a.snd_una, a.rto_deadline), (una, second_dl));
        no_tx(&mut a, 203);
        assert_eq!((a.send.len(), a.acknowledged), (1024, 1024));
        sack_ack(&mut a, 210, point, &[]);
        assert!(a.sack_recovery.is_none() && (a.send.len(), a.congestion.cwnd()) == (0, 256));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Non-RACK/non-PRR entry with a valid SACKed head retransmits snd_una across wrap, clips to output/peer/data limits, and commits exclusive HighRxt/RescueRxt and recomputed pipe only after successful encoding.
//# (4.3) Retransmit the first data segment presumed dropped -- the segment
//# starting with sequence number HighACK + 1. To prevent repeated
//# retransmission of the same data or a premature rescue retransmission, set
//# both HighRxt and RescueRxt to the highest sequence number in the
//# retransmitted segment.
fn sack_entry_retransmits_sacked_head_transactionally() {
    for iss in [100, u32::MAX - 1000] {
        for (tail, window, ooo, expected) in [(1024, 8192, false, 128), (1024, 63, false, 63), (1024, 8192, true, 116), (31, 8192, false, 31)] {
            let mut a = sack_flight(128, iss, 8);
            a.scaling = false;
            let una = a.data_high().wrapping_add(0u32.wrapping_sub(tail));
            sack_ack(&mut a, 190, una, &[]);
            if ooo { let seq = a.receive.next().wrapping_add(10); inject_sack(&mut a, 191, seq, una, ACK, window, b"ooo", &[]); }
            let seq = a.receive.next();
            for (i, size) in [8, 16, 24].into_iter().enumerate() {
                inject_sack(&mut a, 200 + i as u64, seq, una, ACK, window, &[], &[(una.0, una.wrapping_add(size).0)]);
            }
            assert_eq!(a.scoreboard.ranges(), &[(una, una.wrapping_add(24))]);
            let (before, deadline) = (a.sack_recovery.unwrap(), a.rto_deadline);
            assert!(before.entry_pending);
            small_tx(&mut a, 203, 8);
            let r = a.sack_recovery.unwrap();
            assert_eq!((r.high_rxt, r.rescue_rxt, r.pipe, r.entry_pending, a.rto_deadline), (before.high_rxt, before.rescue_rxt, before.pipe, before.entry_pending, deadline));
            let b1 = packet(&mut a, 204);
            let s = seg_a(&b1);
            let (rec, end) = (a.sack_recovery.unwrap(), una.wrapping_add(expected as u32));
            assert_eq!((s.header.sequence, s.payload), (una.0, &[0x77; 128][..expected]));
            assert!(!rec.entry_pending && (rec.high_rxt, rec.rescue_rxt, rec.pipe, a.scoreboard.ranges()) == (end, Some(end), a.recovery_pipe(end), &[(una, una.wrapping_add(24))][..]));
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Non-RACK/non-PRR recovery sends new bytes beyond fixed RecoveryPoint, SACKs their suffix, exits with advice retained across wrap, recomputes pipe and uses retained advice to trigger later recovery on one new SACK ACK.
//# Any information contained in the scoreboard for sequence numbers greater
//# than the new value of HighACK SHOULD NOT be cleared when leaving the loss
//# recovery phase.
fn sack_recovery_exit_retains_new_data_advice_for_later_recovery() {
    for iss in [100, u32::MAX - 1800] {
        let mut a = sack_flight(128, iss, 12);
        let (una, point) = (a.snd_una, a.data_high());
        a.write(&[9; 512]).unwrap();
        sack_ack(&mut a, 200, una, &[(una.wrapping_add(128).0, point.0)]);
        packet(&mut a, 201);
        for i in 0..4 {
            let b1 = packet(&mut a, 202 + i);
            let s = seg_a(&b1);
            assert_eq!((s.header.sequence, s.payload, a.sack_recovery.unwrap().recovery_point), (point.wrapping_add(i as u32 * 128).0, &[9; 128][..], point));
        }
        let retained = (point.wrapping_add(128), point.wrapping_add(512));
        sack_ack(&mut a, 210, una, &[(retained.0.0, retained.1.0)]);
        let rec = a.sack_recovery.unwrap();
        assert_eq!(rec.pipe, a.recovery_pipe(rec.high_rxt));
        sack_ack(&mut a, 211, point, &[]);
        assert!(a.sack_recovery.is_none() && !a.congestion.in_recovery() && (a.scoreboard.ranges(), a.send.len(), a.recovery_pipe(point)) == (&[retained][..], 512, 0));
        a.write(&[8; 128]).unwrap();
        let b2 = packet(&mut a, 212);
        assert_eq!(seg_a(&b2).header.sequence, retained.1.0);
        let high = a.snd_nxt;
        sack_ack(&mut a, 213, point, &[(retained.1.0, high.0)]);
        let rec = a.sack_recovery.unwrap();
        assert!(rec.entry_pending && (rec.recovery_point, rec.pipe, a.scoreboard.ranges()) == (point.wrapping_add(640), 0, &[(retained.0, point.wrapping_add(640))][..]));
        let b3 = packet(&mut a, 214);
        assert_eq!((seg_a(&b3).header.sequence, seg_a(&b3).payload), (point.0, &[9; 128][..]));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. A single ACK carrying three one-byte discontiguous SACK ranges starts recovery immediately and emits one SMSS starting at snd_una regardless of advisory SACK edges.
//# (2) If DupAcks < DupThresh but IsLost (HighACK + 1) returns true --
//# indicating at least three segments have arrived above the current cumulative
//# acknowledgment point, which is taken to indicate loss -- go to step (4).
fn sack_discontiguous_evidence_and_unaligned_retransmit() {
    let mut a = sack_flight(128, 100, 8);
    let una = a.snd_una;
    sack_ack(&mut a, 200, una, &[(una.wrapping_add(17).0, una.wrapping_add(18).0), (una.wrapping_add(91).0, una.wrapping_add(92).0), (una.wrapping_add(201).0, una.wrapping_add(202).0)]);
    assert!(a.sack_recovery.is_some());
    let b1 = packet(&mut a, 201);
    assert_eq!((seg_a(&b1).header.sequence, seg_a(&b1).payload.len()), (una.0, 128));
    sack_ack(&mut a, 202, una.wrapping_add(7), &[]);
    assert_eq!((a.snd_una, a.send.len(), a.sack_recovery.unwrap().recovery_point), (una.wrapping_add(7), 1017, una.wrapping_add(1024)));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. New SACK evidence increments once even on duplex/window-changing ACK; repeated blocks do not earn new credit.
//# If the incoming ACK is a duplicate acknowledgment per the definition in
//# Section 2 (regardless of its status as a cumulative acknowledgment), and the
//# TCP is not currently in loss recovery, the TCP MUST increase DupAcks by one
//# and take the following steps:
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated non-RACK/non-PRR SACK; each output poll recomputes SetPipe and sends up to the packet budget while SMSS credit and peer window permit. Integrated tests exhaust two-SMSS credit from one ACK, check window/option limits and failed-output rollback.
//# (3) The TCP MAY transmit previously unsent data segments as per Limited
//# Transmit [RFC5681], except that the number of octets which may be sent is
//# governed by pipe and cwnd as follows:
//= https://www.rfc-editor.org/rfc/rfc6675#section-2
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. New in-flight SACK bytes qualify even when ACK carries duplex data or changes window; advancing-ACK test separately checks reset then increment.
//# For the purposes of this specification, we define a "duplicate
//# acknowledgment" as a segment that arrives carrying a SACK block that
//# identifies previously unacknowledged and un-SACKed octets between HighACK
//# and HighData. Note that an ACK which carries new SACK data is counted as a
//# duplicate acknowledgment under this definition even if it carries new data,
//# changes the advertised window, or moves the cumulative acknowledgment point,
//# which is different from the definition of duplicate acknowledgment in
//# [RFC5681].
//= https://www.rfc-editor.org/rfc/rfc6675#section-2
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Threshold is three fresh-evidence ACKs; recovery starts on third, not repeated SACK blocks.
//# Per [RFC5681], this threshold is defined to be 3 duplicate acknowledgments.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Three fresh evidence ACKs start recovery; repeated evidence is not counted.
//# (1) If DupAcks >= DupThresh, go to step (4).
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Limited-transmit pipe passes snd_una (exclusive HighACK) as high_rxt.
//# (3.1) Set HighRxt to HighACK.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated non-RACK/non-PRR SACK; each output poll recomputes SetPipe and sends up to the packet budget while SMSS credit and peer window permit. Integrated tests exhaust two-SMSS credit from one ACK, check window/option limits and failed-output rollback.
//# (3.2) Run SetPipe ().
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated non-RACK/non-PRR SACK; each output poll recomputes SetPipe and sends up to the packet budget while SMSS credit and peer window permit. Integrated tests exhaust two-SMSS credit from one ACK, check window/option limits and failed-output rollback.
//# (3.3) If (cwnd - pipe) >= 1 SMSS, there exists previously unsent data, and
//# the receiver's advertised window allows, transmit up to 1 SMSS of data
//# starting with the octet HighData+1 and update HighData to reflect this
//# transmission, then return to (3.2).
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Event input returns; output is poll-driven and repeated evidence gives no extra credit.
//# (3.4) Terminate processing of this ACK.
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
//= type=test
//= reason=Negotiated SACK (non-RACK/non-PRR test profile): empty/repeated SACK grants no Limited Transmit output; new SACK including duplex data grants one packet. No assertion that bare non-SACK DupACKs are SACK delivery.
//# Note that a sender using SACK [RFC2018] MUST NOT send new data unless the incoming
//# duplicate acknowledgment contains new SACK information.
//= https://www.rfc-editor.org/rfc/rfc5681#section-2
//= type=test
//= reason=Negotiated SACK fresh byte evidence defines duplicate ACK, including duplex input; repeated/no SACK cannot grant new credit. Non-SACK five-predicate definition remains TODO.
//# Alternatively, a TCP that utilizes selective acknowledgments (SACKs) [RFC2018, RFC2883]
//# can leverage the SACK information to determine when an incoming ACK is a "duplicate"
//# (e.g., if the ACK contains previously unknown SACK information).
//= https://www.rfc-editor.org/rfc/rfc3042#section-2
//= type=test
//= reason=Empty and repeated SACK produce no fresh packet. Newly SACKed sent ranges grant new sequence data, including a duplex ACK; tests hold cwnd constant.
//# Note: If the connection is using selective acknowledgments [RFC2018], the data sender MUST
//# NOT send new segments in response to duplicate ACKs that contain no new SACK information,
//# as a misbehaving receiver can generate such ACKs to trigger inappropriate transmission of
//# data segments.
//= https://www.rfc-editor.org/rfc/rfc3042#section-2
//= type=test
//= reason=Both fresh SACK ACKs and their Limited Transmit output preserve the original cwnd.
//# The congestion window (cwnd) MUST NOT be changed when these new segments are transmitted.
fn sack_limited_transmit_requires_new_evidence_including_duplex_ack() {
    let (mut a, _) = pair(sack_config(128), 100);
    a.write(&[1; 1024]).unwrap();
    for now in 40..44 { packet(&mut a, now); }
    let (cwnd, una, end, next) = (a.congestion.cwnd(), a.snd_una, a.snd_nxt, a.receive.next());
    sack_ack(&mut a, 50, una, &[]);
    no_tx(&mut a, 51);
    inject_sack(&mut a, 52, next, una, ACK, 8000, b"duplex", &[(una.wrapping_add(128).0, una.wrapping_add(256).0)]);
    assert_eq!((a.duplicate_acks, a.congestion.cwnd()), (1, cwnd));
    let b1 = packet(&mut a, 53);
    assert_eq!((seg_a(&b1).header.sequence, a.limited_sent, a.congestion.cwnd()), (end.0, 128, cwnd));
    sack_ack(&mut a, 54, una, &[(una.wrapping_add(128).0, una.wrapping_add(256).0)]);
    no_tx(&mut a, 55);
    sack_ack(&mut a, 56, una, &[(una.wrapping_add(256).0, una.wrapping_add(384).0)]);
    packet(&mut a, 57);
    assert_eq!((a.limited_sent, a.congestion.cwnd()), (256, cwnd));
    sack_ack(&mut a, 58, una, &[(una.wrapping_add(384).0, end.0)]);
    assert!(a.sack_recovery.is_some() && a.congestion.ssthresh() == 256);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc2018#section-5.1
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Congestion controller halves eligible flight, excludes limited bytes and avoids duplicate ECN reductions. This cites integration, not all congestion-control recommendations.
//# However, the congestion control algorithms present in the de facto standard
//# TCP implementations MUST be preserved [Stevens94].
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Congestion on_sack_recovery sets cwnd=ssthresh=half eligible flight with RFC5681 minimum; outstanding limited bytes excluded even after partial ACK. ECN epoch guards prevent second reduction.
//# (4.2) ssthresh = cwnd = (FlightSize / 2) The congestion window (cwnd) and
//# slow start threshold (ssthresh) are reduced to half of FlightSize per
//# [RFC5681]. Additionally, note that [RFC5681] requires that any segments sent
//# as part of the Limited Transmit mechanism not be counted in FlightSize for
//# the purpose of the above equation.
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
//= type=test
//= reason=Non-SACK third DupACK threshold uses flight minus limited_sent; wire assertion flight=24, limited=8, ssthresh=8 at MSS4. Negotiated SACK partial advancing ACK trace additionally retains unacknowledged Limited Transmit exclusion. ECN reduction epoch sharing is separately scoped.
//# When the third duplicate ACK is received, a TCP MUST set ssthresh to no more than the
//# value given in equation (4).
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
//= type=test
//= reason=Non-SACK third DupACK threshold uses flight minus limited_sent; wire assertion flight=24, limited=8, ssthresh=8 at MSS4. Negotiated SACK partial advancing ACK trace additionally retains unacknowledged Limited Transmit exclusion. ECN reduction epoch sharing is separately scoped.
//# When [RFC3042] is in use, additional data sent in limited transmit MUST NOT be included
//# in this calculation.
fn sack_advancing_ack_keeps_unacked_limited_bytes_out_of_reduction() {
    let (mut a, _) = pair(sack_config(128), 100);
    a.write(&[1; 1024]).unwrap();
    for now in 40..44 { packet(&mut a, now); }
    let una = a.snd_una;
    sack_ack(&mut a, 50, una, &[(una.wrapping_add(128).0, una.wrapping_add(256).0)]);
    packet(&mut a, 51);
    sack_ack(&mut a, 52, una, &[(una.wrapping_add(256).0, una.wrapping_add(384).0)]);
    packet(&mut a, 53);
    assert_eq!(a.limited_sent, 256);
    let end = a.snd_nxt;
    sack_ack(&mut a, 54, una.wrapping_add(64), &[(una.wrapping_add(128).0, end.0)]);
    assert!(a.sack_recovery.is_some() && (a.limited_sent, a.congestion.ssthresh()) == (256, 256));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6675#section-5.1
//= type=test
//# RecoveryPoint MUST be set to HighData.
//= https://www.rfc-editor.org/rfc/rfc2018#section-5.1
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Timeout clears scoreboard and RTO sends left edge before acting on fresh SACKs. Implementation satisfies even the original stronger wording; verified erratum 1610 changes MUST to SHOULD, rejected erratum 6602 is not applied.
//# Because the data receiver is allowed to discard SACKed data, when a
//# retransmit timeout occurs the data sender MUST ignore prior SACK information
//# in determining which data to retransmit.
//= https://www.rfc-editor.org/rfc/rfc2018#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Timeout clears advisory ranges; test observes full pipe after timeout.
//# After a retransmit timeout the data sender SHOULD turn off all of the SACKed
//# bits, since the timeout might indicate that the data receiver has reneged.
//= https://www.rfc-editor.org/rfc/rfc2018#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. sack_rto_discards_advice_retransmits_head_and_guards_epoch accepts a valid first SACK block covering snd_una through data_high before RTO, then verifies wire head sequence/payload and guard after timeout clears advice.
//# The data sender MUST retransmit the segment at the left edge of the window
//# after a retransmit timeout, whether or not the SACKed bit is on for that
//# segment.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5.1
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Clears prior advice and sends the head. Erratum 1610 permits a weaker SHOULD but implementation takes conservative clearing path.
//# As a result, [RFC2018] suggests that a TCP sender SHOULD expunge the SACK
//# information gathered from a receiver upon a retransmission timeout (RTO)
//# "since the timeout might indicate that the data receiver has reneged."
//# Additionally, a TCP sender MUST "ignore prior SACK information in
//# determining which data to retransmit." However, since the publication of
//# [RFC2018], this has come to be viewed by some as too strong.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5.1
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Timeout replaces recovery with sack_guard=data_high; fresh SACKs cannot reenter until cumulative boundary is covered. Exclusive boundary equals RFC highest byte plus one.
//# If an RTO occurs during loss recovery as specified in this document,
//# RecoveryPoint MUST be set to HighData.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5.1
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Timeout replaces recovery with sack_guard=data_high; fresh SACKs cannot reenter until cumulative boundary is covered. Exclusive boundary equals RFC highest byte plus one.
//# Further, the new value of RecoveryPoint MUST be preserved and the loss
//# recovery algorithm outlined in this document MUST be terminated.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5.1
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Timeout replaces recovery with sack_guard=data_high; fresh SACKs cannot reenter until cumulative boundary is covered. Exclusive boundary equals RFC highest byte plus one.
//# In addition, a new recovery phase (as described in Section 5) MUST NOT be
//# initiated until HighACK is greater than or equal to the new value of
//# RecoveryPoint.
//= https://www.rfc-editor.org/rfc/rfc6675#section-6
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Optional timer variant uses the shared successful-retransmission commit path. sack_multiloss_selective_recovery_and_transactional_entry asserts exact send_time+rto after both retransmissions, failed-output stability and nonadvancing-SACK nonrestart; sack_rto_discards_advice_retransmits_head_and_guards_epoch checks entry and expiry.
//# Therefore, we give implementers the latitude to use the standard
//# [RFC6298]-style RTO management or, optionally, a more careful variant that
//# re-arms the RTO timer on each retransmission that is sent during recovery
//# MAY be used.
//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//= reason=Negotiated non-RACK/non-PRR SACK RTO clears prior SACK advice.
//# (5.4) Retransmit the earliest segment that has not been acknowledged by the TCP
//# receiver.
fn sack_rto_discards_advice_retransmits_head_and_guards_epoch() {
    let mut a = sack_flight(128, 100, 8);
    let (una, point) = (a.snd_una, a.data_high());
    sack_ack(&mut a, 200, una, &[(una.wrapping_add(128).0, point.0)]);
    let orig_dl = a.rto_deadline;
    small_tx(&mut a, 201, 8);
    assert_eq!(a.rto_deadline, orig_dl);
    packet(&mut a, 201);
    let deadline = 201 + a.rto();
    assert_eq!(a.rto_deadline, Some(deadline));
    sack_ack(&mut a, 202, una, &[(una.0, point.0)]);
    assert_eq!((a.scoreboard.ranges(), a.snd_una, a.rto_deadline), (&[(una, point)][..], una, Some(deadline)));
    a.timeout(deadline).unwrap();
    assert!(a.sack_recovery.is_none() && a.sample.is_none() && (a.sack_guard, a.scoreboard.pipe(una, point, una, 128)) == (Some(point), 1024));
    let b1 = packet(&mut a, deadline);
    assert_eq!((seg_a(&b1).header.sequence, seg_a(&b1).payload), (una.0, &[0x77; 128][..]));
    sack_ack(&mut a, deadline + 1, una, &[(una.wrapping_add(128).0, point.0)]);
    assert!(a.sack_recovery.is_none() && a.send.len() == 1024);
    sack_ack(&mut a, deadline + 2, point, &[]);
    assert!(a.sack_guard.is_none() && a.send.len() == 0);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6675#section-5.1
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Fresh post-RTO SACKs update scoreboard and select missing offset 256 without fast-recovery reentry.
//# Further, a SACK TCP sender SHOULD utilize all SACK information made
//# available during the loss recovery following an RTO.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5.1
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Fresh post-RTO SACKs update scoreboard and select missing offset 256 without fast-recovery reentry.
//# As described in Sections 4 and 5, Update () SHOULD continue to be used
//# appropriately upon receipt of ACKs.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5.1
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Fresh post-RTO SACKs update scoreboard and select missing offset 256 without fast-recovery reentry.
//# In this case, a TCP sender SHOULD use this SACK information when determining
//# what data should be sent in each segment following an RTO.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5.1
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Post-RTO selection fills fresh holes without the normal fast-recovery NextSeg priorities/rescue and stays guarded until old flight is cumulatively covered.
//# The exact algorithm for this selection is not specified in this document
//# (specifically NextSeg () is inappropriate during loss recovery after an
//# RTO).
fn sack_after_rto_uses_fresh_holes_without_reentering_recovery() {
    let mut a = sack_flight(128, 100, 8);
    let (una, point, deadline) = (a.snd_una, a.data_high(), a.rto_deadline.unwrap());
    a.timeout(deadline).unwrap();
    let b1 = packet(&mut a, deadline);
    assert_eq!((seg_a(&b1).header.sequence, seg_a(&b1).payload), (una.0, &[0x77; 128][..]));
    sack_ack(&mut a, deadline + 1, una.wrapping_add(256), &[(una.wrapping_add(384).0, point.0)]);
    assert!(a.sack_recovery.is_none() && a.sack_guard == Some(point));
    let b2 = packet(&mut a, deadline + 2);
    assert_eq!((seg_a(&b2).header.sequence, seg_a(&b2).payload.len()), (una.wrapping_add(256).0, 128));
    no_tx(&mut a, deadline + 3);
    sack_ack(&mut a, deadline + 4, point, &[]);
    assert!(a.sack_post_rto.is_none());
}

#[test]
fn sack_sender_alternating_flight_retains_advice_until_rto() {
    let mut a = sack_flight(128, u32::MAX - 100, 8);
    let (una, end, storage) = (a.snd_una, a.data_high(), a.scoreboard.ranges().as_ptr());
    for i in 0..4 { sack_ack(&mut a, 200 + i as u64, una, &[(una.wrapping_add(256 * i + 128).0, una.wrapping_add(256 * i + 256).0)]); }
    assert!(a.sack_fallback.is_none() && (a.scoreboard.ranges().len(), a.scoreboard.ranges().as_ptr(), a.scoreboard.unsacked_bytes(una, end), a.send.len()) == (4, storage, 512, 1024));
    a.timeout(a.rto_deadline.unwrap()).unwrap();
    assert!(a.scoreboard.ranges().is_empty());
    let deadline = a.now;
    let b1 = packet(&mut a, deadline);
    assert!(seg_a(&b1).header.sequence == una.0 && !seg_a(&b1).payload.is_empty() && a.send.len() == 1024);
    sack_ack(&mut a, deadline + 1, end, &[]);
    assert_eq!(a.send.len(), 0);
}

#[test]
fn sack_sender_misaligned_advice_beyond_the_scoreboard_falls_back() {
    let mut a = sack_flight(128, u32::MAX - 100, 8);
    let (una, end) = (a.snd_una, a.data_high());
    for i in 0..=(a.scoreboard.admitted_entries() / 2) as u32 {
        sack_ack(&mut a, 200 + u64::from(i), una, &[(una.wrapping_add(2 * i + 1).0, una.wrapping_add(2 * i + 2).0)]);
    }
    assert!(a.sack_fallback == Some(end) && a.scoreboard.ranges().is_empty() && a.rack.valid() && a.send.len() == 1024);
    a.timeout(a.rto_deadline.unwrap()).unwrap();
    let deadline = a.now;
    let b1 = packet(&mut a, deadline);
    assert_eq!(seg_a(&b1).header.sequence, una.0);
    sack_ack(&mut a, deadline + 1, end, &[]);
    assert_eq!((a.send.len(), a.sack_fallback), (0, None));
}

#[test]
fn sack_receiver_more_than_64_fragments_survive_failed_output() {
    let (mut a, _) = pair(sack_config(128), 100);
    let (next, una) = (a.receive.next(), a.snd_una);
    for i in 0..64 {
        inject_sack(&mut a, 40 + i as u64, next.wrapping_add(2 * i + 1), una, ACK, 8192, &[1], &[]);
        packet(&mut a, 40 + i as u64);
    }
    inject_sack(&mut a, 110, next.wrapping_add(201), una, ACK, 8192, &[2], &[]);
    assert!(!a.sack_omit && a.receive_used == 65);
    small_tx(&mut a, 111, 8);
    assert!(!a.sack_omit);
    let b1 = packet(&mut a, 111);
    let ack = seg_a(&b1);
    assert_eq!((ack.header.acknowledgment, ack.options.sack_blocks[0]), (next.0, Some((next.wrapping_add(201).0, next.wrapping_add(202).0))));
    inject_sack(&mut a, 112, next, una, ACK, 8192, &[3; 128], &[]);
    let b2 = packet(&mut a, 113);
    assert_eq!((seg_a(&b2).header.acknowledgment, a.read(&mut [0; 128]), a.read(&mut [0; 1])), (next.wrapping_add(128).0, Ok(128), Err(Error::WouldBlock)));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6675#section-4
//= type=test
//= reason=Together with multiloss and speculative/rescue tests, checks the selected sequence ranges and NextSeg priorities.
//# NextSeg () MUST return the
//# sequence number range of the next segment that is to be
//# transmitted, per the following rules:
//= https://www.rfc-editor.org/rfc/rfc6675#section-4
//= type=test
//= reason=Negotiated non-RACK/non-PRR SACK; full-budget and piggybacked-SACK regressions exercise lost/new/speculative/rescue priority. IsLost uses SMSS independently of output clipping; markers commit only after encoding.
//# NextSeg () MUST return the sequence number range of the next segment that is
//# to be transmitted, per the following rules:
//= https://www.rfc-editor.org/rfc/rfc6675#section-4
//= type=test
//= reason=Negotiated non-RACK/non-PRR SACK; full-budget and budget-116 tests send fresh data before nonlost holes and keep RecoveryPoint fixed.
//# (2) If no sequence number 'S2' per rule (1) exists but there exists
//# available unsent data and the receiver's advertised window allows, the
//# sequence range of one segment of up to SMSS octets of previously unsent data
//# starting with sequence number HighData+1 MUST be returned.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated non-RACK/non-PRR SACK; active recovery polls consume pipe/cwnd credit and stop below SMSS; separate limited-transmit regression checks the pre-recovery loop.
//# (C) If cwnd - pipe >= 1 SMSS, the sender SHOULD transmit one or more
//# segments as follows:
//= https://www.rfc-editor.org/rfc/rfc6675#section-2
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. data_high is the exclusive transmitted data edge; new output advances snd_nxt but excludes FIN.
//# "HighData" is the highest sequence number transmitted at a given point.
//= https://www.rfc-editor.org/rfc/rfc6675#section-2
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Recovery pipe bounds output; independent scoreboard per-byte oracle checks computation.
//# "Pipe" is a sender's estimate of the number of bytes outstanding in the
//# network. This is used during recovery for limiting the sender's sending
//# rate. The pipe variable allows TCP to use fundamentally different congestion
//# control than the algorithm specified in [RFC5681]. The congestion control
//# algorithm using the pipe estimate is often referred to as the "pipe
//# algorithm".
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Poll-driven output continues recovery candidates until cwnd credit exhausted.
//# (4.5) In order to take advantage of potential additional available cwnd,
//# proceed to step (C) below.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. ACK below recovery boundary recomputes pipe; test gains credit after partial ACK then sends new data.
//# (B.2) Use SetPipe () to re-calculate the number of octets still in the
//# network.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Successful new data advances exclusive snd_nxt; test checks one-SMSS advance while recovery point remains fixed.
//# (C.3) If any of the data octets sent in (C.1) are above HighData, HighData
//# must be updated to reflect the transmission of previously unsent data.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Non-RACK pipe increments by actual successfully encoded bytes; test fills pipe exactly to cwnd and denies next poll.
//# (C.4) The estimate of the amount of data outstanding in the network must be
//# updated by incrementing pipe by the number of octets transmitted in (C.1).
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. One segment per output poll; successive polls select ranges until credit less than SMSS, equivalent to loop.
//# (C.5) If cwnd - pipe >= 1 SMSS, return to (C.1)
fn sack_nextseg_new_data_precedes_speculative_holes_and_bounds_pipe() {
    let mut a = sack_flight(128, 100, 12);
    let (una, point) = (a.snd_una, a.data_high());
    let ranges = [(una.wrapping_add(128).0, una.wrapping_add(256).0), (una.wrapping_add(512).0, una.wrapping_add(1152).0)];
    a.write(&[9; 128]).unwrap();
    sack_ack(&mut a, 200, una, &ranges);
    for (now, offset) in [(201, 0), (202, 256), (203, 384)] {
        let b1 = packet(&mut a, now);
        let s = seg_a(&b1);
        assert_eq!((a.last_output_ecn(), s.header.flags & CWR, s.header.sequence), (0, 0, una.wrapping_add(offset).0));
    }
    assert_eq!(a.sack_recovery.unwrap().pipe, a.congestion.cwnd());
    no_tx(&mut a, 204);
    sack_ack(&mut a, 210, una.wrapping_add(256), &ranges[1..]);
    let b2 = packet(&mut a, 211);
    let s2 = seg_a(&b2);
    assert_eq!((s2.header.sequence, s2.payload, a.last_output_ecn(), s2.header.flags & CWR != 0, a.ecn_cwr_pending, a.sack_recovery.unwrap().recovery_point, a.snd_nxt), (point.0, &[9; 128][..], 2, true, false, point, point.wrapping_add(128)));
    no_tx(&mut a, 212);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6675#section-4
//= type=test
//= reason=Negotiated non-RACK/non-PRR SACK; full-budget and piggybacked-SACK regressions exercise lost/new/speculative/rescue priority. IsLost uses SMSS independently of output clipping; markers commit only after encoding.
//# NextSeg () MUST return the
//# sequence number range of the next segment that is to be
//# transmitted, per the following rules:
//= https://www.rfc-editor.org/rfc/rfc6675#section-4
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. With no new/lost segment, speculative offset 768 is sent before tail rescue, then high_rxt advances.
//# (3) If the conditions for rules (1) and (2) fail, but there exists an
//# unSACKed sequence number 'S3' that meets the criteria for detecting loss
//# given in steps (1.a) and (1.b) above (specifically excluding step (1.c)),
//# then one segment of up to SMSS octets starting with S3 SHOULD be returned.
//= https://www.rfc-editor.org/rfc/rfc6675#section-4
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Rescue contains the highest outstanding unsacked byte; success sets RescueRxt to fixed recovery boundary, retry does not consume it and a second rescue is denied.
//# If HighACK is greater than RescueRxt (or RescueRxt is undefined), then one
//# segment of up to SMSS octets that MUST include the highest outstanding
//# unSACKed sequence number SHOULD be returned, and RescueRxt set to
//# RecoveryPoint.
//= https://www.rfc-editor.org/rfc/rfc6675#section-4
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Rescue leaves high_rxt unchanged, explicitly asserted.
//# HighRxt MUST NOT be updated.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Successful nonrescue output advances high_rxt; rescue explicitly leaves it unchanged; failed encode does not commit either.
//# (C.2) If any of the data octets sent in (C.1) are below HighData, HighRxt
//# MUST be set to the highest sequence number of the retransmitted segment
//# unless NextSeg () rule (4) was invoked for this retransmission.
//= https://www.rfc-editor.org/rfc/rfc6675#section-9
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Section 9 restates rule (3), not a new algorithm; speculative retransmission is selected and asserted before rescue.
//# Rule (3) of NextSeg() has been changed from MAY to SHOULD, to appropriately
//# reflect the opinion of the authors and working group that it should be left
//# in, rather than out, if an implementor does not have a compelling reason to
//# do otherwise.
//= https://www.rfc-editor.org/rfc/rfc6675#section-2
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. high_rxt is exclusive; only successful nonrescue retransmissions advance it.
//# "HighRxt" is the highest sequence number which has been retransmitted during
//# the current loss recovery phase.
//= https://www.rfc-editor.org/rfc/rfc6675#section-2
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. rescue_rxt grants a single tail retransmission and tracks recovery boundary after success.
//# "RescueRxt" is the highest sequence number which has been optimistically
//# retransmitted to prevent stalling of the ACK clock when there is loss at the
//# end of the window and no new data is available for transmission.
fn sack_nextseg_speculative_then_single_transactional_tail_rescue() {
    for speculative in [false, true] {
        let mut a = sack_flight(128, 100, 8);
        let (una, point) = (a.snd_una, a.data_high());
        sack_ack(&mut a, 200, una, &[(una.wrapping_add(128).0, una.wrapping_add(256).0), (una.wrapping_add(384).0, una.wrapping_add(768).0)]);
        packet(&mut a, 201);
        packet(&mut a, 202);
        no_tx(&mut a, 203);
        let blocks = if speculative { &[(una.wrapping_add(896).0, point.0)][..] } else { &[][..] };
        sack_ack(&mut a, 210, una.wrapping_add(384), blocks);
        if speculative {
            let b1 = packet(&mut a, 211);
            let s1 = seg_a(&b1);
            assert_eq!((s1.header.sequence, s1.payload.len(), a.sack_recovery.unwrap().high_rxt), (una.wrapping_add(768).0, 128, una.wrapping_add(896)));
        }
        let old = a.sack_recovery.unwrap();
        small_tx(&mut a, 212, 8);
        assert_eq!((a.sack_recovery.unwrap().rescue_rxt, a.sack_recovery.unwrap().pipe), (old.rescue_rxt, old.pipe));
        let b2 = packet(&mut a, 212);
        let r = seg_a(&b2);
        assert_eq!((r.header.sequence, r.payload.len(), a.sack_recovery.unwrap().high_rxt, a.sack_recovery.unwrap().rescue_rxt), (una.wrapping_add(if speculative { 768 } else { 896 }).0, 128, old.high_rxt, Some(point)));
        no_tx(&mut a, 213);
        sack_ack(&mut a, 214, una.wrapping_add(512), &[]);
        no_tx(&mut a, 215);
    }
}

#[test]
fn sack_fin_is_not_scoreboard_data_and_remains_rto_retransmittable() {
    let mut a = sack_flight(128, 100, 8);
    a.shutdown().unwrap();
    let b1 = packet(&mut a, 150);
    let fin = seg_a(&b1);
    assert!(fin.header.flags & FIN == FIN && fin.payload.is_empty());
    let (una, data_end) = (a.snd_una, a.fin_sequence.unwrap());
    sack_ack(&mut a, 200, una, &[(una.wrapping_add(128).0, data_end.wrapping_add(1).0)]);
    assert!(a.sack_recovery.is_none());
    sack_ack(&mut a, 201, una, &[(una.wrapping_add(128).0, data_end.0)]);
    assert_eq!(a.sack_recovery.unwrap().recovery_point, data_end);
    let b2 = packet(&mut a, 202);
    assert_eq!(seg_a(&b2).header.flags & FIN, 0);
    sack_ack(&mut a, 203, data_end, &[]);
    assert!(a.sack_recovery.is_none() && (a.send.len(), a.flight()) == (0, 1));
    for now in 204..208 { sack_ack(&mut a, now, data_end, &[(data_end.0, data_end.wrapping_add(1).0)]); }
    assert!(a.sack_recovery.is_none());
    let deadline = a.rto_deadline.unwrap();
    a.timeout(deadline).unwrap();
    let b3 = packet(&mut a, deadline);
    let f2 = seg_a(&b3);
    assert_eq!((f2.header.sequence, f2.header.flags & FIN), (data_end.0, FIN));
    sack_ack(&mut a, deadline + 1, data_end.wrapping_add(1), &[]);
    assert_eq!(a.state, State::FinWait2);
}

#[test]
fn sack_ecn_shares_reduction_but_preserves_loss_retransmit() {
    let mut a = sack_flight(128, 100, 8);
    let (una, point, next) = (a.snd_una, a.data_high(), a.receive.next());
    inject_sack(&mut a, 200, next, una, ACK | ECE, 8192, &[], &[(una.wrapping_add(128).0, point.0)]);
    assert!(a.sack_recovery.is_some() && a.ecn_cwr_pending && (a.congestion.ssthresh(), a.congestion.cwnd()) == (512, 512));
    let b1 = packet(&mut a, 201);
    let s1 = seg_a(&b1);
    assert!(a.ecn_cwr_pending && (s1.header.sequence, s1.header.flags & CWR, a.last_output_ecn()) == (una.0, 0, 0));
    inject_sack(&mut a, 202, next, una, ACK | ECE, 8192, &[], &[(una.wrapping_add(128).0, point.0)]);
    assert_eq!(a.congestion.cwnd(), 512);
    no_tx(&mut a, 203);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Cumulative ACK resets duplicate counter before new SACK evidence increments it; test explicitly observes count one after advancing ACK.
//# If the incoming ACK is a cumulative acknowledgment, the TCP MUST reset
//# DupAcks to zero.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Recovery ACK processing updates scoreboard/pipe and exits on boundary; partial cumulative ACK keeps recovery active without cwnd growth.
//# Once a TCP is in the loss recovery phase, the following procedure MUST be
//# used for each arriving ACK:
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. ACK below recovery boundary updates scoreboard and recomputes recovery.pipe; partial ACK remains in recovery.
//# (B) Upon receipt of an ACK that does not cover RecoveryPoint, the following
//# actions MUST be taken:
//= https://www.rfc-editor.org/rfc/rfc6675#section-2
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. snd_una is the exclusive cumulative edge, equivalent to HighACK+1.
//# "HighACK" is the sequence number of the highest byte of data that has been
//# cumulatively ACKed at a given point.
//= https://www.rfc-editor.org/rfc/rfc6675#section-2
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. duplicate_acks resets on cumulative ACK and increments on new delivery evidence.
//# "DupAcks" is the number of duplicate acknowledgments received since the last
//# cumulative acknowledgment.
//= https://www.rfc-editor.org/rfc/rfc6675#section-2
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Advancing ACK with new SACK evidence remains counted as one duplicate after reset.
//# For the purposes of this specification, we define a "duplicate
//# acknowledgment" as a segment that arrives carrying a SACK block that
//# identifies previously unacknowledged and un-SACKed octets between HighACK
//# and HighData. Note that an ACK which carries new SACK data is counted as a
//# duplicate acknowledgment under this definition even if it carries new data,
//# changes the advertised window, or moves the cumulative acknowledgment point,
//# which is different from the definition of duplicate acknowledgment in
//# [RFC5681].
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Every valid recovery ACK records SACK union before cumulative ACK and recovery state processing.
//# (B.1) Use Update () to record the new SACK information conveyed by the
//# incoming ACK.
fn sack_advancing_ack_resets_count_before_new_evidence_and_partial_cwnd() {
    let mut a = sack_flight(128, 100, 8);
    let una = a.snd_una;
    sack_ack(&mut a, 200, una, &[(una.wrapping_add(128).0, una.wrapping_add(256).0)]);
    assert_eq!(a.duplicate_acks, 1);
    sack_ack(&mut a, 201, una.wrapping_add(17), &[(una.wrapping_add(256).0, una.wrapping_add(384).0)]);
    assert_eq!(a.duplicate_acks, 1);
    sack_ack(&mut a, 202, una.wrapping_add(17), &[(una.wrapping_add(384).0, una.wrapping_add(512).0)]);
    assert!(a.sack_recovery.is_some());
    let cwnd = a.congestion.cwnd();
    packet(&mut a, 203);
    sack_ack(&mut a, 204, una.wrapping_add(30), &[]);
    assert!(a.congestion.cwnd() == cwnd && a.sack_recovery.is_some());
}

#[test]
fn sack_three_blocks_with_timestamps_fit_data_mss_and_path() {
    let (mut a, _) = pair(ConnectionConfig { timestamps: true, send_ip_payload_limit: 148, ..sack_config(128) }, 100);
    let (next, una) = (a.receive.next(), a.snd_una);
    for offset in [10, 30, 50] { inject_sack(&mut a, 40, next.wrapping_add(offset), una, ACK, 8192, &[2; 5], &[]); }
    a.write(&[7; 128]).unwrap();
    let before = (a.now, a.snd_nxt, a.last_timestamp_sent_at, a.ack_pending);
    small_tx(&mut a, 1_000, 147);
    assert_eq!((a.now, a.snd_nxt, a.last_timestamp_sent_at, a.ack_pending), before);
    let b1 = packet(&mut a, 1_000);
    let d = seg_a(&b1);
    assert_eq!((b1.len(), d.raw_options.len(), &d.raw_options[..12], &d.raw_options[12..16]), (148, 40, &[1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0][..], &[1, 1, 5, 26][..]));
    assert_eq!(d.options.sack_blocks[..3], [Some((next.wrapping_add(50).0, next.wrapping_add(55).0)), Some((next.wrapping_add(10).0, next.wrapping_add(15).0)), Some((next.wrapping_add(30).0, next.wrapping_add(35).0))]);
    assert_eq!((d.payload, d.payload.len() + d.raw_options.len()), (&[7; 88][..], 128));
}

#[test]
fn sack_small_mss_ack_report_does_not_starve_data() {
    for (mss, timestamps) in [(8, false), (24, true)] {
        let (mut a, _) = pair(ConnectionConfig { timestamps, ..sack_config(mss) }, 100);
        let (next, una) = (a.receive.next(), a.snd_una);
        inject_sack(&mut a, 40, next.wrapping_add(10), una, ACK, 8192, &[2; 5], &[]);
        a.write(&[1; 8]).unwrap();
        small_tx(&mut a, 41, 20);
        let b1 = packet(&mut a, 41);
        let s1 = seg_a(&b1);
        assert!(s1.payload.is_empty() && s1.options.sack_blocks[0] == Some((next.wrapping_add(10).0, next.wrapping_add(15).0)));
        let b2 = packet(&mut a, 42);
        let s2 = seg_a(&b2);
        assert!(!s2.payload.is_empty() && s2.payload.len() + s2.raw_options.len() <= mss as usize);
    }
}

#[test]
fn sack_only_ack_preserves_pending_rto_retransmission() {
    for (mss, timestamps) in [(8, false), (24, true)] {
        let (mut a, _) = pair(ConnectionConfig { timestamps, ..sack_config(mss) }, 100);
        let una = a.snd_una;
        a.write(&[7; 8]).unwrap();
        let sent = packet(&mut a, 40);
        assert_eq!(seg_a(&sent).payload, &[7; 8]);
        let timeout = a.rto_deadline.unwrap();
        a.timeout(timeout).unwrap();
        assert!(a.retx_pending);
        let next = a.receive.next();
        inject_sack(&mut a, timeout, next.wrapping_add(10), una, ACK, 8192, &[2; 5], &[]);
        small_tx(&mut a, timeout, 20);
        assert!(a.retx_pending);
        let b1 = packet(&mut a, timeout);
        assert!(seg_a(&b1).payload.is_empty() && seg_a(&b1).options.sack_blocks[0].is_some() && a.retx_pending);
        let b2 = packet(&mut a, timeout);
        assert_eq!((seg_a(&b2).header.sequence, seg_a(&b2).payload, a.retx_pending), (una.0, &[7; 8][..], false));
    }
}

#[test]
fn sack_options_leave_path_space_for_probe_and_keepalive_octets() {
    for timestamps in [false, true] {
        for probing in [false, true] {
            let limit = if timestamps { 44 } else { 32 };
            let cfg = ConnectionConfig { timestamps, send_ip_payload_limit: limit, keepalive: Some(KeepaliveConfig { idle_us: 100_000, interval_us: 100_000, probes: 3, send_garbage: true }), ..sack_config(64) };
            let (mut a, _) = pair(cfg, 100);
            if probing { a.write(&[7; 3]).unwrap(); packet(&mut a, 40); }
            let (next, una) = (a.receive.next(), a.snd_una);
            inject_sack(&mut a, 41, next.wrapping_add(10), una, ACK, if probing { 0 } else { 8192 }, &[2; 5], &[]);
            let deadline = if probing { a.loss_timer.map(|(_, d)| d) } else { a.keepalive_deadline }.unwrap();
            a.timeout(deadline).unwrap();
            assert!(if probing { a.probe_pending } else { a.keepalive_pending });
            let b1 = packet(&mut a, deadline);
            assert!(b1.len() <= limit as usize && seg_a(&b1).payload.len() == 1);
        }
    }
}

#[test]
fn sack_rescue_waits_for_tail_to_fit_reopened_window() {
    let mut a = sack_flight(128, 100, 8);
    a.scaling = false;
    let una = a.snd_una;
    sack_ack(&mut a, 200, una, &[(una.wrapping_add(128).0, una.wrapping_add(256).0), (una.wrapping_add(384).0, una.wrapping_add(768).0)]);
    for (now, offset) in [(201, 0), (202, 256)] {
        let b1 = packet(&mut a, now);
        assert_eq!(seg_a(&b1).header.sequence, una.wrapping_add(offset).0);
    }
    let next = a.receive.next();
    inject_sack(&mut a, 210, next, una.wrapping_add(384), ACK, 576, &[], &[]);
    let old = a.sack_recovery.unwrap().rescue_rxt;
    no_tx(&mut a, 211);
    assert_eq!(a.sack_recovery.unwrap().rescue_rxt, old);
    inject_sack(&mut a, 212, next, una.wrapping_add(384), ACK, 8192, &[], &[]);
    let b2 = packet(&mut a, 213);
    assert_eq!((seg_a(&b2).header.sequence, seg_a(&b2).payload.len(), a.sack_recovery.unwrap().rescue_rxt), (una.wrapping_add(896).0, 128, Some(una.wrapping_add(1024))));
}

#[test]
fn sack_post_rto_alternating_losses_fill_cwnd_with_retransmissions() {
    let mut a = sack_flight(128, 100, 8);
    let (una, point, deadline) = (a.snd_una, a.data_high(), a.rto_deadline.unwrap());
    a.timeout(deadline).unwrap();
    packet(&mut a, deadline);
    let ranges = [(384, 512), (640, 768), (896, 1024)].map(|(l, r)| (una.wrapping_add(l).0, una.wrapping_add(r).0));
    sack_ack(&mut a, deadline + 1, una.wrapping_add(256), &ranges);
    assert_eq!(a.congestion.cwnd(), 256);
    for (time, offset) in [(2, 256), (3, 512)] {
        let b1 = packet(&mut a, deadline + time);
        assert_eq!((seg_a(&b1).header.sequence, seg_a(&b1).payload.len()), (una.wrapping_add(offset).0, 128));
    }
    no_tx(&mut a, deadline + 4);
    assert!(a.sack_recovery.is_none() && a.sample.is_none() && (a.sack_guard, a.send.len()) == (Some(point), 768));
    a.write(&[9; 256]).unwrap();
    sack_ack(&mut a, deadline + 5, una.wrapping_add(768), &ranges[2..]);
    assert_eq!(a.congestion.cwnd(), 384);
    for (time, offset) in [(6, 768), (7, 1024), (8, 1152)] {
        let b1 = packet(&mut a, deadline + time);
        assert_eq!((seg_a(&b1).header.sequence, seg_a(&b1).payload.len()), (una.wrapping_add(offset).0, 128));
    }
    assert_eq!(a.post_rto_pipe(), 384);
    no_tx(&mut a, deadline + 9);
    sack_ack(&mut a, deadline + 10, point, &[]);
    assert!(a.sack_post_rto.is_none());
}

#[test]
fn sack_fin_only_input_clears_previous_batched_dsack() {
    let (mut a, _) = pair(sack_config(128), 100);
    let (next, una) = (a.receive.next(), a.snd_una);
    inject_sack(&mut a, 40, next.wrapping_add(10), una, ACK, 8192, &[1; 10], &[]);
    inject_sack(&mut a, 41, next.wrapping_add(12), una, ACK, 8192, &[1; 3], &[]);
    inject_sack(&mut a, 42, next.wrapping_add(30), una, ACK | FIN, 8192, &[], &[]);
    let b1 = packet(&mut a, 43);
    assert_eq!((seg_a(&b1).options.sack_blocks[0], seg_a(&b1).options.sack_blocks[1]), (Some((next.wrapping_add(10).0, next.wrapping_add(20).0)), None));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc2018#section-4
//= type=test
//= reason=Six batched arrivals preserve individual full-report ACK work; failed encoding commits neither report history nor pending anchors, and successful first-block history differs from unreported arrival order.
//# * The SACK option SHOULD be filled out by repeating the most recently
//# reported SACK blocks (based on first SACK blocks in previous SACK options)
//# that are not subsets of a SACK block already included in the SACK option
//# being constructed.
//= https://www.rfc-editor.org/rfc/rfc2018#section-4
//= type=test
//= reason=Six arrivals before output produce six SACK-bearing ACKs within poll-driven work, without collapsing the pending arrival bitmap to one ACK boolean.
//# The receiver SHOULD send an ACK for every valid segment that arrives
//# containing new data, and each of these "duplicate" ACKs SHOULD bear a SACK
//# option.
fn sack_history_and_batched_reports_commit_only_after_encode() {
    for iss in [100, u32::MAX - 100] {
        let (mut a, _) = pair(sack_config(128), iss);
        let (next, una) = (a.receive.next(), a.snd_una);
        let block = |off| Some((next.wrapping_add(off).0, next.wrapping_add(off + 1).0));
        for off in [10, 30, 50, 70, 90, 110] { inject_sack(&mut a, 40, next.wrapping_add(off), una, ACK, 8192, &[1], &[]); }
        let mut firsts = Vec::new();
        for off in [110, 10, 30, 50, 70, 90] {
            let planned = a.receive.sack_blocks(4);
            assert_eq!(planned[0], block(off));
            let before = alloc::format!("{:?}", a.receive);
            small_tx(&mut a, 41, 8);
            assert_eq!((alloc::format!("{:?}", a.receive), a.receive.sack_blocks(4)), (before, planned));
            let b1 = packet(&mut a, 41);
            let r = seg_a(&b1);
            assert_eq!(r.options.sack_blocks, planned);
            firsts.push(r.options.sack_blocks[0]);
            if off == 30 { assert_eq!(r.options.sack_blocks, [block(30), block(10), block(110), block(50)]); }
        }
        assert_eq!(firsts.len(), 6);
        no_tx(&mut a, 41);
        inject_sack(&mut a, 42, next.wrapping_add(130), una, ACK, 8192, &[1], &[]);
        let b2 = packet(&mut a, 42);
        assert_eq!(seg_a(&b2).options.sack_blocks, [block(130), block(90), block(70), block(50)]);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc2018#section-4
//= type=test
//= reason=Full 4/3-slot reports alternate with data at MSS 1/4/12/13; no full report is discarded to make progress, output failure preserves report work, and all payload reaches the wire.
//# * The data receiver SHOULD include as many distinct SACK blocks as possible
//# in the SACK option.
fn sack_full_reports_do_not_starve_low_mss_data() {
    for timestamps in [false, true] {
        for mss in [1, 4, 12, 13] {
            let (mut a, _) = pair(ConnectionConfig { timestamps, ..sack_config(mss) }, 100);
            let (next, una) = (a.receive.next(), a.snd_una);
            for offset in [10, 30, 50, 70, 90, 110] { inject_sack(&mut a, 40, next.wrapping_add(offset), una, ACK, 8192, &[1], &[]); }
            a.write(&[7; 20]).unwrap();
            let (slots, mut sent, mut full) = (if timestamps { 3 } else { 4 }, 0, 0);
            for now in 41..141 {
                small_tx(&mut a, now, 8);
                let b1 = packet(&mut a, now);
                let r = seg_a(&b1);
                if r.payload.is_empty() {
                    assert_eq!(r.options.sack_blocks.iter().flatten().count(), slots, "ts={timestamps} mss={mss} now={now}");
                    full += 1;
                } else {
                    assert!(r.payload.iter().all(|&b| b == 7));
                    sent += r.payload.len();
                    let ack = a.snd_nxt;
                    sack_ack(&mut a, now, ack, &[]);
                }
                if sent == 20 && !a.ack_pending { break; }
            }
            assert!(sent == 20 && full >= 6 && !a.ack_pending);
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
//= type=test
//= reason=Timestamp-valid 128 disjoint bytes are retained across sequence wrap, failed output and bridging, while a PAWS-stale extra byte is rejected rather than fabricated.
//# R5)  Otherwise, treat the segment as a normal in-window,
//# out-of-sequence TCP segment (e.g., queue it for later delivery
//# to the user).
fn timestamp_fragmentation_retains_every_allowed_byte() {
    let (mut a, _) = pair(ConnectionConfig { timestamps: true, receive_capacity: 32768, ..sack_config(128) }, u32::MAX - 100);
    let (next, una) = (a.receive.next(), a.snd_una);
    timestamp_input(&mut a, 39_000, next, una, ACK, Some((40, 0)), b"i");
    assert_eq!(a.read(&mut [0; 1]), Ok(1));
    packet(&mut a, 39_000);
    let next = a.receive.next();
    for offset in (1..256).step_by(2) { timestamp_input(&mut a, 40_000, next.wrapping_add(offset), una, ACK, Some((40, 0)), &[1]); }
    assert_eq!(a.receive_used, 128);
    small_tx(&mut a, 41_000, 8);
    packet(&mut a, 41_000);
    timestamp_input(&mut a, 42_000, next.wrapping_add(300), una, ACK, Some((1, 0)), &[9]);
    assert_eq!(a.receive_used, 128);
    timestamp_input(&mut a, 43_000, next, una, ACK, Some((43, 0)), &[2; 256]);
    assert_eq!(a.receive_used, 256);
    let mut out = [0; 256];
    assert_eq!(a.read(&mut out), Ok(256));
    assert!(out.iter().enumerate().all(|(i, &b)| b == if i % 2 == 0 { 2 } else { 1 }) && a.receive_used == 0);
}

#[test]
fn sack_tiny_mss_option_budget_and_shrink_remain_safe() {
    for mss in [1, 4, 12, 13] {
        let (mut a, _) = pair(sack_config(mss), 100);
        a.scaling = false;
        let (una, next) = (a.snd_una, a.receive.next());
        inject_sack(&mut a, 40, next.wrapping_add(4), una, ACK, 8192, &[2], &[]);
        a.write(&[1; 20]).unwrap();
        let b1 = packet(&mut a, 41);
        let s = seg_a(&b1);
        assert!(s.payload.len() <= mss as usize && s.options.sack_blocks.iter().flatten().count() <= 1);
    }
    let mut a = sack_flight(128, 100, 8);
    a.scaling = false;
    let (una, end, next) = (a.snd_una, a.data_high(), a.receive.next());
    sack_ack(&mut a, 200, una, &[(una.wrapping_add(128).0, end.0)]);
    inject_sack(&mut a, 201, next, una, ACK, 7, &[], &[]);
    let b1 = packet(&mut a, 202);
    assert!(seg_a(&b1).payload.len() == 7 && !a.sack_recovery.unwrap().entry_pending);
    a.lower_mss(32).unwrap();
    assert!(a.mss == 32 && a.rto_deadline.is_some());
}

#[test]
fn sack_future_ack_and_paws_cannot_forge_old_duplicate_evidence() {
    let (mut a, mut b) = pair(ConnectionConfig { timestamps: true, ..sack_config(128) }, 100);
    a.write(&[1; 20]).unwrap();
    let bytes = deliver(&mut a, &mut b, 2_000);
    deliver(&mut b, &mut a, 3_000);
    b.read(&mut [0; 20]).unwrap();
    let old = seg_a(&bytes);
    let future = b.snd_nxt.wrapping_add(1);
    inject_sack(&mut b, 4_000, Seq(old.header.sequence), future, ACK, 8192, &[1; 20], &[]);
    let b1 = packet(&mut b, 4_000);
    assert!(seg_b(&b1).options.sack_blocks.iter().all(Option::is_none));
    (b.ts_recent, b.ts_recent_at) = (100, 4_000);
    b.input(5_000, &old).unwrap();
    let b2 = packet(&mut b, 5_000);
    assert!(seg_b(&b2).options.sack_blocks.iter().all(Option::is_none));
}

#[test]
fn sack_seeded_lossy_reordered_duplex_delivers_and_closes() {
    for seed in [1u64, 17, 0xdead_beef] {
        let (mut a, mut b) = pair(sack_config(128), u32::MAX - 200);
        let left: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
        let right: Vec<u8> = (0..3072).map(|i| (i % 239) as u8).collect();
        a.write(&left).unwrap(); b.write(&right).unwrap();
        a.shutdown().unwrap(); b.shutdown().unwrap();
        let (mut a_read, mut b_read, mut pending, mut rng, mut scratch) = (vec![], vec![], Vec::<(bool, Vec<u8>)>::new(), crate::test_support::Rng(seed), [0; 2048]);
        for tick in 1..20_000 {
            let now = 100 + tick * 10_000;
            for (dir, conn) in [(true, &mut a), (false, &mut b)] {
                if conn.next_deadline().is_some_and(|d| now >= d) { conn.timeout(now).unwrap(); }
                for _ in 0..8 {
                    let Some(len) = conn.transmit(now, &mut scratch).unwrap() else { break; };
                    if rng.next_u64() % 7 != 0 { pending.push((dir, scratch[..len].to_vec())); }
                }
            }
            for _ in 0..4 {
                if pending.is_empty() { break; }
                let idx = rng.next_u64() as usize % pending.len();
                let (dir, bytes) = pending.swap_remove(idx);
                if dir { b.input(now, &seg_a(&bytes)).unwrap(); } else { a.input(now, &seg_b(&bytes)).unwrap(); }
            }
            for (conn, rec) in [(&mut a, &mut a_read), (&mut b, &mut b_read)] {
                while let Ok(n) = conn.read(&mut scratch) { if n == 0 { break; } rec.extend_from_slice(&scratch[..n]); }
            }
            if a_read == right && b_read == left && a.flight() == 0 && b.flight() == 0 { break; }
        }
        assert_eq!((a_read, b_read, a.flight(), b.flight()), (right, left, 0, 0), "seed={seed}");
        assert!(matches!(a.state, State::TimeWait | State::Closed) && matches!(b.state, State::TimeWait | State::Closed));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.2
//= type=test
//# Queue the data for transmission after entering ESTABLISHED state.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.2
//= type=test
//= reason=Handshake SEND queue; focused send_state_matrix_preserves_queue_on_rejection additionally tests exhaustion.
//# Queue the data for transmission after entering ESTABLISHED state. If no space to queue,
//# respond with "error: insufficient resources".
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.1
//= type=test
//= reason=ISS/ISS+1 are checked on committed SYN output; active API enqueues SYN and driver polls, rather than emitting inline.
//# A SYN segment of the form <SEQ=ISS><CTL=SYN> is sent. Set SND.UNA to ISS, SND.NXT to
//# ISS+1, enter SYN-SENT state, and return.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.2
//= type=test
//= reason=Passive constructor consumes SYN sequence, learns peer, and schedules SYN-ACK. SYN text buffering/delivery scope separately cited.
//# Set RCV.NXT to SEG.SEQ+1, IRS is set to SEG.SEQ, and any other control or text should be
//# queued for processing later. ISS should be selected and a SYN segment sent of the form:
//# <SEQ=ISS><ACK=RCV.NXT><CTL=SYN,ACK>
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.2
//= type=test
//= reason=Passive state is SYN-RECEIVED; transmit commits ISS+1 only after SYN-ACK encoding succeeds.
//# SND.NXT is set to ISS+1 and SND.UNA to ISS. The connection state should be changed to
//# SYN-RECEIVED.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.3
//= type=test
//= reason=SYN-ACK establishes active side and schedules ACK, which may carry queued data; no inline output.
//# If SND.UNA > ISS (our SYN has been ACKed), change the connection state to ESTABLISHED,
//# form an ACK segment <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>
fn handshake_queues_sends_until_established() {
    let cfg = config(64, 8);
    let mut a = Connection::active(tuple(), cfg.clone(), 100, 0).unwrap();
    assert_eq!(a.write(b"active"), Ok(6));
    let syn_b = packet(&mut a, 0);
    let syn = seg_a(&syn_b);
    assert!(syn.payload.is_empty() && (a.state(), a.snd_nxt, a.snd_una, syn.header.flags & (SYN | ACK), syn.header.sequence) == (State::SynSent, Seq(101), Seq(100), SYN, 100));
    no_tx(&mut a, 1);
    let mut b = Connection::passive(reverse(tuple()), cfg, 900, 10, &syn).unwrap();
    assert_eq!((b.write(b"passive"), b.irs, b.receive.next(), b.snd_una), (Ok(7), Some(Seq(100)), Seq(101), Seq(900)));
    let sa_b = deliver(&mut b, &mut a, 20);
    let sa = seg_b(&sa_b);
    assert!(sa.payload.is_empty() && (sa.header.flags & (SYN | ACK), sa.header.sequence, sa.header.acknowledgment, b.state(), b.snd_nxt) == (SYN | ACK, 900, 101, State::SynReceived, Seq(901)));
    no_tx(&mut b, 21);
    assert_eq!((a.state(), a.snd_una), (State::Established, Seq(101)));
    let fa_b = deliver(&mut a, &mut b, 30);
    let fa = seg_a(&fa_b);
    assert_eq!((fa.header.flags & (SYN | ACK), fa.header.sequence, fa.header.acknowledgment, fa.payload, b.state()), (ACK, 101, 901, &b"active"[..], State::Established));
    let pb = deliver(&mut b, &mut a, 40);
    assert_eq!(seg_b(&pb).payload, b"passive");
    read_eq(&mut b, b"active");
    read_eq(&mut a, b"passive");
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.3
//= type=test
//# If there are other controls or text in the segment, queue them for
//# processing after the ESTABLISHED state has been reached, return.
fn simultaneous_open_defers_syn_text_and_push_until_established() {
    let mut a = Connection::active(tuple(), config(64, 8), 100, 0).unwrap();
    packet(&mut a, 0);
    inject(&mut a, 10, Seq(u32::MAX - 1), Seq(0), SYN | PSH, 64, b"abc");
    assert!(!a.events_pending() && (a.state(), a.read(&mut [0; 8])) == (State::SynReceived, Err(Error::WouldBlock)));
    let b1 = packet(&mut a, 20);
    let sa = seg_a(&b1);
    assert_eq!((sa.header.flags & (SYN | ACK), sa.header.acknowledgment), (SYN | ACK, u32::MAX));
    inject(&mut a, 30, Seq(2), Seq(101), ACK, 64, b"");
    let ev = a.take_events();
    assert!(a.state() == State::Established && ev.connected && ev.readable && ev.pushed);
    read_eq(&mut a, b"abc");
    assert_eq!(a.read(&mut [0; 8]), Err(Error::WouldBlock));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.4
//= type=test
//# Queue this until all preceding SENDs have been segmentized, then form a
//# FIN segment and send it.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.4
//= type=test
//= reason=SYN precedes queued data, FIN follows it; sequence numbers checked across wrap, handshake_queues_sends_until_established checks SYN consumes one.
//# For sequence number purposes, the SYN is considered to occur before the first actual
//# data octet of the segment in which it occurs, while the FIN is considered to occur after
//# the last actual data octet in a segment in which it occurs.
fn fin_follows_all_queued_sends_across_segments() {
    let (mut a, mut b) = pair(config(64, 4), u32::MAX - 2);
    a.set_nagle(false);
    a.write(b"abcdef").unwrap();
    a.write(b"ghij").unwrap();
    a.shutdown().unwrap();
    for (i, expected) in [&b"abcd"[..], &b"efgh"[..], &b"ij"[..]].into_iter().enumerate() {
        let b1 = deliver(&mut a, &mut b, 40 + i as u64);
        let s = seg_a(&b1);
        assert_eq!((s.payload, s.header.sequence, s.header.flags & FIN != 0), (expected, (u32::MAX - 1).wrapping_add(i as u32 * 4), i == 2));
        assert_eq!((a.state(), b.state()), if i < 2 { (State::Established, State::Established) } else { (State::FinWait1, State::CloseWait) });
    }
    read_eq(&mut b, b"abcdefghij");
    assert_eq!(b.read(&mut [0; 16]), Ok(0));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.4
//= type=test
//= reason=Full IW10 payload flight permits a standalone FIN, but exhausted peer window and zero PRR credit still defer it; failed encoding cannot commit sequence, state or timers.
//# Queue this until all preceding SENDs have been segmentized, then form a
//# FIN segment and send it.
fn standalone_fin_at_full_cwnd_preserves_window_prr_and_output_commit() {
    let cfg = ConnectionConfig { initial_window: InitialWindow::Iw10, nagle: false, ..config(32_768, 1_000) };
    for iss in [100, u32::MAX - 5_000] {
        let (mut a, _) = pair(cfg.clone(), iss);
        assert_eq!(a.congestion.cwnd(), 10_000);
        a.write(&[1; 10_000]).unwrap();
        for _ in 0..10 {
            let b1 = packet(&mut a, 40);
            let s = seg_a(&b1);
            assert_eq!((s.payload.len(), s.header.flags & FIN), (1_000, 0));
        }
        assert_eq!(a.flight(), a.congestion.cwnd());
        a.shutdown().unwrap();
        let (next, window) = (a.snd_nxt, a.snd_wnd);
        for closed_window in [0, a.flight()] {
            a.snd_wnd = closed_window;
            no_tx(&mut a, 50);
            assert_eq!((a.fin_sequence, a.snd_nxt, a.state()), (None, next, State::Established));
        }
        a.snd_wnd = window;
        a.prr = Some(Prr::new(a.rack.diagnostic_packet_counts().unacked));
        assert_eq!(a.prr.unwrap().credit(), 0);
        no_tx(&mut a, 50);
        assert_eq!(a.prr.unwrap().credit(), 0);
        a.prr = None;
        let before = (a.now, a.rto_deadline, a.last_sent, a.fin_sent_at);
        small_tx(&mut a, 50, 19);
        assert_eq!(((a.now, a.rto_deadline, a.last_sent, a.fin_sent_at), a.fin_sequence, a.snd_nxt, a.state()), (before, None, next, State::Established));
        let b1 = packet(&mut a, 50);
        let fin = seg_a(&b1);
        assert!(fin.payload.is_empty() && (fin.header.flags, fin.header.sequence, a.fin_sequence, a.snd_nxt, a.state(), a.congestion.cwnd()) == (FIN | ACK, next.0, Some(next), next.wrapping_add(1), State::FinWait1, 10_000));
        no_tx(&mut a, 50);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# If (SND.WL1 < SEG.SEQ or (SND.WL1 = SEG.SEQ and SND.WL2 =< SEG.ACK)), set
//# SND.WND <- SEG.WND, set SND.WL1 <- SEG.SEQ, and set SND.WL2 <- SEG.ACK.
fn window_updates_order_by_sequence_then_ack() {
    for iss in [100, u32::MAX - 4] {
        let (mut a, _) = pair(config(64, 8), iss);
        a.write(b"abcdefgh").unwrap();
        packet(&mut a, 40);
        let (seq, ack) = (a.receive.next(), a.snd_una);
        for (i, (s, k, w, ok)) in [
            (seq.wrapping_add(1), ack, 40, true), (seq.wrapping_add(1), ack, 41, true),
            (seq.wrapping_add(1), ack.wrapping_add(1), 42, true), (seq.wrapping_add(1), ack, 43, false),
            (seq, ack.wrapping_add(2), 44, false), (seq.wrapping_add(2), ack.wrapping_add(2), 45, true),
        ].into_iter().enumerate() {
            let before = (a.snd_wnd, a.wl1, a.wl2);
            inject(&mut a, 50 + i as u64, s, k, ACK, w, b"");
            assert_eq!((a.snd_wnd, a.wl1, a.wl2), if ok { (u32::from(w), s, k) } else { before });
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# This should not occur since a FIN has been received from the remote side. Ignore
//# the segment text.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//= reason=Closing-state test additionally checks URG after FIN cannot advance the urgent endpoint.
//# This should not occur since a FIN has been received from the remote side. Ignore the
//# URG.
fn text_after_fin_is_ignored_in_closing_states() {
    for closing in [false, true] {
        let (mut a, mut b) = pair(config(64, 8), 100);
        if closing { a.shutdown().unwrap(); packet(&mut a, 40); }
        b.write(b"last").unwrap();
        b.shutdown().unwrap();
        deliver(&mut b, &mut a, 50);
        assert_eq!(a.state(), if closing { State::Closing } else { State::CloseWait });
        for step in 0..2 {
            a.take_events();
            let (next, ack, state, total, urg) = (a.receive.next(), a.snd_una, a.state(), a.received_total, (a.rcv_up, a.urgent_remaining()));
            inject(&mut a, 60 + step * 20, next, ack, ACK | PSH | URG, 64, b"bad");
            assert_eq!(((a.rcv_up, a.urgent_remaining()), a.state(), a.receive.next(), a.received_total, a.receive.readable()), (urg, state, next, total, if step == 0 { 4 } else { 0 }));
            let ev = a.take_events();
            assert!(!ev.readable && !ev.pushed);
            if step == 0 {
                read_eq(&mut a, b"last");
                if closing { let ack = a.snd_nxt; inject(&mut a, 70, next, ack, ACK, 64, b""); assert_eq!(a.state(), State::TimeWait); }
                else { a.shutdown().unwrap(); packet(&mut a, 70); assert_eq!(a.state(), State::LastAck); }
            }
            assert_eq!(a.read(&mut [0; 8]), Ok(0));
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.2.2
//= type=test
//# A TCP implementation MUST include a SWS avoidance algorithm in the receiver
//# (MUST-39).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//= reason=RCV.NXT reflects accepted contiguous bytes and advertised credit; scaled rounding exception scoped in existing SHLD-14 evidence.
//# Once the TCP endpoint takes responsibility for the data, it advances RCV.NXT over the
//# data accepted, and adjusts RCV.WND as appropriate to the current buffer availability.
//# The total of RCV.NXT and RCV.WND should not be reduced.
fn handshake_data_backpressure_partial_reads_and_sequence_wrap() {
    let (mut a, mut b) = pair(config(8, 4), u32::MAX - 2);
    assert_eq!((a.write(b"abcdefghij"), a.write(b"i"), b.read(&mut [0; 1]), b.read(&mut [])), (Ok(8), Err(Error::WouldBlock), Err(Error::WouldBlock), Err(Error::InvalidArgument)));
    deliver(&mut a, &mut b, 40);
    assert!(!b.ack_pending && b.ack_deadline == Some(200_040));
    deliver(&mut a, &mut b, 50);
    assert!(b.ack_pending);
    deliver(&mut b, &mut a, 60);
    assert_eq!((a.acknowledged(), a.take_events().acknowledged, a.write(b"ijkl")), (8, Some(8), Ok(4)));
    read_eq(&mut b, b"ab");
    assert!(!b.ack_pending);
    read_eq(&mut b, b"cd");
    assert!(!b.ack_pending);
    read_eq(&mut b, b"efgh");
    assert!(b.ack_pending);
    deliver(&mut b, &mut a, 70);
    deliver(&mut a, &mut b, 80);
    read_eq(&mut b, b"ijkl");
    assert_eq!(b.received_total, 12);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.4
//= type=test
//# However, there MUST be a way for an application to disable the Nagle algorithm
//# on an individual connection (MUST-17).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.4
//= type=test
//# A TCP implementation SHOULD implement the Nagle algorithm to coalesce short
//# segments (SHLD-7).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.2.1
//= type=test
//# A TCP implementation MUST include a SWS avoidance algorithm in the sender
//# (MUST-38).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.3
//= type=test
//# A TCP endpoint SHOULD implement a delayed ACK (SHLD-18), but an ACK should not
//# be excessively delayed; in particular, the delay MUST be less than 0.5 seconds
//# (MUST-40).
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
//= type=test
//= reason=Receiver role, all recovery profiles. Default 200ms timer; configuration rejects >=500ms. Existing tests assert no early output, timeout at first packet+200ms, and immediate second full-RMSS ACK; caller must service scheduled timeout/poll. Not a guarantee when host ignores deadlines.
//# The delayed ACK algorithm specified in [RFC1122] SHOULD be used by a TCP receiver.
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
//= type=test
//= reason=Receiver role, all recovery profiles. Default 200ms timer; configuration rejects >=500ms. Existing tests assert no early output, timeout at first packet+200ms, and immediate second full-RMSS ACK; caller must service scheduled timeout/poll. Not a guarantee when host ignores deadlines.
//# When using delayed ACKs, a TCP receiver MUST NOT excessively delay acknowledgments.
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
//= type=test
//= reason=Receiver role, all recovery profiles. Default 200ms timer; configuration rejects >=500ms. Existing tests assert no early output, timeout at first packet+200ms, and immediate second full-RMSS ACK; caller must service scheduled timeout/poll. Not a guarantee when host ignores deadlines.
//# Specifically, an ACK SHOULD be generated for at least every second full-sized segment,
//# and MUST be generated within 500 ms of the arrival of the first unacknowledged packet.
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
//= type=test
//= reason=Receiver role, all recovery profiles. Default 200ms timer; configuration rejects >=500ms. Existing tests assert no early output, timeout at first packet+200ms, and immediate second full-RMSS ACK; caller must service scheduled timeout/poll. Not a guarantee when host ignores deadlines.
//# Finally, we repeat that an ACK MUST NOT be delayed for more than 500 ms waiting on a
//# second full-sized segment to arrive.
fn delayed_ack_nagle_and_override_deadlines() {
    let (mut a, mut b) = pair(config(64, 4), 100);
    a.write(b"abcd").unwrap();
    deliver(&mut a, &mut b, 40);
    no_tx(&mut a, 50);
    no_tx(&mut b, 50);
    b.timeout(200_040).unwrap();
    deliver(&mut b, &mut a, 200_040);
    a.write(b"e").unwrap();
    deliver(&mut a, &mut b, 200_050);
    a.write(b"f").unwrap();
    no_tx(&mut a, 200_060);
    a.timeout(700_050).unwrap();
    no_tx(&mut a, 700_050);
    a.set_nagle(false);
    let b1 = packet(&mut a, 700_050);
    assert_eq!(seg_a(&b1).payload, b"f");

    let (mut a, _) = pair(config(64, 4), 100);
    a.set_nagle(false);
    let ack = a.snd_nxt;
    ack_a(&mut a, 40, ack, 2);
    a.write(b"abcdef").unwrap();
    no_tx(&mut a, 50);
    a.timeout(500_040).unwrap();
    let b2 = packet(&mut a, 500_040);
    assert_eq!(seg_a(&b2).payload, b"ab");
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.5
//= type=test
//# A TCP implementation MUST support simultaneous open attempts (MUST- 10).
fn simultaneous_open_and_lost_final_ack() {
    let cfg = config(64, 8);
    let mut a = Connection::active(tuple(), cfg.clone(), 10, 0).unwrap();
    let mut b = Connection::active(reverse(tuple()), cfg, 50, 0).unwrap();
    let (a_syn, b_syn) = (packet(&mut a, 0), packet(&mut b, 0));
    a.input(10, &seg_b(&b_syn)).unwrap();
    b.input(10, &seg_a(&a_syn)).unwrap();
    assert_eq!(a.state(), State::SynReceived);
    let (a_sa, b_sa) = (packet(&mut a, 20), packet(&mut b, 20));
    let (sa, sb) = (seg_a(&a_sa), seg_b(&b_sa));
    assert_eq!((sa.header.sequence, sb.header.sequence, sa.header.flags, sb.header.flags), (10, 50, SYN | ACK | ECE, SYN | ACK | ECE));
    a.input(30, &sb).unwrap();
    b.input(30, &sa).unwrap();
    assert!(a.state() == State::Established && b.state() == State::Established && a.ecn_send() && b.ecn_send());
    let _lost = packet(&mut a, 40);
    a.input(50, &sb).unwrap();
    let ack = packet(&mut a, 50);
    assert_eq!((seg_a(&ack).header.flags, a.snd_nxt), (ACK, Seq(11)));
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
//= type=test
//# The following procedure MUST be used to handle excessive retransmissions of data
//# segments (MUST-20):
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
//= type=test
//# SYN retransmissions MUST be handled in the general way just described for data
//# retransmissions, including notification of the application layer.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
//= type=test
//# (e) TCP implementations SHOULD inform the application of the delivery problem
//# (unless such information has been disabled by the application; see the
//# "Asynchronous Reports" section (Section 3.9.1.8)), when R1 is reached and before R2
//# (SHLD-9).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
//= type=test
//# The value of R2 SHOULD correspond to at least 100 seconds (SHLD-11).
#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.8
//= type=test
//= reason=Default SYN/data R2 terminal behavior; the send queue is freed at the timeout, received data and the terminal handle at release; timer servicing belongs to driver; explicit application stall timeout is separate.
//# For any state if the user timeout expires, flush all queues, signal the user "error:
//# connection aborted due to user timeout" in general and for any outstanding calls, delete
//# the TCB, enter the CLOSED state, and return.
fn syn_and_data_failures_warn_before_default_r2_expires() {
    for handshake in [true, false] {
        let cfg = config(64, 8);
        assert!(cfg.user_timeout_us >= 100_000_000);
        let mut a = if handshake { Connection::active(tuple(), cfg, 100, 0).unwrap() } else { pair(cfg, 100).0 };
        a.take_events();
        if !handshake { a.write(b"lost").unwrap(); }
        let orig_b = packet(&mut a, 40);
        let orig = seg_a(&orig_b);
        for attempt in 0..3 {
            let dl = a.rto_deadline.unwrap();
            a.timeout(dl).unwrap();
            assert_eq!((a.take_events().retransmission_warning, a.take_route_advice()), (attempt == 2, attempt == 2));
            assert_ne!(a.state(), State::Closed);
            let rb = packet(&mut a, dl);
            let r = seg_a(&rb);
            assert_eq!((r.header.sequence, r.payload, r.header.flags & SYN), (orig.header.sequence, orig.payload, orig.header.flags & SYN));
        }
        let dl = a.user_deadline().unwrap();
        a.timeout(dl - 1).unwrap();
        assert_ne!(a.state(), State::Closed);
        a.timeout(dl).unwrap();
        assert_eq!(a.take_events().closed, Some(CloseReason::TimedOut));
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.2
//= type=test
//# The transmitter SHOULD collapse successive bits when it packetizes data, to send
//# the largest possible segment (SHLD-27).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.2
//= type=test
//# However, a TCP implementation SHOULD send a maximum-sized segment whenever
//# possible (SHLD-28) to improve performance (see Section 3.8.6.2.1).
#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.2
//= type=test
//= reason=FIFO byte queue across successive writes, not per-write completion records.
//# Multiple SENDs are served in first come, first served order, so the TCP endpoint will
//# queue those it cannot service immediately.
fn successive_writes_coalesce_to_mss_and_push_the_final_segment() {
    let (mut a, _) = pair(config(64, 8), 100);
    a.set_nagle(false);
    for bytes in [&b"ab"[..], &b"cdef"[..], &b"ghijk"[..]] { assert_eq!(a.write(bytes), Ok(bytes.len())); }
    for expected in [&b"abcdefgh"[..], &b"ijk"[..]] {
        let b1 = packet(&mut a, 40);
        let s = seg_a(&b1);
        assert!(s.payload == expected && s.header.flags & PSH != 0);
    }
    no_tx(&mut a, 40);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.2
//= type=test
//= reason=Scaling-capable endpoint offers WS in active SYN and echoes only peer-offered WS in passive SYN-ACK; scale fixed for connection.
//# The three-byte Window Scale option MAY be sent in a <SYN> segment by
//# a TCP.
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.2
//= type=test
//= reason=Scaling-capable endpoint offers WS in active SYN and echoes only peer-offered WS in passive SYN-ACK; scale fixed for connection.
//# Thus, a TCP that is prepared to scale windows SHOULD send the option,
//# even if its own scale factor is 1 and the exponent 0.
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.2
//= type=test
//= reason=Scaling-capable endpoint offers WS in active SYN and echoes only peer-offered WS in passive SYN-ACK; scale fixed for connection.
//# This option MAY be sent in an initial <SYN> segment (i.e., a segment
//# with the SYN bit on and the ACK bit off).
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.2
//= type=test
//= reason=Scaling-capable endpoint offers WS in active SYN and echoes only peer-offered WS in passive SYN-ACK; scale fixed for connection.
//# If a Window Scale option
//# was received in the initial <SYN> segment, then this option MAY be
//# sent in the <SYN,ACK> segment.
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.3
//= type=test
//= reason=SYN-only WS output sends capacity-derived local_scale, including passive echo after peer offer; selected R=2 is asserted on wire.
//# o  If a TCP receives a <SYN> segment containing a Window Scale
//# option, it SHOULD send its own Window Scale option in the
//# <SYN,ACK> segment.
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.3
//= type=test
//= reason=SYN-only WS output sends capacity-derived local_scale, including passive echo after peer offer; selected R=2 is asserted on wire.
//# o  The Window Scale option MUST be sent with shift.cnt = R, where R
//# is the value that the TCP would like to use for its receive
//# window.
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.1
//= type=test
//= reason=Wire tests inject changed WS on established data/ACK, including zero/nonzero/absent negotiation, and assert fixed shifts, unchanged effective window expansion and no outgoing non-SYN WS.
//# This option is sent only in a <SYN> segment (a
//# segment with the SYN bit on), hence the window scale is fixed in each
//# direction when a connection is opened.
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.2
//= type=test
//= reason=WS wire kind fixed at 3 in SYN layout; independent option parser/clamp assertions use literal kind 3.
//# Kind: 3
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.2
//= type=test
//= reason=WS emits [NOP,3,3,local_scale], parser only accepts option length 3.
//# Length: 3 bytes
fn syn_option_layout_and_short_output_are_transactional() {
    for (synack, scaling) in [(false, true), (true, false), (true, true)] {
        for local_ts in [false, true] {
            for peer_ts in [false, true] {
                if !synack && peer_ts { continue; }
                for (local_sack, peer_sack) in [(false, false), (false, true), (true, false), (true, true)] {
                    let cfg = ConnectionConfig {
                        ecn: false, receive_ip_payload_limit: 200, sack: local_sack, timestamps: local_ts,
                        send_ip_payload_limit: match (local_ts, local_sack) { (true, true) => 44, (true, false) => 40, (false, true) => 32, (false, false) => 28 },
                        ..config(131072, 300)
                    };
                    let mut c = if synack {
                        let mut opts = vec![2, 4, 1, 44];
                        if peer_sack { opts.extend_from_slice(&[1, 1, 4, 2]); }
                        if scaling { opts.extend_from_slice(&[1, 3, 3, 7]); }
                        if peer_ts { opts.extend_from_slice(&[1, 1, 8, 10, 0, 0, 0, 2, 0, 0, 0, 0]); }
                        let (mut input, m) = ([0; 60], ip(reverse(tuple())));
                        let n = wire::encode(m, hdr_b(900, 0, SYN, 65535), &opts, &[], &mut input).unwrap();
                        Connection::passive(tuple(), cfg, 100, 3_000, &wire::parse(m, &input[..n]).unwrap()).unwrap()
                    } else { Connection::active(tuple(), cfg, 100, 3_000).unwrap() };
                    let (timestamps, sack_offer) = (local_ts && (!synack || peer_ts), local_sack && (!synack || peer_sack));
                    let mut expected = vec![2, 4, 0, 180];
                    if timestamps {
                        expected.extend_from_slice(if sack_offer { &[4, 2, 8, 10] } else { &[1, 1, 8, 10] });
                        expected.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, if synack { 2 } else { 0 }]);
                    } else if sack_offer { expected.extend_from_slice(&[1, 1, 4, 2]); }
                    if scaling { expected.extend_from_slice(&[1, 3, 3, 2]); }
                    let size = 20 + expected.len();
                    let snap = |c: &Connection| (c.now, c.snd_nxt, c.last_sent, c.last_ack_sent, c.advertised_edge, c.ts_recent, c.last_timestamp_sent_at, c.sample, c.next_deadline(), c.syn_pending, (c.ack_pending, c.sack_receive, c.sack_send, c.timestamps, c.scaling, c.state));
                    let before = snap(&c);
                    for len in 0..size {
                        let mut short = vec![0xa5; len];
                        assert_eq!(c.transmit(4_000, &mut short), Err(Error::OutputTooSmall));
                        assert!(short.iter().all(|&b| b == 0xa5) && snap(&c) == before);
                    }
                    let mut out = vec![0; size];
                    assert_eq!(c.transmit(4_000, &mut out), Ok(Some(size)));
                    let s = seg_a(&out);
                    assert_eq!((s.raw_options, s.header.flags, s.header.window, s.options.mss, s.options.window_scale, s.options.timestamps, s.options.sack_permitted, c.sack_receive), (expected.as_slice(), SYN | if synack { ACK } else { 0 }, 65535, Some(180), scaling.then_some(2), timestamps.then_some((4, if synack { 2 } else { 0 })), sack_offer, sack_offer));
                    assert!(s.payload.is_empty() && !c.syn_pending);
                }
            }
        }
    }
}

#[test]
fn output_small_and_none_do_not_commit_protocol_state() {
    let mut a = Connection::active(tuple(), config(64, 8), 42, 0).unwrap();
    let before = (a.snd_nxt, a.next_deadline(), a.now, a.advertised_edge);
    small_tx(&mut a, 100, 27);
    assert!(a.syn_pending && (a.snd_nxt, a.next_deadline(), a.now, a.advertised_edge) == before);
    assert_eq!(a.write(b"queued"), Ok(6));
    let b1 = packet(&mut a, 100);
    assert!(seg_a(&b1).payload.is_empty());
    let before = (a.snd_nxt, a.next_deadline(), a.now);
    no_tx(&mut a, 200);
    assert_eq!((a.snd_nxt, a.next_deadline(), a.now), before);
    //= https://www.rfc-editor.org/rfc/rfc7323#section-5.4
    //= type=test
    //= reason=Every input/transmit checks nondecreasing Instant, TSval derived by fixed selected local tick scaling (default milliseconds) modulo2^32; repeated Instant intentionally repeats TSval. Physical rate/precision remain caller obligations; endpoint timestamp half-range gap checks are separate.
    //# The PAWS mechanism also puts a strong monotonicity requirement on the
    //# sender's timestamp clock.
    assert_eq!(a.transmit(99, &mut [0; 128]), Err(Error::TimeWentBackwards));
    let (mut a, _) = pair(config(64, 8), 42);
    a.write(b"data").unwrap();
    let before = (a.snd_nxt, a.next_deadline(), a.now, a.advertised_edge);
    small_tx(&mut a, 100, 23);
    assert_eq!((a.snd_nxt, a.next_deadline(), a.now, a.advertised_edge), before);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.8
//= type=test
//# For any state if the retransmission timeout expires on a segment in the
//# retransmission queue, send the segment at the front of the retransmission
//# queue again, reinitialize the retransmission timer, and return.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//= reason=Partial cumulative ACK removes only covered bytes and reports progress; future ACK rejection additionally in rfc5961_ack_bounds_are_inclusive_and_reject_all_incoming_side_effects.
//# If SND.UNA < SEG.ACK =< SND.NXT, then set SND.UNA <- SEG.ACK. Any segments on the
//# retransmission queue that are thereby entirely acknowledged are removed. Users should
//# receive positive acknowledgments for buffers that have been SENT and fully acknowledged
//# (i.e., SEND buffer should be returned with "ok" response). If the ACK is a duplicate
//# (SEG.ACK =< SND.UNA), it can be ignored. If the ACK acks something not yet sent (SEG.ACK
//# > SND.NXT), then send an ACK, drop the segment, and return.
//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//= reason=Partial-ACK/wrap trace verifies successful emission times and original packet boundaries; rto_variable_packets_partial_ack_fresh_tail_and_failed_output also covers configured floors and SACK/RACK.
//# An implementation MUST manage the retransmission timer(s) in such a way that a segment
//# is never retransmitted too early, i.e., less than one RTO after the previous
//# transmission of that segment.
//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//= reason=Ordinary non-SACK RTO with partial cumulative ACK and sequence wrap.
//# (5.5) The host MUST set RTO <- RTO * 2 ("back off the timer").
//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//= reason=Partial-ACK/wrap trace verifies successful emission times and original packet boundaries; rto_variable_packets_partial_ack_fresh_tail_and_failed_output also covers configured floors and SACK/RACK.
//# (5.1) Every time a packet containing data is sent (including a retransmission), if the
//# timer is not running, start it running so that it will expire after RTO seconds (for
//# the current value of RTO).
//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//= reason=Ordinary non-SACK RTO with partial cumulative ACK and sequence wrap.
//# (5.2) When all outstanding data has been acknowledged, turn off the retransmission
//# timer.
//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//= reason=Partial-ACK/wrap trace verifies successful emission times and original packet boundaries; rto_variable_packets_partial_ack_fresh_tail_and_failed_output also covers configured floors and SACK/RACK.
//# (5.3) When an ACK is received that acknowledges new data, restart the retransmission
//# timer so that it will expire after RTO seconds (for the current value of RTO).
//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//= reason=Ordinary non-SACK RTO with partial cumulative ACK and sequence wrap.
//# (5.4) Retransmit the earliest segment that has not been acknowledged by the TCP
//# receiver.
//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//= reason=Ordinary non-SACK RTO with partial cumulative ACK and sequence wrap.
//# (5.6) Start the retransmission timer, such that it expires after RTO seconds (for the
//# value of RTO after the doubling operation outlined in 5.5).
fn retransmission_uses_partial_ack_base_and_never_sends_unsent_tail() {
    let (mut a, mut b) = pair(config(64, 8), u32::MAX - 4);
    a.set_nagle(false);
    a.write(b"abcdefghijk").unwrap();
    let _lost = packet(&mut a, 40);
    let ack = a.send_base.wrapping_add(3);
    ack_a(&mut a, 50, ack, 64);
    let high = a.snd_nxt;
    assert_eq!((a.acknowledged(), a.rto_deadline), (3, Some(50 + a.rto())));
    ack_a(&mut a, 60, ack, 64);
    let dl = a.rto_deadline.unwrap();
    assert_eq!(dl, 50 + a.rto());
    a.timeout(dl - 1).unwrap();
    assert!(!a.retx_pending);
    a.timeout(dl).unwrap();
    assert!(a.retx_pending && a.snd_nxt == high);
    let before = a.next_deadline();
    small_tx(&mut a, dl, 24);
    assert!(a.retx_pending && a.next_deadline() == before);
    let b1 = packet(&mut a, dl);
    let r = seg_a(&b1);
    assert_eq!((r.header.sequence, r.payload, a.snd_nxt, a.sample.is_none()), (ack.0, &b"defgh"[..], high, true));
    assert!(a.rto() >= 2_000_000 && a.rto_deadline == Some(dl + a.rto()));
    let (interval, second) = (a.rto(), dl + a.rto());
    a.timeout(second - 1).unwrap();
    let fresh = packet(&mut a, second - 1);
    assert_eq!((seg_a(&fresh).header.sequence, seg_a(&fresh).payload, a.rto_deadline, a.retx_pending), (high.0, &b"ijk"[..], Some(second), false));
    a.timeout(second).unwrap();
    let b2 = packet(&mut a, second);
    assert_eq!((seg_a(&b2).header.sequence, seg_a(&b2).payload, second - dl, a.rto_deadline), (ack.0, &b"defgh"[..], interval, Some(second + a.rto())));

    let (mut c, mut d) = pair(config(64, 8), 100);
    c.write(b"lost").unwrap();
    let _lost = packet(&mut c, 40);
    let dl = c.rto_deadline.unwrap();
    c.timeout(dl).unwrap();
    deliver(&mut c, &mut d, dl);
    d.timeout(dl + 200_000).unwrap();
    deliver(&mut d, &mut c, dl + 200_000);
    assert_eq!((c.acknowledged(), c.rto_deadline, d.read(&mut [0; 4]), b.read(&mut [0; 1])), (4, None, Ok(4), Err(Error::WouldBlock)));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.6
//= type=test
//# The user who CLOSEs may continue to RECEIVE until the TCP receiver is told that
//# the remote peer has CLOSED also.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# if the FIN segment is now acknowledged, then enter FIN- WAIT-2 and continue
//# processing in that state.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# The only thing that can arrive in this state is a retransmission of the remote
//# FIN. Acknowledge it, and restart the 2 MSL timeout.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# If our FIN is now acknowledged, delete the TCB, enter the CLOSED
//# state, and return.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.2
//= type=test
//# Return "error: connection closing" and do not service request.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.4
//= type=test
//= reason=CLOSE-WAIT sends final reply data with FIN and enters LAST-ACK only on committed output.
//# Queue this request until all preceding SENDs have been segmentized; then send a FIN
//# segment, enter LAST-ACK state.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//= reason=FIN advances receive sequence and half_closed event, sends ACK, preserves buffered bytes for subsequent read.
//# If the FIN bit is set, signal the user "connection closing" and return any pending
//# RECEIVEs with same message, advance RCV.NXT over the FIN, and send an acknowledgment for
//# the FIN. Note that FIN implies PUSH for any segment text not yet delivered to the user.
fn fin_half_close_time_wait_and_duplicate_fin_restart() {
    let (mut a, mut b) = pair(config(64, 8), 100);
    a.write(b"last").unwrap();
    a.shutdown().unwrap();
    assert_eq!(a.write(b"no"), Err(Error::InvalidState));
    deliver(&mut a, &mut b, 40);
    assert_eq!((a.state(), a.write(b"no"), a.send.len(), b.state()), (State::FinWait1, Err(Error::InvalidState), 4, State::CloseWait));
    let ev = b.take_events();
    assert!(ev.readable && ev.half_closed && (b.read(&mut [0; 8]), b.read(&mut [0; 8])) == (Ok(4), Ok(0)));
    deliver(&mut b, &mut a, 50);
    assert_eq!((a.state(), a.write(b"no"), a.send.len()), (State::FinWait2, Err(Error::InvalidState), 0));
    b.write(b"reply").unwrap();
    b.shutdown().unwrap();
    let fin = deliver(&mut b, &mut a, 60);
    assert_eq!((b.state(), b.write(b"no"), b.send.len(), a.state(), a.write(b"no"), a.send.len(), a.take_events().closed), (State::LastAck, Err(Error::InvalidState), 5, State::TimeWait, Err(Error::InvalidState), 0, Some(CloseReason::Normal)));
    let deadline = a.next_deadline().unwrap();
    a.input(70, &seg_b(&fin)).unwrap();
    assert_eq!((deadline, a.next_deadline()), (60 + 120_000_000, Some(70 + 120_000_000)));
    deliver(&mut a, &mut b, 80);
    assert_eq!((b.state(), b.close_reason(), b.next_deadline()), (State::Closed, Some(CloseReason::Normal), None));
    no_tx(&mut b, 80);
    assert_eq!((a.read(&mut [0; 8]), a.read(&mut [0; 8])), (Ok(5), Ok(0)));
    a.timeout(deadline).unwrap();
    assert_eq!(a.state(), State::TimeWait);
    a.timeout(a.next_deadline().unwrap()).unwrap();
    assert_eq!(a.state(), State::Closed);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# if the ACK acknowledges our FIN, then enter the TIME-WAIT state;
//# otherwise, ignore the segment.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//= reason=Unacknowledged local FIN enters CLOSING; fin_half_close_time_wait_and_duplicate_fin_restart covers acknowledged branch and timer cancellation.
//# If our FIN has been ACKed (perhaps in this segment), then enter TIME-WAIT, start the
//# time-wait timer, turn off the other timers; otherwise, enter the CLOSING state.
fn simultaneous_close_and_fin_retransmission() {
    let (mut a, mut b) = pair(config(64, 8), 100);
    a.shutdown().unwrap(); b.shutdown().unwrap();
    let (af, bf) = (packet(&mut a, 40), packet(&mut b, 40));
    a.input(50, &seg_b(&bf)).unwrap(); b.input(50, &seg_a(&af)).unwrap();
    assert_eq!((a.state(), b.state(), a.write(b"no"), a.send.len()), (State::Closing, State::Closing, Err(Error::InvalidState), 0));
    let una = a.snd_una;
    ack_a(&mut a, 55, una, 64);
    assert_eq!((a.state(), a.time_wait_deadline), (State::Closing, None));
    let _lost = packet(&mut b, 60);
    deliver(&mut a, &mut b, 60);
    assert_eq!(b.state(), State::TimeWait);
    let dl = a.rto_deadline.unwrap();
    a.timeout(dl).unwrap();
    let fin = deliver(&mut a, &mut b, dl);
    assert_ne!(seg_a(&fin).header.flags & FIN, 0);
    deliver(&mut b, &mut a, dl);
    assert_eq!(a.state(), State::TimeWait);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# if the ACK acknowledges our FIN, then enter the TIME-WAIT state;
//# otherwise, ignore the segment.
fn closing_enters_time_wait_without_second_ack() {
    let (mut a, mut b) = pair(config(64, 8), 100);
    a.shutdown().unwrap(); b.shutdown().unwrap();
    let (af, bf) = (packet(&mut a, 40), packet(&mut b, 40));
    a.input(50, &seg_b(&bf)).unwrap(); b.input(50, &seg_a(&af)).unwrap();
    assert_eq!((a.state(), b.state()), (State::Closing, State::Closing));
    let (a_ack, b_ack) = (packet(&mut a, 50), packet(&mut b, 50));
    assert!(seg_a(&a_ack).header.flags == ACK && seg_a(&a_ack).payload.is_empty() && seg_b(&b_ack).header.flags == ACK && seg_b(&b_ack).payload.is_empty());
    no_tx(&mut a, 50); no_tx(&mut b, 50);
    a.input(60, &seg_b(&b_ack)).unwrap(); b.input(60, &seg_a(&a_ack)).unwrap();
    assert_eq!((a.state(), b.state()), (State::TimeWait, State::TimeWait));
    no_tx(&mut a, 60); no_tx(&mut b, 60);
}

#[test]
fn fin_wait2_fin_enters_time_wait_with_one_ack() {
    let (mut a, mut b) = pair(config(64, 8), 100);
    a.shutdown().unwrap();
    deliver(&mut a, &mut b, 40);
    deliver(&mut b, &mut a, 50);
    assert_eq!(a.state(), State::FinWait2);
    b.shutdown().unwrap();
    let fin_b = deliver(&mut b, &mut a, 60);
    assert_eq!(a.state(), State::TimeWait);
    let ack_b = packet(&mut a, 60);
    let (ack, fin) = (seg_a(&ack_b), seg_b(&fin_b));
    assert_eq!((fin.header.flags & FIN, ack.header.flags, ack.header.acknowledgment), (FIN, ACK, fin.header.sequence.wrapping_add(1)));
    no_tx(&mut a, 60);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# 3) If the RST bit is set and the sequence number does not exactly match the
//# next expected sequence value, yet is within the current receive window, TCP
//# endpoints MUST send an acknowledgment (challenge ACK):
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# After sending the challenge ACK, TCP endpoints MUST drop the unacceptable
//# segment and stop processing the incoming packet further.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# if the ACK bit is off, drop the segment and return
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.3
//= type=test
//= reason=ACK-only/text without SYN cannot establish a SYN-SENT connection.
//# Fifth, if neither of the SYN or RST bits is set, then drop the segment and return.
fn invalid_ack_reset_and_unsynchronized_text_are_not_processed() {
    let (mut a, _) = pair(config(64, 8), 100);
    a.write(b"retained").unwrap();
    packet(&mut a, 40);
    let (next, high) = (a.receive.next(), a.snd_nxt);
    inject(&mut a, 50, next, high.wrapping_add(1), ACK, 0, b"bad");
    assert_eq!((a.send.len(), a.receive.readable(), a.snd_wnd), (8, 0, 64));
    packet(&mut a, 55);
    inject(&mut a, 60, next, high, FIN | PSH, 0, b"bad");
    assert!(!a.events_pending() && (a.receive.readable(), a.receive.next(), a.state(), a.send.len(), a.snd_wnd) == (0, next, State::Established, 8, 64));
    no_tx(&mut a, 60);
    inject(&mut a, 70, next.wrapping_add(64), high, RST | ACK, 0, b"");
    assert!(a.state() == State::Established && !a.ack_pending);
    inject(&mut a, 80, next.wrapping_add(1), high, RST | ACK, 0, b"rejected");
    assert!(a.challenge_ack_pending && (a.state(), a.receive.readable(), a.receive.next(), a.send.len()) == (State::Established, 0, next, 8));
    let r1 = packet(&mut a, 80);
    assert_eq!((seg_a(&r1).header.flags, seg_a(&r1).header.acknowledgment), (ACK, next.0));
    inject(&mut a, 85, next, high, ACK, 64, b"x");
    read_eq(&mut a, b"x");
    let next = a.receive.next();
    inject(&mut a, 90, next, high.wrapping_add(999), RST | ACK, 0, b"");
    assert_eq!((a.close_reason(), a.state()), (Some(CloseReason::Reset), State::Closed));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.3
//= type=test
//# Otherwise (no ACK), drop the segment and return.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.3
//= type=test
//# If SEG.ACK =< ISS or SEG.ACK > SND.NXT, send a reset (unless the RST bit
//# is set, if so drop the segment and return)
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.3
//= type=test
//= reason=SYN-SENT validates ACK before RST; no response to unacceptable RST. Erratum 8167 remains separate.
//# If SEG.ACK =< ISS or SEG.ACK > SND.NXT, send a reset (unless the RST bit is set, if so
//# drop the segment and return) <SEQ=SEG.ACK><CTL=RST>
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.3
//= type=test
//= reason=SYN-SENT reset acceptance uses ACK of SYN, not RCV.NXT; terminal reason distinguishes reset.
//# If the ACK was acceptable, then signal to the user "error: connection reset", drop the
//# segment, enter CLOSED state, delete TCB, and return. Otherwise (no ACK), drop the
//# segment and return.
//= https://www.rfc-editor.org/rfc/rfc5961#section-1.1
//= type=test
//= reason=All three defenses are selected for ordinary endpoint operation; RST/SYN/ACK assertion matrices establish the operative behavior, not cryptographic/on-path protection or administrator threat assessment.
//# The mitigations suggested in this document
//# SHOULD be implemented in devices that regularly need to maintain TCP
//# connections of the kind most vulnerable to the attacks described in
//# this document.
// Actor/condition: TCP endpoint; selected blind-attack mitigation.
//= https://www.rfc-editor.org/rfc/rfc5961#section-1.1
//= type=test
//= reason=All three defenses are selected for ordinary endpoint operation; RST/SYN/ACK assertion matrices establish the operative behavior, not cryptographic/on-path protection or administrator threat assessment.
//# These mitigations
//# MAY be implemented in other cases.
// Actor/condition: TCP endpoint; selected blind-attack mitigation.
//= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
//= type=test
//= reason=SYN-SENT reset validation assertion matrix includes arbitrary peer sequences, invalid/missing ACK silence and valid reset closure.
//# In all
//# other cases the receiver MUST silently discard the segment.
// Actor/condition: TCP endpoint; SYN-SENT reset validation.
fn syn_sent_resets_require_ack_and_abort_outputs_once() {
    for iss in [100u32, u32::MAX] {
        for sequence in [0, 0x1234_5678, u32::MAX] {
            let mut a = Connection::active(tuple(), config(64, 8), iss, 0).unwrap();
            packet(&mut a, 0);
            for (flags, ack) in [(RST, iss.wrapping_add(1)), (RST | ACK, iss), (RST | ACK, iss.wrapping_add(2))] {
                inject(&mut a, 10, Seq(sequence), Seq(ack), flags, 0, b"");
                assert_eq!(a.state(), State::SynSent);
                no_tx(&mut a, 10);
            }
            for ack in [iss.wrapping_sub(1), iss, iss.wrapping_add(2)] {
                inject(&mut a, 15, Seq(sequence), Seq(ack), SYN | ACK, 64, b"bad");
                let b1 = packet(&mut a, 15);
                let r = seg_a(&b1);
                assert!(r.payload.is_empty() && !a.events_pending() && (r.header.flags, r.header.sequence, a.state(), a.snd_una, a.snd_nxt, a.irs, a.receive.readable()) == (RST, ack, State::SynSent, Seq(iss), Seq(iss.wrapping_add(1)), None, 0));
                no_tx(&mut a, 15);
            }
            inject(&mut a, 20, Seq(sequence), Seq(iss.wrapping_add(1)), RST | ACK, 0, b"");
            assert_eq!((a.state(), a.close_reason()), (State::Closed, Some(CloseReason::Reset)));
            no_tx(&mut a, 20);
        }
    }
    let (mut a, mut b) = pair(config(64, 8), 100);
    a.abort();
    assert_eq!((a.state(), a.close_reason()), (State::Closed, Some(CloseReason::Aborted)));
    small_tx(&mut a, 40, 1);
    deliver(&mut a, &mut b, 40);
    assert_eq!(b.close_reason(), Some(CloseReason::Reset));
    no_tx(&mut a, 50);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.1
//= type=test
//# Probing of zero (offered) windows MUST be supported (MUST-36).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.1
//= type=test
//# As long as the receiving TCP peer continues to send acknowledgments in response
//# to the probe segments, the sending TCP peer MUST allow the connection to stay
//# open (MUST-37).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.1
//= type=test
//= reason=Receiver replies to persist probes with current next sequence/window; responsive sender survives.
//# When the receiving TCP peer has a zero window and a segment arrives, it must still send
//# an acknowledgment showing its next expected sequence number and current window (zero).
//= https://www.rfc-editor.org/rfc/rfc6429#section-1
//= type=test
//# Therefore, zero window probing needs to be supported to prevent a
//# connection from hanging forever if ACK segments that re-open the window
//# are lost.
//= https://www.rfc-editor.org/rfc/rfc6429#section-2
//= type=test
//# Although this may result in a prolonged ZWP state, it would be premature
//# for TCP to take action on its own and close the printer connection
//# merely due to its lack of progress. Once the printer's paper tray is
//# reloaded (which may be minutes, hours, or days later), the print job
//# needs to be able to continue uninterrupted over the same TCP connection.
fn zero_window_probe_recovers_lost_update_and_responsive_peer_survives() {
    let (mut a, mut b) = pair(ConnectionConfig { user_timeout_us: 5_000_000, ..config(4, 4) }, 100);
    a.write(b"abcd").unwrap();
    deliver(&mut a, &mut b, 40);
    deliver(&mut b, &mut a, 50);
    assert_eq!(a.snd_wnd, 0);
    a.write(b"efgh").unwrap();
    for _ in 0..3 {
        let when = a.loss_timer.unwrap().1;
        a.timeout(when).unwrap();
        deliver(&mut a, &mut b, when);
        deliver(&mut b, &mut a, when);
        assert_eq!(a.state(), State::Established);
    }
    assert_eq!(b.read(&mut [0; 4]), Ok(4));
    let _lost = packet(&mut b, a.now + 10);
    let when = a.loss_timer.unwrap().1;
    assert_eq!(a.user_deadline(), None);
    a.timeout(when).unwrap();
    deliver(&mut a, &mut b, when);
    b.timeout(when + 200_000).unwrap();
    deliver(&mut b, &mut a, when + 200_000);
    assert!(a.snd_wnd > 0);
    a.set_nagle(false);
    deliver(&mut a, &mut b, when + 200_010);
    assert_eq!(b.read(&mut [0; 4]), Ok(4));
}

#[test]
fn freed_receive_credit_is_not_accepted_until_advertised() {
    let (mut a, mut b) = pair(config(4, 4), 100);
    a.write(b"abcd").unwrap();
    deliver(&mut a, &mut b, 40);
    deliver(&mut b, &mut a, 50);
    assert_eq!(b.read(&mut [0; 4]), Ok(4));
    let (next, ack) = (b.receive.next(), b.snd_nxt);
    inject(&mut b, 60, next, ack, ACK, 4, b"X");
    assert_eq!(b.receive.readable(), 0);
    packet(&mut b, 70);
    inject(&mut b, 80, next, ack, ACK, 4, b"X");
    assert_eq!(b.receive.readable(), 1);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# All incoming segments
//# whose ACK value doesn't satisfy the above condition MUST be
//# discarded and an ACK sent back.
fn passive_handshake_applies_blind_ack_check_before_state_specific_reset() {
    let mut active = Connection::active(tuple(), config(64, 8), 100, 0).unwrap();
    let syn_b = packet(&mut active, 0);
    let mut passive = Connection::passive(reverse(tuple()), config(64, 8), 200, 0, &seg_a(&syn_b)).unwrap();
    packet(&mut passive, 0);
    inject(&mut passive, 1, Seq(101), Seq(202), ACK, 64, &[]);
    let r1 = packet(&mut passive, 1);
    assert_eq!((seg_b(&r1).header.flags, seg_b(&r1).header.sequence, passive.state()), (ACK, 201, State::SynReceived));
    inject(&mut passive, 2, Seq(101), Seq(200), ACK, 64, &[]);
    let r2 = packet(&mut passive, 2);
    assert_eq!((seg_b(&r2).header.flags, seg_b(&r2).header.sequence), (RST, 200));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.5
//= type=test
//# The urgent pointer MUST point to the sequence number of the octet following the
//# urgent data (MUST-62).
fn zero_urgent_offset_can_advance_the_stream_urgent_mark() {
    let (_, mut receiver) = pair(config(64, 4), 100);
    receiver.take_events();
    let sequence = receiver.receive.next().wrapping_add(2);
    let ack = receiver.snd_nxt;
    inject(&mut receiver, 40, sequence, ack, ACK | URG, 64, &[]);
    assert_eq!(receiver.urgent_remaining(), 2);
    assert_eq!(receiver.take_events().urgent, Some(2));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.5
//= type=test
//# However, TCP implementations MUST still include support for the urgent mechanism
//# (MUST-30).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# Segments with higher beginning sequence numbers SHOULD be held for later
//# processing (SHLD-31).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# o A TCP implementation MAY send an ACK segment acknowledging RCV.NXT when a
//# valid segment arrives that is in the window but not at the left window edge
//# (MAY-13).
//= https://www.rfc-editor.org/rfc/rfc6582#section-5
//= type=test
//= reason=newreno_partial_ack_wire_timer_and_exit_boundaries asserts immediate ACK pending and no delayed deadline for OOO pure data and hole-fill partial ACKs, with other pure-data holes still outstanding.
//# [RFC5681] specifies that "Out-of-order data segments SHOULD be acknowledged
//# immediately, in order to accelerate loss recovery".
//= https://www.rfc-editor.org/rfc/rfc6582#section-5
//= type=test
//= reason=newreno_partial_ack_wire_timer_and_exit_boundaries receives pure-data hole fills while another hole remains, asserts ack_pending and ack_deadline=None despite delayed ACK enabled, and immediately emits cumulative partial ACKs.
//# Echoing [RFC5681], our recommendation is that the data receiver send an immediate
//# acknowledgment for an out-of-order segment, even when that out-of-order segment fills
//# a hole in the buffer.
fn out_of_order_data_fin_and_inline_urgent() {
    let (mut a, mut b) = pair(config(64, 4), u32::MAX - 2);
    a.write_urgent(b"abcdef").unwrap();
    let first = packet(&mut a, 40);
    a.set_nagle(false);
    a.shutdown().unwrap();
    let second = packet(&mut a, 50);
    b.input(60, &seg_a(&second)).unwrap();
    assert!(b.ack_pending && !b.receive.eof() && (b.receive.readable(), b.take_events().urgent) == (0, Some(6)));
    b.input(70, &seg_a(&first)).unwrap();
    assert_eq!(b.state(), State::CloseWait);
    read_eq(&mut b, b"abcdef");
    assert_eq!((b.read(&mut [0; 8]), b.take_events().urgent), (Ok(0), None));
}

#[test]
fn readable_bytes_defers_syn_payload_and_matches_inline_reads() {
    let (m, mut buf) = (ip(tuple()), [0; 64]);
    let n = wire::encode(m, Header { source_port: 1000, destination_port: 2000, sequence: 100, acknowledgment: 0, flags: SYN | URG, window: 64, urgent_pointer: 4 }, &[], b"abc", &mut buf).unwrap();
    let mut b = Connection::passive(reverse(tuple()), config(64, 8), 900, 0, &wire::parse(m, &buf[..n]).unwrap()).unwrap();
    assert_eq!(b.readable_bytes(), 0);
    packet(&mut b, 10);
    inject(&mut b, 20, Seq(104), Seq(901), ACK, 64, b"");
    assert_eq!((b.readable_bytes(), b.read(&mut [0; 1]), b.readable_bytes()), (3, Ok(1), 2));
    b.abort();
    assert_eq!(b.readable_bytes(), 0);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.4
//= type=test
//# Consequently, if a keep-alive mechanism is implemented it MUST NOT interpret
//# failure to respond to any specific probe as a dead connection (MUST-29).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.4
//= type=test
//# Implementers MAY include "keep-alives" in their TCP implementations (MAY-5),
//# although this practice is not universally accepted.
fn syn_timeout_data_rto_user_timeout_and_keepalive() {
    let cfg = config(64, 8);
    let mut a = Connection::active(tuple(), cfg.clone(), 100, 0).unwrap();
    let _lost = packet(&mut a, 0);
    a.timeout(1_000_000).unwrap();
    let syn_b = packet(&mut a, 1_000_000);
    let mut b = Connection::passive(reverse(tuple()), cfg, 200, 1_000_000, &seg_a(&syn_b)).unwrap();
    deliver(&mut b, &mut a, 1_000_010);
    deliver(&mut a, &mut b, 1_000_020);
    a.write(b"data").unwrap();
    packet(&mut a, 1_000_030);
    assert!(a.rto_deadline.unwrap() >= 4_000_030);
    a.timeout(a.progress_at + a.user_timeout_us).unwrap();
    assert_eq!(a.close_reason(), Some(CloseReason::TimedOut));

    let cfg = ConnectionConfig { keepalive: Some(KeepaliveConfig { idle_us: 7_200_000_000, interval_us: 1_000_000, probes: 2, send_garbage: false }), ..config(64, 8) };
    let (mut a, mut b) = pair(cfg, 100);
    let dl = a.keepalive_deadline.unwrap();
    a.timeout(dl).unwrap();
    deliver(&mut a, &mut b, dl);
    deliver(&mut b, &mut a, dl);
    assert_eq!(a.keepalive_probes, 0);
    for _ in 0..2 { let dl = a.keepalive_deadline.unwrap(); a.timeout(dl).unwrap(); packet(&mut a, dl); }
    assert_eq!(a.state(), State::Established);
    a.timeout(a.keepalive_deadline.unwrap()).unwrap();
    assert_eq!(a.close_reason(), Some(CloseReason::TimedOut));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
//= type=test
//# The window size MUST be treated as an unsigned number, or else large window
//# sizes will appear like negative windows and TCP will not work (MUST-1).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
//= type=test
//# It is RECOMMENDED that implementations will reserve 32-bit fields for the send
//# and receive window sizes in the connection record and do all window computations
//# with 32 bits (REC- 1).
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.2
//= type=test
//= reason=SYN windows are learned raw and advertised_window returns raw syn_window; ordinary ACK scaling is separate.
//# The window field in a segment where the SYN bit is set (i.e., a <SYN>
//# or <SYN,ACK>) MUST NOT be scaled.
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.3
//= type=test
//= reason=Incoming non-SYN SEG.WND is expanded with fixed negotiated peer_scale; raw SYN values stay unscaled.
//# o  The window field (SEG.WND) in the header of every incoming
//# segment, with the exception of <SYN> segments, MUST be left-
//# shifted by Snd.Wind.Shift bits before updating SND.WND:
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.3
//= type=test
//= reason=snd_wnd and receive acceptance credit are 32-bit; internal/congestion bytes are not scaled header values.
//# The scale factor applies only to the window field as transmitted in
//# the TCP header; each TCP using extended windows will maintain the
//# window values locally as 32-bit numbers.
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.1
//= type=test
//= reason=Capacity-derived exponent is frozen after first successful SYN output; maximum negotiated true window bounded by receive allocation.
//# The maximum receive window, and therefore the scale factor, is
//# determined by the maximum receive buffer space.
fn window_scaling_is_negotiated_but_syn_windows_are_unscaled() {
    let (mut a, mut b) = pair(config(131072, 1460), 100);
    assert!(a.scaling && b.scaling);
    assert_eq!(a.local_scale, 2);
    assert_eq!(a.peer_scale, 2);
    assert_eq!(a.snd_wnd, 65535); // From SYN+ACK, never scaled.
    assert!(b.snd_wnd > 65535); // Final ACK is scaled.
    b.immediate_ack();
    deliver(&mut b, &mut a, 40);
    assert!(a.snd_wnd > 65535);
    assert!(a.snd_wnd <= 131072);
    assert!(b.receive_window() <= 131072);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.5
//= type=test
//# The TCP implementation MUST (MUST-33) provide a way for the application to learn
//# how much urgent data remains to be read from the connection, or at least to
//# determine whether more urgent data remains to be read [19].
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.5
//= type=test
//= reason=SYN data is buffered internally, not readable nor notified to application before handshake completes.
//# so long as the receiving TCP endpoint doesn't deliver the data to the user until it is
//# clear the data is valid (e.g., the data is buffered at the receiver until the connection
//# reaches the ESTABLISHED state, given that the three-way handshake reduces the
//# possibility of false connections).
fn syn_text_is_retained_but_not_readable_before_establishment() {
    let (m, mut buf) = (ip(tuple()), [0; 64]);
    let sz = wire::encode(m, Header { source_port: 1000, destination_port: 2000, sequence: u32::MAX - 1, acknowledgment: 0, flags: SYN | URG | PSH, window: 64, urgent_pointer: 4 }, &[], b"abc", &mut buf).unwrap();
    let syn = wire::parse(m, &buf[..sz]).unwrap();
    let mut unc = Connection::passive(reverse(tuple()), config(64, 8), 900, 0, &syn).unwrap();
    unc.abort();
    assert_eq!((unc.receive.readable(), unc.terminal_readable_bytes(), unc.peek_terminal(&mut [0; 8]), unc.read_terminal(&mut [0; 8]), unc.receive_used), (0, 0, Ok(0), Ok(0), 0));
    let mut b = Connection::passive(reverse(tuple()), config(64, 8), 900, 0, &syn).unwrap();
    assert!(!b.events_pending() && (b.receive.next(), b.read(&mut [0; 8]), b.peek(&mut [0; 8]), b.urgent_remaining()) == (Seq(u32::MAX), Err(Error::WouldBlock), Err(Error::WouldBlock), 0));
    let sa_b = packet(&mut b, 10);
    assert_eq!((seg_b(&sa_b).header.acknowledgment, seg_b(&sa_b).header.window), (u32::MAX, 64));
    inject(&mut b, 20, Seq(2), Seq(901), ACK, 64, b"");
    let ev = b.take_events();
    assert!(ev.connected && ev.readable && ev.pushed && (ev.urgent, b.urgent_remaining()) == (Some(3), 3));
    let mut out = [0; 8];
    assert_eq!((b.read(&mut out[..1]), b.urgent_remaining(), b.read(&mut out[1..]), &out[..3], b.urgent_remaining()), (Ok(1), 2, Ok(2), &b"abc"[..], 0));
}

#[test]
fn peek_does_not_release_credit_or_schedule_ack_and_respects_shutdown() {
    let (mut a, mut b) = pair(config(64, 8), 100);
    a.write(b"abc").unwrap();
    deliver(&mut a, &mut b, 40);
    let (used, read, edge, ack, mut out) = (b.receive_used, b.received_read, window_bound(&b, b.receive_capacity), b.ack_pending, [0; 8]);
    for _ in 0..2 {
        assert_eq!((b.peek(&mut out), &out[..3], b.receive_used, b.received_read, window_bound(&b, b.receive_capacity), b.ack_pending), (Ok(3), &b"abc"[..], used, read, edge, ack));
    }
    assert_eq!(b.read(&mut out), Ok(3));
    b.read_closed = true;
    assert_eq!(b.peek(&mut out), Err(Error::InvalidState));
}

#[test]
fn terminal_drain_preserves_read_contract_and_excludes_out_of_order_data() {
    let (mut a, mut b) = pair(config(64, 8), 100);
    assert_eq!(b.read_terminal(&mut [0; 8]), Err(Error::InvalidState));
    a.write(b"abc").unwrap();
    deliver(&mut a, &mut b, 40);
    let (next, ack) = (b.receive.next(), b.snd_nxt);
    inject(&mut b, 50, next.wrapping_add(4), ack, ACK, 64, b"ooo");
    assert_eq!(b.receive_used, 6);
    inject(&mut b, 60, next, ack, RST | ACK, 64, b"ignored");
    assert_eq!((b.state(), b.readable_bytes(), b.read(&mut [0; 8]), b.terminal_readable_bytes()), (State::Closed, 0, Err(Error::InvalidState), 3));
    let (read_before, mut out) = (b.received_read, [0; 8]);
    for _ in 0..2 {
        assert!(!b.ack_pending && (b.peek_terminal(&mut out), &out[..3], b.receive_used, b.received_read) == (Ok(3), &b"abc"[..], 6, read_before));
    }
    assert_eq!((b.read_terminal(&mut out[..1]), &out[..1], b.terminal_readable_bytes()), (Ok(1), &b"a"[..], 2));
    assert_eq!(b.read_terminal(&mut out), Ok(2)); assert_eq!(&out[..2], b"bc"); assert_eq!((b.received_read, b.receive_used, b.read_terminal(&mut out), b.ack_pending), (read_before + 3, 3, Ok(0), false));
    no_tx(&mut b, 70);

    let (mut a, mut b) = pair(config(64, 8), 100);
    a.write(b"abc").unwrap();
    deliver(&mut a, &mut b, 40);
    b.close().unwrap();
    assert_eq!((b.state(), b.terminal_readable_bytes(), b.read_terminal(&mut out)), (State::Closed, 0, Ok(0)));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.4
//= type=test
//# A TCP receiver MUST process the RST and URG fields of all incoming segments,
//# even when the receive window is zero (MUST-66).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.5.3
//= type=test
//# TCP implementations SHOULD allow a received RST segment to include data
//# (SHLD-2).
fn zero_window_still_processes_reset_and_urgent_controls_with_text() {
    let (mut a, mut b) = pair(config(4, 4), 100);
    a.write(b"abcd").unwrap();
    deliver(&mut a, &mut b, 40);
    deliver(&mut b, &mut a, 50);
    assert_eq!(b.receive_window(), 0);
    let (bs, ba) = (b.receive.next().0, b.snd_nxt.0); raw_in(&mut b, 60, Header { source_port: 1000, destination_port: 2000, sequence: bs, acknowledgment: ba, flags: ACK | URG, window: 4, urgent_pointer: 1 }, &[], b"x");
    assert_eq!((b.receive.readable(), b.take_events().urgent, b.urgent_remaining()), (4, Some(5), 5));
    let (next, ack) = (b.receive.next(), b.snd_nxt.wrapping_add(999));
    inject(&mut b, 70, next, ack, RST | ACK, 4, b"ignored");
    assert_eq!(b.close_reason(), Some(CloseReason::Reset));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.5
//= type=test
//= reason=Exercises a 70000-byte urgent run across sequence wrap, not every possible length.
//# A TCP implementation MUST support a sequence of urgent data of any length
//# (MUST-31) [19].
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.5
//= type=test
//# A TCP implementation MUST (MUST-32) inform the application layer asynchronously
//# whenever it receives an urgent pointer and there was previously no pending
//# urgent data, or whenever the urgent pointer advances in the data stream.
//= https://www.rfc-editor.org/rfc/rfc7323#appendix-A
//= type=test
//= reason=Appendix A suggestion implemented as saturating wire offset; retained full urgent endpoint lets later packets advance receiver urgent pointer without leaving urgent mode.
//# If it does overflow, than a value of 65535
//# should be inserted into the Urgent Pointer.
fn urgent_run_larger_than_pointer_keeps_urg_set_from_first_packet() {
    let (mut a, mut b) = pair(config(131072, 1460), u32::MAX - 100);
    assert_eq!(a.write_urgent(&vec![42; 70000]), Ok(70000));
    let b1 = deliver(&mut a, &mut b, 40);
    let f1 = seg_a(&b1);
    assert!(f1.header.flags & URG != 0 && (f1.header.urgent_pointer, b.take_events().urgent) == (65535, Some(65535)));
    let b2 = deliver(&mut a, &mut b, 50);
    assert!(seg_a(&b2).header.flags & URG != 0 && (b.take_events().urgent, b.urgent_remaining()) == (Some(65535 + 1460), 65535 + 1460));
}

#[test]
fn configured_recovery_reaches_active_and_passive_connections() {
    assert_eq!(ConnectionConfig::default().recovery_algorithm, RecoveryAlgorithm::NewReno);
    for choice in [None, Some(RecoveryAlgorithm::Reno), Some(RecoveryAlgorithm::NewReno)] {
        let mut cfg = config(64, 4);
        if let Some(alg) = choice { cfg.recovery_algorithm = alg; }
        let newreno = cfg.recovery_algorithm == RecoveryAlgorithm::NewReno;
        let (a, b) = pair(cfg, u32::MAX - 7);
        for mut sender in [a, b] {
            prime_newreno(&mut sender);
            sender.write(&[1; 16]).unwrap();
            tx_n(&mut sender, 40, 4);
            let una = sender.snd_una;
            for _ in 0..3 { ack_a(&mut sender, 41, una, 64); }
            assert!(sender.retx_pending);
            packet(&mut sender, 42);
            ack_a(&mut sender, 43, una.wrapping_add(4), 64);
            assert_eq!((sender.retx_pending, sender.congestion.cwnd()), (newreno, if newreno { 20 } else { 8 }));
            if newreno { let b1 = packet(&mut sender, 44); assert_eq!(seg_of(&sender, &b1).header.sequence, una.wrapping_add(4).0); }
            ack_a(&mut sender, 45, una.wrapping_add(16), 64);
            assert!(!sender.retx_pending && sender.flight() == 0);
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.4
//= type=test
//= reason=Repeated shutdown is idempotent and never creates a second FIN.
//# An "ok" response would be acceptable, too, as long as a second FIN is not emitted (the
//# first FIN may be retransmitted, though).
//= https://www.rfc-editor.org/rfc/rfc6582#section-5
//= type=test
//= reason=newreno_partial_ack_wire_timer_and_exit_boundaries asserts immediate ACK pending and no delayed deadline for OOO pure data and hole-fill partial ACKs, with other pure-data holes still outstanding.
//# [RFC5681] specifies that "Out-of-order data segments SHOULD be acknowledged
//# immediately, in order to accelerate loss recovery".
// Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Ordinary end-to-end single-loss fast retransmit after cumulative progress beyond initial ISS.
//= https://www.rfc-editor.org/rfc/rfc6582#section-3.1
//= type=test
//= reason=No-SACK NewReno wire entry, partial-ACK continuation, full-ACK exit and active-recovery RTO exit are asserted by newreno_partial_ack_wire_timer_and_exit_boundaries. timeout_marker_boundaries_and_wrap asserts timeout marker replacement; initial guard and strict admission are asserted by newreno_initial_boundary_and_loss_epoch_are_distinct.
//# The NewReno modification applies to the fast recovery procedure that begins when three
//# duplicate ACKs are received and ends when either a retransmission timeout occurs or an
//# ACK arrives that acknowledges all of the data up to and including the data that was
//# outstanding when the fast recovery procedure began.
//= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
//= type=test
//= reason=No-SACK NewReno only; initial guard, literal partial deflation, wire repair and RTO have dedicated assertions, not a global enhanced-recovery claim. Ordinary end-to-end single-loss fast retransmit after cumulative progress beyond initial ISS.
//# The procedures specified in Section 3.2 of [RFC5681] are followed, with the
//# modifications listed below.
//= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
//= type=test
//= reason=No-SACK NewReno only; initial guard, literal partial deflation, wire repair and RTO have dedicated assertions, not a global enhanced-recovery claim. Ordinary end-to-end single-loss fast retransmit after cumulative progress beyond initial ISS.
//# When the TCP protocol control block is initialized, recover is set to the initial send
//# sequence number.
//= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
//= type=test
//= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Ordinary end-to-end single-loss fast retransmit after cumulative progress beyond initial ISS.
//# This document also does not address issues of adjusting the duplicate acknowledgment
//# threshold, but assumes the threshold specified in the IETF standards; the current
//# standard is [RFC5681], which specifies a threshold of three duplicate acknowledgments.
//= https://www.rfc-editor.org/rfc/rfc6582#section-5
//= type=test
//= reason=newreno_partial_ack_wire_timer_and_exit_boundaries receives pure-data hole fills while another hole remains, asserts ack_pending and ack_deadline=None despite delayed ACK enabled, and immediately emits cumulative partial ACKs.
//# Echoing [RFC5681], our recommendation is that the data receiver send an immediate
//# acknowledgment for an out-of-order segment, even when that out-of-order segment fills
//# a hole in the buffer.
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
//= type=test
//= reason=Non-SACK Reno/NewReno fallback uses three eligible duplicate ACKs without RTO backoff; wire trace asserts retransmission of SND.UNA payload. Negotiated SACK/RACK loss inference is separately RFC6675/8985, not this fallback test.
//# The TCP sender SHOULD use the "fast retransmit" algorithm to detect and repair loss,
//# based on incoming duplicate ACKs.
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
//= type=test
//= reason=Non-SACK Reno/NewReno fast entry: helper asserts cwnd=ssthresh+3SMSS (7000=4000+3000); wire test asserts SND.UNA retransmission. Negotiated SACK/RACK/PRR instead follow section4.3 modified recovery and do not use Reno inflation.
//# The lost segment starting at SND.UNA MUST be retransmitted and cwnd set to ssthresh plus
//# 3*SMSS.
fn fast_retransmit_uses_three_duplicate_acks_and_fin_shutdown_is_idempotent() {
    let (mut a, mut b) = primed_pair(config(64, 4), 100);
    a.write(b"abcdefghijklmnop").unwrap();
    let _lost = packet(&mut a, 40);
    for now in [50, 60, 70] { deliver(&mut a, &mut b, now); deliver(&mut b, &mut a, now); }
    assert!(a.retx_pending && a.rtt.rto() == 1_000_000);
    let b1 = deliver(&mut a, &mut b, 80);
    assert_eq!((seg_a(&b1).payload, seg_a(&b1).header.sequence), (&b"abcd"[..], 102));
    deliver(&mut b, &mut a, 90);
    assert!(!a.retx_pending && a.acknowledged() == 17);
    a.shutdown().unwrap(); a.shutdown().unwrap();
    deliver(&mut a, &mut b, 100); a.shutdown().unwrap();
    deliver(&mut b, &mut a, 110); a.shutdown().unwrap(); b.shutdown().unwrap();
    deliver(&mut b, &mut a, 120); b.shutdown().unwrap(); a.shutdown().unwrap();
    deliver(&mut a, &mut b, 130); b.shutdown().unwrap();
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
//= type=test
//# In particular, R2 for a SYN segment MUST be set large enough to provide
//# retransmission of the segment for at least 3 minutes (MUST-23).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
//= type=test
//# (d) An application MUST (MUST-21) be able to set the value for R2 for a
//# particular connection.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
//= type=test
//# The value of R1 SHOULD correspond to at least 3 retransmissions, at the current
//# RTO (SHLD-10).
fn handshake_minimum_timeout_warning_and_fresh_app_clock() {
    let mut cfg = config(64, 8);
    cfg.user_timeout_us = 1_000;
    let mut a = Connection::active(tuple(), cfg, 100, 0).unwrap();
    assert_eq!(a.user_deadline(), Some(180_000_000));
    packet(&mut a, 0);
    for attempt in 0..3 {
        let deadline = a.rto_deadline.unwrap();
        a.timeout(deadline).unwrap();
        assert_eq!(a.take_events().retransmission_warning, attempt == 2);
        assert_eq!(a.take_route_advice(), attempt == 2);
        assert!(!a.take_route_advice());
        packet(&mut a, deadline);
    }
    a.timeout(179_999_999).unwrap();
    assert_eq!(a.state(), State::SynSent);
    a.timeout(180_000_000).unwrap();
    assert_eq!(a.close_reason(), Some(CloseReason::TimedOut));
    let (mut a, _) = pair(config(64, 8), 100);
    a.set_user_timeout(10_000).unwrap();
    assert_eq!(a.set_user_timeout(0), Err(Error::InvalidArgument));
    a.update_time(10_000_000).unwrap();
    a.write(b"new").unwrap();
    assert_eq!(a.user_deadline(), Some(10_010_000));
    assert_eq!(a.update_time(9_999_999), Err(Error::TimeWentBackwards));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.2
//= type=test
//# Source Quench
//# TCP implementations MUST silently discard any received ICMP Source
//# Quench messages (MUST-55).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.2
//= type=test
//= reason=The soft-error event is observable and the connection remains Established; outer ICMP validation belongs to the adapter.
//# Since these Unreachable messages indicate soft error conditions, a
//# TCP implementation MUST NOT abort the connection (MUST-56), and it
//# SHOULD make the information available to the application (SHLD-25).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.2
//= type=test
//# These are hard error conditions, so TCP implementations SHOULD abort the
//# connection (SHLD-26).
//= https://www.rfc-editor.org/rfc/rfc5927#section-5.2
//= type=test
//= reason=Selected connection-local policy: network_error mutates only the matched Connection and PMTU feedback has no cross-connection cache. The existing validation test checks live-sequence rejection and error processing on that instance.
//# Additionally, they do not extrapolate ICMP errors across TCP connections. This
//# policy is based on the premise that TCP should be as robust as possible. Aborting
//# the connection would be to ignore the valuable feature of the Internet -- that for
//# many internal failures, it reconstructs its function without any disruption of the
//# endpoints [RFC0816].

fn network_errors_validate_quote_and_mss_reduction_repacketizes() {
    let (mut a, mut b) = pair(config(64, 8), 100);
    a.write(b"abcdefgh").unwrap();
    let original = packet(&mut a, 40);
    for (seq, err) in [
        (100, NetworkError::HardUnreachable),
        (110, NetworkError::HardUnreachable), // Beyond SND.NXT=109.
        (101, NetworkError::SourceQuench),
    ] {
        assert_eq!(a.network_error(50, seq, err), Ok(false));
    }
    assert!(!a.events_pending());
    for (t, seq, err) in [
        (60, 101, NetworkError::SoftUnreachable),
        (70, 108, NetworkError::TimeExceeded),
    ] {
        assert_eq!(a.network_error(t, seq, err), Ok(true));
        assert_eq!(a.take_events().network_error, Some(err));
        assert_eq!(a.state(), State::Established);
    }
    assert_eq!(a.lower_mss(0), Err(Error::InvalidArgument));
    assert_eq!(a.lower_mss(9), Err(Error::InvalidArgument));
    let high = a.snd_nxt;
    a.lower_mss(3).unwrap();
    assert!(a.retx_pending);
    assert_eq!(seg_a(&packet(&mut a, 80)).payload, b"abc");
    assert_eq!(a.snd_nxt, high);
    assert!(a.sample.is_none());
    assert_eq!(a.network_error(90, 101, NetworkError::ParameterProblem), Ok(true));
    assert_eq!(a.close_reason(), None);
    assert_eq!(a.take_events().network_error, Some(NetworkError::ParameterProblem));
    b.input(100, &seg_a(&original)).unwrap();
    b.timeout(200_100).unwrap();
    deliver(&mut b, &mut a, 200_100);
    assert_eq!((a.acknowledged(), a.state()), (8, State::Established));
    read_eq(&mut b, b"abcdefgh");
    a.write(b"new").unwrap();
    deliver(&mut a, &mut b, 200_110);
    assert_eq!(a.network_error(200_120, 109, NetworkError::HardUnreachable), Ok(true));
    assert_eq!(a.close_reason(), Some(CloseReason::NetworkError));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.1
//= type=test
//# If an MSS Option is not received at connection setup, TCP implementations MUST
//# assume a default send MSS of 536 (576 - 40) for IPv4 or 1220 (1280 - 60) for
//# IPv6 (MUST-15).
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.2
//= type=test
//= reason=Active always offers WS; passive enables only after peer offer. Missing peer WS disables effective shifts in both directions, not necessarily the stored capacity-derived exponent.
//# This option is an offer, not a promise; both sides MUST send Window
//# Scale options in their <SYN> segments to enable window scaling in
//# either direction.
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.3
//= type=test
//= reason=Effective incoming/outgoing shifts use negotiated scaling; absent peer WS means zero effective shifts even though local_scale retains its configured value.
//# o  Upon receiving a <SYN> segment with a Window Scale option
//# containing shift.cnt = S, a TCP MUST set Snd.Wind.Shift to S and
//# MUST set Rcv.Wind.Shift to R; otherwise, it MUST set both
//# Snd.Wind.Shift and Rcv.Wind.Shift to zero.
fn invalid_configuration_and_unscaled_peer_defaults() {
    assert!(Connection::active(tuple(), config(64, 65495), 100, 0).is_ok());
    assert!(matches!(Connection::active(tuple(), config(64, 65496), 100, 0), Err(Error::InvalidArgument)));
    let mut cfg = config(64, 8);
    cfg.delayed_ack_us = 500_000;
    assert!(matches!(Connection::active(tuple(), cfg, 100, 0), Err(Error::InvalidArgument)));
    let syn = Segment {
        header: Header {
            source_port: 1000,
            destination_port: 2000,
            sequence: 100,
            acknowledgment: 0,
            flags: SYN,
            window: 65535,
            urgent_pointer: 0,
        },
        options: wire::Options::default(),
        raw_options: &[],
        payload: &[],
    };
    let mut b = Connection::passive(reverse(tuple()), ConnectionConfig::default(), 900, 0, &syn).unwrap();
    assert_eq!((b.mss, b.scaling), (536, false));
    assert_eq!(seg_b(&packet(&mut b, 10)).options.window_scale, None);
    let v6_tuple = Tuple {
        local: "[2001:db8::1]:1000".parse().unwrap(),
        remote: "[2001:db8::2]:2000".parse().unwrap(),
    };
    assert_eq!(Connection::passive(v6_tuple, ConnectionConfig::default(), 900, 0, &syn).unwrap().mss, 1220);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6
//= type=test
//# A TCP receiver SHOULD NOT shrink the window, i.e., move the right
//# window edge to the left (SHLD-14).
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.3
//= type=test
//= reason=Ordinary outgoing receive window divides by scale unit (floor), SYN is raw; window and encoded edge tested through sub-scale advances.
//# o  The window field (SEG.WND) of every outgoing segment, with the
//# exception of <SYN> segments, MUST be right-shifted by
//# Rcv.Wind.Shift bits:
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.4
//= type=test
//= reason=Previously committed receive promises remain valid across scaled rounding and wrap: acceptance tests the highest edge advertised, never the current free space. The out-of-order map accepts arbitrary fragmentation without an interval-count limit. Holding the data is subject to the receive memory rules, as in Linux (a segment past the limit after collapse and prune is dropped, PROTO_MEM); the limit starts at twice the window (n0bw Q2), so a promise filled with small segments is held. Tests combine delayed promised bytes, batching and complete retained delivery.
//# 1)  The receiver MUST honor, as in window, any segment that would
//# have been in window for any <ACK> sent by the receiver.
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.4
//= type=test
//= reason=Tracks maximum successful advertised edge independently of current quantized field; not advanced on failed output.
//# 2)  When window scaling is in effect, the receiver SHOULD track the
//# actual maximum window sequence number (which is likely to be
//# greater than the window announced by the most recent <ACK>, if
//# more than one segment has arrived since the application consumed
//# any data in the receive buffer).
//= https://www.rfc-editor.org/rfc/rfc7323#section-7
//= type=test
//= reason=Receive window bounded by the configured receive size (window_clamp) less the window the held frames take at the scaling ratio (tcp_space, in order and beyond a gap), and by rcv_ssthresh, never rounded up; no speculative unlimited window growth.
//# Hence, implementers should take care to not open the TCP window
//# drastically beyond the requirements of the connection.
fn scaled_window_rounding_never_overruns_storage_or_revokes_old_credit() {
    let (mut a, mut b) = pair(config(65536, 1460), 100);
    let backing = window_bound(&b, b.receive_capacity);
    for step in 0..32 {
        let now = 40 + step * 10;
        a.write(b"x").unwrap();
        deliver(&mut a, &mut b, now);
        b.immediate_ack();
        let promised = b.advertised_edge;
        let bytes = deliver(&mut b, &mut a, now);
        let ack = seg_b(&bytes);
        let edge = Seq(ack.header.acknowledgment).wrapping_add((ack.header.window as u32) << b.local_scale);
        assert!(backing.at_or_after(edge) && backing.at_or_after(b.advertised_edge) && b.advertised_edge.at_or_after(promised));
    }
    assert_eq!(b.read(&mut [0; 32]), Ok(32));
}

#[test]
fn read_credit_unscaled_wire_cap_does_not_schedule_redundant_ack() {
    let cfg = ConnectionConfig { delayed_ack_us: 0, ..config(8 * 1024 * 1024, 1460) };
    // Peer offers MSS=1000 but no WS, as in ioctl-siocinq-fin.pkt.
    let mut bytes = [0; 64];
    let n = wire::encode(
        ip(tuple()),
        Header { source_port: 1000, destination_port: 2000, sequence: 0, acknowledgment: 0, flags: SYN, window: 20000, urgent_pointer: 0 },
        &[2, 4, 3, 232],
        b"",
        &mut bytes,
    ).unwrap();
    let mut b = Connection::passive(reverse(tuple()), cfg, 900, 0, &seg_a(&bytes[..n])).unwrap();
    packet(&mut b, 10);
    let ack = b.snd_nxt;
    inject(&mut b, 20, Seq(1), ack, ACK, 20000, b"");
    assert_eq!((b.scaling, b.window_threshold()), (false, 1000));
    for (time, count, window) in [
        (30, 500, u16::MAX - 500), // Capped credit below MSS stays withheld.
        (40, 500, u16::MAX),
        (50, 1000, u16::MAX),
        (60, 2000, u16::MAX),
    ] {
        let next = b.receive.next();
        inject(&mut b, time, next, ack, ACK, 20000, &vec![1; count]);
        assert_eq!(seg_b(&packet(&mut b, time)).header.window, window);
        let promised = b.advertised_edge;
        assert_eq!(b.read(&mut vec![0; count]), Ok(count));
        assert_eq!((b.advertised_window(false), b.advertised_edge, b.ack_pending), (window, promised, false));
        no_tx(&mut b, time + 1);
    }
    let next = b.receive.next();
    inject(&mut b, 70, next, ack, ACK | FIN, 20000, b"");
    assert_eq!(seg_b(&packet(&mut b, 70)).header.acknowledgment, next.wrapping_add(1).0);
}

#[test]
fn read_credit_scaled_waits_for_encodable_sws_credit() {
    for mss in [1000, 1460] {
        let cfg = ConnectionConfig { delayed_ack_us: 0, coalesce_read_window_updates: false, ..config(8 * 1024 * 1024, mss) };
        let (_, mut b) = pair(cfg, u32::MAX - 2048);
        assert_eq!(b.local_scale, 8);
        let ack = b.snd_una;
        let (size, frames) = if mss == 1000 { (1000, 1) } else { (736, 8) };
        for _ in 0..frames {
            let next = b.receive.next();
            inject(&mut b, 40, next, ack, ACK, 20000, &vec![1; size]);
        }
        packet(&mut b, 40);
        while b.transmit(40, &mut [0; 64]).unwrap().is_some() {}
        let promised = b.advertised_edge;
        assert_eq!(b.read(&mut vec![0; size]), Ok(size));
        if mss == 1460 {
            assert!(!b.ack_pending);
            no_tx(&mut b, 41);
            // Raw freed credit (1472) meets MSS, but floor(1472 / 256) does not.
            assert_eq!(b.read(&mut [0; 736]), Ok(736));
            assert!(!b.ack_pending);
            no_tx(&mut b, 42);
            assert_eq!(b.read(&mut [0; 736]), Ok(736));
        }
        assert!(b.ack_pending);
        let bytes = packet(&mut b, 43);
        let seg = seg_b(&bytes);
        let encoded_edge = Seq(seg.header.acknowledgment).wrapping_add(u32::from(seg.header.window) << b.local_scale);
        assert_eq!(encoded_edge.distance_from(promised), if mss == 1000 { 1024 } else { 2048 });
        assert_eq!(b.advertised_edge, encoded_edge);
        assert!(window_bound(&b, b.receive_capacity).at_or_after(encoded_edge));
        no_tx(&mut b, 44);
    }
}

#[test]
fn coalesced_read_credit_is_bounded_and_commits_only_on_output() {
    assert!(ConnectionConfig::default().coalesce_read_window_updates);
    for (capacity, mss) in [(64, 8), (65536, 1460), (8 * 1024 * 1024, 1000), (8 * 1024 * 1024, 1460)] {
        for iss in [100, u32::MAX - 32] {
            let cfg = ConnectionConfig { delayed_ack_us: 0, coalesce_read_window_updates: true, ..config(capacity, mss) };
            let (_, mut b) = pair(cfg, iss);
            b.immediate_ack();
            packet(&mut b, 40);
            let ack = b.snd_una;
            let count = usize::from(mss);
            let mut remaining = capacity * 3 / 4;
            while remaining != 0 {
                let received = remaining.min(32768).min(capacity / 4);
                let next = b.receive.next();
                inject(&mut b, 41, next, ack, ACK, 20000, &vec![1; received]);
                packet(&mut b, 41);
                remaining -= received;
            }
            let promised = b.advertised_edge;
            let old = b.receive_window();
            assert_eq!(old as usize, capacity / 4);
            let unit = 1usize << b.local_scale;
            let below = old as usize - unit;
            assert!(below >= count);
            assert_eq!(b.read(&mut vec![0; below]), Ok(below));
            assert!(!b.ack_pending);
            no_tx(&mut b, 42);
            assert_eq!(b.advertised_edge, promised);
            assert_eq!(b.read(&mut vec![0; unit]), Ok(unit));
            assert!(b.ack_pending);
            small_tx(&mut b, 43, 19);
            assert_eq!((b.ack_pending, b.advertised_edge), (true, promised));
            let bytes = packet(&mut b, 44);
            let seg = seg_b(&bytes);
            let edge = Seq(seg.header.acknowledgment).wrapping_add(u32::from(seg.header.window) << b.local_scale);
            assert_eq!(u32::from(seg.header.window) << b.local_scale, 2 * old);
            assert_eq!(edge.distance_from(promised), old);
            assert_eq!(b.advertised_edge, edge);
            assert!(window_bound(&b, b.receive_capacity).at_or_after(edge));
            no_tx(&mut b, 45);

            let next = b.receive.next();
            inject(&mut b, 46, next, ack, ACK, 20000, &vec![1; count]);
            packet(&mut b, 46);
            let promised = b.advertised_edge;
            assert_eq!(b.read(&mut vec![0; count]), Ok(count));
            assert!(!b.ack_pending);
            let next = b.receive.next();
            inject(&mut b, 47, next, ack, ACK, 20000, &vec![2; count]);
            assert!(b.ack_pending);
            let u = (capacity / 4).min(32768);
            let e = crate::rx_queue::RX_ENTRY_TRUESIZE;
            let rmem: usize = b.receive.held_frames().iter().map(|f| f.2 + e).sum();
            let free = capacity - rmem * u / (u + e);
            let old = b.receive_window() as usize;
            let candidate = (free.max(old) >> b.local_scale).min(65535) << b.local_scale;
            let advances = candidate.saturating_sub(old) >= b.window_threshold() as usize;
            assert!(!advances, "{capacity} {mss}");
            packet(&mut b, 47);
            assert_eq!(b.advertised_edge.after(promised), advances);
            assert!(window_bound(&b, b.receive_capacity).at_or_after(b.advertised_edge));
            assert_eq!(b.read(&mut vec![0; count]), Ok(count));
        }
    }
}

#[test]
fn coalesced_reads_preserve_ack_triggers_and_suppress_eof_updates() {
    for iss in [100, u32::MAX - 32] {
        for trigger in 0..4 {
            let (_, mut b) = pair(config(64, 8), iss);
            let (next, ack) = (b.receive.next(), b.snd_una);
            inject(&mut b, 40, next, ack, ACK, 20000, &[1; 8]);
            let deadline = b.ack_deadline.unwrap();
            match trigger {
                1 => b.immediate_ack(),
                2 => { b.write(b"reply").unwrap(); }
                3 => {
                    let next = b.receive.next();
                    inject(&mut b, 41, next, ack, ACK | FIN, 20000, b"");
                    assert!(b.receive.eof());
                }
                _ => {}
            }
            let (pending, scheduled) = (b.ack_pending, b.ack_deadline);
            assert_eq!(b.read(&mut [0; 8]), Ok(8));
            assert_eq!((b.ack_pending, b.ack_deadline), (pending, scheduled));
            let now = if trigger == 0 { no_tx(&mut b, 42); b.timeout(deadline).unwrap(); deadline } else { 42 };
            let bytes = packet(&mut b, now);
            let seg = seg_b(&bytes);
            assert_eq!((seg.header.flags & ACK, seg.header.acknowledgment, seg.header.window), (ACK, b.receive.next().0, 64));
            assert_eq!(seg.payload, if trigger == 2 { &b"reply"[..] } else { b"" });
            no_tx(&mut b, now + 1);
            if trigger == 3 {
                assert_eq!(b.read(&mut [0; 8]), Ok(0));
                no_tx(&mut b, now + 2);
            }
        }
        // A FIN ACK already sent must not be recreated by draining text.
        let (_, mut b) = pair(config(64, 8), iss);
        let (next, ack) = (b.receive.next(), b.snd_una);
        inject(&mut b, 40, next, ack, ACK | FIN, 20000, &[1; 48]);
        packet(&mut b, 40);
        assert_eq!(b.read(&mut [0; 48]), Ok(48));
        no_tx(&mut b, 41);
    }
}

// The ACK of data and FIN offers the right edge the same data alone would
// get, from the free receive space: Linux's __tcp_select_window has no FIN
// case.
#[test]
fn ack_of_data_and_fin_offers_the_free_receive_space() {
    for capacity in [4096, 1 << 20] {
        let ack_of = |fin: u8| {
            let (_, mut b) = pair(config(capacity, 1000), 100);
            let (next, ack) = (b.receive.next(), b.snd_una);
            inject(&mut b, 40, next, ack, ACK | PSH | fin, 20000, &[7; 1000]);
            let now = if b.ack_pending { 40 } else { let d = b.ack_deadline.unwrap(); b.timeout(d).unwrap(); d };
            let header = seg_b(&packet(&mut b, now)).header;
            assert_eq!(header.acknowledgment, b.receive.next().0);
            let shift = if b.scaling { b.local_scale } else { 0 };
            assert_eq!(shift != 0, capacity > 65535);
            let edge = Seq(header.acknowledgment).wrapping_add(u32::from(header.window) << shift);
            (b, header.window, edge, now)
        };
        let (_, _, open, _) = ack_of(0);
        let (mut b, window, edge, now) = ack_of(FIN);
        assert!(b.receive.eof() && window != 0);
        if b.local_scale == 0 {
            assert_eq!((edge, usize::from(window)), (open, capacity - 1001));
        } else {
            let gap = edge.distance_from(open).min(open.distance_from(edge));
            assert!(gap < 1 << b.local_scale, "{gap}");
        }
        assert_eq!(b.read(&mut [0; 1000]), Ok(1000));
        no_tx(&mut b, now + 1);
    }
}

#[test]
fn coalesced_read_credit_at_half_the_locked_window() {
    for capacity in [64u32, 65] {
        for old in [31, 32, 33] {
            let cfg = ConnectionConfig { delayed_ack_us: 0, ..config(32, 8) };
            let (_, mut b) = pair(cfg, u32::MAX - 4);
            b.set_receive_buffer(capacity as usize);
            packet(&mut b, 40);
            let (next, ack) = (b.receive.next(), b.snd_una);
            let payload = vec![1; (capacity - old) as usize];
            inject(&mut b, 41, next, ack, ACK, 20000, &payload);
            packet(&mut b, 41);
            assert_eq!((b.receive_window(), b.ack_pending), (old, false));
            let expected = old <= capacity / 2;
            let mut out = [0; 64];
            assert_eq!(b.read_stream(&mut out), Ok((payload.len(), expected, b.receive.storage())));
            assert_eq!(b.ack_pending, expected);
            let len = b.transmit(42, &mut out).unwrap();
            if expected {
                let seg = seg_b(&out[..len.unwrap()]);
                assert_eq!((u32::from(seg.header.window), seg.header.acknowledgment), (capacity, next.wrapping_add(payload.len() as u32).0));
            } else {
                assert_eq!(len, None);
            }
        }
    }
}

#[test]
fn coalesced_read_credit_unscaled_large_mss_buffer_drain() {
    for iss in [100, u32::MAX - 32] {
        for coalesce in [false, true] {
            let cfg = ConnectionConfig { delayed_ack_us: 0, coalesce_read_window_updates: coalesce, ..config(262144, 40000) };
            let mut bytes = [0; 64];
            let n = wire::encode(
                ip(tuple()),
                Header { source_port: 1000, destination_port: 2000, sequence: iss, acknowledgment: 0, flags: SYN, window: u16::MAX, urgent_pointer: 0 },
                &[2, 4, 156, 64], // MSS = 40000.
                b"",
                &mut bytes,
            ).unwrap();
            let mut b = Connection::passive(reverse(tuple()), cfg, 900, 0, &seg_a(&bytes[..n])).unwrap();
            let synack = packet(&mut b, 10);
            let synack = seg_b(&synack);
            assert_eq!((synack.options.window_scale, synack.header.window), (None, u16::MAX));
            let ack = b.snd_nxt;
            inject(&mut b, 20, Seq(iss).wrapping_add(1), ack, ACK, u16::MAX, b"");
            assert_eq!((b.state(), b.scaling, b.window_threshold()), (State::Established, false, 40000));
            for step in 0..5 {
                let next = b.receive.next();
                inject(&mut b, 30 + step, next, ack, ACK, u16::MAX, &vec![1; 40000]);
                let _raw = packet(&mut b, 30 + step); let seg = seg_b(&_raw);
                assert_eq!(seg.header.acknowledgment, next.wrapping_add(40000).0);
                assert_eq!(seg.header.window, if step < 4 { u16::MAX } else { 25535 });
            }
            assert_eq!(b.receive_window(), 25535);
            let promised = b.advertised_edge;
            let mut drained = vec![0; 200000];
            assert_eq!(b.read(&mut drained), Ok(200000));
            assert!(drained.iter().all(|&byte| byte == 1));
            assert_eq!((b.receive_used, b.advertised_window(false), b.ack_pending), (0, u16::MAX, true));
            assert_eq!(b.read_window_threshold(b.receive_window()), if coalesce { 25535 } else { 40000 });
            assert_eq!(b.advertised_edge, promised);
            small_tx(&mut b, 40, 19);
            assert_eq!(b.advertised_edge, promised);
            let bytes = packet(&mut b, 41);
            let seg = seg_b(&bytes);
            assert_eq!((seg.header.flags, seg.header.window, seg.payload.is_empty()), (ACK, u16::MAX, true));
            assert_eq!(b.advertised_edge.distance_from(promised), 40000);
            assert!(window_bound(&b, b.receive_capacity).at_or_after(b.advertised_edge));
            no_tx(&mut b, 42);
        }
    }
}

#[test]
fn coalesced_read_credit_reopens_scaled_zero_with_retained_promise() {
    let cfg = ConnectionConfig { delayed_ack_us: 0, coalesce_read_window_updates: true, ..config(65536, 1460) };
    let (_, mut b) = pair(cfg, u32::MAX - 32);
    b.immediate_ack();
    packet(&mut b, 40);
    let ack = b.snd_una;
    for _ in 0..3 {
        let next = b.receive.next();
        inject(&mut b, 41, next, ack, ACK, 20000, &vec![1; 21845]);
        packet(&mut b, 41);
    }
    assert_eq!((b.receive_window(), b.advertised_window(false)), (1, 0));
    let promised = b.advertised_edge;
    assert_eq!(b.read(&mut vec![0; 21845]), Ok(21845));
    assert_eq!((b.read_window_threshold(b.receive_window()), b.ack_pending), (b.window_threshold(), true));
    small_tx(&mut b, 42, 19);
    assert_eq!(b.advertised_edge, promised);
    let next = b.receive.next();
    inject(&mut b, 43, next, ack, ACK, 20000, b"x");
    assert_eq!((b.receive.next(), b.advertised_edge), (next.wrapping_add(1), promised));
    assert_ne!(seg_b(&packet(&mut b, 43)).header.window, 0);
    assert!(b.advertised_edge.after(promised) && window_bound(&b, b.receive_capacity).at_or_after(b.advertised_edge));
}

#[test]
fn coalesced_read_credit_reopens_a_subscale_promise_above_half_the_ceiling() {
    let cfg = ConnectionConfig { delayed_ack_us: 0, receive_capacity_max: 1 << 17, ..config(4, 1) };
    let (_, mut b) = pair(cfg, u32::MAX - 1);
    assert_eq!((b.scaling, b.local_scale), (true, 2));
    let (next, ack) = (b.receive.next(), b.snd_una);
    inject(&mut b, 40, next, ack, ACK, 20000, b"x");
    assert_eq!((seg_b(&packet(&mut b, 40)).header.window, b.receive_window()), (0, 3));
    assert_eq!(b.read_stream(&mut [0]), Ok((1, true, b.receive.storage())));
    assert_eq!(seg_b(&packet(&mut b, 41)).header.window, 1);
}

#[test]
fn coalesced_read_credit_small_capacity_and_validation() {
    for capacity in [1, 2, 3, 16, 64] {
        let cfg = ConnectionConfig { coalesce_read_window_updates: true, ..config(capacity, 32) };
        let (_, mut b) = pair(cfg, u32::MAX);
        let threshold = (capacity / 2).max(1);
        assert_eq!(b.read_window_threshold(b.receive_window()), capacity as u32);
        let (next, ack) = (b.receive.next(), b.snd_una);
        inject(&mut b, 40, next, ack, ACK, 20000, &vec![1; capacity]);
        packet(&mut b, 40);
        assert_eq!(b.receive_window(), 0);
        if threshold < capacity {
            assert_eq!(b.read(&mut vec![0; threshold]), Ok(threshold));
            assert!(!b.ack_pending);
        }
        let rest = capacity - if threshold < capacity { threshold } else { 0 };
        assert_eq!(b.read(&mut vec![0; rest]), Ok(rest));
        assert!(b.ack_pending);
        packet(&mut b, 41);
        assert_eq!(b.receive_window(), capacity as u32);
    }
    for (capacity, mss) in [(0, 8), ((65535usize << 14) + 1, 8), (64, 0), (64, 65496)] {
        let cfg = ConnectionConfig { coalesce_read_window_updates: true, ..config(capacity, mss) };
        assert!(matches!(Connection::active(tuple(), cfg, 100, 0), Err(Error::InvalidArgument)));
    }
    let (_, mut b) = pair(config(64, 8), 100);
    b.config.coalesce_read_window_updates = true;
    b.receive_capacity = 65535usize << 14;
    b.local_scale = 14;
    b.advertised_edge = b.receive.next().wrapping_add(65535 << 14);
    b.mss = 65495;
    assert_eq!(b.read_window_threshold(b.receive_window()), 65535 << 14);
    b.scaling = false;
    assert_eq!(b.read_window_threshold(b.receive_window()), 65535 << 14);
}

#[test]
fn read_credit_reopens_zero_window_at_sws_threshold() {
    for (capacity, mss, coalesce, size) in [
        (64, 32, false, 64),
        (65536, 1460, false, 1024),
        (64, 32, true, 64),
        (65536, 1460, true, 1024),
    ] {
        let cfg = ConnectionConfig { delayed_ack_us: 0, coalesce_read_window_updates: coalesce, ..config(capacity, mss) };
        let (_, mut b) = pair(cfg, u32::MAX - 32);
        b.immediate_ack();
        packet(&mut b, 40);
        let ack = b.snd_una;
        let mut remaining = capacity;
        while remaining != 0 {
            let count = remaining.min(size);
            let next = b.receive.next();
            inject(&mut b, 41, next, ack, ACK, 20000, &vec![1; count]);
            while b.transmit(41, &mut [0; 64]).unwrap().is_some() {}
            remaining -= count;
        }
        assert_eq!((b.receive_window(), b.advertised_window(false)), (0, 0));
        let promised = b.advertised_edge;
        let threshold = b.window_threshold() as usize;
        let below = if size >= threshold { threshold - 1 } else { size };
        assert_eq!(b.read(&mut vec![0; below]), Ok(below));
        assert_eq!((b.ack_pending, b.advertised_window(false)), (false, 0));
        no_tx(&mut b, 42);
        let credit = threshold.next_multiple_of(size);
        assert_eq!(b.read(&mut vec![0; credit - below]), Ok(credit - below));
        assert!(b.ack_pending);
        small_tx(&mut b, 43, 19);
        assert_eq!((b.receive_window(), b.advertised_edge, b.ack_pending), (0, promised, true));
        assert_eq!(u32::from(seg_b(&packet(&mut b, 43)).header.window) << b.local_scale, credit as u32);
        assert_eq!(b.advertised_edge.distance_from(promised), credit as u32);
        no_tx(&mut b, 44);
    }
}

#[test]
fn eof_reads_do_not_generate_an_unbounded_ack_stream() {
    let (mut a, mut b) = pair(config(64, 8), 100);
    b.shutdown().unwrap();
    deliver(&mut b, &mut a, 40);
    deliver(&mut a, &mut b, 50);
    for now in 60..100 {
        assert_eq!(a.read(&mut [0; 8]), Ok(0));
        assert_eq!(a.transmit(now, &mut [0; 64]), Ok(None));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
//= type=test
//= reason=Non-SACK Limited Transmit: each of first two duplicate ACKs yields one unsent SMSS; output then stops, total extra flight is two MSS, and third ACK threshold excludes those bytes. SACK fresh-evidence gating is tested separately; not a PRR output claim.
//# On the first and second duplicate ACKs received at a sender, a TCP SHOULD send a segment
//# of previously unsent data per [RFC3042] provided that the receiver's advertised window
//# allows, the total FlightSize would remain less than or equal to cwnd plus 2*SMSS, and
//# that new data is available for transmission.
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
//= type=test
//= reason=Non-SACK third DupACK threshold uses flight minus limited_sent; wire assertion flight=24, limited=8, ssthresh=8 at MSS4. Negotiated SACK partial advancing ACK trace additionally retains unacknowledged Limited Transmit exclusion. ECN reduction epoch sharing is separately scoped.
//# When the third duplicate ACK is received, a TCP MUST set ssthresh to no more than the
//# value given in equation (4).
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
//= type=test
//= reason=Non-SACK third DupACK threshold uses flight minus limited_sent; wire assertion flight=24, limited=8, ssthresh=8 at MSS4. Negotiated SACK partial advancing ACK trace additionally retains unacknowledged Limited Transmit exclusion. ECN reduction epoch sharing is separately scoped.
//# When [RFC3042] is in use, additional data sent in limited transmit MUST NOT be included
//# in this calculation.
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
//= type=test
//= reason=Explicit before-ACK/after-ACK/after-output cwnd invariance for first two ordinary duplicates; sack_limited_transmit_requires_new_evidence_including_duplex_ack asserts SACK invariance and evidence gating separately.
//# Further, the TCP sender MUST NOT change cwnd to reflect these two segments [RFC3042].
//= https://www.rfc-editor.org/rfc/rfc3042#section-2
//= type=test
//= reason=Non-SACK first two consecutive duplicates grant fresh output; advancing/ineligible ACKs reset the epoch. Wire tests assert fresh sequence, one packet per grant, cwnd invariance, and denial with exhausted window or queue. Negotiated SACK uses RFC6675 SetPipe, not a claim of one output packet per SACK ACK.
//# When a TCP sender has previously unsent data queued for transmission it SHOULD use the
//# Limited Transmit algorithm, which calls for a TCP sender to transmit new data upon the
//# arrival of the first two consecutive duplicate ACKs when the following conditions are
//# satisfied:
//= https://www.rfc-editor.org/rfc/rfc3042#section-2
//= type=test
//= reason=Before duplicate ACK, after input and after output cwnd are equal for both grants; third duplicate enters fast retransmit independently.
//# The congestion window (cwnd) MUST NOT be changed when these new segments are transmitted.
//= https://www.rfc-editor.org/rfc/rfc3042#section-2
//= type=test
//= reason=Four original MSS fill cwnd; two duplicate ACKs each admit one fresh MSS and then stop. Final flight=cwnd+2*SMSS; third ACK repairs original UNA.
//# The amount of outstanding data would remain less than or equal to the congestion window
//# plus 2 segments. In other words, the sender can only send two segments beyond the
//# congestion window (cwnd).
fn limited_transmit_is_one_packet_per_duplicate_and_excluded_from_threshold() {
    let (mut a, mut b) = primed_pair(config(64, 4), 100);
    a.write(b"abcdefghijklmnopqrstuvwxyzABCDEF").unwrap();
    let pkts = tx_n(&mut a, 40, 4);
    assert_eq!(a.flight(), 16);
    no_tx(&mut a, 40);
    let cwnd = a.congestion.cwnd();
    for (now, bytes) in [(50, &pkts[1]), (60, &pkts[2])] {
        b.input(now, &seg_a(bytes)).unwrap();
        deliver(&mut b, &mut a, now);
        assert_eq!((a.limited_pending, a.congestion.cwnd()), (true, cwnd));
        let next = a.snd_nxt;
        let extra = packet(&mut a, now);
        let seg = seg_a(&extra);
        assert_eq!((seg.header.sequence, seg.payload.len(), a.congestion.cwnd(), a.limited_pending), (next.0, 4, cwnd, false));
        no_tx(&mut a, now);
    }
    assert_eq!((a.flight(), a.limited_sent), (24, 8));
    b.input(70, &seg_a(&pkts[3])).unwrap();
    deliver(&mut b, &mut a, 70);
    assert_eq!((a.retx_pending, a.congestion.ssthresh()), (true, 8));
    assert_eq!(seg_a(&packet(&mut a, 80)).payload, b"abcd");
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3042#section-2
//= type=test
//= reason=Ordinary first two duplicate ACKs: no peer-window headroom emits nothing; one-MSS headroom emits one fresh packet only. Queue exhaustion independently emits nothing. Failed encoding preserves grant/accounting and successful output preserves cwnd.
//# The receiver's advertised window allows the transmission of the segment.
fn limited_transmit_window_queue_and_failed_output() {
    for (window, queued, packets) in [(16, 32, 0), (20, 32, 1), (64, 16, 0)] {
        let (mut a, _) = primed_pair(config(64, 4), u32::MAX - 7);
        a.write(&vec![1; queued]).unwrap();
        tx_n(&mut a, 40, 4);
        let una = a.snd_una;
        if a.snd_wnd != u32::from(window) { ack_a(&mut a, 45, una, window); }
        let (cwnd, end) = (a.congestion.cwnd(), a.snd_nxt);
        for duplicate in 1..=2 {
            let now = 50 + u64::from(duplicate) * 10;
            ack_a(&mut a, now, una, window);
            assert_eq!((a.duplicate_acks, a.limited_pending), (duplicate, true));
            if duplicate <= packets {
                small_tx(&mut a, now, 8);
                assert_eq!((a.snd_nxt, a.limited_sent, a.limited_pending), (end, 0, true));
                let _raw = packet(&mut a, now); let seg = seg_a(&_raw);
                assert_eq!((seg.header.sequence, seg.payload.len()), (end.0, 4));
            }
            no_tx(&mut a, now);
            assert_eq!((a.congestion.cwnd(), a.limited_sent), (cwnd, u32::from(packets) * 4));
            assert!(a.flight() <= u32::from(window) && a.flight() <= cwnd + 2 * a.mss as u32);
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6298#section-3
//= type=test
//= reason=Ordinary retransmitted flight followed by newly sent data.
//# TCP MUST use Karn's algorithm [KP87] for taking RTT samples.
//= https://www.rfc-editor.org/rfc/rfc6298#section-3
//= type=test
//= reason=Ordinary retransmitted flight followed by newly sent data.
//# That is, RTT samples MUST NOT be made using segments that were retransmitted (and thus
//# for which it is ambiguous whether the reply was for the first instance of the packet
//# or a later instance).
//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//= reason=Ordinary retransmitted flight followed by newly sent data.
//# Note that after retransmitting, once a new RTT measurement is obtained (which can only
//# happen when new data has been sent and acknowledged), the computations outlined in
//# Section 2 are performed, including the computation of RTO, which may result in
//# "collapsing" RTO back down after it has been subject to exponential back off (rule
//# 5.5).
fn karn_discards_retransmission_samples_but_can_time_fresh_sequence_space() {
    let (mut a, _) = pair(config(64, 4), 100);
    a.write(b"abcdefghijkl").unwrap();
    tx_n(&mut a, 40, 2);
    let deadline = a.rto_deadline.unwrap();
    a.timeout(deadline).unwrap();
    packet(&mut a, deadline);
    assert!(a.sample.is_none());
    ack_a(&mut a, deadline + 10, Seq(105), 64);
    assert_eq!(seg_a(&packet(&mut a, deadline + 20)).payload, b"efgh");
    assert!(a.sample.is_none());
    assert_eq!(seg_a(&packet(&mut a, deadline + 20)).payload, b"ijkl");
    assert_eq!(a.sample, Some((Seq(113), deadline + 20)));
    ack_a(&mut a, deadline + 30, Seq(113), 64);
    assert_eq!((a.sample, a.rto()), (None, 1_000_000));
}

#[test]
fn non_sack_timeout_resends_the_flight_go_back_n_under_slow_start() {
    for iss in [100, u32::MAX - 150] {
        let (mut a, _) = pair(config(4096, 100), iss);
        a.set_nagle(false);
        a.write(&[7; 1200]).unwrap();
        let base = a.snd_una;
        let originals = super::test_support::drain_wire(&mut a, 40, 2048, 32).len();
        assert!(originals >= 4, "{originals}");
        let (high, deadline) = (a.snd_nxt, a.rto_deadline.unwrap());
        a.timeout(deadline).unwrap();
        assert_eq!(a.congestion.cwnd(), 100);
        let sent = |a: &mut Connection, now| {
            super::test_support::drain_wire(a, now, 2048, 16)
                .into_iter()
                .map(|(seq, len, _)| (Seq(seq).distance_from(base), len))
                .collect::<Vec<_>>()
        };
        assert_eq!(sent(&mut a, deadline), [(0, 100)]);
        ack_a(&mut a, deadline + 10, base.wrapping_add(100), 4096);
        assert_eq!((sent(&mut a, deadline + 10), a.snd_nxt), (vec![(100, 100), (200, 100)], high));
        // The receiver held [200, 300): the frontier skips it.
        ack_a(&mut a, deadline + 20, base.wrapping_add(300), 4096);
        let flight = high.distance_from(base);
        assert_eq!(sent(&mut a, deadline + 20), (3..6).map(|i| (i * 100, 100)).collect::<Vec<_>>(), "{flight}");
        let mut now = deadline + 20;
        while a.sack_post_rto.is_some() {
            now += 10;
            assert!(now < a.rto_deadline.unwrap(), "repair waited for a timeout");
            let ack = a.data_high();
            ack_a(&mut a, now, ack, 4096);
            super::test_support::drain_wire(&mut a, now, 2048, 16);
        }
        assert!(a.snd_una.at_or_after(high) && a.consecutive_timeouts == 0 && (a.snd_nxt.after(high) || a.send.len() == 0));
    }
}

#[test]
fn lost_payload_and_fin_are_retransmitted_together() {
    let (mut a, mut b) = pair(config(64, 8), 100);
    a.write(b"last").unwrap();
    a.shutdown().unwrap();
    let _lost = packet(&mut a, 40);
    let (high, deadline) = (a.snd_nxt, a.rto_deadline.unwrap());
    a.timeout(deadline).unwrap();
    let bytes = deliver(&mut a, &mut b, deadline);
    let seg = seg_a(&bytes);
    assert_eq!((seg.payload, seg.header.flags & FIN != 0, a.snd_nxt), (&b"last"[..], true, high));
    assert_eq!((b.read(&mut [0; 8]), b.read(&mut [0; 8])), (Ok(4), Ok(0)));
    deliver(&mut b, &mut a, deadline);
    assert_eq!((a.state(), a.rto_deadline), (State::FinWait2, None));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.4
//= type=test
//# This interval MUST be configurable (MUST-27) and MUST default to no less than
//# two hours (MUST-28).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.4
//= type=test
//= reason=Default configuration is off; per-connection enable, override and disable update the timers.
//# If
//# keep-alives are included, the application MUST be able to turn them
//# on or off for each TCP connection (MUST-24), and they MUST default to
//# off (MUST-25).
fn keepalive_can_be_disabled_or_overridden_without_reusing_stale_deadlines() {
    assert_eq!((ConnectionConfig::default().keepalive, KeepaliveConfig::default().idle_us), (None, 7_200_000_000));
    let (mut a, _) = pair(config(64, 8), 100);
    a.update_time(1_000_000).unwrap();
    let keepalive = KeepaliveConfig { idle_us: 100, interval_us: 50, probes: 2, send_garbage: false };
    a.set_keepalive(Some(keepalive)).unwrap();
    assert_eq!(a.next_deadline(), Some(1_000_100));
    a.timeout(1_000_100).unwrap();
    packet(&mut a, 1_000_100);
    assert_eq!(a.keepalive_probes, 1);
    a.update_time(1_000_120).unwrap();
    a.set_keepalive(Some(keepalive)).unwrap();
    assert_eq!((a.keepalive_probes, a.next_deadline()), (0, Some(1_000_220)));
    a.timeout(1_000_220).unwrap();
    assert!(a.keepalive_pending);
    a.set_keepalive(None).unwrap();
    assert_eq!((a.keepalive_pending, a.next_deadline()), (false, None));
    no_tx(&mut a, 1_000_220);
    for invalid in [
        KeepaliveConfig { idle_us: 0, ..keepalive },
        KeepaliveConfig { interval_us: 0, ..keepalive },
        KeepaliveConfig { probes: 1, ..keepalive },
    ] {
        assert_eq!(a.set_keepalive(Some(invalid)), Err(Error::InvalidArgument));
    }
    let mut cfg = config(64, 8);
    cfg.keepalive = Some(keepalive);
    assert!(Connection::active(tuple(), cfg, 100, 0).is_ok());
}
#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.4
//= type=test
//# Delete the TCB and return "error: closing" responses to any queued
//# SENDs, or RECEIVEs.
fn syn_sent_shutdown_cancels_unsent_and_sent_open() {
    for sent in [false, true] {
        let mut a = Connection::active(tuple(), config(64, 8), 100, 0).unwrap();
        a.write(b"queued").unwrap();
        if sent {
            packet(&mut a, 0);
            // Even an already queued response must not escape local cancellation.
            inject(&mut a, 10, Seq(0), Seq(999), ACK, 64, b"");
            assert!(a.pending_rst.is_some());
        }
        a.shutdown().unwrap();
        assert_eq!(a.state(), State::Closed);
        assert_eq!(a.close_reason(), Some(CloseReason::Normal));
        assert_eq!(a.take_events().closed, Some(CloseReason::Normal));
        assert_eq!(a.write(b"late"), Err(Error::InvalidState));
        assert_eq!(a.read(&mut [0; 1]), Err(Error::InvalidState));
        assert_eq!(a.next_deadline(), None);
        assert_eq!(a.transmit(20, &mut []), Ok(None));
        a.timeout(180_000_000).unwrap();
        assert_eq!(a.transmit(180_000_000, &mut [0; 64]), Ok(None));
        a.shutdown().unwrap();
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.5
//= type=test
//= reason=Default abort_with_ack=false retains the illustrated bare reset; enabled formatting has separate byte-exact coverage.
//# Send a reset segment:
//# <SEQ=SND.NXT><CTL=RST>
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.5
//= type=test
//# All queued SENDs and RECEIVEs should be given "connection reset"
//# notification. Delete the TCB, enter CLOSED state, and return.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.5
//= type=test
//# Respond with "ok" and delete the TCB, enter CLOSED state, and return.
fn abort_state_matrix_cancels_work_and_only_resets_required_states() {
    for state in [
        State::SynSent, State::SynReceived, State::Established, State::FinWait1, State::FinWait2,
        State::CloseWait, State::Closing, State::LastAck, State::TimeWait,
    ] {
        let (mut a, _) = pair(config(64, 8), 100);
        a.write(b"queued").unwrap();
        a.state = state;
        a.pending_rst = Some((Seq(999), true));
        a.abort();
        assert_eq!((a.state(), a.close_reason(), a.take_events().closed, a.next_deadline()), (State::Closed, Some(CloseReason::Aborted), Some(CloseReason::Aborted), None));
        assert_eq!((a.write(b"late"), a.read(&mut [0; 1])), (Err(Error::InvalidState), Err(Error::InvalidState)));
        a.abort(); // Idempotence must not erase the required reset.
        if matches!(state, State::SynReceived | State::Established | State::FinWait1 | State::FinWait2 | State::CloseWait) {
            small_tx(&mut a, 40, 19);
            let _raw = packet(&mut a, 40); let reset = seg_a(&_raw);
            assert_eq!((reset.header.flags, reset.header.sequence, reset.payload.is_empty()), (RST, a.snd_nxt.0, true));
        }
        assert_eq!(a.transmit(50, &mut []), Ok(None));
    }
}

#[test]
fn abort_with_ack_does_not_change_handshake_rejection_resets() {
    for enabled in [false, true] {
        let cfg = ConnectionConfig { abort_with_ack: enabled, ..config(64, 8) };
        let mut a = Connection::active(tuple(), cfg.clone(), u32::MAX, 0).unwrap();
        let syn = packet(&mut a, 0);
        let mut b = Connection::passive(reverse(tuple()), cfg, 900, 10, &seg_a(&syn)).unwrap();
        packet(&mut b, 20);
        let (next, una) = (b.receive.next(), b.snd_una);
        inject(&mut b, 30, next, una, ACK, 64, b"");
        let h = seg_b(&packet(&mut b, 30)).header;
        assert_eq!((h.flags, h.sequence, h.acknowledgment, h.window, b.state()), (RST, una.0, 0, 0, State::SynReceived));
        inject(&mut a, 30, Seq(900), Seq(1), SYN | ACK, 64, b"");
        let h = seg_a(&packet(&mut a, 30)).header;
        assert_eq!((h.flags, h.sequence, h.acknowledgment, h.window, a.state()), (RST, 1, 0, 0, State::SynSent));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
//= type=test
//= reason=Byte-exact default/opt-in abort resets, completed/incomplete handshake, state matrix, sequence/timestamp wrap and failed-output retry. Bare RST echoes zero; RST|ACK echoes TS.Recent.
//# When the ACK bit is set
//# in an outgoing segment, the sender MUST echo a recently received
//# TSval sent by the remote TCP in the TSval field of a Timestamps
//# option.
fn abort_with_ack_is_scoped_and_byte_exact() {
    assert!(!ConnectionConfig::default().abort_with_ack);
    for enabled in [false, true] {
        for timestamps in [false, true] {
            for complete in [false, true] {
                for state in [
                    State::Closed, State::SynSent, State::SynReceived, State::Established,
                    State::FinWait1, State::FinWait2, State::CloseWait, State::Closing,
                    State::LastAck, State::TimeWait,
                ] {
                    let cfg = ConnectionConfig { abort_with_ack: enabled, timestamps, ..config(64, 8) };
                    let (a, b) = pair(cfg, u32::MAX);
                    for mut c in [a, b] {
                        c.state = state;
                        c.handshake_complete = complete;
                        c.set_timestamp_offset(u32::MAX);
                        c.ts_recent = u32::MAX;
                        c.reset_echo = Some(123);
                        c.reset_reply = true;
                        let (seq, ack, window) = (c.snd_nxt, c.receive.next(), c.advertised_window(false));
                        let emits = matches!(state, State::SynReceived | State::Established | State::FinWait1 | State::FinWait2 | State::CloseWait);
                        let with_ack = enabled && complete && state != State::SynReceived;
                        c.abort();
                        c.abort();
                        if !emits {
                            assert_eq!(c.transmit(2_000, &mut []), Ok(None));
                            continue;
                        }
                        let before = (c.pending_rst, c.now, c.last_timestamp_sent_at);
                        let size = if timestamps { 32 } else { 20 };
                        small_tx(&mut c, 2_000, size - 1);
                        assert_eq!((c.pending_rst, c.now, c.last_timestamp_sent_at), before);
                        let bytes = packet(&mut c, 2_000);
                        let mut options = Vec::new();
                        if timestamps {
                            options.extend_from_slice(&[1, 1, 8, 10]);
                            options.extend_from_slice(&1u32.to_be_bytes());
                            options.extend_from_slice(&(if with_ack { u32::MAX } else { 0 }).to_be_bytes());
                        }
                        let mut expected = vec![0; size];
                        let h = Header {
                            source_port: c.tuple.local.port(),
                            destination_port: c.tuple.remote.port(),
                            sequence: seq.0,
                            acknowledgment: ack.0,
                            flags: RST | if with_ack { ACK } else { 0 },
                            window,
                            urgent_pointer: 0,
                        };
                        assert_eq!(wire::encode(ip(c.tuple()), h, &options, &[], &mut expected).unwrap(), size);
                        assert_eq!(bytes, expected, "{state:?} enabled={enabled} complete={complete}");
                        assert_eq!(c.transmit(3_000, &mut []), Ok(None));
                    }
                }
            }
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.3
//= type=test
//# An ACK SHOULD be generated for at least every second full-sized segment
//# or 2*RMSS bytes of new data (where RMSS is the MSS specified by the TCP
//# endpoint receiving the segments to be acknowledged, or the default value
//# if not specified) (SHLD-19).
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
//= type=test
//= reason=Newly received small segments now count toward second-segment feedback regardless of RMSS, without changing PMTU or MSS. Both small-segment tests assert immediate second ACK, transactional failed output, piggyback reset and RMSS-sized feedback; operative delayed timer is separately asserted.
//# In some cases, the sender and receiver may not agree on what constitutes a full-sized segment.
//# An implementation is deemed to comply with this requirement if it sends at least one
//# acknowledgment every time it receives 2*RMSS bytes of new data from the sender, where RMSS is
//# the Maximum Segment Size specified by the receiver to the sender (or the default value of 536
//# bytes, per [RFC1122], if the receiver does not specify an MSS option during connection
//# establishment). The sender may be forced to use a segment size less than RMSS due to the
//# maximum transmission unit (MTU), the path MTU discovery algorithm or other factors. For
//# instance, consider the case when the receiver announces an RMSS of X bytes but the sender ends
//# up using a segment size of Y bytes (Y < X) due to path MTU discovery (or the sender's MTU
//# size). The receiver will generate stretch ACKs if it waits for 2*X bytes to arrive before an
//# ACK is sent. Clearly this will take more than 2 segments of size Y bytes. Therefore, while a
//# specific algorithm is not defined, it is desirable for receivers to attempt to prevent this
//# situation, for example, by acknowledging at least every second segment, regardless of size.
//# Finally, we repeat that an ACK MUST NOT be delayed for more than 500 ms waiting on a second
//# full-sized segment to arrive.
fn delayed_ack_counts_small_segments_and_commits_only_with_output() {
    let (mut a, _) = pair(config(128, 8), 100);
    a.mss = 4;
    let ack = a.snd_nxt;
    for i in 0..2 {
        let next = a.receive.next();
        inject(&mut a, 40 + i, next, ack, ACK, 128, b"ab");
        assert_eq!((a.unacked_bytes, a.unacked_segments, a.ack_pending), (2 * (i + 1) as u32, (i + 1) as u8, i == 1));
    }
    let before = (a.unacked_bytes, a.unacked_segments, a.ack_pending, a.now);
    small_tx(&mut a, 50, 19);
    assert_eq!((a.unacked_bytes, a.unacked_segments, a.ack_pending, a.now), before);
    packet(&mut a, 50);
    assert_eq!(a.unacked_bytes, 0);
    let next = a.receive.next();
    inject(&mut a, 60, next, ack, ACK, 128, b"ab");
    assert_eq!((a.ack_pending, a.unacked_bytes), (false, 2));
    no_tx(&mut a, 70);
    assert_eq!(a.unacked_bytes, 2);
    a.write(b"reply").unwrap();
    packet(&mut a, 70);
    assert_eq!(a.unacked_bytes, 0);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
//= type=test
//= reason=Receiver role, all recovery profiles. Default 200ms timer; configuration rejects >=500ms. Existing tests assert no early output, timeout at first packet+200ms, and immediate second full-RMSS ACK; caller must service scheduled timeout/poll. Not a guarantee when host ignores deadlines.
//# The delayed ACK algorithm specified in [RFC1122] SHOULD be used by a TCP receiver.
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
//= type=test
//= reason=Receiver role, all recovery profiles. Default 200ms timer; configuration rejects >=500ms. Existing tests assert no early output, timeout at first packet+200ms, and immediate second full-RMSS ACK; caller must service scheduled timeout/poll. Not a guarantee when host ignores deadlines.
//# When using delayed ACKs, a TCP receiver MUST NOT excessively delay acknowledgments.
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
//= type=test
//= reason=Receiver role, all recovery profiles. Default 200ms timer; configuration rejects >=500ms. Existing tests assert no early output, timeout at first packet+200ms, and immediate second full-RMSS ACK; caller must service scheduled timeout/poll. Not a guarantee when host ignores deadlines.
//# Specifically, an ACK SHOULD be generated for at least every second full-sized segment,
//# and MUST be generated within 500 ms of the arrival of the first unacknowledged packet.
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
//= type=test
//= reason=Receiver role, all recovery profiles. Default 200ms timer; configuration rejects >=500ms. Existing tests assert no early output, timeout at first packet+200ms, and immediate second full-RMSS ACK; caller must service scheduled timeout/poll. Not a guarantee when host ignores deadlines.
//# Finally, we repeat that an ACK MUST NOT be delayed for more than 500 ms waiting on a
//# second full-sized segment to arrive.
fn delayed_ack_uses_advertised_receive_mss_not_peer_send_mss() {
    for receive_limit in [28, 100] {
        let mut cfg = config(128, 16);
        cfg.receive_ip_payload_limit = receive_limit;
        let mut a = Connection::active(tuple(), cfg, 100, 0).unwrap();
        let bytes = packet(&mut a, 0);
        let syn = seg_a(&bytes);
        let rmss = syn.options.mss.unwrap();
        assert_eq!(rmss, 16.min(receive_limit - 20));
        let mut b = Connection::passive(reverse(tuple()), config(128, 4), 900, 10, &syn).unwrap();
        deliver(&mut b, &mut a, 20);
        deliver(&mut a, &mut b, 30);
        assert_eq!(a.mss, 4);
        let ack = a.snd_nxt;
        for (i, now) in [40, 50].into_iter().enumerate() {
            let next = a.receive.next();
            inject(&mut a, now, next, ack, ACK, 128, b"abcd");
            assert_eq!((a.unacked_segments, a.ack_pending), ((i + 1) as u8, i == 1));
            if i == 0 { no_tx(&mut a, now); }
        }
        assert_eq!(a.ack_deadline, None);
        packet(&mut a, 50);
        for i in 0..2 {
            let (now, next) = (200_050 + i, a.receive.next());
            inject(&mut a, now, next, ack, ACK, 128, &vec![0; rmss as usize]);
            assert_eq!((a.unacked_segments, a.unacked_bytes, a.ack_pending), ((i + 1) as u8, (i + 1) as u32 * u32::from(rmss), i == 1));
            if i == 0 { no_tx(&mut a, now); }
        }
        packet(&mut a, 200_052);
        assert_eq!((a.unacked_segments, a.unacked_bytes), (0, 0));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.1
//= type=test
//= reason=Asserts the initial RTO deadline and successive doubled intervals, including failed output attempts.
//# The transmitting host SHOULD send the first zero-window probe when a
//# zero window has existed for the retransmission timeout period (SHLD-
//# 29) (Section 3.8.1), and SHOULD increase exponentially the interval
//# between successive probes (SHLD-30).
fn persist_uses_updated_rto_once_per_episode() {
    let (mut a, _) = pair(config(64, 4), 100);
    a.write(b"abcdefgh").unwrap();
    packet(&mut a, 40);
    let old_rto = a.rto();
    let ack = a.snd_nxt;
    ack_a(&mut a, 2_000_040, ack, 0);
    let first_rto = a.rto();
    assert!(first_rto > old_rto);
    assert_eq!((a.persist_interval, a.persist_deadline), (first_rto, Some(a.now + first_rto)));
    let deadline = a.loss_timer.unwrap().1;
    a.arm_work();
    assert_eq!(a.persist_deadline, Some(deadline));
    a.timeout(deadline).unwrap();
    a.arm_work();
    assert_eq!((a.persist_deadline, a.probe_pending), (None, true));
    small_tx(&mut a, deadline, 19);
    assert_eq!(a.persist_interval, first_rto);
    packet(&mut a, deadline);
    assert_eq!(a.persist_interval, 2 * first_rto);
    let second = a.loss_timer.unwrap().1;
    // A responsive, still-closed window must not restart the backoff.
    let ack = a.snd_nxt;
    ack_a(&mut a, deadline + 1, ack, 0);
    a.arm_work();
    assert_eq!((a.persist_deadline, a.persist_interval), (Some(second), 2 * first_rto));
    a.timeout(second).unwrap();
    packet(&mut a, second);
    assert_eq!(a.persist_interval, 4 * first_rto);
    let ack = a.snd_nxt;
    ack_a(&mut a, second + 1, ack, 64);
    assert_eq!((a.persist_interval, a.persist_deadline), (0, None));
    ack_a(&mut a, second + 2, ack, 0);
    assert_eq!((a.persist_interval, a.persist_deadline), (a.rto(), Some(second + 2 + a.rto())));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.4.2
//= type=test
//# For this specification the MSL is taken to be 2 minutes.
fn time_wait_defaults_to_120_seconds_beside_a_two_minute_msl() {
    let cfg = ConnectionConfig::default();
    assert_eq!(cfg.timebase.max_segment_lifetime_us, 120_000_000);
    assert_eq!(cfg.time_wait_us, 120_000_000);
    let mut a = Connection::active(tuple(), config(64, 8), 100, 5).unwrap();
    a.time_wait();
    assert_eq!(a.time_wait_deadline, Some(5 + 120_000_000));
}

#[test]
fn time_wait_accepts_any_positive_duration_and_ends_at_its_deadline() {
    for units_per_second in [1_000_000, 1_000_000_000] {
        for time_wait_us in [1, 2, 1_000, 59_999_999, 120_000_000, 240_000_001, u64::MAX] {
            let mut cfg = config(64, 8);
            cfg.timebase.units_per_second = units_per_second;
            cfg.time_wait_us = time_wait_us;
            let mut a = Connection::active(tuple(), cfg, 100, 5).unwrap();
            a.time_wait();
            let deadline = 5u64.saturating_add(time_wait_us.saturating_mul(units_per_second / 1_000_000));
            assert_eq!((a.time_wait_deadline, a.next_deadline()), (Some(deadline), Some(deadline)));
            a.timeout(deadline - 1).unwrap();
            assert_eq!((a.state(), a.time_wait_valid(deadline - 1), a.time_wait_valid(deadline)), (State::TimeWait, true, false));
            if deadline < u64::MAX {
                a.timeout(deadline).unwrap();
                assert_eq!((a.state(), a.next_deadline()), (State::Closed, None));
            }
        }
    }
    let mut cfg = config(64, 8);
    cfg.time_wait_us = 0;
    assert!(matches!(Connection::active(tuple(), cfg, 100, 0), Err(Error::InvalidArgument)));
}

#[test]
fn shortest_time_wait_still_acknowledges_the_peer_fin() {
    let mut cfg = config(64, 8);
    cfg.time_wait_us = 1;
    let (mut a, mut b) = pair(cfg, 100);
    a.shutdown().unwrap();
    deliver(&mut a, &mut b, 40);
    deliver(&mut b, &mut a, 50);
    assert_eq!(a.state(), State::FinWait2);
    b.shutdown().unwrap();
    deliver(&mut b, &mut a, 60);
    assert_eq!((a.state(), b.state()), (State::TimeWait, State::LastAck));
    a.timeout(60).unwrap();
    assert_eq!(a.state(), State::TimeWait);
    deliver(&mut a, &mut b, 60);
    assert_eq!((b.state(), b.close_reason(), a.next_deadline()), (State::Closed, Some(CloseReason::Normal), Some(61)));
    a.timeout(61).unwrap();
    assert_eq!(a.state(), State::Closed);
    no_tx(&mut a, 61);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.1
//= type=test
//# TCP endpoints MUST implement both sending and receiving the MSS Option
//# (MUST-14).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.1
//= type=test
//# TCP implementations SHOULD send an MSS Option in every SYN segment when its
//# receive MSS differs from the default 536 for IPv4 or 1220 for IPv6 (SHLD-5),
//# and MAY send it always (MAY-3).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.1
//= type=test
//# The maximum size of a segment that a TCP endpoint really sends, the
//# "effective send MSS", MUST be the smaller (MUST-16) of the send MSS
//# (that reflects the available reassembly buffer size at the remote
//# host, the EMTU_R [19]) and the largest transmission size permitted by
//# the IP layer (EMTU_S [19]):
fn mss_offers_and_asymmetric_send_limits_for_both_address_families() {
    let v6 = Tuple { local: "[2001:db8::1]:1000".parse().unwrap(), remote: "[2001:db8::2]:2000".parse().unwrap() };
    for tuple in [tuple(), v6] {
        let default_mss = if tuple.local.is_ipv4() { 536 } else { 1220 };
        for (local_mss, peer_mss) in [(default_mss, 300), (300, default_mss), (1460, 1460)] {
            let mut a = Connection::active(tuple, config(8192, local_mss), 100, 0).unwrap();
            let bytes = packet(&mut a, 0);
            let syn = wire::parse(ip(tuple), &bytes).unwrap();
            assert_eq!(syn.options.mss, Some(local_mss));
            let mut b = Connection::passive(reverse(tuple), config(8192, peer_mss), 900, 10, &syn).unwrap();
            let synack = deliver(&mut b, &mut a, 20);
            assert_eq!(wire::parse(ip(reverse(tuple)), &synack).unwrap().options.mss, Some(peer_mss));
            deliver(&mut a, &mut b, 30);
            let effective = usize::from(local_mss.min(peer_mss).min(if tuple.local.is_ipv4() { u16::MAX } else { 1220 }));
            assert_eq!((a.mss, b.mss), (effective, effective));
            for sender in [&mut a, &mut b] {
                sender.write(&vec![42; 4096]).unwrap();
                let _raw = packet(sender, 40); let data = seg_of(sender, &_raw);
                assert_eq!((data.payload.len(), data.options.mss), (effective, None));
            }
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.4
//= type=test
//# and they MUST default to off (MUST-25).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.4
//= type=test
//# Keep-alive packets MUST only be sent when no sent data is outstanding, and
//# no data or acknowledgment packets have been received for the connection
//# within an interval (MUST-26).
fn keepalive_defaults_off_and_is_suppressed_by_outstanding_data() {
    assert_eq!(ConnectionConfig::default().keepalive, None);
    let (mut a, _) = pair(config(64, 8), 100);
    a.timeout(7_200_000_100).unwrap();
    assert_eq!((a.keepalive_deadline, a.keepalive_pending), (None, false));
    no_tx(&mut a, 7_200_000_100);

    let (mut a, _) = pair(config(64, 8), 100);
    a.set_keepalive(Some(KeepaliveConfig { idle_us: 100, interval_us: 50, probes: 2, send_garbage: false })).unwrap();
    a.timeout(a.keepalive_deadline.unwrap()).unwrap();
    assert!(a.keepalive_pending);
    a.write(b"data").unwrap();
    assert!(!a.keepalive_pending);
    packet(&mut a, 130);
    assert_eq!((a.flight(), a.keepalive_deadline), (4, None));
    a.timeout(230).unwrap();
    no_tx(&mut a, 230);
    let ack = a.snd_nxt;
    ack_a(&mut a, 240, ack, 64);
    assert_eq!(a.keepalive_deadline, Some(340));
    a.timeout(339).unwrap();
    no_tx(&mut a, 339);
    a.timeout(340).unwrap();
    let _raw = packet(&mut a, 340); let probe = seg_a(&_raw);
    assert_eq!((probe.header.sequence, probe.payload.is_empty()), (a.snd_nxt.wrapping_add(u32::MAX).0, true));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.6
//= type=test
//# If the local TCP connection is closed by the remote side due to a FIN or RST
//# received from the remote side, then the local application MUST be informed
//# whether it closed normally or was aborted (MUST-12).
fn remote_fin_and_reset_have_distinct_close_notifications() {
    let (mut a, mut b) = pair(config(64, 8), 100);
    b.shutdown().unwrap();
    deliver(&mut b, &mut a, 40);
    let ev = a.take_events();
    assert_eq!((ev.half_closed, ev.closed, a.read(&mut [0; 1])), (true, None, Ok(0)));
    a.shutdown().unwrap();
    deliver(&mut a, &mut b, 50);
    deliver(&mut b, &mut a, 60);
    assert_eq!((a.take_events().closed, a.close_reason()), (Some(CloseReason::Normal), Some(CloseReason::Normal)));

    let (mut a, _) = pair(config(64, 8), 100);
    let ack = a.snd_nxt;
    ack_f(&mut a, 40, ack, RST, 64);
    let ev = a.take_events();
    assert_eq!((ev.half_closed, ev.closed, a.close_reason(), a.read(&mut [0; 1])), (false, Some(CloseReason::Reset), Some(CloseReason::Reset), Err(Error::InvalidState)));
}
#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6
//= type=test
//# However, a sending TCP peer MUST
//# be robust against window shrinking, which may cause the "usable
//# window" (see Section 3.8.6.2.1) to become negative (MUST-34).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6
//= type=test
//# If this happens, the sender SHOULD NOT send new data (SHLD-15), but
//# SHOULD retransmit normally the old unacknowledged data between
//# SND.UNA and SND.UNA+SND.WND (SHLD-16).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6
//= type=test
//# but SHOULD NOT
//# time out the connection if data beyond the right window edge is not
//# acknowledged (SHLD-17).
// Scope: Shrinking windows retain payload; original validity and retry coverage implement scaled first/sub-scale permission with conservative overflow fallback and separate persist.
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.4
//= type=test
//= reason=Shrinking windows retain payload; capacity-backed original validity and retry coverage implement scaled first/sub-scale retry permission with conservative overflow fallback and separate persist behavior.
//# Implementations MUST ensure that they handle a shrinking
//# window, as specified in Section 4.2.2.16 of [RFC1122].
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.4
//= type=test
//= reason=Fresh-data branch saturates latest-window credit after flight subtraction; no new data after shrinking below flight; retransmit policy never sends unsent tail.
//# 3)  The initial transmission MUST be within the window announced by
//# the most recent <ACK>.
// Scope: Capacity-backed original identity and per-coverage successful retries implement first/sub-scale permission; normal retries share pure planning and post-encode commit, with persist separate.
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.4
//= type=test
//= reason=Capacity-backed original identity and per-coverage successful retries implement first/sub-scale permission; all normal retry paths share pure planning and post-encode commit, while zero-window persist is separate.
//# 4)  On first retransmission, or if the sequence number is out of
//# window by less than 2^Rcv.Wind.Shift, then do normal
//# retransmission(s) without regard to the receiver window as long
//# as the original segment was in window when it was sent.
fn nonzero_shrink_below_flight_retains_bytes_retransmits_inside_and_reopens() {
    for iss in [100, u32::MAX - 4] {
        let mut cfg = config(64, 8);
        cfg.user_timeout_us = 5_000_000;
        let (mut a, _) = pair(cfg, iss);
        a.scaling = false;
        a.write(b"abcdefghijkl").unwrap();
        packet(&mut a, 40);
        let (una, high) = (a.snd_una, a.snd_nxt);
        ack_a(&mut a, 50, una, 3);
        assert_eq!((a.flight(), a.send.len()), (8, 12));
        no_tx(&mut a, 60);
        let when = a.rto_deadline.unwrap();
        a.timeout(when).unwrap();
        let before = (a.snd_nxt, a.rto_deadline, a.now, a.retx_pending);
        small_tx(&mut a, when + 1, 22);
        assert_eq!((a.snd_nxt, a.rto_deadline, a.now, a.retx_pending), before);
        let _raw = packet(&mut a, when + 1); let seg = seg_a(&_raw);
        assert_eq!((seg.header.sequence, seg.payload, a.snd_nxt), (una.0, &b"abc"[..], high));
        for now in [4_000_000, 8_000_000, 12_000_000, 16_000_000] {
            ack_a(&mut a, now, una, 3);
            assert_eq!(a.user_deadline(), None);
            a.timeout(now).unwrap();
            assert_eq!(a.state(), State::Established);
            if a.retx_pending && now != 16_000_000 {
                assert_eq!(seg_a(&packet(&mut a, now)).payload, b"abc");
            }
            assert_eq!((a.snd_nxt, a.send.len()), (high, 12));
        }
        ack_a(&mut a, 16_000_001, una, 64);
        assert_eq!(a.user_deadline(), Some(21_000_001));
        assert_eq!((seg_a(&packet(&mut a, 16_000_001)).payload, a.snd_nxt), (&b"abc"[..], high));
        ack_a(&mut a, 16_000_002, high, 64);
        assert_eq!(a.acknowledged(), 8);
        assert_eq!(seg_a(&packet(&mut a, 16_000_003)).payload, b"ijkl");
        let end = a.snd_nxt;
        ack_a(&mut a, 16_000_004, end, 64);
        assert_eq!((a.acknowledged(), a.send.len()), (12, 0));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6
//= type=test
//# but SHOULD NOT
//# time out the connection if data beyond the right window edge is not
//# acknowledged (SHLD-17).
fn shrink_liveness_rejects_stale_feedback_and_keeps_ordinary_boundary_timeout() {
    for iss in [100, u32::MAX - 4] {
        for window in [1, 7, 8, 9] {
            let mut cfg = config(64, 8);
            cfg.user_timeout_us = 5_000_000;
            let (mut a, _) = pair(cfg, iss);
            a.write(b"abcdefgh").unwrap();
            packet(&mut a, 40);
            let (seq, una) = (a.receive.next().wrapping_add(1), a.snd_una);
            inject(&mut a, 50, seq, una, ACK, window, b"");
            let baseline = a.user_deadline();
            inject(&mut a, 100, seq, una, ACK, window, b"");
            if window < 8 {
                assert_eq!(a.user_deadline(), None);
                let when = a.rto_deadline.unwrap();
                a.timeout(when).unwrap();
                packet(&mut a, when);
                assert_eq!(a.user_deadline(), Some(when + 5_000_000));
            } else {
                assert_eq!(a.user_deadline(), baseline);
            }
            let (deadline, feedback_at) = (a.user_deadline().unwrap(), a.now + 1);
            for (seq, ack, flags) in [
                (seq, una.wrapping_add(u32::MAX), ACK),
                (a.receive.next(), una, ACK),
                (seq, a.snd_nxt.wrapping_add(1), ACK),
                (seq, una, RST | ACK),
                (seq, una, SYN | ACK),
            ] {
                inject(&mut a, feedback_at, seq, ack, flags, 64, b"");
                assert_eq!((a.user_deadline(), a.snd_wnd), (Some(deadline), window as u32));
            }
            a.timeout(deadline - 1).unwrap();
            assert_eq!(a.state(), State::Established);
            a.timeout(deadline).unwrap();
            assert_eq!(a.close_reason(), Some(CloseReason::TimedOut));
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.1
//= type=test
//# The maximum size of a segment that a TCP endpoint really sends, the
//# "effective send MSS", MUST be the smaller (MUST-16) of the send MSS
//# (that reflects the available reassembly buffer size at the remote
//# host, the EMTU_R [19]) and the largest transmission size permitted by
//# the IP layer (EMTU_S [19]):
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.1
//= type=test
//# where MMS_R is the maximum size for a transport-layer message that
//# can be received (and reassembled at the IP layer) (MUST-67).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.3
//= type=test
//# As a result, when the effective MTU of an interface varies packet-to-
//# packet, TCP implementations SHOULD use the smallest effective MTU of
//# the interface to calculate the value to advertise in the MSS Option
//# (SHLD-6).
fn ip_limits_bound_receive_offer_send_payload_options_and_allocations() {
    let v6 = Tuple { local: "[2001:db8::1]:1000".parse().unwrap(), remote: "[2001:db8::2]:2000".parse().unwrap() };
    for tuple in [tuple(), v6] {
        let family_limit = if tuple.local.is_ipv4() { 65515 } else { 65535 };
        let max_mss = family_limit - 20;
        for (configured, receive, send, peer) in [
            (64, 25, 40, 64), (64, 100, 40, 9), (64, 21, 28, 64), (8, 100, 100, 64), (max_mss, u16::MAX, u16::MAX, max_mss),
        ] {
            let mut cfg = config(131072, configured);
            cfg.receive_ip_payload_limit = receive;
            cfg.send_ip_payload_limit = send;
            let mut a = Connection::active(tuple, cfg, 100, 0).unwrap();
            assert_eq!(a.config.mss, configured);
            let before = (a.snd_nxt, a.now, a.next_deadline());
            small_tx(&mut a, 1, 27);
            assert_eq!((a.snd_nxt, a.now, a.next_deadline(), a.syn_pending), (before.0, before.1, before.2, true));
            let bytes = packet(&mut a, 1);
            assert!(bytes.len() == 28 && bytes.len() <= send as usize);
            let syn = wire::parse(ip(tuple), &bytes).unwrap();
            assert_eq!(syn.options.mss, Some(configured.min(receive.min(family_limit) - 20)));
            assert!(syn.options.window_scale.is_some());
            let mut b = Connection::passive(reverse(tuple), config(131072, peer), 900, 10, &syn).unwrap();
            deliver(&mut b, &mut a, 20);
            assert_eq!(deliver(&mut a, &mut b, 30).len(), 20);
            let send_limit = send.min(if tuple.local.is_ipv4() { family_limit } else { 1240 });
            let effective = configured.min(peer).min(send_limit - 20) as usize;
            assert_eq!(a.mss, effective);
            a.write(&vec![42; effective + 1]).unwrap();
            let before = (a.snd_nxt, a.now, a.next_deadline());
            small_tx(&mut a, 40, 19 + effective);
            assert_eq!((a.snd_nxt, a.now, a.next_deadline()), before);
            let bytes = packet(&mut a, 40);
            assert!(bytes.len() == 20 + effective && bytes.len() <= send_limit as usize);
            assert_eq!(wire::parse(ip(tuple), &bytes).unwrap().payload.len(), effective);
            a.lower_mss(1).unwrap();
            assert_eq!(packet(&mut a, 50).len(), 21);
            a.abort();
            assert_eq!(packet(&mut a, 60).len(), 20);
        }
        for (receive, send) in [(0, 100), (20, 100), (100, 0), (100, 20), (100, 21), (100, 27)] {
            let mut cfg = config(64, 8);
            cfg.receive_ip_payload_limit = receive;
            cfg.send_ip_payload_limit = send;
            assert!(matches!(Connection::active(tuple, cfg, 100, 0), Err(Error::InvalidArgument)));
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# o  RFC 5961 [9], Section 5 describes a potential blind data
//# injection attack, and mitigation that implementations MAY
//# choose to include (MAY-12).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# TCP stacks that implement RFC
//# 5961 MUST add an input check that the ACK value is
//# acceptable only if it is in the range of ((SND.UNA -
//# MAX.SND.WND) =< SEG.ACK =< SND.NXT).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# All incoming segments
//# whose ACK value doesn't satisfy the above condition MUST be
//# discarded and an ACK sent back.
//= https://www.rfc-editor.org/rfc/rfc5961#section-1.1
//= type=test
//= reason=All three defenses are selected for ordinary endpoint operation; RST/SYN/ACK assertion matrices establish the operative behavior, not cryptographic/on-path protection or administrator threat assessment.
//# The mitigations suggested in this document
//# SHOULD be implemented in devices that regularly need to maintain TCP
//# connections of the kind most vulnerable to the attacks described in
//# this document.
// Actor/condition: TCP endpoint; selected blind-attack mitigation.
//= https://www.rfc-editor.org/rfc/rfc5961#section-1.1
//= type=test
//= reason=All three defenses are selected for ordinary endpoint operation; RST/SYN/ACK assertion matrices establish the operative behavior, not cryptographic/on-path protection or administrator threat assessment.
//# These mitigations
//# MAY be implemented in other cases.
// Actor/condition: TCP endpoint; selected blind-attack mitigation.
//= https://www.rfc-editor.org/rfc/rfc5961#section-5.2
//= type=test
//= reason=Selected DATA/FIN mitigation: inclusive serial ACK bounds, adjacent rejection, challenge fields and no receive/URG/FIN/window/send/timer effects are asserted. RST/SYN state validation remains prior to ordinary ACK/data handling.
//# All TCP stacks MAY implement the following mitigation.
// Actor/condition: TCP endpoint; ACK-bearing segments after state/control validation.
//= https://www.rfc-editor.org/rfc/rfc5961#section-5.2
//= type=test
//= reason=Selected DATA/FIN mitigation: inclusive serial ACK bounds, adjacent rejection, challenge fields and no receive/URG/FIN/window/send/timer effects are asserted. RST/SYN state validation remains prior to ordinary ACK/data handling.
//# TCP stacks
//# that implement this mitigation MUST add an additional input check to
//# any incoming segment.
// Actor/condition: TCP endpoint; ACK-bearing segments after state/control validation.
//= https://www.rfc-editor.org/rfc/rfc5961#section-5.2
//= type=test
//= reason=Selected DATA/FIN mitigation: inclusive serial ACK bounds, adjacent rejection, challenge fields and no receive/URG/FIN/window/send/timer effects are asserted. RST/SYN state validation remains prior to ordinary ACK/data handling.
//# All incoming segments whose ACK value doesn't satisfy the
//# above condition MUST be discarded and an ACK sent back.
// Actor/condition: TCP endpoint; ACK-bearing segments after state/control validation.
//= https://www.rfc-editor.org/rfc/rfc5961#section-5.2
//= type=test
//= reason=Inclusive lower/upper bounds, adjacent invalid values and modular wrap are explicitly asserted.
//# The ACK value is considered acceptable only if it is in the range of ((SND.UNA - MAX.SND.WND) <= SEG.ACK <= SND.NXT).
// Actor/condition: TCP endpoint; selected ACK bound mitigation.
fn rfc5961_ack_bounds_are_inclusive_and_reject_all_incoming_side_effects() {
    for iss in [100, u32::MAX - 4] {
        for bound in 0..4 {
            let (mut a, _) = pair(config(64, 8), iss);
            a.write(b"retained").unwrap();
            packet(&mut a, 40);
            let oldest = a.snd_una.wrapping_add(0u32.wrapping_sub(a.max_snd_wnd));
            let high = a.snd_nxt;
            let ack = [oldest, high, oldest.wrapping_add(u32::MAX), high.wrapping_add(1)][bound];
            let next = a.receive.next();
            let before = (a.snd_una, a.snd_wnd, a.wl1, a.wl2, a.progress_at, a.last_received, a.rto_deadline);
            inject(&mut a, 50, next.wrapping_add(1), ack, ACK | URG | FIN, 1, b"bad");
            if bound < 2 {
                assert_eq!((a.urgent_remaining(), a.send.len()), (1, if bound == 0 { 8 } else { 0 }));
                inject(&mut a, 60, next, high, ACK, 64, b"x");
                read_eq(&mut a, b"xbad");
                assert_eq!(a.state(), State::CloseWait);
            } else {
                assert_eq!((a.snd_una, a.snd_wnd, a.wl1, a.wl2, a.progress_at, a.last_received, a.rto_deadline), before);
                assert_eq!((a.urgent_remaining(), a.send.len(), a.receive.next(), a.state(), a.events_pending()), (0, 8, next, State::Established, false));
                let r = seg_a(&packet(&mut a, 50)).header;
                assert_eq!((r.flags, r.sequence, r.acknowledgment), (ACK, high.0, next.0));
                inject(&mut a, 60, next, high, ACK, 64, b"x");
                assert_eq!((a.read(&mut [0; 8]), a.state()), (Ok(1), State::Established));
            }
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# 2)  If the RST bit is set and the sequence number exactly
//# matches the next expected sequence number (RCV.NXT), then
//# TCP endpoints MUST reset the connection in the manner
//# prescribed below according to the connection state.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# RFC 5961 recommends that in
//# these synchronized states, if the SYN bit is set,
//# irrespective of the sequence number, TCP endpoints MUST send
//# a "challenge ACK" to the remote peer:
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# o  After sending the acknowledgment, TCP implementations MUST
//# drop the unacceptable segment and stop processing further.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//= reason=Exact-sequence inbound reset terminates, cancels all protocol output/deadlines, reports Reset and frees the send queue; received data and the terminal handle go at explicit release.
//# If the RST bit is set, then any outstanding RECEIVEs and SEND should receive "reset"
//# responses. All segment queues should be flushed. Users should also receive an
//# unsolicited general "connection reset" signal. Enter the CLOSED state, delete the TCB,
//# and return.
//= https://www.rfc-editor.org/rfc/rfc5961#section-1.1
//= type=test
//= reason=All three defenses are selected for ordinary endpoint operation; RST/SYN/ACK assertion matrices establish the operative behavior, not cryptographic/on-path protection or administrator threat assessment.
//# The mitigations suggested in this document
//# SHOULD be implemented in devices that regularly need to maintain TCP
//# connections of the kind most vulnerable to the attacks described in
//# this document.
// Actor/condition: TCP endpoint; selected blind-attack mitigation.
//= https://www.rfc-editor.org/rfc/rfc5961#section-1.1
//= type=test
//= reason=All three defenses are selected for ordinary endpoint operation; RST/SYN/ACK assertion matrices establish the operative behavior, not cryptographic/on-path protection or administrator threat assessment.
//# These mitigations
//# MAY be implemented in other cases.
// Actor/condition: TCP endpoint; selected blind-attack mitigation.
//= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
//= type=test
//= reason=Selected RST/SYN defenses: existing state/sequence matrix asserts exact reset termination, outside reset silence, nonexact in-window challenge and SYN challenge fields/drop. Matrix exercises sequence wrap and rejects appended text/URG/FIN/ACK effects.
//# Instead, implementations SHOULD implement the following steps in
//# place of those specified in [RFC0793] (as listed above).
// Actor/condition: TCP endpoint; selected blind-attack mitigation.
//= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
//= type=test
//= reason=Selected RST/SYN defenses: existing state/sequence matrix asserts exact reset termination, outside reset silence, nonexact in-window challenge and SYN challenge fields/drop. Matrix exercises sequence wrap and rejects appended text/URG/FIN/ACK effects.
//# 2) If the RST bit is set and the sequence number exactly matches the
//# next expected sequence number (RCV.NXT), then TCP MUST reset the
//# connection.
// Actor/condition: TCP endpoint; selected blind-attack mitigation.
//= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
//= type=test
//= reason=Selected RST/SYN defenses: existing state/sequence matrix asserts exact reset termination, outside reset silence, nonexact in-window challenge and SYN challenge fields/drop. Matrix exercises sequence wrap and rejects appended text/URG/FIN/ACK effects.
//# 3) If the RST bit is set and the sequence number does not exactly
//# match the next expected sequence value, yet is within the current
//# receive window (RCV.NXT < SEG.SEQ < RCV.NXT+RCV.WND), TCP MUST
//# send an acknowledgment (challenge ACK):
// Actor/condition: TCP endpoint; selected blind-attack mitigation.
//= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
//= type=test
//= reason=Selected RST/SYN defenses: existing state/sequence matrix asserts exact reset termination, outside reset silence, nonexact in-window challenge and SYN challenge fields/drop. Matrix exercises sequence wrap and rejects appended text/URG/FIN/ACK effects.
//# After sending the challenge ACK, TCP MUST drop the unacceptable
//# segment and stop processing the incoming packet further.
// Actor/condition: TCP endpoint; selected blind-attack mitigation.
//= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
//= type=test
//= reason=Selected RST/SYN defenses: existing state/sequence matrix asserts exact reset termination, outside reset silence, nonexact in-window challenge and SYN challenge fields/drop. Matrix exercises sequence wrap and rejects appended text/URG/FIN/ACK effects.
//# In all other cases, where
//# the SEQ-field does not match and is outside the window, the receiver
//# MUST silently discard the segment.
// Actor/condition: TCP endpoint; selected blind-attack mitigation.
//= https://www.rfc-editor.org/rfc/rfc5961#section-4.2
//= type=test
//= reason=Selected RFC5961 mitigation challenges and drops synchronized non-handshake SYN regardless of TS presence/sequence, under the existing bounded challenge budget. Narrow RFC7323 missing-TS SHOULD departure accepts no data/ACK/metadata/TS updates; valid/stale TS still traverse PAWS and RST remains exempt. Precedence/output rollback matrix covers all three TS cases.
//# Instead, the handling of the SYN in the synchronized state SHOULD be
//# performed as follows:
// Actor/condition: TCP endpoint; selected blind-attack mitigation.
//= https://www.rfc-editor.org/rfc/rfc5961#section-4.2
//= type=test
//= reason=Selected RFC5961 mitigation challenges and drops synchronized non-handshake SYN regardless of TS presence/sequence, under the existing bounded challenge budget. Narrow RFC7323 missing-TS SHOULD departure accepts no data/ACK/metadata/TS updates; valid/stale TS still traverse PAWS and RST remains exempt. Precedence/output rollback matrix covers all three TS cases.
//# 1) If the SYN bit is set, irrespective of the sequence number, TCP
//# MUST send an ACK (also referred to as challenge ACK) to the remote
//# peer:
// Actor/condition: TCP endpoint; selected blind-attack mitigation.
//= https://www.rfc-editor.org/rfc/rfc5961#section-4.2
//= type=test
//= reason=Selected RFC5961 mitigation challenges and drops synchronized non-handshake SYN regardless of TS presence/sequence, under the existing bounded challenge budget. Narrow RFC7323 missing-TS SHOULD departure accepts no data/ACK/metadata/TS updates; valid/stale TS still traverse PAWS and RST remains exempt. Precedence/output rollback matrix covers all three TS cases.
//# After sending the acknowledgment, TCP MUST drop the unacceptable
//# segment and stop processing further.
// Actor/condition: TCP endpoint; selected blind-attack mitigation.
//= https://www.rfc-editor.org/rfc/rfc5961#section-4.2
//= type=test
//= reason=Selected RST/SYN defenses: existing state/sequence matrix asserts exact reset termination, outside reset silence, nonexact in-window challenge and SYN challenge fields/drop. Matrix exercises sequence wrap and rejects appended text/URG/FIN/ACK effects.
//# Upon receipt of a valid RST, the local TCP
//# endpoint MUST terminate its connection.
// Actor/condition: TCP endpoint; selected blind-attack mitigation.
//= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
//= type=test
//= reason=This is the operative replacement list, not the preceding historical RFC793 rule. State matrix asserts outside-window RST does not schedule ACK or mutate state; verified erratum 4845 corrects only the historical list inequality.
//# 1) If the RST bit is set and the sequence number is outside the current receive window, silently drop the segment.
// Actor/condition: TCP endpoint; replacement RST mitigation, outside window.
fn rfc5961_reset_and_syn_state_matrix_drops_text_urgent_fin_and_ack() {
    for state in [
        State::SynReceived, State::Established, State::FinWait1, State::FinWait2,
        State::CloseWait, State::Closing, State::LastAck, State::TimeWait,
    ] {
        for control in [RST, SYN] {
            for offset in [0, 1, 64, u32::MAX] {
                let (mut a, _) = pair(config(64, 8), u32::MAX - 4);
                a.write(b"retained").unwrap();
                packet(&mut a, 40);
                a.state = state;
                a.receive = RxQueue::new(Seq(u32::MAX));
                a.advertised_edge = Seq(63);
                let (next, high) = (a.receive.next(), a.snd_nxt);
                let before = (a.snd_una, a.snd_wnd, a.wl1, a.wl2, a.progress_at, a.last_received);
                inject(&mut a, 50, next.wrapping_add(offset), high, control | ACK | URG | FIN, 0, b"bad");
                if control == RST && offset == 0 {
                    assert_eq!((a.state(), a.close_reason(), a.next_deadline()), (State::Closed, Some(CloseReason::Reset), None));
                } else {
                    assert_eq!(a.state(), state);
                    assert_eq!((a.snd_una, a.snd_wnd, a.wl1, a.wl2, a.progress_at, a.last_received), before);
                    assert_eq!(a.ack_pending || a.challenge_ack_pending, control == SYN || offset == 1 && state != State::TimeWait);
                    if a.ack_pending || a.challenge_ack_pending {
                        let ack = seg_a(&packet(&mut a, 50)).header;
                        assert_eq!((ack.flags, ack.sequence, ack.acknowledgment), (ACK, high.0, next.0));
                    }
                }
                assert_eq!((a.receive.next(), a.receive.readable(), a.receive.eof(), a.rcv_up, a.send.len()), (next, 0, false, None, 8));
            }
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
//= type=test
//= reason=Packet assertions cover real pending RTO/TLP/persist, new/urgent data, FIN and failed output; sender work and deadlines are unchanged and the next poll emits preserved work.
//# <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>
//= https://www.rfc-editor.org/rfc/rfc5961#section-4.2
//= type=test
//= reason=Packet assertions cover real pending RTO/TLP/persist, new/urgent data, FIN and failed output; sender work and deadlines are unchanged and the next poll emits preserved work.
//# <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>
fn rfc5961_challenge_preempts_sender_work_transactionally() {
    for control in [RST, SYN] {
        for work in ["rto", "tlp", "persist", "new"] {
            let (mut a, _) = if work == "tlp" { tlp_baseline_pair(u32::MAX - 500) } else { pair(config(4096, 1000), u32::MAX - 500) };
            a.set_nagle(false);
            let mut now = 100_001;
            if work != "new" {
                a.write(&[7; 1000]).unwrap();
                packet(&mut a, now);
                if work == "persist" {
                    let una = a.snd_una;
                    ack_a(&mut a, now, una, 0);
                }
                now = match work { "tlp" => a.tlp_deadline.unwrap(), "persist" => a.loss_timer.unwrap().1, _ => a.rto_deadline.unwrap() };
                a.timeout(now).unwrap();
            }
            assert_eq!((a.retx_pending, a.tlp_pending, a.probe_pending), (work == "rto", work == "tlp", work == "persist"));
            a.write_urgent(b"tail").unwrap();
            a.shutdown().unwrap();
            let (high, next) = (a.snd_nxt, a.receive.next());
            let snap = |c: &Connection| (
                [c.rto_deadline, c.tlp_deadline, c.rack.deadline, c.persist_deadline, c.sws_deadline, c.keepalive_deadline, c.time_wait_deadline, c.ecn_pause],
                (c.snd_una, c.snd_nxt, c.sample, c.last_sent, c.send.len(), c.retx_pending, c.tlp_pending, c.probe_pending, c.limited_pending, c.persist_interval, c.fin_sequence, c.retransmit_burst),
            );
            let before = snap(&a);
            inject(&mut a, now, next.wrapping_add(1), high, control | ACK | FIN | URG, 0, b"bad");
            assert_eq!((a.challenge_ack_pending, a.accepted_metadata, a.receive.next()), (true, false, next));
            small_tx(&mut a, now + 1, 19);
            assert_eq!((a.challenge_ack_pending, a.now, a.challenge_ack_sent, snap(&a)), (true, now, 0, before));
            let _raw = packet(&mut a, now + 2); let p = seg_a(&_raw);
            assert_eq!((p.header.flags, p.header.sequence, p.header.acknowledgment, p.header.urgent_pointer, p.payload.is_empty()), (ACK, high.0, next.0, 0, true));
            assert_eq!((a.last_output_ecn, a.challenge_ack_pending, a.challenge_ack_sent, snap(&a)), (0, false, 1, before));
            let _raw = packet(&mut a, now + 3); let p = seg_a(&_raw);
            assert!(!p.payload.is_empty() && p.payload[0] == if work == "new" || work == "tlp" { b't' } else { 7 });
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
//= type=test
//= reason=Real passive and simultaneous-open SYN-RECEIVED RST challenges preempt pending initial/retransmitted SYN-ACK without consuming handshake work or changing timers; failed encode retries are pure ACKs.
//# <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>
fn rfc5961_rst_challenge_preserves_pending_handshake_output() {
    for simultaneous in [false, true] {
        for synack_sent in [false, true] {
            let (mut a, _) = opening_for_close(config(64, 8), 100, simultaneous);
            if synack_sent {
                packet(&mut a, 20);
                let deadline = a.rto_deadline.unwrap();
                a.timeout(deadline).unwrap();
            }
            assert!(a.syn_pending);
            let (now, next, high) = (a.now, a.receive.next(), a.snd_nxt);
            let before = (a.syn_pending, a.rto_deadline, a.next_deadline(), a.sample);
            inject(&mut a, now, next.wrapping_add(1), high, RST, 0, b"bad");
            assert!(a.challenge_ack_pending);
            small_tx(&mut a, now, 19);
            let _raw = packet(&mut a, now); let p = seg_a(&_raw);
            assert_eq!((p.header.flags, p.header.sequence, p.header.acknowledgment, p.payload.is_empty()), (ACK, high.0, next.0, true));
            assert_eq!((a.syn_pending, a.rto_deadline, a.next_deadline(), a.sample), before);
            let _raw = packet(&mut a, now); let p = seg_a(&_raw);
            assert_eq!((p.header.flags & (SYN | ACK | FIN | RST), p.header.sequence), (SYN | ACK, a.iss.0));
        }
    }
}

#[test]
fn rfc5961_timestamp_syn_precedence_and_ecn_feedback() {
    for control in [SYN, RST] {
        for timestamp in [None, Some((0, u32::MAX)), Some((500, u32::MAX))] {
            for offset in [1, 1 << 30] {
                let (mut a, _) = pair(ConnectionConfig { timestamps: true, ..config(64, 8) }, 100);
                a.ts_recent = 100;
                a.ts_latest = 100;
                a.ecn_echo = true;
                a.ecn_cwr_pending = true;
                a.write(b"queued").unwrap();
                let (next, high) = (a.receive.next(), a.snd_nxt);
                let before = (a.ts_recent, a.ts_latest, a.ts_recent_at, a.last_received, a.snd_wnd, a.rcv_up);
                let segment = Segment {
                    header: Header { source_port: 2000, destination_port: 1000, sequence: next.wrapping_add(offset).0, acknowledgment: high.0, flags: control | ACK | FIN | URG | CWR, window: 0, urgent_pointer: 9 },
                    options: wire::Options { timestamps: timestamp, ..wire::Options::default() },
                    raw_options: &[],
                    payload: b"rejected",
                };
                a.input_with_traffic_class(1000, 3, &segment).unwrap();
                assert_eq!((a.ts_recent, a.ts_latest, a.ts_recent_at, a.last_received, a.snd_wnd, a.rcv_up), before);
                assert_eq!((a.accepted_metadata, a.receive.next()), (false, next));
                let expected = (control == SYN) || (control == RST && offset == 1);
                assert_eq!(a.challenge_ack_pending, expected);
                if expected {
                    let sent_at = a.last_timestamp_sent_at;
                    small_tx(&mut a, 1001, 31);
                    assert_eq!((a.challenge_ack_pending, a.challenge_ack_sent, a.last_timestamp_sent_at, a.now), (true, 0, sent_at, 1000));
                    let _raw = packet(&mut a, 1001); let p = seg_a(&_raw);
                    assert_eq!((p.header.flags, p.header.sequence, p.header.acknowledgment, p.options.timestamps, p.payload.is_empty()), (ACK | ECE, high.0, next.0, Some((1, 100)), true));
                    assert_eq!((a.last_output_ecn, a.ecn_cwr_pending), (0, true));
                }
            }
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5961#section-7
//= type=test
//= reason=Asserts nonzero validation, emission cap, coalescing/failed-output accounting, exact interval reset, independent connections and unthrottled normal ACKs.
//# 2) The values for both the time and number of ACKs SHOULD be tunable
//# by the system administrator to accommodate different perceived
//# levels of threat and/or system resources.
//= https://www.rfc-editor.org/rfc/rfc5961#section-7
//= type=test
//= reason=Asserts nonzero validation, emission cap, coalescing/failed-output accounting, exact interval reset, independent connections and unthrottled normal ACKs.
//# An implementation SHOULD include an ACK throttling mechanism to be
//# conservative.
//= https://www.rfc-editor.org/rfc/rfc5961#section-7
//= type=test
//= reason=Asserts nonzero validation, emission cap, coalescing/failed-output accounting, exact interval reset, independent connections and unthrottled normal ACKs.
//# The time limit SHOULD be tunable to help timeout brute force attacks
//# faster than a potential legitimate flood of RSTs.
//= https://www.rfc-editor.org/rfc/rfc5961#section-7
//= type=test
//= reason=Asserts nonzero validation, emission cap, coalescing/failed-output accounting, exact interval reset, independent connections and unthrottled normal ACKs.
//# 1) The system administrator can configure the number of challenge ACKs that can be sent out in a given interval. For example, in any 5 second window, no more than 10 challenge ACKs should be sent.
fn rfc5961_challenge_budget_reset_isolation_and_validation() {
    let cfg = ConnectionConfig { challenge_ack_limit: 2, challenge_ack_interval_us: 100, ..config(64, 8) };
    let (mut a, mut b) = pair(cfg.clone(), 100);
    let (next, high) = (a.receive.next(), a.snd_nxt);
    for now in [40, 41] {
        for _ in 0..10 { inject(&mut a, now, next.wrapping_add(1), high, RST, 0, b""); }
        assert!(a.challenge_ack_pending);
        small_tx(&mut a, now, 19);
        packet(&mut a, now);
        assert_eq!(a.challenge_ack_sent, (now - 39) as u32);
    }
    for now in [42, 139] {
        inject(&mut a, now, next.wrapping_add(1), high, RST, 0, b"");
        assert!(!a.challenge_ack_pending);
        no_tx(&mut a, now);
    }
    let (b_next, b_high) = (b.receive.next(), b.snd_nxt);
    inject(&mut b, 139, b_next.wrapping_add(1), b_high, RST, 0, b"");
    packet(&mut b, 139);
    assert_eq!(b.challenge_ack_sent, 1);
    inject(&mut a, 140, next.wrapping_add(1), high, RST, 0, b"");
    packet(&mut a, 140);
    assert_eq!(a.challenge_ack_sent, 1);
    a.immediate_ack();
    packet(&mut a, 141);
    assert_eq!(a.challenge_ack_sent, 1);
    inject(&mut a, 142, next, high, RST, 0, b"");
    assert_eq!((a.state(), a.challenge_ack_pending), (State::Closed, false));
    for cfg in [ConnectionConfig { challenge_ack_limit: 0, ..cfg.clone() }, ConnectionConfig { challenge_ack_interval_us: 0, ..cfg }] {
        assert!(matches!(Connection::active(tuple(), cfg, 100, 0), Err(Error::InvalidArgument)));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5961#section-5.2
//= type=test
//= reason=Negotiated scale, growth/shrink/zero updates, historical maximum >65535 and modular inclusive ACK lower bound are asserted.
//# A new state variable MAX.SND.WND is defined as the largest window that the local sender has ever received from its peer. This window may be scaled to a value larger than 65,535 bytes ([RFC1323]).
fn rfc5961_max_sender_window_scaled_history() {
    let (mut a, _) = pair(config(262144, 1000), u32::MAX - 4);
    assert!(a.scaling && a.peer_scale > 0);
    assert_eq!((a.snd_wnd, a.max_snd_wnd), (65535, 65535));
    let mut maximum = a.max_snd_wnd;
    for (i, window) in [10000, 60000, 1000, 0].into_iter().enumerate() {
        let una = a.snd_una;
        ack_a(&mut a, 40 + i as u64, una, window);
        assert_eq!(a.snd_wnd, (window as u32) << a.peer_scale);
        maximum = maximum.max(a.snd_wnd);
        assert_eq!(a.max_snd_wnd, maximum);
    }
    assert!(maximum > 65535);
    let next = a.receive.next();
    let oldest = a.snd_una.wrapping_add(0u32.wrapping_sub(maximum));
    inject(&mut a, 50, next, oldest, ACK, 0, b"accepted");
    assert_eq!(a.receive.readable(), 8);
    let next = a.receive.next();
    inject(&mut a, 51, next, oldest.wrapping_add(u32::MAX), ACK, 0, b"bad");
    assert_eq!((a.receive.readable(), a.max_snd_wnd), (8, maximum));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# 2)  If the RST bit is set and the sequence number exactly
//# matches the next expected sequence number (RCV.NXT), then
//# TCP endpoints MUST reset the connection in the manner
//# prescribed below according to the connection state.
fn passive_syn_received_exception_releases_child_without_user_notification() {
    for control in [RST, SYN] {
        let mut a = Connection::active(tuple(), config(64, 8), 100, 0).unwrap();
        let syn = packet(&mut a, 0);
        let mut b = Connection::passive(reverse(tuple()), config(64, 8), 900, 10, &seg_a(&syn)).unwrap();
        packet(&mut b, 20);
        let (next, high) = (b.receive.next(), b.snd_nxt);
        inject(&mut b, 30, next, high, control | ACK | URG | FIN, 0, b"ignored");
        assert_eq!((b.state(), b.events_pending(), b.receive.readable(), b.rcv_up, b.next_deadline()), (State::Closed, false, 0, None, None));
        no_tx(&mut b, 40);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.1
//= type=test
//# A TCP implementation MAY keep its offered receive window closed
//# indefinitely (MAY-8).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6
//= type=test
//# A TCP receiver SHOULD NOT shrink the window, i.e., move the right
//# window edge to the left (SHLD-14).
//= https://www.rfc-editor.org/rfc/rfc6429#section-1
//= type=test
//# A TCP MAY keep its offered receive window closed indefinitely.
fn receiver_zero_window_persists_without_reads_and_sender_probes_after_shrink() {
    let (mut a, mut b) = pair(config(4, 4), u32::MAX - 2);
    a.write(b"abcd").unwrap();
    let edge = b.advertised_edge;
    deliver(&mut a, &mut b, 40);
    assert_eq!((seg_b(&deliver(&mut b, &mut a, 50)).header.window, b.advertised_edge), (0, edge));
    a.write(b"efgh").unwrap();
    for _ in 0..10 {
        let deadline = a.loss_timer.unwrap().1;
        a.timeout(deadline).unwrap();
        assert_eq!(seg_a(&deliver(&mut a, &mut b, deadline)).payload.len(), 0);
        b.timeout(deadline).unwrap();
        assert_eq!(seg_b(&deliver(&mut b, &mut a, deadline)).header.window, 0);
        assert_eq!((b.receive.readable(), b.advertised_edge, b.user_deadline(), a.state()), (4, edge, None, State::Established));
    }
    let when = a.loss_timer.unwrap().1;
    a.timeout(when).unwrap();
    packet(&mut a, when);
    let deadline = a.user_deadline().unwrap();
    a.timeout(deadline).unwrap();
    assert_eq!(a.close_reason(), Some(CloseReason::TimedOut));
    b.timeout(deadline).unwrap();
    assert_eq!((b.state(), b.advertised_window(false)), (State::Established, 0));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6
//= type=test
//# If the window shrinks to zero, the TCP
//# implementation MUST probe it in the standard way (described below)
//# (MUST-35).
fn shrink_to_zero_with_outstanding_bytes_probes_and_validates_liveness_feedback() {
    for iss in [100, u32::MAX - 4] {
        let (mut a, _) = pair(config(64, 8), iss);
        a.write(b"abcdefgh").unwrap();
        packet(&mut a, 40);
        let (una, high) = (a.snd_una, a.snd_nxt);
        ack_a(&mut a, 50, una, 0);
        assert_eq!((a.loss_timer.unwrap().0, a.user_deadline()), (LossTimer::Rto, None));
        let when = a.loss_timer.unwrap().1;
        a.timeout(when).unwrap();
        let _raw = packet(&mut a, when); let probe = seg_a(&_raw);
        assert_eq!((probe.header.sequence, probe.payload, a.snd_nxt, a.send.len()), (una.0, &b"a"[..], high, 8));
        let deadline = a.user_deadline();
        ack_a(&mut a, when + 1, una.wrapping_add(u32::MAX), 64);
        assert_eq!((a.user_deadline(), a.snd_wnd), (deadline, 0));
        ack_a(&mut a, when + 2, una, 0);
        assert_eq!(a.user_deadline(), None);
        ack_a(&mut a, when + 3, una, 64);
        assert_eq!((a.persist_deadline, a.user_deadline()), (None, Some(when + 3 + a.user_timeout())));
        let when = a.rto_deadline.unwrap();
        a.timeout(when).unwrap();
        assert_eq!(seg_a(&packet(&mut a, when)).payload, b"a");
    }
}
#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6
//= type=test
//# but SHOULD NOT
//# time out the connection if data beyond the right window edge is not
//# acknowledged (SHLD-17).
fn shrink_peer_replying_only_to_retransmissions_survives_long_backoff() {
    for iss in [100, u32::MAX - 4] {
        let mut cfg = config(64, 8);
        cfg.user_timeout_us = 5_000_000;
        let (mut a, _) = pair(cfg, iss);
        a.scaling = false;
        a.write(b"abcdefgh").unwrap();
        packet(&mut a, 40);
        let una = a.snd_una;
        ack_a(&mut a, 50, una, 3);
        for _ in 0..6 {
            assert_eq!(a.user_deadline(), None);
            let when = a.next_deadline().unwrap();
            assert_eq!(Some(when), a.rto_deadline);
            a.timeout(when).unwrap();
            assert_eq!(a.state(), State::Established);
            let _raw = packet(&mut a, when); let retry = seg_a(&_raw);
            assert_eq!((retry.header.sequence, retry.payload, a.user_deadline()), (una.0, &b"abc"[..], Some(when + 5_000_000)));
            ack_a(&mut a, when + 1, una, 3);
            assert_eq!((a.shrink_unanswered_since, a.flight(), a.send.len()), (None, 8, 8));
        }
        assert!(a.rto() > a.user_timeout());
        let when = a.next_deadline().unwrap();
        a.timeout(when).unwrap();
        packet(&mut a, when);
        ack_a(&mut a, when + 1, una, 8);
        assert_eq!((a.shrink_unanswered_since, a.user_deadline()), (None, Some(when + 1 + 5_000_000)));
        a.timeout(a.user_deadline().unwrap()).unwrap();
        assert_eq!(a.close_reason(), Some(CloseReason::TimedOut));
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6
//= type=test
//= reason=Checks both retransmission policies and survival beyond the user timeout while the shrunken peer answers without ACK progress.
//# The sender MAY also
//# retransmit old data beyond SND.UNA+SND.WND (MAY-7), but SHOULD NOT
//# time out the connection if data beyond the right window edge is not
//# acknowledged (SHLD-17).
#[test]
fn optional_beyond_window_retransmission_never_sends_new_bytes() {
    for iss in [100, u32::MAX - 3] {
        for enabled in [false, true] {
            let mut cfg = config(64, 8);
            cfg.retransmit_beyond_window = enabled;
            cfg.user_timeout_us = 5_000_000;
            let (mut a, _) = pair(cfg, iss);
            a.scaling = false;
            a.write(b"abcdefghijklmnop").unwrap();
            packet(&mut a, 40);
            let (una, next) = (a.snd_una, a.snd_nxt);
            let want = if enabled { &b"abcdefgh"[..] } else { b"abc" };
            ack_a(&mut a, 50, una, 3);
            no_tx(&mut a, 60);
            let mut last = a.rto_deadline.unwrap();
            a.timeout(last).unwrap();
            let _raw = packet(&mut a, last); let seg = seg_a(&_raw);
            assert_eq!((seg.header.sequence, seg.payload, a.last_output_ecn(), a.snd_nxt, a.send.len()), (una.0, want, 0, next, 16));
            for _ in 0..6 {
                ack_a(&mut a, last + 1, una, 3);
                assert_eq!(a.user_deadline(), None);
                last = a.rto_deadline.unwrap();
                a.timeout(last).unwrap();
                assert_eq!((a.state(), seg_a(&packet(&mut a, last)).payload, a.snd_nxt), (State::Established, want, next));
            }
            assert!(last - 50 > a.user_timeout());
            ack_a(&mut a, last + 1, una, 0);
            let deadline = a.loss_timer.unwrap().1;
            a.timeout(deadline).unwrap();
            assert_eq!((seg_a(&packet(&mut a, deadline)).payload, a.snd_nxt), (&b"a"[..], next));
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=Negotiated non-SACK Reno/NewReno: ecn_duplicate_and_advancing_ack_growth_boundaries asserts entry/later duplicate-ECE suppression and advancing/non-ECE contrasts; ecn_duplicate_entry_below_threshold_and_covering_ack_exit traces successive reductions to cwnd<ssthresh, capped ECE entry and covering-ECE exit, normal non-ECE exit and preserved wire retransmission. No general inherited recovery-compliance claim.
//# The sending
//# TCP SHOULD NOT increase the congestion window in response to the
//# receipt of an ECN-Echo ACK packet.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=Connection-boundary otherwise-identical ACK traces contrast ordinary MSS growth with advancing ECE suppression and non-ECE duplicate recovery inflation, for Reno/NewReno and ECN on/off.
//# TCP also follows the normal procedures for increasing the congestion window when it receives ACK packets without the ECN-Echo bit set [RFC2581].
fn ecn_duplicate_and_advancing_ack_growth_boundaries() {
    for algorithm in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
        for enabled in [false, true] {
            for marked in [false, true] {
                let mut cfg = config(8192, 64);
                cfg.recovery_algorithm = algorithm;
                cfg.ecn = enabled;
                let (mut a, _) = pair(cfg.clone(), u32::MAX - 255);
                prime_newreno(&mut a);
                a.write(&[1; 256]).unwrap();
                tx_n(&mut a, 40, 4);
                let una = a.snd_una;
                let flags = ACK | if marked { ECE } else { 0 };
                let accepted_ece = enabled && marked;
                for count in 1..=5 {
                    let before = a.congestion.cwnd();
                    ack_f(&mut a, 41, una, flags, 8192);
                    if accepted_ece { assert!(a.congestion.cwnd() <= before); }
                    if count == 3 {
                        assert!(a.retx_pending);
                        let threshold = a.congestion.ssthresh();
                        small_tx(&mut a, 41, 20);
                        assert!(a.retx_pending);
                        let _raw = packet(&mut a, 41); let retry = seg_a(&_raw);
                        assert_eq!((retry.header.sequence, retry.header.flags & CWR, a.last_output_ecn(), a.congestion.ssthresh()), (una.0, 0, 0, threshold));
                    }
                    if count > 3 && !accepted_ece { assert_eq!(a.congestion.cwnd(), before + 64); }
                }
                let (mut a, _) = pair(cfg, 10);
                a.write(&[1; 128]).unwrap();
                tx_n(&mut a, 40, 2);
                let (before, ack) = (a.congestion.cwnd(), a.snd_una.wrapping_add(64));
                ack_f(&mut a, 41, ack, flags, 8192);
                if accepted_ece { assert!(a.congestion.cwnd() < before); } else { assert_eq!(a.congestion.cwnd(), before + 64); }
            }
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=Reno/NewReno wire/control traces use successive ECE reductions to reach cwnd=64 below ssthresh=128, then assert duplicate-ECE recovery entry, Not-ECT retransmission and covering-ECE exit keep cwnd=64; otherwise-identical non-ECE exit restores 128. Includes sequence wrap; no private congestion state overrides.
//# The sending
//# TCP SHOULD NOT increase the congestion window in response to the
//# receipt of an ECN-Echo ACK packet.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=Otherwise-identical Reno/NewReno recovery traces contrast ECE exit capped at 64 with non-ECE exit restoring ssthresh/flight-bound 128, after duplicate-ECE entry below threshold.
//# TCP also follows the normal procedures for increasing the congestion window when it receives ACK packets without the ECN-Echo bit set [RFC2581].
fn ecn_duplicate_entry_below_threshold_and_covering_ack_exit() {
    for algorithm in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
        for iss in [100, u32::MAX - 95] {
            for exit_ece in [false, true] {
                let mut cfg = config(8192, 64);
                cfg.recovery_algorithm = algorithm;
                cfg.ecn = true;
                let (mut a, _) = pair(cfg, iss);
                for (now, expected) in [(40, 128), (50, 64)] {
                    a.write(&[1; 64]).unwrap();
                    let _raw = packet(&mut a, now); let data = seg_a(&_raw);
                    assert_eq!((data.header.sequence, data.payload, a.last_output_ecn(), data.header.flags & CWR != 0), (a.snd_una.0, &[1; 64][..], 2, now == 50));
                    let end = a.snd_nxt;
                    ack_f(&mut a, now + 1, end, ACK | ECE, 8192);
                    assert_eq!((a.flight(), a.congestion.cwnd(), a.congestion.ssthresh(), a.retx_pending), (0, expected, 128, false));
                }
                a.write(&[2; 64]).unwrap();
                let _raw = packet(&mut a, 60); let data = seg_a(&_raw);
                let (una, end) = (a.snd_una, a.snd_nxt);
                assert_eq!((data.header.sequence, data.payload, data.header.flags & CWR != 0, a.flight()), (una.0, &[2; 64][..], true, 64));
                for count in 1..=3 {
                    ack_f(&mut a, 60 + count, una, ACK | ECE, 8192);
                    assert_eq!((a.congestion.cwnd(), a.congestion.ssthresh(), a.congestion.in_recovery(), a.retx_pending), (64, 128, count == 3, count == 3));
                }
                let _raw = packet(&mut a, 63); let retry = seg_a(&_raw);
                assert_eq!((retry.header.sequence, retry.payload, retry.header.flags & CWR, a.last_output_ecn(), a.snd_nxt, a.retx_pending), (una.0, &[2; 64][..], 0, 0, end, false));
                ack_f(&mut a, 64, end, ACK | if exit_ece { ECE } else { 0 }, 8192);
                assert_eq!((a.congestion.cwnd(), a.congestion.ssthresh(), a.congestion.in_recovery(), a.retx_pending, a.flight(), a.send.len(), a.rto_deadline), (if exit_ece { 64 } else { 128 }, 128, false, false, 0, 0, None));
            }
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.6
//= type=test
//= reason=Validated exact-sequence zero-window ACK probes latch CE and return ECE without admitting payload or granting receive credit; boundary tests assert invalid sequence/ACK rejection, ECN-off, failed output and unchanged receive stream. Sender probes remain Not-ECT without CWR.
//# Therefore, if
//# a window probe arrives with the CE codepoint set, then the receiver
//# SHOULD respond to the ECN indications.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Negotiated receive commitment gates CE handling after sequence/control/ACK validation, including exact-sequence zero-window probes without receive credit. Tests cover normal CE, repeated feedback, fallback commitment, invalid packets and ECN-off receive.
//# * If a host has sent at least one ECN-setup SYN or ECN-setup SYN-
//# ACK packet, and has received no non-ECN-setup SYN or non-ECN-
//# setup SYN-ACK packet, then if that host receives TCP data
//# packets with ECT and CE codepoints set in the IP header, then
//# that host MUST process these packets as specified for an ECN-
//# capable connection.
fn ecn_zero_window_ce_probe_validation_and_no_receive_credit() {
    for enabled in [false, true] {
        let mut cfg = config(64, 64);
        cfg.ecn = enabled;
        let (mut a, mut b) = pair(cfg, u32::MAX - 63);
        a.write(&[1; 64]).unwrap();
        deliver(&mut a, &mut b, 40);
        deliver(&mut b, &mut a, 40);
        assert_eq!(b.receive_window(), 0);
        a.write(&[2; 64]).unwrap();
        let deadline = a.loss_timer.unwrap().1;
        a.timeout(deadline).unwrap();
        a.ecn_cwr_pending = enabled;
        let bytes = packet(&mut a, deadline);
        let mut probe = seg_a(&bytes);
        let next = b.receive.next();
        assert_eq!((probe.payload.len(), a.last_output_ecn(), probe.header.flags & CWR, a.ecn_cwr_pending, probe.header.sequence), (0, 0, 0, enabled, next.wrapping_add(u32::MAX).0));
        probe.payload = &[2];
        for (seq, ack, flags) in [
            (next.wrapping_add(1).0, b.snd_una.0, ACK),
            (next.wrapping_add(u32::MAX).0, b.snd_una.0, ACK),
            (next.0, b.snd_nxt.wrapping_add(1).0, ACK),
            (next.0, b.snd_una.wrapping_add(0u32.wrapping_sub(b.max_snd_wnd + 1)).0, ACK),
            (next.0, b.snd_una.0, 0),
        ] {
            (probe.header.sequence, probe.header.acknowledgment, probe.header.flags) = (seq, ack, flags);
            b.input_with_traffic_class(deadline, 3, &probe).unwrap();
            assert_eq!((b.ecn_echo, b.receive.next()), (false, next));
        }
        (probe.header.sequence, probe.header.acknowledgment, probe.header.flags) = (next.0, b.snd_una.0, ACK);
        b.input_with_traffic_class(deadline, 3, &probe).unwrap();
        assert_eq!((b.ecn_echo, b.receive.next(), b.receive_window()), (enabled, next, 0));
        small_tx(&mut b, deadline, 19);
        assert_eq!(b.ecn_echo, enabled);
        let _raw = packet(&mut b, deadline); let ack = seg_b(&_raw);
        assert_eq!((ack.header.acknowledgment, ack.header.window, ack.header.flags & ECE != 0, b.last_output_ecn()), (next.0, 0, enabled, 0));
        read_eq(&mut b, &[1; 64]);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.3
//= type=test
//= reason=Receive CE latch survives to the next ACK; two-packet aggregate tests mark either first or second segment, assert cumulative coverage of both and ECE, and contrast ECN-off. Immediate ACK scheduling on CE is retained.
//# When TCP receives a CE data packet at the destination end-system, the TCP data receiver sets the ECN-Echo flag in the TCP header of the subsequent ACK packet. If there is any ACK withholding implemented, as in current "delayed-ACK" TCP implementations where the TCP receiver can send an ACK for two arriving data packets, then the ECN-Echo flag in the ACK packet will be set to '1' if the CE codepoint is set in any of the data packets being acknowledged. That is, if any of the received data packets are CE packets, then the returning ACK has the ECN-Echo flag set.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1.1
//= type=test
//= reason=Setup flags alone establish ECN capability; explicit ECN-off receive tests inject CE and ECT without enabling ECN or ECE, then assert outgoing data remains Not-ECT.
//# a host is forbidden from using the reception of ECT data packets as an implicit signal that the other host is ECN- capable.
fn ecn_delayed_ack_aggregate_and_nonnegotiated_ect() {
    for enabled in [false, true] {
        for marked in [0, 1] {
            let mut cfg = config(1024, 64);
            cfg.ecn = enabled;
            let (mut a, mut b) = pair(cfg, 10);
            a.write(&[1; 128]).unwrap();
            for (index, bytes) in tx_n(&mut a, 40, 2).iter().enumerate() {
                b.input_with_traffic_class(40, if index == marked { 3 } else { 2 }, &seg_a(bytes)).unwrap();
                assert_eq!(b.ecn_send(), enabled);
                if index == 0 && marked == 1 { no_tx(&mut b, 40); }
            }
            let _raw = packet(&mut b, 40); let ack = seg_b(&_raw);
            assert_eq!((ack.header.acknowledgment, ack.header.flags & ECE != 0), (a.snd_nxt.0, enabled));
            b.write(&[2; 64]).unwrap();
            packet(&mut b, 41);
            assert_eq!(b.last_output_ecn(), if enabled { 2 } else { 0 });
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Terminal entry disables receive/send ECN commitment and clears echo/CWR; TIME-WAIT/CLOSED tests assert ignored negotiation and fresh same-tuple connections require new setup.
//# When a TCP host enters TIME-WAIT or CLOSED state, it should ignore any previous state about the negotiation of ECN for that connection.
fn ecn_terminal_and_reused_tuple_require_new_negotiation() {
    for timewait in [false, true] {
        let (mut a, _) = pair(config(1024, 64), 10);
        assert!(a.ecn_send());
        (a.ecn_echo, a.ecn_cwr_pending) = (true, true);
        if timewait { a.time_wait(); } else { a.terminal(CloseReason::Reset); }
        assert!(!a.ecn_send() && !a.ecn_feedback() && !a.ecn_echo && !a.ecn_cwr_pending);
        let mut cfg = config(1024, 64);
        cfg.ecn = false;
        let (mut fresh, _) = pair(cfg, 1000);
        assert_eq!(fresh.tuple(), a.tuple());
        assert!(!fresh.ecn_send() && !fresh.ecn_feedback());
        fresh.write(&[0; 64]).unwrap();
        let bytes = packet(&mut fresh, 40);
        assert_eq!((fresh.last_output_ecn(), seg_a(&bytes).header.flags & (ECE | CWR)), (0, 0));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=First-fresh CWR tests cover RTO, Reno/NewReno fast retransmit, SACK and RACK/PRR reductions; TLP repaired-loss trace asserts CWR only after actual reduction. ECN and idle tests plus shared successful fresh-data commit cover other causes and failed encoding.
//# When an ECN-Capable TCP sender reduces its congestion window for any reason (because of a retransmit timeout, a Fast Retransmit, or in response to an ECN Notification), the TCP sender sets the CWR flag in the TCP header of the first new data packet sent after the window reduction.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Shared fresh-data-only CWR predicate and transactional commit preserve signaling through failed outputs, pure ACK, persist, keepalive, FIN-only and retransmissions; tests assert first-fresh CWR and clearing after ECN, RTO, Reno/NewReno, SACK, RACK/PRR, TLP repaired loss and idle reduction.
//# * If a host ever sets the ECT codepoint on a data packet, then
//# that host MUST correctly set/clear the CWR TCP bit on all
//# subsequent packets in the connection.
fn ecn_first_fresh_cwr_after_each_loss_recovery_mode() {
    for mode in 0..5 {
        for iss in [100, u32::MAX - 20_000] {
            let mut a = match mode {
                3 => sack_flight(1000, iss, 6),
                4 => rack_flight(iss),
                _ => {
                    let mut cfg = config(32_000, 1000);
                    cfg.recovery_algorithm = if mode == 1 { RecoveryAlgorithm::Reno } else { RecoveryAlgorithm::NewReno };
                    let (mut a, _) = pair(cfg, iss);
                    prime_newreno(&mut a);
                    a.write(&[1; 4000]).unwrap();
                    tx_n(&mut a, 100_000, 4);
                    a
                }
            };
            let (next, una) = (a.snd_nxt, a.snd_una);
            let now = match mode {
                0 => { let d = a.rto_deadline.unwrap(); a.timeout(d).unwrap(); d }
                1 | 2 => { for _ in 0..3 { ack_a(&mut a, 200_000, una, 32_000); } 200_000 }
                3 => { sack_ack(&mut a, 200_000, una, &[(una.wrapping_add(1000).0, next.0)]); 200_000 }
                _ => { rack_sack(&mut a, 200_000, 0, &[(7000, 8000)]); a.timeout(225_000).unwrap(); 225_000 }
            };
            assert!(a.ecn_cwr_pending);
            small_tx(&mut a, now, 20);
            assert!(a.ecn_cwr_pending);
            assert_eq!((seg_a(&packet(&mut a, now)).header.flags & CWR, a.last_output_ecn()), (0, 0));
            if mode >= 3 { sack_ack(&mut a, now + 1, next, &[]); } else { ack_a(&mut a, now + 1, next, 32_000); }
            a.write(&[2; 2000]).unwrap();
            a.set_nagle(false);
            small_tx(&mut a, now + 2, 20);
            assert!(a.ecn_cwr_pending);
            let _raw = packet(&mut a, now + 2); let first = seg_a(&_raw);
            assert_eq!((first.header.sequence, first.header.flags & CWR != 0, a.last_output_ecn()), (next.0, true, 2));
            let ack = a.snd_nxt;
            ack_a(&mut a, now + 3, ack, 8192);
            assert_eq!((seg_a(&packet(&mut a, now + 4)).header.flags & CWR, a.last_output_ecn()), (0, 2));
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-5.2
//= type=test
//= reason=Shared fresh-data output predicate excludes setup, pure ACK, reset, FIN-only, keepalive, persist and retransmitted packets. Fresh FIFO bytes (including Limited Transmit, recovery new data, data/FIN and original TLP) advance tracked sequence space and remain subject to loss recovery. Assertions cover special ECT/Not-ECT outputs, original TLP loss RTO and corrupted CE loss congestion response; no router marking claim.
//# To ensure the reliable delivery of the congestion indication
//# of the CE codepoint, an ECT codepoint MUST NOT be set in a packet
//# unless the loss of that packet in the network would be detected by
//# the end nodes and interpreted as an indication of congestion.
fn ecn_limited_transmit_and_original_tlp_loss_remain_congestion_signals() {
    let (mut a, _) = pair(config(8192, 64), 10);
    prime_newreno(&mut a);
    a.write(&[1; 384]).unwrap();
    tx_n(&mut a, 40, 4);
    let (una, cwnd) = (a.snd_una, a.congestion.cwnd());
    for _ in 0..2 {
        ack_a(&mut a, 41, una, 8192);
        let bytes = packet(&mut a, 41);
        assert_eq!((a.last_output_ecn(), seg_a(&bytes).header.flags & CWR, a.congestion.cwnd()), (2, 0, cwnd));
    }
    assert_eq!(a.limited_sent, 128);
    ack_a(&mut a, 42, una, 8192);
    assert_eq!(a.congestion.ssthresh(), 128);
    let retry = packet(&mut a, 42);
    assert_eq!((a.last_output_ecn(), seg_a(&retry).header.flags & CWR), (0, 0));

    let (mut a, _) = tlp_baseline_pair(u32::MAX - 1999);
    a.write(&[1; 6000]).unwrap();
    tx_n(&mut a, 100_000, 4);
    a.timeout(300_000).unwrap();
    packet(&mut a, 300_000);
    assert_eq!(a.last_output_ecn(), 2);
    assert!(a.tlp_end.is_some_and(|(_, _, retransmit)| !retransmit));
    let (before, deadline) = (a.congestion.cwnd(), a.rto_deadline.unwrap());
    a.timeout(deadline).unwrap();
    assert!(a.congestion.cwnd() < before && a.ecn_cwr_pending);
    packet(&mut a, deadline);
    assert_eq!(a.last_output_ecn(), 0);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Shared fresh-data-only CWR predicate and transactional commit preserve signaling through failed outputs, pure ACK, persist, keepalive, FIN-only and retransmissions; tests assert first-fresh CWR and clearing after ECN, RTO, Reno/NewReno, SACK, RACK/PRR, TLP repaired loss and idle reduction.
//# * If a host ever sets the ECT codepoint on a data packet, then
//# that host MUST correctly set/clear the CWR TCP bit on all
//# subsequent packets in the connection.
//= https://www.rfc-editor.org/rfc/rfc3168#section-5.2
//= type=test
//= reason=Shared fresh-data output predicate excludes setup, pure ACK, reset, FIN-only, keepalive, persist and retransmitted packets. Fresh FIFO bytes (including Limited Transmit, recovery new data, data/FIN and original TLP) advance tracked sequence space and remain subject to loss recovery. Assertions cover special ECT/Not-ECT outputs, original TLP loss RTO and corrupted CE loss congestion response; no router marking claim.
//# To ensure the reliable delivery of the congestion indication
//# of the CE codepoint, an ECT codepoint MUST NOT be set in a packet
//# unless the loss of that packet in the network would be detected by
//# the end nodes and interpreted as an indication of congestion.
fn ecn_special_controls_preserve_cwr_for_fresh_fin_data() {
    for garbage in [false, true] {
        let (mut a, _) = pair(config(1024, 64), 10);
        a.ecn_cwr_pending = true;
        a.immediate_ack();
        assert_eq!((seg_a(&packet(&mut a, 40)).header.flags & CWR, a.last_output_ecn(), a.ecn_cwr_pending), (0, 0, true));
        a.set_keepalive(Some(KeepaliveConfig { idle_us: 100, interval_us: 50, probes: 2, send_garbage: garbage })).unwrap();
        let deadline = a.keepalive_deadline.unwrap();
        a.timeout(deadline).unwrap();
        assert_eq!((seg_a(&packet(&mut a, deadline)).header.flags & CWR, a.last_output_ecn(), a.ecn_cwr_pending), (0, 0, true));
        a.write(&[1; 64]).unwrap();
        a.shutdown().unwrap();
        let _raw = packet(&mut a, deadline + 1); let df = seg_a(&_raw);
        assert_eq!((df.payload, df.header.flags & (CWR | FIN), a.last_output_ecn(), a.ecn_cwr_pending), (&[1; 64][..], CWR | FIN, 2, false));
        a.abort();
        let _raw = packet(&mut a, deadline + 2); let rst = seg_a(&_raw);
        assert_eq!((rst.header.flags & (RST | CWR), a.last_output_ecn()), (RST, 0));
    }
    let (mut a, _) = pair(config(1024, 64), 10);
    a.ecn_cwr_pending = true;
    a.shutdown().unwrap();
    assert_eq!((seg_a(&packet(&mut a, 40)).header.flags & (FIN | CWR), a.last_output_ecn(), a.ecn_cwr_pending), (FIN, 0, true));
}

#[test]
fn ecn_duplex_reordering_old_ack_preserves_receive_feedback() {
    for iss in [100, u32::MAX - 63] {
        let (mut a, mut b) = pair(config(1024, 64), iss);
        a.write(&[1; 192]).unwrap();
        let pkts = tx_n(&mut a, 40, 3);
        let old_ack = b.snd_una;
        b.write(&[2; 128]).unwrap();
        deliver(&mut b, &mut a, 41);
        packet(&mut b, 41);
        a.immediate_ack();
        deliver(&mut a, &mut b, 42);
        assert_eq!((b.snd_una, b.flight()), (old_ack.wrapping_add(64), 64));
        let cwnd = b.congestion.cwnd();
        let mut ce = seg_a(&pkts[1]);
        assert_eq!(Seq(ce.header.acknowledgment), old_ack);
        ce.header.flags |= ECE;
        b.input_with_traffic_class(43, 3, &ce).unwrap();
        assert_eq!((b.ecn_echo, b.congestion.cwnd(), b.ecn_cwr_pending), (true, cwnd, false));
        assert_ne!(seg_b(&packet(&mut b, 43)).header.flags & ECE, 0);
        let mut old_cwr = seg_a(&pkts[0]);
        old_cwr.header.flags |= CWR;
        b.input(44, &old_cwr).unwrap();
        assert!(b.ecn_echo && seg_b(&packet(&mut b, 44)).header.flags & ECE != 0);
        let mut new_cwr = seg_a(&pkts[2]);
        new_cwr.header.flags |= CWR;
        b.input(45, &new_cwr).unwrap();
        assert_eq!((b.ecn_echo, b.ecn_ce_end, b.read(&mut [0; 192])), (false, None, Ok(192)));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=Reno/NewReno helper epoch/threshold assertions plus connection emitted-retransmission-versus-pending-loss RTO assertions. No router congestion-detection claim.
//# TCP should not react to congestion indications more than once every window of data (or more loosely, more than once every round-trip time). That is, the TCP sender's congestion window should be reduced only once in response to a series of dropped and/or CE packets from a single window of data. In addition, the TCP source should not decrease the slow-start threshold, ssthresh, if it has been decreased within the last round trip time. However, if any retransmitted packets are dropped, then this is interpreted by the source TCP as a new instance of congestion.
// Actor/condition: TCP endpoint; mixed ECN/loss epoch and lost retransmission.
//= https://www.rfc-editor.org/rfc/rfc3168#section-5
//= type=test
//= reason=Original-flight reduction epoch assertions combine ECN and actual loss; retransmission loss remains a new event, as refined in section 6.1.2.
//# An additional goal is that the end-systems should react to congestion at most once per window of data (i.e., at most once per round-trip time), to avoid reacting multiple times to multiple indications of congestion within a round-trip time.
// Actor/condition: TCP endpoint; multiple indications within original-flight epoch.
fn ecn_rto_distinguishes_emitted_retransmission_from_pending_original_loss() {
    for iss in [100, u32::MAX - 20_000] {
        for emit_partial_retransmission in [false, true] {
            let (mut a, _) = pair(config(32_000, 1000), iss);
            for _ in 0..12 {
                a.write(&[1; 1000]).unwrap();
                packet(&mut a, 40);
                let ack = a.snd_nxt;
                ack_a(&mut a, 40, ack, 32_000);
            }
            a.write(&[2; 16_000]).unwrap();
            tx_n(&mut a, 41, 16);
            assert_eq!(a.flight(), 16_000);
            let una = a.snd_una;
            for _ in 0..3 { ack_f(&mut a, 42, una, ACK | ECE, 32_000); }
            assert_eq!((a.congestion.ssthresh(), a.retx_pending), (8000, true));
            packet(&mut a, 43);
            ack_a(&mut a, 44, una.wrapping_add(12_000), 32_000);
            assert_eq!((a.flight(), a.retx_pending), (4000, true));
            small_tx(&mut a, 45, 20);
            if emit_partial_retransmission {
                let _raw = packet(&mut a, 45); let seg = seg_a(&_raw);
                assert_eq!((seg.header.sequence, seg.payload.len()), (a.snd_una.0, 1000));
            }
            let deadline = a.rto_deadline.unwrap();
            a.timeout(deadline).unwrap();
            let threshold = if emit_partial_retransmission { 2000 } else { 8000 };
            assert_eq!((a.congestion.ssthresh(), a.congestion.cwnd()), (threshold, 1000));
            packet(&mut a, deadline);
            a.timeout(a.rto_deadline.unwrap()).unwrap();
            assert_eq!(a.congestion.ssthresh(), threshold);
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-5
//= type=test
//= reason=TCP sender reduction only: helper asserts cwnd/threshold reduction, mixed loss/ECN epoch and no duplicate response; connection asserts repeated ECE and no ECN-driven retransmission. Generic non-TCP transports are not provided.
//# Upon the receipt by an ECN-Capable transport of a single CE packet,
//# the congestion control algorithms followed at the end-systems MUST be
//# essentially the same as the congestion control response to a *single*
//# dropped packet.
// Actor/condition: TCP sender/congestion controller; single CE indication in eligible original-flight epoch.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Negotiated receive commitment gates CE handling after sequence/control/ACK validation, including exact-sequence zero-window probes without receive credit. Tests cover normal CE, repeated feedback, fallback commitment, invalid packets and ECN-off receive.
//# * If a host has sent at least one ECN-setup SYN or ECN-setup SYN-
//# ACK packet, and has received no non-ECN-setup SYN or non-ECN-
//# setup SYN-ACK packet, then if that host receives TCP data
//# packets with ECT and CE codepoints set in the IP header, then
//# that host MUST process these packets as specified for an ECN-
//# capable connection.
// Actor/condition: TCP receiver; sent setup and received no plain setup; ECN data received.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.5
//= type=test
//= reason=Sender retransmission Not-ECT asserted at endpoint; receiver invalid/out-of-window CE rejection asserted at sequence/ACK boundaries. TCP roles only, no network marking behavior.
//# This document specifies ECN-capable TCP implementations MUST NOT set
//# either ECT codepoint (ECT(0) or ECT(1)) in the IP header for
//# retransmitted data packets, and that the TCP data receiver SHOULD
//# ignore the ECN field on arriving data packets that are outside of the
//# receiver's current window.
// Actor/condition: TCP sender and receiver; retransmitted data output and out-of-window received data.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.5
//= type=test
//= reason=Sender retransmission Not-ECT asserted at endpoint; receiver invalid/out-of-window CE rejection asserted at sequence/ACK boundaries. TCP roles only, no network marking behavior.
//# To prevent such a denial-of-service attack, we
//# specify that a legitimate TCP data sender MUST NOT set an ECT
//# codepoint on retransmitted data packets, and that the TCP data
//# receiver SHOULD ignore the CE codepoint on out-of-window packets.
// Actor/condition: TCP sender and receiver; retransmitted data output and out-of-window received data.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.3
//= type=test
//= reason=Receive CE latch survives to the next ACK; two-packet aggregate tests mark either first or second segment, assert cumulative coverage of both and ECE, and contrast ECN-off. Immediate ACK scheduling on CE is retained.
//# When TCP receives a CE data packet at the destination end-system, the TCP data receiver sets the ECN-Echo flag in the TCP header of the subsequent ACK packet. If there is any ACK withholding implemented, as in current "delayed-ACK" TCP implementations where the TCP receiver can send an ACK for two arriving data packets, then the ECN-Echo flag in the ACK packet will be set to '1' if the CE codepoint is set in any of the data packets being acknowledged. That is, if any of the received data packets are CE packets, then the returning ACK has the ECN-Echo flag set.
// Actor/condition: TCP endpoint; CE data including delayed-ACK aggregation.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.3
//= type=test
//= reason=Dropped feedback/repeated echo, unmarked CWR clearing, subsequent CE and CE-marked CWR assertions establish latch behavior. Erratum 3639 clarifies CWR-before-CE; reordered older CWR is guarded by CE epoch sequence.
//# After a TCP receiver sends an ACK packet with the ECN-Echo bit set, that TCP receiver continues to set the ECN-Echo flag in all the ACK packets it sends (whether they acknowledge CE data packets or non-CE data packets) until it receives a CWR packet (a packet with the CWR flag set). After the receipt of the CWR packet, acknowledgments for subsequent non-CE data packets do not have the ECN-Echo flag set.
// Actor/condition: TCP endpoint; echo persistence until CWR and later CE.
fn ecn_validation_wrap_repeated_marks_and_transactional_output() {
    let (mut a, mut b) = pair(config(1024, 64), u32::MAX - 63);
    a.write(&[1; 128]).unwrap();
    let data = packet(&mut a, 40);
    assert_eq!(a.last_output_ecn(), 2);
    let data2 = packet(&mut a, 40);
    let parsed = seg_a(&data);
    let mut segment = seg_a(&data);
    for (seq, ack, flags) in [
        (parsed.header.sequence.wrapping_sub(64), parsed.header.acknowledgment, ACK),
        (parsed.header.sequence.wrapping_add(4096), parsed.header.acknowledgment, ACK),
        (parsed.header.sequence, parsed.header.acknowledgment, 0),
        (parsed.header.sequence, parsed.header.acknowledgment.wrapping_add(1), ACK),
        (parsed.header.sequence, parsed.header.acknowledgment.wrapping_sub(b.max_snd_wnd + 1), ACK),
    ] {
        (segment.header.sequence, segment.header.acknowledgment, segment.header.flags) = (seq, ack, flags);
        b.input_with_traffic_class(40, 3, &segment).unwrap();
        assert!(!b.ecn_echo);
    }
    b.input_with_traffic_class(40, 3, &parsed).unwrap();
    assert!(b.ecn_echo);
    let ece = packet(&mut b, 40);
    let mut feedback = seg_b(&ece);
    let (cwnd, valid_ack) = (a.congestion.cwnd(), feedback.header.acknowledgment);
    feedback.header.acknowledgment = a.snd_nxt.wrapping_add(1).0;
    a.input(40, &feedback).unwrap();
    assert_eq!((a.congestion.cwnd(), a.ecn_cwr_pending), (cwnd, false));
    feedback.header.acknowledgment = valid_ack;
    a.input(40, &feedback).unwrap();
    let reduced = a.congestion.cwnd();
    assert!(reduced < cwnd && !a.retx_pending);
    for _ in 0..2 {
        a.input(40, &feedback).unwrap();
        assert_eq!(a.congestion.cwnd(), reduced);
    }
    b.input_with_traffic_class(40, 3, &seg_a(&data2)).unwrap();
    a.input(40, &seg_b(&packet(&mut b, 40))).unwrap();
    assert_eq!(a.congestion.cwnd(), reduced);
    a.write(&[2; 64]).unwrap();
    let before = (a.snd_nxt, a.last_output_ecn(), a.ecn_cwr_pending, a.now);
    small_tx(&mut a, 41, 20);
    assert_eq!((a.snd_nxt, a.last_output_ecn(), a.ecn_cwr_pending, a.now), before);
    let cwr = packet(&mut a, 41);
    let cwr = seg_a(&cwr);
    assert_ne!(cwr.header.flags & CWR, 0);
    b.input_with_traffic_class(41, 3, &cwr).unwrap();
    assert!(b.ecn_echo);
    a.input(41, &seg_b(&packet(&mut b, 41))).unwrap();
    assert!(a.ecn_cwr_pending);
    a.write(&[3; 64]).unwrap();
    b.input(42, &seg_a(&packet(&mut a, 42))).unwrap();
    assert_eq!((b.ecn_echo, b.ecn_ce_end), (false, None));
    b.input_with_traffic_class(42, 3, &cwr).unwrap();
    assert!(!b.ecn_echo);
    a.abort();
    packet(&mut a, 42);
    assert_eq!(a.last_output_ecn(), 0);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-5.2
//= type=test
//= reason=Shared fresh-data output predicate excludes setup, pure ACK, reset, FIN-only, keepalive, persist and retransmitted packets. Fresh FIFO bytes (including Limited Transmit, recovery new data, data/FIN and original TLP) advance tracked sequence space and remain subject to loss recovery. Assertions cover special ECT/Not-ECT outputs, original TLP loss RTO and corrupted CE loss congestion response; no router marking claim.
//# To ensure the reliable delivery of the congestion indication
//# of the CE codepoint, an ECT codepoint MUST NOT be set in a packet
//# unless the loss of that packet in the network would be detected by
//# the end nodes and interpreted as an indication of congestion.
// Actor/condition: TCP sender and IP adapter; all ECT outputs.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Shared fresh-data-only CWR predicate and transactional commit preserve signaling through failed outputs, pure ACK, persist, keepalive, FIN-only and retransmissions; tests assert first-fresh CWR and clearing after ECN, RTO, Reno/NewReno, SACK, RACK/PRR, TLP repaired loss and idle reduction.
//# * If a host ever sets the ECT codepoint on a data packet, then
//# that host MUST correctly set/clear the CWR TCP bit on all
//# subsequent packets in the connection.
// Actor/condition: TCP sender; ever transmitted ECT within this connection.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=One-MSS ECE rate reduction: existing assertion proves no fresh output before RTO-length pause and output at expiry, not merely an MSS cwnd floor.
//# Therefore, the sending TCP MUST reset the
//# retransmit timer on receiving the ECN-Echo packet when the congestion
//# window is one.
// Actor/condition: TCP sender; accepted ECE at one-MSS cwnd.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.6
//= type=test
//= reason=Persist probe output explicitly excludes fresh data; assertions prove Not-ECT, no CWR, pending CWR preserved for later eligible data.
//# Therefore, the TCP data sender MUST NOT set either an ECT codepoint
//# or the CWR bit on window probe packets.
// Actor/condition: TCP sender; zero-window probe output.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=Existing assertion blocks fresh output until RTO-length pause deadline and permits fresh ECT/CWR output at expiry.
//# The sending TCP will then be able to send a new packet only when the retransmit timer expires.
// Actor/condition: TCP endpoint; ECE at one-MSS cwnd.
fn ecn_one_mss_waits_rto_and_zero_window_probe_is_not_ect() {
    let (mut a, mut b) = pair(config(1024, 64), 10);
    a.congestion.on_timeout(64, a.snd_una.wrapping_add(u32::MAX));
    a.write(&[1; 128]).unwrap();
    b.input_with_traffic_class(40, 3, &seg_a(&packet(&mut a, 40))).unwrap();
    deliver(&mut b, &mut a, 40);
    assert_eq!(a.congestion.cwnd(), 64);
    let pause = a.ecn_pause.unwrap();
    no_tx(&mut a, pause - 1);
    a.timeout(pause).unwrap();
    let data = packet(&mut a, pause);
    assert_eq!((a.last_output_ecn(), seg_a(&data).header.flags & CWR != 0), (2, true));
    (a.snd_wnd, a.ecn_cwr_pending) = (0, true);
    a.arm_work();
    let deadline = a.loss_timer.unwrap().1;
    a.timeout(deadline).unwrap();
    let probe = packet(&mut a, deadline);
    assert_eq!((a.last_output_ecn(), seg_a(&probe).header.flags & CWR, a.ecn_cwr_pending), (0, 0, true));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.6
//= type=test
//= reason=Accepted duplicate ECE starts one pause but repetitions, partial progress within that flight and replay after expiry cannot double or prolong it. PTO cannot bypass the pause, pure ACK remains live, and genuine loss RTO remains independent.
//# If congestion events indicated by ECN-Echo ACKs persist,
//# a sender with a _cwnd_ of 1 SMSS MUST reduce its sending rate even
//# further.
fn persistent_ecn_duplicate_flight_timer_and_control_liveness() {
    for algorithm in [CongestionAlgorithm::Cubic, CongestionAlgorithm::Reno] {
        let mut cfg = config(4096, 64);
        (cfg.congestion_algorithm, cfg.sack, cfg.rack, cfg.tlp) = (algorithm, true, true, true);
        let (mut a, mut b) = pair(cfg, u32::MAX - 32);
        a.congestion.on_timeout(64, a.snd_una.wrapping_add(u32::MAX));
        a.write(&[1; 128]).unwrap();
        b.input_with_traffic_class(50, 3, &seg_a(&packet(&mut a, 40))).unwrap();
        let fb_bytes = packet(&mut b, 50);
        let mut fb = seg_b(&fb_bytes);
        let end = fb.header.acknowledgment;
        fb.header.acknowledgment = a.snd_una.0;
        a.input(50, &fb).unwrap();
        let (pause, backoff) = (a.ecn_pause.unwrap(), a.ecn_backoff);
        assert_eq!((a.loss_timer, a.tlp_deadline), (Some((LossTimer::Rto, pause)), None));
        for now in [51, 52] {
            a.input(now, &fb).unwrap();
            assert_eq!((a.ecn_pause, a.ecn_backoff, a.loss_timer), (Some(pause), backoff, Some((LossTimer::Rto, pause))));
        }
        fb.header.flags &= !ECE;
        a.input(52, &fb).unwrap();
        assert_eq!((a.ecn_backoff, a.ecn_pause), (backoff, Some(pause)));
        fb.header.flags |= ECE;
        fb.header.acknowledgment = a.snd_una.wrapping_add(1).0;
        a.input(53, &fb).unwrap();
        let (timer, loss_deadline) = a.loss_timer.unwrap();
        assert_eq!((a.ecn_pause, a.ecn_backoff, timer), (Some(pause), backoff, LossTimer::Rto));
        assert!(loss_deadline >= pause);
        let pause = loss_deadline;
        a.immediate_ack();
        assert!(seg_a(&packet(&mut a, 54)).payload.is_empty());
        no_tx(&mut a, pause - 1);
        a.timeout(pause).unwrap();
        assert_eq!((a.retx_pending, a.consecutive_timeouts), (true, 1));
        assert!(!seg_a(&packet(&mut a, pause)).payload.is_empty());
        assert_eq!((a.last_output_ecn(), a.ecn_backoff), (0, backoff));
        fb.header.acknowledgment = end;
        a.input(pause + 1, &fb).unwrap();
        assert_eq!((a.ecn_pause, a.ecn_backoff), (None, backoff));
        packet(&mut a, pause + 2);
        a.input(pause + 3, &fb).unwrap();
        assert_eq!((a.ecn_pause, a.ecn_backoff), (None, backoff));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.6
//= type=test
//= reason=Real CE/ECE/CWR wire flights at one MSS demonstrate increasing silence despite fresh low RTT samples, duplicate/reordered feedback immunity, congestion-free progress reset, sequence wrap, caller-unit cap and transactional output for CUBIC and Reno.
//# If congestion events indicated by ECN-Echo ACKs persist,
//# a sender with a _cwnd_ of 1 SMSS MUST reduce its sending rate even
//# further.
//= https://www.rfc-editor.org/rfc/rfc9438#section-5.5
//= type=test
//= reason=Eighteen independently delivered marked flights double the independent timer to the existing 60-second cap without loss timeouts; expiry and successful fresh output remain live.
//# CUBIC also satisfies the "full backoff" requirement as described in
//# [RFC5033].  After reducing the sending rate to one packet per RTT in
//# response to congestion events detected by ECN-Echo ACKs, CUBIC then
//# exponentially increases the transmission timer for each packet
//# retransmission while congestion persists.
fn persistent_ecn_wire_flights_backoff_reset_and_cap() {
    for (algorithm, prr) in [
        (CongestionAlgorithm::Cubic, false), (CongestionAlgorithm::Reno, false),
        (CongestionAlgorithm::Cubic, true), (CongestionAlgorithm::Reno, true),
    ] {
        for scale in [1, 1000] {
            let mut cfg = config(4096, 64);
            (cfg.congestion_algorithm, cfg.prr, cfg.rto_min_us) = (algorithm, prr, 1000);
            cfg.timebase.units_per_second = 1_000_000 * scale;
            let (mut a, mut b) = pair(cfg, u32::MAX - 100);
            a.congestion.on_timeout(64, a.snd_una.wrapping_add(u32::MAX));
            a.write(&[1; 64]).unwrap();
            let (mut now, mut interval, mut previous): (u64, u64, Option<Vec<u8>>) = (40 * scale, 0, None);
            for _ in 0..18 {
                let data_bytes = packet(&mut a, now);
                let data = seg_a(&data_bytes);
                assert_eq!((data.payload.len(), a.last_output_ecn()), (64, 2));
                if let Some(old) = &previous {
                    let before = (a.ecn_backoff, a.ecn_pause);
                    let mut old = seg_b(old);
                    a.input(now, &old).unwrap();
                    old.header.flags &= !ECE;
                    a.input(now, &old).unwrap();
                    assert_eq!((a.ecn_backoff, a.ecn_pause), before);
                }
                b.input_with_traffic_class(now, 3, &data).unwrap();
                now += 10 * scale;
                let fb_bytes = packet(&mut b, now);
                let fb = seg_b(&fb_bytes);
                assert_ne!(fb.header.flags & ECE, 0);
                a.input(now, &fb).unwrap();
                interval = if interval == 0 { a.rto() } else { (interval * 2).min(60_000_000 * scale) };
                assert_eq!((a.ecn_backoff, a.ecn_pause, a.congestion.cwnd(), a.consecutive_timeouts, a.loss_timer), (Some((a.snd_nxt, interval)), Some(now + interval), 64, 0, None));
                assert!(a.rto() <= 2000 * scale);
                a.write(&[2; 64]).unwrap();
                let snapshot = (a.ecn_backoff, a.ecn_pause, a.rto_deadline);
                a.input(now + scale, &fb).unwrap();
                let mut clear_dup = seg_b(&fb_bytes);
                clear_dup.header.flags &= !ECE;
                a.input(now + scale, &clear_dup).unwrap();
                if let Some(old) = &previous {
                    let mut old = seg_b(old);
                    a.input(now + scale, &old).unwrap();
                    old.header.flags &= !ECE;
                    a.input(now + scale, &old).unwrap();
                }
                assert_eq!((a.ecn_backoff, a.ecn_pause, a.rto_deadline), snapshot);
                previous = Some(fb_bytes);
                let deadline = now + interval;
                no_tx(&mut a, deadline - 1);
                a.timeout(deadline).unwrap();
                assert_eq!((a.ecn_pause, a.ecn_backoff), (None, snapshot.0));
                let before = (a.snd_nxt, a.ecn_backoff, a.ecn_cwr_pending, a.now);
                small_tx(&mut a, deadline, 20);
                assert_eq!((a.snd_nxt, a.ecn_backoff, a.ecn_cwr_pending, a.now), before);
                now = deadline;
            }
            assert_eq!(interval, 60_000_000 * scale);
            let data_bytes = packet(&mut a, now);
            let data = seg_a(&data_bytes);
            assert_ne!(data.header.flags & CWR, 0);
            b.input(now, &data).unwrap();
            assert!(!b.ecn_echo);
            now += 10 * scale;
            b.immediate_ack();
            deliver(&mut b, &mut a, now);
            assert_eq!((a.ecn_backoff, a.ecn_pause), (None, None));
            a.congestion.on_timeout(64, a.snd_una.wrapping_add(u32::MAX));
            a.write(&[3; 64]).unwrap();
            b.input_with_traffic_class(now, 3, &seg_a(&packet(&mut a, now))).unwrap();
            now += 10 * scale;
            deliver(&mut b, &mut a, now);
            assert_eq!((a.ecn_backoff, a.ecn_pause), (Some((a.snd_nxt, a.rto())), Some(now + a.rto())));
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Setup/opt-out evidence: exact SYN/SYN-ACK flag interpretation, plain setup forbids ECT, all SYN-ACK ECE/CWR forms are asserted. Earlier receive commitment is separately retained.
//# * A host MUST NOT set ECT on data packets unless it has sent at
//# least one ECN-setup SYN or ECN-setup SYN-ACK packet, and has
//# received at least one ECN-setup SYN or ECN-setup SYN-ACK packet,
//# and has sent no non-ECN-setup SYN or non-ECN-setup SYN-ACK
//# packet.
// Actor/condition: TCP sender; ECT eligibility after bilateral setup with no local plain setup.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Setup/opt-out evidence: exact SYN/SYN-ACK flag interpretation, plain setup forbids ECT, all SYN-ACK ECE/CWR forms are asserted. Earlier receive commitment is separately retained.
//# If a host has received at least one non-ECN-setup SYN
//# or non-ECN-setup SYN-ACK packet, then it SHOULD NOT set ECT on
//# data packets.
// Actor/condition: TCP sender; received any plain setup packet.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Negotiated receive commitment gates CE handling after sequence/control/ACK validation, including exact-sequence zero-window probes without receive credit. Tests cover normal CE, repeated feedback, fallback commitment, invalid packets and ECN-off receive.
//# * If a host has sent at least one ECN-setup SYN or ECN-setup SYN-
//# ACK packet, and has received no non-ECN-setup SYN or non-ECN-
//# setup SYN-ACK packet, then if that host receives TCP data
//# packets with ECT and CE codepoints set in the IP header, then
//# that host MUST process these packets as specified for an ECN-
//# capable connection.
// Actor/condition: TCP receiver; sent setup and received no plain setup; ECN data received.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Setup/opt-out evidence: exact SYN/SYN-ACK flag interpretation, plain setup forbids ECT, all SYN-ACK ECE/CWR forms are asserted. Earlier receive commitment is separately retained.
//# * A host that is not willing to use ECN on a TCP connection SHOULD
//# clear both the ECE and CWR flags in all non-ECN-setup SYN and/or
//# SYN-ACK packets that it sends to indicate this unwillingness.
// Actor/condition: TCP setup sender; unwilling to use ECN.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Setup/opt-out evidence: exact SYN/SYN-ACK flag interpretation, plain setup forbids ECT, all SYN-ACK ECE/CWR forms are asserted. Earlier receive commitment is separately retained.
//# Receivers MUST correctly handle all forms of the non-ECN-setup
//# SYN and SYN-ACK packets.
// Actor/condition: TCP setup receiver; any non-ECN-setup SYN/SYN-ACK flag combination.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Explicit receive commitment assertion after delayed setup SYN-ACK and local plain-SYN fallback; sender no longer sets ECT, receiver still latches CE.
//# However, the commitment to respond appropriately to incoming packets with the CE codepoint set remains even if the TCP sender in a later transmission, within this TCP connection, sends a SYN packet without ECE and CWR set.
// Actor/condition: TCP endpoint; ECN setup followed by local plain-SYN fallback.
fn ecn_fallback_retains_receive_commitment() {
    let cfg = config(1024, 64);
    let mut a = Connection::active(tuple(), cfg.clone(), 10, 0).unwrap();
    let syn = packet(&mut a, 0);
    let mut b = Connection::passive(reverse(tuple()), cfg, 900, 0, &seg_a(&syn)).unwrap();
    let synack = packet(&mut b, 0);
    a.timeout(1_000_000).unwrap();
    packet(&mut a, 1_000_000);
    a.input(1_000_000, &seg_b(&synack)).unwrap();
    deliver(&mut a, &mut b, 1_000_000);
    assert_eq!((a.ecn_send(), a.ecn_feedback()), (false, true));
    b.write(&[0; 64]).unwrap();
    let data = packet(&mut b, 1_000_001);
    assert_eq!(b.last_output_ecn(), 2);
    a.input_with_traffic_class(1_000_001, 3, &seg_b(&data)).unwrap();
    assert!(a.ecn_echo);
}
#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Setup/opt-out evidence: exact SYN/SYN-ACK flag interpretation, plain setup forbids ECT, all SYN-ACK ECE/CWR forms are asserted. Earlier receive commitment is separately retained.
//# * A host MUST NOT set ECT on data packets unless it has sent at
//# least one ECN-setup SYN or ECN-setup SYN-ACK packet, and has
//# received at least one ECN-setup SYN or ECN-setup SYN-ACK packet,
//# and has sent no non-ECN-setup SYN or non-ECN-setup SYN-ACK
//# packet.
// Actor/condition: TCP sender; ECT eligibility after bilateral setup with no local plain setup.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Setup/opt-out evidence: exact SYN/SYN-ACK flag interpretation, plain setup forbids ECT, all SYN-ACK ECE/CWR forms are asserted. Earlier receive commitment is separately retained.
//# If a host has received at least one non-ECN-setup SYN
//# or non-ECN-setup SYN-ACK packet, then it SHOULD NOT set ECT on
//# data packets.
// Actor/condition: TCP sender; received any plain setup packet.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Setup/opt-out evidence: exact SYN/SYN-ACK flag interpretation, plain setup forbids ECT, all SYN-ACK ECE/CWR forms are asserted. Earlier receive commitment is separately retained.
//# * A host that is not willing to use ECN on a TCP connection SHOULD
//# clear both the ECE and CWR flags in all non-ECN-setup SYN and/or
//# SYN-ACK packets that it sends to indicate this unwillingness.
// Actor/condition: TCP setup sender; unwilling to use ECN.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Setup/opt-out evidence: exact SYN/SYN-ACK flag interpretation, plain setup forbids ECT, all SYN-ACK ECE/CWR forms are asserted. Earlier receive commitment is separately retained.
//# Receivers MUST correctly handle all forms of the non-ECN-setup
//# SYN and SYN-ACK packets.
// Actor/condition: TCP setup receiver; any non-ECN-setup SYN/SYN-ACK flag combination.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1.2
//= type=test
//= reason=Exact flag-combination assertion enables ECN only for ECE-only SYN-ACK, rejecting reflected ECE|CWR.
//# the sending TCP correctly interprets a receiver's reflection of its own flags in the Reserved field as an indication that the receiver is not ECN-capable.
// Actor/condition: TCP endpoint; SYN-ACK reflects both ECE/CWR.
fn ecn_setup_output_is_atomic_and_synack_flags_are_not_echoed_reserved_bits() {
    for flags in [0, ECE, CWR, ECE | CWR] {
        let cfg = config(1024, 64);
        let mut a = Connection::active(tuple(), cfg.clone(), 10, 0).unwrap();
        small_tx(&mut a, 1, 19);
        assert_eq!((a.ecn_sent_setup, a.ecn_sent_plain, a.last_output_ecn()), (false, false, 0));
        let syn = packet(&mut a, 1);
        let mut b = Connection::passive(reverse(tuple()), cfg, 900, 1, &seg_a(&syn)).unwrap();
        let synack = packet(&mut b, 1);
        let mut parsed = seg_b(&synack);
        parsed.header.flags = SYN | ACK | flags;
        a.input(1, &parsed).unwrap();
        assert_eq!(a.ecn_send(), flags == ECE);
        a.write(&[1; 64]).unwrap();
        packet(&mut a, 1);
        assert_eq!(a.last_output_ecn(), if flags == ECE { 2 } else { 0 });
    }
}

#[test]
fn ecn_without_initiation_answers_a_setup_syn_but_sends_none() {
    for (client_initiates, negotiated) in [(false, false), (true, true)] {
        let (mut client, mut server) = (config(1024, 64), config(1024, 64));
        (client.ecn_initiate, server.ecn_initiate) = (client_initiates, false);
        let mut a = Connection::active(tuple(), client, 10, 0).unwrap();
        let syn = packet(&mut a, 1);
        let parsed = seg_a(&syn);
        assert_eq!(parsed.header.flags & (ECE | CWR), if client_initiates { ECE | CWR } else { 0 });
        let mut b = Connection::passive(reverse(tuple()), server, 900, 1, &parsed).unwrap();
        assert_eq!(seg_b(&deliver(&mut b, &mut a, 2)).header.flags & (ECE | CWR), if negotiated { ECE } else { 0 });
        deliver(&mut a, &mut b, 3);
        assert_eq!((a.ecn_send(), b.ecn_send()), (negotiated, negotiated));
        a.write(&[1; 64]).unwrap();
        packet(&mut a, 4);
        assert_eq!(a.last_output_ecn(), if negotiated { 2 } else { 0 });
    }
}

#[test]
fn shrink_silence_times_out_from_first_committed_unanswered_retransmission() {
    for iss in [100, u32::MAX - 4] {
        let mut cfg = config(64, 8);
        cfg.user_timeout_us = 5_000_000;
        let (mut a, _) = pair(cfg, iss);
        a.write(b"abcdefgh").unwrap();
        packet(&mut a, 40);
        let (seq, una) = (a.receive.next().wrapping_add(1), a.snd_una);
        inject(&mut a, 50, seq, una, ACK, 3, b"");
        no_tx(&mut a, 60);
        assert_eq!(a.shrink_unanswered_since, None);
        let when = a.next_deadline().unwrap();
        a.timeout(when).unwrap();
        assert_eq!(a.user_deadline(), None);
        let before = (a.now, a.next_deadline(), a.retx_pending);
        small_tx(&mut a, when + 1, 22);
        assert_eq!((a.now, a.next_deadline(), a.retx_pending, a.shrink_unanswered_since), (before.0, before.1, before.2, None));
        let sent = when + 6_000_000;
        a.timeout(sent).unwrap();
        assert_eq!(a.state(), State::Established);
        packet(&mut a, sent);
        let deadline = sent + 5_000_000;
        assert_eq!((a.shrink_unanswered_since, a.user_deadline()), (Some(sent), Some(deadline)));
        let when = a.next_deadline().unwrap();
        assert!(when < deadline);
        a.timeout(when).unwrap();
        packet(&mut a, when);
        assert_eq!((a.shrink_unanswered_since, a.user_deadline()), (Some(sent), Some(deadline)));
        for (seq, ack) in [(seq, una.wrapping_add(u32::MAX)), (a.receive.next(), una)] {
            inject(&mut a, when + 1, seq, ack, ACK, 64, b"");
            assert_eq!((a.shrink_unanswered_since, a.user_deadline(), a.snd_wnd), (Some(sent), Some(deadline), 3));
        }
        assert_eq!(a.next_deadline(), Some(deadline));
        a.timeout(deadline - 1).unwrap();
        assert_eq!(a.state(), State::Established);
        a.timeout(deadline).unwrap();
        assert_eq!((a.close_reason(), a.shrink_unanswered_since), (Some(CloseReason::TimedOut), None));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1.1
//= type=test
//= reason=Optional timeout fallback selected; asserts plain setup after timeout and ECT suppression, retaining earlier receive commitment. No RST-triggered retry claim.
//# A host that receives no reply to an ECN-setup SYN within the normal
//# SYN retransmission timeout interval MAY resend the SYN and any
//# subsequent SYN retransmissions with CWR and ECE cleared.
// Actor/condition: TCP setup initiator/responder; no setup reply before SYN retransmission timeout.
fn ecn_synack_timeout_fallback_and_invalid_handshake_ack() {
    let cfg = config(1024, 64);
    let mut a = Connection::active(tuple(), cfg.clone(), 10, 0).unwrap();
    let syn = packet(&mut a, 0);
    let mut b = Connection::passive(reverse(tuple()), cfg, 900, 0, &seg_a(&syn)).unwrap();
    packet(&mut b, 0);
    let mut invalid = seg_a(&syn);
    (invalid.header.flags, invalid.header.acknowledgment) = (SYN | ACK, 123);
    b.input(0, &invalid).unwrap();
    assert!(!b.ecn_peer_plain);
    b.timeout(1_000_000).unwrap();
    let fallback = packet(&mut b, 1_000_000);
    let fb = seg_b(&fallback);
    assert_eq!(fb.header.flags, SYN | ACK);
    a.input(1_000_000, &fb).unwrap();
    deliver(&mut a, &mut b, 1_000_000);
    assert_eq!((a.ecn_send(), b.ecn_send(), b.ecn_feedback()), (false, false, true));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.3
//= type=test
//= reason=Dropped feedback/repeated echo, unmarked CWR clearing, subsequent CE and CE-marked CWR assertions establish latch behavior. Erratum 3639 clarifies CWR-before-CE; reordered older CWR is guarded by CE epoch sequence.
//# After a TCP receiver sends an ACK packet with the ECN-Echo bit set, that TCP receiver continues to set the ECN-Echo flag in all the ACK packets it sends (whether they acknowledge CE data packets or non-CE data packets) until it receives a CWR packet (a packet with the CWR flag set). After the receipt of the CWR packet, acknowledgments for subsequent non-CE data packets do not have the ECN-Echo flag set.
// Actor/condition: TCP endpoint; echo persistence until CWR and later CE.
fn ecn_reordered_cwr_cannot_clear_newer_ce() {
    let (mut a, mut b) = pair(config(1024, 64), u32::MAX - 127);
    a.write(&[1; 192]).unwrap();
    let pkts = tx_n(&mut a, 40, 3);
    b.input_with_traffic_class(40, 3, &seg_a(&pkts[2])).unwrap();
    let mut old = seg_a(&pkts[1]);
    old.header.flags |= CWR;
    b.input(40, &old).unwrap();
    assert!(b.ecn_echo && seg_b(&packet(&mut b, 40)).header.flags & ECE != 0);
}
#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=First-fresh CWR tests cover RTO, Reno/NewReno fast retransmit, SACK and RACK/PRR reductions; TLP repaired-loss trace asserts CWR only after actual reduction. ECN and idle tests plus shared successful fresh-data commit cover other causes and failed encoding.
//# When an ECN-Capable TCP sender reduces its congestion window for any reason (because of a retransmit timeout, a Fast Retransmit, or in response to an ECN Notification), the TCP sender sets the CWR flag in the TCP header of the first new data packet sent after the window reduction.
// Actor/condition: TCP endpoint; any reduction cause including timeout, fast retransmit and ECN.
fn ecn_idle_window_reduction_signals_cwr_on_committed_fresh_data() {
    let (mut a, mut b) = pair(config(1024, 64), 10);
    a.write(&[0; 64]).unwrap();
    deliver(&mut a, &mut b, 40);
    b.timeout(200_040).unwrap();
    deliver(&mut b, &mut a, 200_040);
    assert!(a.congestion.cwnd() > a.initial_window());
    a.write(&[0; 64]).unwrap();
    let (now, before) = (200_040 + a.rto(), a.congestion.cwnd());
    small_tx(&mut a, now, 19);
    assert_eq!(a.congestion.cwnd(), before);
    let data = packet(&mut a, now);
    assert_eq!((a.congestion.cwnd(), seg_a(&data).header.flags & CWR != 0, a.last_output_ecn()), (a.initial_window(), true, 2));
}
#[test]
fn ecn_valid_cwr_control_clears_echo_but_pure_ack_ce_does_not_set_it() {
    let (mut a, mut b) = pair(config(1024, 64), 10);
    a.write(&[0; 64]).unwrap();
    let data = packet(&mut a, 40);
    let mut control = seg_a(&data);
    b.input_with_traffic_class(40, 3, &control).unwrap();
    assert!(b.ecn_echo);
    (control.header.sequence, control.header.flags, control.payload) = (a.snd_nxt.0, ACK | CWR, &[]);
    b.input_with_traffic_class(40, 3, &control).unwrap();
    assert_eq!((b.ecn_echo, b.ecn_ce_end), (false, None));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.2
//= type=test
//# A TCP endpoint MAY implement PUSH flags on SEND calls (MAY-15).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.2
//= type=test
//# When an application issues a series of SEND calls without setting the PUSH
//# flag, the TCP implementation MAY aggregate the data internally without
//# sending it (MAY-16).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.2
//= type=test
//= reason=Explicit PUSH marks survive packetization and partial acknowledgment; Nagle still applies.
//# If the PUSH flag is set, the application intends the data to be transmitted promptly to
//# the receiver, and the PSH bit will be set in the last TCP segment created from the
//# buffer.
fn explicit_push_aggregates_crosses_marks_and_retransmits_after_partial_ack() {
    let (mut a, _) = pair(config(16, 8), u32::MAX - 3);
    a.set_nagle(false);
    a.write_with_push(b"ab", false).unwrap();
    no_tx(&mut a, 40);
    a.write_with_push(b"cd", true).unwrap();
    a.write_with_push(b"efghij", false).unwrap();
    let before = (a.snd_nxt, a.send.len(), a.next_deadline());
    small_tx(&mut a, 40, 27);
    assert_eq!((a.snd_nxt, a.send.len(), a.next_deadline()), before);
    let _raw = packet(&mut a, 40); let seg = seg_a(&_raw);
    assert_eq!((seg.payload, seg.header.flags & PSH != 0), (&b"abcdefgh"[..], true));
    for (t, off, want) in [(50, 2, &b"cdefgh"[..]), (65, 4, &b"gh"[..])] {
        let ack = a.send_base.wrapping_add(off);
        inject(&mut a, t, Seq(901), ack, ACK, 16, b"");
        a.retx_pending = true;
        let _raw = packet(&mut a, t + 1); let seg = seg_a(&_raw);
        assert_eq!((seg.payload, seg.header.flags & PSH != 0), (want, true));
    }
    let ack = a.snd_nxt;
    inject(&mut a, 70, Seq(901), ack, ACK, 16, b"");
    no_tx(&mut a, 80);
    a.write_with_push(b"", true).unwrap();
    let _raw = packet(&mut a, 80); let seg = seg_a(&_raw);
    assert_eq!((seg.payload, seg.header.flags & PSH != 0), (&b"ij"[..], true));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.2
//= type=test
//= reason=Tests automatic-PUSH write packetization and deadline-serviced aggregation; explicit PUSH is implemented, so the conditional is not a claim about write_with_push(false).
//# If
//# PUSH flags are not implemented, then the sending TCP peer: (1) MUST
//# NOT buffer data indefinitely (MUST-60), and (2) MUST set the PSH bit
//# in the last buffered segment (i.e., when there is no more queued data
//# to be sent) (MUST-61).
fn automatic_push_final_segment_partial_write_and_bounded_aggregation() {
    let (mut a, _) = pair(config(10, 8), 100);
    a.set_nagle(false);
    assert_eq!((a.write(b"abcdefghijkl"), a.write_with_push(b"x", false)), (Ok(10), Err(Error::WouldBlock)));
    for (expected, pushed) in [(&b"abcdefgh"[..], false), (&b"ij"[..], true)] {
        let _raw = packet(&mut a, 40); let seg = seg_a(&_raw);
        assert_eq!((seg.payload, seg.header.flags & PSH != 0), (expected, pushed));
    }
    let (mut a, _) = pair(config(16, 8), 100);
    a.write_with_push(b"abc", false).unwrap();
    no_tx(&mut a, 40);
    let deadline = a.sws_deadline.unwrap();
    a.timeout(deadline).unwrap();
    assert_eq!(seg_a(&packet(&mut a, deadline)).payload, b"abc");

    let (mut a, _) = pair(config(16, 8), 100);
    a.write_with_push(b"abc", false).unwrap();
    a.shutdown().unwrap();
    let _raw = packet(&mut a, 40); let seg = seg_a(&_raw);
    assert_eq!((seg.payload, seg.header.flags & FIN != 0), (&b"abc"[..], true));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.7
//= type=test
//# The FLUSH call MAY be implemented (MAY-14).
fn flush_retains_advertised_urgency_and_push_after_partial_ack() {
    let (mut a, _) = pair(config(16, 8), u32::MAX - 3);
    a.write_with_push(b"ab", true).unwrap();
    a.write_urgent(b"cdefghijklmnop").unwrap();
    packet(&mut a, 40);
    let ack = a.send_base.wrapping_add(2);
    inject(&mut a, 50, Seq(901), ack, ACK, 6, b"");
    let (next, urgent_end) = (a.snd_nxt, a.send_base.wrapping_add(14));
    assert_eq!((a.flush(), a.send.len(), a.snd_nxt, a.snd_up, a.advertised_snd_up), (Ok(0), 14, next, Some(urgent_end), Some(urgent_end)));
    assert_eq!((a.take_events().writable, a.send_admission_room(None)), (false, 2));
    a.retx_pending = true;
    let _raw = packet(&mut a, 60); let seg = seg_a(&_raw);
    assert_eq!((seg.payload, seg.header.flags & PSH != 0, seg.header.urgent_pointer), (&b"cdefgh"[..], true, 14));
    inject(&mut a, 70, Seq(901), next, ACK, 16, b"");
    assert_eq!(seg_a(&packet(&mut a, 71)).payload, b"ijklmnop");
    inject(&mut a, 72, Seq(901), urgent_end, ACK, 16, b"");
    assert_eq!(a.advertised_snd_up, None);
    let next = a.snd_nxt;
    a.write(b"new").unwrap();
    let _raw = packet(&mut a, 80); let seg = seg_a(&_raw);
    assert_eq!((seg.header.sequence, seg.payload, seg.header.flags & (PSH | URG)), (next.0, &b"new"[..], PSH));
    a.shutdown().unwrap();
    assert_eq!(a.flush(), Err(Error::InvalidState));
    a.abort();
    assert_eq!(a.flush(), Err(Error::InvalidState));

    let mut a = Connection::active(tuple(), config(16, 8), 100, 0).unwrap();
    a.write_urgent(b"queued").unwrap();
    assert_eq!((a.flush(), a.snd_nxt, a.snd_up), (Ok(6), Seq(100), None));
    a.write(b"new").unwrap();
    packet(&mut a, 0);
    assert_eq!(a.snd_nxt, Seq(101));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.7
//= type=test
//# The FLUSH call MAY be implemented (MAY-14).
fn flush_cannot_reclassify_replacement_bytes_as_urgent_at_peer() {
    for iss in [100, u32::MAX - 3] {
        let (mut a, mut b) = pair(config(16, 8), iss);
        a.write_urgent(b"abcdefghijklmnop").unwrap();
        assert_eq!(seg_a(&deliver(&mut a, &mut b, 40)).header.urgent_pointer, 16);
        assert_eq!((a.flush(), a.write(b"ordinary")), (Ok(0), Err(Error::WouldBlock)));
        read_eq(&mut b, b"abcdefgh");
        assert_eq!(b.urgent_remaining(), 8);
        deliver(&mut b, &mut a, 50);
        assert_eq!(a.write(b"ordinary"), Ok(8));
        assert_eq!(seg_a(&deliver(&mut a, &mut b, 60)).payload, b"ijklmnop");
        read_eq(&mut b, b"ijklmnop");
        assert_eq!(b.urgent_remaining(), 0);
        deliver(&mut b, &mut a, 70);
        let _raw = deliver(&mut a, &mut b, 80); let seg = seg_a(&_raw);
        assert_eq!((seg.payload, seg.header.flags & URG, b.urgent_remaining()), (&b"ordinary"[..], 0, 0));
        read_eq(&mut b, b"ordinary");
        assert_eq!(a.send.capacity(), 16);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.7
//= type=test
//# The FLUSH call MAY be implemented (MAY-14).
fn flush_retains_offered_window_not_congestion_window() {
    for (window, discarded) in [(8, 4), (12, 0), (16, 0), (0, 12)] {
        let (mut a, _) = pair(config(16, 2), u32::MAX - 3);
        let base = a.send_base;
        inject(&mut a, 40, Seq(901), base, ACK, window, b"");
        assert!(a.snd_wnd == window as u32 && a.congestion.cwnd() < 12);
        a.write(b"abcdefghijkl").unwrap();
        assert_eq!(a.flight(), 0);
        a.take_events();
        assert_eq!((a.flush(), a.send.len(), a.snd_nxt, a.take_events().writable), (Ok(discarded), 12 - discarded, base, discarded != 0));
        inject(&mut a, 50, Seq(901), base, ACK, 16, b"");
        a.write(b"XY").unwrap();
        let _raw = packet(&mut a, 60); let seg = seg_a(&_raw);
        assert_eq!((seg.header.sequence, seg.payload), (base.0, if window == 0 { &b"XY"[..] } else { b"ab" }));
    }
}

#[test]
fn flush_shrunk_window_retains_flight_after_partial_ack_and_wrap() {
    for window in [0, 2, 8] {
        let (mut a, _) = pair(config(16, 8), u32::MAX - 3);
        a.write(b"abcdefgh").unwrap();
        a.write(b"ijklmnop").unwrap();
        packet(&mut a, 40);
        let (next, ack) = (a.snd_nxt, a.send_base.wrapping_add(5));
        assert_eq!(ack, Seq(2));
        inject(&mut a, 50, Seq(901), ack, ACK, window, b"");
        let retained = 3usize.max(window as usize);
        assert_eq!((a.flush(), a.send.len(), a.snd_nxt), (Ok(11 - retained), retained, next));
        inject(&mut a, 60, Seq(901), ack, ACK, 16, b"");
        a.retx_pending = true;
        let _raw = packet(&mut a, 61); let seg = seg_a(&_raw);
        assert_eq!((seg.header.sequence, seg.payload, seg.header.flags & PSH != 0), (ack.0, &b"fgh"[..], true));
        inject(&mut a, 70, Seq(901), next, ACK, 16, b"");
        a.write(b"XY").unwrap();
        let _raw = packet(&mut a, 71); let seg = seg_a(&_raw);
        assert_eq!((seg.header.sequence, seg.payload), (next.0, if window == 8 { &b"ijklmXY"[..] } else { b"XY" }));
    }
}

#[test]
fn flush_handshake_window_accounts_for_syn_sequence_space() {
    for iss in [100, u32::MAX] {
        for sent_syn in [false, true] {
            let mut a = Connection::active(tuple(), config(16, 8), iss, 0).unwrap();
            if sent_syn { packet(&mut a, 0); }
            a.write(b"queued").unwrap();
            let next = a.snd_nxt;
            assert_eq!((a.flush(), a.snd_nxt, a.send_base), (Ok(6), next, Seq(iss).wrapping_add(1)));
            for window in [0, 1, 8] {
                let mut peer = Connection::active(tuple(), config(16, 8), 900, 0).unwrap();
                let bytes = packet(&mut peer, 0);
                let mut syn = seg_a(&bytes);
                syn.header.window = window;
                let mut b = Connection::passive(reverse(tuple()), config(16, 8), iss, 0, &syn).unwrap();
                if sent_syn { packet(&mut b, 0); }
                assert_eq!(b.state(), State::SynReceived);
                b.write(b"abcdefghijkl").unwrap();
                let (next, retained) = (b.snd_nxt, window.saturating_sub(1) as usize);
                assert_eq!((b.flush(), b.send.len(), b.snd_nxt, b.send_base), (Ok(12 - retained), retained, next, Seq(iss).wrapping_add(1)));
            }
        }
    }
}

#[test]
fn flush_discards_only_unadvertised_suffix_even_after_failed_output() {
    let (mut a, _) = pair(config(24, 8), u32::MAX - 3);
    a.write_urgent(b"abcdefghijklmnop").unwrap();
    packet(&mut a, 40);
    let committed = a.advertised_snd_up;
    a.write_urgent(b"qrstuvwx").unwrap();
    small_tx(&mut a, 50, 27);
    assert_eq!(a.advertised_snd_up, committed);
    let ack = a.snd_una;
    inject(&mut a, 51, Seq(901), ack, ACK, 8, b"");
    assert_eq!((a.flush(), a.send.len(), a.snd_up, a.send.capacity()), (Ok(8), 16, committed, 24));

    let (mut a, _) = pair(config(16, 8), 100);
    a.write_urgent(b"abcdefghijklmnop").unwrap();
    small_tx(&mut a, 40, 27);
    let ack = a.snd_una;
    inject(&mut a, 41, Seq(901), ack, ACK, 0, b"");
    assert_eq!((a.flush(), a.snd_up, a.advertised_snd_up), (Ok(16), None, None));
    inject(&mut a, 42, Seq(901), ack, ACK, 16, b"");
    a.write(b"ordinary").unwrap();
    assert_eq!(seg_a(&packet(&mut a, 50)).header.flags & URG, 0);

    let (mut a, _) = pair(config(131072, 1460), u32::MAX - 100);
    a.write_urgent(&vec![42; 70000]).unwrap();
    packet(&mut a, 40);
    packet(&mut a, 50);
    a.retx_pending = true;
    packet(&mut a, 60);
    let ack = a.snd_una;
    inject(&mut a, 61, Seq(901), ack, ACK, 0, b"");
    assert_eq!((a.flush(), a.send.len(), a.snd_up, a.send.capacity()), (Ok(70000 - 65535 - 1460), 65535 + 1460, a.advertised_snd_up, 131072));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.3
//= type=test
//# A TCP receiver MAY pass a received PSH bit to the application layer
//# via the PUSH flag in the interface (MAY-17), but it is not required
//# (this was clarified in RFC 1122, Section 4.2.2.2).
fn receive_push_waits_for_gap_and_ignores_duplicate_empty_and_trimmed_marks() {
    let (_, mut b) = pair(config(16, 8), u32::MAX - 2);
    let start = b.receive.next();
    inject(&mut b, 40, start.wrapping_add(2), Seq(901), ACK | PSH, 16, b"cd");
    assert!(!b.take_events().pushed);
    inject(&mut b, 50, start, Seq(901), ACK, 16, b"ab");
    let ev = b.take_events();
    assert!(ev.pushed && ev.readable);
    inject(&mut b, 60, start.wrapping_add(2), Seq(901), ACK | PSH, 16, b"cd");
    assert!(!b.take_events().pushed);
    let next = b.receive.next();
    inject(&mut b, 70, next, Seq(901), ACK | PSH, 16, b"");
    assert!(!b.take_events().pushed);
    inject(&mut b, 80, next, Seq(901), ACK | PSH, 16, b"efghijklmnopq");
    assert!(!b.take_events().pushed);
    assert_eq!(b.read(&mut [0; 16]), Ok(16));
    packet(&mut b, 80);
    let next = b.receive.next();
    inject(&mut b, 90, next, Seq(901), ACK | PSH, 16, b"x");
    inject(&mut b, 100, next.wrapping_add(1), Seq(901), ACK | PSH, 16, b"y");
    assert!(b.take_events().pushed && !b.take_events().pushed);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.6.1
//= type=test
//# A host MAY implement a "half-duplex" TCP close sequence, so that an
//# application that has called CLOSE cannot continue to read data from
//# the connection (MAY-1).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.6.1
//= type=test
//# If such a host issues a CLOSE call while received data is still pending in
//# the TCP connection, or if new data is received after CLOSE is called, its
//# TCP implementation SHOULD send a RST to show that data was lost (SHLD-3).
fn optional_close_resets_only_accepted_data_loss_shutdown_still_reads() {
    for offset in [0, 2] {
        let (mut a, _) = pair(config(16, 8), 100);
        inject(&mut a, 40, Seq(901 + offset), Seq(101), ACK | PSH, 16, b"x");
        a.close().unwrap();
        assert_eq!(a.read(&mut [0]), Err(Error::InvalidState));
        let ev = a.take_events();
        assert_eq!((ev.closed, ev.readable, ev.pushed), (Some(CloseReason::Aborted), false, false));
        assert_ne!(seg_a(&packet(&mut a, 50)).header.flags & RST, 0);
    }
    let (mut a, _) = pair(config(16, 8), 100);
    inject(&mut a, 40, Seq(901), Seq(101), ACK, 16, b"x");
    assert_eq!(a.read(&mut [0]), Ok(1));
    a.take_events();
    a.close().unwrap();
    assert_ne!(seg_a(&packet(&mut a, 50)).header.flags & FIN, 0);
    for (seq, ack, flags) in [(901, 102, ACK), (950, 102, ACK), (902, 102, PSH), (902, 999, ACK)] {
        inject(&mut a, 60, Seq(seq), Seq(ack), flags, 16, b"x");
        assert_ne!(a.state(), State::Closed);
    }
    inject(&mut a, 70, Seq(904), Seq(102), ACK | PSH, 16, b"x");
    assert_eq!((a.state(), a.take_events().closed), (State::Closed, Some(CloseReason::Aborted)));
    assert_ne!(seg_a(&packet(&mut a, 80)).header.flags & RST, 0);

    let (mut a, _) = pair(config(16, 8), 100);
    a.shutdown().unwrap();
    packet(&mut a, 40);
    inject(&mut a, 50, Seq(901), Seq(102), ACK | FIN, 16, b"reply");
    read_eq(&mut a, b"reply");
    assert_eq!(a.read(&mut [0; 8]), Ok(0));

    let (mut a, _) = pair(config(16, 8), 100);
    a.close().unwrap();
    packet(&mut a, 40);
    inject(&mut a, 50, Seq(901), Seq(102), ACK | FIN, 16, b"");
    assert_eq!((a.state(), a.take_events().readable), (State::TimeWait, false));
}

#[test]
fn half_duplex_payload_reset_is_reactive_and_retry_owned() {
    for enabled in [false, true] {
        for timestamps in 0..3 {
            for iss in [100, u32::MAX - 1, u32::MAX] {
                for fin_ack in 0..3 {
                    for offset in [0, 2] {
                        let cfg = ConnectionConfig { abort_with_ack: enabled, timestamps: timestamps == 1, ..config(64, 8) };
                        let (a, b) = pair(cfg, iss);
                        for mut a in [a, b] {
                            let (next, fin_seq) = (a.receive.next(), a.snd_nxt);
                            a.close().unwrap();
                            packet(&mut a, 40);
                            assert_eq!(a.state(), State::FinWait1);
                            let ack = fin_seq.wrapping_add(u32::from(fin_ack != 0));
                            let ts = (timestamps != 0).then_some((u32::MAX, 0));
                            if timestamps != 0 { a.ts_recent = u32::MAX - 1; }
                            if fin_ack == 2 {
                                timestamp_input(&mut a, 50, next, ack, ACK, ts, b"");
                                assert_eq!(a.state(), State::FinWait2);
                            }
                            timestamp_input(&mut a, 60, next.wrapping_add(offset), ack, ACK | PSH | FIN | URG, ts, b"lost");
                            assert_eq!((a.state(), a.close_reason(), a.next_deadline(), a.receive_used, a.receive.has_data(), a.receive.next(), a.terminal_readable_bytes()), (State::Closed, Some(CloseReason::Aborted), None, 0, false, next, 0));
                            let ev = a.take_events();
                            assert_eq!((ev.closed, ev.readable, ev.pushed, ev.writable, ev.half_closed, ev.urgent), (Some(CloseReason::Aborted), false, false, false, false, None));
                            let before = (a.pending_rst, a.reset_echo, a.reset_reply, a.now);
                            small_tx(&mut a, 70, if timestamps != 0 { 31 } else { 19 });
                            assert_eq!((a.pending_rst, a.reset_echo, a.reset_reply, a.now), before);
                            a.abort();
                            timestamp_input(&mut a, 70, next, ack, ACK, ts, b"later");
                            assert_eq!(a.pending_rst, before.0);
                            let _raw = packet(&mut a, 80); let reset = seg_of(&a, &_raw);
                            assert_eq!((reset.header.flags, reset.header.sequence, reset.header.acknowledgment, reset.header.window, reset.payload.is_empty()), (RST, ack.0, 0, 0, true));
                            assert_eq!((reset.options.timestamps, a.reset_pending(), a.reset_echo), (ts.map(|(v, _)| (0, v)), false, None));
                            assert_eq!(a.transmit(90, &mut []), Ok(None));
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn half_duplex_reset_rejects_invalid_segments_before_data_loss() {
    for enabled in [false, true] {
        for iss in [100, u32::MAX] {
            for invalid in 0..7 {
                let (mut a, _) = pair(ConnectionConfig { timestamps: true, abort_with_ack: enabled, ..config(64, 8) }, iss);
                let next = a.receive.next();
                a.close().unwrap();
                packet(&mut a, 40);
                a.ts_recent = 100;
                let oldest = a.snd_una.wrapping_add(0u32.wrapping_sub(a.max_snd_wnd));
                let (seq, ack, flags, ts) = match invalid {
                    0 => (next, a.snd_nxt, ACK, None),
                    1 => (next, a.snd_nxt, ACK, Some((99, 0))),
                    2 => (next.wrapping_add(64), a.snd_nxt, ACK, Some((101, 0))),
                    3 => (next, a.snd_nxt, PSH, Some((101, 0))),
                    4 => (next, a.snd_nxt.wrapping_add(1), ACK, Some((101, 0))),
                    5 => (next, oldest.wrapping_add(u32::MAX), ACK, Some((101, 0))),
                    _ => (next, a.snd_nxt, SYN | ACK, Some((101, 0))),
                };
                let before = (a.receive.next(), a.snd_una, a.ts_recent, a.ts_latest);
                timestamp_input(&mut a, 50, seq, ack, flags, ts, b"bad");
                assert_eq!((a.state(), a.reset_pending(), a.receive_used), (State::FinWait1, false, 0));
                assert_eq!((a.receive.next(), a.snd_una, a.ts_recent, a.ts_latest), before);
                let mut out = [0; 128];
                if let Some(n) = a.transmit(60, &mut out).unwrap() {
                    assert_eq!(seg_a(&out[..n]).header.flags & (RST | ACK), ACK);
                }
                let ack = a.snd_nxt;
                timestamp_input(&mut a, 70, next, ack, ACK, Some((101, 0)), b"new");
                assert_eq!((a.pending_rst, a.state()), (Some((ack, false)), State::Closed));
            }
        }
    }
}

#[test]
fn half_duplex_reset_requires_completed_handshake() {
    for enabled in [false, true] {
        for iss in [100, u32::MAX] {
            for simultaneous in [false, true] {
                let (mut a, _) = opening_for_close(ConnectionConfig { abort_with_ack: enabled, ..config(64, 8) }, iss, simultaneous);
                a.close().unwrap();
                packet(&mut a, 20);
                packet(&mut a, 30);
                let next = a.receive.next();
                inject(&mut a, 40, next, Seq(iss), ACK, 64, b"bad");
                assert!(!a.handshake_complete() && a.state() != State::Closed && a.receive_used == 0);
                packet(&mut a, 40);
                let ack = Seq(iss.wrapping_add(1));
                inject(&mut a, 50, if simultaneous { next.wrapping_add(u32::MAX) } else { next }, ack, ACK | if simultaneous { SYN } else { 0 }, 64, b"lost");
                assert_eq!((a.handshake_complete(), a.state(), a.pending_rst), (true, State::Closed, Some((ack, false))));
                let _raw = packet(&mut a, 60); let reset = seg_of(&a, &_raw);
                assert_eq!((reset.header.flags, reset.header.sequence), (RST, ack.0));
            }
        }
    }
}

#[test]
fn close_after_write_shutdown_preserves_fin_or_resets_unread_data() {
    for passive in [false, true] {
        let (mut a, _) = pair(config(16, 8), 100);
        if passive { inject(&mut a, 40, Seq(901), Seq(101), ACK | FIN, 16, b""); }
        a.shutdown().unwrap();
        packet(&mut a, 50);
        if !passive {
            inject(&mut a, 60, Seq(901), Seq(101), ACK | FIN, 16, b"");
            packet(&mut a, 60);
        }
        let state = if passive { State::LastAck } else { State::Closing };
        assert_eq!(a.state(), state);
        a.close().unwrap();
        a.close().unwrap();
        assert_eq!((a.state(), a.snd_nxt), (state, Seq(102)));
        no_tx(&mut a, 70);
    }
    for phase in 0..3 {
        for unread in [false, true] {
            let (mut a, _) = pair(config(16, 8), 100);
            a.shutdown().unwrap();
            if phase >= 1 {
                assert_ne!(seg_a(&packet(&mut a, 40)).header.flags & FIN, 0);
                assert_eq!(a.state(), State::FinWait1);
            }
            if phase == 2 {
                inject(&mut a, 50, Seq(901), Seq(102), ACK, 16, b"");
                assert_eq!(a.state(), State::FinWait2);
            }
            if unread {
                let ack = a.snd_nxt;
                inject(&mut a, 60, Seq(901), ack, ACK, 16, b"x");
            }
            let (state, next) = (a.state(), a.snd_nxt);
            a.close().unwrap();
            assert_eq!(a.read(&mut [0]), Err(Error::InvalidState));
            if unread {
                assert_eq!((a.state(), a.close_reason()), (State::Closed, Some(CloseReason::Aborted)));
                assert_ne!(seg_a(&packet(&mut a, 70)).header.flags & RST, 0);
            } else {
                assert_eq!((a.state(), a.snd_nxt), (state, next));
                a.close().unwrap();
                if phase == 0 { assert_ne!(seg_a(&packet(&mut a, 70)).header.flags & FIN, 0); }
                assert_eq!(a.snd_nxt, Seq(102));
                no_tx(&mut a, 70);
            }
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.4
//= type=test
//= reason=Checks both default empty and configured one-octet payloads, without advancing the stream.
//# An implementation SHOULD send a keep-alive segment with no data
//# (SHLD-12); however, it MAY be configurable to send a keep-alive
//# segment containing one garbage octet (MAY-6), for compatibility with
//# erroneous TCP implementations.
fn keepalive_garbage_is_initialized_atomic_and_outside_stream_accounting() {
    assert!(!KeepaliveConfig::default().send_garbage);
    for garbage in [false, true] {
        let (mut a, mut b) = pair(config(16, 8), u32::MAX);
        a.set_keepalive(Some(KeepaliveConfig { idle_us: 100, interval_us: 50, probes: 2, send_garbage: garbage })).unwrap();
        let deadline = a.keepalive_deadline.unwrap();
        a.timeout(deadline).unwrap();
        let before = (a.snd_nxt, a.snd_una, a.acknowledged, a.sample, a.rto_deadline, a.keepalive_probes, a.next_deadline(), a.last_sent);
        small_tx(&mut a, deadline, 19);
        if garbage { small_tx(&mut a, deadline, 20); }
        assert_eq!((a.snd_nxt, a.snd_una, a.acknowledged, a.sample, a.rto_deadline, a.keepalive_probes, a.next_deadline(), a.last_sent), before);
        assert!(a.keepalive_pending);
        let _raw = deliver(&mut a, &mut b, deadline); let seg = seg_a(&_raw);
        assert_eq!((seg.header.sequence, seg.payload, seg.header.flags), (u32::MAX, if garbage { &b"\0"[..] } else { b"" }, ACK));
        assert_eq!((a.snd_nxt, a.snd_una, a.acknowledged, a.sample, a.rto_deadline), (before.0, before.1, before.2, before.3, before.4));
        assert_eq!((a.send.len(), a.keepalive_probes, b.read(&mut [0]), b.take_events().pushed), (0, 1, Err(Error::WouldBlock), false));
        deliver(&mut b, &mut a, deadline);
        assert_eq!(a.acknowledged, 0);
    }
}
#[test]
//= https://www.rfc-editor.org/rfc/rfc2883#section-4
//= type=test
//= reason=Latest checked arrival supersedes D-SACK before ACK-only, sequence/ACK rejection, missing TS and PAWS drops; failed output without new input preserves it. Cumulative and queued duplicates are exercised across wrap.
//# (1) A D-SACK block is only used to report a duplicate contiguous
//# sequence of data received by the receiver in the most recent packet.
fn dsack_latest_checked_arrival_supersedes_pending_report() {
    for queued in [false, true] {
        for newer in [None, Some(0), Some(1), Some(2), Some(3), Some(4)] {
            let (mut a, mut b) = pair(ConnectionConfig { timestamps: true, ..sack_config(128) }, u32::MAX - 4);
            a.write(b"abcdefgh").unwrap();
            let raw = packet(&mut a, 2_000);
            let mut data = seg_a(&raw);
            if queued { data.header.sequence = data.header.sequence.wrapping_add(2); }
            let mut bytes = [0; 128];
            let n = wire::encode(ip(tuple()), data.header, data.raw_options, data.payload, &mut bytes).unwrap();
            let data = seg_a(&bytes[..n]);
            b.input(2_000, &data).unwrap();
            packet(&mut b, 2_000);
            b.input(3_000, &data).unwrap();
            let duplicate = (data.header.sequence, data.header.sequence.wrapping_add(8));
            assert_eq!(b.receive.sack_blocks(3)[0], Some(duplicate));
            small_tx(&mut b, 3_000, 19);
            assert_eq!(b.receive.sack_blocks(3)[0], Some(duplicate));
            let (next, ack, edge) = (b.receive.next(), b.snd_una, window_bound(&b, b.receive_capacity));
            match newer {
                None => {}
                Some(0) => timestamp_input(&mut b, 4_000, next, ack, ACK, Some((4, 0)), b""),
                Some(1) => timestamp_input(&mut b, 4_000, edge, ack, ACK, Some((4, 0)), b"rejected"),
                Some(2) => timestamp_input(&mut b, 4_000, next, ack.wrapping_add(1), ACK, Some((4, 0)), b"bad ACK"),
                Some(3) => timestamp_input(&mut b, 4_000, next, ack, ACK, None, b"missing"),
                Some(4) => timestamp_input(&mut b, 4_000, next, ack, ACK, Some((u32::MAX, 0)), b"stale"),
                _ => unreachable!(),
            }
            small_tx(&mut b, 4_000, 19);
            let _raw = packet(&mut b, 4_000); let report = seg_b(&_raw);
            if newer.is_none() {
                assert_eq!((report.options.sack_blocks[0], report.options.sack_blocks[1]), (Some(duplicate), queued.then_some(duplicate)));
            } else {
                assert_eq!((report.options.sack_blocks[0], report.options.sack_blocks[1]), (queued.then_some(duplicate), None));
            }
            b.immediate_ack();
            assert_eq!(seg_b(&packet(&mut b, 5_000)).options.sack_blocks[1], None);
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc2883#section-4.3
//= type=test
//= reason=Prior-cycle reports with wrapped old or already-SACKed intervals are advisory even during RACK/PRR recovery: no UNA/storage release, congestion undo, fresh delivery or RTT credit.
//# TCP senders receiving D-SACK blocks should be aware that a segment
//# reported as a duplicate segment could possibly have been from a prior
//# cycle through the sequence number space.
fn dsack_prior_cycle_wrap_is_advisory_during_recovery() {
    for above_ack in [false, true] {
        let mut a = rack_flight(u32::MAX - 4999);
        let base = a.send_base;
        rack_sack(&mut a, 200_000, 6000, &[(8000, 10_000)]);
        a.timeout(225_000).unwrap();
        packet(&mut a, 225_000);
        assert!(a.sack_recovery.is_some());
        let snap = |c: &Connection| (c.snd_una, c.send.len(), c.congestion.cwnd(), c.congestion.ssthresh(), c.rtt.srtt(), c.rtt.rto(), c.sample, c.prr.unwrap().counters());
        let before = snap(&a);
        let blocks = if above_ack {
            vec![(base.wrapping_add(8100).0, base.wrapping_add(8200).0), (base.wrapping_add(8000).0, base.wrapping_add(10_000).0)]
        } else {
            vec![(base.wrapping_add(4000).0, base.wrapping_add(6000).0)]
        };
        let una = a.snd_una;
        sack_ack(&mut a, 226_000, una, &blocks);
        assert_eq!(snap(&a), before);
        assert!(a.sack_recovery.is_some() && a.rack.ack_sample.is_none() && a.rack.adaptation().0 <= 2);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
//= type=test
//= reason=Forged nonzero SYN and synchronized no-ACK echoes cannot acknowledge data or consume/update RTT samples; SYN TSval still initializes PAWS.
//# When the ACK bit is not set, the receiver MUST ignore
//# the value of the TSecr field.
fn timestamps_non_ack_echo_is_ignored() {
    let cfg = ConnectionConfig { timestamps: true, ..sack_config(128) };
    let mut a = Connection::active(tuple(), cfg.clone(), 100, 0).unwrap();
    packet(&mut a, 1_000);
    let (before, end) = ((a.snd_una, a.rtt.srtt(), a.rtt.rto()), a.snd_nxt);
    timestamp_input(&mut a, 2_000, Seq(900), end, SYN, Some((9, 1)), b"");
    assert_eq!(((a.snd_una, a.rtt.srtt(), a.rtt.rto()), a.ts_recent, a.sample), (before, 9, None));
    let (mut a, _) = pair(cfg, 100);
    a.write(b"sample").unwrap();
    packet(&mut a, 2_000);
    let snap = |c: &Connection| (c.snd_una, c.snd_wnd, c.send.len(), c.sample, c.rtt.srtt(), c.rtt.rto(), c.receive.next());
    let (before, next, end) = (snap(&a), a.receive.next(), a.snd_nxt);
    timestamp_input(&mut a, 3_000, next, end, 0, Some((3, 2)), b"ignored");
    assert_eq!(snap(&a), before);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
//= type=test
//= reason=Established fallback accepts TS-bearing ACK/data normally without late negotiation, PAWS/echo state changes or outgoing TS; forged echo cannot suppress normal local-clock RTT.
//# If a TSopt is received on a connection where TSopt was not negotiated
//# in the initial three-way handshake, the TSopt MUST be ignored and the
//# packet processed normally.
fn timestamps_unnegotiated_established_options_are_ignored() {
    let mut a = Connection::active(tuple(), ConnectionConfig { timestamps: true, ..sack_config(128) }, 100, 0).unwrap();
    let syn_bytes = packet(&mut a, 0);
    let mut b = Connection::passive(reverse(tuple()), sack_config(128), 900, 10, &seg_a(&syn_bytes)).unwrap();
    deliver(&mut b, &mut a, 20);
    deliver(&mut a, &mut b, 30);
    assert!(!a.timestamps && !b.timestamps);
    a.rtt = RttEstimator::new(1_000_000);
    a.write(b"sample").unwrap();
    packet(&mut a, 2_000_000);
    let (before, next, ack) = ((a.ts_recent, a.ts_recent_at, a.ts_latest), a.receive.next(), a.snd_nxt);
    timestamp_input(&mut a, 2_600_000, next, ack, ACK, Some((0x8000_0000, u32::MAX)), b"normal");
    assert_eq!((a.snd_una, a.snd_wnd, a.rtt.rto(), (a.ts_recent, a.ts_recent_at, a.ts_latest), a.timestamps, a.read(&mut [0; 6])), (ack, 1024, 1_800_000, before, false, Ok(6)));
    assert!(seg_a(&packet(&mut a, 2_600_000)).options.timestamps.is_none());
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
//= type=test
//= reason=Older TS queued data is delivered after newer hole filler without second PAWS; a fresh raw arrival with the same old TS is still rejected.
//# It is important to note that the timestamp MUST be checked only when
//# a segment first arrives at the receiver, regardless of whether it is
//# in sequence or it must be queued for later delivery.
fn timestamps_queued_old_data_is_not_rechecked_after_hole_fill() {
    let (mut a, _) = pair(ConnectionConfig { timestamps: true, ..sack_config(128) }, 100);
    let (next, ack) = (a.receive.next(), a.snd_una);
    timestamp_input(&mut a, 1_000, next.wrapping_add(1), ack, ACK, Some((1, 0)), b"b");
    assert_eq!(a.receive.next(), next);
    packet(&mut a, 1_000);
    timestamp_input(&mut a, 2_000, next, ack, ACK, Some((2, 0)), b"a");
    assert_eq!((a.ts_recent, a.receive.next()), (2, next.wrapping_add(2)));
    read_eq(&mut a, b"ab");
    timestamp_input(&mut a, 3_000, next.wrapping_add(2), ack, ACK, Some((1, 0)), b"c");
    assert_eq!((a.receive.next(), a.read(&mut [0; 2])), (next.wrapping_add(2), Err(Error::WouldBlock)));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-4.3
//= type=test
//= reason=Equality at both TS.Recent and Last.ACK.sent refreshes timestamp age; later sequence cannot replace echo, older TS fails PAWS, serial wrap accepts zero.
//# SEG.TSval >= TS.Recent and SEG.SEQ <= Last.ACK.sent
//#
//# then SEG.TSval is copied to TS.Recent; otherwise, it is ignored.
fn timestamps_echo_predicates_are_inclusive() {
    let (mut a, _) = pair(ConnectionConfig { timestamps: true, ..sack_config(128) }, 100);
    let (next, ack) = (a.receive.next(), a.snd_una);
    (a.ts_recent, a.ts_latest) = (u32::MAX, u32::MAX);
    timestamp_input(&mut a, 1_000, next, ack, ACK, Some((u32::MAX, 0)), b"");
    assert_eq!(a.ts_recent_at, 1_000);
    timestamp_input(&mut a, 2_000, next.wrapping_add(1), ack, ACK, Some((0, 0)), b"b");
    assert_eq!(a.ts_recent, u32::MAX);
    timestamp_input(&mut a, 3_000, next, ack, ACK, Some((0, 0)), b"a");
    assert_eq!((a.ts_recent, seg_a(&packet(&mut a, 3_000)).options.timestamps), (0, Some((3, 0))));
    timestamp_input(&mut a, 4_000, next.wrapping_add(2), ack, ACK, Some((u32::MAX, 0)), b"stale");
    assert_eq!((a.ts_recent_at, a.receive.next()), (3_000, next.wrapping_add(2)));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.2
//= type=test
//= reason=SYN and SYN-ACK explicitly encode Some(0) for small buffers, distinct from absent WS; both have unscaled effective windows.
//# MAY be zero (offering to scale, while applying a scale factor of 1 to
//# the receive window).
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.2
//= type=test
//= reason=Changed WS on established data and ACK cannot change negotiated shifts or effective subsequent windows, with zero/nonzero and absent negotiation.
//# A Window Scale option in a segment
//# without a SYN bit MUST be ignored.
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.1
//= type=test
//= reason=Established data/ACK WS does not renegotiate either direction or affect effective subsequent windows.
//# This option is sent only in a <SYN> segment (a
//# segment with the SYN bit on), hence the window scale is fixed in each
//# direction when a connection is opened.
fn window_scale_zero_offer_absence_and_non_syn_options() {
    for capacity in [64, 131072] {
        for offered in [false, true] {
            let cfg = config(capacity, 128);
            let mut a = Connection::active(tuple(), cfg.clone(), 100, 0).unwrap();
            let raw = packet(&mut a, 0);
            let syn = seg_a(&raw);
            let exponent = if capacity == 64 { 0 } else { 2 };
            assert_eq!(syn.options.window_scale, Some(exponent));
            let mut options = vec![2, 4, 0, 128];
            if offered { options.extend_from_slice(&[1, 3, 3, exponent]); }
            let mut bytes = [0; 64];
            let n = wire::encode(ip(tuple()), syn.header, &options, b"", &mut bytes).unwrap();
            let mut b = Connection::passive(reverse(tuple()), cfg, 900, 10, &seg_a(&bytes[..n])).unwrap();
            assert_eq!(seg_b(&deliver(&mut b, &mut a, 20)).options.window_scale, offered.then_some(exponent));
            deliver(&mut a, &mut b, 30);
            assert_eq!((a.scaling, b.scaling), (offered, offered));
            let (before, shift, next, ack) = ((a.scaling, a.local_scale, a.peer_scale), if offered { exponent } else { 0 }, a.receive.next(), a.snd_una);
            for (i, payload) in [b"x".as_slice(), b"".as_slice()].into_iter().enumerate() {
                let mut bytes = [0; 64];
                let n = wire::encode(ip(reverse(tuple())), hdr_b(next.wrapping_add(i as u32).0, ack.0, SYN | ACK, 7), &[1, 3, 3, 14], payload, &mut bytes).unwrap();
                bytes[13] = ACK;
                bytes[16..18].fill(0);
                let sum = wire::checksum(ip(reverse(tuple())), &bytes[..n]).unwrap();
                bytes[16..18].copy_from_slice(&sum.to_be_bytes());
                a.input(40 + i as u64, &seg_b(&bytes[..n])).unwrap();
                assert_eq!(((a.scaling, a.local_scale, a.peer_scale), a.snd_wnd), (before, 7u32 << shift));
            }
            inject(&mut a, 42, next.wrapping_add(1), ack, ACK, 9, b"");
            assert_eq!(a.snd_wnd, 9u32 << shift);
            a.immediate_ack();
            let expected = if offered { ((capacity - 1) >> shift).min(65535) as u16 } else { (capacity.min(65535) - 1) as u16 };
            let promised = a.advertised_edge;
            let _raw = packet(&mut a, 43); let seg = seg_a(&_raw);
            assert_eq!((seg.header.window, seg.options.window_scale), (expected, None));
            if !offered { assert_eq!(a.advertised_edge, promised); }
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.4
//= type=test
//= reason=Delayed byte beyond quantized latest edge but below prior committed ACK edge is accepted and delivered after batched hole fill across wrap; receive allocation stays bounded. Arbitrary 65-range fragmentation remains a separate TODO.
//# 1)  The receiver MUST honor, as in window, any segment that would
//# have been in window for any <ACK> sent by the receiver.
fn scaled_window_accepts_previously_promised_retracted_byte() {
    for iss in [100, u32::MAX - 4] {
        let (_, mut b) = pair(config(65536, 1460), iss);
        b.immediate_ack();
        packet(&mut b, 40);
        let (next, ack, promised) = (b.receive.next(), b.snd_una, b.advertised_edge);
        assert_eq!(promised.distance_from(next), 65536);
        inject(&mut b, 41, next, ack, ACK, 8192, b"a");
        b.immediate_ack();
        let _raw = packet(&mut b, 42); let seg = seg_b(&_raw);
        assert_eq!(seg.header.window, 32767);
        let encoded_edge = Seq(seg.header.acknowledgment).wrapping_add(u32::from(seg.header.window) << b.local_scale);
        assert_eq!((encoded_edge, b.advertised_edge), (promised.wrapping_add(u32::MAX), promised));
        inject(&mut b, 43, encoded_edge, ack, ACK, 8192, b"z");
        assert_eq!((b.receive_used, b.receive.next()), (2, next.wrapping_add(1)));
        inject(&mut b, 44, next.wrapping_add(1), ack, ACK, 8192, &[b'b'; 32767]);
        inject(&mut b, 44, next.wrapping_add(32768), ack, ACK, 8192, &[b'c'; 32767]);
        assert_eq!((b.receive.next(), b.receive_used, b.receive_window()), (promised, b.receive_capacity, 0));
        let mut out = vec![0; 65536];
        assert_eq!(b.read(&mut out), Ok(65536));
        assert!(out[0] == b'a' && out[1..32768].iter().all(|&v| v == b'b') && out[32768..65535].iter().all(|&v| v == b'c') && out[65535] == b'z');
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-4.1
//= type=test
//= reason=Matching echo on duplicate/SACK-only ACK leaves ordinary pending sample untouched; RACK samples local original send time independently of forged or matching TSecr, without advancing UNA.
//# RTTM Rule: A TSecr value received in a segment MAY be used to update
//# the averaged RTT measurement only if the segment advances
//# the left edge of the send window, i.e., SND.UNA is
//# increased.
fn timestamps_nonadvancing_echo_does_not_consume_ordinary_sample() {
    for rack in [false, true] {
        for echo in [2, u32::MAX] {
            let cfg = ConnectionConfig { timestamps: true, rack, initial_window: InitialWindow::Iw10, ..sack_config(128) };
            let (mut a, _) = pair(cfg, 100);
            a.rtt = RttEstimator::new(1_000_000);
            a.write(&[1; 256]).unwrap();
            packet(&mut a, 2_000);
            let second = Seq(seg_a(&packet(&mut a, 2_000)).header.sequence);
            let (end, pending, una, next) = (a.snd_nxt, a.sample, a.snd_una, a.receive.next());
            timestamp_input(&mut a, 2_500, next, una, ACK, Some((2, echo)), b"");
            assert_eq!((a.sample, a.rtt.srtt()), (pending, None));
            let mut options = vec![1, 1, 8, 10, 0, 0, 0, 3];
            options.extend_from_slice(&echo.to_be_bytes());
            options.extend_from_slice(&[1, 1, 5, 10]);
            options.extend_from_slice(&second.0.to_be_bytes());
            options.extend_from_slice(&end.0.to_be_bytes());
            raw_in(&mut a, 3_000, hdr_b(next.0, una.0, ACK, 8192), &options, b"");
            assert_eq!((a.snd_una, a.sample, a.rtt.srtt(), a.rack.ack_sample), (una, pending, rack.then_some(1_000), Some(1_000)));
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-4.2
//= type=test
//= reason=Dense SACK and cumulative ACKs share one update per causal round; four bulk flights assert exact RFC6298 estimator history and actual update counts.
//# to update the RTT estimator, an implementation SHOULD try to adhere
//# to the spirit of the history specified in [RFC6298].
fn timestamps_bulk_flight_history_and_mixed_rack_samples() {
    for rack in [false, true] {
        let cfg = ConnectionConfig { timestamps: true, rack, initial_window: InitialWindow::Iw10, ..sack_config(128) };
        let (mut a, _) = pair(cfg, 100);
        a.rtt = RttEstimator::new(1_000_000);
        let mut expected = RttEstimator::new(1_000_000);
        for round in 0..4u64 {
            let (sent, latency) = (2_000_000 + round * 2_000_000, if round < 2 { 100_000 } else { 200_000 });
            a.write(&[1; 8 * 116]).unwrap();
            let ends: Vec<_> = (0..8).map(|_| {
                let _raw = packet(&mut a, sent); let seg = seg_a(&_raw);
                assert_eq!(seg.payload.len(), 116);
                Seq(seg.header.sequence).wrapping_add(116)
            }).collect();
            let (pending, next, una) = (a.sample, a.receive.next(), a.snd_una);
            if rack {
                expected.sample(latency);
                for end in &ends {
                    let mut options = vec![1, 1, 8, 10];
                    options.extend_from_slice(&((sent / 1000) as u32).to_be_bytes());
                    options.extend_from_slice(&u32::MAX.to_be_bytes());
                    options.extend_from_slice(&[1, 1, 5, 10]);
                    options.extend_from_slice(&ends[0].wrapping_add(0u32.wrapping_sub(116)).0.to_be_bytes());
                    options.extend_from_slice(&end.0.to_be_bytes());
                    raw_in(&mut a, sent + latency, hdr_b(next.0, una.0, ACK, 8192), &options, b"");
                    assert_eq!((a.rtt.srtt(), a.rtt.variance(), a.rtt.rto(), a.sample), (expected.srtt(), expected.variance(), expected.rto(), pending));
                }
            }
            for (i, end) in ends.into_iter().enumerate() {
                let tick = (sent / 1000) as u32;
                timestamp_input(&mut a, sent + latency + 1000 + i as u64, next, end, ACK, Some((tick, tick)), b"");
                if i == 0 && !rack { expected.sample(latency + 1000); }
                assert_eq!((a.sample, a.rtt.srtt(), a.rtt.variance(), a.rtt.rto()), (None, expected.srtt(), expected.variance(), expected.rto()));
            }
            assert_eq!(a.send.len(), 0);
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6298#section-3
//= type=test
//= reason=Continuous eight/64-packet sliding flights, immediate/delayed/stretched ACKs and repeated millisecond TSvals assert eight actual estimator updates in eight causal RTTs, with and without timestamps/RACK. All-invalid echo streams assert exact local SRTT/RTTVAR/RTO for three different forgeries, independent of TSecr.
//# A TCP implementation MUST take at least one RTT measurement per RTT (unless that is
//# not possible per Karn's algorithm).
//= https://www.rfc-editor.org/rfc/rfc6298#section-3
//= type=test
//= reason=64-packet windows intentionally use one update per causal RTT, retaining fixed-weight history instead of suggested per-ACK sampling; increasing rate requires adjusted weights.
//# However, when using the timestamp option, each ACK can be used as an RTT sample. RFC
//# 1323 [JBB92] suggests that TCP connections utilizing large congestion windows should
//# take many RTT samples per window of data to avoid aliasing effects in the estimated
//# RTT.
fn rtt_cadence_continuous_delayed_stretched_and_same_tick() {
    for width in [8usize, 64] {
        for timestamps in [false, true] {
            for &forge in if timestamps { &[0u32, 1, 0x8000_0000, 0x4000_0000][..] } else { &[0][..] } {
                for rack in [false, true] {
                    for batch in [1usize, 2, 8] {
                        for step in [100u64, 1_000, 10_000] {
                            let cfg = ConnectionConfig { timestamps, rack, nagle: false, initial_window: InitialWindow::Iw10, ..sack_config(128) };
                            let (mut a, _) = pair(cfg, u32::MAX - 100);
                            a.timestamp_offset = u32::MAX - 2000;
                            a.rtt = RttEstimator::new(1_000_000);
                            let (mut expected, mut expected_local) = (RttEstimator::new(1_000_000), RttEstimator::new(1_000_000));
                            a.rtt_sample_after = 0;
                            let mut flight = alloc::collections::VecDeque::new();
                            let send_one = |a: &mut Connection, sent| {
                                a.write(b"x").unwrap();
                                let _raw = packet(a, sent); let seg = seg_a(&_raw);
                                assert_eq!(seg.payload, b"x");
                                (Seq(seg.header.sequence).wrapping_add(1), sent, seg.options.timestamps.map(|ts| ts.0))
                            };
                            for i in 0..width { flight.push_back(send_one(&mut a, 2_000_000 + i as u64 * step)); }
                            for group in 0..width * 8 / batch {
                                let delivered: Vec<_> = (0..batch).map(|_| flight.pop_front().unwrap()).collect();
                                let &(ack, sent, echo) = delivered.last().unwrap();
                                let (now, next) = (sent + width as u64 * step, a.receive.next());
                                if timestamps {
                                    if forge != 0 {
                                        assert!(a.sample.is_none_or(|(end, s)| !ack.at_or_after(end) || echo.unwrap().wrapping_add(forge) != a.timestamp_value(s)));
                                    }
                                    timestamp_input(&mut a, now, next, ack, ACK, Some((now as u32 / 1000, echo.unwrap().wrapping_add(forge))), b"");
                                } else {
                                    inject(&mut a, now, next, ack, ACK, 8192, b"");
                                }
                                if group * batch % width == 0 {
                                    let (_, first_sent, first_echo) = delivered[0];
                                    let rttm = !timestamps || (forge == 0 && first_echo == echo);
                                    expected.sample(now - if rttm { first_sent } else { sent });
                                    if forge != 0 { expected_local.sample(width as u64 * step); }
                                }
                                assert_eq!((a.rtt.srtt(), a.rtt.variance(), a.rtt.rto()), (expected.srtt(), expected.variance(), expected.rto()), "TS={timestamps} RACK={rack} batch={batch} step={step}");
                                if forge != 0 {
                                    assert_eq!((a.rtt.srtt(), a.rtt.variance(), a.rtt.rto()), (expected_local.srtt(), expected_local.variance(), expected_local.rto()), "forge={forge} RACK={rack} width={width} batch={batch} step={step}");
                                }
                                for i in 0..delivered.len() { flight.push_back(send_one(&mut a, now + i as u64 * step)); }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn rtt_cadence_invalid_echo_ledger_fallback_and_karn_counts() {
    for rack in [false, true] {
        let cfg = ConnectionConfig { timestamps: true, rack, nagle: false, initial_window: InitialWindow::Iw10, ..sack_config(128) };
        let (mut a, _) = pair(cfg.clone(), u32::MAX - 100);
        a.timestamp_offset = u32::MAX - 2000;
        a.rtt = RttEstimator::new(1_000_000);
        a.rtt_sample_after = 0;
        a.write(&[1; 232]).unwrap();
        packet(&mut a, 2_000_000);
        let first = a.snd_nxt;
        packet(&mut a, 2_000_000);
        let (end, next, echo) = (a.snd_nxt, a.receive.next(), a.timestamp_value(2_000_000));
        timestamp_input(&mut a, 2_100_000, next, first, ACK, Some((3000, echo.wrapping_sub(1))), b"");
        assert_eq!((a.rtt.srtt(), a.rtt.variance(), a.rtt.rto(), a.sample), (Some(100_000), 50_000, 1_000_000, None));
        timestamp_input(&mut a, 2_100_000, next, end, ACK, Some((3000, echo)), b"");
        assert_eq!((a.rtt.srtt(), a.rtt.variance(), a.rtt.rto()), (Some(100_000), 50_000, 1_000_000));

        let (mut a, _) = pair(cfg, 100);
        a.rtt = RttEstimator::new(1_000_000);
        a.rtt_sample_after = 0;
        a.write(b"lost").unwrap();
        packet(&mut a, 2_000_000);
        a.timeout(3_000_000).unwrap();
        packet(&mut a, 3_000_000);
        let (end, next, echo) = (a.snd_nxt, a.receive.next(), a.timestamp_value(3_000_000));
        timestamp_input(&mut a, 3_100_000, next, end, ACK, Some((4000, echo)), b"");
        assert_eq!((a.rtt.srtt(), a.rtt.variance()), (Some(100_000), 50_000));
        a.write(b"fresh").unwrap();
        packet(&mut a, 3_100_000);
        let (end, echo) = (a.snd_nxt, a.timestamp_value(3_100_000));
        timestamp_input(&mut a, 3_200_000, next, end, ACK, Some((4000, echo)), b"");
        assert_eq!((a.rtt.srtt(), a.rtt.variance()), (Some(100_000), 37_500));
    }
}

fn timestamp_input(
    c: &mut Connection,
    now: u64,
    sequence: Seq,
    acknowledgment: Seq,
    flags: u8,
    ts: Option<(u32, u32)>,
    payload: &[u8],
) {
    let mut options = [1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0];
    if let Some((value, echo)) = ts {
        options[4..8].copy_from_slice(&value.to_be_bytes());
        options[8..].copy_from_slice(&echo.to_be_bytes());
    }
    let mut bytes = vec![0; 32 + payload.len()];
    let ip = ip(reverse(c.tuple));
    let n = wire::encode(
        ip,
        Header {
            source_port: c.tuple.remote.port(),
            destination_port: c.tuple.local.port(),
            sequence: sequence.0,
            acknowledgment: acknowledgment.0,
            flags,
            window: 1024,
            urgent_pointer: 0,
        },
        if ts.is_some() { &options } else { &[] },
        payload,
        &mut bytes,
    )
    .unwrap();
    c.input(now, &wire::parse(ip, &bytes[..n]).unwrap())
        .unwrap();
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
//= type=test
//= reason=Timestamp negotiation is config/peer-SYN gated; SYN TSecr=0, ACK replies echo ts_recent, bool timestamps retains negotiated state.
//# If
//# the ACK bit is not set in the outgoing TCP header, the sender of that
//# segment SHOULD set the TSecr field to zero.
//= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
//= type=test
//= reason=Timestamp negotiation is config/peer-SYN gated; SYN TSecr=0, ACK replies echo ts_recent, bool timestamps retains negotiated state.
//# When the ACK bit is set
//# in an outgoing segment, the sender MUST echo a recently received
//# TSval sent by the remote TCP in the TSval field of a Timestamps
//# option.
//= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
//= type=test
//= reason=Timestamp negotiation is config/peer-SYN gated; SYN TSecr=0, ACK replies echo ts_recent, bool timestamps retains negotiated state.
//# A TCP MAY send the TSopt in an initial <SYN> segment (i.e., segment
//# containing a SYN bit and no ACK bit), and MAY send a TSopt in
//# <SYN,ACK> only if it received a TSopt in the initial <SYN> segment
//# for the connection.
//= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
//= type=test
//= reason=Negotiated non-RST output always allocates TS; timestamp-enabled path budget minimum 40 preserves SYN options, ordinary data/ACK/FIN/probe/keepalive and user-abort RST retain TS. Reactive reset limits audited separately in section 5.2.
//# Once TSopt has been successfully negotiated, that is both <SYN> and
//# <SYN,ACK> contain TSopt, the TSopt MUST be sent in every non-<RST>
//# segment for the duration of the connection, and SHOULD be sent in an
//# <RST> segment (see Section 5.2 for details).
//= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
//= type=test
//= reason=Timestamp negotiation is config/peer-SYN gated; SYN TSecr=0, ACK replies echo ts_recent, bool timestamps retains negotiated state.
//# The TCP SHOULD remember
//# this state by setting a flag, referred to as Snd.TS.OK, to one.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.2
//= type=test
//= reason=learn_syn copies offered TSval into TS.Recent and ts_latest on both active/passive negotiation.
//# TSval timestamps sent on <SYN> and <SYN,ACK> segments are used to
//# initialize PAWS.
fn timestamps_negotiate_fallback_and_atomic_output() {
    for active_ts in [false, true] {
        for passive_ts in [false, true] {
            let (mut ac, mut bc) = (config(1024, 128), config(1024, 128));
            (ac.timestamps, bc.timestamps) = (active_ts, passive_ts);
            let mut a = Connection::active(tuple(), ac, 10, 1_000).unwrap();
            let syn_bytes = packet(&mut a, 2_000);
            let syn = seg_a(&syn_bytes);
            assert_eq!(syn.options.timestamps, active_ts.then_some((2, 0)));
            let mut b = Connection::passive(reverse(tuple()), bc, 20, 3_000, &syn).unwrap();
            let old = (b.now, b.snd_nxt, b.last_ack_sent, b.ts_recent, b.sample, b.next_deadline());
            small_tx(&mut b, 4_000, 23);
            assert_eq!((b.now, b.snd_nxt, b.last_ack_sent, b.ts_recent, b.sample, b.next_deadline()), old);
            assert_eq!(seg_b(&deliver(&mut b, &mut a, 4_000)).options.timestamps, (active_ts && passive_ts).then_some((4, 2)));
            assert_eq!(seg_a(&deliver(&mut a, &mut b, 5_000)).options.timestamps, (active_ts && passive_ts).then_some((5, 4)));
            assert_eq!((b.state, a.timestamps, b.timestamps), (State::Established, active_ts && passive_ts, active_ts && passive_ts));
            b.write(b"hello").unwrap();
            assert_eq!(seg_b(&deliver(&mut b, &mut a, 6_000)).options.timestamps.is_some(), a.timestamps);
        }
    }
    let mut cfg = config(1024, 128);
    (cfg.timestamps, cfg.send_ip_payload_limit) = (true, 39);
    assert!(matches!(Connection::active(tuple(), cfg, 0, 0), Err(Error::InvalidArgument)));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
//= type=test
//= reason=Cross-reference to section 4.3: earliest delayed echo, OOO retained echo and hole-fill replacement use TS.Recent/Last.ACK.sent algorithm.
//# The exact rules on which TSval MUST be echoed are given in
//# Section 4.3.
//= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
//= type=test
//= reason=Negotiated missing-TS data/ACK silently drops without abort; RST exempt. Only synchronized non-handshake SYN is challenged and dropped under selected RFC5961 MUST, never accepted or used to update TS/ACK/payload/metadata. Handshake paths retain TS checks. Narrow justified departure from silent SHOULD, not a blanket waiver.
//# non-<RST> segment is received without a TSopt, a TCP SHOULD silently
//# drop the segment.
//= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
//= type=test
//= reason=Negotiated missing-TS data/ACK silently drops without abort; RST exempt. Only synchronized non-handshake SYN is challenged and dropped under selected RFC5961 MUST, never accepted or used to update TS/ACK/payload/metadata. Handshake paths retain TS checks. Narrow justified departure from silent SHOULD, not a blanket waiver.
//# A TCP MUST NOT abort a TCP connection because any
//# segment lacks an expected TSopt.
//= https://www.rfc-editor.org/rfc/rfc7323#section-4.3
//= type=test
//= reason=TS.Recent updates only for sequence<=Last.ACK.sent and nondecreasing/expired TSval. Existing test asserts delayed earliest echo, unchanged echo across OOO hole, and replacement/frontier advance on hole fill.
//# Thus,
//# when delayed ACKs are in use, the receiver SHOULD reply with the
//# TSval field from the earliest unacknowledged segment.
//= https://www.rfc-editor.org/rfc/rfc7323#section-4.3
//= type=test
//= reason=TS.Recent updates only for sequence<=Last.ACK.sent and nondecreasing/expired TSval. Existing test asserts delayed earliest echo, unchanged echo across OOO hole, and replacement/frontier advance on hole fill.
//# An <ACK> for an out-of-order segment
//# SHOULD, therefore, contain the timestamp from the most recent
//# segment that advanced RCV.NXT.
//= https://www.rfc-editor.org/rfc/rfc7323#section-4.3
//= type=test
//= reason=TS.Recent updates only for sequence<=Last.ACK.sent and nondecreasing/expired TSval. Existing test asserts delayed earliest echo, unchanged echo across OOO hole, and replacement/frontier advance on hole fill.
//# Thus, the timestamp from the
//# latest segment (which filled the hole) MUST be echoed.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.2
//= type=test
//= reason=Valid TS.Recent uses modular serial nondecrease; expiry explicitly invalidates old baseline at 2147s; same SYN initializes it.
//# The choice of incoming timestamps to be saved for this comparison
//# MUST guarantee a value that is monotonically non-decreasing.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.2
//= type=test
//= reason=RST bypasses PAWS and terminates/challenges before TS.Recent/ts_latest updates; no timestamp or stale timestamp cannot veto sequence-valid RST.
//# When an <RST> segment is
//# received, it MUST NOT be subjected to the PAWS check by verifying an
//# acceptable value in SEG.TSval, and information from the Timestamps
//# option MUST NOT be used to update connection state information.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
//= type=test
//= reason=Negotiated PAWS/missing TS gate precedes receive-window, RST-exempt, ACK and metadata processing. R1 drop schedules ACK; regular R2/R4/R5 follows for accepted TS.
//# If the PAWS algorithm is used, the following processing MUST be
//# performed on all incoming segments for a synchronized connection.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
//= type=test
//= reason=Negotiated PAWS/missing TS gate precedes receive-window, RST-exempt, ACK and metadata processing. R1 drop schedules ACK; regular R2/R4/R5 follows for accepted TS.
//# Also, PAWS processing MUST take precedence over the regular TCP
//# acceptability check (Section 3.3 in [RFC0793]), which is performed
//# after verification of the received Timestamps option:
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
//= type=test
//= reason=Older timestamp data queued before a newer hole filler is delivered/read without a second PAWS check; a fresh raw arrival with the same old TS is rejected after the baseline advances.
//# It is important to note that the timestamp MUST be checked only when
//# a segment first arrives at the receiver, regardless of whether it is
//# in sequence or it must be queued for later delivery.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.5
//= type=test
//= reason=Stores ts_recent_at on eligible TS.Recent refresh, not pending ACKs; 2147s expiry boundary tests reject at -1us and accept at equality/+1us in both local modes.
//# To detect how long the connection has been idle, the TCP MAY update a
//# clock or timestamp value associated with the connection whenever
//# TS.Recent is updated, for example.
//= https://www.rfc-editor.org/rfc/rfc7323#section-4.3
//= type=test
//= reason=Negotiated ordinary ACK output echoes single retained TS.Recent; reactive RST overrides follow section 5.2.
//# (3)  When a TSopt is sent, its TSecr field is set to the current
//# TS.Recent value.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
//= type=test
//= reason=R1 stale negotiated non-RST schedules immediate ACK and returns without accepting data; missing TS is silent per section 3.2.
//# Send an acknowledgment in reply as specified in Section 3.9
//# of [RFC0793], page 69, and drop the segment.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.5
//= type=test
//= reason=Tracks last TS.Recent refresh and invalidates at 2147s, before the RFC 24-day maximum; peer clocks <=1MHz are supported independent of local ticks, with TCP validation and R3 refresh retained.
//# We therefore require that an implementation of PAWS include a
//# mechanism to "invalidate" the TS.Recent value when a connection is
//# idle for more than 24 days.
//= https://www.rfc-editor.org/rfc/rfc7323#section-4.3
//= type=test
//= reason=Retains one pending echo value and last successfully committed ACK; separate ts_latest is TIME-WAIT freshness bookkeeping, not extra unprocessed echo queue.
//# TS.Recent holds a timestamp to be echoed in TSecr whenever a
//# segment is sent, and Last.ACK.sent holds the ACK field from the
//# last segment sent.  Last.ACK.sent will equal RCV.NXT except when
//# <ACK>s have been delayed.
//= https://www.rfc-editor.org/rfc/rfc7323#section-4.3
//= type=test
//= reason=Synchronized valid baseline uses serial timestamp comparison and last ACK sequence gate; expired baseline handled by section5.5 exception to stale test.
//# SEG.TSval >= TS.Recent and SEG.SEQ <= Last.ACK.sent
//#
//# then SEG.TSval is copied to TS.Recent; otherwise, it is ignored.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.2
//= type=test
//= reason=TS values use same modular serial comparisons as sequence values. Wrap accepted, older values rejected; ambiguous half-space accepted only after baseline expiry.
//# s < t  if 0 < (t - s) < 2^31,
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
//= type=test
//= reason=Shared negotiated PAWS gate precedes window and ACK metadata acceptance, with explicit RST and expired-baseline exemptions.
//# R1)  If there is a Timestamps option in the arriving segment,
//# SEG.TSval < TS.Recent, TS.Recent is valid (see later
//# discussion), and if the RST bit is not set, then treat the
//# arriving segment as not acceptable:
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
//= type=test
//= reason=Accepted synchronized non-RST traffic uses serial nondecrease and last successful ACK gate; expired baseline is separate section5.5 path.
//# R3)  If an arriving segment satisfies SEG.TSval >= TS.Recent and
//# SEG.SEQ <= Last.ACK.sent (see Section 4.3), then record its
//# timestamp in TS.Recent.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
//= type=test
//= reason=PAWS-valid in-sequence text advances receive frontier; later gap fill advances through queued data. Negotiated TS assertion covers this path.
//# R4)  If an arriving segment is in sequence (i.e., at the left window
//# edge), then accept it normally.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
//= type=test
//= reason=Timestamp-validated in-window out-of-sequence data is queued as frames in the out-of-order map, without a range-count admission gate; only the receive memory rules bound it (collapse, prune, PROTO_MEM drop, as Linux). Alternating-window and timestamp fragmentation tests cover more than 64 intervals, gap filling, retained delivery and wrap.
//# R5)  Otherwise, treat the segment as a normal in-window,
//# out-of-sequence TCP segment (e.g., queue it for later delivery
//# to the user).
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.5
//= type=test
//= reason=2147s expired baseline does not reject older/half-space value; sequence/ACK validation still gates R3 refresh and receive frontier advance.
//# If
//# TS.Recent is found to be invalid, then the segment is accepted,
//# regardless of the failure of the timestamp check, and rule R3 updates
//# TS.Recent with the TSval from the new segment.
fn timestamps_paws_echo_order_wrap_idle_and_rst_exemption() {
    for granularity in [TimestampGranularity::Milliseconds, TimestampGranularity::Microseconds] {
        let mut cfg = config(1024, 128);
        (cfg.timestamps, cfg.timestamp_granularity) = (true, granularity);
        let (mut a, _) = pair(cfg.clone(), 10);
        (a.ts_recent, a.ts_latest) = (u32::MAX - 2, u32::MAX - 2);
        let (next, ack) = (a.receive.next(), a.snd_nxt);
        timestamp_input(&mut a, 1_000, next, ack, ACK, None, b"missing");
        assert_eq!((a.receive.next(), a.ack_pending), (next, false));
        timestamp_input(&mut a, 2_000, next, ack, ACK, Some((u32::MAX - 3, 0)), b"stale");
        assert_eq!((a.receive.next(), a.ack_pending), (next, true));
        packet(&mut a, 2_000);
        timestamp_input(&mut a, 3_000, next, ack, ACK, Some((u32::MAX - 1, 0)), b"a");
        timestamp_input(&mut a, 4_000, next.wrapping_add(1), ack, ACK, Some((1, 0)), b"b");
        assert_eq!(a.ts_recent, u32::MAX - 1);
        a.immediate_ack();
        assert_eq!((seg_a(&packet(&mut a, 4_000)).options.timestamps, a.last_ack_sent), (Some((granularity.tick(4_000) as u32, u32::MAX - 1)), next.wrapping_add(2)));
        timestamp_input(&mut a, 5_000, next.wrapping_add(3), ack, ACK, Some((4, 0)), b"d");
        assert_eq!(a.ts_recent, u32::MAX - 1);
        packet(&mut a, 5_000);
        timestamp_input(&mut a, 6_000, next.wrapping_add(2), ack, ACK, Some((3, 0)), b"c");
        assert_eq!((a.ts_recent, a.receive.next()), (3, next.wrapping_add(4)));
        packet(&mut a, 6_000);
        timestamp_input(&mut a, 6_000 + PAWS_RECENT_EXPIRY_US - 1, next.wrapping_add(4), ack, ACK, Some((2, 0)), b"stale");
        assert_eq!((a.receive.next(), a.ts_recent), (next.wrapping_add(4), 3));
        let idle = 6_000 + PAWS_RECENT_EXPIRY_US;
        timestamp_input(&mut a, idle, next.wrapping_add(4), ack, ACK, Some((0x8000_0003, 0)), b"e");
        assert_eq!((a.ts_recent, a.receive.next()), (0x8000_0003, next.wrapping_add(5)));
        let recent = a.ts_recent;
        timestamp_input(&mut a, idle + 1, next.wrapping_add(5), ack, RST, Some((0, 0)), b"");
        assert_eq!((a.state, a.ts_recent), (State::Closed, recent));
        let (mut a, _) = pair(cfg, 10);
        let (next, ack) = (a.receive.next(), a.snd_nxt);
        timestamp_input(&mut a, 40, next, ack, RST, None, b"");
        assert_eq!(a.state, State::Closed);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6298#section-3
//= type=test
//= reason=After an RTO the ACK of the retransmission is timed by its TSecr alone: matching, older and wrapped echoes sample now less the echoed tick; a zero echo is unset.
//# The only case when TCP can safely take RTT samples from retransmitted segments
//# is when the TCP timestamp option [JBB92] is employed, since the timestamp option
//# removes the ambiguity regarding which instance of the data segment triggered the
//# acknowledgment.
//= https://www.rfc-editor.org/rfc/rfc7323#section-4.1
//= type=test
//= reason=Matching TSecr on duplicate and SACK-only ACK cannot consume/update the ordinary pending RTTM sample or advance UNA. Under negotiated TS, original-transmission RACK samples now-minus-local-send-time independently of matching/forged TSecr; only RACK-enabled connections feed that separate sample into RTO.
//# RTTM Rule: A TSecr value received in a segment MAY be used to update
//# the averaged RTT measurement only if the segment advances
//# the left edge of the send window, i.e., SND.UNA is
//# increased.
//= https://www.rfc-editor.org/rfc/rfc7323#section-4.2
//= type=test
//= reason=Ordinary RTTM and local-clock RACK delivery share a causal-round gate: next eligible original must be sent at or after the prior sampling ACK. Continuous sliding, delayed/stretched and same-tick flights count actual updates; dense SACK and mixed cumulative delivery retain exact RFC6298 history. Conservative one-per-RTT sampling avoids fixed-weight history truncation; Appendix G and many-per-window sampling are suggestions, not mandatory formulas.
//# to update the RTT estimator, an implementation SHOULD try to adhere
//# to the spirit of the history specified in [RFC6298].
fn timestamps_rtt_validated_echo_and_karn() {
    let mut cfg = config(1024, 128);
    (cfg.timestamps, cfg.nagle) = (true, false);
    for echo in [2000, 1999, 0, u32::MAX, 200_000] {
        let (mut a, _) = pair(cfg.clone(), 10);
        a.rtt = RttEstimator::new(1_000_000);
        a.write(b"sample").unwrap();
        packet(&mut a, 2_000_000);
        assert!(a.sample.is_some());
        let (next, ack) = (a.receive.next(), a.snd_nxt);
        timestamp_input(&mut a, 2_600_000, next, ack, ACK, Some((5, echo)), b"");
        assert_eq!((a.rtt.srtt(), a.rtt.variance(), a.rtt.rto(), a.sample), (Some(600_000), 300_000, 1_800_000, None));
    }
    for (echo, rtt) in [(3000, Some(600_000)), (2000, Some(1_600_000)), (0, None), (u32::MAX, None)] {
        let (mut a, _) = pair(cfg.clone(), 10);
        a.rtt = RttEstimator::new(1_000_000);
        a.rtt_sample_after = 0;
        a.write(b"lost").unwrap();
        packet(&mut a, 2_000_000);
        a.timeout(3_000_000).unwrap();
        assert_eq!((seg_a(&packet(&mut a, 3_000_000)).options.timestamps.unwrap().0, a.sample), (3000, None));
        let (rto, next, ack) = (a.rtt.rto(), a.receive.next(), a.snd_nxt);
        timestamp_input(&mut a, 3_600_000, next, ack, ACK, Some((6, echo)), b"");
        assert_eq!((a.rtt.srtt(), a.rtt.rto()), (rtt, rtt.map_or(rto, |r| 3 * r)));
    }
}

#[test]
fn rto_collapses_on_tsecr_of_acked_retransmission() {
    for timestamps in [false, true] {
        let mut cfg = config(1024, 128);
        (cfg.timestamps, cfg.nagle) = (timestamps, false);
        let (mut a, _) = pair(cfg, 10);
        a.rtt = RttEstimator::new(1_000_000);
        a.write(b"first").unwrap();
        packet(&mut a, 1_000_000);
        let (next, ack, echo) = (a.receive.next(), a.snd_nxt, a.timestamp_value(1_000_000));
        timestamp_input(&mut a, 1_100_000, next, ack, ACK, timestamps.then_some((5, echo)), b"");
        assert_eq!(a.rtt.srtt(), Some(100_000));
        let rto = a.rtt.rto();
        a.write(b"lost").unwrap();
        packet(&mut a, 2_000_000);
        a.timeout(2_000_000 + rto).unwrap();
        packet(&mut a, 2_000_000 + rto);
        let sent = 2_000_000 + 3 * rto;
        a.timeout(sent).unwrap();
        packet(&mut a, sent);
        assert_eq!(a.rtt.rto(), 4 * rto);
        let (ack, echo) = (a.snd_nxt, a.timestamp_value(sent));
        timestamp_input(&mut a, sent + 100_000, next, ack, ACK, timestamps.then_some((6, echo)), b"");
        assert_eq!(a.snd_una, ack);
        if timestamps {
            let mut expected = RttEstimator::new(1_000_000);
            expected.sample(100_000);
            expected.sample(100_000);
            assert!(a.rtt.rto() == expected.rto() && a.rtt.rto() < 4 * rto);
        } else {
            assert_eq!(a.rtt.rto(), 4 * rto);
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
//= type=test
//= reason=Negotiated TS survives ordinary data/FIN/keepalive and clock wrap under minimum path budget; assertions include output rollback.
//# Once TSopt has been successfully negotiated, that is both <SYN> and
//# <SYN,ACK> contain TSopt, the TSopt MUST be sent in every non-<RST>
//# segment for the duration of the connection, and SHOULD be sent in an
//# <RST> segment (see Section 5.2 for details).
//= https://www.rfc-editor.org/rfc/rfc7323#section-4.1
//= type=test
//= reason=Native and tun_echo time is the characterized CLOCK_BOOTTIME provider, which rejects decreasing samples and measures suspend; other embedders owe physically monotonic, consistent-rate time with sufficient precision for protocol timing; violation leaves timing guarantees unspecified, never Rust UB or memory-safety violations. CallerTimebase accepts microsecond/nanosecond units and MSL <=255s, independently of wire ms/us periods. Nondecreasing input, endpoint timestamp half-range gaps and resource bounds are checked; physical rate/drift/precision and actual network MSL cannot be established here. Peer PAWS expires independently at2147s. Fixed wire cadence and opt-in microsecond frequency remain scoped policy exceptions, not literal conformance.
//# Values of this
//# clock MUST be at least approximately proportional to real time, in
//# order to measure actual RTT.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.4
//= type=test
//= reason=Native and tun_echo time is the characterized CLOCK_BOOTTIME provider, which rejects decreasing samples and measures suspend; other embedders owe physically monotonic, consistent-rate time with sufficient precision for protocol timing; violation leaves timing guarantees unspecified, never Rust UB or memory-safety violations. CallerTimebase accepts microsecond/nanosecond units and MSL <=255s, independently of wire ms/us periods. Nondecreasing input, endpoint timestamp half-range gaps and resource bounds are checked; physical rate/drift/precision and actual network MSL cannot be established here. Peer PAWS expires independently at2147s. Fixed wire cadence and opt-in microsecond frequency remain scoped policy exceptions, not literal conformance.
//# The recycling time of the timestamp clock MUST be greater than
//# MSL seconds.
//= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
//= type=test
//= reason=Wire TS fields u32 network-order; TSval uses selected local ticks (default milliseconds) modulo 32 bits. Physical rate guarantees separately TODO.
//# The Timestamps option carries two four-byte timestamp fields.  The
//# TSval field contains the current value of the timestamp clock of the
//# TCP sending the option.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.4
//= type=test
//= reason=Approved timestamp frequency policy exception: default1ms is within the quoted chosen1ms..1s range; explicit opt-in1us is outside it, like Linux tcp_usec_ts at pinned22430ae5d90ab288b0ee2ad99ae941f4a666b694 include/net/tcp.h. No literal range compliance is claimed for microseconds. Independent2147s peer PAWS expiry remains; native monotonicity comes from the characterized CLOCK_BOOTTIME provider; physical rate/precision and actual network MSL are not measured or declared resolution gates, and other embedders' clocks remain caller obligations.
//# Based upon these considerations, we choose a timestamp clock
//# frequency in the range 1 ms to 1 sec per tick.
fn timestamps_ip_budget_data_fin_keepalive_and_clock_wrap() {
    for v6 in [false, true] {
        let mut cfg = config(1024, 128);
        (cfg.timestamps, cfg.send_ip_payload_limit, cfg.nagle) = (true, 40, false);
        cfg.keepalive = Some(KeepaliveConfig { idle_us: 100_000, ..KeepaliveConfig::default() });
        let t = if v6 { Tuple { local: "[2001:db8::1]:1000".parse().unwrap(), remote: "[2001:db8::2]:2000".parse().unwrap() } } else { tuple() };
        let now = (u32::MAX as u64) * 1000;
        let mut a = Connection::active(t, cfg.clone(), 10, now).unwrap();
        let syn = packet(&mut a, now);
        assert_eq!(syn.len(), 40);
        let mut b = Connection::passive(reverse(t), cfg, 20, now, &wire::parse(ip(t), &syn).unwrap()).unwrap();
        deliver(&mut b, &mut a, now + 1_000);
        assert_eq!(wire::parse(ip(t), &deliver(&mut a, &mut b, now + 2_000)).unwrap().options.timestamps.unwrap().0, 1);
        a.write(b"12345678").unwrap();
        let before = (a.now, a.snd_nxt, a.last_ack_sent, a.sample);
        small_tx(&mut a, now + 3_000, 39);
        assert_eq!((a.now, a.snd_nxt, a.last_ack_sent, a.sample), before);
        assert_eq!(deliver(&mut a, &mut b, now + 3_000).len(), 40);
        b.immediate_ack();
        deliver(&mut b, &mut a, now + 4_000);
        a.timeout(now + 104_000).unwrap();
        assert_eq!(packet(&mut a, now + 104_000).len(), 32);
        a.shutdown().unwrap();
        let fin = packet(&mut a, now + 105_000);
        assert!(fin.len() == 32 && wire::parse(ip(t), &fin).unwrap().header.flags & FIN != 0);
    }
}

#[test]
fn time_wait_iss_projection_is_strict_serial_and_secret_candidate_dependent() {
    let (mut a, _) = pair(config(1024, 128), 10);
    for frontier in [0, 1, 0x7fff_ffff, 0x8000_0000, u32::MAX] {
        a.snd_nxt = Seq(frontier);
        for candidate in [0, 1, 12345, 0x7fff_ffff, 0x8000_0000, u32::MAX] {
            let iss = a.reuse_iss(candidate);
            assert!(Seq(iss).after(Seq(frontier)));
            if Seq(candidate).after(Seq(frontier)) {
                assert_eq!(iss, candidate);
            }
        }
    }
    a.snd_nxt = Seq(100_000);
    assert_ne!(a.reuse_iss(1), a.reuse_iss(2));
}
#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
//= type=test
//= reason=Negotiated TS probe and user-abort RST asserted; same-feature simultaneous opens retain negotiation.
//# Once TSopt has been successfully negotiated, that is both <SYN> and
//# <SYN,ACK> contain TSopt, the TSopt MUST be sent in every non-<RST>
//# segment for the duration of the connection, and SHOULD be sent in an
//# <RST> segment (see Section 5.2 for details).
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.2
//= type=test
//= reason=Local user abort on negotiated connection emits TS; not a reactive RST requiring TSval=0.
//# If an <RST> is being generated
//# because of a user abort, and Snd.TS.OK is set, then a Timestamps
//# option SHOULD be included in the <RST>.
fn timestamps_lower_mss_probe_garbage_keepalive_abort_and_simultaneous_open() {
    let mut cfg = config(1024, 128);
    (cfg.timestamps, cfg.nagle) = (true, false);
    let (mut a, _) = pair(cfg.clone(), 10);
    a.lower_mss(64).unwrap();
    assert_eq!(a.mss, 52);
    a.write(&[1; 100]).unwrap();
    assert_eq!(packet(&mut a, 1_000).len(), 84);
    (a.probe_pending, a.snd_wnd) = (true, 0);
    let probe = packet(&mut a, 2_000);
    assert!(probe.len() == 33 && seg_a(&probe).options.timestamps.is_some());
    let (mut a, _) = pair(cfg.clone(), 10);
    a.cold.keepalive = Some(KeepaliveConfig { send_garbage: true, ..KeepaliveConfig::default() });
    (a.has_keepalive, a.keepalive_pending) = (true, true);
    assert_eq!(packet(&mut a, 1_000).len(), 33);
    a.abort();
    let _raw = packet(&mut a, 2_000); let reset = seg_a(&_raw);
    assert!(reset.header.flags & RST != 0 && reset.options.timestamps.unwrap().0 == 2);

    let mut a = Connection::active(tuple(), cfg.clone(), 10, 0).unwrap();
    let mut b = Connection::active(reverse(tuple()), cfg, 20, 0).unwrap();
    let (a_syn, b_syn) = (packet(&mut a, 1_000), packet(&mut b, 1_000));
    a.input(2_000, &seg_b(&b_syn)).unwrap();
    b.input(2_000, &seg_a(&a_syn)).unwrap();
    let (a_sa, b_sa) = (packet(&mut a, 3_000), packet(&mut b, 3_000));
    a.input(4_000, &seg_b(&b_sa)).unwrap();
    b.input(4_000, &seg_a(&a_sa)).unwrap();
    assert_eq!((a.state, b.state, a.ts_recent, b.ts_recent), (State::Established, State::Established, 3, 3));
}
#[test]
fn time_wait_timestamp_freshness_uses_latest_not_echo_and_handles_wrap() {
    for granularity in [TimestampGranularity::Milliseconds, TimestampGranularity::Microseconds] {
        let (mut a, _) = pair(ConnectionConfig { timestamp_granularity: granularity, ..config(1024, 128) }, 10);
        a.time_wait();
        (a.timestamps, a.ts_recent, a.ts_latest) = (true, 1, 9);
        let mut syn = Segment {
            header: hdr_b(1, 0, SYN, 1024),
            options: wire::Options { timestamps: Some((8, 0)), ..wire::Options::default() },
            raw_options: &[],
            payload: &[],
        };
        assert!(!a.reuse_syn(40, &syn, true));
        a.ts_latest = u32::MAX;
        syn.options.timestamps = Some((0, 0));
        assert!(a.reuse_syn(40, &syn, true));
        syn.options.timestamps = Some((0x7fff_ffff, 0));
        assert!(!a.reuse_syn(40, &syn, true));
        a.timestamps = false;
        assert!(a.reuse_syn(40, &syn, true) && !a.reuse_syn(40, &syn, false) && !a.reuse_syn(240_000_030, &syn, true));
    }
}
#[test]
//= https://www.rfc-editor.org/rfc/rfc6429#section-1
//= type=test
//# As long as the receiving TCP continues to send acknowledgments in
//# response to the probe segments, the sending TCP MUST allow the
//# connection to stay open.
//= https://www.rfc-editor.org/rfc/rfc6429#section-2
//= type=test
//# Per [RFC1122], as long as the ACKs are being received for window probes,
//# a connection can continue to stay in the persist condition.
//= https://www.rfc-editor.org/rfc/rfc6429#section-4
//= type=test
//# As stated in [RFC1122], a TCP implementation MUST NOT close a connection
//# merely because it seems to be stuck in the ZWP or persist condition.
fn application_stall_bounds_responsive_persist_and_window_shrink() {
    for window in [0, 3] {
        for explicit in [false, true] {
            let (mut a, _) = pair(config(64, 8), 100);
            if explicit { a.set_application_timeout(Some(5_000_000)).unwrap(); }
            a.write(b"abcdefgh").unwrap();
            packet(&mut a, 40);
            let una = a.snd_una;
            ack_a(&mut a, 50, una, window);
            let deadline = 30 + 5_000_000;
            for now in [1_000_000, 2_000_000, 4_000_000, deadline - 1] {
                a.timeout(now).unwrap();
                a.transmit(now, &mut [0; 128]).unwrap();
                ack_a(&mut a, now, una, window);
                assert_eq!((a.user_deadline(), a.application_deadline(), a.state()), (None, explicit.then_some(deadline), State::Established));
            }
            a.timeout(deadline).unwrap();
            if explicit {
                assert_eq!((a.close_reason(), a.take_events().closed), (Some(CloseReason::TimedOut), Some(CloseReason::TimedOut)));
            } else {
                assert_eq!(a.state(), State::Established);
            }
        }
    }
}

#[test]
fn application_progress_requires_cumulative_ack_not_output_or_window_feedback() {
    let (mut a, _) = pair(config(64, 8), 100);
    assert_eq!(a.set_application_timeout(Some(0)), Err(Error::InvalidArgument));
    a.set_application_timeout(Some(1_000)).unwrap();
    a.write(b"abcdefgh").unwrap();
    assert_eq!(a.application_deadline(), Some(1_030));
    small_tx(&mut a, 100, 1);
    assert_eq!((a.application_deadline(), a.acknowledged), (Some(1_030), 0));
    packet(&mut a, 100);
    assert_eq!(a.application_deadline(), Some(1_030));
    let una = a.snd_una;
    ack_a(&mut a, 200, una.wrapping_add(4), 64);
    assert_eq!((a.acknowledged, a.application_deadline()), (4, Some(1_200)));
    ack_a(&mut a, 300, una.wrapping_add(4), 0);
    ack_a(&mut a, 400, una.wrapping_add(4), 64);
    assert_eq!(a.application_deadline(), Some(1_200));
    ack_a(&mut a, 500, una.wrapping_add(8), 64);
    assert_eq!((a.application_deadline(), a.acknowledged), (None, 8));
    a.timeout(2_000).unwrap();
    a.write(b"new").unwrap();
    assert_eq!(a.application_deadline(), Some(3_000));
    a.set_application_timeout(None).unwrap();
    assert_eq!((a.application_deadline(), a.user_deadline()), (None, Some(2_000 + a.user_timeout_us)));
}
#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.3
//= type=test
//= reason=Invalid SYN Window Scale is clamped to 14 and emits at most one invalid_window_scale event per connection; the existing coalesced bounded endpoint event queue carries the diagnostic. Values 15/255 and repeated negotiation are covered without unbounded logging.
//# If a
//# Window Scale option is received with a shift.cnt value larger than
//# 14, the TCP SHOULD log the error but MUST use 14 instead of the
//# specified value.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.4
//= type=test
//= reason=Successful TS-bearing sequence-space bytes (including retransmitted copies and SYN/FIN) are transactionally limited by configured nonzero timestamp_bytes_per_tick <2^31. Exhaustion returns TimestampBudgetExceeded with caller time and protocol state unchanged; next tick resets credit. Boundary/wrap/output rollback tests verify the gate. Physical clock truth remains separately external.
//# It MUST tick at least once for each 2^31 bytes sent.
fn timestamp_contract_offset_budget_and_scale_diagnostic() {
    for units in [0, 1_000, 1_000_001, u64::MAX] {
        let mut cfg = config(64, 8);
        cfg.timebase = CallerTimebase { units_per_second: units, ..CallerTimebase::default() };
        assert!(matches!(Connection::active(tuple(), cfg, 100, 0), Err(Error::InvalidArgument)));
    }
    let cfg = ConnectionConfig { timestamps: true, timestamp_bytes_per_tick: 8, ..config(64, 20) };
    let mut a = Connection::active(tuple(), cfg.clone(), 100, 0).unwrap();
    a.set_timestamp_offset(u32::MAX);
    let mut bytes = packet(&mut a, 1_000);
    let syn = seg_a(&bytes);
    assert_eq!(syn.options.timestamps, Some((0, 0)));
    let scale_byte = 20 + syn.raw_options.windows(3).position(|w| w[..2] == [3, 3]).unwrap() + 2;
    let patch_scale = |bytes: &mut [u8], v: u8| {
        bytes[scale_byte] = v;
        bytes[16..18].fill(0);
        let c = wire::checksum(ip(tuple()), bytes).unwrap();
        bytes[16..18].copy_from_slice(&c.to_be_bytes());
    };
    patch_scale(&mut bytes, 15);
    let syn = seg_a(&bytes);
    assert_eq!((syn.options.window_scale, syn.options.invalid_window_scale), (Some(14), Some(15)));
    let mut invalid = Connection::passive(reverse(tuple()), cfg.clone(), 800, 1_000, &syn).unwrap();
    assert_eq!((invalid.peer_scale, invalid.take_events().invalid_window_scale), (14, Some(15)));
    patch_scale(&mut bytes, 255);
    let syn = seg_a(&bytes);
    let mut b = Connection::passive(reverse(tuple()), cfg, 900, 1_000, &syn).unwrap();
    b.set_timestamp_offset(42);
    assert_eq!((b.peer_scale, b.take_events().invalid_window_scale), (14, Some(255)));
    b.learn_syn(&syn, false);
    assert_eq!(b.take_events().invalid_window_scale, None);
    deliver(&mut b, &mut a, 2_000);
    deliver(&mut a, &mut b, 2_000);
    a.write(b"abcdefghijklmnop").unwrap();
    let first = packet(&mut a, 3_000);
    assert_eq!(seg_a(&first).options.timestamps.unwrap().0, 2);
    let before = (a.now, a.snd_nxt, a.timestamp_bytes, a.sample, a.rto_deadline);
    assert_eq!(a.transmit(3_000, &mut [0; 128]), Err(Error::TimestampBudgetExceeded));
    assert_eq!((a.now, a.snd_nxt, a.timestamp_bytes, a.sample, a.rto_deadline), before);
    b.input(3_500, &seg_a(&first)).unwrap();
    b.immediate_ack();
    deliver(&mut b, &mut a, 4_000);
    assert_eq!(a.rtt.srtt(), Some(1_000));
    assert!(a.transmit(4_000, &mut [0; 128]).unwrap().is_some());
    let (now, resumed) = (a.now, a.now + (1u64 << 31) * 1_000);
    a.update_time(resumed).unwrap();
    assert_eq!((a.now, a.sample, a.last_timestamp_sent_at), (resumed, None, None));
    assert_eq!(a.update_time(now - 1), Err(Error::TimeWentBackwards));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.4
//= type=test
//= reason=Approved frequency exception: default milliseconds lies in the chosen1ms..1s range, explicit microseconds lies outside it. Both local/peer modes, secret-offset wrap, mixed echoes and caller-unit validation are asserted, not universal literal range compliance or physical clock evidence.
//# Based upon these considerations, we choose a timestamp clock
//# frequency in the range 1 ms to 1 sec per tick.
fn timestamp_units_mixed_peer_echo_wrap_and_timebase() {
    use crate::{Endpoint, EndpointConfig};
    assert_eq!(ConnectionConfig::default().timestamp_granularity, TimestampGranularity::Milliseconds);
    for granularity in [TimestampGranularity::Milliseconds, TimestampGranularity::Microseconds] {
        for peer_granularity in [TimestampGranularity::Milliseconds, TimestampGranularity::Microseconds] {
            let cfg = ConnectionConfig { timestamps: true, timestamp_granularity: granularity, nagle: false, ..config(256, 64) };
            let peer_cfg = ConnectionConfig { timestamp_granularity: peer_granularity, ..cfg.clone() };
            let now = u32::MAX as u64 * granularity.tick_us();
            let mut a = Connection::active(tuple(), cfg.clone(), 100, now).unwrap();
            a.set_timestamp_offset(42);
            let syn_bytes = packet(&mut a, now);
            let syn = seg_a(&syn_bytes);
            assert_eq!(syn.options.timestamps, Some((41, 0)));
            let mut b = Connection::passive(reverse(tuple()), peer_cfg, 900, now, &syn).unwrap();
            b.set_timestamp_offset(u32::MAX);
            let peer_value = (peer_granularity.tick(now + 1) as u32).wrapping_add(u32::MAX);
            assert_eq!(seg_b(&deliver(&mut b, &mut a, now + 1)).options.timestamps, Some((peer_value, 41)));
            assert_eq!(seg_a(&deliver(&mut a, &mut b, now + 2)).options.timestamps, Some((a.timestamp_value(now + 2), peer_value)));
            for c in [&mut a, &mut b] {
                let old = c.timestamp_value(now + 2);
                c.immediate_ack();
                let _raw = packet(c, now + 3); let ts = seg_of(c, &_raw).options.timestamps.unwrap();
                assert_eq!(ts.0.wrapping_sub(old), u32::from(c.config.timestamp_granularity == TimestampGranularity::Microseconds));
                assert_eq!(c.timestamp_value(u64::MAX), (c.config.timestamp_granularity.tick(u64::MAX) as u32).wrapping_add(c.timestamp_offset));
            }
            (a.sample, a.last_timestamp_sent_at) = (Some((a.snd_nxt, now)), Some(now));
            let half = (1u64 << 31) * granularity.tick_us();
            a.update_time(now + half - granularity.tick_us()).unwrap();
            assert!(a.sample.is_some());
            a.update_time(now + half).unwrap();
            assert_eq!((a.sample, a.last_timestamp_sent_at), (None, None));
            let mut ep = Endpoint::new(EndpointConfig { connection: cfg, ..EndpointConfig::default() }, [1; 32], 0, |_| true).unwrap();
            assert_eq!(ep.on_timeout(half, 64), Err(crate::EndpointError::Connection(Error::AmbiguousTimeJump)));
            ep.on_timeout(half - 1, 64).unwrap();
            ep.on_timeout(half, 64).unwrap();
        }
    }
}

#[test]
fn timestamp_boundary_saturates_and_disabled_units_are_inert() {
    for granularity in [TimestampGranularity::Milliseconds, TimestampGranularity::Microseconds] {
        let mut cfg = ConnectionConfig { timestamps: true, timestamp_granularity: granularity, timestamp_bytes_per_tick: 1, ..config(64, 20) };
        let mut a = Connection::active(tuple(), cfg.clone(), 100, u64::MAX).unwrap();
        packet(&mut a, u64::MAX);
        a.syn_pending = true;
        assert_eq!(a.next_deadline(), Some(u64::MAX));
        cfg.timestamps = false;
        let (mut a, _) = pair(cfg.clone(), 100);
        a.sample = Some((a.snd_nxt, 30));
        a.update_time(30 + (1u64 << 31)).unwrap();
        assert_eq!(a.sample, Some((a.snd_nxt, 30)));
        let mut ep = crate::Endpoint::new(crate::EndpointConfig { connection: cfg, ..crate::EndpointConfig::default() }, [1; 32], 0, |_| true).unwrap();
        ep.on_timeout(1u64 << 40, 64).unwrap();
    }
}

#[test]
fn timestamp_credit_clips_below_mss_and_defers_full_packet_fin() {
    for granularity in [TimestampGranularity::Milliseconds, TimestampGranularity::Microseconds] {
        for budget in [1, 8, 52] {
            let cfg = ConnectionConfig { timestamps: true, timestamp_granularity: granularity, nagle: false, timestamp_bytes_per_tick: budget, ..config(256, 64) };
            let (mut a, mut b) = pair(cfg, 100);
            assert_eq!(a.mss, 52);
            let data = [b'x'; 104];
            a.write(&data).unwrap();
            a.shutdown().unwrap();
            let (start, mut received, mut now) = (a.snd_nxt, Vec::new(), 1_000);
            while a.fin_sequence.is_none() {
                let before = (a.now, a.snd_nxt, a.timestamp_bytes, a.sample, a.rto_deadline);
                small_tx(&mut a, now, 31);
                assert_eq!((a.now, a.snd_nxt, a.timestamp_bytes, a.sample, a.rto_deadline), before);
                let _raw = deliver(&mut a, &mut b, now); let seg = seg_a(&_raw);
                let fin = seg.header.flags & FIN != 0;
                assert!(seg.payload.len() as u32 + u32::from(fin) <= budget);
                assert_eq!(seg.header.sequence, start.wrapping_add(received.len() as u32).0);
                received.extend_from_slice(seg.payload);
                if seg.payload.len() as u32 == budget { assert!(!fin); }
                if !fin {
                    assert_eq!(a.next_deadline(), Some(now + granularity.tick_us()));
                    let before = (a.now, a.snd_nxt, a.sample, a.rto_deadline);
                    assert_eq!(a.transmit(now, &mut [0; 256]), Err(Error::TimestampBudgetExceeded));
                    assert_eq!((a.now, a.snd_nxt, a.sample, a.rto_deadline), before);
                }
                b.immediate_ack();
                deliver(&mut b, &mut a, now + granularity.tick_us() / 10);
                now += granularity.tick_us();
                a.timeout(now).unwrap();
                assert!(a.next_deadline().is_none_or(|d| d > now) && now <= 106_000);
            }
            assert_eq!((received.as_slice(), a.fin_sequence, a.state, a.rto_deadline), (&data[..], Some(start.wrapping_add(data.len() as u32)), State::FinWait2, None));
            read_eq(&mut b, &data);
        }
    }
}

#[test]
fn timestamp_partial_credit_syn_fin_retransmit_and_zero_window_wakeup() {
    for granularity in [TimestampGranularity::Milliseconds, TimestampGranularity::Microseconds] {
        let cfg = ConnectionConfig { timestamps: true, timestamp_granularity: granularity, timestamp_bytes_per_tick: 8, nagle: false, ..config(256, 64) };
        let (mut a, mut b) = pair(cfg, 100);
        a.write(b"seven!!").unwrap();
        deliver(&mut a, &mut b, 1_000);
        a.write(b"tail").unwrap();
        assert_eq!((seg_a(&packet(&mut a, 1_000)).payload, a.timestamp_bytes, a.next_deadline()), (&b"t"[..], 8, Some(1_000 + granularity.tick_us())));
        let before = (a.now, a.snd_nxt, a.rto_deadline);
        assert_eq!(a.transmit(1_000, &mut [0; 256]), Err(Error::TimestampBudgetExceeded));
        assert_eq!((a.now, a.snd_nxt, a.rto_deadline), before);
        a.snd_wnd = 0;
        a.arm_work();
        let loss = a.loss_timer;
        a.timeout(2_000).unwrap();
        assert!(a.loss_timer == loss && a.next_deadline().is_some_and(|d| d > 2_000));
        no_tx(&mut a, 2_000);
        a.snd_wnd = 256;
        a.arm_work();
        a.retx_pending = true;
        let _raw = packet(&mut a, 2_000); let retry = seg_a(&_raw);
        assert_eq!((retry.payload, a.timestamp_bytes, retry.header.sequence), (&b"seven!!"[..], 7, 101));

        let cfg = ConnectionConfig { timestamps: true, timestamp_granularity: granularity, timestamp_bytes_per_tick: 1, ..config(64, 20) };
        let mut c = Connection::active(tuple(), cfg, 100, 0).unwrap();
        packet(&mut c, 0);
        assert_eq!(c.timestamp_bytes, 1);
        c.syn_pending = true;
        assert_eq!((c.transmit(0, &mut [0; 256]), c.next_deadline()), (Err(Error::TimestampBudgetExceeded), Some(granularity.tick_us())));
        c.timeout(1_000).unwrap();
        assert_eq!(seg_a(&packet(&mut c, 1_000)).header.flags & SYN, SYN);
    }
}

#[test]
fn timestamp_staleness_is_exact_at_the_half_range_tick_boundary() {
    let (mut a, _) = pair(ConnectionConfig { timestamps: true, timestamp_granularity: TimestampGranularity::Milliseconds, ..config(256, 64) }, 100);
    a.write(b"old").unwrap();
    packet(&mut a, 1_999);
    let sample = a.sample;
    assert!(sample.is_some());
    let boundary = 1_999 + ((1u64 << 31) - 1) * 1_000;
    a.update_time(boundary).unwrap();
    assert_eq!(a.sample, sample);
    a.update_time(boundary + 1).unwrap();
    assert_eq!((a.sample, a.last_timestamp_sent_at), (None, None));
}

#[test]
fn timestamp_stale_rtt_echo_cannot_alias_after_clock_recycle() {
    for granularity in [TimestampGranularity::Milliseconds, TimestampGranularity::Microseconds] {
        for timestamps in [false, true] {
            let cfg = ConnectionConfig { timestamps, timestamp_granularity: granularity, sack: true, rack: true, ..config(256, 64) };
            let (mut a, _) = pair(cfg, 100);
            a.write(b"old").unwrap();
            packet(&mut a, 1_000);
            let (sample, srtt, deadline, end) = (a.sample, a.rtt.srtt(), a.rto_deadline, a.snd_nxt);
            let after_recycle = 1_000 + (1u64 << 32) * if timestamps { granularity.tick_us() } else { 1_000 };
            a.immediate_ack();
            small_tx(&mut a, after_recycle, 19);
            assert_eq!((a.now, a.sample, a.rto_deadline), (1_000, sample, deadline));
            a.update_time(after_recycle).unwrap();
            assert_eq!((a.sample, a.last_timestamp_sent_at, a.rack.valid(), a.rto_deadline, a.send.len()), (None, None, false, deadline, 3));
            let (next, peer_value, echo) = (a.receive.next(), a.ts_recent, granularity.tick(1_000) as u32);
            timestamp_input(&mut a, after_recycle, next, end, ACK, Some((peer_value, echo)), b"");
            assert_eq!((a.snd_una, a.rtt.srtt(), a.send.len(), a.rto_deadline), (end, srtt, 0, None));
        }
    }
}

fn assert_timestamp_interop_on_serviced_clocks(
    granularity: TimestampGranularity,
    interval: Instant,
    exchanges: u32,
    accepted: bool,
) {
    use crate::{Endpoint, EndpointConfig};
    let transfer = |from: &mut Endpoint, to: &mut Endpoint, now: Instant| {
        let mut out = [0; 256];
        let tx = from.poll_transmit(now, &mut out, 64).unwrap().packet.unwrap();
        to.input(now, tx.ip, &out[..tx.len]).unwrap();
        out[..tx.len].to_vec()
    };
    let cfg = EndpointConfig {
        max_connections: 2,
        connection: ConnectionConfig { timestamps: true, timestamp_granularity: granularity, nagle: false, ..config(256, 64) },
        ..EndpointConfig::default()
    };
    let mut peer_cfg = cfg.clone();
    peer_cfg.connection.timestamp_granularity = TimestampGranularity::Milliseconds;
    let mut a = Endpoint::new(cfg, [1; 32], 0, |_| true).unwrap();
    let mut b = Endpoint::new(peer_cfg, [2; 32], 0, |_| true).unwrap();
    let listener = b.listen(tuple().remote, 1).unwrap();
    let id = a.connect(0, tuple().local, tuple().remote).unwrap();
    transfer(&mut a, &mut b, 0);
    transfer(&mut b, &mut a, 10);
    let handshake_ack = transfer(&mut a, &mut b, 20);
    let peer = b.accept(listener).unwrap();
    let mut previous_ts = seg_a(&handshake_ack).options.timestamps.unwrap().0;
    let mut clock = 20;
    for exchange in 1..=exchanges {
        let now = 20 + interval * u64::from(exchange);
        while clock < now {
            clock = (clock + 600_000_000).min(now);
            assert!(!a.on_timeout(clock, 64).unwrap() && !b.on_timeout(clock, 64).unwrap());
        }
        assert_eq!(a.write(id, b"x").unwrap(), 1);
        let data_bytes = transfer(&mut a, &mut b, now);
        let data = seg_a(&data_bytes);
        let ts = data.options.timestamps.unwrap().0;
        assert_eq!((data.payload, ts.wrapping_sub(previous_ts)), (&b"x"[..], (interval / granularity.tick_us()) as u32));
        previous_ts = ts;
        assert_eq!(b.readable_bytes(peer).unwrap(), usize::from(accepted));
        if accepted { assert_eq!(b.read(peer, &mut [0; 1]).unwrap(), 1); }
        let ack_time = now + 500_000;
        b.on_timeout(ack_time, 64).unwrap();
        let ack_bytes = transfer(&mut b, &mut a, ack_time);
        let ack = seg_b(&ack_bytes);
        assert_eq!((ack.payload.is_empty(), ack.header.flags & ACK, ack.header.acknowledgment), (true, ACK, data.header.sequence.wrapping_add(u32::from(accepted))));
        assert_eq!(a.acknowledged(id).unwrap(), if accepted { u64::from(exchange) } else { 0 });
        clock = ack_time;
    }
}

#[test]
fn timestamp_paws_expiry_boundary_preserves_tcp_validation_and_refresh() {
    for granularity in [TimestampGranularity::Milliseconds, TimestampGranularity::Microseconds] {
        for offset in [0, u32::MAX] {
            for recent in [3u32, u32::MAX - 2] {
                for age in [PAWS_RECENT_EXPIRY_US - 1, PAWS_RECENT_EXPIRY_US, PAWS_RECENT_EXPIRY_US + 1] {
                    let (mut a, _) = pair(ConnectionConfig { timestamps: true, timestamp_granularity: granularity, ..config(256, 64) }, u32::MAX - 2);
                    a.set_timestamp_offset(offset);
                    (a.ts_recent, a.ts_latest, a.ts_recent_at) = (recent, recent, 123_456);
                    let (now, next, ack, stale) = (a.ts_recent_at + age, a.receive.next(), a.snd_nxt, recent.wrapping_sub(4));
                    let before = (a.ts_recent, a.ts_recent_at, a.ts_latest);
                    timestamp_input(&mut a, now, next.wrapping_add(10_000), ack, ACK, Some((stale, 0)), b"x");
                    assert_eq!((a.receive.next(), (a.ts_recent, a.ts_recent_at, a.ts_latest)), (next, before));
                    for invalid_ack in [ack.wrapping_add(1), a.snd_una.wrapping_add(0u32.wrapping_sub(a.max_snd_wnd)).wrapping_add(u32::MAX)] {
                        timestamp_input(&mut a, now, next, invalid_ack, ACK, Some((stale, 0)), b"x");
                        assert_eq!((a.receive.next(), (a.ts_recent, a.ts_recent_at, a.ts_latest)), (next, before));
                    }
                    timestamp_input(&mut a, now, next, ack, ACK, None, b"x");
                    assert_eq!(a.receive.next(), next);
                    a.immediate_ack();
                    assert_eq!(seg_a(&packet(&mut a, now)).options.timestamps.unwrap(), (a.timestamp_value(now), recent));
                    assert_eq!((a.ts_recent, a.ts_recent_at, a.ts_latest), before);
                    timestamp_input(&mut a, now, next, ack, ACK, Some((stale, 0)), b"x");
                    if age < PAWS_RECENT_EXPIRY_US {
                        assert_eq!((a.receive.next(), (a.ts_recent, a.ts_recent_at, a.ts_latest)), (next, before));
                    } else {
                        assert_eq!((a.receive.next(), (a.ts_recent, a.ts_recent_at, a.ts_latest)), (next.wrapping_add(1), (stale, now, stale)));
                        timestamp_input(&mut a, now + 1, next.wrapping_add(1), ack, ACK, Some((stale.wrapping_sub(1), 0)), b"y");
                        assert_eq!((a.receive.next(), (a.ts_recent, a.ts_recent_at, a.ts_latest)), (next.wrapping_add(1), (stale, now, stale)));
                    }
                }
            }
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.4
//= type=test
//= reason=Approved fixed-tick SHOULD exception preserves network-rate small-window output: two one-byte windows in one default1ms tick with local Karn-safe RTT updates. Separate per-2^31-byte MUST credit remains enforced; no pacing or synthetic ticks.
//# In fact,
//# in order to be useful to the sender for round-trip timing, the
//# clock SHOULD tick at least once per window's worth of data, and
//# even with the window extension defined in Section 2.2, 2^31
//# bytes must be at least two windows.
fn timestamp_fixed_tick_preserves_small_window_network_rate_and_local_rtt() {
    let (mut a, mut b) = pair(ConnectionConfig { timestamps: true, nagle: false, receive_capacity: 1, ..config(256, 64) }, 100);
    let (mut expected_rtt, mut values) = (a.rtt.clone(), Vec::new());
    for now in [100, 110] {
        assert_eq!(a.snd_wnd, 1);
        a.write(b"x").unwrap();
        let _raw = deliver(&mut a, &mut b, now); let seg = seg_a(&_raw);
        assert_eq!(seg.payload, b"x");
        values.push(seg.options.timestamps.unwrap().0);
        assert_eq!(b.read(&mut [0; 1]).unwrap(), 1);
        b.immediate_ack();
        deliver(&mut b, &mut a, now + 10);
        expected_rtt.sample(10);
        assert_eq!((a.send.len(), a.rtt.srtt(), a.rtt.variance(), a.rtt.rto()), (0, expected_rtt.srtt(), expected_rtt.variance(), expected_rtt.rto()));
    }
    assert_eq!(values[0], values[1]);
}

#[test]
fn timestamp_mixed_units_idle_half_range_resumes_after_paws_expiry() {
    let m = 60_000_000;
    assert_timestamp_interop_on_serviced_clocks(TimestampGranularity::Microseconds, 30 * m, 1, true);
    assert_timestamp_interop_on_serviced_clocks(TimestampGranularity::Microseconds, 40 * m, 1, true);
    assert_timestamp_interop_on_serviced_clocks(ConnectionConfig::default().timestamp_granularity, 40 * m, 1, true);
}

#[test]
fn timestamp_mixed_units_real_data_refreshes_recent_over_sixty_minutes() {
    assert_timestamp_interop_on_serviced_clocks(TimestampGranularity::Microseconds, 20 * 60_000_000, 3, true);
}

#[test]
fn timestamp_long_idle_connections_resume_on_serviced_endpoint_clock() {
    use crate::{Endpoint, EndpointConfig};
    let transfer = |from: &mut Endpoint, to: &mut Endpoint, now: Instant| {
        let mut out = [0; 256];
        let tx = from.poll_transmit(now, &mut out, 64).unwrap().packet.unwrap();
        to.input(now, tx.ip, &out[..tx.len]).unwrap();
    };
    for granularity in [TimestampGranularity::Milliseconds, TimestampGranularity::Microseconds] {
        for negotiated in [false, true] {
            let cfg = EndpointConfig {
                max_connections: 2,
                connection: ConnectionConfig { timestamps: true, timestamp_granularity: granularity, ..config(256, 64) },
                ..EndpointConfig::default()
            };
            let mut peer_cfg = cfg.clone();
            (peer_cfg.connection.timestamps, peer_cfg.connection.timestamp_granularity) = (negotiated, TimestampGranularity::Milliseconds);
            let mut a = Endpoint::new(cfg, [1; 32], 0, |_| true).unwrap();
            let mut b = Endpoint::new(peer_cfg, [2; 32], 0, |_| true).unwrap();
            let listener = b.listen(tuple().remote, 1).unwrap();
            let id = a.connect(0, tuple().local, tuple().remote).unwrap();
            transfer(&mut a, &mut b, 0);
            transfer(&mut b, &mut a, 10);
            transfer(&mut a, &mut b, 20);
            let peer = b.accept(listener).unwrap();
            assert_eq!(a.next_deadline(), None);
            let (day, step, mut clock) = (86_400_000_000, (1u64 << 30) * granularity.tick_us(), 20u64);
            while clock < 26 * day {
                clock = clock.saturating_add(step).min(26 * day);
                assert!(!a.on_timeout(clock, 64).unwrap() && !b.on_timeout(clock, 64).unwrap());
            }
            assert_eq!(a.write(id, b"resumed").unwrap(), 7);
            transfer(&mut a, &mut b, 26 * day);
            let mut read = [0; 7];
            assert_eq!(b.read(peer, &mut read).unwrap(), 7);
            assert_eq!(&read, b"resumed");
            b.on_timeout(26 * day + 500_000, 64).unwrap();
            transfer(&mut b, &mut a, 26 * day + 500_000);
            assert_eq!(a.acknowledged(id).unwrap(), 7);
            clock = 26 * day + 500_000;
            while clock < 52 * day {
                clock = clock.saturating_add(step).min(52 * day);
                a.on_timeout(clock, 64).unwrap();
                b.on_timeout(clock, 64).unwrap();
            }
            a.abort(id).unwrap();
            a.release(id).unwrap();
            transfer(&mut a, &mut b, 52 * day);
            assert_eq!(b.state(peer).unwrap(), State::Closed);
            a.on_timeout(52 * day + 240_000_000, 64).unwrap();
            a.poll_transmit(52 * day + 240_000_000, &mut [0; 256], 64).unwrap();
            assert!(!a.connection_exists(id));
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6928#section-2
//= type=test
//= reason=Initial/restart epoch retains original byte range and bytes sent before first advancing data ACK. RTO, Reno/SACK/RACK loss and TLP repair latch inferred loss; >4096 bytes selects future RFC3390 restart bound without increasing cwnd. Wrap, initial/restart, fast/RTO, 4096/4097 and actual future burst tests cover fallback.
//# Furthermore, to limit any negative effect that a larger initial window may have on links with limited bandwidth or buffer space, implementations SHOULD fall back to RFC 3390 for the restart window (RW) if any packet loss is detected during either the initial window or a restart window, and more than 4 KB of data is sent.
//= https://www.rfc-editor.org/rfc/rfc6928#section-9
//= type=test
//= reason=IW10 divided/delayed new ACKs with outstanding flight restart at ACKtime+current RTO after estimator update; duplicate ACK does not restart, last new ACK cancels. RFC6298 universal timing audit remains separate.
//# To minimize spurious retransmissions, implementations MUST follow RFC 6298 [RFC6298] to restart the retransmission timer with the current value of RTO for each ACK received that acknowledges new data.
fn iw10_loss_fallback_boundaries_restart_and_new_ack_timer() {
    for total in [4_096, 4_097] {
        for fast in [false, true] {
            for restart in [false, true] {
                let cfg = ConnectionConfig {
                    initial_window: InitialWindow::Iw10,
                    recovery_algorithm: if fast && !restart { RecoveryAlgorithm::Reno } else { RecoveryAlgorithm::NewReno },
                    nagle: false,
                    rto_min_us: 1_000,
                    ..config(65_536, 1_000)
                };
                let (mut a, _) = pair(cfg, u32::MAX - 2_000);
                let una = a.snd_una;
                ack_a(&mut a, 35, una, 32_767);
                if restart {
                    a.write(b"warmup").unwrap();
                    packet(&mut a, 40);
                    let end = a.snd_nxt;
                    ack_a(&mut a, 100, end, 32_767);
                    a.update_time(2_000_000).unwrap();
                }
                a.write(&vec![7; total]).unwrap();
                a.flush().unwrap();
                let (sent_at, start) = (if restart { 2_000_001 } else { 1_000 }, a.snd_nxt);
                let bytes: usize = super::test_support::drain_wire(&mut a, sent_at, 2_000, 32).iter().map(|&(_, l, _)| l).sum();
                assert_eq!((bytes, a.iw_epoch.unwrap().bytes), (total, total as u32));
                if fast {
                    for i in 1..=3 { ack_a(&mut a, sent_at + i, start, 32_767); }
                    assert!(a.retx_pending);
                } else {
                    a.timeout(a.rto_deadline.unwrap()).unwrap();
                    assert_eq!(a.congestion.cwnd(), 1_000);
                }
                assert_eq!((a.iw_setup_loss(), a.iw_fallback), (true, total > 4_096));
                let (end, now, previous_rto) = (a.snd_nxt, a.now + 100, a.rto());
                for offset in [500, 1_000, total as u32] {
                    ack_a(&mut a, now + u64::from(offset), start.wrapping_add(offset), 32_767);
                    if offset < total as u32 {
                        let deadline = Some(a.now + a.rto());
                        assert_eq!(a.rto_deadline, deadline);
                        let t = a.now + 1; ack_a(&mut a, t, start.wrapping_add(offset), 32_767);
                        assert_eq!(a.rto_deadline, deadline);
                    } else {
                        assert_eq!(a.rto_deadline, None);
                    }
                }
                assert_eq!(a.snd_una, end);
                if fast { assert_ne!(a.rto(), previous_rto); }
                a.congestion = Congestion::new(1_000, RecoveryAlgorithm::NewReno, InitialWindow::Iw10, a.iss);
                a.write(&vec![9; 20_000]).unwrap();
                let t = a.now + a.rto() + 1; let sent: usize = super::test_support::drain_wire(&mut a, t, 2_000, 32).iter().map(|&(_, l, _)| l).sum();
                assert_eq!(sent, if total > 4_096 { 4_000 } else { 10_000 });
            }
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6928#section-3
//= type=test
//= reason=Default storage advertises >=10 local RMSS on initial SYN/SYNACK; explicitly configured slow-link storage advertises <10. No bandwidth autodetection or deployment performance claim.
//# Some implementations advertise a small initial receive window (Table 2 in [Duk10]), effectively limiting how much window a remote host may use. In order to realize the full benefit of the large initial window, implementations are encouraged to advertise an initial receive window of at least 10 segments, except for the circumstances where a larger initial window is deemed harmful. (See Section 8 below.)
//= https://www.rfc-editor.org/rfc/rfc6928#section-8
//= type=test
//= reason=Manual receive_capacity=4000 with local RMSS=1000 advertises four segments on both handshake directions; default capacity advertises >=10. Manual mitigation selected, no low-speed autodetection claim.
//# The negative impact can be mitigated by hosts directly connected to a low-speed link advertising an initial receive window smaller than 10 segments. This can be achieved either through manual configuration by the users or through the host stack auto-detecting the low- bandwidth links.
fn iw10_initial_receive_window_and_manual_slow_link() {
    for capacity in [65_536, 4_000] {
        let cfg = ConnectionConfig { initial_window: InitialWindow::Iw10, ..config(capacity, 1_000) };
        let mut a = Connection::active(tuple(), cfg.clone(), 100, 0).unwrap();
        let bytes = packet(&mut a, 0);
        let syn = seg_a(&bytes);
        assert_eq!((syn.header.window, syn.header.window >= 10 * cfg.mss), (capacity.min(65_535) as u16, capacity >= 10_000));
        let mut b = Connection::passive(reverse(tuple()), cfg, 900, 10, &syn).unwrap();
        assert_eq!(seg_b(&packet(&mut b, 10)).header.window, syn.header.window);
    }
}
#[test]
fn iw10_sack_and_rack_losses_latch_initial_epoch() {
    for rack in [false, true] {
        let (mut a, _) = pair(ConnectionConfig { initial_window: InitialWindow::Iw10, sack: true, rack, nagle: false, ..config(65_536, 1_000) }, u32::MAX - 2_000);
        a.rack.sample(1_000, 30);
        a.write(&[7; 5_000]).unwrap();
        let start = a.snd_nxt;
        for n in 1..=5 { packet(&mut a, n * 1_000); }
        let (next, high) = (a.receive.next(), a.snd_nxt);
        inject_sack(&mut a, 10_000, next, start, ACK, 32_767, b"", &[(start.wrapping_add(1_000).0, high.0)]);
        if !a.iw_fallback { a.timeout(a.rack.deadline.unwrap()).unwrap(); }
        assert!(a.iw_fallback && a.iw_setup_loss() && a.restart_window() == 4_000);
    }
}

#[test]
fn reactive_syn_sent_reset_echo_and_clock_profile_validation() {
    for budget in [0, 1 << 31] {
        let mut cfg = config(64, 8);
        cfg.timestamp_bytes_per_tick = budget;
        assert!(matches!(Connection::active(tuple(), cfg, 100, 0), Err(Error::InvalidArgument)));
    }
    for msl in [0, 255_000_001] {
        let mut cfg = config(64, 8);
        cfg.timebase.max_segment_lifetime_us = msl;
        assert!(matches!(Connection::active(tuple(), cfg, 100, 0), Err(Error::InvalidArgument)));
    }
    assert!((1u64 << 32) * 1_000 > CallerTimebase::default().max_segment_lifetime_us);
    for budget in [28, 31, 32] {
        let mut a = Connection::active(tuple(), ConnectionConfig { send_ip_payload_limit: budget, ..config(64, 8) }, 100, 0).unwrap();
        packet(&mut a, 0);
        timestamp_input(&mut a, 1_000, Seq(900), Seq(99), ACK, Some((77, 0)), b"");
        let _raw = packet(&mut a, 1_000); let reset = seg_a(&_raw);
        assert_eq!((reset.header.flags, reset.options.timestamps), (RST, (budget >= 32).then_some((0, 77))));
    }
}
#[test]
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.6
//= type=test
//= reason=Actual ten-MSS loss lowers threshold immediately to7000, existing PRR controls repairs and exits to reduced cwnd for both recovery selectors; peer/packet format unchanged. Floor helpers complement this flight vector.
//# ssthresh =  flight_size * β      new  ssthresh
//# cubic
//# cwnd      = cwnd                 save  cwnd
//# prior
//# ⎧max(ssthresh, 2)    reduction on loss, cwnd >= 2 SMSS
//# cwnd =      ⎨max(ssthresh, 1)    reduction on ECE, cwnd >= 1 SMSS
//# ⎩
//# ssthresh =  max(ssthresh, 2)     ssthresh >= 2 SMSS
//#
//# Figure 5
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.6
//= type=test
//= reason=Actual ten-MSS loss lowers threshold immediately to7000, existing PRR controls repairs and exits to reduced cwnd for both recovery selectors; peer/packet format unchanged. Floor helpers complement this flight vector.
//# In the case of packet loss, the
//# sender MUST reduce _cwnd_ and _ssthresh_ immediately upon entering
//# loss recovery, similar to [RFC5681] (and [RFC6675]).
//= https://www.rfc-editor.org/rfc/rfc9438#section-5.10
//= type=test
//= reason=Actual ten-MSS loss lowers threshold immediately to7000, existing PRR controls repairs and exits to reduced cwnd for both recovery selectors; peer/packet format unchanged. Floor helpers complement this flight vector.
//# CUBIC requires only changes to congestion control at the sender, and
//# it does not require any changes at receivers.  That is, a CUBIC
//# sender works correctly with Reno receivers.  In addition, CUBIC does
//# not require any changes to routers and does not require any
//# assistance from routers.
fn cubic_ten_mss_loss_threshold_and_existing_prr_wire_exit() {
    assert_eq!(ConnectionConfig::default().congestion_algorithm, CongestionAlgorithm::Reno);
    for algorithm in [CongestionAlgorithm::Reno, CongestionAlgorithm::Cubic] {
        for recovery in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
            for iss in [100, u32::MAX - 4999] {
                let cfg = ConnectionConfig { congestion_algorithm: algorithm, recovery_algorithm: recovery, initial_window: InitialWindow::Iw10, prr: true, nagle: false, ..config(32_000, 1000) };
                let (mut a, b) = primed_pair(cfg, iss);
                assert_eq!((alloc::format!("{:?}", a.congestion).contains("cubic: Some"), alloc::format!("{:?}", b.congestion).contains("cubic: Some")), (algorithm == CongestionAlgorithm::Cubic, algorithm == CongestionAlgorithm::Cubic));
                let base = a.snd_una;
                a.write(&[0x55; 20_000]).unwrap();
                for bytes in tx_n(&mut a, 100_000, 10) { assert_eq!(seg_a(&bytes).payload.len(), 1000); }
                assert_eq!(a.data_flight(), 10_000);
                no_tx(&mut a, 100_000);
                let window = (a.snd_wnd >> a.peer_scale) as u16;
                for now in 200_000..200_003 { ack_a(&mut a, now, base, window); }
                let threshold = if algorithm == CongestionAlgorithm::Cubic { 7000 } else { 5000 };
                assert_eq!((a.congestion.ssthresh(), a.prr.unwrap().credit()), (threshold, 1));
                let (state, counters) = (alloc::format!("{:?}", a.congestion), a.prr.unwrap().counters());
                small_tx(&mut a, 200_003, 20);
                assert_eq!((alloc::format!("{:?}", a.congestion), a.prr.unwrap().counters()), (state, counters));
                let _raw = packet(&mut a, 200_003); let repair = seg_a(&_raw);
                assert!(repair.header.sequence == base.0 && repair.payload.len() == 1000 && repair.payload.iter().all(|&b| b == 0x55));
                assert_eq!(a.prr.unwrap().counters(), (10, 1, 1));
                ack_a(&mut a, 300_000, base.wrapping_add(10_000), window);
                assert_eq!((a.prr.is_none(), a.congestion.cwnd()), (true, threshold));
                for i in 0..threshold / 1000 {
                    let _raw = packet(&mut a, 300_000); let seg = seg_a(&_raw);
                    assert_eq!((seg.header.sequence, seg.payload.len()), (base.wrapping_add(10_000 + i * 1000).0, 1000));
                }
                no_tx(&mut a, 300_000);
                assert_eq!(a.data_flight(), threshold);
            }
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.1.2
//= type=test
//= reason=Real handshake supplies SRTT; actual loss/recovery/CA ACKs, unfilled suffix and idle/output failure prove composed byte growth and caller-unit timing.
//# *  _RTT_: Smoothed round-trip time in seconds, calculated as
//# described in [RFC6298].
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.2
//= type=test
//= reason=Real handshake supplies SRTT; actual loss/recovery/CA ACKs, unfilled suffix and idle/output failure prove composed byte growth and caller-unit timing.
//# CUBIC maintains the ACK clocking of Reno by increasing the congestion
//# window only at the reception of a new ACK.  It does not make any
//# changes to the TCP Fast Recovery and Fast Retransmit algorithms
//# [RFC6582] [RFC6675].
fn cubic_wire_growth_idle_and_transactional_clocks_in_caller_units() {
    let trace = |scale: u64| {
        let cfg = ConnectionConfig {
            congestion_algorithm: CongestionAlgorithm::Cubic,
            recovery_algorithm: RecoveryAlgorithm::Reno,
            initial_window: InitialWindow::Iw10,
            timebase: CallerTimebase { units_per_second: 1_000_000 * scale, ..CallerTimebase::default() },
            prr: true,
            nagle: false,
            ..config(32_000, 1000)
        };
        let mut a = Connection::active(tuple(), cfg.clone(), 100, 0).unwrap();
        let syn = packet(&mut a, 0);
        let mut b = Connection::passive(reverse(tuple()), cfg, 900, 50_000 * scale, &seg_a(&syn)).unwrap();
        deliver(&mut b, &mut a, 100_000 * scale);
        deliver(&mut a, &mut b, 100_000 * scale);
        assert_eq!(a.rtt.srtt(), Some(100_000 * scale));
        let base = a.snd_una;
        a.write(&[0x55; 1000]).unwrap();
        packet(&mut a, 200_000 * scale);
        ack_a(&mut a, 300_000 * scale, base.wrapping_add(1000), 32_000);
        assert_eq!(a.congestion.cwnd(), 10_000);
        let base = a.snd_una;
        a.write(&[0x55; 20_000]).unwrap();
        tx_n(&mut a, 400_000 * scale, 10);
        for i in 0..3 { ack_a(&mut a, (500_000 + i) * scale, base, 32_000); }
        packet(&mut a, 500_003 * scale);
        ack_a(&mut a, 600_000 * scale, base.wrapping_add(10_000), 32_000);
        assert_eq!(a.congestion.cwnd(), 7000);
        tx_n(&mut a, 700_000 * scale, 7);
        ack_a(&mut a, 800_000 * scale, base.wrapping_add(17_000), 32_000);
        let grown = a.congestion.cwnd();
        assert!(grown > 7000 && grown < 8000);
        tx_n(&mut a, 800_000 * scale, 3);
        ack_a(&mut a, 900_000 * scale, base.wrapping_add(20_000), 32_000);
        assert_eq!(a.congestion.cwnd(), grown);
        a.write(&[0x66; 20_000]).unwrap();
        let before = alloc::format!("{:?}", a.congestion);
        small_tx(&mut a, 10_000_000 * scale, 20);
        assert_eq!(alloc::format!("{:?}", a.congestion), before);
        let (start, restart) = (a.snd_una, grown.min(a.restart_window()));
        while a.transmit(10_000_000 * scale, &mut [0; 1500]).unwrap().is_some() {}
        let flight = restart / 1000 * 1000;
        assert_eq!(a.data_flight(), flight);
        ack_a(&mut a, 10_100_000 * scale, start.wrapping_add(flight), 32_000);
        let resumed = a.congestion.cwnd();
        assert!(resumed > restart && resumed < restart + 1000 && (100_000..120_000).contains(&(a.rtt.srtt().unwrap() / scale)));
        (grown, resumed)
    };
    assert_eq!(trace(1), trace(1000));
}

#[test]
fn cubic_sack_rack_prr_loss_threshold_and_completion() {
    for algorithm in [CongestionAlgorithm::Reno, CongestionAlgorithm::Cubic] {
        for iss in [0, u32::MAX - 4999] {
            let cfg = ConnectionConfig { congestion_algorithm: algorithm, initial_window: InitialWindow::Iw10, sack: true, rack: true, prr: true, nagle: false, ..config(32_000, 1000) };
            let (mut a, _) = primed_pair(cfg, iss);
            let (base, next, window) = (a.snd_una, a.receive.next(), (a.snd_wnd >> a.peer_scale) as u16);
            a.write(&[0x55; 20_000]).unwrap();
            tx_n(&mut a, 100_000, 10);
            inject_sack(&mut a, 200_000, next, base, ACK, window, b"", &[(base.wrapping_add(7000).0, base.wrapping_add(10_000).0)]);
            let timer_entry = a.prr.is_none();
            if timer_entry { a.timeout(a.rack.deadline.expect("RACK loss deadline")).unwrap(); }
            let threshold = if algorithm == CongestionAlgorithm::Cubic { 7000 } else { 5000 };
            assert_eq!((a.congestion.ssthresh(), a.sack_recovery.is_some()), (threshold, true));
            let (recover_fs, _, _) = a.prr.unwrap().counters();
            assert_eq!(recover_fs, if timer_entry { 7 } else { 10 });
            let now = a.now;
            let _raw = packet(&mut a, now); let repair = seg_a(&_raw);
            assert_eq!((repair.header.sequence, repair.payload.len(), a.prr.unwrap().counters()), (base.0, 1000, (recover_fs, 3, 1)));
            inject_sack(&mut a, now + 100_000, next, base.wrapping_add(10_000), ACK, window, b"", &[]);
            assert_eq!((a.sack_recovery.is_none(), a.prr.is_none(), a.congestion.cwnd()), (true, true, threshold));
        }
    }
}

#[test]
fn cubic_receiver_limited_ack_does_not_grow_previous_full_flight() {
    for algorithm in [CongestionAlgorithm::Reno, CongestionAlgorithm::Cubic] {
        let (mut a, _) = pair(ConnectionConfig { congestion_algorithm: algorithm, initial_window: InitialWindow::Iw10, nagle: false, ..config(32_000, 1000) }, 100);
        let base = a.snd_una;
        a.write(&[0x55; 10_000]).unwrap();
        tx_n(&mut a, 100_000, 10);
        ack_a(&mut a, 200_000, base.wrapping_add(1000), 2000);
        assert_eq!(a.congestion.cwnd(), if algorithm == CongestionAlgorithm::Cubic { 10_000 } else { 11_000 });
        ack_a(&mut a, 300_000, base.wrapping_add(10_000), 2000);
        if algorithm == CongestionAlgorithm::Cubic {
            assert_eq!(a.congestion.cwnd(), 10_000);
            a.write(&[0x66; 20_000]).unwrap();
            tx_n(&mut a, 300_000, 2);
            ack_a(&mut a, 400_000, base.wrapping_add(12_000), 2000);
            assert_eq!(a.congestion.cwnd(), 10_000);
        }
    }
}

#[path = "connection_advertised_mss_tests.rs"]
mod advertised_mss;
#[path = "connection_nagle_tests.rs"]
mod nagle;
#[path = "connection_output_tests.rs"]
mod output_policy;
#[path = "connection_reservation_tests.rs"]
mod output_reservation_policy;
#[path = "pmtud_isolated_cc_tests.rs"]
mod pmtud_isolated_cc;
#[path = "pmtud_detector_boundary_tests.rs"]
mod pmtud_detector_boundary;
#[path = "pmtud_lifecycle_tests.rs"]
mod pmtud_lifecycle;
#[path = "pmtud_tests.rs"]
mod pmtud_policy;
#[path = "pmtud_reset_trace_tests.rs"]
mod pmtud_reset_trace;
#[path = "connection_ptb_tests.rs"]
mod ptb_repair;
#[path = "connection_ptb_scheduler_tests.rs"]
mod ptb_scheduler;
#[path = "connection_ptb_boundary_tests.rs"]
mod ptb_boundary;
#[path = "connection_reservation_rtt_tests.rs"]
mod reservation_rtt;

#[path = "connection_route_mtu_tests.rs"]
mod route_mtu;

#[path = "pmtud_config_tests.rs"]
mod pmtud_config;
#[path = "pmtud_growth_tests.rs"]
mod pmtud_growth;
#[path = "connection_managed_tests.rs"]
mod managed_paths;
#[test]
fn logical_send_finish_marks_only_selected_byte_and_releases_cork() {
    let (mut a, _) = pair(config(32, 4), 100);
    a.set_cork(true);
    a.write_with_options(b"abcdef", true, false).unwrap();
    let end = a.acknowledged + 6;
    a.write_with_options(b"gh", true, false).unwrap();
    a.finish_send(end, false, true, false);
    assert_eq!(a.send.record_len(0, 8), 6);
    assert!(a.send.pushed(5, 1));
    assert!(!a.send.pushed(6, 2));
    assert!(a.more); // A later write owns the current MORE state.
    a.finish_send(end, true, false, true);
    assert!(a.cork_flush.is_some());
    a.with_local_tx(|a, pool| a.send.acknowledge(pool, 6).unwrap());
    a.acknowledged += 6;
    a.finish_send(end, false, true, false);
    assert_eq!(a.send.record_len(0, 2), 2);
    assert!(!a.send.pushed(0, 2));
}

#[test]
fn tx_timestamp_partial_coalesced_segmented_output_failure_and_ack_crossing() {
    use crate::{TxTimestampOutcome, TxTimestampSource::Software, TxTimestampStage::*};
    for iss in [100, u32::MAX - 3] {
        let mut cfg = config(8, 4);
        cfg.nagle = false;
        let (mut a, _) = pair(cfg, iss);
        a.tx_timestamps.resize(4, usize::MAX).unwrap();
        let req = |cookie| TxTimestampRequest { cookie, scheduled: true, acknowledged: true, ..Default::default() };
        assert_eq!(a.write_with_timestamp(b"abc", true, false, None, req(1)), Ok(3));
        assert_eq!(a.write_with_timestamp(b"defghijkl", false, false, None, req(2)), Ok(5));
        assert_eq!(a.write_with_timestamp(b"x", false, false, None, req(3)), Err(Error::WouldBlock));
        assert_eq!(a.write_with_timestamp(b"", false, false, None, req(4)), Ok(0));
        assert_eq!((a.transmit(40, &mut []), a.tx_timestamps.next()), (Err(Error::OutputTooSmall), None));
        assert_eq!((seg_a(&packet(&mut a, 41)).payload, a.last_output_range), (&b"abcd"[..], Some(TxStreamRange { start: 0, end: 4 })));
        let tb = a.config.timebase; let rec = |v| TxTimestampOutcome::Recorded { value: v, clock: TxTimestampClock::CallerTicks(tb) };
        let first = a.tx_timestamps.next().unwrap();
        assert_eq!((first.cookie, first.target, first.stage, first.source, first.outcome), (1, 2, Scheduled, Software, rec(41)));
        assert_eq!(a.tx_timestamps.next(), None);
        assert_eq!(seg_a(&packet(&mut a, 42)).payload, b"efgh");
        let second = a.tx_timestamps.next().unwrap();
        assert_eq!((second.cookie, second.target, second.stage, second.outcome), (2, 7, Scheduled, rec(42)));
        let (base, next) = (Seq(iss).wrapping_add(1), a.receive.next());
        inject_sack(&mut a, 50, next, base, ACK, 8, &[], &[(base.wrapping_add(4).0, base.wrapping_add(8).0)]);
        ack_a(&mut a, 51, base.wrapping_add(2), 8);
        assert_eq!(a.tx_timestamps.next(), None);
        ack_a(&mut a, 52, base.wrapping_add(3), 8);
        ack_a(&mut a, 53, base.wrapping_add(8), 8);
        ack_a(&mut a, 54, base.wrapping_add(8), 8);
        a.update_time(100).unwrap();
        for (cookie, target, value) in [(1, 2, 52), (2, 7, 53)] {
            let ev = a.tx_timestamps.next().unwrap();
            assert_eq!((ev.cookie, ev.target, ev.stage, ev.outcome), (cookie, target, Acknowledged, rec(value)));
        }
        assert_eq!(a.tx_timestamps.next(), None);
        a.tx_timestamps.resize(0, 0).unwrap();
        assert_eq!(a.tx_timestamps.storage_bytes(), 0);
    }
}

#[test]
fn tx_timestamp_flush_cancels_tail_reuses_offsets_not_reservations_across_wrap() {
    use crate::{TxTimestampOutcome, TxTimestampSource::Hardware, TxTimestampStage::*};
    for iss in [100, u32::MAX - 3] {
        let mut cfg = config(16, 8);
        cfg.nagle = false;
        let (mut a, _) = pair(cfg, iss);
        a.tx_timestamps.resize(6, usize::MAX).unwrap();
        let req = |cookie| TxTimestampRequest { cookie, scheduled: true, hardware_transmit: true, acknowledged: true, ..Default::default() };
        a.write_with_timestamp(b"abcdefgh", false, false, None, req(10)).unwrap();
        a.write_with_timestamp(b"ijklmnop", false, false, None, req(20)).unwrap();
        packet(&mut a, 40);
        let original_range = a.last_output_range.unwrap();
        assert_eq!(original_range, TxStreamRange { start: 0, end: 8 });
        let base = Seq(iss).wrapping_add(1);
        ack_a(&mut a, 41, base, 8);
        assert_eq!((a.flush(), a.send.len()), (Ok(8), 8));
        assert_eq!(a.write_with_timestamp(b"QRSTUVWX", false, false, None, req(30)), Err(Error::WouldBlock));
        let ev = a.tx_timestamps.next().unwrap();
        assert_eq!((ev.cookie, ev.stage), (10, Scheduled));
        for stage in [Scheduled, Transmit, Acknowledged] {
            let ev = a.tx_timestamps.next().unwrap();
            assert_eq!((ev.cookie, ev.target, ev.stage, ev.outcome), (20, 15, stage, TxTimestampOutcome::Cancelled));
        }
        assert_eq!((a.tx_timestamps.next(), a.write_with_timestamp(b"QRSTUVWX", false, false, None, req(30))), (None, Ok(8)));
        let clock = TxTimestampClock::DeviceTicks { identity: 7, units_per_second: None };
        a.tx_timestamps.observe(original_range, Transmit, Hardware, 123, clock);
        let ev = a.tx_timestamps.next().unwrap();
        assert_eq!(((ev.cookie, ev.target, ev.stage), a.tx_timestamps.next()), ((10, 7, Transmit), None));
        ack_a(&mut a, 50, base.wrapping_add(8), 16);
        assert_eq!(a.tx_timestamps.next().unwrap().cookie, 10);
        let _raw = packet(&mut a, 60); let seg = seg_a(&_raw);
        let replacement_range = a.last_output_range.unwrap();
        assert_eq!((seg.header.sequence, seg.payload, replacement_range), (base.wrapping_add(8).0, &b"QRSTUVWX"[..], TxStreamRange { start: 8, end: 16 }));
        let ev = a.tx_timestamps.next().unwrap();
        assert_eq!((ev.cookie, ev.target, ev.stage), (30, 15, Scheduled));
        ack_a(&mut a, 70, base.wrapping_add(16), 16);
        assert_eq!(a.tx_timestamps.next().unwrap().cookie, 30);
        a.tx_timestamps.observe(original_range, Transmit, Hardware, 124, clock);
        assert_eq!(a.tx_timestamps.next(), None);
        a.tx_timestamps.observe(replacement_range, Transmit, Hardware, 125, clock);
        assert_eq!((a.tx_timestamps.next().unwrap().cookie, a.tx_timestamps.next(), a.acknowledged()), (30, None, 16));
        a.tx_timestamps.resize(0, 0).unwrap();
    }
}

#[test]
fn tx_timestamp_write_error_lowat_eor_and_cursor_exhaustion_rollback() {
    let mut cfg = config(16, 8);
    cfg.nagle = false;
    let (mut a, _) = pair(cfg, 100);
    let request = TxTimestampRequest { cookie: 1, scheduled: true, ..Default::default() };
    a.tx_timestamps.resize(2, usize::MAX).unwrap();
    assert_eq!(a.write_with_timestamp(b"", true, true, Some(0), request), Ok(0));
    assert_eq!(a.write_with_timestamp(b"abc", true, true, Some(1), request), Ok(1));
    assert_eq!(a.write_with_timestamp(b"xyz", false, false, Some(1), request), Err(Error::WouldBlock));
    a.tx_timestamps.resize(1, usize::MAX).unwrap();
    a.tx_timestamps.cancel_from(0);
    a.tx_timestamps.next().unwrap();
    a.shutdown().unwrap();
    assert_eq!(a.write_with_timestamp(b"x", false, false, None, request), Err(Error::InvalidState));
    a.tx_timestamps.resize(0, 0).unwrap();

    let (mut a, _) = pair(config(8, 4), 100);
    a.tx_timestamps.resize(1, usize::MAX).unwrap();
    a.acknowledged = u64::MAX - 2;
    assert_eq!(a.write_with_timestamp(b"abc", false, false, None, request), Ok(2));
    packet(&mut a, 40);
    assert_eq!((a.tx_timestamps.next().unwrap().target, a.last_output_range.unwrap().end), (u64::MAX - 1, u64::MAX));
    assert_eq!(a.write_with_timestamp(b"x", false, false, None, request), Err(Error::WouldBlock));
    a.tx_timestamps.resize(0, 0).unwrap();
}
#[path = "connection_rx_tests.rs"]
mod rx_metadata;

#[test]
fn receive_space_due_at_the_largest_receiver_rtt() {
    for ticks_per_us in [1, 1_000] {
        let mut cfg = config(4_096, 512);
        cfg.receive_capacity_max = 65_536;
        cfg.timebase.units_per_second = 1_000_000 * ticks_per_us;
        let start = 37;
        let mut c = Connection::active(tuple(), cfg, 100, start).unwrap();
        assert!(!c.receive_space_adjust_due());
        c.rcv_rtt_update(u32::MAX, true);
        assert_eq!(c.rcv_rtt_us8, u32::MAX);
        assert!(!c.receive_space_adjust_due());
        let deadline = start + 536_870_911 * ticks_per_us;
        c.update_time(deadline - 1).unwrap();
        assert!(!c.receive_space_adjust_due());
        c.update_time(deadline).unwrap();
        assert!(c.receive_space_adjust_due());
    }
}

#[test]
fn update_time_processes_each_instant_once() {
    let (mut a, _) = pair(ConnectionConfig { timestamps: true, ..config(256, 64) }, 100);
    a.write(b"old").unwrap();
    packet(&mut a, 1_999);
    let (sample, sent, ticks) = (a.sample, a.last_timestamp_sent_at, a.transport_ticks);
    assert!(sample.is_some() && sent.is_some());
    for _ in 0..3 {
        a.update_time(1_999).unwrap();
        assert_eq!((a.now, a.transport_ticks), (1_999, ticks));
    }
    let boundary = 1_999 + ((1u64 << 31) - 1) * 1_000;
    a.update_time(boundary).unwrap();
    let ticks = a.transport_ticks;
    assert_ne!(ticks, [0; 3]);
    a.update_time(boundary).unwrap();
    assert_eq!((a.sample, a.last_timestamp_sent_at, a.transport_ticks), (sample, sent, ticks));
    a.update_time(boundary + 1).unwrap();
    assert_eq!((a.sample, a.last_timestamp_sent_at, a.update_time(boundary)), (None, None, Err(Error::TimeWentBackwards)));
}

#[test]
fn read_window_update_handles_eof_and_ack_pending_states() {
    let (mut a, mut b) = pair(config(256, 64), 100);
    a.write(&[7; 256]).unwrap();
    for _ in 0..4 { deliver(&mut a, &mut b, 200); }
    deliver(&mut b, &mut a, 200);
    assert_eq!((b.ack_pending, b.ack_deadline), (false, None));
    b.immediate_ack();
    assert_eq!(b.read_stream(&mut [0; 64]), Ok((64, false, b.receive.storage())));
    assert_eq!((b.ack_pending, b.ack_deadline), (true, None));
    (b.ack_pending, b.ack_deadline) = (true, Some(50_000));
    assert_eq!(b.read_stream(&mut [0; 192]), Ok((192, true, b.receive.storage())));
    assert_eq!((b.ack_pending, b.ack_deadline), (true, None));
    deliver(&mut b, &mut a, 300);
    a.write(&[9; 128]).unwrap();
    a.shutdown().unwrap();
    let mut out = vec![0; 65535];
    while let Some(len) = a.transmit(400, &mut out).unwrap() { b.input(400, &seg_a(&out[..len])).unwrap(); }
    assert!(b.receive.eof());
    deliver(&mut b, &mut a, 400);
    assert_eq!((b.ack_pending, b.ack_deadline), (false, None));
    assert_eq!(b.read_stream(&mut [0; 128]), Ok((128, false, b.receive.storage())));
    assert_eq!((b.ack_pending, b.ack_deadline), (false, None));
}

// The right edge the window rule may offer: `clamp` bytes past the read
// point. The receive ring that once backed every offered edge, and whose
// right edge the tests compared with it, went in n0bw stage 1; in these
// fixed-size connections the ring's right edge was this bound.
fn window_bound(b: &Connection, clamp: usize) -> Seq {
    let held = b.receive.readable() as u32 + u32::from(b.receive.eof());
    b.receive
        .next()
        .wrapping_add(held.wrapping_neg())
        .wrapping_add(clamp as u32)
}

