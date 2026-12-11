use super::*;
use crate::test_support::{ip_meta, seg_hdr, tuple_v4};

fn controller(recovery: RecoveryAlgorithm, mss: u32) -> Congestion {
    Congestion::new(mss, recovery, InitialWindow::Iw10, Seq(u32::MAX))
        .with_congestion(CongestionAlgorithm::Cubic, CallerTimebase::default())
}

fn ca(recovery: RecoveryAlgorithm, base: Seq) -> (Congestion, Seq) {
    let mut c = controller(recovery, 1000);
    let first = base.wrapping_add(10_000);
    c.on_data_sent(0, 10_000, first, false);
    assert!(c.on_ecn(base, 10_000, first));
    c.prepare_ack(100_000, Some(100_000), first, 10_000, MAX_WINDOW);
    c.on_ack_with_ecn(first, 10_000, 0, true, None);
    let (flight, next) = (c.cwnd(), first.wrapping_add(c.cwnd()));
    c.on_data_sent(200_000, flight, next, false);
    c.prepare_ack(300_000, Some(100_000), next, flight, MAX_WINDOW);
    c.on_ack(next, flight, 0);
    assert!(c.cwnd() > c.ssthresh && c.congestion_avoidance && c.hystart.is_none());
    (c, next)
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.1.2
//= type=test
//= reason=CUBIC ECN/TLP/loss beta thresholds, wrap, shared epoch guards and one-MSS/repeated-head timeout values asserted for both recovery selectors.
//# *  _ssthresh_: Current slow start threshold in segments.
//= https://www.rfc-editor.org/rfc/rfc9438#section-3.1
//= type=test
//= reason=CUBIC ECN/TLP/loss beta thresholds, wrap, shared epoch guards and one-MSS/repeated-head timeout values asserted for both recovery selectors.
//# After a window reduction in response to a congestion event detected
//# by duplicate acknowledgments (ACKs), Explicit Congestion
//# Notification-Echo (ECN-Echo (ECE)) ACKs [RFC3168], RACK-TLP for TCP
//# [RFC8985], or QUIC loss detection [RFC9002], CUBIC remembers the
//# congestion window size at which it received the congestion event and
//# performs a multiplicative decrease of the congestion window.
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.8
//= type=test
//= reason=CUBIC ECN/TLP/loss beta thresholds, wrap, shared epoch guards and one-MSS/repeated-head timeout values asserted for both recovery selectors.
//# In the case of a timeout, CUBIC follows Reno to reduce _cwnd_
//# [RFC5681] but sets _ssthresh_ using β__cubic_ (same as in
//# Section 4.6) in a way that is different from Reno TCP [RFC5681].
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.6
//= type=test
//= reason=CUBIC ECN/TLP/loss beta thresholds, wrap, shared epoch guards and one-MSS/repeated-head timeout values asserted for both recovery selectors.
//# The parameter β__cubic_ SHOULD be set to 0.7, which is different from
//# the multiplicative decrease factor used in [RFC5681] (and [RFC6675])
//# during fast recovery.
fn cubic_ecn_loss_tlp_and_rto_share_existing_epoch_guards() {
    assert_eq!(CongestionAlgorithm::default(), CongestionAlgorithm::Reno);
    for recovery in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
        let (mut cubic, mut reno) = (controller(recovery, 1000), Congestion::new(1000, recovery, InitialWindow::Iw10, Seq(u32::MAX)));
        for c in [&mut cubic, &mut reno] {
            for d in 1..=3 { assert_eq!(c.on_duplicate_ack(Seq(1), 10_000, Seq(10_001), false), d == 3); }
        }
        assert_eq!((cubic.ssthresh, cubic.cwnd, reno.ssthresh, reno.cwnd), (7000, 10_000, 5000, 8000));
        let nr = recovery == RecoveryAlgorithm::NewReno;
        assert_eq!((cubic.on_ack(Seq(1001), 1000, 9000), cubic.cwnd), (nr, if nr { 10_000 } else { 7000 }));
        assert_eq!((cubic.on_ack(Seq(10_001), 9000, 0), cubic.cwnd), (false, if nr { 2000 } else { 7000 }));

        for base in [Seq(1), Seq(u32::MAX - 4999)] {
            let end = base.wrapping_add(10_000);
            let mut c = controller(recovery, 1000);
            assert!(!c.in_ecn_response(base) && c.on_ecn(base, 10_000, end) && c.in_ecn_response(base) && (c.cwnd, c.ssthresh) == (7000, 7000));
            assert!(!c.on_ecn(end, 7000, end) && c.on_sack_recovery(base, 7000, end) && c.ssthresh == 7000 && c.in_recovery());
            c.on_timeout(7000, end); assert!((c.cwnd, c.ssthresh) == (1000, 7000) && !c.in_ecn_response(base));
            c.on_timeout(3000, end); assert_eq!(c.ssthresh, 7000);

            let mut c = controller(recovery, 1000);
            assert!(c.on_tlp_repair(base, 10_000, end) && (c.cwnd, c.ssthresh) == (7000, 7000) && !c.on_tlp_repair(base, 10_000, end) && c.on_sack_recovery(base, 10_000, end) && c.ssthresh == 7000);
            c.on_retransmit(base.wrapping_add(1000));
            c.on_timeout(10_000, end); assert_eq!((c.cwnd, c.ssthresh), (1000, 4900));
            c.on_timeout(2000, end); assert_eq!(c.ssthresh, 4900);

            let mut c = controller(recovery, 1000);
            c.on_timeout(10_000, end); assert_eq!((c.cwnd, c.ssthresh), (1000, 7000));
            c.on_timeout(2000, end); assert_eq!(c.ssthresh, 7000);
            c.on_ack(end, 10_000, 0);
            c.on_timeout(20_000, end.wrapping_add(20_000)); assert_eq!((c.cwnd, c.ssthresh), (1000, 14_000));
        }
    }
    for end in [Seq(100), Seq(u32::MAX), Seq(0)] {
        let base = Seq(end.0.wrapping_sub(100));
        let mut c = controller(RecoveryAlgorithm::NewReno, 1000);
        assert!(!c.in_ecn_response(base) && c.on_ecn(base, 10_000, end));
        for (ack, act) in [(base, true), (end, true), (end.wrapping_add(1), false), (end.wrapping_add(1 << 31), true)] {
            assert_eq!((c.in_ecn_response(ack), c.ecn_end), (act, Some(end)));
        }
        assert!(c.on_sack_recovery(base, 7000, end.wrapping_add(1)));
        c.on_ack(end.wrapping_add(1), 101, 0);
        assert!(!c.in_recovery() && c.ecn_end == Some(end) && !c.in_ecn_response(end.wrapping_add(1)));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.6
//= type=test
//= reason=Successive distinct ECE flights reduce to one-MSS cwnd with two-MSS threshold and no ECE ACK growth.
//# Note that CUBIC MUST continue to reduce _cwnd_ in response to
//# congestion events detected by ECN-Echo ACKs until it reaches a value
//# of 1 SMSS.
fn cubic_ecn_one_mss_floor_no_ece_growth_and_idle_restart() {
    let mut c = controller(RecoveryAlgorithm::NewReno, 1000);
    let (mut ack, mut flight) = (Seq(1), 10_000);
    for _ in 0..10 {
        let end = ack.wrapping_add(flight);
        c.on_data_sent(0, flight, end, false);
        assert!(c.on_ecn(ack, flight, end) && c.cwnd >= 1000 && c.ssthresh >= 2000);
        let before = c.cwnd;
        c.prepare_ack(1, Some(1), end, flight, MAX_WINDOW);
        c.on_ack_with_ecn(end, flight, 0, true, None);
        assert_eq!(c.cwnd, before);
        (ack, flight) = (end.wrapping_add(1), c.cwnd);
    }
    assert_eq!((c.cwnd, c.ssthresh), (1000, 2000));
    c.restart_after_idle(c.initial_window());
    assert_eq!(c.cwnd, 1000);

    let mut c = controller(RecoveryAlgorithm::NewReno, 1000);
    c.on_timeout(10_000, Seq(10_001));
    c.set_mss(500); assert_eq!((c.cwnd, c.ssthresh), (500, 3500));
    c.set_mss(1000); assert_eq!((c.cwnd, c.ssthresh), (1000, 3500));
    c.prepare_ack(100, Some(100), Seq(1001), 1000, MAX_WINDOW); c.on_ack(Seq(1001), 1000, 0);
    assert_eq!(c.cwnd, 1000);
    c.on_data_sent(200, 1000, Seq(2001), false);
    c.prepare_ack(300, Some(100), Seq(2001), 1000, MAX_WINDOW); c.on_ack(Seq(2001), 1000, 0);
    c.restart_after_idle(c.initial_window());
    assert_eq!(c.cwnd, 2000);
    for mss in [1, 1000, u32::MAX] {
        let mut c = controller(RecoveryAlgorithm::Reno, mss);
        c.on_data_sent(u64::MAX - 1, u32::MAX, Seq(u32::MAX), false);
        c.prepare_ack(u64::MAX, Some(u64::MAX), Seq(u32::MAX), u32::MAX, MAX_WINDOW);
        c.on_ack(Seq(u32::MAX), u32::MAX, 0); c.on_timeout(u32::MAX, Seq(0)); c.set_mss(u32::MAX);
        assert_eq!((c.cwnd, c.ssthresh), (MAX_WINDOW, MAX_WINDOW));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.10
//= type=test
//= reason=Lossless controller startup completes CSS then remains CA at cwnd=ssthresh; next full-flight ACK does not restart SS.
//# When CUBIC uses HyStart++ [RFC9406], it may exit the first slow start
//# without incurring any packet loss and thus _W_max_ is undefined.  In
//# this special case, CUBIC sets _cwnd_prior = cwnd_ and switches to
//# congestion avoidance.  It then increases its congestion window size
//# using Figure 1, where _t_ is the elapsed time since the beginning of
//# the current congestion avoidance stage, _K_ is set to 0, and _W_max_
//# is set to the congestion window size at the beginning of the current
//# congestion avoidance stage.
fn hystart_exit_is_authoritative_and_congestion_disables_initial_startup() {
    let mut c = controller(RecoveryAlgorithm::Reno, 1000);
    let mut base = Seq(u32::MAX - 4000);
    for round in 0..6 {
        let end = base.wrapping_add(10_000);
        c.on_data_sent(round * 200_000, c.cwnd(), end, false);
        for n in 1..=10 {
            let ack = base.wrapping_add(n * 1000);
            c.prepare_ack(round * 200_000 + 100_000, Some(100_000), ack, 1000, MAX_WINDOW);
            c.on_ack_with_ecn(ack, 1000, (10 - n) * 1000, false, Some(StartupAck { rtt: Some(if round == 0 { 100_000 } else { 113_000 }), snd_nxt: end, paced: false }));
        }
        base = end;
    }
    assert!(c.hystart.is_none() && c.congestion_avoidance && c.cwnd == c.ssthresh);
    let before = c.cwnd;
    c.on_data_sent(1_300_000, before, base.wrapping_add(before), false);
    c.prepare_ack(1_400_000, Some(100_000), base.wrapping_add(1000), 1000, MAX_WINDOW);
    c.on_ack(base.wrapping_add(1000), 1000, before - 1000);
    assert!(c.cwnd < before + 1000);
    for ecn in [false, true] {
        let mut c = controller(RecoveryAlgorithm::Reno, 1000);
        if ecn { c.on_ecn(Seq(1), 10_000, Seq(10_001)); assert!((c.cwnd, c.ssthresh) == (7000, 7000) && c.congestion_avoidance); }
        else { c.on_timeout(10_000, Seq(10_001)); assert!((c.cwnd, c.ssthresh) == (1000, 7000) && !c.congestion_avoidance); }
        c.restart_after_idle(c.initial_window());
        assert!(c.hystart.is_none());
    }
    assert!(controller(RecoveryAlgorithm::Reno, 1000).with_cubic_hystart(false).hystart.is_none());
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.8
//= type=test
//= reason=Controller ACKs traverse post-RTO standard SS including equality; first CA ACK initializes K=0,W_max=W_est origin8000 and uses prior-cwnd alpha9/17.
//# During the first congestion avoidance stage after a timeout, CUBIC
//# increases its congestion window size using Figure 1, where _t_ is the
//# elapsed time since the beginning of the current congestion avoidance
//# stage, _K_ is set to 0, and _W_max_ is set to the congestion window
//# size at the beginning of the current congestion avoidance stage.
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.8
//= type=test
//= reason=Controller ACKs traverse post-RTO standard SS including equality; first CA ACK initializes K=0,W_max=W_est origin8000 and uses prior-cwnd alpha9/17.
//# In
//# addition, for the Reno-friendly region, _W_est_ SHOULD be set to the
//# congestion window size at the beginning of the current congestion
//# avoidance stage.
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.10
//= type=test
//= reason=Controller ACKs traverse post-RTO standard SS including equality; first CA ACK initializes K=0,W_max=W_est origin8000 and uses prior-cwnd alpha9/17.
//# When _cwnd_ is no more than _ssthresh_, CUBIC MUST employ a slow
//# start algorithm.
fn first_ca_ack_after_timeout_uses_standard_ss_epoch_origin() {
    let mut c = controller(RecoveryAlgorithm::Reno, 1000);
    c.on_timeout(10_000, Seq(10_000));
    let mut base = Seq(10_001);
    for n in 1..=7 {
        let (before, end) = (c.cwnd, base.wrapping_add(c.cwnd));
        c.on_data_sent(n * 200_000, before, end, false);
        c.prepare_ack(n * 200_000 + 100_000, Some(100_000), end, before, MAX_WINDOW);
        c.on_ack(end, before, 0);
        assert!(c.cwnd == before + 1000 && c.hystart.is_none());
        base = end;
    }
    assert_eq!(c.cwnd, 8000);
    c.on_data_sent(1_600_000, 8000, base.wrapping_add(8000), false);
    c.prepare_ack(1_700_000, Some(100_000), base.wrapping_add(1000), 1000, MAX_WINDOW);
    c.on_ack(base.wrapping_add(1000), 1000, 7000);
    let state = alloc::format!("{:?}", c.cubic.as_ref().unwrap());
    assert!(c.cwnd == 8066 && ["w_max: 8000,", "k: 0,", "epoch: true,", "elapsed: 0,"].iter().all(|f| state.contains(f)));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.2
//= type=test
//= reason=Real encoded/parsed TCP flights, partial ACKs and no-output/delayed-short-suffix gaps retain exact historical ACK growth7075/7150/7520 instead of aging the cubic curve; sequence wrap included. Controller test separately asserts frozen elapsed and full-flight refill resumption in us/ns.
//# The elapsed time _t_ in Figure 1 MUST NOT include periods during
//# which _cwnd_ has not been updated due to application-limited behavior
//# (see Section 5.8).
fn wire_partial_ack_gap_and_delayed_suffix_keep_historical_growth() {
    use crate::{ConnectionConfig, State, connection::Connection, wire};
    for recovery in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
        for scale in [1u64, 1000] {
            for suffix in [0, 500] {
                let mut c = Congestion::new(1000, recovery, InitialWindow::Iw10, Seq(u32::MAX))
                    .with_congestion(CongestionAlgorithm::Cubic, CallerTimebase { units_per_second: 1_000_000 * scale, ..Default::default() });
                assert!(c.on_ecn(Seq(0), 10_000, Seq(10_000)));
                c.on_data_sent(0, 7000, Seq(7000), false);
                c.prepare_ack(100_000 * scale, Some(100_000 * scale), Seq(1000), 1000, MAX_WINDOW);
                c.on_ack(Seq(1000), 1000, 6000);
                if suffix != 0 { c.on_data_sent(600_000 * scale, 6000 + suffix, Seq(7000 + suffix), false); }
                c.prepare_ack(700_000 * scale, Some(100_000 * scale), Seq(2000), 1000, MAX_WINDOW);
                assert_eq!((c.cwnd(), c.cubic.as_ref().unwrap().slow_start_acked()), (7075, 1000));
                c.on_ack(Seq(2000), 1000, 5000 + suffix);
                assert!(c.cwnd() == 7150 && alloc::format!("{:?}", c.cubic.as_ref().unwrap()).contains("elapsed: 0,"));
                c.prepare_ack(800_000 * scale, Some(100_000 * scale), Seq(7000 + suffix), 5000 + suffix, MAX_WINDOW);
                assert_eq!(c.cubic.as_ref().unwrap().slow_start_acked(), 5000);
                c.on_ack(Seq(7000 + suffix), 5000 + suffix, 0);
                assert_eq!(c.cwnd(), 7520);
                c.on_data_sent(900_000 * scale, c.cwnd(), Seq(7000 + suffix + c.cwnd()), false);
                c.prepare_ack(1_000_000 * scale, Some(100_000 * scale), Seq(8000 + suffix), 1000, MAX_WINDOW);
                c.on_ack(Seq(8000 + suffix), 1000, 6520);
                assert!(alloc::format!("{:?}", c.cubic.as_ref().unwrap()).contains(&alloc::format!("elapsed: {},", 100_000 * scale)));
            }
        }
    }
    for iss in [0, u32::MAX - 12_000] {
        for suffix in [0, 500] {
            let tuple = tuple_v4(1000, 2000);
            let (out_ip, in_ip) = (ip_meta(tuple.local.ip(), tuple.remote.ip()), ip_meta(tuple.remote.ip(), tuple.local.ip()));
            let mut a = Connection::active(tuple, ConnectionConfig {
                congestion_algorithm: CongestionAlgorithm::Cubic, initial_window: InitialWindow::Iw10, mss: 1000,
                send_capacity: 32_000, receive_capacity: 32_000, ecn: true, nagle: false, timestamps: false, prr_pacing: false, ..Default::default()
            }, iss, 0).unwrap();
            let feed = |a: &mut Connection, now, ack: Seq, flags| {
                let mut b = [0; 64];
                let n = wire::encode(in_ip, seg_hdr(2000, 1000, if flags & wire::SYN != 0 { 901 } else { 902 }, ack.0, flags, 32_000), if flags & wire::SYN != 0 { &[2, 4, 3, 232] } else { &[] }, &[], &mut b).unwrap();
                a.input(now, &wire::parse(in_ip, &b[..n]).unwrap()).unwrap();
            };
            let mut out = [0; 1500];
            a.transmit(0, &mut out).unwrap().unwrap();
            feed(&mut a, 20, Seq(iss).wrapping_add(1), wire::SYN | wire::ACK | wire::ECE);
            assert_eq!(a.state(), State::Established);
            a.transmit(30, &mut out).unwrap().unwrap();
            a.write(&[0x55; 10_000]).unwrap();
            for n in 0..10 {
                let l = a.transmit(1000, &mut out).unwrap().unwrap();
                let s = wire::parse(out_ip, &out[..l]).unwrap();
                assert_eq!((s.payload.len(), s.header.sequence), (1000, iss.wrapping_add(1 + n * 1000)));
            }
            let base = Seq(iss).wrapping_add(10_001);
            feed(&mut a, 50_000, base, wire::ACK | wire::ECE);
            assert_eq!(a.transport_info().cwnd, 7000);
            a.write(&[0x66; 7000]).unwrap();
            for n in 0..7 {
                let l = a.transmit(100_000, &mut out).unwrap().unwrap();
                assert_eq!(wire::parse(out_ip, &out[..l]).unwrap().header.sequence, base.wrapping_add(n * 1000).0);
            }
            feed(&mut a, 200_000, base.wrapping_add(1000), wire::ACK);
            assert_eq!(a.transport_info().cwnd, 7075);
            if suffix != 0 {
                a.write(&[0x77; 500]).unwrap();
                let l = a.transmit(500_000, &mut out).unwrap().unwrap();
                let s = wire::parse(out_ip, &out[..l]).unwrap();
                assert_eq!((s.header.sequence, s.payload.len()), (base.wrapping_add(7000).0, 500));
            }
            feed(&mut a, 600_000, base.wrapping_add(2000), wire::ACK);
            assert_eq!(a.transport_info().cwnd, 7150);
            feed(&mut a, 700_000, base.wrapping_add(7000 + suffix), wire::ACK);
            assert_eq!(a.transport_info().cwnd, 7520);
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.1.2
//= type=test
//= reason=Small-flight loss retains its two-SMSS floor; ECN uses prior logical cwnd (7000 from 10000) rather than underfilled flight. Successive-event test separately asserts the one-SMSS ECN floor. Saved pre-event cwnd/W_max are unchanged.
//# *  _cwnd_: Current congestion window in segments.
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.6
//= type=test
//= reason=Small-flight loss retains its two-SMSS floor; ECN uses prior logical cwnd (7000 from 10000) rather than underfilled flight. Successive-event test separately asserts the one-SMSS ECN floor. Saved pre-event cwnd/W_max are unchanged.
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
fn cubic_loss_and_ecn_floors_save_pre_event_window() {
    for ecn in [false, true] {
        let mut c = controller(RecoveryAlgorithm::Reno, 1000);
        assert!(if ecn { c.on_ecn(Seq(1), 500, Seq(501)) } else { c.on_sack_recovery(Seq(1), 500, Seq(501)) });
        let st = alloc::format!("{:?}", c.cubic.as_ref().unwrap());
        assert_eq!((c.ssthresh, c.cwnd), if ecn { (7000, 7000) } else { (2000, 2000) });
        assert!(st.contains("cwnd_prior: 10000,") && st.contains("w_max: 10000,"));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.6
//= type=test
//= reason=Initial CUBIC window remains10000 after an underfilled4000-byte flight or receiver-window5000 prevents growth on an otherwise eligible ACK. Subsequent real duplicate-ACK entry reduces that guarded window to7000 for Reno/NewReno recovery; the wire-level fr4 regression separately asserts actual byte PRR/repair admission.
//# Implementations
//# that use _cwnd_ MUST use other measures to prevent _cwnd_ from
//# growing when the volume of bytes in flight is smaller than
//# _cwnd_.
fn cubic_no_sack_cwnd_basis_keeps_app_and_receiver_growth_guards() {
    for recovery in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
        for rcv_lim in [false, true] {
            let mut c = controller(recovery, 1000);
            let (flight, end) = if rcv_lim { (10_000, Seq(10_001)) } else { (4000, Seq(4001)) };
            c.on_data_sent(100, flight, end, false);
            c.prepare_ack(200, Some(100), end, flight, if rcv_lim { 5000 } else { MAX_WINDOW });
            assert!(!c.on_ack_with_ecn(end, flight, 0, false, Some(StartupAck { rtt: Some(100), snd_nxt: end, paced: false })) && c.cwnd() == 10_000);
            for d in 1..=3 { assert_eq!(c.on_duplicate_ack(end, 4000, end.wrapping_add(4000), false), d == 3); }
            assert_eq!((c.ssthresh(), c.recovery_target()), (7000, 7000));
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc9438#section-4.10
//= type=test
//= reason=Real controller sends/ACKs/ECN reach CA; actual idle decreases below/equal/above threshold select standard SS only where required, including a4k final cap below IW10, wrap and both recovery selectors. Separate vectors protect active loss, ECN PRR, pending probe response and unchanged windows.
//# When _cwnd_ is no more than _ssthresh_, CUBIC MUST employ a slow
//# start algorithm.
#[test]
fn idle_final_window_selects_ss_below_and_at_threshold_only_after_actual_drop() {
    for recovery in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
        for base in [Seq(1), Seq(u32::MAX - 20_000)] {
            for rel in [-1, 0, 1] {
                let (mut c, ack) = ca(recovery, base);
                let (thresh, before) = (c.ssthresh, c.cwnd());
                let win = match rel { -1 => 4000, 0 => thresh, _ => thresh + 1 };
                assert!(win < before && before < c.initial_window());
                let m = (c.recover, c.initial_recover, c.ecn_end, c.tlp_reduction_end);
                c.restart_after_idle(win);
                assert_eq!((c.cwnd(), c.ssthresh, c.congestion_avoidance, c.hystart.is_none(), (c.recover, c.initial_recover, c.ecn_end, c.tlp_reduction_end)), (win, thresh, rel > 0, true, m));
                c.on_data_sent(400_000, win, ack.wrapping_add(win), false);
                c.prepare_ack(500_000, Some(100_000), ack.wrapping_add(2000), 2000, MAX_WINDOW);
                c.on_ack(ack.wrapping_add(2000), 2000, win - 2000);
                if rel <= 0 { assert_eq!(c.cwnd(), win + 1000); } else { assert!(c.cwnd() <= win + 500); }
            }
        }
        let (mut c, _) = ca(recovery, Seq(1));
        let before = c.cwnd();
        c.restart_after_idle(c.initial_window());
        assert!(c.cwnd() == before && c.congestion_avoidance && c.hystart.is_none());
        c.limit_restart(4000);
        assert!(c.cwnd() < c.ssthresh && c.congestion_avoidance);
        for ecn in [false, true] {
            let (mut c, ack) = ca(recovery, Seq(1));
            let (f, end) = (c.cwnd(), ack.wrapping_add(c.cwnd()));
            c.on_data_sent(400_000, f, end, false);
            assert!(if ecn { c.on_ecn(ack, f, end) && c.start_ecn_prr(end, f, c.cwnd(), 1000) } else { c.on_sack_recovery(ack, f, end) });
            let (prot, adm) = ((c.in_recovery(), c.ecn_prr_end(), c.recover, c.ssthresh), c.cwnd());
            c.restart_after_idle(1000);
            assert_eq!((c.unsuppressed_cwnd(), c.cwnd(), c.congestion_avoidance, (c.in_recovery(), c.ecn_prr_end(), c.recover, c.ssthresh)), (1000, if ecn { adm } else { 1000 }, true, prot));
        }
        let mut c = Congestion::new(1000, recovery, InitialWindow::Iw10, Seq(u32::MAX));
        assert!(c.on_sack_recovery(Seq(1), 10_000, Seq(10_001)));
        c.on_ack(Seq(10_001), 10_000, 0);
        let (thresh, mut ack, mut now) = (c.ssthresh(), Seq(10_001), 100_000);
        while c.cwnd() <= thresh {
            let (f, end) = (c.cwnd(), ack.wrapping_add(c.cwnd()));
            c.on_data_sent(now, f, end, false); c.prepare_ack(now + 100_000, Some(100_000), end, f, MAX_WINDOW); c.on_ack(end, f, 0);
            (ack, now) = (end, now + 200_000);
        }
        c.restart_after_idle(4000);
        assert!(c.cwnd() == 4000 && !c.congestion_avoidance);
        c.on_data_sent(now, 4000, ack.wrapping_add(4000), false);
        c.on_ack(ack.wrapping_add(2000), 2000, 2000);
        assert_eq!((c.cwnd(), c.ssthresh()), (5000, thresh));
    }
    let (mut c, ack) = ca(RecoveryAlgorithm::NewReno, Seq(1));
    let (f, end) = (c.cwnd(), ack.wrapping_add(c.cwnd()));
    c.on_data_sent(400_000, f, end, false);
    assert!(c.on_sack_recovery_with_probe(ack, f, end, Some(ack)));
    c.on_ack(end, f, 0);
    let adm = c.cwnd();
    c.restart_after_idle(1000);
    assert_eq!((c.unsuppressed_cwnd(), c.cwnd(), c.congestion_avoidance, c.pending_probe_response()), (1000, adm, true, Some(ack)));
}

//= https://www.rfc-editor.org/rfc/rfc9406#section-4.3
//= type=test
//= reason=Post-RTO idle does not recreate HyStart; a full-window acknowledged flight grows by one MSS using standard SS. Real-wire completed-HyStart idle regression separately verifies the same restart growth.
//# An implementation SHOULD use HyStart++ only for the initial slow
//# start (when the ssthresh is at its initial value of arbitrarily high
//# per [RFC5681]) and fall back to using standard slow start for the
//# remainder of the connection lifetime.
#[test]
fn idle_after_timeout_keeps_standard_ss_without_new_hystart() {
    for recovery in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
        let mut c = controller(recovery, 1000);
        c.on_timeout(10_000, Seq(10_001));
        c.restart_after_idle(c.initial_window());
        assert!(c.cwnd() == 1000 && c.hystart.is_none() && !c.congestion_avoidance);
        c.on_data_sent(200_000, 1000, Seq(11_001), false);
        c.prepare_ack(300_000, Some(100_000), Seq(11_001), 1000, MAX_WINDOW);
        c.on_ack(Seq(11_001), 1000, 0);
        assert_eq!(c.cwnd(), 2000);
    }
}
