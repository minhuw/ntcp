// Tier-1 TCP core standards unit tests:
// - draft-ietf-ccwg-ratelimited-increase (-11) (Reno & CUBIC)
// - RFC 8511 Alternative Backoff with ECN (ABE)
// - RFC 5682 F-RTO (Basic §2 + SACK-Enhanced §3)
// - RFC 3708 D-SACK Spurious Retransmit Undo (§3 Rules A.1-A.4 & B)
// - RFC 4015 §3 Step 9 Congestion Control Undo (incl. RACK unmark, ECN block, CUBIC snapshot)
// - draft-ietf-tcpm-tcp-ghost-acks (-10)
// - RFC 8961 (BCP 233) §4 all 7 time-based loss detection invariants
use super::*;

#[test]
fn reno_ratelimited_increase_bounds_app_and_rwnd_limited_ss_and_ca() {
    // Compare ratelimited_increase=true vs false under identical app-limited Reno Slow Start.
    let cfg_limited = ConnectionConfig {
        ratelimited_increase: true,
        nagle: false,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };
    let cfg_classic = ConnectionConfig {
        ratelimited_increase: false,
        ..cfg_limited.clone()
    };
    let (mut lim, _) = pair(cfg_limited.clone(), 100);
    let (mut cls, _) = pair(cfg_classic, 100);
    // Initial window is 4*MSS = 4000; maxFS is floored at initcwnd = 4000 -> SS cap = 2*maxFS = 8000.
    assert_eq!(lim.congestion.cwnd(), 4000);
    let mut now = 40u64;
    for _ in 0..20 {
        send_w(&mut lim, now, &[1; 1000]);
        ack_nxt(&mut lim, now + 10, 65_535);
        send_w(&mut cls, now, &[1; 1000]);
        ack_nxt(&mut cls, now + 10, 65_535);
        now += 20;
    }
    assert_eq!(lim.congestion.cwnd(), 8000, "app-limited Reno SS must cap at 2 * maxFS");
    assert!(cls.congestion.cwnd() > 20_000, "classic Reno without knob retains legacy growth");

    // Resuming cwnd-limited transmission (FlightSize == cwnd == 8000) allows normal SS growth beyond 8000.
    send_n(&mut lim, now, 2, 8000, 8);
    assert_eq!(lim.flight(), 8000);
    ack_nxt(&mut lim, now + 10, 65_535);
    assert!(lim.congestion.cwnd() > 8000, "cwnd-limited Reno must resume SS growth");

    // rwnd-limited Slow Start: rwnd = 2000 < cwnd = 4000 -> cap stays at 2 * initcwnd = 8000.
    let (mut rlim, _) = pair(cfg_limited.clone(), u32::MAX - 5000);
    let base = rlim.snd_una;
    let w2000 = (2000u32 >> rlim.peer_scale) as u16;
    ack_a(&mut rlim, 35, base, w2000);
    assert_eq!(rlim.snd_wnd, 2000);
    rlim.write(&[3; 32_000]).unwrap();
    let mut t = 40u64;
    for _ in 0..15 {
        let mut out = [0u8; 2048];
        while rlim.transmit(t, &mut out).unwrap().is_some() {}
        assert!(rlim.flight() <= 2000);
        let high = rlim.snd_nxt;
        ack_a(&mut rlim, t + 10, high, w2000);
        t += 20;
    }
    assert_eq!(rlim.congestion.cwnd(), 8000, "rwnd-limited Reno SS must cap at 2 * maxFS");

    // Congestion Avoidance after cwnd decrease (which resets maxFS to 0):
    // app-limited CA caps at maxFS + SMSS and never inflates while cwnd >= maxFS + SMSS.
    let (mut ca, _) = pair(
        ConnectionConfig {
            ratelimited_increase: true,
            initial_window: InitialWindow::Iw10,
            nagle: false,
            delayed_ack_us: 0,
            ..config(65_536, 1000)
        },
        200,
    );
    // Send full IW10 (10_000), trigger 3 dupACKs -> ssthresh = 5000, exit recovery into CA with cwnd = 5000.
    let w_cur = 32_767u16;
    ack_una(&mut ca, 35, w_cur);
    send_n(&mut ca, 40, 4, 10_000, 10);
    let una = ca.snd_una;
    let high = ca.snd_nxt;
    for _ in 0..3 {
        ack_a(&mut ca, 50, una, w_cur);
    }
    packet(&mut ca, 51);
    ack_a(&mut ca, 60, high, w_cur);
    // NewReno enhanced recovery exit enters CA with cwnd = min(ssthresh, max(flight, SMSS) + SMSS) = 2000,
    // and maxFS was reset to 0 on the congestion cut.
    let ca_cwnd = ca.congestion.cwnd();
    assert!(ca.congestion.in_congestion_avoidance() && ca_cwnd == 2000);
    // App-limited: send only 1*MSS per RTT -> maxFS = 1000 -> cap = maxFS + SMSS = 2000 <= ca_cwnd.
    let mut t = 70u64;
    for _ in 0..20 {
        send_n(&mut ca, t, 5, 1000, 1);
        ack_nxt(&mut ca, t + 10, w_cur);
        t += 20;
    }
    assert_eq!(
        ca.congestion.cwnd(),
        ca_cwnd,
        "app-limited Reno CA must not inflate cwnd beyond maxFS + SMSS"
    );

    // rwnd-limited in CA also must not inflate cwnd (rwnd = 1000 < ca_cwnd = 2000).
    let ca_w1000 = (1000u32 >> ca.peer_scale) as u16;
    ack_nxt(&mut ca, t, ca_w1000);
    assert_eq!(ca.snd_wnd, 1000);
    ca.write(&[6; 20_000]).unwrap();
    for _ in 0..10 {
        let mut out = [0u8; 2048];
        while ca.transmit(t, &mut out).unwrap().is_some() {}
        ack_nxt(&mut ca, t + 10, ca_w1000);
        t += 20;
    }
    assert_eq!(
        ca.congestion.cwnd(),
        ca_cwnd,
        "rwnd-limited Reno CA must not inflate cwnd"
    );

    // Once rwnd opens and app fills full cwnd, Reno resumes normal CA growth (+1 MSS per RTT).
    ack_nxt(&mut ca, t, w_cur);
    t += 10;
    let mut out = [0u8; 2048];
    while ca.transmit(t, &mut out).unwrap().is_some() {}
    assert_eq!(ca.flight(), ca_cwnd);
    ack_nxt(&mut ca, t + 10, w_cur);
    assert_eq!(
        ca.congestion.cwnd(),
        ca_cwnd + 1000,
        "cwnd-limited Reno CA must resume normal +1 SMSS/RTT growth"
    );
}

#[test]
fn cubic_ratelimited_increase_bounds_ss_and_ca_without_knob() {
    // CUBIC enforces draft-ietf-ccwg-ratelimited-increase (-11) unconditionally even when ratelimited_increase=false.
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Cubic,
        cubic_hystart: false,
        ratelimited_increase: false,
        nagle: false,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };
    let (mut c, _) = pair(cfg, 300);
    assert_eq!(c.congestion.cwnd(), 4000);
    let mut t = 40u64;
    for _ in 0..20 {
        send_w(&mut c, t, &[1; 1000]);
        ack_nxt(&mut c, t + 10, 65_535);
        t += 20;
    }
    assert!(
        c.congestion.cwnd() <= 8000,
        "app-limited CUBIC SS must stay bounded by 2 * maxFS (got {})",
        c.congestion.cwnd()
    );
    // Filling full cwnd resumes growth.
    let before = c.congestion.cwnd();
    let segs = (before / 1000) as usize;
    send_n(&mut c, t, 2, before as usize, segs);
    ack_nxt(&mut c, t + 10, 65_535);
    assert!(c.congestion.cwnd() > before);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8511#section-3
//= type=test
//# As permitted by RFC 8311, this document specifies a sender-side change to TCP where receipt of a packet with the ECN-Echo flag SHOULD trigger the TCP source to set the slow start threshold (ssthresh) to 0.8 times the FlightSize, with a lower bound of 2 * SMSS applied to the result (where SMSS stands for Sender Maximum Segment Size)). As in [RFC5681], the TCP sender also reduces the cwnd value to no more than the new ssthresh value.
//= https://www.rfc-editor.org/rfc/rfc8511#section-3.1
//= type=test
//# ABE does not change the value of beta_{loss} used by current TCP implementations.
fn abe_reno_pure_ecn_vs_loss_and_ecn_then_loss_override() {
    // 1) Pure ECN-CE on Reno: abe=true uses beta_ecn=0.8 (8000), abe=false uses beta_loss=0.5 (5000).
    for (abe, expected) in [(false, 5000u32), (true, 8000u32)] {
        let cfg = ConnectionConfig {
            ecn: true,
            abe,
            initial_window: InitialWindow::Iw10,
            nagle: false,
            delayed_ack_us: 0,
            ..config(65_536, 1000)
        };
        let (mut a, _) = pair(cfg, 100);
        send_n(&mut a, 40, 1, 10_000, 10);
        let una = a.snd_una;
        ack_f(&mut a, 50, s_add(una, 1000), ACK | ECE, 65_535);
        assert_eq!(
            (a.congestion.ssthresh(), a.congestion.cwnd(), a.ecn_cwr_pending),
            (expected, expected, true),
            "Reno pure ECN with abe={abe}"
        );
    }

    // 2) Packet loss (3-dupACK, SACK loss, RTO, TLP) with abe=true MUST still use beta_loss=0.5.
    {
        let cfg = ConnectionConfig {
            ecn: true,
            abe: true,
            initial_window: InitialWindow::Iw10,
            nagle: false,
            delayed_ack_us: 0,
            ..config(65_536, 1000)
        };
        let (mut a, _) = pair(cfg.clone(), 200);
        let w_cur = 32_767u16;
        ack_una(&mut a, 35, w_cur);
        send_n(&mut a, 40, 1, 10_000, 10);
        let una = a.snd_una;
        for _ in 0..3 {
            ack_a(&mut a, 50, una, w_cur);
        }
        assert_eq!(a.congestion.ssthresh(), 5000, "Reno 3-dupACK loss ignores ABE");

        let (mut rto_c, _) = pair(cfg.clone(), 300);
        send_n(&mut rto_c, 40, 1, 10_000, 10);
        fire_rto(&mut rto_c);
        assert_eq!(
            (rto_c.congestion.ssthresh(), rto_c.congestion.cwnd()),
            (5000, 1000),
            "Reno RTO ignores ABE"
        );

        let mut tlp_cfg = cfg;
        tlp_cfg.sack = true;
        tlp_cfg.rack = true;
        tlp_cfg.tlp = true;
        let (mut tlp_c, _) = pair(tlp_cfg, 350);
        let base = tlp_c.snd_una;
        send_n(&mut tlp_c, 100_000, 1, 10_000, 10);
        ack_a(&mut tlp_c, 150_000, s_add(base, 1000), 65_535);
        let pto = fire_pto(&mut tlp_c);
        assert_eq!(tx(&mut tlp_c, pto).seq(), s_u(base, 9000));
        // Original tail (9000..10000) was lost; peer ACKs 10_000, then we send 8000B and peer ACKs 11_000
        // without D-SACK (ack > TLP.end_seq per RFC 8985 §7.4.2) -> TLP repair uses beta_loss=0.5 (4000, not ABE 6400).
        ack_a(&mut tlp_c, pto + 10_000, s_add(base, 10_000), 65_535);
        send_n(&mut tlp_c, pto + 15_000, 2, 8000, 8);
        ack_a(&mut tlp_c, pto + 20_000, s_add(base, 11_000), 65_535);
        assert_eq!(tlp_c.cold.loss_events.loss_probe_recoveries, 1);
        assert_eq!(
            tlp_c.congestion.ssthresh(),
            4000,
            "Reno TLP loss repair ignores ABE and uses beta_loss=0.5"
        );
    }

    // 3) ECN-then-loss in the SAME recovery window (abe=true):
    //    First ECN cuts to 0.8 (8000); subsequent 3-dupACK, SACK loss, or RTO in same window
    //    overrides to beta_loss=0.5 using min(pre_ecn_basis, eligible_flight).
    for mode in ["dupack", "sack", "rto"] {
        let cfg = ConnectionConfig {
            ecn: true,
            abe: true,
            sack: mode == "sack",
            initial_window: InitialWindow::Iw10,
            nagle: false,
            delayed_ack_us: 0,
            ..config(65_536, 1000)
        };
        let (mut a, _) = pair(cfg, 400);
        let w_cur = 32_767u16;
        ack_una(&mut a, 35, w_cur);
        send_n(&mut a, 40, 1, 10_000, 10);
        let base = a.snd_una;
        ack_f(&mut a, 50, s_add(base, 1000), ACK | ECE, w_cur);
        assert_eq!(a.congestion.ssthresh(), 8000);
        // 1000 bytes were cumulatively ACKed on the ECE ACK, leaving eligible_flight = 9000 -> 0.5*9000 = 4500.
        match mode {
            "dupack" => {
                for _ in 0..3 {
                    ack_a(&mut a, 55, s_add(base, 1000), w_cur);
                }
                assert_eq!(
                    a.congestion.ssthresh(),
                    4500,
                    "ECN-then-dupack must override ABE 0.8 -> loss 0.5*min(pre,flight)"
                );
            }
            "sack" => {
                let next = a.receive.next();
                inject_sack(
                    &mut a,
                    55,
                    next,
                    s_add(base, 1000),
                    ACK,
                    65_535,
                    &[],
                    &[(s_u(base, 2000), s_u(base, 6000))],
                );
                assert_eq!(
                    a.congestion.ssthresh(),
                    4500,
                    "ECN-then-SACK-loss must override ABE 0.8 -> loss 0.5*min(pre,flight)"
                );
            }
            "rto" => {
                fire_rto(&mut a);
                assert_eq!(
                    (a.congestion.ssthresh(), a.congestion.cwnd()),
                    (4500, 1000),
                    "ECN-then-RTO must override ABE 0.8 -> loss 0.5*min(pre,flight)"
                );
            }
            _ => unreachable!(),
        }
    }

    // 4) 1-SMSS floor under ABE: at flight=1000, cwnd=1000, ECN preserves 1-SMSS cwnd and 2*MSS ssthresh.
    let (mut floor, _) = pair(
        ConnectionConfig {
            ecn: true,
            abe: true,
            ..config(8192, 1000)
        },
        500,
    );
    floor.congestion.on_timeout(1000, s_add(floor.snd_una, 1000));
    send_w(&mut floor, 40, &[1; 1000]);
    let una = floor.snd_una;
    ack_f(&mut floor, 50, una, ACK | ECE, 8192);
    assert_eq!((floor.congestion.cwnd(), floor.congestion.ssthresh()), (1000, 2000));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8511#section-3.1
//= type=test
//# The results of these tests indicate that CUBIC connections benefit from beta_{ecn} of 0.85 (cf. beta_{loss} = 0.7), and NewReno connections see improvements with beta_{ecn} in the range 0.7 to 0.85 (cf. beta_{loss} = 0.5).
fn abe_cubic_pure_ecn_fast_convergence_west_prr_and_loss_override() {
    // 1) Pure ECN-CE on CUBIC with PRR: abe=false -> 0.7 (7000); abe=true -> 0.85 (8500), ecn_prr aligned.
    for (abe, expected) in [(false, 7000u32), (true, 8500u32)] {
        let cfg = ConnectionConfig {
            congestion_algorithm: CongestionAlgorithm::Cubic,
            cubic_hystart: false,
            ecn: true,
            abe,
            sack: true,
            rack: true,
            prr: true,
            prr_pacing: false,
            initial_window: InitialWindow::Iw10,
            nagle: false,
            delayed_ack_us: 0,
            ..config(65_536, 1000)
        };
        let (mut a, _) = pair(cfg, 100);
        send_n(&mut a, 40, 1, 10_000, 10);
        let base = a.snd_una;
        ack_f(&mut a, 50, s_add(base, 1000), ACK | ECE, 65_535);
        assert_eq!(a.congestion.ssthresh(), expected, "CUBIC pure ECN ssthresh abe={abe}");
        assert!(a.prr.is_some(), "CUBIC ECN PRR active and aligned with ABE ssthresh");
        // Complete the ECN recovery window -> cwnd lands cleanly at expected ssthresh.
        ack_a(&mut a, 60, s_add(base, 10_000), 65_535);
        assert_eq!(a.congestion.cwnd(), expected);
        assert!(a.prr.is_none());
    }

    // 2) CUBIC fast convergence & W_est alpha under ABE (beta_ecn=0.85 -> FC=37/40, alpha=9/37)
    //    vs loss (beta_loss=0.7 -> FC=17/20, alpha=9/17).
    {
        let mut c_abe = crate::cubic::Cubic::new(CallerTimebase::default());
        let mut c_loss = crate::cubic::Cubic::new(CallerTimebase::default());
        // First event establishes w_max = 100_000.
        c_abe.congestion_with_abe(100_000, true);
        c_loss.congestion_with_abe(100_000, false);
        assert_eq!((c_abe.w_max(), c_loss.w_max()), (100_000, 100_000));
        // Second event at cwnd = 80_000 < w_max triggers fast convergence:
        //   ABE:  80_000 * 37 / 40 = 74_000
        //   Loss: 80_000 * 17 / 20 = 68_000
        c_abe.congestion_with_abe(80_000, true);
        c_loss.congestion_with_abe(80_000, false);
        assert_eq!(c_abe.w_max(), 74_000, "CUBIC ABE fast convergence uses (1+0.85)/2 = 37/40");
        assert_eq!(c_loss.w_max(), 68_000, "CUBIC loss fast convergence uses (1+0.7)/2 = 17/20");

        // W_est growth rate check over 10 RTTs from cwnd=68_000: alpha_abe (9/37) < alpha_loss (9/17),
        // because RFC 9438 alpha_cubic = 3*(1-beta)/(1+beta) is smaller for larger beta=0.85.
        let mut w_abe = crate::cubic::Cubic::new(CallerTimebase::default());
        let mut w_loss = crate::cubic::Cubic::new(CallerTimebase::default());
        w_abe.fast_convergence = false;
        w_loss.fast_convergence = false;
        w_abe.congestion_with_abe(20_000, true);
        w_loss.congestion_with_abe(20_000, false);
        // Feed identical 10ms RTT and cwnd-limited ACKs for 100ms; compare W_est-driven growth.
        let mut cwnd_abe = 17_000u32;
        let mut cwnd_loss = 14_000u32;
        let mut seq = Seq(1000);
        for step in 1..=20u64 {
            let t = step * 10_000;
            let next = seq.wrapping_add(1000);
            w_abe.sent(t - 5_000, cwnd_abe, cwnd_abe, next, false, true);
            w_abe.prepare_ack(t, Some(10_000), next, 1000, true);
            cwnd_abe = w_abe.grow(cwnd_abe, 1000);
            w_abe.ack_flight(cwnd_abe, cwnd_abe);

            w_loss.sent(t - 5_000, cwnd_loss, cwnd_loss, next, false, true);
            w_loss.prepare_ack(t, Some(10_000), next, 1000, true);
            cwnd_loss = w_loss.grow(cwnd_loss, 1000);
            w_loss.ack_flight(cwnd_loss, cwnd_loss);
            seq = next;
        }
        assert!(cwnd_abe > 17_000 && cwnd_loss > 14_000);
        // ABE started higher (17_000) and grows more gently than loss (which started at 14_000 with steeper alpha).
        assert!(cwnd_abe - 17_000 < cwnd_loss - 14_000);
    }

    // 3) CUBIC ECN-then-loss in same window overrides ABE 0.85 -> loss 0.7 (7000), and RTO uses 0.7.
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Cubic,
        cubic_hystart: false,
        ecn: true,
        abe: true,
        sack: true,
        rack: false,
        prr: false,
        initial_window: InitialWindow::Iw10,
        nagle: false,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };
    let (mut a, _) = pair(cfg.clone(), 200);
    send_n(&mut a, 40, 1, 10_000, 10);
    let base = a.snd_una;
    ack_f(&mut a, 50, s_add(base, 1000), ACK | ECE, 65_535);
    assert_eq!(a.congestion.ssthresh(), 8500);
    let next = a.receive.next();
    inject_sack(
        &mut a,
        55,
        next,
        s_add(base, 1000),
        ACK,
        65_535,
        &[],
        &[(s_u(base, 2000), s_u(base, 6000))],
    );
    assert_eq!(
        a.congestion.ssthresh(),
        6300,
        "CUBIC ECN-then-loss must override ABE 0.85 -> loss 0.7 * min(pre, eligible_flight=9000)"
    );

    let (mut b, _) = pair(cfg, 300);
    send_n(&mut b, 40, 1, 10_000, 10);
    fire_rto(&mut b);
    assert_eq!((b.congestion.ssthresh(), b.congestion.cwnd()), (7000, 1000));
}

//= https://www.rfc-editor.org/rfc/rfc5682#section-2.1
//= type=test
//# A TCP sender implementing the basic F-RTO algorithm MUST take the
//# following steps after the retransmission timer expires.

//= https://www.rfc-editor.org/rfc/rfc5682#section-2.1
//= type=test
//# 1) When the retransmission timer expires, retransmit the first unacknowledged segment and set SpuriousRecovery to FALSE.

//= https://www.rfc-editor.org/rfc/rfc5682#section-2.1
//= type=test
//# b) Else, if the acknowledgment advances the window AND the Acknowledgment field does not cover "recover", transmit up to two new (previously unsent) segments and enter step 3 of this algorithm.

//= https://www.rfc-editor.org/rfc/rfc5682#section-2.1
//= type=test
//# In addition, the TCP sender MAY
//# override the Nagle algorithm [Nag84] and immediately send a
//# segment if needed.

//= https://www.rfc-editor.org/rfc/rfc5682#section-2.1
//= type=test
//# b) If the acknowledgment advances the window (i.e., if it acknowledges data that was not retransmitted after the timeout), declare the timeout spurious, set SpuriousRecovery to SPUR_TO, and set the value of the "recover" variable to SND.UNA (the oldest unacknowledged sequence number [Pos81]).

//= https://www.rfc-editor.org/rfc/rfc4015#section-3.1
//= type=test
//# (9) Reverse the congestion control state: If the acceptable ACK has the ECN-Echo flag [RFC3168] set, then proceed to step (DONE); else set cwnd <- FlightSize + min (bytes_acked, IW) ssthresh <- pipe_prev Proceed to step (DONE).

//= https://www.rfc-editor.org/rfc/rfc8961#section-4
//= type=test
//# Additionally, congestion
//# control actions taken based on time-based loss detection could
//# be reversed when a standard mechanism post facto determines that
//# the cause of the loss was not congestion (e.g., [RFC5682]).

//= https://www.rfc-editor.org/rfc/rfc5682#section-2
//= type=test
//# With
//# F-RTO, the value of SpuriousRecovery can be either SPUR_TO
//# (indicating a spurious retransmission timeout) or FALSE (indicating
//# that the timeout is not declared spurious and the TCP sender should
//# follow the conventional RTO recovery algorithm).  In addition, we use
//# the "recover" variable specified in the NewReno algorithm [FHG04].

//= https://www.rfc-editor.org/rfc/rfc5682#section-2.1
//= type=test
//# 2) When the first acknowledgment after the RTO retransmission arrives
//# at the TCP sender, store the highest sequence number transmitted
//# so far in variable "recover".  The TCP sender chooses one of the
//# following actions, depending on whether the ACK advances the
//# window or whether it is a duplicate ACK.

//= https://www.rfc-editor.org/rfc/rfc9438#section-4.9.1
//= type=test
//= reason=Verifies RFC 5682 F-RTO spurious-timeout detection and RFC 4015 Step 9 congestion control undo for CUBIC alongside Reno.
//# An implementation MAY detect spurious timeouts based on the
//# mechanisms described in Forward RTO-Recovery [RFC5682].
#[test]
fn frto_basic_spurious_rto_sends_two_new_segments_and_undoes_cc() {
    for alg in [CongestionAlgorithm::Reno, CongestionAlgorithm::Cubic] {
        for iss in [100u32, u32::MAX - 2500] {
            let cfg = ConnectionConfig {
                congestion_algorithm: alg,
                cubic_hystart: false,
                frto: true,
                sack: false,
                nagle: true, // Verify Step 2 overrides Nagle on small unsent tail!
                initial_window: InitialWindow::Iw10,
                delayed_ack_us: 0,
                ..config(65_536, 1000)
            };
            let (mut a, _) = pair(cfg, iss);
            let base = a.snd_una;
            send_n(&mut a, 40, 0x11, 4000, 4);
            assert_eq!(a.flight(), 4000);
            let prior_cwnd = a.congestion.cwnd();
            let pipe_prev = a.flight().max(a.congestion.ssthresh());

            // Step 1: RTO fires, retransmits SND.UNA (seg 1), saves undo snapshot.
            let rto_t = fire_rto(&mut a);
            let retx1 = tx(&mut a, rto_t);
            assert_eq!((retx1.seq(), retx1.len()), (base.0, 1000));
            assert_eq!(a.congestion.cwnd(), 1000);

            // Queue 2 new unsent segments (2nd is small to verify Nagle override in Step 2).
            a.write(&[0x22; 1200]).unwrap();
            let recover = a.snd_nxt;
            assert_eq!(recover, s_add(base, 4000));

            // Step 2b: 1st advancing ACK covers Step-1 retransmit (< recover).
            ack_a(&mut a, rto_t + 10, s_add(base, 1000), 65_535);
            let new1 = tx(&mut a, rto_t + 10);
            let new2 = tx(&mut a, rto_t + 10);
            assert_eq!((new1.seq(), new1.len()), (s_u(base, 4000), 1000));
            assert_eq!((new2.seq(), new2.len()), (s_u(base, 5000), 200));
            // At most 2 new segments allowed in Step 2 even if more unsent bytes exist.
            a.write(&[0x33; 1000]).unwrap();
            no_tx(&mut a, rto_t + 10);

            // Step 3b: 2nd advancing ACK confirms Spurious RTO -> RFC 4015 §3 Step 9 CC undo!
            let ack2 = s_add(base, 2000);
            ack_a(&mut a, rto_t + 20, ack2, 65_535);
            let flight_after = a.data_flight();
            let expected_cwnd = flight_after + 1000u32.min(prior_cwnd);
            assert_eq!(a.cold.loss_events.spurious_rto_undos, 1);
            assert_eq!(a.congestion.cwnd(), expected_cwnd);
            assert_eq!(a.congestion.ssthresh(), pipe_prev);
            assert!(!a.congestion.in_recovery() && !a.retx_pending);
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc5682#section-2.1
//= type=test
//# a) If the acknowledgment is a duplicate ACK, set the congestion window to no more than 3 * MSS (where MSS indicates Maximum Segment Size), and continue with the slow-start algorithm retransmitting unacknowledged segments.

//= https://www.rfc-editor.org/rfc/rfc5682#section-2.1
//= type=test
//# Leave
//# SpuriousRecovery set to FALSE.
#[test]
fn frto_basic_step2a_and_step3a_fallback_to_conventional_rto() {
    let base_cfg = ConnectionConfig {
        frto: true,
        sack: false,
        nagle: false,
        initial_window: InitialWindow::Iw10,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };

    // Subcase A: Step 2a dupACK -> aborts F-RTO, conventional RTO slow start, no new data sent.
    {
        let (mut a, _) = pair(base_cfg.clone(), 100);
        let base = a.snd_una;
        send_n(&mut a, 40, 1, 4000, 4);
        let rto_t = fire_rto(&mut a);
        assert_eq!(tx(&mut a, rto_t).seq(), base.0);
        a.write(&[2; 2000]).unwrap();
        ack_a(&mut a, rto_t + 10, base, 65_535);
        no_tx(&mut a, rto_t + 10);
        assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);
    }

    // Subcase B: Step 2a partial ACK (< Step-1 retransmit end) -> aborts F-RTO.
    {
        let (mut a, _) = pair(base_cfg.clone(), 200);
        let base = a.snd_una;
        send_n(&mut a, 40, 1, 4000, 4);
        let rto_t = fire_rto(&mut a);
        assert_eq!(tx(&mut a, rto_t).seq(), base.0);
        a.write(&[2; 2000]).unwrap();
        ack_a(&mut a, rto_t + 10, s_add(base, 500), 65_535);
        // Should NOT send new data at base+4000 under F-RTO Step 2.
        let p = a.transmit(rto_t + 10, &mut [0; 2048]).unwrap();
        if let Some(len) = p {
            let mut buf = [0u8; 2048];
            let _ = (len, &mut buf);
        }
        assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);
        assert!(!a.cold.frto_active());
    }

    // Subcase C: Step 2a ack >= recover or no unsent data -> falls back cleanly.
    {
        let (mut a, _) = pair(base_cfg.clone(), 300);
        let base = a.snd_una;
        send_n(&mut a, 40, 1, 4000, 4);
        let rto_t = fire_rto(&mut a);
        assert_eq!(tx(&mut a, rto_t).seq(), base.0);
        // No unsent data queued: ACK of seg 1 falls back cleanly without panic/undo.
        ack_a(&mut a, rto_t + 10, s_add(base, 1000), 65_535);
        assert!(!a.cold.frto_active());
        assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);
    }

    // Subcase D: Step 3a dupACK on 2nd ACK -> NOT spurious, cwnd <= 3*MSS, retransmit SND.UNA!
    {
        let (mut a, _) = pair(base_cfg, 400);
        let base = a.snd_una;
        send_n(&mut a, 40, 1, 4000, 4);
        let rto_t = fire_rto(&mut a);
        assert_eq!(tx(&mut a, rto_t).seq(), base.0);
        a.write(&[2; 2000]).unwrap();
        ack_a(&mut a, rto_t + 10, s_add(base, 1000), 65_535);
        assert_eq!(tx(&mut a, rto_t + 10).seq(), s_u(base, 4000));
        assert_eq!(tx(&mut a, rto_t + 10).seq(), s_u(base, 5000));
        // 2nd ACK is a dupACK at base+1000 -> Step 3a NOT spurious.
        ack_a(&mut a, rto_t + 20, s_add(base, 1000), 65_535);
        assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);
        assert!(a.congestion.cwnd() <= 3000, "Step 3a must bound cwnd <= 3*MSS");
        assert!(a.retx_pending);
        let retx = tx(&mut a, rto_t + 20);
        assert_eq!(retx.seq(), s_u(base, 1000));
    }
}

//= https://www.rfc-editor.org/rfc/rfc5682#section-3.1
//= type=test
//# Given that the TCP Selective Acknowledgment Option [MMFR96] is
//# enabled for a TCP connection, a TCP sender MAY apply the SACK-
//# enhanced F-RTO algorithm.

//= https://www.rfc-editor.org/rfc/rfc5682#section-3.1
//= type=test
//# If the sender applies the SACK-enhanced
//# F-RTO algorithm, it MUST follow the steps below.

//= https://www.rfc-editor.org/rfc/rfc5682#section-3.1
//= type=test
//# If duplicate ACKs arrive before the cumulative acknowledgment for retransmitted data, adjust the scoreboard according to the incoming SACK information. Stay in step 2 and wait for the next new acknowledgment.

//= https://www.rfc-editor.org/rfc/rfc5682#section-3.1
//= type=test
//# b) If the Cumulative Acknowledgment field or a SACK information in the ACK does not cover more than "RecoveryPoint" AND it acknowledges data that was not acknowledged earlier (either with cumulative acknowledgment or using SACK information), declare the timeout spurious and set SpuriousRecovery to SPUR_TO.

//= https://www.rfc-editor.org/rfc/rfc5682#section-3.1
//= type=test
//# b) Else, if the Cumulative Acknowledgment field does not cover
//# "RecoveryPoint" but is larger than SND.UNA, transmit up to two
//# new (previously unsent) segments and proceed to step 3.

//= https://www.rfc-editor.org/rfc/rfc5682#section-4
//= type=test
//# When the retransmission timeout is detected
//# to be spurious, the TCP sender should not continue retransmitting
//# based on the timeout.
#[test]
fn frto_sack_enhanced_spurious_fallback_and_rack_unmark() {
    let make = |alg: CongestionAlgorithm, iss: u32| {
        let cfg = ConnectionConfig {
            congestion_algorithm: alg,
            cubic_hystart: false,
            frto: true,
            sack: true,
            rack: true,
            prr: true,
            prr_pacing: false,
            initial_window: InitialWindow::Iw10,
            nagle: false,
            delayed_ack_us: 0,
            ..config(65_536, 1000)
        };
        let (mut a, _) = pair(cfg, iss);
        let base = a.snd_una;
        send_n(&mut a, 40, 0x55, 6000, 6);
        let pipe_prev = a.flight().max(a.congestion.ssthresh());
        let rto_t = fire_rto(&mut a);
        // RACK marked RTO losses on timeout; Step 1 retransmits SND.UNA.
        assert!(a.rack.lowest_lost(1000).is_some());
        let retx = tx(&mut a, rto_t);
        assert_eq!((retx.seq(), retx.len()), (base.0, 1000));
        // RFC 5682 §3 Step 2: dupACK with SACK before advancing ACK updates scoreboard & stays in Step 1!
        sack_o(&mut a, rto_t + 5, base, 0, &[(1000, 2000)]);
        assert!(a.cold.frto_active());
        // Queue 2 new unsent segments and advance ACK past Step-1 retx (and SACKed seg 2).
        a.write(&[0x66; 2000]).unwrap();
        sack_o(&mut a, rto_t + 10, base, 2000, &[]);
        // Step 2b sends 2 NEW segments (base+6000, base+7000) instead of retransmitting base+2000!
        let n1 = tx(&mut a, rto_t + 10);
        let n2 = tx(&mut a, rto_t + 10);
        assert_eq!((n1.seq(), n2.seq()), (s_u(base, 6000), s_u(base, 7000)));
        (a, base, rto_t, pipe_prev)
    };

    // Subcase 1a: Step 3b Spurious RTO via cumulative ACK below RecoveryPoint (Reno & CUBIC + wrap).
    for (alg, iss) in [
        (CongestionAlgorithm::Reno, 100),
        (CongestionAlgorithm::Cubic, u32::MAX - 3500),
    ] {
        let (mut a, base, rto_t, pipe_prev) = make(alg, iss);
        sack_o(&mut a, rto_t + 20, base, 3000, &[]);
        assert_eq!(a.cold.loss_events.spurious_rto_undos, 1);
        assert!(a.sack_post_rto.is_none());
        assert_eq!(
            a.rack.lowest_lost(1000),
            None,
            "Spurious RTO undo must unmark RACK RTO-marked losses"
        );
        assert_eq!(a.congestion.ssthresh(), pipe_prev);
        assert_eq!(a.congestion.cwnd(), a.data_flight() + 1000);
        // Unmarked originals must NOT be needlessly retransmitted.
        no_tx(&mut a, rto_t + 20);
    }

    // Subcase 1b: Step 3b Spurious RTO via dupACK with new SACK block below RecoveryPoint.
    {
        let (mut a, base, rto_t, pipe_prev) = make(CongestionAlgorithm::Reno, 200);
        sack_o(&mut a, rto_t + 20, base, 2000, &[(3000, 4000)]);
        assert_eq!(a.cold.loss_events.spurious_rto_undos, 1);
        assert!(a.sack_post_rto.is_none());
        assert_eq!(a.rack.lowest_lost(1000), None);
        assert_eq!(a.congestion.ssthresh(), pipe_prev);
        assert_eq!(a.congestion.cwnd(), a.data_flight() + 1000);
    }

    // Subcase 2: Step 3a NOT spurious when SACK covers > RecoveryPoint (one of the Step 2 probes).
    {
        let (mut a, base, rto_t, _) = make(CongestionAlgorithm::Reno, 300);
        sack_o(&mut a, rto_t + 20, base, 2000, &[(6000, 7000)]);
        assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);
        assert!(a.congestion.cwnd() <= 3000);
        assert!(a.sack_post_rto.is_some());
        let retx = tx(&mut a, rto_t + 20);
        assert_eq!(retx.seq(), s_u(base, 2000));
    }

    // Subcase 3: Step 3a NOT spurious when dupACK carries no new SACK below RecoveryPoint.
    {
        let (mut a, base, rto_t, _) = make(CongestionAlgorithm::Reno, 400);
        sack_o(&mut a, rto_t + 20, base, 2000, &[]);
        assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);
        assert!(a.congestion.cwnd() <= 3000);
        let retx = tx(&mut a, rto_t + 20);
        assert_eq!(retx.seq(), s_u(base, 2000));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4015#section-3.4
//= type=test
//# This is unless the acceptable ACK signals congestion through the ECN-Echo flag [RFC3168]. In that case, the TCP sender MUST refrain from reversing congestion control state.
fn frto_ecn_in_recovery_blocks_cc_undo() {
    for sack in [false, true] {
        // 1) Step 3 ACK carries ECE -> RFC 4015 §3.4 MUST NOT undo CC.
        // 2) Pre-RTO ECN response sets `ecn_seen_in_recovery` without 1-MSS ECN pause ->
        //    F-RTO completes Step 2/Step 3 with clean non-ECE ACKs and still blocks CC undo.
        // 3) Step 1 ACK carries ECE at 1-MSS cwnd -> installs ECN pause and falls back
        //    immediately to conventional RTO recovery instead of deadlocking in Step 2.
        for mode in [0u8, 1, 2] {
            let cfg = ConnectionConfig {
                ecn: true,
                frto: true,
                sack,
                rack: sack,
                initial_window: InitialWindow::Iw10,
                nagle: false,
                delayed_ack_us: 0,
                ..config(65_536, 1000)
            };
            let (mut a, _) = pair(cfg, 100 + u32::from(mode) * 10);
            let base = a.snd_una;
            send_n(&mut a, 40, 1, 4000, 4);
            if mode == 1 {
                // Pre-RTO ECE at cwnd > 1 MSS enters ECN response without 1-MSS ECN pause.
                ack_f(&mut a, 50, base, ACK | ECE, 65_535);
                assert!(a.ecn_pause.is_none());
            }
            let rto_t = fire_rto(&mut a);
            if mode == 1 {
                assert!(a.cold.congestion_undo.as_ref().unwrap().ecn_seen_in_recovery);
            }
            assert_eq!(tx(&mut a, rto_t).seq(), base.0);
            let post_rto_ssthresh = a.congestion.ssthresh();
            a.write(&[2; 2000]).unwrap();
            let mut t = rto_t + 10;
            if mode == 2 {
                // Step 1 ACK carries ECE at 1-MSS cwnd -> installs ECN pause per RFC 3168 §6.1.2
                // and falls back immediately to conventional RTO recovery (no Step 2 deadlock).
                ack_f(&mut a, t, s_add(base, 1000), ACK | ECE, 65_535);
                assert!(a.ecn_pause.is_some());
                assert!(!a.cold.frto_active());
                let r2 = tx(&mut a, t + 1);
                assert_eq!((r2.seq(), r2.len()), (s_u(base, 1000), 1000));
                if let Some(p) = a.ecn_pause {
                    a.timeout(p).unwrap();
                    t = p;
                }
            } else {
                ack_a(&mut a, t, s_add(base, 1000), 65_535);
                assert!(a.cold.frto_in_step2());
                let _ = tx(&mut a, t);
                let _ = tx(&mut a, t);
            }
            // Step 3 advancing ACK (with ECE for mode 0, without ECE for modes 1 & 2): MUST NOT undo CC.
            let step3_flags = if mode == 0 { ACK | ECE } else { ACK };
            ack_f(&mut a, t + 10, s_add(base, 2000), step3_flags, 65_535);
            assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);
            assert!(a.congestion.ssthresh() <= post_rto_ssthresh);
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc5682#section-2.1
//= type=test
//# If the
//# retransmission timer expires again during the execution of the F-RTO
//# algorithm, the TCP sender MUST re-start the algorithm processing from
//# step 1.

//= https://www.rfc-editor.org/rfc/rfc5682#section-3.1
//= type=test
//# If the retransmission timer expires again during the
//# execution of the SACK-enhanced F-RTO algorithm, the TCP sender MUST
//# re-start the algorithm processing from step 1.

//= https://www.rfc-editor.org/rfc/rfc5682#section-2.1
//= type=test
//# If the
//# TCP sender is already in RTO recovery AND "recover" is larger than
//# or equal to SND.UNA (the oldest unacknowledged sequence number
//# [Pos81]), do not enter step 2 of this algorithm.  Instead, store
//# the highest sequence number transmitted so far in variable
//# "recover" and continue with slow-start retransmissions following
//# the conventional RTO recovery algorithm.

//= https://www.rfc-editor.org/rfc/rfc5682#section-3.1
//= type=test
//# If the
//# retransmission timeout expires again, go to step 1 of the
//# algorithm.  When a new acknowledgment arrives, set variable
//# "RecoveryPoint" to indicate the highest sequence number
//# transmitted so far.
#[test]
fn frto_restarts_from_step1_on_consecutive_rto_basic_and_sack() {
    for sack in [false, true] {
        let cfg = ConnectionConfig {
            congestion_algorithm: CongestionAlgorithm::Reno,
            frto: true,
            sack,
            rack: false,
            prr: false,
            dsack_undo: false,
            initial_window: InitialWindow::Iw10,
            nagle: false,
            delayed_ack_us: 0,
            ..config(65_536, 1000)
        };

        // Subcase A: RTO expires again during Step 1 for the SAME segment ->
        // restarts from Step 1 (RFC 5682 §2.1/§2.2 & §3.1/§3.2), preserves
        // pre-RTO1 CC snapshot and (for SACK) pre-RTO2 SACKed ranges, and can
        // still detect a spurious timeout once delayed ACKs arrive.
        {
            let (mut a, _) = pair(cfg.clone(), 100 + u32::from(sack) * 10);
            let base = a.snd_una;
            send_n(&mut a, 40, 0x31, 6000, 6);
            let pipe_prev = a.flight().max(a.congestion.ssthresh());

            let rto1 = fire_rto(&mut a);
            assert!(a.cold.frto_active() && !a.cold.frto_in_step2());
            assert_eq!(tx(&mut a, rto1).seq(), base.0);

            if sack {
                // DupACK with SACK [1000..2000) arrives during Step 1 before RTO2.
                sack_o(&mut a, rto1 + 5, base, 0, &[(1000, 2000)]);
                assert!(a.cold.frto_active() && !a.cold.frto_in_step2());
            }

            // Consecutive RTO2 fires for the SAME segment `base` while still in Step 1!
            let rto2 = fire_rto(&mut a);
            assert!(
                a.cold.frto_active() && !a.cold.frto_in_step2(),
                "sack={sack}: consecutive RTO for same segment MUST restart F-RTO at Step 1"
            );
            if sack {
                assert!(a.scoreboard.is_empty(), "SACK scoreboard MUST reset on Step 1 restart");
            }
            assert_eq!(tx(&mut a, rto2).seq(), base.0);

            // Queue 2 unsent segments; 1st advancing ACK enters Step 2 and sends 2 new probes.
            a.write(&[0x32; 2000]).unwrap();
            ack_a(&mut a, rto2 + 10, s_add(base, 1000), 65_535);
            assert!(a.cold.frto_in_step2());
            assert_eq!(tx(&mut a, rto2 + 10).seq(), s_u(base, 6000));
            assert_eq!(tx(&mut a, rto2 + 10).seq(), s_u(base, 7000));

            if sack {
                // Step 2 ACK carrying genuinely NEW SACK [2000..3000) confirms spurious RTO.
                sack_o(&mut a, rto2 + 20, base, 1000, &[(1000, 3000)]);
            } else {
                // Step 2 advancing ACK confirms spurious RTO.
                ack_a(&mut a, rto2 + 20, s_add(base, 2000), 65_535);
            }
            assert_eq!(a.cold.loss_events.spurious_rto_undos, 1);
            assert_eq!(a.congestion.ssthresh(), pipe_prev);
            assert!(!a.cold.frto_active());
        }

        // Subcase A2 (SACK only): Step 1 SACK [1000..2000) merged across RTO2 restart MUST
        // NOT be mistaken for new progress in Step 3b.
        if sack {
            let (mut a, _) = pair(cfg.clone(), 150);
            let base = a.snd_una;
            send_n(&mut a, 40, 0x33, 6000, 6);
            let rto1 = fire_rto(&mut a);
            assert_eq!(tx(&mut a, rto1).seq(), base.0);
            sack_o(&mut a, rto1 + 5, base, 0, &[(1000, 2000)]);
            let rto2 = fire_rto(&mut a);
            assert_eq!(tx(&mut a, rto2).seq(), base.0);
            a.write(&[0x34; 2000]).unwrap();
            ack_a(&mut a, rto2 + 10, s_add(base, 1000), 8192);
            assert_eq!(tx(&mut a, rto2 + 10).seq(), s_u(base, 6000));
            assert_eq!(tx(&mut a, rto2 + 10).seq(), s_u(base, 7000));
            // Repeating ONLY [1000..2000) (already SACKed before RTO2) MUST fall back!
            sack_o(&mut a, rto2 + 20, base, 1000, &[(1000, 2000)]);
            assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);
            assert!(!a.cold.frto_active());
            assert!(a.congestion.cwnd() <= 3000);
        }

        // Subcase B: RTO expires again during Step 2 (after 1st advancing ACK set
        // recover = HighData > SND.UNA and sent probes) -> restarting from Step 1 sees
        // recover >= SND.UNA and falls back to conventional RTO slow-start.
        {
            let (mut a, _) = pair(cfg, 200 + u32::from(sack) * 10);
            let base = a.snd_una;
            send_n(&mut a, 40, 0x35, 6000, 6);
            let rto1 = fire_rto(&mut a);
            assert_eq!(tx(&mut a, rto1).seq(), base.0);
            a.write(&[0x36; 4000]).unwrap();
            ack_a(&mut a, rto1 + 10, s_add(base, 1000), 65_535);
            assert!(a.cold.frto_in_step2());
            assert_eq!(tx(&mut a, rto1 + 10).seq(), s_u(base, 6000));
            assert_eq!(tx(&mut a, rto1 + 10).seq(), s_u(base, 7000));

            let rto2 = fire_rto(&mut a);
            assert!(
                !a.cold.frto_active(),
                "sack={sack}: RTO during Step 2 MUST restart Step 1 and see recover >= SND.UNA -> conventional RTO"
            );
            assert_eq!(tx(&mut a, rto2).seq(), s_u(base, 1000));
            // Next advancing ACK continues conventional RTO slow start (retransmits base+2000, NOT new probes).
            ack_a(&mut a, rto2 + 10, s_add(base, 2000), 65_535);
            assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);
            assert_eq!(tx(&mut a, rto2 + 10).seq(), s_u(base, 2000));
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc5682#section-2.1
//= type=test
//# If the sender implements some loss recovery algorithm other
//# than Reno or NewReno [FHG04], the F-RTO algorithm SHOULD NOT be
//# entered when earlier fast recovery is underway.

//= https://www.rfc-editor.org/rfc/rfc5682#section-3.1
//= type=test
//# This algorithm
//# SHOULD NOT be applied if the TCP sender is already in loss recovery
//# when a retransmission timeout occurs.

//= https://www.rfc-editor.org/rfc/rfc5682#section-3.1
//= type=test
//# If "RecoveryPoint" is larger than or
//# equal to SND.UNA, do not enter step 2 of this algorithm.  Instead,
//# set variable "RecoveryPoint" to indicate the highest sequence
//# number transmitted so far and continue with slow-start
//# retransmissions following the conventional RTO recovery algorithm.

//= https://www.rfc-editor.org/rfc/rfc5682#section-6
//= type=test
//# Therefore, it is suggested that, when an RTO occurs during
//# the fast recovery phase, the sender would not fully revert the
//# congestion window even if the timeout was declared spurious.
//# Instead, the sender would reduce the congestion window to 1.
#[test]
fn frto_not_entered_when_already_in_loss_recovery() {
    for dsack_undo in [false, true] {
        // 1) Already in SACK loss recovery -> RTO MUST NOT enter F-RTO.
        for rack in [false, true] {
            let cfg = ConnectionConfig {
                congestion_algorithm: CongestionAlgorithm::Reno,
                frto: true,
                sack: true,
                rack,
                prr: rack,
                prr_pacing: false,
                dsack_undo,
                initial_window: InitialWindow::Iw10,
                nagle: false,
                delayed_ack_us: 0,
                ..config(65_536, 1000)
            };
            let (mut a, _) = pair(cfg, 300 + u32::from(dsack_undo) * 20 + u32::from(rack) * 10);
            let base = a.snd_una;
            send_n(&mut a, 40, 0x41, 6000, 6);
            a.write(&[0x42; 2000]).unwrap();
            // Trigger SACK recovery with 3 SACKed segments above base.
            sack_o(&mut a, 100, base, 0, &[(1000, 4000)]);
            assert!(a.sack_recovery.is_some() && a.congestion.in_recovery());
            assert_eq!(tx(&mut a, 100).seq(), base.0);

            let rto_t = fire_rto(&mut a);
            assert!(
                !a.cold.frto_active(),
                "dsack_undo={dsack_undo} rack={rack}: F-RTO MUST NOT be entered when already in SACK recovery"
            );
            assert_eq!(tx(&mut a, rto_t).seq(), base.0);
            // Advancing ACK after RTO continues conventional RTO slow start (no Step 2 probes).
            ack_a(&mut a, rto_t + 10, s_add(base, 1000), 65_535);
            assert!(!a.cold.frto_active());
            assert_eq!(tx(&mut a, rto_t + 10).seq(), s_u(base, 1000));
        }

        // 2) Already in non-SACK NewReno fast recovery -> RTO MUST NOT enter F-RTO.
        {
            let cfg = ConnectionConfig {
                congestion_algorithm: CongestionAlgorithm::Reno,
                frto: true,
                sack: false,
                dsack_undo,
                initial_window: InitialWindow::Iw10,
                nagle: false,
                delayed_ack_us: 0,
                ..config(65_536, 1000)
            };
            let (mut a, _) = pair(cfg, 360 + u32::from(dsack_undo) * 10);
            let w_cur = 32_767u16;
            ack_una(&mut a, 35, w_cur);
            let base = a.snd_una;
            send_n(&mut a, 40, 0x43, 6000, 6);
            a.write(&[0x44; 2000]).unwrap();
            ack_a(&mut a, 80, s_add(base, 1000), w_cur);
            for step in 0..3u64 {
                ack_a(&mut a, 100 + step, s_add(base, 1000), w_cur);
            }
            assert!(a.congestion.in_fast_recovery());
            assert_eq!(tx(&mut a, 105).seq(), s_u(base, 1000));

            let rto_t = fire_rto(&mut a);
            assert!(
                !a.cold.frto_active(),
                "dsack_undo={dsack_undo}: F-RTO MUST NOT be entered when earlier fast recovery is underway"
            );
            assert_eq!(tx(&mut a, rto_t).seq(), s_u(base, 1000));
        }

        // 3) Already in conventional RTO recovery (after F-RTO Step 2a fallback reset
        // consecutive_timeouts = 0) -> subsequent RTO MUST NOT re-enter F-RTO.
        {
            let cfg = ConnectionConfig {
                congestion_algorithm: CongestionAlgorithm::Reno,
                frto: true,
                sack: true,
                rack: false,
                prr: false,
                dsack_undo,
                initial_window: InitialWindow::Iw10,
                nagle: false,
                delayed_ack_us: 0,
                ..config(65_536, 1000)
            };
            let (mut a, _) = pair(cfg, 380 + u32::from(dsack_undo) * 10);
            let base = a.snd_una;
            send_n(&mut a, 40, 0x45, 6000, 6);
            let rto1 = fire_rto(&mut a);
            assert_eq!(tx(&mut a, rto1).seq(), base.0);
            // No unsent data -> Step 2b falls back to conventional RTO recovery and resets consecutive_timeouts=0!
            ack_a(&mut a, rto1 + 10, s_add(base, 1000), 65_535);
            assert!(!a.cold.frto_active());
            assert_eq!(a.consecutive_timeouts, 0);
            assert!(a.sack_post_rto.is_some());
            assert_eq!(tx(&mut a, rto1 + 10).seq(), s_u(base, 1000));

            a.write(&[0x46; 2000]).unwrap();
            let rto2 = fire_rto(&mut a);
            assert!(
                !a.cold.frto_active(),
                "dsack_undo={dsack_undo}: F-RTO MUST NOT be entered while prior RTO recovery is still underway"
            );
            assert_eq!(tx(&mut a, rto2).seq(), s_u(base, 1000));
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5682#section-2.1
//= type=test
//# The TCP sender SHOULD ignore
//# such segments and wait for a segment that either acknowledges new
//# data or is a duplicate acknowledgment.
fn frto_ignores_non_advancing_non_dupack_segments() {
    for sack in [false, true] {
        let cfg = ConnectionConfig {
            congestion_algorithm: CongestionAlgorithm::Reno,
            frto: true,
            sack,
            rack: false,
            prr: false,
            dsack_undo: false,
            initial_window: InitialWindow::Iw10,
            nagle: false,
            delayed_ack_us: 0,
            ..config(65_536, 1000)
        };
        let (mut a, _) = pair(cfg, 400 + u32::from(sack) * 10);
        let base = a.snd_una;
        send_n(&mut a, 40, 0x51, 4000, 4);
        let pipe_prev = a.flight().max(a.congestion.ssthresh());

        let rto_t = fire_rto(&mut a);
        assert_eq!(tx(&mut a, rto_t).seq(), base.0);
        assert!(a.cold.frto_active() && !a.cold.frto_in_step2());

        // Step 1: window update (different advertised window) and peer data segment with
        // unchanged ACK are neither advancing nor duplicate ACKs -> MUST be ignored!
        let mut peer_seq = a.receive.next();
        inject(&mut a, rto_t + 2, peer_seq, base, ACK, 32_768, b"");
        assert!(a.cold.frto_active() && !a.cold.frto_in_step2());
        inject(&mut a, rto_t + 4, peer_seq, base, ACK, 32_768, b"hello");
        peer_seq = peer_seq.wrapping_add(5);
        assert!(a.cold.frto_active() && !a.cold.frto_in_step2());
        let _ = a.transmit(rto_t + 4, &mut [0; 256]).unwrap(); // drain pure ACK for peer data

        // Now deliver 1st advancing ACK -> enters Step 2 and sends 2 new probes.
        a.write(&[0x52; 2000]).unwrap();
        inject(&mut a, rto_t + 10, peer_seq, s_add(base, 1000), ACK, 32_768, b"");
        assert!(a.cold.frto_in_step2());
        assert_eq!(tx(&mut a, rto_t + 10).seq(), s_u(base, 4000));
        assert_eq!(tx(&mut a, rto_t + 10).seq(), s_u(base, 5000));

        // Step 2: window update and bidirectional peer data segment (neither advancing
        // nor dupACK) MUST be ignored without aborting F-RTO or falsely declaring spurious!
        inject(&mut a, rto_t + 12, peer_seq, s_add(base, 1000), ACK, 49_152, b"");
        assert!(a.cold.frto_in_step2());
        assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);
        inject(&mut a, rto_t + 14, peer_seq, s_add(base, 1000), ACK, 49_152, b"world");
        peer_seq = peer_seq.wrapping_add(5);
        assert!(a.cold.frto_in_step2());
        assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);
        let _ = a.transmit(rto_t + 14, &mut [0; 256]).unwrap();

        // Finally, 2nd advancing ACK confirms spurious RTO and restores CC cleanly!
        inject(&mut a, rto_t + 20, peer_seq, s_add(base, 2000), ACK, 49_152, b"");
        assert_eq!(a.cold.loss_events.spurious_rto_undos, 1);
        assert_eq!(a.congestion.ssthresh(), pipe_prev);
        assert!(!a.cold.frto_active());
    }
}

//= https://www.rfc-editor.org/rfc/rfc3708#section-3
//= type=test
//# The following steps MUST be taken upon the receipt
//# of each DSACK or duplicate TSN notification:
//= https://www.rfc-editor.org/rfc/rfc3708#section-3
//= type=test
//# (A.1) If the SACK scoreboard is empty (i.e., the TCP sender has
//# received no SACK information from the receiver) and the
//# left edge of the incoming DSACK is equal to SND.UNA,
//# processing of this DSACK MUST be terminated and the
//# congestion control state MUST NOT be reverted during the
//# current window of data.
//= https://www.rfc-editor.org/rfc/rfc3708#section-3
//= type=test
//# (A.2) If the segment was retransmitted exactly one time, mark it as a duplicate.
//= https://www.rfc-editor.org/rfc/rfc3708#section-3
//= type=test
//# (A.3) If the segment was retransmitted more than once processing
//# of this DSACK MUST be terminated and the congestion control
//# state MUST NOT be reverted to its previous state during the
//# current window of data.
//= https://www.rfc-editor.org/rfc/rfc3708#section-3
//= type=test
//# Processing of this DSACK MUST be terminated.
//= https://www.rfc-editor.org/rfc/rfc3708#section-3
//= type=test
//# In
//# addition, the algorithm specified in this document MUST NOT
//# be used for the remainder of the connection, as future
//# DSACK reports may be indicating network duplication rather
//# than unnecessary retransmission.
//= https://www.rfc-editor.org/rfc/rfc3708#section-3
//= type=test
//# (B.1) If all segments or chunks marked as retransmitted have also been marked as acknowledged and duplicated, we conclude that all retransmissions in the previous window of data were spurious and no loss occurred.

//= https://www.rfc-editor.org/rfc/rfc9438#section-4.9.2
//= type=test
//= reason=Verifies RFC 3708 D-SACK spurious fast-retransmit detection and congestion control undo for CUBIC alongside Reno.
//# Upon receiving an ACK, a TCP implementation MAY detect spurious fast
//# retransmits either using TCP Timestamps or via D-SACK [RFC2883].
#[test]
fn dsack_undo_rfc3708_rules_a1_a2_a3_a4_b_ecn_cubic_and_rack_interaction() {
    let base_cfg = |alg: CongestionAlgorithm| ConnectionConfig {
        congestion_algorithm: alg,
        cubic_hystart: false,
        sack: true,
        rack: true,
        prr: true,
        prr_pacing: false,
        dsack_undo: true,
        frto: false,
        ecn: true,
        initial_window: InitialWindow::Iw10,
        nagle: false,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };

    // 1) Rules A.2 + B + CUBIC restoration + RFC 8985 §7.5 simultaneous RACK.reo_wnd growth:
    //    Spurious fast retransmit confirmed by D-SACK undoes CC AND grows RACK reordering window.
    for alg in [CongestionAlgorithm::Reno, CongestionAlgorithm::Cubic] {
        let (mut a, _) = pair(base_cfg(alg), 100);
        let base = a.snd_una;
        send_n(&mut a, 40, 0x11, 6000, 6);
        let pipe_prev = a.flight().max(a.congestion.ssthresh());
        // Establish RTT sample so RACK adaptation can grow.
        ack_a(&mut a, 100_040, s_add(base, 1000), 65_535);
        // Trigger fast recovery with 3 SACKed segments above base+1000; retransmit seg (1000..2000).
        sack_o(&mut a, 120_000, base, 1000, &[(2000, 6000)]);
        assert!(a.sack_recovery.is_some());
        let retx = tx(&mut a, 120_000);
        assert_eq!((retx.seq(), retx.len()), (s_u(base, 1000), 1000));
        assert!(a.congestion.ssthresh() < pipe_prev);
        let adapt_before = a.rack.adaptation();
        // Peer delivers original (1000..2000), then receives spurious retx -> ACK=base+6000 + D-SACK (1000..2000).
        sack_o(&mut a, 140_000, base, 6000, &[(1000, 2000)]);
        assert_eq!(a.cold.loss_events.dsack_undos, 1);
        assert_eq!(a.congestion.ssthresh(), pipe_prev);
        assert!(!a.congestion.in_recovery());
        let adapt_after = a.rack.adaptation();
        assert!(
            adapt_after.0 > adapt_before.0 && adapt_after.1 == 16,
            "RFC 8985 §7.5: D-SACK must simultaneously grow RACK reo_wnd multiplier & persist=16"
        );
    }

    // 1b) Spurious RTO confirmed by D-SACK (with non-empty scoreboard so Rule A.1 does not abort):
    //     restores CUBIC w_max snapshot AND unmarks RACK RTO-marked losses.
    {
        let (mut a, _) = pair(base_cfg(CongestionAlgorithm::Cubic), 150);
        let base = a.snd_una;
        send_n(&mut a, 40, 0x15, 6000, 6);
        let pipe_prev = a.flight().max(a.congestion.ssthresh());
        let rto_t = fire_rto(&mut a);
        assert!(a.rack.lowest_lost(1000).is_some());
        let retx = tx(&mut a, rto_t);
        assert_eq!(retx.seq(), base.0);
        // SACK for (1000..2000) populates scoreboard (avoiding A.1's empty-scoreboard abort).
        sack_o(&mut a, rto_t + 5, base, 0, &[(1000, 2000)]);
        // Advancing ACK to base+2000 with D-SACK for (0..1000) confirms RTO retransmit was spurious!
        sack_o(&mut a, rto_t + 10, base, 2000, &[(0, 1000)]);
        assert_eq!(a.cold.loss_events.dsack_undos, 1);
        assert_eq!(a.congestion.ssthresh(), pipe_prev);
        assert_eq!(
            a.rack.lowest_lost(1000),
            None,
            "Spurious RTO D-SACK undo must unmark RACK RTO-marked losses"
        );
        no_tx(&mut a, rto_t + 10);
    }

    // 2) Rule B aggregate check: 2 retransmits in recovery window; 1st D-SACK must NOT undo,
    //    2nd D-SACK confirming all retransmits triggers undo.
    {
        let (mut a, _) = pair(base_cfg(CongestionAlgorithm::Reno), 200);
        let base = a.snd_una;
        send_n(&mut a, 40, 0x22, 8000, 8);
        let pipe_prev = a.flight().max(a.congestion.ssthresh());
        // SACK blocks leave two holes: [0..1000) and [2000..3000) with >=3 SACKed segs above both.
        sack_o(&mut a, 100, base, 0, &[(1000, 2000), (3000, 8000)]);
        let r1 = tx(&mut a, 101);
        let r2 = tx(&mut a, 102);
        assert_eq!((r1.seq(), r2.seq()), (s_u(base, 0), s_u(base, 2000)));
        // First D-SACK confirms only r1 -> undo_retrans still 1 -> NO undo yet.
        sack_o(&mut a, 110, base, 2000, &[(0, 1000), (3000, 8000)]);
        assert_eq!(a.cold.loss_events.dsack_undos, 0);
        assert!(a.congestion.ssthresh() < pipe_prev);
        // Second D-SACK confirms r2 -> all retransmits confirmed -> UNDO fires!
        sack_o(&mut a, 120, base, 8000, &[(2000, 3000)]);
        assert_eq!(a.cold.loss_events.dsack_undos, 1);
        assert_eq!(a.congestion.ssthresh(), pipe_prev);
    }

    // 3) Rule A.1: empty scoreboard AND DSACK.left == pre_ack_snd_una -> abort undo for this window
    //    (does NOT permanently disable RFC 3708 for the rest of the connection).
    {
        let (mut a, _) = pair(base_cfg(CongestionAlgorithm::Reno), 300);
        let base = a.snd_una;
        send_n(&mut a, 40, 0x33, 4000, 4);
        let rto_t = fire_rto(&mut a);
        assert!(a.scoreboard.is_empty());
        let retx = tx(&mut a, rto_t);
        assert_eq!(retx.seq(), base.0);
        let post_rto_ssthresh = a.congestion.ssthresh();
        // ACK advances past base+4000 with D-SACK (base, base+1000) while scoreboard is empty -> A.1 aborts!
        sack_o(&mut a, rto_t + 10, base, 4000, &[(0, 1000)]);
        assert_eq!(a.cold.loss_events.dsack_undos, 0);
        assert_eq!(a.congestion.ssthresh(), post_rto_ssthresh);
        assert!(!a.cold.dsack_undo_disabled, "Rule A.1 aborts only this window, not connection");
    }

    // 4) Rule A.3: segment retransmitted >1 time -> abort undo for this window.
    {
        let (mut a, _) = pair(base_cfg(CongestionAlgorithm::Reno), 400);
        let base = a.snd_una;
        send_n(&mut a, 40, 0x44, 6000, 6);
        sack_o(&mut a, 100, base, 0, &[(1000, 6000)]);
        let r1 = tx(&mut a, 101);
        assert_eq!(r1.seq(), base.0);
        // RTO fires and retransmits the SAME segment (0..1000) a 2nd time (count == 2).
        let rto_t = fire_rto(&mut a);
        let r2 = tx(&mut a, rto_t);
        assert_eq!(r2.seq(), base.0);
        // Restore non-empty scoreboard context? Even on advancing ACK with D-SACK of retx seg:
        // Rule A.3 (count > 1) aborts undo.
        sack_o(&mut a, rto_t + 10, base, 6000, &[(0, 1000)]);
        assert_eq!(a.cold.loss_events.dsack_undos, 0);
        assert!(!a.cold.dsack_undo_disabled);
    }

    // 5) Rule A.4: D-SACK for a never-retransmitted segment permanently disables RFC 3708 undo
    //    for the remainder of the connection (both outside recovery and during recovery),
    //    while a legitimate TLP retransmit D-SACK does NOT trigger A.4.
    {
        // 5a) TLP retransmit D-SACK does NOT disable RFC 3708.
        let mut cfg = base_cfg(CongestionAlgorithm::Reno);
        cfg.tlp = true;
        let (mut a, _) = pair(cfg, 500);
        let base = a.snd_una;
        send_n(&mut a, 100_000, 0x55, 4000, 4);
        // Establish RTT sample so TLP is eligible.
        ack_a(&mut a, 200_000, s_add(base, 1000), 65_535);
        let pto = fire_pto(&mut a);
        let probe = tx(&mut a, pto);
        assert_eq!(probe.seq(), s_u(base, 3000));
        // Peer ACKs all 4000 and reports D-SACK for TLP tail probe (3000..4000).
        sack_o(&mut a, pto + 10_000, base, 4000, &[(3000, 4000)]);
        assert!(
            !a.cold.dsack_undo_disabled,
            "Legitimate TLP probe D-SACK must NOT trigger Rule A.4"
        );

        // 5b) Network-duplicated original segment (never retransmitted) permanently disables undo!
        send_n(&mut a, pto + 20_000, 0x66, 2000, 2);
        let base2 = a.snd_una;
        sack_o(&mut a, pto + 30_000, base2, 2000, &[(0, 1000)]);
        assert!(
            a.cold.dsack_undo_disabled,
            "Rule A.4 must permanently disable RFC 3708 on never-retransmitted D-SACK"
        );

        // Subsequent spurious fast retransmit with valid D-SACK MUST NOT undo!
        send_n(&mut a, pto + 40_000, 0x77, 6000, 6);
        let base3 = a.snd_una;
        sack_o(&mut a, pto + 50_000, base3, 0, &[(1000, 6000)]);
        let t_retx = if a.sack_recovery.is_some() {
            pto + 50_000
        } else {
            // RACK reordering window was armed by the earlier D-SACK; let RACK timer mark loss.
            fire_loss(&mut a)
        };
        assert_eq!(tx(&mut a, t_retx).seq(), base3.0);
        let cut_ssthresh = a.congestion.ssthresh();
        sack_o(&mut a, t_retx + 10_000, base3, 6000, &[(0, 1000)]);
        assert_eq!(a.cold.loss_events.dsack_undos, 0);
        assert_eq!(a.congestion.ssthresh(), cut_ssthresh);
    }

    // 6) ECN-CE/ECE during recovery blocks D-SACK undo (RFC 4015 §3 Step 9).
    {
        let (mut a, _) = pair(base_cfg(CongestionAlgorithm::Reno), 600);
        let base = a.snd_una;
        send_n(&mut a, 40, 0x88, 6000, 6);
        sack_o(&mut a, 100, base, 0, &[(1000, 6000)]);
        assert_eq!(tx(&mut a, 101).seq(), base.0);
        let cut_ssthresh = a.congestion.ssthresh();
        let next = a.receive.next();
        inject_sack(
            &mut a,
            110,
            next,
            s_add(base, 6000),
            ACK | ECE,
            65_535,
            &[],
            &[(base.0, s_u(base, 1000))],
        );
        assert_eq!(a.cold.loss_events.dsack_undos, 0);
        assert_eq!(a.congestion.ssthresh(), cut_ssthresh);
    }
}

#[test]
fn ghost_acks_early_connection_zero_window_wraparound_and_rate_limit() {
    // 1) Early connection (SND.UNA == ISS + 1): SEG.ACK < ISS + 1 rejected as Ghost ACK,
    //    SEG.ACK == ISS + 1 accepted, across normal and wraparound ISS.
    for iss in [100u32, u32::MAX - 2] {
        let (mut a, _) = pair(config(64, 8), iss);
        let iss_plus_one = s_add(Seq(iss), 1);
        assert_eq!(a.snd_una, iss_plus_one);
        assert!(!a.no_iss_check);
        let nx = a.receive.next();
        let classic_low = s_add(a.snd_una, 0u32.wrapping_sub(a.max_snd_wnd));
        for ghost in [Seq(iss), classic_low] {
            let bef = (a.snd_una, a.snd_wnd, a.receive.readable());
            inject(&mut a, 40, nx, ghost, ACK, 1, b"ghost");
            assert_eq!(a.dropped, Some(DropReason::TcpTooOldAck));
            assert_eq!((a.snd_una, a.snd_wnd, a.receive.readable()), bef);
            // Emits challenge ACK and increments challenge_ack_sent.
            let ack_pkt = tx(&mut a, 40);
            assert_eq!((ack_pkt.flags(), ack_pkt.ack(), ack_pkt.len()), (ACK, nx.0, 0));
        }
        assert_eq!(a.challenge_ack_sent, 2);
        // Exact ISS + 1 is accepted.
        inject(&mut a, 45, nx, iss_plus_one, ACK, 64, b"ok");
        assert_eq!(a.receive.readable(), 2);
        assert!(!a.no_iss_check);
    }

    // 2) Zero-window handshake (MAX.SND.WND == 0) then window open: NO.ISS.CHECK must NOT
    //    prematurely latch to true while MAX.SND.WND == 0.
    {
        let (mut a, _) = pair(config(64, 8), 500);
        a.max_snd_wnd = 0;
        a.snd_wnd = 0;
        a.no_iss_check = false;
        let nx = a.receive.next();
        let una = a.snd_una;
        // Valid ACK at ISS + 1 while MAX.SND.WND == 0 (now opening window to 64).
        inject(&mut a, 40, nx, una, ACK, 64, b"");
        assert_eq!(a.max_snd_wnd, 64);
        assert!(!a.no_iss_check, "NO.ISS.CHECK must stay false after zero-window handshake");
        // Ghost ACK below ISS + 1 must still be rejected!
        inject(&mut a, 41, nx, Seq(500), ACK, 64, b"ghost");
        assert_eq!(a.dropped, Some(DropReason::TcpTooOldAck));
        assert_eq!(a.receive.readable(), 0);
        let _ = tx(&mut a, 41);
    }

    // 3) Monotonic transition of NO.ISS.CHECK across 32-bit sequence wraparound (>2 GiB advance).
    {
        let iss = 1000u32;
        let (mut a, _) = pair(config(64, 8), iss);
        let iss_plus_one = s_add(Seq(iss), 1);
        let mut t = 40u64;
        // Advance SND.UNA past ISS + 1 + MAX.SND.WND.
        while a.snd_una.distance_from(iss_plus_one) < a.max_snd_wnd {
            send_w(&mut a, t, b"12345678");
            let high = a.snd_nxt;
            ack_a(&mut a, t + 1, high, 64);
            t += 2;
        }
        let nx = a.receive.next();
        let classic_low = s_add(a.snd_una, 0u32.wrapping_sub(a.max_snd_wnd));
        inject(&mut a, t + 10, nx, classic_low, ACK, 64, b"ab");
        assert!(a.no_iss_check, "NO.ISS.CHECK must latch true once SND.UNA >= ISS+1+MAX.SND.WND");
        assert_eq!(a.receive.readable(), 2);

        // Simulate >2 GiB advance where ISS + 1 > SND.UNA - MAX.SND.WND in wrapping arithmetic!
        let wrapped_una = Seq(iss.wrapping_add(0x9000_0000));
        a.snd_una = wrapped_una;
        a.snd_nxt = wrapped_una;
        a.send_base = wrapped_una;
        let wrapped_low = s_add(wrapped_una, 0u32.wrapping_sub(a.max_snd_wnd));
        assert!(iss_plus_one.after(wrapped_low), "test preconditions wrapping inequality");
        let nx2 = a.receive.next();
        inject(&mut a, t + 20, nx2, wrapped_low, ACK, 64, b"cd");
        assert!(a.no_iss_check, "NO.ISS.CHECK must remain monotonically true across wraparound");
        assert_eq!(a.receive.readable(), 4);
    }

    // 4) RFC 5961 §7 Challenge-ACK rate-limit storm protection on Ghost ACKs & future ACKs.
    {
        let cfg = ConnectionConfig {
            challenge_ack_limit: 3,
            challenge_ack_interval_us: 1_000_000,
            ..config(64, 8)
        };
        let (mut a, _) = pair(cfg, 100);
        let nx = a.receive.next();
        let high = a.snd_nxt;
        let mut emitted = 0u32;
        for i in 0..8u64 {
            let bad_ack = if i % 2 == 0 { Seq(100) } else { s_add(high, 1) };
            inject(&mut a, 1_000 + i * 10, nx, bad_ack, ACK, 64, b"storm");
            if a.transmit(1_000 + i * 10, &mut [0; 256]).unwrap().is_some() {
                emitted += 1;
            }
        }
        assert_eq!(emitted, 3, "Ghost/future ACK storm must be capped at challenge_ack_limit");
        assert_eq!(a.challenge_ack_sent, 3);
        assert_eq!(a.receive.readable(), 0);

        // After challenge_ack_interval_us elapses, budget resets and next Ghost ACK emits again.
        let t_next = 1_000 + 1_000_000;
        inject(&mut a, t_next, nx, Seq(100), ACK, 64, b"after");
        assert!(a.transmit(t_next, &mut [0; 256]).unwrap().is_some());
        assert_eq!(a.challenge_ack_sent, 1);
    }
}

//= https://www.rfc-editor.org/rfc/rfc8961#section-4
//= type=test
//# In the absence of any knowledge about the latency of a
//# path, the initial RTO MUST be conservatively set to no less than
//# 1 second.
//= https://www.rfc-editor.org/rfc/rfc8961#section-4
//= type=test
//# (a)  The RTO SHOULD be set based on multiple observations of the
//# FT when available.
//= https://www.rfc-editor.org/rfc/rfc8961#section-4
//= type=test
//# (b)  FT observations SHOULD be taken and incorporated into the
//# RTO at least once per RTT or as frequently as data is
//# exchanged in cases where that happens less frequently than
//# once per RTT.
//= https://www.rfc-editor.org/rfc/rfc8961#section-4
//= type=test
//# (c)  FT observations MAY be taken from non-data exchanges.
//= https://www.rfc-editor.org/rfc/rfc8961#section-4
//= type=test
//# (d)  An RTO mechanism MUST NOT use ambiguous FT samples.
//= https://www.rfc-editor.org/rfc/rfc8961#section-4
//= type=test
//# Therefore, in this situation, an implementation
//# MUST NOT use either version of the FT sample and hence not
//# update the RTO (as discussed in [KP87] and [RFC6298]).
//= https://www.rfc-editor.org/rfc/rfc8961#section-4
//= type=test
//# There are cases where two copies of some data are
//# transmitted in a way whereby the sender can tell which is
//# being acknowledged by an incoming ACK.  For example, TCP's
//# timestamp option [RFC7323] allows for packets to be
//# uniquely identified and hence avoid the ambiguity.  In such
//# cases, there is no ambiguity and the resulting samples can
//# update the RTO.
//= https://www.rfc-editor.org/rfc/rfc8961#section-4
//= type=test
//# (3)  Loss detected by the RTO mechanism MUST be taken as an
//# indication of network congestion and the sending rate adapted
//# using a standard mechanism (e.g., TCP collapses the congestion
//# window to one packet [RFC5681]).
//= https://www.rfc-editor.org/rfc/rfc8961#section-4
//= type=test
//# (4)  Each time the RTO is used to detect a loss, the value of the RTO
//# MUST be exponentially backed off such that the next firing
//# requires a longer interval.
//= https://www.rfc-editor.org/rfc/rfc8961#section-4
//= type=test
//# The backoff SHOULD be removed after
//# either (a) the subsequent successful transmission of non-
//# retransmitted data, or (b) an RTO passes without detecting
//# additional losses.
//= https://www.rfc-editor.org/rfc/rfc8961#section-4
//= type=test
//# A maximum value MAY be placed on the RTO.
//= https://www.rfc-editor.org/rfc/rfc8961#section-4
//= type=test
//# The maximum RTO MUST
//# NOT be less than 60 seconds (as specified in [RFC6298]).

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.1
//= type=test
//# Because of the variability of the networks that compose an
//# internetwork system and the wide range of uses of TCP connections,
//# the retransmission timeout (RTO) must be dynamically determined.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.2
//= type=test
//# RFC 6298 describes exponential backoff of RTO
//# values, including keeping the backed-off value until a subsequent
//# segment with new data has been sent and acknowledged without
//# retransmission.
#[test]
fn rfc8961_all_seven_section4_invariants() {
    // Invariant 1 & 4(c): Initial RTO >= 1s before any path latency knowledge, even when
    // rto_min_us < 1s; non-data SYN/SYN-ACK exchange MAY populate the first FT sample.
    let subsec_cfg = ConnectionConfig {
        rto_min_us: 200_000,
        nagle: false,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };
    let mut syn_conn = Connection::active(tuple(), subsec_cfg.clone(), 100, 0).unwrap();
    assert_eq!(syn_conn.rtt.srtt(), None);
    assert!(syn_conn.rtt.rto() >= 1_000_000, "RFC 8961 §4(1): initial RTO MUST be >= 1s");
    let syn_bytes = packet(&mut syn_conn, 0);
    assert_eq!(syn_conn.rto_deadline, Some(1_000_000));
    let mut syn_peer = Connection::passive(
        reverse(tuple()),
        subsec_cfg.clone(),
        200,
        20_000,
        &seg_a(&syn_bytes),
    )
    .unwrap();
    let synack_bytes = packet(&mut syn_peer, 20_000);
    syn_conn.input(40_000, &seg_b(&synack_bytes)).unwrap();
    assert_eq!(
        syn_conn.rtt.srtt(),
        Some(40_000),
        "RFC 8961 §4(2)(c): non-data SYN/SYN-ACK exchange populates FT observation"
    );
    assert_eq!(syn_conn.acknowledged, 0);

    // Invariant 2: Independent per-connection/path RTT estimates, multi-sample smoothing
    // (§4(2)(a)), and continuous once-per-RTT / sparse-exchange sampling (§4(2)(b)).
    let (mut fast, _) = pair(subsec_cfg.clone(), 100);
    let (mut slow, _) = pair(subsec_cfg.clone(), 200);
    send_w(&mut fast, 100_000, &[1; 1000]);
    ack_nxt(&mut fast, 120_000, 65_535); // 20ms RTT
    send_w(&mut slow, 100_000, &[2; 1000]);
    ack_nxt(&mut slow, 300_000, 65_535); // 200ms RTT
    let slow_srtt_1 = slow.rtt.srtt().unwrap();
    let slow_rto_1 = slow.rtt.rto();
    assert!(fast.rtt.srtt().unwrap() < 10_000);
    assert!(slow_srtt_1 > 20_000);
    assert!(slow_rto_1 > fast.rtt.rto());
    // Multiple sparse FT observations (> 1 RTT apart) smoothly update SRTT & RTO rather
    // than discarding history or freezing on a single observation.
    send_w(&mut slow, 1_000_000, &[2; 1000]);
    ack_nxt(&mut slow, 1_400_000, 65_535); // 400ms RTT
    let slow_srtt_2 = slow.rtt.srtt().unwrap();
    assert!(
        slow_srtt_2 > slow_srtt_1 && slow_srtt_2 < 400_000,
        "RFC 8961 §4(2)(a,b): multi-sample smoothing must blend prior SRTT ({slow_srtt_1}) and new 400ms FT (got {slow_srtt_2})"
    );
    assert!(slow.rtt.rto() > slow_rto_1);

    // Invariant 3: Karn's algorithm (no RTT/RTO update from ambiguous retransmission without TS;
    // disambiguated sample permitted when Timestamps are negotiated).
    {
        let (mut no_ts, _) = pair(subsec_cfg.clone(), 300);
        send_w(&mut no_ts, 100_000, &[1; 1000]);
        ack_nxt(&mut no_ts, 120_000, 65_535);
        let before_srtt = no_ts.rtt.srtt();
        assert!(before_srtt.is_some());
        send_w(&mut no_ts, 200_000, &[2; 1000]);
        let rto_t = fire_rto(&mut no_ts);
        let backed_off_rto = no_ts.rtt.rto();
        packet(&mut no_ts, rto_t);
        ack_nxt(&mut no_ts, rto_t + 500_000, 65_535);
        assert_eq!(
            no_ts.rtt.srtt(),
            before_srtt,
            "RFC 8961 §4(2)(d): Karn's algorithm MUST NOT sample ambiguous retransmissions"
        );
        assert_eq!(
            no_ts.rtt.rto(),
            backed_off_rto,
            "RFC 8961 §4(2)(d): ambiguous FT sample MUST NOT update RTO"
        );

        let ts_cfg = ConnectionConfig {
            timestamps: true,
            ..subsec_cfg.clone()
        };
        let (mut with_ts, mut peer) = pair(ts_cfg, 400);
        // Seed a distinct baseline SRTT (handshake + 20ms warm segment) before the
        // retransmission so we prove the timestamped retransmission's 200ms RTT
        // actually updates SRTT rather than merely preserving handshake SRTT.
        with_ts.write(&[2; 1000]).unwrap();
        let warm = tx(&mut with_ts, 50_000);
        in_pkt(&mut peer, 60_000, &warm);
        let warm_ack = tx(&mut peer, 60_000);
        in_pkt(&mut with_ts, 70_000, &warm_ack);
        let before_srtt = with_ts.rtt.srtt().expect("baseline SRTT must be established");
        assert!(
            before_srtt <= 25_000,
            "baseline SRTT should reflect handshake + 20ms warm flight (got {before_srtt})"
        );
        with_ts.write(&[3; 1000]).unwrap();
        let orig = tx(&mut with_ts, 100_000);
        let rto_t = fire_rto(&mut with_ts);
        let retx = tx(&mut with_ts, rto_t);
        assert!(
            with_ts.karn_pending,
            "retransmission with timestamps must arm Karn timestamp RTT sampling"
        );
        // Deliver the retransmitted segment so peer echoes retx's TSval; distinct RTT = 200ms.
        in_pkt(&mut peer, rto_t + 100_000, &retx);
        let ack = tx(&mut peer, rto_t + 100_000);
        in_pkt(&mut with_ts, rto_t + 200_000, &ack);
        let _ = orig;
        let after_srtt = with_ts.rtt.srtt().expect("SRTT must remain populated");
        assert!(
            !with_ts.karn_pending,
            "timestamped retransmission ACK must consume Karn pending state"
        );
        assert!(
            after_srtt > before_srtt + 20_000,
            "RFC 8961 §4(3): Timestamps must update SRTT from the 200ms retransmitted sample (before={before_srtt}, after={after_srtt})"
        );
    }

    // Invariant 5: Timeout expiry MUST trigger congestion reduction (ssthresh cut, cwnd = 1*MSS).
    for alg in [CongestionAlgorithm::Reno, CongestionAlgorithm::Cubic] {
        let cfg = ConnectionConfig {
            congestion_algorithm: alg,
            initial_window: InitialWindow::Iw10,
            ..subsec_cfg.clone()
        };
        let (mut c, _) = pair(cfg, 500);
        send_n(&mut c, 40, 9, 10_000, 10);
        let before_cwnd = c.congestion.cwnd();
        fire_rto(&mut c);
        assert!(c.congestion.ssthresh() < before_cwnd);
        assert_eq!(
            c.congestion.cwnd(),
            1000,
            "RFC 8961 §4(5): RTO MUST reduce cwnd to 1 SMSS"
        );
    }

    // Invariant 6 & 7: Exponential backoff (1s -> 2s -> 4s -> ...) capped at max_RTO >= 60s
    // in both microsecond and nanosecond CallerTimebase, and reset on valid progress.
    for scale in [1u64, 1_000u64] {
        let mut cfg = ConnectionConfig {
            rto_min_us: 1_000_000,
            user_timeout_us: 600_000_000,
            ..config(65_536, 1000)
        };
        cfg.timebase.units_per_second = 1_000_000 * scale;
        let (mut c, _) = pair(cfg, 600);
        let sec = 1_000_000 * scale;
        let t0 = 100 * scale;
        send_w(&mut c, t0, &[7; 1000]);
        assert_eq!(c.rto_deadline, Some(t0 + sec));
        let mut prev_rto = sec;
        let mut hit_max = false;
        for step in 0..8 {
            let dl = fire_rto(&mut c);
            packet(&mut c, dl);
            let next_rto = c.rto_deadline.unwrap() - dl;
            if step < 5 {
                assert_eq!(
                    next_rto,
                    prev_rto * 2,
                    "RFC 8961 §4(6): exponential backoff step {step}"
                );
            } else {
                assert!(
                    next_rto >= 60 * sec,
                    "RFC 8961 §4(7): max_RTO MUST NOT be less than 60s (got {next_rto})"
                );
                hit_max = true;
            }
            prev_rto = next_rto;
        }
        assert!(hit_max && c.consecutive_timeouts == 8);
        // Valid progress resets backoff; fresh non-retransmitted segment samples RTT cleanly.
        let t_ack = c.rto_deadline.unwrap() - sec;
        ack_nxt(&mut c, t_ack, 65_535);
        assert_eq!(c.consecutive_timeouts, 0, "RFC 8961 §4(6): progress clears backoff");
        send_w(&mut c, t_ack + sec, &[8; 1000]);
        ack_nxt(&mut c, t_ack + sec + 50_000 * scale, 65_535);
        assert!(c.rtt.rto() <= 2 * sec, "RFC 8961 §4(6): fresh RTT restores normal RTO");
    }
}

//= https://www.rfc-editor.org/rfc/rfc5682#section-2.1
//= type=test
//# b) If the acknowledgment advances the window (i.e., if it acknowledges data that was not retransmitted after the timeout), declare the timeout spurious, set SpuriousRecovery to SPUR_TO, and set the value of the "recover" variable to SND.UNA (the oldest unacknowledged sequence number [Pos81]).

//= https://www.rfc-editor.org/rfc/rfc4015#section-3.4
//= type=test
//# This is unless the acceptable ACK signals congestion through the ECN-Echo flag [RFC3168]. In that case, the TCP sender MUST refrain from reversing congestion control state.

//= https://www.rfc-editor.org/rfc/rfc5682#section-3.1
//= type=test
//# If the algorithm
//# exits with SpuriousRecovery set to SPUR_TO, "RecoveryPoint" is set to
//# SND.UNA, thus allowing fast recovery on incoming duplicate
//# acknowledgments.
#[test]
fn frto_ecn_spurious_rto_still_updates_recover_for_next_real_loss() {
    // Regression: when F-RTO confirms spurious RTO but ECN blocks CC window undo,
    // recover MUST still be lowered to SND.UNA and RTO recovery exited so a real loss
    // below the pre-RTO highest_sent still triggers fast/SACK recovery normally.
    for sack in [true, false] {
        let cfg = ConnectionConfig {
            ecn: true,
            frto: true,
            sack,
            rack: false,
            prr: false,
            initial_window: InitialWindow::Iw10,
            nagle: false,
            delayed_ack_us: 0,
            ..config(65_536, 1000)
        };
        let (mut a, _) = pair(cfg, 100);
        let w_cur = 32_767u16;
        ack_una(&mut a, 35, w_cur);
        let base = a.snd_una;
        send_n(&mut a, 40, 1, 7000, 7);
        let rto_t = fire_rto(&mut a);
        assert_eq!(tx(&mut a, rto_t).seq(), base.0);
        let post_rto_ssthresh = a.congestion.ssthresh();
        a.write(&[2; 2000]).unwrap();
        // Step 2 advancing ACK -> Step 2b sends 2 new segments.
        let mut t = rto_t + 10;
        ack_a(&mut a, t, s_add(base, 1000), w_cur);
        let _ = tx(&mut a, t);
        let _ = tx(&mut a, t);
        // Step 3 advancing ACK with ECE confirms spurious RTO at snd_una = base + 2000
        // (well below old highest_sent base + 7000), while ECN blocks CC window undo.
        ack_f(&mut a, t + 10, s_add(base, 2000), ACK | ECE, w_cur);
        if let Some(p) = a.ecn_pause {
            a.timeout(p).unwrap();
            t = p;
        }
        assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);
        assert!(a.congestion.ssthresh() <= post_rto_ssthresh);
        assert!(!a.cold.frto_active());
        assert!(a.sack_post_rto.is_none());

        if sack {
            // Immediate real loss at base + 2000 (< old highest_sent base + 7000) triggers SACK recovery!
            let next = a.receive.next();
            for step in 0..3u64 {
                inject_sack(
                    &mut a,
                    t + 20 + step,
                    next,
                    s_add(base, 2000),
                    ACK,
                    w_cur,
                    &[],
                    &[(s_u(base, 3000), s_u(base, 4000 + step as u32 * 1000))],
                );
            }
            assert!(
                a.sack_recovery.is_some() && a.congestion.in_recovery(),
                "SACK recovery MUST trigger on real loss after F-RTO+ECN spurious RTO"
            );
            assert_eq!(tx(&mut a, t + 30).seq(), s_u(base, 2000));
        } else {
            // Non-SACK NewReno: after one advancing ACK past recover=base+2000 (still < old highest_sent base+7000),
            // 3 dupACKs at base+3000 MUST enter fast recovery immediately.
            ack_a(&mut a, t + 20, s_add(base, 3000), w_cur);
            for step in 0..3u64 {
                ack_a(&mut a, t + 30 + step, s_add(base, 3000), w_cur);
            }
            assert!(
                a.congestion.in_fast_recovery(),
                "NewReno fast recovery MUST trigger on real loss after F-RTO+ECN spurious RTO"
            );
            assert_eq!(tx(&mut a, t + 40).seq(), s_u(base, 3000));
        }
    }
}

#[test]
fn cubic_sync_clock_after_undo_reanchors_stale_w_est() {
    // Regression: when undo_congestion restores a burst-limited cwnd (11 MSS) smaller
    // than old W_est (20 MSS), sync_clock_after_undo MUST clamp W_est so the next
    // partial ACK cannot jump cwnd back to 20+ MSS.
    let tb = CallerTimebase::default();
    let mut c = crate::recovery::Congestion::new(
        1000,
        RecoveryAlgorithm::NewReno,
        InitialWindow::Iw10,
        Seq(0),
    )
    .with_congestion(CongestionAlgorithm::Cubic, tb)
    .with_cubic_hystart(false)
    .with_cubic_fast_convergence(false);
    // Drive CUBIC into CA in the Reno-friendly region with cwnd = 20 MSS and W_est >= 20 MSS.
    c.on_ecn(Seq(1), 10_000, Seq(10_000));
    let mut seq = Seq(10_001);
    let mut now = 100_000u64;
    while c.cwnd() < 20_000 {
        let w = c.cwnd();
        let end = seq.wrapping_add(w);
        c.on_data_sent(now, w, end, true);
        now += 10_000;
        c.prepare_ack(now, Some(10_000), seq.wrapping_add(1000), 1000, u32::MAX);
        c.on_ack(seq.wrapping_add(1000), 1000, w - 1000);
        seq = seq.wrapping_add(1000);
    }
    assert!(c.cwnd() >= 20_000 && c.in_congestion_avoidance());
    // Save undo while cwnd >= 20 MSS and ssthresh = 7000 (flight=10_000 -> pipe_prev=10_000).
    let undo = c.save_undo(10_000, seq.wrapping_add(10_000), true);
    c.on_timeout(10_000, seq.wrapping_add(10_000));
    // Burst-limited undo: flight_after = 1 MSS (1000), bytes_acked = 10 MSS (10_000) -> restored cwnd = 11 MSS (11_000).
    // Since 11_000 > ssthresh (10_000) and prior_ca is true, CUBIC stays directly in CA.
    now += 1_000_000;
    c.undo_congestion(undo, 1000, 10_000, seq, now, false);
    assert_eq!(c.cwnd(), 11_000);
    assert!(c.in_congestion_avoidance());

    // Very next cwnd-limited partial ACK (1 MSS) MUST grow smoothly from 11 MSS, NEVER jump to 20+ MSS!
    let end = seq.wrapping_add(11_000);
    c.on_data_sent(now, 11_000, end, true);
    now += 10_000;
    c.prepare_ack(now, Some(10_000), seq.wrapping_add(1000), 1000, u32::MAX);
    c.on_ack(seq.wrapping_add(1000), 1000, 10_000);
    assert!(
        c.cwnd() >= 11_000 && c.cwnd() <= 11_600,
        "burst-limited CUBIC undo MUST clamp W_est to 11 MSS, not jump to 20+ MSS (got {})",
        c.cwnd()
    );
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3708#section-3
//= type=test
//# (A.2) If the segment was retransmitted exactly one time, mark it as a duplicate.
//= https://www.rfc-editor.org/rfc/rfc3708#section-3
//= type=test
//# (A.3) If the segment was retransmitted more than once processing of this DSACK MUST be terminated and the congestion control state MUST NOT be reverted to its previous state during the current window of data.
fn dsack_undo_cancelled_reserved_retransmit_not_counted_twice() {
    // Regression: cancelling and retrying a reserved retransmission MUST NOT record
    // retransmit history twice in CongestionUndo (which would falsely trigger Rule A.3).
    let cfg = ConnectionConfig {
        sack: true,
        rack: true,
        prr: true,
        prr_pacing: false,
        dsack_undo: true,
        frto: false,
        initial_window: InitialWindow::Iw10,
        nagle: false,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };
    let (mut a, _) = pair(cfg, 100);
    a.local_refusals = true;
    let base = a.snd_una;
    send_n(&mut a, 40, 1, 6000, 6);
    // Establish an RTT sample on the first segment, then SACK 1 segment above [base+1000..base+2000)
    // (< dupthresh=3) so RACK arms its reordering timer and enters PRR timer-repair recovery.
    ack_a(&mut a, 1000, s_add(base, 1000), 65_535);
    let lost_start = s_add(base, 1000);
    sack_o(&mut a, 1500, base, 1000, &[(2000, 3000)]);
    let rack_dl = a.rack.deadline.expect("RACK reordering deadline");
    a.timeout(rack_dl).unwrap();
    assert!(a.sack_recovery.is_some() && a.cold.congestion_undo.is_some());
    assert!(a.prr.is_some_and(|p| p.timer_repair()));

    // 1. Reserve the retransmission of [base+1000..base+2000) without committing yet.
    let mut out = [0u8; 2048];
    let n1 = a.transmit_selected(rack_dl, &mut out, true).unwrap().unwrap();
    let s1 = wire::parse(ip(a.tuple()), &out[..n1]).unwrap();
    assert_eq!((s1.header.sequence, s1.payload.len()), (lost_start.0, 1000));
    assert_eq!(
        a.cold.congestion_undo.as_ref().unwrap().undo_retrans,
        0,
        "uncommitted reserved retransmission MUST NOT increment undo_retrans"
    );

    // 2. Cancel the unsubmitted reservation and re-reserve + commit it.
    assert!(a.cancel_reserved_repair());
    let n2 = a.transmit_selected(rack_dl + 5, &mut out, true).unwrap().unwrap();
    let s2 = wire::parse(ip(a.tuple()), &out[..n2]).unwrap();
    assert_eq!((s2.header.sequence, s2.payload.len()), (lost_start.0, 1000));
    let mut dep = a.last_departure.take().unwrap();
    a.accept_reserved_output(rack_dl + 10, &mut dep, 0, 1000, true).unwrap();

    // 3. Committed once -> undo_retrans == 1, range.count == 1 -> D-SACK cleanly undoes recovery!
    let undo = a.cold.congestion_undo.as_ref().unwrap();
    assert_eq!(undo.undo_retrans, 1);
    assert_eq!(undo.retransmitted_ranges().len(), 1);
    assert_eq!(undo.retransmitted_ranges()[0].count, 1);

    sack_o(&mut a, rack_dl + 50, base, 6000, &[(1000, 2000)]);
    assert_eq!(
        a.cold.loss_events.dsack_undos, 1,
        "D-SACK undo MUST succeed after a cancelled and retried reserved retransmission"
    );
}

#[test]
fn ratelimited_increase_small_cwnd_limited_prefix_does_not_bypass_cap() {
    // Regression: a small cwnd-limited prefix on a cumulative ACK must apply uncapped
    // growth strictly to that prefix while capping the rate-limited remainder.
    // 1. Reno Slow Start: cwnd = 10_000, maxFS = 4_000 (cap = 8_000 < cwnd), 100B cwnd-limited + 900B rate-limited.
    {
        let mut c = crate::recovery::Congestion::new(
            1000,
            RecoveryAlgorithm::NewReno,
            InitialWindow::Iw10,
            Seq(0),
        )
        .with_ratelimited_increase(true);
        // Set up cwnd = 10_000, maxFS = 4_000 (reset via idle restart from higher cwnd -> no,
        // drive via on_data_sent at flight = 10_000 then smaller maxFS after ECN/restart).
        // Start at IW10 = 10_000 (maxFS = 10_000), trigger idle restart to 10_000? Instead use
        // default IW4 = 4_000 -> cap = 2*maxFS = 8_000, grow cwnd cwnd-limited to 8_000 -> maxFS = 8_000,
        // wait: we want cwnd > 2*maxFS or cwnd near 2*maxFS!
        // With IW4 (4000): grow 1 RTT cwnd-limited? Even simpler:
        // cwnd = 7_500, maxFS = 4_000 -> cap = 8_000:
        // 100B cwnd-limited + 900B rate-limited = 1000B ACK:
        //   Old bug: was_cwnd_limited=true -> cwnd = 7500 + 1000 = 8500 (bypassed cap=8000!)
        //   Fixed: 7500 + 100 (uncapped) = 7600, then +900 capped at 8000 -> cwnd = 8000!
        let _ = &mut c;
        let mut r = crate::recovery::Congestion::new(
            1000,
            RecoveryAlgorithm::NewReno,
            InitialWindow::Rfc5681,
            Seq(0),
        )
        .with_ratelimited_increase(true);
        // Start: cwnd = 4000, maxFS = 4000 (cap = 8000).
        // Send 3500B rate-limited across 7 small RTTs to reach cwnd = 7500 while maxFS stays 4000.
        let mut seq = Seq(1);
        for _ in 0..7 {
            r.on_data_sent(100, 500, seq.wrapping_add(500), false);
            r.prepare_ack(200, Some(100), seq.wrapping_add(500), 500, u32::MAX);
            r.on_ack(seq.wrapping_add(500), 500, 0);
            seq = seq.wrapping_add(500);
        }
        assert_eq!(r.cwnd(), 7500);
        // Mark a tiny 100B cwnd-limited prefix [seq..seq+100), followed by 900B rate-limited [seq+100..seq+1000).
        r.on_data_sent(300, 100, seq.wrapping_add(100), true);
        r.on_data_sent(310, 1000, seq.wrapping_add(1000), false);
        r.prepare_ack(400, Some(100), seq.wrapping_add(1000), 1000, u32::MAX);
        r.on_ack(seq.wrapping_add(1000), 1000, 0);
        assert_eq!(
            r.cwnd(),
            8000,
            "Reno SS rate-limited remainder MUST NOT bypass 2*maxFS=8000 ceiling (got {})",
            r.cwnd()
        );
    }

    // 2. Reno Congestion Avoidance: cwnd = 5000, maxFS = 2000 (cap = 3000 < cwnd),
    //    acknowledged = 4500, 100B cwnd-limited + 900B rate-limited -> must NOT cross cwnd=5000!
    {
        let mut r = crate::recovery::Congestion::new(
            1000,
            RecoveryAlgorithm::NewReno,
            InitialWindow::Iw10,
            Seq(0),
        )
        .with_ratelimited_increase(true);
        // ECN at flight=10_000 -> ssthresh=5000, cwnd=5000, maxFS=0; clear ecn_end by advancing past 10_000.
        assert!(r.on_ecn(Seq(1), 10_000, Seq(10_000)));
        r.prepare_ack(100, Some(10), Seq(10_001), 1, u32::MAX);
        r.on_ack(Seq(10_001), 1, 0);
        assert_eq!(r.cwnd(), 5000);
        // Build acknowledged = 4500 via 4500B cwnd-limited? Use flight=2000 with cwnd_limited=true for 4500B:
        let mut seq = Seq(10_001);
        for _ in 0..9 {
            r.on_data_sent(200, 500, seq.wrapping_add(500), true);
            r.prepare_ack(210, Some(10), seq.wrapping_add(500), 500, u32::MAX);
            r.on_ack(seq.wrapping_add(500), 500, 0);
            seq = seq.wrapping_add(500);
        }
        assert_eq!(r.cwnd(), 5000);
        // Now maxFS = 500 (cap = 1500 < cwnd = 5000), acknowledged = 4500.
        // ACK 1000B with only 100B cwnd-limited + 900B rate-limited: 4500+100=4600 < 5000,
        // and the 900B rate-limited remainder must be blocked by cap=1500!
        r.on_data_sent(300, 100, seq.wrapping_add(100), true);
        r.on_data_sent(310, 1000, seq.wrapping_add(1000), false);
        r.prepare_ack(400, Some(10), seq.wrapping_add(1000), 1000, u32::MAX);
        r.on_ack(seq.wrapping_add(1000), 1000, 0);
        assert_eq!(
            r.cwnd(),
            5000,
            "Reno CA rate-limited remainder MUST NOT push acknowledged over cwnd beyond maxFS+SMSS"
        );
    }

    // 3. CUBIC standard Slow Start: cwnd = 7500, maxFS = 4000 (cap = 8000), 100B cwnd-limited + 900B rate-limited.
    {
        let mut c = crate::recovery::Congestion::new(
            1000,
            RecoveryAlgorithm::NewReno,
            InitialWindow::Rfc5681,
            Seq(0),
        )
        .with_congestion(CongestionAlgorithm::Cubic, CallerTimebase::default())
        .with_cubic_hystart(false);
        let mut seq = Seq(1);
        // Grow cwnd to 7500 cwnd-limited with flight=4000? Send 3500B in 500B cwnd-limited steps (maxFS stays 4000).
        for _ in 0..7 {
            c.on_data_sent(100, 500, seq.wrapping_add(500), true);
            c.prepare_ack(200, Some(100), seq.wrapping_add(500), 500, u32::MAX);
            c.on_ack(seq.wrapping_add(500), 500, 0);
            seq = seq.wrapping_add(500);
        }
        assert_eq!(c.cwnd(), 7500);
        c.on_data_sent(300, 100, seq.wrapping_add(100), true);
        c.on_data_sent(310, 1000, seq.wrapping_add(1000), false);
        c.prepare_ack(400, Some(100), seq.wrapping_add(1000), 1000, u32::MAX);
        c.on_ack(seq.wrapping_add(1000), 1000, 0);
        assert_eq!(
            c.cwnd(),
            8000,
            "CUBIC SS rate-limited remainder MUST stay capped at 2*maxFS=8000 (got {})",
            c.cwnd()
        );
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8511#section-3.1
//= type=test
//# ABE does not change the value of beta_{loss} used by current TCP implementations.
fn cubic_abe_simultaneous_ece_and_sack_loss_underfilled_window_uses_flight() {
    // Regression: when flight < cwnd and ECE + SACK loss occur simultaneously under
    // CUBIC + ABE, override_abe_to_loss MUST use min(pre_ecn_basis, eligible_flight),
    // matching standard SACK loss reduction instead of under-reducing from stale cwnd.
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Cubic,
        cubic_hystart: false,
        ecn: true,
        abe: true,
        sack: true,
        rack: false,
        prr: false,
        initial_window: InitialWindow::Iw10,
        nagle: false,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };
    let (mut a, _) = pair(cfg.clone(), 100);
    assert_eq!(a.congestion.cwnd(), 10_000);
    // Send only 4 segments (flight = 4000 < cwnd = 10_000).
    let base = a.snd_una;
    send_n(&mut a, 40, 1, 4000, 4);
    assert_eq!(a.data_flight(), 4000);
    // Simultaneous ECE + SACK loss (3 segments SACKed above base -> enters SACK recovery on same ACK).
    let next = a.receive.next();
    inject_sack(
        &mut a,
        50,
        next,
        base,
        ACK | ECE,
        65_535,
        &[],
        &[(s_u(base, 1000), s_u(base, 4000))],
    );
    assert!(a.sack_recovery.is_some());
    assert_eq!(
        a.congestion.ssthresh(),
        2800,
        "CUBIC ABE simultaneous ECE+SACK with flight=4000<cwnd=10000 MUST cut to 0.7*4000=2800"
    );
    assert_eq!(a.congestion.cwnd(), 2800);

    // Contrast against pure SACK loss without ECE under identical underfilled flight=4000: must match!
    let (mut b, _) = pair(cfg, 200);
    let b_base = b.snd_una;
    send_n(&mut b, 40, 1, 4000, 4);
    let b_next = b.receive.next();
    inject_sack(
        &mut b,
        50,
        b_next,
        b_base,
        ACK,
        65_535,
        &[],
        &[(s_u(b_base, 1000), s_u(b_base, 4000))],
    );
    assert_eq!(a.congestion.ssthresh(), b.congestion.ssthresh());
    assert_eq!(a.congestion.cwnd(), b.congestion.cwnd());
}

//= https://www.rfc-editor.org/rfc/rfc5682#section-3.1
//= type=test
//# 2) Wait until the acknowledgment of the data retransmitted due to the
//# timeout arrives at the sender.
#[test]
fn frto_segmented_rto_retrans_extends_boundary_and_blocks_false_spurious_rto() {
    // Regression [P1 #1]: when an RTO retransmission [0, 1000) is split on MTU shrink
    // into [0, 500) and [500, 1000), rto_retrans_end MUST extend across contiguous
    // committed fragments during FrtoState::Step1 so ACK 500 -> ACK 1000 NEVER falsely
    // trigger spurious RTO.
    for sack in [false, true] {
        // Case A: Both [0, 500) and [500, 1000) commit before ACK 500 -> ACK 1000 arrive.
        let cfg = ConnectionConfig {
            frto: true,
            dsack_undo: false,
            sack,
            rack: false,
            prr: false,
            ecn: false,
            initial_window: InitialWindow::Iw10,
            nagle: false,
            delayed_ack_us: 0,
            ..config(65_536, 1000)
        };
        let (mut a, _) = pair(cfg.clone(), 1000);
        let base = a.snd_una;
        // Send 4 segments [0..4000) and queue 3000B unsent so F-RTO Step 2 can send new data.
        send_n(&mut a, 40, 1, 7000, 4);
        assert_eq!(a.data_flight(), 4000);
        let dl = a.rto_deadline.unwrap();
        a.timeout(dl).unwrap();

        let mut out = [0u8; 2048];
        let n = a.transmit_selected(dl, &mut out, true).unwrap().unwrap();
        let seg = wire::parse(ip(a.tuple()), &out[..n]).unwrap();
        assert_eq!((seg.header.sequence, seg.payload.len()), (base.0, 1000));
        let mut dep = a.last_departure.take().unwrap();
        // Commit split MTU-shrink fragments [0, 500) then [500, 1000).
        a.accept_reserved_output(dl + 1, &mut dep, 0, 500, false).unwrap();
        a.accept_reserved_output(dl + 2, &mut dep, 500, 500, true).unwrap();

        // ACK 500 acknowledges only the first fragment of the split RTO retransmission:
        // MUST fall back (Step 2a) instead of entering Step 2.
        ack_a(&mut a, dl + 20, s_add(base, 500), 65_535);
        assert!(!a.cold.frto_in_step2(), "sack={sack}: ACK 500 must NOT enter F-RTO Step 2");
        assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);

        // ACK 1000 acknowledges the second fragment of the split RTO retransmission:
        // MUST NOT trigger spurious RTO!
        ack_a(&mut a, dl + 30, s_add(base, 1000), 65_535);
        assert_eq!(
            a.cold.loss_events.spurious_rto_undos, 0,
            "sack={sack}: ACK 500 -> ACK 1000 of split RTO retransmission MUST NOT falsely declare spurious RTO"
        );

        // Case B: Interleaved ACK 500 arrives between fragment [0, 500) and [500, 1000):
        // committing fragment [500, 1000) during Step 2 MUST abort Step 2 so ACK 1000 cannot
        // falsely trigger spurious RTO either.
        let (mut b, _) = pair(cfg.clone(), 2000);
        let b_base = b.snd_una;
        send_n(&mut b, 40, 1, 7000, 4);
        let b_dl = b.rto_deadline.unwrap();
        b.timeout(b_dl).unwrap();
        let _ = b.transmit_selected(b_dl, &mut out, true).unwrap().unwrap();
        let mut b_dep = b.last_departure.take().unwrap();
        b.accept_reserved_output(b_dl + 1, &mut b_dep, 0, 500, false).unwrap();
        ack_a(&mut b, b_dl + 10, s_add(b_base, 500), 65_535);
        b.accept_reserved_output(b_dl + 11, &mut b_dep, 500, 500, true).unwrap();
        assert!(!b.cold.frto_in_step2(), "sack={sack}: second split RTO fragment must abort Step 2");
        ack_a(&mut b, b_dl + 20, s_add(b_base, 1000), 65_535);
        assert_eq!(b.cold.loss_events.spurious_rto_undos, 0);

        // Case C: Genuine spurious RTO after split [0, 500) + [500, 1000) both commit:
        // ACK 1000 enters Step 2 -> sends 2 new segments -> ACK 2000 confirms spurious RTO!
        let (mut c, _) = pair(cfg, 3000);
        let c_base = c.snd_una;
        send_n(&mut c, 40, 1, 7000, 4);
        let c_dl = c.rto_deadline.unwrap();
        c.timeout(c_dl).unwrap();
        let _ = c.transmit_selected(c_dl, &mut out, true).unwrap().unwrap();
        let mut c_dep = c.last_departure.take().unwrap();
        c.accept_reserved_output(c_dl + 1, &mut c_dep, 0, 500, false).unwrap();
        c.accept_reserved_output(c_dl + 2, &mut c_dep, 500, 500, true).unwrap();
        ack_a(&mut c, c_dl + 20, s_add(c_base, 1000), 65_535);
        assert!(c.cold.frto_in_step2(), "sack={sack}: ACK 1000 covering full split RTO enters Step 2");
        let _ = tx(&mut c, c_dl + 21);
        let _ = tx(&mut c, c_dl + 22);
        ack_a(&mut c, c_dl + 30, s_add(c_base, 2000), 65_535);
        assert_eq!(
            c.cold.loss_events.spurious_rto_undos, 1,
            "sack={sack}: genuine spurious RTO after split RTO retransmission still undoes cleanly"
        );
    }
}

#[test]
fn dsack_undo_inline_fixed_capacity_over_64_ranges_aborts_without_panic() {
    // Regression [P2 #6a]: CongestionUndo uses a fixed-capacity inline array of 64 ranges
    // with zero heap allocation at commit time; exceeding 64 distinct ranges cleanly aborts
    // undo for that recovery window without panicking.
    let c = crate::recovery::Congestion::new(
        1000,
        RecoveryAlgorithm::NewReno,
        InitialWindow::Iw10,
        Seq(0),
    );
    let mut undo = c.save_undo(65_000, Seq(65_001), false);
    for i in 0..64u32 {
        let start = Seq(1 + i * 1000);
        undo.record_retransmit(start, start.wrapping_add(500), Seq(65_001));
    }
    assert_eq!(undo.retransmitted_ranges().len(), 64);
    assert!(!undo.dsack_aborted);
    // Confirm all 64 via D-SACK -> undo allowed!
    let mut undo_ok = undo.clone();
    for i in 0..64u32 {
        let start = Seq(1 + i * 1000);
        assert_eq!(
            undo_ok.process_dsack(start, start.wrapping_add(500)),
            crate::recovery::DsackCheck::Matched
        );
    }
    assert!(undo_ok.can_undo_dsack());

    // 65th distinct non-overlapping range -> cleanly aborts undo without allocating or panicking.
    undo.record_retransmit(Seq(1 + 64 * 1000), Seq(1 + 64 * 1000 + 500), Seq(66_001));
    assert_eq!(undo.retransmitted_ranges().len(), 64);
    assert!(undo.dsack_aborted);
    assert!(!undo.can_undo_dsack());
}

#[test]
fn reno_ratelimited_mixed_cumulative_ack_preserves_cwnd_limited_credit() {
    // Regression [P2]: Reno CA mixed cumulative ACK (cwnd-limited prefix + rate-limited tail)
    // MUST preserve fractional growth credit earned by the cwnd-limited prefix instead of
    // zeroing it when cwnd >= maxFS + SMSS.
    let mut r = crate::recovery::Congestion::new(
        1000,
        RecoveryAlgorithm::NewReno,
        InitialWindow::Iw10,
        Seq(0),
    )
    .with_ratelimited_increase(true);
    // Enter CA at cwnd = 10_000, ssthresh = 10_000, maxFS = 0 (via ECN at flight = 20_000).
    let mut seq = Seq(1);
    for _ in 0..10 {
        r.on_data_sent(10, 10_000, seq.wrapping_add(1000), true);
        r.prepare_ack(20, Some(10), seq.wrapping_add(1000), 1000, u32::MAX);
        r.on_ack(seq.wrapping_add(1000), 1000, 9_000);
        seq = seq.wrapping_add(1000);
    }
    assert_eq!(r.cwnd(), 20_000);
    assert!(r.on_ecn(seq, 20_000, seq.wrapping_add(1000)));
    seq = seq.wrapping_add(1001);
    r.prepare_ack(30, Some(10), seq, 1, u32::MAX);
    r.on_ack(seq, 1, 0);
    assert_eq!((r.cwnd(), r.ssthresh()), (10_000, 10_000));

    // Mixed cumulative ACK #1: 6_000B cwnd-limited prefix + 2_000B rate-limited tail.
    // flight_before = 8_000 < cwnd = 10_000, maxFS = 8_000 -> cap = 9_000 < cwnd = 10_000.
    // Current ACK must NOT grow (6_000 < 10_000, rate-limited 2_000 blocked by cap),
    // AND must preserve the 6_000B fractional credit!
    r.on_data_sent(100, 6_000, seq.wrapping_add(6_000), true);
    r.on_data_sent(110, 8_000, seq.wrapping_add(8_000), false);
    r.prepare_ack(200, Some(10), seq.wrapping_add(8_000), 8_000, u32::MAX);
    r.on_ack(seq.wrapping_add(8_000), 8_000, 0);
    seq = seq.wrapping_add(8_000);
    assert_eq!(r.cwnd(), 10_000, "ACK #1 must stay at 10_000 (6000 < 10000 and 2000 rate-limited)");

    // Next cwnd-limited ACK #2 of 4_000B: preserved 6_000 + 4_000 == 10_000 -> cwnd grows to 11_000!
    r.on_data_sent(210, 4_000, seq.wrapping_add(4_000), true);
    r.prepare_ack(220, Some(10), seq.wrapping_add(4_000), 4_000, u32::MAX);
    r.on_ack(seq.wrapping_add(4_000), 4_000, 0);
    seq = seq.wrapping_add(4_000);
    assert_eq!(
        r.cwnd(),
        11_000,
        "ACK #2 MUST observe preserved 6000B credit from ACK #1's cwnd-limited prefix"
    );

    // Mixed ACK whose cwnd-limited prefix alone crosses cwnd (11_000B cwnd-limited + 2_000B rate-limited):
    // must grow by exact 1 SMSS (11_000 -> 12_000, never double-growing on the same ACK).
    r.on_data_sent(300, 11_000, seq.wrapping_add(11_000), true);
    r.on_data_sent(310, 13_000, seq.wrapping_add(13_000), false);
    r.prepare_ack(320, Some(10), seq.wrapping_add(13_000), 13_000, u32::MAX);
    r.on_ack(seq.wrapping_add(13_000), 13_000, 0);
    assert_eq!(r.cwnd(), 12_000);
}

#[test]
fn simultaneous_ece_and_sack_loss_preserves_limited_transmit_exclusion() {
    // Regression [P2]: 10 MSS original flight + 2 MSS Limited Transmit -> 3rd SACK ACK
    // carrying BOTH ECE and SACK loss MUST exclude the 2 MSS Limited Transmit bytes so
    // Reno ssthresh = 5 MSS (5000, NOT 6000) and CUBIC ABE ssthresh = 7 MSS (7000, NOT 8400).
    for (alg, abe, expected_ssthresh) in [
        (CongestionAlgorithm::Reno, false, 5_000u32),
        (CongestionAlgorithm::Reno, true, 5_000u32),
        (CongestionAlgorithm::Cubic, true, 7_000u32),
    ] {
        let cfg = ConnectionConfig {
            congestion_algorithm: alg,
            cubic_hystart: false,
            ecn: true,
            abe,
            sack: true,
            rack: false,
            prr: false,
            initial_window: InitialWindow::Iw10,
            nagle: false,
            delayed_ack_us: 0,
            ..config(65_536, 1000)
        };
        let (mut a, _) = pair(cfg, 500);
        let base = a.snd_una;
        // Send 10 MSS original flight, keep 4 MSS unsent for Limited Transmit.
        send_n(&mut a, 40, 1, 14_000, 10);
        assert_eq!((a.data_flight(), a.congestion.cwnd()), (10_000, 10_000));
        let next = a.receive.next();

        // 2 SACK dupACKs -> 2 MSS Limited Transmit sent (data_flight = 12_000, limited_sent = 2_000).
        inject_sack(&mut a, 50, next, base, ACK, 65_535, &[], &[(s_u(base, 1000), s_u(base, 2000))]);
        let lt1 = tx(&mut a, 51);
        assert_eq!(lt1.len(), 1000);
        inject_sack(&mut a, 52, next, base, ACK, 65_535, &[], &[(s_u(base, 1000), s_u(base, 3000))]);
        let lt2 = tx(&mut a, 53);
        assert_eq!(lt2.len(), 1000);
        assert_eq!((a.data_flight(), a.limited_sent), (12_000, 2_000));

        // 3rd SACK ACK delivers BOTH ECE and SACK loss (3 segments SACKed above base).
        inject_sack(
            &mut a,
            54,
            next,
            base,
            ACK | ECE,
            65_535,
            &[],
            &[(s_u(base, 1000), s_u(base, 4000))],
        );
        assert!(a.sack_recovery.is_some(), "alg={alg:?} abe={abe} must enter SACK recovery");
        assert_eq!(
            a.congestion.ssthresh(),
            expected_ssthresh,
            "alg={alg:?} abe={abe}: simultaneous ECE+SACK with 10 MSS flight + 2 MSS Limited Transmit must yield {expected_ssthresh} (got {})",
            a.congestion.ssthresh()
        );
        assert_eq!(a.congestion.cwnd(), expected_ssthresh);
    }
}

#[test]
fn abe_pending_snapshot_rescales_on_mss_decrease() {
    // Regression [P2]: pending ABE ECN snapshot (pre_cwnd, pre_w_max, pre_basis) MUST be
    // rescaled proportionally in Congestion::set_mss when MSS decreases, matching live CUBIC.
    let mut c = crate::recovery::Congestion::new(
        1000,
        RecoveryAlgorithm::NewReno,
        InitialWindow::Iw10,
        Seq(0),
    )
    .with_congestion(CongestionAlgorithm::Cubic, CallerTimebase::default())
    .with_cubic_hystart(false)
    .with_cubic_fast_convergence(true)
    .with_abe(true);
    // Establish prior w_max = 12_000, then let cwnd = 10_000 < w_max so fast convergence applies.
    let mut seq = Seq(1);
    for _ in 0..2 {
        c.on_data_sent(10, 10_000, seq.wrapping_add(1000), true);
        c.prepare_ack(20, Some(10), seq.wrapping_add(1000), 1000, u32::MAX);
        c.on_ack(seq.wrapping_add(1000), 1000, 9_000);
        seq = seq.wrapping_add(1000);
    }
    assert_eq!(c.cwnd(), 12_000);
    // Trigger one normal loss to record w_max = 12_000 (cwnd -> 8400), then exit and grow to 10_000?
    // Even simpler: trigger first ECN with ABE at cwnd = 12_000 -> w_max = 12_000, cwnd = 10_200,
    // advance past ecn_end, then trigger second ECN with ABE at cwnd = 10_200 (< w_max = 12_000)!
    assert!(c.on_ecn(seq, 12_000, seq.wrapping_add(1000)));
    seq = seq.wrapping_add(1001);
    c.prepare_ack(30, Some(10), seq, 1, u32::MAX);
    c.on_ack(seq, 1, 0);
    assert_eq!(c.cwnd(), 10_200);

    // Second ECN with ABE: pending snapshot records pre_cwnd = 10_200, pre_w_max = 12_000, pre_basis = 10_200.
    assert!(c.on_ecn(seq, 10_200, seq.wrapping_add(10_000)));
    // Decrease MSS by half (1000 -> 500): pending snapshot MUST rescale to (5_100, 6_000, 5_100).
    c.set_mss(500);
    assert_eq!(c.cwnd(), 4_335); // 10_200 * 17/20 = 8670 -> scaled by 500/1000 = 4335

    // Now packet loss in the same recovery window with old 10_200B still in flight:
    // override_abe_to_loss MUST use rescaled pre_basis=5_100 (0.7*5100=3570) and rescaled
    // pre_cwnd=5_100 / pre_w_max=6_000 (fast convergence 5100*17/20=4335, NOT unscaled 8670!).
    assert!(c.on_sack_recovery_with_probe(seq, 10_200, seq.wrapping_add(10_000), None));
    assert_eq!(
        c.ssthresh(),
        3_570,
        "CUBIC ABE override after 1000->500 MSS shrink MUST cut rescaled basis 5100*0.7=3570"
    );
    assert_eq!(c.cwnd(), 3_570);
    // Also verify Reno + ABE rescaling on MSS shrink (1000 -> 500).
    let mut r = crate::recovery::Congestion::new(
        1000,
        RecoveryAlgorithm::NewReno,
        InitialWindow::Iw10,
        Seq(0),
    )
    .with_abe(true);
    assert!(r.on_ecn(Seq(1), 10_000, Seq(10_001)));
    r.set_mss(500);
    assert!(r.on_sack_recovery_with_probe(Seq(1), 10_000, Seq(10_001), None));
    assert_eq!(
        r.ssthresh(),
        2_500,
        "Reno ABE override after 1000->500 MSS shrink MUST cut rescaled basis 5000/2=2500"
    );
}

#[test]
fn batch_gro_latches_no_iss_check_across_2gib_wrap_and_protomem_clears_metadata() {
    // Regression [P2 #6b]: batch GRO (input_gro_run_in) advancing SND.UNA past
    // ISS + 1 + MAX.SND.WND MUST latch `no_iss_check = true`, so after >2 GiB wraparound
    // subsequent scalar RX ACKs are accepted instead of rejected as Ghost ACKs.
    let cfg = ConnectionConfig {
        timestamps: false,
        sack: false,
        ecn: false,
        delayed_ack_us: 0,
        send_capacity: 131_072,
        ..config(65_536, 1000)
    };
    let (mut a, _) = pair(cfg.clone(), 1000);
    assert!(!a.no_iss_check);
    assert_eq!(a.snd_una, Seq(1001));
    // Simulate having sent >MAX.SND.WND bytes and advance SND.UNA past ISS + 1 + max_snd_wnd
    // purely via batch GRO (`input_gro_run_in`), NEVER via scalar RX!
    let max_wnd = a.max_snd_wnd;
    assert_eq!(max_wnd, 65_535);
    let peer_scale = a.peer_scale;
    a.write(&vec![0xaa; (max_wnd + 2000) as usize]).unwrap();
    a.snd_nxt = Seq(1001).wrapping_add(max_wnd + 2000);
    let rcv_nxt = a.receive.next();
    let h = Header {
        source_port: a.tuple().remote.port(),
        destination_port: a.tuple().local.port(),
        sequence: rcv_nxt.0,
        acknowledgment: Seq(1001).wrapping_add(max_wnd + 1000).0,
        flags: ACK,
        ae: false,
        window: (max_wnd >> peer_scale) as u16,
        urgent_pointer: 0,
    };
    let seg = Segment {
        header: h,
        options: wire::Options::default(),
        raw_options: &[],
        payload: b"aaaa",
    };
    let committed = a
        .with_local_tx(|c, pool| {
            c.input_gro_run_in(
                pool,
                100,
                &seg,
                4,
                &[b"aaaa", b"bbbb"],
                8,
                None,
                false,
                None,
            )
        })
        .unwrap();
    assert!(committed);
    assert!(
        a.no_iss_check,
        "batch GRO advancing past ISS + 1 + MAX.SND.WND MUST latch no_iss_check"
    );
    // Now wrap SND.UNA past >2 GiB + MAX.SND.WND (so 32-bit `ISS + 1` is arithmetically
    // `after(snd_una - max_snd_wnd)`!) and verify scalar RX accepts a valid ACK!
    let wrapped_una = Seq(1001).wrapping_add(0x8000_0000 + max_wnd + 4000);
    a.snd_una = wrapped_una;
    a.send_base = wrapped_una;
    a.snd_nxt = wrapped_una.wrapping_add(1000);
    a.acknowledged = u64::from(0x8000_0000u32) + u64::from(max_wnd) + 4000;
    let ack_seg = Segment {
        header: Header {
            sequence: a.receive.next().0,
            acknowledgment: wrapped_una.0,
            ..h
        },
        options: wire::Options::default(),
        raw_options: &[],
        payload: b"cccc",
    };
    a.input(110, &ack_seg).unwrap();
    assert!(
        a.accepted_metadata && a.dropped.is_none(),
        "scalar RX MUST accept valid ACK after >2 GiB wraparound when batch GRO latched no_iss_check"
    );

    // Regression [P2 #6c]: ProtoMem drop in receive_text MUST clear `accepted_metadata`.
    let (mut b, _) = pair(cfg, 2000);
    let b_next = b.receive.next();
    let b_una = b.snd_una;
    // Deliver 1st in-order segment so receive.readable() != 0.
    let seg1 = Segment {
        header: Header {
            source_port: b.tuple().remote.port(),
            destination_port: b.tuple().local.port(),
            sequence: b_next.0,
            acknowledgment: b_una.0,
            flags: ACK,
            ae: false,
            window: 65_535,
            urgent_pointer: 0,
        },
        options: wire::Options::default(),
        raw_options: &[],
        payload: b"hello",
    };
    b.input(50, &seg1).unwrap();
    assert!(b.accepted_metadata && b.dropped.is_none());

    // Exhaust receive_room -> next in-order segment drops with ProtoMem -> accepted_metadata MUST be false!
    b.receive_room = 0;
    let seg2 = Segment {
        header: Header { sequence: b_next.wrapping_add(5).0, ..seg1.header },
        options: wire::Options::default(),
        raw_options: &[],
        payload: b"world",
    };
    b.input(51, &seg2).unwrap();
    assert_eq!(b.dropped, Some(crate::DropReason::ProtoMem));
    assert!(
        !b.accepted_metadata,
        "ProtoMem rcv_queue drop MUST clear accepted_metadata"
    );

    // Exhaust receive_room -> OOO segment drops with ProtoMem -> accepted_metadata MUST be false!
    let seg3 = Segment {
        header: Header { sequence: b_next.wrapping_add(100).0, ..seg1.header },
        options: wire::Options::default(),
        raw_options: &[],
        payload: b"ofo!!",
    };
    b.dropped = None;
    b.input(52, &seg3).unwrap();
    assert_eq!(b.dropped, Some(crate::DropReason::ProtoMem));
    assert!(
        !b.accepted_metadata,
        "ProtoMem OFO drop MUST clear accepted_metadata"
    );
}

//= https://www.rfc-editor.org/rfc/rfc3708#section-3
//= type=test
//= reason=Verifies partial D-SACK coverage leaves remaining retransmitted sub-ranges unmarked as duplicate so no premature undo conclusion or abort occurs (SCTP chunks/TSN do not apply).
//# (B.2) If any segment or chunk is still marked as retransmitted
//# but not marked as duplicate, there are outstanding
//# retransmissions that could indicate loss within this window
//# of data.  We can make no conclusions based on this
//# particular DSACK/duplicate TSN notification.
#[test]
fn dsack_partial_overlap_does_not_undo_until_full_range_covered() {
    // Regression [Astra P1 #1]: 1000B retransmission in non-RACK SACK recovery with a 500B
    // D-SACK on only the second half MUST NOT mark the full range duplicate or undo recovery.
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        sack: true,
        rack: false,
        prr: false,
        dsack_undo: true,
        frto: false,
        initial_window: InitialWindow::Iw10,
        nagle: false,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };
    let (mut a, _) = pair(cfg.clone(), 100);
    let base = a.snd_una;
    send_n(&mut a, 40, 0x11, 6000, 6);
    let pipe_prev = a.flight().max(a.congestion.ssthresh());
    // Trigger non-RACK SACK fast recovery on [0..1000).
    sack_o(&mut a, 100, base, 0, &[(1000, 6000)]);
    assert!(a.sack_recovery.is_some());
    let retx = tx(&mut a, 101);
    assert_eq!((retx.seq(), retx.len()), (base.0, 1000));
    let cut_ssthresh = a.congestion.ssthresh();
    assert!(cut_ssthresh < pipe_prev);

    // Partial 500B D-SACK on second half [500..1000) -> MUST NOT undo!
    sack_o(&mut a, 110, base, 6000, &[(500, 1000)]);
    assert_eq!(
        a.cold.loss_events.dsack_undos, 0,
        "500B partial D-SACK of 1000B retransmission MUST NOT trigger undo"
    );
    assert_eq!(a.congestion.ssthresh(), cut_ssthresh);
    assert!(!a.cold.dsack_undo_disabled);
    assert_eq!(a.cold.congestion_undo.as_ref().unwrap().undo_retrans, 1);

    // Now test middle-covered split: 1000B retrans -> [250..750) splits into 2 uncovered pieces!
    let (mut b, _) = pair(cfg, 200);
    let base_b = b.snd_una;
    send_n(&mut b, 40, 0x22, 6000, 6);
    let pipe_prev_b = b.flight().max(b.congestion.ssthresh());
    sack_o(&mut b, 100, base_b, 0, &[(1000, 6000)]);
    let retx_b = tx(&mut b, 101);
    assert_eq!((retx_b.seq(), retx_b.len()), (base_b.0, 1000));
    sack_o(&mut b, 110, base_b, 6000, &[(250, 750)]);
    assert_eq!(b.cold.loss_events.dsack_undos, 0);
    assert_eq!(b.cold.congestion_undo.as_ref().unwrap().undo_retrans, 2);
    // Cover left piece [0..250) -> still 1 uncovered piece [750..1000) -> still NO undo!
    sack_o(&mut b, 115, base_b, 6000, &[(0, 250)]);
    assert_eq!(b.cold.loss_events.dsack_undos, 0);
    assert_eq!(b.cold.congestion_undo.as_ref().unwrap().undo_retrans, 1);
    // Cover final piece [750..1000) -> 100% covered -> UNDO succeeds!
    sack_o(&mut b, 120, base_b, 6000, &[(750, 1000)]);
    assert_eq!(b.cold.loss_events.dsack_undos, 1);
    assert_eq!(b.congestion.ssthresh(), pipe_prev_b);
}

#[test]
fn dsack_undo_does_not_clear_recovery_while_second_loss_awaits_retransmit() {
    // Regression [Astra P1 #2]: with 2 known losses where loss 1 was retransmitted and loss 2
    // still awaits retransmission, a D-SACK for loss 1 MUST NOT undo or clear recovery/PRR
    // and strand loss 2.
    for rack in [false, true] {
        let cfg = ConnectionConfig {
            congestion_algorithm: CongestionAlgorithm::Reno,
            sack: true,
            rack,
            prr: true,
            prr_pacing: false,
            dsack_undo: true,
            frto: false,
            initial_window: InitialWindow::Iw10,
            nagle: false,
            delayed_ack_us: 0,
            ..config(65_536, 1000)
        };
        let (mut a, _) = pair(cfg.clone(), 300);
        let base = a.snd_una;
        send_n(&mut a, 40, 0x33, 8000, 8);
        // Two holes below recover=8000: loss 1 = [0..1000), loss 2 = [2000..3000).
        sack_o(&mut a, 100, base, 0, &[(1000, 2000), (3000, 8000)]);
        assert!(a.sack_recovery.is_some());
        // Retransmit ONLY loss 1 (loss 2 still awaits retransmission).
        let r1 = tx(&mut a, 101);
        assert_eq!((r1.seq(), r1.len()), (base.0, 1000));

        // D-SACK for loss 1 arrives while loss 2 [2000..3000) is still missing!
        sack_o(&mut a, 110, base, 2000, &[(0, 1000), (3000, 8000)]);
        assert_eq!(
            a.cold.loss_events.dsack_undos, 0,
            "rack={rack}: MUST NOT undo while loss 2 still awaits retransmission"
        );
        assert!(
            a.sack_recovery.is_some(),
            "rack={rack}: recovery MUST remain active so loss 2 is not stranded"
        );
        // Sender MUST immediately retransmit loss 2 [2000..3000).
        let r2 = tx(&mut a, 111);
        assert_eq!(
            (r2.seq(), r2.len()),
            (s_u(base, 2000), 1000),
            "rack={rack}: loss 2 MUST be retransmitted immediately"
        );

        // If loss 2 was a real loss (no D-SACK for loss 2), recovery exits with NO undo.
        sack_o(&mut a, 120, base, 8000, &[]);
        assert_eq!(a.cold.loss_events.dsack_undos, 0);
        assert!(a.sack_recovery.is_none());

        // Contrast: if loss 2 WAS also spurious (D-SACK for loss 2 arrives), undo succeeds!
        let (mut b, _) = pair(cfg, 400);
        let base_b = b.snd_una;
        send_n(&mut b, 40, 0x44, 8000, 8);
        let pipe_prev = b.flight().max(b.congestion.ssthresh());
        sack_o(&mut b, 100, base_b, 0, &[(1000, 2000), (3000, 8000)]);
        assert_eq!(tx(&mut b, 101).seq(), base_b.0);
        sack_o(&mut b, 110, base_b, 2000, &[(0, 1000), (3000, 8000)]);
        assert_eq!(b.cold.loss_events.dsack_undos, 0);
        assert_eq!(tx(&mut b, 111).seq(), s_u(base_b, 2000));
        sack_o(&mut b, 120, base_b, 8000, &[(2000, 3000)]);
        assert_eq!(b.cold.loss_events.dsack_undos, 1);
        assert_eq!(b.congestion.ssthresh(), pipe_prev);
    }
}

#[test]
fn dsack_undo_tlp_then_rto_double_retrans_blocks_undo_without_rule_a4() {
    // Regression [Astra P1 #3]: TLP retransmit (count=1) followed by RTO retransmit of the
    // same bytes (count=2) MUST block D-SACK undo per RFC 3708 Rule A.3 while NOT falsely
    // triggering Rule A.4 permanent network-duplication disable.
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        sack: true,
        rack: true,
        tlp: true,
        prr: true,
        prr_pacing: false,
        dsack_undo: true,
        frto: false,
        initial_window: InitialWindow::Iw10,
        nagle: false,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };
    let (mut a, _) = pair(cfg, 500);
    let base = a.snd_una;
    send_n(&mut a, 100_000, 0x55, 4000, 4);
    // Establish RTT sample and leave ONLY tail segment [3000..4000) + [2000..3000) in flight.
    ack_a(&mut a, 200_000, s_add(base, 2000), 65_535);
    let pto = fire_pto(&mut a);
    let tlp_pkt = tx(&mut a, pto);
    assert_eq!((tlp_pkt.seq(), tlp_pkt.len()), (s_u(base, 3000), 1000));
    assert_eq!(
        a.cold.last_tlp_retrans.map(|t| (t.start(), t.end(), t.fully_dsacked())),
        Some((s_add(base, 3000), s_add(base, 4000), false))
    );

    // Advance ACK past [2000..3000) so [3000..4000) is at SND.UNA (loss timer remains RTO
    // because tlp_end is unresolved), then advance to the real RTO (deferred once to pto + rto
    // because RACK tracks head_sent = pto) -> RTO retransmits [3000..4000) again!
    ack_a(&mut a, pto + 1_000, s_add(base, 3000), 65_535);
    let mut rto_t = fire_rto(&mut a);
    while a.consecutive_timeouts == 0 {
        rto_t = fire_rto(&mut a);
    }
    let rto_pkt = tx(&mut a, rto_t);
    assert_eq!((rto_pkt.seq(), rto_pkt.len()), (s_u(base, 3000), 1000));
    // TLP (count=1) + RTO (count=2) MUST record count == 2 on [3000..4000)!
    let undo = a.cold.congestion_undo.as_ref().unwrap();
    assert_eq!(undo.retransmitted_ranges().len(), 1);
    assert_eq!(undo.retransmitted_ranges()[0].count, 2);

    // D-SACK arrives for [3000..4000): Rule A.3 MUST block undo (count == 2) without
    // falsely triggering Rule A.4 permanent network-duplication disable!
    let cut_ssthresh = a.congestion.ssthresh();
    sack_o(&mut a, rto_t + 10, base, 4000, &[(3000, 4000)]);
    assert_eq!(
        a.cold.loss_events.dsack_undos, 0,
        "TLP + RTO double retransmission MUST block D-SACK undo via Rule A.3"
    );
    assert_eq!(a.congestion.ssthresh(), cut_ssthresh);
    assert!(
        !a.cold.dsack_undo_disabled,
        "TLP + RTO double retransmission MUST NOT falsely trigger Rule A.4 permanent disable"
    );
}

#[test]
fn congestion_undo_is_lazily_boxed_with_zero_steady_state_overhead() {
    // Regression [Astra Memory]: ConnectionCold stores Option<BoxedUndo> (pointer-sized,
    // no inline [RetransmittedRange; 64]), and OOM during pre-reservation degrades cleanly
    // without panicking or allocating at physical TX commit time.
    assert_eq!(
        core::mem::size_of::<Option<crate::recovery::BoxedUndo>>(),
        core::mem::size_of::<usize>()
    );
    assert!(
        core::mem::size_of::<crate::connection::ConnectionCold>() <= 3200,
        "ConnectionCold must stay compact without inline 64-entry undo array (got {} B)",
        core::mem::size_of::<crate::connection::ConnectionCold>()
    );
    let c = crate::recovery::Congestion::new(
        1000,
        RecoveryAlgorithm::NewReno,
        InitialWindow::Iw10,
        Seq(0),
    );
    // OOM on outer box allocation -> returns None cleanly.
    let oom_box = crate::allocation_tests::fail_after(0, || {
        c.save_undo_boxed(10_000, Seq(1), Seq(10_001), false, true, alloc::vec::Vec::new())
    });
    assert!(oom_box.is_none());
    // OOM on inner 64-entry pre-reservation -> conservatively marks aborted/truncated, zero panic!
    let oom_vec = crate::allocation_tests::fail_after(1, || {
        c.save_undo_boxed(10_000, Seq(1), Seq(10_001), false, true, alloc::vec::Vec::new())
    })
    .unwrap();
    assert!(oom_vec.dsack_aborted && oom_vec.ranges_truncated && !oom_vec.can_undo_dsack());
}

#[test]
fn dsack_truncated_overflow_and_late_prior_window_do_not_disable_rule_a4() {
    // Regression [Astra P2 #5]: neither >64-range truncation nor a delayed D-SACK from a
    // prior completed recovery window may permanently disable RFC 3708 via Rule A.4.
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        sack: true,
        rack: false,
        prr: false,
        dsack_undo: true,
        frto: false,
        initial_window: InitialWindow::Iw10,
        nagle: false,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };

    // 1) >64 overflow sets ranges_truncated -> D-SACK for 65th range aborts window ONLY.
    let (mut a, _) = pair(cfg.clone(), 100);
    let base = a.snd_una;
    send_n(&mut a, 40, 0x11, 6000, 6);
    sack_o(&mut a, 100, base, 0, &[(1000, 6000)]);
    let _ = tx(&mut a, 101);
    {
        let u = a.cold.congestion_undo.as_mut().unwrap();
        for i in 1..=65u32 {
            let s = base.wrapping_add(i * 10);
            u.record_retransmit(s, s.wrapping_add(5), s_add(base, 6000));
        }
        assert!(u.dsack_aborted && u.ranges_truncated);
    }
    // D-SACK for the truncated 65th range arrives -> MUST NOT permanently disable undo!
    sack_o(&mut a, 110, base, 6000, &[(650, 655)]);
    assert_eq!(a.cold.loss_events.dsack_undos, 0);
    assert!(
        !a.cold.dsack_undo_disabled,
        ">64 truncated history MUST NOT trigger Rule A.4 permanent disable"
    );

    // 2) Prior completed recovery window (>4 retransmits evicting recent_retrans[4]) followed
    //    by a new recovery window receiving a delayed D-SACK from window 1 -> MUST NOT disable!
    let mut cfg_prr = cfg;
    cfg_prr.prr = true;
    let (mut b, _) = pair(cfg_prr, 200);
    let b1 = b.snd_una;
    send_n(&mut b, 40, 0x22, 10_000, 10);
    // Window 1: enter recovery on [0..1000) (PRR exits at ssthresh=5000 >= 5 MSS for Window 2!),
    // record 5 retransmissions so recent_retrans[4] evicts [0..1000), then complete window 1.
    sack_o(&mut b, 100, b1, 0, &[(1000, 4000)]);
    let _ = tx(&mut b, 101);
    for k in 1..=5u32 {
        b.cold
            .record_recent_retrans(s_add(b1, k * 1000), s_add(b1, k * 1000 + 500));
    }
    ack_a(&mut b, 120, s_add(b1, 10_000), 65_535);
    // Advance one fresh segment past window 1's recover so congestion_undo clears and
    // records prior_retrans_window = [b1..b1+1000).
    send_n(&mut b, 121, 0x23, 1000, 1);
    ack_a(&mut b, 122, s_add(b1, 11_000), 65_535);
    assert!(b.cold.congestion_undo.is_none());

    // Window 2 starts at b2 = b1 + 11_000.
    let b2 = b.snd_una;
    let w2_segs = (b.congestion.cwnd() / 1000).min(5) as usize;
    assert!(w2_segs >= 4, "need >= 4 segments for 3-SACK recovery (cwnd={})", b.congestion.cwnd());
    let w2_bytes = (w2_segs * 1000) as u32;
    send_n(&mut b, 130, 0x33, w2_bytes as usize, w2_segs);
    let pipe_prev2 = b.flight().max(b.congestion.ssthresh());
    sack_o(&mut b, 140, b2, 0, &[(1000, w2_bytes)]);
    assert_eq!(tx(&mut b, 141).seq(), b2.0);
    // Delayed D-SACK from window 1 [b1..b1+1000) arrives during window 2!
    let rcv_next = b.receive.next();
    inject_sack(
        &mut b,
        145,
        rcv_next,
        b2,
        ACK,
        65_535,
        &[],
        &[(b1.0, s_u(b1, 1000)), (s_u(b2, 1000), s_u(b2, w2_bytes))],
    );
    assert!(
        !b.cold.dsack_undo_disabled,
        "delayed D-SACK from prior completed recovery window MUST NOT trigger Rule A.4"
    );
    // Window 2's own D-SACK STILL undoes cleanly!
    sack_o(&mut b, 150, b2, w2_bytes, &[(0, 1000)]);
    assert_eq!(b.cold.loss_events.dsack_undos, 1);
    assert_eq!(b.congestion.ssthresh(), pipe_prev2);
}

//= https://www.rfc-editor.org/rfc/rfc5682#section-3.1
//= type=test
//# 1) When the retransmission timer expires, retransmit the first
//# unacknowledged segment and set SpuriousRecovery to FALSE.
//# Following the recommendation in the SACK specification [MMFR96],
//# reset the SACK scoreboard.
#[test]
fn frto_sack_does_not_treat_pre_rto_sacked_block_as_new_progress() {
    // Regression [Astra P2 #8]: RFC 5682 §3.1 Step 3b MUST NOT treat data that was ALREADY
    // SACKed before the RTO (wiped from the live scoreboard by RTO) as new progress below
    // RecoveryPoint.
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        sack: true,
        rack: false,
        prr: false,
        frto: true,
        dsack_undo: false,
        initial_window: InitialWindow::Iw10,
        nagle: false,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };

    // 1) Pre-RTO SACK [1000..2000) repeated on F-RTO Step 2 ACK -> MUST fall back (NOT spurious!).
    let (mut a, _) = pair(cfg.clone(), 100);
    let base = a.snd_una;
    send_n(&mut a, 40, 0x11, 10_000, 6); // 6 MSS sent [0..6000), 4 MSS unsent [6000..10000)
    // Pre-RTO SACK for [1000..2000) (1 segment < dupthresh so stays Open).
    sack_o(&mut a, 60, base, 0, &[(1000, 2000)]);
    assert!(!a.scoreboard.is_empty());
    let rto_t = fire_rto(&mut a);
    assert!(a.scoreboard.is_empty());
    let r1 = tx(&mut a, rto_t);
    assert_eq!((r1.seq(), r1.len()), (base.0, 1000));
    // Step 1 ACK covers retransmitted [0..1000) -> enters Step 2 and sends 2 new segments.
    ack_a(&mut a, rto_t + 10, s_add(base, 1000), 8192);
    assert!(a.cold.frto_in_step2());
    assert_eq!(tx(&mut a, rto_t + 10).seq(), s_u(base, 6000));
    assert_eq!(tx(&mut a, rto_t + 10).seq(), s_u(base, 7000));

    // Step 2 ACK repeats ONLY the pre-RTO SACKed block [1000..2000) -> NOT new progress!
    sack_o(&mut a, rto_t + 20, base, 1000, &[(1000, 2000)]);
    assert_eq!(
        a.cold.loss_events.spurious_rto_undos, 0,
        "repeating pre-RTO SACKed block MUST NOT declare spurious RTO"
    );
    assert!(!a.cold.frto_active());
    assert!(a.congestion.cwnd() <= 3000);

    // 2) Contrast: Step 2 ACK carries genuinely NEW SACK [1000..3000) -> spurious RTO confirmed!
    let (mut b, _) = pair(cfg, 200);
    let base_b = b.snd_una;
    send_n(&mut b, 40, 0x22, 10_000, 6);
    sack_o(&mut b, 60, base_b, 0, &[(1000, 2000)]);
    let rto_tb = fire_rto(&mut b);
    assert_eq!(tx(&mut b, rto_tb).seq(), base_b.0);
    ack_a(&mut b, rto_tb + 10, s_add(base_b, 1000), 65_535);
    assert_eq!(tx(&mut b, rto_tb + 10).seq(), s_u(base_b, 6000));
    assert_eq!(tx(&mut b, rto_tb + 10).seq(), s_u(base_b, 7000));
    sack_o(&mut b, rto_tb + 20, base_b, 1000, &[(1000, 3000)]);
    assert_eq!(
        b.cold.loss_events.spurious_rto_undos, 1,
        "genuinely new SACK [2000..3000) beyond pre-RTO SACK [1000..2000) confirms spurious RTO"
    );
}

#[test]
fn cubic_abe_simultaneous_tlp_loss_and_ecn_keeps_beta_loss_cwnd() {
    // Regression [Astra P2 #9]: when the same ACK confirms both TLP packet loss and ECN under
    // CUBIC + ABE + PRR, beta_loss (0.70 -> 7700) MUST win and never be raised back up to the
    // ABE target (0.85 -> 9350) by ECN PRR.
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Cubic,
        cubic_hystart: false,
        abe: true,
        prr: true,
        prr_pacing: false,
        tlp: true,
        sack: true,
        rack: true,
        ecn: true,
        initial_window: InitialWindow::Iw10,
        nagle: false,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };
    let (mut b, _) = pair(cfg, 200);
    let base_b = b.snd_una;
    send_n(&mut b, 100_000, 0x33, 10_000, 10);
    // Establish RTT with 1 MSS ACK -> cwnd grows to 11_000, flight drops to 9_000.
    // Send 1 MSS (flight = 10_000, leaving 1_000B cwnd headroom), fire PTO -> TLP retransmits
    // tail [10_000..11_000), then send 1 more segment [11_000..12_000) so ACK for 12_000 is
    // strictly after tlp_end (= 11_000) and triggers TLP loss confirmation!
    ack_a(&mut b, 150_000, s_add(base_b, 1000), 65_535);
    assert_eq!(b.congestion.cwnd(), 11_000);
    b.write(&[0x44; 1000]).unwrap();
    assert_eq!(tx(&mut b, 150_000).seq(), s_u(base_b, 10_000));
    let pto_b = fire_pto(&mut b);
    let probe_b = tx(&mut b, pto_b);
    assert_eq!((probe_b.seq(), probe_b.len()), (s_u(base_b, 10_000), 1000));
    b.write(&[0x55; 1000]).unwrap();
    let beyond = tx(&mut b, pto_b + 1);
    assert_eq!((beyond.seq(), beyond.len()), (s_u(base_b, 11_000), 1000));
    assert_eq!(b.congestion.cwnd(), 11_000);

    // Same ACK confirms BOTH TLP loss (ack = base_b + 12_000 > tlp_end = base_b + 11_000,
    // no D-SACK) AND ECN (ECE flag)!
    let next_b = b.receive.next();
    inject_sack(
        &mut b,
        pto_b + 10,
        next_b,
        s_add(base_b, 12_000),
        ACK | ECE,
        65_535,
        &[],
        &[],
    );
    let exp_loss_b = (11_000u64 * 7 / 10) as u32; // 7700 (beta_loss)
    let abe_b = (11_000u64 * 17 / 20) as u32; // 9350 (beta_ecn)
    assert_eq!(
        (b.congestion.cwnd(), b.congestion.ssthresh()),
        (exp_loss_b, exp_loss_b),
        "simultaneous TLP loss + ECN MUST keep beta_loss ({exp_loss_b}), never ABE ({abe_b})"
    );
    assert_eq!(
        b.congestion.ecn_prr_end(),
        None,
        "ECN PRR MUST NOT overwrite TLP loss reduction"
    );
    assert!(b.prr.is_none());
}

#[test]
fn reno_ecn_reduction_ack_does_not_refill_max_flight_size() {
    // Regression [Astra P2 #10]: on the advancing ACK that triggers an ECN reduction (which
    // resets max_flight_size = 0), on_delivery_ack MUST NOT refill max_flight_size with the
    // pre-reduction flight_before.
    let mut r = crate::recovery::Congestion::new(
        1000,
        RecoveryAlgorithm::NewReno,
        InitialWindow::Iw10,
        Seq(0),
    )
    .with_ratelimited_increase(true);
    // Grow cwnd to 20_000 in slow start.
    let mut seq = Seq(1);
    for _ in 0..10 {
        r.on_data_sent(10, 10_000, seq.wrapping_add(1000), true);
        r.prepare_ack(20, Some(10), seq.wrapping_add(1000), 1000, u32::MAX);
        r.on_ack(seq.wrapping_add(1000), 1000, 9_000);
        seq = seq.wrapping_add(1000);
    }
    assert_eq!(r.cwnd(), 20_000);

    // Trigger ECN reduction with pre-reduction flight = 20_000, followed on the SAME ACK by
    // on_ack_with_ecn(..., ece = true) carrying flight_before = 20_000.
    let ecn_end = seq.wrapping_add(20_000);
    assert!(r.on_ecn(seq, 20_000, ecn_end));
    assert_eq!((r.cwnd(), r.ssthresh()), (10_000, 10_000));
    r.prepare_ack(30, Some(10), seq.wrapping_add(1000), 1000, u32::MAX);
    r.on_ack_with_ecn(seq.wrapping_add(1000), 1000, 19_000, true, None);

    // Move past the ECN epoch with a small rate-limited flight (2_000B < cwnd = 10_000B).
    // If max_flight_size had been refilled to 20_000 on the ECN ACK, cwnd would grow above
    // 10_000 even though actual post-ECN maxFS is only 2_000 (cap = 3_000 < cwnd)!
    let post = ecn_end.wrapping_add(2000);
    for step in 0..10u32 {
        let a = post.wrapping_add(step * 1000);
        r.on_data_sent(40 + u64::from(step), 2_000, a.wrapping_add(1000), false);
        r.prepare_ack(50 + u64::from(step), Some(10), a.wrapping_add(1000), 1000, u32::MAX);
        r.on_ack(a.wrapping_add(1000), 1000, 1_000);
    }
    assert_eq!(
        r.cwnd(),
        10_000,
        "Reno MUST NOT refill max_flight_size on the ECN reduction ACK"
    );
}

#[test]
fn non_sack_reno_abe_preserves_limited_transmit_across_ecn() {
    // Regression [Astra P2 #11]: non-SACK Reno + ABE MUST preserve unacked `limited_sent`
    // across an ECN-marked ACK so a subsequent real loss in the same window still excludes
    // Limited Transmit segments from the reduction basis.
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        recovery_algorithm: RecoveryAlgorithm::NewReno,
        abe: true,
        ecn: true,
        sack: false,
        rack: false,
        prr: false,
        initial_window: InitialWindow::Iw10,
        nagle: false,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };
    let (mut a, _) = primed_pair(cfg, 100);
    let base = a.snd_una;
    send_n(&mut a, 40, 0x11, 14_000, 10);
    assert_eq!((a.data_flight(), a.congestion.cwnd()), (10_000, 10_000));

    // 2 genuine dupACKs (unchanged scaled advertised window!) -> 2 MSS Limited Transmit sent
    // (data_flight = 12_000, limited_sent = 2_000).
    let w = (a.snd_wnd >> a.peer_scale) as u16;
    assert_eq!(u32::from(w) << a.peer_scale, a.snd_wnd);
    ack_a(&mut a, 50, base, w);
    assert_eq!(tx(&mut a, 51).len(), 1000);
    ack_a(&mut a, 52, base, w);
    assert_eq!(tx(&mut a, 53).len(), 1000);
    assert_eq!((a.data_flight(), a.limited_sent), (12_000, 2_000));

    // Advancing ACK (2000B) with ECE arrives -> ABE reduces to 0.8 * 10_000 = 8_000,
    // and MUST preserve limited_sent = 2_000 because Limited Transmit bytes are still unacked!
    let next = a.receive.next();
    inject_sack(&mut a, 60, next, s_add(base, 2000), ACK | ECE, w, &[], &[]);
    assert_eq!(a.congestion.ssthresh(), 8_000);
    assert_eq!(
        a.limited_sent, 2_000,
        "non-SACK Reno ABE MUST preserve limited_sent across ECN ACK"
    );
    assert_eq!(a.data_flight(), 10_000);

    // 3 genuine dupACKs at base+2000 trigger real loss in the same ABE window:
    // eligible flight = data_flight (10_000) - limited_sent (2_000) = 8_000 -> ssthresh = 4_000!
    for t in 61..64u64 {
        ack_a(&mut a, t, s_add(base, 2000), w);
    }
    assert!(a.congestion.in_fast_recovery());
    assert_eq!(
        a.congestion.ssthresh(),
        4_000,
        "loss after ABE ECN MUST exclude preserved Limited Transmit (8000 / 2 = 4000, not 10000 / 2 = 5000)"
    );
}

#[test]
fn batch_ack_and_gro_match_scalar_max_snd_wnd_no_iss_check_order() {
    // Regression [Astra P3 #13]: batch pure-ACK compression, batch GRO (`input_gro_run_in`),
    // and scalar ACK handling MUST update `max_snd_wnd` before latching `no_iss_check` so all
    // three produce identical `max_snd_wnd` and `no_iss_check` state.
    let cfg = ConnectionConfig {
        timestamps: false,
        sack: true,
        rack: true,
        ecn: false,
        delayed_ack_us: 0,
        send_capacity: 262_144,
        ..config(65_536, 1000)
    };
    let make_ep = || {
        use core::net::{IpAddr, Ipv4Addr};
        let mut ep = crate::Endpoint::new(
            crate::EndpointConfig {
                max_connections: 4,
                connection: cfg.clone(),
                ..crate::EndpointConfig::default()
            },
            [1; 32],
            0,
            |_| true,
        )
        .unwrap();
        let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 12345);
        let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 80);
        let id = ep.connect(0, local, remote).unwrap();
        let mut out = [0u8; 2048];
        let syn_p = ep.poll_transmit(0, &mut out, 8).unwrap().packet.unwrap();
        let syn = wire::parse(syn_p.ip, &out[..syn_p.len]).unwrap();
        let iss = syn.header.sequence;
        let peer_ip = crate::IpMetadata {
            source: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            destination: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        };
        let mut sa_buf = [0u8; 64];
        let mut opts = [0u8; 40];
        let olen = wire::write_options(
            &wire::Options { mss: Some(1000), sack_permitted: true, window_scale: Some(1), ..Default::default() },
            &mut opts,
        );
        let sa_n = wire::encode_with(
            peer_ip,
            Header {
                source_port: 80, destination_port: 12345, sequence: 5000,
                acknowledgment: iss.wrapping_add(1), flags: SYN | ACK, ae: false,
                window: 65_535, urgent_pointer: 0,
            },
            &opts[..olen],
            &[],
            &mut sa_buf,
            false,
        )
        .unwrap();
        ep.input(1, peer_ip, &sa_buf[..sa_n]).unwrap();
        let _ = ep.poll_transmit(1, &mut out, 8).unwrap(); // 3rd-leg ACK
        // Enter CA and send+ack 1 full warmup segment (1000B, keeping max_snd_wnd = 65_535)
        // so `leave_slow_path` clears `slow_path` and batch pure-ACK compression becomes eligible.
        ep.slots[id.index()].as_mut().unwrap().connection.batch_test_enter_ca();
        ep.write(id, &vec![0xaa; 81_000]).unwrap();
        while ep.poll_transmit(2, &mut out, 8).unwrap().packet.is_some() {}
        let mut warm_buf = [0u8; 64];
        let warm_n = wire::encode_with(
            peer_ip,
            Header {
                source_port: 80, destination_port: 12345, sequence: 5001,
                acknowledgment: iss.wrapping_add(1 + 1000), flags: ACK, ae: false,
                window: 32_767, urgent_pointer: 0, // 32_767 << 1 = 65_534 <= max_snd_wnd (65_535)
            },
            &[], &[], &mut warm_buf, false,
        ).unwrap();
        ep.input(5, peer_ip, &warm_buf[..warm_n]).unwrap();
        // Ensure full 80_000B remain in flight (SND.NXT = iss + 1 + 81_000) for clean ACK test.
        let conn = &mut ep.slots[id.index()].as_mut().unwrap().connection;
        conn.snd_nxt = Seq(iss).wrapping_add(1 + 81_000);
        assert!(conn.batch_pure_ack_eligible());
        assert_eq!(conn.max_snd_wnd, 65_535);
        assert!(!conn.no_iss_check);
        (ep, id, peer_ip, iss)
    };

    let build_ack = |peer_ip, ack: u32, window: u16| -> alloc::vec::Vec<u8> {
        let mut b = [0u8; 64];
        let n = wire::encode_with(
            peer_ip,
            Header {
                source_port: 80, destination_port: 12345, sequence: 5001,
                acknowledgment: ack, flags: ACK, ae: false, window, urgent_pointer: 0,
            },
            &[],
            &[],
            &mut b,
            false,
        )
        .unwrap();
        b[..n].to_vec()
    };

    let (mut ep_scalar, id_s, peer_ip, iss_s) = make_ep();
    let (mut ep_batch, id_b, _, iss_b) = make_ep();

    // Three pure ACKs that grow max_snd_wnd from 65_535 -> 131_070 (65_535 << 1) while
    // advancing SND.UNA by 10_000, 40_000, then 70_000 (between old and new max_snd_wnd!).
    let s1 = build_ack(peer_ip, iss_s.wrapping_add(1 + 10_000), 65_535);
    let s2 = build_ack(peer_ip, iss_s.wrapping_add(1 + 40_000), 65_535);
    let s3 = build_ack(peer_ip, iss_s.wrapping_add(1 + 70_000), 65_535);
    ep_scalar.input(10, peer_ip, &s1).unwrap();
    ep_scalar.input(10, peer_ip, &s2).unwrap();
    ep_scalar.input(10, peer_ip, &s3).unwrap();

    let b1 = build_ack(peer_ip, iss_b.wrapping_add(1 + 10_000), 65_535);
    let b2 = build_ack(peer_ip, iss_b.wrapping_add(1 + 40_000), 65_535);
    let b3 = build_ack(peer_ip, iss_b.wrapping_add(1 + 70_000), 65_535);
    let mut batch = [
        crate::BatchSegment {
            ip: peer_ip,
            traffic_class: 0,
            tcp: &b1,
            metadata: crate::RxPacketMetadata::default(),
            backing: None,
            rss_hash: 0,
        },
        crate::BatchSegment {
            ip: peer_ip,
            traffic_class: 0,
            tcp: &b2,
            metadata: crate::RxPacketMetadata::default(),
            backing: None,
            rss_hash: 0,
        },
        crate::BatchSegment {
            ip: peer_ip,
            traffic_class: 0,
            tcp: &b3,
            metadata: crate::RxPacketMetadata::default(),
            backing: None,
            rss_hash: 0,
        },
    ];
    let sum = ep_batch.input_batch(10, &mut batch).unwrap();
    assert!(sum.acks_compressed >= 1, "batch pure-ACK compression must fire (got {sum:?})");

    let cs = &ep_scalar.slots[id_s.index()].as_ref().unwrap().connection;
    let cb = &ep_batch.slots[id_b.index()].as_ref().unwrap().connection;
    assert_eq!(cs.max_snd_wnd, 131_070);
    assert_eq!(cb.max_snd_wnd, cs.max_snd_wnd);
    assert!(
        !cs.no_iss_check && !cb.no_iss_check,
        "both scalar and batch ACK MUST update max_snd_wnd before latching no_iss_check"
    );

    // Also compare `input_gro_run_in` vs scalar on the exact same window-growing ACK!
    let (mut g_conn, _) = pair(cfg.clone(), 1000);
    let (mut s_conn, _) = pair(cfg, 1000);
    for c in [&mut g_conn, &mut s_conn] {
        c.write(&vec![0xbb; 80_000]).unwrap();
        c.snd_nxt = Seq(1001).wrapping_add(80_000);
    }
    let h = Header {
        source_port: g_conn.tuple().remote.port(),
        destination_port: g_conn.tuple().local.port(),
        sequence: g_conn.receive.next().0,
        acknowledgment: Seq(1001).wrapping_add(70_000).0,
        flags: ACK,
        ae: false,
        window: 65_535, // scaled << 1 = 131_070 > 70_000!
        urgent_pointer: 0,
    };
    let seg = Segment { header: h, options: wire::Options::default(), raw_options: &[], payload: b"aaaa" };
    assert!(g_conn.with_local_tx(|c, pool| c.input_gro_run_in(pool, 100, &seg, 4, &[b"aaaa", b"bbbb"], 8, None, false, None)).unwrap());
    s_conn.input(100, &seg).unwrap();
    assert_eq!(
        (g_conn.max_snd_wnd, g_conn.no_iss_check),
        (s_conn.max_snd_wnd, s_conn.no_iss_check)
    );
    assert!(!g_conn.no_iss_check);
}

#[test]
fn dsack_undo_preserves_rto_remaining_gap_and_runs_new_loss_on_boundary_ack() {
    // Regression [Astra P1 #3]:
    // Scenario A (gap remaining after RTO): RTO retransmits [0..1000), ACK carries
    // D-SACK [0..1000) + SACK [2000..3000) leaving a real 1-segment gap [1000..2000)
    // below recover (below RFC 6675 3-SACK threshold). Undo MUST NOT fire or wipe
    // sack_post_rto/RACK marks; [1000..2000) MUST be retransmitted immediately.
    for rack in [true, false] {
        let cfg = ConnectionConfig {
            congestion_algorithm: CongestionAlgorithm::Reno,
            sack: true,
            rack,
            prr: true,
            prr_pacing: false,
            dsack_undo: true,
            frto: false,
            initial_window: InitialWindow::Iw10,
            nagle: false,
            delayed_ack_us: 0,
            ..config(65_536, 1000)
        };
        let (mut a, _) = pair(cfg.clone(), 100);
        let base = a.snd_una;
        send_n(&mut a, 40, 0x11, 4000, 4);
        let rto_t = fire_rto(&mut a);
        let r1 = tx(&mut a, rto_t);
        assert_eq!((r1.seq(), r1.len()), (base.0, 1000));
        // ACK advances to base+1000 with D-SACK [0..1000) AND SACK [2000..3000) ->
        // hole [1000..2000) remains (only 1 SACKed segment above it!).
        sack_o(&mut a, rto_t + 10, base, 1000, &[(0, 1000), (2000, 3000)]);
        assert_eq!(
            a.cold.loss_events.dsack_undos, 0,
            "rack={rack}: Scenario A MUST NOT undo while hole [1000..2000) remains after RTO"
        );
        assert!(
            a.sack_post_rto.is_some(),
            "rack={rack}: Scenario A MUST preserve sack_post_rto so [1000..2000) is not stalled"
        );
        // Next transmit MUST immediately repair [1000..2000) without waiting for next RTO!
        let r2 = tx(&mut a, rto_t + 11);
        assert_eq!(
            (r2.seq(), r2.len()),
            (s_u(base, 1000), 1000),
            "rack={rack}: Scenario A MUST immediately retransmit remaining gap [1000..2000)"
        );
        // Real loss on [1000..2000) -> cumulative ACK 4000 without D-SACK -> no undo.
        sack_o(&mut a, rto_t + 20, base, 4000, &[]);
        assert_eq!(a.cold.loss_events.dsack_undos, 0);

        // Contrast: if [1000..2000) was ALSO spurious (D-SACK arrives), undo succeeds!
        let (mut b, _) = pair(cfg, 200);
        let base_b = b.snd_una;
        send_n(&mut b, 40, 0x12, 4000, 4);
        let pipe_prev = b.flight().max(b.congestion.ssthresh());
        let rto_tb = fire_rto(&mut b);
        assert_eq!(tx(&mut b, rto_tb).seq(), base_b.0);
        sack_o(&mut b, rto_tb + 10, base_b, 1000, &[(0, 1000), (2000, 3000)]);
        assert_eq!(b.cold.loss_events.dsack_undos, 0);
        assert_eq!(tx(&mut b, rto_tb + 11).seq(), s_u(base_b, 1000));
        sack_o(&mut b, rto_tb + 20, base_b, 4000, &[(1000, 2000)]);
        assert_eq!(b.cold.loss_events.dsack_undos, 1);
        assert_eq!(b.congestion.ssthresh(), pipe_prev);
    }

    // Scenario B (ACK completing old recovery also reports new loss above old RecoveryPoint):
    // ACK reaches old recovery_point, confirms old retransmit via D-SACK, AND carries SACK
    // indicating a new hole in newly transmitted data above old recovery_point.
    // Undo MUST complete for the old window AND new SACK/RACK loss detection MUST still run!
    for rack in [false, true] {
        let cfg = ConnectionConfig {
            congestion_algorithm: CongestionAlgorithm::Reno,
            sack: true,
            rack,
            prr: false,
            dsack_undo: true,
            frto: false,
            initial_window: InitialWindow::Iw10,
            nagle: false,
            delayed_ack_us: 0,
            ..config(65_536, 1000)
        };
        let (mut a, _) = pair(cfg, 300);
        let base = a.snd_una;
        // Grow cwnd to 12_000 (12 MSS) and establish RTT=100_000 ticks.
        send_n(&mut a, 100_000, 0x21, 2000, 2);
        ack_a(&mut a, 200_000, s_add(base, 2000), 65_535);
        // Send 10 segments [2000..12000) -> flight = 10_000, cwnd = 12_000.
        send_n(&mut a, 200_000, 0x22, 10_000, 10);
        // Enter fast recovery on hole [2000..3000) with SACK [3000..12000) ->
        // old recovery_point = base+12000, ssthresh = cwnd = 5000.
        sack_o(&mut a, 250_000, base, 2000, &[(3000, 12_000)]);
        assert!(a.sack_recovery.is_some());
        let old_retx = tx(&mut a, 250_000);
        assert_eq!((old_retx.seq(), old_retx.len()), (s_u(base, 2000), 1000));
        // During old recovery, pipe=2000 < cwnd=5000 -> send 3 fresh segments [12000..15000),
        // then advance pipe with SACK? Even simpler: grow cwnd to 14_000 before recovery
        // or write 4000 bytes (cwnd=5000, pipe=2000 -> sends 3; need 4 segs [12000..16000) for
        // 3 SACKs above hole [12000..13000)!). Let's verify how many sent and bump cwnd if needed.
        // With cwnd=12_000 and 12_000 in flight, ssthresh=6000, pipe=2000 -> 4 fresh segments!
        let _ = a.snd_nxt;
        // Restart cleanly with 12 segments in flight (base2..base2+12000) so ssthresh=6000!
        let (mut c, _) = pair(
            ConnectionConfig {
                congestion_algorithm: CongestionAlgorithm::Reno,
                sack: true,
                rack,
                prr: false,
                dsack_undo: true,
                frto: false,
                initial_window: InitialWindow::Iw10,
                nagle: false,
                delayed_ack_us: 0,
                ..config(65_536, 1000)
            },
            400,
        );
        let b2 = c.snd_una;
        send_n(&mut c, 100_000, 0x31, 2000, 2);
        ack_a(&mut c, 200_000, s_add(b2, 1000), 65_535);
        ack_a(&mut c, 200_000, s_add(b2, 2000), 65_535);
        assert_eq!(c.congestion.cwnd(), 12_000);
        send_n(&mut c, 200_000, 0x32, 12_000, 12);
        // SACK [3000..14000) leaves hole [2000..3000); recovery_point = b2+14000, cwnd = ssthresh = 6000.
        sack_o(&mut c, 300_000, b2, 2000, &[(3000, 14_000)]);
        assert!(c.sack_recovery.is_some());
        let r_old = tx(&mut c, 300_000);
        assert_eq!((r_old.seq(), r_old.len()), (s_u(b2, 2000), 1000));
        // Pipe is now 1000 (hole) + 1000 (retx) = 2000 <= cwnd 6000 -> send 4 fresh segments [14000..18000)!
        send_n(&mut c, 300_000, 0x33, 4000, 4);
        assert_eq!(c.snd_nxt, s_add(b2, 18_000));

        // Boundary ACK arrives at t = 450_000 (> 300_000 + RTT 100_000):
        // - cum ACK = b2+14000 (reaches old RecoveryPoint!)
        // - D-SACK = [2000..3000) (confirms old retransmit spurious -> triggers D-SACK undo!)
        // - SACK   = [15000..18000) (3 SACKed segments leaving NEW hole [14000..15000)!)
        sack_o(&mut c, 450_000, b2, 14_000, &[(2000, 3000), (15_000, 18_000)]);
        assert_eq!(
            c.cold.loss_events.dsack_undos, 1,
            "rack={rack}: Scenario B MUST undo the old spurious recovery window"
        );
        if !rack {
            assert!(
                c.sack_recovery.is_some(),
                "rack=false: Scenario B MUST immediately enter new SACK recovery for [14000..15000)"
            );
            let r_new = tx(&mut c, 450_001);
            assert_eq!(
                (r_new.seq(), r_new.len()),
                (s_u(b2, 14_000), 1000),
                "rack=false: Scenario B MUST immediately retransmit new hole [14000..15000)"
            );
        } else {
            // Under RACK, either loss was detected immediately OR RACK reordering timer is armed
            // (never dropped silently until full RTO!).
            let t_repair = if c.sack_recovery.is_some() {
                450_001
            } else {
                assert!(
                    c.rack.deadline.is_some(),
                    "rack=true: Scenario B MUST run detect_rack() and arm RACK timer for [14000..15000)"
                );
                let dl = c.rack.deadline.unwrap();
                c.timeout(dl).unwrap();
                assert!(c.sack_recovery.is_some());
                dl
            };
            let r_new = tx(&mut c, t_repair);
            assert_eq!(
                (r_new.seq(), r_new.len()),
                (s_u(b2, 14_000), 1000),
                "rack=true: Scenario B MUST repair new hole [14000..15000) via RACK"
            );
        }
    }
}

#[test]
fn dsack_tlp_partial_overlap_and_cross_recovery_rto_inheritance() {
    // Regression [Astra P1 #4]:
    // (a) Outside recovery, partial D-SACK overlap on a TLP retransmission MUST only
    //     mark the exact overlapping byte sub-range duplicate (NOT the full TLP segment).
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        sack: true,
        rack: true,
        tlp: true,
        prr: false,
        dsack_undo: true,
        frto: false,
        initial_window: InitialWindow::Iw10,
        nagle: false,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };
    let (mut a, _) = pair(cfg.clone(), 100);
    let base = a.snd_una;
    send_n(&mut a, 100_000, 0x41, 4000, 4);
    ack_a(&mut a, 200_000, s_add(base, 2000), 65_535);
    let pto = fire_pto(&mut a);
    let tlp_pkt = tx(&mut a, pto);
    assert_eq!((tlp_pkt.seq(), tlp_pkt.len()), (s_u(base, 3000), 1000));

    // Outside recovery: partial 500B D-SACK on second half [3500..4000) (contained in SACK [3000..4000)).
    sack_o(&mut a, pto + 500, base, 2000, &[(3500, 4000), (3000, 4000)]);
    assert!(!a.cold.dsack_undo_disabled);
    assert!(
        !a.cold.last_tlp_retrans.unwrap().fully_dsacked(),
        "partial 500B D-SACK outside recovery MUST NOT mark full 1000B TLP retransmit duplicate"
    );

    // Enter RTO recovery on [2000..4000), retransmit [2000..3000).
    // Seeded TLP MUST keep [3000..3500) uncovered (dsacked=false) so undo_retrans == 2!
    let mut rto_t = fire_rto(&mut a);
    while a.consecutive_timeouts == 0 {
        rto_t = fire_rto(&mut a);
    }
    let pipe_prev = a.cold.congestion_undo.as_ref().unwrap().pipe_prev;
    let rto_pkt = tx(&mut a, rto_t);
    assert_eq!((rto_pkt.seq(), rto_pkt.len()), (s_u(base, 2000), 1000));
    // [2000..3000) (count=1, dsacked=false) merges with adjacent uncovered TLP half
    // [3000..3500) (count=1, dsacked=false) into [2000..3500), while [3500..4000)
    // stays dsacked=true.
    assert_eq!(
        a.cold.congestion_undo.as_ref().unwrap().retransmitted_ranges(),
        &[
            crate::recovery::RetransmittedRange {
                start: s_add(base, 2000),
                end: s_add(base, 3500),
                count: 1,
                dsacked: false,
            },
            crate::recovery::RetransmittedRange {
                start: s_add(base, 3500),
                end: s_add(base, 4000),
                count: 1,
                dsacked: true,
            },
        ]
    );

    // Populate scoreboard after RTO with [3000..4000) so Rule A.1's empty-scoreboard
    // guard does not abort this window.
    sack_o(&mut a, rto_t + 5, base, 2000, &[(3000, 4000)]);
    // D-SACK confirms ONLY the RTO retransmit [2000..3000) -> [3000..3500) still uncovered -> NO undo!
    sack_o(&mut a, rto_t + 10, base, 4000, &[(2000, 3000)]);
    assert_eq!(
        a.cold.loss_events.dsack_undos, 0,
        "uncovered first half [3000..3500) of TLP MUST block D-SACK undo"
    );
    // Covering final uncovered TLP half [3000..3500) -> 100% covered -> UNDO succeeds!
    sack_o(&mut a, rto_t + 20, base, 4000, &[(3000, 3500)]);
    assert_eq!(a.cold.loss_events.dsack_undos, 1);
    assert_eq!(a.congestion.ssthresh(), pipe_prev);

    // (b) Cross-recovery RTO history inheritance beyond initial undo_marker:
    //     Data newly sent and retransmitted past Window 1's undo_marker MUST retain
    //     count=1 across the recovery boundary so an RTO retransmission raises count=2
    //     and blocks undo per RFC 3708 Rule A.3.
    let (mut b, _) = pair(cfg, 200);
    let b0 = b.snd_una;
    send_n(&mut b, 100_000, 0x42, 2000, 2);
    ack_a(&mut b, 200_000, s_add(b0, 1000), 65_535);
    ack_a(&mut b, 200_000, s_add(b0, 2000), 65_535);
    send_n(&mut b, 200_000, 0x43, 12_000, 12); // [2000..14000)
    // Enter Window 1 fast recovery: undo_marker = b0 + 14_000.
    sack_o(&mut b, 300_000, b0, 2000, &[(3000, 14_000)]);
    assert_eq!(tx(&mut b, 300_000).seq(), s_u(b0, 2000));
    // Send fresh segments [14000..18000) BEYOND undo_marker = b0+14000 during Window 1.
    send_n(&mut b, 300_000, 0x44, 4000, 4);
    // Simulate a retransmission of [14000..15000) (beyond initial undo_marker) during Window 1
    // (e.g., via RACK/SACK repair during the active recovery window):
    // undo_expire extends to b0+18000 while undo_marker stays b0+14000.
    b.cold
        .congestion_undo
        .as_mut()
        .unwrap()
        .record_retransmit(s_add(b0, 14_000), s_add(b0, 15_000), s_add(b0, 18_000));
    // Cumulatively ACK up to old undo_marker (b0+14000): Window 1 exits, while [14000..18000)
    // remains unacked and prev.undo_marker == snd_una!
    ack_a(&mut b, 310_000, s_add(b0, 14_000), 65_535);
    assert!(b.cold.congestion_undo.is_some());
    assert_eq!(b.snd_una, s_add(b0, 14_000));

    // Fire RTO at snd_una = b0+14000 -> retransmits [14000..15000) a SECOND time!
    let mut rto_b = fire_rto(&mut b);
    while b.consecutive_timeouts == 0 {
        rto_b = fire_rto(&mut b);
    }
    let rto_seg = tx(&mut b, rto_b);
    assert_eq!((rto_seg.seq(), rto_seg.len()), (s_u(b0, 14_000), 1000));
    let u = b.cold.congestion_undo.as_ref().unwrap();
    assert_eq!(
        u.retransmitted_ranges(),
        &[crate::recovery::RetransmittedRange {
            start: s_add(b0, 14_000),
            end: s_add(b0, 15_000),
            count: 2,
            dsacked: false,
        }],
        "cross-recovery RTO MUST inherit unacked [14000..15000) beyond old undo_marker -> count=2"
    );
    // D-SACK for [14000..15000) MUST trigger Rule A.3 (no undo) without Rule A.4 permanent disable!
    sack_o(&mut b, rto_b + 10, b0, 18_000, &[(14_000, 15_000)]);
    assert_eq!(b.cold.loss_events.dsack_undos, 0);
    assert!(!b.cold.dsack_undo_disabled);
}

#[test]
fn frto_step2_falls_back_when_local_send_space_or_ledger_full() {
    // Regression [Astra P2 #5]: F-RTO Step 1 -> Step 2 MUST verify actual local
    // transmit capacity (`fresh_send_allowance() != 0 && fresh_entry_room() != 0`),
    // falling back cleanly to conventional RTO recovery instead of stalling.
    use ntcp_path::{ContextId, Dscp, InterfaceKey, IpPrefix, Limits, NextHop, PathRequest, PathService, Route, ScopedAddress};

    // Subcase A: managed path with exhausted local send_space (`fresh_send_allowance() == 0`).
    {
        let t = tuple();
        let ctx = ContextId::new(303);
        let mut ps = PathService::new(
            ctx,
            Limits { links: 1, sources: 1, source_owners: 1, routes: 2, paths: 3, clients: 3 },
            [5; 16],
        )
        .unwrap();
        let link = ps.register_link(InterfaceKey(1), 1500).unwrap();
        let src = ps.register_source(ScopedAddress::new(t.local.ip(), None).unwrap(), link).unwrap();
        ps.add_route(Route {
            destination: IpPrefix::new("0.0.0.0".parse().unwrap(), 0).unwrap(),
            source: None,
            dscp: None,
            link,
            next_hop: NextHop::OnLink,
            metric: 0,
        })
        .unwrap();
        let (client_h, snap) = ps
            .acquire(PathRequest {
                source: src,
                destination: ScopedAddress::new(t.remote.ip(), None).unwrap(),
                dscp: Dscp::new(0).unwrap(),
            })
            .unwrap();
        let cfg = ConnectionConfig {
            frto: true,
            dsack_undo: false,
            sack: true,
            rack: true,
            timestamps: false,
            nagle: false,
            delayed_ack_us: 0,
            initial_window: InitialWindow::Iw10,
            ..config(16_384, 1000)
        };
        let mut a = *Connection::active_with_path(
            t,
            cfg.clone(),
            1000,
            0,
            Some(crate::PreparedPath { client: client_h, snapshot: snap }),
            crate::ReceiveIpCapability::new(ctx, false, 1500),
            None,
        )
        .unwrap();
        let syn = packet(&mut a, 1);
        let mut b = Connection::passive(reverse(t), cfg, 5000, 2, &wire::parse(ip(t), &syn).unwrap()).unwrap();
        deliver(&mut b, &mut a, 3);
        deliver(&mut a, &mut b, 4);

        let base = a.snd_una;
        // Send 4 segments [0..4000) and queue 2000 unsent bytes [4000..6000).
        send_n(&mut a, 40, 0x51, 4000, 4);
        a.write(&[0x52; 2000]).unwrap();
        // Lower send capacity so local send_space <= remaining flight (3000) after ACK1!
        a.set_send_buffer(2000);
        let rto_t = fire_rto(&mut a);
        assert_eq!(tx(&mut a, rto_t).seq(), base.0);
        // ACK1 advances past [0..1000): remaining flight=3000 >= send_space -> fresh_send_allowance() == 0!
        ack_a(&mut a, rto_t + 10, s_add(base, 1000), 65_535);
        assert_eq!(a.fresh_send_allowance(), 0);
        assert!(
            !a.cold.frto_in_step2(),
            "F-RTO MUST NOT enter Step 2 when fresh_send_allowance() == 0"
        );
        // Conventional RTO recovery proceeds immediately with [1000..2000) retransmit!
        let r2 = tx(&mut a, rto_t + 11);
        assert_eq!((r2.seq(), r2.len()), (s_u(base, 1000), 1000));
    }

    // Subcase B: RACK ledger full (`fresh_entry_room() == 0`).
    {
        let (mut d, _) = pair(
            ConnectionConfig {
                frto: true,
                dsack_undo: false,
                sack: true,
                rack: true,
                timestamps: false,
                nagle: false,
                delayed_ack_us: 0,
                initial_window: InitialWindow::Iw10,
                ..config(4096, 1000)
            },
            800,
        );
        // Grow cwnd to >= 40_000 without growing rack past its initial 32-entry slab.
        let mut td = 40u64;
        while d.congestion.cwnd() < 40_000 {
            d.write(&[0x58; 4000]).unwrap();
            for p in drain_pkts(&mut d, td) {
                ack_a(&mut d, td + 1, Seq(p.seq()).wrapping_add(p.len() as u32), 65_535);
            }
            td += 2;
        }
        let d0 = d.snd_una;
        // Queue 4096 bytes upfront and fill all 10B ledger entries until fresh_room() == 0
        // with unsent bytes still queued. Then lower MSS to 5 so RTO retransmits [d0..d0+5),
        // splitting [d0..d0+10) into 2 entries; ACK d0+5 pops [d0..d0+5) while [d0+5..d0+10)
        // stays in the head entry, keeping fresh_room() == 0!
        d.write(&vec![0x5a; 4096]).unwrap();
        d.lower_mss(10).unwrap();
        while d.rack.fresh_room() > 0 {
            td += 1;
            let _ = tx(&mut d, td);
        }
        assert_eq!(d.rack.fresh_room(), 0);
        let offset = d.snd_nxt.distance_from(d.send_base) as usize;
        assert!(d.send.len() > offset, "unsent bytes must remain queued");
        d.lower_mss(5).unwrap();
        let rto_d = fire_rto(&mut d);
        let rd1 = tx(&mut d, rto_d);
        assert_eq!((rd1.seq(), rd1.len()), (d0.0, 5));
        ack_a(&mut d, rto_d + 10, s_add(d0, 5), 65_535);
        assert_eq!(d.rack.fresh_room(), 0);
        assert!(
            !d.cold.frto_in_step2(),
            "F-RTO MUST NOT enter Step 2 when RACK ledger fresh_room() == 0"
        );
        let rd2 = tx(&mut d, rto_d + 11);
        assert_eq!((rd2.seq(), rd2.len()), (s_u(d0, 5), 5));
    }
}

#[test]
fn non_sack_ecn_non_duplicate_ack_resets_connection_duplicate_acks() {
    // Regression [Astra P2 #6]: on non-SACK ECN connections, a non-advancing
    // non-duplicate ACK (e.g., window update with ECE) resets CC's dupack count
    // and MUST also reset Connection::duplicate_acks so subsequent Limited Transmit
    // and PRR do not see an inflated dupack count.
    let cfg = ConnectionConfig {
        sack: false,
        rack: false,
        ecn: true,
        abe: true,
        prr: true,
        prr_pacing: false,
        initial_window: InitialWindow::Iw10,
        nagle: false,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };
    let (mut a, _) = pair(cfg, 100);
    let base = a.snd_una;
    // Align scaled peer window before sending flight so subsequent identical ACKs are pure dupacks.
    let w_init = 32_767u16;
    ack_una(&mut a, 35, w_init);
    send_n(&mut a, 40, 0x61, 6000, 6);
    a.write(&[0x62; 2000]).unwrap();

    // Two pure duplicate ACKs (window unchanged) -> duplicate_acks == 2.
    ack_a(&mut a, 50, base, w_init);
    assert_eq!(a.duplicate_acks, 1);
    assert!(a.limited_pending);
    let _ = tx(&mut a, 51);
    ack_a(&mut a, 52, base, w_init);
    assert_eq!(a.duplicate_acks, 2);
    assert!(a.limited_pending);
    let _ = tx(&mut a, 53);

    // Non-advancing, NON-duplicate ACK (window update) carrying ECE:
    // CC resets dupacks to 0; Connection::duplicate_acks MUST also reset to 0!
    let next = a.receive.next();
    let w_smaller = w_init.saturating_sub(1);
    inject(&mut a, 60, next, base, ACK | ECE, w_smaller, &[]);
    assert_eq!(
        a.duplicate_acks, 0,
        "non-SACK ECN non-duplicate ACK MUST reset Connection::duplicate_acks alongside CC"
    );
    assert!(!a.limited_pending);

    // Subsequent duplicate ACKs must count 1, 2, 3 cleanly (with Limited Transmit on 1 & 2,
    // and fast recovery entry on 3 with exact 2 prior duplicates for PRR).
    a.write(&[0x63; 2000]).unwrap();
    ack_a(&mut a, 70, base, w_smaller);
    assert_eq!(a.duplicate_acks, 1);
    assert!(a.limited_pending, "1st fresh dupack after reset MUST grant Limited Transmit");
    ack_a(&mut a, 71, base, w_smaller);
    assert_eq!(a.duplicate_acks, 2);
    assert!(a.limited_pending, "2nd fresh dupack after reset MUST grant Limited Transmit");
    ack_a(&mut a, 72, base, w_smaller);
    assert_eq!(a.duplicate_acks, 3);
    assert!(a.congestion.in_recovery());
}

#[test]
fn fast_path_flush_single_flight_cc_defers_no_iss_check_until_max_snd_wnd_sync() {
    // Regression [Astra P2 #7]: `fast_path_flush_single_flight_cc` runs while
    // `self.max_snd_wnd` is still stale relative to the hot fast path's expanded
    // `meta_max_snd_wnd`. It MUST NOT latch `no_iss_check = true` using the stale
    // `max_snd_wnd`; `fast_path_sync_from_hot` MUST advance `max_snd_wnd` first
    // before evaluating `update_no_iss_check()`.
    let cfg = ConnectionConfig {
        timestamps: false,
        nagle: false,
        delayed_ack_us: 0,
        initial_window: InitialWindow::Iw10,
        ..config(65_536, 1000)
    };
    let (mut a, _) = pair(cfg, 1000);
    // Start with small max_snd_wnd = 4096 and no_iss_check = false.
    a.snd_wnd = 4096;
    a.max_snd_wnd = 4096;
    a.no_iss_check = false;
    let iss = a.cold.iss;
    let iss_plus_one = iss.wrapping_add(1);
    assert_eq!(a.snd_una, iss_plus_one);

    // Peer expanded window to 65_536 while on hot fast path and ACKed 4096 bytes
    // (reaching ISS + 1 + 4096 == ISS + 1 + old_max_snd_wnd < ISS + 1 + 65_536).
    let ack_4096 = iss_plus_one.wrapping_add(4096);
    let _ = a.fast_path_flush_single_flight_cc(
        ack_4096,
        4096,
        1000,
        None,
        None,
        None,
        100,
    );
    assert!(
        !a.no_iss_check,
        "fast_path_flush_single_flight_cc MUST NOT prematurely latch no_iss_check using stale max_snd_wnd"
    );

    // Now sync from hot snapshot carrying expanded meta_max_snd_wnd = 65_536:
    let enter_rcv = a.receive.next().0;
    let hot = crate::HotFastPathConn {
        snd_una: ack_4096.0,
        snd_nxt: ack_4096.0,
        rcv_nxt: enter_rcv,
        peer_wnd_wire: (65_536u32 >> a.peer_scale) as u16,
        mss: 1000,
        rcv_wnd_wire: 1000,
        ..crate::HotFastPathConn::default()
    };
    assert!(a.fast_path_sync_from_hot(
        &hot, enter_rcv, Some(0), 4096, 0, 100, true, 100, false, None, 100, 100, 0, true, None,
        0, 0, None, 0, 0, 65_536, 0, None,
    ));
    assert_eq!(a.max_snd_wnd, 65_536);
    assert!(
        !a.no_iss_check,
        "after syncing max_snd_wnd=65536, snd_una=ISS+1+4096 MUST keep no_iss_check=false"
    );
    // Ghost ACK below ISS+1 MUST still be rejected!
    let ack_before = a.snd_una;
    let next = a.receive.next();
    inject(&mut a, 110, next, iss, ACK, hot.peer_wnd_wire, &[]);
    assert_eq!(a.snd_una, ack_before);

    // Contrast: once snd_una advances to ISS + 1 + 65_536, fast_path_sync_from_hot latches true.
    let ack_65536 = iss_plus_one.wrapping_add(65_536);
    let hot2 = crate::HotFastPathConn {
        snd_una: ack_65536.0,
        snd_nxt: ack_65536.0,
        rcv_nxt: enter_rcv,
        peer_wnd_wire: (65_536u32 >> a.peer_scale) as u16,
        mss: 1000,
        rcv_wnd_wire: 1000,
        ..crate::HotFastPathConn::default()
    };
    assert!(a.fast_path_sync_from_hot(
        &hot2, enter_rcv, Some(0), 61_440, 61_440, 120, true, 120, false, None, 120, 120, 0, false,
        None, 0, 0, None, 0, 0, 65_536, 0, None,
    ));
    assert!(
        a.no_iss_check,
        "once snd_una >= ISS + 1 + max_snd_wnd, fast_path_sync_from_hot MUST latch no_iss_check=true"
    );
}

//= https://www.rfc-editor.org/rfc/rfc3708#section-3
//= type=test
//= reason=Verifies Rule (A) checks exact non-bridging TCP retransmission sequence ranges across single and multiple recovery windows so un-retransmitted gap bytes never falsely match (SCTP TSN does not apply).
//# (A) Check the corresponding sequence range or TSN to determine
//# whether the segment has been retransmitted.
#[test]
fn dsack_discontiguous_retransmits_do_not_bridge_gap_bytes() {
    // Regression [Astra P2 #9]: discontiguous retransmit history (within a single
    // completed recovery window OR across two separate recovery windows) MUST NOT
    // bridge un-retransmitted gap bytes into a single bounding interval.
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        sack: true,
        rack: false,
        prr: false,
        dsack_undo: true,
        frto: false,
        initial_window: InitialWindow::Iw10,
        nagle: false,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };

    // Subcase A: single recovery window retransmits [0..1000) and [3000..4000),
    // leaving [1000..3000) NEVER retransmitted.
    {
        let (mut a, _) = pair(cfg.clone(), 100);
        let base = a.snd_una;
        send_n(&mut a, 40, 0x71, 8000, 8);
        // Two discontiguous holes: [0..1000) and [3000..4000).
        sack_o(&mut a, 100, base, 0, &[(1000, 3000), (4000, 8000)]);
        assert_eq!(tx(&mut a, 101).seq(), base.0);
        assert_eq!(tx(&mut a, 102).seq(), s_u(base, 3000));
        // Complete recovery and advance 1 fresh segment past undo_expire so
        // exact ranges [0..1000) and [3000..4000) archive into PriorRetransHistory.
        ack_a(&mut a, 110, s_add(base, 8000), 65_535);
        send_n(&mut a, 110, 0x71, 1000, 1);
        ack_a(&mut a, 110, s_add(base, 9000), 65_535);
        assert!(a.cold.congestion_undo.is_none());
        // Delayed D-SACK for actual retransmitted [0..1000) and [3000..4000) -> accepted.
        sack_o(&mut a, 111, base, 9000, &[(0, 1000)]);
        assert!(!a.cold.dsack_undo_disabled);
        sack_o(&mut a, 112, base, 9000, &[(3000, 4000)]);
        assert!(!a.cold.dsack_undo_disabled);
        // D-SACK for NEVER-retransmitted gap [1000..2000) -> MUST trigger Rule A.4!
        sack_o(&mut a, 113, base, 9000, &[(1000, 2000)]);
        assert!(
            a.cold.dsack_undo_disabled,
            "D-SACK for un-retransmitted gap [1000..2000) MUST NOT match bridged span [0..4000)"
        );
    }

    // Subcase B: two separate recovery windows retransmit [0..1000) and [12000..13000),
    // leaving [1000..12000) NEVER retransmitted; partial-gap overlap [500..1500) MUST also fail.
    let cfg_prr = ConnectionConfig { prr: true, prr_pacing: false, ..cfg };
    for &(gap_l, gap_r) in &[(4000u32, 5000u32), (500, 1500)] {
        let (mut b, _) = pair(cfg_prr.clone(), 200);
        let b0 = b.snd_una;
        // Window 1: send 10 segments [0..10000), retransmit [0..1000), complete at 10000
        // (exits recovery with ssthresh = cwnd = 5000 >= 4 MSS for Window 2).
        send_n(&mut b, 40, 0x72, 10_000, 10);
        sack_o(&mut b, 100, b0, 0, &[(1000, 10_000)]);
        assert_eq!(tx(&mut b, 101).seq(), b0.0);
        ack_a(&mut b, 110, s_add(b0, 10_000), 65_535);
        // Advance cleanly [10000..12000) past Window 1 undo_expire -> archives Window 1.
        send_n(&mut b, 120, 0x73, 2000, 2);
        ack_a(&mut b, 130, s_add(b0, 12_000), 65_535);
        assert!(b.cold.congestion_undo.is_none());
        // Window 2: retransmit [12000..13000), complete at 16000 and advance past undo_expire.
        let cwnd_segs = (b.congestion.cwnd() / 1000).min(4) as usize;
        assert!(cwnd_segs >= 4);
        send_n(&mut b, 140, 0x74, 4000, 4);
        sack_o(&mut b, 150, b0, 12_000, &[(13_000, 16_000)]);
        assert_eq!(tx(&mut b, 151).seq(), s_u(b0, 12_000));
        ack_a(&mut b, 160, s_add(b0, 16_000), 65_535);
        send_n(&mut b, 162, 0x75, 1000, 1);
        ack_a(&mut b, 165, s_add(b0, 17_000), 65_535);
        assert!(b.cold.congestion_undo.is_none());

        // D-SACK covering gap bytes MUST trigger Rule A.4!
        sack_o(&mut b, 170, b0, 17_000, &[(gap_l, gap_r)]);
        assert!(
            b.cold.dsack_undo_disabled,
            "D-SACK [{gap_l}..{gap_r}) overlapping un-retransmitted gap MUST trigger Rule A.4"
        );
    }
}

#[test]
fn dsack_boxed_undo_defers_reno_alloc_and_releases_at_undo_expire() {
    // Regression [Astra P2 #10]:
    // (a) Non-SACK Reno fallback MUST NOT allocate BoxedUndo on dupacks 1-2 (or dupacks 4+
    //     while already in recovery); allocation happens ONLY when entering fast recovery.
    {
        let cfg = ConnectionConfig {
            sack: false,
            rack: false,
            prr: false,
            dsack_undo: true,
            frto: false,
            initial_window: InitialWindow::Iw10,
            nagle: false,
            delayed_ack_us: 0,
            ..config(65_536, 1000)
        };
        let (mut a, _) = pair(cfg, 100);
        let base = a.snd_una;
        let w = 32_767u16;
        ack_una(&mut a, 35, w);
        send_n(&mut a, 40, 0x81, 6000, 6);
        let dup_seg = Segment {
            header: Header {
                source_port: a.tuple().remote.port(),
                destination_port: a.tuple().local.port(),
                sequence: a.receive.next().0,
                acknowledgment: base.0,
                flags: ACK,
                ae: false,
                window: w,
                urgent_pointer: 0,
            },
            options: wire::Options::default(),
            raw_options: &[],
            payload: &[],
        };
        // Dupacks 1 and 2 MUST perform ZERO heap allocations!
        crate::allocation_tests::fail_after(0, || {
            a.input(50, &dup_seg).unwrap();
            a.input(51, &dup_seg).unwrap();
        });
        assert_eq!(a.duplicate_acks, 2);
        assert!(
            a.cold.congestion_undo.is_none(),
            "dupacks 1-2 MUST NOT allocate BoxedUndo"
        );
        // Dupack 3 enters fast recovery and allocates BoxedUndo.
        a.input(52, &dup_seg).unwrap();
        assert!(a.congestion.in_recovery());
        assert!(a.cold.congestion_undo.is_some());
        // Dupack 4 (already in recovery) MUST also perform ZERO heap allocations!
        crate::allocation_tests::fail_after(0, || {
            a.input(53, &dup_seg).unwrap();
        });
    }

    // (b) Plain hole-filling ACK 1 landing at `ack == undo_expire` MUST retain `BoxedUndo`
    //     so a trailing D-SACK ACK 2 can still undo RFC 3708 spurious recovery and then
    //     release `BoxedUndo`; meanwhile, real-loss connections reclaim `BoxedUndo` cleanly
    //     on the next advancing ACK past `undo_expire` (returning to `!slow_path`) OR on
    //     idle RTO expiry (idle plain ACK / idle restart).
    {
        let cfg = ConnectionConfig {
            sack: true,
            rack: true,
            prr: false,
            dsack_undo: true,
            frto: false,
            initial_window: InitialWindow::Iw10,
            nagle: false,
            delayed_ack_us: 0,
            ..config(65_536, 1000)
        };
        let (mut a, _) = pair(cfg.clone(), 200);
        let base = a.snd_una;
        send_n(&mut a, 40, 0x82, 6000, 6);
        let pipe_prev = a.flight().max(a.congestion.ssthresh());
        sack_o(&mut a, 100, base, 0, &[(1000, 6000)]);
        assert_eq!(tx(&mut a, 101).seq(), base.0);
        assert_eq!(a.cold.congestion_undo.as_ref().unwrap().undo_expire, s_add(base, 6000));
        // Plain ACK 1 landing at ack == undo_expire MUST retain BoxedUndo for trailing D-SACK ACK 2.
        ack_a(&mut a, 110, s_add(base, 6000), 65_535);
        assert!(
            a.cold.congestion_undo.is_some(),
            "BoxedUndo MUST survive plain hole-filling ACK 1 at ack == undo_expire awaiting trailing D-SACK ACK 2"
        );
        assert!(!a.in_order_state());
        // Trailing D-SACK ACK 2 completes undo and immediately releases BoxedUndo.
        sack_o(&mut a, 115, base, 6000, &[(0, 1000)]);
        assert_eq!(a.cold.loss_events.dsack_undos, 1);
        assert_eq!(a.congestion.ssthresh(), pipe_prev);
        assert!(a.cold.congestion_undo.is_none());
        assert!(a.in_order_state());

        // Normal RACK ACK passing undo_expire after plain ACK 1 (or partial D-SACK) MUST drop
        // BoxedUndo (never leaked on the in-order path!) and return cleanly to `!slow_path`.
        let (mut b, _) = pair(cfg.clone(), 300);
        let b0 = b.snd_una;
        send_n(&mut b, 40, 0x83, 6000, 6);
        sack_o(&mut b, 100, b0, 0, &[(1000, 6000)]);
        assert_eq!(tx(&mut b, 101).seq(), b0.0);
        // Partial D-SACK at ack == undo_expire keeps BoxedUndo alive awaiting remaining half.
        sack_o(&mut b, 110, b0, 6000, &[(500, 1000)]);
        assert!(b.cold.congestion_undo.is_some());
        assert!(!b.in_order_state(), "live BoxedUndo MUST keep slow_path so normal RACK ACKs expire it");
        // Send a fresh segment and ACK past undo_expire (normal RACK ACK, no SACK):
        send_n(&mut b, 120, 0x84, 1000, 1);
        ack_a(&mut b, 130, s_add(b0, 7000), 65_535);
        assert!(
            b.cold.congestion_undo.is_none(),
            "normal RACK ACK passing undo_expire MUST drop BoxedUndo instead of leaking it"
        );
        assert!(b.in_order_state());
        // Next normal RACK ACK cleanly leaves slow_path!
        send_n(&mut b, 140, 0x85, 1000, 1);
        ack_a(&mut b, 150, s_add(b0, 8000), 65_535);
        assert!(!b.slow_path);

        // Idle real-loss connection at ack == undo_expire reclaims BoxedUndo after >= RTO
        // (both on idle plain ACK and on idle-restart fresh send).
        let (mut c, _) = pair(cfg.clone(), 400);
        let c0 = c.snd_una;
        send_n(&mut c, 40, 0x86, 6000, 6);
        sack_o(&mut c, 100, c0, 0, &[(1000, 6000)]);
        assert_eq!(tx(&mut c, 101).seq(), c0.0);
        ack_a(&mut c, 110, s_add(c0, 6000), 65_535);
        assert!(c.cold.congestion_undo.is_some());
        let idle_t = 101 + c.rto();
        ack_a(&mut c, idle_t, s_add(c0, 6000), 65_535);
        assert!(c.cold.congestion_undo.is_none(), "idle plain ACK after >= RTO MUST release BoxedUndo");
        assert!(c.in_order_state());

        let (mut d, _) = pair(cfg, 500);
        let d0 = d.snd_una;
        send_n(&mut d, 40, 0x87, 6000, 6);
        sack_o(&mut d, 100, d0, 0, &[(1000, 6000)]);
        assert_eq!(tx(&mut d, 101).seq(), d0.0);
        ack_a(&mut d, 110, s_add(d0, 6000), 65_535);
        assert!(d.cold.congestion_undo.is_some());
        let restart_t = 101 + d.rto();
        send_n(&mut d, restart_t, 0x88, 1000, 1);
        assert!(d.cold.congestion_undo.is_none(), "idle restart after >= RTO MUST release stale BoxedUndo");
    }
}

#[test]
fn frto_spurious_rto_preserves_unacked_tlp_retrans_count_for_rule_a3() {
    // Regression [Astra3 P1 #2]: when RTO seeds an unacked TLP retransmission into
    // recovery history and F-RTO subsequently declares that RTO spurious while the
    // TLP data is still unacked, the exact per-range retransmit count MUST survive
    // so a subsequent retransmit of that still-unacked TLP range sees count >= 2
    // and blocks D-SACK undo per RFC 3708 Rule A.3.
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        sack: true,
        rack: true,
        tlp: true,
        prr: false,
        frto: true,
        dsack_undo: true,
        initial_window: InitialWindow::Iw10,
        nagle: false,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };
    let (mut a, _) = pair(cfg, 100);
    // Establish RTT = 100_000 ticks so TLP is armed.
    let init = a.snd_una;
    send_n(&mut a, 100_000, 0x10, 2000, 2);
    ack_a(&mut a, 200_000, s_add(init, 2000), 65_535);

    let base = a.snd_una;
    send_n(&mut a, 200_000, 0x11, 4000, 4); // [0..4000)
    // Fire PTO with no unsent data -> TLP retransmits tail segment [3000..4000) (count=1).
    let pto = fire_pto(&mut a);
    let tlp_pkt = tx(&mut a, pto);
    assert_eq!((tlp_pkt.seq(), tlp_pkt.len()), (s_u(base, 3000), 1000));
    assert!(a.cold.last_tlp_retrans.is_some());

    // Queue 2000 unsent bytes [4000..6000) for F-RTO Step 2 probes, then fire RTO.
    a.write(&[0x12; 2000]).unwrap();
    let mut rto1 = fire_rto(&mut a);
    while a.consecutive_timeouts == 0 {
        rto1 = fire_rto(&mut a);
    }
    assert!(a.cold.last_tlp_retrans.unwrap().seeded);
    assert_eq!(tx(&mut a, rto1).seq(), base.0);

    // F-RTO Step 1 -> Step 2 (sends 2 new probes [4000..5000), [5000..6000)) -> Step 3b spurious RTO
    // at snd_una = base+2000 while TLP segment [3000..4000) is STILL unacked!
    ack_a(&mut a, rto1 + 10, s_add(base, 1000), 65_535);
    assert!(a.cold.frto_in_step2());
    assert_eq!(tx(&mut a, rto1 + 10).seq(), s_u(base, 4000));
    assert_eq!(tx(&mut a, rto1 + 10).seq(), s_u(base, 5000));
    ack_a(&mut a, rto1 + 20, s_add(base, 2000), 65_535);
    assert_eq!(a.cold.loss_events.spurious_rto_undos, 1);
    assert!(!a.cold.frto_active());
    let retired = a
        .cold
        .congestion_undo
        .as_ref()
        .expect("still-unacked TLP range must survive spurious F-RTO");
    assert!(!retired.undo_eligible);
    assert_eq!(
        retired.retransmitted_ranges(),
        &[crate::recovery::RetransmittedRange {
            start: s_add(base, 3000),
            end: s_add(base, 4000),
            count: 1,
            dsacked: false,
        }]
    );

    // Advance to base+3000 so [3000..4000) is now SND.UNA, fire a second RTO and retransmit
    // [3000..4000) a SECOND time -> count MUST reach 2!
    ack_a(&mut a, rto1 + 30, s_add(base, 3000), 65_535);
    let mut rto2 = fire_rto(&mut a);
    while a.consecutive_timeouts == 0 {
        rto2 = fire_rto(&mut a);
    }
    let retx2 = tx(&mut a, rto2);
    assert_eq!((retx2.seq(), retx2.len()), (s_u(base, 3000), 1000));
    let u2 = a.cold.congestion_undo.as_ref().unwrap();
    assert_eq!(
        u2.retransmitted_ranges(),
        &[crate::recovery::RetransmittedRange {
            start: s_add(base, 3000),
            end: s_add(base, 4000),
            count: 2,
            dsacked: false,
        }],
        "second retransmit of unacked TLP data after spurious F-RTO MUST record count == 2"
    );

    // Populate scoreboard so Rule A.1 does not mask Rule A.3, then deliver D-SACK [3000..4000).
    let cut_ssthresh = a.congestion.ssthresh();
    sack_o(&mut a, rto2 + 5, base, 3000, &[(4000, 5000)]);
    sack_o(&mut a, rto2 + 10, base, 6000, &[(3000, 4000)]);
    assert_eq!(
        a.cold.loss_events.dsack_undos, 0,
        "RFC 3708 Rule A.3 MUST block undo on count==2 TLP+RTO retransmission"
    );
    assert_eq!(a.congestion.ssthresh(), cut_ssthresh);
    assert!(
        !a.cold.dsack_undo_disabled,
        "known count==2 retransmission MUST NOT falsely trigger Rule A.4 permanent disable"
    );
    assert!(
        a.cold.congestion_undo.is_none(),
        "once all unacked retransmits are acknowledged, BoxedUndo MUST be released cleanly"
    );
}

#[test]
fn dsack_undo_runs_rack_detection_and_timer_when_scoreboard_empty() {
    // Regression [Astra3 P1 #3]: when new data was sent during recovery and a later
    // cumulative ACK confirms an earlier hole (emptying the scoreboard and triggering
    // D-SACK undo) while leaving previously sent new data unacked, RACK detection &
    // timer arming MUST still run independently of `scoreboard.is_empty()` so loss
    // does not stall until RTO when TLP is unavailable.
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        sack: true,
        rack: true,
        tlp: false,
        prr: false,
        dsack_undo: true,
        frto: false,
        timestamps: false,
        initial_window: InitialWindow::Iw10,
        nagle: false,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };
    let (mut a, _) = pair(cfg, 200);
    let init = a.snd_una;
    // Grow cwnd to 12_000 and establish RTT = 100_000 ticks.
    send_n(&mut a, 100_000, 0x20, 2000, 2);
    ack_a(&mut a, 200_000, s_add(init, 1000), 65_535);
    ack_a(&mut a, 200_000, s_add(init, 2000), 65_535);
    assert_eq!(a.congestion.cwnd(), 12_000);

    let base = a.snd_una;
    send_n(&mut a, 200_000, 0x21, 12_000, 12); // [0..12_000)
    // SACK [1000..9000) enters recovery on hole [0..1000); recovery_point = base+12_000,
    // ssthresh = cwnd = 6000, pipe = 4000 (hole + [9000..12000)) -> room for 1 new segment!
    sack_o(&mut a, 250_000, base, 0, &[(1000, 9000)]);
    assert!(a.sack_recovery.is_some());
    assert_eq!(tx(&mut a, 250_000).seq(), base.0); // retransmit [0..1000) at t=250_000
    // Send new segment [12_000..13_000) during recovery at t=255_000 (this segment is lost).
    send_n(&mut a, 255_000, 0x22, 1000, 1);
    assert_eq!(a.snd_nxt, s_add(base, 13_000));

    // Later SACK reveals second hole [9000..10_000) below recovery_point -> retransmit it at t=260_000
    // (sent strictly AFTER new segment [12_000..13_000) at t=255_000!).
    sack_o(&mut a, 260_000, base, 0, &[(1000, 9000), (10_000, 12_000)]);
    let r2 = tx(&mut a, 260_000);
    assert_eq!((r2.seq(), r2.len()), (s_u(base, 9000), 1000));

    // First ACK confirms hole 1 spurious; hole 2 still awaits D-SACK.
    sack_o(&mut a, 360_000, base, 9000, &[(0, 1000), (10_000, 12_000)]);
    assert_eq!(a.cold.loss_events.dsack_undos, 0);

    // Cumulative ACK reaches base+12_000 with D-SACK [9000..10_000) and NO other SACK blocks:
    // - scoreboard becomes EMPTY,
    // - D-SACK undo fires (old recovery_point == base+12_000 == snd_una),
    // - RACK.latest advances to (t=260_000, end=base+10_000), which was sent AFTER unacked
    //   new segment [12_000..13_000) (sent at t=255_000)!
    sack_o(&mut a, 370_000, base, 12_000, &[(9000, 10_000)]);
    assert_eq!(a.cold.loss_events.dsack_undos, 1);
    assert!(a.scoreboard.is_empty());
    let t_repair = if a.sack_recovery.is_some() {
        370_001
    } else {
        let dl = a
            .rack
            .deadline
            .expect("RACK timer MUST be armed after D-SACK undo even when scoreboard is empty");
        assert!(
            dl < a.rto_deadline.unwrap(),
            "RACK deadline ({dl}) MUST fire well before RTO ({:?})",
            a.rto_deadline
        );
        a.timeout(dl).unwrap();
        assert!(a.sack_recovery.is_some());
        dl
    };
    let repair = tx(&mut a, t_repair);
    assert_eq!(
        (repair.seq(), repair.len()),
        (s_u(base, 12_000), 1000),
        "RACK MUST repair lost new segment [12_000..13_000) without waiting for RTO"
    );
}

#[test]
fn dsack_aborted_window_retains_unacked_retrans_counts_past_marker_then_releases() {
    // Regression [Astra3 P1 #4]: when RFC 3708 Rule A.3 terminates undo eligibility
    // for the current recovery window, still-unacked retransmissions past the old
    // undo_marker MUST retain their exact counts until `snd_una` acknowledges them
    // (while still releasing BoxedUndo cleanly once no unacked retransmits remain).
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        sack: true,
        rack: true,
        tlp: false,
        prr: false,
        dsack_undo: true,
        frto: false,
        initial_window: InitialWindow::Iw10,
        nagle: false,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };

    let setup_aborted_with_unacked_past_marker = |seed: u32| {
        let (mut c, _) = pair(cfg.clone(), seed);
        let b0 = c.snd_una;
        send_n(&mut c, 100_000, 0x31, 2000, 2);
        ack_a(&mut c, 200_000, s_add(b0, 1000), 65_535);
        ack_a(&mut c, 200_000, s_add(b0, 2000), 65_535);
        send_n(&mut c, 200_000, 0x32, 12_000, 12); // [2000..14_000)
        // Enter Window 1 fast recovery: undo_marker = b0 + 14_000.
        sack_o(&mut c, 300_000, b0, 2000, &[(3000, 14_000)]);
        assert_eq!(tx(&mut c, 300_000).seq(), s_u(b0, 2000));
        // Send fresh segments [14_000..18_000) beyond old undo_marker.
        send_n(&mut c, 300_000, 0x33, 4000, 4);
        // Record a 2nd retransmit of [2000..3000) (count=2) and a 1st retransmit of
        // unacked [14_000..15_000) (count=1) beyond undo_marker = b0 + 14_000.
        {
            let u = c.cold.congestion_undo.as_mut().unwrap();
            u.record_retransmit(s_add(b0, 2000), s_add(b0, 3000), s_add(b0, 18_000));
            u.record_retransmit(s_add(b0, 14_000), s_add(b0, 15_000), s_add(b0, 18_000));
        }
        // D-SACK for [2000..3000) (count=2) terminates undo eligibility via Rule A.3,
        // while cumulative ACK reaches old undo_marker = b0 + 14_000 (exiting recovery!).
        sack_o(&mut c, 310_000, b0, 14_000, &[(2000, 3000)]);
        assert!(!c.congestion.in_recovery());
        assert!(c.sack_recovery.is_none());
        assert_eq!(c.snd_una, s_add(b0, 14_000));
        assert_eq!(c.cold.loss_events.dsack_undos, 0);
        assert!(!c.cold.dsack_undo_disabled);
        let u = c
            .cold
            .congestion_undo
            .as_ref()
            .expect("unacked [14_000..15_000) past old marker MUST survive window termination");
        assert!(!u.undo_eligible && u.dsack_aborted);
        assert_eq!(
            u.retransmitted_ranges(),
            &[crate::recovery::RetransmittedRange {
                start: s_add(b0, 14_000),
                end: s_add(b0, 15_000),
                count: 1,
                dsacked: false,
            }]
        );
        (c, b0)
    };

    // Subcase A: subsequent RTO retransmits [14_000..15_000) a 2nd time -> count == 2 -> Rule A.3!
    {
        let (mut a, b0) = setup_aborted_with_unacked_past_marker(300);
        let mut rto = fire_rto(&mut a);
        while a.consecutive_timeouts == 0 {
            rto = fire_rto(&mut a);
        }
        let seg = tx(&mut a, rto);
        assert_eq!((seg.seq(), seg.len()), (s_u(b0, 14_000), 1000));
        assert_eq!(
            a.cold.congestion_undo.as_ref().unwrap().retransmitted_ranges(),
            &[crate::recovery::RetransmittedRange {
                start: s_add(b0, 14_000),
                end: s_add(b0, 15_000),
                count: 2,
                dsacked: false,
            }]
        );
        sack_o(&mut a, rto + 5, b0, 14_000, &[(15_000, 16_000)]);
        sack_o(&mut a, rto + 10, b0, 18_000, &[(14_000, 15_000)]);
        assert_eq!(a.cold.loss_events.dsack_undos, 0);
        assert!(!a.cold.dsack_undo_disabled);
        assert!(a.cold.congestion_undo.is_none());
    }

    // Subcase B: clean cumulative ACK past [14_000..15_000) releases BoxedUndo immediately!
    {
        let (mut b, b0) = setup_aborted_with_unacked_past_marker(400);
        ack_a(&mut b, 320_000, s_add(b0, 15_000), 65_535);
        assert!(
            b.cold.congestion_undo.is_none(),
            "BoxedUndo MUST be released immediately once surviving unacked retransmits are acked"
        );
        assert!(b.in_order_state());
    }
}

#[test]
fn frto_step1_falls_back_immediately_when_ecn_pause_blocks_probes() {
    // Regression [Astra3 P2 #4]: when 1-MSS ECN pause blocks emitting new F-RTO probe
    // segments (either installed on the Step 1 ACK or already active when entering/in
    // Step 2 before probes are sent), F-RTO MUST fall back immediately to conventional
    // RTO recovery instead of deadlocking until the next RTO.
    for sack in [false, true] {
        let cfg = ConnectionConfig {
            ecn: true,
            frto: true,
            dsack_undo: false,
            sack,
            rack: sack,
            prr: false,
            initial_window: InitialWindow::Iw10,
            nagle: false,
            delayed_ack_us: 0,
            ..config(65_536, 1000)
        };
        let (mut a, _) = pair(cfg, 500 + u32::from(sack) * 10);
        let base = a.snd_una;
        send_n(&mut a, 40, 0x41, 4000, 4);
        a.write(&[0x42; 2000]).unwrap();
        let rto_t = fire_rto(&mut a);
        assert_eq!(tx(&mut a, rto_t).seq(), base.0);

        // Step 1 advancing ACK carries ECE while cwnd == 1 MSS -> installs ECN pause.
        ack_f(&mut a, rto_t + 10, s_add(base, 1000), ACK | ECE, 65_535);
        assert!(a.ecn_pause.is_some(), "sack={sack}: 1-MSS ECE must arm ECN pause");
        assert!(
            !a.cold.frto_in_step2() && !a.cold.frto_active(),
            "sack={sack}: F-RTO MUST NOT enter Step 2 while ECN pause blocks new probe data"
        );
        // Conventional RTO recovery proceeds immediately without stalling until next RTO!
        let r2 = tx(&mut a, rto_t + 11);
        assert_eq!(
            (r2.seq(), r2.len()),
            (s_u(base, 1000), 1000),
            "sack={sack}: fallback MUST retransmit [1000..2000) immediately even during ECN pause"
        );
    }
}

#[test]
fn frto_non_sack_reno_fallback_preserves_retransmit_budget() {
    // Regression [Astra3 P2 #5]: after non-SACK Reno falls back from F-RTO Step 2 to
    // conventional RTO recovery (Step 3a), the two F-RTO probe segments above the RTO
    // boundary MUST NOT continue occupying `post_rto_pipe()` and starving subsequent
    // lost-segment retransmissions.
    let cfg = ConnectionConfig {
        frto: true,
        sack: false,
        rack: false,
        prr: false,
        ecn: true,
        initial_window: InitialWindow::Iw10,
        nagle: false,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };
    let (mut a, _) = pair(cfg, 600);
    let base = a.snd_una;
    send_n(&mut a, 40, 0x51, 5000, 5); // [0..5000)
    let rto_t = fire_rto(&mut a);
    assert_eq!(tx(&mut a, rto_t).seq(), base.0);
    a.write(&[0x52; 2000]).unwrap(); // unsent [5000..7000)

    // Step 1 ACK advances past [0..1000) -> cwnd = 2000, Step 2 sends 2 new probes.
    ack_a(&mut a, rto_t + 10, s_add(base, 1000), 65_535);
    assert_eq!(a.congestion.cwnd(), 2000);
    assert_eq!(tx(&mut a, rto_t + 10).seq(), s_u(base, 5000));
    assert_eq!(tx(&mut a, rto_t + 10).seq(), s_u(base, 6000));

    // DupACK triggers Step 3a fallback -> non-SACK post_rto_pipe() MUST be 0 (not 2000!).
    ack_a(&mut a, rto_t + 20, s_add(base, 1000), 65_535);
    assert!(!a.cold.frto_active());
    assert_eq!(
        a.post_rto_pipe(),
        0,
        "non-SACK F-RTO fallback MUST NOT count unreachable F-RTO probes in post_rto_pipe()"
    );
    // With cwnd = 2000, BOTH [1000..2000) and [2000..3000) can be repaired immediately!
    let r1 = tx(&mut a, rto_t + 20);
    assert_eq!((r1.seq(), r1.len()), (s_u(base, 1000), 1000));
    assert_eq!(a.post_rto_pipe(), 1000);
    let r2 = tx(&mut a, rto_t + 21);
    assert_eq!(
        (r2.seq(), r2.len()),
        (s_u(base, 2000), 1000),
        "non-SACK Reno MUST have cwnd budget to retransmit next lost segment [2000..3000)"
    );
    assert_eq!(a.post_rto_pipe(), 2000);
    no_tx(&mut a, rto_t + 22);

    // Even if the next ACK carries ECE (keeping cwnd = 2000), [3000..4000) STILL repairs!
    ack_f(&mut a, rto_t + 30, s_add(base, 3000), ACK | ECE, 65_535);
    assert_eq!(a.congestion.cwnd(), 2000);
    assert_eq!(a.post_rto_pipe(), 0);
    let r3 = tx(&mut a, rto_t + 31);
    assert_eq!((r3.seq(), r3.len()), (s_u(base, 3000), 1000));
}

#[test]
fn frto_spurious_rto_allows_immediate_fast_retransmit_at_snd_una() {
    // Regression [Astra3 P2 #6]: after spurious RTO (both normal undo and ECN-blocked
    // undo), 3 duplicate ACKs right at the exact `SND.UNA` boundary MUST immediately
    // trigger non-SACK fast retransmit without requiring an extra advancing ACK first.
    for ece_on_step3 in [false, true] {
        let cfg = ConnectionConfig {
            ecn: true,
            frto: true,
            sack: false,
            rack: false,
            prr: false,
            initial_window: InitialWindow::Iw10,
            nagle: false,
            delayed_ack_us: 0,
            ..config(65_536, 1000)
        };
        let (mut a, _) = pair(cfg, 700 + u32::from(ece_on_step3) * 10);
        let w_cur = 32_767u16;
        ack_una(&mut a, 35, w_cur);
        let base = a.snd_una;
        send_n(&mut a, 40, 0x61, 7000, 7);
        let rto_t = fire_rto(&mut a);
        assert_eq!(tx(&mut a, rto_t).seq(), base.0);
        a.write(&[0x62; 2000]).unwrap();

        let mut t = rto_t + 10;
        ack_a(&mut a, t, s_add(base, 1000), w_cur);
        let _ = tx(&mut a, t);
        let _ = tx(&mut a, t);

        // Step 3 confirms spurious RTO at SND.UNA = base + 2000.
        let flags = if ece_on_step3 { ACK | ECE } else { ACK };
        ack_f(&mut a, t + 10, s_add(base, 2000), flags, w_cur);
        if let Some(p) = a.ecn_pause {
            a.timeout(p).unwrap();
            t = p;
        }
        assert_eq!(a.snd_una, s_add(base, 2000));
        assert!(!a.cold.frto_active());
        assert!(!a.congestion.in_recovery());

        // Immediately send 3 dupACKs RIGHT AT SND.UNA = base + 2000 (no extra advancing ACK!).
        for step in 0..3u64 {
            ack_a(&mut a, t + 20 + step, s_add(base, 2000), w_cur);
        }
        assert!(
            a.congestion.in_fast_recovery(),
            "ece_on_step3={ece_on_step3}: 3 dupACKs right at SND.UNA MUST immediately trigger fast recovery"
        );
        let fast_retx = tx(&mut a, t + 30);
        assert_eq!((fast_retx.seq(), fast_retx.len()), (s_u(base, 2000), 1000));
    }
}

#[test]
fn frto_mtu_shrink_split_probe_consumes_emitted_wire_segments() {
    // Regression [Astra4 P2 #7]: when a reserved 1,460B F-RTO Step 2 probe is split
    // into multiple wire fragments by MTU shrink, `FrtoState::Step2::new_segs_remaining`
    // MUST be enforced before transmitting further fragments so Step 2 strictly emits
    // <= 2 new-data wire segments (never emitting a 3rd wire probe packet) and never
    // strands withdrawn bytes as phantom flight.
    use crate::test_support::{addr4, drain_endpoint, exchange_endpoints};

    for shrunk_mtu in [552u32, 900u32] {
        let local = addr4(1, 44_000 + shrunk_mtu as u16);
        let remote = addr4(2, 8090);
        let cfg_a = ConnectionConfig {
            pmtud: Some(crate::PmtudConfig {
                initial_search_low: Some(552),
                ..crate::PmtudConfig::new(1500)
            }),
            frto: true,
            dsack_undo: false,
            mss: 1460,
            timestamps: false,
            sack: true,
            rack: true,
            tlp: false,
            prr: false,
            nagle: false,
            delayed_ack_us: 0,
            initial_window: InitialWindow::Iw10,
            send_capacity: 32_768,
            receive_capacity: 32_768,
            ..Default::default()
        };
        let cfg_b = ConnectionConfig { pmtud: None, frto: false, ..cfg_a.clone() };
        let mut a = crate::Endpoint::new(
            crate::EndpointConfig { max_connections: 4, max_listeners: 2, connection: cfg_a, ..Default::default() },
            [7; 32],
            0,
            |_| true,
        )
        .unwrap();
        let mut b = crate::Endpoint::new(
            crate::EndpointConfig { max_connections: 4, max_listeners: 2, connection: cfg_b, ..Default::default() },
            [8; 32],
            0,
            |_| true,
        )
        .unwrap();
        let listener = b.listen(remote, 4).unwrap();
        let client = a.connect(0, local, remote).unwrap();
        exchange_endpoints(&mut a, &mut b, 1);
        let server = b.accept(listener).unwrap();
        a.enable_output_reservations_with_capacity(2).unwrap();

        // First deliver & ACK one 1460B (1500B IP) segment so PMTUD certifies 1500B path MTU.
        let mut out = [0u8; 2048];
        a.write(client, &[0x70; 1460]).unwrap();
        let (init_poll, init_att) = a.poll_reserved_transmit_for(5, client, &mut out, 1).unwrap();
        let init_pkt = init_poll.packet.unwrap();
        assert_eq!(init_pkt.len, 1480);
        let init_raw = out[..init_pkt.len].to_vec();
        assert!(a.accept_transmit(5, init_att.unwrap()).unwrap());
        b.input(6, init_pkt.ip, &init_raw).unwrap();
        for (ack_pkt, ack_raw) in drain_endpoint(&mut b, 6) {
            a.input(7, ack_pkt.ip, &ack_raw).unwrap();
        }
        assert_eq!(a.path_mtu_info(client).unwrap().unwrap().search_low, 1500);
        let mut rx_sink = vec![0u8; 32_768];
        assert_eq!(b.read(server, &mut rx_sink).unwrap(), 1460);

        // Send 4 full 1460B segments and hold them (drop/delay in network).
        a.write(client, &vec![0x71; 4 * 1460]).unwrap();
        let mut held_orig = Vec::new();
        for step in 0..4u64 {
            let (poll, att) = a.poll_reserved_transmit_for(10 + step, client, &mut out, 1).unwrap();
            let pkt = poll.packet.unwrap();
            assert_eq!(pkt.len, 1480);
            held_orig.push((pkt.ip, out[..pkt.len].to_vec()));
            assert!(a.accept_transmit(10 + step, att.unwrap()).unwrap());
        }

        // Fire RTO, transmit & accept RTO retransmission of segment 1, then queue unsent data
        // for F-RTO Step 2 probes.
        let rto = a.next_deadline().unwrap();
        a.on_timeout(rto, 16).unwrap();
        let (r_poll, r_att) = a.poll_reserved_transmit_for(rto, client, &mut out, 1).unwrap();
        let r_pkt = r_poll.packet.unwrap();
        assert_eq!(r_pkt.len, 1480);
        let (p_ip, ref p_raw) = held_orig[0];
        let first_seq = wire::parse(p_ip, p_raw).unwrap().header.sequence;
        let rto_seq = wire::parse(r_pkt.ip, &out[..r_pkt.len]).unwrap().header.sequence;
        assert_eq!(rto_seq, first_seq, "RTO must retransmit segment 1");
        assert!(a.accept_transmit(rto, r_att.unwrap()).unwrap());
        a.write(client, &vec![0x72; 4 * 1460]).unwrap();

        // Deliver segment 1 to peer `b` and feed b's Step 1 ACK back to `a` -> F-RTO enters Step 2!
        b.input(rto + 1, p_ip, p_raw).unwrap();
        for (ack_pkt, ack_raw) in drain_endpoint(&mut b, rto + 1) {
            a.input(rto + 2, ack_pkt.ip, &ack_raw).unwrap();
        }

        // Poll Probe 1 (1,460B), shrink MTU, reject unsubmitted, then emit fragments.
        let (p1, att1) = a.poll_reserved_transmit_for(rto + 3, client, &mut out, 1).unwrap();
        let p1_pkt = p1.packet.unwrap();
        assert_eq!(p1_pkt.len, 1480);
        let p1_seq = wire::parse(p1_pkt.ip, &out[..p1_pkt.len]).unwrap().header.sequence;
        assert_eq!(
            p1_seq,
            first_seq.wrapping_add(4 * 1460),
            "F-RTO Step 2 Probe 1 must carry new unsent data beyond original flight"
        );
        a.set_endpoint_first_hop_mtu(rto + 4, shrunk_mtu).unwrap();
        assert!(a.reject_unsubmitted(att1.unwrap()).unwrap());

        let mut emitted = 0usize;
        let mut probe_wire_bytes = 0usize;
        let mut emitted_probes = Vec::new();
        while let (p, Some(tok)) = a.poll_reserved_transmit_for(rto + 4, client, &mut out, 1).unwrap() {
            let pkt = p.packet.unwrap();
            assert!(pkt.len + 20 <= shrunk_mtu as usize);
            let parsed = wire::parse(pkt.ip, &out[..pkt.len]).unwrap();
            assert_eq!(
                parsed.header.sequence,
                p1_seq.wrapping_add(probe_wire_bytes as u32),
                "split F-RTO probe fragments must remain contiguous"
            );
            probe_wire_bytes += parsed.payload.len();
            emitted_probes.push((pkt.ip, out[..pkt.len].to_vec()));
            assert!(a.accept_transmit(rto + 4, tok).unwrap());
            emitted += 1;
            if !a.is_output_reserved(client) {
                break;
            }
        }
        assert_eq!(
            emitted, 2,
            "shrunk_mtu={shrunk_mtu}: F-RTO Step 2 MUST emit strictly <= 2 wire segments"
        );
        assert!(
            !a.is_output_reserved(client),
            "shrunk_mtu={shrunk_mtu}: reservation must be withdrawn cleanly after 2nd wire probe"
        );
        if shrunk_mtu == 552 {
            assert_eq!(probe_wire_bytes, 1024, "552B MTU emits 2 x 512B wire probes and withdraws remaining 436B");
        } else {
            assert_eq!(probe_wire_bytes, 1460, "900B MTU emits 860B + 600B wire probes");
        }

        // Step 2 MUST NOT emit a 3rd wire probe segment beyond RFC 5682's 2-segment budget!
        let (next_poll, next_att) = a.poll_reserved_transmit_for(rto + 5, client, &mut out, 1).unwrap();
        assert!(
            next_poll.packet.is_none() && next_att.is_none(),
            "shrunk_mtu={shrunk_mtu}: after emitting {emitted} split wire fragments, F-RTO Step 2 MUST NOT emit a 3rd wire probe segment"
        );

        // Deliver delayed original segs 2..4 + emitted probes -> Step 3b confirms spurious RTO
        // and the withdrawn suffix [1024..1460) MUST transmit cleanly with zero gap/stall!
        for (ip, raw) in held_orig.into_iter().skip(1) {
            b.input(rto + 6, ip, &raw).unwrap();
        }
        for (ip, raw) in emitted_probes {
            b.input(rto + 6, ip, &raw).unwrap();
        }
        for (ack_pkt, ack_raw) in drain_endpoint(&mut b, rto + 6) {
            a.input(rto + 7, ack_pkt.ip, &ack_raw).unwrap();
        }
        let mut t = rto + 8;
        for _ in 0..32 {
            let mut progressed = false;
            while let (p, Some(tok)) = a.poll_reserved_transmit_for(t, client, &mut out, 1).unwrap() {
                let pkt = p.packet.unwrap();
                let raw = out[..pkt.len].to_vec();
                assert!(a.accept_transmit(t, tok).unwrap());
                b.input(t + 1, pkt.ip, &raw).unwrap();
                progressed = true;
            }
            for (ack_pkt, ack_raw) in drain_endpoint(&mut b, t + 1) {
                a.input(t + 2, ack_pkt.ip, &ack_raw).unwrap();
                progressed = true;
            }
            if !progressed {
                break;
            }
            t += 3;
        }
        let mut total_rx = 0usize;
        while let Ok(n) = b.read(server, &mut rx_sink) {
            if n == 0 {
                break;
            }
            total_rx += n;
        }
        assert_eq!(
            total_rx,
            8 * 1460,
            "shrunk_mtu={shrunk_mtu}: all 8*1460B including withdrawn probe tail must deliver cleanly"
        );
    }

    // Also verify: 1st un-shrunk Step 2 probe (1 segment) + 2nd reserved probe shrunk to 552B
    // emits ONLY 1 fragment of Probe 2 (2 Step 2 wire segments total) and withdraws its tail!
    {
        let local = addr4(1, 44_999);
        let remote = addr4(2, 8091);
        let cfg_a = ConnectionConfig {
            pmtud: Some(crate::PmtudConfig {
                initial_search_low: Some(552),
                ..crate::PmtudConfig::new(1500)
            }),
            frto: true,
            dsack_undo: false,
            mss: 1460,
            timestamps: false,
            sack: true,
            rack: true,
            tlp: false,
            prr: false,
            nagle: false,
            delayed_ack_us: 0,
            initial_window: InitialWindow::Iw10,
            send_capacity: 32_768,
            receive_capacity: 32_768,
            ..Default::default()
        };
        let cfg_b = ConnectionConfig { pmtud: None, frto: false, ..cfg_a.clone() };
        let mut a = crate::Endpoint::new(
            crate::EndpointConfig { max_connections: 4, max_listeners: 2, connection: cfg_a, ..Default::default() },
            [17; 32],
            0,
            |_| true,
        )
        .unwrap();
        let mut b = crate::Endpoint::new(
            crate::EndpointConfig { max_connections: 4, max_listeners: 2, connection: cfg_b, ..Default::default() },
            [18; 32],
            0,
            |_| true,
        )
        .unwrap();
        let listener = b.listen(remote, 4).unwrap();
        let client = a.connect(0, local, remote).unwrap();
        exchange_endpoints(&mut a, &mut b, 1);
        let _server = b.accept(listener).unwrap();
        a.enable_output_reservations_with_capacity(2).unwrap();

        let mut out = [0u8; 2048];
        a.write(client, &[0x75; 1460]).unwrap();
        let (p0, tok0) = a.poll_reserved_transmit_for(5, client, &mut out, 1).unwrap();
        let raw0 = out[..p0.packet.unwrap().len].to_vec();
        assert!(a.accept_transmit(5, tok0.unwrap()).unwrap());
        b.input(6, p0.packet.unwrap().ip, &raw0).unwrap();
        for (ack_pkt, ack_raw) in drain_endpoint(&mut b, 6) {
            a.input(7, ack_pkt.ip, &ack_raw).unwrap();
        }
        a.write(client, &vec![0x76; 4 * 1460]).unwrap();
        let mut first_pkt = None;
        for step in 0..4u64 {
            let (poll, att) = a.poll_reserved_transmit_for(10 + step, client, &mut out, 1).unwrap();
            let pkt = poll.packet.unwrap();
            if first_pkt.is_none() {
                first_pkt = Some((pkt.ip, out[..pkt.len].to_vec()));
            }
            assert!(a.accept_transmit(10 + step, att.unwrap()).unwrap());
        }
        let rto = a.next_deadline().unwrap();
        a.on_timeout(rto, 16).unwrap();
        let (_, r_att) = a.poll_reserved_transmit_for(rto, client, &mut out, 1).unwrap();
        assert!(a.accept_transmit(rto, r_att.unwrap()).unwrap());
        a.write(client, &vec![0x77; 4 * 1460]).unwrap();
        let (p_ip, p_raw) = first_pkt.unwrap();
        b.input(rto + 1, p_ip, &p_raw).unwrap();
        for (ack_pkt, ack_raw) in drain_endpoint(&mut b, rto + 1) {
            a.input(rto + 2, ack_pkt.ip, &ack_raw).unwrap();
        }

        // Probe 1 emitted un-shrunk (1 wire segment consumed -> 1 remaining).
        let (p1, att1) = a.poll_reserved_transmit_for(rto + 3, client, &mut out, 1).unwrap();
        assert_eq!(p1.packet.unwrap().len, 1480);
        assert!(a.accept_transmit(rto + 3, att1.unwrap()).unwrap());

        // Probe 2 reserved at 1460B, then shrunk to 552B -> MUST emit ONLY 1 fragment (total = 2)!
        let (p2, att2) = a.poll_reserved_transmit_for(rto + 4, client, &mut out, 1).unwrap();
        assert_eq!(p2.packet.unwrap().len, 1480);
        a.set_endpoint_first_hop_mtu(rto + 5, 552).unwrap();
        assert!(a.reject_unsubmitted(att2.unwrap()).unwrap());

        let mut p2_emitted = 0usize;
        while let (p, Some(tok)) = a.poll_reserved_transmit_for(rto + 5, client, &mut out, 1).unwrap() {
            assert!(p.packet.unwrap().len + 20 <= 552);
            assert!(a.accept_transmit(rto + 5, tok).unwrap());
            p2_emitted += 1;
            if !a.is_output_reserved(client) {
                break;
            }
        }
        assert_eq!(p2_emitted, 1, "Probe 2 after 1 un-shrunk probe MUST emit strictly 1 fragment");
        assert!(!a.is_output_reserved(client));
        let (none_p, none_att) = a.poll_reserved_transmit_for(rto + 6, client, &mut out, 1).unwrap();
        assert!(none_p.packet.is_none() && none_att.is_none());
    }
}

#[test]
fn dsack_prior_history_eviction_does_not_permanently_disable_undo() {
    // Regression [Astra3 P2 #8]: when a completed recovery window has >8 discrete
    // retransmits (evicting the oldest slot from `PriorRetransHistory`), a later
    // valid D-SACK for the evicted range MUST NOT permanently disable RFC 3708 via
    // Rule A.4; inside an active window it conservatively skips undo for that window
    // alone, while genuine network duplication outside the incomplete span still fires A.4.
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        sack: true,
        rack: false,
        prr: true,
        prr_pacing: false,
        dsack_undo: true,
        frto: false,
        initial_window: InitialWindow::Iw10,
        nagle: false,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };

    // Subcase A: delayed D-SACK for evicted range arriving OUTSIDE recovery does NOT
    // disable undo; Window 2 still undoes cleanly.
    {
        let (mut a, _) = pair(cfg.clone(), 800);
        let b1 = a.snd_una;
        send_n(&mut a, 40, 0x81, 10_000, 10);
        sack_o(&mut a, 100, b1, 0, &[(1000, 10_000)]);
        assert_eq!(tx(&mut a, 101).seq(), b1.0);
        // Record 9 discrete non-contiguous retransmitted ranges (> 8-slot archive capacity)
        // in Window 1 so archiving evicts the oldest entry [b1..b1+500).
        {
            let u = a.cold.congestion_undo.as_mut().unwrap();
            for k in 1..=9u32 {
                let s = s_add(b1, k * 1000);
                u.record_retransmit(s, s.wrapping_add(500), s_add(b1, 10_000));
            }
        }
        // Complete Window 1 and advance 1 fresh segment past undo_expire -> archives 10
        // discrete ranges into 8-slot PriorRetransHistory -> evicts oldest!
        ack_a(&mut a, 110, s_add(b1, 10_000), 65_535);
        send_n(&mut a, 111, 0x81, 1000, 1);
        ack_a(&mut a, 112, s_add(b1, 11_000), 65_535);
        assert!(a.cold.congestion_undo.is_none());
        assert!(a.cold.prior_retrans.is_truncated());

        // Delayed D-SACK for evicted [b1..b1+1000) arrives outside recovery -> MUST NOT set Rule A.4!
        sack_o(&mut a, 115, b1, 11_000, &[(0, 1000)]);
        assert!(
            !a.cold.dsack_undo_disabled,
            "evicted prior retransmit range MUST NOT permanently trigger Rule A.4"
        );

        // Window 2 starts cleanly and STILL undoes on its own valid D-SACK!
        let b2 = a.snd_una;
        let segs = (a.congestion.cwnd() / 1000).min(4) as usize;
        assert!(segs >= 4);
        let bytes = (segs * 1000) as u32;
        send_n(&mut a, 120, 0x82, bytes as usize, segs);
        let pipe_prev2 = a.flight().max(a.congestion.ssthresh());
        sack_o(&mut a, 130, b2, 0, &[(1000, bytes)]);
        assert_eq!(tx(&mut a, 131).seq(), b2.0);
        sack_o(&mut a, 140, b2, bytes, &[(0, 1000)]);
        assert_eq!(a.cold.loss_events.dsack_undos, 1);
        assert_eq!(a.congestion.ssthresh(), pipe_prev2);
    }

    // Subcase B: delayed D-SACK for evicted range arriving INSIDE active Window 2
    // conservatively skips undo for Window 2 ONLY (no Rule A.4), so Window 3 still undoes,
    // while genuine duplication well outside the evicted span STILL triggers Rule A.4!
    {
        let (mut b, _) = pair(cfg, 900);
        let b1 = b.snd_una;
        send_n(&mut b, 40, 0x83, 10_000, 10);
        sack_o(&mut b, 100, b1, 0, &[(1000, 10_000)]);
        assert_eq!(tx(&mut b, 101).seq(), b1.0);
        {
            let u = b.cold.congestion_undo.as_mut().unwrap();
            for k in 1..=9u32 {
                let s = s_add(b1, k * 1000);
                u.record_retransmit(s, s.wrapping_add(500), s_add(b1, 10_000));
            }
        }
        ack_a(&mut b, 110, s_add(b1, 10_000), 65_535);
        send_n(&mut b, 111, 0x83, 1000, 1);
        ack_a(&mut b, 112, s_add(b1, 11_000), 65_535);
        assert!(b.cold.prior_retrans.is_truncated());

        // Start Window 2, retransmit [b2..b2+1000).
        let b2 = b.snd_una;
        send_n(&mut b, 120, 0x84, 5000, 5);
        sack_o(&mut b, 130, b2, 0, &[(1000, 5000)]);
        assert_eq!(tx(&mut b, 131).seq(), b2.0);
        // Delayed D-SACK for evicted [b1..b1+1000) arrives during Window 2!
        let rcv_next = b.receive.next();
        inject_sack(
            &mut b,
            135,
            rcv_next,
            b2,
            ACK,
            65_535,
            &[],
            &[(b1.0, s_u(b1, 1000)), (s_u(b2, 1000), s_u(b2, 5000))],
        );
        assert!(!b.cold.dsack_undo_disabled, "incomplete archive MUST NOT set Rule A.4");
        // Window 2 conservatively skips undo even when its own D-SACK arrives.
        sack_o(&mut b, 140, b2, 5000, &[(0, 1000)]);
        assert_eq!(b.cold.loss_events.dsack_undos, 0);
        assert!(!b.cold.dsack_undo_disabled);

        // Grow cwnd back to >= 4000, then Window 3 undoes cleanly!
        let mut t = 150u64;
        while b.congestion.cwnd() < 4000 {
            let cur = b.snd_una;
            send_n(&mut b, t, 0x85, 2000, 2);
            ack_a(&mut b, t + 5, s_add(cur, 2000), 65_535);
            t += 10;
        }
        let b3 = b.snd_una;
        send_n(&mut b, t, 0x86, 4000, 4);
        sack_o(&mut b, t + 10, b3, 0, &[(1000, 4000)]);
        assert_eq!(tx(&mut b, t + 11).seq(), b3.0);
        sack_o(&mut b, t + 20, b3, 4000, &[(0, 1000)]);
        assert_eq!(b.cold.loss_events.dsack_undos, 1);

        // Genuine network duplicate well past the evicted span STILL fires Rule A.4!
        let b4 = b.snd_una;
        send_n(&mut b, t + 30, 0x87, 2000, 2);
        sack_o(&mut b, t + 40, b4, 2000, &[(0, 1000)]);
        assert!(
            b.cold.dsack_undo_disabled,
            "genuine network duplication outside incomplete archive span MUST still trigger Rule A.4"
        );
    }
}

#[test]
fn full_ack_after_rto_before_retransmit_commit_releases_boxed_undo() {
    // Regression [Astra3 P2 #9]: when RTO fires and a full ACK arrives BEFORE any
    // RTO retransmit is committed, `BoxedUndo` (and `pre_rto_sacked`) MUST be
    // dropped immediately instead of remaining allocated while the connection goes idle.
    for rack in [false, true] {
        for dsack_undo in [false, true] {
            let cfg = ConnectionConfig {
                congestion_algorithm: CongestionAlgorithm::Reno,
                sack: true,
                rack,
                prr: false,
                frto: true,
                dsack_undo,
                initial_window: InitialWindow::Iw10,
                nagle: false,
                delayed_ack_us: 0,
                ..config(65_536, 1000)
            };
            let (mut a, _) = pair(cfg, 1000 + u32::from(rack) * 100 + u32::from(dsack_undo) * 10);
            let base = a.snd_una;
            send_n(&mut a, 40, 0x91, 4000, 4);
            if !rack {
                // Populate scoreboard before RTO so `pre_rto_sacked` is allocated on RTO.
                sack_o(&mut a, 60, base, 0, &[(1000, 2000)]);
            }
            let rto_t = fire_rto(&mut a);
            assert!(a.cold.frto_active());
            assert!(a.cold.congestion_undo.is_some());

            // Deliver a full ACK BEFORE polling/committing any RTO retransmission!
            ack_a(&mut a, rto_t + 1, s_add(base, 4000), 65_535);
            assert_eq!(a.flight(), 0);
            assert!(!a.cold.frto_active());
            assert!(a.sack_post_rto.is_none());
            assert!(
                a.cold.congestion_undo.is_none(),
                "rack={rack} dsack_undo={dsack_undo}: full ACK after RTO before retransmit commit MUST drop BoxedUndo"
            );
            if rack {
                assert!(
                    a.in_order_state(),
                    "dsack_undo={dsack_undo}: idle RACK connection MUST return cleanly to in_order_state()"
                );
            }
        }
    }
}

#[test]
fn dsack_undo_before_old_recover_runs_rack_and_arms_reorder_timer() {
    // Regression [Astra4 P1 #2]: D-SACK undo when SND.UNA < old_recover MUST NOT
    // suppress `detect_rack()` or RACK reorder timer arming on remaining unacked segments.
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        initial_window: InitialWindow::Iw10,
        sack: true,
        rack: true,
        dsack_undo: true,
        prr: false,
        tlp: false,
        frto: false,
        timestamps: false,
        nagle: false,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };

    // Subcase A (Exact Astra reproducer): segs 5 & 6 already past RACK loss threshold at 80 us!
    {
        let (mut a, _) = pair(cfg.clone(), 100);
        let base = a.snd_una;
        // 40 us: send 6 original segments (segs 1..=6, bytes 0..6000).
        send_n(&mut a, 40, 0xA1, 6000, 6);
        assert_eq!(a.snd_nxt, s_add(base, 6000));
        // 60 us: SACK segs 2-4 [1000..4000) -> RACK marks seg 1 lost -> retransmit seg 1.
        sack_o(&mut a, 60, base, 0, &[(1000, 4000)]);
        assert!(a.sack_recovery.is_some());
        let r1 = tx(&mut a, 60);
        assert_eq!((r1.seq(), r1.len()), (base.0, 1000));
        // 80 us: cumulative ACK 4000 + D-SACK [0..1000) arrives (old_recover = 6000, snd_una = 4000).
        // RACK.latest advances to (60, 1000), min_rtt = srtt = 20 us, reo_wnd = 10 us;
        // segs 5 & 6 (sent at 40 us) were already past loss threshold at 70 us!
        sack_o(&mut a, 80, base, 4000, &[(0, 1000)]);
        assert_eq!(a.cold.loss_events.dsack_undos, 1);
        assert_eq!(a.snd_una, s_add(base, 4000));
        assert!(
            a.sack_recovery.is_some(),
            "RACK MUST detect tail loss on segs 5-6 and enter recovery at 80 us instead of stalling until 1s RTO"
        );
        let r5 = tx(&mut a, 80);
        assert_eq!(
            (r5.seq(), r5.len()),
            (s_u(base, 4000), 1000),
            "seg 5 MUST be retransmitted promptly at 80 us, NOT at 1,000,080 us RTO"
        );
    }

    // Subcase B: tail segs 5 & 6 sent at 55 us are still within the RACK reorder window at 80 us
    // (deadline = 55 + 20 + 10 = 85 us > 80 us) -> RACK timer MUST be armed and fire at 85 us!
    {
        let (mut a, _) = pair(cfg, 200);
        let base = a.snd_una;
        send_n(&mut a, 40, 0xA2, 4000, 4);
        send_n(&mut a, 55, 0xA3, 2000, 2);
        assert_eq!(a.snd_nxt, s_add(base, 6000));
        // 60 us: SACK segs 2-4 [1000..4000) -> old_recover = 6000, retransmit seg 1 at 60 us.
        sack_o(&mut a, 60, base, 0, &[(1000, 4000)]);
        assert!(a.sack_recovery.is_some());
        assert_eq!(tx(&mut a, 60).seq(), base.0);
        // 80 us: cumulative ACK 4000 + D-SACK [0..1000) -> D-SACK undo runs, segs 5-6 have
        // deadline 55 + 20 + 10 = 85 us -> MUST arm RACK timer at 85 us (NOT 1s RTO)!
        sack_o(&mut a, 80, base, 4000, &[(0, 1000)]);
        assert_eq!(a.cold.loss_events.dsack_undos, 1);
        assert!(a.sack_recovery.is_none(), "segs 5-6 are still inside reorder window at 80 us");
        assert_eq!(a.rack.deadline, Some(85), "RACK reorder timer MUST be armed at 85 us");
        let dl = a.next_deadline().expect("RACK timer deadline must be scheduled");
        assert_eq!(dl, 85, "next_deadline MUST be RACK timer 85 us, NOT 1s RTO");
        no_tx(&mut a, 80);

        // At 85 us RACK timer expires -> seg 5 is retransmitted promptly!
        a.timeout(dl).unwrap();
        assert!(a.sack_recovery.is_some());
        let r5 = tx(&mut a, dl);
        assert_eq!(
            (r5.seq(), r5.len()),
            (s_u(base, 4000), 1000),
            "RACK reorder timer at 85 us MUST promptly retransmit seg 5"
        );
    }
}

#[test]
fn dsack_spanning_prior_history_and_live_undo_does_not_disable_rule_a4() {
    // Regression [Astra4 P2]: when a partial ACK retires the acked prefix of a retransmitted
    // range into `PriorRetransHistory` while leaving the unacked suffix in live `CongestionUndo`,
    // a subsequent full D-SACK spanning BOTH halves MUST be evaluated against the union of
    // live + prior ranges and MUST NOT trigger Rule A.4 permanent undo disable.
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        sack: true,
        rack: true,
        tlp: false,
        prr: false,
        dsack_undo: true,
        frto: false,
        initial_window: InitialWindow::Iw10,
        nagle: false,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };

    // Subcase A: split across `PriorRetransHistory` + retired `!undo_eligible` tracker.
    {
        let (mut a, _) = pair(cfg.clone(), 300);
        let b0 = a.snd_una;
        send_n(&mut a, 100_000, 0xB1, 2000, 2);
        ack_a(&mut a, 200_000, s_add(b0, 1000), 65_535);
        ack_a(&mut a, 200_000, s_add(b0, 2000), 65_535);
        send_n(&mut a, 200_000, 0xB2, 12_000, 12); // [2000..14_000)
        sack_o(&mut a, 300_000, b0, 2000, &[(3000, 14_000)]);
        assert_eq!(tx(&mut a, 300_000).seq(), s_u(b0, 2000));
        send_n(&mut a, 300_000, 0xB3, 4000, 4); // [14_000..18_000)
        // Record a single retransmitted range [14_000..15_000) (count=1) beyond undo_marker = 14_000,
        // plus double-retransmit [2000..3000) so Window 1 retires via Rule A.3.
        {
            let u = a.cold.congestion_undo.as_mut().unwrap();
            u.record_retransmit(s_add(b0, 2000), s_add(b0, 3000), s_add(b0, 18_000));
            u.record_retransmit(s_add(b0, 14_000), s_add(b0, 15_000), s_add(b0, 18_000));
        }
        // Partial ACK to b0 + 14_500 exits Window 1 (past undo_marker = 14_000) and SPLITS
        // [14_000..15_000) into prior_retrans=[14_000..14_500) + retired live=[14_500..15_000)!
        sack_o(&mut a, 310_000, b0, 14_500, &[(2000, 3000)]);
        assert!(!a.cold.dsack_undo_disabled);
        let retired = a.cold.congestion_undo.as_ref().expect("unacked suffix [14_500..15_000) must stay tracked");
        assert!(!retired.undo_eligible);
        assert_eq!(
            retired.retransmitted_ranges(),
            &[crate::recovery::RetransmittedRange {
                start: s_add(b0, 14_500),
                end: s_add(b0, 15_000),
                count: 1,
                dsacked: false,
            }]
        );

        // Full D-SACK spanning BOTH halves [14_000..15_000) arrives!
        sack_o(&mut a, 320_000, b0, 15_000, &[(14_000, 15_000)]);
        assert!(
            !a.cold.dsack_undo_disabled,
            "full D-SACK spanning prior_retrans + retired live range MUST NOT trigger Rule A.4"
        );
        // Subsequent recovery window MUST still be able to undo!
        ack_a(&mut a, 325_000, s_add(b0, 18_000), 65_535);
        let mut t = 330_000u64;
        while a.congestion.cwnd() < 5000 {
            let cur = a.snd_una;
            send_n(&mut a, t, 0xB4, 2000, 2);
            ack_a(&mut a, t + 10_000, s_add(cur, 2000), 65_535);
            t += 20_000;
        }
        let b2 = a.snd_una;
        send_n(&mut a, t, 0xB5, 5000, 5);
        let pipe_prev = a.flight().max(a.congestion.ssthresh());
        sack_o(&mut a, t + 10_000, b2, 0, &[(1000, 5000)]);
        let t_retx = if a.sack_recovery.is_some() {
            t + 10_000
        } else {
            fire_loss(&mut a)
        };
        assert_eq!(tx(&mut a, t_retx).seq(), b2.0);
        sack_o(&mut a, t_retx + 10_000, b2, 5000, &[(0, 1000)]);
        assert_eq!(a.cold.loss_events.dsack_undos, 1);
        assert_eq!(a.congestion.ssthresh(), pipe_prev);
    }

    // Subcase B: split across `PriorRetransHistory` + active inherited `CongestionUndo`,
    // PLUS contrast verifying that an uncovered gap still fires Rule A.4.
    {
        let (mut b, _) = pair(cfg, 400);
        let b0 = b.snd_una;
        send_n(&mut b, 100_000, 0xB6, 2000, 2);
        ack_a(&mut b, 200_000, s_add(b0, 1000), 65_535);
        ack_a(&mut b, 200_000, s_add(b0, 2000), 65_535);
        send_n(&mut b, 200_000, 0xB7, 12_000, 12);
        sack_o(&mut b, 300_000, b0, 2000, &[(3000, 14_000)]);
        assert_eq!(tx(&mut b, 300_000).seq(), s_u(b0, 2000));
        send_n(&mut b, 300_000, 0xB8, 4000, 4); // [14_000..18_000)
        b.cold
            .congestion_undo
            .as_mut()
            .unwrap()
            .record_retransmit(s_add(b0, 14_000), s_add(b0, 15_000), s_add(b0, 18_000));
        // Partial ACK to 14_500 splits [14_000..15_000) across prior_retrans=[14_000..14_500) + retired=[14_500..15_000).
        ack_a(&mut b, 310_000, s_add(b0, 14_500), 65_535);
        // Enter a new active recovery window (RTO) that inherits [14_500..15_000) into active undo!
        let mut rto_t = fire_rto(&mut b);
        while b.consecutive_timeouts == 0 {
            rto_t = fire_rto(&mut b);
        }
        // Populate scoreboard to avoid Rule A.1, then deliver full D-SACK [14_000..15_000) spanning
        // prior_retrans=[14_000..14_500) + active live=[14_500..15_000)!
        sack_o(&mut b, rto_t + 5, b0, 14_500, &[(15_000, 16_000)]);
        sack_o(&mut b, rto_t + 10, b0, 16_000, &[(14_000, 15_000)]);
        assert!(
            !b.cold.dsack_undo_disabled,
            "full D-SACK spanning prior_retrans + active live undo range MUST NOT trigger Rule A.4"
        );
        // Contrast: D-SACK covering genuinely never-retransmitted bytes [16_000..17_000) STILL fires A.4!
        sack_o(&mut b, rto_t + 20, b0, 18_000, &[(16_000, 17_000)]);
        assert!(
            b.cold.dsack_undo_disabled,
            "genuine never-retransmitted D-SACK MUST still trigger Rule A.4"
        );
    }
}

#[test]
fn acknowledged_unseeded_tlp_clears_promptly_and_survives_2gib_sequence_wrap() {
    // Regression [Astra4 P2]: an acknowledged un-seeded `last_tlp_retrans` MUST be retired
    // promptly into `PriorRetransHistory` and cleared on advancing ACKs / fast-path sync so
    // it never lingers across >2 GiB of sequence progression and wraps back into "outstanding".
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        sack: true,
        rack: true,
        tlp: true,
        prr: false,
        dsack_undo: true,
        frto: false,
        timestamps: false,
        initial_window: InitialWindow::Iw10,
        nagle: false,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };
    let (mut a, _) = pair(cfg, 500);
    let base = a.snd_una;
    send_n(&mut a, 100_000, 0xC1, 4000, 4);
    ack_a(&mut a, 200_000, s_add(base, 2000), 65_535);
    let pto = fire_pto(&mut a);
    let tlp_pkt = tx(&mut a, pto);
    assert_eq!((tlp_pkt.seq(), tlp_pkt.len()), (s_u(base, 3000), 1000));
    assert!(a.cold.last_tlp_retrans.is_some());
    assert!(!a.cold.last_tlp_retrans.unwrap().seeded);

    // Acknowledge the TLP segment without ever seeding it into a recovery window.
    ack_a(&mut a, pto + 10_000, s_add(base, 4000), 65_535);
    assert!(
        a.cold.last_tlp_retrans.is_none(),
        "acknowledged un-seeded last_tlp_retrans MUST be cleared immediately on advancing ACK"
    );
    // Delayed D-SACK for the just-retired TLP range MUST still be recognized via PriorRetransHistory!
    sack_o(&mut a, pto + 20_000, base, 4000, &[(3000, 4000)]);
    assert!(
        !a.cold.dsack_undo_disabled,
        "delayed D-SACK for retired TLP range MUST NOT falsely trigger Rule A.4"
    );
    assert!(a.in_order_state(), "idle connection after TLP ack MUST return to in_order_state()");

    // Simulate >2 GiB (2_200_000_000 bytes) of sequence progression so the old TLP end
    // (`base + 4000`) has wrapped back ahead of `snd_una` in 32-bit serial space!
    let wrapped = base.wrapping_add(2_200_000_000);
    assert!(
        s_add(base, 4000).after(wrapped),
        "test invariant: old TLP end must now compare serial-after wrapped snd_una"
    );
    a.send_base = wrapped;
    a.snd_una = wrapped;
    a.snd_nxt = wrapped;
    a.snd_sml = wrapped;
    a.wl2 = wrapped;
    a.no_iss_check = true;
    a.scoreboard.acknowledge_empty(wrapped);
    a.rack.observe_fast_ack(wrapped, 2_200_000_000);
    a.congestion.observe_fast_ack_advance(wrapped, 2_200_000_000, 1000);

    // Send a new flight and enter recovery: old TLP MUST NOT re-appear or poison undo!
    let t0 = pto + 50_000;
    send_n(&mut a, t0, 0xC2, 6000, 6);
    let pipe_prev = a.flight().max(a.congestion.ssthresh());
    sack_o(&mut a, t0 + 10_000, wrapped, 0, &[(1000, 6000)]);
    let t_retx = if a.sack_recovery.is_some() {
        t0 + 10_000
    } else {
        fire_loss(&mut a)
    };
    let retx = tx(&mut a, t_retx);
    assert_eq!(retx.seq(), wrapped.0);
    let undo = a.cold.congestion_undo.as_ref().unwrap();
    assert_eq!(
        undo.retransmitted_ranges(),
        &[crate::recovery::RetransmittedRange {
            start: wrapped,
            end: s_add(wrapped, 1000),
            count: 1,
            dsacked: false,
        }],
        "2-GiB-old acknowledged TLP MUST NEVER wrap back into CongestionUndo"
    );
    // Complete recovery -> undo succeeds and BoxedUndo releases cleanly (fast path unblocked)!
    sack_o(&mut a, t_retx + 10_000, wrapped, 6000, &[(0, 1000)]);
    assert_eq!(a.cold.loss_events.dsack_undos, 1);
    assert_eq!(a.congestion.ssthresh(), pipe_prev);
    assert!(a.cold.congestion_undo.is_none());
    assert!(a.in_order_state());
}

#[test]
fn persist_probe_retransmitted_bytes_recorded_in_dsack_history() {
    // Regression [Astra4 P2]: zero-window persist probes retransmit 1 byte of unacked flight
    // that can elicit a legitimate D-SACK from the peer. Committed persist probes MUST be
    // recorded in duplicate-delivery history (on both direct and reserved output paths) so
    // that legitimate D-SACK never triggers RFC 3708 Rule A.4 permanent undo disable.
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        sack: true,
        rack: true,
        tlp: false,
        prr: false,
        dsack_undo: true,
        frto: false,
        timestamps: false,
        initial_window: InitialWindow::Iw10,
        nagle: false,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };

    // Subcase A: direct transmit path — persist probe outside recovery + legitimate D-SACK!
    {
        let (mut a, _) = pair(cfg.clone(), 600);
        let base = a.snd_una;
        send_n(&mut a, 40, 0xD1, 2000, 2);
        // Peer shrinks advertised receive window to 0 while [0..2000) is in flight.
        ack_a(&mut a, 60, base, 0);
        assert_eq!(a.snd_wnd, 0);
        // Fire persist timer -> emits 1-byte zero-window persist probe [base..base+1).
        let persist_t = a.next_deadline().expect("persist timer must be armed");
        a.timeout(persist_t).unwrap();
        let probe = tx(&mut a, persist_t);
        assert_eq!((probe.seq(), probe.len()), (base.0, 1));

        // Peer reopens window, ACKs [0..2000), and reports D-SACK [0..1) for the persist probe!
        sack_o(&mut a, persist_t + 20, base, 2000, &[(0, 1)]);
        assert!(
            !a.cold.dsack_undo_disabled,
            "legitimate D-SACK for direct persist probe MUST NOT permanently disable D-SACK undo (Rule A.4)"
        );

        // Subsequent spurious fast retransmit window MUST still undo cleanly!
        let b2 = a.snd_una;
        send_n(&mut a, persist_t + 40, 0xD2, 5000, 5);
        let pipe_prev = a.flight().max(a.congestion.ssthresh());
        sack_o(&mut a, persist_t + 60, b2, 0, &[(1000, 5000)]);
        let t_retx = if a.sack_recovery.is_some() {
            persist_t + 60
        } else {
            fire_loss(&mut a)
        };
        assert_eq!(tx(&mut a, t_retx).seq(), b2.0);
        sack_o(&mut a, t_retx + 20, b2, 5000, &[(0, 1000)]);
        assert_eq!(a.cold.loss_events.dsack_undos, 1);
        assert_eq!(a.congestion.ssthresh(), pipe_prev);
    }

    // Subcase B: reserved output path — persist probe committed via `accept_reserved_output`!
    {
        let (mut a, _) = pair(cfg.clone(), 700);
        let base = a.snd_una;
        send_n(&mut a, 40, 0xD3, 2000, 2);
        ack_a(&mut a, 60, base, 0);
        assert_eq!(a.snd_wnd, 0);
        let persist_t = a.next_deadline().expect("persist timer must be armed");
        a.timeout(persist_t).unwrap();
        let mut out = [0u8; 2048];
        let len = a
            .transmit_selected(persist_t, &mut out, true)
            .unwrap()
            .expect("reserved persist probe ready");
        let seg = wire::parse(ip(a.tuple()), &out[..len]).unwrap();
        assert_eq!((seg.header.sequence, seg.payload.len()), (base.0, 1));
        let mut dep = a.cold.last_departure.expect("departure captured");
        assert!(dep.persist && dep.retransmission);
        a.accept_reserved_output(persist_t, &mut dep, 0, 1, true).unwrap();

        sack_o(&mut a, persist_t + 20, base, 2000, &[(0, 1)]);
        assert!(
            !a.cold.dsack_undo_disabled,
            "legitimate D-SACK for reserved persist probe MUST NOT permanently disable D-SACK undo"
        );
    }

    // Subcase C: persist probe overlapping an already-retransmitted segment during active recovery!
    {
        let (mut a, _) = pair(cfg, 800);
        let base = a.snd_una;
        send_n(&mut a, 40, 0xD4, 6000, 6);
        sack_o(&mut a, 60, base, 0, &[(1000, 6000)]);
        assert_eq!(tx(&mut a, 60).seq(), base.0);
        // Peer advertises rwnd=0 during recovery -> persist probe retransmits [0..1) a 2nd time!
        ack_a(&mut a, 70, base, 0);
        let persist_t = a.next_deadline().unwrap();
        a.timeout(persist_t).unwrap();
        let probe = tx(&mut a, persist_t);
        assert_eq!((probe.seq(), probe.len()), (base.0, 1));
        // Both persist probe D-SACK [0..1) and recovery retransmit D-SACK [0..1000) arrive:
        // Rule A.3 aborts undo for this window without falsely disabling Rule A.4!
        sack_o(&mut a, persist_t + 10, base, 6000, &[(0, 1)]);
        sack_o(&mut a, persist_t + 20, base, 6000, &[(0, 1000)]);
        assert!(
            !a.cold.dsack_undo_disabled,
            "overlapping persist probe + recovery retransmit D-SACKs MUST NOT trigger Rule A.4"
        );
    }
}

#[test]
fn dsack_undo_prr_rack_retransmits_immediately_without_rto_stall() {
    // Regression [Astra5 P1 #6]: standalone D-SACK undo clears RTO recovery and runs
    // `detect_rack()`, which marks remaining segments lost and enters fresh RACK recovery
    // with 0 newly delivered bytes. PRR MUST still receive the initial 1-packet recovery
    // entry allowance so `[1000, 2000)` retransmits immediately at `1_000_080 us` instead
    // of stalling ~2 seconds until the next RTO at `3_000_060 us`.
    for reserved in [false, true] {
        let cfg = ConnectionConfig {
            congestion_algorithm: CongestionAlgorithm::Reno,
            initial_window: InitialWindow::Iw10,
            sack: true,
            rack: true,
            prr: true,
            dsack_undo: true,
            timestamps: false,
            tlp: false,
            frto: false,
            pacing: None,
            nagle: false,
            delayed_ack_us: 0,
            rto_min_us: 1_000_000,
            ..config(65_536, 1000)
        };
        let (mut a, _) = pair(cfg, if reserved { 901 } else { 900 });
        let base = a.snd_una;

        // 40 us: send 6 MSS -> RTO armed at 1,000,040 us.
        send_n(&mut a, 40, 0xE1, 6000, 6);
        assert_eq!(a.rto_deadline, Some(1_000_040));

        // 1,000,040 us: RTO fires and retransmits [0, 1000).
        a.timeout(1_000_040).unwrap();
        let rto_seg = tx(&mut a, 1_000_040);
        assert_eq!((rto_seg.seq(), rto_seg.len()), (base.0, 1000));

        // 1,000,060 us: ACK 1000 arrives (other 5 segments [1000, 6000) lost).
        ack_a(&mut a, 1_000_060, s_add(base, 1000), 65_535);

        // 1,000,080 us: standalone D-SACK [0, 1000) arrives -> D-SACK undo succeeds,
        // `detect_rack()` detects all 5 lost segments and enters new RACK+PRR recovery.
        sack_o(&mut a, 1_000_080, base, 1000, &[(0, 1000)]);
        assert_eq!(a.cold.loss_events.dsack_undos, 1, "D-SACK undo must succeed");
        assert!(a.sack_recovery.is_some(), "RACK must immediately enter recovery for lost [1000..6000)");
        assert_eq!(
            a.prr.map(|p| p.credit()),
            Some(1),
            "PRR MUST grant 1-MSS recovery-entry allowance despite 0 newly delivered bytes"
        );

        // `[1000, 2000)` MUST retransmit immediately at 1,000,080 us (NOT stall until RTO at 3,000,060 us!).
        if !reserved {
            let repair = tx(&mut a, 1_000_080);
            assert_eq!(
                (repair.seq(), repair.len()),
                (s_u(base, 1000), 1000),
                "direct TX: [1000, 2000) must retransmit immediately at 1,000,080 us"
            );
            assert_eq!(a.prr.unwrap().credit(), 0);
            assert!(!a.sack_recovery.unwrap().entry_pending);
        } else {
            let mut out = [0u8; 2048];
            let len = a
                .transmit_selected(1_000_080, &mut out, true)
                .unwrap()
                .expect("reserved TX: [1000, 2000) must be immediately selectable at 1,000,080 us");
            let seg = wire::parse(ip(a.tuple()), &out[..len]).unwrap();
            assert_eq!((seg.header.sequence, seg.payload.len()), (s_u(base, 1000), 1000));
            let mut dep = a.cold.last_departure.expect("departure captured");
            a.accept_reserved_output(1_000_080, &mut dep, 0, 1000, true).unwrap();
            assert_eq!(a.prr.unwrap().credit(), 0);
            assert!(!a.sack_recovery.unwrap().entry_pending);
        }

        // Subsequent ACK for [1000, 2000) drives PRR cleanly through remaining lost segments.
        ack_a(&mut a, 1_000_100, s_add(base, 2000), 65_535);
        let next = tx(&mut a, 1_000_100);
        assert_eq!((next.seq(), next.len()), (s_u(base, 2000), 1000));
        ack_a(&mut a, 1_000_120, s_add(base, 6000), 65_535);
        assert!(a.sack_recovery.is_none() && a.prr.is_none());
    }
}

//= https://www.rfc-editor.org/rfc/rfc3708#section-3
//= type=test
//= reason=Non-A.1-masked wire test (populated SACK scoreboard) verifying count==2 retransmission (persist probe + recovery retransmit) terminates D-SACK processing and blocks congestion control undo for the current window without permanently disabling undo.
//# (A.3) If the segment was retransmitted more than once processing
//# of this DSACK MUST be terminated and the congestion control
//# state MUST NOT be reverted to its previous state during the
//# current window of data.
#[test]
fn persist_probe_before_recovery_seeds_retrans_count_and_blocks_false_undo() {
    // Regression [Astra5 P2 #7]: a zero-window persist probe committed before recovery
    // is the 1st retransmission of `[0, 1)`. When recovery enters and retransmits `[0, 1)`
    // a 2nd time, the active `CongestionUndo` MUST have seeded `[0, 1)` with count=1 so
    // the recovery retransmission increments count to 2 and RFC 3708 Rule A.3 blocks
    // false undo on a single D-SACK `[0, 1)` (both direct and reserved TX paths).
    for reserved in [false, true] {
        let cfg = ConnectionConfig {
            congestion_algorithm: CongestionAlgorithm::Reno,
            sack: true,
            rack: false,
            prr: false,
            tlp: false,
            frto: false,
            dsack_undo: true,
            timestamps: false,
            initial_window: InitialWindow::Iw10,
            nagle: false,
            delayed_ack_us: 0,
            ..config(65_536, 1000)
        };
        let (mut a, _) = pair(cfg, if reserved { 911 } else { 910 });
        assert_eq!(a.peer_scale, 1, "test setup requires wscale=1");
        let base = a.snd_una;
        let orig_ssthresh = a.congestion.ssthresh();
        assert_eq!(orig_ssthresh, i32::MAX as u32);

        // Send 1B + 3 MSS (3001B outstanding: [0, 1), [1, 1001), [1001, 2001), [2001, 3001)).
        a.write(&[0xA1; 1]).unwrap();
        let p0 = tx(&mut a, 40);
        assert_eq!((p0.seq(), p0.len()), (base.0, 1));
        send_n(&mut a, 41, 0xA2, 3000, 3);
        assert_eq!(a.flight(), 3001);

        // Peer closes window -> persist timer fires and commits [0, 1) (1st retransmit).
        ack_a(&mut a, 60, base, 0);
        assert_eq!(a.snd_wnd, 0);
        let persist_t = a.next_deadline().expect("persist timer must be armed");
        a.timeout(persist_t).unwrap();
        if !reserved {
            let probe = tx(&mut a, persist_t);
            assert_eq!((probe.seq(), probe.len()), (base.0, 1));
        } else {
            let mut out = [0u8; 2048];
            let len = a
                .transmit_selected(persist_t, &mut out, true)
                .unwrap()
                .expect("reserved persist probe ready");
            let seg = wire::parse(ip(a.tuple()), &out[..len]).unwrap();
            assert_eq!((seg.header.sequence, seg.payload.len()), (base.0, 1));
            let mut dep = a.cold.last_departure.expect("departure captured");
            assert!(dep.persist && dep.retransmission);
            a.accept_reserved_output(persist_t, &mut dep, 0, 1, true).unwrap();
        }

        // Peer opens window + SACKs [1, 3001) (3 MSS above hole) -> enters non-RACK SACK
        // recovery (ssthresh = 2000) and retransmits [0, 1) (2nd retransmit!).
        sack_o(&mut a, persist_t + 20, base, 0, &[(1, 3001)]);
        assert!(a.sack_recovery.is_some(), "non-RACK SACK must enter recovery");
        assert_eq!(a.congestion.ssthresh(), 2000);
        if !reserved {
            let retx = tx(&mut a, persist_t + 20);
            assert_eq!((retx.seq(), retx.len()), (base.0, 1));
        } else {
            let mut out = [0u8; 2048];
            let len = a
                .transmit_selected(persist_t + 20, &mut out, true)
                .unwrap()
                .expect("reserved recovery retransmit ready");
            let seg = wire::parse(ip(a.tuple()), &out[..len]).unwrap();
            assert_eq!((seg.header.sequence, seg.payload.len()), (base.0, 1));
            let mut dep = a.cold.last_departure.expect("departure captured");
            a.accept_reserved_output(persist_t + 20, &mut dep, 0, 1, true).unwrap();
        }
        assert_eq!(
            a.cold.congestion_undo.as_ref().unwrap().retransmitted_ranges(),
            &[crate::recovery::RetransmittedRange {
                start: base,
                end: s_add(base, 1),
                count: 2,
                dsacked: false,
            }],
            "reserved={reserved}: [0, 1) must record count=2 (persist probe + recovery retransmit)"
        );

        // ACK 3001 + single D-SACK [0, 1): MUST block false undo via RFC 3708 Rule A.3
        // without falsely triggering permanent Rule A.4 disable.
        sack_o(&mut a, persist_t + 40, base, 3001, &[(0, 1)]);
        assert_eq!(
            a.cold.loss_events.dsack_undos, 0,
            "reserved={reserved}: single D-SACK for double-retransmitted [0, 1) MUST NOT undo"
        );
        assert_eq!(
            a.congestion.ssthresh(),
            2000,
            "reserved={reserved}: ssthresh MUST remain 2000 (not falsely restored to {orig_ssthresh})"
        );
        assert!(
            !a.cold.dsack_undo_disabled,
            "reserved={reserved}: Rule A.3 abort MUST NOT permanently disable D-SACK undo via Rule A.4"
        );
    }
}

#[test]
fn frto_step2_probe_attaches_tx_timestamp_token_without_exhausting_capacity() {
    // Regression [Astra5 P2 #13]: reserved F-RTO Step 2 probes MUST keep `last_output_range`
    // populated so `Endpoint` attaches a valid `Transmit::tx_timestamp` token (both
    // Transmit-only cap=1 and Scheduled+Transmit+Acknowledged cap=3), and MTU-shrink
    // rejection/withdrawal MUST cleanly cancel `Transmit` without leaking timestamp slots.
    use crate::test_support::{addr4, drain_endpoint, exchange_endpoints};
    use crate::{
        TxTimestampClock, TxTimestampOutcome, TxTimestampRequest, TxTimestampSource,
        TxTimestampStage,
    };

    for (mode, cap, req1, req2) in [
        (
            "transmit_only_cap1",
            1usize,
            TxTimestampRequest {
                cookie: 11,
                scheduled: false,
                software_transmit: true,
                hardware_transmit: false,
                acknowledged: false,
            },
            TxTimestampRequest {
                cookie: 12,
                scheduled: false,
                software_transmit: true,
                hardware_transmit: false,
                acknowledged: false,
            },
        ),
        (
            "full_lifecycle_cap3",
            3usize,
            TxTimestampRequest {
                cookie: 21,
                scheduled: true,
                software_transmit: true,
                hardware_transmit: false,
                acknowledged: true,
            },
            TxTimestampRequest {
                cookie: 22,
                scheduled: true,
                software_transmit: true,
                hardware_transmit: false,
                acknowledged: true,
            },
        ),
    ] {
        let port_off = cap as u16 * 10;
        let local = addr4(1, 45_000 + port_off);
        let remote = addr4(2, 8095);
        let cfg_a = ConnectionConfig {
            pmtud: None,
            frto: true,
            dsack_undo: false,
            mss: 1460,
            timestamps: false,
            sack: true,
            rack: true,
            tlp: false,
            prr: false,
            nagle: false,
            delayed_ack_us: 0,
            initial_window: InitialWindow::Iw10,
            send_capacity: 32_768,
            receive_capacity: 32_768,
            ..Default::default()
        };
        let cfg_b = ConnectionConfig { frto: false, ..cfg_a.clone() };
        let mut a = crate::Endpoint::new(
            crate::EndpointConfig { max_connections: 4, max_listeners: 2, connection: cfg_a, ..Default::default() },
            [11; 32],
            0,
            |_| true,
        )
        .unwrap();
        let mut b = crate::Endpoint::new(
            crate::EndpointConfig { max_connections: 4, max_listeners: 2, connection: cfg_b, ..Default::default() },
            [12; 32],
            0,
            |_| true,
        )
        .unwrap();
        let listener = b.listen(remote, 4).unwrap();
        let client = a.connect(0, local, remote).unwrap();
        exchange_endpoints(&mut a, &mut b, 1);
        let _server = b.accept(listener).unwrap();
        a.enable_output_reservations_with_capacity(2).unwrap();
        a.set_tx_timestamp_capacity(client, cap).unwrap();

        // Send 4 untimestamped 1460B segments and hold them in flight.
        let mut out = [0u8; 2048];
        a.write(client, &vec![0x31; 4 * 1460]).unwrap();
        let mut held = Vec::new();
        for step in 0..4u64 {
            let (poll, att) = a.poll_reserved_transmit_for(10 + step, client, &mut out, 1).unwrap();
            let pkt = poll.packet.unwrap();
            held.push((pkt.ip, out[..pkt.len].to_vec()));
            assert!(a.accept_transmit(10 + step, att.unwrap()).unwrap());
        }

        // Fire RTO, retransmit seg 1, then queue timestamped data for F-RTO Step 2.
        let rto = a.next_deadline().unwrap();
        a.on_timeout(rto, 16).unwrap();
        let (r_poll, r_att) = a.poll_reserved_transmit_for(rto, client, &mut out, 1).unwrap();
        assert!(r_poll.packet.is_some());
        assert!(a.accept_transmit(rto, r_att.unwrap()).unwrap());

        assert_eq!(
            a.write_with_timestamp(client, &[0x32; 1460], false, false, None, req1).unwrap(),
            1460
        );

        // Deliver delayed seg 1 and feed Step 1 ACK back to `a` -> F-RTO enters Step 2.
        b.input(rto + 1, held[0].0, &held[0].1).unwrap();
        for (ack_pkt, ack_raw) in drain_endpoint(&mut b, rto + 1) {
            a.input(rto + 2, ack_pkt.ip, &ack_raw).unwrap();
        }

        // Poll F-RTO Step 2 probe: MUST carry a valid `tx_timestamp` token!
        let (p_poll, p_att) = a.poll_reserved_transmit_for(rto + 3, client, &mut out, 1).unwrap();
        let p_pkt = p_poll.packet.expect("F-RTO Step 2 probe must emit");
        let p_raw = out[..p_pkt.len].to_vec();
        let ts_tok = p_pkt.tx_timestamp.unwrap_or_else(|| {
            panic!("{mode}: F-RTO Step 2 probe MUST attach a valid Transmit::tx_timestamp token")
        });
        assert_eq!(ts_tok.connection(), client);
        assert_eq!(
            ts_tok.stream_range(),
            crate::TxStreamRange { start: 4 * 1460, end: 5 * 1460 }
        );
        if req1.scheduled {
            let sched = a
                .next_tx_timestamp(client)
                .unwrap()
                .expect("Scheduled event must be recorded on Step 2 probe selection");
            assert_eq!(
                (sched.cookie, sched.stage, sched.source),
                (req1.cookie, TxTimestampStage::Scheduled, TxTimestampSource::Software)
            );
            assert!(matches!(sched.outcome, TxTimestampOutcome::Recorded { .. }));
        }

        // Accept and report software transmit timestamp using the returned token.
        assert!(a.accept_transmit(rto + 3, p_att.unwrap()).unwrap());
        let clock = TxTimestampClock::RealtimeNanoseconds;
        a.report_tx_timestamp(ts_tok, TxTimestampSource::Software, rto + 4, clock)
            .unwrap();
        let tx_ev = a
            .next_tx_timestamp(client)
            .unwrap()
            .expect("Transmit event must complete via returned token");
        assert_eq!(
            (tx_ev.cookie, tx_ev.stage, tx_ev.source, tx_ev.outcome),
            (
                req1.cookie,
                TxTimestampStage::Transmit,
                TxTimestampSource::Software,
                TxTimestampOutcome::Recorded { value: rto + 4, clock },
            )
        );

        // Deliver delayed segs 2..4 + Step 2 probe and feed ACKs back -> completes Acknowledged.
        for (ip, raw) in held.into_iter().skip(1) {
            b.input(rto + 5, ip, &raw).unwrap();
        }
        b.input(rto + 5, p_pkt.ip, &p_raw).unwrap();
        for (ack_pkt, ack_raw) in drain_endpoint(&mut b, rto + 5) {
            a.input(rto + 6, ack_pkt.ip, &ack_raw).unwrap();
        }
        if req1.acknowledged {
            let ack_ev = a
                .next_tx_timestamp(client)
                .unwrap()
                .expect("Acknowledged event must complete once probe is ACKed");
            assert_eq!(
                (ack_ev.cookie, ack_ev.stage, ack_ev.source),
                (req1.cookie, TxTimestampStage::Acknowledged, TxTimestampSource::Software)
            );
            assert!(matches!(ack_ev.outcome, TxTimestampOutcome::Recorded { .. }));
        }
        assert_eq!(a.next_tx_timestamp(client).unwrap(), None);

        // Timestamp capacity MUST be completely freed: next timestamped write succeeds!
        assert_eq!(
            a.write_with_timestamp(client, &[0x33; 1000], false, false, None, req2),
            Ok(1000),
            "{mode}: next timestamped write MUST succeed without WouldBlock"
        );
    }

    // Subcase C: MTU-shrink rejection + partial withdrawal of a reserved F-RTO Step 2 probe
    // MUST cancel the Transmit slot cleanly without leaking timestamp capacity.
    {
        let local = addr4(1, 45_100);
        let remote = addr4(2, 8096);
        let cfg_a = ConnectionConfig {
            pmtud: Some(crate::PmtudConfig {
                initial_search_low: Some(552),
                ..crate::PmtudConfig::new(1500)
            }),
            frto: true,
            dsack_undo: false,
            mss: 1460,
            timestamps: false,
            sack: true,
            rack: true,
            tlp: false,
            prr: false,
            nagle: false,
            delayed_ack_us: 0,
            initial_window: InitialWindow::Iw10,
            send_capacity: 32_768,
            receive_capacity: 32_768,
            ..Default::default()
        };
        let cfg_b = ConnectionConfig { pmtud: None, frto: false, ..cfg_a.clone() };
        let mut a = crate::Endpoint::new(
            crate::EndpointConfig { max_connections: 4, max_listeners: 2, connection: cfg_a, ..Default::default() },
            [13; 32],
            0,
            |_| true,
        )
        .unwrap();
        let mut b = crate::Endpoint::new(
            crate::EndpointConfig { max_connections: 4, max_listeners: 2, connection: cfg_b, ..Default::default() },
            [14; 32],
            0,
            |_| true,
        )
        .unwrap();
        let listener = b.listen(remote, 4).unwrap();
        let client = a.connect(0, local, remote).unwrap();
        exchange_endpoints(&mut a, &mut b, 1);
        let _server = b.accept(listener).unwrap();
        a.enable_output_reservations_with_capacity(2).unwrap();
        a.set_tx_timestamp_capacity(client, 3).unwrap();

        let mut out = [0u8; 2048];
        a.write(client, &[0x40; 1460]).unwrap();
        let (init_p, init_att) = a.poll_reserved_transmit_for(5, client, &mut out, 1).unwrap();
        let init_pkt = init_p.packet.unwrap();
        let init_raw = out[..init_pkt.len].to_vec();
        assert!(a.accept_transmit(5, init_att.unwrap()).unwrap());
        b.input(6, init_pkt.ip, &init_raw).unwrap();
        for (ack_pkt, ack_raw) in drain_endpoint(&mut b, 6) {
            a.input(7, ack_pkt.ip, &ack_raw).unwrap();
        }

        a.write(client, &vec![0x41; 4 * 1460]).unwrap();
        let mut held = Vec::new();
        for step in 0..4u64 {
            let (poll, att) = a.poll_reserved_transmit_for(10 + step, client, &mut out, 1).unwrap();
            let pkt = poll.packet.unwrap();
            held.push((pkt.ip, out[..pkt.len].to_vec()));
            assert!(a.accept_transmit(10 + step, att.unwrap()).unwrap());
        }
        let rto = a.next_deadline().unwrap();
        a.on_timeout(rto, 16).unwrap();
        let (r_p, r_att) = a.poll_reserved_transmit_for(rto, client, &mut out, 1).unwrap();
        assert!(r_p.packet.is_some());
        assert!(a.accept_transmit(rto, r_att.unwrap()).unwrap());

        let req = TxTimestampRequest {
            cookie: 31,
            scheduled: true,
            software_transmit: true,
            hardware_transmit: false,
            acknowledged: true,
        };
        assert_eq!(a.write_with_timestamp(client, &[0x42; 1460], false, false, None, req).unwrap(), 1460);

        b.input(rto + 1, held[0].0, &held[0].1).unwrap();
        for (ack_pkt, ack_raw) in drain_endpoint(&mut b, rto + 1) {
            a.input(rto + 2, ack_pkt.ip, &ack_raw).unwrap();
        }

        let (p1, att1) = a.poll_reserved_transmit_for(rto + 3, client, &mut out, 1).unwrap();
        assert!(p1.packet.unwrap().tx_timestamp.is_some());
        assert_eq!(a.next_tx_timestamp(client).unwrap().unwrap().stage, TxTimestampStage::Scheduled);

        // Shrink MTU to 552B and reject unsubmitted: Transmit slot MUST be cleanly Cancelled!
        a.set_endpoint_first_hop_mtu(rto + 4, 552).unwrap();
        assert!(a.reject_unsubmitted(att1.unwrap()).unwrap());
        let tx_ev = a.next_tx_timestamp(client).unwrap().expect("rejected Step 2 Transmit must cancel");
        assert_eq!(
            (tx_ev.cookie, tx_ev.stage, tx_ev.outcome),
            (31, TxTimestampStage::Transmit, TxTimestampOutcome::Cancelled)
        );

        // Emit 2x512B split probes (remaining 436B withdrawn), then deliver everything + ACK.
        let mut emitted = Vec::new();
        while let (p, Some(tok)) = a.poll_reserved_transmit_for(rto + 4, client, &mut out, 1).unwrap() {
            let pkt = p.packet.unwrap();
            emitted.push((pkt.ip, out[..pkt.len].to_vec()));
            assert!(a.accept_transmit(rto + 4, tok).unwrap());
            if !a.is_output_reserved(client) {
                break;
            }
        }
        assert_eq!(emitted.len(), 2);
        for (ip, raw) in held.into_iter().skip(1).chain(emitted) {
            b.input(rto + 5, ip, &raw).unwrap();
        }
        for (ack_pkt, ack_raw) in drain_endpoint(&mut b, rto + 5) {
            a.input(rto + 6, ack_pkt.ip, &ack_raw).unwrap();
        }
        // Drain withdrawn 436B suffix after Step 3b confirms spurious RTO.
        let (tail_p, tail_att) = a.poll_reserved_transmit_for(rto + 7, client, &mut out, 1).unwrap();
        let tail_pkt = tail_p.packet.expect("withdrawn 436B suffix must transmit");
        let tail_raw = out[..tail_pkt.len].to_vec();
        assert!(a.accept_transmit(rto + 7, tail_att.unwrap()).unwrap());
        b.input(rto + 8, tail_pkt.ip, &tail_raw).unwrap();
        for (ack_pkt, ack_raw) in drain_endpoint(&mut b, rto + 8) {
            a.input(rto + 9, ack_pkt.ip, &ack_raw).unwrap();
        }
        let ack_ev = a.next_tx_timestamp(client).unwrap().expect("Acknowledged event must complete");
        assert_eq!((ack_ev.cookie, ack_ev.stage), (31, TxTimestampStage::Acknowledged));
        assert_eq!(a.next_tx_timestamp(client).unwrap(), None);

        // All 3 slots drained cleanly -> next 3-phase timestamped write succeeds!
        let req_next = TxTimestampRequest { cookie: 32, ..req };
        assert_eq!(
            a.write_with_timestamp(client, &[0x43; 500], false, false, None, req_next),
            Ok(500),
            "withdrawn/cancelled Step 2 reservation MUST NOT leak timestamp capacity"
        );
    }
}

#[test]
fn tlp_partial_ack_before_recovery_archives_acked_prefix_for_spanning_dsack() {
    // Regression [Astra5 P2 static]: when an out-of-recovery TLP retransmit receives a
    // partial ACK and then enters recovery, `seed_tlp_into_undo` MUST archive the
    // acknowledged prefix into `PriorRetransHistory` while seeding the unacked suffix
    // into `CongestionUndo`, so a subsequent full D-SACK spanning both halves matches
    // via the union check without triggering RFC 3708 Rule A.4.
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        sack: true,
        rack: true,
        tlp: true,
        prr: false,
        dsack_undo: true,
        frto: false,
        timestamps: false,
        initial_window: InitialWindow::Iw10,
        nagle: false,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };
    let (mut a, _) = pair(cfg, 920);
    let base = a.snd_una;
    send_n(&mut a, 100_000, 0xF1, 4000, 4); // [0..4000)
    ack_a(&mut a, 200_000, s_add(base, 3000), 65_535); // [3000..4000) outstanding

    // Fire PTO -> TLP retransmits [3000..4000).
    let pto = fire_pto(&mut a);
    let tlp_pkt = tx(&mut a, pto);
    assert_eq!((tlp_pkt.seq(), tlp_pkt.len()), (s_u(base, 3000), 1000));
    assert!(a.cold.last_tlp_retrans.is_some());

    // Queue fresh data [4000..8000) and receive a partial ACK to 3500 acknowledging the
    // first half [3000..3500) of the TLP segment while leaving [3500..4000) unacked.
    send_n(&mut a, pto + 10, 0xF2, 4000, 4);
    ack_a(&mut a, pto + 20, s_add(base, 3500), 65_535);
    assert!(a.cold.last_tlp_retrans.is_some());
    assert!(!a.cold.last_tlp_retrans.unwrap().seeded);

    // Trigger recovery while snd_una == base + 3500 -> `seed_tlp_into_undo` MUST archive
    // [3000..3500) into `prior_retrans` and seed [3500..4000) into active `congestion_undo`!
    sack_o(&mut a, pto + 30, base, 3500, &[(4000, 8000)]);
    let t_rec = if a.sack_recovery.is_some() {
        pto + 30
    } else {
        fire_loss(&mut a)
    };
    assert!(a.sack_recovery.is_some());
    assert!(
        a.cold.covers_prior_retrans(s_add(base, 3000), s_add(base, 3500), s_add(base, 3500), false),
        "acked TLP prefix [3000..3500) MUST be archived into prior_retrans"
    );
    assert_eq!(
        a.cold.congestion_undo.as_ref().unwrap().retransmitted_ranges(),
        &[crate::recovery::RetransmittedRange {
            start: s_add(base, 3500),
            end: s_add(base, 4000),
            count: 1,
            dsacked: false,
        }],
        "unacked TLP suffix [3500..4000) MUST be seeded into active congestion_undo"
    );

    // Full D-SACK [3000..4000) spanning BOTH archived prefix + live seeded suffix arrives!
    sack_o(&mut a, t_rec + 10, base, 4000, &[(3000, 4000)]);
    assert!(
        !a.cold.dsack_undo_disabled,
        "full D-SACK spanning archived TLP prefix + seeded suffix MUST NOT trigger Rule A.4"
    );

    // Contrast: genuinely never-retransmitted D-SACK [5000..6000) MUST still fire Rule A.4!
    sack_o(&mut a, t_rec + 20, base, 8000, &[(5000, 6000)]);
    assert!(
        a.cold.dsack_undo_disabled,
        "never-retransmitted segment D-SACK MUST still fire Rule A.4"
    );
}

#[test]
fn prior_retrans_history_prunes_aged_entries_across_32bit_sequence_wrap() {
    // Regression [Astra5 P2 static]: archived `PriorRetransHistory` entries and truncated
    // spans MUST be pruned on advancing ACKs / sequence progress so they can never survive
    // a full 32-bit wraparound and falsely match brand-new data (or poison recovery).

    // Part A: Direct `PriorRetransHistory` aging across a full 4 GiB wrap in 512 MiB steps.
    {
        let mut hist = crate::recovery::PriorRetransHistory::default();
        hist.record_range(Seq(0), Seq(1000));
        hist.record_truncated_span(Seq(2000), Seq(12_000));
        assert!(!hist.is_empty());
        assert!(hist.covers_with_extra(Seq(0), Seq(1000), Seq(1000), None));
        assert!(hist.is_incomplete_for(Seq(2000), Seq(3000), Seq(1000)));

        // Advance around the full 32-bit sequence ring in valid < 1 GiB (512 MiB) steps.
        let mut una = Seq(0);
        for _ in 0..8 {
            una = una.wrapping_add(1u32 << 29);
            hist.prune(una, false);
        }
        assert_eq!(una, Seq(0), "8 x 512 MiB steps complete one exact 32-bit wrap");
        assert!(hist.is_empty(), "aged history entries and truncated span MUST be pruned");
        assert!(
            !hist.covers_with_extra(Seq(0), Seq(1000), Seq(1000), None),
            "4 GiB-old archived range MUST NOT match brand-new [0..1000) after wrap"
        );
        assert!(
            !hist.is_incomplete_for(Seq(2000), Seq(3000), Seq(1000)),
            "4 GiB-old truncated span MUST NOT remain incomplete after wrap"
        );
    }

    // Part B: Full Connection-level wrap via advancing ACKs on the in-order path (`!slow_path`),
    // proving a 4 GiB-old archived retransmit is pruned and does NOT suppress Rule A.4 on
    // brand-new data at the wrapped sequence numbers.
    {
        let cfg = ConnectionConfig {
            congestion_algorithm: CongestionAlgorithm::Reno,
            sack: true,
            rack: true,
            tlp: false,
            prr: false,
            dsack_undo: true,
            frto: false,
            timestamps: false,
            initial_window: InitialWindow::Iw10,
            nagle: false,
            delayed_ack_us: 0,
            ..config(65_536, 1000)
        };
        let (mut a, _) = pair(cfg, 930);
        let base = a.snd_una;

        // Trigger a real recovery + archive [base..base+1000) into `prior_retrans`, then return
        // to healthy in-order state (`!slow_path`).
        send_n(&mut a, 40, 0xE5, 5000, 5);
        sack_o(&mut a, 60, base, 0, &[(1000, 5000)]);
        let t_retx = if a.sack_recovery.is_some() { 60 } else { fire_loss(&mut a) };
        assert_eq!(tx(&mut a, t_retx).seq(), base.0);
        ack_a(&mut a, t_retx + 20, s_add(base, 5000), 65_535);
        // Advance 1 fresh segment past undo_expire to archive [base..base+1000) into `prior_retrans`.
        send_w(&mut a, t_retx + 30, &[0xE6; 1000]);
        ack_a(&mut a, t_retx + 40, s_add(base, 6000), 65_535);
        assert!(a.cold.congestion_undo.is_none());
        assert!(a.cold.covers_prior_retrans(base, s_add(base, 1000), a.snd_una, false));
        // Next healthy flight drops back out of slow_path (`in_order_state()`).
        send_w(&mut a, t_retx + 50, &[0xE6; 1000]);
        ack_a(&mut a, t_retx + 60, s_add(base, 7000), 65_535);
        assert!(!a.slow_path, "connection must be on healthy in-order path (!slow_path)");
        assert!(a.cold.covers_prior_retrans(base, s_add(base, 1000), a.snd_una, false));

        // Step `snd_una` around a full 32-bit wrap using 8 valid 512 MiB advancing ACKs.
        let mut t = t_retx + 100;
        let mut cursor = a.snd_una;
        for _ in 0..8 {
            let next_una = cursor.wrapping_add(1u32 << 29);
            let step_start = next_una.wrapping_add(u32::MAX); // 1 byte behind next_una
            a.send_base = step_start;
            a.snd_una = step_start;
            a.snd_nxt = step_start;
            a.snd_sml = step_start;
            a.wl2 = step_start;
            a.rack.observe_fast_ack(step_start, 1u64 << 29);
            a.congestion.observe_fast_ack_advance(step_start, 1u64 << 29, 1000);
            send_w(&mut a, t, &[0xE7; 1]);
            ack_a(&mut a, t + 10, next_una, 65_535);
            cursor = next_una;
            t += 20;
        }
        assert!(
            a.cold.prior_retrans.is_empty(),
            "in-order advancing ACKs across 32-bit wrap MUST prune aged prior_retrans"
        );

        // Align `snd_una` back to `base`, send brand-new [base..base+1000), ACK it, and
        // inject a network-duplicated D-SACK [base..base+1000): MUST trigger Rule A.4!
        a.send_base = base;
        a.snd_una = base;
        a.snd_nxt = base;
        a.snd_sml = base;
        a.wl2 = base;
        a.scoreboard.acknowledge_empty(base);
        a.rack.observe_fast_ack(base, 1u64 << 20);
        a.congestion.observe_fast_ack_advance(base, 1u64 << 20, 1000);
        send_w(&mut a, t, &[0xE8; 1000]);
        sack_o(&mut a, t + 20, base, 1000, &[(0, 1000)]);
        assert!(
            a.cold.dsack_undo_disabled,
            "after 32-bit wrap, brand-new never-retransmitted [base..base+1000) D-SACK MUST trigger Rule A.4"
        );
    }
}

#[test]
fn keepalive_garbage_byte_recorded_in_dsack_history_without_rule_a4() {
    // Regression [Astra5 P2 static]: committed `send_garbage = true` 1-byte keepalive
    // (`[snd_una - 1, snd_una)`) MUST be recorded into `PriorRetransHistory` on both
    // direct and reserved output paths so a peer's legitimate D-SACK for that keepalive
    // byte is never misclassified as network duplication (RFC 3708 Rule A.4).
    for reserved in [false, true] {
        let cfg = ConnectionConfig {
            congestion_algorithm: CongestionAlgorithm::Reno,
            sack: true,
            rack: true,
            tlp: false,
            prr: false,
            dsack_undo: true,
            frto: false,
            timestamps: false,
            initial_window: InitialWindow::Iw10,
            nagle: false,
            delayed_ack_us: 0,
            keepalive: Some(KeepaliveConfig {
                idle_us: 100_000,
                interval_us: 10_000,
                probes: 3,
                send_garbage: true,
            }),
            ..config(65_536, 1000)
        };
        let (mut a, _) = pair(cfg, if reserved { 941 } else { 940 });
        let base = a.snd_una;

        // Send and ACK 1000 bytes so connection is idle with snd_una == base + 1000.
        send_w(&mut a, 40, &[0x91; 1000]);
        ack_a(&mut a, 60, s_add(base, 1000), 65_535);
        assert_eq!(a.flight(), 0);
        let ka_una = a.snd_una;

        // Fire keepalive timer -> emit 1-byte garbage keepalive at [ka_una - 1, ka_una).
        let ka_t = a.next_deadline().expect("keepalive timer must be armed");
        a.timeout(ka_t).unwrap();
        if !reserved {
            let ka = tx(&mut a, ka_t);
            assert_eq!((ka.seq(), ka.len()), (ka_una.wrapping_add(u32::MAX).0, 1));
        } else {
            let mut out = [0u8; 2048];
            let len = a
                .transmit_selected(ka_t, &mut out, true)
                .unwrap()
                .expect("reserved keepalive garbage ready");
            let seg = wire::parse(ip(a.tuple()), &out[..len]).unwrap();
            assert_eq!((seg.header.sequence, seg.payload.len()), (ka_una.wrapping_add(u32::MAX).0, 1));
            let mut dep = a.cold.last_departure.expect("departure captured");
            assert!(dep.keepalive && dep.payload == 1);
            a.accept_reserved_output(ka_t, &mut dep, 0, 1, true).unwrap();
        }

        // Peer responds with ACK ka_una + D-SACK [ka_una - 1, ka_una): MUST NOT fire Rule A.4!
        let rcv_nxt = a.receive.next();
        inject_sack(
            &mut a,
            ka_t + 20,
            rcv_nxt,
            ka_una,
            ACK,
            65_535,
            &[],
            &[(ka_una.wrapping_add(u32::MAX).0, ka_una.0)],
        );
        assert!(
            !a.cold.dsack_undo_disabled,
            "reserved={reserved}: D-SACK for committed send_garbage keepalive MUST NOT trigger Rule A.4"
        );

        // Subsequent spurious fast retransmit window MUST still undo cleanly!
        let b2 = a.snd_una;
        send_n(&mut a, ka_t + 40, 0x92, 5000, 5);
        let pipe_prev = a.flight().max(a.congestion.ssthresh());
        sack_o(&mut a, ka_t + 60, b2, 0, &[(1000, 5000)]);
        let t_retx = if a.sack_recovery.is_some() { ka_t + 60 } else { fire_loss(&mut a) };
        assert_eq!(tx(&mut a, t_retx).seq(), b2.0);
        sack_o(&mut a, t_retx + 20, b2, 5000, &[(0, 1000)]);
        assert_eq!(a.cold.loss_events.dsack_undos, 1);
        assert_eq!(a.congestion.ssthresh(), pipe_prev);
    }
}

#[test]
fn multiple_persist_probes_before_recovery_preserve_exact_retransmit_count() {
    // Regression [Astra6 P1 #9]: multiple persist probes before recovery MUST retain
    // exact per-byte retransmit counts in `PriorRetransHistory` (splitting cleanly on
    // partial overlaps without downgrading counts) and seed exact counts into a new
    // `CongestionUndo` so RFC 3708 Rule A.3 blocks undo.

    // Part A: Direct `PriorRetransHistory` partial-overlap split and `seed_unacked_into` count check.
    {
        let mut hist = crate::recovery::PriorRetransHistory::default();
        hist.record_range(Seq(0), Seq(100));
        hist.record_range(Seq(50), Seq(150));
        let c = crate::recovery::Congestion::new(
            1000,
            RecoveryAlgorithm::NewReno,
            InitialWindow::Iw10,
            Seq(0),
        );
        let mut undo = c.save_undo(4000, Seq(4000), false);
        hist.seed_unacked_into(&mut undo, Seq(0), Seq(4000));
        assert_eq!(
            undo.retransmitted_ranges(),
            &[
                crate::recovery::RetransmittedRange { start: Seq(0), end: Seq(50), count: 1, dsacked: false },
                crate::recovery::RetransmittedRange { start: Seq(50), end: Seq(100), count: 2, dsacked: false },
                crate::recovery::RetransmittedRange { start: Seq(100), end: Seq(150), count: 1, dsacked: false },
            ],
            "overlapping prior retransmits MUST split cleanly and preserve exact per-byte counts"
        );
        assert_eq!(
            undo.process_dsack(Seq(50), Seq(100)),
            crate::recovery::DsackCheck::RetransmittedMultiple
        );
        assert!(undo.dsack_aborted);
        assert!(!undo.can_undo_dsack());
    }

    // Part B: Exact Astra6 #9 reproducer on BOTH direct and reserved TX:
    // 1st persist [0, 1) at 1_000_040 us, 2nd persist [0, 1) at 3_000_040 us,
    // window reopens -> SACK recovery enters -> ACK 3001 + D-SACK [0, 1) -> NO undo!
    for reserved in [false, true] {
        let cfg = ConnectionConfig {
            congestion_algorithm: CongestionAlgorithm::Reno,
            sack: true,
            rack: true,
            tlp: false,
            prr: false,
            dsack_undo: true,
            frto: false,
            timestamps: false,
            initial_window: InitialWindow::Iw10,
            nagle: false,
            delayed_ack_us: 0,
            ..config(65_536, 1000)
        };
        let (mut a, _) = pair(cfg, if reserved { 951 } else { 950 });
        let base = a.snd_una;
        send_n(&mut a, 40, 0xA9, 3001, 4);
        assert_eq!(a.flight(), 3001);

        // Peer shrinks window to 0 -> arm persist timer at 1_000_040 us.
        ack_a(&mut a, 40, base, 0);
        assert_eq!(a.snd_wnd, 0);

        let emit_persist = |a: &mut Connection, t: u64| {
            a.timeout(t).unwrap();
            if !reserved {
                let probe = tx(a, t);
                assert_eq!((probe.seq(), probe.len()), (base.0, 1));
            } else {
                let mut out = [0u8; 2048];
                let len = a
                    .transmit_selected(t, &mut out, true)
                    .unwrap()
                    .expect("reserved persist probe ready");
                let seg = wire::parse(ip(a.tuple()), &out[..len]).unwrap();
                assert_eq!((seg.header.sequence, seg.payload.len()), (base.0, 1));
                let mut dep = a.cold.last_departure.expect("departure captured");
                assert!(dep.persist && dep.retransmission);
                a.accept_reserved_output(t, &mut dep, 0, 1, true).unwrap();
            }
        };

        let t1 = a.next_deadline().expect("1st persist deadline");
        assert_eq!(t1, 1_000_040);
        emit_persist(&mut a, t1);
        let t2 = a.next_deadline().expect("2nd persist deadline");
        assert_eq!(t2, 3_000_040);
        emit_persist(&mut a, t2);

        // Window reopens with SACK evidence [1000, 3001) (3 SACKed segments) -> enters SACK recovery!
        sack_o(&mut a, t2 + 20, base, 0, &[(1000, 3001)]);
        if a.sack_recovery.is_none() {
            let _ = fire_loss(&mut a);
        }
        assert!(a.sack_recovery.is_some(), "reserved={reserved}: must enter SACK recovery");
        assert_eq!(a.congestion.ssthresh(), 2000);
        assert_eq!(
            a.cold.congestion_undo.as_ref().unwrap().retransmitted_ranges()[0].count,
            2,
            "reserved={reserved}: 2x persist [0, 1) MUST seed count == 2 into CongestionUndo"
        );

        // ACK 3001 + D-SACK [0, 1) arrives -> RFC 3708 Rule A.3 MUST block undo!
        sack_o(&mut a, t2 + 40, base, 3001, &[(0, 1)]);
        assert_eq!(
            a.cold.loss_events.dsack_undos, 0,
            "reserved={reserved}: 2x persist [0, 1) before recovery MUST block D-SACK undo (RFC 3708 A.3)"
        );
        assert_eq!(
            a.congestion.ssthresh(),
            2000,
            "reserved={reserved}: ssthresh MUST remain 2000 (not restored to i32::MAX)"
        );
        assert!(!a.cold.dsack_undo_disabled);
    }
}

#[test]
fn ptb_repair_recorded_in_dsack_history_across_direct_and_reserved_matrix() {
    // Regression [Astra6 P1 #10]: committed PTB repairs MUST record into D-SACK
    // retransmission history uniformly on BOTH direct and reserved output paths
    // (with RACK on and RACK off) so a subsequent RTO retransmit + D-SACK sees
    // count == 2 and blocks undo per RFC 3708 Rule A.3.
    let mut seed = 960u32;
    for rack in [false, true] {
        for reserved_ptb in [false, true] {
            for reserved_rto in [false, true] {
                seed += 1;
                let cfg = ConnectionConfig {
                    congestion_algorithm: CongestionAlgorithm::Reno,
                    pmtud: Some(crate::PmtudConfig {
                        initial_search_low: Some(1500),
                        ..crate::PmtudConfig::new(1500)
                    }),
                    mss: 1460,
                    timestamps: false,
                    sack: true,
                    rack,
                    tlp: false,
                    prr: false,
                    dsack_undo: true,
                    frto: false,
                    initial_window: InitialWindow::Iw10,
                    nagle: false,
                    delayed_ack_us: 0,
                    ..config(65_536, 1460)
                };
                let (mut a, _) = pair(cfg, seed);
                let base = a.snd_una;

                // Send 1460B IPv4 payload (1500B IP packet).
                a.write(&[0xB1; 1460]).unwrap();
                let orig = tx(&mut a, 40);
                assert_eq!((orig.seq(), orig.len()), (base.0, 1460));

                // MTU 1400 PTB -> lowers MSS to 1360 and schedules PTB repair [0, 1360).
                assert!(a.pmtu_feedback(60, base.0, 1500, 20, 1400).unwrap());
                assert_eq!(a.mss, 1360);
                if !reserved_ptb {
                    let ptb = tx(&mut a, 60);
                    assert_eq!((ptb.seq(), ptb.len()), (base.0, 1360));
                } else {
                    let mut out = [0u8; 2048];
                    let len = a
                        .transmit_selected(60, &mut out, true)
                        .unwrap()
                        .expect("reserved PTB repair ready");
                    let seg = wire::parse(ip(a.tuple()), &out[..len]).unwrap();
                    assert_eq!((seg.header.sequence, seg.payload.len()), (base.0, 1360));
                    let mut dep = a.cold.last_departure.expect("PTB departure captured");
                    assert!(dep.ptb_repair && dep.retransmission && dep.track_retrans_undo);
                    a.accept_reserved_output(60, &mut dep, 0, 1360, true).unwrap();
                }

                // Fire RTO -> seeds [0, 1360) count=1 from prior_retrans, cuts ssthresh = 2720.
                let rto_t = fire_rto(&mut a);
                assert_eq!(a.congestion.ssthresh(), 2720);
                if !reserved_rto {
                    let retx = tx(&mut a, rto_t);
                    assert_eq!((retx.seq(), retx.len()), (base.0, 1360));
                } else {
                    let mut out = [0u8; 2048];
                    let len = a
                        .transmit_selected(rto_t, &mut out, true)
                        .unwrap()
                        .expect("reserved RTO retransmit ready");
                    let seg = wire::parse(ip(a.tuple()), &out[..len]).unwrap();
                    assert_eq!((seg.header.sequence, seg.payload.len()), (base.0, 1360));
                    let mut dep = a.cold.last_departure.expect("RTO departure captured");
                    assert!(dep.retransmission && dep.track_retrans_undo);
                    a.accept_reserved_output(rto_t, &mut dep, 0, 1360, true).unwrap();
                }

                // Verify [0, 1360) has count == 2 before ACK arrives.
                let ranges = a.cold.congestion_undo.as_ref().unwrap().retransmitted_ranges();
                assert_eq!(
                    ranges,
                    &[crate::recovery::RetransmittedRange {
                        start: base,
                        end: s_add(base, 1360),
                        count: 2,
                        dsacked: false,
                    }],
                    "rack={rack} reserved_ptb={reserved_ptb} reserved_rto={reserved_rto}: PTB + RTO MUST record count == 2"
                );

                // Populate scoreboard [1360, 1460) so Rule A.1 does not mask Rule A.3, then
                // deliver ACK 1360 + D-SACK [0, 1360): MUST block undo via Rule A.3!
                sack_o(&mut a, rto_t + 10, base, 0, &[(1360, 1460)]);
                sack_o(&mut a, rto_t + 20, base, 1360, &[(0, 1360), (1360, 1460)]);
                assert_eq!(
                    a.cold.loss_events.dsack_undos, 0,
                    "rack={rack} reserved_ptb={reserved_ptb} reserved_rto={reserved_rto}: PTB + RTO D-SACK MUST NOT undo"
                );
                assert_eq!(
                    a.congestion.ssthresh(),
                    2720,
                    "rack={rack} reserved_ptb={reserved_ptb} reserved_rto={reserved_rto}: ssthresh MUST remain 2720"
                );
                assert!(!a.cold.dsack_undo_disabled);
            }
        }
    }
}

#[test]
fn frto_step2_aborts_when_persist_probe_retransmits_unacked_byte() {
    // Regression [Astra6 P1 #11]: committing a zero-window persist retransmit during
    // F-RTO Step 2 MUST invalidate/exit F-RTO Step 2 on both direct and reserved TX
    // so a subsequent ACK covering that persist byte cannot declare a spurious RTO.
    for reserved in [false, true] {
        let cfg = ConnectionConfig {
            congestion_algorithm: CongestionAlgorithm::Reno,
            sack: true,
            rack: true,
            tlp: false,
            prr: false,
            dsack_undo: false,
            frto: true,
            timestamps: false,
            initial_window: InitialWindow::Iw10,
            nagle: false,
            delayed_ack_us: 0,
            ..config(65_536, 1000)
        };
        let (mut a, _) = pair(cfg, if reserved { 981 } else { 980 });
        let base = a.snd_una;

        // Send 4 segments [0, 4000) -> RTO sets ssthresh = 2000 and retransmits [0, 1000).
        send_n(&mut a, 40, 0xC1, 4000, 4);
        let rto_t = fire_rto(&mut a);
        assert_eq!(a.congestion.ssthresh(), 2000);
        if !reserved {
            let retx = tx(&mut a, rto_t);
            assert_eq!((retx.seq(), retx.len()), (base.0, 1000));
        } else {
            let mut out = [0u8; 2048];
            let len = a
                .transmit_selected(rto_t, &mut out, true)
                .unwrap()
                .expect("reserved RTO retx ready");
            let seg = wire::parse(ip(a.tuple()), &out[..len]).unwrap();
            assert_eq!((seg.header.sequence, seg.payload.len()), (base.0, 1000));
            let mut dep = a.cold.last_departure.expect("RTO departure");
            a.accept_reserved_output(rto_t, &mut dep, 0, 1000, true).unwrap();
        }

        // Queue unsent data so ACK 1000 enters F-RTO Step 2, then BEFORE any Step-2 probe
        // is transmitted, peer sends a non-advancing zero-window update (rwnd = 0).
        a.write(&[0xC2; 2000]).unwrap();
        ack_a(&mut a, rto_t + 20, s_add(base, 1000), 65_535);
        assert!(a.cold.frto_in_step2(), "reserved={reserved}: ACK 1000 must enter F-RTO Step 2");
        assert!(a.sack_post_rto.is_some());

        ack_a(&mut a, rto_t + 30, s_add(base, 1000), 0);
        assert_eq!(a.snd_wnd, 0);
        assert!(a.cold.frto_in_step2());

        // Persist timer fires -> persist retransmits [1000, 1001) -> MUST abort F-RTO Step 2!
        let persist_t = a.next_deadline().expect("persist timer must be armed");
        a.timeout(persist_t).unwrap();
        if !reserved {
            let probe = tx(&mut a, persist_t);
            assert_eq!((probe.seq(), probe.len()), (s_u(base, 1000), 1));
        } else {
            let mut out = [0u8; 2048];
            let len = a
                .transmit_selected(persist_t, &mut out, true)
                .unwrap()
                .expect("reserved persist probe ready");
            let seg = wire::parse(ip(a.tuple()), &out[..len]).unwrap();
            assert_eq!((seg.header.sequence, seg.payload.len()), (s_u(base, 1000), 1));
            let mut dep = a.cold.last_departure.expect("persist departure");
            assert!(dep.persist && dep.retransmission);
            a.accept_reserved_output(persist_t, &mut dep, 0, 1, true).unwrap();
        }
        assert!(
            !a.cold.frto_active(),
            "reserved={reserved}: persist retransmit during F-RTO Step 2 MUST abort F-RTO"
        );

        // Window reopens with ACK 1001 (acknowledging the persist retransmit):
        // MUST NOT declare spurious RTO; ssthresh == 2000 and post-RTO recovery preserved!
        ack_a(&mut a, persist_t + 20, s_add(base, 1001), 65_535);
        assert_eq!(
            a.cold.loss_events.spurious_rto_undos, 0,
            "reserved={reserved}: ACK of persist retransmit MUST NOT trigger spurious RTO undo"
        );
        assert_eq!(
            a.congestion.ssthresh(),
            2000,
            "reserved={reserved}: ssthresh MUST remain 2000"
        );
        assert!(
            a.sack_post_rto.is_some(),
            "reserved={reserved}: post-RTO recovery MUST be preserved"
        );
    }
}

#[test]
fn duplicate_identical_dsack_is_harmless_and_preserves_current_and_future_undo() {
    // Regression [Astra6 P2 #12]: an identical duplicate ACK repeating an already-matched
    // D-SACK range MUST be treated as a harmless duplicate (`AlreadyMatched`), NEVER as
    // `NeverRetransmitted`, so it neither aborts the current recovery undo nor triggers
    // RFC 3708 Rule A.4 permanent disable for future recoveries.
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        sack: true,
        rack: false,
        tlp: false,
        prr: false,
        dsack_undo: true,
        frto: false,
        timestamps: false,
        initial_window: InitialWindow::Iw10,
        nagle: false,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };
    let (mut a, _) = pair(cfg, 990);
    let base = a.snd_una;

    // Cycle 1: send 6 segments [0, 6000), lose & retransmit 2 ranges: [0, 1000) and [2000, 3000).
    send_n(&mut a, 40, 0xD1, 6000, 6);
    let pipe_prev1 = a.flight().max(a.congestion.ssthresh());
    sack_o(&mut a, 100, base, 0, &[(1000, 2000), (3000, 6000)]);
    assert!(a.sack_recovery.is_some());
    assert_eq!(tx(&mut a, 101).seq(), base.0);
    assert_eq!(tx(&mut a, 102).seq(), s_u(base, 2000));
    assert_eq!(a.cold.congestion_undo.as_ref().unwrap().retransmitted_ranges().len(), 2);

    // 1st D-SACK matches range 1 [0, 1000).
    sack_o(&mut a, 110, base, 2000, &[(0, 1000), (3000, 6000)]);
    assert_eq!(a.cold.loss_events.dsack_undos, 0);
    assert!(!a.cold.dsack_undo_disabled);

    // Identical duplicate of that ACK arrives -> MUST be a harmless no-op!
    sack_o(&mut a, 111, base, 2000, &[(0, 1000), (3000, 6000)]);
    assert!(
        !a.cold.dsack_undo_disabled,
        "identical duplicate D-SACK MUST NOT permanently disable undo (Rule A.4)"
    );
    assert!(
        !a.cold.congestion_undo.as_ref().unwrap().dsack_aborted,
        "identical duplicate D-SACK MUST NOT abort current recovery undo"
    );

    // 2nd D-SACK matches range 2 [2000, 3000) -> current recovery undoes cleanly!
    sack_o(&mut a, 120, base, 6000, &[(2000, 3000)]);
    assert_eq!(a.cold.loss_events.dsack_undos, 1);
    assert_eq!(a.congestion.ssthresh(), pipe_prev1);
    assert!(!a.cold.dsack_undo_disabled);

    // Cycle 2: independent recovery cycle MUST still undo cleanly!
    let b2 = a.snd_una;
    let segs2 = (a.congestion.cwnd() / 1000).clamp(4, 6) as usize;
    assert!(segs2 >= 4, "post-undo cwnd must allow >= 4 segments for Cycle 2");
    send_n(&mut a, 200, 0xD2, segs2 * 1000, segs2);
    let pipe_prev2 = a.flight().max(a.congestion.ssthresh());
    sack_o(&mut a, 220, b2, 0, &[(1000, (segs2 * 1000) as u32)]);
    assert!(a.sack_recovery.is_some());
    assert_eq!(tx(&mut a, 221).seq(), b2.0);
    sack_o(&mut a, 230, b2, (segs2 * 1000) as u32, &[(0, 1000)]);
    assert_eq!(a.cold.loss_events.dsack_undos, 2);
    assert_eq!(a.congestion.ssthresh(), pipe_prev2);
    assert!(!a.cold.dsack_undo_disabled);

    // Contrast: D-SACK extending into genuinely never-retransmitted bytes [500, 1500) MUST still fire Rule A.4!
    sack_o(&mut a, 240, b2, (segs2 * 1000) as u32, &[(500, 1500)]);
    assert!(
        a.cold.dsack_undo_disabled,
        "D-SACK covering never-retransmitted bytes MUST still trigger Rule A.4"
    );
}

#[test]
fn abe_simultaneous_pmtu_probe_and_normal_data_loss_after_ce_uses_beta_loss() {
    // Regression [Astra6 Section IX]: under NewReno + Classic ECN + ABE after an earlier CE
    // (9094B flight -> ABE ssthresh = 7275), simultaneous PMTU probe AND normal data loss MUST
    // override ABE to beta_loss = 0.5 (ssthresh = 4547), matching normal data loss alone or
    // abe=false, while an isolated PMTU probe loss alone after CE keeps ABE ssthresh = 7275.
    let make_pair = |abe: bool, sack: bool, rack: bool, seed: u32| {
        let cfg = ConnectionConfig {
            congestion_algorithm: CongestionAlgorithm::Reno,
            recovery_algorithm: RecoveryAlgorithm::NewReno,
            pmtud: Some(crate::PmtudConfig::new(1500)),
            ecn: true,
            abe,
            sack,
            rack,
            tlp: false,
            prr: false,
            dsack_undo: false,
            frto: false,
            timestamps: false,
            initial_window: InitialWindow::Iw10,
            nagle: false,
            delayed_ack_us: 0,
            ..config(65_536, 1460)
        };
        let (mut a, mut b) = pair(cfg, seed);
        // Warm up RTT and grow cwnd to >= 10 * 984 = 9840 so 9094B (1222B probe + 8 x 984B) fits in flight.
        let mut now = 40u64;
        for _ in 0..4 {
            let s = a.snd_una;
            a.write(&[0x55; 984]).unwrap();
            let seg = tx(&mut a, now);
            in_pkt(&mut b, now + 5, &seg);
            let ack_seg = tx(&mut b, now + 5);
            in_pkt(&mut a, now + 10, &ack_seg);
            assert_eq!(a.snd_una, s.wrapping_add(984));
            now += 20;
        }
        // Clear any cooldown so the very next fresh segment is the 1262B IPv4 (1222B payload) PMTU probe.
        a.cold.pmtud.as_mut().unwrap().deadline = None;
        a.cold.pmtud.as_mut().unwrap().probe = None;
        (a, b, now)
    };

    // Subcase A: NewReno, Classic ECN, ABE, 9094B flight, earlier CE -> BOTH probe AND normal data lost -> ssthresh == 4547!
    // Compare against abe=false control (4547) and isolated-probe-only contrast (7275).
    for (abe, drop_normal, expected_ssthresh, seed) in [
        (true, true, 4547u32, 1001),
        (false, true, 4547u32, 1002),
        (true, false, 7275u32, 1003),
    ] {
        let (mut a, mut b, mut now) = make_pair(abe, false, false, seed);
        let probe_start = a.snd_nxt;
        a.write(&[0xE1; 1222 + 8 * 984]).unwrap();
        let probe_pkt = tx(&mut a, now);
        assert_eq!((probe_pkt.seq(), probe_pkt.len()), (probe_start.0, 1222));
        assert!(a.cold.pmtud.as_ref().unwrap().probe.is_some());
        let mut trailing = alloc::vec::Vec::new();
        for _ in 0..8 {
            let seg = tx(&mut a, now);
            assert_eq!(seg.len(), 984);
            trailing.push(seg);
        }
        assert_eq!(a.data_flight(), 9094);

        // Deliver earlier CE on trailing[0] -> receiver echoes ECE on its dupACK (1st dupACK),
        // triggering ABE ssthresh = 7275 (or 4547 when abe=false) at exact 9094B flight!
        in_ce(&mut b, now + 5, &trailing[0]);
        let ack1 = tx(&mut b, now + 5);
        assert_ne!(ack1.flags() & ECE, 0);
        in_pkt(&mut a, now + 10, &ack1);
        assert_eq!(
            a.congestion.ssthresh(),
            if abe { 7275 } else { 4547 },
            "abe={abe} drop_normal={drop_normal}: earlier CE on 9094B flight"
        );
        now += 20;

        // Drop probe_pkt AND (when drop_normal) trailing[1], deliver trailing[2..8] -> enters recovery!
        let start_idx = if drop_normal { 2 } else { 1 };
        for seg in &trailing[start_idx..] {
            in_pkt(&mut b, now, seg);
            let ack_seg = tx(&mut b, now);
            in_pkt(&mut a, now + 5, &ack_seg);
            now += 10;
        }
        assert!(a.congestion.in_recovery());

        // Drain recovery to completion (retransmitting probe and, when dropped, trailing[1]).
        for _ in 0..24 {
            let mut progressed = false;
            for seg in drain_pkts(&mut a, now) {
                in_pkt(&mut b, now + 2, &seg);
                progressed = true;
            }
            for ack_seg in drain_pkts(&mut b, now + 4) {
                in_pkt(&mut a, now + 6, &ack_seg);
                progressed = true;
            }
            now += 10;
            if !progressed && a.flight() == 0 && a.cold.pmtud.as_ref().unwrap().probe.is_none() {
                break;
            }
        }
        assert_eq!(a.flight(), 0);
        assert_eq!(
            a.congestion.ssthresh(),
            expected_ssthresh,
            "NewReno abe={abe} drop_normal={drop_normal}: ssthresh MUST be {expected_ssthresh}"
        );
    }

    // Subcase B: SACK + RACK + Classic ECN + ABE, 9094B flight, earlier CE -> probe lost first,
    // then normal data lost on a later ACK -> deferred ABE override MUST still commit beta_loss (4547)!
    {
        let (mut a, mut b, mut now) = make_pair(true, true, true, 1004);
        let probe_start = a.snd_nxt;
        a.write(&[0xE2; 1222 + 8 * 984]).unwrap();
        let probe_pkt = tx(&mut a, now);
        assert_eq!((probe_pkt.seq(), probe_pkt.len()), (probe_start.0, 1222));
        let mut trailing = alloc::vec::Vec::new();
        for _ in 0..8 {
            trailing.push(tx(&mut a, now));
        }
        assert_eq!(a.data_flight(), 9094);

        // Earlier CE on trailing[0] -> ABE ssthresh == 7275.
        in_ce(&mut b, now + 5, &trailing[0]);
        let ack1 = tx(&mut b, now + 5);
        in_pkt(&mut a, now + 10, &ack1);
        assert_eq!(a.congestion.ssthresh(), 7275);
        now += 20;

        // Deliver trailing[1..4] (3 SACKed segments above probe) while trailing[4] is dropped
        // and trailing[5..8] have not yet arrived -> probe detected lost FIRST (isolated so far!).
        for seg in &trailing[1..4] {
            in_pkt(&mut b, now, seg);
            let ack_seg = tx(&mut b, now);
            in_pkt(&mut a, now + 5, &ack_seg);
            now += 10;
        }
        if a.sack_recovery.is_none() {
            now = fire_loss(&mut a);
        }
        assert!(a.sack_recovery.is_some());
        assert_eq!(
            a.congestion.pending_probe_response(),
            Some(probe_start),
            "SACK+ABE must defer ABE override while only probe loss is known"
        );

        // Now deliver trailing[5..8] (skipping dropped trailing[4]) -> RACK detects normal data loss!
        for seg in &trailing[5..8] {
            in_pkt(&mut b, now, seg);
            let ack_seg = tx(&mut b, now);
            in_pkt(&mut a, now + 5, &ack_seg);
            now += 10;
        }
        assert_eq!(
            a.congestion.ssthresh(),
            4547,
            "SACK+ABE MUST override ssthresh from 7275 to 4547 once normal data loss is also detected"
        );
    }
}

#[test]
fn pre_rto_already_dsacked_tlp_does_not_falsely_undo_rto_head() {
    // Regression [Astra R7 P1 #4]: 100ms RTT, 4 segments `[0, 4000)`, seg 3 `[2000, 3000)` lost,
    // PTO retransmits `[3000, 4000)` and receives D-SACK `[3000, 4000)` BEFORE RTO fires.
    // When RTO fires and arms `[2000, 3000)` for retransmission, a delayed plain ACK `2000`
    // arriving 1us later MUST NOT trigger spurious D-SACK undo from the pre-RTO TLP history:
    // `[2000, 3000)` MUST be retransmitted immediately (NOT stalled for a 2nd RTO 2s later).
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        sack: true,
        rack: true,
        tlp: true,
        prr: false,
        dsack_undo: true,
        frto: false,
        timestamps: false,
        initial_window: InitialWindow::Iw10,
        rto_min_us: 1_000_000,
        nagle: false,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };
    let (mut a, _) = pair(cfg, 704);
    let b0 = a.snd_una;
    // Establish 100ms RTT sample.
    send_n(&mut a, 100_000, 0x41, 1000, 1);
    ack_a(&mut a, 200_000, s_add(b0, 1000), 65_535);

    let base = a.snd_una;
    // Send 4 segments `[0, 4000)` at 200_000us; ack `[0, 2000)` at 300_000us (seg 3 lost).
    send_n(&mut a, 200_000, 0x42, 4000, 4);
    ack_a(&mut a, 300_000, s_add(base, 2000), 65_535);

    // PTO fires and retransmits tail seg 4 `[3000, 4000)`.
    let pto = fire_pto(&mut a);
    let tlp = tx(&mut a, pto);
    assert_eq!((tlp.seq(), tlp.len()), (s_u(base, 3000), 1000));

    // Peer acknowledges `[3000, 4000)` as duplicate (D-SACK `[3000, 4000)` on ACK 2000) before RTO.
    sack_o(&mut a, pto + 10_000, base, 2000, &[(3000, 4000), (3000, 4000)]);
    assert_eq!(a.cold.loss_events.dsack_undos, 0);

    // RTO fires for lost head `[2000, 3000)`.
    let mut rto_t = fire_rto(&mut a);
    while a.consecutive_timeouts == 0 {
        rto_t = fire_rto(&mut a);
    }
    assert!(a.retx_pending, "RTO must arm immediate retransmission of [2000, 3000)");
    assert!(
        a.cold
            .congestion_undo
            .as_ref()
            .is_some_and(|u| u.from_rto && !u.has_episode_retrans),
        "RTO undo must require an RTO-episode retransmit before D-SACK undo can fire"
    );

    // Delayed plain ACK 2000 arrives 1us after RTO before `[2000, 3000)` is emitted!
    ack_a(&mut a, rto_t + 1, s_add(base, 2000), 65_535);
    assert_eq!(
        a.cold.loss_events.dsack_undos, 0,
        "pre-RTO already-D-SACKed TLP MUST NOT trigger false RTO D-SACK undo on delayed plain ACK"
    );
    assert!(a.retx_pending, "lost head [2000, 3000) must remain armed for immediate RTO repair");

    let retx = tx(&mut a, rto_t + 1);
    assert_eq!(
        (retx.seq(), retx.len()),
        (s_u(base, 2000), 1000),
        "lost head [2000, 3000) MUST be retransmitted immediately at rto_t + 1 (NOT 2s later)"
    );

    // Contrast: once `[2000, 3000)` IS emitted by RTO, advancing `snd_una` to `3000` (while
    // undo_expire = 4000 is still active) followed by genuine D-SACK `[2000, 3000)` on ACK 4000
    // (bypassing RFC 3708 Rule A.1 since `d_left != pre_ack_snd_una`) still undoes!
    ack_a(&mut a, rto_t + 40_000, s_add(base, 3000), 65_535);
    sack_o(&mut a, rto_t + 50_000, base, 4000, &[(2000, 3000)]);
    assert_eq!(
        a.cold.loss_events.dsack_undos, 1,
        "genuine D-SACK covering the RTO head retransmit must still undo cleanly"
    );
}

//= https://www.rfc-editor.org/rfc/rfc5682#section-3.1
//= type=test
//# If there are unacknowledged holes between the received SACK
//# information, those segments are retransmitted similarly to the
//# conventional SACK recovery algorithm [BAFW03].
#[test]
fn frto_undo_immediately_enters_sack_recovery_for_known_lost_hole() {
    // Regression [Astra R7 P1 #5]: F-RTO + SACK (RACK/PRR off), MSS 1000:
    // `[0, 6000)` in flight (+ unsent `[6000, 8000)`), RTO retransmits `[0, 1000)`,
    // 1st ACK = `1000` with SACK `[3000, 6000)` -> F-RTO Step 2 sends 2 new segments,
    // 2nd ACK = `2000` repeating the EXACT SAME SACK `[3000, 6000)` (`sack_evidence == false`).
    // F-RTO undo MUST succeed AND immediately enter SACK recovery to retransmit `[2000, 3000)`
    // right at `ack2_t` (NOT stall >1s waiting for another RTO!).
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        sack: true,
        rack: false,
        tlp: false,
        prr: false,
        dsack_undo: false,
        frto: true,
        timestamps: false,
        initial_window: InitialWindow::Iw10,
        rto_min_us: 1_000_000,
        nagle: false,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };
    let (mut a, _) = pair(cfg, 705);
    let base = a.snd_una;
    send_n(&mut a, 40, 0x51, 6000, 6);
    a.write(&[0x52; 2000]).unwrap();
    assert_eq!(a.snd_nxt, s_add(base, 6000));

    // Fire RTO -> F-RTO Step 1 retransmits `[0, 1000)`.
    let rto_t = fire_rto(&mut a);
    let r0 = tx(&mut a, rto_t);
    assert_eq!((r0.seq(), r0.len()), (base.0, 1000));

    // 1st ACK: ACK 1000 + SACK [3000, 6000) -> F-RTO Step 2 sends 2 new segments `[6000, 8000)`.
    sack_o(&mut a, rto_t + 50, base, 1000, &[(3000, 6000)]);
    let n1 = tx(&mut a, rto_t + 50);
    let n2 = tx(&mut a, rto_t + 50);
    assert_eq!((n1.seq(), n1.len()), (s_u(base, 6000), 1000));
    assert_eq!((n2.seq(), n2.len()), (s_u(base, 7000), 1000));

    // 2nd ACK at rto_t + 60: ACK 2000 repeating the SAME SACK `[3000, 6000)`!
    let ack2_t = rto_t + 60;
    sack_o(&mut a, ack2_t, base, 2000, &[(3000, 6000)]);
    assert_eq!(
        a.cold.loss_events.spurious_rto_undos, 1,
        "F-RTO Step 2 ACK 2000 below recover MUST declare spurious RTO and undo"
    );
    assert!(
        a.sack_recovery.is_some(),
        "already-known SACK loss [2000, 3000) MUST immediately trigger SACK recovery after F-RTO undo"
    );

    let r2 = tx(&mut a, ack2_t);
    assert_eq!(
        (r2.seq(), r2.len()),
        (s_u(base, 2000), 1000),
        "known lost [2000, 3000) MUST be retransmitted immediately at ack2_t (NOT >1s later)"
    );
}

#[test]
fn fast_recovery_escalating_to_rto_preserves_pre_fr_congestion_snapshot() {
    // Regression [Astra R7 P2 #6]: fast recovery (`[0, 1000)` fast-retransmitted) escalating
    // to RTO (`[1000, 2000)` RTO-retransmitted) within the SAME recovery window MUST preserve
    // the original pre-fast-recovery congestion snapshot (`ssthresh == i32::MAX`, slow start).
    // When both D-SACKs arrive after RTO, `ssthresh` MUST restore to `i32::MAX` (NOT halved)
    // and slow start MUST transmit 8000B over the next 4 ACKs!
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        sack: true,
        rack: false,
        tlp: false,
        prr: false,
        dsack_undo: true,
        frto: true,
        timestamps: false,
        initial_window: InitialWindow::Iw10,
        nagle: false,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };
    let (mut a, _) = pair(cfg, 706);
    assert_eq!(a.congestion.ssthresh(), i32::MAX as u32);
    assert!(!a.congestion.in_congestion_avoidance());

    let base = a.snd_una;
    send_n(&mut a, 40, 0x61, 6000, 6);

    // Trigger Fast Recovery via SACK `[1000, 4000)` -> fast retransmit `[0, 1000)`.
    sack_o(&mut a, 60, base, 0, &[(1000, 4000)]);
    assert!(a.sack_recovery.is_some());
    let fr = tx(&mut a, 60);
    assert_eq!((fr.seq(), fr.len()), (base.0, 1000));
    assert!(a.congestion.ssthresh() < i32::MAX as u32, "fast recovery halved ssthresh");

    // Partial ACK advances `snd_una` to `1000` (still inside recovery window `< 6000`),
    // then RTO escalates on `[1000, 2000)` (distinct range from fast retx `[0, 1000)`).
    ack_a(&mut a, 80, s_add(base, 1000), 65_535);
    let rto_t = fire_rto(&mut a);
    let rto_pkt = tx(&mut a, rto_t);
    assert_eq!((rto_pkt.seq(), rto_pkt.len()), (s_u(base, 1000), 1000));
    assert_eq!(
        a.cold.congestion_undo.as_ref().unwrap().prior_ssthresh,
        i32::MAX as u32,
        "FR->RTO escalation within same recovery window MUST inherit original pre-FR ssthresh"
    );

    // Deliver both D-SACKs covering the fast retx `[0, 1000)` and RTO retx `[1000, 2000)`.
    sack_o(&mut a, rto_t + 20, base, 6000, &[(0, 1000)]);
    assert_eq!(a.cold.loss_events.dsack_undos, 0, "must wait for RTO retx D-SACK too");
    sack_o(&mut a, rto_t + 30, base, 6000, &[(1000, 2000)]);
    assert_eq!(a.cold.loss_events.dsack_undos, 1);
    assert_eq!(
        a.congestion.ssthresh(),
        i32::MAX as u32,
        "D-SACK undo after FR->RTO escalation MUST restore original ssthresh == i32::MAX"
    );
    assert!(
        !a.congestion.in_congestion_avoidance(),
        "restoring pre-FR slow-start snapshot MUST remain in slow start (not CA)"
    );

    // Queue fresh data (20_000B so 10_000B initial burst leaves >= 8000B for next 4 ACKs)
    // and verify slow start opens cwnd to transmit 8000B over the next 4 ACKs!
    let mut t = rto_t + 40;
    a.write(&[0x62; 20_000]).unwrap();
    let mut out = [0u8; 2048];
    while a.transmit(t, &mut out).unwrap().is_some() {}
    let mut sent_over_4_acks = 0usize;
    for _ in 0..4 {
        let next_ack = a.snd_una.wrapping_add(1000);
        ack_a(&mut a, t + 10, next_ack, 65_535);
        t += 10;
        while let Some(len) = a.transmit(t, &mut out).unwrap() {
            let seg = wire::parse(ip(a.tuple()), &out[..len]).unwrap();
            sent_over_4_acks += seg.payload.len();
        }
    }
    assert_eq!(
        sent_over_4_acks, 8000,
        "restored slow-start snapshot MUST transmit 8000B (2*MSS per ACK) across next 4 ACKs"
    );
}

#[test]
fn abe_limited_transmit_two_rounds_separated_by_normal_data_exact_count() {
    // Regression [Astra R7 P2 #7]: when normal data separates two rounds of Limited Transmit
    // and Round 1 is partially acknowledged (`1000B` of `2000B` acked), remaining Limited
    // Transmit bytes in flight MUST be `3000` (NOT `4000`), yielding `ssthresh == 2500`
    // (`(8000 - 3000) / 2`, NOT `2000`) for BOTH Reno and NewReno!
    for (alg, seed) in [(RecoveryAlgorithm::Reno, 707u32), (RecoveryAlgorithm::NewReno, 708u32)] {
        let cfg = ConnectionConfig {
            congestion_algorithm: CongestionAlgorithm::Reno,
            recovery_algorithm: alg,
            abe: true,
            ecn: true,
            ecn_initiate: true,
            sack: false,
            rack: false,
            tlp: false,
            prr: false,
            dsack_undo: false,
            frto: false,
            timestamps: false,
            initial_window: InitialWindow::Iw10,
            nagle: false,
            delayed_ack_us: 0,
            ..config(65_536, 1000)
        };
        let (mut a, _) = pair(cfg, seed);
        let base = a.snd_una;
        let w = (a.snd_wnd >> a.peer_scale) as u16;
        let rcv_nxt = a.receive.next();
        // Lock scaled send window before sending so identical subsequent ACKs are true RFC 5681 dupACKs.
        ack_a(&mut a, 35, base, w);

        // Queue exactly 19_000B so after the final 4 normal segments no 3rd LT round can send.
        a.write(&[0x71; 19_000]).unwrap();
        for i in 0..10u32 {
            let seg = tx(&mut a, 40);
            assert_eq!((seg.seq(), seg.len()), (s_u(base, i * 1000), 1000));
        }
        assert_eq!(a.flight(), 10_000);

        // Round 1 Limited Transmit: 2 identical dupACKs at `ACK 0` -> sends `[10_000, 12_000)`.
        ack_a(&mut a, 50, base, w);
        let lt1_a = tx(&mut a, 50);
        assert_eq!((lt1_a.seq(), lt1_a.len()), (s_u(base, 10_000), 1000));
        ack_a(&mut a, 55, base, w);
        let lt1_b = tx(&mut a, 55);
        assert_eq!((lt1_b.seq(), lt1_b.len()), (s_u(base, 11_000), 1000));
        assert_eq!((a.flight(), a.limited_sent), (12_000, 2000));

        // Advancing `ACK 1000 | ECE` -> arms ABE (`abe_ecn_pending`, `ecn_end = 12_000`,
        // `eligible = 12_000 - 2000 = 10_000`, `cwnd = 8000`) while preserving Round 1 LT `[10_000, 12_000)`!
        inject(&mut a, 60, rcv_nxt, s_add(base, 1000), ACK | ECE, w, &[]);
        assert_eq!((a.congestion.cwnd(), a.limited_sent), (8000, 2000));

        // Advancing ACK `5000` (`< ecn_end 12_000`) drops flight to 7000 and sends 1 normal segment
        // `[12_000, 13_000)` separating Round 1 LT `[10_000, 12_000)` from Round 2 LT!
        ack_a(&mut a, 65, s_add(base, 5000), w);
        let norm1 = tx(&mut a, 65);
        assert_eq!((norm1.seq(), norm1.len()), (s_u(base, 12_000), 1000));
        assert_eq!((a.flight(), a.limited_sent), (8000, 2000));

        // Round 2 Limited Transmit: 2 dupACKs at `ACK 5000` -> sends `[13_000, 15_000)`.
        ack_a(&mut a, 70, s_add(base, 5000), w);
        assert_eq!(tx(&mut a, 70).seq(), s_u(base, 13_000));
        ack_a(&mut a, 75, s_add(base, 5000), w);
        assert_eq!(tx(&mut a, 75).seq(), s_u(base, 14_000));
        assert_eq!((a.flight(), a.limited_sent), (10_000, 4000));

        // Partial ACK `11_000` (`< ecn_end 12_000`) acknowledges `[10_000, 11_000)` (half of Round 1 LT)
        // while `[11_000, 12_000)` (1000B) + `[13_000, 15_000)` (2000B) stay in flight -> `limited_sent == 3000`!
        ack_a(&mut a, 80, s_add(base, 11_000), w);
        assert_eq!(
            a.limited_sent, 3000,
            "{alg:?}: partially acking Round 1 LT across separated rounds MUST leave limited_sent == 3000 (NOT 4000)"
        );
        // Send remaining 4 normal segments `[15_000, 19_000)` -> `flight == 8000`, `limited_sent == 3000`.
        for off in [15_000u32, 16_000, 17_000, 18_000] {
            let seg = tx(&mut a, 80);
            assert_eq!((seg.seq(), seg.len()), (s_u(base, off), 1000));
        }
        assert_eq!((a.flight(), a.limited_sent), (8000, 3000));

        // 3 dupACKs at `ACK 11_000` enter Fast Recovery & override ABE to beta_loss on
        // `eligible_flight = 8000 - 3000 = 5000` -> `ssthresh == 2500` (NOT `2000`)!
        for step in 0..3u64 {
            ack_a(&mut a, 90 + step, s_add(base, 11_000), w);
        }
        assert!(a.congestion.in_recovery());
        assert_eq!(
            a.congestion.ssthresh(),
            2500,
            "{alg:?}: ssthresh MUST be (8000 - 3000)/2 == 2500 (NOT 2000)"
        );
    }
}

//= https://www.rfc-editor.org/rfc/rfc3708#section-3
//= type=test
//= reason=Lossless two-peer wire test verifying CongestionUndo retransmission history survives plain hole-filling ACK 1 (recovery exit) until trailing D-SACK ACK 2 arrives, across spurious fast retransmit (<1 RTT, >1 RTT, recovery-time fresh sends, Reno/CUBIC, RACK/non-RACK, wraparound ISS) and spurious RTO.
//# The
//# following steps require an extension of such a 'scoreboard' to
//# incorporate a slightly longer history of retransmissions than called
//# for in [RFC3517].

//= https://www.rfc-editor.org/rfc/rfc3708#section-3
//= type=test
//= reason=Lossless two-peer wire test verifying trailing D-SACK ACK 2 after plain hole-filling ACK 1 executes the full RFC 3708 disambiguation steps for TCP (SCTP duplicate TSN does not apply).
//# The following steps MUST be taken upon the receipt
//# of each DSACK or duplicate TSN notification:

//= https://www.rfc-editor.org/rfc/rfc3708#section-3
//= type=test
//= reason=Lossless two-peer wire test verifying Rule (A.2) marks once-retransmitted segments duplicate upon trailing D-SACK ACK 2 after plain hole-filling ACK 1.
//# (A.2) If the segment was retransmitted exactly one time, mark it
//# as a duplicate.

//= https://www.rfc-editor.org/rfc/rfc3708#section-3
//= type=test
//= reason=Lossless two-peer wire test verifying Rule (B) inspects all retransmitted segments from the just-exited recovery window when trailing D-SACK ACK 2 arrives.
//# (B) Assuming processing is allowed to continue (per the (A) rules),
//# check all retransmitted segments in the previous window of data.

//= https://www.rfc-editor.org/rfc/rfc3708#section-3
//= type=test
//= reason=Lossless two-peer wire test verifying Rule (B.1) concludes spurious recovery and restores congestion control when all retransmitted TCP segments are acknowledged and marked duplicate across ACK 1 -> ACK 2 (SCTP chunks do not apply).
//# (B.1) If all segments or chunks marked as retransmitted have also
//# been marked as acknowledged and duplicated, we conclude
//# that all retransmissions in the previous window of data
//# were spurious and no loss occurred.

//= https://www.rfc-editor.org/rfc/rfc3708#section-3
//= type=test
//= reason=Lossless two-peer wire test verifying per-byte duplicate tracking persists across plain hole-filling ACK 1 so trailing D-SACK ACK 2 (and multi-retransmit ACK 2 -> ACK 3) confirms every duplicate TCP byte (SCTP TSN state does not apply).
//# In addition to keeping the state mentioned in [RFC3517] (for TCP) and
//# [RFC2960] (for SCTP), an implementation of this algorithm must track
//# all sequence numbers or TSNs that have been acknowledged as
//# duplicates.
#[test]
fn dsack_lossless_two_peer_spurious_fast_retransmit_and_rto_undo() {
    // 1. Lossless two-peer Spurious Fast Retransmit:
    //    Reordered original segment arrives first -> receiver emits plain hole-filling ACK 1
    //    (exiting recovery at snd_una == undo_expire with NO SACK/D-SACK) -> retransmitted copy
    //    arrives second -> receiver emits trailing D-SACK ACK 2 -> sender MUST undo CC!
    //    Covers Reno & CUBIC, non-RACK & RACK+PRR, reordering < 1 RTT & > 1 RTT, recovery-time
    //    fresh segment transmission, and 32-bit sequence wraparound.
    for &(alg, rack, prr, extra_fresh, reorder_delay, iss) in &[
        (CongestionAlgorithm::Reno, false, false, false, 10_000u64, 100u32),
        (CongestionAlgorithm::Cubic, true, true, false, 10_000, 200),
        (CongestionAlgorithm::Reno, true, true, true, 120_000, 300),
        (CongestionAlgorithm::Cubic, false, false, false, 120_000, u32::MAX - 2500),
    ] {
        let cfg = ConnectionConfig {
            congestion_algorithm: alg,
            cubic_hystart: false,
            sack: true,
            rack,
            prr,
            prr_pacing: false,
            dsack_undo: true,
            frto: false,
            tlp: false,
            initial_window: InitialWindow::Iw10,
            nagle: false,
            delayed_ack_us: 0,
            ..config(65_536, 1000)
        };
        let (mut a, mut b) = pair(cfg, iss);
        // Warm up 1 RTT (50ms) so SRTT/RACK timing is established.
        a.write(&[0x10; 1000]).unwrap();
        let warm = tx(&mut a, 40);
        in_pkt(&mut b, 50_040, &warm);
        let warm_ack = tx(&mut b, 50_040);
        in_pkt(&mut a, 50_080, &warm_ack);
        b.read(&mut [0; 1000]).unwrap();

        // Queue 4 segments (plus 1 extra unsent segment when testing recovery-time fresh sends).
        a.write(&[0x21; 4000]).unwrap();
        let p0 = tx(&mut a, 60_000);
        let p1 = tx(&mut a, 60_001);
        let p2 = tx(&mut a, 60_002);
        let p3 = tx(&mut a, 60_003);
        let pipe_prev = a.flight().max(a.congestion.ssthresh());

        // Delay p0; deliver p1, p2, p3 in order and deliver all 3 SACK dupACKs back to sender.
        for (idx, seg) in [p1, p2, p3].into_iter().enumerate() {
            let t = 65_000 + idx as u64 * 100;
            in_pkt(&mut b, t, &seg);
            let sack_reply = tx(&mut b, t);
            assert!(sack_reply.o.sack_blocks[0].is_some());
            in_pkt(&mut a, t + 50, &sack_reply);
        }
        // Enter fast recovery (immediately on 3rd SACK dupACK, or via RACK reorder timer).
        let t_rec = if a.sack_recovery.is_some() {
            65_300
        } else {
            let dl = a.next_deadline().expect("RACK reorder timer armed");
            a.timeout(dl).unwrap();
            dl
        };
        assert!(a.sack_recovery.is_some(), "sender must enter fast recovery");
        assert!(a.congestion.ssthresh() < pipe_prev);
        let retx0 = tx(&mut a, t_rec);
        assert_eq!((retx0.seq(), retx0.len()), (p0.seq(), 1000));

        // Optional: transmit a fresh segment DURING recovery (after retx0) and deliver it to `b`
        // before delayed p0 fills the hole, so ACK 1 jumps past original recovery_point!
        let mut t_cur = t_rec + 50;
        if extra_fresh {
            a.write(&[0x22; 1000]).unwrap();
            let mut out = [0u8; 2048];
            if let Some(n) = a.transmit(t_cur, &mut out).unwrap() {
                let fresh = Pkt::from(a.ip, out[..n].to_vec());
                assert_eq!(fresh.len(), 1000);
                in_pkt(&mut b, t_cur + 10, &fresh);
                let ack_fresh = tx(&mut b, t_cur + 10);
                in_pkt(&mut a, t_cur + 20, &ack_fresh);
                t_cur += 30;
            }
        }

        // Lossless delivery of delayed original p0 first -> receiver fills hole and sends plain ACK 1!
        let t_ack1 = t_cur + reorder_delay;
        in_pkt(&mut b, t_ack1, &p0);
        let ack1 = tx(&mut b, t_ack1);
        assert_eq!(ack1.ack(), a.snd_nxt.0);
        assert!(
            ack1.o.sack_blocks.iter().all(Option::is_none),
            "hole-filling ACK 1 must be a plain cumulative ACK with no SACK/D-SACK"
        );

        // Deliver plain ACK 1 (ZERO packets dropped!) -> recovery exits, CongestionUndo MUST survive!
        in_pkt(&mut a, t_ack1 + 50, &ack1);
        assert!(a.sack_recovery.is_none());
        assert_eq!(a.snd_una, a.snd_nxt);
        assert_eq!(a.cold.loss_events.dsack_undos, 0);
        assert!(
            a.cold.congestion_undo.is_some(),
            "alg={alg:?} rack={rack} extra={extra_fresh}: plain hole-filling ACK 1 MUST NOT prematurely drop CongestionUndo"
        );

        // Now deliver retransmitted retx0 -> receiver emits trailing D-SACK ACK 2!
        let t_ack2 = t_ack1 + 100;
        in_pkt(&mut b, t_ack2, &retx0);
        let ack2 = tx(&mut b, t_ack2);
        assert_eq!(ack2.ack(), a.snd_una.0);
        assert_eq!(
            ack2.o.sack_blocks[0],
            Some((p0.seq(), p0.seq().wrapping_add(1000))),
            "retransmitted copy MUST elicit trailing D-SACK ACK 2"
        );

        // Deliver trailing D-SACK ACK 2 -> sender executes Rules A.2 + B + B.1 and undoes CC!
        in_pkt(&mut a, t_ack2 + 50, &ack2);
        assert_eq!(
            a.cold.loss_events.dsack_undos, 1,
            "alg={alg:?} rack={rack} extra={extra_fresh}: lossless ACK 1 -> ACK 2 MUST trigger RFC 3708 D-SACK undo"
        );
        assert_eq!(a.congestion.ssthresh(), pipe_prev);
        assert!(a.cold.congestion_undo.is_none());
        if rack {
            assert!(a.in_order_state());
        }
    }

    // 2. Lossless two-peer Spurious RTO (both `frto=false` and `frto=true` fallback when no
    //    unsent data is available): original segments arrive -> plain ACKs exit RTO recovery at
    //    `snd_una == undo_expire` -> trailing D-SACK(s) for RTO retransmission(s) arrive -> undo!
    for &(alg, frto) in &[
        (CongestionAlgorithm::Reno, false),
        (CongestionAlgorithm::Cubic, true),
    ] {
        let cfg = ConnectionConfig {
            congestion_algorithm: alg,
            cubic_hystart: false,
            sack: true,
            rack: true,
            prr: false,
            dsack_undo: true,
            frto,
            tlp: false,
            initial_window: InitialWindow::Iw10,
            nagle: false,
            delayed_ack_us: 0,
            ..config(65_536, 1000)
        };
        let (mut a, mut b) = pair(cfg, if frto { 701 } else { 700 });
        a.write(&[0x31; 2000]).unwrap();
        let p0 = tx(&mut a, 40);
        let p1 = tx(&mut a, 41);
        let pipe_prev = a.flight().max(a.congestion.ssthresh());

        // Hold both originals in flight until RTO fires and commits RTO head retransmit retx0.
        let rto_t = fire_rto(&mut a);
        assert!(a.congestion.ssthresh() < pipe_prev);
        let retx0 = tx(&mut a, rto_t);
        assert_eq!((retx0.seq(), retx0.len()), (p0.seq(), 1000));

        // Original p0 arrives -> plain partial ACK for base+1000 (advances snd_una past d_left=p0.seq()).
        in_pkt(&mut b, rto_t + 100, &p0);
        let partial_ack = tx(&mut b, rto_t + 100);
        assert_eq!(partial_ack.ack(), p1.seq());
        assert!(partial_ack.o.sack_blocks.iter().all(Option::is_none));
        in_pkt(&mut a, rto_t + 150, &partial_ack);
        // Collect any follow-up RTO slow-start retransmit of p1 if emitted.
        let mut out = [0u8; 2048];
        let retx1 = a
            .transmit(rto_t + 151, &mut out)
            .unwrap()
            .map(|n| Pkt::from(a.ip, out[..n].to_vec()));

        // Original p1 arrives -> plain hole-filling ACK 1 (ack == undo_expire, NO SACK/D-SACK)!
        in_pkt(&mut b, rto_t + 200, &p1);
        let ack1 = tx(&mut b, rto_t + 200);
        assert_eq!(ack1.ack(), a.snd_nxt.0);
        assert!(ack1.o.sack_blocks.iter().all(Option::is_none));
        in_pkt(&mut a, rto_t + 250, &ack1);
        assert!(a.sack_post_rto.is_none());
        assert!(!a.congestion.in_recovery());
        assert_eq!(a.cold.loss_events.dsack_undos, 0);
        assert!(
            a.cold.congestion_undo.is_some(),
            "spurious RTO ({alg:?} frto={frto}): plain ACK 1 MUST NOT drop CongestionUndo before trailing D-SACK"
        );

        // Retransmitted retx0 arrives -> trailing D-SACK ACK 2!
        in_pkt(&mut b, rto_t + 300, &retx0);
        let ack2 = tx(&mut b, rto_t + 300);
        assert_eq!(ack2.o.sack_blocks[0], Some((p0.seq(), p0.seq().wrapping_add(1000))));
        in_pkt(&mut a, rto_t + 350, &ack2);

        if let Some(r1) = retx1 {
            // Two RTO retransmissions: after ACK 2 only retx0 is marked duplicate (Rule B.2 waits).
            assert_eq!(a.cold.loss_events.dsack_undos, 0);
            assert!(a.cold.congestion_undo.is_some());
            in_pkt(&mut b, rto_t + 400, &r1);
            let ack3 = tx(&mut b, rto_t + 400);
            assert_eq!(ack3.o.sack_blocks[0], Some((r1.seq(), r1.seq().wrapping_add(r1.len() as u32))));
            in_pkt(&mut a, rto_t + 450, &ack3);
        }

        assert_eq!(
            a.cold.loss_events.dsack_undos, 1,
            "spurious RTO ({alg:?} frto={frto}): lossless ACK 1 -> trailing D-SACK MUST undo CC"
        );
        assert_eq!(a.congestion.ssthresh(), pipe_prev);
        assert!(a.cold.congestion_undo.is_none());
        assert!(a.in_order_state());
    }
}

#[test]
fn fast_path_regraduation_with_post_recovery_dsack_undo_and_retirement() {
    // Regression: retaining post-recovery `CongestionUndo` at `snd_una == undo_expire`
    // for trailing RFC 3708 D-SACK MUST NOT block immediate fast-path re-graduation,
    // MUST still complete D-SACK undo if a trailing D-SACK triggers fast-to-cold handoff
    // before `snd_una > undo_expire`, and MUST retire `CongestionUndo` into `prior_retrans`
    // on fast-path ACK advance past `undo_expire` across all fast-path ACK sync paths.
    let setup_post_recovery = |iss: u32| {
        let cfg = ConnectionConfig {
            congestion_algorithm: CongestionAlgorithm::Reno,
            cubic_hystart: false,
            ecn: false,
            ecn_initiate: false,
            sack: true,
            rack: true,
            prr: true,
            prr_pacing: false,
            dsack_undo: true,
            frto: false,
            tlp: false,
            timestamps: false,
            initial_window: InitialWindow::Iw10,
            nagle: false,
            delayed_ack_us: 0,
            ..config(65_536, 1000)
        };
        let (mut a, mut b) = pair(cfg, iss);
        a.write(&[0x10; 1000]).unwrap();
        let warm = tx(&mut a, 40);
        in_pkt(&mut b, 50_040, &warm);
        let warm_ack = tx(&mut b, 50_040);
        in_pkt(&mut a, 50_080, &warm_ack);
        b.read(&mut [0; 1000]).unwrap();
        assert!(a.fast_path_eligible_quick(1460), "warm connection must be fast-path eligible");

        a.write(&[0x21; 4000]).unwrap();
        let p0 = tx(&mut a, 60_000);
        let p1 = tx(&mut a, 60_001);
        let p2 = tx(&mut a, 60_002);
        let p3 = tx(&mut a, 60_003);
        let pipe_prev = a.flight().max(a.congestion.ssthresh());

        for (idx, seg) in [p1, p2, p3].into_iter().enumerate() {
            let t = 65_000 + idx as u64 * 100;
            in_pkt(&mut b, t, &seg);
            let sack_reply = tx(&mut b, t);
            in_pkt(&mut a, t + 50, &sack_reply);
        }
        let t_rec = if a.sack_recovery.is_some() {
            65_300
        } else {
            let dl = a.next_deadline().expect("RACK reorder timer armed");
            a.timeout(dl).unwrap();
            dl
        };
        let retx0 = tx(&mut a, t_rec);
        assert_eq!((retx0.seq(), retx0.len()), (p0.seq(), 1000));

        // Hole-filling plain ACK 1 exits recovery at snd_una == undo_expire.
        in_pkt(&mut b, 75_000, &p0);
        let ack1 = tx(&mut b, 75_000);
        in_pkt(&mut a, 75_050, &ack1);
        assert!(a.sack_recovery.is_none());
        assert!(!a.congestion.in_recovery());
        assert!(a.cold.congestion_undo.is_some());
        assert!(
            a.fast_path_eligible_quick(1460),
            "post-recovery CongestionUndo awaiting trailing D-SACK MUST allow immediate fast-path re-graduation"
        );
        (a, b, p0, retx0, pipe_prev)
    };

    // 1. Fast-path handoff with zero new ACKed bytes preserves CongestionUndo -> trailing D-SACK undoes CC.
    {
        let (mut a, mut b, p0, retx0, pipe_prev) = setup_post_recovery(500);
        let enter_rcv = a.receive.next().0;
        let hot = crate::HotFastPathConn {
            snd_una: a.snd_una.0,
            snd_nxt: a.snd_nxt.0,
            rcv_nxt: enter_rcv,
            peer_wnd_wire: (a.snd_wnd >> a.peer_scale) as u16,
            mss: 1000,
            rcv_wnd_wire: 1000,
            ..crate::HotFastPathConn::default()
        };
        assert!(a.fast_path_sync_from_hot(
            &hot, enter_rcv, Some(0), 0, 0, 75_050, false, 75_050, false, None, 75_050, 75_100, 0,
            true, None, 0, 0, None, 0, 0, a.max_snd_wnd, 0, None,
        ));
        assert!(a.cold.congestion_undo.is_some());
        in_pkt(&mut b, 75_150, &retx0);
        let ack2 = tx(&mut b, 75_150);
        assert_eq!(ack2.o.sack_blocks[0], Some((p0.seq(), p0.seq().wrapping_add(1000))));
        in_pkt(&mut a, 75_200, &ack2);
        assert_eq!(a.cold.loss_events.dsack_undos, 1);
        assert_eq!(a.congestion.ssthresh(), pipe_prev);
        assert!(a.cold.congestion_undo.is_none());
    }

    // 2. Fast-path ACK advance past undo_expire retires CongestionUndo into prior_retrans across all 3 sync paths.
    for mode in 0..3u8 {
        let (mut a, _b, p0, _retx0, _pipe_prev) = setup_post_recovery(900 + u32::from(mode) * 100);
        let old_una = a.snd_una;
        let new_una = old_una.wrapping_add(1000);
        let enter_rcv = a.receive.next().0;
        match mode {
            0 => {
                let _ = a.fast_path_on_pipelined_ack(
                    76_000, old_una, new_una, 1000, new_una, a.snd_wnd, None, None, 76_000, false,
                );
            }
            1 => {
                let _ = a.fast_path_flush_single_flight_cc(
                    new_una, 1000, 1000, None, None, None, 76_000,
                );
            }
            _ => {
                let hot = crate::HotFastPathConn {
                    snd_una: new_una.0,
                    snd_nxt: new_una.0,
                    rcv_nxt: enter_rcv,
                    peer_wnd_wire: (a.snd_wnd >> a.peer_scale) as u16,
                    mss: 1000,
                    rcv_wnd_wire: 1000,
                    ..crate::HotFastPathConn::default()
                };
                assert!(a.fast_path_sync_from_hot(
                    &hot, enter_rcv, Some(0), 1000, 1000, 76_000, true, 76_000, false, None,
                    76_000, 76_000, 0, false, None, 0, 0, None, 0, 0, a.max_snd_wnd, 0, None,
                ));
            }
        }
        assert!(
            a.cold.congestion_undo.is_none(),
            "mode={mode}: advancing fast-path ACK past undo_expire MUST retire CongestionUndo"
        );
        assert!(
            a.has_prior_retrans,
            "mode={mode}: retired CongestionUndo MUST archive retransmitted ranges into prior_retrans"
        );
        // Sync to cold if not already synced by mode 2, then feed late D-SACK for old retransmit p0.
        if mode != 2 {
            let hot = crate::HotFastPathConn {
                snd_una: new_una.0,
                snd_nxt: new_una.0,
                rcv_nxt: enter_rcv,
                peer_wnd_wire: (a.snd_wnd >> a.peer_scale) as u16,
                mss: 1000,
                rcv_wnd_wire: 1000,
                ..crate::HotFastPathConn::default()
            };
            assert!(a.fast_path_sync_from_hot(
                &hot, enter_rcv, Some(0), 1000, 0, 76_000, true, 76_000, false, None, 76_000,
                76_000, 0, true, None, 0, 0, None, 0, 0, a.max_snd_wnd, 0, None,
            ));
        }
        let rcv_next = a.receive.next();
        let peer_wnd = (a.snd_wnd >> a.peer_scale) as u16;
        inject_sack(
            &mut a,
            76_100,
            rcv_next,
            new_una,
            ACK,
            peer_wnd,
            &[],
            &[(p0.seq(), p0.seq().wrapping_add(1000))],
        );
        assert_eq!(
            a.cold.loss_events.dsack_undos, 0,
            "mode={mode}: late D-SACK after fast-path advance past undo_expire MUST NOT undo"
        );
        assert!(
            !a.cold.dsack_undo_disabled,
            "mode={mode}: archived prior_retrans MUST prevent false RFC 3708 Rule A.4 disable"
        );
    }
}

//= https://www.rfc-editor.org/rfc/rfc5682#section-3.1
//= type=test
//# 3) The next acknowledgment arrives at the sender.  Either a duplicate
//# ACK or a new cumulative ACK (advancing the window) applies in this
//# step.  Other types of ACKs are ignored without any action.
#[test]
fn frto_sack_step3_ignores_non_applicable_sack_acks() {
    for iss in [100u32, u32::MAX - 3500] {
        let cfg = ConnectionConfig {
            congestion_algorithm: CongestionAlgorithm::Reno,
            frto: true,
            sack: true,
            rack: false,
            prr: false,
            dsack_undo: false,
            initial_window: InitialWindow::Iw10,
            nagle: false,
            delayed_ack_us: 0,
            ..config(65_536, 1000)
        };
        let (mut a, _) = pair(cfg.clone(), iss);
        let base = a.snd_una;
        send_n(&mut a, 40, 0x61, 6000, 6);
        let pipe_prev = a.flight().max(a.congestion.ssthresh());

        let rto_t = fire_rto(&mut a);
        assert_eq!(tx(&mut a, rto_t).seq(), base.0);
        let mut peer_seq = a.receive.next();
        // Step 1: dupACK populates OOO SACK [2000, 3000) before 1st advancing ACK.
        inject_sack(
            &mut a,
            rto_t + 5,
            peer_seq,
            base,
            ACK,
            32_768,
            b"",
            &[(s_u(base, 2000), s_u(base, 3000))],
        );
        assert!(a.cold.frto_active() && !a.cold.frto_in_step2());

        // Step 2b: 1st advancing ACK enters Step 2 and sends 2 new probes [6000..8000).
        a.write(&[0x62; 2000]).unwrap();
        inject_sack(
            &mut a,
            rto_t + 10,
            peer_seq,
            s_add(base, 1000),
            ACK,
            32_768,
            b"",
            &[(s_u(base, 2000), s_u(base, 3000))],
        );
        assert!(a.cold.frto_in_step2());
        assert_eq!(tx(&mut a, rto_t + 10).seq(), s_u(base, 6000));
        assert_eq!(tx(&mut a, rto_t + 10).seq(), s_u(base, 7000));

        // 1) Window update carrying repeated OOO SACK [2000, 3000) MUST be ignored (not abort F-RTO).
        inject_sack(
            &mut a,
            rto_t + 12,
            peer_seq,
            s_add(base, 1000),
            ACK,
            49_152,
            b"",
            &[(s_u(base, 2000), s_u(base, 3000))],
        );
        assert!(a.cold.frto_in_step2(), "iss={iss}: window update with repeated SACK must be ignored");
        assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);
        assert!(!a.retx_pending);
        no_tx(&mut a, rto_t + 12);

        // 2) Bidirectional peer data carrying repeated OOO SACK (RFC 2018 §4) MUST be ignored.
        inject_sack(
            &mut a,
            rto_t + 14,
            peer_seq,
            s_add(base, 1000),
            ACK,
            49_152,
            b"reply",
            &[(s_u(base, 2000), s_u(base, 3000))],
        );
        peer_seq = peer_seq.wrapping_add(5);
        assert!(a.cold.frto_in_step2(), "iss={iss}: bidir data with repeated SACK must be ignored");
        assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);
        assert!(!a.retx_pending);
        let _ = a.transmit(rto_t + 14, &mut [0; 256]).unwrap(); // drain pure ACK for peer data

        // 3) Old reordered ACKs (SEG.ACK < SND.UNA) carrying SACK or D-SACK MUST be ignored.
        inject_sack(
            &mut a,
            rto_t + 16,
            peer_seq,
            base,
            ACK,
            49_152,
            b"",
            &[(s_u(base, 2000), s_u(base, 3000))],
        );
        assert!(a.cold.frto_in_step2(), "iss={iss}: old ACK < SND.UNA with repeated SACK must be ignored");
        assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);

        inject_sack(
            &mut a,
            rto_t + 17,
            peer_seq,
            s_add(base, 500),
            ACK,
            49_152,
            b"",
            &[(s_u(base, 600), s_u(base, 1000))],
        );
        assert!(a.cold.frto_in_step2(), "iss={iss}: old ACK < SND.UNA with SACK <= SND.UNA must be ignored");
        assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);

        // 4) Window update carrying below-ACK D-SACK MUST be ignored.
        inject_sack(
            &mut a,
            rto_t + 18,
            peer_seq,
            s_add(base, 1000),
            ACK,
            57_344,
            b"",
            &[(base.0, s_u(base, 1000))],
        );
        assert!(a.cold.frto_in_step2(), "iss={iss}: window update with D-SACK must be ignored");
        assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);

        // 5) Genuine Step 3b dupACK carrying NEW SACK [3000, 4000) below RecoveryPoint confirms SPUR_TO!
        inject_sack(
            &mut a,
            rto_t + 20,
            peer_seq,
            s_add(base, 1000),
            ACK,
            57_344,
            b"",
            &[(s_u(base, 3000), s_u(base, 4000)), (s_u(base, 2000), s_u(base, 3000))],
        );
        assert_eq!(a.cold.loss_events.spurious_rto_undos, 1);
        assert_eq!(a.congestion.ssthresh(), pipe_prev);
        assert!(!a.cold.frto_active());
        assert!(a.sack_post_rto.is_none());

        // 6) Bidirectional peer data piggybacking valid SACK above RecoveryPoint (Step-2 probe)
        //    IS applicable SACK feedback and takes Step 3a fallback.
        let (mut b, _) = pair(cfg.clone(), iss.wrapping_add(17));
        let b_base = b.snd_una;
        send_n(&mut b, 40, 0x63, 6000, 6);
        let b_rto = fire_rto(&mut b);
        assert_eq!(tx(&mut b, b_rto).seq(), b_base.0);
        b.write(&[0x64; 2000]).unwrap();
        let b_peer_seq = b.receive.next();
        inject_sack(&mut b, b_rto + 10, b_peer_seq, s_add(b_base, 1000), ACK, 32_768, b"", &[]);
        assert_eq!(tx(&mut b, b_rto + 10).seq(), s_u(b_base, 6000));
        assert_eq!(tx(&mut b, b_rto + 10).seq(), s_u(b_base, 7000));
        inject_sack(
            &mut b,
            b_rto + 20,
            b_peer_seq,
            s_add(b_base, 1000),
            ACK,
            32_768,
            b"probe-ack",
            &[(s_u(b_base, 6000), s_u(b_base, 7000))],
        );
        assert_eq!(b.cold.loss_events.spurious_rto_undos, 0);
        assert!(!b.cold.frto_active());
        assert!(b.congestion.cwnd() <= 3000);
        assert!(b.sack_post_rto.is_some());
    }
}

//= https://www.rfc-editor.org/rfc/rfc5682#section-3.1
//= type=test
//# If the sender applies the SACK-enhanced
//# F-RTO algorithm, it MUST follow the steps below.

//= https://www.rfc-editor.org/rfc/rfc5682#section-3.1
//= type=test
//# a) If the Cumulative Acknowledgment field or the SACK information
//# covers more than "RecoveryPoint", set the congestion window to
//# no more than 3 * MSS and proceed with the conventional RTO
//# recovery, retransmitting unacknowledged segments.  Take this
//# branch also when the acknowledgment is a duplicate ACK and it
//# does not acknowledge any new, previously unacknowledged data
//# below "RecoveryPoint" in the SACK information.  Leave
//# SpuriousRecovery set to FALSE.

//= https://www.rfc-editor.org/rfc/rfc5682#section-3.1
//= type=test
//# b) If the Cumulative Acknowledgment field or a SACK information in
//# the ACK does not cover more than "RecoveryPoint" AND it
//# acknowledges data that was not acknowledged earlier (either
//# with cumulative acknowledgment or using SACK information),
//# declare the timeout spurious and set SpuriousRecovery to
//# SPUR_TO.
#[test]
fn frto_sack_step3_rejects_forged_straddling_sack_and_handles_cumack_above_recover() {
    for iss in [100u32, u32::MAX - 3500] {
        let setup_step2 = |seed_off: u32| {
            let cfg = ConnectionConfig {
                congestion_algorithm: CongestionAlgorithm::Reno,
                frto: true,
                sack: true,
                rack: true,
                prr: false,
                dsack_undo: false,
                initial_window: InitialWindow::Iw10,
                nagle: false,
                delayed_ack_us: 0,
                ..config(65_536, 1000)
            };
            let (mut a, _) = pair(cfg, iss.wrapping_add(seed_off));
            let base = a.snd_una;
            send_n(&mut a, 40, 0x71, 6000, 6);
            let pipe_prev = a.flight().max(a.congestion.ssthresh());
            let rto_t = fire_rto(&mut a);
            assert_eq!(tx(&mut a, rto_t).seq(), base.0);
            a.write(&[0x72; 2000]).unwrap();
            let peer_seq = a.receive.next();
            inject_sack(&mut a, rto_t + 10, peer_seq, s_add(base, 1000), ACK, 32_768, b"", &[]);
            assert!(a.cold.frto_in_step2());
            assert_eq!(tx(&mut a, rto_t + 10).seq(), s_u(base, 6000));
            assert_eq!(tx(&mut a, rto_t + 10).seq(), s_u(base, 7000));
            (a, base, peer_seq, rto_t, pipe_prev)
        };

        // Subcase A: forged future SACK block right > data_high ([3000, 9000) when data_high=8000)
        // on a dupACK MUST NOT trigger SPUR_TO -> takes Step 3a fallback with cwnd <= 3*MSS.
        {
            let (mut a, base, peer_seq, rto_t, pipe_prev) = setup_step2(0);
            inject_sack(
                &mut a,
                rto_t + 20,
                peer_seq,
                s_add(base, 1000),
                ACK,
                32_768,
                b"",
                &[(s_u(base, 3000), s_u(base, 9000))],
            );
            assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);
            assert!(!a.cold.frto_active());
            assert!(a.scoreboard.is_empty());
            assert!(a.congestion.cwnd() <= 3000);
            assert!(a.congestion.ssthresh() < pipe_prev);
            assert!(a.sack_post_rto.is_some());
            assert_eq!(tx(&mut a, rto_t + 20).seq(), s_u(base, 1000));
        }

        // Subcase B: malformed straddling SACK block left < packet_ack < right <= recover
        // ([500, 3000) when packet_ack=1000) on a dupACK MUST NOT trigger SPUR_TO -> Step 3a fallback.
        {
            let (mut a, base, peer_seq, rto_t, pipe_prev) = setup_step2(10);
            inject_sack(
                &mut a,
                rto_t + 20,
                peer_seq,
                s_add(base, 1000),
                ACK,
                32_768,
                b"",
                &[(s_u(base, 500), s_u(base, 3000))],
            );
            assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);
            assert!(!a.cold.frto_active());
            assert!(a.scoreboard.is_empty());
            assert!(a.congestion.cwnd() <= 3000);
            assert!(a.congestion.ssthresh() < pipe_prev);
            assert!(a.sack_post_rto.is_some());
            assert_eq!(tx(&mut a, rto_t + 20).seq(), s_u(base, 1000));
        }

        // Subcase C: forged container in blocks[1] ([2000, 9000) > data_high) MUST NOT suppress
        // valid blocks[0] ([3000, 4000)) as D-SACK (consistent with Scoreboard::update_with_packet_ack).
        {
            let (mut a, base, peer_seq, rto_t, pipe_prev) = setup_step2(20);
            inject_sack(
                &mut a,
                rto_t + 20,
                peer_seq,
                s_add(base, 1000),
                ACK,
                32_768,
                b"",
                &[(s_u(base, 3000), s_u(base, 4000)), (s_u(base, 2000), s_u(base, 9000))],
            );
            assert_eq!(a.cold.loss_events.spurious_rto_undos, 1);
            assert_eq!(a.congestion.ssthresh(), pipe_prev);
            assert!(!a.cold.frto_active());
        }

        // Subcase D: Cumulative SEG.ACK > RecoveryPoint (ack = base+7000 > recover = base+6000)
        // MUST take Step 3a fallback: cwnd <= 3*MSS, SpuriousRecovery == FALSE, no CC undo.
        {
            let (mut a, base, peer_seq, rto_t, pipe_prev) = setup_step2(30);
            inject_sack(&mut a, rto_t + 20, peer_seq, s_add(base, 7000), ACK, 32_768, b"", &[]);
            assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);
            assert!(!a.cold.frto_active());
            assert!(a.congestion.cwnd() <= 3000, "Step 3a cumulative ACK > RecoveryPoint must cap cwnd <= 3*MSS");
            assert!(a.congestion.ssthresh() < pipe_prev);
        }

        // Subcase E: Genuine SACK F-RTO Step 3b SPUR_TO via valid new SACK below RecoveryPoint.
        {
            let (mut a, base, peer_seq, rto_t, pipe_prev) = setup_step2(40);
            inject_sack(
                &mut a,
                rto_t + 20,
                peer_seq,
                s_add(base, 1000),
                ACK,
                32_768,
                b"",
                &[(s_u(base, 3000), s_u(base, 4000))],
            );
            assert_eq!(a.cold.loss_events.spurious_rto_undos, 1);
            assert_eq!(a.congestion.ssthresh(), pipe_prev);
            assert_eq!(a.congestion.cwnd(), a.data_flight() + 1000);
            assert!(!a.cold.frto_active());
            assert!(a.sack_post_rto.is_none());
            assert_eq!(a.rack.lowest_lost(1000), None);
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc5682#section-2.1
//= type=test
//# a) If the acknowledgment is a duplicate ACK, OR the Acknowledgment
//# field covers "recover" but not more than "recover", OR the
//# acknowledgment does not acknowledge all of the data that was
//# retransmitted in step 1, revert to the conventional RTO
//# recovery and continue by retransmitting unacknowledged data in
//# slow start.  Do not enter step 3 of this algorithm.  The
//# SpuriousRecovery variable remains as FALSE.
#[test]
fn frto_basic_step2a_all_three_disjuncts_fallback_and_slow_start_retx() {
    let base_cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        frto: true,
        sack: false,
        nagle: false,
        initial_window: InitialWindow::Iw10,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };

    // Disjunct 1: dupACK in Step 2a -> reverts to conventional RTO slow start and retransmits
    // unacknowledged data on subsequent advancing ACK (NOT Step 2 probes).
    {
        let (mut a, _) = pair(base_cfg.clone(), 100);
        let w_cur = 32_767u16;
        ack_una(&mut a, 35, w_cur);
        let base = a.snd_una;
        send_n(&mut a, 40, 0x81, 4000, 4);
        let rto_t = fire_rto(&mut a);
        assert_eq!(tx(&mut a, rto_t).seq(), base.0);
        a.write(&[0x82; 2000]).unwrap();
        ack_a(&mut a, rto_t + 10, base, w_cur);
        assert!(!a.cold.frto_active());
        assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);
        no_tx(&mut a, rto_t + 10);
        // Advancing ACK for seg 1 triggers conventional slow-start retransmission of base+1000.
        ack_a(&mut a, rto_t + 20, s_add(base, 1000), w_cur);
        assert_eq!(tx(&mut a, rto_t + 20).seq(), s_u(base, 1000));
        assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);
    }

    // Disjunct 2: ack == recover with unsent data queued -> skips Step 3, leaves SpuriousRecovery FALSE.
    {
        let (mut a, _) = pair(base_cfg.clone(), 200);
        let base = a.snd_una;
        send_n(&mut a, 40, 0x83, 4000, 4);
        let pipe_prev = a.flight().max(a.congestion.ssthresh());
        let rto_t = fire_rto(&mut a);
        assert_eq!(tx(&mut a, rto_t).seq(), base.0);
        a.write(&[0x84; 3000]).unwrap();
        assert_eq!(a.snd_nxt, s_add(base, 4000));
        // 1st advancing ACK covers recover (base+4000) while 3000B unsent are queued.
        ack_a(&mut a, rto_t + 10, s_add(base, 4000), 65_535);
        assert!(!a.cold.frto_active(), "ack == recover MUST NOT enter Step 3");
        assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);
        assert!(a.congestion.ssthresh() < pipe_prev);
        // Send fresh data under conventional slow start; next ACK MUST NOT trigger F-RTO undo.
        let p = tx(&mut a, rto_t + 10);
        assert_eq!(p.seq(), s_u(base, 4000));
        ack_a(&mut a, rto_t + 20, s_add(base, 5000), 65_535);
        assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);
        assert!(a.congestion.ssthresh() < pipe_prev);
    }

    // Disjunct 3: partial ACK (< Step-1 retrans_end) -> aborts F-RTO and resumes slow-start retx.
    {
        let (mut a, _) = pair(base_cfg, 300);
        let base = a.snd_una;
        send_n(&mut a, 40, 0x85, 4000, 4);
        let pipe_prev = a.flight().max(a.congestion.ssthresh());
        let rto_t = fire_rto(&mut a);
        assert_eq!(tx(&mut a, rto_t).seq(), base.0);
        a.write(&[0x86; 2000]).unwrap();
        // Partial ACK only acknowledges 500B of the 1000B Step-1 retransmit.
        ack_a(&mut a, rto_t + 10, s_add(base, 500), 65_535);
        assert!(!a.cold.frto_active());
        assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);
        // Conventional RTO slow start advances to the next unacknowledged pre-RTO segment
        // (base+1000), NOT new unsent data (base+4000).
        let retx = tx(&mut a, rto_t + 10);
        assert_eq!(retx.seq(), s_u(base, 1000), "must retransmit unacked pre-RTO data in slow start, not new data");
        // Subsequent advancing ACK continues slow-start retx without spurious-RTO undo.
        ack_a(&mut a, rto_t + 20, s_add(base, 1500), 65_535);
        assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);
        assert!(a.congestion.ssthresh() < pipe_prev);
        assert_eq!(tx(&mut a, rto_t + 20).seq(), s_u(base, 2000));
    }
}

//= https://www.rfc-editor.org/rfc/rfc5682#section-2.1
//= type=test
//# If the TCP sender does not have enough unsent data,
//# it can send only one segment.
#[test]
fn frto_basic_step2b_single_unsent_segment_sends_one_probe_and_detects_spurious() {
    for (unsent_len, nagle) in [(1000usize, false), (400usize, true)] {
        let cfg = ConnectionConfig {
            congestion_algorithm: CongestionAlgorithm::Reno,
            frto: true,
            sack: false,
            nagle,
            initial_window: InitialWindow::Iw10,
            delayed_ack_us: 0,
            ..config(65_536, 1000)
        };
        let (mut a, _) = pair(cfg, 100 + unsent_len as u32);
        let base = a.snd_una;
        send_n(&mut a, 40, 0x91, 4000, 4);
        let pipe_prev = a.flight().max(a.congestion.ssthresh());

        let rto_t = fire_rto(&mut a);
        assert_eq!(tx(&mut a, rto_t).seq(), base.0);

        // Queue only a single segment (0 < unsent <= SMSS) of unsent data.
        a.write(&vec![0x92; unsent_len]).unwrap();
        ack_a(&mut a, rto_t + 10, s_add(base, 1000), 65_535);
        assert!(a.cold.frto_in_step2());

        let probe = tx(&mut a, rto_t + 10);
        assert_eq!((probe.seq(), probe.len()), (s_u(base, 4000), unsent_len));
        // Only one new segment exists -> no second transmission, yet Step 3 remains active.
        no_tx(&mut a, rto_t + 10);
        assert!(a.cold.frto_in_step2());

        // 2nd advancing ACK confirms Spurious RTO and undoes CC!
        ack_a(&mut a, rto_t + 20, s_add(base, 2000), 65_535);
        assert_eq!(a.cold.loss_events.spurious_rto_undos, 1);
        assert_eq!(a.congestion.ssthresh(), pipe_prev);
        assert!(!a.cold.frto_active());
        assert!(a.sack_post_rto.is_none());
    }
}

//= https://www.rfc-editor.org/rfc/rfc5682#section-2.1
//= type=test
//# If the TCP sender does not have any new data to send, or the
//# advertised window prohibits new transmissions, the recommended
//# action is to skip step 3 of this algorithm and continue with
//# slow-start retransmissions, following the conventional RTO
//# recovery algorithm.
#[test]
fn frto_basic_step2b_rwnd_or_no_data_fallback_resumes_slow_start_retx() {
    let base_cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Reno,
        frto: true,
        sack: false,
        nagle: false,
        initial_window: InitialWindow::Iw10,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };

    // Subcase A: advertised rwnd <= flight() with unsent data queued -> skips Step 3 and
    // resumes conventional RTO slow-start retransmissions.
    {
        let (mut a, _) = pair(base_cfg.clone(), 100);
        let base = a.snd_una;
        send_n(&mut a, 40, 0xA1, 4000, 4);
        let rto_t = fire_rto(&mut a);
        assert_eq!(tx(&mut a, rto_t).seq(), base.0);
        a.write(&[0xA2; 2000]).unwrap();
        // After ACKing base+1000, flight is 3000; rwnd=3000 prohibits sending new data.
        let w3000 = (3000u32 >> a.peer_scale) as u16;
        ack_a(&mut a, rto_t + 10, s_add(base, 1000), w3000);
        assert!(!a.cold.frto_active(), "rwnd <= flight must skip Step 3");
        assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);
        assert!(a.sack_post_rto.is_some());
        let retx = tx(&mut a, rto_t + 10);
        assert_eq!(retx.seq(), s_u(base, 1000), "must resume slow-start retransmission");
        // Subsequent advancing ACK must not undo CC and continues slow-start retransmission.
        ack_a(&mut a, rto_t + 20, s_add(base, 2000), w3000);
        assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);
        assert_eq!(tx(&mut a, rto_t + 20).seq(), s_u(base, 2000));
    }

    // Subcase B: no unsent data queued -> skips Step 3 and resumes conventional RTO slow-start retx.
    {
        let (mut a, _) = pair(base_cfg, 200);
        let base = a.snd_una;
        send_n(&mut a, 40, 0xA3, 4000, 4);
        let rto_t = fire_rto(&mut a);
        assert_eq!(tx(&mut a, rto_t).seq(), base.0);
        ack_a(&mut a, rto_t + 10, s_add(base, 1000), 65_535);
        assert!(!a.cold.frto_active());
        assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);
        assert!(a.sack_post_rto.is_some());
        assert_eq!(tx(&mut a, rto_t + 10).seq(), s_u(base, 1000));
        assert_eq!(tx(&mut a, rto_t + 10).seq(), s_u(base, 2000));
    }
}

//= https://www.rfc-editor.org/rfc/rfc5682#section-3.1
//= type=test
//# a) If the Cumulative Acknowledgment field covers "RecoveryPoint"
//# but not more than "RecoveryPoint", revert to the conventional
//# RTO recovery and set the congestion window to no more than 2 *
//# MSS, like a regular TCP would do.  Do not enter step 3 of this
//# algorithm.
#[test]
fn frto_sack_step2a_ack_covers_recovery_point_caps_cwnd_and_skips_step3() {
    for rack in [false, true] {
        let cfg = ConnectionConfig {
            congestion_algorithm: CongestionAlgorithm::Reno,
            frto: true,
            sack: true,
            rack,
            prr: false,
            dsack_undo: false,
            initial_window: InitialWindow::Iw10,
            nagle: false,
            delayed_ack_us: 0,
            ..config(65_536, 1000)
        };
        let (mut a, _) = pair(cfg, 100 + u32::from(rack) * 50);
        let base = a.snd_una;
        send_n(&mut a, 40, 0xB1, 6000, 6);
        let pipe_prev = a.flight().max(a.congestion.ssthresh());

        let rto_t = fire_rto(&mut a);
        assert_eq!(tx(&mut a, rto_t).seq(), base.0);
        a.write(&[0xB2; 3000]).unwrap();
        assert_eq!(a.snd_nxt, s_add(base, 6000));

        // 1st advancing ACK covers RecoveryPoint (base+6000) exactly while unsent data is queued.
        ack_a(&mut a, rto_t + 10, s_add(base, 6000), 65_535);
        assert!(!a.cold.frto_active(), "rack={rack}: SACK Step 2a ack == RecoveryPoint must skip Step 3");
        assert!(
            a.congestion.cwnd() <= 2000,
            "rack={rack}: SACK Step 2a must cap cwnd <= 2*MSS (got {})",
            a.congestion.cwnd()
        );
        assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);
        assert!(a.congestion.ssthresh() < pipe_prev);

        // Transmitting fresh data and receiving its ACK must NOT trigger Step 3 spurious-RTO undo.
        let p = tx(&mut a, rto_t + 10);
        assert_eq!(p.seq(), s_u(base, 6000));
        ack_a(&mut a, rto_t + 20, s_add(base, 7000), 65_535);
        assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);
        assert!(a.congestion.ssthresh() < pipe_prev);
    }
}

//= https://www.rfc-editor.org/rfc/rfc5682#section-3.1
//= type=test
//# If the
//# TCP sender is not able to transmit any previously unsent data
//# -- either due to receiver window limitation or because it does
//# not have any new data to send -- the recommended action is to
//# refrain from entering step 3 of this algorithm.  Rather,
//# continue with slow-start retransmissions following the
//# conventional RTO recovery algorithm.
#[test]
fn frto_sack_step2b_rwnd_or_no_data_fallback_resumes_slow_start_retx() {
    for rack in [false, true] {
        let cfg = ConnectionConfig {
            congestion_algorithm: CongestionAlgorithm::Reno,
            frto: true,
            sack: true,
            rack,
            prr: false,
            dsack_undo: false,
            initial_window: InitialWindow::Iw10,
            nagle: false,
            delayed_ack_us: 0,
            ..config(65_536, 1000)
        };

        // Subcase A: rwnd <= flight() with unsent data queued -> refrains from Step 3 and
        // continues conventional RTO slow-start retransmissions.
        {
            let (mut a, _) = pair(cfg.clone(), 100 + u32::from(rack) * 20);
            let base = a.snd_una;
            send_n(&mut a, 40, 0xC1, 6000, 6);
            let rto_t = fire_rto(&mut a);
            assert_eq!(tx(&mut a, rto_t).seq(), base.0);
            a.write(&[0xC2; 2000]).unwrap();
            // After ACKing base+1000, flight is 5000; rwnd=5000 prohibits sending any unsent data.
            let w5000 = (5000u32 >> a.peer_scale) as u16;
            ack_a(&mut a, rto_t + 10, s_add(base, 1000), w5000);
            assert!(!a.cold.frto_active(), "rack={rack}: SACK Step 2b rwnd <= flight must skip Step 3");
            assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);
            assert!(a.sack_post_rto.is_some());
            let retx = tx(&mut a, rto_t + 10);
            assert_eq!(retx.seq(), s_u(base, 1000), "must resume slow-start retx, not new probe");
            ack_a(&mut a, rto_t + 20, s_add(base, 2000), w5000);
            assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);
            assert_eq!(tx(&mut a, rto_t + 20).seq(), s_u(base, 2000));
        }

        // Subcase B: no unsent data queued -> refrains from Step 3 and resumes slow-start retx.
        {
            let (mut a, _) = pair(cfg, 200 + u32::from(rack) * 20);
            let base = a.snd_una;
            send_n(&mut a, 40, 0xC3, 6000, 6);
            let rto_t = fire_rto(&mut a);
            assert_eq!(tx(&mut a, rto_t).seq(), base.0);
            ack_a(&mut a, rto_t + 10, s_add(base, 1000), 65_535);
            assert!(!a.cold.frto_active());
            assert_eq!(a.cold.loss_events.spurious_rto_undos, 0);
            assert!(a.sack_post_rto.is_some());
            assert_eq!(tx(&mut a, rto_t + 10).seq(), s_u(base, 1000));
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc9438#section-4.9.2
//= type=test
//= reason=Enters ACK-detected fast retransmit (both SACK and 3-dupACK) from CUBIC CA with non-zero cwnd, ssthresh, cwnd_prior, W_max, K, elapsed/t_epoch, and W_est, asserting all 7 variables are saved pre-reduction and restored on D-SACK undo when cwnd < cwnd_prior.
//# When packet loss is detected via acknowledgments, a CUBIC
//# implementation MAY save the current value of the following variables
//# before the congestion window is reduced.

//= https://www.rfc-editor.org/rfc/rfc9438#section-4.9.2
//= type=test
//= reason=Asserts CongestionUndo captures exact pre-reduction cwnd, ssthresh, cwnd_prior, W_max, K, t_epoch (elapsed/epoch), and W_est on CUBIC CA fast retransmit and restores them on D-SACK undo.
//# undo_cwnd =      cwnd
//# undo_cwnd      = cwnd
//# prior       prior
//# undo_ssthresh =  ssthresh
//# undo_W    =      W
//# max         max
//# undo_K =         K
//# undo_t      =    t
//# epoch       epoch
//# undo_W    =      W
//# est         est
#[test]
fn cubic_ca_fast_retransmit_saves_all_seven_undo_vars_and_restores_on_dsack() {
    for sack in [true, false] {
        for iss in [100u32, u32::MAX - 25_000] {
            let cfg = ConnectionConfig {
                congestion_algorithm: CongestionAlgorithm::Cubic,
                cubic_hystart: false,
                cubic_fast_convergence: false,
                ecn: true,
                sack,
                rack: sack,
                prr: true,
                prr_pacing: false,
                dsack_undo: true,
                frto: false,
                timestamps: false,
                tlp: false,
                initial_window: InitialWindow::Iw10,
                nagle: false,
                delayed_ack_us: 0,
                ..config(262_144, 1000)
            };
            let (mut a, _) = pair(cfg, iss);

            // Step 1: Enter CUBIC CA via full IW10 flight + ECN (cwnd=ssthresh=7000, W_max=cwnd_prior=10_000).
            let base0 = a.snd_una;
            send_n(&mut a, 40, 0x11, 10_000, 10);
            ack_f(&mut a, 100_040, s_add(base0, 10_000), ACK | ECE, 65_535);
            assert_eq!((a.congestion.cwnd(), a.congestion.ssthresh()), (7000, 7000));
            assert!(a.congestion.in_congestion_avoidance() && a.prr.is_none());

            // Step 2: Round 1 starts the CA epoch (epoch=true, K>0, W_est>7000<<32) and clears ecn_end.
            let b1 = a.snd_una;
            send_n(&mut a, 200_000, 0x22, 7000, 7);
            ack_a(&mut a, 300_000, s_add(b1, 1000), 65_535);
            ack_a(&mut a, 310_000, s_add(b1, 7000), 65_535);
            assert_eq!(a.flight(), 0);

            // Step 3: Round 2 writes exact cwnd bytes so active CA clock advances (elapsed > 0) with empty queue afterward.
            let b2 = a.snd_una;
            let w2 = a.congestion.cwnd() as usize;
            a.write(&vec![0x33; w2]).unwrap();
            let sent_r2 = drain_pkts(&mut a, 400_000);
            assert!(!sent_r2.is_empty() && a.flight() == w2 as u32);
            ack_a(&mut a, 500_000, s_add(b2, 1000), 65_535);
            let nxt_r2 = a.snd_nxt;
            ack_a(&mut a, 510_000, nxt_r2, 65_535);
            assert_eq!(a.flight(), 0);

            // Step 4: Send 6 segments and record all 7 pre-reduction CUBIC/CC variables (all strictly non-zero).
            let base = a.snd_una;
            send_n(&mut a, 600_000, 0x44, 6000, 6);
            assert_eq!(a.flight(), 6000);
            let pre_cwnd = a.congestion.cwnd();
            let pre_ssthresh = a.congestion.ssthresh();
            let pre_cubic = a.congestion.cubic_test_fields().expect("CUBIC active");
            let (pre_cwnd_prior, pre_w_max, pre_k, pre_elapsed, pre_w_est, pre_epoch) = pre_cubic;
            assert!(pre_cwnd > 7000 && pre_cwnd < 10_000);
            assert_eq!(pre_ssthresh, 7000);
            assert_eq!((pre_cwnd_prior, pre_w_max), (10_000, 10_000));
            assert!(pre_k > 0 && pre_elapsed >= 100_000 && pre_w_est > (7000u64 << 32) && pre_epoch);

            // Step 5: Trigger ACK-detected fast retransmit (SACK or 3-dupACK) and assert all 7 saved variables.
            if sack {
                sack_o(&mut a, 620_000, base, 0, &[(1000, 4000)]);
                assert!(a.sack_recovery.is_some());
            } else {
                for step in 0..3u64 {
                    ack_a(&mut a, 620_000 + step, base, 65_535);
                }
                assert!(a.congestion.in_fast_recovery());
            }
            assert!(a.congestion.ssthresh() < pre_ssthresh);
            assert_ne!(a.congestion.cubic_test_fields().unwrap(), pre_cubic);
            let undo = a.cold.congestion_undo.as_ref().expect("fast retransmit must save undo snapshot");
            assert_eq!(undo.prior_cwnd, pre_cwnd);
            assert_eq!(undo.prior_ssthresh, pre_ssthresh);
            assert_eq!(
                undo.cubic.as_ref().expect("saved CUBIC state").test_undo_fields(),
                pre_cubic
            );

            // Step 6: For SACK, confirm spurious fast retransmit via D-SACK (while cwnd < cwnd_prior) and verify restore.
            if sack {
                let retx = tx(&mut a, 620_000);
                assert_eq!((retx.seq(), retx.len()), (base.0, 1000));
                sack_o(&mut a, 640_000, base, 6000, &[(0, 1000)]);
                assert_eq!(a.cold.loss_events.dsack_undos, 1);
                assert!(!a.congestion.in_recovery());
                assert_eq!(a.congestion.ssthresh(), pre_ssthresh);
                let restored = a.congestion.cubic_test_fields().unwrap();
                assert_eq!(
                    (restored.0, restored.1, restored.2, restored.3, restored.5),
                    (pre_cwnd_prior, pre_w_max, pre_k, pre_elapsed, true)
                );
                let expected_w_est = pre_w_est.min(u64::from(a.congestion.cwnd()) << 32);
                assert_eq!(restored.4, expected_w_est);
            }
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc9438#section-4.9.2
//= type=test
//= reason=Wire test extends undo_expire during SACK recovery, exits recovery, grows CUBIC CA cwnd above undo.prior_cwnd (cwnd_prior) with smaller in-flight data, then delivers late D-SACK confirming cwnd, ssthresh, and live CUBIC variables are preserved (plus exact-equality and RTO control checks).
//# In rare cases, when the detection happens long after a spurious fast
//# retransmit event and the current _cwnd_ is already higher than
//# _cwnd_prior_, CUBIC SHOULD continue to use the current and the most
//# recent values of these variables.
#[test]
fn cubic_late_dsack_undo_preserves_higher_cwnd_and_cubic_state() {
    for iss in [100u32, u32::MAX - 12_000] {
        let cfg = ConnectionConfig {
            congestion_algorithm: CongestionAlgorithm::Cubic,
            cubic_hystart: false,
            cubic_fast_convergence: false,
            ecn: false,
            sack: true,
            rack: true,
            prr: true,
            prr_pacing: false,
            dsack_undo: true,
            frto: false,
            timestamps: false,
            tlp: false,
            initial_window: InitialWindow::Iw10,
            nagle: false,
            delayed_ack_us: 0,
            ..config(262_144, 1000)
        };
        let (mut a, _) = pair(cfg, iss);

        // Prime SRTT = 100ms with an app-limited segment (keeps cwnd = 10_000).
        send_n(&mut a, 40, 0x10, 1000, 1);
        let nxt0 = a.snd_nxt;
        ack_a(&mut a, 100_040, nxt0, 65_535);
        assert_eq!(a.congestion.cwnd(), 10_000);

        // Send IW10 flight [base, base+10_000) with 16_000 additional queued bytes.
        let base = a.snd_una;
        a.write(&[0x55; 26_000]).unwrap();
        let sent0 = drain_pkts(&mut a, 200_000);
        assert_eq!((sent0.len(), a.flight()), (10, 10_000));

        // Enter SACK fast recovery on hole [0..1000) with 3 SACKed segments above it.
        sack_o(&mut a, 300_000, base, 0, &[(1000, 4000)]);
        assert!(a.sack_recovery.is_some() && a.congestion.in_recovery());
        assert_eq!(a.congestion.ssthresh(), 7000);
        assert_eq!(a.cold.congestion_undo.as_ref().unwrap().prior_cwnd, 10_000);
        let retx = tx(&mut a, 300_000);
        assert_eq!((retx.seq(), retx.len()), (base.0, 1000));

        // SACK [1000..10_000) during recovery so PRR sends 6 fresh segments, extending undo_expire to base+16_000.
        sack_o(&mut a, 305_000, base, 0, &[(1000, 10_000)]);
        let fresh = drain_pkts(&mut a, 305_000);
        assert_eq!(fresh.len(), 6);
        assert_eq!(a.snd_nxt, s_add(base, 16_000));
        assert_eq!(a.cold.congestion_undo.as_ref().unwrap().undo_expire, s_add(base, 16_000));

        // Plain advancing ACK exits recovery at base+10_000 while undo remains live (snd_una <= undo_expire).
        ack_a(&mut a, 310_000, s_add(base, 10_000), 65_535);
        assert!(a.sack_recovery.is_none() && !a.congestion.in_recovery() && a.prr.is_none());
        assert_eq!((a.congestion.cwnd(), a.congestion.ssthresh()), (7000, 7000));
        assert!(a.cold.congestion_undo.is_some());
        let refill0 = drain_pkts(&mut a, 310_000);
        assert_eq!((refill0.len(), a.flight()), (1, 7000));

        // First post-recovery ACK starts the CUBIC CA epoch; refill 1 full MSS segment (cwnd_limited = true).
        ack_a(&mut a, 320_000, s_add(base, 11_000), 65_535);
        let refill1 = drain_pkts(&mut a, 320_000);
        assert_eq!(refill1.len(), 1);

        // Advance active CA elapsed time by 5s so CUBIC grows +500B/ACK past cwnd_prior=10_000 before undo_expire.
        let mut now = 5_320_000u64;
        for off in (11_500u32..=14_500).step_by(500) {
            ack_a(&mut a, now, s_add(base, off), 65_535);
            let sent = drain_pkts(&mut a, now);
            assert_eq!(sent.len(), 1);
            now += 10_000;
        }
        // Advance snd_una to undo_expire (base+16_000) without refilling so data_flight < 10_000 < cwnd.
        ack_a(&mut a, now, s_add(base, 16_000), 65_535);
        assert!(a.cold.congestion_undo.is_some());
        assert!(!a.congestion.in_recovery());
        let high_cwnd = a.congestion.cwnd();
        let high_ssthresh = a.congestion.ssthresh();
        let high_cubic = a.congestion.cubic_test_fields().unwrap();
        assert!(
            high_cwnd > 10_000 && a.data_flight() < 10_000,
            "post-recovery CUBIC CA must exceed cwnd_prior=10_000 with lower flight (cwnd={high_cwnd}, flight={})",
            a.data_flight()
        );
        assert_eq!(high_ssthresh, 7000);

        // Late D-SACK duplicate ACK confirms the earlier fast retransmit was spurious:
        // because current cwnd >= cwnd_prior outside recovery, CUBIC MUST preserve cwnd, ssthresh, and CUBIC state.
        sack_o(&mut a, now + 10_000, base, 16_000, &[(0, 1000)]);
        assert_eq!(a.cold.loss_events.dsack_undos, 1);
        assert_eq!(a.congestion.cwnd(), high_cwnd);
        assert_eq!(a.congestion.ssthresh(), high_ssthresh);
        assert_eq!(a.congestion.cubic_test_fields().unwrap(), high_cubic);
        assert!(!a.congestion.in_recovery());
        assert!(a.cold.congestion_undo.is_none());
    }

    // Boundary check: exact equality cwnd == undo.prior_cwnd also preserves current CUBIC state on non-RTO undo,
    // while RTO undo (from_rto == true) continues to execute RFC 4015 Step 9 restoration.
    let mut c = crate::recovery::Congestion::new(
        1000,
        RecoveryAlgorithm::NewReno,
        InitialWindow::Iw10,
        Seq(0),
    )
    .with_congestion(CongestionAlgorithm::Cubic, CallerTimebase::default())
    .with_cubic_hystart(false)
    .with_cubic_fast_convergence(false);
    assert!(c.on_ecn(Seq(1), 10_000, Seq(10_000)));
    let undo_eq = c.save_undo(7000, Seq(17_000), false);
    assert_eq!(undo_eq.prior_cwnd, c.cwnd());
    let pre_cubic = c.cubic_test_fields().unwrap();
    c.undo_congestion(undo_eq, 3000, 0, Seq(17_000), 200_000, true);
    assert_eq!((c.cwnd(), c.ssthresh(), c.cubic_test_fields().unwrap()), (7000, 7000, pre_cubic));

    let undo_rto = c.save_undo(7000, Seq(24_000), true);
    c.on_timeout(7000, Seq(24_000));
    assert_eq!(c.cwnd(), 1000);
    c.undo_congestion(undo_rto, 3000, 1000, Seq(18_000), 300_000, false);
    assert_eq!((c.cwnd(), c.ssthresh()), (4000, 7000));
}
