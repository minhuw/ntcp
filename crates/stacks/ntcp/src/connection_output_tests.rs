use super::*;
use crate::connection::test_support::drain_wire;

// Actual wire ranges, not a cwnd/pipe-only assertion. Ignore independent pure ACKs.
fn outputs(a: &mut Connection, now: u64, base: Seq) -> Vec<(u32, usize)> {
    drain_wire(a, now, 65535, 2000)
        .into_iter()
        .filter(|&(_, len, _)| len != 0)
        .map(|(sequence, len, _)| (Seq(sequence).distance_from(base), len))
        .collect()
}

fn send_pkt(a: &mut Connection, now: u64) -> (Header, Vec<u8>) {
    let bytes = packet(a, now);
    let seg = wire::parse(ip(tuple()), &bytes).unwrap();
    (seg.header, seg.payload.to_vec())
}

fn cubic_passive_pair(iss: u32) -> Connection {
    let cfg = ConnectionConfig {
        sack: true,
        rack: true,
        prr: true,
        congestion_algorithm: CongestionAlgorithm::Cubic,
        initial_window: InitialWindow::Iw10,
        ..config(65_536, 1000)
    };
    let mut b = Connection::active(reverse(tuple()), cfg.clone(), 900, 0).unwrap();
    let syn = packet(&mut b, 0);
    let syn = wire::parse(ip(reverse(tuple())), &syn).unwrap();
    let mut a = Connection::passive(tuple(), cfg, iss, 0, &syn).unwrap();
    let syn_ack = packet(&mut a, 0);
    b.input(10_000, &wire::parse(ip(tuple()), &syn_ack).unwrap()).unwrap();
    deliver(&mut b, &mut a, 10_000);
    a
}

#[test]
fn active_prr_mss_lowering_preserves_bytes_and_updates_allowances() {
    for iss in [0, u32::MAX - 4999] {
        let cfg = ConnectionConfig { prr: true, initial_window: InitialWindow::Iw10, ..config(65_536, 1000) };
        let (mut a, _) = primed_pair(cfg, iss);
        let (base, seq, window) = (a.snd_una, a.receive.next(), (a.snd_wnd >> a.peer_scale) as u16);
        a.write(&[0x55; 10_000]).unwrap();
        assert_eq!(outputs(&mut a, 40, base).len(), 10);
        for _ in 0..3 {
            inject(&mut a, 50, seq, base, ACK, window, &[]);
        }
        assert!(!a.sack_send && a.prr.is_some());
        let before = a.prr.unwrap();
        assert_eq!((before.counters(), before.credit()), ((10, 1, 0), 1));
        a.lower_mss(250).unwrap();
        assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit()), (before.counters(), before.credit()));
        assert_eq!(outputs(&mut a, 50, base), vec![(0, 250)]);
        assert_eq!(a.prr.unwrap().counters(), (10, 1, 1));
        inject(&mut a, 51, seq, base, ACK, window, &[]);
        assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit()), ((10, 2, 1), 1));
        for (now, adv) in [(52, 1000), (53, 1250)] {
            inject(&mut a, now, seq, base.wrapping_add(adv), ACK, window, &[]);
            assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit()), ((10, 3, 1), 2));
        }
        assert_eq!(prr_packet(&mut a, 53).1, 250);

        let mut a = rack_flight(iss);
        strict_ack(&mut a, 200_000, 0, &[(7000, 10_000)]);
        assert_eq!(prr_packet(&mut a, 200_000).1, 1000);
        let before = a.prr.unwrap();
        a.lower_mss(250).unwrap();
        assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit()), (before.counters(), before.credit()));
        strict_ack(&mut a, 200_001, 1000, &[(7000, 10_000)]);
        assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit()), ((10, 4, 1), 4));
        let base = a.snd_una;
        let ranges = outputs(&mut a, 200_001, base);
        assert!(ranges.len() == 4 && ranges.iter().all(|&(_, len)| len == 250));
        assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit()), ((10, 4, 5), 0));

        let mut a = rack_flight(iss);
        strict_ack(&mut a, 200_000, 0, &[(7000, 8000)]);
        a.timeout(225_000).unwrap();
        let before = a.prr.unwrap();
        assert_eq!(before.counters().2, 0);
        a.lower_mss(250).unwrap();
        assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit()), (before.counters(), before.credit()));
        a.prr.as_mut().unwrap().acknowledge(1, 5, 5, false);
        assert_eq!(a.prr.unwrap().credit(), 1);
        assert_eq!(prr_packet(&mut a, 225_000).1, 250);
        a.prr.as_mut().unwrap().acknowledge(1, 6, 4, false);
        assert_eq!(a.prr.unwrap().credit(), 0);
        let base = a.snd_una;
        assert!(outputs(&mut a, 225_000, base).is_empty());
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5681#section-2
//= type=test
//= reason=Selected output-policy matrix: ordinary min(rwnd,cwnd) in slow start/avoidance and reduced-cwnd exit; section3.2 Limited Transmit; RFC6675 non-RACK/non-PRR pipe; RFC9937 PRR credit; RFC8985 modified RACK pipe and one accounted TLP overcommit. Separate shrink/probe matrix limits receive-window exceptions to prescribed retry/probe policies. Not a literal sequence-edge assertion in enhanced recovery or a section4.3 half-flight proof.
//# At any given time, a TCP MUST NOT send data with a sequence number higher than the sum of the highest acknowledged sequence number and the minimum of cwnd and rwnd.
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
//= type=test
//= reason=Ordinary ACK byte counting and exact emitted ranges are asserted in slow start and congestion avoidance; reduced-cwnd handoff and the separately selected recovery/probe policies have their own wire matrix. section4.3 segment-count TODO remains independent.
//# The slow start and congestion avoidance algorithms MUST be used by a TCP sender to control the amount of outstanding data being injected into the network.
//= https://www.rfc-editor.org/rfc/rfc5681#section-3
//= type=test
//= reason=Policy-specific output bounds, not an unconditional waiver: ordinary min(rwnd,cwnd), controlled Limited Transmit extension, RFC6675 pipe, RFC9937 PRR packet credit, RFC8985 modified recovery and single accounted TLP probe. Shrink allows only prescribed old-data retry/probe exceptions. Literal half-flight segments-per-RTT is separately unresolved.
//# In some situations, it may be beneficial for a TCP sender to be more conservative than the algorithms allow; however, a TCP MUST NOT be more aggressive than the following algorithms allow (that is, MUST NOT send data when the value of cwnd computed by the following algorithms would not allow the data to be sent).
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=Selected algorithms, ECN on/off: normal ACKs use slow start/byte-counting avoidance and min windows; eligible duplicate ACKs use Limited Transmit/NewReno or negotiated SACK/strict PRR/RACK; RTO sends old data after reduction. TLP is the RFC8985 single-accounted-probe extension. These are output-policy claims, not whole external RFC conformance; RFC5681 section4.3 segment-count TODO remains separate.
//# TCP follows existing algorithms for sending data packets in response to incoming ACKs, multiple duplicate acknowledgments, or retransmit timeouts [RFC2581].
//= https://www.rfc-editor.org/rfc/rfc9937#section-11.2
//= type=test
//= reason=No PRR outside response; wire matrix asserts ordinary slow start and avoidance. strict_prr_default_timer_entry_and_current_ack_epoch asserts no pre-entry PRR/delivery replay; exit traces assert ordinary reduced-cwnd handoff.
//# PRR does not modify
//# the congestion control cwnd increase or decrease mechanisms outside
//# of congestion control response episodes.
fn ordinary_output_policy_matrix() {
    for ecn in [false, true] {
        for iss in [100, u32::MAX - 20] {
            for window in [8, 128] {
                let (mut a, _) = pair(ConnectionConfig { ecn, ..config(128, 4) }, iss);
                let (base, next) = (a.snd_una, a.receive.next());
                inject(&mut a, 35, next, base, ACK, window, &[]);
                a.write(&[1; 64]).unwrap();
                let initial = u32::from(window).min(16);
                assert_eq!(outputs(&mut a, 40, base), (0..initial).step_by(4).map(|n| (n, 4)).collect::<Vec<_>>());
                assert_eq!(a.flight(), initial);
                inject(&mut a, 50, next, base.wrapping_add(4), ACK, window, &[]);
                assert_eq!(a.congestion.cwnd(), 20);
                let budget = u32::from(window).min(20) - (initial - 4);
                assert_eq!(outputs(&mut a, 51, base), (initial..initial + budget).step_by(4).map(|n| (n, 4)).collect::<Vec<_>>());
            }
            let (mut a, _) = primed_pair(ConnectionConfig { ecn, initial_window: InitialWindow::Iw10, ..config(128, 4) }, iss);
            let (base, next) = (a.snd_una, a.receive.next());
            inject(&mut a, 35, next, base, ACK, 128, &[]);
            a.write(&[2; 64]).unwrap();
            assert_eq!(outputs(&mut a, 40, base).len(), 10);
            for _ in 0..3 {
                inject(&mut a, 50, next, base, ACK, 128, &[]);
            }
            assert_eq!(outputs(&mut a, 51, base), vec![(0, 4)]);
            let end = a.snd_nxt;
            inject(&mut a, 60, next, end, ACK, 128, &[]);
            assert_eq!((a.congestion.cwnd(), a.congestion.ssthresh()), (8, 20));
            assert_eq!(outputs(&mut a, 61, base), vec![(40, 4), (44, 4)]);
            inject(&mut a, 70, next, end.wrapping_add(4), ACK, 128, &[]);
            assert_eq!((a.congestion.cwnd(), outputs(&mut a, 71, base)), (8, vec![(48, 4)]));
            inject(&mut a, 80, next, end.wrapping_add(8), ACK, 128, &[]);
            assert_eq!((a.congestion.cwnd(), outputs(&mut a, 81, base)), (12, vec![(52, 4), (56, 4)]));
        }
    }
}

#[test]
fn selected_recovery_output_policy_matrix() {
    for iss in [100, u32::MAX - 4999] {
        for window in [16, 24] {
            let (mut a, _) = primed_pair(config(128, 4), iss);
            let (base, next) = (a.snd_una, a.receive.next());
            inject(&mut a, 35, next, base, ACK, window, &[]);
            a.write(&[1; 40]).unwrap();
            assert_eq!(outputs(&mut a, 40, base).len(), 4);
            for i in 0..2 {
                inject(&mut a, 50 + i, next, base, ACK, window, &[]);
                let exp = if window == 24 { vec![(16 + i as u32 * 4, 4)] } else { vec![] };
                assert_eq!((outputs(&mut a, 50 + i, base), a.congestion.cwnd()), (exp, 16));
            }
        }
        let mut a = sack_flight(128, iss, 12);
        let base = a.snd_una;
        let ranges = [(128, 256), (512, 1152)].map(|(l, r)| (base.wrapping_add(l).0, base.wrapping_add(r).0));
        a.write(&[9; 128]).unwrap();
        sack_ack(&mut a, 200, base, &ranges);
        assert_eq!(outputs(&mut a, 201, base), vec![(0, 128), (256, 128), (384, 128)]);
        assert_eq!(a.sack_recovery.unwrap().pipe, a.congestion.cwnd());
        sack_ack(&mut a, 210, base.wrapping_add(256), &ranges[1..]);
        assert_eq!(outputs(&mut a, 211, base), vec![(1536, 128)]);

        let mut a = rack_flight(iss);
        a.config.prr = false;
        let base = a.snd_una;
        strict_ack(&mut a, 200_000, 0, &[(7000, 10_000)]);
        assert_eq!(outputs(&mut a, 200_000, base), (0..5).map(|i| (i * 1000, 1000)).collect::<Vec<_>>());
        assert_eq!(a.rack.pipe(), a.congestion.cwnd());

        let mut a = rack_flight(iss);
        a.config.rack = false;
        let base = a.snd_una;
        strict_ack(&mut a, 200_000, 0, &[(7000, 10_000)]);
        assert_eq!(outputs(&mut a, 200_000, base), vec![(0, 1000), (1000, 1000), (2000, 1000)]);
        assert_eq!(a.prr.unwrap().counters(), (10, 3, 3));

        let mut a = rack_flight(iss);
        let base = a.snd_una;
        strict_ack(&mut a, 200_000, 0, &[(7000, 8000)]);
        a.timeout(225_000).unwrap();
        assert_eq!((outputs(&mut a, 225_000, base), a.prr.unwrap().counters()), (vec![(0, 1000)], (9, 0, 1)));
        strict_ack(&mut a, 226_000, 0, &[(7000, 9000)]);
        assert_eq!(a.prr.unwrap().credit(), 1);
        assert_eq!((outputs(&mut a, 226_000, base), a.prr.unwrap().counters()), (vec![(1000, 1000)], (9, 1, 2)));
        strict_ack(&mut a, 227_000, 0, &[(7000, 9000)]);
        assert_eq!(outputs(&mut a, 227_000, base), vec![]);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9937#section-3
//= type=test
//= reason=rwnd reconciliation is limited to RFC9293 sections3.8.6/3.8.6.1 old-data shrink retries and prescribed zero-window probes, with RFC7323 section2.4 items4/5 stricter scaled limits. This matrix asserts no fresh TLP overcommit of rwnd, unscaled shrink clipping, an empty old-sequence probe without flight and no additional output; it runs scaled first/sub-scale/subsequent/configuration/ledger/wrap/failed-output checks and strict PRR cancellation before persist. ordinary_output_policy_matrix and selected_recovery_output_policy_matrix separately bound ordinary and recovery output. No blanket recovery waiver.
//# At any given time, a connection MUST
//# NOT send data with a sequence number higher than the sum of
//# SND.UNA and rwnd.
//= https://www.rfc-editor.org/rfc/rfc9937#section-3
//= type=test
//= reason=cwnd reconciliation retains only selected protocol extensions: RFC9937 section5 recommends RACK-TLP, whose RFC8985 sections7.3/9.3 permit one accounted outstanding probe. This wire matrix asserts flight=cwnd before the probe, flight=cwnd+SMSS after, committed probe endpoints, RTO fallback and no second output. ordinary_output_policy_matrix and selected_recovery_output_policy_matrix cover normal cwnd/pipe/strict-PRR bounds and RFC3042 section2 bounded Limited Transmit separately.
//# At any given time, a connection MUST
//# NOT send data if inflight (see below) matches or exceeds cwnd.
fn probe_and_shrink_output_policy_matrix() {
    for iss in [100, u32::MAX - 1999] {
        let (mut a, _) = tlp_baseline_pair(iss);
        let base = a.snd_una;
        a.write(&[1; 6000]).unwrap();
        assert_eq!(outputs(&mut a, 100_000, base), (0..4).map(|i| (i * 1000, 1000)).collect::<Vec<_>>());
        let pto = a.tlp_deadline.unwrap();
        assert!(a.flight() == a.congestion.cwnd() && a.prr.is_none());
        a.timeout(pto).unwrap();
        assert_eq!(outputs(&mut a, pto, base), vec![(4000, 1000)]);
        assert_eq!(a.flight(), a.congestion.cwnd() + 1000);
        assert_eq!(a.tlp_end, Some((base.wrapping_add(4000), base.wrapping_add(5000), false)));
        assert_eq!(a.tlp_flight, Some(base.wrapping_add(5000)));
        assert!(!a.tlp_pending && a.loss_timer.unwrap().0 == LossTimer::Rto);
        assert_eq!(outputs(&mut a, pto + 1, base), vec![]);

        let (mut a, _) = tlp_baseline_pair(iss);
        let (base, next) = (a.snd_una, a.receive.next());
        a.write(&[1; 6000]).unwrap();
        assert_eq!(outputs(&mut a, 100_000, base).len(), 4);
        let win = (4000 >> a.peer_scale) as u16;
        inject(&mut a, 200_000, next, base, ACK, win, &[]);
        let pto = a.tlp_deadline.unwrap();
        a.timeout(pto).unwrap();
        assert_eq!((outputs(&mut a, pto, base), a.flight()), (vec![(3000, 1000)], 4000));

        let (mut a, _) = pair(config(128, 8), iss);
        a.scaling = false;
        let (base, next) = (a.snd_una, a.receive.next());
        a.write(b"abcdefghijkl").unwrap();
        packet(&mut a, 40);
        let high = a.snd_nxt;
        inject(&mut a, 50, next, base, ACK, 3, &[]);
        assert_eq!(outputs(&mut a, 51, base), vec![]);
        let rto = a.rto_deadline.unwrap();
        a.timeout(rto).unwrap();
        assert_eq!((outputs(&mut a, rto, base), a.snd_nxt), (vec![(0, 3)], high));
        inject(&mut a, rto + 1, next, base, ACK, 0, &[]);
        assert_eq!(outputs(&mut a, rto + 1, base), vec![]);
        let probe = a.loss_timer.unwrap().1;
        a.timeout(probe).unwrap();
        assert_eq!((outputs(&mut a, probe, base), a.snd_nxt), (vec![(0, 1)], high));
        assert_eq!(outputs(&mut a, probe + 1, base), vec![]);
    }
    scaled_retry_wire_commit_partial_ack_and_persist_are_independent();
    scaled_retry_strict_sequence_distance_and_conservative_fallbacks();
    strict_prr_zero_window_cancels_epoch_before_persist_and_rearms_rto();
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.3
//= type=test
//= reason=Exact receiver-driven wire observations in half_flight_segment_output_observations: ten originals at SMSS1/13/128; NewReno emits one full-SMSS retry in each of the first two recovery RTTs; non-RACK/non-PRR SACK without duplex SACK output emits five full-SMSS retries. With an out-of-order duplex byte requiring a 12-byte outgoing SACK option, fixed path budget33/SMSS13 emits 53 one-byte retries in one poll burst before any retry RTT completes; budget148/SMSS128 emits nine packets (116-byte prefixes and 12-byte suffixes), while holes remain. RFC6675 section5(C) byte gating (cwnd-pipe>=SMSS) and actual-byte pipe increments prescribe these admissions but do not prove RFC5681 section4.3 literal half-flight packet count. Retain the concrete packetization/algorithm applicability gap: no compliant packet-count limiter is specified by the selected RFC6675 algorithm, and RFC8985 section9.3 does not waive congestion control. Do not infer a strict PRR defect: zero-entry credit and zero-window epoch cancellation are already fixed; historical initial-credit/uncounted-persist compatibility was removed. General small-flight/lost-copy multi-RTT packet-count proof remains unestablished.
//# Second, until all lost segments in the window of data in question are repaired, the number of segments transmitted in each RTT MUST be no more than half the number of outstanding segments when the loss was detected.
fn half_flight_segment_output_observations() {
    for mss in [1u16, 13, 128] {
        let (mut a, _) = primed_pair(ConnectionConfig { initial_window: InitialWindow::Iw10, ..config(4096, mss) }, 100);
        let (base, next) = (a.snd_una, a.receive.next());
        inject(&mut a, 35, next, base, ACK, 4096, &[]);
        a.write(&vec![1; 20 * mss as usize]).unwrap();
        assert_eq!(outputs(&mut a, 100_000, base).len(), 10);
        for _ in 0..3 {
            inject(&mut a, 200_000, next, base, ACK, 4096, &[]);
        }
        assert_eq!(outputs(&mut a, 200_000, base), vec![(0, mss as usize)]);
        inject(&mut a, 300_000, next, base.wrapping_add(mss as u32), ACK, 4096, &[]);
        assert_eq!(outputs(&mut a, 300_000, base), vec![(mss as u32, mss as usize)]);
        assert!(a.congestion.in_fast_recovery());

        for duplex in [false, true] {
            let cfg = ConnectionConfig {
                sack: true,
                initial_window: InitialWindow::Iw10,
                send_ip_payload_limit: (20 + mss).max(32),
                ..config(4096, mss)
            };
            let (mut a, _) = pair(cfg, 100);
            let (base, next) = (a.snd_una, a.receive.next());
            a.write(&vec![1; 10 * mss as usize]).unwrap();
            assert_eq!(outputs(&mut a, 100_000, base).len(), 10);
            let ranges = [(base.wrapping_add(7 * mss as u32).0, base.wrapping_add(10 * mss as u32).0)];
            inject_sack(
                &mut a, 200_000, if duplex { next.wrapping_add(2) } else { next },
                base, ACK, 4096, if duplex { b"x" } else { b"" }, &ranges,
            );
            let sack = outputs(&mut a, 200_000, base);
            if duplex && mss == 13 {
                assert_eq!(sack, (0..53).map(|o| (o, 1)).collect::<Vec<_>>());
                assert_eq!(a.sack_recovery.unwrap().pipe, 53);
            } else if duplex && mss == 128 {
                assert_eq!(sack, vec![(0, 116), (116, 12), (128, 116), (244, 12), (256, 116), (372, 12), (384, 116), (500, 12), (512, 116)]);
                assert_eq!(a.sack_recovery.unwrap().pipe, 628);
            } else {
                assert_eq!(sack, (0..5).map(|i| (i * mss as u32, mss as usize)).collect::<Vec<_>>());
                assert_eq!(a.sack_recovery.unwrap().pipe, 5 * mss as u32);
            }
            assert!(a.sack_recovery.is_some());
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
//= type=test
//= reason=Real advancing ACK with fresh SACK evidence marks loss through both RACK and RFC6675; independently calculated packet credit excludes the extra packet, without target clipping; the rescue counterpart independently proves genuine safe advancement grants it.
//# SafeACK = (SND.UNA advances and no further loss indicated)
fn rfc9937_safe_ack_advancing_new_loss_denies_extra_smss() {
    for iss in [0, u32::MAX - 4999] {
        for rack in [false, true] {
            let mut a = rack_flight(iss);
            a.config.rack = rack;
            let base = a.snd_una;
            assert_eq!(a.rack.counts().lost, 0);
            rack_sack(&mut a, 200_000, 500, &[(7000, 10_000)]);
            assert!(a.snd_una == base.wrapping_add(500) && a.rack.counts().lost > 0 && !a.retx_pending);
            assert_eq!((a.prr.unwrap().counters(), a.sack_recovery.unwrap().pipe, a.prr_in_flight()), ((10, 3, 0), 0, 0));
            assert_eq!((a.congestion.ssthresh(), a.prr.unwrap().credit(), a.congestion.cwnd()), (4750, 3, 3000));
            assert_eq!(outputs(&mut a, 200_000, base), vec![(500, 500), (1000, 1000), (2000, 1000)]);
            assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit()), ((10, 3, 3), 0));
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
//= type=test
//= reason=Real RFC6675 retransmissions establish HighRxt and RescueRxt; an advancing ACK with no new loss indicates a tail rescue and denies an extra SMSS. Identical flight with queued new data instead grants the safe bonus; independent packet equations and parsed output distinguish them.
//# SafeACK = (SND.UNA advances and no further loss indicated)
fn rfc9937_safe_ack_advancing_rescue_denies_extra_smss() {
    for iss in [0, u32::MAX - 4999] {
        for new_data in [false, true] {
            let mut a = rack_flight(iss);
            a.config.rack = false;
            let base = a.snd_una;
            let sacks = [(5000, 8000), (9500, 10_000)];
            for (ack, sent) in [
                (0, vec![(0, 1000), (1000, 1000), (2000, 1000)]),
                (1000, vec![(3000, 1000)]), (2000, vec![(4000, 1000)]),
                (3000, vec![(8000, 1000)]), (4000, vec![(9000, 500)]),
            ] {
                let now = 200_000 + u64::from(ack);
                strict_ack(&mut a, now, ack, &sacks);
                assert_eq!(outputs(&mut a, now, base), sent);
            }
            let rec = a.sack_recovery.unwrap();
            assert!(!rec.entry_pending && !a.retx_pending);
            assert_eq!((rec.high_rxt, rec.rescue_rxt, a.prr.unwrap().counters()),
                (base.wrapping_add(9500), Some(base.wrapping_add(1000)), (10, 7, 7)));
            if new_data {
                a.write(&[0x66; 4000]).unwrap();
            }
            rack_sack(&mut a, 205_000, 9000, &[(9500, 10_000)]);
            assert!(a.snd_una == base.wrapping_add(9000) && a.rack.counts().lost == 0 && !a.retx_pending);
            let credit = if new_data { 3 } else { 2 };
            assert_eq!((a.prr.unwrap().counters(), a.prr_in_flight(), a.congestion.ssthresh(), a.prr.unwrap().credit(), a.congestion.cwnd()),
                ((10, 9, 7), 2, 5000, credit, (2 + credit) * 1000));
            let sent = outputs(&mut a, 205_000, base);
            if new_data {
                assert_eq!(sent, vec![(10_000, 1000), (11_000, 1000), (12_000, 1000)]);
                assert_eq!((a.prr.unwrap().credit(), a.sack_recovery.unwrap().rescue_rxt), (0, rec.rescue_rxt));
            } else {
                assert_eq!(sent, vec![(9000, 500)]);
                assert_eq!((a.prr.unwrap().credit(), a.sack_recovery.unwrap().high_rxt, a.sack_recovery.unwrap().rescue_rxt),
                    (1, rec.high_rxt, Some(rec.recovery_point)));
            }
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9937#section-6.4
//= type=test
//# It is RECOMMENDED that implementations use pacing to reduce the
//# burstiness of data traffic.
fn pacing_wire_spacing_units_idle_and_failed_output() {
    assert!(ConnectionConfig::default().prr_pacing);
    for scale in [1, 1000] {
        for mss in [1, 64, 1000] {
            let cfg = ConnectionConfig {
                prr: true,
                nagle: false,
                timebase: CallerTimebase { units_per_second: 1_000_000 * scale, ..Default::default() },
                mss,
                send_capacity: 65_536,
                receive_capacity: 65_536,
                ..Default::default()
            };
            let (mut a, _) = pair(cfg, 0);
            a.rtt = RttEstimator::with_timebase(1_000_000, a.config.timebase);
            a.rtt.sample(100_003 * scale);
            let (start, bytes, cwnd) = (100_000 * scale, mss as usize, a.congestion.cwnd() as u64);
            a.write(&vec![0x55; bytes * 2 + 1]).unwrap();
            let state = (a.snd_nxt, a.now, a.rack.pipe(), a.pacing_deadline);
            assert_eq!(a.transmit(start, &mut [0; 19]), Err(Error::OutputTooSmall));
            assert_eq!((a.snd_nxt, a.now, a.rack.pipe(), a.pacing_deadline), state);
            assert_eq!(send_pkt(&mut a, start).1.len(), bytes);
            let deadline = start + (bytes as u64 * 100_003 * scale).div_ceil(cwnd).max(1);
            assert_eq!(a.next_deadline(), Some(deadline));
            assert!(a.transmit(start, &mut [0; 1500]).unwrap().is_none());
            assert!(a.transmit(deadline - 1, &mut [0; 1500]).unwrap().is_none());
            assert_eq!(a.transmit(deadline, &mut [0; 19]), Err(Error::OutputTooSmall));
            assert_eq!(a.pacing_deadline, Some(deadline));
            assert_eq!(send_pkt(&mut a, deadline).1.len(), bytes);
            assert!(a.transmit(deadline, &mut [0; 1500]).unwrap().is_none());

            let (idle, seq, high) = (deadline + 2_000_000 * scale, a.receive.next(), a.snd_nxt);
            inject(&mut a, idle, seq, high, ACK, 65_535, &[]);
            assert_eq!(send_pkt(&mut a, idle).1.len(), 1);
            let short_spacing = a.rtt.srtt().unwrap().div_ceil(a.congestion.cwnd() as u64).max(1);
            assert_eq!(a.pacing_deadline, Some(idle + short_spacing));
            a.write(&vec![0x55; bytes * 2]).unwrap();
            assert!(a.transmit(idle, &mut [0; 1500]).unwrap().is_none());
            packet(&mut a, idle + short_spacing);
            assert!(a.transmit(idle + short_spacing, &mut [0; 1500]).unwrap().is_none());
        }
    }
    let (mut a, _) = pair(ConnectionConfig { prr: true, nagle: false, mss: 1, ..Default::default() }, 0);
    a.rtt = RttEstimator::new(1_000_000);
    a.write(b"abc").unwrap();
    packet(&mut a, 40);
    let due = 40 + 1_000_000u64.div_ceil(a.congestion.cwnd() as u64);
    assert_eq!(a.pacing_deadline, Some(due));
    a.rtt.sample(1);
    packet(&mut a, due);
    assert_eq!(a.pacing_deadline, Some(due + 1));
    assert!(a.transmit(due, &mut [0; 1500]).unwrap().is_none());
}

#[test]
fn pacing_recovery_budget_exit_and_control() {
    for rack in [false, true] {
        let mut a = rack_flight(0);
        a.config.prr_pacing = true;
        a.config.rack = rack;
        strict_ack(&mut a, 200_000, 0, &[(7000, 10_000)]);
        let before = a.prr.unwrap();
        assert!(before.credit() >= 2 && prr_packet(&mut a, 200_000).1 == 1000);
        assert_eq!(a.prr.unwrap().counters().2, before.counters().2 + 1);
        let (deadline, snap) = (a.pacing_deadline.unwrap(), a.prr.unwrap().counters());
        assert!(a.transmit(200_000, &mut [0; 1500]).unwrap().is_none() && a.prr.unwrap().counters() == snap);
        a.retx_pending = true;
        a.immediate_ack();
        let (hdr, pay) = send_pkt(&mut a, 200_000);
        assert!(pay.is_empty() && hdr.flags & (FIN | RST) == 0 && a.retx_pending && a.prr.unwrap().counters() == snap);
        a.challenge_ack_pending = true;
        assert!(send_pkt(&mut a, 200_000).1.is_empty() && a.retx_pending && a.pacing_deadline == Some(deadline));
        assert!(a.transmit(deadline - 1, &mut [0; 1500]).unwrap().is_none());
        assert_eq!(a.transmit(deadline, &mut [0; 19]), Err(Error::OutputTooSmall));
        assert!(a.retx_pending && a.prr.unwrap().counters() == snap);
        assert!(prr_packet(&mut a, deadline).1 <= a.mss && !a.retx_pending);
        let exit_deadline = a.pacing_deadline.unwrap();
        a.write(&[0x55; 6000]).unwrap();
        strict_ack(&mut a, deadline, 10_000, &[]);
        assert!(a.prr.is_none() && a.congestion.cwnd() == a.congestion.ssthresh() && a.pacing_deadline == Some(exit_deadline));
        assert!(a.transmit(deadline, &mut [0; 1500]).unwrap().is_none());
        let base = a.snd_una;
        assert_eq!(outputs(&mut a, exit_deadline, base).len(), 1);
        a.abort();
        assert_eq!(a.pacing_deadline, None);
        assert_ne!(send_pkt(&mut a, exit_deadline).0.flags & RST, 0);
        assert_eq!(a.pacing_deadline, None);
    }
}

#[test]
fn pacing_selection_gates_probes_and_no_sack_retries() {
    for (prr, prr_pacing) in [(false, true), (true, false)] {
        let (mut a, _) = pair(ConnectionConfig { prr, prr_pacing, nagle: false, ..config(65_536, 1000) }, 0);
        a.write(&[0x55; 2000]).unwrap();
        assert_eq!((outputs(&mut a, 40, Seq(1)).len(), a.pacing_deadline), (2, None));
    }
    let (mut a, _) = pair(ConnectionConfig { prr: true, prr_pacing: true, nagle: false, ..config(65_536, 1000) }, 0);
    a.rtt = RttEstimator::new(1_000_000);
    a.rtt.sample(u64::MAX / 8);
    a.write(&[0x55; 1000]).unwrap();
    let cwnd = a.congestion.cwnd();
    packet(&mut a, 40);
    let spacing = (1000u128 * (u64::MAX / 8) as u128).div_ceil(cwnd as u128) as u64;
    assert_eq!(a.pacing_deadline, Some(40 + spacing));
    let expiry = a.loss_timer.unwrap().1;
    a.timeout(expiry).unwrap();
    assert!(a.retx_pending && a.pacing_deadline.unwrap() > expiry);
    assert_eq!(a.transmit(expiry, &mut [0; 19]), Err(Error::OutputTooSmall));
    assert!(a.retx_pending && send_pkt(&mut a, expiry).1.len() == 1000 && !a.retx_pending);

    for probe in [false, true] {
        let (mut a, _) = tlp_baseline_pair(0);
        a.config.prr_pacing = true;
        a.write(&[0x55; 2000]).unwrap();
        packet(&mut a, 100_000);
        if probe {
            let (seq, una) = (a.receive.next(), a.snd_una);
            inject(&mut a, 100_001, seq, una, ACK, 0, &[]);
        }
        let expiry = a.loss_timer.unwrap().1;
        a.pacing_deadline = Some(expiry + 1_000_000);
        a.rare_timers.set(true);
        a.timeout(expiry).unwrap();
        assert!(if probe { a.probe_pending } else { a.tlp_pending });
        let old_nxt = a.snd_nxt;
        let pay = send_pkt(&mut a, expiry).1;
        assert_eq!(pay.len(), if probe { 1 } else { 1000 });
        if probe { assert_eq!(a.snd_nxt, old_nxt); }
        let spacing = (pay.len() as u128 * a.rtt.srtt().unwrap() as u128).div_ceil(a.congestion.cwnd() as u128).max(1) as u64;
        assert_eq!(a.pacing_deadline, Some(expiry + spacing));
    }

    let mut a = rack_flight(0);
    a.config.prr_pacing = true;
    strict_ack(&mut a, 200_000, 0, &[(7000, 10_000)]);
    while a.prr.unwrap().credit() != 0 {
        let now = a.pacing_deadline.unwrap_or(200_000);
        prr_packet(&mut a, now);
    }
    let (deadline, before) = (a.pacing_deadline.unwrap(), a.prr.unwrap().counters());
    a.timeout(deadline).unwrap();
    assert!(a.transmit(deadline, &mut [0; 1500]).unwrap().is_none() && a.prr.unwrap().counters() == before);
    assert!(a.next_deadline().is_none_or(|next| next > deadline));

    // No-SACK default pacing retries.
    let cfg = ConnectionConfig { prr: true, nagle: false, initial_window: InitialWindow::Iw10, mss: 1000, send_capacity: 65_536, receive_capacity: 65_536, ..ConnectionConfig::default() };
    let (mut a, _) = primed_pair(cfg, 0);
    assert!(!a.sack_send && a.config.prr_pacing);
    a.rtt = RttEstimator::new(1_000_000);
    a.rtt.sample(100_000);
    a.write(&[0x55; 10_000]).unwrap();
    let mut now = 100_000;
    for _ in 0..10 {
        assert_eq!(send_pkt(&mut a, now).1.len(), 1000);
        assert!(a.transmit(now, &mut [0; 1500]).unwrap().is_none());
        now = a.pacing_deadline.unwrap();
    }
    let (seq, una, window) = (a.receive.next(), a.snd_una, (a.snd_wnd >> a.peer_scale) as u16);
    for _ in 0..3 { inject(&mut a, now, seq, una, ACK, window, &[]); }
    assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit(), prr_packet(&mut a, now).1), ((10, 1, 0), 1, 1000));
    let deadline = a.pacing_deadline.unwrap();
    a.write(&[0x66; 1000]).unwrap();
    for _ in 0..3 { inject(&mut a, now, seq, una, ACK, window, &[]); }
    let counters = a.prr.unwrap().counters();
    assert!(a.prr.unwrap().credit() != 0);
    assert!(a.transmit(now, &mut [0; 1500]).unwrap().is_none() && a.transmit(deadline - 1, &mut [0; 1500]).unwrap().is_none());
    assert_eq!((a.prr.unwrap().counters(), prr_packet(&mut a, deadline).1), (counters, 1000));
}

#[test]
fn cubic_prr_safe_ack_known_loss_vs_new_tail_loss_wire() {
    for iss in [0, u32::MAX - 4999] {
        for ack_time in [28_000, 32_000] {
            let mut a = cubic_passive_pair(iss);
            let base = a.snd_una;
            assert!(!a.config.prr_pacing);
            a.write(&[0x55; 10_000]).unwrap();
            assert_eq!(outputs(&mut a, 10_000, base), (0..10).map(|i| (i * 1000, 1000)).collect::<Vec<_>>());
            for sacks in [&[(1000, 2000)][..], &[(1000, 3000)][..]] {
                rack_sack(&mut a, 20_000, 0, sacks);
                assert!(a.prr.is_none() && outputs(&mut a, 20_000, base).is_empty());
            }
            rack_sack(&mut a, 20_000, 0, &[(1000, 3000), (8000, 9000)]);
            assert_eq!((a.prr.unwrap().counters(), a.congestion.ssthresh(), a.rack.counts().lost, a.rack.pipe()),
                ((8, 1, 0), 7000, 6, 1000));
            assert_eq!((outputs(&mut a, 20_000, base), a.rack.pipe()), (vec![(0, 1000)], 2000));
            assert_eq!(a.rack.lowest_lost(1000), Some((base.wrapping_add(3000), base.wrapping_add(4000))));

            rack_sack(&mut a, ack_time, 4000, &[(8000, 9000)]);
            let new_loss = ack_time == 32_000;
            let credit = if new_loss { 2 } else { 3 };
            assert!(a.snd_una == base.wrapping_add(4000) && !a.retx_pending);
            assert_eq!((a.prr.unwrap().counters(), a.rack.counts().lost, a.rack.pipe(), a.sack_recovery.unwrap().pipe),
                ((8, 3, 1), if new_loss { 5 } else { 4 }, if new_loss { 0 } else { 1000 }, a.rack.pipe()));
            assert_eq!((a.prr.unwrap().credit(), a.congestion.cwnd()), (credit, a.rack.pipe() + credit * 1000));
            let before = a.prr.unwrap();
            assert_eq!(a.transmit(ack_time, &mut [0; 20]), Err(Error::OutputTooSmall));
            assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit()), (before.counters(), credit));
            assert_eq!(outputs(&mut a, ack_time, base), (0..credit).map(|i| (4000 + i * 1000, 1000)).collect::<Vec<_>>());
            assert_eq!(a.prr.unwrap().credit(), 0);
            let before = a.prr.unwrap().counters();
            rack_sack(&mut a, ack_time, 4000, &[(8000, 9000)]);
            assert!(a.prr.unwrap().counters() == before && a.prr.unwrap().credit() == 0 && outputs(&mut a, ack_time, base).is_empty());
            rack_sack(&mut a, ack_time, 4000, &[(8000, 10_000)]);
            assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit()), ((8, 4, before.2), 1));
            assert_eq!((outputs(&mut a, ack_time, base), a.prr.unwrap().credit()), (vec![(4000 + credit * 1000, 1000)], 0));
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-9.3
//= type=test
//= reason=ACK-driven CUBIC lost-copy detection preserves active PRR target 7000; the additional response applies only in the absence of PRR, covered separately by rack_lost_retransmissions_select_again_and_reduce_once_per_window.
//# In the absence of PRR [RFC6937], when RACK-TLP detects a lost
//# retransmission, the congestion control MUST trigger an additional
//# congestion response per the aforementioned principle in [RFC5681].
//= https://www.rfc-editor.org/rfc/rfc9937#section-6.1
//= type=test
//= reason=Lost retransmission leaves RecoverFS at 10 packets, accumulated delivery at 9 and output at 8 before committing more, including wrapped sequence space.
//# Upon entering fast
//# recovery, PRR initializes RecoverFS, and RecoverFS remains constant
//# during a given fast recovery episode.
//= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
//= type=test
//= reason=SACK-only lost-copy ACK uses CRB without a SafeACK bonus; credit is exactly 2 packets, not fewer after an erroneous second reduction. Parsed wire emits a 1000-byte retry and 1000 fresh bytes; failed output preserves state. Advancing fresh-loss denial is covered separately by rfc9937_safe_ack_advancing_new_loss_denies_extra_smss.
//# SafeACK = (SND.UNA advances and no further loss indicated)
fn rfc9937_cubic_lost_retransmission_preserves_target_credit_and_wire() {
    for iss in [0, u32::MAX - 4999] {
        let mut a = cubic_passive_pair(iss);
        let base = a.snd_una;
        a.write(&[0x55; 20_000]).unwrap();
        assert_eq!(outputs(&mut a, 10_000, base), (0..10).map(|i| (i * 1000, 1000)).collect::<Vec<_>>());
        for (now, ack, lo, hi, expected) in [
            (20_000, 0, 4000, 5000, vec![(10_000, 1000)]),
            (22_000, 0, 4000, 6000, vec![(11_000, 1000)]),
            (24_000, 0, 4000, 7000, vec![(0, 1000)]),
            (26_000, 0, 4000, 8000, vec![(1000, 1000)]),
            (28_000, 0, 4000, 9000, vec![(2000, 1000)]),
            (30_000, 0, 4000, 10_000, vec![(3000, 1000)]),
            (32_000, 0, 4000, 11_000, vec![(12_000, 1000)]),
            (34_000, 0, 4000, 12_000, vec![(13_000, 1000)]),
            (44_000, 1000, 4000, 12_000, vec![(14_000, 1000), (15_000, 1000)]),
            (46_000, 1000, 2000, 12_000, vec![(1000, 1000), (16_000, 1000)]),
        ] {
            rack_sack(&mut a, now, ack, &[(lo, hi)]);
            if now == 44_000 {
                assert_eq!((a.prr.unwrap().counters(), a.congestion.cwnd(), a.congestion.ssthresh(), a.rack.pipe(), a.prr.unwrap().credit()),
                    ((10, 7, 6), 7000, 7000, 5000, 2));
            }
            if now == 46_000 {
                let c = a.rack.counts();
                assert_eq!((a.prr.unwrap().counters(), a.congestion.cwnd(), a.congestion.ssthresh(), a.rack.pipe(), a.prr.unwrap().credit()),
                    ((10, 9, 8), 6000, 7000, 4000, 2));
                assert_eq!(a.rack.lowest_lost(1000), Some((base.wrapping_add(1000), base.wrapping_add(2000))));
                assert_eq!((c.unacked, c.sacked, c.lost, c.retransmitted), (15, 10, 1, 0));
                let before = (a.transport_info(), a.prr.unwrap(), alloc::format!("{:?}", a.rack));
                assert_eq!(a.transmit(now, &mut [0; 20]), Err(Error::OutputTooSmall));
                assert!(a.transport_info() == before.0 && a.prr.unwrap().counters() == before.1.counters()
                    && a.prr.unwrap().credit() == before.1.credit() && alloc::format!("{:?}", a.rack) == before.2);
            }
            assert_eq!(outputs(&mut a, now, base), expected);
            if now == 46_000 {
                assert_eq!((a.prr.unwrap().counters(), a.rack.pipe(), a.prr.unwrap().credit(), a.congestion.ssthresh()),
                    ((10, 9, 10), 6000, 0, 7000));
            }
        }
    }
}

fn hystart_wire_ack(a: &mut Connection, now: u64, ack: Seq, flags: u8) {
    hystart_wire_ack_echo_window(a, now, ack, flags, u32::MAX, (a.snd_wnd >> a.peer_scale) as u16);
}

fn hystart_wire_ack_echo_window(a: &mut Connection, now: u64, ack: Seq, flags: u8, echo: u32, window: u16) {
    let mut options = [1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0];
    options[4..8].copy_from_slice(&(a.ts_recent.wrapping_add(1)).to_be_bytes());
    options[8..].copy_from_slice(&echo.to_be_bytes());
    let metadata = ip(reverse(a.tuple()));
    let mut bytes = [0; 64];
    let hdr = Header {
        source_port: a.tuple.remote.port(), destination_port: a.tuple.local.port(),
        sequence: a.receive.next().0, acknowledgment: ack.0, flags, window, urgent_pointer: 0,
    };
    let n = wire::encode(metadata, hdr, if a.timestamps { &options } else { &[] }, &[], &mut bytes).unwrap();
    a.input(now, &wire::parse(metadata, &bytes[..n]).unwrap()).unwrap();
}

fn hystart_wire_round(a: &mut Connection, sent: u64, delay: u64) {
    let (base, mss) = (a.snd_una, a.mss as u32);
    a.write(&vec![0x55; 10 * a.mss]).unwrap();
    let (before, nxt) = (alloc::format!("{:?}", a.congestion), a.snd_nxt);
    assert_eq!(a.transmit(sent, &mut [0; 20]), Err(Error::OutputTooSmall));
    assert!(a.snd_nxt == nxt && alloc::format!("{:?}", a.congestion) == before);
    assert_eq!(outputs(a, sent, base).len(), 10);
    assert_eq!(a.snd_nxt, base.wrapping_add(10 * mss));
    let mut expected = a.rtt.clone();
    expected.sample(delay);
    for n in 1..=10 {
        let state = a.congestion.startup_state();
        let window = ((a.snd_wnd >> a.peer_scale) as u16) - 1;
        hystart_wire_ack_echo_window(a, sent + delay, a.snd_una, ACK, u32::MAX, window);
        assert_eq!(a.congestion.startup_state(), state);
        hystart_wire_ack(a, sent + delay, base.wrapping_add(n * mss), ACK);
        if n < 10 && let Some(s) = a.congestion.startup_state() {
            assert_eq!((s.0, s.3), (n as u8, Some(base.wrapping_add(10 * mss))));
        }
    }
    assert_eq!((a.rtt.srtt(), a.rtt.variance(), a.rtt.rto()), (expected.srtt(), expected.variance(), expected.rto()));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9406#section-4.2
//= type=test
//= reason=Actual committed flights and parsed ACKs assert ten fresh raw samples versus at most one RTO update, application-limited fallback/reentry/five-round exit and authoritative CA, with wrap and us/ns clocks.
//# HyStart++ measures rounds using sequence numbers, as follows:
//#
//# *  Define windowEnd as a sequence number initialized to SND.NXT.
//#
//# *  When windowEnd is ACKed, the current round ends and windowEnd is
//# set to SND.NXT.
//= https://www.rfc-editor.org/rfc/rfc9406#section-4.2
//= type=test
//= reason=Actual committed flights and parsed ACKs assert ten fresh raw samples versus at most one RTO update, application-limited fallback/reentry/five-round exit and authoritative CA, with wrap and us/ns clocks.
//# Keep track of the minimum observed RTT:
//#
//# currentRoundMinRTT = min(currentRoundMinRTT, currRTT)
//# rttSampleCount += 1
//= https://www.rfc-editor.org/rfc/rfc9406#section-4.2
//= type=test
//= reason=Actual committed flights and parsed ACKs assert ten fresh raw samples versus at most one RTO update, application-limited fallback/reentry/five-round exit and authoritative CA, with wrap and us/ns clocks.
//# cwnd = cwnd + (min(N, L * SMSS) / CSS_GROWTH_DIVISOR)
//#
//# Keep track of the minimum observed RTT:
//#
//# currentRoundMinRTT = min(currentRoundMinRTT, currRTT)
//# rttSampleCount += 1
//= https://www.rfc-editor.org/rfc/rfc9406#section-4.2
//= type=test
//= reason=Actual committed flights and parsed ACKs assert ten fresh raw samples versus at most one RTO update, application-limited fallback/reentry/five-round exit and authoritative CA, with wrap and us/ns clocks.
//# CSS lasts at most CSS_ROUNDS rounds.  If the transition into CSS
//# happens in the middle of a round, that partial round counts towards
//# the limit.
//= https://www.rfc-editor.org/rfc/rfc9406#section-4.2
//= type=test
//= reason=Actual committed flights and parsed ACKs assert ten fresh raw samples versus at most one RTO update, application-limited fallback/reentry/five-round exit and authoritative CA, with wrap and us/ns clocks.
//# If CSS_ROUNDS rounds are complete, enter congestion avoidance by
//# setting the ssthresh to the current cwnd.
//#
//# ssthresh = cwnd
//= https://www.rfc-editor.org/rfc/rfc9406#section-4.3
//= type=test
//= reason=Actual committed flights and parsed ACKs assert ten fresh raw samples versus at most one RTO update, application-limited fallback/reentry/five-round exit and authoritative CA, with wrap and us/ns clocks.
//# In application-limited scenarios, the amount of data in flight could
//# fall below the bandwidth-delay product (BDP) and result in smaller
//# RTT samples, which can trigger an exit back to slow start.  It is
//# expected that a connection might oscillate between CSS and slow start
//# in such scenarios.  But this behavior will neither result in a
//# connection prematurely entering congestion avoidance nor cause
//# overshooting compared to slow start.
//= https://www.rfc-editor.org/rfc/rfc9406#section-4.3
//= type=test
//= reason=Actual committed flights and parsed ACKs assert ten fresh raw samples versus at most one RTO update, application-limited fallback/reentry/five-round exit and authoritative CA, with wrap and us/ns clocks.
//# While all TCP implementations are REQUIRED to take at least one RTT
//# sample each round, implementations of HyStart++ are RECOMMENDED to
//# take at least N_RTT_SAMPLE RTT samples.
fn hystart_wire_raw_samples_css_fallback_five_rounds_and_wrap() {
    // Orthogonal coverage of timestamps, SACK/RACK, sequence wrap, and us/ns clocks.
    for (timestamps, sack, rack, iss, scale) in [
        (false, false, false, 100, 1u64),
        (true, true, false, u32::MAX - 4000, 1000),
        (true, true, true, u32::MAX - 4000, 1),
        (false, true, true, 100, 1000),
    ] {
        let cfg = ConnectionConfig {
            congestion_algorithm: CongestionAlgorithm::Cubic,
            initial_window: InitialWindow::Iw10,
            timestamps, sack, rack, nagle: false,
            timebase: CallerTimebase { units_per_second: 1_000_000 * scale, ..Default::default() },
            ..config(65_536, 1000)
        };
        let (mut a, _) = primed_pair(cfg, iss);
        let initial = a.congestion.cwnd();
        hystart_wire_round(&mut a, 100_000 * scale, 100_000 * scale);
        assert_eq!(a.congestion.cwnd(), initial * 2);
        hystart_wire_round(&mut a, 400_000 * scale, 113_000 * scale);
        let st = a.congestion.startup_state().unwrap();
        assert_eq!((st.1, st.2, a.congestion.cwnd()), (Some(113_000 * scale), 1, initial * 2));
        hystart_wire_round(&mut a, 700_000 * scale, 112_000 * scale);
        assert_eq!(a.congestion.startup_state().unwrap().1, None);
        for n in 0..5 {
            hystart_wire_round(&mut a, (1_000_000 + n * 300_000) * scale, 127_000 * scale);
            if n < 4 { assert_eq!(a.congestion.startup_state().unwrap().2, n as u8 + 1); }
        }
        assert_eq!((a.congestion.startup_state(), a.congestion.cwnd(), a.congestion.ssthresh()),
            (None, initial * 2, initial * 2));
        let base = a.snd_una;
        a.write(&vec![0x66; initial as usize * 2]).unwrap();
        assert_eq!(outputs(&mut a, 2_500_000 * scale, base).len(), 20);
        hystart_wire_ack(&mut a, 2_627_000 * scale, base.wrapping_add(initial * 2), ACK);
        assert!(a.congestion.cwnd() > initial * 2 && a.congestion.cwnd() < initial * 2 + a.mss as u32 * 2);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9406#section-4.2
//= type=test
//= reason=Actual ten- then twenty-segment ACKs distinguish tuned L16 from truly paced growth; explicit standard-SS opt-out remains separate.
//# The following pseudocode uses a limit, L, to control the
//# aggressiveness of the cwnd increase during both standard slow start
//# and CSS.  While an arriving ACK may newly acknowledge an arbitrary
//# number of bytes, the HyStart++ algorithm limits the number of those
//# bytes applied to increase the cwnd to L*SMSS bytes.
//= https://www.rfc-editor.org/rfc/rfc9406#section-4.2
//= type=test
//= reason=Actual ten- then twenty-segment ACKs distinguish tuned L16 from truly paced growth; explicit standard-SS opt-out remains separate.
//# For each arriving ACK in slow start, where N is the number of
//# previously unacknowledged bytes acknowledged in the arriving ACK:
//#
//# Update the cwnd:
//#
//# cwnd = cwnd + min(N, L * SMSS)
//= https://www.rfc-editor.org/rfc/rfc9406#section-4.3
//= type=test
//= reason=Actual ten- then twenty-segment ACKs distinguish tuned L16 from truly paced growth; explicit standard-SS opt-out remains separate.
//# A paced TCP implementation SHOULD use L =
//# infinity.
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.10
//= type=test
//= reason=Actual selected-CUBIC startup uses HyStart by default; explicit unsuitable-path opt-out applies standard Reno SS growth.
//# In general, CUBIC SHOULD use the HyStart++ slow
//# start algorithm [RFC9406] or MAY use the Reno TCP slow start
//# algorithm [RFC5681] in the rare cases when HyStart++ is not suitable.
fn hystart_wire_delayed_ack_runtime_pacing_and_opt_out() {
    for (prr, prr_pacing, expected) in [(false, true, 16_000), (true, false, 16_000), (true, true, 20_000)] {
        let cfg = ConnectionConfig {
            congestion_algorithm: CongestionAlgorithm::Cubic, initial_window: InitialWindow::Iw10,
            prr, prr_pacing, nagle: false, ..config(32_000, 1000)
        };
        let (mut a, _) = primed_pair(cfg, 100);
        let base = a.snd_una;
        a.write(&[0x55; 20_000]).unwrap();
        let mut sent = 100_000;
        for _ in 0..10 {
            assert_eq!(send_pkt(&mut a, sent).1.len(), 1000);
            if a.pacing_enabled() { sent = a.pacing_deadline.unwrap(); }
        }
        hystart_wire_ack(&mut a, sent + 100_000, base.wrapping_add(10_000), ACK);
        assert_eq!(a.congestion.cwnd(), 20_000);
        a.write(&[0x66; 10_000]).unwrap();
        sent += 100_000;
        for _ in 0..20 {
            assert_eq!(send_pkt(&mut a, sent).1.len(), 1000);
            if a.pacing_enabled() { sent = a.pacing_deadline.unwrap(); }
        }
        hystart_wire_ack(&mut a, sent + 100_000, base.wrapping_add(30_000), ACK);
        assert_eq!(a.congestion.cwnd(), 20_000 + expected);
    }
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Cubic, cubic_hystart: false,
        initial_window: InitialWindow::Iw10, nagle: false, ..config(32_000, 1000)
    };
    let (mut a, _) = primed_pair(cfg, 100);
    let base = a.snd_una;
    a.write(&[0x55; 10_000]).unwrap();
    outputs(&mut a, 100_000, base);
    hystart_wire_ack(&mut a, 200_000, base.wrapping_add(10_000), ACK);
    assert_eq!((a.congestion.cwnd(), a.congestion.startup_state()), (11_000, None));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9406#section-4.2
//= type=test
//= reason=Committed retry is Karn-excluded; RTO removes initial startup and restores standard SS; ECE ends startup with beta-reduced cwnd=ssthresh, not the pre-event window.
//# If loss or Explicit Congestion Notification (ECN) marking is observed
//# at any time during standard slow start or CSS, enter congestion
//# avoidance by setting the ssthresh to the current cwnd.
//#
//# ssthresh = cwnd
//= https://www.rfc-editor.org/rfc/rfc9406#section-4.3
//= type=test
//= reason=Committed retry is Karn-excluded; RTO removes initial startup and restores standard SS; ECE ends startup with beta-reduced cwnd=ssthresh, not the pre-event window.
//# An implementation SHOULD use HyStart++ only for the initial slow
//# start (when the ssthresh is at its initial value of arbitrarily high
//# per [RFC5681]) and fall back to using standard slow start for the
//# remainder of the connection lifetime.
fn hystart_wire_karn_loss_ecn_and_standard_ss_after_rto() {
    for timestamps in [false, true] {
        let cfg = ConnectionConfig {
            congestion_algorithm: CongestionAlgorithm::Cubic, initial_window: InitialWindow::Iw10,
            timestamps, sack: true, nagle: false, ..config(32_000, 1000)
        };
        let (mut a, _) = primed_pair(cfg, 100);
        let (base, mss) = (a.snd_una, a.mss as u32);
        a.write(&vec![0x55; 10 * a.mss]).unwrap();
        outputs(&mut a, 100_000, base);
        a.retx_pending = true;
        packet(&mut a, 110_000);
        assert_eq!(a.sample, None);
        hystart_wire_ack(&mut a, 120_000, base.wrapping_add(mss), ACK);
        assert_eq!((a.rack.ack_sample, a.congestion.startup_state().unwrap().0), (None, 0));
        let deadline = a.rto_deadline.unwrap();
        a.timeout(deadline).unwrap();
        assert_eq!((a.congestion.startup_state(), a.congestion.cwnd()), (None, mss));
        packet(&mut a, deadline);
        hystart_wire_ack(&mut a, deadline + 100_000, base.wrapping_add(2 * mss), ACK);
        assert_eq!((a.congestion.cwnd(), a.congestion.startup_state()), (2 * mss, None));
    }
    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Cubic, initial_window: InitialWindow::Iw10,
        ecn: true, nagle: false, ..config(32_000, 1000)
    };
    let (mut a, _) = primed_pair(cfg, 100);
    let base = a.snd_una;
    a.write(&[0x55; 10_000]).unwrap();
    outputs(&mut a, 100_000, base);
    hystart_wire_ack(&mut a, 200_000, base.wrapping_add(1000), ACK | ECE);
    assert_eq!((a.congestion.startup_state(), a.congestion.cwnd(), a.congestion.ssthresh()), (None, 7000, 7000));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9406#section-4.2
//= type=test
//= reason=Actual CSS ACKs grow by 250 bytes per MSS after entry; divided SS ACKs yield the same byte growth; SACK-only delivery cannot be sampled again.
//# For each arriving ACK in CSS, where N is the number of previously
//# unacknowledged bytes acknowledged in the arriving ACK:
//#
//# Update the cwnd:
//#
//# cwnd = cwnd + (min(N, L * SMSS) / CSS_GROWTH_DIVISOR)
//= https://www.rfc-editor.org/rfc/rfc9406#section-6
//= type=test
//= reason=Actual CSS ACKs grow by 250 bytes per MSS after entry; divided SS ACKs yield the same byte growth; SACK-only delivery cannot be sampled again.
//# The ACK division attack outlined in [SCWA99] does not affect
//# HyStart++ because the congestion window increase in HyStart++ is
//# based on the number of bytes newly acknowledged in each arriving ACK
//# rather than by a particular constant on each arriving ACK.
fn hystart_wire_css_byte_growth_division_and_sack_sample_not_reused() {
    let cubic_cfg = |buf, mss, sack, rack| ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Cubic, initial_window: InitialWindow::Iw10,
        sack, rack, nagle: false, ..config(buf, mss)
    };
    let (mut a, _) = primed_pair(cubic_cfg(65_536, 1000, false, false), 100);
    hystart_wire_round(&mut a, 100_000, 100_000);
    let base = a.snd_una;
    a.write(&[0x55; 20_000]).unwrap();
    assert_eq!(outputs(&mut a, 400_000, base).len(), 20);
    for n in 1..=20 { hystart_wire_ack(&mut a, 513_000, base.wrapping_add(n * 1000), ACK); }
    assert_eq!((a.congestion.cwnd(), a.congestion.startup_state().unwrap().2), (20_000 + 8000 + 12 * 250, 1));

    for step in [100u32, 1] {
        let (mut a, _) = primed_pair(cubic_cfg(4096, 100, false, false), 100);
        let base = a.snd_una;
        a.write(&[0x55; 1000]).unwrap();
        assert_eq!(outputs(&mut a, 100_000, base).len(), 10);
        for n in (step..=1000).step_by(step as usize) { hystart_wire_ack(&mut a, 200_000, base.wrapping_add(n), ACK); }
        assert_eq!(a.congestion.cwnd(), 2000);
    }

    for rack in [false, true] {
        let (mut a, _) = primed_pair(cubic_cfg(32_000, 1000, true, rack), 100);
        let (base, next, win) = (a.snd_una, a.receive.next(), (a.snd_wnd >> a.peer_scale) as u16);
        a.write(&[0x55; 10_000]).unwrap();
        outputs(&mut a, 100_000, base);
        inject_sack(&mut a, 200_000, next, base, ACK, win, &[], &[(base.0, base.wrapping_add(1000).0)]);
        assert_eq!((a.congestion.startup_state().unwrap().0, a.congestion.cwnd()), (1, 10_000));
        hystart_wire_ack(&mut a, 200_001, base.wrapping_add(1000), ACK);
        assert_eq!((a.rack.ack_sample, a.congestion.startup_state().unwrap().0), (None, 1));
        hystart_wire_ack(&mut a, 200_002, base.wrapping_add(2000), ACK);
        assert!(a.congestion.startup_state().unwrap().0 == 2 && a.rack.ack_sample.is_some());
        a.sack_fallback = Some(a.snd_nxt);
        hystart_wire_ack(&mut a, 200_003, base.wrapping_add(3000), ACK);
        assert_eq!((a.rack.ack_sample, a.congestion.startup_state().unwrap().0), (None, 2));
    }

    // Scalar fallback requires Karn and valid timestamp echo.
    for (timestamps, valid_echo) in [(false, false), (true, false), (true, true)] {
        let cfg = ConnectionConfig { timestamps, ..cubic_cfg(32_000, 1000, false, false) };
        let (mut a, _) = primed_pair(cfg, 100);
        let (base, mss, win) = (a.snd_una, a.mss as u32, (a.snd_wnd >> a.peer_scale) as u16);
        a.write(&vec![0x55; 10 * a.mss]).unwrap();
        outputs(&mut a, 100_000, base);
        a.rack.abandon(a.snd_nxt);
        let echo = if valid_echo { a.timestamp_value(100_000) } else { u32::MAX };
        let exp = u8::from(!timestamps || valid_echo);
        hystart_wire_ack_echo_window(&mut a, 200_000, base.wrapping_add(mss), ACK, echo, win);
        assert_eq!(a.congestion.startup_state().unwrap().0, exp);
        hystart_wire_ack_echo_window(&mut a, 200_001, base.wrapping_add(2 * mss), ACK, echo, win);
        assert_eq!(a.congestion.startup_state().unwrap().0, exp);
    }

    // Paced TLP bypass retains unpaced ACK cap L16.
    let cfg = ConnectionConfig { prr: true, prr_pacing: true, tlp: true, ..cubic_cfg(32_000, 1000, true, true) };
    let (mut a, _) = primed_pair(cfg, 100);
    let base = a.snd_una;
    a.write(&[0x55; 10_000]).unwrap();
    let mut now = 100_000;
    for _ in 0..10 { packet(&mut a, now); now = a.pacing_deadline.unwrap(); }
    hystart_wire_ack(&mut a, now + 100_000, base.wrapping_add(10_000), ACK);
    assert_eq!(a.congestion.cwnd(), 20_000);
    a.write(&[0x66; 20_000]).unwrap();
    now += 100_000;
    for _ in 0..16 { packet(&mut a, now); now = a.pacing_deadline.unwrap(); }
    a.tlp_pending = true;
    let (hdr, pay) = send_pkt(&mut a, now - 1);
    assert!(hdr.sequence == base.wrapping_add(26_000).0 && pay.len() == 1000 && a.tlp_end.is_some());
    for _ in 0..3 { now = a.pacing_deadline.unwrap(); packet(&mut a, now); }
    hystart_wire_ack(&mut a, now + 100_000, base.wrapping_add(30_000), ACK);
    assert_eq!(a.congestion.cwnd(), 36_000);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.7
//= type=test
//= reason=Both constructed active/passive controllers retain false/true option and actually produce W_max7000/5950 on second event, with unchanged beta threshold4900.
//# In network environments with only a single CUBIC flow
//# and without any other traffic, fast convergence SHOULD be disabled.
fn cubic_fast_convergence_config_forwarded_active_and_passive() {
    assert!(ConnectionConfig::default().cubic_fast_convergence);
    for enabled in [false, true] {
        let cfg = ConnectionConfig {
            congestion_algorithm: CongestionAlgorithm::Cubic, cubic_fast_convergence: enabled,
            initial_window: InitialWindow::Iw10, ..config(32_000, 1000)
        };
        let (mut a, mut b) = primed_pair(cfg, 100);
        for ep in [&mut a, &mut b] {
            assert!(alloc::format!("{:?}", ep.congestion).contains(&alloc::format!("fast_convergence: {enabled}")));
            let base = ep.snd_una;
            assert!(ep.congestion.on_ecn(base, 10_000, base.wrapping_add(10_000)));
            assert!(ep.congestion.on_ecn(base.wrapping_add(10_001), 7000, base.wrapping_add(17_001)));
            let expected = if enabled { 5950 } else { 7000 };
            assert!(alloc::format!("{:?}", ep.congestion).contains(&alloc::format!("w_max: {expected},")));
            assert_eq!(ep.congestion.ssthresh(), 4900);
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9406#section-3
//= type=test
//= reason=Actual ordinary initial startup output stops exactly at min(cwnd,rwnd), with full/receiver-limited windows and wrap. Recovery/probe exceptions are separately selected policies.
//# At any given time, a TCP MUST NOT
//# send data with a sequence number higher than the sum of the
//# highest acknowledged sequence number and the minimum of the cwnd
//# and rwnd.
fn hystart_ordinary_wire_minimum_window_bound() {
    for iss in [100, u32::MAX - 4000] {
        for window in [2000, 32_000] {
            let cfg = ConnectionConfig {
                congestion_algorithm: CongestionAlgorithm::Cubic, initial_window: InitialWindow::Iw10,
                nagle: false, ..config(32_000, 1000)
            };
            let (mut a, _) = primed_pair(cfg, iss);
            let (base, next) = (a.snd_una, a.receive.next());
            inject(&mut a, 90_000, next, base, ACK, window, &[]);
            a.write(&[0x55; 20_000]).unwrap();
            let budget = u32::from(window).min(a.congestion.cwnd());
            assert_eq!(outputs(&mut a, 100_000, base), (0..budget).step_by(1000).map(|n| (n, 1000)).collect::<Vec<_>>());
            assert_eq!((a.snd_nxt, a.transmit(100_000, &mut [0; 1500])), (base.wrapping_add(budget), Ok(None)));
        }
    }
}

#[test]
fn cork_more_timeout_nodelay_ack_release_and_timestamp_credit() {
    // Cork/MORE 200ms timeout in caller units (us & ns), OOM rollback, persistence.
    for (scale, socket_cork) in [(1u64, false), (1000, true)] {
        let cfg = ConnectionConfig {
            nagle: false,
            timebase: CallerTimebase { units_per_second: 1_000_000 * scale, ..Default::default() },
            ..config(64, 8)
        };
        let (mut a, _) = pair(cfg, u32::MAX - 3);
        a.set_cork(socket_cork);
        a.write_with_options(b"ab", !socket_cork, false).unwrap();
        let deadline = 30 + 200_000 * scale;
        assert_eq!((a.cork_deadline, a.next_deadline(), a.transmit(40, &mut [0; 64])), (Some(deadline), Some(deadline), Ok(None)));
        a.write_with_options(b"cd", true, false).unwrap();
        assert_eq!(a.cork_deadline, Some(deadline));
        a.timeout(deadline - 1).unwrap();
        assert_eq!(a.transmit(deadline - 1, &mut [0; 64]), Ok(None));
        a.timeout(deadline).unwrap();
        let before = (a.snd_nxt, a.cork_flush, a.next_deadline(), a.rack.counts().retransmitted);
        assert_eq!(a.transmit(deadline, &mut [0; 23]), Err(Error::OutputTooSmall));
        assert_eq!((a.snd_nxt, a.cork_flush, a.next_deadline(), a.rack.counts().retransmitted), before);
        let (hdr, pay) = send_pkt(&mut a, deadline);
        assert!(pay == b"abcd" && hdr.flags & PSH != 0 && a.cork == socket_cork && a.cork_deadline.is_none());
        a.write_with_options(b"e", true, false).unwrap();
        assert_eq!((a.transmit(deadline, &mut [0; 64]), a.cork_deadline), (Ok(None), Some(deadline + 200_000 * scale)));
    }

    // Full MSS under MORE vs explicit no-push; empty option write keeps MORE.
    let (mut a, _) = pair(config(64, 8), 100);
    a.set_nagle(false);
    a.write_with_options(b"abcdefghij", true, false).unwrap();
    let (hdr, pay) = send_pkt(&mut a, 40);
    assert!(pay == b"abcdefgh" && hdr.flags & PSH == 0 && a.transmit(40, &mut [0; 64]) == Ok(None));
    a.write(b"kl").unwrap();
    let (hdr, pay) = send_pkt(&mut a, 41);
    assert!(pay == b"ijkl" && hdr.flags & PSH != 0);

    let (mut a, _) = pair(config(64, 8), 100);
    a.set_nagle(false);
    a.write_with_push(b"ab", false).unwrap();
    assert_eq!((a.cork_deadline, a.next_deadline()), (None, Some(500_030)));
    a.write_with_options(b"cd", true, false).unwrap();
    a.write_with_options(b"", false, true).unwrap();
    assert!(a.more && !a.send.pushed(0, 4) && a.transmit(40, &mut [0; 64]) == Ok(None));
    a.set_cork(false);
    let (hdr, pay) = send_pkt(&mut a, 40);
    assert!(pay == b"abcd" && hdr.flags & PSH == 0);

    // NODELAY flushes one queued prefix without turning off CORK.
    let (mut a, _) = pair(config(64, 8), u32::MAX - 4);
    a.set_send_buffer(256);
    a.write(b"x").unwrap();
    packet(&mut a, 40);
    a.set_cork(true);
    a.write(b"ab").unwrap();
    assert_eq!(a.transmit(41, &mut [0; 64]), Ok(None));
    a.set_nagle(false);
    let released = a.cork_flush;
    a.write(b"cd").unwrap();
    assert_eq!(a.cork_flush, released);
    let before = (a.snd_nxt, a.cork_flush, a.cork_deadline);
    assert_eq!(a.transmit(42, &mut [0; 21]), Err(Error::OutputTooSmall));
    assert_eq!((a.snd_nxt, a.cork_flush, a.cork_deadline), before);
    let (hdr, pay) = send_pkt(&mut a, 42);
    assert!(pay == b"ab" && hdr.flags & PSH != 0 && a.cork && a.transmit(42, &mut [0; 64]) == Ok(None));
    a.set_nagle(false);
    assert_eq!(send_pkt(&mut a, 43).1, b"cd");
    a.write_with_options(b"ef", true, false).unwrap();
    assert_eq!(a.transmit(44, &mut [0; 64]), Ok(None));
    a.set_cork(false);
    let (hdr, pay) = send_pkt(&mut a, 44);
    assert!(pay == b"ef" && hdr.flags & PSH == 0);

    // Timestamp credit clipping does not make a partial payload a full MSS.
    let (mut a, _) = pair(ConnectionConfig { timestamps: true, timestamp_bytes_per_tick: 4, nagle: false, ..config(128, 64) }, 100);
    a.set_cork(true);
    a.write_with_options(b"abcdefghij", true, false).unwrap();
    assert_eq!(a.transmit(40, &mut [0; 64]), Ok(None));
    a.set_cork(false);
    assert_eq!(send_pkt(&mut a, 40).1.len(), 3);
    assert_eq!(a.transmit(40, &mut [0; 64]), Err(Error::TimestampBudgetExceeded));
    a.timeout(1000).unwrap();
    assert_eq!(send_pkt(&mut a, 1000).1.len(), 4);

    // ACK-driven MORE release vs persistent CORK.
    for (socket_cork, nagle) in [(false, false), (false, true), (true, false)] {
        let (mut a, _) = pair(config(64, 8), u32::MAX - 4);
        a.set_send_buffer(256);
        a.set_nagle(nagle);
        a.set_cork(socket_cork);
        a.write_with_options(b"abcdefghij", true, false).unwrap();
        let base = a.send_base;
        assert_eq!(outputs(&mut a, 40, base), vec![(0, 8)]);
        a.write_with_options(b"kl", true, false).unwrap();
        let next = a.receive.next();
        inject(&mut a, 50, next, base.wrapping_add(if nagle { 8 } else { 4 }), ACK, 64, &[]);
        if socket_cork {
            assert_eq!(a.transmit(50, &mut [0; 64]), Ok(None));
        } else {
            let before = (a.snd_nxt, a.cork_flush, a.next_deadline());
            assert_eq!(a.transmit(50, &mut [0; 23]), Err(Error::OutputTooSmall));
            assert_eq!((a.snd_nxt, a.cork_flush, a.next_deadline()), before);
            let (hdr, pay) = send_pkt(&mut a, 50);
            assert!(pay == b"ijkl" && hdr.flags & PSH == 0);
            a.write_with_options(b"m", true, false).unwrap();
            assert_eq!(a.transmit(51, &mut [0; 64]), Ok(None));
        }
    }
}

#[test]
fn eor_boundaries_retransmit_resize_persist_prr_tlp_and_rescue() {
    // Coalescing up to EOR, never crossing EOR on new data or retransmit (even after MSS shrink).
    let (mut a, _) = pair(config(64, 8), u32::MAX - 3);
    a.set_nagle(false);
    a.write_with_options(b"ab", true, false).unwrap();
    a.write_with_options(b"cd", true, true).unwrap();
    a.write_with_options(b"efghijk", true, true).unwrap();
    a.write(b"lmno").unwrap();
    let (base, next) = (a.send_base, a.receive.next());
    let (hdr, pay) = send_pkt(&mut a, 40);
    assert!(pay == b"abcd" && hdr.flags & PSH == 0);
    assert_eq!(outputs(&mut a, 40, base), vec![(4, 7), (11, 4)]);
    inject(&mut a, 50, next, base.wrapping_add(1), ACK, 64, &[]);
    a.retx_pending = true;
    let before = (a.snd_nxt, a.rack.counts().retransmitted, a.next_deadline());
    assert_eq!(a.transmit(60, &mut [0; 22]), Err(Error::OutputTooSmall));
    assert_eq!((a.snd_nxt, a.rack.counts().retransmitted, a.next_deadline()), before);
    let (hdr, pay) = send_pkt(&mut a, 60);
    assert!(pay == b"bcd" && hdr.sequence == base.wrapping_add(1).0);
    inject(&mut a, 70, next, base.wrapping_add(4), ACK, 64, &[]);
    a.lower_mss(5).unwrap();
    a.retx_pending = true;
    assert_eq!(send_pkt(&mut a, 71).1, b"efghi");
    inject(&mut a, 72, next, base.wrapping_add(9), ACK, 64, &[]);
    a.retx_pending = true;
    assert_eq!(send_pkt(&mut a, 73).1, b"jk");

    // Partial write sets EOR at accepted prefix; window clips local record.
    let (mut a, _) = pair(config(6, 8), u32::MAX - 2);
    a.set_nagle(false);
    assert_eq!(a.write_with_options(b"abcdefgh", true, true), Ok(6));
    let deadline = a.cork_deadline;
    assert_eq!(a.write_with_options(b"z", false, true), Err(Error::WouldBlock));
    assert!(a.more && a.cork_deadline == deadline);
    a.set_buffer_capacities(32, 6, usize::MAX).unwrap();
    a.write(b"ij").unwrap();
    let (next, base) = (a.receive.next(), a.send_base);
    inject(&mut a, 40, next, base, ACK, 3, &[]);
    a.set_cork(false);
    assert_eq!((outputs(&mut a, 40, base), a.transmit(40, &mut [0; 64])), (vec![(0, 3)], Ok(None)));
    inject(&mut a, 50, next, base.wrapping_add(3), ACK, 6, &[]);
    assert_eq!((send_pkt(&mut a, 50).1, outputs(&mut a, 50, base)), (b"def".to_vec(), vec![(6, 2)]));

    // Zero-window persist probe, reopen, shutdown FIN, and RTO under CORK/MORE + EOR.
    for more in [false, true] {
        let (mut a, _) = pair(config(64, 8), u32::MAX - 3);
        a.set_cork(!more);
        a.set_nagle(false);
        let (next, base) = (a.receive.next(), a.send_base);
        inject(&mut a, 40, next, base, ACK, 0, &[]);
        a.write_with_options(b"ab", more, true).unwrap();
        a.write_with_options(b"cd", more, true).unwrap();
        let deadline = a.cork_deadline.unwrap();
        a.timeout(deadline).unwrap();
        assert_eq!(a.transmit(deadline, &mut [0; 64]), Ok(None));
        let persist = a.persist_deadline.unwrap();
        a.timeout(persist).unwrap();
        assert_eq!(a.transmit(persist, &mut [0; 19]), Err(Error::OutputTooSmall));
        assert!(send_pkt(&mut a, persist).1.is_empty() && a.snd_nxt == base);
        let ack = a.snd_nxt;
        inject(&mut a, persist + 1, next, ack, ACK, 64, &[]);
        a.shutdown().unwrap();
        let (h1, p1) = send_pkt(&mut a, persist + 2);
        let (h2, p2) = send_pkt(&mut a, persist + 2);
        assert!(p1 == b"ab" && h1.flags & FIN == 0 && p2 == b"cd" && h2.flags & FIN != 0);
        let rto = a.rto_deadline.unwrap();
        a.timeout(rto).unwrap();
        assert_eq!(a.transmit(rto, &mut [0; 20]), Err(Error::OutputTooSmall));
        let (h3, p3) = send_pkt(&mut a, rto);
        assert!(p3 == b"ab" && h3.flags & FIN == 0);
    }

    // Flush respects cwnd, PRR credit, and TLP respects EOR boundary.
    let (mut a, _) = pair(config(64, 8), 100);
    a.set_cork(true);
    a.write(&[1; 32]).unwrap();
    a.set_nagle(false);
    let (base, cwnd) = (a.send_base, a.congestion.cwnd());
    assert_eq!(outputs(&mut a, 40, base).iter().map(|&(_, n)| n).sum::<usize>(), cwnd as usize);
    assert_eq!(a.transmit(40, &mut [0; 64]), Ok(None));

    let cfg = ConnectionConfig { sack: true, prr: true, initial_window: InitialWindow::Iw10, nagle: false, ..config(32_000, 1000) };
    let (mut a, _) = primed_pair(cfg, u32::MAX - 4999);
    a.write_with_options(&[0x55; 300], false, true).unwrap();
    a.write_with_options(&[0x55; 700], false, true).unwrap();
    a.write(&[0x55; 9000]).unwrap();
    let base = a.send_base;
    assert_eq!(outputs(&mut a, 100_000, base).iter().map(|&(_, n)| n).sum::<usize>(), 10_000);
    a.set_cork(true);
    for _ in 0..3 { strict_ack(&mut a, 200_000, 0, &[(7000, 10_000)]); }
    a.set_nagle(false);
    let (credit, before) = (a.prr.unwrap().credit(), a.prr.unwrap().counters());
    assert_eq!(a.transmit(200_000, &mut [0; 20]), Err(Error::OutputTooSmall));
    assert_eq!(a.prr.unwrap().counters(), before);
    let ranges = outputs(&mut a, 200_000, base);
    assert!(ranges[0] == (0, 300) && ranges.len() == credit as usize);
    assert!(ranges.iter().all(|&(o, l)| !(o < 300 && o + l as u32 > 300 || o < 1000 && o + l as u32 > 1000)));
    assert_eq!(a.transmit(200_000, &mut [0; 1500]), Ok(None));

    let (mut a, _) = tlp_baseline_pair(u32::MAX - 999);
    a.write(&[1; 1000]).unwrap();
    packet(&mut a, 100_000);
    a.set_cork(true);
    a.write_with_options(&[2; 300], true, true).unwrap();
    a.write_with_options(&[3; 200], true, true).unwrap();
    let pto = a.tlp_deadline.unwrap();
    a.timeout(pto).unwrap();
    assert!(a.tlp_pending && send_pkt(&mut a, pto).1 == vec![2; 300]);

    // SACK rescue selects final record after EOR, not a clipped prefix.
    let (mut a, mut b) = pair(sack_config(128), u32::MAX - 999);
    for r in 0..8 {
        a.write(&[1; 128]).unwrap();
        deliver(&mut a, &mut b, 40 + r * 2);
        deliver(&mut b, &mut a, 41 + r * 2);
        b.read(&mut [0; 128]).unwrap();
    }
    let base = a.send_base;
    a.write_with_options(&[2; 960], false, true).unwrap();
    a.write(&[3; 64]).unwrap();
    assert_eq!(outputs(&mut a, 100, base).iter().map(|&(_, n)| n).sum::<usize>(), 1024);
    let blocks = [(base.wrapping_add(128).0, base.wrapping_add(256).0), (base.wrapping_add(384).0, base.wrapping_add(768).0)];
    sack_ack(&mut a, 200, base, &blocks);
    packet(&mut a, 201);
    packet(&mut a, 202);
    assert_eq!(a.transmit(203, &mut [0; 1500]), Ok(None));
    sack_ack(&mut a, 210, base.wrapping_add(384), &[]);
    let before = a.sack_recovery.unwrap().rescue_rxt;
    assert_eq!(a.transmit(211, &mut [0; 83]), Err(Error::OutputTooSmall));
    assert_eq!(a.sack_recovery.unwrap().rescue_rxt, before);
    let (hdr, pay) = send_pkt(&mut a, 212);
    assert!(hdr.sequence == base.wrapping_add(960).0 && pay == vec![3; 64]);
    assert_eq!(a.sack_recovery.unwrap().rescue_rxt, Some(base.wrapping_add(1024)));
}

#[test]
fn eor_final_payload_fin_admission_pacing_and_timestamp_credit() {
    // Final payload+FIN bypasses Nagle and commits atomically on success.
    let (mut a, _) = pair(config(64, 8), u32::MAX - 3);
    assert!(a.config.nagle);
    a.write_with_options(b"abcd", false, true).unwrap();
    a.write(b"efgh").unwrap();
    a.shutdown().unwrap();
    let base = a.send_base;
    let (h1, p1) = send_pkt(&mut a, 40);
    assert!(p1 == b"abcd" && h1.flags & FIN == 0);
    let before = (a.snd_nxt, a.fin_sequence, a.state, a.now, a.next_deadline(), a.rack.pipe());
    assert_eq!(a.transmit(41, &mut [0; 23]), Err(Error::OutputTooSmall));
    assert_eq!((a.snd_nxt, a.fin_sequence, a.state, a.now, a.next_deadline(), a.rack.pipe()), before);
    let (h2, p2) = send_pkt(&mut a, 41);
    assert!(h2.sequence == base.wrapping_add(4).0 && p2 == b"efgh" && h2.flags & FIN != 0);
    assert_eq!((a.fin_sequence, a.snd_nxt, a.state, a.transmit(41, &mut [0; 64])),
        (Some(base.wrapping_add(8)), base.wrapping_add(9), State::FinWait1, Ok(None)));

    // Respects rwnd, cwnd, and PRR credit.
    for (window, reduce_cwnd, prr_credit) in [(4, false, None), (6, false, None), (8, false, None), (64, true, None), (64, false, Some(0))] {
        let (mut a, _) = pair(config(64, 8), 100);
        a.write_with_options(b"abcd", false, true).unwrap();
        a.write(b"efgh").unwrap();
        a.shutdown().unwrap();
        packet(&mut a, 40);
        a.snd_wnd = window;
        if reduce_cwnd { a.congestion.on_timeout(a.flight(), a.snd_nxt); assert_eq!(a.congestion.cwnd(), 8); }
        if let Some(credit) = prr_credit {
            let mut prr = Prr::new(a.rack.diagnostic_packet_counts().unacked);
            prr.acknowledge(credit, 0, 8, false);
            a.prr = Some(prr);
        }
        let before = (a.snd_nxt, a.fin_sequence, a.state, a.rack.pipe(), a.prr.map(|p| (p.counters(), p.credit())));
        assert_eq!(a.transmit(41, &mut [0; 64]), Ok(None));
        assert_eq!((a.snd_nxt, a.fin_sequence, a.state, a.rack.pipe(), a.prr.map(|p| (p.counters(), p.credit()))), before);
        a.prr = None;
        let (next, ack) = (a.receive.next(), a.snd_nxt);
        inject(&mut a, 42, next, ack, ACK, 64, &[]);
        let (hdr, pay) = send_pkt(&mut a, 43);
        assert!(pay == b"efgh" && hdr.flags & FIN != 0);
    }

    // Respects pacing.
    let (mut a, _) = pair(ConnectionConfig { prr: true, prr_pacing: true, ..config(64, 8) }, 100);
    a.write_with_options(b"abcd", false, true).unwrap();
    a.write(b"efgh").unwrap();
    a.shutdown().unwrap();
    packet(&mut a, 40);
    let deadline = a.pacing_deadline.unwrap();
    let before = (a.snd_nxt, a.fin_sequence, a.state, a.pacing_deadline, a.rack.pipe());
    assert_eq!(a.transmit(deadline - 1, &mut [0; 64]), Ok(None));
    assert_eq!((a.snd_nxt, a.fin_sequence, a.state, a.pacing_deadline, a.rack.pipe()), before);
    let (hdr, pay) = send_pkt(&mut a, deadline);
    assert!(pay == b"efgh" && hdr.flags & FIN != 0);

    // Respects timestamp credit.
    for budget in [6, 8, 9] {
        let (mut a, _) = pair(ConnectionConfig { timestamps: true, timestamp_bytes_per_tick: budget, ..config(64, 20) }, 100);
        assert_eq!(a.mss, 8);
        a.write_with_options(b"abcd", false, true).unwrap();
        a.write(b"efgh").unwrap();
        a.shutdown().unwrap();
        packet(&mut a, 1000);
        let before = (a.snd_nxt, a.fin_sequence, a.state, a.timestamp_tick, a.timestamp_bytes, a.now);
        assert_eq!(a.transmit(1001, &mut [0; 33]), Err(Error::OutputTooSmall));
        assert_eq!((a.snd_nxt, a.fin_sequence, a.state, a.timestamp_tick, a.timestamp_bytes, a.now), before);
        let (hdr, pay) = send_pkt(&mut a, 1001);
        assert_eq!((pay.as_slice(), hdr.flags & FIN != 0), (&b"efgh"[..(budget - 4).min(4) as usize], budget == 9));
        assert!(a.timestamp_bytes <= budget);
        if budget < 9 {
            assert_eq!(a.fin_sequence, None);
            assert_eq!(a.transmit(1001, &mut [0; 64]), if budget == 6 { Ok(None) } else { Err(Error::TimestampBudgetExceeded) });
            let (hdr, pay) = send_pkt(&mut a, 2000);
            assert!(pay == if budget == 6 { &b"gh"[..] } else { &[] } && hdr.flags & FIN != 0);
        }
    }
}

#[test]
fn pushed_queue_sws_writable_threshold_and_notsent_lowat() {
    // Pushed queue still respects sender SWS when window clips a longer queue, unless tail drains it.
    for (len, after_999) in [(5000usize, vec![]), (2999, vec![(2000u32, 999usize)])] {
        let (mut a, _) = pair(config(8000, 1000), 100);
        let (next, base, window) = (a.receive.next(), a.snd_una, (2000u32 >> a.peer_scale) as u16);
        inject(&mut a, 40, next, base, ACK, window, &[]);
        a.write(&vec![1; len]).unwrap();
        let end = a.acknowledged + a.send.len() as u64;
        a.finish_send(end, false, false, true);
        assert_eq!(outputs(&mut a, 50, base), [(0, 1000), (1000, 1000)]);
        inject(&mut a, 60, next, base.wrapping_add(999), ACK, window, &[]);
        assert_eq!(outputs(&mut a, 60, base), after_999);
        if len == 5000 {
            inject(&mut a, 70, next, base.wrapping_add(1000), ACK, window, &[]);
            assert_eq!(outputs(&mut a, 70, base), [(2000, 1000)]);
        }
    }

    // Writable needs free space >= half of usage (sk_stream_wspace >= sk_stream_min_wspace).
    let (mut a, _) = pair(config(3000, 1000), 100);
    a.take_events();
    assert_eq!(a.write(&[1; 4000]), Ok(3000));
    assert!(!a.stream_writable(None));
    for _ in 0..3 { packet(&mut a, 40); }
    let next = a.receive.next();
    let ack = a.send_base.wrapping_add(999);
    inject(&mut a, 50, next, ack, ACK, 32768, &[]);
    assert!(a.send_admission_room(None) == 999 && !a.stream_writable(None) && !a.take_events().writable && a.send_backpressured);
    let ack = a.send_base.wrapping_add(1);
    inject(&mut a, 51, next, ack, ACK, 32768, &[]);
    assert!(a.stream_writable(None) && a.take_events().writable && !a.send_backpressured);
    assert_eq!(a.write(&[2; 1500]), Ok(1000));

    // TCP_NOTSENT_LOWAT writability is half the mark, plus byte admission, TX, ACK, resize, flush & wrap.
    let (mut a, _) = pair(config(32768, 1000), 100);
    a.set_cork(true);
    assert!(a.stream_writable(Some(4000)) && !a.stream_writable(Some(0)));
    assert_eq!(a.write_with_options_and_notsent_lowat(&[1; 1999], true, false, Some(4000)), Ok(1999));
    assert!(a.stream_writable(Some(4000)) && !a.stream_writable(Some(3998)));
    assert_eq!(a.write_with_options_and_notsent_lowat(&[1; 1], true, false, Some(4000)), Ok(1));
    assert!(!a.stream_writable(Some(4000)) && a.stream_writable(Some(4001)) && a.stream_writable(None) && a.stream_writable(Some(u32::MAX)));
    assert_eq!((a.transport_info().notsent_bytes, a.send_admission_room(Some(4000))), (2000, 2000));
    a.set_cork(false);
    packet(&mut a, 40);
    assert!(a.transport_info().notsent_bytes == 1000 && a.stream_writable(Some(4000)) && !a.stream_writable(Some(2000)));
    let more = 21845 - a.send.len();
    assert_eq!(a.write_with_options(&vec![2; more], true, false), Ok(more));
    assert!(a.stream_writable(None));
    assert_eq!(a.write_with_options(&[2], true, false), Ok(1));
    assert!(!a.stream_writable(None) && !a.stream_writable(Some(u32::MAX)));

    let (mut a, _) = pair(config(32768, 1000), u32::MAX - 1999);
    a.set_cork(true);
    assert_eq!(a.send.storage_bytes(), 0);
    assert_eq!(a.write_with_options_and_notsent_lowat(&[1; 3999], true, false, Some(4000)), Ok(3999));
    let charge = a.send.storage_bytes();
    assert!(charge > 0 && charge <= SEND_RING_RESERVE && a.local_tx.as_ref().unwrap().live() == 1);
    assert_eq!(a.write_with_options_and_notsent_lowat(&[2; 9000], true, true, Some(4000)), Ok(1));
    assert_eq!((a.transport_info().notsent_bytes, a.send_admission_room(Some(4000)), a.send_admission_room(Some(3999))), (4000, 0, 0));
    assert_eq!(a.write_with_options_and_notsent_lowat(b"x", false, false, Some(4000)), Err(Error::WouldBlock));
    assert!(a.more && a.send.storage_bytes() == charge);
    a.set_cork(false);
    let (base, progress) = (a.send_base, a.send_progress());
    assert_eq!(a.transmit(40, &mut [0; 19]), Err(Error::OutputTooSmall));
    assert!(a.send_progress() == progress && a.send_admission_room(Some(4000)) == 0);
    assert_eq!(send_pkt(&mut a, 40).1.len(), 1000);
    assert_eq!(a.send_admission_room(Some(4000)), 1000);
    let next = a.receive.next();
    inject(&mut a, 41, next, base.wrapping_add(1000), ACK, 32768, &[]);
    a.set_buffer_capacities(65536, 32768, usize::MAX).unwrap();
    assert_eq!(a.send_admission_room(Some(4000)), 1000);
    let seq = send_pkt(&mut a, 42).0.sequence;
    assert_eq!(a.send_admission_room(Some(4000)), 2000);
    let now = a.rto_deadline.unwrap();
    a.timeout(now).unwrap();
    assert_eq!((send_pkt(&mut a, now).0.sequence, a.send_admission_room(Some(4000))), (seq, 2000));
    let una = a.snd_una;
    inject(&mut a, now, next, una, ACK, 0, &[]);
    a.flush().unwrap();
    assert_eq!((a.transport_info().notsent_bytes, a.send_admission_room(Some(4000))), (0, 4000));
    assert_eq!(a.write_with_options_and_notsent_lowat(b"abc", true, true, Some(1)), Ok(1));
    assert_eq!(a.send_admission_room(Some(1)), 0);
    a.close().unwrap();
    assert_eq!(a.write_with_options_and_notsent_lowat(b"x", true, false, Some(4000)), Err(Error::InvalidState));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9937#section-6.4
//= type=test
//= reason=With the initial-flight exemption disabled, general pacing bounds same-tick and idle bursts with both Reno and CUBIC and PRR disabled; failed encoding preserves fractional debt. Caller microsecond and nanosecond units are exercised.
//# It is RECOMMENDED that implementations use pacing to reduce the
//# burstiness of data traffic.
fn general_pacing_wire_fractional_burst_idle_and_failed_encode() {
    for (algorithm, scale) in [(CongestionAlgorithm::Reno, 1u64), (CongestionAlgorithm::Cubic, 1000)] {
        let cfg = ConnectionConfig {
            pacing: Some(PacingConfig { initial_window_burst: false, ..Default::default() }),
            prr: false, prr_pacing: false, congestion_algorithm: algorithm,
            initial_window: InitialWindow::Iw10,
            timebase: CallerTimebase { units_per_second: 1_000_000 * scale, ..Default::default() },
            nagle: false, ..config(65_536, 1000)
        };
        let (mut a, _) = pair(cfg, 0);
        assert!(a.pacing_enabled());
        a.rtt = RttEstimator::with_timebase(1_000_000, a.config.timebase);
        a.rtt.sample(1);
        a.write(&[0x55; 20_000]).unwrap();
        let (start, base) = (40 * scale, a.snd_una);
        let snap = (a.pacer, a.snd_nxt, a.now, a.rack.pipe(), a.pacing_deadline);
        assert_eq!(a.transmit(start, &mut [0; 19]), Err(Error::OutputTooSmall));
        assert_eq!((a.pacer, a.snd_nxt, a.now, a.rack.pipe(), a.pacing_deadline), snap);
        assert_eq!((outputs(&mut a, start, base).len(), a.pacing_deadline, a.next_deadline()), (2, Some(start + 1), Some(start + 1)));
        a.timeout(start + 1).unwrap();
        for t in [start + 1, start + 2, start + 3, start + 1000] {
            assert_eq!(outputs(&mut a, t, base).len(), 2);
        }
        assert!(a.snd_nxt.distance_from(base) == 10_000 && outputs(&mut a, start + 1001, base).is_empty());
        let (idle, high, seq) = (start + 2_000_000 * scale, a.snd_nxt, a.receive.next());
        inject(&mut a, idle, seq, high, ACK, 65_535, &[]);
        assert!(outputs(&mut a, idle, base).len() == 2 && a.transmit(idle, &mut [0; 1500]).unwrap().is_none());
        a.abort();
        assert_eq!(a.general_pacing_deadline(idle), None);
    }
}

#[test]
fn general_pacing_rate_cap_recovery_validation_and_saturation() {
    // Rate cap, pre-RTT fallback, debt preservation across rate changes.
    for scale in [1u64, 1000] {
        let cfg = ConnectionConfig {
            pacing: Some(PacingConfig { max_bytes_per_second: Some(1_000_000), max_burst_segments: 1, ..Default::default() }),
            prr: false, nagle: false, initial_window: InitialWindow::Iw10,
            timebase: CallerTimebase { units_per_second: 1_000_000 * scale, ..Default::default() },
            ..config(65_536, 1000)
        };
        let (mut a, _) = pair(cfg, 0);
        a.rtt = RttEstimator::with_timebase(1_000_000, a.config.timebase);
        a.write(&[0x55; 10_000]).unwrap();
        let start = 40 * scale;
        packet(&mut a, start);
        let due = start + 80_000 * scale;
        assert_eq!(a.pacing_deadline, Some(due));
        a.rtt.sample(scale);
        let debt = a.pacer;
        assert!(a.transmit(start, &mut [0; 1500]).unwrap().is_none() && a.pacer == debt);
        let snap = (a.pacer, a.snd_nxt, a.now, a.pacing_deadline);
        assert_eq!(a.transmit(due, &mut [0; 19]), Err(Error::OutputTooSmall));
        assert_eq!((a.pacer, a.snd_nxt, a.now, a.pacing_deadline), snap);
        packet(&mut a, due);
        let next = due + 1000 * scale;
        assert!(a.pacing_deadline == Some(next) && a.transmit(next - 1, &mut [0; 1500]).unwrap().is_none());
        packet(&mut a, next);
        assert_eq!(a.pacing_deadline, Some(next + 1000 * scale));
    }

    // Recovery control bypass & HyStart L=inf with general pacing.
    for rack in [false, true] {
        let mut a = rack_flight(0);
        a.config.pacing = Some(PacingConfig { max_burst_segments: 1, ..Default::default() });
        a.config.rack = rack;
        strict_ack(&mut a, 200_000, 0, &[(7000, 10_000)]);
        let before = a.prr.unwrap();
        assert_eq!((prr_packet(&mut a, 200_000).1, a.prr.unwrap().counters().2), (1000, before.counters().2 + 1));
        let (deadline, debt, credit) = (a.pacing_deadline.unwrap(), a.pacer, a.prr.unwrap().counters());
        a.retx_pending = true;
        a.immediate_ack();
        assert!(send_pkt(&mut a, 200_000).1.is_empty() && a.pacer == debt && a.prr.unwrap().counters() == credit);
        assert!(a.transmit(deadline - 1, &mut [0; 1500]).unwrap().is_none());
        assert_eq!((a.transmit(deadline, &mut [0; 19]), a.pacer), (Err(Error::OutputTooSmall), debt));
        prr_packet(&mut a, deadline);
        let debt = a.pacer;
        a.write(&[0x55; 6000]).unwrap();
        strict_ack(&mut a, deadline, 10_000, &[]);
        assert!(a.prr.is_none() && a.pacer == debt && a.transmit(deadline, &mut [0; 1500]).unwrap().is_none());
        let (due, base) = (a.general_pacing_deadline(deadline).unwrap(), a.snd_una);
        assert_eq!(outputs(&mut a, due, base).len(), 1);
    }

    let cfg = ConnectionConfig {
        congestion_algorithm: CongestionAlgorithm::Cubic, initial_window: InitialWindow::Iw10,
        pacing: Some(PacingConfig::default()), prr: false, nagle: false, ..config(32_000, 1000)
    };
    let (mut a, _) = primed_pair(cfg, 100);
    let base = a.snd_una;
    a.write(&[0x55; 20_000]).unwrap();
    let mut now = 100_000;
    for _ in 0..10 { packet(&mut a, now); now = a.general_pacing_deadline(now).unwrap_or(now); }
    hystart_wire_ack(&mut a, now + 100_000, base.wrapping_add(10_000), ACK);
    assert_eq!(a.congestion.cwnd(), 20_000);

    // Config validation.
    for pacing in [
        PacingConfig { rate_gain_percent: 0, ..Default::default() },
        PacingConfig { max_bytes_per_second: Some(0), ..Default::default() },
        PacingConfig { max_burst_segments: 0, ..Default::default() },
        PacingConfig { max_burst_segments: u32::MAX, ..Default::default() },
    ] {
        let cfg = ConnectionConfig { pacing: Some(pacing), ..Default::default() };
        assert!(matches!(Connection::active(tuple(), cfg.clone(), 0, 0), Err(Error::InvalidArgument)));
        let ep_cfg = crate::EndpointConfig { connection: cfg, ..Default::default() };
        assert!(matches!(crate::Endpoint::new(ep_cfg, [1; 32], 0, |_| true), Err(crate::EndpointError::Connection(Error::InvalidArgument))));
    }

    // Saturated clock preserves burst bound and send time.
    let cfg = ConnectionConfig {
        pacing: Some(PacingConfig { max_bytes_per_second: Some(1), ..Default::default() }),
        initial_window: InitialWindow::Iw10, nagle: false, ..config(1024, 1)
    };
    let (mut a, _) = pair(cfg, 0);
    a.write(b"abcdef").unwrap();
    let base = a.snd_una;
    assert_eq!((outputs(&mut a, u64::MAX, base).len(), a.last_sent, a.pacing_deadline), (2, u64::MAX, Some(u64::MAX)));
    assert!(outputs(&mut a, u64::MAX, base).is_empty());
    a.immediate_ack();
    let debt = a.pacer;
    assert!(send_pkt(&mut a, u64::MAX).1.is_empty() && a.pacer == debt);
}

fn startup_paced_pair(mut cfg: ConnectionConfig, iss: u32) -> (Connection, Connection) {
    cfg.pacing = Some(PacingConfig::default());
    cfg.prr = false;
    cfg.prr_pacing = false;
    cfg.nagle = false;
    let scale = cfg.timebase.units_per_second / 1_000_000;
    let mut a = Connection::active(tuple(), cfg.clone(), iss, 0).unwrap();
    let syn = packet(&mut a, 0);
    let mut b = Connection::passive(reverse(tuple()), cfg, 900, 50_000 * scale, &wire::parse(ip(tuple()), &syn).unwrap()).unwrap();
    deliver(&mut b, &mut a, 100_000 * scale);
    deliver(&mut a, &mut b, 100_001 * scale);
    assert!(a.state() == State::Established && a.initial_pacing_open);
    (a, b)
}

#[test]
fn initial_pacing_burst_iw_window_reopen_caps_and_reserved_output() {
    for (alg, policy, mss, scale) in [
        (CongestionAlgorithm::Reno, InitialWindow::Rfc5681, 500, 1u64),
        (CongestionAlgorithm::Reno, InitialWindow::Iw10, 1460, 1000),
        (CongestionAlgorithm::Cubic, InitialWindow::Rfc5681, 9000, 1000),
        (CongestionAlgorithm::Cubic, InitialWindow::Iw10, 1000, 1),
    ] {
        let cfg = ConnectionConfig {
            congestion_algorithm: alg, initial_window: policy,
            timebase: CallerTimebase { units_per_second: 1_000_000 * scale, ..Default::default() },
            ..config(131072, mss)
        };
        let (mut a, _) = startup_paced_pair(cfg, u32::MAX - 4999);
        let (start, iw, base) = (100_001 * scale, a.initial_window(), a.snd_nxt);
        a.write(&vec![7; (iw * 2) as usize]).unwrap();
        let before = (a.snd_nxt, a.pacer, a.initial_pacing_open);
        assert_eq!(a.transmit(start, &mut [0; 19]), Err(Error::OutputTooSmall));
        assert_eq!((a.snd_nxt, a.pacer, a.initial_pacing_open), before);
        let sent = outputs(&mut a, start, base);
        assert_eq!(sent.iter().map(|p| p.1).sum::<usize>(), iw as usize);
        assert_eq!((a.snd_nxt, a.congestion.cwnd()), (base.wrapping_add(iw), iw));
        assert!(outputs(&mut a, start, base).is_empty() && a.general_pacing_deadline(start).is_some());
    }

    // Partial writes, window reopen, and explicit caps/opt-out.
    let (mut a, _) = startup_paced_pair(ConnectionConfig { initial_window: InitialWindow::Iw10, ..config(65536, 1000) }, 100);
    let (start, seq, base, scale) = (100_001, a.receive.next(), a.snd_una, a.peer_scale);
    inject(&mut a, start, seq, base, ACK, (3000u32 >> scale) as u16, &[]);
    a.write(&[7; 2000]).unwrap();
    assert_eq!(outputs(&mut a, start, base).len(), 2);
    a.write(&[8; 18000]).unwrap();
    assert_eq!(outputs(&mut a, start, base).len(), 1);
    inject(&mut a, start + 1, seq, base, ACK, (6000u32 >> scale) as u16, &[]);
    assert_eq!(outputs(&mut a, start + 1, base).len(), 3);
    inject(&mut a, start + 2, seq, base, ACK, (60000u32 >> scale) as u16, &[]);
    assert_eq!((outputs(&mut a, start + 2, base).len(), a.snd_nxt.distance_from(base)), (4, 10000));
    assert!(outputs(&mut a, start + 2, base).is_empty());

    for capped in [false, true] {
        let (mut a, _) = startup_paced_pair(ConnectionConfig { initial_window: InitialWindow::Iw10, ..config(65536, 1000) }, 100);
        let p = a.config.pacing.as_mut().unwrap();
        if capped { p.max_bytes_per_second = Some(10000); } else { p.initial_window_burst = false; }
        a.write(&[7; 20000]).unwrap();
        let base = a.snd_una;
        assert!(outputs(&mut a, start, base).len() == 2 && a.general_pacing_deadline(start).is_some());
    }

    // Reserved output uses physical commit time without consuming rate debt during selection.
    let (mut a, _) = startup_paced_pair(ConnectionConfig { initial_window: InitialWindow::Iw10, ..config(65536, 1000) }, u32::MAX - 4999);
    a.write(&[7; 20000]).unwrap();
    let (mut bytes, now, base) = ([0; 1500], 100_001, a.snd_nxt);
    for i in 0..10 {
        let n = a.transmit_selected(if i == 0 { now } else { now + 500_000 }, &mut bytes, true).unwrap().unwrap();
        assert_eq!(wire::parse(ip(tuple()), &bytes[..n]).unwrap().header.sequence, base.wrapping_add(i * 1000).0);
        let mut d = a.last_departure.unwrap();
        let before = a.pacer;
        assert!(d.initial_burst && a.reserved_pacing_deadline(now + 500_000, &d).is_none() && a.pacer == before);
        a.accept_reserved_output(now + 500_000, &mut d, 0, 1000, true).unwrap();
    }
    assert!(a.snd_nxt.distance_from(base) == 10000 && a.general_pacing_deadline(now + 500_000).is_some() && a.last_sent == now + 500_000);
}

#[test]
fn initial_pacing_burst_closes_on_ack_idle_rto_mss_syn_timeout_and_ecn() {
    let iw10 = |ecn, alg| ConnectionConfig {
        congestion_algorithm: alg, initial_window: InitialWindow::Iw10, ecn, ..config(65536, 1000)
    };
    let start = 100_001;

    // ACK closes allowance and preserves finite L16 HyStart provenance.
    let (mut a, _) = startup_paced_pair(iw10(false, CongestionAlgorithm::Cubic), 100);
    let (base, next, win) = (a.snd_una, a.receive.next(), (a.snd_wnd >> a.peer_scale) as u16);
    a.write(&[7; 30000]).unwrap();
    assert_eq!(outputs(&mut a, start, base).len(), 10);
    inject(&mut a, start + 100_000, next, base.wrapping_add(10000), ACK, win, &[]);
    assert!(!a.initial_pacing_open && a.congestion.cwnd() == 20000);
    assert!(outputs(&mut a, start + 100_000, base).len() == 2 && outputs(&mut a, start + 100_000, base).is_empty());
    let high = a.snd_nxt;
    inject(&mut a, start + 200_000, next, high, ACK, win, &[]);
    assert!(!a.initial_pacing_open && outputs(&mut a, start + 200_000, base).len() == 2);

    // Idle & RTO do not refill.
    let (mut a, _) = startup_paced_pair(iw10(false, CongestionAlgorithm::Reno), 100);
    let (base, next, win) = (a.snd_una, a.receive.next(), (a.snd_wnd >> a.peer_scale) as u16);
    a.write(&[7; 2000]).unwrap();
    outputs(&mut a, start, base);
    let end = a.snd_nxt;
    inject(&mut a, start + 100_000, next, end, ACK, win, &[]);
    a.write(&[7; 20000]).unwrap();
    assert!(outputs(&mut a, start + 2_000_000, base).len() == 2 && !a.initial_pacing_open);

    let (mut a, _) = startup_paced_pair(iw10(false, CongestionAlgorithm::Reno), 100);
    let base = a.snd_una;
    a.write(&[7; 20000]).unwrap();
    outputs(&mut a, start, base);
    let due = a.rto_deadline.unwrap();
    a.timeout(due).unwrap();
    let old = a.snd_nxt;
    assert!(!a.initial_pacing_open && outputs(&mut a, due, base).len() == 1 && a.snd_nxt == old);

    // Path MSS decrease repair uses ordinary rate credit.
    let (mut a, _) = startup_paced_pair(iw10(false, CongestionAlgorithm::Reno), 100);
    let base = a.snd_una;
    a.write(&[7; 4000]).unwrap();
    assert_eq!(outputs(&mut a, start, base).len(), 4);
    a.lower_mss(500).unwrap();
    a.write(&[7; 16000]).unwrap();
    assert!(a.retx_pending && a.initial_pacing_room() == 0 && outputs(&mut a, start, base).is_empty());
    let due = a.general_pacing_deadline(start).unwrap();
    assert!(due > start && outputs(&mut a, due - 1, base).is_empty());
    assert_eq!((outputs(&mut a, due, base), a.initial_pacing_open), (vec![(0, 500)], false));

    // SYN timeout disables initial burst; zero-window persist probe preserves it.
    let cfg = ConnectionConfig { pacing: Some(PacingConfig::default()), initial_window: InitialWindow::Iw10, nagle: false, ..config(65536, 1000) };
    let mut a = Connection::active(tuple(), cfg.clone(), 100, 0).unwrap();
    packet(&mut a, 0);
    let due = a.rto_deadline.unwrap();
    a.timeout(due).unwrap();
    assert!(!a.initial_pacing_open);
    let syn = packet(&mut a, due);
    let mut b = Connection::passive(reverse(tuple()), cfg, 900, due + 1, &wire::parse(ip(tuple()), &syn).unwrap()).unwrap();
    deliver(&mut b, &mut a, due + 100_000);
    deliver(&mut a, &mut b, due + 100_001);
    a.write(&[7; 20000]).unwrap();
    let base = a.snd_una;
    assert_eq!(outputs(&mut a, due + 100_002, base).len(), 2);

    let (mut a, _) = startup_paced_pair(iw10(false, CongestionAlgorithm::Reno), 100);
    let (next, base) = (a.receive.next(), a.snd_una);
    inject(&mut a, start, next, base, ACK, 0, &[]);
    a.write(&[7; 20000]).unwrap();
    let due = a.persist_deadline.unwrap();
    a.timeout(due).unwrap();
    assert!(outputs(&mut a, due, base).is_empty() && a.initial_pacing_open);
    inject(&mut a, due + 100_000, next, base, ACK, 60000, &[]);
    assert_eq!(outputs(&mut a, due + 100_000, base).len(), 10);

    // ECN feedback reinstates ordinary pacing without PRR.
    let (mut a, _) = startup_paced_pair(iw10(true, CongestionAlgorithm::Cubic), 100);
    assert!(a.transport_info().ecn_negotiated);
    let (base, next, win) = (a.snd_una, a.receive.next(), (a.snd_wnd >> a.peer_scale) as u16);
    a.write(&[7; 2000]).unwrap();
    assert_eq!(outputs(&mut a, start, base).len(), 2);
    a.write(&[7; 18000]).unwrap();
    inject(&mut a, start, next, base, ACK | ECE, win, &[]);
    assert!(a.congestion.in_ecn_response(a.snd_una) && a.prr.is_none() && a.congestion.cwnd() == 7000);
    assert!(a.initial_pacing_room() == 0 && outputs(&mut a, start, base).is_empty());
    let due = a.general_pacing_deadline(start).unwrap();
    assert_eq!(outputs(&mut a, due, base).len(), 1);
}
