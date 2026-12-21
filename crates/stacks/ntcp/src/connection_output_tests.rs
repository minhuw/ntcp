use super::*;
use crate::connection::test_support::drain_wire;

fn outputs(a: &mut Connection, now: u64, base: Seq) -> Vec<(u32, usize)> {
    drain_wire(a, now, 65535, 2000).into_iter().filter(|&(_, l, _)| l != 0).map(|(s, l, _)| (Seq(s).distance_from(base), l)).collect()
}
fn send_pkt(a: &mut Connection, now: u64) -> (Header, Vec<u8>) { let b = packet(a, now); let s = wire::parse(ip(tuple()), &b).unwrap(); (s.header, s.payload.to_vec()) }
fn no_tx(a: &mut Connection, now: u64) { assert_eq!(a.transmit(now, &mut [0; 1500]), Ok(None)); }
fn small_tx(a: &mut Connection, now: u64, n: usize) { assert_eq!(a.transmit(now, &mut vec![0; n]), Err(Error::OutputTooSmall)); }
fn ack_w(a: &mut Connection, now: u64, ack: Seq, w: u16) { let s = a.receive.next(); inject(a, now, s, ack, ACK, w, &[]); }
fn ack_cur(a: &mut Connection, now: u64, ack: Seq) { let w = (a.snd_wnd >> a.peer_scale) as u16; ack_w(a, now, ack, w); }
fn fire_rto(a: &mut Connection) -> u64 { let d = a.rto_deadline.unwrap(); a.timeout(d).unwrap(); d }
fn cubic_cfg(buf: usize, mss: u16, sack: bool, rack: bool) -> ConnectionConfig {
    ConnectionConfig { congestion_algorithm: CongestionAlgorithm::Cubic, initial_window: InitialWindow::Iw10, sack, rack, nagle: false, ..config(buf, mss) }
}
fn cubic_passive_pair(iss: u32) -> Connection {
    let cfg = ConnectionConfig { prr: true, nagle: true, ..cubic_cfg(65_536, 1000, true, true) };
    let mut b = Connection::active(reverse(tuple()), cfg.clone(), 900, 0).unwrap(); let syn = packet(&mut b, 0);
    let mut a = Connection::passive(tuple(), cfg, iss, 0, &wire::parse(ip(reverse(tuple())), &syn).unwrap()).unwrap();
    let sa = packet(&mut a, 0); b.input(10_000, &wire::parse(ip(tuple()), &sa).unwrap()).unwrap(); deliver(&mut b, &mut a, 10_000); a
}
fn hw_ack_ew(a: &mut Connection, now: u64, ack: Seq, flags: u8, echo: u32, window: u16) {
    let mut opts = [1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0]; opts[4..8].copy_from_slice(&(a.ts_recent.wrapping_add(1)).to_be_bytes()); opts[8..].copy_from_slice(&echo.to_be_bytes());
    let (meta, mut b) = (ip(reverse(a.tuple())), [0; 64]);
    let h = Header { source_port: a.tuple.remote.port(), destination_port: a.tuple.local.port(), sequence: a.receive.next().0, acknowledgment: ack.0, flags, ae: false, window, urgent_pointer: 0 };
    let n = wire::encode(meta, h, if a.timestamps { &opts } else { &[] }, &[], &mut b).unwrap(); a.input(now, &wire::parse(meta, &b[..n]).unwrap()).unwrap();
}
fn hw_ack(a: &mut Connection, now: u64, ack: Seq, flags: u8) { hw_ack_ew(a, now, ack, flags, u32::MAX, (a.snd_wnd >> a.peer_scale) as u16); }
fn hw_round(a: &mut Connection, sent: u64, delay: u64) {
    let (base, mss) = (a.snd_una, a.mss as u32); a.write(&vec![0x55; 10 * a.mss]).unwrap();
    let (before, nxt) = (alloc::format!("{:?}", a.congestion), a.snd_nxt);
    small_tx(a, sent, 20); assert!(a.snd_nxt == nxt && alloc::format!("{:?}", a.congestion) == before && outputs(a, sent, base).len() == 10 && a.snd_nxt == base.wrapping_add(10 * mss));
    let mut exp = a.rtt.clone(); exp.sample(delay);
    for n in 1..=10 {
        let (st, w) = (a.congestion.startup_state(), ((a.snd_wnd >> a.peer_scale) as u16) - 1);
        hw_ack_ew(a, sent + delay, a.snd_una, ACK, u32::MAX, w); assert_eq!(a.congestion.startup_state(), st);
        hw_ack(a, sent + delay, base.wrapping_add(n * mss), ACK);
        if n < 10 && let Some(s) = a.congestion.startup_state() { assert_eq!((s.0, s.3), (n as u8, Some(base.wrapping_add(10 * mss)))); }
    }
    assert_eq!((a.rtt.srtt(), a.rtt.variance(), a.rtt.rto()), (exp.srtt(), exp.variance(), exp.rto()));
}
fn startup_paced(mut cfg: ConnectionConfig, iss: u32) -> (Connection, Connection) {
    (cfg.pacing, cfg.prr, cfg.prr_pacing, cfg.nagle) = (Some(PacingConfig::default()), false, false, false); let scale = cfg.timebase.units_per_second / 1_000_000;
    let mut a = Connection::active(tuple(), cfg.clone(), iss, 0).unwrap(); let syn = packet(&mut a, 0);
    let mut b = Connection::passive(reverse(tuple()), cfg, 900, 50_000 * scale, &wire::parse(ip(tuple()), &syn).unwrap()).unwrap();
    deliver(&mut b, &mut a, 100_000 * scale); deliver(&mut a, &mut b, 100_001 * scale); assert!(a.state() == State::Established && a.initial_pacing_open); (a, b)
}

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

//= https://www.rfc-editor.org/rfc/rfc2018#section-5.1
//= type=test
//= reason=Matrix asserts exact per-ACK recovery segment limits and empty output upon credit exhaustion across RFC 6675 SACK, RACK, PRR, and NewReno recovery.
//# Further, during recovery the data
//# sender limits the number of segments sent in response to each ACK.

//= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
//= type=test
//= reason=Tests per-connection cwnd and rwnd state and asserts min(cwnd, rwnd) governs data transmission for both rwnd < cwnd (w=8, cwnd=16) and rwnd > cwnd (w=128, cwnd=16->20).
//# To implement these algorithms, two variables are
//# added to the TCP per-connection state.  The congestion window (cwnd)
//# is a sender-side limit on the amount of data the sender can transmit
//# into the network before receiving an acknowledgment (ACK), while the
//# receiver's advertised window (rwnd) is a receiver-side limit on the
//# amount of outstanding data.  The minimum of cwnd and rwnd governs
//# data transmission.
#[test]
fn ordinary_output_policy_matrix() {
    for iss in [0, u32::MAX - 4999] {
        let (mut a, _) = primed_pair(ConnectionConfig { prr: true, initial_window: InitialWindow::Iw10, ..config(65_536, 1000) }, iss);
        let base = a.snd_una; a.write(&[0x55; 10_000]).unwrap(); assert_eq!(outputs(&mut a, 40, base).len(), 10);
        for _ in 0..3 { ack_cur(&mut a, 50, base); } let b = a.prr.unwrap(); assert!(!a.sack_send && (b.counters(), b.credit()) == ((10, 1, 0), 1));
        a.lower_mss(250).unwrap(); assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit(), outputs(&mut a, 50, base), a.prr.unwrap().counters()), (b.counters(), b.credit(), vec![(0, 250)], (10, 1, 1)));
        ack_cur(&mut a, 51, base); assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit()), ((10, 2, 1), 1));
        for (now, adv) in [(52, 1000), (53, 1250)] { ack_cur(&mut a, now, base.wrapping_add(adv)); assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit()), ((10, 3, 1), 2)); }
        assert_eq!(prr_packet(&mut a, 53).1, 250);

        let mut a = rack_flight(iss); strict_ack(&mut a, 200_000, 0, &[(7000, 10_000)]); assert_eq!(prr_packet(&mut a, 200_000).1, 1000);
        let b = a.prr.unwrap(); a.lower_mss(250).unwrap(); assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit()), (b.counters(), b.credit()));
        strict_ack(&mut a, 200_001, 1000, &[(7000, 10_000)]); let base = a.snd_una; assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit()), ((10, 4, 1), 4));
        let r = outputs(&mut a, 200_001, base); assert!(r.len() == 4 && r.iter().all(|&(_, l)| l == 250) && (a.prr.unwrap().counters(), a.prr.unwrap().credit()) == ((10, 4, 5), 0));

        let mut a = rack_flight(iss); strict_ack(&mut a, 200_000, 0, &[(7000, 8000)]); a.timeout(225_000).unwrap();
        let b = a.prr.unwrap(); assert_eq!(b.counters().2, 0); a.lower_mss(250).unwrap(); assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit()), (b.counters(), b.credit()));
        a.prr.as_mut().unwrap().acknowledge(1, 5, 5, false); assert_eq!((a.prr.unwrap().credit(), prr_packet(&mut a, 225_000).1), (1, 250));
        a.prr.as_mut().unwrap().acknowledge(1, 6, 4, false); let base = a.snd_una; assert!(a.prr.unwrap().credit() == 0 && outputs(&mut a, 225_000, base).is_empty());
    }
    for ecn in [false, true] {
        for iss in [100, u32::MAX - 20] {
            for w in [8, 128] {
                let (mut a, _) = pair(ConnectionConfig { ecn, ..config(128, 4) }, iss); let base = a.snd_una;
                ack_w(&mut a, 35, base, w); a.write(&[1; 64]).unwrap(); let init = u32::from(w).min(16);
                assert_eq!((outputs(&mut a, 40, base), a.flight()), ((0..init).step_by(4).map(|n| (n, 4)).collect(), init));
                ack_w(&mut a, 50, base.wrapping_add(4), w); let bud = u32::from(w).min(20) - (init - 4);
                assert_eq!((a.congestion.cwnd(), outputs(&mut a, 51, base)), (20, (init..init + bud).step_by(4).map(|n| (n, 4)).collect()));
            }
            let (mut a, _) = primed_pair(ConnectionConfig { ecn, initial_window: InitialWindow::Iw10, ..config(128, 4) }, iss); let base = a.snd_una;
            ack_w(&mut a, 35, base, 128); a.write(&[2; 64]).unwrap(); assert_eq!(outputs(&mut a, 40, base).len(), 10);
            for _ in 0..3 { ack_w(&mut a, 50, base, 128); } assert_eq!(outputs(&mut a, 51, base), [(0, 4)]);
            let end = a.snd_nxt; ack_w(&mut a, 60, end, 128); assert_eq!((a.congestion.cwnd(), a.congestion.ssthresh(), outputs(&mut a, 61, base)), (8, 20, vec![(40, 4), (44, 4)]));
            ack_w(&mut a, 70, end.wrapping_add(4), 128); assert_eq!((a.congestion.cwnd(), outputs(&mut a, 71, base)), (8, vec![(48, 4)]));
            ack_w(&mut a, 80, end.wrapping_add(8), 128); assert_eq!((a.congestion.cwnd(), outputs(&mut a, 81, base)), (12, vec![(52, 4), (56, 4)]));
        }
    }
    for iss in [100, u32::MAX - 4999] {
        for w in [16, 24] {
            let (mut a, _) = primed_pair(config(128, 4), iss); let base = a.snd_una; ack_w(&mut a, 35, base, w); a.write(&[1; 40]).unwrap(); assert_eq!(outputs(&mut a, 40, base).len(), 4);
            for i in 0..2 { ack_w(&mut a, 50 + i, base, w); assert_eq!((outputs(&mut a, 50 + i, base), a.congestion.cwnd()), (if w == 24 { vec![(16 + i as u32 * 4, 4)] } else { vec![] }, 16)); }
        }
        let mut a = sack_flight(128, iss, 12); let base = a.snd_una; let r = [(128, 256), (512, 1152)].map(|(l, r)| (base.wrapping_add(l).0, base.wrapping_add(r).0));
        a.write(&[9; 128]).unwrap(); sack_ack(&mut a, 200, base, &r); assert_eq!((outputs(&mut a, 201, base), a.sack_recovery.unwrap().pipe), (vec![(0, 128), (256, 128), (384, 128)], a.congestion.cwnd()));
        sack_ack(&mut a, 210, base.wrapping_add(256), &r[1..]); assert_eq!(outputs(&mut a, 211, base), [(1536, 128)]);

        let mut a = rack_flight(iss); a.config.prr = false; let base = a.snd_una; strict_ack(&mut a, 200_000, 0, &[(7000, 10_000)]);
        assert_eq!((outputs(&mut a, 200_000, base), a.rack.pipe()), ((0..5).map(|i| (i * 1000, 1000)).collect(), a.congestion.cwnd()));
        let mut a = rack_flight(iss); a.config.rack = false; let base = a.snd_una; strict_ack(&mut a, 200_000, 0, &[(7000, 10_000)]);
        assert_eq!((outputs(&mut a, 200_000, base), a.prr.unwrap().counters()), (vec![(0, 1000), (1000, 1000), (2000, 1000)], (10, 3, 3)));
        let mut a = rack_flight(iss); let base = a.snd_una; strict_ack(&mut a, 200_000, 0, &[(7000, 8000)]); a.timeout(225_000).unwrap();
        assert_eq!((outputs(&mut a, 225_000, base), a.prr.unwrap().counters()), (vec![(0, 1000)], (9, 0, 1)));
        strict_ack(&mut a, 226_000, 0, &[(7000, 9000)]); assert_eq!((a.prr.unwrap().credit(), outputs(&mut a, 226_000, base), a.prr.unwrap().counters()), (1, vec![(1000, 1000)], (9, 1, 2)));
        strict_ack(&mut a, 227_000, 0, &[(7000, 9000)]); assert!(outputs(&mut a, 227_000, base).is_empty());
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
        let (mut a, _) = tlp_baseline_pair(iss); let base = a.snd_una; a.write(&[1; 6000]).unwrap();
        assert_eq!(outputs(&mut a, 100_000, base), (0..4).map(|i| (i * 1000, 1000)).collect::<Vec<_>>());
        let pto = a.tlp_deadline.unwrap(); assert!(a.flight() == a.congestion.cwnd() && a.prr.is_none()); a.timeout(pto).unwrap();
        assert_eq!((outputs(&mut a, pto, base), a.flight(), a.tlp_end, a.tlp_flight),
            (vec![(4000, 1000)], a.congestion.cwnd() + 1000, Some((base.wrapping_add(4000), base.wrapping_add(5000), false)), Some(base.wrapping_add(5000))));
        assert!(!a.tlp_pending && a.loss_timer.unwrap().0 == LossTimer::Rto && outputs(&mut a, pto + 1, base).is_empty());

        let (mut a, _) = tlp_baseline_pair(iss); let base = a.snd_una; a.write(&[1; 6000]).unwrap(); assert_eq!(outputs(&mut a, 100_000, base).len(), 4);
        let w = (4000 >> a.peer_scale) as u16; ack_w(&mut a, 200_000, base, w); let pto = a.tlp_deadline.unwrap(); a.timeout(pto).unwrap();
        assert_eq!((outputs(&mut a, pto, base), a.flight()), (vec![(3000, 1000)], 4000));

        let (mut a, _) = pair(config(128, 8), iss); a.scaling = false; let base = a.snd_una; a.write(b"abcdefghijkl").unwrap(); packet(&mut a, 40); let high = a.snd_nxt;
        ack_w(&mut a, 50, base, 3); assert!(outputs(&mut a, 51, base).is_empty()); let rto = fire_rto(&mut a); assert_eq!((outputs(&mut a, rto, base), a.snd_nxt), (vec![(0, 3)], high));
        ack_w(&mut a, rto + 1, base, 0); assert!(outputs(&mut a, rto + 1, base).is_empty());
        let p = a.loss_timer.unwrap().1; a.timeout(p).unwrap(); assert_eq!((outputs(&mut a, p, base), a.snd_nxt, outputs(&mut a, p + 1, base)), (vec![(0, 1)], high, vec![]));

        for beyond in [false, true] {
            let (mut a, _) = pair(config(65_536, 8), iss); a.config.retransmit_beyond_window = beyond; assert!(a.scaling && a.peer_scale == 1);
            a.write(b"abcdefghijklmnop").unwrap(); packet(&mut a, 40); packet(&mut a, 40); let una = a.snd_una;
            let orig = a.rack.original_retry_span(una, a.snd_nxt).unwrap(); assert!(orig.originally_in_window && orig.original_end == una.wrapping_add(8) && orig.successful_retries == 0);
            ack_w(&mut a, 50, una, 0); let p = a.loss_timer.unwrap().1; a.timeout(p).unwrap(); assert_eq!((send_pkt(&mut a, p).1, a.rack.original_retry_span(una, a.snd_nxt).unwrap()), (b"a".to_vec(), orig));
            ack_w(&mut a, p + 1, una, 1); a.retx_pending = true; a.send_ip_payload_limit = 24; small_tx(&mut a, p + 2, 23); assert_eq!(a.rack.original_retry_span(una, a.snd_nxt).unwrap(), orig);
            a.challenge_ack_pending = true; assert!(send_pkt(&mut a, p + 2).1.is_empty() && a.rack.original_retry_span(una, a.snd_nxt).unwrap() == orig);
            let (h, pay) = send_pkt(&mut a, p + 3); assert_eq!((h.sequence, pay.as_slice()), (una.0, &b"abcd"[..]));
            let (pre, suf) = (a.rack.original_retry_span(una, a.snd_nxt).unwrap(), a.rack.original_retry_span(una.wrapping_add(4), a.snd_nxt).unwrap());
            assert_eq!((pre.successful_retries, pre.retry_end, suf.successful_retries, suf.original_start, suf.original_end), (1, una.wrapping_add(4), 0, una, una.wrapping_add(8)));
            a.send_ip_payload_limit = 65_535; ack_w(&mut a, p + 4, una.wrapping_add(2), 1); a.retx_pending = true;
            assert_eq!((send_pkt(&mut a, p + 5).1.as_slice(), a.rack.original_retry_span(a.snd_una, a.snd_nxt).unwrap().successful_retries), (&b"cd"[..], 2));
            ack_w(&mut a, p + 6, una.wrapping_add(4), 1); a.retx_pending = true;
            assert_eq!((send_pkt(&mut a, p + 7).1.as_slice(), a.rack.original_retry_span(a.snd_una, a.snd_nxt).unwrap().successful_retries, a.rack.original_retry_span(una.wrapping_add(8), a.snd_nxt).unwrap().successful_retries), (&b"efgh"[..], 1, 0));
            for sc in [0, 1, 14] {
                let (mut a, _) = pair(config(131_072, 32_768), iss); (a.peer_scale, a.snd_wnd) = (sc, 65_536); a.write(&[0x55; 32_768]).unwrap(); packet(&mut a, 40);
                let (una, high) = (a.snd_una, a.snd_nxt); (a.config.retransmit_beyond_window, a.snd_wnd) = (beyond, 1);
                a.rack.commit_original_window(una, high, false); assert_eq!((a.retry_limit(una, 32_768), a.retry_limit(una.wrapping_add(20_000), 16)), (1, 0));
                a.rack.commit_original_window(una, high, true); assert_eq!((a.retry_limit(una, 32_768), a.retry_limit(una.wrapping_add(20_000), 16)), (32_768, 16));
                a.rack.commit_retry_span(una, high); let (edge, unit) = (una.wrapping_add(1), 1u32 << sc);
                assert_eq!((a.retry_limit(una, 32_768), a.retry_limit(una, unit), a.retry_limit(una, unit + 1)), (1, unit, 1));
                if sc == 0 {
                    assert_eq!((a.retry_limit(edge, 1), a.retry_limit(edge, 16)), (0, 0));
                } else {
                    assert_eq!((a.retry_limit(edge, unit - 1), a.retry_limit(edge, unit), a.retry_limit(edge.wrapping_add(unit - 2), 1), a.retry_limit(edge.wrapping_add(unit - 1), 1)), (unit - 1, 0, 1, 0));
                }
                for dist in [unit, unit + 1] { assert_eq!(a.retry_limit(edge.wrapping_add(dist), 16), 0); }
                a.scaling = false; assert_eq!(a.retry_limit(una, 32_768), if beyond { 32_768 } else { 1 });
                a.scaling = true; a.rack.abandon(high); assert!(a.rack.original_retry_span(una, high).is_none() && a.retry_limit(una, 32_768) == 1);
                a.config.retransmit_beyond_window = true; assert_eq!((a.retry_limit(una, 32_768), a.retry_limit(una.wrapping_add(20_000), 16)), (1, 0));
                a.scaling = false; assert_eq!(a.retry_limit(una, 32_768), 32_768); a.snd_wnd = 0; assert_eq!(a.retry_limit(una, 32_768), 0);
            }
        }
        let mut a = rack_flight(iss); strict_ack(&mut a, 200_000, 0, &[(7000, 10_000)]); while a.prr.unwrap().credit() != 0 { prr_packet(&mut a, 200_000); }
        let (pt, tgt, una) = (a.sack_recovery.unwrap().recovery_point, a.congestion.ssthresh(), a.snd_una); ack_w(&mut a, 201_000, una, 0);
        assert!(a.prr.is_none() && a.sack_recovery.is_none() && (a.sack_guard, a.congestion.cwnd(), a.rack.deadline, a.persist_deadline) == (Some(pt), tgt, None, None));
        let p = fire_rto(&mut a); small_tx(&mut a, p, 20); assert!(a.probe_pending && send_pkt(&mut a, p).1.len() == 1 && a.rto_deadline.is_some() && a.persist_deadline.is_none());
        ack_w(&mut a, p + 1, una, 0); assert!(a.user_deadline().is_none()); ack_w(&mut a, p + 2, una, 65_535);
        assert!(a.persist_deadline.is_none() && a.rto_deadline.is_some() && a.prr.is_none() && !a.start_sack_recovery()); let rto = fire_rto(&mut a); assert_eq!(send_pkt(&mut a, rto).1.len(), 1);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.3
//= type=test
//= reason=Exact receiver-driven wire observations in half_flight_segment_output_observations: ten originals at SMSS 1/13/128; NewReno emits one full-SMSS retry in each of the first two recovery RTTs; standard non-RACK/non-PRR SACK without duplex SACK output emits five full-SMSS retries; for this tested tiny-SMSS SACK sequence, packet-unit PRR (RFC 9937, prr=true with RACK off or on) emits 3 packets on entry SACK and 5 <= 10/2 same-RTT transmissions even under SMSS 13 1-byte and SMSS 128 sub-SMSS duplex retries. PRR's general RFC 9937 pacing/recovery schedule (including multi-ACK recovery fixtures like rfc9937_safe_ack_pacing_and_cubic_lost_retransmission emitting 7 segments within 4,000 ticks of a 100,000-tick RTT after 10 original segments enter recovery) follows RFC 9937 rather than a universal RFC 5681 section 4.3 packet-count ceiling. In legacy non-RACK/non-PRR RFC 6675 byte-gated recovery with an out-of-order duplex byte requiring a 12-byte outgoing SACK option, fixed path budget 33/SMSS 13 emits 53 one-byte retries in one poll burst and budget 148/SMSS 128 emits 9 packets; no non-standard packet-count override is added to RFC 6675 (tracked as an exception in duvet/rfc5681-todos.toml).
//# Second, until all lost segments in the window of data in question are repaired, the number of segments transmitted in each RTT MUST be no more than half the number of outstanding segments when the loss was detected.
fn half_flight_segment_output_observations() {
    for mss in [1u16, 13, 128] {
        let (mut a, _) = primed_pair(ConnectionConfig { initial_window: InitialWindow::Iw10, ..config(4096, mss) }, 100);
        let base = a.snd_una; ack_w(&mut a, 35, base, 4096); a.write(&vec![1; 20 * mss as usize]).unwrap(); assert_eq!(outputs(&mut a, 100_000, base).len(), 10);
        for _ in 0..3 { ack_w(&mut a, 200_000, base, 4096); } assert_eq!(outputs(&mut a, 200_000, base), [(0, mss as usize)]);
        ack_w(&mut a, 300_000, base.wrapping_add(mss as u32), 4096); assert!(outputs(&mut a, 300_000, base) == [(mss as u32, mss as usize)] && a.congestion.in_fast_recovery());
        for duplex in [false, true] {
            let (mut a, _) = pair(ConnectionConfig { sack: true, initial_window: InitialWindow::Iw10, send_ip_payload_limit: (20 + mss).max(32), ..config(4096, mss) }, 100);
            let (base, next) = (a.snd_una, a.receive.next()); a.write(&vec![1; 10 * mss as usize]).unwrap(); assert_eq!(outputs(&mut a, 100_000, base).len(), 10);
            inject_sack(&mut a, 200_000, if duplex { next.wrapping_add(2) } else { next }, base, ACK, 4096, if duplex { b"x" } else { b"" }, &[(base.wrapping_add(7 * mss as u32).0, base.wrapping_add(10 * mss as u32).0)]);
            let sack = outputs(&mut a, 200_000, base);
            if duplex && mss == 13 { assert_eq!((sack, a.sack_recovery.unwrap().pipe), ((0..53).map(|o| (o, 1)).collect(), 53)); }
            else if duplex && mss == 128 { assert_eq!((sack, a.sack_recovery.unwrap().pipe), (vec![(0, 116), (116, 12), (128, 116), (244, 12), (256, 116), (372, 12), (384, 116), (500, 12), (512, 116)], 628)); }
            else { assert_eq!((sack, a.sack_recovery.unwrap().pipe), ((0..5).map(|i| (i * mss as u32, mss as usize)).collect(), 5 * mss as u32)); }
            assert!(a.sack_recovery.is_some());

            // Packet-unit PRR (RFC 9937) on the exact same tiny-SMSS SACK scenario (both RACK off and RACK on).
            for rack in [false, true] {
                let (mut a, _) = pair(ConnectionConfig { sack: true, prr: true, rack, initial_window: InitialWindow::Iw10, send_ip_payload_limit: (20 + mss).max(32), ..config(4096, mss) }, 100);
                let (base, next) = (a.snd_una, a.receive.next()); a.write(&vec![1; 10 * mss as usize]).unwrap(); assert_eq!(outputs(&mut a, 100_000, base).len(), 10);
                inject_sack(&mut a, 200_000, if duplex { next.wrapping_add(2) } else { next }, base, ACK, 4096, if duplex { b"x" } else { b"" }, &[(base.wrapping_add(7 * mss as u32).0, base.wrapping_add(10 * mss as u32).0)]);
                let entry_prr = outputs(&mut a, 200_000, base);
                if duplex && mss == 13 { assert_eq!(entry_prr, vec![(0, 1), (1, 1), (2, 1)]); }
                else if duplex && mss == 128 { assert_eq!(entry_prr, vec![(0, 116), (116, 12), (128, 116)]); }
                else { assert_eq!(entry_prr, (0..3).map(|i| (i * mss as u32, mss as usize)).collect::<Vec<_>>()); }
                assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit()), ((10, 3, 3), 0));

                // Second SACK in the same recovery RTT: original segments [5..7) arrive (+2 delivered, total 5).
                inject_sack(&mut a, 200_100, next, base, ACK, 4096, b"", &[(base.wrapping_add(5 * mss as u32).0, base.wrapping_add(10 * mss as u32).0)]);
                let mid_prr = outputs(&mut a, 200_100, base);
                assert_eq!((mid_prr.len(), entry_prr.len() + mid_prr.len(), a.prr_in_flight(), a.prr.unwrap().counters(), a.prr.unwrap().credit()), (2, 5, 5, (10, 5, 5), 0));
                if duplex && mss > 1 {
                    // Original segments [3..5) were never retransmitted; delivering them in the same RTT
                    // still sees prr_in_flight() == ssthresh (5), so PRR grants 0 credit and emits 0 packets,
                    // keeping total RTT transmissions strictly at 5 <= 10/2 even under sub-SMSS fragmentation.
                    inject_sack(&mut a, 200_200, next, base, ACK, 4096, b"", &[(base.wrapping_add(3 * mss as u32).0, base.wrapping_add(10 * mss as u32).0)]);
                    assert_eq!((outputs(&mut a, 200_200, base), a.prr.unwrap().counters(), a.prr.unwrap().credit()), (vec![], (10, 7, 5), 0));
                }
                assert!(a.sack_recovery.is_some());
            }
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
//= type=test
//= reason=Real advancing ACK with fresh SACK evidence marks loss through both RACK and RFC6675; independently calculated packet credit excludes the extra packet, without target clipping; the rescue counterpart independently proves genuine safe advancement grants it.
//# SafeACK = (SND.UNA advances and no further loss indicated)

//= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
//= type=test
//= reason=Real RFC6675 retransmissions establish HighRxt and RescueRxt; an advancing ACK with no new loss indicates a tail rescue and denies an extra SMSS. Identical flight with queued new data instead grants the safe bonus; independent packet equations and parsed output distinguish them.
//# SafeACK = (SND.UNA advances and no further loss indicated)

//= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
//= type=test
//= reason=Verifies SafeACK denies the PRR-SSRB bonus on advancing ACKs indicating new loss (RFC 6675 and RACK) or RFC 6675 NextSeg() condition-4 tail rescue, and grants it when queued new data avoids rescue.
//# SafeACK is true only when the ACK has cumulatively acknowledged new
//# data and the ACK does not indicate further losses. For example, an
//# ACK triggering "rescue" retransmission (Section 4 of [RFC6675],
//# NextSeg() condition 4) may indicate further losses.

//= https://www.rfc-editor.org/rfc/rfc9937#section-6.4
//= type=test
//# It is RECOMMENDED that implementations use pacing to reduce the
//# burstiness of data traffic.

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
#[test]
fn rfc9937_safe_ack_pacing_and_cubic_lost_retransmission() {
    for iss in [0, u32::MAX - 4999] {
        for rack in [false, true] {
            let mut a = rack_flight(iss); a.config.rack = rack; let base = a.snd_una; assert_eq!(a.rack.counts().lost, 0); rack_sack(&mut a, 200_000, 500, &[(7000, 10_000)]);
            assert!(a.snd_una == base.wrapping_add(500) && a.rack.counts().lost > 0 && !a.retx_pending);
            assert_eq!((a.prr.unwrap().counters(), a.sack_recovery.unwrap().pipe, a.prr_in_flight(), a.congestion.ssthresh(), a.prr.unwrap().credit(), a.congestion.cwnd()), ((10, 3, 0), 0, 0, 4750, 3, 3000));
            assert_eq!((outputs(&mut a, 200_000, base), a.prr.unwrap().counters(), a.prr.unwrap().credit()), (vec![(500, 500), (1000, 1000), (2000, 1000)], (10, 3, 3), 0));
        }
        for new_data in [false, true] {
            let mut a = rack_flight(iss); a.config.rack = false; let (base, sacks) = (a.snd_una, [(5000, 8000), (9500, 10_000)]);
            for (ack, sent) in [(0, vec![(0, 1000), (1000, 1000), (2000, 1000)]), (1000, vec![(3000, 1000)]), (2000, vec![(4000, 1000)]), (3000, vec![(8000, 1000)]), (4000, vec![(9000, 500)])] {
                let now = 200_000 + u64::from(ack); strict_ack(&mut a, now, ack, &sacks); assert_eq!(outputs(&mut a, now, base), sent);
            }
            let rec = a.sack_recovery.unwrap();
            assert!(!rec.entry_pending && !a.retx_pending && (rec.high_rxt, rec.rescue_rxt, a.prr.unwrap().counters()) == (base.wrapping_add(9500), Some(base.wrapping_add(1000)), (10, 7, 7)));
            if new_data { a.write(&[0x66; 4000]).unwrap(); } rack_sack(&mut a, 205_000, 9000, &[(9500, 10_000)]);
            let cr = if new_data { 3 } else { 2 }; assert!(a.snd_una == base.wrapping_add(9000) && a.rack.counts().lost == 0 && !a.retx_pending);
            assert_eq!((a.prr.unwrap().counters(), a.prr_in_flight(), a.congestion.ssthresh(), a.prr.unwrap().credit(), a.congestion.cwnd()), ((10, 9, 7), 2, 5000, cr, (2 + cr) * 1000));
            let sent = outputs(&mut a, 205_000, base);
            if new_data { assert_eq!((sent, a.prr.unwrap().credit(), a.sack_recovery.unwrap().rescue_rxt), (vec![(10_000, 1000), (11_000, 1000), (12_000, 1000)], 0, rec.rescue_rxt)); }
            else { assert_eq!((sent, a.prr.unwrap().credit(), a.sack_recovery.unwrap().high_rxt, a.sack_recovery.unwrap().rescue_rxt), (vec![(9000, 500)], 1, rec.high_rxt, Some(rec.recovery_point))); }
        }
        for ack_t in [28_000, 32_000] {
            let mut a = cubic_passive_pair(iss); let base = a.snd_una; assert!(!a.config.prr_pacing); a.write(&[0x55; 10_000]).unwrap();
            assert_eq!(outputs(&mut a, 10_000, base), (0..10).map(|i| (i * 1000, 1000)).collect::<Vec<_>>());
            for s in [&[(1000, 2000)][..], &[(1000, 3000)][..]] { rack_sack(&mut a, 20_000, 0, s); assert!(a.prr.is_none() && outputs(&mut a, 20_000, base).is_empty()); }
            rack_sack(&mut a, 20_000, 0, &[(1000, 3000), (8000, 9000)]);
            assert_eq!((a.prr.unwrap().counters(), a.congestion.ssthresh(), a.rack.counts().lost, a.rack.pipe(), outputs(&mut a, 20_000, base), a.rack.pipe(), a.rack.lowest_lost(1000)),
                ((8, 1, 0), 7000, 6, 1000, vec![(0, 1000)], 2000, Some((base.wrapping_add(3000), base.wrapping_add(4000)))));
            rack_sack(&mut a, ack_t, 4000, &[(8000, 9000)]); let (nl, cr) = (ack_t == 32_000, if ack_t == 32_000 { 2 } else { 3 });
            assert!(a.snd_una == base.wrapping_add(4000) && !a.retx_pending);
            assert_eq!((a.prr.unwrap().counters(), a.rack.counts().lost, a.rack.pipe(), a.sack_recovery.unwrap().pipe, a.prr.unwrap().credit(), a.congestion.cwnd()),
                ((8, 3, 1), if nl { 5 } else { 4 }, if nl { 0 } else { 1000 }, if nl { 0 } else { 1000 }, cr, a.rack.pipe() + cr * 1000));
            let b = a.prr.unwrap(); small_tx(&mut a, ack_t, 20); assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit()), (b.counters(), cr));
            assert_eq!((outputs(&mut a, ack_t, base), a.prr.unwrap().credit()), ((0..cr).map(|i| (4000 + i * 1000, 1000)).collect(), 0));
            let bc = a.prr.unwrap().counters(); rack_sack(&mut a, ack_t, 4000, &[(8000, 9000)]);
            assert!(a.prr.unwrap().counters() == bc && a.prr.unwrap().credit() == 0 && outputs(&mut a, ack_t, base).is_empty());
            rack_sack(&mut a, ack_t, 4000, &[(8000, 10_000)]); assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit(), outputs(&mut a, ack_t, base), a.prr.unwrap().credit()), ((8, 4, bc.2), 1, vec![(4000 + cr * 1000, 1000)], 0));
        }
        let mut a = cubic_passive_pair(iss); let base = a.snd_una; a.write(&[0x55; 20_000]).unwrap();
        assert_eq!(outputs(&mut a, 10_000, base), (0..10).map(|i| (i * 1000, 1000)).collect::<Vec<_>>());
        for (now, ack, lo, hi, exp) in [(20_000, 0, 4000, 5000, vec![(10_000, 1000)]), (22_000, 0, 4000, 6000, vec![(11_000, 1000)]), (24_000, 0, 4000, 7000, vec![(0, 1000)]),
            (26_000, 0, 4000, 8000, vec![(1000, 1000)]), (28_000, 0, 4000, 9000, vec![(2000, 1000)]), (30_000, 0, 4000, 10_000, vec![(3000, 1000)]), (32_000, 0, 4000, 11_000, vec![(12_000, 1000)]),
            (34_000, 0, 4000, 12_000, vec![(13_000, 1000)]), (44_000, 1000, 4000, 12_000, vec![(14_000, 1000), (15_000, 1000)]), (46_000, 1000, 2000, 12_000, vec![(1000, 1000), (16_000, 1000)])] {
            rack_sack(&mut a, now, ack, &[(lo, hi)]);
            if now == 44_000 { assert_eq!((a.prr.unwrap().counters(), a.congestion.cwnd(), a.congestion.ssthresh(), a.rack.pipe(), a.prr.unwrap().credit()), ((10, 7, 6), 7000, 7000, 5000, 2)); }
            if now == 46_000 {
                let c = a.rack.counts();
                assert_eq!((a.prr.unwrap().counters(), a.congestion.cwnd(), a.congestion.ssthresh(), a.rack.pipe(), a.prr.unwrap().credit(), a.rack.lowest_lost(1000), (c.unacked, c.sacked, c.lost, c.retransmitted)),
                    ((10, 9, 8), 6000, 7000, 4000, 2, Some((base.wrapping_add(1000), base.wrapping_add(2000))), (15, 10, 1, 0)));
                let before = (a.transport_info(), a.prr.unwrap(), alloc::format!("{:?}", a.rack)); small_tx(&mut a, now, 20);
                assert!(a.transport_info() == before.0 && a.prr.unwrap().counters() == before.1.counters() && a.prr.unwrap().credit() == before.1.credit() && alloc::format!("{:?}", a.rack) == before.2);
            }
            assert_eq!(outputs(&mut a, now, base), exp);
            if now == 46_000 { assert_eq!((a.prr.unwrap().counters(), a.rack.pipe(), a.prr.unwrap().credit(), a.congestion.ssthresh()), ((10, 9, 10), 6000, 0, 7000)); }
        }
    }
    assert!(ConnectionConfig::default().prr_pacing);
    for scale in [1, 1000] {
        for mss in [1, 64, 1000] {
            let cfg = ConnectionConfig { prr: true, nagle: false, timebase: CallerTimebase { units_per_second: 1_000_000 * scale, ..Default::default() }, mss, send_capacity: 65_536, receive_capacity: 65_536, ..Default::default() };
            let (mut a, _) = pair(cfg, 0); a.rtt = RttEstimator::with_timebase(1_000_000, a.config.timebase); a.rtt.sample(100_003 * scale);
            let (start, bytes, cwnd) = (100_000 * scale, mss as usize, a.congestion.cwnd() as u64); a.write(&vec![0x55; bytes * 2 + 1]).unwrap();
            let st = (a.snd_nxt, a.now, a.rack.pipe(), a.pacing_deadline); small_tx(&mut a, start, 19); assert_eq!((a.snd_nxt, a.now, a.rack.pipe(), a.pacing_deadline), st);
            assert_eq!(send_pkt(&mut a, start).1.len(), bytes); let dl = start + (bytes as u64 * 100_003 * scale).div_ceil(cwnd).max(1);
            assert_eq!(a.next_deadline(), Some(dl)); no_tx(&mut a, start); no_tx(&mut a, dl - 1); small_tx(&mut a, dl, 19);
            assert_eq!((a.pacing_deadline, send_pkt(&mut a, dl).1.len()), (Some(dl), bytes)); no_tx(&mut a, dl);
            let (idle, high) = (dl + 2_000_000 * scale, a.snd_nxt); ack_w(&mut a, idle, high, 65_535); assert_eq!(send_pkt(&mut a, idle).1.len(), 1);
            let sp = a.rtt.srtt().unwrap().div_ceil(a.congestion.cwnd() as u64).max(1); assert_eq!(a.pacing_deadline, Some(idle + sp));
            a.write(&vec![0x55; bytes * 2]).unwrap(); no_tx(&mut a, idle); packet(&mut a, idle + sp); no_tx(&mut a, idle + sp);
        }
    }
    let (mut a, _) = pair(ConnectionConfig { prr: true, nagle: false, mss: 1, ..Default::default() }, 0); a.rtt = RttEstimator::new(1_000_000); a.write(b"abc").unwrap(); packet(&mut a, 40);
    let due = 40 + 1_000_000u64.div_ceil(a.congestion.cwnd() as u64); assert_eq!(a.pacing_deadline, Some(due)); a.rtt.sample(1); packet(&mut a, due); assert_eq!(a.pacing_deadline, Some(due + 1)); no_tx(&mut a, due);

    for rack in [false, true] {
        let mut a = rack_flight(0); (a.config.prr_pacing, a.config.rack) = (true, rack); strict_ack(&mut a, 200_000, 0, &[(7000, 10_000)]);
        let b = a.prr.unwrap(); assert!(b.credit() >= 2 && prr_packet(&mut a, 200_000).1 == 1000 && a.prr.unwrap().counters().2 == b.counters().2 + 1);
        let (dl, snap) = (a.pacing_deadline.unwrap(), a.prr.unwrap().counters()); no_tx(&mut a, 200_000); assert_eq!(a.prr.unwrap().counters(), snap);
        a.retx_pending = true; a.immediate_ack(); let (h, p) = send_pkt(&mut a, 200_000); assert!(p.is_empty() && h.flags & (FIN | RST) == 0 && a.retx_pending && a.prr.unwrap().counters() == snap);
        a.challenge_ack_pending = true; assert!(send_pkt(&mut a, 200_000).1.is_empty() && a.retx_pending && a.pacing_deadline == Some(dl));
        no_tx(&mut a, dl - 1); small_tx(&mut a, dl, 19); assert!(a.retx_pending && a.prr.unwrap().counters() == snap && prr_packet(&mut a, dl).1 <= a.mss && !a.retx_pending);
        let exit_dl = a.pacing_deadline.unwrap(); a.write(&[0x55; 6000]).unwrap(); strict_ack(&mut a, dl, 10_000, &[]);
        assert!(a.prr.is_none() && a.congestion.cwnd() == a.congestion.ssthresh() && a.pacing_deadline == Some(exit_dl)); no_tx(&mut a, dl);
        let base = a.snd_una; assert_eq!(outputs(&mut a, exit_dl, base).len(), 1); a.abort(); assert!(a.pacing_deadline.is_none() && send_pkt(&mut a, exit_dl).0.flags & RST != 0 && a.pacing_deadline.is_none());
    }
    for (prr, prr_pacing) in [(false, true), (true, false)] { let (mut a, _) = pair(ConnectionConfig { prr, prr_pacing, nagle: false, ..config(65_536, 1000) }, 0); a.write(&[0x55; 2000]).unwrap(); assert_eq!((outputs(&mut a, 40, Seq(1)).len(), a.pacing_deadline), (2, None)); }
    let (mut a, _) = pair(ConnectionConfig { prr: true, prr_pacing: true, nagle: false, ..config(65_536, 1000) }, 0); a.rtt = RttEstimator::new(1_000_000); a.rtt.sample(u64::MAX / 8); a.write(&[0x55; 1000]).unwrap();
    let cwnd = a.congestion.cwnd(); packet(&mut a, 40); assert_eq!(a.pacing_deadline, Some(40 + (1000u128 * (u64::MAX / 8) as u128).div_ceil(cwnd as u128) as u64));
    let exp = a.loss_timer.unwrap().1; a.timeout(exp).unwrap(); assert!(a.retx_pending && a.pacing_deadline.unwrap() > exp); small_tx(&mut a, exp, 19); assert!(a.retx_pending && send_pkt(&mut a, exp).1.len() == 1000 && !a.retx_pending);

    for probe in [false, true] {
        let (mut a, _) = tlp_baseline_pair(0); a.config.prr_pacing = true; a.write(&[0x55; 2000]).unwrap(); packet(&mut a, 100_000);
        if probe { let una = a.snd_una; ack_w(&mut a, 100_001, una, 0); }
        let exp = a.loss_timer.unwrap().1; a.pacing_deadline = Some(exp + 1_000_000); a.rare_timers.set(true); a.timeout(exp).unwrap();
        assert!(if probe { a.probe_pending } else { a.tlp_pending }); let (old_nxt, pay) = (a.snd_nxt, send_pkt(&mut a, exp).1);
        assert!(pay.len() == if probe { 1 } else { 1000 } && (!probe || a.snd_nxt == old_nxt));
        assert_eq!(a.pacing_deadline, Some(exp + (pay.len() as u128 * a.rtt.srtt().unwrap() as u128).div_ceil(a.congestion.cwnd() as u128).max(1) as u64));
    }
    let mut a = rack_flight(0); a.config.prr_pacing = true; strict_ack(&mut a, 200_000, 0, &[(7000, 10_000)]);
    while a.prr.unwrap().credit() != 0 { let now = a.pacing_deadline.unwrap_or(200_000); prr_packet(&mut a, now); }
    let (dl, before) = (a.pacing_deadline.unwrap(), a.prr.unwrap().counters()); a.timeout(dl).unwrap(); no_tx(&mut a, dl); assert!(a.prr.unwrap().counters() == before && a.next_deadline().is_none_or(|n| n > dl));

    let (mut a, _) = primed_pair(ConnectionConfig { prr: true, nagle: false, initial_window: InitialWindow::Iw10, mss: 1000, send_capacity: 65_536, receive_capacity: 65_536, ..Default::default() }, 0);
    assert!(!a.sack_send && a.config.prr_pacing); a.rtt = RttEstimator::new(1_000_000); a.rtt.sample(100_000); a.write(&[0x55; 10_000]).unwrap();
    let mut now = 100_000; for _ in 0..10 { assert_eq!(send_pkt(&mut a, now).1.len(), 1000); no_tx(&mut a, now); now = a.pacing_deadline.unwrap(); }
    let una = a.snd_una; for _ in 0..3 { ack_cur(&mut a, now, una); } assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit(), prr_packet(&mut a, now).1), ((10, 1, 0), 1, 1000));
    let dl = a.pacing_deadline.unwrap(); a.write(&[0x66; 1000]).unwrap(); for _ in 0..3 { ack_cur(&mut a, now, una); }
    let c = a.prr.unwrap().counters(); assert!(a.prr.unwrap().credit() != 0); no_tx(&mut a, now); no_tx(&mut a, dl - 1); assert_eq!((a.prr.unwrap().counters(), prr_packet(&mut a, dl).1), (c, 1000));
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
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.7
//= type=test
//= reason=Both constructed active/passive controllers retain false/true option and actually produce W_max7000/5950 on second event, with unchanged beta threshold4900.
//# In network environments with only a single CUBIC flow
//# and without any other traffic, fast convergence SHOULD be disabled.
//= https://www.rfc-editor.org/rfc/rfc9406#section-3
//= type=test
//= reason=Actual ordinary initial startup output stops exactly at min(cwnd,rwnd), with full/receiver-limited windows and wrap. Recovery/probe exceptions are separately selected policies.
//# At any given time, a TCP MUST NOT
//# send data with a sequence number higher than the sum of the
//# highest acknowledged sequence number and the minimum of the cwnd
//# and rwnd.
fn hystart_and_cubic_wire_rounds_pacing_karn_css_fc_and_window_bound() {
    for (timestamps, sack, rack, iss, scale) in [(false, false, false, 100, 1u64), (true, true, false, u32::MAX - 4000, 1000), (true, true, true, u32::MAX - 4000, 1), (false, true, true, 100, 1000)] {
        let (mut a, _) = primed_pair(ConnectionConfig { timestamps, timebase: CallerTimebase { units_per_second: 1_000_000 * scale, ..Default::default() }, ..cubic_cfg(65_536, 1000, sack, rack) }, iss);
        let init = a.congestion.cwnd(); hw_round(&mut a, 100_000 * scale, 100_000 * scale); assert_eq!(a.congestion.cwnd(), init * 2);
        hw_round(&mut a, 400_000 * scale, 113_000 * scale); let st = a.congestion.startup_state().unwrap(); assert_eq!((st.1, st.2, a.congestion.cwnd()), (Some(113_000 * scale), 1, init * 2));
        hw_round(&mut a, 700_000 * scale, 112_000 * scale); assert_eq!(a.congestion.startup_state().unwrap().1, None);
        for n in 0..5 { hw_round(&mut a, (1_000_000 + n * 300_000) * scale, 127_000 * scale); if n < 4 { assert_eq!(a.congestion.startup_state().unwrap().2, n as u8 + 1); } }
        assert_eq!((a.congestion.startup_state(), a.congestion.cwnd(), a.congestion.ssthresh()), (None, init * 2, init * 2));
        let base = a.snd_una; a.write(&vec![0x66; init as usize * 2]).unwrap(); assert_eq!(outputs(&mut a, 2_500_000 * scale, base).len(), 20);
        hw_ack(&mut a, 2_627_000 * scale, base.wrapping_add(init * 2), ACK); assert!(a.congestion.cwnd() > init * 2 && a.congestion.cwnd() < init * 2 + a.mss as u32 * 2);
    }
    for (prr, prr_pacing, exp) in [(false, true, 16_000), (true, false, 16_000), (true, true, 20_000)] {
        let (mut a, _) = primed_pair(ConnectionConfig { prr, prr_pacing, ..cubic_cfg(32_000, 1000, false, false) }, 100);
        let (base, mut sent) = (a.snd_una, 100_000); a.write(&[0x55; 20_000]).unwrap();
        for _ in 0..10 { assert_eq!(send_pkt(&mut a, sent).1.len(), 1000); if a.pacing_enabled() { sent = a.pacing_deadline.unwrap(); } }
        hw_ack(&mut a, sent + 100_000, base.wrapping_add(10_000), ACK); assert_eq!(a.congestion.cwnd(), 20_000);
        a.write(&[0x66; 10_000]).unwrap(); sent += 100_000; for _ in 0..20 { assert_eq!(send_pkt(&mut a, sent).1.len(), 1000); if a.pacing_enabled() { sent = a.pacing_deadline.unwrap(); } }
        hw_ack(&mut a, sent + 100_000, base.wrapping_add(30_000), ACK); assert_eq!(a.congestion.cwnd(), 20_000 + exp);
    }
    let (mut a, _) = primed_pair(ConnectionConfig { cubic_hystart: false, ..cubic_cfg(32_000, 1000, false, false) }, 100); let base = a.snd_una;
    a.write(&[0x55; 10_000]).unwrap(); outputs(&mut a, 100_000, base); hw_ack(&mut a, 200_000, base.wrapping_add(10_000), ACK); assert_eq!((a.congestion.cwnd(), a.congestion.startup_state()), (11_000, None));
    for timestamps in [false, true] {
        let (mut a, _) = primed_pair(ConnectionConfig { timestamps, ..cubic_cfg(32_000, 1000, true, false) }, 100); let (base, mss) = (a.snd_una, a.mss as u32);
        a.write(&vec![0x55; 10 * a.mss]).unwrap(); outputs(&mut a, 100_000, base); a.retx_pending = true; packet(&mut a, 110_000); assert_eq!(a.sample, None);
        hw_ack(&mut a, 120_000, base.wrapping_add(mss), ACK); assert_eq!((a.rack.ack_sample, a.congestion.startup_state().unwrap().0), (None, 0));
        let dl = fire_rto(&mut a); assert_eq!((a.congestion.startup_state(), a.congestion.cwnd()), (None, mss));
        packet(&mut a, dl); hw_ack(&mut a, dl + 100_000, base.wrapping_add(2 * mss), ACK); assert_eq!((a.congestion.cwnd(), a.congestion.startup_state()), (2 * mss, None));
    }
    let (mut a, _) = primed_pair(ConnectionConfig { ecn: true, ..cubic_cfg(32_000, 1000, false, false) }, 100); let base = a.snd_una;
    a.write(&[0x55; 10_000]).unwrap(); outputs(&mut a, 100_000, base); hw_ack(&mut a, 200_000, base.wrapping_add(1000), ACK | ECE);
    assert_eq!((a.congestion.startup_state(), a.congestion.cwnd(), a.congestion.ssthresh()), (None, 7000, 7000));
    let (mut a, _) = primed_pair(cubic_cfg(65_536, 1000, false, false), 100); hw_round(&mut a, 100_000, 100_000); let base = a.snd_una;
    a.write(&[0x55; 20_000]).unwrap(); assert_eq!(outputs(&mut a, 400_000, base).len(), 20);
    for n in 1..=20 { hw_ack(&mut a, 513_000, base.wrapping_add(n * 1000), ACK); } assert_eq!((a.congestion.cwnd(), a.congestion.startup_state().unwrap().2), (20_000 + 8000 + 12 * 250, 1));
    for step in [100u32, 1] {
        let (mut a, _) = primed_pair(cubic_cfg(4096, 100, false, false), 100); let base = a.snd_una; a.write(&[0x55; 1000]).unwrap(); assert_eq!(outputs(&mut a, 100_000, base).len(), 10);
        for n in (step..=1000).step_by(step as usize) { hw_ack(&mut a, 200_000, base.wrapping_add(n), ACK); } assert_eq!(a.congestion.cwnd(), 2000);
    }
    for rack in [false, true] {
        let (mut a, _) = primed_pair(cubic_cfg(32_000, 1000, true, rack), 100); let (base, next, win) = (a.snd_una, a.receive.next(), (a.snd_wnd >> a.peer_scale) as u16);
        a.write(&[0x55; 10_000]).unwrap(); outputs(&mut a, 100_000, base); inject_sack(&mut a, 200_000, next, base, ACK, win, &[], &[(base.0, base.wrapping_add(1000).0)]);
        assert_eq!((a.congestion.startup_state().unwrap().0, a.congestion.cwnd()), (1, 10_000));
        hw_ack(&mut a, 200_001, base.wrapping_add(1000), ACK); assert_eq!((a.rack.ack_sample, a.congestion.startup_state().unwrap().0), (None, 1));
        hw_ack(&mut a, 200_002, base.wrapping_add(2000), ACK); assert!(a.congestion.startup_state().unwrap().0 == 2 && a.rack.ack_sample.is_some());
        a.sack_fallback = Some(a.snd_nxt); hw_ack(&mut a, 200_003, base.wrapping_add(3000), ACK); assert_eq!((a.rack.ack_sample, a.congestion.startup_state().unwrap().0), (None, 2));
    }
    for (timestamps, valid) in [(false, false), (true, false), (true, true)] {
        let (mut a, _) = primed_pair(ConnectionConfig { timestamps, ..cubic_cfg(32_000, 1000, false, false) }, 100); let (base, mss, win) = (a.snd_una, a.mss as u32, (a.snd_wnd >> a.peer_scale) as u16);
        a.write(&vec![0x55; 10 * a.mss]).unwrap(); outputs(&mut a, 100_000, base); a.rack.abandon(a.snd_nxt);
        let (echo, exp) = (if valid { a.timestamp_value(100_000) } else { u32::MAX }, u8::from(!timestamps || valid));
        for k in 1..=2 { hw_ack_ew(&mut a, 199_999 + k as u64, base.wrapping_add(k * mss), ACK, echo, win); assert_eq!(a.congestion.startup_state().unwrap().0, exp); }
    }
    let (mut a, _) = primed_pair(ConnectionConfig { prr: true, prr_pacing: true, tlp: true, ..cubic_cfg(32_000, 1000, true, true) }, 100);
    let (base, mut now) = (a.snd_una, 100_000); a.write(&[0x55; 10_000]).unwrap(); for _ in 0..10 { packet(&mut a, now); now = a.pacing_deadline.unwrap(); }
    hw_ack(&mut a, now + 100_000, base.wrapping_add(10_000), ACK); assert_eq!(a.congestion.cwnd(), 20_000);
    a.write(&[0x66; 20_000]).unwrap(); now += 100_000; for _ in 0..16 { packet(&mut a, now); now = a.pacing_deadline.unwrap(); }
    a.tlp_pending = true; let (h, p) = send_pkt(&mut a, now - 1); assert!(h.sequence == base.wrapping_add(26_000).0 && p.len() == 1000 && a.tlp_end.is_some());
    for _ in 0..3 { now = a.pacing_deadline.unwrap(); packet(&mut a, now); } hw_ack(&mut a, now + 100_000, base.wrapping_add(30_000), ACK); assert_eq!(a.congestion.cwnd(), 36_000);
    assert!(ConnectionConfig::default().cubic_fast_convergence);
    for en in [false, true] {
        let (mut a, mut b) = primed_pair(ConnectionConfig { cubic_fast_convergence: en, nagle: true, ..cubic_cfg(32_000, 1000, false, false) }, 100);
        for ep in [&mut a, &mut b] {
            let base = ep.snd_una; assert!(alloc::format!("{:?}", ep.congestion).contains(&alloc::format!("fast_convergence: {en}")));
            assert!(ep.congestion.on_ecn(base, 10_000, base.wrapping_add(10_000)) && ep.congestion.on_ecn(base.wrapping_add(10_001), 7000, base.wrapping_add(17_001)));
            assert!(alloc::format!("{:?}", ep.congestion).contains(&alloc::format!("w_max: {},", if en { 5950 } else { 7000 })) && ep.congestion.ssthresh() == 4900);
        }
    }
    // RFC 9406 §4.2 congestion exit during CSS (baseline.is_some()): ECE, 3-dupACK, SACK/RACK loss, and RTO,
    // plus 3-dupACK and SACK loss during initial standard SS (baseline.is_none()).
    let enter_css = |cfg: ConnectionConfig| -> Connection {
        let (mut a, _) = primed_pair(cfg, 100);
        hw_round(&mut a, 100_000, 100_000);
        assert_eq!((a.congestion.cwnd(), a.congestion.startup_state().unwrap().1), (20_000, None));
        hw_round(&mut a, 400_000, 113_000);
        assert!(a.congestion.startup_state().is_some_and(|s| s.1 == Some(113_000) && s.2 == 1));
        assert_eq!(a.congestion.cwnd(), 20_000);
        a
    };
    // (a) ECE during CSS clears HyStart++, sets beta-reduced cwnd == ssthresh == 14_000, and enters CA.
    {
        let mut a = enter_css(ConnectionConfig { ecn: true, ..cubic_cfg(65_536, 1000, false, false) });
        let base = a.snd_una;
        a.write(&[0x55; 20_000]).unwrap();
        assert_eq!(outputs(&mut a, 700_000, base).len(), 20);
        hw_ack(&mut a, 813_000, base.wrapping_add(1000), ACK | ECE);
        assert_eq!((a.congestion.startup_state(), a.congestion.cwnd(), a.congestion.ssthresh()), (None, 14_000, 14_000));
        assert!(a.congestion.in_congestion_avoidance());
        hw_ack(&mut a, 814_000, base.wrapping_add(20_000), ACK);
        let base2 = a.snd_una;
        a.write(&[0x66; 14_000]).unwrap();
        assert_eq!(outputs(&mut a, 900_000, base2).len(), 14);
        hw_ack(&mut a, 1_013_000, base2.wrapping_add(14_000), ACK);
        assert!(a.congestion.startup_state().is_none() && a.congestion.in_congestion_avoidance() && a.congestion.cwnd() > 14_000 && a.congestion.cwnd() < 16_000);
    }
    // (b) 3-dupACK non-SACK fast recovery during CSS clears HyStart++, reduces ssthresh, and enters CA after exit.
    {
        let mut a = enter_css(cubic_cfg(65_536, 1000, false, false));
        let base = a.snd_una;
        a.write(&[0x55; 20_000]).unwrap();
        assert_eq!(outputs(&mut a, 700_000, base).len(), 20);
        for k in 1..=3u64 {
            hw_ack(&mut a, 813_000 + k, base, ACK);
        }
        assert!(a.congestion.startup_state().is_none() && a.congestion.in_recovery() && a.congestion.ssthresh() == 14_000);
        assert_eq!(outputs(&mut a, 813_010, base), vec![(0, 1000)]);
        hw_ack(&mut a, 926_000, base.wrapping_add(20_000), ACK);
        assert!(!a.congestion.in_recovery() && a.congestion.in_congestion_avoidance() && a.congestion.startup_state().is_none() && a.congestion.cwnd() <= 14_000);
        let cwnd_after = a.congestion.cwnd();
        let base2 = a.snd_una;
        a.write(&vec![0x66; cwnd_after as usize]).unwrap();
        outputs(&mut a, 1_000_000, base2);
        hw_ack(&mut a, 1_113_000, base2.wrapping_add(cwnd_after), ACK);
        assert!(a.congestion.cwnd() > cwnd_after && a.congestion.cwnd() < cwnd_after + 2000);
    }
    // (c) SACK & RACK loss recovery during CSS clears HyStart++, reduces ssthresh == 14_000, and enters CA after exit.
    for rack in [false, true] {
        let mut a = enter_css(ConnectionConfig { prr: true, ..cubic_cfg(65_536, 1000, true, rack) });
        let (base, next, win) = (a.snd_una, a.receive.next(), (a.snd_wnd >> a.peer_scale) as u16);
        a.write(&[0x55; 20_000]).unwrap();
        assert_eq!(outputs(&mut a, 700_000, base).len(), 20);
        inject_sack(&mut a, 813_000, next, base, ACK, win, &[], &[(base.wrapping_add(1000).0, base.wrapping_add(4000).0)]);
        if rack && a.sack_recovery.is_none() {
            let dl = a.rack.deadline.unwrap();
            a.timeout(dl).unwrap();
        }
        assert!(a.congestion.startup_state().is_none() && a.sack_recovery.is_some() && a.congestion.ssthresh() == 14_000);
        hw_ack(&mut a, 926_000, base.wrapping_add(20_000), ACK);
        assert!(a.sack_recovery.is_none() && a.congestion.in_congestion_avoidance() && a.congestion.startup_state().is_none() && a.congestion.cwnd() == 14_000);
        let base2 = a.snd_una;
        a.write(&[0x66; 14_000]).unwrap();
        assert_eq!(outputs(&mut a, 1_000_000, base2).len(), 14);
        hw_ack(&mut a, 1_113_000, base2.wrapping_add(14_000), ACK);
        assert!(a.congestion.cwnd() > 14_000 && a.congestion.cwnd() < 16_000);
    }
    // (d) RTO during CSS clears HyStart++, resets cwnd to 1*SMSS with ssthresh == 14_000, and uses standard SS post-RTO.
    {
        let mut a = enter_css(cubic_cfg(65_536, 1000, true, true));
        let base = a.snd_una;
        a.write(&[0x55; 20_000]).unwrap();
        assert_eq!(outputs(&mut a, 700_000, base).len(), 20);
        let dl = fire_rto(&mut a);
        assert_eq!((a.congestion.startup_state(), a.congestion.cwnd(), a.congestion.ssthresh()), (None, 1000, 14_000));
        packet(&mut a, dl);
        hw_ack(&mut a, dl + 113_000, base.wrapping_add(2000), ACK);
        assert_eq!((a.congestion.startup_state(), a.congestion.cwnd()), (None, 2000));
    }
    // (e) 3-dupACK (non-SACK) and SACK loss during initial standard SS (baseline == None) clear HyStart++ and enter CA.
    for sack in [false, true] {
        let (mut a, _) = primed_pair(cubic_cfg(65_536, 1000, sack, false), 100);
        let (base, next, win) = (a.snd_una, a.receive.next(), (a.snd_wnd >> a.peer_scale) as u16);
        assert!(a.congestion.startup_state().is_some_and(|s| s.1.is_none()));
        a.write(&[0x55; 10_000]).unwrap();
        assert_eq!(outputs(&mut a, 100_000, base).len(), 10);
        if sack {
            inject_sack(&mut a, 200_000, next, base, ACK, win, &[], &[(base.wrapping_add(1000).0, base.wrapping_add(4000).0)]);
        } else {
            for k in 1..=3u64 { hw_ack(&mut a, 200_000 + k, base, ACK); }
        }
        assert!(a.congestion.startup_state().is_none() && a.congestion.in_recovery() && a.congestion.ssthresh() == 7_000);
        assert_eq!(outputs(&mut a, 200_010, base)[0], (0, 1000));
        hw_ack(&mut a, 300_000, base.wrapping_add(10_000), ACK);
        assert!(!a.congestion.in_recovery() && a.congestion.startup_state().is_none());
        let cwnd_after = a.congestion.cwnd();
        assert!(cwnd_after <= 7_000);
        let base2 = a.snd_una;
        a.write(&vec![0x66; cwnd_after as usize]).unwrap();
        outputs(&mut a, 400_000, base2);
        hw_ack(&mut a, 500_000, base2.wrapping_add(cwnd_after), ACK);
        assert!(a.congestion.cwnd() > cwnd_after && a.congestion.cwnd() < cwnd_after + 2000);
    }

    for iss in [100, u32::MAX - 4000] {
        for w in [2000, 32_000] {
            let (mut a, _) = primed_pair(cubic_cfg(32_000, 1000, false, false), iss); let base = a.snd_una; ack_w(&mut a, 90_000, base, w);
            a.write(&[0x55; 20_000]).unwrap(); let bud = u32::from(w).min(a.congestion.cwnd());
            assert_eq!((outputs(&mut a, 100_000, base), a.snd_nxt), ((0..bud).step_by(1000).map(|n| (n, 1000)).collect(), base.wrapping_add(bud))); no_tx(&mut a, 100_000);
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc9937#section-6.4
//= type=test
//= reason=With the initial-flight exemption disabled, general pacing bounds same-tick and idle bursts with both Reno and CUBIC and PRR disabled; failed encoding preserves fractional debt. Caller microsecond and nanosecond units are exercised.
//# It is RECOMMENDED that implementations use pacing to reduce the
//# burstiness of data traffic.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.2.1
//= type=test
//# (1)  if a maximum-sized segment can be sent, i.e., if:
//#
//# min(D,U) >= Eff.snd.MSS;
//#
//# (2)  or if the data is pushed and all queued data can be sent now,
//# i.e., if:
//#
//# [SND.NXT = SND.UNA and] PUSHed and D <= U
//#
//# (the bracketed condition is imposed by the Nagle algorithm);
#[test]
fn cork_more_eor_fin_sws_lowat_and_general_initial_pacing() {
    for (scale, cork) in [(1u64, false), (1000, true)] {
        let (mut a, _) = pair(ConnectionConfig { nagle: false, timebase: CallerTimebase { units_per_second: 1_000_000 * scale, ..Default::default() }, ..config(64, 8) }, u32::MAX - 3);
        a.set_cork(cork); a.write_with_options(b"ab", !cork, false).unwrap(); let dl = 30 + 200_000 * scale;
        assert_eq!((a.cork_deadline, a.next_deadline()), (Some(dl), Some(dl))); no_tx(&mut a, 40);
        a.write_with_options(b"cd", true, false).unwrap(); assert_eq!(a.cork_deadline, Some(dl)); a.timeout(dl - 1).unwrap(); no_tx(&mut a, dl - 1); a.timeout(dl).unwrap();
        let before = (a.snd_nxt, a.cork_flush, a.next_deadline(), a.rack.counts().retransmitted); small_tx(&mut a, dl, 23);
        assert_eq!((a.snd_nxt, a.cork_flush, a.next_deadline(), a.rack.counts().retransmitted), before);
        let (h, p) = send_pkt(&mut a, dl); assert!(p == b"abcd" && h.flags & PSH != 0 && a.cork == cork && a.cork_deadline.is_none());
        a.write_with_options(b"e", true, false).unwrap(); no_tx(&mut a, dl); assert_eq!(a.cork_deadline, Some(dl + 200_000 * scale));
    }
    let (mut a, _) = pair(config(64, 8), 100); a.set_nagle(false); a.write_with_options(b"abcdefghij", true, false).unwrap();
    let (h, p) = send_pkt(&mut a, 40); assert!(p == b"abcdefgh" && h.flags & PSH == 0); no_tx(&mut a, 40);
    a.write(b"kl").unwrap(); let (h, p) = send_pkt(&mut a, 41); assert!(p == b"ijkl" && h.flags & PSH != 0);

    let (mut a, _) = pair(config(64, 8), 100); a.set_nagle(false); a.write_with_push(b"ab", false).unwrap(); assert_eq!((a.cork_deadline, a.next_deadline()), (None, Some(500_030)));
    a.write_with_options(b"cd", true, false).unwrap(); a.write_with_options(b"", false, true).unwrap(); assert!(a.more && !a.send.pushed(0, 4)); no_tx(&mut a, 40);
    a.set_cork(false); let (h, p) = send_pkt(&mut a, 40); assert!(p == b"abcd" && h.flags & PSH == 0);

    let (mut a, _) = pair(config(64, 8), u32::MAX - 4); a.set_send_buffer(256); a.write(b"x").unwrap(); packet(&mut a, 40);
    a.set_cork(true); a.write(b"ab").unwrap(); no_tx(&mut a, 41); a.set_nagle(false); let rel = a.cork_flush; a.write(b"cd").unwrap();
    let before = (a.snd_nxt, a.cork_flush, a.cork_deadline); assert_eq!(a.cork_flush, rel); small_tx(&mut a, 42, 21); assert_eq!((a.snd_nxt, a.cork_flush, a.cork_deadline), before);
    let (h, p) = send_pkt(&mut a, 42); assert!(p == b"ab" && h.flags & PSH != 0 && a.cork); no_tx(&mut a, 42); a.set_nagle(false); assert_eq!(send_pkt(&mut a, 43).1, b"cd");
    a.write_with_options(b"ef", true, false).unwrap(); no_tx(&mut a, 44); a.set_cork(false); let (h, p) = send_pkt(&mut a, 44); assert!(p == b"ef" && h.flags & PSH == 0);

    let (mut a, _) = pair(ConnectionConfig { timestamps: true, timestamp_bytes_per_tick: 4, nagle: false, ..config(128, 64) }, 100);
    a.set_cork(true); a.write_with_options(b"abcdefghij", true, false).unwrap(); no_tx(&mut a, 40); a.set_cork(false);
    assert!(send_pkt(&mut a, 40).1.len() == 3 && a.transmit(40, &mut [0; 64]) == Err(Error::TimestampBudgetExceeded)); a.timeout(1000).unwrap(); assert_eq!(send_pkt(&mut a, 1000).1.len(), 4);

    for (cork, nagle) in [(false, false), (false, true), (true, false)] {
        let (mut a, _) = pair(config(64, 8), u32::MAX - 4); a.set_send_buffer(256); a.set_nagle(nagle); a.set_cork(cork);
        a.write_with_options(b"abcdefghij", true, false).unwrap(); let base = a.send_base; assert_eq!(outputs(&mut a, 40, base), [(0, 8)]);
        a.write_with_options(b"kl", true, false).unwrap(); ack_w(&mut a, 50, base.wrapping_add(if nagle { 8 } else { 4 }), 64);
        if cork { no_tx(&mut a, 50); } else {
            let b = (a.snd_nxt, a.cork_flush, a.next_deadline()); small_tx(&mut a, 50, 23); assert_eq!((a.snd_nxt, a.cork_flush, a.next_deadline()), b);
            let (h, p) = send_pkt(&mut a, 50); assert!(p == b"ijkl" && h.flags & PSH == 0); a.write_with_options(b"m", true, false).unwrap(); no_tx(&mut a, 51);
        }
    }
    let (mut a, _) = pair(config(64, 8), u32::MAX - 3); a.set_nagle(false);
    a.write_with_options(b"ab", true, false).unwrap(); a.write_with_options(b"cd", true, true).unwrap(); a.write_with_options(b"efghijk", true, true).unwrap(); a.write(b"lmno").unwrap();
    let (base, (h, p)) = (a.send_base, send_pkt(&mut a, 40)); assert!(p == b"abcd" && h.flags & PSH == 0 && outputs(&mut a, 40, base) == [(4, 7), (11, 4)]);
    ack_w(&mut a, 50, base.wrapping_add(1), 64); a.retx_pending = true; let b = (a.snd_nxt, a.rack.counts().retransmitted, a.next_deadline());
    small_tx(&mut a, 60, 22); assert_eq!((a.snd_nxt, a.rack.counts().retransmitted, a.next_deadline()), b);
    let (h, p) = send_pkt(&mut a, 60); assert!(p == b"bcd" && h.sequence == base.wrapping_add(1).0);
    ack_w(&mut a, 70, base.wrapping_add(4), 64); a.lower_mss(5).unwrap(); a.retx_pending = true; assert_eq!(send_pkt(&mut a, 71).1, b"efghi");
    ack_w(&mut a, 72, base.wrapping_add(9), 64); a.retx_pending = true; assert_eq!(send_pkt(&mut a, 73).1, b"jk");

    let (mut a, _) = pair(config(6, 8), u32::MAX - 2); a.set_nagle(false); assert_eq!(a.write_with_options(b"abcdefgh", true, true), Ok(6));
    let dl = a.cork_deadline; assert!(a.write_with_options(b"z", false, true) == Err(Error::WouldBlock) && a.more && a.cork_deadline == dl);
    a.set_buffer_capacities(32, 6, usize::MAX).unwrap(); a.write(b"ij").unwrap(); let base = a.send_base; ack_w(&mut a, 40, base, 3); a.set_cork(false);
    assert_eq!(outputs(&mut a, 40, base), [(0, 3)]); no_tx(&mut a, 40); ack_w(&mut a, 50, base.wrapping_add(3), 6); assert_eq!((send_pkt(&mut a, 50).1, outputs(&mut a, 50, base)), (b"def".to_vec(), vec![(6, 2)]));

    for more in [false, true] {
        let (mut a, _) = pair(config(64, 8), u32::MAX - 3); a.set_cork(!more); a.set_nagle(false); let base = a.send_base;
        ack_w(&mut a, 40, base, 0); a.write_with_options(b"ab", more, true).unwrap(); a.write_with_options(b"cd", more, true).unwrap();
        let dl = a.cork_deadline.unwrap(); a.timeout(dl).unwrap(); no_tx(&mut a, dl); let p = a.persist_deadline.unwrap(); a.timeout(p).unwrap(); small_tx(&mut a, p, 19);
        assert!(send_pkt(&mut a, p).1.is_empty() && a.snd_nxt == base); let ack = a.snd_nxt; ack_w(&mut a, p + 1, ack, 64); a.shutdown().unwrap();
        let ((h1, p1), (h2, p2)) = (send_pkt(&mut a, p + 2), send_pkt(&mut a, p + 2)); assert!(p1 == b"ab" && h1.flags & FIN == 0 && p2 == b"cd" && h2.flags & FIN != 0);
        let rto = fire_rto(&mut a); small_tx(&mut a, rto, 20); let (h3, p3) = send_pkt(&mut a, rto); assert!(p3 == b"ab" && h3.flags & FIN == 0);
    }
    let (mut a, _) = pair(config(64, 8), 100); a.set_cork(true); a.write(&[1; 32]).unwrap(); a.set_nagle(false);
    let (base, cwnd) = (a.send_base, a.congestion.cwnd()); assert_eq!(outputs(&mut a, 40, base).iter().map(|&(_, n)| n).sum::<usize>(), cwnd as usize); no_tx(&mut a, 40);

    let (mut a, _) = primed_pair(ConnectionConfig { sack: true, prr: true, initial_window: InitialWindow::Iw10, nagle: false, ..config(32_000, 1000) }, u32::MAX - 4999);
    a.write_with_options(&[0x55; 300], false, true).unwrap(); a.write_with_options(&[0x55; 700], false, true).unwrap(); a.write(&[0x55; 9000]).unwrap();
    let base = a.send_base; assert_eq!(outputs(&mut a, 100_000, base).iter().map(|&(_, n)| n).sum::<usize>(), 10_000);
    a.set_cork(true); for _ in 0..3 { strict_ack(&mut a, 200_000, 0, &[(7000, 10_000)]); } a.set_nagle(false);
    let (cr, before) = (a.prr.unwrap().credit(), a.prr.unwrap().counters()); small_tx(&mut a, 200_000, 20); assert_eq!(a.prr.unwrap().counters(), before);
    let r = outputs(&mut a, 200_000, base); assert!(r[0] == (0, 300) && r.len() == cr as usize && r.iter().all(|&(o, l)| !(o < 300 && o + l as u32 > 300 || o < 1000 && o + l as u32 > 1000))); no_tx(&mut a, 200_000);

    let (mut a, _) = tlp_baseline_pair(u32::MAX - 999); a.write(&[1; 1000]).unwrap(); packet(&mut a, 100_000); a.set_cork(true);
    a.write_with_options(&[2; 300], true, true).unwrap(); a.write_with_options(&[3; 200], true, true).unwrap();
    let pto = a.tlp_deadline.unwrap(); a.timeout(pto).unwrap(); assert!(a.tlp_pending && send_pkt(&mut a, pto).1 == vec![2; 300]);

    let (mut a, mut b) = pair(sack_config(128), u32::MAX - 999);
    for r in 0..8 { a.write(&[1; 128]).unwrap(); deliver(&mut a, &mut b, 40 + r * 2); deliver(&mut b, &mut a, 41 + r * 2); b.read(&mut [0; 128]).unwrap(); }
    let base = a.send_base; a.write_with_options(&[2; 960], false, true).unwrap(); a.write(&[3; 64]).unwrap(); assert_eq!(outputs(&mut a, 100, base).iter().map(|&(_, n)| n).sum::<usize>(), 1024);
    sack_ack(&mut a, 200, base, &[(base.wrapping_add(128).0, base.wrapping_add(256).0), (base.wrapping_add(384).0, base.wrapping_add(768).0)]);
    packet(&mut a, 201); packet(&mut a, 202); no_tx(&mut a, 203); sack_ack(&mut a, 210, base.wrapping_add(384), &[]);
    let before = a.sack_recovery.unwrap().rescue_rxt; small_tx(&mut a, 211, 83); assert_eq!(a.sack_recovery.unwrap().rescue_rxt, before);
    let (h, p) = send_pkt(&mut a, 212); assert!(h.sequence == base.wrapping_add(960).0 && p == vec![3; 64] && a.sack_recovery.unwrap().rescue_rxt == Some(base.wrapping_add(1024)));

    let (mut a, _) = pair(config(64, 8), u32::MAX - 3); assert!(a.config.nagle); a.write_with_options(b"abcd", false, true).unwrap(); a.write(b"efgh").unwrap(); a.shutdown().unwrap();
    let (base, (h1, p1)) = (a.send_base, send_pkt(&mut a, 40)); assert!(p1 == b"abcd" && h1.flags & FIN == 0);
    let before = (a.snd_nxt, a.fin_sequence, a.state, a.now, a.next_deadline(), a.rack.pipe()); small_tx(&mut a, 41, 23);
    assert_eq!((a.snd_nxt, a.fin_sequence, a.state, a.now, a.next_deadline(), a.rack.pipe()), before);
    let (h2, p2) = send_pkt(&mut a, 41); assert!(h2.sequence == base.wrapping_add(4).0 && p2 == b"efgh" && h2.flags & FIN != 0 && (a.fin_sequence, a.snd_nxt, a.state) == (Some(base.wrapping_add(8)), base.wrapping_add(9), State::FinWait1)); no_tx(&mut a, 41);

    for (w, red, prr_cr) in [(4, false, None), (6, false, None), (8, false, None), (64, true, None), (64, false, Some(0))] {
        let (mut a, _) = pair(config(64, 8), 100); a.write_with_options(b"abcd", false, true).unwrap(); a.write(b"efgh").unwrap(); a.shutdown().unwrap(); packet(&mut a, 40); a.snd_wnd = w;
        if red { a.congestion.on_timeout(a.flight(), a.snd_nxt); assert_eq!(a.congestion.cwnd(), 8); }
        if let Some(cr) = prr_cr { let mut prr = Prr::new(a.rack.diagnostic_packet_counts().unacked); prr.acknowledge(cr, 0, 8, false); a.prr = Some(prr); }
        let before = (a.snd_nxt, a.fin_sequence, a.state, a.rack.pipe(), a.prr.map(|p| (p.counters(), p.credit()))); no_tx(&mut a, 41);
        assert_eq!((a.snd_nxt, a.fin_sequence, a.state, a.rack.pipe(), a.prr.map(|p| (p.counters(), p.credit()))), before);
        a.prr = None; let ack = a.snd_nxt; ack_w(&mut a, 42, ack, 64); let (h, p) = send_pkt(&mut a, 43); assert!(p == b"efgh" && h.flags & FIN != 0);
    }
    let (mut a, _) = pair(ConnectionConfig { prr: true, prr_pacing: true, ..config(64, 8) }, 100); a.write_with_options(b"abcd", false, true).unwrap(); a.write(b"efgh").unwrap(); a.shutdown().unwrap(); packet(&mut a, 40);
    let (dl, before) = (a.pacing_deadline.unwrap(), (a.snd_nxt, a.fin_sequence, a.state, a.pacing_deadline, a.rack.pipe())); no_tx(&mut a, dl - 1);
    assert_eq!((a.snd_nxt, a.fin_sequence, a.state, a.pacing_deadline, a.rack.pipe()), before); let (h, p) = send_pkt(&mut a, dl); assert!(p == b"efgh" && h.flags & FIN != 0);

    for bud in [6, 8, 9] {
        let (mut a, _) = pair(ConnectionConfig { timestamps: true, timestamp_bytes_per_tick: bud, ..config(64, 20) }, 100); assert_eq!(a.mss, 8);
        a.write_with_options(b"abcd", false, true).unwrap(); a.write(b"efgh").unwrap(); a.shutdown().unwrap(); packet(&mut a, 1000);
        let before = (a.snd_nxt, a.fin_sequence, a.state, a.timestamp_tick, a.timestamp_bytes, a.now); small_tx(&mut a, 1001, 33);
        assert_eq!((a.snd_nxt, a.fin_sequence, a.state, a.timestamp_tick, a.timestamp_bytes, a.now), before);
        let (h, p) = send_pkt(&mut a, 1001); assert!((p.as_slice(), h.flags & FIN != 0) == (&b"efgh"[..(bud - 4).min(4) as usize], bud == 9) && a.timestamp_bytes <= bud);
        if bud < 9 { assert_eq!((a.fin_sequence, a.transmit(1001, &mut [0; 64])), (None, if bud == 6 { Ok(None) } else { Err(Error::TimestampBudgetExceeded) })); let (h, p) = send_pkt(&mut a, 2000); assert!(p == if bud == 6 { &b"gh"[..] } else { &[] } && h.flags & FIN != 0); }
    }
    for (len, after) in [(5000usize, vec![]), (2999, vec![(2000u32, 999usize)])] {
        let (mut a, _) = pair(config(8000, 1000), 100); let (base, w) = (a.snd_una, (2000u32 >> a.peer_scale) as u16); ack_w(&mut a, 40, base, w);
        a.write(&vec![1; len]).unwrap(); let end = a.acknowledged + a.send.len() as u64; a.finish_send(end, false, false, true); assert_eq!(outputs(&mut a, 50, base), [(0, 1000), (1000, 1000)]);
        ack_w(&mut a, 60, base.wrapping_add(999), w); assert_eq!(outputs(&mut a, 60, base), after); if len == 5000 { ack_w(&mut a, 70, base.wrapping_add(1000), w); assert_eq!(outputs(&mut a, 70, base), [(2000, 1000)]); }
    }
    let (mut a, _) = pair(config(3000, 1000), 100); a.take_events(); assert!(a.write(&[1; 4000]) == Ok(3000) && !a.stream_writable(None)); for _ in 0..3 { packet(&mut a, 40); }
    let ack = a.send_base.wrapping_add(999); ack_w(&mut a, 50, ack, 32768); assert!(a.send_admission_room(None) == 999 && !a.stream_writable(None) && !a.take_events().writable && a.send_backpressured);
    let ack = a.send_base.wrapping_add(1); ack_w(&mut a, 51, ack, 32768); assert!(a.stream_writable(None) && a.take_events().writable && !a.send_backpressured && a.write(&[2; 1500]) == Ok(1000));

    let (mut a, _) = pair(config(32768, 1000), 100); a.set_cork(true);
    assert!(a.stream_writable(Some(4000)) && !a.stream_writable(Some(0)) && a.write_with_options_and_notsent_lowat(&[1; 1999], true, false, Some(4000)) == Ok(1999));
    assert!(a.stream_writable(Some(4000)) && !a.stream_writable(Some(3998)) && a.write_with_options_and_notsent_lowat(&[1; 1], true, false, Some(4000)) == Ok(1));
    assert!(!a.stream_writable(Some(4000)) && a.stream_writable(Some(4001)) && a.stream_writable(None) && a.stream_writable(Some(u32::MAX)) && (a.transport_info().notsent_bytes, a.send_admission_room(Some(4000))) == (2000, 2000));
    a.set_cork(false); packet(&mut a, 40); assert!(a.transport_info().notsent_bytes == 1000 && a.stream_writable(Some(4000)) && !a.stream_writable(Some(2000)));
    let more = 21845 - a.send.len(); assert!(a.write_with_options(&vec![2; more], true, false) == Ok(more) && a.stream_writable(None) && a.write_with_options(&[2], true, false) == Ok(1) && !a.stream_writable(None) && !a.stream_writable(Some(u32::MAX)));

    let (mut a, _) = pair(config(32768, 1000), u32::MAX - 1999); a.set_cork(true); assert!(a.send.storage_bytes() == 0 && a.write_with_options_and_notsent_lowat(&[1; 3999], true, false, Some(4000)) == Ok(3999));
    let ch = a.send.storage_bytes(); assert!(ch > 0 && ch <= SEND_RING_RESERVE && a.local_tx.as_ref().unwrap().live() == 1);
    assert!(a.write_with_options_and_notsent_lowat(&[2; 9000], true, true, Some(4000)) == Ok(1) && (a.transport_info().notsent_bytes, a.send_admission_room(Some(4000)), a.send_admission_room(Some(3999))) == (4000, 0, 0));
    assert!(a.write_with_options_and_notsent_lowat(b"x", false, false, Some(4000)) == Err(Error::WouldBlock) && a.more && a.send.storage_bytes() == ch);
    a.set_cork(false); let (base, prog) = (a.send_base, a.send_progress()); small_tx(&mut a, 40, 19);
    assert!(a.send_progress() == prog && a.send_admission_room(Some(4000)) == 0 && send_pkt(&mut a, 40).1.len() == 1000 && a.send_admission_room(Some(4000)) == 1000);
    ack_w(&mut a, 41, base.wrapping_add(1000), 32768); a.set_buffer_capacities(65536, 32768, usize::MAX).unwrap(); assert_eq!(a.send_admission_room(Some(4000)), 1000);
    let seq = send_pkt(&mut a, 42).0.sequence; assert_eq!(a.send_admission_room(Some(4000)), 2000); let now = fire_rto(&mut a); assert_eq!((send_pkt(&mut a, now).0.sequence, a.send_admission_room(Some(4000))), (seq, 2000));
    let una = a.snd_una; ack_w(&mut a, now, una, 0); a.flush().unwrap();
    assert_eq!((a.transport_info().notsent_bytes, a.send_admission_room(Some(4000)), a.write_with_options_and_notsent_lowat(b"abc", true, true, Some(1)), a.send_admission_room(Some(1))), (0, 4000, Ok(1), 0));
    a.close().unwrap(); assert_eq!(a.write_with_options_and_notsent_lowat(b"x", true, false, Some(4000)), Err(Error::InvalidState));

    // General & initial pacing: fractional burst, rate cap, recovery, validation, saturation, IW, partial writes, reopen, reserved, and close triggers.
    for (alg, scale) in [(CongestionAlgorithm::Reno, 1u64), (CongestionAlgorithm::Cubic, 1000)] {
        let cfg = ConnectionConfig { pacing: Some(PacingConfig { initial_window_burst: false, ..Default::default() }), prr: false, prr_pacing: false, congestion_algorithm: alg, initial_window: InitialWindow::Iw10, timebase: CallerTimebase { units_per_second: 1_000_000 * scale, ..Default::default() }, nagle: false, ..config(65_536, 1000) };
        let (mut a, _) = pair(cfg, 0); assert!(a.pacing_enabled()); a.rtt = RttEstimator::with_timebase(1_000_000, a.config.timebase); a.rtt.sample(1); a.write(&[0x55; 20_000]).unwrap();
        let (start, base) = (40 * scale, a.snd_una); let snap = (a.pacer, a.snd_nxt, a.now, a.rack.pipe(), a.pacing_deadline); small_tx(&mut a, start, 19);
        assert_eq!((a.pacer, a.snd_nxt, a.now, a.rack.pipe(), a.pacing_deadline), snap);
        assert_eq!((outputs(&mut a, start, base).len(), a.pacing_deadline, a.next_deadline()), (2, Some(start + 1), Some(start + 1))); a.timeout(start + 1).unwrap();
        for t in [start + 1, start + 2, start + 3, start + 1000] { assert_eq!(outputs(&mut a, t, base).len(), 2); }
        assert!(a.snd_nxt.distance_from(base) == 10_000 && outputs(&mut a, start + 1001, base).is_empty());
        let (idle, high) = (start + 2_000_000 * scale, a.snd_nxt); ack_w(&mut a, idle, high, 65_535);
        assert_eq!(outputs(&mut a, idle, base).len(), 2); no_tx(&mut a, idle); a.abort(); assert_eq!(a.general_pacing_deadline(idle), None);
    }
    for scale in [1u64, 1000] {
        let cfg = ConnectionConfig { pacing: Some(PacingConfig { max_bytes_per_second: Some(1_000_000), max_burst_segments: 1, ..Default::default() }), prr: false, nagle: false, initial_window: InitialWindow::Iw10, timebase: CallerTimebase { units_per_second: 1_000_000 * scale, ..Default::default() }, ..config(65_536, 1000) };
        let (mut a, _) = pair(cfg, 0); a.rtt = RttEstimator::with_timebase(1_000_000, a.config.timebase); a.write(&[0x55; 10_000]).unwrap();
        let (start, due) = (40 * scale, 40 * scale + 80_000 * scale); packet(&mut a, start); assert_eq!(a.pacing_deadline, Some(due)); a.rtt.sample(scale); let debt = a.pacer; no_tx(&mut a, start); assert_eq!(a.pacer, debt);
        let snap = (a.pacer, a.snd_nxt, a.now, a.pacing_deadline); small_tx(&mut a, due, 19); assert_eq!((a.pacer, a.snd_nxt, a.now, a.pacing_deadline), snap);
        packet(&mut a, due); let next = due + 1000 * scale; assert_eq!(a.pacing_deadline, Some(next)); no_tx(&mut a, next - 1); packet(&mut a, next); assert_eq!(a.pacing_deadline, Some(next + 1000 * scale));
    }
    for rack in [false, true] {
        let mut a = rack_flight(0); (a.config.pacing, a.config.rack) = (Some(PacingConfig { max_burst_segments: 1, ..Default::default() }), rack);
        strict_ack(&mut a, 200_000, 0, &[(7000, 10_000)]); let before = a.prr.unwrap(); assert_eq!((prr_packet(&mut a, 200_000).1, a.prr.unwrap().counters().2), (1000, before.counters().2 + 1));
        let (dl, debt, cr) = (a.pacing_deadline.unwrap(), a.pacer, a.prr.unwrap().counters()); a.retx_pending = true; a.immediate_ack();
        assert!(send_pkt(&mut a, 200_000).1.is_empty() && a.pacer == debt && a.prr.unwrap().counters() == cr);
        no_tx(&mut a, dl - 1); small_tx(&mut a, dl, 19); assert_eq!(a.pacer, debt); prr_packet(&mut a, dl);
        let debt = a.pacer; a.write(&[0x55; 6000]).unwrap(); strict_ack(&mut a, dl, 10_000, &[]); assert!(a.prr.is_none() && a.pacer == debt); no_tx(&mut a, dl);
        let (due, base) = (a.general_pacing_deadline(dl).unwrap(), a.snd_una); assert_eq!(outputs(&mut a, due, base).len(), 1);
    }
    let (mut a, _) = primed_pair(ConnectionConfig { pacing: Some(PacingConfig::default()), prr: false, ..cubic_cfg(32_000, 1000, false, false) }, 100);
    let (base, mut now) = (a.snd_una, 100_000); a.write(&[0x55; 20_000]).unwrap(); for _ in 0..10 { packet(&mut a, now); now = a.general_pacing_deadline(now).unwrap_or(now); }
    hw_ack(&mut a, now + 100_000, base.wrapping_add(10_000), ACK); assert_eq!(a.congestion.cwnd(), 20_000);

    for p in [PacingConfig { rate_gain_percent: 0, ..Default::default() }, PacingConfig { max_bytes_per_second: Some(0), ..Default::default() }, PacingConfig { max_burst_segments: 0, ..Default::default() }, PacingConfig { max_burst_segments: u32::MAX, ..Default::default() }] {
        let cfg = ConnectionConfig { pacing: Some(p), ..Default::default() };
        assert!(matches!(Connection::active(tuple(), cfg.clone(), 0, 0), Err(Error::InvalidArgument)) && matches!(crate::Endpoint::new(crate::EndpointConfig { connection: cfg, ..Default::default() }, [1; 32], 0, |_| true), Err(crate::EndpointError::Connection(Error::InvalidArgument))));
    }
    let (mut a, _) = pair(ConnectionConfig { pacing: Some(PacingConfig { max_bytes_per_second: Some(1), ..Default::default() }), initial_window: InitialWindow::Iw10, nagle: false, ..config(1024, 1) }, 0);
    a.write(b"abcdef").unwrap(); let base = a.snd_una;
    assert!(outputs(&mut a, u64::MAX, base).len() == 2 && a.last_sent == u64::MAX && a.pacing_deadline == Some(u64::MAX) && outputs(&mut a, u64::MAX, base).is_empty());
    a.immediate_ack(); let debt = a.pacer; assert!(send_pkt(&mut a, u64::MAX).1.is_empty() && a.pacer == debt);

    for (alg, policy, mss, scale) in [(CongestionAlgorithm::Reno, InitialWindow::Rfc5681, 500, 1u64), (CongestionAlgorithm::Reno, InitialWindow::Iw10, 1460, 1000), (CongestionAlgorithm::Cubic, InitialWindow::Rfc5681, 9000, 1000), (CongestionAlgorithm::Cubic, InitialWindow::Iw10, 1000, 1)] {
        let cfg = ConnectionConfig { congestion_algorithm: alg, initial_window: policy, timebase: CallerTimebase { units_per_second: 1_000_000 * scale, ..Default::default() }, ..config(131072, mss) };
        let (mut a, _) = startup_paced(cfg, u32::MAX - 4999); let (start, iw, base) = (100_001 * scale, a.initial_window(), a.snd_nxt); a.write(&vec![7; (iw * 2) as usize]).unwrap();
        let before = (a.snd_nxt, a.pacer, a.initial_pacing_open); small_tx(&mut a, start, 19); assert_eq!((a.snd_nxt, a.pacer, a.initial_pacing_open), before);
        let sent = outputs(&mut a, start, base); assert!(sent.iter().map(|p| p.1).sum::<usize>() == iw as usize && (a.snd_nxt, a.congestion.cwnd()) == (base.wrapping_add(iw), iw) && outputs(&mut a, start, base).is_empty() && a.general_pacing_deadline(start).is_some());
    }
    let start = 100_001; let iw10 = |ecn, alg| ConnectionConfig { congestion_algorithm: alg, initial_window: InitialWindow::Iw10, ecn, ..config(65536, 1000) };
    let (mut a, _) = startup_paced(iw10(false, CongestionAlgorithm::Reno), 100); let (base, sc) = (a.snd_una, a.peer_scale);
    ack_w(&mut a, start, base, (3000u32 >> sc) as u16); a.write(&[7; 2000]).unwrap(); assert_eq!(outputs(&mut a, start, base).len(), 2);
    a.write(&[8; 18000]).unwrap(); assert_eq!(outputs(&mut a, start, base).len(), 1); ack_w(&mut a, start + 1, base, (6000u32 >> sc) as u16); assert_eq!(outputs(&mut a, start + 1, base).len(), 3);
    ack_w(&mut a, start + 2, base, (60000u32 >> sc) as u16); assert!(outputs(&mut a, start + 2, base).len() == 4 && a.snd_nxt.distance_from(base) == 10000 && outputs(&mut a, start + 2, base).is_empty());

    for capped in [false, true] {
        let (mut a, _) = startup_paced(iw10(false, CongestionAlgorithm::Reno), 100); let p = a.config.pacing.as_mut().unwrap();
        if capped { p.max_bytes_per_second = Some(10000); } else { p.initial_window_burst = false; } a.write(&[7; 20000]).unwrap(); let base = a.snd_una;
        assert!(outputs(&mut a, start, base).len() == 2 && a.general_pacing_deadline(start).is_some());
    }
    let (mut a, _) = startup_paced(iw10(false, CongestionAlgorithm::Reno), u32::MAX - 4999); a.write(&[7; 20000]).unwrap(); let (mut bytes, base) = ([0; 1500], a.snd_nxt);
    for i in 0..10 {
        let n = a.transmit_selected(if i == 0 { start } else { start + 500_000 }, &mut bytes, true).unwrap().unwrap(); assert_eq!(wire::parse(ip(tuple()), &bytes[..n]).unwrap().header.sequence, base.wrapping_add(i * 1000).0);
        let (mut d, before) = (a.last_departure.unwrap(), a.pacer); assert!(d.initial_burst && a.reserved_pacing_deadline(start + 500_000, &d).is_none() && a.pacer == before);
        a.accept_reserved_output(start + 500_000, &mut d, 0, 1000, true).unwrap();
    }
    assert!(a.snd_nxt.distance_from(base) == 10000 && a.general_pacing_deadline(start + 500_000).is_some() && a.last_sent == start + 500_000);

    let (mut a, _) = startup_paced(iw10(false, CongestionAlgorithm::Cubic), 100); let base = a.snd_una; a.write(&[7; 30000]).unwrap();
    assert_eq!(outputs(&mut a, start, base).len(), 10); ack_cur(&mut a, start + 100_000, base.wrapping_add(10000));
    assert!(!a.initial_pacing_open && a.congestion.cwnd() == 20000 && outputs(&mut a, start + 100_000, base).len() == 2 && outputs(&mut a, start + 100_000, base).is_empty());
    let high = a.snd_nxt; ack_cur(&mut a, start + 200_000, high); assert!(!a.initial_pacing_open && outputs(&mut a, start + 200_000, base).len() == 2);

    let (mut a, _) = startup_paced(iw10(false, CongestionAlgorithm::Reno), 100); let base = a.snd_una; a.write(&[7; 2000]).unwrap(); outputs(&mut a, start, base);
    let end = a.snd_nxt; ack_cur(&mut a, start + 100_000, end); a.write(&[7; 20000]).unwrap(); assert!(outputs(&mut a, start + 2_000_000, base).len() == 2 && !a.initial_pacing_open);

    let (mut a, _) = startup_paced(iw10(false, CongestionAlgorithm::Reno), 100); let base = a.snd_una; a.write(&[7; 20000]).unwrap(); outputs(&mut a, start, base);
    let (due, old) = (fire_rto(&mut a), a.snd_nxt); assert!(!a.initial_pacing_open && outputs(&mut a, due, base).len() == 1 && a.snd_nxt == old);

    let (mut a, _) = startup_paced(iw10(false, CongestionAlgorithm::Reno), 100); let base = a.snd_una; a.write(&[7; 4000]).unwrap(); assert_eq!(outputs(&mut a, start, base).len(), 4);
    a.lower_mss(500).unwrap(); a.write(&[7; 16000]).unwrap(); assert!(a.retx_pending && a.initial_pacing_room() == 0 && outputs(&mut a, start, base).is_empty());
    let due = a.general_pacing_deadline(start).unwrap(); assert!(due > start && outputs(&mut a, due - 1, base).is_empty() && (outputs(&mut a, due, base), a.initial_pacing_open) == (vec![(0, 500)], false));

    let cfg = ConnectionConfig { pacing: Some(PacingConfig::default()), initial_window: InitialWindow::Iw10, nagle: false, ..config(65536, 1000) };
    let mut a = Connection::active(tuple(), cfg.clone(), 100, 0).unwrap(); packet(&mut a, 0); let due = fire_rto(&mut a); assert!(!a.initial_pacing_open);
    let syn = packet(&mut a, due); let mut b = Connection::passive(reverse(tuple()), cfg, 900, due + 1, &wire::parse(ip(tuple()), &syn).unwrap()).unwrap();
    deliver(&mut b, &mut a, due + 100_000); deliver(&mut a, &mut b, due + 100_001); a.write(&[7; 20000]).unwrap(); let base = a.snd_una; assert_eq!(outputs(&mut a, due + 100_002, base).len(), 2);

    let (mut a, _) = startup_paced(iw10(false, CongestionAlgorithm::Reno), 100); let base = a.snd_una; ack_w(&mut a, start, base, 0); a.write(&[7; 20000]).unwrap();
    let due = a.persist_deadline.unwrap(); a.timeout(due).unwrap(); assert!(outputs(&mut a, due, base).is_empty() && a.initial_pacing_open);
    ack_w(&mut a, due + 100_000, base, 60000); assert_eq!(outputs(&mut a, due + 100_000, base).len(), 10);

    let (mut a, _) = startup_paced(iw10(true, CongestionAlgorithm::Cubic), 100); assert!(a.transport_info().ecn_negotiated);
    let (base, next, win) = (a.snd_una, a.receive.next(), (a.snd_wnd >> a.peer_scale) as u16); a.write(&[7; 2000]).unwrap(); assert_eq!(outputs(&mut a, start, base).len(), 2);
    a.write(&[7; 18000]).unwrap(); inject(&mut a, start, next, base, ACK | ECE, win, &[]);
    assert!(a.congestion.in_ecn_response(a.snd_una) && a.prr.is_none() && a.congestion.cwnd() == 7000 && a.initial_pacing_room() == 0 && outputs(&mut a, start, base).is_empty());
    let due = a.general_pacing_deadline(start).unwrap(); assert_eq!(outputs(&mut a, due, base).len(), 1);
}
