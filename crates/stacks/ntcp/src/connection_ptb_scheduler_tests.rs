use super::*;
use crate::{CongestionAlgorithm, CorrelatedPmtu, CorrelatedSegment, PmtuFeedback, PmtuReport, PmtudConfig};

pub(super) type Span = (Seq, Seq, u32);

pub(super) fn cfg(sack: bool, congestion_algorithm: CongestionAlgorithm) -> ConnectionConfig {
    ConnectionConfig {
        pmtud: Some(PmtudConfig { initial_search_low: Some(1500), ..PmtudConfig::new(1500) }),
        initial_window: InitialWindow::Iw10, nagle: false, timestamps: false, sack,
        congestion_algorithm, ..config(65_536, 1460)
    }
}

pub(super) fn header(a: &Connection) -> u16 { if a.tuple().local.is_ipv4() { 20 } else { 40 } }

pub(super) fn span(a: &Connection, bytes: &[u8]) -> Span {
    let s = wire::parse(ip(a.tuple()), bytes).unwrap();
    let start = Seq(s.header.sequence);
    let len = s.payload.len() as u32 + u32::from(s.header.flags & FIN != 0);
    (start, start.wrapping_add(len), bytes.len() as u32 + u32::from(header(a)))
}

pub(super) fn host_estimate(a: &Connection, current: bool) -> Option<u32> {
    current.then(|| a.path_mtu_info().unwrap().current_mtu)
}

pub(super) fn report_full(a: &mut Connection, now: Instant, s: Span, candidate: u32, current: bool) -> PmtuReport {
    let h = header(a);
    a.correlated_pmtu_feedback(now, CorrelatedPmtu {
        segment: CorrelatedSegment { start: s.0.0, end: s.1.0, ip_packet_len: s.2, ip_header_len: h },
        quoted_packet_len: s.2, candidate_mtu: candidate, current_path: current, path_estimate: host_estimate(a, current),
    }, None).unwrap()
}

pub(super) fn report_on(a: &mut Connection, now: Instant, s: Span, candidate: u32, current: bool) -> PmtuFeedback {
    report_full(a, now, s, candidate, current).feedback
}

pub(super) fn report(a: &mut Connection, now: Instant, s: Span, candidate: u32) -> PmtuFeedback {
    report_on(a, now, s, candidate, true)
}

pub(super) fn input(to: &mut Connection, bytes: &[u8], now: Instant) {
    to.input(now, &wire::parse(ip(reverse(to.tuple())), bytes).unwrap()).unwrap();
}

pub(super) fn poll(a: &mut Connection, now: Instant, limit: usize) -> Vec<Vec<u8>> {
    let (mut pkts, mut out) = (Vec::new(), vec![0; 65_535]);
    while pkts.len() < limit {
        match a.transmit(now, &mut out).unwrap() {
            Some(n) => pkts.push(out[..n].to_vec()),
            None => break,
        }
    }
    pkts
}

pub(super) fn drain(b: &mut Connection, a: &mut Connection, now: Instant) {
    for bytes in poll(b, now, 16) { input(a, &bytes, now); }
}

pub(super) fn payload_matches(a: &Connection, bytes: &[u8], data: &[u8]) {
    let s = wire::parse(ip(a.tuple()), bytes).unwrap();
    let off = Seq(s.header.sequence).distance_from(a.iss.wrapping_add(1)) as usize;
    assert_eq!(s.payload, &data[off..off + s.payload.len()]);
}

pub(super) fn rto(a: &mut Connection) {
    while a.consecutive_timeouts == 0 {
        let (_, dl) = a.loss_timer.unwrap();
        a.timeout(dl).unwrap();
    }
}

pub(super) fn warm(a: &mut Connection, b: &mut Connection, segments: u32, now: &mut Instant) {
    let mut sink = vec![0; 65_536];
    while a.congestion.cwnd() < segments * a.mss as u32 || a.send.len() != 0 {
        if a.send.len() == 0 { a.write(&vec![1; a.congestion.cwnd() as usize]).unwrap(); }
        for bytes in poll(a, *now, 64) { input(b, &bytes, *now); }
        drain(b, a, *now);
        while b.read(&mut sink).is_ok_and(|n| n != 0) {}
        *now += 1;
    }
    assert_eq!(a.snd_una, a.snd_nxt);
}

pub(super) fn offset(a: &Connection, seq: Seq) -> usize { seq.distance_from(a.send_base) as usize }

pub(super) fn payload_len(a: &Connection, bytes: &[u8]) -> u32 {
    wire::parse(ip(a.tuple()), bytes).unwrap().payload.len() as u32
}

pub(super) fn emit_span(a: &mut Connection, now: Instant) -> Span {
    let b = packet(a, now);
    span(a, &b)
}

fn send_spans(a: &mut Connection, now: Instant, limit: usize) -> Vec<(Span, Vec<u8>)> {
    poll(a, now, limit).into_iter().map(|b| (span(a, &b), b)).collect()
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc1191#section-6.2
//= type=test
//= reason=Every accepted correlated report is a drop notification separate from the estimate policy (Connection::accept_pmtu_report): Host-correlated Unchanged reports about the current or an older path incarnation, Deferred and Decreased reports, and a ring-matched legacy pmtu_feedback report below the recorded submitted size whether or not the estimate falls, all add the quoted span's eligible outstanding, unSACKed, never-retransmitted bytes as exact repair work, which TCP retransmits at the currently authorized size; a Deferred report's suspicious size waits for authorization, its dropped range does not. The dual-family real-receiver scheduler test repairs the ranges of four successively smaller PTBs that, below proven delivery, leave the estimate unchanged; Host tests repair a deferred report replayed after ledger eviction and, as advice only, after path replacement; the isolated namespace tcp-burst case repairs every range named by real router PTBs, including those that left the estimate unchanged. A Host UDP flow receives the same advice as UdpEvent::PacketTooBig.
//# Also, the instance that sent the datagram that elicited the Datagram Too Big message should be notified that its datagram has been dropped, even if the PMTU estimate has not changed, so that it may retransmit the dropped datagram.
//= https://www.rfc-editor.org/rfc/rfc8201#section-5.2
//= type=test
//= reason=Every accepted correlated report is a drop notification separate from the estimate policy (Connection::accept_pmtu_report): Host-correlated Unchanged reports (at or above the IPv6 minimum and below the packet size) about the current or an older path incarnation, Deferred and Decreased reports, and a ring-matched legacy pmtu_feedback report below the recorded submitted size whether or not the estimate falls, all add the quoted span's eligible outstanding, unSACKed, never-retransmitted bytes as exact repair work, which TCP retransmits at the currently authorized size; a Deferred report's suspicious size waits for authorization, its dropped data does not. The dual-family real-receiver scheduler test repairs the ranges of four successively smaller PTBs that, below proven delivery, leave the estimate unchanged; Host tests repair a deferred report replayed after ledger eviction and, as advice only, after path replacement; the isolated namespace tcp-burst case repairs every range named by real router PTBs, including those that left the estimate unchanged. A Host UDP flow receives the same advice as UdpEvent::PacketTooBig.
//# Also, the instance that sent the packet that elicited the Packet Too Big message should be notified that its packet has been dropped, even if the PMTU estimate has not changed, so that it may retransmit the dropped data.
//= https://www.rfc-editor.org/rfc/rfc1191#section-6.4
//= type=test
//= reason=A PTB never causes a retransmission by itself: it only adds eligible bytes to the connection's pending repair set, which duplicate, repair-copy, path-incarnation and size variants and reports about a flight an RTO took over never enlarge, and each pending byte is repaired at most once. A notification that adds new work enters Restart, which admits one accepted physical repair packet until useful ACK progress (a cumulative advance or newly SACKed bytes; DSACK-only, duplicate and window-only ACKs do not count); remaining work then follows ordinary congestion admission. The dual-family real-receiver scheduler test sends four successively decreasing PTBs, one per oversized original, across many output polls without an ACK and observes exactly one repair packet, then every remaining byte resent exactly once without a timeout; Host reservation tests keep one physical packet when a racing decrease splits the repair; the isolated namespace tcp-burst case shows one repair packet, within a quoted range, before the first useful ACK for three real router PTBs, and no range resent twice between ACK progress.
//# Note: One MUST not retransmit in response to every Datagram Too Big message, since a burst of several oversized segments will give rise to several such messages and hence several retransmissions of the same data. If the new estimated PMTU is still wrong, the process repeats, and there is an exponential growth in the number of superfluous segments sent!
fn successive_ptbs_admit_one_repair_until_useful_ack_then_ordinary_admission() {
    use CongestionAlgorithm::{Cubic, Reno};
    for (ipv4, iss, sack, algorithm) in [
        (true, 0, true, Reno), (true, u32::MAX - 3000, false, Cubic),
        (false, 0, false, Reno), (false, u32::MAX - 3000, true, Cubic),
    ] {
        let (mut a, mut b) = super::pmtud_policy::family_pair(cfg(sack, algorithm), ipv4, iss);
        let data: Vec<u8> = (0..8 * a.mss).map(|i| (i * 7 + 3) as u8).collect();
        a.write(&data[..6 * a.mss]).unwrap();
        let sent: Vec<(Span, Vec<u8>)> = (0..6).map(|_| { let bytes = packet(&mut a, 40); (span(&a, &bytes), bytes) }).collect();
        let high = sent[5].0.1;
        input(&mut b, &sent[0].1, 41);
        input(&mut b, &sent[5].1, 41);
        drain(&mut b, &mut a, 42);
        assert_eq!(a.snd_una, sent[0].0.1);
        let (segments, ssthresh) = (a.congestion.cwnd() / a.mss as u32, a.congestion.ssthresh());
        let mut repairs = Vec::new();
        for (k, candidate) in [(1, 1400), (2, 1350), (3, 1300), (4, 1280)] {
            let (now, before) = (42 + k as u64, a.rto_deadline);
            assert_ne!(report(&mut a, now, sent[k].0, candidate), PmtuFeedback::Rejected);
            assert_eq!(a.rto_deadline, before);
            repairs.extend(poll(&mut a, now, 8).into_iter().filter(|p| !span(&a, p).0.at_or_after(high)));
        }
        assert_eq!(repairs.len(), 1);
        let first = span(&a, &repairs[0]);
        assert_eq!((first.0, first.2, first.1), (sent[1].0.0, 1500, first.0.wrapping_add(a.mss as u32)));
        payload_matches(&a, &repairs[0], &data);
        assert_eq!((a.rto_deadline, a.congestion.cwnd(), a.congestion.ssthresh()), (Some(43 + a.rto()), segments * a.mss as u32, ssthresh));
        assert!(!a.congestion.in_recovery() && a.sack_recovery.is_none() && a.prr.is_none() && a.consecutive_timeouts == 0);
        let pending = a.ptb.pending as u32;
        assert_eq!((pending, a.ptb_estimate()), (sent[4].0.1.distance_from(first.1), a.flight() - pending));
        input(&mut b, &sent[5].1, 50);
        drain(&mut b, &mut a, 50);
        assert!(poll(&mut a, 50, 8).iter().all(|p| span(&a, p).0.at_or_after(high)) && a.ptb.pending as u32 == pending);
        a.write(&data[6 * a.mss..]).unwrap();
        input(&mut b, &repairs[0], 60);
        drain(&mut b, &mut a, 60);
        let (mut covered, mut now) = (first.1, 61);
        while a.snd_una != a.snd_nxt || a.send.len() > a.snd_nxt.distance_from(a.send_base) as usize {
            assert!(now < 200 && a.consecutive_timeouts == 0);
            let (est, was_pending) = (a.ptb_estimate(), !a.ptb_idle());
            let burst = poll(&mut a, now, 32);
            let (mut bytes_sent, mut fresh_seen) = (0, false);
            for bytes in &burst {
                let s = span(&a, bytes);
                if s.0.at_or_after(high) {
                    fresh_seen = true;
                } else {
                    assert!(!fresh_seen && s.0 == covered);
                    covered = s.1;
                    bytes_sent += s.1.distance_from(s.0);
                    payload_matches(&a, bytes, &data);
                }
                input(&mut b, bytes, now);
            }
            if was_pending && !a.congestion.in_recovery() {
                assert!(bytes_sent <= a.congestion.cwnd().saturating_sub(est));
            }
            drain(&mut b, &mut a, now);
            now += 1;
        }
        assert_eq!(covered, sent[4].0.1);
        let mut received = vec![0; data.len()];
        assert_eq!(b.read(&mut received).unwrap(), data.len());
        assert_eq!(received, data);
    }
}

#[test]
fn non_head_timers_failed_encode_and_cwnd_full_restart() {
    for (ipv4, iss) in [(true, 0), (false, u32::MAX - 3000)] {
        let (mut a, mut b) = super::pmtud_policy::family_pair(cfg(true, CongestionAlgorithm::Reno), ipv4, iss);
        let data: Vec<u8> = (0..3 * 1460).map(|i| i as u8).collect();
        a.write(&data).unwrap();
        let sent: Vec<Span> = (0..3).map(|_| emit_span(&mut a, 40)).collect();
        let (high, dl) = (sent[2].1, a.rto_deadline);
        assert_ne!(report(&mut a, 45, sent[1], 1280), PmtuFeedback::Rejected);
        assert!(!a.retx_pending);
        let pending = a.ptb.pending;
        assert_eq!(a.transmit(45, &mut [0; 40]), Err(Error::OutputTooSmall));
        assert_eq!((a.ptb.pending, a.rto_deadline, a.send.retransmitted(offset(&a, sent[1].0))), (pending, dl, false));
        let repairs: Vec<_> = poll(&mut a, 46, 8).into_iter().filter(|p| !span(&a, p).0.at_or_after(high)).collect();
        assert_eq!((repairs.len(), span(&a, &repairs[0]).0, a.rto_deadline), (1, sent[1].0, dl));
        payload_matches(&a, &repairs[0], &data);
        assert_ne!(report(&mut a, 47, sent[0], 1280), PmtuFeedback::Rejected);
        assert_ne!(report(&mut a, 47, sent[2], 1280), PmtuFeedback::Rejected);
        assert!(poll(&mut a, 47, 8).iter().all(|p| span(&a, p).0.at_or_after(high)));
        input(&mut b, &repairs[0], 48);
        drain(&mut b, &mut a, 48);
        let next = poll(&mut a, 49, 1);
        let h = span(&a, &next[0]);
        assert_eq!((h.0, h.1.distance_from(h.0) as usize, a.rto_deadline), (sent[0].0, a.mss, Some(49 + a.rto())));
        payload_matches(&a, &next[0], &data);
        rto(&mut a);
        assert!(a.ptb_idle() && !a.send.retransmitted(high.distance_from(a.send_base) as usize - 1));
        let now = a.now;
        assert_ne!(report(&mut a, now, sent[2], 1280), PmtuFeedback::Rejected);
        assert!(a.ptb_idle());
    }
    // Restart segment is admitted even when cwnd is full.
    for (ipv4, alg) in [(true, CongestionAlgorithm::Reno), (false, CongestionAlgorithm::Cubic)] {
        let (mut a, _) = super::pmtud_policy::family_pair(cfg(true, alg), ipv4, 7);
        let data: Vec<u8> = (0..10 * a.mss).map(|i| (i * 3) as u8).collect();
        a.write(&data).unwrap();
        let sent: Vec<Span> = (0..10).map(|_| emit_span(&mut a, 40)).collect();
        assert_eq!(a.flight(), a.congestion.cwnd());
        assert!(matches!(report(&mut a, 45, sent[9], 1280), PmtuFeedback::Decreased { mtu: 1280 }));
        assert!(a.ptb_estimate() >= a.congestion.cwnd());
        let repairs = poll(&mut a, 46, 8);
        assert_eq!(repairs.len(), 1);
        let r = span(&a, &repairs[0]);
        assert!(r.0 == sent[9].0 && r.2 <= 1280 && !a.ptb_idle() && poll(&mut a, 47, 8).is_empty());
        payload_matches(&a, &repairs[0], &data);
    }
}

#[test]
fn rfc6675_ptb_copy_counting_and_high_rxt_passing() {
    use CongestionAlgorithm::{Cubic, Reno};
    for (ipv4, alg, mode) in [(true, Reno, 0u8), (false, Cubic, 1), (true, Cubic, 2), (false, Reno, 2)] {
        let (mut a, mut b) = super::pmtud_policy::family_pair(ConnectionConfig { delayed_ack_us: 0, ..cfg(true, alg) }, ipv4, 11);
        let mut now = 40;
        warm(&mut a, &mut b, 30, &mut now);
        let n = (a.congestion.cwnd() / a.mss as u32) as usize;
        a.write(&vec![9; n * a.mss]).unwrap();
        let sent = send_spans(&mut a, now, 64);
        assert!(sent.len() >= 16);
        for k in [0, 3, 4, 5] { input(&mut b, &sent[k].1, now + 1); }
        drain(&mut b, &mut a, now + 1);
        let entry = poll(&mut a, now + 2, 8);
        assert_eq!((entry.len(), span(&a, &entry[0]).0), (1, sent[1].0.0));
        let high_rxt = a.sack_recovery.unwrap().high_rxt;
        assert_eq!(report(&mut a, now + 3, sent[6].0, 1280), PmtuFeedback::Deferred);
        let repairs = poll(&mut a, now + 3, 8);
        assert_eq!(repairs.len(), 1);
        let r = span(&a, &repairs[0]);
        let copy = r.1.distance_from(r.0);
        assert_eq!((r.0, a.sack_recovery.unwrap().high_rxt, a.ptb.copies, a.send.ptb_copy(offset(&a, r.0))), (sent[6].0.0, high_rxt, copy as usize, true));
        if mode == 1 {
            rto(&mut a);
            assert_eq!((a.ptb.copies, a.send.ptb_copy(offset(&a, r.0))), (0, false));
            continue;
        }
        if mode == 0 {
            input(&mut b, &sent[7].1, now + 4);
            drain(&mut b, &mut a, now + 4);
            let rec = a.sack_recovery.unwrap();
            assert_eq!(rec.pipe, a.scoreboard.pipe(a.snd_una, a.data_high(), rec.high_rxt, a.mss as u32) + copy);
            for (_, bytes) in &sent[8..] { input(&mut b, bytes, now + 5); }
            drain(&mut b, &mut a, now + 5);
            assert!(a.scoreboard.is_lost(r.0, a.mss as u32));
            let mut retx = Vec::new();
            for t in 6..12 {
                for bytes in poll(&mut a, now + t, 8) {
                    let s = span(&a, &bytes);
                    assert!(!s.1.after(r.0) || !r.1.after(s.0));
                    retx.push(s.0);
                }
            }
            assert!(retx.contains(&sent[2].0.0) && a.ptb.copies == copy as usize);
            input(&mut b, &repairs[0], now + 12);
            drain(&mut b, &mut a, now + 12);
            assert_eq!((a.ptb.copies, a.send.ptb_copy(offset(&a, r.0))), (0, false));
        } else {
            // mode == 2: s7 lost too -> HighRxt passes s6 copy so SetPipe counts it once.
            for (_, bytes) in &sent[8..] { input(&mut b, bytes, now + 4); }
            drain(&mut b, &mut a, now + 4);
            let mut s2 = None;
            for t in 5..12 {
                for bytes in poll(&mut a, now + t, 8) {
                    let s = span(&a, &bytes);
                    assert!(!s.1.after(r.0) || !r.1.after(s.0));
                    if s.0 == sent[2].0.0 { s2 = Some(bytes); }
                }
                if a.sack_recovery.unwrap().high_rxt.after(r.1) { break; }
            }
            let rec = a.sack_recovery.unwrap();
            assert_eq!((rec.high_rxt, a.ptb.copies, a.send.ptb_copy(offset(&a, r.0))), (sent[7].0.1, 0, false));
            input(&mut b, &entry[0], now + 12);
            input(&mut b, &s2.unwrap(), now + 12);
            drain(&mut b, &mut a, now + 12);
            let rec = a.sack_recovery.unwrap();
            let setpipe = a.scoreboard.pipe(a.snd_una, a.data_high(), rec.high_rxt, a.mss as u32);
            let fresh = a.data_high().distance_from(sent[sent.len() - 1].0.1);
            assert_eq!((a.snd_una, rec.pipe, a.recovery_pipe(rec.high_rxt), setpipe), (r.0, setpipe, setpipe, copy + sent[7].0.1.distance_from(sent[7].0.0) + fresh));
        }
    }
}

#[test]
fn probe_attribution_tlp_suppression_coexistence_newreno_and_pacing() {
    use CongestionAlgorithm::{Cubic, Reno};
    // 1. Probe attribution with repair across every accepted class (Unchanged, Deferred, Decreased, older incarnation).
    for (ipv4, class) in [(true, 0u8), (false, 1), (true, 2), (false, 3)] {
        let low: u32 = if ipv4 { 1200 } else { 1400 };
        let mut c = ConnectionConfig { delayed_ack_us: 0, ..cfg(true, Reno) };
        c.pmtud = Some(PmtudConfig { initial_mtu: Some(low), initial_search_low: Some(low), ..PmtudConfig::new(1500) });
        let (mut a, mut b) = super::pmtud_policy::family_pair(c, ipv4, 21);
        let (ip_h, mut now) = (u32::from(header(&a)), 40);
        let warm_len = if class == 1 { (low - ip_h - 20) as usize } else { 1 };
        a.write(&vec![3; warm_len]).unwrap();
        let bytes = packet(&mut a, now);
        input(&mut b, &bytes, now);
        drain(&mut b, &mut a, now);
        now += 1;
        a.write(&vec![7; 20_000]).unwrap();
        let first = packet(&mut a, now);
        let (probe, p) = (a.pmtud.as_ref().unwrap().probe.unwrap(), span(&a, &first));
        assert!(p.2 == probe.size && probe.size > low && !poll(&mut a, now, 16).is_empty());
        let (cand, cur, exp) = match class {
            0 => (low + 20, true, PmtuFeedback::Unchanged),
            1 => (low - 100, true, PmtuFeedback::Deferred),
            2 => (low - 100, true, PmtuFeedback::Decreased { mtu: low - 100 }),
            _ => (low - 100, false, PmtuFeedback::Unchanged),
        };
        let (cwnd, ssthresh, mss) = (a.congestion.cwnd(), a.congestion.ssthresh(), a.mss);
        assert_eq!(report_on(&mut a, now + 1, p, cand, cur), exp);
        assert!(a.pmtud.as_ref().unwrap().provable_probe().is_none() && a.ptb.pending as u32 == p.1.distance_from(p.0));
        let raw: Vec<_> = (0..4).flat_map(|t| poll(&mut a, now + 1 + t, 8)).collect();
        let repairs: Vec<_> = raw.iter().map(|x| span(&a, x)).collect();
        let auth = a.path_mtu_info().unwrap().current_mtu;
        assert!(repairs.len() == 1 && repairs[0].0 == p.0 && repairs[0].2 <= auth && auth == if class == 2 { low - 100 } else { low });
        if a.mss == mss { assert_eq!((a.congestion.cwnd(), a.congestion.ssthresh()), (cwnd, ssthresh)); }
        assert!(!a.congestion.in_recovery() && a.sack_recovery.is_none());
    }

    // 2. TLP suppressed while PTB work is pending and resumes after drain.
    for (ipv4, ptb) in [(true, true), (true, false), (false, true)] {
        let (mut a, mut b) = super::pmtud_policy::family_pair(ConnectionConfig { rack: true, tlp: true, delayed_ack_us: 0, ..cfg(true, Reno) }, ipv4, 31);
        let mut now = 40;
        warm(&mut a, &mut b, 12, &mut now);
        a.write(&vec![4; 4 * a.mss]).unwrap();
        let sent = send_spans(&mut a, now, 8);
        let pto = a.tlp_deadline.unwrap();
        if !ptb {
            a.timeout(pto).unwrap();
            assert!(a.tlp_pending && poll(&mut a, pto, 8).len() == 1 && a.tlp_end.is_some());
            continue;
        }
        assert_ne!(report(&mut a, now, sent[1].0, 1280), PmtuFeedback::Rejected);
        assert_ne!(report(&mut a, now, sent[2].0, 1280), PmtuFeedback::Rejected);
        assert_eq!(poll(&mut a, now, 8).len(), 1);
        assert!(a.tlp_deadline.is_none() && a.loss_timer.unwrap().0 != LossTimer::Pto);
        a.timeout(pto).unwrap();
        assert!(!a.tlp_pending && poll(&mut a, pto, 8).is_empty() && a.tlp_end.is_none());
        now = pto;
        for k in [0, 3] { input(&mut b, &sent[k].1, now); }
        drain(&mut b, &mut a, now);
        while a.snd_una != a.snd_nxt {
            if !a.ptb_idle() { assert!(a.tlp_deadline.is_none() && !a.tlp_pending); }
            let out = poll(&mut a, now, 8);
            for bytes in &out { input(&mut b, bytes, now); }
            drain(&mut b, &mut a, now);
            if out.is_empty() { now = a.next_deadline().unwrap().max(now + 1); a.timeout(now).unwrap(); }
        }
        a.write(&vec![6; 2 * a.mss]).unwrap();
        assert_eq!(poll(&mut a, now, 8).len(), 2);
        let (timer, dl) = a.loss_timer.unwrap();
        assert_eq!(timer, LossTimer::Pto);
        a.timeout(dl).unwrap();
        assert!(a.tlp_pending && poll(&mut a, dl, 8).len() == 1 && a.tlp_end.is_some());
    }

    // 3. Coexistence with SACK/RACK recovery and PRR.
    for (ipv4, rack, prr, alg) in [(true, false, false, Reno), (false, false, true, Cubic), (true, true, true, Reno), (false, true, false, Cubic)] {
        let (mut a, mut b) = super::pmtud_policy::family_pair(ConnectionConfig { rack, prr, delayed_ack_us: 0, ..cfg(true, alg) }, ipv4, u32::MAX - 9000);
        let mut now = 40;
        warm(&mut a, &mut b, 30, &mut now);
        let data_start = a.snd_nxt;
        a.write(&vec![8; 40 * a.mss]).unwrap();
        let sent = send_spans(&mut a, now, 64);
        let high = sent[sent.len() - 1].0.1;
        for k in [0, 3, 4, 5] { input(&mut b, &sent[k].1, now + 1); }
        drain(&mut b, &mut a, now + 1);
        now += 1;
        if a.sack_recovery.is_none() { now = a.rack.deadline.unwrap(); a.timeout(now).unwrap(); }
        let (rec, cwnd, ssthresh, s6) = (a.sack_recovery.unwrap(), a.congestion.cwnd(), a.congestion.ssthresh(), sent[6].0);
        let len6 = s6.1.distance_from(s6.0);
        assert_ne!(report(&mut a, now, s6, 1280), PmtuFeedback::Rejected);
        let est = if rack { a.rack.pipe() } else { rec.pipe };
        assert_eq!((a.ptb.pending as u32, a.ptb_estimate(), a.congestion.cwnd(), a.congestion.ssthresh()), (len6, est - len6, cwnd, ssthresh));
        let (mut covered, mut ptb_repairs, mut acked, mut t) = (Vec::<(Seq, Seq)>::new(), 0, 7, now);
        while !a.ptb_idle() || a.ptb.copies != 0 || a.sack_recovery.is_some() {
            assert!(t < now + 100 && a.consecutive_timeouts == 0);
            let out_before = a.prr.map(|p| p.counters().2);
            let burst = poll(&mut a, t, 32);
            let mut pkts_out = 0;
            for bytes in &burst {
                let s = span(&a, bytes);
                pkts_out += u64::from(payload_len(&a, bytes) != 0);
                if !s.0.at_or_after(high) {
                    assert!(covered.iter().all(|&(l, r)| !s.1.after(l) || !r.after(s.0)));
                    covered.push((s.0, s.1));
                    if s.0 == s6.0 { ptb_repairs += 1; }
                }
                input(&mut b, bytes, t);
            }
            if let (Some(before), Some(p)) = (out_before, a.prr) { assert_eq!(p.counters().2 - before, pkts_out); }
            if acked < sent.len() { input(&mut b, &sent[acked].1, t); acked += 1; }
            drain(&mut b, &mut a, t);
            t += 1;
        }
        assert!(ptb_repairs == 1 && covered.iter().any(|&(l, _)| l == sent[1].0.0) && covered.iter().any(|&(l, _)| l == sent[2].0.0));
        while acked < sent.len() { input(&mut b, &sent[acked].1, t); acked += 1; }
        drain(&mut b, &mut a, t);
        for bytes in poll(&mut a, t, 64) { input(&mut b, &bytes, t); }
        drain(&mut b, &mut a, t);
        assert!(a.snd_una.at_or_after(high) && a.snd_una.after(data_start));
    }

    // 4. NewReno partial-ACK head + PTB name same bytes once; 5. Paced PTB repairs.
    for (ipv4, alg) in [(true, Reno), (false, Cubic)] {
        let (mut a, mut b) = super::pmtud_policy::family_pair(ConnectionConfig { delayed_ack_us: 0, ..cfg(false, alg) }, ipv4, 77);
        let mut now = 40;
        warm(&mut a, &mut b, 12, &mut now);
        a.write(&vec![2; 10 * a.mss]).unwrap();
        let sent = send_spans(&mut a, now, 16);
        for k in 3..10 { input(&mut b, &sent[k].1, now + 1); drain(&mut b, &mut a, now + 1); }
        let fast = poll(&mut a, now + 1, 1);
        let (cwnd, ssthresh) = (a.congestion.cwnd(), a.congestion.ssthresh());
        for k in [1, 2] { assert_ne!(report(&mut a, now + 2, sent[k].0, 1280), PmtuFeedback::Rejected); }
        let repairs = poll(&mut a, now + 2, 8);
        assert_eq!((repairs.len(), span(&a, &repairs[0]).0), (1, sent[1].0.0));
        input(&mut b, &fast[0], now + 3);
        input(&mut b, &repairs[0], now + 3);
        drain(&mut b, &mut a, now + 3);
        assert!(a.snd_una == sent[2].0.0 && a.congestion.in_recovery() && a.retx_pending);
        let mut copies = 0;
        for t in 3..8 {
            for bytes in poll(&mut a, now + t, 8) {
                if span(&a, &bytes).0 == sent[2].0.0 { copies += 1; input(&mut b, &bytes, now + t); }
            }
        }
        assert!(copies == 1 && a.ptb_idle() && a.ptb_estimate() == a.flight() && a.congestion.ssthresh() == ssthresh && a.congestion.cwnd() <= cwnd.max(ssthresh));
        drain(&mut b, &mut a, now + 8);
        assert_eq!(a.snd_una, sent[9].0.1);

        // Paced PTB repairs wait for pacing deadline.
        let pcfg = ConnectionConfig { pacing: Some(PacingConfig { initial_window_burst: false, ..Default::default() }), delayed_ack_us: 0, ..cfg(true, alg) };
        let (mut a, mut b) = super::pmtud_policy::family_pair(pcfg, ipv4, 5);
        let (mut now, mut sent) = (1_000, Vec::new());
        a.write(&vec![3; 4 * a.mss]).unwrap();
        while sent.len() < 4 {
            match poll(&mut a, now, 1).pop() {
                Some(bytes) => sent.push((span(&a, &bytes), bytes)),
                None => { now = a.pacing_deadline.unwrap(); a.timeout(now).unwrap(); }
            }
        }
        for k in [1, 2] { assert_ne!(report(&mut a, now, sent[k].0, 1280), PmtuFeedback::Rejected); }
        let (mut reps, mut times, mut acked, mut waited) = (Vec::new(), Vec::new(), false, 0);
        for _ in 0..64 {
            if let Some(dl) = a.pacing_deadline.filter(|&d| d > now) {
                assert!(poll(&mut a, now, 8).is_empty());
                waited += 1; now = dl; a.timeout(now).unwrap();
            }
            for bytes in poll(&mut a, now, 1) {
                reps.push(span(&a, &bytes)); times.push(now);
                if !acked { input(&mut b, &bytes, now); drain(&mut b, &mut a, now); acked = true; }
            }
            if a.ptb_idle() { break; }
            now += 1;
        }
        assert!(reps.len() >= 2 && reps[0].0 == sent[1].0.0 && waited != 0 && times.last() > times.first());
        assert_eq!(reps.iter().fold(reps[0].0, |c, r| { assert_eq!(r.0, c); r.1 }), sent[2].0.1);
    }
}
