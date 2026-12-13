use super::ptb_scheduler::{
    Span, cfg, drain, header, input, offset, payload_len, poll, report, report_on, span, warm,
};
use super::*;
use crate::{CongestionAlgorithm, PmtuFeedback};

type Flight = (Vec<u8>, Seq, Vec<(Span, Vec<u8>)>);

fn originals(a: &mut Connection, now: Instant, n: usize) -> Flight {
    let start = a.snd_nxt;
    let data: Vec<u8> = (0..n * a.mss).map(|i| (i * 11 + 5) as u8).collect();
    a.write(&data).unwrap();
    let sent = (0..n).map(|_| { let b = packet(a, now); (span(a, &b), b) }).collect();
    (data, start, sent)
}

fn payload_of(a: &Connection, bytes: &[u8], data: &[u8], start: Seq) {
    let s = wire::parse(ip(a.tuple()), bytes).unwrap();
    let at = Seq(s.header.sequence).distance_from(start) as usize;
    assert_eq!(s.payload, &data[at..at + s.payload.len()]);
}

fn drain_window(b: &mut Connection, a: &mut Connection, now: Instant, window: u16) {
    for bytes in poll(b, now, 16) {
        let mut seg = wire::parse(ip(reverse(a.tuple())), &bytes).unwrap();
        seg.header.window = window;
        a.input(now, &seg).unwrap();
    }
}

fn unscaled_pair(mut cfg: ConnectionConfig, ipv4: bool, iss: u32) -> (Connection, Connection) {
    let t = if ipv4 { tuple() } else { super::pmtud_policy::v6_tuple() };
    let mut a = Connection::active(t, cfg.clone(), iss, 0).unwrap();
    let bytes = packet(&mut a, 0);
    let mut syn = wire::parse(ip(t), &bytes).unwrap();
    syn.options.window_scale = None;
    cfg.pmtud = None;
    let mut b = Connection::passive(reverse(t), cfg, 900, 10, &syn).unwrap();
    deliver(&mut b, &mut a, 20);
    deliver(&mut a, &mut b, 30);
    assert!(!a.scaling && !b.scaling);
    (a, b)
}

fn earlier(x: Seq, y: Seq) -> Seq { if x.after(y) { y } else { x } }

fn complete(a: &mut Connection, b: &mut Connection, mut now: Instant, high: Seq) -> Vec<(Seq, Seq)> {
    let (mut repairs, limit) = (Vec::new(), now + 100 * a.rto());
    while a.snd_una != a.snd_nxt || a.send.len() > a.snd_nxt.distance_from(a.send_base) as usize {
        assert!(now < limit);
        let out = poll(a, now, 32);
        for bytes in &out {
            let s = span(a, bytes);
            if s.0.after(s.1) || s.0 == s.1 { continue; }
            if !s.0.at_or_after(high) { repairs.push((s.0, earlier(s.1, high))); }
            input(b, bytes, now);
        }
        drain(b, a, now);
        if out.is_empty() {
            now = a.next_deadline().map_or(now + 1, |d| d.max(now + 1));
            a.timeout(now).unwrap();
        }
    }
    repairs
}

fn covered(ranges: &[(Seq, Seq)], low: Seq, high: Seq, times: usize) {
    let mut seq = low;
    while seq != high {
        assert_eq!(ranges.iter().filter(|&&(l, r)| seq.at_or_after(l) && r.after(seq)).count(), times, "{seq:?}");
        seq = seq.wrapping_add(1);
    }
}

fn read_all(b: &mut Connection) -> Vec<u8> {
    let (mut out, mut n) = (vec![0; 1 << 20], 0);
    while let Ok(m) = b.read(&mut out[n..]) { if m == 0 { break; } n += m; }
    out.truncate(n);
    out
}

fn check_bounds(a: &Connection) -> Option<Seq> {
    let ((span, next), mut lowest, mut count) = (a.ptb_bounds(), None, 0);
    for i in 0..a.send.len() {
        let seq = a.send_base.wrapping_add(i as u32);
        if a.send.ptb_pending(i) {
            count += 1;
            lowest.get_or_insert(seq);
            assert!(seq.at_or_after(next.unwrap()));
        }
        if a.send.ptb_pending(i) || a.send.ptb_copy(i) {
            let (low, high) = span.unwrap();
            assert!(seq.at_or_after(low) && high.after(seq));
        }
    }
    assert_eq!(count, a.ptb.pending);
    if a.ptb.pending == 0 { assert_eq!(next, None); }
    lowest
}

#[test]
fn zero_window_persist_and_window_shrink_preserve_ptb_policy() {
    for (ipv4, spent) in [(true, false), (true, true), (false, false), (false, true)] {
        let (mut a, mut b) = super::pmtud_policy::family_pair(ConnectionConfig { delayed_ack_us: 0, ..cfg(true, CongestionAlgorithm::Reno) }, ipv4, 13);
        let (data, start, sent) = originals(&mut a, 40, 5);
        let (high, s1, s2) = (sent[4].0.1, sent[1].0, sent[2].0);
        for k in [0, 3, 4] { input(&mut b, &sent[k].1, 41); }
        let mut restart = None;
        if spent {
            drain(&mut b, &mut a, 42);
            for s in [s1, s2] { assert_ne!(report(&mut a, 43, s, 1280), PmtuFeedback::Rejected); }
            let out = poll(&mut a, 43, 8);
            assert_eq!(out.len(), 1);
            restart = Some(out[0].clone());
            input(&mut b, &sent[3].1, 44);
            drain_window(&mut b, &mut a, 44, 0);
        } else {
            drain_window(&mut b, &mut a, 42, 0);
            for s in [s1, s2] { assert_ne!(report(&mut a, 43, s, 1280), PmtuFeedback::Rejected); }
            assert!(poll(&mut a, 43, 8).is_empty());
        }
        let pending = a.ptb.pending;
        assert!(a.snd_wnd == 0 && a.ptb_in_restart() && pending != 0);
        let (timer, dl) = a.loss_timer.unwrap();
        assert_eq!(timer, LossTimer::Rto);
        a.timeout(dl).unwrap();
        let probe = poll(&mut a, dl, 8);
        let p = span(&a, &probe[0]);
        assert_eq!((probe.len(), p.0, p.1.distance_from(p.0)), (1, s1.0, 1));
        assert!(a.consecutive_timeouts == 0 && a.ptb.rto_flight_end.is_none() && a.ptb_in_restart());
        assert_eq!(a.ptb.pending, if spent { pending } else { pending - 1 });
        let now = dl + 1;
        input(&mut b, &sent[4].1, now);
        drain(&mut b, &mut a, now);
        let out = poll(&mut a, now, 8);
        if spent { assert!(out.is_empty()); } else { assert!(out.len() == 1 && span(&a, &out[0]).0 == s1.0.wrapping_add(1)); restart = Some(out[0].clone()); }
        let restart = restart.unwrap();
        let r = span(&a, &restart);
        assert!(r.2 <= a.path_mtu_info().unwrap().current_mtu);
        payload_of(&a, &restart, &data, start);
        input(&mut b, &restart, now);
        drain(&mut b, &mut a, now);
        let mut all = vec![(r.0, r.1)];
        all.extend(complete(&mut a, &mut b, now + 1, high));
        covered(&all, s1.0, s2.1, 1);
        assert_eq!(read_all(&mut b), data);
    }

    // Receive-window shrink clips PTB repair through the retry-window policy.
    for (ipv4, scaled) in [(true, false), (true, true), (false, false), (false, true)] {
        let c = ConnectionConfig { delayed_ack_us: 0, ..cfg(true, CongestionAlgorithm::Reno) };
        let (mut a, mut b) = if scaled { super::pmtud_policy::family_pair(c, ipv4, 17) } else { unscaled_pair(c, ipv4, 17) };
        let (data, start, sent) = originals(&mut a, 40, 4);
        let (high, s1, allowed) = (sent[3].0.1, sent[1].0, 400u32);
        for k in [0, 2, 3] { input(&mut b, &sent[k].1, 41); }
        let shift = if scaled { a.peer_scale } else { 0 };
        drain_window(&mut b, &mut a, 42, (allowed >> shift) as u16);
        assert_eq!((a.snd_una, a.snd_wnd), (s1.0, allowed));
        assert_ne!(report(&mut a, 43, s1, 1280), PmtuFeedback::Rejected);
        let out = poll(&mut a, 43, 8);
        let r = span(&a, &out[0]);
        assert_eq!((out.len(), r.0, r.1.distance_from(r.0)), (1, s1.0, if scaled { s1.1.distance_from(s1.0).min(a.mss as u32) } else { allowed }));
        payload_of(&a, &out[0], &data, start);
        let (mut repairs, mut now) = (vec![(r.0, r.1)], 44);
        input(&mut b, &out[0], now);
        if !scaled {
            for _ in 0..2 {
                drain_window(&mut b, &mut a, now, allowed as u16);
                now += 1;
                for bytes in poll(&mut a, now, 8) {
                    let s = span(&a, &bytes);
                    assert!(!s.1.after(a.snd_una.wrapping_add(a.snd_wnd)));
                    if !s.0.at_or_after(high) { repairs.push((s.0, s.1)); }
                    input(&mut b, &bytes, now);
                }
            }
        }
        drain(&mut b, &mut a, now);
        repairs.extend(complete(&mut a, &mut b, now + 1, high));
        covered(&repairs, s1.0, s1.1, 1);
        assert!(a.consecutive_timeouts == 0 && read_all(&mut b) == data);
    }
}

#[test]
fn ptb_karn_ecn_and_termination_boundaries() {
    // Karn: RTT sampled only by timestamp echo for repair copies, and normally for later originals.
    for (ipv4, timestamps, rack) in [(true, false, false), (true, true, true), (false, false, true), (false, true, false)] {
        let c = ConnectionConfig { delayed_ack_us: 0, timestamps, rack, ..cfg(true, CongestionAlgorithm::Reno) };
        let (mut a, mut b) = super::pmtud_policy::family_pair(c, ipv4, 23);
        a.write(&vec![1; a.mss]).unwrap();
        input(&mut b, &packet(&mut a, 1_000), 1_050);
        drain(&mut b, &mut a, 1_100);
        let _ = read_all(&mut b);
        let (data, _, sent) = originals(&mut a, 2_000, 3);
        input(&mut b, &sent[0].1, 2_050);
        input(&mut b, &sent[2].1, 2_050);
        drain(&mut b, &mut a, 2_100);
        let srtt = a.rtt.srtt();
        assert_ne!(report(&mut a, 2_100, sent[1].0, 1280), PmtuFeedback::Rejected);
        let out = poll(&mut a, 2_100, 8);
        assert!(out.len() == 1 && span(&a, &out[0]).0 == sent[1].0.0 && a.sample.is_none());
        let mut echoed = a.rtt.clone();
        echoed.sample(7_000);
        input(&mut b, &out[0], 9_000);
        drain(&mut b, &mut a, 9_000);
        assert_eq!(a.rtt.srtt(), if timestamps { echoed.srtt() } else { srtt });
        let mut now = 9_000;
        while a.snd_una != sent[2].0.1 {
            now += 500;
            for bytes in poll(&mut a, now, 8) { input(&mut b, &bytes, now); }
            drain(&mut b, &mut a, now);
        }
        if !timestamps { assert_eq!(a.rtt.srtt(), srtt); }
        assert!(a.consecutive_timeouts == 0 && read_all(&mut b) == data);
        let srtt = a.rtt.srtt();
        a.write(&vec![2; a.mss]).unwrap();
        input(&mut b, &packet(&mut a, 30_000), 30_200);
        drain(&mut b, &mut a, 30_400);
        assert_ne!(a.rtt.srtt(), srtt);
    }

    // ECN during PTB work matches non-PTB control; PTB repairs carry no CWR.
    for ipv4 in [true, false] {
        let run_ecn = |ptb: bool| {
            let (mut a, mut b) = super::pmtud_policy::family_pair(ConnectionConfig { delayed_ack_us: 0, ecn: true, ..cfg(true, CongestionAlgorithm::Reno) }, ipv4, 29);
            let mut now = 40;
            warm(&mut a, &mut b, 16, &mut now);
            let (data, start, sent) = originals(&mut a, now, 6);
            let (high, mut repaired) = (sent[5].0.1, Vec::new());
            if ptb {
                for k in [1, 3] { assert_eq!(report(&mut a, now, sent[k].0, 1280), PmtuFeedback::Deferred); }
                let out = poll(&mut a, now, 8);
                assert!(out.len() == 1 && wire::parse(ip(a.tuple()), &out[0]).unwrap().header.flags & CWR == 0);
                payload_of(&a, &out[0], &data, start);
                repaired.push(out[0].clone());
            }
            b.input_with_traffic_class(now + 1, 3, &wire::parse(ip(a.tuple()), &sent[0].1).unwrap()).unwrap();
            input(&mut b, &sent[2].1, now + 1);
            drain(&mut b, &mut a, now + 1);
            let first = (a.congestion.cwnd(), a.congestion.ssthresh(), a.ecn_cwr_pending);
            assert!(first.2);
            if ptb { assert!(!a.ptb_in_restart() && a.ptb.pending as u32 == sent[3].0.1.distance_from(sent[3].0.0)); }
            input(&mut b, &sent[4].1, now + 2);
            drain(&mut b, &mut a, now + 2);
            let second = (a.congestion.cwnd(), a.congestion.ssthresh(), a.ecn_cwr_pending);
            assert_eq!(second.1, first.1);
            if ptb {
                input(&mut b, &repaired[0], now + 2);
                input(&mut b, &sent[5].1, now + 2);
                drain(&mut b, &mut a, now + 2);
                let mut t = now + 3;
                while !a.ptb_idle() {
                    for bytes in poll(&mut a, t, 8) {
                        let s = wire::parse(ip(a.tuple()), &bytes).unwrap();
                        if !Seq(s.header.sequence).at_or_after(high) { assert_eq!(s.header.flags & CWR, 0); repaired.push(bytes.clone()); }
                        input(&mut b, &bytes, t);
                    }
                    drain(&mut b, &mut a, t);
                    t += 1;
                }
                let spans: Vec<_> = repaired.iter().map(|p| { let s = span(&a, p); (s.0, s.1) }).collect();
                covered(&spans, sent[1].0.0, sent[1].0.1, 1);
                covered(&spans, sent[3].0.0, sent[3].0.1, 1);
            }
            [first, second]
        };
        assert_eq!(run_ecn(false), run_ecn(true));
    }

    // Abort clears PTB work immediately; graceful close finishes repair before FIN ACK.
    for (ipv4, abort) in [(true, true), (true, false), (false, true), (false, false)] {
        let (mut a, mut b) = super::pmtud_policy::family_pair(ConnectionConfig { delayed_ack_us: 0, ..cfg(true, CongestionAlgorithm::Reno) }, ipv4, 31);
        let (data, _, sent) = originals(&mut a, 40, 3);
        let high = sent[2].0.1;
        for k in [0, 2] { input(&mut b, &sent[k].1, 41); }
        drain(&mut b, &mut a, 41);
        assert_ne!(report(&mut a, 42, sent[1].0, 1280), PmtuFeedback::Rejected);
        if abort {
            a.abort();
            assert!(a.state() == State::Closed && a.ptb_idle() && a.ptb.copies == 0 && a.ptb_bounds() == (None, None));
            assert!((0..a.send.len()).all(|i| !a.send.ptb_pending(i) && !a.send.ptb_copy(i)));
            let out = poll(&mut a, 43, 8);
            let s = wire::parse(ip(a.tuple()), &out[0]).unwrap();
            assert!(out.len() == 1 && s.header.flags & RST != 0 && s.payload.is_empty());
            assert_eq!(report(&mut a, 44, sent[1].0, 1280), PmtuFeedback::Rejected);
        } else {
            a.close().unwrap();
            let out = poll(&mut a, 43, 8);
            let r = span(&a, &out[0]);
            assert!(r.0 == sent[1].0.0 && wire::parse(ip(a.tuple()), &out[0]).unwrap().header.flags & FIN == 0);
            for bytes in &out { input(&mut b, bytes, 43); }
            drain(&mut b, &mut a, 43);
            let mut all = vec![(r.0, r.1)];
            all.extend(complete(&mut a, &mut b, 44, high));
            covered(&all, sent[1].0.0, sent[1].0.1, 1);
            assert!(a.consecutive_timeouts == 0 && read_all(&mut b) == data && a.fin_sequence.is_some_and(|fin| a.snd_una.after(fin)));
        }
    }
}

#[test]
fn reserved_repair_split_in_recovery_and_ptb_selection_bounds() {
    for (ipv4, rack) in [(true, false), (true, true), (false, false), (false, true)] {
        let c = ConnectionConfig { rack, prr: true, tlp: false, delayed_ack_us: 0, ..cfg(true, CongestionAlgorithm::Reno) };
        let (mut a, mut b) = super::pmtud_policy::family_pair(c, ipv4, u32::MAX - 7000);
        let mut now = 40;
        warm(&mut a, &mut b, 30, &mut now);
        let (_, _, sent) = originals(&mut a, now, 16);
        a.write(&vec![7; 8 * a.mss]).unwrap();
        for k in [0, 3, 4, 5] { input(&mut b, &sent[k].1, now + 1); }
        drain(&mut b, &mut a, now + 1);
        now += 1;
        if a.sack_recovery.is_none() { now = a.rack.deadline.unwrap(); a.timeout(now).unwrap(); }
        let (mut fresh, mut k) = (None, 6);
        while fresh.is_none() {
            for bytes in poll(&mut a, now, 8) {
                let s = span(&a, &bytes);
                if s.0.at_or_after(sent[15].0.1) { fresh.get_or_insert(s); }
            }
            input(&mut b, &sent[k].1, now);
            drain(&mut b, &mut a, now);
            k += 1;
        }
        let f = fresh.unwrap();
        now += 1;
        for (_, bytes) in &sent[k..] { input(&mut b, bytes, now); }
        drain(&mut b, &mut a, now);
        assert_ne!(report(&mut a, now, f, 1400), PmtuFeedback::Rejected);
        let mut out = vec![0; 4096];
        let n = a.transmit_selected(now, &mut out, true).unwrap().unwrap();
        assert_eq!(span(&a, &out[..n]).0, f.0);
        let (mut d, prr_before, rec, rack_before) = (a.last_departure.unwrap(), a.prr.unwrap().counters().2, a.sack_recovery.unwrap(), a.rack.head_transmission(f.0).unwrap());
        assert!(d.ptb_repair);
        a.set_reserved_first_hop_mtu(now, 1280).unwrap();
        let frag = 1280 - usize::from(header(&a)) - 20;
        assert!(a.accept_reserved_output(now, &mut d, 0, frag, false).unwrap());
        let end = f.0.wrapping_add(frag as u32);
        assert_eq!((a.prr.unwrap().counters().2 - prr_before, a.rack.head_transmission(f.0).unwrap(), a.rack.head_transmission(end).unwrap()), (1, (end, now), rack_before));
        let after = a.sack_recovery.unwrap();
        if rack { assert_eq!((after.pipe, after.high_rxt), (a.rack.pipe(), rec.high_rxt)); }
        else { assert_eq!((after.pipe, after.high_rxt, a.ptb.copies), (rec.pipe + frag as u32, end, 0)); }
        assert!(a.send.retransmitted(offset(&a, end) - 1) && !a.send.retransmitted(offset(&a, end)) && a.ptb.pending == f.1.distance_from(end) as usize && a.ptb_segment(a.mss).is_none());
        input(&mut b, &sent[1].1, now + 1);
        drain(&mut b, &mut a, now + 1);
        let mut suffix = Vec::new();
        for t in 2..12 {
            let (before, mut pkts) = (a.prr.map(|p| p.counters().2), 0);
            for bytes in poll(&mut a, now + t, 8) {
                let s = span(&a, &bytes);
                if s.0.at_or_after(end) && f.1.after(s.0) { suffix.push((s.0, s.1)); }
                pkts += u64::from(payload_len(&a, &bytes) != 0);
                input(&mut b, &bytes, now + t);
            }
            if let (Some(bef), Some(p)) = (before, a.prr) { assert_eq!(p.counters().2 - bef, pkts); }
            drain(&mut b, &mut a, now + t);
            if a.ptb_idle() { break; }
        }
        assert!(a.ptb_idle());
        covered(&suffix, end, f.1, 1);
    }

    // Selection hint and bounds track pending work across wrap.
    for (ipv4, iss) in [(true, 0), (false, u32::MAX - 5000)] {
        let (mut a, mut b) = super::pmtud_policy::family_pair(ConnectionConfig { delayed_ack_us: 0, ..cfg(true, CongestionAlgorithm::Reno) }, ipv4, iss);
        let (_, _, sent) = originals(&mut a, 40, 8);
        let s = |k: usize| sent[k].0;
        assert_eq!(a.ptb_bounds(), (None, None));
        assert_ne!(report_on(&mut a, 41, s(5), 1400, false), PmtuFeedback::Rejected);
        assert_eq!(a.ptb_bounds(), (Some((s(5).0, s(5).1)), Some(s(5).0)));
        assert_ne!(report_on(&mut a, 41, s(2), 1400, false), PmtuFeedback::Rejected);
        assert_ne!(report_on(&mut a, 41, s(6), 1400, false), PmtuFeedback::Rejected);
        assert_eq!((a.ptb_bounds(), check_bounds(&a), a.ptb_segment(a.mss).unwrap().0), ((Some((s(2).0, s(6).1)), Some(s(2).0)), Some(s(2).0), s(2).0));
        let out = poll(&mut a, 42, 8);
        assert!(out.len() == 1 && span(&a, &out[0]).0 == s(2).0 && check_bounds(&a) == Some(s(5).0));
        for k in [0, 1, 3, 7] { input(&mut b, &sent[k].1, 43); }
        input(&mut b, &out[0], 43);
        drain(&mut b, &mut a, 43);
        assert!(a.snd_una == s(4).0 && a.ptb_bounds().0.unwrap().0.at_or_after(a.snd_una) && check_bounds(&a) == Some(s(5).0) && a.ptb_segment(a.mss).unwrap().0 == s(5).0);
        input(&mut b, &sent[6].1, 44);
        drain(&mut b, &mut a, 44);
        let (low, high) = a.ptb_bounds().0.unwrap();
        assert!(high == s(5).1 && low.at_or_after(a.snd_una) && !low.after(s(5).0) && check_bounds(&a) == Some(s(5).0));
        let mut now = 45;
        while !a.ptb_idle() {
            for bytes in poll(&mut a, now, 8) { input(&mut b, &bytes, now); check_bounds(&a); }
            drain(&mut b, &mut a, now);
            check_bounds(&a);
            now += 1;
        }
        input(&mut b, &sent[4].1, now);
        drain(&mut b, &mut a, now);
        assert_eq!((a.ptb_bounds(), a.snd_una), ((None, None), s(7).1));
    }
}
