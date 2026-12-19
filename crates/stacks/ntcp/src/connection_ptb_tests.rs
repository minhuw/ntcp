use super::ptb_scheduler::{Span, cfg as sched_cfg, emit_span, header, report_full as report, rto, span};
use super::*;
use crate::{CongestionAlgorithm, PmtuFeedback::*, PmtuReport};

fn cfg() -> ConnectionConfig { sched_cfg(true, CongestionAlgorithm::Reno) }

fn flight(ipv4: bool, iss: u32, n: usize) -> (Connection, Connection, Vec<Span>) {
    let (mut a, b) = super::pmtud_policy::family_pair(cfg(), ipv4, iss);
    let data: Vec<u8> = (0..(n + 1) * 1460).map(|i| i as u8).collect();
    a.write(&data).unwrap();
    let spans: Vec<Span> = (0..n).map(|k| emit_span(&mut a, 40 + k as u64)).collect();
    assert!(spans.iter().all(|s| s.2 == 1500));
    (a, b, spans)
}

fn pending(a: &Connection) -> Vec<(Seq, Seq)> {
    let (mut out, mut run) = (Vec::new(), None);
    for i in 0..=a.send.len() {
        match (i < a.send.len() && a.send.ptb_pending(i), run) {
            (true, None) => run = Some(i),
            (false, Some(start)) => { out.push((a.send_base.wrapping_add(start as u32), a.send_base.wrapping_add(i as u32))); run = None; }
            _ => {}
        }
    }
    let total: u32 = out.iter().map(|&(l, r)| r.distance_from(l)).sum();
    assert_eq!((total as usize, a.ptb_idle()), (a.ptb.pending, total == 0 && !a.ptb.fin_pending));
    out
}

fn retransmitted(a: &Connection, seq: Seq) -> bool { a.send.retransmitted(seq.distance_from(a.send_base) as usize) }

fn ack(a: &mut Connection, now: Instant, ack: Seq, sack: Option<(Seq, Seq)>) {
    let (t, mut opts, mut out) = (reverse(a.tuple()), Vec::new(), [0; 96]);
    if let Some((l, r)) = sack {
        opts.extend([1, 1, 5, 10]);
        opts.extend(l.0.to_be_bytes());
        opts.extend(r.0.to_be_bytes());
    }
    let n = wire::encode(ip(t), Header {
        source_port: t.local.port(), destination_port: t.remote.port(), sequence: a.receive.next().0,
        acknowledgment: ack.0, flags: ACK, ae: false, window: (65_535u32 >> a.peer_scale) as u16, urgent_pointer: 0,
    }, &opts, &[], &mut out).unwrap();
    a.input(now, &wire::parse(ip(t), &out[..n]).unwrap()).unwrap();
}

#[test]
fn accepted_classes_legacy_ring_and_local_label_bookkeeping() {
    for (ipv4, iss) in [(true, 0), (true, u32::MAX - 3000), (false, 0), (false, u32::MAX - 3000)] {
        let (mut a, _b, s) = flight(ipv4, iss, 4);
        assert!(pending(&a).is_empty());
        if ipv4 {
            assert_eq!(report(&mut a, 49, (s[2].0, s[2].0, 100), 68, false).feedback, Unchanged);
            assert!(pending(&a).is_empty());
        }
        assert_eq!(report(&mut a, 50, s[1], 1400, true), PmtuReport { feedback: Decreased { mtu: 1400 }, derived_mtu: Some(1400) });
        assert_eq!(pending(&a), [(s[1].0, s[1].1)]);
        for (cand, cur) in [(1400, true), (1300, false), (1450, true)] {
            assert_eq!(report(&mut a, 51, s[1], cand, cur).feedback, Unchanged);
            assert_eq!(pending(&a), [(s[1].0, s[1].1)]);
        }
        assert_eq!(report(&mut a, 52, s[2], 1450, true), PmtuReport { feedback: Unchanged, derived_mtu: Some(1450) });
        assert_eq!(report(&mut a, 53, s[3], 1300, false).feedback, Unchanged);
        assert!(a.path_mtu_info().unwrap().current_mtu == 1400 && pending(&a) == [(s[1].0, s[3].1)] && !retransmitted(&a, s[0].0));
        ack(&mut a, 54, s[1].1, None);
        assert_eq!(pending(&a), [(s[2].0, s[3].1)]);
        let partial = s[2].0.wrapping_add(100);
        ack(&mut a, 55, partial, None);
        assert_eq!(report(&mut a, 56, s[2], 1450, false).feedback, Rejected);
        assert_eq!(report(&mut a, 57, s[0], 1300, false).feedback, Rejected);
        assert_eq!(pending(&a), [(partial, s[3].1)]);
        ack(&mut a, 58, s[3].1, None);
        assert!(pending(&a).is_empty());

        // Legacy ring-matched nondecreasing report is also a drop notification.
        let (mut a, _b, s) = flight(ipv4, iss, 3);
        let h = header(&a);
        assert!(!a.pmtu_feedback(49, s[1].0.0 + 1, 1500, h, 1400).unwrap());
        assert!(!a.pmtu_feedback(49, s[1].0.0, 1499, h, 1400).unwrap());
        assert!(!a.pmtu_feedback(49, s[1].0.0, 1500, h, 1500).unwrap());
        assert!(a.pmtu_feedback(50, s[1].0.0, 1500, h, 1400).unwrap());
        assert!(a.path_mtu_info().unwrap().current_mtu == 1400 && !a.retx_pending && pending(&a) == [(s[1].0, s[1].1)]);
        ack(&mut a, 51, s[0].1, None);
        let info = a.path_mtu_info().unwrap();
        assert!(a.pmtu_feedback(52, s[2].0.0, 1500, h, 1450).unwrap());
        assert!(a.path_mtu_info().unwrap() == info && !a.retx_pending && pending(&a) == [(s[1].0, s[2].1)]);
        assert!(a.pmtu_feedback(53, s[2].0.0, 1500, h, 1450).unwrap() && pending(&a) == [(s[1].0, s[2].1)]);
        assert!(!a.pmtu_feedback(54, s[0].0.0, 1500, h, 1300).unwrap());
    }
    // Local label has no derived-size or repair consequence.
    let mut derived = Vec::new();
    for lowered in [false, true] {
        let mut c = cfg();
        c.pmtud.as_mut().unwrap().policy.ipv4_plateaus = crate::Ipv4Plateaus::RFC1191;
        let (mut a, _) = super::pmtud_policy::family_pair(c, true, 9);
        a.write(&[1; 3 * 1460]).unwrap();
        let s: Vec<Span> = (0..2).map(|k| emit_span(&mut a, 40 + k)).collect();
        if lowered { assert_eq!(report(&mut a, 50, s[0], 576, true).feedback, Decreased { mtu: 576 }); }
        let out = report(&mut a, 51, s[1], 0, true);
        assert_eq!((out.derived_mtu, out.feedback), (Some(1006), if lowered { Unchanged } else { Decreased { mtu: 1006 } }));
        assert_eq!(pending(&a), [(if lowered { s[0].0 } else { s[1].0 }, s[1].1)]);
        derived.push(out.derived_mtu);
    }
    assert_eq!(derived[0], derived[1]);
}

#[test]
fn sack_split_rto_takeover_history_resize_and_fin() {
    for (ipv4, iss) in [(true, 0), (false, u32::MAX - 3000)] {
        let (mut a, _b, s) = flight(ipv4, iss, 4);
        let at = |k: usize, n: u32| s[k].0.wrapping_add(n);
        ack(&mut a, 50, s[0].0, Some((at(1, 200), at(1, 600))));
        assert_eq!(report(&mut a, 51, s[1], 1400, false).feedback, Unchanged);
        assert_eq!(pending(&a), [(s[1].0, at(1, 200)), (at(1, 600), s[1].1)]);
        ack(&mut a, 52, s[0].0, Some((s[1].0, at(1, 100))));
        let split = [(at(1, 100), at(1, 200)), (at(1, 600), s[1].1)];
        assert_eq!(pending(&a), split);
        ack(&mut a, 53, s[0].0, Some((s[1].0, at(1, 100))));
        ack(&mut a, 53, s[0].0, Some((at(3, 0), at(3, 100))));
        assert_eq!(pending(&a), split);
        let blk = |l: Seq, r: Seq| [Some((l.0, r.0)), None, None, None];
        assert_eq!(a.ptb_sack_candidates(&blk(s[1].0, at(1, 100))), [None; 4]);
        assert_eq!(a.ptb_sack_candidates(&blk(s[1].0, at(1, 150)))[0], Some((at(1, 100), at(1, 150))));
        assert_eq!(a.ptb_sack_candidates(&blk(s[1].0, s[1].1))[0], Some((at(1, 100), s[1].1)));
        ack(&mut a, 53, s[0].0, Some((at(1, 150), at(1, 300))));
        assert_eq!(pending(&a), [(at(1, 100), at(1, 150)), (at(1, 600), s[1].1)]);
        ack(&mut a, 53, s[0].0, Some((s[1].0, s[1].1)));
        assert!(pending(&a).is_empty());
        assert_eq!(report(&mut a, 54, s[2], 1400, false).feedback, Unchanged);
        rto(&mut a);
        assert!(pending(&a).is_empty() && a.ptb.rto_flight_end == Some(s[3].1));
        let t = a.now;
        for &q in &s { assert_ne!(report(&mut a, t, q, 1400, false).feedback, Rejected); }
        assert!(pending(&a).is_empty());
        assert_eq!(emit_span(&mut a, t).0, s[0].0);
        assert!(retransmitted(&a, s[0].0) && !retransmitted(&a, s[1].0));
        ack(&mut a, t + 1, s[1].1, None);
        assert_eq!(report(&mut a, t + 2, s[2], 1400, false).feedback, Unchanged);
        assert!(pending(&a).is_empty());
        let mut out = [0; 2048];
        for k in 2..4 {
            let len = a.transmit(t + 3, &mut out).unwrap().unwrap();
            assert_eq!(span(&a, &out[..len]), s[k]);
        }
        ack(&mut a, t + 4, s[2].1, None);
        let fresh = (0..8).find_map(|n| {
            let len = a.transmit(t + 5 + n, &mut out).unwrap()?;
            let sent = span(&a, &out[..len]);
            (sent.0 == s[3].1).then_some(sent)
        }).unwrap();
        assert_eq!(report(&mut a, t + 20, fresh, 1400, false).feedback, Unchanged);
        assert_eq!(pending(&a), [(fresh.0, fresh.1)]);
        ack(&mut a, t + 21, s[3].1, None);
        assert!(a.ptb.rto_flight_end.is_none() && pending(&a) == [(fresh.0, fresh.1)]);

        // Retransmitted copies are ineligible and history survives resize; abort clears.
        let (mut a, _b, s) = flight(ipv4, iss, 3);
        assert_eq!(report(&mut a, 50, s[0], 1400, true).feedback, Decreased { mtu: 1400 });
        let copy = emit_span(&mut a, 51);
        assert!(copy.0 == s[0].0 && copy.2 == 1400 && retransmitted(&a, s[0].0) && pending(&a) == [(copy.1, s[0].1)]);
        assert_ne!(report(&mut a, 52, copy, 1300, false).feedback, Rejected);
        assert_ne!(report(&mut a, 53, s[0], 1300, false).feedback, Rejected);
        assert_eq!(pending(&a), [(copy.1, s[0].1)]);
        let (send, recv) = a.buffer_capacities();
        a.set_buffer_capacities(send * 2, recv, usize::MAX).unwrap();
        assert!(retransmitted(&a, s[0].0) && report(&mut a, 54, s[2], 1300, false).feedback == Unchanged);
        assert_eq!(pending(&a), [(copy.1, s[0].1), (s[2].0, s[2].1)]);
        a.abort();
        assert!(pending(&a).is_empty());

        // Data+FIN quote keeps fin_pending until FIN is acknowledged.
        let (mut a, _) = super::pmtud_policy::family_pair(cfg(), ipv4, 7);
        let payload = if ipv4 { 1460 } else { 1440 };
        a.write(&vec![5; payload]).unwrap();
        a.shutdown().unwrap();
        let s = emit_span(&mut a, 40);
        assert_eq!((s.1.distance_from(s.0), s.2), (payload as u32 + 1, 1500));
        assert_ne!(report(&mut a, 41, s, if ipv4 { 1006 } else { 1280 }, false).feedback, Rejected);
        let fin = a.fin_sequence.unwrap();
        ack(&mut a, 42, fin, None);
        assert!(pending(&a).is_empty() && a.ptb.fin_pending && !a.ptb_idle());
        ack(&mut a, 43, s.1, None);
        assert!(a.ptb_idle());
    }
}

#[test]
fn reserved_copy_charges_and_icmp_quote_window_rules() {
    for ipv4 in [true, false] {
        // Reserved copy records history only for accepted coverage.
        let (mut a, _b, s) = flight(ipv4, 0, 2);
        assert_eq!(report(&mut a, 50, s[0], 1400, true).feedback, Decreased { mtu: 1400 });
        let mut out = [0; 2048];
        let n = a.transmit_selected(51, &mut out, true).unwrap().unwrap();
        assert!(span(&a, &out[..n]).0 == s[0].0 && !retransmitted(&a, s[0].0));
        let mut d = a.last_departure.unwrap();
        assert!(a.accept_reserved_output(52, &mut d, 0, 500, false).unwrap());
        assert!(retransmitted(&a, s[0].0.wrapping_add(499)) && !retransmitted(&a, s[0].0.wrapping_add(500)));
        assert!(pending(&a) == [(s[0].0.wrapping_add(500), s[0].1)] && a.ptb_segment(a.mss).is_none());
        ack(&mut a, 54, s[0].0, Some((s[1].0, s[1].1)));
        let n = a.transmit_selected(55, &mut out, true).unwrap().unwrap();
        let copy = span(&a, &out[..n]);
        let mut d = a.last_departure.unwrap();
        assert!(!a.accept_reserved_output(56, &mut d, 0, 300, false).unwrap());
        let rest = d.payload - 300;
        assert!(!a.accept_reserved_output(57, &mut d, 300, rest, true).unwrap());
        assert!(copy.1 == s[0].1 && pending(&a).is_empty());

        // Head vs non-head reserved repair timer & RACK charging at acceptance.
        for head in [true, false] {
            let (mut a, _b, s) = flight(ipv4, u32::MAX - 2000, 3);
            let target = if head { s[0] } else { s[1] };
            let (dl, orig, suffix) = (a.rto_deadline, a.rack.head_transmission(target.0).unwrap(), target.0.wrapping_add(400));
            let suffix_orig = a.rack.head_transmission(suffix).unwrap();
            report(&mut a, 50, target, 1400, true);
            a.transmit_selected(51, &mut out, true).unwrap().unwrap();
            assert_eq!((a.rto_deadline, a.rack.head_transmission(target.0).unwrap()), (dl, orig));
            let mut d = a.last_departure.unwrap();
            assert!(a.accept_reserved_output(900, &mut d, 0, 400, false).unwrap());
            assert_eq!(a.rto_deadline, if head { Some(900 + a.rto()) } else { dl });
            assert_eq!((a.rack.head_transmission(target.0).unwrap(), a.rack.head_transmission(suffix).unwrap(), pending(&a)[0]), ((suffix, 900), suffix_orig, (suffix, target.1)));
        }

        // ICMP quote window matches Linux's between(seq, snd_una, snd_nxt) across established & handshake.
        let (mut a, _b, s) = flight(ipv4, u32::MAX - 3000, 3);
        ack(&mut a, 50, s[0].0.wrapping_add(100), None);
        let (una, nxt, ip_payload) = (a.snd_una, a.snd_nxt, 1500 - u32::from(header(&a)));
        for (seq, ok) in [
            (s[0].0, false), (Seq(una.0.wrapping_sub(1)), false), (una, true),
            (Seq(nxt.0.wrapping_sub(1)), true), (nxt, true), (nxt.wrapping_add(1), false),
        ] {
            assert_eq!((a.quote_in_window(seq), a.quoted_span(seq.0, ip_payload).is_some(), a.network_error(51, seq.0, NetworkError::SoftUnreachable)), (ok, ok, Ok(ok)));
            assert_eq!(a.take_events().network_error, ok.then_some(NetworkError::SoftUnreachable));
        }
        let h = header(&a);
        assert!(!a.pmtu_feedback(52, s[0].0.0, 1500, h, 1400).unwrap() && report(&mut a, 52, s[0], 1400, false).feedback == Rejected);
        assert!(report(&mut a, 53, s[1], 1400, false).feedback != Rejected && a.pmtu_feedback(54, s[2].0.0, 1500, h, 1300).unwrap());
        assert_eq!(pending(&a), [(s[1].0, s[2].1)]);

        // Handshake quote windows: SYN-SENT (ISS..=ISS+1) and SYN-RECEIVED (ISS only unless TFO).
        let t = if ipv4 { tuple() } else { super::pmtud_policy::v6_tuple() };
        let mut a = Connection::active(t, cfg(), 5000, 0).unwrap();
        assert!(!a.quote_in_window(Seq(5000)) && a.quoted_span(5000, 40).is_some() && a.network_error(0, 5000, NetworkError::SoftUnreachable) == Ok(false));
        let syn_bytes = packet(&mut a, 0);
        let syn = wire::parse(ip(t), &syn_bytes).unwrap();
        for (seq, ok) in [(4999, false), (5000, true), (5001, true), (5002, false)] {
            assert_eq!((a.quoted_span(seq, 40).is_some(), a.network_error(1, seq, NetworkError::SoftUnreachable)), (ok, Ok(ok)));
        }
        for early in [false, true] {
            let mut b = Connection::passive_with_receive(reverse(t), ConnectionConfig { pmtud: None, ..cfg() }, 900, 10, &syn, early, RxTimestamps::default(), RxPacketTimestamps::default()).unwrap();
            b.passive_fast_open(None, early);
            packet(&mut b, 10);
            for (seq, ok) in [(899, false), (900, true), (901, early), (902, false)] {
                assert_eq!((b.quoted_span(seq, 40).is_some(), b.network_error(11, seq, NetworkError::SoftUnreachable)), (ok, Ok(ok)));
            }
        }
    }
}
