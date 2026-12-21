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

//= https://www.rfc-editor.org/rfc/rfc8201#section-4
//= type=test
//= reason=Correlated PTB validation rejects forged oversized quotes (>= max_sent) on small-packet and idle IPv6/IPv4 connections, clamps deferred Pending end to snd_nxt so ACK clears pending cleanly, and preserves max_sent across path authority replacement.
//# Nodes should appropriately validate the payload of ICMPv6 PTB messages to ensure
//# these are received in response to transmitted traffic (i.e., a reported error
//# condition that corresponds to an IPv6 packet actually sent by the application)
//# per [ICMPv6].

//= https://www.rfc-editor.org/rfc/rfc5927#section-7.2
//= type=test
//= reason=Correlated PTB rejects claimedmtu >= max_sent on small-packet and idle connections in both IP families, preventing immediate downgrade or shared-cache poisoning.
//# Upon receipt of an ICMP "Packet Too Big" error message, the Next-Hop MTU claimed by
//# the ICMP message (henceforth "claimedmtu") is compared with maxsizesent. If
//# claimedmtu is larger than maxsizesent, then the ICMP error message is silently
//# discarded. The rationale for this is that the ICMP error message cannot be
//# legitimate if it claims to have been triggered by a packet larger than the largest
//# packet we have so far sent for this connection.

//= https://www.rfc-editor.org/rfc/rfc5927#section-7.2
//= type=test
//= reason=Correlated PTB clamps Pending::end to snd_nxt across wrap and refuses empty/idle spans so cumulative ACK of in-flight data always clears pending and unblocks fast path.
//# If, while there is a pending ICMP "Packet Too Big" error message, the TCP SEQ
//# claimed by the pending message is acknowledged (i.e., an ACK that acknowledges that
//# sequence number is received), then the "pending error" condition is cleared.

//= https://www.rfc-editor.org/rfc/rfc5927#section-7.4
//= type=test
//= reason=Correlated PTB enforces claimedmtu < max_sent (and < sent_size) in Pmtud::report for both IPv4 and IPv6 small-packet and idle connections.
//# else { if (claimedmtu > maxsizesent || claimedmtu >= current_mtu) drop_message();

#[test]
fn correlated_ptb_max_sent_gate_clamped_pending_and_idle_rejection() {
    for (ipv4, iss) in [(true, 0u32), (true, u32::MAX - 200), (false, 0), (false, u32::MAX - 200)] {
        let hdr = if ipv4 { 20u16 } else { 40 };
        let forged_mtu = if ipv4 { 500u32 } else { 1280 };

        // 1. Small-packet flow: max_sent is 140/160B; forged 1500B quote with claimedmtu >= max_sent MUST be rejected.
        let (mut a, _b) = super::pmtud_policy::family_pair(cfg(), ipv4, iss);
        a.write(&[0x11; 100]).unwrap();
        let small = emit_span(&mut a, 40);
        assert_eq!(small.2, 100 + u32::from(hdr) + 20);
        let forged = crate::CorrelatedPmtu {
            segment: crate::CorrelatedSegment {
                start: small.0.0,
                end: small.0.wrapping_add(1460).0,
                ip_packet_len: 1500,
                ip_header_len: hdr,
            },
            quoted_packet_len: 1500,
            candidate_mtu: forged_mtu,
            current_path: true,
            path_estimate: Some(1500),
        };
        assert_eq!(a.correlated_pmtu_feedback(41, forged, Some(forged_mtu)).unwrap().feedback, Rejected);
        assert_eq!(a.path_mtu_info().unwrap().current_mtu, 1500);
        assert!(pending(&a).is_empty());

        // 2. Idle flow (seq == snd_nxt) after proven 1500B delivery: forged quote MUST be rejected and NOT arm Pending!
        let (mut a, _b, s) = flight(ipv4, iss, 1);
        ack(&mut a, 50, s[0].1, None);
        assert_eq!(a.flight(), 0);
        let idle = crate::CorrelatedPmtu {
            segment: crate::CorrelatedSegment {
                start: a.snd_nxt.0,
                end: a.snd_nxt.wrapping_add(1460).0,
                ip_packet_len: 1500,
                ip_header_len: hdr,
            },
            quoted_packet_len: 1500,
            candidate_mtu: forged_mtu,
            current_path: true,
            path_estimate: Some(1500),
        };
        assert_eq!(a.correlated_pmtu_feedback(51, idle, Some(forged_mtu)).unwrap().feedback, Rejected);
        assert!(a.pmtud.as_ref().unwrap().test_pending_end().is_none());
        assert_eq!(a.path_mtu_info().unwrap().current_mtu, 1500);

        // 3. Forged oversized deferred quote while 100B is in flight: pending.end MUST clamp to snd_nxt,
        //    so cumulative ACK of the 100B clears pending and a later RTO on future data never fires it!
        a.write(&[0x22; 100]).unwrap();
        let live = emit_span(&mut a, 52);
        let overshoot = crate::CorrelatedPmtu {
            segment: crate::CorrelatedSegment {
                start: live.0.0,
                end: live.0.wrapping_add(1460).0,
                ip_packet_len: 1500,
                ip_header_len: hdr,
            },
            quoted_packet_len: 1500,
            candidate_mtu: forged_mtu,
            current_path: true,
            path_estimate: Some(1500),
        };
        assert_eq!(a.correlated_pmtu_feedback(53, overshoot, Some(forged_mtu)).unwrap().feedback, Deferred);
        assert_eq!(a.pmtud.as_ref().unwrap().test_pending_end(), Some(a.snd_nxt));
        ack(&mut a, 54, live.1, None);
        assert!(a.pmtud.as_ref().unwrap().test_pending_end().is_none(), "cumulative ACK past clamped snd_nxt must clear pending");
        a.write(&[0x33; 100]).unwrap();
        emit_span(&mut a, 55);
        rto(&mut a);
        assert_eq!(a.path_mtu_info().unwrap().current_mtu, 1500, "cleared pending must not fire on later RTO");
    }
}

//= https://www.rfc-editor.org/rfc/rfc1191#section-5
//= type=test
//= reason=4.2BSD zero-Next-Hop-MTU quotes adjust both ip_packet_len and segment.end on original, retried, and ring-evicted (>64 in flight) segments without overshooting, while compliant zero-MTU quotes of upward PLPMTUD probes retain exact probe size and attribution.
//# Note: routers based on implementations derived from 4.2BSD Unix send an incorrect
//# value for the Total Length of the original IP datagram. The value sent by these
//# routers is the sum of the original Total Length and the original Header Length
//# (expressed in octets). Since it is impossible for the host receiving such a Datagram
//# Too Big message to know if it sent by one of these routers, the host must be
//# conservative and assume that it is. If the Total Length field returned is not less
//# than the current PMTU estimate, it must be reduced by 4 times the value of the
//# returned Header Length field.

#[test]
fn ipv4_zero_mtu_42bsd_retried_evicted_and_compliant_probe_spans() {
    // 1. Retried and ring-evicted 4.2BSD zero-MTU quotes resolve exact ip_packet_len and segment.end.
    let (mut a, _b, s) = flight(true, 0, 3);
    // Retried seg 0 via RTO (forces retry == true in pmtud.sent).
    rto(&mut a);
    let t = a.now;
    let retried = emit_span(&mut a, t);
    assert_eq!((retried.0, retried.1, retried.2), (s[0].0, s[0].1, 1500));
    let seg_r = a.quoted_segment_for_packet_with_candidate(s[0].0.0, 1520, 20, Some(0), || Some(1500)).unwrap();
    assert_eq!((seg_r.start, seg_r.end, seg_r.ip_packet_len), (s[0].0.0, s[0].1.0, 1500));

    // Inflated quote strictly below path_estimate (1472 < 1500) preserves RFC 1191 §5 non-subtraction.
    let (mut a_sub, _b) = super::pmtud_policy::family_pair(cfg(), true, 0);
    a_sub.write(&[0x44; 1412]).unwrap();
    let s_sub = emit_span(&mut a_sub, 40);
    assert_eq!(s_sub.2, 1452);
    let seg_sub = a_sub.quoted_segment_for_packet_with_candidate(s_sub.0.0, 1472, 20, Some(0), || Some(1500)).unwrap();
    assert_eq!(seg_sub.ip_packet_len, 1472);

    // Ring-evicted (>64 segments in flight): grow cwnd via real slow-start ACKs with a scaled 256KiB peer
    // window, then fill 66 segments so seg 0 is evicted from pmtud.sent, and verify 4.2BSD-inflated 1520B
    // quote returns exact 1500B and exact end == s[0].1 (zero overshoot!).
    let mut big_cfg = cfg();
    big_cfg.send_capacity = 256 * 1024;
    big_cfg.receive_capacity = 256 * 1024;
    let (mut a_big, _b) = super::pmtud_policy::family_pair(big_cfg, true, 0);
    let ack_big = |a: &mut Connection, now: Instant, end: Seq| {
        let (t, mut out) = (reverse(a.tuple()), [0; 64]);
        let n = wire::encode(ip(t), Header {
            source_port: t.local.port(), destination_port: t.remote.port(), sequence: a.receive.next().0,
            acknowledgment: end.0, flags: ACK, ae: false, window: (262_144u32 >> a.peer_scale) as u16, urgent_pointer: 0,
        }, &[], &[], &mut out).unwrap();
        a.input(now, &wire::parse(ip(t), &out[..n]).unwrap()).unwrap();
    };
    let mut t_grow = 40u64;
    for _ in 0..4 {
        let want = (a_big.congestion.cwnd() as usize / 1460).clamp(10, 64);
        a_big.write(&vec![0x54; want * 1460]).unwrap();
        for _ in 0..want {
            let last = emit_span(&mut a_big, t_grow).1;
            t_grow += 1;
            ack_big(&mut a_big, t_grow, last);
        }
    }
    a_big.write(&vec![0x55; 66 * 1460]).unwrap();
    let spans: Vec<Span> = (0..66).map(|k| emit_span(&mut a_big, t_grow + 1 + k)).collect();
    assert_eq!(spans[0].2, 1500);
    let evicted = a_big.quoted_segment_for_packet_with_candidate(spans[0].0.0, 1520, 20, Some(0), || Some(1500)).unwrap();
    assert_eq!((evicted.start, evicted.end, evicted.ip_packet_len), (spans[0].0.0, spans[0].1.0, 1500));
    let out = a_big.correlated_pmtu_feedback(t_grow + 100, crate::CorrelatedPmtu {
        segment: evicted, quoted_packet_len: 1520, candidate_mtu: 0, current_path: true, path_estimate: Some(1500),
    }, Some(1006)).unwrap();
    assert!(matches!(out.feedback, Decreased { .. } | Deferred));
    assert_eq!(pending(&a_big), [(spans[0].0, spans[0].1)], "evicted 4.2BSD quote must not overshoot into spans[1]");

    // 2. Compliant non-4.2BSD zero-MTU quote of an upward PLPMTUD probe preserves exact probe.size and original_probe!
    let mut p_cfg = cfg();
    p_cfg.delayed_ack_us = 0;
    p_cfg.pmtud = Some(crate::PmtudConfig { initial_search_low: Some(1280), ..crate::PmtudConfig::new(1500) });
    let (mut ap, mut bp) = super::pmtud_policy::family_pair(p_cfg, true, 0);
    ap.write(b"x").unwrap();
    deliver(&mut ap, &mut bp, 30);
    deliver(&mut bp, &mut ap, 31);
    ap.write(&[0x66; 20_000]).unwrap();
    let probe_span = emit_span(&mut ap, 40);
    let probe = ap.pmtud.as_ref().unwrap().probe.expect("active upward PLPMTUD probe");
    assert!(probe.size > 1280 && probe_span.2 == probe.size);
    let exact = ap.quoted_segment_for_packet_with_candidate(probe.start.0, probe.size, 20, Some(0), || Some(1280)).unwrap();
    assert_eq!((exact.start, exact.end, exact.ip_packet_len), (probe.start.0, probe.end.0, probe.size));
    let res = ap.correlated_pmtu_feedback(41, crate::CorrelatedPmtu {
        segment: exact, quoted_packet_len: probe.size, candidate_mtu: 0, current_path: true, path_estimate: Some(1280),
    }, Some(1280)).unwrap();
    assert_ne!(res.feedback, Rejected);
    assert_eq!(ap.pmtud.as_ref().unwrap().test_probe_size_valid(), Some(false), "compliant probe quote must keep self.probe alive via invalidate_probe_size_result");
}
