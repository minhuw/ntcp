use super::common::{
    Held, Side, connect_p, gso_cfg, icmp_in, ip_header_len, learned_of, mtu_of, pair, pair_with,
    path_of, ptb_in, pump_with, read_all, reserve, router_ptb, submit_held, submit_ok, svc,
    tcp_report, write_held,
};
use super::*;

fn cfg() -> EndpointConfig { let mut c = gso_cfg(4); c.connection.sack = true; c }
fn payload(v6: bool, mtu: u32) -> usize { mtu as usize - if v6 { 40 } else { 20 } - 32 }
fn full(v6: bool) -> usize { payload(v6, 1500) }
fn seg(w: &[u8]) -> (u16, u32, usize, u8) {
    let t = &w[ip_header_len(w)..];
    (u16::from_be_bytes([t[0], t[1]]), u32::from_be_bytes(t[4..8].try_into().unwrap()), t.len() - usize::from(t[12] >> 4) * 4, t[13])
}
fn deliver(to: &mut Side, now: u64, fs: &[Vec<u8>]) { for f in fs { input(&mut to.0, &mut to.1, to.2, now, f, 0); } }
fn drain(s: &mut Side, now: u64) -> Vec<Vec<u8>> { std::iter::from_fn(|| emit(&mut s.0, &mut s.1, now)).collect() }
fn peer(b: &Side, local: SocketAddr, port: u16) -> ConnectionId { b.1.connection_id(Tuple { local: addresses(local.is_ipv6()).1, remote: SocketAddr::new(local.ip(), port) }).unwrap() }
fn stream(len: usize, salt: u8) -> Vec<u8> { (0..len).map(|i| (i % 251) as u8 ^ salt).collect() }
fn xchg(a: &mut Side, b: &mut Side, now: &mut u64) -> usize { let mut n = 0; pump_with(a, b, now, |f| { n += seg(f).2; true }); n }

#[test]
//= https://www.rfc-editor.org/rfc/rfc1191#section-6.2
//= type=test
//= reason=Drop notification is distinct from path-change notification: Host::input_icmp correlates a validated PTB with committed submission evidence and hands it to the quoting connection at once (a report for an owner whose output is reserved is deferred with its normalized evidence and replayed when the reservation ends, without the possibly evicted ledger record), while the PMTU change reaches other users of the path only through Host::service_changes before their next output. Only bytes a PTB names are retransmitted: repair work is the quoted span's intersection with outstanding, unSACKed, never-retransmitted bytes, reclipped at selection, including non-head, partially acknowledged, wrapped and SACK-split ranges, and a PTB-caused MSS decrease no longer schedules a head retry. Dual-family Host tests repair exactly the quoted range of the quoted connection while an unquoted connection on the same path only adopts the budget and never retransmits; the isolated namespace tcp-staged case shows from captured packets that the first PTB-driven retransmission lies inside the quoted non-head range milliseconds after the real router PTB, while the head is unacknowledged.
//# It is important to understand that the notification of the packetization layer instances using the path about the change in the PMTU is distinct from the notification of a specific instance that a packet has been dropped. The latter should be done as soon as practical (i.e., asynchronously from the point of view of the packetization layer instance), while the former may be delayed until a packetization layer instance wants to create a packet. Retransmission should be done for only for those packets that are known to be dropped, as indicated by a Datagram Too Big message.
fn host_ptb_repairs_exact_quoted_range_of_the_quoted_connection_only() {
    for v6 in [false, true] {
        let (cfg, (local, _), mtu) = (cfg(), addresses(v6), if v6 { 1350 } else { 1100 });
        let (mut a, mut b, fa, _, mut now) = pair(v6, 7000 + u64::from(v6) * 10, &cfg);
        let fb = connect_p(&mut a, &cfg, now, 1001, 0); pump(&mut a, &mut b, &mut now);
        let data = [stream(3 * full(v6), 0), stream(3 * full(v6), 0x5a)];
        a.1.write(fa, &data[0]).unwrap(); a.1.write(fb, &data[1]).unwrap(); now += 10;
        let mut sent = Vec::new();
        for id in [fa, fb] { while let Some(w) = submit_held(&mut a, id, now, Held::Scalar) { assert_eq!(w.len(), 1500); sent.push(w); } }
        assert_eq!(sent.len(), 6);
        let quoted = sent.remove(1); let (_, start, len, _) = seg(&quoted);
        deliver(&mut b, now + 1, &sent); let held = drain(&mut b, now + 2);
        let (rep, pub_) = ptb_in(&mut a, now + 3, &quoted, mtu);
        assert!(matches!(rep, TcpReport::PacketTooBig(PmtuFeedback::Decreased { .. })) && (pub_, svc(&mut a, now + 3).failed, a.1.managed_path(fa).unwrap().ordinary_ip_budget, a.1.managed_path(fb).unwrap().ordinary_ip_budget) == (Some(path::EstimateChange::Decreased), 0, mtu, mtu));
        assert!(submit_held(&mut a, fb, now + 4, Held::Scalar).is_none());
        let (first, prefix) = (submit_held(&mut a, fa, now + 4, Held::Scalar).unwrap(), payload(v6, mtu));
        assert!(seg(&first) == (1000, start, prefix, seg(&first).3) && submit_held(&mut a, fa, now + 4, Held::Scalar).is_none());
        deliver(&mut b, now + 5, &[first]); deliver(&mut a, now + 6, &held);
        let acks = drain(&mut b, now + 7); deliver(&mut a, now + 8, &acks);
        let (suffix, drops) = (start.wrapping_add(prefix as u32), a.0.drop_counts()[ntcp::DropReason::IcmpOutOfWindow]);
        assert_eq!((a.1.send_progress(fa).unwrap().unacknowledged_sequence, icmp_in(&mut a, now + 9, &router_ptb(&quoted, if v6 { 1280 } else { 1006 })), a.0.drop_counts()[ntcp::DropReason::IcmpOutOfWindow], a.1.managed_path(fa).unwrap().ordinary_ip_budget),
            (suffix, IcmpDispatch::Completed(IcmpOutcome::Discarded(IcmpDiscard::OutOfWindow)), drops + 1, mtu));
        let rest = submit_held(&mut a, fa, now + 10, Held::Scalar).unwrap();
        assert!(seg(&rest) == (1000, suffix, len - prefix, seg(&rest).3) && submit_held(&mut a, fa, now + 10, Held::Scalar).is_none() && submit_held(&mut a, fb, now + 10, Held::Scalar).is_none());
        deliver(&mut b, now + 11, &[rest]); now += 20; assert_eq!(xchg(&mut a, &mut b, &mut now), 0);
        for (port, (id, d)) in [(1000, (fa, &data[0])), (1001, (fb, &data[1]))] {
            let child = peer(&b, local, port); assert_eq!((&read_all(&mut b, child), a.1.acknowledged(id).unwrap()), (d, d.len() as u64));
        }
        let i = a.1.transport_info(fb).unwrap(); assert_eq!((i.lost, i.retransmitted, i.recovery), (0, 0, false));
    }
}

#[test]
fn deferred_report_replays_after_path_change_or_ack_rejection() {
    for v6 in [false, true] {
        let (cfg, mtu) = (cfg(), if v6 { 1350 } else { 1100 });
        for replace in [false, true] {
            let (mut a, mut b, id, child, mut now) = pair(v6, 7200 + u64::from(v6) * 4 + u64::from(replace) * 2, &cfg);
            let data = stream(4 * full(v6), 3); a.1.write(id, &data).unwrap(); now += 10;
            let quoted = submit_held(&mut a, id, now, Held::Scalar).unwrap(); let (_, start, len, _) = seg(&quoted);
            let (att, f, ext, second) = reserve(&mut a, id, now, Held::Scalar).unwrap();
            let IcmpDispatch::Deferred(def) = icmp_in(&mut a, now + 1, &router_ptb(&quoted, mtu)) else { panic!("defer") };
            submit_ok(&mut a, now + 1, att, &f, ext);
            let mut rest = vec![second]; while let Some(w) = submit_held(&mut a, id, now + 1, Held::Scalar) { rest.push(w); }
            let old = path_of(&a, id); assert_eq!(rest.len(), 3);
            if replace { a.0.rebind_dscp(&mut a.1, id, 8).unwrap(); assert_ne!(path_of(&a, id), old); }
            let (out, pub_) = tcp_report(a.0.replay_icmp(&mut a.1, def, now + 3).unwrap());
            let bgt = if replace { assert_eq!((out, pub_, mtu_of(&a, id)), (TcpReport::PacketTooBig(PmtuFeedback::Unchanged), None, 1500)); if let Ok(s) = a.0.paths().path_snapshot(old) { assert_eq!(s.learned_mtu(), None); } 1500 }
                else { assert!(matches!(out, TcpReport::PacketTooBig(PmtuFeedback::Decreased { .. })) && (pub_, mtu_of(&a, id)) == (Some(path::EstimateChange::Decreased), mtu)); mtu };
            let (repair, first) = (submit_held(&mut a, id, now + 4, Held::Scalar).unwrap(), payload(v6, bgt).min(len));
            assert!(seg(&repair) == (1000, start, first, seg(&repair).3) && submit_held(&mut a, id, now + 4, Held::Scalar).is_none());
            deliver(&mut b, now + 5, &rest); deliver(&mut b, now + 5, &[repair]);
            let acks = drain(&mut b, now + 6); deliver(&mut a, now + 7, &acks); now += 10;
            assert_eq!((xchg(&mut a, &mut b, &mut now), read_all(&mut b, child)), (len - first, data));
        }
        let (mut a, mut b, id, _, mut now) = pair(v6, 7300 + u64::from(v6) * 4, &cfg);
        a.1.write(id, &stream(2 * full(v6), 5)).unwrap(); now += 10;
        let quoted = submit_held(&mut a, id, now, Held::Scalar).unwrap();
        let (att, f, ext, second) = reserve(&mut a, id, now, Held::Scalar).unwrap();
        let IcmpDispatch::Deferred(def) = icmp_in(&mut a, now + 1, &router_ptb(&quoted, mtu)) else { panic!("defer") };
        submit_ok(&mut a, now + 1, att, &f, ext);
        deliver(&mut b, now + 2, &[quoted, second]);
        let acks = drain(&mut b, now + 3); deliver(&mut a, now + 4, &acks);
        let p = path_of(&a, id);
        assert_eq!((a.1.transport_info(id).unwrap().unacked, tcp_report(a.0.replay_icmp(&mut a.1, def, now + 5).unwrap()), mtu_of(&a, id), learned_of(&a, p), submit_held(&mut a, id, now + 5, Held::Scalar).is_none()),
            (0, (TcpReport::PacketTooBig(PmtuFeedback::Rejected), None), 1500, None, true));
    }
}

#[test]
fn host_reserved_ptb_repair_raced_by_decrease_is_one_physical_packet_in_restart() {
    for v6 in [false, true] {
        for mode in [Held::Scalar, Held::ZeroCopy, Held::PartialGso] {
            let ((cfg, (local, remote)), base) = ((cfg(), addresses(v6)), 7400 + u64::from(v6) * 8 + mode as u64 * 2);
            let (mut a, mut b, id, child, mut now) = pair_with(managed_configured(local, base, cfg.clone(), mode == Held::PartialGso, None), managed(remote, base + 1, cfg.clone()), &cfg, 0, local, remote);
            let data = stream(3 * full(v6), 9); write_held(&mut a, id, &data, mode); now += 10;
            let mut orig = Vec::new();
            while let Some((att, f, ext, w)) = reserve(&mut a, id, now, mode) {
                if orig.is_empty() { assert_eq!(a.1.transmit_segmentation(att).is_some(), mode == Held::PartialGso); }
                submit_ok(&mut a, now, att, &f, ext); orig.push(w);
            }
            assert_eq!(orig.len(), 3);
            let quoted = orig.remove(1); let (_, start, len, _) = seg(&quoted);
            deliver(&mut b, now + 1, &orig); let held_acks = drain(&mut b, now + 2);
            let (mtu, racing, smallest) = if v6 { (1420, 1300, 1280) } else { (1300, 1000, 400) };
            assert!(matches!(ptb_in(&mut a, now + 3, &quoted, mtu).0, TcpReport::PacketTooBig(PmtuFeedback::Decreased { .. })));
            let (held, f, ext, w) = reserve(&mut a, id, now + 4, mode).unwrap();
            assert_eq!(seg(&w), (1000, start, payload(v6, mtu), seg(&w).3));
            let (ctx, link) = (a.0.egress_context(&mut a.1, held).unwrap(), a.0.binding(id).unwrap().snapshot.key().link());
            let tkt = a.0.submission_ticket(&mut a.1, ctx).unwrap();
            a.0.set_link_mtu(link, racing).unwrap(); assert_eq!(svc(&mut a, now + 4).failed, 0);
            let mut calls = 0;
            let r = a.0.submit(&mut a.1, now + 4, tkt, ctx, &f, ext, |_| { calls += 1; BackendOutcome::Submitted }).unwrap_err();
            assert!((r.error, calls) == (Error::Obsolete, 0) && a.1.reject_unsubmitted(held).unwrap()); a.0.cancel_submission(r.ticket);
            let (before, prefix, first) = (a.1.transport_info(id).unwrap().retransmitted, submit_held(&mut a, id, now + 5, mode).unwrap(), payload(v6, racing));
            assert!(prefix.len() <= racing as usize && seg(&prefix) == (1000, start, first, seg(&prefix).3) && !a.1.is_output_reserved(id) && reserve(&mut a, id, now + 5, mode).is_none() && a.1.transport_info(id).unwrap().retransmitted == before + 1);
            deliver(&mut b, now + 6, &[prefix]); deliver(&mut a, now + 7, &held_acks);
            let acks = drain(&mut b, now + 8); deliver(&mut a, now + 9, &acks);
            let suffix = start.wrapping_add(first as u32);
            assert_eq!(a.1.send_progress(id).unwrap().unacknowledged_sequence, suffix);

            let (held, f, ext, w) = reserve(&mut a, id, now + 10, mode).unwrap();
            assert_eq!(seg(&w), (1000, suffix, len - first, seg(&w).3));
            let ctx = a.0.egress_context(&mut a.1, held).unwrap();
            let tkt = a.0.submission_ticket(&mut a.1, ctx).unwrap();
            a.0.set_link_mtu(link, smallest).unwrap(); assert_eq!(svc(&mut a, now + 10).failed, 0);
            let (end, mut at, mut frags) = (start.wrapping_add(len as u32), suffix, 0);
            match a.0.submit(&mut a.1, now + 10, tkt, ctx, &f, ext, |_| BackendOutcome::Submitted) {
                Err(r) => { assert!(r.error == Error::Obsolete && a.1.reject_unsubmitted(held).unwrap()); a.0.cancel_submission(r.ticket); }
                Ok(res) => { assert!(v6 && res == Submission::Submitted && !a.1.is_output_reserved(id)); deliver(&mut b, now + 12, &[w]); (at, frags) = (end, 1); }
            }
            while at != end {
                let w = submit_held(&mut a, id, now + 11, mode).unwrap(); let (_, s, n, _) = seg(&w);
                assert!(w.len() <= smallest as usize && s == at);
                (at, frags) = (at.wrapping_add(n as u32), frags + 1);
                assert_eq!(a.1.is_output_reserved(id), at != end); deliver(&mut b, now + 12, &[w]);
            }
            now += 20;
            assert_eq!((frags > 1, reserve(&mut a, id, now, mode).is_none(), xchg(&mut a, &mut b, &mut now), read_all(&mut b, child)), (!v6, true, 0, data));
        }
    }
}
