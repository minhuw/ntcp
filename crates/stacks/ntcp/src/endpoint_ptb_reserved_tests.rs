extern crate std;
use super::*;
use crate::test_support::{addr4, addr6, deliver_packets, drain_endpoint, make_endpoint};
use crate::{InitialWindow, Payload, TransmitAttempt};
use alloc::vec;

fn endpoint() -> Endpoint {
    let cfg = EndpointConfig {
        max_connections: 4, max_listeners: 2,
        connection: ConnectionConfig { pmtud: Some(crate::PmtudConfig { initial_search_low: Some(1500), ..crate::PmtudConfig::new(1500) }), initial_window: InitialWindow::Iw10, nagle: false, sack: true, timestamps: false, ..Default::default() },
        ..Default::default()
    };
    make_endpoint(cfg, 1, 0)
}
fn handshake(a: &mut Endpoint, b: &mut Endpoint, now: Instant) {
    let mut bytes = [0; 2048];
    for i in 0..3 {
        let (src, dst) = if i == 1 { (&mut *b, &mut *a) } else { (&mut *a, &mut *b) };
        let p = src.poll_transmit(now, &mut bytes, 16).unwrap().packet.unwrap();
        dst.input(now, p.ip, &bytes[..p.len]).unwrap();
    }
}
fn pair_with(ipv4: bool, output: impl FnOnce(&mut Endpoint)) -> (Endpoint, Endpoint, ConnectionId, ConnectionId, Tuple) {
    let ((mut a, mut b), (local, remote)) = ((endpoint(), endpoint()), if ipv4 { (addr4(1, 40000), addr4(2, 8080)) } else { (addr6(1, 40000), addr6(2, 8080)) });
    let (l, c) = (b.listen(remote, 4).unwrap(), a.connect(0, local, remote).unwrap());
    handshake(&mut a, &mut b, 1); let s = b.accept(l).unwrap(); output(&mut a);
    (a, b, c, s, Tuple { local, remote })
}
fn pair(ipv4: bool) -> (Endpoint, Endpoint, ConnectionId, ConnectionId, Tuple) {
    pair_with(ipv4, |a| { a.enable_output_reservations().unwrap(); a.enable_shared_output(8).unwrap(); })
}
fn reserve(a: &mut Endpoint, now: Instant, id: ConnectionId, shared: bool) -> Option<(Transmit, Vec<u8>, TransmitAttempt)> {
    let mut out = vec![0; 2048];
    let (poll, tok) = if shared {
        let mut parts = Vec::with_capacity(8);
        let r = a.poll_reserved_transmit_shared_for(now, id, &mut out, &mut parts, 16).unwrap();
        let loaned: usize = parts.iter().map(Payload::len).sum();
        if let Some(p) = r.0.packet { out.truncate(p.len - loaned); for part in &parts { out.extend_from_slice(part.as_slice()); } }
        r
    } else {
        let r = a.poll_reserved_transmit_for(now, id, &mut out, 16).unwrap();
        if let Some(p) = r.0.packet { out.truncate(p.len); }
        r
    };
    Some((poll.packet?, out, tok.unwrap()))
}
fn seg_info(p: &Transmit, bytes: &[u8]) -> (Seq, usize) { let s = wire::parse(p.ip, bytes).unwrap(); (Seq(s.header.sequence), s.payload.len()) }
fn fin_of(p: &Transmit, bytes: &[u8]) -> bool { wire::parse(p.ip, bytes).unwrap().header.flags & wire::FIN != 0 }
fn feed(b: &mut Endpoint, a: &mut Endpoint, now: Instant) { deliver_packets(a, now, &drain_endpoint(b, now)); }
fn hdr_mss(ipv4: bool) -> (u16, usize) { if ipv4 { (20, 1460) } else { (40, 1440) } }

#[test]
fn reserved_ptb_repair_split_by_racing_decrease_and_quoted_fin() {
    for (ipv4, shared) in [(true, false), (true, true), (false, false), (false, true)] {
        let ((mut a, mut b, id, peer, tuple), (header, mss)) = (pair(ipv4), hdr_mss(ipv4));
        let data: Vec<u8> = (0..3 * mss).map(|i| (i % 251) as u8).collect();
        let written = if shared { a.write_shared(id, Payload::from_vec(data.clone()), false, false, None).unwrap() } else { a.write(id, &data).unwrap() };
        assert_eq!(written, data.len());
        let (mut origs, mut now) = (Vec::new(), 10);
        for _ in 0..3 {
            let (p, bytes, tok) = reserve(&mut a, now, id, shared).unwrap();
            assert!(a.accept_transmit(now, tok).unwrap() && p.len + usize::from(header) == 1500);
            origs.push((seg_info(&p, &bytes), p, bytes));
        }
        let (middle, base) = (origs[1].0, origs[0].0.0);
        for k in [0, 2] { b.input(now, origs[k].1.ip, &origs[k].2).unwrap(); }
        let held = drain_endpoint(&mut b, now); now += 1;
        assert!(a.pmtu_feedback(now, tuple, middle.0.0, 1500, header, 1400).unwrap());
        let (p, bytes, tok) = reserve(&mut a, now, id, shared).unwrap();
        let selected = seg_info(&p, &bytes); assert_eq!(selected, (middle.0, 1400 - usize::from(header) - 20));
        let smaller = if ipv4 { 600 } else { 1300 }; a.set_first_hop_mtu(now, id, smaller).unwrap(); assert!(a.reject_unsubmitted(tok).unwrap());
        let (p, bytes, tok) = reserve(&mut a, now, id, shared).unwrap(); let prefix = seg_info(&p, &bytes);
        assert!(p.len + usize::from(header) <= smaller as usize && prefix.0 == middle.0 && prefix.1 < selected.1 && a.accept_transmit(now, tok).unwrap() && !a.is_output_reserved(id) && reserve(&mut a, now, id, shared).is_none());
        b.input(now, p.ip, &bytes).unwrap(); now += 1; deliver_packets(&mut a, now, &held); feed(&mut b, &mut a, now);
        let (suffix, end) = (middle.0.wrapping_add(prefix.1 as u32), middle.0.wrapping_add(middle.1 as u32));
        let (p, bytes, tok) = reserve(&mut a, now, id, shared).unwrap(); let (seq, sel) = seg_info(&p, &bytes);
        let (split, smallest) = (suffix.wrapping_add(sel as u32), if ipv4 { 400 } else { 1280 });
        assert_eq!((seq, sel), (suffix, (end.distance_from(suffix) as usize).min(smaller as usize - usize::from(header) - 20)));
        a.set_first_hop_mtu(now, id, smallest).unwrap(); assert!(a.reject_unsubmitted(tok).unwrap());
        let (mut at, mut frags) = (suffix, 0);
        while at != split {
            let (p, bytes, tok) = reserve(&mut a, now, id, shared).unwrap(); let (seq, len) = seg_info(&p, &bytes);
            assert!(p.len + usize::from(header) <= smallest as usize && seq == at && a.accept_transmit(now, tok).unwrap());
            b.input(now, p.ip, &bytes).unwrap(); at = at.wrapping_add(len as u32); frags += 1; assert_eq!(a.is_output_reserved(id), at != split);
        }
        assert_eq!(frags > 1, ipv4);
        while at != end {
            let (p, bytes, tok) = reserve(&mut a, now, id, shared).unwrap(); let (seq, len) = seg_info(&p, &bytes);
            assert!(seq == at && a.accept_transmit(now, tok).unwrap()); b.input(now, p.ip, &bytes).unwrap(); at = at.wrapping_add(len as u32);
        }
        assert!(reserve(&mut a, now, id, shared).is_none()); feed(&mut b, &mut a, now);
        let mut got = vec![0; data.len()];
        assert_eq!((a.send_progress(id).unwrap().unacknowledged_sequence, b.read(peer, &mut got).unwrap(), got), (base.wrapping_add(data.len() as u32).0, data.len(), data));
    }

    for (ipv4, quoted) in [(true, true), (true, false), (false, true), (false, false)] {
        let ((mut a, mut b, id, peer, tuple), (header, mss)) = (pair(ipv4), hdr_mss(ipv4));
        let data: Vec<u8> = (0..2 * mss).map(|i| (i % 241) as u8).collect();
        a.write(id, &data).unwrap(); if quoted { a.shutdown(id).unwrap(); }
        let sent: Vec<_> = (0..2).map(|_| { let (p, bs, tok) = reserve(&mut a, 10, id, false).unwrap(); assert!(a.accept_transmit(10, tok).unwrap()); (seg_info(&p, &bs), p, bs) }).collect();
        assert_eq!(fin_of(&sent[1].1, &sent[1].2), quoted);
        let fin_only = (!quoted).then(|| { a.shutdown(id).unwrap(); let (p, bs, tok) = reserve(&mut a, 10, id, false).unwrap(); assert!(a.accept_transmit(10, tok).unwrap() && fin_of(&p, &bs) && seg_info(&p, &bs).1 == 0); (p, bs) });
        b.input(10, sent[0].1.ip, &sent[0].2).unwrap(); let ((start, len), _, _) = sent[1];
        assert!(a.pmtu_feedback(11, tuple, start.0, 1500, header, 1280).unwrap());
        let (p, bytes, tok) = reserve(&mut a, 11, id, false).unwrap(); let (seq, prefix) = seg_info(&p, &bytes);
        assert!((seq, prefix) == (start, 1280 - usize::from(header) - 20) && !fin_of(&p, &bytes) && a.accept_transmit(11, tok).unwrap() && reserve(&mut a, 11, id, false).is_none());
        b.input(12, p.ip, &bytes).unwrap(); feed(&mut b, &mut a, 12);
        let (p, bytes, tok) = reserve(&mut a, 12, id, false).unwrap();
        assert!(seg_info(&p, &bytes) == (start.wrapping_add(prefix as u32), len - prefix) && fin_of(&p, &bytes) == quoted && a.accept_transmit(12, tok).unwrap());
        b.input(13, p.ip, &bytes).unwrap(); if let Some((fp, fb)) = &fin_only { b.input(13, fp.ip, fb).unwrap(); } feed(&mut b, &mut a, 13);
        let mut got = vec![0; data.len() + 1];
        assert_eq!((a.send_progress(id).unwrap().unacknowledged_sequence, b.read(peer, &mut got).unwrap(), b.read(peer, &mut got).unwrap(), &got[..data.len()]), (start.wrapping_add(len as u32 + 1).0, data.len(), 0, &data[..]));
    }
}

#[test]
fn held_ptb_reservation_owner_end_generation_reuse_and_partial_gso() {
    for ipv4 in [true, false] {
        let ((mut a, mut b, id, _, tuple), (header, mss)) = (pair(ipv4), hdr_mss(ipv4));
        a.write(id, &vec![3; 3 * mss]).unwrap();
        let sent: Vec<_> = (0..3).map(|_| { let (p, bs, tok) = reserve(&mut a, 10, id, false).unwrap(); assert!(a.accept_transmit(10, tok).unwrap()); seg_info(&p, &bs) }).collect();
        assert!(a.pmtu_feedback(10, tuple, sent[1].0.0, 1500, header, 1280).unwrap());
        let (p, bytes, tok) = reserve(&mut a, 10, id, false).unwrap(); assert_eq!(seg_info(&p, &bytes).0, sent[1].0);
        assert_eq!((a.abort(id), a.close(id), a.release(id)), (Err(EndpointError::OutputReserved), Err(EndpointError::OutputReserved), Err(EndpointError::OutputReserved)));
        assert!(a.abandon_transmit(tok).unwrap() && !a.is_output_reserved(id) && !a.accept_transmit(10, tok).unwrap() && a.state(id).unwrap() == State::Closed);
        for (p, bs) in drain_endpoint(&mut a, 11) { let s = wire::parse(p.ip, &bs).unwrap(); assert!(s.payload.is_empty() && s.header.flags & wire::RST != 0); }
        assert!(!a.pmtu_feedback(11, tuple, sent[2].0.0, 1500, header, 1280).unwrap_or(false));
        a.release(id).unwrap(); drain_endpoint(&mut a, 11);
        let next = a.connect(12, if ipv4 { addr4(1, 40001) } else { addr6(1, 40001) }, tuple.remote).unwrap();
        assert!(next.slot == id.slot && next.generation != id.generation && !a.accept_transmit(12, tok).unwrap());
        handshake(&mut a, &mut b, 12); let new_tuple = a.tuple(next).unwrap(); a.write(next, &vec![4; 3 * mss]).unwrap();
        let fresh: Vec<_> = (0..3).map(|_| { let (p, bs, tok) = reserve(&mut a, 13, next, false).unwrap(); assert!(a.accept_transmit(13, tok).unwrap()); seg_info(&p, &bs) }).collect();
        assert!(fresh.windows(2).all(|w| w[0].0.wrapping_add(w[0].1 as u32) == w[1].0) && reserve(&mut a, 13, next, false).is_none());
        assert!(a.pmtu_feedback(14, new_tuple, fresh[2].0.0, 1500, header, 1280).unwrap());
        let (p, bytes, tok) = reserve(&mut a, 14, next, false).unwrap();
        assert!(seg_info(&p, &bytes).0 == fresh[2].0 && a.accept_transmit(14, tok).unwrap() && reserve(&mut a, 14, next, false).is_none());

        let (mut a, mut b, id, peer, tuple) = pair_with(ipv4, |a| { a.enable_output_reservations_with_gso(1, crate::GsoLimits { max_bytes: 5000, max_segments: 4 }).unwrap(); });
        let data: Vec<u8> = (0..4 * mss).map(|i| (i % 239) as u8).collect(); a.write(id, &data).unwrap();
        let (p, bytes, tok) = reserve(&mut a, 10, id, false).unwrap();
        let (gso, first, cwnd) = (a.transmit_segmentation(tok).unwrap(), seg_info(&p, &bytes), a.transport_info(id).unwrap().cwnd);
        assert!(gso.segment_payload_len == mss && gso.payload_len > mss && first.1 == mss && a.accept_transmit(10, tok).unwrap() && a.is_output_reserved(id));
        let (_, _, tok) = reserve(&mut a, 10, id, false).unwrap();
        let smaller = if ipv4 { 1000 } else { 1280 }; a.set_first_hop_mtu(10, id, smaller).unwrap();
        assert!(a.reject_unsubmitted(tok).unwrap() && a.transport_info(id).unwrap().retransmitted == 0);
        let (mut delayed, mut at, end) = (Vec::new(), first.0.wrapping_add(mss as u32), first.0.wrapping_add(gso.payload_len as u32));
        while a.is_output_reserved(id) {
            let (p, bytes, tok) = reserve(&mut a, 10, id, false).unwrap(); let (seq, len) = seg_info(&p, &bytes);
            assert!(p.len + usize::from(header) <= smaller as usize && seq == at && a.accept_transmit(10, tok).unwrap());
            at = at.wrapping_add(len as u32); delayed.push((p, bytes));
        }
        assert!(at == end && a.transport_info(id).unwrap().retransmitted == 0);
        let est = a.path_mtu_info(id).unwrap().unwrap().current_mtu;
        assert!(a.pmtu_feedback(11, tuple, first.0.0, 1500, header, 1280.min(smaller)).unwrap() && a.path_mtu_info(id).unwrap().unwrap().current_mtu == est);
        let info = a.transport_info(id).unwrap(); let (rescaled, ssthresh) = (info.cwnd, info.ssthresh); assert!(rescaled <= cwnd && !info.recovery);
        let (mut repaired, quoted_end, mut t, mut restart) = (first.0, first.0.wrapping_add(mss as u32), 11, true);
        while repaired != quoted_end {
            let mut sent_n = 0;
            while let Some((p, bytes, tok)) = reserve(&mut a, t, id, false) {
                let (seq, len) = seg_info(&p, &bytes); assert!(a.accept_transmit(t, tok).unwrap());
                if seq.at_or_after(quoted_end) { assert!(seq.at_or_after(end)); }
                else { assert!(seq == repaired && !seq.wrapping_add(len as u32).after(quoted_end)); repaired = seq.wrapping_add(len as u32); sent_n += 1; }
                b.input(t, p.ip, &bytes).unwrap();
            }
            if restart { assert_eq!(sent_n, 1); restart = false; }
            let info = a.transport_info(id).unwrap(); assert!(info.cwnd >= rescaled && info.ssthresh == ssthresh && !info.recovery);
            feed(&mut b, &mut a, t); t += 1;
        }
        deliver_packets(&mut b, t, &delayed); feed(&mut b, &mut a, t);
        while let Some((p, bytes, tok)) = reserve(&mut a, t, id, false) {
            assert!(seg_info(&p, &bytes).0.at_or_after(end) && a.accept_transmit(t, tok).unwrap());
            b.input(t, p.ip, &bytes).unwrap(); feed(&mut b, &mut a, t);
        }
        let mut got = vec![0; data.len()];
        assert_eq!((a.send_progress(id).unwrap().unacknowledged_sequence, b.read(peer, &mut got).unwrap(), got), (first.0.wrapping_add(data.len() as u32).0, data.len(), data));
    }
}

//= https://www.rfc-editor.org/rfc/rfc4821#section-7.1
//= type=test
//= reason=Held scalar non-probe TCP reservations exceeding a lowered path_payload_limit() and held reserved PLPMTUD probes on discovery-disabled or lowered paths are rejected at prepare_transmit_submission and accept_transmit_submitted with ReservationMtuTooSmall, while reject_unsubmitted repacketizes within the new budget.
//# When transmitting non-probes, the Packetization Layer SHOULD create packets of a size
//# less than or equal to eff_pmtu.

//= https://www.rfc-editor.org/rfc/rfc8201#section-5.4
//= type=test
//= reason=Held scalar IPv6 reservations exceeding a lowered path_payload_limit() are rejected at submission validation with ReservationMtuTooSmall and repacketized within the lowered PMTU after reject_unsubmitted.
//# A packetization layer (e.g., TCP) must use the PMTU for the path(s) in use by a connection; it should not send segments that would result in packets larger than the PMTU, except to probe during PMTU Discovery (this probe packet must not be fragmented to the PMTU). A simple implementation could ask the IP layer for this value each time it created a new segment, but this could be inefficient. An implementation typically caches other values derived from the PMTU. It may be simpler to receive asynchronous notification when the PMTU changes, so that these variables may be also updated.

#[test]
fn held_scalar_and_probe_reservations_rejected_on_budget_shrink_and_disable() {
    use ntcp_path::{AdminChange, AdminPolicy, AdminTarget, ContextId, Dscp, InterfaceKey, IpPrefix, Limits, NextHop, PathRequest, PathService, Route, ScopedAddress};

    struct SinglePathProvider {
        factory: Option<crate::PreparedFactory>,
    }
    impl crate::PathProvider for SinglePathProvider {
        type Error = ();
        fn prepare(&mut self, _: crate::PathFactoryRequest) -> Result<crate::PreparedFactory, ()> {
            self.factory.take().ok_or(())
        }
        fn commit(&mut self, _: crate::PreparedPath, _: ConnectionId) {}
        fn cancel(&mut self, _: crate::PreparedPath) {}
    }

    for ipv4 in [true, false] {
        // 1. Held scalar non-probe reservation rejected by prepare_transmit_submission & accept_transmit_submitted
        //    after PMTU decrease, while reject_unsubmitted + re-poll emits within the new budget.
        let ((mut a, mut b, id, peer, _), (header, mss)) = (pair(ipv4), hdr_mss(ipv4));
        a.write(id, &vec![0x5a; mss]).unwrap();
        let (pkt, _bytes, tok) = reserve(&mut a, 10, id, false).unwrap();
        assert_eq!(pkt.len + usize::from(header), 1500);
        let smaller = if ipv4 { 1000 } else { 1280 };
        a.set_first_hop_mtu(11, id, smaller).unwrap();
        assert!(matches!(a.prepare_transmit_submission(12, tok), Err(EndpointError::ReservationMtuTooSmall)));
        assert_eq!(
            a.accept_transmit_submitted(12, tok, crate::PhysicalReceipt { ip_packet_len: 1500, dont_fragment: true }),
            Err(EndpointError::ReservationMtuTooSmall),
        );
        assert!(a.reject_unsubmitted(tok).unwrap());
        let mut now = 13;
        while let Some((p, bs, t)) = reserve(&mut a, now, id, false) {
            assert!(p.len + usize::from(header) <= smaller as usize);
            let prep = a.prepare_transmit_submission(now, t).unwrap().unwrap();
            prep.submitted(crate::PhysicalReceipt { ip_packet_len: (p.len + usize::from(header)) as u32, dont_fragment: true });
            b.input(now, p.ip, &bs).unwrap();
            feed(&mut b, &mut a, now);
            now += 1;
        }
        let mut got = vec![0; mss];
        assert_eq!(b.read(peer, &mut got).unwrap(), mss);

        // 2. Held reserved PLPMTUD probe passes prepare_transmit_submission while enabled and within bounds,
        //    and is rejected once discovery is disabled or path budget is lowered via apply_path_budget.
        for disable in [false, true] {
            let ctx = ContextId::new(880 + u64::from(ipv4) * 2 + u64::from(disable));
            let (local, remote) = if ipv4 { (addr4(1, 41000 + u16::from(disable)), addr4(2, 8080)) } else { (addr6(1, 41000 + u16::from(disable)), addr6(2, 8080)) };
            let mut s = PathService::new(ctx, Limits { links: 1, sources: 1, source_owners: 1, routes: 2, paths: 2, clients: 2 }, [7; 16]).unwrap();
            let link = s.register_link(InterfaceKey(1), 1500).unwrap();
            let src = s.register_source(ScopedAddress::new(local.ip(), None).unwrap(), link).unwrap();
            let route = s.add_route(Route {
                destination: IpPrefix::new(if ipv4 { "0.0.0.0" } else { "::" }.parse().unwrap(), 0).unwrap(),
                source: None, dscp: None, link, next_hop: NextHop::OnLink, metric: 0,
            }).unwrap();
            let (cl, snap) = s.acquire(PathRequest { source: src, destination: ScopedAddress::new(remote.ip(), None).unwrap(), dscp: Dscp::new(0).unwrap() }).unwrap();
            let cfg = EndpointConfig {
                max_connections: 4, max_listeners: 2,
                connection: ConnectionConfig {
                    pmtud: Some(crate::PmtudConfig { initial_search_low: Some(if ipv4 { 1024 } else { 1280 }), ..crate::PmtudConfig::new(1500) }),
                    initial_window: InitialWindow::Iw10, nagle: false, sack: true, timestamps: false, ..Default::default()
                },
                ..Default::default()
            };
            let mut a = make_endpoint(cfg.clone(), 11, 0);
            a.enable_managed_paths(ctx).unwrap();
            a.enable_output_reservations().unwrap();
            let mut b = make_endpoint(cfg.clone(), 12, 0);
            let l = b.listen(remote, 4).unwrap();
            let mut prov = SinglePathProvider {
                factory: Some(crate::PreparedFactory {
                    path: crate::PreparedPath { client: cl, snapshot: snap },
                    receive: crate::ReceiveIpCapability::new(ctx, !ipv4, 1500).unwrap(),
                }),
            };
            let opts = crate::ManagedOpenOptions {
                transport: crate::ActiveOpenOptions::from(&cfg.connection),
                dscp: 0,
                ipv4_options: crate::OutgoingIpv4Options::default(),
                registration: None,
                receive_authority: None,
            };
            let cid = a.connect_with_path_provider(0, local, remote, opts, &mut prov).unwrap();
            let mut bytes = [0; 2048];
            let (syn, tok) = a.poll_reserved_transmit_for(1, cid, &mut bytes, 16).unwrap();
            let syn = syn.packet.unwrap();
            assert!(a.accept_transmit(1, tok.unwrap()).unwrap());
            b.input(1, syn.ip, &bytes[..syn.len]).unwrap();
            let sa = b.poll_transmit(2, &mut bytes, 16).unwrap().packet.unwrap();
            a.input(2, sa.ip, &bytes[..sa.len]).unwrap();
            let (ack_p, tok) = a.poll_reserved_transmit_for(3, cid, &mut bytes, 16).unwrap();
            let ack_p = ack_p.packet.unwrap();
            assert!(a.accept_transmit(3, tok.unwrap()).unwrap());
            b.input(3, ack_p.ip, &bytes[..ack_p.len]).unwrap();
            let _ = b.accept(l).unwrap();
            // Establish RTT sample and reserve an upward PLPMTUD probe above search_low.
            a.write(cid, b"x").unwrap();
            let (p, bs, t) = reserve(&mut a, 10, cid, false).unwrap();
            assert!(a.accept_transmit(10, t).unwrap());
            b.input(11, p.ip, &bs).unwrap();
            feed(&mut b, &mut a, 12);
            a.write(cid, &[0x77; 20_000]).unwrap();
            let (probe_p, _probe_bs, probe_tok) = reserve(&mut a, 20, cid, false).unwrap();
            let probe_ip_len = probe_p.len as u32 + u32::from(header);
            assert!(a.transmit_discovery_intent(probe_tok).is_some() && probe_ip_len > if ipv4 { 1024 } else { 1280 });
            // While discovery is enabled and within link/admin bounds, prepare_transmit_submission succeeds!
            let prep = a.prepare_transmit_submission(21, probe_tok).unwrap().unwrap();
            drop(prep);
            // Apply admin disable OR admin cap below probe_ip_len -> held probe MUST be rejected!
            let policy = if disable {
                AdminPolicy { discovery_disabled: true, estimate: None }
            } else {
                AdminPolicy { discovery_disabled: false, estimate: Some(probe_ip_len - 10) }
            };
            let plan = s.prepare_admin(AdminChange { target: AdminTarget::Route(route), expected: 0, policy }, 22, 600_000_000).unwrap();
            s.commit_admin(plan).unwrap();
            a.apply_path_budget(cid, crate::PreparedPath { client: cl, snapshot: s.snapshot(cl).unwrap() }).unwrap();
            assert!(matches!(a.prepare_transmit_submission(23, probe_tok), Err(EndpointError::ReservationMtuTooSmall)));
            assert!(a.reject_unsubmitted(probe_tok).unwrap());
        }
    }
}

#[test]
fn stateless_tcp_budget_and_represents_budget_honor_managed_and_disabled_pmtud() {
    use ntcp_path::{ContextId, InterfaceKey, Limits, PathService};

    struct StubProvider { budget: crate::ReplyBudget }
    impl crate::PathProvider for StubProvider {
        type Error = ();
        fn prepare(&mut self, _: crate::PathFactoryRequest) -> Result<crate::PreparedFactory, ()> { Err(()) }
        fn commit(&mut self, _: crate::PreparedPath, _: ConnectionId) {}
        fn cancel(&mut self, _: crate::PreparedPath) {}
        fn reply_budget(&mut self, _: IpMetadata, _: core::net::IpAddr, _: Option<ntcp_path::LinkId>, _: u8) -> Option<crate::ReplyBudget> {
            Some(self.budget)
        }
    }

    let ip4 = IpMetadata { source: addr4(1, 9000).ip(), destination: addr4(2, 50000).ip() };
    let ip6 = IpMetadata { source: addr6(1, 9000).ip(), destination: addr6(2, 50000).ip() };
    let no_opts = crate::OutgoingIpv4Options::default();

    // 1. pmtud == None on IPv6 MUST clamp stateless_tcp_budget at 1280 - ip_header_len (never Ok(None)!).
    let ep_v6 = make_endpoint(EndpointConfig {
        max_connections: 2, max_listeners: 1,
        connection: ConnectionConfig { pmtud: None, ..Default::default() },
        ..Default::default()
    }, 21, 0);
    assert_eq!(ep_v6.stateless_tcp_budget(ip6, no_opts, Some(40), None).unwrap(), Some(1240));
    assert_eq!(ep_v6.stateless_tcp_budget(ip6, no_opts, Some(104), None).unwrap(), Some(1176));
    assert_eq!(ep_v6.stateless_tcp_budget(ip6, no_opts, Some(1272), None).unwrap(), Some(8));

    // 2. Managed PathProvider::reply_budget enforces lowered IPv4 budget (e.g. 80B) and disabled IPv6 SRH 1280B budget!
    assert_eq!(ep_v6.stateless_tcp_budget(ip4, no_opts, Some(20), Some(80)).unwrap(), Some(60));
    assert_eq!(ep_v6.stateless_tcp_budget(ip6, no_opts, Some(104), Some(1500)).unwrap(), Some(1176));

    // End-to-end stateless RST over input_backed_with_path_provider with a lowered IPv4 / disabled large-SRH IPv6 ReplyBudget.
    for (idx, (ipv4, budget, hdr, expect_reply)) in [
        (true, 80u32, 20u16, true),
        (true, 36u32, 20u16, false),
        (false, 1280u32, 1264u16, false),
        (false, 1280u32, 1240u16, true),
    ].into_iter().enumerate() {
        let ctx = ContextId::new(890 + idx as u64);
        let mut s = PathService::new(ctx, Limits { links: 1, sources: 1, source_owners: 1, routes: 1, paths: 1, clients: 1 }, [3; 16]).unwrap();
        let link = s.register_link(InterfaceKey(1), 1500).unwrap();
        let mut ep = make_endpoint(EndpointConfig {
            max_connections: 2, max_listeners: 1,
            connection: ConnectionConfig { pmtud: Some(crate::PmtudConfig::new(1500)), ..Default::default() },
            ..Default::default()
        }, 22 + idx as u8, 0);
        ep.enable_managed_paths(ctx).unwrap();
        let (src, dst) = if ipv4 { (addr4(2, 50000), addr4(1, 9000)) } else { (addr6(2, 50000), addr6(1, 9000)) };
        let mut syn = [0u8; 64];
        let ip_meta = IpMetadata { source: src.ip(), destination: dst.ip() };
        let n = wire::encode(ip_meta, wire::Header {
            source_port: src.port(), destination_port: dst.port(), sequence: 100,
            acknowledgment: 0, flags: wire::SYN, ae: false, window: 4096, urgent_pointer: 0,
        }, &[], &[], &mut syn).unwrap();
        let mut prov = StubProvider { budget: crate::ReplyBudget { ip_packet_budget: budget, ip_header_len: hdr, discovery_disabled: true } };
        let mut backing = None;
        ep.input_backed_with_path_provider(10, link, ip_meta, 0, None, &syn[..n], &mut backing, crate::RxPacketMetadata::default(), 0, &mut prov).unwrap();
        let mut out = [0u8; 2048];
        let tx = ep.poll_transmit(11, &mut out, 8).unwrap().packet;
        assert_eq!(tx.is_some(), expect_reply, "ipv4={ipv4} budget={budget} hdr={hdr}");
        if let Some(p) = tx {
            assert!(p.len + usize::from(hdr) <= budget as usize);
        }
    }
}

#[test]
fn ptb_marks_at_full_limit_never_exceed_limit() {
    let ((mut a, _b, id, _peer, tuple), (header, mss)) = (pair(true), hdr_mss(true));
    let data: Vec<u8> = (0..10 * mss).map(|i| (i % 251) as u8).collect();
    assert_eq!(a.write(id, &data), Ok(data.len()));
    let mut origs = Vec::new();
    let now = 10;
    for _ in 0..10 {
        let (p, bytes, tok) = reserve(&mut a, now, id, false).unwrap();
        assert!(a.accept_transmit(now, tok).unwrap());
        origs.push(seg_info(&p, &bytes));
    }
    // Runs 0, 2, 4 and 6 fit inline. The last of them comes at a full limit, so no room is taken for a fifth.
    for (idx, k) in [0usize, 2, 4].into_iter().enumerate() {
        assert!(a.pmtu_feedback(now + 1 + idx as u64, tuple, origs[k].0.0, 1500, header, 1400).unwrap());
    }
    let before = a.buffer_bytes();
    let limit = before + a.reserve_bytes();
    a.config.max_buffer_bytes = limit;
    assert_eq!(a.buffer_room(), 0);
    assert!(a.pmtu_feedback(now + 4, tuple, origs[6].0.0, 1500, header, 1400).unwrap());
    let _ = a.pmtu_feedback(now + 11, tuple, origs[8].0.0, 1500, header, 1400).unwrap();
    a.assert_charge_balanced(0, false);
    assert_eq!(
        a.buffer_bytes(),
        before,
        "the fifth run was charged at a full limit of {limit}"
    );
    // With room again the next report takes it for the full list, and the one after it marks the fifth run.
    a.config.max_buffer_bytes = usize::MAX;
    let _ = a.pmtu_feedback(now + 12, tuple, origs[8].0.0, 1500, header, 1400).unwrap();
    assert!(a.pmtu_feedback(now + 13, tuple, origs[8].0.0, 1500, header, 1400).unwrap());
    a.assert_charge_balanced(0, false);
    assert!(a.buffer_bytes() > before);
}

/// Reports of a smaller path MTU mark five runs, which is more than lie inline. The ACK of the data frees their list,
/// and what is charged for it has to go along, whether something stays in flight or not.
#[test]
fn the_marks_of_acknowledged_data_leave_no_charge() {
    for arrive in [9, 10] {
        let ((mut a, mut b, id, _, tuple), (header, mss)) = (pair(true), hdr_mss(true));
        let data: Vec<u8> = (0..10 * mss).map(|i| (i % 251) as u8).collect();
        assert_eq!(a.write(id, &data), Ok(data.len()));
        let sent: Vec<_> = (0..10).map(|_| {
            let (p, bytes, tok) = reserve(&mut a, 10, id, false).unwrap();
            assert!(a.accept_transmit(10, tok).unwrap());
            (p, bytes)
        }).collect();
        let before = a.buffer_bytes();
        for k in [0, 2, 4, 6, 8] {
            let (p, bytes) = &sent[k];
            assert!(a.pmtu_feedback(11 + k as u64, tuple, seg_info(p, bytes).0.0, 1500, header, 1400).unwrap());
            a.assert_charge_balanced(0, false);
        }
        // Room for eight runs of 8 octets.
        assert_eq!(a.buffer_bytes(), before + 64);
        for (p, bytes) in &sent[..arrive] {
            b.input(30, p.ip, bytes).unwrap();
            for (tx, ack) in drain_endpoint(&mut b, 30) { a.input(30, tx.ip, &ack).unwrap(); }
            a.assert_charge_balanced(0, false);
        }
        // The ACK of the ninth segment is a delayed one.
        while a.send_progress(id).unwrap().acknowledged != (arrive * mss) as u64 {
            let due = b.next_deadline().unwrap();
            b.on_timeout(due, 64).unwrap();
            for (tx, ack) in drain_endpoint(&mut b, due) { a.input(due, tx.ip, &ack).unwrap(); }
        }
        a.assert_charge_balanced(0, false);
    }
}

/// The list of marks counts towards the limit of a group before it grows. If the group has no room for that, marks are
/// missing, but no data, and nothing is charged that wasn't taken.
#[test]
fn the_marks_of_a_member_stay_below_the_limit_of_its_group() {
    let mut charges = Vec::new();
    for room in [0, 40, 64, 4_096] {
        let ((mut a, mut b, id, sid, tuple), (header, mss)) = (pair(true), hdr_mss(true));
        let data: Vec<u8> = (0..10 * mss).map(|i| (i % 251) as u8).collect();
        assert_eq!(a.write(id, &data), Ok(data.len()));
        let sent: Vec<_> = (0..10).map(|_| {
            let (p, bytes, tok) = reserve(&mut a, 10, id, false).unwrap();
            assert!(a.accept_transmit(10, tok).unwrap());
            (p, bytes)
        }).collect();
        let before = a.buffer_bytes();
        let high = before + a.reserve_bytes() + room;
        let group = crate::SharedBufferMemory::new(2, crate::BufferMemory { low: high - 1, pressure: high, high }, 0).unwrap();
        a.share_buffer_memory(&group, 0).unwrap();
        for k in [0, 2, 4, 6, 8] {
            let (p, bytes) = &sent[k];
            assert!(a.pmtu_feedback(11 + k as u64, tuple, seg_info(p, bytes).0.0, 1500, header, 1400).unwrap());
            a.assert_charge_balanced(0, false);
            assert!(group.buffer_bytes() <= high);
        }
        charges.push(a.buffer_bytes() - before);
        for (p, bytes) in &sent {
            b.input(30, p.ip, bytes).unwrap();
            for (tx, ack) in drain_endpoint(&mut b, 30) { a.input(30, tx.ip, &ack).unwrap(); }
        }
        a.assert_charge_balanced(0, false);
        assert_eq!(a.send_progress(id).unwrap().acknowledged, data.len() as u64);
        let mut got = vec![0; data.len()];
        assert!(b.read(sid, &mut got) == Ok(data.len()) && got == data);
        a.take_memory_returned();
        assert!(a.buffer_bytes() <= before && group.buffer_bytes() == a.buffer_bytes() + a.reserve_bytes(), "room {room}: {} of {before}", a.buffer_bytes());
    }
    assert_eq!(charges, [0, 0, 64, 64]);
}
