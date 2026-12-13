use super::common::{
    Held, STD_UDP, Side, abort_rel, add_fwd_route, admin_set_route, apol, connect_p,
    drive_timeouts, gso_cfg, icmp_in, learned_of, make_udp_side, mtu_of, open_udp, p_snap,
    pair_with, path_of, ptb_in, pump_with, read_all, reserve, router_icmp_q, router_ptb as ptb,
    seal_ipv4, send_ok, snap_of, std_recv_caps, submit_att, submit_ok, svc, unscoped, write_held,
};
use super::*;

fn udp_side(local: SocketAddr, id: u64, cfg: &EndpointConfig) -> Side { make_udp_side(local, id, cfg, STD_UDP) }
fn other_remote(v6: bool) -> IpAddr { (if v6 { "2001:db8::3" } else { "192.0.2.3" }).parse().unwrap() }
fn second_src(v6: bool) -> IpAddr { (if v6 { "2001:db8::11" } else { "192.0.2.11" }).parse().unwrap() }
fn link_remote(v6: bool) -> IpAddr { (if v6 { "2001:db8::4" } else { "192.0.2.4" }).parse().unwrap() }
fn oh(v6: bool) -> (u32, usize) { if v6 { (40, 48) } else { (20, 28) } }
fn dirty(s: &Side, id: ConnectionId) -> bool { s.0.paths().is_dirty(s.0.binding(id).unwrap().client).unwrap() }
fn limits(s: &mut Side, id: UdpFlowId) -> UdpPathLimits { s.0.udp_path_limits(&s.1, id, None).unwrap() }
fn flow(s: &mut Side, port: u16, remote: IpAddr, dscp: u8) -> UdpFlowId {
    open_udp(s, SocketAddr::new(addresses(remote.is_ipv6()).0.ip(), port), Some(SocketAddr::new(remote, 7)), dscp)
}
fn host_route(s: &mut Side, dst: IpAddr, v6: bool, fwd: u64) -> path::RouteId { add_fwd_route(s, dst, if v6 { 128 } else { 32 }, fwd) }
fn decreased((r, p): (TcpReport, Option<path::EstimateChange>)) -> bool {
    matches!(r, TcpReport::PacketTooBig(PmtuFeedback::Decreased { .. })) && p == Some(path::EstimateChange::Decreased)
}
fn isolating_side(local: SocketAddr, id: u64, cfg: &EndpointConfig) -> Side {
    let (v6, src2) = (local.is_ipv6(), second_src(local.is_ipv6()));
    let (p, l) = managed_limits(cfg, 2, 2, 2, 4, 1).unwrap();
    let (mut p, l) = managed_udp_limits(p, l, UdpLimits { flows: 4, ..STD_UDP }).unwrap();
    p.paths += 2;
    let mut host = Host::new(ContextId::new(id), p, l, cfg.connection.timebase, [1; 16]).unwrap();
    let (first, second) = (host.register_link(InterfaceKey(1), 1500, std_recv_caps(), Forwarding::Forwarder(ForwarderId(9))).unwrap(), host.register_link(InterfaceKey(2), 1500, std_recv_caps(), Forwarding::Forwarder(ForwarderId(10))).unwrap());
    for a in [local.ip(), src2] { host.register_source(unscoped(a), first.link()).unwrap(); }
    let any = (if v6 { "::" } else { "0.0.0.0" }).parse().unwrap();
    for (dst, len, lk, hop) in [(any, 0, first.link(), 9), (link_remote(v6), if v6 { 128 } else { 32 }, second.link(), 10)] {
        host.add_route(path::Route { destination: path::IpPrefix::new(dst, len).unwrap(), source: None, dscp: None, link: lk, next_hop: path::NextHop::Forwarder(ForwarderId(hop)), metric: 0 }).unwrap();
    }
    let mut ep = Endpoint::new(cfg.clone(), [id as u8; 32], 0, move |r| match r {
        ntcp::AddressValidation::Bind { local: a } | ntcp::AddressValidation::Open { local: a, .. }
        | ntcp::AddressValidation::Incoming { destination: a, .. } | ntcp::AddressValidation::Route { source: a, .. } => a == local.ip() || a == src2,
    }).unwrap();
    host.attach(&mut ep).unwrap(); ep.enable_output_reservations_with_capacity(1).unwrap();
    (host, ep, first)
}
fn two_tcp(v6: bool, id: u64, cfg: &EndpointConfig, mut a: Side, dscp: u8) -> (Side, Side, ConnectionId, ConnectionId, Vec<ConnectionId>, u64) {
    let mut b = managed(addresses(v6).1, id + 1, cfg.clone());
    let l = b.1.listen(addresses(v6).1, 4).unwrap();
    let (fa, fb, mut now) = (connect_p(&mut a, cfg, 0, 1000, dscp), connect_p(&mut a, cfg, 0, 1001, dscp), 0);
    pump(&mut a, &mut b, &mut now);
    let acc = vec![b.1.accept(l).unwrap(), b.1.accept(l).unwrap()]; (a, b, fa, fb, acc, now)
}
fn drive_loss(a: &mut Side, id: ConnectionId, now: &mut u64, below: u32) { drive_timeouts(a, now, 32, |s, _| mtu_of(s, id) < below); assert!(mtu_of(a, id) < below); }
fn drive_deferred(a: &mut Side, now: &mut u64) -> usize { let mut dec = 0; drive_timeouts(a, now, 16, |s, t| { dec += svc(s, t).decreased; dec > 0 }); dec }
fn probe_and_ack(a: &mut Side, b: &mut Side, id: ConnectionId, at: u64) -> u32 {
    a.1.write(id, &[7; 6000]).unwrap();
    let (att, p, ..) = reserve(a, id, at, Held::Scalar).unwrap();
    let len = a.1.transmit_discovery_intent(att).unwrap().ip_packet_len();
    submit_ok(a, at, att, &p, 0);
    input(&mut b.0, &mut b.1, b.2, at + 1, &p, 0);
    input(&mut a.0, &mut a.1, a.2, at + 3, &emit(&mut b.0, &mut b.1, at + 2).unwrap(), 0);
    len
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc1191#section-6.2
//= type=test
//= reason=PathService marks every client of a path dirty on each trusted decrease and on link MTU, route, source, link or plateau changes. Host::service_changes, run on every native service_egress and MTU-refresh pass and every tun_echo transmit pass, brings each dirty TCP binding (reserved owners included, budget only, no repair) and each Host UDP flow (a coalesced per-flow change slot carrying MMS_S and the payload limit) to the newest snapshot and acknowledges exactly that version; a failing client stays dirty without stopping the others, and stateless leases and every physical submission revalidate against the current version. Dual-family Host tests (two TCP flows plus a UDP flow, held scalar, zero-copy and partial software GSO reservations, a randomized multi-client model), native reservation-race tests and the isolated namespace shared-fanout case, in which a real router PTB quotes only TCP flow A, verify it.
//# The packetization layers must be notified about decreases in the PMTU. Any packetization layer instance (for example, a TCP connection) that is actively using the path must be notified if the PMTU estimate is decreased.
//= https://www.rfc-editor.org/rfc/rfc8201#section-5.2
//= type=test
//= reason=PathService marks every client of a path dirty on each trusted decrease and on link MTU, route, source, link or plateau changes. Host::service_changes, run on every native service_egress and MTU-refresh pass and every tun_echo transmit pass, brings each dirty TCP binding (reserved owners included, budget only, no repair) and each Host UDP flow (a coalesced per-flow change slot carrying MMS_S and the payload limit) to the newest snapshot and acknowledges exactly that version; a failing client stays dirty without stopping the others, and stateless leases and every physical submission revalidate against the current version. Dual-family Host tests (two TCP flows plus a UDP flow, held scalar, zero-copy and partial software GSO reservations, a randomized multi-client model), native reservation-race tests and the isolated namespace shared-fanout case, in which a real router PTB quotes only TCP flow A, verify it.
//# The packetization layers must be notified about decreases in the PMTU. Any packetization layer instance (for example, a TCP connection) that is actively using the path must be notified if the PMTU estimate is decreased.
//= https://www.rfc-editor.org/rfc/rfc8201#section-5.1
//= type=test
//= reason=PathService stores IPv6 estimates and Host ICMPv6 dispatch processes correlated Packet Too Big messages. TCP learns MMS_S changes through Host::service_changes budget application; a Host UDP flow reads MMS_S and its payload limit with Host::udp_path_limits and receives each shared change through Host::udp_path_change (coalesced to the newest version and not consumed by sends), without a failed send. Dual-family Host tests, tun_echo and the isolated namespace shared-fanout case verify it.
//# It is therefore suggested that the IP layer store PMTU information and that the ICMPv6 layer process received Packet Too Big messages. The packetization layers may respond to changes in the PMTU by changing the size of the messages they send. To support this layering, packetization layers require a way to learn of changes in the value of MMS_S, the "maximum send transport-message size" [RFC1122].
fn quoted_flow_decrease_reaches_every_subscriber_and_isolated_paths_stay_unchanged() {
    for v6 in [false, true] {
        let (cfg, (local, remote)) = (config(4), addresses(v6));
        let (mut a, mut b) = (isolating_side(local, 4100 + u64::from(v6), &cfg), managed(remote, 4200 + u64::from(v6), cfg.clone()));
        let l = b.1.listen(remote, 4).unwrap();
        let (fa, fb, iso_tcp) = (connect_p(&mut a, &cfg, 0, 1000, 0), connect_p(&mut a, &cfg, 0, 1001, 0), connect_p(&mut a, &cfg, 0, 1002, 8));
        let src_tcp = a.1.connect_with_path_provider(0, SocketAddr::new(second_src(v6), 1003), remote, options(&cfg, 0), &mut a.0).unwrap();
        let mut now = 0; pump(&mut a, &mut b, &mut now);
        let children: Vec<_> = (0..4).map(|_| b.1.accept(l).unwrap()).collect();
        let (shared, iso_cls, iso_host, iso_link) = (flow(&mut a, 5000, remote.ip(), 0), flow(&mut a, 5001, remote.ip(), 8), flow(&mut a, 5002, other_remote(v6), 0), flow(&mut a, 5003, link_remote(v6), 0));
        let (path, iso_paths) = (path_of(&a, fa), [path_of(&a, iso_tcp), limits(&mut a, iso_cls).path, limits(&mut a, iso_host).path, path_of(&a, src_tcp), limits(&mut a, iso_link).path]);
        let iso_snaps = iso_paths.map(|p| p_snap(&a, p));
        assert!((path_of(&a, fb), limits(&mut a, shared).path) == (path, path) && iso_paths.iter().all(|&p| p != path));
        let (before_b, mss_iso, bgt_src) = (a.1.transport_info(fb).unwrap(), a.1.transport_info(iso_tcp).unwrap().mss, a.1.managed_path(src_tcp).unwrap().ordinary_ip_budget);

        a.1.write(fa, &[1; 1400]).unwrap(); now += 10;
        let (quoted, mtu) = (send_ok(&mut a, now).unwrap(), if v6 { 1280 } else { 1100 });
        assert!(decreased(ptb_in(&mut a, now + 1, &quoted, mtu)) && dirty(&a, fb) && a.0.udp_path_change(shared).unwrap().is_none());
        let (rep, newest) = (svc(&mut a, now + 2), p_snap(&a, path));
        assert_eq!((rep.decreased + rep.raised, rep.applied, rep.failed, newest.learned_mtu()), (0, 3, 0, Some(mtu)));
        for id in [fa, fb] { assert!(!dirty(&a, id) && snap_of(&a, id) == newest && a.1.managed_path(id).unwrap().binding.snapshot == newest); }
        let (ch, ab) = (a.0.udp_path_change(shared).unwrap().unwrap(), a.1.transport_info(fb).unwrap());
        assert_eq!((ch.path, ch.version, ch.destination, ch.mms_s, ch.max_payload, a.0.udp_path_change(shared).unwrap()), (newest.path(), newest.version(), remote.ip(), mtu - oh(v6).0, mtu as usize - oh(v6).1, None));
        assert_eq!((ab.mss, ab.lost, ab.retransmitted, ab.unacked, snap_of(&a, iso_tcp), a.1.transport_info(iso_tcp).unwrap().mss, snap_of(&a, src_tcp), a.1.managed_path(src_tcp).unwrap().ordinary_ip_budget), (mtu - if v6 { 72 } else { 52 }, before_b.lost, before_b.retransmitted, before_b.unacked, iso_snaps[0], mss_iso, iso_snaps[3], bgt_src));
        for (id, old) in [(iso_cls, iso_snaps[1]), (iso_host, iso_snaps[2]), (iso_link, iso_snaps[4])] {
            let cur = p_snap(&a, old.path());
            assert_eq!((a.0.udp_path_change(id).unwrap(), cur.version(), cur.learned_mtu()), (None, old.version(), None));
        }
        a.1.write(fb, &[2; 1400]).unwrap();
        pump_with(&mut a, &mut b, &mut now, |f| { assert!(f.len() <= mtu as usize); true });
        assert_eq!(read_all(&mut b, children[1]).len(), 1400);

        // Source/link-isolated paths also survive deferred timeout decrease and post-hold probe raise.
        let units = cfg.connection.timebase.units_per_second;
        a.1.write(fa, &[3; 1400]).unwrap(); pump(&mut a, &mut b, &mut now);
        a.1.write(fa, &[4; 1400]).unwrap(); now += 10;
        let q2 = send_ok(&mut a, now).unwrap();
        if !v6 {
            now += 1; assert_eq!(ptb_in(&mut a, now, &q2, 1000), (TcpReport::PacketTooBig(PmtuFeedback::Deferred), None));
            assert_eq!((drive_deferred(&mut a, &mut now), learned_of(&a, path), snap_of(&a, src_tcp), a.0.udp_path_change(iso_link).unwrap()), (1, Some(1000), iso_snaps[3], None));
        }
        now = now.max(snap_of(&a, fb).retry_not_before()) + 601 * units;
        let plen = probe_and_ack(&mut a, &mut b, fb, now);
        assert_eq!((svc(&mut a, now + 4).raised, learned_of(&a, path), snap_of(&a, src_tcp), a.0.udp_path_change(iso_link).unwrap()), (1, Some(plen), iso_snaps[3], None));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc1191#section-6.2
//= type=test
//= reason=A correlated router PTB quoting a Host UDP datagram publishes the decrease to the shared path, and Host::service_changes then applies it to every TCP connection bound to that path (budget only, no repair) on the next native or tun_echo service pass, before any TCP output. Dual-family Host tests and the tun_echo and isolated namespace udp-quoted cases verify it. Sentence continuation is preserved in 1191-060.
//# Note: even if the Datagram Too Big message contains an Original Datagram Header that refers to a UDP packet, the TCP layer must be notified if any of its connections use the given
//= https://www.rfc-editor.org/rfc/rfc8201#section-5.2
//= type=test
//= reason=A correlated router PTB quoting a Host UDP datagram publishes the decrease to the shared path, and Host::service_changes then applies it to every TCP connection bound to that path (budget only, no repair) on the next native or tun_echo service pass, before any TCP output. Dual-family Host tests and the tun_echo and isolated namespace udp-quoted cases verify it.
//# Note: even if the Packet Too Big message contains an Original Packet Header that refers to a UDP packet, the TCP layer must be notified if any of its connections use the given path.
fn udp_quoted_decrease_notifies_every_tcp_connection_on_the_path() {
    for v6 in [false, true] {
        let (cfg, (local, remote), mtu) = (config(4), addresses(v6), if v6 { 1280 } else { 1000 });
        let (mut a, _b, f0, f1, _, now) = two_tcp(v6, 4150 + u64::from(v6), &cfg, udp_side(local, 4150 + u64::from(v6), &cfg), 0);
        let (u, path, before) = (flow(&mut a, 5000, remote.ip(), 0), path_of(&a, f0), [a.1.transport_info(f0).unwrap(), a.1.transport_info(f1).unwrap()]);
        let mut pkt = [0; 1600];
        let Ok(UdpSent::Submitted(n)) = a.0.udp_send(&a.1, now, u, None, &[3; 1400], &mut pkt, |_, _| BackendOutcome::Submitted) else { panic!() };
        let frag = if v6 {
            let mut f = pkt[..40].to_vec(); f[6] = 44;
            let fl = u16::from_be_bytes([f[4], f[5]]) + 8; f[4..6].copy_from_slice(&fl.to_be_bytes());
            f.extend_from_slice(&[17, 0, 0, 9, 0, 0, 0, 1]); f.extend_from_slice(&pkt[40..n]); f
        } else { let mut f = pkt[..n].to_vec(); f[6] |= 0x20; seal_ipv4(&mut f); f };
        let fq = router_icmp_q(&frag, if v6 { (2, 0) } else { (3, 4) }, mtu, if v6 { 56 } else { 28 });
        assert_eq!(icmp_in(&mut a, now + 1, &fq), IcmpDispatch::Completed(IcmpOutcome::Discarded(IcmpDiscard::Uncorrelated)));
        assert!(matches!(icmp_in(&mut a, now + 2, &ptb(&pkt[..n], mtu)), IcmpDispatch::Completed(IcmpOutcome::Advice { published: Some(path::EstimateChange::Decreased), .. })));
        assert!(dirty(&a, f0) && dirty(&a, f1) && (svc(&mut a, now + 3).applied, learned_of(&a, path)) == (3, Some(mtu)));
        let newest = p_snap(&a, path);
        for (id, old) in [(f0, before[0]), (f1, before[1])] {
            let i = a.1.transport_info(id).unwrap();
            assert_eq!((snap_of(&a, id), i.mss, i.lost, i.retransmitted), (newest, mtu - if v6 { 72 } else { 52 }, old.lost, old.retransmitted));
        }
        assert_eq!(a.0.udp_path_change(u).unwrap().unwrap().version, newest.version());
    }
}

#[test]
fn retired_routes_failed_clients_and_udp_change_coalescing() {
    for v6 in [false, true] {
        let (cfg, (local, remote)) = (config(4), addresses(v6));
        let units = cfg.connection.timebase.units_per_second;
        // Retired route never resurrected; failed client stays dirty; UDP change coalescing & repin.
        let (mut a, mut b, fa, fb, _, mut now) = two_tcp(v6, 5700 + u64::from(v6), &cfg, udp_side(local, 5700 + u64::from(v6), &cfg), 0);
        let (u, old) = (flow(&mut a, 5000, remote.ip(), 0), path_of(&a, fa));
        a.1.write(fa, &[3; 1400]).unwrap();
        let stale = send_ok(&mut a, now + 10).unwrap();
        host_route(&mut a, remote.ip(), v6, 9);
        assert_eq!(svc(&mut a, now + 11).failed, 0);
        let new = path_of(&a, fa);
        a.0.udp_path_change(u).unwrap();
        let retired = a.0.paths().path_snapshot(old);
        assert!(new != old && path_of(&a, fb) == new && limits(&mut a, u).path == new && (retired.is_err() || retired.unwrap().status() != path::PathStatus::Valid));
        let mtu = if v6 { 1350 } else { 1100 };
        assert_eq!((ptb_in(&mut a, now + 12, &stale, mtu).1, svc(&mut a, now + 13).failed, learned_of(&a, new), a.0.udp_path_change(u).unwrap().unwrap().path, a.0.paths().path_snapshot(old)), (Some(path::EstimateChange::Decreased), 0, Some(mtu), new, retired));
        now = now.max(snap_of(&a, fb).retry_not_before()) + 601 * units;
        let plen = probe_and_ack(&mut a, &mut b, fb, now);
        assert_eq!((svc(&mut a, now + 4).raised, learned_of(&a, new), a.0.paths().path_snapshot(old)), (1, Some(plen), retired));

        let (mut a, _b, fa, fb, _, now) = two_tcp(v6, 4300 + u64::from(v6), &cfg, udp_side(local, 4300 + u64::from(v6), &cfg), 0);
        let (shared, stranded) = (flow(&mut a, 5000, remote.ip(), 0), flow(&mut a, 5002, other_remote(v6), 0));
        let old_u = limits(&mut a, stranded);
        let s_tcp = a.1.connect_with_path_provider(now, SocketAddr::new(local.ip(), 1002), SocketAddr::new(other_remote(v6), remote.port()), options(&cfg, 0), &mut a.0).unwrap();
        let (old_t, bad) = (snap_of(&a, s_tcp), host_route(&mut a, other_remote(v6), v6, 7));
        a.0.trusted_decrease(now, path_of(&a, fa), if v6 { 1300 } else { 1200 }).unwrap();
        let rep = svc(&mut a, now);
        assert!((rep.applied, rep.failed, rep.first_error, dirty(&a, fa), dirty(&a, fb), dirty(&a, s_tcp), snap_of(&a, s_tcp)) == (3, 2, Some(Error::Unsupported), false, false, true, old_t) && a.0.udp_path_change(shared).unwrap().is_some() && a.0.udp_path_change(stranded).unwrap().is_none());
        a.0.remove_route(bad).unwrap();
        assert_eq!((svc(&mut a, now).applied, dirty(&a, s_tcp), svc(&mut a, now)), (2, false, ServiceReport::default()));
        let ch = a.0.udp_path_change(stranded).unwrap().unwrap();
        assert!(ch.version > old_u.version && ch.path == path_of(&a, s_tcp));

        let mut a = udp_side(local, 4500 + u64::from(v6), &cfg);
        let id = flow(&mut a, 5000, remote.ip(), 0);
        let (path, mut pkt, sizes) = (limits(&mut a, id).path, [0; 1600], if v6 { [1450, 1380, 1320, 1300] } else { [1350, 1200, 1050, 900] });
        for (n, m) in sizes.into_iter().enumerate() {
            a.0.trusted_decrease(n as u64, path, m).unwrap();
            if n % 2 == 0 { svc(&mut a, n as u64); } else { a.0.udp_send(&a.1, n as u64, id, None, &[n as u8; 64], &mut pkt, |_, _| BackendOutcome::Submitted).unwrap(); }
        }
        a.0.set_link_mtu(a.2.link(), 1400).unwrap(); svc(&mut a, 10);
        let ch = a.0.udp_path_change(id).unwrap().unwrap();
        let lim = limits(&mut a, id);
        assert_eq!((ch, a.0.udp_path_change(id).unwrap()), (lim, None));
        a.0.trusted_decrease(10, path, sizes[3] - 8).unwrap();
        a.0.udp_send(&a.1, 10, id, None, &[1; 64], &mut pkt, |_, _| BackendOutcome::Submitted).unwrap();
        let r = a.0.udp_path_change(id).unwrap().unwrap();
        assert!(r.version > ch.version && a.0.udp_send(&a.1, 11, id, None, &vec![0; r.max_payload + 1], &mut pkt, |_, _| unreachable!()) == Err(UdpSendError::TooBig { max_payload: r.max_payload }));
        a.0.udp_close(id).unwrap(); assert_eq!(a.0.udp_path_change(id), Err(Error::Obsolete));

        for (inv, send_y) in [(false, false), (false, true), (true, true)] {
            let mut a = udp_side(local, 4550 + u64::from(v6), &cfg);
            let (u, x, y, low) = (open_udp(&mut a, SocketAddr::new(local.ip(), 5000), None, 0), remote.ip(), other_remote(v6), if v6 { 1300 } else { 1000 });
            a.0.udp_send(&a.1, 1, u, Some(SocketAddr::new(x, 7)), &[5; 64], &mut pkt, |_, _| BackendOutcome::Submitted).unwrap();
            let pin = a.0.udp_path_limits(&a.1, u, Some(x)).unwrap();
            a.0.trusted_decrease(2, pin.path, low).unwrap();
            if inv { host_route(&mut a, x, v6, 9); }
            if send_y { a.0.udp_send(&a.1, 2, u, Some(SocketAddr::new(y, 7)), &vec![5; low as usize - oh(v6).1 + 1], &mut pkt, |_, _| BackendOutcome::Submitted).unwrap(); }
            let (yl, ch) = (a.0.udp_path_limits(&a.1, u, Some(y)).unwrap(), a.0.udp_path_change(u).unwrap());
            assert!(yl.path != pin.path && yl.destination == y && if inv { ch.is_none() } else { (ch.unwrap().destination, ch.unwrap().path) == (x, pin.path) });
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Pending { Applied, AckCancelled, Released, Rebound, Subsumed }

#[test]
//= https://www.rfc-editor.org/rfc/rfc1191#section-6.2
//= type=test
//= reason=PathService keeps per-host learned estimates keyed by the path, created on first use with the current route's first hop, and never changes forwarding routes. Host ICMP dispatch derives the estimate from a nonzero Next-Hop MTU or the RFC1191 section 5 plateau below the quoted length, corrected against the Host's shared path estimate, RFC 1191 section 5's current PMTU estimate, never the connection's estimate, requires a correlated quote (for a TCP connection, its four-tuple and an in-window quoted sequence, RFC 5927 section 4.1 as Linux checks it, about the connection's current path; otherwise committed submission evidence of a stateless reply or datagram) and lowers the per-host record only when lower. A correlated TCP report about the connection's current path at or above its proven delivery lowers the record at once (the larger of the Host and TCP estimates) and otherwise restarts its hold. One below proven delivery is deferred whatever the connection's loss-inferred estimate and changes nothing shared (no decrease, hold restart or notification) until the connection applies exactly that report at the quoted data's timeout; Host::service_changes then publishes the larger of the Host estimate and the report's own policy-derived size, so a loss-inferred value never leaks. Cumulative progress past the quoted data refutes it, and released owners, rebound paths and subsumed results publish nothing. Stale or evicted path incarnations are never resurrected or changed. Dual-family Host tests (including legacy IPv4 reports without a Next-Hop MTU, compared with and without prior black-hole loss inference: identical derived size, deferral and publication) and real router PTBs in the isolated namespace gate verify it.
//# When a Datagram Too Big message is received, the ICMP layer determines a new estimate for the Path MTU (either from a non-zero Next-Hop MTU value in the packet, or using the method described in section 5). If a per-host route for this path does not exist, then one is created (almost as if a per-host ICMP Redirect is being processed; the new route uses the same first-hop router as the current route). If the PMTU estimate associated with the per-host route is higher than the new estimate, then the value in the routing entry is changed.
fn applied_deferred_report_publishes_exactly_once_and_stale_results_never() {
    use Pending::*;
    for v6 in [false, true] {
        for case in [Applied, AckCancelled, Released, Rebound, Subsumed] {
            let (cfg, (local, remote)) = (config(4), addresses(v6));
            let (mut a, mut b, fa, fb, _, mut now) = two_tcp(v6, 4600 + u64::from(v6), &cfg, managed(local, 4600 + u64::from(v6), cfg.clone()), 0);
            a.1.write(fa, &[2; 1400]).unwrap(); pump(&mut a, &mut b, &mut now);
            a.1.write(fa, &[3; 1400]).unwrap(); now += 10;
            let (out, (mtu, lower), path) = (send_ok(&mut a, now).unwrap(), if v6 { (1300, 1280) } else { (1100, 1000) }, path_of(&a, fa));
            now += 1; assert_eq!((ptb_in(&mut a, now, &out, mtu), svc(&mut a, now).decreased, learned_of(&a, path)), ((TcpReport::PacketTooBig(PmtuFeedback::Deferred), None), 0, None));
            if case == AckCancelled { now += 1; input(&mut b.0, &mut b.1, b.2, now, &out, 0); pump(&mut b, &mut a, &mut now); }
            drive_timeouts(&mut a, &mut now, 16, |s, _| mtu_of(s, fa) <= mtu || case == AckCancelled);
            assert_eq!(mtu_of(&a, fa) <= mtu, case != AckCancelled);
            match case { Released => abort_rel(&mut a, fa, now), Rebound => { host_route(&mut a, remote.ip(), v6, 9); } Subsumed => { a.0.trusted_decrease(now, path, lower).unwrap(); } _ => {} }
            let rep = svc(&mut a, now + 1);
            assert_eq!((rep.decreased, rep.raised, rep.failed, svc(&mut a, now + 2).decreased, learned_of(&a, path)),
                (usize::from(case == Applied), 0, 0, 0, match case { Applied => Some(mtu), Subsumed => Some(lower), _ => None }));
            if case == Applied { assert!(a.1.managed_path(fb).unwrap().ordinary_ip_budget <= mtu); }
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Probe { Confirmed, NewerDecrease, FreshUnchangedReport, PossiblySubmitted, Early, BeyondFirstHop, RouteChanged }

#[test]
//= https://www.rfc-editor.org/rfc/rfc4821#section-5.2
//= type=test
//= reason=PathService is the IP-layer store of per-path state, keyed by context, source, destination/scope, routing DSCP, link, next hop and route generation. Host stores correlated ICMP PTB MTUs there (TCP reports at or above the connection's proven delivery at once; reports below it only when that exact report's quoted-data timeout applies it, never because of loss inference, with a derived size that is independent of the connection's estimate because a legacy IPv4 report without a Next-Hop MTU is corrected against the Host's shared path estimate, RFC 1191 section 5's current PMTU estimate, never the connection's estimate; UDP datagram and fragment, Echo adjunct probe and path-level reports) with a 600-second hold, and Host::service_changes publishes TCP's PLPMTUD-confirmed size through PathService::confirm_delivery only for a definitely submitted, unfragmented probe selected after the hold under an unchanged negative revision, raising other flows' ordinary ceiling without local delivery proof; the Host's ICMP Echo adjunct offers the forward delivery an exact Echo Reply certifies through the same confirm_delivery rules. Loss-inferred decreases and probe state stay connection-local. Dual-family Host tests with real probes across the 600-second deadline verify it.
//# The IP layer SHOULD be used to store the cached PMTU value and other shared state such as MTU values reported by ICMP PTB messages. Ideally, this shared state should be associated with a specific path traversed by packets exchanged between the source and destination nodes. However, in most cases a node will not have enough information to completely and accurately identify such a path. Rather, a node must associate a PMTU value with some local representation of a path. It is left to the implementation to select the local representation of a path.
fn delivered_probe_after_hold_raises_shared_ceiling_and_stale_proof_never() {
    use Probe::*;
    for v6 in [false, true] {
        for case in [Confirmed, NewerDecrease, FreshUnchangedReport, PossiblySubmitted, Early, BeyondFirstHop, RouteChanged] {
            let (cfg, (local, remote)) = (config(4), addresses(v6));
            let units = cfg.connection.timebase.units_per_second;
            let (mut a, mut b, fa, fb, _, mut now) = two_tcp(v6, 4800 + u64::from(v6), &cfg, managed(local, 4800 + u64::from(v6), cfg.clone()), 24);
            let (path, mtu) = (path_of(&a, fa), if v6 { 1350 } else { 1100 });
            a.0.trusted_decrease(now, path, mtu).unwrap();
            assert_eq!(svc(&mut a, now).applied, 2);
            let (hold, local_b) = (snap_of(&a, fa).retry_not_before(), a.1.path_mtu_info(fb).unwrap().unwrap());
            assert_eq!(hold - now, 600 * units);
            a.1.write(fa, &[7; 6000]).unwrap();
            let at = if case == Early { hold - 1 } else { hold };
            let (att, _, probe) = selected(&mut a.1, at).unwrap();
            let intent = a.1.transmit_discovery_intent(att);
            let sub = submit_att(&mut a, at, att, &probe, 0, if case == PossiblySubmitted { BackendOutcome::Unknown } else { BackendOutcome::Submitted }).unwrap();
            assert!(intent.is_some() == (case != Early) && if case == PossiblySubmitted { sub == Submission::PossiblySubmitted && a.1.accept_transmit(at, att).unwrap() } else { sub == Submission::Submitted });
            let before = p_snap(&a, path);
            match case {
                NewerDecrease => { a.0.trusted_decrease(hold + 1, path, if v6 { 1300 } else { 1050 }).unwrap(); }
                FreshUnchangedReport => { assert_eq!((ptb_in(&mut a, hold + 1, &probe, mtu), p_snap(&a, path).retry_not_before()), ((TcpReport::PacketTooBig(PmtuFeedback::Decreased { mtu }), Some(path::EstimateChange::Unchanged)), hold + 1 + 600 * units)); }
                BeyondFirstHop => a.0.set_link_mtu(before.key().link(), probe.len() as u32 - 10).unwrap(),
                RouteChanged => { host_route(&mut a, remote.ip(), v6, 9); }
                _ => {}
            }
            now = hold + 2;
            input(&mut b.0, &mut b.1, b.2, now, &probe, 0);
            input(&mut a.0, &mut a.1, a.2, now + 2, &emit(&mut b.0, &mut b.1, now + 1).unwrap(), 0);
            let (rep, sh, ord_b) = (svc(&mut a, now + 3), p_snap(&a, path), a.1.managed_path(fb).unwrap().ordinary_ip_budget);
            match case {
                Confirmed => { let len = intent.unwrap().ip_packet_len(); assert_eq!((rep.raised, sh.learned_mtu(), ord_b, a.1.path_mtu_info(fb).unwrap().unwrap().search_low), (1, Some(len), len, local_b.search_low)); }
                NewerDecrease => assert_eq!((rep.raised, sh.learned_mtu()), (0, Some(if v6 { 1300 } else { 1050 }))),
                RouteChanged => assert_eq!((rep.raised, sh.learned_mtu(), learned_of(&a, path_of(&a, fb))), (0, Some(mtu), None)),
                _ => assert!((rep.raised, sh.learned_mtu()) == (0, Some(mtu)) && ord_b <= mtu),
            }
            if matches!(case, FreshUnchangedReport | PossiblySubmitted) {
                a.1.write(fb, &[8; 6000]).unwrap();
                let (att, f, ..) = reserve(&mut a, fb, now + 3, Held::Scalar).unwrap();
                assert_eq!((a.1.transmit_discovery_intent(att).is_some(), f.len() > mtu as usize), (case == PossiblySubmitted, case == PossiblySubmitted));
            }
            assert_eq!(svc(&mut a, now + 4).raised, 0);
        }
    }
}

#[test]
fn loss_inference_unchanged_legacy_and_disabled_route_ptb_independence() {
    // Unchanged TCP report after loss inference lowers shared record & restarts hold.
    for (v6, dup) in [(false, true), (false, false), (true, true)] {
        let (cfg, (local, remote)) = (config(4), addresses(v6));
        let units = cfg.connection.timebase.units_per_second;
        let (mut a, _b, fa, fb, _, mut now) = two_tcp(v6, 5100 + u64::from(v6), &cfg, udp_side(local, 5100 + u64::from(v6), &cfg), 0);
        let (shared, path, mtu) = (flow(&mut a, 5000, remote.ip(), 0), path_of(&a, fa), if v6 { 1350 } else { 1100 });
        a.1.write(fa, &[3; 1400]).unwrap(); now += 10;
        let orig = send_ok(&mut a, now).unwrap();
        drive_loss(&mut a, fa, &mut now, mtu);
        let (local_a, first) = (mtu_of(&a, fa), now + 1); now = first;
        assert_eq!((ptb_in(&mut a, now, &orig, mtu), svc(&mut a, now + 1).applied, learned_of(&a, path), a.1.managed_path(fb).unwrap().ordinary_ip_budget, mtu_of(&a, fa), a.0.udp_path_change(shared).unwrap().unwrap().max_payload),
            ((TcpReport::PacketTooBig(PmtuFeedback::Unchanged), Some(path::EstimateChange::Decreased)), 3, Some(mtu), mtu, local_a, mtu as usize - oh(v6).1));
        if dup { now += 10; assert_eq!((ptb_in(&mut a, now, &orig, mtu), p_snap(&a, path).retry_not_before()), ((TcpReport::PacketTooBig(PmtuFeedback::Unchanged), Some(path::EstimateChange::Unchanged)), now + 600 * units)); }
        abort_rel(&mut a, fa, now);
        let after = first + 600 * units; svc(&mut a, after);
        a.1.write(fb, &[8; 6000]).unwrap();
        let (att, _, f) = selected(&mut a.1, after).unwrap();
        assert_eq!((a.1.transmit_discovery_intent(att).is_some(), f.len() > mtu as usize), (!dup, !dup));
    }

    // Below-proven-delivery reports (v4/v6/legacy) ignore loss inference; progress refutes.
    for (v6, nh, mtu) in [(false, 1100, 1100), (true, 1350, 1350), (false, 0, 1006)] {
        let mut pubd = [None, None];
        for (idx, inf) in [false, true].into_iter().enumerate() {
            for prog in [true, false] {
                let mut cfg = config(4);
                if nh == 0 { cfg.connection.pmtud.as_mut().unwrap().policy.ipv4_plateaus = ntcp::Ipv4Plateaus::RFC1191; }
                let (local, remote) = addresses(v6);
                let (mut a, mut b, fa, fb, _, mut now) = two_tcp(v6, 5300 + u64::from(v6), &cfg, udp_side(local, 5300 + u64::from(v6), &cfg), 0);
                let (shared, path) = (flow(&mut a, 5000, remote.ip(), 0), path_of(&a, fa));
                a.1.write(fa, &[2; 1400]).unwrap(); pump(&mut a, &mut b, &mut now);
                a.1.write(fa, &[3; 1400]).unwrap(); now += 10;
                let q = send_ok(&mut a, now).unwrap();
                if inf { drive_loss(&mut a, fa, &mut now, mtu); }
                let (local_a, before) = (mtu_of(&a, fa), p_snap(&a, path));
                now += 1; assert_eq!(ptb_in(&mut a, now, &q, nh), (TcpReport::PacketTooBig(PmtuFeedback::Deferred), None));
                if prog { now += 1; input(&mut b.0, &mut b.1, b.2, now, &q, 0); pump(&mut b, &mut a, &mut now); }
                let (dec, newest) = (drive_deferred(&mut a, &mut now), p_snap(&a, path));
                if prog { assert_eq!((dec, newest, a.0.udp_path_change(shared).unwrap()), (0, before, None)); continue; }
                let l = newest.learned_mtu().unwrap();
                assert!(dec == 1 && (!inf || l > local_a) && snap_of(&a, fb) == newest && a.0.udp_path_change(shared).unwrap().unwrap().max_payload == l as usize - oh(v6).1);
                pubd[idx] = Some(l);
            }
        }
        assert_eq!(pubd, [Some(mtu), Some(mtu)]);
    }

    // Legacy IPv4 (nh=0) derived size & shared outcome independent of loss inference.
    const SHARED: u32 = 1000;
    for (label, rfc1191, acked, written, stop) in [("imm", true, None, 1400usize, 1006u32), ("def", false, Some(1428), 1443, 1495), ("dfr", true, Some(1400), 958, 1010)] {
        for var in ["plain", "shared", "older"] {
            for infl in [false, true] {
                let mut outs = Vec::new();
                for inf in [false, true] {
                    let mut cfg = config(4);
                    if rfc1191 { cfg.connection.pmtud.as_mut().unwrap().policy.ipv4_plateaus = ntcp::Ipv4Plateaus::RFC1191; }
                    let (local, remote) = addresses(false);
                    let (mut a, mut b, fa, _, _, mut now) = two_tcp(false, 5500, &cfg, udp_side(local, 5500, &cfg), 0);
                    let old = path_of(&a, fa);
                    if let Some(len) = acked { a.1.write(fa, &vec![2; len]).unwrap(); pump(&mut a, &mut b, &mut now); }
                    a.1.write(fa, &vec![3; written]).unwrap(); now += 10;
                    let q = send_ok(&mut a, now).unwrap();
                    if inf { drive_loss(&mut a, fa, &mut now, stop); }
                    if var == "shared" {
                        let (u, mut pkt) = (flow(&mut a, 5000, remote.ip(), 0), [0; 1600]);
                        let Ok(UdpSent::Submitted(n)) = a.0.udp_send(&a.1, now, u, None, &[4; 1400], &mut pkt, |_, _| BackendOutcome::Submitted) else { panic!() };
                        icmp_in(&mut a, now, &ptb(&pkt[..n], SHARED)); svc(&mut a, now);
                    }
                    if var == "older" { a.0.rebind_dscp(&mut a.1, fa, 8).unwrap(); }
                    let (path, mut copy) = (path_of(&a, fa), q.clone());
                    if infl { let cl = u16::from_be_bytes([copy[2], copy[3]]) + 20; copy[2..4].copy_from_slice(&cl.to_be_bytes()); seal_ipv4(&mut copy); }
                    now += 1; let (TcpReport::PacketTooBig(cls), pub_) = ptb_in(&mut a, now, &copy, 0) else { panic!() };
                    now += 1; svc(&mut a, now);
                    let (imm, dec, ev) = (learned_of(&a, path), drive_deferred(&mut a, &mut now), learned_of(&a, path));
                    if var == "older" && let Ok(s) = a.0.paths().path_snapshot(old) { assert_eq!(s.learned_mtu(), None); }
                    let (exp_d, exp_m) = match (var, label, infl) { ("shared", "imm", _) | (_, "imm", false) => (false, 1006), (_, "imm", true) => (false, 1460), ("shared", "def", false) => (true, 1460), (_, "def", _) => (false, 1492), ("older", _, _) => (false, 1006), ("shared", _, false) => (true, 576), _ => (true, 1006) };
                    let d = cls == PmtuFeedback::Deferred;
                    if var == "shared" { assert_eq!((d, imm, ev, dec), (exp_d, Some(SHARED), Some(exp_m.min(SHARED)), usize::from(d && exp_m < SHARED))); }
                    else { assert_eq!((d, ev, imm.is_some(), pub_, dec), (exp_d, Some(exp_m), !d, (!d).then_some(path::EstimateChange::Decreased), usize::from(d))); }
                    outs.push((d, pub_, imm, dec, ev));
                }
                assert_eq!(outs[0], outs[1]);
            }
        }
    }

    // PTB after admin disable learns the same network value as when enabled.
    for (v6, table, written, qlen, learned, est) in [(false, ntcp::Ipv4Plateaus::RFC1191, 958, 1010, 1006, None), (false, ntcp::Ipv4Plateaus::CONTEMPORARY, 1428, 1480, 1460, None), (true, ntcp::Ipv4Plateaus::CONTEMPORARY, 1428, 1500, 1400, None), (true, ntcp::Ipv4Plateaus::CONTEMPORARY, 1428, 1500, 1400, Some(1450))] {
        let (limit, mut outs) = (if v6 { 1280 } else { 576 }, Vec::new());
        for dis in [false, true] {
            let mut cfg = config(4); cfg.connection.pmtud.as_mut().unwrap().policy.ipv4_plateaus = table;
            let (local, remote) = addresses(v6);
            let (mut a, _b, tcp, _, mut now) = pair_with(managed_identified(local, 7700, cfg.clone()), managed(remote, 7800, cfg.clone()), &cfg, 0, local, remote);
            a.1.write(tcp, &vec![3; written]).unwrap();
            let q = send_ok(&mut a, now + 10).unwrap();
            let (route, path) = (snap_of(&a, tcp).key().route(), path_of(&a, tcp)); now += 20;
            if dis || est.is_some() { admin_set_route(&mut a, now, route, apol(dis, est)); }
            let (rep, pub_) = ptb_in(&mut a, now + 10, &q, if v6 { learned } else { 0 });
            svc(&mut a, now + 10);
            let (sh, info) = (p_snap(&a, path), a.1.path_mtu_info(tcp).unwrap().unwrap());
            assert_eq!((q.len(), rep, sh.learned_mtu(), sh.ip_packet_budget()), (qlen, TcpReport::PacketTooBig(PmtuFeedback::Decreased { mtu: learned }), Some(learned), Ok(if dis { limit } else { learned })));
            if dis { admin_set_route(&mut a, now + 20, route, apol(false, est)); assert_eq!((p_snap(&a, path).ip_packet_budget(), mtu_of(&a, tcp)), (Ok(learned), info.current_mtu)); }
            outs.push((rep, pub_, sh.learned_mtu(), sh.retry_not_before(), info.current_mtu, info.search_low));
        }
        assert_eq!(outs[0], outs[1]);
    }
}

#[test]
fn successive_decreases_during_held_reservation_then_increase_keep_prefix_and_charges() {
    use Held::*;
    let ch = |s: &Side, id| { let i = s.1.transport_info(id).unwrap(); (s.1.send_progress(id).unwrap(), i.unacked, i.lost, i.retransmitted, i.ssthresh, i.rto_backoff, i.recovery) };
    for v6 in [false, true] {
        for mode in [Scalar, ZeroCopy, PartialGso] {
            let (cfg, (local, _)) = (gso_cfg(4), addresses(v6));
            let (mut a, mut b, fa, fb, children, mut now) = two_tcp(v6, 5000 + u64::from(v6), &cfg, managed_configured(local, 5000 + u64::from(v6), cfg.clone(), mode == PartialGso, None), 0);
            let payload: Vec<u8> = (0..6000).map(|i| (i % 251) as u8).collect();
            write_held(&mut a, fa, &payload, mode); now += 10;
            if mode == PartialGso {
                let (att, f, _, wire) = reserve(&mut a, fa, now, mode).unwrap();
                assert!(a.1.transmit_segmentation(att).is_some()); submit_ok(&mut a, now, att, &f, 0);
                assert!(a.1.is_output_reserved(fa)); input(&mut b.0, &mut b.1, b.2, now + 1, &wire, 0);
            }
            let (held, frame, ext, _) = reserve(&mut a, fa, now + 2, mode).unwrap();
            let ctx = a.0.egress_context(&mut a.1, held).unwrap();
            let (mut tkt, before, path, link) = (a.0.submission_ticket(&mut a.1, ctx).unwrap(), (ch(&a, fa), ch(&a, fb)), path_of(&a, fa), snap_of(&a, fa).key().link());
            let ((m1, m2, l3), mut calls, mut t) = (if v6 { (1420, 1350, 1280) } else { (1300, 1100, 1000) }, 0, now + 3);
            for (step, bgt) in [(0, m1), (1, m2), (2, l3)] {
                if step == 2 { a.0.set_link_mtu(link, l3).unwrap(); } else { a.0.trusted_decrease(t, path, bgt).unwrap(); }
                assert!((svc(&mut a, t).applied, a.1.is_output_reserved(fa), a.1.managed_path(fa).unwrap().ordinary_ip_budget, a.1.managed_path(fb).unwrap().ordinary_ip_budget) == (2, true, bgt, bgt));
                let ref_ = a.0.submit(&mut a.1, t, tkt, ctx, &frame, ext, |_| { calls += 1; BackendOutcome::Submitted }).unwrap_err();
                assert_eq!((ref_.error, ch(&a, fa), ch(&a, fb)), (Error::Obsolete, before.0, before.1));
                tkt = ref_.ticket; t += 1;
            }
            assert!(calls == 0 && a.1.reject_unsubmitted(held).unwrap());
            a.0.cancel_submission(tkt); a.0.set_link_mtu(link, 1500).unwrap();
            assert_eq!(svc(&mut a, t).applied, 2);
            loop {
                t += 10; let Some((att, f, e, wire)) = reserve(&mut a, fa, t, mode) else { break };
                submit_ok(&mut a, t, att, &f, e); assert!(wire.len() <= m2 as usize);
                input(&mut b.0, &mut b.1, b.2, t + 1, &wire, 0);
                while !a.1.is_output_reserved(fa) && let Some(ack) = emit(&mut b.0, &mut b.1, t + 2) { input(&mut a.0, &mut a.1, a.2, t + 3, &ack, 0); }
            }
            now = t + 4; pump(&mut a, &mut b, &mut now);
            let af = a.1.transport_info(fa).unwrap();
            assert_eq!((read_all(&mut b, children[0]), a.1.acknowledged(fa).unwrap(), ch(&a, fb), af.lost, af.retransmitted, af.recovery), (payload, 6000, before.1, 0, 0, false));
        }
    }
}
