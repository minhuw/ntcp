use super::common::{
    STD_UDP, Side, admin_set_route_policy, make_udp_side, router_ptb as ptb, seal_ipv4,
    send_one as send, std_recv_caps, tcp_report, unscoped,
};
use super::*;

fn udp_side(local: SocketAddr, id: u64, cfg: &EndpointConfig) -> Side {
    make_udp_side(local, id, cfg, STD_UDP)
}
fn other_remote(v6: bool) -> IpAddr { (if v6 { "2001:db8::3" } else { "192.0.2.3" }).parse().unwrap() }
fn second_source(v6: bool) -> IpAddr { (if v6 { "2001:db8::11" } else { "192.0.2.11" }).parse().unwrap() }
fn link_remote(v6: bool) -> IpAddr { (if v6 { "2001:db8::4" } else { "192.0.2.4" }).parse().unwrap() }
fn overhead(v6: bool) -> (u32, usize) { if v6 { (40, 48) } else { (20, 28) } }
fn service(s: &mut Side, now: u64) -> ServiceReport { s.0.service_changes(&mut s.1, now).unwrap() }
fn dirty(s: &Side, id: ConnectionId) -> bool { s.0.paths().is_dirty(s.0.binding(id).unwrap().client).unwrap() }
fn limits(s: &mut Side, id: UdpFlowId) -> UdpPathLimits { s.0.udp_path_limits(&s.1, id, None).unwrap() }
fn local_v6(s: &Side) -> bool { s.0.paths().sources().next().is_some_and(|(_, a)| a.address().is_ipv6()) }

fn flow(s: &mut Side, port: u16, remote: IpAddr, dscp: u8) -> UdpFlowId {
    let local = SocketAddr::new(addresses(remote.is_ipv6()).0.ip(), port);
    s.0.udp_open(&s.1, local, Some(SocketAddr::new(remote, 7)), UdpOptions { dscp, hop_limit: 64 }).unwrap()
}

fn connect(s: &mut Side, cfg: &EndpointConfig, port: u16, dscp: u8) -> ConnectionId {
    let (local, remote) = addresses(local_v6(s));
    s.1.connect_with_path_provider(0, SocketAddr::new(local.ip(), port), remote, options(cfg, dscp), &mut s.0).unwrap()
}

fn connect_from(s: &mut Side, cfg: &EndpointConfig, src: IpAddr, port: u16) -> ConnectionId {
    s.1.connect_with_path_provider(0, SocketAddr::new(src, port), addresses(src.is_ipv6()).1, options(cfg, 0), &mut s.0).unwrap()
}

fn isolating_side(local: SocketAddr, id: u64, cfg: &EndpointConfig) -> Side {
    let (v6, source) = (local.is_ipv6(), second_source(local.is_ipv6()));
    let (paths, lim) = managed_limits(cfg, 2, 2, 2, 4, 1).unwrap();
    let (mut paths, lim) = managed_udp_limits(paths, lim, UdpLimits { flows: 4, ..STD_UDP }).unwrap();
    paths.paths += 2;
    let mut host = Host::new(ContextId::new(id), paths, lim, cfg.connection.timebase, [1; 16]).unwrap();
    let caps = std_recv_caps();
    let first = host.register_link(InterfaceKey(1), 1500, caps, Forwarding::Forwarder(ForwarderId(9))).unwrap();
    let second = host.register_link(InterfaceKey(2), 1500, caps, Forwarding::Forwarder(ForwarderId(10))).unwrap();
    for addr in [local.ip(), source] { host.register_source(unscoped(addr), first.link()).unwrap(); }
    let any = (if v6 { "::" } else { "0.0.0.0" }).parse().unwrap();
    for (dst, len, link, hop) in [(any, 0, first.link(), 9), (link_remote(v6), if v6 { 128 } else { 32 }, second.link(), 10)] {
        host.add_route(path::Route { destination: path::IpPrefix::new(dst, len).unwrap(), source: None, dscp: None, link, next_hop: path::NextHop::Forwarder(ForwarderId(hop)), metric: 0 }).unwrap();
    }
    let owned = move |a| a == local.ip() || a == source;
    let mut ep = Endpoint::new(cfg.clone(), [id as u8; 32], 0, move |req| match req {
        ntcp::AddressValidation::Bind { local: a } | ntcp::AddressValidation::Open { local: a, .. }
        | ntcp::AddressValidation::Incoming { destination: a, .. } | ntcp::AddressValidation::Route { source: a, .. } => owned(a),
    }).unwrap();
    host.attach(&mut ep).unwrap();
    ep.enable_output_reservations_with_capacity(1).unwrap();
    (host, ep, first)
}

fn decreased(d: IcmpDispatch) -> bool {
    matches!(d, IcmpDispatch::Completed(IcmpOutcome::Tcp {
        report: TcpReport::PacketTooBig(PmtuFeedback::Decreased { .. }),
        published: Some(path::EstimateChange::Decreased), ..
    }))
}

fn add_host_route(s: &mut Side, dst: IpAddr, v6: bool, fwd: u64) -> path::RouteId {
    s.0.add_route(path::Route {
        destination: path::IpPrefix::new(dst, if v6 { 128 } else { 32 }).unwrap(),
        source: None, dscp: None, link: s.2.link(), next_hop: path::NextHop::Forwarder(ForwarderId(fwd)), metric: 0,
    }).unwrap()
}

fn set_route_policy(a: &mut Side, route: path::RouteId, policy: path::AdminPolicy, now: u64) {
    let cap = a.0.administration();
    let expected = a.0.admin_routes(&cap).unwrap().find(|r| r.route == route).unwrap().generation;
    admin_set_route_policy(a, now, route, expected, policy);
    assert_eq!(service(a, now).failed, 0);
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
        let listener = b.1.listen(remote, 4).unwrap();
        let (fa, fb, iso_tcp, src_tcp) = (connect(&mut a, &cfg, 1000, 0), connect(&mut a, &cfg, 1001, 0), connect(&mut a, &cfg, 1002, 8), connect_from(&mut a, &cfg, second_source(v6), 1003));
        let mut now = 0;
        pump(&mut a, &mut b, &mut now);
        let children: Vec<_> = (0..4).map(|_| b.1.accept(listener).unwrap()).collect();
        let (shared, iso_cls, iso_host, iso_link) = (flow(&mut a, 5000, remote.ip(), 0), flow(&mut a, 5001, remote.ip(), 8), flow(&mut a, 5002, other_remote(v6), 0), flow(&mut a, 5003, link_remote(v6), 0));
        let path = a.0.binding(fa).unwrap().snapshot.path();
        assert_eq!((a.0.binding(fb).unwrap().snapshot.path(), limits(&mut a, shared).path), (path, path));
        let (p_cls, p_host, p_link) = (limits(&mut a, iso_cls).path, limits(&mut a, iso_host).path, limits(&mut a, iso_link).path);
        let isolated = [
            a.0.binding(iso_tcp).unwrap().snapshot,
            a.0.paths().path_snapshot(p_cls).unwrap(),
            a.0.paths().path_snapshot(p_host).unwrap(),
            a.0.binding(src_tcp).unwrap().snapshot,
            a.0.paths().path_snapshot(p_link).unwrap(),
        ];
        assert!(isolated.iter().all(|s| s.path() != path));
        let (before_b, mss_iso, budget_src) = (a.1.transport_info(fb).unwrap(), a.1.transport_info(iso_tcp).unwrap().mss, a.1.managed_path(src_tcp).unwrap().ordinary_ip_budget);

        a.1.write(fa, &[1; 1400]).unwrap();
        now += 10;
        let (quoted, _) = send(&mut a, now, BackendOutcome::Submitted).unwrap();
        let mtu = if v6 { 1280 } else { 1100 };
        assert!(decreased(a.0.input_icmp(&mut a.1, a.2, now + 1, &ptb(&quoted, mtu), None).unwrap()));
        assert!(dirty(&a, fb) && a.0.udp_path_change(shared).unwrap().is_none());
        let rep = service(&mut a, now + 2);
        assert_eq!((rep.decreased + rep.raised, rep.applied, rep.failed, rep.first_error), (0, 3, 0, None));
        let newest = a.0.paths().path_snapshot(path).unwrap();
        assert_eq!(newest.learned_mtu(), Some(mtu));
        for id in [fa, fb] {
            assert!(!dirty(&a, id) && a.0.binding(id).unwrap().snapshot == newest && a.1.managed_path(id).unwrap().binding.snapshot == newest);
        }
        let (min_ip, udp_oh) = overhead(v6);
        let ch = a.0.udp_path_change(shared).unwrap().unwrap();
        assert_eq!((ch.path, ch.version, ch.destination, ch.mms_s, ch.max_payload), (newest.path(), newest.version(), remote.ip(), mtu - min_ip, mtu as usize - udp_oh));
        assert!(a.0.udp_path_change(shared).unwrap().is_none());
        let after_b = a.1.transport_info(fb).unwrap();
        assert_eq!((after_b.mss, after_b.lost, after_b.retransmitted, after_b.unacked), (mtu - if v6 { 72 } else { 52 }, before_b.lost, before_b.retransmitted, before_b.unacked));
        assert_eq!((a.0.binding(iso_tcp).unwrap().snapshot, a.1.transport_info(iso_tcp).unwrap().mss, a.0.binding(src_tcp).unwrap().snapshot, a.1.managed_path(src_tcp).unwrap().ordinary_ip_budget), (isolated[0], mss_iso, isolated[3], budget_src));
        for (id, old) in [(iso_cls, isolated[1]), (iso_host, isolated[2]), (iso_link, isolated[4])] {
            let cur = a.0.paths().path_snapshot(old.path()).unwrap();
            assert_eq!((a.0.udp_path_change(id).unwrap(), cur.version(), cur.learned_mtu()), (None, old.version(), None));
        }
        a.1.write(fb, &[2; 1400]).unwrap();
        now += 10;
        for _ in 0..64 {
            now += 10;
            let Some(frame) = emit(&mut a.0, &mut a.1, now) else { break };
            assert!(frame.len() <= mtu as usize);
            input(&mut b.0, &mut b.1, b.2, now + 1, &frame, 0);
            pump(&mut b, &mut a, &mut now);
        }
        pump(&mut a, &mut b, &mut now);
        assert_eq!(b.1.read(children[1], &mut [0; 2000]).unwrap(), 1400);
    }
}

#[test]
fn source_and_link_isolated_paths_survive_every_shared_publication() {
    for v6 in [false, true] {
        let (cfg, (local, remote)) = (config(4), addresses(v6));
        let units = cfg.connection.timebase.units_per_second;
        let (mut a, mut b) = (isolating_side(local, 5500 + u64::from(v6), &cfg), managed(remote, 5600 + u64::from(v6), cfg.clone()));
        let listener = b.1.listen(remote, 4).unwrap();
        let (fa, fb, src_tcp) = (connect(&mut a, &cfg, 1000, 0), connect(&mut a, &cfg, 1001, 0), connect_from(&mut a, &cfg, second_source(v6), 1002));
        let mut now = 0;
        pump(&mut a, &mut b, &mut now);
        for _ in 0..3 { b.1.accept(listener).unwrap(); }
        let link_udp = flow(&mut a, 5001, link_remote(v6), 0);
        let (path, src_path, link_path) = (a.0.binding(fa).unwrap().snapshot.path(), a.0.binding(src_tcp).unwrap().snapshot.path(), limits(&mut a, link_udp).path);
        let observe = |a: &mut Side| (a.0.paths().path_snapshot(src_path).unwrap(), a.0.binding(src_tcp).unwrap().snapshot, a.1.managed_path(src_tcp).unwrap().ordinary_ip_budget, a.0.paths().path_snapshot(link_path).unwrap(), a.0.udp_path_change(link_udp).unwrap());
        let initial = observe(&mut a);

        // (1) Immediate decrease.
        let (first, second) = if v6 { (1400, 1300) } else { (1200, 1000) };
        a.1.write(fa, &[1; 1400]).unwrap();
        now += 10;
        let (quoted, _) = send(&mut a, now, BackendOutcome::Submitted).unwrap();
        assert!(decreased(a.0.input_icmp(&mut a.1, a.2, now + 1, &ptb(&quoted, first), None).unwrap()));
        assert_eq!((service(&mut a, now + 2).failed, a.0.paths().path_snapshot(path).unwrap().learned_mtu(), observe(&mut a)), (0, Some(first), initial.clone()));
        input(&mut b.0, &mut b.1, b.2, now + 3, &quoted, 0);
        pump(&mut b, &mut a, &mut now);

        // (2) Timeout-applied deferred report.
        a.1.write(fa, &[2; 1400]).unwrap();
        now += 10;
        let (quoted, _) = send(&mut a, now, BackendOutcome::Submitted).unwrap();
        assert_eq!(tcp_report(a.0.input_icmp(&mut a.1, a.2, now + 1, &ptb(&quoted, second), None).unwrap()), (TcpReport::PacketTooBig(PmtuFeedback::Deferred), None));
        let mut pending = 0;
        for _ in 0..16 {
            now = now.max(a.1.next_deadline().unwrap());
            a.1.on_timeout(now, 32).unwrap();
            while send(&mut a, now, BackendOutcome::Submitted).is_some() {}
            pending += service(&mut a, now + 1).decreased;
            assert_eq!(observe(&mut a), initial);
            if pending > 0 { break; }
        }
        assert_eq!((pending, a.0.paths().path_snapshot(path).unwrap().learned_mtu()), (1, Some(second)));
        for _ in 0..16 {
            if a.1.transport_info(fa).unwrap().unacked == 0 { break; }
            now = now.max(a.1.next_deadline().unwrap());
            a.1.on_timeout(now, 32).unwrap();
            pump(&mut a, &mut b, &mut now);
        }
        assert_eq!((a.1.transport_info(fa).unwrap().unacked, observe(&mut a)), (0, initial.clone()));

        // (3) Confirmed probe raise after hold.
        now = now.max(a.0.binding(fb).unwrap().snapshot.retry_not_before()) + 601 * units;
        a.1.write(fb, &[7; 6000]).unwrap();
        let (attempt, _, probe) = selected(&mut a.1, now).unwrap();
        let intent = a.1.transmit_discovery_intent(attempt).unwrap();
        let ctx = a.0.egress_context(&mut a.1, attempt).unwrap();
        let ticket = a.0.submission_ticket(&mut a.1, ctx).unwrap();
        assert!(a.0.submit(&mut a.1, now, ticket, ctx, &probe, 0, |_| BackendOutcome::Submitted).unwrap() == Submission::Submitted);
        input(&mut b.0, &mut b.1, b.2, now + 1, &probe, 0);
        let ack = emit(&mut b.0, &mut b.1, now + 2).unwrap();
        input(&mut a.0, &mut a.1, a.2, now + 3, &ack, 0);
        let rep = service(&mut a, now + 4);
        assert_eq!((rep.raised, rep.failed, a.0.paths().path_snapshot(path).unwrap().learned_mtu(), observe(&mut a)), (1, 0, Some(intent.ip_packet_len()), initial));
    }
}

#[test]
fn retired_route_generation_is_never_changed_or_resurrected() {
    for v6 in [false, true] {
        let (cfg, (local, remote)) = (config(4), addresses(v6));
        let units = cfg.connection.timebase.units_per_second;
        let (mut a, mut b) = (udp_side(local, 5700 + u64::from(v6), &cfg), managed(remote, 5800 + u64::from(v6), cfg.clone()));
        let listener = b.1.listen(remote, 4).unwrap();
        let (fa, fb) = (connect(&mut a, &cfg, 1000, 0), connect(&mut a, &cfg, 1001, 0));
        let mut now = 0;
        pump(&mut a, &mut b, &mut now);
        for _ in 0..2 { b.1.accept(listener).unwrap(); }
        let u = flow(&mut a, 5000, remote.ip(), 0);
        let old = a.0.binding(fa).unwrap().snapshot.path();
        a.1.write(fa, &[3; 1400]).unwrap();
        now += 10;
        let (stale, _) = send(&mut a, now, BackendOutcome::Submitted).unwrap();
        add_host_route(&mut a, remote.ip(), v6, 9);
        assert_eq!(service(&mut a, now + 1).failed, 0);
        let new = a.0.binding(fa).unwrap().snapshot.path();
        assert!(new != old && a.0.binding(fb).unwrap().snapshot.path() == new && limits(&mut a, u).path == new);
        a.0.udp_path_change(u).unwrap();
        let retired = a.0.paths().path_snapshot(old);
        assert!(retired.is_err() || retired.unwrap().status() != path::PathStatus::Valid);

        let mtu = if v6 { 1350 } else { 1100 };
        let (rep, pub_) = tcp_report(a.0.input_icmp(&mut a.1, a.2, now + 2, &ptb(&stale, mtu), None).unwrap());
        assert!(matches!(rep, TcpReport::PacketTooBig(r) if r != PmtuFeedback::Rejected) && pub_ == Some(path::EstimateChange::Decreased));
        assert_eq!((service(&mut a, now + 3).failed, a.0.paths().path_snapshot(new).unwrap().learned_mtu(), a.0.udp_path_change(u).unwrap().unwrap().path, a.0.paths().path_snapshot(old)), (0, Some(mtu), new, retired));
        input(&mut b.0, &mut b.1, b.2, now + 7, &stale, 0);
        pump(&mut b, &mut a, &mut now);
        for _ in 0..16 {
            if a.1.transport_info(fa).unwrap().unacked == 0 { break; }
            now = now.max(a.1.next_deadline().unwrap());
            a.1.on_timeout(now, 32).unwrap();
            pump(&mut a, &mut b, &mut now);
        }
        now = now.max(a.0.binding(fb).unwrap().snapshot.retry_not_before()) + 601 * units;
        a.1.write(fb, &[7; 6000]).unwrap();
        let (attempt, _, probe) = selected(&mut a.1, now).unwrap();
        let intent = a.1.transmit_discovery_intent(attempt).unwrap();
        assert_eq!(intent.binding().snapshot.path(), new);
        let ctx = a.0.egress_context(&mut a.1, attempt).unwrap();
        let ticket = a.0.submission_ticket(&mut a.1, ctx).unwrap();
        assert!(a.0.submit(&mut a.1, now, ticket, ctx, &probe, 0, |_| BackendOutcome::Submitted).unwrap() == Submission::Submitted);
        input(&mut b.0, &mut b.1, b.2, now + 1, &probe, 0);
        let ack = emit(&mut b.0, &mut b.1, now + 2).unwrap();
        input(&mut a.0, &mut a.1, a.2, now + 3, &ack, 0);
        assert_eq!((service(&mut a, now + 4).raised, a.0.paths().path_snapshot(new).unwrap().learned_mtu(), a.0.paths().path_snapshot(old)), (1, Some(intent.ip_packet_len()), retired));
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
        let (cfg, (local, remote)) = (config(4), addresses(v6));
        let (mut a, mut b) = (udp_side(local, 4150 + u64::from(v6), &cfg), managed(remote, 4250 + u64::from(v6), cfg.clone()));
        b.1.listen(remote, 4).unwrap();
        let tcp = [connect(&mut a, &cfg, 1000, 0), connect(&mut a, &cfg, 1001, 0)];
        let mut now = 0;
        pump(&mut a, &mut b, &mut now);
        let u = flow(&mut a, 5000, remote.ip(), 0);
        let path = a.0.binding(tcp[0]).unwrap().snapshot.path();
        assert_eq!(limits(&mut a, u).path, path);
        let before: Vec<_> = tcp.iter().map(|&id| a.1.transport_info(id).unwrap()).collect();
        let mut pkt = [0; 1600];
        let Ok(UdpSent::Submitted(n)) = a.0.udp_send(&a.1, now, u, None, &[3; 1400], &mut pkt, |_, _| BackendOutcome::Submitted) else { panic!() };
        let mtu: u32 = if v6 { 1280 } else { 1000 };
        assert!(matches!(a.0.input_icmp(&mut a.1, a.2, now + 1, &ptb(&pkt[..n], mtu), None),
            Ok(IcmpDispatch::Completed(IcmpOutcome::Advice { published: Some(path::EstimateChange::Decreased), .. }))));
        assert!(tcp.iter().all(|&id| dirty(&a, id)));
        assert_eq!((service(&mut a, now + 2).applied, a.0.paths().path_snapshot(path).unwrap().learned_mtu()), (3, Some(mtu)));
        let newest = a.0.paths().path_snapshot(path).unwrap();
        for (&id, old) in tcp.iter().zip(&before) {
            let info = a.1.transport_info(id).unwrap();
            assert_eq!((a.0.binding(id).unwrap().snapshot, info.mss, info.lost, info.retransmitted), (newest, mtu - if v6 { 72 } else { 52 }, old.lost, old.retransmitted));
        }
        assert_eq!(a.0.udp_path_change(u).unwrap().unwrap().version, newest.version());
    }
}

#[test]
fn fragment_quotes_of_unfragmented_datagrams_do_not_correlate() {
    for v6 in [false, true] {
        let (cfg, (local, remote)) = (config(4), addresses(v6));
        let mut a = udp_side(local, 4170 + u64::from(v6), &cfg);
        let u = flow(&mut a, 5000, remote.ip(), 0);
        let path = limits(&mut a, u).path;
        let mut pkt = [0; 1600];
        let Ok(UdpSent::Submitted(n)) = a.0.udp_send(&a.1, 0, u, None, &[3; 1400], &mut pkt, |_, _| BackendOutcome::Submitted) else { panic!() };
        let sent = &pkt[..n];
        let frag = if v6 {
            let mut f = sent[..40].to_vec();
            f[6] = 44;
            let pl = u16::from_be_bytes([f[4], f[5]]) + 8;
            f[4..6].copy_from_slice(&pl.to_be_bytes());
            f.extend_from_slice(&[17, 0, 0, 9, 0, 0, 0, 1]);
            f.extend_from_slice(&sent[40..]);
            f
        } else {
            let mut f = sent.to_vec();
            f[6] |= 0x20;
            seal_ipv4(&mut f);
            f
        };
        let mtu: u32 = if v6 { 1280 } else { 1000 };
        let quote = &frag[..if v6 { 56 } else { 28 }];
        let outer = IpMetadata { source: (if v6 { "2001:db8::fe" } else { "192.0.2.254" }).parse().unwrap(), destination: local.ip() };
        let mut msg = vec![0; 8 + quote.len()];
        (msg[0], msg[1]) = if v6 { (2, 0) } else { (3, 4) };
        msg[4..8].copy_from_slice(&mtu.to_be_bytes());
        msg[8..].copy_from_slice(quote);
        let sum = if v6 { ntcp_icmp::icmpv6_checksum(outer, &msg).unwrap() } else { ntcp_icmp::checksum(&msg) };
        msg[2..4].copy_from_slice(&sum.to_be_bytes());
        let report = super::common::ip_datagram(outer, if v6 { 58 } else { 1 }, &msg);
        assert_eq!(a.0.input_icmp(&mut a.1, a.2, 1, &report, None).unwrap(), IcmpDispatch::Completed(IcmpOutcome::Discarded(IcmpDiscard::Uncorrelated)));
        assert_eq!((a.0.paths().path_snapshot(path).unwrap().learned_mtu(), a.0.udp_event(u).unwrap()), (None, None));
        assert!(matches!(a.0.input_icmp(&mut a.1, a.2, 2, &ptb(sent, mtu), None),
            Ok(IcmpDispatch::Completed(IcmpOutcome::Advice { published: Some(path::EstimateChange::Decreased), .. }))));
    }
}

#[test]
fn failed_client_stays_dirty_while_others_are_served() {
    for v6 in [false, true] {
        let (cfg, (local, remote)) = (config(4), addresses(v6));
        let (mut a, mut b) = (udp_side(local, 4300 + u64::from(v6), &cfg), managed(remote, 4400 + u64::from(v6), cfg.clone()));
        b.1.listen(remote, 4).unwrap();
        let (fa, fb) = (connect(&mut a, &cfg, 1000, 0), connect(&mut a, &cfg, 1001, 0));
        let mut now = 0;
        pump(&mut a, &mut b, &mut now);
        let (shared, stranded) = (flow(&mut a, 5000, remote.ip(), 0), flow(&mut a, 5002, other_remote(v6), 0));
        let old = limits(&mut a, stranded);
        let stranded_tcp = a.1.connect_with_path_provider(now, SocketAddr::new(local.ip(), 1002), SocketAddr::new(other_remote(v6), remote.port()), options(&cfg, 0), &mut a.0).unwrap();
        let old_tcp = a.0.binding(stranded_tcp).unwrap().snapshot;
        let bad = add_host_route(&mut a, other_remote(v6), v6, 7);
        let path = a.0.binding(fa).unwrap().snapshot.path();
        a.0.trusted_decrease(now, path, if v6 { 1300 } else { 1200 }).unwrap();
        let rep = service(&mut a, now);
        assert_eq!((rep.applied, rep.failed, rep.first_error), (3, 2, Some(Error::Unsupported)));
        assert!(!dirty(&a, fa) && !dirty(&a, fb) && dirty(&a, stranded_tcp) && a.0.binding(stranded_tcp).unwrap().snapshot == old_tcp);
        assert!(a.0.udp_path_change(shared).unwrap().is_some() && a.0.udp_path_change(stranded).unwrap().is_none() && service(&mut a, now).failed == 2);
        a.0.remove_route(bad).unwrap();
        let rep = service(&mut a, now);
        assert_eq!((rep.applied, rep.failed, dirty(&a, stranded_tcp)), (2, 0, false));
        let rebound = a.0.binding(stranded_tcp).unwrap().snapshot;
        let ch = a.0.udp_path_change(stranded).unwrap().unwrap();
        assert!(ch.version > old.version && (ch.path, ch.version, ch.max_payload) == (rebound.path(), rebound.version(), old.max_payload));
        assert_eq!(service(&mut a, now), ServiceReport::default());
    }
}

#[test]
fn change_notifications_coalesce_survive_sends_and_end_with_the_flow() {
    for v6 in [false, true] {
        let (cfg, (local, remote)) = (config(2), addresses(v6));
        let mut a = udp_side(local, 4500 + u64::from(v6), &cfg);
        let id = flow(&mut a, 5000, remote.ip(), 0);
        let path = limits(&mut a, id).path;
        let sizes: &[u32] = if v6 { &[1480, 1450, 1400, 1350, 1320, 1300] } else { &[1400, 1300, 1200, 1100, 1000, 900] };
        let mut pkt = [0; 1500];
        for (n, &mtu) in sizes.iter().enumerate() {
            a.0.trusted_decrease(n as u64, path, mtu).unwrap();
            if n % 2 == 0 { service(&mut a, n as u64); }
            else { assert!(matches!(a.0.udp_send(&a.1, n as u64, id, None, &[n as u8; 64], &mut pkt, |_, _| BackendOutcome::Submitted), Ok(UdpSent::Submitted(_)))); }
        }
        a.0.set_link_mtu(a.2.link(), 1400).unwrap();
        service(&mut a, 10);
        let newest = a.0.paths().path_snapshot(path).unwrap();
        let ch = a.0.udp_path_change(id).unwrap().unwrap();
        assert_eq!((ch.path, ch.version, ch, a.0.udp_path_change(id).unwrap(), a.0.udp_event(id).unwrap()), (newest.path(), newest.version(), limits(&mut a, id), None, None));
        a.0.trusted_decrease(10, path, *sizes.last().unwrap() - 8).unwrap();
        assert!(matches!(a.0.udp_send(&a.1, 10, id, None, &[1; 64], &mut pkt, |_, _| BackendOutcome::Submitted), Ok(UdpSent::Submitted(_))));
        assert_eq!(service(&mut a, 10).applied, 0);
        let raced = a.0.udp_path_change(id).unwrap().unwrap();
        assert!(raced.version > ch.version);
        assert_eq!(a.0.udp_send(&a.1, 11, id, None, &vec![0; raced.max_payload + 1], &mut pkt, |_, _| unreachable!()), Err(UdpSendError::TooBig { max_payload: raced.max_payload }));
        a.0.set_link_mtu(a.2.link(), 1500).unwrap();
        a.0.udp_close(id).unwrap();
        assert_eq!(a.0.udp_path_change(id), Err(Error::Obsolete));
        let reopened = flow(&mut a, 5000, remote.ip(), 0);
        service(&mut a, 13);
        assert_eq!(a.0.udp_path_change(reopened).unwrap(), None);
    }
}

#[test]
fn repinned_flow_reports_the_changed_destination_never_the_new_pin() {
    for v6 in [false, true] {
        for invalidated in [false, true] {
            for send_to_y in [false, true] {
                let (cfg, (local, remote)) = (config(2), addresses(v6));
                let mut a = udp_side(local, 4550 + u64::from(v6), &cfg);
                let id = a.0.udp_open(&a.1, SocketAddr::new(local.ip(), 5000), None, UdpOptions { dscp: 0, hop_limit: 64 }).unwrap();
                let (x, y) = (remote.ip(), other_remote(v6));
                let mut pkt = [0; 1600];
                let mut send_to = |a: &mut Side, to, len| a.0.udp_send(&a.1, 1, id, Some(SocketAddr::new(to, 7)), &vec![5; len], &mut pkt, |_, _| BackendOutcome::Submitted);
                assert!(matches!(send_to(&mut a, x, 64), Ok(UdpSent::Submitted(_))));
                let pinned = a.0.udp_path_limits(&a.1, id, Some(x)).unwrap();
                let lowered = if v6 { 1300 } else { 1000 };
                a.0.trusted_decrease(2, pinned.path, lowered).unwrap();
                if invalidated { add_host_route(&mut a, x, v6, 9); }
                let x_new = a.0.paths().path_snapshot(pinned.path).unwrap();
                let (_, udp_oh) = overhead(v6);
                if send_to_y { assert!(matches!(send_to(&mut a, y, lowered as usize - udp_oh + 1), Ok(UdpSent::Submitted(_)))); }
                let y_lim = a.0.udp_path_limits(&a.1, id, Some(y)).unwrap();
                assert!(y_lim.path != pinned.path && y_lim.destination == y && y_lim.max_payload > lowered as usize - udp_oh);
                let ch = a.0.udp_path_change(id).unwrap();
                if invalidated { assert_eq!(ch, None); }
                else { let ch = ch.unwrap(); assert_eq!((ch.destination, ch.path, ch.version, ch.max_payload), (x, pinned.path, x_new.version(), lowered as usize - udp_oh)); }
                service(&mut a, 3);
                assert_eq!(a.0.udp_path_change(id).unwrap(), None);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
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
            let (mut a, mut b) = (managed(local, 4600 + u64::from(v6), cfg.clone()), managed(remote, 4700 + u64::from(v6), cfg.clone()));
            let listener = b.1.listen(remote, 4).unwrap();
            let (fa, fb) = (connect(&mut a, &cfg, 1000, 0), connect(&mut a, &cfg, 1001, 0));
            let mut now = 0;
            pump(&mut a, &mut b, &mut now);
            b.1.accept(listener).unwrap();
            a.1.write(fa, &[2; 1400]).unwrap();
            pump(&mut a, &mut b, &mut now);
            a.1.write(fa, &[3; 1400]).unwrap();
            now += 10;
            let (out, _) = send(&mut a, now, BackendOutcome::Submitted).unwrap();
            let (mtu, lower) = if v6 { (1300, 1280) } else { (1100, 1000) };
            assert_eq!(tcp_report(a.0.input_icmp(&mut a.1, a.2, now + 1, &ptb(&out, mtu), None).unwrap()), (TcpReport::PacketTooBig(PmtuFeedback::Deferred), None));
            let path = a.0.binding(fa).unwrap().snapshot.path();
            assert_eq!((service(&mut a, now + 2).decreased, a.0.paths().path_snapshot(path).unwrap().learned_mtu()), (0, None));
            if case == AckCancelled { input(&mut b.0, &mut b.1, b.2, now + 3, &out, 0); pump(&mut b, &mut a, &mut now); }
            for _ in 0..16 {
                let Some(dl) = a.1.next_deadline() else { break };
                now = now.max(dl);
                a.1.on_timeout(now, 32).unwrap();
                if (send(&mut a, now, BackendOutcome::Submitted).is_some() && a.1.path_mtu_info(fa).unwrap().unwrap().current_mtu <= mtu) || case == AckCancelled { break; }
            }
            assert_eq!(a.1.path_mtu_info(fa).unwrap().unwrap().current_mtu <= mtu, case != AckCancelled);
            match case {
                Released => { a.1.abort(fa).unwrap(); while emit(&mut a.0, &mut a.1, now).is_some() {} a.1.release(fa).unwrap(); }
                Rebound => { add_host_route(&mut a, remote.ip(), v6, 9); }
                Subsumed => { a.0.trusted_decrease(now, path, lower).unwrap(); }
                _ => {}
            }
            let rep = service(&mut a, now + 1);
            assert_eq!((rep.decreased, rep.raised, rep.failed), (usize::from(case == Applied), 0, 0));
            assert_eq!(service(&mut a, now + 2).decreased, 0);
            let learned = match case { Applied => Some(mtu), Subsumed => Some(lower), _ => None };
            assert_eq!(a.0.paths().path_snapshot(path).unwrap().learned_mtu(), learned);
            if case == Applied { assert!(a.1.managed_path(fb).unwrap().ordinary_ip_budget <= mtu); }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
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
            let (mut a, mut b) = (managed(local, 4800 + u64::from(v6), cfg.clone()), managed(remote, 4900 + u64::from(v6), cfg.clone()));
            b.1.listen(remote, 4).unwrap();
            let (fa, fb) = (connect(&mut a, &cfg, 1000, 24), connect(&mut a, &cfg, 1001, 24));
            let mut now = 0;
            pump(&mut a, &mut b, &mut now);
            let path = a.0.binding(fa).unwrap().snapshot.path();
            let mtu = if v6 { 1350 } else { 1100 };
            a.0.trusted_decrease(now, path, mtu).unwrap();
            assert_eq!(service(&mut a, now).applied, 2);
            let hold = a.0.binding(fa).unwrap().snapshot.retry_not_before();
            assert_eq!(hold - now, 600 * units);
            let local_b = a.1.path_mtu_info(fb).unwrap().unwrap();
            a.1.write(fa, &[7; 6000]).unwrap();
            let at = if case == Early { hold - 1 } else { hold };
            let (attempt, _, probe) = selected(&mut a.1, at).unwrap();
            let intent = a.1.transmit_discovery_intent(attempt);
            assert_eq!(intent.is_some(), case != Early);
            let ctx = a.0.egress_context(&mut a.1, attempt).unwrap();
            let ticket = a.0.submission_ticket(&mut a.1, ctx).unwrap();
            let submitted = a.0.submit(&mut a.1, at, ticket, ctx, &probe, 0, |_| if case == PossiblySubmitted { BackendOutcome::Unknown } else { BackendOutcome::Submitted }).unwrap();
            if case == PossiblySubmitted { assert!(submitted == Submission::PossiblySubmitted && a.1.accept_transmit(at, attempt).unwrap()); }
            else { assert!(submitted == Submission::Submitted); }
            let link = a.0.binding(fa).unwrap().snapshot.key().link();
            let before = a.0.paths().path_snapshot(path).unwrap();
            match case {
                NewerDecrease => { a.0.trusted_decrease(hold + 1, path, if v6 { 1300 } else { 1050 }).unwrap(); }
                FreshUnchangedReport => {
                    assert!(matches!(a.0.input_icmp(&mut a.1, a.2, hold + 1, &ptb(&probe, mtu), None).unwrap(),
                        IcmpDispatch::Completed(IcmpOutcome::Tcp { report: TcpReport::PacketTooBig(PmtuFeedback::Decreased { mtu: m }), published: Some(path::EstimateChange::Unchanged), .. }) if m == mtu));
                    let after = a.0.paths().path_snapshot(path).unwrap();
                    assert_eq!((after.learned_mtu(), after.negative_revision(), after.retry_not_before()), (Some(mtu), before.negative_revision(), hold + 1 + 600 * units));
                }
                BeyondFirstHop => { a.0.set_link_mtu(link, probe.len() as u32 - 10).unwrap(); }
                RouteChanged => { add_host_route(&mut a, remote.ip(), v6, 9); }
                Confirmed | PossiblySubmitted | Early => {}
            }
            input(&mut b.0, &mut b.1, b.2, hold + 2, &probe, 0);
            now = hold + 2;
            let ack = emit(&mut b.0, &mut b.1, now + 1).unwrap();
            input(&mut a.0, &mut a.1, a.2, now + 2, &ack, 0);
            let rep = service(&mut a, now + 3);
            let shared = a.0.paths().path_snapshot(path).unwrap();
            let ord_b = a.1.managed_path(fb).unwrap().ordinary_ip_budget;
            match case {
                Confirmed => {
                    let len = intent.unwrap().ip_packet_len();
                    assert_eq!((rep.raised, rep.decreased, shared.learned_mtu(), ord_b, a.1.path_mtu_info(fb).unwrap().unwrap().search_low), (1, 0, Some(len), len, local_b.search_low));
                }
                NewerDecrease => assert_eq!((rep.raised, rep.decreased, shared.learned_mtu()), (0, 0, Some(if v6 { 1300 } else { 1050 }))),
                RouteChanged => {
                    let reb = a.0.binding(fb).unwrap().snapshot;
                    assert_eq!((rep.raised, rep.decreased, rep.failed, shared.learned_mtu(), a.0.paths().path_snapshot(reb.path()).unwrap().learned_mtu()), (0, 0, 0, Some(mtu), None));
                }
                _ => assert!((rep.raised, rep.decreased, shared.learned_mtu()) == (0, 0, Some(mtu)) && ord_b <= mtu),
            }
            if matches!(case, FreshUnchangedReport | PossiblySubmitted) {
                a.1.write(fb, &[8; 6000]).unwrap();
                let (att, frame, ..) = reserve(&mut a, fb, now + 3, Held::Scalar).unwrap();
                assert_eq!((a.1.transmit_discovery_intent(att).is_some(), frame.len() > mtu as usize), (case == PossiblySubmitted, case == PossiblySubmitted));
            }
            assert_eq!(service(&mut a, now + 4).raised, 0);
            if case == Confirmed {
                let raised = shared.learned_mtu();
                let (mut ord, mut probes) = (0, 0);
                for round in 0..24 {
                    if round >= 8 { a.1.write(if round % 2 == 0 { fa } else { fb }, &[9; 500]).unwrap(); }
                    now += 10;
                    let Some((att, _, f)) = selected(&mut a.1, now) else { continue };
                    if a.1.transmit_discovery_intent(att).is_some() { probes += 1; } else { ord += 1; }
                    assert!(f.len() as u32 <= raised.unwrap());
                    let ctx = a.0.egress_context(&mut a.1, att).unwrap();
                    let t = a.0.submission_ticket(&mut a.1, ctx).unwrap();
                    assert!(a.0.submit(&mut a.1, now, t, ctx, &f, 0, |_| BackendOutcome::Submitted).unwrap() == Submission::Submitted);
                    input(&mut b.0, &mut b.1, b.2, now + 1, &f, 0);
                    while let Some(ak) = emit(&mut b.0, &mut b.1, now + 2) { input(&mut a.0, &mut a.1, a.2, now + 3, &ak, 0); }
                    input(&mut a.0, &mut a.1, a.2, now + 4, &ack, 0);
                    assert_eq!((service(&mut a, now + 5).raised, a.0.paths().path_snapshot(path).unwrap().learned_mtu()), (0, raised));
                }
                assert!(ord >= 16 && probes == 0 && a.1.transport_info(fa).unwrap().unacked == 0 && a.1.transport_info(fb).unwrap().unacked == 0);
            }
        }
    }
}

#[test]
fn unchanged_tcp_report_still_lowers_shared_record_and_restarts_hold() {
    for v6 in [false, true] {
        for duplicate in [true, false] {
            let (cfg, (local, remote)) = (config(4), addresses(v6));
            let units = cfg.connection.timebase.units_per_second;
            let (mut a, mut b) = (udp_side(local, 5100 + u64::from(v6), &cfg), managed(remote, 5200 + u64::from(v6), cfg.clone()));
            b.1.listen(remote, 4).unwrap();
            let (fa, fb) = (connect(&mut a, &cfg, 1000, 0), connect(&mut a, &cfg, 1001, 0));
            let mut now = 0;
            pump(&mut a, &mut b, &mut now);
            let shared = flow(&mut a, 5000, remote.ip(), 0);
            let path = a.0.binding(fa).unwrap().snapshot.path();
            let initial = a.1.path_mtu_info(fa).unwrap().unwrap().current_mtu;
            a.1.write(fa, &[3; 1400]).unwrap();
            now += 10;
            let (orig, _) = send(&mut a, now, BackendOutcome::Submitted).unwrap();
            for _ in 0..16 {
                if a.1.path_mtu_info(fa).unwrap().unwrap().current_mtu < initial { break; }
                now = now.max(a.1.next_deadline().unwrap());
                a.1.on_timeout(now, 32).unwrap();
                while send(&mut a, now, BackendOutcome::Submitted).is_some() {}
            }
            let (local_a, mtu) = (a.1.path_mtu_info(fa).unwrap().unwrap().current_mtu, if v6 { 1350 } else { 1100 });
            assert!(local_a < mtu && a.0.paths().path_snapshot(path).unwrap().learned_mtu().is_none());
            now += 1;
            let first = now;
            assert_eq!(tcp_report(a.0.input_icmp(&mut a.1, a.2, now, &ptb(&orig, mtu), None).unwrap()), (TcpReport::PacketTooBig(PmtuFeedback::Unchanged), Some(path::EstimateChange::Decreased)));
            let lowered = a.0.paths().path_snapshot(path).unwrap();
            assert_eq!((lowered.learned_mtu(), lowered.retry_not_before(), service(&mut a, now + 1).applied), (Some(mtu), first + 600 * units, 3));
            assert_eq!((a.1.managed_path(fb).unwrap().ordinary_ip_budget, a.0.udp_path_change(shared).unwrap().unwrap().max_payload, a.1.path_mtu_info(fa).unwrap().unwrap().current_mtu), (mtu, mtu as usize - overhead(v6).1, local_a));
            if duplicate {
                now += 10;
                assert_eq!(tcp_report(a.0.input_icmp(&mut a.1, a.2, now, &ptb(&orig, mtu), None).unwrap()), (TcpReport::PacketTooBig(PmtuFeedback::Unchanged), Some(path::EstimateChange::Unchanged)));
                assert_eq!(a.0.paths().path_snapshot(path).unwrap().retry_not_before(), now + 600 * units);
            }
            a.1.abort(fa).unwrap();
            while emit(&mut a.0, &mut a.1, now).is_some() {}
            a.1.release(fa).unwrap();
            let after_hold = first + 600 * units;
            service(&mut a, after_hold);
            a.1.write(fb, &[8; 6000]).unwrap();
            let (att, _, frame) = selected(&mut a.1, after_hold).unwrap();
            assert_eq!((a.1.transmit_discovery_intent(att).is_some(), frame.len() > mtu as usize), (!duplicate, !duplicate));
        }
    }
}

#[test]
fn below_proven_delivery_report_shared_outcome_ignores_loss_inference() {
    for (v6, legacy) in [(false, false), (true, false), (false, true)] {
        let (mtu, nh) = match (v6, legacy) { (true, _) => (1350, 1350), (false, false) => (1100, 1100), (false, true) => (1006, 0) };
        let mut published = [None, None];
        for (idx, inferred) in [false, true].into_iter().enumerate() {
            for progress in [true, false] {
                let mut cfg = config(4);
                if legacy { cfg.connection.pmtud.as_mut().unwrap().policy.ipv4_plateaus = ntcp::Ipv4Plateaus::RFC1191; }
                let (local, remote) = addresses(v6);
                let (mut a, mut b) = (udp_side(local, 5300 + u64::from(v6), &cfg), managed(remote, 5400 + u64::from(v6), cfg.clone()));
                b.1.listen(remote, 4).unwrap();
                let (fa, fb) = (connect(&mut a, &cfg, 1000, 0), connect(&mut a, &cfg, 1001, 0));
                let mut now = 0;
                pump(&mut a, &mut b, &mut now);
                let (shared, path) = (flow(&mut a, 5000, remote.ip(), 0), a.0.binding(fa).unwrap().snapshot.path());
                a.1.write(fa, &[2; 1400]).unwrap();
                pump(&mut a, &mut b, &mut now);
                a.1.write(fa, &[3; 1400]).unwrap();
                now += 10;
                let (quoted, _) = send(&mut a, now, BackendOutcome::Submitted).unwrap();
                for _ in 0..16 {
                    if !inferred || a.1.path_mtu_info(fa).unwrap().unwrap().current_mtu < mtu { break; }
                    now = now.max(a.1.next_deadline().unwrap());
                    a.1.on_timeout(now, 32).unwrap();
                    while send(&mut a, now, BackendOutcome::Submitted).is_some() {}
                }
                let local_a = a.1.path_mtu_info(fa).unwrap().unwrap().current_mtu;
                assert_eq!(local_a < mtu, inferred);
                let before = a.0.paths().path_snapshot(path).unwrap();
                now += 1;
                assert_eq!(tcp_report(a.0.input_icmp(&mut a.1, a.2, now, &ptb(&quoted, nh), None).unwrap()), (TcpReport::PacketTooBig(PmtuFeedback::Deferred), None));
                assert_eq!((service(&mut a, now + 1).decreased, a.0.paths().path_snapshot(path).unwrap(), a.0.udp_path_change(shared).unwrap()), (0, before, None));
                if progress { input(&mut b.0, &mut b.1, b.2, now + 2, &quoted, 0); pump(&mut b, &mut a, &mut now); }
                let mut dec = 0;
                for _ in 0..16 {
                    let Some(dl) = a.1.next_deadline() else { break };
                    now = now.max(dl);
                    a.1.on_timeout(now, 32).unwrap();
                    while send(&mut a, now, BackendOutcome::Submitted).is_some() {}
                    dec += service(&mut a, now + 1).decreased;
                    if dec > 0 { break; }
                }
                assert_eq!(service(&mut a, now + 2).decreased, 0);
                let newest = a.0.paths().path_snapshot(path).unwrap();
                if progress { assert_eq!((dec, newest, a.0.udp_path_change(shared).unwrap()), (0, before, None)); continue; }
                let learned = newest.learned_mtu().unwrap();
                assert!(dec == 1 && (!inferred || learned > local_a) && a.0.binding(fb).unwrap().snapshot == newest);
                assert_eq!(a.0.udp_path_change(shared).unwrap().unwrap().max_payload, learned as usize - overhead(v6).1);
                published[idx] = Some(learned);
            }
        }
        assert_eq!(published, [Some(mtu), Some(mtu)]);
    }
}

#[test]
fn legacy_ipv4_report_outcome_is_independent_of_loss_inference() {
    const SHARED: u32 = 1000;
    for (label, rfc1191, acked, written, stop) in [
        ("immediate", true, None, 1400usize, 1006u32),
        ("default-table", false, Some(1428usize), 1443usize, 1495u32),
        ("deferred", true, Some(1400usize), 958usize, 1010u32),
    ] {
        for variant in ["plain", "shared-decrease", "older-path"] {
            let older = variant == "older-path";
            let mut by_quote = Vec::new();
            for inflated in [false, true] {
                let mut outcomes = Vec::new();
                for inferred in [false, true] {
                    let mut cfg = config(4);
                    if rfc1191 { cfg.connection.pmtud.as_mut().unwrap().policy.ipv4_plateaus = ntcp::Ipv4Plateaus::RFC1191; }
                    let (local, remote) = addresses(false);
                    let (mut a, mut b) = (udp_side(local, 5500, &cfg), managed(remote, 5600, cfg.clone()));
                    b.1.listen(remote, 4).unwrap();
                    let fa = connect(&mut a, &cfg, 1000, 0);
                    let _fb = connect(&mut a, &cfg, 1001, 0);
                    let mut now = 0;
                    pump(&mut a, &mut b, &mut now);
                    let old = a.0.binding(fa).unwrap().snapshot.path();
                    if let Some(len) = acked { a.1.write(fa, &vec![2; len]).unwrap(); pump(&mut a, &mut b, &mut now); }
                    a.1.write(fa, &vec![3; written]).unwrap();
                    now += 10;
                    let (quoted, _) = send(&mut a, now, BackendOutcome::Submitted).unwrap();
                    for _ in 0..32 {
                        if !inferred || a.1.path_mtu_info(fa).unwrap().unwrap().current_mtu < stop { break; }
                        now = now.max(a.1.next_deadline().unwrap());
                        a.1.on_timeout(now, 32).unwrap();
                        while send(&mut a, now, BackendOutcome::Submitted).is_some() {}
                    }
                    assert_eq!(a.1.path_mtu_info(fa).unwrap().unwrap().current_mtu < stop, inferred);
                    if variant == "shared-decrease" {
                        let u = flow(&mut a, 5000, remote.ip(), 0);
                        let mut pkt = [0; 1600];
                        let Ok(UdpSent::Submitted(n)) = a.0.udp_send(&a.1, now, u, None, &[4; 1400], &mut pkt, |_, _| BackendOutcome::Submitted) else { panic!() };
                        a.0.input_icmp(&mut a.1, a.2, now, &ptb(&pkt[..n], SHARED), None).unwrap();
                        service(&mut a, now);
                    }
                    if older { a.0.rebind_dscp(&mut a.1, fa, 8).unwrap(); }
                    let path = a.0.binding(fa).unwrap().snapshot.path();
                    let mut copy = quoted.clone();
                    if inflated {
                        let tot = u16::from_be_bytes([copy[2], copy[3]]) + 20;
                        copy[2..4].copy_from_slice(&tot.to_be_bytes());
                        seal_ipv4(&mut copy);
                    }
                    let est = a.0.paths().path_snapshot(path).unwrap().pmtu_estimate().unwrap();
                    now += 1;
                    let (TcpReport::PacketTooBig(class), pub_) = tcp_report(a.0.input_icmp(&mut a.1, a.2, now, &ptb(&copy, 0), None).unwrap()) else { panic!() };
                    service(&mut a, now + 1);
                    let immediate = a.0.paths().path_snapshot(path).unwrap().learned_mtu();
                    let start = u32::from_be_bytes(quoted[24..28].try_into().unwrap());
                    let payload = quoted.len() - 20 - usize::from(quoted[32] >> 4) * 4;
                    let repair = send(&mut a, now + 1, BackendOutcome::Submitted).map(|(f, _)| (u32::from_be_bytes(f[24..28].try_into().unwrap()), f.len() - 20 - usize::from(f[32] >> 4) * 4));
                    if inferred { assert_eq!(repair, None); } else { let (s, l) = repair.unwrap(); assert!(s == start && l > 0 && l <= payload); }
                    let derived = a.1.correlated_pmtu_feedback(now + 1, fa, ntcp::CorrelatedPmtu {
                        segment: ntcp::CorrelatedSegment { start, end: start.wrapping_add(payload as u32 + u32::from(quoted[33] & 1)), ip_packet_len: quoted.len() as u32, ip_header_len: 20 },
                        quoted_packet_len: quoted.len() as u32 + if inflated { 20 } else { 0 },
                        candidate_mtu: 0, current_path: true, path_estimate: Some(est),
                    }).unwrap().derived_mtu;
                    let mut dec = 0;
                    for _ in 0..16 {
                        let Some(dl) = a.1.next_deadline() else { break };
                        now = now.max(dl);
                        a.1.on_timeout(now, 32).unwrap();
                        while send(&mut a, now, BackendOutcome::Submitted).is_some() {}
                        dec += service(&mut a, now + 1).decreased;
                        if dec > 0 { break; }
                    }
                    let eventual = a.0.paths().path_snapshot(path).unwrap().learned_mtu();
                    if older && let Ok(s) = a.0.paths().path_snapshot(old) { assert_eq!(s.learned_mtu(), None); }
                    let deferred = class == PmtuFeedback::Deferred;
                    let exp = match (variant, label, inflated) {
                        ("shared-decrease", "immediate", _) => (1006, false, 1006),
                        (_, "immediate", false) => (1006, false, 1006),
                        (_, "immediate", true) => (1006, false, 1460),
                        ("shared-decrease", "default-table", false) => (1460, true, 1460),
                        (_, "default-table", _) => (1492, false, 1492),
                        ("plain", _, _) => (1006, true, 1006),
                        ("older-path", _, _) => (1006, false, 1006),
                        (_, _, false) => (508, true, 576),
                        _ => (1006, true, 1006),
                    };
                    assert_eq!(derived, Some(exp.0));
                    if variant == "shared-decrease" {
                        assert_eq!((deferred, immediate, eventual, dec), (exp.1, Some(SHARED), Some(exp.2.min(SHARED)), usize::from(deferred && exp.2 < SHARED)));
                    } else {
                        assert_eq!((deferred, eventual, immediate.is_some(), pub_, dec), (exp.1, Some(exp.2), !deferred, (!deferred).then_some(path::EstimateChange::Decreased), usize::from(deferred)));
                    }
                    outcomes.push((derived, deferred, pub_, immediate, dec, eventual));
                }
                assert_eq!(outcomes[0], outcomes[1]);
                by_quote.push(outcomes[0]);
            }
            if variant == "plain" && label != "immediate" { assert_eq!(by_quote[0], by_quote[1]); }
        }
    }
}

fn disabled_route_ptb_matches_enabled(v6: bool, table: ntcp::Ipv4Plateaus, written: usize, quoted_len: usize, learned: u32, estimate: Option<u32>) {
    let (limit, mut outcomes) = (if v6 { 1280 } else { 576 }, Vec::new());
    for disable in [false, true] {
        let mut cfg = config(4);
        cfg.connection.pmtud.as_mut().unwrap().policy.ipv4_plateaus = table;
        let (local, remote) = addresses(v6);
        let (mut a, mut b) = (managed_identified(local, 7700, cfg.clone()), managed(remote, 7800, cfg.clone()));
        b.1.listen(remote, 4).unwrap();
        let tcp = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
        let mut now = 0;
        pump(&mut a, &mut b, &mut now);
        service(&mut a, now);
        a.1.write(tcp, &vec![3; written]).unwrap();
        now += 10;
        let (quoted, _) = send(&mut a, now, BackendOutcome::Submitted).unwrap();
        assert_eq!(quoted.len(), quoted_len);
        if !v6 { assert_ne!(quoted[6] & 0x40, 0); }
        let snap = a.0.binding(tcp).unwrap().snapshot;
        let (route, path) = (snap.key().route(), snap.path());
        now += 10;
        if disable || estimate.is_some() { set_route_policy(&mut a, route, path::AdminPolicy { discovery_disabled: disable, estimate }, now); }
        if disable {
            let dis = a.0.paths().path_snapshot(path).unwrap();
            assert_eq!((dis.ip_packet_budget(), dis.pmtu_estimate()), (Ok(limit), Ok(estimate.unwrap_or(1500))));
        }
        now += 10;
        let (rep, pub_) = tcp_report(a.0.input_icmp(&mut a.1, a.2, now, &ptb(&quoted, if v6 { learned } else { 0 }), None).unwrap());
        assert_eq!(rep, TcpReport::PacketTooBig(PmtuFeedback::Decreased { mtu: learned }));
        service(&mut a, now);
        let sh = a.0.paths().path_snapshot(path).unwrap();
        assert_eq!((sh.learned_mtu(), sh.ip_packet_budget()), (Some(learned), Ok(if disable { limit } else { learned })));
        let (hold, info) = (sh.retry_not_before(), a.1.path_mtu_info(tcp).unwrap().unwrap());
        if disable {
            now += 10;
            set_route_policy(&mut a, route, path::AdminPolicy { discovery_disabled: false, estimate }, now);
            let en = a.0.paths().path_snapshot(path).unwrap();
            let after = a.1.path_mtu_info(tcp).unwrap().unwrap();
            assert_eq!((en.ip_packet_budget(), en.learned_mtu(), en.retry_not_before(), after.current_mtu, after.search_low), (Ok(learned), Some(learned), hold, info.current_mtu, info.search_low));
        }
        outcomes.push((rep, pub_, sh.learned_mtu(), hold, info.current_mtu, info.search_low));
    }
    assert_eq!(outcomes[0], outcomes[1]);
}

#[test]
fn ptb_after_disable_learns_the_network_value_for_ipv4_and_ipv6() {
    disabled_route_ptb_matches_enabled(false, ntcp::Ipv4Plateaus::RFC1191, 958, 1010, 1006, None);
    disabled_route_ptb_matches_enabled(false, ntcp::Ipv4Plateaus::CONTEMPORARY, 1428, 1480, 1460, None);
    for est in [None, Some(1450)] {
        disabled_route_ptb_matches_enabled(true, ntcp::Ipv4Plateaus::CONTEMPORARY, 1428, 1500, 1400, est);
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Held { Scalar, ZeroCopy, PartialGso }

pub(super) fn reserve(side: &mut Side, id: ConnectionId, now: u64, mode: Held) -> Option<(TransmitAttempt, Vec<u8>, usize, Vec<u8>)> {
    let (mut tcp, mut parts) = ([0; 2048], Vec::with_capacity(4));
    let (poll, att) = if mode == Held::ZeroCopy {
        side.1.poll_reserved_transmit_shared_for(now, id, &mut tcp, &mut parts, 32).unwrap()
    } else {
        side.1.poll_reserved_transmit_for(now, id, &mut tcp, 32).unwrap()
    };
    let pkt = poll.packet?;
    let ext: usize = parts.iter().map(ntcp::Payload::len).sum();
    let (hdr, v6) = (pkt.len - ext, pkt.ip.source.is_ipv6());
    let base = if v6 { 40 } else { 20 };
    let mut frame = vec![0; 2108];
    frame[base..base + hdr].copy_from_slice(&tcp[..hdr]);
    let n = match (v6, ext > 0) {
        (true, true) => ntcp_ip6::encode_shared_header(&mut frame, pkt, hdr).unwrap(),
        (false, true) => ntcp_ip::encode_shared_header(&mut frame, pkt, 123, hdr).unwrap(),
        (true, false) => ntcp_ip6::encode(&mut frame, pkt).unwrap(),
        (false, false) => ntcp_ip::encode(&mut frame, pkt, 123).unwrap(),
    };
    frame.truncate(n);
    let mut wire = frame.clone();
    for p in &parts { wire.extend_from_slice(p.as_slice()); }
    Some((att.unwrap(), frame, ext, wire))
}

#[test]
fn successive_decreases_during_held_reservation_then_increase_keep_prefix_and_charges() {
    use Held::*;
    let charges = |s: &Side, id| {
        let i = s.1.transport_info(id).unwrap();
        (s.1.send_progress(id).unwrap(), i.unacked, i.lost, i.retransmitted, i.ssthresh, i.rto_backoff, i.recovery, i.delivered_segments)
    };
    for v6 in [false, true] {
        for mode in [Scalar, ZeroCopy, PartialGso] {
            let mut cfg = config(4);
            cfg.connection.pmtud.as_mut().unwrap().initial_search_low = Some(1500);
            let (local, remote) = addresses(v6);
            let (mut a, mut b) = (managed_configured(local, 5000 + u64::from(v6), cfg.clone(), mode == PartialGso, None), managed(remote, 5100 + u64::from(v6), cfg.clone()));
            let listener = b.1.listen(remote, 4).unwrap();
            let (fa, fb) = (connect(&mut a, &cfg, 1000, 0), connect(&mut a, &cfg, 1001, 0));
            let mut now = 0;
            pump(&mut a, &mut b, &mut now);
            let child = b.1.accept(listener).unwrap();
            b.1.accept(listener).unwrap();
            let payload: Vec<u8> = (0..6000).map(|i| (i % 251) as u8).collect();
            if mode == ZeroCopy {
                a.1.enable_shared_output(4).unwrap();
                a.1.write_shared(fa, ntcp::Payload::from_vec(payload.clone()), false, true, None).unwrap();
            } else {
                a.1.write(fa, &payload).unwrap();
            }
            now += 10;
            if mode == PartialGso {
                let (att, f, _, wire) = reserve(&mut a, fa, now, mode).unwrap();
                assert!(a.1.transmit_segmentation(att).is_some());
                let ctx = a.0.egress_context(&mut a.1, att).unwrap();
                let t = a.0.submission_ticket(&mut a.1, ctx).unwrap();
                assert!(a.0.submit(&mut a.1, now, t, ctx, &f, 0, |_| BackendOutcome::Submitted).unwrap() == Submission::Submitted && a.1.is_output_reserved(fa));
                input(&mut b.0, &mut b.1, b.2, now + 1, &wire, 0);
            }
            let (held, frame, ext, _) = reserve(&mut a, fa, now + 2, mode).unwrap();
            let ctx = a.0.egress_context(&mut a.1, held).unwrap();
            let (mut ticket, before) = (a.0.submission_ticket(&mut a.1, ctx).unwrap(), (charges(&a, fa), charges(&a, fb)));
            let (path, link) = (a.0.binding(fa).unwrap().snapshot.path(), a.0.binding(fa).unwrap().snapshot.key().link());
            let (m1, m2, l3) = if v6 { (1420, 1350, 1280) } else { (1300, 1100, 1000) };
            let (mut calls, mut t) = (0, now + 3);
            for (step, budget) in [(0, m1), (1, m2), (2, l3)] {
                if step == 2 { a.0.set_link_mtu(link, l3).unwrap(); }
                else { assert_eq!(a.0.trusted_decrease(t, path, budget).unwrap(), path::EstimateChange::Decreased); }
                assert_eq!((service(&mut a, t).applied, a.1.is_output_reserved(fa)), (2, true));
                let newest = a.0.paths().path_snapshot(path).unwrap();
                for id in [fa, fb] { assert_eq!((a.0.binding(id).unwrap().snapshot, a.1.managed_path(id).unwrap().ordinary_ip_budget), (newest, budget)); }
                let ref_ = a.0.submit(&mut a.1, t, ticket, ctx, &frame, ext, |_| { calls += 1; BackendOutcome::Submitted }).unwrap_err();
                assert_eq!((ref_.error, charges(&a, fa), charges(&a, fb)), (Error::Obsolete, before.0, before.1));
                ticket = ref_.ticket;
                t += 1;
            }
            assert!(calls == 0 && a.1.reject_unsubmitted(held).unwrap());
            a.0.cancel_submission(ticket);
            a.0.set_link_mtu(link, 1500).unwrap();
            assert_eq!(service(&mut a, t).applied, 2);
            for id in [fa, fb] { assert_eq!(a.1.managed_path(id).unwrap().ordinary_ip_budget, m2); }
            for _ in 0..64 {
                t += 10;
                let Some((att, f, e, wire)) = reserve(&mut a, fa, t, mode) else { break };
                let c = a.0.egress_context(&mut a.1, att).unwrap();
                let bgt = a.0.egress_snapshot(&c).unwrap().ip_packet_budget().unwrap() as usize;
                let tk = a.0.submission_ticket(&mut a.1, c).unwrap();
                assert!(a.0.submit(&mut a.1, t, tk, c, &f, e, |live| { assert!(live == c && f.len() + e <= bgt); BackendOutcome::Submitted }).unwrap() == Submission::Submitted && wire.len() <= m2 as usize);
                input(&mut b.0, &mut b.1, b.2, t + 1, &wire, 0);
                while !a.1.is_output_reserved(fa) && let Some(ack) = emit(&mut b.0, &mut b.1, t + 2) { input(&mut a.0, &mut a.1, a.2, t + 3, &ack, 0); }
            }
            now = t;
            pump(&mut a, &mut b, &mut now);
            let mut bytes = vec![0; payload.len() + 1];
            assert_eq!((b.1.read(child, &mut bytes).unwrap(), a.1.acknowledged(fa).unwrap()), (payload.len(), payload.len() as u64));
            assert_eq!(&bytes[..payload.len()], &payload[..]);
            let after = a.1.transport_info(fa).unwrap();
            assert_eq!((after.lost, after.retransmitted, after.recovery, charges(&a, fb)), (0, 0, false, before.1));
        }
    }
}
