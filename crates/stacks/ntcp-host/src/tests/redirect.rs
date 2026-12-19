use super::common::{
    Held, SECOND, STD_UDP, Side, admin_set_path, admin_set_route, apol, drain_nd, gso_cfg,
    icmp_in, input_plain, ip_meta, make_endpoint, na_frame, nb_host, nd_in, nd_packet,
    nd_recv_caps, ns_frame, open_udp, p_snap, pair_with, path_of, reserve, route_of, router_icmp,
    seal_ipv4, snap_of, std_recv_caps, submit_ok, svc, unscoped, write_held,
};
use super::*;
use core::net::Ipv6Addr;
use ntcp_icmp::NeighborAdvertisement;

const OWN: [u8; 6] = [2, 0, 0, 0, 0, 1];
const R1: [u8; 6] = [2, 0, 0, 0, 0, 0x11];
const R2: [u8; 6] = [2, 0, 0, 0, 0, 0x12];
const PEER: [u8; 6] = [2, 0, 0, 0, 0, 0x0d];
fn v4(a: &str) -> IpAddr { a.parse().unwrap() }
fn v6(a: &str) -> Ipv6Addr { a.parse().unwrap() }
fn local4() -> SocketAddr { "192.0.2.1:1000".parse().unwrap() }
fn remote4() -> SocketAddr { "198.51.100.2:8080".parse().unwrap() }
fn local6() -> SocketAddr { "[2001:db8::10]:1000".parse().unwrap() }
fn remote6() -> SocketAddr { "[2001:db8:1::7]:8080".parse().unwrap() }
fn nh_of(s: &Side, id: ConnectionId) -> ResolvedNextHop { snap_of(s, id).key().next_hop() }
fn scoped(s: &Side, a: &str) -> ResolvedNextHop { ResolvedNextHop::Address(ScopedAddress::new(IpAddr::V6(v6(a)), Some(s.2.link())).unwrap()) }
fn hop4(a: &str) -> ResolvedNextHop { ResolvedNextHop::Address(unscoped(v4(a))) }

fn gw_side(id: u64, cfg: &EndpointConfig, gso: bool) -> Side {
    let local = v4("192.0.2.1");
    let (p, l) = managed_limits(cfg, 1, 1, 1, 4, 1).unwrap();
    let (p, l) = managed_udp_limits(p, l, STD_UDP).unwrap();
    let mut host = Host::new(ContextId::new(id), p, l, cfg.connection.timebase, [1; 16]).unwrap();
    let ctx = host.register_link(InterfaceKey(1), 1500, std_recv_caps(), Forwarding::IpNextHop).unwrap();
    host.register_source(unscoped(local), ctx.link()).unwrap();
    for (pfx, len, nh) in [("0.0.0.0", 0, path::NextHop::Gateway(unscoped(v4("192.0.2.254")))), ("192.0.2.0", 24, path::NextHop::OnLink)] {
        host.add_route(path::Route { destination: path::IpPrefix::new(v4(pfx), len).unwrap(), source: None, dscp: None, link: ctx.link(), next_hop: nh, metric: 0 }).unwrap();
    }
    let mut ep = make_endpoint(cfg.clone(), id, local);
    host.attach(&mut ep).unwrap();
    if gso { ep.enable_output_reservations_with_gso(1, ntcp::GsoLimits { max_bytes: 8192, max_segments: 8 }).unwrap(); } else { ep.enable_output_reservations_with_capacity(1).unwrap(); }
    (host, ep, ctx)
}
fn ipv4_conn(id: u64, cfg: &EndpointConfig, dscp: u8) -> (Side, Side, ConnectionId, Vec<u8>) {
    let (mut a, b, cid, _, now) = pair_with(gw_side(id, cfg, false), managed(remote4(), id + 1, cfg.clone()), cfg, dscp, local4(), remote4());
    assert_eq!(nh_of(&a, cid), hop4("192.0.2.254"));
    a.1.write(cid, &[7; 1000]).unwrap();
    let data = emit(&mut a.0, &mut a.1, now + 10).unwrap();
    (a, b, cid, data)
}
fn redirect4(frame: &[u8], code: u8, gw: &str) -> Vec<u8> { let IpAddr::V4(g) = v4(gw) else { panic!() }; router_icmp(frame, (5, code), u32::from(g)) }
fn from_src(mut r: Vec<u8>, src: [u8; 4]) -> Vec<u8> { r[12..16].copy_from_slice(&src); seal_ipv4(&mut r); r }
fn disp4(s: &mut Side, now: u64, r: &[u8]) -> RedirectOutcome { match icmp_in(s, now, r) { IcmpDispatch::Completed(IcmpOutcome::Redirect(o)) => o, other => panic!("{other:?}") } }

fn nd_side_with(id: u64, cfg: &EndpointConfig, out: IcmpOutputLimits, segs: Option<&[Ipv6Addr]>) -> Side {
    let mut host = nb_host(id, cfg, 2, NeighborLimits { entries: 4, pending_packets: 4, addresses: 2, answers: 2 }, NeighborLimits::default(), true, out);
    let ctx = host.register_neighbor_port(InterfaceKey(1), 1500, nd_recv_caps(65575), NdPort { dad_transmits: 0, ..NdPort::new(OWN) }).unwrap();
    let (link, router) = (ctx.link(), ScopedAddress::new(IpAddr::V6(v6("fe80::1")), Some(ctx.link())).unwrap());
    host.add_neighbor_address(link, v6("2001:db8::10")).unwrap();
    let mk = |d, l| path::Route { destination: path::IpPrefix::new(d, l).unwrap(), source: None, dscp: None, link, next_hop: path::NextHop::Gateway(router), metric: 0 };
    if let Some(segs) = segs { host.add_segment_route(mk(remote6().ip(), 128), segs).unwrap(); } else { host.add_route(mk("::".parse().unwrap(), 0)).unwrap(); }
    let mut ep = make_endpoint(cfg.clone(), id, local6().ip());
    host.attach(&mut ep).unwrap(); ep.enable_output_reservations_with_capacity(1).unwrap();
    (host, ep, ctx)
}
fn redirected(s: &mut Side, now: u64, f: &[u8]) -> Result<RedirectOutcome, Error> { match s.0.receive(s.2, now, f, false, &mut [0; 2048])? { Received::Redirect(o) => Ok(o), _ => panic!() } }
fn learn_router(s: &mut Side, router: Ipv6Addr, mac: [u8; 6], now: u64) { assert_eq!(nd_in(&mut s.0, s.2.link(), now, &ns_frame(router, v6("2001:db8::10"), Some(mac))), Ok(true)); }
fn send6(s: &mut Side, now: u64, routed: bool) -> Option<([u8; 6], Vec<u8>)> {
    s.1.on_timeout(now, 32).unwrap();
    let (att, pkt, frame) = if routed {
        let mut tcp = [0; 2048];
        let (poll, att) = s.1.poll_reserved_transmit_with_path_provider(now, &mut tcp, 32, &mut s.0).unwrap();
        let (pkt, att) = (poll.packet.unwrap(), att.unwrap());
        let ctx = s.0.egress_context(&mut s.1, att).unwrap();
        let plan = s.0.header_plan(s.0.egress_snapshot(&ctx).unwrap().key()).unwrap();
        let mut f = vec![0; plan.len + pkt.len]; f[plan.len..].copy_from_slice(&tcp[..pkt.len]);
        ntcp_ip6::encode_tcp_routed(&mut f, pkt, plan.segments, pkt.len).unwrap(); (att, pkt, f)
    } else { selected(&mut s.1, now).unwrap() };
    let ctx = s.0.egress_context(&mut s.1, att).unwrap();
    let NeighborHop::Resolved(mac) = s.0.resolve_neighbor(ctx, Owner::Tcp(pkt.connection.unwrap()), now).unwrap() else { s.1.reject_unsubmitted(att).unwrap(); return None; };
    submit_ok(s, now, att, &frame, 0); s.0.collect(&s.1).unwrap(); Some((mac, frame))
}
fn redirect6(router: Ipv6Addr, target: Ipv6Addr, dst: Ipv6Addr, mac: Option<[u8; 6]>, quoted: Option<&[u8]>) -> Vec<u8> {
    let (own, mut m) = (v6("2001:db8::10"), vec![137, 0, 0, 0, 0, 0, 0, 0]);
    m.extend_from_slice(&target.octets()); m.extend_from_slice(&dst.octets());
    if let Some(mac) = mac { m.extend_from_slice(&[2, 1]); m.extend_from_slice(&mac); }
    if let Some(q) = quoted { let len = q.len() / 8 * 8; m.extend_from_slice(&[4, (1 + len / 8) as u8, 0, 0, 0, 0, 0, 0]); m.extend_from_slice(&q[..len]); }
    let sum = ntcp_icmp::icmpv6_checksum(ip_meta(IpAddr::V6(router), IpAddr::V6(own)), &m).unwrap();
    m[2..4].copy_from_slice(&sum.to_be_bytes());
    nd_packet(router, own, 255, &m)
}
fn ipv6_conn(id: u64) -> (Side, ConnectionId, Vec<u8>) {
    let cfg = config(2);
    let mut a = nd_side_with(id, &cfg, IcmpOutputLimits::default(), None);
    learn_router(&mut a, v6("fe80::1"), R1, 0);
    let cid = a.1.connect_with_path_provider(0, local6(), remote6(), options(&cfg, 0), &mut a.0).unwrap();
    let (mac, syn) = send6(&mut a, 1, false).unwrap();
    assert_eq!((mac, nh_of(&a, cid)), (R1, scoped(&a, "fe80::1")));
    (a, cid, syn)
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc1191#section-6.3
//= type=test
//= reason=T7 PathService invalidates bound paths on route/source/link changes, including shadowing routes, route removal and a source address or egress link that moves to or leaves another interface (ntcp-path tests/lifecycle.rs every_route_mutation_reconsiders_pinned_paths_including_live_shadowed_routes, source_ownership_and_link_deletion_only_revoke_lost_authority, egress_link_removal_and_recreation_never_reuses_a_bound_path). T8 Host rebinds actual native/TUN TCP owners, and T10 Host::service_changes notifies every TCP binding and Host UDP flow of the replacement on the next service pass (a failed rebind stays dirty with bounded backpressure, then converges once the bad route is deleted: failed_client_stays_dirty_while_others_are_served) while the submission barrier refuses held packets the current path no longer carries (dual-family Host and native reservation-race tests). T9 correlation never lets a stale or invalidated path incarnation change an estimate. T18 receives IPv4 and ICMPv6 Redirects, validated against the destination's current first hop, the arrival link and the quoted traffic (the live connection its addresses and ports name, for an IPv4 Redirect only with the quoted sequence in that connection's send window as Linux checks it, or an exact committed submission of a stateless reply or datagram), as bounded overrides beneath the selected administrative route (PathService::redirect); installing or replacing one and each event that ends one (route replacement or removal, link removal, neighbor unreachability, loss of the IPv6 Router flag, eviction) invalidates the affected paths, and Host::service_changes then notifies their TCP and UDP clients (ntcp-path tests/redirect.rs, ntcp-host src/tests/redirect.rs). Namespace evidence (T19, integration/rfc_host redirect cases, IPv4 and IPv6): after a Linux router R1's route to the destination moves to R2 on the shared link, R1's kernel answers the native runtime's next captured submission with a Redirect (its OutRedirects or Icmp6OutRedirects counter rising by the Redirects captured) naming R2 and quoting that submission; the native runtime accepts it, both established TCP flows and a later connection then leave with R2's Ethernet address, ntcp-pathctl shows the replacement path identity, next hop and client membership, a destination outside the Redirect keeps R1, and every stream completes with exact hashes.
//# PMTU estimates may disappear from the routing table if the per-host routes are removed; this can happen in response to an ICMP Redirect message, or because certain routing-table daemons delete old routes after several minutes. Also, on a multi-homed host a topology change may result in the use of a different source interface. When this happens, if the packetization layer is not notified then it may continue to use a cached PMTU value that is now too small. One solution is to notify the packetization layer of a possible PMTU change whenever a Redirect message causes a route change, and whenever a route is simply deleted from the routing table.
//= https://www.rfc-editor.org/rfc/rfc792#section-7
//= type=test
//# Gateway Internet Address
//#
//#    Address of the gateway to which traffic for the network specified in the
//#    internet destination network field of the original datagram's data
//#    should be sent.
fn ipv4_redirects_move_the_destination_and_notify_tcp_and_udp() {
    for code in [1, 0] {
        let (mut a, _b, id, data) = ipv4_conn(600 + u64::from(code) * 2, &config(2), 0);
        let flow = open_udp(&mut a, SocketAddr::new(local4().ip(), 5000), Some(SocketAddr::new(remote4().ip(), 7)), 0);
        let (before, now) = (a.0.udp_path_limits(&a.1, flow, None).unwrap(), 100 * SECOND);
        a.0.refresh(&mut a.1, id).unwrap();
        assert!(a.0.dst_held(&a.1, id) && disp4(&mut a, now, &redirect4(&data, code, "192.0.2.253")) == RedirectOutcome::Installed && !a.0.dst_held(&a.1, id) && svc(&mut a, now).applied == 2);
        let ch = a.0.udp_path_change(flow).unwrap().unwrap();
        let res = |h: &Host, r, d| h.paths().resolve(h.request(local4().ip(), v4(r), None, Dscp::new(d).unwrap()).unwrap()).unwrap().key().next_hop();
        assert!(ch.path != before.path && nh_of(&a, id) == hop4("192.0.2.253") && p_snap(&a, ch.path).key().next_hop() == hop4("192.0.2.253") && (res(&a.0, "198.51.100.2", 46), res(&a.0, "198.51.100.3", 0)) == (hop4("192.0.2.253"), hop4("192.0.2.254")));
    }
}

#[test]
fn ipv4_tos_rejections_restrictions_and_held_output() {
    use RedirectRejection::*;
    let cfg = config(2);
    let (mut a, _b, id, mut data) = ipv4_conn(610, &cfg, 24);
    data[1] = 46 << 2; seal_ipv4(&mut data);
    assert_eq!(disp4(&mut a, SECOND, &redirect4(&data, 3, "192.0.2.253")), RedirectOutcome::Installed);
    svc(&mut a, SECOND);
    let res = |h: &Host, d| h.paths().resolve(h.request(local4().ip(), remote4().ip(), None, Dscp::new(d).unwrap()).unwrap()).unwrap().key().next_hop();
    assert_eq!((nh_of(&a, id), res(&a.0, 24), res(&a.0, 0), res(&a.0, 46)), (hop4("192.0.2.253"), hop4("192.0.2.253"), hop4("192.0.2.254"), hop4("192.0.2.254")));

    let (mut a, _b, id, data) = ipv4_conn(620, &cfg, 0);
    let (rev, mut unk, mut oow) = (a.0.paths().revision(), data.clone(), data.clone());
    (unk[20] ^= 0xff, oow[24] ^= 0x80);
    for (pkt, rej) in [
        (from_src(redirect4(&data, 1, "192.0.2.253"), [192, 0, 2, 250]), NotFirstHop),
        (redirect4(&unk, 1, "192.0.2.253"), Uncorrelated), (redirect4(&oow, 1, "192.0.2.253"), OutOfWindow),
        (redirect4(&data, 1, "203.0.113.1"), Target), (redirect4(&data, 1, "192.0.2.1"), Target), (redirect4(&data, 1, "255.255.255.255"), Target),
    ] { assert_eq!(disp4(&mut a, SECOND, &pkt), RedirectOutcome::Rejected(rej)); }
    assert!(a.0.paths().revision() == rev && a.0.input_icmp(&mut a.1, a.2, SECOND, &redirect4(&data, 4, "192.0.2.253"), None).is_err());
    let r = route_of(&a, id); a.0.replace_route(r, a.0.paths().route(r).unwrap()).unwrap();
    assert_eq!(disp4(&mut a, SECOND, &redirect4(&data, 1, "192.0.2.253")), RedirectOutcome::Rejected(Stale));
    a.1.connect_with_path_provider(2 * SECOND, local4(), "192.0.2.7:8080".parse().unwrap(), options(&cfg, 0), &mut a.0).unwrap();
    svc(&mut a, 2 * SECOND);
    let syn = loop { let f = emit(&mut a.0, &mut a.1, 2 * SECOND + 1).unwrap(); if f[16..20] == [192, 0, 2, 7] { break f; } };
    assert_eq!(disp4(&mut a, 3 * SECOND, &from_src(redirect4(&syn, 1, "192.0.2.253"), [192, 0, 2, 7])), RedirectOutcome::Rejected(NotFirstHop));

    let (mut a, _b, id, data) = ipv4_conn(630, &cfg, 0);
    let (r, p) = (route_of(&a, id), path_of(&a, id));
    admin_set_route(&mut a, SECOND, r, apol(false, Some(1300)));
    admin_set_path(&mut a, SECOND, p, apol(false, Some(1200))).unwrap();
    a.1.on_timeout(5 * SECOND, 32).unwrap();
    let (att, _, frame) = selected(&mut a.1, 5 * SECOND).unwrap();
    let held = a.0.egress_context(&mut a.1, att).unwrap();
    let t = a.0.submission_ticket(&mut a.1, held).unwrap();
    assert_eq!(disp4(&mut a, 5 * SECOND, &redirect4(&data, 1, "192.0.2.253")), RedirectOutcome::Installed);
    let ref_ = a.0.submit(&mut a.1, 5 * SECOND, t, held, &frame, 0, |_| panic!()).unwrap_err();
    assert_eq!(ref_.error, Error::Obsolete); a.0.cancel_submission(ref_.ticket);
    let cur = a.0.egress_context(&mut a.1, att).unwrap();
    let snap = *a.0.egress_snapshot(&cur).unwrap();
    assert_eq!((snap.key().next_hop(), snap.administrative_estimate(), snap.pmtu_estimate()), (hop4("192.0.2.253"), Some(1200), Ok(1200)));
    a.1.reject_unsubmitted(att).unwrap(); a.0.refresh(&mut a.1, id).unwrap();
    let (before, p2) = (a.1.transport_ceilings(id).unwrap().effective_mss, path_of(&a, id));
    admin_set_path(&mut a, 11 * SECOND, p2, apol(false, Some(before as u32 + 40 - 100))).unwrap();
    assert!(!a.0.dst_held(&a.1, id) && a.1.transport_ceilings(id).unwrap().effective_mss <= before - 100);

    for mode in [Held::ZeroCopy, Held::PartialGso] {
        let gcfg = gso_cfg(4);
        let (mut a, _b, id, _, now) = pair_with(gw_side(640 + mode as u64, &gcfg, mode == Held::PartialGso), managed(remote4(), 645, gcfg.clone()), &gcfg, 0, local4(), remote4());
        write_held(&mut a, id, &[7; 6000], mode);
        let (a1, f1, e1, w1) = reserve(&mut a, id, now + 10, mode).unwrap();
        submit_ok(&mut a, now + 10, a1, &f1, e1);
        let (a2, f2, e2, _) = reserve(&mut a, id, now + 12, mode).unwrap();
        let c2 = a.0.egress_context(&mut a.1, a2).unwrap();
        assert_eq!((disp4(&mut a, now + 13, &redirect4(&w1, 1, "192.0.2.253")), a.0.validate_egress(&mut a.1, c2, &f2, e2)), (RedirectOutcome::Installed, Err(Error::Obsolete)));
        let cur = a.0.egress_context(&mut a.1, a2).unwrap();
        assert!(a.0.egress_snapshot(&cur).unwrap().key().next_hop() == hop4("192.0.2.253") && a.0.validate_egress(&mut a.1, cur, &f2, e2).is_ok());
    }
}

//= https://www.rfc-editor.org/rfc/rfc4861#section-8.1
//= type=test
//# A host MUST silently discard any received Redirect message that does not
//# satisfy all of the following validity checks:
//#
//# - IP Source Address is a link-local address. Routers must use their
//#   link-local address as the source for Router Advertisement and Redirect
//#   messages so that hosts can uniquely identify routers.
//# - The IP Hop Limit field has a value of 255, i.e., the packet could not
//#   possibly have been forwarded by a router.
//# - ICMP Checksum is valid.
//# - ICMP Code is 0.
//# - ICMP length (derived from the IP length) is 40 or more octets.
//# - The IP source address of the Redirect is the same as the current
//#   first-hop router for the specified ICMP Destination Address.
//# - The ICMP Destination Address field in the redirect message does not
//#   contain a multicast address.
//# - The ICMP Target Address is either a link-local address (when redirected
//#   to a router) or the same as the ICMP Destination Address (when redirected
//#   to the on-link destination).
//# - All included options have a length that is greater than zero.
#[test]
fn ipv6_redirects_nd_lifecycle_rejections_and_srh() {
    use RedirectRejection::*;
    let (dst, own) = (v6("2001:db8:1::7"), v6("2001:db8::10"));
    // Redirect settles held ICMP output; router redirect with TLLA notifies TCP+UDP; NA Router=false ends override.
    let mut a = nd_side_with(730, &config(2), IcmpOutputLimits { messages: 2, message_bytes: 1280, hop_limit: 64 }, None);
    let link = a.2.link(); learn_router(&mut a, v6("fe80::1"), R1, 0);
    a.0.add_route(path::Route { destination: path::IpPrefix::new("2001:db8:2::".parse().unwrap(), 64).unwrap(), source: None, dscp: None, link, next_hop: path::NextHop::Gateway(ScopedAddress::new(IpAddr::V6(v6("fe80::2")), Some(link)).unwrap()), metric: 0 }).unwrap();
    let id = a.1.connect_with_path_provider(0, local6(), remote6(), options(&config(2), 0), &mut a.0).unwrap();
    let flow = open_udp(&mut a, SocketAddr::new(local6().ip(), 5000), Some(SocketAddr::new(remote6().ip(), 7)), 0);
    let (_, syn) = send6(&mut a, 1, false).unwrap();
    let (peer, mut msg) = (v6("2001:db8:2::5"), [0; 16]);
    let n = ntcp_icmp::encode_echo(ip_meta(IpAddr::V6(peer), IpAddr::V6(own)), ntcp_icmp::EchoKind::Request, 7, 1, &mut msg, 8).unwrap();
    input_plain(&mut a, 2, &nd_packet(peer, own, 255, &msg[..n])).unwrap();
    let drain = |a: &mut Side, t| { let mut s = None; let _ = a.0.icmp_output(t, &mut vec![0; 2048], |e, b| { s = Some((e.link_layer, ntcp_ip6::parse(b).unwrap().ip.destination)); BackendOutcome::Submitted }); s };
    assert_eq!((drain(&mut a, 2), a.0.neighbor(link, v6("fe80::2")), redirected(&mut a, 3, &redirect6(v6("fe80::1"), v6("fe80::2"), dst, Some(R2), Some(&syn)))), (None, Some((NeighborState::Incomplete, None, false)), Ok(RedirectOutcome::Installed)));
    assert_eq!((drain(&mut a, 4), svc(&mut a, 4).applied, nh_of(&a, id)), (Some((Some(R2), IpAddr::V6(peer))), 2, scoped(&a, "fe80::2")));
    let ch_p = a.0.udp_path_change(flow).unwrap().unwrap().path;
    assert_eq!((p_snap(&a, ch_p).key().next_hop(), send6(&mut a, 2 * SECOND, false).unwrap().0), (scoped(&a, "fe80::2"), R2));
    assert_eq!(nd_in(&mut a.0, link, 3 * SECOND, &na_frame(v6("fe80::2"), own, NeighborAdvertisement { router: false, solicited: false, override_: true, target: v6("fe80::2"), target_link_layer: Some(R2) })), Ok(true));
    svc(&mut a, 3 * SECOND); assert_eq!(nh_of(&a, id), scoped(&a, "fe80::1"));

    // Without TLLA -> NS failure ends override; target==dst -> on-link non-router; sender unreachable ends override.
    let (mut a, id, syn) = ipv6_conn(710);
    let link = a.2.link();
    assert_eq!(redirected(&mut a, 2, &redirect6(v6("fe80::1"), v6("fe80::2"), dst, None, Some(&syn))), Ok(RedirectOutcome::Installed));
    svc(&mut a, 3); assert!(send6(&mut a, 2 * SECOND, false).is_none());
    let mut now = 2 * SECOND;
    for _ in 0..3 { drain_nd(&mut a.0, link, now); now += SECOND; }
    a.0.service_neighbors(now); svc(&mut a, now);
    assert_eq!((a.0.neighbor(link, v6("fe80::2")), nh_of(&a, id)), (None, scoped(&a, "fe80::1")));

    let (mut a, id, syn) = ipv6_conn(720);
    assert_eq!(redirected(&mut a, 2, &redirect6(v6("fe80::1"), dst, dst, Some(PEER), Some(&syn))), Ok(RedirectOutcome::Installed));
    svc(&mut a, 3);
    assert_eq!((a.0.neighbor(a.2.link(), dst), nh_of(&a, id), send6(&mut a, 2 * SECOND, false).unwrap().0), (Some((NeighborState::Stale, Some(PEER), false)), ResolvedNextHop::Address(unscoped(IpAddr::V6(dst))), PEER));

    let (mut a, id, syn) = ipv6_conn(780);
    let link = a.2.link();
    assert_eq!(redirected(&mut a, 2, &redirect6(v6("fe80::1"), v6("fe80::2"), dst, Some(R2), Some(&syn))), Ok(RedirectOutcome::Installed));
    svc(&mut a, 3); a.0.refresh(&mut a.1, id).unwrap();
    let mut now = 3;
    while a.0.neighbor(link, v6("fe80::1")).is_some() && now < 30 * SECOND { a.0.service_neighbors(now); drain_nd(&mut a.0, link, now); now += SECOND / 4; }
    svc(&mut a, now);
    assert_eq!((a.0.dst_held(&a.1, id), nh_of(&a, id)), (false, scoped(&a, "fe80::1")));

    // Ignored ND never counted IcmpInvalid; IPv6 rejections + hop-limit + stale + SRH target S1.
    let (mut a, id, syn) = ipv6_conn(730);
    let drops = a.0.drop_counts()[ntcp::DropReason::IcmpInvalid];
    for (k, len) in [(130, 24), (133, 8), (134, 16), (143, 8)] {
        let mut m = vec![0; len]; m[0] = k;
        let sum = ntcp_icmp::icmpv6_checksum(ip_meta(IpAddr::V6(v6("fe80::1")), IpAddr::V6(own)), &m).unwrap();
        m[2..4].copy_from_slice(&sum.to_be_bytes());
        let f = nd_packet(v6("fe80::1"), own, 255, &m);
        assert!(nd_in(&mut a.0, a.2.link(), 5, &f) == Ok(false) && a.0.input_icmp(&mut a.1, a.2, 5, &f, None).is_err());
    }
    assert_eq!(a.0.drop_counts()[ntcp::DropReason::IcmpInvalid], drops);
    let second = a.0.register_neighbor_port(InterfaceKey(2), 1500, nd_recv_caps(65575), NdPort { dad_transmits: 0, ..NdPort::new([2, 0, 0, 0, 0, 2]) }).unwrap();
    let mut unk = syn.clone(); unk[40] ^= 0xff;
    let chk_r = |a: &mut Side, ctx, t, r, f: &[u8]| { let p = ntcp_ip6::parse(f).unwrap(); a.0.redirect_ipv6(ctx, t, r, ntcp_icmp::decode_ipv6_redirect(p.ip, 255, p.payload).unwrap()) };
    for (r, d, q, ctx, rej) in [("fe80::1", dst, None, a.2, NoEvidence), ("fe80::1", dst, Some(&unk[..]), a.2, Uncorrelated), ("fe80::1", v6("2001:db8:1::8"), Some(&syn[..]), a.2, Destination), ("fe80::9", dst, Some(&syn[..]), a.2, NotFirstHop), ("fe80::1", dst, Some(&syn[..]), second, WrongLink)] {
        assert_eq!(chk_r(&mut a, ctx, 2, v6(r), &redirect6(v6(r), v6("fe80::2"), d, Some(R2), q)), Ok(RedirectOutcome::Rejected(rej)));
    }
    let mut fwd = redirect6(v6("fe80::1"), v6("fe80::2"), dst, None, Some(&syn)); fwd[7] = 254;
    let r = route_of(&a, id); a.0.replace_route(r, a.0.paths().route(r).unwrap()).unwrap();
    let c = a.2;
    assert!(nd_in(&mut a.0, c.link(), 2, &fwd).is_err() && chk_r(&mut a, c, 3, v6("fe80::1"), &redirect6(v6("fe80::1"), v6("fe80::2"), dst, Some(R2), Some(&syn))) == Ok(RedirectOutcome::Rejected(Stale)));

    let segs = [v6("2001:db8:5::1"), v6("2001:db8:6::1")];
    let mut a = nd_side_with(740, &config(2), IcmpOutputLimits::default(), Some(&segs));
    learn_router(&mut a, v6("fe80::1"), R1, 0);
    let id = a.1.connect_with_path_provider(0, local6(), remote6(), options(&config(2), 0), &mut a.0).unwrap();
    let (_, syn) = send6(&mut a, 1, true).unwrap();
    assert_eq!((redirected(&mut a, 2, &redirect6(v6("fe80::1"), v6("fe80::2"), dst, Some(R2), Some(&syn))), redirected(&mut a, 3, &redirect6(v6("fe80::1"), v6("fe80::2"), segs[0], Some(R2), Some(&syn)))), (Ok(RedirectOutcome::Rejected(Destination)), Ok(RedirectOutcome::Installed)));
    svc(&mut a, 4); assert_eq!((nh_of(&a, id), send6(&mut a, 2 * SECOND, true).unwrap().0), (scoped(&a, "fe80::2"), R2));
}
