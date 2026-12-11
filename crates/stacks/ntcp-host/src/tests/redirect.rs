use super::common::{
    SECOND, STD_UDP, Side, half_entropy, input_plain, ip_meta, make_endpoint, router_icmp,
    seal_ipv4, std_recv_caps, unscoped,
};
use super::*;
use core::net::Ipv6Addr;
use ntcp_icmp::{NeighborAdvertisement, NeighborSolicitation};
use path::{AdminChange, AdminPolicy, AdminTarget};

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
fn next_hop(s: &Side, id: ConnectionId) -> ResolvedNextHop { s.0.binding(id).unwrap().snapshot.key().next_hop() }
fn scoped(s: &Side, a: &str) -> ResolvedNextHop { ResolvedNextHop::Address(ScopedAddress::new(IpAddr::V6(v6(a)), Some(s.2.link())).unwrap()) }
fn nd_recv() -> ReceiveCapabilities { ReceiveCapabilities { max_ip_packet: 65575, ipv4: Ipv4Receive::Disabled, ipv6: Ipv6Receive::Extensions, gro: false } }

fn gateway_side(id: u64, cfg: &EndpointConfig, gso: bool) -> Side {
    let local = v4("192.0.2.1");
    let (paths, lim) = managed_limits(cfg, 1, 1, 1, 4, 1).unwrap();
    let (paths, lim) = managed_udp_limits(paths, lim, STD_UDP).unwrap();
    let mut host = Host::new(ContextId::new(id), paths, lim, cfg.connection.timebase, [1; 16]).unwrap();
    let ctx = host.register_link(InterfaceKey(1), 1500, std_recv_caps(), Forwarding::IpNextHop).unwrap();
    host.register_source(unscoped(local), ctx.link()).unwrap();
    for (p, len, nh) in [("0.0.0.0", 0, path::NextHop::Gateway(unscoped(v4("192.0.2.254")))), ("192.0.2.0", 24, path::NextHop::OnLink)] {
        host.add_route(path::Route { destination: path::IpPrefix::new(v4(p), len).unwrap(), source: None, dscp: None, link: ctx.link(), next_hop: nh, metric: 0 }).unwrap();
    }
    let mut ep = make_endpoint(cfg.clone(), id, local);
    host.attach(&mut ep).unwrap();
    if gso { ep.enable_output_reservations_with_gso(1, ntcp::GsoLimits { max_bytes: 8192, max_segments: 8 }).unwrap(); }
    else { ep.enable_output_reservations_with_capacity(1).unwrap(); }
    (host, ep, ctx)
}

fn ipv4_connection(id: u64, cfg: &EndpointConfig, dscp: u8) -> (Side, Side, ConnectionId, Vec<u8>) {
    let (mut a, mut b) = (gateway_side(id, cfg, false), managed(remote4(), id + 1, cfg.clone()));
    let l = b.1.listen(remote4(), 2).unwrap();
    let cid = a.1.connect_with_path_provider(0, local4(), remote4(), options(cfg, dscp), &mut a.0).unwrap();
    let mut now = 0;
    pump(&mut a, &mut b, &mut now);
    b.1.accept(l).unwrap();
    assert_eq!(next_hop(&a, cid), ResolvedNextHop::Address(unscoped(v4("192.0.2.254"))));
    a.1.write(cid, &[7; 1000]).unwrap();
    let data = emit(&mut a.0, &mut a.1, now + 10).unwrap();
    (a, b, cid, data)
}

fn redirect4(frame: &[u8], code: u8, gw: &str) -> Vec<u8> {
    let IpAddr::V4(g) = v4(gw) else { panic!() };
    router_icmp(frame, (5, code), u32::from(g))
}
fn from_src(mut r: Vec<u8>, src: [u8; 4]) -> Vec<u8> { r[12..16].copy_from_slice(&src); seal_ipv4(&mut r); r }
fn dispatch(s: &mut Side, now: u64, r: &[u8]) -> RedirectOutcome {
    match s.0.input_icmp(&mut s.1, s.2, now, r, None).unwrap() {
        IcmpDispatch::Completed(IcmpOutcome::Redirect(o)) => o,
        other => panic!("{other:?}"),
    }
}

fn nd_side_with(id: u64, cfg: &EndpointConfig, out: IcmpOutputLimits, segments: Option<&[Ipv6Addr]>) -> Side {
    let (paths, mut lim) = managed_limits(cfg, 2, 2, 2, 3, 0).unwrap();
    lim.neighbors = NeighborLimits { entries: 4, pending_packets: 4, addresses: 2, answers: 2 };
    let (paths, lim) = managed_udp_limits(paths, lim, STD_UDP).unwrap();
    let (paths, lim) = managed_icmp_output_limits(paths, lim, out).unwrap();
    let mut host = Host::new(ContextId::new(id), paths, lim, cfg.connection.timebase, [1; 16]).unwrap();
    host.set_entropy(half_entropy());
    let ctx = host.register_neighbor_port(InterfaceKey(1), 1500, nd_recv(), NdPort { dad_transmits: 0, ..NdPort::new(OWN) }).unwrap();
    let link = ctx.link();
    host.add_neighbor_address(link, v6("2001:db8::10")).unwrap();
    let router = ScopedAddress::new(IpAddr::V6(v6("fe80::1")), Some(link)).unwrap();
    if let Some(segs) = segments {
        host.add_segment_route(path::Route { destination: path::IpPrefix::new(remote6().ip(), 128).unwrap(), source: None, dscp: None, link, next_hop: path::NextHop::Gateway(router), metric: 0 }, segs).unwrap();
    } else {
        host.add_route(path::Route { destination: path::IpPrefix::new("::".parse().unwrap(), 0).unwrap(), source: None, dscp: None, link, next_hop: path::NextHop::Gateway(router), metric: 0 }).unwrap();
    }
    let mut ep = make_endpoint(cfg.clone(), id, local6().ip());
    host.attach(&mut ep).unwrap();
    ep.enable_output_reservations_with_capacity(1).unwrap();
    (host, ep, ctx)
}

fn arriving(src: Ipv6Addr, dst: Ipv6Addr, msg: &[u8]) -> Vec<u8> {
    let mut out = vec![0; 40 + msg.len()];
    out[40..].copy_from_slice(msg);
    ntcp_ip6::encode_datagram(&mut out, ntcp_ip6::Header { ip: ip_meta(IpAddr::V6(src), IpAddr::V6(dst)), hop_limit: 255, dscp: 0, ecn: 0 }, 58, msg.len()).unwrap();
    out
}
fn recv_nd(s: &mut Side, now: u64, f: &[u8]) -> Result<bool, Error> { s.0.receive(s.2, now, f, false, &mut [0; 2048]).map(|r| matches!(r, Received::Neighbor)) }
fn redirected(s: &mut Side, now: u64, f: &[u8]) -> Result<RedirectOutcome, Error> {
    match s.0.receive(s.2, now, f, false, &mut [0; 2048])? { Received::Redirect(o) => Ok(o), _ => panic!() }
}
fn learn_router(s: &mut Side, router: Ipv6Addr, mac: [u8; 6], now: u64) {
    let (target, mut msg) = (v6("2001:db8::10"), [0; 32]);
    let group = ntcp_ethernet::solicited_node(target);
    let len = ntcp_icmp::encode_solicitation(ip_meta(IpAddr::V6(router), IpAddr::V6(group)), NeighborSolicitation { target, source_link_layer: Some(mac) }, &mut msg).unwrap();
    assert_eq!(recv_nd(s, now, &arriving(router, group, &msg[..len])), Ok(true));
}
fn send6(s: &mut Side, now: u64, routed: bool) -> Option<([u8; 6], Vec<u8>)> {
    s.1.on_timeout(now, 32).unwrap();
    let (att, pkt, frame) = if routed {
        let mut tcp = [0; 2048];
        let (poll, att) = s.1.poll_reserved_transmit_with_path_provider(now, &mut tcp, 32, &mut s.0).unwrap();
        let (pkt, att) = (poll.packet.unwrap(), att.unwrap());
        let ctx = s.0.egress_context(&mut s.1, att).unwrap();
        let plan = s.0.header_plan(s.0.egress_snapshot(&ctx).unwrap().key()).unwrap();
        let mut f = vec![0; plan.len + pkt.len];
        f[plan.len..].copy_from_slice(&tcp[..pkt.len]);
        ntcp_ip6::encode_tcp_routed(&mut f, pkt, plan.segments, pkt.len).unwrap();
        (att, pkt, f)
    } else { selected(&mut s.1, now).unwrap() };
    let ctx = s.0.egress_context(&mut s.1, att).unwrap();
    let NeighborHop::Resolved(mac) = s.0.resolve_neighbor(ctx, Owner::Tcp(pkt.connection.unwrap()), now).unwrap() else {
        s.1.reject_unsubmitted(att).unwrap();
        return None;
    };
    let t = s.0.submission_ticket(&mut s.1, ctx).unwrap();
    assert!(s.0.submit(&mut s.1, now, t, ctx, &frame, 0, |_| BackendOutcome::Submitted).unwrap() == Submission::Submitted);
    s.0.collect(&s.1).unwrap();
    Some((mac, frame))
}
fn redirect6(router: Ipv6Addr, target: Ipv6Addr, dst: Ipv6Addr, mac: Option<[u8; 6]>, quoted: Option<&[u8]>) -> Vec<u8> {
    let own = v6("2001:db8::10");
    let mut m = vec![137, 0, 0, 0, 0, 0, 0, 0];
    m.extend_from_slice(&target.octets());
    m.extend_from_slice(&dst.octets());
    if let Some(mac) = mac { m.extend_from_slice(&[2, 1]); m.extend_from_slice(&mac); }
    if let Some(q) = quoted { let len = q.len() / 8 * 8; m.extend_from_slice(&[4, (1 + len / 8) as u8, 0, 0, 0, 0, 0, 0]); m.extend_from_slice(&q[..len]); }
    let sum = ntcp_icmp::icmpv6_checksum(ip_meta(IpAddr::V6(router), IpAddr::V6(own)), &m).unwrap();
    m[2..4].copy_from_slice(&sum.to_be_bytes());
    arriving(router, own, &m)
}
fn ipv6_connection(id: u64) -> (Side, ConnectionId, Vec<u8>) {
    let cfg = config(2);
    let mut a = nd_side_with(id, &cfg, IcmpOutputLimits::default(), None);
    learn_router(&mut a, v6("fe80::1"), R1, 0);
    let cid = a.1.connect_with_path_provider(0, local6(), remote6(), options(&cfg, 0), &mut a.0).unwrap();
    let (mac, syn) = send6(&mut a, 1, false).unwrap();
    assert_eq!((mac, next_hop(&a, cid)), (R1, scoped(&a, "fe80::1")));
    (a, cid, syn)
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc1191#section-6.3
//= type=test
//= reason=T7 PathService invalidates bound paths on route/source/link changes, including shadowing routes, route removal and a source address or egress link that moves to or leaves another interface (ntcp-path tests/lifecycle.rs every_route_mutation_reconsiders_pinned_paths_including_live_shadowed_routes, source_ownership_and_link_deletion_only_revoke_lost_authority, egress_link_removal_and_recreation_never_reuses_a_bound_path). T8 Host rebinds actual native/TUN TCP owners, and T10 Host::service_changes notifies every TCP binding and Host UDP flow of the replacement on the next service pass (a failed rebind stays dirty with bounded backpressure, then converges once the bad route is deleted: failed_client_stays_dirty_while_others_are_served) while the submission barrier refuses held packets the current path no longer carries (dual-family Host and native reservation-race tests). T9 correlation never lets a stale or invalidated path incarnation change an estimate. T18 receives IPv4 and ICMPv6 Redirects, validated against the destination's current first hop, the arrival link and the quoted traffic (the live connection its addresses and ports name, for an IPv4 Redirect only with the quoted sequence in that connection's send window as Linux checks it, or an exact committed submission of a stateless reply or datagram), as bounded overrides beneath the selected administrative route (PathService::redirect); installing or replacing one and each event that ends one (route replacement or removal, link removal, neighbor unreachability, loss of the IPv6 Router flag, eviction) invalidates the affected paths, and Host::service_changes then notifies their TCP and UDP clients (ntcp-path tests/redirect.rs, ntcp-host src/tests/redirect.rs). Namespace evidence (T19, integration/rfc_host redirect cases, IPv4 and IPv6): after a Linux router R1's route to the destination moves to R2 on the shared link, R1's kernel answers the native runtime's next captured submission with a Redirect (its OutRedirects or Icmp6OutRedirects counter rising by the Redirects captured) naming R2 and quoting that submission; the native runtime accepts it, both established TCP flows and a later connection then leave with R2's Ethernet address, ntcp-pathctl shows the replacement path identity, next hop and client membership, a destination outside the Redirect keeps R1, and every stream completes with exact hashes.
//# PMTU estimates may disappear from the routing table if the per-host routes are removed; this can happen in response to an ICMP Redirect message, or because certain routing-table daemons delete old routes after several minutes. Also, on a multi-homed host a topology change may result in the use of a different source interface. When this happens, if the packetization layer is not notified then it may continue to use a cached PMTU value that is now too small. One solution is to notify the packetization layer of a possible PMTU change whenever a Redirect message causes a route change, and whenever a route is simply deleted from the routing table.
fn ipv4_redirects_move_the_destination_and_notify_tcp_and_udp() {
    for code in [1, 0] {
        let (mut a, _b, id, data) = ipv4_connection(600 + u64::from(code) * 2, &config(2), 0);
        let flow = a.0.udp_open(&a.1, SocketAddr::new(local4().ip(), 5000), Some(SocketAddr::new(remote4().ip(), 7)), UdpOptions { dscp: 0, hop_limit: 64 }).unwrap();
        let before = a.0.udp_path_limits(&a.1, flow, None).unwrap();
        let now = 100 * SECOND;
        a.0.refresh(&mut a.1, id).unwrap();
        assert!(a.0.dst_held(&a.1, id));
        assert_eq!(dispatch(&mut a, now, &redirect4(&data, code, "192.0.2.253")), RedirectOutcome::Installed);
        assert!(!a.0.dst_held(&a.1, id));
        assert_eq!((a.0.service_changes(&mut a.1, now).unwrap().applied, a.0.service_changes(&mut a.1, now).unwrap().failed), (2, 0));
        let moved = ResolvedNextHop::Address(unscoped(v4("192.0.2.253")));
        let ch = a.0.udp_path_change(flow).unwrap().unwrap();
        assert!(ch.path != before.path && next_hop(&a, id) == moved && a.0.paths().path_snapshot(ch.path).unwrap().key().next_hop() == moved);
        let res = |h: &Host, r: &str, d: u8| h.paths().resolve(h.request(local4().ip(), v4(r), None, Dscp::new(d).unwrap()).unwrap()).unwrap().key().next_hop();
        assert_eq!((res(&a.0, "198.51.100.2", 46), res(&a.0, "198.51.100.3", 0)), (moved, ResolvedNextHop::Address(unscoped(v4("192.0.2.254")))));
        a.1.on_timeout(now + 5 * SECOND, 32).unwrap();
        let next = emit(&mut a.0, &mut a.1, now + 5 * SECOND).unwrap();
        assert_eq!((&next[16..20], next_hop(&a, id)), (&data[16..20], moved));
    }
}

#[test]
fn ipv4_tos_rejections_and_dscp_redirect_sequences() {
    use RedirectRejection::*;
    let cfg = config(2);
    // ToS redirect uses submission DSCP even if router remarked quoted header.
    let (mut a, _b, id, data) = ipv4_connection(610, &cfg, 24);
    let mut remarked = data.clone();
    remarked[1] = 46 << 2;
    seal_ipv4(&mut remarked);
    assert_eq!(dispatch(&mut a, SECOND, &redirect4(&remarked, 3, "192.0.2.253")), RedirectOutcome::Installed);
    a.0.service_changes(&mut a.1, SECOND).unwrap();
    let moved = ResolvedNextHop::Address(unscoped(v4("192.0.2.253")));
    let res = |h: &Host, d| h.paths().resolve(h.request(local4().ip(), remote4().ip(), None, Dscp::new(d).unwrap()).unwrap()).unwrap().key().next_hop();
    assert_eq!((next_hop(&a, id), res(&a.0, 24), res(&a.0, 0), res(&a.0, 46)), (moved, moved, ResolvedNextHop::Address(unscoped(v4("192.0.2.254"))), ResolvedNextHop::Address(unscoped(v4("192.0.2.254")))));

    // Every IPv4 rejection changes nothing.
    let (mut a, _b, id, data) = ipv4_connection(620, &cfg, 0);
    let rev = a.0.paths().revision();
    assert_eq!(dispatch(&mut a, SECOND, &from_src(redirect4(&data, 1, "192.0.2.253"), [192, 0, 2, 250])), RedirectOutcome::Rejected(NotFirstHop));
    let mut unk = data.clone(); unk[20] ^= 0xff;
    assert_eq!(dispatch(&mut a, SECOND, &redirect4(&unk, 1, "192.0.2.253")), RedirectOutcome::Rejected(Uncorrelated));
    let mut oow = data.clone(); oow[24] ^= 0x80;
    assert_eq!(dispatch(&mut a, SECOND, &redirect4(&oow, 1, "192.0.2.253")), RedirectOutcome::Rejected(OutOfWindow));
    for bad_gw in ["203.0.113.1", "192.0.2.1", "255.255.255.255"] {
        assert_eq!(dispatch(&mut a, SECOND, &redirect4(&data, 1, bad_gw)), RedirectOutcome::Rejected(Target));
    }
    assert!(a.0.paths().revision() == rev && a.0.input_icmp(&mut a.1, a.2, SECOND, &redirect4(&data, 4, "192.0.2.253"), None).is_err());
    let route = a.0.binding(id).unwrap().snapshot.key().route();
    let def = a.0.paths().route(route).unwrap();
    a.0.replace_route(route, def).unwrap();
    assert_eq!(dispatch(&mut a, SECOND, &redirect4(&data, 1, "192.0.2.253")), RedirectOutcome::Rejected(Stale));
    let direct: SocketAddr = "192.0.2.7:8080".parse().unwrap();
    a.1.connect_with_path_provider(2 * SECOND, local4(), direct, options(&cfg, 0), &mut a.0).unwrap();
    a.0.service_changes(&mut a.1, 2 * SECOND).unwrap();
    let syn = loop { let f = emit(&mut a.0, &mut a.1, 2 * SECOND + 1).unwrap(); if f[16..20] == [192, 0, 2, 7] { break f; } };
    for src in [[192, 0, 2, 254], [192, 0, 2, 7]] {
        assert_eq!(dispatch(&mut a, 3 * SECOND, &from_src(redirect4(&syn, 1, "192.0.2.253"), src)), RedirectOutcome::Rejected(NotFirstHop));
    }

    // DSCP redirect sequences (codes 2/3 specific vs 0/1 general).
    for (spec, gen_) in [(2, 1), (3, 0)] {
        let (mut a, mut b) = (gateway_side(660 + u64::from(spec) * 2, &cfg, false), managed(remote4(), 661 + u64::from(spec) * 2, cfg.clone()));
        let l = b.1.listen(remote4(), 2).unwrap();
        let plain = a.1.connect_with_path_provider(0, local4(), remote4(), options(&cfg, 0), &mut a.0).unwrap();
        let marked = a.1.connect_with_path_provider(0, "192.0.2.1:1001".parse().unwrap(), remote4(), options(&cfg, 24), &mut a.0).unwrap();
        let mut now = 0;
        pump(&mut a, &mut b, &mut now);
        b.1.accept(l).unwrap(); b.1.accept(l).unwrap();
        a.1.write(plain, &[7; 1000]).unwrap(); a.1.write(marked, &[8; 1000]).unwrap();
        let mut fs = [None, None];
        while let Some(f) = emit(&mut a.0, &mut a.1, now + 10) { let idx = usize::from(f[1] >> 2 == 24); fs[idx] = Some(f); }
        let [Some(d0), Some(d24)] = fs else { panic!() };
        let hop = |s| ResolvedNextHop::Address(unscoped(v4(s)));
        let st = |a: &Side| (next_hop(a, plain), next_hop(a, marked), a.0.paths().resolve(a.0.request(local4().ip(), remote4().ip(), None, Dscp::new(46).unwrap()).unwrap()).unwrap().key().next_hop());
        assert_eq!(dispatch(&mut a, SECOND, &redirect4(&d24, spec, "192.0.2.253")), RedirectOutcome::Installed);
        a.0.service_changes(&mut a.1, SECOND).unwrap();
        assert_eq!(st(&a), (hop("192.0.2.254"), hop("192.0.2.253"), hop("192.0.2.254")));
        assert!(matches!(dispatch(&mut a, SECOND, &redirect4(&d24, gen_, "192.0.2.252")), RedirectOutcome::Rejected(_)));
        assert_eq!(dispatch(&mut a, 11 * SECOND, &from_src(redirect4(&d24, gen_, "192.0.2.252"), [192, 0, 2, 253])), RedirectOutcome::Installed);
        a.0.service_changes(&mut a.1, 11 * SECOND).unwrap();
        assert_eq!(st(&a), (hop("192.0.2.254"), hop("192.0.2.252"), hop("192.0.2.254")));
        assert_eq!(dispatch(&mut a, 11 * SECOND, &redirect4(&d0, gen_, "192.0.2.251")), RedirectOutcome::Installed);
        a.0.service_changes(&mut a.1, 11 * SECOND).unwrap();
        assert_eq!(st(&a), (hop("192.0.2.251"), hop("192.0.2.252"), hop("192.0.2.251")));
    }
}

#[test]
fn ipv4_redirect_keeps_restrictions_revalidates_held_output_and_admin_lowers() {
    let mut cfg = config(4);
    cfg.connection.pmtud.as_mut().unwrap().initial_search_low = Some(1500);
    // Restrictions preserved + held scalar submission barrier + admin_apply on redirected binding.
    let (mut a, _b, id, data) = ipv4_connection(630, &config(2), 0);
    let (cap, path, route) = (a.0.administration(), a.0.binding(id).unwrap().snapshot.path(), a.0.binding(id).unwrap().snapshot.key().route());
    for (target, est) in [(AdminTarget::Route(route), 1300), (AdminTarget::Path(path), 1200)] {
        let c = a.0.admin_validate(&cap, SECOND, AdminChange { target, expected: 0, policy: AdminPolicy { discovery_disabled: false, estimate: Some(est) } }).unwrap();
        a.0.admin_apply(&cap, &mut a.1, c).unwrap();
    }
    a.1.on_timeout(5 * SECOND, 32).unwrap();
    let (att, _, frame) = selected(&mut a.1, 5 * SECOND).unwrap();
    let held = a.0.egress_context(&mut a.1, att).unwrap();
    let ticket = a.0.submission_ticket(&mut a.1, held).unwrap();
    assert_eq!(dispatch(&mut a, 5 * SECOND, &redirect4(&data, 1, "192.0.2.253")), RedirectOutcome::Installed);
    let ref_ = a.0.submit(&mut a.1, 5 * SECOND, ticket, held, &frame, 0, |_| panic!()).unwrap_err();
    assert_eq!(ref_.error, Error::Obsolete);
    a.0.cancel_submission(ref_.ticket);
    let cur = a.0.egress_context(&mut a.1, att).unwrap();
    let snap = *a.0.egress_snapshot(&cur).unwrap();
    assert_eq!((snap.key().next_hop(), snap.administrative_estimate(), snap.pmtu_estimate()), (ResolvedNextHop::Address(unscoped(v4("192.0.2.253"))), Some(1200), Ok(1200)));
    a.1.reject_unsubmitted(att).unwrap();
    a.1.on_timeout(10 * SECOND, 32).unwrap();
    assert!(emit(&mut a.0, &mut a.1, 10 * SECOND).unwrap().len() <= 1200);
    // Admin downward estimate reaches redirected binding immediately.
    a.0.refresh(&mut a.1, id).unwrap();
    let before = a.1.transport_ceilings(id).unwrap().effective_mss;
    let bpath = a.0.binding(id).unwrap().snapshot.path();
    super::admin::set_estimate(&mut a, &cap, 11 * SECOND, bpath, Some(before as u32 + 40 - 100)).unwrap();
    assert!(!a.0.dst_held(&a.1, id) && a.1.transport_ceilings(id).unwrap().effective_mss <= before - 100);

    // Held shared-payload and software-GSO revalidation across Redirect.
    for gso in [false, true] {
        let (mut a, mut b) = (gateway_side(640 + u64::from(gso) * 10, &cfg, gso), managed(remote4(), 641 + u64::from(gso) * 10, cfg.clone()));
        b.1.listen(remote4(), 2).unwrap();
        let id = a.1.connect_with_path_provider(0, local4(), remote4(), options(&cfg, 0), &mut a.0).unwrap();
        let mut now = 0;
        pump(&mut a, &mut b, &mut now);
        let (first_wire, held_att, held_ctx, held_frame, ext) = if !gso {
            a.1.enable_shared_output(4).unwrap();
            a.1.write_shared(id, ntcp::Payload::from_vec(vec![7; 4000]), false, true, None).unwrap();
            let poll_sh = |a: &mut Side, t| {
                let (mut parts, mut tcp) = (Vec::with_capacity(4), [0; 2048]);
                let (poll, att) = a.1.poll_reserved_transmit_shared_for(t, id, &mut tcp, &mut parts, 32).unwrap();
                let (pkt, att) = (poll.packet.unwrap(), att.unwrap());
                let pl: usize = parts.iter().map(ntcp::Payload::len).sum();
                let hdr = pkt.len - pl;
                let mut f = vec![0; 2108];
                f[20..20 + hdr].copy_from_slice(&tcp[..hdr]);
                let n = ntcp_ip::encode_shared_header(&mut f, pkt, 123, hdr).unwrap();
                f.truncate(n);
                let mut whole = f.clone();
                for p in &parts { whole.extend_from_slice(p.as_slice()); }
                (att, f, pl, whole)
            };
            let (a1, f1, pl1, w1) = poll_sh(&mut a, now + 10);
            let c1 = a.0.egress_context(&mut a.1, a1).unwrap();
            let t1 = a.0.submission_ticket(&mut a.1, c1).unwrap();
            assert!(a.0.submit(&mut a.1, now + 10, t1, c1, &f1, pl1, |_| BackendOutcome::Submitted).unwrap() == Submission::Submitted);
            a.0.collect(&a.1).unwrap();
            let (a2, f2, pl2, _) = poll_sh(&mut a, now + 11);
            let c2 = a.0.egress_context(&mut a.1, a2).unwrap();
            (w1, a2, c2, f2, pl2)
        } else {
            a.1.write(id, &[9; 6000]).unwrap();
            let (a1, _, f1) = selected(&mut a.1, now + 10).unwrap();
            assert!(a.1.transmit_segmentation(a1).is_some());
            let c1 = a.0.egress_context(&mut a.1, a1).unwrap();
            let t1 = a.0.submission_ticket(&mut a.1, c1).unwrap();
            assert!(a.0.submit(&mut a.1, now + 10, t1, c1, &f1, 0, |_| BackendOutcome::Submitted).unwrap() == Submission::Submitted);
            a.0.collect(&a.1).unwrap();
            let (a2, _, f2) = selected(&mut a.1, now + 12).unwrap();
            let c2 = a.0.egress_context(&mut a.1, a2).unwrap();
            (f1, a2, c2, f2, 0)
        };
        assert_eq!(dispatch(&mut a, now + 13, &redirect4(&first_wire, 1, "192.0.2.253")), RedirectOutcome::Installed);
        assert_eq!(a.0.validate_egress(&mut a.1, held_ctx, &held_frame, ext), Err(Error::Obsolete));
        let cur = a.0.egress_context(&mut a.1, held_att).unwrap();
        assert_eq!(a.0.egress_snapshot(&cur).unwrap().key().next_hop(), ResolvedNextHop::Address(unscoped(v4("192.0.2.253"))));
        a.0.validate_egress(&mut a.1, cur, &held_frame, ext).unwrap();
    }
}

#[test]
fn ipv6_redirects_router_destination_held_icmp_and_expiry() {
    let dst = v6("2001:db8:1::7");
    // Redirect settles held ICMP output immediately.
    let mut a = nd_side_with(730, &config(2), IcmpOutputLimits { messages: 2, message_bytes: 1280, hop_limit: 64 }, None);
    let link = a.2.link();
    learn_router(&mut a, v6("fe80::1"), R1, 0);
    a.0.add_route(path::Route {
        destination: path::IpPrefix::new("2001:db8:2::".parse().unwrap(), 64).unwrap(), source: None, dscp: None, link,
        next_hop: path::NextHop::Gateway(ScopedAddress::new(IpAddr::V6(v6("fe80::2")), Some(link)).unwrap()), metric: 0,
    }).unwrap();
    a.1.connect_with_path_provider(0, local6(), remote6(), options(&config(2), 0), &mut a.0).unwrap();
    let (_, syn) = send6(&mut a, 1, false).unwrap();
    let peer = v6("2001:db8:2::5");
    let mut msg = [0; 16];
    let n = ntcp_icmp::encode_echo(ip_meta(IpAddr::V6(peer), IpAddr::V6(v6("2001:db8::10"))), ntcp_icmp::EchoKind::Request, 7, 1, &mut msg, 8).unwrap();
    input_plain(&mut a, 2, &arriving(peer, v6("2001:db8::10"), &msg[..n])).unwrap();
    let drain = |a: &mut Side, t| {
        let mut sent = None;
        let _ = a.0.icmp_output(t, &mut vec![0; 2048], |e, b| { sent = Some((e.link_layer, ntcp_ip6::parse(b).unwrap().ip.destination)); BackendOutcome::Submitted });
        sent
    };
    assert_eq!((drain(&mut a, 2), a.0.neighbor(link, v6("fe80::2"))), (None, Some((NeighborState::Incomplete, None, false))));
    assert_eq!(redirected(&mut a, 3, &redirect6(v6("fe80::1"), v6("fe80::2"), dst, Some(R2), Some(&syn))), Ok(RedirectOutcome::Installed));
    assert_eq!((a.0.neighbor(link, v6("fe80::2")), drain(&mut a, 4)), (Some((NeighborState::Stale, Some(R2), true)), Some((Some(R2), IpAddr::V6(peer)))));

    // Router redirect with TLLA -> TCP+UDP notify -> NA Router=false ends override.
    let (mut a, id, syn) = ipv6_connection(700);
    let flow = a.0.udp_open(&a.1, SocketAddr::new(local6().ip(), 5000), Some(SocketAddr::new(remote6().ip(), 7)), UdpOptions { dscp: 0, hop_limit: 64 }).unwrap();
    assert_eq!(redirected(&mut a, 2, &redirect6(v6("fe80::1"), v6("fe80::2"), dst, Some(R2), Some(&syn))), Ok(RedirectOutcome::Installed));
    assert_eq!((a.0.service_changes(&mut a.1, 3).unwrap().applied, next_hop(&a, id)), (2, scoped(&a, "fe80::2")));
    let ch_path = a.0.udp_path_change(flow).unwrap().unwrap().path;
    assert_eq!(a.0.paths().path_snapshot(ch_path).unwrap().key().next_hop(), scoped(&a, "fe80::2"));
    assert_eq!(send6(&mut a, 2 * SECOND, false).unwrap().0, R2);
    let mut na_buf = [0; 32];
    let n = ntcp_icmp::encode_advertisement(ip_meta(IpAddr::V6(v6("fe80::2")), IpAddr::V6(v6("2001:db8::10"))), NeighborAdvertisement { router: false, solicited: false, override_: true, target: v6("fe80::2"), target_link_layer: Some(R2) }, &mut na_buf).unwrap();
    assert_eq!(recv_nd(&mut a, 3 * SECOND, &arriving(v6("fe80::2"), v6("2001:db8::10"), &na_buf[..n])), Ok(true));
    a.0.service_changes(&mut a.1, 3 * SECOND).unwrap();
    assert_eq!(next_hop(&a, id), scoped(&a, "fe80::1"));

    // Without TLLA -> Incomplete router -> resolution failure ends override; target==dst -> on-link non-router.
    let (mut a, id, syn) = ipv6_connection(710);
    let link = a.2.link();
    assert_eq!(redirected(&mut a, 2, &redirect6(v6("fe80::1"), v6("fe80::2"), dst, None, Some(&syn))), Ok(RedirectOutcome::Installed));
    a.0.service_changes(&mut a.1, 3).unwrap();
    assert!(send6(&mut a, 2 * SECOND, false).is_none() && a.0.neighbor(link, v6("fe80::2")) == Some((NeighborState::Incomplete, None, true)));
    let (mut now, mut out) = (2 * SECOND, [0; 128]);
    for _ in 0..3 {
        while let Some(tx) = a.0.neighbor_output(link, now, &mut out).unwrap() { a.0.complete_neighbor_output(tx.ticket, BackendOutcome::Submitted, now).unwrap(); }
        now += SECOND;
    }
    a.0.service_neighbors(now);
    a.0.service_changes(&mut a.1, now).unwrap();
    assert_eq!((a.0.neighbor(link, v6("fe80::2")), next_hop(&a, id)), (None, scoped(&a, "fe80::1")));

    let (mut a, id, syn) = ipv6_connection(720);
    assert_eq!(redirected(&mut a, 2, &redirect6(v6("fe80::1"), dst, dst, Some(PEER), Some(&syn))), Ok(RedirectOutcome::Installed));
    a.0.service_changes(&mut a.1, 3).unwrap();
    assert_eq!((a.0.neighbor(a.2.link(), dst), next_hop(&a, id), send6(&mut a, 2 * SECOND, false).unwrap().0), (Some((NeighborState::Stale, Some(PEER), false)), ResolvedNextHop::Address(unscoped(IpAddr::V6(dst))), PEER));

    // Sender unreachable ends override.
    let (mut a, id, syn) = ipv6_connection(780);
    let link = a.2.link();
    assert_eq!(redirected(&mut a, 2, &redirect6(v6("fe80::1"), v6("fe80::2"), dst, Some(R2), Some(&syn))), Ok(RedirectOutcome::Installed));
    a.0.service_changes(&mut a.1, 3).unwrap();
    a.0.refresh(&mut a.1, id).unwrap();
    let mut now = 3;
    while a.0.neighbor(link, v6("fe80::1")).is_some() && now < 30 * SECOND {
        a.0.service_neighbors(now);
        while let Some(tx) = a.0.neighbor_output(link, now, &mut out).unwrap() { a.0.complete_neighbor_output(tx.ticket, BackendOutcome::Submitted, now).unwrap(); }
        now += SECOND / 4;
    }
    a.0.service_changes(&mut a.1, now).unwrap();
    assert_eq!((a.0.neighbor(link, v6("fe80::1")), a.0.dst_held(&a.1, id), next_hop(&a, id)), (None, false, scoped(&a, "fe80::1")));
}

#[test]
fn ipv6_nd_ignored_rejections_sequences_srh_and_per_link_ownership() {
    use RedirectRejection::*;
    let (dst, own) = (v6("2001:db8:1::7"), v6("2001:db8::10"));
    // ND consumed/ignored never counted IcmpInvalid.
    let (mut a, _, syn) = ipv6_connection(720);
    let drops = a.0.drop_counts();
    let redir = redirect6(v6("fe80::1"), v6("fe80::2"), dst, Some(R2), Some(&syn));
    assert_eq!(redirected(&mut a, 2, &redir), Ok(RedirectOutcome::Installed));
    let mut na_buf = [0; 32];
    let n = ntcp_icmp::encode_advertisement(ip_meta(IpAddr::V6(v6("fe80::2")), IpAddr::V6(own)), NeighborAdvertisement { router: true, solicited: false, override_: true, target: v6("fe80::2"), target_link_layer: Some(R2) }, &mut na_buf).unwrap();
    let adv = arriving(v6("fe80::2"), own, &na_buf[..n]);
    assert_eq!(recv_nd(&mut a, 3, &adv), Ok(true));
    learn_router(&mut a, v6("fe80::1"), R1, 4);
    assert_eq!(a.0.drop_counts(), drops);
    for (kind, len) in [(130, 24), (131, 24), (132, 24), (133, 8), (134, 16), (143, 8)] {
        let mut m = vec![0; len]; m[0] = kind;
        let sum = ntcp_icmp::icmpv6_checksum(ip_meta(IpAddr::V6(v6("fe80::1")), IpAddr::V6(own)), &m).unwrap();
        m[2..4].copy_from_slice(&sum.to_be_bytes());
        let f = arriving(v6("fe80::1"), own, &m);
        assert!(recv_nd(&mut a, 5, &f) == Ok(false) && a.0.input_icmp(&mut a.1, a.2, 5, &f, None).map(|_| ()) == Err(Error::Unsupported));
    }
    for f in [&adv, &redir] { assert_eq!(a.0.input_icmp(&mut a.1, a.2, 6, f, None).map(|_| ()), Err(Error::Unsupported)); }
    assert_eq!((a.0.drop_counts().total() - drops.total(), a.0.drop_counts()[ntcp::DropReason::IcmpInvalid]), (8, 0));

    // Rejections + stale generation.
    let (mut a, id, syn) = ipv6_connection(730);
    let second = a.0.register_neighbor_port(InterfaceKey(2), 1500, nd_recv(), NdPort { dad_transmits: 0, ..NdPort::new([2, 0, 0, 0, 0, 2]) }).unwrap();
    let mut unk = syn.clone(); unk[40] ^= 0xff;
    let rev = a.0.paths().revision();
    for (r, t, d, q, ctx, rej) in [
        ("fe80::1", "fe80::2", dst, None, a.2, NoEvidence),
        ("fe80::1", "fe80::2", dst, Some(&unk[..]), a.2, Uncorrelated),
        ("fe80::1", "fe80::2", v6("2001:db8:1::8"), Some(&syn[..]), a.2, Destination),
        ("fe80::9", "fe80::2", dst, Some(&syn[..]), a.2, NotFirstHop),
        ("fe80::1", "fe80::2", dst, Some(&syn[..]), second, WrongLink),
    ] {
        let f = redirect6(v6(r), v6(t), d, Some(R2), q);
        let p = ntcp_ip6::parse(&f).unwrap();
        let dec = ntcp_icmp::decode_ipv6_redirect(p.ip, 255, p.payload).unwrap();
        assert_eq!(a.0.redirect_ipv6(ctx, 2, v6(r), dec), Ok(RedirectOutcome::Rejected(rej)));
    }
    assert_eq!(a.0.paths().revision(), rev);
    let mut fwd = redirect6(v6("fe80::1"), v6("fe80::2"), dst, None, Some(&syn)); fwd[7] = 254;
    assert!(recv_nd(&mut a, 2, &fwd).is_err());
    let route = a.0.binding(id).unwrap().snapshot.key().route();
    let def = a.0.paths().route(route).unwrap();
    a.0.replace_route(route, def).unwrap();
    let f = redirect6(v6("fe80::1"), v6("fe80::2"), dst, Some(R2), Some(&syn));
    let p = ntcp_ip6::parse(&f).unwrap();
    assert_eq!(a.0.redirect_ipv6(a.2, 3, v6("fe80::1"), ntcp_icmp::decode_ipv6_redirect(p.ip, 255, p.payload).unwrap()), Ok(RedirectOutcome::Rejected(Stale)));

    // Segment route forwarding destination is first segment S1.
    let segs = [v6("2001:db8:5::1"), v6("2001:db8:6::1")];
    let mut a = nd_side_with(740, &config(2), IcmpOutputLimits::default(), Some(&segs));
    learn_router(&mut a, v6("fe80::1"), R1, 0);
    let id = a.1.connect_with_path_provider(0, local6(), remote6(), options(&config(2), 0), &mut a.0).unwrap();
    let (mac, syn) = send6(&mut a, 1, true).unwrap();
    assert_eq!((mac, &syn[24..40]), (R1, &segs[0].octets()[..]));
    assert_eq!(redirected(&mut a, 2, &redirect6(v6("fe80::1"), v6("fe80::2"), dst, Some(R2), Some(&syn))), Ok(RedirectOutcome::Rejected(Destination)));
    assert_eq!(redirected(&mut a, 3, &redirect6(v6("fe80::1"), v6("fe80::2"), segs[0], Some(R2), Some(&syn))), Ok(RedirectOutcome::Installed));
    a.0.service_changes(&mut a.1, 4).unwrap();
    assert_eq!((next_hop(&a, id), send6(&mut a, 2 * SECOND, true).unwrap().0), (scoped(&a, "fe80::2"), R2));

    // Chained redirects follow current first hop; target ownership is per-link.
    let (mut a, id, syn) = ipv6_connection(750);
    assert_eq!(redirected(&mut a, 2, &redirect6(v6("fe80::1"), v6("fe80::2"), dst, Some(R2), Some(&syn))), Ok(RedirectOutcome::Installed));
    a.0.service_changes(&mut a.1, 3).unwrap();
    assert_eq!(redirected(&mut a, 2 * SECOND + 1, &redirect6(v6("fe80::1"), v6("fe80::3"), dst, None, Some(&syn))), Ok(RedirectOutcome::Rejected(NotFirstHop)));
    assert_eq!(redirected(&mut a, 2 * SECOND + 2, &redirect6(v6("fe80::2"), v6("fe80::3"), dst, None, Some(&syn))), Ok(RedirectOutcome::Installed));
    a.0.service_changes(&mut a.1, 2 * SECOND + 3).unwrap();
    assert_eq!(next_hop(&a, id), scoped(&a, "fe80::3"));

    let (mut a, _, syn) = ipv6_connection(760);
    a.0.add_neighbor_address(a.2.link(), v6("fe80::10")).unwrap();
    assert_eq!(redirected(&mut a, 2, &redirect6(v6("fe80::1"), v6("fe80::10"), dst, Some(R2), Some(&syn))), Ok(RedirectOutcome::Rejected(Target)));
    let (mut a, id, syn) = ipv6_connection(770);
    let other = a.0.register_neighbor_port(InterfaceKey(2), 1500, nd_recv(), NdPort { dad_transmits: 0, ..NdPort::new([2, 0, 0, 0, 0, 2]) }).unwrap();
    a.0.add_neighbor_address(other.link(), v6("fe80::10")).unwrap();
    assert_eq!(redirected(&mut a, 2, &redirect6(v6("fe80::1"), v6("fe80::10"), dst, Some(R2), Some(&syn))), Ok(RedirectOutcome::Installed));
    a.0.service_changes(&mut a.1, 3).unwrap();
    assert_eq!(next_hop(&a, id), scoped(&a, "fe80::10"));
}
