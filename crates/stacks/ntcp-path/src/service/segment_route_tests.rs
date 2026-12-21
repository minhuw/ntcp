use crate::*;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv6Addr};

fn addr(v: &str) -> ScopedAddress { ScopedAddress::new(v.parse().unwrap(), None).unwrap() }
fn v6(v: &str) -> Ipv6Addr { v.parse().unwrap() }
fn pfx(v: &str, l: u8) -> IpPrefix { IpPrefix::new(v.parse().unwrap(), l).unwrap() }
fn rt(destination: IpPrefix, link: LinkId) -> Route { Route { destination, source: None, dscp: None, link, next_hop: NextHop::OnLink, metric: 0 } }
fn fixture() -> (PathService, LinkId, LinkId, SourceId) {
    let mut s = PathService::new(ContextId::new(1701), Limits { links: 2, sources: 1, source_owners: 1, routes: 4, paths: 4, clients: 4 }, [1; 16]).unwrap();
    let (a, b) = (s.register_link(InterfaceKey(1), 1500).unwrap(), s.register_link(InterfaceKey(2), 9000).unwrap());
    let src = s.register_source(addr("2001:db8:1::1"), a).unwrap();
    (s, a, b, src)
}
fn req(source: SourceId, dst: &str) -> PathRequest { PathRequest { source, destination: addr(dst), dscp: Dscp::new(0).unwrap() } }

//= https://www.rfc-editor.org/rfc/rfc8201#section-5.2
//= type=test
//= reason=Implemented (reclassified from stale pre-T17 exception): PathService PathKey (crates/stacks/ntcp-path/src/service.rs:176-179) qualifies source-routed IPv6 paths by both route (RouteId carrying the owner-configured SRH segment list S1..Sn via PathService::add_segment_route) and forwarding_destination (S1). Distinct SRH segment lists sharing S1 and direct vs SRH routes to the same final destination receive distinct PathIds and isolated PMTU state (verified in crates/stacks/ntcp-path/src/service/segment_route_tests.rs and crates/stacks/ntcp-host/src/tests/segment_routes.rs).
//# For source-routed packets (i.e. packets containing an IPv6 Routing header [RFC8200]),
//# the source route may further qualify the local representation of a path.
#[test]
fn segment_routes_selection_lifecycle_atomicity_and_bounds() {
    let (mut s, link, other, src) = fixture();
    let sr = s.add_segment_route(rt(pfx("2001:db8:d::", 48), link), &[v6("2001:db8:5::1"), v6("2001:db8:6::1")]).unwrap();
    let comp = s.add_route(rt(pfx("2001:db8:5::", 48), other)).unwrap();
    let res = s.resolve(req(src, "2001:db8:d::9")).unwrap();
    let key = res.key();
    assert_eq!((key.route(), key.destination(), key.forwarding_destination(), key.link(), key.next_hop(), res.first_hop_mtu(), s.route_segments(sr).unwrap(), s.route_segments(comp).unwrap().is_empty()),
        (sr, addr("2001:db8:d::9"), addr("2001:db8:5::1"), link, ResolvedNextHop::Address(addr("2001:db8:5::1")), 1500, &[v6("2001:db8:5::1"), v6("2001:db8:6::1")][..], true));
    let direct = s.resolve(req(src, "2001:db8:5::1")).unwrap();
    assert_eq!((direct.key().route(), direct.key().link(), s.resolve_via(req(src, "2001:db8:d::9"), addr("2001:db8:d::9")), s.resolve_via(req(src, "2001:db8:d::9"), addr("2001:db8:d::7"))),
        (comp, other, Ok(res), Err(Error::NoRoute)));
    let (cl, snap) = s.acquire(req(src, "2001:db8:d::9")).unwrap();
    assert_eq!(snap.neighbor(), Some((link, IpAddr::V6(v6("2001:db8:5::1")))));
    s.set_link_mtu(other, 8000).unwrap();
    assert_eq!((snap.key(), s.validate_selection(key).unwrap().key(), s.snapshot(cl).unwrap().status()), (key, key, PathStatus::Valid));

    // Shared S1 isolation & complete IP header lengths.
    let (mut s, link, _, src) = fixture();
    s.add_route(rt(pfx("::", 0), link)).unwrap();
    let a = s.add_segment_route(rt(pfx("2001:db8:a::", 48), link), &[v6("2001:db8:5::1"), v6("2001:db8:7::1")]).unwrap();
    let b = s.add_segment_route(rt(pfx("2001:db8:b::", 48), link), &[v6("2001:db8:5::1"), v6("2001:db8:8::1")]).unwrap();
    let many: Vec<Ipv6Addr> = (1..=MAX_SEGMENTS as u16).map(|i| Ipv6Addr::new(0x2001, 0xdb8, 7, i, 0, 0, 0, 1)).collect();
    s.add_segment_route(rt(pfx("2001:db8:e::", 48), link), &many).unwrap();
    let ((ca, pa), (cb, pb)) = (s.acquire(req(src, "2001:db8:a::1")).unwrap(), s.acquire(req(src, "2001:db8:b::1")).unwrap());
    assert!(pa.key().forwarding_destination() == pb.key().forwarding_destination() && (pa.key().route(), pb.key().route()) == (a, b) && pa.path() != pb.path() && (s.route_segments(a).unwrap()[1], s.route_segments(b).unwrap()[1]) == (v6("2001:db8:7::1"), v6("2001:db8:8::1")));
    for c in [ca, cb] { s.release(c).unwrap(); }
    for (dst, hdr) in [("2001:db8:9::1", 40), ("2001:db8:a::1", 40 + 8 + 16 * 3), ("2001:db8:e::9", 40 + 8 + 16 * 127)] {
        assert_eq!(s.acquire(req(src, dst)).unwrap().1.ip_header_len(), hdr, "{dst}");
    }

    // Replacement, removal, failed replacement atomicity, and bounds/family rejection.
    let (mut s, link, _, src) = fixture();
    let (def, r) = (rt(pfx("2001:db8:d::", 48), link), req(src, "2001:db8:d::9"));
    let old = s.add_segment_route(def, &[v6("2001:db8:5::1")]).unwrap();
    let policy = AdminPolicy { discovery_disabled: true, estimate: None };
    let plan = s.prepare_admin(AdminChange { target: AdminTarget::Route(old), expected: 0, policy }, 0, 600).unwrap();
    s.commit_admin(plan).unwrap();
    let (cl, before) = s.acquire(r).unwrap();
    let other_r = rt(pfx("2001:db8:e::", 48), link);
    let other_id = s.add_route(other_r).unwrap();
    let rev = s.revision();
    assert_eq!((s.replace_route(old, other_r), s.revision(), s.route(old), s.route_segments(old).unwrap(), s.route_administration(old).unwrap().policy, s.snapshot(cl), s.route(other_id)),
        (Err(Error::Duplicate), rev, Ok(def), &[v6("2001:db8:5::1")][..], policy, Ok(before), Ok(other_r)));
    let plain = s.replace_route(old, def).unwrap();
    assert!(s.route_segments(old) == Err(Error::StaleHandle) && s.route_segments(plain).unwrap().is_empty() && s.route_administration(plain).unwrap().policy == policy && matches!(s.snapshot(cl).unwrap().status(), PathStatus::Invalidated(_)));
    let (cl, direct) = s.rebind(cl, r).unwrap();
    assert!(direct.path() != before.path() && direct.key().route() == plain && direct.key().forwarding_destination() == r.destination);
    s.remove_route(plain).unwrap();
    assert_eq!((s.route_segments(plain), s.resolve(r)), (Err(Error::StaleHandle), Err(Error::NoRoute)));
    let sr = s.add_segment_route(def, &[v6("2001:db8:6::1"), v6("2001:db8:7::1")]).unwrap();
    let (_, again) = s.rebind(cl, r).unwrap();
    assert_eq!((again.key().route(), again.key().forwarding_destination()), (sr, addr("2001:db8:6::1")));
    s.remove_route(sr).unwrap();
    assert_eq!((s.route_segments(sr), s.resolve(r)), (Err(Error::StaleHandle), Err(Error::NoRoute)));

    let (mut s, link, _, _) = fixture();
    assert_eq!(MAX_SEGMENTS, 126);
    let id = s.add_segment_route(def, &many).unwrap();
    assert_eq!(s.route_segments(id).unwrap(), &many[..]);
    let mut over = many;
    over.push(v6("2001:db8:200::1"));
    assert_eq!((s.add_segment_route(other_r, &over), s.add_segment_route(rt(pfx("192.0.2.0", 24), link), &[v6("2001:db8:5::1")]), s.add_segment_route(rt(pfx("fe80::", 64), link), &[v6("2001:db8:5::1")]), s.add_segment_route(def, &[v6("2001:db8:9::1")]), s.usage().routes),
        (Err(Error::InvalidArgument), Err(Error::InvalidArgument), Err(Error::InvalidArgument), Err(Error::Duplicate), 1));
}

#[test]
fn resolved_budget_tracks_live_and_uncached_budgets_without_allocating_slots() {
    let mut s = PathService::new(ContextId::new(1702), Limits { links: 2, sources: 2, source_owners: 2, routes: 4, paths: 4, clients: 4 }, [1; 16]).unwrap();
    let link = s.register_link(InterfaceKey(1), 1500).unwrap();
    let src6 = s.register_source(addr("2001:db8:1::1"), link).unwrap();
    let src4 = s.register_source(addr("192.0.2.1"), link).unwrap();
    let r6 = s.add_segment_route(rt(pfx("2001:db8:d::", 48), link), &[v6("2001:db8:5::1"), v6("2001:db8:6::1")]).unwrap();
    let r4 = s.add_route(Route {
        destination: pfx("198.51.100.0", 24), source: None, dscp: None, link,
        next_hop: NextHop::Forwarder(ForwarderId(1)), metric: 0,
    }).unwrap();

    // Uncached resolution must not allocate path slots and reports exact SRH header length & MTU.
    let res6 = s.resolve(req(src6, "2001:db8:d::9")).unwrap();
    let b6 = s.resolved_budget(res6).unwrap();
    assert_eq!((b6.ip_packet_budget, b6.ip_header_len, b6.discovery_disabled, s.usage().paths), (1500, 40 + 8 + 16 * 3, false, 0));

    // Route-level admin disable caps IPv6 at 1280 and IPv4 forwarder route at 576, even uncached.
    let plan6 = s.prepare_admin(AdminChange { target: AdminTarget::Route(r6), expected: 0, policy: AdminPolicy { discovery_disabled: true, estimate: None } }, 10, 600).unwrap();
    s.commit_admin(plan6).unwrap();
    let b6_dis = s.resolved_budget(s.resolve(req(src6, "2001:db8:d::9")).unwrap()).unwrap();
    assert_eq!((b6_dis.ip_packet_budget, b6_dis.ip_header_len, b6_dis.discovery_disabled, s.usage().paths), (1280, 96, true, 0));

    // Cached path with lowered administrative estimate overrides uncached default.
    let (c4, snap4) = s.acquire(req(src4, "198.51.100.9")).unwrap();
    let plan4 = s.prepare_admin(AdminChange { target: AdminTarget::Path(snap4.path()), expected: 0, policy: AdminPolicy { discovery_disabled: false, estimate: Some(80) } }, 20, 600).unwrap();
    s.commit_admin(plan4).unwrap();
    let b4 = s.resolved_budget(s.resolve(req(src4, "198.51.100.9")).unwrap()).unwrap();
    assert_eq!((b4.ip_packet_budget, b4.ip_header_len, b4.discovery_disabled, s.usage().paths), (80, 20, false, 1));
    let plan4_dis = s.prepare_admin(AdminChange { target: AdminTarget::Route(r4), expected: 0, policy: AdminPolicy { discovery_disabled: true, estimate: None } }, 30, 600).unwrap();
    s.commit_admin(plan4_dis).unwrap();
    let b4_dis = s.resolved_budget(s.resolve(req(src4, "198.51.100.9")).unwrap()).unwrap();
    assert_eq!((b4_dis.ip_packet_budget, b4_dis.discovery_disabled), (80, true));
    s.release(c4).unwrap();
}
