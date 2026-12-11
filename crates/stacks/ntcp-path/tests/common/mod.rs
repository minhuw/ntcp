#![allow(dead_code)]
use ntcp_path::*;

pub fn addr(s: &str) -> ScopedAddress {
    ScopedAddress::new(s.parse().unwrap(), None).unwrap()
}

pub fn scoped(s: &str, link: LinkId) -> ScopedAddress {
    ScopedAddress::new(s.parse().unwrap(), Some(link)).unwrap()
}

pub fn pfx(net: &str, len: u8) -> IpPrefix {
    IpPrefix::new(net.parse().unwrap(), len).unwrap()
}

pub fn route(link: LinkId, net: &str, len: u8, metric: u32) -> Route {
    Route { destination: pfx(net, len), source: None, dscp: None, link, next_hop: NextHop::OnLink, metric }
}

pub fn req(source: SourceId, dst: &str) -> PathRequest {
    PathRequest { source, destination: addr(dst), dscp: Dscp::new(0).unwrap() }
}

pub fn hop(s: &str) -> ResolvedNextHop {
    ResolvedNextHop::Address(addr(s))
}

pub fn limits(paths: usize, clients: usize) -> Limits {
    Limits { links: 4, sources: 6, source_owners: 8, routes: 12, paths, clients }
}

pub fn new_service(ctx: u64, lim: Limits) -> PathService {
    PathService::new(ContextId::new(ctx), lim, [1; 16]).unwrap()
}

pub fn setup_ctx(ctx: u64, paths: usize, clients: usize, ipv6: bool, mtu: u32) -> (PathService, LinkId, RouteId, PathRequest) {
    let mut s = new_service(ctx, limits(paths, clients));
    let link = s.register_link(InterfaceKey(1), mtu).unwrap();
    let src = s.register_source(addr(if ipv6 { "2001:db8::1" } else { "192.0.2.1" }), link).unwrap();
    let rt = s.add_route(route(link, if ipv6 { "::" } else { "0.0.0.0" }, 0, 100)).unwrap();
    let r = req(src, if ipv6 { "2001:db8:1::99" } else { "198.51.100.99" });
    (s, link, rt, r)
}

pub fn setup(paths: usize, clients: usize, ipv6: bool, mtu: u32) -> (PathService, LinkId, RouteId, PathRequest) {
    setup_ctx(100, paths, clients, ipv6, mtu)
}

pub fn clean(s: &mut PathService, c: ClientId) -> PathSnapshot {
    let snap = s.snapshot(c).unwrap();
    s.acknowledge(c, snap.stamp()).unwrap();
    assert_eq!(s.is_dirty(c), Ok(false));
    snap
}

pub fn assert_invalid(s: &PathService, c: ClientId, prev: PathSnapshot, reason: InvalidationReason) -> PathSnapshot {
    let now = s.snapshot(c).unwrap();
    assert_eq!((now.path(), now.key(), now.status(), now.ip_packet_budget(), s.is_dirty(c)), (prev.path(), prev.key(), PathStatus::Invalidated(reason), Err(Error::Invalidated), Ok(true)));
    assert!(now.version() > prev.version());
    now
}

pub fn route_admin(s: &PathService, id: RouteId) -> RouteAdministration {
    s.route_administrations().find(|r| r.route == id).unwrap()
}

pub fn apply_admin(s: &mut PathService, change: AdminChange, now: u64, hold: u64) -> Result<u64, Error> {
    let plan = s.prepare_admin(change, now, hold)?;
    s.commit_admin(plan)?;
    Ok(plan.generation())
}

pub fn disable(estimate: Option<u32>) -> AdminPolicy {
    AdminPolicy { discovery_disabled: true, estimate }
}
