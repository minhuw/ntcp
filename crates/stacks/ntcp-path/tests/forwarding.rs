mod common;
use common::{addr, new_service, route};
use ntcp_path::*;

#[test]
fn opaque_forwarder_and_source_route_first_hop_qualify_canonical_paths() {
    let mut s = new_service(501, Limits { links: 1, sources: 1, source_owners: 1, routes: 2, paths: 3, clients: 3 });
    let link = s.register_link(InterfaceKey(9), 1500).unwrap();
    let src = s.register_source(addr("192.0.2.1"), link).unwrap();
    let rt = Route { next_hop: NextHop::Forwarder(ForwarderId(17)), ..route(link, "0.0.0.0", 0, 0) };
    let rid = s.add_route(rt).unwrap();
    let r = PathRequest { source: src, destination: addr("198.51.100.8"), dscp: Dscp::new(24).unwrap() };
    let (c, snap) = s.acquire(r).unwrap();
    assert_eq!((snap.key().next_hop(), snap.neighbor()), (ResolvedNextHop::Forwarder(ForwarderId(17)), None));
    s.replace_route(rid, Route { next_hop: NextHop::Forwarder(ForwarderId(18)), ..rt }).unwrap();
    let (_, cur) = s.rebind(c, r).unwrap();
    assert!(s.validate_selection(snap.key()).is_err() && cur.path() != snap.path() && cur.key().next_hop() == ResolvedNextHop::Forwarder(ForwarderId(18)));

    let mut s = new_service(502, Limits { links: 1, sources: 1, source_owners: 1, routes: 2, paths: 4, clients: 4 });
    let link = s.register_link(InterfaceKey(9), 1500).unwrap();
    let src = s.register_source(addr("192.0.2.1"), link).unwrap();
    let rid = s.add_route(route(link, "192.0.2.0", 24, 0)).unwrap();
    let (r, hop) = (PathRequest { source: src, destination: addr("198.51.100.8"), dscp: Dscp::new(24).unwrap() }, addr("192.0.2.254"));
    assert_eq!(s.resolve(r), Err(Error::NoRoute));
    let res = s.resolve_via(r, hop).unwrap();
    let (a, first) = s.acquire_resolved(r, hop, res).unwrap();
    let rb = PathRequest { destination: addr("203.0.113.8"), ..r };
    let (b, second) = s.acquire_resolved(rb, hop, s.resolve_via(rb, hop).unwrap()).unwrap();
    assert!(first.path() != second.path() && first.key().forwarding_destination() == hop && first.key().next_hop() == ResolvedNextHop::Address(hop));
    s.trusted_decrease_with_hold(first.path(), 1200, 600_000_000).unwrap();
    assert_eq!((s.snapshot(a).unwrap().learned_mtu(), s.snapshot(b).unwrap().learned_mtu()), (Some(1200), None));
    s.remove_route(rid).unwrap();
    assert!(s.validate_selection(first.key()).is_err() && s.rebind_resolved(a, r, hop, res).is_err() && s.is_dirty(a).unwrap());
}
