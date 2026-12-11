mod common;
use common::{addr, limits, new_service, pfx, req, route, scoped};
use ntcp_path::*;

fn svc(ctx: u64) -> PathService { new_service(ctx, limits(8, 12)) }

#[test]
fn route_specificity_metrics_and_shadowing() {
    let mut s = svc(1);
    let a = s.register_link(InterfaceKey(4), 9001).unwrap();
    let b = s.register_link(InterfaceKey(9), 1500).unwrap();
    let src = s.register_source(addr("192.0.2.1"), a).unwrap();
    let def_id = s.add_route(Route { next_hop: NextHop::Gateway(addr("192.0.2.254")), ..route(a, "0.0.0.0", 0, 100) }).unwrap();
    let r = req(src, "198.51.100.20");
    let old = s.resolve(r).unwrap();
    assert_eq!((old.key().route(), old.first_hop_mtu()), (def_id, 9001));
    let net_id = s.add_route(route(b, "198.51.100.0", 24, 100)).unwrap();
    assert_eq!(s.validate_selection(old.key()), Err(Error::SelectionChanged));
    let net = s.resolve(r).unwrap();
    assert_eq!((net.key().route(), net.key().link(), net.first_hop_mtu()), (net_id, b, 1500));
    let host_id = s.add_route(route(a, "198.51.100.20", 32, 100)).unwrap();
    assert_eq!(s.resolve(r).unwrap().key().route(), host_id);
    s.remove_route(host_id).unwrap();
    assert_eq!(s.resolve(r).unwrap().key(), net.key());
    s.remove_route(net_id).unwrap();
    assert_eq!(s.resolve(r).unwrap().key(), old.key());

    // Allocation order independence, duplicate rejection, source/DSCP selectors, and metric replacement.
    for reverse in [false, true] {
        let mut s = svc(2);
        let a = s.register_link(InterfaceKey(1), 1500).unwrap();
        let b = s.register_link(InterfaceKey(2), 1492).unwrap();
        let src = s.register_source(addr("192.0.2.1"), a).unwrap();
        let other = s.register_source(addr("203.0.113.1"), a).unwrap();
        let broad = route(a, "0.0.0.0", 0, 100);
        let cheaper = Route { link: b, metric: 50, ..broad };
        for rt in if reverse { [cheaper, broad] } else { [broad, cheaper] } {
            s.add_route(rt).unwrap();
        }
        let r = req(src, "198.51.100.1");
        let init = s.resolve(r).unwrap();
        assert_eq!((init.key().link(), s.add_route(Route { link: a, ..cheaper })), (b, Err(Error::Duplicate)));
        let src_r = Route { source: Some(pfx("192.0.2.0", 24)), metric: 999, ..broad };
        let src_id = s.add_route(src_r).unwrap();
        assert_eq!((s.resolve(r).unwrap().key().route(), s.resolve(req(other, "198.51.100.1")).unwrap().key().link()), (src_id, b));
        let dscp = Dscp::new(46).unwrap();
        let spec = s.add_route(Route { dscp: Some(dscp), link: b, ..src_r }).unwrap();
        assert_eq!((s.resolve(PathRequest { dscp, ..r }).unwrap().key().route(), s.resolve(r).unwrap().key().route()), (spec, src_id));
        let net = s.add_route(route(a, "198.51.100.0", 24, 100)).unwrap();
        assert_eq!((s.resolve(PathRequest { dscp, ..r }).unwrap().key().route(), s.validate_selection(init.key())), (net, Err(Error::SelectionChanged)));
    }
    let mut s = svc(3);
    let a = s.register_link(InterfaceKey(1), 1500).unwrap();
    let b = s.register_link(InterfaceKey(2), 1460).unwrap();
    let src = s.register_source(addr("192.0.2.1"), a).unwrap();
    let orig = s.add_route(route(a, "0.0.0.0", 0, 100)).unwrap();
    let r = req(src, "203.0.113.99");
    let old = s.resolve(r).unwrap().key();
    let alt = s.add_route(route(b, "0.0.0.0", 0, 200)).unwrap();
    assert_eq!(s.validate_selection(old).unwrap().key(), old);
    let new = s.replace_route(alt, route(b, "0.0.0.0", 0, 10)).unwrap();
    assert!(s.route(orig).is_ok() && s.validate_selection(old) == Err(Error::SelectionChanged) && s.resolve(r).unwrap().key().route() == new && s.route(alt) == Err(Error::StaleHandle));
}

#[test]
fn source_ownership_scoped_ipv6_and_identity() {
    let mut s = svc(4);
    let a = s.register_link(InterfaceKey(1), 1500).unwrap();
    let b = s.register_link(InterfaceKey(2), 9001).unwrap();
    let src = s.register_source(addr("192.0.2.1"), a).unwrap();
    let rev = s.revision();
    assert_eq!(s.register_source(addr("192.0.2.1"), b), Ok(src));
    assert_eq!((s.register_source(addr("192.0.2.1"), a), s.usage().sources, s.usage().source_owners), (Ok(src), 1, 2));
    assert!(s.revision() > rev);
    let unrelated = s.register_source(addr("192.0.2.2"), a).unwrap();
    let id = s.add_route(route(b, "0.0.0.0", 0, 100)).unwrap();
    let r = req(src, "198.51.100.1");
    let key = s.resolve(r).unwrap().key();
    for ecn in 0..4 {
        assert_eq!(s.resolve(PathRequest { dscp: Dscp::from_traffic_class(ecn), ..r }).unwrap().key(), key);
    }
    assert_ne!(s.resolve(PathRequest { source: unrelated, ..r }).unwrap().key(), key);
    assert_ne!(s.resolve(req(src, "198.51.100.2")).unwrap().key(), key);
    assert_ne!(s.resolve(PathRequest { dscp: Dscp::new(1).unwrap(), ..r }).unwrap().key(), key);
    assert_eq!((Dscp::new(64), Dscp::from_traffic_class(255).value()), (Err(Error::InvalidArgument), 63));
    assert_eq!(s.remove_source_owner(unrelated, b), Err(Error::SourceNotOwned));
    s.remove_link(a).unwrap();
    assert_eq!((s.validate_selection(key).unwrap().key(), s.usage().source_owners), (key, 1));
    s.remove_source_owner(src, b).unwrap();
    assert_eq!((s.validate_selection(key), s.source_address(src)), (Err(Error::StaleHandle), Err(Error::StaleHandle)));
    assert_ne!(s.register_source(addr("192.0.2.1"), b).unwrap(), src);
    let _ = id;

    // Scoped link-local addresses stay isolated by zone and link.
    let mut s = svc(6);
    let a = s.register_link(InterfaceKey(1), 1500).unwrap();
    let b = s.register_link(InterfaceKey(2), 1280).unwrap();
    let sa = s.register_source(scoped("fe80::1", a), a).unwrap();
    let sb = s.register_source(scoped("fe80::1", b), b).unwrap();
    assert_ne!(sa, sb);
    s.add_route(route(a, "fe80::", 64, 100)).unwrap();
    s.add_route(route(b, "fe80::", 64, 100)).unwrap();
    let ra = PathRequest { source: sa, destination: scoped("fe80::99", a), dscp: Dscp::new(0).unwrap() };
    let ka = s.resolve(ra).unwrap().key();
    let kb = s.resolve(PathRequest { source: sb, destination: scoped("fe80::99", b), ..ra }).unwrap().key();
    assert!(ka != kb && ka.link() == a && kb.link() == b);
    assert_eq!(s.resolve(PathRequest { destination: scoped("fe80::99", b), ..ra }), Err(Error::InvalidArgument));
    assert_eq!(ScopedAddress::new("fe80::99".parse().unwrap(), None), Err(Error::InvalidArgument));
    assert_eq!(ScopedAddress::new("2001:db8::1".parse().unwrap(), Some(a)), Err(Error::InvalidArgument));
    assert_eq!(s.register_source(scoped("fe80::1", a), b), Err(Error::InvalidArgument));
    // Scoped source -> global destination only uses routes on its link.
    let other_r = s.add_route(route(b, "2001:db8::2", 128, 100)).unwrap();
    let rg = req(sa, "2001:db8::2");
    assert_eq!(s.resolve(rg), Err(Error::NoRoute));
    let same_r = s.add_route(route(a, "2001:db8::", 64, 100)).unwrap();
    let (cl, init) = s.acquire(rg).unwrap();
    s.acknowledge(cl, init.stamp()).unwrap();
    s.replace_route(other_r, route(b, "::", 0, 100)).unwrap();
    assert_eq!((s.snapshot(cl), s.is_dirty(cl)), (Ok(init), Ok(false)));
    s.remove_route(same_r).unwrap();
    assert_eq!((s.resolve(rg), s.rebind(cl, rg)), (Err(Error::NoRoute), Err(Error::NoRoute)));
    s.remove_link(a).unwrap();
    assert_eq!((s.validate_selection(ka), s.validate_selection(kb).unwrap().key()), (Err(Error::StaleHandle), kb));
}

#[test]
fn foreign_handles_validation_mtu_capacity_and_resolved_acquisition() {
    let (mut a, mut b) = (svc(8), svc(9));
    let la = a.register_link(InterfaceKey(1), 1500).unwrap();
    let lb = b.register_link(InterfaceKey(1), 1500).unwrap();
    assert_eq!(a.remove_link(lb), Err(Error::ForeignContext));
    let sa = a.register_source(addr("192.0.2.1"), la).unwrap();
    let sb = b.register_source(addr("192.0.2.1"), lb).unwrap();
    assert_eq!(a.source_address(sb), Err(Error::ForeignContext));
    let rt = a.add_route(route(la, "0.0.0.0", 0, 100)).unwrap();
    let key = a.resolve(req(sa, "198.51.100.1")).unwrap().key();
    assert_eq!(b.validate_selection(key), Err(Error::ForeignContext));
    a.remove_route(rt).unwrap();
    assert_eq!(a.remove_route(rt), Err(Error::StaleHandle));

    let mut s = svc(10);
    let la = s.register_link(InterfaceKey(1), 100_000).unwrap();
    let lb = s.register_link(InterfaceKey(2), 68).unwrap();
    let v4 = s.register_source(addr("192.0.2.1"), la).unwrap();
    let v6 = s.register_source(addr("2001:db8::1"), la).unwrap();
    for bad in ["0.0.0.0", "224.0.0.1", "255.255.255.255", "::", "ff02::1"] {
        assert_eq!(ScopedAddress::new(bad.parse().unwrap(), None), Err(Error::InvalidArgument));
    }
    for (net, len) in [("192.0.2.1", 24), ("192.0.2.0", 0), ("::1", 0), ("0.0.0.0", 33), ("::", 129)] {
        assert_eq!(IpPrefix::new(net.parse().unwrap(), len), Err(Error::InvalidArgument));
    }
    assert_eq!((s.resolve(req(v4, "2001:db8::2")), s.resolve(req(v6, "192.0.2.2")), s.resolve(req(v4, "192.0.2.2"))), (Err(Error::InvalidArgument), Err(Error::InvalidArgument), Err(Error::NoRoute)));
    assert_eq!(s.add_route(Route { source: Some(pfx("0.0.0.0", 0)), ..route(la, "::", 0, 100) }), Err(Error::InvalidArgument));
    assert_eq!(s.add_route(Route { next_hop: NextHop::Gateway(addr("192.0.2.254")), ..route(la, "::", 0, 100) }), Err(Error::InvalidArgument));
    assert_eq!(s.register_source(addr("2001:db8::2"), lb), Err(Error::InvalidArgument));
    assert_eq!(s.add_route(route(lb, "::", 0, 100)), Err(Error::InvalidArgument));
    let gw = scoped("fe80::ff", la);
    s.add_route(Route { next_hop: NextHop::Gateway(gw), ..route(la, "::", 0, 100) }).unwrap();
    let old = s.resolve(req(v6, "2001:db8:2::9")).unwrap();
    assert_eq!((old.key().next_hop(), old.first_hop_mtu()), (ResolvedNextHop::Address(gw), 100_000));
    s.set_link_mtu(la, 1280).unwrap();
    assert_eq!((s.validate_selection(old.key()).unwrap().first_hop_mtu(), s.set_link_mtu(la, 1279)), (1280, Err(Error::InvalidArgument)));

    // Capacity transactions & limits overflow.
    let mut s = new_service(12, Limits { links: 2, sources: 1, source_owners: 2, routes: 1, paths: 2, clients: 2 });
    let la = s.register_link(InterfaceKey(1), 1500).unwrap();
    let lb = s.register_link(InterfaceKey(2), 1492).unwrap();
    s.register_source(addr("192.0.2.1"), la).unwrap();
    s.register_source(addr("192.0.2.1"), lb).unwrap();
    let rt = route(la, "0.0.0.0", 0, 100);
    let rid = s.add_route(rt).unwrap();
    let (u, rev) = (s.usage(), s.revision());
    assert_eq!((s.register_link(InterfaceKey(3), 1500), s.register_source(addr("192.0.2.2"), la), s.add_route(Route { metric: 0, ..rt })), (Err(Error::Capacity), Err(Error::Capacity), Err(Error::Capacity)));
    assert_eq!((s.usage(), s.revision()), (u, rev));
    assert_ne!(s.replace_route(rid, Route { link: lb, ..rt }).unwrap(), rid);
    s.remove_link(la).unwrap();
    s.remove_link(lb).unwrap();
    assert_eq!(s.usage(), Usage { links: 0, sources: 0, source_owners: 0, routes: 0, paths: 0, clients: 0 });
    for lim in [
        Limits { links: usize::MAX, sources: 0, source_owners: 0, routes: 0, paths: 0, clients: 0 },
        Limits { links: 0, sources: usize::MAX, source_owners: 0, routes: 0, paths: 0, clients: 0 },
        Limits { links: 0, sources: 0, source_owners: usize::MAX, routes: 0, paths: 0, clients: 0 },
        Limits { links: 0, sources: 0, source_owners: 0, routes: usize::MAX, paths: 0, clients: 0 },
    ] {
        assert!(matches!(PathService::new(ContextId::new(15), lim, [1; 16]), Err(Error::Capacity)));
    }
}

#[test]
fn resolved_selections_are_taken_only_while_unchanged() {
    let mut s = svc(41);
    let a = s.register_link(InterfaceKey(4), 1500).unwrap();
    let b = s.register_link(InterfaceKey(9), 1400).unwrap();
    let src = s.register_source(addr("192.0.2.1"), a).unwrap();
    s.add_route(Route { next_hop: NextHop::Gateway(addr("192.0.2.254")), ..route(a, "0.0.0.0", 0, 100) }).unwrap();
    let r = req(src, "198.51.100.20");
    let via = r.destination;
    let resolved = s.resolve_via(r, via).unwrap();
    let (c, snap) = s.acquire_resolved(r, via, resolved).unwrap();
    assert_eq!(snap.key(), resolved.key());
    let stale = s.resolve_via(r, via).unwrap();
    let shadow = s.add_route(route(b, "198.51.100.0", 24, 100)).unwrap();
    let (c, snap) = s.rebind_resolved(c, r, via, stale).unwrap();
    assert_eq!((snap.key().route(), snap.key().link()), (shadow, b));
    let stale = s.resolve_via(r, via).unwrap();
    s.remove_route(shadow).unwrap();
    let (other, snap) = s.acquire_resolved(r, via, stale).unwrap();
    assert_eq!(snap.key().link(), a);
    let elsewhere = s.resolve_via(req(src, "203.0.113.9"), addr("203.0.113.9")).unwrap();
    let (third, snap) = s.acquire_resolved(r, via, elsewhere).unwrap();
    assert_eq!(snap.key().destination(), r.destination);
    let stale = s.resolve_via(r, via).unwrap();
    s.remove_link(a).unwrap();
    assert_eq!(s.acquire_resolved(r, via, stale).map(|_| ()), Err(Error::StaleHandle));
    for x in [c, other, third] { let _ = s.release(x); }
}
