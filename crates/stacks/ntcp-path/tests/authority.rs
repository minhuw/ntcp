mod common;
use common::{addr, limits, new_service, pfx, req, route, scoped};
use ntcp_path::*;

fn svc(ctx: u64) -> PathService { new_service(ctx, limits(8, 12)) }

//= https://www.rfc-editor.org/rfc/rfc2474#section-3
//= type=test
//# Six bits of the DS field are used as a codepoint (DSCP) to select the PHB a
//# packet experiences at each node. A two-bit currently unused (CU) field is
//# reserved and its definition and interpretation are outside the scope of
//# this document.
//= https://www.rfc-editor.org/rfc/rfc2474#section-4.1
//= type=test
//# The RECOMMENDED codepoint for the Default PHB is the bit pattern ' 000000';
//# the value '000000' MUST map to a PHB that meets these specifications.
#[test]
fn route_specificity_metrics_shadowing_and_resolved_selection() {
    let mut s = svc(1);
    let (a, b) = (s.register_link(InterfaceKey(4), 9001).unwrap(), s.register_link(InterfaceKey(9), 1500).unwrap());
    let src = s.register_source(addr("192.0.2.1"), a).unwrap();
    let def_id = s.add_route(Route { next_hop: NextHop::Gateway(addr("192.0.2.254")), ..route(a, "0.0.0.0", 0, 100) }).unwrap();
    let r = req(src, "198.51.100.20");
    let old = s.resolve(r).unwrap();
    assert_eq!((old.key().route(), old.first_hop_mtu()), (def_id, 9001));
    let net_id = s.add_route(route(b, "198.51.100.0", 24, 100)).unwrap();
    let net = s.resolve(r).unwrap();
    assert_eq!((s.validate_selection(old.key()), net.key().route(), net.key().link(), net.first_hop_mtu()), (Err(Error::SelectionChanged), net_id, b, 1500));
    let host_id = s.add_route(route(a, "198.51.100.20", 32, 100)).unwrap();
    assert_eq!(s.resolve(r).unwrap().key().route(), host_id);
    s.remove_route(host_id).unwrap();
    assert_eq!(s.resolve(r).unwrap().key(), net.key());
    s.remove_route(net_id).unwrap();
    assert_eq!(s.resolve(r).unwrap().key(), old.key());

    for reverse in [false, true] {
        let mut s = svc(2);
        let (a, b) = (s.register_link(InterfaceKey(1), 1500).unwrap(), s.register_link(InterfaceKey(2), 1492).unwrap());
        let (src, other) = (s.register_source(addr("192.0.2.1"), a).unwrap(), s.register_source(addr("203.0.113.1"), a).unwrap());
        let (broad, cheaper) = (route(a, "0.0.0.0", 0, 100), Route { link: b, metric: 50, ..route(a, "0.0.0.0", 0, 100) });
        for rt in if reverse { [cheaper, broad] } else { [broad, cheaper] } { s.add_route(rt).unwrap(); }
        let r = req(src, "198.51.100.1");
        let init = s.resolve(r).unwrap();
        let src_r = Route { source: Some(pfx("192.0.2.0", 24)), metric: 999, ..broad };
        let src_id = s.add_route(src_r).unwrap();
        let dscp = Dscp::new(46).unwrap();
        let spec = s.add_route(Route { dscp: Some(dscp), link: b, ..src_r }).unwrap();
        assert_eq!((init.key().link(), s.add_route(Route { link: a, ..cheaper }), s.resolve(r).unwrap().key().route(), s.resolve(req(other, "198.51.100.1")).unwrap().key().link(), s.resolve(PathRequest { dscp, ..r }).unwrap().key().route()),
            (b, Err(Error::Duplicate), src_id, b, spec));
        let net = s.add_route(route(a, "198.51.100.0", 24, 100)).unwrap();
        assert_eq!((s.resolve(PathRequest { dscp, ..r }).unwrap().key().route(), s.validate_selection(init.key())), (net, Err(Error::SelectionChanged)));
    }

    // Metric replacement & resolve_via / acquire_resolved / rebind_resolved freshness.
    let mut s = svc(41);
    let (a, b) = (s.register_link(InterfaceKey(4), 1500).unwrap(), s.register_link(InterfaceKey(9), 1400).unwrap());
    let src = s.register_source(addr("192.0.2.1"), a).unwrap();
    let orig = s.add_route(Route { next_hop: NextHop::Gateway(addr("192.0.2.254")), ..route(a, "0.0.0.0", 0, 100) }).unwrap();
    let alt = s.add_route(route(b, "0.0.0.0", 0, 200)).unwrap();
    let (r, via) = (req(src, "198.51.100.20"), addr("198.51.100.20"));
    let resolved = s.resolve_via(r, via).unwrap();
    let (c, snap) = s.acquire_resolved(r, via, resolved).unwrap();
    assert_eq!((snap.key(), s.validate_selection(resolved.key()).unwrap().key()), (resolved.key(), resolved.key()));
    let stale = s.resolve_via(r, via).unwrap();
    let new_alt = s.replace_route(alt, route(b, "0.0.0.0", 0, 10)).unwrap();
    let (c, snap) = s.rebind_resolved(c, r, via, stale).unwrap();
    assert!(s.route(orig).is_ok() && s.route(alt) == Err(Error::StaleHandle) && s.validate_selection(resolved.key()) == Err(Error::SelectionChanged) && (snap.key().route(), snap.key().link()) == (new_alt, b));
    let stale = s.resolve_via(r, via).unwrap();
    s.remove_route(new_alt).unwrap();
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

//= https://www.rfc-editor.org/rfc/rfc4291#section-2.5.6
//= type=test
//# Link-Local addresses are for use on a single link.
#[test]
fn source_ownership_scoped_ipv6_foreign_handles_and_capacity() {
    let mut s = svc(4);
    let (a, b) = (s.register_link(InterfaceKey(1), 1500).unwrap(), s.register_link(InterfaceKey(2), 9001).unwrap());
    let src = s.register_source(addr("192.0.2.1"), a).unwrap();
    let rev = s.revision();
    assert_eq!((s.register_source(addr("192.0.2.1"), b), s.register_source(addr("192.0.2.1"), a), s.usage().sources, s.usage().source_owners), (Ok(src), Ok(src), 1, 2));
    assert!(s.revision() > rev);
    let unrelated = s.register_source(addr("192.0.2.2"), a).unwrap();
    s.add_route(route(b, "0.0.0.0", 0, 100)).unwrap();
    let key = s.resolve(req(src, "198.51.100.1")).unwrap().key();
    assert_eq!((Dscp::new(64), Dscp::from_traffic_class(255).value(), s.remove_source_owner(unrelated, b)), (Err(Error::InvalidArgument), 63, Err(Error::SourceNotOwned)));
    s.remove_link(a).unwrap();
    assert_eq!((s.validate_selection(key).unwrap().key(), s.usage().source_owners), (key, 1));
    s.remove_source_owner(src, b).unwrap();
    assert_eq!((s.validate_selection(key), s.source_address(src)), (Err(Error::StaleHandle), Err(Error::StaleHandle)));
    assert_ne!(s.register_source(addr("192.0.2.1"), b).unwrap(), src);

    // Scoped link-local isolation, neighbor reporting, & global dst via scoped src.
    let mut s = svc(6);
    let (a, b) = (s.register_link(InterfaceKey(1), 1500).unwrap(), s.register_link(InterfaceKey(2), 1280).unwrap());
    let (sa, sb) = (s.register_source(scoped("fe80::1", a), a).unwrap(), s.register_source(scoped("fe80::1", b), b).unwrap());
    assert_ne!(sa, sb);
    for l in [a, b] { s.add_route(route(l, "fe80::", 64, 100)).unwrap(); }
    let ra = PathRequest { source: sa, destination: scoped("fe80::99", a), dscp: Dscp::new(0).unwrap() };
    let (_, ll_snap) = s.acquire(ra).unwrap();
    let (ka, kb) = (ll_snap.key(), s.resolve(PathRequest { source: sb, destination: scoped("fe80::99", b), ..ra }).unwrap().key());
    assert!(ka != kb && ka.link() == a && kb.link() == b && ll_snap.neighbor() == Some((a, "fe80::99".parse().unwrap())) && ka.source_address().zone() == Some(a) && ka.destination().zone() == Some(a));
    assert_eq!((s.resolve(PathRequest { destination: scoped("fe80::99", b), ..ra }), ScopedAddress::new("fe80::99".parse().unwrap(), None), ScopedAddress::new("2001:db8::1".parse().unwrap(), Some(a)), s.register_source(scoped("fe80::1", a), b)),
        (Err(Error::InvalidArgument), Err(Error::InvalidArgument), Err(Error::InvalidArgument), Err(Error::InvalidArgument)));
    let (other_r, rg) = (s.add_route(route(b, "2001:db8::2", 128, 100)).unwrap(), req(sa, "2001:db8::2"));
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

    // Foreign handles, input validation, MTU floors, capacity & limits overflow.
    let (mut a, mut b) = (svc(8), svc(9));
    let (la, lb) = (a.register_link(InterfaceKey(1), 1500).unwrap(), b.register_link(InterfaceKey(1), 1500).unwrap());
    let (sa, sb) = (a.register_source(addr("192.0.2.1"), la).unwrap(), b.register_source(addr("192.0.2.1"), lb).unwrap());
    let rt = a.add_route(route(la, "0.0.0.0", 0, 100)).unwrap();
    let key = a.resolve(req(sa, "198.51.100.1")).unwrap().key();
    assert_eq!((a.remove_link(lb), a.source_address(sb), b.validate_selection(key)), (Err(Error::ForeignContext), Err(Error::ForeignContext), Err(Error::ForeignContext)));
    a.remove_route(rt).unwrap();
    assert_eq!(a.remove_route(rt), Err(Error::StaleHandle));

    let mut s = svc(10);
    let (la, lb) = (s.register_link(InterfaceKey(1), 100_000).unwrap(), s.register_link(InterfaceKey(2), 68).unwrap());
    let (v4, v6) = (s.register_source(addr("192.0.2.1"), la).unwrap(), s.register_source(addr("2001:db8::1"), la).unwrap());
    for bad in ["0.0.0.0", "224.0.0.1", "255.255.255.255", "::", "ff02::1"] { assert_eq!(ScopedAddress::new(bad.parse().unwrap(), None), Err(Error::InvalidArgument)); }
    for (net, len) in [("192.0.2.1", 24), ("192.0.2.0", 0), ("::1", 0), ("0.0.0.0", 33), ("::", 129)] { assert_eq!(IpPrefix::new(net.parse().unwrap(), len), Err(Error::InvalidArgument)); }
    assert_eq!((s.resolve(req(v4, "2001:db8::2")), s.resolve(req(v6, "192.0.2.2")), s.resolve(req(v4, "192.0.2.2")), s.add_route(Route { source: Some(pfx("0.0.0.0", 0)), ..route(la, "::", 0, 100) }), s.add_route(Route { next_hop: NextHop::Gateway(addr("192.0.2.254")), ..route(la, "::", 0, 100) }), s.register_source(addr("2001:db8::2"), lb), s.add_route(route(lb, "::", 0, 100))),
        (Err(Error::InvalidArgument), Err(Error::InvalidArgument), Err(Error::NoRoute), Err(Error::InvalidArgument), Err(Error::InvalidArgument), Err(Error::InvalidArgument), Err(Error::InvalidArgument)));
    let gw = scoped("fe80::ff", la);
    s.add_route(Route { next_hop: NextHop::Gateway(gw), ..route(la, "::", 0, 100) }).unwrap();
    let old = s.resolve(req(v6, "2001:db8:2::9")).unwrap();
    assert_eq!((old.key().next_hop(), old.first_hop_mtu()), (ResolvedNextHop::Address(gw), 100_000));
    s.set_link_mtu(la, 1280).unwrap();
    assert_eq!((s.validate_selection(old.key()).unwrap().first_hop_mtu(), s.set_link_mtu(la, 1279)), (1280, Err(Error::InvalidArgument)));

    let mut s = new_service(12, Limits { links: 2, sources: 1, source_owners: 2, routes: 1, paths: 2, clients: 2 });
    let (la, lb) = (s.register_link(InterfaceKey(1), 1500).unwrap(), s.register_link(InterfaceKey(2), 1492).unwrap());
    for l in [la, lb] { s.register_source(addr("192.0.2.1"), l).unwrap(); }
    let rt = route(la, "0.0.0.0", 0, 100);
    let rid = s.add_route(rt).unwrap();
    let (u, rev) = (s.usage(), s.revision());
    assert_eq!((s.register_link(InterfaceKey(3), 1500), s.register_source(addr("192.0.2.2"), la), s.add_route(Route { metric: 0, ..rt }), s.usage(), s.revision()),
        (Err(Error::Capacity), Err(Error::Capacity), Err(Error::Capacity), u, rev));
    assert_ne!(s.replace_route(rid, Route { link: lb, ..rt }).unwrap(), rid);
    for l in [la, lb] { s.remove_link(l).unwrap(); }
    assert_eq!(s.usage(), Usage { links: 0, sources: 0, source_owners: 0, routes: 0, paths: 0, clients: 0 });
    for lim in [
        Limits { links: usize::MAX, sources: 0, source_owners: 0, routes: 0, paths: 0, clients: 0 },
        Limits { links: 0, sources: usize::MAX, source_owners: 0, routes: 0, paths: 0, clients: 0 },
        Limits { links: 0, sources: 0, source_owners: usize::MAX, routes: 0, paths: 0, clients: 0 },
        Limits { links: 0, sources: 0, source_owners: 0, routes: usize::MAX, paths: 0, clients: 0 },
    ] { assert!(matches!(PathService::new(ContextId::new(15), lim, [1; 16]), Err(Error::Capacity))); }
}
