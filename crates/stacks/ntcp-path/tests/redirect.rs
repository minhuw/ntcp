mod common;
use common::{addr, apply_admin, hop, new_service, req, route, scoped};
use ntcp_path::*;

struct Fix {
    service: PathService,
    link: LinkId,
    default: RouteId,
    request: PathRequest,
}

fn fix(paths: usize) -> Fix {
    let mut s = new_service(901, Limits { links: 2, sources: 1, source_owners: 1, routes: 3, paths, clients: paths });
    let link = s.register_link(InterfaceKey(1), 1500).unwrap();
    let src = s.register_source(addr("192.0.2.10"), link).unwrap();
    let default = s.add_route(Route { next_hop: NextHop::Gateway(addr("192.0.2.1")), ..route(link, "0.0.0.0", 0, 0) }).unwrap();
    s.add_route(route(link, "192.0.2.0", 24, 0)).unwrap();
    Fix { service: s, link, default, request: req(src, "198.51.100.7") }
}

#[test]
fn redirect_installation_chaining_tos_and_eviction() {
    let mut f = fix(4);
    let (c, before) = f.service.acquire(f.request).unwrap();
    f.service.acknowledge(c, before.stamp()).unwrap();
    let key = before.key();
    assert_eq!(key.next_hop(), hop("192.0.2.1"));
    for (sender, target) in [("192.0.2.2", "192.0.2.3"), ("192.0.2.1", "192.0.2.10"), ("192.0.2.1", "192.0.2.1")] {
        assert_eq!(f.service.redirect(key, addr(sender), addr(target), false), Err(Error::InvalidArgument));
    }
    let rev = f.service.revision();
    f.service.redirect(key, addr("192.0.2.1"), addr("192.0.2.2"), false).unwrap();
    assert!(f.service.revision() > rev && f.service.is_dirty(c).unwrap());
    assert_eq!(f.service.snapshot(c).unwrap().status(), PathStatus::Invalidated(InvalidationReason::SelectionChanged));
    let (c, after) = f.service.rebind(c, f.request).unwrap();
    let red = after.key();
    assert!(red.next_hop() == hop("192.0.2.2") && red.route() == f.default && red != key);
    assert_eq!(f.service.resolve(PathRequest { destination: addr("203.0.113.9"), ..f.request }).unwrap().key().next_hop(), hop("192.0.2.1"));
    assert_eq!(f.service.redirect(key, addr("192.0.2.1"), addr("192.0.2.2"), false), Err(Error::SelectionChanged));
    f.service.redirect(red, addr("192.0.2.2"), addr("198.51.100.7"), false).unwrap();
    let (_, direct) = f.service.rebind(c, f.request).unwrap();
    assert_eq!(direct.key().next_hop(), hop("198.51.100.7"));
    assert_eq!(f.service.redirect(direct.key(), addr("198.51.100.7"), addr("192.0.2.3"), false), Err(Error::InvalidArgument));

    // Type-of-service vs general redirect scoping.
    let mut f = fix(4);
    let marked = PathRequest { dscp: Dscp::new(24).unwrap(), ..f.request };
    let k = f.service.resolve(marked).unwrap().key();
    f.service.redirect(k, addr("192.0.2.1"), addr("192.0.2.253"), true).unwrap();
    let (cm, sm) = f.service.acquire(marked).unwrap();
    f.service.acknowledge(cm, sm.stamp()).unwrap();
    assert_eq!((sm.key().next_hop(), f.service.resolve(f.request).unwrap().key().next_hop()), (hop("192.0.2.253"), hop("192.0.2.1")));
    assert_eq!(f.service.redirect(f.service.resolve(f.request).unwrap().key(), addr("192.0.2.253"), addr("192.0.2.252"), false), Err(Error::InvalidArgument));
    f.service.redirect(sm.key(), addr("192.0.2.253"), addr("192.0.2.252"), false).unwrap();
    assert!(f.service.is_dirty(cm).unwrap());
    assert_eq!((f.service.resolve(marked).unwrap().key().next_hop(), f.service.resolve(f.request).unwrap().key().next_hop()), (hop("192.0.2.252"), hop("192.0.2.1")));
    // When both flows share the same redirect target, a general redirect from it moves both.
    let mut f = fix(4);
    for (r, tos) in [(marked, true), (f.request, false)] {
        let k = f.service.resolve(r).unwrap().key();
        f.service.redirect(k, addr("192.0.2.1"), addr("192.0.2.253"), tos).unwrap();
    }
    let (cp, sp) = f.service.acquire(f.request).unwrap();
    let (cm, sm) = f.service.acquire(marked).unwrap();
    f.service.acknowledge(cp, sp.stamp()).unwrap();
    f.service.acknowledge(cm, sm.stamp()).unwrap();
    f.service.redirect(sm.key(), addr("192.0.2.253"), addr("192.0.2.252"), false).unwrap();
    assert!(f.service.is_dirty(cp).unwrap() && f.service.is_dirty(cm).unwrap());
    assert_eq!((f.service.resolve(f.request).unwrap().key().next_hop(), f.service.resolve(marked).unwrap().key().next_hop()), (hop("192.0.2.252"), hop("192.0.2.252")));

    // Bounded override eviction drops oldest.
    let mut f = fix(2);
    let dsts = ["198.51.100.1", "198.51.100.2", "198.51.100.3"];
    for d in dsts {
        let k = f.service.resolve(PathRequest { destination: addr(d), ..f.request }).unwrap().key();
        f.service.redirect(k, addr("192.0.2.1"), addr("192.0.2.2"), false).unwrap();
    }
    let hops: Vec<_> = dsts.iter().map(|d| f.service.resolve(PathRequest { destination: addr(d), ..f.request }).unwrap().key().next_hop()).collect();
    assert_eq!(hops, [hop("192.0.2.1"), hop("192.0.2.2"), hop("192.0.2.2")]);
}

#[test]
fn overrides_end_only_by_events_and_carry_exact_path_restrictions() {
    let resolve = |f: &Fix, r| f.service.resolve(r).unwrap().key().next_hop();
    let install = |f: &mut Fix| {
        let k = f.service.resolve(f.request).unwrap().key();
        f.service.redirect(k, addr("192.0.2.1"), addr("192.0.2.2"), false).unwrap();
        assert_eq!(resolve(f, f.request), hop("192.0.2.2"));
    };
    let mut f = fix(4);
    install(&mut f);
    let def = f.service.route(f.default).unwrap();
    f.default = f.service.replace_route(f.default, def).unwrap();
    assert_eq!(resolve(&f, f.request), hop("192.0.2.1"));
    install(&mut f);
    f.service.remove_route(f.default).unwrap();
    assert!(f.service.resolve(f.request).is_err());

    let mut f = fix(4);
    for nb in ["192.0.2.2", "192.0.2.1"] {
        install(&mut f);
        assert_eq!(f.service.end_redirects(f.link, addr("192.0.2.9"), NeighborLoss::Unreachable), Ok(0));
        assert_eq!(f.service.end_redirects(f.link, addr(nb), NeighborLoss::Unreachable), Ok(1));
        assert_eq!(resolve(&f, f.request), hop("192.0.2.1"));
    }
    install(&mut f);
    assert!(f.service.redirect_router(f.link, addr("192.0.2.2")));
    f.service.end_redirects(f.link, addr("192.0.2.2"), NeighborLoss::NotRouter).unwrap();
    assert_eq!(resolve(&f, f.request), hop("192.0.2.1"));
    let k = f.service.resolve(f.request).unwrap().key();
    f.service.redirect(k, addr("192.0.2.1"), addr("198.51.100.7"), false).unwrap();
    assert!(!f.service.redirect_router(f.link, addr("198.51.100.7")));
    assert_eq!(f.service.end_redirects(f.link, addr("198.51.100.7"), NeighborLoss::NotRouter), Ok(0));

    // Moved override tracks new sender/target; re-installing gets a fresh key.
    let marked = |f: &Fix| PathRequest { dscp: Dscp::new(24).unwrap(), ..f.request };
    for (lost, loss, ends) in [
        ("192.0.2.1", NeighborLoss::Unreachable, false),
        ("192.0.2.2", NeighborLoss::Unreachable, true),
        ("192.0.2.3", NeighborLoss::Unreachable, true),
        ("192.0.2.2", NeighborLoss::NotRouter, false),
        ("192.0.2.3", NeighborLoss::NotRouter, true),
    ] {
        let mut f = fix(4);
        let k1 = f.service.resolve(marked(&f)).unwrap().key();
        f.service.redirect(k1, addr("192.0.2.1"), addr("192.0.2.2"), true).unwrap();
        let k2 = f.service.resolve(marked(&f)).unwrap().key();
        f.service.redirect(k2, addr("192.0.2.2"), addr("192.0.2.3"), false).unwrap();
        let (cl, sn) = f.service.acquire(marked(&f)).unwrap();
        f.service.acknowledge(cl, sn.stamp()).unwrap();
        assert_eq!(f.service.end_redirects(f.link, addr(lost), loss), Ok(usize::from(ends)));
        assert_eq!((f.service.is_dirty(cl), resolve(&f, marked(&f))), (Ok(ends), hop(if ends { "192.0.2.1" } else { "192.0.2.3" })));
    }
    let mut f = fix(4);
    install(&mut f);
    let first = f.service.resolve(f.request).unwrap().key();
    f.service.end_redirects(f.link, addr("192.0.2.2"), NeighborLoss::Unreachable).unwrap();
    install(&mut f);
    let again = f.service.resolve(f.request).unwrap().key();
    assert!(again != first && f.service.validate_selection(first).is_err());

    // Exact-path restrictions move across redirect & return, not across route replacement.
    let mut f = fix(4);
    let (cl, snap) = f.service.acquire(f.request).unwrap();
    apply_admin(&mut f.service, AdminChange { target: AdminTarget::Path(snap.path()), expected: 0, policy: AdminPolicy { discovery_disabled: false, estimate: Some(1200) } }, 0, 600).unwrap();
    let restricted = f.service.snapshot(cl).unwrap();
    f.service.redirect(restricted.key(), addr("192.0.2.1"), addr("192.0.2.2"), false).unwrap();
    let (cl, moved) = f.service.rebind(cl, f.request).unwrap();
    assert_eq!((moved.key().next_hop(), moved.pmtu_estimate(), f.service.path_administration(snap.path()).unwrap().policy.is_empty()), (hop("192.0.2.2"), Ok(1200), true));
    f.service.end_redirects(f.link, addr("192.0.2.2"), NeighborLoss::Unreachable).unwrap();
    let (_, back) = f.service.rebind(cl, f.request).unwrap();
    assert_eq!((back.key().next_hop(), back.pmtu_estimate()), (hop("192.0.2.1"), Ok(1200)));
    let def = f.service.route(f.default).unwrap();
    f.service.replace_route(f.default, def).unwrap();
    let (_, rep) = f.service.acquire(f.request).unwrap();
    assert!(f.service.path_administration(rep.path()).unwrap().policy.is_empty());
}

#[test]
fn redirect_target_ownership_is_scoped_to_the_link() {
    let mut s = new_service(902, Limits { links: 2, sources: 3, source_owners: 3, routes: 1, paths: 4, clients: 4 });
    let a = s.register_link(InterfaceKey(1), 1500).unwrap();
    let b = s.register_link(InterfaceKey(2), 1500).unwrap();
    let src = s.register_source(addr("2001:db8::10"), a).unwrap();
    s.register_source(scoped("fe80::20", a), a).unwrap();
    s.register_source(scoped("fe80::10", b), b).unwrap();
    s.add_route(Route { next_hop: NextHop::Gateway(scoped("fe80::1", a)), ..route(a, "::", 0, 0) }).unwrap();
    let r = req(src, "2001:db8:1::7");
    let key = s.resolve(r).unwrap().key();
    let router = scoped("fe80::1", a);
    for target in [scoped("fe80::20", a), scoped("fe80::10", b)] {
        assert_eq!(s.redirect(key, router, target, false), Err(Error::InvalidArgument));
    }
    assert_eq!(s.redirect(key, router, scoped("fe80::10", a), false), Ok(()));
    assert_eq!(s.resolve(r).unwrap().key().next_hop(), ResolvedNextHop::Address(scoped("fe80::10", a)));
}
