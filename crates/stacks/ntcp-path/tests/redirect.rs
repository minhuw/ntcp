mod common;
use common::{addr, apply_admin, hop, new_service, req, route, scoped};
use ntcp_path::*;

struct Fix { service: PathService, link: LinkId, default: RouteId, request: PathRequest }
impl Fix {
    fn new(paths: usize) -> Self {
        let mut s = new_service(901, Limits { links: 2, sources: 1, source_owners: 1, routes: 3, paths, clients: paths });
        let link = s.register_link(InterfaceKey(1), 1500).unwrap();
        let src = s.register_source(addr("192.0.2.10"), link).unwrap();
        let default = s.add_route(Route { next_hop: NextHop::Gateway(addr("192.0.2.1")), ..route(link, "0.0.0.0", 0, 0) }).unwrap();
        s.add_route(route(link, "192.0.2.0", 24, 0)).unwrap();
        Self { service: s, link, default, request: req(src, "198.51.100.7") }
    }
    fn hop(&self, r: PathRequest) -> ResolvedNextHop { self.service.resolve(r).unwrap().key().next_hop() }
    fn redir(&mut self, k: PathKey, s: &str, t: &str, tos: bool) -> Result<(), Error> { self.service.redirect(k, addr(s), addr(t), tos) }
    fn install(&mut self) {
        let k = self.service.resolve(self.request).unwrap().key();
        self.redir(k, "192.0.2.1", "192.0.2.2", false).unwrap();
        assert_eq!(self.hop(self.request), hop("192.0.2.2"));
    }
}

#[test]
fn redirect_installation_chaining_tos_eviction_and_events() {
    let mut f = Fix::new(4);
    let (c, before) = f.service.acquire(f.request).unwrap();
    f.service.acknowledge(c, before.stamp()).unwrap();
    let key = before.key();
    assert_eq!((key.next_hop(), before.neighbor()), (hop("192.0.2.1"), Some((f.link, "192.0.2.1".parse().unwrap()))));
    for (s, t) in [("192.0.2.2", "192.0.2.3"), ("192.0.2.1", "192.0.2.10"), ("192.0.2.1", "192.0.2.1")] {
        assert_eq!(f.redir(key, s, t, false), Err(Error::InvalidArgument));
    }
    let rev = f.service.revision();
    f.redir(key, "192.0.2.1", "192.0.2.2", false).unwrap();
    assert!(f.service.revision() > rev && f.service.is_dirty(c).unwrap() && f.service.snapshot(c).unwrap().status() == PathStatus::Invalidated(InvalidationReason::SelectionChanged));
    let (c, after) = f.service.rebind(c, f.request).unwrap();
    let red = after.key();
    assert!(red.next_hop() == hop("192.0.2.2") && red.route() == f.default && red != key && after.neighbor() == Some((f.link, "192.0.2.2".parse().unwrap())));
    assert_eq!((f.hop(PathRequest { destination: addr("203.0.113.9"), ..f.request }), f.redir(key, "192.0.2.1", "192.0.2.2", false)), (hop("192.0.2.1"), Err(Error::SelectionChanged)));
    f.redir(red, "192.0.2.2", "198.51.100.7", false).unwrap();
    let (_, direct) = f.service.rebind(c, f.request).unwrap();
    assert_eq!((direct.key().next_hop(), f.redir(direct.key(), "198.51.100.7", "192.0.2.3", false)), (hop("198.51.100.7"), Err(Error::InvalidArgument)));

    // TOS vs general scoping and shared-target move.
    let mut f = Fix::new(4);
    let marked = PathRequest { dscp: Dscp::new(24).unwrap(), ..f.request };
    let k = f.service.resolve(marked).unwrap().key();
    f.redir(k, "192.0.2.1", "192.0.2.253", true).unwrap();
    let (cm, sm) = f.service.acquire(marked).unwrap();
    f.service.acknowledge(cm, sm.stamp()).unwrap();
    assert_eq!((sm.key().next_hop(), f.hop(f.request), f.redir(f.service.resolve(f.request).unwrap().key(), "192.0.2.253", "192.0.2.252", false)), (hop("192.0.2.253"), hop("192.0.2.1"), Err(Error::InvalidArgument)));
    f.redir(sm.key(), "192.0.2.253", "192.0.2.252", false).unwrap();
    assert_eq!((f.service.is_dirty(cm), f.hop(marked), f.hop(f.request)), (Ok(true), hop("192.0.2.252"), hop("192.0.2.1")));

    let mut f = Fix::new(4);
    for (r, tos) in [(marked, true), (f.request, false)] { let k = f.service.resolve(r).unwrap().key(); f.redir(k, "192.0.2.1", "192.0.2.253", tos).unwrap(); }
    let ((cp, sp), (cm, sm)) = (f.service.acquire(f.request).unwrap(), f.service.acquire(marked).unwrap());
    for (cl, sn) in [(cp, sp), (cm, sm)] { f.service.acknowledge(cl, sn.stamp()).unwrap(); }
    f.redir(sm.key(), "192.0.2.253", "192.0.2.252", false).unwrap();
    assert_eq!((f.service.is_dirty(cp), f.service.is_dirty(cm), f.hop(f.request), f.hop(marked)), (Ok(true), Ok(true), hop("192.0.2.252"), hop("192.0.2.252")));

    // Bounded override eviction drops oldest.
    let mut f = Fix::new(2);
    let dsts = ["198.51.100.1", "198.51.100.2", "198.51.100.3"];
    for d in dsts { let k = f.service.resolve(PathRequest { destination: addr(d), ..f.request }).unwrap().key(); f.redir(k, "192.0.2.1", "192.0.2.2", false).unwrap(); }
    assert_eq!(dsts.map(|d| f.hop(PathRequest { destination: addr(d), ..f.request })), [hop("192.0.2.1"), hop("192.0.2.2"), hop("192.0.2.2")]);

    // End events (replace/remove/neighbor loss/not-router) & exact-path policy carry.
    let mut f = Fix::new(4);
    f.install();
    let def = f.service.route(f.default).unwrap();
    f.default = f.service.replace_route(f.default, def).unwrap();
    assert_eq!(f.hop(f.request), hop("192.0.2.1"));
    f.install();
    f.service.remove_route(f.default).unwrap();
    assert!(f.service.resolve(f.request).is_err());

    let mut f = Fix::new(4);
    for nb in ["192.0.2.2", "192.0.2.1"] {
        f.install();
        assert_eq!((f.service.end_redirects(f.link, addr("192.0.2.9"), NeighborLoss::Unreachable), f.service.end_redirects(f.link, addr(nb), NeighborLoss::Unreachable), f.hop(f.request)), (Ok(0), Ok(1), hop("192.0.2.1")));
    }
    f.install();
    assert!(f.service.redirect_router(f.link, addr("192.0.2.2")));
    f.service.end_redirects(f.link, addr("192.0.2.2"), NeighborLoss::NotRouter).unwrap();
    let k = f.service.resolve(f.request).unwrap().key();
    assert_eq!(k.next_hop(), hop("192.0.2.1"));
    f.redir(k, "192.0.2.1", "198.51.100.7", false).unwrap();
    assert_eq!((f.service.redirect_router(f.link, addr("198.51.100.7")), f.service.end_redirects(f.link, addr("198.51.100.7"), NeighborLoss::NotRouter)), (false, Ok(0)));

    for (lost, loss, ends) in [
        ("192.0.2.1", NeighborLoss::Unreachable, false), ("192.0.2.2", NeighborLoss::Unreachable, true),
        ("192.0.2.3", NeighborLoss::Unreachable, true), ("192.0.2.2", NeighborLoss::NotRouter, false), ("192.0.2.3", NeighborLoss::NotRouter, true),
    ] {
        let mut f = Fix::new(4);
        let m = PathRequest { dscp: Dscp::new(24).unwrap(), ..f.request };
        let k1 = f.service.resolve(m).unwrap().key();
        f.redir(k1, "192.0.2.1", "192.0.2.2", true).unwrap();
        let k2 = f.service.resolve(m).unwrap().key();
        f.redir(k2, "192.0.2.2", "192.0.2.3", false).unwrap();
        let (cl, sn) = f.service.acquire(m).unwrap();
        f.service.acknowledge(cl, sn.stamp()).unwrap();
        assert_eq!((f.service.end_redirects(f.link, addr(lost), loss), f.service.is_dirty(cl), f.hop(m)), (Ok(usize::from(ends)), Ok(ends), hop(if ends { "192.0.2.1" } else { "192.0.2.3" })));
    }
    let mut f = Fix::new(4);
    f.install();
    let first = f.service.resolve(f.request).unwrap().key();
    f.service.end_redirects(f.link, addr("192.0.2.2"), NeighborLoss::Unreachable).unwrap();
    f.install();
    assert!(f.service.resolve(f.request).unwrap().key() != first && f.service.validate_selection(first).is_err());

    let mut f = Fix::new(4);
    let (cl, snap) = f.service.acquire(f.request).unwrap();
    apply_admin(&mut f.service, AdminChange { target: AdminTarget::Path(snap.path()), expected: 0, policy: AdminPolicy { discovery_disabled: false, estimate: Some(1200) } }, 0, 600).unwrap();
    f.redir(f.service.snapshot(cl).unwrap().key(), "192.0.2.1", "192.0.2.2", false).unwrap();
    let (cl, moved) = f.service.rebind(cl, f.request).unwrap();
    assert_eq!((moved.key().next_hop(), moved.pmtu_estimate(), f.service.path_administration(snap.path()).unwrap().policy.is_empty()), (hop("192.0.2.2"), Ok(1200), true));
    f.service.end_redirects(f.link, addr("192.0.2.2"), NeighborLoss::Unreachable).unwrap();
    let (_, back) = f.service.rebind(cl, f.request).unwrap();
    assert_eq!((back.key().next_hop(), back.pmtu_estimate()), (hop("192.0.2.1"), Ok(1200)));
    let def = f.service.route(f.default).unwrap();
    f.service.replace_route(f.default, def).unwrap();
    let (_, rep) = f.service.acquire(f.request).unwrap();
    assert!(f.service.path_administration(rep.path()).unwrap().policy.is_empty());

    // Scoped link-local redirect ownership & neighbor reporting.
    let mut s = new_service(902, Limits { links: 2, sources: 3, source_owners: 3, routes: 1, paths: 4, clients: 4 });
    let (a, b) = (s.register_link(InterfaceKey(1), 1500).unwrap(), s.register_link(InterfaceKey(2), 1500).unwrap());
    let src = s.register_source(addr("2001:db8::10"), a).unwrap();
    s.register_source(scoped("fe80::20", a), a).unwrap();
    s.register_source(scoped("fe80::10", b), b).unwrap();
    let router = scoped("fe80::1", a);
    s.add_route(Route { next_hop: NextHop::Gateway(router), ..route(a, "::", 0, 0) }).unwrap();
    let r = req(src, "2001:db8:1::7");
    let (_, g_snap) = s.acquire(r).unwrap();
    assert_eq!((g_snap.key().destination().zone(), g_snap.neighbor()), (None, Some((a, "fe80::1".parse().unwrap()))));
    for t in [scoped("fe80::20", a), scoped("fe80::10", b)] { assert_eq!(s.redirect(g_snap.key(), router, t, false), Err(Error::InvalidArgument)); }
    assert_eq!(s.redirect(g_snap.key(), router, scoped("fe80::10", a), false), Ok(()));
    let (_, r_snap) = s.acquire(r).unwrap();
    assert_eq!((r_snap.key().next_hop(), r_snap.neighbor()), (ResolvedNextHop::Address(scoped("fe80::10", a)), Some((a, "fe80::10".parse().unwrap()))));
}
