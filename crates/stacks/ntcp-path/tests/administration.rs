mod common;
use common::{addr, apply_admin, disable, new_service, pfx, req, route, route_admin, setup_ctx};
use ntcp_path::*;

struct Fix { service: PathService, link: LinkId, route: RouteId, request: PathRequest, ipv6: bool }
impl Fix {
    fn new(ctx: u64, ipv6: bool, paths: usize) -> Self {
        let (service, link, route, request) = setup_ctx(ctx, paths, 4, ipv6, 1500);
        Self { service, link, route, request, ipv6 }
    }
    fn other(&self, last: u8) -> PathRequest {
        PathRequest { destination: addr(&if self.ipv6 { format!("2001:db8:2::{last}") } else { format!("203.0.113.{last}") }), ..self.request }
    }
    fn set(&mut self, target: AdminTarget, expected: u64, policy: AdminPolicy, now: u64) -> Result<u64, Error> {
        apply_admin(&mut self.service, AdminChange { target, expected, policy }, now, 600)
    }
    fn set_est(&mut self, estimate: Option<u32>, now: u64) -> bool {
        let exp = route_admin(&self.service, self.route).generation;
        let neg = |s: &PathService| s.path_administrations().map(|p| (p.snapshot.path(), p.snapshot.negative_revision())).collect::<Vec<_>>();
        let before = neg(&self.service);
        self.set(AdminTarget::Route(self.route), exp, AdminPolicy { discovery_disabled: false, estimate }, now).unwrap();
        neg(&self.service) != before
    }
    fn evict(&mut self, client: ClientId, evicted: PathId) -> (ClientId, PathSnapshot) {
        self.service.release(client).unwrap();
        let (oc, _) = self.service.acquire(self.other(5)).unwrap();
        assert_eq!(self.service.path_snapshot(evicted), Err(Error::StaleHandle));
        self.service.release(oc).unwrap();
        self.service.acquire(self.request).unwrap()
    }
}

#[test]
fn route_policy_cas_bounds_isolation_and_overlay_precedence() {
    for ipv6 in [false, true] {
        let mut f = Fix::new(7, ipv6, 2);
        let (c, before) = f.service.acquire(f.request).unwrap();
        f.service.acknowledge(c, before.stamp()).unwrap();
        let target = AdminTarget::Route(f.route);
        assert_eq!(f.set(target, 1, disable(None), 0), Err(Error::StaleGeneration));
        let plan = f.service.prepare_admin(AdminChange { target, expected: 0, policy: disable(Some(1500)) }, 0, 600).unwrap();
        assert_eq!(f.service.preview_admin(plan).unwrap().count(), 1);
        f.service.commit_admin(plan).unwrap();
        let del = f.service.snapshot(c).unwrap();
        let rep = f.service.path_administration(before.path()).unwrap();
        assert_eq!((del.learned_mtu(), del.administrative_estimate(), del.discovery_disabled(), del.discovery_revision(), del.ip_packet_budget().unwrap(), rep.effective, rep.accepted),
            (None, Some(1500), true, 1, if ipv6 { 1280 } else { 1500 },
             EffectivePolicy { discovery_disabled: Some(PolicySource::Route), estimate: Some(AdministrativeEstimate { value: 1500, source: PolicySource::Route }) },
             Some(AcceptedEstimate { value: 1500, provenance: EstimateProvenance::Unlearned })));
        let same = f.service.prepare_admin(AdminChange { target, expected: 1, policy: disable(Some(1500)) }, 0, 600).unwrap();
        assert!(same.is_noop());
        f.service.commit_admin(same).unwrap();
        for bad in [if ipv6 { 1279 } else { 67 }, 1501] { assert_eq!(f.set(target, 1, disable(Some(bad)), 0), Err(Error::InvalidArgument)); }
        let plan = f.service.prepare_admin(AdminChange { target, expected: 1, policy: AdminPolicy::default() }, 0, 600).unwrap();
        f.service.set_link_mtu(f.link, 1400).unwrap();
        assert_eq!(f.service.commit_admin(plan), Err(Error::StaleGeneration));
        f.set(target, 1, AdminPolicy::default(), 0).unwrap();
        assert_eq!(f.service.path_administration(before.path()).map(|a| a.effective), Ok(EffectivePolicy::default()));

        let mut f = Fix::new(8, ipv6, 1);
        let (c, snap) = f.service.acquire(f.request).unwrap();
        let p = snap.path();
        f.set(AdminTarget::Path(p), 0, AdminPolicy { discovery_disabled: false, estimate: Some(1300) }, 0).unwrap();
        f.set(AdminTarget::Route(f.route), 0, disable(Some(1450)), 0).unwrap();
        let eff = f.service.path_administration(p).unwrap().effective;
        assert_eq!((eff.discovery_disabled, eff.estimate), (Some(PolicySource::Route), Some(AdministrativeEstimate { value: 1300, source: PolicySource::Path })));
        f.service.release(c).unwrap();
        assert_eq!(f.service.acquire(f.other(6)), Err(Error::Capacity));
        let (c, again) = f.service.acquire(f.request).unwrap();
        assert_eq!(again.path(), p);
        f.service.release(c).unwrap();
        let new_r = f.service.replace_route(f.route, route(f.link, if ipv6 { "::" } else { "0.0.0.0" }, 0, 0)).unwrap();
        assert!(f.service.path_administration(p).unwrap().policy.is_empty() && f.service.acquire(f.other(7)).unwrap().1.key().route() == new_r);
    }

    let (mut f, mut foreign) = (Fix::new(10, false, 4), Fix::new(11, false, 2));
    let (_, fsnap) = foreign.service.acquire(foreign.request).unwrap();
    for target in [AdminTarget::Route(foreign.route), AdminTarget::Path(fsnap.path())] {
        assert_eq!(f.set(target, 0, disable(None), 0), Err(Error::ForeignContext));
    }
    let bare = new_service(12, Limits { links: 1, sources: 1, source_owners: 1, routes: 1, paths: 1, clients: 1 });
    assert_eq!(bare.prepare_admin(AdminChange { target: AdminTarget::Route(f.route), expected: 0, policy: disable(None) }, 0, 600), Err(Error::ForeignContext));
    foreign.service.remove_route(foreign.route).unwrap();
    assert_eq!(foreign.set(AdminTarget::Path(fsnap.path()), 0, disable(None), 0), Err(Error::Invalidated));
    let ((_, a), (_, b)) = (f.service.acquire(f.request).unwrap(), f.service.acquire(PathRequest { dscp: Dscp::new(10).unwrap(), ..f.request }).unwrap());
    f.set(AdminTarget::Path(a.path()), 0, disable(None), 0).unwrap();
    assert_eq!((f.service.path_administration(b.path()).unwrap().effective, f.service.select_route(pfx("0.0.0.0", 0)), f.service.select_route(pfx("10.0.0.0", 8))), (EffectivePolicy::default(), Ok(f.route), Err(Error::NoRoute)));
    f.service.add_route(route(f.link, "0.0.0.0", 0, 5)).unwrap();
    assert_eq!(f.service.select_route(pfx("0.0.0.0", 0)), Err(Error::Ambiguous));
}

#[test]
fn route_replacement_transfer_restriction_eviction_and_sending_limits() {
    for ipv6 in [false, true] {
        let (def_net, other_net, est, low, high) = if ipv6 { ("::", "0.0.0.0", 1300, 1300, 1450) } else { ("0.0.0.0", "::", 576, 1000, 1400) };
        let mut f = Fix::new(20, ipv6, 2);
        let (c, _) = f.service.acquire(f.request).unwrap();
        let policy = disable(Some(est));
        f.set(AdminTarget::Route(f.route), 0, policy, 100).unwrap();
        assert_eq!((f.service.snapshot(c).unwrap().learned_mtu(), f.service.snapshot(c).unwrap().retry_not_before()), (Some(est), 700));
        f.service.release(c).unwrap();
        let small = f.service.register_link(InterfaceKey(2), 1400).unwrap();
        let rep = f.service.replace_route(f.route, route(small, def_net, 0, 3)).unwrap();
        let (c, p) = f.service.acquire(f.request).unwrap();
        assert_eq!((route_admin(&f.service, rep).policy, route_admin(&f.service, rep).generation, p.first_hop_mtu(), p.administrative_estimate(), p.retry_not_before()), (policy, 1, 1400, Some(est), 700));
        f.service.release(c).unwrap();
        let src_other = f.service.register_source(addr(if ipv6 { "192.0.2.1" } else { "2001:db8::1" }), f.link).unwrap();
        let rep_other = f.service.replace_route(rep, route(f.link, other_net, 0, 0)).unwrap();
        let (_, po) = f.service.acquire(req(src_other, if ipv6 { "198.51.100.9" } else { "2001:db8:1::9" })).unwrap();
        assert_eq!((route_admin(&f.service, rep_other).policy, route_admin(&f.service, rep_other).generation, po.learned_mtu(), po.administrative_estimate(), po.retry_not_before(), po.ip_packet_budget()), (AdminPolicy::default(), 0, None, None, 0, Ok(1500)));
        f.service.remove_route(rep_other).unwrap();
        let added = f.service.add_route(route(f.link, def_net, 0, 9)).unwrap();
        assert_eq!((route_admin(&f.service, added).policy, route_admin(&f.service, added).generation), (AdminPolicy::default(), 0));

        // Downward restriction scope, eviction survival, relaxation, clear, and upward above PTB.
        let mut f = Fix::new(30, ipv6, 4);
        let spec = f.service.add_route(route(f.link, if ipv6 { "2001:db8:2::" } else { "203.0.113.0" }, if ipv6 { 48 } else { 24 }, 0)).unwrap();
        let ((c1, a), (c2, b), (c3, c)) = (f.service.acquire(f.request).unwrap(), f.service.acquire(f.other(7)).unwrap(), f.service.acquire(PathRequest { destination: addr(if ipv6 { "2001:db8:1::10" } else { "198.51.100.10" }), ..f.request }).unwrap());
        assert_eq!(b.key().route(), spec);
        for (cl, sn) in [(c1, a), (c2, b), (c3, c)] { f.service.acknowledge(cl, sn.stamp()).unwrap(); }
        f.service.trusted_decrease_with_hold(c.path(), low - 10, 5).unwrap();
        f.service.acknowledge(c3, f.service.snapshot(c3).unwrap().stamp()).unwrap();
        assert_eq!(f.service.prepare_admin(AdminChange { target: AdminTarget::Route(f.route), expected: 0, policy: AdminPolicy { discovery_disabled: false, estimate: Some(low) } }, u64::MAX, 1), Err(Error::Exhausted));
        assert!(f.set_est(Some(low), 100));
        let (a2, c2s) = (f.service.path_snapshot(a.path()).unwrap(), f.service.path_snapshot(c.path()).unwrap());
        assert_eq!((a2.learned_mtu(), a2.retry_not_before(), f.service.is_dirty(c1), f.service.path_snapshot(b.path()), f.service.is_dirty(c2), c2s.learned_mtu(), c2s.retry_not_before(), c2s.administrative_estimate()),
            (Some(low), 700, Ok(true), Ok(b), Ok(false), Some(low - 10), 5, Some(low)));

        let mut f = Fix::new(31, ipv6, 1);
        let (cl, first) = f.service.acquire(f.request).unwrap();
        assert!(f.set_est(Some(low), 100) && !f.set_est(Some(high), 150));
        let (cl, again) = f.evict(cl, first.path());
        let (p, neg) = (again.path(), again.negative_revision());
        assert_eq!((again.learned_mtu(), again.administrative_estimate(), again.administrative_restriction(), again.ip_packet_budget(), again.retry_not_before(), f.service.path_administration(p).unwrap().accepted),
            (None, Some(high), Some(low), Ok(low), 700, Some(AcceptedEstimate { value: low, provenance: EstimateProvenance::Administrative })));
        for (len, sel, exp) in [(high, 699, DeliveryConfirmation::Held), (high + 1, 700, DeliveryConfirmation::ExceedsAdministrative), (low, 700, DeliveryConfirmation::NotLarger), (high, 700, DeliveryConfirmation::Raised)] {
            assert_eq!(f.service.confirm_delivery(p, len, neg, sel, 700), Ok(exp));
        }
        let grown = f.service.snapshot(cl).unwrap();
        assert_eq!((grown.learned_mtu(), grown.administrative_restriction(), f.service.path_administration(p).unwrap().accepted.unwrap().provenance), (Some(high), None, EstimateProvenance::Learned));

        let mut f = Fix::new(32, ipv6, 1);
        let (cl, live) = f.service.acquire(f.request).unwrap();
        assert!(f.set_est(Some(low), 100) && !f.set_est(None, 100) && f.service.path_snapshot(live.path()).unwrap().ip_packet_budget() == Ok(low));
        f.service.release(cl).unwrap();
        let (_, fresh) = f.service.acquire(f.other(9)).unwrap();
        assert_eq!((fresh.administrative_restriction(), fresh.ip_packet_budget(), fresh.retry_not_before()), (None, Ok(1500), 700));

        let mut f = Fix::new(33, ipv6, 1);
        let (cl, live) = f.service.acquire(f.request).unwrap();
        f.service.trusted_decrease_with_hold(live.path(), 1400, 77).unwrap();
        assert!(!f.set_est(Some(1450), 100));
        let (cl, again) = f.evict(cl, live.path());
        assert_eq!((again.retry_not_before(), again.administrative_restriction(), again.ip_packet_budget()), (0, Some(1450), Ok(1450)));
        assert!(!f.set_est(None, 200) && f.service.path_snapshot(again.path()).unwrap().ip_packet_budget() == Ok(1450));
        let (_, later) = f.evict(cl, again.path());
        assert_eq!((later.administrative_restriction(), later.ip_packet_budget()), (None, Ok(1500)));

        for hop in [NextHop::OnLink, NextHop::Gateway(addr(if ipv6 { "2001:db8::fe" } else { "192.0.2.254" })), NextHop::Forwarder(ForwarderId(3))] {
            let mut f = Fix::new(40, ipv6, 2);
            let on_link = matches!(hop, NextHop::OnLink);
            let rt = f.service.add_route(Route { next_hop: hop, ..route(f.link, if ipv6 { "2001:db8:2::" } else { "203.0.113.0" }, if ipv6 { 48 } else { 24 }, 0) }).unwrap();
            let (_, before) = f.service.acquire(f.other(9)).unwrap();
            let path = before.path();
            assert!(!before.clears_dont_fragment());
            let set = |f: &mut Fix, pol: AdminPolicy| {
                let exp = route_admin(&f.service, rt).generation;
                f.set(AdminTarget::Route(rt), exp, pol, 0).unwrap();
                f.service.path_snapshot(path).unwrap()
            };
            let cap = |b: u32| if ipv6 { b.min(1280) } else if on_link { b } else { b.min(576) };
            let dis = set(&mut f, disable(None));
            assert_eq!((dis.clears_dont_fragment(), dis.ip_packet_budget(), dis.pmtu_estimate()), (!ipv6, Ok(cap(1500)), Ok(1500)));
            f.service.trusted_decrease_with_hold(path, 1400, 0).unwrap();
            assert_eq!((f.service.path_snapshot(path).unwrap().ip_packet_budget(), set(&mut f, disable(Some(1450))).ip_packet_budget()), (Ok(cap(1400)), Ok(if ipv6 { 1280 } else { 1400 })));
            let val = if ipv6 { 1300 } else { 800 };
            let below = set(&mut f, disable(Some(val)));
            let en = set(&mut f, AdminPolicy::default());
            assert_eq!((below.ip_packet_budget(), below.clears_dont_fragment(), en.clears_dont_fragment(), en.ip_packet_budget()), (Ok(if ipv6 { 1280 } else { val }), !ipv6, false, Ok(val)));
        }
    }
}
