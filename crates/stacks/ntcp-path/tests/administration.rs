mod common;
use common::{addr, apply_admin, disable, new_service, pfx, req, route, route_admin, setup_ctx};
use ntcp_path::*;

struct Fix {
    service: PathService,
    link: LinkId,
    route: RouteId,
    request: PathRequest,
    ipv6: bool,
}
fn fix(ctx: u64, ipv6: bool, paths: usize) -> Fix {
    let (service, link, route, request) = setup_ctx(ctx, paths, 4, ipv6, 1500);
    Fix { service, link, route, request, ipv6 }
}
fn other(f: &Fix, last: u8) -> PathRequest {
    PathRequest { destination: addr(&if f.ipv6 { format!("2001:db8:2::{last}") } else { format!("203.0.113.{last}") }), ..f.request }
}
fn accepted(f: &Fix, path: PathId) -> AcceptedEstimate {
    f.service.path_administration(path).unwrap().accepted.unwrap()
}
fn set_estimate(f: &mut Fix, estimate: Option<u32>, now: u64) -> bool {
    let expected = route_admin(&f.service, f.route).generation;
    let neg = |f: &Fix| f.service.path_administrations().map(|p| (p.snapshot.path(), p.snapshot.negative_revision())).collect::<Vec<_>>();
    let before = neg(f);
    apply_admin(&mut f.service, AdminChange { target: AdminTarget::Route(f.route), expected, policy: AdminPolicy { discovery_disabled: false, estimate } }, now, 600).unwrap();
    neg(f) != before
}
fn evict_reacquire(f: &mut Fix, client: ClientId, evicted: PathId) -> (ClientId, PathSnapshot) {
    f.service.release(client).unwrap();
    let (oc, _) = f.service.acquire(other(f, 5)).unwrap();
    assert_eq!(f.service.path_snapshot(evicted), Err(Error::StaleHandle));
    f.service.release(oc).unwrap();
    f.service.acquire(f.request).unwrap()
}

#[test]
fn route_policy_cas_bounds_isolation_and_overlay_precedence() {
    for ipv6 in [false, true] {
        let mut f = fix(7, ipv6, 2);
        let (c, before) = f.service.acquire(f.request).unwrap();
        f.service.acknowledge(c, before.stamp()).unwrap();
        let target = AdminTarget::Route(f.route);
        assert_eq!(f.service.prepare_admin(AdminChange { target, expected: 1, policy: disable(None) }, 0, 600), Err(Error::StaleGeneration));
        assert_eq!(apply_admin(&mut f.service, AdminChange { target, expected: 0, policy: disable(Some(1500)) }, 0, 600), Ok(1));
        let del = f.service.snapshot(c).unwrap();
        assert_eq!((del.learned_mtu(), del.administrative_estimate(), del.discovery_disabled(), del.discovery_revision()), (None, Some(1500), true, 1));
        assert_eq!(del.ip_packet_budget().unwrap(), if ipv6 { 1280 } else { 1500 });
        let rep = f.service.path_administration(before.path()).unwrap();
        assert_eq!(rep.effective, EffectivePolicy { discovery_disabled: Some(PolicySource::Route), estimate: Some(AdministrativeEstimate { value: 1500, source: PolicySource::Route }) });
        assert_eq!(rep.accepted, Some(AcceptedEstimate { value: 1500, provenance: EstimateProvenance::Unlearned }));
        let same = f.service.prepare_admin(AdminChange { target, expected: 1, policy: disable(Some(1500)) }, 0, 600).unwrap();
        assert!(same.is_noop());
        f.service.commit_admin(same).unwrap();
        for bad in [if ipv6 { 1279 } else { 67 }, 1501] {
            assert_eq!(f.service.prepare_admin(AdminChange { target, expected: 1, policy: disable(Some(bad)) }, 0, 600), Err(Error::InvalidArgument));
        }
        let plan = f.service.prepare_admin(AdminChange { target, expected: 1, policy: AdminPolicy::default() }, 0, 600).unwrap();
        f.service.set_link_mtu(f.link, 1400).unwrap();
        assert_eq!(f.service.commit_admin(plan), Err(Error::StaleGeneration));
        apply_admin(&mut f.service, AdminChange { target, expected: 1, policy: AdminPolicy::default() }, 0, 600).unwrap();
        assert_eq!(f.service.path_administration(before.path()).map(|a| a.effective), Ok(EffectivePolicy::default()));

        // Path overlay intersects with route policy and pins idle incarnation until invalidation.
        let mut f = fix(8, ipv6, 1);
        let (c, snap) = f.service.acquire(f.request).unwrap();
        let p = snap.path();
        apply_admin(&mut f.service, AdminChange { target: AdminTarget::Path(p), expected: 0, policy: AdminPolicy { discovery_disabled: false, estimate: Some(1300) } }, 0, 600).unwrap();
        apply_admin(&mut f.service, AdminChange { target: AdminTarget::Route(f.route), expected: 0, policy: disable(Some(1450)) }, 0, 600).unwrap();
        let eff = f.service.path_administration(p).unwrap().effective;
        assert_eq!((eff.discovery_disabled, eff.estimate), (Some(PolicySource::Route), Some(AdministrativeEstimate { value: 1300, source: PolicySource::Path })));
        f.service.release(c).unwrap();
        assert_eq!(f.service.acquire(other(&f, 6)), Err(Error::Capacity));
        let (c, again) = f.service.acquire(f.request).unwrap();
        assert_eq!(again.path(), p);
        f.service.release(c).unwrap();
        let new_r = f.service.replace_route(f.route, route(f.link, if ipv6 { "::" } else { "0.0.0.0" }, 0, 0)).unwrap();
        assert!(f.service.path_administration(p).unwrap().policy.is_empty());
        let (_, fresh) = f.service.acquire(other(&f, 7)).unwrap();
        assert_eq!(fresh.key().route(), new_r);
    }

    // Foreign/stale targets, DSCP isolation, and prefix selection ambiguity.
    let mut f = fix(10, false, 4);
    let mut foreign = fix(11, false, 2);
    let (_, fsnap) = foreign.service.acquire(foreign.request).unwrap();
    for target in [AdminTarget::Route(foreign.route), AdminTarget::Path(fsnap.path())] {
        assert_eq!(f.service.prepare_admin(AdminChange { target, expected: 0, policy: disable(None) }, 0, 600), Err(Error::ForeignContext));
    }
    let bare = new_service(12, Limits { links: 1, sources: 1, source_owners: 1, routes: 1, paths: 1, clients: 1 });
    assert_eq!(bare.prepare_admin(AdminChange { target: AdminTarget::Route(f.route), expected: 0, policy: disable(None) }, 0, 600), Err(Error::ForeignContext));
    foreign.service.remove_route(foreign.route).unwrap();
    assert_eq!(foreign.service.prepare_admin(AdminChange { target: AdminTarget::Path(fsnap.path()), expected: 0, policy: disable(None) }, 0, 600), Err(Error::Invalidated));
    let (_, a) = f.service.acquire(f.request).unwrap();
    let (_, b) = f.service.acquire(PathRequest { dscp: Dscp::new(10).unwrap(), ..f.request }).unwrap();
    apply_admin(&mut f.service, AdminChange { target: AdminTarget::Path(a.path()), expected: 0, policy: disable(None) }, 0, 600).unwrap();
    assert_eq!(f.service.path_administration(b.path()).unwrap().effective, EffectivePolicy::default());
    assert_eq!(f.service.select_route(pfx("0.0.0.0", 0)), Ok(f.route));
    assert_eq!(f.service.select_route(pfx("10.0.0.0", 8)), Err(Error::NoRoute));
    f.service.add_route(route(f.link, "0.0.0.0", 0, 5)).unwrap();
    assert_eq!(f.service.select_route(pfx("0.0.0.0", 0)), Err(Error::Ambiguous));
}

#[test]
fn route_replacement_transfer_family_reset_and_smaller_link_carry() {
    for ipv6 in [false, true] {
        let mut f = fix(20, ipv6, 2);
        let default = if ipv6 { "::" } else { "0.0.0.0" };
        let other_default = if ipv6 { "0.0.0.0" } else { "::" };
        let est = if ipv6 { 1300 } else { 576 };
        let (c, _) = f.service.acquire(f.request).unwrap();
        let policy = disable(Some(est));
        apply_admin(&mut f.service, AdminChange { target: AdminTarget::Route(f.route), expected: 0, policy }, 100, 600).unwrap();
        assert_eq!((f.service.snapshot(c).unwrap().learned_mtu(), f.service.snapshot(c).unwrap().retry_not_before()), (Some(est), 700));
        f.service.release(c).unwrap();
        // Same-family replacement transfers policy & hold onto smaller link.
        let small = f.service.register_link(InterfaceKey(2), 1400).unwrap();
        let rep = f.service.replace_route(f.route, route(small, default, 0, 3)).unwrap();
        assert_eq!((route_admin(&f.service, rep).policy, route_admin(&f.service, rep).generation), (policy, 1));
        let (c, p) = f.service.acquire(f.request).unwrap();
        assert_eq!((p.first_hop_mtu(), p.administrative_estimate(), p.retry_not_before()), (1400, Some(est), 700));
        f.service.release(c).unwrap();
        // Family-changing replacement carries nothing.
        let src_other = f.service.register_source(addr(if ipv6 { "192.0.2.1" } else { "2001:db8::1" }), f.link).unwrap();
        let rep_other = f.service.replace_route(rep, route(f.link, other_default, 0, 0)).unwrap();
        assert_eq!((route_admin(&f.service, rep_other).policy, route_admin(&f.service, rep_other).generation), (AdminPolicy::default(), 0));
        let (_, p_other) = f.service.acquire(req(src_other, if ipv6 { "198.51.100.9" } else { "2001:db8:1::9" })).unwrap();
        assert_eq!((p_other.learned_mtu(), p_other.administrative_estimate(), p_other.retry_not_before(), p_other.ip_packet_budget()), (None, None, 0, Ok(1500)));
        // Removal + re-addition inherits nothing.
        f.service.remove_route(rep_other).unwrap();
        let added = f.service.add_route(route(f.link, default, 0, 9)).unwrap();
        assert_eq!((route_admin(&f.service, added).policy, route_admin(&f.service, added).generation), (AdminPolicy::default(), 0));
    }
}

#[test]
fn downward_restriction_hold_eviction_and_confirmed_relaxation() {
    for ipv6 in [false, true] {
        let (low, high) = if ipv6 { (1300, 1450) } else { (1000, 1400) };
        // Downward restriction reaches only routes' paths and preserves already-lower paths.
        let mut f = fix(30, ipv6, 4);
        let spec = f.service.add_route(route(f.link, if ipv6 { "2001:db8:2::" } else { "203.0.113.0" }, if ipv6 { 48 } else { 24 }, 0)).unwrap();
        let (c1, a) = f.service.acquire(f.request).unwrap();
        let (c2, b) = f.service.acquire(other(&f, 7)).unwrap();
        let (c3, c) = f.service.acquire(PathRequest { destination: addr(if ipv6 { "2001:db8:1::10" } else { "198.51.100.10" }), ..f.request }).unwrap();
        assert_eq!(b.key().route(), spec);
        for (cl, sn) in [(c1, a), (c2, b), (c3, c)] { f.service.acknowledge(cl, sn.stamp()).unwrap(); }
        f.service.trusted_decrease_with_hold(c.path(), low - 10, 5).unwrap();
        f.service.acknowledge(c3, f.service.snapshot(c3).unwrap().stamp()).unwrap();
        assert_eq!(f.service.prepare_admin(AdminChange { target: AdminTarget::Route(f.route), expected: 0, policy: AdminPolicy { discovery_disabled: false, estimate: Some(low) } }, u64::MAX, 1), Err(Error::Exhausted));
        assert!(set_estimate(&mut f, Some(low), 100));
        let a2 = f.service.path_snapshot(a.path()).unwrap();
        let c2_snap = f.service.path_snapshot(c.path()).unwrap();
        assert_eq!((a2.learned_mtu(), a2.retry_not_before(), f.service.is_dirty(c1)), (Some(low), 700, Ok(true)));
        assert_eq!((f.service.path_snapshot(b.path()), f.service.is_dirty(c2)), (Ok(b), Ok(false)));
        assert_eq!((c2_snap.learned_mtu(), c2_snap.retry_not_before(), c2_snap.administrative_estimate()), (Some(low - 10), 5, Some(low)));

        // Downward restriction + hold survive eviction as a cap, resist upward set, relax only on confirmed delivery.
        let mut f = fix(31, ipv6, 1);
        let (cl, first) = f.service.acquire(f.request).unwrap();
        assert!(set_estimate(&mut f, Some(low), 100));
        assert!(!set_estimate(&mut f, Some(high), 150));
        let (cl, again) = evict_reacquire(&mut f, cl, first.path());
        assert_eq!((again.learned_mtu(), again.administrative_estimate(), again.administrative_restriction(), again.ip_packet_budget(), again.retry_not_before()), (None, Some(high), Some(low), Ok(low), 700));
        assert_eq!(accepted(&f, again.path()), AcceptedEstimate { value: low, provenance: EstimateProvenance::Administrative });
        let p = again.path();
        let neg = again.negative_revision();
        assert_eq!(f.service.confirm_delivery(p, high, neg, 699, 700), Ok(DeliveryConfirmation::Held));
        assert_eq!(f.service.confirm_delivery(p, high + 1, neg, 700, 700), Ok(DeliveryConfirmation::ExceedsAdministrative));
        assert_eq!(f.service.confirm_delivery(p, low, neg, 700, 700), Ok(DeliveryConfirmation::NotLarger));
        assert_eq!(f.service.confirm_delivery(p, high, neg, 700, 700), Ok(DeliveryConfirmation::Raised));
        let grown = f.service.snapshot(cl).unwrap();
        assert_eq!((grown.learned_mtu(), grown.administrative_restriction(), accepted(&f, p).provenance), (Some(high), None, EstimateProvenance::Learned));

        // Clearing withdraws restriction for new paths while keeping hold; live path keeps its restriction.
        let mut f = fix(32, ipv6, 1);
        let (cl, live) = f.service.acquire(f.request).unwrap();
        assert!(set_estimate(&mut f, Some(low), 100));
        assert!(!set_estimate(&mut f, None, 100));
        assert_eq!(f.service.path_snapshot(live.path()).unwrap().ip_packet_budget(), Ok(low));
        f.service.release(cl).unwrap();
        let (_, fresh) = f.service.acquire(other(&f, 9)).unwrap();
        assert_eq!((fresh.administrative_restriction(), fresh.ip_packet_budget(), fresh.retry_not_before()), (None, Ok(1500), 700));

        // Upward set above a PTB-learned path only caps reacquired paths with no hold.
        let mut f = fix(33, ipv6, 1);
        let (cl, live) = f.service.acquire(f.request).unwrap();
        f.service.trusted_decrease_with_hold(live.path(), 1400, 77).unwrap();
        assert!(!set_estimate(&mut f, Some(1450), 100));
        let (cl, again) = evict_reacquire(&mut f, cl, live.path());
        assert_eq!((again.retry_not_before(), again.administrative_restriction(), again.ip_packet_budget()), (0, Some(1450), Ok(1450)));
        assert!(!set_estimate(&mut f, None, 200));
        assert_eq!(f.service.path_snapshot(again.path()).unwrap().ip_packet_budget(), Ok(1450));
        let (_, later) = evict_reacquire(&mut f, cl, again.path());
        assert_eq!((later.administrative_restriction(), later.ip_packet_budget()), (None, Ok(1500)));
    }
}

#[test]
fn disabled_ipv4_route_sending_limit_follows_the_next_hop_and_owner_value() {
    for ipv6 in [false, true] {
        for hop in [NextHop::OnLink, NextHop::Gateway(addr(if ipv6 { "2001:db8::fe" } else { "192.0.2.254" })), NextHop::Forwarder(ForwarderId(3))] {
            let mut f = fix(40, ipv6, 2);
            let on_link = matches!(hop, NextHop::OnLink);
            let rt = f.service.add_route(Route { next_hop: hop, ..route(f.link, if ipv6 { "2001:db8:2::" } else { "203.0.113.0" }, if ipv6 { 48 } else { 24 }, 0) }).unwrap();
            let (_, before) = f.service.acquire(other(&f, 9)).unwrap();
            let path = before.path();
            assert!(!before.clears_dont_fragment());
            let set = |f: &mut Fix, policy: AdminPolicy| {
                let expected = route_admin(&f.service, rt).generation;
                apply_admin(&mut f.service, AdminChange { target: AdminTarget::Route(rt), expected, policy }, 0, 600).unwrap();
                f.service.path_snapshot(path).unwrap()
            };
            let cap = |b: u32| if ipv6 { b.min(1280) } else if on_link { b } else { b.min(576) };
            let dis = set(&mut f, disable(None));
            assert_eq!((dis.clears_dont_fragment(), dis.ip_packet_budget(), dis.pmtu_estimate()), (!ipv6, Ok(cap(1500)), Ok(1500)));
            f.service.trusted_decrease_with_hold(path, 1400, 0).unwrap();
            assert_eq!(f.service.path_snapshot(path).unwrap().ip_packet_budget(), Ok(cap(1400)));
            assert_eq!(set(&mut f, disable(Some(1450))).ip_packet_budget(), Ok(if ipv6 { 1280 } else { 1400 }));
            let val = if ipv6 { 1300 } else { 800 };
            let below = set(&mut f, disable(Some(val)));
            assert_eq!((below.ip_packet_budget(), below.clears_dont_fragment()), (Ok(if ipv6 { 1280 } else { val }), !ipv6));
            let en = set(&mut f, AdminPolicy::default());
            assert_eq!((en.clears_dont_fragment(), en.ip_packet_budget()), (false, Ok(val)));
        }
    }
}
