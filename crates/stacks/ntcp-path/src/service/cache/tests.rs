use super::*;

fn setup() -> (PathService, LinkId, RouteId, PathRequest, ClientId, PathSnapshot) {
    let mut s = PathService::new(ContextId::new(1), Limits { links: 2, sources: 2, source_owners: 2, routes: 2, paths: 2, clients: 2 }, [1; 16]).unwrap();
    let link = s.register_link(InterfaceKey(1), 1500).unwrap();
    let src = s.register_source(ScopedAddress::new("192.0.2.1".parse().unwrap(), None).unwrap(), link).unwrap();
    let rt = s.add_route(Route { destination: IpPrefix::new("0.0.0.0".parse().unwrap(), 0).unwrap(), source: None, dscp: None, link, next_hop: NextHop::OnLink, metric: 10 }).unwrap();
    let req = PathRequest { source: src, destination: ScopedAddress::new("198.51.100.1".parse().unwrap(), None).unwrap(), dscp: Dscp::new(0).unwrap() };
    let (client, snap) = s.acquire(req).unwrap();
    s.acknowledge(client, snap.stamp()).unwrap();
    (s, link, rt, req, client, snap)
}

#[test]
fn revision_generation_and_masked_feedback_preflight() {
    for pending in [false, true] {
        for op in 0..9 {
            let (mut s, link, id, req, client, init) = setup();
            if pending { s.trusted_decrease(init.path(), 1492).unwrap(); }
            s.revision = u64::MAX;
            let (snap, before, rt) = (s.snapshot(client).unwrap(), (s.usage(), s.generation, s.revision, s.is_dirty(client)), s.route(id).unwrap());
            let alt = Route { metric: 0, ..rt };
            let res = match op {
                0 => s.set_link_mtu(link, 1400), 1 => s.remove_link(link), 2 => s.remove_source_owner(req.source, link),
                3 => s.add_route(alt).map(|_| ()), 4 => s.replace_route(id, alt).map(|_| ()), 5 => s.remove_route(id),
                6 => s.trusted_decrease(init.path(), 1300).map(|_| ()), 7 => s.set_ipv4_plateaus(Ipv4Plateaus::RFC1191),
                _ => s.rebind(client, PathRequest { dscp: Dscp::new(1).unwrap(), ..req }).map(|_| ()),
            };
            assert_eq!((res, (s.usage(), s.generation, s.revision, s.is_dirty(client))), (Err(Error::Exhausted), before), "op {op} pending {pending}");
            assert_eq!((s.snapshot(client), s.path_pins(init.path()), s.route(id), s.link(link).unwrap().mtu, s.source_address(req.source), s.ipv4_plateaus()),
                (Ok(snap), Ok(1), Ok(rt), 1500, Ok(init.key().source_address()), Ipv4Plateaus::CONTEMPORARY));
        }
    }
    for (prior, pending) in [(None, false), (None, true), (Some(1400), false), (Some(1400), true)] {
        let (mut s, link, _, req, a, init) = setup();
        let (b, _) = s.acquire(req).unwrap();
        if let Some(est) = prior { s.trusted_decrease(init.path(), est).unwrap(); }
        s.set_link_mtu(link, 1280).unwrap();
        if !pending { for c in [a, b] { let st = s.snapshot(c).unwrap().stamp(); s.acknowledge(c, st).unwrap(); } }
        s.revision = u64::MAX;
        let (before, usage, g) = (s.snapshot(a).unwrap(), s.usage(), s.generation);
        assert_eq!((before.learned_mtu(), before.ip_packet_budget(), s.trusted_decrease(init.path(), 1300), s.revision, s.generation, s.usage(), s.path_pins(init.path())),
            (prior, Ok(1280), Err(Error::Exhausted), u64::MAX, g, usage, Ok(2)));
        for c in [a, b] { assert_eq!((s.snapshot(c), s.is_dirty(c)), (Ok(before), Ok(pending))); }
    }
    for (masked, pending) in [(false, false), (false, true), (true, false), (true, true)] {
        let (mut s, link, _, _, c, init) = setup();
        if masked { s.set_link_mtu(link, 1280).unwrap(); }
        if pending { s.set_ipv4_plateaus(Ipv4Plateaus::RFC1191).unwrap(); } else { let st = s.snapshot(c).unwrap().stamp(); s.acknowledge(c, st).unwrap(); }
        s.revision = u64::MAX;
        let (before, usage, g) = (s.snapshot(c).unwrap(), s.usage(), s.generation);
        for cand in [1500, 9001, 65535] {
            assert_eq!((s.trusted_decrease(init.path(), cand), s.snapshot(c), s.is_dirty(c), s.revision, s.generation, s.usage(), s.path_pins(init.path())),
                (Ok(EstimateChange::Unchanged), Ok(before), Ok(pending), u64::MAX, g, usage, Ok(1)));
        }
    }
    for (rem, rebind) in [(0, false), (0, true), (1, false), (1, true)] {
        let (mut s, _, _, req, c, init) = setup();
        s.generation = u64::MAX - rem;
        let before = (s.usage(), s.revision(), s.snapshot(c), s.is_dirty(c));
        let alt = PathRequest { dscp: Dscp::new(1).unwrap(), ..req };
        let res = if rebind { s.rebind(c, alt) } else { s.acquire(alt) };
        assert_eq!((res, s.usage(), s.revision(), s.snapshot(c), s.is_dirty(c), s.path_pins(init.path()), s.generation),
            (Err(Error::Exhausted), before.0, before.1, before.2, before.3, Ok(1), u64::MAX - rem));
    }
    let (mut s, _, _, req, c, init) = setup();
    s.generation = u64::MAX;
    assert_eq!(s.acquire(req), Err(Error::Exhausted));
    s.release(c).unwrap();
    assert_eq!((s.path_pins(init.path()), s.usage().clients), (Ok(0), 0));

    let (mut s, _, _, _, c, init) = setup();
    assert_eq!(s.acknowledge(c, ChangeStamp { version: init.version() + 1, ..init.stamp() }), Err(Error::InvalidArgument));
    s.revision = u64::MAX - 1;
    s.trusted_decrease(init.path(), 1400).unwrap();
    let last = s.snapshot(c).unwrap();
    assert_eq!(last.version(), u64::MAX);
    s.acknowledge(c, init.stamp()).unwrap();
    assert_eq!((s.is_dirty(c), s.trusted_decrease(init.path(), 1300), s.snapshot(c)), (Ok(true), Err(Error::Exhausted), Ok(last)));
    s.acknowledge(c, last.stamp()).unwrap();
    assert!(s.is_dirty(c) == Ok(false) && matches!(Table::<LinkInfo>::new(usize::MAX), Err(Error::Allocation)));
}

#[test]
fn a_full_cache_evicts_the_lowest_index_idle_path() {
    let addr = |t: &str| ScopedAddress::new(t.parse().unwrap(), None).unwrap();
    let mut s = PathService::new(ContextId::new(4), Limits { links: 1, sources: 1, source_owners: 1, routes: 1, paths: 130, clients: 130 }, [5; 16]).unwrap();
    let link = s.register_link(InterfaceKey(1), 1500).unwrap();
    let src = s.register_source(addr("192.0.2.10"), link).unwrap();
    s.add_route(Route { destination: IpPrefix::new("0.0.0.0".parse().unwrap(), 0).unwrap(), source: None, dscp: None, link, next_hop: NextHop::OnLink, metric: 0 }).unwrap();
    let req = |n: usize| PathRequest { source: src, destination: addr(&alloc::format!("198.51.{}.{}", n / 200, n % 200 + 1)), dscp: Dscp::new(0).unwrap() };
    let mut clients: Vec<_> = (0..130).map(|n| { let (c, snap) = s.acquire(req(n)).unwrap(); assert_eq!(snap.path().0.slot, n); Some(c) }).collect();
    assert_eq!(s.acquire(req(130)), Err(Error::Capacity));
    for slot in [129, 70, 64, 3] { s.release(clients[slot].take().unwrap()).unwrap(); }
    for (n, slot) in [3, 64, 70, 129].into_iter().enumerate() { assert_eq!(s.acquire(req(200 + n)).unwrap().1.path().0.slot, slot); }
    assert_eq!(s.acquire(req(300)), Err(Error::Capacity));
    assert!(s.index.lists_idle(|i| s.paths.slots[i].value.as_ref().is_some_and(CachedPath::idle)));
    assert!(s.index.lists_chains(|i| s.paths.slots[i].value.as_ref().map(|p| s.index.bucket(&p.snapshot.key))));
}

#[test]
fn preview_admin_keeps_unchanged_affected_paths_at_max_revision() {
    let (mut s, _, rt, _, _, init) = setup();
    let plan = s.prepare_admin(AdminChange {
        target: AdminTarget::Path(init.path()),
        expected: 0,
        policy: AdminPolicy { discovery_disabled: false, estimate: Some(1200) },
    }, 0, 600).unwrap();
    s.commit_admin(plan).unwrap();
    let cur = s.path_snapshot(init.path()).unwrap();
    s.revision = u64::MAX;
    // Setting a higher route estimate leaves the path's effective estimate at 1200 (snapshot unchanged).
    let plan = s.prepare_admin(AdminChange {
        target: AdminTarget::Route(rt),
        expected: 0,
        policy: AdminPolicy { discovery_disabled: false, estimate: Some(1400) },
    }, 0, 600).unwrap();
    assert!(!plan.is_noop());
    let preview: Vec<_> = s.preview_admin(plan).unwrap().collect();
    assert_eq!(preview, alloc::vec![(cur, cur)]);
    s.commit_admin(plan).unwrap();
    assert_eq!((s.revision(), s.path_snapshot(init.path()).unwrap()), (u64::MAX, cur));
}

#[test]
fn colliding_chains_and_client_members_preserve_invariants() {
    let addr = |t: &str| ScopedAddress::new(t.parse().unwrap(), None).unwrap();
    for collide in [false, true] {
        let mut s = PathService::new(ContextId::new(2), Limits { links: 1, sources: 1, source_owners: 1, routes: 2, paths: 4, clients: 8 }, [9; 16]).unwrap();
        if collide { s.index.collide(); }
        let link = s.register_link(InterfaceKey(1), 1500).unwrap();
        let src = s.register_source(addr("192.0.2.1"), link).unwrap();
        let gw = Route { destination: IpPrefix::new("0.0.0.0".parse().unwrap(), 0).unwrap(), source: None, dscp: None, link, next_hop: NextHop::Gateway(addr("192.0.2.2")), metric: 10 };
        s.add_route(gw).unwrap();
        let req = |n: u8| PathRequest { source: src, destination: addr(&alloc::format!("198.51.100.{}", n + 1)), dscp: Dscp::new(0).unwrap() };
        let (c0, p0) = s.acquire(req(0)).unwrap();
        let (c1, _) = s.acquire(req(0)).unwrap();
        let (c2, p1) = s.acquire(req(1)).unwrap();
        assert_ne!(p0.path(), p1.path());
        // Redirect flow 0 -> carried exact-path policy must only attach to flow 0, not colliding flow 1.
        let plan = s.prepare_admin(AdminChange { target: AdminTarget::Path(p0.path()), expected: 0, policy: AdminPolicy { discovery_disabled: true, estimate: None } }, 0, 600).unwrap();
        s.commit_admin(plan).unwrap();
        s.redirect(p0.key(), addr("192.0.2.2"), addr("192.0.2.3"), false).unwrap();
        let (_, p2) = s.acquire(req(2)).unwrap();
        assert!(!p2.discovery_disabled());
        let (c0, p0_new) = s.rebind(c0, req(0)).unwrap();
        assert!(p0_new.discovery_disabled());
        s.release(c1).unwrap();
        s.release(c2).unwrap();
        s.release(c0).unwrap();
        assert!(s.index.lists_idle(|i| s.paths.slots[i].value.as_ref().is_some_and(CachedPath::idle)));
        assert!(s.index.lists_chains(|i| s.paths.slots[i].value.as_ref().map(|p| s.index.bucket(&p.snapshot.key))));
    }
}

#[test]
fn non_probe_packet_limit_matches_ip_packet_budget_across_all_transitions() {
    let addr = |t: &str| ScopedAddress::new(t.parse().unwrap(), None).unwrap();
    let check = |snap: PathSnapshot| {
        let expected = snap.ip_packet_budget().map_or(0, |b| b.min(snap.first_hop_mtu()));
        assert_eq!(snap.non_probe_packet_limit(), expected);
        assert_eq!(snap.non_probe_packet_limit() != 0, snap.status() == PathStatus::Valid);
    };
    for ipv6 in [false, true] {
        let hops = if ipv6 {
            [NextHop::OnLink, NextHop::Gateway(addr("2001:db8::fe")), NextHop::Forwarder(ForwarderId(1))]
        } else {
            [NextHop::OnLink, NextHop::Gateway(addr("192.0.2.254")), NextHop::Forwarder(ForwarderId(1))]
        };
        for hop in hops {
            let mut s = PathService::new(ContextId::new(11), Limits { links: 1, sources: 1, source_owners: 1, routes: 1, paths: 2, clients: 2 }, [7; 16]).unwrap();
            let link = s.register_link(InterfaceKey(1), 1500).unwrap();
            let src = s.register_source(addr(if ipv6 { "2001:db8::1" } else { "192.0.2.1" }), link).unwrap();
            let prefix = IpPrefix::new((if ipv6 { "::" } else { "0.0.0.0" }).parse().unwrap(), 0).unwrap();
            let rt = s.add_route(Route { destination: prefix, source: None, dscp: None, link, next_hop: hop, metric: 0 }).unwrap();
            let req = PathRequest { source: src, destination: addr(if ipv6 { "2001:db8:1::2" } else { "198.51.100.2" }), dscp: Dscp::new(0).unwrap() };
            let (client, snap) = s.acquire(req).unwrap();
            check(snap);
            // Trusted decrease updates learned_mtu.
            s.trusted_decrease_with_hold(snap.path(), 1380, 600).unwrap();
            let dec = s.snapshot(client).unwrap();
            assert_eq!(dec.non_probe_packet_limit(), 1380);
            check(dec);
            // Confirm delivery raises learned_mtu and clears restriction.
            assert_eq!(s.confirm_delivery(snap.path(), 1440, dec.negative_revision(), 600, 600), Ok(DeliveryConfirmation::Raised));
            let raised = s.snapshot(client).unwrap();
            assert_eq!(raised.non_probe_packet_limit(), 1440);
            check(raised);
            // Link MTU change updates first_hop_mtu via commit_revision.
            s.set_link_mtu(link, 1400).unwrap();
            let shrunk = s.snapshot(client).unwrap();
            assert_eq!(shrunk.non_probe_packet_limit(), 1400);
            check(shrunk);
            // Admin discovery_disabled without admin_estimate.
            let plan = s.prepare_admin(AdminChange { target: AdminTarget::Path(snap.path()), expected: 0, policy: AdminPolicy { discovery_disabled: true, estimate: None } }, 700, 600).unwrap();
            for (before, after) in s.preview_admin(plan).unwrap() {
                check(before);
                check(after);
            }
            s.commit_admin(plan).unwrap();
            let dis = s.snapshot(client).unwrap();
            let expected_dis = if ipv6 { 1280 } else if matches!(hop, NextHop::OnLink) { 1400 } else { 576 };
            assert_eq!(dis.non_probe_packet_limit(), expected_dis);
            check(dis);
            // Admin discovery_disabled with admin_estimate.
            let plan = s.prepare_admin(AdminChange { target: AdminTarget::Path(snap.path()), expected: plan.generation(), policy: AdminPolicy { discovery_disabled: true, estimate: Some(1300) } }, 800, 600).unwrap();
            s.commit_admin(plan).unwrap();
            let est = s.snapshot(client).unwrap();
            assert_eq!(est.non_probe_packet_limit(), if ipv6 { 1280 } else { 1300 });
            check(est);
            // Route removal invalidates the snapshot -> limit becomes 0.
            s.remove_route(rt).unwrap();
            let inv = s.snapshot(client).unwrap();
            assert_eq!(inv.non_probe_packet_limit(), 0);
            check(inv);
        }
    }
}
