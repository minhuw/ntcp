mod common;
use common::{addr, clean, new_service, req, route};
use ntcp_path::*;

fn tight_service() -> (PathService, LinkId, RouteId, PathRequest, ClientId, PathSnapshot) {
    let mut s = new_service(700, Limits { links: 1, sources: 1, source_owners: 1, routes: 1, paths: 2, clients: 2 });
    let link = s.register_link(InterfaceKey(1), 9001).unwrap();
    let src = s.register_source(addr("192.0.2.1"), link).unwrap();
    let rt = s.add_route(Route { next_hop: NextHop::Gateway(addr("192.0.2.254")), ..route(link, "0.0.0.0", 0, 100) }).unwrap();
    let r = req(src, "198.51.100.1");
    let (c, snap) = s.acquire(r).unwrap();
    clean(&mut s, c);
    (s, link, rt, r, c, snap)
}

#[test]
fn full_authority_failures_and_invalidation_during_old_reads() {
    for dirty in [false, true] {
        let (mut s, link, rt, r, c, init) = tight_service();
        if dirty { s.trusted_decrease(init.path(), 1492).unwrap(); }
        let before = (s.revision(), s.usage(), s.snapshot(c), s.is_dirty(c));
        let def = s.route(rt).unwrap();
        assert_eq!((s.register_link(InterfaceKey(2), 1500), s.register_source(addr("192.0.2.2"), link), s.add_route(Route { metric: 0, ..def })), (Err(Error::Capacity), Err(Error::Capacity), Err(Error::Capacity)));
        assert_eq!((s.revision(), s.usage(), s.snapshot(c), s.is_dirty(c), s.resolve(r).unwrap().key()), (before.0, before.1, before.2, before.3, init.key()));
    }

    let (mut s, _, rt, r, a, init) = tight_service();
    let (b, _) = s.acquire(r).unwrap();
    clean(&mut s, b);
    s.trusted_decrease(init.path(), 1500).unwrap();
    let read_n = s.snapshot(a).unwrap();
    s.trusted_decrease(init.path(), 1492).unwrap();
    s.remove_route(rt).unwrap();
    let inv = s.snapshot(a).unwrap();
    assert_eq!(inv.status(), PathStatus::Invalidated(InvalidationReason::RouteRemoved));
    for c in [a, b] {
        s.acknowledge(c, read_n.stamp()).unwrap();
        assert!(s.is_dirty(c).unwrap() && s.rebind(c, r) == Err(Error::NoRoute) && s.snapshot(c) == Ok(inv));
    }
    s.acknowledge(a, inv.stamp()).unwrap();
    assert_eq!((s.is_dirty(a), s.is_dirty(b), s.snapshot(a).unwrap().mms_s()), (Ok(false), Ok(true), Err(Error::Invalidated)));
    s.release(a).unwrap();
    assert_eq!((s.path_pins(init.path()), s.is_dirty(b)), (Ok(1), Ok(true)));

    // Source owner claim capacity failure preserves active global source.
    let mut s = new_service(701, Limits { links: 2, sources: 2, source_owners: 1, routes: 1, paths: 1, clients: 1 });
    let la = s.register_link(InterfaceKey(1), 1500).unwrap();
    let lb = s.register_link(InterfaceKey(2), 1500).unwrap();
    let src = s.register_source(addr("192.0.2.1"), la).unwrap();
    s.add_route(route(lb, "0.0.0.0", 0, 0)).unwrap();
    let (c, init) = s.acquire(req(src, "198.51.100.1")).unwrap();
    s.trusted_decrease(init.path(), 1400).unwrap();
    let before = (s.revision(), s.usage(), s.snapshot(c), s.is_dirty(c));
    assert_eq!((s.register_source(addr("192.0.2.1"), lb), s.register_source(addr("192.0.2.2"), lb)), (Err(Error::Capacity), Err(Error::Capacity)));
    assert_eq!((s.revision(), s.usage(), s.snapshot(c), s.is_dirty(c)), before);
}

#[test]
fn live_fallback_descends_to_floor_under_each_runtime_table_without_touching_first_hop() {
    for table in [Ipv4Plateaus::CONTEMPORARY, Ipv4Plateaus::RFC1191, Ipv4Plateaus::new(&[9001, 1500, 1400, 68]).unwrap()] {
        for header in [20, 60] {
            let (mut s, link, rt, _, c, init) = tight_service();
            s.set_ipv4_plateaus(table).unwrap();
            let fwd = s.route(rt).unwrap();
            let mut cur = 9001;
            while cur > 68 {
                let exp = table.next_lower(cur - header);
                let snap = s.path_snapshot(init.path()).unwrap();
                let cand = snap.ipv4_plateaus().unwrap().legacy_fallback(snap.pmtu_estimate().unwrap(), cur, header, cur).unwrap();
                assert_eq!(s.trusted_decrease(init.path(), cand), Ok(EstimateChange::Decreased));
                let now = s.snapshot(c).unwrap();
                assert_eq!((now.ip_packet_budget(), now.learned_mtu(), now.first_hop_mtu(), s.link(link).unwrap().mtu, s.route(rt)), (Ok(exp), Some(exp), 9001, 9001, Ok(fwd)));
                cur = exp;
            }
            let last = clean(&mut s, c);
            let cand = last.ipv4_plateaus().unwrap().legacy_fallback(last.pmtu_estimate().unwrap(), 68, header, 68).unwrap();
            assert_eq!((s.trusted_decrease(init.path(), cand), s.is_dirty(c), last.mms_s()), (Ok(EstimateChange::Unchanged), Ok(false), Ok(48)));
        }
    }
}
