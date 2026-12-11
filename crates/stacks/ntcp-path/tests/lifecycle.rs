mod common;
use common::{addr, assert_invalid, clean, limits, new_service, pfx, req, route, scoped, setup};
use ntcp_path::*;

#[test]
//= https://www.rfc-editor.org/rfc/rfc1191#section-6.1
//= type=test
//= reason=T7 PathService exposes minimum-header MMS_S, complete-header budgets and versioned notifications with exact acknowledgements. T8 Host applies snapshots to actual native/TUN TCP owners and gates every reserved physical submission. Independent-reader/coalescing tests preserve readN/update/ackN; validated cross-protocol publication remains T9/T10.
//# A way to learn of changes in the value of MMS_S, the "maximum send transport-message size", which is derived from the Path MTU by subtracting the minimum IP header size.
//= https://www.rfc-editor.org/rfc/rfc1191#section-6.2
//= type=test
//= reason=Managed factories acquire per-host records from configured network/default routes before TCP construction, initializing unlearned budgets from the physical first hop. Trusted decreases change only per-host learned estimates, preserving forwarding routes and independent first-hop facts. Dual-family two-Endpoint tests exercise both route selections, first SYN/hidden child and later decreases without forwarding-route mutation. Generic ICMP publication remains the separate 1191-057 obligation.
//# When the first packet is sent to a host for which no per-host route exists, a route is chosen either from the set of per-network routes, or from the set of default routes. The PMTU fields in these route entries should be initialized to be the MTU of the associated first-hop data link, and must never be changed by the PMTU Discovery process. (PMTU Discovery only creates or changes entries for per-host routes). Until a Datagram Too Big message is received, the PMTU associated with the initially-chosen route is presumed to be accurate.
//= https://www.rfc-editor.org/rfc/rfc1191#section-6.2
//= type=test
//= reason=PathService marks every client of a path dirty on each trusted decrease and on link MTU, route, source, link or plateau changes. Host::service_changes, run on every native service_egress and MTU-refresh pass and every tun_echo transmit pass, brings each dirty TCP binding (reserved owners included, budget only, no repair) and each Host UDP flow (a coalesced per-flow change slot carrying MMS_S and the payload limit) to the newest snapshot and acknowledges exactly that version; a failing client stays dirty without stopping the others, and stateless leases and every physical submission revalidate against the current version. Dual-family Host tests (two TCP flows plus a UDP flow, held scalar, zero-copy and partial software GSO reservations, a randomized multi-client model), native reservation-race tests and the isolated namespace shared-fanout case, in which a real router PTB quotes only TCP flow A, verify it.
//# The packetization layers must be notified about decreases in the PMTU. Any packetization layer instance (for example, a TCP connection) that is actively using the path must be notified if the PMTU estimate is decreased.
fn independent_clients_share_network_decreases_and_coalesce_without_consuming_reads() {
    for ipv6 in [false, true] {
        let (mut s, link, parent, r) = setup(4, 4, ipv6, 9001);
        let (a, initial) = s.acquire(r).unwrap();
        let (b, sibling) = s.acquire(r).unwrap();
        assert!(a != b && initial == sibling && s.path_pins(initial.path()) == Ok(2));
        clean(&mut s, a);
        clean(&mut s, b);
        let parent_before = s.route(parent).unwrap();
        let path = initial.path();
        assert_eq!(s.trusted_decrease(path, 1500), Ok(EstimateChange::Decreased));
        assert_eq!(s.trusted_decrease(path, 1492), Ok(EstimateChange::Decreased));
        let read_n = s.snapshot(a).unwrap();
        assert_eq!((read_n.learned_mtu(), read_n.mms_s(), s.snapshot(b)), (Some(1492), Ok(if ipv6 { 1452 } else { 1472 }), Ok(read_n)));
        assert_eq!((s.is_dirty(a), s.is_dirty(b)), (Ok(true), Ok(true)));
        assert_eq!(s.trusted_decrease(path, 1460), Ok(EstimateChange::Decreased));
        s.acknowledge(a, read_n.stamp()).unwrap();
        assert!(s.is_dirty(a).unwrap());
        assert_eq!(clean(&mut s, a).learned_mtu(), Some(1460));
        assert_eq!((s.is_dirty(a), s.is_dirty(b)), (Ok(false), Ok(true)));
        s.acknowledge(b, read_n.stamp()).unwrap();
        assert!(s.is_dirty(b).unwrap());
        clean(&mut s, b);
        let state = (s.revision(), s.usage(), s.snapshot(a));
        for c in [1460, 1492, 9001] {
            assert_eq!(s.trusted_decrease(path, c), Ok(EstimateChange::Unchanged));
        }
        for c in [0, if ipv6 { 1279 } else { 67 }, if ipv6 { 65576 } else { 65536 }] {
            assert_eq!(s.trusted_decrease(path, c), Err(Error::InvalidArgument));
        }
        assert_eq!((s.revision(), s.usage(), s.snapshot(a)), state);
        assert_eq!((s.link(link).unwrap().mtu, s.route(parent)), (9001, Ok(parent_before)));
        let (_, other) = s.acquire(PathRequest { destination: addr(if ipv6 { "2001:db8:1::100" } else { "198.51.100.100" }), ..r }).unwrap();
        assert_eq!((other.learned_mtu(), other.ip_packet_budget()), (None, Ok(9001)));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc1191#section-6.2
//= type=test
//= reason=T7 PathService keys learned estimates by canonical context, source, destination/scope, routing DSCP, link, next-hop and route generation, excluding ECN and ports. T8 Host binds actual native/TUN TCP owners to these records; public tests preserve source/destination/DSCP/scoped-link isolation.
//# In general, the IP layer should associate each PMTU value that it has learned with a specific path. A path is identified by a source address, a destination address and an IP type-of-service. (Some implementations do not record the source address of paths; this is acceptable for single-homed hosts, which have only one possible source address.)
fn cached_estimates_are_isolated_by_source_dscp_destination_and_ecn_is_excluded() {
    let (mut s, link, _, r) = setup(8, 12, false, 9001);
    let src2 = s.register_source(addr("192.0.2.2"), link).unwrap();
    let (first, initial) = s.acquire(r).unwrap();
    s.trusted_decrease(initial.path(), 1400).unwrap();
    for ecn in 0..4 {
        let (_, same) = s.acquire(PathRequest { dscp: Dscp::from_traffic_class(ecn), ..r }).unwrap();
        assert_eq!((same.path(), same.learned_mtu()), (initial.path(), Some(1400)));
    }
    for alt in [
        PathRequest { source: src2, ..r },
        PathRequest { dscp: Dscp::new(46).unwrap(), ..r },
        PathRequest { destination: addr("198.51.100.100"), ..r },
    ] {
        let (_, snap) = s.acquire(alt).unwrap();
        assert!(snap.path() != initial.path() && snap.learned_mtu().is_none() && snap.ip_packet_budget() == Ok(9001));
    }
    assert_eq!(s.snapshot(first).unwrap().learned_mtu(), Some(1400));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc1191#section-6.3
//= type=test
//= reason=T7 PathService invalidates bound paths on route/source/link changes, including shadowing routes, route removal and a source address or egress link that moves to or leaves another interface (ntcp-path tests/lifecycle.rs every_route_mutation_reconsiders_pinned_paths_including_live_shadowed_routes, source_ownership_and_link_deletion_only_revoke_lost_authority, egress_link_removal_and_recreation_never_reuses_a_bound_path). T8 Host rebinds actual native/TUN TCP owners, and T10 Host::service_changes notifies every TCP binding and Host UDP flow of the replacement on the next service pass (a failed rebind stays dirty with bounded backpressure, then converges once the bad route is deleted: failed_client_stays_dirty_while_others_are_served) while the submission barrier refuses held packets the current path no longer carries (dual-family Host and native reservation-race tests). T9 correlation never lets a stale or invalidated path incarnation change an estimate. T18 receives IPv4 and ICMPv6 Redirects, validated against the destination's current first hop, the arrival link and the quoted traffic (the live connection its addresses and ports name, for an IPv4 Redirect only with the quoted sequence in that connection's send window as Linux checks it, or an exact committed submission of a stateless reply or datagram), as bounded overrides beneath the selected administrative route (PathService::redirect); installing or replacing one and each event that ends one (route replacement or removal, link removal, neighbor unreachability, loss of the IPv6 Router flag, eviction) invalidates the affected paths, and Host::service_changes then notifies their TCP and UDP clients (ntcp-path tests/redirect.rs, ntcp-host src/tests/redirect.rs). Namespace evidence (T19, integration/rfc_host redirect cases, IPv4 and IPv6): after a Linux router R1's route to the destination moves to R2 on the shared link, R1's kernel answers the native runtime's next captured submission with a Redirect (its OutRedirects or Icmp6OutRedirects counter rising by the Redirects captured) naming R2 and quoting that submission; the native runtime accepts it, both established TCP flows and a later connection then leave with R2's Ethernet address, ntcp-pathctl shows the replacement path identity, next hop and client membership, a destination outside the Redirect keeps R1, and every stream completes with exact hashes.
//# PMTU estimates may disappear from the routing table if the per-host routes are removed; this can happen in response to an ICMP Redirect message, or because certain routing-table daemons delete old routes after several minutes. Also, on a multi-homed host a topology change may result in the use of a different source interface. When this happens, if the packetization layer is not notified then it may continue to use a cached PMTU value that is now too small. One solution is to notify the packetization layer of a possible PMTU change whenever a Redirect message causes a route change, and whenever a route is simply deleted from the routing table.
fn every_route_mutation_reconsiders_pinned_paths_including_live_shadowed_routes() {
    for op in 0..5 {
        let (mut s, link, parent, r) = setup(4, 4, false, 9001);
        let b = s.register_link(InterfaceKey(2), 1500).unwrap();
        let alt = s.add_route(route(b, "0.0.0.0", 0, 200)).unwrap();
        let (a, orig) = s.acquire(r).unwrap();
        let (sib, _) = s.acquire(r).unwrap();
        s.trusted_decrease(orig.path(), 1300).unwrap();
        let before = clean(&mut s, a);
        clean(&mut s, sib);
        let (other, other_before) = s.acquire(PathRequest { destination: addr("203.0.113.1"), ..r }).unwrap();
        clean(&mut s, other);
        match op {
            0 => { s.add_route(route(b, "198.51.100.0", 24, 100)).unwrap(); }
            1 => { s.add_route(route(b, "0.0.0.0", 0, 50)).unwrap(); }
            2 => { s.replace_route(alt, route(b, "0.0.0.0", 0, 50)).unwrap(); }
            3 => { s.replace_route(parent, Route { next_hop: NextHop::Gateway(addr("192.0.2.254")), ..route(link, "0.0.0.0", 0, 100) }).unwrap(); }
            _ => { s.remove_route(parent).unwrap(); }
        }
        let reason = if op < 3 { InvalidationReason::SelectionChanged } else { InvalidationReason::RouteRemoved };
        let inv = assert_invalid(&s, a, before, reason);
        assert_eq!(s.snapshot(sib), Ok(inv));
        if op == 0 {
            assert_eq!((s.route(parent).unwrap().link, s.snapshot(other), s.is_dirty(other)), (link, Ok(other_before), Ok(false)));
        }
        clean(&mut s, a);
        assert_eq!((s.snapshot(a).unwrap().ip_packet_budget(), s.trusted_decrease(orig.path(), 1200)), (Err(Error::Invalidated), Err(Error::Invalidated)));
        let (new_c, reb) = s.rebind(a, r).unwrap();
        assert!(new_c != a && s.snapshot(a) == Err(Error::StaleHandle) && reb.path() != orig.path() && reb.learned_mtu().is_none());
        assert_eq!((reb.first_hop_mtu(), s.path_pins(orig.path()), s.acknowledge(new_c, before.stamp())), (if op == 3 { 9001 } else { 1500 }, Ok(1), Err(Error::InvalidArgument)));
        s.release(sib).unwrap();
        assert_eq!(s.path_pins(orig.path()), Ok(0));
    }
    // Sticky invalidation even when original route becomes best again.
    let (mut s, link, _, r) = setup(2, 2, false, 1500);
    let (c, old) = s.acquire(r).unwrap();
    clean(&mut s, c);
    let shadow = s.add_route(route(link, "198.51.100.99", 32, 0)).unwrap();
    let inv = s.snapshot(c).unwrap();
    s.remove_route(shadow).unwrap();
    assert_eq!((s.resolve(r).unwrap().key(), s.snapshot(c)), (old.key(), Ok(inv)));
    let (_, new) = s.rebind(c, r).unwrap();
    assert!(new.key() == old.key() && new.path() != old.path());
}

#[test]
fn source_ownership_and_egress_link_deletion_only_revoke_lost_authority() {
    for ipv6 in [false, true] {
        for remove_link in [false, true] {
            let (mut s, a, parent, r) = setup(6, 6, ipv6, 1500);
            let b = s.register_link(InterfaceKey(2), 9001).unwrap();
            let ip = s.source_address(r.source).unwrap();
            assert_eq!(s.register_source(ip, b), Ok(r.source));
            s.replace_route(parent, route(b, if ipv6 { "::" } else { "0.0.0.0" }, 0, 0)).unwrap();
            let other_src = s.register_source(addr(if ipv6 { "2001:db8::2" } else { "192.0.2.2" }), b).unwrap();
            let (c, initial) = s.acquire(r).unwrap();
            let (o, o_init) = s.acquire(PathRequest { source: other_src, ..r }).unwrap();
            clean(&mut s, c);
            clean(&mut s, o);
            if remove_link { s.remove_link(a).unwrap(); } else { s.remove_source_owner(r.source, a).unwrap(); }
            assert_eq!((s.snapshot(c), s.is_dirty(c)), (Ok(initial), Ok(false)));
            s.remove_source_owner(r.source, b).unwrap();
            assert_invalid(&s, c, initial, InvalidationReason::SourceRemoved);
            assert_eq!((s.snapshot(o), s.is_dirty(o)), (Ok(o_init), Ok(false)));
            let recreated = s.register_source(ip, b).unwrap();
            assert!(recreated != r.source && s.rebind(c, r) == Err(Error::StaleHandle));
            assert_ne!(s.rebind(c, PathRequest { source: recreated, ..r }).unwrap().1.path(), initial.path());
            s.remove_link(b).unwrap();
            assert!(matches!(s.snapshot(o).unwrap().status(), PathStatus::Invalidated(_)));
        }
    }
    let (mut s, a, _, r) = setup(3, 3, false, 1500);
    let b = s.register_link(InterfaceKey(2), 1492).unwrap();
    let sel = s.add_route(route(b, "198.51.100.0", 24, 0)).unwrap();
    let (c, init) = s.acquire(r).unwrap();
    s.trusted_decrease(init.path(), 1400).unwrap();
    let before = clean(&mut s, c);
    s.remove_link(b).unwrap();
    assert_invalid(&s, c, before, InvalidationReason::LinkRemoved);
    assert_eq!(s.route(sel), Err(Error::StaleHandle));
    let b2 = s.register_link(InterfaceKey(2), 1492).unwrap();
    assert_ne!(b, b2);
    s.add_route(route(b2, "198.51.100.0", 24, 0)).unwrap();
    let (_, new) = s.rebind(c, r).unwrap();
    assert_eq!((new.key().link(), new.learned_mtu(), s.link(a).unwrap().mtu), (b2, None, 1500));
}

#[test]
fn link_mtu_admin_changes_nondecreasing_feedback_and_masked_decreases() {
    for ipv6 in [false, true] {
        let wire_max = if ipv6 { 65575 } else { 65535 };
        let (mut s, link, parent, r) = setup(3, 4, ipv6, 9001);
        let (a, first) = s.acquire(r).unwrap();
        let (b, _) = s.acquire(r).unwrap();
        let (c, _) = s.acquire(PathRequest { destination: addr(if ipv6 { "2001:db8:1::100" } else { "198.51.100.100" }), ..r }).unwrap();
        s.trusted_decrease(first.path(), 1400).unwrap();
        for x in [a, b, c] { clean(&mut s, x); }
        for (mtu, learned_b, unlearned_b) in [(1280, 1280, 1280), (9001, 1400, 9001), (100_000, 1400, wire_max)] {
            let old = s.snapshot(a).unwrap();
            s.set_link_mtu(link, mtu).unwrap();
            for x in [a, b, c] {
                let now = s.snapshot(x).unwrap();
                assert!(s.is_dirty(x).unwrap() && now.first_hop_mtu() == mtu && now.status() == PathStatus::Valid && now.version() > old.version());
                clean(&mut s, x);
            }
            assert_eq!((s.snapshot(a).unwrap().learned_mtu(), s.snapshot(a).unwrap().ip_packet_budget(), s.snapshot(c).unwrap().ip_packet_budget()), (Some(1400), Ok(learned_b), Ok(unlearned_b)));
        }

        // Nondecreasing feedback preserves unlearned state & allows later administrative growth.
        for (init_mtu, exposed, masked) in [(1500, 1500, false), (1280, 1500, true), (100_000, 100_000, false)] {
            let (mut s, link, _, r) = setup(1, 2, ipv6, init_mtu);
            let (a, initial) = s.acquire(r).unwrap();
            let (b, _) = s.acquire(r).unwrap();
            s.set_link_mtu(link, exposed).unwrap();
            let est = s.snapshot(a).unwrap().ip_packet_budget().unwrap();
            if masked { s.set_link_mtu(link, 1280).unwrap(); }
            clean(&mut s, a);
            let before = clean(&mut s, b);
            let (rev, usage) = (s.revision(), s.usage());
            for cand in [est, est.saturating_add(1).min(wire_max), wire_max] {
                assert_eq!(s.trusted_decrease(initial.path(), cand), Ok(EstimateChange::Unchanged));
                assert_eq!((s.revision(), s.usage(), s.snapshot(a), s.is_dirty(a)), (rev, usage, Ok(before), Ok(false)));
            }
            s.set_link_mtu(link, 100_001).unwrap();
            let grown = s.snapshot(a).unwrap();
            assert_eq!((grown.learned_mtu(), grown.ip_packet_budget(), s.is_dirty(b)), (None, Ok(wire_max), Ok(true)));
            assert_eq!(s.trusted_decrease(initial.path(), 9001), Ok(EstimateChange::Decreased));
        }

        // Masked decrease during link reduction retains lower ceiling when link grows back.
        let (mut s, link, _, r) = setup(1, 2, ipv6, 1500);
        let (a, sub) = s.acquire(r).unwrap();
        let (b, _) = s.acquire(r).unwrap();
        s.trusted_decrease(sub.path(), 1400).unwrap();
        s.set_link_mtu(link, 1280).unwrap();
        let masked = clean(&mut s, a);
        clean(&mut s, b);
        assert_eq!(s.trusted_decrease(sub.path(), 1300), Ok(EstimateChange::Decreased));
        let learned = s.snapshot(a).unwrap();
        assert_eq!((learned.first_hop_mtu(), learned.learned_mtu(), learned.ip_packet_budget(), s.snapshot(b)), (1280, Some(1300), Ok(1280), Ok(learned)));
        s.acknowledge(a, masked.stamp()).unwrap();
        assert!(s.is_dirty(a).unwrap());
        clean(&mut s, a);
        clean(&mut s, b);
        s.set_link_mtu(link, 1500).unwrap();
        let grown = s.snapshot(a).unwrap();
        assert_eq!((grown.learned_mtu(), grown.ip_packet_budget(), s.route(parent).is_ok()), (Some(1300), Ok(1300), true));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc1191#section-6.2
//= type=test
//= reason=T7 PathService maintains bounded per-host resolved routing records with independent learned estimates and exact first-hop authority. Every acquired active destination is pinned by its clients; capacity exhaustion preserves active records, and deterministic idle eviction uses fresh generations. Public tests exercise shared pinning, full-cache backpressure, idle reuse and repeated release cycles. Received ICMP Redirects become bounded destination overrides beneath the selected administrative route, not new owner routes (PathService::redirect, 1191-074).
//# The obvious place to store this association is as a field in the routing table entries. A host will not have a route for every possible destination, but it should be able to cache a per-host route for every active destination. (This requirement is already imposed by the need to process ICMP Redirect messages.)
fn active_pinning_full_cache_atomic_rebind_idle_eviction_and_stale_handles() {
    let (mut s, link, _, r) = setup(1, 3, false, 1500);
    let (a, orig) = s.acquire(r).unwrap();
    let (b, _) = s.acquire(r).unwrap();
    s.trusted_decrease(orig.path(), 1400).unwrap();
    clean(&mut s, a);
    clean(&mut s, b);
    let diff = PathRequest { destination: addr("198.51.100.100"), ..r };
    let snap = (s.usage(), s.revision(), s.snapshot(a), s.is_dirty(a));
    assert_eq!((s.acquire(diff), s.rebind(a, diff)), (Err(Error::Capacity), Err(Error::Capacity)));
    assert_eq!((s.usage(), s.revision(), s.snapshot(a), s.is_dirty(a)), snap);
    let shadow = s.add_route(route(link, "198.51.100.0", 24, 0)).unwrap();
    let pending = s.snapshot(a).unwrap();
    assert_eq!(s.rebind(a, r), Err(Error::Capacity));
    s.release(b).unwrap();
    assert_eq!((s.release(b), s.path_pins(orig.path()), s.rebind(a, r)), (Err(Error::StaleHandle), Ok(1), Err(Error::Capacity)));
    s.release(a).unwrap();
    let (c2, new) = s.acquire(r).unwrap();
    assert!(c2 != a && new.path() != orig.path() && new.key().route() == shadow && new.learned_mtu().is_none());
    assert_eq!(
        (s.path_snapshot(orig.path()), s.acknowledge(c2, pending.stamp()), s.trusted_decrease(orig.path(), 1200), s.release(a)),
        (Err(Error::StaleHandle), Err(Error::InvalidArgument), Err(Error::StaleHandle), Err(Error::StaleHandle))
    );

    // Client capacity preserves idle paths & rebind reuses client slot.
    let (mut s, _, _, r) = setup(2, 1, false, 1500);
    let (a, old) = s.acquire(r).unwrap();
    s.trusted_decrease(old.path(), 1400).unwrap();
    s.release(a).unwrap();
    let (other, other_p) = s.acquire(PathRequest { destination: addr("203.0.113.1"), ..r }).unwrap();
    let before = (s.usage(), s.revision(), s.snapshot(other));
    assert_eq!(s.acquire(r), Err(Error::Capacity));
    assert_eq!((s.usage(), s.revision(), s.snapshot(other), s.path_snapshot(old.path()).unwrap().learned_mtu()), (before.0, before.1, before.2, Some(1400)));
    let (new, cached) = s.rebind(other, r).unwrap();
    assert!(new != other && cached.path() == old.path() && cached.learned_mtu() == Some(1400));
    assert_eq!((s.path_pins(old.path()), s.path_pins(other_p.path()), s.release(other)), (Ok(1), Ok(0), Err(Error::StaleHandle)));

    // Deterministic idle eviction & slot reuse.
    let (mut s, _, _, r) = setup(2, 2, false, 1500);
    let (a, first) = s.acquire(r).unwrap();
    let (b, second) = s.acquire(PathRequest { destination: addr("203.0.113.1"), ..r }).unwrap();
    s.release(a).unwrap();
    s.release(b).unwrap();
    for n in 1..=20 {
        let (c, snap) = s.acquire(PathRequest { destination: addr(&format!("198.18.0.{n}")), ..r }).unwrap();
        assert_eq!((s.usage().paths, s.usage().clients, s.path_snapshot(second.path()), s.path_snapshot(first.path())), (2, 1, Ok(second), Err(Error::StaleHandle)));
        s.trusted_decrease(snap.path(), 1300).unwrap();
        s.release(c).unwrap();
    }
    for (paths, clients) in [(0, 1), (1, 0), (0, 0)] {
        let (mut s, _, _, r) = setup(paths, clients, false, 1500);
        assert_eq!(s.acquire(r), Err(Error::Capacity));
    }
    for (p, c) in [(usize::MAX, 0), (0, usize::MAX)] {
        assert!(matches!(PathService::new(ContextId::new(1), limits(p, c), [1; 16]), Err(Error::Capacity)));
    }
}

#[test]
fn dirty_queue_slot_reuse_and_complete_header_budgets() {
    let (mut s, _, _, r) = setup(4, 4, false, 1500);
    let (a, first) = s.acquire(r).unwrap();
    let (b, _) = s.acquire(r).unwrap();
    assert_eq!((s.queued_dirty(), s.take_dirty(), s.take_dirty(), s.take_dirty()), (2, Some(a), Some(b), None));
    clean(&mut s, a);
    clean(&mut s, b);
    s.trusted_decrease(first.path(), 1400).unwrap();
    s.trusted_decrease(first.path(), 1300).unwrap();
    assert_eq!(s.queued_dirty(), 2);
    clean(&mut s, a);
    assert_eq!((s.take_dirty(), s.take_dirty()), (None, Some(b)));
    s.requeue_dirty(b).unwrap();
    s.requeue_dirty(a).unwrap();
    assert_eq!((s.queued_dirty(), s.take_dirty()), (1, Some(b)));
    clean(&mut s, b);
    s.requeue_dirty(b).unwrap();
    assert_eq!(s.queued_dirty(), 0);
    let (c, _) = s.acquire(r).unwrap();
    s.release(c).unwrap();
    assert_eq!(s.take_dirty(), None);
    let (reb, _) = s.rebind(b, PathRequest { destination: addr("203.0.113.1"), ..r }).unwrap();
    assert_eq!((s.requeue_dirty(b), s.take_dirty(), reb.index()), (Err(Error::StaleHandle), Some(reb), b.index()));

    for (ipv6, mtu, mms, cases) in [
        (false, 1500, 1480, vec![(20, 20, 1460), (60, 60, 1380), (24, 32, 1444)]),
        (true, 1500, 1460, vec![(40, 20, 1440), (64, 32, 1404), (80, 60, 1360)]),
        (false, 68, 48, vec![(20, 20, 28), (60, 8, 0)]),
        (true, 1280, 1240, vec![(40, 20, 1220), (80, 60, 1140)]),
        (false, 100_000, 65515, vec![(20, 20, 65495), (60, 60, 65415)]),
        (true, 100_000, 65535, vec![(40, 20, 65515), (80, 60, 65435)]),
    ] {
        let (mut s, _, _, r) = setup(1, 1, ipv6, mtu);
        let (_, snap) = s.acquire(r).unwrap();
        assert_eq!((snap.first_hop_mtu(), snap.mms_s()), (mtu, Ok(mms)));
        for (ip, tr, exp) in cases {
            assert_eq!((snap.payload_budget(ip, tr, None), snap.payload_budget(ip, tr, Some(1000)), snap.payload_budget(ip, tr, Some(0))), (Ok(exp), Ok(exp.min(1000)), Ok(0)));
        }
        assert_eq!(snap.payload_budget(if ipv6 { 39 } else { 19 }, 20, None), Err(Error::InvalidArgument));
        assert_eq!(snap.payload_budget(if ipv6 { 40 } else { 20 }, mtu, None), Err(Error::InvalidArgument));
    }
}

#[test]
fn scoped_paths_foreign_context_and_failed_transactions() {
    let mut s = new_service(200, limits(4, 4));
    let mut clients = Vec::new();
    for i in 1..=2 {
        let link = s.register_link(InterfaceKey(i), 1500).unwrap();
        let src = s.register_source(scoped("fe80::1", link), link).unwrap();
        s.add_route(route(link, "fe80::", 64, 0)).unwrap();
        let pair = s.acquire(PathRequest { source: src, destination: scoped("fe80::99", link), dscp: Dscp::new(0).unwrap() }).unwrap();
        clean(&mut s, pair.0);
        clients.push(pair);
    }
    let [(a, first), (b, second)] = clients[..] else { unreachable!() };
    s.trusted_decrease(first.path(), 1280).unwrap();
    assert_eq!((s.snapshot(b), s.is_dirty(b), s.acknowledge(a, second.stamp())), (Ok(second), Ok(false), Err(Error::InvalidArgument)));
    let (mut foreign, _, _, r) = setup(1, 1, true, 1500);
    let (other, snap) = foreign.acquire(r).unwrap();
    assert_eq!((s.release(other), foreign.release(a), s.path_snapshot(snap.path()), s.trusted_decrease(snap.path(), 1280)), (Err(Error::ForeignContext), Err(Error::ForeignContext), Err(Error::ForeignContext), Err(Error::ForeignContext)));

    let (mut s, link, id, r) = setup(2, 2, false, 1500);
    let (c, _) = s.acquire(r).unwrap();
    let before = clean(&mut s, c);
    let def = s.route(id).unwrap();
    let unrelated = s.register_link(InterfaceKey(2), 1500).unwrap();
    assert!(s.replace_route(id, Route { next_hop: NextHop::Gateway(addr("2001:db8::ff")), ..def }).is_err());
    assert!(s.remove_source_owner(r.source, unrelated).is_err());
    assert_eq!(s.set_link_mtu(link, 67), Err(Error::InvalidArgument));
    assert_eq!((s.snapshot(c), s.is_dirty(c)), (Ok(before), Ok(false)));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc1191#section-6.2
//= type=test
//= reason=PathService keeps per-host learned estimates keyed by the path, created on first use with the current route's first hop, and never changes forwarding routes. Host ICMP dispatch derives the estimate from a nonzero Next-Hop MTU or the RFC1191 section 5 plateau below the quoted length, corrected against the Host's shared path estimate, RFC 1191 section 5's current PMTU estimate, never the connection's estimate, requires a correlated quote (for a TCP connection, its four-tuple and an in-window quoted sequence, RFC 5927 section 4.1 as Linux checks it, about the connection's current path; otherwise committed submission evidence of a stateless reply or datagram) and lowers the per-host record only when lower. A correlated TCP report about the connection's current path at or above its proven delivery lowers the record at once (the larger of the Host and TCP estimates) and otherwise restarts its hold. One below proven delivery is deferred whatever the connection's loss-inferred estimate and changes nothing shared (no decrease, hold restart or notification) until the connection applies exactly that report at the quoted data's timeout; Host::service_changes then publishes the larger of the Host estimate and the report's own policy-derived size, so a loss-inferred value never leaks. Cumulative progress past the quoted data refutes it, and released owners, rebound paths and subsumed results publish nothing. Stale or evicted path incarnations are never resurrected or changed. Dual-family Host tests (including legacy IPv4 reports without a Next-Hop MTU, compared with and without prior black-hole loss inference: identical derived size, deferral and publication) and real router PTBs in the isolated namespace gate verify it.
//# When a Datagram Too Big message is received, the ICMP layer determines a new estimate for the Path MTU (either from a non-zero Next-Hop MTU value in the packet, or using the method described in section 5). If a per-host route for this path does not exist, then one is created (almost as if a per-host ICMP Redirect is being processed; the new route uses the same first-hop router as the current route). If the PMTU estimate associated with the per-host route is higher than the new estimate, then the value in the routing entry is changed.
//= https://www.rfc-editor.org/rfc/rfc1191#section-7
//= type=test
//= reason=T7 canonical bounded16 IPv4 policy selects nine contemporary values from AWS EC2 and Google VPC MTU documentation, RFC2516 PPPoE and RFC791 wire/fallback/floor limits. PathService defaults to this compact policy and atomically replaces validated tables at runtime without source changes; public tests exercise historical/custom/contemporary replacement and fallback. The low-level ntcp adapter preserves historical defaults and Error compatibility. The Host owner also replaces the table at runtime through Host::admin_set_ipv4_plateaus (the Administration capability, the same validated PathService replacement), which the ntcp-pathctl utility's plateaus command reaches through the opt-in local control socket of the native runtime and tun_echo, the counterpart of the suggested ioctl (ntcp-path-control tests/control.rs).
//# We do not expect that the values in the table, especially for higher MTU levels, are going to be valid forever. The values given here are an implementation suggestion, NOT a specification or requirement. Implementors should use up-to-date references to pick a set of plateaus; it is important that the table not contain too many entries or the process of searching for a PMTU might waste Internet resources. Implementors should also make it convenient for customers without source code to update the table values in their systems (for example, the table in a BSD-derived Unix kernel could be changed using a new "ioctl" command).
fn live_policy_replacement_notifies_ipv4_only_and_preserves_all_learned_estimates() {
    let (mut s, link, _, r) = setup(4, 4, false, 9001);
    let v6 = s.register_source(addr("2001:db8::1"), link).unwrap();
    s.add_route(route(link, "::", 0, 0)).unwrap();
    let (a, initial) = s.acquire(r).unwrap();
    let (b, _) = s.acquire(r).unwrap();
    let (other, _) = s.acquire(PathRequest { source: v6, destination: addr("2001:db8::2"), ..r }).unwrap();
    s.trusted_decrease(initial.path(), 1500).unwrap();
    for c in [a, b, other] { clean(&mut s, c); }
    let v6_before = s.snapshot(other).unwrap();
    for table in [Ipv4Plateaus::RFC1191, Ipv4Plateaus::new(&[9001, 1500, 1400, 68]).unwrap(), Ipv4Plateaus::CONTEMPORARY] {
        let before = s.snapshot(a).unwrap();
        s.set_ipv4_plateaus(table).unwrap();
        for c in [a, b] {
            let now = s.snapshot(c).unwrap();
            assert_eq!((now.path(), now.learned_mtu(), now.ipv4_plateaus(), s.is_dirty(c)), (initial.path(), Some(1500), Some(table), Ok(true)));
            s.acknowledge(c, before.stamp()).unwrap();
            assert!(s.is_dirty(c).unwrap());
            clean(&mut s, c);
        }
        assert_eq!((s.snapshot(other), s.is_dirty(other)), (Ok(v6_before), Ok(false)));
        let rev = s.revision();
        s.set_ipv4_plateaus(table).unwrap();
        assert_eq!(s.revision(), rev);
    }
    let snap = s.path_snapshot(initial.path()).unwrap();
    let cand = snap.ipv4_plateaus().unwrap().legacy_fallback(snap.pmtu_estimate().unwrap(), 1500, 20, 1500).unwrap();
    assert_eq!(s.trusted_decrease(initial.path(), cand), Ok(EstimateChange::Decreased));
    assert_eq!((s.snapshot(a).unwrap().learned_mtu(), s.snapshot(a), s.path_snapshot(v6_before.path()).unwrap().ipv4_plateaus()), (Some(1460), s.snapshot(b), None));
}

#[test]
fn path_key_zones_neighbors_and_link_generation_reuse() {
    use core::net::{IpAddr, Ipv6Addr};
    let mut s = new_service(201, limits(8, 8));
    let link_a = s.register_link(InterfaceKey(1), 1500).unwrap();
    let link_b = s.register_link(InterfaceKey(2), 1500).unwrap();
    let ll_src = s.register_source(scoped("fe80::1", link_a), link_a).unwrap();
    s.add_route(route(link_a, "fe80::", 64, 10)).unwrap();
    let (c_ll, ll_snap) = s.acquire(PathRequest { source: ll_src, destination: scoped("fe80::2", link_a), dscp: Dscp::new(0).unwrap() }).unwrap();
    assert_eq!((ll_snap.key().source_address().zone(), ll_snap.key().destination().zone(), ll_snap.neighbor()), (Some(link_a), Some(link_a), Some((link_a, "fe80::2".parse().unwrap()))));

    let g_src = s.register_source(addr("2001:db8::1"), link_a).unwrap();
    let gw = scoped("fe80::fe", link_a);
    let redir = scoped("fe80::fd", link_a);
    s.add_route(Route { next_hop: NextHop::Gateway(gw), ..route(link_a, "2001:db8:2::", 48, 10) }).unwrap();
    let g_req = req(g_src, "2001:db8:2::9");
    let (c_g, g_snap) = s.acquire(g_req).unwrap();
    assert_eq!((g_snap.key().destination().zone(), g_snap.neighbor()), (None, Some((link_a, "fe80::fe".parse().unwrap()))));
    s.redirect(g_snap.key(), gw, redir, false).unwrap();
    let (c_r, r_snap) = s.acquire(g_req).unwrap();
    assert_eq!((r_snap.neighbor(), s.validate_selection(r_snap.key()).unwrap().key()), (Some((link_a, "fe80::fd".parse().unwrap())), r_snap.key()));

    let s1: Ipv6Addr = "2001:db8:9::1".parse().unwrap();
    s.add_segment_route(route(link_a, "2001:db8:3::", 48, 10), &[s1]).unwrap();
    let (c_sr, sr_snap) = s.acquire(req(g_src, "2001:db8:3::44")).unwrap();
    assert_eq!((sr_snap.key().forwarding_destination().address(), sr_snap.neighbor()), (IpAddr::V6(s1), Some((link_a, IpAddr::V6(s1)))));

    let v4_src = s.register_source(addr("192.0.2.1"), link_b).unwrap();
    s.add_route(Route { next_hop: NextHop::Forwarder(ForwarderId(7)), ..route(link_b, "0.0.0.0", 0, 10) }).unwrap();
    let (c_f, f_snap) = s.acquire(req(v4_src, "198.51.100.9")).unwrap();
    assert_eq!((f_snap.key().next_hop(), f_snap.neighbor()), (ResolvedNextHop::Forwarder(ForwarderId(7)), None));
    for c in [c_ll, c_g, c_r, c_sr, c_f] { s.release(c).unwrap(); }

    // LinkId index reuse with strictly increasing nonzero generations + admin/redirect/replace flow.
    let mut s = new_service(202, Limits { links: 2, sources: 4, source_owners: 4, routes: 4, paths: 4, clients: 4 });
    let l0 = s.register_link(InterfaceKey(10), 1500).unwrap();
    let l1 = s.register_link(InterfaceKey(11), 1500).unwrap();
    assert_eq!((l0.index(), l1.index(), s.register_link(InterfaceKey(12), 1500)), (0, 1, Err(Error::Capacity)));
    s.remove_link(l0).unwrap();
    let l0b = s.register_link(InterfaceKey(12), 1500).unwrap();
    assert!(l0b.index() == 0 && l0b != l0 && s.link(l0) == Err(Error::StaleHandle));
    assert!(u64::from_be_bytes(l0b.to_bytes()[16..].try_into().unwrap()) > u64::from_be_bytes(l0.to_bytes()[16..].try_into().unwrap()));
    let src = s.register_source(addr("192.0.2.10"), l0b).unwrap();
    let r0 = s.add_route(Route { next_hop: NextHop::Gateway(addr("192.0.2.1")), ..route(l0b, "0.0.0.0", 0, 10) }).unwrap();
    let rq = req(src, "198.51.100.1");
    let (c, snap) = s.acquire(rq).unwrap();
    let plan = s.prepare_admin(AdminChange { target: AdminTarget::Route(r0), expected: 0, policy: AdminPolicy { discovery_disabled: false, estimate: Some(1200) } }, 100, 600).unwrap();
    assert_eq!(s.preview_admin(plan).unwrap().count(), 1);
    s.commit_admin(plan).unwrap();
    assert_eq!(s.snapshot(c).unwrap().ip_packet_budget(), Ok(1200));
    let r1 = s.replace_route(r0, Route { destination: pfx("0.0.0.0", 0), ..route(l0b, "0.0.0.0", 0, 5) }).unwrap();
    assert!(r1 != r0 && s.route(r0) == Err(Error::StaleHandle));
    let _ = s.release(c);
    assert_eq!(snap.neighbor(), Some((l0b, "192.0.2.1".parse().unwrap())));
}
