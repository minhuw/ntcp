use super::common::{SECOND, half_entropy};
use super::*;
use crate::neighbor::*;
use alloc::boxed::Box;
use core::net::Ipv6Addr;

const MAC_A: [u8; 6] = [2, 0, 0, 0, 0, 0xa];
const MAC_B: [u8; 6] = [2, 0, 0, 0, 0, 0xb];
const OWN: [u8; 6] = [2, 0, 0, 0, 0, 1];

fn make_links(n: usize) -> Vec<LinkId> {
    let mut paths = PathService::new(ContextId::new(1), path::Limits { links: n, sources: 1, source_owners: 1, routes: 1, paths: 1, clients: 1 }, [1; 16]).unwrap();
    (0..n).map(|i| paths.register_link(InterfaceKey(1 + i as u64), 1500).unwrap()).collect()
}
fn neighbor() -> Ipv6Addr { "fe80::a".parse().unwrap() }
fn own() -> Ipv6Addr { "fe80::1".parse().unwrap() }
fn limits(entries: usize, pending_packets: usize) -> NeighborLimits {
    NeighborLimits { entries, pending_packets, addresses: 2, answers: 2 }
}
fn cache(entries: usize, pending: usize) -> (Neighbors<u32>, LinkId, Entropy) {
    let mut entropy = half_entropy();
    let mut c = Neighbors::new(limits(entries, pending), 1, SECOND).unwrap();
    let link = make_links(1)[0];
    c.add_port(link, NdPort { dad_transmits: 0, ..NdPort::new(OWN) }, Some(&mut entropy)).unwrap();
    assert_eq!(c.add_address(link, own()), Ok(AddressState::Assigned));
    (c, link, entropy)
}
fn na(solicited: bool, override_: bool, mac: Option<[u8; 6]>) -> ntcp_icmp::NeighborAdvertisement {
    ntcp_icmp::NeighborAdvertisement { router: false, solicited, override_, target: neighbor(), target_link_layer: mac }
}
fn ns(target: Ipv6Addr, mac: Option<[u8; 6]>) -> ntcp_icmp::NeighborSolicitation {
    ntcp_icmp::NeighborSolicitation { target, source_link_layer: mac }
}
fn no_events(_: NdEvent) { panic!("unexpected DAD event"); }

#[test]
fn nd_resolution_timers_solicitations_and_dad() {
    // Resolution retries, port isolation, STALE LRU reclaim, and unreachable failure.
    let (mut c, link, mut entropy) = cache(1, 1);
    assert_eq!((c.output(link, neighbor(), 0, 7), c.output(link, neighbor(), 0, 7), c.output(link, neighbor(), 0, 8)), (Ok(Resolution::Held), Ok(Resolution::Held), Err(Error::Capacity)));
    for out in [ControlOutcome::Blocked, ControlOutcome::Failed] {
        let (ctrl, tok) = c.next_control(link, 0).unwrap();
        assert_eq!(ctrl, Control::Solicit { link, target: neighbor(), destination: Destination::Multicast, dad: false });
        c.complete(tok, out, 0);
    }
    let mut now = 0;
    for _ in 0..3 {
        let (_, tok) = c.next_control(link, now).unwrap();
        c.complete(tok, ControlOutcome::Submitted, now);
        assert_eq!(c.next_control(link, now + SECOND - 1), None);
        now += SECOND;
    }
    let mut evs = Vec::new();
    c.service(now, &mut |e| evs.push(e));
    assert_eq!((c.state(link, neighbor()), evs), (None, vec![NdEvent::Unreachable { link, address: neighbor() }]));
    let (slot, tag, mac) = c.next_pending(|_| true).unwrap();
    assert_eq!((tag, mac), (7, None));
    c.release(slot);
    assert_eq!(c.advertisement(link, na(true, true, Some(MAC_A)), now, Some(&mut entropy), &mut no_events), Ok(NaBranch::NoEntry));

    // Reachable -> Stale -> Delay -> Probe -> confirm + entropy atomicity + unsolicited NA.
    let (mut c, link, mut entropy) = cache(1, 1);
    c.output(link, neighbor(), 0, 1).unwrap();
    let (_, tok) = c.next_control(link, 0).unwrap();
    c.complete(tok, ControlOutcome::Submitted, 0);
    let mut fail_ent: Entropy = Box::new(|_| Err(EntropyError));
    assert_eq!(c.advertisement(link, na(true, true, Some(MAC_A)), 10, Some(&mut fail_ent), &mut no_events), Err(Error::Entropy));
    assert_eq!(c.advertisement(link, na(true, false, Some(MAC_A)), 10, Some(&mut entropy), &mut no_events), Ok(NaBranch::IncompleteSolicited));
    let (slot, ..) = c.next_pending(|_| true).unwrap();
    c.release(slot);
    let r = 10 + 30 * SECOND;
    c.service(r, &mut no_events);
    assert_eq!((c.state(link, neighbor()).unwrap().0, c.output(link, neighbor(), r, 2)), (NeighborState::Stale, Ok(Resolution::Ready(MAC_A))));
    let p = r + 5 * SECOND;
    c.service(p, &mut no_events);
    assert!(matches!(c.next_control(link, p), Some((Control::Solicit { destination: Destination::Unicast(MAC_A), .. }, _))));
    assert_eq!((c.confirm(link, neighbor(), 9, p, Some(&mut entropy)), c.confirm(link, neighbor(), 10, p, Some(&mut entropy))), (Ok(false), Ok(true)));
    assert_eq!(c.state(link, neighbor()).unwrap().0, NeighborState::Reachable);

    // Solicitations: foreign target ignored, own target learns STALE + queues answer, DAD source answers all-nodes.
    let (mut c, link, _) = cache(2, 1);
    let (a, foreign): (Ipv6Addr, Ipv6Addr) = ("fe80::a".parse().unwrap(), "fe80::dead".parse().unwrap());
    c.solicitation(link, a, ns(own(), Some(MAC_A)), 0, &mut no_events).unwrap();
    c.solicitation(link, a, ns(foreign, Some(MAC_B)), 1, &mut no_events).unwrap();
    assert_eq!(c.state(link, a), Some((NeighborState::Stale, Some(MAC_A), false)));
    let (ctrl, tok) = c.next_control(link, 1).unwrap();
    assert_eq!(ctrl, Control::Advertise { link, target: own(), to: Some((a, MAC_A)) });
    c.complete(tok, ControlOutcome::Submitted, 1);
    c.solicitation(link, Ipv6Addr::UNSPECIFIED, ns(own(), None), 2, &mut no_events).unwrap();
    assert_eq!(c.next_control(link, 2).unwrap().0, Control::Advertise { link, target: own(), to: None });

    // DAD lifecycle: assignment, foreign NS duplicate, loopback NS count, and NA duplicate.
    let link = make_links(1)[0];
    let tent: Ipv6Addr = "fe80::5".parse().unwrap();
    let make = |loops_back_multicast| {
        let mut ent = half_entropy();
        let mut c = Neighbors::<u32>::new(limits(1, 1), 1, SECOND).unwrap();
        c.add_port(link, NdPort { loops_back_multicast, ..NdPort::new(OWN) }, Some(&mut ent)).unwrap();
        assert_eq!(c.add_address(link, tent), Ok(AddressState::Tentative));
        (c, ent)
    };
    let (mut c, mut ent) = make(false);
    c.membership_ready(link, tent, 0, Some(&mut ent)).unwrap();
    assert_eq!(c.next_control(link, SECOND / 2 - 1), None);
    let (_, tok) = c.next_control(link, SECOND / 2).unwrap();
    c.complete(tok, ControlOutcome::Blocked, SECOND / 2);
    let (_, tok) = c.next_control(link, SECOND).unwrap();
    c.complete(tok, ControlOutcome::Submitted, SECOND);
    let mut ev = None;
    c.service(2 * SECOND, &mut |e| ev = Some(e));
    assert_eq!((ev, c.address_state(link, tent)), (Some(NdEvent::Assigned { link, address: tent }), Some(AddressState::Assigned)));

    for (loopback, by_na) in [(false, false), (true, false), (false, true)] {
        let (mut c, mut ent) = make(loopback);
        c.membership_ready(link, tent, 0, Some(&mut ent)).unwrap();
        let mut failed = None;
        if by_na {
            c.advertisement(link, ntcp_icmp::NeighborAdvertisement { target: tent, ..na(false, true, Some(MAC_A)) }, 0, Some(&mut ent), &mut |e| failed = Some(e)).unwrap();
        } else {
            if loopback {
                let (_, tok) = c.next_control(link, SECOND).unwrap();
                c.complete(tok, ControlOutcome::Submitted, SECOND);
                c.solicitation(link, Ipv6Addr::UNSPECIFIED, ns(tent, None), SECOND, &mut no_events).unwrap();
            }
            c.solicitation(link, Ipv6Addr::UNSPECIFIED, ns(tent, None), SECOND, &mut |e| failed = Some(e)).unwrap();
        }
        assert_eq!((failed, c.address_state(link, tent)), (Some(NdEvent::Duplicate { link, address: tent }), Some(AddressState::Duplicate)));
    }
}

#[test]
fn advertisement_branches_redirects_and_router_flag_matrix() {
    use NeighborState::*;
    let (mut c, link, mut entropy) = cache(2, 4);
    assert_eq!(c.output(link, neighbor(), 0, 0), Ok(Resolution::Held));
    for (adv, exp) in [
        (na(true, true, None), NaBranch::IncompleteNoAddress),
        (na(true, false, Some(MAC_A)), NaBranch::IncompleteSolicited),
        (na(false, false, Some(MAC_B)), NaBranch::KeptReachableToStale),
        (na(false, false, Some(MAC_B)), NaBranch::KeptIgnored),
        (na(false, true, Some(MAC_B)), NaBranch::UpdatedChanged),
        (na(true, true, Some(MAC_A)), NaBranch::UpdatedSolicited),
    ] { assert_eq!(c.advertisement(link, adv, 1, Some(&mut entropy), &mut no_events), Ok(exp)); }
    c.redirect(link, neighbor(), Some(MAC_B), true, 4);
    assert_eq!(c.state(link, neighbor()), Some((Stale, Some(MAC_B), true)));
    let mut evs = Vec::new();
    c.advertisement(link, na(false, true, Some(MAC_B)), 6, Some(&mut entropy), &mut |e| evs.push(e)).unwrap();
    assert_eq!((evs, c.state(link, neighbor()).map(|n| n.2)), (vec![NdEvent::RouterLost { link, address: neighbor() }], Some(false)));

    // Exhaustive RFC 4861 §7.2.5 state + IsRouter transition matrix.
    for state in [Incomplete, Reachable, Stale, Delay, Probe] {
        for router in [false, true] {
            for bits in 0..8u8 {
                let (sol, ovr, flag) = (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0);
                for tllao in [None, Some(MAC_A), Some(MAC_B)] {
                    let (mut c, link, mut ent) = cache(1, 2);
                    let mut ignore = |_| {};
                    c.output(link, neighbor(), 0, 1).unwrap();
                    let mut now = 0;
                    if state == Incomplete {
                        if router { c.mark_router(link, neighbor()); }
                    } else {
                        c.advertisement(link, ntcp_icmp::NeighborAdvertisement { router, ..na(state == Reachable, false, Some(MAC_A)) }, 0, Some(&mut ent), &mut ignore).unwrap();
                        while let Some((s, ..)) = c.next_pending(|_| true) { c.release(s); }
                        if matches!(state, Delay | Probe) { now = SECOND; c.output(link, neighbor(), now, 2).unwrap(); }
                        if state == Probe { now += 5 * SECOND; c.service(now, &mut ignore); }
                    }
                    let before = c.state(link, neighbor()).unwrap();
                    let mut evs = Vec::new();
                    c.advertisement(link, ntcp_icmp::NeighborAdvertisement { router: flag, ..na(sol, ovr, tllao) }, now, Some(&mut ent), &mut |e| evs.push(e)).unwrap();
                    let (exp_s, exp_m) = if before.0 == Incomplete {
                        match tllao { None => (before.0, before.1), Some(m) if sol => (Reachable, Some(m)), Some(m) => (Stale, Some(m)) }
                    } else {
                        let diff = tllao.is_some() && tllao != before.1;
                        if !ovr && diff { (if before.0 == Reachable { Stale } else { before.0 }, before.1) }
                        else { (if sol { Reachable } else if diff { Stale } else { before.0 }, tllao.or(before.1)) }
                    };
                    let updates = if state == Incomplete { tllao.is_some() } else { ovr || tllao.is_none() || tllao == before.1 };
                    let exp_r = if updates { flag } else { router };
                    assert_eq!((c.state(link, neighbor()).unwrap(), evs), ((exp_s, exp_m, exp_r), if router && !exp_r { vec![NdEvent::RouterLost { link, address: neighbor() }] } else { vec![] }));
                }
            }
        }
    }
}

#[test]
fn sourceless_nd_does_not_spin_generation_ignores_stale_and_remove_source_syncs() {
    // 1. Sourceless ND port rejects creating Incomplete and leaves no deadline.
    let mut ent = half_entropy();
    let mut c = Neighbors::<u32>::new(limits(2, 2), 1, SECOND).unwrap();
    let link = make_links(1)[0];
    c.add_port(link, NdPort { dad_transmits: 0, ..NdPort::new(OWN) }, Some(&mut ent)).unwrap();
    assert_eq!(c.output(link, neighbor(), 0, 1), Err(Error::Path(ntcp_path::Error::SourceNotOwned)));
    assert_eq!((c.next_deadline(), c.next_control(link, 0)), (None, None));

    // 2. Removing last assigned source fails Incomplete immediately and clears deadline.
    c.add_address(link, own()).unwrap();
    assert_eq!(c.output(link, neighbor(), 10, 1), Ok(Resolution::Held));
    assert!(c.next_deadline().is_some());
    c.remove_address(link, own());
    assert_eq!((c.state(link, neighbor()), c.next_deadline()), (None, None));
    let (slot, tag, mac) = c.next_pending(|_| true).unwrap();
    assert_eq!((tag, mac), (1, None));
    c.release(slot);

    // 3. Removing last assigned source during Delay fails cleanly in service without spin-loop.
    c.add_address(link, own()).unwrap();
    c.solicitation(link, neighbor(), ns(own(), Some(MAC_A)), 20, &mut no_events).unwrap();
    while let Some((_, tok)) = c.next_control(link, 20) { c.complete(tok, ControlOutcome::Submitted, 20); }
    assert_eq!(c.output(link, neighbor(), 20, 2), Ok(Resolution::Ready(MAC_A)));
    assert_eq!(c.state(link, neighbor()).unwrap().0, NeighborState::Delay);
    c.remove_address(link, own());
    let dl = c.next_deadline().unwrap();
    let mut evs = Vec::new();
    c.service(dl, &mut |e| evs.push(e));
    assert_eq!((evs, c.state(link, neighbor()), c.next_deadline()), (vec![NdEvent::Unreachable { link, address: neighbor() }], None, None));

    // 4. Removing last assigned source during Probe fails immediately and clears deadline.
    c.add_address(link, own()).unwrap();
    c.solicitation(link, neighbor(), ns(own(), Some(MAC_A)), 30, &mut no_events).unwrap();
    while let Some((_, tok)) = c.next_control(link, 30) { c.complete(tok, ControlOutcome::Submitted, 30); }
    assert_eq!(c.output(link, neighbor(), 30, 3), Ok(Resolution::Ready(MAC_A)));
    let probe_at = 30 + 5 * SECOND;
    c.service(probe_at, &mut no_events);
    assert_eq!(c.state(link, neighbor()).unwrap().0, NeighborState::Probe);
    c.remove_address(link, own());
    assert_eq!((c.state(link, neighbor()), c.next_deadline()), (None, None));

    // 5. Spoofed NS flood evicting Stale entries must not bump generation().
    c.add_address(link, own()).unwrap();
    assert_eq!(c.output(link, neighbor(), 100, 4), Ok(Resolution::Held));
    c.advertisement(link, na(true, true, Some(MAC_A)), 100, Some(&mut ent), &mut no_events).unwrap();
    let (slot, ..) = c.next_pending(|_| true).unwrap();
    c.release(slot);
    let g0 = c.generation();
    for i in 1u16..8 {
        let peer: Ipv6Addr = alloc::format!("fe80::{:x}", 0x100 + i).parse().unwrap();
        c.solicitation(link, peer, ns(own(), Some([2, 0, 0, 0, 0, i as u8 + 0x10])), 100 + u64::from(i), &mut no_events).unwrap();
        while let Some((_, tok)) = c.next_control(link, 100 + u64::from(i)) { c.complete(tok, ControlOutcome::Submitted, 100 + u64::from(i)); }
    }
    assert_eq!(c.generation(), g0);

    // 6. Host::remove_source_owner syncs ND & ARP tables and allows re-adding via add_neighbor_address.
    let cfg = config(2);
    let (pl, mut hl) = managed_limits(&cfg, 2, 2, 2, 2, 0).unwrap();
    hl.neighbors = limits(2, 2);
    hl.ipv4_neighbors = limits(2, 2);
    let mut host = Host::new(ContextId::new(88), pl, hl, cfg.connection.timebase, [88; 16]).unwrap();
    host.set_entropy(half_entropy());
    let caps = ReceiveCapabilities {
        max_ip_packet: 1500,
        ipv4: Ipv4Receive::Enabled { interpretation: false, source_routes: false },
        ipv6: Ipv6Receive::BaseHeader,
        gro: false,
    };
    let ing = host.register_neighbor_port(InterfaceKey(1), 1500, caps, NdPort { dad_transmits: 0, ..NdPort::new(OWN) }).unwrap();
    let link = ing.link();
    let v4 = core::net::Ipv4Addr::new(192, 0, 2, 10);
    assert_eq!(host.add_neighbor_address(link, own()), Ok(AddressState::Assigned));
    assert_eq!(host.add_neighbor_address(link, v4), Ok(AddressState::Assigned));
    let src6 = host.paths().local_source(ScopedAddress::new(IpAddr::V6(own()), Some(link)).unwrap(), link).unwrap();
    let src4 = host.paths().local_source(ScopedAddress::new(IpAddr::V4(v4), None).unwrap(), link).unwrap();
    host.remove_source_owner(src6, link).unwrap();
    host.remove_source_owner(src4, link).unwrap();
    assert_eq!(host.neighbor_address_state(link, own()), None);
    assert_eq!(host.add_neighbor_address(link, own()), Ok(AddressState::Assigned));
    assert_eq!(host.add_neighbor_address(link, v4), Ok(AddressState::Assigned));
}
