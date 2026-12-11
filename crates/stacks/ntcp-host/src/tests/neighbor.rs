use super::common::{SECOND, half_entropy};
use super::*;
use crate::neighbor::*;
use alloc::boxed::Box;
use core::net::Ipv6Addr;

const MAC_A: [u8; 6] = [2, 0, 0, 0, 0, 0xa];
const MAC_B: [u8; 6] = [2, 0, 0, 0, 0, 0xb];
const OWN: [u8; 6] = [2, 0, 0, 0, 0, 1];

fn make_links(n: usize) -> Vec<LinkId> {
    let mut paths = PathService::new(
        ContextId::new(1),
        path::Limits { links: n, sources: 1, source_owners: 1, routes: 1, paths: 1, clients: 1 },
        [1; 16],
    )
    .unwrap();
    (0..n).map(|i| paths.register_link(InterfaceKey(1 + i as u64), 1500).unwrap()).collect()
}

fn neighbor() -> Ipv6Addr { "fe80::a".parse().unwrap() }
fn own() -> Ipv6Addr { "fe80::1".parse().unwrap() }

fn fixed(value: u8) -> Entropy {
    Box::new(move |out: &mut [u8]| {
        out.fill(0);
        out[0] = value;
        Ok(())
    })
}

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

fn no_events(_: NdEvent) {
    panic!("unexpected DAD event");
}

#[test]
fn resolution_storage_reclamation_and_port_isolation() {
    // Resolution holds attempts, ignores blocked/failed submits, expires after 3 RetransTimers.
    let (mut c, link, mut entropy) = cache(1, 1);
    assert_eq!(c.output(link, neighbor(), 0, 7), Ok(Resolution::Held));
    assert_eq!(c.state(link, neighbor()).unwrap().0, NeighborState::Incomplete);
    assert_eq!(c.output(link, neighbor(), 0, 7), Ok(Resolution::Held));
    assert_eq!(c.output(link, neighbor(), 0, 8), Err(Error::Capacity));
    let (ctrl, tok) = c.next_control(link, 0).unwrap();
    assert_eq!(ctrl, Control::Solicit { link, target: neighbor(), destination: Destination::Multicast, dad: false });
    c.complete(tok, ControlOutcome::Blocked, 0);
    let (_, tok) = c.next_control(link, 0).unwrap();
    c.complete(tok, ControlOutcome::Failed, 0);
    let mut now = 0;
    for _ in 0..3 {
        let (_, tok) = c.next_control(link, now).unwrap();
        c.complete(tok, ControlOutcome::Submitted, now);
        assert_eq!(c.next_control(link, now + SECOND - 1), None);
        now += SECOND;
    }
    assert_eq!(c.next_control(link, now), None);
    c.service(now - 1, &mut no_events);
    assert!(c.state(link, neighbor()).is_some());
    let mut events = Vec::new();
    c.service(now, &mut |e| events.push(e));
    assert_eq!((c.state(link, neighbor()), events), (None, vec![NdEvent::Unreachable { link, address: neighbor() }]));
    let (slot, tag, mac) = c.next_pending(|_| true).unwrap();
    assert_eq!((tag, mac), (7, None));
    c.release(slot);
    assert!(c.next_pending(|_| true).is_none());
    assert_eq!(c.advertisement(link, na(true, true, Some(MAC_A)), now, Some(&mut entropy), &mut no_events), Ok(NaBranch::NoEntry));

    // Exhausted storage never leaves an unserviceable entry or leaks a pending slot.
    let (mut c, link, _) = cache(1, 0);
    assert_eq!((c.output(link, neighbor(), 0, 1), c.state(link, neighbor())), (Err(Error::Capacity), None));
    let (mut c, link, _) = cache(1, 2);
    let other: Ipv6Addr = "fe80::b".parse().unwrap();
    assert_eq!(c.output(link, other, 0, 1), Ok(Resolution::Held));
    assert_eq!((c.output(link, neighbor(), 0, 2), c.state(link, neighbor())), (Err(Error::Capacity), None));
    assert_eq!(c.output(link, other, 0, 3), Ok(Resolution::Held));

    // Idle STALE entries are reclaimed LRU; active entries and held-output entries are pinned.
    let (mut c, link, _) = cache(2, 3);
    let [a, b, d, e, f]: [Ipv6Addr; 5] = ["fe80::a", "fe80::b", "fe80::d", "fe80::e", "fe80::f"].map(|s| s.parse().unwrap());
    c.solicitation(link, a, ns(own(), Some(MAC_A)), 0, &mut no_events).unwrap();
    c.solicitation(link, b, ns(own(), Some(MAC_B)), 1, &mut no_events).unwrap();
    assert_eq!(c.output(link, d, 2, 1), Ok(Resolution::Held));
    assert_eq!((c.state(link, a), c.state(link, d).unwrap().0), (None, NeighborState::Incomplete));
    assert_eq!(c.output(link, e, 3, 2), Ok(Resolution::Held));
    assert_eq!(c.state(link, b), None);
    assert_eq!((c.output(link, f, 4, 3), c.state(link, f)), (Err(Error::Capacity), None));
    c.solicitation(link, a, ns(own(), Some(MAC_A)), 4, &mut no_events).unwrap();
    assert_eq!(c.state(link, a), None);
    c.advertisement(link, ntcp_icmp::NeighborAdvertisement { target: d, ..na(false, false, Some(MAC_A)) }, 5, None, &mut no_events).unwrap();
    assert_eq!((c.state(link, d).unwrap().0, c.output(link, f, 6, 3)), (NeighborState::Stale, Err(Error::Capacity)));
    let (slot, tag, mac) = c.next_pending(|_| true).unwrap();
    assert_eq!((tag, mac), (1, Some(MAC_A)));
    c.release(slot);
    assert_eq!((c.output(link, f, 7, 3), c.state(link, d)), (Ok(Resolution::Held), None));

    // Blocked control on one port never stalls another port.
    let links = make_links(2);
    let (la, lb) = (links[0], links[1]);
    let mut entropy = half_entropy();
    let mut c = Neighbors::new(limits(2, 1), 2, SECOND).unwrap();
    for l in [la, lb] {
        c.add_port(l, NdPort { dad_transmits: 0, ..NdPort::new(OWN) }, Some(&mut entropy)).unwrap();
        assert_eq!(c.add_address(l, own()), Ok(AddressState::Assigned));
    }
    c.solicitation(la, neighbor(), ns(own(), Some(MAC_A)), 0, &mut no_events).unwrap();
    assert_eq!(c.output(lb, neighbor(), 0, 1), Ok(Resolution::Held));
    let (ctrl, tok) = c.next_control(la, 0).unwrap();
    assert!(matches!(ctrl, Control::Advertise { link, .. } if link == la));
    c.complete(tok, ControlOutcome::Blocked, 0);
    assert!(c.next_control(la, 0).is_some());
    let (ctrl, tok) = c.next_control(lb, 0).unwrap();
    assert_eq!(ctrl, Control::Solicit { link: lb, target: neighbor(), destination: Destination::Multicast, dad: false });
    c.complete(tok, ControlOutcome::Submitted, 0);
    assert_eq!(c.next_control(lb, 0), None);
}

#[test]
fn reachability_timers_probes_entropy_and_solicitations() {
    // Full Reachable -> Stale -> Delay -> Probe -> confirm transition.
    let (mut c, link, mut entropy) = cache(1, 1);
    c.output(link, neighbor(), 0, 1).unwrap();
    let (_, tok) = c.next_control(link, 0).unwrap();
    c.complete(tok, ControlOutcome::Submitted, 0);
    assert_eq!(c.advertisement(link, na(true, false, Some(MAC_A)), 10, Some(&mut entropy), &mut no_events), Ok(NaBranch::IncompleteSolicited));
    let (slot, _, mac) = c.next_pending(|_| true).unwrap();
    assert_eq!(mac, Some(MAC_A));
    c.release(slot);
    let reachable = 10 + 30 * SECOND;
    c.service(reachable - 1, &mut no_events);
    assert_eq!(c.state(link, neighbor()).unwrap().0, NeighborState::Reachable);
    c.service(reachable, &mut no_events);
    assert_eq!(c.state(link, neighbor()).unwrap().0, NeighborState::Stale);
    assert_eq!(c.output(link, neighbor(), reachable, 2), Ok(Resolution::Ready(MAC_A)));
    assert_eq!((c.state(link, neighbor()).unwrap().0, c.next_deadline()), (NeighborState::Delay, Some(reachable + 5 * SECOND)));
    let probe = reachable + 5 * SECOND;
    c.service(probe, &mut no_events);
    assert_eq!((c.state(link, neighbor()).unwrap().0, c.output(link, neighbor(), probe, 3)), (NeighborState::Probe, Ok(Resolution::Ready(MAC_A))));
    assert!(matches!(c.next_control(link, probe), Some((Control::Solicit { destination: Destination::Unicast(MAC_A), .. }, _))));
    assert_eq!(c.confirm(link, neighbor(), 9, probe, Some(&mut entropy)), Ok(false));
    assert_eq!(c.confirm(link, neighbor(), 10, probe, Some(&mut entropy)), Ok(true));
    assert_eq!(c.state(link, neighbor()).unwrap().0, NeighborState::Reachable);

    // Exhausted probes remove entry; unchanged unsolicited NAs do not postpone failure.
    let (mut c, link, mut entropy) = cache(1, 1);
    c.output(link, neighbor(), 0, 1).unwrap();
    c.advertisement(link, na(false, false, Some(MAC_A)), 0, Some(&mut entropy), &mut no_events).unwrap();
    let (slot, ..) = c.next_pending(|_| true).unwrap();
    c.release(slot);
    c.output(link, neighbor(), 0, 2).unwrap();
    let mut now = 5 * SECOND;
    c.service(now, &mut no_events);
    for _ in 0..3 {
        let (_, tok) = c.next_control(link, now).unwrap();
        c.complete(tok, ControlOutcome::Submitted, now);
        now += SECOND;
    }
    c.service(now - 1, &mut no_events);
    assert_eq!(c.state(link, neighbor()).unwrap().0, NeighborState::Probe);
    for adv in [na(false, false, None), na(false, false, Some(MAC_A)), na(false, true, Some(MAC_A))] {
        assert_eq!(c.advertisement(link, adv, now - 1, None, &mut no_events), Ok(NaBranch::UpdatedUnchanged));
        assert_eq!(c.next_control(link, now - 1), None);
    }
    let mut events = Vec::new();
    c.service(now, &mut |e| events.push(e));
    assert_eq!((c.state(link, neighbor()), events), (None, vec![NdEvent::Unreachable { link, address: neighbor() }]));

    // Entropy failure is atomic; unsolicited NA needs no entropy; ReachableTime spans [0.5x, 1.5x).
    let (mut c, link, _) = cache(1, 1);
    c.output(link, neighbor(), 0, 1).unwrap();
    let mut failing: Entropy = Box::new(|_| Err(EntropyError));
    assert_eq!(c.advertisement(link, na(true, true, Some(MAC_A)), 0, Some(&mut failing), &mut no_events), Err(Error::Entropy));
    assert_eq!(c.state(link, neighbor()).unwrap().0, NeighborState::Incomplete);
    assert_eq!(c.advertisement(link, na(true, true, Some(MAC_A)), 0, None, &mut no_events), Err(Error::Entropy));
    assert_eq!(c.advertisement(link, na(false, true, Some(MAC_A)), 0, None, &mut no_events), Ok(NaBranch::IncompleteUnsolicited));
    let ones: Entropy = Box::new(|out: &mut [u8]| { out.fill(0xff); Ok(()) });
    for (mut ent, expected) in [(fixed(0), 15 * SECOND), (half_entropy(), 30 * SECOND), (ones, 45 * SECOND - 1)] {
        let (mut c, link, _) = cache(1, 1);
        c.output(link, neighbor(), 0, 1).unwrap();
        c.advertisement(link, na(true, true, Some(MAC_A)), 0, Some(&mut ent), &mut no_events).unwrap();
        assert_eq!(c.next_deadline(), Some(expected));
    }

    // Solicitations: foreign targets discarded; valid targets create/update STALE and answer DAD.
    let (mut c, link, _) = cache(2, 1);
    let [a, b, d]: [Ipv6Addr; 3] = ["fe80::a", "fe80::b", "fe80::d"].map(|s| s.parse().unwrap());
    c.solicitation(link, a, ns(own(), Some(MAC_A)), 0, &mut no_events).unwrap();
    c.solicitation(link, b, ns(own(), Some(MAC_B)), 1, &mut no_events).unwrap();
    let foreign: Ipv6Addr = "fe80::dead".parse().unwrap();
    c.solicitation(link, d, ns(foreign, Some(MAC_A)), 2, &mut no_events).unwrap();
    c.solicitation(link, a, ns(foreign, Some(MAC_B)), 3, &mut no_events).unwrap();
    assert_eq!(c.state(link, d), None);
    assert_eq!(c.state(link, a), Some((NeighborState::Stale, Some(MAC_A), false)));
    assert_eq!(c.state(link, b), Some((NeighborState::Stale, Some(MAC_B), false)));
    let mut answers = 0;
    while let Some((ctrl, tok)) = c.next_control(link, 3) {
        assert!(matches!(ctrl, Control::Advertise { target, .. } if target == own()));
        c.complete(tok, ControlOutcome::Submitted, 3);
        answers += 1;
    }
    assert_eq!(answers, 2);

    let (mut c, link, _) = cache(1, 0);
    c.solicitation(link, neighbor(), ns(own(), Some(MAC_A)), 0, &mut no_events).unwrap();
    assert_eq!(c.state(link, neighbor()), Some((NeighborState::Stale, Some(MAC_A), false)));
    let (ctrl, tok) = c.next_control(link, 0).unwrap();
    assert_eq!(ctrl, Control::Advertise { link, target: own(), to: Some((neighbor(), MAC_A)) });
    c.complete(tok, ControlOutcome::Submitted, 0);
    assert_eq!(c.next_control(link, 0), None);
    c.output(link, neighbor(), 0, 0).unwrap();
    c.solicitation(link, neighbor(), ns(own(), Some(MAC_A)), 0, &mut no_events).unwrap();
    assert_eq!(c.state(link, neighbor()).unwrap().0, NeighborState::Delay);
    c.solicitation(link, neighbor(), ns(own(), Some(MAC_B)), 0, &mut no_events).unwrap();
    assert_eq!(c.state(link, neighbor()), Some((NeighborState::Stale, Some(MAC_B), false)));
    let (_, tok) = c.next_control(link, 0).unwrap();
    c.complete(tok, ControlOutcome::Submitted, 0);
    c.solicitation(link, Ipv6Addr::UNSPECIFIED, ns(own(), None), 0, &mut no_events).unwrap();
    assert_eq!(c.next_control(link, 0).unwrap().0, Control::Advertise { link, target: own(), to: None });
}

#[test]
fn duplicate_address_detection_both_ways() {
    let link = make_links(1)[0];
    let tentative: Ipv6Addr = "fe80::5".parse().unwrap();
    let make = |loops_back_multicast| {
        let mut entropy = half_entropy();
        let mut c = Neighbors::<u32>::new(limits(1, 1), 1, SECOND).unwrap();
        c.add_port(link, NdPort { loops_back_multicast, ..NdPort::new(OWN) }, Some(&mut entropy)).unwrap();
        assert_eq!(c.add_address(link, tentative), Ok(AddressState::Tentative));
        (c, entropy)
    };
    let (mut c, mut entropy) = make(false);
    assert_eq!(c.next_control(link, 10 * SECOND), None);
    c.membership_ready(link, tentative, 0, Some(&mut entropy)).unwrap();
    assert_eq!(c.next_control(link, SECOND / 2 - 1), None);
    let (ctrl, tok) = c.next_control(link, SECOND / 2).unwrap();
    assert_eq!(ctrl, Control::Solicit { link, target: tentative, destination: Destination::Multicast, dad: true });
    c.complete(tok, ControlOutcome::Blocked, SECOND / 2);
    let mut assigned = None;
    c.service(10 * SECOND, &mut |e| assigned = Some(e));
    assert_eq!(assigned, None);
    let (_, tok) = c.next_control(link, SECOND).unwrap();
    c.complete(tok, ControlOutcome::Submitted, SECOND);
    c.solicitation(link, neighbor(), ns(tentative, Some(MAC_A)), SECOND, &mut no_events).unwrap();
    assert_eq!((c.next_control(link, SECOND), c.state(link, neighbor())), (None, None));
    c.service(2 * SECOND - 1, &mut no_events);
    assert_eq!(c.address_state(link, tentative), Some(AddressState::Tentative));
    c.service(2 * SECOND, &mut |e| assigned = Some(e));
    assert_eq!((assigned, c.address_state(link, tentative)), (Some(NdEvent::Assigned { link, address: tentative }), Some(AddressState::Assigned)));

    // Foreign DAD probe, own looped-back probe vs second probe, and NA claim all fail tentative.
    let dad = ns(tentative, None);
    let (mut c, mut entropy) = make(false);
    c.membership_ready(link, tentative, 0, Some(&mut entropy)).unwrap();
    let mut failed = None;
    c.solicitation(link, Ipv6Addr::UNSPECIFIED, dad, 0, &mut |e| failed = Some(e)).unwrap();
    assert_eq!((failed, c.address_state(link, tentative), c.next_control(link, 10 * SECOND)), (Some(NdEvent::Duplicate { link, address: tentative }), Some(AddressState::Duplicate), None));

    let (mut c, mut entropy) = make(true);
    c.membership_ready(link, tentative, 0, Some(&mut entropy)).unwrap();
    let (_, tok) = c.next_control(link, SECOND).unwrap();
    c.complete(tok, ControlOutcome::Submitted, SECOND);
    c.solicitation(link, Ipv6Addr::UNSPECIFIED, dad, SECOND, &mut no_events).unwrap();
    let mut failed = None;
    c.solicitation(link, Ipv6Addr::UNSPECIFIED, dad, SECOND, &mut |e| failed = Some(e)).unwrap();
    assert_eq!(failed, Some(NdEvent::Duplicate { link, address: tentative }));

    let (mut c, mut entropy) = make(false);
    let mut failed = None;
    c.advertisement(link, ntcp_icmp::NeighborAdvertisement { target: tentative, ..na(false, true, Some(MAC_A)) }, 0, Some(&mut entropy), &mut |e| failed = Some(e)).unwrap();
    assert_eq!(failed, Some(NdEvent::Duplicate { link, address: tentative }));
}

#[test]
fn advertisement_branches_redirects_and_router_flag_matrix() {
    // Explicit branch coverage and redirect router flag handling.
    let (mut c, link, mut entropy) = cache(1, 4);
    assert_eq!(c.output(link, neighbor(), 0, 0), Ok(Resolution::Held));
    assert_eq!(c.advertisement(link, na(true, true, None), 1, Some(&mut entropy), &mut no_events), Ok(NaBranch::IncompleteNoAddress));
    assert_eq!(c.state(link, neighbor()).unwrap().0, NeighborState::Incomplete);
    assert_eq!(c.advertisement(link, na(true, false, Some(MAC_A)), 2, Some(&mut entropy), &mut no_events), Ok(NaBranch::IncompleteSolicited));
    assert_eq!(c.advertisement(link, na(false, false, Some(MAC_B)), 3, Some(&mut entropy), &mut no_events), Ok(NaBranch::KeptReachableToStale));
    assert_eq!(c.state(link, neighbor()).unwrap().1, Some(MAC_A));
    assert_eq!(c.advertisement(link, na(false, false, Some(MAC_B)), 4, Some(&mut entropy), &mut no_events), Ok(NaBranch::KeptIgnored));
    assert_eq!(c.state(link, neighbor()).unwrap().1, Some(MAC_A));
    assert_eq!(c.advertisement(link, na(false, true, Some(MAC_B)), 5, Some(&mut entropy), &mut no_events), Ok(NaBranch::UpdatedChanged));
    assert_eq!(c.state(link, neighbor()).unwrap().1, Some(MAC_B));
    assert_eq!(c.advertisement(link, na(true, true, Some(MAC_A)), 6, Some(&mut entropy), &mut no_events), Ok(NaBranch::UpdatedSolicited));
    assert_eq!(c.state(link, neighbor()).map(|(s, m, _)| (s, m)), Some((NeighborState::Reachable, Some(MAC_A))));

    let (mut c, link, mut entropy) = cache(2, 1);
    c.redirect(link, neighbor(), None, true, 0);
    assert_eq!(c.state(link, neighbor()), None);
    assert_eq!(c.output(link, neighbor(), 0, 1), Ok(Resolution::Held));
    c.mark_router(link, neighbor());
    assert_eq!(c.state(link, neighbor()), Some((NeighborState::Incomplete, None, true)));
    c.redirect(link, neighbor(), Some(MAC_A), true, 1);
    assert_eq!(c.state(link, neighbor()), Some((NeighborState::Stale, Some(MAC_A), true)));
    assert!(matches!(c.next_pending(|_| true), Some((_, 1, Some(MAC_A)))));
    c.advertisement(link, ntcp_icmp::NeighborAdvertisement { router: true, ..na(true, true, Some(MAC_A)) }, 2, Some(&mut entropy), &mut no_events).unwrap();
    c.redirect(link, neighbor(), Some(MAC_A), true, 3);
    assert_eq!(c.state(link, neighbor()), Some((NeighborState::Reachable, Some(MAC_A), true)));
    c.redirect(link, neighbor(), Some(MAC_B), false, 4);
    assert_eq!(c.state(link, neighbor()), Some((NeighborState::Stale, Some(MAC_B), true)));
    let other: Ipv6Addr = "fe80::b".parse().unwrap();
    c.redirect(link, other, Some(MAC_A), false, 5);
    assert_eq!(c.state(link, other), Some((NeighborState::Stale, Some(MAC_A), false)));
    let mut events = Vec::new();
    c.advertisement(link, na(false, true, Some(MAC_B)), 6, Some(&mut entropy), &mut |e| events.push(e)).unwrap();
    assert_eq!((events, c.state(link, neighbor()).map(|n| n.2)), (vec![NdEvent::RouterLost { link, address: neighbor() }], Some(false)));

    // Exhaustive RFC 4861 §7.2.5 state + IsRouter transition matrix.
    use NeighborState::*;
    let prepare = |state: NeighborState, router: bool| {
        let (mut c, link, mut entropy) = cache(1, 2);
        let mut ignore = |_| {};
        c.output(link, neighbor(), 0, 1).unwrap();
        if state == Incomplete {
            if router {
                c.redirect(link, neighbor(), None, true, 0);
            }
            return (c, link, entropy, 0);
        }
        c.advertisement(link, ntcp_icmp::NeighborAdvertisement { router, ..na(state == Reachable, false, Some(MAC_A)) }, 0, Some(&mut entropy), &mut ignore).unwrap();
        while let Some((slot, ..)) = c.next_pending(|_| true) {
            c.release(slot);
        }
        let mut now = 0;
        if matches!(state, Delay | Probe) {
            now = SECOND;
            assert_eq!(c.output(link, neighbor(), now, 2), Ok(Resolution::Ready(MAC_A)));
            while let Some((slot, ..)) = c.next_pending(|_| true) {
                c.release(slot);
            }
        }
        if state == Probe {
            now += 5 * SECOND;
            c.service(now, &mut ignore);
        }
        (c, link, entropy, now)
    };
    for state in [Incomplete, Reachable, Stale, Delay, Probe] {
        for router in [false, true] {
            for bits in 0..8u8 {
                let (sol, ovr, flag) = (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0);
                for tllao in [None, Some(MAC_A), Some(MAC_B)] {
                    let (mut c, link, mut entropy, now) = prepare(state, router);
                    let before = c.state(link, neighbor()).unwrap();
                    let mut events = Vec::new();
                    c.advertisement(link, ntcp_icmp::NeighborAdvertisement { router: flag, ..na(sol, ovr, tllao) }, now, Some(&mut entropy), &mut |e| events.push(e)).unwrap();
                    let (exp_s, exp_m) = if before.0 == Incomplete {
                        match tllao {
                            None => (before.0, before.1),
                            Some(m) if sol => (Reachable, Some(m)),
                            Some(m) => (Stale, Some(m)),
                        }
                    } else {
                        let diff = tllao.is_some() && tllao != before.1;
                        if !ovr && diff {
                            (if before.0 == Reachable { Stale } else { before.0 }, before.1)
                        } else {
                            let next = if sol { Reachable } else if diff { Stale } else { before.0 };
                            (next, tllao.or(before.1))
                        }
                    };
                    let updates = if state == Incomplete { tllao.is_some() } else { ovr || tllao.is_none() || tllao == before.1 };
                    let exp_r = if updates { flag } else { router };
                    assert_eq!(c.state(link, neighbor()).unwrap(), (exp_s, exp_m, exp_r));
                    assert_eq!(events, if router && !exp_r { vec![NdEvent::RouterLost { link, address: neighbor() }] } else { vec![] });
                }
            }
        }
    }
}
