use core::net::Ipv4Addr;
use ntcp_arp::*;

const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
const PEER: [u8; 6] = [2, 0, 0, 0, 0, 2];
const OTHER: [u8; 6] = [2, 0, 0, 0, 0, 3];
const PUBLISHED: [u8; 6] = [2, 0, 0, 0, 0, 9];
const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const PEER_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const OTHER_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 3);
const PROXY_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 9);
const S: u64 = 1000;

type Cache = ArpCache<u8, u32>;
fn half() -> Option<u32> { Some(1 << 31) }
fn limits() -> ArpLimits { ArpLimits { links: 2, entries: 4, held: 4, replies: 2, addresses: 4 } }
fn cache_with(limits: ArpLimits) -> Cache {
    let mut c = Cache::new(limits, ArpTimers::default(), S).unwrap();
    c.add_link(0, MAC, &mut half).unwrap();
    c.add_address(0, LOCAL, AddressKind::Local).unwrap();
    c
}
fn cache() -> Cache { cache_with(limits()) }
fn arp(operation: Operation, sender: ([u8; 6], Ipv4Addr), target: ([u8; 6], Ipv4Addr)) -> Arp {
    Arp { operation, sender_mac: sender.0, sender_ip: sender.1, target_mac: target.0, target_ip: target.1 }
}
fn reply_from(mac: [u8; 6], ip: Ipv4Addr) -> Arp { arp(Operation::Reply, (mac, ip), (MAC, LOCAL)) }
fn req_from(mac: [u8; 6], ip: Ipv4Addr, target: Ipv4Addr) -> Arp { arp(Operation::Request, (mac, ip), ([0; 6], target)) }
fn recv(c: &mut Cache, msg: Arp, now: u64) { c.receive(0, &msg, now, &mut half).unwrap(); }
fn send(c: &mut Cache, now: u64, out: ControlOutcome) -> Option<Control<u8>> {
    let (ctrl, tok) = c.next_control(0, now)?;
    c.complete(tok, out, now);
    Some(ctrl)
}
fn submit(c: &mut Cache, now: u64) -> Option<Control<u8>> { send(c, now, ControlOutcome::Submitted) }
fn wakes(c: &mut Cache) -> Vec<Wake<u32>> { core::iter::from_fn(|| c.next_wake(|_| true)).collect() }
fn service(c: &mut Cache, now: u64) -> Vec<Event<u8>> {
    let mut evs = Vec::new();
    c.service(now, &mut |e| evs.push(e));
    evs
}
fn reachable(c: &mut Cache, now: u64) {
    assert_eq!(c.resolve(0, PEER_IP, now, 99), Ok(Resolution::Held));
    submit(c, now).unwrap();
    recv(c, reply_from(PEER, PEER_IP), now);
    assert_eq!((wakes(c), c.entry(0, PEER_IP)), (vec![Wake::Retry(99)], Some((ArpState::Reachable, Some(PEER)))));
}

//= https://www.rfc-editor.org/rfc/rfc826#name-abstract
//= type=test
//# The Address
//# Resolution module then sets the ar$hrd field to
//# ares_hrd$Ethernet, ar$pro to the protocol type that is being
//# resolved, ar$hln to 6 (the number of bytes in a 48.bit Ethernet
//# address), ar$pln to the length of an address in that protocol,
//# ar$op to ares_op$REQUEST, ar$sha with the 48.bit ethernet address
//# of itself, ar$spa with the protocol address of itself, and ar$tpa
//# with the protocol address of the machine that is trying to be
//# accessed.
//= https://www.rfc-editor.org/rfc/rfc826#name-abstract
//= type=test
//# It does not set ar$tha to anything in particular,
//# because it is this value that it is trying to determine.
//= https://www.rfc-editor.org/rfc/rfc826#name-abstract
//= type=test
//# It then causes
//# this packet to be broadcast to all stations on the Ethernet cable
//# originally determined by the routing mechanism.
#[test]
fn resolution_holds_owners_once_and_releases_them_resolved() {
    let mut c = cache();
    for (ip, t, exp) in [
        (PEER_IP, 1, Ok(Resolution::Held)), (PEER_IP, 2, Ok(Resolution::Held)), (PEER_IP, 1, Ok(Resolution::Held)),
        (OTHER_IP, 3, Ok(Resolution::Held)), (OTHER_IP, 4, Ok(Resolution::Held)), (OTHER_IP, 5, Err(Error::Capacity)),
    ] { assert_eq!(c.resolve(0, ip, 10, t), exp); }
    assert!(c.release(4) && c.entry(0, PEER_IP) == Some((ArpState::Incomplete, None)) && c.next_wake(|_| true).is_none());
    let ctrl = submit(&mut c, 10).unwrap();
    assert_eq!((ctrl.link, ctrl.source, ctrl.destination, ctrl.arp), (0, MAC, [0xff; 6], req_from(MAC, LOCAL, PEER_IP)));
    let mut frame = [0; 60];
    assert_eq!(ctrl.encode(&mut frame), Ok(60));
    assert_eq!(frame[..42], [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 0, 0, 0, 0, 1, 8, 6, 0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 1, 192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 192, 0, 2, 2]);
    assert_eq!(submit(&mut c, 10).unwrap().arp.target_ip, OTHER_IP);
    recv(&mut c, reply_from(PEER, PEER_IP), 20);
    assert_eq!((c.entry(0, PEER_IP), c.next_wake(|t| *t == 2), wakes(&mut c)), (Some((ArpState::Reachable, Some(PEER))), Some(Wake::Retry(2)), vec![Wake::Retry(1)]));
    assert_eq!((c.resolve(0, PEER_IP, 20, 1), c.counters().requests_sent), (Ok(Resolution::Ready(PEER)), 2));

    // Two-cache bidirectional frame exchange.
    let node = |mac, ip| { let mut n = Cache::new(limits(), ArpTimers::default(), S).unwrap(); n.add_link(0, mac, &mut half).unwrap(); n.add_address(0, ip, AddressKind::Local).unwrap(); n };
    let (mut a, mut b) = (node(MAC, LOCAL), node(PEER, PEER_IP));
    assert_eq!(a.resolve(0, PEER_IP, 0, 1), Ok(Resolution::Held));
    let mut f = [0; 60];
    assert_eq!(submit(&mut a, 0).unwrap().encode(&mut f), Ok(60));
    let (d, s, p) = parse_frame(&f).unwrap();
    assert_eq!((d, s), ([0xff; 6], MAC));
    recv(&mut b, p, 1);
    assert_eq!(submit(&mut b, 1).unwrap().encode(&mut f), Ok(60));
    let (d, _, p) = parse_frame(&f).unwrap();
    assert_eq!(d, MAC);
    recv(&mut a, p, 2);
    assert_eq!((a.entry(0, PEER_IP), wakes(&mut a), b.resolve(0, LOCAL, 3, 7)), (Some((ArpState::Reachable, Some(PEER))), vec![Wake::Retry(1)], Ok(Resolution::Ready(MAC))));
    b.service(5_003, &mut |_| unreachable!());
    assert_eq!(submit(&mut b, 5_003).unwrap().encode(&mut f), Ok(60));
    recv(&mut a, parse_frame(&f).unwrap().2, 5_004);
    assert_eq!(submit(&mut a, 5_004).unwrap().encode(&mut f), Ok(60));
    recv(&mut b, parse_frame(&f).unwrap().2, 5_005);
    assert_eq!((b.entry(0, LOCAL), a.counters().requests_sent, a.counters().replies_sent, b.counters().requests_sent, b.counters().replies_sent), (Some((ArpState::Reachable, Some(MAC))), 1, 1, 1, 1));
}

//= https://www.rfc-editor.org/rfc/rfc1122#section-2.3.2.1
//= type=test
//# A mechanism to prevent ARP flooding (repeatedly sending an
//# ARP Request for the same IP address, at a high rate) MUST be
//# included.  The recommended maximum rate is 1 per second per
//# destination.
#[test]
fn requests_are_spaced_one_second_apart_then_resolution_fails() {
    let mut c = cache();
    assert_eq!((c.resolve(0, PEER_IP, 0, 7), c.next_deadline()), (Ok(Resolution::Held), Some(0)));
    let mut sent = Vec::new();
    for now in (0..=4 * S).step_by(100) {
        let evs = service(&mut c, now);
        assert_eq!(evs, if now == 3 * S { vec![Event::Unreachable { link: 0, address: PEER_IP }] } else { vec![] });
        while let Some(ctrl) = submit(&mut c, now) { assert_eq!(ctrl.destination, [0xff; 6]); sent.push(now); }
        if now < 3 * S { assert_eq!(c.resolve(0, PEER_IP, now, 7), Ok(Resolution::Held)); }
    }
    assert_eq!((sent, c.counters().requests_sent, c.counters().resolution_failures, c.entry(0, PEER_IP), wakes(&mut c), c.next_deadline()), (vec![0, S, 2 * S], 3, 1, None, vec![Wake::Unreachable(7)], None));
    assert!(c.resolve(0, PEER_IP, 4 * S, 7) == Ok(Resolution::Held) && submit(&mut c, 4 * S).is_some());
}

//= https://www.rfc-editor.org/rfc/rfc1122#section-2.3.2.1
//= type=test
//# An implementation of the Address Resolution Protocol (ARP)
//# [LINK:2] MUST provide a mechanism to flush out-of-date cache
//# entries.  If this mechanism involves a timeout, it SHOULD be
//# possible to configure the timeout value.
#[test]
fn reachable_ages_to_stale_then_delay_probe_and_reachable_again() {
    let mut c = cache();
    reachable(&mut c, 0);
    service(&mut c, 30 * S - 1);
    assert_eq!(c.entry(0, PEER_IP).unwrap().0, ArpState::Reachable);
    service(&mut c, 30 * S);
    assert_eq!((c.entry(0, PEER_IP), c.next_deadline(), c.resolve(0, PEER_IP, 40 * S, 1)), (Some((ArpState::Stale, Some(PEER))), None, Ok(Resolution::Ready(PEER))));
    assert_eq!((c.entry(0, PEER_IP).unwrap().0, c.next_deadline(), c.next_control(0, 44 * S)), (ArpState::Delay, Some(45 * S), None));
    service(&mut c, 45 * S);
    let probe = submit(&mut c, 45 * S).unwrap();
    assert_eq!((probe.destination, probe.arp, c.resolve(0, PEER_IP, 45 * S, 1)), (PEER, req_from(MAC, LOCAL, PEER_IP), Ok(Resolution::Ready(PEER))));
    recv(&mut c, reply_from(PEER, PEER_IP), 45 * S + 300);
    assert_eq!((c.entry(0, PEER_IP), c.next_deadline()), (Some((ArpState::Reachable, Some(PEER))), Some(75 * S + 300)));

    let timers = ArpTimers { base_reachable_ms: 2_000, retrans_ms: 250, broadcast_requests: 1, unicast_probes: 1, delay_first_probe_ms: 500 };
    let mut c = Cache::new(limits(), timers, 1_000_000).unwrap();
    assert_eq!((c.timers(), c.units_per_second()), (timers, 1_000_000));
    c.add_link(0, MAC, &mut half).unwrap();
    c.add_address(0, LOCAL, AddressKind::Local).unwrap();
    c.resolve(0, PEER_IP, 0, 1).unwrap();
    submit(&mut c, 0).unwrap();
    recv(&mut c, reply_from(PEER, PEER_IP), 0);
    assert_eq!(c.next_deadline(), Some(2_000_000));
    service(&mut c, 2_000_000);
    c.resolve(0, PEER_IP, 2_000_000, 1).unwrap();
    service(&mut c, 2_500_000);
    submit(&mut c, 2_500_000).unwrap();
    assert_eq!((c.next_control(0, 2_750_000), service(&mut c, 2_750_000).len(), c.entry(0, PEER_IP)), (None, 1, None));

    for (draw, exp) in [(0, 15 * S), (u32::MAX, 45 * S - 1), (1 << 30, 22_500)] {
        let mut c = Cache::new(limits(), ArpTimers::default(), S).unwrap();
        c.add_link(0, MAC, &mut || Some(draw)).unwrap();
        c.add_address(0, LOCAL, AddressKind::Local).unwrap();
        c.resolve(0, PEER_IP, 0, 1).unwrap();
        submit(&mut c, 0).unwrap();
        c.receive(0, &reply_from(PEER, PEER_IP), 0, &mut || Some(draw)).unwrap();
        assert_eq!(c.next_deadline(), Some(exp));
    }
}

//= https://www.rfc-editor.org/rfc/rfc826#name-abstract
//= type=test
//# After a suitable time, the daemon considers removing an entry.
//# It first sends (with a small number of retransmissions if needed)
//# an address resolution packet with opcode REQUEST directly to the
//# Ethernet address in the table.  If a REPLY is not seen in a short
//# amount of time, the entry is deleted.  The request is sent
//# directly so as not to bother every station on the Ethernet.
#[test]
fn probe_fails_and_confirmation_short_circuits() {
    let mut c = cache();
    reachable(&mut c, 0);
    service(&mut c, 30 * S);
    c.resolve(0, PEER_IP, 30 * S, 1).unwrap();
    service(&mut c, 35 * S);
    let mut probes = Vec::new();
    for now in (35 * S..=40 * S).step_by(250) {
        let evs = service(&mut c, now);
        assert_eq!(evs, if now == 38 * S { vec![Event::Unreachable { link: 0, address: PEER_IP }] } else { vec![] });
        while let Some(p) = submit(&mut c, now) { assert_eq!(p.destination, PEER); probes.push(now); }
    }
    assert_eq!((probes, c.entry(0, PEER_IP), c.counters().resolution_failures), (vec![35 * S, 36 * S, 37 * S], None, 1));
    assert!(c.resolve(0, PEER_IP, 40 * S, 1) == Ok(Resolution::Held) && submit(&mut c, 40 * S).unwrap().destination == [0xff; 6]);

    let mut c = cache();
    reachable(&mut c, 0);
    service(&mut c, 30 * S);
    c.resolve(0, PEER_IP, 31 * S, 1).unwrap();
    assert_eq!(c.confirm(0, PEER_IP, 31 * S, 32 * S, &mut half), Ok(true));
    service(&mut c, 36 * S);
    assert_eq!((c.entry(0, PEER_IP).unwrap().0, c.next_control(0, 36 * S), c.next_deadline()), (ArpState::Reachable, None, Some(62 * S)));
    service(&mut c, 62 * S);
    c.resolve(0, PEER_IP, 62 * S, 1).unwrap();
    service(&mut c, 67 * S);
    assert_eq!(c.confirm(0, PEER_IP, 67 * S, 67 * S, &mut half), Ok(true));
    recv(&mut c, req_from(OTHER, PEER_IP, OTHER_IP), 70 * S);
    assert_eq!((c.entry(0, PEER_IP), c.confirm(0, PEER_IP, 69 * S, 71 * S, &mut half)), (Some((ArpState::Stale, Some(OTHER))), Ok(false)));
    assert_eq!((c.confirm(0, OTHER_IP, 0, 0, &mut half), c.confirm(0, PEER_IP, 71 * S, 71 * S, &mut || None)), (Ok(false), Err(Error::Entropy)));
}

//= https://www.rfc-editor.org/rfc/rfc826#name-abstract
//= type=test
//# Merge_flag := false
//# If the pair <protocol type, sender protocol address> is
//# already in my translation table, update the sender
//# hardware address field of the entry with the new
//# information in the packet and set Merge_flag to true.
//= https://www.rfc-editor.org/rfc/rfc826#name-abstract
//= type=test
//# Notice that the <protocol type, sender protocol address, sender
//# hardware address> triplet is merged into the table before the
//# opcode is looked at.
//= https://www.rfc-editor.org/rfc/rfc826#name-abstract
//= type=test
//# ?Is the opcode ares_op$REQUEST?  (NOW look at the opcode!!)
//# Yes:
//# Swap hardware and protocol fields, putting the local
//# hardware and protocol addresses in the sender fields.
//# Set the ar$op field to ares_op$REPLY
//# Send the packet to the (new) target hardware address on
//# the same hardware on which the request was received.
//= https://www.rfc-editor.org/rfc/rfc5227#section-2.1.1
//= type=test
//# An ARP Request constructed this way, with an all-zero 'sender IP address',
//# is referred to as an 'ARP Probe'.
//= https://www.rfc-editor.org/rfc/rfc5227#section-2.4
//= type=test
//# At any time, if a host receives an ARP packet (Request *or* Reply) where
//# the 'sender IP address' is (one of) the host's own IP address(es)
//# configured on that interface, but the 'sender hardware address' does not
//# match any of the host's own interface addresses, then this is a
//# conflicting ARP packet, indicating some other host also thinks it is
//# validly using this address.
#[test]
fn merge_learning_conflicts_and_replies() {
    let mut c = cache();
    reachable(&mut c, 0);
    for (msg, t, exp) in [
        (req_from(PEER, PEER_IP, OTHER_IP), S, (ArpState::Reachable, Some(PEER))),
        (req_from(OTHER, PEER_IP, OTHER_IP), 2 * S, (ArpState::Stale, Some(OTHER))),
        (arp(Operation::Reply, (PEER, PEER_IP), ([0xff; 6], PEER_IP)), 3 * S, (ArpState::Stale, Some(PEER))),
    ] { recv(&mut c, msg, t); assert_eq!(c.entry(0, PEER_IP), Some(exp)); }
    c.resolve(0, OTHER_IP, 5 * S, 2).unwrap();
    submit(&mut c, 5 * S).unwrap();
    recv(&mut c, req_from(OTHER, OTHER_IP, OTHER_IP), 5 * S);
    assert_eq!((c.entry(0, OTHER_IP), wakes(&mut c)), (Some((ArpState::Stale, Some(OTHER))), vec![Wake::Retry(2)]));
    let mut c = cache();
    c.resolve(0, PEER_IP, 0, 1).unwrap();
    submit(&mut c, 0).unwrap();
    assert_eq!(c.receive(0, &reply_from(PEER, PEER_IP), 100, &mut || None), Err(Error::Entropy));
    assert_eq!(c.entry(0, PEER_IP), Some((ArpState::Incomplete, None)));
    recv(&mut c, arp(Operation::Reply, (PEER, PEER_IP), (OTHER, LOCAL)), 100);
    assert_eq!(c.entry(0, PEER_IP), Some((ArpState::Stale, Some(PEER))));

    // Local/published replies, RFC 5227 probes, conflicts, and unlearnable senders.
    let mut c = cache();
    c.add_link(1, OTHER, &mut half).unwrap();
    c.add_address(0, PROXY_IP, AddressKind::Published(PUBLISHED)).unwrap();
    recv(&mut c, req_from(PEER, PEER_IP, LOCAL), 0);
    assert_eq!((c.entry(0, PEER_IP), submit(&mut c, 0).unwrap().arp), (Some((ArpState::Stale, Some(PEER))), arp(Operation::Reply, (MAC, LOCAL), (PEER, PEER_IP))));
    recv(&mut c, req_from(PEER, PEER_IP, PROXY_IP), 0);
    assert_eq!(submit(&mut c, 0).unwrap().arp, arp(Operation::Reply, (PUBLISHED, PROXY_IP), (PEER, PEER_IP)));
    recv(&mut c, req_from(PEER, Ipv4Addr::UNSPECIFIED, LOCAL), 0);
    assert_eq!((c.entry(0, Ipv4Addr::UNSPECIFIED), submit(&mut c, 0).unwrap().arp.target_ip), (None, Ipv4Addr::UNSPECIFIED));
    for msg in [
        reply_from(OTHER, OTHER_IP), req_from(OTHER, OTHER_IP, PEER_IP), req_from([0xff; 6], OTHER_IP, LOCAL),
        req_from(PEER, Ipv4Addr::BROADCAST, LOCAL), req_from(MAC, LOCAL, PEER_IP), req_from(PEER, PROXY_IP, LOCAL),
        req_from(PEER, Ipv4Addr::UNSPECIFIED, PROXY_IP),
    ] { recv(&mut c, msg, 0); }
    recv(&mut c, req_from(PEER, LOCAL, LOCAL), 0);
    recv(&mut c, reply_from(PEER, LOCAL), 0);
    assert_eq!((c.counters().conflicts, c.entry(0, OTHER_IP), c.next_control(0, 0)), (2, None, None));

    // Multi-interface RFC 5227 conflict detection: check receiving-link local IP and exclude all own MACs.
    let link1_ip = Ipv4Addr::new(198, 51, 100, 1);
    let mut c = cache();
    c.add_link(1, OTHER, &mut half).unwrap();
    c.add_address(1, link1_ip, AddressKind::Local).unwrap();
    c.add_address(1, LOCAL, AddressKind::Published(PUBLISHED)).unwrap();
    // (a) ARP Request & Reply on link 0 claiming link 0's local IP with a foreign MAC -> conflict (2).
    recv(&mut c, req_from(PEER, LOCAL, LOCAL), 0);
    recv(&mut c, reply_from(PEER, LOCAL), 0);
    assert_eq!((c.counters().conflicts, c.entry(0, LOCAL), c.next_control(0, 0)), (2, None, None));
    // (b) ARP Request & Reply on link 0 claiming link 0's local IP with another local interface's MAC -> no conflict.
    recv(&mut c, req_from(OTHER, LOCAL, LOCAL), 0);
    recv(&mut c, reply_from(OTHER, LOCAL), 0);
    assert_eq!((c.counters().conflicts, c.entry(0, LOCAL), c.next_control(0, 0)), (2, None, None));
    // (c) ARP Request & Reply on link 0 carrying link 1's local IP (not owned on link 0) -> no cross-link conflict;
    //     link 0 learns and answers normally, while link 1 still rejects resolving its own local IP.
    recv(&mut c, reply_from(PEER, link1_ip), 0);
    assert_eq!((c.counters().conflicts, c.entry(0, link1_ip)), (2, None));
    recv(&mut c, req_from(PEER, link1_ip, LOCAL), 0);
    assert_eq!(
        (c.counters().conflicts, c.entry(0, link1_ip), submit(&mut c, 0).unwrap().arp),
        (2, Some((ArpState::Stale, Some(PEER))), arp(Operation::Reply, (MAC, LOCAL), (PEER, link1_ip)))
    );
    assert_eq!((c.resolve(0, link1_ip, 0, 7), c.resolve(1, link1_ip, 0, 8)), (Ok(Resolution::Ready(PEER)), Err(Error::Address)));
    // Link 1 published LOCAL does not trigger conflict on link 1, whereas link 1 local IP with foreign MAC does.
    c.receive(1, &req_from(PEER, LOCAL, link1_ip), 0, &mut half).unwrap();
    assert_eq!((c.counters().conflicts, c.next_control(1, 0)), (2, None));
    c.receive(1, &req_from(PEER, link1_ip, link1_ip), 0, &mut half).unwrap();
    assert_eq!(c.counters().conflicts, 3);
    // Once link 1 is removed, its former MAC is no longer an own interface MAC and now conflicts on link 0.
    c.remove_link(1);
    recv(&mut c, req_from(OTHER, LOCAL, LOCAL), 0);
    assert_eq!(c.counters().conflicts, 4);
}

//= https://www.rfc-editor.org/rfc/rfc1122#section-2.3.2.2
//= type=test
//# The link layer SHOULD save (rather than discard) at least
//# one (the latest) packet of each set of packets destined to
//# the same unresolved IP address, and transmit the saved
//# packet when the address has been resolved.
#[test]
fn held_permanent_reclaim_errors_and_generations() {
    let mut c = cache();
    for t in [1, 2, 3] { assert_eq!(c.resolve(0, PEER_IP, 0, t), Ok(Resolution::Held)); }
    assert_eq!(c.resolve(0, OTHER_IP, 0, 4), Ok(Resolution::Held));
    submit(&mut c, 0).unwrap();
    recv(&mut c, reply_from(PEER, PEER_IP), 0);
    let mut seen = Vec::new();
    c.ended(|t| seen.push(*t));
    assert_eq!((seen, c.release_matching(|t| *t == 3), wakes(&mut c)), (vec![1, 2, 3], 1, vec![Wake::Retry(1), Wake::Retry(2)]));
    c.remove_link(0);
    assert_eq!((wakes(&mut c), c.next_deadline(), c.resolve(0, PEER_IP, 0, 1)), (vec![Wake::Unreachable(4)], None, Err(Error::UnknownLink)));

    // Config/capacity/address errors + sourceless fail-fast.
    assert!(Cache::new(limits(), ArpTimers { broadcast_requests: 0, ..ArpTimers::default() }, S).is_err() && Cache::new(ArpLimits::default(), ArpTimers::default(), 0).is_err());
    let mut c = cache();
    for a in [Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST, Ipv4Addr::new(224, 0, 0, 1), LOCAL] { assert_eq!(c.resolve(0, a, 0, 1), Err(Error::Address)); }
    c.add_link(1, OTHER, &mut half).unwrap();
    assert_eq!((c.resolve(5, PEER_IP, 0, 1), c.resolve(1, PEER_IP, 0, 1)), (Err(Error::UnknownLink), Err(Error::NoSource)));
    c.resolve(0, PEER_IP, 0, 1).unwrap();
    assert!(c.remove_address(0, LOCAL) && !c.remove_address(0, LOCAL));
    assert_eq!((c.entry(0, PEER_IP), wakes(&mut c), c.counters().resolution_failures), (None, vec![Wake::Unreachable(1)], 1));

    // Permanent, LRU stale reclaim, reply queue coalescing/outcomes, and generation/epoch tracking.
    let mut c = cache_with(ArpLimits { entries: 2, ..limits() });
    let (e0, g0) = (c.mapping_epoch(), c.neighbor_generation());
    c.add_permanent(0, PEER_IP, PEER, 0).unwrap();
    assert!(c.mapping_epoch() != e0 && c.neighbor_generation() != g0 && c.mapping(0, PEER_IP, 0) == Some(Mapping { mac: PEER, state: ArpState::Permanent, until: u64::MAX }));
    recv(&mut c, req_from(OTHER, PEER_IP, LOCAL), S);
    assert_eq!((c.entry(0, PEER_IP), submit(&mut c, S).unwrap().destination), (Some((ArpState::Permanent, Some(PEER))), OTHER));
    recv(&mut c, req_from(OTHER, OTHER_IP, LOCAL), 2 * S);
    submit(&mut c, 2 * S).unwrap();
    let third = Ipv4Addr::new(192, 0, 2, 4);
    assert_eq!((c.resolve(0, third, 3 * S, 2), c.entry(0, OTHER_IP)), (Ok(Resolution::Held), None));
    c.add_permanent(0, third, OTHER, 4 * S).unwrap();
    assert_eq!(wakes(&mut c), [Wake::Retry(2)]);

    let mut c = cache();
    for ip in [PEER_IP, PEER_IP, OTHER_IP, third] { recv(&mut c, req_from(PEER, ip, LOCAL), 0); }
    assert_eq!(c.counters().replies_dropped, 1);
    send(&mut c, 0, ControlOutcome::Blocked).unwrap();
    send(&mut c, 0, ControlOutcome::Failed).unwrap();
    send(&mut c, 0, ControlOutcome::Uncertain).unwrap();
    assert_eq!((c.counters().replies_dropped, c.counters().replies_sent), (2, 1));
    let mut c = cache();
    reachable(&mut c, 10 * S);
    let g1 = c.neighbor_generation();
    service(&mut c, 40 * S);
    assert!(c.neighbor_generation() != g1 && c.connected(0, PEER_IP).is_none());

    // remove_entry revokes a Permanent mapping (advancing epoch and generation) and resumes dynamic resolution.
    let mut c = cache();
    c.add_permanent(0, PEER_IP, PEER, 0).unwrap();
    let (ep0, gn0) = (c.mapping_epoch(), c.neighbor_generation());
    assert!(c.remove_entry(0, PEER_IP) && !c.remove_entry(0, PEER_IP));
    assert!(c.mapping_epoch() != ep0 && c.neighbor_generation() != gn0 && c.entry(0, PEER_IP).is_none() && c.connected(0, PEER_IP).is_none());
    assert_eq!(c.resolve(0, PEER_IP, S, 7), Ok(Resolution::Held));
    assert!(c.next_control(0, S).is_some());

    // Spoofed ARP floods / Stale MAC updates & Stale evictions bump mapping_epoch without thrashing neighbor_generation.
    let mut c = cache_with(ArpLimits { entries: 2, ..limits() });
    reachable(&mut c, 10 * S);
    let (ep1, gn1) = (c.mapping_epoch(), c.neighbor_generation());
    recv(&mut c, req_from(OTHER, OTHER_IP, LOCAL), 11 * S);
    submit(&mut c, 11 * S).unwrap();
    recv(&mut c, req_from([2, 0, 0, 0, 0, 0x33], OTHER_IP, LOCAL), 12 * S);
    submit(&mut c, 12 * S).unwrap();
    assert!(c.mapping_epoch() > ep1 && c.neighbor_generation() == gn1);
    let ep2 = c.mapping_epoch();
    recv(&mut c, req_from([2, 0, 0, 0, 0, 0x44], Ipv4Addr::new(192, 0, 2, 55), LOCAL), 13 * S);
    assert!(c.mapping_epoch() > ep2 && c.neighbor_generation() == gn1 && c.connected(0, PEER_IP) == Some(PEER));
}
