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
    let mut cache = Cache::new(limits, ArpTimers::default(), 1000).unwrap();
    cache.add_link(0, MAC, &mut half).unwrap();
    cache.add_address(0, LOCAL, AddressKind::Local).unwrap();
    cache
}
fn cache() -> Cache { cache_with(limits()) }
fn arp(operation: Operation, sender: ([u8; 6], Ipv4Addr), target: ([u8; 6], Ipv4Addr)) -> Arp {
    Arp { operation, sender_mac: sender.0, sender_ip: sender.1, target_mac: target.0, target_ip: target.1 }
}
fn reply_from(mac: [u8; 6], ip: Ipv4Addr) -> Arp { arp(Operation::Reply, (mac, ip), (MAC, LOCAL)) }
fn request_from(mac: [u8; 6], ip: Ipv4Addr, target: Ipv4Addr) -> Arp { arp(Operation::Request, (mac, ip), ([0; 6], target)) }
fn receive(cache: &mut Cache, msg: Arp, now: u64) { cache.receive(0, &msg, now, &mut half).unwrap(); }
fn send(cache: &mut Cache, now: u64, outcome: ControlOutcome) -> Option<Control<u8>> {
    let (control, token) = cache.next_control(0, now)?;
    cache.complete(token, outcome, now);
    Some(control)
}
fn submit(cache: &mut Cache, now: u64) -> Option<Control<u8>> { send(cache, now, ControlOutcome::Submitted) }
fn wakes(cache: &mut Cache) -> Vec<Wake<u32>> { core::iter::from_fn(|| cache.next_wake(|_| true)).collect() }
fn service(cache: &mut Cache, now: u64) -> Vec<Event<u8>> {
    let mut events = Vec::new();
    cache.service(now, &mut |e| events.push(e));
    events
}
fn reachable(cache: &mut Cache, now: u64) {
    assert_eq!(cache.resolve(0, PEER_IP, now, 99), Ok(Resolution::Held));
    submit(cache, now).unwrap();
    receive(cache, reply_from(PEER, PEER_IP), now);
    assert_eq!(wakes(cache), [Wake::Retry(99)]);
    assert_eq!(cache.entry(0, PEER_IP), Some((ArpState::Reachable, Some(PEER))));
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
    let mut cache = cache();
    assert_eq!(cache.resolve(0, PEER_IP, 0, 1), Ok(Resolution::Held));
    assert_eq!(cache.resolve(0, PEER_IP, 0, 2), Ok(Resolution::Held));
    assert_eq!(cache.resolve(0, PEER_IP, 10, 1), Ok(Resolution::Held));
    assert_eq!(cache.resolve(0, OTHER_IP, 10, 3), Ok(Resolution::Held));
    assert_eq!(cache.resolve(0, OTHER_IP, 10, 4), Ok(Resolution::Held));
    assert_eq!(cache.resolve(0, OTHER_IP, 10, 5), Err(Error::Capacity));
    assert!(cache.release(4));
    assert_eq!((cache.entry(0, PEER_IP), cache.next_wake(|_| true)), (Some((ArpState::Incomplete, None)), None));

    let control = submit(&mut cache, 10).unwrap();
    assert_eq!((control.link, control.source, control.destination, control.arp), (0, MAC, [0xff; 6], request_from(MAC, LOCAL, PEER_IP)));
    let mut frame = [0; 60];
    assert_eq!(control.encode(&mut frame), Ok(60));
    assert_eq!(
        frame[..42],
        [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 0, 0, 0, 0, 1, 8, 6, 0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 1, 192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 192, 0, 2, 2]
    );
    assert_eq!(submit(&mut cache, 10).unwrap().arp.target_ip, OTHER_IP);
    receive(&mut cache, reply_from(PEER, PEER_IP), 20);
    assert_eq!(cache.entry(0, PEER_IP), Some((ArpState::Reachable, Some(PEER))));
    assert_eq!(cache.next_wake(|t| *t == 2), Some(Wake::Retry(2)));
    assert_eq!(wakes(&mut cache), [Wake::Retry(1)]);
    assert_eq!((cache.resolve(0, PEER_IP, 20, 1), cache.counters().requests_sent), (Ok(Resolution::Ready(PEER)), 2));
}

//= https://www.rfc-editor.org/rfc/rfc1122#section-2.3.2.1
//= type=test
//# A mechanism to prevent ARP flooding (repeatedly sending an
//# ARP Request for the same IP address, at a high rate) MUST be
//# included.  The recommended maximum rate is 1 per second per
//# destination.
#[test]
fn requests_are_spaced_one_second_apart_then_resolution_fails() {
    let mut cache = cache();
    assert_eq!((cache.resolve(0, PEER_IP, 0, 7), cache.next_deadline()), (Ok(Resolution::Held), Some(0)));
    let mut sent = Vec::new();
    for now in (0..=4 * S).step_by(100) {
        let evs = service(&mut cache, now);
        if now == 3 * S {
            assert_eq!(evs, [Event::Unreachable { link: 0, address: PEER_IP }]);
        } else {
            assert!(evs.is_empty());
        }
        while let Some(c) = submit(&mut cache, now) {
            assert_eq!(c.destination, [0xff; 6]);
            sent.push(now);
        }
        if now < 3 * S {
            assert_eq!(cache.resolve(0, PEER_IP, now, 7), Ok(Resolution::Held));
        }
    }
    assert_eq!((sent, cache.counters().requests_sent, cache.counters().resolution_failures, cache.entry(0, PEER_IP)), (vec![0, S, 2 * S], 3, 1, None));
    assert_eq!((wakes(&mut cache), cache.next_deadline()), (vec![Wake::Unreachable(7)], None));
    assert_eq!(cache.resolve(0, PEER_IP, 4 * S, 7), Ok(Resolution::Held));
    assert!(submit(&mut cache, 4 * S).is_some());
}

#[test]
fn capacity_address_and_link_errors_leave_no_state() {
    let mut c = cache_with(ArpLimits { held: 1, ..limits() });
    c.resolve(0, PEER_IP, 0, 1).unwrap();
    assert_eq!((c.resolve(0, OTHER_IP, 0, 2), c.entry(0, OTHER_IP)), (Err(Error::Capacity), None));

    let mut c = cache_with(ArpLimits { entries: 1, ..limits() });
    c.resolve(0, PEER_IP, 0, 1).unwrap();
    assert_eq!((c.resolve(0, OTHER_IP, 0, 2), c.entry(0, OTHER_IP), c.release(2)), (Err(Error::Capacity), None, false));
    assert_eq!(c.resolve(0, OTHER_IP, 0, 1), Ok(Resolution::Held));
    assert!(c.has_link(0) && !c.has_link(1) && c.add_link(1, OTHER, &mut half).is_ok());
    assert_eq!((c.add_link(2, OTHER, &mut half), c.add_link(1, OTHER, &mut half)), (Err(Error::Capacity), Err(Error::Duplicate)));
    assert_eq!(Cache::new(limits(), ArpTimers { broadcast_requests: 0, ..ArpTimers::default() }, 1000).err(), Some(Error::Config));
    assert_eq!(Cache::new(ArpLimits::default(), ArpTimers::default(), 0).err(), Some(Error::Config));
    assert_eq!(Cache::new(ArpLimits { entries: usize::MAX, ..limits() }, ArpTimers::default(), 1000).err(), Some(Error::Capacity));

    let mut c = cache();
    for addr in [Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST, Ipv4Addr::new(224, 0, 0, 1), LOCAL] {
        assert_eq!(c.resolve(0, addr, 0, 1), Err(Error::Address));
    }
    assert_eq!(c.resolve(5, PEER_IP, 0, 1), Err(Error::UnknownLink));
    c.add_link(1, OTHER, &mut half).unwrap();
    assert_eq!((c.resolve(1, PEER_IP, 0, 1), c.entry(1, PEER_IP)), (Err(Error::NoSource), None));
    c.resolve(0, PEER_IP, 0, 1).unwrap();
    assert!(c.remove_address(0, LOCAL) && !c.remove_address(0, LOCAL));
    assert_eq!((c.entry(0, PEER_IP), wakes(&mut c), c.counters().resolution_failures), (None, vec![Wake::Unreachable(1)], 1));
}

//= https://www.rfc-editor.org/rfc/rfc1122#section-2.3.2.1
//= type=test
//# An implementation of the Address Resolution Protocol (ARP)
//# [LINK:2] MUST provide a mechanism to flush out-of-date cache
//# entries.  If this mechanism involves a timeout, it SHOULD be
//# possible to configure the timeout value.
#[test]
fn reachable_ages_to_stale_then_delay_probe_and_reachable_again() {
    let mut cache = cache();
    reachable(&mut cache, 0);
    assert_eq!(cache.next_deadline(), Some(30 * S));
    service(&mut cache, 30 * S - 1);
    assert_eq!(cache.entry(0, PEER_IP).unwrap().0, ArpState::Reachable);
    service(&mut cache, 30 * S);
    assert_eq!((cache.entry(0, PEER_IP), cache.next_deadline()), (Some((ArpState::Stale, Some(PEER))), None));
    assert_eq!(cache.resolve(0, PEER_IP, 40 * S, 1), Ok(Resolution::Ready(PEER)));
    assert_eq!((cache.entry(0, PEER_IP).unwrap().0, cache.next_deadline(), cache.next_control(0, 44 * S)), (ArpState::Delay, Some(45 * S), None));
    service(&mut cache, 45 * S);
    let probe = submit(&mut cache, 45 * S).unwrap();
    assert_eq!((probe.destination, probe.arp, cache.resolve(0, PEER_IP, 45 * S, 1)), (PEER, request_from(MAC, LOCAL, PEER_IP), Ok(Resolution::Ready(PEER))));
    receive(&mut cache, reply_from(PEER, PEER_IP), 45 * S + 300);
    assert_eq!((cache.entry(0, PEER_IP), cache.next_deadline()), (Some((ArpState::Reachable, Some(PEER))), Some(75 * S + 300)));

    let timers = ArpTimers { base_reachable_ms: 2_000, retrans_ms: 250, broadcast_requests: 1, unicast_probes: 1, delay_first_probe_ms: 500 };
    let mut c = Cache::new(limits(), timers, 1_000_000).unwrap();
    assert_eq!((c.timers(), c.units_per_second()), (timers, 1_000_000));
    c.add_link(0, MAC, &mut half).unwrap();
    c.add_address(0, LOCAL, AddressKind::Local).unwrap();
    c.resolve(0, PEER_IP, 0, 1).unwrap();
    submit(&mut c, 0).unwrap();
    receive(&mut c, reply_from(PEER, PEER_IP), 0);
    assert_eq!(c.next_deadline(), Some(2_000_000));
    service(&mut c, 2_000_000);
    c.resolve(0, PEER_IP, 2_000_000, 1).unwrap();
    assert_eq!(c.next_deadline(), Some(2_500_000));
    service(&mut c, 2_500_000);
    submit(&mut c, 2_500_000).unwrap();
    assert_eq!((c.next_control(0, 2_750_000), service(&mut c, 2_750_000).len(), c.entry(0, PEER_IP)), (None, 1, None));

    for (draw, expiry) in [(0, 15 * S), (u32::MAX, 45 * S - 1), (1 << 30, 22_500)] {
        let mut c = Cache::new(limits(), ArpTimers::default(), 1000).unwrap();
        c.add_link(0, MAC, &mut || Some(draw)).unwrap();
        c.add_address(0, LOCAL, AddressKind::Local).unwrap();
        c.resolve(0, PEER_IP, 0, 1).unwrap();
        submit(&mut c, 0).unwrap();
        c.receive(0, &reply_from(PEER, PEER_IP), 0, &mut || Some(draw)).unwrap();
        assert_eq!(c.next_deadline(), Some(expiry));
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
fn probe_fails_after_three_unicast_probes() {
    let mut cache = cache();
    reachable(&mut cache, 0);
    service(&mut cache, 30 * S);
    cache.resolve(0, PEER_IP, 30 * S, 1).unwrap();
    service(&mut cache, 35 * S);
    let mut probes = Vec::new();
    for now in (35 * S..=40 * S).step_by(250) {
        let evs = service(&mut cache, now);
        if now == 38 * S {
            assert_eq!(evs, [Event::Unreachable { link: 0, address: PEER_IP }]);
        } else {
            assert!(evs.is_empty());
        }
        while let Some(p) = submit(&mut cache, now) {
            assert_eq!(p.destination, PEER);
            probes.push(now);
        }
    }
    assert_eq!((probes, cache.entry(0, PEER_IP), cache.counters().resolution_failures), (vec![35 * S, 36 * S, 37 * S], None, 1));
    assert_eq!(cache.resolve(0, PEER_IP, 40 * S, 1), Ok(Resolution::Held));
    assert_eq!(submit(&mut cache, 40 * S).unwrap().destination, [0xff; 6]);
}

#[test]
fn upper_layer_confirmation_short_circuits_probing() {
    let mut cache = cache();
    reachable(&mut cache, 0);
    service(&mut cache, 30 * S);
    cache.resolve(0, PEER_IP, 31 * S, 1).unwrap();
    assert_eq!(cache.confirm(0, PEER_IP, 31 * S, 32 * S, &mut half), Ok(true));
    service(&mut cache, 36 * S);
    assert_eq!((cache.entry(0, PEER_IP).unwrap().0, cache.next_control(0, 36 * S), cache.next_deadline()), (ArpState::Reachable, None, Some(62 * S)));
    service(&mut cache, 62 * S);
    assert_eq!(cache.confirm(0, PEER_IP, 62 * S, 62 * S, &mut half), Ok(true));
    service(&mut cache, 92 * S);
    cache.resolve(0, PEER_IP, 92 * S, 1).unwrap();
    service(&mut cache, 97 * S);
    assert_eq!(cache.confirm(0, PEER_IP, 97 * S, 97 * S, &mut half), Ok(true));
    assert_eq!((cache.entry(0, PEER_IP).unwrap().0, cache.next_control(0, 97 * S), cache.counters().requests_sent), (ArpState::Reachable, None, 1));
    receive(&mut cache, request_from(OTHER, PEER_IP, OTHER_IP), 100 * S);
    assert_eq!((cache.entry(0, PEER_IP), cache.confirm(0, PEER_IP, 99 * S, 101 * S, &mut half)), (Some((ArpState::Stale, Some(OTHER))), Ok(false)));
    assert_eq!(cache.confirm(0, OTHER_IP, 0, 0, &mut half), Ok(false));
    cache.resolve(0, OTHER_IP, 101 * S, 2).unwrap();
    assert_eq!(cache.confirm(0, OTHER_IP, 101 * S, 101 * S, &mut half), Ok(false));
    assert_eq!(cache.confirm(0, PEER_IP, 101 * S, 101 * S, &mut || None), Err(Error::Entropy));
    assert_eq!(cache.entry(0, PEER_IP).unwrap().0, ArpState::Stale);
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
#[test]
fn cached_senders_are_merged_whatever_the_target_or_opcode() {
    let mut cache = cache();
    reachable(&mut cache, 0);
    receive(&mut cache, request_from(PEER, PEER_IP, OTHER_IP), S);
    assert_eq!(cache.entry(0, PEER_IP), Some((ArpState::Reachable, Some(PEER))));
    receive(&mut cache, request_from(OTHER, PEER_IP, OTHER_IP), 2 * S);
    assert_eq!(cache.entry(0, PEER_IP), Some((ArpState::Stale, Some(OTHER))));
    receive(&mut cache, arp(Operation::Reply, (PEER, PEER_IP), ([0xff; 6], PEER_IP)), 3 * S);
    assert_eq!(cache.entry(0, PEER_IP), Some((ArpState::Stale, Some(PEER))));
    cache.resolve(0, PEER_IP, 4 * S, 1).unwrap();
    receive(&mut cache, reply_from(PEER, PEER_IP), 4 * S);
    assert_eq!(cache.entry(0, PEER_IP).unwrap().0, ArpState::Delay);
    cache.resolve(0, OTHER_IP, 5 * S, 2).unwrap();
    submit(&mut cache, 5 * S).unwrap();
    receive(&mut cache, request_from(OTHER, OTHER_IP, OTHER_IP), 5 * S);
    assert_eq!((cache.entry(0, OTHER_IP), wakes(&mut cache), cache.next_control(0, 10 * S)), (Some((ArpState::Stale, Some(OTHER))), vec![Wake::Retry(2)], None));

    // Only replies to this node's MAC confirm; entropy error leaves entry unresolved.
    let mut c = cache_with(limits());
    c.resolve(0, PEER_IP, 0, 1).unwrap();
    submit(&mut c, 0).unwrap();
    receive(&mut c, arp(Operation::Reply, (PEER, PEER_IP), (OTHER, LOCAL)), 100);
    assert_eq!(c.entry(0, PEER_IP), Some((ArpState::Stale, Some(PEER))));
    let mut c = cache_with(limits());
    c.resolve(0, PEER_IP, 0, 1).unwrap();
    submit(&mut c, 0).unwrap();
    assert_eq!(c.receive(0, &reply_from(PEER, PEER_IP), 100, &mut || None), Err(Error::Entropy));
    assert_eq!(c.entry(0, PEER_IP), Some((ArpState::Incomplete, None)));
    receive(&mut c, reply_from(OTHER, PEER_IP), 200);
    assert_eq!(c.entry(0, PEER_IP), Some((ArpState::Reachable, Some(OTHER))));
    assert_eq!(c.receive(1, &reply_from(PEER, PEER_IP), 0, &mut half), Err(Error::UnknownLink));
}

#[test]
fn sender_learning_conflicts_and_unlearnable_probes() {
    let mut cache = cache();
    receive(&mut cache, request_from(PEER, PEER_IP, LOCAL), 0);
    assert_eq!(cache.entry(0, PEER_IP), Some((ArpState::Stale, Some(PEER))));
    submit(&mut cache, 0).unwrap();
    for msg in [
        reply_from(OTHER, OTHER_IP),
        request_from(OTHER, OTHER_IP, OTHER_IP),
        arp(Operation::Reply, (OTHER, OTHER_IP), ([0xff; 6], OTHER_IP)),
        request_from(OTHER, OTHER_IP, PEER_IP),
    ] {
        receive(&mut cache, msg, 0);
        assert_eq!(cache.entry(0, OTHER_IP), None);
    }
    receive(&mut cache, request_from(PEER, Ipv4Addr::UNSPECIFIED, LOCAL), 0);
    let ans = submit(&mut cache, 0).unwrap();
    assert_eq!((cache.entry(0, Ipv4Addr::UNSPECIFIED), ans.destination, ans.arp), (None, PEER, arp(Operation::Reply, (MAC, LOCAL), (PEER, Ipv4Addr::UNSPECIFIED))));
    for (mac, ip) in [([0xff; 6], PEER_IP), ([0x01, 0, 0x5e, 0, 0, 1], PEER_IP), (PEER, Ipv4Addr::BROADCAST), (PEER, Ipv4Addr::new(224, 0, 0, 1))] {
        receive(&mut cache, request_from(mac, ip, LOCAL), 0);
        assert!(cache.next_control(0, 0).is_none());
    }
    receive(&mut cache, request_from(PEER, LOCAL, LOCAL), 0);
    receive(&mut cache, reply_from(PEER, LOCAL), 0);
    receive(&mut cache, request_from(MAC, LOCAL, PEER_IP), 0);
    cache.add_address(0, PROXY_IP, AddressKind::Published(PUBLISHED)).unwrap();
    receive(&mut cache, request_from(PEER, PROXY_IP, LOCAL), 0);
    assert_eq!((cache.counters().conflicts, cache.entry(0, LOCAL), cache.entry(0, PROXY_IP), cache.next_control(0, 0)), (2, None, None, None));
}

//= https://www.rfc-editor.org/rfc/rfc826#name-abstract
//= type=test
//# ?Is the opcode ares_op$REQUEST?  (NOW look at the opcode!!)
//# Yes:
//# Swap hardware and protocol fields, putting the local
//# hardware and protocol addresses in the sender fields.
//# Set the ar$op field to ares_op$REPLY
//# Send the packet to the (new) target hardware address on
//# the same hardware on which the request was received.
#[test]
fn requests_for_local_and_published_addresses_are_answered_unicast() {
    let mut cache = cache();
    cache.add_link(1, OTHER, &mut half).unwrap();
    cache.add_address(0, PROXY_IP, AddressKind::Published(PUBLISHED)).unwrap();
    receive(&mut cache, request_from(PEER, PEER_IP, LOCAL), 0);
    let local = submit(&mut cache, 0).unwrap();
    assert_eq!((local.link, local.source, local.destination, local.arp), (0, MAC, PEER, arp(Operation::Reply, (MAC, LOCAL), (PEER, PEER_IP))));
    let mut frame = [0; 60];
    local.encode(&mut frame).unwrap();
    assert_eq!(ntcp_arp::parse_frame(&frame), Ok((PEER, MAC, local.arp)));
    receive(&mut cache, request_from(PEER, PEER_IP, PROXY_IP), 0);
    let proxy = submit(&mut cache, 0).unwrap();
    assert_eq!((proxy.source, proxy.destination, proxy.arp, cache.counters().replies_sent), (MAC, PEER, arp(Operation::Reply, (PUBLISHED, PROXY_IP), (PEER, PEER_IP)), 2));
    receive(&mut cache, request_from(PEER, PEER_IP, OTHER_IP), 0);
    receive(&mut cache, reply_from(PEER, PEER_IP), 0);
    cache.receive(1, &request_from(PEER, PEER_IP, LOCAL), 0, &mut half).unwrap();
    receive(&mut cache, request_from(PEER, Ipv4Addr::UNSPECIFIED, PROXY_IP), 0);
    assert!(cache.next_control(0, 0).is_none() && cache.next_control(1, 0).is_none());
    assert_eq!(cache.resolve(0, PROXY_IP, 0, 1), Err(Error::Address));
    assert_eq!(cache.add_address(0, PROXY_IP, AddressKind::Local), Err(Error::Duplicate));
    assert_eq!(cache.add_address(0, Ipv4Addr::BROADCAST, AddressKind::Local), Err(Error::Address));
    assert_eq!(cache.add_address(3, PEER_IP, AddressKind::Local), Err(Error::UnknownLink));
}

#[test]
fn permanent_reclaim_reply_queue_and_outcomes() {
    let mut c = cache_with(ArpLimits { entries: 2, ..limits() });
    c.add_permanent(0, PEER_IP, PEER, 0).unwrap();
    assert_eq!(c.resolve(0, PEER_IP, 0, 1), Ok(Resolution::Ready(PEER)));
    receive(&mut c, request_from(OTHER, PEER_IP, LOCAL), S);
    receive(&mut c, reply_from(OTHER, PEER_IP), S);
    assert_eq!((c.entry(0, PEER_IP), submit(&mut c, S).unwrap().destination, c.confirm(0, PEER_IP, S, S, &mut half)), (Some((ArpState::Permanent, Some(PEER))), OTHER, Ok(false)));
    service(&mut c, 1_000_000 * S);
    assert_eq!((c.entry(0, PEER_IP).unwrap().0, c.next_deadline()), (ArpState::Permanent, None));
    receive(&mut c, request_from(OTHER, OTHER_IP, LOCAL), 2 * S);
    submit(&mut c, 2 * S).unwrap();
    let (third, fourth) = (Ipv4Addr::new(192, 0, 2, 4), Ipv4Addr::new(192, 0, 2, 5));
    assert_eq!((c.resolve(0, third, 3 * S, 2), c.entry(0, OTHER_IP)), (Ok(Resolution::Held), None));
    assert_eq!(c.resolve(0, fourth, 3 * S, 3), Err(Error::Capacity));
    c.add_permanent(0, third, OTHER, 4 * S).unwrap();
    assert_eq!(wakes(&mut c), [Wake::Retry(2)]);
    assert_eq!((c.add_permanent(0, LOCAL, OTHER, 0), c.add_permanent(0, fourth, [0xff; 6], 0), c.add_permanent(0, fourth, OTHER, 0)), (Err(Error::Address), Err(Error::Address), Err(Error::Capacity)));

    // LRU stale reclaim skips pinned DELAY/INCOMPLETE/unwoken-STALE entries.
    let mut c = cache_with(ArpLimits { entries: 3, ..limits() });
    let [a, b, ip_c, d, e] = [10, 11, 12, 13, 14].map(|o| Ipv4Addr::new(192, 0, 2, o));
    for (i, ip) in [a, b, ip_c].into_iter().enumerate() {
        receive(&mut c, request_from([2, 0, 0, 0, 1, i as u8], ip, LOCAL), i as u64 * S);
        submit(&mut c, 0);
    }
    assert!(matches!(c.resolve(0, a, 5 * S, 1), Ok(Resolution::Ready(_))));
    assert_eq!((c.resolve(0, d, 6 * S, 2), c.entry(0, b)), (Ok(Resolution::Held), None));
    assert_eq!((c.resolve(0, e, 7 * S, 3), c.entry(0, ip_c), c.resolve(0, b, 7 * S, 4)), (Ok(Resolution::Held), None, Err(Error::Capacity)));
    receive(&mut c, request_from(OTHER, e, LOCAL), 8 * S);
    receive(&mut c, request_from(PEER, PEER_IP, LOCAL), 8 * S);
    assert_eq!(c.entry(0, PEER_IP), None);
    assert_eq!(c.next_wake(|t| *t == 3), Some(Wake::Retry(3)));
    receive(&mut c, request_from(PEER, PEER_IP, LOCAL), 9 * S);
    assert!(c.entry(0, e).is_none() && c.entry(0, PEER_IP).is_some() && c.entry(0, d).is_some());

    // Reply queue coalescing/overflow + control outcomes + backward clock.
    let mut c = cache();
    receive(&mut c, request_from(PEER, PEER_IP, LOCAL), 0);
    receive(&mut c, request_from(PEER, PEER_IP, LOCAL), 0);
    receive(&mut c, request_from(OTHER, OTHER_IP, LOCAL), 0);
    receive(&mut c, request_from([2, 0, 0, 0, 0, 4], third, LOCAL), 0);
    assert_eq!((c.counters().replies_dropped, submit(&mut c, 0).unwrap().destination, submit(&mut c, 0).unwrap().destination, c.next_control(0, 0)), (1, PEER, OTHER, None));

    let mut c = cache();
    c.resolve(0, PEER_IP, 0, 1).unwrap();
    for out in [ControlOutcome::Blocked, ControlOutcome::Failed] {
        send(&mut c, 0, out).unwrap();
        assert!(c.next_control(0, 0).is_some());
    }
    assert_eq!(c.counters().requests_sent, 0);
    send(&mut c, 0, ControlOutcome::Uncertain).unwrap();
    assert!(c.next_control(0, S - 1).is_none());
    send(&mut c, S, ControlOutcome::Submitted).unwrap();
    let (_, tok) = c.next_control(0, 2 * S).unwrap();
    receive(&mut c, reply_from(PEER, PEER_IP), 2 * S);
    c.complete(tok, ControlOutcome::Submitted, 2 * S);
    assert_eq!(c.counters().requests_sent, 2);
    receive(&mut c, request_from(OTHER, OTHER_IP, LOCAL), 3 * S);
    send(&mut c, 3 * S, ControlOutcome::Blocked).unwrap();
    send(&mut c, 3 * S, ControlOutcome::Failed).unwrap();
    assert_eq!((c.next_control(0, 3 * S), c.counters().replies_dropped), (None, 1));
    receive(&mut c, request_from(OTHER, OTHER_IP, LOCAL), 4 * S);
    send(&mut c, 4 * S, ControlOutcome::Uncertain).unwrap();
    assert_eq!(c.counters().replies_sent, 1);

    // Backward clock never fires timers early.
    let mut c = cache();
    c.resolve(0, PEER_IP, 10 * S, 1).unwrap();
    submit(&mut c, 10 * S).unwrap();
    assert!(c.next_control(0, 5 * S).is_none() && service(&mut c, 5 * S).is_empty() && c.next_control(0, 11 * S - 1).is_none());
    submit(&mut c, 11 * S).unwrap();
    submit(&mut c, 12 * S).unwrap();
    receive(&mut c, reply_from(PEER, PEER_IP), 12 * S);
    assert!(service(&mut c, 41 * S).is_empty() && c.entry(0, PEER_IP).unwrap().0 == ArpState::Reachable);
    service(&mut c, 42 * S);
    c.resolve(0, PEER_IP, 50 * S, 1).unwrap();
    service(&mut c, 45 * S);
    service(&mut c, 54 * S);
    assert_eq!(c.entry(0, PEER_IP).unwrap().0, ArpState::Delay);
}

//= https://www.rfc-editor.org/rfc/rfc1122#section-2.3.2.2
//= type=test
//# The link layer SHOULD save (rather than discard) at least
//# one (the latest) packet of each set of packets destined to
//# the same unresolved IP address, and transmit the saved
//# packet when the address has been resolved.
#[test]
fn held_owners_are_told_to_retry_once_resolved() {
    let mut cache = cache();
    for tag in [1, 2, 3] {
        assert_eq!(cache.resolve(0, PEER_IP, 0, tag), Ok(Resolution::Held));
    }
    assert_eq!(cache.resolve(0, OTHER_IP, 0, 4), Ok(Resolution::Held));
    let ended = |c: &Cache| { let mut v = Vec::new(); c.ended(|t| v.push(*t)); v };
    submit(&mut cache, 0).unwrap();
    receive(&mut cache, reply_from(PEER, PEER_IP), 0);
    assert_eq!((ended(&cache), cache.release_matching(|t| *t == 3)), (vec![1, 2, 3], 1));
    assert_eq!((wakes(&mut cache), ended(&cache)), (vec![Wake::Retry(1), Wake::Retry(2)], vec![]));
    for tag in [1, 2] {
        assert_eq!(cache.resolve(0, PEER_IP, 0, tag), Ok(Resolution::Ready(PEER)));
    }
    cache.remove_link(0);
    assert_eq!((wakes(&mut cache), cache.next_deadline(), cache.resolve(0, PEER_IP, 0, 1)), (vec![Wake::Unreachable(4)], None, Err(Error::UnknownLink)));
}

#[test]
fn sourceless_validation_mappings_and_neighbor_generation() {
    // Removing last local address (or publishing-only link) fails validation cleanly.
    let mut c = cache();
    reachable(&mut c, 0);
    assert!(c.remove_address(0, LOCAL));
    service(&mut c, 30 * S);
    assert_eq!(c.resolve(0, PEER_IP, 31 * S, 1), Ok(Resolution::Ready(PEER)));
    assert_eq!(service(&mut c, 36 * S), [Event::Unreachable { link: 0, address: PEER_IP }]);
    assert_eq!((c.entry(0, PEER_IP), c.next_deadline(), c.resolve(0, PEER_IP, 36 * S, 1)), (None, None, Err(Error::NoSource)));

    let mut proxy = cache();
    proxy.add_link(1, [2, 0, 0, 0, 0, 4], &mut half).unwrap();
    proxy.add_address(1, PROXY_IP, AddressKind::Published(PUBLISHED)).unwrap();
    proxy.receive(1, &request_from(PEER, PEER_IP, PROXY_IP), 0, &mut half).unwrap();
    let (reply, tok) = proxy.next_control(1, 0).unwrap();
    assert_eq!(reply.arp.sender_mac, PUBLISHED);
    proxy.complete(tok, ControlOutcome::Submitted, 0);
    assert_eq!(proxy.resolve(1, PEER_IP, S, 1), Ok(Resolution::Ready(PEER)));
    assert_eq!(service(&mut proxy, 6 * S), [Event::Unreachable { link: 1, address: PEER_IP }]);

    // Mapping validity, epoch bumps, and connected neighbor generation.
    let mut c = cache();
    let (epoch0, gen0) = (c.mapping_epoch(), c.neighbor_generation());
    assert_eq!((c.mapping(0, PEER_IP, 0), c.connected(0, PEER_IP)), (None, None));
    reachable(&mut c, 0);
    assert_eq!((c.mapping_epoch(), c.neighbor_generation(), c.connected(0, PEER_IP)), (epoch0, gen0, Some(PEER)));
    assert_eq!(c.mapping(0, PEER_IP, 0), Some(Mapping { mac: PEER, state: ArpState::Reachable, until: 30 * S }));
    assert_eq!(c.confirm(0, PEER_IP, S, 2 * S, &mut half), Ok(true));
    assert_eq!(c.neighbor_generation(), gen0);
    service(&mut c, 32 * S);
    let gen_stale = c.neighbor_generation();
    assert!(gen_stale != gen0 && c.connected(0, PEER_IP).is_none() && c.mapping_epoch() == epoch0);
    assert_eq!(c.mapping(0, PEER_IP, 33 * S).map(|m| (m.state, m.until)), Some((ArpState::Stale, 33 * S)));
    c.resolve(0, PEER_IP, 33 * S, 1).unwrap();
    assert_eq!(c.mapping(0, PEER_IP, 33 * S).map(|m| (m.state, m.until)), Some((ArpState::Delay, 38 * S)));
    service(&mut c, 38 * S);
    assert_eq!((c.mapping(0, PEER_IP, 38 * S).map(|m| (m.state, m.until)), c.neighbor_generation()), (Some((ArpState::Probe, 38 * S)), gen_stale));
    submit(&mut c, 38 * S).unwrap();
    assert_eq!(c.mapping(0, PEER_IP, 38 * S).map(|m| m.until), Some(39 * S));
    receive(&mut c, reply_from(PEER, PEER_IP), 38 * S);
    assert_eq!((c.connected(0, PEER_IP), c.neighbor_generation(), c.mapping_epoch()), (Some(PEER), gen_stale, epoch0));
    receive(&mut c, request_from(OTHER, PEER_IP, LOCAL), 39 * S);
    let (epoch1, gen1) = (c.mapping_epoch(), c.neighbor_generation());
    assert!(epoch1 != epoch0 && gen1 != gen_stale && c.mapping(0, PEER_IP, 39 * S).map(|m| m.mac) == Some(OTHER));
    assert_eq!(submit(&mut c, 39 * S).unwrap().arp.operation, Operation::Reply);
    c.add_permanent(0, OTHER_IP, OTHER, 39 * S).unwrap();
    let (epoch2, gen2) = (c.mapping_epoch(), c.neighbor_generation());
    assert!(epoch2 != epoch1 && gen2 != gen1 && c.mapping(0, OTHER_IP, 39 * S).map(|m| (m.state, m.until)) == Some((ArpState::Permanent, u64::MAX)));
    c.add_permanent(0, OTHER_IP, PEER, 40 * S).unwrap();
    assert_ne!(c.neighbor_generation(), gen2);
    c.resolve(0, PEER_IP, 40 * S, 1).unwrap();
    for at in [45, 46, 47] {
        service(&mut c, at * S);
        submit(&mut c, at * S);
    }
    assert_eq!((service(&mut c, 48 * S).len(), c.mapping(0, PEER_IP, 48 * S)), (1, None));
}
