// Bounded ARP resolution cache backed by the shared RFC 4861 NUD engine.
use alloc::vec::Vec;
use core::net::Ipv4Addr;
use ntcp_ethernet::BROADCAST;

use crate::nud::{NudEntry, NudTable, NudTimers, Slots, confirmation_times, reachable_time, table};
pub use crate::nud::{ControlOutcome, NudState as ArpState, Resolution, Wake};
use crate::{Arp, Error, Operation};

/// Storage of one cache, all of it allocated by `ArpCache::new`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ArpLimits {
    pub links: usize,
    pub entries: usize,
    pub held: usize,
    pub replies: usize,
    pub addresses: usize,
}

/// Timers and attempt counts (Linux net.ipv4.neigh.default.* defaults).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArpTimers {
    pub base_reachable_ms: u64,
    pub retrans_ms: u64,
    pub broadcast_requests: u8,
    pub unicast_probes: u8,
    pub delay_first_probe_ms: u64,
}
impl Default for ArpTimers {
    fn default() -> Self {
        Self { base_reachable_ms: 30_000, retrans_ms: 1_000, broadcast_requests: 3, unicast_probes: 3, delay_first_probe_ms: 5_000 }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressKind {
    Local,
    Published([u8; 6]),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mapping {
    pub mac: [u8; 6],
    pub state: ArpState,
    pub until: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event<L> {
    Unreachable { link: L, address: Ipv4Addr },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Control<L> {
    pub link: L,
    pub source: [u8; 6],
    pub destination: [u8; 6],
    pub arp: Arp,
}
impl<L> Control<L> {
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Error> {
        crate::encode_frame(out, self.source, self.destination, &self.arp)
    }
}

#[must_use = "an uncompleted ARP transmission is polled again"]
#[derive(Debug, Eq, PartialEq)]
pub struct ControlToken(Token);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Token {
    Entry { slot: usize, id: u64, sent: u8 },
    Reply { slot: usize, id: u64 },
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ArpCounters {
    pub requests_sent: u64,
    pub replies_sent: u64,
    pub replies_dropped: u64,
    pub conflicts: u64,
    pub resolution_failures: u64,
}

#[derive(Clone, Copy)]
struct Interface<L> {
    link: L,
    mac: [u8; 6],
}

#[derive(Clone, Copy)]
struct Address<L> {
    link: L,
    address: Ipv4Addr,
    kind: AddressKind,
}

#[derive(Clone, Copy)]
struct Reply<L> {
    id: u64,
    link: L,
    destination: [u8; 6],
    arp: Arp,
    queued: u64,
}

pub struct ArpCache<L, T> {
    units_per_second: u64,
    timers: ArpTimers,
    counters: ArpCounters,
    nud: NudTable<L, Ipv4Addr, T>,
    interfaces: Vec<Option<Interface<L>>>,
    addresses: Vec<Option<Address<L>>>,
    replies: Vec<Option<Reply<L>>>,
    queued: Slots,
}

fn unresolvable(address: Ipv4Addr) -> bool {
    address.is_unspecified() || address.is_broadcast() || address.is_multicast()
}
fn group_mac(mac: [u8; 6]) -> bool { mac[0] & 1 != 0 }

impl<L: Copy + Eq, T: Copy + PartialEq> ArpCache<L, T> {
    pub fn new(limits: ArpLimits, timers: ArpTimers, units_per_second: u64) -> Result<Self, Error> {
        if timers.broadcast_requests == 0 || units_per_second == 0 {
            return Err(Error::Config);
        }
        let u = |ms: u64| ms.saturating_mul(units_per_second) / 1000;
        let nud_timers = NudTimers {
            base_reachable: u(timers.base_reachable_ms),
            retrans: u(timers.retrans_ms),
            delay_first_probe: u(timers.delay_first_probe_ms),
            mcast_solicit: timers.broadcast_requests,
            ucast_solicit: timers.unicast_probes,
        };
        Ok(Self {
            units_per_second,
            timers,
            counters: ArpCounters::default(),
            nud: NudTable::new(limits.entries, limits.held, nud_timers)?,
            interfaces: table(limits.links, None)?,
            addresses: table(limits.addresses, None)?,
            replies: table(limits.replies, None)?,
            queued: Slots::new(limits.replies)?,
        })
    }

    pub fn units_per_second(&self) -> u64 { self.units_per_second }
    pub fn timers(&self) -> ArpTimers { self.timers }
    pub fn counters(&self) -> ArpCounters { self.counters }
    pub fn mapping_epoch(&self) -> u64 { self.nud.epoch() }
    pub fn neighbor_generation(&self) -> u64 { self.nud.generation() }

    fn set_reply(&mut self, slot: usize, reply: Option<Reply<L>>) {
        self.queued.set(slot, reply.is_some());
        self.replies[slot] = reply;
    }
    fn interface(&self, link: L) -> Option<&Interface<L>> {
        self.interfaces.iter().flatten().find(|i| i.link == link)
    }

    pub fn has_link(&self, link: L) -> bool { self.interface(link).is_some() }

    pub fn add_link(
        &mut self,
        link: L,
        mac: [u8; 6],
        random: &mut dyn FnMut() -> Option<u32>,
    ) -> Result<(), Error> {
        if self.interface(link).is_some() {
            return Err(Error::Duplicate);
        }
        let slot = self.interfaces.iter().position(Option::is_none).ok_or(Error::Capacity)?;
        let _ = reachable_time(self.nud.timers.base_reachable, random)?;
        self.interfaces[slot] = Some(Interface { link, mac });
        Ok(())
    }

    pub fn remove_link(&mut self, link: L) {
        self.nud.remapped();
        for iface in &mut self.interfaces {
            if iface.is_some_and(|i| i.link == link) { *iface = None; }
        }
        self.nud.remove_link(link);
        for addr in &mut self.addresses {
            if addr.is_some_and(|a| a.link == link) { *addr = None; }
        }
        for slot in 0..self.replies.len() {
            if self.replies[slot].is_some_and(|r| r.link == link) {
                self.set_reply(slot, None);
            }
        }
    }

    pub fn add_address(&mut self, link: L, address: Ipv4Addr, kind: AddressKind) -> Result<(), Error> {
        self.interface(link).ok_or(Error::UnknownLink)?;
        if unresolvable(address) { return Err(Error::Address); }
        if self.address(link, address).is_some() { return Err(Error::Duplicate); }
        let slot = self.addresses.iter().position(Option::is_none).ok_or(Error::Capacity)?;
        self.addresses[slot] = Some(Address { link, address, kind });
        self.nud.remapped();
        Ok(())
    }

    pub fn remove_address(&mut self, link: L, address: Ipv4Addr) -> bool {
        let Some(slot) = self.address(link, address) else { return false };
        self.addresses[slot] = None;
        if self.source(link).is_none() {
            let mut next = 0;
            while let Some(s) = self.nud.next_occupied(next) {
                next = s + 1;
                if self.nud.get(s).is_some_and(|e| e.link == link && matches!(e.state, ArpState::Incomplete | ArpState::Probe)) {
                    self.nud.fail(s);
                    self.counters.resolution_failures += 1;
                }
            }
        }
        true
    }

    fn address(&self, link: L, address: Ipv4Addr) -> Option<usize> {
        self.addresses.iter().position(|a| a.is_some_and(|a| a.link == link && a.address == address))
    }
    fn answered(&self, link: L, address: Ipv4Addr) -> Option<AddressKind> {
        self.address(link, address).map(|s| self.addresses[s].unwrap().kind)
    }
    fn own_mac(&self, mac: [u8; 6]) -> bool {
        self.interfaces.iter().flatten().any(|i| i.mac == mac)
    }
    fn source(&self, link: L) -> Option<Ipv4Addr> {
        self.addresses.iter().flatten().find(|a| a.link == link && a.kind == AddressKind::Local).map(|a| a.address)
    }

    pub fn connected(&self, link: L, address: Ipv4Addr) -> Option<[u8; 6]> {
        self.interface(link)?;
        if unresolvable(address) || self.answered(link, address).is_some() { return None; }
        self.nud.connected(link, address)
    }

    pub fn connected_confirm_after(&self, link: L, address: Ipv4Addr) -> Option<([u8; 6], u64)> {
        self.interface(link)?;
        if unresolvable(address) || self.answered(link, address).is_some() { return None; }
        self.nud.connected_confirm_after(link, address)
    }

    pub fn add_permanent(&mut self, link: L, address: Ipv4Addr, mac: [u8; 6], now: u64) -> Result<(), Error> {
        self.interface(link).ok_or(Error::UnknownLink)?;
        if unresolvable(address) || self.answered(link, address).is_some() || group_mac(mac) {
            return Err(Error::Address);
        }
        let (slot, id) = match self.nud.find(link, address) {
            Some(s) => (s, self.nud.get(s).unwrap().id),
            None => (self.nud.vacancy(false).ok_or(Error::Capacity)?, self.nud.id()),
        };
        self.nud.remapped();
        self.nud.set_entry(slot, Some(NudEntry {
            id, link, address, state: ArpState::Permanent, mac: Some(mac),
            mapped_at: now, used_at: now, deadline: now, confirm_after: u64::MAX, sent: 0, router: false,
        }));
        Ok(())
    }

    /// Remove the entry for `address`, permanent or dynamic; its held output fails.
    pub fn remove_entry(&mut self, link: L, address: Ipv4Addr) -> bool {
        match self.nud.find(link, address) {
            Some(slot) => {
                self.nud.fail(slot);
                true
            }
            None => false,
        }
    }

    pub fn entry(&self, link: L, address: Ipv4Addr) -> Option<(ArpState, Option<[u8; 6]>)> {
        let e = self.nud.get(self.nud.find(link, address)?)?;
        Some((e.state, e.mac))
    }

    pub fn mapping(&self, link: L, address: Ipv4Addr, now: u64) -> Option<Mapping> {
        let e = self.nud.get(self.nud.find(link, address)?)?;
        let until = match e.state {
            ArpState::Incomplete => return None,
            ArpState::Stale => now,
            ArpState::Permanent => u64::MAX,
            ArpState::Reachable | ArpState::Delay | ArpState::Probe => e.deadline,
        };
        Some(Mapping { mac: e.mac?, state: e.state, until })
    }

    pub fn confirm(
        &mut self,
        link: L,
        address: Ipv4Addr,
        carried_at: u64,
        now: u64,
        random: &mut dyn FnMut() -> Option<u32>,
    ) -> Result<bool, Error> {
        Ok(self.nud.confirm(link, address, carried_at, now, random)?.0)
    }

    pub fn resolve(&mut self, link: L, address: Ipv4Addr, now: u64, tag: T) -> Result<Resolution, Error> {
        self.interface(link).ok_or(Error::UnknownLink)?;
        if unresolvable(address) || self.answered(link, address).is_some() {
            return Err(Error::Address);
        }
        let has_src = self.source(link).is_some();
        self.nud.resolve(link, address, now, tag, false, || has_src.then_some(()).ok_or(Error::NoSource))
    }

    //= https://www.rfc-editor.org/rfc/rfc1122#section-2.3.2.2
    //# The link layer SHOULD save (rather than discard) at least
    //# one (the latest) packet of each set of packets destined to
    //# the same unresolved IP address, and transmit the saved
    //# packet when the address has been resolved.
    pub fn next_wake(&mut self, filter: impl Fn(&T) -> bool) -> Option<Wake<T>> {
        self.nud.next_wake(filter)
    }

    pub fn ended(&self, visit: impl FnMut(&T)) { self.nud.ended(visit); }
    pub fn has_held(&self) -> bool { self.nud.has_held() }
    pub fn has_held_where(&self, filter: impl Fn(&T) -> bool) -> bool { self.nud.has_held_where(filter) }
    pub fn release(&mut self, tag: T) -> bool { self.nud.release_matching(|h| *h == tag) != 0 }
    pub fn release_matching(&mut self, filter: impl Fn(&T) -> bool) -> usize { self.nud.release_matching(filter) }
    pub fn cancel_held_where(&mut self, filter: impl Fn(&T) -> bool) -> usize { self.nud.cancel_held_where(filter) }

    //= https://www.rfc-editor.org/rfc/rfc5227#section-2.1.1
    //# An ARP Request constructed this way, with an all-zero 'sender IP address',
    //# is referred to as an 'ARP Probe'.
    //= https://www.rfc-editor.org/rfc/rfc5227#section-2.4
    //# At any time, if a host receives an ARP packet (Request *or* Reply) where
    //# the 'sender IP address' is (one of) the host's own IP address(es)
    //# configured on that interface, but the 'sender hardware address' does not
    //# match any of the host's own interface addresses, then this is a
    //# conflicting ARP packet, indicating some other host also thinks it is
    //# validly using this address.
    pub fn receive(
        &mut self,
        link: L,
        arp: &Arp,
        now: u64,
        random: &mut dyn FnMut() -> Option<u32>,
    ) -> Result<(), Error> {
        let interface = *self.interface(link).ok_or(Error::UnknownLink)?;
        if arp.sender_mac == interface.mac || group_mac(arp.sender_mac) { return Ok(()); }
        let target = self.answered(link, arp.target_ip);
        let sender = arp.sender_ip;
        if sender.is_unspecified() {
            if arp.operation == Operation::Request && target == Some(AddressKind::Local) {
                self.answer(link, interface.mac, arp, now);
            }
            return Ok(());
        }
        if unresolvable(sender) { return Ok(()); }
        match self.answered(link, sender) {
            Some(AddressKind::Local) => {
                if !self.own_mac(arp.sender_mac) {
                    self.counters.conflicts += 1;
                }
                return Ok(());
            }
            Some(AddressKind::Published(_)) => return Ok(()),
            None => {}
        }
        let found = self.nud.find(link, sender);
        let solicited = arp.operation == Operation::Reply
            && target == Some(AddressKind::Local)
            && arp.target_mac == interface.mac
            && found.is_some_and(|s| matches!(self.nud.get(s).unwrap().state, ArpState::Incomplete | ArpState::Probe));
        let reachable = if solicited {
            Some(confirmation_times(
                self.nud.timers.base_reachable, self.nud.timers.delay_first_probe, now, random,
            )?)
        } else {
            None
        };
        //= https://www.rfc-editor.org/rfc/rfc826#name-abstract
        //# Merge_flag := false
        //# If the pair <protocol type, sender protocol address> is
        //# already in my translation table, update the sender
        //# hardware address field of the entry with the new
        //# information in the packet and set Merge_flag to true.
        //
        //= https://www.rfc-editor.org/rfc/rfc826#name-abstract
        //# Notice that the <protocol type, sender protocol address, sender
        //# hardware address> triplet is merged into the table before the
        //# opcode is looked at.
        if let Some(slot) = found {
            let mut e = self.nud.get(slot).unwrap();
            if e.state != ArpState::Permanent {
                let changed = e.mac != Some(arp.sender_mac);
                if changed {
                    if e.mac.is_some() { self.nud.bump_epoch(); }
                    e.mac = Some(arp.sender_mac);
                    e.mapped_at = now;
                }
                if let Some((deadline, confirm_after)) = reachable {
                    e.state = ArpState::Reachable;
                    e.deadline = deadline;
                    e.confirm_after = confirm_after;
                    e.sent = 0;
                } else if changed {
                    e.state = ArpState::Stale;
                    e.deadline = now;
                    e.confirm_after = 0;
                    e.sent = 0;
                }
                self.nud.update(slot, e);
            }
        }
        let Some(kind) = target else { return Ok(()) };
        if arp.operation != Operation::Request { return Ok(()); }
        if found.is_none()
            && let Some(slot) = self.nud.vacancy(false)
        {
            let id = self.nud.id();
            self.nud.occupy(slot, NudEntry {
                id, link, address: sender, state: ArpState::Stale, mac: Some(arp.sender_mac),
                mapped_at: now, used_at: now, deadline: now, confirm_after: 0, sent: 0, router: false,
            });
        }
        let claim = match kind { AddressKind::Local => interface.mac, AddressKind::Published(mac) => mac };
        self.answer(link, claim, arp, now);
        Ok(())
    }

    //= https://www.rfc-editor.org/rfc/rfc826#name-abstract
    //# ?Is the opcode ares_op$REQUEST?  (NOW look at the opcode!!)
    //# Yes:
    //# Swap hardware and protocol fields, putting the local
    //# hardware and protocol addresses in the sender fields.
    //# Set the ar$op field to ares_op$REPLY
    //# Send the packet to the (new) target hardware address on
    //# the same hardware on which the request was received.
    fn answer(&mut self, link: L, mac: [u8; 6], request: &Arp, now: u64) {
        let arp = Arp {
            operation: Operation::Reply,
            sender_mac: mac,
            sender_ip: request.target_ip,
            target_mac: request.sender_mac,
            target_ip: request.sender_ip,
        };
        let destination = request.sender_mac;
        if self.replies.iter().flatten().any(|r| r.link == link && r.destination == destination && r.arp == arp) {
            return;
        }
        let id = self.nud.id();
        match self.replies.iter().position(Option::is_none) {
            Some(free) => self.set_reply(free, Some(Reply { id, link, destination, arp, queued: now })),
            None => self.counters.replies_dropped += 1,
        }
    }

    pub fn next_control(&self, link: L, now: u64) -> Option<(Control<L>, ControlToken)> {
        let interface = self.interface(link)?;
        for slot in self.queued.iter() {
            if let Some(r) = self.replies[slot].filter(|r| r.link == link) {
                let control = Control { link, source: interface.mac, destination: r.destination, arp: r.arp };
                return Some((control, ControlToken(Token::Reply { slot, id: r.id })));
            }
        }
        let source = self.source(link)?;
        let (slot, e) = self.nud.next_solicit(link, now)?;
        let destination = match (e.state, e.mac) {
            //= https://www.rfc-editor.org/rfc/rfc826#name-abstract
            //# It then causes
            //# this packet to be broadcast to all stations on the Ethernet cable
            //# originally determined by the routing mechanism.
            (ArpState::Incomplete, _) => BROADCAST,
            (ArpState::Probe, Some(mac)) => mac,
            _ => unreachable!(),
        };
        //= https://www.rfc-editor.org/rfc/rfc826#name-abstract
        //# The Address
        //# Resolution module then sets the ar$hrd field to
        //# ares_hrd$Ethernet, ar$pro to the protocol type that is being
        //# resolved, ar$hln to 6 (the number of bytes in a 48.bit Ethernet
        //# address), ar$pln to the length of an address in that protocol,
        //# ar$op to ares_op$REQUEST, ar$sha with the 48.bit ethernet address
        //# of itself, ar$spa with the protocol address of itself, and ar$tpa
        //# with the protocol address of the machine that is trying to be
        //# accessed.
        //
        //= https://www.rfc-editor.org/rfc/rfc826#name-abstract
        //# It does not set ar$tha to anything in particular,
        //# because it is this value that it is trying to determine.
        let arp = Arp {
            operation: Operation::Request,
            sender_mac: interface.mac,
            sender_ip: source,
            target_mac: [0; 6],
            target_ip: e.address,
        };
        let control = Control { link, source: interface.mac, destination, arp };
        Some((control, ControlToken(Token::Entry { slot, id: e.id, sent: e.sent })))
    }

    //= https://www.rfc-editor.org/rfc/rfc1122#section-2.3.2.1
    //# A mechanism to prevent ARP flooding (repeatedly sending an
    //# ARP Request for the same IP address, at a high rate) MUST be
    //# included.  The recommended maximum rate is 1 per second per
    //# destination.
    pub fn complete(&mut self, token: ControlToken, outcome: ControlOutcome, now: u64) {
        match token.0 {
            Token::Reply { slot, id } => {
                if outcome == ControlOutcome::Blocked || !self.replies[slot].is_some_and(|r| r.id == id) {
                    return;
                }
                self.set_reply(slot, None);
                if outcome == ControlOutcome::Failed { self.counters.replies_dropped += 1; } else { self.counters.replies_sent += 1; }
            }
            Token::Entry { slot, id, sent } => {
                if self.nud.complete_entry(slot, id, sent, outcome, now) {
                    self.counters.requests_sent += 1;
                }
            }
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc1122#section-2.3.2.1
    //# An implementation of the Address Resolution Protocol (ARP)
    //# [LINK:2] MUST provide a mechanism to flush out-of-date cache
    //# entries.  If this mechanism involves a timeout, it SHOULD be
    //# possible to configure the timeout value.
    pub fn service(&mut self, now: u64, events: &mut impl FnMut(Event<L>)) {
        let addresses = &self.addresses;
        let has_source = |link| addresses.iter().flatten().any(|a| a.link == link && a.kind == AddressKind::Local);
        let counters = &mut self.counters;
        //= https://www.rfc-editor.org/rfc/rfc826#name-abstract
        //# After a suitable time, the daemon considers removing an entry.
        //# It first sends (with a small number of retransmissions if needed)
        //# an address resolution packet with opcode REQUEST directly to the
        //# Ethernet address in the table.  If a REPLY is not seen in a short
        //# amount of time, the entry is deleted.  The request is sent
        //# directly so as not to bother every station on the Ethernet.
        self.nud.service(now, has_source, |link, address| {
            counters.resolution_failures += 1;
            events(Event::Unreachable { link, address });
        });
    }

    pub fn next_deadline(&self) -> Option<u64> {
        let replies = self.queued.iter().filter_map(|s| Some(self.replies[s]?.queued));
        self.nud.next_deadline().into_iter().chain(replies).min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCAL_MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const PEER_MAC: [u8; 6] = [2, 0, 0, 0, 0, 2];
    const LOCAL_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const PEER_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
    const S: u64 = 1000;

    fn resolve_peer(timers: ArpTimers, draw: u32) -> ArpCache<u8, u32> {
        let mut c = ArpCache::new(ArpLimits { links: 1, entries: 4, held: 4, replies: 2, addresses: 2 }, timers, S).unwrap();
        c.add_link(0, LOCAL_MAC, &mut || Some(1 << 31)).unwrap();
        c.add_address(0, LOCAL_IP, AddressKind::Local).unwrap();
        assert_eq!(c.resolve(0, PEER_IP, 0, 1), Ok(Resolution::Held));
        let (_, tok) = c.next_control(0, 0).unwrap();
        c.complete(tok, ControlOutcome::Submitted, 0);
        let rep = Arp { operation: Operation::Reply, sender_mac: PEER_MAC, sender_ip: PEER_IP, target_mac: LOCAL_MAC, target_ip: LOCAL_IP };
        c.receive(0, &rep, 0, &mut || Some(draw)).unwrap();
        assert_eq!(c.next_wake(|_| true), Some(Wake::Retry(1)));
        c
    }

    #[test]
    fn confirm_throttle_window_bounds_and_permanent() {
        for (timers, draw, init_dl, after, next_dl) in [
            (ArpTimers::default(), 1 << 31, 30 * S, 15 * S, 45 * S),
            (ArpTimers::default(), 0, 15 * S, 7_500, 37_500),
            (ArpTimers { base_reachable_ms: 6_000, delay_first_probe_ms: 5_000, ..ArpTimers::default() }, 1 << 31, 6 * S, S, 7 * S),
        ] {
            let mut c = resolve_peer(timers, draw);
            assert_eq!((c.next_deadline(), c.connected_confirm_after(0, PEER_IP)), (Some(init_dl), Some((PEER_MAC, after))));
            let mut draws = 0usize;
            assert_eq!(c.confirm(0, PEER_IP, 0, after - 1, &mut || { draws += 1; Some(1 << 31) }), Ok(true));
            assert_eq!((draws, c.confirm(0, PEER_IP, 0, after - 1, &mut || None)), (0, Ok(true)));
            assert_eq!(c.confirm(0, PEER_IP, 0, after, &mut || { draws += 1; Some(1 << 31) }), Ok(true));
            assert_eq!((draws, c.next_deadline()), (1, Some(next_dl)));
        }
        let mut c = resolve_peer(ArpTimers::default(), 1 << 31);
        c.add_permanent(0, PEER_IP, PEER_MAC, 40 * S).unwrap();
        assert_eq!((c.connected_confirm_after(0, PEER_IP), c.confirm(0, PEER_IP, 40 * S, 100 * S, &mut || None)), (Some((PEER_MAC, u64::MAX)), Ok(false)));
    }
}
