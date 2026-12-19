// Bounded IPv6 Neighbor Discovery (RFC 4861 NUD via shared NudTable + RFC 4862 DAD).
use alloc::vec::Vec;
use core::{
    cell::Cell,
    net::Ipv6Addr,
    ops::{Deref, DerefMut},
};
use ntcp::Instant;
use ntcp_arp::nud::{NudEntry, NudTable, NudTimers, confirmation_times, reachable_time};
pub use ntcp_arp::nud::{ControlOutcome, NudState as NeighborState, Resolution};
use ntcp_icmp::{NeighborAdvertisement, NeighborSolicitation};
use ntcp_path::LinkId;

use crate::{Entropy, Error, arp::draw, table};

const REACHABLE_TIME_MS: u64 = 30_000;
const RETRANS_TIMER_MS: u64 = 1_000;
const DELAY_FIRST_PROBE_TIME_MS: u64 = 5_000;
const MAX_RTR_SOLICITATION_DELAY_MS: u64 = 1_000;

/// Neighbor Discovery / ARP storage limits allocated at Host creation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NeighborLimits {
    pub entries: usize,
    pub pending_packets: usize,
    pub addresses: usize,
    pub answers: usize,
}

/// Configuration of one ND-capable Ethernet port.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NdPort {
    pub mac: [u8; 6],
    pub dad_transmits: u8,
    pub loops_back_multicast: bool,
}
impl NdPort {
    pub const fn new(mac: [u8; 6]) -> Self {
        Self { mac, dad_transmits: 1, loops_back_multicast: false }
    }
}

/// Duplicate Address Detection state of a configured address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressState {
    Tentative,
    Assigned,
    Duplicate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NaBranch {
    NoEntry,
    IncompleteNoAddress,
    IncompleteSolicited,
    IncompleteUnsolicited,
    KeptReachableToStale,
    KeptIgnored,
    UpdatedSolicited,
    UpdatedChanged,
    UpdatedUnchanged,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Destination {
    Multicast,
    Unicast([u8; 6]),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Control {
    Solicit { link: LinkId, target: Ipv6Addr, destination: Destination, dad: bool },
    Advertise { link: LinkId, target: Ipv6Addr, to: Option<(Ipv6Addr, [u8; 6])> },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ControlToken {
    Entry { slot: usize, id: u64, sent: u8 },
    Dad { slot: usize, id: u64, sent: u8 },
    Answer { slot: usize, id: u64 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NdEvent {
    Assigned { link: LinkId, address: Ipv6Addr },
    Duplicate { link: LinkId, address: Ipv6Addr },
    Unreachable { link: LinkId, address: Ipv6Addr },
    RouterLost { link: LinkId, address: Ipv6Addr },
}

#[derive(Clone, Copy)]
struct Interface {
    link: LinkId,
    port: NdPort,
}

#[derive(Clone, Copy)]
enum Dad {
    Waiting,
    Probing { sent: u8, deadline: Instant },
    Done(AddressState),
}

#[derive(Clone, Copy)]
struct Address {
    id: u64,
    link: LinkId,
    address: Ipv6Addr,
    dad: Dad,
    looped: u8,
}

#[derive(Clone, Copy)]
struct Answer {
    id: u64,
    link: LinkId,
    target: Ipv6Addr,
    to: Option<(Ipv6Addr, [u8; 6])>,
    queued: Instant,
}

pub(crate) struct NdTables<T> {
    tables: Neighbors<T>,
    next: Cell<Option<Option<Instant>>>,
}
impl<T> NdTables<T> {
    pub(crate) fn new(tables: Neighbors<T>) -> Self {
        Self { tables, next: Cell::new(None) }
    }
}
impl<T: Copy + PartialEq> NdTables<T> {
    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.next.get().unwrap_or_else(|| {
            let next = self.tables.next_deadline();
            self.next.set(Some(next));
            next
        })
    }
    pub(crate) fn confirm_throttled(
        &mut self,
        link: LinkId,
        address: Ipv6Addr,
        carried_at: Instant,
        now: Instant,
        entropy: Option<&mut Entropy>,
    ) -> Result<Option<Instant>, Error> {
        let Some(after) = self.tables.confirm_with_next(link, address, carried_at, now, entropy)? else {
            return Ok(None);
        };
        self.next.set(None);
        Ok(Some(after))
    }
    pub(crate) fn cancel_held_where(&mut self, filter: impl Fn(&T) -> bool) -> usize {
        let removed = self.tables.cancel_held_where(filter);
        if removed != 0 {
            self.next.set(None);
        }
        removed
    }
}
impl<T> Deref for NdTables<T> {
    type Target = Neighbors<T>;
    fn deref(&self) -> &Neighbors<T> { &self.tables }
}
impl<T> DerefMut for NdTables<T> {
    fn deref_mut(&mut self) -> &mut Neighbors<T> {
        self.next.set(None);
        &mut self.tables
    }
}

pub(crate) struct Neighbors<T> {
    units_per_second: u64,
    nud: NudTable<LinkId, Ipv6Addr, T>,
    interfaces: Vec<Option<Interface>>,
    addresses: Vec<Option<Address>>,
    answers: Vec<Option<Answer>>,
}

impl<T: Copy + PartialEq> Neighbors<T> {
    pub(crate) fn new(limits: NeighborLimits, links: usize, units_per_second: u64) -> Result<Self, Error> {
        let ports = if limits.entries == 0 { 0 } else { links };
        let u = |ms: u64| ms.saturating_mul(units_per_second) / 1000;
        let timers = NudTimers {
            base_reachable: u(REACHABLE_TIME_MS),
            retrans: u(RETRANS_TIMER_MS),
            delay_first_probe: u(DELAY_FIRST_PROBE_TIME_MS),
            mcast_solicit: 3,
            ucast_solicit: 3,
        };
        Ok(Self {
            units_per_second,
            nud: NudTable::new(limits.entries, limits.pending_packets, timers)?,
            interfaces: table(ports, None)?,
            addresses: table(limits.addresses, None)?,
            answers: table(limits.answers, None)?,
        })
    }

    pub(crate) fn generation(&self) -> u64 { self.nud.generation() }
    pub(crate) fn connected(&self, link: LinkId, address: Ipv6Addr) -> Option<[u8; 6]> {
        self.port(link)?;
        self.nud.connected(link, address)
    }
    pub(crate) fn confirm_after(&self, link: LinkId, address: Ipv6Addr) -> Option<Instant> {
        self.port(link)?;
        self.nud.connected_confirm_after(link, address).map(|(_, after)| after)
    }
    fn units(&self, ms: u64) -> u64 { ms.saturating_mul(self.units_per_second) / 1000 }
    fn interface(&self, link: LinkId) -> Option<&Interface> {
        self.interfaces.iter().flatten().find(|i| i.link == link)
    }
    pub(crate) fn ports_free(&self) -> usize { self.interfaces.iter().filter(|i| i.is_none()).count() }
    pub(crate) fn port(&self, link: LinkId) -> Option<NdPort> { self.interface(link).map(|i| i.port) }

    pub(crate) fn add_port(&mut self, link: LinkId, port: NdPort, entropy: Option<&mut Entropy>) -> Result<(), Error> {
        let slot = self.interfaces.iter().position(Option::is_none).ok_or(Error::Capacity)?;
        let _ = reachable_time(self.nud.timers.base_reachable, &mut draw(entropy))?;
        self.interfaces[slot] = Some(Interface { link, port });
        Ok(())
    }

    pub(crate) fn remove_port(&mut self, link: LinkId) {
        for iface in &mut self.interfaces {
            if iface.is_some_and(|i| i.link == link) { *iface = None; }
        }
        self.nud.remove_link(link);
        for a in &mut self.addresses {
            if a.is_some_and(|a| a.link == link) { *a = None; }
        }
        for a in &mut self.answers {
            if a.is_some_and(|a| a.link == link) { *a = None; }
        }
    }

    pub(crate) fn state(&self, link: LinkId, address: Ipv6Addr) -> Option<(NeighborState, Option<[u8; 6]>, bool)> {
        let e = self.nud.get(self.nud.find(link, address)?)?;
        Some((e.state, e.mac, e.router))
    }

    //= https://www.rfc-editor.org/rfc/rfc4862#section-5.4
    //# Duplicate Address Detection MUST be performed on all unicast addresses
    //# prior to assigning them to an interface, regardless of whether they are
    //# obtained through stateless autoconfiguration, DHCPv6, or manual
    //# configuration, with the following exceptions:
    //#
    //# - An interface whose DupAddrDetectTransmits variable is set to zero does
    //#   not perform Duplicate Address Detection.
    pub(crate) fn add_address(&mut self, link: LinkId, address: Ipv6Addr) -> Result<AddressState, Error> {
        let port = self.port(link).ok_or(Error::InvalidContext)?;
        if self.address(link, address).is_some() {
            return Err(Error::Path(ntcp_path::Error::Duplicate));
        }
        let slot = self.addresses.iter().position(Option::is_none).ok_or(Error::Capacity)?;
        let dad = if port.dad_transmits == 0 { Dad::Done(AddressState::Assigned) } else { Dad::Waiting };
        let id = self.nud.id();
        self.addresses[slot] = Some(Address { id, link, address, dad, looped: 0 });
        Ok(self.address_state(link, address).unwrap())
    }
    pub(crate) fn remove_address(&mut self, link: LinkId, address: Ipv6Addr) {
        let Some(slot) = self.address(link, address) else { return };
        self.addresses[slot] = None;
        if self.assigned_source(link).is_none() {
            let mut next = 0;
            while let Some(s) = self.nud.next_occupied(next) {
                next = s + 1;
                if self.nud.get(s).is_some_and(|e| e.link == link && matches!(e.state, NeighborState::Incomplete | NeighborState::Probe)) {
                    self.nud.fail(s);
                }
            }
        }
    }
    fn address(&self, link: LinkId, address: Ipv6Addr) -> Option<usize> {
        self.addresses.iter().position(|a| a.is_some_and(|a| a.link == link && a.address == address))
    }
    pub(crate) fn addresses_on(&self, link: LinkId) -> impl Iterator<Item = Ipv6Addr> + '_ {
        self.addresses.iter().flatten().filter(move |a| a.link == link).map(|a| a.address)
    }
    pub(crate) fn address_state(&self, link: LinkId, address: Ipv6Addr) -> Option<AddressState> {
        Some(match self.addresses[self.address(link, address)?]?.dad {
            Dad::Done(state) => state,
            _ => AddressState::Tentative,
        })
    }
    pub(crate) fn assigned_source(&self, link: LinkId) -> Option<Ipv6Addr> {
        let assigned = |a: &&Address| a.link == link && matches!(a.dad, Dad::Done(AddressState::Assigned));
        let addrs = || self.addresses.iter().flatten().filter(assigned);
        addrs().find(|a| a.address.is_unicast_link_local()).or_else(|| addrs().next()).map(|a| a.address)
    }

    pub(crate) fn membership_ready(
        &mut self,
        link: LinkId,
        address: Ipv6Addr,
        now: Instant,
        entropy: Option<&mut Entropy>,
    ) -> Result<(), Error> {
        let slot = self.address(link, address).ok_or(Error::InvalidContext)?;
        let mut a = self.addresses[slot].unwrap();
        if let Dad::Waiting = a.dad {
            let r = u128::from(draw(entropy)().ok_or(Error::Entropy)?);
            let delay = ((u128::from(self.units(MAX_RTR_SOLICITATION_DELAY_MS)) * r) >> 32) as u64;
            a.dad = Dad::Probing { sent: 0, deadline: now.saturating_add(delay) };
            self.addresses[slot] = Some(a);
        }
        Ok(())
    }

    fn dad_failed(&mut self, slot: usize, events: &mut impl FnMut(NdEvent)) {
        let mut a = self.addresses[slot].unwrap();
        if matches!(a.dad, Dad::Done(_)) { return; }
        a.dad = Dad::Done(AddressState::Duplicate);
        self.addresses[slot] = Some(a);
        events(NdEvent::Duplicate { link: a.link, address: a.address });
    }

    //= https://www.rfc-editor.org/rfc/rfc4862#section-5.4.3
    //# In all cases, a node MUST NOT respond to a Neighbor Solicitation for a
    //# tentative address. If the source address of the Neighbor Solicitation is
    //# the unspecified address, the solicitation is from a node performing
    //# Duplicate Address Detection. If the solicitation is from another node,
    //# the tentative address is a duplicate and should not be used (by either
    //# node).
    pub(crate) fn solicitation(
        &mut self,
        link: LinkId,
        source: Ipv6Addr,
        ns: NeighborSolicitation,
        now: Instant,
        events: &mut impl FnMut(NdEvent),
    ) -> Result<(), Error> {
        self.port(link).ok_or(Error::InvalidContext)?;
        let Some(slot) = self.address(link, ns.target) else { return Ok(()) };
        let a = self.addresses[slot].unwrap();
        if !matches!(a.dad, Dad::Done(_)) {
            if source.is_unspecified() {
                if a.looped > 0 {
                    self.addresses[slot] = Some(Address { looped: a.looped - 1, ..a });
                } else {
                    self.dad_failed(slot, events);
                }
            }
            return Ok(());
        }
        if !matches!(a.dad, Dad::Done(AddressState::Assigned)) { return Ok(()); }
        if !source.is_unspecified() && let Some(mac) = ns.source_link_layer {
            self.learn(link, source, mac, now);
        }
        let to = if source.is_unspecified() {
            None
        } else {
            let cached = self.state(link, source).and_then(|(_, mac, _)| mac);
            match ns.source_link_layer.or(cached) {
                Some(mac) => Some((source, mac)),
                None => return Ok(()),
            }
        };
        let id = self.nud.id();
        if let Some(free) = self.answers.iter_mut().find(|a| a.is_none()) {
            *free = Some(Answer { id, link, target: ns.target, to, queued: now });
        }
        Ok(())
    }

    fn learn(&mut self, link: LinkId, address: Ipv6Addr, mac: [u8; 6], now: Instant) {
        match self.nud.find(link, address) {
            Some(slot) => {
                let mut e = self.nud.get(slot).unwrap();
                if e.mac != Some(mac) {
                    (e.mac, e.mapped_at, e.state, e.deadline, e.confirm_after, e.sent) =
                        (Some(mac), now, NeighborState::Stale, now, 0, 0);
                    self.nud.update(slot, e);
                }
            }
            None => {
                if let Some(slot) = self.nud.vacancy(true) {
                    let id = self.nud.id();
                    self.nud.occupy(slot, NudEntry {
                        id, link, address, state: NeighborState::Stale, mac: Some(mac),
                        mapped_at: now, used_at: now, deadline: now, confirm_after: 0, sent: 0, router: false,
                    });
                }
            }
        }
    }

    pub(crate) fn redirect(&mut self, link: LinkId, target: Ipv6Addr, mac: Option<[u8; 6]>, router: bool, now: Instant) {
        if let Some(mac) = mac { self.learn(link, target, mac, now); }
        if router { self.mark_router(link, target); }
    }

    pub(crate) fn mark_router(&mut self, link: LinkId, address: Ipv6Addr) {
        if let Some(slot) = self.nud.find(link, address) {
            let mut e = self.nud.get(slot).unwrap();
            e.router = true;
            self.nud.update(slot, e);
        }
    }

    pub(crate) fn advertisement(
        &mut self,
        link: LinkId,
        na: NeighborAdvertisement,
        now: Instant,
        entropy: Option<&mut Entropy>,
        events: &mut impl FnMut(NdEvent),
    ) -> Result<NaBranch, Error> {
        self.port(link).ok_or(Error::InvalidContext)?;
        if let Some(slot) = self.address(link, na.target) {
            self.dad_failed(slot, events);
            return Ok(NaBranch::NoEntry);
        }
        let Some(slot) = self.nud.find(link, na.target) else { return Ok(NaBranch::NoEntry) };
        let mut e = self.nud.get(slot).unwrap();
        let draw_reachable = |this: &Self, ent| -> Result<(Instant, Instant), Error> {
            Ok(confirmation_times(
                this.nud.timers.base_reachable, this.nud.timers.delay_first_probe, now, &mut draw(ent),
            )?)
        };
        let mut router_lost = false;
        let branch = if e.state == NeighborState::Incomplete {
            let Some(mac) = na.target_link_layer else { return Ok(NaBranch::IncompleteNoAddress) };
            (e.mac, e.mapped_at, router_lost, e.router, e.sent) = (Some(mac), now, e.router && !na.router, na.router, 0);
            if na.solicited {
                (e.deadline, e.confirm_after) = draw_reachable(self, entropy)?;
                e.state = NeighborState::Reachable;
                NaBranch::IncompleteSolicited
            } else {
                (e.state, e.deadline, e.confirm_after) = (NeighborState::Stale, now, 0);
                NaBranch::IncompleteUnsolicited
            }
        } else {
            let changed = na.target_link_layer.is_some_and(|mac| e.mac != Some(mac));
            if !na.override_ && changed {
                if e.state != NeighborState::Reachable { return Ok(NaBranch::KeptIgnored); }
                (e.state, e.deadline, e.confirm_after) = (NeighborState::Stale, now, 0);
                NaBranch::KeptReachableToStale
            } else {
                if na.solicited {
                    (e.deadline, e.confirm_after) = draw_reachable(self, entropy)?;
                }
                if changed { (e.mac, e.mapped_at) = (na.target_link_layer, now); }
                router_lost = e.router && !na.router;
                e.router = na.router;
                if na.solicited {
                    (e.state, e.sent) = (NeighborState::Reachable, 0);
                    NaBranch::UpdatedSolicited
                } else if changed {
                    (e.state, e.deadline, e.confirm_after, e.sent) = (NeighborState::Stale, now, 0, 0);
                    NaBranch::UpdatedChanged
                } else {
                    NaBranch::UpdatedUnchanged
                }
            }
        };
        self.nud.update(slot, e);
        if router_lost { events(NdEvent::RouterLost { link, address: na.target }); }
        Ok(branch)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn confirm(
        &mut self,
        link: LinkId,
        address: Ipv6Addr,
        carried_at: Instant,
        now: Instant,
        entropy: Option<&mut Entropy>,
    ) -> Result<bool, Error> {
        Ok(self.nud.confirm(link, address, carried_at, now, &mut draw(entropy))?.0)
    }

    fn confirm_with_next(
        &mut self,
        link: LinkId,
        address: Ipv6Addr,
        carried_at: Instant,
        now: Instant,
        entropy: Option<&mut Entropy>,
    ) -> Result<Option<Instant>, Error> {
        Ok(self.nud.confirm(link, address, carried_at, now, &mut draw(entropy))?.1)
    }

    pub(crate) fn output(&mut self, link: LinkId, address: Ipv6Addr, now: Instant, tag: T) -> Result<Resolution, Error> {
        self.port(link).ok_or(Error::InvalidContext)?;
        let has_src = self.assigned_source(link).is_some();
        Ok(self.nud.resolve(link, address, now, tag, true, || {
            has_src.then_some(()).ok_or(ntcp_arp::Error::NoSource)
        })?)
    }

    pub(crate) fn next_pending(&self, filter: impl Fn(T) -> bool) -> Option<(usize, T, Option<[u8; 6]>)> {
        self.nud.next_pending(filter)
    }
    pub(crate) fn pending_slots(&self) -> usize { self.nud.pending_slots() }
    pub(crate) fn pending_at(&self, slot: usize) -> Option<(T, Option<Option<[u8; 6]>>)> { self.nud.pending_at(slot) }
    pub(crate) fn release(&mut self, slot: usize) { self.nud.release_slot(slot); }
    pub(crate) fn has_held_where(&self, filter: impl Fn(&T) -> bool) -> bool { self.nud.has_held_where(filter) }
    pub(crate) fn cancel_held_where(&mut self, filter: impl Fn(&T) -> bool) -> usize { self.nud.cancel_held_where(filter) }

    pub(crate) fn next_control(&self, link: LinkId, now: Instant) -> Option<(Control, ControlToken)> {
        for (slot, a) in self.answers.iter().enumerate() {
            if let Some(a) = a.filter(|a| a.link == link) {
                return Some((Control::Advertise { link: a.link, target: a.target, to: a.to }, ControlToken::Answer { slot, id: a.id }));
            }
        }
        let transmits = self.port(link).map_or(0, |p| p.dad_transmits);
        for (slot, a) in self.addresses.iter().enumerate() {
            if let Some(a) = a.filter(|a| a.link == link)
                && let Dad::Probing { sent, deadline } = a.dad
                && sent < transmits
                && deadline <= now
            {
                return Some((
                    Control::Solicit { link, target: a.address, destination: Destination::Multicast, dad: true },
                    ControlToken::Dad { slot, id: a.id, sent },
                ));
            }
        }
        if self.assigned_source(link).is_some()
            && let Some((slot, e)) = self.nud.next_solicit(link, now)
        {
            let destination = match (e.state, e.mac) {
                (NeighborState::Incomplete, _) => Destination::Multicast,
                (NeighborState::Probe, Some(mac)) => Destination::Unicast(mac),
                _ => unreachable!(),
            };
            return Some((
                Control::Solicit { link, target: e.address, destination, dad: false },
                ControlToken::Entry { slot, id: e.id, sent: e.sent },
            ));
        }
        None
    }

    pub(crate) fn complete(&mut self, token: ControlToken, outcome: ControlOutcome, now: Instant) {
        match token {
            ControlToken::Answer { slot, id } => {
                if outcome != ControlOutcome::Blocked && self.answers[slot].is_some_and(|a| a.id == id) {
                    self.answers[slot] = None;
                }
            }
            ControlToken::Dad { slot, id, sent } => {
                if matches!(outcome, ControlOutcome::Blocked | ControlOutcome::Failed) { return; }
                let Some(mut a) = self.addresses[slot].filter(|a| a.id == id) else { return };
                if !matches!(a.dad, Dad::Probing { sent: s, .. } if s == sent) { return; }
                a.dad = Dad::Probing {
                    sent: sent + u8::from(outcome == ControlOutcome::Submitted),
                    deadline: now.saturating_add(self.nud.timers.retrans),
                };
                if self.port(a.link).is_some_and(|p| p.loops_back_multicast) {
                    a.looped = a.looped.saturating_add(1);
                }
                self.addresses[slot] = Some(a);
            }
            ControlToken::Entry { slot, id, sent } => {
                self.nud.complete_entry(slot, id, sent, outcome, now);
            }
        }
    }

    pub(crate) fn service(&mut self, now: Instant, events: &mut impl FnMut(NdEvent)) {
        let addresses = &self.addresses;
        let has_source = |link| {
            addresses.iter().flatten().any(|a| a.link == link && matches!(a.dad, Dad::Done(AddressState::Assigned)))
        };
        self.nud.service(now, has_source, |link, address| events(NdEvent::Unreachable { link, address }));
        for slot in 0..self.addresses.len() {
            let Some(mut a) = self.addresses[slot] else { continue };
            let transmits = self.port(a.link).map_or(0, |p| p.dad_transmits);
            if let Dad::Probing { sent, deadline } = a.dad && sent >= transmits && deadline <= now {
                a.dad = Dad::Done(AddressState::Assigned);
                self.addresses[slot] = Some(a);
                events(NdEvent::Assigned { link: a.link, address: a.address });
            }
        }
    }

    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        let dad = self.addresses.iter().flatten().filter_map(|a| match a.dad {
            Dad::Probing { deadline, .. } => Some(deadline),
            _ => None,
        });
        let answers = self.answers.iter().flatten().map(|a| a.queued);
        self.nud.next_deadline().into_iter().chain(dad).chain(answers).min()
    }
}
