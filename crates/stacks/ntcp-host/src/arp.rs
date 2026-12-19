// Host IPv4 neighbor (ARP) backend trait and default cache wrapper.
use alloc::boxed::Box;
use core::{any::Any, cell::Cell, net::Ipv4Addr};
use ntcp::Instant;
use ntcp_arp::{
    AddressKind, Arp, ArpCache, ArpCounters, ArpLimits, ArpState, ArpTimers, ControlOutcome,
    ControlToken, Event, Resolution, Wake,
};
use ntcp_path::LinkId;

use crate::{Entropy, Error, NeighborLimits, discovery::HeldOutput};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NeighborHold(pub(crate) HeldOutput);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CachedNeighbor {
    pub mac: [u8; 6],
    pub needs_confirmation: bool,
}
impl CachedNeighbor {
    pub(crate) fn new(mac: [u8; 6]) -> Self { Self { mac, needs_confirmation: true } }
}

/// IPv4 neighbor (ARP) table behind `Host::set_ipv4_neighbor_table`.
pub trait Ipv4NeighborTable: Any + Send {
    fn has_link(&self, link: LinkId) -> bool;
    fn add_link(&mut self, link: LinkId, mac: [u8; 6], entropy: Option<&mut Entropy>) -> Result<(), Error>;
    fn remove_link(&mut self, link: LinkId);
    fn add_local(&mut self, link: LinkId, address: Ipv4Addr) -> Result<(), Error>;
    fn remove_local(&mut self, link: LinkId, address: Ipv4Addr);
    fn add_permanent(&mut self, link: LinkId, address: Ipv4Addr, mac: [u8; 6], now: Instant) -> Result<(), Error>;
    fn resolve(&mut self, link: LinkId, address: Ipv4Addr, now: Instant, held: NeighborHold) -> Result<Option<[u8; 6]>, Error>;
    fn next_wake(&mut self, filter: &dyn Fn(&NeighborHold) -> bool) -> Option<(NeighborHold, bool)>;
    fn receive(&mut self, link: LinkId, arp: &Arp, now: Instant, entropy: Option<&mut Entropy>) -> Result<(), Error>;
    fn output(&mut self, link: LinkId, now: Instant, out: &mut [u8]) -> Result<Option<([u8; 6], usize, ControlToken)>, Error>;
    fn complete(&mut self, token: ControlToken, outcome: ControlOutcome, now: Instant);
    fn service(&mut self, now: Instant, unreachable: &mut dyn FnMut(LinkId, Ipv4Addr));
    fn next_deadline(&self) -> Option<Instant>;
    fn confirm(&mut self, link: LinkId, address: Ipv4Addr, carried_at: Instant, now: Instant, entropy: Option<&mut Entropy>) -> Result<bool, Error>;
    fn counters(&self) -> ArpCounters;
    fn entry(&self, _link: LinkId, _address: Ipv4Addr) -> Option<(ArpState, Option<[u8; 6]>)> { None }
    fn cached_resolution(&self, _link: LinkId, _address: Ipv4Addr, _now: Instant) -> Option<[u8; 6]> { None }
    fn cached_output(&self, link: LinkId, address: Ipv4Addr, now: Instant) -> Option<CachedNeighbor> {
        self.cached_resolution(link, address, now).map(CachedNeighbor::new)
    }
    fn cached_output_into(&self, link: LinkId, address: Ipv4Addr, now: Instant, destination: &mut [u8; 6]) -> Option<bool> {
        let cached = self.cached_output(link, address, now)?;
        *destination = cached.mac;
        Some(cached.needs_confirmation)
    }
    fn generation(&self) -> Option<u64> { None }
    fn connected(&self, _link: LinkId, _address: Ipv4Addr) -> Option<[u8; 6]> { None }
    fn has_held_where(&self, _filter: &dyn Fn(&NeighborHold) -> bool) -> bool { false }
    fn cancel_held_where(&mut self, _filter: &dyn Fn(&NeighborHold) -> bool) -> usize { 0 }
}

pub(crate) struct Ipv4Neighbors {
    cache: ArpCache<LinkId, NeighborHold>,
    latest: Instant,
}
impl Ipv4Neighbors {
    fn now(&mut self, now: Instant) -> Instant {
        self.latest = self.latest.max(now);
        self.latest
    }
}

pub(crate) struct Ipv4Backend {
    own: Ipv4Neighbors,
    next: Cell<Option<Option<Instant>>>,
    enabled: bool,
    installed: Option<Box<dyn Ipv4NeighborTable>>,
}

impl Ipv4Backend {
    pub(crate) fn new(limits: NeighborLimits, links: usize, units_per_second: u64) -> Result<Self, Error> {
        let enabled = limits.entries != 0;
        let arp_limits = ArpLimits {
            links: if enabled { links } else { 0 },
            entries: limits.entries,
            held: limits.pending_packets,
            replies: limits.answers,
            addresses: limits.addresses,
        };
        Ok(Self {
            own: Ipv4Neighbors { cache: ArpCache::new(arp_limits, ArpTimers::default(), units_per_second)?, latest: 0 },
            next: Cell::new(None),
            enabled,
            installed: None,
        })
    }
    pub(crate) fn enabled(&self) -> bool { self.enabled || self.installed.is_some() }
    pub(crate) fn install(&mut self, table: Box<dyn Ipv4NeighborTable>) { self.installed = Some(table); }
    pub(crate) fn installed(&mut self) -> Option<&mut (dyn Ipv4NeighborTable + 'static)> { self.installed.as_deref_mut() }
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        if let Some(table) = &self.installed { return table.next_deadline(); }
        self.next.get().unwrap_or_else(|| {
            let next = self.own.next_deadline();
            self.next.set(Some(next));
            next
        })
    }
    pub(crate) fn table(&self) -> &dyn Ipv4NeighborTable {
        self.installed.as_deref().unwrap_or(&self.own)
    }
    pub(crate) fn table_mut(&mut self) -> &mut dyn Ipv4NeighborTable {
        if let Some(table) = &mut self.installed {
            &mut **table
        } else {
            self.next.set(None);
            &mut self.own
        }
    }
    pub(crate) fn own_confirm_after(&self, link: LinkId, address: Ipv4Addr) -> Option<Instant> {
        self.installed.is_none().then(|| self.own.cache.connected_confirm_after(link, address).map(|(_, a)| a)).flatten()
    }
    pub(crate) fn has_held_where(&self, filter: &dyn Fn(&NeighborHold) -> bool) -> bool {
        match &self.installed {
            Some(table) => table.has_held_where(filter),
            None => self.own.cache.has_held_where(filter),
        }
    }
    pub(crate) fn cancel_held_where(&mut self, filter: &dyn Fn(&NeighborHold) -> bool) -> usize {
        if let Some(table) = &mut self.installed {
            table.cancel_held_where(filter)
        } else {
            let removed = self.own.cache.cancel_held_where(filter);
            if removed != 0 {
                self.next.set(None);
            }
            removed
        }
    }
    pub(crate) fn confirm(
        &mut self,
        link: LinkId,
        address: Ipv4Addr,
        carried_at: Instant,
        now: Instant,
        entropy: Option<&mut Entropy>,
    ) -> Result<Option<Instant>, Error> {
        if let Some(table) = &mut self.installed {
            table.confirm(link, address, carried_at, now, entropy)?;
            return Ok(None);
        }
        let now = self.own.now(now);
        if let Some((_, after)) = self.own.cache.connected_confirm_after(link, address) && now < after {
            return Ok(Some(after));
        }
        if self.own.cache.confirm(link, address, carried_at, now, &mut draw(entropy))? {
            self.next.set(None);
            return Ok(self.own.cache.connected_confirm_after(link, address).map(|(_, a)| a));
        }
        Ok(None)
    }
    #[cfg(test)]
    pub(crate) fn has_cached_deadline(&self) -> bool { self.next.get().is_some() }
}

pub(crate) fn draw(entropy: Option<&mut Entropy>) -> impl FnMut() -> Option<u32> {
    let mut entropy = entropy;
    move || {
        let mut bytes = [0; 4];
        entropy.as_mut()?(&mut bytes).ok().map(|_| u32::from_be_bytes(bytes))
    }
}

impl From<ntcp_arp::Error> for Error {
    fn from(error: ntcp_arp::Error) -> Self {
        use ntcp_arp::Error as A;
        match error {
            A::Capacity => Error::Capacity,
            A::Allocation => Error::Allocation,
            A::Entropy => Error::Entropy,
            A::UnknownLink => Error::InvalidContext,
            A::Duplicate => Error::Path(ntcp_path::Error::Duplicate),
            A::NoSource => Error::Path(ntcp_path::Error::SourceNotOwned),
            A::Truncated => Error::Codec(ntcp_ip::Error::Truncated),
            _ => Error::Unsupported,
        }
    }
}

impl Ipv4NeighborTable for Ipv4Neighbors {
    fn has_link(&self, link: LinkId) -> bool { self.cache.has_link(link) }
    fn add_link(&mut self, link: LinkId, mac: [u8; 6], entropy: Option<&mut Entropy>) -> Result<(), Error> {
        Ok(self.cache.add_link(link, mac, &mut draw(entropy))?)
    }
    fn remove_link(&mut self, link: LinkId) { self.cache.remove_link(link); }
    fn add_local(&mut self, link: LinkId, address: Ipv4Addr) -> Result<(), Error> {
        Ok(self.cache.add_address(link, address, AddressKind::Local)?)
    }
    fn remove_local(&mut self, link: LinkId, address: Ipv4Addr) { self.cache.remove_address(link, address); }
    fn add_permanent(&mut self, link: LinkId, address: Ipv4Addr, mac: [u8; 6], now: Instant) -> Result<(), Error> {
        let now = self.now(now);
        Ok(self.cache.add_permanent(link, address, mac, now)?)
    }
    fn resolve(&mut self, link: LinkId, address: Ipv4Addr, now: Instant, held: NeighborHold) -> Result<Option<[u8; 6]>, Error> {
        let now = self.now(now);
        Ok(match self.cache.resolve(link, address, now, held)? {
            Resolution::Ready(mac) => Some(mac),
            Resolution::Held => None,
        })
    }
    fn next_wake(&mut self, filter: &dyn Fn(&NeighborHold) -> bool) -> Option<(NeighborHold, bool)> {
        Some(match self.cache.next_wake(filter)? {
            Wake::Retry(h) => (h, true),
            Wake::Unreachable(h) => (h, false),
        })
    }
    fn receive(&mut self, link: LinkId, arp: &Arp, now: Instant, entropy: Option<&mut Entropy>) -> Result<(), Error> {
        let now = self.now(now);
        Ok(self.cache.receive(link, arp, now, &mut draw(entropy))?)
    }
    fn output(&mut self, link: LinkId, now: Instant, out: &mut [u8]) -> Result<Option<([u8; 6], usize, ControlToken)>, Error> {
        let now = self.now(now);
        let Some((control, token)) = self.cache.next_control(link, now) else { return Ok(None) };
        let len = ntcp_arp::encode(out, &control.arp).map_err(|_| Error::Capacity)?;
        Ok(Some((control.destination, len, token)))
    }
    fn complete(&mut self, token: ControlToken, outcome: ControlOutcome, now: Instant) {
        let now = self.now(now);
        self.cache.complete(token, outcome, now);
    }
    fn service(&mut self, now: Instant, unreachable: &mut dyn FnMut(LinkId, Ipv4Addr)) {
        let now = self.now(now);
        self.cache.service(now, &mut |Event::Unreachable { link, address }| unreachable(link, address));
    }
    fn next_deadline(&self) -> Option<Instant> { self.cache.next_deadline() }
    fn confirm(&mut self, link: LinkId, address: Ipv4Addr, carried_at: Instant, now: Instant, entropy: Option<&mut Entropy>) -> Result<bool, Error> {
        let now = self.now(now);
        Ok(self.cache.confirm(link, address, carried_at, now, &mut draw(entropy))?)
    }
    fn counters(&self) -> ArpCounters { self.cache.counters() }
    fn entry(&self, link: LinkId, address: Ipv4Addr) -> Option<(ArpState, Option<[u8; 6]>)> { self.cache.entry(link, address) }
    fn generation(&self) -> Option<u64> { Some(self.cache.neighbor_generation()) }
    fn connected(&self, link: LinkId, address: Ipv4Addr) -> Option<[u8; 6]> { self.cache.connected(link, address) }
    fn has_held_where(&self, filter: &dyn Fn(&NeighborHold) -> bool) -> bool { self.cache.has_held_where(filter) }
    fn cancel_held_where(&mut self, filter: &dyn Fn(&NeighborHold) -> bool) -> usize { self.cache.cancel_held_where(filter) }
}
