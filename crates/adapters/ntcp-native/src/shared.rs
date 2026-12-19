// Shared per-port IPv4 ARP table with per-member lock-free front caches.
use crate::{Error, Instant, Result};
use ntcp_arp::{AddressKind, Arp, ArpCache, ArpLimits, ArpState, ArpTimers, Event};
use ntcp_host::{
    ArpCounters, CachedNeighbor, Entropy, Host, Ipv4NeighborTable, NeighborHold, path::LinkId,
};
use std::{
    any::Any, fs::File, io::Write, net::Ipv4Addr,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError, TryLockError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

/// Capacity limits of a port's shared neighbor table (`SharedNeighbors::new`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedNeighborLimits {
    /// Maximum concurrent member Networks.
    pub members: usize,
    /// Dynamic and permanent ARP entries on the port.
    pub entries: usize,
    /// Held output attempts across all members (at least sum of `max_connections + 1`).
    pub held: usize,
    /// Queued ARP replies waiting for transmission.
    pub replies: usize,
}

/// Shared IPv4 ARP table for one Ethernet port across its per-queue `Network`s.
#[derive(Clone)]
pub struct SharedNeighbors {
    shared: Arc<Shared>,
}

struct Shared {
    mac: [u8; 6],
    units_per_second: u64,
    delay_first_probe: u64,
    table: Mutex<Table>,
    generation: AtomicU64,
    neighbor_generation: AtomicU64,
    deadline: AtomicU64,
    wakes: Box<[AtomicBool]>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Tag {
    member: usize,
    hold: NeighborHold,
}

struct Table {
    cache: ArpCache<(), Tag>,
    latest: Instant,
    members: Vec<Option<Record>>,
    reserved: usize,
    held: usize,
    entries: usize,
}

struct Record {
    addresses: Vec<Ipv4Addr>,
    owners: usize,
    lost: Vec<Ipv4Addr>,
    wake: Option<Arc<File>>,
}

fn reserve_vec<T>(cap: usize) -> Result<Vec<T>> {
    let mut v = Vec::new();
    v.try_reserve_exact(cap).map_err(|_| Error::Capacity)?;
    Ok(v)
}

fn reserve_with<T>(len: usize, f: impl FnMut() -> T) -> Result<Vec<T>> {
    let mut v = reserve_vec(len)?;
    v.resize_with(len, f);
    Ok(v)
}

impl SharedNeighbors {
    /// Create a shared neighbor table for `local_mac` using caller time in `units_per_second`.
    pub fn new(
        local_mac: [u8; 6],
        units_per_second: u64,
        limits: SharedNeighborLimits,
    ) -> Result<Self> {
        if local_mac == [0; 6] || local_mac[0] & 1 != 0 {
            return Err(Error::InvalidConfig("a shared neighbor table needs a unicast MAC"));
        }
        if limits.members == 0 || limits.entries == 0 {
            return Err(Error::InvalidConfig("a shared neighbor table needs members and entries"));
        }
        let arp = |e| Error::Host(ntcp_host::Error::from(e));
        let arp_limits = ArpLimits {
            links: 1, entries: limits.entries, held: limits.held,
            replies: limits.replies, addresses: limits.members,
        };
        let mut cache = ArpCache::new(arp_limits, ArpTimers::default(), units_per_second).map_err(arp)?;
        let mut entropy = crate::entropy();
        cache.add_link((), local_mac, &mut draw(Some(&mut entropy))).map_err(arp)?;
        let members = reserve_with(limits.members, || None)?;
        let wakes = reserve_with(limits.members, || AtomicBool::new(false))?;
        let delay_first_probe =
            ArpTimers::default().delay_first_probe_ms.saturating_mul(units_per_second) / 1000;
        let generation = AtomicU64::new(cache.mapping_epoch());
        let neighbor_generation = AtomicU64::new(cache.neighbor_generation());
        let table = Table {
            cache, latest: 0, members, reserved: 0, held: limits.held, entries: limits.entries,
        };
        Ok(Self {
            shared: Arc::new(Shared {
                mac: local_mac,
                units_per_second,
                delay_first_probe,
                generation,
                neighbor_generation,
                deadline: AtomicU64::new(u64::MAX),
                table: Mutex::new(table),
                wakes: wakes.into_boxed_slice(),
            }),
        })
    }
    pub fn local_mac(&self) -> [u8; 6] {
        self.shared.mac
    }
    pub fn units_per_second(&self) -> u64 {
        self.shared.units_per_second
    }
    /// Cumulative counters of the port's neighbor table.
    pub fn counters(&self) -> ArpCounters {
        self.shared.lock().cache.counters()
    }
    pub(crate) fn join(&self, owners: usize, front: usize) -> Result<Member> {
        let mut table = self.shared.lock();
        let index = table.members.iter().position(Option::is_none).ok_or(Error::Capacity)?;
        let reserved = table
            .reserved
            .checked_add(owners)
            .filter(|&n| n <= table.held)
            .ok_or(Error::Capacity)?;
        let (lost, reported, front) = (
            reserve_vec(table.entries)?,
            reserve_vec(table.entries)?,
            reserve_vec(front.max(table.entries))?,
        );
        table.members[index] = Some(Record { addresses: Vec::new(), owners, lost, wake: None });
        table.reserved = reserved;
        self.shared.wakes[index].store(false, Ordering::Relaxed);
        Ok(Member {
            shared: self.shared.clone(),
            index,
            link: None,
            generation: table.cache.mapping_epoch(),
            local: Arc::new(Local::default()),
            front,
            reported,
        })
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }
    fn try_lock(&self) -> Option<MutexGuard<'_, Table>> {
        match self.table.try_lock() {
            Ok(table) => Some(table),
            Err(TryLockError::Poisoned(p)) => Some(p.into_inner()),
            Err(TryLockError::WouldBlock) => None,
        }
    }
    fn publish(&self, table: &Table) {
        self.generation.store(table.cache.mapping_epoch(), Ordering::Release);
        self.neighbor_generation.store(table.cache.neighbor_generation(), Ordering::Release);
        self.deadline.store(table.cache.next_deadline().unwrap_or(u64::MAX), Ordering::Release);
    }
    fn finish(&self, table: &Table, local: &Local, index: usize, notify: bool) -> u64 {
        if notify && table.notify(&self.wakes, index) {
            local.set_woken(true);
        }
        let generation = table.cache.mapping_epoch();
        self.publish(table);
        generation
    }
}

impl Table {
    fn now(&mut self, now: Instant) -> Instant {
        self.latest = self.latest.max(now);
        self.latest
    }
    fn notify(&self, wakes: &[AtomicBool], me: usize) -> bool {
        let mut own = false;
        let mut wake = |member: usize| {
            if member == me {
                own = true;
            } else if !wakes[member].swap(true, Ordering::Release)
                && let Some(Some(Record { wake: Some(file), .. })) = self.members.get(member)
            {
                let _ = (&**file).write(&1u64.to_ne_bytes());
            }
        };
        self.cache.ended(|tag| wake(tag.member));
        for (member, record) in self.members.iter().enumerate() {
            if record.as_ref().is_some_and(|r| !r.lost.is_empty()) {
                wake(member);
            }
        }
        own
    }
    fn answered_elsewhere(&self, me: usize, address: Ipv4Addr) -> bool {
        self.members
            .iter()
            .enumerate()
            .any(|(k, r)| k != me && r.as_ref().is_some_and(|r| r.addresses.contains(&address)))
    }
    fn maybe_remove_address(&mut self, me: usize, address: Ipv4Addr) {
        if !self.answered_elsewhere(me, address) {
            self.cache.remove_address((), address);
        }
    }
    fn depart(&mut self, me: usize) {
        self.cache.release_matching(|tag| tag.member == me);
        let Some(record) = &mut self.members[me] else { return };
        for address in core::mem::take(&mut record.addresses) {
            self.maybe_remove_address(me, address);
        }
    }
}

fn draw(mut entropy: Option<&mut Entropy>) -> impl FnMut() -> Option<u32> {
    move || {
        let mut bytes = [0; 4];
        entropy.as_mut()?(&mut bytes).ok().map(|_| u32::from_be_bytes(bytes))
    }
}

fn host_error(error: ntcp_arp::Error) -> ntcp_host::Error {
    ntcp_host::Error::from(error)
}

#[derive(Clone, Copy)]
struct Front {
    address: Ipv4Addr,
    mac: [u8; 6],
    state: ArpState,
    generation: u64,
    until: Instant,
}

impl Front {
    fn confirmation(&self, now: Instant, delay_first_probe: Instant) -> Option<bool> {
        match self.state {
            ArpState::Permanent => Some(false),
            ArpState::Reachable if now.saturating_add(delay_first_probe) < self.until => Some(true),
            _ => None,
        }
    }
}

pub(crate) struct Member {
    shared: Arc<Shared>,
    index: usize,
    link: Option<LinkId>,
    generation: u64,
    local: Arc<Local>,
    front: Vec<Front>,
    reported: Vec<Ipv4Addr>,
}

#[derive(Default)]
#[repr(align(128))]
struct Local {
    woken: AtomicBool,
    latest: AtomicU64,
}

impl Local {
    fn woken(&self) -> bool { self.woken.load(Ordering::Relaxed) }
    fn set_woken(&self, woken: bool) { self.woken.store(woken, Ordering::Relaxed); }
    fn latest(&self) -> Instant { self.latest.load(Ordering::Relaxed) }
    #[inline]
    fn advance(&self, now: Instant) -> Instant {
        let latest = self.latest().max(now);
        self.latest.store(latest, Ordering::Relaxed);
        latest
    }
}

pub(crate) struct Probe {
    shared: Arc<Shared>,
    local: Arc<Local>,
    index: usize,
    epoch: u64,
}

impl Probe {
    #[inline]
    pub(crate) fn current(&self) -> bool {
        !self.shared.wakes[self.index].load(Ordering::Relaxed)
            && self.shared.generation.load(Ordering::Acquire) == self.epoch
    }
    pub(crate) fn began(&mut self, epoch: u64) { self.epoch = epoch; }
    pub(crate) fn epoch(&self) -> u64 { self.epoch }
    #[inline]
    pub(crate) fn idle(&self, now: Instant) -> Option<bool> {
        let latest = self.local.advance(now);
        (self.shared.deadline.load(Ordering::Acquire) > latest).then(|| self.local.woken())
    }
}

pub(crate) fn member(host: &mut Host) -> Option<&mut Member> {
    let table: &mut dyn Any = host.ipv4_neighbor_table_mut()?;
    table.downcast_mut()
}

impl Member {
    pub(crate) fn begin(&mut self) {
        self.generation = self.shared.generation.load(Ordering::Acquire);
        let wake = &self.shared.wakes[self.index];
        if wake.load(Ordering::Relaxed) && wake.swap(false, Ordering::Acquire) {
            self.local.set_woken(true);
        }
    }
    pub(crate) fn woken(&self) -> bool { self.local.woken() }
    pub(crate) fn epoch(&self) -> u64 { self.generation }
    pub(crate) fn settled(&mut self) { self.local.set_woken(false); }
    pub(crate) fn probe(&self) -> Probe {
        Probe {
            shared: self.shared.clone(), local: self.local.clone(),
            index: self.index, epoch: self.generation,
        }
    }
    pub(crate) fn set_wake(&mut self, file: Arc<File>) {
        if let Some(record) = &mut self.shared.lock().members[self.index] {
            record.wake = Some(file);
        }
    }
    pub(crate) fn housekeep(
        &mut self,
        now: Instant,
        limit: usize,
        timers: bool,
        mut send: impl FnMut(&ntcp_arp::Control<()>) -> ntcp_arp::ControlOutcome,
    ) -> Option<usize> {
        let latest = self.local.advance(now);
        if self.shared.deadline.load(Ordering::Acquire) > latest {
            return None;
        }
        let mut table = self.shared.try_lock()?;
        let now = table.now(latest);
        if timers {
            let Table { cache, members, .. } = &mut *table;
            cache.service(now, &mut |Event::Unreachable { address, .. }| {
                for r in members.iter_mut().flatten() {
                    if !r.lost.contains(&address) && r.lost.len() < r.lost.capacity() {
                        r.lost.push(address);
                    }
                }
            });
        }
        let mut used = 0;
        while used < limit {
            let Some((control, token)) = table.cache.next_control((), now) else { break };
            used += 1;
            let outcome = send(&control);
            table.cache.complete(token, outcome, now);
            if outcome != ntcp_arp::ControlOutcome::Submitted {
                break;
            }
        }
        self.generation = self.shared.finish(&table, &self.local, self.index, timers);
        Some(used)
    }
    fn check(&self, link: LinkId) -> HostResult<()> {
        (self.link == Some(link)).then_some(()).ok_or(ntcp_host::Error::InvalidContext)
    }
    fn locked<R>(
        &mut self,
        now: Instant,
        notify: bool,
        f: impl FnOnce(&mut Table, Instant, usize) -> R,
    ) -> R {
        let latest = self.local.advance(now);
        let mut table = self.shared.lock();
        let now = table.now(latest);
        let result = f(&mut table, now, self.index);
        self.generation = self.shared.finish(&table, &self.local, self.index, notify);
        result
    }
    fn remember(&mut self, address: Ipv4Addr, mapping: Option<ntcp_arp::Mapping>) {
        let at = self.front.iter().position(|f| f.address == address);
        let Some(m) = mapping else {
            if let Some(at) = at { self.front.swap_remove(at); }
            return;
        };
        let front = Front { address, mac: m.mac, state: m.state, generation: self.generation, until: m.until };
        match at {
            Some(at) => self.front[at] = front,
            None if self.front.len() < self.front.capacity() => self.front.push(front),
            None => {
                let generation = self.generation;
                if let Some(v) = self
                    .front
                    .iter_mut()
                    .min_by_key(|f| if f.generation == generation { f.until } else { 0 })
                {
                    *v = front;
                }
            }
        }
    }
    #[inline(never)]
    fn confirm_shared(
        &mut self,
        address: Ipv4Addr,
        carried_at: Instant,
        now: Instant,
        entropy: Option<&mut Entropy>,
    ) -> HostResult<bool> {
        let (confirmed, mapping) = self.locked(now, false, |table, now, _| {
            let c = table.cache.confirm((), address, carried_at, now, &mut draw(entropy));
            (c, table.cache.mapping((), address, now))
        });
        if confirmed.is_ok() && self.front.iter().any(|f| f.address == address) {
            self.remember(address, mapping);
        }
        confirmed.map_err(host_error)
    }
    fn usable_at(&self, address: Ipv4Addr, generation: u64, now: Instant) -> Option<&Front> {
        self.front.iter().find(|f| f.address == address && f.generation == generation && now < f.until)
    }
}

impl Drop for Member {
    fn drop(&mut self) {
        let mut table = self.shared.lock();
        table.depart(self.index);
        if let Some(record) = table.members[self.index].take() {
            table.reserved -= record.owners;
        }
        table.notify(&self.shared.wakes, self.index);
        self.shared.publish(&table);
        self.shared.wakes[self.index].store(false, Ordering::Relaxed);
    }
}

type HostResult<T> = core::result::Result<T, ntcp_host::Error>;

impl Ipv4NeighborTable for Member {
    fn has_link(&self, link: LinkId) -> bool { self.link == Some(link) }
    fn add_link(&mut self, link: LinkId, mac: [u8; 6], _: Option<&mut Entropy>) -> HostResult<()> {
        if self.link.is_some() {
            return Err(ntcp_host::Error::Path(ntcp_host::path::Error::Duplicate));
        }
        if mac != self.shared.mac {
            return Err(ntcp_host::Error::Unsupported);
        }
        self.link = Some(link);
        Ok(())
    }
    fn remove_link(&mut self, link: LinkId) {
        if self.link != Some(link) { return; }
        self.link = None;
        self.front.clear();
        self.locked(0, true, |table, _, me| table.depart(me));
    }
    fn add_local(&mut self, link: LinkId, address: Ipv4Addr) -> HostResult<()> {
        self.check(link)?;
        self.locked(0, false, |table, _, me| {
            let elsewhere = table.answered_elsewhere(me, address);
            let record = table.members[me].as_mut().unwrap();
            if record.addresses.contains(&address) {
                return Err(ntcp_host::Error::Path(ntcp_host::path::Error::Duplicate));
            }
            record.addresses.try_reserve(1).map_err(|_| ntcp_host::Error::Allocation)?;
            if !elsewhere {
                table.cache.add_address((), address, AddressKind::Local).map_err(host_error)?;
            }
            table.members[me].as_mut().unwrap().addresses.push(address);
            Ok(())
        })
    }
    fn remove_local(&mut self, link: LinkId, address: Ipv4Addr) {
        if self.check(link).is_err() { return; }
        self.locked(0, true, |table, _, me| {
            let record = table.members[me].as_mut().unwrap();
            if let Some(at) = record.addresses.iter().position(|a| *a == address) {
                record.addresses.swap_remove(at);
                table.maybe_remove_address(me, address);
            }
        });
    }
    fn add_permanent(&mut self, link: LinkId, address: Ipv4Addr, mac: [u8; 6], now: Instant) -> HostResult<()> {
        self.check(link)?;
        self.locked(now, true, |t, now, _| t.cache.add_permanent((), address, mac, now)).map_err(host_error)
    }
    fn cached_resolution(&self, link: LinkId, address: Ipv4Addr, now: Instant) -> Option<[u8; 6]> {
        self.cached_output(link, address, now).map(|f| f.mac)
    }
    fn cached_output(&self, link: LinkId, address: Ipv4Addr, now: Instant) -> Option<CachedNeighbor> {
        let mut mac = [0; 6];
        let needs_confirmation = self.cached_output_into(link, address, now, &mut mac)?;
        Some(CachedNeighbor { mac, needs_confirmation })
    }
    fn cached_output_into(&self, link: LinkId, address: Ipv4Addr, now: Instant, dst: &mut [u8; 6]) -> Option<bool> {
        self.check(link).ok()?;
        let latest = self.local.advance(now);
        let front = self.usable_at(address, self.generation, latest)?;
        *dst = front.mac;
        Some(front.confirmation(latest, self.shared.delay_first_probe).is_none())
    }
    fn resolve(&mut self, link: LinkId, address: Ipv4Addr, now: Instant, held: NeighborHold) -> HostResult<Option<[u8; 6]>> {
        self.check(link)?;
        let latest = self.local.advance(now);
        if let Some(front) = self.usable_at(address, self.generation, latest) {
            return Ok(Some(front.mac));
        }
        let (resolution, mapping) = self.locked(now, false, |t, now, member| {
            (t.cache.resolve((), address, now, Tag { member, hold: held }), t.cache.mapping((), address, now))
        });
        self.remember(address, mapping);
        Ok(match resolution.map_err(host_error)? {
            ntcp_arp::Resolution::Ready(mac) => Some(mac),
            ntcp_arp::Resolution::Held => None,
        })
    }
    fn next_wake(&mut self, filter: &dyn Fn(&NeighborHold) -> bool) -> Option<(NeighborHold, bool)> {
        if !self.local.woken() { return None; }
        let me = self.index;
        match self.shared.lock().cache.next_wake(|t| t.member == me && filter(&t.hold))? {
            ntcp_arp::Wake::Retry(tag) => Some((tag.hold, true)),
            ntcp_arp::Wake::Unreachable(tag) => Some((tag.hold, false)),
        }
    }
    fn has_held_where(&self, filter: &dyn Fn(&NeighborHold) -> bool) -> bool {
        let me = self.index;
        self.shared.lock().cache.has_held_where(|t| t.member == me && filter(&t.hold))
    }
    fn cancel_held_where(&mut self, filter: &dyn Fn(&NeighborHold) -> bool) -> usize {
        let me = self.index;
        let mut table = self.shared.lock();
        let removed = table.cache.cancel_held_where(|tag| tag.member == me && filter(&tag.hold));
        if removed != 0 {
            self.generation = self.shared.finish(&table, &self.local, me, true);
        }
        removed
    }
    fn receive(&mut self, link: LinkId, arp: &Arp, now: Instant, entropy: Option<&mut Entropy>) -> HostResult<()> {
        self.check(link)?;
        self.locked(now, true, |t, now, _| t.cache.receive((), arp, now, &mut draw(entropy))).map_err(host_error)
    }
    fn output(&mut self, _: LinkId, _: Instant, _: &mut [u8]) -> HostResult<Option<([u8; 6], usize, ntcp_arp::ControlToken)>> {
        Ok(None)
    }
    fn complete(&mut self, _: ntcp_arp::ControlToken, _: ntcp_arp::ControlOutcome, _: Instant) {}
    fn service(&mut self, _: Instant, unreachable: &mut dyn FnMut(LinkId, Ipv4Addr)) {
        let Some(link) = self.link.filter(|_| self.local.woken()) else { return };
        if let Some(record) = &mut self.shared.lock().members[self.index] {
            self.reported.append(&mut record.lost);
        }
        for address in self.reported.drain(..) {
            unreachable(link, address);
        }
    }
    fn next_deadline(&self) -> Option<Instant> {
        let deadline = self.shared.deadline.load(Ordering::Acquire);
        let deadline = (deadline != u64::MAX).then_some(deadline);
        if self.local.woken() || self.shared.wakes[self.index].load(Ordering::Relaxed) {
            let latest = self.local.latest();
            return Some(deadline.map_or(latest, |d| d.min(latest)));
        }
        deadline
    }
    fn confirm(&mut self, link: LinkId, address: Ipv4Addr, carried_at: Instant, now: Instant, entropy: Option<&mut Entropy>) -> HostResult<bool> {
        self.check(link)?;
        let latest = self.local.advance(now);
        if let Some(front) = self.usable_at(address, self.generation, latest)
            && let Some(confirmed) = front.confirmation(latest, self.shared.delay_first_probe)
        {
            return Ok(confirmed);
        }
        self.confirm_shared(address, carried_at, now, entropy)
    }
    fn counters(&self) -> ArpCounters { self.shared.lock().cache.counters() }
    fn entry(&self, _: LinkId, address: Ipv4Addr) -> Option<(ArpState, Option<[u8; 6]>)> {
        self.shared.lock().cache.entry((), address)
    }
    fn generation(&self) -> Option<u64> { Some(self.shared.neighbor_generation.load(Ordering::Acquire)) }
    fn connected(&self, link: LinkId, address: Ipv4Addr) -> Option<[u8; 6]> {
        self.check(link).ok()?;
        let epoch = self.shared.generation.load(Ordering::Acquire);
        if let Some(front) = self.usable_at(address, epoch, self.local.latest())
            && matches!(front.state, ArpState::Reachable | ArpState::Permanent)
        {
            return Some(front.mac);
        }
        self.shared.try_lock()?.cache.connected((), address)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::net::{IpAddr, SocketAddr};
    use ntcp::{
        ActiveOpenOptions, Endpoint, EndpointConfig, ManagedOpenOptions, OutgoingIpv4Options,
        TransmitAttempt,
    };
    use ntcp_arp::Operation;
    use ntcp_host::{
        AddressState, Ipv4Receive, Ipv6Receive, NdPort, NeighborHop, Owner, ReceiveCapabilities,
        managed_limits,
        path::{ContextId, InterfaceKey, IpPrefix, NextHop, Route, ScopedAddress},
    };

    const SECOND: u64 = 1_000_000;
    const PORT_MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const PEER_MAC_1: [u8; 6] = [2, 0, 0, 0, 0, 0x11];
    const PEER_MAC_2: [u8; 6] = [2, 0, 0, 0, 0, 0x22];
    const STATIC_MAC: [u8; 6] = [2, 0, 0, 0, 0, 0x33];
    const LOCAL_A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const LOCAL_B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
    const PEER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 100);
    const STATIC_PEER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 101);
    const UNKNOWN: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 200);

    fn arp_reply(sender_mac: [u8; 6], sender_ip: Ipv4Addr, target_ip: Ipv4Addr) -> Arp {
        Arp { operation: Operation::Reply, sender_mac, sender_ip, target_mac: PORT_MAC, target_ip }
    }
    fn build_host(ctx: u64, ip: Ipv4Addr, m: Member) -> (Host, Endpoint, EndpointConfig, LinkId, LinkId) {
        let mut cfg = EndpointConfig { max_connections: 2, ..Default::default() };
        cfg.connection.timebase.units_per_second = SECOND;
        let caps = ReceiveCapabilities {
            max_ip_packet: 1500,
            ipv4: Ipv4Receive::Enabled { interpretation: false, source_routes: false },
            ipv6: Ipv6Receive::Disabled,
            gro: false,
        };
        let (paths, limits) = managed_limits(&cfg, 2, 2, 2, 2, 0).unwrap();
        let mut host = Host::new(ContextId::new(ctx), paths, limits, cfg.connection.timebase, [ctx as u8; 16]).unwrap();
        host.set_entropy(crate::entropy());
        host.set_ipv4_neighbor_table(Box::new(m)).unwrap();
        let link = host.register_neighbor_port(InterfaceKey(1), 1500, caps, NdPort::new(PORT_MAC)).unwrap().link();
        let foreign = host.register_link(InterfaceKey(2), 1500, caps, ntcp_host::Forwarding::IpNextHop).unwrap().link();
        assert_eq!(host.add_neighbor_address(link, ip), Ok(AddressState::Assigned));
        host.add_route(Route {
            destination: IpPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 24).unwrap(),
            source: None, dscp: None, link, next_hop: NextHop::OnLink, metric: 10,
        }).unwrap();
        let mut ep = Endpoint::new(cfg.clone(), [ctx as u8; 32], 0, |_| true).unwrap();
        host.attach(&mut ep).unwrap();
        ep.enable_output_reservations_with_capacity(2).unwrap();
        (host, ep, cfg, link, foreign)
    }
    fn connect(ep: &mut Endpoint, host: &mut Host, cfg: &EndpointConfig, port: u16, peer: Ipv4Addr) -> ntcp::ConnectionId {
        let opts = ManagedOpenOptions {
            transport: ActiveOpenOptions::from(&cfg.connection),
            dscp: 0, ipv4_options: OutgoingIpv4Options::default(), registration: None, receive_authority: None,
        };
        ep.connect_with_path_provider(0, SocketAddr::new(LOCAL_A.into(), port), SocketAddr::new(peer.into(), 80), opts, host).unwrap()
    }
    fn poll_attempt(ep: &mut Endpoint, now: Instant) -> TransmitAttempt {
        ep.poll_reserved_transmit(now, &mut [0u8; 2048], 32).unwrap().1.expect("pending transmit")
    }

    #[test]
    fn cached_resolution_matches_resolve_and_respects_expiry_link_and_shared_updates() {
        let shared = SharedNeighbors::new(
            PORT_MAC, SECOND, SharedNeighborLimits { members: 2, entries: 8, held: 16, replies: 4 },
        ).unwrap();
        let (mut host_a, mut ep_a, cfg_a, link_a, foreign) = build_host(77, LOCAL_A, shared.join(4, 1).unwrap());
        let (mut host_b, _ep_b, _cfg_b, link_b, _) = build_host(78, LOCAL_B, shared.join(4, 4).unwrap());
        let conn_peer = connect(&mut ep_a, &mut host_a, &cfg_a, 5000, PEER);
        let conn_static = connect(&mut ep_a, &mut host_a, &cfg_a, 5001, STATIC_PEER);
        let cached = |h: &mut Host, l, ip, t| member(h).unwrap().cached_resolution(l, ip, t);
        let needs_confirm = |m: &Member, now| m.cached_output(link_a, PEER, now).unwrap().needs_confirmation;

        assert_eq!((cached(&mut host_a, link_a, UNKNOWN, 0), cached(&mut host_a, foreign, PEER, 0)), (None, None));
        let attempt = poll_attempt(&mut ep_a, 10);
        let egress = host_a.egress_context(&mut ep_a, attempt).unwrap();
        assert_eq!(host_a.resolve_neighbor(egress, Owner::Tcp(conn_peer), 10), Ok(NeighborHop::Held));
        assert_eq!(cached(&mut host_a, link_a, PEER, 10), None);

        let mut entropy = crate::entropy();
        member(&mut host_a).unwrap().receive(link_a, &arp_reply(PEER_MAC_1, PEER, LOCAL_A), 20, Some(&mut entropy)).unwrap();
        assert_eq!(host_a.resolve_neighbor(egress, Owner::Tcp(conn_peer), 25), Ok(NeighborHop::Resolved(PEER_MAC_1)));
        let (counters_before, entry_before) = {
            let ma = member(&mut host_a).unwrap();
            (ma.counters(), ma.entry(link_a, PEER))
        };
        assert_eq!(cached(&mut host_a, link_a, PEER, 25), Some(PEER_MAC_1));
        let ma = member(&mut host_a).unwrap();
        assert!(!needs_confirm(ma, 25) && ma.counters() == counters_before && ma.entry(link_a, PEER) == entry_before);
        assert_eq!(host_a.resolve_neighbor(egress, Owner::Tcp(conn_peer), 25), Ok(NeighborHop::Resolved(PEER_MAC_1)));
        for (l, ip) in [(foreign, PEER), (link_b, PEER), (link_a, UNKNOWN)] {
            assert_eq!(cached(&mut host_a, l, ip, 25), None);
        }

        // Shared update from member_b invalidates member_a's cached MAC on next begin().
        member(&mut host_b).unwrap().receive(link_b, &arp_reply(PEER_MAC_2, PEER, LOCAL_B), 30, Some(&mut entropy)).unwrap();
        let ma = member(&mut host_a).unwrap();
        ma.begin();
        ma.settled();
        assert_eq!(cached(&mut host_a, link_a, PEER, 30), None);
        assert_eq!(host_a.resolve_neighbor(egress, Owner::Tcp(conn_peer), 35), Ok(NeighborHop::Resolved(PEER_MAC_2)));
        assert_eq!(cached(&mut host_a, link_a, PEER, 35), Some(PEER_MAC_2));

        let ma = member(&mut host_a).unwrap();
        assert!(needs_confirm(ma, 35));
        let expiry = ma.usable_at(PEER, ma.generation, 35).unwrap().until;
        assert!(expiry > 35);
        assert_eq!(cached(&mut host_a, link_a, PEER, expiry - 1), Some(PEER_MAC_2));
        assert_eq!((cached(&mut host_a, link_a, PEER, expiry), cached(&mut host_a, link_a, PEER, expiry + SECOND)), (None, None));

        assert!(ep_a.reject_unsubmitted(attempt).unwrap());
        host_a.add_static_neighbor(link_a, STATIC_PEER.into(), STATIC_MAC, expiry + SECOND).unwrap();
        let attempt_static = poll_attempt(&mut ep_a, expiry + SECOND);
        let static_hop = ntcp_host::path::ResolvedNextHop::Address(ScopedAddress::new(STATIC_PEER.into(), None).unwrap());
        let e = host_a.egress_context(&mut ep_a, attempt_static).unwrap();
        let egress_static = if e.next_hop == static_hop {
            e
        } else {
            assert!(ep_a.reject_unsubmitted(attempt_static).unwrap());
            let _ = ep_a.abort(conn_peer);
            let a = poll_attempt(&mut ep_a, expiry + SECOND);
            host_a.egress_context(&mut ep_a, a).unwrap()
        };
        assert_eq!(host_a.resolve_neighbor(egress_static, Owner::Tcp(conn_static), expiry + SECOND), Ok(NeighborHop::Resolved(STATIC_MAC)));
        assert_eq!(cached(&mut host_a, link_a, STATIC_PEER, expiry + 10_000 * SECOND), Some(STATIC_MAC));

        let now = expiry + 10_000 * SECOND;
        let ma = member(&mut host_a).unwrap();
        assert!(ma.confirm(link_a, PEER, 35, now, Some(&mut entropy)).unwrap());
        assert!(ma.confirm(link_a, PEER, now, now + 1, None).unwrap());
        assert_eq!(shared.shared.lock().latest, now);
        let renewal = ma.usable_at(PEER, ma.generation, now).unwrap().until - ma.shared.delay_first_probe;
        assert!(!needs_confirm(ma, renewal - 1) && needs_confirm(ma, renewal) && needs_confirm(ma, now));
    }
}
