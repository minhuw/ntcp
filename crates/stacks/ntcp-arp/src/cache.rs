// A bounded ARP resolution cache with Linux-style neighbour reachability
// states (the RFC 4861 section 7.3.2 machine Linux applies to ARP too). It
// performs no I/O: the embedding feeds it parsed packets and caller time,
// polls control messages to transmit and reports their outcomes. Every table
// is allocated fallibly at construction and never grows. Entries are keyed by
// link and IPv4 address, so one cache can serve several Ethernet ports.
use alloc::vec::Vec;
use core::net::Ipv4Addr;
use ntcp_ethernet::BROADCAST;

use crate::{Arp, Error, Operation};

/// Storage of one cache, all of it allocated by `ArpCache::new`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ArpLimits {
    /// Registered Ethernet links.
    pub links: usize,
    /// Cache entries (dynamic and permanent), shared by every link.
    pub entries: usize,
    /// Output attempts held while their next hop is resolved. A held
    /// attempt stays with its owner, never transmitted, and is retried once
    /// resolved or failed otherwise; this table records only its tag.
    pub held: usize,
    /// Replies queued for control output. A request arriving while every
    /// slot is occupied is not answered (counted as a dropped reply); its
    /// sender retransmits.
    pub replies: usize,
    /// Local and published addresses.
    pub addresses: usize,
}

/// Timers and attempt counts, defaulting to Linux's neighbour defaults
/// (net.ipv4.neigh.default.*).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArpTimers {
    /// base_reachable_time; each ReachableTime is drawn uniformly from
    /// [0.5, 1.5) times it.
    pub base_reachable_ms: u64,
    /// retrans_time: the spacing of requests to one destination and the
    /// wait after the last one before resolution fails.
    pub retrans_ms: u64,
    /// mcast_solicit: broadcast requests while INCOMPLETE (at least one).
    pub broadcast_requests: u8,
    /// ucast_solicit: unicast probes in PROBE.
    pub unicast_probes: u8,
    /// delay_first_probe_time.
    pub delay_first_probe_ms: u64,
}
impl Default for ArpTimers {
    fn default() -> Self {
        Self {
            base_reachable_ms: 30_000,
            retrans_ms: 1_000,
            broadcast_requests: 3,
            unicast_probes: 3,
            delay_first_probe_ms: 5_000,
        }
    }
}

/// The reachability state of an entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArpState {
    Incomplete,
    Reachable,
    Stale,
    Delay,
    Probe,
    /// Configured: never expires, never replaced by learning or evicted.
    Permanent,
}

/// An address this cache answers requests for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressKind {
    /// One of the node's own addresses, answered with its link's MAC; the
    /// source of the link's requests.
    Local,
    /// Answered with the given MAC on the node's behalf (proxy ARP); never
    /// used as a source.
    Published([u8; 6]),
}

/// The next hop's disposition for one output attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Resolution {
    Ready([u8; 6]),
    /// Held while the address is resolved; `ArpCache::next_wake` reports
    /// its end.
    Held,
}

/// A usable mapping and how long resolution returns it unchanged
/// (`ArpCache::mapping`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mapping {
    pub mac: [u8; 6],
    pub state: ArpState,
    /// Until this time (exclusive) no timer changes the entry and resolving
    /// it changes nothing but its use: the REACHABLE expiry or the DELAY or
    /// PROBE deadline; the given time for STALE, whose next resolution
    /// starts DELAY; never (`u64::MAX`) for a permanent entry. Received
    /// packets, confirmations and configuration are not foreseen; those
    /// that alter or remove a mapping change `ArpCache::mapping_epoch`.
    pub until: u64,
}

/// A held output attempt whose resolution ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Wake<T> {
    /// Resolved: retry it, which resolves again and finds the mapping.
    Retry(T),
    /// Resolution failed or its entry was removed; it was never sent.
    Unreachable(T),
}

/// A caller-time result the embedding acts on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event<L> {
    /// Resolution or unreachability probing failed: the entry is gone and
    /// its held output fails.
    Unreachable { link: L, address: Ipv4Addr },
}

/// One ARP packet to transmit on `link`, Ethernet `source` to `destination`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Control<L> {
    pub link: L,
    pub source: [u8; 6],
    pub destination: [u8; 6],
    pub arp: Arp,
}
impl<L> Control<L> {
    /// The complete Ethernet frame, padded to the 60-octet minimum.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Error> {
        crate::encode_frame(out, self.source, self.destination, &self.arp)
    }
}

/// The authority to complete one polled control message; stale (and then
/// ignored) once its subject changed.
#[must_use = "an uncompleted ARP transmission is polled again"]
#[derive(Debug, Eq, PartialEq)]
pub struct ControlToken(Token);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Token {
    Entry { slot: usize, id: u64, sent: u8 },
    Reply { slot: usize, id: u64 },
}

/// What the backend's outcome for one control message means.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlOutcome {
    /// Definitely submitted: a request consumes an attempt and starts its
    /// RetransTimer spacing; a reply is done.
    Submitted,
    /// Possibly submitted: as Submitted, since it may be on the wire.
    Uncertain,
    /// Certainly not submitted, retried later: nothing is consumed, no
    /// spacing starts and a reply stays queued.
    Blocked,
    /// Certainly not submitted and not retried by the backend: a request
    /// stays due as if never polled; a reply ends, counted as dropped.
    Failed,
}

/// Cumulative counters.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ArpCounters {
    /// Requests and probes possibly or definitely submitted.
    pub requests_sent: u64,
    /// Replies possibly or definitely submitted.
    pub replies_sent: u64,
    /// Replies not queued (queue full) or failed by the backend.
    pub replies_dropped: u64,
    /// Packets from another station claiming one of the local addresses.
    pub conflicts: u64,
    /// Entries failed by resolution or unreachability probing.
    pub resolution_failures: u64,
}

#[derive(Clone, Copy)]
struct Interface<L> {
    link: L,
    mac: [u8; 6],
    // The current ReachableTime, in caller units.
    reachable: u64,
}

#[derive(Clone, Copy)]
struct Entry<L> {
    id: u64,
    link: L,
    address: Ipv4Addr,
    state: ArpState,
    mac: Option<[u8; 6]>,
    // When `mac` last took its value: only packets submitted since went
    // to it.
    mapped_at: u64,
    // The last resolution through the entry (or its creation): the order in
    // which idle entries are reclaimed.
    used_at: u64,
    // REACHABLE expiry, DELAY end, or for INCOMPLETE and PROBE when the
    // next request is due (or, once all were sent, failure).
    deadline: u64,
    // Earliest time at which an upper-layer confirmation for a REACHABLE
    // entry re-arms ReachableTime and draws fresh jitter; confirmations
    // before this point leave the entry untouched (throttling CSPRNG and
    // table writes to at most once per ~ReachableTime/2 while keeping
    // Stale/Delay/Probe transitions immediate).
    confirm_after: u64,
    // Requests possibly or definitely submitted in INCOMPLETE or PROBE.
    sent: u8,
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
    // When the request was accepted: the reply is due from then on.
    queued: u64,
}

#[derive(Clone, Copy)]
struct Pending<T> {
    entry: u64,
    // Resolution failed: the owner is advised and the attempt dropped.
    failed: bool,
    tag: T,
}

/// A bounded ARP cache for links `L` holding output attempts tagged `T`.
/// Time is caller time, in `units_per_second` units; it may run backwards,
/// which delays timers but never makes one fire early.
pub struct ArpCache<L, T> {
    units_per_second: u64,
    timers: ArpTimers,
    base_reachable: u64,
    retrans: u64,
    delay_first_probe: u64,
    next_id: u64,
    // Advanced whenever a mapping `resolve` returned may change or stop
    // being returned (`mapping_epoch`).
    epoch: u64,
    // Advanced whenever a REACHABLE or PERMANENT entry leaves that state,
    // changes its MAC or is removed, and with `epoch`
    // (`neighbor_generation`).
    generation: u64,
    counters: ArpCounters,
    interfaces: Vec<Option<Interface<L>>>,
    entries: Vec<Option<Entry<L>>>,
    addresses: Vec<Option<Address<L>>>,
    replies: Vec<Option<Reply<L>>>,
    // Occupied slots of `entries` and `replies`, ascending: what the passes
    // made on every poll (`next_deadline`, `next_control`) and lookups
    // visit, rather than the configured capacity.
    occupied: Slots,
    queued: Slots,
    pending: Vec<Option<Pending<T>>>,
    // Slots of `pending` holding a record, ascending: what the wake and
    // release passes, run while output is held, visit (`check_holding`).
    holding: Vec<usize>,
}

// A set of table slots, ascending, with room for every slot allocated once.
struct Slots(Vec<usize>);
impl Slots {
    fn new(capacity: usize) -> Result<Self, Error> {
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(capacity)
            .map_err(|_| Error::Allocation)?;
        Ok(Self(slots))
    }
    // Record whether `slot` is occupied.
    fn set(&mut self, slot: usize, occupied: bool) {
        match (self.0.binary_search(&slot), occupied) {
            (Err(at), true) => self.0.insert(at, slot),
            (Ok(at), false) => {
                self.0.remove(at);
            }
            _ => {}
        }
    }
    // The first slot at or after `from`: stepping with it visits every slot
    // in order, also when the pass frees the slots it visits.
    fn next(&self, from: usize) -> Option<usize> {
        self.0.get(self.0.partition_point(|&s| s < from)).copied()
    }
    fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        self.0.iter().copied()
    }
}

fn table<V: Clone>(count: usize, value: V) -> Result<Vec<V>, Error> {
    count
        .checked_mul(core::mem::size_of::<V>())
        .filter(|n| *n <= isize::MAX as usize)
        .ok_or(Error::Capacity)?;
    let mut result = Vec::new();
    result
        .try_reserve_exact(count)
        .map_err(|_| Error::Allocation)?;
    result.resize(count, value);
    Ok(result)
}

// Uniform in [0.5, 1.5) times `base` (Linux neigh_rand_reach_time; RFC 4861
// section 6.3.2), from the caller's entropy.
fn reachable_time(base: u64, random: &mut dyn FnMut() -> Option<u32>) -> Result<u64, Error> {
    let r = u128::from(random().ok_or(Error::Entropy)?);
    Ok(base / 2 + ((u128::from(base) * r) >> 32) as u64)
}

// An address no ARP exchange resolves: Ethernet maps broadcast and
// multicast directly, and the unspecified address is no station's.
fn unresolvable(address: Ipv4Addr) -> bool {
    address.is_unspecified() || address.is_broadcast() || address.is_multicast()
}

// The MAC of a REACHABLE or PERMANENT entry (Linux's NUD_CONNECTED).
fn connected<L>(entry: &Option<Entry<L>>) -> Option<[u8; 6]> {
    entry
        .as_ref()
        .filter(|e| matches!(e.state, ArpState::Reachable | ArpState::Permanent))
        .and_then(|e| e.mac)
}

// A broadcast or multicast Ethernet address (the group bit) names no
// single station.
fn group_mac(mac: [u8; 6]) -> bool {
    mac[0] & 1 != 0
}

impl<L: Copy + Eq, T: Copy + PartialEq> ArpCache<L, T> {
    pub fn new(limits: ArpLimits, timers: ArpTimers, units_per_second: u64) -> Result<Self, Error> {
        if timers.broadcast_requests == 0 || units_per_second == 0 {
            return Err(Error::Config);
        }
        let units = |ms: u64| ms.saturating_mul(units_per_second) / 1000;
        Ok(Self {
            units_per_second,
            timers,
            base_reachable: units(timers.base_reachable_ms),
            retrans: units(timers.retrans_ms),
            delay_first_probe: units(timers.delay_first_probe_ms),
            next_id: 0,
            epoch: 0,
            generation: 0,
            counters: ArpCounters::default(),
            interfaces: table(limits.links, None)?,
            entries: table(limits.entries, None)?,
            addresses: table(limits.addresses, None)?,
            replies: table(limits.replies, None)?,
            occupied: Slots::new(limits.entries)?,
            queued: Slots::new(limits.replies)?,
            pending: table(limits.held, None)?,
            holding: {
                let mut slots = Vec::new();
                slots
                    .try_reserve_exact(limits.held)
                    .map_err(|_| Error::Allocation)?;
                slots
            },
        })
    }
    pub fn units_per_second(&self) -> u64 {
        self.units_per_second
    }
    pub fn timers(&self) -> ArpTimers {
        self.timers
    }
    pub fn counters(&self) -> ArpCounters {
        self.counters
    }
    fn id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    /// A counter that changes whenever a mapping `resolve` returned may
    /// change or stop being returned: a learned MAC replacing another, an
    /// entry failed, removed or reclaimed, a permanent entry configured, an
    /// address becoming answered by this cache, a link removed. Timers that
    /// only age an entry (REACHABLE to STALE, DELAY to PROBE) leave it
    /// alone; `Mapping::until` bounds those. An embedding that keeps
    /// mappings outside the cache uses them while the epoch is unchanged.
    pub fn mapping_epoch(&self) -> u64 {
        self.epoch
    }
    fn remapped(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        self.generation = self.generation.wrapping_add(1);
    }

    /// The neighbour-state generation: a counter that changes whenever an
    /// entry that is REACHABLE or PERMANENT (Linux's NUD_CONNECTED) leaves
    /// that state, changes its MAC or is removed, and whenever
    /// `mapping_epoch` changes. A mapping `connected` returned stays what
    /// `resolve` returns while it is unchanged, so an embedding may send to
    /// it without resolving, as Linux's neigh_output sends to a connected
    /// entry by neigh_hh_output without touching it. Such sends leave the
    /// entry's use time alone, which only orders STALE entries for reuse.
    pub fn neighbor_generation(&self) -> u64 {
        self.generation
    }

    /// The MAC `resolve` would return for `address` on `link` while its
    /// entry is REACHABLE or PERMANENT, without changing anything; None
    /// otherwise (`neighbor_generation`).
    pub fn connected(&self, link: L, address: Ipv4Addr) -> Option<[u8; 6]> {
        self.interface(link)?;
        if unresolvable(address) || self.answered(address).is_some() {
            return None;
        }
        connected(&self.entries[self.find(link, address)?])
    }

    /// Connected MAC and earliest time a reachability confirmation will
    /// re-arm this entry (`u64::MAX` for PERMANENT). Returns `None` when the
    /// entry is not connected (`REACHABLE` or `PERMANENT`).
    pub fn connected_confirm_after(&self, link: L, address: Ipv4Addr) -> Option<([u8; 6], u64)> {
        self.interface(link)?;
        if unresolvable(address) || self.answered(address).is_some() {
            return None;
        }
        let e = self.entries[self.find(link, address)?]?;
        let mac = e.mac?;
        match e.state {
            ArpState::Permanent => Some((mac, u64::MAX)),
            ArpState::Reachable => Some((mac, e.confirm_after)),
            _ => None,
        }
    }
    // Store `entry` in `slot`, which is occupied before and after.
    fn update(&mut self, slot: usize, entry: Entry<L>) {
        self.changed(slot, &Some(entry));
        self.entries[slot] = Some(entry);
    }
    // A write of `entry` to `slot` is about to happen: the generation moves
    // when it ends a connected mapping.
    fn changed(&mut self, slot: usize, entry: &Option<Entry<L>>) {
        let old = &self.entries[slot];
        if connected(old).is_some()
            && (connected(entry) != connected(old) || entry.map(|e| e.id) != old.map(|e| e.id))
        {
            self.generation = self.generation.wrapping_add(1);
        }
    }
    // Store `entry` in `slot`; a mapping it reclaims is gone.
    fn occupy(&mut self, slot: usize, entry: Entry<L>) {
        if self.entries[slot].is_some_and(|e| e.mac.is_some()) {
            self.remapped();
        }
        self.set_entry(slot, Some(entry));
    }
    // The only writer of an entry slot's occupancy.
    fn set_entry(&mut self, slot: usize, entry: Option<Entry<L>>) {
        self.changed(slot, &entry);
        self.occupied.set(slot, entry.is_some());
        self.entries[slot] = entry;
    }
    fn set_reply(&mut self, slot: usize, reply: Option<Reply<L>>) {
        self.queued.set(slot, reply.is_some());
        self.replies[slot] = reply;
    }
    fn interface(&self, link: L) -> Option<&Interface<L>> {
        self.interfaces.iter().flatten().find(|i| i.link == link)
    }

    // Links.

    /// Whether `link` is registered: an embedding serving several kinds of
    /// port asks before it routes a packet or address here.
    pub fn has_link(&self, link: L) -> bool {
        self.interface(link).is_some()
    }

    /// Register an Ethernet link with its MAC; its ReachableTime is drawn
    /// from `random`.
    pub fn add_link(
        &mut self,
        link: L,
        mac: [u8; 6],
        random: &mut dyn FnMut() -> Option<u32>,
    ) -> Result<(), Error> {
        if self.interface(link).is_some() {
            return Err(Error::Duplicate);
        }
        let slot = self
            .interfaces
            .iter()
            .position(Option::is_none)
            .ok_or(Error::Capacity)?;
        let reachable = reachable_time(self.base_reachable, random)?;
        self.interfaces[slot] = Some(Interface {
            link,
            mac,
            reachable,
        });
        Ok(())
    }

    /// Forget a link with its entries, addresses and queued replies; its
    /// held output fails.
    pub fn remove_link(&mut self, link: L) {
        self.remapped();
        for interface in &mut self.interfaces {
            if interface.is_some_and(|i| i.link == link) {
                *interface = None;
            }
        }
        let mut next = 0;
        while let Some(slot) = self.occupied.next(next) {
            next = slot + 1;
            if self.entries[slot].is_some_and(|e| e.link == link) {
                self.fail(slot);
            }
        }
        for address in &mut self.addresses {
            if address.is_some_and(|a| a.link == link) {
                *address = None;
            }
        }
        for slot in 0..self.replies.len() {
            if self.replies[slot].is_some_and(|r| r.link == link) {
                self.set_reply(slot, None);
            }
        }
    }

    // Addresses.

    /// Answer requests on `link` for `address`. A local address also
    /// sources the link's requests; a published one is answered only.
    pub fn add_address(
        &mut self,
        link: L,
        address: Ipv4Addr,
        kind: AddressKind,
    ) -> Result<(), Error> {
        self.interface(link).ok_or(Error::UnknownLink)?;
        if unresolvable(address) {
            return Err(Error::Address);
        }
        if self.address(link, address).is_some() {
            return Err(Error::Duplicate);
        }
        let slot = self
            .addresses
            .iter()
            .position(Option::is_none)
            .ok_or(Error::Capacity)?;
        self.addresses[slot] = Some(Address {
            link,
            address,
            kind,
        });
        // An answered address is no longer resolved.
        self.remapped();
        Ok(())
    }

    /// Stop answering for `address` on `link`. When the link keeps no local
    /// address, it can send no request, so its resolutions and probes fail
    /// now rather than stall.
    pub fn remove_address(&mut self, link: L, address: Ipv4Addr) -> bool {
        let Some(slot) = self.address(link, address) else {
            return false;
        };
        self.addresses[slot] = None;
        if self.source(link).is_none() {
            for slot in 0..self.entries.len() {
                if self.entries[slot].is_some_and(|e| {
                    e.link == link && matches!(e.state, ArpState::Incomplete | ArpState::Probe)
                }) {
                    self.fail(slot);
                    self.counters.resolution_failures += 1;
                }
            }
        }
        true
    }

    fn address(&self, link: L, address: Ipv4Addr) -> Option<usize> {
        self.addresses
            .iter()
            .position(|a| a.is_some_and(|a| a.link == link && a.address == address))
    }
    fn answered(&self, address: Ipv4Addr) -> Option<AddressKind> {
        self.addresses
            .iter()
            .flatten()
            .find(|a| a.address == address)
            .map(|a| a.kind)
    }
    // The sender address of the link's requests: its first local address.
    fn source(&self, link: L) -> Option<Ipv4Addr> {
        self.addresses
            .iter()
            .flatten()
            .find(|a| a.link == link && a.kind == AddressKind::Local)
            .map(|a| a.address)
    }

    // Entries.

    /// Configure a permanent mapping, replacing any dynamic entry for the
    /// address (whose held output is then ready).
    pub fn add_permanent(
        &mut self,
        link: L,
        address: Ipv4Addr,
        mac: [u8; 6],
        now: u64,
    ) -> Result<(), Error> {
        self.interface(link).ok_or(Error::UnknownLink)?;
        if unresolvable(address) || self.answered(address).is_some() || group_mac(mac) {
            return Err(Error::Address);
        }
        let (slot, id) = match self.find(link, address) {
            Some(slot) => (slot, self.entries[slot].unwrap().id),
            None => (self.vacancy().ok_or(Error::Capacity)?, self.id()),
        };
        self.remapped();
        self.set_entry(
            slot,
            Some(Entry {
                id,
                link,
                address,
                state: ArpState::Permanent,
                mac: Some(mac),
                mapped_at: now,
                used_at: now,
                deadline: now,
                confirm_after: u64::MAX,
                sent: 0,
            }),
        );
        Ok(())
    }

    /// Remove the entry for `address`, permanent or dynamic; its held
    /// output fails.
    pub fn remove_entry(&mut self, link: L, address: Ipv4Addr) -> bool {
        match self.find(link, address) {
            Some(slot) => {
                self.fail(slot);
                true
            }
            None => false,
        }
    }

    /// The state and mapping of the entry for `address` on `link`.
    pub fn entry(&self, link: L, address: Ipv4Addr) -> Option<(ArpState, Option<[u8; 6]>)> {
        let e = self.entries[self.find(link, address)?]?;
        Some((e.state, e.mac))
    }

    /// The mapping `resolve` would return at `now` for `address` on `link`,
    /// and until when it returns it without changing the entry; None while
    /// it is unresolved.
    pub fn mapping(&self, link: L, address: Ipv4Addr, now: u64) -> Option<Mapping> {
        let e = self.entries[self.find(link, address)?]?;
        let until = match e.state {
            ArpState::Incomplete => return None,
            ArpState::Stale => now,
            ArpState::Permanent => u64::MAX,
            ArpState::Reachable | ArpState::Delay | ArpState::Probe => e.deadline,
        };
        Some(Mapping {
            mac: e.mac?,
            state: e.state,
            until,
        })
    }

    fn find(&self, link: L, address: Ipv4Addr) -> Option<usize> {
        self.occupied.iter().find(|&slot| {
            self.entries[slot].is_some_and(|e| e.link == link && e.address == address)
        })
    }

    // A slot for a new entry: a free one, else the STALE entry used longest
    // ago with no held output. A STALE entry is idle (its next use starts
    // DELAY), so reclaiming it costs at most a new resolution, while active
    // entries (INCOMPLETE, REACHABLE, DELAY, PROBE), permanent ones and
    // entries owing held output stay pinned; their exhaustion is
    // backpressure.
    fn vacancy(&self) -> Option<usize> {
        if let Some(slot) = self.entries.iter().position(Option::is_none) {
            return Some(slot);
        }
        let held = |id| {
            self.holding
                .iter()
                .any(|&s| self.pending[s].is_some_and(|p| p.entry == id))
        };
        self.entries
            .iter()
            .enumerate()
            .filter_map(|(slot, e)| Some((slot, (*e)?)))
            .filter(|(_, e)| e.state == ArpState::Stale && !held(e.id))
            .min_by_key(|(_, e)| e.used_at)
            .map(|(slot, _)| slot)
    }

    // The entry is removed and its held output fails.
    fn fail(&mut self, slot: usize) {
        let e = self.entries[slot].unwrap();
        if e.mac.is_some() {
            self.remapped();
        }
        let id = e.id;
        self.set_entry(slot, None);
        for &held in &self.holding {
            if let Some(p) = &mut self.pending[held]
                && p.entry == id
            {
                p.failed = true;
            }
        }
    }

    fn hold(&mut self, slot: usize, record: Pending<T>) {
        self.pending[slot] = Some(record);
        let at = self.holding.partition_point(|&s| s < slot);
        debug_assert!(self.holding.len() < self.holding.capacity());
        self.holding.insert(at, slot);
        self.check_holding();
    }
    fn unhold(&mut self, slot: usize) {
        self.pending[slot] = None;
        let at = self.holding.partition_point(|&s| s < slot);
        self.holding.remove(at);
        self.check_holding();
    }
    // The full scan `holding` replaces, for debug builds.
    fn check_holding(&self) {
        debug_assert!(
            self.holding
                .iter()
                .copied()
                .eq((0..self.pending.len()).filter(|&s| self.pending[s].is_some()))
        );
    }

    // Reachability is confirmed on `link`: a fresh ReachableTime is drawn
    // (Linux re-randomizes it periodically; every confirmation re-arm
    // satisfies that), returning the REACHABLE deadline and the earliest time
    // another upper-layer confirmation will re-arm it. The renewal threshold
    // is at least `delay_first_probe` so callers that defer confirmations
    // until `deadline - delay_first_probe` always trigger a refresh.
    fn confirmation(
        &mut self,
        link: L,
        now: u64,
        random: &mut dyn FnMut() -> Option<u32>,
    ) -> Result<(u64, u64), Error> {
        let base = self.base_reachable;
        let delay = self.delay_first_probe;
        let interface = self
            .interfaces
            .iter_mut()
            .flatten()
            .find(|i| i.link == link)
            .ok_or(Error::UnknownLink)?;
        let reachable = reachable_time(base, random)?;
        interface.reachable = reachable;
        let deadline = now.saturating_add(reachable);
        let renew_window = (reachable / 2).max(delay);
        let confirm_after = deadline.saturating_sub(renew_window);
        Ok((deadline, confirm_after))
    }

    /// An upper-layer reachability confirmation (Linux dst_confirm; RFC
    /// 4861 section 7.3.1): forward progress through the neighbour by a
    /// packet submitted at `carried_at`. It never resolves INCOMPLETE,
    /// leaves permanent entries alone, and confirms nothing when the
    /// mapping has changed since: the packet went to another MAC.
    ///
    /// When the entry is already REACHABLE and well within its current
    /// ReachableTime (`now < confirm_after`), the confirmation succeeds
    /// without re-drawing jitter or updating the deadline.
    pub fn confirm(
        &mut self,
        link: L,
        address: Ipv4Addr,
        carried_at: u64,
        now: u64,
        random: &mut dyn FnMut() -> Option<u32>,
    ) -> Result<bool, Error> {
        let Some(slot) = self.find(link, address) else {
            return Ok(false);
        };
        let mut e = self.entries[slot].unwrap();
        if matches!(e.state, ArpState::Incomplete | ArpState::Permanent) || e.mapped_at > carried_at
        {
            return Ok(false);
        }
        if e.state == ArpState::Reachable && now < e.confirm_after {
            return Ok(true);
        }
        let (deadline, confirm_after) = self.confirmation(link, now, random)?;
        e.deadline = deadline;
        e.confirm_after = confirm_after;
        e.state = ArpState::Reachable;
        e.sent = 0;
        self.update(slot, e);
        Ok(true)
    }

    // Egress.

    /// The disposition of output `tag` for `address` on `link`. A usable
    /// mapping is returned (the first use of a STALE one starts DELAY);
    /// otherwise the tag is held (once, however often it is retried), its
    /// slot reserved before an INCOMPLETE entry is created, so exhaustion
    /// of either is backpressure (`Error::Capacity`) that leaves nothing
    /// behind.
    pub fn resolve(
        &mut self,
        link: L,
        address: Ipv4Addr,
        now: u64,
        tag: T,
    ) -> Result<Resolution, Error> {
        self.interface(link).ok_or(Error::UnknownLink)?;
        if unresolvable(address) || self.answered(address).is_some() {
            return Err(Error::Address);
        }
        let found = self.find(link, address);
        if let Some(slot) = found {
            let mut e = self.entries[slot].unwrap();
            if let Some(mac) = e.mac.filter(|_| e.state != ArpState::Incomplete) {
                if e.state == ArpState::Stale {
                    e.state = ArpState::Delay;
                    e.deadline = now.saturating_add(self.delay_first_probe);
                }
                e.used_at = now;
                self.update(slot, e);
                return Ok(Resolution::Ready(mac));
            }
        }
        if self
            .holding
            .iter()
            .any(|&s| self.pending[s].is_some_and(|p| p.tag == tag && !p.failed))
        {
            return Ok(Resolution::Held);
        }
        let held = self
            .pending
            .iter()
            .position(Option::is_none)
            .ok_or(Error::Capacity)?;
        let entry = match found {
            Some(slot) => self.entries[slot].unwrap().id,
            None => {
                self.source(link).ok_or(Error::NoSource)?;
                let slot = self.vacancy().ok_or(Error::Capacity)?;
                let id = self.id();
                self.occupy(
                    slot,
                    Entry {
                        id,
                        link,
                        address,
                        state: ArpState::Incomplete,
                        mac: None,
                        mapped_at: now,
                        used_at: now,
                        deadline: now,
                        confirm_after: 0,
                        sent: 0,
                    },
                );
                id
            }
        };
        self.hold(
            held,
            Pending {
                entry,
                failed: false,
                tag,
            },
        );
        Ok(Resolution::Held)
    }

    /// The next held attempt accepted by `filter` whose resolution ended,
    /// removed from the held set. The embedding keeps the attempt itself
    /// (one transmit slot per owner) and retries it on `Wake::Retry`.
    //= https://www.rfc-editor.org/rfc/rfc1122#section-2.3.2.2
    //# The link layer SHOULD save (rather than discard) at least
    //# one (the latest) packet of each set of packets destined to
    //# the same unresolved IP address, and transmit the saved
    //# packet when the address has been resolved.
    pub fn next_wake(&mut self, filter: impl Fn(&T) -> bool) -> Option<Wake<T>> {
        for k in 0..self.holding.len() {
            let slot = self.holding[k];
            let Some(p) = self.pending[slot].filter(|p| filter(&p.tag)) else {
                continue;
            };
            let Some(wake) = self.ended_wake(p) else {
                continue;
            };
            self.unhold(slot);
            return Some(wake);
        }
        None
    }

    /// Visit the tag of every held attempt whose resolution ended, in the
    /// order `next_wake` yields them, without removing any: an embedding
    /// whose owners take their wakes elsewhere learns whom to notify.
    pub fn ended(&self, mut visit: impl FnMut(&T)) {
        for &slot in &self.holding {
            let p = self.pending[slot].unwrap();
            if self.ended_wake(p).is_some() {
                visit(&p.tag);
            }
        }
    }

    fn ended_wake(&self, p: Pending<T>) -> Option<Wake<T>> {
        let entry = self.entries.iter().flatten().find(|e| e.id == p.entry);
        match entry {
            _ if p.failed => Some(Wake::Unreachable(p.tag)),
            None => Some(Wake::Unreachable(p.tag)),
            Some(e) if e.state != ArpState::Incomplete => Some(Wake::Retry(p.tag)),
            Some(_) => None,
        }
    }

    /// Forget every held record of `tag` (its owner gave the attempt up).
    pub fn release(&mut self, tag: T) -> bool {
        self.release_matching(|held| *held == tag) != 0
    }

    /// Forget every held record whose tag `filter` accepts (their owner
    /// went away), returning how many.
    pub fn release_matching(&mut self, filter: impl Fn(&T) -> bool) -> usize {
        let mut found = 0;
        let mut k = 0;
        while k < self.holding.len() {
            let slot = self.holding[k];
            if self.pending[slot].is_some_and(|p| filter(&p.tag)) {
                self.unhold(slot);
                found += 1;
            } else {
                k += 1;
            }
        }
        found
    }

    // Ingress.

    /// A parsed ARP packet received on `link` (RFC 826 "Packet Reception").
    /// A reply answering this node's outstanding request draws a new
    /// ReachableTime from `random`; when that fails, nothing changes and
    /// the error is returned.
    pub fn receive(
        &mut self,
        link: L,
        arp: &Arp,
        now: u64,
        random: &mut dyn FnMut() -> Option<u32>,
    ) -> Result<(), Error> {
        let interface = *self.interface(link).ok_or(Error::UnknownLink)?;
        // The link's own transmission looped back, or a sender hardware
        // address naming no single station (a reply to it would not be
        // unicast): nothing to learn or answer.
        if arp.sender_mac == interface.mac || group_mac(arp.sender_mac) {
            return Ok(());
        }
        let target = self.address(link, arp.target_ip).map(|slot| {
            let a = self.addresses[slot].unwrap();
            a.kind
        });
        let sender = arp.sender_ip;
        if sender.is_unspecified() {
            // An RFC 5227 probe: its sender has no address to learn. A
            // probe for a local address is answered (as Linux does), so
            // the prober finds the address in use; published addresses
            // are not defended.
            if arp.operation == Operation::Request && target == Some(AddressKind::Local) {
                self.answer(link, interface.mac, arp, now);
            }
            return Ok(());
        }
        if unresolvable(sender) {
            return Ok(());
        }
        match self.answered(sender) {
            // Another station claims a local address: counted, never
            // learned; no defence.
            Some(AddressKind::Local) => {
                self.counters.conflicts += 1;
                return Ok(());
            }
            Some(AddressKind::Published(_)) => return Ok(()),
            None => {}
        }
        let found = self.find(link, sender);
        // A reply to this node's own request: one addressed from a local
        // address and MAC of this link to an entry still resolving or
        // probing.
        let solicited = arp.operation == Operation::Reply
            && target == Some(AddressKind::Local)
            && arp.target_mac == interface.mac
            && found.is_some_and(|slot| {
                matches!(
                    self.entries[slot].unwrap().state,
                    ArpState::Incomplete | ArpState::Probe
                )
            });
        let reachable = if solicited {
            Some(self.confirmation(link, now, random)?)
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
        //
        // Permanent entries are configuration, never merged (Linux
        // NUD_PERMANENT). A changed mapping is unconfirmed (STALE); an
        // unchanged one keeps its state, unless the packet answers this
        // node's request, which confirms it (REACHABLE).
        if let Some(slot) = found {
            let mut e = self.entries[slot].unwrap();
            if e.state != ArpState::Permanent {
                let changed = e.mac != Some(arp.sender_mac);
                if changed {
                    if e.mac.is_some() {
                        self.remapped();
                    }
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
                self.update(slot, e);
            }
        }
        let Some(kind) = target else {
            return Ok(());
        };
        // Only a request for an answered address adds its sender (STALE, as
        // Linux neigh_event_ns), since this node will likely talk back. A
        // reply or gratuitous announcement from an uncached sender adds
        // nothing (Linux arp_accept=0): it could fill the table with
        // mappings nobody asked for. Without a free or reclaimable entry
        // nothing is learned; the mapping is resolved on first use.
        if arp.operation != Operation::Request {
            return Ok(());
        }
        if found.is_none()
            && let Some(slot) = self.vacancy()
        {
            let id = self.id();
            self.occupy(
                slot,
                Entry {
                    id,
                    link,
                    address: sender,
                    state: ArpState::Stale,
                    mac: Some(arp.sender_mac),
                    mapped_at: now,
                    used_at: now,
                    deadline: now,
                    confirm_after: 0,
                    sent: 0,
                },
            );
        }
        let claim = match kind {
            AddressKind::Local => interface.mac,
            AddressKind::Published(mac) => mac,
        };
        self.answer(link, claim, arp, now);
        Ok(())
    }

    // Queue the reply to `request`, claiming its target address for `mac`.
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
        // A retransmitted request whose reply is still queued adds nothing.
        if self
            .replies
            .iter()
            .flatten()
            .any(|r| r.link == link && r.destination == destination && r.arp == arp)
        {
            return;
        }
        let id = self.id();
        match self.replies.iter().position(Option::is_none) {
            Some(free) => self.set_reply(
                free,
                Some(Reply {
                    id,
                    link,
                    destination,
                    arp,
                    queued: now,
                }),
            ),
            None => self.counters.replies_dropped += 1,
        }
    }

    // Control output.

    /// The next control message for `link` due at `now`: queued replies
    /// first, then broadcast requests and unicast probes. Polling changes
    /// nothing; `complete` applies the backend's outcome, so requests to one
    /// destination stay spaced by RetransTimer however often this is
    /// polled.
    pub fn next_control(&self, link: L, now: u64) -> Option<(Control<L>, ControlToken)> {
        let interface = self.interface(link)?;
        for slot in self.queued.iter() {
            if let Some(r) = self.replies[slot].filter(|r| r.link == link) {
                let control = Control {
                    link,
                    source: interface.mac,
                    destination: r.destination,
                    arp: r.arp,
                };
                return Some((control, ControlToken(Token::Reply { slot, id: r.id })));
            }
        }
        let source = self.source(link)?;
        for slot in self.occupied.iter() {
            let Some(e) = self.entries[slot].filter(|e| e.link == link) else {
                continue;
            };
            let (limit, destination) = match (e.state, e.mac) {
                //= https://www.rfc-editor.org/rfc/rfc826#name-abstract
                //# It then causes
                //# this packet to be broadcast to all stations on the Ethernet cable
                //# originally determined by the routing mechanism.
                (ArpState::Incomplete, _) => (self.timers.broadcast_requests, BROADCAST),
                (ArpState::Probe, Some(mac)) => (self.timers.unicast_probes, mac),
                _ => continue,
            };
            if e.sent < limit && e.deadline <= now {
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
                // ar$tha is zero, as Linux sends it, in broadcast requests and
                // unicast probes alike.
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
                let control = Control {
                    link,
                    source: interface.mac,
                    destination,
                    arp,
                };
                let token = Token::Entry {
                    slot,
                    id: e.id,
                    sent: e.sent,
                };
                return Some((control, ControlToken(token)));
            }
        }
        None
    }

    /// The backend's outcome for one polled control message.
    //= https://www.rfc-editor.org/rfc/rfc1122#section-2.3.2.1
    //# A mechanism to prevent ARP flooding (repeatedly sending an
    //# ARP Request for the same IP address, at a high rate) MUST be
    //# included.  The recommended maximum rate is 1 per second per
    //# destination.
    //
    // Each possibly submitted request to a destination defers its next one
    // by RetransTimer (1 s by default), and only `next_control` originates
    // requests.
    pub fn complete(&mut self, token: ControlToken, outcome: ControlOutcome, now: u64) {
        match token.0 {
            Token::Reply { slot, id } => {
                if outcome == ControlOutcome::Blocked
                    || !self.replies[slot].is_some_and(|r| r.id == id)
                {
                    return;
                }
                self.set_reply(slot, None);
                if outcome == ControlOutcome::Failed {
                    self.counters.replies_dropped += 1;
                } else {
                    self.counters.replies_sent += 1;
                }
            }
            _ if matches!(outcome, ControlOutcome::Blocked | ControlOutcome::Failed) => {}
            Token::Entry { slot, id, sent } => {
                let Some(mut e) = self.entries[slot].filter(|e| e.id == id && e.sent == sent)
                else {
                    return;
                };
                if !matches!(e.state, ArpState::Incomplete | ArpState::Probe) {
                    return;
                }
                // Submitted or Uncertain alike: one attempt is consumed.
                e.sent = sent + 1;
                e.deadline = now.saturating_add(self.retrans);
                self.update(slot, e);
                self.counters.requests_sent += 1;
            }
        }
    }

    // Caller-time service.

    /// Apply every timer due at `now`: REACHABLE to STALE after
    /// ReachableTime, DELAY to PROBE after DELAY_FIRST_PROBE, and failure a
    /// full RetransTimer after the final request or probe. On a link without
    /// a local address, which can send no request, a due resolution or
    /// validation fails at once instead.
    //= https://www.rfc-editor.org/rfc/rfc1122#section-2.3.2.1
    //# An implementation of the Address Resolution Protocol (ARP)
    //# [LINK:2] MUST provide a mechanism to flush out-of-date cache
    //# entries.  If this mechanism involves a timeout, it SHOULD be
    //# possible to configure the timeout value.
    pub fn service(&mut self, now: u64, events: &mut impl FnMut(Event<L>)) {
        let mut next = 0;
        while let Some(slot) = self.occupied.next(next) {
            next = slot + 1;
            let Some(mut e) = self.entries[slot] else {
                continue;
            };
            if e.deadline > now {
                continue;
            }
            match e.state {
                ArpState::Reachable => e.state = ArpState::Stale,
                // Its request could never be polled: left in place, the
                // entry would keep an unvalidated mapping in use and a
                // deadline that is always due.
                ArpState::Incomplete | ArpState::Delay | ArpState::Probe
                    if self.source(e.link).is_none() =>
                {
                    self.unreachable(slot, events);
                    continue;
                }
                ArpState::Delay => {
                    e.state = ArpState::Probe;
                    e.sent = 0;
                    e.deadline = now;
                }
                ArpState::Incomplete if e.sent >= self.timers.broadcast_requests => {
                    self.unreachable(slot, events);
                    continue;
                }
                ArpState::Probe if e.sent >= self.timers.unicast_probes => {
                    self.unreachable(slot, events);
                    continue;
                }
                _ => continue,
            }
            self.update(slot, e);
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc826#name-abstract
    //# After a suitable time, the daemon considers removing an entry.
    //# It first sends (with a small number of retransmissions if needed)
    //# an address resolution packet with opcode REQUEST directly to the
    //# Ethernet address in the table.  If a REPLY is not seen in a short
    //# amount of time, the entry is deleted.  The request is sent
    //# directly so as not to bother every station on the Ethernet.
    fn unreachable(&mut self, slot: usize, events: &mut impl FnMut(Event<L>)) {
        let e = self.entries[slot].unwrap();
        self.fail(slot);
        self.counters.resolution_failures += 1;
        events(Event::Unreachable {
            link: e.link,
            address: e.address,
        });
    }

    /// The earliest time `service` or `next_control` has work.
    pub fn next_deadline(&self) -> Option<u64> {
        debug_assert!(
            self.occupied
                .iter()
                .eq((0..self.entries.len()).filter(|&s| self.entries[s].is_some()))
        );
        debug_assert!(
            self.queued
                .iter()
                .eq((0..self.replies.len()).filter(|&s| self.replies[s].is_some()))
        );
        let entries = self
            .occupied
            .iter()
            .filter_map(|slot| match self.entries[slot]? {
                e if matches!(e.state, ArpState::Stale | ArpState::Permanent) => None,
                e => Some(e.deadline),
            });
        let replies = self
            .queued
            .iter()
            .filter_map(|slot| Some(self.replies[slot]?.queued));
        entries.chain(replies).min()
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

    fn make_cache(timers: ArpTimers) -> ArpCache<u8, u32> {
        let limits = ArpLimits {
            links: 1,
            entries: 4,
            held: 4,
            replies: 2,
            addresses: 2,
        };
        let mut cache = ArpCache::new(limits, timers, 1000).unwrap();
        cache.add_link(0, LOCAL_MAC, &mut || Some(1 << 31)).unwrap();
        cache.add_address(0, LOCAL_IP, AddressKind::Local).unwrap();
        cache
    }

    fn resolve_peer(cache: &mut ArpCache<u8, u32>, now: u64, draw: u32) {
        assert_eq!(cache.resolve(0, PEER_IP, now, 1), Ok(Resolution::Held));
        let (_, token) = cache.next_control(0, now).unwrap();
        cache.complete(token, ControlOutcome::Submitted, now);
        let reply = Arp {
            operation: Operation::Reply,
            sender_mac: PEER_MAC,
            sender_ip: PEER_IP,
            target_mac: LOCAL_MAC,
            target_ip: LOCAL_IP,
        };
        cache.receive(0, &reply, now, &mut || Some(draw)).unwrap();
        assert_eq!(cache.next_wake(|_| true), Some(Wake::Retry(1)));
    }

    #[test]
    fn confirm_throttles_csprng_within_reachable_window_and_rearms_at_threshold() {
        let mut cache = make_cache(ArpTimers::default());
        // draw = 1<<31 => ReachableTime = 30s, deadline = 30s, confirm_after = 15s.
        resolve_peer(&mut cache, 0, 1 << 31);
        assert_eq!(cache.next_deadline(), Some(30 * S));
        assert_eq!(
            cache.connected_confirm_after(0, PEER_IP),
            Some((PEER_MAC, 15 * S))
        );

        let draws = core::cell::Cell::new(0usize);
        let mut rng = || {
            draws.set(draws.get() + 1);
            Some(1 << 31)
        };
        // Repeated confirmations well within ReachableTime/2 do not touch CSPRNG
        // or move the deadline.
        for now in [1, S, 5 * S, 14 * S, 15 * S - 1] {
            assert_eq!(cache.confirm(0, PEER_IP, 0, now, &mut rng), Ok(true));
        }
        assert_eq!(draws.get(), 0);
        assert_eq!(cache.next_deadline(), Some(30 * S));
        // Even an absent entropy source succeeds while throttled.
        assert_eq!(
            cache.confirm(0, PEER_IP, 0, 15 * S - 1, &mut || None),
            Ok(true)
        );

        // At confirm_after (15s), confirm draws once and extends deadline to 45s.
        assert_eq!(cache.confirm(0, PEER_IP, 0, 15 * S, &mut rng), Ok(true));
        assert_eq!(draws.get(), 1);
        assert_eq!(cache.next_deadline(), Some(45 * S));
        assert_eq!(
            cache.connected_confirm_after(0, PEER_IP),
            Some((PEER_MAC, 30 * S))
        );

        // Subsequent confirms before 30s are throttled again.
        assert_eq!(cache.confirm(0, PEER_IP, 0, 29 * S, &mut rng), Ok(true));
        assert_eq!(draws.get(), 1);
        assert_eq!(cache.next_deadline(), Some(45 * S));
    }

    #[test]
    fn confirm_throttle_handles_min_draw_delay_bound_and_non_reachable_states() {
        // Minimum random draw (0) => ReachableTime = 15s, confirm_after = 7.5s.
        let mut cache = make_cache(ArpTimers::default());
        resolve_peer(&mut cache, 0, 0);
        assert_eq!(cache.next_deadline(), Some(15 * S));
        assert_eq!(
            cache.connected_confirm_after(0, PEER_IP),
            Some((PEER_MAC, 7_500))
        );
        let mut draws = 0usize;
        assert_eq!(
            cache.confirm(0, PEER_IP, 0, 7_499, &mut || {
                draws += 1;
                Some(0)
            }),
            Ok(true)
        );
        assert_eq!(draws, 0);
        assert_eq!(
            cache.confirm(0, PEER_IP, 0, 7_500, &mut || {
                draws += 1;
                Some(1 << 31)
            }),
            Ok(true)
        );
        assert_eq!(draws, 1);
        assert_eq!(cache.next_deadline(), Some(37_500));

        // When delay_first_probe >= ReachableTime/2, renewal threshold stays >=
        // delay_first_probe so SharedNeighbors renewal at `deadline - delay` always rearms.
        let short_timers = ArpTimers {
            base_reachable_ms: 6_000,
            delay_first_probe_ms: 5_000,
            ..ArpTimers::default()
        };
        let mut short = make_cache(short_timers);
        resolve_peer(&mut short, 0, 1 << 31); // R = 6s, deadline = 6s, renew = max(3s, 5s) = 5s => confirm_after = 1s.
        assert_eq!(short.connected_confirm_after(0, PEER_IP), Some((PEER_MAC, S)));
        let mut short_draws = 0usize;
        assert_eq!(
            short.confirm(0, PEER_IP, 0, S - 1, &mut || {
                short_draws += 1;
                Some(1 << 31)
            }),
            Ok(true)
        );
        assert_eq!(short_draws, 0);
        assert_eq!(
            short.confirm(0, PEER_IP, 0, S, &mut || {
                short_draws += 1;
                Some(1 << 31)
            }),
            Ok(true)
        );
        assert_eq!(short_draws, 1);
        assert_eq!(short.next_deadline(), Some(7 * S));

        // Permanent entries never re-arm and report u64::MAX confirm_after.
        cache.add_permanent(0, PEER_IP, PEER_MAC, 40 * S).unwrap();
        assert_eq!(
            cache.connected_confirm_after(0, PEER_IP),
            Some((PEER_MAC, u64::MAX))
        );
        assert_eq!(cache.confirm(0, PEER_IP, 40 * S, 100 * S, &mut || None), Ok(false));
    }
}
