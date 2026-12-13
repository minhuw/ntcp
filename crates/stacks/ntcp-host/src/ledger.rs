//! Bounded evidence of physical IP submissions through `Host` that no connection accounts for:
//! Endpoint stateless replies and Host datagrams, with RFC 5927/8085/8201 isolation and O(1)
//! flow-indexed ICMP correlation.

use crate::{Error, Live};
use alloc::vec::Vec;
use core::hash::{Hash, Hasher};
use core::net::IpAddr;
use ntcp::{ConnectionId, Instant, TransmitAttempt};
use ntcp_path::{LinkId, PathId};
use siphasher::sip::SipHasher13;

const NONE: u32 = u32::MAX;

/// Explicit ledger storage, allocated once by `Host::new`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LedgerLimits {
    pub owners: usize,
    pub history_per_owner: usize,
    pub concurrent_attempts: usize,
    pub datagram_evidence: usize,
    pub feedback_horizon: Instant,
}

/// Default horizon: two maximum segment lifetimes (outbound + returning ICMP).
pub fn feedback_horizon(timebase: ntcp::CallerTimebase) -> Option<Instant> {
    timebase
        .max_segment_lifetime_us
        .checked_mul(2)?
        .checked_mul(timebase.units_per_second / 1_000_000)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Owner {
    Tcp(ConnectionId),
    Datagram { flow: usize, generation: u64 },
    Stateless,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Selector {
    Tcp { source_port: u16, destination_port: u16, start: u32, end: u32 },
    Udp { source_port: u16, destination_port: u16, length: u16, checksum: u16 },
    UdpFirstFragment { source_port: u16, destination_port: u16, length: u16, checksum: u16 },
    Fragment { offset: u16, more: bool, prefix: FragmentPrefix, logical_ports: (u16, u16) },
    #[cfg(any(test, feature = "test-support"))]
    Other,
}

/// Leading min(8, len) data octets of a non-first fragment for quote matching.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FragmentPrefix {
    bytes: [u8; 8],
    len: u8,
}

impl FragmentPrefix {
    pub fn new(data: &[u8]) -> Self {
        let len = data.len().min(8);
        let mut bytes = [0; 8];
        bytes[..len].copy_from_slice(&data[..len]);
        Self { bytes, len: len as u8 }
    }
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
    fn present_in(&self, quoted: &Self) -> bool {
        quoted.len >= self.len && quoted.bytes[..usize::from(self.len)] == *self.as_slice()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Evidence {
    pub link: LinkId,
    pub path: PathId,
    pub owner: Owner,
    pub source: IpAddr,
    pub destination: IpAddr,
    pub dscp: u8,
    pub header_len: u32,
    pub packet_len: u32,
    pub protocol: u8,
    pub transport: Selector,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Record {
    pub evidence: Evidence,
    pub committed_at: Instant,
    pub possibly_submitted: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuoteKey {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub header_len: u32,
    pub packet_len: u32,
    pub protocol: u8,
    pub transport: QuotedSelector,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuotedSelector {
    Tcp { source_port: u16, destination_port: u16, sequence: u32 },
    Udp { source_port: u16, destination_port: u16, length: u16, checksum: u16 },
    UdpFirstFragment { source_port: u16, destination_port: u16, length: u16, checksum: u16 },
    Fragment { offset: u16, more: bool, prefix: FragmentPrefix },
    Other,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Correlation {
    pub matches: usize,
    pub summarized: bool,
    pub path: Option<PathId>,
    #[cfg(any(test, feature = "test-support"))]
    pub unique: Option<Record>,
    pub owner: Option<Record>,
    hits: Option<Option<PathId>>,
}

impl Correlation {
    pub(crate) fn either(self, other: Self) -> Self {
        if self.hits.is_none() { return other; }
        if other.hits.is_none() { return self; }
        let hits = Some(self.hits.flatten().filter(|p| other.hits == Some(Some(*p))));
        let matches = self.matches + other.matches;
        Self {
            matches,
            summarized: self.summarized || other.summarized,
            path: hits.flatten().filter(|_| matches != 0),
            #[cfg(any(test, feature = "test-support"))]
            unique: None,
            owner: None,
            hits,
        }
    }
}

#[derive(Clone, Copy)]
struct Entry {
    record: Record,
    order: u64,
}

#[derive(Clone, Copy)]
struct EvictedDatagram {
    evidence: Evidence,
    until: Instant,
    order: u64,
}

#[derive(Clone, Copy)]
pub(crate) struct Pending {
    pub ticket: u64,
    pub owner: usize,
    pub attempt: Option<TransmitAttempt>,
    pub issued: bool,
    pub evidence: Option<Evidence>,
}

/// Intrusive doubly-linked hash chains with fixed preallocated storage.
struct Buckets {
    heads: Vec<u32>,
    prev: Vec<u32>,
    next: Vec<u32>,
}

impl Buckets {
    fn new(slots: usize) -> Result<Self, Error> {
        if slots >= NONE as usize {
            return Err(Error::Capacity);
        }
        let buckets = slots.max(1).checked_next_power_of_two().ok_or(Error::Capacity)?;
        Ok(Self {
            heads: crate::table(buckets, NONE)?,
            prev: crate::table(slots, NONE)?,
            next: crate::table(slots, NONE)?,
        })
    }
    #[inline]
    fn link(&mut self, slot: usize, hash: u64) {
        let b = hash as usize & (self.heads.len() - 1);
        let head = self.heads[b];
        self.prev[slot] = NONE;
        self.next[slot] = head;
        if head != NONE {
            self.prev[head as usize] = slot as u32;
        }
        self.heads[b] = slot as u32;
    }
    #[inline]
    fn unlink(&mut self, slot: usize, hash: u64) {
        let b = hash as usize & (self.heads.len() - 1);
        let (p, n) = (self.prev[slot], self.next[slot]);
        if p == NONE {
            self.heads[b] = n;
        } else {
            self.next[p as usize] = n;
        }
        if n != NONE {
            self.prev[n as usize] = p;
        }
        self.prev[slot] = NONE;
        self.next[slot] = NONE;
    }
    #[inline]
    fn chain(&self, hash: u64) -> impl Iterator<Item = usize> + '_ {
        let mut at = self.heads[hash as usize & (self.heads.len() - 1)];
        core::iter::from_fn(move || {
            let slot = (at != NONE).then_some(at as usize)?;
            at = self.next[slot];
            Some(slot)
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Key {
    Flow {
        source: IpAddr,
        destination: IpAddr,
        protocol: u8,
        ports: Option<(u16, u16)>,
        zone: Option<LinkId>,
    },
    Stateless,
}

impl Key {
    fn of(e: &Evidence) -> Self {
        match e.owner {
            Owner::Stateless => Self::Stateless,
            _ => Self::Flow {
                source: e.source,
                destination: e.destination,
                protocol: e.protocol,
                ports: ports(e.transport),
                zone: zone(e),
            },
        }
    }
    fn admits(self, quote: &QuoteKey) -> bool {
        match self {
            Self::Flow { source, destination, protocol, ports, .. } => {
                (source, destination, protocol, ports)
                    == (quote.source, quote.destination, quote.protocol, quoted_ports(quote.transport))
            }
            Self::Stateless => true,
        }
    }
    fn may_share(self, owner: Owner, other: Self) -> bool {
        match (owner, self, other) {
            (
                Owner::Datagram { .. },
                Self::Flow { source: a, protocol: p, ports: Some((port, _)), zone: x, .. },
                Self::Flow { source: b, protocol: q, ports: Some((other_port, _)), zone: y, .. },
            ) => (a, x, p, port) == (b, y, q, other_port),
            (
                Owner::Datagram { .. },
                Self::Flow { source: a, protocol: p, ports: Some(_), zone: x, .. },
                Self::Flow { source: b, protocol: q, ports: None, zone: y, .. },
            ) => (a, x, p) == (b, y, q),
            _ => self == other,
        }
    }
    fn binding(self) -> Option<(IpAddr, Option<LinkId>, u8, u16)> {
        match self {
            Self::Flow { source, protocol, ports: Some((port, _)), zone, .. } => Some((source, zone, protocol, port)),
            _ => None,
        }
    }
}

/// Horizons of discarded summaries folded by key class.
struct Discarded {
    key: [u8; 16],
    keys: Vec<Instant>,
    bindings: Vec<Instant>,
}

impl Discarded {
    fn class(&self, value: impl Hash) -> usize {
        let mut h = SipHasher13::new_with_key(&self.key);
        value.hash(&mut h);
        (h.finish() % self.keys.len() as u64) as usize
    }
    fn record(&mut self, key: Key, until: Instant) {
        let c = self.class(key);
        self.keys[c] = self.keys[c].max(until);
        if let Some(binding) = key.binding() {
            let c = self.class(binding);
            self.bindings[c] = self.bindings[c].max(until);
        }
    }
    fn until(&self, owner: Owner, key: Key) -> Instant {
        match (owner, key.binding()) {
            (Owner::Datagram { .. }, Some(binding)) => self.bindings[self.class(binding)],
            _ => self.keys[self.class(key)],
        }
    }
    fn shadows(&self, quote: &QuoteKey, zone: Option<LinkId>, datagram: bool, now: Instant) -> bool {
        let flow = Key::Flow {
            source: quote.source,
            destination: quote.destination,
            protocol: quote.protocol,
            ports: quoted_ports(quote.transport),
            zone,
        };
        self.keys[self.class(flow)] > now || (!datagram && self.keys[self.class(Key::Stateless)] > now)
    }
}

#[derive(Clone, Copy, Debug)]
struct Tombstone {
    key: Key,
    until: Instant,
    source: Option<IpAddr>,
    destination: Option<IpAddr>,
    protocol: Option<u8>,
    ports: Option<(u16, u16)>,
    path: Option<PathId>,
    zone: Option<Option<LinkId>>,
    classes: [Option<Class>; 2],
}

#[derive(Clone, Copy, Debug)]
struct Class {
    lengths: (u32, u32),
    cover: Cover,
}

impl Tombstone {
    fn of(e: &Evidence, until: Instant) -> Self {
        let point = matches!(e.transport, Selector::Tcp { start, end, .. } if start == end);
        let mut classes = [None; 2];
        classes[usize::from(point)] = Some(Class {
            lengths: (e.packet_len, e.packet_len),
            cover: Cover::of(e.transport),
        });
        Self {
            key: Key::of(e),
            until,
            source: Some(e.source),
            destination: Some(e.destination),
            protocol: Some(e.protocol),
            ports: ports(e.transport),
            path: Some(e.path),
            zone: Some(zone(e)),
            classes,
        }
    }
    fn absorb(&mut self, other: &Self) {
        debug_assert_eq!(self.key, other.key);
        self.until = self.until.max(other.until);
        self.source = merge(self.source, other.source);
        self.destination = merge(self.destination, other.destination);
        self.protocol = merge(self.protocol, other.protocol);
        self.ports = merge(self.ports, other.ports);
        self.path = merge(self.path, other.path);
        self.zone = merge(self.zone, other.zone);
        for (mine, theirs) in self.classes.iter_mut().zip(other.classes) {
            let Some(theirs) = theirs else { continue };
            *mine = Some(mine.map_or(theirs, |c| Class {
                lengths: (c.lengths.0.min(theirs.lengths.0), c.lengths.1.max(theirs.lengths.1)),
                cover: c.cover.union(theirs.cover),
            }));
        }
    }
    fn admits(&self, quote: &QuoteKey, zone: Option<LinkId>) -> bool {
        self.key.admits(quote)
            && zone.is_none_or(|z| self.zone.is_none_or(|tz| tz == Some(z)))
            && self.source.is_none_or(|a| a == quote.source)
            && self.destination.is_none_or(|a| a == quote.destination)
            && self.protocol.is_none_or(|p| p == quote.protocol)
            && self.ports.is_none_or(|p| Some(p) == quoted_ports(quote.transport))
            && self.classes.iter().flatten().any(|c| {
                (c.lengths.0..=c.lengths.1).contains(&quote.packet_len) && c.cover.contains(quote.transport)
            })
    }
}

#[derive(Clone, Copy, Debug)]
enum Cover {
    Sequence { start: u32, end: u32 },
    Length { min: u16, max: u16, checksum: Option<u16> },
    Fragment { min: u16, max: u16, more: Option<bool> },
    Any,
}

fn merge<T: PartialEq>(a: Option<T>, b: Option<T>) -> Option<T> {
    if a == b { a } else { None }
}

fn serial_le(a: u32, b: u32) -> bool {
    b.wrapping_sub(a) < 1 << 31
}

impl Cover {
    fn of(selector: Selector) -> Self {
        match selector {
            Selector::Tcp { start, end, .. } => Self::Sequence {
                start,
                end: if start == end { start.wrapping_add(1) } else { end },
            },
            Selector::Udp { length, checksum, .. } | Selector::UdpFirstFragment { length, checksum, .. } => {
                Self::Length { min: length, max: length, checksum: Some(checksum) }
            }
            Selector::Fragment { offset, more, .. } => Self::Fragment { min: offset, max: offset, more: Some(more) },
            #[cfg(any(test, feature = "test-support"))]
            Selector::Other => Self::Any,
        }
    }
    fn union(self, other: Self) -> Self {
        match (self, other) {
            (Self::Sequence { start: a, end: b }, Self::Sequence { start: c, end: d }) => {
                let start = if serial_le(a, c) { a } else { c };
                let end = if serial_le(b, d) { d } else { b };
                if end.wrapping_sub(start) >= 1 << 31 { Self::Any } else { Self::Sequence { start, end } }
            }
            (Self::Length { min: a, max: b, checksum: x }, Self::Length { min: c, max: d, checksum: y }) => {
                Self::Length { min: a.min(c), max: b.max(d), checksum: merge(x, y) }
            }
            (Self::Fragment { min: a, max: b, more: x }, Self::Fragment { min: c, max: d, more: y }) => {
                Self::Fragment { min: a.min(c), max: b.max(d), more: merge(x, y) }
            }
            _ => Self::Any,
        }
    }
    fn contains(self, quote: QuotedSelector) -> bool {
        match (self, quote) {
            (Self::Any, _) => true,
            (Self::Sequence { start, end }, QuotedSelector::Tcp { sequence, .. }) => {
                sequence.wrapping_sub(start) < end.wrapping_sub(start)
            }
            (
                Self::Length { min, max, checksum },
                QuotedSelector::Udp { length, checksum: q, .. }
                | QuotedSelector::UdpFirstFragment { length, checksum: q, .. },
            ) => (min..=max).contains(&length) && checksum.is_none_or(|c| c == q),
            (Self::Fragment { min, max, more }, QuotedSelector::Fragment { offset, more: m, .. }) => {
                (min..=max).contains(&offset) && more.is_none_or(|x| x == m)
            }
            _ => false,
        }
    }
}

fn zone(e: &Evidence) -> Option<LinkId> {
    matches!(e.source, IpAddr::V6(v) if v.is_unicast_link_local()).then_some(e.link)
}

fn ports(selector: Selector) -> Option<(u16, u16)> {
    match selector {
        Selector::Tcp { source_port, destination_port, .. }
        | Selector::Udp { source_port, destination_port, .. }
        | Selector::UdpFirstFragment { source_port, destination_port, .. } => Some((source_port, destination_port)),
        Selector::Fragment { .. } => None,
        #[cfg(any(test, feature = "test-support"))]
        Selector::Other => None,
    }
}

fn quoted_ports(selector: QuotedSelector) -> Option<(u16, u16)> {
    match selector {
        QuotedSelector::Tcp { source_port, destination_port, .. }
        | QuotedSelector::Udp { source_port, destination_port, .. }
        | QuotedSelector::UdpFirstFragment { source_port, destination_port, .. } => Some((source_port, destination_port)),
        QuotedSelector::Fragment { .. } | QuotedSelector::Other => None,
    }
}

fn evidence_matches(e: &Evidence, q: &QuoteKey) -> bool {
    e.source == q.source
        && e.destination == q.destination
        && e.header_len == q.header_len
        && e.packet_len == q.packet_len
        && e.protocol == q.protocol
        && match (e.transport, q.transport) {
            (
                Selector::Tcp { source_port, destination_port, start, .. },
                QuotedSelector::Tcp { source_port: s, destination_port: d, sequence },
            ) => (source_port, destination_port, start) == (s, d, sequence),
            (
                Selector::Udp { source_port, destination_port, length, checksum },
                QuotedSelector::Udp { source_port: s, destination_port: d, length: l, checksum: c },
            )
            | (
                Selector::UdpFirstFragment { source_port, destination_port, length, checksum },
                QuotedSelector::UdpFirstFragment { source_port: s, destination_port: d, length: l, checksum: c },
            ) => (source_port, destination_port, length, checksum) == (s, d, l, c),
            (
                Selector::Fragment { offset, more, prefix, .. },
                QuotedSelector::Fragment { offset: o, more: m, prefix: quoted },
            ) => (offset, more) == (o, m) && prefix.present_in(&quoted),
            #[cfg(any(test, feature = "test-support"))]
            (Selector::Other, QuotedSelector::Other) => true,
            _ => false,
        }
}

pub(crate) struct Ledger {
    limits: LedgerLimits,
    hash_key: [u8; 16],
    owners: Vec<Option<Owner>>,
    live_owners: Live,
    free_owners: Vec<usize>,
    owner_buckets: Buckets,
    keys: Vec<Option<Key>>,
    blind: Vec<Instant>,
    history: Vec<Option<Entry>>,
    history_buckets: Buckets,
    occupied: Vec<usize>,
    pending: Vec<Option<Pending>>,
    live_pending: Live,
    free_pending: Vec<usize>,
    datagrams: Vec<Option<EvictedDatagram>>,
    live_datagrams: Live,
    free_datagrams: Vec<usize>,
    datagram_buckets: Buckets,
    datagram_owner_buckets: Buckets,
    tombstones: Vec<Option<Tombstone>>,
    live_tombstones: Live,
    free_tombstones: Vec<usize>,
    tombstone_buckets: Buckets,
    stateless_tombstone: Option<usize>,
    discarded: Discarded,
    next_expiry: Instant,
    order: u64,
    tickets: u64,
    #[cfg(test)]
    discards: usize,
}

impl Ledger {
    pub(crate) fn feedback_horizon(&self) -> Instant {
        self.limits.feedback_horizon
    }

    #[cfg(test)]
    pub fn new(limits: LedgerLimits) -> Result<Self, Error> {
        Self::new_keyed(limits, [0; 16])
    }

    pub fn new_keyed(limits: LedgerLimits, hash_key: [u8; 16]) -> Result<Self, Error> {
        if limits.owners == 0 || limits.history_per_owner == 0 || limits.concurrent_attempts == 0 {
            return Err(Error::Capacity);
        }
        let entries = limits.owners.checked_mul(limits.history_per_owner).ok_or(Error::Capacity)?;
        let summaries = limits.owners.checked_mul(2).ok_or(Error::Capacity)?;
        Ok(Self {
            limits,
            hash_key,
            owners: crate::table(limits.owners, None)?,
            live_owners: Live::new(limits.owners)?,
            free_owners: crate::free_slots(limits.owners)?,
            owner_buckets: Buckets::new(limits.owners)?,
            keys: crate::table(limits.owners, None)?,
            blind: crate::table(limits.owners, 0)?,
            history: crate::table(entries, None)?,
            history_buckets: Buckets::new(entries)?,
            occupied: crate::table(limits.owners, 0)?,
            pending: crate::table(limits.concurrent_attempts, None)?,
            live_pending: Live::new(limits.concurrent_attempts)?,
            free_pending: crate::free_slots(limits.concurrent_attempts)?,
            datagrams: crate::table(limits.datagram_evidence, None)?,
            live_datagrams: Live::new(limits.datagram_evidence)?,
            free_datagrams: crate::free_slots(limits.datagram_evidence)?,
            datagram_buckets: Buckets::new(limits.datagram_evidence)?,
            datagram_owner_buckets: Buckets::new(limits.datagram_evidence)?,
            tombstones: crate::table(summaries, None)?,
            live_tombstones: Live::new(summaries)?,
            free_tombstones: crate::free_slots(summaries)?,
            tombstone_buckets: Buckets::new(summaries)?,
            stateless_tombstone: None,
            discarded: Discarded {
                key: hash_key,
                keys: crate::table(summaries, 0)?,
                bindings: crate::table(summaries, 0)?,
            },
            next_expiry: Instant::MAX,
            order: 0,
            tickets: 0,
            #[cfg(test)]
            discards: 0,
        })
    }

    #[inline]
    fn flow_hash(&self, source: IpAddr, destination: IpAddr, protocol: u8, ports: Option<(u16, u16)>) -> u64 {
        let mut h = SipHasher13::new_with_key(&self.hash_key);
        for addr in [source, destination] {
            match addr {
                IpAddr::V4(v) => { h.write_u8(4); h.write(&v.octets()); }
                IpAddr::V6(v) => { h.write_u8(6); h.write(&v.octets()); }
            }
        }
        h.write_u8(protocol);
        match ports {
            Some((s, d)) => { h.write_u8(1); h.write_u16(s); h.write_u16(d); }
            None => h.write_u8(0),
        }
        h.finish()
    }

    #[inline]
    fn evidence_hash(&self, e: &Evidence) -> u64 {
        self.flow_hash(e.source, e.destination, e.protocol, ports(e.transport))
    }

    #[inline]
    fn owner_hash(&self, owner: Owner) -> u64 {
        let mut h = SipHasher13::new_with_key(&self.hash_key);
        match owner {
            Owner::Stateless => h.write_u8(0),
            Owner::Datagram { flow, generation } => { h.write_u8(1); h.write_u64(flow as u64); h.write_u64(generation); }
            Owner::Tcp(id) => { h.write_u8(2); h.write_u64(id.index() as u64); }
        }
        h.finish()
    }

    #[cfg(test)]
    pub fn limits(&self) -> LedgerLimits {
        self.limits
    }

    fn slots(&self) -> usize {
        self.limits.history_per_owner
    }

    fn slot(&self, owner: usize, i: usize) -> Option<&Entry> {
        self.history[owner * self.limits.history_per_owner + i].as_ref()
    }

    fn set_slot(&mut self, owner: usize, i: usize, value: Option<Entry>) -> Option<Entry> {
        let flat = owner * self.limits.history_per_owner + i;
        let old = core::mem::replace(&mut self.history[flat], value);
        if let Some(prev) = old {
            let h = self.evidence_hash(&prev.record.evidence);
            self.history_buckets.unlink(flat, h);
            self.occupied[owner] -= 1;
        }
        if let Some(cur) = value {
            let h = self.evidence_hash(&cur.record.evidence);
            self.history_buckets.link(flat, h);
            self.occupied[owner] += 1;
        }
        old
    }

    pub fn owner_index(&self, owner: Owner) -> Option<usize> {
        let h = self.owner_hash(owner);
        self.owner_buckets.chain(h).find(|&i| self.owners[i] == Some(owner))
    }

    pub fn admit(&mut self, owner: Owner) -> Result<usize, Error> {
        if let Some(index) = self.owner_index(owner) {
            return Ok(index);
        }
        let index = self.free_owners.pop().ok_or(Error::Capacity)?;
        self.owners[index] = Some(owner);
        self.live_owners.insert(index);
        self.owner_buckets.link(index, self.owner_hash(owner));
        self.keys[index] = None;
        self.blind[index] = 0;
        Ok(index)
    }

    pub fn owner_pinned(&self, index: usize) -> bool {
        self.live_pending.len() != 0
            && self.live_pending.iter().any(|p| self.pending[p].is_some_and(|p| p.owner == index))
    }

    pub fn release_owner(&mut self, index: usize, now: Instant) -> bool {
        if self.owners[index].is_none() || self.owner_pinned(index) {
            return false;
        }
        for i in 0..self.slots() {
            if self.occupied[index] == 0 {
                break;
            }
            if let Some(entry) = self.set_slot(index, i, None) {
                self.bury(entry, now);
            }
        }
        let owner = self.owners[index].take().unwrap();
        self.owner_buckets.unlink(index, self.owner_hash(owner));
        self.live_owners.remove(index);
        self.free_owners.push(index);
        self.keys[index] = None;
        self.blind[index] = 0;
        true
    }

    pub fn reserve(&mut self, owner: usize, attempt: TransmitAttempt) -> Result<usize, Error> {
        if let Some(index) = self
            .live_pending
            .iter()
            .find(|&i| self.pending[i].is_some_and(|p| p.attempt == Some(attempt)))
        {
            return if self.pending[index].unwrap().owner == owner {
                Ok(index)
            } else {
                Err(Error::Obsolete)
            };
        }
        self.reserve_slot(owner, Some(attempt))
    }

    fn reserve_slot(&mut self, owner: usize, attempt: Option<TransmitAttempt>) -> Result<usize, Error> {
        let index = self.free_pending.pop().ok_or(Error::Capacity)?;
        self.tickets += 1;
        self.pending[index] = Some(Pending { ticket: self.tickets, owner, attempt, issued: false, evidence: None });
        self.live_pending.insert(index);
        Ok(index)
    }

    pub fn reserve_group(&mut self, owner: usize, evidence: &[Evidence]) -> Result<u64, Error> {
        if evidence.is_empty() || self.free_pending.len() < evidence.len() {
            return Err(Error::Capacity);
        }
        let first = self.reserve_slot(owner, None)?;
        let ticket = self.pending[first].unwrap().ticket;
        self.pending[first].as_mut().unwrap().evidence = Some(evidence[0]);
        for &e in &evidence[1..] {
            let index = self.free_pending.pop().unwrap();
            self.pending[index] = Some(Pending { ticket, owner, attempt: None, issued: false, evidence: Some(e) });
            self.live_pending.insert(index);
        }
        Ok(ticket)
    }

    pub fn set_evidence(&mut self, index: usize, evidence: Evidence) {
        self.pending[index].as_mut().unwrap().evidence = Some(evidence);
    }

    pub fn has_evidence(&self, index: usize) -> bool {
        self.pending[index].is_some_and(|p| p.evidence.is_some())
    }

    pub fn issue(&mut self, index: usize) -> Result<u64, Error> {
        let p = self.pending[index].as_mut().ok_or(Error::Obsolete)?;
        if p.issued {
            return Err(Error::InvalidContext);
        }
        p.issued = true;
        Ok(p.ticket)
    }

    pub fn find_ticket(&self, ticket: u64) -> Option<usize> {
        self.live_pending.iter().find(|&i| self.pending[i].is_some_and(|p| p.ticket == ticket))
    }

    pub fn pending(&self, index: usize) -> Option<Pending> {
        self.pending[index]
    }

    #[inline]
    pub fn due(&self, now: Instant) -> bool {
        self.live_pending.len() != 0 || now >= self.next_expiry
    }

    pub fn next_pending(&self, from: usize) -> Option<usize> {
        self.live_pending.next(from)
    }

    pub fn drop_pending(&mut self, index: usize) {
        if self.pending[index].take().is_some() {
            self.live_pending.remove(index);
            self.free_pending.push(index);
        }
    }

    pub fn cancel(&mut self, ticket: u64) {
        let mut next = 0;
        while let Some(index) = self.live_pending.next(next) {
            next = index + 1;
            if self.pending[index].is_some_and(|p| p.ticket == ticket) {
                self.drop_pending(index);
            }
        }
    }

    fn expiry(&self, record: &Record) -> Instant {
        record.committed_at.saturating_add(self.limits.feedback_horizon)
    }

    fn expired(&self, record: &Record, now: Instant) -> bool {
        self.expiry(record) <= now
    }

    fn victim(&mut self, owner: usize, now: Instant) -> usize {
        let n = self.slots();
        if let Some(slot) = (0..n).find(|&s| self.slot(owner, s).is_none_or(|e| self.expired(&e.record, now))) {
            self.set_slot(owner, slot, None);
            return slot;
        }
        (0..n).min_by_key(|&s| self.slot(owner, s).unwrap().order).unwrap()
    }

    fn install_datagram(&mut self, slot: usize, entry: EvictedDatagram) {
        let fh = self.evidence_hash(&entry.evidence);
        let oh = self.owner_hash(entry.evidence.owner);
        self.datagrams[slot] = Some(entry);
        self.live_datagrams.insert(slot);
        self.datagram_buckets.link(slot, fh);
        self.datagram_owner_buckets.link(slot, oh);
        self.next_expiry = self.next_expiry.min(entry.until);
    }

    fn clear_datagram(&mut self, slot: usize) -> Option<EvictedDatagram> {
        let old = self.datagrams[slot].take()?;
        let fh = self.evidence_hash(&old.evidence);
        let oh = self.owner_hash(old.evidence.owner);
        self.live_datagrams.remove(slot);
        self.datagram_buckets.unlink(slot, fh);
        self.datagram_owner_buckets.unlink(slot, oh);
        Some(old)
    }

    fn datagram_owner_count_gt(&self, owner: Owner, limit: usize) -> bool {
        let oh = self.owner_hash(owner);
        let mut count = 0usize;
        for s in self.datagram_owner_buckets.chain(oh) {
            if self.datagrams[s].is_some_and(|d| d.evidence.owner == owner) {
                count += 1;
                if count > limit {
                    return true;
                }
            }
        }
        false
    }

    fn bury(&mut self, entry: Entry, now: Instant) {
        let until = self.expiry(&entry.record);
        if until <= now {
            return;
        }
        let e = entry.record.evidence;
        if matches!(e.owner, Owner::Datagram { .. }) && !self.datagrams.is_empty() {
            if let Some(slot) = self.free_datagrams.pop() {
                self.install_datagram(slot, EvictedDatagram { evidence: e, until, order: entry.order });
                return;
            }
            let fair = (self.datagrams.len() / self.limits.owners).max(1);
            let oh = self.owner_hash(e.owner);
            let (mut own_count, mut own_oldest, mut expired_slot): (usize, Option<(usize, Instant, u64)>, Option<usize>) = (0, None, None);
            for s in self.datagram_owner_buckets.chain(oh) {
                let d = self.datagrams[s].unwrap();
                if d.evidence.owner != e.owner { continue; }
                if d.until <= now {
                    expired_slot = Some(s);
                    break;
                }
                own_count += 1;
                if own_oldest.is_none_or(|(_, u, o)| (d.until, d.order) < (u, o)) {
                    own_oldest = Some((s, d.until, d.order));
                }
            }
            if let Some(s) = expired_slot {
                self.clear_datagram(s);
                self.install_datagram(s, EvictedDatagram { evidence: e, until, order: entry.order });
                return;
            }
            if own_count >= fair {
                let (victim, v_until, v_order) = own_oldest.unwrap();
                if (until, entry.order) < (v_until, v_order) {
                    self.fold(Tombstone::of(&e, until), now);
                    return;
                }
                let old = self.clear_datagram(victim).unwrap();
                self.install_datagram(victim, EvictedDatagram { evidence: e, until, order: entry.order });
                self.fold(Tombstone::of(&old.evidence, old.until), now);
                return;
            }
            // Under fair share: check expired first, then prefer evicting an over-share owner, else global oldest.
            let mut over_oldest: Option<(usize, Instant, u64)> = None;
            let mut any_oldest: Option<(usize, Instant, u64)> = None;
            for s in 0..self.datagrams.len() {
                let d = self.datagrams[s].unwrap();
                if d.until <= now {
                    self.clear_datagram(s);
                    self.install_datagram(s, EvictedDatagram { evidence: e, until, order: entry.order });
                    return;
                }
                if any_oldest.is_none_or(|(_, u, o)| (d.until, d.order) < (u, o)) {
                    any_oldest = Some((s, d.until, d.order));
                }
                if over_oldest.is_none_or(|(_, u, o)| (d.until, d.order) < (u, o))
                    && self.datagram_owner_count_gt(d.evidence.owner, fair)
                {
                    over_oldest = Some((s, d.until, d.order));
                }
            }
            let victim = if let Some((s, _, _)) = over_oldest {
                s
            } else {
                let (s, v_until, v_order) = any_oldest.unwrap();
                if (until, entry.order) < (v_until, v_order) {
                    self.fold(Tombstone::of(&e, until), now);
                    return;
                }
                s
            };
            let old = self.clear_datagram(victim).unwrap();
            self.install_datagram(victim, EvictedDatagram { evidence: e, until, order: entry.order });
            self.fold(Tombstone::of(&old.evidence, old.until), now);
            return;
        }
        self.fold(Tombstone::of(&e, until), now);
    }

    fn install_tombstone(&mut self, slot: usize, summary: Tombstone) {
        self.tombstones[slot] = Some(summary);
        self.live_tombstones.insert(slot);
        self.next_expiry = self.next_expiry.min(summary.until);
        match summary.key {
            Key::Stateless => self.stateless_tombstone = Some(slot),
            Key::Flow { source, destination, protocol, ports, .. } => {
                let h = self.flow_hash(source, destination, protocol, ports);
                self.tombstone_buckets.link(slot, h);
            }
        }
    }

    fn clear_tombstone(&mut self, slot: usize) -> Option<Tombstone> {
        let old = self.tombstones[slot].take()?;
        self.live_tombstones.remove(slot);
        match old.key {
            Key::Stateless => {
                if self.stateless_tombstone == Some(slot) {
                    self.stateless_tombstone = None;
                }
            }
            Key::Flow { source, destination, protocol, ports, .. } => {
                let h = self.flow_hash(source, destination, protocol, ports);
                self.tombstone_buckets.unlink(slot, h);
            }
        }
        Some(old)
    }

    fn fold(&mut self, summary: Tombstone, now: Instant) {
        let existing = match summary.key {
            Key::Stateless => self.stateless_tombstone,
            Key::Flow { source, destination, protocol, ports, .. } => {
                let h = self.flow_hash(source, destination, protocol, ports);
                self.tombstone_buckets.chain(h).find(|&i| self.tombstones[i].is_some_and(|t| t.key == summary.key))
            }
        };
        if let Some(index) = existing {
            if self.tombstones[index].unwrap().until > now {
                self.tombstones[index].as_mut().unwrap().absorb(&summary);
                return;
            }
            self.clear_tombstone(index);
            self.install_tombstone(index, summary);
            return;
        }
        let slot = if let Some(slot) = self.free_tombstones.pop() {
            slot
        } else {
            let slot = (0..self.tombstones.len())
                .min_by_key(|&s| self.tombstones[s].unwrap().until)
                .unwrap();
            let lost = self.clear_tombstone(slot).unwrap();
            if lost.until > now {
                self.discarded.record(lost.key, lost.until);
                #[cfg(test)]
                { self.discards += 1; }
                let mut cursor = 0;
                while let Some(record) = self.live_owners.next(cursor) {
                    cursor = record + 1;
                    if let Some(owner) = self.owners[record]
                        && self.keys[record].is_some_and(|k| k.may_share(owner, lost.key))
                    {
                        self.blind[record] = self.blind[record].max(lost.until);
                    }
                }
            }
            slot
        };
        self.install_tombstone(slot, summary);
    }

    pub fn seal(&mut self, ticket: u64, now: Instant, possibly_submitted: bool) -> usize {
        let mut sealed = 0;
        let mut next = 0;
        while let Some(index) = self.live_pending.next(next) {
            next = index + 1;
            let Some(p) = self.pending[index].filter(|p| p.ticket == ticket) else { continue };
            self.drop_pending(index);
            let Some(evidence) = p.evidence else {
                debug_assert!(false, "sealed reservation without validated evidence");
                continue;
            };
            let slot = self.victim(p.owner, now);
            if let Some(old) = self.set_slot(p.owner, slot, None) {
                self.bury(old, now);
            }
            let key = Key::of(&evidence);
            if let Some(owner) = self.owners[p.owner] {
                self.blind[p.owner] = self.blind[p.owner].max(self.discarded.until(owner, key));
            }
            if ports(evidence.transport).is_some() || self.keys[p.owner].is_none() {
                self.keys[p.owner] = Some(key);
            }
            self.order += 1;
            let record = Record { evidence, committed_at: now, possibly_submitted };
            self.next_expiry = self.next_expiry.min(self.expiry(&record));
            self.set_slot(p.owner, slot, Some(Entry { record, order: self.order }));
            sealed += 1;
        }
        sealed
    }

    pub fn expire(&mut self, now: Instant) {
        if now < self.next_expiry {
            return;
        }
        let mut next = Instant::MAX;
        let mut from = 0;
        while let Some(owner) = self.live_owners.next(from) {
            from = owner + 1;
            let (mut slot, mut seen) = (0, 0);
            while seen < self.occupied[owner] && slot < self.slots() {
                let current = slot;
                slot += 1;
                let Some(entry) = self.slot(owner, current) else { continue };
                seen += 1;
                let until = self.expiry(&entry.record);
                if until <= now {
                    self.set_slot(owner, current, None);
                    seen -= 1;
                } else {
                    next = next.min(until);
                }
            }
        }
        let mut from = 0;
        while let Some(slot) = self.live_datagrams.next(from) {
            from = slot + 1;
            let until = self.datagrams[slot].unwrap().until;
            if until <= now {
                self.clear_datagram(slot);
                self.free_datagrams.push(slot);
            } else {
                next = next.min(until);
            }
        }
        let mut from = 0;
        while let Some(slot) = self.live_tombstones.next(from) {
            from = slot + 1;
            let until = self.tombstones[slot].unwrap().until;
            if until <= now {
                self.clear_tombstone(slot);
                self.free_tombstones.push(slot);
            } else {
                next = next.min(until);
            }
        }
        self.next_expiry = next;
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn correlate(&self, now: Instant, quote: &QuoteKey) -> Correlation {
        self.correlate_in(now, quote, None)
    }

    pub fn correlate_in(&self, now: Instant, quote: &QuoteKey, zone: Option<LinkId>) -> Correlation {
        let h = self.flow_hash(quote.source, quote.destination, quote.protocol, quoted_ports(quote.transport));
        let mut live = 0;
        #[cfg(any(test, feature = "test-support"))]
        let mut unique = None;
        let mut owner: Option<(Entry, usize)> = None;
        let mut one_owner = true;
        let mut datagram = false;
        let mut path: Option<Option<PathId>> = None;
        let mut join = |p: Option<PathId>| {
            path = Some(match path {
                None => p,
                Some(q) => merge(q, p),
            });
        };
        for flat in self.history_buckets.chain(h) {
            let entry = self.history[flat].unwrap();
            if self.expired(&entry.record, now)
                || !evidence_matches(&entry.record.evidence, quote)
                || !zone.is_none_or(|z| entry.record.evidence.link == z)
            {
                continue;
            }
            let record = flat / self.limits.history_per_owner;
            live += 1;
            #[cfg(any(test, feature = "test-support"))]
            { unique = Some(entry.record); }
            join(Some(entry.record.evidence.path));
            let e = entry.record.evidence;
            datagram |= e.owner != Owner::Stateless;
            match owner {
                None => owner = Some((entry, record)),
                Some((first, _))
                    if first.record.evidence.owner == e.owner
                        && first.record.evidence.transport == e.transport
                        && matches!(e.transport, Selector::Tcp { .. }) =>
                {
                    if entry.order > first.order {
                        owner = Some((entry, record));
                    }
                }
                Some(_) => one_owner = false,
            }
        }
        let mut signatures = 0;
        for slot in self.datagram_buckets.chain(h) {
            let d = self.datagrams[slot].unwrap();
            if d.until <= now
                || !evidence_matches(&d.evidence, quote)
                || !zone.is_none_or(|z| d.evidence.link == z)
            {
                continue;
            }
            signatures += 1;
            datagram = true;
            join(Some(d.evidence.path));
        }
        let mut summarized = false;
        for slot in self.tombstone_buckets.chain(h) {
            let t = self.tombstones[slot].unwrap();
            if t.until > now && t.admits(quote, zone) {
                summarized = true;
                join(t.path);
            }
        }
        if !datagram
            && let Some(slot) = self.stateless_tombstone
            && let Some(t) = self.tombstones[slot]
            && t.until > now
            && t.admits(quote, zone)
        {
            summarized = true;
            join(t.path);
        }
        if self.discarded.shadows(quote, zone, datagram, now) {
            summarized = true;
            join(None);
        }
        let matches = live + signatures;
        #[cfg(any(test, feature = "test-support"))]
        let alone = live == 1 && signatures == 0 && !summarized;
        Correlation {
            matches,
            summarized,
            path: path.flatten().filter(|_| matches != 0),
            #[cfg(any(test, feature = "test-support"))]
            unique: unique.filter(|_| alone),
            owner: owner
                .filter(|(_, record)| one_owner && signatures == 0 && !summarized && self.blind[*record] <= now)
                .map(|(e, _)| e.record),
            hits: path,
        }
    }

    #[cfg(test)]
    pub fn records(&self) -> impl Iterator<Item = Record> + '_ {
        self.history.iter().flatten().map(|e| e.record)
    }

    #[cfg(test)]
    pub fn pending_count(&self) -> usize {
        self.live_pending.len()
    }

    #[cfg(test)]
    pub fn discards(&self) -> usize {
        self.discards
    }

    #[cfg(test)]
    pub fn discard_class(
        &self,
        local: core::net::SocketAddr,
        remote: core::net::SocketAddr,
        zone: Option<LinkId>,
    ) -> usize {
        self.discarded.class(Key::Flow {
            source: local.ip(),
            destination: remote.ip(),
            protocol: 17,
            ports: Some((local.port(), remote.port())),
            zone,
        })
    }
}
