//! Bounded ring of physical IP submissions through `Host` that no connection accounts for: Endpoint stateless replies and Host datagrams.

use crate::Error;
use alloc::vec::Vec;
use core::net::IpAddr;
use ntcp::{ConnectionId, Instant, TransmitAttempt};
use ntcp_path::{LinkId, PathId};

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
        if self.hits.is_none() {
            return other;
        }
        if other.hits.is_none() {
            return self;
        }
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
    released: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct Pending {
    pub ticket: u64,
    pub owner: usize,
    pub attempt: Option<TransmitAttempt>,
    pub issued: bool,
    pub evidence: Option<Evidence>,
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
    owners: Vec<Option<Owner>>,
    entries: Vec<Option<Entry>>,
    pending: Vec<Option<Pending>>,
    pending_len: usize,
    next_expiry: Instant,
    order: u64,
    tickets: u64,
}

impl Ledger {
    pub(crate) fn feedback_horizon(&self) -> Instant {
        self.limits.feedback_horizon
    }

    pub fn new(limits: LedgerLimits) -> Result<Self, Error> {
        if limits.owners == 0 || limits.history_per_owner == 0 || limits.concurrent_attempts == 0 {
            return Err(Error::Capacity);
        }
        let cap = limits
            .owners
            .checked_mul(limits.history_per_owner)
            .and_then(|n| n.checked_add(limits.datagram_evidence))
            .ok_or(Error::Capacity)?;
        Ok(Self {
            limits,
            owners: crate::table(limits.owners, None)?,
            entries: crate::table(cap, None)?,
            pending: crate::table(limits.concurrent_attempts, None)?,
            pending_len: 0,
            next_expiry: Instant::MAX,
            order: 0,
            tickets: 0,
        })
    }

    #[cfg(test)]
    pub fn limits(&self) -> LedgerLimits {
        self.limits
    }

    pub fn owner_index(&self, owner: Owner) -> Option<usize> {
        self.owners.iter().position(|&o| o == Some(owner))
    }

    pub fn admit(&mut self, owner: Owner) -> Result<usize, Error> {
        if let Some(index) = self.owner_index(owner) {
            return Ok(index);
        }
        let index = self.owners.iter().position(Option::is_none).ok_or(Error::Capacity)?;
        self.owners[index] = Some(owner);
        Ok(index)
    }

    pub fn owner_pinned(&self, index: usize) -> bool {
        self.pending_len != 0
            && self.pending.iter().flatten().any(|p| p.owner == index)
    }

    pub fn release_owner(&mut self, index: usize, now: Instant) -> bool {
        if self.owners[index].is_none() || self.owner_pinned(index) {
            return false;
        }
        let owner = self.owners[index].take().unwrap();
        let horizon = self.limits.feedback_horizon;
        for slot in &mut self.entries {
            if let Some(e) = slot
                && !e.released
                && e.record.evidence.owner == owner
            {
                if e.record.committed_at.saturating_add(horizon) <= now {
                    *slot = None;
                } else {
                    e.released = true;
                }
            }
        }
        true
    }

    pub fn reserve(&mut self, owner: usize, attempt: TransmitAttempt) -> Result<usize, Error> {
        if self.pending_len != 0
            && let Some(index) = self.pending.iter().position(|p| p.is_some_and(|p| p.attempt == Some(attempt)))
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
        let index = self.pending.iter().position(Option::is_none).ok_or(Error::Capacity)?;
        self.tickets += 1;
        self.pending[index] = Some(Pending { ticket: self.tickets, owner, attempt, issued: false, evidence: None });
        self.pending_len += 1;
        Ok(index)
    }

    pub fn reserve_group(&mut self, owner: usize, evidence: &[Evidence]) -> Result<u64, Error> {
        if evidence.is_empty() || self.pending.len() - self.pending_len < evidence.len() {
            return Err(Error::Capacity);
        }
        let first = self.reserve_slot(owner, None)?;
        let ticket = self.pending[first].unwrap().ticket;
        self.pending[first].as_mut().unwrap().evidence = Some(evidence[0]);
        for &e in &evidence[1..] {
            let index = self.pending.iter().position(Option::is_none).unwrap();
            self.pending[index] = Some(Pending { ticket, owner, attempt: None, issued: false, evidence: Some(e) });
            self.pending_len += 1;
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
        (self.pending_len != 0)
            .then(|| self.pending.iter().position(|p| p.is_some_and(|p| p.ticket == ticket)))
            .flatten()
    }

    pub fn pending(&self, index: usize) -> Option<Pending> {
        self.pending[index]
    }

    #[inline]
    pub fn due(&self, now: Instant) -> bool {
        self.pending_len != 0 || now >= self.next_expiry
    }

    pub fn next_pending(&self, from: usize) -> Option<usize> {
        if self.pending_len == 0 || from >= self.pending.len() {
            return None;
        }
        self.pending[from..].iter().position(Option::is_some).map(|off| from + off)
    }

    pub fn drop_pending(&mut self, index: usize) {
        if self.pending[index].take().is_some() {
            self.pending_len -= 1;
        }
    }

    pub fn cancel(&mut self, ticket: u64) {
        if self.pending_len == 0 {
            return;
        }
        for slot in &mut self.pending {
            if slot.is_some_and(|p| p.ticket == ticket) {
                *slot = None;
                self.pending_len -= 1;
            }
        }
    }

    fn expiry(&self, record: &Record) -> Instant {
        record.committed_at.saturating_add(self.limits.feedback_horizon)
    }

    fn expired(&self, record: &Record, now: Instant) -> bool {
        self.expiry(record) <= now
    }

    fn victim(&mut self, owner: Owner, now: Instant) -> usize {
        let mut own_count = 0usize;
        let mut own_oldest: Option<(usize, u64)> = None;
        let mut free: Option<usize> = None;
        let mut rel_oldest: Option<(usize, u64)> = None;
        let mut any_oldest: Option<(usize, u64)> = None;
        let horizon = self.limits.feedback_horizon;
        for (i, slot) in self.entries.iter().enumerate() {
            let Some(e) = slot else {
                free.get_or_insert(i);
                continue;
            };
            if e.record.committed_at.saturating_add(horizon) <= now {
                free.get_or_insert(i);
                continue;
            }
            if any_oldest.is_none_or(|(_, o)| e.order < o) {
                any_oldest = Some((i, e.order));
            }
            if e.released {
                if rel_oldest.is_none_or(|(_, o)| e.order < o) {
                    rel_oldest = Some((i, e.order));
                }
            } else if e.record.evidence.owner == owner {
                own_count += 1;
                if own_oldest.is_none_or(|(_, o)| e.order < o) {
                    own_oldest = Some((i, e.order));
                }
            }
        }
        if own_count >= self.limits.history_per_owner {
            let old_idx = own_oldest.unwrap().0;
            if self.limits.datagram_evidence != 0 && matches!(owner, Owner::Datagram { .. }) {
                self.entries[old_idx].as_mut().unwrap().released = true;
                return free.or(rel_oldest.map(|(i, _)| i)).unwrap_or(old_idx);
            }
            return old_idx;
        }
        free.or(rel_oldest.map(|(i, _)| i))
            .or(any_oldest.map(|(i, _)| i))
            .unwrap()
    }

    pub fn seal(&mut self, ticket: u64, now: Instant, possibly_submitted: bool) -> usize {
        let mut sealed = 0;
        for index in 0..self.pending.len() {
            if self.pending_len == 0 {
                break;
            }
            let Some(p) = self.pending[index].filter(|p| p.ticket == ticket) else {
                continue;
            };
            self.drop_pending(index);
            let Some(evidence) = p.evidence else {
                debug_assert!(false, "sealed reservation without validated evidence");
                continue;
            };
            let slot = self.victim(evidence.owner, now);
            self.order += 1;
            let record = Record { evidence, committed_at: now, possibly_submitted };
            self.next_expiry = self.next_expiry.min(self.expiry(&record));
            self.entries[slot] = Some(Entry { record, order: self.order, released: false });
            sealed += 1;
        }
        sealed
    }

    pub fn expire(&mut self, now: Instant) {
        if now < self.next_expiry {
            return;
        }
        let mut next = Instant::MAX;
        let horizon = self.limits.feedback_horizon;
        for slot in &mut self.entries {
            if let Some(e) = *slot {
                let until = e.record.committed_at.saturating_add(horizon);
                if until <= now {
                    *slot = None;
                } else {
                    next = next.min(until);
                }
            }
        }
        self.next_expiry = next;
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn correlate(&self, now: Instant, quote: &QuoteKey) -> Correlation {
        self.correlate_in(now, quote, None)
    }

    pub fn correlate_in(&self, now: Instant, quote: &QuoteKey, zone: Option<LinkId>) -> Correlation {
        let (mut live, mut released_hits, mut one_owner) = (0usize, 0usize, true);
        #[cfg(any(test, feature = "test-support"))]
        let mut unique = None;
        let mut owner: Option<Entry> = None;
        let mut path: Option<Option<PathId>> = None;
        for entry in self.entries.iter().flatten() {
            if self.expired(&entry.record, now)
                || !evidence_matches(&entry.record.evidence, quote)
                || !zone.is_none_or(|z| entry.record.evidence.link == z)
            {
                continue;
            }
            let p = Some(entry.record.evidence.path);
            path = Some(match path {
                None => p,
                Some(q) if q == p => q,
                Some(_) => None,
            });
            if entry.released {
                released_hits += 1;
                continue;
            }
            live += 1;
            #[cfg(any(test, feature = "test-support"))]
            {
                unique = Some(entry.record);
            }
            let e = entry.record.evidence;
            match owner {
                None => owner = Some(*entry),
                Some(first)
                    if first.record.evidence.owner == e.owner
                        && first.record.evidence.transport == e.transport
                        && matches!(e.transport, Selector::Tcp { .. }) =>
                {
                    if entry.order > first.order {
                        owner = Some(*entry);
                    }
                }
                Some(_) => one_owner = false,
            }
        }
        let matches = live + released_hits;
        Correlation {
            matches,
            summarized: false,
            path: path.flatten().filter(|_| matches != 0),
            #[cfg(any(test, feature = "test-support"))]
            unique: unique.filter(|_| live == 1 && released_hits == 0),
            owner: owner
                .filter(|_| one_owner && released_hits == 0)
                .map(|e| e.record),
            hits: path,
        }
    }

    #[cfg(test)]
    pub fn records(&self) -> impl Iterator<Item = Record> + '_ {
        self.entries.iter().flatten().filter(|e| !e.released).map(|e| e.record)
    }

    #[cfg(test)]
    pub fn pending_count(&self) -> usize {
        self.pending_len
    }

    // Temporary stubs until host-tests merges and scoped.rs is updated.
    #[cfg(test)]
    pub fn discards(&self) -> usize { 0 }
    #[cfg(test)]
    pub fn discard_class(&self, _: core::net::SocketAddr, _: core::net::SocketAddr, _: Option<LinkId>) -> usize { 0 }
}
