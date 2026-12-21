//! Bounded IPv4/IPv6 fragment reassembly engine.

use alloc::{boxed::Box, vec::Vec};
use core::net::IpAddr;
use ntcp::Instant;
use ntcp_path::{LinkId, SourceId};

use crate::{Error, table};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReassemblyLimits {
    pub assemblies: usize,
    pub fragments: usize,
    pub buffered_bytes: usize,
    pub ipv4_datagram: usize,
    pub ipv6_datagram: usize,
    pub ipv4_timeout_seconds: u64,
}

const IPV6_TIMEOUT_SECONDS: u64 = 60;
const IPV4_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;
const MIN_FRAGMENT: usize = 8;
pub(crate) const DESCRIPTOR: usize = core::mem::size_of::<Fragment>();

fn list_capacity(count: usize, limit: usize) -> usize {
    if count == 0 { 0 } else { count.checked_next_power_of_two().unwrap_or(usize::MAX).max(2).min(limit) }
}

impl ReassemblyLimits {
    pub fn enabled(&self) -> bool { self.assemblies != 0 }
    fn family(&self, ipv6: bool) -> (usize, usize, usize) {
        if ipv6 { (self.ipv6_datagram, IPV6_HEADER, ntcp_ip6::FRAGMENT_HEADER) } else { (self.ipv4_datagram, IPV4_HEADER, 0) }
    }

    pub fn datagram_capacity(&self, ipv6: bool) -> Option<usize> {
        if !self.enabled() { return None; }
        let (configured, header, _) = self.family(ipv6);
        let (mut lo, mut hi) = (0, configured.min(self.fragments.saturating_mul(MIN_FRAGMENT).saturating_add(header)));
        while lo < hi {
            let mid = hi - (hi - lo) / 2;
            if self.datagram_charge(mid, ipv6) <= self.buffered_bytes { lo = mid; } else { hi = mid - 1; }
        }
        Some(lo)
    }

    pub fn datagram_charge(&self, datagram: usize, ipv6: bool) -> usize {
        let (_, header, extra) = self.family(ipv6);
        let count = datagram.saturating_sub(header).div_ceil(MIN_FRAGMENT);
        datagram.saturating_add(extra).saturating_add(DESCRIPTOR.saturating_mul(list_capacity(count, self.fragments)))
    }

    pub(crate) fn validate(&self) -> Result<(), Error> {
        if !self.enabled() { return Ok(()); }
        if !(576..=65535).contains(&self.ipv4_datagram)
            || !(1500..=65575).contains(&self.ipv6_datagram)
            || self.ipv4_timeout_seconds == 0
            || self.buffered_bytes > u32::MAX as usize
            || self.datagram_capacity(false).is_none_or(|n| n < 576)
            || self.datagram_capacity(true).is_none_or(|n| n < 1500)
        {
            return Err(Error::Capacity);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReassemblyCounters {
    pub held: u64,
    pub completed: u64,
    pub duplicates: u64,
    pub expired: u64,
    pub retired: u64,
    pub discarded: DiscardCounters,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DiscardCounters {
    pub source: u64,
    pub empty: u64,
    pub misaligned: u64,
    pub oversize: u64,
    pub capacity: u64,
    pub incomplete_header: u64,
    pub late: u64,
    pub rejected: u64,
    pub overlap: u64,
    pub conflict: u64,
    pub contradiction: u64,
    pub options: u64,
    pub ecn: u64,
    pub assemblies: u64,
    pub fragments: u64,
    pub bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Discard {
    Source, Empty, Misaligned, Oversize, Capacity, IncompleteHeader, Late,
    Rejected, Overlap, Conflict, Contradiction, Options, Ecn, Assemblies, Fragments, Bytes,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Arrival {
    pub link: LinkId,
    pub local: SourceId,
    pub link_multicast: bool,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Piece<'a> {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub protocol: u8,
    pub selector: usize,
    pub upper_protocol: u8,
    pub upper: usize,
    pub identification: u32,
    pub offset: u32,
    pub more: bool,
    pub ecn: u8,
    pub header: &'a [u8],
    pub data: &'a [u8],
}

impl<'a> Piece<'a> {
    pub fn ipv4(p: &ntcp_ip::FragmentPacket<'a>) -> Self {
        Self {
            source: p.ip.source, destination: p.ip.destination, protocol: p.protocol,
            identification: u32::from(p.fragmentation.identification), offset: u32::from(p.fragmentation.offset),
            more: p.fragmentation.more_fragments, ecn: p.traffic_class & 3, selector: 0,
            upper_protocol: p.protocol, upper: 0, header: p.header, data: p.payload,
        }
    }
    pub fn ipv6(frame: &'a [u8], chain: &ntcp_ip6::Chain<'a>) -> Option<Self> {
        let f = chain.fragment()?;
        let addr = |b: &[u8]| IpAddr::from(<[u8; 16]>::try_from(b).unwrap());
        Some(Self {
            source: addr(&frame[8..24]), destination: addr(&frame[24..40]),
            protocol: f.next_header, selector: f.selector, upper_protocol: chain.protocol(),
            upper: chain.header_len() - f.data(), identification: f.identification,
            offset: u32::from(f.fragment_offset), more: f.more_fragments, ecn: (frame[1] >> 4) & 3,
            header: &frame[..f.data()], data: &frame[f.data()..],
        })
    }
}

#[derive(Debug)]
pub(crate) enum Input<'a> { Whole, Held, Duplicate, Complete(Reassembled<'a>), Discarded(Discard) }

#[derive(Debug)]
pub(crate) struct Reassembled<'a> {
    pub packet: &'a [u8],
    pub arrival: Arrival,
    #[cfg_attr(not(test), allow(dead_code))]
    pub first_header: &'a [u8],
    #[cfg_attr(not(test), allow(dead_code))]
    pub first_data: usize,
}

#[derive(Debug)]
pub(crate) struct Expired<'a> {
    pub arrival: Arrival,
    pub first_fragment: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Key { source: IpAddr, destination: IpAddr, zone: Option<LinkId>, protocol: Option<u8>, identification: u32 }
impl Key {
    fn new(arrival: Arrival, source: IpAddr, destination: IpAddr, protocol: Option<u8>, identification: u32) -> Self {
        let ll = |a| matches!(a, IpAddr::V6(v) if v.is_unicast_link_local());
        Self { source, destination, zone: (ll(source) || ll(destination)).then_some(arrival.link), protocol, identification }
    }
}

#[derive(Clone, Copy, Debug)]
struct First { header_len: usize, protocol: u8, selector: usize, arrival: Arrival }

#[derive(Clone, Copy, Debug)]
struct Slot {
    key: Key,
    rejected: bool,
    deadline: Instant,
    arrival: Arrival,
    first: Option<First>,
    final_len: Option<u32>,
    ecn: u8,
    copied: [u8; 40],
    copied_len: Option<u8>,
    charged: usize,
}

#[derive(Clone, Debug)]
struct Fragment { offset: u32, header: u32, last: bool, bytes: Box<[u8]> }
impl Fragment {
    fn len(&self) -> u32 { (self.bytes.len() - self.header as usize) as u32 }
    fn end(&self) -> u32 { self.offset + self.len() }
    fn data(&self) -> &[u8] { &self.bytes[self.header as usize..] }
}

pub(crate) struct Reassembly {
    limits: ReassemblyLimits,
    capacity: [usize; 2],
    units_per_second: u64,
    slots: Vec<Option<Slot>>,
    held: Vec<Vec<Fragment>>,
    charged: usize,
    occupied: usize,
    output: Vec<u8>,
    retained: Box<[u8]>,
    counters: ReassemblyCounters,
    abandoned: usize,
}

impl Reassembly {
    pub fn new(limits: ReassemblyLimits, units_per_second: u64) -> Result<Self, Error> {
        limits.validate()?;
        let capacity = [limits.datagram_capacity(false).unwrap_or(0), limits.datagram_capacity(true).unwrap_or(0)];
        Ok(Self {
            limits, capacity, units_per_second,
            slots: table(limits.assemblies, None)?,
            held: table(limits.assemblies, Vec::new())?,
            charged: 0, occupied: 0,
            output: table(capacity[0].max(capacity[1]), 0)?,
            retained: Box::default(), abandoned: 0,
            counters: ReassemblyCounters::default(),
        })
    }

    pub fn limits(&self) -> ReassemblyLimits { self.limits }
    pub fn counters(&self) -> ReassemblyCounters { self.counters }
    #[cfg(test)]
    pub fn assemblies(&self) -> usize { let n = self.slots.iter().flatten().count(); assert_eq!(n, self.occupied); n }
    #[cfg(test)]
    pub fn buffered(&self) -> usize {
        let octets: usize = self.held.iter().flatten().map(|f| f.bytes.len()).sum();
        let lists: usize = self.held.iter().map(|h| h.capacity() * DESCRIPTOR).sum();
        assert_eq!(octets + lists, self.charged);
        octets
    }

    fn lifetime(&self, ipv6: bool) -> Instant {
        (if ipv6 { IPV6_TIMEOUT_SECONDS } else { self.limits.ipv4_timeout_seconds }).saturating_mul(self.units_per_second)
    }

    pub fn input<'s>(&'s mut self, now: Instant, arrival: Arrival, piece: Piece<'_>) -> Input<'s> {
        self.retained = Box::default();
        let res = self.admit(now, arrival, piece);
        match &res {
            Ok(Admitted::Whole) => {}
            Ok(Admitted::Held) => self.counters.held += 1,
            Ok(Admitted::Duplicate) => self.counters.duplicates += 1,
            Ok(Admitted::Complete(_)) => self.counters.completed += 1,
            Err(discard) => {
                let d = &mut self.counters.discarded;
                *match discard {
                    Discard::Source => &mut d.source, Discard::Empty => &mut d.empty,
                    Discard::Misaligned => &mut d.misaligned, Discard::Oversize => &mut d.oversize,
                    Discard::Capacity => &mut d.capacity, Discard::IncompleteHeader => &mut d.incomplete_header,
                    Discard::Late => &mut d.late, Discard::Rejected => &mut d.rejected,
                    Discard::Overlap => &mut d.overlap, Discard::Conflict => &mut d.conflict,
                    Discard::Contradiction => &mut d.contradiction, Discard::Options => &mut d.options,
                    Discard::Ecn => &mut d.ecn, Discard::Assemblies => &mut d.assemblies,
                    Discard::Fragments => &mut d.fragments, Discard::Bytes => &mut d.bytes,
                } += 1;
            }
        }
        match res {
            Ok(Admitted::Whole) => Input::Whole,
            Ok(Admitted::Held) => Input::Held,
            Ok(Admitted::Duplicate) => Input::Duplicate,
            Ok(Admitted::Complete(c)) => Input::Complete(Reassembled {
                packet: &self.output[..c.len], arrival: c.arrival,
                first_header: &self.retained[..c.first_header_len], first_data: c.first_data,
            }),
            Err(d) => Input::Discarded(d),
        }
    }

    pub fn rejects(&mut self, now: Instant, arrival: Arrival, source: IpAddr, destination: IpAddr, id: u32) -> bool {
        let marked = self.marked(now, Key::new(arrival, source, destination, None, id));
        if marked { self.counters.discarded.rejected += 1; }
        marked
    }

    fn marked(&self, now: Instant, key: Key) -> bool {
        self.slots.iter().flatten().any(|s| s.rejected && s.key == key && now < s.deadline)
    }

    //= https://www.rfc-editor.org/rfc/rfc791#section-3.2
    //# The internet identification field (ID) is used together with the source
    //# and destination address, and the protocol fields, to identify datagram
    //# fragments for reassembly. The More Fragments flag bit (MF) is set if the
    //# datagram is not the last fragment. The Fragment Offset field identifies
    //# the fragment location, relative to the beginning of the original
    //# unfragmented datagram. Fragments are counted in units of 8 octets.
    //= https://www.rfc-editor.org/rfc/rfc8200#section-4.5
    //# If the length and offset of a fragment are such that the Payload Length
    //# of the packet reassembled from that fragment would exceed 65,535 octets,
    //# then that fragment must be discarded
    //= https://www.rfc-editor.org/rfc/rfc8200#section-4.5
    //# If any of the fragments being reassembled overlap with any other
    //# fragments being reassembled for the same packet, reassembly of that
    //# packet must be abandoned and all the fragments that have been received
    //# for that packet must be discarded, and no ICMP error messages should be
    //# sent.
    //= https://www.rfc-editor.org/rfc/rfc5722#section-4
    //# When reassembling an IPv6 datagram, if one or more its constituent
    //# fragments is determined to be an overlapping fragment, the entire
    //# datagram (and any constituent fragments, including those not yet
    //# received) MUST be silently discarded.
    //= https://www.rfc-editor.org/rfc/rfc6946#section-4
    //# A host that receives an IPv6 packet that includes a Fragment Header with
    //# the "Fragment Offset" equal to 0 and the "M" flag equal to 0 MUST process
    //# that packet in isolation from any other packets/fragments, even if such
    //# packets/fragments contain the same set {IPv6 Source Address, IPv6
    //# Destination Address, Fragment Identification}.
    fn admit(&mut self, now: Instant, arrival: Arrival, p: Piece<'_>) -> Result<Admitted, Discard> {
        let ipv6 = p.source.is_ipv6();
        if p.offset == 0 && !p.more { return Ok(Admitted::Whole); }
        if !admissible_source(p.source) { return Err(Discard::Source); }
        if !self.limits.enabled() { return Err(Discard::Assemblies); }
        let key = Key::new(arrival, p.source, p.destination, (!ipv6).then_some(p.protocol), p.identification);
        if self.marked(now, key) { return Err(Discard::Rejected); }
        let len = u32::try_from(p.data.len()).map_err(|_| Discard::Oversize)?;
        if p.more && len == 0 { return Err(Discard::Empty); }
        if p.more && len % 8 != 0 { return Err(Discard::Misaligned); }
        let end = p.offset.checked_add(len).ok_or(Discard::Oversize)?;
        let base = if ipv6 {
            self.slots.iter().flatten().find(|s| s.key == key).and_then(|s| s.first)
                .map_or(p.header.len(), |f| f.header_len) - ntcp_ip6::FRAGMENT_HEADER
        } else { IPV4_HEADER };
        if (ipv6 && base - IPV6_HEADER + end as usize > 65535) || (!ipv6 && end as usize + IPV4_HEADER > 65535) {
            return Err(Discard::Oversize);
        }
        if end as usize + base > self.capacity[usize::from(ipv6)] { return Err(Discard::Capacity); }
        if ipv6 && p.offset == 0 && !upper_layer_complete(p.upper_protocol, &p.data[p.upper..]) {
            return Err(Discard::IncompleteHeader);
        }
        let copied = if ipv6 { None } else {
            let mut buf = [0; 40];
            let n = ntcp::copied_fragment_options(&p.header[IPV4_HEADER..], &mut buf).map_err(|_| Discard::Options)?;
            Some((buf, n as u8))
        };
        let found = self.slots.iter().position(|s| s.is_some_and(|s| s.key == key));
        let index = match found {
            Some(i) => {
                if self.slots[i].as_ref().unwrap().deadline <= now { return Err(Discard::Late); }
                i
            }
            None => {
                let i = self.slots.iter().position(Option::is_none).ok_or(Discard::Assemblies)?;
                self.occupied += 1;
                self.slots[i] = Some(Slot {
                    key, rejected: false, deadline: now.saturating_add(self.lifetime(ipv6)),
                    arrival, first: None, final_len: None, ecn: 0, copied: [0; 40], copied_len: None, charged: 0,
                });
                i
            }
        };
        let outcome = self.add(index, arrival, p, end, copied);
        if found.is_none() && let Some(s) = self.slots[index] && self.held[index].is_empty() && !s.rejected {
            self.slots[index] = None;
            self.occupied -= 1;
        }
        outcome
    }

    fn add(&mut self, index: usize, arrival: Arrival, p: Piece<'_>, end: u32, copied: Option<([u8; 40], u8)>) -> Result<Admitted, Discard> {
        let ipv6 = p.source.is_ipv6();
        let mut slot = self.slots[index].unwrap();
        if let Some((buf, len)) = copied {
            match slot.copied_len {
                None => { slot.copied = buf; slot.copied_len = Some(len); }
                Some(r) if !same_copied(&slot.copied[..usize::from(r)], &buf[..usize::from(len)]) => {
                    self.abandon(index);
                    return Err(Discard::Options);
                }
                Some(_) => {}
            }
        }
        slot.ecn |= 1 << p.ecn;
        let held = &self.held[index];
        let max_end = held.iter().map(Fragment::end).max().unwrap_or(0);
        let verdict = held.iter().filter(|d| d.offset < end && p.offset < d.end()).find_map(|d| {
            let s = d.data();
            if d.offset == p.offset && s.len() == p.data.len() && d.last != p.more && s == p.data {
                return Some(Ok(Admitted::Duplicate));
            }
            if ipv6 { return Some(Err(Discard::Overlap)); }
            let (from, to) = (d.offset.max(p.offset), d.end().min(end));
            (p.data[(from - p.offset) as usize..(to - p.offset) as usize] != s[(from - d.offset) as usize..(to - d.offset) as usize])
                .then_some(Err(Discard::Conflict))
        });
        match verdict {
            Some(Ok(dup)) => { self.slots[index] = Some(slot); return Ok(dup); }
            Some(Err(Discard::Overlap)) => { self.slots[index].as_mut().unwrap().rejected = true; self.abandon(index); return Err(Discard::Overlap); }
            Some(Err(d)) => { self.abandon(index); return Err(d); }
            None => {}
        }
        let contra = if p.more { slot.final_len.is_some_and(|f| end >= f) }
            else { slot.final_len.is_some_and(|f| f != end) || held.iter().any(|d| d.end() > end || (!d.last && d.end() >= end)) };
        if contra { self.abandon(index); return Err(Discard::Contradiction); }
        let zero = p.offset == 0 && slot.first.is_none();
        let header_len = if zero { p.header.len() } else { 0 };
        let stored = if ipv6 { ntcp_ip6::FRAGMENT_HEADER } else { 0 };
        let header = match slot.first {
            Some(f) => f.header_len - stored,
            None if zero => header_len - stored,
            None if ipv6 => IPV6_HEADER,
            None => IPV4_HEADER,
        };
        let extent = max_end.max(end) as usize;
        let refused = if ipv6 && header - IPV6_HEADER + extent > 65535 { Some(if zero { Discard::Contradiction } else { Discard::Oversize }) }
            else if header + extent > self.capacity[usize::from(ipv6)] { Some(Discard::Capacity) }
            else { None };
        if let Some(d) = refused {
            if zero { self.abandon(index); } else { self.slots[index] = Some(slot); }
            return Err(d);
        }
        let held = &mut self.held[index];
        if held.len() == self.limits.fragments { self.slots[index] = Some(slot); return Err(Discard::Fragments); }
        let list = list_capacity(held.len() + 1, self.limits.fragments).max(held.capacity());
        let charge = header_len + p.data.len() + (list - held.capacity()) * DESCRIPTOR;
        let Some(bytes) = (self.charged + charge <= self.limits.buffered_bytes)
            .then(|| copy(&p.header[..header_len], p.data)).flatten()
            .filter(|_| held.try_reserve_exact(list - held.len()).is_ok())
        else { self.slots[index] = Some(slot); return Err(Discard::Bytes); };
        let pos = held.partition_point(|d| d.offset <= p.offset);
        held.insert(pos, Fragment { offset: p.offset, header: header_len as u32, last: !p.more, bytes });
        self.charged += charge;
        slot.charged += charge;
        if !p.more { slot.final_len = Some(end); }
        if zero { slot.first = Some(First { header_len, protocol: p.protocol, selector: p.selector, arrival }); }
        self.slots[index] = Some(slot);
        self.complete(index)
    }

    fn complete(&mut self, index: usize) -> Result<Admitted, Discard> {
        let slot = self.slots[index].unwrap();
        let (Some(first), Some(final_len)) = (slot.first, slot.final_len) else { return Ok(Admitted::Held) };
        let held = &self.held[index];
        let mut covered = 0;
        for d in held {
            if d.offset > covered { return Ok(Admitted::Held); }
            covered = covered.max(d.end());
        }
        if covered < final_len { return Ok(Admitted::Held); }
        let Some(ecn) = ecn_result(slot.ecn) else {
            self.abandon(index);
            self.abandoned -= 1;
            return Err(Discard::Ecn);
        };
        let ipv6 = slot.key.source.is_ipv6();
        let zero = &held[0];
        let header = if ipv6 { first.header_len - ntcp_ip6::FRAGMENT_HEADER } else { first.header_len };
        let len = header + final_len as usize;
        let out = &mut self.output[..len];
        out[..header].copy_from_slice(&zero.bytes[..header]);
        for d in held { out[header + d.offset as usize..][..d.data().len()].copy_from_slice(d.data()); }
        if ipv6 {
            out[4..6].copy_from_slice(&((len - IPV6_HEADER) as u16).to_be_bytes());
            out[first.selector] = first.protocol;
            out[1] = (out[1] & !0x30) | (ecn << 4);
        } else {
            out[1] = (out[1] & !3) | ecn;
            out[2..4].copy_from_slice(&(len as u16).to_be_bytes());
            out[6] &= 0x40;
            out[7] = 0;
            out[10..12].fill(0);
            let csum = ntcp_ip_common::checksum(&out[..header]);
            out[10..12].copy_from_slice(&csum.to_be_bytes());
        }
        let first_data = zero.len() as usize;
        self.retained = core::mem::take(&mut self.held[index]).swap_remove(0).bytes;
        self.release(index);
        Ok(Admitted::Complete(Completion { len, arrival: first.arrival, first_header_len: first.header_len, first_data }))
    }

    fn abandon(&mut self, index: usize) { self.abandoned += self.held[index].len(); self.release(index); }
    pub(crate) fn take_abandoned(&mut self) -> usize { core::mem::take(&mut self.abandoned) }

    fn release(&mut self, index: usize) {
        let slot = self.slots[index].as_mut().unwrap();
        self.charged -= slot.charged;
        (slot.charged, slot.first, slot.final_len) = (0, None, None);
        self.held[index] = Vec::new();
        if !slot.rejected { self.slots[index] = None; self.occupied -= 1; }
    }

    //= https://www.rfc-editor.org/rfc/rfc8200#section-4.5
    //# If insufficient fragments are received to complete reassembly of a
    //# packet within 60 seconds of the reception of the first-arriving fragment
    //# of that packet, reassembly of that packet must be abandoned and all the
    //# fragments that have been received for that packet must be discarded. If
    //# the first fragment (i.e., the one with a Fragment Offset of zero) has
    //# been received, an ICMP Time Exceeded -- Fragment Reassembly Time
    //# Exceeded message should be sent to the source of that fragment.
    pub fn expire(&mut self, now: Instant, mut live: impl FnMut(LinkId, SourceId) -> bool, mut expired: impl FnMut(Expired<'_>)) -> (usize, usize) {
        let (mut timed_out, mut retired) = (0, 0);
        if self.occupied == 0 { return (0, 0); }
        for i in 0..self.slots.len() {
            let Some(slot) = self.slots[i] else { continue };
            if !live(slot.arrival.link, slot.arrival.local) {
                self.counters.retired += 1;
                retired += self.held[i].len();
            } else if slot.deadline <= now {
                self.counters.expired += 1;
                timed_out += self.held[i].len();
                if let Some(first) = slot.first { expired(Expired { arrival: first.arrival, first_fragment: &self.held[i][0].bytes }); }
            } else { continue; }
            self.slots[i].as_mut().unwrap().rejected = false;
            self.release(i);
        }
        (timed_out, retired)
    }

    pub fn holds(&self) -> bool { self.occupied != 0 }
    pub fn next_deadline(&self) -> Option<Instant> {
        (self.occupied != 0).then(|| self.slots.iter().flatten().map(|s| s.deadline).min()).flatten()
    }
}

enum Admitted { Whole, Held, Duplicate, Complete(Completion) }
struct Completion { len: usize, arrival: Arrival, first_header_len: usize, first_data: usize }

fn copy(header: &[u8], data: &[u8]) -> Option<Box<[u8]>> {
    let mut b = Vec::new();
    b.try_reserve_exact(header.len() + data.len()).ok()?;
    b.extend_from_slice(header);
    b.extend_from_slice(data);
    Some(b.into_boxed_slice())
}

const NOT_ECT: u8 = 1 << 0;
const CE: u8 = 1 << 3;
const ECT1: u8 = 1 << 1;

//= https://www.rfc-editor.org/rfc/rfc3168#section-5.3
//= reason=The Host reassembly engine records the ECN codepoint of every validated fragment of a datagram, including exact duplicates (evaluated before duplicate elimination) and fragments refused for space, and at completion applies one published table: identical codepoints are kept unchanged; CE with any Not-ECT fragment drops the datagram instead of reassembling it; CE with ECT(0)/ECT(1) fragments only yields CE; ECT(0) with ECT(1) yields ECT(0); ECT with Not-ECT yields Not-ECT. Other drops are the engine's validation and resource discards. Host::receive routes every received fragment through this engine before demultiplexing.
//# Reassembly of a fragmented packet MUST NOT lose indications of
//# congestion.
//= https://www.rfc-editor.org/rfc/rfc3168#section-5.3
//= reason=The Host reassembly engine records the ECN codepoint of every validated fragment of a datagram, including exact duplicates (evaluated before duplicate elimination) and fragments refused for space, and at completion applies one published table: identical codepoints are kept unchanged; CE with any Not-ECT fragment drops the datagram instead of reassembling it; CE with ECT(0)/ECT(1) fragments only yields CE; ECT(0) with ECT(1) yields ECT(0); ECT with Not-ECT yields Not-ECT. Other drops are the engine's validation and resource discards. Host::receive routes every received fragment through this engine before demultiplexing.
//# In other words, if any fragment of an IP packet to be
//# reassembled has the CE codepoint set, then one of two actions MUST be
//# taken:
//= https://www.rfc-editor.org/rfc/rfc3168#section-5.3
//= reason=The Host reassembly engine records the ECN codepoint of every validated fragment of a datagram, including exact duplicates (evaluated before duplicate elimination) and fragments refused for space, and at completion applies one published table: identical codepoints are kept unchanged; CE with any Not-ECT fragment drops the datagram instead of reassembling it; CE with ECT(0)/ECT(1) fragments only yields CE; ECT(0) with ECT(1) yields ECT(0); ECT with Not-ECT yields Not-ECT. Other drops are the engine's validation and resource discards. Host::receive routes every received fragment through this engine before demultiplexing.
//# However, this
//# MUST NOT occur if any of the other fragments contributing to
//# this reassembly carries the Not-ECT codepoint.
//= https://www.rfc-editor.org/rfc/rfc3168#section-5.3
//= reason=The Host reassembly engine records the ECN codepoint of every validated fragment of a datagram, including exact duplicates (evaluated before duplicate elimination) and fragments refused for space, and at completion applies one published table: identical codepoints are kept unchanged; CE with any Not-ECT fragment drops the datagram instead of reassembling it; CE with ECT(0)/ECT(1) fragments only yields CE; ECT(0) with ECT(1) yields ECT(0); ECT with Not-ECT yields Not-ECT. Other drops are the engine's validation and resource discards. Host::receive routes every received fragment through this engine before demultiplexing.
//# If both actions are applicable, either MAY be chosen.
//= https://www.rfc-editor.org/rfc/rfc3168#section-5.3
//= reason=The Host reassembly engine records the ECN codepoint of every validated fragment of a datagram, including exact duplicates (evaluated before duplicate elimination) and fragments refused for space, and at completion applies one published table: identical codepoints are kept unchanged; CE with any Not-ECT fragment drops the datagram instead of reassembling it; CE with ECT(0)/ECT(1) fragments only yields CE; ECT(0) with ECT(1) yields ECT(0); ECT with Not-ECT yields Not-ECT. Other drops are the engine's validation and resource discards. Host::receive routes every received fragment through this engine before demultiplexing.
//# Reassembly of
//# a fragmented packet MUST NOT change the ECN codepoint when all of the
//# fragments carry the same codepoint.
//= https://www.rfc-editor.org/rfc/rfc3168#section-5.3
//= reason=The Host reassembly engine records the ECN codepoint of every validated fragment of a datagram, including exact duplicates (evaluated before duplicate elimination) and fragments refused for space, and at completion applies one published table: identical codepoints are kept unchanged; CE with any Not-ECT fragment drops the datagram instead of reassembling it; CE with ECT(0)/ECT(1) fragments only yields CE; ECT(0) with ECT(1) yields ECT(0); ECT with Not-ECT yields Not-ECT. Other drops are the engine's validation and resource discards. Host::receive routes every received fragment through this engine before demultiplexing.
//# * The packet is dropped, instead of being reassembled, for any other reason.

//= https://www.rfc-editor.org/rfc/rfc3168#section-5.3
//# * Set the CE codepoint on the reassembled packet.
pub(crate) fn ecn_result(seen: u8) -> Option<u8> {
    if seen & CE != 0 { return (seen & NOT_ECT == 0).then_some(3); }
    if seen & NOT_ECT != 0 { return Some(0); }
    Some(if seen == ECT1 { 1 } else { 2 })
}

fn upper_layer_complete(proto: u8, data: &[u8]) -> bool {
    match proto {
        6 => data.len() >= 20 && data.len() >= usize::from(data[12] >> 4) * 4,
        17 | 58 => data.len() >= 8,
        _ => true,
    }
}

//= https://www.rfc-editor.org/rfc/rfc4291#section-2.5.2
//# The address 0:0:0:0:0:0:0:0 is called the unspecified address. It must
//# never be assigned to any node. It indicates the absence of an address.
pub(crate) fn admissible_source(source: IpAddr) -> bool {
    match source {
        IpAddr::V4(a) => !(a.is_unspecified() || a.is_broadcast() || a.is_multicast() || a.is_loopback() || a.octets()[0] == 0 || a.octets()[0] >= 240),
        IpAddr::V6(a) => !(a.is_unspecified() || a.is_multicast() || a.is_loopback()),
    }
}

fn same_copied(a: &[u8], b: &[u8]) -> bool {
    let (mut i, mut j) = (0, 0);
    loop {
        let (x, y) = (a.get(i).copied().unwrap_or(0), b.get(j).copied().unwrap_or(0));
        if x == 0 || y == 0 { return x == y; }
        let (Some(&lx), Some(&ly)) = (a.get(i + 1), b.get(j + 1)) else { return false };
        let (lx, ly) = (usize::from(lx), usize::from(ly));
        if x != y || lx != ly || i + lx > a.len() || j + ly > b.len() { return false; }
        if !matches!(x, 131 | 137) && a[i..i + lx] != b[j..j + ly] { return false; }
        (i, j) = (i + lx, j + ly);
    }
}
