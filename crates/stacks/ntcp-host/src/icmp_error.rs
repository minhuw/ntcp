//! Originated ICMP error suppression, Linux-style rate limiting, and message building.

use alloc::vec::Vec;
use core::{hash::Hasher, net::IpAddr};
use ntcp::{Instant, IpMetadata};
use ntcp_icmp::ErrorMessage;
use ntcp_ip6::{Fault, OptionAction};
use ntcp_path::LinkId;

use crate::reassembly::{Arrival, Discard, admissible_source};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IcmpRateLimits {
    pub per_second: u32,
    pub burst: u32,
    pub ipv4_interval_ms: u32,
    pub ipv4_mask: u32,
    pub ipv6_interval_ms: u32,
    pub ipv6_mask: [u128; 2],
    pub destinations: usize,
}

impl Default for IcmpRateLimits {
    fn default() -> Self {
        Self {
            per_second: 1000,
            burst: 50,
            ipv4_interval_ms: 1000,
            ipv4_mask: 0x1818,
            ipv6_interval_ms: 1000,
            ipv6_mask: [!(1 << 2), 0],
            destinations: 256,
        }
    }
}

impl IcmpRateLimits {
    fn limited(&self, ipv6: bool, (kind, code): (u8, u8)) -> bool {
        if ipv6 {
            self.ipv6_mask[usize::from(kind >> 7)] >> (kind & 127) & 1 != 0
        } else {
            kind <= 18 && !(kind == 3 && code == 4) && self.ipv4_mask >> kind & 1 != 0
        }
    }
}

const BURST_FACTOR: u64 = 6;

#[derive(Clone, Copy, Debug)]
struct Peer {
    address: [u8; 16],
    ipv6: bool,
    tokens: u64,
    last: Instant,
}

pub(crate) struct RateLimiter {
    limits: IcmpRateLimits,
    units_per_second: u64,
    key: [u8; 16],
    credit: i64,
    stamp: Option<Instant>,
    debits: u64,
    peers: Vec<Option<Peer>>,
    pub limited_global: u64,
    pub limited_host: u64,
}

impl RateLimiter {
    pub fn new(limits: IcmpRateLimits, units_per_second: u64, key: [u8; 16]) -> Self {
        Self { limits, units_per_second, key, credit: 0, stamp: None, debits: 0, peers: Vec::new(), limited_global: 0, limited_host: 0 }
    }

    #[inline]
    pub fn memory(&self) -> usize {
        self.peers.capacity() * core::mem::size_of::<Option<Peer>>()
    }

    /// What the table of destinations will take, until it is there.
    pub fn growth(&self) -> usize {
        if self.peers.is_empty() { self.limits.destinations * core::mem::size_of::<Option<Peer>>() } else { 0 }
    }

    //= https://www.rfc-editor.org/rfc/rfc4443#section-2.4
    //# (f) Finally, in order to limit the bandwidth and forwarding costs
    //# incurred by originating ICMPv6 error messages, an IPv6 node MUST limit
    //# the rate of ICMPv6 error messages it originates.
    pub fn allow(&mut self, now: Instant, ipv6: bool, kind: (u8, u8), dst: IpAddr, prefix: impl FnOnce() -> u8) -> bool {
        if !self.limits.limited(ipv6, kind) { return true; }
        if !self.shared(now) { self.limited_global += 1; return false; }
        let interval = if ipv6 { self.limits.ipv6_interval_ms } else { self.limits.ipv4_interval_ms };
        let mut timeout = u64::from(interval) * self.units_per_second / 1000;
        if ipv6 {
            let p = prefix();
            if p < 128 { timeout >>= (128 - u32::from(p)) >> 5; }
        }
        if !self.destination(now, dst, timeout) { self.limited_host += 1; return false; }
        let mut h = siphasher::sip::SipHasher13::new_with_key(&self.key);
        h.write(b"icmp debit");
        h.write_u64(self.debits);
        self.debits = self.debits.wrapping_add(1);
        self.credit -= (h.finish() % 3) as i64;
        true
    }

    fn shared(&mut self, now: Instant) -> bool {
        if self.credit > 0 { return true; }
        let sec = self.units_per_second;
        let delta = self.stamp.map_or(sec, |s| now.saturating_sub(s)).min(sec);
        if delta < sec / 50 { return false; }
        let gained = u64::from(self.limits.per_second) * delta / sec;
        if gained == 0 { return false; }
        self.stamp = Some(now);
        self.credit = (self.credit + gained as i64).min(i64::from(self.limits.burst));
        true
    }

    fn destination(&mut self, now: Instant, dst: IpAddr, timeout: u64) -> bool {
        let Some(index) = self.entry(now, dst) else { return true };
        let peer = self.peers[index].as_mut().unwrap();
        let tokens = peer.tokens.saturating_add(now.saturating_sub(peer.last)).min(timeout.saturating_mul(BURST_FACTOR));
        peer.last = peer.last.max(now);
        let ok = tokens >= timeout;
        peer.tokens = if ok { tokens - timeout } else { tokens };
        ok
    }

    fn entry(&mut self, now: Instant, dst: IpAddr) -> Option<usize> {
        let count = self.limits.destinations;
        if count == 0 { return None; }
        if self.peers.is_empty() {
            self.peers.try_reserve_exact(count).ok()?;
            self.peers.resize(count, None);
        }
        let (address, ipv6) = match dst {
            IpAddr::V4(a) => (a.to_ipv6_mapped().octets(), false),
            IpAddr::V6(a) => (a.octets(), true),
        };
        let ways = count.min(4);
        let mut h = siphasher::sip::SipHasher13::new_with_key(&self.key);
        h.write(b"icmp peer");
        h.write_u8(u8::from(ipv6));
        h.write(&address);
        let set = (h.finish() % (count / ways) as u64) as usize * ways;
        let slots = set..set + ways;
        if let Some(i) = slots.clone().find(|&i| self.peers[i].is_some_and(|p| p.address == address && p.ipv6 == ipv6)) {
            return Some(i);
        }
        let full = (u64::from(self.limits.ipv4_interval_ms.max(self.limits.ipv6_interval_ms)) * self.units_per_second / 1000)
            .saturating_mul(BURST_FACTOR);
        let i = slots.clone().find(|&i| self.peers[i].is_none_or(|p| now.saturating_sub(p.last) >= full))?;
        self.peers[i] = Some(Peer { address, ipv6, tokens: 60 * self.units_per_second, last: now });
        Some(i)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReassemblyError {
    TimeExceeded,
    ParameterProblem { code: u8, pointer: u32 },
    ReportedOption { pointer: u32 },
}

impl ReassemblyError {
    //= https://www.rfc-editor.org/rfc/rfc8200#section-4.5
    //# If the length of a fragment, as derived from the fragment packet's
    //# Payload Length field, is not a multiple of 8 octets and the M flag of
    //# that fragment is 1, then that fragment must be discarded and an ICMP
    //# Parameter Problem, Code 0, message should be sent to the source of the
    //# fragment, pointing to the Payload Length field of the fragment packet.
    pub fn for_discard(ipv6: bool, discard: Discard, fragment: usize) -> Option<Self> {
        if !ipv6 { return None; }
        let (code, pointer) = match discard {
            Discard::Misaligned => (0, 4),
            Discard::Oversize => (0, u32::try_from(fragment + 2).ok()?),
            Discard::IncompleteHeader => (3, 0),
            _ => return None,
        };
        Some(Self::ParameterProblem { code, pointer })
    }

    //= https://www.rfc-editor.org/rfc/rfc4443#section-3.4
    //# If an IPv6 node processing a packet finds a problem with a field in the
    //# IPv6 header or extension headers such that it cannot complete processing
    //# the packet, it MUST discard the packet and SHOULD originate an ICMPv6
    //# Parameter Problem message to the packet's source
    //= https://www.rfc-editor.org/rfc/rfc7112#section-5
    //# If a host or intermediate system discards a First Fragment because it
    //# does not satisfy the above-stated requirement and sends an ICMPv6 error
    //# message due to the discard, then the ICMPv6 error message MUST be Type 4
    //# ("Parameter Problem") and MUST use Code 3 ("First Fragment has incomplete
    //# IPv6 Header Chain"). The Pointer field contained by the ICMPv6 Parameter
    //# Problem message MUST be set to zero.
    pub fn for_fault(fault: Fault) -> Option<Self> {
        let (code, pointer) = match fault {
            Fault::Truncated | Fault::Version => return None,
            Fault::Length { pointer } | Fault::SegmentsLeft { pointer } => (0, pointer),
            Fault::MisplacedHopByHop { pointer } => (1, pointer),
            Fault::Option { pointer, action } => match action {
                OptionAction::Discard => return None,
                OptionAction::Report => return Some(Self::ReportedOption { pointer: u32::try_from(pointer).ok()? }),
                OptionAction::ReportUnlessMulticast => (2, pointer),
            },
            Fault::IncompleteChain => (3, 0),
        };
        Some(Self::ParameterProblem { code, pointer: u32::try_from(pointer).ok()? })
    }

    //= https://www.rfc-editor.org/rfc/rfc8200#section-4
    //# If, as a result of processing a header, the destination node is required
    //# to proceed to the next header but the Next Header value in the current
    //# header is unrecognized by the node, it should discard the packet and
    //# send an ICMP Parameter Problem message to the source of the packet, with
    //# an ICMP Code value of 1 ("unrecognized Next Header type encountered")
    //# and the ICMP Pointer field containing the offset of the unrecognized
    //# value within the original packet.
    pub fn unrecognized(selector: usize) -> Option<Self> {
        Some(Self::ParameterProblem { code: 1, pointer: u32::try_from(selector).ok()? })
    }

    pub fn message(self) -> (ErrorMessage, bool) {
        match self {
            Self::TimeExceeded => (ErrorMessage::ReassemblyTimeExceeded, false),
            Self::ParameterProblem { code, pointer } => (ErrorMessage::Ipv6ParameterProblem { code, pointer }, false),
            Self::ReportedOption { pointer } => (ErrorMessage::Ipv6ParameterProblem { code: 2, pointer }, true),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct OriginatedError {
    pub ip: IpMetadata,
    pub link: LinkId,
    pub kind: ErrorMessage,
}

pub(crate) fn originate(
    limiter: &mut RateLimiter,
    now: Instant,
    kind: ErrorMessage,
    multicast_exception: bool,
    arrival: Arrival,
    invoking: &[u8],
    prefix: impl FnOnce(IpMetadata) -> u8,
) -> Option<OriginatedError> {
    let ip = invoking_addresses(invoking)?;
    let allowed = match ip.source { IpAddr::V4(_) => ipv4_allowed(invoking), IpAddr::V6(_) => ipv6_allowed(invoking) };
    if !allowed || (arrival.link_multicast && !multicast_exception) || !admissible_source(ip.source) {
        return None;
    }
    let reply = IpMetadata { source: ip.destination, destination: ip.source };
    let ipv6 = reply.source.is_ipv6();
    let (kt, code, _) = kind.header(ipv6)?;
    if !limiter.allow(now, ipv6, (kt, code), reply.destination, || prefix(reply)) { return None; }
    Some(OriginatedError { ip: reply, link: arrival.link, kind })
}

pub(crate) fn build(error: OriginatedError, invoking: &[u8]) -> Option<Vec<u8>> {
    let (outer, limit) = match error.ip.source {
        IpAddr::V4(_) => (ntcp_ip::IPV4_HEADER, ntcp_icmp::ICMPV4_ERROR_LIMIT),
        IpAddr::V6(_) => (ntcp_ip6::IPV6_HEADER, ntcp_icmp::ICMPV6_ERROR_LIMIT),
    };
    let len = invoking.len().saturating_add(8).min(limit);
    let mut msg = Vec::new();
    msg.try_reserve_exact(len).ok()?;
    msg.resize(len, 0);
    let n = ntcp_icmp::encode_error(error.ip, error.kind, invoking, outer, &mut msg).ok()?;
    msg.truncate(n);
    Some(msg)
}

fn invoking_addresses(b: &[u8]) -> Option<IpMetadata> {
    let addr = |s: &[u8]| Some(if s.len() == 4 { IpAddr::from(<[u8; 4]>::try_from(s).ok()?) } else { IpAddr::from(<[u8; 16]>::try_from(s).ok()?) });
    match b.first()? >> 4 {
        4 => Some(IpMetadata { source: addr(b.get(12..16)?)?, destination: addr(b.get(16..20)?)? }),
        6 => Some(IpMetadata { source: addr(b.get(8..24)?)?, destination: addr(b.get(24..40)?)? }),
        _ => None,
    }
}

//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.2
//# An ICMP error message MUST NOT be sent as the result of
//# receiving:
//#
//# *    an ICMP error message, or
//#
//# *    a datagram destined to an IP broadcast or IP multicast
//#      address, or
//#
//# *    a datagram sent as a link-layer broadcast, or
//#
//# *    a non-initial fragment, or
//#
//# *    a datagram whose source address does not define a single
//#      host -- e.g., a zero address, a loopback address, a
//#      broadcast address, a multicast address, or a Class E
//#      address.
//= https://www.rfc-editor.org/rfc/rfc792#section-1
//# To avoid the infinite regress of messages about messages etc., no ICMP
//# messages are sent about ICMP messages. Also ICMP messages are only sent
//# about errors in handling fragment zero of fragemented datagrams. (Fragment
//# zero has the fragment offeset equal zero).
fn ipv4_allowed(b: &[u8]) -> bool {
    let Some(header) = b.first().map(|v| usize::from(v & 15) * 4) else { return false };
    let (Some(flags), Some(&proto), Some(d)) = (b.get(6..8), b.get(9), b.get(16..20)) else { return false };
    let dst = core::net::Ipv4Addr::new(d[0], d[1], d[2], d[3]);
    if u16::from_be_bytes([flags[0], flags[1]]) & 0x1fff != 0 || dst.is_multicast() || dst.is_broadcast() || dst.is_unspecified() {
        return false;
    }
    match (proto, b.get(header)) {
        (1, Some(&k)) => matches!(k, 0 | 8 | 13..=18),
        (1, None) => false,
        _ => true,
    }
}

//= https://www.rfc-editor.org/rfc/rfc4443#section-2.4
//# (e) An ICMPv6 error message MUST NOT be originated as a result of
//# receiving the following:
//#
//# (e.1) An ICMPv6 error message.
//#
//# (e.2) An ICMPv6 redirect message [IPv6-DISC].
//#
//# (e.3) A packet destined to an IPv6 multicast address. (There are two
//# exceptions to this rule: (1) the Packet Too Big Message (Section 3.2) to
//# allow Path MTU discovery to work for IPv6 multicast, and (2) the Parameter
//# Problem Message, Code 2 (Section 3.4) reporting an unrecognized IPv6 option
//# (see Section 4.2 of [IPv6]) that has the Option Type highest-order two bits
//# set to 10).
//#
//# (e.4) A packet sent as a link-layer multicast (the exceptions from e.3
//# apply to this case, too).
//#
//# (e.5) A packet sent as a link-layer broadcast (the exceptions from e.3
//# apply to this case, too).
//#
//# (e.6) A packet whose source address does not uniquely identify a single
//# node -- e.g., the IPv6 Unspecified Address, an IPv6 multicast address, or
//# an address known by the ICMP message originator to be an IPv6 anycast
//# address.
fn ipv6_allowed(b: &[u8]) -> bool {
    let (Some(dst), Some(pl)) = (b.get(24..40), b.get(4..6)) else { return false };
    if dst[0] == 0xff { return false; }
    let declared = ntcp_ip6::IPV6_HEADER + usize::from(u16::from_be_bytes([pl[0], pl[1]]));
    let (mut kind, mut offset) = (b[6], ntcp_ip6::IPV6_HEADER);
    loop {
        let len = match kind {
            0 | 43 | 60 => match b.get(offset + 1) {
                Some(&n) => (usize::from(n) + 1) * 8,
                None => return false,
            },
            44 => match b.get(offset..offset + 4) {
                Some(f) if u16::from_be_bytes([f[2], f[3]]) & !7 != 0 => return f[0] != 58,
                Some(_) => ntcp_ip6::FRAGMENT_HEADER,
                None => return false,
            },
            58 => return b.get(offset).filter(|_| offset < declared).is_some_and(|&k| k >= 128 && k != 137),
            _ => return true,
        };
        if offset + len > declared { return true; }
        let Some(&next) = b.get(offset) else { return false };
        kind = next;
        offset += len;
    }
}
