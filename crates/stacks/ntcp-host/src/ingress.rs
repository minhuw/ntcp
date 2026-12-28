//! Physical input pipeline and Host-originated ICMP output.

use alloc::vec::Vec;
use core::net::IpAddr;
use ntcp::{
    DropReason, EncodedIpv4Options, InputDisposition, Instant, IpMetadata, Ipv4Options,
    Ipv4Timestamp, Ipv4TimestampProvider, RxPacketMetadata,
};
use ntcp_icmp::{EchoKind, ErrorMessage};
use ntcp_path::{Dscp, LinkId, PathStatus, ScopedAddress, SourceId};

use crate::emitter::{DatagramError, Plan, header_len};
use crate::icmp_error::{RateLimiter, ReassemblyError, build, originate};
use crate::ident::IdentifierBackpressure;
use crate::reassembly::{Arrival, Input, Piece, admissible_source};
use crate::{BackendOutcome, Error, Host, IcmpDispatch, IcmpOutcome, IngressContext, UdpEgress};

trait PlainIngressFamily: Copy + Eq + Into<IpAddr> {
    type Limit: Copy;
    const MAX_LRO: usize;
    fn cached(host: &Host) -> Option<crate::PlainIngress<Self, Self::Limit>>;
    fn store_cache(host: &mut Host, entry: crate::PlainIngress<Self, Self::Limit>);
    fn from_port(
        link: LinkId,
        address: Self,
        revision: u64,
        port: crate::ReceiveCapabilities,
    ) -> crate::PlainIngress<Self, Self::Limit>;
    fn limit_usize(limit: Self::Limit) -> usize;
    fn refused_drop(port: crate::ReceiveCapabilities) -> Option<DropReason>;
}

impl PlainIngressFamily for core::net::Ipv4Addr {
    type Limit = u16;
    const MAX_LRO: usize = u16::MAX as usize;
    #[inline]
    fn cached(host: &Host) -> Option<crate::PlainIngress<Self, Self::Limit>> {
        host.plain_ingress
    }
    #[inline]
    fn store_cache(host: &mut Host, entry: crate::PlainIngress<Self, Self::Limit>) {
        host.plain_ingress = Some(entry);
    }
    #[inline]
    fn from_port(
        link: LinkId,
        address: Self,
        revision: u64,
        port: crate::ReceiveCapabilities,
    ) -> crate::PlainIngress<Self, Self::Limit> {
        crate::PlainIngress {
            link,
            revision,
            address,
            max_ip_packet: port.max_ip_packet.min(u16::MAX as usize) as u16,
            max_lro_packet: if port.gro { u16::MAX } else { 0 },
        }
    }
    #[inline]
    fn limit_usize(limit: Self::Limit) -> usize {
        usize::from(limit)
    }
    #[inline]
    fn refused_drop(port: crate::ReceiveCapabilities) -> Option<DropReason> {
        port.ipv4.source_routes().is_none().then_some(DropReason::UnhandledProto)
    }
}

impl PlainIngressFamily for core::net::Ipv6Addr {
    type Limit = u32;
    const MAX_LRO: usize = ntcp_ip6::IPV6_HEADER + u16::MAX as usize;
    #[inline]
    fn cached(host: &Host) -> Option<crate::PlainIngress<Self, Self::Limit>> {
        host.plain_ingress6
    }
    #[inline]
    fn store_cache(host: &mut Host, entry: crate::PlainIngress<Self, Self::Limit>) {
        host.plain_ingress6 = Some(entry);
    }
    #[inline]
    fn from_port(
        link: LinkId,
        address: Self,
        revision: u64,
        port: crate::ReceiveCapabilities,
    ) -> crate::PlainIngress<Self, Self::Limit> {
        crate::PlainIngress {
            link,
            revision,
            address,
            max_ip_packet: port.max_ip_packet.min(u32::MAX as usize) as u32,
            max_lro_packet: if port.gro { Self::MAX_LRO as u32 } else { 0 },
        }
    }
    #[inline]
    fn limit_usize(limit: Self::Limit) -> usize {
        limit as usize
    }
    #[inline]
    fn refused_drop(port: crate::ReceiveCapabilities) -> Option<DropReason> {
        (port.ipv6 == crate::Ipv6Receive::Disabled).then_some(DropReason::Ipv6Disabled)
    }
}

/// Storage for ICMP messages this Host originates.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IcmpOutputLimits {
    pub messages: usize,
    pub message_bytes: usize,
    pub hop_limit: u8,
}

impl IcmpOutputLimits {
    /// Fixed queue storage held with no messages queued.
    #[inline]
    pub fn queue_bytes(&self) -> usize {
        self.messages * (core::mem::size_of::<Option<Queued>>() + core::mem::size_of::<Vec<u8>>())
    }
    fn validate(&self) -> Result<(), Error> {
        if self.messages != 0
            && (self.hop_limit == 0
                || !(ntcp_icmp::ICMPV6_ERROR_LIMIT..=usize::from(u16::MAX))
                    .contains(&self.message_bytes))
        {
            return Err(Error::Capacity);
        }
        Ok(())
    }
}

/// Add the transient path client needed by `Host::icmp_output` to limits from `managed_limits`.
pub fn managed_icmp_output_limits(
    paths: ntcp_path::Limits,
    limits: crate::Limits,
    icmp_output: IcmpOutputLimits,
) -> Result<(ntcp_path::Limits, crate::Limits), Error> {
    let n = usize::from(icmp_output.messages != 0);
    let add = |a: usize| a.checked_add(n).ok_or(Error::Capacity);
    Ok((
        ntcp_path::Limits { paths: add(paths.paths)?, clients: add(paths.clients)?, ..paths },
        crate::Limits { icmp_output, ..limits },
    ))
}

/// Counters for Host-originated ICMP messages.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IcmpOutputCounters {
    pub echo_replies: u64,
    pub errors: u64,
    pub dropped: u64,
    pub unauthorized_routes: u64,
    pub unsent: u64,
    pub rate_limited_global: u64,
    pub rate_limited_host: u64,
}

/// Disposition of an Echo Request addressed to this Host.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EchoDisposition {
    Queued,
    Dropped,
    UnauthorizedRoute,
}

#[derive(Clone, Copy, Debug)]
struct Queued {
    ip: IpMetadata,
    link: LinkId,
    len: usize,
    options: Option<EncodedIpv4Options>,
    error: Option<ErrorMessage>,
    arrival: u64,
    held: bool,
}

pub(crate) struct IcmpOutput {
    limits: IcmpOutputLimits,
    /// How many more messages may be queued. `usize::MAX` for a holder that doesn't count their memory.
    allowed: usize,
    entries: Vec<Option<Queued>>,
    messages: Vec<Vec<u8>>,
    held: usize,
    head: usize,
    len: usize,
    arrivals: u64,
    counters: IcmpOutputCounters,
}

impl IcmpOutput {
    pub fn hop_limit(&self) -> u8 {
        self.limits.hop_limit
    }
    pub fn new(limits: IcmpOutputLimits) -> Result<Self, Error> {
        limits.validate()?;
        Ok(Self {
            limits,
            allowed: usize::MAX,
            entries: crate::table(limits.messages, None)?,
            messages: crate::table(limits.messages, Vec::new())?,
            held: 0,
            head: 0,
            len: 0,
            arrivals: 0,
            counters: IcmpOutputCounters::default(),
        })
    }
    #[inline]
    pub fn memory(&self) -> usize {
        self.limits.queue_bytes() + self.held
    }
    fn displaced(&self) -> Option<usize> {
        let n = self.limits.messages;
        if self.len != n {
            return None;
        }
        (0..n)
            .map(|i| (self.head + i) % n)
            .filter_map(|idx| self.entries[idx].filter(|q| q.held).map(|q| (idx, q.arrival)))
            .min_by_key(|&(_, arrival)| arrival)
            .map(|(idx, _)| idx)
    }
    fn room(&mut self) -> bool {
        if self.allowed != 0 && (self.len < self.limits.messages || self.displaced().is_some()) {
            return true;
        }
        self.counters.dropped += 1;
        false
    }
    #[must_use]
    fn push(
        &mut self,
        ip: IpMetadata,
        link: LinkId,
        message: Vec<u8>,
        options: Option<EncodedIpv4Options>,
        error: Option<ErrorMessage>,
    ) -> Option<IpMetadata> {
        self.allowed -= usize::from(self.allowed != usize::MAX);
        let n = self.limits.messages;
        let queued = Queued {
            ip,
            link,
            len: message.len(),
            options,
            error,
            arrival: self.arrivals,
            held: false,
        };
        self.arrivals = self.arrivals.saturating_add(1);
        if self.len < n {
            let idx = (self.head + self.len) % n;
            self.entries[idx] = Some(queued);
            self.store(idx, message);
            self.len += 1;
            return None;
        }
        let mut idx = self.displaced()?;
        self.counters.unsent += 1;
        let displaced = self.entries[idx].map(|q| q.ip);
        self.entries[idx] = Some(queued);
        self.store(idx, message);
        let tail = (self.head + n - 1) % n;
        while idx != tail {
            let next = (idx + 1) % n;
            self.swap(idx, next);
            idx = next;
        }
        displaced
    }
    fn store(&mut self, idx: usize, message: Vec<u8>) {
        self.held += message.capacity();
        let old = core::mem::replace(&mut self.messages[idx], message);
        self.held -= old.capacity();
    }
    fn swap(&mut self, a: usize, b: usize) {
        self.messages.swap(a, b);
        self.entries.swap(a, b);
    }
    fn hold(&mut self) {
        if let Some(q) = self.entries.get_mut(self.head).and_then(Option::as_mut) {
            q.held = true;
        }
    }
    fn front(&self) -> Option<(Queued, &[u8])> {
        (self.len != 0).then(|| Some((self.entries[self.head]?, self.messages[self.head].as_slice()))).flatten()
    }
    fn queued(&self) -> impl Iterator<Item = Queued> + '_ {
        (0..self.len).filter_map(|i| self.entries[(self.head + i) % self.limits.messages])
    }
    fn pop(&mut self) {
        self.entries[self.head] = None;
        self.store(self.head, Vec::new());
        self.head = (self.head + 1) % self.limits.messages;
        self.len -= 1;
    }
    fn position(&self, arrival: u64) -> Option<usize> {
        (0..self.len).find(|i| self.entries[(self.head + i) % self.limits.messages].is_some_and(|q| q.arrival == arrival))
    }
    fn discard(&mut self, arrival: u64) -> Option<IpMetadata> {
        let mut i = self.position(arrival)?;
        let n = self.limits.messages;
        let ip = self.entries[(self.head + i) % n]?.ip;
        while i > 0 {
            self.swap((self.head + i) % n, (self.head + i - 1) % n);
            i -= 1;
        }
        self.pop();
        self.counters.unsent += 1;
        Some(ip)
    }
    fn rotate(&mut self) {
        if self.len < 2 {
            return;
        }
        let tail = (self.head + self.len) % self.limits.messages;
        if tail != self.head {
            self.swap(self.head, tail);
        }
        self.head = (self.head + 1) % self.limits.messages;
    }
}

/// Metadata of a complete datagram retained across `Datagram::envelope` / `Envelope::datagram`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Envelope {
    context: IngressContext,
    len: usize,
    reassembled: bool,
    fragment_header: bool,
    received: bool,
    link_multicast: bool,
}

impl Envelope {
    pub(crate) const fn physical(context: IngressContext, len: usize, received: bool) -> Self {
        Self { context, len, reassembled: false, fragment_header: false, received, link_multicast: false }
    }
    pub const fn context(self) -> IngressContext {
        self.context
    }
    pub fn datagram(self, bytes: &[u8]) -> Option<Datagram<'_>> {
        (bytes.len() == self.len).then_some(Datagram { envelope: self, bytes })
    }
}

/// One complete IP datagram returned by `Host::receive`.
#[derive(Clone, Copy, Debug)]
pub struct Datagram<'a> {
    envelope: Envelope,
    bytes: &'a [u8],
}

impl<'a> Datagram<'a> {
    pub const fn bytes(&self) -> &'a [u8] { self.bytes }
    pub const fn envelope(&self) -> Envelope { self.envelope }
    pub const fn context(&self) -> IngressContext { self.envelope.context }
    pub(crate) const fn link_multicast(&self) -> bool { self.envelope.link_multicast }
}

/// Metadata of a complete datagram after `Host::process`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessedEnvelope {
    envelope: Envelope,
    ip: IpMetadata,
    traffic_class: u8,
    protocol: u8,
    header_len: usize,
    options: Ipv4Options,
}

impl ProcessedEnvelope {
    pub fn datagram(self, bytes: &[u8]) -> Option<Processed<'_>> {
        (bytes.len() == self.envelope.len).then_some(Processed { envelope: self, bytes })
    }
}

/// One complete datagram admitted to this Host and processed as its destination.
#[derive(Clone, Copy, Debug)]
pub struct Processed<'a> {
    envelope: ProcessedEnvelope,
    bytes: &'a [u8],
}

impl<'a> Processed<'a> {
    pub const fn envelope(&self) -> ProcessedEnvelope { self.envelope }
    pub const fn context(&self) -> IngressContext { self.envelope.envelope.context }
    pub const fn bytes(&self) -> &'a [u8] { self.bytes }
    pub const fn reassembled(&self) -> bool { self.envelope.envelope.reassembled }
    pub const fn contained_fragment_header(&self) -> bool { self.envelope.envelope.fragment_header }
    pub const fn link_multicast(&self) -> bool { self.envelope.envelope.link_multicast }
    pub fn packet(&self) -> crate::IngressPacket<'a> {
        let e = self.envelope;
        crate::IngressPacket {
            ip: e.ip,
            traffic_class: e.traffic_class,
            protocol: e.protocol,
            options: e.options,
            payload: &self.bytes[e.header_len..],
        }
    }
}

pub(crate) enum Clock<'c> {
    Asserted(Option<u32>),
    Provider(&'c mut dyn Ipv4TimestampProvider),
}

struct Unavailable;
impl Ipv4TimestampProvider for Unavailable {
    fn ipv4_timestamp(&mut self) -> Option<Ipv4Timestamp> {
        None
    }
}

/// Outcome of one physical packet passed to `Host::receive`.
#[derive(Clone, Copy, Debug)]
pub enum Received<'a> {
    Datagram(Datagram<'a>),
    Held,
    Neighbor,
    Redirect(crate::RedirectOutcome),
    Discarded,
}

fn link_control(kind: u8) -> bool {
    matches!(kind, 130..=137 | 143)
}

fn is_link_local(address: IpAddr) -> bool {
    matches!(address, IpAddr::V6(v) if v.is_unicast_link_local())
}

pub(crate) fn source_routed(options: &[u8]) -> bool {
    let mut i = 0;
    while let Some(&kind) = options.get(i) {
        match kind {
            0 => return false,
            1 => i += 1,
            131 | 137 => return true,
            _ => match options.get(i + 1) {
                Some(&len) if len >= 2 => i += usize::from(len),
                _ => return false,
            },
        }
    }
    false
}

fn recorded_options<'a>(options: &[u8], out: &'a mut [u8; 40]) -> &'a [u8] {
    let (mut len, mut i) = (0, 0);
    while let (Some(&kind), Some(&size)) = (options.get(i), options.get(i + 1)) {
        let size = usize::from(size);
        let Some(opt) = options.get(i..i + size).filter(|_| size >= 2) else {
            break;
        };
        if matches!(kind, 7 | 68) {
            out[len..len + size].copy_from_slice(opt);
            len += size;
        }
        i += size;
    }
    &out[..len]
}

fn physical_datagram<'o>(context: IngressContext, frame: &'o [u8], link_multicast: bool) -> Datagram<'o> {
    Datagram {
        envelope: Envelope { link_multicast, ..Envelope::physical(context, frame.len(), true) },
        bytes: frame,
    }
}

impl Host {
    /// Physical input: framing against link capabilities, local destination authority, and reassembly.
    pub fn receive<'o>(
        &mut self,
        context: IngressContext,
        now: Instant,
        frame: &'o [u8],
        link_multicast: bool,
        out: &'o mut [u8],
    ) -> Result<Received<'o>, Error> {
        let caps = self.port(context.link)?.receive;
        if frame.len() > caps.max_ip_packet {
            return Err(Error::Unsupported);
        }
        if caps.ipv6 != crate::Ipv6Receive::Disabled
            && frame.first().is_some_and(|b| b >> 4 == 6)
            && let Some(received) = self.neighbor_receive(context, now, frame)?
        {
            return Ok(received);
        }
        let whole = physical_datagram(context, frame, link_multicast);
        let piece = match frame.first().ok_or(ntcp_ip::Error::Truncated)? >> 4 {
            4 => {
                let packet = self.receive_ipv4(context, now, frame, link_multicast, caps.ipv4)?;
                if packet.fragmentation.is_complete() {
                    return Ok(Received::Datagram(whole));
                }
                Piece::ipv4(&packet)
            }
            6 if caps.ipv6 == crate::Ipv6Receive::BaseHeader => {
                if let Some(h) = frame.first_chunk::<{ ntcp_ip6::IPV6_HEADER }>()
                    && processed_upper_layer(h[6])
                    && ntcp_ip6::IPV6_HEADER + usize::from(u16::from_be_bytes([h[4], h[5]])) == frame.len()
                {
                    return Ok(Received::Datagram(whole));
                }
                let packet = ntcp_ip6::parse_fragment(frame)?;
                if !packet.base_layout() {
                    return Err(ntcp_ip::Error::ExtensionsUnsupported.into());
                }
                let Some(piece) = Piece::ipv6(frame, &packet.chain) else {
                    return Ok(Received::Datagram(whole));
                };
                piece
            }
            6 if caps.ipv6 == crate::Ipv6Receive::Extensions => {
                return self.receive_extensions(context, now, frame, link_multicast, out);
            }
            6 => return Err(self.version_refused(now, frame, DropReason::Ipv6Disabled)),
            _ => return Err(Error::Unsupported),
        };
        let local = self.local_in_context(context, piece.destination)?;
        let arrival = Arrival { link: context.link, local, link_multicast };
        let ipv6 = piece.source.is_ipv6();
        self.finish_reassembly(now, arrival, piece, frame, out, ipv6, ntcp_ip6::IPV6_HEADER, false)
    }

    //= https://www.rfc-editor.org/rfc/rfc6946#section-4
    //# Additionally, if any fragments with the same set {IPv6 Source Address,
    //# IPv6 Destination Address, Fragment Identification} are present in the
    //# fragment reassembly queue when the atomic fragment is received, such
    //# fragments MUST NOT be discarded upon receipt of the "colliding" IPv6
    //# atomic fragment, since IPv6 atomic fragments MUST NOT interfere with
    //# "normal" fragmented traffic.
    #[allow(clippy::too_many_arguments)]
    fn finish_reassembly<'o>(
        &mut self,
        now: Instant,
        arrival: Arrival,
        piece: Piece<'_>,
        frame: &[u8],
        out: &'o mut [u8],
        ipv6: bool,
        fragment_offset: usize,
        validate_chain: bool,
    ) -> Result<Received<'o>, Error> {
        let Self { reassembly, errors, icmp_output, drops, paths, ports, .. } = self;
        let (len, done_arrival, reassembled) = match reassembly.input(now, arrival, piece) {
            Input::Whole => {
                let prefix = piece.header.len() - ntcp_ip6::FRAGMENT_HEADER;
                let len = prefix + piece.data.len();
                let dst = out.get_mut(..len).ok_or(Error::Unsupported)?;
                dst[..prefix].copy_from_slice(&frame[..prefix]);
                dst[prefix..].copy_from_slice(piece.data);
                dst[4..6].copy_from_slice(&((len - ntcp_ip6::IPV6_HEADER) as u16).to_be_bytes());
                dst[piece.selector] = piece.protocol;
                (len, arrival, false)
            }
            Input::Held => return Ok(Received::Held),
            Input::Duplicate => {
                self.drop_fragment(now, crate::reassembly::Discard::Overlap, frame);
                return Ok(Received::Held);
            }
            Input::Complete(done) => {
                let len = done.packet.len();
                out.get_mut(..len).ok_or(Error::Unsupported)?.copy_from_slice(done.packet);
                (len, done.arrival, true)
            }
            Input::Discarded(discard) => {
                if let Some(err) = ReassemblyError::for_discard(ipv6, discard, fragment_offset) {
                    queue_error(errors, icmp_output, drops, paths, ports, now, err, arrival, frame);
                }
                self.drop_fragment(now, discard, frame);
                return Ok(Received::Discarded);
            }
        };
        let out: &'o [u8] = &out[..len];
        if validate_chain {
            self.receive_chain(now, done_arrival, out, false)?;
        }
        Ok(Received::Datagram(Datagram {
            envelope: Envelope {
                context: IngressContext { link: done_arrival.link },
                len,
                reassembled,
                fragment_header: true,
                received: true,
                link_multicast: done_arrival.link_multicast,
            },
            bytes: out,
        }))
    }

    #[cold]
    #[inline(never)]
    fn drop_fragment(&mut self, now: Instant, discard: crate::reassembly::Discard, frame: &[u8]) {
        use crate::reassembly::Discard as D;
        use ntcp::DropReason as R;
        let reason = match discard {
            D::Source => R::IpInvalidSource,
            D::Overlap | D::Conflict => R::DupFrag,
            D::Late => R::FragReasmTimeout,
            D::Capacity | D::Assemblies | D::Fragments | D::Bytes => R::FragReasmCapacity,
            _ => R::FragInvalid,
        };
        let subject = || ntcp::DropSubject::of_ip_packet(frame);
        self.drops.record(reason, now, frame.len(), subject);
        for _ in 0..self.reassembly.take_abandoned() {
            self.drops.record(reason, now, 0, subject);
        }
    }

    fn receive_ipv4<'a>(
        &mut self,
        context: IngressContext,
        now: Instant,
        frame: &'a [u8],
        link_multicast: bool,
        capability: crate::Ipv4Receive,
    ) -> Result<ntcp_ip::FragmentPacket<'a>, Error> {
        let Some(source_routes) = capability.source_routes() else {
            return Err(self.version_refused(now, frame, DropReason::UnhandledProto));
        };
        match ntcp_ip::parse_fragment(frame, source_routes) {
            Ok(packet) => Ok(packet),
            Err(error) => {
                self.on_ipv4_header_error(context, now, frame, link_multicast, source_routes, error);
                Err(error.into())
            }
        }
    }

    /// Deliver a complete, optionless physical IPv4/TCP or extension-free IPv6/TCP datagram directly.
    #[allow(clippy::too_many_arguments)]
    pub fn receive_tcp_frame(
        &mut self,
        endpoint: &mut ntcp::Endpoint,
        context: IngressContext,
        now: Instant,
        bytes: &[u8],
        frame: &mut Option<ntcp::RxFrame>,
        metadata: RxPacketMetadata,
        outgoing_dscp: u8,
    ) -> Result<Option<InputDisposition>, Error> {
        if endpoint.has_output_reservations() {
            return Ok(None);
        }
        if let Some(tcp) = ntcp_ip::PlainTcp::parse(bytes) {
            return self
                .receive_plain_tcp(endpoint, context, now, tcp, frame, metadata, outgoing_dscp)
                .map(Some);
        }
        self.receive_tcp6_frame(endpoint, context, now, bytes, frame, metadata, outgoing_dscp)
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn receive_tcp6_frame(
        &mut self,
        endpoint: &mut ntcp::Endpoint,
        context: IngressContext,
        now: Instant,
        bytes: &[u8],
        frame: &mut Option<ntcp::RxFrame>,
        metadata: RxPacketMetadata,
        outgoing_dscp: u8,
    ) -> Result<Option<InputDisposition>, Error> {
        if let Some(tcp6) = ntcp_ip6::PlainTcp6::parse(bytes) {
            return self
                .receive_plain_tcp6(endpoint, context, now, tcp6, frame, metadata, outgoing_dscp)
                .map(Some);
        }
        Ok(None)
    }

    /// Validate port capabilities, GRO/LRO admission, and local destination ownership for a parsed [`ntcp_ip::PlainTcp`].
    #[inline]
    pub fn admit_plain_tcp(
        &mut self,
        endpoint: &ntcp::Endpoint,
        context: IngressContext,
        now: Instant,
        tcp: ntcp_ip::PlainTcp<'_>,
        metadata: RxPacketMetadata,
    ) -> Result<(), Error> {
        let bytes = tcp.bytes();
        let Some(h) = bytes.first_chunk::<{ ntcp_ip::IPV4_HEADER }>() else {
            return Err(Error::Codec(ntcp_ip::Error::Truncated));
        };
        let dst = core::net::Ipv4Addr::from([h[16], h[17], h[18], h[19]]);
        self.admit_plain_tcp_inner(endpoint, context, now, bytes, dst, metadata)
    }

    #[cold]
    #[inline(never)]
    fn invalid_context_err() -> Result<(), Error> {
        Err(Error::InvalidContext)
    }

    #[inline]
    fn admit_plain_tcp_inner<A: PlainIngressFamily>(
        &mut self,
        endpoint: &ntcp::Endpoint,
        context: IngressContext,
        now: Instant,
        bytes: &[u8],
        destination: A,
        metadata: RxPacketMetadata,
    ) -> Result<(), Error> {
        let revision = self.paths.revision();
        if let Some(cached) = A::cached(self)
            && cached.matches(context.link, destination, revision)
        {
            let max_len = if metadata.tcp_segment_size.is_none() {
                cached.max_ip_packet
            } else {
                cached.max_lro_packet
            };
            if bytes.len() <= A::limit_usize(max_len) {
                debug_assert_eq!(context.context(), self.paths.context());
                if endpoint.managed_context() == Some(context.context()) {
                    return Ok(());
                }
                return Self::invalid_context_err();
            }
        }
        self.admit_plain_tcp_slow(
            endpoint,
            context,
            now,
            bytes,
            destination,
            revision,
            metadata.tcp_segment_size.is_some(),
        )
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn admit_plain_tcp_slow<A: PlainIngressFamily>(
        &mut self,
        endpoint: &ntcp::Endpoint,
        context: IngressContext,
        now: Instant,
        bytes: &[u8],
        destination: A,
        revision: u64,
        lro: bool,
    ) -> Result<(), Error> {
        let port = self.port(context.link)?.receive;
        let max_len = if lro && port.gro { A::MAX_LRO } else { port.max_ip_packet };
        if bytes.len() > max_len {
            return Err(Error::Unsupported);
        }
        if let Some(reason) = A::refused_drop(port) {
            return Err(self.version_refused(now, bytes, reason));
        }
        let ip_dst = destination.into();
        let owned = crate::LocalDestination { link: context.link, address: ip_dst, revision };
        if self.local.get() != Some(owned) {
            self.owned_in_context(context, ip_dst)?;
        }
        debug_assert_eq!(context.context(), self.paths.context());
        if endpoint.managed_context() != Some(context.context()) {
            return Err(Error::InvalidContext);
        }
        self.owned_on_link(context, ip_dst)?;
        if lro && !port.gro {
            return Err(Error::Unsupported);
        }
        A::store_cache(self, A::from_port(context.link, destination, revision, port));
        Ok(())
    }

    /// Deliver an optionless unfragmented IPv4/TCP datagram validated while delimiting its frame.
    #[allow(clippy::too_many_arguments)]
    pub fn receive_plain_tcp(
        &mut self,
        endpoint: &mut ntcp::Endpoint,
        context: IngressContext,
        now: Instant,
        tcp: ntcp_ip::PlainTcp<'_>,
        frame: &mut Option<ntcp::RxFrame>,
        metadata: RxPacketMetadata,
        outgoing_dscp: u8,
    ) -> Result<InputDisposition, Error> {
        let bytes = tcp.bytes();
        let Some((h, payload)) = bytes.split_first_chunk::<{ ntcp_ip::IPV4_HEADER }>() else {
            return Err(Error::Codec(ntcp_ip::Error::Truncated));
        };
        let src = core::net::Ipv4Addr::from([h[12], h[13], h[14], h[15]]);
        let dst = core::net::Ipv4Addr::from([h[16], h[17], h[18], h[19]]);
        self.admit_plain_tcp_inner(endpoint, context, now, bytes, dst, metadata)?;
        self.make_binding_room(endpoint)?;
        let disp = endpoint.input_plain_ipv4_tcp_backed(
            now, context.link, src, dst, h[1], payload, frame, metadata, outgoing_dscp, self,
        )?;
        self.take_progress(endpoint);
        Ok(disp)
    }

    /// Validate port capabilities, GRO/LRO admission, and local destination ownership for a parsed [`ntcp_ip6::PlainTcp6`].
    #[inline]
    pub fn admit_plain_tcp6(
        &mut self,
        endpoint: &ntcp::Endpoint,
        context: IngressContext,
        now: Instant,
        tcp: ntcp_ip6::PlainTcp6<'_>,
        metadata: RxPacketMetadata,
    ) -> Result<(), Error> {
        let bytes = tcp.bytes();
        let Some(h) = bytes.first_chunk::<{ ntcp_ip6::IPV6_HEADER }>() else {
            return Err(Error::Codec(ntcp_ip::Error::Truncated));
        };
        let dst = core::net::Ipv6Addr::from(<[u8; 16]>::try_from(&h[24..40]).unwrap());
        self.admit_plain_tcp_inner(endpoint, context, now, bytes, dst, metadata)
    }

    /// Deliver an extension-free unfragmented IPv6/TCP datagram in one pass.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn receive_plain_tcp6(
        &mut self,
        endpoint: &mut ntcp::Endpoint,
        context: IngressContext,
        now: Instant,
        tcp: ntcp_ip6::PlainTcp6<'_>,
        frame: &mut Option<ntcp::RxFrame>,
        metadata: RxPacketMetadata,
        outgoing_dscp: u8,
    ) -> Result<InputDisposition, Error> {
        let bytes = tcp.bytes();
        let Some((h, payload)) = bytes.split_first_chunk::<{ ntcp_ip6::IPV6_HEADER }>() else {
            return Err(Error::Codec(ntcp_ip::Error::Truncated));
        };
        let src = core::net::Ipv6Addr::from(<[u8; 16]>::try_from(&h[8..24]).unwrap());
        let dst = core::net::Ipv6Addr::from(<[u8; 16]>::try_from(&h[24..40]).unwrap());
        let tc = (h[0] << 4) | (h[1] >> 4);
        self.admit_plain_tcp_inner(endpoint, context, now, bytes, dst, metadata)?;
        self.make_binding_room(endpoint)?;
        let disp = endpoint.input_backed_with_path_provider(
            now,
            context.link,
            IpMetadata { source: IpAddr::V6(src), destination: IpAddr::V6(dst) },
            tc,
            None,
            payload,
            frame,
            metadata,
            outgoing_dscp,
            self,
        )?;
        self.take_progress(endpoint);
        Ok(disp)
    }

    /// Receive and process a datagram on this host in one pass.
    pub fn receive_processed<'a>(
        &mut self,
        context: IngressContext,
        now: Instant,
        frame: &'a [u8],
        link_multicast: bool,
        out: &'a mut [u8],
        timestamps: Option<&mut dyn Ipv4TimestampProvider>,
    ) -> Result<Option<Processed<'a>>, Error> {
        if frame.get(..8).is_some_and(|h| h[0] >> 4 == 4 && u16::from_be_bytes([h[6], h[7]]) & !0x4000 == 0) {
            let caps = self.port(context.link)?.receive;
            if frame.len() > caps.max_ip_packet {
                return Err(Error::Unsupported);
            }
            let p = self.receive_ipv4(context, now, frame, link_multicast, caps.ipv4)?;
            let dgram = physical_datagram(context, frame, link_multicast);
            let pkt = crate::IngressPacket {
                ip: p.ip,
                traffic_class: p.traffic_class,
                protocol: p.protocol,
                options: p.ipv4_options,
                payload: p.payload,
            };
            let clock = timestamps.map_or(Clock::Asserted(None), Clock::Provider);
            return match self.process_header(dgram, pkt, caps.ipv4, clock)? {
                Some(processed) => Ok(Some(processed)),
                None => {
                    self.maybe_queue_ipv4_timestamp_overflow(context, now, frame, link_multicast);
                    Err(ntcp_ip::Error::Options.into())
                }
            };
        }
        if let Some(processed) =
            self.try_receive_plain_ipv6_processed(context, now, frame, link_multicast, false)?
        {
            return Ok(Some(processed));
        }
        let clock = timestamps.map_or(Clock::Asserted(None), Clock::Provider);
        match self.receive(context, now, frame, link_multicast, out)? {
            Received::Datagram(dgram) => match self.process_clock(dgram, clock)? {
                Some(processed) => Ok(Some(processed)),
                None => {
                    self.maybe_queue_ipv4_timestamp_overflow(dgram.context(), now, dgram.bytes(), dgram.link_multicast());
                    Err(ntcp_ip::Error::Options.into())
                }
            },
            _ => Ok(None),
        }
    }

    pub(crate) fn try_receive_plain_ipv6_processed<'a>(
        &mut self,
        context: IngressContext,
        now: Instant,
        frame: &'a [u8],
        link_multicast: bool,
        lro: bool,
    ) -> Result<Option<Processed<'a>>, Error> {
        let Some(h) = frame.first_chunk::<{ ntcp_ip6::IPV6_HEADER }>() else {
            return Ok(None);
        };
        let protocol = h[6];
        let plain_upper = h[0] >> 4 == 6
            && matches!(protocol, ntcp_ip6::PROTOCOL_TCP | ntcp_ip6::PROTOCOL_UDP)
            || (h[0] >> 4 == 6 && protocol == 58 && !matches!(frame.get(ntcp_ip6::IPV6_HEADER), Some(&(135..=137))));
        if !plain_upper {
            return Ok(None);
        }
        let caps = self.port(context.link)?.receive;
        let max_len = if lro && caps.gro {
            ntcp_ip6::IPV6_HEADER + usize::from(u16::MAX)
        } else {
            caps.max_ip_packet
        };
        if frame.len() > max_len {
            return Err(Error::Unsupported);
        }
        if caps.ipv6 == crate::Ipv6Receive::Disabled {
            return Err(self.version_refused(now, frame, DropReason::Ipv6Disabled));
        }
        let declared = ntcp_ip6::IPV6_HEADER + usize::from(u16::from_be_bytes([h[4], h[5]]));
        if frame.len() != declared {
            return Err(if caps.ipv6 == crate::Ipv6Receive::Extensions && frame.len() < declared {
                ntcp_ip::Error::Truncated
            } else {
                ntcp_ip::Error::Length
            }
            .into());
        }
        let source = IpAddr::from(<[u8; 16]>::try_from(&h[8..24]).unwrap());
        let destination = IpAddr::from(<[u8; 16]>::try_from(&h[24..40]).unwrap());
        self.owned_in_context(context, destination)?;
        Ok(Some(Processed {
            envelope: ProcessedEnvelope {
                envelope: Envelope { link_multicast, ..Envelope::physical(context, frame.len(), true) },
                ip: IpMetadata { source, destination },
                traffic_class: (h[0] << 4) | (h[1] >> 4),
                protocol,
                header_len: ntcp_ip6::IPV6_HEADER,
                options: Ipv4Options::default(),
            },
            bytes: frame,
        }))
    }

    #[cold]
    #[inline(never)]
    fn version_refused(&mut self, now: Instant, frame: &[u8], reason: DropReason) -> Error {
        self.drops.record_error(reason, now, frame.len(), || ntcp::DropSubject::of_ip_packet(frame));
        Error::Unsupported
    }

    #[cold]
    #[inline(never)]
    fn link_control_refused(
        &mut self,
        now: Instant,
        packet: &crate::IngressPacket,
        processed: Processed<'_>,
    ) -> Error {
        match ntcp_icmp::icmpv6_checksum(packet.ip, packet.payload) {
            Ok(0) => {}
            Ok(_) => return ntcp_ip::Error::Checksum.into(),
            Err(error) => return error.into(),
        }
        if packet.payload.len() < 8 {
            return ntcp_ip::Error::Truncated.into();
        }
        if processed.contained_fragment_header() && (133..=137).contains(&packet.payload[0]) {
            return ntcp_ip::Error::FragmentationUnsupported.into();
        }
        let bytes = processed.bytes();
        self.drops.record_error(DropReason::Ipv6NdiscIgnored, now, bytes.len(), || {
            ntcp::DropSubject::of_ip_packet(bytes)
        });
        Error::Unsupported
    }

    pub(crate) fn count_header_error(&mut self, frame: &[u8], error: ntcp_ip::Error) {
        self.ipv4_header_errors += u64::from(ntcp_ip::header_error(frame, error));
    }

    //= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.2.5
    //# A host SHOULD generate Parameter Problem messages.
    //= https://www.rfc-editor.org/rfc/rfc792#section-5
    //# If code = 0, identifies the octet where an error was detected.
    #[cold]
    #[inline(never)]
    pub(crate) fn on_ipv4_header_error(
        &mut self,
        context: IngressContext,
        now: Instant,
        frame: &[u8],
        link_multicast: bool,
        source_routes: bool,
        error: ntcp_ip::Error,
    ) {
        self.count_header_error(frame, error);
        if !matches!(error, ntcp_ip::Error::Invalid | ntcp_ip::Error::Options) {
            return;
        }
        if let Some(pointer) = ntcp_ip::parameter_problem_pointer(frame, source_routes) {
            self.queue_ipv4_parameter_problem(context, now, frame, link_multicast, pointer);
        }
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn maybe_queue_ipv4_timestamp_overflow(
        &mut self,
        context: IngressContext,
        now: Instant,
        frame: &[u8],
        link_multicast: bool,
    ) {
        let Some(&vihl) = frame.first() else { return; };
        if vihl >> 4 != 4 {
            return;
        }
        let ihl = usize::from(vihl & 15) * 4;
        if ihl <= ntcp_ip::IPV4_HEADER || frame.len() < ihl {
            return;
        }
        if let Some(pointer) = ntcp::Ipv4Options::timestamp_overflow_pointer(&frame[ntcp_ip::IPV4_HEADER..ihl]) {
            self.queue_ipv4_parameter_problem(context, now, frame, link_multicast, pointer);
        }
    }

    #[cold]
    #[inline(never)]
    fn queue_ipv4_parameter_problem(
        &mut self,
        context: IngressContext,
        now: Instant,
        frame: &[u8],
        link_multicast: bool,
        pointer: u8,
    ) {
        let Some(dst_bytes) = frame.get(16..20) else { return; };
        let dst = IpAddr::from(core::net::Ipv4Addr::new(dst_bytes[0], dst_bytes[1], dst_bytes[2], dst_bytes[3]));
        let Ok(local) = self.local_on_link(context.link, dst) else { return; };
        let error = Originated {
            kind: ErrorMessage::Ipv4ParameterProblem { code: 0, pointer },
            multicast_exception: false,
            arrival: Arrival { link: context.link, local, link_multicast },
        };
        queue_originated(
            &mut self.errors,
            &mut self.icmp_output,
            &mut self.drops,
            &self.paths,
            &self.ports,
            now,
            error,
            frame,
        );
    }

    fn receive_extensions<'o>(
        &mut self,
        context: IngressContext,
        now: Instant,
        frame: &'o [u8],
        link_multicast: bool,
        out: &'o mut [u8],
    ) -> Result<Received<'o>, Error> {
        let declared = ntcp_ip6::ipv6_fragment_bounds(frame)?;
        if frame.len() != declared {
            return Err(if frame.len() < declared { ntcp_ip::Error::Truncated } else { ntcp_ip::Error::Length }.into());
        }
        let dst = <[u8; 16]>::try_from(&frame[24..40]).map_err(|_| Error::Unsupported)?;
        let local = self.local_in_context(context, IpAddr::from(dst))?;
        let arrival = Arrival { link: context.link, local, link_multicast };
        if processed_upper_layer(frame[6]) {
            return Ok(Received::Datagram(physical_datagram(context, frame, link_multicast)));
        }
        if let Some(frag) = ntcp_ip6::FragmentHeader::locate(frame)
            .filter(|f| f.fragment_offset != 0 || f.more_fragments)
        {
            let src = <[u8; 16]>::try_from(&frame[8..24]).map_err(|_| Error::Unsupported)?;
            if self.reassembly.rejects(now, arrival, IpAddr::from(src), IpAddr::from(dst), frag.identification) {
                self.drop_fragment(now, crate::reassembly::Discard::Rejected, frame);
                return Ok(Received::Discarded);
            }
        }
        let chain = self.receive_chain(now, arrival, frame, true)?;
        let Some(piece) = Piece::ipv6(frame, &chain) else {
            return Ok(Received::Datagram(physical_datagram(context, frame, link_multicast)));
        };
        let frag_off = chain.fragment().map_or(0, |f| f.offset);
        self.finish_reassembly(now, arrival, piece, frame, out, true, frag_off, true)
    }

    fn receive_chain<'p>(
        &mut self,
        now: Instant,
        arrival: Arrival,
        packet: &'p [u8],
        fragment: bool,
    ) -> Result<ntcp_ip6::Chain<'p>, Error> {
        let (error, refused) = match ntcp_ip6::Chain::receive(packet) {
            Ok(chain) if chain.fragment().is_some() => {
                if fragment {
                    return Ok(chain);
                }
                (None, ntcp_ip::Error::FragmentationUnsupported)
            }
            Ok(chain) if processed_upper_layer(chain.protocol()) => return Ok(chain),
            Ok(chain) => (
                ReassemblyError::unrecognized(chain.protocol_selector()),
                ntcp_ip::Error::ExtensionsUnsupported,
            ),
            Err(fault) => (ReassemblyError::for_fault(fault), fault.into()),
        };
        if let Some(err) = error {
            queue_error(&mut self.errors, &mut self.icmp_output, &mut self.drops, &self.paths, &self.ports, now, err, arrival, packet);
        }
        Err(refused.into())
    }

    fn local_in_context(&self, context: IngressContext, destination: IpAddr) -> Result<SourceId, Error> {
        if is_link_local(destination) {
            return Ok(self.paths.local_source(ScopedAddress::new(destination, Some(context.link))?, context.link)?);
        }
        let addr = ScopedAddress::new(destination, None)?;
        self.ports
            .iter()
            .flatten()
            .find_map(|port| self.paths.local_source(addr, port.link).ok())
            .ok_or(ntcp_path::Error::NoRoute.into())
    }

    pub(crate) fn expire_reassembly(&mut self, now: Instant) {
        let Self { reassembly, errors, icmp_output, paths, ports, drops, .. } = self;
        let (timed_out, retired) = reassembly.expire(
            now,
            |link, local| {
                paths.link(link).is_ok()
                    && ports.iter().flatten().any(|p| paths.owns_source(local, p.link).unwrap_or(false))
            },
            |expired| {
                queue_error(
                    errors, icmp_output, drops, paths, ports, now,
                    ReassemblyError::TimeExceeded, expired.arrival, expired.first_fragment,
                );
            },
        );
        for (reason, count) in [
            (DropReason::FragReasmTimeout, timed_out),
            (DropReason::IpInaddrerrors, retired),
        ] {
            for _ in 0..count {
                self.drops.record(reason, now, 0, || ntcp::DropSubject::Unknown);
            }
        }
    }

    /// Adopt a complete datagram received on another Host context sharing `context.link`.
    pub fn adopt_datagram<'a>(&self, context: IngressContext, datagram: Datagram<'a>) -> Result<Datagram<'a>, Error> {
        self.port(context.link)?;
        Ok(Datagram { envelope: Envelope { context, ..datagram.envelope }, bytes: datagram.bytes })
    }

    /// Processed header and payload of a datagram owned on its arrival link.
    pub fn decode_datagram<'a>(&self, processed: Processed<'a>) -> Result<crate::IngressPacket<'a>, Error> {
        let packet = self.processed_packet(processed)?;
        self.owned_on_link(processed.context(), packet.ip.destination)?;
        Ok(packet)
    }

    fn processed_packet<'a>(&self, processed: Processed<'a>) -> Result<crate::IngressPacket<'a>, Error> {
        if processed.context().context() != self.paths.context() {
            return Err(Error::InvalidContext);
        }
        self.port(processed.context().link)?;
        Ok(processed.packet())
    }

    /// Destination processing of one complete datagram from `receive`.
    //= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
    //# All IP options (except NOP or END-OF-LIST) received in datagrams MUST be
    //# passed to the transport layer (or to ICMP processing when the datagram is
    //# an ICMP message). The IP and transport layer MUST each interpret those IP
    //# options that they understand and silently ignore the others.
    //= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
    //# The destination host MUST (if possible) add the current timestamp to
    //# a Timestamp option before passing the option to the transport layer
    //# or to ICMP for processing.
    pub fn process<'a>(
        &self,
        datagram: Datagram<'a>,
        timestamps: Option<&mut dyn Ipv4TimestampProvider>,
    ) -> Result<Processed<'a>, Error> {
        let clock = timestamps.map_or(Clock::Asserted(None), Clock::Provider);
        self.process_clock(datagram, clock)?.ok_or(ntcp_ip::Error::Options.into())
    }

    pub(crate) fn process_clock<'a>(&self, datagram: Datagram<'a>, clock: Clock<'_>) -> Result<Option<Processed<'a>>, Error> {
        let packet = self.parse_datagram(datagram)?;
        let cap = self.port(datagram.context().link)?.receive.ipv4;
        self.process_header(datagram, packet, cap, clock)
    }

    fn process_header<'a>(
        &self,
        datagram: Datagram<'a>,
        mut packet: crate::IngressPacket<'a>,
        capability: crate::Ipv4Receive,
        clock: Clock<'_>,
    ) -> Result<Option<Processed<'a>>, Error> {
        self.owned_in_context(datagram.context(), packet.ip.destination)?;
        if let (true, IpAddr::V4(local)) = (capability.interpretation(), packet.ip.destination)
            && !packet.options.is_empty()
        {
            let recorded = match clock {
                Clock::Asserted(Some(ts)) => packet.options.record(local, ts),
                Clock::Asserted(None) => packet.options.record_with(local, &mut Unavailable),
                Clock::Provider(provider) => packet.options.record_with(local, provider),
            };
            let Ok(recorded) = recorded else { return Ok(None); };
            packet.options = recorded;
        }
        let bytes = datagram.bytes();
        Ok(Some(Processed {
            envelope: ProcessedEnvelope {
                envelope: datagram.envelope(),
                ip: packet.ip,
                traffic_class: packet.traffic_class,
                protocol: packet.protocol,
                header_len: bytes.len() - packet.payload.len(),
                options: packet.options,
            },
            bytes,
        }))
    }

    pub(crate) fn parse_datagram<'a>(&self, datagram: Datagram<'a>) -> Result<crate::IngressPacket<'a>, Error> {
        let limit = if datagram.envelope.reassembled {
            let ipv6 = datagram.bytes.first().is_some_and(|b| b >> 4 == 6);
            Some(self.reassembly.limits().datagram_capacity(ipv6).ok_or(Error::Unsupported)?)
        } else {
            None
        };
        self.parse_ingress_limited(datagram.context(), datagram.bytes, limit, datagram.envelope.received)
    }

    /// Dispatch one processed datagram.
    #[inline]
    pub fn input_datagram(
        &mut self,
        endpoint: &mut ntcp::Endpoint,
        now: Instant,
        processed: Processed<'_>,
        metadata: RxPacketMetadata,
        outgoing_dscp: u8,
    ) -> Result<InputDisposition, Error> {
        self.input_datagram_frame(endpoint, now, processed, &mut None, metadata, outgoing_dscp)
    }

    /// Dispatch a processed datagram backed by `frame`.
    pub fn input_datagram_frame(
        &mut self,
        endpoint: &mut ntcp::Endpoint,
        now: Instant,
        processed: Processed<'_>,
        frame: &mut Option<ntcp::RxFrame>,
        metadata: RxPacketMetadata,
        outgoing_dscp: u8,
    ) -> Result<InputDisposition, Error> {
        self.check_endpoint(endpoint)?;
        let packet = self.processed_packet(processed)?;
        let metadata = RxPacketMetadata {
            tcp_checksum_verified: metadata.tcp_checksum_verified && !processed.contained_fragment_header(),
            ..metadata
        };
        if crate::is_icmp(&packet) {
            return match self.input_icmp_datagram(endpoint, now, processed)? {
                IcmpDispatch::Deferred(_) => Err(ntcp::EndpointError::OutputReserved.into()),
                IcmpDispatch::Completed(
                    IcmpOutcome::Discarded(crate::IcmpDiscard::SourceQuench)
                    | IcmpOutcome::Echo(EchoDisposition::Dropped | EchoDisposition::UnauthorizedRoute)
                    | IcmpOutcome::Probe(crate::ProbeOutcome::Unmatched),
                ) => Ok(InputDisposition::Dropped),
                IcmpDispatch::Completed(_) => Ok(InputDisposition::Processed),
            };
        }
        self.input_transport(endpoint, now, &processed, &packet, metadata, outgoing_dscp, frame)
    }

    /// Single ICMP dispatch for a processed datagram.
    pub fn input_icmp_datagram(
        &mut self,
        endpoint: &mut ntcp::Endpoint,
        now: Instant,
        processed: Processed<'_>,
    ) -> Result<IcmpDispatch, Error> {
        let dispatch = self.icmp_datagram(endpoint, now, processed)?;
        self.sync_fast_path_egress(endpoint);
        self.record_icmp_outcome(now, &dispatch, processed.bytes());
        Ok(dispatch)
    }

    pub(crate) fn record_icmp_outcome(&mut self, now: Instant, dispatch: &IcmpDispatch, packet: &[u8]) {
        if let IcmpDispatch::Completed(outcome) = dispatch
            && let Some(reason) = crate::icmp_outcome_reason(outcome)
        {
            self.drops.record(reason, now, packet.len(), || ntcp::DropSubject::of_ip_packet(packet));
        }
    }

    fn icmp_datagram(
        &mut self,
        endpoint: &mut ntcp::Endpoint,
        now: Instant,
        processed: Processed<'_>,
    ) -> Result<IcmpDispatch, Error> {
        self.check_endpoint(endpoint)?;
        let packet = self.processed_packet(processed)?;
        if !crate::is_icmp(&packet) {
            return Err(Error::Unsupported);
        }
        let (request, reply) = if packet.ip.source.is_ipv4() { (8, 0) } else { (128, 129) };
        if packet.ip.source.is_ipv6() && packet.payload.first().is_some_and(|&k| link_control(k)) {
            return Err(self.link_control_refused(now, &packet, processed));
        }
        if packet.ip.source.is_ipv4() && packet.payload.first() == Some(&5) {
            return Ok(IcmpDispatch::Completed(IcmpOutcome::Redirect(
                self.redirect_ipv4(endpoint, processed.context(), now, &packet)?,
            )));
        }
        if packet.payload.first() == Some(&request) {
            return Ok(IcmpDispatch::Completed(IcmpOutcome::Echo(
                self.echo(endpoint, now, processed.context(), &packet)?,
            )));
        }
        if packet.payload.first() == Some(&reply) {
            self.owned_in_context(processed.context(), packet.ip.destination)?;
            self.now = self.now.max(now);
            return Ok(IcmpDispatch::Completed(IcmpOutcome::Probe(self.adjunct_reply(now, processed.context().link(), &packet)?)));
        }
        self.dispatch_icmp(endpoint, now, processed.context(), &packet)
    }

    //= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.2.6
    //# Every host MUST implement an ICMP Echo server function that
    //# receives Echo Requests and sends corresponding Echo Replies.
    //= https://www.rfc-editor.org/rfc/rfc4443#section-4.2
    //# Every node MUST implement an ICMPv6 Echo responder function that receives
    //# Echo Requests and originates corresponding Echo Replies.
    //= https://www.rfc-editor.org/rfc/rfc4443#section-4.2
    //# The source address of an Echo Reply sent in response to a unicast Echo
    //# Request message MUST be the same as the destination address of that Echo
    //# Request message.
    fn echo(
        &mut self,
        endpoint: &ntcp::Endpoint,
        now: Instant,
        context: IngressContext,
        packet: &crate::IngressPacket,
    ) -> Result<EchoDisposition, Error> {
        let local_id = self.local_on_link(context.link, packet.ip.destination)?;
        if !admissible_source(packet.ip.source) {
            return Err(ntcp_ip::Error::Invalid.into());
        }
        if let (IpAddr::V4(local), IpAddr::V4(src)) = (packet.ip.destination, packet.ip.source) {
            if ipv4_subnet_broadcast_on_link(&self.paths, &self.ports, context.link, IpAddr::V4(local), [src, local]) {
                return Err(ntcp_ip::Error::Invalid.into());
            }
            if !source_routed(packet.options.as_bytes())
                && ipv4_reply_egress_link(&self.paths, local_id, src, src)
                    .filter(|&egress| egress != context.link)
                    .is_some_and(|egress| {
                        ipv4_subnet_broadcast_on_link(&self.paths, &self.ports, egress, IpAddr::V4(local), [src])
                    })
            {
                return Err(ntcp_ip::Error::Invalid.into());
            }
        }
        let request = ntcp_icmp::decode_echo(packet.ip, packet.payload)?;
        if request.kind != EchoKind::Request {
            return Err(ntcp_ip::Error::Invalid.into());
        }
        if self.icmp_output.limits.messages == 0 {
            return Ok(EchoDisposition::Dropped);
        }
        let interp = self.port(context.link)?.receive.ipv4.interpretation();
        let options = match (packet.ip.destination, packet.ip.source) {
            (IpAddr::V4(local), IpAddr::V4(remote)) => {
                let received = packet.options.as_bytes();
                let route = if source_routed(received) {
                    match packet.options.return_route(remote) {
                        Some(r) if endpoint.admits_return_route(local.into(), remote.into(), &r) => Some(r),
                        _ => {
                            self.icmp_output.counters.unauthorized_routes += 1;
                            return Ok(EchoDisposition::UnauthorizedRoute);
                        }
                    }
                } else {
                    None
                };
                let mut carried = [0; 40];
                let carried = if interp { recorded_options(received, &mut carried) } else { &[] };
                match EncodedIpv4Options::new(route.as_ref(), remote, carried) {
                    Ok(opts) => Some(opts).filter(|o| !o.as_bytes().is_empty()),
                    Err(_) => {
                        self.icmp_output.counters.dropped += 1;
                        return Ok(EchoDisposition::Dropped);
                    }
                }
            }
            _ => None,
        };
        if let (IpAddr::V4(local), IpAddr::V4(remote)) = (packet.ip.destination, packet.ip.source)
            && source_routed(packet.options.as_bytes())
        {
            let first_hop = options.map_or(remote, |o| o.destination());
            let egress = ipv4_reply_egress_link(&self.paths, local_id, remote, first_hop);
            if (first_hop != remote
                && ipv4_subnet_broadcast_on_link(&self.paths, &self.ports, context.link, IpAddr::V4(local), [first_hop]))
                || egress
                    .filter(|&egress| egress != context.link)
                    .is_some_and(|egress| {
                        ipv4_subnet_broadcast_on_link(
                            &self.paths,
                            &self.ports,
                            egress,
                            IpAddr::V4(local),
                            [remote, first_hop],
                        )
                    })
            {
                return Err(ntcp_ip::Error::Invalid.into());
            }
        }
        let len = packet.payload.len();
        if len > self.icmp_output.limits.message_bytes {
            self.icmp_output.counters.dropped += 1;
            return Ok(EchoDisposition::Dropped);
        }
        let first_hop = options.map_or(packet.ip.source, |o| IpAddr::V4(o.destination()));
        let arrival = Arrival { link: context.link, local: local_id, link_multicast: false };
        if !icmp_reply_routable(&self.paths, &self.ports, arrival, packet.ip.source, first_hop) {
            return Ok(EchoDisposition::Dropped);
        }
        if !self.icmp_output.room() {
            return Ok(EchoDisposition::Dropped);
        }
        let reply = IpMetadata { source: packet.ip.destination, destination: packet.ip.source };
        let ipv6 = reply.source.is_ipv6();
        let kind = (EchoKind::Reply.message_type(ipv6), 0);
        let paths = &self.paths;
        if !self.errors.allow(now, ipv6, kind, reply.destination, || route_prefix(paths, reply, context.link)) {
            return Ok(EchoDisposition::Dropped);
        }
        let output = &mut self.icmp_output;
        let mut message = Vec::new();
        if message.try_reserve_exact(len).is_err() {
            output.counters.dropped += 1;
            return Ok(EchoDisposition::Dropped);
        }
        message.resize(8, 0);
        message.extend_from_slice(request.data);
        let len = ntcp_icmp::encode_echo(reply, EchoKind::Reply, request.identifier, request.sequence, &mut message, len - 8)?;
        message.truncate(len);
        output.counters.echo_replies += 1;
        if let Some(displaced) = output.push(reply, context.link, message, options, None) {
            drop_icmp_output(&mut self.drops, self.now, DropReason::IcmpOutputDropped, displaced);
        }
        Ok(EchoDisposition::Queued)
    }

    fn icmp_route(&self, queued: Queued) -> Result<(ntcp_path::PathRequest, ScopedAddress), Error> {
        let zone = Some(queued.link);
        let req = self.request(queued.ip.source, queued.ip.destination, zone, Dscp::new(0)?)?;
        let first_hop = queued.options.map_or(queued.ip.destination, |o| o.destination().into());
        Ok((req, crate::scoped(first_hop, zone)?))
    }

    fn icmp_routed(&self, queued: Queued, key: ntcp_path::PathKey) -> bool {
        self.icmp_route(queued)
            .and_then(|(req, via)| Ok(self.paths.resolve_via(req, via)?))
            .is_ok_and(|r| r.key() == key)
    }

    pub(crate) fn icmp_output_on(&self, key: ntcp_path::PathKey) -> Option<usize> {
        (self.icmp_output.limits.messages != 0).then(|| self.icmp_output.queued().filter(|&q| self.icmp_routed(q, key)).count())
    }

    pub(crate) fn icmp_source_routed_on(&self, key: ntcp_path::PathKey) -> bool {
        self.icmp_output.queued().any(|q| {
            q.options.is_some_and(|o| source_routed(o.as_bytes())) && self.icmp_routed(q, key)
        })
    }

    pub(crate) fn icmp_output_settle(&mut self, arrival: u64, resolved: Option<bool>) -> bool {
        if self.icmp_output.position(arrival).is_none() {
            return false;
        }
        if resolved == Some(false)
            && let Some(ip) = self.icmp_output.discard(arrival)
        {
            drop_icmp_output(&mut self.drops, self.now, DropReason::NeighFailed, ip);
        }
        true
    }

    pub fn icmp_output_counters(&self) -> IcmpOutputCounters {
        IcmpOutputCounters {
            rate_limited_global: self.errors.limited_global,
            rate_limited_host: self.errors.limited_host,
            ..self.icmp_output.counters
        }
    }
    #[inline]
    pub fn icmp_memory(&self) -> usize {
        self.icmp_output.memory() + self.errors.memory()
    }
    /// Lets the host queue `messages` more ICMP messages. Without this there is no bound but the queue's.
    pub fn allow_icmp(&mut self, messages: usize) {
        self.icmp_output.allowed = messages;
    }
    /// The most that [`Self::icmp_memory`] can grow by with one more message, and once with the first one.
    pub fn icmp_growth(&self) -> (usize, usize) {
        (self.icmp_output.limits.message_bytes, self.errors.growth())
    }
    #[inline]
    pub fn icmp_output_limit(&self) -> usize {
        self.icmp_output.limits.messages
    }
    /// Whether incomplete datagrams are held, whose expiry queues ICMP messages.
    #[inline]
    pub fn reassembly_holds(&self) -> bool {
        self.reassembly.holds()
    }
    #[inline]
    pub fn icmp_output_pending(&self) -> usize {
        self.icmp_output.len
    }

    fn discard_icmp_head(&mut self, now: Instant, ip: IpMetadata, reason: DropReason) {
        self.icmp_output.counters.unsent += 1;
        self.icmp_output.pop();
        drop_icmp_output(&mut self.drops, now, reason, ip);
    }

    /// Drain the oldest queued ICMP message (or next due Echo adjunct probe) under current path authority.
    pub fn icmp_output(
        &mut self,
        now: Instant,
        packet: &mut [u8],
        submit: impl FnMut(UdpEgress, &[u8]) -> BackendOutcome,
    ) -> Result<Option<BackendOutcome>, Error> {
        self.settle_held_icmp(now);
        if self.icmp_output.len == 0 {
            return self.adjunct_probe(now, packet, submit);
        }
        self.now = self.now.max(now);
        let mut submit = submit;
        for _ in 0..self.icmp_output.len {
            let Some((queued, _)) = self.icmp_output.front() else { break; };
            match self.icmp_output_head(now, queued, packet, &mut submit)? {
                Some(outcome) => return Ok(Some(outcome)),
                None => {
                    self.icmp_output.hold();
                    self.icmp_output.rotate();
                }
            }
        }
        Ok(Some(self.adjunct_probe(now, packet, &mut submit)?.unwrap_or(BackendOutcome::WouldBlock)))
    }

    fn icmp_output_head(
        &mut self,
        now: Instant,
        queued: Queued,
        packet: &mut [u8],
        submit: &mut impl FnMut(UdpEgress, &[u8]) -> BackendOutcome,
    ) -> Result<Option<BackendOutcome>, Error> {
        let mut result = Err(DatagramError::Host(Error::Obsolete));
        for fragments in [true, false] {
            let plan = match self.plan_icmp_output(queued, packet, fragments) {
                Ok(plan) => plan,
                Err(error) => {
                    self.discard_icmp_head(now, queued.ip, DropReason::IpOutnoroutes);
                    return Err(error);
                }
            };
            let fragmented = plan.fragment_size.is_some();
            let clears_df = plan.snapshot.clears_dont_fragment();
            let held = crate::discovery::HeldOutput::Icmp(queued.arrival);
            let link_layer = match self.host_output_neighbor(plan.snapshot.key(), now, held) {
                Ok(None) => None,
                Ok(Some(crate::NeighborHop::Resolved(mac))) => Some(mac),
                Ok(Some(crate::NeighborHop::Held)) => return Ok(None),
                Err(error) => {
                    self.discard_icmp_head(now, queued.ip, DropReason::NeighQueueFull);
                    return Err(error);
                }
            };
            let mut resolved = |egress: UdpEgress, bytes: &[u8]| submit(UdpEgress { link_layer, ..egress }, bytes);
            result = self.transmit(now, plan, packet, |_, _| None, None, None, &mut resolved);
            if let Err(DatagramError::Backpressure(IdentifierBackpressure::Exhausted { .. })) = result
                && clears_df
            {
                return Ok(None);
            }
            if !(fragmented && matches!(result, Err(DatagramError::Backpressure(_)))) {
                break;
            }
        }
        match result {
            Ok(report) => {
                self.icmp_output.pop();
                Ok(Some(report.terminal.unwrap_or(BackendOutcome::Submitted)))
            }
            Err(DatagramError::NotSubmitted(outcome)) => {
                if !matches!(outcome, BackendOutcome::WouldBlock | BackendOutcome::Rejected) {
                    if outcome == BackendOutcome::NotSubmitted {
                        self.discard_icmp_head(now, queued.ip, DropReason::BackendRefused);
                    } else {
                        self.icmp_output.pop();
                    }
                }
                Ok(Some(outcome))
            }
            Err(error) => {
                self.discard_icmp_head(now, queued.ip, DropReason::IcmpOutputDropped);
                Err(match error {
                    DatagramError::Host(err) => err,
                    _ => Error::Capacity,
                })
            }
        }
    }

    fn plan_icmp_output(&mut self, queued: Queued, packet: &mut [u8], fragments: bool) -> Result<Plan, Error> {
        let ip = queued.ip;
        let (req, via) = self.icmp_route(queued)?;
        let resolved = self.paths.resolve_via(req, via)?;
        self.forwarding_resolved(resolved.key())?;
        if let (IpAddr::V4(local), IpAddr::V4(remote), IpAddr::V4(first_hop)) =
            (ip.source, ip.destination, via.address())
            && (ipv4_subnet_broadcast_on_link(
                &self.paths,
                &self.ports,
                queued.link,
                IpAddr::V4(local),
                [remote, first_hop, local],
            ) || (resolved.key().link() != queued.link
                && ipv4_subnet_broadcast_on_link(
                    &self.paths,
                    &self.ports,
                    resolved.key().link(),
                    IpAddr::V4(local),
                    [remote, first_hop],
                )))
        {
            return Err(Error::Obsolete);
        }
        let (client, snapshot) = self.paths.acquire_resolved(req, via, resolved)?;
        self.paths.release(client)?;
        if snapshot.status() != PathStatus::Valid || (is_link_local(ip.destination) && snapshot.key().link() != queued.link) {
            return Err(Error::Obsolete);
        }
        let ipv4 = ip.source.is_ipv4();
        let options = queued.options;
        let header = self.header_plan(snapshot.key())?.len + options.map_or(0, |o| o.as_bytes().len());
        let hop_limit = self.icmp_output.limits.hop_limit;
        let (_, message) = self.icmp_output.front().ok_or(Error::Obsolete)?;
        let data_len = match queued.error {
            Some(kind) => ntcp_icmp::encode_error(
                ip, kind, message.get(8..).ok_or(Error::Obsolete)?, header, packet.get_mut(header..).ok_or(Error::Capacity)?,
            )?,
            None => queued.len,
        };
        let len = header + data_len;
        let budget = snapshot.ip_packet_budget()? as usize;
        let size = if options.is_some_and(|o| source_routed(o.as_bytes())) {
            self.connectionless_unconfirmed_size(snapshot)?
        } else {
            self.connectionless_size(snapshot)?
        } as usize;
        let guarantee = if ipv4 {
            self.datagram_limits.peer_reassembly_ipv4.unwrap_or(crate::IPV4_PEER_REASSEMBLY)
        } else {
            self.datagram_limits.peer_reassembly_ipv6.unwrap_or(crate::IPV6_PEER_REASSEMBLY)
        } as usize;
        let protocol = if ipv4 { 1 } else { 58 };
        let fragment_size = if len <= size {
            None
        } else if fragments
            && (ipv4 || queued.error.is_none())
            && len <= guarantee
            && self.fragment_count(ip, options.as_ref(), self.header_plan(snapshot.key())?.segments, queued.len, size).is_ok()
        {
            Some(size)
        } else if len <= budget {
            None
        } else {
            return Err(Error::Unsupported);
        };
        match fragment_size {
            Some(size) => packet.get_mut(size..size + queued.len).ok_or(Error::Capacity)?.copy_from_slice(message),
            None => {
                let base = if ipv4 { header_len(ipv4) } else { header };
                if queued.error.is_none() {
                    packet.get_mut(base..base + queued.len).ok_or(Error::Capacity)?.copy_from_slice(message);
                }
                let h4 = ntcp_ip::Header { ip, hop_limit, dscp: 0, ecn: 0, ipv4_options: Default::default() };
                let encoded = if let Some(opts) = options {
                    ntcp_ip::encode_datagram_with_options(packet, h4, &opts, protocol, data_len)
                } else if ipv4 {
                    ntcp_ip::encode_datagram(packet, h4, protocol, data_len, 0)
                } else {
                    let h6 = ntcp_ip6::Header { ip, hop_limit, dscp: 0, ecn: 0, flow_label: 0 };
                    ntcp_ip6::encode_routed(packet, h6, self.header_plan(snapshot.key())?.segments, protocol, data_len)
                };
                if encoded? != len {
                    return Err(Error::Obsolete);
                }
            }
        }
        Ok(Plan { ip, protocol, dscp: 0, hop_limit, flow_label: 0, data_len, fragment_size, snapshot, client: None, options })
    }

    //= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.2.1
    //# A host SHOULD generate Destination Unreachable messages with
    //# code:
    //#
    //# 2    (Protocol Unreachable), when the designated transport
    //#      protocol is not supported; or
    //#
    //# 3    (Port Unreachable), when the designated transport
    //#      protocol (e.g., UDP) is unable to demultiplex the
    //#      datagram but has no protocol mechanism to inform the
    //#      sender.
    pub(crate) fn queue_unreachable(
        &mut self,
        now: Instant,
        processed: &Processed<'_>,
        kind: ErrorMessage,
    ) {
        let link = processed.context().link;
        let Ok(local) = self.local_on_link(link, processed.packet().ip.destination) else { return; };
        let error = Originated {
            kind,
            multicast_exception: false,
            arrival: Arrival { link, local, link_multicast: processed.link_multicast() },
        };
        queue_originated(
            &mut self.errors,
            &mut self.icmp_output,
            &mut self.drops,
            &self.paths,
            &self.ports,
            now,
            error,
            processed.bytes(),
        );
    }

    #[cfg(test)]
    pub(crate) fn queue_icmp(
        &mut self,
        ip: IpMetadata,
        link: LinkId,
        message: &[u8],
        options: Option<EncodedIpv4Options>,
    ) -> bool {
        let output = &mut self.icmp_output;
        if message.len() > output.limits.message_bytes {
            output.counters.dropped += 1;
            drop_icmp_output(&mut self.drops, self.now, DropReason::IcmpOutputDropped, ip);
            return false;
        }
        if !output.room() {
            drop_icmp_output(&mut self.drops, self.now, DropReason::IcmpOutputDropped, ip);
            return false;
        }
        if let Some(displaced) = output.push(ip, link, message.to_vec(), options, None) {
            drop_icmp_output(&mut self.drops, self.now, DropReason::IcmpOutputDropped, displaced);
        }
        true
    }
}

#[allow(clippy::too_many_arguments)]
fn queue_error(
    errors: &mut RateLimiter,
    icmp_output: &mut IcmpOutput,
    drops: &mut ntcp::DropRecorder,
    paths: &ntcp_path::PathService,
    ports: &[Option<crate::Port>],
    now: Instant,
    error: ReassemblyError,
    arrival: Arrival,
    invoking: &[u8],
) {
    let (kind, multicast_exception) = error.message();
    queue_originated(errors, icmp_output, drops, paths, ports, now, Originated { kind, multicast_exception, arrival }, invoking);
}

#[derive(Clone, Copy)]
pub(crate) struct Originated {
    pub kind: ErrorMessage,
    pub multicast_exception: bool,
    pub arrival: Arrival,
}

#[derive(Clone, Copy)]
struct SubnetMatch {
    ip: IpAddr,
    bits: u32,
    matched_len: u8,
    broadcast: bool,
}

impl SubnetMatch {
    fn new(addr: core::net::Ipv4Addr) -> Self {
        Self { ip: IpAddr::V4(addr), bits: u32::from(addr), matched_len: 0, broadcast: false }
    }

    fn consider(&mut self, prefix: ntcp_path::IpPrefix) {
        let IpAddr::V4(network) = prefix.network() else {
            return;
        };
        let len = prefix.length();
        if len == 0 || !prefix.contains(self.ip) {
            return;
        }
        // RFC 3021: /31 point-to-point links and /32 host routes have no
        // directed-broadcast or subnet-zero address, and override coarser prefixes.
        if len >= 31 {
            if len > self.matched_len {
                self.matched_len = len;
                self.broadcast = false;
            }
            return;
        }
        if len >= self.matched_len {
            let net = u32::from(network);
            let host_mask = !0u32 >> len;
            let is_bcast = self.bits == (net | host_mask) || self.bits == net;
            if len > self.matched_len {
                self.matched_len = len;
                self.broadcast = is_bcast;
            } else {
                self.broadcast |= is_bcast;
            }
        }
    }
}

#[cold]
#[inline(never)]
fn ipv4_subnet_broadcast_on_link<const N: usize>(
    paths: &ntcp_path::PathService,
    ports: &[Option<crate::Port>],
    link: LinkId,
    local_ip: IpAddr,
    addrs: [core::net::Ipv4Addr; N],
) -> bool {
    let mut matches = addrs.map(SubnetMatch::new);
    let configured_subnet = ports
        .get(link.index())
        .and_then(|p| p.filter(|p| p.link == link))
        .and_then(|p| p.ipv4_subnet)
        .filter(|p| p.length() > 0);
    if let Some(subnet) = configured_subnet {
        for m in &mut matches {
            m.consider(subnet);
        }
    }
    let covered_by_configured = matches.map(|m| m.matched_len != 0);
    let matches_link_route = |route: ntcp_path::Route| {
        route.link == link
            && route.destination.length() > 0
            && route.destination.network().is_ipv4()
            && route.source.is_none_or(|p| p.contains(local_ip))
            && route.dscp.is_none_or(|d| d.value() == 0)
    };
    for entry in paths.route_administrations() {
        let route = entry.definition;
        if !matches_link_route(route) || !matches!(route.next_hop, ntcp_path::NextHop::OnLink) {
            continue;
        }
        let host_override = route.destination.length() >= 31;
        for (m, &in_configured) in matches.iter_mut().zip(&covered_by_configured) {
            // An explicit `link_ipv4_subnet` defines directed-broadcast and
            // subnet-zero addresses for every address it covers; narrower
            // <= /30 `OnLink` routes inside it must not invent sub-broadcasts,
            // while RFC 3021 /31 and /32 `OnLink` routes can still override
            // broadcast -> unicast.
            if !in_configured || host_override {
                m.consider(route.destination);
            }
        }
    }
    // Explicit `link_ipv4_subnet` and `OnLink` routes (including RFC 3021 /31
    // and /32 host overrides) define connected-subnet broadcast classification
    // on this link; only fall back to `Forwarder` subnet prefixes (<= /30) for
    // addresses and link-owned local sources not already covered by an explicit
    // connected subnet or `OnLink` route.
    let connected = matches.map(|m| m.matched_len != 0);
    if connected.iter().any(|&c| !c) {
        let covered_by_connected = |addr: IpAddr| {
            configured_subnet.is_some_and(|s| s.contains(addr))
                || paths.route_administrations().any(|e| {
                    let r = e.definition;
                    matches_link_route(r)
                        && matches!(r.next_hop, ntcp_path::NextHop::OnLink)
                        && r.destination.contains(addr)
                })
        };
        for entry in paths.route_administrations() {
            let route = entry.definition;
            if !matches_link_route(route)
                || !matches!(route.next_hop, ntcp_path::NextHop::Forwarder(_))
                || route.destination.length() > 30
            {
                continue;
            }
            let owns_uncovered_local = paths.sources().any(|(id, addr)| {
                let ip = addr.address();
                route.destination.contains(ip)
                    && paths.owns_source(id, link).unwrap_or(false)
                    && !covered_by_connected(ip)
            });
            if !owns_uncovered_local {
                continue;
            }
            for (m, &is_connected) in matches.iter_mut().zip(&connected) {
                if !is_connected {
                    m.consider(route.destination);
                }
            }
        }
    }
    matches.into_iter().any(|m| m.broadcast)
}

#[cold]
#[inline(never)]
fn invoking_source_address(invoking: &[u8]) -> Option<IpAddr> {
    match invoking.first()? >> 4 {
        4 => {
            let src = invoking.get(12..16)?;
            Some(IpAddr::V4(core::net::Ipv4Addr::new(src[0], src[1], src[2], src[3])))
        }
        6 => {
            let src: [u8; 16] = invoking.get(8..24)?.try_into().ok()?;
            Some(IpAddr::V6(core::net::Ipv6Addr::from(src)))
        }
        _ => None,
    }
}

#[cold]
#[inline(never)]
fn icmp_reply_routable(
    paths: &ntcp_path::PathService,
    ports: &[Option<crate::Port>],
    arrival: Arrival,
    destination: IpAddr,
    first_hop: IpAddr,
) -> bool {
    let Ok(dst) = crate::scoped(destination, Some(arrival.link)) else {
        return false;
    };
    let Ok(via) = crate::scoped(first_hop, Some(arrival.link)) else {
        return false;
    };
    let Ok(dscp) = Dscp::new(0) else {
        return false;
    };
    let Ok(resolved) =
        paths.resolve_via(ntcp_path::PathRequest { source: arrival.local, destination: dst, dscp }, via)
    else {
        return false;
    };
    let key = resolved.key();
    if is_link_local(destination) && key.link() != arrival.link {
        return false;
    }
    if destination.is_ipv6() && !paths.link(key.link()).is_ok_and(|l| l.mtu >= 1280) {
        return false;
    }
    ports
        .get(key.link().index())
        .and_then(|p| p.filter(|p| p.link == key.link()))
        .is_some_and(|port| match (port.forwarding, key.next_hop()) {
            (crate::Forwarding::Forwarder(a), ntcp_path::ResolvedNextHop::Forwarder(b)) => a == b,
            (crate::Forwarding::IpNextHop, ntcp_path::ResolvedNextHop::Address(_)) => true,
            _ => false,
        })
}

#[cold]
#[inline(never)]
fn ipv4_reply_egress_link(
    paths: &ntcp_path::PathService,
    source: SourceId,
    destination: core::net::Ipv4Addr,
    first_hop: core::net::Ipv4Addr,
) -> Option<LinkId> {
    let dst = ScopedAddress::new(IpAddr::V4(destination), None).ok()?;
    let via = ScopedAddress::new(IpAddr::V4(first_hop), None).ok()?;
    let dscp = Dscp::new(0).ok()?;
    paths
        .resolve_via(ntcp_path::PathRequest { source, destination: dst, dscp }, via)
        .ok()
        .map(|resolved| resolved.key().link())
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
fn ipv4_subnet_broadcast_invoking(
    paths: &ntcp_path::PathService,
    ports: &[Option<crate::Port>],
    arrival: Arrival,
    invoking: &[u8],
) -> bool {
    if invoking.first().is_none_or(|b| b >> 4 != 4) {
        return false;
    }
    let (Some(flags), Some(&proto), Some(src), Some(dst)) =
        (invoking.get(6..8), invoking.get(9), invoking.get(12..16), invoking.get(16..20))
    else {
        return false;
    };
    let header = usize::from(invoking[0] & 15) * 4;
    let src = core::net::Ipv4Addr::new(src[0], src[1], src[2], src[3]);
    let dst = core::net::Ipv4Addr::new(dst[0], dst[1], dst[2], dst[3]);
    if u16::from_be_bytes([flags[0], flags[1]]) & 0x1fff != 0
        || dst.is_multicast()
        || dst.is_broadcast()
        || dst.is_unspecified()
        || !admissible_source(IpAddr::V4(src))
        || (proto == 1 && !invoking.get(header).is_some_and(|&k| matches!(k, 0 | 8 | 13..=18)))
    {
        return true;
    }
    let local_ip = paths
        .source_address(arrival.local)
        .map_or(IpAddr::V4(dst), |s| s.address());
    if ipv4_subnet_broadcast_on_link(paths, ports, arrival.link, local_ip, [src, dst]) {
        return true;
    }
    ipv4_reply_egress_link(paths, arrival.local, src, src)
        .filter(|&egress| egress != arrival.link)
        .is_some_and(|egress| ipv4_subnet_broadcast_on_link(paths, ports, egress, local_ip, [src]))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn queue_originated(
    errors: &mut RateLimiter,
    icmp_output: &mut IcmpOutput,
    drops: &mut ntcp::DropRecorder,
    paths: &ntcp_path::PathService,
    ports: &[Option<crate::Port>],
    now: Instant,
    error: Originated,
    invoking: &[u8],
) {
    if icmp_output.limits.messages == 0 {
        return;
    }
    let Originated { kind, multicast_exception, arrival } = error;
    if (arrival.link_multicast && !multicast_exception)
        || ipv4_subnet_broadcast_invoking(paths, ports, arrival, invoking)
    {
        return;
    }
    let Some(invoking_src) = invoking_source_address(invoking) else {
        return;
    };
    if !icmp_reply_routable(paths, ports, arrival, invoking_src, invoking_src) {
        return;
    }
    if !icmp_output.room() {
        drops.record(DropReason::IcmpOutputDropped, now, 0, || ntcp::DropSubject::of_ip_packet(invoking));
        return;
    }
    let Some(sent) = originate(errors, now, kind, multicast_exception, arrival, invoking, |r| route_prefix(paths, r, arrival.link)) else {
        return;
    };
    let Some(message) = build(sent, invoking) else {
        icmp_output.counters.dropped += 1;
        drop_icmp_output(drops, now, DropReason::IcmpOutputDropped, sent.ip);
        return;
    };
    icmp_output.counters.errors += 1;
    if let Some(displaced) = icmp_output.push(sent.ip, sent.link, message, None, Some(sent.kind)) {
        drop_icmp_output(drops, now, DropReason::IcmpOutputDropped, displaced);
    }
}

pub(crate) fn route_prefix(paths: &ntcp_path::PathService, ip: IpMetadata, link: LinkId) -> u8 {
    let zone = is_link_local(ip.source).then_some(link);
    let Some(source) = paths.sources().find(|(_, a)| a.address() == ip.source && a.zone() == zone).map(|(id, _)| id) else {
        return 128;
    };
    let (Ok(destination), Ok(dscp)) = (crate::scoped(ip.destination, Some(link)), Dscp::new(0)) else {
        return 128;
    };
    paths
        .resolve(ntcp_path::PathRequest { source, destination, dscp })
        .and_then(|r| paths.route(r.key().route()))
        .map_or(128, |route| route.destination.length())
}

#[cold]
#[inline(never)]
fn drop_icmp_output(drops: &mut ntcp::DropRecorder, now: Instant, reason: DropReason, ip: IpMetadata) {
    let protocol = if ip.destination.is_ipv4() { 1 } else { 58 };
    drops.record(reason, now, 0, || ntcp::DropSubject::Ip {
        source: ip.source,
        destination: ip.destination,
        protocol,
    });
}

pub(crate) fn processed_upper_layer(protocol: u8) -> bool {
    matches!(protocol, ntcp_ip::PROTOCOL_TCP | ntcp_ip::PROTOCOL_UDP | 58 | 59)
}
