#![no_std]
use core::net::{IpAddr, Ipv4Addr};
use ntcp::{EncodedIpv4Options, IpMetadata, Ipv4Options, Ipv4TimestampProvider, OutgoingIpv4Options};
pub use ntcp_ip_common::{Error, PROTOCOL_TCP, PROTOCOL_UDP, UDP_HEADER, checksum};
pub const IPV4_HEADER: usize = 20;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    pub ip: IpMetadata,
    pub hop_limit: u8,
    pub dscp: u8,
    pub ecn: u8,
    pub ipv4_options: OutgoingIpv4Options,
}

impl From<ntcp::Transmit> for Header {
    fn from(t: ntcp::Transmit) -> Self {
        Self { ip: t.ip, hop_limit: t.hop_limit, dscp: t.dscp, ecn: t.ecn, ipv4_options: t.ipv4_options }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Packet<'a> {
    pub ip: IpMetadata,
    pub traffic_class: u8,
    pub hop_limit: u8,
    pub protocol: u8,
    pub ipv4_options: Ipv4Options,
    pub payload: &'a [u8],
}

//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.7
//= reason=Endpoint parsing accepts every TTL, including zero and one, after structural and checksum validation; originating TTL zero remains invalid.
//# A host MUST NOT discard a datagram just because it was received with TTL
//# less than 2.

//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
//# A host MUST support originating a source route and MUST be able to act as
//# the final destination of a source route.

//= https://www.rfc-editor.org/rfc/rfc6864#section-4.1
//# The IPv4 ID field MUST NOT be used for purposes other than fragmentation
//# and reassembly.

//= https://www.rfc-editor.org/rfc/rfc6864#section-4.1
//# All devices that examine IPv4 headers MUST ignore the IPv4 ID field of
//# atomic datagrams.
//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
//# All IP options (except NOP or END-OF-LIST) received in datagrams MUST be
//# passed to the transport layer (or to ICMP processing when the datagram is
//# an ICMP message). The IP and transport layer MUST each interpret those IP
//# options that they understand and silently ignore the others.
pub fn parse(bytes: &[u8], source_routes_enabled: bool) -> Result<Packet<'_>, Error> {
    parse_checked(bytes, source_routes_enabled, true)
}

pub fn parse_received(bytes: &[u8], source_routes_enabled: bool) -> Result<Packet<'_>, Error> {
    parse_checked(bytes, source_routes_enabled, false)
}

fn parse_checked(bytes: &[u8], sr: bool, verify_sum: bool) -> Result<Packet<'_>, Error> {
    let p = parse_raw(bytes, false, verify_sum, sr)?;
    Ok(Packet { ip: p.ip, traffic_class: p.traffic_class, hop_limit: p.hop_limit, protocol: p.protocol, ipv4_options: p.ipv4_options, payload: p.payload })
}

#[inline]
fn parse_raw(bytes: &[u8], fragments: bool, verify_sum: bool, source_routes_enabled: bool) -> Result<FragmentPacket<'_>, Error> {
    let (header, total, fragmentation) = bounds(bytes, fragments, verify_sum)?;
    if total != bytes.len() { return Err(Error::Length); }
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2
    //# When received options are passed up to TCP from the IP layer, a TCP
    //# implementation MUST ignore options that it does not understand (MUST-
    //# 50).
    let ipv4_options = Ipv4Options::parse(&bytes[20..header], source_routes_enabled).map_err(|_| Error::Options)?;
    Ok(FragmentPacket {
        ip: addresses(bytes), traffic_class: bytes[1], hop_limit: bytes[8], protocol: bytes[9],
        ipv4_options, fragmentation, header: &bytes[..header], payload: &bytes[header..],
    })
}

#[inline]
fn v4(b: &[u8]) -> Ipv4Addr { Ipv4Addr::new(b[0], b[1], b[2], b[3]) }
#[inline]
fn addresses(h: &[u8]) -> IpMetadata { IpMetadata { source: v4(&h[12..16]).into(), destination: v4(&h[16..20]).into() } }

//= https://www.rfc-editor.org/rfc/rfc791#section-3.1
//# The Version field indicates the format of the internet header. This
//# document describes version 4.

//= https://www.rfc-editor.org/rfc/rfc791#section-3.1
//# Internet Header Length is the length of the internet header in 32 bit
//# words, and thus points to the beginning of the data. Note that the
//# minimum value for a correct header is 5.

//= https://www.rfc-editor.org/rfc/rfc791#section-1.4
//# The Header Checksum provides a verification that the information used in
//# processing internet datagram has been transmitted correctly. The data may
//# contain errors. If the header checksum fails, the internet datagram is
//# discarded at once by the entity which detects the error.

//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.1
//# A datagram whose version number is not 4 MUST be silently discarded.

//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.2
//# A host MUST verify the IP header checksum on every received datagram and
//# silently discard every datagram that has a bad checksum.
/// Structural IPv4 header and total packet bounds for link-layer frame delimiting.
///
/// Defers header checksum, reserved flag bit (`0x8000`), fragmentation, and
/// option validation to IP ingress so checksum precedence and ICMPv4 Parameter
/// Problem origination match raw IP delivery.
pub fn ipv4_frame_bounds(b: &[u8]) -> Result<(usize, usize), Error> {
    if b.len() < IPV4_HEADER { return Err(Error::Truncated); }
    if b[0] >> 4 != 4 { return Err(Error::Version); }
    let header = usize::from(b[0] & 15) * 4;
    let total = usize::from(u16::from_be_bytes([b[2], b[3]]));
    if header < IPV4_HEADER || total < header { return Err(Error::Length); }
    if b.len() < header { return Err(Error::Truncated); }
    Ok((header, total))
}

pub fn ipv4_bounds(b: &[u8]) -> Result<(usize, usize), Error> {
    let (h, t, _) = bounds(b, false, true)?;
    Ok((h, t))
}

pub fn ipv4_fragment_bounds(b: &[u8]) -> Result<(usize, usize, Fragmentation), Error> { bounds(b, true, true) }
pub fn ipv4_received_bounds(b: &[u8]) -> Result<(usize, usize, Fragmentation), Error> { bounds(b, true, false) }

pub fn header_error(b: &[u8], error: Error) -> bool {
    match error {
        Error::Truncated | Error::Version | Error::Invalid | Error::Checksum | Error::Options => true,
        Error::Length => bounds(b, true, false).is_err(),
        _ => false,
    }
}

fn bounds(b: &[u8], fragments: bool, verify_sum: bool) -> Result<(usize, usize, Fragmentation), Error> {
    let (header, total) = ipv4_frame_bounds(b)?;
    if verify_sum && header_checksum(&b[..header]) != 0 { return Err(Error::Checksum); }
    let flags = u16::from_be_bytes([b[6], b[7]]);
    if flags & 0x8000 != 0 { return Err(Error::Invalid); }
    if !fragments && flags & 0x3fff != 0 { return Err(Error::FragmentationUnsupported); }
    Ok((header, total, Fragmentation {
        identification: u16::from_be_bytes([b[4], b[5]]),
        dont_fragment: flags & 0x4000 != 0,
        more_fragments: flags & 0x2000 != 0,
        offset: (flags & 0x1fff) * 8,
    }))
}

/// Cold-path RFC 1122 §3.2.2.5 ICMPv4 Parameter Problem (Type 12 Code 0)
/// pointer diagnosis for an IPv4 packet rejected for a header or option defect.
///
/// Validates structural bounds and header checksum first so corrupted,
/// truncated, wrong-version, or length-invalid headers stay silent drops.
//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.2.5
//# A host SHOULD generate Parameter Problem messages.
#[cold]
#[inline(never)]
pub fn parameter_problem_pointer(bytes: &[u8], source_routes_enabled: bool) -> Option<u8> {
    if bytes.len() < IPV4_HEADER || bytes[0] >> 4 != 4 {
        return None;
    }
    let header = usize::from(bytes[0] & 15) * 4;
    let total = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
    if header < IPV4_HEADER || total < header || bytes.len() != total {
        return None;
    }
    if header_checksum(&bytes[..header]) != 0 {
        return None;
    }
    if u16::from_be_bytes([bytes[6], bytes[7]]) & 0x8000 != 0 {
        return Some(6);
    }
    Ipv4Options::parameter_problem_pointer(&bytes[IPV4_HEADER..header], source_routes_enabled)
}

#[inline]
fn header_checksum(header: &[u8]) -> u16 {
    match <&[u8; IPV4_HEADER]>::try_from(header) { Ok(base) => checksum(base), Err(_) => checksum(header) }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fragmentation {
    pub identification: u16,
    pub dont_fragment: bool,
    pub more_fragments: bool,
    pub offset: u16,
}

impl Fragmentation {
    pub fn is_complete(&self) -> bool { !self.more_fragments && self.offset == 0 }
}

#[derive(Clone, Copy, Debug)]
pub struct FragmentPacket<'a> {
    pub ip: IpMetadata,
    pub traffic_class: u8,
    pub hop_limit: u8,
    pub protocol: u8,
    pub ipv4_options: Ipv4Options,
    pub fragmentation: Fragmentation,
    pub header: &'a [u8],
    pub payload: &'a [u8],
}

#[derive(Clone, Copy)]
pub struct PlainTcp<'a> { bytes: &'a [u8] }

impl<'a> PlainTcp<'a> {
    #[inline]
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        let h = bytes.first_chunk::<IPV4_HEADER>()?;
        if h[0] != 0x45
            || h[9] != PROTOCOL_TCP
            || u16::from_be_bytes([h[6], h[7]]) & !0x4000 != 0
            || usize::from(u16::from_be_bytes([h[2], h[3]])) != bytes.len()
            || checksum(h) != 0
        {
            return None;
        }
        Some(Self { bytes })
    }

    #[inline]
    pub fn parse_header_only(bytes: &'a [u8]) -> Option<Self> {
        let tcp_words = bytes.get(IPV4_HEADER + 12)? >> 4;
        if tcp_words < 5 || bytes.len() != IPV4_HEADER + usize::from(tcp_words) * 4 { return None; }
        Self::parse(bytes)
    }

    pub fn bytes(self) -> &'a [u8] { self.bytes }
    pub fn addresses(self) -> (Ipv4Addr, Ipv4Addr) { (v4(&self.bytes[12..16]), v4(&self.bytes[16..20])) }
    pub fn ip(self) -> IpMetadata { addresses(self.bytes) }
    pub fn traffic_class(self) -> u8 { self.bytes[1] }
    pub fn payload(self) -> &'a [u8] { &self.bytes[IPV4_HEADER..] }
}

pub fn parse_fragment(bytes: &[u8], source_routes_enabled: bool) -> Result<FragmentPacket<'_>, Error> {
    parse_raw(bytes, true, true, source_routes_enabled)
}

#[derive(Clone, Copy, Debug)]
pub struct Fragmenter {
    first: [u8; 60],
    first_len: u8,
    later: [u8; 60],
    later_len: u8,
    data_len: u16,
}

impl Fragmenter {
    pub fn new(header: Header, protocol: u8, identification: u16, data_len: usize, timestamp: u32) -> Result<Self, Error> {
        Self::build(header, Area::Originate(timestamp), protocol, identification, data_len)
    }

    pub fn with_options(header: Header, options: &EncodedIpv4Options, protocol: u8, identification: u16, data_len: usize) -> Result<Self, Error> {
        Self::build(header, Area::Encoded(options), protocol, identification, data_len)
    }

    fn build(header: Header, area: Area<'_>, protocol: u8, identification: u16, data_len: usize) -> Result<Self, Error> {
        let (IpAddr::V4(source), IpAddr::V4(destination)) = (header.ip.source, header.ip.destination) else { return Err(Error::Version); };
        if header.hop_limit == 0 || header.dscp > 63 || header.ecn > 3 { return Err(Error::Invalid); }
        let mut options = [0; 40];
        let (destination, option_len) = option_area(header.ipv4_options, source, destination, area, &mut options)?;
        if data_len > usize::from(u16::MAX) - IPV4_HEADER - option_len { return Err(Error::Length); }
        let mut copied = [0; 40];
        let copied_len = ntcp::copied_fragment_options(&options[..option_len], &mut copied).map_err(|_| Error::Options)?;
        let template = |opts: &[u8]| {
            let mut h = [0; 60];
            (h[0], h[1], h[8], h[9]) = (0x40 | ((IPV4_HEADER + opts.len()) / 4) as u8, (header.dscp << 2) | header.ecn, header.hop_limit, protocol);
            h[4..6].copy_from_slice(&identification.to_be_bytes());
            h[12..16].copy_from_slice(&source.octets());
            h[16..20].copy_from_slice(&destination.octets());
            h[IPV4_HEADER..IPV4_HEADER + opts.len()].copy_from_slice(opts);
            h
        };
        Ok(Self {
            first: template(&options[..option_len]), first_len: (IPV4_HEADER + option_len) as u8,
            later: template(&copied[..copied_len]), later_len: (IPV4_HEADER + copied_len) as u8,
            data_len: data_len as u16,
        })
    }

    pub fn header_len(&self, offset: usize) -> usize { usize::from(if offset == 0 { self.first_len } else { self.later_len }) }

    //= https://www.rfc-editor.org/rfc/rfc791#section-3.1
    //# This field indicates where in the datagram this fragment belongs. The
    //# fragment offset is measured in units of 8 octets (64 bits). The first
    //# fragment has offset zero.
    pub fn fragment_len(&self, offset: usize, packet_limit: usize) -> Result<usize, Error> {
        let rem = usize::from(self.data_len).checked_sub(offset).filter(|n| *n != 0 && offset.is_multiple_of(8)).ok_or(Error::Invalid)?;
        let room = packet_limit.checked_sub(self.header_len(offset)).ok_or(Error::Length)?;
        if rem <= room { return Ok(rem); }
        match room & !7 { 0 => Err(Error::Length), len => Ok(len) }
    }

    pub fn encode(&self, packet: &mut [u8], offset: usize, data: &[u8]) -> Result<usize, Error> {
        let end = offset.checked_add(data.len()).ok_or(Error::Length)?;
        let total = usize::from(self.data_len);
        let more = end < total;
        if data.is_empty() || end > total || !offset.is_multiple_of(8) || (more && !data.len().is_multiple_of(8)) || (offset == 0 && !more) {
            return Err(Error::Invalid);
        }
        let (tpl, hl) = if offset == 0 { (&self.first, usize::from(self.first_len)) } else { (&self.later, usize::from(self.later_len)) };
        let len = hl + data.len();
        let packet = packet.get_mut(..len).ok_or(Error::Length)?;
        packet[..hl].copy_from_slice(&tpl[..hl]);
        packet[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        let flags = 0x4000 | if more { 0x2000 } else { 0 } | (offset / 8) as u16;
        packet[6..8].copy_from_slice(&flags.to_be_bytes());
        let sum = checksum(&packet[..hl]);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
        packet[hl..].copy_from_slice(data);
        Ok(len)
    }
}

//= https://www.rfc-editor.org/rfc/rfc1191#section-2
//= reason=The atomic IPv4 codec sets DF on every packet it encodes and ntcp_ip::Fragmenter sets DF on every fragment, which every Host-originated fragment keeps outside owner-disabled routes; the codec's ECN/DSCP matrix asserts 0x4000 with no fragment offset. Keeping DF is the selected behavior wherever the host performs Path MTU Discovery, not optional clear-DF termination. On an IPv4 route or path whose owner disabled discovery (RFC 1191 section 6.6, the user's recorded decision B, 1191-093) the host performs none, and its TCP, Host::udp_send_datagram and Echo reply packets, source fragments included, leave DF clear with leased Identifications. User disposition (recorded): a native connection whose application sets IP_MTU_DISCOVER=IP_PMTUDISC_DONT does not perform Path MTU Discovery with its ordinary output, which it sends as IPv4 TCP packets without DF, each carrying an Identification leased from the Host allocator for its (source, destination, TCP) tuple; its PLPMTUD probes keep DF.
//# and sends all datagrams on that path with the DF bit set.

//= https://www.rfc-editor.org/rfc/rfc1191#section-2
//= reason=Enabled IPv4 PMTUD retains DF in the codec and reacts to validated lower-MTU feedback; zero-MTU and family-floor tests exercise decrease and bounded repair. This is not a claim about arbitrary external embeddings.
//# Normally, the host continues to set DF in all datagrams, so that if the route
//# changes and the new PMTU is lower, it will be discovered.

pub fn encode(packet: &mut [u8], transmit: ntcp::Transmit, timestamp: u32) -> Result<usize, Error> {
    let len = transmit.len;
    encode_present(packet, transmit.into(), PROTOCOL_TCP, len, Area::Originate(timestamp), len)
}

pub fn encode_with(packet: &mut [u8], transmit: ntcp::Transmit, provider: &mut dyn Ipv4TimestampProvider) -> Result<usize, Error> {
    let len = transmit.len;
    encode_present(packet, transmit.into(), PROTOCOL_TCP, len, Area::Record(provider), len)
}

#[inline]
fn check_shared_tcp(tcp_header_len: usize, total_len: usize) -> Result<(), Error> {
    if !(20..=60).contains(&tcp_header_len) || !tcp_header_len.is_multiple_of(4) || tcp_header_len > total_len { return Err(Error::Length); }
    Ok(())
}

#[derive(Default)]
pub struct TcpHeaderCache(Option<(IpMetadata, [u8; IPV4_HEADER])>);

impl TcpHeaderCache {
    pub fn encode(&mut self, packet: &mut [u8], transmit: &ntcp::Transmit, timestamp: u32) -> Result<usize, Error> {
        self.encode_present(packet, transmit, timestamp, transmit.len)
    }

    pub fn encode_shared_header(&mut self, packet: &mut [u8], transmit: &ntcp::Transmit, timestamp: u32, tcp_header_len: usize) -> Result<usize, Error> {
        check_shared_tcp(tcp_header_len, transmit.len)?;
        self.encode_present(packet, transmit, timestamp, tcp_header_len)
    }

    #[inline]
    fn encode_present(&mut self, packet: &mut [u8], transmit: &ntcp::Transmit, timestamp: u32, present: usize) -> Result<usize, Error> {
        let plain = transmit.ipv4_options.is_empty();
        if plain
            && let Some((ip, header)) = &mut self.0
            && *ip == transmit.ip
            && header[8] == transmit.hop_limit
            && header[1] >> 2 == transmit.dscp
            && header[1] & 3 == transmit.ecn
        {
            let total = IPV4_HEADER.checked_add(transmit.len).and_then(|l| u16::try_from(l).ok()).ok_or(Error::Length)?;
            let stored = IPV4_HEADER.checked_add(present).ok_or(Error::Length)?;
            if packet.len() < stored { return Err(Error::Length); }
            let old = u16::from_be_bytes([header[2], header[3]]);
            if total != old {
                let check = u16::from_be_bytes([header[10], header[11]]);
                let sum = u32::from(!check) + u32::from(!old) + u32::from(total);
                let sum = (sum & 0xffff) + (sum >> 16);
                let check = !((sum as u16).wrapping_add((sum >> 16) as u16));
                header[2..4].copy_from_slice(&total.to_be_bytes());
                header[10..12].copy_from_slice(&check.to_be_bytes());
            }
            packet[..IPV4_HEADER].copy_from_slice(header);
            return Ok(stored);
        }
        let stored = encode_present(packet, (*transmit).into(), PROTOCOL_TCP, transmit.len, Area::Originate(timestamp), present)?;
        if plain { self.0 = Some((transmit.ip, packet[..IPV4_HEADER].try_into().unwrap())); }
        Ok(stored)
    }
}

pub fn write_connected_header(headroom: &mut [u8], segment: ntcp::ConnectedIpHeader<'_>) -> Result<usize, Error> {
    write_connected_header_fields(headroom, segment.fields(), segment.tcp_len(), segment.address_protocol_sum())
}

#[inline]
fn write_connected_header_fields(headroom: &mut [u8], fields: ntcp::IpHeader, tcp_len: usize, address_protocol_sum: u16) -> Result<usize, Error> {
    let (IpAddr::V4(source), IpAddr::V4(destination)) = (fields.ip.source, fields.ip.destination) else { return Err(Error::Version); };
    let total = tcp_len.checked_add(IPV4_HEADER).and_then(|l| u16::try_from(l).ok()).ok_or(Error::Length)?;
    let header = headroom.get_mut(..IPV4_HEADER).ok_or(Error::Length)?;
    if fields.hop_limit == 0 || fields.dscp > 63 || fields.ecn > 3 { return Err(Error::Invalid); }
    let first = u16::from_be_bytes([0x45, fields.dscp << 2 | fields.ecn]);
    let sum = u32::from(address_protocol_sum) + u32::from(first) + u32::from(total) + 0x4000 + (u32::from(fields.hop_limit) << 8);
    let sum = (sum & 0xffff) + (sum >> 16);
    let check = !((sum as u16).wrapping_add((sum >> 16) as u16));
    header[..2].copy_from_slice(&first.to_be_bytes());
    header[2..4].copy_from_slice(&total.to_be_bytes());
    header[4..8].copy_from_slice(&[0, 0, 0x40, 0]);
    header[8..10].copy_from_slice(&[fields.hop_limit, PROTOCOL_TCP]);
    header[10..12].copy_from_slice(&check.to_be_bytes());
    header[12..16].copy_from_slice(&source.octets());
    header[16..20].copy_from_slice(&destination.octets());
    Ok(IPV4_HEADER)
}

pub fn encode_datagram(packet: &mut [u8], header: Header, protocol: u8, len: usize, timestamp: u32) -> Result<usize, Error> {
    encode_present(packet, header, protocol, len, Area::Originate(timestamp), len)
}

pub fn encode_datagram_with_options(packet: &mut [u8], header: Header, options: &EncodedIpv4Options, protocol: u8, len: usize) -> Result<usize, Error> {
    encode_present(packet, header, protocol, len, Area::Encoded(options), len)
}

enum Area<'a> { Originate(u32), Record(&'a mut dyn Ipv4TimestampProvider), Encoded(&'a EncodedIpv4Options) }

fn option_area(outgoing: OutgoingIpv4Options, source: Ipv4Addr, destination: Ipv4Addr, area: Area<'_>, out: &mut [u8; 40]) -> Result<(Ipv4Addr, usize), Error> {
    match area {
        Area::Originate(ts) => outgoing.encode(source, destination, ts, out).map_err(|_| Error::Options),
        Area::Record(p) => outgoing.encode_with(source, destination, p, out).map_err(|_| Error::Options),
        Area::Encoded(encoded) => {
            if !outgoing.is_empty() || encoded.final_destination() != destination { return Err(Error::Options); }
            let bytes = encoded.as_bytes();
            out[..bytes.len()].copy_from_slice(bytes);
            Ok((encoded.destination(), bytes.len()))
        }
    }
}

pub fn encode_udp(packet: &mut [u8], header: Header, source_port: u16, destination_port: u16, payload_len: usize, timestamp: u32) -> Result<usize, Error> {
    let len = ntcp_ip_common::encode_udp(header.ip.source, header.ip.destination, source_port, destination_port, packet.get_mut(IPV4_HEADER..).ok_or(Error::Length)?, payload_len)?;
    encode_datagram(packet, header, PROTOCOL_UDP, len, timestamp)
}

pub fn encode_shared_header(packet: &mut [u8], transmit: ntcp::Transmit, timestamp: u32, tcp_header_len: usize) -> Result<usize, Error> {
    check_shared_tcp(tcp_header_len, transmit.len)?;
    let len = transmit.len;
    encode_present(packet, transmit.into(), PROTOCOL_TCP, len, Area::Originate(timestamp), tcp_header_len)
}

//= https://www.rfc-editor.org/rfc/rfc791#section-3.1
//# Total Length is the length of the datagram, measured in octets, including
//# internet header and data. This field allows the length of a datagram to
//# be up to 65,535 octets.

//= https://www.rfc-editor.org/rfc/rfc791#section-3.1
//# Bit 0: reserved, must be zero
//# Bit 1: (DF) 0 = May Fragment, 1 = Don't Fragment.
//# Bit 2: (MF) 0 = Last Fragment, 1 = More Fragments.

//= https://www.rfc-editor.org/rfc/rfc791#section-3.1
//# This field indicates the next level protocol used in the data portion of
//# the internet datagram. The values for various protocols are specified in
//# "Assigned Numbers" [9].

//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.7
//# A host MUST NOT send a datagram with a Time-to-Live (TTL) value of zero.

//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.7
//# The IP layer MUST provide a means for the transport layer to set the TTL
//# field of every datagram that is sent. When a fixed TTL value is used, it
//# MUST be configurable. The current suggested value will be published in
//# the "Assigned Numbers" RFC.

//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
//# There MUST be a means for the transport layer to specify IP options to be
//# included in transmitted IP datagrams (see Section 3.4).

//= https://www.rfc-editor.org/rfc/rfc6864#section-4
//# Atomic datagrams: (DF==1)&&(MF==0)&&(frag_offset==0)

//= https://www.rfc-editor.org/rfc/rfc6864#section-4.1
//# Originating sources MAY set the IPv4 ID field of atomic datagrams to any
//# value.
//= https://www.rfc-editor.org/rfc/rfc4821#section-4
//= reason=Host fragmentation mimics IPv6 and happens only in the host: Host UDP datagrams in Fragment mode and the Host's Echo Replies (a reply to an IPv4 source-routed Echo Request takes the reversed, policy-authorized return route, registers no adjunct demand and is never sized by an adjunct-confirmed bound, while IPv6 Echo Replies use only owner-configured routes) leave through one datagram emitter (Host::transmit, crates/stacks/ntcp-host/src/emitter.rs) that cuts an IPv4 datagram larger than the connectionless effective size with ntcp_ip::Fragmenter, which sets DF on every fragment, just as it cuts IPv6 (every fragment repeats the unfragmentable part, the base header and on an owner-configured Segment Routing route its Segment Routing Header, before the Fragment header, and the first fragment holds the complete upper-layer header); the atomic IPv4 encoder (encode_present) sets DF on every unfragmented packet, and TCP never enters source fragmentation. Host tests assert DF on every IPv4 fragment and packet of a fragmented send, the tun_echo IPv4 path asserts DF on TCP packets and PLPMTUD probes, and the integration/rfc_host fragment, fragment-ptb and adjunct-silence cases check DF on every captured IPv4 fragment and probe. User disposition of the SHOULD (recorded): an application that sets IP_MTU_DISCOVER=IP_PMTUDISC_DONT on a native socket gets its ordinary IPv4 TCP output without DF, an application-requested exception; every such packet carries an Identification leased from the Host allocator for its (source, destination, TCP) tuple, the RFC 6864 ceiling holds the packet instead of reusing a value, its PLPMTUD probes keep DF and TCP is never source-fragmented (ntcp-socket tests managed_dont_leases_identifiers_keeps_df_on_probes_and_holds_at_the_ceiling and dont_packets_are_identified_from_startup). User disposition for administratively flagged routes (recorded decision B): on an IPv4 route or path whose owner disabled discovery (RFC 1191 section 6.6, which RFC 4821 does not update) every packet of TCP, Host::udp_send, Host::udp_send_datagram and Echo replies, Host source fragments included, leaves DF clear with a leased Identification and a recomputed header checksum under the RFC 1122 section 3.3.3 sending limit, and no probe is sent there; fragments on enabled routes keep DF (ntcp-host tests disabled_ipv4_route_clears_df_on_udp_datagrams_and_source_fragments, disabling_one_ipv4_route_leaves_a_neighbor_route_keeping_df_on_fragments and disabled_ipv4_route_clears_df_on_whole_udp_send_datagrams).
//# All hosts SHOULD use IPv4 fragmentation in a mode that mimics IPv6 functionality. All fragmentation SHOULD be done on the host, and all IPv4 packets, including fragments, SHOULD have the DF bit set such that they will not be fragmented (again) in the network. See Section 8.
fn encode_present(packet: &mut [u8], header: Header, protocol: u8, transport_len: usize, area: Area<'_>, present: usize) -> Result<usize, Error> {
    let (IpAddr::V4(source), IpAddr::V4(destination)) = (header.ip.source, header.ip.destination) else { return Err(Error::Version); };
    let mut options = [0; 40];
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.1
    //# If the lower level is IP (or other protocol that provides this
    //# feature) and source routing is used, the interface must allow the
    //# route information to be communicated.  This is especially important
    //# so that the source and destination addresses used in the TCP checksum
    //# be the originating source and ultimate destination.  It is also
    //# important to preserve the return route to answer connection requests.
    let (destination, option_len) = option_area(header.ipv4_options, source, destination, area, &mut options)?;
    let header_len = IPV4_HEADER + option_len;
    let total_len = transport_len.checked_add(header_len).ok_or(Error::Length)?;
    let stored_len = header_len.checked_add(present).ok_or(Error::Length)?;
    if total_len > usize::from(u16::MAX) || stored_len > packet.len() { return Err(Error::Length); }
    if header.hop_limit == 0 || header.dscp > 63 || header.ecn > 3 { return Err(Error::Invalid); }
    if option_len != 0 { packet.copy_within(IPV4_HEADER..IPV4_HEADER + present, header_len); }
    let out = &mut packet[..header_len];
    out[0] = 0x40 | (header_len / 4) as u8;
    out[IPV4_HEADER..].copy_from_slice(&options[..option_len]);
    out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.1
    //# RFC 1122 allows that if a retransmitted packet is identical to the
    //# original packet (which implies not only that the data boundaries have
    //# not changed, but also that none of the headers have changed), then
    //# the same IPv4 Identification field MAY be used (see Section 3.2.1.5
    //# of RFC 1122) (MAY-4).
    //= https://www.rfc-editor.org/rfc/rfc3168#section-5.3
    //= reason=IPv4 example sets DF for all packets; ECN/DSCP matrix explicitly asserts DF and no fragment offset, including both ECT codepoints.
    //# ECN-capable packets MAY have the DF (Don't Fragment) bit set.
    out[4..8].copy_from_slice(&[0, 0, 0x40, 0]);
    out[10..12].fill(0);
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2
    //# Time to Live (TTL):  The TTL value used to send TCP segments MUST be
    //# configurable (MUST-49).
    out[8] = header.hop_limit;
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.9
    //# TCP implementations
    //# SHOULD pass the current Differentiated Services field value without
    //# change to the IP layer, when it sends segments on the connection
    //# (SHLD-22).

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.9
    //# The Differentiated Services field includes the 6-bit Differentiated
    //# Services Codepoint (DSCP) value.

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2
    //# Diffserv field:  The IP header value for the Diffserv field is given
    //# by the user.  This includes the bits of the Diffserv Codepoint
    //# (DSCP).

    //= https://www.rfc-editor.org/rfc/rfc3168#section-5
    //# This uses an ECN field in the IP header with two bits, making four ECN codepoints, '00' to '11'. The ECN-Capable Transport (ECT) codepoints '10' and '01' are set by the data sender to indicate that the end-points of the transport protocol are ECN-capable; we call them ECT(0) and ECT(1) respectively.
    out[1] = (header.dscp << 2) | (header.ecn & 3);
    out[9] = protocol;
    out[12..16].copy_from_slice(&source.octets());
    out[16..20].copy_from_slice(&destination.octets());
    let sum = header_checksum(out);
    out[10..12].copy_from_slice(&sum.to_be_bytes());
    Ok(stored_len)
}

pub fn quote_header(b: &[u8]) -> Result<(IpMetadata, usize, usize, u8), Error> {
    let (ip, h, t, p, _) = quote(b, false, true)?; Ok((ip, h, t, p))
}

pub fn egress_header(b: &[u8]) -> Result<(IpMetadata, usize, usize, u8), Error> {
    let (ip, h, t, p, _) = quote(b, false, false)?; Ok((ip, h, t, p))
}

pub fn quote_fragment_header(b: &[u8]) -> Result<(IpMetadata, usize, usize, u8, Fragmentation), Error> { quote(b, true, true) }

pub fn final_destination(b: &[u8]) -> Result<Ipv4Addr, Error> {
    match quote(b, true, true)?.0.destination { IpAddr::V4(d) => Ok(d), IpAddr::V6(_) => Err(Error::Version) }
}

fn quote(b: &[u8], fragments: bool, verify_sum: bool) -> Result<(IpMetadata, usize, usize, u8, Fragmentation), Error> {
    let (header, total, fragmentation) = bounds(b, fragments, verify_sum)?;
    let (mut destination, opt_len, mut options, mut off) = (v4(&b[16..20]), header - 20, [0; 40], 0);
    options[..opt_len].copy_from_slice(&b[20..header]);
    while off < opt_len {
        let kind = options[off];
        if kind == 0 { break; }
        if kind == 1 { off += 1; continue; }
        if off + 1 >= opt_len { return Err(Error::Options); }
        let len = usize::from(options[off + 1]);
        if len < 2 || len > opt_len - off { return Err(Error::Options); }
        if matches!(kind, 131 | 137) {
            if len < 3 || (len - 3) % 4 != 0 { return Err(Error::Options); }
            let ptr = usize::from(options[off + 2]);
            if ptr < 4 || (ptr <= len && (ptr - 4) % 4 != 0) { return Err(Error::Options); }
            if ptr <= len { destination = v4(&options[off + len - 4..off + len]); }
            options[off + 2] = (len + 1) as u8;
        }
        off += len;
    }
    Ipv4Options::parse(&options[..opt_len], true).map_err(|_| Error::Options)?;
    Ok((IpMetadata { source: v4(&b[12..16]).into(), destination: destination.into() }, header, total, b[9], fragmentation))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_tx(len: usize) -> ntcp::Transmit {
        ntcp::Transmit {
            ip: IpMetadata { source: Ipv4Addr::new(192, 0, 2, 30).into(), destination: Ipv4Addr::new(198, 51, 100, 71).into() },
            hop_limit: 64, dscp: 0, ecn: 0, flow_label: 0, ipv4_options: Default::default(), tx_timestamp: None, connection: None, len, mark: 0,
        }
    }

    #[test]
    fn tcp_header_cache_connected_plain_and_dirty_buffers() {
        let (mut cache, mut tx, mut pkt) = (TcpHeaderCache::default(), sample_tx(20), [0x73u8; 2048]);
        for (len, dscp, ecn, hop, dst) in [(20usize, 0u8, 0u8, 64u8, Ipv4Addr::new(198, 51, 100, 71)), (1480, 0, 0, 64, Ipv4Addr::new(198, 51, 100, 71)), (512, 46, 2, 32, Ipv4Addr::new(10, 1, 2, 1)), (100, 46, 2, 32, Ipv4Addr::new(10, 1, 2, 1))] {
            (tx.len, tx.dscp, tx.ecn, tx.hop_limit, tx.ip.destination) = (len, dscp, ecn, hop, dst.into());
            let w = cache.encode(&mut pkt, &tx, 1).unwrap();
            let p = parse(&pkt[..w], false).unwrap();
            assert_eq!((w, p.ip, p.hop_limit, p.traffic_class, p.protocol, p.payload.len()), (20 + len, tx.ip, hop, (dscp << 2) | ecn, 6, len));
        }
        tx.len = 1480;
        let mut shared = [0x5au8; 128];
        let s = cache.encode_shared_header(&mut shared, &tx, 99, 32).unwrap();
        assert_eq!((s, u16::from_be_bytes([shared[2], shared[3]]), checksum(&shared[..20])), (52, 1500, 0));
        tx.ipv4_options.record_route_slots = Some(3);
        let os = cache.encode_shared_header(&mut shared, &tx, 99, 20).unwrap();
        assert!(os > 40 && checksum(&shared[..os - 20]) == 0);
        tx.ipv4_options = Default::default();
        for bad in [16, 21, 64] { assert_eq!(cache.encode_shared_header(&mut shared, &tx, 99, bad), Err(Error::Length)); }
        for (l, d, cap, sh, err) in [(24, 0, 128, Some(32), Error::Length), (1480, 0, 51, Some(32), Error::Length), (65535, 0, 128, Some(32), Error::Length), (20, 64, 2048, None, Error::Invalid), (usize::MAX, 0, 2048, None, Error::Length)] {
            (tx.len, tx.dscp) = (l, d);
            let res = if let Some(h) = sh { cache.encode_shared_header(&mut shared[..cap], &tx, 99, h) } else { cache.encode(&mut pkt[..cap], &tx, 1) };
            assert_eq!(res, Err(err));
        }

        let (src, dst) = (Ipv4Addr::new(192, 0, 2, 30), Ipv4Addr::new(198, 51, 100, 71));
        let sum = u64::from(u32::from(src)) + u64::from(u32::from(dst)) + 6;
        let sum = (sum & 0xffff) + (sum >> 16);
        let sum = (sum & 0xffff) + (sum >> 16);
        let (seed, ip) = (((sum & 0xffff) + (sum >> 16)) as u16, IpMetadata { source: src.into(), destination: dst.into() });
        for (dscp, ecn, hop_limit, tcp_len) in [(0u8, 0u8, 64u8, 20usize), (46, 2, 1, 1480), (63, 3, 255, 65515)] {
            let mut h = [0x55u8; 24];
            let w = write_connected_header_fields(&mut h, ntcp::IpHeader { ip, hop_limit, dscp, ecn, flow_label: 0 }, tcp_len, seed).unwrap();
            assert_eq!((w, h[0], h[1], u16::from_be_bytes([h[2], h[3]]), &h[4..10], &h[12..20], checksum(&h[..20]), &h[20..]), (20, 0x45, (dscp << 2) | ecn, (20 + tcp_len) as u16, &[0, 0, 0x40, 0, hop_limit, 6][..], &[192, 0, 2, 30, 198, 51, 100, 71][..], 0, &[0x55; 4][..]));
        }
        let mut h = [0u8; 20];
        let v6 = ntcp::IpHeader { ip: IpMetadata { source: core::net::Ipv6Addr::LOCALHOST.into(), destination: core::net::Ipv6Addr::LOCALHOST.into() }, hop_limit: 64, dscp: 0, ecn: 0, flow_label: 0 };
        assert_eq!(write_connected_header_fields(&mut h, v6, 20, 0), Err(Error::Version));
        for bad in [ntcp::IpHeader { ip, hop_limit: 0, dscp: 0, ecn: 0, flow_label: 0 }, ntcp::IpHeader { ip, hop_limit: 64, dscp: 64, ecn: 0, flow_label: 0 }, ntcp::IpHeader { ip, hop_limit: 64, dscp: 0, ecn: 4, flow_label: 0 }] {
            assert_eq!(write_connected_header_fields(&mut h, bad, 20, seed), Err(Error::Invalid));
        }
        let good = ntcp::IpHeader { ip, hop_limit: 64, dscp: 0, ecn: 0, flow_label: 0 };
        assert_eq!(write_connected_header_fields(&mut h, good, 65516, seed), Err(Error::Length));
        assert_eq!(write_connected_header_fields(&mut h, good, usize::MAX, seed), Err(Error::Length));
        assert_eq!(write_connected_header_fields(&mut [0u8; 19], good, 20, seed), Err(Error::Length));

        // PlainTcp & dirty buffer encoding across 0..=40 option lengths
        let (pay, body) = (b"0123456789abcdefghij", b"dirty-buffer-payload-check-12345");
        let mut pt = sample_tx(20);
        (pt.dscp, pt.ecn) = (12, 3);
        let mut p40 = [0u8; 40];
        p40[20..].copy_from_slice(pay);
        encode(&mut p40, pt, 0).unwrap();
        let p = PlainTcp::parse(&p40).unwrap();
        assert_eq!((p.bytes(), p.addresses(), p.ip(), p.traffic_class(), p.payload()), (&p40[..], (src, dst), ip, (12 << 2) | 3, &pay[..]));
        let (mut padded, mut bad_ck, mut mf, mut udp) = ([0u8; 41], p40, p40, [0u8; 40]);
        padded[..40].copy_from_slice(&p40);
        bad_ck[10] ^= 1;
        mf[6] |= 0x20;
        mf[10..12].fill(0);
        let msum = checksum(&mf[..20]);
        mf[10..12].copy_from_slice(&msum.to_be_bytes());
        let hdr = Header { ip, hop_limit: 53, dscp: 46, ecn: 2, ipv4_options: Default::default() };
        encode_datagram(&mut udp, hdr, PROTOCOL_UDP, 20, 0).unwrap();
        for bad in [&p40[..19], &padded[..], &bad_ck[..], &udp[..], &mf[..]] { assert!(PlainTcp::parse(bad).is_none()); }
        for opt_len in (0..=40).step_by(4) {
            let mut carried = [0x5au8; 40];
            if opt_len >= 4 { (carried[0], carried[1]) = (200, opt_len as u8); }
            let opts = EncodedIpv4Options::new(None, dst, &carried[..opt_len]).unwrap();
            let mut buf = [0xffu8; 128];
            buf[20..20 + body.len()].copy_from_slice(body);
            let n = encode_datagram_with_options(&mut buf, hdr, &opts, PROTOCOL_TCP, body.len()).unwrap();
            let hl = 20 + opt_len;
            assert_eq!((n, buf[0], buf[1], &buf[4..10], checksum(&buf[..hl]), &buf[20..hl], &buf[hl..n]), (hl + body.len(), 0x40 | (hl / 4) as u8, (46 << 2) | 2, &[0, 0, 0x40, 0, 53, 6][..], 0, &carried[..opt_len], &body[..]));
            let pf = parse_fragment(&buf[..n], false).unwrap();
            assert_eq!((pf.ip, pf.traffic_class, pf.hop_limit, pf.protocol, pf.fragmentation, pf.payload), (ip, (46 << 2) | 2, 53, 6, Fragmentation { identification: 0, dont_fragment: true, more_fragments: false, offset: 0 }, &body[..]));
        }
        let mut buf = [0xffu8; 128];
        buf[20..20 + body.len()].copy_from_slice(body);
        let n = encode_datagram(&mut buf, hdr, PROTOCOL_TCP, body.len(), 0).unwrap();
        assert_eq!((n, &buf[4..8], checksum(&buf[..20]), &buf[20..n]), (20 + body.len(), &[0, 0, 0x40, 0][..], 0, &body[..]));

        // Truncated LSRR/SSRR (len == 2) at end of 40-byte options header must return Err(Error::Options), not panic.
        for kind in [131u8, 137u8] {
            let mut pkt = [0u8; 60];
            pkt[0] = 0x4f; // IHL = 15 (60 bytes = 20 base + 40 options)
            pkt[2..4].copy_from_slice(&60u16.to_be_bytes());
            pkt[8] = 64;
            pkt[9] = PROTOCOL_TCP;
            pkt[12..16].copy_from_slice(&src.octets());
            pkt[16..20].copy_from_slice(&dst.octets());
            pkt[20..58].fill(1); // 38 NOPs
            pkt[58] = kind;
            pkt[59] = 2; // len == 2 at offset 38 -> off + 2 == 40
            let csum = header_checksum(&pkt);
            pkt[10..12].copy_from_slice(&csum.to_be_bytes());
            assert_eq!(quote_header(&pkt), Err(Error::Options));
            assert_eq!(egress_header(&pkt), Err(Error::Options));
        }
    }

    #[test]
    fn ipv4_tcp_ecn_wire_golden_vectors() {
        fn rfc1071(bytes: &[u8]) -> u16 {
            let mut acc = 0u32;
            for pair in bytes.chunks_exact(2) {
                acc += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
            }
            if let Some(&last) = bytes.chunks_exact(2).remainder().first() {
                acc += u32::from(last) << 8;
            }
            while acc >> 16 != 0 {
                acc = (acc & 0xffff) + (acc >> 16);
            }
            !(acc as u16)
        }

        let ip = IpMetadata {
            source: Ipv4Addr::new(192, 0, 2, 10).into(),
            destination: Ipv4Addr::new(198, 51, 100, 20).into(),
        };

        // Full IPv4 (ECT(0), DF=1, TTL=64) + TCP SYN (SYN|ECE|CWR, MSS=1460, SACK-Perm, TS, WScale=7, TFO 8B cookie).
        const IPV4_FULL_SYN_ECT0_TFO: [u8; 72] = [
            0x45, 0x02, 0x00, 0x48, 0x42, 0x10, 0x40, 0x00, 0x40, 0x06, 0x0c, 0x4c, 0xc0, 0x00,
            0x02, 0x0a, 0xc6, 0x33, 0x64, 0x14, 0xd4, 0x31, 0x01, 0xbb, 0x90, 0xab, 0xcd, 0xef,
            0x00, 0x00, 0x00, 0x00, 0xd0, 0xc2, 0xfa, 0xf0, 0xd1, 0x8b, 0x00, 0x00, 0x02, 0x04,
            0x05, 0xb4, 0x04, 0x02, 0x08, 0x0a, 0x12, 0x34, 0x56, 0x78, 0x00, 0x00, 0x00, 0x00,
            0x01, 0x03, 0x03, 0x07, 0x01, 0x01, 0x22, 0x0a, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef,
        ];
        // Full IPv4 (DSCP=46 EF, ECN=CE, DF=1, TTL=57) + TCP ACK|ECE + TS + RFC 2018 priority-ordered non-sorted SACK.
        const IPV4_FULL_ACK_CE_ECE_SACK: [u8; 80] = [
            0x45, 0xbb, 0x00, 0x50, 0x42, 0x11, 0x40, 0x00, 0x39, 0x06, 0x12, 0x8a, 0xc0, 0x00,
            0x02, 0x0a, 0xc6, 0x33, 0x64, 0x14, 0xd4, 0x31, 0x01, 0xbb, 0x90, 0xab, 0xcd, 0xf0,
            0x00, 0x00, 0x01, 0xf4, 0xf0, 0x50, 0x80, 0x00, 0x8b, 0x69, 0x00, 0x00, 0x01, 0x01,
            0x08, 0x0a, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x80, 0x01, 0x01, 0x01, 0x05, 0x1a,
            0x00, 0x00, 0x0b, 0xb8, 0x00, 0x00, 0x0f, 0xa0, 0x00, 0x00, 0x03, 0xe8, 0x00, 0x00,
            0x07, 0xd0, 0x00, 0x00, 0x13, 0x88, 0x00, 0x00, 0x17, 0x70,
        ];

        assert_eq!(rfc1071(&IPV4_FULL_SYN_ECT0_TFO[..20]), 0);
        let p1 = parse(&IPV4_FULL_SYN_ECT0_TFO, false).unwrap();
        let plain1 = PlainTcp::parse(&IPV4_FULL_SYN_ECT0_TFO).unwrap();
        assert_eq!((p1.ip, p1.traffic_class, p1.hop_limit, p1.protocol, p1.payload.len()), (ip, 0x02, 64, PROTOCOL_TCP, 52));
        assert_eq!((plain1.ip(), plain1.traffic_class(), plain1.payload()), (ip, 0x02, p1.payload));
        let t1 = ntcp::wire::parse(p1.ip, p1.payload).unwrap();
        assert_eq!(
            (
                t1.header.flags,
                t1.options.mss,
                t1.options.window_scale,
                t1.options.sack_permitted,
                t1.options.timestamps,
                t1.options.fast_open.map(|c| c.as_bytes().len()),
            ),
            (ntcp::wire::SYN | ntcp::wire::ECE | ntcp::wire::CWR, Some(1460), Some(7), true, Some((0x1234_5678, 0)), Some(8))
        );

        assert_eq!(rfc1071(&IPV4_FULL_ACK_CE_ECE_SACK[..20]), 0);
        let p2 = parse(&IPV4_FULL_ACK_CE_ECE_SACK, false).unwrap();
        let plain2 = PlainTcp::parse(&IPV4_FULL_ACK_CE_ECE_SACK).unwrap();
        assert_eq!((p2.ip, p2.traffic_class, p2.hop_limit, p2.protocol, p2.payload.len()), (ip, (46 << 2) | 3, 57, PROTOCOL_TCP, 60));
        assert_eq!((plain2.ip(), plain2.traffic_class(), plain2.payload()), (ip, (46 << 2) | 3, p2.payload));
        let t2 = ntcp::wire::parse(p2.ip, p2.payload).unwrap();
        assert_eq!(
            (t2.header.flags, t2.options.timestamps, t2.options.sack_blocks),
            (
                ntcp::wire::ACK | ntcp::wire::ECE,
                Some((0x0001_0002, 0x0000_8001)),
                [Some((3000, 4000)), Some((1000, 2000)), Some((5000, 6000)), None],
            )
        );

        let mut bad = IPV4_FULL_SYN_ECT0_TFO;
        bad[8] ^= 1;
        assert_eq!(parse(&bad, false).err(), Some(Error::Checksum));
        assert!(PlainTcp::parse(&bad).is_none());

        // Stable-field RFC wire invariants on ntcp-ip encoded output carrying inner TCP segment.
        for (dscp, ecn, tcp_bytes) in [(0u8, 2u8, &IPV4_FULL_SYN_ECT0_TFO[20..]), (46, 3, &IPV4_FULL_ACK_CE_ECE_SACK[20..])] {
            let mut out = [0u8; 128];
            out[20..20 + tcp_bytes.len()].copy_from_slice(tcp_bytes);
            let tx = ntcp::Transmit {
                ip,
                hop_limit: 64,
                dscp,
                ecn,
                flow_label: 0,
                ipv4_options: Default::default(),
                tx_timestamp: None,
                connection: None,
                len: tcp_bytes.len(),
                mark: 0,
            };
            let n = encode(&mut out, tx, 0).unwrap();
            let frame = &out[..n];
            assert_eq!(n, 20 + tcp_bytes.len());
            assert_eq!(frame[0] >> 4, 4);
            assert_eq!(usize::from(frame[0] & 0x0f) * 4, 20);
            assert_eq!(frame[1], (dscp << 2) | ecn);
            assert_eq!(usize::from(u16::from_be_bytes([frame[2], frame[3]])), n);
            assert_eq!(u16::from_be_bytes([frame[6], frame[7]]), 0x4000); // DF=1, MF=0, offset=0
            assert_eq!((frame[8], frame[9]), (64, PROTOCOL_TCP));
            assert_eq!(rfc1071(&frame[..20]), 0);
            let reparsed = parse(frame, false).unwrap();
            assert_eq!((reparsed.ip, reparsed.traffic_class, reparsed.hop_limit, reparsed.protocol), (ip, (dscp << 2) | ecn, 64, PROTOCOL_TCP));
            assert!(ntcp::wire::parse(reparsed.ip, reparsed.payload).is_ok());
        }
    }

    #[test]
    fn checksum_precedes_reserved_flag_and_parameter_problem_pointer() {
        let mut pkt = [0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[6..8].copy_from_slice(&0xc000u16.to_be_bytes()); // reserved 0x8000 | DF
        pkt[8] = 64;
        pkt[9] = PROTOCOL_TCP;
        pkt[12..16].copy_from_slice(&[192, 0, 2, 10]);
        pkt[16..20].copy_from_slice(&[198, 51, 100, 20]);

        // Unsealed (bad checksum) with reserved bit 0x8000 MUST fail with Checksum and return None;
        // frame delimiting still succeeds so Ethernet paths defer validation to IP ingress.
        assert_eq!(ipv4_frame_bounds(&pkt), Ok((20, 40)));
        assert_eq!(parse_fragment(&pkt, false).unwrap_err(), Error::Checksum);
        assert_eq!(parse(&pkt, false).unwrap_err(), Error::Checksum);
        assert_eq!(ipv4_bounds(&pkt).unwrap_err(), Error::Checksum);
        assert_eq!(parameter_problem_pointer(&pkt, false), None);

        // Sealed (valid checksum) with reserved bit 0x8000 fails with Invalid consistently across
        // fragment and atomic parsers and points to byte 6.
        let sum = header_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&sum.to_be_bytes());
        assert_eq!(ipv4_frame_bounds(&pkt), Ok((20, 40)));
        assert_eq!(parse_fragment(&pkt, false).unwrap_err(), Error::Invalid);
        assert_eq!(parse(&pkt, false).unwrap_err(), Error::Invalid);
        assert_eq!(ipv4_bounds(&pkt).unwrap_err(), Error::Invalid);
        assert_eq!(parameter_problem_pointer(&pkt, false), Some(6));

        // Truncated / trailing / wrong-version / bad-IHL packets return None.
        assert_eq!(parameter_problem_pointer(&pkt[..39], false), None);
        assert_eq!(parameter_problem_pointer(&pkt[..19], false), None);
        let mut ver = pkt;
        ver[0] = 0x65;
        assert_eq!(parameter_problem_pointer(&ver, false), None);
        let mut low_ihl = pkt;
        low_ihl[0] = 0x44;
        assert_eq!(parameter_problem_pointer(&low_ihl, false), None);

        // Valid checksum + malformed option (TS bad flags nibble after 1 NOP -> 20 + 1 + 3 = 24).
        let mut opt_pkt = [0u8; 40];
        opt_pkt[0] = 0x48; // IHL = 8 (32 bytes: 20 base + 12 options)
        opt_pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        opt_pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        opt_pkt[8] = 64;
        opt_pkt[9] = PROTOCOL_UDP;
        opt_pkt[12..16].copy_from_slice(&[192, 0, 2, 10]);
        opt_pkt[16..20].copy_from_slice(&[198, 51, 100, 20]);
        opt_pkt[20..29].copy_from_slice(&[1, 68, 8, 5, 2, 0, 0, 0, 0]);
        let sum = header_checksum(&opt_pkt[..32]);
        opt_pkt[10..12].copy_from_slice(&sum.to_be_bytes());
        assert_eq!(parse_fragment(&opt_pkt, false).unwrap_err(), Error::Options);
        assert_eq!(parameter_problem_pointer(&opt_pkt, false), Some(24));

        // Corrupt checksum on malformed option packet -> silent drop (Checksum + None).
        let mut bad_opt = opt_pkt;
        bad_opt[10] ^= 1;
        assert_eq!(parse_fragment(&bad_opt, false).unwrap_err(), Error::Checksum);
        assert_eq!(parameter_problem_pointer(&bad_opt, false), None);
    }
}
