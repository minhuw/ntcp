#![no_std]
use core::net::{IpAddr, Ipv6Addr};
use ntcp::IpMetadata;

pub use ntcp::IpHeader as Header;
pub use ntcp_ip_common::ipv6::{
    Chain, Completeness, ExtensionHeader, FRAGMENT_HEADER, Fault, FragmentHeader, OptionAction,
};
pub use ntcp_ip_common::{Error, PROTOCOL_TCP, PROTOCOL_UDP, UDP_HEADER};
pub const IPV6_HEADER: usize = 40;
pub const MAX_FLOW_LABEL: u32 = 0x000F_FFFF;
const MAX_SEGMENTS: usize = 126;
const NEXT_HEADER_FRAGMENT: u8 = 44;

#[derive(Clone, Copy, Debug)]
pub struct Packet<'a> {
    pub ip: IpMetadata,
    pub traffic_class: u8,
    pub hop_limit: u8,
    pub protocol: u8,
    pub payload: &'a [u8],
    pub chain: Chain<'a>,
}

impl Packet<'_> {
    pub fn base_layout(&self) -> bool { self.chain.header_len() == IPV6_HEADER && upper_layer(self.protocol).is_ok() }
}

//= https://www.rfc-editor.org/rfc/rfc8200#section-4.7
//= reason=Selector 59 in the base header or any traversed extension header ends the chain after exact declared-bound checks: no transport payload is exposed and the borrowed input bytes and quoted length/protocol remain intact. Forwarding remains outside the existing endpoint scope.
//# The value 59 in the Next Header field of an IPv6 header or any
//# extension header indicates that there is nothing following that
//# header. If the Payload Length field of the IPv6 header indicates the
//# presence of octets past the end of a header whose Next Header field
//# contains 59, those octets must be ignored and passed on unchanged if
//# the packet is forwarded.

//= https://www.rfc-editor.org/rfc/rfc8200#section-3
//= reason=This destination codec preserves all Hop Limit values, including zero, while checking structure and declared length. Forwarding and decrement rules remain outside the existing endpoint scope; originating parameter policy is unchanged.
//# Hop Limit 8-bit unsigned integer. Decremented by 1 by each node that
//# forwards the packet. When forwarding, the packet is discarded if Hop
//# Limit was zero when received or is decremented to zero. A node that is
//# the destination of a packet should not discard a packet with Hop Limit
//# equal to zero; it should process the packet normally.
pub fn parse(bytes: &[u8]) -> Result<Packet<'_>, Error> {
    let p = parse_fragment(bytes)?;
    if p.fragment.is_some() { return Err(Error::FragmentationUnsupported); }
    Ok(Packet { ip: p.ip, traffic_class: p.traffic_class, hop_limit: p.hop_limit, protocol: p.protocol, payload: p.payload, chain: p.chain })
}

fn receive(bytes: &[u8]) -> Result<Chain<'_>, Error> {
    if ipv6_fragment_bounds(bytes)? != bytes.len() { return Err(Error::Length); }
    Ok(Chain::receive(bytes)?)
}

#[inline]
fn v6(b: &[u8]) -> Ipv6Addr { Ipv6Addr::from(<[u8; 16]>::try_from(b).unwrap()) }
#[inline]
fn metadata(bytes: &[u8]) -> IpMetadata { IpMetadata { source: v6(&bytes[8..24]).into(), destination: v6(&bytes[24..40]).into() } }

#[derive(Clone, Copy)]
pub struct PlainTcp6<'a> { bytes: &'a [u8] }

impl<'a> PlainTcp6<'a> {
    #[inline]
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        let h = bytes.first_chunk::<IPV6_HEADER>()?;
        if h[0] >> 4 != 6 || h[6] != PROTOCOL_TCP || IPV6_HEADER + usize::from(u16::from_be_bytes([h[4], h[5]])) != bytes.len() {
            return None;
        }
        Some(Self { bytes })
    }

    #[inline]
    pub fn parse_header_only(bytes: &'a [u8]) -> Option<Self> {
        let tcp_words = bytes.get(IPV6_HEADER + 12)? >> 4;
        if tcp_words < 5 || bytes.len() != IPV6_HEADER + usize::from(tcp_words) * 4 { return None; }
        Self::parse(bytes)
    }

    #[inline] pub fn bytes(self) -> &'a [u8] { self.bytes }
    #[inline] pub fn addresses(self) -> (Ipv6Addr, Ipv6Addr) { (v6(&self.bytes[8..24]), v6(&self.bytes[24..40])) }
    #[inline] pub fn ip(self) -> IpMetadata { metadata(self.bytes) }
    #[inline] pub fn traffic_class(self) -> u8 { (self.bytes[0] << 4) | (self.bytes[1] >> 4) }
    #[inline] pub fn hop_limit(self) -> u8 { self.bytes[7] }
    #[inline] pub fn payload(self) -> &'a [u8] { &self.bytes[IPV6_HEADER..] }
}

//= https://www.rfc-editor.org/rfc/rfc8200#section-3
//# Version 4-bit Internet Protocol version number = 6.
//= https://www.rfc-editor.org/rfc/rfc8200#section-3
//= reason=Declared packet length is 40 plus the full unsigned 16-bit field, including zero, and bounds every extension header, which is counted inside it; complete frames require exact bounds and checked quotes retain the original length when truncated. Jumbo Payload options remain unsupported and are refused as unrecognized options.
//# Payload Length 16-bit unsigned integer. Length of the IPv6 payload,
//# i.e., the rest of the packet following this IPv6 header, in octets.
//# (Note that any extension headers (see Section 4) present are considered
//# part of the payload, i.e., included in the length count.)
pub fn ipv6_bounds(b: &[u8]) -> Result<usize, Error> {
    let total = ipv6_fragment_bounds(b)?;
    upper_layer(b[6])?;
    Ok(total)
}

fn upper_layer(next_header: u8) -> Result<(), Error> {
    match next_header {
        44 => Err(Error::FragmentationUnsupported),
        0 | 43 | 50 | 51 | 60 | 135 | 139 | 140 => Err(Error::ExtensionsUnsupported),
        _ => Ok(()),
    }
}

pub fn encode(packet: &mut [u8], transmit: ntcp::Transmit) -> Result<usize, Error> {
    encode_tcp(packet, transmit, &[], transmit.len)
}

pub fn encode_tcp_routed(packet: &mut [u8], transmit: ntcp::Transmit, segments: &[Ipv6Addr], present: usize) -> Result<usize, Error> {
    if present != transmit.len { shared_header(transmit, present)?; }
    encode_tcp(packet, transmit, segments, present)
}

pub fn encode_datagram(packet: &mut [u8], header: Header, next_header: u8, len: usize) -> Result<usize, Error> {
    encode_routed(packet, header, &[], next_header, len)
}

pub fn header_len(segments: &[Ipv6Addr]) -> Result<usize, Error> {
    match segments.len() {
        0 => Ok(IPV6_HEADER),
        n if n <= MAX_SEGMENTS => Ok(IPV6_HEADER + 8 + 16 * (n + 1)),
        _ => Err(Error::Length),
    }
}

//= https://www.rfc-editor.org/rfc/rfc8754#section-4.1
//# The Next Header and Hdr Ext Len fields are set as specified in [RFC8200].
//# The Routing Type field is set to 4. The DA of the packet is set with the
//# value of the first segment. The first element of the SRH Segment List is
//# the ultimate segment. The second element is the penultimate segment, and so
//# on. The Segments Left field is set to n-1, where n is the number of
//# elements in the SR Policy. The Last Entry field is set to n-1, where n is
//# the number of elements in the SR Policy.
pub fn encode_routed(packet: &mut [u8], header: Header, segments: &[Ipv6Addr], next_header: u8, len: usize) -> Result<usize, Error> {
    upper_layer(next_header).map_err(|_| Error::Invalid)?;
    encode_unfragmentable(packet, header, segments, next_header, len, len)
}

fn encode_unfragmentable(packet: &mut [u8], header: Header, segments: &[Ipv6Addr], next_header: u8, len: usize, present: usize) -> Result<usize, Error> {
    let srh = header_len(segments)? - IPV6_HEADER;
    if srh == 0 { return encode_present(packet, header, next_header, len, present); }
    let IpAddr::V6(destination) = header.ip.destination else { return Err(Error::Version); };
    let (Some(payload), Some(resident)) = (len.checked_add(srh), present.checked_add(srh)) else { return Err(Error::Invalid); };
    let base = Header { ip: IpMetadata { destination: IpAddr::V6(segments[0]), ..header.ip }, ..header };
    encode_present(packet, base, ntcp_ip_common::ipv6::ROUTING, payload, resident)?;
    let (out, n) = (&mut packet[IPV6_HEADER..IPV6_HEADER + srh], segments.len());
    out[..8].copy_from_slice(&[next_header, (2 * (n + 1)) as u8, 4, n as u8, n as u8, 0, 0, 0]);
    out[8..24].copy_from_slice(&destination.octets());
    for (i, seg) in segments.iter().rev().enumerate() { out[24 + 16 * i..40 + 16 * i].copy_from_slice(&seg.octets()); }
    Ok(IPV6_HEADER + resident)
}

pub fn encode_udp(packet: &mut [u8], header: Header, source_port: u16, destination_port: u16, payload_len: usize) -> Result<usize, Error> {
    encode_udp_routed(packet, header, &[], source_port, destination_port, payload_len)
}

pub fn encode_udp_routed(packet: &mut [u8], header: Header, segments: &[Ipv6Addr], source_port: u16, destination_port: u16, payload_len: usize) -> Result<usize, Error> {
    if !header.ip.source.is_ipv6() || !header.ip.destination.is_ipv6() { return Err(Error::Version); }
    if header.dscp > 63 || header.ecn > 3 || header.flow_label > MAX_FLOW_LABEL { return Err(Error::Invalid); }
    let len = ntcp_ip_common::encode_udp(header.ip.source, header.ip.destination, source_port, destination_port, packet.get_mut(header_len(segments)?..).ok_or(Error::Length)?, payload_len)?;
    encode_routed(packet, header, segments, PROTOCOL_UDP, len)
}

fn encode_tcp(packet: &mut [u8], transmit: ntcp::Transmit, segments: &[Ipv6Addr], present: usize) -> Result<usize, Error> {
    if !transmit.ip.source.is_ipv6() || !transmit.ip.destination.is_ipv6() { return Err(Error::Version); }
    transmit.len.checked_add(IPV6_HEADER).ok_or(Error::Length)?;
    if transmit.len == 0 || !transmit.ipv4_options.is_empty() { return Err(Error::Invalid); }
    let header = Header { ip: transmit.ip, hop_limit: transmit.hop_limit, dscp: transmit.dscp, ecn: transmit.ecn, flow_label: transmit.flow_label };
    encode_unfragmentable(packet, header, segments, PROTOCOL_TCP, transmit.len, present)
}

pub fn write_plain_tcp_header(headroom: &mut [u8], header: Header, tcp_len: usize) -> Result<usize, Error> {
    if tcp_len == 0 { return Err(Error::Invalid); }
    encode_unfragmentable(headroom, header, &[], PROTOCOL_TCP, tcp_len, 0)
}

pub fn encode_shared_header(packet: &mut [u8], transmit: ntcp::Transmit, present_tcp_len: usize) -> Result<usize, Error> {
    shared_header(transmit, present_tcp_len)?;
    encode_tcp(packet, transmit, &[], present_tcp_len)
}

fn shared_header(transmit: ntcp::Transmit, present_tcp_len: usize) -> Result<(), Error> {
    if !(20..=60).contains(&present_tcp_len) || !present_tcp_len.is_multiple_of(4) || present_tcp_len > transmit.len { return Err(Error::Length); }
    Ok(())
}

//= https://www.rfc-editor.org/rfc/rfc8200#section-3
//# Traffic Class 8-bit Traffic Class field. See Section 7.
//= https://www.rfc-editor.org/rfc/rfc8200#section-3
//# Flow Label 20-bit flow label. See Section 6.
//= https://www.rfc-editor.org/rfc/rfc8200#section-3
//# Source Address 128-bit address of the originator of the packet. See
//# [RFC4291].
//= https://www.rfc-editor.org/rfc/rfc8200#section-3
//# Destination Address 128-bit address of the intended recipient of the
//# packet (possibly not the ultimate recipient, if a Routing header is
//# present). See [RFC4291] and Section 4.4.
//= https://www.rfc-editor.org/rfc/rfc6437#section-2
//# The 20-bit Flow Label field in the IPv6 header [RFC2460] is used by a node to label packets of a flow. A Flow Label of zero is used to indicate packets that have not been labeled.
//= https://www.rfc-editor.org/rfc/rfc6437#section-3
//# A source node that does not otherwise set the flow label MUST set its value to zero.
fn encode_present(packet: &mut [u8], params: Header, next_header: u8, len: usize, present: usize) -> Result<usize, Error> {
    let (IpAddr::V6(source), IpAddr::V6(destination)) = (params.ip.source, params.ip.destination) else { return Err(Error::Version); };
    if len > usize::from(u16::MAX)
        || present > len
        || present.checked_add(IPV6_HEADER).is_none_or(|n| n > packet.len())
        || params.dscp > 63
        || params.ecn > 3
        || params.flow_label > MAX_FLOW_LABEL
    {
        return Err(Error::Invalid);
    }
    let (header, class, fl) = (&mut packet[..IPV6_HEADER], (params.dscp << 2) | params.ecn, params.flow_label);
    (header[0], header[1], header[2], header[3], header[6], header[7]) = (
        0x60 | (class >> 4),
        (class << 4) | (((fl >> 16) as u8) & 0x0f),
        (fl >> 8) as u8,
        fl as u8,
        next_header,
        params.hop_limit,
    );
    header[4..6].copy_from_slice(&(len as u16).to_be_bytes());
    header[8..24].copy_from_slice(&source.octets());
    header[24..40].copy_from_slice(&destination.octets());
    Ok(IPV6_HEADER + present)
}

//= https://www.rfc-editor.org/rfc/rfc8200#section-3
//# Next Header 8-bit selector. Identifies the type of header immediately
//# following the IPv6 header. Uses the same values as the IPv4 Protocol
//# field [IANA-PN].
pub fn quote_header(b: &[u8]) -> Result<(IpMetadata, usize, usize, u8), Error> {
    let (ip, chain) = quote_fragment_header(b)?;
    if chain.fragment().is_some() { return Err(Error::FragmentationUnsupported); }
    Ok((ip, chain.header_len(), chain.declared_len(), chain.protocol()))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fragment { pub next_header: u8, pub identification: u32, pub more_fragments: bool, pub offset: u16 }

#[derive(Clone, Copy, Debug)]
pub struct FragmentPacket<'a> {
    pub ip: IpMetadata,
    pub traffic_class: u8,
    pub hop_limit: u8,
    pub protocol: u8,
    pub fragment: Option<Fragment>,
    pub header: &'a [u8],
    pub payload: &'a [u8],
    pub chain: Chain<'a>,
}

impl FragmentPacket<'_> {
    pub fn base_layout(&self) -> bool {
        let frag = if self.fragment.is_some() { FRAGMENT_HEADER } else { 0 };
        self.header.len() == IPV6_HEADER + frag
            && self.chain.header_len() == self.header.len()
            && (self.chain.completeness() == Completeness::LaterFragment || upper_layer(self.chain.protocol()).is_ok())
    }
}

pub fn parse_fragment(bytes: &[u8]) -> Result<FragmentPacket<'_>, Error> {
    let chain = receive(bytes)?;
    let (protocol, fragment, split, hide_payload) = match chain.fragment() {
        Some(f) => (f.next_header, Some(Fragment { next_header: f.next_header, identification: f.identification, more_fragments: f.more_fragments, offset: f.fragment_offset }), f.data(), false),
        None => { let p = chain.protocol(); (p, None, chain.header_len(), p == ntcp_ip_common::ipv6::NO_NEXT_HEADER) }
    };
    Ok(FragmentPacket {
        ip: metadata(bytes), traffic_class: (bytes[0] << 4) | (bytes[1] >> 4), hop_limit: bytes[7],
        protocol, fragment, header: &bytes[..split],
        payload: if hide_payload { &bytes[split..split] } else { &bytes[split..] }, chain,
    })
}

pub fn ipv6_fragment_bounds(b: &[u8]) -> Result<usize, Error> {
    let h = b.first_chunk::<IPV6_HEADER>().ok_or(Error::Truncated)?;
    if h[0] >> 4 != 6 { return Err(Error::Version); }
    Ok(IPV6_HEADER + usize::from(u16::from_be_bytes([h[4], h[5]])))
}

pub fn quote_fragment_header(b: &[u8]) -> Result<(IpMetadata, Chain<'_>), Error> {
    let chain = Chain::quote(b)?;
    let destination = chain.final_destination().ok_or(Error::Quote)?;
    Ok((IpMetadata { source: v6(&b[8..24]).into(), destination: destination.into() }, chain))
}

#[derive(Clone, Copy, Debug)]
//= https://www.rfc-editor.org/rfc/rfc8200#section-4.5
//# The Fragment header is used by an IPv6 source to send a packet larger than
//# would fit in the path MTU to its destination.
//= https://www.rfc-editor.org/rfc/rfc5722#section-4
//# IPv6 nodes transmitting datagrams that need to be fragmented MUST NOT
//# create overlapping fragments.
//= https://www.rfc-editor.org/rfc/rfc7112#section-5
//= reason=Fragmenter places all unfragmentable headers (IPv6 base + optional SRH) before the Fragment Header and rejects extension-header next_header values, while fragment_len and encode enforce the full upper-layer header in the first fragment for TCP (20..=60B via TCP data offset), UDP (8B), and ICMPv6 (8B).
//# When a host fragments an IPv6 datagram, it MUST include the entire IPv6
//# Header Chain in the First Fragment.
pub struct Fragmenter<'a> {
    header: Header,
    segments: &'a [Ipv6Addr],
    next_header: u8,
    identification: u32,
    data_len: u16,
}

impl Fragmenter<'static> {
    pub fn new(header: Header, next_header: u8, identification: u32, data_len: usize) -> Result<Self, Error> {
        Self::routed(header, &[], next_header, identification, data_len)
    }
}

impl<'a> Fragmenter<'a> {
    pub fn routed(header: Header, segments: &'a [Ipv6Addr], next_header: u8, identification: u32, data_len: usize) -> Result<Self, Error> {
        if !header.ip.source.is_ipv6() || !header.ip.destination.is_ipv6() { return Err(Error::Version); }
        upper_layer(next_header).map_err(|_| Error::Invalid)?;
        if header.dscp > 63 || header.ecn > 3 || header.flow_label > MAX_FLOW_LABEL { return Err(Error::Invalid); }
        let srh = header_len(segments)? - IPV6_HEADER;
        data_len.checked_add(srh).filter(|&n| n <= usize::from(u16::MAX)).ok_or(Error::Length)?;
        Ok(Self { header, segments, next_header, identification, data_len: u16::try_from(data_len).map_err(|_| Error::Length)? })
    }

    pub fn header_len(&self) -> usize { header_len(self.segments).unwrap_or(IPV6_HEADER) + FRAGMENT_HEADER }

    /// Return the payload length for the fragment at `offset` under `packet_limit`.
    ///
    /// Rejects non-fragmenting first calls (`offset == 0` where all remaining data fits in one
    /// packet) with `Error::Invalid` to match [`Self::encode`], and enforces the minimum
    /// upper-layer header length in the first fragment (`Error::Length`). For TCP with
    /// variable-length options (>20B), [`Self::encode`] validates the actual TCP header length
    /// from `data`.
    pub fn fragment_len(&self, offset: usize, packet_limit: usize) -> Result<usize, Error> {
        let rem = usize::from(self.data_len).checked_sub(offset).filter(|n| *n != 0 && offset.is_multiple_of(8)).ok_or(Error::Invalid)?;
        let room = packet_limit.checked_sub(self.header_len()).ok_or(Error::Length)?;
        if rem <= room {
            return if offset == 0 { Err(Error::Invalid) } else { Ok(rem) };
        }
        let len = room & !7;
        if len == 0 || (offset == 0 && len < min_upper_header_len(self.next_header)) {
            return Err(Error::Length);
        }
        Ok(len)
    }

    pub fn encode(&self, packet: &mut [u8], offset: usize, data: &[u8]) -> Result<usize, Error> {
        let end = offset.checked_add(data.len()).ok_or(Error::Length)?;
        let total = usize::from(self.data_len);
        let more = end < total;
        if data.is_empty() || end > total || !offset.is_multiple_of(8) || (more && !data.len().is_multiple_of(8)) || (offset == 0 && !more) {
            return Err(Error::Invalid);
        }
        if offset == 0 {
            let upper_header = first_fragment_upper_header_len(self.next_header, data)?;
            if data.len() < upper_header {
                return Err(Error::Length);
            }
        }
        let header = self.header_len();
        let len = header + data.len();
        if len > packet.len() { return Err(Error::Length); }
        encode_unfragmentable(packet, self.header, self.segments, NEXT_HEADER_FRAGMENT, FRAGMENT_HEADER + data.len(), 0)?;
        let f = &mut packet[header - FRAGMENT_HEADER..header];
        (f[0], f[1]) = (self.next_header, 0);
        f[2..4].copy_from_slice(&(offset as u16 | u16::from(more)).to_be_bytes());
        f[4..8].copy_from_slice(&self.identification.to_be_bytes());
        packet[header..len].copy_from_slice(data);
        Ok(len)
    }
}

fn min_upper_header_len(next_header: u8) -> usize {
    match next_header {
        PROTOCOL_TCP => 20,
        PROTOCOL_UDP | 58 => 8,
        _ => 0,
    }
}

fn first_fragment_upper_header_len(next_header: u8, data: &[u8]) -> Result<usize, Error> {
    match next_header {
        PROTOCOL_TCP => {
            let words = usize::from(*data.get(12).ok_or(Error::Length)? >> 4);
            if words < 5 {
                return Err(Error::Invalid);
            }
            Ok(words * 4)
        }
        PROTOCOL_UDP | 58 => Ok(8),
        _ => Ok(0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::any::TypeId;
    use core::net::Ipv4Addr;

    #[test]
    fn header_alias_plain_tcp6_and_unfragmented_parse_fragment() {
        assert_eq!(TypeId::of::<Header>(), TypeId::of::<ntcp::IpHeader>());
        let (src, dst) = (Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 3, 4, 5, 6), Ipv6Addr::new(0x2001, 0xdb8, 9, 0xa, 0xb, 0xc, 0xd, 0xe));
        let ip = IpMetadata { source: src.into(), destination: dst.into() };
        let header: Header = ntcp::IpHeader { ip, hop_limit: 64, dscp: 18, ecn: 2, flow_label: 0 };
        for (dscp, ecn, hop_limit, tcp_len) in [(0u8, 0u8, 0u8, 20usize), (0, 0, 64, 20), (46, 2, 1, 1440), (63, 3, 255, 65535)] {
            let mut h = [0x55u8; 44];
            let w = write_plain_tcp_header(&mut h, Header { ip, hop_limit, dscp, ecn, flow_label: 0 }, tcp_len).unwrap();
            let class = (dscp << 2) | ecn;
            assert_eq!((w, h[0], h[1], &h[2..4], u16::from_be_bytes([h[4], h[5]]), h[6], h[7], &h[40..]), (40, 0x60 | (class >> 4), class << 4, &[0, 0][..], tcp_len as u16, 6, hop_limit, &[0x55; 4][..]));
        }
        let mut h = [0x55u8; 40];
        let v4 = Header { ip: IpMetadata { source: Ipv4Addr::new(192, 0, 2, 1).into(), destination: Ipv4Addr::new(198, 51, 100, 2).into() }, ..header };
        for (bad_h, len, err) in [(header, 0, Error::Invalid), (header, 65536, Error::Invalid), (Header { dscp: 64, ..header }, 20, Error::Invalid), (Header { ecn: 4, ..header }, 20, Error::Invalid), (v4, 20, Error::Version)] {
            assert_eq!(write_plain_tcp_header(&mut h, bad_h, len), Err(err));
        }
        assert_eq!(write_plain_tcp_header(&mut [0u8; 39], header, 20), Err(Error::Invalid));

        let mut pkt = [0u8; 88];
        write_plain_tcp_header(&mut pkt[..40], header, 48).unwrap();
        pkt[52] = 8 << 4;
        for (i, b) in pkt[72..].iter_mut().enumerate() { *b = i as u8; }
        let p = PlainTcp6::parse(&pkt).unwrap();
        assert_eq!((p.bytes(), p.addresses(), p.ip(), p.traffic_class(), p.hop_limit(), p.payload(), PlainTcp6::parse_header_only(&pkt).is_none()), (&pkt[..], (src, dst), ip, (18 << 2) | 2, 64, &pkt[40..], true));
        let mut hl0 = pkt; hl0[7] = 0;
        assert_eq!(PlainTcp6::parse(&hl0).unwrap().hop_limit(), 0);
        for tcp_hdr in [20usize, 32] {
            let mut ack = [0u8; 72];
            write_plain_tcp_header(&mut ack[..40], header, tcp_hdr).unwrap();
            ack[52] = ((tcp_hdr / 4) as u8) << 4;
            assert_eq!(PlainTcp6::parse_header_only(&ack[..40 + tcp_hdr]).unwrap().payload().len(), tcp_hdr);
            ack[52] = 4 << 4;
            assert!(PlainTcp6::parse_header_only(&ack[..40 + tcp_hdr]).is_none());
        }
        for nh in [0u8, 17, 43, 44, 58, 59, 60] { let mut ext = pkt; ext[6] = nh; assert!(PlainTcp6::parse(&ext).is_none()); }
        let (mut v4p, mut extra) = (pkt, [0u8; 89]);
        v4p[0] = 0x45; extra[..88].copy_from_slice(&pkt);
        for bad in [&v4p[..], &pkt[..39], &pkt[..87], &extra[..]] { assert!(PlainTcp6::parse(bad).is_none()); }

        let h2 = Header { ip, hop_limit: 55, dscp: 10, ecn: 1, flow_label: 0 };
        for next in [PROTOCOL_TCP, PROTOCOL_UDP, 58, ntcp_ip_common::ipv6::NO_NEXT_HEADER] {
            let mut buf = [0u8; 64]; buf[40..].fill(0x5a);
            encode_datagram(&mut buf, h2, next, 24).unwrap();
            let pf = parse_fragment(&buf).unwrap();
            assert_eq!((pf.fragment, pf.ip, pf.traffic_class, pf.hop_limit, pf.protocol, pf.header, pf.payload), (None, ip, (10 << 2) | 1, 55, next, &buf[..40], if next == 59 { &[][..] } else { &buf[40..] }));
        }
    }

    #[test]
    fn ipv6_tcp_ecn_wire_golden_vectors() {
        let srv_to_cli = IpMetadata {
            source: Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1).into(),
            destination: Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 2).into(),
        };
        let cli_to_srv = IpMetadata {
            source: srv_to_cli.destination,
            destination: srv_to_cli.source,
        };

        // Full IPv6 (TC=ECT(0), Flow=0xabcde, HopLimit=64) + TCP SYN-ACK (SYN|ACK|ECE, BSD option order + TFO 4B cookie).
        const IPV6_FULL_SYNACK_ECT0_TFO: [u8; 92] = [
            0x60, 0x2a, 0xbc, 0xde, 0x00, 0x34, 0x06, 0x40, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x20, 0x01, 0x0d, 0xb8,
            0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x01, 0xbb,
            0xd4, 0x31, 0x20, 0x00, 0x10, 0x00, 0x90, 0xab, 0xcd, 0xf0, 0xd0, 0x52, 0xff, 0xff,
            0xb4, 0xb9, 0x00, 0x00, 0x02, 0x04, 0x05, 0xa0, 0x01, 0x03, 0x03, 0x06, 0x01, 0x01,
            0x08, 0x0a, 0x9a, 0xbc, 0xde, 0xf0, 0x12, 0x34, 0x56, 0x78, 0x04, 0x02, 0x22, 0x06,
            0xde, 0xad, 0xbe, 0xef, 0x00, 0x00, 0x00, 0x00,
        ];
        // Full IPv6 (TC=DSCP 34|CE=0x8b, Flow=0x12345, HopLimit=52) + TCP ACK|CWR + TS + RFC 2883 D-SACK.
        const IPV6_FULL_ACK_CE_CWR_DSACK: [u8; 92] = [
            0x68, 0xb1, 0x23, 0x45, 0x00, 0x34, 0x06, 0x34, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x02,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x20, 0x01, 0x0d, 0xb8,
            0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xd4, 0x31,
            0x01, 0xbb, 0x90, 0xab, 0xcd, 0xf0, 0x00, 0x00, 0x13, 0x88, 0xd0, 0x90, 0x80, 0x00,
            0xa8, 0x87, 0x00, 0x00, 0x01, 0x01, 0x08, 0x0a, 0x00, 0x02, 0x00, 0x04, 0x00, 0x01,
            0x00, 0x02, 0x01, 0x01, 0x05, 0x12, 0x00, 0x00, 0x0f, 0xa0, 0x00, 0x00, 0x11, 0x94,
            0x00, 0x00, 0x17, 0x70, 0x00, 0x00, 0x1b, 0x58,
        ];

        let p1 = parse(&IPV6_FULL_SYNACK_ECT0_TFO).unwrap();
        let plain1 = PlainTcp6::parse(&IPV6_FULL_SYNACK_ECT0_TFO).unwrap();
        assert_eq!((p1.ip, p1.traffic_class, p1.hop_limit, p1.protocol, p1.payload.len()), (srv_to_cli, 0x02, 64, PROTOCOL_TCP, 52));
        assert_eq!((plain1.ip(), plain1.traffic_class(), plain1.hop_limit(), plain1.payload()), (srv_to_cli, 0x02, 64, p1.payload));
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
            (
                ntcp::wire::SYN | ntcp::wire::ACK | ntcp::wire::ECE,
                Some(1440),
                Some(6),
                true,
                Some((0x9abc_def0, 0x1234_5678)),
                Some(4),
            )
        );

        let p2 = parse(&IPV6_FULL_ACK_CE_CWR_DSACK).unwrap();
        let plain2 = PlainTcp6::parse(&IPV6_FULL_ACK_CE_CWR_DSACK).unwrap();
        assert_eq!((p2.ip, p2.traffic_class, p2.hop_limit, p2.protocol, p2.payload.len()), (cli_to_srv, (34 << 2) | 3, 52, PROTOCOL_TCP, 52));
        assert_eq!((plain2.ip(), plain2.traffic_class(), plain2.hop_limit(), plain2.payload()), (cli_to_srv, (34 << 2) | 3, 52, p2.payload));
        let t2 = ntcp::wire::parse(p2.ip, p2.payload).unwrap();
        assert_eq!(
            (t2.header.flags, t2.header.acknowledgment, t2.options.timestamps, t2.options.sack_blocks),
            (
                ntcp::wire::ACK | ntcp::wire::CWR,
                5000,
                Some((0x0002_0004, 0x0001_0002)),
                [Some((4000, 4500)), Some((6000, 7000)), None, None],
            )
        );

        // Stable-field RFC wire invariants on ntcp-ip6 encoded output.
        for (ip, dscp, ecn, tcp_bytes) in [
            (srv_to_cli, 0u8, 2u8, &IPV6_FULL_SYNACK_ECT0_TFO[40..]),
            (cli_to_srv, 34, 3, &IPV6_FULL_ACK_CE_CWR_DSACK[40..]),
        ] {
            let mut out = [0u8; 128];
            out[40..40 + tcp_bytes.len()].copy_from_slice(tcp_bytes);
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
            let n = encode(&mut out, tx).unwrap();
            let frame = &out[..n];
            let expected_tc = (dscp << 2) | ecn;
            assert_eq!(n, IPV6_HEADER + tcp_bytes.len());
            assert_eq!(frame[0] >> 4, 6);
            assert_eq!((frame[0] << 4) | (frame[1] >> 4), expected_tc);
            assert_eq!(usize::from(u16::from_be_bytes([frame[4], frame[5]])), tcp_bytes.len());
            assert_eq!((frame[6], frame[7]), (PROTOCOL_TCP, 64));
            let reparsed = parse(frame).unwrap();
            assert_eq!((reparsed.ip, reparsed.traffic_class, reparsed.hop_limit, reparsed.protocol), (ip, expected_tc, 64, PROTOCOL_TCP));
            assert!(ntcp::wire::parse(reparsed.ip, reparsed.payload).is_ok());
        }
    }
}
