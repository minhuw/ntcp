#![no_std]
use core::net::IpAddr;
use ntcp::{IpMetadata, Ipv4Options};
pub use ntcp_ip_common::{Error, PROTOCOL_TCP, PROTOCOL_UDP, checksum};
mod nd;
pub use nd::{
    ND_HOP_LIMIT, NeighborAdvertisement, NeighborMessage, NeighborSolicitation, decode_neighbor,
    encode_advertisement, encode_solicitation,
};
mod redirect;
pub use redirect::{
    Ipv4Redirect, Ipv6Redirect, RedirectCode, decode_ipv4_redirect, decode_ipv6_redirect,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FeedbackKind { DestinationUnreachable, TimeExceeded, ParameterProblem, PacketTooBig, SourceQuench }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TcpQuote {
    pub ip: IpMetadata,
    pub ip_packet_len: u32,
    pub ip_header_len: u16,
    pub source_port: u16,
    pub destination_port: u16,
    pub sequence: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuotedTransport {
    Tcp { source_port: u16, destination_port: u16, sequence: u32 },
    Udp { source_port: u16, destination_port: u16, length: u16, checksum: u16 },
    Other,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Quote {
    pub ip: IpMetadata,
    pub ip_packet_len: u32,
    pub ip_header_len: u16,
    pub protocol: u8,
    pub transport: QuotedTransport,
    pub fragment: Option<QuotedFragment>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FragmentIdentification {
    Ipv4 { identification: u16, dont_fragment: bool },
    Ipv6 { identification: u32 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuotedFragment {
    pub identification: FragmentIdentification,
    pub offset: u16,
    pub more_fragments: bool,
    pub data: [u8; 8],
    pub data_len: u8,
}

impl QuotedFragment {
    pub fn data(&self) -> &[u8] { &self.data[..usize::from(self.data_len)] }
}

impl Quote {
    pub fn tcp(self) -> Option<TcpQuote> {
        if self.fragment.is_some() { return None; }
        let QuotedTransport::Tcp { source_port, destination_port, sequence } = self.transport else { return None; };
        Some(TcpQuote { ip: self.ip, ip_packet_len: self.ip_packet_len, ip_header_len: self.ip_header_len, source_port, destination_port, sequence })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Feedback<Q = TcpQuote> {
    pub outer: IpMetadata,
    pub outer_options: Ipv4Options,
    pub kind: FeedbackKind,
    pub code: u8,
    pub candidate_mtu: Option<u32>,
    pub quoted: Q,
}

impl Feedback<Quote> {
    pub fn tcp(self) -> Option<Feedback> {
        Some(Feedback { outer: self.outer, outer_options: self.outer_options, kind: self.kind, code: self.code, candidate_mtu: self.candidate_mtu, quoted: self.quoted.tcp()? })
    }
}

impl<Q: Copy> Feedback<Q> {
    pub fn ipv6_network_error(self) -> Option<ntcp::NetworkError> {
        if !self.outer.source.is_ipv6() { return None; }
        Some(match (self.kind, self.code) {
            (FeedbackKind::DestinationUnreachable, 2 | 4) => ntcp::NetworkError::HardUnreachable,
            (FeedbackKind::DestinationUnreachable, 0 | 1 | 3 | 5..=7) => ntcp::NetworkError::SoftUnreachable,
            (FeedbackKind::TimeExceeded, _) => ntcp::NetworkError::TimeExceeded,
            (FeedbackKind::ParameterProblem, _) => ntcp::NetworkError::ParameterProblem,
            _ => return None,
        })
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.2
    //= reason=IPv4 codes0/1/5, TimeExceeded and ParameterProblem classify as soft; only codes2/3 classify as HardUnreachable. Code4 is separately PacketTooBig.
    //# For IPv4 ICMP, these include: Destination Unreachable -- codes 0,
    //# 1, 5; Time Exceeded -- codes 0, 1; and Parameter Problem.
    pub fn ipv4_network_error(self) -> Option<ntcp::NetworkError> {
        if !self.outer.source.is_ipv4() { return None; }
        Some(match (self.kind, self.code) {
            (FeedbackKind::DestinationUnreachable, 2 | 3) => ntcp::NetworkError::HardUnreachable,
            (FeedbackKind::DestinationUnreachable, 0 | 1 | 5..=15) => ntcp::NetworkError::SoftUnreachable,
            (FeedbackKind::TimeExceeded, _) => ntcp::NetworkError::TimeExceeded,
            (FeedbackKind::ParameterProblem, _) => ntcp::NetworkError::ParameterProblem,
            (FeedbackKind::SourceQuench, _) => ntcp::NetworkError::SourceQuench,
            _ => return None,
        })
    }
}

//= https://www.rfc-editor.org/rfc/rfc1191#section-4
//= reason=Decoded quote length is complete original IP length, not quoted byte count or Ethernet frame size; no router-generation claim.
//# The size includes the IP header and IP data, and does not include any lower-level
//# headers.
//= https://www.rfc-editor.org/rfc/rfc5927#section-4.3
//= reason=Informational rationale: outer source may be a router, not the peer. Runtime fixture sends PTB from10.73.0.1 for peer10.73.0.3; quoted tuple/live sequence and checksums still gate acceptance.
//# The source address of ICMP error messages does not need to be spoofed to perform the
//# attacks described in this document, as the ICMP error messages might legitimately come
//# from an intermediate system.
pub fn decode_icmp(bytes: &[u8]) -> Result<Feedback, Error> {
    let feedback = decode_icmp_quote(bytes)?;
    if feedback.quoted.fragment.is_some() { return Err(Error::FragmentationUnsupported); }
    feedback.tcp().ok_or(Error::Quote)
}

pub fn decode_icmp_quote(bytes: &[u8]) -> Result<Feedback<Quote>, Error> {
    let (outer, outer_options, protocol, icmp) = parse_outer(bytes)?;
    if protocol != if outer.source.is_ipv6() { 58 } else { 1 } { return Err(Error::ProtocolUnsupported); }
    decode_error(outer, outer_options, icmp)
}

pub fn decode_error(outer: IpMetadata, outer_options: Ipv4Options, icmp: &[u8]) -> Result<Feedback<Quote>, Error> {
    if icmp.len() < 8 { return Err(Error::Truncated); }
    let ipv6 = outer.source.is_ipv6();
    if ipv6 && !outer_options.is_empty() { return Err(Error::Options); }
    if if ipv6 { icmpv6_checksum(outer, icmp)? } else { checksum(icmp) } != 0 { return Err(Error::Checksum); }
    let (kind, candidate_mtu) = if ipv6 { icmpv6_feedback(icmp)? } else { icmpv4_feedback(icmp)? };
    let quoted = quote(&icmp[8..], ipv6)?;
    if outer.destination != quoted.ip.source { return Err(Error::Quote); }
    Ok(Feedback { outer, outer_options, kind, code: icmp[1], candidate_mtu, quoted })
}

fn quote(b: &[u8], ipv6: bool) -> Result<Quote, Error> {
    let (ip, header, total, protocol, fragment) = quote_header(b, ipv6)?;
    if b.len() > total { return Err(Error::Quote); }
    let header_len = u16::try_from(header).map_err(|_| Error::Length)?;
    let fragment = fragment.map(|(identification, offset, more_fragments, at)| {
        let present = &b[at..];
        let mut data = [0; 8];
        let data_len = present.len().min(8);
        data[..data_len].copy_from_slice(&present[..data_len]);
        QuotedFragment { identification, offset, more_fragments, data, data_len: data_len as u8 }
    });
    let transport = match protocol {
        _ if fragment.is_some_and(|f| f.offset != 0) => QuotedTransport::Other,
        PROTOCOL_TCP => {
            if total < header + 20 || b.len() < header + 8 { return Err(Error::Quote); }
            let t = &b[header..];
            let (source_port, destination_port) = (u16::from_be_bytes([t[0], t[1]]), u16::from_be_bytes([t[2], t[3]]));
            if source_port == 0 || destination_port == 0 { return Err(Error::Quote); }
            QuotedTransport::Tcp { source_port, destination_port, sequence: u32::from_be_bytes([t[4], t[5], t[6], t[7]]) }
        }
        PROTOCOL_UDP => {
            let u = b.get(header..header + 8).ok_or(Error::Quote)?;
            let (length, destination_port) = (u16::from_be_bytes([u[4], u[5]]), u16::from_be_bytes([u[2], u[3]]));
            let continued = fragment.is_some_and(|f| f.more_fragments);
            if usize::from(length) < 8 || (!continued && header + usize::from(length) > total) || destination_port == 0 {
                return Err(Error::Quote);
            }
            QuotedTransport::Udp { source_port: u16::from_be_bytes([u[0], u[1]]), destination_port, length, checksum: u16::from_be_bytes([u[6], u[7]]) }
        }
        _ => QuotedTransport::Other,
    };
    Ok(Quote { ip, ip_packet_len: u32::try_from(total).map_err(|_| Error::Length)?, ip_header_len: header_len, protocol, transport, fragment })
}

type QuotedHeader = (IpMetadata, usize, usize, u8, Option<(FragmentIdentification, u16, bool, usize)>);

fn quote_header(b: &[u8], ipv6: bool) -> Result<QuotedHeader, Error> {
    let _ = b;
    match ipv6 {
        #[cfg(feature = "ipv6")]
        true => {
            let (ip, c) = ntcp_ip6::quote_fragment_header(b)?;
            Ok((ip, c.header_len(), c.declared_len(), c.protocol(), c.fragment().map(|f| (FragmentIdentification::Ipv6 { identification: f.identification }, f.fragment_offset, f.more_fragments, f.data()))))
        }
        #[cfg(feature = "ipv4")]
        false => {
            let (ip, h, total, proto, f) = ntcp_ip::quote_fragment_header(b)?;
            Ok((ip, h, total, proto, (!f.is_complete()).then_some((FragmentIdentification::Ipv4 { identification: f.identification, dont_fragment: f.dont_fragment }, f.offset, f.more_fragments, h))))
        }
        #[allow(unreachable_patterns)]
        _ => Err(Error::Version),
    }
}

fn parse_outer(bytes: &[u8]) -> Result<(IpMetadata, Ipv4Options, u8, &[u8]), Error> {
    match bytes.first().ok_or(Error::Truncated)? >> 4 {
        #[cfg(feature = "ipv4")]
        4 => ntcp_ip::parse(bytes, false).map(|p| (p.ip, p.ipv4_options, p.protocol, p.payload)),
        #[cfg(feature = "ipv6")]
        6 => ntcp_ip6::parse(bytes).map(|p| (p.ip, Ipv4Options::default(), p.protocol, p.payload)),
        _ => Err(Error::Version),
    }
}

fn icmpv4_feedback(icmp: &[u8]) -> Result<(FeedbackKind, Option<u32>), Error> {
    Ok(match (icmp[0], icmp[1]) {
        (3, 4) => (FeedbackKind::PacketTooBig, match u16::from_be_bytes([icmp[6], icmp[7]]) { 0 => None, m => Some(u32::from(m)) }),
        (3, 0..=15) => (FeedbackKind::DestinationUnreachable, None),
        (4, 0) => (FeedbackKind::SourceQuench, None),
        (11, 0..=1) => (FeedbackKind::TimeExceeded, None),
        (12, 0..=2) => (FeedbackKind::ParameterProblem, None),
        _ => return Err(Error::ProtocolUnsupported),
    })
}

fn icmpv6_feedback(icmp: &[u8]) -> Result<(FeedbackKind, Option<u32>), Error> {
    Ok(match (icmp[0], icmp[1]) {
        (1, 0..=7) => (FeedbackKind::DestinationUnreachable, None),
        (3, 0..=1) => (FeedbackKind::TimeExceeded, None),
        (4, 0..=3) => (FeedbackKind::ParameterProblem, None),
        (2, 0) => (FeedbackKind::PacketTooBig, Some(u32::from_be_bytes(icmp[4..8].try_into().map_err(|_| Error::Truncated)?))),
        _ => return Err(Error::ProtocolUnsupported),
    })
}

pub fn icmpv6_checksum(ip: IpMetadata, bytes: &[u8]) -> Result<u16, Error> {
    if !ip.source.is_ipv6() || !ip.destination.is_ipv6() { return Err(Error::Version); }
    ntcp_ip_common::pseudo_header_checksum(ip.source, ip.destination, 58, bytes)
}

fn message_checksum(ip: IpMetadata, message: &[u8]) -> Result<u16, Error> {
    match (ip.source, ip.destination) {
        (IpAddr::V4(_), IpAddr::V4(_)) => Ok(checksum(message)),
        (IpAddr::V6(_), IpAddr::V6(_)) => icmpv6_checksum(ip, message),
        _ => Err(Error::Version),
    }
}

fn seal_icmp(ip: IpMetadata, kind: u8, code: u8, word: u32, message: &mut [u8]) -> Result<usize, Error> {
    (message[0], message[1]) = (kind, code);
    message[2..4].fill(0);
    message[4..8].copy_from_slice(&word.to_be_bytes());
    let sum = message_checksum(ip, message)?;
    message[2..4].copy_from_slice(&sum.to_be_bytes());
    Ok(message.len())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EchoKind { Request, Reply }

impl EchoKind {
    pub fn message_type(self, ipv6: bool) -> u8 {
        match (self, ipv6) {
            (Self::Request, false) => 8,
            (Self::Reply, false) => 0,
            (Self::Request, true) => 128,
            (Self::Reply, true) => 129,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Echo<'a> {
    pub kind: EchoKind,
    pub identifier: u16,
    pub sequence: u16,
    pub data: &'a [u8],
}

pub fn decode_echo(ip: IpMetadata, message: &[u8]) -> Result<Echo<'_>, Error> {
    if message.len() < 8 { return Err(Error::Truncated); }
    if message_checksum(ip, message)? != 0 { return Err(Error::Checksum); }
    let ipv6 = ip.source.is_ipv6();
    let kind = [EchoKind::Request, EchoKind::Reply].into_iter().find(|k| k.message_type(ipv6) == message[0]).ok_or(Error::ProtocolUnsupported)?;
    if message[1] != 0 { return Err(Error::Invalid); }
    Ok(Echo { kind, identifier: u16::from_be_bytes([message[4], message[5]]), sequence: u16::from_be_bytes([message[6], message[7]]), data: &message[8..] })
}

pub fn encode_echo(ip: IpMetadata, kind: EchoKind, identifier: u16, sequence: u16, message: &mut [u8], data_len: usize) -> Result<usize, Error> {
    message_checksum(ip, &[])?;
    let len = data_len.checked_add(8).filter(|&n| n <= usize::from(u16::MAX)).ok_or(Error::Length)?;
    let message = message.get_mut(..len).ok_or(Error::Length)?;
    seal_icmp(ip, kind.message_type(ip.source.is_ipv6()), 0, (u32::from(identifier) << 16) | u32::from(sequence), message)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorMessage {
    ReassemblyTimeExceeded,
    Ipv6ParameterProblem { code: u8, pointer: u32 },
    PortUnreachable,
    ProtocolUnreachable,
}

impl ErrorMessage {
    pub fn header(self, ipv6: bool) -> Option<(u8, u8, u32)> {
        Some(match (self, ipv6) {
            (Self::ReassemblyTimeExceeded, false) => (11, 1, 0),
            (Self::ReassemblyTimeExceeded, true) => (3, 1, 0),
            (Self::Ipv6ParameterProblem { code, pointer }, true) if code <= 3 => (4, code, pointer),
            (Self::PortUnreachable, false) => (3, 3, 0),
            (Self::PortUnreachable, true) => (1, 4, 0),
            (Self::ProtocolUnreachable, false) => (3, 2, 0),
            _ => return None,
        })
    }
}

const IPV4_ERROR_PACKET: usize = 576;
const IPV6_ERROR_PACKET: usize = 1280;
pub const ICMPV4_ERROR_LIMIT: usize = IPV4_ERROR_PACKET - 20;
pub const ICMPV6_ERROR_LIMIT: usize = IPV6_ERROR_PACKET - 40;

pub fn encode_error(ip: IpMetadata, error: ErrorMessage, invoking: &[u8], outer_header: usize, message: &mut [u8]) -> Result<usize, Error> {
    message_checksum(ip, &[])?;
    let ipv6 = ip.source.is_ipv6();
    let (kind, code, word) = error.header(ipv6).ok_or(match error {
        ErrorMessage::Ipv6ParameterProblem { .. } if ipv6 => Error::Invalid,
        _ => Error::Version,
    })?;
    let (packet, min_hdr) = if ipv6 { (IPV6_ERROR_PACKET, 40) } else { (IPV4_ERROR_PACKET, 20) };
    if outer_header < min_hdr { return Err(Error::Invalid); }
    let limit = packet.checked_sub(outer_header).filter(|&r| r >= 8).ok_or(Error::Length)?.min(message.len());
    let quote = invoking.len().min(limit.saturating_sub(8));
    if !ipv6 && quote < invoking.first().map_or(0, |b| usize::from(b & 15) * 4 + 8).min(invoking.len()) {
        return Err(Error::Length);
    }
    let message = message.get_mut(..8 + quote).ok_or(Error::Length)?;
    message[8..].copy_from_slice(&invoking[..quote]);
    seal_icmp(ip, kind, code, word, message)
}
