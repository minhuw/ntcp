// Neighbor Solicitation and Advertisement (RFC 4861) for Ethernet links.
use crate::{Error, icmpv6_checksum};
use core::net::{IpAddr, Ipv6Addr};
use ntcp::IpMetadata;

pub const ND_HOP_LIMIT: u8 = 255;
const SOLICITATION: u8 = 135;
const ADVERTISEMENT: u8 = 136;
const SOURCE_LINK_LAYER: u8 = 1;
const TARGET_LINK_LAYER: u8 = 2;
const FIXED: usize = 24;
const LINK_LAYER_OPTION: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NeighborSolicitation { pub target: Ipv6Addr, pub source_link_layer: Option<[u8; 6]> }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NeighborAdvertisement {
    pub router: bool,
    pub solicited: bool,
    pub override_: bool,
    pub target: Ipv6Addr,
    pub target_link_layer: Option<[u8; 6]>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NeighborMessage {
    Solicitation(NeighborSolicitation),
    Advertisement(NeighborAdvertisement),
}

pub(crate) fn v6(address: IpAddr) -> Result<Ipv6Addr, Error> {
    match address { IpAddr::V6(a) => Ok(a), IpAddr::V4(_) => Err(Error::Version) }
}
pub(crate) fn addr6(b: &[u8]) -> Ipv6Addr { Ipv6Addr::from(<[u8; 16]>::try_from(b).unwrap()) }

pub(crate) fn check_nd_header(
    ip: IpMetadata,
    hop_limit: u8,
    message: &[u8],
    min_len: usize,
    link_local_src: bool,
    ok_kind: impl FnOnce(u8) -> bool,
) -> Result<(Ipv6Addr, Ipv6Addr, u8), Error> {
    let (source, destination) = (v6(ip.source)?, v6(ip.destination)?);
    let kind = *message.first().ok_or(Error::Truncated)?;
    if !ok_kind(kind) { return Err(Error::ProtocolUnsupported); }
    if message.len() < min_len { return Err(Error::Truncated); }
    if hop_limit != ND_HOP_LIMIT || message[1] != 0 || (link_local_src && !source.is_unicast_link_local()) {
        return Err(Error::Invalid);
    }
    if icmpv6_checksum(ip, message)? != 0 { return Err(Error::Checksum); }
    Ok((source, destination, kind))
}

pub(crate) fn parse_nd_options<'a>(mut options: &'a [u8], mut f: impl FnMut(u8, &'a [u8]) -> Result<(), Error>) -> Result<(), Error> {
    while !options.is_empty() {
        let len = usize::from(*options.get(1).ok_or(Error::Options)?) * 8;
        if len == 0 || len > options.len() { return Err(Error::Options); }
        f(options[0], &options[..len])?;
        options = &options[len..];
    }
    Ok(())
}

pub(crate) fn parse_mac_option(opt: &[u8], slot: &mut Option<[u8; 6]>) -> Result<(), Error> {
    if opt.len() != LINK_LAYER_OPTION || slot.is_some() { return Err(Error::Options); }
    *slot = Some(opt[2..8].try_into().unwrap());
    Ok(())
}

fn solicited_node_group(a: Ipv6Addr) -> bool {
    a.octets()[..13] == [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff]
}

//= https://www.rfc-editor.org/rfc/rfc4861#section-7.1.1
//# A node MUST silently discard any received Neighbor Solicitation messages
//# that do not satisfy all of the following validity checks:
//#
//# - The IP Hop Limit field has a value of 255, i.e., the packet could not
//#   possibly have been forwarded by a router.
//# - ICMP Checksum is valid.
//# - ICMP Code is 0.
//# - ICMP length (derived from the IP length) is 24 or more octets.
//# - Target Address is not a multicast address.
//# - All included options have a length that is greater than zero.
//# - If the IP source address is the unspecified address, the IP destination
//#   address is a solicited-node multicast address.
//# - If the IP source address is the unspecified address, there is no source
//#   link-layer address option in the message.
//= https://www.rfc-editor.org/rfc/rfc4861#section-7.1.2
//# A node MUST silently discard any received Neighbor Advertisement messages
//# that do not satisfy all of the following validity checks:
//#
//# - The IP Hop Limit field has a value of 255, i.e., the packet could not
//#   possibly have been forwarded by a router.
//# - ICMP Checksum is valid.
//# - ICMP Code is 0.
//# - ICMP length (derived from the IP length) is 24 or more octets.
//# - Target Address is not a multicast address.
//# - If the IP Destination Address is a multicast address the Solicited flag
//#   is zero.
//# - All included options have a length that is greater than zero.
pub fn decode_neighbor(ip: IpMetadata, hop_limit: u8, message: &[u8]) -> Result<NeighborMessage, Error> {
    let (source, destination, kind) = check_nd_header(ip, hop_limit, message, FIXED, false, |k| k == SOLICITATION || k == ADVERTISEMENT)?;
    let target = addr6(&message[8..FIXED]);
    if target.is_multicast() { return Err(Error::Invalid); }
    let used = if kind == SOLICITATION { SOURCE_LINK_LAYER } else { TARGET_LINK_LAYER };
    let mut link_layer = None;
    parse_nd_options(&message[FIXED..], |k, opt| if k == used { parse_mac_option(opt, &mut link_layer) } else { Ok(()) })?;
    if kind == SOLICITATION {
        if source.is_unspecified() && (!solicited_node_group(destination) || link_layer.is_some()) {
            return Err(Error::Invalid);
        }
        return Ok(NeighborMessage::Solicitation(NeighborSolicitation { target, source_link_layer: link_layer }));
    }
    let (flags, solicited) = (message[4], message[4] & 0x40 != 0);
    if solicited && destination.is_multicast() { return Err(Error::Invalid); }
    Ok(NeighborMessage::Advertisement(NeighborAdvertisement {
        router: flags & 0x80 != 0, solicited, override_: flags & 0x20 != 0, target, target_link_layer: link_layer,
    }))
}

fn encode(ip: IpMetadata, kind: u8, flags: u8, target: Ipv6Addr, option: Option<(u8, [u8; 6])>, out: &mut [u8]) -> Result<usize, Error> {
    v6(ip.source)?;
    v6(ip.destination)?;
    let len = FIXED + option.map_or(0, |_| LINK_LAYER_OPTION);
    let message = out.get_mut(..len).ok_or(Error::Length)?;
    message.fill(0);
    (message[0], message[4]) = (kind, flags);
    message[8..FIXED].copy_from_slice(&target.octets());
    if let Some((opt, address)) = option {
        (message[FIXED], message[FIXED + 1]) = (opt, 1);
        message[FIXED + 2..].copy_from_slice(&address);
    }
    let sum = icmpv6_checksum(ip, message)?;
    message[2..4].copy_from_slice(&sum.to_be_bytes());
    Ok(len)
}

pub fn encode_solicitation(ip: IpMetadata, s: NeighborSolicitation, out: &mut [u8]) -> Result<usize, Error> {
    let source = v6(ip.source)?;
    if s.target.is_multicast() || source.is_unspecified() && (s.source_link_layer.is_some() || !solicited_node_group(v6(ip.destination)?)) {
        return Err(Error::Invalid);
    }
    encode(ip, SOLICITATION, 0, s.target, s.source_link_layer.map(|a| (SOURCE_LINK_LAYER, a)), out)
}

pub fn encode_advertisement(ip: IpMetadata, a: NeighborAdvertisement, out: &mut [u8]) -> Result<usize, Error> {
    if a.target.is_multicast() || a.solicited && v6(ip.destination)?.is_multicast() {
        return Err(Error::Invalid);
    }
    let flags = u8::from(a.router) << 7 | u8::from(a.solicited) << 6 | u8::from(a.override_) << 5;
    encode(ip, ADVERTISEMENT, flags, a.target, a.target_link_layer.map(|m| (TARGET_LINK_LAYER, m)), out)
}
