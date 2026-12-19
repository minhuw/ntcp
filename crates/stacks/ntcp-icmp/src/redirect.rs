// ICMP (RFC 792) and ICMPv6 (RFC 4861 section 8.1) Redirect reception.
use crate::nd::{addr6, check_nd_header, parse_mac_option, parse_nd_options};
use crate::{Error, Quote, checksum, quote};
use core::net::{Ipv4Addr, Ipv6Addr};
use ntcp::IpMetadata;

const IPV4_REDIRECT: u8 = 5;
const IPV6_REDIRECT: u8 = 137;
const TARGET_LINK_LAYER: u8 = 2;
const REDIRECTED_HEADER: u8 = 4;
const IPV6_FIXED: usize = 40;
const REDIRECTED_PREFIX: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RedirectCode { Network, Host, NetworkAndTos, HostAndTos }

impl RedirectCode {
    pub const fn type_of_service(self) -> bool { matches!(self, Self::NetworkAndTos | Self::HostAndTos) }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ipv4Redirect { pub code: RedirectCode, pub gateway: Ipv4Addr, pub quoted: Quote }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ipv6Redirect<'a> {
    pub target: Ipv6Addr,
    pub destination: Ipv6Addr,
    pub target_link_layer: Option<[u8; 6]>,
    pub redirected: Option<(Quote, &'a [u8])>,
}

//= https://www.rfc-editor.org/rfc/rfc792#section-7
//# Gateway Internet Address
//#
//#    Address of the gateway to which traffic for the network specified in the
//#    internet destination network field of the original datagram's data
//#    should be sent.
pub fn decode_ipv4_redirect(outer: IpMetadata, message: &[u8]) -> Result<Ipv4Redirect, Error> {
    if !outer.source.is_ipv4() || !outer.destination.is_ipv4() { return Err(Error::Version); }
    if *message.first().ok_or(Error::Truncated)? != IPV4_REDIRECT { return Err(Error::ProtocolUnsupported); }
    if message.len() < 8 { return Err(Error::Truncated); }
    if checksum(message) != 0 { return Err(Error::Checksum); }
    let code = match message[1] {
        0 => RedirectCode::Network,
        1 => RedirectCode::Host,
        2 => RedirectCode::NetworkAndTos,
        3 => RedirectCode::HostAndTos,
        _ => return Err(Error::Invalid),
    };
    let quoted = quote(&message[8..], false)?;
    if quoted.ip.source != outer.destination { return Err(Error::Quote); }
    Ok(Ipv4Redirect { code, gateway: Ipv4Addr::from(<[u8; 4]>::try_from(&message[4..8]).unwrap()), quoted })
}

//= https://www.rfc-editor.org/rfc/rfc4861#section-8.1
//# A host MUST silently discard any received Redirect message that does not
//# satisfy all of the following validity checks:
//#
//# - IP Source Address is a link-local address. Routers must use their
//#   link-local address as the source for Router Advertisement and Redirect
//#   messages so that hosts can uniquely identify routers.
//# - The IP Hop Limit field has a value of 255, i.e., the packet could not
//#   possibly have been forwarded by a router.
//# - ICMP Checksum is valid.
//# - ICMP Code is 0.
//# - ICMP length (derived from the IP length) is 40 or more octets.
//# - The IP source address of the Redirect is the same as the current
//#   first-hop router for the specified ICMP Destination Address.
//# - The ICMP Destination Address field in the redirect message does not
//#   contain a multicast address.
//# - The ICMP Target Address is either a link-local address (when redirected
//#   to a router) or the same as the ICMP Destination Address (when redirected
//#   to the on-link destination).
//# - All included options have a length that is greater than zero.
pub fn decode_ipv6_redirect(ip: IpMetadata, hop_limit: u8, message: &[u8]) -> Result<Ipv6Redirect<'_>, Error> {
    check_nd_header(ip, hop_limit, message, IPV6_FIXED, true, |k| k == IPV6_REDIRECT)?;
    let (target, destination) = (addr6(&message[8..24]), addr6(&message[24..40]));
    if destination.is_multicast() || !(target.is_unicast_link_local() || target == destination) {
        return Err(Error::Invalid);
    }
    let (mut target_link_layer, mut header) = (None, None);
    parse_nd_options(&message[IPV6_FIXED..], |kind, opt| match kind {
        TARGET_LINK_LAYER => parse_mac_option(opt, &mut target_link_layer),
        REDIRECTED_HEADER if header.is_none() => { header = Some(opt); Ok(()) }
        REDIRECTED_HEADER => Err(Error::Options),
        _ => Ok(()),
    })?;
    let redirected = header.and_then(|opt| {
        let opt = match opt.get(REDIRECTED_PREFIX + 4..REDIRECTED_PREFIX + 6) {
            Some(plen) if opt[REDIRECTED_PREFIX] >> 4 == 6 => {
                let decl = REDIRECTED_PREFIX + 40 + usize::from(u16::from_be_bytes([plen[0], plen[1]]));
                if decl < opt.len() && opt.len() - decl < 8 { &opt[..decl] } else { opt }
            }
            _ => opt,
        };
        let quoted = quote(&opt[REDIRECTED_PREFIX..], true).ok()?;
        (quoted.ip.source == ip.destination).then_some((quoted, opt))
    });
    Ok(Ipv6Redirect { target, destination, target_link_layer, redirected })
}
