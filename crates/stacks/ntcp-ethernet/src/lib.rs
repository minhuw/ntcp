#![no_std]
use core::net::Ipv6Addr;
pub use ntcp_ip_common::Error;

pub const ETHERNET_HEADER: usize = 14;
pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_IPV6: u16 = 0x86dd;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const BROADCAST: [u8; 6] = [0xff; 6];
pub const IPV6_ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);

#[derive(Clone, Copy, Debug)]
pub struct Ethernet<'a> {
    pub source: [u8; 6],
    pub destination: [u8; 6],
    pub ether_type: u16,
    pub payload: &'a [u8],
}

#[inline]
fn header(bytes: &[u8]) -> Result<Ethernet<'_>, Error> {
    let h = bytes.first_chunk::<ETHERNET_HEADER>().ok_or(Error::Truncated)?;
    Ok(Ethernet {
        destination: h[..6].try_into().unwrap(),
        source: h[6..12].try_into().unwrap(),
        ether_type: u16::from_be_bytes([h[12], h[13]]),
        payload: &bytes[ETHERNET_HEADER..],
    })
}

fn ip_payload(ether_type: u16, payload: &[u8], fragments: bool) -> Result<usize, Error> {
    let _ = (payload, fragments);
    match ether_type {
        #[cfg(feature = "ipv4")]
        ETHERTYPE_IPV4 if fragments => Ok(ntcp_ip::ipv4_received_bounds(payload)?.1),
        #[cfg(feature = "ipv4")]
        ETHERTYPE_IPV4 => Ok(ntcp_ip::ipv4_bounds(payload)?.1),
        #[cfg(feature = "ipv6")]
        ETHERTYPE_IPV6 if fragments => ntcp_ip6::ipv6_fragment_bounds(payload),
        #[cfg(feature = "ipv6")]
        ETHERTYPE_IPV6 => ntcp_ip6::ipv6_bounds(payload),
        0x8100 | 0x88a8 | 0x9100 => Err(Error::VlanUnsupported),
        _ => Err(Error::EtherTypeUnsupported),
    }
}

pub fn parse_ethernet(bytes: &[u8]) -> Result<Ethernet<'_>, Error> {
    frame(bytes, false)
}

pub fn parse_ethernet_fragment(bytes: &[u8]) -> Result<Ethernet<'_>, Error> {
    frame(bytes, true)
}

fn frame(bytes: &[u8], fragments: bool) -> Result<Ethernet<'_>, Error> {
    let mut eth = header(bytes)?;
    let total = ip_payload(eth.ether_type, eth.payload, fragments)?;
    if eth.payload.len() < total {
        return Err(Error::Truncated);
    }
    if eth.payload.len() != total && bytes.len() != (ETHERNET_HEADER + total).max(60) {
        return Err(Error::Length);
    }
    eth.payload = &eth.payload[..total];
    Ok(eth)
}

pub fn encode_ethernet(out: &mut [u8], source: [u8; 6], destination: [u8; 6], ether_type: u16, payload: &[u8]) -> Result<usize, Error> {
    if ip_payload(ether_type, payload, false)? != payload.len() {
        return Err(Error::Length);
    }
    write_frame(out, source, destination, ether_type, payload)
}

pub fn parse_ethernet_arp(bytes: &[u8]) -> Result<Ethernet<'_>, Error> {
    let eth = header(bytes)?;
    match eth.ether_type {
        ETHERTYPE_ARP => Ok(eth),
        0x8100 | 0x88a8 | 0x9100 => Err(Error::VlanUnsupported),
        _ => Err(Error::EtherTypeUnsupported),
    }
}

pub fn encode_ethernet_arp(out: &mut [u8], source: [u8; 6], destination: [u8; 6], payload: &[u8]) -> Result<usize, Error> {
    write_frame(out, source, destination, ETHERTYPE_ARP, payload)
}

fn write_frame(out: &mut [u8], source: [u8; 6], destination: [u8; 6], ether_type: u16, payload: &[u8]) -> Result<usize, Error> {
    let ip_end = payload.len().checked_add(ETHERNET_HEADER).ok_or(Error::Length)?;
    let total = ip_end.max(60);
    let out = out.get_mut(..total).ok_or(Error::Truncated)?;
    out[..6].copy_from_slice(&destination);
    out[6..12].copy_from_slice(&source);
    out[12..14].copy_from_slice(&ether_type.to_be_bytes());
    out[ETHERNET_HEADER..ip_end].copy_from_slice(payload);
    out[ip_end..].fill(0);
    Ok(total)
}

pub fn solicited_node(address: Ipv6Addr) -> Ipv6Addr {
    let [.., a, b, c] = address.octets();
    Ipv6Addr::from([0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, a, b, c])
}

pub fn ipv6_multicast_mac(group: Ipv6Addr) -> Option<[u8; 6]> {
    let [.., a, b, c, d] = group.octets();
    group.is_multicast().then_some([0x33, 0x33, a, b, c, d])
}
