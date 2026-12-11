#![allow(dead_code)]
use core::net::Ipv6Addr;
use ntcp::{IpMetadata, OutgoingIpv4Options, Transmit};
use ntcp_icmp::{Error, checksum, icmpv6_checksum};

pub fn families() -> impl Iterator<Item = bool> {
    [false, true]
        .into_iter()
        .filter(|v6| [cfg!(feature = "ipv4"), cfg!(feature = "ipv6")][usize::from(*v6)])
}

pub fn hl(v6: bool) -> usize {
    if v6 { 40 } else { 20 }
}

pub fn ip_pair(source: &str, destination: &str) -> IpMetadata {
    IpMetadata { source: source.parse().unwrap(), destination: destination.parse().unwrap() }
}

pub fn ip(v6: bool) -> IpMetadata {
    if v6 { ip_pair("2001:db8::1", "2001:db8::2") } else { ip_pair("192.0.2.1", "192.0.2.2") }
}

pub fn router(v6: bool) -> IpMetadata {
    IpMetadata {
        source: if v6 { "2001:db8:ff::fe" } else { "198.51.100.254" }.parse().unwrap(),
        destination: ip(v6).source,
    }
}

pub fn tx(v6: bool, len: usize, options: OutgoingIpv4Options) -> Transmit {
    Transmit {
        connection: None,
        tx_timestamp: None,
        ip: ip(v6),
        len,
        hop_limit: 64,
        dscp: 37,
        ecn: 3,
        ipv4_options: options,
        mark: 0,
    }
}

pub fn v4_header(ip: IpMetadata, ipv4_options: OutgoingIpv4Options) -> ntcp_ip::Header {
    ntcp_ip::Header { ip, hop_limit: 64, dscp: 0, ecn: 0, ipv4_options }
}

pub fn v6_header(ip: IpMetadata) -> ntcp_ip6::Header {
    ntcp_ip6::Header { ip, hop_limit: 64, dscp: 0, ecn: 0 }
}

pub fn seal_v4(b: &mut [u8]) {
    b[10..12].fill(0);
    let sum = checksum(&b[..usize::from(b[0] & 15) * 4]);
    b[10..12].copy_from_slice(&sum.to_be_bytes());
}

pub fn reseal_icmp(v6: bool, ip: IpMetadata, icmp: &mut [u8]) {
    icmp[2..4].fill(0);
    let sum = if v6 { icmpv6_checksum(ip, icmp).unwrap() } else { checksum(icmp) };
    icmp[2..4].copy_from_slice(&sum.to_be_bytes());
}

pub fn encode_ip(bytes: &mut [u8], t: Transmit) -> Result<usize, Error> {
    if t.ip.source.is_ipv6() { ntcp_ip6::encode(bytes, t) } else { ntcp_ip::encode(bytes, t, 0) }
}

pub fn parse_ip(bytes: &[u8], source_routes: bool) -> Result<ntcp_ip::Packet<'_>, Error> {
    if bytes.first().ok_or(Error::Truncated)? >> 4 == 6 {
        let p = ntcp_ip6::parse(bytes)?;
        Ok(ntcp_ip::Packet {
            ip: p.ip,
            traffic_class: p.traffic_class,
            hop_limit: p.hop_limit,
            protocol: p.protocol,
            ipv4_options: ntcp::Ipv4Options::default(),
            payload: p.payload,
        })
    } else {
        ntcp_ip::parse(bytes, source_routes)
    }
}

pub fn tcp_packet(v6: bool, options: OutgoingIpv4Options) -> Vec<u8> {
    let mut b = vec![0; 200];
    let mut t = tx(v6, 0, options);
    t.len = ntcp::wire::encode(
        t.ip,
        ntcp::wire::Header {
            source_port: 1234,
            destination_port: 8080,
            sequence: 0x12345678,
            acknowledgment: 0,
            flags: ntcp::wire::SYN,
            window: 1024,
            urgent_pointer: 0,
        },
        &[],
        &[],
        &mut b[hl(v6)..],
    )
    .unwrap();
    let len = encode_ip(&mut b, t).unwrap();
    b.truncate(len);
    b
}

pub fn udp_packet(v6: bool, payload_len: usize, options: OutgoingIpv4Options) -> Vec<u8> {
    let mut b = vec![0; 100 + payload_len];
    let start = hl(v6) + 8;
    b[start..start + payload_len].fill(0x5a);
    let n = if v6 {
        ntcp_ip6::encode_udp(&mut b, v6_header(ip(true)), 4000, 53, payload_len).unwrap()
    } else {
        ntcp_ip::encode_udp(&mut b, v4_header(ip(false), options), 4000, 53, payload_len, 0).unwrap()
    };
    b.truncate(n);
    b
}

pub fn wrap_icmp(outer: IpMetadata, message: &[u8]) -> Vec<u8> {
    let v6 = outer.source.is_ipv6();
    let header = hl(v6);
    let mut b = vec![0; header + message.len()];
    b[header..].copy_from_slice(message);
    if v6 {
        ntcp_ip6::encode_datagram(&mut b, v6_header(outer), 58, message.len()).unwrap();
    } else {
        ntcp_ip::encode_datagram(&mut b, v4_header(outer, Default::default()), 1, message.len(), 0).unwrap();
    }
    b
}

pub fn error_packet(v6: bool, kind: u8, code: u8, word: u32, quote: &[u8]) -> Vec<u8> {
    let outer = router(v6);
    let mut icmp = vec![0; 8 + quote.len()];
    (icmp[0], icmp[1]) = (kind, code);
    icmp[4..8].copy_from_slice(&word.to_be_bytes());
    icmp[8..].copy_from_slice(quote);
    reseal_icmp(v6, outer, &mut icmp);
    wrap_icmp(outer, &icmp)
}

pub fn ptb(v6: bool, quote: &[u8]) -> Vec<u8> {
    if v6 { error_packet(true, 2, 0, 1280, quote) } else { error_packet(false, 3, 4, 1280, quote) }
}

pub fn v6_packet(source: Ipv6Addr, destination: Ipv6Addr, headers: &[(u8, &[u8])], protocol: u8, upper: &[u8]) -> Vec<u8> {
    let mut b = vec![0; 40];
    (b[0], b[7]) = (0x60, 64);
    b[8..24].copy_from_slice(&source.octets());
    b[24..40].copy_from_slice(&destination.octets());
    let mut sel = 6;
    for (kind, rest) in headers {
        b[sel] = *kind;
        sel = b.len();
        b.push(0);
        b.extend_from_slice(rest);
    }
    b[sel] = protocol;
    b.extend_from_slice(upper);
    let plen = (b.len() - 40) as u16;
    b[4..6].copy_from_slice(&plen.to_be_bytes());
    b
}
