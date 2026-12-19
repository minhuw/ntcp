use ntcp::{IpMetadata, OutgoingIpv4Options, Transmit};
use ntcp_ethernet::*;
use ntcp_ip::IPV4_HEADER;
use ntcp_ip6::IPV6_HEADER;

fn tx(v6: bool, len: usize) -> Transmit {
    Transmit {
        connection: None, tx_timestamp: None,
        ip: IpMetadata {
            source: if v6 { "2001:db8::1" } else { "192.0.2.1" }.parse().unwrap(),
            destination: if v6 { "2001:db8::2" } else { "192.0.2.2" }.parse().unwrap(),
        },
        len, hop_limit: 64, dscp: 37, ecn: 3, flow_label: 0, ipv4_options: OutgoingIpv4Options::default(), mark: 0,
    }
}
fn encode_ip(b: &mut [u8], t: Transmit) -> Result<usize, Error> {
    if t.ip.source.is_ipv6() { ntcp_ip6::encode(b, t) } else { ntcp_ip::encode(b, t, 0) }
}
fn parse_ip(b: &[u8]) -> Result<(IpMetadata, &[u8]), Error> {
    if b.first().ok_or(Error::Truncated)? >> 4 == 6 { ntcp_ip6::parse(b).map(|p| (p.ip, p.payload)) } else { ntcp_ip::parse(b, false).map(|p| (p.ip, p.payload)) }
}
fn families() -> impl Iterator<Item = bool> {
    [false, true].into_iter().filter(|&v6| [cfg!(feature = "ipv4"), cfg!(feature = "ipv6")][usize::from(v6)])
}
fn wrap(et: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = vec![0; (14 + payload.len()).max(60)];
    f[12..14].copy_from_slice(&et.to_be_bytes());
    f[14..14 + payload.len()].copy_from_slice(payload);
    f
}

//= https://www.rfc-editor.org/rfc/rfc894#name-status-of-this-memo
//= type=test
//# IP datagrams are transmitted in standard Ethernet frames. The type field of
//# the Ethernet frame must contain the value hexadecimal 0800. The data field
//# contains the IP header followed immediately by the IP data.
//= https://www.rfc-editor.org/rfc/rfc894#name-status-of-this-memo
//= type=test
//# The minimum length of the data field of a packet sent over an Ethernet is
//# 46 octets. If necessary, the data field should be padded (with octets of
//# zero) to meet the Ethernet minimum frame size. This padding is not part of
//# the IP packet and is not included in the total length field of the IP
//# header.
//= https://www.rfc-editor.org/rfc/rfc2464#section-3
//= type=test
//# IPv6 packets are transmitted in standard Ethernet frames. The Ethernet
//# header contains the Destination and Source Ethernet addresses and the
//# Ethernet type code, which must contain the value 86DD hexadecimal. The data
//# field contains the IPv6 header followed immediately by the payload, and
//# possibly padding octets to meet the minimum frame size for the Ethernet
//# link.
#[test]
fn ethernet_padding_bounds_types_and_disabled_families() {
    for v6 in families() {
        let h = if v6 { IPV6_HEADER } else { IPV4_HEADER };
        let (mut ip, mut t) = ([0; 60], tx(v6, 0));
        t.len = ntcp::wire::encode(t.ip, ntcp::wire::Header { source_port: 1234, destination_port: 8080, sequence: 1, acknowledgment: 2, flags: ntcp::wire::ACK, ae: false, window: 1024, urgent_pointer: 0 }, &[], &[], &mut ip[h..]).unwrap();
        let len = encode_ip(&mut ip, t).unwrap();
        let (et, wrong, ip_end) = (if v6 { ETHERTYPE_IPV6 } else { ETHERTYPE_IPV4 }, if v6 { ETHERTYPE_IPV4 } else { ETHERTYPE_IPV6 }, 14 + len);
        let mut frame = [0xa5; 75];
        let total = encode_ethernet(&mut frame, [1; 6], [2; 6], et, &ip[..len]).unwrap();
        assert_eq!((len, total, frame[total]), (h + 20, ip_end.max(60), 0xa5));
        assert!(frame[ip_end..total].iter().all(|&b| b == 0));
        frame[ip_end..total].fill(0xa5);
        for size in [ip_end, total] {
            let p = parse_ethernet(&frame[..size]).unwrap();
            assert_eq!((p.source, p.destination, p.payload), ([1; 6], [2; 6], &ip[..len]));
            let (meta, pay) = parse_ip(p.payload).unwrap();
            assert!(ntcp::wire::parse(meta, pay).is_ok());
        }
        for cut in [0, 13, 14, ip_end - 1, total - 1] {
            if cut != ip_end { assert!(parse_ethernet(&frame[..cut]).is_err()); }
        }
        assert_eq!(parse_ethernet(&frame[..ip_end - 1]).unwrap_err(), Error::Truncated);
        if !v6 { assert_eq!(parse_ip(&frame[14..total]).unwrap_err(), Error::Length); }
        let before = frame;
        for cap in [0, ip_end - 1, total - 1] {
            assert_eq!(encode_ethernet(&mut frame[..cap], [1; 6], [2; 6], et, &ip[..len]), Err(Error::Truncated));
            assert_eq!(frame, before);
        }
        let extra = [&ip[..len], &[0xa5]].concat();
        assert_eq!((parse_ethernet(&frame[..total + 1]).unwrap_err(), encode_ethernet(&mut frame, [1; 6], [2; 6], et, &extra)), (Error::Length, Err(Error::Length)));
        assert!(encode_ethernet(&mut frame, [1; 6], [2; 6], wrong, &ip[..len]).is_err() && frame == before);
        for tag in [0x8100u16, 0x88a8, 0x9100] {
            frame[12..14].copy_from_slice(&tag.to_be_bytes());
            assert_eq!(parse_ethernet(&frame[..total]).unwrap_err(), Error::VlanUnsupported);
        }
    }
    #[cfg(feature = "ipv6")]
    {
        let (mut ip, mut frame) = ([0xa5; 41], [0xa5; 61]);
        let len = encode_ip(&mut ip, tx(true, 1)).unwrap();
        let total = encode_ethernet(&mut frame, [1; 6], [2; 6], ETHERTYPE_IPV6, &ip).unwrap();
        assert_eq!((total, &frame[14 + len..total]), (60, &[0; 5][..]));
        frame[14 + len..total].fill(0xff);
        for size in [14 + len, total] { assert_eq!(parse_ethernet(&frame[..size]).unwrap().payload, ip); }
        assert_eq!((parse_ip(&frame[14..total]).unwrap_err(), parse_ethernet(&frame[..61]).unwrap_err()), (Error::Length, Error::Length));
    }
    for v6 in [false, true] {
        let (enabled, mut ip, et) = ([cfg!(feature = "ipv4"), cfg!(feature = "ipv6")][usize::from(v6)], [0; 60], if v6 { ETHERTYPE_IPV6 } else { ETHERTYPE_IPV4 });
        let len = encode_ip(&mut ip, tx(v6, 20)).unwrap();
        let mut frame = [0xa5; 74];
        if !enabled {
            let before = frame;
            assert_eq!(encode_ethernet(&mut frame, [1; 6], [2; 6], et, &ip[..len]), Err(Error::EtherTypeUnsupported));
            assert_eq!(frame, before);
            assert_eq!(parse_ethernet(&wrap(et, &ip[..len])).unwrap_err(), Error::EtherTypeUnsupported);
        } else {
            let n = encode_ethernet(&mut frame, [1; 6], [2; 6], et, &ip[..len]).unwrap();
            assert!(parse_ethernet(&frame[..n]).is_ok());
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc2464#section-7
//= type=test
//# An IPv6 packet with a multicast destination address DST, consisting of the
//# sixteen octets DST[1] through DST[16], is transmitted to the Ethernet
//# multicast address whose first two octets are the value 3333 hexadecimal and
//# whose last four octets are the last four octets of DST.
//= https://www.rfc-editor.org/rfc/rfc4291#section-2.7.1
//= type=test
//# A Solicited-Node multicast address is formed by taking the low-order 24
//# bits of an address (unicast or anycast) and appending those bits to the
//# prefix FF02:0:0:0:0:1:FF00::/104
#[test]
fn ethernet_fragment_multicast_and_arp_frames() {
    for v6 in families() {
        let (ip, mut pkt, mut whole, et) = (tx(v6, 0).ip, [0u8; 128], [0u8; 128], if v6 { ETHERTYPE_IPV6 } else { ETHERTYPE_IPV4 });
        let (len, n) = if v6 {
            let h = ntcp_ip6::Header { ip, hop_limit: 64, dscp: 0, ecn: 0, flow_label: 0 };
            (ntcp_ip6::Fragmenter::new(h, 17, 7, 24).unwrap().encode(&mut pkt, 0, &[9; 8]).unwrap(), ntcp_ip6::encode_datagram(&mut whole, h, 17, 8).unwrap())
        } else {
            let h = ntcp_ip::Header { ip, hop_limit: 64, dscp: 0, ecn: 0, ipv4_options: Default::default() };
            (ntcp_ip::Fragmenter::new(h, 17, 7, 24, 0).unwrap().encode(&mut pkt, 0, &[9; 8]).unwrap(), ntcp_ip::encode_datagram(&mut whole, h, 17, 8, 0).unwrap())
        };
        let mut frame = wrap(et, &pkt[..len]);
        assert_eq!((parse_ethernet(&frame).unwrap_err(), parse_ethernet_fragment(&frame).unwrap().payload), (Error::FragmentationUnsupported, &pkt[..len]));
        if !v6 {
            let mut corrupt = frame.clone();
            corrupt[24] ^= 0x40;
            let p = parse_ethernet_fragment(&corrupt).unwrap();
            assert_eq!((p.payload.len(), ntcp_ip::parse_fragment(p.payload, false).unwrap_err()), (len, Error::Checksum));
        }
        frame.push(0);
        assert_eq!(parse_ethernet_fragment(&frame).unwrap_err(), Error::Length);
        let wf = wrap(et, &whole[..n]);
        assert_eq!(parse_ethernet(&wf).unwrap().payload, parse_ethernet_fragment(&wf).unwrap().payload);
    }
    #[cfg(feature = "ipv6")]
    {
        let mut ip = [0u8; IPV6_HEADER + 24];
        (ip[0], ip[5], ip[7], ip[23], ip[39]) = (0x60, 24, 64, 1, 2);
        for l in [[60, 17, 0, 1, 9, 0, 0, 0, 0], [60, 0, 0, 1, 4, 0, 0, 0, 0], [43, 17, 0, 0, 1, 0, 0, 0, 0], [60, 17, 7, 0, 0, 0, 0, 0, 0]] {
            ip[6] = l[0];
            ip[40..48].copy_from_slice(&l[1..]);
            let f = wrap(ETHERTYPE_IPV6, &ip);
            assert_eq!((parse_ethernet_fragment(&f).unwrap().payload, parse_ethernet(&f).unwrap_err(), parse_ethernet_fragment(&f[..f.len() - 1]).unwrap_err()), (&ip[..], Error::ExtensionsUnsupported, Error::Truncated));
        }
    }
    let addr: core::net::Ipv6Addr = "fe80::2aa:ff:fe28:9c5a".parse().unwrap();
    let group = solicited_node(addr);
    assert_eq!((group, solicited_node("2001:db8::2aa:ff:fe28:9c5a".parse().unwrap()), ipv6_multicast_mac(group), IPV6_ALL_NODES, ipv6_multicast_mac(IPV6_ALL_NODES), ipv6_multicast_mac(addr)), ("ff02::1:ff28:9c5a".parse().unwrap(), group, Some([0x33, 0x33, 0xff, 0x28, 0x9c, 0x5a]), "ff02::1".parse().unwrap(), Some([0x33, 0x33, 0, 0, 0, 1]), None));

    const ARP: [u8; 42] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 0, 0, 0, 0, 1, 8, 6, 0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 1, 192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 192, 0, 2, 2];
    let (body, mut out) = (&ARP[14..], [0xaa; 64]);
    assert_eq!(encode_ethernet_arp(&mut out, [2, 0, 0, 0, 0, 1], BROADCAST, body), Ok(60));
    assert_eq!((&out[..42], &out[42..60]), (&ARP[..], &[0; 18][..]));
    assert_eq!(encode_ethernet_arp(&mut out[..59], [2, 0, 0, 0, 0, 1], BROADCAST, body), Err(Error::Truncated));
    for f in [&out[..60], &ARP[..]] {
        let e = parse_ethernet_arp(f).unwrap();
        assert_eq!((e.ether_type, e.destination, e.source, &e.payload[..28], e.payload.len()), (ETHERTYPE_ARP, BROADCAST, [2, 0, 0, 0, 0, 1], body, f.len() - 14));
    }
    assert_eq!((parse_ethernet_arp(&ARP[..13]).unwrap_err(), parse_ethernet(&out[..60]).unwrap_err(), parse_ethernet_fragment(&out[..60]).unwrap_err(), encode_ethernet(&mut [0; 60], [0; 6], BROADCAST, ETHERTYPE_ARP, body)), (Error::Truncated, Error::EtherTypeUnsupported, Error::EtherTypeUnsupported, Err(Error::EtherTypeUnsupported)));
    for (tag, err) in [(0x8100u16, Error::VlanUnsupported), (0x88a8, Error::VlanUnsupported), (0x9100, Error::VlanUnsupported), (ETHERTYPE_IPV4, Error::EtherTypeUnsupported), (ETHERTYPE_IPV6, Error::EtherTypeUnsupported)] {
        let mut tagged = out;
        tagged[12..14].copy_from_slice(&tag.to_be_bytes());
        assert_eq!(parse_ethernet_arp(&tagged[..60]).unwrap_err(), err);
    }
}

#[cfg(feature = "ipv4")]
#[test]
fn ipv4_reserved_flag_defers_to_ingress_on_fragment_frame_and_validates_checksum_first() {
    let h = ntcp_ip::Header { ip: tx(false, 0).ip, hop_limit: 64, dscp: 0, ecn: 0, ipv4_options: Default::default() };
    let mut pkt = [0u8; 64];
    let len = ntcp_ip::encode_datagram(&mut pkt, h, 17, 8, 0).unwrap();
    assert!(14 + len < 60, "exercise 60-byte Ethernet trailer padding trim");

    // Set reserved flag bit 0x8000 without recomputing checksum -> bad checksum first.
    let mut bad_csum = pkt[..len].to_vec();
    bad_csum[6] |= 0x80;
    let bad_frame = wrap(ETHERTYPE_IPV4, &bad_csum);
    assert_eq!(bad_frame.len(), 60);
    let parsed_bad = parse_ethernet_fragment(&bad_frame).unwrap();
    assert_eq!(parsed_bad.payload, bad_csum.as_slice());
    assert_eq!(ntcp_ip::parse_fragment(parsed_bad.payload, false).unwrap_err(), Error::Checksum);
    assert_eq!(parse_ethernet(&bad_frame).unwrap_err(), Error::Checksum);

    // Recompute header checksum with reserved bit 0x8000 set -> valid checksum, Invalid flag.
    let mut evil = bad_csum;
    evil[10..12].fill(0);
    let sum = ntcp_ip::checksum(&evil[..IPV4_HEADER]);
    evil[10..12].copy_from_slice(&sum.to_be_bytes());
    let evil_frame = wrap(ETHERTYPE_IPV4, &evil);
    let parsed_evil = parse_ethernet_fragment(&evil_frame).unwrap();
    assert_eq!(parsed_evil.payload, evil.as_slice());
    assert_eq!(ntcp_ip::parse_fragment(parsed_evil.payload, false).unwrap_err(), Error::Invalid);
    assert_eq!(ntcp_ip::parameter_problem_pointer(parsed_evil.payload, false), Some(6));
    assert_eq!(parse_ethernet(&evil_frame).unwrap_err(), Error::Invalid);

    let mut enc = [0u8; 64];
    assert_eq!(encode_ethernet(&mut enc, [1; 6], [2; 6], ETHERTYPE_IPV4, &evil), Err(Error::Invalid));
}
