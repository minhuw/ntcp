use ntcp::{IpMetadata, OutgoingIpv4Options, Transmit};
use ntcp_ethernet::*;
use ntcp_ip::IPV4_HEADER;
use ntcp_ip6::IPV6_HEADER;

fn tx(v6: bool, len: usize) -> Transmit {
    Transmit {
        connection: None,
        tx_timestamp: None,
        ip: IpMetadata {
            source: if v6 { "2001:db8::1" } else { "192.0.2.1" }.parse().unwrap(),
            destination: if v6 { "2001:db8::2" } else { "192.0.2.2" }.parse().unwrap(),
        },
        len,
        hop_limit: 64,
        dscp: 37,
        ecn: 3,
        ipv4_options: OutgoingIpv4Options::default(),
        mark: 0,
    }
}

fn encode(bytes: &mut [u8], t: Transmit, timestamp: u32) -> Result<usize, Error> {
    if t.ip.source.is_ipv6() {
        ntcp_ip6::encode(bytes, t)
    } else {
        ntcp_ip::encode(bytes, t, timestamp)
    }
}

fn parse(bytes: &[u8], source_routes: bool) -> Result<ntcp_ip::Packet<'_>, Error> {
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

fn families() -> impl Iterator<Item = bool> {
    [false, true]
        .into_iter()
        .filter(|v6| [cfg!(feature = "ipv4"), cfg!(feature = "ipv6")][usize::from(*v6)])
}

#[test]
fn ethernet_padding_bounds_and_types() {
    for v6 in families() {
        let header = if v6 { IPV6_HEADER } else { IPV4_HEADER };
        let mut ip = [0; 60];
        let mut t = tx(v6, 0);
        t.len = ntcp::wire::encode(
            t.ip,
            ntcp::wire::Header {
                source_port: 1234,
                destination_port: 8080,
                sequence: 1,
                acknowledgment: 2,
                flags: ntcp::wire::ACK,
                window: 1024,
                urgent_pointer: 0,
            },
            &[],
            &[],
            &mut ip[header..],
        )
        .unwrap();
        let len = encode(&mut ip, t, 0).unwrap();
        assert_eq!(len, header + 20);
        let ether_type = if v6 { ETHERTYPE_IPV6 } else { ETHERTYPE_IPV4 };
        let ip_end = ETHERNET_HEADER + len;
        let mut frame = [0xa5; 75];
        let total = encode_ethernet(&mut frame, [1; 6], [2; 6], ether_type, &ip[..len]).unwrap();
        assert_eq!(total, ip_end.max(60));
        assert!(frame[ip_end..total].iter().all(|&b| b == 0));
        assert_eq!(frame[total], 0xa5);
        frame[ip_end..total].fill(0xa5); // Inbound padding need not be zero.
        for size in [ip_end, total] {
            let p = parse_ethernet(&frame[..size]).unwrap();
            assert_eq!((p.source, p.destination, p.payload), ([1; 6], [2; 6], &ip[..len]));
            let packet = parse(p.payload, false).unwrap();
            assert!(ntcp::wire::parse(packet.ip, packet.payload).is_ok());
        }
        for cut in [0, 13, 14, ip_end - 1, total - 1] {
            if cut != ip_end {
                assert!(parse_ethernet(&frame[..cut]).is_err());
            }
        }
        assert_eq!(parse_ethernet(&frame[..ip_end - 1]).unwrap_err(), Error::Truncated);
        if !v6 {
            assert_eq!(parse(&frame[14..total], false).unwrap_err(), Error::Length);
        }
        let before = frame;
        for cap in [0, ip_end - 1, total - 1] {
            assert_eq!(
                encode_ethernet(&mut frame[..cap], [1; 6], [2; 6], ether_type, &ip[..len])
                    .unwrap_err(),
                Error::Truncated
            );
            assert_eq!(frame, before);
        }
        assert_eq!(parse_ethernet(&frame[..total + 1]).unwrap_err(), Error::Length);
        let mut extra = ip[..len].to_vec();
        extra.push(0xa5);
        assert_eq!(
            encode_ethernet(&mut frame, [1; 6], [2; 6], ether_type, &extra).unwrap_err(),
            Error::Length
        );
        let wrong = if v6 { ETHERTYPE_IPV4 } else { ETHERTYPE_IPV6 };
        assert!(encode_ethernet(&mut frame, [1; 6], [2; 6], wrong, &ip[..len]).is_err());
        assert_eq!(frame, before);
        for tag in [0x8100u16, 0x88a8, 0x9100] {
            frame[12..14].copy_from_slice(&tag.to_be_bytes());
            assert_eq!(parse_ethernet(&frame[..total]).unwrap_err(), Error::VlanUnsupported);
        }
    }
}

#[test]
#[cfg(feature = "ipv6")]
fn ethernet_short_ipv6_padding() {
    let mut ip = [0xa5; 41];
    let len = encode(&mut ip, tx(true, 1), 0).unwrap();
    let mut frame = [0xa5; 61];
    let total = encode_ethernet(&mut frame, [1; 6], [2; 6], ETHERTYPE_IPV6, &ip).unwrap();
    assert_eq!(total, 60);
    let ip_end = ETHERNET_HEADER + len;
    assert_eq!(&frame[ip_end..total], &[0; 5]);
    frame[ip_end..total].fill(0xff);
    for size in [ip_end, total] {
        assert_eq!(parse_ethernet(&frame[..size]).unwrap().payload, ip);
    }
    assert_eq!(parse(&frame[14..total], false).unwrap_err(), Error::Length);
    assert_eq!(parse_ethernet(&frame[..61]).unwrap_err(), Error::Length);
}

#[test]
fn disabled_families_are_rejected() {
    for v6 in [false, true] {
        let enabled = [cfg!(feature = "ipv4"), cfg!(feature = "ipv6")][usize::from(v6)];
        let mut ip = [0; 60];
        let len = encode(&mut ip, tx(v6, 20), 0).unwrap();
        let ether_type = if v6 { ETHERTYPE_IPV6 } else { ETHERTYPE_IPV4 };
        let mut frame = [0xa5; 74];
        if !enabled {
            let before = frame;
            assert_eq!(
                encode_ethernet(&mut frame, [1; 6], [2; 6], ether_type, &ip[..len]).unwrap_err(),
                Error::EtherTypeUnsupported
            );
            assert_eq!(frame, before);
            frame[12..14].copy_from_slice(&ether_type.to_be_bytes());
            frame[14..14 + len].copy_from_slice(&ip[..len]);
            assert_eq!(parse_ethernet(&frame).unwrap_err(), Error::EtherTypeUnsupported);
        } else {
            let n = encode_ethernet(&mut frame, [1; 6], [2; 6], ether_type, &ip[..len]).unwrap();
            assert!(parse_ethernet(&frame[..n]).is_ok());
        }
    }
}

#[test]
fn ethernet_fragment_framing_and_padding() {
    for v6 in families() {
        let ip = tx(v6, 0).ip;
        let data = [9u8; 16];
        let mut packet = [0u8; 128];
        let len = if v6 {
            let h = ntcp_ip6::Header { ip, hop_limit: 64, dscp: 0, ecn: 0 };
            ntcp_ip6::Fragmenter::new(h, 17, 7, 24).unwrap().encode(&mut packet, 0, &data[..8])
        } else {
            let h = ntcp_ip::Header {
                ip,
                hop_limit: 64,
                dscp: 0,
                ecn: 0,
                ipv4_options: Default::default(),
            };
            ntcp_ip::Fragmenter::new(h, 17, 7, 24, 0).unwrap().encode(&mut packet, 0, &data[..8])
        }
        .unwrap();
        let et = if v6 { ETHERTYPE_IPV6 } else { ETHERTYPE_IPV4 };
        let mut frame = [0u8; 200];
        frame[12..14].copy_from_slice(&et.to_be_bytes());
        frame[14..14 + len].copy_from_slice(&packet[..len]);
        let padded = &frame[..(14 + len).max(60)];
        assert_eq!(parse_ethernet(padded).unwrap_err(), Error::FragmentationUnsupported);
        assert_eq!(parse_ethernet_fragment(padded).unwrap().payload, &packet[..len]);
        if !v6 {
            let mut corrupt = frame;
            corrupt[14 + 10] ^= 0x40;
            let p = parse_ethernet_fragment(&corrupt[..(14 + len).max(60)]).unwrap();
            assert_eq!(p.payload.len(), len);
            assert_eq!(ntcp_ip::parse_fragment(p.payload, false).unwrap_err(), Error::Checksum);
        }
        assert_eq!(parse_ethernet_fragment(&frame[..(14 + len).max(60) + 1]).unwrap_err(), Error::Length);
        let mut whole = [0u8; 128];
        let n = if v6 {
            let h = ntcp_ip6::Header { ip, hop_limit: 64, dscp: 0, ecn: 0 };
            ntcp_ip6::encode_datagram(&mut whole[14..], h, 17, 8)
        } else {
            let h = ntcp_ip::Header {
                ip,
                hop_limit: 64,
                dscp: 0,
                ecn: 0,
                ipv4_options: Default::default(),
            };
            ntcp_ip::encode_datagram(&mut whole[14..], h, 17, 8, 0)
        }
        .unwrap();
        whole[12..14].copy_from_slice(&et.to_be_bytes());
        let whole = &whole[..(14 + n).max(60)];
        assert_eq!(
            parse_ethernet(whole).unwrap().payload,
            parse_ethernet_fragment(whole).unwrap().payload
        );
    }
}

#[test]
#[cfg(feature = "ipv6")]
fn fragment_framing_passes_complete_ipv6_packets_with_faulty_extensions() {
    let mut ip = vec![0u8; IPV6_HEADER + 24];
    ip[0] = 0x60;
    ip[4..6].copy_from_slice(&24u16.to_be_bytes());
    ip[7] = 64;
    ip[23] = 1;
    ip[39] = 2;
    let faulty: [&[u8]; 4] = [
        &[60, 17, 0, 1, 9, 0, 0, 0, 0],
        &[60, 0, 0, 1, 4, 0, 0, 0, 0],
        &[43, 17, 0, 0, 1, 0, 0, 0, 0],
        &[60, 17, 7, 0, 0, 0, 0, 0, 0],
    ];
    for layout in faulty {
        ip[6] = layout[0];
        ip[40..48].copy_from_slice(&layout[1..]);
        let mut frame = vec![0u8; 14 + ip.len()];
        frame[12..14].copy_from_slice(&ETHERTYPE_IPV6.to_be_bytes());
        frame[14..].copy_from_slice(&ip);
        assert_eq!(parse_ethernet_fragment(&frame).unwrap().payload, &ip[..]);
        assert_eq!(parse_ethernet(&frame).unwrap_err(), Error::ExtensionsUnsupported);
        assert_eq!(parse_ethernet_fragment(&frame[..frame.len() - 1]).unwrap_err(), Error::Truncated);
    }
}

#[test]
fn ipv6_multicast_groups_and_their_ethernet_mapping() {
    let address: core::net::Ipv6Addr = "fe80::2aa:ff:fe28:9c5a".parse().unwrap();
    let group = solicited_node(address);
    assert_eq!(group, "ff02::1:ff28:9c5a".parse::<core::net::Ipv6Addr>().unwrap());
    assert_eq!(solicited_node("2001:db8::2aa:ff:fe28:9c5a".parse().unwrap()), group);
    assert_eq!(ipv6_multicast_mac(group), Some([0x33, 0x33, 0xff, 0x28, 0x9c, 0x5a]));
    assert_eq!(IPV6_ALL_NODES, "ff02::1".parse::<core::net::Ipv6Addr>().unwrap());
    assert_eq!(ipv6_multicast_mac(IPV6_ALL_NODES), Some([0x33, 0x33, 0, 0, 0, 1]));
    assert_eq!(ipv6_multicast_mac(address), None);
}

const ARP_REQUEST: [u8; 42] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0, 0, 0, 0, 0x01, 0x08, 0x06, 0x00, 0x01, 0x08, 0x00,
    0x06, 0x04, 0x00, 0x01, 0x02, 0, 0, 0, 0, 0x01, 192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 192, 0, 2, 2,
];

#[test]
fn arp_frames_parse_and_encode_with_padding() {
    let body = &ARP_REQUEST[ETHERNET_HEADER..];
    let mut out = [0xaa; 64];
    let len = encode_ethernet_arp(&mut out, [2, 0, 0, 0, 0, 1], BROADCAST, body).unwrap();
    assert_eq!(len, 60);
    assert_eq!(&out[..42], &ARP_REQUEST);
    assert!(out[42..60].iter().all(|b| *b == 0));
    assert_eq!(
        encode_ethernet_arp(&mut out[..59], [2, 0, 0, 0, 0, 1], BROADCAST, body),
        Err(Error::Truncated)
    );
    for frame in [&out[..60], &ARP_REQUEST[..]] {
        let eth = parse_ethernet_arp(frame).unwrap();
        assert_eq!((eth.ether_type, eth.destination, eth.source), (ETHERTYPE_ARP, BROADCAST, [2, 0, 0, 0, 0, 1]));
        assert_eq!((&eth.payload[..28], eth.payload.len()), (body, frame.len() - ETHERNET_HEADER));
    }
    assert_eq!(parse_ethernet_arp(&ARP_REQUEST[..13]).err(), Some(Error::Truncated));
}

#[test]
fn ip_parsers_refuse_arp_and_arp_parser_refuses_others() {
    let mut frame = [0; 60];
    frame[..42].copy_from_slice(&ARP_REQUEST);
    assert_eq!(parse_ethernet(&frame).err(), Some(Error::EtherTypeUnsupported));
    assert_eq!(parse_ethernet_fragment(&frame).err(), Some(Error::EtherTypeUnsupported));
    assert_eq!(
        encode_ethernet(&mut [0; 60], [0; 6], BROADCAST, ETHERTYPE_ARP, &frame[14..42]),
        Err(Error::EtherTypeUnsupported)
    );
    for (tag, error) in [
        (0x8100u16, Error::VlanUnsupported),
        (0x88a8, Error::VlanUnsupported),
        (0x9100, Error::VlanUnsupported),
        (ETHERTYPE_IPV4, Error::EtherTypeUnsupported),
        (ETHERTYPE_IPV6, Error::EtherTypeUnsupported),
    ] {
        let mut tagged = frame;
        tagged[12..14].copy_from_slice(&tag.to_be_bytes());
        assert_eq!(parse_ethernet_arp(&tagged).err(), Some(error));
    }
}
