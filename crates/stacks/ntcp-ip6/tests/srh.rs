use core::net::{IpAddr, Ipv6Addr};
use ntcp::IpMetadata;
use ntcp_ip_common::{PROTOCOL_UDP, UDP_HEADER, encode_udp, parse_udp};
use ntcp_ip6::{
    Chain, Completeness, FRAGMENT_HEADER, Fragmenter, Header, IPV6_HEADER, encode_routed,
    encode_udp_routed, header_len,
};

const SOURCE: &str = "2001:db8:1::1";
const FINAL: &str = "2001:db8:d::9";

fn v6(s: &str) -> Ipv6Addr { s.parse().unwrap() }
fn header() -> Header {
    Header { ip: IpMetadata { source: SOURCE.parse().unwrap(), destination: FINAL.parse().unwrap() }, hop_limit: 64, dscp: 10, ecn: 0 }
}
fn segments() -> [Ipv6Addr; 3] { [v6("2001:db8:5::1"), v6("2001:db8:6::1"), v6("2001:db8:7::1")] }
fn expected_srh(next: u8) -> Vec<u8> {
    let mut s = vec![next, 8, 4, 3, 3, 0, 0, 0];
    for a in [v6(FINAL), v6("2001:db8:7::1"), v6("2001:db8:6::1"), v6("2001:db8:5::1")] {
        s.extend_from_slice(&a.octets());
    }
    s
}

#[test]
fn routed_udp_and_segment_bounds() {
    let segs = segments();
    let h = header_len(&segs).unwrap();
    assert_eq!(h, 40 + 8 + 16 * 4);
    let payload = b"segment routed";
    let mut packet = vec![0xee; h + UDP_HEADER + payload.len()];
    packet[h + UDP_HEADER..].copy_from_slice(payload);
    let len = encode_udp_routed(&mut packet, header(), &segs, 4000, 53, payload.len()).unwrap();
    assert_eq!((len, packet[0] >> 4, u16::from_be_bytes([packet[4], packet[5]]) as usize, packet[6]), (packet.len(), 6, len - IPV6_HEADER, 43));
    assert_eq!((&packet[8..24], &packet[24..40], &packet[40..h]), (&v6(SOURCE).octets()[..], &segs[0].octets()[..], &expected_srh(PROTOCOL_UDP)[..]));
    assert_eq!(parse_udp(v6(SOURCE).into(), v6(FINAL).into(), &packet[h..]).unwrap().payload, payload);
    assert!(parse_udp(v6(SOURCE).into(), segs[0].into(), &packet[h..]).is_err());
    let chain = Chain::quote(&packet).unwrap();
    assert_eq!((chain.header_len(), chain.protocol(), chain.destination(), chain.final_destination(), chain.completeness()), (h, PROTOCOL_UDP, segs[0], Some(v6(FINAL)), Completeness::Complete));

    let one = [v6("2001:db8:5::1")];
    let mut p = vec![0; 200];
    assert_eq!((header_len(&one).unwrap(), encode_routed(&mut p, header(), &one, 59, 0).unwrap()), (80, 80));
    assert_eq!((header_len(&[]).unwrap(), encode_routed(&mut p, header(), &[], 59, 0).unwrap(), p[6], &p[24..40]), (IPV6_HEADER, 40, 59, &v6(FINAL).octets()[..]));

    let list: Vec<_> = (0..=126u16).map(|i| Ipv6Addr::new(0x2001, 0xdb8, 0x100, i, 0, 0, 0, 1)).collect();
    let max_h = header_len(&list[..126]).unwrap();
    let mut max_p = vec![0; max_h];
    encode_routed(&mut max_p, header(), &list[..126], 59, 0).unwrap();
    assert_eq!((max_p[41], max_p[43], max_p[44], Chain::quote(&max_p).unwrap().final_destination()), (254, 126, 126, Some(v6(FINAL))));
    assert!(header_len(&list).is_err() && encode_routed(&mut max_p, header(), &list[..126], 44, 0).is_err() && encode_routed(&mut vec![0; max_h - 1], header(), &list[..126], 59, 0).is_err());
}

#[test]
fn fragments_and_routed_tcp_carry_srh() {
    let segs = segments();
    let payload: Vec<u8> = (0..3000u32).map(|i| (i * 7) as u8).collect();
    let mut datagram = vec![0; UDP_HEADER + payload.len()];
    datagram[UDP_HEADER..].copy_from_slice(&payload);
    let ip = header().ip;
    encode_udp(ip.source, ip.destination, 4000, 53, &mut datagram, payload.len()).unwrap();
    let f = Fragmenter::routed(header(), &segs, PROTOCOL_UDP, 0x1234_5678, datagram.len()).unwrap();
    let prefix = header_len(&segs).unwrap();
    assert_eq!(f.header_len(), prefix + FRAGMENT_HEADER);
    let (mut offset, mut rebuilt) = (0, Vec::new());
    while offset < datagram.len() {
        let n = f.fragment_len(offset, 1280).unwrap();
        let mut packet = vec![0; 1280];
        let len = f.encode(&mut packet, offset, &datagram[offset..offset + n]).unwrap();
        let packet = &packet[..len];
        assert_eq!((packet[6], &packet[24..40], &packet[40..prefix]), (43, &segs[0].octets()[..], &expected_srh(44)[..]));
        let fr = &packet[prefix..prefix + FRAGMENT_HEADER];
        let field = u16::from_be_bytes([fr[2], fr[3]]);
        assert_eq!((fr[0], usize::from(field & !7), field & 1 == 1, &fr[4..8]), (PROTOCOL_UDP, offset, offset + n < datagram.len(), &0x1234_5678u32.to_be_bytes()[..]));
        assert_eq!(Chain::quote(packet).unwrap().fragment().unwrap().fragment_offset as usize, offset);
        rebuilt.extend_from_slice(&packet[prefix + FRAGMENT_HEADER..]);
        offset += n;
    }
    assert_eq!(parse_udp(IpAddr::V6(v6(SOURCE)), IpAddr::V6(v6(FINAL)), &rebuilt).unwrap().payload, &payload[..]);
    assert!(f.fragment_len(0, prefix + FRAGMENT_HEADER + 7).is_err());
    assert!(Fragmenter::routed(header(), &segs, PROTOCOL_UDP, 1, 65535 - 72).is_ok() && Fragmenter::routed(header(), &segs, PROTOCOL_UDP, 1, 65535 - 71).is_err());

    let mut tcp = [0u8; 60];
    let tcp_len = ntcp::wire::encode(
        ip,
        ntcp::wire::Header { source_port: 1000, destination_port: 80, sequence: 7, acknowledgment: 9, flags: ntcp::wire::ACK, window: 512, urgent_pointer: 0 },
        &[],
        b"routed tcp",
        &mut tcp,
    )
    .unwrap();
    let tx = ntcp::Transmit { connection: None, tx_timestamp: None, ip, len: tcp_len, hop_limit: 64, dscp: 10, ecn: 0, ipv4_options: Default::default(), mark: 0 };
    let mut packet = vec![0; prefix + tcp_len];
    packet[prefix..].copy_from_slice(&tcp[..tcp_len]);
    let len = ntcp_ip6::encode_tcp_routed(&mut packet, tx, &segs, tcp_len).unwrap();
    assert_eq!((len, &packet[IPV6_HEADER..prefix], ntcp_ip6::quote_header(&packet).unwrap()), (prefix + tcp_len, &expected_srh(6)[..], (ip, prefix, len, 6)));
    ntcp::wire::parse(ip, &packet[prefix..]).unwrap();
    let mut shared = vec![0; prefix + 20];
    shared[prefix..].copy_from_slice(&tcp[..20]);
    assert_eq!(ntcp_ip6::encode_tcp_routed(&mut shared, tx, &segs, 20), Ok(prefix + 20));
    assert_eq!(shared[..prefix], packet[..prefix]);
    assert!(ntcp_ip6::encode_tcp_routed(&mut shared, tx, &segs, 21).is_err());
    let (mut base, mut plain) = (vec![0; IPV6_HEADER + tcp_len], vec![0; IPV6_HEADER + tcp_len]);
    base[IPV6_HEADER..].copy_from_slice(&tcp[..tcp_len]);
    plain[IPV6_HEADER..].copy_from_slice(&tcp[..tcp_len]);
    ntcp_ip6::encode_tcp_routed(&mut base, tx, &[], tcp_len).unwrap();
    ntcp_ip6::encode(&mut plain, tx).unwrap();
    assert_eq!(base, plain);
}
