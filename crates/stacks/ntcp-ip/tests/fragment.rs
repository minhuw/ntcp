use core::net::{IpAddr, Ipv4Addr};
use ntcp::{EncodedIpv4Options, IpMetadata, OutgoingIpv4Options, SourceRoute, TimestampRequest};
use ntcp_ip::{
    Fragmenter, Header, IPV4_HEADER, encode_datagram_with_options, final_destination, parse,
    parse_fragment, quote_fragment_header,
};
use ntcp_ip_common::{Error, PROTOCOL_UDP, checksum, encode_udp, parse_udp};

fn addr(n: u8) -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, n)
}

fn header(options: OutgoingIpv4Options) -> Header {
    Header {
        ip: IpMetadata { source: addr(1).into(), destination: addr(2).into() },
        hop_limit: 9,
        dscp: 46,
        ecn: 2,
        ipv4_options: options,
    }
}

fn seal(b: &mut [u8]) {
    b[10..12].fill(0);
    let sum = checksum(&b[..usize::from(b[0] & 15) * 4]);
    b[10..12].copy_from_slice(&sum.to_be_bytes());
}

fn udp(payload_len: usize) -> Vec<u8> {
    let mut b = vec![0; 8 + payload_len];
    for (i, byte) in b[8..].iter_mut().enumerate() {
        *byte = (i * 7 + i / 251) as u8;
    }
    encode_udp(addr(1).into(), addr(2).into(), 4000, 53, &mut b, payload_len).unwrap();
    b
}

fn fragment(f: &Fragmenter, data: &[u8], limit: usize) -> Vec<Vec<u8>> {
    let (mut packets, mut offset) = (Vec::new(), 0);
    while offset < data.len() {
        let len = f.fragment_len(offset, limit).unwrap();
        let mut packet = vec![0xee; limit + 1];
        let n = f.encode(&mut packet, offset, &data[offset..offset + len]).unwrap();
        packet.truncate(n);
        packets.push(packet);
        offset += len;
    }
    packets
}

fn carried(strict: bool) -> EncodedIpv4Options {
    let route = SourceRoute::new(&[addr(7)], strict).unwrap();
    let raw = [
        7, 11, 8, 192, 0, 2, 5, 0, 0, 0, 0,
        68, 12, 13, 0x10, 0x80, 0, 0, 9, 0x80, 0, 0, 10,
        158, 4, 1, 2,
        30, 2,
    ];
    EncodedIpv4Options::new(Some(&route), addr(2), &raw).unwrap()
}

#[test]
fn round_trip_on_a_1280_path_uses_1276_octet_fragments_with_df() {
    let data = udp(3000);
    let f = Fragmenter::new(header(Default::default()), PROTOCOL_UDP, 0xbeef, data.len(), 0).unwrap();
    let packets = fragment(&f, &data, 1280);
    assert_eq!(packets.iter().map(Vec::len).collect::<Vec<_>>(), [1276, 1276, 20 + 3008 - 2 * 1256]);
    let mut reassembled = vec![0; data.len()];
    for (i, packet) in packets.iter().enumerate() {
        let p = parse_fragment(packet, false).unwrap();
        let fr = p.fragmentation;
        assert_eq!((fr.identification, fr.dont_fragment, fr.more_fragments, usize::from(fr.offset)), (0xbeef, true, i + 1 < packets.len(), i * 1256));
        assert!(!fr.is_complete() && packet[6] & 0x80 == 0);
        assert_eq!((p.header.len(), p.protocol, p.traffic_class, p.hop_limit), (20, PROTOCOL_UDP, (46 << 2) | 2, 9));
        if fr.more_fragments {
            assert_eq!(p.payload.len() % 8, 0);
        }
        let off = usize::from(fr.offset);
        reassembled[off..off + p.payload.len()].copy_from_slice(p.payload);
        assert_eq!(parse(packet, false).unwrap_err(), Error::FragmentationUnsupported);
        assert_eq!(ntcp_ip::quote_header(packet).unwrap_err(), Error::FragmentationUnsupported);
        assert!(quote_fragment_header(packet).is_ok());
    }
    assert_eq!(reassembled, data);
    assert_eq!(parse_udp(addr(1).into(), addr(2).into(), &reassembled).unwrap().payload, &data[8..]);
}

#[test]
fn copy_projection_with_lsrr_ssrr_rr_and_ts() {
    for strict in [false, true] {
        let options = OutgoingIpv4Options {
            source_route: Some(SourceRoute::new(&[addr(7), addr(8)], strict).unwrap()),
            record_route_slots: Some(2),
            timestamp: Some(TimestampRequest::Times(2)),
        };
        let mut encoded = [0; 40];
        let (first_hop, option_len) = options.encode(addr(1), addr(2), 5, &mut encoded).unwrap();
        assert_eq!(first_hop, addr(7));
        let data = udp(600);
        let f = Fragmenter::new(header(options), PROTOCOL_UDP, 7, data.len(), 5).unwrap();
        assert_eq!((f.header_len(0), f.header_len(8)), (20 + option_len, 32));
        let packets = fragment(&f, &data, 256);
        let mut reassembled = vec![0; data.len()];
        for (i, packet) in packets.iter().enumerate() {
            let hl = usize::from(packet[0] & 15) * 4;
            assert_eq!((checksum(&packet[..hl]), packet[6] & 0x40, &packet[16..20]), (0, 0x40, &addr(7).octets()[..]));
            if i == 0 {
                assert_eq!(&packet[20..hl], &encoded[..option_len]);
            } else {
                assert_eq!((hl, packet[20], &packet[20..31], packet[31]), (32, if strict { 137 } else { 131 }, &encoded[..11], 0));
            }
            let off = usize::from(u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff) * 8;
            let body = &packet[hl..];
            if i + 1 < packets.len() {
                assert_eq!(body.len(), (256 - hl) & !7);
            }
            reassembled[off..off + body.len()].copy_from_slice(body);
            let (ip, qh, tot, proto, fr) = quote_fragment_header(packet).unwrap();
            assert_eq!((ip.destination, qh, tot, proto, usize::from(fr.offset)), (IpAddr::from(addr(2)), hl, packet.len(), 17, off));
        }
        assert_eq!(reassembled, data);
    }
}

#[test]
fn flags_and_offset_bit_matrix() {
    let mut base = vec![0; 60];
    let n = ntcp_ip::encode_datagram(&mut base, header(Default::default()), 253, 16, 0).unwrap();
    base.truncate(n);
    for (reserved, df, mf, units) in [
        (false, true, false, 0u16),
        (false, false, false, 0),
        (false, true, true, 0),
        (false, false, false, 1),
        (false, true, true, 0x1fff),
        (true, true, false, 0),
        (true, false, true, 2),
    ] {
        let field = u16::from(reserved) << 15 | u16::from(df) << 14 | u16::from(mf) << 13 | units;
        let mut b = base.clone();
        b[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        b[6..8].copy_from_slice(&field.to_be_bytes());
        seal(&mut b);
        let fragmented = mf || units != 0;
        if reserved || fragmented {
            assert_eq!(parse(&b, false).unwrap_err(), Error::FragmentationUnsupported);
        } else {
            assert_eq!(parse(&b, false).unwrap().payload.len(), 16);
        }
        if reserved {
            assert_eq!(parse_fragment(&b, false).unwrap_err(), Error::Invalid);
        } else {
            let p = parse_fragment(&b, false).unwrap();
            let fr = p.fragmentation;
            assert_eq!((fr.identification, fr.dont_fragment, fr.more_fragments, fr.offset, fr.is_complete()), (0x1234, df, mf, units * 8, !fragmented));
            assert_eq!(p.payload, &b[20..]);
        }
    }
    let mut b = base;
    b[6] = 0x20;
    seal(&mut b);
    assert_eq!(parse_fragment(&b[..b.len() - 1], false).unwrap_err(), Error::Length);
    b[8] ^= 1;
    assert_eq!(parse_fragment(&b, false).unwrap_err(), Error::Checksum);
}

#[test]
fn fragmenter_refuses_invalid_fragments_and_datagrams() {
    let data = udp(100);
    let h = header(Default::default());
    let f = Fragmenter::new(h, PROTOCOL_UDP, 1, data.len(), 0).unwrap();
    let mut packet = [0; 200];
    assert_eq!(f.fragment_len(0, 200).unwrap(), data.len());
    assert_eq!(f.encode(&mut packet, 0, &data).unwrap_err(), Error::Invalid);
    for (off, slice) in [(0, &data[..0]), (0, &data[..12]), (96, &data[96..103]), (4, &data[4..12]), (104, &data[96..104])] {
        assert_eq!(f.encode(&mut packet, off, slice).unwrap_err(), Error::Invalid);
    }
    assert_eq!(f.fragment_len(0, 27).unwrap_err(), Error::Length);
    assert_eq!(f.fragment_len(0, 28).unwrap(), 8);
    assert_eq!(f.fragment_len(4, 100).unwrap_err(), Error::Invalid);
    assert_eq!(f.fragment_len(data.len(), 100).unwrap_err(), Error::Invalid);
    assert_eq!(f.encode(&mut packet[..27], 0, &data[..8]).unwrap_err(), Error::Length);
    assert_eq!((f.fragment_len(104, 28).unwrap(), f.encode(&mut packet, 104, &data[104..]).unwrap()), (4, 24));
    let max = Fragmenter::new(h, PROTOCOL_UDP, 1, 65515, 0).unwrap();
    assert_eq!(max.fragment_len((65515 / 8) * 8, 1500).unwrap(), 65515 % 8);
    assert_eq!(Fragmenter::new(h, PROTOCOL_UDP, 1, 65516, 0).unwrap_err(), Error::Length);
    for (bad_h, err) in [
        (Header { hop_limit: 0, ..h }, Error::Invalid),
        (Header { dscp: 64, ..h }, Error::Invalid),
        (Header { ecn: 4, ..h }, Error::Invalid),
        (Header { ip: IpMetadata { source: "2001:db8::1".parse().unwrap(), destination: addr(2).into() }, ..h }, Error::Version),
    ] {
        assert_eq!(Fragmenter::new(bad_h, PROTOCOL_UDP, 1, 100, 0).unwrap_err(), err);
    }
    assert_eq!(IPV4_HEADER, 20);
}

#[test]
fn encoded_options_whole_datagram_and_fragments_copy_only_copied_options() {
    let data100 = udp(100);
    for strict in [false, true] {
        let options = carried(strict);
        assert_eq!(options.as_bytes().len(), 36);
        let mut p1 = vec![0xee; 56 + data100.len()];
        p1[IPV4_HEADER..IPV4_HEADER + data100.len()].copy_from_slice(&data100);
        let mut p2 = p1.clone();
        assert_eq!(encode_datagram_with_options(&mut p1, header(Default::default()), &options, PROTOCOL_UDP, data100.len()).unwrap(), 56 + data100.len());
        encode_datagram_with_options(&mut p2, header(Default::default()), &options, PROTOCOL_UDP, data100.len()).unwrap();
        assert_eq!(p1, p2);
        assert_eq!((p1[0], u16::from_be_bytes([p1[2], p1[3]]), checksum(&p1[..56]), p1[6]), (0x4e, 164, 0, 0x40));
        assert_eq!((&p1[16..20], &p1[20..56], &p1[56..]), (&addr(7).octets()[..], options.as_bytes(), &data100[..]));
        assert_eq!(final_destination(&p1), Ok(addr(2)));
        let (ip, hl, tot, proto, _) = quote_fragment_header(&p1).unwrap();
        assert_eq!((ip.destination, hl, tot, proto), (IpAddr::V4(addr(2)), 56, 164, PROTOCOL_UDP));

        let data = udp(1000);
        let f = Fragmenter::with_options(header(Default::default()), &options, PROTOCOL_UDP, 0x1234, data.len()).unwrap();
        assert_eq!((f.header_len(0), f.header_len(8)), (56, 32));
        let packets = fragment(&f, &data, 300);
        assert_eq!(packets.iter().map(Vec::len).collect::<Vec<_>>(), [296, 296, 296, 272]);
        let kind = if strict { 137 } else { 131 };
        let (mut reassembled, mut offset) = (vec![0; data.len()], 0);
        for (i, packet) in packets.iter().enumerate() {
            let hl = usize::from(packet[0] & 15) * 4;
            assert_eq!((checksum(&packet[..hl]), &packet[16..20], final_destination(packet)), (0, &addr(7).octets()[..], Ok(addr(2))));
            let (_, _, _, _, fr) = quote_fragment_header(packet).unwrap();
            assert_eq!((fr.identification, fr.dont_fragment, fr.more_fragments, usize::from(fr.offset)), (0x1234, true, i + 1 < packets.len(), offset));
            if i == 0 {
                assert_eq!(&packet[20..56], options.as_bytes());
            } else {
                assert_eq!(&packet[20..hl], &[kind, 7, 4, 192, 0, 2, 2, 158, 4, 1, 2, 0]);
            }
            let payload = &packet[hl..];
            reassembled[offset..offset + payload.len()].copy_from_slice(payload);
            offset += payload.len();
        }
        assert_eq!((offset, reassembled), (data.len(), data));
    }
    let options = carried(false);
    let mut packet = vec![0; 56 + data100.len()];
    let mut other = header(Default::default());
    other.ip.destination = addr(7).into();
    assert_eq!(encode_datagram_with_options(&mut packet, other, &options, PROTOCOL_UDP, data100.len()), Err(Error::Options));
    assert_eq!(
        encode_datagram_with_options(&mut packet, header(OutgoingIpv4Options { record_route_slots: Some(1), ..Default::default() }), &options, PROTOCOL_UDP, data100.len()),
        Err(Error::Options)
    );
    assert_eq!(encode_datagram_with_options(&mut vec![0; 55 + data100.len()], header(Default::default()), &options, PROTOCOL_UDP, data100.len()), Err(Error::Length));
    let plain = EncodedIpv4Options::new(None, addr(2), &[]).unwrap();
    let mut bare = vec![0; 20 + data100.len()];
    bare[IPV4_HEADER..].copy_from_slice(&data100);
    assert_eq!(encode_datagram_with_options(&mut bare, header(Default::default()), &plain, PROTOCOL_UDP, data100.len()).unwrap(), 20 + data100.len());
    assert_eq!((bare[0], final_destination(&bare)), (0x45, Ok(addr(2))));
    let non_copied = EncodedIpv4Options::new(None, addr(2), &[7, 7, 4, 0, 0, 0, 0, 30, 2]).unwrap();
    let f = Fragmenter::with_options(header(Default::default()), &non_copied, PROTOCOL_UDP, 1, 1000).unwrap();
    assert_eq!((f.header_len(0), f.header_len(8)), (32, 20));
    assert_eq!(Fragmenter::with_options(other, &non_copied, PROTOCOL_UDP, 1, 1000).err(), Some(Error::Options));
}
