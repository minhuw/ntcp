#![cfg(all(feature = "ipv4", feature = "ipv6"))]
mod common;
use common::{hl, ip, ptb, reseal_icmp, v4_header, v6_header, wrap_icmp};
use ntcp::{IpMetadata, OutgoingIpv4Options, SourceRoute};
use ntcp_icmp::*;

fn udp_fragments(v6: bool, payload_len: usize, options: OutgoingIpv4Options) -> Vec<Vec<u8>> {
    let mut data = vec![0; 8 + payload_len];
    for (i, b) in data[8..].iter_mut().enumerate() { *b = i as u8; }
    ntcp_ip_common::encode_udp(ip(v6).source, ip(v6).destination, 4000, 53, &mut data, payload_len).unwrap();
    let (mut packets, mut offset) = (Vec::new(), 0);
    while offset < data.len() {
        let mut packet = vec![0; 1280];
        let (len, n) = if v6 {
            let f = ntcp_ip6::Fragmenter::new(v6_header(ip(true)), 17, 0xabcd_0123, data.len()).unwrap();
            let len = f.fragment_len(offset, 1280).unwrap();
            (len, f.encode(&mut packet, offset, &data[offset..offset + len]).unwrap())
        } else {
            let f = ntcp_ip::Fragmenter::new(v4_header(ip(false), options), 17, 0x4321, data.len(), 0).unwrap();
            let len = f.fragment_len(offset, 1280).unwrap();
            (len, f.encode(&mut packet, offset, &data[offset..offset + len]).unwrap())
        };
        packet.truncate(n);
        packets.push(packet);
        offset += len;
    }
    packets
}

#[test]
fn fragment_quotes_cover_first_later_and_source_routed_fragments() {
    for v6 in [false, true] {
        let packets = udp_fragments(v6, 3000, Default::default());
        let header = if v6 { 48 } else { 20 };
        let first = &packets[0];
        for qlen in [header + 8, first.len()] {
            let fb = decode_icmp_quote(&ptb(v6, &first[..qlen])).unwrap();
            let q = fb.quoted;
            assert_eq!((fb.kind, q.ip, q.ip_packet_len, usize::from(q.ip_header_len), q.protocol), (FeedbackKind::PacketTooBig, ip(v6), 1280 - if v6 { 0 } else { 4 }, header, 17));
            assert_eq!(
                q.transport,
                QuotedTransport::Udp { source_port: 4000, destination_port: 53, length: 3008, checksum: u16::from_be_bytes([first[header + 6], first[header + 7]]) }
            );
            let fr = q.fragment.unwrap();
            assert_eq!((fr.offset, fr.more_fragments, fr.data()), (0, true, &first[header..header + 8]));
            assert_eq!(
                fr.identification,
                if v6 { FragmentIdentification::Ipv6 { identification: 0xabcd_0123 } } else { FragmentIdentification::Ipv4 { identification: 0x4321, dont_fragment: true } }
            );
            assert_eq!(q.tcp(), None);
            assert_eq!(decode_icmp(&ptb(v6, &first[..qlen])).unwrap_err(), Error::FragmentationUnsupported);
        }
        assert_eq!(decode_icmp_quote(&ptb(v6, &first[..header + 7])).unwrap_err(), Error::Quote);
        let mut bad = first.clone();
        bad[header + 4..header + 6].copy_from_slice(&7u16.to_be_bytes());
        assert_eq!(decode_icmp_quote(&ptb(v6, &bad[..header + 8])).unwrap_err(), Error::Quote);

        for (i, packet) in packets.iter().enumerate().skip(1) {
            for qlen in [header, header + 3, packet.len()] {
                let q = decode_icmp_quote(&ptb(v6, &packet[..qlen])).unwrap().quoted;
                let fr = q.fragment.unwrap();
                let step = if v6 { 1232 } else { 1256 };
                assert_eq!((q.transport, q.ip_packet_len as usize, usize::from(fr.offset), fr.more_fragments), (QuotedTransport::Other, packet.len(), i * step, i + 1 < packets.len()));
                assert_eq!(fr.data(), &packet[header..header + (qlen - header).min(8)]);
            }
        }
    }
    let options = OutgoingIpv4Options { source_route: Some(SourceRoute::new(&["198.51.100.7".parse().unwrap()], false).unwrap()), ..Default::default() };
    for packet in udp_fragments(false, 3000, options) {
        let q = decode_icmp_quote(&ptb(false, &packet)).unwrap().quoted;
        assert_eq!((packet[0] & 15, q.ip, q.ip_header_len), (7, ip(false), 28));
    }
}

#[test]
fn echo_codec_round_trip_and_fragmentation() {
    for v6 in [false, true] {
        let mut msg = vec![0xa5; 108];
        for (i, b) in msg[8..].iter_mut().enumerate() { *b = i as u8 ^ 0x5c; }
        let data = msg[8..].to_vec();
        for kind in [EchoKind::Request, EchoKind::Reply] {
            assert_eq!(encode_echo(ip(v6), kind, 0x1234, 0xfedc, &mut msg, 100).unwrap(), 108);
            assert_eq!((msg[0], msg[1], &msg[8..]), (match (kind, v6) { (EchoKind::Request, false) => 8, (EchoKind::Reply, false) => 0, (EchoKind::Request, true) => 128, (EchoKind::Reply, true) => 129 }, 0, &data[..]));
            let echo = decode_echo(ip(v6), &msg).unwrap();
            assert_eq!(echo, Echo { kind, identifier: 0x1234, sequence: 0xfedc, data: &data });
            let other = IpMetadata { source: ip(v6).destination, ..ip(v6) };
            assert_eq!(decode_echo(other, &msg).map(|_| ()), if v6 { Err(Error::Checksum) } else { Ok(()) });
            let mut bad = msg.clone();
            bad[20] ^= 1;
            assert_eq!(decode_echo(ip(v6), &bad).unwrap_err(), Error::Checksum);
            let mut coded = msg.clone();
            coded[1] = 1;
            reseal_icmp(v6, ip(v6), &mut coded);
            assert_eq!(decode_echo(ip(v6), &coded).unwrap_err(), Error::Invalid);
            assert_eq!(decode_echo(ip(v6), &msg[..7]).unwrap_err(), Error::Truncated);
        }
        let mut not_echo = [0; 36];
        encode_error(ip(v6), ErrorMessage::ReassemblyTimeExceeded, &[0x45; 28], hl(v6), &mut not_echo).unwrap();
        assert_eq!(decode_echo(ip(v6), &not_echo).unwrap_err(), Error::ProtocolUnsupported);
        assert_eq!(encode_echo(ip(v6), EchoKind::Request, 0, 0, &mut [0; 20], 13).unwrap_err(), Error::Length);
        assert_eq!(encode_echo(ip(v6), EchoKind::Request, 0, 0, &mut vec![0; 70000], 65528).unwrap_err(), Error::Length);
        let mut untouched = [0xa5; 16];
        assert_eq!(encode_echo(IpMetadata { source: ip(!v6).source, destination: ip(v6).destination }, EchoKind::Reply, 1, 2, &mut untouched, 8).unwrap_err(), Error::Version);
        assert_eq!(untouched, [0xa5; 16]);

        let mut big = vec![0; 4008];
        for (i, b) in big[8..].iter_mut().enumerate() { *b = (i % 253) as u8; }
        let n = encode_echo(ip(v6), EchoKind::Reply, 7, 9, &mut big, 4000).unwrap();
        let (mut rebuilt, mut offset) = (vec![0; n], 0);
        while offset < n {
            let mut p = vec![0; 1280];
            let (len, w) = if v6 {
                let f = ntcp_ip6::Fragmenter::new(v6_header(ip(true)), 58, 5, n).unwrap();
                let l = f.fragment_len(offset, 1280).unwrap();
                (l, f.encode(&mut p, offset, &big[offset..offset + l]).unwrap())
            } else {
                let f = ntcp_ip::Fragmenter::new(v4_header(ip(false), Default::default()), 1, 5, n, 0).unwrap();
                let l = f.fragment_len(offset, 1280).unwrap();
                (l, f.encode(&mut p, offset, &big[offset..offset + l]).unwrap())
            };
            let data = if v6 { ntcp_ip6::parse_fragment(&p[..w]).unwrap().payload } else { ntcp_ip::parse_fragment(&p[..w], false).unwrap().payload };
            rebuilt[offset..offset + len].copy_from_slice(data);
            offset += len;
        }
        let echo = decode_echo(ip(v6), &rebuilt).unwrap();
        assert_eq!((echo.kind, echo.identifier, echo.sequence, echo.data), (EchoKind::Reply, 7, 9, &big[8..]));
    }
}

#[test]
fn error_encoding_covers_reassembly_param_problem_and_unreachable() {
    for v6 in [false, true] {
        let first = &udp_fragments(v6, 3000, Default::default())[0];
        let reporter = IpMetadata { source: ip(v6).destination, destination: ip(v6).source };
        let mut msg = vec![0xa5; 2000];
        let n = encode_error(reporter, ErrorMessage::ReassemblyTimeExceeded, first, hl(v6), &mut msg).unwrap();
        assert_eq!((n, &msg[..2], &msg[4..8], &msg[8..n]), (if v6 { 1240 } else { 556 }, if v6 { &[3, 1][..] } else { &[11, 1] }, &[0; 4][..], &first[..n - 8]));
        let fb = decode_icmp_quote(&wrap_icmp(reporter, &msg[..n])).unwrap();
        assert_eq!((fb.kind, fb.code, fb.quoted.fragment.unwrap().offset), (FeedbackKind::TimeExceeded, 1, 0));
        let min = 8 + if v6 { 48 } else { 20 } + 8;
        let mut small = vec![0; min];
        assert_eq!(encode_error(reporter, ErrorMessage::ReassemblyTimeExceeded, first, hl(v6), &mut small).unwrap(), min);
        let short = encode_error(reporter, ErrorMessage::ReassemblyTimeExceeded, first, hl(v6), &mut vec![0; min - 1]);
        if v6 { assert_eq!(short.unwrap(), min - 1); } else { assert_eq!(short.unwrap_err(), Error::Length); }
        assert_eq!(encode_error(reporter, ErrorMessage::ReassemblyTimeExceeded, &first[..60], hl(v6), &mut msg).unwrap(), 68);
        assert_eq!(encode_error(reporter, ErrorMessage::ReassemblyTimeExceeded, first, hl(v6), &mut [0; 7]).unwrap_err(), Error::Length);

        let n = encode_error(reporter, ErrorMessage::PortUnreachable, first, hl(v6), &mut msg).unwrap();
        assert_eq!(&msg[..2], if v6 { &[1, 4] } else { &[3, 3] });
        assert_eq!(decode_icmp_quote(&wrap_icmp(reporter, &msg[..n])).unwrap().kind, FeedbackKind::DestinationUnreachable);
        assert_eq!(ErrorMessage::PortUnreachable.header(v6), Some(if v6 { (1, 4, 0) } else { (3, 3, 0) }));
        let proto = encode_error(reporter, ErrorMessage::ProtocolUnreachable, first, hl(v6), &mut msg);
        if v6 { assert_eq!(proto.unwrap_err(), Error::Version); } else { proto.unwrap(); assert_eq!(&msg[..2], &[3, 2]); }
    }
    let first6 = &udp_fragments(true, 3000, Default::default())[0];
    let rep6 = IpMetadata { source: ip(true).destination, destination: ip(true).source };
    let mut msg = vec![0; 1240];
    for (code, ptr) in [(0u8, 4u32), (0, 42), (3, 0)] {
        let n = encode_error(rep6, ErrorMessage::Ipv6ParameterProblem { code, pointer: ptr }, first6, 40, &mut msg).unwrap();
        assert_eq!((&msg[..2], &msg[4..8], icmpv6_checksum(rep6, &msg[..n]).unwrap()), (&[4, code][..], &ptr.to_be_bytes()[..], 0));
        let fb = decode_icmp_quote(&wrap_icmp(rep6, &msg[..n])).unwrap();
        assert_eq!((fb.kind, fb.code, fb.ipv6_network_error()), (FeedbackKind::ParameterProblem, code, Some(ntcp::NetworkError::ParameterProblem)));
    }
    assert_eq!(encode_error(rep6, ErrorMessage::Ipv6ParameterProblem { code: 4, pointer: 0 }, first6, 40, &mut [0; 100]).unwrap_err(), Error::Invalid);
    let rep4 = IpMetadata { source: ip(false).destination, destination: ip(false).source };
    assert_eq!(encode_error(rep4, ErrorMessage::Ipv6ParameterProblem { code: 0, pointer: 4 }, &[0x45; 28], 20, &mut [0; 100]).unwrap_err(), Error::Version);
}
