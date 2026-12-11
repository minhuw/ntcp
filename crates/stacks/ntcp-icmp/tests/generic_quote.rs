mod common;
use common::{error_packet, families, hl, ip, ptb, seal_v4, tcp_packet, udp_packet};
use ntcp::OutgoingIpv4Options;
use ntcp_icmp::*;

#[test]
fn udp_and_tcp_quotes_project_and_enforce_truncation_boundaries() {
    for v6 in families() {
        let header = hl(v6);
        let udp = udp_packet(v6, 1200, Default::default());
        let wire_sum = u16::from_be_bytes([udp[header + 6], udp[header + 7]]);
        assert_ne!(wire_sum, 0);
        for cut in [0, 1, header - 1, header, header + 7] {
            assert!(decode_icmp_quote(&ptb(v6, &udp[..cut])).is_err());
        }
        for cut in [header + 8, header + 64, udp.len()] {
            let f = decode_icmp_quote(&ptb(v6, &udp[..cut])).unwrap();
            assert_eq!(
                (f.kind, f.candidate_mtu, f.quoted.ip, f.quoted.protocol, f.quoted.ip_header_len, f.quoted.ip_packet_len, f.tcp()),
                (FeedbackKind::PacketTooBig, Some(1280), ip(v6), PROTOCOL_UDP, header as u16, udp.len() as u32, None)
            );
            assert_eq!(
                f.quoted.transport,
                QuotedTransport::Udp { source_port: 4000, destination_port: 53, length: 1208, checksum: wire_sum }
            );
            assert_eq!(decode_icmp(&ptb(v6, &udp[..cut])).unwrap_err(), Error::Quote);
        }
        let mut long = udp;
        long.push(0);
        assert_eq!(decode_icmp_quote(&ptb(v6, &long)).unwrap_err(), Error::Quote);

        let tcp = tcp_packet(v6, Default::default());
        for cut in [0, header, header + 7] {
            let p = ptb(v6, &tcp[..cut]);
            assert_eq!(decode_icmp_quote(&p).unwrap_err(), decode_icmp(&p).unwrap_err());
        }
        for cut in [header + 8, tcp.len()] {
            let p = ptb(v6, &tcp[..cut]);
            let g = decode_icmp_quote(&p).unwrap();
            let l = decode_icmp(&p).unwrap();
            assert_eq!((g.quoted.protocol, g.tcp(), l.quoted.ip_packet_len), (PROTOCOL_TCP, Some(l), tcp.len() as u32));
            assert_eq!(g.quoted.transport, QuotedTransport::Tcp { source_port: 1234, destination_port: 8080, sequence: 0x12345678 });
        }
    }
}

#[test]
fn udp_quote_rules_and_inner_header_validation() {
    for v6 in families() {
        let header = hl(v6);
        let udp = udp_packet(v6, 32, Default::default());
        let mutate = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut b = udp.clone();
            f(&mut b);
            decode_icmp_quote(&ptb(v6, &b[..header + 8]))
        };
        for length in [0u16, 7, 41, 0xffff] {
            assert_eq!(mutate(&|b| b[header + 4..header + 6].copy_from_slice(&length.to_be_bytes())).unwrap_err(), Error::Quote);
        }
        assert!(mutate(&|b| b[header + 4..header + 6].copy_from_slice(&8u16.to_be_bytes())).is_ok());
        assert_eq!(mutate(&|b| b[header + 2..header + 4].fill(0)).unwrap_err(), Error::Quote);
        assert!(matches!(mutate(&|b| b[header..header + 2].fill(0)).unwrap().quoted.transport, QuotedTransport::Udp { source_port: 0, .. }));
        assert!(matches!(mutate(&|b| b[header + 6..header + 8].fill(0)).unwrap().quoted.transport, QuotedTransport::Udp { checksum: 0, .. }));
        let mut moved = udp.clone();
        moved[if v6 { 8 } else { 12 }] ^= 1;
        if !v6 { seal_v4(&mut moved); }
        assert_eq!(decode_icmp_quote(&ptb(v6, &moved)).unwrap_err(), Error::Quote);

        for protocol in [PROTOCOL_TCP, PROTOCOL_UDP, 253] {
            let mut base = udp_packet(v6, 16, Default::default());
            base[if v6 { 6 } else { 9 }] = protocol;
            if !v6 { seal_v4(&mut base); }
            if v6 {
                let mut bad = base.clone();
                bad[6] = 44;
                let q = decode_icmp_quote(&ptb(true, &bad)).unwrap().quoted;
                assert_eq!((q.ip_header_len, q.transport, q.fragment.unwrap().offset), (48, QuotedTransport::Other, 48));
                assert_eq!(decode_icmp(&ptb(true, &bad)).unwrap_err(), Error::FragmentationUnsupported);
                for next in [0, 43, 60] {
                    bad[6] = next;
                    assert_eq!(decode_icmp_quote(&ptb(true, &bad)).unwrap_err(), Error::Length);
                }
                for next in [50, 51, 135] {
                    bad[6] = next;
                    let q = decode_icmp_quote(&ptb(true, &bad)).unwrap().quoted;
                    assert_eq!((q.protocol, q.ip_header_len, q.transport), (next, 40, QuotedTransport::Other));
                }
            } else {
                let mut bad = base.clone();
                bad[8] ^= 1;
                assert_eq!(decode_icmp_quote(&ptb(false, &bad)).unwrap_err(), Error::Checksum);
                let mut mf = base.clone();
                mf[6] = 0x20;
                seal_v4(&mut mf);
                let q = decode_icmp_quote(&ptb(false, &mf)).unwrap().quoted;
                let fr = q.fragment.unwrap();
                assert_eq!((fr.offset, fr.more_fragments, q.tcp()), (0, true, None));
                assert_eq!(decode_icmp(&ptb(false, &mf)).unwrap_err(), Error::FragmentationUnsupported);
            }
            assert!(decode_icmp_quote(&ptb(v6, &base[..header - 1])).is_err());
        }
    }
}

#[test]
fn unknown_protocol_source_routed_udp_and_error_kinds() {
    for v6 in families() {
        let header = hl(v6);
        let mut unknown = udp_packet(v6, 16, Default::default());
        unknown[if v6 { 6 } else { 9 }] = 253;
        if !v6 { seal_v4(&mut unknown); }
        for cut in [header, unknown.len()] {
            let err = error_packet(v6, if v6 { 1 } else { 3 }, 3, 0, &unknown[..cut]);
            let f = decode_icmp_quote(&err).unwrap();
            assert_eq!((f.kind, f.quoted.protocol, f.quoted.transport, f.quoted.ip_packet_len, f.tcp()), (FeedbackKind::DestinationUnreachable, 253, QuotedTransport::Other, unknown.len() as u32, None));
            assert_eq!(decode_icmp(&err).unwrap_err(), Error::Quote);
        }

        let udp = udp_packet(v6, 8, Default::default());
        let cases: &[(u8, u8, FeedbackKind)] = if v6 {
            &[(1, 4, FeedbackKind::DestinationUnreachable), (3, 0, FeedbackKind::TimeExceeded), (4, 1, FeedbackKind::ParameterProblem)]
        } else {
            &[(3, 3, FeedbackKind::DestinationUnreachable), (4, 0, FeedbackKind::SourceQuench), (11, 1, FeedbackKind::TimeExceeded), (12, 0, FeedbackKind::ParameterProblem)]
        };
        let tcp = tcp_packet(v6, Default::default());
        for &(kind, code, expected) in cases {
            let f = decode_icmp_quote(&error_packet(v6, kind, code, 0, &udp)).unwrap();
            let t = decode_icmp(&error_packet(v6, kind, code, 0, &tcp)).unwrap();
            assert_eq!((f.kind, f.candidate_mtu, f.ipv4_network_error(), f.ipv6_network_error()), (expected, None, t.ipv4_network_error(), t.ipv6_network_error()));
        }
        let mut corrupt = ptb(v6, &udp);
        corrupt[header + 2] ^= 1;
        assert_eq!(decode_icmp_quote(&corrupt).unwrap_err(), Error::Checksum);
    }
    #[cfg(feature = "ipv4")]
    {
        let hop = "192.0.2.9".parse().unwrap();
        let udp = udp_packet(false, 64, OutgoingIpv4Options { source_route: Some(ntcp::SourceRoute::new(&[hop], false).unwrap()), record_route_slots: Some(1), timestamp: None });
        let h = usize::from(udp[0] & 15) * 4;
        assert_eq!(&udp[16..20], &hop.octets());
        assert!(decode_icmp_quote(&ptb(false, &udp[..h + 7])).is_err());
        let f = decode_icmp_quote(&ptb(false, &udp[..h + 8])).unwrap();
        assert_eq!((f.quoted.ip, f.quoted.ip_header_len, f.quoted.ip_packet_len), (ip(false), h as u16, udp.len() as u32));
        assert!(matches!(f.quoted.transport, QuotedTransport::Udp { length: 72, .. }));
    }
}
