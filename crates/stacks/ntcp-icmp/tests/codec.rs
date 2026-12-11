mod common;
use common::{error_packet, families, hl, ip, parse_ip, ptb, reseal_icmp, seal_v4, tcp_packet};
use ntcp::OutgoingIpv4Options;
use ntcp_icmp::*;

#[test]
fn icmp_checked_quotes_and_ptb() {
    for v6 in families() {
        let tcp = tcp_packet(v6, OutgoingIpv4Options::default());
        let header = hl(v6);
        for quote_len in [header + 8, tcp.len()] {
            let b = ptb(v6, &tcp[..quote_len]);
            let p = decode_icmp(&b).unwrap();
            assert_eq!((p.candidate_mtu, p.kind, p.quoted.ip), (Some(1280), FeedbackKind::PacketTooBig, ip(v6)));
            assert_eq!(
                (p.quoted.source_port, p.quoted.destination_port, p.quoted.sequence, p.quoted.ip_packet_len, p.quoted.ip_header_len),
                (1234, 8080, 0x12345678, tcp.len() as u32, header as u16)
            );
            let mut bad = b;
            bad[header + 2] ^= 1;
            assert_eq!(decode_icmp(&bad).unwrap_err(), Error::Checksum);
        }
        let kinds = if v6 {
            [(1, 3, FeedbackKind::DestinationUnreachable), (3, 0, FeedbackKind::TimeExceeded), (4, 2, FeedbackKind::ParameterProblem)]
        } else {
            [(3, 3, FeedbackKind::DestinationUnreachable), (11, 0, FeedbackKind::TimeExceeded), (12, 2, FeedbackKind::ParameterProblem)]
        };
        for (kind, code, expected) in kinds {
            let fb = decode_icmp(&error_packet(v6, kind, code, 0, &tcp)).unwrap();
            assert_eq!((fb.kind, fb.candidate_mtu), (expected, None));
            if v6 {
                assert_eq!(fb.ipv4_network_error(), None);
            }
        }
        for cut in [0, 1, header - 1, header, header + 7] {
            assert!(decode_icmp(&ptb(v6, &tcp[..cut])).is_err());
        }
        assert!(decode_icmp(&ptb(v6, &tcp_packet(!v6, Default::default()))).is_err());
        let mut zero_port = tcp;
        zero_port[header..header + 2].fill(0);
        assert_eq!(decode_icmp(&ptb(v6, &zero_port)).unwrap_err(), Error::Quote);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc1191#section-4
//= type=test
//= reason=Decoded quote length is complete original IP length, not quoted byte count or Ethernet frame size; no router-generation claim.
//# The size includes the IP header and IP data, and does not include any lower-level
//# headers.
fn ptb_zero_mtu_and_original_lengths() {
    for v6 in families() {
        let header = hl(v6);
        let mut tcp = tcp_packet(v6, OutgoingIpv4Options::default());
        if v6 {
            tcp[4..6].copy_from_slice(&u16::MAX.to_be_bytes());
        } else {
            tcp[2..4].copy_from_slice(&u16::MAX.to_be_bytes());
            seal_v4(&mut tcp);
        }
        for quote_len in [header + 8, tcp.len()] {
            let b = error_packet(v6, if v6 { 2 } else { 3 }, if v6 { 0 } else { 4 }, 0, &tcp[..quote_len]);
            let p = decode_icmp(&b).unwrap();
            assert_eq!(
                (p.kind, p.candidate_mtu, p.quoted.ip_packet_len, p.quoted.ip_header_len),
                (FeedbackKind::PacketTooBig, if v6 { Some(0) } else { None }, 65535 + if v6 { 40 } else { 0 }, header as u16)
            );
        }
    }
}

#[test]
fn quote_lengths_validation_and_expired_inner_ttl() {
    for v6 in families() {
        let header = hl(v6);
        let tcp = tcp_packet(v6, OutgoingIpv4Options::default());
        for payload in [8u16, 19] {
            let mut bad = tcp.clone();
            if v6 {
                bad[4..6].copy_from_slice(&payload.to_be_bytes());
            } else {
                bad[2..4].copy_from_slice(&(20 + payload).to_be_bytes());
                seal_v4(&mut bad);
            }
            assert_eq!(decode_icmp(&ptb(v6, &bad[..header + 8])).unwrap_err(), Error::Quote);
        }
        let mut long = tcp.clone();
        long.push(0);
        assert_eq!(decode_icmp(&ptb(v6, &long)).unwrap_err(), Error::Quote);
        let mut moved = tcp.clone();
        moved[if v6 { 8 } else { 12 }] ^= 1;
        if !v6 { seal_v4(&mut moved); }
        assert_eq!(decode_icmp(&ptb(v6, &moved)).unwrap_err(), Error::Quote);
        let mut frag = tcp.clone();
        frag[6] = if v6 { 44 } else { 0x20 };
        if !v6 { seal_v4(&mut frag); }
        assert_eq!(decode_icmp(&ptb(v6, &frag)).unwrap_err(), Error::FragmentationUnsupported);
        if v6 {
            for next in [0, 43, 50, 51, 60, 135] {
                frag[6] = next;
                assert_eq!(decode_icmp(&ptb(true, &frag)).unwrap_err(), if matches!(next, 0 | 43 | 60) { Error::Length } else { Error::Quote });
            }
        } else {
            let mut bad_csum = tcp.clone();
            bad_csum[8] ^= 1;
            assert_eq!(decode_icmp(&ptb(false, &bad_csum)).unwrap_err(), Error::Checksum);
        }
        let mut expired = tcp;
        expired[if v6 { 7 } else { 8 }] = 0;
        if !v6 { seal_v4(&mut expired); }
        assert_eq!(parse_ip(&expired, false).unwrap().hop_limit, 0);
        for quote_len in [header + 8, expired.len()] {
            let fb = decode_icmp(&error_packet(v6, if v6 { 3 } else { 11 }, 0, 0, &expired[..quote_len])).unwrap();
            assert_eq!((fb.kind, fb.quoted.ip, fb.quoted.source_port, fb.quoted.sequence), (FeedbackKind::TimeExceeded, ip(v6), 1234, 0x12345678));
        }
    }
    for v6 in [false, true] {
        let enabled = [cfg!(feature = "ipv4"), cfg!(feature = "ipv6")][usize::from(v6)];
        let res = decode_icmp(&ptb(v6, &tcp_packet(v6, Default::default())));
        if enabled { assert!(res.is_ok()); } else { assert_eq!(res.unwrap_err(), Error::Version); }
    }
    assert_eq!(decode_icmp(&[]).unwrap_err(), Error::Truncated);
}

#[test]
#[cfg(feature = "ipv4")]
fn source_route_and_ipv4_error_classification() {
    let hop = "192.0.2.9".parse().unwrap();
    let tcp = tcp_packet(
        false,
        OutgoingIpv4Options {
            source_route: Some(ntcp::SourceRoute::new(&[hop], false).unwrap()),
            record_route_slots: Some(1),
            timestamp: Some(ntcp::TimestampRequest::Times(1)),
        },
    );
    let header = usize::from(tcp[0] & 15) * 4;
    assert_eq!(&tcp[16..20], &hop.octets());
    let p = decode_icmp(&ptb(false, &tcp[..header + 8])).unwrap();
    assert_eq!((p.quoted.ip, p.quoted.ip_packet_len, p.quoted.ip_header_len), (ip(false), tcp.len() as u32, header as u16));
    assert!(decode_icmp(&ptb(false, &tcp[..header + 7])).is_err());
    let mut bad = tcp.clone();
    bad[21] = 2;
    seal_v4(&mut bad);
    assert_eq!(decode_icmp(&ptb(false, &bad)).unwrap_err(), Error::Options);
    let mut arrived = tcp;
    arrived[16..20].copy_from_slice(&[192, 0, 2, 2]);
    arrived[23..27].copy_from_slice(&hop.octets());
    arrived[22] = 8;
    seal_v4(&mut arrived);
    assert!(parse_ip(&arrived, false).is_err());
    assert_eq!(parse_ip(&arrived, true).unwrap().ipv4_options.return_route("192.0.2.1".parse().unwrap()).unwrap().hops(), &[hop]);

    let bare = tcp_packet(false, Default::default());
    let mut cases: Vec<_> = (0..=15).map(|c| (3, c)).collect();
    cases.extend([(4, 0), (11, 0), (11, 1), (12, 0), (12, 1), (12, 2)]);
    for (kind, code) in cases {
        let mut b = error_packet(false, kind, code, if (kind, code) == (3, 4) { 1280 } else { 0 }, &bare[..28]);
        let decoded = decode_icmp(&b).unwrap();
        let expected = match (kind, code) {
            (3, 2 | 3) => Some(ntcp::NetworkError::HardUnreachable),
            (3, 4) => None,
            (3, _) => Some(ntcp::NetworkError::SoftUnreachable),
            (4, 0) => Some(ntcp::NetworkError::SourceQuench),
            (11, _) => Some(ntcp::NetworkError::TimeExceeded),
            (12, _) => Some(ntcp::NetworkError::ParameterProblem),
            _ => unreachable!(),
        };
        assert_eq!(decoded.ipv4_network_error(), expected);
        b[54] ^= 1;
        let outer = parse_ip(&b, false).unwrap().ip;
        reseal_icmp(false, outer, &mut b[20..]);
        assert_ne!(decode_icmp(&b).unwrap().quoted.sequence, decoded.quoted.sequence);
    }
}

#[test]
fn payload_decoder_reports_processed_outer_options_without_reparsing() {
    for v6 in families() {
        let tcp = tcp_packet(v6, Default::default());
        let frame = ptb(v6, &tcp[..hl(v6) + 8]);
        let outer = parse_ip(&frame, false).unwrap();
        let wrapped = decode_icmp_quote(&frame).unwrap();
        let direct = decode_error(outer.ip, outer.ipv4_options, outer.payload).unwrap();
        assert_eq!((&direct, direct.outer_options.is_empty()), (&wrapped, true));
        if v6 {
            let opts = ntcp::Ipv4Options::parse(&[7, 3, 4, 0], false).unwrap();
            assert_eq!(decode_error(outer.ip, opts, outer.payload).unwrap_err(), Error::Options);
            continue;
        }
        let raw = [131, 7, 8, 192, 0, 2, 9, 7, 7, 8, 192, 0, 2, 1, 0, 0];
        let mut routed = vec![0; frame.len() + raw.len()];
        routed[..20].copy_from_slice(&frame[..20]);
        routed[0] = 0x40 | ((20 + raw.len()) / 4) as u8;
        let rlen = routed.len() as u16;
        routed[2..4].copy_from_slice(&rlen.to_be_bytes());
        routed[20..20 + raw.len()].copy_from_slice(&raw);
        routed[20 + raw.len()..].copy_from_slice(&frame[20..]);
        seal_v4(&mut routed);
        assert_eq!(decode_icmp_quote(&routed).unwrap_err(), Error::Options);
        let processed = parse_ip(&routed, true).unwrap();
        let fb = decode_error(processed.ip, processed.ipv4_options, processed.payload).unwrap();
        assert_eq!((fb.outer_options, fb.outer_options.as_bytes(), fb.quoted), (processed.ipv4_options, &raw[..14], wrapped.quoted));
        assert_eq!(fb.tcp().unwrap().outer_options, processed.ipv4_options);
    }
}
