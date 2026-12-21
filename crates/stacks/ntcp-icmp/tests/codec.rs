use core::net::Ipv6Addr;
use ntcp::{IpMetadata, OutgoingIpv4Options, Transmit};
use ntcp_icmp::*;

fn families() -> impl Iterator<Item = bool> {
    [false, true].into_iter().filter(|&v6| [cfg!(feature = "ipv4"), cfg!(feature = "ipv6")][usize::from(v6)])
}
fn hl(v6: bool) -> usize { if v6 { 40 } else { 20 } }
fn ip_pair(s: &str, d: &str) -> IpMetadata { IpMetadata { source: s.parse().unwrap(), destination: d.parse().unwrap() } }
fn ip(v6: bool) -> IpMetadata { if v6 { ip_pair("2001:db8::1", "2001:db8::2") } else { ip_pair("192.0.2.1", "192.0.2.2") } }
fn v4_hdr(ip: IpMetadata, ipv4_options: OutgoingIpv4Options) -> ntcp_ip::Header {
    ntcp_ip::Header { ip, hop_limit: 64, dscp: 0, ecn: 0, ipv4_options }
}
fn v6_hdr(ip: IpMetadata) -> ntcp_ip6::Header { ntcp_ip6::Header { ip, hop_limit: 64, dscp: 0, ecn: 0, flow_label: 0 } }
fn seal_v4(b: &mut [u8]) {
    b[10..12].fill(0);
    let sum = checksum(&b[..usize::from(b[0] & 15) * 4]);
    b[10..12].copy_from_slice(&sum.to_be_bytes());
}
fn reseal_icmp(v6: bool, meta: IpMetadata, icmp: &mut [u8]) {
    icmp[2..4].fill(0);
    let sum = if v6 { icmpv6_checksum(meta, icmp).unwrap() } else { checksum(icmp) };
    icmp[2..4].copy_from_slice(&sum.to_be_bytes());
}
fn parse_ip(bytes: &[u8], sr: bool) -> Result<(IpMetadata, ntcp::Ipv4Options, u8, &[u8]), Error> {
    if bytes.first().ok_or(Error::Truncated)? >> 4 == 6 { ntcp_ip6::parse(bytes).map(|p| (p.ip, Default::default(), p.hop_limit, p.payload)) }
    else { ntcp_ip::parse(bytes, sr).map(|p| (p.ip, p.ipv4_options, p.hop_limit, p.payload)) }
}
fn tcp_pkt(v6: bool, opts: OutgoingIpv4Options) -> Vec<u8> {
    let mut b = vec![0; 200];
    let mut t = Transmit { connection: None, tx_timestamp: None, ip: ip(v6), len: 0, hop_limit: 64, dscp: 37, ecn: 3, flow_label: 0, ipv4_options: opts, mark: 0 };
    t.len = ntcp::wire::encode(t.ip, ntcp::wire::Header { source_port: 1234, destination_port: 8080, sequence: 0x12345678, acknowledgment: 0, flags: ntcp::wire::SYN, ae: false, window: 1024, urgent_pointer: 0 }, &[], &[], &mut b[hl(v6)..]).unwrap();
    let n = if v6 { ntcp_ip6::encode(&mut b, t) } else { ntcp_ip::encode(&mut b, t, 0) }.unwrap();
    b.truncate(n);
    b
}
fn udp_pkt(meta: IpMetadata, plen: usize, opts: OutgoingIpv4Options) -> Vec<u8> {
    let v6 = meta.source.is_ipv6();
    let mut b = vec![0; 100 + plen];
    b[hl(v6) + 8..hl(v6) + 8 + plen].fill(0x5a);
    let n = if v6 { ntcp_ip6::encode_udp(&mut b, v6_hdr(meta), 4000, 53, plen) } else { ntcp_ip::encode_udp(&mut b, v4_hdr(meta, opts), 4000, 53, plen, 0) }.unwrap();
    b.truncate(n);
    b
}
fn wrap_icmp(outer: IpMetadata, msg: &[u8]) -> Vec<u8> {
    let v6 = outer.source.is_ipv6();
    let mut b = vec![0; hl(v6) + msg.len()];
    b[hl(v6)..].copy_from_slice(msg);
    if v6 { ntcp_ip6::encode_datagram(&mut b, v6_hdr(outer), 58, msg.len()).unwrap(); }
    else { ntcp_ip::encode_datagram(&mut b, v4_hdr(outer, Default::default()), 1, msg.len(), 0).unwrap(); }
    b
}
fn err_pkt(v6: bool, kind: u8, code: u8, word: u32, quote: &[u8]) -> Vec<u8> {
    let outer = IpMetadata { source: if v6 { "2001:db8:ff::fe" } else { "198.51.100.254" }.parse().unwrap(), destination: ip(v6).source };
    let mut icmp = [vec![kind, code, 0, 0], word.to_be_bytes().to_vec(), quote.to_vec()].concat();
    reseal_icmp(v6, outer, &mut icmp);
    wrap_icmp(outer, &icmp)
}
fn ptb(v6: bool, quote: &[u8]) -> Vec<u8> { err_pkt(v6, if v6 { 2 } else { 3 }, if v6 { 0 } else { 4 }, 1280, quote) }

#[cfg(all(feature = "ipv4", feature = "ipv6"))]
fn frag_data(v6: bool, proto: u8, id: u32, opts: OutgoingIpv4Options, data: &[u8]) -> Vec<Vec<u8>> {
    let (mut pkts, mut off) = (Vec::new(), 0);
    while off < data.len() {
        let mut p = vec![0; 1280];
        let (l, n) = if v6 {
            let f = ntcp_ip6::Fragmenter::new(v6_hdr(ip(true)), proto, id, data.len()).unwrap();
            let l = f.fragment_len(off, 1280).unwrap();
            (l, f.encode(&mut p, off, &data[off..off + l]).unwrap())
        } else {
            let f = ntcp_ip::Fragmenter::new(v4_hdr(ip(false), opts), proto, id as u16, data.len(), 0).unwrap();
            let l = f.fragment_len(off, 1280).unwrap();
            (l, f.encode(&mut p, off, &data[off..off + l]).unwrap())
        };
        p.truncate(n);
        pkts.push(p);
        off += l;
    }
    pkts
}

//= https://www.rfc-editor.org/rfc/rfc4443#section-2.3
//= type=test
//# The checksum is the 16-bit one's complement of the one's complement sum of
//# the entire ICMPv6 message, starting with the ICMPv6 message type field, and
//# prepended with a "pseudo-header" of IPv6 header fields, as specified in
//# [IPv6, Section 8.1]. The Next Header value used in the pseudo-header is 58.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.2
//= type=test
//# The necessary demultiplexing information can be found in
//# the IP header contained within the ICMP message.
#[test]
fn icmp_quotes_tcp_udp_other_and_validation() {
    for v6 in families() {
        let (h, tcp, udp) = (hl(v6), tcp_pkt(v6, Default::default()), udp_pkt(ip(v6), 1200, Default::default()));
        let wire_sum = u16::from_be_bytes([udp[h + 6], udp[h + 7]]);
        assert_ne!(wire_sum, 0);
        for cut in [0, 1, h - 1, h, h + 7] {
            let tp = ptb(v6, &tcp[..cut]);
            assert_eq!(decode_icmp_quote(&tp).unwrap_err(), decode_icmp(&tp).unwrap_err());
            assert!(decode_icmp_quote(&ptb(v6, &udp[..cut])).is_err());
        }
        for qlen in [h + 8, tcp.len()] {
            let b = ptb(v6, &tcp[..qlen]);
            let (g, l) = (decode_icmp_quote(&b).unwrap(), decode_icmp(&b).unwrap());
            assert_eq!((g.quoted.protocol, g.tcp(), l.candidate_mtu, l.kind, l.quoted.ip), (PROTOCOL_TCP, Some(l), Some(1280), FeedbackKind::PacketTooBig, ip(v6)));
            assert_eq!((l.quoted.source_port, l.quoted.destination_port, l.quoted.sequence, l.quoted.ip_packet_len, l.quoted.ip_header_len), (1234, 8080, 0x12345678, tcp.len() as u32, h as u16));
            let mut bad = b;
            bad[h + 2] ^= 1;
            assert_eq!(decode_icmp(&bad).unwrap_err(), Error::Checksum);
        }
        for cut in [h + 8, h + 64, udp.len()] {
            let b = ptb(v6, &udp[..cut]);
            let f = decode_icmp_quote(&b).unwrap();
            assert_eq!((f.kind, f.candidate_mtu, f.quoted.ip, f.quoted.protocol, f.quoted.ip_header_len, f.quoted.ip_packet_len, f.tcp(), decode_icmp(&b).unwrap_err()), (FeedbackKind::PacketTooBig, Some(1280), ip(v6), PROTOCOL_UDP, h as u16, udp.len() as u32, None, Error::Quote));
            assert_eq!(f.quoted.transport, QuotedTransport::Udp { source_port: 4000, destination_port: 53, length: 1208, checksum: wire_sum });
        }
        let udp32 = udp_pkt(ip(v6), 32, Default::default());
        let mut_udp = |f: &dyn Fn(&mut Vec<u8>)| { let mut b = udp32.clone(); f(&mut b); decode_icmp_quote(&ptb(v6, &b[..h + 8])) };
        for bad_len in [0u16, 7, 41, 0xffff] { assert_eq!(mut_udp(&|b| b[h + 4..h + 6].copy_from_slice(&bad_len.to_be_bytes())).unwrap_err(), Error::Quote); }
        assert!(mut_udp(&|b| b[h + 4..h + 6].copy_from_slice(&8u16.to_be_bytes())).is_ok());
        assert_eq!(mut_udp(&|b| b[h + 2..h + 4].fill(0)).unwrap_err(), Error::Quote);
        assert!(matches!(mut_udp(&|b| b[h..h + 2].fill(0)).unwrap().quoted.transport, QuotedTransport::Udp { source_port: 0, .. }));
        assert!(matches!(mut_udp(&|b| b[h + 6..h + 8].fill(0)).unwrap().quoted.transport, QuotedTransport::Udp { checksum: 0, .. }));
        let mut long_u = udp; long_u.push(0);
        assert_eq!(decode_icmp_quote(&ptb(v6, &long_u)).unwrap_err(), Error::Quote);
        let kinds: &[(u8, u8, FeedbackKind)] = if v6 {
            &[(1, 3, FeedbackKind::DestinationUnreachable), (3, 0, FeedbackKind::TimeExceeded), (4, 2, FeedbackKind::ParameterProblem)]
        } else {
            &[(3, 3, FeedbackKind::DestinationUnreachable), (4, 0, FeedbackKind::SourceQuench), (11, 0, FeedbackKind::TimeExceeded), (12, 2, FeedbackKind::ParameterProblem)]
        };
        for &(k, c, exp) in kinds {
            let (ft, fu) = (decode_icmp(&err_pkt(v6, k, c, 0, &tcp)).unwrap(), decode_icmp_quote(&err_pkt(v6, k, c, 0, &udp32)).unwrap());
            assert_eq!((ft.kind, ft.candidate_mtu, fu.kind, fu.ipv4_network_error(), fu.ipv6_network_error()), (exp, None, exp, ft.ipv4_network_error(), ft.ipv6_network_error()));
            if v6 { assert_eq!(ft.ipv4_network_error(), None); }
        }
        let mut unk = udp_pkt(ip(v6), 16, Default::default());
        unk[if v6 { 6 } else { 9 }] = 253;
        if !v6 { seal_v4(&mut unk); }
        for cut in [h, unk.len()] {
            let err = err_pkt(v6, if v6 { 1 } else { 3 }, 3, 0, &unk[..cut]);
            let f = decode_icmp_quote(&err).unwrap();
            assert_eq!((f.quoted.protocol, f.quoted.transport, f.quoted.ip_packet_len, f.tcp(), decode_icmp(&err).unwrap_err()), (253, QuotedTransport::Other, unk.len() as u32, None, Error::Quote));
        }
        assert!(decode_icmp(&ptb(v6, &tcp_pkt(!v6, Default::default()))).is_err());
        let mut zero_p = tcp.clone(); zero_p[h..h + 2].fill(0);
        assert_eq!(decode_icmp(&ptb(v6, &zero_p)).unwrap_err(), Error::Quote);
        for payload in [8u16, 19] {
            let mut bad = tcp.clone();
            if v6 { bad[4..6].copy_from_slice(&payload.to_be_bytes()); } else { bad[2..4].copy_from_slice(&(20 + payload).to_be_bytes()); seal_v4(&mut bad); }
            assert_eq!(decode_icmp(&ptb(v6, &bad[..h + 8])).unwrap_err(), Error::Quote);
        }
        let (mut long_t, mut moved, mut frag) = (tcp.clone(), tcp.clone(), tcp.clone());
        long_t.push(0); moved[if v6 { 8 } else { 12 }] ^= 1; frag[6] = if v6 { 44 } else { 0x20 };
        if !v6 { seal_v4(&mut moved); seal_v4(&mut frag); }
        assert_eq!((decode_icmp(&ptb(v6, &long_t)).unwrap_err(), decode_icmp(&ptb(v6, &moved)).unwrap_err(), decode_icmp(&ptb(v6, &frag)).unwrap_err()), (Error::Quote, Error::Quote, Error::FragmentationUnsupported));
        if v6 {
            let q = decode_icmp_quote(&ptb(true, &frag)).unwrap().quoted;
            assert_eq!((q.ip_header_len, q.transport), (48, QuotedTransport::Other));
            for next in [0, 43, 50, 51, 60, 135] {
                frag[6] = next;
                assert_eq!(decode_icmp(&ptb(true, &frag)).unwrap_err(), if matches!(next, 0 | 43 | 60) { Error::Length } else { Error::Quote });
                if matches!(next, 50 | 51 | 135) {
                    let q = decode_icmp_quote(&ptb(true, &frag)).unwrap().quoted;
                    assert_eq!((q.protocol, q.ip_header_len, q.transport), (next, 40, QuotedTransport::Other));
                }
            }
        } else {
            let mut bad_csum = tcp.clone(); bad_csum[8] ^= 1;
            let q = decode_icmp_quote(&ptb(false, &frag)).unwrap().quoted;
            assert_eq!((decode_icmp(&ptb(false, &bad_csum)).unwrap_err(), q.fragment.unwrap().offset, q.fragment.unwrap().more_fragments, q.tcp()), (Error::Checksum, 0, true, None));
        }
        let mut expired = tcp;
        expired[if v6 { 7 } else { 8 }] = 0;
        if !v6 { seal_v4(&mut expired); }
        assert_eq!(parse_ip(&expired, false).unwrap().2, 0);
        for qlen in [h + 8, expired.len()] {
            let fb = decode_icmp(&err_pkt(v6, if v6 { 3 } else { 11 }, 0, 0, &expired[..qlen])).unwrap();
            assert_eq!((fb.kind, fb.quoted.ip, fb.quoted.source_port, fb.quoted.sequence), (FeedbackKind::TimeExceeded, ip(v6), 1234, 0x12345678));
        }
        // Payload decoder + outer options
        let frame = ptb(v6, &expired[..h + 8]);
        let (oip, oopts, _, pay) = parse_ip(&frame, false).unwrap();
        let (wrapped, direct) = (decode_icmp_quote(&frame).unwrap(), decode_error(oip, oopts, pay).unwrap());
        assert_eq!((&direct, direct.outer_options.is_empty()), (&wrapped, true));
        if v6 {
            let opts = ntcp::Ipv4Options::parse(&[7, 3, 4, 0], false).unwrap();
            assert_eq!(decode_error(oip, opts, pay).unwrap_err(), Error::Options);
        } else {
            let raw = [131, 7, 8, 192, 0, 2, 9, 7, 7, 8, 192, 0, 2, 1, 0, 0];
            let mut routed = [&frame[..20], &raw, &frame[20..]].concat();
            routed[0] = 0x40 | ((20 + raw.len()) / 4) as u8;
            let rlen = routed.len() as u16;
            routed[2..4].copy_from_slice(&rlen.to_be_bytes());
            seal_v4(&mut routed);
            assert_eq!(decode_icmp_quote(&routed).unwrap_err(), Error::Options);
            let (rip, ropts, _, rpay) = parse_ip(&routed, true).unwrap();
            let fb = decode_error(rip, ropts, rpay).unwrap();
            assert_eq!((fb.outer_options, fb.outer_options.as_bytes(), fb.quoted, fb.tcp().unwrap().outer_options), (ropts, &raw[..14], wrapped.quoted, ropts));
        }
    }
    for v6 in [false, true] {
        let res = decode_icmp(&ptb(v6, &tcp_pkt(v6, Default::default())));
        if [cfg!(feature = "ipv4"), cfg!(feature = "ipv6")][usize::from(v6)] { assert!(res.is_ok()); } else { assert_eq!(res.unwrap_err(), Error::Version); }
    }
    assert_eq!(decode_icmp(&[]).unwrap_err(), Error::Truncated);
}

//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.2.5
//= type=test
//# An incoming Parameter Problem message MUST be passed to the transport
//# layer, and it MAY be reported to the user.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.2
//= type=test
//# For IPv4 ICMP, these include: Destination Unreachable -- codes 0,
//# 1, 5; Time Exceeded -- codes 0, 1; and Parameter Problem.
#[test]
#[cfg(feature = "ipv4")]
fn source_route_and_ipv4_error_classification() {
    let hop: core::net::Ipv4Addr = "192.0.2.9".parse().unwrap();
    let opts = OutgoingIpv4Options { source_route: Some(ntcp::SourceRoute::new(&[hop], false).unwrap()), record_route_slots: Some(1), timestamp: Some(ntcp::TimestampRequest::Times(1)) };
    let tcp = tcp_pkt(false, opts);
    let h = usize::from(tcp[0] & 15) * 4;
    let p = decode_icmp(&ptb(false, &tcp[..h + 8])).unwrap();
    assert_eq!((&tcp[16..20], p.quoted.ip, p.quoted.ip_packet_len, p.quoted.ip_header_len), (&hop.octets()[..], ip(false), tcp.len() as u32, h as u16));
    assert!(decode_icmp(&ptb(false, &tcp[..h + 7])).is_err());
    let mut bad = tcp.clone(); bad[21] = 2; seal_v4(&mut bad);
    assert_eq!(decode_icmp(&ptb(false, &bad)).unwrap_err(), Error::Options);
    let mut arrived = tcp;
    arrived[16..20].copy_from_slice(&[192, 0, 2, 2]);
    arrived[23..27].copy_from_slice(&hop.octets());
    arrived[22] = 8;
    seal_v4(&mut arrived);
    assert!(parse_ip(&arrived, false).is_err());
    assert_eq!(parse_ip(&arrived, true).unwrap().1.return_route("192.0.2.1".parse().unwrap()).unwrap().hops(), &[hop]);
    let udp = udp_pkt(ip(false), 64, OutgoingIpv4Options { source_route: opts.source_route, record_route_slots: Some(1), timestamp: None });
    let uh = usize::from(udp[0] & 15) * 4;
    let fu = decode_icmp_quote(&ptb(false, &udp[..uh + 8])).unwrap();
    assert!(decode_icmp_quote(&ptb(false, &udp[..uh + 7])).is_err() && matches!(fu.quoted.transport, QuotedTransport::Udp { length: 72, .. }));
    assert_eq!((fu.quoted.ip, fu.quoted.ip_header_len, fu.quoted.ip_packet_len), (ip(false), uh as u16, udp.len() as u32));
    let bare = tcp_pkt(false, Default::default());
    for (kind, code) in (0..=15).map(|c| (3, c)).chain([(4, 0), (11, 0), (11, 1), (12, 0), (12, 1), (12, 2)]) {
        let mut b = err_pkt(false, kind, code, if (kind, code) == (3, 4) { 1280 } else { 0 }, &bare[..28]);
        let d = decode_icmp(&b).unwrap();
        let exp = match (kind, code) {
            (3, 2 | 3) => Some(ntcp::NetworkError::HardUnreachable),
            (3, 4) => None,
            (3, _) => Some(ntcp::NetworkError::SoftUnreachable),
            (4, 0) => Some(ntcp::NetworkError::SourceQuench),
            (11, _) => Some(ntcp::NetworkError::TimeExceeded),
            _ => Some(ntcp::NetworkError::ParameterProblem),
        };
        assert_eq!(d.ipv4_network_error(), exp);
        b[54] ^= 1;
        reseal_icmp(false, parse_ip(&b, false).unwrap().0, &mut b[20..]);
        assert_ne!(decode_icmp(&b).unwrap().quoted.sequence, d.quoted.sequence);
    }
}

//= https://www.rfc-editor.org/rfc/rfc792#section-2
//= type=test
//# Any field labeled "unused" is reserved for later extensions and must be
//# zero when sent, but receivers should not use these fields (except to
//# include them in the checksum).
//= https://www.rfc-editor.org/rfc/rfc792#section-3
//= type=test
//# The internet header plus the first 64 bits of the original datagram's data.
//# This data is used by the host to match the message to the appropriate
//# process.
//= https://www.rfc-editor.org/rfc/rfc4443#section-2.4
//= type=test
//# (c) Every ICMPv6 error message (type < 128) MUST include as much of the
//# IPv6 offending (invoking) packet (the packet that caused the error) as
//# possible without making the error message packet exceed the minimum IPv6
//# MTU [IPv6].
#[cfg(all(feature = "ipv4", feature = "ipv6"))]
#[test]
fn fragment_quotes_echo_and_error_encoding() {
    let mk_udp = |v6, opts| {
        let mut d = vec![0; 3008];
        for (i, b) in d[8..].iter_mut().enumerate() { *b = i as u8; }
        ntcp_ip_common::encode_udp(ip(v6).source, ip(v6).destination, 4000, 53, &mut d, 3000).unwrap();
        frag_data(v6, 17, if v6 { 0xabcd_0123 } else { 0x4321 }, opts, &d)
    };
    for v6 in [false, true] {
        let pkts = mk_udp(v6, Default::default());
        let (h, first) = (if v6 { 48 } else { 20 }, &pkts[0]);
        for qlen in [h + 8, first.len()] {
            let fb = decode_icmp_quote(&ptb(v6, &first[..qlen])).unwrap();
            let (q, fr) = (fb.quoted, fb.quoted.fragment.unwrap());
            assert_eq!((fb.kind, q.ip, q.ip_packet_len, usize::from(q.ip_header_len), q.protocol, q.tcp(), decode_icmp(&ptb(v6, &first[..qlen])).unwrap_err()), (FeedbackKind::PacketTooBig, ip(v6), 1280 - if v6 { 0 } else { 4 }, h, 17, None, Error::FragmentationUnsupported));
            assert_eq!((q.transport, fr.offset, fr.more_fragments, fr.data(), fr.identification), (QuotedTransport::Udp { source_port: 4000, destination_port: 53, length: 3008, checksum: u16::from_be_bytes([first[h + 6], first[h + 7]]) }, 0, true, &first[h..h + 8], if v6 { FragmentIdentification::Ipv6 { identification: 0xabcd_0123 } } else { FragmentIdentification::Ipv4 { identification: 0x4321, dont_fragment: true } }));
        }
        let mut bad = first.clone(); bad[h + 4..h + 6].copy_from_slice(&7u16.to_be_bytes());
        assert_eq!((decode_icmp_quote(&ptb(v6, &first[..h + 7])).unwrap_err(), decode_icmp_quote(&ptb(v6, &bad[..h + 8])).unwrap_err()), (Error::Quote, Error::Quote));
        for (i, pkt) in pkts.iter().enumerate().skip(1) {
            for qlen in [h, h + 3, pkt.len()] {
                let q = decode_icmp_quote(&ptb(v6, &pkt[..qlen])).unwrap().quoted;
                let fr = q.fragment.unwrap();
                assert_eq!((q.transport, q.ip_packet_len as usize, usize::from(fr.offset), fr.more_fragments, fr.data()), (QuotedTransport::Other, pkt.len(), i * if v6 { 1232 } else { 1256 }, i + 1 < pkts.len(), &pkt[h..h + (qlen - h).min(8)]));
            }
        }
        // Echo round-trip + validation + 4000B fragmented reply
        let mut msg = vec![0xa5; 108];
        for (i, b) in msg[8..].iter_mut().enumerate() { *b = i as u8 ^ 0x5c; }
        let data = msg[8..].to_vec();
        for kind in [EchoKind::Request, EchoKind::Reply] {
            assert_eq!(encode_echo(ip(v6), kind, 0x1234, 0xfedc, &mut msg, 100), Ok(108));
            assert_eq!((msg[0], msg[1], &msg[8..], decode_echo(ip(v6), &msg)), (kind.message_type(v6), 0, &data[..], Ok(Echo { kind, identifier: 0x1234, sequence: 0xfedc, data: &data })));
            let other = IpMetadata { source: ip(v6).destination, ..ip(v6) };
            assert_eq!(decode_echo(other, &msg).map(|_| ()), if v6 { Err(Error::Checksum) } else { Ok(()) });
            let (mut bad, mut coded) = (msg.clone(), msg.clone());
            bad[20] ^= 1; coded[1] = 1; reseal_icmp(v6, ip(v6), &mut coded);
            assert_eq!((decode_echo(ip(v6), &bad).unwrap_err(), decode_echo(ip(v6), &coded).unwrap_err(), decode_echo(ip(v6), &msg[..7]).unwrap_err()), (Error::Checksum, Error::Invalid, Error::Truncated));
        }
        let mut not_echo = [0; 36];
        encode_error(ip(v6), ErrorMessage::ReassemblyTimeExceeded, &[0x45; 28], hl(v6), &mut not_echo).unwrap();
        let mut untouched = [0xa5; 16];
        assert_eq!((decode_echo(ip(v6), &not_echo).unwrap_err(), encode_echo(ip(v6), EchoKind::Request, 0, 0, &mut [0; 20], 13), encode_echo(ip(v6), EchoKind::Request, 0, 0, &mut vec![0; 70000], 65528), encode_echo(IpMetadata { source: ip(!v6).source, destination: ip(v6).destination }, EchoKind::Reply, 1, 2, &mut untouched, 8)), (Error::ProtocolUnsupported, Err(Error::Length), Err(Error::Length), Err(Error::Version)));
        assert_eq!(untouched, [0xa5; 16]);
        let mut big = vec![0; 4008];
        for (i, b) in big[8..].iter_mut().enumerate() { *b = (i % 253) as u8; }
        let n = encode_echo(ip(v6), EchoKind::Reply, 7, 9, &mut big, 4000).unwrap();
        let rebuilt: Vec<u8> = frag_data(v6, if v6 { 58 } else { 1 }, 5, Default::default(), &big[..n]).into_iter().flat_map(|p| if v6 { ntcp_ip6::parse_fragment(&p).unwrap().payload.to_vec() } else { ntcp_ip::parse_fragment(&p, false).unwrap().payload.to_vec() }).collect();
        assert_eq!(decode_echo(ip(v6), &rebuilt), Ok(Echo { kind: EchoKind::Reply, identifier: 7, sequence: 9, data: &big[8..] }));
        // Error encoding
        let (rep, mut emsg, min) = (IpMetadata { source: ip(v6).destination, destination: ip(v6).source }, vec![0xa5; 2000], 8 + h + 8);
        let n = encode_error(rep, ErrorMessage::ReassemblyTimeExceeded, first, hl(v6), &mut emsg).unwrap();
        let fb = decode_icmp_quote(&wrap_icmp(rep, &emsg[..n])).unwrap();
        assert_eq!((n, &emsg[..2], &emsg[4..8], &emsg[8..n], fb.kind, fb.code, fb.quoted.fragment.unwrap().offset), (if v6 { ICMPV6_ERROR_LIMIT } else { ICMPV4_ERROR_LIMIT }, if v6 { &[3, 1][..] } else { &[11, 1] }, &[0; 4][..], &first[..n - 8], FeedbackKind::TimeExceeded, 1, 0));
        assert_eq!((encode_error(rep, ErrorMessage::ReassemblyTimeExceeded, first, hl(v6), &mut vec![0; min]), encode_error(rep, ErrorMessage::ReassemblyTimeExceeded, first, hl(v6), &mut vec![0; min - 1]), encode_error(rep, ErrorMessage::ReassemblyTimeExceeded, &first[..60], hl(v6), &mut emsg), encode_error(rep, ErrorMessage::ReassemblyTimeExceeded, first, hl(v6), &mut [0; 7])), (Ok(min), if v6 { Ok(min - 1) } else { Err(Error::Length) }, Ok(68), Err(Error::Length)));
        let n = encode_error(rep, ErrorMessage::PortUnreachable, first, hl(v6), &mut emsg).unwrap();
        assert_eq!((&emsg[..2], decode_icmp_quote(&wrap_icmp(rep, &emsg[..n])).unwrap().kind, ErrorMessage::PortUnreachable.header(v6)), (if v6 { &[1, 4][..] } else { &[3, 3] }, FeedbackKind::DestinationUnreachable, Some(if v6 { (1, 4, 0) } else { (3, 3, 0) })));
        let proto = encode_error(rep, ErrorMessage::ProtocolUnreachable, first, hl(v6), &mut emsg);
        if v6 { assert_eq!(proto, Err(Error::Version)); } else { assert!(proto.is_ok() && emsg[..2] == [3, 2]); }
    }
    let opts = OutgoingIpv4Options { source_route: Some(ntcp::SourceRoute::new(&["198.51.100.7".parse().unwrap()], false).unwrap()), ..Default::default() };
    for pkt in mk_udp(false, opts) {
        let q = decode_icmp_quote(&ptb(false, &pkt)).unwrap().quoted;
        assert_eq!((pkt[0] & 15, q.ip, q.ip_header_len), (7, ip(false), 28));
    }
    let (first6, rep6, mut msg) = (&mk_udp(true, Default::default())[0], IpMetadata { source: ip(true).destination, destination: ip(true).source }, vec![0; 1240]);
    for (code, ptr) in [(0u8, 4u32), (0, 42), (3, 0)] {
        let n = encode_error(rep6, ErrorMessage::Ipv6ParameterProblem { code, pointer: ptr }, first6, 40, &mut msg).unwrap();
        let fb = decode_icmp_quote(&wrap_icmp(rep6, &msg[..n])).unwrap();
        assert_eq!((&msg[..2], &msg[4..8], icmpv6_checksum(rep6, &msg[..n]).unwrap(), fb.kind, fb.code, fb.ipv6_network_error()), (&[4, code][..], &ptr.to_be_bytes()[..], 0, FeedbackKind::ParameterProblem, code, Some(ntcp::NetworkError::ParameterProblem)));
    }
    assert_eq!((encode_error(rep6, ErrorMessage::Ipv6ParameterProblem { code: 4, pointer: 0 }, first6, 40, &mut [0; 100]), encode_error(IpMetadata { source: ip(false).destination, destination: ip(false).source }, ErrorMessage::Ipv6ParameterProblem { code: 0, pointer: 4 }, &[0x45; 28], 20, &mut [0; 100])), (Err(Error::Invalid), Err(Error::Version)));
    let (first4, rep4, mut msg4) = (&mk_udp(false, Default::default())[0], IpMetadata { source: ip(false).destination, destination: ip(false).source }, vec![0; 600]);
    for (code, ptr) in [(0u8, 6u8), (0, 21), (0, 59), (1, 0), (2, 0)] {
        let n = encode_error(rep4, ErrorMessage::Ipv4ParameterProblem { code, pointer: ptr }, first4, 20, &mut msg4).unwrap();
        let fb = decode_icmp_quote(&wrap_icmp(rep4, &msg4[..n])).unwrap();
        assert_eq!(
            (n, &msg4[..2], &msg4[4..8], checksum(&msg4[..n]), &msg4[8..n], fb.kind, fb.code, fb.ipv4_network_error()),
            (ICMPV4_ERROR_LIMIT, &[12, code][..], &[ptr, 0, 0, 0][..], 0, &first4[..n - 8], FeedbackKind::ParameterProblem, code, Some(ntcp::NetworkError::ParameterProblem))
        );
    }
    assert_eq!(
        (
            encode_error(rep4, ErrorMessage::Ipv4ParameterProblem { code: 1, pointer: 4 }, first4, 20, &mut [0; 100]),
            encode_error(rep4, ErrorMessage::Ipv4ParameterProblem { code: 2, pointer: 6 }, first4, 20, &mut [0; 100]),
            encode_error(rep4, ErrorMessage::Ipv4ParameterProblem { code: 3, pointer: 0 }, first4, 20, &mut [0; 100]),
            encode_error(rep6, ErrorMessage::Ipv4ParameterProblem { code: 0, pointer: 6 }, first6, 40, &mut [0; 100]),
        ),
        (Err(Error::Invalid), Err(Error::Invalid), Err(Error::Invalid), Err(Error::Version))
    );
}

//= https://www.rfc-editor.org/rfc/rfc4861#section-7.1.1
//= type=test
//# A node MUST silently discard any received Neighbor Solicitation messages
//# that do not satisfy all of the following validity checks:
//#
//# - The IP Hop Limit field has a value of 255, i.e., the packet could not
//#   possibly have been forwarded by a router.
//# - ICMP Checksum is valid.
//# - ICMP Code is 0.
//# - ICMP length (derived from the IP length) is 24 or more octets.
//# - Target Address is not a multicast address.
//# - All included options have a length that is greater than zero.
//# - If the IP source address is the unspecified address, the IP destination
//#   address is a solicited-node multicast address.
//# - If the IP source address is the unspecified address, there is no source
//#   link-layer address option in the message.
//= https://www.rfc-editor.org/rfc/rfc4861#section-7.1.2
//= type=test
//# A node MUST silently discard any received Neighbor Advertisement messages
//# that do not satisfy all of the following validity checks:
//#
//# - The IP Hop Limit field has a value of 255, i.e., the packet could not
//#   possibly have been forwarded by a router.
//# - ICMP Checksum is valid.
//# - ICMP Code is 0.
//# - ICMP length (derived from the IP length) is 24 or more octets.
//# - Target Address is not a multicast address.
//# - If the IP Destination Address is a multicast address the Solicited flag
//#   is zero.
//# - All included options have a length that is greater than zero.
#[test]
fn neighbor_discovery_and_redirects() {
    const MAC: [u8; 6] = [2, 0, 0, 0, 0, 0xb];
    let target: Ipv6Addr = "fe80::a".parse().unwrap();
    let (res, uni, dad, all_nodes) = (ip_pair("fe80::b", "ff02::1:ff00:a"), ip_pair("fe80::a", "fe80::b"), ip_pair("::", "ff02::1:ff00:a"), ip_pair("fe80::a", "ff02::1"));
    let ns = |sll| NeighborSolicitation { target, source_link_layer: sll };
    let na = |solicited, tll| NeighborAdvertisement { router: true, solicited, override_: true, target, target_link_layer: tll };
    let mut out = [0; 64];
    let len = encode_solicitation(res, ns(Some(MAC)), &mut out).unwrap();
    assert_eq!((len, out[0], out[1], out[24], out[25], decode_neighbor(res, 255, &out[..len])), (32, 135, 0, 1, 1, Ok(NeighborMessage::Solicitation(ns(Some(MAC))))));
    let alen = encode_advertisement(uni, na(true, Some(MAC)), &mut out).unwrap();
    assert_eq!((out[0], out[4], out[24], decode_neighbor(uni, 255, &out[..alen])), (136, 0xe0, 2, Ok(NeighborMessage::Advertisement(na(true, Some(MAC))))));
    let dlen = encode_solicitation(dad, ns(None), &mut out).unwrap();
    assert_eq!((dlen, decode_neighbor(dad, 255, &out[..dlen])), (24, Ok(NeighborMessage::Solicitation(ns(None)))));

    let len = encode_solicitation(res, ns(Some(MAC)), &mut out).unwrap();
    let mut bad = out; bad[3] ^= 1;
    assert_eq!((decode_neighbor(res, 254, &out[..len]), decode_neighbor(ip_pair("192.0.2.1", "192.0.2.2"), 255, &out[..len]), decode_neighbor(res, 255, &bad[..len])), (Err(Error::Invalid), Err(Error::Version), Err(Error::Checksum)));
    for (mutate, err) in [
        (&(|b: &mut Vec<u8>| b[1] = 1) as &dyn Fn(&mut Vec<u8>), Error::Invalid),
        (&|b| b.truncate(23), Error::Truncated), (&|b| b[0] = 128, Error::ProtocolUnsupported),
        (&|b| b[8] = 0xff, Error::Invalid), (&|b| b[25] = 0, Error::Options),
        (&|b| b[25] = 2, Error::Options), (&|b| b.truncate(25), Error::Options),
        (&|b| { b.resize(40, 0); b[25] = 2; }, Error::Options),
        (&|b| b.extend_from_slice(&out[24..32]), Error::Options),
    ] {
        let mut m = out[..len].to_vec(); mutate(&mut m); reseal_icmp(true, res, &mut m);
        assert_eq!(decode_neighbor(res, 255, &m), Err(err));
    }
    let (mut extra, mut rbits) = ([out[..len].to_vec(), vec![2, 2], vec![9; 14]].concat(), out[..len].to_vec());
    rbits[4..8].fill(0xff);
    reseal_icmp(true, res, &mut extra); reseal_icmp(true, res, &mut rbits);
    assert_eq!((decode_neighbor(res, 255, &extra), decode_neighbor(res, 255, &rbits).is_ok()), (Ok(NeighborMessage::Solicitation(ns(Some(MAC)))), true));
    assert_eq!(encode_solicitation(res, NeighborSolicitation { target: "ff02::1".parse().unwrap(), source_link_layer: None }, &mut out), Err(Error::Invalid));
    assert_eq!(encode_solicitation(dad, ns(Some(MAC)), &mut out), Err(Error::Invalid));
    reseal_icmp(true, dad, &mut out[..len]);
    assert_eq!(decode_neighbor(dad, 255, &out[..len]), Err(Error::Invalid));
    let ulen = encode_solicitation(res, ns(None), &mut out).unwrap();
    reseal_icmp(true, ip_pair("::", "fe80::a"), &mut out[..ulen]);
    assert_eq!(decode_neighbor(ip_pair("::", "fe80::a"), 255, &out[..ulen]), Err(Error::Invalid));
    let alen = encode_advertisement(uni, na(true, Some(MAC)), &mut out).unwrap();
    reseal_icmp(true, all_nodes, &mut out[..alen]);
    assert_eq!(decode_neighbor(all_nodes, 255, &out[..alen]), Err(Error::Invalid));
    assert_eq!(encode_advertisement(all_nodes, na(true, Some(MAC)), &mut out), Err(Error::Invalid));
    let alen = encode_advertisement(all_nodes, na(false, Some(MAC)), &mut out).unwrap();
    out[24] = 1; reseal_icmp(true, all_nodes, &mut out[..alen]);
    assert_eq!(decode_neighbor(all_nodes, 255, &out[..alen]), Ok(NeighborMessage::Advertisement(na(false, None))));

    #[cfg(feature = "ipv4")]
    {
        let (outer, gw) = (ip_pair("192.0.2.1", "192.0.2.10"), core::net::Ipv4Addr::new(192, 0, 2, 2));
        let quoted = udp_pkt(ip_pair("192.0.2.10", "198.51.100.7"), 16, Default::default());
        let mk = |code, q: &[u8]| { let mut m = [vec![5, code, 0, 0], gw.octets().to_vec(), q.to_vec()].concat(); reseal_icmp(false, outer, &mut m); m };
        for (code, exp) in [(0, RedirectCode::Network), (1, RedirectCode::Host), (2, RedirectCode::NetworkAndTos), (3, RedirectCode::HostAndTos)] {
            let r = decode_ipv4_redirect(outer, &mk(code, &quoted)).unwrap();
            assert_eq!((r.code, r.gateway, r.code.type_of_service(), r.quoted.ip), (exp, gw, code >= 2, ip_pair("192.0.2.10", "198.51.100.7")));
        }
        let (mut bad, mut unr) = (mk(1, &quoted), mk(1, &quoted));
        bad[9] ^= 1; unr[0] = 3; reseal_icmp(false, outer, &mut unr);
        let foreign = udp_pkt(ip_pair("192.0.2.11", "198.51.100.7"), 16, Default::default());
        assert_eq!((decode_ipv4_redirect(outer, &mk(4, &quoted)), decode_ipv4_redirect(outer, &bad), decode_ipv4_redirect(outer, &[5, 1, 0]), decode_ipv4_redirect(outer, &unr), decode_ipv4_redirect(outer, &mk(1, &foreign)), decode_ipv4_redirect(outer, &mk(1, &quoted[..24])).is_err()), (Err(Error::Invalid), Err(Error::Checksum), Err(Error::Truncated), Err(Error::ProtocolUnsupported), Err(Error::Quote), true));
    }
    #[cfg(feature = "ipv6")]
    {
        let (outer, dst, rtr): (IpMetadata, Ipv6Addr, Ipv6Addr) = (ip_pair("fe80::1", "2001:db8::10"), "2001:db8:1::7".parse().unwrap(), "fe80::2".parse().unwrap());
        let tllao = [[2, 1].as_slice(), &MAC].concat();
        let ropt = |pkt: &[u8], pad: usize| {
            let len = if pad == 0 { pkt.len() / 8 * 8 } else { pkt.len() };
            let mut o = [vec![4, ((8 + len + pad) / 8) as u8, 0, 0, 0, 0, 0, 0], pkt[..len].to_vec()].concat();
            o.resize(o.len() + pad, 0);
            o
        };
        let mk = |meta, t: Ipv6Addr, d: Ipv6Addr, opts: &[u8]| {
            let mut m = [vec![137, 0, 0, 0, 0, 0, 0, 0], t.octets().to_vec(), d.octets().to_vec(), opts.to_vec()].concat();
            reseal_icmp(true, meta, &mut m);
            m
        };
        let pkt = udp_pkt(ip_pair("2001:db8::10", "2001:db8:1::7"), 16, Default::default());
        let opts = [tllao.as_slice(), &[200, 1, 0, 0, 0, 0, 0, 0], &ropt(&pkt, 0)].concat();
        let r1 = mk(outer, rtr, dst, &opts);
        let r = decode_ipv6_redirect(outer, 255, &r1).unwrap();
        let (q, o) = r.redirected.unwrap();
        assert_eq!((r.target, r.destination, r.target_link_layer, q.ip, &o[8..]), (rtr, dst, Some(MAC), ip_pair("2001:db8::10", "2001:db8:1::7"), &pkt[..pkt.len() / 8 * 8]));
        let r2 = mk(outer, dst, dst, &[]);
        let onlink = decode_ipv6_redirect(outer, 255, &r2).unwrap();
        let foreign = udp_pkt(ip_pair("2001:db8::11", "2001:db8:1::7"), 16, Default::default());
        assert_eq!((onlink.target, onlink.target_link_layer, onlink.redirected, decode_ipv6_redirect(outer, 255, &mk(outer, rtr, dst, &ropt(&foreign, 0))).unwrap().redirected), (dst, None, None, None));
        let odd = udp_pkt(ip_pair("2001:db8::10", "2001:db8:1::7"), 13, Default::default());
        let r3 = mk(outer, rtr, dst, &ropt(&odd, 3));
        let (q, o) = decode_ipv6_redirect(outer, 255, &r3).unwrap().redirected.unwrap();
        assert_eq!((q.ip_packet_len, &o[8..], decode_ipv6_redirect(outer, 255, &mk(outer, rtr, dst, &ropt(&odd, 11))).unwrap().redirected), (61, &odd[..], None));
        let msg = mk(outer, rtr, dst, &tllao);
        let (mut coded, mut bad, mut short, mut other) = (msg.clone(), msg.clone(), msg[..39].to_vec(), mk(outer, rtr, dst, &[]));
        coded[1] = 1; reseal_icmp(true, outer, &mut coded); bad[20] ^= 1; reseal_icmp(true, outer, &mut short); other[0] = 136; reseal_icmp(true, outer, &mut other);
        let global = ip_pair("2001:db8::1", "2001:db8::10");
        assert_eq!((decode_ipv6_redirect(outer, 254, &msg), decode_ipv6_redirect(outer, 255, &coded), decode_ipv6_redirect(outer, 255, &bad), decode_ipv6_redirect(outer, 255, &short), decode_ipv6_redirect(outer, 255, &other)), (Err(Error::Invalid), Err(Error::Invalid), Err(Error::Checksum), Err(Error::Truncated), Err(Error::ProtocolUnsupported)));
        assert_eq!((decode_ipv6_redirect(global, 255, &mk(global, rtr, dst, &[])), decode_ipv6_redirect(outer, 255, &mk(outer, rtr, "ff02::1".parse().unwrap(), &[])), decode_ipv6_redirect(outer, 255, &mk(outer, "2001:db8::2".parse().unwrap(), dst, &[]))), (Err(Error::Invalid), Err(Error::Invalid), Err(Error::Invalid)));
        for bad_opt in [vec![2, 0, 0, 0, 0, 0, 0, 0], vec![200, 2, 0, 0, 0, 0, 0, 0], vec![2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [tllao.clone(), tllao.clone()].concat(), [ropt(&[0; 8], 0), ropt(&[0; 8], 0)].concat(), vec![2]] {
            assert_eq!(decode_ipv6_redirect(outer, 255, &mk(outer, rtr, dst, &bad_opt)), Err(Error::Options));
        }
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
        let (h, mut tcp) = (hl(v6), tcp_pkt(v6, OutgoingIpv4Options::default()));
        if v6 { tcp[4..6].copy_from_slice(&u16::MAX.to_be_bytes()); } else { tcp[2..4].copy_from_slice(&u16::MAX.to_be_bytes()); seal_v4(&mut tcp); }
        for qlen in [h + 8, tcp.len()] {
            let p = decode_icmp(&err_pkt(v6, if v6 { 2 } else { 3 }, if v6 { 0 } else { 4 }, 0, &tcp[..qlen])).unwrap();
            assert_eq!((p.kind, p.candidate_mtu, p.quoted.ip_packet_len, p.quoted.ip_header_len), (FeedbackKind::PacketTooBig, if v6 { Some(0) } else { None }, 65535 + if v6 { 40 } else { 0 }, h as u16));
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc6918#section-3
//= type=test
//# This document formally deprecates the following ICMP message Types and
//# requests IANA to mark them as such in the corresponding registry
//# [IANA-ICMP]:
//#
//# o Alternate Host Address (Type 6)
//# o Information Request (Type 15)
//# o Information Reply (Type 16)
//# o Address Mask Request (Type 17)
//# o Address Mask Reply (Type 18)
//# o Traceroute (Type 30)
//# o Datagram Conversion Error (Type 31)
//# o Mobile Host Redirect (Type 32)
//# o IPv6 Where-Are-You (Type 33)
//# o IPv6 I-Am-Here (Type 34)
//# o Mobile Registration Request (Type 35)
//# o Mobile Registration Reply (Type 36)
//# o Domain Name Request (Type 37)
//# o Domain Name Reply (Type 38)
//# o SKIP (Type 39)
#[cfg(feature = "ipv4")]
#[test]
fn deprecated_icmpv4_types_are_rejected() {
    let tcp = tcp_pkt(false, OutgoingIpv4Options::default());
    for deprecated in [6u8, 15, 16, 17, 18, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39] {
        assert_eq!(decode_icmp_quote(&err_pkt(false, deprecated, 0, 0, &tcp)), Err(Error::ProtocolUnsupported));
    }
}
