use core::net::{IpAddr, Ipv6Addr};
use ntcp::{IpMetadata, OutgoingIpv4Options, Transmit};
use ntcp_ip_common::{Error, encode_udp as common_encode_udp, parse_udp, pseudo_header_checksum};
use ntcp_ip6::{
    Chain, Completeness, FRAGMENT_HEADER, Fragmenter, Header, PROTOCOL_TCP, PROTOCOL_UDP,
    UDP_HEADER, encode, encode_datagram, encode_routed, encode_udp, encode_udp_routed, header_len,
    parse, parse_fragment, quote_fragment_header, quote_header,
};

fn v6(s: &str) -> Ipv6Addr { s.parse().unwrap() }
fn tx(v6_flag: bool, len: usize) -> Transmit {
    Transmit {
        connection: None, tx_timestamp: None,
        ip: IpMetadata {
            source: if v6_flag { "2001:db8::1" } else { "192.0.2.1" }.parse().unwrap(),
            destination: if v6_flag { "2001:db8::2" } else { "192.0.2.2" }.parse().unwrap(),
        },
        len, hop_limit: 64, dscp: 37, ecn: 3, flow_label: 0, ipv4_options: OutgoingIpv4Options::default(), mark: 0,
    }
}
fn hdr(hop_limit: u8, dscp: u8, ecn: u8) -> Header { Header { ip: tx(true, 0).ip, hop_limit, dscp, ecn, flow_label: 0 } }
fn filled(len: usize) -> Vec<u8> { (0..len).map(|i| (i * 7 + 3) as u8).collect() }
fn udp_payload(ip: IpMetadata, plen: usize) -> Vec<u8> {
    let mut b = vec![0; 8 + plen];
    for (i, byte) in b[8..].iter_mut().enumerate() { *byte = (i * 13 + i / 241) as u8; }
    common_encode_udp(ip.source, ip.destination, 4000, 53, &mut b, plen).unwrap();
    b
}
fn fragment_and_reassemble(f: &Fragmenter, data: &[u8], limit: usize, mut check: impl FnMut(usize, usize, usize, &[u8])) -> Vec<Vec<u8>> {
    let (mut pkts, mut reb, mut off, hl) = (Vec::new(), Vec::new(), 0, f.header_len());
    while off < data.len() {
        let len = f.fragment_len(off, limit).unwrap();
        let mut p = vec![0xee; limit];
        let n = f.encode(&mut p, off, &data[off..off + len]).unwrap();
        p.truncate(n);
        check(pkts.len(), off, len, &p);
        reb.extend_from_slice(&p[hl..]);
        pkts.push(p);
        off += len;
    }
    assert_eq!(reb, data);
    pkts
}

#[test]
fn fullwidth_shared_bounds_and_malformed_frames() {
    let mut b = vec![0xa5; 40 + 65536];
    let len = encode(&mut b, tx(true, 65535)).unwrap();
    let p = parse(&b[..len]).unwrap();
    assert_eq!((p.payload.len(), p.ip, p.traffic_class, p.hop_limit, parse(&b[..len + 1]).unwrap_err()), (65535, tx(true, 0).ip, (37 << 2) | 3, 64, Error::Length));
    for cut in [0, 1, 39, 40, len - 1] { assert!(parse(&b[..cut]).is_err()); }
    let before = b.clone();
    for size in [65536, usize::MAX] { assert!(encode(&mut b, tx(true, size)).is_err() && b == before); }
    for (dscp, ecn, hop) in [(64, 0, 1), (0, 4, 1)] {
        let mut t = tx(true, 20); (t.dscp, t.ecn, t.hop_limit) = (dscp, ecn, hop);
        assert!(encode(&mut b, t).is_err() && b == before);
    }
    let mut b = [0; 60];
    let n = encode(&mut b, tx(true, 20)).unwrap();
    for cut in [0, 1, 39] { assert!(ntcp_ip6::ipv6_bounds(&b[..cut]).is_err() && quote_header(&b[..cut]).is_err()); }
    assert!(ntcp_ip6::ipv6_bounds(&b[..n]).is_ok() && quote_header(&b[..40]).is_ok());
    let before = b;
    assert_eq!(encode(&mut b, tx(false, 20)), Err(Error::Version));
    assert_eq!(b, before);
    for next in [0, 43, 60] {
        b[6] = next;
        assert_eq!((parse(&b).unwrap_err(), Chain::receive(&b).unwrap_err()), (Error::ExtensionsUnsupported, ntcp_ip6::Fault::MisplacedHopByHop { pointer: 40 }));
    }
    for next in [50, 51, 135, 139, 140] {
        b[6] = next;
        let p = parse(&b).unwrap();
        assert_eq!((p.protocol, p.payload.len(), p.base_layout()), (next, 20, false));
    }
    b[6] = 6; assert!(parse(&b).unwrap().base_layout());
    (b[6], b[40]) = (44, 6); assert_eq!(parse(&b).unwrap_err(), Error::FragmentationUnsupported);
    b[4..6].fill(0); assert_eq!((parse(&b).unwrap_err(), parse(&b[..40]).unwrap_err()), (Error::Length, Error::Length));

    for (tcp_hdr, data) in [(20, 1), (32, 17), (60, 1460), (20, 65000)] {
        let t = tx(true, tcp_hdr + data);
        let (mut full, mut res) = (vec![0xa5; 40 + t.len], vec![0xa5; 40 + tcp_hdr]);
        let (total, stored) = (encode(&mut full, t).unwrap(), ntcp_ip6::encode_shared_header(&mut res, t, tcp_hdr).unwrap());
        assert_eq!((stored, &res[..], ntcp_ip6::ipv6_bounds(&res).unwrap(), stored + data), (res.len(), &full[..stored], total, total));
    }
    for bad in [0, 19, 21, 61, usize::MAX] {
        let mut buf = [0xa5; 100];
        assert!(ntcp_ip6::encode_shared_header(&mut buf, tx(true, 100), bad).is_err() && buf == [0xa5; 100]);
    }
}

//= https://www.rfc-editor.org/rfc/rfc8085#section-3.4
//= type=test
//# Applications SHOULD enable UDP checksums [RFC1122].
//= https://www.rfc-editor.org/rfc/rfc8085#section-3.4
//= type=test
//# When UDP is used over IPv6, the UDP checksum is relied upon to protect both
//# the IPv6 and UDP headers from corruption (because IPv6 lacks a checksum)
//# and MUST be used as specified in [RFC2460].
#[test]
fn protocol_neutral_and_udp_codec() {
    let h = hdr(64, 37, 3);
    for len in [1, 20, 1440] {
        let mut b = filled(40 + len);
        assert_eq!(encode_datagram(&mut b, h, PROTOCOL_TCP, len), Ok(40 + len));
        let p = parse(&b).unwrap();
        assert_eq!((p.protocol, p.payload.len(), p.ip), (PROTOCOL_TCP, len, h.ip));
    }
    let mut b = filled(100);
    assert_eq!(encode_datagram(&mut b, h, 59, 0), Ok(40));
    assert_eq!(parse(&b[..40]).unwrap().protocol, 59);
    let before = b.clone();
    for next in [0, 43, 44, 50, 51, 60, 135, 139, 140] { assert_eq!(encode_datagram(&mut b, h, next, 8), Err(Error::Invalid)); }
    assert_eq!(encode_datagram(&mut b, h, 17, 65536), Err(Error::Invalid));
    assert_eq!(b, before);

    for plen in [0, 1, 2, 3, 512, 1452] {
        let (mut b, pay) = (vec![0; 48 + plen], filled(plen));
        b[48..].copy_from_slice(&pay);
        assert_eq!(encode_udp(&mut b, h, 5353, 7, plen), Ok(b.len()));
        let p = parse(&b).unwrap();
        let u = parse_udp(p.ip.source, p.ip.destination, p.payload).unwrap();
        assert_eq!((p.protocol, p.ip, u.source_port, u.destination_port, u.payload, u.checksum.is_some_and(|s| s != 0)), (17, h.ip, 5353, 7, &pay[..], true));
        if plen <= 3 { for i in 0..p.payload.len() { let mut bad = p.payload.to_vec(); bad[i] ^= 0x10; assert!(parse_udp(p.ip.source, p.ip.destination, &bad).is_err()); } }
        assert_eq!(parse_udp(p.ip.source, v6("2001:db8::3").into(), p.payload).unwrap_err(), Error::Checksum);
    }
    let mut b = vec![0; 50];
    encode_udp(&mut b, h, 1, 2, 2).unwrap();
    let sum = [b[46], b[47]];
    let mut b = vec![0; 50]; b[48..50].copy_from_slice(&sum);
    encode_udp(&mut b, h, 1, 2, 2).unwrap();
    let mut zeroed = b[40..].to_vec(); zeroed[6..8].fill(0);
    assert_eq!((&b[46..48], pseudo_header_checksum(h.ip.source, h.ip.destination, 17, &zeroed), parse_udp(h.ip.source, h.ip.destination, &b[40..]).unwrap().checksum, parse_udp(h.ip.source, h.ip.destination, &zeroed).unwrap_err()), (&[0xff, 0xff][..], Ok(0), Some(0xffff), Error::Checksum));

    let mut b = vec![0; 58];
    let n = encode_udp(&mut b, h, 0, 9, 10).unwrap();
    let dg = b[40..n].to_vec();
    assert_eq!(parse_udp(h.ip.source, h.ip.destination, &dg).unwrap().source_port, 0);
    for cut in 0..8 { assert_eq!(parse_udp(h.ip.source, h.ip.destination, &dg[..cut]).unwrap_err(), Error::Truncated); }
    for cut in 8..dg.len() { assert_eq!(parse_udp(h.ip.source, h.ip.destination, &dg[..cut]).unwrap_err(), Error::Length); }
    let before = b.clone();
    let mixed = Header { ip: IpMetadata { source: "192.0.2.1".parse().unwrap(), destination: h.ip.destination }, ..h };
    for (hdr_in, dp, plen, err) in [(h, 0, 10, Error::Invalid), (h, 2, 11, Error::Length), (mixed, 2, 10, Error::Version)] {
        assert_eq!(encode_udp(&mut b, hdr_in, 1, dp, plen), Err(err));
    }
    assert_eq!(b, before);
    let mut big = vec![0; 65575];
    assert_eq!(encode_udp(&mut big, h, 1, 2, 65527), Ok(65575));
    assert_eq!((parse_udp(h.ip.source, h.ip.destination, &big[40..]).unwrap().payload.len(), encode_udp(&mut vec![0; 65584], h, 1, 2, 65528)), (65527, Err(Error::Length)));
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
//= type=test
//# For IPv6, the pseudo-header is defined in Section 8.1 of RFC 8200
//# [13] and contains the IPv6 Source Address and Destination Address,
//# an Upper-Layer Packet Length (a 32-bit value otherwise equivalent
//# to TCP Length in the IPv4 pseudo-header), three bytes of zero
//# padding, and a Next Header value, which differs from the IPv6
//# header value if there are extension headers present between IPv6
//# and TCP.
#[test]
fn fragmentation_opacity_and_srh() {
    let h = hdr(3, 10, 1);
    let data = udp_payload(h.ip, 3000);
    let f = Fragmenter::new(h, PROTOCOL_UDP, 0x8765_4321, data.len()).unwrap();
    let pkts = fragment_and_reassemble(&f, &data, 1280, |i, off, _, pkt| {
        assert_eq!((pkt[6], usize::from(u16::from_be_bytes([pkt[4], pkt[5]])), pkt[40], pkt[41], pkt[43] & 6, &pkt[44..48]), (44, pkt.len() - 40, 17, 0, 0, &0x8765_4321u32.to_be_bytes()[..]));
        let p = parse_fragment(pkt).unwrap();
        let fr = p.fragment.unwrap();
        assert_eq!((fr.identification, fr.next_header, fr.more_fragments, usize::from(fr.offset), p.header, p.traffic_class, p.hop_limit, p.ip, p.base_layout()), (0x8765_4321, 17, i < 2, off, &pkt[..48], (10 << 2) | 1, 3, h.ip, true));
        assert_eq!((parse(pkt).unwrap_err(), quote_header(pkt).unwrap_err()), (Error::FragmentationUnsupported, Error::FragmentationUnsupported));
        let (qip, chain) = quote_fragment_header(pkt).unwrap();
        let q = chain.fragment().unwrap();
        assert_eq!((qip, chain.header_len(), chain.declared_len(), chain.protocol(), q.next_header, q.identification, q.more_fragments, q.fragment_offset, q.offset, q.selector, q.data()), (h.ip, 48, pkt.len(), 17, fr.next_header, fr.identification, fr.more_fragments, fr.offset, 40, 6, 48));
    });
    assert_eq!(pkts.iter().map(Vec::len).collect::<Vec<_>>(), [1280, 1280, 48 + 3008 - 2 * 1232]);
    assert!(parse_udp(h.ip.source, h.ip.destination, &data).is_ok());
    let mut whole = vec![0; 64];
    let n = encode_datagram(&mut whole, h, 253, 16).unwrap();
    let pw = parse_fragment(&whole[..n]).unwrap();
    assert_eq!((pw.fragment, pw.protocol, pw.payload.len(), pw.header.len()), (None, 253, 16, 40));

    let d64 = udp_payload(h.ip, 64);
    let ps = fragment_and_reassemble(&Fragmenter::new(h, 17, 9, d64.len()).unwrap(), &d64, 96, |_, _, _, _| {});
    for pkt in &ps {
        let exp = parse_fragment(pkt).unwrap().fragment;
        let mut r = pkt.clone(); (r[41], r[43]) = (0xff, r[43] | 6);
        let p = parse_fragment(&r).unwrap();
        assert_eq!((p.fragment, p.payload), (exp, &pkt[48..]));
    }
    for next in [0, 43, 44, 50, 60, 59, 253] {
        let (mut later, mut first) = (ps[1].clone(), ps[0].clone());
        (later[40], first[40]) = (next, next);
        let p = parse_fragment(&later).unwrap();
        assert_eq!((p.protocol, p.fragment.unwrap().next_header, p.chain.completeness(), p.chain.header_len(), p.base_layout(), quote_fragment_header(&later).is_ok()), (next, next, Completeness::LaterFragment, 48, true, true));
        match next {
            0 => assert_eq!((Chain::receive(&first).unwrap_err(), parse_fragment(&first).unwrap_err()), (ntcp_ip6::Fault::MisplacedHopByHop { pointer: 40 }, Error::ExtensionsUnsupported)),
            43 | 60 => assert_eq!((Chain::receive(&first).unwrap_err(), parse_fragment(&first).unwrap_err(), quote_fragment_header(&first).unwrap_err()), (ntcp_ip6::Fault::IncompleteChain, Error::Length, Error::Length)),
            _ => { let p = parse_fragment(&first).unwrap(); assert_eq!((p.protocol, p.chain.protocol(), p.base_layout()), (next, if next == 44 { first[48] } else { next }, !matches!(next, 44 | 50))); }
        }
    }
    let (mut atomic, mut short, mut ver) = (ps[0].clone(), ps[0][..48].to_vec(), ps[0].clone());
    atomic[43] &= !1; short[4..6].copy_from_slice(&7u16.to_be_bytes()); ver[0] = 0x40;
    let afr = parse_fragment(&atomic).unwrap().fragment.unwrap();
    assert_eq!((afr.offset, afr.more_fragments, parse_fragment(&ps[0][..44]).unwrap_err(), Chain::receive(&ps[0][..44]).unwrap_err(), quote_fragment_header(&ps[0][..47]).unwrap_err(), parse_fragment(&ps[0][..ps[0].len() - 1]).unwrap_err(), parse_fragment(&short).unwrap_err(), parse_fragment(&ver).unwrap_err()), (0, false, Error::Length, ntcp_ip6::Fault::Truncated, Error::Truncated, Error::Length, Error::Length, Error::Version));

    let (d100, mut pkt) = (udp_payload(h.ip, 100), [0; 200]);
    let f1 = Fragmenter::new(h, 17, 1, d100.len()).unwrap();
    assert_eq!((f1.fragment_len(0, 200), f1.fragment_len(104, 200), f1.fragment_len(0, 55), f1.fragment_len(0, 56), f1.fragment_len(4, 100)), (Err(Error::Invalid), Ok(4), Err(Error::Length), Ok(8), Err(Error::Invalid)));
    for (off, s) in [(0, &d100[..]), (0, &d100[..0]), (0, &d100[..12]), (4, &d100[4..12]), (104, &d100[96..104])] { assert_eq!(f1.encode(&mut pkt, off, s), Err(Error::Invalid)); }
    assert_eq!(f1.encode(&mut pkt[..55], 0, &d100[..8]), Err(Error::Length));
    assert_eq!(f1.encode(&mut pkt, 104, &d100[104..]), Ok(52));
    for next in [0, 43, 44, 50, 51, 60, 135, 139, 140] { assert_eq!(Fragmenter::new(h, next, 1, 100).unwrap_err(), Error::Invalid); }
    let mixed = Header { ip: IpMetadata { source: "192.0.2.1".parse().unwrap(), destination: h.ip.destination }, ..h };
    let f0 = Fragmenter::new(Header { hop_limit: 0, ..h }, 17, 1, d100.len()).unwrap();
    let mut pkt0 = [0u8; 64];
    let n0 = f0.encode(&mut pkt0, 0, &d100[..8]).unwrap();
    assert_eq!((Fragmenter::new(h, 17, 1, 65536).unwrap_err(), Fragmenter::new(mixed, 17, 1, 100).unwrap_err(), parse_fragment(&pkt0[..n0]).unwrap().hop_limit, FRAGMENT_HEADER), (Error::Length, Error::Version, 0, 8));

    // Segment Routing Header
    let (src, fin) = (v6("2001:db8:1::1"), v6("2001:db8:d::9"));
    let sr_hdr = Header { ip: IpMetadata { source: src.into(), destination: fin.into() }, hop_limit: 64, dscp: 10, ecn: 0, flow_label: 0 };
    let segs = [v6("2001:db8:5::1"), v6("2001:db8:6::1"), v6("2001:db8:7::1")];
    let exp_srh = |next: u8| {
        let mut s = vec![next, 8, 4, 3, 3, 0, 0, 0];
        for a in [fin, segs[2], segs[1], segs[0]] { s.extend_from_slice(&a.octets()); }
        s
    };
    let sh = header_len(&segs).unwrap();
    let mut sp = vec![0xee; sh + UDP_HEADER + 14];
    sp[sh + 8..].copy_from_slice(b"segment routed");
    let slen = encode_udp_routed(&mut sp, sr_hdr, &segs, 4000, 53, 14).unwrap();
    assert_eq!((sh, slen, sp[0] >> 4, usize::from(u16::from_be_bytes([sp[4], sp[5]])), sp[6], &sp[8..24], &sp[24..40], &sp[40..sh]), (112, sp.len(), 6, slen - 40, 43, &src.octets()[..], &segs[0].octets()[..], &exp_srh(17)[..]));
    assert_eq!((parse_udp(src.into(), fin.into(), &sp[sh..]).unwrap().payload, parse_udp(src.into(), segs[0].into(), &sp[sh..]).is_err()), (&b"segment routed"[..], true));
    let sc = Chain::quote(&sp).unwrap();
    assert_eq!((sc.header_len(), sc.protocol(), sc.destination(), sc.final_destination(), sc.completeness()), (sh, 17, segs[0], Some(fin), Completeness::Complete));
    let mut p = vec![0; 200];
    assert_eq!((header_len(&segs[..1]).unwrap(), encode_routed(&mut p, sr_hdr, &segs[..1], 59, 0).unwrap()), (80, 80));
    assert_eq!((header_len(&[]).unwrap(), encode_routed(&mut p, sr_hdr, &[], 59, 0).unwrap()), (40, 40));
    assert_eq!((p[6], &p[24..40]), (59, &fin.octets()[..]));
    let list: Vec<_> = (0..=126u16).map(|i| Ipv6Addr::new(0x2001, 0xdb8, 0x100, i, 0, 0, 0, 1)).collect();
    let max_h = header_len(&list[..126]).unwrap();
    let mut max_p = vec![0; max_h];
    encode_routed(&mut max_p, sr_hdr, &list[..126], 59, 0).unwrap();
    assert_eq!((max_p[41], max_p[43], max_p[44], Chain::quote(&max_p).unwrap().final_destination()), (254, 126, 126, Some(fin)));
    assert!(header_len(&list).is_err() && encode_routed(&mut max_p, sr_hdr, &list[..126], 44, 0).is_err() && encode_routed(&mut vec![0; max_h - 1], sr_hdr, &list[..126], 59, 0).is_err());

    let sdata = udp_payload(sr_hdr.ip, 3000);
    let sf = Fragmenter::routed(sr_hdr, &segs, 17, 0x1234_5678, sdata.len()).unwrap();
    assert_eq!(sf.header_len(), sh + 8);
    fragment_and_reassemble(&sf, &sdata, 1280, |_, off, n, fp| {
        let fr = &fp[sh..sh + 8];
        let field = u16::from_be_bytes([fr[2], fr[3]]);
        assert_eq!((fp[6], &fp[24..40], &fp[40..sh], fr[0], usize::from(field & !7), field & 1 == 1, &fr[4..8], Chain::quote(fp).unwrap().fragment().unwrap().fragment_offset as usize), (43, &segs[0].octets()[..], &exp_srh(44)[..], 17, off, off + n < sdata.len(), &0x1234_5678u32.to_be_bytes()[..], off));
    });
    assert_eq!(parse_udp(IpAddr::V6(src), IpAddr::V6(fin), &sdata).unwrap().payload, &sdata[8..]);
    assert!(sf.fragment_len(0, sh + 15).is_err() && Fragmenter::routed(sr_hdr, &segs, 17, 1, 65535 - 72).is_ok() && Fragmenter::routed(sr_hdr, &segs, 17, 1, 65535 - 71).is_err());

    let mut tcp = [0u8; 60];
    let tlen = ntcp::wire::encode(sr_hdr.ip, ntcp::wire::Header { source_port: 1000, destination_port: 80, sequence: 7, acknowledgment: 9, flags: ntcp::wire::ACK, ae: false, window: 512, urgent_pointer: 0 }, &[], b"routed tcp", &mut tcp).unwrap();
    let ttx = Transmit { connection: None, tx_timestamp: None, ip: sr_hdr.ip, len: tlen, hop_limit: 64, dscp: 10, ecn: 0, flow_label: 0, ipv4_options: Default::default(), mark: 0 };
    let (mut tp, mut shared, mut base, mut plain) = (vec![0; sh + tlen], vec![0; sh + 20], vec![0; 40 + tlen], vec![0; 40 + tlen]);
    tp[sh..].copy_from_slice(&tcp[..tlen]); shared[sh..].copy_from_slice(&tcp[..20]); base[40..].copy_from_slice(&tcp[..tlen]); plain[40..].copy_from_slice(&tcp[..tlen]);
    assert_eq!(ntcp_ip6::encode_tcp_routed(&mut tp, ttx, &segs, tlen), Ok(sh + tlen));
    assert_eq!((&tp[40..sh], quote_header(&tp).unwrap(), ntcp::wire::parse(sr_hdr.ip, &tp[sh..]).is_ok()), (&exp_srh(6)[..], (sr_hdr.ip, sh, sh + tlen, 6), true));
    assert_eq!(ntcp_ip6::encode_tcp_routed(&mut shared, ttx, &segs, 20), Ok(sh + 20));
    assert_eq!(&shared[..sh], &tp[..sh]);
    assert!(ntcp_ip6::encode_tcp_routed(&mut shared, ttx, &segs, 21).is_err());
    ntcp_ip6::encode_tcp_routed(&mut base, ttx, &[], tlen).unwrap();
    encode(&mut plain, ttx).unwrap();
    assert_eq!(base, plain);
}

//= https://www.rfc-editor.org/rfc/rfc8200#section-3
//= type=test
//# Version 4-bit Internet Protocol version number = 6.
//= https://www.rfc-editor.org/rfc/rfc8200#section-3
//= type=test
//# Traffic Class 8-bit Traffic Class field. See Section 7.
//= https://www.rfc-editor.org/rfc/rfc8200#section-3
//= type=test
//# Flow Label 20-bit flow label. See Section 6.
//= https://www.rfc-editor.org/rfc/rfc8200#section-3
//= type=test
//# Source Address 128-bit address of the originator of the packet. See
//# [RFC4291].
//= https://www.rfc-editor.org/rfc/rfc8200#section-3
//= type=test
//# Destination Address 128-bit address of the intended recipient of the
//# packet (possibly not the ultimate recipient, if a Routing header is
//# present). See [RFC4291] and Section 4.4.
//= https://www.rfc-editor.org/rfc/rfc8200#section-3
//= type=test
//# Next Header 8-bit selector. Identifies the type of header immediately
//# following the IPv6 header. Uses the same values as the IPv4 Protocol
//# field [IANA-PN].
#[test]
fn base_header_fields_and_checked_quotes() {
    let mut t = tx(true, 20);
    let (src, dst) = (v6("2001:db8:1234:5678:9abc:def0:1357:2468"), v6("fedc:ba98:7654:3210:ffff:eeee:dddd:cccc"));
    t.ip = IpMetadata { source: src.into(), destination: dst.into() };
    let mut b = [0xa5; 60];
    for class in [0u8, 1, 0x2b, 0xaa, 0xff] {
        (t.dscp, t.ecn) = (class >> 2, class & 3);
        assert_eq!(encode(&mut b, t), Ok(60));
        assert_eq!((b[0] >> 4, (b[0] << 4) | (b[1] >> 4), &b[1..4], b[6], &b[8..24], &b[24..40]), (6, class, &[class << 4, 0, 0][..], 6, &src.octets()[..], &dst.octets()[..]));
        let p = parse(&b).unwrap();
        assert_eq!((p.ip, p.traffic_class, p.protocol, p.payload, quote_header(&b[..40]).unwrap()), (t.ip, class, 6, &[0xa5; 20][..], (t.ip, 40, 60, 6)));
        b[1] |= 0x0f; b[2..4].fill(0xff);
        assert_eq!((parse(&b).unwrap().traffic_class, parse(&b).unwrap().ip), (class, t.ip));
    }
    for ver in (0..16).filter(|&v| v != 6) {
        b[0] = (ver << 4) | 0x0f;
        assert_eq!((parse(&b).unwrap_err(), quote_header(&b[..40]).unwrap_err()), (Error::Version, Error::Version));
    }
    b[0] = 0x6f;
    for proto in [0u8, 6, 17, 43, 44, 58, 59, 60, 253, 255] {
        b[6] = proto;
        match proto {
            44 => assert_eq!((parse(&b).unwrap_err(), quote_header(&b).unwrap_err()), (Error::FragmentationUnsupported, Error::FragmentationUnsupported)),
            0 | 43 | 60 => assert_eq!((parse(&b).unwrap_err(), quote_header(&b).unwrap_err()), (Error::Length, Error::Length)),
            _ => assert_eq!((parse(&b).unwrap().protocol, quote_header(&b[..40]).unwrap()), (proto, (t.ip, 40, 60, proto))),
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc8200#section-3
//= type=test
//= reason=This destination codec preserves all Hop Limit values, including zero, while checking structure and declared length. Forwarding and decrement rules remain outside the existing endpoint scope; originating parameter policy is unchanged.
//# Hop Limit 8-bit unsigned integer. Decremented by 1 by each node that
//# forwards the packet. When forwarding, the packet is discarded if Hop
//# Limit was zero when received or is decremented to zero. A node that is
//# the destination of a packet should not discard a packet with Hop Limit
//# equal to zero; it should process the packet normally.
#[test]
fn destination_hop_limit_zero_is_processed_normally() {
    let mut b = [0xa5; 60];
    b[..8].copy_from_slice(&[0x69, 0x70, 0, 0, 0, 20, 6, 0]);
    b[8..24].copy_from_slice(&v6("2001:db8::1").octets());
    b[24..40].copy_from_slice(&v6("2001:db8::2").octets());
    let mut t = tx(true, 20);
    for hop in [0, 1, 64, 255] {
        b[7] = hop;
        let p = parse(&b).unwrap();
        assert_eq!((p.hop_limit, p.ip, p.traffic_class, p.protocol, p.payload, quote_header(&b[..40]).unwrap(), parse(&b[..39]).unwrap_err(), parse(&b[..59]).unwrap_err()), (hop, t.ip, 0x97, 6, &[0xa5; 20][..], (t.ip, 40, 60, 6), Error::Truncated, Error::Length));
    }
    for hop in [0, 1, 64, 255] { t.hop_limit = hop; encode(&mut b, t).unwrap(); assert_eq!((b[7], parse(&b).unwrap().hop_limit), (hop, hop)); }
}

//= https://www.rfc-editor.org/rfc/rfc8200#section-3
//= type=test
//= reason=Declared packet length is 40 plus the full unsigned 16-bit field, including zero, and bounds every extension header, which is counted inside it; complete frames require exact bounds and checked quotes retain the original length when truncated. Jumbo Payload options remain unsupported and are refused as unrecognized options.
//# Payload Length 16-bit unsigned integer. Length of the IPv6 payload,
//# i.e., the rest of the packet following this IPv6 header, in octets.
//# (Note that any extension headers (see Section 4) present are considered
//# part of the payload, i.e., included in the length count.)
//= https://www.rfc-editor.org/rfc/rfc8200#section-4.7
//= type=test
//= reason=Selector 59 in the base header or any traversed extension header ends the chain after exact declared-bound checks: no transport payload is exposed and the borrowed input bytes and quoted length/protocol remain intact. Forwarding remains outside the existing endpoint scope.
//# The value 59 in the Next Header field of an IPv6 header or any
//# extension header indicates that there is nothing following that
//# header. If the Payload Length field of the IPv6 header indicates the
//# presence of octets past the end of a header whose Next Header field
//# contains 59, those octets must be ignored and passed on unchanged if
//# the packet is forwarded.
#[test]
fn payload_length_zero_and_no_next_header_boundaries() {
    for payload in [1, 20, 65535] {
        let (mut b, t) = (vec![0xa5; 40 + payload], tx(true, payload));
        assert_eq!(encode(&mut b, t), Ok(40 + payload));
        for proto in [6, 58, 59, 253] {
            b[6] = proto;
            let p = parse(&b).unwrap();
            assert_eq!((p.protocol, p.payload, quote_header(&b[..40]).unwrap(), parse(&b[..b.len() - 1]).unwrap_err()), (proto, if proto == 59 { &[][..] } else { &b[40..] }, (t.ip, 40, 40 + payload, proto), Error::Length));
            b.push(0); assert_eq!(parse(&b).unwrap_err(), Error::Length); b.pop();
        }
    }
    let mut b = [0; 40]; (b[0], b[7]) = (0x60, 64);
    for proto in [0u8, 6, 43, 44, 58, 59, 60, 253] {
        b[6] = proto;
        if matches!(proto, 0 | 43 | 44 | 60) {
            assert_eq!((parse(&b).unwrap_err(), quote_header(&b).unwrap_err(), Chain::receive(&b).unwrap_err()), (Error::Length, Error::Length, ntcp_ip6::Fault::Length { pointer: 4 }));
        } else {
            let p = parse(&b).unwrap();
            assert_eq!((p.protocol, p.payload.is_empty(), quote_header(&b).unwrap()), (proto, true, (p.ip, 40, 40, proto)));
        }
    }
    let mut jumbo = vec![0; 40 + 65536]; (jumbo[0], jumbo[7]) = (0x60, 64);
    jumbo[40..48].copy_from_slice(&[6, 0, 0xc2, 4, 0, 1, 0, 0]);
    assert_eq!((parse(&jumbo).unwrap_err(), quote_header(&jumbo[..48]).unwrap_err()), (Error::Length, Error::Length));
    jumbo[4..6].copy_from_slice(&8u16.to_be_bytes());
    assert_eq!((parse(&jumbo[..48]).unwrap_err(), Chain::receive(&jumbo[..48]).unwrap_err(), encode(&mut b, tx(true, 0))), (Error::Options, ntcp_ip6::Fault::Option { pointer: 42, action: ntcp_ip6::OptionAction::ReportUnlessMulticast }, Err(Error::Invalid)));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6437#section-2
//= type=test
//# The 20-bit Flow Label field in the IPv6 header [RFC2460] is used by a node to label packets of a flow. A Flow Label of zero is used to indicate packets that have not been labeled.
//= https://www.rfc-editor.org/rfc/rfc6437#section-3
//= type=test
//# A source node that does not otherwise set the flow label MUST set its value to zero.
fn ipv6_flow_label_encoding_bounds_fragments_srh_and_rx_ignore() {
    let wire_fl = |b: &[u8]| (u32::from(b[1] & 0x0f) << 16) | (u32::from(b[2]) << 8) | u32::from(b[3]);
    let (src, dst) = (v6("2001:db8:1::1"), v6("2001:db8:2::2"));
    let ip = IpMetadata { source: src.into(), destination: dst.into() };
    let segs = [v6("2001:db8:5::1"), v6("2001:db8:6::1")];
    let sh = header_len(&segs).unwrap();

    for (dscp, ecn) in [(0u8, 0u8), (18, 2), (46, 1), (63, 3)] {
        let class = (dscp << 2) | ecn;
        for fl in [0u32, 1, 0x0_0001, 0x1_2345, 0xa_bcde, 0xf_0000, ntcp_ip6::MAX_FLOW_LABEL] {
            let h = Header { ip, hop_limit: 64, dscp, ecn, flow_label: fl };
            let mut t = tx(true, 20);
            (t.ip, t.dscp, t.ecn, t.flow_label) = (ip, dscp, ecn, fl);

            // Plain TCP encode + write_plain_tcp_header + encode_datagram + encode_udp
            let mut pkt = [0x5au8; 60];
            assert_eq!(encode(&mut pkt, t), Ok(60));
            assert_eq!((pkt[0] >> 4, (pkt[0] << 4) | (pkt[1] >> 4), wire_fl(&pkt)), (6, class, fl));
            let p = parse(&pkt).unwrap();
            assert_eq!((p.traffic_class, p.ip, p.hop_limit, p.protocol), (class, ip, 64, PROTOCOL_TCP));

            let mut hdr_buf = [0xa5u8; 40];
            assert_eq!(ntcp_ip6::write_plain_tcp_header(&mut hdr_buf, h, 20), Ok(40));
            assert_eq!(&hdr_buf[..40], &pkt[..40]);

            let mut dg = [0x33u8; 56];
            assert_eq!(encode_datagram(&mut dg, h, 58, 16), Ok(56));
            assert_eq!((wire_fl(&dg), parse(&dg).unwrap().traffic_class), (fl, class));

            let mut upkt = [0u8; 64];
            assert_eq!(encode_udp(&mut upkt, h, 4000, 53, 16), Ok(64));
            assert_eq!((wire_fl(&upkt), parse(&upkt).unwrap().traffic_class), (fl, class));

            // SRH-routed TCP & datagram preserve flow label
            let mut rtcp = vec![0x5au8; sh + 20];
            assert_eq!(ntcp_ip6::encode_tcp_routed(&mut rtcp, t, &segs, 20), Ok(sh + 20));
            assert_eq!((wire_fl(&rtcp), (rtcp[0] << 4) | (rtcp[1] >> 4)), (fl, class));

            let mut rdg = vec![0x33u8; sh + 16];
            assert_eq!(encode_routed(&mut rdg, h, &segs, 58, 16), Ok(sh + 16));
            assert_eq!((wire_fl(&rdg), (rdg[0] << 4) | (rdg[1] >> 4)), (fl, class));

            // Plain & SRH fragments all carry identical 20-bit flow label
            let data = udp_payload(ip, 128);
            for use_srh in [false, true] {
                let s = if use_srh { &segs[..] } else { &[] };
                let f = Fragmenter::routed(h, s, PROTOCOL_UDP, 0x1357_9bdf, data.len()).unwrap();
                let limit = f.header_len() + 48;
                let frags = fragment_and_reassemble(&f, &data, limit, |_, _, _, fp| {
                    assert_eq!((wire_fl(fp), (fp[0] << 4) | (fp[1] >> 4)), (fl, class));
                });
                assert!(frags.len() >= 3);
            }

            // RX parsers ignore arbitrary peer flow label bits
            for rx_fl in [0u32, 0x5_4321, ntcp_ip6::MAX_FLOW_LABEL] {
                let mut rx = pkt;
                rx[1] = (rx[1] & 0xf0) | ((rx_fl >> 16) as u8 & 0x0f);
                rx[2] = (rx_fl >> 8) as u8;
                rx[3] = rx_fl as u8;
                let parsed = parse(&rx).unwrap();
                let plain = ntcp_ip6::PlainTcp6::parse(&rx).unwrap();
                assert_eq!((parsed.traffic_class, parsed.ip, parsed.payload), (class, ip, &pkt[40..]));
                assert_eq!((plain.traffic_class(), plain.ip(), plain.payload()), (class, ip, &pkt[40..]));
            }
        }
    }

    // Values > 0x000F_FFFF are rejected everywhere without mutating output buffers.
    for bad_fl in [0x0010_0000u32, 0x001f_ffff, u32::MAX] {
        let bad_h = Header { ip, hop_limit: 64, dscp: 10, ecn: 1, flow_label: bad_fl };
        let mut bad_t = tx(true, 20);
        (bad_t.ip, bad_t.flow_label) = (ip, bad_fl);
        let mut buf = [0xeeu8; 256];
        let before = buf;
        assert_eq!(encode(&mut buf, bad_t), Err(Error::Invalid));
        assert_eq!(ntcp_ip6::write_plain_tcp_header(&mut buf, bad_h, 20), Err(Error::Invalid));
        assert_eq!(encode_datagram(&mut buf, bad_h, 58, 16), Err(Error::Invalid));
        assert_eq!(encode_udp(&mut buf, bad_h, 4000, 53, 16), Err(Error::Invalid));
        assert_eq!(encode_routed(&mut buf, bad_h, &segs, 58, 16), Err(Error::Invalid));
        assert_eq!(ntcp_ip6::encode_tcp_routed(&mut buf, bad_t, &segs, 20), Err(Error::Invalid));
        assert_eq!(Fragmenter::new(bad_h, PROTOCOL_UDP, 1, 100).unwrap_err(), Error::Invalid);
        assert_eq!(Fragmenter::routed(bad_h, &segs, PROTOCOL_UDP, 1, 100).unwrap_err(), Error::Invalid);
        assert_eq!(buf, before);
    }
}

//= https://www.rfc-editor.org/rfc/rfc7112#section-5
//= type=test
//= reason=Verifies Fragmenter keeps the full unfragmentable IPv6 header chain (plain and SRH) plus complete TCP (20B/32B/60B), UDP (8B), and ICMPv6 (8B) upper-layer headers in fragment 0 and rejects split headers or invalid TCP data offsets without mutating output buffers.
//# When a host fragments an IPv6 datagram, it MUST include the entire IPv6
//# Header Chain in the First Fragment.
#[test]
fn rfc7112_tcp_fragmentation_keeps_full_tcp_header_in_first_fragment() {
    let (src, dst) = (v6("2001:db8:1::1"), v6("2001:db8:2::2"));
    let segs = [v6("2001:db8:5::1"), v6("2001:db8:6::1")];
    let ip = IpMetadata { source: src.into(), destination: dst.into() };
    let h = Header { ip, hop_limit: 64, dscp: 12, ecn: 2, flow_label: 0x1_2345 };

    // Build real TCP segments with 20B (no options), 32B (12B options), and 60B (max 40B options) headers.
    let opts_12 = [1u8, 1, 8, 10, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let mut opts_40 = [1u8; 40];
    opts_40[..12].copy_from_slice(&opts_12);
    let payload = filled(1500);

    for (opts, expected_tcp_hdr) in [(&[][..], 20usize), (&opts_12[..], 32), (&opts_40[..], 60)] {
        let mut tcp = vec![0u8; expected_tcp_hdr + payload.len()];
        let tlen = ntcp::wire::encode(
            ip,
            ntcp::wire::Header {
                source_port: 44321,
                destination_port: 443,
                sequence: 0x1020_3040,
                acknowledgment: 0x5060_7080,
                flags: ntcp::wire::ACK | ntcp::wire::PSH,
                ae: false,
                window: 32768,
                urgent_pointer: 0,
            },
            opts,
            &payload,
            &mut tcp,
        )
        .unwrap();
        tcp.truncate(tlen);
        assert_eq!(usize::from(tcp[12] >> 4) * 4, expected_tcp_hdr);

        for use_srh in [false, true] {
            let s = if use_srh { &segs[..] } else { &[] };
            let f = Fragmenter::routed(h, s, PROTOCOL_TCP, 0xdead_beef, tcp.len()).unwrap();
            let hl = f.header_len();

            // (a) Normal MTU (1280) and tight valid MTU put the entire unfragmentable header chain
            // plus the complete TCP header (including options) in fragment 1.
            let tight_first_data = expected_tcp_hdr.next_multiple_of(8);
            for limit in [1280usize, hl + tight_first_data] {
                let mut frags = Vec::new();
                let mut reassembled = Vec::new();
                let mut off = 0;
                while off < tcp.len() {
                    let len = f.fragment_len(off, limit).unwrap();
                    let mut p = vec![0xee; limit];
                    let n = f.encode(&mut p, off, &tcp[off..off + len]).unwrap();
                    p.truncate(n);
                    let quoted = Chain::quote(&p).unwrap();
                    assert_eq!(quoted.final_destination(), Some(dst));
                    assert_eq!(quoted.fragment().unwrap().fragment_offset as usize, off);
                    let mut arrived = p.clone();
                    if use_srh {
                        arrived[43] = 0;
                        arrived[24..40].copy_from_slice(&dst.octets());
                    }
                    let parsed = parse_fragment(&arrived).unwrap();
                    let fr = parsed.fragment.unwrap();
                    assert_eq!(fr.next_header, PROTOCOL_TCP);
                    if off == 0 {
                        assert!(fr.more_fragments);
                        assert!(parsed.payload.len() >= expected_tcp_hdr);
                        assert_eq!(usize::from(parsed.payload[12] >> 4) * 4, expected_tcp_hdr);
                        assert_eq!(&parsed.payload[..expected_tcp_hdr], &tcp[..expected_tcp_hdr]);
                    }
                    reassembled.extend_from_slice(parsed.payload);
                    frags.push(p);
                    off += len;
                }
                assert!(frags.len() >= 2);
                assert_eq!(reassembled, tcp);
                let parsed_tcp = ntcp::wire::parse(ip, &reassembled).unwrap();
                assert_eq!(parsed_tcp.payload, payload.as_slice());
            }

            // (b) Tiny MTU that would split the base 20B TCP header is rejected by fragment_len,
            // while non-initial fragments still allow 8-byte chunks.
            for tiny in [hl, hl + 7, hl + 8, hl + 16, hl + 23] {
                assert_eq!(f.fragment_len(0, tiny), Err(Error::Length));
            }
            assert_eq!(f.fragment_len(0, hl + 24), Ok(24));
            assert_eq!(f.fragment_len(24, hl + 8), Ok(8));

            // (c) Any first fragment shorter than the actual TCP header (including options) is rejected
            // by encode without mutating the output buffer.
            let mut pkt = vec![0xa5u8; hl + 64];
            let untouched = pkt.clone();
            let mut cut = 8;
            while cut < expected_tcp_hdr {
                assert_eq!(f.encode(&mut pkt, 0, &tcp[..cut]), Err(Error::Length));
                assert_eq!(pkt, untouched);
                cut += 8;
            }
        }
    }

    // Malformed TCP data offset (< 5) in first fragment is rejected as Invalid.
    let mut bad_tcp = vec![0u8; 64];
    bad_tcp[12] = 4 << 4;
    let f_bad = Fragmenter::new(h, PROTOCOL_TCP, 7, bad_tcp.len()).unwrap();
    let mut out = [0xa5u8; 128];
    assert_eq!(f_bad.encode(&mut out, 0, &bad_tcp[..24]), Err(Error::Invalid));
    assert_eq!(out, [0xa5u8; 128]);

    // UDP (17) and ICMPv6 (58) also require their complete 8-byte upper-layer header in fragment 0.
    for proto in [PROTOCOL_UDP, 58u8] {
        for use_srh in [false, true] {
            let s = if use_srh { &segs[..] } else { &[] };
            let f = Fragmenter::routed(h, s, proto, 0xfeed_face, 64).unwrap();
            let hl = f.header_len();
            assert_eq!(f.fragment_len(0, hl + 7), Err(Error::Length));
            assert_eq!(f.fragment_len(0, hl + 8), Ok(8));
            let mut pkt = vec![0xa5u8; hl + 8];
            let n = f.encode(&mut pkt, 0, &[0x11; 8]).unwrap();
            assert_eq!(n, hl + 8);
        }
    }
}

#[test]
fn fragment_len_rejects_non_fragmenting_first_fragment() {
    let h = hdr(64, 0, 0);
    let f_short = Fragmenter::new(h, PROTOCOL_UDP, 1, 4).unwrap();
    let hl = f_short.header_len();
    assert_eq!(f_short.fragment_len(0, hl + 4), Err(Error::Invalid));
    assert_eq!(f_short.fragment_len(0, hl + 128), Err(Error::Invalid));

    // A non-zero offset whose remainder fits in `room` is a valid final fragment.
    let f_multi = Fragmenter::new(h, PROTOCOL_UDP, 2, 16).unwrap();
    assert_eq!(f_multi.fragment_len(0, hl + 16), Err(Error::Invalid));
    assert_eq!(f_multi.fragment_len(0, hl + 8), Ok(8));
    assert_eq!(f_multi.fragment_len(8, hl + 8), Ok(8));
    assert_eq!(f_multi.fragment_len(8, hl + 64), Ok(8));
}
