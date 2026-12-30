use core::net::{IpAddr, Ipv4Addr};
use ntcp::{EncodedIpv4Options, IpMetadata, OutgoingIpv4Options, SourceRoute, TimestampRequest, Transmit};
use ntcp_ip::{
    Fragmenter, Header, IPV4_HEADER, PROTOCOL_TCP, PROTOCOL_UDP, UDP_HEADER, encode,
    encode_datagram, encode_datagram_with_options, encode_udp, final_destination, parse,
    parse_fragment, quote_fragment_header, quote_header,
};
use ntcp_ip_common::{Error, checksum, encode_udp as common_encode_udp, parse_udp, pseudo_header_checksum};

fn addr(n: u8) -> Ipv4Addr { Ipv4Addr::new(192, 0, 2, n) }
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
fn hdr(opts: OutgoingIpv4Options) -> Header { Header { ip: tx(false, 0).ip, hop_limit: 9, dscp: 46, ecn: 2, ipv4_options: opts } }
fn seal(b: &mut [u8]) {
    b[10..12].fill(0);
    let sum = checksum(&b[..usize::from(b[0] & 15) * 4]);
    b[10..12].copy_from_slice(&sum.to_be_bytes());
}
fn filled(len: usize) -> Vec<u8> { (0..len).map(|i| (i * 7 + 3) as u8).collect() }
fn udp_payload(plen: usize) -> Vec<u8> {
    let mut b = vec![0; 8 + plen];
    for (i, byte) in b[8..].iter_mut().enumerate() { *byte = (i * 7 + i / 251) as u8; }
    common_encode_udp(addr(1).into(), addr(2).into(), 4000, 53, &mut b, plen).unwrap();
    b
}
fn fragment_and_reassemble(f: &Fragmenter, data: &[u8], limit: usize, mut check: impl FnMut(usize, usize, usize, &[u8])) -> Vec<Vec<u8>> {
    let (mut pkts, mut reb, mut off) = (Vec::new(), vec![0; data.len()], 0);
    while off < data.len() {
        let len = f.fragment_len(off, limit).unwrap();
        let mut p = vec![0xee; limit + 1];
        let n = f.encode(&mut p, off, &data[off..off + len]).unwrap();
        p.truncate(n);
        let hl = usize::from(p[0] & 15) * 4;
        check(pkts.len(), off, hl, &p);
        reb[off..off + p.len() - hl].copy_from_slice(&p[hl..]);
        pkts.push(p);
        off += len;
    }
    assert_eq!(reb, data);
    pkts
}

#[test]
fn received_egress_bounds_and_wrong_family() {
    let mut b = [0; 60];
    let len = encode(&mut b, tx(false, 20), 0).unwrap();
    let good = b;
    for cut in [0, 1, 19] {
        assert!(ntcp_ip::ipv4_bounds(&good[..cut]).is_err() && quote_header(&good[..cut]).is_err() && ntcp_ip::parse_received(&good[..cut], false).is_err() && ntcp_ip::ipv4_received_bounds(&good[..cut]).is_err() && ntcp_ip::egress_header(&good[..cut]).is_err());
    }
    assert!(ntcp_ip::ipv4_bounds(&good[..len]).is_ok() && quote_header(&good[..20]).is_ok());
    assert_eq!(encode(&mut b, tx(true, 20), 0), Err(Error::Version));
    assert_eq!(b, good);
    b[11] ^= 0x40;
    assert_eq!((parse(&b[..len], false).unwrap_err(), parse_fragment(&b[..len], false).unwrap_err(), ntcp_ip::ipv4_fragment_bounds(&b[..len]).unwrap_err(), quote_header(&b[..len]).unwrap_err()), (Error::Checksum, Error::Checksum, Error::Checksum, Error::Checksum));
    let (p, q) = (ntcp_ip::parse_received(&b[..len], false).unwrap(), parse(&good[..len], false).unwrap());
    assert_eq!((p.ip, p.protocol, p.payload, ntcp_ip::ipv4_received_bounds(&b[..len]).unwrap(), ntcp_ip::egress_header(&b[..len]).unwrap(), ntcp_ip::parse_received(&b[..len + 1], false).unwrap_err()), (q.ip, q.protocol, q.payload, ntcp_ip::ipv4_fragment_bounds(&good[..len]).unwrap(), quote_header(&good[..len]).unwrap(), Error::Length));
    let frag = Error::FragmentationUnsupported;
    for (at, val, atomic, rec) in [(0, 0x65, Error::Version, Some(Error::Version)), (0, 0x44, Error::Length, Some(Error::Length)), (6, 0xc0, Error::Invalid, Some(Error::Invalid)), (6, 0x20, frag, None)] {
        let mut bad = b;
        bad[at] = val;
        assert_eq!((ntcp_ip::parse_received(&bad[..len], false).unwrap_err(), ntcp_ip::egress_header(&bad[..len]).unwrap_err(), ntcp_ip::ipv4_received_bounds(&bad[..len]).err()), (atomic, atomic, rec));
    }
}

#[test]
fn fragmentation_options_flags_and_errors() {
    let data = udp_payload(3000);
    let f = Fragmenter::new(hdr(Default::default()), PROTOCOL_UDP, 0xbeef, data.len(), 0).unwrap();
    let pkts = fragment_and_reassemble(&f, &data, 1280, |i, off, _, pkt| {
        let p = parse_fragment(pkt, false).unwrap();
        let fr = p.fragmentation;
        assert_eq!((fr.identification, fr.dont_fragment, usize::from(fr.offset), p.header.len(), p.protocol, p.traffic_class, p.hop_limit), (0xbeef, true, off, 20, 17, (46 << 2) | 2, 9));
        assert!(!fr.is_complete() && pkt[6] & 0x80 == 0 && (!fr.more_fragments || p.payload.len() % 8 == 0) && (fr.more_fragments == (i < 2)));
        assert_eq!((parse(pkt, false).unwrap_err(), quote_header(pkt).unwrap_err(), quote_fragment_header(pkt).is_ok()), (Error::FragmentationUnsupported, Error::FragmentationUnsupported, true));
    });
    assert_eq!((pkts.iter().map(Vec::len).collect::<Vec<_>>(), parse_udp(addr(1).into(), addr(2).into(), &data).unwrap().payload), (vec![1276, 1276, 20 + 3008 - 2 * 1256], &data[8..]));

    let raw = [7, 11, 8, 192, 0, 2, 5, 0, 0, 0, 0, 68, 12, 13, 0x10, 0x80, 0, 0, 9, 0x80, 0, 0, 10, 158, 4, 1, 2, 30, 2];
    let (data100, d600, d1000) = (udp_payload(100), udp_payload(600), udp_payload(1000));
    for strict in [false, true] {
        let kind = if strict { 137 } else { 131 };
        let opts = OutgoingIpv4Options { source_route: Some(SourceRoute::new(&[addr(7), addr(8)], strict).unwrap()), record_route_slots: Some(2), timestamp: Some(TimestampRequest::Times(2)) };
        let mut enc = [0; 40];
        let (first_hop, opt_len) = opts.encode(addr(1), addr(2), 5, &mut enc).unwrap();
        let f = Fragmenter::new(hdr(opts), PROTOCOL_UDP, 7, d600.len(), 5).unwrap();
        assert_eq!((first_hop, f.header_len(0), f.header_len(8)), (addr(7), 20 + opt_len, 32));
        fragment_and_reassemble(&f, &d600, 256, |i, off, hl, p| {
            let (ip, qh, tot, proto, fr) = quote_fragment_header(p).unwrap();
            assert_eq!((checksum(&p[..hl]), p[6] & 0x40, &p[16..20], ip.destination, qh, tot, proto, usize::from(fr.offset)), (0, 0x40, &addr(7).octets()[..], IpAddr::from(addr(2)), hl, p.len(), 17, off));
            if i == 0 { assert_eq!(&p[20..hl], &enc[..opt_len]); } else { assert_eq!((hl, p[20], &p[20..31], p[31]), (32, kind, &enc[..11], 0)); }
        });

        let carried = EncodedIpv4Options::new(Some(&SourceRoute::new(&[addr(7)], strict).unwrap()), addr(2), &raw).unwrap();
        let mut p1 = vec![0xee; 56 + data100.len()];
        p1[20..20 + data100.len()].copy_from_slice(&data100);
        let mut p2 = p1.clone();
        assert_eq!(encode_datagram_with_options(&mut p1, hdr(Default::default()), &carried, PROTOCOL_UDP, data100.len()), Ok(164));
        encode_datagram_with_options(&mut p2, hdr(Default::default()), &carried, PROTOCOL_UDP, data100.len()).unwrap();
        assert_eq!((&p1, p1[0], u16::from_be_bytes([p1[2], p1[3]]), checksum(&p1[..56]), p1[6], &p1[16..20], &p1[20..56], &p1[56..], final_destination(&p1)), (&p2, 0x4e, 164, 0, 0x40, &addr(7).octets()[..], carried.as_bytes(), &data100[..], Ok(addr(2))));
        let fw = Fragmenter::with_options(hdr(Default::default()), &carried, PROTOCOL_UDP, 0x1234, d1000.len()).unwrap();
        assert_eq!((fw.header_len(0), fw.header_len(8)), (56, 32));
        let wpkts = fragment_and_reassemble(&fw, &d1000, 300, |i, off, hl, p| {
            let (_, _, _, _, fr) = quote_fragment_header(p).unwrap();
            assert_eq!((checksum(&p[..hl]), &p[16..20], final_destination(p), fr.identification, fr.dont_fragment, usize::from(fr.offset)), (0, &addr(7).octets()[..], Ok(addr(2)), 0x1234, true, off));
            if i == 0 { assert_eq!(&p[20..56], carried.as_bytes()); } else { assert_eq!(&p[20..hl], &[kind, 7, 4, 192, 0, 2, 2, 158, 4, 1, 2, 0]); }
        });
        assert_eq!(wpkts.iter().map(Vec::len).collect::<Vec<_>>(), [296, 296, 296, 272]);
    }

    let mut base = vec![0; 60];
    let n = encode_datagram(&mut base, hdr(Default::default()), 253, 16, 0).unwrap();
    base.truncate(n);
    for (res, df, mf, units) in [(false, true, false, 0u16), (false, false, false, 0), (false, true, true, 0), (false, false, false, 1), (false, true, true, 0x1fff), (true, true, false, 0), (true, false, true, 2)] {
        let mut b = base.clone();
        b[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        b[6..8].copy_from_slice(&(u16::from(res) << 15 | u16::from(df) << 14 | u16::from(mf) << 13 | units).to_be_bytes());
        seal(&mut b);
        let frag = mf || units != 0;
        if res {
            assert_eq!(parse(&b, false).unwrap_err(), Error::Invalid);
        } else if frag {
            assert_eq!(parse(&b, false).unwrap_err(), Error::FragmentationUnsupported);
        } else {
            assert_eq!(parse(&b, false).unwrap().payload.len(), 16);
        }
        if res { assert_eq!(parse_fragment(&b, false).unwrap_err(), Error::Invalid); } else {
            let p = parse_fragment(&b, false).unwrap();
            assert_eq!((p.fragmentation, p.fragmentation.is_complete(), p.payload), (ntcp_ip::Fragmentation { identification: 0x1234, dont_fragment: df, more_fragments: mf, offset: units * 8 }, !frag, &b[20..]));
        }
    }
    base[6] = 0x20; seal(&mut base);
    assert_eq!(parse_fragment(&base[..base.len() - 1], false).unwrap_err(), Error::Length);
    base[8] ^= 1;
    assert_eq!(parse_fragment(&base, false).unwrap_err(), Error::Checksum);

    let (h, mut pkt) = (hdr(Default::default()), [0; 200]);
    let f = Fragmenter::new(h, PROTOCOL_UDP, 1, data100.len(), 0).unwrap();
    assert_eq!((f.fragment_len(0, 200), f.fragment_len(0, 27), f.fragment_len(0, 28), f.fragment_len(4, 100), f.fragment_len(data100.len(), 100), f.fragment_len(104, 28)), (Ok(108), Err(Error::Length), Ok(8), Err(Error::Invalid), Err(Error::Invalid), Ok(4)));
    for (off, s) in [(0, &data100[..]), (0, &data100[..0]), (0, &data100[..12]), (96, &data100[96..103]), (4, &data100[4..12]), (104, &data100[96..104])] {
        assert_eq!(f.encode(&mut pkt, off, s), Err(Error::Invalid));
    }
    assert_eq!(f.encode(&mut pkt[..27], 0, &data100[..8]), Err(Error::Length));
    assert_eq!((f.encode(&mut pkt, 104, &data100[104..]), Fragmenter::new(h, 17, 1, 65515, 0).unwrap().fragment_len((65515 / 8) * 8, 1500), Fragmenter::new(h, 17, 1, 65516, 0).unwrap_err()), (Ok(24), Ok(65515 % 8), Error::Length));
    for (bad_h, err) in [(Header { hop_limit: 0, ..h }, Error::Invalid), (Header { dscp: 64, ..h }, Error::Invalid), (Header { ecn: 4, ..h }, Error::Invalid), (Header { ip: IpMetadata { source: "2001:db8::1".parse().unwrap(), destination: addr(2).into() }, ..h }, Error::Version)] {
        assert_eq!(Fragmenter::new(bad_h, 17, 1, 100, 0).unwrap_err(), err);
    }
    let carried = EncodedIpv4Options::new(Some(&SourceRoute::new(&[addr(7)], false).unwrap()), addr(2), &raw).unwrap();
    let (mut other, mut buf) = (h, vec![0; 56 + data100.len()]);
    other.ip.destination = addr(7).into();
    assert_eq!(encode_datagram_with_options(&mut buf, other, &carried, 17, data100.len()), Err(Error::Options));
    assert_eq!(encode_datagram_with_options(&mut buf, hdr(OutgoingIpv4Options { record_route_slots: Some(1), ..Default::default() }), &carried, 17, data100.len()), Err(Error::Options));
    assert_eq!(encode_datagram_with_options(&mut vec![0; 55 + data100.len()], h, &carried, 17, data100.len()), Err(Error::Length));
    let plain = EncodedIpv4Options::new(None, addr(2), &[]).unwrap();
    let mut bare = vec![0; 20 + data100.len()];
    bare[20..].copy_from_slice(&data100);
    assert_eq!(encode_datagram_with_options(&mut bare, h, &plain, 17, data100.len()), Ok(128));
    assert_eq!((bare[0], final_destination(&bare)), (0x45, Ok(addr(2))));
    let nc = EncodedIpv4Options::new(None, addr(2), &[7, 7, 4, 0, 0, 0, 0, 30, 2]).unwrap();
    let fnc = Fragmenter::with_options(h, &nc, 17, 1, 1000).unwrap();
    assert_eq!((fnc.header_len(0), fnc.header_len(8), Fragmenter::with_options(other, &nc, 17, 1, 1000).err()), (32, 20, Some(Error::Options)));
}

//= https://www.rfc-editor.org/rfc/rfc768#section-3
//= type=test
//# Length is the length in octets of this user datagram including this header
//# and the data. (This means the minimum value of the length is eight.)
//= https://www.rfc-editor.org/rfc/rfc768#section-3
//= type=test
//# Checksum is the 16-bit one's complement of the one's complement sum of a
//# pseudo header of information from the IP header, the UDP header, and the
//# data, padded with zero octets at the end (if necessary) to make a multiple
//# of two octets.
//= https://www.rfc-editor.org/rfc/rfc768#section-3
//= type=test
//# If the computed checksum is zero, it is transmitted as all ones (the
//# equivalent in one's complement arithmetic). An all zero transmitted
//# checksum value means that the transmitter generated no checksum (for
//# debugging or for higher level protocols that don't care).
//= https://www.rfc-editor.org/rfc/rfc768#section-7
//= type=test
//# This is protocol 17 (21 octal) when used in the Internet Protocol.
#[test]
fn protocol_neutral_and_udp_codec() {
    for (proto, plen) in [(PROTOCOL_TCP, 20), (253, 30)] {
        let mut b = filled(100);
        let n = encode_datagram(&mut b, tx(false, 0).into(), proto, plen, 0).unwrap();
        let p = parse(&b[..n], false).unwrap();
        assert_eq!((p.protocol, p.payload.len(), u16::from_be_bytes([b[6], b[7]])), (proto, plen, 0x4000));
    }
    let hop = addr(9);
    for opts in [
        OutgoingIpv4Options::default(),
        OutgoingIpv4Options { source_route: Some(SourceRoute::new(&[hop], false).unwrap()), record_route_slots: Some(1), timestamp: Some(TimestampRequest::Times(1)) },
        OutgoingIpv4Options { source_route: Some(SourceRoute::new(&[hop, hop], true).unwrap()), ..Default::default() },
        OutgoingIpv4Options { record_route_slots: Some(9), ..Default::default() },
    ] {
        for plen in [0, 1, 2, 3, 512, 1472] {
            let (mut b, pay) = (vec![0; IPV4_HEADER + UDP_HEADER + plen + 40], filled(plen));
            b[28..28 + plen].copy_from_slice(&pay);
            let n = encode_udp(&mut b, hdr(opts), 5353, 7, plen, 0).unwrap();
            b.truncate(n);
            let (ip, hl, total, proto) = quote_header(&b).unwrap();
            assert_eq!((total, proto, hl > 20, u16::from_be_bytes([b[6], b[7]]), ip), (n, 17, opts != Default::default(), 0x4000, tx(false, 0).ip));
            if opts.source_route.is_none() { assert_eq!(parse(&b, false).unwrap().ip, ip); }
            let u = parse_udp(ip.source, ip.destination, &b[hl..]).unwrap();
            assert_eq!((u.source_port, u.destination_port, u.payload, u.checksum.is_some(), usize::from(u16::from_be_bytes([b[hl + 4], b[hl + 5]]))), (5353, 7, &pay[..], true, 8 + plen));
            if plen <= 3 { for i in 0..b.len() - hl { let mut bad = b[hl..].to_vec(); bad[i] ^= 0x10; assert!(parse_udp(ip.source, ip.destination, &bad).is_err()); } }
            assert_eq!(parse_udp(ip.source, addr(3).into(), &b[hl..]).unwrap_err(), Error::Checksum);
        }
    }
    let ip = tx(false, 0).ip;
    let mut b = vec![0; 30];
    encode_udp(&mut b, tx(false, 0).into(), 1, 2, 2, 0).unwrap();
    let sum = [b[26], b[27]];
    let mut b = vec![0; 30]; b[28..30].copy_from_slice(&sum);
    let n = encode_udp(&mut b, tx(false, 0).into(), 1, 2, 2, 0).unwrap();
    assert_eq!((&b[26..28], parse_udp(ip.source, ip.destination, &b[20..n]).unwrap().checksum), (&[0xff, 0xff][..], Some(0xffff)));
    let mut zeroed = b[20..n].to_vec(); zeroed[6..8].fill(0);
    assert_eq!(pseudo_header_checksum(ip.source, ip.destination, 17, &zeroed), Ok(0));
    zeroed[8] ^= 0x55;
    let u = parse_udp(ip.source, ip.destination, &zeroed).unwrap();
    assert_eq!((u.checksum, u.payload.len()), (None, 2));

    let mut b = vec![0; 38];
    let n = encode_udp(&mut b, tx(false, 0).into(), 0, 9, 10, 0).unwrap();
    let dg = b[20..n].to_vec();
    assert_eq!(parse_udp(ip.source, ip.destination, &dg).unwrap().source_port, 0);
    for cut in 0..8 { assert_eq!(parse_udp(ip.source, ip.destination, &dg[..cut]).unwrap_err(), Error::Truncated); }
    for cut in 8..dg.len() { assert_eq!(parse_udp(ip.source, ip.destination, &dg[..cut]).unwrap_err(), Error::Length); }
    for bad_len in [0u16, 7] { let mut bad = dg.clone(); bad[4..6].copy_from_slice(&bad_len.to_be_bytes()); assert_eq!(parse_udp(ip.source, ip.destination, &bad).unwrap_err(), Error::Length); }
    assert_eq!(parse_udp(ip.source, ip.destination, &[dg.as_slice(), &[0xee; 3]].concat()).unwrap().payload.len(), 10);
    let before = b.clone();
    for (dp, plen, err) in [(0, 10, Error::Invalid), (2, 11, Error::Length), (2, usize::MAX, Error::Length)] {
        assert_eq!(encode_udp(&mut b, tx(false, 0).into(), 1, dp, plen, 0), Err(err));
    }
    assert_eq!(b, before);
    let mut big = vec![0; 65555];
    assert_eq!(encode_udp(&mut big, tx(false, 0).into(), 1, 2, 65508, 0), Err(Error::Length));
    assert_eq!(encode_udp(&mut big, tx(false, 0).into(), 1, 2, 65507, 0), Ok(65535));
    let mut v6 = hdr(Default::default()); v6.ip.destination = "2001:db8::2".parse().unwrap();
    assert_eq!(encode_udp(&mut b, v6, 1, 2, 10, 0), Err(Error::Version));
}

//= https://www.rfc-editor.org/rfc/rfc791#section-3.1
//= type=test
//# Total Length is the length of the datagram, measured in octets, including
//# internet header and data. This field allows the length of a datagram to
//# be up to 65,535 octets.
#[test]
fn fullwidth_and_malformed_frames() {
    let mut b = vec![0xa5; 65536];
    let len = encode(&mut b, tx(false, 65515), 0).unwrap();
    let p = parse(&b[..len], false).unwrap();
    assert_eq!((p.payload.len(), p.ip, p.traffic_class, p.hop_limit, parse(&b[..len + 1], false).unwrap_err()), (65515, tx(false, 0).ip, (37 << 2) | 3, 64, Error::Length));
    for cut in [0, 1, 19, 20, len - 1] { assert!(parse(&b[..cut], false).is_err()); }
    let before = b.clone();
    for size in [65516, usize::MAX] { assert!(encode(&mut b, tx(false, size), 0).is_err() && b == before); }
    for (dscp, ecn, hop) in [(64, 0, 1), (0, 4, 1), (0, 0, 0)] {
        let mut t = tx(false, 20); (t.dscp, t.ecn, t.hop_limit) = (dscp, ecn, hop);
        assert!(encode(&mut b, t, 0).is_err() && b == before);
    }
    let mut b = [0; 60];
    let len = encode(&mut b, tx(false, 20), 0).unwrap();
    for (flags, expected) in [(0x8000u16, Error::Invalid), (0x2000, Error::FragmentationUnsupported), (1, Error::FragmentationUnsupported), (0x4001, Error::FragmentationUnsupported)] {
        b[6..8].copy_from_slice(&flags.to_be_bytes()); seal(&mut b);
        assert_eq!(parse(&b[..len], false).unwrap_err(), expected);
    }
    encode(&mut b, tx(false, 20), 0).unwrap();
    b[8] ^= 1;
    assert_eq!(parse(&b[..len], false).unwrap_err(), Error::Checksum);
}

//= https://www.rfc-editor.org/rfc/rfc791#section-3.1
//= type=test
//# The Version field indicates the format of the internet header. This
//# document describes version 4.

//= https://www.rfc-editor.org/rfc/rfc791#section-3.1
//= type=test
//# Internet Header Length is the length of the internet header in 32 bit
//# words, and thus points to the beginning of the data. Note that the
//# minimum value for a correct header is 5.

//= https://www.rfc-editor.org/rfc/rfc791#section-3.1
//= type=test
//# This field indicates the next level protocol used in the data portion of
//# the internet datagram. The values for various protocols are specified in
//# "Assigned Numbers" [9].

//= https://www.rfc-editor.org/rfc/rfc791#section-3.1
//= type=test
//# The checksum field is the 16 bit one's complement of the one's complement
//# sum of all 16 bit words in the header. For purposes of computing the
//# checksum, the value of the checksum field is zero.

//= https://www.rfc-editor.org/rfc/rfc791#section-1.4
//= type=test
//# The Header Checksum provides a verification that the information used in
//# processing internet datagram has been transmitted correctly. The data may
//# contain errors. If the header checksum fails, the internet datagram is
//# discarded at once by the entity which detects the error.

//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.1
//= type=test
//# A datagram whose version number is not 4 MUST be silently discarded.

//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.2
//= type=test
//# A host MUST verify the IP header checksum on every received datagram and
//# silently discard every datagram that has a bad checksum.
#[test]
fn ipv4_header_fields_lengths_and_checksum() {
    let mut t = tx(false, 7);
    (t.ipv4_options.record_route_slots, t.ipv4_options.timestamp) = (Some(2), Some(TimestampRequest::Times(1)));
    let mut b = [0xa5; 80];
    let len = encode(&mut b, t, 123).unwrap();
    let header = usize::from(b[0] & 15) * 4;
    let parsed = parse(&b[..len], false).unwrap();
    assert_eq!((b[0] >> 4, header, len, b[9], usize::from(u16::from_be_bytes([b[2], b[3]])), &b[12..20], parsed.payload, parsed.protocol, parsed.ip), (4, 40, 47, 6, len, &[192, 0, 2, 1, 192, 0, 2, 2][..], &[0xa5; 7][..], 6, t.ip));
    let mut zeroed = b[..header].to_vec();
    let emitted = u16::from_be_bytes([zeroed[10], zeroed[11]]);
    zeroed[10..12].fill(0);
    let sum: u64 = zeroed.chunks_exact(2).map(|p| u64::from(u16::from_be_bytes([p[0], p[1]]))).sum();
    let folded = (sum & 0xffff) + (sum >> 16);
    assert_eq!((emitted, checksum(&b[..header])), (!(((folded & 0xffff) + (folded >> 16)) as u16), 0));
    for idx in [8, 12, 23, header - 1] {
        let mut bad = b; bad[idx] ^= 1;
        assert_eq!((parse(&bad[..len], false).unwrap_err(), quote_header(&bad[..header]).unwrap_err()), (Error::Checksum, Error::Checksum));
    }
    let mut changed = b; changed[header] ^= 1;
    assert!(parse(&changed[..len], false).is_ok());
    for ver in (0..16).filter(|&v| v != 4) { let mut bad = b; bad[0] = (ver << 4) | (b[0] & 15); seal(&mut bad); assert_eq!(parse(&bad[..len], false).unwrap_err(), Error::Version); }
    for words in 0..5 { let mut bad = b; bad[0] = 0x40 | words; assert_eq!(parse(&bad[..len], false).unwrap_err(), Error::Length); }
    for words in [5usize, 6, 15] {
        let h = words * 4;
        let mut frame = vec![1; h + 9];
        frame[..20].copy_from_slice(&b[..20]);
        frame[0] = 0x40 | words as u8;
        frame[2..4].copy_from_slice(&((h + 9) as u16).to_be_bytes());
        frame[h..].fill(0x5a); seal(&mut frame);
        assert_eq!((ntcp_ip::ipv4_bounds(&frame).unwrap(), parse(&frame, false).unwrap().payload), ((h, h + 9), &[0x5a; 9][..]));
        for decl in [h - 1, h + 8, h + 10] {
            let mut bad = frame.clone(); bad[2..4].copy_from_slice(&(decl as u16).to_be_bytes()); seal(&mut bad);
            assert_eq!(parse(&bad, false).unwrap_err(), Error::Length);
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc791#section-3.1
//= type=test
//# Bit 0: reserved, must be zero
//# Bit 1: (DF) 0 = May Fragment, 1 = Don't Fragment.
//# Bit 2: (MF) 0 = Last Fragment, 1 = More Fragments.

//= https://www.rfc-editor.org/rfc/rfc6864#section-4
//= type=test
//# Atomic datagrams: (DF==1)&&(MF==0)&&(frag_offset==0)

//= https://www.rfc-editor.org/rfc/rfc6864#section-4.1
//= type=test
//# The IPv4 ID field MUST NOT be used for purposes other than fragmentation
//# and reassembly.

//= https://www.rfc-editor.org/rfc/rfc6864#section-4.1
//= type=test
//# Originating sources MAY set the IPv4 ID field of atomic datagrams to any
//# value.

//= https://www.rfc-editor.org/rfc/rfc6864#section-4.1
//= type=test
//# All devices that examine IPv4 headers MUST ignore the IPv4 ID field of
//# atomic datagrams.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.1
//= type=test
//# TCP implementations should not rely on or typically interact
//# with this IPv4 header field in any way.  It is not a reasonable way
//# to indicate duplicate sent segments nor to identify duplicate
//# received segments.
#[test]
fn atomic_identification_is_arbitrary_and_ignored() {
    let mut b = [0xa5; 80];
    let mut t = tx(false, 20);
    t.ipv4_options.record_route_slots = Some(2);
    let len = encode(&mut b, t, 0).unwrap();
    let header = usize::from(b[0] & 15) * 4;
    assert_eq!(&b[4..8], &[0, 0, 0x40, 0]);
    let (exp, q) = (parse(&b[..len], false).unwrap(), quote_header(&b[..header]).unwrap());
    for id in [0u16, 1, 0x1234, 0xffff] {
        let mut c = b; c[4..6].copy_from_slice(&id.to_be_bytes()); seal(&mut c);
        let a = parse(&c[..len], false).unwrap();
        assert_eq!((a.ip, a.traffic_class, a.hop_limit, a.protocol, a.ipv4_options, a.payload, quote_header(&c[..header]).unwrap()), (exp.ip, exp.traffic_class, exp.hop_limit, exp.protocol, exp.ipv4_options, exp.payload, q));
    }
    for (flags, expected) in [(0x8000u16, Error::Invalid), (0x2000, Error::FragmentationUnsupported), (1, Error::FragmentationUnsupported), (0x4001, Error::FragmentationUnsupported)] {
        let mut c = b; c[6..8].copy_from_slice(&flags.to_be_bytes()); seal(&mut c);
        assert_eq!(parse(&c[..len], false).unwrap_err(), expected);
    }
}

//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.7
//= type=test
//# A host MUST NOT send a datagram with a Time-to-Live (TTL) value of zero.

//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.7
//= type=test
//= reason=Endpoint parsing accepts every TTL, including zero and one, after structural and checksum validation; originating TTL zero remains invalid.
//# A host MUST NOT discard a datagram just because it was received with TTL
//# less than 2.

//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.7
//= type=test
//# The IP layer MUST provide a means for the transport layer to set the TTL
//# field of every datagram that is sent. When a fixed TTL value is used, it
//# MUST be configurable. The current suggested value will be published in
//# the "Assigned Numbers" RFC.
#[test]
fn ipv4_ttl_parameters_and_receive_zero_boundary() {
    let (mut b, mut t) = ([0xa5; 60], tx(false, 20));
    t.hop_limit = 0;
    assert_eq!(encode(&mut b, t, 0), Err(Error::Invalid));
    assert_eq!(b, [0xa5; 60]);
    for ttl in [1, 64, 255] {
        t.hop_limit = ttl;
        let len = encode(&mut b, t, 0).unwrap();
        assert_eq!((b[8], parse(&b[..len], false).unwrap().hop_limit), (ttl, ttl));
    }
    b[..20].copy_from_slice(&[0x45, 0x97, 0, 40, 0, 0, 0x40, 0, 0, 6, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2]);
    for ttl in [0, 1, 64, 255] {
        b[8] = ttl; seal(&mut b);
        let p = parse(&b[..40], false).unwrap();
        assert_eq!((p.hop_limit, p.ip, p.protocol, p.traffic_class, p.payload), (ttl, t.ip, 6, 0x97, &[0xa5; 20][..]));
        for cut in [20, 28, 40] { assert_eq!(quote_header(&b[..cut]).unwrap(), (t.ip, 20, 40, 6)); }
        let mut bad = b; bad[12] ^= 1;
        assert_eq!((parse(&bad[..40], false).unwrap_err(), parse(&b[..19], false).unwrap_err(), parse(&b[..39], false).unwrap_err()), (Error::Checksum, Error::Truncated, Error::Length));
    }
}

//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
//= type=test
//# A host MUST support originating a source route and MUST be able to act as
//# the final destination of a source route.

//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
//= type=test
//# If host receives a datagram containing a completed source route (i.e.,
//# the pointer points beyond the last field), the datagram has reached
//# its final destination; the option as received (the recorded route)
//# MUST be passed up to the transport layer (or to ICMP message
//# processing). This recorded route will be reversed and used to form a
//# return source route for reply datagrams (see discussion of IP Options
//# in Section 4). When a return source route is built, it MUST be
//# correctly formed even if the recorded route included the source host
//# (see case (B) in the discussion below).

//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
//= type=test
//# An IP header containing more than one Source Route option MUST NOT be
//# sent; the effect on routing of multiple Source Route options is
//# implementation-specific.
#[test]
fn completed_source_routes_and_old_encoding_form_return_headers() {
    let (src, dst, g1, g2) = (addr(1), addr(2), addr(3), addr(4));
    for strict in [false, true] {
        let kind = if strict { 137 } else { 131 };
        let (mut out, mut orig) = (tx(false, 8), [0xa5; 80]);
        out.ipv4_options.source_route = Some(SourceRoute::new(&[g1, g2], strict).unwrap());
        assert_eq!(encode(&mut orig, out, 0), Ok(40));
        assert_eq!((&orig[16..20], &orig[20..23], &orig[23..27], &orig[27..31]), (&g1.octets()[..], &[kind, 11, 4][..], &g2.octets()[..], &dst.octets()[..]));
        for recorded in [&[g1, g2][..], &[src, g1, g2][..]] {
            let opt_len = 3 + recorded.len() * 4;
            let header = 20 + ((opt_len + 3) & !3);
            let mut frame = vec![0; header + 8];
            frame[..20].copy_from_slice(&orig[..20]);
            frame[0] = 0x40 | (header / 4) as u8;
            frame[2..4].copy_from_slice(&((header + 8) as u16).to_be_bytes());
            frame[16..20].copy_from_slice(&dst.octets());
            frame[20..23].copy_from_slice(&[kind, opt_len as u8, (opt_len + 1) as u8]);
            for (i, hop) in recorded.iter().enumerate() { frame[23 + i * 4..27 + i * 4].copy_from_slice(&hop.octets()); }
            seal(&mut frame);
            let inc = parse(&frame, true).unwrap();
            let route = inc.ipv4_options.return_route(src).unwrap();
            assert_eq!((inc.ip.destination, inc.ipv4_options.as_bytes(), route.hops(), route.strict), (IpAddr::V4(dst), &frame[20..20 + opt_len], &[g2, g1][..], strict));
            let (mut reply, mut enc) = (tx(false, 8), [0xa5; 80]);
            reply.ip = IpMetadata { source: dst.into(), destination: src.into() };
            reply.ipv4_options.source_route = Some(route);
            assert_eq!(encode(&mut enc, reply, 0), Ok(40));
            assert_eq!((&enc[16..20], &enc[20..23], &enc[23..27], &enc[27..31], enc[31], checksum(&enc[..32])), (&g2.octets()[..], &[kind, 11, 4][..], &g1.octets()[..], &src.octets()[..], 0, 0));
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
//= type=test
//# There MUST be a means for the transport layer to specify IP options to be
//# included in transmitted IP datagrams (see Section 3.4).
#[test]
fn shared_headers_preserve_ip_options_and_full_wire_lengths_without_payload_copy() {
    for tcp_hdr in [20, 32, 60] {
        for plen in [1, 1460] {
            for opts in [OutgoingIpv4Options::default(), OutgoingIpv4Options { record_route_slots: Some(2), timestamp: Some(TimestampRequest::Times(2)), ..Default::default() }] {
                let mut t = tx(false, tcp_hdr + plen); t.ipv4_options = opts;
                let (mut full, mut shared) = (vec![0xa5; 60 + t.len], vec![0xa5; 60 + tcp_hdr]);
                let (total, stored) = (encode(&mut full, t, 123).unwrap(), ntcp_ip::encode_shared_header(&mut shared, t, 123, tcp_hdr).unwrap());
                assert_eq!((&shared[..stored], ntcp_ip::ipv4_bounds(&shared[..stored]).unwrap().1, stored + plen), (&full[..stored], total, total));
                assert!(shared[stored..].iter().all(|&b| b == 0xa5));
            }
        }
    }
    let mut b = [0xa5; 80];
    for bad in [0, 19, 21, 61, usize::MAX] {
        assert!(ntcp_ip::encode_shared_header(&mut b, tx(false, 80), 0, bad).is_err() && b == [0xa5; 80]);
    }
}
