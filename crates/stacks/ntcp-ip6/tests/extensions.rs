use std::net::Ipv6Addr;
use ntcp_ip_common::{Error, PROTOCOL_UDP, encode_udp, parse_udp, pseudo_header_checksum};
use ntcp_ip6::{Chain, Completeness, Fault, FragmentHeader, OptionAction, parse, parse_fragment, quote_header};

const SOURCE: &str = "2001:db8::1";
const DESTINATION: &str = "2001:db8::2";
const TCP_HEADER: [u8; 20] = [0x04, 0xd2, 0x1f, 0x90, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 2, 4, 0, 0, 0, 0, 0];
type Ext<'a> = (u8, &'a [u8]);
fn addr(s: &str) -> Ipv6Addr { s.parse().unwrap() }

fn packet_to(dst: Ipv6Addr, headers: &[Ext], proto: u8, upper: &[u8]) -> Vec<u8> {
    let mut b = vec![0; 40];
    (b[0], b[7]) = (0x60, 64);
    b[8..24].copy_from_slice(&addr(SOURCE).octets());
    b[24..40].copy_from_slice(&dst.octets());
    let mut sel = 6;
    for (k, rest) in headers {
        b[sel] = *k; sel = b.len(); b.push(0); b.extend_from_slice(rest);
        assert_eq!((rest.len() + 1) % 8, 0);
    }
    b[sel] = proto;
    b.extend_from_slice(upper);
    let plen = u16::try_from(b.len() - 40).unwrap();
    b[4..6].copy_from_slice(&plen.to_be_bytes());
    b
}
fn packet(headers: &[Ext], proto: u8, upper: &[u8]) -> Vec<u8> { packet_to(addr(DESTINATION), headers, proto, upper) }
fn options(opts: &[u8]) -> Vec<u8> {
    let mut r = [vec![0], opts.to_vec()].concat();
    match (r.len() + 1) % 8 {
        0 => {}
        7 => r.push(0),
        u => { let pad = 8 - u; r.extend_from_slice(&[1, (pad - 2) as u8]); r.resize(r.len() + pad - 2, 0); }
    }
    r[0] = ((r.len() + 1) / 8 - 1) as u8;
    r
}
fn routing(kind: u8, left: u8, data: &[u8]) -> Vec<u8> {
    let mut r = [vec![0, kind, left], data.to_vec()].concat();
    r[0] = ((r.len() + 1) / 8 - 1) as u8;
    r
}
fn fragment(off: u16, more: bool, id: u32) -> Vec<u8> {
    [vec![0], (off | u16::from(more)).to_be_bytes().to_vec(), id.to_be_bytes().to_vec()].concat()
}
fn rh0(left: u8, addrs: &[Ipv6Addr]) -> Vec<u8> {
    let mut d = vec![0; 4];
    for a in addrs { d.extend_from_slice(&a.octets()); }
    routing(0, left, &d)
}
fn srh(left: u8, last: u8, list: &[Ipv6Addr], tlvs: &[u8]) -> Vec<u8> {
    let mut d = vec![last, 0, 0, 0];
    for a in list { d.extend_from_slice(&a.octets()); }
    d.extend_from_slice(tlvs);
    routing(4, left, &d)
}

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
fn both_destination_options_positions_unusual_order_repetition_and_no_next_header() {
    let (pre, route, hop) = (options(&[]), routing(4, 0, &[0; 20]), options(&[]));
    let p = packet(&[(0, &hop), (60, &pre), (43, &route), (60, &pre)], 6, &TCP_HEADER);
    let parsed = parse(&p).unwrap();
    let walked: Vec<_> = parsed.chain.headers().map(|h| (h.kind, h.offset, h.len)).collect();
    assert_eq!((parsed.protocol, parsed.payload, parsed.ip.destination, parsed.base_layout(), walked.as_slice(), parsed.chain.header_len(), parsed.chain.protocol_selector(), parsed.chain.completeness()), (6, &p[88..], addr(DESTINATION).into(), false, &[(0, 40, 8), (60, 48, 8), (43, 56, 24), (60, 80, 8)][..], 88, 80, Completeness::Complete));
    for headers in [
        vec![(43, &route[..]), (60, &pre[..]), (43, &route[..]), (60, &pre[..])],
        vec![(60, &pre[..]), (60, &pre[..]), (60, &pre[..])],
        vec![(43, &route[..]), (43, &route[..])],
    ] {
        let pkt = packet(&headers, 6, &TCP_HEADER);
        let parsed = parse(&pkt).unwrap();
        assert_eq!((parsed.payload, parsed.chain.headers().count()), (&TCP_HEADER[..], headers.len()));
    }
    for tail in [0, 1, 13, 4000] {
        let p = packet(&[(60, &pre), (43, &route)], 59, &vec![0xa5; tail]);
        let parsed = parse(&p).unwrap();
        assert_eq!((parsed.protocol, parsed.payload, parsed.chain.header_len(), parsed.chain.declared_len(), quote_header(&p[..72]).unwrap()), (59, &[][..], 72, p.len(), (parsed.ip, 72, p.len(), 59)));
    }
}

//= https://www.rfc-editor.org/rfc/rfc8200#section-4
//= type=test
//# The Hop-by-Hop Options header, when present, must immediately follow the
//# IPv6 header. Its presence is indicated by the value zero in the Next Header
//# field of the IPv6 header.
//= https://www.rfc-editor.org/rfc/rfc8754#section-4.3.2
//= type=test
//# If Segments Left is zero, the node must ignore the routing header and
//# proceed to process the next header in the packet, whose type is identified
//# by the Next Header field in the routing header. If Segments Left is
//# non-zero, the node must discard the packet and send an ICMP Parameter
//# Problem, Code 0, message to the packet's Source Address, pointing to the
//# unrecognized Routing Type.
#[test]
fn options_misplaced_hbh_routing_truncation_and_fragment_locate() {
    let long_pad: Vec<u8> = [1, 253, 0].into_iter().chain([0; 252]).collect();
    for kind in [0, 60] {
        for opts in [&[0u8, 0, 0, 0][..], &[1, 0], &[1, 4, 0xff, 0xff, 0xff, 0xff], &long_pad] {
            assert_eq!(parse(&packet(&[(kind, &options(opts))], 6, &TCP_HEADER)).unwrap().payload, &TCP_HEADER);
        }
    }
    let (lead, route_u) = (options(&[]), routing(253, 0, &[0; 4]));
    for (kind, header) in [(0u8, 40usize), (60, 48)] {
        for (opt, action) in [(0x1e, None), (0x5e, Some(OptionAction::Discard)), (0x9e, Some(OptionAction::Report)), (0xde, Some(OptionAction::ReportUnlessMulticast))] {
            let body = options(&[0, 1, 0, opt, 2, 0xaa, 0xbb]);
            let hdrs = if kind == 60 { vec![(0, &lead[..]), (60, &body[..])] } else { vec![(0, &body[..])] };
            let p = packet(&hdrs, 17, &[0; 8]);
            match action {
                None => assert_eq!(Chain::receive(&p).unwrap().protocol(), 17),
                Some(action) => assert_eq!((Chain::receive(&p).unwrap_err(), parse(&p).unwrap_err(), Chain::quote(&p).unwrap().protocol()), (Fault::Option { pointer: header + 5, action }, Error::Options, 17)),
            }
        }
    }
    let (mut missing, mut long_o) = (options(&[0; 6]), options(&[0x1e, 4, 0, 0, 0, 0]));
    (missing[6], long_o[2]) = (0x1e, 5);
    assert_eq!(Chain::receive(&packet(&[(60, &missing)], 6, &TCP_HEADER)).unwrap_err(), Fault::Length { pointer: 47 });
    let p_long = packet(&[(60, &long_o)], 6, &TCP_HEADER);
    assert_eq!((Chain::receive(&p_long).unwrap_err(), parse(&p_long).unwrap_err()), (Fault::Length { pointer: 43 }, Error::Length));

    for (mut chain, ptr) in [(vec![(60, &lead[..])], 40), (vec![(43, &route_u[..]), (60, &lead[..])], 48), (vec![(0, &lead[..])], 40)] {
        chain.push((0, &lead[..]));
        let p = packet(&chain, 6, &TCP_HEADER);
        assert_eq!((Chain::receive(&p).unwrap_err(), Chain::quote(&p).unwrap_err(), parse(&p).unwrap_err()), (Fault::MisplacedHopByHop { pointer: ptr }, Fault::MisplacedHopByHop { pointer: ptr }, Error::ExtensionsUnsupported));
    }
    for (hdrs, sel) in [(vec![], 6), (vec![(60, &lead[..]), (43, &route_u[..])], 48)] {
        for proto in [50, 51, 135, 253] {
            let pkt = packet(&hdrs, proto, &[0xa5; 24]);
            let c = Chain::receive(&pkt).unwrap();
            assert_eq!((c.protocol(), c.protocol_selector(), c.header_len()), (proto, sel, 40 + 8 * hdrs.len()));
        }
    }
    let sr = srh(0, 1, &[addr("2001:db8::5"), addr("2001:db8::6")], &[]);
    let p = packet(&[(60, &lead), (43, &sr), (60, &lead)], 6, &TCP_HEADER);
    for cut in [0, 39, 40, 95, 96, p.len() - 1] {
        let s = &p[..cut];
        assert_eq!((Chain::receive(s).unwrap_err(), parse(s).unwrap_err()), (Fault::Truncated, if cut < 40 { Error::Truncated } else { Error::Length }));
        if cut < 96 { assert_eq!((Chain::quote(s).unwrap_err(), quote_header(s).unwrap_err()), (Fault::Truncated, Error::Truncated)); }
        else { let c = Chain::quote(s).unwrap(); assert_eq!((c.header_len(), c.declared_len(), c.completeness()), (96, p.len(), Completeness::Truncated)); }
    }
    let mut long = p; long[89] = 3;
    assert_eq!((Chain::receive(&long).unwrap_err(), Chain::quote(&long[..90]).unwrap_err()), (Fault::Length { pointer: 89 }, Fault::Length { pointer: 89 }));
    let mut short = packet(&[(60, &lead)], 59, &[]); short.truncate(44); short[4..6].copy_from_slice(&4u16.to_be_bytes());
    assert_eq!(Chain::receive(&short).unwrap_err(), Fault::Length { pointer: 4 });
    let mut max_h = vec![(60u8, &lead[..]); 8191]; max_h[0].0 = 0;
    let max_pkt = packet(&max_h, 59, &[0; 7]);
    let mc = Chain::receive(&max_pkt).unwrap();
    assert_eq!((mc.header_len(), mc.headers().count(), parse(&packet(&[(60, &options(&[0; 2045]))], 6, &TCP_HEADER)).unwrap().payload), (40 + 65528, 8191, &TCP_HEADER[..]));

    for h in [routing(0, 0, &[0xff; 12]), routing(4, 0, &[200, 0xff, 0xff, 0xff]), routing(253, 0, &[0xa5; 20])] {
        let mut p = packet(&[(43, &h), (60, &lead)], 17, &[0; 8]);
        let parsed = parse(&p).unwrap();
        assert_eq!((parsed.ip.destination, parsed.chain.final_destination(), parsed.payload.len()), (addr(DESTINATION).into(), Some(addr(DESTINATION)), 8));
        p[43] = 1;
        assert_eq!((Chain::receive(&p).unwrap_err(), parse(&p).unwrap_err(), parse_fragment(&p).unwrap_err()), (Fault::SegmentsLeft { pointer: 42 }, Error::ExtensionsUnsupported, Error::ExtensionsUnsupported));
    }

    let (route, first, report) = (routing(4, 0, &[0; 20]), fragment(0, true, 0x0102_0304), options(&[0x9e, 0]));
    let fp = packet(&[(60, &lead), (43, &route), (44, &first), (60, &lead)], 17, &[0; 8]);
    let parsed = parse_fragment(&fp).unwrap();
    let f = parsed.chain.fragment().unwrap();
    assert_eq!((f.offset, f.selector, f.next_header, f.data(), f.identification, f.more_fragments, f.fragment_offset), (72, 48, 60, 80, 0x0102_0304, true, 0));
    assert_eq!((parsed.header, parsed.payload, parsed.protocol, parsed.chain.protocol(), parsed.chain.header_len(), parsed.chain.completeness(), parsed.base_layout(), parse(&fp).unwrap_err()), (&fp[..80], &fp[80..], 60, 17, 88, Completeness::InitialFragment, false, Error::FragmentationUnsupported));
    assert_eq!((parse_fragment(&packet(&[(44, &first), (60, &report)], 17, &[0; 8])).unwrap().chain.header_len(), Chain::receive(&packet(&[(60, &report), (44, &first)], 17, &[0; 8])).unwrap_err()), (56, Fault::Option { pointer: 42, action: OptionAction::Report }));
    let mut cut = packet(&[(44, &first), (60, &options(&[0; 13]))], 59, &[]);
    cut.truncate(56); cut[4..6].copy_from_slice(&16u16.to_be_bytes());
    assert_eq!((Chain::receive(&cut).unwrap_err(), FragmentHeader::locate(&cut).unwrap().offset), (Fault::IncompleteChain, 40));
    cut[43] &= !1;
    assert_eq!(Chain::receive(&cut).unwrap_err(), Fault::Length { pointer: 49 });
    let later = fragment(1232, false, 7);
    for next in [0, 43, 44, 60, 6, 17] {
        let lp = packet(&[(60, &lead), (44, &later)], next, &[0xff; 3]);
        let parsed = parse_fragment(&lp).unwrap();
        assert_eq!((parsed.chain.completeness(), parsed.protocol, parsed.chain.header_len(), parsed.payload, Chain::quote(&lp[..56]).unwrap().header_len(), Chain::quote(&lp[..55]).unwrap_err()), (Completeness::LaterFragment, next, 56, &[0xff; 3][..], 56, Fault::Truncated));
    }
    let (segments, pad) = (routing(4, 1, &[0; 4]), [0; 7]);
    for (hdrs, off) in [(vec![(60, &report[..]), (44, &first[..])], 48), (vec![(43, &segments[..]), (44, &first[..])], 48), (vec![(60, &pad[..]), (0, &pad[..]), (44, &first[..])], 56)] {
        let p = packet(&hdrs, 17, &[0; 8]);
        assert!(Chain::receive(&p).is_err());
        let f = FragmentHeader::locate(&p).unwrap();
        assert_eq!((f.offset, f.selector, f.identification, f.more_fragments), (off, off - 8, 0x0102_0304, true));
    }
    let mut broken = packet(&[(60, &report), (44, &first)], 17, &[0; 8]); broken[41] = 9;
    assert_eq!((FragmentHeader::locate(&broken), FragmentHeader::locate(&broken[..47]), FragmentHeader::locate(&packet(&[(60, &report)], 17, &[0; 8]))), (None, None, None));
}

//= https://www.rfc-editor.org/rfc/rfc8200#section-3
//= type=test
//# Destination Address 128-bit address of the intended recipient of the
//# packet (possibly not the ultimate recipient, if a Routing header is
//# present). See [RFC4291] and Section 4.4.
#[test]
fn quoted_final_destination_by_routing_type_with_extraction_bounds() {
    let (first, middle, last, base) = (addr("2001:db8:a::1"), addr("2001:db8:b::1"), addr("2001:db8:c::1"), addr("2001:db8:f::1"));
    let final_of = |headers: &[Ext]| {
        let p = packet_to(base, headers, 6, &TCP_HEADER);
        let c = Chain::quote(&p).unwrap();
        assert_eq!(c.destination(), base);
        (c.final_destination(), quote_header(&p).map(|q| q.0.destination))
    };
    assert_eq!((final_of(&[]).0, final_of(&[(43, &rh0(0, &[first, last]))]).0), (Some(base), Some(base)));
    for left in 1..=3 { assert_eq!(final_of(&[(43, &rh0(left, &[first, middle, last]))]), (Some(last), Ok(last.into()))); }
    let mut odd = rh0(1, &[first]); odd.extend_from_slice(&[0; 8]); odd[0] = 3;
    for h in [rh0(4, &[first, middle, last]), odd, routing(0, 1, &[0; 4])] { assert_eq!(final_of(&[(43, &h)]), (None, Err(Error::Quote))); }
    let tlv = [0, 0, 1, 4, 0, 0, 0, 0];
    for h in [srh(2, 2, &[last, middle, first], &[]), srh(3, 2, &[last, middle, first], &[]), srh(2, 2, &[last, middle, first], &tlv), srh(1, 0, &[last], &[])] {
        assert_eq!(final_of(&[(43, &h)]), (Some(last), Ok(last.into())));
    }
    let mut overrun = srh(1, 1, &[last, first], &[]); overrun[3] = 2;
    for h in [overrun, srh(3, 1, &[last, first], &[])] { assert_eq!(final_of(&[(43, &h)]), (None, Err(Error::Quote))); }
    let (finished, active, dest) = (rh0(0, &[first]), srh(1, 1, &[last, first], &[]), options(&[]));
    assert_eq!((final_of(&[(43, &routing(253, 1, &[0; 20]))]).0, final_of(&[(43, &finished), (60, &dest), (43, &active)]).0, final_of(&[(43, &active), (43, &finished)]).0, final_of(&[(43, &active), (43, &active)]).0, final_of(&[(43, &finished), (43, &finished)]).0), (None, Some(last), None, None, Some(base)));

    let mut udp = vec![0; 20]; udp[8..].fill(0x5a);
    encode_udp(addr(SOURCE).into(), last.into(), 4000, 53, &mut udp, 12).unwrap();
    let p = packet_to(first, &[(43, &active)], PROTOCOL_UDP, &udp);
    let upper = &p[Chain::quote(&p).unwrap().header_len()..];
    assert_eq!((pseudo_header_checksum(addr(SOURCE).into(), last.into(), PROTOCOL_UDP, upper), parse_udp(addr(SOURCE).into(), last.into(), upper).is_ok(), parse_udp(addr(SOURCE).into(), first.into(), upper).unwrap_err()), (Ok(0), true, Error::Checksum));
}
