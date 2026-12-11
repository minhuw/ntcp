use std::net::Ipv6Addr;

use ntcp_ip_common::{Error, PROTOCOL_UDP, encode_udp, parse_udp, pseudo_header_checksum};
use ntcp_ip6::{
    Chain, Completeness, Fault, FragmentHeader, OptionAction, parse, parse_fragment, quote_header,
};

const SOURCE: &str = "2001:db8::1";
const DESTINATION: &str = "2001:db8::2";
const TCP_HEADER: [u8; 20] = [
    0x04, 0xd2, 0x1f, 0x90, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 2, 4, 0, 0, 0, 0, 0,
];

type Ext<'a> = (u8, &'a [u8]);
fn addr(s: &str) -> Ipv6Addr { s.parse().unwrap() }

fn packet_to(destination: Ipv6Addr, headers: &[Ext], protocol: u8, upper: &[u8]) -> Vec<u8> {
    let mut b = vec![0; 40];
    (b[0], b[7]) = (0x60, 64);
    b[8..24].copy_from_slice(&addr(SOURCE).octets());
    b[24..40].copy_from_slice(&destination.octets());
    let mut sel = 6;
    for (kind, rest) in headers {
        b[sel] = *kind;
        sel = b.len();
        b.push(0);
        b.extend_from_slice(rest);
        assert_eq!((rest.len() + 1) % 8, 0);
    }
    b[sel] = protocol;
    b.extend_from_slice(upper);
    let payload_len = u16::try_from(b.len() - 40).unwrap();
    b[4..6].copy_from_slice(&payload_len.to_be_bytes());
    b
}
fn packet(headers: &[Ext], protocol: u8, upper: &[u8]) -> Vec<u8> {
    packet_to(addr(DESTINATION), headers, protocol, upper)
}

fn options(opts: &[u8]) -> Vec<u8> {
    let mut rest = vec![0];
    rest.extend_from_slice(opts);
    match (rest.len() + 1) % 8 {
        0 => {}
        7 => rest.push(0),
        used => {
            let pad = 8 - used;
            rest.extend_from_slice(&[1, (pad - 2) as u8]);
            rest.resize(rest.len() + pad - 2, 0);
        }
    }
    rest[0] = ((rest.len() + 1) / 8 - 1) as u8;
    rest
}

fn routing(kind: u8, left: u8, data: &[u8]) -> Vec<u8> {
    let mut rest = vec![0, kind, left];
    rest.extend_from_slice(data);
    assert_eq!((rest.len() + 1) % 8, 0);
    rest[0] = ((rest.len() + 1) / 8 - 1) as u8;
    rest
}

fn fragment(offset: u16, more: bool, id: u32) -> Vec<u8> {
    let mut rest = vec![0];
    rest.extend_from_slice(&(offset | u16::from(more)).to_be_bytes());
    rest.extend_from_slice(&id.to_be_bytes());
    rest
}

fn rh0(left: u8, addrs: &[Ipv6Addr]) -> Vec<u8> {
    let mut data = vec![0; 4];
    for a in addrs {
        data.extend_from_slice(&a.octets());
    }
    routing(0, left, &data)
}

fn srh(left: u8, last: u8, list: &[Ipv6Addr], tlvs: &[u8]) -> Vec<u8> {
    let mut data = vec![last, 0, 0, 0];
    for a in list {
        data.extend_from_slice(&a.octets());
    }
    data.extend_from_slice(tlvs);
    routing(4, left, &data)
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
    assert_eq!((parsed.protocol, parsed.payload, parsed.ip.destination, parsed.base_layout()), (6, &p[88..], addr(DESTINATION).into(), false));
    let walked: Vec<_> = parsed.chain.headers().map(|h| (h.kind, h.offset, h.len)).collect();
    assert_eq!(walked, [(0, 40, 8), (60, 48, 8), (43, 56, 24), (60, 80, 8)]);
    assert_eq!((parsed.chain.header_len(), parsed.chain.protocol_selector(), parsed.chain.completeness()), (88, 80, Completeness::Complete));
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
        assert_eq!((parsed.protocol, parsed.payload, parsed.chain.header_len(), parsed.chain.declared_len()), (59, &[][..], 72, p.len()));
        assert_eq!(quote_header(&p[..72]).unwrap(), (parsed.ip, 72, p.len(), 59));
    }
}

#[test]
fn padding_and_every_unknown_option_action() {
    let long_pad: Vec<u8> = [1, 253, 0].into_iter().chain([0; 252]).collect();
    for kind in [0, 60] {
        for opts in [&[0u8, 0, 0, 0][..], &[1, 0], &[1, 4, 0xff, 0xff, 0xff, 0xff], &long_pad] {
            assert_eq!(parse(&packet(&[(kind, &options(opts))], 6, &TCP_HEADER)).unwrap().payload, &TCP_HEADER);
        }
    }
    let lead = options(&[]);
    for (kind, header) in [(0u8, 40usize), (60, 48)] {
        for (opt, action) in [
            (0x1e, None),
            (0x5e, Some(OptionAction::Discard)),
            (0x9e, Some(OptionAction::Report)),
            (0xde, Some(OptionAction::ReportUnlessMulticast)),
        ] {
            let body = options(&[0, 1, 0, opt, 2, 0xaa, 0xbb]);
            let headers = if kind == 60 { vec![(0, &lead[..]), (60, &body[..])] } else { vec![(0, &body[..])] };
            let p = packet(&headers, 17, &[0; 8]);
            match action {
                None => assert_eq!(Chain::receive(&p).unwrap().protocol(), 17),
                Some(action) => {
                    assert_eq!(Chain::receive(&p).unwrap_err(), Fault::Option { pointer: header + 5, action });
                    assert_eq!(parse(&p).unwrap_err(), Error::Options);
                    assert_eq!(Chain::quote(&p).unwrap().protocol(), 17);
                }
            }
        }
    }
    let mut missing = options(&[0; 6]);
    missing[6] = 0x1e;
    assert_eq!(Chain::receive(&packet(&[(60, &missing)], 6, &TCP_HEADER)).unwrap_err(), Fault::Length { pointer: 47 });
    let mut long = options(&[0x1e, 4, 0, 0, 0, 0]);
    long[2] = 5;
    let p = packet(&[(60, &long)], 6, &TCP_HEADER);
    assert_eq!((Chain::receive(&p).unwrap_err(), parse(&p).unwrap_err()), (Fault::Length { pointer: 43 }, Error::Length));
}

#[test]
fn misplaced_hop_by_hop_unrecognized_selectors_and_truncation_limits() {
    let (dest, route) = (options(&[]), routing(253, 0, &[0; 4]));
    for (mut chain, pointer) in [
        (vec![(60, &dest[..])], 40),
        (vec![(43, &route[..]), (60, &dest[..])], 48),
        (vec![(0, &dest[..])], 40),
    ] {
        chain.push((0, &dest[..]));
        let p = packet(&chain, 6, &TCP_HEADER);
        assert_eq!(Chain::receive(&p).unwrap_err(), Fault::MisplacedHopByHop { pointer });
        assert_eq!(Chain::quote(&p).unwrap_err(), Fault::MisplacedHopByHop { pointer });
        assert_eq!(parse(&p).unwrap_err(), Error::ExtensionsUnsupported);
    }
    for (headers, sel) in [(vec![], 6), (vec![(60, &dest[..]), (43, &route[..])], 48)] {
        for proto in [50, 51, 135, 253] {
            let pkt = packet(&headers, proto, &[0xa5; 24]);
            let chain = Chain::receive(&pkt).unwrap();
            assert_eq!((chain.protocol(), chain.protocol_selector(), chain.header_len()), (proto, sel, 40 + 8 * headers.len()));
        }
    }
    let sr = srh(0, 1, &[addr("2001:db8::5"), addr("2001:db8::6")], &[]);
    let p = packet(&[(60, &dest), (43, &sr), (60, &dest)], 6, &TCP_HEADER);
    let upper = 40 + 8 + 40 + 8;
    for cut in [0, 39, 40, upper - 1, upper, p.len() - 1] {
        let short = &p[..cut];
        assert_eq!(Chain::receive(short).unwrap_err(), Fault::Truncated);
        assert_eq!(parse(short).unwrap_err(), if cut < 40 { Error::Truncated } else { Error::Length });
        if cut < upper {
            assert_eq!(Chain::quote(short).unwrap_err(), Fault::Truncated);
            assert_eq!(quote_header(short).unwrap_err(), Error::Truncated);
        } else {
            let chain = Chain::quote(short).unwrap();
            assert_eq!((chain.header_len(), chain.declared_len(), chain.completeness()), (upper, p.len(), Completeness::Truncated));
        }
    }
    let mut long = p.clone();
    long[89] = 3;
    assert_eq!(Chain::receive(&long).unwrap_err(), Fault::Length { pointer: 89 });
    assert_eq!(Chain::quote(&long[..90]).unwrap_err(), Fault::Length { pointer: 89 });
    let mut short = packet(&[(60, &dest)], 59, &[]);
    short.truncate(44);
    short[4..6].copy_from_slice(&4u16.to_be_bytes());
    assert_eq!(Chain::receive(&short).unwrap_err(), Fault::Length { pointer: 4 });
    let mut headers = vec![(60u8, &dest[..]); 8191];
    headers[0].0 = 0;
    let max_pkt = packet(&headers, 59, &[0; 7]);
    let max_chain = Chain::receive(&max_pkt).unwrap();
    assert_eq!((max_chain.header_len(), max_chain.headers().count()), (40 + 65528, 8191));
    assert_eq!(parse(&packet(&[(60, &options(&[0; 2045]))], 6, &TCP_HEADER)).unwrap().payload, &TCP_HEADER);
}

#[test]
fn routing_headers_are_skipped_without_type_specific_checks_only_when_finished() {
    let dest = options(&[]);
    for header in [routing(0, 0, &[0xff; 12]), routing(4, 0, &[200, 0xff, 0xff, 0xff]), routing(253, 0, &[0xa5; 20])] {
        let p = packet(&[(43, &header), (60, &dest)], 17, &[0; 8]);
        let parsed = parse(&p).unwrap();
        assert_eq!((parsed.ip.destination, parsed.chain.final_destination(), parsed.payload.len()), (addr(DESTINATION).into(), Some(addr(DESTINATION)), 8));
        let mut active = p;
        active[43] = 1;
        assert_eq!(Chain::receive(&active).unwrap_err(), Fault::SegmentsLeft { pointer: 42 });
        assert_eq!(parse(&active).unwrap_err(), Error::ExtensionsUnsupported);
        assert_eq!(parse_fragment(&active).unwrap_err(), Error::ExtensionsUnsupported);
    }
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
        let chain = Chain::quote(&p).unwrap();
        assert_eq!(chain.destination(), base);
        (chain.final_destination(), quote_header(&p).map(|q| q.0.destination))
    };
    assert_eq!(final_of(&[]).0, Some(base));
    assert_eq!(final_of(&[(43, &rh0(0, &[first, last]))]).0, Some(base));
    for left in 1..=3 {
        assert_eq!(final_of(&[(43, &rh0(left, &[first, middle, last]))]), (Some(last), Ok(last.into())));
    }
    let mut odd = rh0(1, &[first]);
    odd.extend_from_slice(&[0; 8]);
    odd[0] = 3;
    for h in [rh0(4, &[first, middle, last]), odd, routing(0, 1, &[0; 4])] {
        assert_eq!(final_of(&[(43, &h)]), (None, Err(Error::Quote)));
    }
    let tlv = [0, 0, 1, 4, 0, 0, 0, 0];
    for h in [srh(2, 2, &[last, middle, first], &[]), srh(3, 2, &[last, middle, first], &[]), srh(2, 2, &[last, middle, first], &tlv), srh(1, 0, &[last], &[])] {
        assert_eq!(final_of(&[(43, &h)]), (Some(last), Ok(last.into())));
    }
    let mut overrun = srh(1, 1, &[last, first], &[]);
    overrun[3] = 2;
    for h in [overrun, srh(3, 1, &[last, first], &[])] {
        assert_eq!(final_of(&[(43, &h)]), (None, Err(Error::Quote)));
    }
    assert_eq!(final_of(&[(43, &routing(253, 1, &[0; 20]))]).0, None);
    let (finished, active, dest) = (rh0(0, &[first]), srh(1, 1, &[last, first], &[]), options(&[]));
    assert_eq!(final_of(&[(43, &finished), (60, &dest), (43, &active)]).0, Some(last));
    assert_eq!(final_of(&[(43, &active), (43, &finished)]).0, None);
    assert_eq!(final_of(&[(43, &active), (43, &active)]).0, None);
    assert_eq!(final_of(&[(43, &finished), (43, &finished)]).0, Some(base));

    let mut udp = vec![0; 20];
    udp[8..].fill(0x5a);
    encode_udp(addr(SOURCE).into(), last.into(), 4000, 53, &mut udp, 12).unwrap();
    let p = packet_to(first, &[(43, &active)], PROTOCOL_UDP, &udp);
    let chain = Chain::quote(&p).unwrap();
    let upper = &p[chain.header_len()..];
    assert_eq!(pseudo_header_checksum(addr(SOURCE).into(), last.into(), PROTOCOL_UDP, upper), Ok(0));
    assert!(parse_udp(addr(SOURCE).into(), last.into(), upper).is_ok());
    assert_eq!(parse_udp(addr(SOURCE).into(), first.into(), upper).unwrap_err(), Error::Checksum);
}

#[test]
fn fragment_position_boundary_opacity_and_locate() {
    let (dest, route, first) = (options(&[]), routing(4, 0, &[0; 20]), fragment(0, true, 0x0102_0304));
    let p = packet(&[(60, &dest), (43, &route), (44, &first), (60, &dest)], 17, &[0; 8]);
    let parsed = parse_fragment(&p).unwrap();
    let f = parsed.chain.fragment().unwrap();
    assert_eq!((f.offset, f.selector, f.next_header, f.data(), f.identification, f.more_fragments, f.fragment_offset), (72, 48, 60, 80, 0x0102_0304, true, 0));
    assert_eq!((parsed.header, parsed.payload, parsed.protocol, parsed.chain.protocol(), parsed.chain.header_len(), parsed.chain.completeness(), parsed.base_layout()), (&p[..80], &p[80..], 60, 17, 88, Completeness::InitialFragment, false));
    assert_eq!(parse(&p).unwrap_err(), Error::FragmentationUnsupported);
    let report = options(&[0x9e, 0]);
    assert_eq!(parse_fragment(&packet(&[(44, &first), (60, &report)], 17, &[0; 8])).unwrap().chain.header_len(), 56);
    assert_eq!(Chain::receive(&packet(&[(60, &report), (44, &first)], 17, &[0; 8])).unwrap_err(), Fault::Option { pointer: 42, action: OptionAction::Report });
    let mut cut = packet(&[(44, &first), (60, &options(&[0; 13]))], 59, &[]);
    cut.truncate(56);
    cut[4..6].copy_from_slice(&16u16.to_be_bytes());
    assert_eq!(Chain::receive(&cut).unwrap_err(), Fault::IncompleteChain);
    assert_eq!(FragmentHeader::locate(&cut).unwrap().offset, 40);
    cut[43] &= !1;
    assert_eq!(Chain::receive(&cut).unwrap_err(), Fault::Length { pointer: 49 });
    let later = fragment(1232, false, 7);
    for next in [0, 43, 44, 60, 6, 17] {
        let p = packet(&[(60, &dest), (44, &later)], next, &[0xff; 3]);
        let parsed = parse_fragment(&p).unwrap();
        assert_eq!((parsed.chain.completeness(), parsed.protocol, parsed.chain.header_len(), parsed.payload), (Completeness::LaterFragment, next, 56, &[0xff; 3][..]));
        assert_eq!(Chain::quote(&p[..56]).unwrap().header_len(), 56);
        assert_eq!(Chain::quote(&p[..55]).unwrap_err(), Fault::Truncated);
    }
    let (segments, pad) = (routing(4, 1, &[0; 4]), [0; 7]);
    for (headers, offset) in [
        (vec![(60, &report[..]), (44, &first[..])], 48),
        (vec![(43, &segments[..]), (44, &first[..])], 48),
        (vec![(60, &pad[..]), (0, &pad[..]), (44, &first[..])], 56),
    ] {
        let p = packet(&headers, 17, &[0; 8]);
        assert!(Chain::receive(&p).is_err());
        let f = FragmentHeader::locate(&p).unwrap();
        assert_eq!((f.offset, f.selector, f.identification, f.more_fragments), (offset, offset - 8, 0x0102_0304, true));
    }
    let mut broken = packet(&[(60, &report), (44, &first)], 17, &[0; 8]);
    broken[41] = 9;
    assert_eq!((FragmentHeader::locate(&broken), FragmentHeader::locate(&broken[..47]), FragmentHeader::locate(&packet(&[(60, &report)], 17, &[0; 8]))), (None, None, None));
}
