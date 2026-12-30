#![cfg(feature = "ipv6")]
use core::net::Ipv6Addr;
use ntcp::IpMetadata;
use ntcp_icmp::*;

const SOURCE: &str = "2001:db8::1";
const ROUTER: &str = "2001:db8:9::1";
const SEGMENT: &str = "2001:db8:a::1";
const MIDDLE: &str = "2001:db8:b::1";
const FINAL: &str = "2001:db8:c::1";

fn addr(s: &str) -> Ipv6Addr { s.parse().unwrap() }
fn ip_pair(s: &str, d: &str) -> IpMetadata { IpMetadata { source: addr(s).into(), destination: addr(d).into() } }
fn v6_pkt(src: &str, dst: &str, hdrs: &[(u8, &[u8])], proto: u8, upper: &[u8]) -> Vec<u8> {
    let mut b = vec![0; 40];
    (b[0], b[7]) = (0x60, 64);
    b[8..24].copy_from_slice(&addr(src).octets());
    b[24..40].copy_from_slice(&addr(dst).octets());
    let mut sel = 6;
    for (k, rest) in hdrs { b[sel] = *k; sel = b.len(); b.push(0); b.extend_from_slice(rest); }
    b[sel] = proto;
    b.extend_from_slice(upper);
    let plen = (b.len() - 40) as u16;
    b[4..6].copy_from_slice(&plen.to_be_bytes());
    b
}
fn rthdr(kind: u8, left: u8, last: u8, list: &[&str]) -> Vec<u8> {
    let mut r = vec![(2 * list.len()) as u8, kind, left, last, 0, 0, 0];
    for a in list { r.extend_from_slice(&addr(a).octets()); }
    r
}
fn tcp(dst: &str) -> Vec<u8> {
    let mut b = vec![0; 60];
    let n = ntcp::wire::encode(ip_pair(SOURCE, dst), ntcp::wire::Header { source_port: 1234, destination_port: 8080, sequence: 0x89ab_cdef, acknowledgment: 0, flags: ntcp::wire::SYN, ae: false, window: 1024, urgent_pointer: 0 }, &[], &[], &mut b).unwrap();
    b.truncate(n);
    b
}
fn err_pkt(kind: u8, code: u8, word: u32, outer: &[(u8, &[u8])], quote: &[u8]) -> Vec<u8> {
    let mut icmp = [vec![kind, code, 0, 0], word.to_be_bytes().to_vec(), quote.to_vec()].concat();
    let sum = icmpv6_checksum(ip_pair(ROUTER, SOURCE), &icmp).unwrap();
    icmp[2..4].copy_from_slice(&sum.to_be_bytes());
    v6_pkt(ROUTER, SOURCE, outer, 58, &icmp)
}
fn ptb(quote: &[u8]) -> Vec<u8> { err_pkt(2, 0, 1280, &[], quote) }

//= https://www.rfc-editor.org/rfc/rfc8201#section-5.2
//= type=test
//= reason=Quote decoding walks the bounded quoted chain and locates the destination from the Routing header before the upper layer (ntcp_ip_common Chain::final_destination): with no Routing header or Segments Left equal to zero, the Destination Address field of the IPv6 header; with Segments Left greater than zero, by Routing type, the user's recorded disposition (decision A, D8) of this note, written for the Type 0 header: a Type 0 header's last address Address[n] (even Hdr Ext Len, 1 <= Segments Left <= n), and a Segment Routing Header's Segment List[0], its final segment (RFC 8754 section 2 stores the list in reverse; 2(Last Entry + 1) <= Hdr Ext Len and Segments Left <= Last Entry + 1); an unknown type, or an earlier Routing header still active, declines attribution rather than guessing. Type 0 evidence is quote-decoder evidence only: no Type 0 header is ever originated. A PTB quoting the Host's own SRH output is correlated only after the quoted list is validated against the route generation that authorized the submission (Segments Left and the base Destination Address may advance in flight). ntcp-icmp's extension_quote tests (an SRH and a Type 0 header whose first and last addresses differ, advanced and finished SRHs, unknown and ambiguous declines), the Host segment_routes PTB tests and the integration/rfc_host srh tun_echo case, in which a kernel PTB quotes Segments Left 1 with a base Destination Address S1 different from the final destination, verify it.
//# Note: if the original packet contained a Routing header, the Routing header should be used to determine the location of the destination address within the original packet. If Segments Left is equal to zero, the destination address is in the Destination Address field in the IPv6 header. If Segments Left is greater than zero, the destination address is the last address (Address[n]) in the Routing header.
#[test]
fn routed_quotes_correlate_with_the_type_specific_final_destination() {
    let seg = tcp(FINAL);
    let quoted = v6_pkt(SOURCE, SEGMENT, &[(43, &rthdr(4, 2, 2, &[FINAL, MIDDLE, SEGMENT]))], 6, &seg);
    let fb = decode_icmp(&ptb(&quoted)).unwrap();
    assert_eq!((fb.candidate_mtu, fb.quoted.ip, fb.quoted.ip_header_len, fb.quoted.ip_packet_len as usize, fb.quoted.source_port, fb.quoted.sequence), (Some(1280), ip_pair(SOURCE, FINAL), 96, quoted.len(), 1234, 0x89ab_cdef));
    assert_eq!(ntcp_ip_common::pseudo_header_checksum(addr(SOURCE).into(), addr(FINAL).into(), 6, &quoted[96..]), Ok(0));
    for (dst, hdr) in [(MIDDLE, rthdr(4, 1, 2, &[FINAL, MIDDLE, SEGMENT])), (FINAL, rthdr(4, 0, 2, &[FINAL, MIDDLE, SEGMENT])), (SEGMENT, rthdr(0, 2, 0, &[MIDDLE, FINAL]))] {
        assert_eq!(decode_icmp(&ptb(&v6_pkt(SOURCE, dst, &[(43, &hdr)], 6, &seg))).unwrap().quoted.ip, ip_pair(SOURCE, FINAL));
    }
    let (unk, active) = (rthdr(253, 1, 1, &[FINAL, SEGMENT]), rthdr(4, 1, 1, &[FINAL, SEGMENT]));
    for hdrs in [vec![(43, &unk[..])], vec![(43, &active[..]), (43, &active[..])]] {
        assert_eq!(decode_icmp(&ptb(&v6_pkt(SOURCE, SEGMENT, &hdrs, 6, &seg))).unwrap_err(), Error::Quote);
    }
    let mut corrupt = ptb(&quoted);
    corrupt[44] ^= 1;
    assert_eq!(decode_icmp(&corrupt).unwrap_err(), Error::Checksum);
}

#[test]
fn quoted_chains_fragments_outer_extensions_and_error_bounds() {
    let (seg, hdr) = (tcp(FINAL), rthdr(4, 1, 1, &[FINAL, SEGMENT]));
    let quoted = v6_pkt(SOURCE, SEGMENT, &[(60, &[0, 0x9e, 0, 1, 2, 0, 0]), (43, &hdr)], 6, &seg);
    for cut in [0, 39, 40, 87, 88, 95] { assert!(matches!(decode_icmp_quote(&ptb(&quoted[..cut])), Err(Error::Truncated | Error::Quote))); }
    for cut in [96, quoted.len()] {
        let fb = decode_icmp_quote(&ptb(&quoted[..cut])).unwrap();
        assert_eq!((fb.quoted.ip, fb.quoted.ip_header_len, fb.quoted.ip_packet_len as usize), (ip_pair(SOURCE, FINAL), 88, quoted.len()));
        assert!(matches!(fb.quoted.transport, QuotedTransport::Tcp { source_port: 1234, destination_port: 8080, .. }));
    }
    let mut udp = vec![0; 16];
    ntcp_ip_common::encode_udp(addr(SOURCE).into(), addr(FINAL).into(), 4000, 53, &mut udp, 8).unwrap();
    let fb = decode_icmp_quote(&ptb(&v6_pkt(SOURCE, SEGMENT, &[(43, &hdr), (44, &[0, 0, 1, 0, 0, 0, 9])], 17, &udp))).unwrap();
    let fr = fb.quoted.fragment.unwrap();
    assert_eq!((fr.offset, fr.more_fragments, fr.data(), fb.quoted.ip, fb.quoted.ip_header_len), (0, true, &udp[..8], ip_pair(SOURCE, FINAL), 88));
    assert!(matches!(fb.quoted.transport, QuotedTransport::Udp { destination_port: 53, .. }));
    let q_later = v6_pkt(SOURCE, SEGMENT, &[(43, &hdr), (44, &[0, 4, 0xd0, 0, 0, 0, 9])], 6, &udp);
    let fb = decode_icmp_quote(&ptb(&q_later)).unwrap();
    let fr = fb.quoted.fragment.unwrap();
    assert_eq!((fr.offset, fr.more_fragments, fb.quoted.transport, fb.quoted.ip_header_len, decode_icmp(&ptb(&q_later)).unwrap_err()), (1232, false, QuotedTransport::Other, 88, Error::FragmentationUnsupported));

    let plain = v6_pkt(SOURCE, SEGMENT, &[], 6, &tcp(SEGMENT));
    assert_eq!(decode_icmp_quote(&err_pkt(2, 0, 1280, &[(60, &[0, 1, 4, 0, 0, 0, 0])], &plain)).unwrap().candidate_mtu, Some(1280));
    assert_eq!((decode_icmp_quote(&err_pkt(2, 0, 1280, &[(60, &[0, 0x5e, 0, 1, 2, 0, 0])], &plain)).unwrap_err(), decode_icmp_quote(&err_pkt(2, 0, 1280, &[(43, &rthdr(4, 1, 1, &[SOURCE, SEGMENT]))], &plain)).unwrap_err(), decode_icmp_quote(&err_pkt(4, 3, 0, &[], &plain)).unwrap().code, decode_icmp_quote(&err_pkt(4, 4, 0, &[], &plain)).unwrap_err()), (Error::Options, Error::ExtensionsUnsupported, 3, Error::ProtocolUnsupported));

    let (invoking, reply, mut msg) = (vec![0x60; 2000], ip_pair(SOURCE, ROUTER), vec![0; 2000]);
    for outer in [40, 80, 1272] {
        let n = encode_error(reply, ErrorMessage::ReassemblyTimeExceeded, &invoking, outer, &mut msg).unwrap();
        assert_eq!((outer + n, icmpv6_checksum(reply, &msg[..n]).unwrap()), (1280, 0));
    }
    for (outer, err) in [(39, Error::Invalid), (1273, Error::Length), (1280, Error::Length), (1281, Error::Length), (usize::MAX, Error::Length)] {
        let before = msg.clone();
        assert_eq!(encode_error(reply, ErrorMessage::ReassemblyTimeExceeded, &invoking, outer, &mut msg), Err(err));
        assert_eq!(msg, before);
    }
}
