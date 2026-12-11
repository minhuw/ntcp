#![cfg(feature = "ipv6")]
mod common;
use common::{ip_pair, reseal_icmp, v6_packet};
use std::net::Ipv6Addr;

use ntcp_icmp::*;

const SOURCE: &str = "2001:db8::1";
const ROUTER: &str = "2001:db8:9::1";
const SEGMENT: &str = "2001:db8:a::1";
const MIDDLE: &str = "2001:db8:b::1";
const FINAL: &str = "2001:db8:c::1";

fn addr(s: &str) -> Ipv6Addr { s.parse().unwrap() }
fn packet(dst: &str, headers: &[(u8, &[u8])], proto: u8, upper: &[u8]) -> Vec<u8> {
    v6_packet(addr(SOURCE), addr(dst), headers, proto, upper)
}
fn srh(left: u8, last: u8, list: &[&str]) -> Vec<u8> {
    let mut r = vec![(2 * list.len()) as u8, 4, left, last, 0, 0, 0];
    for a in list { r.extend_from_slice(&addr(a).octets()); }
    r
}
fn rh0(left: u8, list: &[&str]) -> Vec<u8> {
    let mut r = vec![(2 * list.len()) as u8, 0, left, 0, 0, 0, 0];
    for a in list { r.extend_from_slice(&addr(a).octets()); }
    r
}
fn tcp(dst: &str) -> Vec<u8> {
    let mut b = vec![0; 60];
    let len = ntcp::wire::encode(
        ip_pair(SOURCE, dst),
        ntcp::wire::Header { source_port: 1234, destination_port: 8080, sequence: 0x89ab_cdef, acknowledgment: 0, flags: ntcp::wire::SYN, window: 1024, urgent_pointer: 0 },
        &[],
        &[],
        &mut b,
    )
    .unwrap();
    b.truncate(len);
    b
}
fn error(kind: u8, code: u8, word: u32, outer_headers: &[(u8, &[u8])], quote: &[u8]) -> Vec<u8> {
    let mut icmp = vec![kind, code, 0, 0];
    icmp.extend_from_slice(&word.to_be_bytes());
    icmp.extend_from_slice(quote);
    reseal_icmp(true, ip_pair(ROUTER, SOURCE), &mut icmp);
    v6_packet(addr(ROUTER), addr(SOURCE), outer_headers, 58, &icmp)
}
fn ptb(quote: &[u8]) -> Vec<u8> { error(2, 0, 1280, &[], quote) }

//= https://www.rfc-editor.org/rfc/rfc8201#section-5.2
//= type=test
//= reason=Quote decoding walks the bounded quoted chain and locates the destination from the Routing header before the upper layer (ntcp_ip_common Chain::final_destination): with no Routing header or Segments Left equal to zero, the Destination Address field of the IPv6 header; with Segments Left greater than zero, by Routing type, the user's recorded disposition (decision A, D8) of this note, written for the Type 0 header: a Type 0 header's last address Address[n] (even Hdr Ext Len, 1 <= Segments Left <= n), and a Segment Routing Header's Segment List[0], its final segment (RFC 8754 section 2 stores the list in reverse; 2(Last Entry + 1) <= Hdr Ext Len and Segments Left <= Last Entry + 1); an unknown type, or an earlier Routing header still active, declines attribution rather than guessing. Type 0 evidence is quote-decoder evidence only: no Type 0 header is ever originated. A PTB quoting the Host's own SRH output is correlated only after the quoted list is validated against the route generation that authorized the submission (Segments Left and the base Destination Address may advance in flight). ntcp-icmp's extension_quote tests (an SRH and a Type 0 header whose first and last addresses differ, advanced and finished SRHs, unknown and ambiguous declines), the Host segment_routes PTB tests and the integration/rfc_host srh tun_echo case, in which a kernel PTB quotes Segments Left 1 with a base Destination Address S1 different from the final destination, verify it.
//# Note: if the original packet contained a Routing header, the Routing header should be used to determine the location of the destination address within the original packet. If Segments Left is equal to zero, the destination address is in the Destination Address field in the IPv6 header. If Segments Left is greater than zero, the destination address is the last address (Address[n]) in the Routing header.
#[test]
fn routed_quotes_correlate_with_the_type_specific_final_destination() {
    let segment = tcp(FINAL);
    let header = srh(2, 2, &[FINAL, MIDDLE, SEGMENT]);
    let quoted = packet(SEGMENT, &[(43, &header)], 6, &segment);
    let fb = decode_icmp(&ptb(&quoted)).unwrap();
    assert_eq!(
        (fb.candidate_mtu, fb.quoted.ip, usize::from(fb.quoted.ip_header_len), fb.quoted.ip_packet_len as usize, fb.quoted.source_port, fb.quoted.sequence),
        (Some(1280), ip_pair(SOURCE, FINAL), 96, quoted.len(), 1234, 0x89ab_cdef)
    );
    assert_eq!(ntcp_ip_common::pseudo_header_checksum(addr(SOURCE).into(), addr(FINAL).into(), 6, &quoted[96..]), Ok(0));
    for (dst, hdr) in [
        (MIDDLE, srh(1, 2, &[FINAL, MIDDLE, SEGMENT])),
        (FINAL, srh(0, 2, &[FINAL, MIDDLE, SEGMENT])),
        (SEGMENT, rh0(2, &[MIDDLE, FINAL])),
    ] {
        assert_eq!(decode_icmp(&ptb(&packet(dst, &[(43, &hdr)], 6, &segment))).unwrap().quoted.ip, ip_pair(SOURCE, FINAL));
    }
    let mut unknown = srh(1, 1, &[FINAL, SEGMENT]);
    unknown[1] = 253;
    let active = srh(1, 1, &[FINAL, SEGMENT]);
    for headers in [vec![(43, &unknown[..])], vec![(43, &active[..]), (43, &active[..])]] {
        assert_eq!(decode_icmp(&ptb(&packet(SEGMENT, &headers, 6, &segment))).unwrap_err(), Error::Quote);
    }
    let mut corrupt = ptb(&quoted);
    corrupt[44] ^= 1;
    assert_eq!(decode_icmp(&corrupt).unwrap_err(), Error::Checksum);
}

#[test]
fn quoted_chains_fragments_outer_extensions_and_error_bounds() {
    let segment = tcp(FINAL);
    let options = [0, 0x9e, 0, 1, 2, 0, 0];
    let header = srh(1, 1, &[FINAL, SEGMENT]);
    let quoted = packet(SEGMENT, &[(60, &options), (43, &header)], 6, &segment);
    let hl = 88;
    for cut in [0, 39, 40, hl - 1, hl, hl + 7] {
        assert!(matches!(decode_icmp_quote(&ptb(&quoted[..cut])), Err(Error::Truncated | Error::Quote)));
    }
    for cut in [hl + 8, quoted.len()] {
        let fb = decode_icmp_quote(&ptb(&quoted[..cut])).unwrap();
        assert_eq!((fb.quoted.ip, usize::from(fb.quoted.ip_header_len), fb.quoted.ip_packet_len as usize), (ip_pair(SOURCE, FINAL), hl, quoted.len()));
        assert!(matches!(fb.quoted.transport, QuotedTransport::Tcp { source_port: 1234, destination_port: 8080, .. }));
    }

    let mut udp = vec![0; 16];
    ntcp_ip_common::encode_udp(addr(SOURCE).into(), addr(FINAL).into(), 4000, 53, &mut udp, 8).unwrap();
    let first = [0u8, 0, 1, 0, 0, 0, 9];
    let fb = decode_icmp_quote(&ptb(&packet(SEGMENT, &[(43, &header), (44, &first)], 17, &udp))).unwrap();
    let fr = fb.quoted.fragment.unwrap();
    assert_eq!((fr.offset, fr.more_fragments, fr.data(), fb.quoted.ip, fb.quoted.ip_header_len), (0, true, &udp[..8], ip_pair(SOURCE, FINAL), 88));
    assert!(matches!(fb.quoted.transport, QuotedTransport::Udp { destination_port: 53, .. }));
    let later = [0u8, 0x04, 0xd0, 0, 0, 0, 9];
    let q_later = packet(SEGMENT, &[(43, &header), (44, &later)], 6, &udp);
    let fb = decode_icmp_quote(&ptb(&q_later)).unwrap();
    let fr = fb.quoted.fragment.unwrap();
    assert_eq!((fr.offset, fr.more_fragments, fb.quoted.transport, fb.quoted.ip_header_len), (1232, false, QuotedTransport::Other, 88));
    assert_eq!(decode_icmp(&ptb(&q_later)).unwrap_err(), Error::FragmentationUnsupported);

    let plain = packet(SEGMENT, &[], 6, &tcp(SEGMENT));
    let padding = [0, 1, 4, 0, 0, 0, 0];
    let fb = decode_icmp_quote(&error(2, 0, 1280, &[(60, &padding)], &plain)).unwrap();
    assert_eq!((fb.outer, fb.candidate_mtu), (ip_pair(ROUTER, SOURCE), Some(1280)));
    assert_eq!(decode_icmp_quote(&error(2, 0, 1280, &[(60, &[0, 0x5e, 0, 1, 2, 0, 0])], &plain)).unwrap_err(), Error::Options);
    assert_eq!(decode_icmp_quote(&error(2, 0, 1280, &[(43, &srh(1, 1, &[SOURCE, SEGMENT]))], &plain)).unwrap_err(), Error::ExtensionsUnsupported);
    assert_eq!(decode_icmp_quote(&error(4, 3, 0, &[], &plain)).unwrap().code, 3);
    assert_eq!(decode_icmp_quote(&error(4, 4, 0, &[], &plain)).unwrap_err(), Error::ProtocolUnsupported);

    let invoking = vec![0x60; 2000];
    let reply = ip_pair(SOURCE, ROUTER);
    let mut msg = vec![0; 2000];
    for outer in [40, 40 + 8 + 32, 1272] {
        let n = encode_error(reply, ErrorMessage::ReassemblyTimeExceeded, &invoking, outer, &mut msg).unwrap();
        assert_eq!((outer + n, icmpv6_checksum(reply, &msg[..n]).unwrap()), (1280, 0));
    }
    for (outer, expected) in [(39, Error::Invalid), (1273, Error::Length), (1280, Error::Length), (1281, Error::Length), (usize::MAX, Error::Length)] {
        let before = msg.clone();
        assert_eq!(encode_error(reply, ErrorMessage::ReassemblyTimeExceeded, &invoking, outer, &mut msg).unwrap_err(), expected);
        assert_eq!(msg, before);
    }
}
