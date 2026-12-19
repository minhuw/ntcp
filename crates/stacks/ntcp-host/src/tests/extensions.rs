use super::common::{
    STD_ICMP_OUT, Side, drain_icmp, echo_packet, icmp_payload, input_plain, ip_datagram, ip_meta,
    make_side_ex, open_udp, read_all, udp_datagram,
};
use super::*;

const REASM: ReassemblyLimits = ReassemblyLimits { assemblies: 4, fragments: 600, buffered_bytes: 16384 + 600 * DESCRIPTOR, ipv4_datagram: 4096, ipv6_datagram: 8192, ipv4_timeout_seconds: 60 };
const BIG: ReassemblyLimits = ReassemblyLimits { assemblies: 1, fragments: 8200, buffered_bytes: 66000 + 8200 * DESCRIPTOR, ipv4_datagram: 4096, ipv6_datagram: 65575, ipv4_timeout_seconds: 60 };
const UDP_L: UdpLimits = UdpLimits { flows: 1, receive_datagrams: 2, max_payload: 4000, events: 1, evicted_signatures: 1, probe_receipts: 2 };

fn side(local: SocketAddr, id: u64, cfg: &EndpointConfig, r: ReassemblyLimits) -> Side {
    let mut s = make_side_ex(local, id, cfg.clone(), DatagramLimits::default(), UDP_L, STD_ICMP_OUT, r, false);
    s.0.ports[0].as_mut().unwrap().receive.ipv6 = Ipv6Receive::Extensions; s
}
fn chain(pkt: &[u8], hdrs: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let (mut next, mut bodies) = (pkt[6], hdrs.iter().map(|h| h.1.clone()).collect::<Vec<_>>());
    for i in (0..bodies.len()).rev() { bodies[i][0] = next; next = hdrs[i].0; }
    let mut out = pkt[..40].to_vec(); out[6] = next;
    for b in bodies { out.extend_from_slice(&b); }
    out.extend_from_slice(&pkt[40..]);
    let plen = (out.len() - 40) as u16; out[4..6].copy_from_slice(&plen.to_be_bytes()); out
}
fn ext(o: &[u8]) -> Vec<u8> { let mut h = vec![0, 0]; h.extend_from_slice(o); h.resize(h.len().div_ceil(8) * 8, 0); h[1] = (h.len() / 8 - 1) as u8; h }
fn rth(kind: u8, left: u8, units: u8) -> Vec<u8> { let mut h = vec![0; (usize::from(units) + 1) * 8]; (h[1], h[2], h[3]) = (units, kind, left); h }
fn fhdr(off: usize, more: bool, id: u32) -> Vec<u8> { let mut h = vec![0; 8]; h[2..4].copy_from_slice(&(off as u16 | u16::from(more)).to_be_bytes()); h[4..8].copy_from_slice(&id.to_be_bytes()); h }
fn piece(whole: &[u8], pfx: &[(u8, Vec<u8>)], id: u32, off: usize, len: usize) -> Vec<u8> {
    let mut base = whole[..40].to_vec(); base.extend_from_slice(&whole[40 + off..40 + off + len]);
    let mut h = pfx.to_vec(); h.push((44, fhdr(off, off + len < whole.len() - 40, id))); chain(&base, &h)
}
fn raw_f(base: &[u8], pfx: &[(u8, Vec<u8>)], proto: u8, off: usize, more: bool, d: &[u8], id: u32) -> Vec<u8> {
    let mut p = base[..40].to_vec(); p[6] = proto; p.extend_from_slice(d);
    let mut h = pfx.to_vec(); h.push((44, fhdr(off, more, id))); chain(&p, &h)
}
fn problem(s: &mut Side, now: u64, local: IpAddr, remote: IpAddr, inv: &[u8]) -> (u8, u32) {
    let fs = drain_icmp(s, now); assert_eq!(fs.len(), 1);
    let (outer, m) = icmp_payload(&fs[0]);
    let q = (m.len() - 8).min(inv.len());
    assert_eq!((outer, m[0], ntcp_icmp::icmpv6_checksum(outer, m), &m[8..8 + q]), (ip_meta(local, remote), 4, Ok(0), &inv[..q]));
    (m[1], u32::from_be_bytes(m[4..8].try_into().unwrap()))
}

//= https://www.rfc-editor.org/rfc/rfc8200#section-4
//= type=test
//# If, as a result of processing a header, the destination node is required
//# to proceed to the next header but the Next Header value in the current
//# header is unrecognized by the node, it should discard the packet and
//# send an ICMP Parameter Problem message to the source of the packet, with
//# an ICMP Code value of 1 ("unrecognized Next Header type encountered")
//# and the ICMP Pointer field containing the offset of the unrecognized
//# value within the original packet.
//= https://www.rfc-editor.org/rfc/rfc8200#section-4.2
//= type=test
//# The Option Type identifiers are internally encoded such that their
//# highest-order 2 bits specify the action that must be taken if the processing
//# IPv6 node does not recognize the Option Type:
//#
//#    00 - skip over this option and continue processing the header.
//#
//#    01 - discard the packet.
//= https://www.rfc-editor.org/rfc/rfc8200#section-4.2
//= type=test
//#    11 - discard the packet and, only if the packet's Destination
//#         Address was not a multicast address, send an ICMP Parameter
//#         Problem, Code 2, message to the packet's Source Address,
//#         pointing to the unrecognized Option Type.
//= https://www.rfc-editor.org/rfc/rfc8200#section-4.4
//= type=test
//# If Segments Left is zero, the node must ignore the Routing header and
//# proceed to process the next header in the packet, whose type is identified
//# by the Next Header field in the Routing header. If Segments Left is
//# non-zero, the node must discard the packet and send an ICMP Parameter
//# Problem, Code 0, message to the packet's Source Address, pointing to the
//# unrecognized Routing Type.
//= https://www.rfc-editor.org/rfc/rfc4443#section-3.4
//= type=test
//# If an IPv6 node processing a packet finds a problem with a field in the
//# IPv6 header or extension headers such that it cannot complete processing
//# the packet, it MUST discard the packet and SHOULD originate an ICMPv6
//# Parameter Problem message to the packet's source
//= https://www.rfc-editor.org/rfc/rfc5095#section-3
//= type=test
//# An IPv6 node that receives a packet with a destination address assigned to
//# it and that contains an RH0 extension header MUST NOT execute the algorithm
//# specified in the latter part of Section 4.4 of [RFC2460] for RH0. Instead,
//# such packets MUST be processed according to the behaviour specified in
//# Section 4.4 of [RFC2460] for a datagram that includes an unrecognised
//# Routing Type value, namely:
//#
//#    If Segments Left is zero, the node must ignore the Routing header and
//#    proceed to process the next header in the packet, whose type is
//#    identified by the Next Header field in the Routing header.
//#
//#    If Segments Left is non-zero, the node must discard the packet and
//#    send an ICMP Parameter Problem, Code 0, message to the packet's Source
//#    Address, pointing to the unrecognized Routing Type.
#[test]
fn extension_dispatch_refusals_suppression_and_port_unreachable() {
    let (cfg, (local, remote)) = (config(4), addresses(true));
    let (to_us, sec) = (ip_meta(remote.ip(), local.ip()), cfg.connection.timebase.units_per_second);
    let mut a = side(local, 81, &cfg, REASM);
    let (flow, mut buf) = (open_udp(&mut a, local, None, 0), [0; 64]);
    let chains: [&[(u8, Vec<u8>)]; 3] = [&[(0, ext(&[0x3e, 2, 9, 9, 1, 0]))], &[(0, ext(&[])), (60, ext(&[1, 2, 0, 0])), (43, rth(0, 0, 2)), (43, rth(4, 0, 4)), (60, ext(&[0x07, 1, 5]))], &[(43, rth(0, 0, 0)), (60, ext(&[0; 14]))]];
    for (n, hdrs) in chains.iter().enumerate() {
        let pl = [n as u8; 21];
        assert_eq!((input_plain(&mut a, 1, &chain(&udp_datagram(to_us, (remote.port(), local.port()), &pl), hdrs)), a.0.udp_receive(flow, &mut buf).unwrap(), &buf[..21]), (Ok(ntcp::InputDisposition::Processed), Some((remote, 21)), &pl[..]));
        assert_eq!(input_plain(&mut a, 2, &chain(&echo_packet(to_us, ntcp_icmp::EchoKind::Request, 0x4242, n as u16, &pl), hdrs)), Ok(ntcp::InputDisposition::Processed));
        let fs = drain_icmp(&mut a, 2); let (o, m) = icmp_payload(&fs[0]);
        assert_eq!((fs.len(), ntcp_icmp::decode_echo(o, m).unwrap().data), (1, &pl[..]));
    }
    let mut corrupt = chain(&udp_datagram(to_us, (remote.port(), local.port()), &[1; 8]), chains[1]);
    *corrupt.last_mut().unwrap() ^= 1; let _ = input_plain(&mut a, 3, &corrupt); assert_eq!(a.0.udp_receive(flow, &mut buf).unwrap(), None);

    let (mut b, l, mut now, mut wr) = (managed(remote, 82, cfg.clone()), a.1.listen(local, 4).unwrap(), 10, 0);
    let id = b.1.connect_with_path_provider(0, remote, local, options(&cfg, 0), &mut b.0).unwrap();
    for _ in 0..64 {
        now += 10; let mut work = false;
        if let Some(f) = emit(&mut b.0, &mut b.1, now) { input_plain(&mut a, now + 1, &chain(&f, &[(60, ext(&[1, 2, 0, 0]))])).unwrap(); work = true; }
        if let Some(f) = emit(&mut a.0, &mut a.1, now + 2) { input(&mut b.0, &mut b.1, b.2, now + 3, &f, 0); work = true; }
        if !work { if wr != 0 { break; } wr = b.1.write(id, &[7; 300]).unwrap(); }
    }
    let child = a.1.accept(l).unwrap(); assert_eq!(read_all(&mut a, child), [7; 300]);

    let (mut a, base) = (side(local, 83, &cfg, REASM), udp_datagram(to_us, (remote.port(), local.port()), &[3; 16]));
    let (mut nh51, mut nh50, mut short) = (base.clone(), base.clone(), chain(&ip_datagram(to_us, 59, &[]), &[(60, ext(&[0; 14]))]));
    (nh51[6], nh50[6]) = (51, 50); short[4..6].copy_from_slice(&8u16.to_be_bytes()); short.truncate(48);
    for (n, (f, exp)) in [
        (chain(&base, &[(60, ext(&[1, 0, 0x9e, 1, 0]))]), Some((2, 44))), (chain(&base, &[(0, ext(&[0xde, 0]))]), Some((2, 42))),
        (chain(&base, &[(60, ext(&[0x5e, 0]))]), None), (chain(&base, &[(60, ext(&[])), (0, ext(&[]))]), Some((1, 40))),
        (chain(&nh50, &[(60, ext(&[]))]), Some((1, 40))), (nh51, Some((1, 6))), (chain(&base, &[(43, rth(0, 1, 2))]), Some((0, 42))),
        (chain(&base, &[(60, ext(&[])), (43, rth(4, 1, 2))]), Some((0, 50))), (chain(&base, &[(60, ext(&[1, 9]))]), Some((0, 43))), (short, Some((0, 41))),
    ].into_iter().enumerate() {
        let t = sec * n as u64; assert!(input_plain(&mut a, t, &f).is_err(), "case {n}");
        match exp { Some(e) => assert_eq!(problem(&mut a, t, local.ip(), remote.ip(), &f), e), None => assert!(drain_icmp(&mut a, t).is_empty()) }
    }
    let mis = [(60, ext(&[])), (0, ext(&[]))];
    for m in [[1u8, 4, 0, 0, 0, 0, 0, 0], [137, 0, 0, 0, 0, 0, 0, 0]] { assert!(input_plain(&mut a, 20 * sec, &chain(&ip_datagram(to_us, 58, &m), &mis)).is_err() && drain_icmp(&mut a, 20 * sec).is_empty()); }
    let req = chain(&echo_packet(to_us, ntcp_icmp::EchoKind::Request, 1, 1, &[2; 8]), &mis);
    assert!(input_plain(&mut a, 21 * sec, &req).is_err() && problem(&mut a, 21 * sec, local.ip(), remote.ip(), &req) == (1, 40));
    let mut mcast = chain(&base, &[(60, ext(&[0x9e, 0]))]); mcast[8] = 0xff;
    assert!(input_plain(&mut a, 22 * sec, &mcast).is_err() && drain_icmp(&mut a, 22 * sec).is_empty());
    // Unicast-only host scope: IPv6 multicast Destination Address (ff00::/8) with action 10 is rejected silently.
    let mut mcast_dst = chain(&base, &[(60, ext(&[0x9e, 0]))]); mcast_dst[24] = 0xff;
    assert!(input_plain(&mut a, 23 * sec, &mcast_dst).is_err() && drain_icmp(&mut a, 23 * sec).is_empty());

    let (mut a, mut out) = (side(local, 84, &cfg, REASM), vec![0; 8192]);
    let (rep_f, unl_f, rtd_f) = (chain(&base, &[(60, ext(&[0x9e, 0]))]), chain(&base, &[(60, ext(&[0xde, 0]))]), chain(&base, &[(43, rth(0, 1, 2))]));
    for f in [&unl_f, &rtd_f] { assert!(a.0.receive(a.2, 1, f, true, &mut out).is_err() && drain_icmp(&mut a, 1).is_empty()); }
    assert!(a.0.receive(a.2, 1, &rep_f, true, &mut out).is_err() && problem(&mut a, 1, local.ip(), remote.ip(), &rep_f) == (2, 42));
    assert_eq!((0..12).map(|_| { let _ = input_plain(&mut a, 2, &unl_f); drain_icmp(&mut a, 2).len() }).sum::<usize>(), 5);

    let (mut a, dgram) = (side(local, 86, &cfg, REASM), udp_datagram(to_us, (remote.port(), 9), &[5; 32]));
    assert_eq!(input_plain(&mut a, 1, &dgram), Ok(ntcp::InputDisposition::Dropped));
    let fs = drain_icmp(&mut a, 1); let (_, m) = icmp_payload(&fs[0]);
    assert_eq!((fs.len(), &m[..2], &m[8..]), (1, &[1, 4][..], &dgram[..]));
    let Ok(Received::Datagram(r)) = a.0.receive(a.2, 2, &dgram, true, &mut out) else { panic!() };
    let proc = a.0.process(r, None).unwrap();
    assert!(proc.link_multicast() && a.0.input_datagram(&mut a.1, 2, proc, RxPacketMetadata::default(), 0) == Ok(ntcp::InputDisposition::Dropped) && drain_icmp(&mut a, 2).is_empty());
}

//= https://www.rfc-editor.org/rfc/rfc8200#section-4.5
//= type=test
//# If the length of a fragment, as derived from the fragment packet's
//# Payload Length field, is not a multiple of 8 octets and the M flag of
//# that fragment is 1, then that fragment must be discarded and an ICMP
//# Parameter Problem, Code 0, message should be sent to the source of the
//# fragment, pointing to the Payload Length field of the fragment packet.
//= https://www.rfc-editor.org/rfc/rfc8200#section-4.5
//= type=test
//# If the length and offset of a fragment are such that the Payload Length
//# of the packet reassembled from that fragment would exceed 65,535 octets,
//# then that fragment must be discarded
//= https://www.rfc-editor.org/rfc/rfc6946#section-4
//= type=test
//# Additionally, if any fragments with the same set {IPv6 Source Address,
//# IPv6 Destination Address, Fragment Identification} are present in the
//# fragment reassembly queue when the atomic fragment is received, such
//# fragments MUST NOT be discarded upon receipt of the "colliding" IPv6
//# atomic fragment, since IPv6 atomic fragments MUST NOT interfere with
//# "normal" fragmented traffic.
//= https://www.rfc-editor.org/rfc/rfc7112#section-5
//= type=test
//# If a host or intermediate system discards a First Fragment because it
//# does not satisfy the above-stated requirement and sends an ICMPv6 error
//# message due to the discard, then the ICMPv6 error message MUST be Type 4
//# ("Parameter Problem") and MUST use Code 3 ("First Fragment has incomplete
//# IPv6 Header Chain"). The Pointer field contained by the ICMPv6 Parameter
//# Problem message MUST be set to zero.
#[test]
fn extension_reassembly_and_fragment_errors() {
    let (cfg, (local, remote)) = (config(2), addresses(true));
    let (to_us, mut out, mut a) = (ip_meta(remote.ip(), local.ip()), vec![0; 8192], side(local, 85, &cfg, REASM));
    let (flow, pl) = (open_udp(&mut a, local, None, 0), (0..3000).map(|i| (i * 11) as u8).collect::<Vec<_>>());
    let whole = chain(&udp_datagram(to_us, (remote.port(), local.port()), &pl), &[(60, ext(&[1, 4, 0, 0, 0, 0]))]);
    let mut padn = vec![1, 244]; padn.resize(246, 0);
    let (zpfx, opfx, data, mut bytes) = ([(0, ext(&[])), (43, rth(4, 0, 2)), (60, ext(&padn))], [(60, ext(&[]))], whole.len() - 40, vec![0; 4000]);
    for (id, zlast) in [(1, true), (2, false)] {
        let mut fs = [piece(&whole, &zpfx, id, 0, 1200), piece(&whole, &opfx, id, 1200, 1200), piece(&whole, &[], id, 2400, data - 2400)];
        if zlast { fs.rotate_left(1); }
        for f in &fs[..2] { assert_eq!(input_plain(&mut a, 1, f), Ok(ntcp::InputDisposition::Processed)); }
        let Ok(Received::Datagram(done)) = a.0.receive(a.2, 1, &fs[2], false, &mut out) else { panic!() };
        assert_eq!(done.bytes(), &chain(&whole, &zpfx)[..]);
        let proc = a.0.process(done, None).unwrap();
        assert_eq!((a.0.input_datagram(&mut a.1, 1, proc, RxPacketMetadata::default(), 0), a.0.udp_receive(flow, &mut bytes).unwrap()), (Ok(ntcp::InputDisposition::Processed), Some((remote, pl.len()))));
    }
    assert!(input_plain(&mut a, 2, &piece(&whole, &zpfx, 3, 0, data)) == Ok(ntcp::InputDisposition::Processed) && a.0.udp_receive(flow, &mut bytes).unwrap().is_some());
    let refused = chain(&udp_datagram(to_us, (remote.port(), local.port()), &pl), &[(60, ext(&[0x9e, 0]))]);
    for (off, len) in [(1200, data - 1200), (0, 1200)] { assert_eq!(input_plain(&mut a, 3, &piece(&refused, &opfx, 4, off, len)).is_err(), off == 0); }
    assert_eq!(problem(&mut a, 3, local.ip(), remote.ip(), &chain(&refused, &opfx)), (2, 50));

    let (mut a, base, pfx) = (side(local, 86, &cfg, REASM), udp_datagram(to_us, (remote.port(), local.port()), &[0; 16]), [(60, ext(&[0; 14]))]);
    let (mut post, mut tcp) = (vec![17, 2], vec![0; 16]); post.resize(16, 0); tcp[12] = 0x50;
    for (f, err_ok, exp) in [(raw_f(&base, &[], 17, 65520, false, &[1; 8], 1), false, None), (raw_f(&base, &pfx, 17, 65520, false, &[1; 8], 2), false, Some((0, 58))), (raw_f(&base, &pfx, 17, 8, true, &[1; 9], 3), false, Some((0, 4))), (raw_f(&base, &pfx, 60, 0, true, &post, 5), true, Some((3, 0))), (raw_f(&base, &pfx, 6, 0, true, &tcp, 6), false, Some((3, 0)))] {
        let r = a.0.receive(a.2, 1, &f, false, &mut out);
        assert!(if err_ok { r.is_err() } else { matches!(r, Ok(Received::Discarded)) });
        match exp { Some(e) => assert_eq!(problem(&mut a, 1, local.ip(), remote.ip(), &f), e), None => assert!(drain_icmp(&mut a, 1).is_empty()) }
    }
    assert!(matches!(a.0.receive(a.2, 1, &raw_f(&base, &pfx, 17, 0, true, &[0; 32], 8), false, &mut out), Ok(Received::Held)));
    for f in [raw_f(&base, &[], 17, 16, true, &[0; 32], 8), raw_f(&base, &pfx, 17, 64, true, &[1; 9], 8), raw_f(&base, &pfx, 17, 65520, false, &[1; 8], 8), raw_f(&base, &[(60, ext(&[0x9e, 0]))], 17, 64, true, &[1; 8], 8)] {
        assert!(matches!(a.0.receive(a.2, 1, &f, false, &mut out), Ok(Received::Discarded)));
    }
    let flow = open_udp(&mut a, local, None, 0);
    assert!(drain_icmp(&mut a, 1).is_empty() && a.0.reassembly_counters().discarded.overlap == 1 && input_plain(&mut a, 1, &raw_f(&base, &pfx, 17, 0, false, &base[40..], 8)).is_ok() && a.0.udp_receive(flow, &mut [0; 64]).unwrap() == Some((remote, 16)));

    let (mut b, mut c) = (side(local, 87, &cfg, BIG), side(local, 88, &cfg, BIG));
    assert!(matches!(b.0.receive(b.2, 1, &raw_f(&base, &[], 17, 65520, false, &[1; 8], 9), false, &mut out), Ok(Received::Held)));
    assert!(matches!(b.0.receive(b.2, 1, &raw_f(&base, &pfx, 17, 0, true, &[0; 8], 9), false, &mut out), Ok(Received::Discarded)));
    assert!(drain_icmp(&mut b, 1).is_empty() && (b.0.reassembly_counters().discarded.contradiction, b.0.reassembly_counters().discarded.oversize) == (1, 0));
    assert!(matches!(c.0.receive(c.2, 1, &raw_f(&base, &[], 17, 0, true, &base[40..56], 11), false, &mut out), Ok(Received::Held)));
    assert!(matches!(c.0.receive(c.2, 1, &raw_f(&base, &pfx, 17, 65520, false, &[1; 8], 11), false, &mut out), Ok(Received::Held)));
}
