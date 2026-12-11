use super::common::{
    MDL, STD_ICMP_OUT, STD_UDP, Side, echo_packet, input_plain as input, ip_meta, test_entropy,
};
use super::*;
use core::net::Ipv6Addr;

const REASSEMBLY: ReassemblyLimits = ReassemblyLimits {
    assemblies: 4,
    fragments: 600,
    buffered_bytes: 16384 + 600 * DESCRIPTOR,
    ipv4_datagram: 4096,
    ipv6_datagram: 8192,
    ipv4_timeout_seconds: 60,
};
const H: usize = 96; // 40 + 8 + 16 * 3
const UDP_OPT: UdpOptions = UdpOptions { dscp: 0, hop_limit: 64 };

fn segments() -> [Ipv6Addr; 2] { ["2001:db8:5::1".parse().unwrap(), "2001:db8:6::1".parse().unwrap()] }
fn many_segments(n: u16) -> Vec<Ipv6Addr> { (1..=n).map(|i| Ipv6Addr::new(0x2001, 0xdb8, 0x7, i, 0, 0, 0, 1)).collect() }
fn v6(a: IpAddr) -> Ipv6Addr { match a { IpAddr::V6(v) => v, IpAddr::V4(_) => unreachable!() } }

fn side_with(local: SocketAddr, id: u64, adjunct_paths: usize, connectionless: ConnectionlessSizing) -> Side {
    let mut s = managed_limited(local, id, config(4), false, None, None, |p, mut l| {
        l.datagrams = DatagramLimits {
            max_fragments: 8,
            identifiers: IdentifierLimits { lifetime_seconds: 120, ipv4_tuples: 2, ipv6_leases: 16 },
            connectionless,
            peer_reassembly_ipv4: None,
            peer_reassembly_ipv6: None,
            adjunct: AdjunctLimits { paths: adjunct_paths, ..AdjunctLimits::default() },
        };
        let (p, l) = managed_udp_limits(p, l, STD_UDP).unwrap();
        let (mut p, mut l) = managed_icmp_output_limits(p, l, STD_ICMP_OUT).unwrap();
        l.reassembly = REASSEMBLY;
        p.routes += 1;
        (p, l, 1)
    });
    s.0.ports[0].as_mut().unwrap().receive.ipv6 = Ipv6Receive::Extensions;
    s.0.set_entropy(test_entropy(0x31));
    s.0.start_identifiers(Continuity::Fresh).unwrap();
    s
}

fn side(local: SocketAddr, id: u64, adjunct_paths: usize) -> Side {
    side_with(local, id, adjunct_paths, ConnectionlessSizing::default())
}

fn route(s: &Side, dst: IpAddr) -> path::Route {
    path::Route { destination: path::IpPrefix::new(dst, 128).unwrap(), source: None, dscp: None, link: s.2.link(), next_hop: path::NextHop::Forwarder(ForwarderId(9)), metric: 0 }
}

fn segment_route(s: &mut Side, dst: IpAddr) -> path::RouteId {
    let r = route(s, dst);
    s.0.add_segment_route(r, &segments()).unwrap()
}

fn assert_srh(pkt: &[u8], dst: Ipv6Addr, next: u8) {
    let [s1, s2] = segments();
    assert_eq!((pkt[6], &pkt[24..40], usize::from(u16::from_be_bytes([pkt[4], pkt[5]]))), (43, &s1.octets()[..], pkt.len() - 40));
    assert_eq!((&pkt[40..48], &pkt[48..64], &pkt[64..80], &pkt[80..96]), (&[next, 6, 4, 2, 2, 0, 0, 0][..], &dst.octets()[..], &s2.octets()[..], &s1.octets()[..]));
}

fn advanced(pkt: &[u8], left: usize) -> Vec<u8> {
    let mut p = pkt.to_vec();
    p[43] = left as u8;
    let addr: [u8; 16] = p[48 + 16 * left..64 + 16 * left].try_into().unwrap();
    p[24..40].copy_from_slice(&addr);
    p
}
fn arrive(pkt: &[u8]) -> Vec<u8> { advanced(pkt, 0) }

fn drain_one(s: &mut Side, now: u64) -> (Result<Option<BackendOutcome>, Error>, Vec<Vec<u8>>) {
    let (mut pkt, mut sent) = (vec![0; 8192], Vec::new());
    let r = s.0.icmp_output(now, &mut pkt, |_, b| { sent.push(b.to_vec()); BackendOutcome::Submitted });
    (r, sent)
}

fn refused_udp(m: IpMetadata, payload_len: usize) -> Vec<u8> {
    let mut udp = vec![0x5c; 8 + payload_len];
    let n = ntcp_ip_common::encode_udp(m.source, m.destination, 9, 1000, &mut udp, payload_len).unwrap();
    let mut f = vec![0; 48 + n];
    f[48..].copy_from_slice(&udp[..n]);
    ntcp_ip6::encode_datagram(&mut f, ntcp_ip6::Header { ip: m, hop_limit: 64, dscp: 0, ecn: 0 }, 17, 8 + n).unwrap();
    f[6] = 60;
    f[40..48].copy_from_slice(&[17, 0, 0x9e, 0, 1, 2, 0, 0]);
    f
}

fn wire_of(a: &mut Side, flow: UdpFlowId, now: u64) -> Vec<u8> {
    let (mut pkt, mut wire) = (vec![0; 4096], Vec::new());
    a.0.udp_send(&a.1, now, flow, None, &[4; 64], &mut pkt, |_, b| { wire.push(b.to_vec()); BackendOutcome::Submitted }).unwrap();
    wire.pop().unwrap()
}

fn icmp_error(local: IpAddr, pkt: &[u8], kind: (u8, u8), mtu: u32) -> Vec<u8> {
    let q = &pkt[..pkt.len().min(1232)];
    let outer = ip_meta("2001:db8::fe".parse().unwrap(), local);
    let mut msg = vec![0; 8 + q.len()];
    (msg[0], msg[1]) = kind;
    msg[4..8].copy_from_slice(&mtu.to_be_bytes());
    msg[8..].copy_from_slice(q);
    let sum = ntcp_icmp::icmpv6_checksum(outer, &msg).unwrap();
    msg[2..4].copy_from_slice(&sum.to_be_bytes());
    super::common::ip_datagram(outer, 58, &msg)
}

fn icmp(s: &mut Side, now: u64, f: &[u8]) -> Result<IcmpDispatch, Error> { s.0.input_icmp(&mut s.1, s.2, now, f, None) }
fn declined(d: &Result<IcmpDispatch, Error>) -> bool { matches!(d, Err(_) | Ok(IcmpDispatch::Completed(IcmpOutcome::Discarded(_)))) }

#[derive(Clone, Copy, Debug)]
enum Change { PathMtu, Administrative, Link }

fn lower(a: &mut Side, now: u64, path: path::PathId, ch: Change) {
    match ch {
        Change::PathMtu => { a.0.trusted_decrease(now, path, 1280).unwrap(); }
        Change::Administrative => { let cap = a.0.administration(); super::admin::set_estimate(a, &cap, now, path, Some(1280)).unwrap(); }
        Change::Link => a.0.set_link_mtu(a.2.link(), 1280).unwrap(),
    }
}

#[test]
fn udp_refuse_and_probe_carry_the_srh_within_h() {
    let (local, remote) = addresses(true);
    let (mut a, mut b) = (side(local, 1701, 0), side(remote, 1702, 0));
    segment_route(&mut a, remote.ip());
    let (delivered, flow) = (b.0.udp_open(&b.1, remote, None, UDP_OPT).unwrap(), a.0.udp_open(&a.1, local, Some(remote), UDP_OPT).unwrap());
    let lim = a.0.udp_path_limits(&a.1, flow, None).unwrap();
    assert_eq!((lim.header_len, lim.mms_s as usize, lim.max_payload), (H, 1500 - H, 1500 - H - 8));
    let mut pkt = vec![0; 4096];
    assert_eq!(a.0.udp_send(&a.1, 1, flow, None, &[1; 1500 - H - 7], &mut pkt, |_, _| BackendOutcome::Submitted), Err(UdpSendError::TooBig { max_payload: 1500 - H - 8 }));
    let payload: Vec<u8> = (0..1500 - H - 8).map(|i| (i * 7) as u8).collect();
    let mut wire = Vec::new();
    a.0.udp_send(&a.1, 2, flow, None, &payload, &mut pkt, |e, bytes| {
        assert_eq!(e.next_hop, ResolvedNextHop::Forwarder(ForwarderId(9)));
        wire.push(bytes.to_vec());
        BackendOutcome::Submitted
    }).unwrap();
    assert_eq!((wire.len(), wire[0].len()), (1, 1500));
    assert_srh(&wire[0], v6(remote.ip()), 17);
    assert_eq!(ntcp_ip_common::parse_udp(local.ip(), remote.ip(), &wire[0][H..]).unwrap().payload, &payload[..]);
    let ev = a.0.ledger.records().last().unwrap().evidence;
    assert_eq!((ev.header_len, ev.packet_len, ev.destination), (H as u32, 1500, remote.ip()));
    assert_eq!(input(&mut b, 3, &arrive(&wire[0])), Ok(ntcp::InputDisposition::Processed));
    let mut bytes = [0; 2048];
    assert_eq!(b.0.udp_receive(delivered, &mut bytes).unwrap(), Some((local, payload.len())));
    assert_eq!(&bytes[..payload.len()], &payload[..]);

    // Probe above learned 1280 estimate.
    a.0.trusted_decrease(4, lim.path, 1280).unwrap();
    let probe = UdpSend { mode: UdpSendMode::Probe, peer_capability: None };
    let dlim = a.0.udp_datagram_limits(&a.1, flow, None, Some(probe)).unwrap();
    assert_eq!((dlim.unfragmented_payload, dlim.max_payload, dlim.buffer_len(1300)), (1280 - H - 8, 1500 - H - 8, H + 8 + 1300));
    wire.clear();
    let rec = a.0.udp_send_datagram(&a.1, MDL + 5, flow, None, Some(probe), &[2; 1300], &mut pkt, |_, b| { wire.push(b.to_vec()); BackendOutcome::Submitted }).unwrap().probe.unwrap();
    assert!(rec.definite && rec.size as usize == H + 8 + 1300 && rec.above == Some(1280) && wire[0].len() == H + 8 + 1300);
    assert_srh(&wire[0], v6(remote.ip()), 17);
    assert_eq!(a.0.udp_send_datagram(&a.1, MDL + 6, flow, None, Some(probe), &[2; 1500 - H - 7], &mut pkt, |_, _| BackendOutcome::Submitted), Err(DatagramError::TooBig { max_payload: 1500 - H - 8 }));
    assert_eq!(input(&mut b, 7, &arrive(&wire_of(&mut a, flow, 8))), Ok(ntcp::InputDisposition::Processed));

    // Other destination stays extension-free.
    let other: SocketAddr = "[2001:db8::3]:9".parse().unwrap();
    let unc = a.0.udp_open(&a.1, local, None, UDP_OPT).unwrap();
    assert_eq!(a.0.udp_path_limits(&a.1, unc, Some(other.ip())).unwrap().header_len, 40);
    wire.clear();
    a.0.udp_send(&a.1, 9, unc, Some(other), &[3; 100], &mut pkt, |_, b| { wire.push(b.to_vec()); BackendOutcome::Submitted }).unwrap();
    assert_eq!((wire[0].len(), wire[0][6], &wire[0][24..40]), (148, 17, &v6(other.ip()).octets()[..]));
}

#[test]
fn udp_fragments_repeat_the_srh_and_reassemble_at_the_final_destination() {
    let (local, remote) = addresses(true);
    let (mut a, mut b) = (side(local, 1703, 0), side(remote, 1704, 0));
    segment_route(&mut a, remote.ip());
    let (delivered, flow) = (b.0.udp_open(&b.1, remote, None, UDP_OPT).unwrap(), a.0.udp_open(&a.1, local, Some(remote), UDP_OPT).unwrap());
    let frag = UdpSend { mode: UdpSendMode::Fragment, peer_capability: Some(4000) };
    let lim = a.0.udp_datagram_limits(&a.1, flow, None, Some(frag)).unwrap();
    assert_eq!((lim.effective_size, lim.effective_payload, lim.unfragmented_payload, lim.buffer_len(3000), lim.buffer_len(100)), (1280, 1280 - H - 8, 1500 - H - 8, 1280 + 8 + 3000, H + 8 + 100));
    let payload: Vec<u8> = (0..3000u32).map(|i| (i * 13) as u8).collect();
    let (mut pkt, mut wire) = (vec![0; lim.buffer_len(payload.len())], Vec::new());
    let rep = a.0.udp_send_datagram(&a.1, MDL + 1, flow, None, Some(frag), &payload, &mut pkt, |_, b| { wire.push(b.to_vec()); BackendOutcome::Submitted }).unwrap();
    assert_eq!((rep.fragments, rep.submitted, rep.ip_len), (3, 3, H + 3008));
    let (id, mut data) = (rep.identification.unwrap(), Vec::new());
    for (i, bytes) in wire.iter().enumerate() {
        assert_srh(bytes, v6(remote.ip()), 44);
        let f = &bytes[H..H + 8];
        let fld = u16::from_be_bytes([f[2], f[3]]);
        assert_eq!((f[0], usize::from(fld & !7), fld & 1 != 0, u32::from_be_bytes(f[4..8].try_into().unwrap()), bytes.len()), (17, data.len(), i != 2, id, if i == 2 { H + 8 + 656 } else { 1280 }));
        data.extend_from_slice(&bytes[H + 8..]);
    }
    assert_eq!(ntcp_ip_common::parse_udp(local.ip(), remote.ip(), &data).unwrap().payload, &payload[..]);
    for (r, w) in a.0.ledger.records().zip(&wire) {
        assert_eq!((r.evidence.header_len as usize, r.evidence.packet_len as usize, r.evidence.destination), (H + 8, w.len(), remote.ip()));
    }
    for (i, w) in wire.iter().enumerate() { input(&mut b, 2 + i as u64, &arrive(w)).unwrap(); }
    let mut bytes = vec![0; 4000];
    assert_eq!(b.0.udp_receive(delivered, &mut bytes).unwrap(), Some((local, payload.len())));
    assert_eq!(&bytes[..payload.len()], &payload[..]);
}

#[test]
fn echo_replies_and_parameter_problems_carry_srh_and_resize_or_drop() {
    let (local, remote) = addresses(true);
    let (mut a, mut b) = (side(local, 1705, 0), side(remote, 1706, 0));
    segment_route(&mut a, remote.ip());
    let (to_a, reply_ip) = (ip_meta(remote.ip(), local.ip()), ip_meta(local.ip(), remote.ip()));
    let data1: Vec<u8> = (0..1000u32).map(|i| (i * 3) as u8).collect();
    input(&mut a, 1, &echo_packet(to_a, ntcp_icmp::EchoKind::Request, 7, 1, &data1)).unwrap();
    let (r, wire) = drain_one(&mut a, 2);
    assert_eq!((r, wire.len(), wire[0].len()), (Ok(Some(BackendOutcome::Submitted)), 1, H + 8 + 1000));
    assert_srh(&wire[0], v6(remote.ip()), 58);
    assert_eq!(ntcp_icmp::decode_echo(reply_ip, &wire[0][H..]).unwrap().data, &data1[..]);

    let data2: Vec<u8> = (0..1300u32).map(|i| (i * 5) as u8).collect();
    input(&mut a, 3, &echo_packet(to_a, ntcp_icmp::EchoKind::Request, 7, 2, &data2)).unwrap();
    let (_, wire) = drain_one(&mut a, MDL + 4);
    assert!(wire.len() == 2 && wire[0].len() == 1280);
    for w in &wire { assert_srh(w, v6(remote.ip()), 44); }
    let mut out = vec![0; 8192];
    assert!(matches!(b.0.receive(b.2, 5, &arrive(&wire[0]), false, &mut out), Ok(Received::Held)));
    let w1 = arrive(&wire[1]);
    let Ok(Received::Datagram(d)) = b.0.receive(b.2, 6, &w1, false, &mut out) else { panic!() };
    assert_eq!(ntcp_icmp::decode_echo(reply_ip, &d.bytes()[H..]).unwrap().data, &data2[..]);

    // Parameter Problem resized on route swap between ordinary and SRH.
    let mut a = side(local, 1707, 0);
    let (ordinary, invoking) = (route(&a, remote.ip()), refused_udp(to_a, 1300));
    let check = |p: &[u8], hdr: usize| {
        let m = &p[hdr..];
        assert_eq!((p.len(), m[0], m[1], u32::from_be_bytes(m[4..8].try_into().unwrap()), ntcp_icmp::icmpv6_checksum(reply_ip, m)), (1280, 4, 2, 42, Ok(0)));
        assert_eq!(&m[8..], &invoking[..1280 - hdr - 8]);
    };
    let id = a.0.add_route(ordinary).unwrap();
    assert!(input(&mut a, 1, &invoking).is_err());
    let mut pkt = vec![0; 8192];
    assert_eq!(a.0.icmp_output(2, &mut pkt, |_, b| { check(b, 40); BackendOutcome::WouldBlock }), Ok(Some(BackendOutcome::WouldBlock)));
    a.0.remove_route(id).unwrap();
    let id = segment_route(&mut a, remote.ip());
    let (_, wire) = drain_one(&mut a, 3);
    assert_srh(&wire[0], v6(remote.ip()), 58);
    check(&wire[0], H);
    assert!(input(&mut a, 4, &invoking).is_err());
    assert_eq!(a.0.icmp_output(5, &mut pkt, |_, b| { assert_srh(b, v6(remote.ip()), 58); check(b, H); BackendOutcome::WouldBlock }), Ok(Some(BackendOutcome::WouldBlock)));
    a.0.replace_route(id, ordinary).unwrap();
    let (_, wire) = drain_one(&mut a, 6);
    assert_eq!(wire[0][6], 58);
    check(&wire[0], 40);

    // 126 segments (H = 2080 > 1280): error not sent and counted unsent.
    let mut a = side(local, 1708, 0);
    let r = route(&a, remote.ip());
    a.0.add_segment_route(r, &many_segments(126)).unwrap();
    assert!(input(&mut a, 1, &refused_udp(to_a, 100)).is_err());
    let (res, wire) = drain_one(&mut a, 2);
    assert!(res.is_err() && wire.is_empty() && a.0.icmp_output_counters().unsent == 1);
}

#[test]
fn quotes_of_udp_output_are_validated_against_the_authorizing_route() {
    let (local, remote) = addresses(true);
    let mut a = side(local, 1711, 0);
    let id = segment_route(&mut a, remote.ip());
    let flow = a.0.udp_open(&a.1, local, Some(remote), UDP_OPT).unwrap();
    let wire = wire_of(&mut a, flow, 1);
    for left in [2, 1, 0] {
        assert!(matches!(icmp(&mut a, 2, &icmp_error(local.ip(), &advanced(&wire, left), (1, 4), 0)),
            Ok(IcmpDispatch::Completed(IcmpOutcome::Advice { owner: Some(_), advice: Advice::NetworkError(_), .. }))));
    }
    let alterations: &[fn(&mut Vec<u8>)] = &[
        |p| p[63] ^= 1, |p| p[79] ^= 1, |p| p[44] = 1, |p| p[42] = 0, |p| p[42] = 5,
        |p| p[45] = 0x80, |p| p[47] = 1, |p| { let s: [u8; 16] = p[64..80].try_into().unwrap(); p[24..40].copy_from_slice(&s); },
        |p| p[43] = 1, |p| { p[43] = 1; let d: [u8; 16] = p[48..64].try_into().unwrap(); p[24..40].copy_from_slice(&d); },
        |p| p[5] ^= 8, |p| p[97] ^= 1,
    ];
    for alter in alterations {
        let mut q = wire.clone();
        alter(&mut q);
        assert!(declined(&icmp(&mut a, 3, &icmp_error(local.ip(), &q, (1, 4), 0))));
    }
    let mut q = advanced(&wire, 1);
    q[79] ^= 1;
    let path = a.0.udp_path_limits(&a.1, flow, None).unwrap().path;
    assert!(declined(&icmp(&mut a, 4, &icmp_error(local.ip(), &q, (2, 0), 1280))) && a.0.paths().path_snapshot(path).unwrap().learned_mtu().is_none());
    a.0.remove_route(id).unwrap();
    segment_route(&mut a, remote.ip());
    assert!(declined(&icmp(&mut a, 5, &icmp_error(local.ip(), &wire, (1, 4), 0))));
}

#[test]
fn adjunct_probes_carry_the_srh_and_plain_replies_certify_the_request() {
    let (local, remote) = addresses(true);
    let mut a = side(local, 1709, 1);
    segment_route(&mut a, remote.ip());
    let mut b = side_with(remote, 1712, 0, ConnectionlessSizing { ipv6: 1500, ..ConnectionlessSizing::default() });
    let flow = a.0.udp_open(&a.1, local, Some(remote), UDP_OPT).unwrap();
    let frag = UdpSend { mode: UdpSendMode::Fragment, peer_capability: Some(4000) };
    a.0.udp_send_datagram(&a.1, MDL + 1, flow, None, Some(frag), &[9; 3000], &mut vec![0; 8192], |_, _| BackendOutcome::Submitted).unwrap();
    let path = a.0.udp_path_limits(&a.1, flow, None).unwrap().path;
    let (_, wire) = drain_one(&mut a, MDL + 10_000_000);
    assert_eq!(wire[0].len(), 1390);
    assert_srh(&wire[0], v6(remote.ip()), 58);
    let probe = ntcp_icmp::decode_echo(ip_meta(local.ip(), remote.ip()), &wire[0][H..]).unwrap();
    assert_eq!(probe.data.len(), 1390 - H - 8);
    input(&mut b, MDL + 10_000_001, &arrive(&wire[0])).unwrap();
    let (_, replies) = drain_one(&mut b, MDL + 10_000_002);
    assert_eq!((replies[0][6], replies[0].len()), (58, 48 + probe.data.len()));
    let short = echo_packet(ip_meta(remote.ip(), local.ip()), ntcp_icmp::EchoKind::Reply, probe.identifier, probe.sequence, &probe.data[..probe.data.len() - 8]);
    assert_eq!(icmp(&mut a, MDL + 10_000_003, &short), Ok(IcmpDispatch::Completed(IcmpOutcome::Probe(ProbeOutcome::Unmatched))));
    assert!(matches!(icmp(&mut a, MDL + 10_000_004, &replies[0]), Ok(IcmpDispatch::Completed(IcmpOutcome::Probe(ProbeOutcome::Confirmed { size: 1390, .. })))));
    assert_eq!(a.0.adjunct_confirmed(path), 1390);
    let (_, wire) = drain_one(&mut a, MDL + 10_000_005);
    assert_eq!(wire[0].len(), 1445);
    let mut alt = advanced(&wire[0], 1);
    alt[79] ^= 1;
    assert!(declined(&icmp(&mut a, MDL + 10_000_006, &icmp_error(local.ip(), &alt, (2, 0), 1400))));
    assert!(matches!(icmp(&mut a, MDL + 10_000_007, &icmp_error(local.ip(), &advanced(&wire[0], 1), (2, 0), 1400)),
        Ok(IcmpDispatch::Completed(IcmpOutcome::Probe(ProbeOutcome::TooBig { size: 1445, .. })))));
    assert_eq!(a.0.adjunct_outstanding(), 0);
}

#[test]
fn output_and_adjunct_probes_whose_header_no_longer_fits_fail_admission() {
    let (local, remote) = addresses(true);
    for ch in [Change::PathMtu, Change::Administrative, Change::Link] {
        let mut a = side(local, 1713, 0);
        let r = route(&a, remote.ip());
        a.0.add_segment_route(r, &many_segments(80)).unwrap();
        let flow = a.0.udp_open(&a.1, local, Some(remote), UDP_OPT).unwrap();
        let lim = a.0.udp_path_limits(&a.1, flow, None).unwrap();
        assert_eq!((lim.header_len, lim.max_payload), (1344, 1500 - 1344 - 8));
        let mut pkt = vec![0; 4096];
        a.0.udp_send(&a.1, 1, flow, None, &[1; 148], &mut pkt, |_, _| BackendOutcome::Submitted).unwrap();
        lower(&mut a, 2, lim.path, ch);
        assert_eq!((a.0.udp_path_limits(&a.1, flow, None), a.0.udp_send(&a.1, 3, flow, None, &[], &mut pkt, |_, _| unreachable!())), (Err(Error::Unsupported), Err(UdpSendError::Host(Error::Unsupported))));
        for mode in [UdpSendMode::Refuse, UdpSendMode::Probe, UdpSendMode::Fragment] {
            assert!(a.0.udp_send_datagram(&a.1, MDL + 4, flow, None, Some(UdpSend { mode, peer_capability: Some(4000) }), &[1; 16], &mut pkt, |_, _| unreachable!()).is_err());
        }
        input(&mut a, 5, &echo_packet(ip_meta(remote.ip(), local.ip()), ntcp_icmp::EchoKind::Request, 7, 1, &[7; 32])).unwrap();
        let (res, wire) = drain_one(&mut a, 6);
        assert!(res == Err(Error::Unsupported) && wire.is_empty() && a.0.icmp_output_counters().unsent == 1);
    }

    // Adjunct probe with 82 segments (H=1376) cannot fit at 1280.
    let mut a = side_with(local, 1714, 1, ConnectionlessSizing { ipv6: 1500, ..ConnectionlessSizing::default() });
    let r = route(&a, remote.ip());
    a.0.add_segment_route(r, &many_segments(82)).unwrap();
    let flow = a.0.udp_open(&a.1, local, Some(remote), UDP_OPT).unwrap();
    let frag = UdpSend { mode: UdpSendMode::Fragment, peer_capability: Some(4000) };
    a.0.udp_send_datagram(&a.1, MDL + 1, flow, None, Some(frag), &[9; 300], &mut vec![0; 8192], |_, _| BackendOutcome::Submitted).unwrap();
    let path = a.0.udp_path_limits(&a.1, flow, None).unwrap().path;
    lower(&mut a, MDL + 2, path, Change::PathMtu);
    let dl = a.0.next_adjunct_deadline().unwrap();
    let (res, wire) = drain_one(&mut a, dl);
    assert!(res == Err(Error::Unsupported) && wire.is_empty() && (a.0.adjunct_counters().probes, a.0.adjunct_counters().not_sent) == (0, 1));
}

fn tcp_side(local: SocketAddr, id: u64, cfg: EndpointConfig, gso: bool) -> Side {
    let mut s = managed_limited(local, id, cfg, gso, None, None, |mut p, l| { p.routes += 1; (p, l, 1) });
    s.0.ports[0].as_mut().unwrap().receive.ipv6 = Ipv6Receive::Extensions;
    s
}

fn full_size_config() -> EndpointConfig {
    let mut cfg = config(4);
    cfg.connection.pmtud.as_mut().unwrap().initial_search_low = Some(1500);
    cfg
}

fn routed_frame(s: &mut Side, now: u64) -> Option<(TransmitAttempt, EgressContext, Vec<u8>)> {
    let mut tcp = [0; 2048];
    let (poll, att) = s.1.poll_reserved_transmit_with_path_provider(now, &mut tcp, 32, &mut s.0).unwrap();
    let pkt = poll.packet?;
    let att = att.unwrap();
    let ctx = s.0.egress_context(&mut s.1, att).unwrap();
    let plan = s.0.header_plan(s.0.egress_snapshot(&ctx).unwrap().key()).unwrap();
    let mut f = vec![0; plan.len + pkt.len];
    f[plan.len..].copy_from_slice(&tcp[..pkt.len]);
    assert_eq!(ntcp_ip6::encode_tcp_routed(&mut f, pkt, plan.segments, pkt.len).unwrap(), f.len());
    Some((att, ctx, f))
}

fn submit_frame(s: &mut Side, now: u64, ctx: EgressContext, f: &[u8], shared: usize) -> Result<Submission, Refused> {
    let t = s.0.submission_ticket(&mut s.1, ctx).unwrap();
    s.0.submit(&mut s.1, now, t, ctx, f, shared, |_| BackendOutcome::Submitted)
}

fn emit_routed(s: &mut Side, now: u64) -> Option<Vec<u8>> {
    let (att, ctx, f) = routed_frame(s, now)?;
    if let Some(intent) = s.1.transmit_discovery_intent(att) { assert_eq!(intent.ip_packet_len() as usize, f.len()); }
    assert!(submit_frame(s, now, ctx, &f, 0) == Ok(Submission::Submitted));
    s.0.collect(&mut s.1).unwrap();
    Some(f)
}

fn assert_routed_tcp(f: &[u8], local: SocketAddr, remote: SocketAddr) {
    assert!(f.len() <= 1500);
    assert_srh(f, v6(remote.ip()), 6);
    assert_eq!(ntcp_ip_common::pseudo_header_checksum(local.ip(), remote.ip(), 6, &f[H..]), Ok(0));
    assert_ne!(ntcp_ip_common::pseudo_header_checksum(local.ip(), IpAddr::V6(segments()[0]), 6, &f[H..]), Ok(0));
}

fn run(a: &mut Side, b: &mut Side, now: &mut u64, mut deliver: impl FnMut(&[u8]) -> bool, mut done: impl FnMut(&mut Side, &mut Side) -> bool) {
    for _ in 0..4000 {
        if done(a, b) { return; }
        *now += 1000;
        a.1.on_timeout(*now, 32).unwrap();
        b.1.on_timeout(*now, 32).unwrap();
        while let Some(f) = emit_routed(a, *now) {
            if deliver(&f) { input(b, *now + 1, &if f[6] == 43 { arrive(&f) } else { f }).unwrap(); }
        }
        while let Some(f) = emit_routed(b, *now + 2) { input(a, *now + 3, &f).unwrap(); }
    }
    panic!("the exchange did not finish");
}

fn establish(a: &mut Side, b: &mut Side, now: &mut u64, id: ConnectionId, listener: ntcp::ListenerId, check: impl Fn(&[u8])) -> ConnectionId {
    let mut child = None;
    run(a, b, now, |f| { check(f); true }, |a, b| {
        if a.1.state(id).unwrap() == State::Established { child = child.or_else(|| b.1.accept(listener).ok()); }
        child.is_some()
    });
    child.unwrap()
}

fn read_all(b: &mut Side, child: ConnectionId, into: &mut Vec<u8>) {
    let mut buf = [0; 4096];
    while let Ok(n) = b.1.read(child, &mut buf) { if n == 0 { break; } into.extend_from_slice(&buf[..n]); }
}

//= https://www.rfc-editor.org/rfc/rfc8201#section-5.1
//= type=test
//= reason=Host path budgets subtract the complete IPv6 header H of the selected path, the 40-octet base header plus, on an owner-configured Segment Routing route of n segments, its 8 + 16(n + 1)-octet Segment Routing Header (Host::header_plan, PathSnapshot::ip_header_len), from the largest IP packet that can be sent: TCP takes H before construction and admission for its MSS, T16's segment quantum and send space, PLPMTUD probes, exact-range repair and retransmission in scalar, shared, reserved and software GSO output, and an indivisible header that no longer fits fails admission. Host UDP flows report MMS_S as the path budget less H and limit Refuse and Probe payloads to EMTU_S - H - 8. When source fragmentation is selected (Host::udp_send_datagram's Fragment mode and the Host's Echo Replies, where a reply to an IPv4 source-routed Echo Request takes the reversed, policy-authorized return route, registers no adjunct demand and is never sized by an adjunct-confirmed bound, while IPv6 Echo Replies use only owner-configured routes) EMTU_S is the receiver's reassembly guarantee (1500 octets for IPv6) or a capability the application states from upper-layer or deployment knowledge, and the Host creates fragments each limited by the connectionless effective size (never above the PMTU) that repeat the unfragmentable part (base header and Segment Routing Header) before the Fragment header; Refuse and Probe modes and TCP keep EMTU_S at the PMTU (TCP never source-fragments). Host::reassembly_capacity states this Host's own EMTU_R and MMS_R, and every managed TCP factory advertises the MSS Host::receive_ip_capability derives from EMTU_R, the largest IPv6 link and the wire limit independently of the send PMTU (T16, 1191-024). Host segment_routes tests (TCP, UDP Refuse/Probe/Fragment, Echo and ICMP errors with exact chains and checksums over the final destination), the native and tun_echo placement tests and the integration/rfc_host srh cases verify it, per embedding: tun_echo's transit-ptb case repairs a transit router's real Packet Too Big quoting its submitted SRH packets and makes TCP progress through a Linux SRv6 endpoint, and the native runtime's endpoint case makes TCP progress through Linux's own SR endpoint processing to the final destination.
//# MMS_S is a transport message size calculated by subtracting the size of the IPv6 header (including IPv6 extension headers) from the largest IP packet that can be sent, EMTU_S. MMS_S is limited by a combination of factors, including the PMTU, support for packet fragmentation and reassembly, and the packet reassembly limit (see "Fragment Header", Section 4.5 of [RFC8200]). When source fragmentation is available, EMTU_S is set to EMTU_R, as indicated by the receiver using an upper-layer protocol or based on protocol requirements (1500 octets for IPv6). When a message larger than PMTU is to be transmitted, the source creates fragments, each limited by PMTU. When source fragmentation is not desired, EMTU_S is set to PMTU, and the upper-layer protocol is expected to either perform its own fragmentation and reassembly or otherwise limit the size of its messages accordingly.
#[test]
fn tcp_over_a_segment_route_sizes_and_repairs_segments_with_h() {
    let (cfg, (local, remote)) = (full_size_config(), addresses(true));
    let (mut a, mut b) = (tcp_side(local, 1720, cfg.clone(), false), tcp_side(remote, 1721, cfg.clone(), false));
    segment_route(&mut a, remote.ip());
    let listener = b.1.listen(remote, 4).unwrap();
    let id = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
    assert_eq!((a.0.binding(id).unwrap().snapshot.ip_header_len() as usize, a.1.managed_path(id).unwrap().ip_header_len as usize), (H, H));
    let (_, ctx, syn) = routed_frame(&mut a, 1).unwrap();
    assert_routed_tcp(&syn, local, remote);
    assert!(submit_frame(&mut a, 1, ctx, &syn, 0) == Ok(Submission::Submitted) && syn[H + 13] & (ntcp::wire::SYN | ntcp::wire::ACK) == ntcp::wire::SYN);
    a.0.collect(&mut a.1).unwrap();
    input(&mut b, 2, &arrive(&syn)).unwrap();
    let mut now = 2;
    let child = establish(&mut a, &mut b, &mut now, id, listener, |f| assert_routed_tcp(f, local, remote));
    let q = 1500 - H - 32;
    let payload: Vec<u8> = (0..70000).map(|i| (i * 13 % 251) as u8).collect();
    let admitted = a.1.write(id, &payload).unwrap();
    assert_eq!((a.1.transport_ceilings(id).unwrap().effective_mss, admitted), (q, 65536 / q * q));
    let (mut sent, mut lost, mut recvd) = (Vec::new(), None, Vec::new());
    run(&mut a, &mut b, &mut now, |f| {
        assert_routed_tcp(f, local, remote);
        let seq = u32::from_be_bytes(f[H + 4..H + 8].try_into().unwrap());
        let data = f.len() > H + 32;
        sent.push((seq, f.len(), data));
        if data && lost.is_none() { lost = Some(seq); return false; }
        true
    }, |_, b| { read_all(b, child, &mut recvd); recvd.len() == admitted });
    assert_eq!(recvd, payload[..admitted]);
    assert!(sent.iter().filter(|(s, _, d)| *s == lost.unwrap() && *d).count() == 2 && sent.iter().any(|&(_, l, _)| l == 1500));
}

#[test]
fn ptb_quoting_srh_tcp_lowers_only_that_segment_route() {
    for left in [2usize, 1] {
        let (cfg, (local, remote)) = (full_size_config(), addresses(true));
        let (mut a, mut b) = (tcp_side(local, 1740 + left as u64, cfg.clone(), false), tcp_side(remote, 1750 + left as u64, cfg.clone(), false));
        segment_route(&mut a, remote.ip());
        let listener = b.1.listen(remote, 4).unwrap();
        let id = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
        let mut now = 0;
        let child = establish(&mut a, &mut b, &mut now, id, listener, |f| assert_routed_tcp(f, local, remote));
        let payload: Vec<u8> = (0..20000).map(|i| (i * 7 % 251) as u8).collect();
        let admitted = a.1.write(id, &payload).unwrap();
        now += 1000;
        let dropped = emit_routed(&mut a, now).unwrap();
        let start = u32::from_be_bytes(dropped[H + 4..H + 8].try_into().unwrap());
        let s1 = SocketAddr::new(IpAddr::V6(segments()[0]), remote.port());
        let other = a.1.connect_with_path_provider(now, local, s1, options(&cfg, 0), &mut a.0).unwrap();
        let (path, other_path) = (a.0.binding(id).unwrap().snapshot.path(), a.0.binding(other).unwrap().snapshot.path());
        let quoted = if left == 2 { dropped.clone() } else { advanced(&dropped, left) };
        assert!(matches!(icmp(&mut a, now + 1, &icmp_error(local.ip(), &quoted, (2, 0), 1400)),
            Ok(IcmpDispatch::Completed(IcmpOutcome::Tcp { report: TcpReport::PacketTooBig(PmtuFeedback::Decreased { mtu: 1400 }), published: Some(path::EstimateChange::Decreased), .. }))));
        assert_eq!((a.0.paths().path_snapshot(path).unwrap().ip_packet_budget(), a.0.paths().path_snapshot(other_path).unwrap().ip_packet_budget()), (Ok(1400), Ok(1500)));
        let q = 1400 - H - 32;
        assert_eq!(a.1.transport_ceilings(id).unwrap().effective_mss, q);
        let first = loop { let f = emit_routed(&mut a, now + 2).unwrap(); if f[6] != 6 { break f; } };
        assert_routed_tcp(&first, local, remote);
        assert_eq!((u32::from_be_bytes(first[H + 4..H + 8].try_into().unwrap()), first.len()), (start, 1400));
        input(&mut b, now + 3, &arrive(&first)).unwrap();
        let (tail, mut repaired, mut recvd) = (start.wrapping_add(q as u32), Vec::new(), Vec::new());
        run(&mut a, &mut b, &mut now, |f| {
            if f[6] == 6 { return false; }
            assert_routed_tcp(f, local, remote);
            assert!(f.len() <= 1400);
            if u32::from_be_bytes(f[H + 4..H + 8].try_into().unwrap()) == tail { repaired.push(f.len() - H - 32); }
            true
        }, |_, b| { read_all(b, child, &mut recvd); recvd.len() == admitted });
        assert_eq!((repaired, recvd), (vec![dropped.len() - H - 32 - q], payload[..admitted].to_vec()));
    }
}

#[test]
fn tcp_probes_gso_and_shared_payload_over_segment_routes() {
    let (local, remote) = addresses(true);
    // PLPMTUD probes carry SRH and count H.
    let mut cfg = config(4);
    cfg.connection.pmtud.as_mut().unwrap().initial_mtu = Some(1280);
    let (mut a, mut b) = (tcp_side(local, 1722, cfg.clone(), false), tcp_side(remote, 1723, cfg.clone(), false));
    segment_route(&mut a, remote.ip());
    let listener = b.1.listen(remote, 4).unwrap();
    let id = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
    let mut now = 0;
    let child = establish(&mut a, &mut b, &mut now, id, listener, |f| assert_routed_tcp(f, local, remote));
    let start = a.1.path_mtu_info(id).unwrap().unwrap().current_mtu;
    let payload = vec![0x42; 60000];
    let admitted = a.1.write(id, &payload).unwrap();
    let (mut largest, mut recvd) = (0, Vec::new());
    run(&mut a, &mut b, &mut now, |f| { assert_routed_tcp(f, local, remote); largest = largest.max(f.len()); true },
        |_, b| { read_all(b, child, &mut recvd); recvd.len() == admitted });
    let grown = a.1.path_mtu_info(id).unwrap().unwrap().current_mtu;
    assert!(grown > start && largest as u32 >= grown && largest <= 1500 && a.1.transport_ceilings(id).unwrap().effective_mss == grown as usize - H - 32);

    // Software GSO resplits cleanly after route replacement.
    let cfg = full_size_config();
    let (mut a, mut b) = (tcp_side(local, 1724, cfg.clone(), true), tcp_side(remote, 1725, cfg.clone(), false));
    let routed = segment_route(&mut a, remote.ip());
    let listener = b.1.listen(remote, 4).unwrap();
    let id = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
    let mut now = 0;
    let child = establish(&mut a, &mut b, &mut now, id, listener, |_| {});
    let payload: Vec<u8> = (0..6000).map(|i| i as u8).collect();
    a.1.write(id, &payload).unwrap();
    now += 1000;
    let (first, ctx, f) = routed_frame(&mut a, now).unwrap();
    assert_eq!(a.1.transmit_segmentation(first).unwrap().segment_payload_len, 1500 - H - 32);
    assert!(submit_frame(&mut a, now, ctx, &f, 0) == Ok(Submission::Submitted));
    input(&mut b, now + 1, &arrive(&f)).unwrap();
    let (held, ctx, f) = routed_frame(&mut a, now + 2).unwrap();
    let prog = a.1.send_progress(id).unwrap();
    let ord = route(&a, remote.ip());
    a.0.replace_route(routed, ord).unwrap();
    let ref_ = submit_frame(&mut a, now + 3, ctx, &f, 0).unwrap_err();
    assert_eq!((ref_.error, a.1.send_progress(id).unwrap()), (Error::Obsolete, prog));
    a.0.cancel_submission(ref_.ticket);
    assert!(a.1.reject_unsubmitted(held).unwrap());
    let mut recvd = Vec::new();
    run(&mut a, &mut b, &mut now, |f| { assert_eq!((f[6], &f[24..40]), (6, &v6(remote.ip()).octets()[..])); true },
        |_, b| { read_all(b, child, &mut recvd); recvd.len() == payload.len() });
    assert_eq!((recvd, a.1.managed_path(id).unwrap().ip_header_len), (payload, 40));

    // Zero-copy shared payload survives WouldBlock and validates external length.
    let (mut a, mut b) = (tcp_side(local, 1726, cfg.clone(), false), tcp_side(remote, 1727, cfg.clone(), false));
    segment_route(&mut a, remote.ip());
    let listener = b.1.listen(remote, 4).unwrap();
    let id = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
    let mut now = 0;
    let child = establish(&mut a, &mut b, &mut now, id, listener, |_| {});
    a.1.enable_shared_output(4).unwrap();
    a.1.write_shared(id, ntcp::Payload::from_vec(vec![7; 4000]), false, true, None).unwrap();
    let (mut parts, mut tcp, mut blocked) = (Vec::with_capacity(4), [0; 2048], false);
    loop {
        now += 1000;
        let (poll, att) = a.1.poll_reserved_transmit_shared_for(now, id, &mut tcp, &mut parts, 32).unwrap();
        let Some(pkt) = poll.packet else { break };
        let pl: usize = parts.iter().map(ntcp::Payload::len).sum();
        let hdr = pkt.len - pl;
        let ctx = a.0.egress_context(&mut a.1, att.unwrap()).unwrap();
        let plan = a.0.header_plan(a.0.egress_snapshot(&ctx).unwrap().key()).unwrap();
        let mut f = vec![0; H + hdr];
        f[H..].copy_from_slice(&tcp[..hdr]);
        ntcp_ip6::encode_tcp_routed(&mut f, pkt, plan.segments, hdr).unwrap();
        assert_eq!(a.0.validate_egress(&mut a.1, ctx, &f, pl * 2), Err(Error::Obsolete));
        let mut ticket = a.0.submission_ticket(&mut a.1, ctx).unwrap();
        if !blocked {
            blocked = true;
            let Ok(Submission::Blocked(ret)) = a.0.submit(&mut a.1, now, ticket, ctx, &f, pl, |_| BackendOutcome::WouldBlock) else { panic!() };
            ticket = ret;
        }
        assert!(a.0.submit(&mut a.1, now, ticket, ctx, &f, pl, |_| BackendOutcome::Submitted) == Ok(Submission::Submitted));
        a.0.collect(&mut a.1).unwrap();
        for p in &parts { f.extend_from_slice(p.as_slice()); }
        assert_routed_tcp(&f, local, remote);
        input(&mut b, now + 1, &arrive(&f)).unwrap();
    }
    assert!(blocked);
    let mut recvd = Vec::new();
    run(&mut a, &mut b, &mut now, |_| true, |_, b| { read_all(b, child, &mut recvd); recvd.len() == 4000 });
    assert_eq!(recvd, [7; 4000]);
}

#[test]
fn tcp_header_admission_admin_estimate_and_stateless_replies() {
    let (cfg, (local, remote)) = (full_size_config(), addresses(true));
    // 90 segments (H=1504 > 1500): refused at open.
    let mut a = tcp_side(local, 1728, cfg.clone(), false);
    let r = route(&a, remote.ip());
    a.0.add_segment_route(r, &many_segments(90)).unwrap();
    assert!(a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).is_err() && a.0.binding_count() == 0);

    // 80 segments (H=1344): admin restriction rejected atomically; PMTU/link decrease fails egress.
    for ch in [Change::PathMtu, Change::Administrative, Change::Link] {
        let mut a = tcp_side(local, 1729, cfg.clone(), false);
        let r = route(&a, remote.ip());
        a.0.add_segment_route(r, &many_segments(80)).unwrap();
        let id = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
        assert_eq!(a.1.managed_path(id).unwrap().ip_header_len, 1344);
        assert!(emit_routed(&mut a, 1).unwrap().len() <= 1500);
        let path = a.0.binding(id).unwrap().snapshot.path();
        if matches!(ch, Change::Administrative) {
            let cap = a.0.administration();
            assert_eq!(super::admin::set_estimate(&mut a, &cap, 2, path, Some(1280)), Err(Error::Endpoint(EndpointError::Connection(ntcp::Error::InvalidArgument))));
            assert_eq!(a.0.binding(id).unwrap().snapshot.ip_packet_budget(), Ok(1500));
            continue;
        }
        lower(&mut a, 2, path, ch);
        let mut tcp = [0; 2048];
        let att = (1..100).find_map(|s| {
            a.1.on_timeout(s * 100_000, 32).unwrap();
            let (p, att) = a.1.poll_reserved_transmit(s * 100_000, &mut tcp, 32).unwrap();
            p.packet.and(att)
        }).unwrap();
        assert!(a.0.egress_context(&mut a.1, att).is_err());
    }

    // Admin downward estimate lowers SR binding at once alongside ordinary binding.
    let (mut a, mut b) = (tcp_side(local, 1940, cfg.clone(), false), tcp_side(remote, 1941, cfg.clone(), false));
    segment_route(&mut a, remote.ip());
    let listener = b.1.listen(remote, 4).unwrap();
    let routed = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
    let mut now = 0;
    establish(&mut a, &mut b, &mut now, routed, listener, |_| {});
    let ord = a.1.connect_with_path_provider(now, local, SocketAddr::new(IpAddr::V6(segments()[0]), remote.port()), options(&cfg, 0), &mut a.0).unwrap();
    let cap = a.0.administration();
    for (id, hdr) in [(routed, H as u32), (ord, 40)] {
        let before = a.1.transport_ceilings(id).unwrap().effective_mss;
        let path = a.0.binding(id).unwrap().snapshot.path();
        super::admin::set_estimate(&mut a, &cap, now, path, Some(1400)).unwrap();
        let bind = a.0.binding(id).unwrap();
        assert_eq!((!a.0.paths().is_dirty(bind.client).unwrap(), bind.snapshot.ip_packet_budget(), bind.snapshot.ip_header_len(), a.1.transport_ceilings(id).unwrap().effective_mss), (true, Ok(1400), hdr, before - 100));
    }

    // Stateless replies sized with path header (and dynamically resized when route replaced before drain).
    let closed_syn = |from, to, id| {
        let mut peer = tcp_side(from, id, config(4), false);
        peer.1.connect_with_path_provider(0, from, to, options(&config(4), 0), &mut peer.0).unwrap();
        emit_routed(&mut peer, 1).unwrap()
    };
    let (unfit, ordinary): (SocketAddr, SocketAddr) = ("[2001:db8::3]:8080".parse().unwrap(), "[2001:db8::4]:8080".parse().unwrap());
    let mut a = tcp_side(local, 1760, config(4), false);
    let seg88 = many_segments(88);
    let r88 = a.0.add_segment_route(route(&a, remote.ip()), &seg88).unwrap();
    a.0.add_segment_route(route(&a, unfit.ip()), &many_segments(89)).unwrap();
    input(&mut a, 2, &closed_syn(remote, local, 1761)).unwrap();
    let rep = emit_routed(&mut a, 3).unwrap();
    assert_eq!((rep.len(), rep[6], rep[1472 + 12] >> 4, rep[1472 + 13]), (1492, 43, 5, ntcp::wire::RST | ntcp::wire::ACK));
    assert_eq!(ntcp_ip_common::pseudo_header_checksum(local.ip(), remote.ip(), 6, &rep[1472..]), Ok(0));
    input(&mut a, 4, &closed_syn(unfit, local, 1762)).unwrap();
    input(&mut a, 5, &closed_syn(ordinary, local, 1763)).unwrap();
    let rep = emit_routed(&mut a, 6).unwrap();
    assert_eq!((rep[6], rep.len(), a.1.oversized_control_replies()), (6, 72, 1));
    // Queued stateless reply adopts route replaced before drain.
    a.0.remove_route(r88).unwrap();
    let r_ord = a.0.add_route(route(&a, remote.ip())).unwrap();
    input(&mut a, 7, &closed_syn(remote, local, 1771)).unwrap();
    a.0.remove_route(r_ord).unwrap();
    let r88 = a.0.add_segment_route(route(&a, remote.ip()), &seg88).unwrap();
    assert_eq!(emit_routed(&mut a, 8).unwrap().len(), 1492);
    a.0.remove_route(r88).unwrap();
    let r89 = a.0.add_segment_route(route(&a, remote.ip()), &many_segments(89)).unwrap();
    input(&mut a, 9, &closed_syn(remote, local, 1772)).unwrap();
    a.0.replace_route(r89, route(&a, remote.ip())).unwrap();
    assert_eq!((emit_routed(&mut a, 10).unwrap().len(), a.1.oversized_control_replies()), (72, 1));
}
