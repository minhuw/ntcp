use super::common::{
    MDL, STD_ICMP_OUT, STD_UDP, Side, admin_set_path, apol, drain_icmp_frames, echo_packet,
    gso_cfg, input_plain as input, ip_meta, mtu_of, open_udp, p_snap, path_of, read_all,
    router_icmp_q, snap_of, std_datagrams, test_entropy, u_path, udp_dgram_sub, v6_addr as v6,
};
use super::*;
use core::net::Ipv6Addr;

const REASM: ReassemblyLimits = ReassemblyLimits { assemblies: 4, fragments: 600, buffered_bytes: 16384 + 600 * DESCRIPTOR, ipv4_datagram: 4096, ipv6_datagram: 8192, ipv4_timeout_seconds: 60 };
const H: usize = 96;
fn segments() -> [Ipv6Addr; 2] { ["2001:db8:5::1".parse().unwrap(), "2001:db8:6::1".parse().unwrap()] }
fn many(n: u16) -> Vec<Ipv6Addr> { (1..=n).map(|i| Ipv6Addr::new(0x2001, 0xdb8, 0x7, i, 0, 0, 0, 1)).collect() }

fn side_with(local: SocketAddr, id: u64, adj: usize, ipv6_conn: u32) -> Side {
    let mut d = std_datagrams(1024, false, adj); d.connectionless.ipv6 = ipv6_conn;
    let mut s = managed_limited(local, id, config(4), false, None, None, |p, mut l| {
        l.datagrams = d;
        let (p2, l) = managed_udp_limits(p, l, STD_UDP).unwrap();
        let (mut p2, mut l) = managed_icmp_output_limits(p2, l, STD_ICMP_OUT).unwrap();
        l.reassembly = REASM; p2.routes += 1; (p2, l, 1)
    });
    s.0.ports[0].as_mut().unwrap().receive.ipv6 = Ipv6Receive::Extensions;
    s.0.set_entropy(test_entropy(0x31)); s.0.start_identifiers(Continuity::Fresh).unwrap(); s
}
fn side(local: SocketAddr, id: u64, adj: usize) -> Side { side_with(local, id, adj, 1280) }
fn route(s: &Side, dst: IpAddr) -> path::Route {
    path::Route { destination: path::IpPrefix::new(dst, 128).unwrap(), source: None, dscp: None, link: s.2.link(), next_hop: path::NextHop::Forwarder(ForwarderId(9)), metric: 0 }
}
fn add_sr(s: &mut Side, dst: IpAddr, segs: &[Ipv6Addr]) -> path::RouteId { let r = route(s, dst); s.0.add_segment_route(r, segs).unwrap() }
fn seg_route(s: &mut Side, dst: IpAddr) -> path::RouteId { add_sr(s, dst, &segments()) }
fn assert_srh(pkt: &[u8], dst: Ipv6Addr, next: u8) {
    let [s1, s2] = segments();
    assert_eq!((pkt[6], &pkt[24..40], usize::from(u16::from_be_bytes([pkt[4], pkt[5]]))), (43, &s1.octets()[..], pkt.len() - 40));
    assert_eq!((&pkt[40..48], &pkt[48..64], &pkt[64..80], &pkt[80..96]), (&[next, 6, 4, 2, 2, 0, 0, 0][..], &dst.octets()[..], &s2.octets()[..], &s1.octets()[..]));
}
fn advanced(pkt: &[u8], left: usize) -> Vec<u8> { let mut p = pkt.to_vec(); p[43] = left as u8; let a: [u8; 16] = p[48 + 16 * left..64 + 16 * left].try_into().unwrap(); p[24..40].copy_from_slice(&a); p }
fn arrive(pkt: &[u8]) -> Vec<u8> { advanced(pkt, 0) }
fn icmp_err(pkt: &[u8], kind: (u8, u8), mtu: u32) -> Vec<u8> { router_icmp_q(pkt, kind, mtu, 1232) }
fn icmp(s: &mut Side, now: u64, f: &[u8]) -> Result<IcmpDispatch, Error> { s.0.input_icmp(&mut s.1, s.2, now, f, None) }
fn declined(d: &Result<IcmpDispatch, Error>) -> bool { matches!(d, Err(_) | Ok(IcmpDispatch::Completed(IcmpOutcome::Discarded(_)))) }
fn refused_udp(m: IpMetadata, pay: usize) -> Vec<u8> {
    let mut u = vec![0x5c; 8 + pay];
    let n = ntcp_ip_common::encode_udp(m.source, m.destination, 9, 1000, &mut u, pay).unwrap();
    let mut f = vec![0; 48 + n]; f[48..].copy_from_slice(&u[..n]);
    ntcp_ip6::encode_datagram(&mut f, ntcp_ip6::Header { ip: m, hop_limit: 64, dscp: 0, ecn: 0, flow_label: 0 }, 17, 8 + n).unwrap();
    f[6] = 60; f[40..48].copy_from_slice(&[17, 0, 0x9e, 0, 1, 2, 0, 0]); f
}
fn lower(a: &mut Side, now: u64, path: path::PathId, kind: u8) {
    match kind { 0 => { a.0.trusted_decrease(now, path, 1280).unwrap(); } 1 => { admin_set_path(a, now, path, apol(false, Some(1280))).unwrap(); } _ => a.0.set_link_mtu(a.2.link(), 1280).unwrap() }
}
fn tcp_side(local: SocketAddr, id: u64, cfg: EndpointConfig, gso: bool) -> Side {
    let mut s = managed_limited(local, id, cfg, gso, None, None, |mut p, l| { p.routes += 1; (p, l, 1) });
    s.0.ports[0].as_mut().unwrap().receive.ipv6 = Ipv6Receive::Extensions; s
}
fn routed_frame(s: &mut Side, now: u64) -> Option<(TransmitAttempt, EgressContext, Vec<u8>)> {
    let mut tcp = [0; 2048];
    let (poll, att) = s.1.poll_reserved_transmit_with_path_provider(now, &mut tcp, 32, &mut s.0).unwrap();
    let (pkt, att) = (poll.packet?, att.unwrap());
    let ctx = s.0.egress_context(&mut s.1, att).unwrap();
    let plan = s.0.header_plan(s.0.egress_snapshot(&ctx).unwrap().key()).unwrap();
    let mut f = vec![0; plan.len + pkt.len]; f[plan.len..].copy_from_slice(&tcp[..pkt.len]);
    assert_eq!(ntcp_ip6::encode_tcp_routed(&mut f, pkt, plan.segments, pkt.len).unwrap(), f.len());
    Some((att, ctx, f))
}
fn submit_f(s: &mut Side, now: u64, ctx: EgressContext, f: &[u8], ext: usize) -> Result<Submission, Refused> {
    let t = s.0.submission_ticket(&mut s.1, ctx).unwrap();
    s.0.submit(&mut s.1, now, t, ctx, f, ext, |_| BackendOutcome::Submitted)
}
fn emit_routed(s: &mut Side, now: u64) -> Option<Vec<u8>> {
    let (att, ctx, f) = routed_frame(s, now)?;
    if let Some(i) = s.1.transmit_discovery_intent(att) { assert_eq!(i.ip_packet_len() as usize, f.len()); }
    assert!(submit_f(s, now, ctx, &f, 0) == Ok(Submission::Submitted));
    s.0.collect(&mut s.1).unwrap(); Some(f)
}
fn assert_routed_tcp(f: &[u8], local: SocketAddr, remote: SocketAddr) {
    assert!(f.len() <= 1500 && ntcp_ip_common::pseudo_header_checksum(local.ip(), remote.ip(), 6, &f[H..]) == Ok(0));
    assert_srh(f, v6(remote.ip()), 6);
}
fn run(a: &mut Side, b: &mut Side, now: &mut u64, mut deliver: impl FnMut(&[u8]) -> bool, mut done: impl FnMut(&mut Side, &mut Side) -> bool) {
    for _ in 0..4000 {
        if done(a, b) { return; }
        *now += 1000; a.1.on_timeout(*now, 32).unwrap(); b.1.on_timeout(*now, 32).unwrap();
        while let Some(f) = emit_routed(a, *now) { if deliver(&f) { input(b, *now + 1, &if f[6] == 43 { arrive(&f) } else { f }).unwrap(); } }
        while let Some(f) = emit_routed(b, *now + 2) { input(a, *now + 3, &f).unwrap(); }
    }
    panic!("exchange did not finish");
}
fn routed_pair(id: u64, cfg: EndpointConfig, gso: bool) -> (Side, Side, ConnectionId, ConnectionId, path::RouteId, u64) {
    let (local, remote) = addresses(true);
    let (mut a, mut b) = (tcp_side(local, id, cfg.clone(), gso), tcp_side(remote, id + 1, cfg.clone(), false));
    let (rid, l) = (seg_route(&mut a, remote.ip()), b.1.listen(remote, 4).unwrap());
    let cid = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
    let (mut now, mut child) = (0, None);
    run(&mut a, &mut b, &mut now, |f| { assert_routed_tcp(f, local, remote); true }, |a, b| { if a.1.state(cid).unwrap() == State::Established { child = child.or_else(|| b.1.accept(l).ok()); } child.is_some() });
    (a, b, cid, child.unwrap(), rid, now)
}
fn srh_seq(f: &[u8]) -> u32 { u32::from_be_bytes(f[H + 4..H + 8].try_into().unwrap()) }

//= https://www.rfc-editor.org/rfc/rfc7112#section-5
//= type=test
//# When a host fragments an IPv6 datagram, it MUST include the entire IPv6
//# Header Chain in the First Fragment.
//= https://www.rfc-editor.org/rfc/rfc8754#section-4.1
//= type=test
//# The Next Header and Hdr Ext Len fields are set as specified in [RFC8200].
//# The Routing Type field is set to 4. The DA of the packet is set with the
//# value of the first segment. The first element of the SRH Segment List is
//# the ultimate segment. The second element is the penultimate segment, and so
//# on. The Segments Left field is set to n-1, where n is the number of
//# elements in the SR Policy. The Last Entry field is set to n-1, where n is
//# the number of elements in the SR Policy.
#[test]
fn udp_refuse_probe_fragment_and_quote_validation_over_srh() {
    let (local, remote) = addresses(true);
    let (mut a, mut b) = (side(local, 1701, 0), side(remote, 1702, 0));
    let (rid, deliv, flow) = (seg_route(&mut a, remote.ip()), open_udp(&mut b, remote, None, 0), open_udp(&mut a, local, Some(remote), 0));
    let lim = a.0.udp_path_limits(&a.1, flow, None).unwrap();
    let (mut pkt, mut buf, mut wire) = (vec![0; 4096], vec![0; 4000], Vec::new());
    assert_eq!((lim.header_len, lim.mms_s as usize, lim.max_payload, a.0.udp_send(&a.1, 1, flow, None, &[1; 1500 - H - 7], &mut pkt, |_, _| BackendOutcome::Submitted)), (H, 1500 - H, 1500 - H - 8, Err(UdpSendError::TooBig { max_payload: 1500 - H - 8 })));
    let pay: Vec<u8> = (0..1500 - H - 8).map(|i| (i * 7) as u8).collect();
    a.0.udp_send(&a.1, 2, flow, None, &pay, &mut pkt, |e, bs| { assert_eq!(e.next_hop, ResolvedNextHop::Forwarder(ForwarderId(9))); wire.push(bs.to_vec()); BackendOutcome::Submitted }).unwrap();
    assert_srh(&wire[0], v6(remote.ip()), 17);
    let ev = a.0.ledger.records().last().unwrap().evidence;
    assert_eq!((ev.header_len, ev.packet_len, ev.destination, input(&mut b, 3, &arrive(&wire[0])), b.0.udp_receive(deliv, &mut buf).unwrap(), &buf[..pay.len()]), (H as u32, 1500, remote.ip(), Ok(ntcp::InputDisposition::Processed), Some((local, pay.len())), &pay[..]));

    let (frag, big) = (UdpSend { mode: UdpSendMode::Fragment, peer_capability: Some(4000) }, (0..3000u32).map(|i| (i * 13) as u8).collect::<Vec<_>>());
    let flim = a.0.udp_datagram_limits(&a.1, flow, None, Some(frag)).unwrap();
    let (rep, fw) = udp_dgram_sub(&mut a, MDL + 1, flow, None, Some(frag), &big);
    assert_eq!((flim.effective_size, flim.buffer_len(3000), rep.unwrap().fragments, fw.len()), (1280, 1280 + 8 + 3000, 3, 3));
    for (i, w) in fw.iter().enumerate() { assert_srh(w, v6(remote.ip()), 44); input(&mut b, 2 + i as u64, &arrive(w)).unwrap(); }
    assert_eq!((b.0.udp_receive(deliv, &mut buf).unwrap(), &buf[..big.len()]), (Some((local, big.len())), &big[..]));

    a.0.trusted_decrease(4, lim.path, 1280).unwrap();
    let probe = UdpSend { mode: UdpSendMode::Probe, peer_capability: None };
    let (pres, pw) = udp_dgram_sub(&mut a, MDL + 5, flow, None, Some(probe), &[2; 1300]);
    let rec = pres.unwrap().probe.unwrap();
    assert!(rec.definite && rec.size as usize == H + 8 + 1300 && rec.above == Some(1280) && pw[0].len() == H + 8 + 1300);
    assert_srh(&pw[0], v6(remote.ip()), 17);
    assert_eq!(udp_dgram_sub(&mut a, MDL + 6, flow, None, Some(probe), &[2; 1500 - H - 7]).0, Err(DatagramError::TooBig { max_payload: 1500 - H - 8 }));
    let unc = open_udp(&mut a, local, None, 0);
    assert_eq!(a.0.udp_path_limits(&a.1, unc, Some("2001:db8::3".parse().unwrap())).unwrap().header_len, 40);

    let mut w = Vec::new();
    a.0.udp_send(&a.1, 10, flow, None, &[4; 64], &mut pkt, |_, bs| { w.push(bs.to_vec()); BackendOutcome::Submitted }).unwrap();
    for left in [2, 1, 0] { assert!(matches!(icmp(&mut a, 11, &icmp_err(&advanced(&w[0], left), (1, 4), 0)), Ok(IcmpDispatch::Completed(IcmpOutcome::Advice { owner: Some(_), .. })))); }
    for alter in [|p: &mut Vec<u8>| p[79] ^= 1, |p| p[42] = 0, |p| p[43] = 1, |p| p[45] = 0x80, |p| p[97] ^= 1] as [fn(&mut Vec<u8>); 5] {
        let mut q = w[0].clone(); alter(&mut q); assert!(declined(&icmp(&mut a, 12, &icmp_err(&q, (1, 4), 0))));
    }
    a.0.remove_route(rid).unwrap(); seg_route(&mut a, remote.ip());
    assert!(declined(&icmp(&mut a, 13, &icmp_err(&w[0], (1, 4), 0))));
}

#[test]
fn echo_icmp_errors_adjunct_and_header_fit_admission_over_srh() {
    let (local, remote) = addresses(true);
    let (to_a, reply_ip, mut out) = (ip_meta(remote.ip(), local.ip()), ip_meta(local.ip(), remote.ip()), vec![0; 8192]);
    let (mut a, mut b) = (side(local, 1705, 0), side(remote, 1706, 0));
    seg_route(&mut a, remote.ip());
    let (d1, d2) = (vec![3u8; 1000], vec![5u8; 1300]);
    input(&mut a, 1, &echo_packet(to_a, ntcp_icmp::EchoKind::Request, 7, 1, &d1)).unwrap();
    let w1 = drain_icmp_frames(&mut a, 2).unwrap().unwrap();
    assert_srh(&w1[0], v6(remote.ip()), 58); assert_eq!(ntcp_icmp::decode_echo(reply_ip, &w1[0][H..]).unwrap().data, &d1[..]);
    input(&mut a, 3, &echo_packet(to_a, ntcp_icmp::EchoKind::Request, 7, 2, &d2)).unwrap();
    let w2 = drain_icmp_frames(&mut a, MDL + 4).unwrap().unwrap();
    assert!(w2.len() == 2 && w2[0].len() == 1280);
    for w in &w2 { assert_srh(w, v6(remote.ip()), 44); }
    let (a0, a1) = (arrive(&w2[0]), arrive(&w2[1]));
    assert!(matches!(b.0.receive(b.2, 5, &a0, false, &mut out), Ok(Received::Held)));
    let Ok(Received::Datagram(d)) = b.0.receive(b.2, 6, &a1, false, &mut out) else { panic!() };
    assert_eq!(ntcp_icmp::decode_echo(reply_ip, &d.bytes()[H..]).unwrap().data, &d2[..]);

    // Parameter Problem resizes across ordinary <-> SRH route swap; 126 segments counted unsent.
    let mut a = side(local, 1707, 0);
    let (ord, inv) = (route(&a, remote.ip()), refused_udp(to_a, 1300));
    let chk = |p: &[u8], hdr: usize| { let m = &p[hdr..]; assert_eq!((p.len(), m[0], m[1], &m[8..]), (1280, 4, 2, &inv[..1280 - hdr - 8])); };
    let rid = a.0.add_route(ord).unwrap();
    assert!(input(&mut a, 1, &inv).is_err() && a.0.icmp_output(2, &mut out, |_, b| { chk(b, 40); BackendOutcome::WouldBlock }) == Ok(Some(BackendOutcome::WouldBlock)));
    a.0.remove_route(rid).unwrap(); let rid = seg_route(&mut a, remote.ip());
    let w = drain_icmp_frames(&mut a, 3).unwrap().unwrap(); assert_srh(&w[0], v6(remote.ip()), 58); chk(&w[0], H);
    assert!(input(&mut a, 4, &inv).is_err() && a.0.icmp_output(5, &mut out, |_, b| { chk(b, H); BackendOutcome::WouldBlock }) == Ok(Some(BackendOutcome::WouldBlock)));
    let rid = a.0.replace_route(rid, ord).unwrap(); chk(&drain_icmp_frames(&mut a, 6).unwrap().unwrap()[0], 40);
    a.0.remove_route(rid).unwrap(); a.0.add_segment_route(ord, &many(126)).unwrap();
    assert!(input(&mut a, 7, &refused_udp(to_a, 100)).is_err() && drain_icmp_frames(&mut a, 8).is_err() && a.0.icmp_output_counters().unsent == 1);

    // Adjunct probes carry SRH; Echo Reply certifies; PTB quoting advanced SRH lowers.
    let (mut a, mut b) = (side(local, 1709, 1), side_with(remote, 1712, 0, 1500));
    seg_route(&mut a, remote.ip());
    let flow = open_udp(&mut a, local, Some(remote), 0);
    let frag = Some(UdpSend { mode: UdpSendMode::Fragment, peer_capability: Some(4000) });
    udp_dgram_sub(&mut a, MDL + 1, flow, None, frag, &[9; 3000]).0.unwrap();
    let path = u_path(&mut a, flow); let w = drain_icmp_frames(&mut a, MDL + 10_000_000).unwrap().unwrap();
    assert_eq!(w[0].len(), 1390); assert_srh(&w[0], v6(remote.ip()), 58);
    let pr = ntcp_icmp::decode_echo(reply_ip, &w[0][H..]).unwrap();
    input(&mut b, MDL + 10_000_001, &arrive(&w[0])).unwrap();
    let rep = drain_icmp_frames(&mut b, MDL + 10_000_002).unwrap().unwrap();
    assert_eq!(icmp(&mut a, MDL + 10_000_003, &echo_packet(to_a, ntcp_icmp::EchoKind::Reply, pr.identifier, pr.sequence, &pr.data[..pr.data.len() - 8])), Ok(IcmpDispatch::Completed(IcmpOutcome::Probe(ProbeOutcome::Unmatched))));
    assert!(matches!(icmp(&mut a, MDL + 10_000_004, &rep[0]), Ok(IcmpDispatch::Completed(IcmpOutcome::Probe(ProbeOutcome::Confirmed { size: 1390, .. })))) && a.0.adjunct_confirmed(path) == 1390);
    let w2 = drain_icmp_frames(&mut a, MDL + 10_000_005).unwrap().unwrap();
    assert!(matches!(icmp(&mut a, MDL + 10_000_006, &icmp_err(&advanced(&w2[0], 1), (2, 0), 1400)), Ok(IcmpDispatch::Completed(IcmpOutcome::Probe(ProbeOutcome::TooBig { size: 1445, .. })))));

    // Oversized SRH fails UDP/Echo/Adjunct admission after PMTU/admin/link decrease.
    for kind in 0..3 {
        let mut a = side(local, 1713 + u64::from(kind), 0);
        add_sr(&mut a, remote.ip(), &many(80));
        let flow = open_udp(&mut a, local, Some(remote), 0);
        let lim = a.0.udp_path_limits(&a.1, flow, None).unwrap();
        assert_eq!(lim.header_len, 1344);
        lower(&mut a, 2, lim.path, kind);
        input(&mut a, 5, &echo_packet(to_a, ntcp_icmp::EchoKind::Request, 7, 1, &[7; 32])).unwrap();
        assert_eq!((a.0.udp_path_limits(&a.1, flow, None), drain_icmp_frames(&mut a, 6), a.0.icmp_output_counters().unsent), (Err(Error::Unsupported), Err(Error::Unsupported), 1));
    }
    let mut a = side_with(local, 1716, 1, 1500);
    add_sr(&mut a, remote.ip(), &many(82));
    let flow = open_udp(&mut a, local, Some(remote), 0);
    udp_dgram_sub(&mut a, MDL + 1, flow, None, frag, &[9; 300]).0.unwrap();
    let p = u_path(&mut a, flow); lower(&mut a, MDL + 2, p, 0);
    let dl = a.0.next_adjunct_deadline().unwrap();
    assert!(drain_icmp_frames(&mut a, dl) == Err(Error::Unsupported) && a.0.adjunct_counters().not_sent == 1);
}

//= https://www.rfc-editor.org/rfc/rfc8201#section-5.1
//= type=test
//= reason=Host path budgets subtract the complete IPv6 header H of the selected path, the 40-octet base header plus, on an owner-configured Segment Routing route of n segments, its 8 + 16(n + 1)-octet Segment Routing Header (Host::header_plan, PathSnapshot::ip_header_len), from the largest IP packet that can be sent: TCP takes H before construction and admission for its MSS, T16's segment quantum and send space, PLPMTUD probes, exact-range repair and retransmission in scalar, shared, reserved and software GSO output, and an indivisible header that no longer fits fails admission. Host UDP flows report MMS_S as the path budget less H and limit Refuse and Probe payloads to EMTU_S - H - 8. When source fragmentation is selected (Host::udp_send_datagram's Fragment mode and the Host's Echo Replies, where a reply to an IPv4 source-routed Echo Request takes the reversed, policy-authorized return route, registers no adjunct demand and is never sized by an adjunct-confirmed bound, while IPv6 Echo Replies use only owner-configured routes) EMTU_S is the receiver's reassembly guarantee (1500 octets for IPv6) or a capability the application states from upper-layer or deployment knowledge, and the Host creates fragments each limited by the connectionless effective size (never above the PMTU) that repeat the unfragmentable part (base header and Segment Routing Header) before the Fragment header; Refuse and Probe modes and TCP keep EMTU_S at the PMTU (TCP never source-fragments). Host::reassembly_capacity states this Host's own EMTU_R and MMS_R, and every managed TCP factory advertises the MSS Host::receive_ip_capability derives from EMTU_R, the largest IPv6 link and the wire limit independently of the send PMTU (T16, 1191-024). Host segment_routes tests (TCP, UDP Refuse/Probe/Fragment, Echo and ICMP errors with exact chains and checksums over the final destination), the native and tun_echo placement tests and the integration/rfc_host srh cases verify it, per embedding: tun_echo's transit-ptb case repairs a transit router's real Packet Too Big quoting its submitted SRH packets and makes TCP progress through a Linux SRv6 endpoint, and the native runtime's endpoint case makes TCP progress through Linux's own SR endpoint processing to the final destination.
//# MMS_S is a transport message size calculated by subtracting the size of the IPv6 header (including IPv6 extension headers) from the largest IP packet that can be sent, EMTU_S. MMS_S is limited by a combination of factors, including the PMTU, support for packet fragmentation and reassembly, and the packet reassembly limit (see "Fragment Header", Section 4.5 of [RFC8200]). When source fragmentation is available, EMTU_S is set to EMTU_R, as indicated by the receiver using an upper-layer protocol or based on protocol requirements (1500 octets for IPv6). When a message larger than PMTU is to be transmitted, the source creates fragments, each limited by PMTU. When source fragmentation is not desired, EMTU_S is set to PMTU, and the upper-layer protocol is expected to either perform its own fragmentation and reassembly or otherwise limit the size of its messages accordingly.
#[test]
fn tcp_over_a_segment_route_sizes_and_repairs_segments_with_h() {
    let (local, remote) = addresses(true);
    let (mut a, mut b, id, child, _, mut now) = routed_pair(1720, gso_cfg(4), false);
    let (q, pay) = (1500 - H - 32, (0..70000).map(|i| (i * 13 % 251) as u8).collect::<Vec<_>>());
    let adm = a.1.write(id, &pay).unwrap();
    assert_eq!((snap_of(&a, id).ip_header_len() as usize, a.1.managed_path(id).unwrap().ip_header_len as usize, a.1.transport_ceilings(id).unwrap().effective_mss, adm), (H, H, q, 65536 / q * q));
    let (mut sent, mut lost, mut recvd) = (Vec::new(), None, Vec::new());
    run(&mut a, &mut b, &mut now, |f| {
        assert_routed_tcp(f, local, remote);
        let (s, d) = (srh_seq(f), f.len() > H + 32);
        sent.push((s, f.len(), d));
        if d && lost.is_none() { lost = Some(s); return false; } true
    }, |_, b| { recvd.extend(read_all(b, child)); recvd.len() == adm });
    assert!(recvd == pay[..adm] && sent.iter().filter(|(s, _, d)| *s == lost.unwrap() && *d).count() == 2 && sent.iter().any(|&(_, l, _)| l == 1500));

    for left in [2usize, 1] {
        let (mut a, mut b, id, child, _, mut now) = routed_pair(1740 + left as u64, gso_cfg(4), false);
        let data: Vec<u8> = (0..20000).map(|i| (i * 7 % 251) as u8).collect();
        let adm = a.1.write(id, &data).unwrap(); now += 1000;
        let dropped = emit_routed(&mut a, now).unwrap();
        let start = srh_seq(&dropped);
        let other = a.1.connect_with_path_provider(now, local, SocketAddr::new(IpAddr::V6(segments()[0]), remote.port()), options(&gso_cfg(4), 0), &mut a.0).unwrap();
        let quoted = if left == 2 { dropped.clone() } else { advanced(&dropped, left) };
        assert!(matches!(icmp(&mut a, now + 1, &icmp_err(&quoted, (2, 0), 1400)), Ok(IcmpDispatch::Completed(IcmpOutcome::Tcp { report: TcpReport::PacketTooBig(PmtuFeedback::Decreased { mtu: 1400 }), published: Some(path::EstimateChange::Decreased), .. }))));
        assert_eq!((p_snap(&a, path_of(&a, id)).ip_packet_budget(), p_snap(&a, path_of(&a, other)).ip_packet_budget()), (Ok(1400), Ok(1500)));
        let (q, first) = (1400 - H - 32, loop { let f = emit_routed(&mut a, now + 2).unwrap(); if f[6] != 6 { break f; } });
        assert_eq!((srh_seq(&first), first.len()), (start, 1400));
        input(&mut b, now + 3, &arrive(&first)).unwrap();
        let (tail, mut rep, mut recvd) = (start.wrapping_add(q as u32), Vec::new(), Vec::new());
        run(&mut a, &mut b, &mut now, |f| { if f[6] == 6 { return false; } assert!(f.len() <= 1400); if srh_seq(f) == tail { rep.push(f.len() - H - 32); } true }, |_, b| { recvd.extend(read_all(b, child)); recvd.len() == adm });
        assert_eq!((rep, recvd), (vec![dropped.len() - H - 32 - q], data[..adm].to_vec()));
    }
}

#[test]
fn tcp_probes_gso_shared_admission_and_stateless_replies_over_srh() {
    let (local, remote) = addresses(true);
    let mut pcfg = config(4); pcfg.connection.pmtud.as_mut().unwrap().initial_mtu = Some(1280);
    let (mut a, mut b, id, child, _, mut now) = routed_pair(1722, pcfg, false);
    let (start, adm, mut largest, mut recvd) = (mtu_of(&a, id), a.1.write(id, &[0x42; 60000]).unwrap(), 0, Vec::new());
    run(&mut a, &mut b, &mut now, |f| { assert_routed_tcp(f, local, remote); largest = largest.max(f.len()); true }, |_, b| { recvd.extend(read_all(b, child)); recvd.len() == adm });
    let grown = mtu_of(&a, id);
    assert!(grown > start && largest as u32 >= grown && a.1.transport_ceilings(id).unwrap().effective_mss == grown as usize - H - 32);

    // GSO resplit + zero-copy shared payload over SRH.
    let (mut a, mut b, id, child, rid, mut now) = routed_pair(1724, gso_cfg(4), true);
    let data: Vec<u8> = (0..6000).map(|i| i as u8).collect();
    a.1.write(id, &data).unwrap();
    let (first, ctx, f) = routed_frame(&mut a, now + 1000).unwrap();
    assert!(a.1.transmit_segmentation(first).unwrap().segment_payload_len == 1500 - H - 32 && submit_f(&mut a, now + 1000, ctx, &f, 0) == Ok(Submission::Submitted));
    input(&mut b, now + 1001, &arrive(&f)).unwrap();
    let (held, ctx, f) = routed_frame(&mut a, now + 1002).unwrap();
    let ord = route(&a, remote.ip()); a.0.replace_route(rid, ord).unwrap();
    let r = submit_f(&mut a, now + 1003, ctx, &f, 0).unwrap_err();
    assert!(r.error == Error::Obsolete && a.1.reject_unsubmitted(held).unwrap()); a.0.cancel_submission(r.ticket);
    let mut recvd = Vec::new(); now += 1004;
    run(&mut a, &mut b, &mut now, |f| { assert_eq!(f[6], 6); true }, |_, b| { recvd.extend(read_all(b, child)); recvd.len() == data.len() });
    assert_eq!((recvd, a.1.managed_path(id).unwrap().ip_header_len), (data, 40));

    let (mut a, mut b, id, child, _, mut now) = routed_pair(1726, gso_cfg(4), false);
    a.1.enable_shared_output(4).unwrap(); a.1.write_shared(id, ntcp::Payload::from_vec(vec![7; 4000]), false, true, None).unwrap();
    let (mut parts, mut tcp, mut blocked) = (Vec::with_capacity(4), [0; 2048], false);
    loop {
        now += 1000;
        let (poll, att) = a.1.poll_reserved_transmit_shared_for(now, id, &mut tcp, &mut parts, 32).unwrap();
        let Some(pkt) = poll.packet else { break };
        let pl: usize = parts.iter().map(ntcp::Payload::len).sum();
        let (hdr, ctx) = (pkt.len - pl, a.0.egress_context(&mut a.1, att.unwrap()).unwrap());
        let plan = a.0.header_plan(a.0.egress_snapshot(&ctx).unwrap().key()).unwrap();
        let mut f = vec![0; H + hdr]; f[H..].copy_from_slice(&tcp[..hdr]);
        ntcp_ip6::encode_tcp_routed(&mut f, pkt, plan.segments, hdr).unwrap();
        assert_eq!(a.0.validate_egress(&mut a.1, ctx, &f, pl * 2), Err(Error::Obsolete));
        let mut t = a.0.submission_ticket(&mut a.1, ctx).unwrap();
        if !blocked { blocked = true; let Ok(Submission::Blocked(r)) = a.0.submit(&mut a.1, now, t, ctx, &f, pl, |_| BackendOutcome::WouldBlock) else { panic!() }; t = r; }
        assert!(a.0.submit(&mut a.1, now, t, ctx, &f, pl, |_| BackendOutcome::Submitted) == Ok(Submission::Submitted));
        for p in &parts { f.extend_from_slice(p.as_slice()); }
        assert_routed_tcp(&f, local, remote); input(&mut b, now + 1, &arrive(&f)).unwrap();
    }
    let mut recvd = Vec::new();
    run(&mut a, &mut b, &mut now, |_| true, |_, b| { recvd.extend(read_all(b, child)); recvd.len() == 4000 });
    assert!(blocked && recvd == [7; 4000]);

    // 90-seg open refusal; 80-seg admission & admin atomic reject; admin downward lowers SR+ord; stateless replies.
    let cfg = gso_cfg(4);
    let mut a = tcp_side(local, 1728, cfg.clone(), false);
    add_sr(&mut a, remote.ip(), &many(90));
    assert!(a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).is_err() && a.0.binding_count() == 0);
    for kind in 0..3 {
        let mut a = tcp_side(local, 1729 + u64::from(kind), cfg.clone(), false);
        add_sr(&mut a, remote.ip(), &many(80));
        let id = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
        assert!(emit_routed(&mut a, 1).unwrap().len() <= 1500);
        let p = path_of(&a, id);
        if kind == 1 { assert_eq!(admin_set_path(&mut a, 2, p, apol(false, Some(1280))), Err(Error::Endpoint(EndpointError::Connection(ntcp::Error::InvalidArgument)))); continue; }
        lower(&mut a, 2, p, kind);
        let att = (1..100).find_map(|s| { a.1.on_timeout(s * 100_000, 32).unwrap(); let (p, att) = a.1.poll_reserved_transmit(s * 100_000, &mut tcp, 32).unwrap(); p.packet.and(att) }).unwrap();
        assert!(a.0.egress_context(&mut a.1, att).is_err());
    }
    let (mut a, _b, routed, _, _, now) = routed_pair(1940, cfg.clone(), false);
    let ord = a.1.connect_with_path_provider(now, local, SocketAddr::new(IpAddr::V6(segments()[0]), remote.port()), options(&cfg, 0), &mut a.0).unwrap();
    for id in [routed, ord] {
        let (before, p) = (a.1.transport_ceilings(id).unwrap().effective_mss, path_of(&a, id));
        admin_set_path(&mut a, now, p, apol(false, Some(1400))).unwrap();
        assert_eq!(a.1.transport_ceilings(id).unwrap().effective_mss, before - 100);
    }
    let closed_syn = |from, to, id| { let mut p = tcp_side(from, id, config(4), false); p.1.connect_with_path_provider(0, from, to, options(&config(4), 0), &mut p.0).unwrap(); emit_routed(&mut p, 1).unwrap() };
    let (unfit, ordinary): (SocketAddr, SocketAddr) = ("[2001:db8::3]:8080".parse().unwrap(), "[2001:db8::4]:8080".parse().unwrap());
    let mut a = tcp_side(local, 1760, config(4), false);
    let (seg88, r88) = (many(88), add_sr(&mut a, remote.ip(), &many(88)));
    add_sr(&mut a, unfit.ip(), &many(89));
    input(&mut a, 2, &closed_syn(remote, local, 1761)).unwrap();
    let rep = emit_routed(&mut a, 3).unwrap();
    assert_eq!((rep.len(), rep[6], rep[1472 + 13]), (1492, 43, ntcp::wire::RST | ntcp::wire::ACK));
    input(&mut a, 4, &closed_syn(unfit, local, 1762)).unwrap(); input(&mut a, 5, &closed_syn(ordinary, local, 1763)).unwrap();
    assert_eq!((emit_routed(&mut a, 6).unwrap().len(), a.1.oversized_control_replies()), (72, 1));
    a.0.remove_route(r88).unwrap();
    let r_ord = { let r = route(&a, remote.ip()); a.0.add_route(r).unwrap() };
    input(&mut a, 7, &closed_syn(remote, local, 1771)).unwrap();
    a.0.remove_route(r_ord).unwrap();
    let r88 = add_sr(&mut a, remote.ip(), &seg88);
    assert_eq!(emit_routed(&mut a, 8).unwrap().len(), 1492);
    a.0.remove_route(r88).unwrap();
    let r89 = add_sr(&mut a, remote.ip(), &many(89));
    input(&mut a, 9, &closed_syn(remote, local, 1772)).unwrap();
    let ro = route(&a, remote.ip()); a.0.replace_route(r89, ro).unwrap();
    assert_eq!((emit_routed(&mut a, 10).unwrap().len(), a.1.oversized_control_replies()), (72, 1));
}
