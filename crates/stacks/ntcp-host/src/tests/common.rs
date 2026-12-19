#![allow(dead_code)]
use super::*;
use alloc::{boxed::Box, sync::Arc};
use core::net::{Ipv4Addr, Ipv6Addr};
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
use ntcp_arp::{Arp, ControlOutcome, ControlToken};
use path::{AdminChange, AdminPolicy, AdminTarget};

pub type Side = (Host, Endpoint, IngressContext);
pub const SECOND: u64 = 1_000_000;
pub const MDL: u64 = 120 * SECOND;
pub const UDP_OPTS: UdpOptions = UdpOptions { dscp: 0, hop_limit: 64 };
pub const STD_UDP: UdpLimits = UdpLimits { flows: 3, receive_datagrams: 2, max_payload: 4000, events: 2, evicted_signatures: 1, probe_receipts: 2 };
pub const STD_ICMP_OUT: IcmpOutputLimits = IcmpOutputLimits { messages: 3, message_bytes: 4096, hop_limit: 64 };
pub const STD_REASSEMBLY: ReassemblyLimits = ReassemblyLimits {
    assemblies: 4, fragments: 600, buffered_bytes: 8192 + 600 * DESCRIPTOR, ipv4_datagram: 4096, ipv6_datagram: 4136, ipv4_timeout_seconds: 60,
};
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Held { Scalar, ZeroCopy, PartialGso }

pub fn test_entropy(mut seed: u8) -> Entropy {
    Box::new(move |out: &mut [u8]| { for b in out.iter_mut() { *b = seed; seed = seed.wrapping_mul(5).wrapping_add(7); } Ok(()) })
}
pub fn half_entropy() -> Entropy {
    Box::new(|out: &mut [u8]| { out.fill(0); if let Some(b) = out.first_mut() { *b = 0x80; } Ok(()) })
}
pub struct Rng(u64);
impl Rng {
    pub fn new(seed: u64) -> Self { Self(seed) }
    pub fn next_u64(&mut self) -> u64 { self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407); self.0 }
    pub fn below(&mut self, bound: usize) -> usize { ((self.next_u64() >> 33) as usize) % bound }
}

pub fn ip_meta(source: IpAddr, destination: IpAddr) -> IpMetadata { IpMetadata { source, destination } }
pub fn unscoped(address: IpAddr) -> ScopedAddress { ScopedAddress::new(address, None).unwrap() }
pub fn v4_addr(a: IpAddr) -> Ipv4Addr { match a { IpAddr::V4(v) => v, IpAddr::V6(_) => unreachable!() } }
pub fn v6_addr(a: IpAddr) -> Ipv6Addr { match a { IpAddr::V6(v) => v, IpAddr::V4(_) => unreachable!() } }
pub fn apol(discovery_disabled: bool, estimate: Option<u32>) -> AdminPolicy { AdminPolicy { discovery_disabled, estimate } }
pub fn std_recv_caps() -> ReceiveCapabilities {
    ReceiveCapabilities { max_ip_packet: 65575, ipv4: Ipv4Receive::Enabled { interpretation: true, source_routes: false }, ipv6: Ipv6Receive::BaseHeader, gro: true }
}
pub fn plain_v4_recv_caps() -> ReceiveCapabilities {
    ReceiveCapabilities { max_ip_packet: 1500, ipv4: Ipv4Receive::Enabled { interpretation: true, source_routes: false }, ipv6: Ipv6Receive::Disabled, gro: false }
}
pub fn nd_recv_caps(max_ip_packet: usize) -> ReceiveCapabilities {
    ReceiveCapabilities { max_ip_packet, ipv4: Ipv4Receive::Disabled, ipv6: Ipv6Receive::Extensions, gro: false }
}
pub fn gso_cfg(count: usize) -> EndpointConfig {
    let mut c = config(count);
    c.connection.pmtud.as_mut().unwrap().initial_search_low = Some(1500);
    c
}
pub fn make_endpoint(cfg: EndpointConfig, id: u64, owned: IpAddr) -> Endpoint {
    Endpoint::new(cfg, [id as u8; 32], 0, move |req| match req {
        ntcp::AddressValidation::Bind { local } | ntcp::AddressValidation::Open { local, .. } => local == owned,
        ntcp::AddressValidation::Incoming { destination, .. } => destination == owned,
        ntcp::AddressValidation::Route { source, .. } => source == owned,
    }).unwrap()
}
pub fn make_udp_side(local: SocketAddr, id: u64, cfg: &EndpointConfig, udp: UdpLimits) -> Side {
    managed_limited(local, id, cfg.clone(), false, None, None, |p, l| { let (p, l) = managed_udp_limits(p, l, udp).unwrap(); (p, l, 1) })
}
pub fn make_full_side(local: SocketAddr, id: u64, cfg: EndpointConfig, dg: DatagramLimits, udp: UdpLimits, icmp: IcmpOutputLimits, reasm: ReassemblyLimits) -> Side {
    make_side_ex(local, id, cfg, dg, udp, icmp, reasm, true)
}
pub fn make_side_ex(local: SocketAddr, id: u64, cfg: EndpointConfig, dg: DatagramLimits, udp: UdpLimits, icmp: IcmpOutputLimits, reasm: ReassemblyLimits, start: bool) -> Side {
    let mut s = managed_limited(local, id, cfg, false, None, None, |p, mut l| {
        l.datagrams = dg;
        let (p, l) = if udp.flows > 0 { managed_udp_limits(p, l, udp).unwrap() } else { (p, l) };
        let (p, mut l) = if icmp.messages > 0 { managed_icmp_output_limits(p, l, icmp).unwrap() } else { (p, l) };
        l.reassembly = reasm;
        (p, l, 1)
    });
    s.0.set_entropy(test_entropy(0x31));
    if start { s.0.start_identifiers(Continuity::Fresh).unwrap(); }
    s
}
pub fn std_datagrams(ipv4: u32, peer_cap: bool, adjunct_paths: usize) -> DatagramLimits {
    DatagramLimits {
        max_fragments: 8,
        identifiers: IdentifierLimits { lifetime_seconds: 120, ipv4_tuples: 4, ipv6_leases: 512 },
        connectionless: ConnectionlessSizing { ipv4, ipv6: 1280 },
        peer_reassembly_ipv4: peer_cap.then_some(4096), peer_reassembly_ipv6: peer_cap.then_some(4136),
        adjunct: AdjunctLimits { paths: adjunct_paths, ..AdjunctLimits::default() },
    }
}
pub fn nb_host(id: u64, cfg: &EndpointConfig, links: usize, nlim: NeighborLimits, v4_nlim: NeighborLimits, udp: bool, out: IcmpOutputLimits) -> Host {
    let (p, l) = managed_limits(cfg, links, 2, 2, 3, 0).unwrap();
    let (p, l) = if udp { managed_udp_limits(p, l, STD_UDP).unwrap() } else { (p, l) };
    let (p, mut l) = if out.messages > 0 { managed_icmp_output_limits(p, l, out).unwrap() } else { (p, l) };
    (l.neighbors, l.ipv4_neighbors) = (nlim, v4_nlim);
    let mut h = Host::new(ContextId::new(id), p, l, cfg.connection.timebase, [1; 16]).unwrap();
    h.set_entropy(half_entropy());
    h
}
pub fn pair_with(mut a: Side, mut b: Side, cfg: &EndpointConfig, dscp: u8, local: SocketAddr, remote: SocketAddr) -> (Side, Side, ConnectionId, ConnectionId, u64) {
    let l = b.1.listen(remote, cfg.max_connections.max(1)).unwrap();
    let id = a.1.connect_with_path_provider(0, local, remote, options(cfg, dscp), &mut a.0).unwrap();
    let mut now = 0;
    pump(&mut a, &mut b, &mut now);
    let child = b.1.accept(l).unwrap();
    (a, b, id, child, now)
}
pub fn pair(v6: bool, id: u64, cfg: &EndpointConfig) -> (Side, Side, ConnectionId, ConnectionId, u64) {
    let (local, remote) = addresses(v6);
    pair_with(managed(local, id, cfg.clone()), managed(remote, id + 1, cfg.clone()), cfg, 0, local, remote)
}
pub fn connect_p(s: &mut Side, cfg: &EndpointConfig, now: u64, port: u16, dscp: u8) -> ConnectionId {
    let v6 = s.0.paths().sources().next().is_some_and(|(_, a)| a.address().is_ipv6());
    let (local, remote) = addresses(v6);
    s.1.connect_with_path_provider(now, SocketAddr::new(local.ip(), port), remote, options(cfg, dscp), &mut s.0).unwrap()
}
pub fn open_udp(s: &mut Side, local: SocketAddr, remote: Option<SocketAddr>, dscp: u8) -> UdpFlowId {
    s.0.udp_open(&s.1, local, remote, UdpOptions { dscp, hop_limit: 64 }).unwrap()
}
pub fn add_fwd_route(s: &mut Side, dst: IpAddr, len: u8, fwd: u64) -> path::RouteId {
    s.0.add_route(path::Route { destination: path::IpPrefix::new(dst, len).unwrap(), source: None, dscp: None, link: s.2.link(), next_hop: path::NextHop::Forwarder(ForwarderId(fwd)), metric: 0 }).unwrap()
}
pub fn snap_of(s: &Side, id: ConnectionId) -> PathSnapshot { s.0.binding(id).unwrap().snapshot }
pub fn path_of(s: &Side, id: ConnectionId) -> path::PathId { snap_of(s, id).path() }
pub fn route_of(s: &Side, id: ConnectionId) -> path::RouteId { snap_of(s, id).key().route() }
pub fn p_snap(s: &Side, p: path::PathId) -> PathSnapshot { s.0.paths().path_snapshot(p).unwrap() }
pub fn learned_of(s: &Side, p: path::PathId) -> Option<u32> { p_snap(s, p).learned_mtu() }
pub fn mtu_of(s: &Side, id: ConnectionId) -> u32 { s.1.path_mtu_info(id).unwrap().unwrap().current_mtu }
pub fn u_path(s: &mut Side, f: UdpFlowId) -> path::PathId { s.0.udp_path_limits(&s.1, f, None).unwrap().path }
pub fn svc(s: &mut Side, now: u64) -> ServiceReport { s.0.service_changes(&mut s.1, now).unwrap() }
pub fn icmp_in(s: &mut Side, now: u64, f: &[u8]) -> IcmpDispatch { s.0.input_icmp(&mut s.1, s.2, now, f, None).unwrap() }
pub fn ptb_in(s: &mut Side, now: u64, f: &[u8], mtu: u32) -> (TcpReport, Option<path::EstimateChange>) { tcp_report(icmp_in(s, now, &router_ptb(f, mtu))) }
pub fn abort_rel(s: &mut Side, id: ConnectionId, now: u64) {
    s.1.abort(id).unwrap();
    while emit(&mut s.0, &mut s.1, now).is_some() {}
    s.1.release(id).unwrap(); s.0.collect(&s.1).unwrap();
}
pub fn read_all(s: &mut Side, id: ConnectionId) -> Vec<u8> {
    let (mut out, mut buf) = (Vec::new(), [0u8; 4096]);
    while let Ok(n) = s.1.read(id, &mut buf) { if n == 0 { break; } out.extend_from_slice(&buf[..n]); }
    out
}
pub fn write_held(s: &mut Side, id: ConnectionId, data: &[u8], mode: Held) {
    if mode == Held::ZeroCopy { s.1.enable_shared_output(4).unwrap(); s.1.write_shared(id, ntcp::Payload::from_vec(data.to_vec()), false, true, None).unwrap(); }
    else { s.1.write(id, data).unwrap(); }
}
pub fn reserve(side: &mut Side, id: ConnectionId, now: u64, mode: Held) -> Option<(TransmitAttempt, Vec<u8>, usize, Vec<u8>)> {
    let (mut tcp, mut parts) = ([0; 2048], Vec::with_capacity(4));
    let (poll, att) = if mode == Held::ZeroCopy { side.1.poll_reserved_transmit_shared_for(now, id, &mut tcp, &mut parts, 32).unwrap() }
        else { side.1.poll_reserved_transmit_for(now, id, &mut tcp, 32).unwrap() };
    let pkt = poll.packet?;
    let ext: usize = parts.iter().map(ntcp::Payload::len).sum();
    let (hdr, v6) = (pkt.len - ext, pkt.ip.source.is_ipv6());
    let base = if v6 { 40 } else { 20 };
    let mut frame = vec![0; 2108];
    frame[base..base + hdr].copy_from_slice(&tcp[..hdr]);
    let n = match (v6, ext > 0) {
        (true, true) => ntcp_ip6::encode_shared_header(&mut frame, pkt, hdr).unwrap(),
        (false, true) => ntcp_ip::encode_shared_header(&mut frame, pkt, 123, hdr).unwrap(),
        (true, false) => ntcp_ip6::encode(&mut frame, pkt).unwrap(),
        (false, false) => ntcp_ip::encode(&mut frame, pkt, 123).unwrap(),
    };
    frame.truncate(n);
    let mut wire = frame.clone();
    for p in &parts { wire.extend_from_slice(p.as_slice()); }
    Some((att.unwrap(), frame, ext, wire))
}
pub fn submit_att(s: &mut Side, now: u64, att: TransmitAttempt, frame: &[u8], ext: usize, out: BackendOutcome) -> Result<Submission, Refused> {
    let ctx = s.0.egress_context(&mut s.1, att).unwrap();
    let t = s.0.submission_ticket(&mut s.1, ctx).unwrap();
    s.0.submit(&mut s.1, now, t, ctx, frame, ext, |_| out)
}
pub fn submit_ok(s: &mut Side, now: u64, att: TransmitAttempt, f: &[u8], ext: usize) {
    assert!(submit_att(s, now, att, f, ext, BackendOutcome::Submitted) == Ok(Submission::Submitted));
}
pub fn submit_held(s: &mut Side, id: ConnectionId, now: u64, mode: Held) -> Option<Vec<u8>> {
    let (att, f, ext, wire) = reserve(s, id, now, mode)?;
    submit_ok(s, now, att, &f, ext);
    Some(wire)
}
pub fn pump_with(a: &mut Side, b: &mut Side, now: &mut u64, mut on_a: impl FnMut(&[u8]) -> bool) {
    for _ in 0..512 {
        *now += 10;
        let mut work = false;
        while let Some(f) = emit(&mut a.0, &mut a.1, *now) { if on_a(&f) { input(&mut b.0, &mut b.1, b.2, *now + 1, &f, 0); } work = true; }
        while let Some(f) = emit(&mut b.0, &mut b.1, *now + 2) { input(&mut a.0, &mut a.1, a.2, *now + 3, &f, 0); work = true; }
        if !work { *now += 4; return; }
    }
    panic!("wire exchange did not quiesce");
}
pub fn drive_timeouts(s: &mut Side, now: &mut u64, limit: usize, mut stop: impl FnMut(&mut Side, u64) -> bool) {
    for _ in 0..limit {
        let Some(dl) = s.1.next_deadline() else { break };
        *now = (*now).max(dl);
        s.1.on_timeout(*now, 32).unwrap();
        while send_ok(s, *now).is_some() {}
        if stop(s, *now) { break; }
    }
}

pub fn ip_header_len(frame: &[u8]) -> usize { if frame[0] >> 4 == 6 { 40 } else { usize::from(frame[0] & 15) * 4 } }
pub fn seal_ipv4(frame: &mut [u8]) {
    if frame[0] >> 4 == 4 {
        let h = ip_header_len(frame);
        frame[10..12].fill(0);
        let sum = ntcp_icmp::checksum(&frame[..h]);
        frame[10..12].copy_from_slice(&sum.to_be_bytes());
    }
}
pub fn ip_datagram(ip: IpMetadata, protocol: u8, data: &[u8]) -> Vec<u8> {
    let (v6, h) = (ip.source.is_ipv6(), if ip.source.is_ipv6() { 40 } else { 20 });
    let mut pkt = vec![0; h + data.len()];
    pkt[h..].copy_from_slice(data);
    let n = if v6 { ntcp_ip6::encode_datagram(&mut pkt, ntcp_ip6::Header { ip, hop_limit: 64, dscp: 0, ecn: 0, flow_label: 0 }, protocol, data.len()).unwrap() }
        else { ntcp_ip::encode_datagram(&mut pkt, ntcp_ip::Header { ip, hop_limit: 64, dscp: 0, ecn: 0, ipv4_options: Default::default() }, protocol, data.len(), 0).unwrap() };
    assert_eq!(n, pkt.len());
    pkt
}
pub fn udp_datagram(ip: IpMetadata, ports: (u16, u16), payload: &[u8]) -> Vec<u8> {
    let mut msg = vec![0; 8 + payload.len()];
    msg[8..].copy_from_slice(payload);
    let n = ntcp_ip_common::encode_udp(ip.source, ip.destination, ports.0, ports.1, &mut msg, payload.len()).unwrap();
    ip_datagram(ip, 17, &msg[..n])
}
pub fn echo_packet(ip: IpMetadata, kind: ntcp_icmp::EchoKind, id: u16, seq: u16, data: &[u8]) -> Vec<u8> {
    let mut msg = vec![0; 8 + data.len()];
    msg[8..].copy_from_slice(data);
    let n = ntcp_icmp::encode_echo(ip, kind, id, seq, &mut msg, data.len()).unwrap();
    ip_datagram(ip, if ip.source.is_ipv4() { 1 } else { 58 }, &msg[..n])
}
pub fn fragment_packet(packet: &[u8], identification: u32, chunk: usize) -> Vec<Vec<u8>> {
    let v6 = packet[0] >> 4 == 6;
    let (ip, proto, data) = if v6 { let p = ntcp_ip6::parse(packet).unwrap(); (p.ip, p.protocol, p.payload) }
        else { let p = ntcp_ip::parse(packet, false).unwrap(); (p.ip, p.protocol, p.payload) };
    (0..data.len()).step_by(chunk).map(|off| {
        let piece = &data[off..data.len().min(off + chunk)];
        let mut buf = vec![0; 128 + piece.len()];
        let n = if v6 { ntcp_ip6::Fragmenter::new(ntcp_ip6::Header { ip, hop_limit: 64, dscp: 0, ecn: 0, flow_label: 0 }, proto, identification, data.len()).unwrap().encode(&mut buf, off, piece).unwrap() }
            else { ntcp_ip::Fragmenter::new(ntcp_ip::Header { ip, hop_limit: 64, dscp: 0, ecn: 0, ipv4_options: Default::default() }, proto, identification as u16, data.len(), 0).unwrap().encode(&mut buf, off, piece).unwrap() };
        buf.truncate(n); buf
    }).collect()
}
pub fn raw_frag6(m: IpMetadata, next: u8, id: u32, off: u16, more: bool, data: &[u8]) -> Vec<u8> {
    let mut b = vec![0; 48 + data.len()];
    (b[0], b[6], b[7], b[40]) = (0x60, 44, 64, next);
    b[4..6].copy_from_slice(&((8 + data.len()) as u16).to_be_bytes());
    b[8..24].copy_from_slice(&v6_addr(m.source).octets());
    b[24..40].copy_from_slice(&v6_addr(m.destination).octets());
    b[42..44].copy_from_slice(&(off | u16::from(more)).to_be_bytes());
    b[44..48].copy_from_slice(&id.to_be_bytes());
    b[48..].copy_from_slice(data); b
}
pub fn router_icmp_q(frame: &[u8], kind: (u8, u8), value: u32, quote_len: usize) -> Vec<u8> {
    let v6 = frame[0] >> 4 == 6;
    let dst = if v6 { IpAddr::from(<[u8; 16]>::try_from(&frame[8..24]).unwrap()) } else { IpAddr::from(<[u8; 4]>::try_from(&frame[12..16]).unwrap()) };
    let outer = ip_meta((if v6 { "2001:db8::fe" } else { "192.0.2.254" }).parse().unwrap(), dst);
    let q = &frame[..frame.len().min(quote_len)];
    let mut msg = vec![0; 8 + q.len()];
    (msg[0], msg[1]) = kind;
    msg[4..8].copy_from_slice(&value.to_be_bytes());
    msg[8..].copy_from_slice(q);
    let sum = if v6 { ntcp_icmp::icmpv6_checksum(outer, &msg).unwrap() } else { ntcp_icmp::checksum(&msg) };
    msg[2..4].copy_from_slice(&sum.to_be_bytes());
    ip_datagram(outer, if v6 { 58 } else { 1 }, &msg)
}
pub fn router_icmp(frame: &[u8], kind: (u8, u8), value: u32) -> Vec<u8> { router_icmp_q(frame, kind, value, ip_header_len(frame) + 8) }
pub fn router_ptb(frame: &[u8], mtu: u32) -> Vec<u8> { router_icmp(frame, if frame[0] >> 4 == 6 { (2, 0) } else { (3, 4) }, mtu) }
pub fn with_ipv4_options(frame: &[u8], options: &[u8]) -> Vec<u8> {
    assert!(options.len() <= 40 && options.len().is_multiple_of(4));
    let old = ip_header_len(frame);
    let mut out = Vec::with_capacity(20 + options.len() + frame.len() - old);
    out.extend_from_slice(&frame[..20]); out.extend_from_slice(options); out.extend_from_slice(&frame[old..]);
    out[0] = 0x45 + (options.len() / 4) as u8;
    let olen = out.len() as u16;
    out[2..4].copy_from_slice(&olen.to_be_bytes());
    seal_ipv4(&mut out); out
}

pub fn send_one(side: &mut Side, now: u64, outcome: BackendOutcome) -> Option<(Vec<u8>, Submission)> {
    let (att, _, frame) = selected(&mut side.1, now)?;
    Some((frame.clone(), submit_att(side, now, att, &frame, 0, outcome).unwrap()))
}
pub fn send_ok(side: &mut Side, now: u64) -> Option<Vec<u8>> {
    let (frame, res) = send_one(side, now, BackendOutcome::Submitted)?;
    assert!(res == Submission::Submitted); Some(frame)
}
pub fn input_plain(side: &mut Side, now: u64, frame: &[u8]) -> Result<ntcp::InputDisposition, Error> {
    side.0.input_ip(&mut side.1, side.2, now, frame, RxPacketMetadata::default(), 0, None)
}
pub fn udp_send_dgram(a: &mut Side, now: u64, flow: UdpFlowId, remote: Option<SocketAddr>, mode: Option<UdpSend>, payload: &[u8], mut out: impl FnMut(usize) -> BackendOutcome) -> (Result<DatagramReport, DatagramError>, Vec<Vec<u8>>) {
    let (mut pkt, mut sent) = (vec![0; 16384], Vec::new());
    let res = a.0.udp_send_datagram(&a.1, now, flow, remote, mode, payload, &mut pkt, |_, b| { let o = out(sent.len()); sent.push(b.to_vec()); o });
    (res, sent)
}
pub fn udp_dgram_sub(a: &mut Side, now: u64, flow: UdpFlowId, remote: Option<SocketAddr>, mode: Option<UdpSend>, payload: &[u8]) -> (Result<DatagramReport, DatagramError>, Vec<Vec<u8>>) {
    udp_send_dgram(a, now, flow, remote, mode, payload, |_| BackendOutcome::Submitted)
}
pub fn drain_icmp_frames(side: &mut Side, now: u64) -> Result<Option<Vec<Vec<u8>>>, Error> {
    let (mut pkt, mut frames) = (vec![0; 8192], Vec::new());
    match side.0.icmp_output(now, &mut pkt, |_, b| { frames.push(b.to_vec()); BackendOutcome::Submitted })? {
        None => Ok(None), Some(BackendOutcome::Submitted) => Ok(Some(frames)), other => panic!("{other:?}"),
    }
}
pub fn drain_icmp(side: &mut Side, now: u64) -> Vec<Vec<u8>> { let mut s = Vec::new(); while let Some(fs) = drain_icmp_frames(side, now).unwrap() { s.extend(fs); } s }
pub fn drain_icmp_one(side: &mut Side, now: u64) -> Option<Vec<u8>> { let mut fs = drain_icmp_frames(side, now).unwrap()?; assert_eq!(fs.len(), 1); fs.pop() }
pub fn icmp_payload(packet: &[u8]) -> (IpMetadata, &[u8]) {
    if packet[0] >> 4 == 6 { let p = ntcp_ip6::parse(packet).unwrap(); assert_eq!(p.protocol, 58); (p.ip, p.payload) }
    else { let p = ntcp_ip::parse(packet, false).unwrap(); assert_eq!(p.protocol, 1); (p.ip, p.payload) }
}
pub fn tcp_report(dispatch: IcmpDispatch) -> (TcpReport, Option<path::EstimateChange>) {
    match dispatch { IcmpDispatch::Completed(IcmpOutcome::Tcp { report, published, .. }) => (report, published), other => panic!("{other:?}") }
}
pub fn admin_set_route_policy(side: &mut Side, now: u64, route: path::RouteId, expected: u64, policy: AdminPolicy) {
    let cap = side.0.administration();
    let cand = side.0.admin_validate(&cap, now, AdminChange { target: AdminTarget::Route(route), expected, policy }).unwrap();
    side.0.admin_apply(&cap, &mut side.1, cand).unwrap();
}
pub fn admin_set_route(side: &mut Side, now: u64, route: path::RouteId, policy: AdminPolicy) {
    let cap = side.0.administration();
    let exp = side.0.admin_routes(&cap).unwrap().find(|r| r.route == route).unwrap().generation;
    admin_set_route_policy(side, now, route, exp, policy);
}
pub fn admin_set_path(side: &mut Side, now: u64, path: path::PathId, policy: AdminPolicy) -> Result<u64, Error> {
    let cap = side.0.administration();
    let expected = side.0.admin_path(&cap, path)?.generation;
    let cand = side.0.admin_validate(&cap, now, AdminChange { target: AdminTarget::Path(path), expected, policy })?;
    side.0.admin_apply(&cap, &mut side.1, cand)
}

pub fn nd_packet(src: Ipv6Addr, dst: Ipv6Addr, hl: u8, msg: &[u8]) -> Vec<u8> {
    let mut out = vec![0; 40 + msg.len()]; out[40..].copy_from_slice(msg);
    ntcp_ip6::encode_datagram(&mut out, ntcp_ip6::Header { ip: ip_meta(IpAddr::V6(src), IpAddr::V6(dst)), hop_limit: hl, dscp: 0, ecn: 0, flow_label: 0 }, 58, msg.len()).unwrap();
    out
}
pub fn ns_frame(src: Ipv6Addr, target: Ipv6Addr, sll: Option<[u8; 6]>) -> Vec<u8> {
    let (group, mut m) = (ntcp_ethernet::solicited_node(target), [0; 32]);
    let n = ntcp_icmp::encode_solicitation(ip_meta(IpAddr::V6(src), IpAddr::V6(group)), ntcp_icmp::NeighborSolicitation { target, source_link_layer: sll }, &mut m).unwrap();
    nd_packet(src, group, 255, &m[..n])
}
pub fn na_frame(src: Ipv6Addr, dst: Ipv6Addr, na: ntcp_icmp::NeighborAdvertisement) -> Vec<u8> {
    let mut m = [0; 32];
    let n = ntcp_icmp::encode_advertisement(ip_meta(IpAddr::V6(src), IpAddr::V6(dst)), na, &mut m).unwrap();
    nd_packet(src, dst, 255, &m[..n])
}
pub fn nd_in(host: &mut Host, link: LinkId, now: Instant, f: &[u8]) -> Result<bool, Error> {
    let ctx = host.ingress_context(link).unwrap();
    host.receive(ctx, now, f, false, &mut [0; 2048]).map(|r| matches!(r, Received::Neighbor))
}
pub fn nd_out(host: &mut Host, link: LinkId, now: Instant) -> Option<([u8; 6], IpMetadata, ntcp_icmp::NeighborMessage, NeighborTicket)> {
    let mut out = [0; 128];
    let tx = host.neighbor_output(link, now, &mut out).unwrap()?;
    assert_eq!(out[7], 255);
    let p = ntcp_ip6::parse(&out[..tx.len]).unwrap();
    Some((tx.destination, p.ip, ntcp_icmp::decode_neighbor(p.ip, 255, p.payload).unwrap(), tx.ticket))
}
pub fn drain_nd(host: &mut Host, link: LinkId, now: Instant) {
    let mut out = [0; 128];
    while let Some(tx) = host.neighbor_output(link, now, &mut out).unwrap() { host.complete_neighbor_output(tx.ticket, BackendOutcome::Submitted, now).unwrap(); }
}

#[derive(Clone, Copy)]
pub struct ArpMapping { pub mac: [u8; 6], pub generation: u64, pub expires_at: Instant }
#[derive(Default)]
pub struct MappingCell([AtomicU64; 3]);
impl MappingCell {
    pub fn get(&self) -> ArpMapping {
        let mac = self.0[0].load(Relaxed).to_be_bytes();
        ArpMapping { mac: mac[2..].try_into().unwrap(), generation: self.0[1].load(Relaxed), expires_at: self.0[2].load(Relaxed) }
    }
    pub fn set(&self, m: ArpMapping) {
        let mut mac = [0; 8]; mac[2..].copy_from_slice(&m.mac);
        self.0[0].store(u64::from_be_bytes(mac), Relaxed); self.0[1].store(m.generation, Relaxed); self.0[2].store(m.expires_at, Relaxed);
    }
}
pub struct MockArp {
    pub link: LinkId, pub target: Ipv4Addr, pub mapping: Arc<MappingCell>,
    pub confirm_from: Instant, pub deadline: Option<Instant>, pub last_confirmation: Option<(Instant, Instant)>,
}
impl MockArp {
    pub fn fixed(link: LinkId, target: Ipv4Addr, mac: [u8; 6], expires_at: Instant, generation: u64) -> Self {
        let mapping = Arc::new(MappingCell::default());
        mapping.set(ArpMapping { mac, generation, expires_at });
        Self { link, target, mapping, confirm_from: u64::MAX, deadline: Some(expires_at), last_confirmation: None }
    }
    fn cur(&self, l: LinkId, a: Ipv4Addr, now: Instant) -> Option<[u8; 6]> { let m = self.mapping.get(); (l == self.link && a == self.target && now < m.expires_at).then_some(m.mac) }
}
impl Ipv4NeighborTable for MockArp {
    fn add_link(&mut self, _: LinkId, _: [u8; 6], _: Option<&mut Entropy>) -> Result<(), Error> { Ok(()) }
    fn remove_link(&mut self, _: LinkId) {}
    fn add_local(&mut self, _: LinkId, _: Ipv4Addr) -> Result<(), Error> { Ok(()) }
    fn remove_local(&mut self, _: LinkId, _: Ipv4Addr) {}
    fn add_permanent(&mut self, _: LinkId, _: Ipv4Addr, _: [u8; 6], _: Instant) -> Result<(), Error> { Ok(()) }
    fn has_link(&self, link: LinkId) -> bool { link == self.link }
    fn resolve(&mut self, l: LinkId, a: Ipv4Addr, now: Instant, _: NeighborHold) -> Result<Option<[u8; 6]>, Error> { Ok(self.cur(l, a, now)) }
    fn next_wake(&mut self, _: &dyn Fn(&NeighborHold) -> bool) -> Option<(NeighborHold, bool)> { None }
    fn cached_resolution(&self, l: LinkId, a: Ipv4Addr, now: Instant) -> Option<[u8; 6]> { self.cur(l, a, now) }
    fn cached_output(&self, l: LinkId, a: Ipv4Addr, now: Instant) -> Option<CachedNeighbor> { Some(CachedNeighbor { mac: self.cur(l, a, now)?, needs_confirmation: now >= self.confirm_from }) }
    fn receive(&mut self, _: LinkId, _: &Arp, _: Instant, _: Option<&mut Entropy>) -> Result<(), Error> { Ok(()) }
    fn output(&mut self, _: LinkId, _: Instant, _: &mut [u8]) -> Result<Option<([u8; 6], usize, ControlToken)>, Error> { Ok(None) }
    fn complete(&mut self, _: ControlToken, _: ControlOutcome, _: Instant) {}
    fn service(&mut self, _: Instant, _: &mut dyn FnMut(LinkId, Ipv4Addr)) {}
    fn next_deadline(&self) -> Option<Instant> { self.deadline }
    fn confirm(&mut self, _: LinkId, _: Ipv4Addr, c: Instant, now: Instant, _: Option<&mut Entropy>) -> Result<bool, Error> { self.last_confirmation = Some((c, now)); Ok(false) }
    fn counters(&self) -> ArpCounters { ArpCounters::default() }
    fn connected(&self, l: LinkId, a: Ipv4Addr) -> Option<[u8; 6]> { let m = self.mapping.get(); (l == self.link && a == self.target && m.expires_at != 0).then_some(m.mac) }
    fn generation(&self) -> Option<u64> { Some(self.mapping.get().generation) }
}
