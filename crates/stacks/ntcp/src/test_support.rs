#![allow(dead_code)]

use alloc::{vec, vec::Vec};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::{
    ActiveOpenOptions, ConnectionConfig, ConnectionId, Endpoint, EndpointConfig, Instant,
    IpMetadata, Ipv4Options, ListenerId, ManagedOpenOptions, OutgoingIpv4Options,
    PathFactoryRequest, PathProvider, PhysicalReceipt, PreparedFactory, PreparedPath,
    ReceiveIpCapability, Transmit, TransmitGroupLimits, Tuple, wire,
};
use ntcp_path::{
    ContextId, InterfaceKey, IpPrefix, Limits, LinkId, NextHop, PathRequest, PathService, Route,
    ScopedAddress, SourceId,
};

#[derive(Clone, Copy, Debug)]
pub(crate) struct Rng(pub(crate) u64);

impl Rng {
    pub(crate) const fn new(seed: u64) -> Self {
        Self(if seed == 0 { 0x9e37_79b9_7f4a_7c15 } else { seed })
    }

    pub(crate) fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    pub(crate) fn usize(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    pub(crate) fn u32(&mut self, bound: u32) -> u32 {
        if bound <= 1 {
            0
        } else {
            (self.next_u64() as u32) % bound
        }
    }

    pub(crate) fn range(&mut self, lo: usize, hi: usize) -> usize {
        lo + self.usize(hi.saturating_sub(lo).max(1))
    }

    pub(crate) fn bool(&mut self) -> bool {
        (self.next_u64() & 1) != 0
    }

    pub(crate) fn percent(&mut self, pct: usize) -> bool {
        self.usize(100) < pct
    }

    pub(crate) fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push((self.next_u64() & 0xff) as u8);
        }
        out
    }
}

pub(crate) const fn v4(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, last))
}

pub(crate) const fn v6(last: u8) -> IpAddr {
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, last as u16))
}

pub(crate) const fn addr4(last: u8, port: u16) -> SocketAddr {
    SocketAddr::new(v4(last), port)
}

pub(crate) const fn addr6(last: u8, port: u16) -> SocketAddr {
    SocketAddr::new(v6(last), port)
}

pub(crate) const fn addresses(v6_mode: bool, client_port: u16) -> (SocketAddr, SocketAddr) {
    if v6_mode {
        (
            SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 2)), client_port),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)), 8080),
        )
    } else {
        (
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), client_port),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 8080),
        )
    }
}

pub(crate) const fn ip_meta(source: IpAddr, destination: IpAddr) -> IpMetadata {
    IpMetadata { source, destination }
}

pub(crate) const fn tuple_v4(sport: u16, dport: u16) -> Tuple {
    Tuple {
        local: addr4(1, sport),
        remote: addr4(2, dport),
    }
}

pub(crate) const fn tuple_v6(sport: u16, dport: u16) -> Tuple {
    Tuple {
        local: addr6(1, sport),
        remote: addr6(2, dport),
    }
}

pub(crate) fn make_endpoint(cfg: EndpointConfig, seed: u8, now: Instant) -> Endpoint {
    Endpoint::new(cfg, [seed; 32], now, |_| true).unwrap()
}

pub(crate) fn drain_endpoint_sized(
    ep: &mut Endpoint,
    now: Instant,
    buf_len: usize,
) -> Vec<(Transmit, Vec<u8>)> {
    let mut out = vec![0u8; buf_len];
    let mut pkts = Vec::new();
    for _ in 0..256 {
        let polled = ep.poll_transmit(now, &mut out, 64).unwrap();
        let Some(pkt) = polled.packet else {
            break;
        };
        pkts.push((pkt, out[..pkt.len].to_vec()));
        if !polled.more_work {
            break;
        }
    }
    #[cfg(debug_assertions)]
    ep.debug_assert_charge_balanced(0, false);
    pkts
}

pub(crate) fn drain_endpoint(ep: &mut Endpoint, now: Instant) -> Vec<(Transmit, Vec<u8>)> {
    drain_endpoint_sized(ep, now, 2048)
}

pub(crate) fn deliver_packets(dst: &mut Endpoint, now: Instant, pkts: &[(Transmit, Vec<u8>)]) {
    for (tx, bytes) in pkts {
        dst.input(now, tx.ip, bytes).unwrap();
        #[cfg(debug_assertions)]
        dst.debug_assert_charge_balanced(0, false);
    }
}

pub(crate) fn exchange_endpoints(a: &mut Endpoint, b: &mut Endpoint, now: Instant) -> usize {
    let mut total = 0;
    for _ in 0..64 {
        let mut progressed = false;
        let ab = drain_endpoint_sized(a, now, 65536);
        if !ab.is_empty() {
            total += ab.len();
            deliver_packets(b, now, &ab);
            progressed = true;
        }
        let ba = drain_endpoint_sized(b, now, 65536);
        if !ba.is_empty() {
            total += ba.len();
            deliver_packets(a, now, &ba);
            progressed = true;
        }
        if !progressed {
            break;
        }
    }
    total
}

pub(crate) fn establish_endpoints_on(
    cfg_a: EndpointConfig,
    cfg_b: EndpointConfig,
    local: SocketAddr,
    remote: SocketAddr,
    now: Instant,
) -> (Endpoint, Endpoint, ListenerId, ConnectionId, ConnectionId) {
    let mut a = make_endpoint(cfg_a, 1, now);
    let mut b = make_endpoint(cfg_b, 2, now);
    let listener = b.listen(remote, 8).unwrap();
    let cid = a.connect(now, local, remote).unwrap();
    exchange_endpoints(&mut a, &mut b, now);
    let sid = b.accept(listener).unwrap();
    (a, b, listener, cid, sid)
}

pub(crate) fn establish_endpoints(
    cfg_a: EndpointConfig,
    cfg_b: EndpointConfig,
    now: Instant,
) -> (Endpoint, Endpoint, ConnectionId, ConnectionId) {
    let (a, b, _, cid, sid) =
        establish_endpoints_on(cfg_a, cfg_b, addr4(1, 40000), addr4(2, 8080), now);
    (a, b, cid, sid)
}

pub(crate) fn poll_packet(
    ep: &mut Endpoint,
    now: Instant,
    reserved: bool,
) -> Option<(IpMetadata, Vec<u8>)> {
    let mut out = [0u8; 4096];
    if reserved {
        let (polled, attempt) = ep.poll_reserved_transmit(now, &mut out, 64).unwrap();
        let pkt = polled.packet?;
        ep.accept_transmit(now, attempt.unwrap()).unwrap();
        Some((pkt.ip, out[..pkt.len].to_vec()))
    } else {
        let pkt = ep.poll_transmit(now, &mut out, 64).unwrap().packet?;
        Some((pkt.ip, out[..pkt.len].to_vec()))
    }
}

pub(crate) fn receipt_for(ip_hdr_len: usize, tcp_len: usize, dont_fragment: bool) -> PhysicalReceipt {
    PhysicalReceipt {
        ip_packet_len: (ip_hdr_len + tcp_len) as u32,
        dont_fragment,
    }
}

pub(crate) fn gso_limits() -> TransmitGroupLimits {
    TransmitGroupLimits {
        max_bytes: 65_535,
        max_segments: 45,
        allow_psh: true,
        allow_cwr: true,
        allow_options: true,
    }
}

pub(crate) fn split_gso_to_wire(
    ip: IpMetadata,
    hdr: &[u8],
    payload: &[u8],
    seg_len: usize,
) -> Vec<Vec<u8>> {
    let base_seq = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    let base_flags = hdr[13];
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < payload.len() {
        let end = (offset + seg_len).min(payload.len());
        let is_last = end == payload.len();
        let mut seg = Vec::with_capacity(hdr.len() + (end - offset));
        seg.extend_from_slice(hdr);
        seg[4..8].copy_from_slice(&base_seq.wrapping_add(offset as u32).to_be_bytes());
        if !is_last {
            seg[13] = base_flags & !(wire::PSH | wire::FIN);
        }
        seg[16..18].fill(0);
        seg.extend_from_slice(&payload[offset..end]);
        let csum = wire::checksum(ip, &seg).unwrap();
        seg[16..18].copy_from_slice(&csum.to_be_bytes());
        out.push(seg);
        offset = end;
    }
    out
}

pub(crate) const fn seg_hdr(
    source_port: u16,
    destination_port: u16,
    sequence: u32,
    acknowledgment: u32,
    flags: u8,
    window: u16,
) -> wire::Header {
    wire::Header {
        source_port,
        destination_port,
        sequence,
        acknowledgment,
        flags,
        ae: false, window,
        urgent_pointer: 0,
    }
}

pub(crate) fn make_seg<'a>(
    source_port: u16,
    destination_port: u16,
    sequence: u32,
    acknowledgment: u32,
    flags: u8,
    window: u16,
    options: wire::Options,
    payload: &'a [u8],
) -> wire::Segment<'a> {
    wire::Segment {
        header: seg_hdr(source_port, destination_port, sequence, acknowledgment, flags, window),
        options,
        raw_options: &[],
        payload,
    }
}

pub(crate) fn encode_seg(
    ip: IpMetadata,
    header: wire::Header,
    options: wire::Options,
    payload: &[u8],
) -> Vec<u8> {
    let mut raw_opts = [0u8; 40];
    let opt_len = wire::write_options(&options, &mut raw_opts);
    let mut buf = vec![0u8; 20 + opt_len + payload.len()];
    let n = wire::encode(ip, header, &raw_opts[..opt_len], payload, &mut buf).unwrap();
    buf.truncate(n);
    buf
}

pub(crate) fn finalize_partial_tcp_checksum(ip: IpMetadata, hdr: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut seg = Vec::with_capacity(hdr.len() + payload.len());
    seg.extend_from_slice(hdr);
    seg.extend_from_slice(payload);
    seg[16..18].fill(0);
    let csum = wire::checksum(ip, &seg).unwrap();
    seg[16..18].copy_from_slice(&csum.to_be_bytes());
    seg
}

pub(crate) fn build_ipv4_datagram(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    ip_options: &[u8],
    tcp_payload: &[u8],
) -> Vec<u8> {
    assert_eq!(ip_options.len() % 4, 0);
    let ihl_bytes = 20 + ip_options.len();
    let total_len = ihl_bytes + tcp_payload.len();
    let mut pkt = vec![0u8; total_len];
    pkt[0] = (4 << 4) | ((ihl_bytes / 4) as u8);
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    pkt[20..ihl_bytes].copy_from_slice(ip_options);
    let csum = ntcp_ip_common::checksum(&pkt[..ihl_bytes]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    pkt[ihl_bytes..].copy_from_slice(tcp_payload);
    pkt
}

pub(crate) struct SimpleProvider {
    pub(crate) service: PathService,
    pub(crate) link: LinkId,
    pub(crate) source: SourceId,
}

impl SimpleProvider {
    pub(crate) fn new(context: u64, local: Ipv4Addr) -> Self {
        let mut service = PathService::new(
            ContextId::new(context),
            Limits {
                links: 2,
                sources: 2,
                source_owners: 2,
                routes: 4,
                paths: 8,
                clients: 8,
            },
            [context as u8; 16],
        )
        .unwrap();
        let link = service.register_link(InterfaceKey(1), 1500).unwrap();
        let source = service
            .register_source(ScopedAddress::new(IpAddr::V4(local), None).unwrap(), link)
            .unwrap();
        service
            .add_route(Route {
                destination: IpPrefix::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).unwrap(),
                source: None,
                dscp: None,
                link,
                next_hop: NextHop::OnLink,
                metric: 0,
            })
            .unwrap();
        Self { service, link, source }
    }
}

impl PathProvider for SimpleProvider {
    type Error = ntcp_path::Error;

    fn prepare(&mut self, request: PathFactoryRequest) -> Result<PreparedFactory, Self::Error> {
        let (client, snapshot) = self.service.acquire(PathRequest {
            source: self.source,
            destination: ScopedAddress::new(request.tuple.remote.ip(), request.zone).unwrap(),
            dscp: request.dscp,
        })?;
        Ok(PreparedFactory {
            path: PreparedPath { client, snapshot },
            receive: ReceiveIpCapability::new(self.service.context(), false, 1500).unwrap(),
        })
    }

    fn commit(&mut self, _prepared: PreparedPath, _owner: ConnectionId) {}

    fn cancel(&mut self, prepared: PreparedPath) {
        let _ = self.service.release(prepared.client);
    }

    fn receive_capability(&self, ipv6: bool) -> Option<ReceiveIpCapability> {
        (!ipv6).then(|| ReceiveIpCapability::new(self.service.context(), false, 1500).unwrap())
    }
}

pub(crate) fn setup_managed_pair(
    ipv4_options_enabled: bool,
) -> (
    Endpoint,
    SimpleProvider,
    Endpoint,
    SimpleProvider,
    ConnectionId,
    ConnectionId,
) {
    let a_ip = Ipv4Addr::new(10, 0, 0, 1);
    let b_ip = Ipv4Addr::new(10, 0, 0, 2);
    let mut pa = SimpleProvider::new(1, a_ip);
    let mut pb = SimpleProvider::new(2, b_ip);
    let cfg = EndpointConfig {
        max_connections: 8,
        max_listeners: 4,
        ipv4_options_enabled,
        connection: ConnectionConfig {
            nagle: false,
            delayed_ack_us: 0,
            ..ConnectionConfig::default()
        },
        ..EndpointConfig::default()
    };
    let mut a = Endpoint::for_local_address(cfg.clone(), [1; 32], 0, IpAddr::V4(a_ip)).unwrap();
    let mut b = Endpoint::for_local_address(cfg, [2; 32], 0, IpAddr::V4(b_ip)).unwrap();
    a.enable_managed_paths(pa.service.context()).unwrap();
    b.enable_managed_paths(pb.service.context()).unwrap();
    let listener = b.listen(SocketAddr::new(IpAddr::V4(b_ip), 80), 4).unwrap();
    let client = a
        .connect_with_path_provider(
            100,
            SocketAddr::new(IpAddr::V4(a_ip), 40001),
            SocketAddr::new(IpAddr::V4(b_ip), 80),
            ManagedOpenOptions {
                transport: ActiveOpenOptions::from(&EndpointConfig::default().connection),
                dscp: 0,
                ipv4_options: OutgoingIpv4Options::default(),
                registration: None,
                receive_authority: None,
            },
            &mut pa,
        )
        .unwrap();
    let syn = drain_endpoint(&mut a, 100);
    b.input_with_path_provider(
        110, pb.link, syn[0].0.ip, 0, Ipv4Options::default(), &syn[0].1, Default::default(), 0, &mut pb,
    )
    .unwrap();
    let syn_ack = drain_endpoint(&mut b, 110);
    a.input_with_path_provider(
        120, pa.link, syn_ack[0].0.ip, 0, Ipv4Options::default(), &syn_ack[0].1, Default::default(), 0, &mut pa,
    )
    .unwrap();
    let ack = drain_endpoint(&mut a, 120);
    b.input_with_path_provider(
        130, pb.link, ack[0].0.ip, 0, Ipv4Options::default(), &ack[0].1, Default::default(), 0, &mut pb,
    )
    .unwrap();
    let server = b.accept(listener).unwrap();
    (a, pa, b, pb, client, server)
}
