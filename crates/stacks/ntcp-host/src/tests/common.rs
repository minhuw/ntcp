#![allow(dead_code)]
use super::*;
use alloc::boxed::Box;
use alloc::sync::Arc;
use core::net::{Ipv4Addr, Ipv6Addr};
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
use ntcp_arp::{Arp, ControlOutcome, ControlToken};
use path::{AdminChange, AdminPolicy, AdminTarget};

pub type Side = (Host, Endpoint, IngressContext);

pub const SECOND: u64 = 1_000_000;
pub const MDL: u64 = 120 * SECOND;

pub const STD_UDP: UdpLimits = UdpLimits {
    flows: 3,
    receive_datagrams: 2,
    max_payload: 4000,
    events: 2,
    evicted_signatures: 1,
    probe_receipts: 2,
};

pub const STD_ICMP_OUT: IcmpOutputLimits = IcmpOutputLimits {
    messages: 3,
    message_bytes: 4096,
    hop_limit: 64,
};

pub const STD_REASSEMBLY: ReassemblyLimits = ReassemblyLimits {
    assemblies: 4,
    fragments: 600,
    buffered_bytes: 8192 + 600 * DESCRIPTOR,
    ipv4_datagram: 4096,
    ipv6_datagram: 4136,
    ipv4_timeout_seconds: 60,
};

pub fn test_entropy(mut seed: u8) -> Entropy {
    Box::new(move |out: &mut [u8]| {
        for b in out.iter_mut() {
            *b = seed;
            seed = seed.wrapping_mul(5).wrapping_add(7);
        }
        Ok(())
    })
}

pub fn half_entropy() -> Entropy {
    Box::new(|out: &mut [u8]| {
        out.fill(0);
        if let Some(first) = out.first_mut() {
            *first = 0x80;
        }
        Ok(())
    })
}

pub struct Rng(u64);
impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        self.0
    }
    pub fn below(&mut self, bound: usize) -> usize {
        ((self.next_u64() >> 33) as usize) % bound
    }
}

pub fn ip_meta(source: IpAddr, destination: IpAddr) -> IpMetadata {
    IpMetadata { source, destination }
}

pub fn unscoped(address: IpAddr) -> ScopedAddress {
    ScopedAddress::new(address, None).unwrap()
}

pub fn std_recv_caps() -> ReceiveCapabilities {
    ReceiveCapabilities {
        max_ip_packet: 65575,
        ipv4: Ipv4Receive::Enabled { interpretation: true, source_routes: false },
        ipv6: Ipv6Receive::BaseHeader,
        gro: true,
    }
}

pub fn plain_v4_recv_caps() -> ReceiveCapabilities {
    ReceiveCapabilities {
        max_ip_packet: 1500,
        ipv4: Ipv4Receive::Enabled { interpretation: true, source_routes: false },
        ipv6: Ipv6Receive::Disabled,
        gro: false,
    }
}

pub fn make_endpoint(cfg: EndpointConfig, id: u64, owned: IpAddr) -> Endpoint {
    Endpoint::new(cfg, [id as u8; 32], 0, move |req| match req {
        ntcp::AddressValidation::Bind { local } | ntcp::AddressValidation::Open { local, .. } => local == owned,
        ntcp::AddressValidation::Incoming { destination, .. } => destination == owned,
        ntcp::AddressValidation::Route { source, .. } => source == owned,
    })
    .unwrap()
}

pub fn make_udp_side(local: SocketAddr, id: u64, cfg: &EndpointConfig, udp: UdpLimits) -> Side {
    managed_limited(local, id, cfg.clone(), false, None, None, |p, l| {
        let (p, l) = managed_udp_limits(p, l, udp).unwrap();
        (p, l, 1)
    })
}

pub fn make_full_side(
    local: SocketAddr,
    id: u64,
    cfg: EndpointConfig,
    datagrams: DatagramLimits,
    udp: UdpLimits,
    icmp_out: IcmpOutputLimits,
    reassembly: ReassemblyLimits,
) -> Side {
    let mut s = managed_limited(local, id, cfg, false, None, None, |p, mut l| {
        l.datagrams = datagrams;
        let (p, l) = managed_udp_limits(p, l, udp).unwrap();
        let (p, mut l) = managed_icmp_output_limits(p, l, icmp_out).unwrap();
        l.reassembly = reassembly;
        (p, l, 1)
    });
    s.0.set_entropy(test_entropy(0x31));
    s.0.start_identifiers(Continuity::Fresh).unwrap();
    s
}

pub fn ip_header_len(frame: &[u8]) -> usize {
    if frame[0] >> 4 == 6 { 40 } else { usize::from(frame[0] & 15) * 4 }
}

pub fn seal_ipv4(frame: &mut [u8]) {
    if frame[0] >> 4 == 4 {
        let h = ip_header_len(frame);
        frame[10..12].fill(0);
        let sum = ntcp_icmp::checksum(&frame[..h]);
        frame[10..12].copy_from_slice(&sum.to_be_bytes());
    }
}

pub fn ip_datagram(ip: IpMetadata, protocol: u8, data: &[u8]) -> Vec<u8> {
    let v6 = ip.source.is_ipv6();
    let h = if v6 { 40 } else { 20 };
    let mut pkt = vec![0; h + data.len()];
    pkt[h..].copy_from_slice(data);
    let n = if v6 {
        ntcp_ip6::encode_datagram(&mut pkt, ntcp_ip6::Header { ip, hop_limit: 64, dscp: 0, ecn: 0 }, protocol, data.len()).unwrap()
    } else {
        ntcp_ip::encode_datagram(
            &mut pkt,
            ntcp_ip::Header { ip, hop_limit: 64, dscp: 0, ecn: 0, ipv4_options: Default::default() },
            protocol,
            data.len(),
            0,
        )
        .unwrap()
    };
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
    let (ip, proto, data) = if v6 {
        let p = ntcp_ip6::parse(packet).unwrap();
        (p.ip, p.protocol, p.payload)
    } else {
        let p = ntcp_ip::parse(packet, false).unwrap();
        (p.ip, p.protocol, p.payload)
    };
    let mut out = Vec::new();
    for offset in (0..data.len()).step_by(chunk) {
        let piece = &data[offset..data.len().min(offset + chunk)];
        let mut buf = vec![0; 128 + piece.len()];
        let n = if v6 {
            let h = ntcp_ip6::Header { ip, hop_limit: 64, dscp: 0, ecn: 0 };
            ntcp_ip6::Fragmenter::new(h, proto, identification, data.len()).unwrap().encode(&mut buf, offset, piece).unwrap()
        } else {
            let h = ntcp_ip::Header { ip, hop_limit: 64, dscp: 0, ecn: 0, ipv4_options: Default::default() };
            ntcp_ip::Fragmenter::new(h, proto, identification as u16, data.len(), 0).unwrap().encode(&mut buf, offset, piece).unwrap()
        };
        buf.truncate(n);
        out.push(buf);
    }
    out
}

pub fn router_icmp(frame: &[u8], kind: (u8, u8), value: u32) -> Vec<u8> {
    let h = ip_header_len(frame);
    let v6 = frame[0] >> 4 == 6;
    let mut pkt = vec![0; h + 8 + h + 8];
    pkt[..h].copy_from_slice(&frame[..h]);
    if v6 {
        pkt[8..24].copy_from_slice(&"2001:db8::fe".parse::<Ipv6Addr>().unwrap().octets());
        pkt[24..40].copy_from_slice(&frame[8..24]);
        pkt[4..6].copy_from_slice(&((8 + h + 8) as u16).to_be_bytes());
        pkt[6] = 58;
    } else {
        pkt[12..16].copy_from_slice(&[192, 0, 2, 254]);
        pkt[16..20].copy_from_slice(&frame[12..16]);
        let plen = pkt.len() as u16;
        pkt[2..4].copy_from_slice(&plen.to_be_bytes());
        pkt[9] = 1;
    }
    (pkt[h], pkt[h + 1]) = kind;
    pkt[h + 4..h + 8].copy_from_slice(&value.to_be_bytes());
    pkt[h + 8..].copy_from_slice(&frame[..h + 8]);
    seal_ipv4(&mut pkt);
    let sum = if v6 {
        ntcp_icmp::icmpv6_checksum(
            IpMetadata {
                source: Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[8..24]).unwrap()).into(),
                destination: Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[24..40]).unwrap()).into(),
            },
            &pkt[h..],
        )
        .unwrap()
    } else {
        ntcp_icmp::checksum(&pkt[h..])
    };
    pkt[h + 2..h + 4].copy_from_slice(&sum.to_be_bytes());
    pkt
}

pub fn router_ptb(frame: &[u8], mtu: u32) -> Vec<u8> {
    router_icmp(frame, if frame[0] >> 4 == 6 { (2, 0) } else { (3, 4) }, mtu)
}

pub fn with_ipv4_options(frame: &[u8], options: &[u8]) -> Vec<u8> {
    assert!(options.len() <= 40 && options.len().is_multiple_of(4));
    let old = ip_header_len(frame);
    let mut out = Vec::with_capacity(20 + options.len() + frame.len() - old);
    out.extend_from_slice(&frame[..20]);
    out.extend_from_slice(options);
    out.extend_from_slice(&frame[old..]);
    out[0] = 0x45 + (options.len() / 4) as u8;
    let olen = out.len() as u16;
    out[2..4].copy_from_slice(&olen.to_be_bytes());
    seal_ipv4(&mut out);
    out
}

pub fn send_one(side: &mut Side, now: u64, outcome: BackendOutcome) -> Option<(Vec<u8>, Submission)> {
    let (attempt, _, frame) = selected(&mut side.1, now)?;
    let ctx = side.0.egress_context(&mut side.1, attempt).unwrap();
    let ticket = side.0.submission_ticket(&mut side.1, ctx).unwrap();
    let res = side.0.submit(&mut side.1, now, ticket, ctx, &frame, 0, |_| outcome).unwrap();
    Some((frame, res))
}

pub fn send_ok(side: &mut Side, now: u64) -> Option<Vec<u8>> {
    let (frame, res) = send_one(side, now, BackendOutcome::Submitted)?;
    assert!(res == Submission::Submitted);
    Some(frame)
}

pub fn input_plain(side: &mut Side, now: u64, frame: &[u8]) -> Result<ntcp::InputDisposition, Error> {
    side.0.input_ip(&mut side.1, side.2, now, frame, RxPacketMetadata::default(), 0, None)
}

pub fn drain_icmp(side: &mut Side, now: u64) -> Vec<Vec<u8>> {
    let mut sent = Vec::new();
    loop {
        let mut pkt = vec![0; 8192];
        let mut frame = None;
        match side.0.icmp_output(now, &mut pkt, |_, b| {
            frame = Some(b.to_vec());
            BackendOutcome::Submitted
        }) {
            Ok(None) => return sent,
            Ok(Some(BackendOutcome::Submitted)) => sent.push(frame.unwrap()),
            other => panic!("unexpected ICMP output {other:?}"),
        }
    }
}

pub fn drain_icmp_one(side: &mut Side, now: u64) -> Option<Vec<u8>> {
    let mut pkt = vec![0; 8192];
    let mut frames = Vec::new();
    let out = side.0.icmp_output(now, &mut pkt, |_, b| {
        frames.push(b.to_vec());
        BackendOutcome::Submitted
    }).unwrap()?;
    assert_eq!((out, frames.len()), (BackendOutcome::Submitted, 1));
    frames.pop()
}

pub fn icmp_payload(packet: &[u8]) -> (IpMetadata, &[u8]) {
    if packet[0] >> 4 == 6 {
        let p = ntcp_ip6::parse(packet).unwrap();
        assert_eq!(p.protocol, 58);
        (p.ip, p.payload)
    } else {
        let p = ntcp_ip::parse(packet, false).unwrap();
        assert_eq!(p.protocol, 1);
        (p.ip, p.payload)
    }
}

pub fn tcp_report(dispatch: IcmpDispatch) -> (TcpReport, Option<path::EstimateChange>) {
    match dispatch {
        IcmpDispatch::Completed(IcmpOutcome::Tcp { report, published, .. }) => (report, published),
        other => panic!("{other:?}"),
    }
}

pub fn admin_set_route_policy(side: &mut Side, now: u64, route: path::RouteId, expected: u64, policy: AdminPolicy) {
    let cap = side.0.administration();
    let cand = side.0.admin_validate(&cap, now, AdminChange { target: AdminTarget::Route(route), expected, policy }).unwrap();
    side.0.admin_apply(&cap, &mut side.1, cand).unwrap();
}

#[derive(Clone, Copy)]
pub struct ArpMapping {
    pub mac: [u8; 6],
    pub generation: u64,
    pub expires_at: Instant,
}

#[derive(Default)]
pub struct MappingCell([AtomicU64; 3]);
impl MappingCell {
    pub fn get(&self) -> ArpMapping {
        let mac = self.0[0].load(Relaxed).to_be_bytes();
        ArpMapping {
            mac: mac[2..].try_into().unwrap(),
            generation: self.0[1].load(Relaxed),
            expires_at: self.0[2].load(Relaxed),
        }
    }
    pub fn set(&self, m: ArpMapping) {
        let mut mac = [0; 8];
        mac[2..].copy_from_slice(&m.mac);
        self.0[0].store(u64::from_be_bytes(mac), Relaxed);
        self.0[1].store(m.generation, Relaxed);
        self.0[2].store(m.expires_at, Relaxed);
    }
}

pub struct MockArp {
    pub link: LinkId,
    pub target: Ipv4Addr,
    pub mapping: Arc<MappingCell>,
    pub confirm_from: Instant,
    pub deadline: Option<Instant>,
    pub last_confirmation: Option<(Instant, Instant)>,
}

impl MockArp {
    pub fn fixed(link: LinkId, target: Ipv4Addr, mac: [u8; 6], expires_at: Instant, generation: u64) -> Self {
        let mapping = Arc::new(MappingCell::default());
        mapping.set(ArpMapping { mac, generation, expires_at });
        Self { link, target, mapping, confirm_from: u64::MAX, deadline: Some(expires_at), last_confirmation: None }
    }
    fn current(&self, link: LinkId, address: Ipv4Addr, now: Instant) -> Option<[u8; 6]> {
        let m = self.mapping.get();
        (link == self.link && address == self.target && now < m.expires_at).then_some(m.mac)
    }
}

impl Ipv4NeighborTable for MockArp {
    fn add_link(&mut self, _: LinkId, _: [u8; 6], _: Option<&mut Entropy>) -> Result<(), Error> { Ok(()) }
    fn remove_link(&mut self, _: LinkId) {}
    fn add_local(&mut self, _: LinkId, _: Ipv4Addr) -> Result<(), Error> { Ok(()) }
    fn remove_local(&mut self, _: LinkId, _: Ipv4Addr) {}
    fn add_permanent(&mut self, _: LinkId, _: Ipv4Addr, _: [u8; 6], _: Instant) -> Result<(), Error> { Ok(()) }
    fn has_link(&self, link: LinkId) -> bool { link == self.link }
    fn resolve(&mut self, link: LinkId, address: Ipv4Addr, now: Instant, _: NeighborHold) -> Result<Option<[u8; 6]>, Error> {
        Ok(self.current(link, address, now))
    }
    fn next_wake(&mut self, _: &dyn Fn(&NeighborHold) -> bool) -> Option<(NeighborHold, bool)> { None }
    fn cached_resolution(&self, link: LinkId, address: Ipv4Addr, now: Instant) -> Option<[u8; 6]> {
        self.current(link, address, now)
    }
    fn cached_output(&self, link: LinkId, address: Ipv4Addr, now: Instant) -> Option<CachedNeighbor> {
        Some(CachedNeighbor { mac: self.current(link, address, now)?, needs_confirmation: now >= self.confirm_from })
    }
    fn receive(&mut self, _: LinkId, _: &Arp, _: Instant, _: Option<&mut Entropy>) -> Result<(), Error> { Ok(()) }
    fn output(&mut self, _: LinkId, _: Instant, _: &mut [u8]) -> Result<Option<([u8; 6], usize, ControlToken)>, Error> { Ok(None) }
    fn complete(&mut self, _: ControlToken, _: ControlOutcome, _: Instant) {}
    fn service(&mut self, _: Instant, _: &mut dyn FnMut(LinkId, Ipv4Addr)) {}
    fn next_deadline(&self) -> Option<Instant> { self.deadline }
    fn confirm(&mut self, _: LinkId, _: Ipv4Addr, carried_at: Instant, now: Instant, _: Option<&mut Entropy>) -> Result<bool, Error> {
        self.last_confirmation = Some((carried_at, now));
        Ok(false)
    }
    fn counters(&self) -> ArpCounters { ArpCounters::default() }
    fn connected(&self, link: LinkId, address: Ipv4Addr) -> Option<[u8; 6]> {
        let m = self.mapping.get();
        (link == self.link && address == self.target && m.expires_at != 0).then_some(m.mac)
    }
    fn generation(&self) -> Option<u64> { Some(self.mapping.get().generation) }
}
