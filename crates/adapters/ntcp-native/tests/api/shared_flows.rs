use crate::common::*;
use ntcp_io::{PacketIo, PacketLayer};
use ntcp_native::*;
use std::{
    collections::{HashSet, VecDeque},
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    ops::RangeInclusive,
    sync::{Arc, Mutex, atomic::{AtomicBool, AtomicUsize, Ordering}, mpsc},
    thread,
    time::{Duration, Instant},
};

const TICK: u64 = 100;
const PORT_MAC: [u8; 6] = MAC_A;
const PEER_MAC: [u8; 6] = MAC_B;
const ROUTER_MAC: [u8; 6] = [2, 0, 0, 0, 0, 0xfe];
const ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const PEER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 100);
const ROUTER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 254);
const LISTEN: u16 = 80;
const MSS: usize = 1460;
const MEMBER_CONNS: usize = 64;
const TABLE: usize = 128;
const INBOX: usize = 256;
const SECRET: [u8; 32] = [7; 32];
const TAG: u16 = 0xc000;
const MICROSOFT_KEY: [u8; 40] = [
    0x6d, 0x5a, 0x56, 0xda, 0x25, 0x5b, 0x0e, 0xc2, 0x41, 0x67, 0x25, 0x3d, 0x43, 0xa3, 0x8f, 0xb0,
    0xd0, 0xca, 0x2b, 0xcb, 0xae, 0x7b, 0x30, 0xb4, 0x77, 0xcb, 0x2d, 0xa3, 0x80, 0x30, 0xf2, 0x0c,
    0x6a, 0x42, 0xb7, 0x3b, 0xbe, 0xac, 0x01, 0xfa,
];

fn member_ip(k: usize) -> Ipv4Addr { Ipv4Addr::new(10, 0, 0, 1 + k as u8) }
fn flow_cfg(local: Ipv4Addr, mac: [u8; 6], conns: usize) -> NetworkConfig {
    let mut c = eth_arp_config(local, mac, None);
    (c.tcp.max_connections, c.tcp.connection.send_capacity, c.tcp.connection.receive_capacity) = (conns, 16384, 16384);
    c
}
fn neighbors_for(members: usize) -> SharedNeighbors {
    SharedNeighbors::new(PORT_MAC, SECOND, SharedNeighborLimits { members, entries: 8, held: members * (MEMBER_CONNS + 1), replies: 4 }).unwrap()
}
fn round_robin(m: usize, len: usize) -> Vec<usize> { (0..len).map(|i| i % m).collect() }
fn flow_limits(members: usize, inbox_packets: usize) -> SharedFlowLimits {
    SharedFlowLimits::new(members, inbox_packets, 1500, MEMBER_CONNS, summed_memory(members, &Default::default()))
}
fn hash_ownership(m: usize, len: usize) -> FlowOwnership { FlowOwnership::Hash { key: DEFAULT_FLOW_KEY.to_vec(), table: round_robin(m, len) } }
fn hash_flows(n: usize, inbox: usize) -> SharedFlows { SharedFlows::new(hash_ownership(n, TABLE), flow_limits(n, inbox)).unwrap() }
fn tagged_flows(n: usize) -> SharedFlows {
    SharedFlows::new(FlowOwnership::TaggedPorts { key: DEFAULT_FLOW_KEY.to_vec(), table: round_robin(n, TABLE), prefix: TAG, prefix_mask: TAG }, flow_limits(n, INBOX)).unwrap()
}
fn join_station(flows: &SharedFlows, neighbors: &SharedNeighbors, k: usize, cfg: NetworkConfig) -> Station {
    Station::build(PacketLayer::Ethernet, |w| Network::with_shared_flows(cfg, w, SECRET, 0, Some(neighbors), flows, k)).unwrap()
}
fn members_for(flows: &SharedFlows, n: usize, adjust: impl Fn(&mut NetworkConfig)) -> Vec<Station> {
    let table = neighbors_for(n);
    (0..n).map(|k| { let mut c = flow_cfg(ADDRESS, PORT_MAC, MEMBER_CONNS); adjust(&mut c); join_station(flows, &table, k, c) }).collect()
}
fn hash_members(n: usize, inbox: usize, adjust: impl Fn(&mut NetworkConfig)) -> (SharedFlows, Vec<Station>) { let f = hash_flows(n, inbox); let s = members_for(&f, n, adjust); (f, s) }
fn tagged_members(n: usize, adjust: impl Fn(&mut NetworkConfig)) -> (SharedFlows, Vec<Station>) { let f = tagged_flows(n); let s = members_for(&f, n, adjust); (f, s) }
fn peer_station() -> Station { Station::build(PacketLayer::Ethernet, |w| Network::new(flow_cfg(PEER, PEER_MAC, 80), w, [9; 32], 0)).unwrap() }
fn v4(addr: SocketAddr) -> SocketAddrV4 { match addr { SocketAddr::V4(a) => a, SocketAddr::V6(_) => panic!("{addr}") } }
fn with_pmtud(c: &mut NetworkConfig) { c.tcp.connection.pmtud = Some(ntcp::PmtudConfig::new(1500)); }
fn tagged_port(k: usize) -> u16 { 0xd000 | k as u16 }
fn payload(id: usize, len: usize) -> Vec<u8> { (0..len).map(|i| (i.wrapping_mul(31) ^ id.wrapping_mul(131) ^ (i >> 8)) as u8).collect() }

fn toeplitz(key: &[u8], input: &[u8]) -> u32 {
    let bit = |b: &[u8], i: usize| b[i / 8] >> (7 - i % 8) & 1;
    (0..input.len() * 8).filter(|&i| bit(input, i) == 1).map(|i| (0..32).fold(0u32, |w, j| w << 1 | u32::from(bit(key, i + j)))).fold(0, |h, w| h ^ w)
}

#[derive(Clone, Debug)]
enum Dispatch { Queue0, Rss { key: Vec<u8>, reta: Vec<usize> }, Scatter(u64), ByDestination(Vec<Ipv4Addr>), Rules(Vec<(u16, u16)>, Box<Dispatch>) }
impl Dispatch {
    fn rss(m: usize) -> Self { Self::Rss { key: DEFAULT_FLOW_KEY.to_vec(), reta: round_robin(m, TABLE) } }
    fn port_rules(flows: &SharedFlows) -> Self { let m = flows.limits().members; Self::Rules((0..m).map(|k| flows.port_rule(k).unwrap()).collect(), Box::new(Self::rss(m))) }
    fn queue(&mut self, frame: &[u8], queues: usize) -> usize {
        match self {
            Self::Queue0 => 0,
            Self::Rss { key, reta } => l3(frame).map_or(0, |ip| {
                let mut inp = ip[12..20].to_vec(); if let Some(ports) = tcp_port_bytes(ip) { inp.extend(ports); }
                reta[toeplitz(key, &inp) as usize & (reta.len() - 1)]
            }),
            Self::Scatter(s) => (xorshift(s) % queues as u64) as usize,
            Self::ByDestination(addrs) => l3(frame).and_then(|ip| addrs.iter().position(|&a| a == Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]))).unwrap_or(0),
            Self::Rules(rules, rss) => l3(frame).and_then(port_pair).and_then(|(_, p)| rules.iter().position(|&(v, mask)| p & mask == v)).unwrap_or_else(|| rss.queue(frame, queues)),
        }
    }
}

fn l3(frame: &[u8]) -> Option<&[u8]> { (frame.len() >= 34 && frame[12..14] == [0x08, 0x00]).then(|| &frame[14..]).and_then(|ip| ip.get(..usize::from(u16::from_be_bytes([ip[2], ip[3]])))) }
fn is_fragment(ip: &[u8]) -> bool { u16::from_be_bytes([ip[6], ip[7]]) & 0x3fff != 0 }
fn tcp_port_bytes(ip: &[u8]) -> Option<&[u8]> { (ip[9] == 6 && !is_fragment(ip)).then(|| ip.get(ip_header_len(ip)..ip_header_len(ip) + 4)).flatten() }
fn port_pair(ip: &[u8]) -> Option<(u16, u16)> { tcp_port_bytes(ip).map(|p| (u16::from_be_bytes([p[0], p[1]]), u16::from_be_bytes([p[2], p[3]]))) }
fn is_reset(ip: &[u8]) -> bool { tcp_port_bytes(ip).is_some() && ip.get(ip_header_len(ip) + 13).is_some_and(|f| f & RST != 0) }
fn seq_of(ip: &[u8]) -> u32 { u32::from_be_bytes(tcp_slice(ip)[4..8].try_into().unwrap()) }
fn ack_of(ip: &[u8]) -> u32 { u32::from_be_bytes(tcp_slice(ip)[8..12].try_into().unwrap()) }
fn tcp_eth(from: SocketAddrV4, to: SocketAddrV4, seq: u32, ack: u32, flags: u8) -> Vec<u8> {
    eth_frame(PORT_MAC, ROUTER_MAC, 0x0800, &tcp_packet(IpAddr::V4(*from.ip()), IpAddr::V4(*to.ip()), from.port(), to.port(), seq, ack, flags, &[]))
}
fn with_ipv4_options(frame: &[u8], options: &[u8]) -> Vec<u8> {
    let ip = l3(frame).unwrap(); let h = ip_header_len(ip);
    let mut pkt = [&ip[..h], options].concat();
    pkt[0] = 0x40 | (pkt.len() / 4) as u8; pkt[2..4].copy_from_slice(&((ip.len() + options.len()) as u16).to_be_bytes());
    pkt[10..12].fill(0); let sum = checksum(&pkt); pkt[10..12].copy_from_slice(&sum.to_be_bytes());
    [&frame[..14], &pkt, &ip[h..]].concat()
}
fn router_icmp(invoking: &[u8], code: u8, mtu: usize) -> Vec<u8> {
    let [hi, lo] = (mtu as u16).to_be_bytes();
    eth_frame(PORT_MAC, ROUTER_MAC, 0x0800, &ipv4(ROUTER, Ipv4Addr::new(invoking[12], invoking[13], invoking[14], invoking[15]), 1, &icmp4_msg(3, code, [0, 0, hi, lo], &invoking[..(ip_header_len(invoking) + 8).min(invoking.len())])))
}

type Tap = Box<dyn FnMut(Option<usize>, &[u8]) -> bool>;
type WireLog = Arc<Mutex<Vec<(Option<usize>, Vec<u8>, bool)>>>;

#[derive(Default)]
struct Router {
    fragment: Option<usize>, next_id: u16, mtu: Option<usize>, misdeliver_icmp: bool,
    unreachable: Option<u8>, drops: Vec<(u64, u16)>, options: Option<Vec<u8>>, optioned: usize, tap: Option<Tap>,
}
struct Lan {
    members: Vec<Option<Station>>, queues: Vec<Queue>, peer: Station, dispatch: Dispatch, router: Router,
    flows: Option<SharedFlows>, now: u64, resets: Vec<usize>, peer_resets: usize, segments: Vec<usize>, reset_log: Vec<(usize, Vec<u8>)>,
}
impl Lan {
    fn new(members: Vec<Station>, dispatch: Dispatch, flows: Option<SharedFlows>) -> Self {
        let n = members.len();
        Self { queues: members.iter().map(|m| m.incoming.clone()).collect(), resets: vec![0; n], segments: vec![0; n], reset_log: Vec::new(), members: members.into_iter().map(Some).collect(), peer: peer_station(), dispatch, router: Router::default(), flows, now: 0, peer_resets: 0 }
    }
    fn network(&mut self, k: usize) -> &mut Network<Wire> { &mut self.members[k].as_mut().expect("present").network }
    fn step(&mut self) {
        let (mut busy, mut next) = (false, u64::MAX);
        for k in 0..self.members.len() {
            let Some(m) = &mut self.members[k] else { continue };
            busy |= m.network.drive(self.now, BUDGET).unwrap().more_work;
            next = next.min(m.network.next_deadline().unwrap_or(u64::MAX));
            let sent = m.sent(); busy |= !sent.is_empty();
            for frame in sent { self.toward_peer(k, frame); }
        }
        busy |= self.peer.network.drive(self.now, BUDGET).unwrap().more_work;
        next = next.min(self.peer.network.next_deadline().unwrap_or(u64::MAX));
        let sent = self.peer.sent(); busy |= !sent.is_empty();
        for frame in sent { self.toward_port(frame); }
        self.now = if busy { self.now + TICK } else { next.clamp(self.now + TICK, self.now + 10_000) };
    }
    fn toward_peer(&mut self, k: usize, frame: Vec<u8>) {
        if let Some(tap) = &mut self.router.tap && !tap(Some(k), &frame) { return; }
        if let Some(ip) = l3(&frame) {
            if is_reset(ip) { self.resets[k] += 1; self.reset_log.push((k, ip.to_vec())); }
            if tcp_port_bytes(ip).is_some() { self.segments[k] += 1; }
            let err = match (self.router.unreachable, self.router.mtu) {
                (Some(c), _) if tcp_port_bytes(ip).is_some() => Some(router_icmp(ip, c, 0)),
                (_, Some(mtu)) if ip.len() > mtu => Some(router_icmp(ip, 4, mtu)),
                _ => None,
            };
            if let Some(err) = err {
                let (local, remote) = port_pair(ip).unwrap();
                self.router.drops.push((self.now, local));
                let q = match &self.flows {
                    Some(f) if self.router.misdeliver_icmp => (f.owner(SocketAddrV4::new(Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]), local), SocketAddrV4::new(Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]), remote)).unwrap() + 1) % self.queues.len(),
                    _ => self.dispatch.queue(&err, self.queues.len()),
                };
                self.queues[q].push(err); return;
            }
        }
        self.peer.incoming.push(frame);
    }
    fn toward_port(&mut self, mut frame: Vec<u8>) {
        if let Some(tap) = &mut self.router.tap && !tap(None, &frame) { return; }
        if l3(&frame).is_some_and(is_reset) { self.peer_resets += 1; }
        if let Some(opts) = &self.router.options && l3(&frame).is_some_and(|ip| ip[9] == 6 && ip.len() + opts.len() <= 1500) {
            frame = with_ipv4_options(&frame, opts); self.router.optioned += 1;
        }
        let pieces = match self.router.fragment {
            Some(limit) => {
                self.router.next_id = self.router.next_id.wrapping_add(1);
                match l3(&frame).filter(|ip| ip.len() > limit && !is_fragment(ip)) {
                    Some(ip) => fragment_ip(ip, limit, u32::from(self.router.next_id)).into_iter().map(|p| [&frame[..14], &p].concat()).collect(),
                    None => vec![frame],
                }
            }
            None => vec![frame],
        };
        for p in pieces { let q = self.dispatch.queue(&p, self.queues.len()); self.queues[q].push(p); }
    }
    fn run(&mut self, limit: u64, mut apps: impl FnMut(&mut Self) -> bool) -> bool { while self.now < limit { self.step(); if apps(self) { return true; } } false }
    fn run_draining(&mut self, us: u64, drain_members: bool) {
        let until = self.now + us;
        self.run(until, |lan| { if drain_members { for m in lan.members.iter_mut().flatten() { drain_events(&mut m.network); } } drain_events(&mut lan.peer.network); false });
    }
    fn handoffs(&self) -> (u64, u64, u64) {
        self.members.iter().flatten().fold((0, 0, 0), |(a, b, c), m| {
            let cnt = m.network.stack_counters(); assert_eq!(cnt.drops[DropReason::CpuBacklog], cnt.handoffs_dropped);
            (a + cnt.handed_off, b + cnt.handoffs_received, c + cnt.handoffs_dropped)
        })
    }
    fn assert_no_resets(&self) { assert_eq!((&self.resets, self.peer_resets), (&vec![0; self.resets.len()], 0)); }
}

fn hash_lan(n: usize, d: Dispatch, inbox: usize) -> Lan { let (f, s) = hash_members(n, inbox, |_| {}); Lan::new(s, d, Some(f)) }
fn tagged_lan(n: usize, d: impl FnOnce(&SharedFlows) -> Dispatch) -> Lan { let (f, s) = tagged_members(n, |_| {}); let d = d(&f); Lan::new(s, d, Some(f)) }

struct Echo { listener: ListenerId, connections: Vec<(ConnId, VecDeque<u8>)> }
impl Echo {
    fn new(net: &mut Network<Wire>) -> Self { Self { listener: net.listen(LISTEN, 64).unwrap(), connections: Vec::new() } }
    fn serve(&mut self, net: &mut Network<Wire>) {
        while let Ok(c) = net.accept(self.listener) { self.connections.push((c, VecDeque::new())); }
        for (c, q) in &mut self.connections {
            if net.connection_info(*c).is_err() { continue; }
            q.extend(read_all(net, *c));
            if !q.is_empty() { let n = write_all(net, *c, q.make_contiguous()); q.drain(..n); }
        }
    }
}
struct Client { connection: ConnId, payload: Vec<u8>, sent: usize, received: Vec<u8> }
impl Client {
    fn new(connection: ConnId, payload: Vec<u8>) -> Self { Self { connection, payload, sent: 0, received: Vec::new() } }
    fn pump(&mut self, net: &mut Network<Wire>) { if self.sent < self.payload.len() { self.sent += write_all(net, self.connection, &self.payload[self.sent..]); } self.received.extend(read_all(net, self.connection)); }
    fn done(&self) -> bool { self.received.len() >= self.payload.len() }
}

fn assert_echoed(cs: &[Client]) { for (i, c) in cs.iter().enumerate() { assert!(c.received == c.payload, "connection {i}"); } }
fn peer_ports_of(flows: &SharedFlows, local: SocketAddrV4, k: usize, n: usize) -> Vec<u16> { (20_000..).filter(|&p| flows.owner(local, SocketAddrV4::new(PEER, p)) == Some(k)).take(n).collect() }
fn open_from(lan: &mut Lan, port: u16, id: usize, len: usize) -> Client { Client::new(lan.peer.network.connect_from(SocketAddr::new(ADDRESS.into(), LISTEN), Some(port)).unwrap(), payload(id, len)) }
fn open_ports(lan: &mut Lan, ports: &[u16], base: usize, len: usize) -> Vec<Client> { ports.iter().enumerate().map(|(i, &p)| open_from(lan, p, base + i, len)).collect() }
fn echo_all(lan: &mut Lan, servers: &mut [Option<Echo>], clients: &mut [Client], limit: u64) {
    let until = lan.now + limit;
    assert!(lan.run(until, |lan| {
        for (k, s) in servers.iter_mut().enumerate() { if let (Some(s), Some(m)) = (s, &mut lan.members[k]) { s.serve(&mut m.network); } }
        for c in clients.iter_mut() { c.pump(&mut lan.peer.network); }
        clients.iter().all(Client::done)
    }));
    assert_echoed(clients);
}
fn holder(lan: &Lan, servers: &[Option<Echo>], port: u16) -> Option<usize> {
    (0..servers.len()).find(|&k| servers[k].as_ref().is_some_and(|s| s.connections.iter().any(|&(c, _)| lan.members[k].as_ref().unwrap().network.connection_info(c).is_ok_and(|i| i.peer.port() == port))))
}
fn passive(mut lan: Lan, connections: usize, len: usize, limit: u64) -> (Lan, Vec<Echo>) {
    let (n, mut opt) = (lan.members.len(), (0..lan.members.len()).map(|k| Some(Echo::new(lan.network(k)))).collect::<Vec<_>>());
    let mut clients: Vec<_> = (0..connections).map(|i| open_from(&mut lan, 20_000 + 97 * i as u16, i, len)).collect();
    echo_all(&mut lan, &mut opt, &mut clients, limit);
    let (servers, flows, mut accepted): (Vec<_>, _, _) = (opt.into_iter().map(Option::unwrap).collect(), lan.flows.clone().unwrap(), 0);
    lan.assert_no_resets();
    for (k, srv) in servers.iter().enumerate() {
        for &(c, _) in &srv.connections {
            let i = lan.network(k).connection_info(c).unwrap();
            assert_eq!((i.state, flows.owner(v4(i.local), v4(i.peer))), (State::Established, Some(k)));
            accepted += 1;
        }
    }
    assert_eq!((accepted, servers.len()), (connections, n));
    (lan, servers)
}
fn active(lan: &mut Lan, per_member: usize, len: usize, limit: u64) {
    let (n, mut server, to) = (lan.members.len(), Echo::new(&mut lan.peer.network), SocketAddr::new(PEER.into(), LISTEN));
    let mut clients: Vec<Vec<Client>> = (0..n).map(|k| (0..per_member).map(|i| Client::new(lan.network(k).connect(to).unwrap(), payload(k * per_member + i, len))).collect()).collect();
    assert!(lan.run(limit, |lan| { server.serve(&mut lan.peer.network); for (k, cs) in clients.iter_mut().enumerate() { for c in cs { c.pump(lan.network(k)); } } clients.iter().flatten().all(Client::done) }));
    let flows = lan.flows.clone();
    for (k, cs) in clients.iter().enumerate() {
        assert_echoed(cs);
        for c in cs { let i = lan.network(k).connection_info(c.connection).unwrap(); assert!(i.state == State::Established && flows.as_ref().is_none_or(|f| f.owner(v4(i.local), v4(i.peer)) == Some(k))); }
    }
    assert_eq!(server.connections.len(), n * per_member);
    lan.assert_no_resets();
}
fn icmp_case(lan: &mut Lan) {
    lan.router.mtu = Some(1200);
    active(lan, 1, 32 * 1024, 10 * SECOND);
    assert!(!lan.router.drops.is_empty() && lan.router.drops.iter().all(|&(at, port)| at <= lan.router.drops.iter().find(|d| d.1 == port).unwrap().0 + 2_000));
}

// 1. Hash ownership: passive/active opens, steering modes, ICMP, fragments, inbox, threads.

#[test]
fn passive_opens_across_steering_modes_and_wake_pipe() {
    for n in [2, 4] {
        #[cfg(unix)] let (mut pipe_r, pipe_w) = std::io::pipe().unwrap();
        let mut lan = hash_lan(n, Dispatch::Queue0, INBOX);
        #[cfg(unix)] lan.network(1).set_neighbor_wake_fd(std::os::fd::OwnedFd::from(pipe_w)).unwrap();
        let (mut lan, servers) = passive(lan, 64, 4 * MSS, 5 * SECOND);
        let (h, r, d) = lan.handoffs();
        assert!(servers.iter().all(|s| !s.connections.is_empty()) && h > 0 && r > 0 && r <= h && d == 0);
        for k in 1..n { assert_eq!(lan.network(k).stack_counters().handed_off, 0); }
        #[cfg(unix)] { use std::io::Read; lan.members.truncate(1); let mut w = Vec::new(); pipe_r.read_to_end(&mut w).unwrap(); assert!(!w.is_empty() && w.len() % 8 == 0); }

        let lan = hash_lan(n, Dispatch::rss(n), INBOX);
        let (flows, mut disp) = (lan.flows.clone().unwrap(), Dispatch::rss(n));
        for i in 0..128u16 {
            let (r, l) = (SocketAddrV4::new(PEER, 1024 + i * 61), SocketAddrV4::new(ADDRESS, if i % 2 == 0 { LISTEN } else { 49152 + i }));
            assert_eq!(flows.owner(l, r), Some(disp.queue(&tcp_eth(r, l, 0, 0, ACK), n)));
        }
        let (lan, servers) = passive(lan, 64, 4 * MSS, 5 * SECOND);
        assert!(servers.iter().all(|s| !s.connections.is_empty()) && lan.handoffs() == (0, 0, 0));

        for disp in [
            Dispatch::Rss { key: MICROSOFT_KEY.to_vec(), reta: round_robin(n, TABLE) },
            Dispatch::Rss { key: DEFAULT_FLOW_KEY.to_vec(), reta: (0..TABLE).map(|i| (i + 1) % n).collect() },
            Dispatch::Scatter(0x9e37_79b9_7f4a_7c15),
        ] {
            let (lan, _) = passive(hash_lan(n, disp, INBOX), 32, 4 * MSS, 5 * SECOND);
            assert!(lan.handoffs().0 > 0 && lan.handoffs().1 > 0 && lan.handoffs().2 == 0);
        }
    }
}

#[test]
fn active_opens_and_connect_from_respect_flow_ownership() {
    for n in [2, 4] {
        for d in [Dispatch::Queue0, Dispatch::rss(n), Dispatch::Scatter(0x2545_f491_4f6c_dd1d)] {
            let mut lan = hash_lan(n, d.clone(), INBOX);
            active(&mut lan, 8, 4 * MSS, 5 * SECOND);
            assert!(lan.handoffs().2 == 0 && (lan.handoffs().0 == 0) == matches!(d, Dispatch::Rss { .. }));
        }
        let mut lan = hash_lan(n, Dispatch::rss(n), INBOX);
        let (flows, remote, mut server) = (lan.flows.clone().unwrap(), SocketAddrV4::new(PEER, LISTEN), Echo::new(&mut lan.peer.network));
        let owner = |p| flows.owner(SocketAddrV4::new(ADDRESS, p), remote);
        let mut clients: Vec<_> = (0..n).map(|k| {
            let (foreign, own) = ((40_000..).find(|&p| owner(p) != Some(k)).unwrap(), (40_000..).find(|&p| owner(p) == Some(k)).unwrap());
            assert!(lan.network(k).connect_from(remote.into(), Some(foreign)).is_err());
            let now = lan.now; lan.network(k).drive_step(now, BUDGET);
            assert!(lan.members[k].as_ref().unwrap().sent().is_empty());
            let c = lan.network(k).connect_from(remote.into(), Some(own)).unwrap();
            assert_eq!(lan.network(k).connection_info(c).unwrap().local, SocketAddr::new(ADDRESS.into(), own));
            Client::new(c, payload(k, 2 * MSS))
        }).collect();
        assert!(lan.run(5 * SECOND, |lan| { server.serve(&mut lan.peer.network); for (k, c) in clients.iter_mut().enumerate() { c.pump(lan.network(k)); } clients.iter().all(Client::done) }));
        assert_echoed(&clients); lan.assert_no_resets();
    }
}

#[test]
fn misdelivered_icmp_fragments_and_full_inbox_recovery() {
    for n in [2, 4] {
        let (flows, stations) = hash_members(n, INBOX, with_pmtud);
        let mut lan = Lan::new(stations, Dispatch::rss(n), Some(flows));
        lan.router.misdeliver_icmp = true; icmp_case(&mut lan);
        let errs = lan.router.drops.len() as u64;
        assert!(lan.handoffs() == (errs, errs, 0) && (0..n).all(|k| lan.network(k).stack_counters().handoffs_received > 0));

        for d in [Dispatch::Scatter(0xd1b5_4a32_d192_ed03), Dispatch::rss(n)] {
            let (flows, stations) = hash_members(n, INBOX, |c| c.reassembly_datagrams = 2 * BUDGET.transmit);
            let reassembler = flows.reassembler(PEER, ADDRESS).unwrap();
            let mut lan = Lan::new(stations, d.clone(), Some(flows)); lan.router.fragment = Some(576);
            let (mut lan, servers) = passive(lan, 8, 8 * MSS, 5 * SECOND);
            assert!(lan.handoffs().0 > 0 && lan.handoffs().2 == 0);
            let mut owners = 0;
            for (k, srv) in servers.iter().enumerate() {
                let (rc, cnt) = (lan.network(k).reassembly_counters(), lan.network(k).stack_counters());
                if k == reassembler { assert!(rc.completed > 0); } else {
                    assert_eq!((rc.held, rc.completed), (0, 0));
                    if !srv.connections.is_empty() { assert!(cnt.handoffs_received > 0); owners += 1; }
                    if matches!(d, Dispatch::Rss { .. }) { assert_eq!(cnt.handed_off, 0); }
                }
            }
            assert!(owners > 0);
        }
        let (lan, _) = passive(hash_lan(n, Dispatch::Queue0, 2), 8, 8 * MSS, 120 * SECOND);
        assert!(lan.handoffs().2 > 0 && lan.handoffs().0 > 0);
    }
}

#[test]
fn by_address_members_and_member_departure() {
    for n in [2, 4] {
        for (disp, expect_h) in [(Dispatch::Queue0, true), (Dispatch::ByDestination((0..n).map(member_ip).collect()), false)] {
            let (flows, table) = (SharedFlows::new(FlowOwnership::ByAddress, flow_limits(n, INBOX)).unwrap(), neighbors_for(n));
            let mut lan = Lan::new((0..n).map(|k| join_station(&flows, &table, k, flow_cfg(member_ip(k), PORT_MAC, MEMBER_CONNS))).collect(), disp, Some(flows));
            let (mut servers, mut peer_srv, mut cs) = ((0..n).map(|k| Echo::new(lan.network(k))).collect::<Vec<_>>(), Echo::new(&mut lan.peer.network), Vec::new());
            for k in 0..n {
                for i in 0..4 { cs.push((None, Client::new(lan.peer.network.connect(SocketAddr::new(member_ip(k).into(), LISTEN)).unwrap(), payload(k * 4 + i, 3 * MSS)))); }
                for i in 0..2 { cs.push((Some(k), Client::new(lan.network(k).connect(SocketAddr::new(PEER.into(), LISTEN)).unwrap(), payload(100 + k * 2 + i, 3 * MSS)))); }
            }
            assert!(lan.run(5 * SECOND, |lan| {
                for (k, s) in servers.iter_mut().enumerate() { s.serve(lan.network(k)); }
                peer_srv.serve(&mut lan.peer.network);
                for (m, c) in &mut cs { c.pump(match m { Some(k) => lan.network(*k), None => &mut lan.peer.network }); }
                cs.iter().all(|(_, c)| c.done())
            }));
            for (m, c) in &cs { assert!(c.received == c.payload && m.is_none_or(|k| lan.network(k).connection_info(c.connection).unwrap().local.ip() == IpAddr::V4(member_ip(k)))); }
            lan.assert_no_resets();
            let (h, r, d) = lan.handoffs();
            assert!(d == 0 && (h > 0 && r > 0) == expect_h);
        }

        let mut lan = hash_lan(n, Dispatch::Queue0, INBOX);
        let (flows, local, gone) = (lan.flows.clone().unwrap(), SocketAddrV4::new(ADDRESS, LISTEN), n - 1);
        let mut servers: Vec<_> = (0..n).map(|k| Some(Echo::new(lan.network(k)))).collect();
        let mut cs: Vec<(usize, Client)> = (0..16).map(|i| { let p = 20_000 + 97 * i as u16; (flows.owner(local, SocketAddrV4::new(PEER, p)).unwrap(), open_from(&mut lan, p, i, 64)) }).collect();
        assert!(cs.iter().any(|&(o, _)| o == gone));
        let mut pump = |lan: &mut Lan, cs: &mut [(usize, Client)], pred: &dyn Fn(usize) -> bool| {
            for (k, srv) in servers.iter_mut().enumerate() { if let (Some(srv), Some(m)) = (srv, &mut lan.members[k]) { srv.serve(&mut m.network); } }
            for (_, c) in cs.iter_mut() { c.pump(&mut lan.peer.network); }
            cs.iter().filter(|(o, _)| pred(*o)).all(|(_, c)| c.done())
        };
        assert!(lan.run(2 * SECOND, |lan| pump(lan, &mut cs, &|_| true)));
        lan.members[gone] = None;
        for (i, (_, c)) in cs.iter_mut().enumerate() { c.payload.extend(payload(100 + i, 3 * MSS)); }
        assert!(lan.run(lan.now + 5 * SECOND, |lan| pump(lan, &mut cs, &|o| o != gone)));
        assert!(cs.iter().all(|(o, c)| (c.received == c.payload) == (*o != gone)) && lan.handoffs().2 > 0 && lan.resets == vec![0; n]);
    }
}

fn run_threaded(n: usize, use_wake: bool) {
    let (flows, table, start, len) = (hash_flows(n, INBOX), neighbors_for(n), Instant::now(), if use_wake { 8 * 1024 } else { 16 * 1024 });
    let clock = move || start.elapsed().as_micros() as u64;
    let (mut peer, incoming, finished, stop, (ready, ready_rx)) = (peer_station(), (0..n).map(|_| Queue::default()).collect::<Vec<_>>(), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicBool::new(false)), mpsc::channel());
    let mut echo = Echo::new(&mut peer.network);
    #[cfg(target_os = "linux")] let wakes: Vec<_> = (0..n).map(|_| use_wake.then(crate::common::wake_fd::WakeFd::new)).collect();
    let workers: Vec<_> = (0..n).map(|k| {
        let (flows, table, ready, finished, stop, wire) = (flows.clone(), table.clone(), ready.clone(), finished.clone(), stop.clone(), Wire::ethernet(incoming[k].clone(), peer.incoming.clone()));
        #[cfg(target_os = "linux")] let wake = wakes[k].as_ref().map(crate::common::wake_fd::WakeFd::try_clone);
        thread::spawn(move || {
            let mut net = Network::with_shared_flows(flow_cfg(ADDRESS, PORT_MAC, MEMBER_CONNS), wire, SECRET, clock(), Some(&table), &flows, k).unwrap();
            #[cfg(target_os = "linux")] if let Some(w) = &wake { net.set_neighbor_wake_fd(w.clone_fd()).unwrap(); }
            ready.send(()).unwrap();
            let (mut client, mut counted, mut woken) = (Client::new(net.connect(SocketAddr::new(PEER.into(), LISTEN)).unwrap(), payload(k, len)), false, 0);
            while !stop.load(Ordering::Acquire) && start.elapsed() < Duration::from_secs(30) {
                let (rep, prev) = (net.drive(clock(), BUDGET).unwrap(), client.sent);
                client.pump(&mut net);
                if !counted && client.done() { finished.fetch_add(1, Ordering::AcqRel); counted = true; }
                #[cfg(target_os = "linux")] if let Some(w) = &wake {
                    if rep.more_work || client.sent != prev { continue; }
                    woken += usize::from(w.poll_and_reset(net.next_deadline().map_or(-1, |at| at.saturating_sub(clock()).div_ceil(1000).min(i32::MAX as u64) as i32)));
                    continue;
                }
                let _ = (rep, prev); thread::sleep(Duration::from_micros(100));
            }
            (client.received, net.stack_counters(), flows.owner(v4(net.connection_info(client.connection).unwrap().local), SocketAddrV4::new(PEER, LISTEN)), woken)
        })
    }).collect();
    drop(ready);
    for _ in 0..n { ready_rx.recv_timeout(Duration::from_secs(10)).unwrap(); }
    let begun = Instant::now();
    while finished.load(Ordering::Acquire) < n && begun.elapsed() < if use_wake { Duration::from_millis(800) } else { Duration::from_secs(40) } {
        peer.network.drive_step(clock(), BUDGET);
        let sent = peer.sent();
        if !sent.is_empty() { incoming[0].extend(sent); #[cfg(target_os = "linux")] if let Some(w) = &wakes[0] { w.signal(); } }
        echo.serve(&mut peer.network); thread::sleep(Duration::from_micros(100));
    }
    stop.store(true, Ordering::Release);
    #[cfg(target_os = "linux")] for w in wakes.iter().flatten() { w.signal(); }
    assert_eq!(finished.load(Ordering::Acquire), n);
    let mut handed = 0;
    for (k, w) in workers.into_iter().enumerate() {
        let (echoed, cnt, owner, woken) = w.join().unwrap();
        assert!(echoed == payload(k, len) && owner == Some(k) && cnt.handoffs_dropped == 0 && (k == 0 || cnt.handoffs_received > 0) && (!use_wake || woken > 0));
        handed += cnt.handed_off;
    }
    assert!(handed > 0 && echo.connections.len() == n);
}

#[test]
fn members_on_separate_threads_and_blocked_wake_take_handoffs() {
    for n in [2, 4] {
        run_threaded(n, false);
        #[cfg(target_os = "linux")] run_threaded(n, true);
    }
}

// 2. TaggedPorts ownership.

#[test]
fn tagged_ports_steering_fallback_icmp_and_fragments() {
    for n in [2, 3, 4] {
        let mut lan = tagged_lan(n, Dispatch::port_rules);
        active(&mut lan, 8, 4 * MSS, 5 * SECOND); assert_eq!(lan.handoffs(), (0, 0, 0));
        let (lan, servers) = passive(tagged_lan(n, Dispatch::port_rules), 48, 4 * MSS, 5 * SECOND);
        assert!(servers.iter().all(|s| !s.connections.is_empty()) && lan.handoffs() == (0, 0, 0));
        for d in [Dispatch::Queue0, Dispatch::Scatter(0x2545_f491_4f6c_dd1d)] {
            let mut lan = tagged_lan(n, |_| d.clone());
            active(&mut lan, 4, 4 * MSS, 5 * SECOND);
            assert!(lan.handoffs().0 > 0 && lan.handoffs().1 > 0 && lan.handoffs().2 == 0);
        }
        let (flows, stations) = tagged_members(n, with_pmtud);
        let mut lan = Lan::new(stations, Dispatch::port_rules(&flows), Some(flows.clone()));
        lan.router.misdeliver_icmp = true; icmp_case(&mut lan);
        let errs = lan.router.drops.len() as u64;
        assert!(lan.handoffs() == (errs, errs, 0) && lan.router.drops.iter().all(|&(_, p)| (0..n).filter_map(|k| flows.port_rule(k)).filter(|&(v, m)| p & m == v).count() == 1));
    }
    for n in [2, 4] {
        let (flows, stations) = tagged_members(n, |c| { with_pmtud(c); c.reassembly_datagrams = 2 * BUDGET.transmit; });
        let (rules, reassembler) = ((0..n).map(|k| flows.port_rule(k).unwrap()).collect(), flows.reassembler(PEER, ADDRESS).unwrap());
        let shifted = Dispatch::Rss { key: DEFAULT_FLOW_KEY.to_vec(), reta: (0..TABLE).map(|i| (i + 1) % n).collect() };
        let mut lan = Lan::new(stations, Dispatch::Rules(rules, Box::new(shifted)), Some(flows));
        (lan.router.misdeliver_icmp, lan.router.fragment) = (true, Some(576));
        icmp_case(&mut lan);
        assert!(lan.handoffs().2 == 0 && (0..n).all(|k| (lan.network(k).reassembly_counters().completed > 0) == (k == reassembler) && lan.network(k).stack_counters().handoffs_received > 0));
    }
}

#[test]
fn tagged_ports_connect_from_listen_and_exhaustion() {
    let (n, remote) = (4, SocketAddrV4::new(PEER, LISTEN));
    let mut lan = tagged_lan(n, Dispatch::port_rules);
    let (flows, mut server, mut clients) = (lan.flows.clone().unwrap(), Echo::new(&mut lan.peer.network), Vec::new());
    let owner = |p| flows.owner(SocketAddrV4::new(ADDRESS, p), remote);
    for k in 0..n {
        for p in [tagged_port((k + 1) % n), (40_000..).find(|&p| owner(p) != Some(k)).unwrap()] { assert!(matches!(lan.network(k).connect_from(remote.into(), Some(p)), Err(Error::InvalidConfig(_)))); }
        for p in [tagged_port(k), (40_000..).find(|&p| owner(p) == Some(k)).unwrap()] { clients.push((k, Client::new(lan.network(k).connect_from(remote.into(), Some(p)).unwrap(), payload(clients.len(), 2 * MSS)))); }
    }
    assert!(lan.run(5 * SECOND, |lan| { server.serve(&mut lan.peer.network); for (k, c) in &mut clients { c.pump(lan.network(*k)); } clients.iter().all(|(_, c)| c.done()) }));
    assert!(clients.iter().all(|(_, c)| c.received == c.payload) && lan.handoffs() == (0, 0, 0));

    let mut lan = tagged_lan(n, Dispatch::port_rules);
    let mut servers: Vec<_> = (0..n).map(|k| {
        for other in (0..n).filter(|&m| m != k) { assert!(matches!(lan.network(other).listen(tagged_port(k), 64), Err(Error::InvalidConfig(_)))); }
        Some(Echo { listener: lan.network(k).listen(tagged_port(k), 64).unwrap(), connections: Vec::new() })
    }).collect();
    let mut clients: Vec<_> = (0..4 * n).map(|i| Client::new(lan.peer.network.connect(SocketAddr::new(ADDRESS.into(), tagged_port(i % n))).unwrap(), payload(i, 3 * MSS))).collect();
    echo_all(&mut lan, &mut servers, &mut clients, 5 * SECOND);
    assert_eq!(lan.handoffs(), (0, 0, 0)); lan.assert_no_resets();

    let (flows, stations) = tagged_members(n, |c| c.ephemeral_ports = 0xc000..=0xc00f);
    let mut lan = Lan::new(stations, Dispatch::port_rules(&flows), Some(flows));
    let (mut srv, mut cs) = (Echo::new(&mut lan.peer.network), Vec::new());
    for k in 0..n {
        let tag = k as u16;
        lan.network(k).listen(TAG | tag, 4).unwrap();
        for base in [0xc004, 0xc008, 0xc00c] {
            let c = lan.network(k).connect(remote.into()).unwrap();
            assert_eq!(lan.network(k).connection_info(c).unwrap().local.port(), base | tag);
            cs.push((k, Client::new(c, payload(cs.len(), MSS))));
        }
        assert!(matches!(lan.network(k).connect(remote.into()), Err(Error::AddressNotAvailable)));
    }
    assert!(lan.run(5 * SECOND, |lan| { srv.serve(&mut lan.peer.network); for (k, c) in &mut cs { c.pump(lan.network(*k)); } cs.iter().all(|(_, c)| c.done()) }));
    let (flows, table) = (tagged_flows(n), neighbors_for(n));
    let try_join = |k, ports: RangeInclusive<u16>| { let mut c = flow_cfg(ADDRESS, PORT_MAC, MEMBER_CONNS); c.ephemeral_ports = ports; Station::build(PacketLayer::Ethernet, |w| Network::with_shared_flows(c, w, SECRET, 0, Some(&table), &flows, k)) };
    assert!(matches!(try_join(3, 0xc000..=0xc002), Err(Error::InvalidConfig(_))) && matches!(try_join(0, 1024..=0xbfff), Err(Error::InvalidConfig(_))) && try_join(2, 0xc000..=0xc002).is_ok() && try_join(3, 0xbfff..=0xc003).is_ok());
}

// 3. Classification edge cases & single-slot direct path.

#[test]
fn ipv4_options_source_route_icmp_syn_stray_and_single_slot() {
    let rr = vec![7, 11, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let all = [&rr[..], &[68, 12, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0], &[148, 4, 0, 0]].concat();
    for opts in [&rr, &all] {
        let mut lan = hash_lan(4, Dispatch::Queue0, INBOX); lan.router.options = Some(opts.clone());
        let (mut lan, servers) = passive(lan, 16, 1000, 5 * SECOND);
        assert!(lan.router.optioned >= 48 && lan.handoffs().2 == 0 && servers.iter().enumerate().skip(1).all(|(k, s)| !s.connections.is_empty() && lan.network(k).stack_counters().handoffs_received > 0));
    }

    let mut lan = hash_lan(4, Dispatch::Queue0, INBOX);
    lan.router.options = Some([&[131, 7, 8][..], &ROUTER.octets(), &[0]].concat());
    let from = peer_ports_of(lan.flows.as_ref().unwrap(), SocketAddrV4::new(ADDRESS, LISTEN), 3, 1)[0];
    let mut servers: Vec<_> = (0..4).map(|k| Echo::new(lan.network(k))).collect();
    let conn = lan.peer.network.connect_from(SocketAddr::new(ADDRESS.into(), LISTEN), Some(from)).unwrap();
    lan.run(3 * SECOND + 500_000, |lan| { for (k, s) in servers.iter_mut().enumerate() { s.serve(lan.network(k)); } false });
    assert_eq!((lan.peer.network.connection_info(conn).unwrap().state, lan.router.optioned, lan.network(0).stack_counters().handed_off, lan.network(3).stack_counters().handoffs_received, lan.network(3).stack_counters().discarded), (State::SynSent, 3, 3, 3, 3));

    for (code, state, reason) in [(3, State::Closed, Some(CloseReason::NetworkError)), (1, State::SynSent, None)] {
        let (flows, table) = (SharedFlows::new(FlowOwnership::ByAddress, flow_limits(2, INBOX)).unwrap(), neighbors_for(2));
        let by_addr = Lan::new((0..2).map(|k| join_station(&flows, &table, k, flow_cfg(member_ip(k), PORT_MAC, MEMBER_CONNS))).collect(), Dispatch::Queue0, Some(flows));
        for (k, mut lan) in [(3, hash_lan(4, Dispatch::Queue0, INBOX)), (1, by_addr)] {
            lan.router.unreachable = Some(code);
            let c = lan.network(k).connect(SocketAddr::new(PEER.into(), LISTEN)).unwrap();
            lan.run(3 * SECOND + 500_000, |_| false);
            let (info, drops) = (lan.network(k).connection_info(c).unwrap(), lan.router.drops.len() as u64);
            assert!(drops > 0 && (info.state, info.reason, lan.network(0).stack_counters().handed_off, lan.network(k).stack_counters().handoffs_received) == (state, reason, drops, drops));
            lan.assert_no_resets();
        }
    }

    let local = SocketAddrV4::new(ADDRESS, 40_000);
    let mut lan = hash_lan(4, Dispatch::Queue0, INBOX);
    let from = peer_ports_of(lan.flows.as_ref().unwrap(), local, 3, 1)[0];
    let remote = SocketAddrV4::new(PEER, from);
    lan.queues[0].push(tcp_eth(remote, local, 1000, 5000, ACK)); lan.run_draining(100_000, false);
    assert_eq!((&lan.resets, &lan.segments, port_pair(&lan.reset_log[0].1), seq_of(&lan.reset_log[0].1)), (&vec![0, 0, 0, 1], &vec![0, 0, 0, 1], Some((local.port(), from)), 5000));
    lan.queues[0].push(tcp_eth(remote, local, 5000, 0, RST)); lan.run_draining(100_000, false);
    assert_eq!((&lan.resets, lan.handoffs()), (&vec![0, 0, 0, 1], (2, 2, 0)));

    // Single-slot group handles opens, fragments, and ICMP with zero handoffs.
    let (f, s) = hash_members(1, INBOX, |_| {});
    let mut lan = Lan::new(s, Dispatch::Queue0, Some(f));
    let (mut srv, mut peer_srv, mut cs) = (Echo::new(lan.network(0)), Echo::new(&mut lan.peer.network), Vec::new());
    for i in 0..16 {
        cs.push((true, Client::new(lan.network(0).connect(SocketAddr::new(PEER.into(), LISTEN)).unwrap(), payload(i, 4 * MSS))));
        cs.push((false, open_from(&mut lan, 20_000 + 97 * i as u16, 16 + i, 4 * MSS)));
    }
    assert!(lan.run(5 * SECOND, |lan| { srv.serve(lan.network(0)); peer_srv.serve(&mut lan.peer.network); for (own, c) in &mut cs { c.pump(if *own { lan.network(0) } else { &mut lan.peer.network }); } cs.iter().all(|(_, c)| c.done()) }));
    assert_eq!((cs.iter().filter(|(o, _)| *o).map(|(_, c)| lan.network(0).connection_info(c.connection).unwrap().local.port()).collect::<HashSet<_>>().len(), lan.handoffs()), (16, (0, 0, 0)));
    lan.assert_no_resets();

    let (f, s) = hash_members(1, INBOX, |c| c.reassembly_datagrams = 2 * BUDGET.transmit);
    let mut lan = Lan::new(s, Dispatch::Queue0, Some(f)); lan.router.fragment = Some(36);
    let (mut srv, mut cs) = (Some(Echo::new(lan.network(0))), (0..2).map(|i| Client::new(lan.peer.network.connect(SocketAddr::new(ADDRESS.into(), LISTEN)).unwrap(), payload(i, 2 * MSS))).collect::<Vec<_>>());
    echo_all(&mut lan, std::slice::from_mut(&mut srv), &mut cs, 5 * SECOND);
    assert!(srv.unwrap().connections.len() == 2 && lan.network(0).reassembly_counters().completed > 0 && lan.handoffs() == (0, 0, 0));
    let (f, s) = hash_members(1, INBOX, with_pmtud);
    let mut lan = Lan::new(s, Dispatch::Queue0, Some(f));
    icmp_case(&mut lan); assert_eq!(lan.handoffs(), (0, 0, 0));
}

// 4. Redirected flows (non-listening members, TIME-WAIT, reopen, bounds).

fn wait_redirect_free(lan: &mut Lan, flows: &SharedFlows, limit: u64) -> bool {
    lan.run(limit, |lan| { for m in lan.members.iter_mut().flatten() { drain_events(&mut m.network); } drain_events(&mut lan.peer.network); flows.redirected(1) == 0 })
}
fn close_to_tw(lan: &mut Lan, accepted: ConnId, client: ConnId, drain: bool) {
    lan.network(0).close(accepted).unwrap(); lan.run_draining(100_000, drain);
    lan.peer.network.close(client).unwrap(); lan.run_draining(100_000, drain);
}

#[test]
fn syns_for_non_listening_or_stopped_members_redirect_and_return() {
    let local = SocketAddrV4::new(ADDRESS, LISTEN);
    for n in [2, 4] {
        for disp in [Dispatch::rss(n), Dispatch::Queue0, Dispatch::Scatter(7)] {
            let mut lan = hash_lan(n, disp, INBOX);
            let flows = lan.flows.clone().unwrap();
            let mut servers: Vec<Option<Echo>> = (0..n).map(|k| (k % 2 == 0).then(|| Echo::new(lan.network(k)))).collect();
            let owned: Vec<Vec<u16>> = (0..n).map(|k| peer_ports_of(&flows, local, k, 8)).collect();
            let (ports, later): (Vec<_>, Vec<_>) = (owned.iter().flat_map(|p| &p[..4]).copied().collect(), owned.iter().flat_map(|p| &p[4..]).copied().collect());
            let mut clients = open_ports(&mut lan, &ports, 0, 4 * MSS);
            echo_all(&mut lan, &mut servers, &mut clients, 5 * SECOND); lan.assert_no_resets();
            for k in (1..n).step_by(2) { assert_eq!((lan.network(k).stack_counters().redirected, flows.redirected(k)), (4, 4)); servers[k] = Some(Echo::new(lan.network(k))); }
            for &p in &ports { let h = holder(&lan, &servers, p).unwrap(); assert!(h % 2 == 0 && flows.owner(local, SocketAddrV4::new(PEER, p)) == Some(h)); }
            let mut again: Vec<_> = clients.iter().enumerate().map(|(i, c)| Client::new(c.connection, payload(100 + i, 2 * MSS))).chain(open_ports(&mut lan, &later, 200, 2 * MSS)).collect();
            echo_all(&mut lan, &mut servers, &mut again, 5 * SECOND); lan.assert_no_resets();
            assert!(later.iter().all(|&p| holder(&lan, &servers, p) == flows.owner(local, SocketAddrV4::new(PEER, p))));
        }

        let mut lan = hash_lan(n, Dispatch::rss(n), INBOX);
        let flows = lan.flows.clone().unwrap();
        let mut servers: Vec<Option<Echo>> = (0..n).map(|k| Some(Echo::new(lan.network(k)))).collect();
        let owned = peer_ports_of(&flows, local, 1, 12);
        let mut first = open_ports(&mut lan, &owned[..4], 0, 2 * MSS);
        echo_all(&mut lan, &mut servers, &mut first, 5 * SECOND);
        lan.network(1).close_listener(servers[1].as_ref().unwrap().listener).unwrap(); lan.run_draining(10_000, false);
        let mut again: Vec<_> = first.iter().enumerate().map(|(i, c)| Client::new(c.connection, payload(100 + i, MSS))).chain(open_ports(&mut lan, &owned[4..8], 200, 2 * MSS)).collect();
        echo_all(&mut lan, &mut servers, &mut again, 5 * SECOND);
        assert!((lan.network(1).stack_counters().redirected, flows.redirected(1)) == (4, 4) && owned[4..8].iter().all(|&p| holder(&lan, &servers, p).unwrap() != 1));
        servers[1].as_mut().unwrap().listener = lan.network(1).listen(LISTEN, 64).unwrap();
        let mut last = open_ports(&mut lan, &owned[8..], 300, 2 * MSS);
        echo_all(&mut lan, &mut servers, &mut last, 5 * SECOND);
        assert!(owned[8..].iter().all(|&p| holder(&lan, &servers, p) == Some(1))); lan.assert_no_resets();
    }

    for holder_first in [false, true] {
        let mut lan = hash_lan(2, Dispatch::Queue0, INBOX);
        let flows = lan.flows.clone().unwrap();
        let (mut servers, owned) = (vec![Some(Echo::new(lan.network(0))), None], peer_ports_of(&flows, local, 1, 4));
        let mut cs = open_ports(&mut lan, &owned, 0, 2 * MSS);
        echo_all(&mut lan, &mut servers, &mut cs, 5 * SECOND); assert_eq!(flows.redirected(1), 4);
        let (acc, peers): (Vec<_>, Vec<_>) = (servers[0].as_ref().unwrap().connections.iter().map(|&(c, _)| c).collect(), cs.iter().map(|c| c.connection).collect());
        let close = |lan: &mut Lan, peer: bool, ids: &[ConnId]| for &c in ids { if peer { lan.peer.network.close(c).unwrap() } else { lan.network(0).close(c).unwrap() } };
        close(&mut lan, !holder_first, if holder_first { &acc } else { &peers }); lan.run_draining(100_000, true); assert_eq!(flows.redirected(1), 4);
        close(&mut lan, holder_first, if holder_first { &peers } else { &acc });
        let closed = lan.now;
        assert_eq!(wait_redirect_free(&mut lan, &flows, closed + 2 * SECOND), !holder_first);
        if holder_first {
            let tw = NetworkConfig::new(IpAddr::V4(ADDRESS), 1500, 256 << 20).tcp.connection.time_wait_us;
            assert!(wait_redirect_free(&mut lan, &flows, closed + tw + 2 * SECOND) && lan.now >= closed + tw);
        }
        lan.assert_no_resets();
        assert!(owned.iter().all(|&p| flows.owner(local, SocketAddrV4::new(PEER, p)) == Some(1)));
    }

    let mut lan = hash_lan(2, Dispatch::Queue0, INBOX);
    let (flows, listener) = (lan.flows.clone().unwrap(), lan.network(0).listen(LISTEN, 64).unwrap());
    let owned = peer_ports_of(&flows, local, 1, 4);
    let cs = open_ports(&mut lan, &owned, 0, 0);
    assert!(lan.run(SECOND, |lan| cs.iter().all(|c| lan.peer.network.connection_info(c.connection).is_ok_and(|i| i.state == State::Established))) && flows.redirected(1) == 4);
    lan.network(0).close_listener(listener).unwrap();
    for c in &cs { let _ = lan.peer.network.close(c.connection); }
    assert!(lan.run(lan.now + 2 * SECOND, |lan| { drain_events(lan.network(0)); drain_events(&mut lan.peer.network); flows.redirected(1) == 0 && cs.iter().all(|c| lan.peer.network.connection_info(c.connection).is_err()) }));
    let (mut servers, mut again) = (vec![None, Some(Echo::new(lan.network(1)))], vec![open_from(&mut lan, owned[0], 9, MSS)]);
    echo_all(&mut lan, &mut servers, &mut again, 2 * SECOND);
    assert_eq!((holder(&lan, &servers, owned[0]), &lan.resets), (Some(1), &vec![4, 0]));
}

fn member_answers(log: &WireLog, since: usize) -> Vec<(Option<usize>, Vec<u8>)> {
    log.lock().unwrap()[since..].iter().filter(|(f, _, _)| f.is_some()).map(|(f, fr, _)| (*f, l3(fr).unwrap().to_vec())).collect()
}
fn install_tap(lan: &mut Lan) -> (WireLog, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let (log, drop_ack, cut) = (WireLog::default(), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (l, d, c) = (log.clone(), drop_ack.clone(), cut.clone());
    lan.router.tap = Some(Box::new(move |from, frame| {
        let Some(ip) = l3(frame).filter(|ip| tcp_port_bytes(ip).is_some()) else { return true };
        let dropped = from.is_some() && c.load(Ordering::Relaxed) != 0
            || from == Some(0) && tcp_flags(ip) == ACK && tcp_payload_len(ip) == 0 && d.compare_exchange(1, 0, Ordering::Relaxed, Ordering::Relaxed).is_ok();
        l.lock().unwrap().push((from, frame.to_vec(), dropped)); !dropped
    }));
    (log, drop_ack, cut)
}
fn open_held(reuse: bool, tw: u64, dispatch: Dispatch, len: usize) -> (Lan, SharedFlows, Vec<Option<Echo>>, SocketAddrV4, ConnId, ConnId) {
    let local = SocketAddrV4::new(ADDRESS, LISTEN);
    let (flows, stations) = hash_members(2, INBOX, |c| { c.tcp.reuse_time_wait = reuse; c.tcp.connection.time_wait_us = tw; });
    let mut lan = Lan::new(stations, dispatch, Some(flows.clone()));
    let (mut servers, port) = (vec![Some(Echo::new(lan.network(0))), None], peer_ports_of(&flows, local, 1, 1)[0]);
    let (remote, mut cs) = (SocketAddrV4::new(PEER, port), vec![open_from(&mut lan, port, 0, len)]);
    echo_all(&mut lan, &mut servers, &mut cs, 5 * SECOND);
    assert_eq!((flows.redirected(1), flows.owner(local, remote)), (1, Some(0)));
    let accepted = servers[0].as_ref().unwrap().connections[0].0;
    (lan, flows, servers, remote, accepted, cs[0].connection)
}

#[test]
fn held_flow_time_wait_and_redirect_bounds() {
    let local = SocketAddrV4::new(ADDRESS, LISTEN);
    for reuse in [false, true] {
        for disp in [Dispatch::rss(2), Dispatch::Queue0] {
            let (mut lan, flows, _, remote, accepted, client) = open_held(reuse, 2 * SECOND, disp, 2 * MSS);
            let (log, drop_ack, cut) = install_tap(&mut lan);
            lan.network(0).close(accepted).unwrap(); lan.run_draining(100_000, true);
            let stale_ack = {
                let g = log.lock().unwrap();
                let fin_seq = g.iter().find(|(f, fr, _)| *f == Some(0) && tcp_flags(l3(fr).unwrap()) & FIN != 0).map(|(_, fr, _)| seq_of(l3(fr).unwrap())).unwrap();
                g.iter().find(|(f, fr, _)| f.is_none() && tcp_flags(l3(fr).unwrap()) == ACK && ack_of(l3(fr).unwrap()) == fin_seq.wrapping_add(1)).unwrap().1.clone()
            };
            drop_ack.store(1, Ordering::Relaxed); lan.peer.network.close(client).unwrap(); lan.run_draining(1_500_000, true);
            let snap = log.lock().unwrap().clone();
            let at = snap.iter().position(|(f, _, d)| *d && *f == Some(0)).unwrap();
            let final_ack = l3(&snap[at].1).unwrap().to_vec();
            let (es, ea) = (seq_of(&final_ack), ack_of(&final_ack));
            let is_dup_ack = |ip: &[u8]| tcp_flags(ip) == ACK && tcp_payload_len(ip) == 0 && (seq_of(ip), ack_of(ip)) == (es, ea);
            let peer_fins: Vec<_> = (0..snap.len()).filter(|&i| snap[i].0.is_none() && tcp_flags(l3(&snap[i].1).unwrap()) & FIN != 0).collect();
            let ans = member_answers(&log, peer_fins[1] + 1);
            assert!(peer_fins.len() >= 2 && peer_fins[1] > at && !ans.is_empty() && ans.iter().all(|(f, a)| *f == Some(0) && is_dup_ack(a)));
            lan.assert_no_resets();

            cut.store(1, Ordering::Relaxed);
            let before = log.lock().unwrap().len();
            lan.toward_port(stale_ack); lan.run_draining(50_000, true);
            let ans = member_answers(&log, before + 1);
            assert!(ans.len() == 1 && ans[0].0 == Some(0) && is_dup_ack(&ans[0].1));

            let (syn_seq, before) = (ea.wrapping_add(1_000_000), log.lock().unwrap().len());
            lan.toward_port(tcp_eth(remote, local, syn_seq, 0, SYN)); lan.run_draining(50_000, true);
            let ans = member_answers(&log, before + 1);
            assert_eq!(ans[0].0, Some(0));
            if reuse { assert_eq!((tcp_flags(&ans[0].1), ack_of(&ans[0].1)), (SYN | ACK, syn_seq.wrapping_add(1))); } else { assert!(is_dup_ack(&ans[0].1)); }
            cut.store(0, Ordering::Relaxed);
            let until = lan.now + 5 * SECOND;
            assert!(wait_redirect_free(&mut lan, &flows, until) && (flows.owner(local, remote), &lan.resets) == (Some(1), &vec![0, 0]));
        }
    }

    let (mut lan, flows, mut servers, remote, accepted, client) = open_held(true, 60 * SECOND, Dispatch::rss(2), MSS);
    let (log, _, cut) = install_tap(&mut lan);
    close_to_tw(&mut lan, accepted, client, false);
    assert_eq!(lan.network(0).connection_info(accepted).unwrap().state, State::TimeWait);
    let peer_fin = log.lock().unwrap().iter().rev().find(|(f, fr, _)| f.is_none() && tcp_flags(l3(fr).unwrap()) & FIN != 0).map(|(_, fr, _)| seq_of(l3(fr).unwrap())).unwrap();
    cut.store(1, Ordering::Relaxed);
    let (syn_seq, before, until) = (peer_fin.wrapping_add(1_000_000), log.lock().unwrap().len(), lan.now + 100_000);
    lan.toward_port(tcp_eth(remote, local, syn_seq, 0, SYN));
    lan.run(until, |_| member_answers(&log, before).iter().any(|(_, ip)| tcp_flags(ip) & SYN != 0));
    let syn_ack = member_answers(&log, before).into_iter().find(|(f, ip)| *f == Some(0) && tcp_flags(ip) == SYN | ACK).map(|(_, ip)| seq_of(&ip)).unwrap();
    lan.run_draining(10_000, true);
    assert!(lan.network(0).connection_info(accepted).is_ok_and(|i| i.state == State::Closed) && flows.owner(local, remote) == Some(0));
    lan.toward_port(tcp_eth(remote, local, syn_seq.wrapping_add(1), syn_ack.wrapping_add(1), ACK));
    let until = lan.now + 100_000;
    assert!(lan.run(until, |lan| { let s = servers[0].as_mut().unwrap(); s.serve(lan.network(0)); s.connections.len() == 2 }) && (&lan.resets, flows.owner(local, remote)) == (&vec![0, 0], Some(0)));

    let make_bounded = |bound, tw| {
        let flows = SharedFlows::new(hash_ownership(2, TABLE), SharedFlowLimits { redirected_flows: bound, ..flow_limits(2, INBOX) }).unwrap();
        let table = neighbors_for(2);
        let stations = (0..2).map(|k| { let mut c = flow_cfg(ADDRESS, PORT_MAC, MEMBER_CONNS); c.tcp.connection.time_wait_us = tw; join_station(&flows, &table, k, c) }).collect();
        (Lan::new(stations, Dispatch::rss(2), Some(flows.clone())), flows)
    };
    let (mut lan, flows) = make_bounded(1, 2 * SECOND);
    let (mut servers, owned) = (vec![Some(Echo::new(lan.network(0))), None], peer_ports_of(&flows, local, 1, 2));
    let mut first = vec![open_from(&mut lan, owned[0], 0, MSS)];
    echo_all(&mut lan, &mut servers, &mut first, 5 * SECOND);
    close_to_tw(&mut lan, servers[0].as_ref().unwrap().connections[0].0, first[0].connection, true);
    let (tw_start, mut second, until) = (lan.now, vec![open_from(&mut lan, owned[1], 1, MSS)], lan.now + 500_000);
    assert_eq!(flows.redirected(1), 1);
    lan.run(until, |lan| { servers[0].as_mut().unwrap().serve(lan.network(0)); drain_events(lan.network(0)); false });
    assert_eq!(lan.network(1).stack_counters().redirects_dropped, 1);
    echo_all(&mut lan, &mut servers, &mut second, 7 * SECOND);
    assert!(lan.now > tw_start + SECOND && holder(&lan, &servers, owned[1]) == Some(0));

    let (mut lan, flows) = make_bounded(2, 60 * SECOND);
    let (mut servers, owned) = (vec![Some(Echo::new(lan.network(0))), None], peer_ports_of(&flows, local, 1, 4));
    let mut cs = open_ports(&mut lan, &owned, 0, MSS);
    let until = lan.now + 200_000;
    lan.run(until, |lan| { servers[0].as_mut().unwrap().serve(lan.network(0)); false });
    let c = lan.network(1).stack_counters();
    assert_eq!((flows.redirected(1), c.redirected, c.redirects_dropped, c.drops[DropReason::RedirectTableFull]), (2, 2, 2, 2));
    servers[1] = Some(Echo::new(lan.network(1)));
    echo_all(&mut lan, &mut servers, &mut cs, 5 * SECOND); lan.assert_no_resets();
    let held: Vec<_> = owned.iter().map(|&p| holder(&lan, &servers, p).unwrap()).collect();
    assert_eq!((held.iter().filter(|&&k| k == 0).count(), held.iter().filter(|&&k| k == 1).count()), (2, 2));
}

// 5. Ports, neighbors, receive budget split, shared buffer memory, frame pool.

#[test]
fn ports_neighbors_budget_split_and_frame_pool_handoffs() {
    let (flows, table, remote) = (SharedFlows::new(hash_ownership(2, 2), flow_limits(2, 64)).unwrap(), neighbors_for(2), SocketAddrV4::new(PEER, 7000));
    let build = |k, ports: RangeInclusive<u16>| { let mut c = flow_cfg(ADDRESS, PORT_MAC, 24); c.ephemeral_ports = ports; join_station(&flows, &table, k, c) };
    let mut listening = build(1, 49152..=65535);
    let owner = |p| flows.owner(SocketAddrV4::new(ADDRESS, p), remote);
    let start = (50000..).find(|&p| owner(p) == Some(1)).unwrap();
    let owned: Vec<u16> = (start..).filter(|&p| owner(p) == Some(0)).take(2).collect();
    let (mut opening, l) = (build(0, start..=owned[1]), listening.network.listen(owned[0], 1).unwrap());
    let first = opening.network.connect(remote.into()).unwrap();
    assert_eq!(opening.network.connection_info(first).unwrap().local.port(), owned[1]);
    listening.network.close_listener(l).unwrap(); listening.step(MS);
    let second = opening.network.connect(remote.into()).unwrap();
    assert!(opening.network.connection_info(second).unwrap().local.port() == owned[0] && matches!(opening.network.connect(remote.into()), Err(Error::AddressNotAvailable)));
    assert!(matches!(Network::with_shared_flows(flow_cfg(ADDRESS, PORT_MAC, 24), Wire::ethernet(Queue::default(), Queue::default()), SECRET, 0, Some(&table), &flows, 1), Err(Error::InvalidConfig(_))));

    let (flows, table, range) = (SharedFlows::new(hash_ownership(2, 2), flow_limits(2, 64)).unwrap(), neighbors_for(2), 50000..=50015);
    let build_sized = |k, conns| {
        let mut c = flow_cfg(ADDRESS, PORT_MAC, conns); c.ephemeral_ports = range.clone();
        Station::build(PacketLayer::Ethernet, |w| { c.tcp.max_buffer_bytes = c.buffer_budget(conns, &w).unwrap(); Network::with_shared_flows(c, w, SECRET, 0, Some(&table), &flows, k) }).unwrap()
    };
    let (mut listening, mut opening, mut opened) = (build_sized(1, 4), build_sized(0, 64), 0);
    listening.network.listen(50003, 1).unwrap();
    for d in 0..4 {
        let r = SocketAddrV4::new(PEER, 7000 + d);
        let want: Vec<u16> = range.clone().filter(|&p| p != 50003 && flows.owner(SocketAddrV4::new(ADDRESS, p), r) == Some(0)).collect();
        let mut taken = Vec::new();
        while let Ok(id) = opening.network.connect(r.into()) { taken.push(opening.network.connection_info(id).unwrap().local.port()); }
        taken.sort_unstable(); assert_eq!(taken, want); opened += taken.len();
    }
    assert!(opened > range.len());

    let (flows, w) = (SharedFlows::new(hash_ownership(2, 2), flow_limits(2, 64)).unwrap(), || Wire::ethernet(Queue::default(), Queue::default()));
    assert!(matches!(Network::with_shared_flows(flow_cfg(ADDRESS, PORT_MAC, 24), w(), SECRET, 0, None, &flows, 0), Err(Error::InvalidConfig(_))) && flows.owner(SocketAddrV4::new(ADDRESS, LISTEN), remote).is_none());
    let table = neighbors_for(2);
    let _s0 = Network::with_shared_flows(flow_cfg(ADDRESS, PORT_MAC, 24), w(), SECRET, 0, Some(&table), &flows, 0).unwrap();
    assert!(flows.owner(SocketAddrV4::new(ADDRESS, LISTEN), remote).is_some());
    let mut fixed = flow_cfg(ADDRESS, PORT_MAC, 24); fixed.link = Link::Ethernet { local_mac: PORT_MAC, next_hop: EthernetNextHop::Fixed(PEER_MAC) };
    assert!(Network::with_shared_flows(fixed, w(), SECRET, 0, None, &flows, 1).is_ok());

    // Inbox + queue share drive's receive budget.
    let (flows, table) = (SharedFlows::new(hash_ownership(2, 2), flow_limits(2, 64)).unwrap(), neighbors_for(2));
    let mut st: Vec<_> = (0..2).map(|k| join_station(&flows, &table, k, flow_cfg(ADDRESS, PORT_MAC, 24))).collect();
    let local = SocketAddrV4::new(ADDRESS, LISTEN);
    let mut bad = tcp_eth(SocketAddrV4::new(PEER, (1024..).find(|&p| flows.owner(local, SocketAddrV4::new(PEER, p)) == Some(1)).unwrap()), local, 1, 1, ACK);
    bad[50..52].fill(0);
    let rx = |s: &mut Station, b| { let before = s.network.stack_counters().handoffs_received; let rep = s.network.drive(MS, WorkBudget::new(b, 8, 8, 8)).unwrap(); (rep.received, (s.network.stack_counters().handoffs_received - before) as usize) };
    st[0].incoming.extend((0..24).map(|_| bad.clone())); rx(&mut st[0], 64); assert_eq!(st[0].network.stack_counters().handed_off, 24);
    st[1].incoming.extend((0..24).map(|_| bad.clone()));
    for (b, exp) in [(0, (0, 0)), (8, (4, 4)), (7, (3, 4))] { assert_eq!(rx(&mut st[1], b), exp); }
    st[1].incoming.truncate(1);
    assert_eq!((rx(&mut st[1], 8), rx(&mut st[1], 8)), ((1, 7), (0, 8)));
    st[1].incoming.extend((0..20).map(|_| bad.clone()));
    assert_eq!((rx(&mut st[1], 8), st[1].network.stack_counters().handoffs_dropped), ((7, 1), 0));

    // Handoffs move zero-copy frames held by receiving member.
    let (flows, table) = (SharedFlows::new(hash_ownership(2, 16), flow_limits(2, 64)).unwrap(), neighbors_for(2));
    let members = (0..2).map(|k| Station::build(PacketLayer::Ethernet, |w| Network::with_shared_flows(flow_cfg(ADDRESS, PORT_MAC, MEMBER_CONNS), if k == 0 { w.with_frame_pool(512, 448) } else { w }, SECRET, 0, Some(&table), &flows, k)).unwrap()).collect();
    let (mut lan, servers) = passive(Lan::new(members, Dispatch::Queue0, Some(flows)), 12, 3000, 10 * SECOND);
    let (c0, c1) = (lan.network(0).stack_counters(), lan.network(1).stack_counters());
    assert!(c0.handed_off > 0 && c1.handoffs_received > 0 && c1.received == 0 && (c0.rx_frames_held, c0.rx_frames_copied) == (0, 0));
    let p = (30_000..).find(|&p| lan.flows.as_ref().unwrap().owner(local, SocketAddrV4::new(PEER, p)) == Some(1)).unwrap();
    let (far, mut srv_c, until) = (lan.peer.network.connect_from(SocketAddr::new(ADDRESS.into(), LISTEN), Some(p)).unwrap(), None, lan.now + 2 * SECOND);
    assert!(lan.run(until, |lan| { if let Ok(a) = lan.network(1).accept(servers[1].listener) { srv_c = Some(a); } srv_c.is_some() }));
    let data = payload(99, 3000);
    write_ok(&mut lan.peer.network, far, &data); lan.run_draining(50 * MS, false);
    assert!(lan.network(0).stack_counters().rx_frames_held >= data.len().div_ceil(1460) && read_all(lan.network(1), srv_c.unwrap()) == data && (lan.network(0).stack_counters().rx_frames_held, lan.network(0).stack_counters().rx_frames_copied) == (0, 0));
}

/// What a Network on `io` has for itself: its budget without what it has for ICMP messages and for its output.
fn stores(c: &NetworkConfig, io: &impl PacketIo) -> usize {
    let icmp = ntcp_host::IcmpOutputLimits { messages: c.icmp_output_messages, message_bytes: 1480, hop_limit: 64 }.queue_bytes();
    c.buffer_budget(0, io).unwrap() - icmp - c.tcp.output_reservations_charge(c.tcp.max_connections + 1, 1480, None).unwrap()
}
/// The inboxes' own storage: a sole member has none.
fn inboxes(l: &SharedFlowLimits) -> usize { if l.members == 1 { 0 } else { l.members * (l.inbox_packets + 1) * l.packet_bytes } }
/// Limit and thresholds as given, beside the inboxes and these stores of each member. The members take as much in
/// advance as with the limit alone.
fn beside(stores: usize, limits: SharedFlowLimits) -> SharedFlowLimits {
    let (all, m) = (limits.members * stores + inboxes(&limits), limits.buffer_memory);
    let memory_batch_bytes = limits.memory_batch_bytes.min(m.high / 8 / limits.members);
    SharedFlowLimits { memory_batch_bytes, buffer_memory: ntcp::BufferMemory { low: m.low + all, pressure: m.pressure + all, high: m.high + all }, ..limits }
}
fn station_stores() -> usize {
    let mut c = eth_arp_config(ADDRESS, PORT_MAC, None);
    c.tcp.max_connections = 24;
    stores(&c, &Wire::ethernet(Queue::default(), Queue::default()))
}
/// What the two members hold beside their stores, without what they set aside.
fn charged_by(lan: &mut Lan) -> usize { (0..2).map(|k| lan.network(k).stack_counters().buffer_bytes - station_stores()).sum() }
fn shared_memory_lan(extra: usize, memory: Option<ntcp::BufferMemory>) -> (Lan, SharedFlows, Vec<ConnId>) {
    let mut c = eth_arp_config(ADDRESS, PORT_MAC, None);
    c.tcp.max_connections = 24;
    c.tcp.max_buffer_bytes = at_rest(&c, 1) + extra;
    let buffer_memory = memory.unwrap_or_else(|| summed_memory(2, &c.tcp));
    let (flows, table) = (SharedFlows::new(hash_ownership(2, 2), beside(station_stores(), SharedFlowLimits { memory_batch_bytes: 1, buffer_memory, ..flow_limits(2, 64) })).unwrap(), neighbors_for(2));
    let members = (0..2).map(|k| Station::build(PacketLayer::Ethernet, |w| Network::with_shared_flows(c.clone(), w, SECRET, 0, Some(&table), &flows, k)).unwrap()).collect();
    let mut lan = Lan::new(members, Dispatch::Queue0, Some(flows.clone()));
    let listener = lan.peer.network.listen(7000, 4).unwrap();
    let ids: Vec<_> = (0..2).map(|k| lan.network(k).connect(SocketAddr::new(PEER.into(), 7000)).unwrap()).collect();
    assert!(lan.run(5 * SECOND, |lan| { while lan.peer.network.accept(listener).is_ok() {} (0..2).all(|k| lan.network(k).connection_info(ids[k]).unwrap().state == State::Established) }));
    (lan, flows, ids)
}

#[test]
fn shared_buffer_memory_defaults_and_wakes() {
    let limit = ntcp::BufferMemory { low: 1, pressure: 2, high: 3 };
    assert_eq!(SharedFlowLimits::new(2, 64, 1500, 8, limit).memory_batch_bytes, 1 << 20);
    // Also without anything in advance the limit holds.
    let limits = beside(0, SharedFlowLimits { memory_batch_bytes: 0, buffer_memory: limit, ..flow_limits(2, 64) });
    assert_eq!(SharedFlows::new(hash_ownership(2, 2), limits).unwrap().buffer_memory().buffer_memory(), limits.buffer_memory);
    for (low, pressure, high, valid) in [(1, 2, 3, true), (2, 2, 3, false), (1, 4, 3, false), (0, 0, 0, false)] {
        assert_eq!(SharedFlows::new(hash_ownership(2, 2), beside(0, SharedFlowLimits { buffer_memory: ntcp::BufferMemory { low, pressure, high }, ..flow_limits(2, 64) })).is_ok(), valid);
    }

    let data = vec![5u8; 2896];
    let (charged, cost) = {
        let (mut lan, flows, ids) = shared_memory_lan(1 << 30, None);
        assert_eq!(flows.buffer_memory().connections(), 2);
        let base = charged_by(&mut lan);
        write_ok(lan.network(0), ids[0], &data); (base, charged_by(&mut lan) - base)
    };
    let pressure = charged + cost * 3 / 2;
    // The group sets aside what each member's connection may need.
    let tcp = eth_arp_config(ADDRESS, PORT_MAC, None).tcp;
    let reserves = 2 * (ntcp::EndpointConfig::network_reserve() + tcp.connection_reserve(0));
    let mem_cfg = Some(ntcp::BufferMemory { low: charged / 2, pressure, high: pressure + reserves });

    let (mut lan, flows, ids) = shared_memory_lan(1 << 30, mem_cfg);
    let mem = flows.buffer_memory().clone();
    assert_eq!(write_ok(lan.network(0), ids[0], &data), data.len());
    let taken = write_all(lan.network(1), ids[1], &data);
    assert!(taken < data.len() && mem.waiting(1));
    lan.step();
    assert!(!drain_events(lan.network(1)).contains(&Event::Writable(ids[1])) && lan.network(1).readiness(ids[1]).unwrap().writable);
    lan.members[0] = None;
    assert!(mem.waiting(1) && write_ok(lan.network(1), ids[1], &data[taken..taken + 1]) == 1 && drain_events(lan.network(1)).contains(&Event::Writable(ids[1])) && write_ok(lan.network(1), ids[1], &data[taken + 1..]) == data.len() - taken - 1);

    #[cfg(target_os = "linux")]
    {
        use crate::common::wake_fd::WakeFd;
        let setup_wait = |extra, cfg| {
            let (mut lan, flows, ids) = shared_memory_lan(extra, cfg);
            let (mem, wake) = (flows.buffer_memory().clone(), WakeFd::new());
            lan.network(1).set_neighbor_wake_fd(wake.clone_fd()).unwrap();
            assert_eq!(write_ok(lan.network(0), ids[0], &data), data.len());
            let taken = write_all(lan.network(1), ids[1], &data);
            assert!(taken < data.len() && mem.waiting(1));
            (lan, mem, ids, wake, taken)
        };

        let (mut lan, mem, ids, wake, mut taken) = setup_wait(cost * 3 / 4, None);
        let retry = |lan: &mut Lan, t: &mut usize| if drain_events(lan.network(1)).contains(&Event::Writable(ids[1])) { *t += write_all(lan.network(1), ids[1], &data[*t..]); };
        lan.step(); retry(&mut lan, &mut taken); wake.poll_and_reset(0);
        lan.network(0).abort(ids[0]).unwrap();
        let (held, mut woken) = (lan.network(0).stack_counters().buffer_bytes, false);
        while lan.network(0).stack_counters().buffer_bytes > held - cost / 2 {
            assert!(lan.now < 200 * SECOND);
            lan.now += SECOND; lan.step(); drain_events(lan.network(0));
            woken |= wake.poll_and_reset(0); if !woken { retry(&mut lan, &mut taken); }
        }
        let now = lan.now;
        assert!(woken && !mem.waiting(1) && lan.network(1).drive(now, BUDGET).unwrap().events_pending && drain_events(lan.network(1)).contains(&Event::Writable(ids[1])) && write_ok(lan.network(1), ids[1], &data[taken..]) == data.len() - taken);

        let (mut lan, mem, ids, wake, taken) = setup_wait(1 << 30, mem_cfg);
        lan.step(); drain_events(lan.network(1)); wake.poll_and_reset(0);
        lan.members[0] = None;
        assert!(wake.poll_and_reset(0) && mem.connections() == 1);
        lan.step();
        assert!(!mem.waiting(1) && write_ok(lan.network(1), ids[1], &data[taken..]) == data.len() - taken);

        let build_refused = |memory: Option<_>| {
            let buffer_memory = memory.unwrap_or_else(|| summed_memory(2, &Default::default()));
            let (flows, table) = (SharedFlows::new(hash_ownership(2, 2), beside(station_stores(), SharedFlowLimits { memory_batch_bytes: 1, buffer_memory, ..flow_limits(2, 64) })).unwrap(), neighbors_for(2));
            let members = (0..2).map(|k| {
                let mut c = eth_arp_config(ADDRESS, PORT_MAC, None); c.tcp.max_connections = 24;
                if k == 0 { (c.tx_timestamp_phases, c.rx_timestamp_ranges) = (2, 1 << 24); } else { c.tcp.connection.send_capacity = 1 << 18; }
                join_station(&flows, &table, k, c)
            }).collect();
            let mut lan = Lan::new(members, Dispatch::Queue0, Some(flows.clone()));
            let listener = lan.peer.network.listen(7000, 4).unwrap();
            let [id, other] = [(); 2].map(|()| lan.network(1).connect(SocketAddr::new(PEER.into(), 7000)).unwrap());
            assert!(lan.run(5 * SECOND, |lan| { while lan.peer.network.accept(listener).is_ok() {} [id, other].iter().all(|&id| lan.network(1).connection_info(id).unwrap().state == State::Established) }));
            assert_eq!(write_ok(lan.network(1), id, &vec![4u8; 128 << 10]), 128 << 10);
            (lan, flows, id)
        };
        let (mut lan, flows, _) = build_refused(None);
        // There is pressure, so the connection of member 1 that has more than its share gets nothing. There is room for
        // a connection of member 0, but not for the timestamps that it is configured for.
        let pressure = charged_by(&mut lan) - 1024; drop((lan, flows));
        let set_aside = reserves / 2 + tcp.connection_reserve(0);
        let (mut lan, flows, id) = build_refused(Some(ntcp::BufferMemory { low: pressure / 2, pressure, high: pressure + reserves + 20_000 }));
        let (mem, wake) = (flows.buffer_memory().clone(), WakeFd::new());
        lan.network(1).set_neighbor_wake_fd(wake.clone_fd()).unwrap();
        assert!(matches!(lan.network(1).try_write(id, &vec![5u8; 4096], WriteOptions::default()), Err(Error::WouldBlock(_))));
        lan.step(); drain_events(lan.network(1)); wake.poll_and_reset(0);
        assert!(matches!(lan.network(0).connect(SocketAddr::new(PEER.into(), 7000)), Err(Error::NoMemory)));
        assert!(wake.poll_and_reset(0), "member 1 isn't told");
        assert!(lan.network(0).stack_counters().memory_refused_opens == 1 && mem.buffer_bytes() == lan.network(0).stack_counters().buffer_bytes + lan.network(1).stack_counters().buffer_bytes + set_aside + inboxes(&flows.limits()));
    }
}

#[test]
fn burst_wire_shared_flows_handoff_take_syn_and_redirect() {
    let flows = hash_flows(2, INBOX);
    let neighbors = neighbors_for(2);
    let make_member = |k: usize| {
        let mut cfg = flow_cfg(ADDRESS, PORT_MAC, MEMBER_CONNS);
        cfg.tcp.max_listeners = 4;
        cfg.tcp.connection.adaptive_ack = false;
        cfg.tcp.connection.delayed_ack_us = 0;
        let incoming = Queue::default();
        let outgoing = Queue::default();
        let net = Network::with_shared_flows(
            cfg,
            BurstWire::new(incoming.clone(), outgoing.clone(), 1500),
            SECRET,
            0,
            Some(&neighbors),
            &flows,
            k,
        )
        .unwrap();
        (net, incoming, outgoing)
    };
    let mut members = [make_member(0), make_member(1)];
    let (peer_in, peer_out) = (Queue::default(), Queue::default());
    let mut peer_cfg = flow_cfg(PEER, PEER_MAC, 80);
    peer_cfg.tcp.connection.adaptive_ack = false;
    peer_cfg.tcp.connection.delayed_ack_us = 0;
    let mut peer = Network::new(
        peer_cfg,
        BurstWire::new(peer_in.clone(), peer_out.clone(), 1500),
        [9; 32],
        0,
    )
    .unwrap();

    // Part A: Foreign-flow handoff + take_syn on BurstWire (`drive_rx_burst` -> `deliver_promoted_frame`).
    // Both members listen on `LISTEN`; ALL peer packets land on member 0 (Dispatch::Queue0),
    // arriving in multi-frame bursts so `drive_rx_burst` promotes and routes them via `deliver_ip_frame`.
    let l0 = members[0].0.listen(LISTEN, 64).unwrap();
    let l1 = members[1].0.listen(LISTEN, 64).unwrap();
    // Part B: SYN redirect + `take_syn` on BurstWire. Only member 1 listens on `LISTEN + 1`;
    // peer connects from ports whose hash owner is member 0, so member 0 must redirect the SYNs to member 1.
    let redir_port = LISTEN + 1;
    let l1_redir = members[1].0.listen(redir_port, 64).unwrap();

    let local_listen = SocketAddrV4::new(ADDRESS, LISTEN);
    let local_redir = SocketAddrV4::new(ADDRESS, redir_port);
    let ports_m0 = peer_ports_of(&flows, local_listen, 0, 4);
    let ports_m1 = peer_ports_of(&flows, local_listen, 1, 4);
    let ports_redir: Vec<u16> = (30_000..)
        .filter(|&p| flows.owner(local_redir, SocketAddrV4::new(PEER, p)) == Some(0))
        .take(4)
        .collect();

    let mut clients = Vec::new();
    for (i, &p) in ports_m0.iter().chain(&ports_m1).enumerate() {
        let c = peer
            .connect_from(SocketAddr::new(ADDRESS.into(), LISTEN), Some(p))
            .unwrap();
        clients.push((c, payload(i, 3 * MSS), 0usize, Vec::new()));
    }
    for (i, &p) in ports_redir.iter().enumerate() {
        let c = peer
            .connect_from(SocketAddr::new(ADDRESS.into(), redir_port), Some(p))
            .unwrap();
        clients.push((c, payload(100 + i, 2 * MSS), 0usize, Vec::new()));
    }

    let mut s0_conns: Vec<(ConnId, VecDeque<u8>)> = Vec::new();
    let mut s1_conns: Vec<(ConnId, VecDeque<u8>)> = Vec::new();
    let mut now = 0u64;
    let mut done = false;
    while now < 5 * SECOND {
        for (net, _, out) in &mut members {
            net.drive_step(now, BUDGET);
            for frame in out.drain() {
                peer_in.push(frame);
            }
        }
        peer.drive_step(now, BUDGET);
        // Deliver ALL frames from peer to member 0's BurstWire queue so member 0 receives
        // multi-frame bursts containing own flows, foreign flows (member 1), and redirected SYNs.
        for frame in peer_out.drain() {
            members[0].1.push(frame);
        }
        while let Ok(c) = members[0].0.accept(l0) {
            s0_conns.push((c, VecDeque::new()));
        }
        while let Ok(c) = members[1].0.accept(l1) {
            s1_conns.push((c, VecDeque::new()));
        }
        while let Ok(c) = members[1].0.accept(l1_redir) {
            s1_conns.push((c, VecDeque::new()));
        }
        for (c, q) in &mut s0_conns {
            q.extend(read_all(&mut members[0].0, *c));
            if !q.is_empty() {
                let n = write_all(&mut members[0].0, *c, q.make_contiguous());
                q.drain(..n);
            }
        }
        for (c, q) in &mut s1_conns {
            q.extend(read_all(&mut members[1].0, *c));
            if !q.is_empty() {
                let n = write_all(&mut members[1].0, *c, q.make_contiguous());
                q.drain(..n);
            }
        }
        for (c, data, sent, got) in &mut clients {
            if *sent < data.len() {
                *sent += write_all(&mut peer, *c, &data[*sent..]);
            }
            got.extend(read_all(&mut peer, *c));
        }
        if clients.iter().all(|(_, data, _, got)| got.len() >= data.len()) {
            done = true;
            break;
        }
        now += TICK;
    }
    assert!(done, "BurstWire SharedFlows connections did not complete echo");
    for (i, (_, data, _, got)) in clients.iter().enumerate() {
        assert_eq!(got, data, "BurstWire SharedFlows client {i} payload mismatch");
    }
    assert_eq!(s0_conns.len(), ports_m0.len());
    assert_eq!(s1_conns.len(), ports_m1.len() + ports_redir.len());
    let c0 = members[0].0.stack_counters();
    let c1 = members[1].0.stack_counters();
    assert!(c0.handed_off > 0 && c1.handoffs_received > 0 && c0.handoffs_dropped == 0);
    assert!(c0.redirected >= ports_redir.len() as u64);
    assert_eq!(flows.redirected(0), ports_redir.len());
}

#[cfg(target_os = "linux")]
#[test]
fn burst_wire_shared_flows_oom_handoff_wakes_and_delivers() {
    use crate::common::wake_fd::WakeFd;

    let make_cfg = |local: Ipv4Addr, mac: [u8; 6], conns: usize| {
        let mut c = eth_arp_config(local, mac, None);
        c.tcp.max_connections = conns;
        c.tcp.autocorking = false;
        c.tcp.connection.send_capacity = 65_536;
        c.tcp.connection.send_capacity_min = 4_096;
        c.tcp.connection.receive_capacity = 65_536;
        c.tcp.connection.adaptive_ack = false;
        c.tcp.connection.delayed_ack_us = 0;
        c
    };

    // Include the fast writer’s chunk and arena page. Leave room for the other member above pressure.
    let build_pair = |mem: Option<ntcp::BufferMemory>| {
        let flows = SharedFlows::new(
            hash_ownership(2, TABLE),
            SharedFlowLimits {
                memory_batch_bytes: 1,
                buffer_memory: mem.unwrap_or_else(|| summed_memory(2, &Default::default())),
                ..flow_limits(2, INBOX)
            },
        )
        .unwrap();
        let neighbors = neighbors_for(2);
        let mk = |k| {
            let (rx, tx) = (Queue::default(), Queue::default());
            let net = Network::with_shared_flows(
                make_cfg(ADDRESS, PORT_MAC, MEMBER_CONNS),
                BurstWire::new(rx.clone(), tx.clone(), 1500),
                SECRET,
                0,
                Some(&neighbors),
                &flows,
                k,
            )
            .unwrap();
            (net, rx, tx)
        };
        let members = [mk(0), mk(1)];
        let (peer_rx, peer_tx) = (Queue::default(), Queue::default());
        let peer = Network::new(
            make_cfg(PEER, PEER_MAC, 64),
            BurstWire::new(peer_rx.clone(), peer_tx.clone(), 1500),
            [9; 32],
            0,
        )
        .unwrap();
        (flows, members, (peer, peer_rx, peer_tx))
    };

    let (flows0, mut m0, mut p0) = build_pair(None);
    let lp0 = p0.0.listen(7100, 8).unwrap();
    let c0_probe = m0[0].0.connect(SocketAddr::new(PEER.into(), 7100)).unwrap();
    let c1_probe = m0[1].0.connect(SocketAddr::new(PEER.into(), 7100)).unwrap();
    let mut t = 0u64;
    while t < 2 * SECOND {
        for (net, _, tx) in &mut m0 {
            net.drive_step(t, BUDGET);
            for f in tx.drain() { p0.1.push(f); }
        }
        p0.0.drive_step(t, BUDGET);
        for f in p0.2.drain() { m0[0].1.push(f); }
        while p0.0.accept(lp0).is_ok() {}
        if m0[0].0.connection_info(c0_probe).unwrap().state == State::Established
            && m0[1].0.connection_info(c1_probe).unwrap().state == State::Established
        {
            break;
        }
        t += TICK;
    }
    let base_bytes = flows0.buffer_memory().buffer_bytes();
    drop((m0, p0, flows0));

    let high = base_bytes + 48_000 + 65_536 + ntcp_buffer::ChunkArena::new().growth_bytes();
    let tight = Some(ntcp::BufferMemory {
        low: base_bytes.min(high - 2).max(1),
        pressure: high - 32_768,
        high,
    });
    let (flows, mut members, mut peer) = build_pair(tight);
    let wake0 = WakeFd::new();
    members[0].0.set_neighbor_wake_fd(wake0.clone_fd()).unwrap();
    let lp = peer.0.listen(7100, 8).unwrap();
    let s0 = members[0].0.connect(SocketAddr::new(PEER.into(), 7100)).unwrap();
    let s1 = members[1].0.connect(SocketAddr::new(PEER.into(), 7100)).unwrap();
    let mut peer_conns = Vec::new();
    let mut now = 0u64;
    let step_all = |members: &mut [(Network<BurstWire>, Queue, Queue); 2],
                    peer: &mut (Network<BurstWire>, Queue, Queue),
                    peer_conns: &mut Vec<ConnId>,
                    now: u64| {
        for (net, _, tx) in members.iter_mut() {
            net.drive_step(now, BUDGET);
            for f in tx.drain() { peer.1.push(f); }
        }
        peer.0.drive_step(now, BUDGET);
        for f in peer.2.drain() { members[0].1.push(f); }
        while let Ok(c) = peer.0.accept(lp) { peer_conns.push(c); }
    };
    while now < 2 * SECOND {
        step_all(&mut members, &mut peer, &mut peer_conns, now);
        if members[0].0.connection_info(s0).unwrap().state == State::Established
            && members[1].0.connection_info(s1).unwrap().state == State::Established
            && peer_conns.len() == 2
        {
            break;
        }
        now += TICK;
    }
    let p_s0 = *peer_conns
        .iter()
        .find(|&&c| peer.0.connection_info(c).unwrap().peer == members[0].0.connection_info(s0).unwrap().local)
        .unwrap();

    // Warm member 0's connection onto fast path via one clean round-trip.
    members[0].0.set_nodelay(s0, true).unwrap();
    assert_eq!(write_ok(&mut members[0].0, s0, b"warm"), 4);
    for _ in 0..30 {
        now += TICK;
        step_all(&mut members, &mut peer, &mut peer_conns, now);
        if read_all(&mut peer.0, p_s0) == b"warm" {
            break;
        }
    }
    for _ in 0..20 {
        now += TICK;
        step_all(&mut members, &mut peer, &mut peer_conns, now);
    }

    // Queue 5,792 B of fast-path flights on member 0 (leaving packets held on wire)
    // and fill the remaining send space so member 1 can block the handoff.
    let mut expected = Vec::new();
    for i in 0u8..4 {
        let seg = vec![0x30 + i; 1448];
        expected.extend_from_slice(&seg);
        assert_eq!(members[0].0.write_turn(s0, &seg, true, || now).unwrap().0, seg.len());
    }
    let limit = members[0].0.transport_info(s0).unwrap().send_space - expected.len();
    let unsent = (0..limit).map(|i| ((i * 29 + 7) & 0xff) as u8).collect::<Vec<_>>();
    expected.extend_from_slice(&unsent);
    assert_eq!(write_ok(&mut members[0].0, s0, &unsent), unsent.len());
    // Hold member 0's TX packets in transit so flights stay unacked while OOM hits.
    let held_on_wire = members[0].2.drain();

    // Fill member 1's send buffer under pressure.
    let filler = vec![0xBBu8; 65_536];
    let held_mem = write_all(&mut members[1].0, s1, &filler);
    assert!(held_mem > 0 && held_mem < filler.len(), "held {held_mem} budget {} high {high}, base {base_bytes}", flows.buffer_memory().buffer_bytes());
    // A short write can leave enough room for a handoff by reference. Charge the
    // remainder as a packet in transit until after the holder wakes the sender.
    let shared = flows.buffer_memory();
    let in_transit = shared.take_packet(high - shared.buffer_bytes()).unwrap();
    assert_eq!(shared.buffer_bytes(), high);
    // Trigger cold handoff on member 0 -> OOM blocks handoff (`Err(Error::NoMemory)`).
    let transfer = members[0].0.set_nodelay(s0, true);
    assert!(matches!(transfer, Err(Error::NoMemory)), "transfer {transfer:?} high {high} base {base_bytes} used {} held {held_mem}", flows.buffer_memory().buffer_bytes());
    now += TICK;
    let rep = members[0].0.drive(now, BUDGET).unwrap();
    assert!(!rep.more_work, "OOM-blocked handoff must not busy-poll");
    assert!(
        members[0].0.next_deadline().is_some(),
        "OOM-blocked handoff with unacked/unsent bytes must keep a finite next_deadline"
    );
    wake0.poll_and_reset(0);

    // Member 1 frees shared BufferMemory by aborting its holder connection.
    members[1].0.abort(s1).unwrap();
    let mut woken = false;
    for _ in 0..10 {
        now += TICK;
        members[1].0.drive_step(now, BUDGET);
        members[1].2.clear();
        if wake0.poll_and_reset(0) {
            woken = true;
            break;
        }
    }
    assert!(woken, "freeing memory on sibling member must signal member 0's wake fd");
    assert_eq!(
        members[0].0.next_deadline(),
        Some(members[0].0.now()),
        "woken member must schedule immediate retry drive"
    );

    // Restore the held wire flights and let member 0's woken drive complete handoff + deliver all bytes!
    for f in held_on_wire {
        peer.1.push(f);
    }
    let mut got = Vec::new();
    for _ in 0..400 {
        now += 1_000;
        step_all(&mut members, &mut peer, &mut peer_conns, now);
        got.extend(read_all(&mut peer.0, p_s0));
        if got.len() >= expected.len() {
            break;
        }
    }
    assert_eq!(got, expected, "all unacked + unsent bytes must arrive in order after OOM wakeup");
    // Only the holder's memory paid for the handoff.
    flows.buffer_memory().return_packet(in_transit);
}

/// Member 0 hands member 1 the SYNs of a host that answers no ARP, more than member 1 has places, and
/// then data of another connection. With no place free an older SYN makes room for the next packet, so
/// that a single drive gets to the data.
#[test]
fn handed_over_packets_of_a_host_that_answers_no_arp_do_not_stop_the_others() {
    let (flows, stations) = hash_members(2, INBOX, |c| c.retained_receive_packets = Some(4));
    let mut lan = Lan::new(stations, Dispatch::Queue0, Some(flows.clone()));
    let local = SocketAddrV4::new(ADDRESS, LISTEN);
    let listeners = [0, 1].map(|k| lan.network(k).listen(LISTEN, 4).unwrap());
    let client = open_from(&mut lan, peer_ports_of(&flows, local, 1, 1)[0], 0, 0).connection;
    let mut accepted = None;
    assert!(lan.run(5 * SECOND, |lan| { accepted = lan.network(1).accept(listeners[1]).ok(); accepted.is_some() }));
    let server = accepted.unwrap();
    lan.run_draining(500_000, true);

    let silent = (5_000..).map(|port| SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 77), port)).find(|&from| flows.owner(local, from) == Some(1)).unwrap();
    let now = lan.now;
    // The first SYN opens a connection, whose SYN-ACK is held.
    for syns in [1, 20] {
        lan.queues[0].extend(vec![tcp_eth(silent, local, 1, 0, SYN); syns]);
        if syns != 1 {
            write_ok(&mut lan.peer.network, client, b"data");
            lan.peer.network.drive_step(now, BUDGET);
            let sent = lan.peer.sent();
            lan.queues[0].extend(sent);
        }
        for k in 0..2 { lan.network(k).drive_step(now, BUDGET); }
    }
    let count = lan.network(1).stack_counters();
    assert_eq!((read_all(lan.network(1), server), count.retained_input, count.drops[DropReason::SocketBacklog]), (b"data".to_vec(), 3, 17));
}

/// Every frame arrives at member 0, which hands it to its owner, member 1. With member 1's link still
/// and its only place taken, handed-over packets go on after 4 ms like those of its own device: the
/// connection that isn't blocked is served, the others' packets are dropped once each.
#[test]
fn handed_over_packets_without_a_place_go_on_once_the_link_stands_still() {
    let (flows, stations) = hash_members(2, INBOX, |c| c.retained_receive_packets = Some(1));
    let mut lan = Lan::new(stations, Dispatch::Queue0, Some(flows));
    let listeners = [0, 1].map(|k| lan.network(k).listen(80, 4).unwrap());
    let mut ends = Vec::new();
    while ends.len() < 2 {
        assert!(lan.now < 60 * SECOND, "no two connections of member 1");
        let client = lan.peer.network.connect(SocketAddr::new(ADDRESS.into(), 80)).unwrap();
        let (mut found, limit) = (None, lan.now + 5 * SECOND);
        assert!(lan.run(limit, |lan| {
            for k in 0..2 { if let Ok(id) = lan.network(k).accept(listeners[k]) { found = Some((k, id)); } }
            found.is_some()
        }));
        lan.peer.network.set_nodelay(client, true).unwrap();
        if let Some((1, server)) = found { ends.push((client, server)); }
    }
    lan.run_draining(500_000, true);
    let count = |lan: &mut Lan| { let c = lan.network(1).stack_counters(); (c.handoffs_received, c.drops[DropReason::SocketBacklog], c.discarded) };
    let before = count(&mut lan);

    lan.members[1].as_ref().unwrap().ctrl.set_blocked(true);
    let start = lan.now;
    write_ok(lan.network(1), ends[0].1, b"held");
    lan.network(1).drive_step(start, BUDGET);
    for (i, data) in [(0, b"1"), (0, b"2"), (1, b"f"), (0, b"3")] {
        write_ok(&mut lan.peer.network, ends[i].0, data);
        lan.peer.network.drive_step(start, BUDGET);
    }
    let sent = lan.peer.sent();
    lan.queues[0].extend(sent);
    let mut seen = Vec::new();
    for ms in 0..7 {
        lan.network(0).drive_step(start + ms * MS, BUDGET);
        lan.network(1).drive_step(start + ms * MS, BUDGET);
        let (now, free) = (count(&mut lan), read_all(lan.network(1), ends[1].1));
        seen.push((now.0 - before.0, now.1 - before.1, now.2 - before.2, free));
    }
    assert_eq!(seen[..5], [(); 5].map(|()| (1, 0, 0, vec![])), "one packet retained, the rest left in the inbox");
    assert_eq!(seen[5..], [(4, 2, 2, b"f".to_vec()), (4, 2, 2, vec![])]);

    lan.now = start + 7 * MS;
    lan.members[1].as_ref().unwrap().ctrl.set_blocked(false);
    let (mut at_server, mut at_client, limit) = (Vec::new(), Vec::new(), lan.now + 5 * SECOND);
    lan.run(limit, |lan| {
        at_server.extend(read_all(lan.network(1), ends[0].1));
        at_client.extend(read_all(&mut lan.peer.network, ends[0].0));
        at_server.len() >= 3 && at_client.len() >= 4
    });
    assert_eq!((&at_server[..], &at_client[..]), (&b"123"[..], &b"held"[..]));
}

struct Party { net: Network<BurstWire>, rx: Queue, tx: Queue }
impl Party {
    fn new(make: impl FnOnce(BurstWire) -> Result<Network<BurstWire>>) -> Result<Self> {
        let (rx, tx) = (Queue::default(), Queue::default());
        Ok(Self { net: make(BurstWire::new(rx.clone(), tx.clone(), 1500))?, rx, tx })
    }
}
/// A connection of a member (end 0) with the peer (end 1), and how much each end has sent and received.
struct Pair { member: usize, ends: [Option<ConnId>; 2], live: bool, sent: [usize; 2], got: [usize; 2] }
fn octet(pair: usize, end: usize, at: usize) -> u8 { (at.wrapping_mul(31) ^ (pair * 131 + end * 17) ^ (at >> 8)) as u8 }

/// Members that share a limit beside their stores, with one peer. After each drive their shares are counted again.
struct Sharers {
    members: Vec<Option<Party>>, asleep: Vec<bool>, listeners: Vec<Option<ListenerId>>, peer: Party, peer_listener: ListenerId,
    flows: SharedFlows, table: SharedNeighbors, config: NetworkConfig, dispatch: Dispatch,
    pairs: Vec<Pair>, ports: std::collections::HashMap<(u16, u16), usize>, next_port: u16, now: u64, seed: u64, loss: u64, budget: WorkBudget,
}
impl Sharers {
    fn new(n: usize, limits: SharedFlowLimits, dispatch: Dispatch, config: NetworkConfig) -> Self {
        let flows = SharedFlows::new(hash_ownership(n, TABLE), beside(burst_stores(&config), limits)).unwrap();
        let mut c = config.clone();
        (c.local_address, c.tcp.max_connections, c.tcp.max_buffer_bytes) = (PEER.into(), 256, 1 << 30);
        c.link = Link::Ethernet { local_mac: PEER_MAC, next_hop: EthernetNextHop::Arp { prefix_len: 24, gateway: None } };
        let mut peer = Party::new(|w| Network::new(c, w, [9; 32], 0)).unwrap();
        let peer_listener = peer.net.listen(7000, 64).unwrap();
        let mut all = Self {
            members: (0..n).map(|_| None).collect(), asleep: vec![false; n], listeners: vec![None; n], peer, peer_listener, flows, table: neighbors_for(n), config, dispatch,
            pairs: Vec::new(), ports: Default::default(), next_port: 20_000, now: 0, seed: 1, loss: 0, budget: BUDGET,
        };
        for k in 0..n { all.join(k).unwrap(); }
        all
    }
    fn join(&mut self, k: usize) -> Result<()> {
        let mut member = Party::new(|w| Network::with_shared_flows(self.config.clone(), w, SECRET, self.now, Some(&self.table), &self.flows, k))?;
        self.listeners[k] = Some(member.net.listen(LISTEN, 64)?);
        self.members[k] = Some(member);
        self.check();
        Ok(())
    }
    /// The member goes with all it has, and the peer gives up its ends.
    fn leave(&mut self, k: usize) {
        self.members[k] = None;
        for i in 0..self.pairs.len() { if self.pairs[i].member == k { self.abort(i); } }
        self.check();
    }
    fn memory(&self) -> &ntcp::SharedBufferMemory { self.flows.buffer_memory() }
    /// What counts whatever the connections hold.
    fn stores(&self) -> usize { self.members.iter().flatten().count() * burst_stores(&self.config) + inboxes(&self.flows.limits()) }
    fn check(&self) {
        let shares: usize = self.members.iter().flatten().map(|m| { m.net.assert_charge_balanced(); m.net.buffer_share() }).sum();
        let (count, limit) = (self.memory().buffer_bytes(), self.memory().buffer_memory().high);
        if self.members.len() > 1 { assert_eq!(shares + self.flows.inbox_bytes() + inboxes(&self.flows.limits()), count, "the shares, the inboxes and the group's count"); }
        assert!(count <= limit, "{count} octets held at a limit of {limit}");
    }
    fn random(&mut self, below: usize) -> usize { xorshift(&mut self.seed) as usize % below }
    fn lost(&mut self, frame: &[u8]) -> bool { self.loss != 0 && l3(frame).is_some() && self.random(1000) < self.loss as usize }
    fn step(&mut self) {
        let (mut busy, mut next) = (false, u64::MAX);
        for k in 0..self.members.len() {
            let Some(m) = self.members[k].as_mut().filter(|_| !self.asleep[k]) else { continue };
            busy |= m.net.drive(self.now, self.budget).unwrap().more_work;
            next = next.min(m.net.next_deadline().unwrap_or(u64::MAX));
            drain_events(&mut m.net);
            for frame in m.tx.drain() { busy = true; if !self.lost(&frame) { self.peer.rx.push(frame); } }
            self.check();
        }
        busy |= self.peer.net.drive(self.now, self.budget).unwrap().more_work;
        next = next.min(self.peer.net.next_deadline().unwrap_or(u64::MAX));
        drain_events(&mut self.peer.net);
        for frame in self.peer.tx.drain() {
            busy = true;
            let to = self.dispatch.queue(&frame, self.members.len());
            if self.lost(&frame) { continue; }
            // What a member that has left would get goes to the next one.
            let n = self.members.len();
            if let Some(m) = (to..to + n).find_map(|k| self.members[k % n].as_ref()) { m.rx.push(frame); }
        }
        self.accept();
        self.now = if busy { self.now + TICK } else { next.clamp(self.now + TICK, self.now + 10_000) };
    }
    fn accept(&mut self) {
        for k in 0..self.members.len() {
            let Some(m) = self.members[k].as_mut().filter(|_| !self.asleep[k]) else { continue };
            while let Ok(id) = m.net.accept(self.listeners[k].unwrap()) {
                let port = m.net.connection_info(id).unwrap().peer.port();
                match self.ports.get(&(LISTEN, port)).filter(|&&i| self.pairs[i].live) {
                    Some(&i) => (self.pairs[i].member, self.pairs[i].ends[0]) = (k, Some(id)),
                    None => m.net.abort(id).unwrap(),
                }
            }
        }
        while let Ok(id) = self.peer.net.accept(self.peer_listener) {
            let port = self.peer.net.connection_info(id).unwrap().peer.port();
            match self.ports.get(&(port, 7000)).filter(|&&i| self.pairs[i].live && self.pairs[i].ends[1].is_none()) {
                Some(&i) => self.pairs[i].ends[1] = Some(id),
                None => self.peer.net.abort(id).unwrap(),
            }
        }
    }
    /// The peer opens a connection to the member the hash gives it to, if any member is there.
    fn open_from_peer(&mut self) -> Option<usize> {
        self.next_port += 1;
        let (port, to) = (self.next_port, SocketAddr::new(ADDRESS.into(), LISTEN));
        let member = self.flows.owner(SocketAddrV4::new(ADDRESS, LISTEN), SocketAddrV4::new(PEER, port))?;
        let id = self.peer.net.connect_from(to, Some(port)).unwrap();
        self.ports.insert((LISTEN, port), self.pairs.len());
        self.pairs.push(Pair { member, ends: [None, Some(id)], live: true, sent: [0; 2], got: [0; 2] });
        Some(self.pairs.len() - 1)
    }
    /// A member opens one, if there is room for it.
    fn open_from(&mut self, k: usize) -> Option<usize> {
        let net = &mut self.members[k].as_mut()?.net;
        let id = match net.connect(SocketAddr::new(PEER.into(), 7000)) { Ok(id) => id, Err(Error::NoMemory) => return None, Err(e) => panic!("{e:?}") };
        let port = net.connection_info(id).unwrap().local.port();
        self.ports.insert((port, 7000), self.pairs.len());
        self.pairs.push(Pair { member: k, ends: [Some(id), None], live: true, sent: [0; 2], got: [0; 2] });
        self.check();
        Some(self.pairs.len() - 1)
    }
    fn end(&mut self, i: usize, end: usize) -> Option<(&mut Network<BurstWire>, ConnId)> {
        let pair = &self.pairs[i];
        let net = if end == 1 { &mut self.peer.net } else { &mut self.members[pair.member].as_mut()?.net };
        Some((net, pair.ends[end].filter(|_| pair.live)?))
    }
    fn write(&mut self, i: usize, end: usize, len: usize) -> usize {
        let at = self.pairs[i].sent[end];
        let data: Vec<u8> = (at..at + len).map(|at| octet(i, end, at)).collect();
        let Some((net, id)) = self.end(i, end) else { return 0 };
        let taken = write_all(net, id, &data);
        self.pairs[i].sent[end] += taken;
        self.check();
        taken
    }
    fn read(&mut self, i: usize, end: usize) {
        let Some((net, id)) = self.end(i, end) else { return };
        let info = net.connection_info(id).unwrap();
        if info.reason.is_some() { self.tell(); panic!("pair {i}, end {end} at {}: {info:?}", self.now); }
        let data = read_all(net, id);
        let at = self.pairs[i].got[end];
        assert!(data.iter().enumerate().all(|(n, &b)| b == octet(i, 1 - end, at + n)), "pair {i}, end {end}, from {at}");
        self.pairs[i].got[end] += data.len();
        self.check();
    }
    /// All that was accepted has arrived.
    fn arrived(&self, i: usize) -> bool { let p = &self.pairs[i]; !p.live || p.ends.iter().all(Option::is_some) && p.got == [p.sent[1], p.sent[0]] }
    fn close(&mut self, i: usize, abort: bool) {
        for end in 0..2 {
            if let Some((net, id)) = self.end(i, end) { if abort { net.abort(id).unwrap(); } else { net.close(id).unwrap(); } }
        }
        self.pairs[i].live = false;
        self.check();
    }
    fn abort(&mut self, i: usize) { self.close(i, true) }
    /// Runs until `done`, which gets one call after each step. Nobody stands still for `limit`.
    fn until(&mut self, limit: u64, what: &str, mut done: impl FnMut(&mut Self) -> bool) {
        let end = self.now + limit;
        loop {
            self.step();
            if done(self) { return; }
            if self.now >= end {
                self.tell();
                panic!("{what}: stood still, {} of {:?} used", self.memory().buffer_bytes(), self.memory().buffer_memory());
            }
        }
    }
    fn tell(&self) {
                for (i, p) in self.pairs.iter().enumerate().filter(|(i, _)| !self.arrived(*i)) {
                    eprintln!("pair {i} of member {}: ends {:?}, sent {:?}, got {:?}", p.member, p.ends.map(|e| e.is_some()), p.sent, p.got);
                    for end in 0..2 { let net = if end == 1 { &self.peer.net } else if let Some(m) = &self.members[p.member] { &m.net } else { continue }; if let Some(id) = p.ends[end] { eprintln!("  end {end}: {:?}", net.transport_info(id)); } }
                }
                for (k, m) in self.members.iter().enumerate() { if let Some(m) = m { eprintln!("member {k}: share {}, {:?}", m.net.buffer_share(), m.net.stack_counters()); } }
    }
    /// Both ends of `pairs` send `len` octets, and read all that comes.
    fn exchange(&mut self, pairs: &[usize], len: usize, limit: u64, what: &str) {
        let goal: Vec<[usize; 2]> = pairs.iter().map(|&i| self.pairs[i].sent.map(|s| s + len)).collect();
        self.until(limit, what, |all| {
            for (&i, goal) in pairs.iter().zip(&goal) {
                for end in 0..2 {
                    let left = goal[end] - all.pairs[i].sent[end];
                    if left != 0 { all.write(i, end, left); }
                    all.read(i, end);
                }
            }
            pairs.iter().zip(&goal).all(|(&i, goal)| all.pairs[i].sent == *goal && all.arrived(i))
        });
    }
    fn connect_all(&mut self, pairs: &[usize]) {
        self.until(100 * SECOND, "opens", |all| pairs.iter().all(|&i| all.arrived(i)));
    }
}
fn sharing(members: usize, high: usize, pressure: usize, batch: usize) -> SharedFlowLimits {
    SharedFlowLimits { memory_batch_bytes: batch, buffer_memory: ntcp::BufferMemory { low: pressure / 2, pressure, high }, ..flow_limits(members, 64) }
}
fn burst_stores(c: &NetworkConfig) -> usize { stores(c, &BurstWire::new(Queue::default(), Queue::default(), 1500)) }
/// What a Network of this group holds and sets aside beside its stores with `n` connections that have no data.
fn at_rest(c: &NetworkConfig, n: usize) -> usize { c.buffer_budget(n, &BurstWire::new(Queue::default(), Queue::default(), 1500)).unwrap() - burst_stores(c) }

#[cfg(target_os = "linux")]
#[test]
fn a_small_return_wakes_a_member_waiting_only_for_handoff() {
    use crate::common::wake_fd::WakeFd;

    let setup = |batch| {
        let mut c = flow_cfg(ADDRESS, PORT_MAC, MEMBER_CONNS);
        c.tcp.autocorking = false;
        c.tcp.connection.adaptive_ack = false;
        c.tcp.connection.delayed_ack_us = 0;
        let high = 2 * at_rest(&c, 1) + (1 << 20);
        let mut all = Sharers::new(2, sharing(2, high, high, batch), Dispatch::rss(2), c);
        let first = all.open_from(0).unwrap();
        let other = all.open_from(1).unwrap();
        all.connect_all(&[first, other]);
        let (a, id) = all.end(first, 0).unwrap();
        a.set_nodelay(id, true).unwrap();
        all.exchange(&[first], 4, SECOND, "warm up");
        for _ in 0..3 { all.step(); }
        let now = all.now;
        let memory = all.memory().clone();
        let wake = WakeFd::new();
        let (a, id) = all.end(first, 0).unwrap();
        a.set_neighbor_wake_fd(wake.clone_fd()).unwrap();
        assert_eq!(a.write_turn(id, &[7; 1448], true, || now).unwrap().0, 1448);
        // Leave the flight unacknowledged and charge all common room to a packet in transit.
        let held = memory.take_packet(memory.buffer_memory().high - memory.buffer_bytes()).unwrap();
        assert!(matches!(a.set_nodelay(id, true), Err(Error::NoMemory)));
        assert!(!a.drive(now, BUDGET).unwrap().more_work);
        assert!(a.next_deadline().unwrap() > now);
        wake.poll_and_reset(0);
        assert!(!memory.memory_pressure() && !memory.waiting(0) && !memory.waiting(1));
        assert!(memory.handoff_waiting(0));
        (all, first, other, wake, held)
    };
    for batch in [1, 4096] {
        let (mut all, first, other, wake, held) = setup(batch);
        let now = all.now;
        let memory = all.memory().clone();
        let (b, id) = all.end(other, 0).unwrap();
        let before = (b.stack_counters().buffer_bytes, b.buffer_share());
        b.abort(id).unwrap();
        b.drive_step(now, BUDGET);
        let freed = before.0 - b.stack_counters().buffer_bytes;
        let returned = before.1 - b.buffer_share();
        assert!(freed > 0 && freed < 4096 && !memory.memory_pressure());
        assert!(wake.poll_and_reset(0), "batch {batch}, freed {freed}, returned {returned}");
        assert!(returned >= freed);
        let (a, id) = all.end(first, 0).unwrap();
        assert_eq!(a.next_deadline(), Some(now));
        // The wake is consumed once, even though this return alone cannot pay for the flight.
        a.drive_step(now + TICK, BUDGET);
        assert!(a.next_deadline().unwrap() > a.now() && memory.handoff_waiting(0));
        memory.return_packet(held);
        a.drive_step(now + 2 * TICK, BUDGET);
        a.set_nodelay(id, true).unwrap();
        assert!(!memory.handoff_waiting(0));
        all.check();

        let (mut all, first, _, _, held) = setup(batch);
        let (a, id) = all.end(first, 0).unwrap();
        a.close(id).unwrap();
        assert!(all.memory().handoff_waiting(0));
        all.end(first, 0).unwrap().0.abort(id).unwrap();
        assert!(!all.memory().handoff_waiting(0));
        all.memory().return_packet(held);
        all.check();

        let (mut all, _, _, _, held) = setup(batch);
        all.memory().return_packet(held);
        all.leave(0);
        all.join(0).unwrap();
        assert!(!all.memory().handoff_waiting(0) && !all.memory().waiting(0));
    }
}

/// With the sum of what the members need each can open all of its connections: at once if nobody takes room in advance,
/// and otherwise after the others were driven.
#[test]
fn the_sum_of_what_the_members_need_is_enough_for_a_group() {
    const EACH: usize = 40;
    for batch in [0, 1 << 20] {
        let mut config = flow_cfg(ADDRESS, PORT_MAC, MEMBER_CONNS);
        config.tcp.max_buffer_bytes = at_rest(&config, EACH);
        let buffer_memory = summed_memory(2, &config.tcp);
        let mut all = Sharers::new(2, SharedFlowLimits { memory_batch_bytes: batch, buffer_memory, ..flow_limits(2, 64) }, Dispatch::rss(2), config);
        let open = |all: &mut Sharers, opened: &mut [usize; 2]| for k in 0..2 { while opened[k] < EACH && all.open_from(k).is_some() { opened[k] += 1; } };
        let mut opened = [0; 2];
        open(&mut all, &mut opened);
        assert!(batch != 0 || opened == [EACH; 2], "{opened:?} opened at once");
        for _ in 0..30 { all.step(); open(&mut all, &mut opened); }
        assert_eq!(opened, [EACH; 2], "batch {batch}");
    }
}

#[test]
fn random_runs_of_members_that_share_a_small_limit_1() { share_a_small_limit(0); }
#[test]
fn random_runs_of_members_that_share_a_small_limit_2() { share_a_small_limit(1); }
#[test]
fn random_runs_of_members_that_share_a_small_limit_3() { share_a_small_limit(2); }
#[test]
fn random_runs_of_members_that_share_a_small_limit_4() { share_a_small_limit(3); }

/// Runs every fourth seed.
fn share_a_small_limit(quarter: u64) {
    const MEMBERS: usize = 4;
    const PAIRS: usize = 12;
    let mut config = flow_cfg(ADDRESS, PORT_MAC, MEMBER_CONNS);
    let receive = config.tcp.connection.receive_capacity;
    let (mut full, mut handed, mut left, mut refused, mut opened) = (0, 0, 0, 0, 0);
    // NTCP_SEEDS=1-2000 for a long run.
    let seeds = std::env::var("NTCP_SEEDS").unwrap_or("1-100".into());
    let (first, last) = seeds.split_once('-').unwrap();
    for seed in (first.parse().unwrap()..=last.parse::<u64>().unwrap()).filter(|seed| seed % 4 == quarter) {
        eprintln!("seed {seed}");
        let mut seeds = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let batch = [1, 700, 3_000][xorshift(&mut seeds) as usize % 3];
        // Windows that close, so that a connection waits for memory with nothing in flight.
        config.tcp.connection.receive_capacity = [receive, 4_000][xorshift(&mut seeds) as usize % 2];
        // Reserves, batches and a few segments or chunks.
        let more = [3 * 2_560, 40_000, 150_000][xorshift(&mut seeds) as usize % 3];
        let high = MEMBERS * at_rest(&config, 1) + (PAIRS - MEMBERS) * (at_rest(&config, 2) - at_rest(&config, 1)) + MEMBERS * batch + more;
        let pressure = if seed % 2 == 0 { high } else { high / 3 * 2 };
        let dispatch = if seed % 3 == 0 { Dispatch::Scatter(seeds) } else { Dispatch::rss(MEMBERS) };
        let mut all = Sharers::new(MEMBERS, sharing(MEMBERS, high, pressure, batch), dispatch, config.clone());
        (all.seed, all.loss) = (seeds | 1, 30);
        for _ in 0..300 {
            let live: Vec<usize> = (0..all.pairs.len()).filter(|&i| all.pairs[i].live).collect();
            let (what, k, end) = (all.random(64), all.random(MEMBERS), all.random(2));
            let some = if live.is_empty() { None } else { Some(live[all.random(live.len())]) };
            match what {
                0..=5 if live.len() < PAIRS => { all.open_from_peer(); }
                6..=11 if live.len() < PAIRS => { all.open_from(k); }
                12..=25 => if let Some(i) = some { let len = 1 + all.random(8_000); all.write(i, end, len); },
                // Many of a member write before it drives again.
                26..=35 => for i in live {
                    let len = 1 + all.random(40_000);
                    if all.pairs[i].member == k { all.write(i, 0, len); }
                },
                36..=55 => if let Some(i) = some { all.read(i, end); },
                56..=57 => if let Some(i) = some { let abort = !all.arrived(i); all.close(i, abort); },
                58 if all.members[k].is_some() => { all.leave(k); left += 1; }
                // There may be no room for it now.
                59..=61 if all.members[k].is_none() => if !matches!(all.join(k), Err(Error::LimitTooSmall { .. })) { assert!(all.members[k].is_some()); },
                _ => {}
            }
            all.step();
        }
        full += all.members.iter().flatten().map(|m| m.net.stack_counters().memory_refused_growths).sum::<u64>();
        handed += all.members.iter().flatten().map(|m| m.net.stack_counters().handed_off).sum::<u64>();
        // Now all read. Whatever was accepted arrives, and everybody can go on. Only an open or a join can be refused
        // for longer: the lists that connections keep without data are more than the limit has room for besides.
        all.loss = 0;
        let end = all.now + 3 * SECOND;
        while all.now < end { for i in 0..all.pairs.len() { all.read(i, 0); all.read(i, 1); } all.step(); }
        for i in 0..all.pairs.len() { if all.pairs[i].ends.iter().any(Option::is_none) && all.pairs[i].live { all.abort(i); refused += 1; } }
        let live: Vec<usize> = (0..all.pairs.len()).filter(|&i| all.pairs[i].live).collect();
        opened += live.len();
        all.until(400 * SECOND, "the rest", |all| { for &i in &live { all.read(i, 0); all.read(i, 1); } live.iter().all(|&i| all.arrived(i)) });
        all.exchange(&live, 5_000, 400 * SECOND, "once more");
        // Without them there is room for everybody again.
        for &i in &live { all.abort(i); }
        let end = all.now + SECOND;
        while all.now < end { all.step(); }
        for k in 0..MEMBERS { if all.members[k].is_none() { all.join(k).unwrap(); } }
        let new: Vec<usize> = (0..MEMBERS).map(|k| all.open_from(k).unwrap()).collect();
        all.connect_all(&new);
        all.exchange(&new, 5_000, 400 * SECOND, "all members");
        for k in 0..MEMBERS { all.leave(k); }
        assert_eq!((all.memory().buffer_bytes() - all.stores(), all.memory().connections()), (0, 0));
    }
    eprintln!("growths refused {full}, handed over {handed}, left {left}, opens refused {refused}, open {opened}");
    assert!(full != 0 && handed != 0 && left != 0 && opened > 4 * refused);
}

/// Three members. Member 0 fills the whole limit for peers that don't read, and sleeps from then on. The packets of
/// member 2 come through member 1. Returns the others' connections.
fn one_sleeps_on_all_the_room(loss: u64) -> (Sharers, Vec<usize>) {
    let mut config = flow_cfg(ADDRESS, PORT_MAC, MEMBER_CONNS);
    (config.tcp.connection.send_capacity, config.tcp.connection.receive_capacity) = (1 << 20, 1 << 18);
    let through = Dispatch::Rss { key: DEFAULT_FLOW_KEY.to_vec(), reta: round_robin(3, TABLE).into_iter().map(|k| k.min(1)).collect() };
    let mut all = Sharers::new(3, sharing(3, 2 << 20, 2 << 20, 1 << 20), through, config);
    let hoard: Vec<usize> = (0..6).map(|_| all.open_from(0).unwrap()).collect();
    let mut others: Vec<usize> = (0..8).map(|i| all.open_from(1 + i % 2).unwrap()).collect();
    while others.len() < 12 {
        let i = all.open_from_peer().unwrap();
        if all.pairs[i].member == 0 { all.abort(i); } else { others.push(i); }
    }
    let (first, second) = (hoard.clone(), others.clone());
    all.connect_all(&first); all.connect_all(&second);
    all.exchange(&others, 3_000, 100 * SECOND, "before");
    // Under pressure a buffer that nobody has set gets smaller.
    for &i in &hoard { let (net, id) = all.end(i, 0).unwrap(); net.set_send_buffer(id, 1 << 20).unwrap(); }
    for round in 0..200 {
        for &i in &hoard { while all.write(i, 0, if round < 199 { 100_000 } else { 100 }) != 0 {} }
        if round < 199 { all.step(); }
    }
    if !all.memory().waiting(0) { all.tell(); panic!("{} of {:?}", all.memory().buffer_bytes(), all.memory().buffer_memory()); }
    all.asleep[0] = true;
    all.loss = loss;
    (all, others)
}

#[test]
fn connections_go_on_while_a_sleeping_member_holds_all_the_room() {
    let (mut all, others) = one_sleeps_on_all_the_room(20);
    let (limit, held) = (all.memory().buffer_memory().high, all.members[0].as_ref().unwrap().net.buffer_share());
    let left = limit - all.memory().buffer_bytes();
    assert!(held - burst_stores(&all.config) > (limit - all.stores()) / 4 * 3 && left < 1_448, "{held} of {limit}, {left} left");
    // Bulk both ways, and then questions with answers.
    all.exchange(&others, 100_000, 100 * SECOND, "bulk");
    eprintln!("the bulk took {} us", all.now);
    for _ in 0..20 { all.exchange(&others, 300, 100 * SECOND, "replies"); }
    let counters: Vec<_> = all.members.iter().flatten().map(|m| m.net.stack_counters()).collect();
    assert!(counters[1].handed_off != 0 && counters[2].handoffs_received != 0 && counters[1].retransmitted_segments != 0 && counters[2].retransmitted_segments != 0);
    assert_eq!(all.members[0].as_ref().unwrap().net.buffer_share(), held);
}

#[test]
fn one_member_of_eight_writes_much_while_the_others_hold_an_octet() {
    let mut config = flow_cfg(ADDRESS, PORT_MAC, MEMBER_CONNS);
    config.tcp.connection.send_capacity = 8 << 20;
    let mut all = Sharers::new(8, sharing(8, 8 << 20, 8 << 20, 1 << 20), Dispatch::rss(8), config);
    let pairs: Vec<usize> = (0..8).map(|k| all.open_from(k).unwrap()).collect();
    all.connect_all(&pairs);
    for &i in &pairs { assert_eq!(all.write(i, 0, 1), 1); }
    assert_eq!(all.write(pairs[0], 0, 6 << 20), 6 << 20);
}

#[test]
fn buffers_in_a_group_grow_as_those_of_a_network_alone() {
    let grown = |members: usize| {
        let mut config = NetworkConfig::new(ADDRESS.into(), 1500, 256 << 20);
        config.link = Link::Ethernet { local_mac: PORT_MAC, next_hop: EthernetNextHop::Arp { prefix_len: 24, gateway: None } };
        config.tcp.max_connections = MEMBER_CONNS;
        // A group of one keeps what a Network without a group does.
        let mut all = Sharers::new(members, sharing(members, 64 << 20, 48 << 20, 1 << 20), Dispatch::Queue0, config);
        let one = all.open_from(0).unwrap();
        if members > 1 { let idle = all.open_from(1).unwrap(); all.connect_all(&[idle]); }
        all.connect_all(&[one]);
        all.budget = WorkBudget::new(1024, 1024, 1024, 1024);
        let mut sizes = Vec::new();
        for _ in 0..4 {
            all.exchange(&[one], 1_500_000, 100 * SECOND, "growth");
            let (net, id) = all.end(one, 0).unwrap();
            let info = net.transport_info(id).unwrap();
            sizes.push((info.send_capacity, info.receive_capacity));
        }
        assert!(all.memory().buffer_bytes() - all.stores() < (64 << 20) / 10);
        sizes
    };
    let (alone, shared) = (grown(1), grown(2));
    assert!(alone[3].0 > alone[0].0 && alone[3].1 > alone[0].1, "{alone:?} didn't grow");
    assert_eq!(shared, alone);
}

#[test]
fn a_full_group_builds_no_member() {
    let mut config = flow_cfg(ADDRESS, PORT_MAC, MEMBER_CONNS);
    // One connection can fill the room for another member's stores, too.
    config.tcp.connection.send_capacity = 1 << 24;
    let high = 2 * at_rest(&config, 0) + (at_rest(&config, 1) - at_rest(&config, 0)) + 30_000;
    let mut all = Sharers::new(2, sharing(2, high, high, 1), Dispatch::rss(2), config);
    all.leave(1);
    let one = all.open_from(0).unwrap();
    all.connect_all(&[one]);
    while all.write(one, 0, 1_000) != 0 {}
    let before = all.memory().buffer_bytes();
    let limit = all.memory().buffer_memory().high;
    assert!(limit - before < at_rest(&all.config, 0), "{before} of {limit}");
    assert!(matches!(all.join(1), Err(Error::LimitTooSmall { limit: l, needed }) if l == limit && needed > limit));
    assert_eq!((all.memory().buffer_bytes(), all.memory().connections()), (before, 1));
    // Its place is free, for as soon as there is room.
    all.exchange(&[one], 0, SECOND, "drained");
    for _ in 0..50 { all.step(); }
    all.join(1).unwrap();
    let two = all.open_from(1).unwrap();
    all.exchange(&[two, one], 50_000, 100 * SECOND, "both");
    all.leave(0); all.leave(1);
    assert_eq!((all.memory().buffer_bytes() - all.stores(), all.memory().connections()), (0, 0));
}

#[test]
fn pressure_ends_when_others_give_back() {
    let mut config = flow_cfg(ADDRESS, PORT_MAC, MEMBER_CONNS);
    config.tcp.connection.send_capacity = 1 << 20;
    let mut all = Sharers::new(2, sharing(2, 1 << 20, 1 << 20, 1 << 20), Dispatch::rss(2), config);
    let pairs = [all.open_from(0).unwrap(), all.open_from(1).unwrap()];
    all.connect_all(&pairs);
    assert_eq!(all.write(pairs[0], 0, 700_000), 700_000);
    // A refused write is pressure for the group, even with a threshold that can't be passed.
    while all.write(pairs[1], 0, 100_000) != 0 {}
    assert!(all.memory().memory_pressure() && all.memory().waiting(1));
    // Member 1 isn't driven any more. What member 0 gets rid of ends the pressure for it, too.
    all.asleep[1] = true;
    all.exchange(&pairs[..1], 0, 100 * SECOND, "one empties");
    let net = &mut all.members[1].as_mut().unwrap().net;
    assert!(!net.stack_counters().memory_pressure && !all.memory().memory_pressure());
    all.asleep[1] = false;
    all.exchange(&pairs[1..], 100_000, 100 * SECOND, "the other goes on");
}
