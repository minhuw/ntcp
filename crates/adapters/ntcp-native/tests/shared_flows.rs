mod common;

use common::*;
use ntcp_io::PacketLayer;
use ntcp_native::*;
use std::{
    collections::{HashSet, VecDeque},
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    ops::RangeInclusive,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

const TICK: u64 = 100;
const IDLE: u64 = 10_000;
const PORT_MAC: [u8; 6] = MAC_A;
const PEER_MAC: [u8; 6] = MAC_B;
const ROUTER_MAC: [u8; 6] = [2, 0, 0, 0, 0, 0xfe];
const ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const PEER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 100);
const ROUTER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 254);
const LISTEN: u16 = 80;
const MSS: usize = 1460;
const MEMBER_CONNECTIONS: usize = 64;
const PEER_CONNECTIONS: usize = 80;
const TABLE: usize = 128;
const INBOX: usize = 256;
const SECRET: [u8; 32] = [7; 32];
const TAG: u16 = 0xc000;
const ROUTER_MTU: usize = 1200;

const MICROSOFT_KEY: [u8; 40] = [
    0x6d, 0x5a, 0x56, 0xda, 0x25, 0x5b, 0x0e, 0xc2, 0x41, 0x67, 0x25, 0x3d, 0x43, 0xa3, 0x8f, 0xb0,
    0xd0, 0xca, 0x2b, 0xcb, 0xae, 0x7b, 0x30, 0xb4, 0x77, 0xcb, 0x2d, 0xa3, 0x80, 0x30, 0xf2, 0x0c,
    0x6a, 0x42, 0xb7, 0x3b, 0xbe, 0xac, 0x01, 0xfa,
];

fn member_ip(k: usize) -> Ipv4Addr { Ipv4Addr::new(10, 0, 0, 1 + k as u8) }

fn flow_cfg(local: Ipv4Addr, mac: [u8; 6], connections: usize) -> NetworkConfig {
    let mut c = eth_arp_config(local, mac, None);
    c.tcp.max_connections = connections;
    c.tcp.connection.send_capacity = 16384;
    c.tcp.connection.receive_capacity = 16384;
    c
}

fn neighbors_for(members: usize) -> SharedNeighbors {
    SharedNeighbors::new(
        PORT_MAC,
        SECOND,
        SharedNeighborLimits { members, entries: 8, held: members * (MEMBER_CONNECTIONS + 1), replies: 4 },
    ).unwrap()
}

fn round_robin(members: usize, len: usize) -> Vec<usize> { (0..len).map(|i| i % members).collect() }

fn flow_limits(members: usize, inbox_packets: usize) -> SharedFlowLimits {
    SharedFlowLimits { members, inbox_packets, packet_bytes: 1500, redirected_flows: MEMBER_CONNECTIONS, ..SharedFlowLimits::default() }
}

fn hash_flows(members: usize, inbox_packets: usize) -> SharedFlows {
    let o = FlowOwnership::Hash { key: DEFAULT_FLOW_KEY.to_vec(), table: round_robin(members, TABLE) };
    SharedFlows::new(o, flow_limits(members, inbox_packets)).unwrap()
}

fn tagged_flows(members: usize) -> SharedFlows {
    let o = FlowOwnership::TaggedPorts { key: DEFAULT_FLOW_KEY.to_vec(), table: round_robin(members, TABLE), prefix: TAG, prefix_mask: TAG };
    SharedFlows::new(o, flow_limits(members, INBOX)).unwrap()
}

fn by_address_flows(n: usize) -> SharedFlows { SharedFlows::new(FlowOwnership::ByAddress, flow_limits(n, INBOX)).unwrap() }

fn join_station(flows: &SharedFlows, neighbors: &SharedNeighbors, k: usize, cfg: NetworkConfig) -> Station {
    Station::build(PacketLayer::Ethernet, |w| Network::with_shared_flows(cfg, w, SECRET, 0, Some(neighbors), flows, k)).unwrap()
}

fn members_for(flows: &SharedFlows, n: usize, adjust: impl Fn(&mut NetworkConfig)) -> Vec<Station> {
    let table = neighbors_for(n);
    (0..n).map(|k| { let mut c = flow_cfg(ADDRESS, PORT_MAC, MEMBER_CONNECTIONS); adjust(&mut c); join_station(flows, &table, k, c) }).collect()
}

fn hash_members(n: usize, inbox: usize, adjust: impl Fn(&mut NetworkConfig)) -> (SharedFlows, Vec<Station>) {
    let flows = hash_flows(n, inbox);
    let stations = members_for(&flows, n, adjust);
    (flows, stations)
}

fn tagged_members(n: usize, adjust: impl Fn(&mut NetworkConfig)) -> (SharedFlows, Vec<Station>) {
    let flows = tagged_flows(n);
    let stations = members_for(&flows, n, adjust);
    (flows, stations)
}

fn peer_station() -> Station {
    Station::build(PacketLayer::Ethernet, |w| Network::new(flow_cfg(PEER, PEER_MAC, PEER_CONNECTIONS), w, [9; 32], 0)).unwrap()
}

fn v4(addr: SocketAddr) -> SocketAddrV4 { match addr { SocketAddr::V4(a) => a, SocketAddr::V6(_) => panic!("{addr}") } }
fn with_pmtud(c: &mut NetworkConfig) { c.tcp.connection.pmtud = Some(ntcp::PmtudConfig::new(1500)); }
fn tagged_port(k: usize) -> u16 { 0xd000 | k as u16 }

// ---------------------------------------------------------------------------
// NIC dispatcher, router & LAN harness
// ---------------------------------------------------------------------------

fn toeplitz(key: &[u8], input: &[u8]) -> u32 {
    let bit = |bytes: &[u8], i: usize| bytes[i / 8] >> (7 - i % 8) & 1;
    (0..input.len() * 8)
        .filter(|&i| bit(input, i) == 1)
        .map(|i| (0..32).fold(0u32, |w, j| w << 1 | u32::from(bit(key, i + j))))
        .fold(0, |h, w| h ^ w)
}

#[derive(Clone, Debug)]
enum Dispatch {
    Queue0,
    Rss { key: Vec<u8>, reta: Vec<usize> },
    Scatter(u64),
    ByDestination(Vec<Ipv4Addr>),
    Rules(Vec<(u16, u16)>, Box<Dispatch>),
}

impl Dispatch {
    fn rss(members: usize) -> Self {
        Self::Rss {
            key: DEFAULT_FLOW_KEY.to_vec(),
            reta: round_robin(members, TABLE),
        }
    }

    fn port_rules(flows: &SharedFlows) -> Self {
        let m = flows.limits().members;
        let rules = (0..m).map(|k| flows.port_rule(k).unwrap()).collect();
        Self::Rules(rules, Box::new(Self::rss(m)))
    }

    fn queue(&mut self, frame: &[u8], queues: usize) -> usize {
        match self {
            Self::Queue0 => 0,
            Self::Rss { key, reta } => l3(frame).map_or(0, |ip| {
                let mut input = ip[12..20].to_vec();
                if let Some(ports) = tcp_port_bytes(ip) {
                    input.extend(ports);
                }
                reta[toeplitz(key, &input) as usize & (reta.len() - 1)]
            }),
            Self::Scatter(state) => {
                *state ^= *state << 13;
                *state ^= *state >> 7;
                *state ^= *state << 17;
                (*state % queues as u64) as usize
            }
            Self::ByDestination(addrs) => l3(frame)
                .and_then(|ip| addrs.iter().position(|&a| a == dst_ip(ip)))
                .unwrap_or(0),
            Self::Rules(rules, rss) => l3(frame)
                .and_then(port_pair)
                .and_then(|(_, p)| rules.iter().position(|&(v, mask)| p & mask == v))
                .unwrap_or_else(|| rss.queue(frame, queues)),
        }
    }
}

fn l3(frame: &[u8]) -> Option<&[u8]> {
    if frame.len() < 34 || frame[12..14] != [0x08, 0x00] { return None; }
    let ip = &frame[14..];
    ip.get(..usize::from(u16::from_be_bytes([ip[2], ip[3]])))
}
fn src_ip(ip: &[u8]) -> Ipv4Addr { Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]) }
fn dst_ip(ip: &[u8]) -> Ipv4Addr { Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]) }
fn is_fragment(ip: &[u8]) -> bool { u16::from_be_bytes([ip[6], ip[7]]) & 0x3fff != 0 }
fn tcp_port_bytes(ip: &[u8]) -> Option<&[u8]> {
    if ip[9] != 6 || is_fragment(ip) { return None; }
    let h = ip_header_len(ip);
    ip.get(h..h + 4)
}
fn port_pair(ip: &[u8]) -> Option<(u16, u16)> {
    tcp_port_bytes(ip).map(|p| (u16::from_be_bytes([p[0], p[1]]), u16::from_be_bytes([p[2], p[3]])))
}
fn is_reset(ip: &[u8]) -> bool { tcp_port_bytes(ip).is_some() && ip.get(ip_header_len(ip) + 13).is_some_and(|f| f & RST != 0) }
fn seq_of(ip: &[u8]) -> u32 { u32::from_be_bytes(tcp_slice(ip)[4..8].try_into().unwrap()) }
fn ack_of(ip: &[u8]) -> u32 { u32::from_be_bytes(tcp_slice(ip)[8..12].try_into().unwrap()) }
fn ipv4_eth(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, data: &[u8]) -> Vec<u8> { eth_frame(PORT_MAC, ROUTER_MAC, 0x0800, &ipv4(src, dst, proto, data)) }
fn tcp_eth(from: SocketAddrV4, to: SocketAddrV4, seq: u32, ack: u32, flags: u8) -> Vec<u8> {
    eth_frame(PORT_MAC, ROUTER_MAC, 0x0800, &tcp_packet(IpAddr::V4(*from.ip()), IpAddr::V4(*to.ip()), from.port(), to.port(), seq, ack, flags, &[]))
}

fn with_ipv4_options(frame: &[u8], options: &[u8]) -> Vec<u8> {
    let ip = l3(frame).unwrap();
    let h = ip_header_len(ip);
    let mut pkt = ip[..h].to_vec();
    pkt.extend(options);
    pkt[0] = 0x40 | (pkt.len() / 4) as u8;
    pkt[2..4].copy_from_slice(&((ip.len() + options.len()) as u16).to_be_bytes());
    pkt[10..12].fill(0);
    let sum = checksum(&pkt);
    pkt[10..12].copy_from_slice(&sum.to_be_bytes());
    let mut out = frame[..14].to_vec();
    out.extend(pkt);
    out.extend(&ip[h..]);
    out
}

fn router_icmp(invoking: &[u8], code: u8, mtu: usize) -> Vec<u8> {
    let quote = &invoking[..(ip_header_len(invoking) + 8).min(invoking.len())];
    let mut rest = [0; 4];
    rest[2..4].copy_from_slice(&(mtu as u16).to_be_bytes());
    ipv4_eth(ROUTER, src_ip(invoking), 1, &icmp4_msg(3, code, rest, quote))
}

fn fragment_eth(frame: &[u8], limit: usize, id: u16) -> Vec<Vec<u8>> {
    let Some(ip) = l3(frame).filter(|ip| ip.len() > limit && !is_fragment(ip)) else {
        return vec![frame.to_vec()];
    };
    fragment_ip(ip, limit, u32::from(id))
        .into_iter()
        .map(|piece| {
            let mut out = frame[..14].to_vec();
            out.extend(piece);
            out
        })
        .collect()
}

type Tap = Box<dyn FnMut(Option<usize>, &[u8]) -> bool>;
type WireLog = Arc<Mutex<Vec<(Option<usize>, Vec<u8>, bool)>>>;

#[derive(Default)]
struct Router {
    fragment: Option<usize>,
    next_id: u16,
    mtu: Option<usize>,
    misdeliver_icmp: bool,
    unreachable: Option<u8>,
    drops: Vec<(u64, u16)>,
    options: Option<Vec<u8>>,
    optioned: usize,
    tap: Option<Tap>,
}

struct Lan {
    members: Vec<Option<Station>>,
    queues: Vec<Queue>,
    peer: Station,
    dispatch: Dispatch,
    router: Router,
    flows: Option<SharedFlows>,
    now: u64,
    resets: Vec<usize>,
    peer_resets: usize,
    segments: Vec<usize>,
    reset_log: Vec<(usize, Vec<u8>)>,
}

impl Lan {
    fn new(members: Vec<Station>, dispatch: Dispatch, flows: Option<SharedFlows>) -> Self {
        Self {
            queues: members.iter().map(|m| m.incoming.clone()).collect(),
            resets: vec![0; members.len()],
            segments: vec![0; members.len()],
            reset_log: Vec::new(),
            members: members.into_iter().map(Some).collect(),
            peer: peer_station(),
            dispatch,
            router: Router::default(),
            flows,
            now: 0,
            peer_resets: 0,
        }
    }

    fn network(&mut self, k: usize) -> &mut Network<Wire> {
        &mut self.members[k].as_mut().expect("present member").network
    }

    fn step(&mut self) {
        let (mut busy, mut next) = (false, u64::MAX);
        for k in 0..self.members.len() {
            let Some(m) = &mut self.members[k] else { continue };
            let rep = m.network.drive(self.now, BUDGET).unwrap();
            busy |= rep.more_work;
            next = next.min(m.network.next_deadline().unwrap_or(u64::MAX));
            let sent = m.sent();
            busy |= !sent.is_empty();
            for frame in sent {
                self.toward_peer(k, frame);
            }
        }
        let rep = self.peer.network.drive(self.now, BUDGET).unwrap();
        busy |= rep.more_work;
        next = next.min(self.peer.network.next_deadline().unwrap_or(u64::MAX));
        let sent = self.peer.sent();
        busy |= !sent.is_empty();
        for frame in sent {
            self.toward_port(frame);
        }
        self.now = if busy { self.now + TICK } else { next.clamp(self.now + TICK, self.now + IDLE) };
    }

    fn toward_peer(&mut self, k: usize, frame: Vec<u8>) {
        if let Some(tap) = &mut self.router.tap
            && !tap(Some(k), &frame)
        {
            return;
        }
        if let Some(ip) = l3(&frame) {
            if is_reset(ip) {
                self.resets[k] += 1;
                self.reset_log.push((k, ip.to_vec()));
            }
            if tcp_port_bytes(ip).is_some() {
                self.segments[k] += 1;
            }
            let error = match (self.router.unreachable, self.router.mtu) {
                (Some(code), _) if tcp_port_bytes(ip).is_some() => Some(router_icmp(ip, code, 0)),
                (_, Some(mtu)) if ip.len() > mtu => Some(router_icmp(ip, 4, mtu)),
                _ => None,
            };
            if let Some(err) = error {
                let (local, remote) = port_pair(ip).unwrap();
                self.router.drops.push((self.now, local));
                let q = match &self.flows {
                    Some(flows) if self.router.misdeliver_icmp => {
                        let owner = flows.owner(SocketAddrV4::new(src_ip(ip), local), SocketAddrV4::new(dst_ip(ip), remote)).unwrap();
                        (owner + 1) % self.queues.len()
                    }
                    _ => self.dispatch.queue(&err, self.queues.len()),
                };
                self.queues[q].push(err);
                return;
            }
        }
        self.peer.incoming.push(frame);
    }

    fn toward_port(&mut self, mut frame: Vec<u8>) {
        if let Some(tap) = &mut self.router.tap
            && !tap(None, &frame)
        {
            return;
        }
        if l3(&frame).is_some_and(is_reset) {
            self.peer_resets += 1;
        }
        if let Some(opts) = &self.router.options
            && l3(&frame).is_some_and(|ip| ip[9] == 6 && ip.len() + opts.len() <= 1500)
        {
            frame = with_ipv4_options(&frame, opts);
            self.router.optioned += 1;
        }
        let pieces = match self.router.fragment {
            Some(limit) => {
                self.router.next_id = self.router.next_id.wrapping_add(1);
                fragment_eth(&frame, limit, self.router.next_id)
            }
            None => vec![frame],
        };
        for p in pieces {
            let q = self.dispatch.queue(&p, self.queues.len());
            self.queues[q].push(p);
        }
    }

    fn run(&mut self, limit: u64, mut apps: impl FnMut(&mut Self) -> bool) -> bool {
        while self.now < limit {
            self.step();
            if apps(self) {
                return true;
            }
        }
        false
    }

    fn run_draining(&mut self, us: u64, drain_members: bool) {
        let until = self.now + us;
        self.run(until, |lan| {
            if drain_members {
                for m in lan.members.iter_mut().flatten() {
                    drain_events(&mut m.network);
                }
            }
            drain_events(&mut lan.peer.network);
            false
        });
    }

    fn handoffs(&self) -> (u64, u64, u64) {
        self.members.iter().flatten().fold((0, 0, 0), |(a, b, c), m| {
            let cnt = m.network.counters();
            assert_eq!(cnt.drops[DropReason::CpuBacklog], cnt.handoffs_dropped);
            (a + cnt.handed_off, b + cnt.handoffs_received, c + cnt.handoffs_dropped)
        })
    }

    fn assert_no_resets(&self) {
        assert_eq!(self.resets, vec![0; self.resets.len()], "members' resets");
        assert_eq!(self.peer_resets, 0, "peer resets");
    }
}

fn hash_lan(n: usize, dispatch: Dispatch, inbox: usize) -> Lan {
    let (f, s) = hash_members(n, inbox, |_| {});
    Lan::new(s, dispatch, Some(f))
}
fn tagged_lan(n: usize, dispatch: impl FnOnce(&SharedFlows) -> Dispatch) -> Lan {
    let (f, s) = tagged_members(n, |_| {});
    let d = dispatch(&f);
    Lan::new(s, d, Some(f))
}
fn lone_lan(adjust: impl FnOnce(&mut NetworkConfig)) -> Lan {
    let mut c = flow_cfg(ADDRESS, PORT_MAC, MEMBER_CONNECTIONS);
    adjust(&mut c);
    Lan::new(vec![Station::build(PacketLayer::Ethernet, |w| Network::new(c, w, SECRET, 0)).unwrap()], Dispatch::Queue0, None)
}
fn group_of_one(adjust: impl Fn(&mut NetworkConfig)) -> Lan {
    let (f, s) = hash_members(1, INBOX, adjust);
    Lan::new(s, Dispatch::Queue0, Some(f))
}
fn payload(id: usize, len: usize) -> Vec<u8> {
    (0..len).map(|i| (i.wrapping_mul(31) ^ id.wrapping_mul(131) ^ (i >> 8)) as u8).collect()
}

struct Echo {
    listener: ListenerId,
    connections: Vec<(ConnId, VecDeque<u8>)>,
}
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
    fn pump(&mut self, net: &mut Network<Wire>) {
        if self.sent < self.payload.len() { self.sent += write_all(net, self.connection, &self.payload[self.sent..]); }
        self.received.extend(read_all(net, self.connection));
    }
    fn done(&self) -> bool { self.received.len() >= self.payload.len() }
}

fn assert_echoed(clients: &[Client]) {
    for (i, c) in clients.iter().enumerate() { assert!(c.received == c.payload, "connection {i}"); }
}
fn peer_ports_of(flows: &SharedFlows, local: SocketAddrV4, k: usize, count: usize) -> Vec<u16> {
    (20_000..).filter(|&p| flows.owner(local, SocketAddrV4::new(PEER, p)) == Some(k)).take(count).collect()
}
fn open_from(lan: &mut Lan, port: u16, id: usize, len: usize) -> Client {
    Client::new(lan.peer.network.connect_from(SocketAddr::new(ADDRESS.into(), LISTEN), Some(port)).unwrap(), payload(id, len))
}

fn echo_all(lan: &mut Lan, servers: &mut [Option<Echo>], clients: &mut [Client], limit: u64) {
    let limit = lan.now + limit;
    let done = lan.run(limit, |lan| {
        for (k, srv) in servers.iter_mut().enumerate() {
            if let (Some(srv), Some(m)) = (srv, &mut lan.members[k]) {
                srv.serve(&mut m.network);
            }
        }
        for c in clients.iter_mut() {
            c.pump(&mut lan.peer.network);
        }
        clients.iter().all(Client::done)
    });
    assert!(done, "{} of {} finished", clients.iter().filter(|c| c.done()).count(), clients.len());
    assert_echoed(clients);
}

fn holder(lan: &Lan, servers: &[Option<Echo>], port: u16) -> Option<usize> {
    (0..servers.len()).find(|&k| {
        servers[k].as_ref().is_some_and(|srv| {
            let net = &lan.members[k].as_ref().unwrap().network;
            srv.connections.iter().any(|&(c, _)| net.connection_info(c).is_ok_and(|i| i.peer.port() == port))
        })
    })
}

fn passive(mut lan: Lan, connections: usize, len: usize, limit: u64) -> (Lan, Vec<Echo>) {
    let n = lan.members.len();
    let mut servers: Vec<_> = (0..n).map(|k| Echo::new(lan.network(k))).collect();
    let mut clients: Vec<_> = (0..connections)
        .map(|i| open_from(&mut lan, 20_000 + 97 * i as u16, i, len))
        .collect();
    let mut opt_servers: Vec<_> = servers.drain(..).map(Some).collect();
    echo_all(&mut lan, &mut opt_servers, &mut clients, limit);
    let servers: Vec<_> = opt_servers.into_iter().map(Option::unwrap).collect();
    lan.assert_no_resets();
    let flows = lan.flows.clone().unwrap();
    let mut accepted = 0;
    for (k, srv) in servers.iter().enumerate() {
        for &(c, _) in &srv.connections {
            let info = lan.network(k).connection_info(c).unwrap();
            assert_eq!((info.state, flows.owner(v4(info.local), v4(info.peer))), (State::Established, Some(k)));
            accepted += 1;
        }
    }
    assert_eq!(accepted, connections);
    (lan, servers)
}

fn active(lan: &mut Lan, per_member: usize, len: usize, limit: u64) {
    let n = lan.members.len();
    let mut server = Echo::new(&mut lan.peer.network);
    let to = SocketAddr::new(PEER.into(), LISTEN);
    let mut clients: Vec<Vec<Client>> = (0..n)
        .map(|k| {
            (0..per_member)
                .map(|i| Client::new(lan.network(k).connect(to).unwrap(), payload(k * per_member + i, len)))
                .collect()
        })
        .collect();
    let done = lan.run(limit, |lan| {
        server.serve(&mut lan.peer.network);
        for (k, cs) in clients.iter_mut().enumerate() {
            for c in cs {
                c.pump(lan.network(k));
            }
        }
        clients.iter().flatten().all(Client::done)
    });
    assert!(done);
    let flows = lan.flows.clone();
    for (k, cs) in clients.iter().enumerate() {
        assert_echoed(cs);
        for c in cs {
            let info = lan.network(k).connection_info(c.connection).unwrap();
            assert_eq!(info.state, State::Established);
            if let Some(flows) = &flows {
                assert_eq!(flows.owner(v4(info.local), v4(info.peer)), Some(k));
            }
        }
    }
    assert_eq!(server.connections.len(), n * per_member);
    lan.assert_no_resets();
}

fn icmp_case(lan: &mut Lan) {
    lan.router.mtu = Some(ROUTER_MTU);
    active(lan, 1, 32 * 1024, 10 * SECOND);
    assert!(!lan.router.drops.is_empty());
    for &(at, port) in &lan.router.drops {
        let first = lan.router.drops.iter().find(|d| d.1 == port).unwrap().0;
        assert!(at <= first + 2_000, "port {port}: drop at {at} after {first}");
    }
}

// ---------------------------------------------------------------------------
// 1. Hash ownership: passive/active opens, steering modes, ICMP, fragments, inbox
// ---------------------------------------------------------------------------

#[test]
fn passive_opens_across_steering_modes_and_wake_pipe() {
    for n in [2, 4] {
        // Queue0: every other member gets handoffs; on unix, wake pipe signals and closes on leave.
        #[cfg(unix)]
        let (mut pipe_r, pipe_w) = std::io::pipe().unwrap();
        let mut lan = hash_lan(n, Dispatch::Queue0, INBOX);
        #[cfg(unix)]
        lan.network(1).set_neighbor_wake_fd(std::os::fd::OwnedFd::from(pipe_w)).unwrap();
        let (mut lan, servers) = passive(lan, 64, 4 * MSS, 5 * SECOND);
        assert!(servers.iter().all(|s| !s.connections.is_empty()));
        let (handed, recv, dropped) = lan.handoffs();
        assert!(handed > 0 && recv > 0 && recv <= handed && dropped == 0);
        for k in 1..n {
            assert_eq!(lan.network(k).counters().handed_off, 0);
        }
        #[cfg(unix)]
        {
            use std::io::Read;
            lan.members.truncate(1);
            let mut written = Vec::new();
            pipe_r.read_to_end(&mut written).unwrap();
            assert!(!written.is_empty() && written.len() % 8 == 0);
        }

        // Aligned RSS: 0 handoffs, NIC model matches SharedFlows::owner.
        let lan = hash_lan(n, Dispatch::rss(n), INBOX);
        let flows = lan.flows.clone().unwrap();
        let mut dispatch = Dispatch::rss(n);
        for i in 0..128u16 {
            let remote = SocketAddrV4::new(PEER, 1024 + i * 61);
            let local = SocketAddrV4::new(ADDRESS, if i % 2 == 0 { LISTEN } else { 49152 + i });
            let frame = tcp_eth(remote, local, 0, 0, ACK);
            assert_eq!(flows.owner(local, remote), Some(dispatch.queue(&frame, n)));
        }
        let (lan, servers) = passive(lan, 64, 4 * MSS, 5 * SECOND);
        assert!(servers.iter().all(|s| !s.connections.is_empty()) && lan.handoffs() == (0, 0, 0));

        // Drifted RSS (wrong key, rotated reta) & Scatter: all complete via handoff.
        for dispatch in [
            Dispatch::Rss { key: MICROSOFT_KEY.to_vec(), reta: round_robin(n, TABLE) },
            Dispatch::Rss { key: DEFAULT_FLOW_KEY.to_vec(), reta: (0..TABLE).map(|i| (i + 1) % n).collect() },
            Dispatch::Scatter(0x9e37_79b9_7f4a_7c15),
        ] {
            let (lan, _) = passive(hash_lan(n, dispatch, INBOX), 32, 4 * MSS, 5 * SECOND);
            let (handed, recv, dropped) = lan.handoffs();
            assert!(handed > 0 && recv > 0 && dropped == 0);
        }
    }
}

#[test]
fn active_opens_and_connect_from_respect_flow_ownership() {
    for n in [2, 4] {
        for dispatch in [Dispatch::Queue0, Dispatch::rss(n), Dispatch::Scatter(0x2545_f491_4f6c_dd1d)] {
            let mut lan = hash_lan(n, dispatch.clone(), INBOX);
            active(&mut lan, 8, 4 * MSS, 5 * SECOND);
            let (handed, _, dropped) = lan.handoffs();
            assert_eq!(dropped, 0);
            assert_eq!(handed == 0, matches!(dispatch, Dispatch::Rss { .. }));
        }

        let mut lan = hash_lan(n, Dispatch::rss(n), INBOX);
        let flows = lan.flows.clone().unwrap();
        let remote = SocketAddrV4::new(PEER, LISTEN);
        let owner = |p| flows.owner(SocketAddrV4::new(ADDRESS, p), remote);
        let mut server = Echo::new(&mut lan.peer.network);
        let mut clients = Vec::new();
        for k in 0..n {
            let foreign = (40_000..).find(|&p| owner(p) != Some(k)).unwrap();
            assert!(lan.network(k).connect_from(remote.into(), Some(foreign)).is_err());
            let now = lan.now;
            lan.network(k).drive(now, BUDGET).unwrap();
            assert!(lan.members[k].as_ref().unwrap().sent().is_empty());
            let own = (40_000..).find(|&p| owner(p) == Some(k)).unwrap();
            let c = lan.network(k).connect_from(remote.into(), Some(own)).unwrap();
            assert_eq!(lan.network(k).connection_info(c).unwrap().local, SocketAddr::new(ADDRESS.into(), own));
            clients.push(Client::new(c, payload(k, 2 * MSS)));
        }
        assert!(lan.run(5 * SECOND, |lan| {
            server.serve(&mut lan.peer.network);
            for (k, c) in clients.iter_mut().enumerate() {
                c.pump(lan.network(k));
            }
            clients.iter().all(Client::done)
        }));
        assert_echoed(&clients);
        lan.assert_no_resets();
    }
}

#[test]
fn misdelivered_icmp_fragments_and_full_inbox_recovery() {
    for n in [2, 4] {
        // Misdelivered ICMP PTB reaches flow owner.
        let (flows, stations) = hash_members(n, INBOX, with_pmtud);
        let mut lan = Lan::new(stations, Dispatch::rss(n), Some(flows));
        lan.router.misdeliver_icmp = true;
        icmp_case(&mut lan);
        let errs = lan.router.drops.len() as u64;
        assert_eq!(lan.handoffs(), (errs, errs, 0));
        for k in 0..n {
            assert!(lan.network(k).counters().handoffs_received > 0);
        }

        // Fragments spread over queues reassemble at designated reassembler and hand to owner.
        for dispatch in [Dispatch::Scatter(0xd1b5_4a32_d192_ed03), Dispatch::rss(n)] {
            let (flows, stations) = hash_members(n, INBOX, |c| c.reassembly_datagrams = 2 * BUDGET.transmit);
            let reassembler = flows.reassembler(PEER, ADDRESS).unwrap();
            let mut lan = Lan::new(stations, dispatch.clone(), Some(flows));
            lan.router.fragment = Some(576);
            let (mut lan, servers) = passive(lan, 8, 8 * MSS, 5 * SECOND);
            let (handed, _, dropped) = lan.handoffs();
            assert!(handed > 0 && dropped == 0);
            let mut owners = 0;
            for (k, srv) in servers.iter().enumerate() {
                let (rc, cnt) = (lan.network(k).reassembly_counters(), lan.network(k).counters());
                if k == reassembler {
                    assert!(rc.completed > 0);
                } else {
                    assert_eq!((rc.held, rc.completed), (0, 0));
                    if !srv.connections.is_empty() {
                        assert!(cnt.handoffs_received > 0);
                        owners += 1;
                    }
                    if matches!(dispatch, Dispatch::Rss { .. }) {
                        assert_eq!(cnt.handed_off, 0);
                    }
                }
            }
            assert!(owners > 0);
        }

        // Full inbox (2 packets) drops handoffs; TCP retransmits and completes.
        let (lan, _) = passive(hash_lan(n, Dispatch::Queue0, 2), 8, 8 * MSS, 120 * SECOND);
        let (handed, _, dropped) = lan.handoffs();
        assert!(dropped > 0 && handed > 0);
    }
}

#[test]
fn by_address_members_and_member_departure() {
    for n in [2, 4] {
        // ByAddress: Queue0 hands off, ByDestination needs 0 handoffs.
        for (dispatch, expect_handoff) in [
            (Dispatch::Queue0, true),
            (Dispatch::ByDestination((0..n).map(member_ip).collect()), false),
        ] {
            let flows = by_address_flows(n);
            let table = neighbors_for(n);
            let members: Vec<_> = (0..n)
                .map(|k| join_station(&flows, &table, k, flow_cfg(member_ip(k), PORT_MAC, MEMBER_CONNECTIONS)))
                .collect();
            let mut lan = Lan::new(members, dispatch, Some(flows));
            let mut servers: Vec<_> = (0..n).map(|k| Echo::new(lan.network(k))).collect();
            let mut peer_srv = Echo::new(&mut lan.peer.network);
            let mut clients = Vec::new();
            for k in 0..n {
                for i in 0..4 {
                    let c = lan.peer.network.connect(SocketAddr::new(member_ip(k).into(), LISTEN)).unwrap();
                    clients.push((None, Client::new(c, payload(k * 4 + i, 3 * MSS))));
                }
                for i in 0..2 {
                    let c = lan.network(k).connect(SocketAddr::new(PEER.into(), LISTEN)).unwrap();
                    clients.push((Some(k), Client::new(c, payload(100 + k * 2 + i, 3 * MSS))));
                }
            }
            assert!(lan.run(5 * SECOND, |lan| {
                for (k, s) in servers.iter_mut().enumerate() {
                    s.serve(lan.network(k));
                }
                peer_srv.serve(&mut lan.peer.network);
                for (m, c) in &mut clients {
                    match m {
                        Some(k) => c.pump(lan.network(*k)),
                        None => c.pump(&mut lan.peer.network),
                    }
                }
                clients.iter().all(|(_, c)| c.done())
            }));
            for (m, c) in &clients {
                assert!(c.received == c.payload);
                if let Some(k) = *m {
                    assert_eq!(lan.network(k).connection_info(c.connection).unwrap().local.ip(), IpAddr::V4(member_ip(k)));
                }
            }
            lan.assert_no_resets();
            let (handed, recv, dropped) = lan.handoffs();
            assert_eq!(dropped, 0);
            assert_eq!(handed > 0 && recv > 0, expect_handoff);
        }

        // Member leaving drops its handoffs and spares remaining members.
        let mut lan = hash_lan(n, Dispatch::Queue0, INBOX);
        let flows = lan.flows.clone().unwrap();
        let mut servers: Vec<_> = (0..n).map(|k| Some(Echo::new(lan.network(k)))).collect();
        let local = SocketAddrV4::new(ADDRESS, LISTEN);
        let mut clients: Vec<(usize, Client)> = (0..16)
            .map(|i| {
                let port = 20_000 + 97 * i as u16;
                let owner = flows.owner(local, SocketAddrV4::new(PEER, port)).unwrap();
                (owner, open_from(&mut lan, port, i, 64))
            })
            .collect();
        let gone = n - 1;
        assert!(clients.iter().any(|&(o, _)| o == gone));
        let mut pump = |lan: &mut Lan, cs: &mut [(usize, Client)], pred: &dyn Fn(usize) -> bool| {
            for (k, srv) in servers.iter_mut().enumerate() {
                if let (Some(srv), Some(m)) = (srv, &mut lan.members[k]) {
                    srv.serve(&mut m.network);
                }
            }
            for (_, c) in cs.iter_mut() {
                c.pump(&mut lan.peer.network);
            }
            cs.iter().filter(|(o, _)| pred(*o)).all(|(_, c)| c.done())
        };
        assert!(lan.run(2 * SECOND, |lan| pump(lan, &mut clients, &|_| true)));
        lan.members[gone] = None;
        for (i, (_, c)) in clients.iter_mut().enumerate() {
            c.payload.extend(payload(100 + i, 3 * MSS));
        }
        assert!(lan.run(lan.now + 5 * SECOND, |lan| pump(lan, &mut clients, &|o| o != gone)));
        for (o, c) in &clients {
            assert_eq!(c.received == c.payload, *o != gone);
        }
        assert!(lan.handoffs().2 > 0 && lan.resets == vec![0; n]);
    }
}

#[test]
fn members_on_separate_threads_take_handoffs_from_another_thread() {
    for n in [2, 4] {
        let (flows, table) = (hash_flows(n, INBOX), neighbors_for(n));
        let start = Instant::now();
        let clock = move || start.elapsed().as_micros() as u64;
        let mut peer = peer_station();
        let mut echo = Echo::new(&mut peer.network);
        let incoming: Vec<Queue> = (0..n).map(|_| Queue::default()).collect();
        let (ready, ready_rx) = mpsc::channel();
        let finished = Arc::new(AtomicUsize::new(0));
        let len = 16 * 1024;
        let workers: Vec<_> = (0..n)
            .map(|k| {
                let (flows, table, ready, finished) = (flows.clone(), table.clone(), ready.clone(), finished.clone());
                let wire = Wire::ethernet(incoming[k].clone(), peer.incoming.clone());
                thread::spawn(move || {
                    let mut net = Network::with_shared_flows(flow_cfg(ADDRESS, PORT_MAC, MEMBER_CONNECTIONS), wire, SECRET, clock(), Some(&table), &flows, k).unwrap();
                    ready.send(()).unwrap();
                    let mut client = Client::new(net.connect(SocketAddr::new(PEER.into(), LISTEN)).unwrap(), payload(k, len));
                    let mut counted = false;
                    while finished.load(Ordering::Acquire) < n && start.elapsed() < Duration::from_secs(30) {
                        if !counted && client.done() {
                            finished.fetch_add(1, Ordering::AcqRel);
                            counted = true;
                        }
                        net.drive(clock(), BUDGET).unwrap();
                        client.pump(&mut net);
                        thread::sleep(Duration::from_micros(100));
                    }
                    let local = net.connection_info(client.connection).unwrap().local;
                    (client.received, net.counters(), flows.owner(v4(local), SocketAddrV4::new(PEER, LISTEN)))
                })
            })
            .collect();
        drop(ready);
        for _ in 0..n { ready_rx.recv_timeout(Duration::from_secs(10)).unwrap(); }
        while !workers.iter().all(|w| w.is_finished()) && start.elapsed() < Duration::from_secs(40) {
            peer.network.drive(clock(), BUDGET).unwrap();
            incoming[0].extend(peer.sent());
            echo.serve(&mut peer.network);
            thread::sleep(Duration::from_micros(100));
        }
        let mut handed_off = 0;
        for (k, w) in workers.into_iter().enumerate() {
            let (echoed, cnt, owner) = w.join().unwrap();
            assert!(echoed == payload(k, len) && owner == Some(k) && cnt.handoffs_dropped == 0);
            if k > 0 { assert!(cnt.handoffs_received > 0); }
            handed_off += cnt.handed_off;
        }
        assert!(handed_off > 0 && echo.connections.len() == n);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn blocked_members_are_woken_by_another_members_handoffs() {
    use common::wake_fd::WakeFd;
    use std::sync::atomic::AtomicBool;

    const DEADLINE: Duration = Duration::from_millis(800);
    for n in [2, 4] {
        let (flows, table) = (hash_flows(n, INBOX), neighbors_for(n));
        let start = Instant::now();
        let clock = move || start.elapsed().as_micros() as u64;
        let mut peer = peer_station();
        let mut echo = Echo::new(&mut peer.network);
        let incoming: Vec<Queue> = (0..n).map(|_| Queue::default()).collect();
        let wakes: Vec<WakeFd> = (0..n).map(|_| WakeFd::new()).collect();
        let len = 8 * 1024;
        let (finished, stop) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicBool::new(false)));
        let (ready, ready_rx) = mpsc::channel();
        let workers: Vec<_> = (0..n)
            .map(|k| {
                let (flows, table, ready) = (flows.clone(), table.clone(), ready.clone());
                let (finished, stop, wake) = (finished.clone(), stop.clone(), wakes[k].try_clone());
                let wire = Wire::ethernet(incoming[k].clone(), peer.incoming.clone());
                thread::spawn(move || {
                    let mut net = Network::with_shared_flows(flow_cfg(ADDRESS, PORT_MAC, MEMBER_CONNECTIONS), wire, SECRET, clock(), Some(&table), &flows, k).unwrap();
                    net.set_neighbor_wake_fd(wake.clone_fd()).unwrap();
                    ready.send(()).unwrap();
                    let mut client = Client::new(net.connect(SocketAddr::new(PEER.into(), LISTEN)).unwrap(), payload(k, len));
                    let (mut counted, mut woken) = (false, 0);
                    while !stop.load(Ordering::Acquire) {
                        let rep = net.drive(clock(), BUDGET).unwrap();
                        let prev = client.sent;
                        client.pump(&mut net);
                        if !counted && client.done() {
                            finished.fetch_add(1, Ordering::AcqRel);
                            counted = true;
                        }
                        if rep.more_work || client.sent != prev { continue; }
                        let timeout = net.next_deadline().map_or(-1, |at| {
                            at.saturating_sub(clock()).div_ceil(1000).min(i32::MAX as u64) as i32
                        });
                        woken += usize::from(wake.poll_and_reset(timeout));
                    }
                    (client.received, net.counters(), woken)
                })
            })
            .collect();
        drop(ready);
        for _ in 0..n { ready_rx.recv_timeout(Duration::from_secs(10)).unwrap(); }
        let begun = Instant::now();
        while finished.load(Ordering::Acquire) < n && begun.elapsed() < DEADLINE {
            peer.network.drive(clock(), BUDGET).unwrap();
            let sent = peer.sent();
            if !sent.is_empty() {
                incoming[0].extend(sent);
                wakes[0].signal();
            }
            echo.serve(&mut peer.network);
            thread::sleep(Duration::from_micros(100));
        }
        stop.store(true, Ordering::Release);
        wakes.iter().for_each(WakeFd::signal);
        let results: Vec<_> = workers.into_iter().map(|w| w.join().unwrap()).collect();
        assert_eq!(finished.load(Ordering::Acquire), n);
        for (k, (echoed, cnt, woken)) in results.iter().enumerate() {
            assert!(*echoed == payload(k, len) && *woken > 0 && cnt.handoffs_dropped == 0);
            if k > 0 { assert!(cnt.handoffs_received > 0); }
        }
    }
}

// ---------------------------------------------------------------------------
// 2. TaggedPorts ownership
// ---------------------------------------------------------------------------

#[test]
fn tagged_ports_steering_fallback_icmp_and_fragments() {
    for n in [2, 3, 4] {
        // Steered active & passive opens need 0 handoffs.
        let mut lan = tagged_lan(n, Dispatch::port_rules);
        active(&mut lan, 8, 4 * MSS, 5 * SECOND);
        assert_eq!(lan.handoffs(), (0, 0, 0));
        let (lan, servers) = passive(tagged_lan(n, Dispatch::port_rules), 48, 4 * MSS, 5 * SECOND);
        assert!(servers.iter().all(|s| !s.connections.is_empty()) && lan.handoffs() == (0, 0, 0));

        // Unsteered Queue0 & Scatter fall back via handoff.
        for d in [Dispatch::Queue0, Dispatch::Scatter(0x2545_f491_4f6c_dd1d)] {
            let mut lan = tagged_lan(n, |_| d.clone());
            active(&mut lan, 4, 4 * MSS, 5 * SECOND);
            let (handed, recv, dropped) = lan.handoffs();
            assert!(handed > 0 && recv > 0 && dropped == 0);
        }

        // Misdelivered ICMP about a tagged port reaches its member.
        let (flows, stations) = tagged_members(n, with_pmtud);
        let dispatch = Dispatch::port_rules(&flows);
        let mut lan = Lan::new(stations, dispatch, Some(flows.clone()));
        lan.router.misdeliver_icmp = true;
        icmp_case(&mut lan);
        let errs = lan.router.drops.len() as u64;
        assert_eq!(lan.handoffs(), (errs, errs, 0));
        for &(_, port) in &lan.router.drops {
            assert_eq!((0..n).filter_map(|k| flows.port_rule(k)).filter(|&(v, m)| port & m == v).count(), 1);
        }
    }

    // Tagged flows survive misrouted fragments + misdelivered ICMP together.
    for n in [2, 4] {
        let (flows, stations) = tagged_members(n, |c| {
            with_pmtud(c);
            c.reassembly_datagrams = 2 * BUDGET.transmit;
        });
        let rules = (0..n).map(|k| flows.port_rule(k).unwrap()).collect();
        let shifted = Dispatch::Rss { key: DEFAULT_FLOW_KEY.to_vec(), reta: (0..TABLE).map(|i| (i + 1) % n).collect() };
        let reassembler = flows.reassembler(PEER, ADDRESS).unwrap();
        let mut lan = Lan::new(stations, Dispatch::Rules(rules, Box::new(shifted)), Some(flows));
        lan.router.misdeliver_icmp = true;
        lan.router.fragment = Some(576);
        icmp_case(&mut lan);
        assert_eq!(lan.handoffs().2, 0);
        for k in 0..n {
            assert_eq!(lan.network(k).reassembly_counters().completed > 0, k == reassembler);
            assert!(lan.network(k).counters().handoffs_received > 0);
        }
    }
}

#[test]
fn tagged_ports_connect_from_listen_and_exhaustion() {
    let n = 4;
    // connect_from refuses foreign tagged/hashed ports, accepts own.
    let mut lan = tagged_lan(n, Dispatch::port_rules);
    let flows = lan.flows.clone().unwrap();
    let remote = SocketAddrV4::new(PEER, LISTEN);
    let owner = |p| flows.owner(SocketAddrV4::new(ADDRESS, p), remote);
    let mut server = Echo::new(&mut lan.peer.network);
    let mut clients = Vec::new();
    for k in 0..n {
        for p in [tagged_port((k + 1) % n), (40_000..).find(|&p| owner(p) != Some(k)).unwrap()] {
            assert!(matches!(lan.network(k).connect_from(remote.into(), Some(p)), Err(Error::InvalidConfig(_))));
        }
        for p in [tagged_port(k), (40_000..).find(|&p| owner(p) == Some(k)).unwrap()] {
            let c = lan.network(k).connect_from(remote.into(), Some(p)).unwrap();
            clients.push((k, Client::new(c, payload(clients.len(), 2 * MSS))));
        }
    }
    assert!(lan.run(5 * SECOND, |lan| {
        server.serve(&mut lan.peer.network);
        for (k, c) in &mut clients {
            c.pump(lan.network(*k));
        }
        clients.iter().all(|(_, c)| c.done())
    }));
    assert!(clients.iter().all(|(_, c)| c.received == c.payload) && lan.handoffs() == (0, 0, 0));

    // Only owner listens on its tagged port.
    let mut lan = tagged_lan(n, Dispatch::port_rules);
    let mut servers = Vec::new();
    for k in 0..n {
        for other in (0..n).filter(|&m| m != k) {
            assert!(matches!(lan.network(other).listen(tagged_port(k), 64), Err(Error::InvalidConfig(_))));
        }
        servers.push(Some(Echo { listener: lan.network(k).listen(tagged_port(k), 64).unwrap(), connections: Vec::new() }));
    }
    let mut clients: Vec<_> = (0..4 * n)
        .map(|i| Client::new(lan.peer.network.connect(SocketAddr::new(ADDRESS.into(), tagged_port(i % n))).unwrap(), payload(i, 3 * MSS)))
        .collect();
    echo_all(&mut lan, &mut servers, &mut clients, 5 * SECOND);
    assert!(lan.handoffs() == (0, 0, 0));
    lan.assert_no_resets();

    // Ephemeral exhaustion within tagged range + invalid range rejection.
    let (flows, stations) = tagged_members(n, |c| c.ephemeral_ports = 0xc000..=0xc00f);
    let mut lan = Lan::new(stations, Dispatch::port_rules(&flows), Some(flows));
    let mut srv = Echo::new(&mut lan.peer.network);
    let mut cs = Vec::new();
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
    assert!(lan.run(5 * SECOND, |lan| {
        srv.serve(&mut lan.peer.network);
        for (k, c) in &mut cs {
            c.pump(lan.network(*k));
        }
        cs.iter().all(|(_, c)| c.done())
    }));
    let (flows, table) = (tagged_flows(n), neighbors_for(n));
    let try_join = |k, ports: RangeInclusive<u16>| {
        let mut c = flow_cfg(ADDRESS, PORT_MAC, MEMBER_CONNECTIONS);
        c.ephemeral_ports = ports;
        Station::build(PacketLayer::Ethernet, |w| Network::with_shared_flows(c, w, SECRET, 0, Some(&table), &flows, k))
    };
    assert!(matches!(try_join(3, 0xc000..=0xc002), Err(Error::InvalidConfig(_))));
    assert!(matches!(try_join(0, 1024..=0xbfff), Err(Error::InvalidConfig(_))));
    assert!(try_join(2, 0xc000..=0xc002).is_ok() && try_join(3, 0xbfff..=0xc003).is_ok());
}

// ---------------------------------------------------------------------------
// 3. Classification edge cases & single-slot direct path
// ---------------------------------------------------------------------------

#[test]
fn ipv4_options_source_route_icmp_syn_and_stray_segments() {
    // 1. Valid IPv4 options (Record Route, Timestamp, Router Alert) hand off to owner.
    let rr = vec![7, 11, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let ts = vec![68, 12, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let alert = vec![148, 4, 0, 0];
    let mut all = rr.clone();
    all.extend(&ts);
    all.extend(&alert);
    for opts in [&rr, &all] {
        let mut lan = hash_lan(4, Dispatch::Queue0, INBOX);
        lan.router.options = Some(opts.clone());
        let (mut lan, servers) = passive(lan, 16, 1000, 5 * SECOND);
        assert!(lan.router.optioned >= 48 && lan.handoffs().2 == 0);
        for (k, srv) in servers.iter().enumerate().skip(1) {
            assert!(!srv.connections.is_empty() && lan.network(k).counters().handoffs_received > 0);
        }
    }

    // 2. Source-routed SYN is handed to owner and discarded there.
    let mut route = vec![131, 7, 8];
    route.extend(ROUTER.octets());
    route.push(0);
    let mut lan = hash_lan(4, Dispatch::Queue0, INBOX);
    lan.router.options = Some(route);
    let owner = 3;
    let from = peer_ports_of(lan.flows.as_ref().unwrap(), SocketAddrV4::new(ADDRESS, LISTEN), owner, 1)[0];
    let mut servers: Vec<_> = (0..4).map(|k| Echo::new(lan.network(k))).collect();
    let conn = lan.peer.network.connect_from(SocketAddr::new(ADDRESS.into(), LISTEN), Some(from)).unwrap();
    lan.run(3 * SECOND + 500_000, |lan| {
        for (k, s) in servers.iter_mut().enumerate() {
            s.serve(lan.network(k));
        }
        false
    });
    assert_eq!((lan.peer.network.connection_info(conn).unwrap().state, lan.router.optioned), (State::SynSent, 3));
    assert_eq!((lan.network(0).counters().handed_off, lan.network(owner).counters().handoffs_received, lan.network(owner).counters().discarded), (3, 3, 3));

    // 3. ICMP Port/Host Unreachable about a member's SYN matches lone Network.
    let limit = 3 * SECOND + 500_000;
    for (code, state, reason) in [(3, State::Closed, Some(CloseReason::NetworkError)), (1, State::SynSent, None)] {
        let run_unreach = |lan: &mut Lan, k: usize| {
            lan.router.unreachable = Some(code);
            let c = lan.network(k).connect(SocketAddr::new(PEER.into(), LISTEN)).unwrap();
            lan.run(limit, |_| false);
            let info = lan.network(k).connection_info(c).unwrap();
            let first = lan.router.drops[0].0;
            let drops: Vec<_> = lan.router.drops.iter().map(|&(at, _)| at - first).collect();
            lan.assert_no_resets();
            (info, drops)
        };
        let (ctrl_info, expected) = run_unreach(&mut lone_lan(|_| {}), 0);
        assert_eq!((ctrl_info.state, ctrl_info.reason), (state, reason));
        let (flows, table) = (by_address_flows(2), neighbors_for(2));
        let by_addr = Lan::new(
            (0..2).map(|k| join_station(&flows, &table, k, flow_cfg(member_ip(k), PORT_MAC, MEMBER_CONNECTIONS))).collect(),
            Dispatch::Queue0,
            Some(flows),
        );
        for (n, mut lan) in [(4, hash_lan(4, Dispatch::Queue0, INBOX)), (2, by_addr)] {
            let k = n - 1;
            let (info, drops) = run_unreach(&mut lan, k);
            assert_eq!((info.state, info.reason, drops), (state, reason, expected.clone()));
            assert_eq!((lan.network(0).counters().handed_off, lan.network(k).counters().handoffs_received), (expected.len() as u64, expected.len() as u64));
        }
    }

    // 4. Stray ACK reset by owner alone (seq == ack); stray RST ignored.
    let local = SocketAddrV4::new(ADDRESS, 40_000);
    let mut lan = hash_lan(4, Dispatch::Queue0, INBOX);
    let owner = 3;
    let from = peer_ports_of(lan.flows.as_ref().unwrap(), local, owner, 1)[0];
    let remote = SocketAddrV4::new(PEER, from);
    lan.queues[0].push(tcp_eth(remote, local, 1000, 5000, ACK));
    lan.run_draining(100_000, false);
    assert_eq!((&lan.resets, &lan.segments), (&vec![0, 0, 0, 1], &vec![0, 0, 0, 1]));
    let (_, rst) = &lan.reset_log[0];
    assert_eq!((port_pair(rst), seq_of(rst)), (Some((local.port(), from)), 5000));
    lan.queues[0].push(tcp_eth(remote, local, 5000, 0, RST));
    lan.run_draining(100_000, false);
    assert_eq!((&lan.resets, lan.handoffs()), (&vec![0, 0, 0, 1], (2, 2, 0)));
}

#[test]
fn single_slot_group_matches_lone_network_across_opens_fragments_and_icmp() {
    let both_ways = |lan: &mut Lan, n: usize| {
        let mut srv = Echo::new(lan.network(0));
        let mut peer_srv = Echo::new(&mut lan.peer.network);
        let mut cs = Vec::new();
        for i in 0..n {
            cs.push((true, Client::new(lan.network(0).connect(SocketAddr::new(PEER.into(), LISTEN)).unwrap(), payload(i, 4 * MSS))));
            cs.push((false, open_from(lan, 20_000 + 97 * i as u16, n + i, 4 * MSS)));
        }
        assert!(lan.run(5 * SECOND, |lan| {
            srv.serve(lan.network(0));
            peer_srv.serve(&mut lan.peer.network);
            for (own, c) in &mut cs {
                c.pump(if *own { lan.network(0) } else { &mut lan.peer.network });
            }
            cs.iter().all(|(_, c)| c.done())
        }));
        lan.assert_no_resets();
        let ports: Vec<_> = cs
            .iter()
            .filter(|(own, _)| *own)
            .map(|(_, c)| lan.network(0).connection_info(c.connection).unwrap().local.port())
            .collect();
        (ports, lan.segments[0])
    };
    let (lp, ls) = both_ways(&mut lone_lan(|_| {}), 16);
    let mut one = group_of_one(|_| {});
    assert_eq!(both_ways(&mut one, 16), (lp.clone(), ls));
    assert_eq!((lp.iter().collect::<HashSet<_>>().len(), one.handoffs()), (16, (0, 0, 0)));

    // Reassembled SYN (limit 36) & data fragment train.
    let run_frag = |mut lan: Lan| {
        lan.router.fragment = Some(36);
        let mut srv = Some(Echo::new(lan.network(0)));
        let mut cs: Vec<_> = (0..2).map(|i| Client::new(lan.peer.network.connect(SocketAddr::new(ADDRESS.into(), LISTEN)).unwrap(), payload(i, 2 * MSS))).collect();
        echo_all(&mut lan, std::slice::from_mut(&mut srv), &mut cs, 5 * SECOND);
        assert_eq!(lan.handoffs(), (0, 0, 0));
        let rc = lan.network(0).reassembly_counters();
        (srv.unwrap().connections.len(), rc.completed, rc.held)
    };
    let r_no = run_frag(lone_lan(|c| c.reassembly_datagrams = 2 * BUDGET.transmit));
    let r_one = run_frag(group_of_one(|c| c.reassembly_datagrams = 2 * BUDGET.transmit));
    assert!(r_one == r_no && r_one.0 == 2 && r_one.1 > 0);

    // ICMP Fragmentation Needed.
    let mut l_no = lone_lan(with_pmtud);
    let mut l_one = group_of_one(with_pmtud);
    icmp_case(&mut l_no);
    icmp_case(&mut l_one);
    assert_eq!((l_one.router.drops.len(), l_one.handoffs()), (l_no.router.drops.len(), (0, 0, 0)));
}

// ---------------------------------------------------------------------------
// 4. Redirected flows (non-listening members, TIME-WAIT, reopen, bounds)
// ---------------------------------------------------------------------------

#[test]
fn syns_for_non_listening_or_stopped_members_redirect_and_return_on_listen() {
    let local = SocketAddrV4::new(ADDRESS, LISTEN);
    for n in [2, 4] {
        // Odd members start without listeners, then start listening.
        for dispatch in [Dispatch::rss(n), Dispatch::Queue0, Dispatch::Scatter(7)] {
            let mut lan = hash_lan(n, dispatch, INBOX);
            let flows = lan.flows.clone().unwrap();
            let mut servers: Vec<Option<Echo>> = (0..n).map(|k| (k % 2 == 0).then(|| Echo::new(lan.network(k)))).collect();
            let owned: Vec<Vec<u16>> = (0..n).map(|k| peer_ports_of(&flows, local, k, 8)).collect();
            let ports: Vec<u16> = owned.iter().flat_map(|p| p[..4].to_vec()).collect();
            let later: Vec<u16> = owned.iter().flat_map(|p| p[4..].to_vec()).collect();
            let mut clients: Vec<_> = ports.iter().enumerate().map(|(i, &p)| open_from(&mut lan, p, i, 4 * MSS)).collect();
            echo_all(&mut lan, &mut servers, &mut clients, 5 * SECOND);
            lan.assert_no_resets();
            for k in (1..n).step_by(2) {
                assert_eq!((lan.network(k).counters().redirected, flows.redirected(k)), (4, 4));
            }
            for &p in &ports {
                let h = holder(&lan, &servers, p).unwrap();
                assert!(h % 2 == 0 && flows.owner(local, SocketAddrV4::new(PEER, p)) == Some(h));
            }
            for k in (1..n).step_by(2) {
                servers[k] = Some(Echo::new(lan.network(k)));
            }
            let mut again: Vec<_> = clients
                .iter()
                .enumerate()
                .map(|(i, c)| Client::new(c.connection, payload(100 + i, 2 * MSS)))
                .chain(later.iter().enumerate().map(|(i, &p)| open_from(&mut lan, p, 200 + i, 2 * MSS)))
                .collect();
            echo_all(&mut lan, &mut servers, &mut again, 5 * SECOND);
            lan.assert_no_resets();
            for &p in &later {
                assert_eq!(holder(&lan, &servers, p), flows.owner(local, SocketAddrV4::new(PEER, p)));
            }
        }

        // Member 1 closes listener while keeping accepted conns, then listens again.
        let mut lan = hash_lan(n, Dispatch::rss(n), INBOX);
        let flows = lan.flows.clone().unwrap();
        let mut servers: Vec<Option<Echo>> = (0..n).map(|k| Some(Echo::new(lan.network(k)))).collect();
        let owned = peer_ports_of(&flows, local, 1, 12);
        let mut first: Vec<_> = owned[..4].iter().enumerate().map(|(i, &p)| open_from(&mut lan, p, i, 2 * MSS)).collect();
        echo_all(&mut lan, &mut servers, &mut first, 5 * SECOND);
        lan.network(1).close_listener(servers[1].as_ref().unwrap().listener).unwrap();
        lan.run_draining(10_000, false);
        let mut again: Vec<_> = first
            .iter()
            .enumerate()
            .map(|(i, c)| Client::new(c.connection, payload(100 + i, MSS)))
            .chain(owned[4..8].iter().enumerate().map(|(i, &p)| open_from(&mut lan, p, 200 + i, 2 * MSS)))
            .collect();
        echo_all(&mut lan, &mut servers, &mut again, 5 * SECOND);
        assert_eq!((lan.network(1).counters().redirected, flows.redirected(1)), (4, 4));
        assert!(owned[4..8].iter().all(|&p| holder(&lan, &servers, p).unwrap() != 1));
        servers[1].as_mut().unwrap().listener = lan.network(1).listen(LISTEN, 64).unwrap();
        let mut last: Vec<_> = owned[8..].iter().enumerate().map(|(i, &p)| open_from(&mut lan, p, 300 + i, 2 * MSS)).collect();
        echo_all(&mut lan, &mut servers, &mut last, 5 * SECOND);
        assert!(owned[8..].iter().all(|&p| holder(&lan, &servers, p) == Some(1)));
        lan.assert_no_resets();
    }
}

#[test]
fn a_held_flow_returns_to_its_owner_when_its_connection_ends() {
    let local = SocketAddrV4::new(ADDRESS, LISTEN);
    for holder_closes_first in [false, true] {
        let mut lan = hash_lan(2, Dispatch::Queue0, INBOX);
        let flows = lan.flows.clone().unwrap();
        let mut servers: Vec<Option<Echo>> = vec![Some(Echo::new(lan.network(0))), None];
        let owned = peer_ports_of(&flows, local, 1, 4);
        let mut clients: Vec<_> = owned.iter().enumerate().map(|(i, &p)| open_from(&mut lan, p, i, 2 * MSS)).collect();
        echo_all(&mut lan, &mut servers, &mut clients, 5 * SECOND);
        assert_eq!(flows.redirected(1), 4);
        let accepted: Vec<_> = servers[0].as_ref().unwrap().connections.iter().map(|&(c, _)| c).collect();
        let close_side = |lan: &mut Lan, peer: bool, ids: &[ConnId]| {
            for &c in ids {
                if peer { lan.peer.network.close(c).unwrap() } else { lan.network(0).close(c).unwrap() }
            }
        };
        let peer_ids: Vec<_> = clients.iter().map(|c| c.connection).collect();
        close_side(&mut lan, !holder_closes_first, if holder_closes_first { &accepted } else { &peer_ids });
        lan.run_draining(100_000, true);
        assert_eq!(flows.redirected(1), 4);
        close_side(&mut lan, holder_closes_first, if holder_closes_first { &peer_ids } else { &accepted });
        let closed = lan.now;
        let done = lan.run(closed + 2 * SECOND, |lan| {
            drain_events(lan.network(0));
            drain_events(&mut lan.peer.network);
            flows.redirected(1) == 0
        });
        assert_eq!(done, !holder_closes_first);
        if holder_closes_first {
            let tw = NetworkConfig::new(IpAddr::V4(ADDRESS), 1500).tcp.connection.time_wait_us;
            assert!(lan.run(closed + tw + 2 * SECOND, |lan| {
                drain_events(lan.network(0));
                drain_events(&mut lan.peer.network);
                flows.redirected(1) == 0
            }));
            assert!(lan.now >= closed + tw);
        }
        lan.assert_no_resets();
        assert!(owned.iter().all(|&p| flows.owner(local, SocketAddrV4::new(PEER, p)) == Some(1)));
    }

    // Never accepted: closing holder's listener resets them and frees their flows.
    let mut lan = hash_lan(2, Dispatch::Queue0, INBOX);
    let flows = lan.flows.clone().unwrap();
    let listener = lan.network(0).listen(LISTEN, 64).unwrap();
    let owned = peer_ports_of(&flows, local, 1, 4);
    let clients: Vec<_> = owned.iter().enumerate().map(|(i, &p)| open_from(&mut lan, p, i, 0)).collect();
    assert!(lan.run(SECOND, |lan| clients.iter().all(|c| lan.peer.network.connection_info(c.connection).is_ok_and(|i| i.state == State::Established))));
    assert_eq!(flows.redirected(1), 4);
    lan.network(0).close_listener(listener).unwrap();
    for c in &clients {
        let _ = lan.peer.network.close(c.connection);
    }
    assert!(lan.run(lan.now + 2 * SECOND, |lan| {
        drain_events(lan.network(0));
        drain_events(&mut lan.peer.network);
        flows.redirected(1) == 0 && clients.iter().all(|c| lan.peer.network.connection_info(c.connection).is_err())
    }));
    assert_eq!(lan.resets, vec![4, 0]);
    let mut servers: Vec<Option<Echo>> = vec![None, Some(Echo::new(lan.network(1)))];
    let mut again = vec![open_from(&mut lan, owned[0], 9, MSS)];
    echo_all(&mut lan, &mut servers, &mut again, 2 * SECOND);
    assert_eq!((holder(&lan, &servers, owned[0]), lan.resets), (Some(1), vec![4, 0]));
}

fn normalized_tcp_hdr(ip: &[u8]) -> Vec<u8> {
    let tcp = tcp_slice(ip);
    let mut hdr = tcp[..usize::from(tcp[12] >> 4) * 4].to_vec();
    hdr[16..18].fill(0);
    let mut at = 20;
    while at < hdr.len() {
        match hdr[at] {
            0 => break,
            1 => at += 1,
            kind => {
                let len = usize::from(hdr[at + 1]).max(2);
                if kind == 8 {
                    hdr[at + 2..at + 6].fill(0);
                }
                at += len;
            }
        }
    }
    hdr
}

fn member_answers(log: &WireLog, since: usize) -> Vec<(Option<usize>, Vec<u8>)> {
    log.lock().unwrap()[since..]
        .iter()
        .filter(|(from, _, _)| from.is_some())
        .map(|(from, f, _)| (*from, l3(f).unwrap().to_vec()))
        .collect()
}

fn install_tap(lan: &mut Lan, holder: usize) -> (WireLog, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let (log, drop_ack, cut) = (WireLog::default(), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    lan.router.tap = Some(Box::new({
        let (log, drop_ack, cut) = (log.clone(), drop_ack.clone(), cut.clone());
        move |from, frame| {
            let Some(ip) = l3(frame).filter(|ip| tcp_port_bytes(ip).is_some()) else { return true };
            let dropped = from.is_some() && cut.load(Ordering::Relaxed) != 0
                || from == Some(holder)
                    && tcp_flags(ip) == ACK
                    && tcp_payload_len(ip) == 0
                    && drop_ack.compare_exchange(1, 0, Ordering::Relaxed, Ordering::Relaxed).is_ok();
            log.lock().unwrap().push((from, frame.to_vec(), dropped));
            !dropped
        }
    }));
    (log, drop_ack, cut)
}

fn open_held(
    reuse: bool,
    tw: u64,
    redirected: bool,
    dispatch: Dispatch,
    len: usize,
) -> (Lan, SharedFlows, Vec<Option<Echo>>, usize, SocketAddrV4, ConnId, ConnId) {
    let local = SocketAddrV4::new(ADDRESS, LISTEN);
    let (flows, stations) = hash_members(2, INBOX, |c| {
        c.tcp.reuse_time_wait = reuse;
        c.tcp.connection.time_wait_us = tw;
    });
    let mut lan = Lan::new(stations, dispatch, Some(flows.clone()));
    let h = usize::from(!redirected);
    let mut servers: Vec<Option<Echo>> = vec![None, None];
    servers[h] = Some(Echo::new(lan.network(h)));
    let port = peer_ports_of(&flows, local, 1, 1)[0];
    let remote = SocketAddrV4::new(PEER, port);
    let mut clients = vec![open_from(&mut lan, port, 0, len)];
    echo_all(&mut lan, &mut servers, &mut clients, 5 * SECOND);
    assert_eq!((flows.redirected(1), flows.owner(local, remote)), (usize::from(redirected), Some(h)));
    let accepted = servers[h].as_ref().unwrap().connections[0].0;
    (lan, flows, servers, h, remote, accepted, clients[0].connection)
}

#[test]
fn held_flow_time_wait_answers_segments_and_reopens_cleanly() {
    let local = SocketAddrV4::new(ADDRESS, LISTEN);

    // 1. TIME-WAIT answers retransmitted FIN, stale ACK, and reopening SYN.
    for reuse in [false, true] {
        for (redirected, dispatch) in [(false, Dispatch::rss(2)), (true, Dispatch::rss(2)), (true, Dispatch::Queue0)] {
            let (mut lan, flows, _, h, remote, accepted, client) = open_held(reuse, 2 * SECOND, redirected, dispatch, 2 * MSS);
            let (log, drop_ack, cut) = install_tap(&mut lan, h);
            lan.network(h).close(accepted).unwrap();
            lan.run_draining(100_000, true);
            let stale_ack = {
                let g = log.lock().unwrap();
                let fin_seq = g.iter().find(|(f, fr, _)| *f == Some(h) && tcp_flags(l3(fr).unwrap()) & FIN != 0).map(|(_, fr, _)| seq_of(l3(fr).unwrap())).unwrap();
                g.iter().find(|(f, fr, _)| f.is_none() && tcp_flags(l3(fr).unwrap()) == ACK && ack_of(l3(fr).unwrap()) == fin_seq.wrapping_add(1)).unwrap().1.clone()
            };
            drop_ack.store(1, Ordering::Relaxed);
            lan.peer.network.close(client).unwrap();
            lan.run_draining(1_500_000, true);
            let snap = log.lock().unwrap().clone();
            let at = snap.iter().position(|(f, _, d)| *d && *f == Some(h)).unwrap();
            let final_ack = l3(&snap[at].1).unwrap().to_vec();
            let peer_fins: Vec<_> = (0..snap.len()).filter(|&i| snap[i].0.is_none() && tcp_flags(l3(&snap[i].1).unwrap()) & FIN != 0).collect();
            assert!(peer_fins.len() >= 2 && peer_fins[1] > at);
            let ans = member_answers(&log, peer_fins[1] + 1);
            assert!(!ans.is_empty() && ans.iter().all(|(f, a)| *f == Some(h) && normalized_tcp_hdr(a) == normalized_tcp_hdr(&final_ack)));
            assert!(lan.resets == vec![0, 0] && lan.peer_resets == 0);

            cut.store(1, Ordering::Relaxed);
            let before = log.lock().unwrap().len();
            lan.toward_port(stale_ack);
            lan.run_draining(50_000, true);
            let ans = member_answers(&log, before + 1);
            assert!(ans.len() == 1 && ans[0].0 == Some(h) && normalized_tcp_hdr(&ans[0].1) == normalized_tcp_hdr(&final_ack));

            let syn_seq = ack_of(&final_ack).wrapping_add(1_000_000);
            let before = log.lock().unwrap().len();
            lan.toward_port(tcp_eth(remote, local, syn_seq, 0, SYN));
            lan.run_draining(50_000, true);
            let ans = member_answers(&log, before + 1);
            assert_eq!(ans[0].0, Some(h));
            if reuse {
                assert_eq!((tcp_flags(&ans[0].1), ack_of(&ans[0].1)), (SYN | ACK, syn_seq.wrapping_add(1)));
            } else {
                assert_eq!(normalized_tcp_hdr(&ans[0].1), normalized_tcp_hdr(&final_ack));
            }
            cut.store(0, Ordering::Relaxed);
            let until = lan.now + 5 * SECOND;
            assert!(lan.run(until, |lan| {
                for m in lan.members.iter_mut().flatten() { drain_events(&mut m.network); }
                drain_events(&mut lan.peer.network);
                flows.redirected(1) == 0
            }));
            assert_eq!((flows.owner(local, remote), lan.resets), (Some(1), vec![0, 0]));
        }
    }

    // 2. Unreleased TIME-WAIT gives way to reopening SYN; releasing old handle keeps flow held.
    for redirected in [false, true] {
        let (mut lan, flows, mut servers, h, remote, accepted, client) = open_held(true, 60 * SECOND, redirected, Dispatch::rss(2), MSS);
        let (log, _, cut) = install_tap(&mut lan, h);
        lan.network(h).close(accepted).unwrap();
        lan.run_draining(100_000, false);
        lan.peer.network.close(client).unwrap();
        lan.run_draining(100_000, false);
        assert_eq!(lan.network(h).connection_info(accepted).unwrap().state, State::TimeWait);
        let peer_fin = log.lock().unwrap().iter().rev().find(|(f, fr, _)| f.is_none() && tcp_flags(l3(fr).unwrap()) & FIN != 0).map(|(_, fr, _)| seq_of(l3(fr).unwrap())).unwrap();
        cut.store(1, Ordering::Relaxed);
        let syn_seq = peer_fin.wrapping_add(1_000_000);
        let before = log.lock().unwrap().len();
        lan.toward_port(tcp_eth(remote, local, syn_seq, 0, SYN));
        let until = lan.now + 100_000;
        lan.run(until, |_| member_answers(&log, before).iter().any(|(_, ip)| tcp_flags(ip) & SYN != 0));
        let syn_ack = member_answers(&log, before).into_iter().find(|(f, ip)| *f == Some(h) && tcp_flags(ip) == SYN | ACK).map(|(_, ip)| seq_of(&ip)).unwrap();
        lan.run_draining(10_000, true);
        assert!(lan.network(h).connection_info(accepted).is_ok_and(|i| i.state == State::Closed));
        assert_eq!(flows.owner(local, remote), Some(h));
        lan.toward_port(tcp_eth(remote, local, syn_seq.wrapping_add(1), syn_ack.wrapping_add(1), ACK));
        let until = lan.now + 100_000;
        assert!(lan.run(until, |lan| {
            let s = servers[h].as_mut().unwrap();
            s.serve(lan.network(h));
            s.connections.len() == 2
        }));
        assert_eq!((lan.resets, flows.owner(local, remote)), (vec![0, 0], Some(h)));
    }
}

#[test]
fn redirected_flows_bound_counts_active_and_time_wait_flows() {
    let local = SocketAddrV4::new(ADDRESS, LISTEN);
    let make_bounded = |bound: usize, tw: u64| {
        let ownership = FlowOwnership::Hash { key: DEFAULT_FLOW_KEY.to_vec(), table: round_robin(2, TABLE) };
        let limits = SharedFlowLimits { redirected_flows: bound, ..flow_limits(2, INBOX) };
        let flows = SharedFlows::new(ownership, limits).unwrap();
        let table = neighbors_for(2);
        let stations = (0..2)
            .map(|k| {
                let mut c = flow_cfg(ADDRESS, PORT_MAC, MEMBER_CONNECTIONS);
                c.tcp.connection.time_wait_us = tw;
                join_station(&flows, &table, k, c)
            })
            .collect();
        (Lan::new(stations, Dispatch::rss(2), Some(flows.clone())), flows)
    };

    // 1. TIME-WAIT record occupies redirect slot until it expires.
    let (mut lan, flows) = make_bounded(1, 2 * SECOND);
    let mut servers: Vec<Option<Echo>> = vec![Some(Echo::new(lan.network(0))), None];
    let owned = peer_ports_of(&flows, local, 1, 2);
    let mut first = vec![open_from(&mut lan, owned[0], 0, MSS)];
    echo_all(&mut lan, &mut servers, &mut first, 5 * SECOND);
    lan.network(0).close(servers[0].as_ref().unwrap().connections[0].0).unwrap();
    lan.run_draining(100_000, true);
    lan.peer.network.close(first[0].connection).unwrap();
    lan.run_draining(100_000, true);
    let tw_start = lan.now;
    assert_eq!(flows.redirected(1), 1);
    let mut second = vec![open_from(&mut lan, owned[1], 1, MSS)];
    let until = lan.now + 500_000;
    lan.run(until, |lan| {
        servers[0].as_mut().unwrap().serve(lan.network(0));
        drain_events(lan.network(0));
        false
    });
    assert_eq!(lan.network(1).counters().redirects_dropped, 1);
    echo_all(&mut lan, &mut servers, &mut second, 7 * SECOND);
    assert!(lan.now > tw_start + SECOND && holder(&lan, &servers, owned[1]) == Some(0));

    // 2. Active flows beyond bound drop SYNs until owner starts listening.
    let (mut lan, flows) = make_bounded(2, 60 * SECOND);
    let mut servers: Vec<Option<Echo>> = vec![Some(Echo::new(lan.network(0))), None];
    let owned = peer_ports_of(&flows, local, 1, 4);
    let mut clients: Vec<_> = owned.iter().enumerate().map(|(i, &p)| open_from(&mut lan, p, i, MSS)).collect();
    let until = lan.now + 200_000;
    lan.run(until, |lan| {
        servers[0].as_mut().unwrap().serve(lan.network(0));
        false
    });
    let c = lan.network(1).counters();
    assert_eq!((flows.redirected(1), c.redirected, c.redirects_dropped, c.drops[DropReason::RedirectTableFull]), (2, 2, 2, 2));
    servers[1] = Some(Echo::new(lan.network(1)));
    echo_all(&mut lan, &mut servers, &mut clients, 5 * SECOND);
    lan.assert_no_resets();
    let held: Vec<_> = owned.iter().map(|&p| holder(&lan, &servers, p).unwrap()).collect();
    assert_eq!((held.iter().filter(|&&k| k == 0).count(), held.iter().filter(|&&k| k == 1).count()), (2, 2));
}

// ---------------------------------------------------------------------------
// 5. Core SharedFlows mechanics (ports, neighbor requirement, budget split, shared memory, frame pool)
// ---------------------------------------------------------------------------

#[test]
fn active_opens_avoid_listening_ports_share_across_destinations_and_require_neighbors() {
    let ownership = || FlowOwnership::Hash { key: DEFAULT_FLOW_KEY.to_vec(), table: vec![0, 1] };

    // 1. Active opens avoid another member's listening port, then take it once closed; duplicate join refused.
    let (flows, table) = (SharedFlows::new(ownership(), flow_limits(2, 64)).unwrap(), neighbors_for(2));
    let build = |k, ports: RangeInclusive<u16>| {
        let mut c = flow_cfg(ADDRESS, PORT_MAC, 24);
        c.ephemeral_ports = ports;
        join_station(&flows, &table, k, c)
    };
    let mut listening = build(1, 49152..=65535);
    let remote = SocketAddrV4::new(PEER, 7000);
    let owner = |p| flows.owner(SocketAddrV4::new(ADDRESS, p), remote);
    let start = (50000..).find(|&p| owner(p) == Some(1)).unwrap();
    let owned: Vec<u16> = (start..).filter(|&p| owner(p) == Some(0)).take(2).collect();
    let mut opening = build(0, start..=owned[1]);
    let l = listening.network.listen(owned[0], 1).unwrap();
    let first = opening.network.connect(remote.into()).unwrap();
    assert_eq!(opening.network.connection_info(first).unwrap().local.port(), owned[1]);
    listening.network.close_listener(l).unwrap();
    listening.drive(MS);
    let second = opening.network.connect(remote.into()).unwrap();
    assert_eq!(opening.network.connection_info(second).unwrap().local.port(), owned[0]);
    assert!(matches!(opening.network.connect(remote.into()), Err(Error::AddressNotAvailable)));
    assert!(matches!(
        Network::with_shared_flows(flow_cfg(ADDRESS, PORT_MAC, 24), Wire::ethernet(Queue::default(), Queue::default()), SECRET, 0, Some(&table), &flows, 1),
        Err(Error::InvalidConfig(_))
    ));

    // 2. Ports shared across destinations within member's own flows.
    let (flows, table) = (SharedFlows::new(ownership(), flow_limits(2, 64)).unwrap(), neighbors_for(2));
    let range = 50000..=50015;
    let build_sized = |k, conns| {
        let mut c = flow_cfg(ADDRESS, PORT_MAC, conns);
        c.ephemeral_ports = range.clone();
        Station::build(PacketLayer::Ethernet, |w| {
            c.tcp.max_buffer_bytes = c.buffer_budget(conns, &w).unwrap();
            Network::with_shared_flows(c, w, SECRET, 0, Some(&table), &flows, k)
        })
        .unwrap()
    };
    let (mut listening, mut opening) = (build_sized(1, 4), build_sized(0, 64));
    listening.network.listen(50003, 1).unwrap();
    let mut opened = 0;
    for d in 0..4 {
        let r = SocketAddrV4::new(PEER, 7000 + d);
        let want: Vec<u16> = range.clone().filter(|&p| p != 50003 && flows.owner(SocketAddrV4::new(ADDRESS, p), r) == Some(0)).collect();
        let mut taken = Vec::new();
        while let Ok(id) = opening.network.connect(r.into()) {
            taken.push(opening.network.connection_info(id).unwrap().local.port());
        }
        taken.sort_unstable();
        assert_eq!(taken, want);
        opened += taken.len();
    }
    assert!(opened > range.len());

    // 3. ARP link requires shared neighbor table; Fixed link does not.
    let flows = SharedFlows::new(ownership(), flow_limits(2, 64)).unwrap();
    let w = || Wire::ethernet(Queue::default(), Queue::default());
    assert!(matches!(Network::with_shared_flows(flow_cfg(ADDRESS, PORT_MAC, 24), w(), SECRET, 0, None, &flows, 0), Err(Error::InvalidConfig(_))));
    assert_eq!(flows.owner(SocketAddrV4::new(ADDRESS, LISTEN), remote), None);
    let table = neighbors_for(2);
    let _s0 = Network::with_shared_flows(flow_cfg(ADDRESS, PORT_MAC, 24), w(), SECRET, 0, Some(&table), &flows, 0).unwrap();
    assert!(flows.owner(SocketAddrV4::new(ADDRESS, LISTEN), remote).is_some());
    let mut fixed = flow_cfg(ADDRESS, PORT_MAC, 24);
    fixed.link = Link::Ethernet { local_mac: PORT_MAC, next_hop: EthernetNextHop::Fixed(PEER_MAC) };
    assert!(Network::with_shared_flows(fixed, w(), SECRET, 0, None, &flows, 1).is_ok());
}

#[test]
fn the_inbox_and_the_queue_share_a_drives_receive_budget() {
    let ownership = FlowOwnership::Hash { key: DEFAULT_FLOW_KEY.to_vec(), table: vec![0, 1] };
    let (flows, table) = (SharedFlows::new(ownership, flow_limits(2, 64)).unwrap(), neighbors_for(2));
    let mut stations: Vec<_> = (0..2).map(|k| join_station(&flows, &table, k, flow_cfg(ADDRESS, PORT_MAC, 24))).collect();
    let local = SocketAddrV4::new(ADDRESS, LISTEN);
    let port = (1024..).find(|&p| flows.owner(local, SocketAddrV4::new(PEER, p)) == Some(1)).unwrap();
    let mut bad_seg = tcp_eth(SocketAddrV4::new(PEER, port), local, 1, 1, ACK);
    bad_seg[50..52].fill(0);
    let rx = |s: &mut Station, budget| {
        let before = s.network.counters().handoffs_received;
        let rep = s.network.drive(MS, WorkBudget::new(budget, 8, 8, 8)).unwrap();
        (rep.received, (s.network.counters().handoffs_received - before) as usize)
    };
    stations[0].incoming.extend((0..24).map(|_| bad_seg.clone()));
    rx(&mut stations[0], 64);
    assert_eq!(stations[0].network.counters().handed_off, 24);
    stations[1].incoming.extend((0..24).map(|_| bad_seg.clone()));
    assert_eq!(rx(&mut stations[1], 0), (0, 0));
    assert_eq!(rx(&mut stations[1], 8), (4, 4));
    assert_eq!(rx(&mut stations[1], 7), (3, 4));
    stations[1].incoming.truncate(1);
    assert_eq!(rx(&mut stations[1], 8), (1, 7));
    assert_eq!(rx(&mut stations[1], 8), (0, 8));
    stations[1].incoming.extend((0..20).map(|_| bad_seg.clone()));
    assert_eq!(rx(&mut stations[1], 8), (7, 1));
    assert_eq!(stations[1].network.counters().handoffs_dropped, 0);
}

fn shared_memory_lan(extra: usize, memory: Option<ntcp::BufferMemory>) -> (Lan, SharedFlows, Vec<ConnId>) {
    let ownership = FlowOwnership::Hash { key: DEFAULT_FLOW_KEY.to_vec(), table: vec![0, 1] };
    let limits = SharedFlowLimits { memory_batch_bytes: 1, buffer_memory: memory, ..flow_limits(2, 64) };
    let flows = SharedFlows::new(ownership, limits).unwrap();
    let table = neighbors_for(2);
    let members: Vec<_> = (0..2)
        .map(|k| {
            Station::build(PacketLayer::Ethernet, |w| {
                let mut c = eth_arp_config(ADDRESS, PORT_MAC, None);
                c.tcp.max_connections = 24;
                c.tcp.max_buffer_bytes = c.buffer_budget(1, &w).unwrap() + extra;
                Network::with_shared_flows(c, w, SECRET, 0, Some(&table), &flows, k)
            })
            .unwrap()
        })
        .collect();
    let mut lan = Lan::new(members, Dispatch::Queue0, Some(flows.clone()));
    let listener = lan.peer.network.listen(7000, 4).unwrap();
    let to = SocketAddr::new(PEER.into(), 7000);
    let ids: Vec<_> = (0..2).map(|k| lan.network(k).connect(to).unwrap()).collect();
    assert!(lan.run(5 * SECOND, |lan| {
        while lan.peer.network.accept(listener).is_ok() {}
        (0..2).all(|k| lan.network(k).connection_info(ids[k]).unwrap().state == State::Established)
    }));
    (lan, flows, ids)
}

fn measure_write_cost(data: &[u8]) -> (usize, usize) {
    let (mut lan, flows, ids) = shared_memory_lan(1 << 30, None);
    let mem = flows.buffer_memory().unwrap();
    let base = mem.buffer_bytes();
    assert_eq!(mem.connections(), 2);
    lan.network(0).try_write(ids[0], data, WriteOptions::default()).unwrap();
    (base, mem.buffer_bytes() - base)
}

#[test]
fn shared_buffer_memory_defaults_and_self_write_wake() {
    let ownership = || FlowOwnership::Hash { key: DEFAULT_FLOW_KEY.to_vec(), table: vec![0, 1] };
    assert_eq!((flow_limits(2, 64).memory_batch_bytes, SharedFlowLimits::new(2, 64, 1500, MEMBER_CONNECTIONS)), (1 << 20, flow_limits(2, 64)));
    assert!(SharedFlows::new(ownership(), flow_limits(2, 64)).unwrap().buffer_memory().is_some());
    assert!(SharedFlows::new(ownership(), SharedFlowLimits { memory_batch_bytes: 0, ..flow_limits(2, 64) }).unwrap().buffer_memory().is_none());
    for (low, pressure, high, valid) in [(1, 2, 3, true), (2, 2, 3, false), (1, 4, 3, false)] {
        let l = SharedFlowLimits { buffer_memory: Some(ntcp::BufferMemory { low, pressure, high }), ..flow_limits(2, 64) };
        assert_eq!(SharedFlows::new(ownership(), l).is_ok(), valid);
    }

    let data = vec![5u8; 2896];
    let (charged, write_cost) = measure_write_cost(&data);
    let high = charged + write_cost * 3 / 2;
    let (mut lan, flows, ids) = shared_memory_lan(1 << 30, Some(ntcp::BufferMemory { low: charged / 2, pressure: high, high }));
    let mem = flows.buffer_memory().unwrap().clone();
    assert_eq!(lan.network(0).try_write(ids[0], &data, WriteOptions::default()).unwrap().accepted, data.len());
    let taken = write_all(lan.network(1), ids[1], &data);
    assert!(taken < data.len() && mem.waiting(1));
    lan.step();
    assert!(!drain_events(lan.network(1)).contains(&Event::Writable(ids[1])));
    assert!(lan.network(1).readiness(ids[1]).unwrap().writable);
    lan.members[0] = None;
    assert!(mem.waiting(1));
    assert_eq!(lan.network(1).try_write(ids[1], &data[taken..taken + 1], WriteOptions::default()).unwrap().accepted, 1);
    assert!(drain_events(lan.network(1)).contains(&Event::Writable(ids[1])));
    assert_eq!(lan.network(1).try_write(ids[1], &data[taken + 1..], WriteOptions::default()).unwrap().accepted, data.len() - taken - 1);
}

#[cfg(target_os = "linux")]
#[test]
fn shared_buffer_memory_wakes_other_members_on_abort_leave_and_refused_open() {
    use common::wake_fd::WakeFd;

    let data = vec![5u8; 2896];
    let (base_charged, write_cost) = measure_write_cost(&data);

    // 1. Abort returns memory and wakes member 1 via WakeFd.
    let (mut lan, flows, ids) = shared_memory_lan(write_cost * 3 / 4, None);
    let mem = flows.buffer_memory().unwrap().clone();
    let wake = WakeFd::new();
    lan.network(1).set_neighbor_wake_fd(wake.clone_fd()).unwrap();
    assert_eq!(lan.network(0).try_write(ids[0], &data, WriteOptions::default()).unwrap().accepted, data.len());
    let mut taken = write_all(lan.network(1), ids[1], &data);
    assert!(taken < data.len() && mem.waiting(1));
    let retry = |lan: &mut Lan, taken: &mut usize| {
        if drain_events(lan.network(1)).contains(&Event::Writable(ids[1])) {
            *taken += write_all(lan.network(1), ids[1], &data[*taken..]);
        }
    };
    lan.step();
    retry(&mut lan, &mut taken);
    wake.poll_and_reset(0);
    lan.network(0).abort(ids[0]).unwrap();
    let held = lan.network(0).counters().buffer_bytes;
    let mut woken = false;
    while lan.network(0).counters().buffer_bytes > held - write_cost / 2 {
        assert!(lan.now < 200 * SECOND);
        lan.now += SECOND;
        lan.step();
        drain_events(lan.network(0));
        woken |= wake.poll_and_reset(0);
        if !woken {
            retry(&mut lan, &mut taken);
        }
    }
    assert!(woken && !mem.waiting(1));
    let now = lan.now;
    let rep = lan.network(1).drive(now, BUDGET).unwrap();
    assert!(rep.events_pending && drain_events(lan.network(1)).contains(&Event::Writable(ids[1])));
    assert_eq!(lan.network(1).try_write(ids[1], &data[taken..], WriteOptions::default()).unwrap().accepted, data.len() - taken);

    // 2. Member 0 leaving wakes member 1 immediately without driving.
    let high = base_charged + write_cost * 3 / 2;
    let (mut lan, flows, ids) = shared_memory_lan(1 << 30, Some(ntcp::BufferMemory { low: base_charged / 2, pressure: high, high }));
    let mem = flows.buffer_memory().unwrap().clone();
    let wake = WakeFd::new();
    lan.network(1).set_neighbor_wake_fd(wake.clone_fd()).unwrap();
    lan.network(0).try_write(ids[0], &data, WriteOptions::default()).unwrap();
    let taken = write_all(lan.network(1), ids[1], &data);
    assert!(taken < data.len() && mem.waiting(1));
    lan.step();
    drain_events(lan.network(1));
    wake.poll_and_reset(0);
    lan.members[0] = None;
    assert!(wake.poll_and_reset(0) && mem.connections() == 1);
    lan.step();
    assert!(!mem.waiting(1));
    assert_eq!(lan.network(1).try_write(ids[1], &data[taken..], WriteOptions::default()).unwrap().accepted, data.len() - taken);

    // 3. Refused connect() returning tx timestamp memory wakes member 1 outside drive().
    let build_refused = |memory: Option<ntcp::BufferMemory>| {
        let ownership = FlowOwnership::Hash { key: DEFAULT_FLOW_KEY.to_vec(), table: vec![0, 1] };
        let limits = SharedFlowLimits { memory_batch_bytes: 1, buffer_memory: memory, ..flow_limits(2, 64) };
        let flows = SharedFlows::new(ownership, limits).unwrap();
        let table = neighbors_for(2);
        let members: Vec<_> = (0..2)
            .map(|k| {
                let mut c = eth_arp_config(ADDRESS, PORT_MAC, None);
                c.tcp.max_connections = 24;
                if k == 0 {
                    c.tx_timestamp_phases = 2;
                    c.rx_timestamp_ranges = 1 << 24;
                } else {
                    c.tcp.connection.send_capacity = 1 << 18;
                }
                join_station(&flows, &table, k, c)
            })
            .collect();
        let mut lan = Lan::new(members, Dispatch::Queue0, Some(flows.clone()));
        let listener = lan.peer.network.listen(7000, 4).unwrap();
        let id = lan.network(1).connect(SocketAddr::new(PEER.into(), 7000)).unwrap();
        assert!(lan.run(5 * SECOND, |lan| {
            while lan.peer.network.accept(listener).is_ok() {}
            lan.network(1).connection_info(id).unwrap().state == State::Established
        }));
        assert_eq!(lan.network(1).try_write(id, &vec![4u8; 128 << 10], WriteOptions::default()).unwrap().accepted, 128 << 10);
        (lan, flows, id)
    };
    let (lan, flows, _) = build_refused(None);
    let charged = flows.buffer_memory().unwrap().buffer_bytes();
    drop((lan, flows));
    let high = charged + (8 << 10);
    let (mut lan, flows, id) = build_refused(Some(ntcp::BufferMemory { low: high / 2, pressure: high, high }));
    let mem = flows.buffer_memory().unwrap().clone();
    let wake = WakeFd::new();
    lan.network(1).set_neighbor_wake_fd(wake.clone_fd()).unwrap();
    assert!(matches!(lan.network(1).try_write(id, &vec![5u8; 4096], WriteOptions::default()), Err(Error::WouldBlock(_))));
    lan.step();
    drain_events(lan.network(1));
    wake.poll_and_reset(0);
    assert!(matches!(lan.network(0).connect(SocketAddr::new(PEER.into(), 7000)), Err(Error::NoMemory)));
    assert!(wake.poll_and_reset(0) && lan.network(0).counters().memory_refused_opens == 1);
    assert_eq!(mem.buffer_bytes(), lan.network(0).counters().buffer_bytes + lan.network(1).counters().buffer_bytes);
}

#[test]
fn handoffs_move_frames_the_receiving_member_holds_for_another() {
    let ownership = FlowOwnership::Hash { key: DEFAULT_FLOW_KEY.to_vec(), table: round_robin(2, 16) };
    let (flows, table) = (SharedFlows::new(ownership, flow_limits(2, 64)).unwrap(), neighbors_for(2));
    let members: Vec<_> = (0..2)
        .map(|k| {
            Station::build(PacketLayer::Ethernet, |w| {
                let w = if k == 0 { w.with_frame_pool(512, 448) } else { w };
                Network::with_shared_flows(flow_cfg(ADDRESS, PORT_MAC, MEMBER_CONNECTIONS), w, SECRET, 0, Some(&table), &flows, k)
            })
            .unwrap()
        })
        .collect();
    let lan = Lan::new(members, Dispatch::Queue0, Some(flows));
    let (mut lan, servers) = passive(lan, 12, 3000, 10 * SECOND);
    let (c0, c1) = (lan.network(0).counters(), lan.network(1).counters());
    assert!(c0.handed_off > 0 && c1.handoffs_received > 0 && c1.received == 0);
    assert_eq!((c0.rx_frames_held, c0.rx_frames_copied), (0, 0));

    let local = SocketAddrV4::new(ADDRESS, LISTEN);
    let p = (30_000..).find(|&p| lan.flows.as_ref().unwrap().owner(local, SocketAddrV4::new(PEER, p)) == Some(1)).unwrap();
    let far = lan.peer.network.connect_from(SocketAddr::new(ADDRESS.into(), LISTEN), Some(p)).unwrap();
    let mut srv_c = None;
    let until = lan.now + 2 * SECOND;
    assert!(lan.run(until, |lan| {
        if let Ok(a) = lan.network(1).accept(servers[1].listener) {
            srv_c = Some(a);
        }
        srv_c.is_some()
    }));
    let near = srv_c.unwrap();
    let data = payload(99, 3000);
    lan.peer.network.try_write(far, &data, WriteOptions::default()).unwrap();
    lan.run_draining(50 * MS, false);
    assert!(lan.network(0).counters().rx_frames_held >= data.len().div_ceil(1460));
    assert_eq!(read_all(lan.network(1), near), data);
    assert_eq!((lan.network(0).counters().rx_frames_held, lan.network(0).counters().rx_frames_copied), (0, 0));
}
