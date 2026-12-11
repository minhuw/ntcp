// Networks on the queues of one Ethernet port that share its flows, driven
// over an in-memory LAN on which the port cannot steer: every frame to the
// port reaches the first member's queue, which hands each packet of another
// member's flow to that member. A peer station with its own MAC and tables
// opens connections to them and accepts theirs.
mod frame_pool;

use ntcp_io::{PacketIo, PacketLayer, ReceivedPacket, RxFrame, TxOutcome};
use ntcp_native::*;
use std::{
    collections::VecDeque,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::{Arc, Mutex},
};

const SECOND: u64 = 1_000_000;
const STEP: u64 = 1_000;
const BUDGET: WorkBudget = WorkBudget::new(32, 32, 32, 32);
const PORT_MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
const PEER_MAC: [u8; 6] = [2, 0, 0, 0, 0, 2];
const SHARED: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const PEER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 100);
const SERVICE: u16 = 80;
const PEER_SERVICE: u16 = 7000;
const CONNECTIONS: usize = 12;

type Queue = Arc<Mutex<VecDeque<Vec<u8>>>>;

struct Port {
    incoming: Queue,
    outgoing: Queue,
    // A queue receiving into a pool it hands frames of over by reference
    // (`frame_pool`), as a DPDK queue does; None copies.
    pool: Option<frame_pool::Pool>,
}
impl Port {
    fn take(&mut self, out: &mut [u8]) -> Option<usize> {
        let frame = self.incoming.lock().unwrap().pop_front()?;
        out[..frame.len()].copy_from_slice(&frame);
        Some(frame.len())
    }
}
impl PacketIo for Port {
    fn layer(&self) -> PacketLayer {
        PacketLayer::Ethernet
    }
    fn max_packet_len(&self) -> Option<usize> {
        Some(1514)
    }
    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> {
        Ok(self.take(out))
    }
    fn receive_frame(
        &mut self,
        scratch: &mut [u8],
        frame: &mut Option<RxFrame>,
    ) -> io::Result<Option<ReceivedPacket>> {
        let Some(mut pool) = self.pool.take() else {
            let Some(len) = self.take(scratch) else {
                return Ok(None);
            };
            *frame = Some(RxFrame::copy_from_slice(&scratch[..len]));
            return Ok(Some(ReceivedPacket {
                len,
                timestamps: Default::default(),
                tcp_segment_size: None,
                l4_checksum: Default::default(),
            }));
        };
        let received = pool.receive_with(
            |out| {
                Ok(self.take(out).map(|len| ReceivedPacket {
                    len,
                    timestamps: Default::default(),
                    tcp_segment_size: None,
                    l4_checksum: Default::default(),
                }))
            },
            frame,
        );
        self.pool = Some(pool);
        received
    }
    fn rx_frame_budget(&self) -> Option<usize> {
        self.pool.as_ref().map(frame_pool::Pool::budget)
    }
    fn rx_frames_outstanding(&self) -> Option<usize> {
        self.pool.as_ref().map(frame_pool::Pool::outstanding)
    }
    fn transmit(&mut self, frame: &[u8]) -> io::Result<TxOutcome> {
        self.outgoing.lock().unwrap().push_back(frame.to_vec());
        Ok(TxOutcome::Submitted)
    }
}

struct Station {
    network: Network<Port>,
    incoming: Queue,
    outgoing: Queue,
}
impl Station {
    fn new(build: impl FnOnce(Port) -> Network<Port>) -> Self {
        let (incoming, outgoing) = (Queue::default(), Queue::default());
        let network = build(Port {
            incoming: incoming.clone(),
            outgoing: outgoing.clone(),
            pool: None,
        });
        Self {
            network,
            incoming,
            outgoing,
        }
    }
    fn sent(&self) -> Vec<Vec<u8>> {
        self.outgoing.lock().unwrap().drain(..).collect()
    }
}

fn config(local: Ipv4Addr, mac: [u8; 6]) -> NetworkConfig {
    let mut config = NetworkConfig::new(IpAddr::V4(local), 1500);
    config.tcp.max_connections = 2 * CONNECTIONS;
    config.tcp.max_listeners = 1;
    config.tcp.connection.send_capacity = 4096;
    config.tcp.connection.receive_capacity = 4096;
    config.link = Link::Ethernet {
        local_mac: mac,
        next_hop: EthernetNextHop::Arp {
            prefix_len: 24,
            gateway: None,
        },
    };
    config
}
fn limits(members: usize) -> SharedFlowLimits {
    SharedFlowLimits {
        members,
        inbox_packets: 64,
        packet_bytes: 1500,
        redirected_flows: 64,
        ..SharedFlowLimits::default()
    }
}
fn neighbors(members: usize) -> SharedNeighbors {
    let limits = SharedNeighborLimits {
        members,
        entries: 8,
        held: members * (2 * CONNECTIONS + 1),
        replies: 4,
    };
    SharedNeighbors::new(PORT_MAC, SECOND, limits).unwrap()
}
fn members(
    addresses: &[Ipv4Addr],
    neighbors: &SharedNeighbors,
    flows: &SharedFlows,
) -> Vec<Station> {
    addresses
        .iter()
        .enumerate()
        .map(|(k, &address)| {
            Station::new(|port| {
                let config = config(address, PORT_MAC);
                Network::with_shared_flows(config, port, [7; 32], 0, Some(neighbors), flows, k)
                    .unwrap()
            })
        })
        .collect()
}
fn peer() -> Station {
    Station::new(|port| {
        let mut config = config(PEER, PEER_MAC);
        config.tcp.max_connections = 4 * CONNECTIONS;
        Network::new(config, port, [9; 32], 0).unwrap()
    })
}

// The TCP flags of an IPv4 frame.
fn tcp_flags(frame: &[u8]) -> Option<u8> {
    let ip = frame.get(14..34)?;
    if frame[12..14] != [8, 0] || ip[9] != 6 {
        return None;
    }
    frame.get(14 + usize::from(ip[0] & 15) * 4 + 13).copied()
}

struct Lan {
    members: Vec<Station>,
    peer: Station,
    now: u64,
    resets: usize,
}
impl Lan {
    // One drive of every station; everything to the port reaches the first
    // member's queue.
    fn step(&mut self) {
        self.now += STEP;
        for member in &mut self.members {
            member.network.drive(self.now, BUDGET).unwrap();
            for frame in member.sent() {
                self.resets += usize::from(tcp_flags(&frame).is_some_and(|f| f & 4 != 0));
                self.peer.incoming.lock().unwrap().push_back(frame);
            }
        }
        self.peer.network.drive(self.now, BUDGET).unwrap();
        for frame in self.peer.sent() {
            self.resets += usize::from(tcp_flags(&frame).is_some_and(|f| f & 4 != 0));
            self.members[0].incoming.lock().unwrap().push_back(frame);
        }
    }
}

fn payload(seed: usize) -> Vec<u8> {
    (0..3000).map(|i| (i * 7 + seed * 13) as u8).collect()
}

// One connection's two ends, each sending the other its payload.
struct Pair {
    // The member and its end, which it accepted (or opened); the peer's end.
    member: usize,
    passive: bool,
    near: ConnId,
    far: ConnId,
    near_data: (usize, Vec<u8>),
    far_data: (usize, Vec<u8>),
    seed: usize,
}

fn pump(network: &mut Network<Port>, id: ConnId, data: &[u8], progress: &mut (usize, Vec<u8>)) {
    if progress.0 < data.len()
        && let Ok(receipt) = network.try_write(id, &data[progress.0..], WriteOptions::default())
    {
        progress.0 += receipt.accepted;
    }
    let mut out = [0; 4096];
    while let Ok(ReadOutcome::Data { len, .. }) = network.try_read(id, &mut out) {
        progress.1.extend_from_slice(&out[..len]);
    }
}

// Every member listens on SERVICE and the peer on PEER_SERVICE; the peer
// opens CONNECTIONS connections to each of `targets`, and every member two
// to the peer. Each connection carries a payload each way.
fn exchange(lan: &mut Lan, targets: &[Ipv4Addr]) -> Vec<Pair> {
    let listeners: Vec<_> = lan
        .members
        .iter_mut()
        .map(|m| m.network.listen(SERVICE, CONNECTIONS).unwrap())
        .collect();
    let peer_listener = lan
        .peer
        .network
        .listen(PEER_SERVICE, 4 * CONNECTIONS)
        .unwrap();
    let mut pending: Vec<ConnId> = Vec::new();
    for &target in targets {
        for _ in 0..CONNECTIONS {
            let to = SocketAddr::new(target.into(), SERVICE);
            pending.push(lan.peer.network.connect(to).unwrap());
        }
    }
    let mut outbound: Vec<(usize, ConnId)> = Vec::new();
    for (k, member) in lan.members.iter_mut().enumerate() {
        for _ in 0..2 {
            let to = SocketAddr::new(PEER.into(), PEER_SERVICE);
            outbound.push((k, member.network.connect(to).unwrap()));
        }
    }
    let total = pending.len() + outbound.len();
    let mut pairs: Vec<Pair> = Vec::new();
    while lan.now < 20 * SECOND {
        lan.step();
        for (k, listener) in listeners.iter().enumerate() {
            while let Ok(near) = lan.members[k].network.accept(*listener) {
                let peer_end = lan.members[k].network.connection_info(near).unwrap().peer;
                let at = pending
                    .iter()
                    .position(|&c| lan.peer.network.connection_info(c).unwrap().local == peer_end)
                    .unwrap();
                pairs.push(Pair {
                    member: k,
                    passive: true,
                    near,
                    far: pending.swap_remove(at),
                    near_data: (0, Vec::new()),
                    far_data: (0, Vec::new()),
                    seed: pairs.len(),
                });
            }
        }
        while let Ok(far) = lan.peer.network.accept(peer_listener) {
            let member_end = lan.peer.network.connection_info(far).unwrap().peer;
            let at = outbound
                .iter()
                .position(|&(k, c)| {
                    lan.members[k].network.connection_info(c).unwrap().local == member_end
                })
                .unwrap();
            let (member, near) = outbound.swap_remove(at);
            pairs.push(Pair {
                member,
                passive: false,
                near,
                far,
                near_data: (0, Vec::new()),
                far_data: (0, Vec::new()),
                seed: pairs.len(),
            });
        }
        for pair in &mut pairs {
            let data = payload(pair.seed);
            let member = &mut lan.members[pair.member].network;
            pump(member, pair.near, &data, &mut pair.near_data);
            pump(&mut lan.peer.network, pair.far, &data, &mut pair.far_data);
        }
        if pairs.len() == total
            && pairs.iter().all(|p| {
                p.near_data.1.len() == payload(p.seed).len()
                    && p.far_data.1.len() == payload(p.seed).len()
            })
        {
            break;
        }
    }
    assert_eq!(pairs.len(), total, "connections established");
    for pair in &pairs {
        let data = payload(pair.seed);
        assert_eq!(pair.near_data.1, data, "member {}", pair.member);
        assert_eq!(pair.far_data.1, data, "peer of member {}", pair.member);
        let info = lan.members[pair.member]
            .network
            .connection_info(pair.near)
            .unwrap();
        assert_eq!(info.state, State::Established);
    }
    pairs
}

fn lan(members: Vec<Station>) -> Lan {
    Lan {
        members,
        peer: peer(),
        now: 0,
        resets: 0,
    }
}

// Three members of one address, a flow table of 16 entries.
#[cfg(unix)]
#[test]
fn members_of_one_address_take_every_flow_handed_from_one_unsteered_queue() {
    use std::io::Read;
    const MEMBERS: usize = 3;
    let table = (0..16).map(|i| i % MEMBERS).collect();
    let ownership = FlowOwnership::Hash {
        key: DEFAULT_FLOW_KEY.to_vec(),
        table,
    };
    let flows = SharedFlows::new(ownership, limits(MEMBERS)).unwrap();
    let neighbors = neighbors(MEMBERS);
    let mut lan = lan(members(&[SHARED; MEMBERS], &neighbors, &flows));
    // The second member blocks on one descriptor for both memberships.
    let (mut reader, writer) = io::pipe().unwrap();
    lan.members[1]
        .network
        .set_neighbor_wake_fd(std::os::fd::OwnedFd::from(writer))
        .unwrap();
    let pairs = exchange(&mut lan, &[SHARED]);
    // The peer's connections were divided among every member, each
    // accepted by the member owning its flow; the members' own opens chose
    // ports whose flows they own.
    for k in 0..MEMBERS {
        assert!(
            pairs.iter().any(|p| p.member == k && p.passive),
            "member {k} accepted none"
        );
    }
    for pair in &pairs {
        let info = lan.members[pair.member]
            .network
            .connection_info(pair.near)
            .unwrap();
        let (SocketAddr::V4(local), SocketAddr::V4(remote)) = (info.local, info.peer) else {
            unreachable!()
        };
        assert_eq!(flows.owner(local, remote), Some(pair.member));
    }
    assert_eq!(lan.resets, 0);
    let counters: Vec<_> = lan.members.iter().map(|m| m.network.counters().unwrap()).collect();
    assert!(counters[0].handed_off > 0);
    assert_eq!(counters[0].handoffs_received, 0);
    for (k, c) in counters.iter().enumerate() {
        assert_eq!(c.handoffs_dropped, 0, "member {k}");
        if k != 0 {
            assert!(c.handoffs_received > 0, "member {k}");
            assert_eq!(c.handed_off, 0, "member {k}");
            // Its queue received nothing: everything came handed over.
            assert_eq!(c.received, 0, "member {k}");
        }
    }
    let handed: u64 = counters.iter().map(|c| c.handoffs_received).sum();
    assert_eq!(handed, counters[0].handed_off);
    // A local port whose flow to the peer another member owns is refused;
    // one whose flow it owns is not.
    let to = SocketAddr::new(PEER.into(), PEER_SERVICE);
    let remote = SocketAddrV4::new(PEER, PEER_SERVICE);
    let foreign = (1..)
        .find(|&p| flows.owner(SocketAddrV4::new(SHARED, p), remote) == Some(2))
        .unwrap();
    assert!(matches!(
        lan.members[1].network.connect_from(to, Some(foreign)),
        Err(Error::InvalidConfig(_))
    ));
    let own = (1..)
        .find(|&p| p != SERVICE && flows.owner(SocketAddrV4::new(SHARED, p), remote) == Some(1))
        .unwrap();
    lan.members[1].network.connect_from(to, Some(own)).unwrap();
    // Handoffs to the second member wrote its descriptor, one count at a
    // time; leaving closes it.
    lan.members.truncate(1);
    let mut written = Vec::new();
    reader.read_to_end(&mut written).unwrap();
    assert!(!written.is_empty() && written.len() % 8 == 0);
}

// Two members with their own addresses; everything still reaches the
// first member's queue.
#[test]
fn members_by_address_take_the_flows_of_their_address_from_one_queue() {
    let addresses = [SHARED, Ipv4Addr::new(10, 0, 0, 2)];
    let flows = SharedFlows::new(FlowOwnership::ByAddress, limits(2)).unwrap();
    let neighbors = neighbors(2);
    let mut lan = lan(members(&addresses, &neighbors, &flows));
    let pairs = exchange(&mut lan, &addresses);
    for pair in &pairs {
        let info = lan.members[pair.member]
            .network
            .connection_info(pair.near)
            .unwrap();
        assert_eq!(info.local.ip(), IpAddr::V4(addresses[pair.member]));
    }
    assert_eq!(
        pairs.iter().filter(|p| p.member == 1).count(),
        CONNECTIONS + 2
    );
    assert_eq!(lan.resets, 0);
    let (first, second) = (
        lan.members[0].network.counters().unwrap(),
        lan.members[1].network.counters().unwrap(),
    );
    assert!(first.handed_off > 0);
    assert_eq!(second.handoffs_received, first.handed_off);
    assert_eq!(first.handoffs_dropped + second.handoffs_dropped, 0);
}

// An active open takes no port another member listens on, and takes it
// once that listener is gone.
#[test]
fn active_opens_avoid_every_members_listening_ports() {
    let ownership = FlowOwnership::Hash {
        key: DEFAULT_FLOW_KEY.to_vec(),
        table: vec![0, 1],
    };
    let flows = SharedFlows::new(ownership, limits(2)).unwrap();
    let table = neighbors(2);
    let build = |k: usize, ports: std::ops::RangeInclusive<u16>| {
        Station::new(|port| {
            let mut config = config(SHARED, PORT_MAC);
            config.ephemeral_ports = ports;
            Network::with_shared_flows(config, port, [7; 32], 0, Some(&table), &flows, k).unwrap()
        })
    };
    let mut listening = build(1, 49152..=65535);
    // A range from a port whose flow to the peer the listening member owns
    // to the second one the opening member owns.
    let remote = SocketAddrV4::new(PEER, PEER_SERVICE);
    let owner = |p| flows.owner(SocketAddrV4::new(SHARED, p), remote);
    let start = (50000..).find(|&p| owner(p) == Some(1)).unwrap();
    let owned: Vec<u16> = (start..).filter(|&p| owner(p) == Some(0)).take(2).collect();
    let mut opening = build(0, start..=owned[1]);
    let listener = listening.network.listen(owned[0], 1).unwrap();
    let to = SocketAddr::V4(remote);
    let local = |s: &Station, c| s.network.connection_info(c).unwrap().local.port();
    let first = opening.network.connect(to).unwrap();
    assert_eq!(local(&opening, first), owned[1]);
    listening.network.close_listener(listener).unwrap();
    listening.network.drive(STEP, BUDGET).unwrap();
    let second = opening.network.connect(to).unwrap();
    assert_eq!(local(&opening, second), owned[0]);
    // The range's other ports are the listening member's flows.
    assert!(matches!(
        opening.network.connect(to),
        Err(Error::AddressNotAvailable)
    ));
    // A member number joins once.
    let port = Port {
        incoming: Queue::default(),
        outgoing: Queue::default(),
        pool: None,
    };
    let config = config(SHARED, PORT_MAC);
    assert!(matches!(
        Network::with_shared_flows(config, port, [7; 32], 0, Some(&table), &flows, 1),
        Err(Error::InvalidConfig(_))
    ));
}

// A member's ephemeral ports are shared across destinations as a single
// Network's are, within its own flows: to each destination it takes
// exactly the ports of the range whose flow to it the member owns, but no
// port another member listens on, each once; so its opens to several
// destinations outnumber the range.
#[test]
fn a_members_ports_are_shared_across_destinations_within_its_flows() {
    let ownership = FlowOwnership::Hash {
        key: DEFAULT_FLOW_KEY.to_vec(),
        table: vec![0, 1],
    };
    let flows = SharedFlows::new(ownership, limits(2)).unwrap();
    // Room for every connection's output held on a resolution.
    let limits = SharedNeighborLimits {
        members: 2,
        entries: 8,
        held: 2 * 65,
        replies: 4,
    };
    let table = SharedNeighbors::new(PORT_MAC, SECOND, limits).unwrap();
    let range = 50000..=50015;
    let build = |k: usize, connections: usize| {
        let range = range.clone();
        Station::new(|port| {
            let mut config = config(SHARED, PORT_MAC);
            config.ephemeral_ports = range;
            config.tcp.max_connections = connections;
            config.tcp.max_buffer_bytes = config.buffer_budget(connections, &port).unwrap();
            Network::with_shared_flows(config, port, [7; 32], 0, Some(&table), &flows, k).unwrap()
        })
    };
    let mut listening = build(1, 4);
    let mut opening = build(0, 64);
    let listened = 50003;
    listening.network.listen(listened, 1).unwrap();
    let mut opened = 0;
    for d in 0..4 {
        let remote = SocketAddrV4::new(PEER, PEER_SERVICE + d);
        let owned: Vec<u16> = range
            .clone()
            .filter(|&p| p != listened)
            .filter(|&p| flows.owner(SocketAddrV4::new(SHARED, p), remote) == Some(0))
            .collect();
        let mut taken = Vec::new();
        loop {
            match opening.network.connect(SocketAddr::V4(remote)) {
                Ok(id) => taken.push(opening.network.connection_info(id).unwrap().local.port()),
                Err(Error::AddressNotAvailable) => break,
                Err(e) => panic!("{e:?}"),
            }
        }
        taken.sort_unstable();
        assert_eq!(taken, owned, "destination {d}");
        opened += taken.len();
    }
    assert!(opened > range.len(), "{opened}");
}

fn port() -> Port {
    Port {
        incoming: Queue::default(),
        outgoing: Queue::default(),
        pool: None,
    }
}

// ARP for the port reaches the queue the NIC puts it on, so on an ARP link
// a member shares the port's neighbor table: without it, it is refused and
// joins nothing. A fixed next hop needs no table.
#[test]
fn members_on_an_arp_link_share_its_neighbor_table() {
    let ownership = FlowOwnership::Hash {
        key: DEFAULT_FLOW_KEY.to_vec(),
        table: vec![0, 1],
    };
    let flows = SharedFlows::new(ownership, limits(2)).unwrap();
    let local = SocketAddrV4::new(SHARED, SERVICE);
    let remote = SocketAddrV4::new(PEER, PEER_SERVICE);
    let config = || config(SHARED, PORT_MAC);
    let alone = Network::with_shared_flows(config(), port(), [7; 32], 0, None, &flows, 0);
    assert!(matches!(alone, Err(Error::InvalidConfig(_))));
    assert_eq!(flows.owner(local, remote), None);
    let table = neighbors(2);
    let shared = Network::with_shared_flows(config(), port(), [7; 32], 0, Some(&table), &flows, 0);
    assert!(shared.is_ok() && flows.owner(local, remote).is_some());
    let mut fixed = config();
    fixed.link = Link::Ethernet {
        local_mac: PORT_MAC,
        next_hop: EthernetNextHop::Fixed(PEER_MAC),
    };
    assert!(Network::with_shared_flows(fixed, port(), [7; 32], 0, None, &flows, 1).is_ok());
}

// A segment from the peer's `port` to SERVICE on the shared address, its
// TCP checksum left zero: members key it by its flow, and the owner's Host
// discards it.
fn segment(port: u16) -> Vec<u8> {
    let mut frame = [PORT_MAC, PEER_MAC].concat();
    frame.extend_from_slice(&[8, 0, 0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0]);
    frame.extend_from_slice(&PEER.octets());
    frame.extend_from_slice(&SHARED.octets());
    let mut sum: u32 = frame[14..34]
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], c[1]])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    frame[24..26].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    frame.extend_from_slice(&port.to_be_bytes());
    frame.extend_from_slice(&SERVICE.to_be_bytes());
    frame.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0x10, 0x10, 0, 0, 0, 0, 0]);
    frame
}

// One drive of `station` with `receive` packets of budget: the packets it
// took from its queue and from its inbox.
fn receive(station: &mut Station, now: u64, receive: usize) -> (usize, usize) {
    let before = station.network.counters().unwrap().handoffs_received;
    let report = station
        .network
        .drive(now, WorkBudget::new(receive, 8, 8, 8))
        .unwrap();
    let handed = station.network.counters().unwrap().handoffs_received - before;
    (report.received, handed as usize)
}

// Other members can keep an inbox full however fast it drains, so it takes
// at most half of a drive's receive budget, rounded up, before the member's
// own queue, and after it what the queue leaves; the queue takes what the
// inbox leaves.
#[test]
fn the_inbox_and_the_queue_share_a_drives_receive_budget() {
    let ownership = FlowOwnership::Hash {
        key: DEFAULT_FLOW_KEY.to_vec(),
        table: vec![0, 1],
    };
    let flows = SharedFlows::new(ownership, limits(2)).unwrap();
    let neighbors = neighbors(2);
    let mut stations = members(&[SHARED; 2], &neighbors, &flows);
    let local = SocketAddrV4::new(SHARED, SERVICE);
    let port = (1024..)
        .find(|&p| flows.owner(local, SocketAddrV4::new(PEER, p)) == Some(1))
        .unwrap();
    let queue = |station: &Station, frames: usize| {
        let mut incoming = station.incoming.lock().unwrap();
        incoming.extend((0..frames).map(|_| segment(port)));
    };
    // 24 frames handed to the second member through the first, and 24 on
    // its own queue.
    queue(&stations[0], 24);
    receive(&mut stations[0], STEP, 64);
    assert_eq!(stations[0].network.counters().unwrap().handed_off, 24);
    queue(&stations[1], 24);
    let second = &mut stations[1];
    // No receive budget, nothing from either.
    assert_eq!(receive(second, STEP, 0), (0, 0));
    assert_eq!(receive(second, STEP, 8), (4, 4));
    assert_eq!(receive(second, STEP, 7), (3, 4));
    // One frame left on the queue, 16 in the inbox.
    second.incoming.lock().unwrap().truncate(1);
    assert_eq!(receive(second, STEP, 8), (1, 7));
    assert_eq!(receive(second, STEP, 8), (0, 8));
    // One left in the inbox.
    queue(second, 20);
    assert_eq!(receive(second, STEP, 8), (7, 1));
    assert_eq!(second.network.counters().unwrap().handoffs_dropped, 0);
}

// Two members of one address, each with a buffer budget of one connection
// at open beside its reservations plus `extra`, sharing those budgets as
// one charged in 1-byte batches; each opens one connection to the peer.
fn shared_memory_lan(extra: usize) -> (Lan, SharedFlows, Vec<ConnId>) {
    shared_memory_lan_with(extra, None)
}

// As shared_memory_lan, with `memory` as the group's thresholds.
fn shared_memory_lan_with(
    extra: usize,
    memory: Option<ntcp::BufferMemory>,
) -> (Lan, SharedFlows, Vec<ConnId>) {
    let ownership = FlowOwnership::Hash {
        key: DEFAULT_FLOW_KEY.to_vec(),
        table: vec![0, 1],
    };
    let limits = SharedFlowLimits {
        memory_batch_bytes: 1,
        buffer_memory: memory,
        ..limits(2)
    };
    let flows = SharedFlows::new(ownership, limits).unwrap();
    let table = neighbors(2);
    let members = (0..2)
        .map(|k| {
            Station::new(|port| {
                let mut config = config(SHARED, PORT_MAC);
                config.tcp.max_buffer_bytes = config.buffer_budget(1, &port).unwrap() + extra;
                Network::with_shared_flows(config, port, [7; 32], 0, Some(&table), &flows, k)
                    .unwrap()
            })
        })
        .collect();
    let mut lan = lan(members);
    let listener = lan.peer.network.listen(PEER_SERVICE, 4).unwrap();
    let to = SocketAddr::new(PEER.into(), PEER_SERVICE);
    let ids: Vec<ConnId> = lan
        .members
        .iter_mut()
        .map(|m| m.network.connect(to).unwrap())
        .collect();
    let established = |lan: &Lan| {
        (0..2).all(|k| {
            lan.members[k]
                .network
                .connection_info(ids[k])
                .unwrap()
                .state
                == State::Established
        })
    };
    while !established(&lan) {
        assert!(lan.now < 5 * SECOND, "connections established");
        lan.step();
        while lan.peer.network.accept(listener).is_ok() {}
    }
    (lan, flows, ids)
}

fn drained(network: &mut Network<Port>) -> Vec<Event> {
    let mut result = Vec::new();
    let mut out = [Event::NetworkStopped; 8];
    loop {
        let report = network.drain_events(&mut out);
        result.extend_from_slice(&out[..report.written]);
        if !report.more {
            return result;
        }
    }
}

// Members of shared flows charge one budget, the sum of theirs: memory one
// member holds is refused to another, whose writer waits; when the first
// member's connection goes and returns its storage, its drive writes the
// waiting member's wake descriptor, and that member's next drive makes its
// writer writable (sk_stream_write_space after another CPU's release).
#[cfg(target_os = "linux")]
#[test]
fn members_share_one_buffer_budget_and_wake_each_others_writers() {
    use std::{
        fs::File,
        io::Read,
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
    };
    // Two segments: the send space, rounded down to whole segments.
    let data = vec![5u8; 2896];
    // What a full write charges, with room to spare.
    let (mut lan, flows, ids) = shared_memory_lan(1 << 30);
    let memory = flows.buffer_memory().unwrap();
    let charged = |lan: &Lan| -> usize {
        lan.members
            .iter()
            .map(|m| m.network.counters().unwrap().buffer_bytes)
            .sum()
    };
    assert_eq!(memory.buffer_bytes(), charged(&lan));
    assert_eq!(memory.connections(), 2);
    let caps: usize = (0..2)
        .map(|_| config(SHARED, PORT_MAC).buffer_budget(1, &port()).unwrap() + (1 << 30))
        .sum();
    assert_eq!(memory.buffer_memory().high, caps);
    let before = lan.members[0].network.counters().unwrap().buffer_bytes;
    let receipt = lan.members[0]
        .network
        .try_write(ids[0], &data, WriteOptions::default())
        .unwrap();
    assert_eq!(receipt.accepted, data.len());
    let write = lan.members[0].network.counters().unwrap().buffer_bytes - before;
    drop((lan, flows));

    // Room for one such write in the group, and a half.
    let (mut lan, flows, ids) = shared_memory_lan(write * 3 / 4);
    let memory = flows.buffer_memory().unwrap().clone();
    let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    assert!(fd >= 0);
    let wake = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let dup = unsafe { libc::dup(wake.as_raw_fd()) };
    lan.members[1]
        .network
        .set_neighbor_wake_fd(unsafe { OwnedFd::from_raw_fd(dup) })
        .unwrap();
    let signalled = |file: &File| {
        let mut entry = libc::pollfd {
            fd: file.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut entry, 1, 0) } > 0;
        if ready {
            let _ = (&*file).read(&mut [0; 8]);
        }
        ready
    };
    // Member 0 takes more than its own budget's room: the group's.
    let receipt = lan.members[0]
        .network
        .try_write(ids[0], &data, WriteOptions::default())
        .unwrap();
    assert_eq!(receipt.accepted, data.len());
    let taken = match lan.members[1]
        .network
        .try_write(ids[1], &data, WriteOptions::default())
    {
        Ok(receipt) => receipt.accepted,
        Err(error) => {
            assert!(matches!(error, Error::WouldBlock(_)), "{error:?}");
            0
        }
    };
    let mut taken = taken;
    assert!(taken < data.len());
    let mut refused = 1;
    assert_eq!(
        lan.members[1].network.counters().unwrap().memory_throttled_writes,
        refused
    );
    assert!(memory.waiting(1));
    assert!(
        lan.members
            .iter()
            .all(|m| m.network.counters().unwrap().memory_pressure)
    );
    assert_eq!(memory.buffer_bytes(), charged(&lan));
    // A wait has no price on what would feed it (c153): the writer's retry
    // after vm_wait wakes it while the group has any room, and its write,
    // which the application makes on each Writable, is refused again as
    // long as the room is too small for it.
    let mut retry = |lan: &mut Lan, taken: &mut usize| {
        if drained(&mut lan.members[1].network).contains(&Event::Writable(ids[1])) {
            match lan.members[1]
                .network
                .try_write(ids[1], &data[*taken..], WriteOptions::default())
            {
                Ok(receipt) => *taken += receipt.accepted,
                Err(error) => assert!(matches!(error, Error::WouldBlock(_)), "{error:?}"),
            }
            assert!(*taken < data.len());
            refused += 1;
            assert_eq!(
                lan.members[1].network.counters().unwrap().memory_throttled_writes,
                refused
            );
        }
    };
    lan.step();
    retry(&mut lan, &mut taken);
    signalled(&wake);
    // Member 0's connection goes: its storage returns to the group.
    lan.members[0].network.abort(ids[0]).unwrap();
    let held = lan.members[0].network.counters().unwrap().buffer_bytes;
    let mut woken = false;
    // Its send storage goes (it holds no received data).
    while lan.members[0].network.counters().unwrap().buffer_bytes > held - write / 2 {
        assert!(lan.now < 200 * SECOND, "member 0 returned its storage");
        lan.now += SECOND;
        lan.step();
        // Its Closed event drained, the connection is released.
        drained(&mut lan.members[0].network);
        woken |= signalled(&wake);
        if !woken {
            retry(&mut lan, &mut taken);
        }
    }
    let refused = lan.members[1].network.counters().unwrap().memory_throttled_writes;
    assert!(woken, "member 1's descriptor was written");
    assert!(!memory.waiting(1));
    // Member 1's drives report its writer's event pending until drained.
    let report = lan.members[1].network.drive(lan.now, BUDGET).unwrap();
    assert!(report.events_pending);
    assert!(drained(&mut lan.members[1].network).contains(&Event::Writable(ids[1])));
    // Its writer takes the rest now.
    let receipt = lan.members[1]
        .network
        .try_write(ids[1], &data[taken..], WriteOptions::default())
        .unwrap();
    assert_eq!(receipt.accepted, data.len() - taken);
    assert_eq!(
        lan.members[1].network.counters().unwrap().memory_throttled_writes,
        refused
    );
    assert_eq!(memory.buffer_bytes(), charged(&lan));
}

// A member that goes takes all it charged out of the group and writes the
// wake descriptor of every member whose writer waits for memory; that
// member's next drive finds the room and its writer takes the rest.
#[cfg(target_os = "linux")]
#[test]
fn a_member_that_goes_returns_its_memory_and_wakes_the_others() {
    use std::{
        fs::File,
        io::Read,
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
    };
    let data = vec![5u8; 2896];
    let (mut lan, flows, ids) = shared_memory_lan(1 << 30);
    let charged = flows.buffer_memory().unwrap().buffer_bytes();
    lan.members[0]
        .network
        .try_write(ids[0], &data, WriteOptions::default())
        .unwrap();
    let write = flows.buffer_memory().unwrap().buffer_bytes() - charged;
    drop((lan, flows));
    // A fixed cap with room for one such write and a half.
    let high = charged + write * 3 / 2;
    let fixed = ntcp::BufferMemory {
        low: charged / 2,
        pressure: high,
        high,
    };
    let (mut lan, flows, ids) = shared_memory_lan_with(1 << 30, Some(fixed));
    let memory = flows.buffer_memory().unwrap().clone();
    assert_eq!(memory.buffer_bytes(), charged);
    let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    assert!(fd >= 0);
    let wake = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let dup = unsafe { libc::dup(wake.as_raw_fd()) };
    lan.members[1]
        .network
        .set_neighbor_wake_fd(unsafe { OwnedFd::from_raw_fd(dup) })
        .unwrap();
    let signalled = |file: &File| {
        let mut entry = libc::pollfd {
            fd: file.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut entry, 1, 0) } > 0;
        if ready {
            let _ = (&*file).read(&mut [0; 8]);
        }
        ready
    };
    let receipt = lan.members[0]
        .network
        .try_write(ids[0], &data, WriteOptions::default())
        .unwrap();
    assert_eq!(receipt.accepted, data.len());
    let taken = match lan.members[1]
        .network
        .try_write(ids[1], &data, WriteOptions::default())
    {
        Ok(receipt) => receipt.accepted,
        Err(error) => {
            assert!(matches!(error, Error::WouldBlock(_)), "{error:?}");
            0
        }
    };
    assert!(taken < data.len());
    assert!(memory.waiting(1));
    lan.step();
    drained(&mut lan.members[1].network);
    signalled(&wake);
    // Member 0 goes: no drive of its own wakes member 1, its leaving does.
    drop(lan.members.remove(0));
    assert!(signalled(&wake), "member 1's descriptor was written");
    assert_eq!(memory.connections(), 1);
    assert_eq!(
        memory.buffer_bytes(),
        lan.members[0].network.counters().unwrap().buffer_bytes
    );
    assert!(memory.waiting(1));
    // Member 1's next drive wakes its writer, which takes the rest.
    lan.step();
    assert!(!memory.waiting(1));
    let receipt = lan.members[0]
        .network
        .try_write(ids[1], &data[taken..], WriteOptions::default())
        .unwrap();
    assert_eq!(receipt.accepted, data.len() - taken);
    assert_eq!(lan.members[0].network.counters().unwrap().memory_throttled_writes, 1);
}

// A writer waiting for memory whose own next write finds the room another
// member returned, before any drive of its member woke it, ends its wait
// with that write as a wake would: the room beyond the write gives the
// Writable its application, told the connection was not writable, waits
// for. Debug builds also check at each drain that no connection is left
// with an event unqueued.
#[test]
fn a_waiting_writer_whose_own_write_finds_returned_memory_is_writable() {
    let data = vec![5u8; 2896];
    let (mut lan, flows, ids) = shared_memory_lan(1 << 30);
    let charged = flows.buffer_memory().unwrap().buffer_bytes();
    lan.members[0]
        .network
        .try_write(ids[0], &data, WriteOptions::default())
        .unwrap();
    let write = flows.buffer_memory().unwrap().buffer_bytes() - charged;
    drop((lan, flows));
    // A fixed cap with room for one such write and a half.
    let high = charged + write * 3 / 2;
    let fixed = ntcp::BufferMemory {
        low: charged / 2,
        pressure: high,
        high,
    };
    let (mut lan, flows, ids) = shared_memory_lan_with(1 << 30, Some(fixed));
    let memory = flows.buffer_memory().unwrap().clone();
    let receipt = lan.members[0]
        .network
        .try_write(ids[0], &data, WriteOptions::default())
        .unwrap();
    assert_eq!(receipt.accepted, data.len());
    let taken = match lan.members[1]
        .network
        .try_write(ids[1], &data, WriteOptions::default())
    {
        Ok(receipt) => receipt.accepted,
        Err(error) => {
            assert!(matches!(error, Error::WouldBlock(_)), "{error:?}");
            0
        }
    };
    assert!(taken < data.len());
    assert!(memory.waiting(1));
    lan.step();
    // No Writable while the group has no room for the write; readiness
    // reports it writable, as Linux's tcp_poll asks no memory (c153). The
    // refused write armed its Writable.
    assert!(!drained(&mut lan.members[1].network).contains(&Event::Writable(ids[1])));
    assert!(lan.members[1].network.readiness(ids[1]).unwrap().writable);
    // Member 0 goes; member 1 has not driven since.
    drop(lan.members.remove(0));
    assert!(memory.waiting(1));
    let receipt = lan.members[0]
        .network
        .try_write(ids[1], &data[taken..taken + 1], WriteOptions::default())
        .unwrap();
    assert_eq!(receipt.accepted, 1);
    assert!(lan.members[0].network.readiness(ids[1]).unwrap().writable);
    assert!(drained(&mut lan.members[0].network).contains(&Event::Writable(ids[1])));
    let receipt = lan.members[0]
        .network
        .try_write(ids[1], &data[taken + 1..], WriteOptions::default())
        .unwrap();
    assert_eq!(receipt.accepted, data.len() - taken - 1);
}

// Two members of shared memory at batch 1, with `memory` as the group's
// thresholds: member 0 keeps receive timestamps for more ranges than any
// budget holds and has no connection; member 1, whose send ring is 256 KiB,
// has one to the peer.
fn refused_open_lan(memory: Option<ntcp::BufferMemory>) -> (Lan, SharedFlows, ConnId) {
    let ownership = FlowOwnership::Hash {
        key: DEFAULT_FLOW_KEY.to_vec(),
        table: vec![0, 1],
    };
    let limits = SharedFlowLimits {
        memory_batch_bytes: 1,
        buffer_memory: memory,
        ..limits(2)
    };
    let flows = SharedFlows::new(ownership, limits).unwrap();
    let table = neighbors(2);
    let members = (0..2)
        .map(|k| {
            Station::new(|port| {
                let mut config = config(SHARED, PORT_MAC);
                if k == 0 {
                    config.tx_timestamp_phases = 2;
                    config.rx_timestamp_ranges = 1 << 24;
                } else {
                    config.tcp.connection.send_capacity = 1 << 18;
                }
                Network::with_shared_flows(config, port, [7; 32], 0, Some(&table), &flows, k)
                    .unwrap()
            })
        })
        .collect();
    let mut lan = lan(members);
    let listener = lan.peer.network.listen(PEER_SERVICE, 4).unwrap();
    let to = SocketAddr::new(PEER.into(), PEER_SERVICE);
    let id = lan.members[1].network.connect(to).unwrap();
    while lan.members[1].network.connection_info(id).unwrap().state != State::Established {
        assert!(lan.now < 5 * SECOND, "connection established");
        lan.step();
        while lan.peer.network.accept(listener).is_ok() {}
    }
    (lan, flows, id)
}

// A call outside drive that returns memory to the group wakes the members
// whose writers wait for it as it ends, not at its member's next drive:
// here an open refused for its receive timestamp records gives back the
// transmit records it took.
#[cfg(target_os = "linux")]
#[test]
fn memory_an_open_returns_outside_drive_wakes_another_members_writer() {
    use std::{
        fs::File,
        io::Read,
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
    };
    // Member 1 queues 128 KiB, more than the peer, which never reads,
    // acknowledges: its send ring grows to hold them and stays grown.
    let preload = |lan: &mut Lan, id| {
        let data = vec![4u8; 128 << 10];
        let receipt = lan.members[1]
            .network
            .try_write(id, &data, WriteOptions::default())
            .unwrap();
        assert_eq!(receipt.accepted, data.len());
    };
    let (mut lan, flows, id) = refused_open_lan(None);
    preload(&mut lan, id);
    let charged = flows.buffer_memory().unwrap().buffer_bytes();
    drop((lan, flows));
    // Room for member 0's open, not for member 1's next send chunk.
    let high = charged + (8 << 10);
    let memory = ntcp::BufferMemory {
        low: high / 2,
        pressure: high,
        high,
    };
    let (mut lan, flows, id) = refused_open_lan(Some(memory));
    preload(&mut lan, id);
    let memory = flows.buffer_memory().unwrap().clone();
    assert_eq!(memory.buffer_bytes(), charged);
    let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    assert!(fd >= 0);
    let wake = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let dup = unsafe { libc::dup(wake.as_raw_fd()) };
    lan.members[1]
        .network
        .set_neighbor_wake_fd(unsafe { OwnedFd::from_raw_fd(dup) })
        .unwrap();
    let signalled = |file: &File| {
        let mut entry = libc::pollfd {
            fd: file.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut entry, 1, 0) } > 0;
        if ready {
            let _ = (&*file).read(&mut [0; 8]);
        }
        ready
    };
    let data = vec![5u8; 4096];
    let result = lan.members[1]
        .network
        .try_write(id, &data, WriteOptions::default());
    assert!(matches!(result, Err(Error::WouldBlock(_))), "{result:?}");
    assert!(memory.waiting(1));
    lan.step();
    drained(&mut lan.members[1].network);
    signalled(&wake);
    assert!(memory.waiting(1));
    // Member 0's open takes its connection and transmit records, then its
    // receive records are refused: the open gives them back.
    let to = SocketAddr::new(PEER.into(), PEER_SERVICE);
    let refused = lan.members[0].network.connect(to);
    assert!(matches!(refused, Err(Error::NoMemory)), "{refused:?}");
    assert_eq!(lan.members[0].network.counters().unwrap().memory_refused_opens, 1);
    assert!(signalled(&wake), "member 1's descriptor was written");
    assert_eq!(memory.buffer_bytes(), {
        lan.members
            .iter()
            .map(|m| m.network.counters().unwrap().buffer_bytes)
            .sum::<usize>()
    });
}

// Shared flows share buffer memory by default, in Linux's 1 MiB batches;
// a batch of 0 leaves each member its own budget, and fixed thresholds
// must be ordered.
#[test]
fn shared_flows_share_buffer_memory_unless_told_not_to() {
    let ownership = || FlowOwnership::Hash {
        key: DEFAULT_FLOW_KEY.to_vec(),
        table: vec![0, 1],
    };
    assert_eq!(limits(2).memory_batch_bytes, 1 << 20);
    assert_eq!(
        SharedFlowLimits::new(2, 64, 1500, 64),
        limits(2),
        "new gives the defaults"
    );
    let flows = SharedFlows::new(ownership(), limits(2)).unwrap();
    assert!(flows.buffer_memory().is_some());
    let apart = SharedFlowLimits {
        memory_batch_bytes: 0,
        ..limits(2)
    };
    assert!(
        SharedFlows::new(ownership(), apart)
            .unwrap()
            .buffer_memory()
            .is_none()
    );
    for (low, pressure, high, valid) in [(1, 2, 3, true), (2, 2, 3, false), (1, 4, 3, false)] {
        let fixed = SharedFlowLimits {
            buffer_memory: Some(ntcp::BufferMemory {
                low,
                pressure,
                high,
            }),
            ..limits(2)
        };
        assert_eq!(SharedFlows::new(ownership(), fixed).is_ok(), valid);
    }
}

// The first member receives into a pool and hands its frames over by
// reference (`PacketIo::rx_frame_budget`): the second member holds them,
// unread, in its own receive queues, charged to the first's pool, and they
// come back as it reads; nothing is copied.
#[test]
fn handoffs_move_frames_the_receiving_member_holds_for_another() {
    const MEMBERS: usize = 2;
    let ownership = FlowOwnership::Hash {
        key: DEFAULT_FLOW_KEY.to_vec(),
        table: (0..16).map(|i| i % MEMBERS).collect(),
    };
    let flows = SharedFlows::new(ownership, limits(MEMBERS)).unwrap();
    let neighbors = neighbors(MEMBERS);
    let members = (0..MEMBERS)
        .map(|k| {
            Station::new(|mut port| {
                if k == 0 {
                    port.pool = Some(frame_pool::Pool::new(512, 448));
                }
                let config = config(SHARED, PORT_MAC);
                Network::with_shared_flows(config, port, [7; 32], 0, Some(&neighbors), &flows, k)
                    .unwrap()
            })
        })
        .collect();
    let mut lan = lan(members);
    let pairs = exchange(&mut lan, &[SHARED]);
    let counters: Vec<_> = lan.members.iter().map(|m| m.network.counters().unwrap()).collect();
    assert!(counters[0].handed_off > 0 && counters[1].handoffs_received > 0);
    assert_eq!(
        (counters[0].rx_frames_held, counters[0].rx_frames_copied),
        (0, 0)
    );
    assert_eq!(
        counters[1].received, 0,
        "the second member's queue took nothing"
    );
    // The peer writes to a connection of the second member, which does not
    // read: the first member's frames wait in the second's receive queue.
    let pair = pairs.iter().find(|p| p.member == 1).unwrap();
    let data = payload(99);
    lan.peer
        .network
        .try_write(pair.far, &data, WriteOptions::default())
        .unwrap();
    for _ in 0..50 {
        lan.step();
    }
    let held = lan.members[0].network.counters().unwrap().rx_frames_held;
    assert!(held >= data.len().div_ceil(1460), "{held}");
    let mut read = Vec::new();
    let mut out = [0; 4096];
    while let Ok(ReadOutcome::Data { len, .. }) =
        lan.members[1].network.try_read(pair.near, &mut out)
    {
        read.extend_from_slice(&out[..len]);
    }
    assert_eq!(read, data);
    assert_eq!(lan.members[0].network.counters().unwrap().rx_frames_held, 0);
    assert_eq!(lan.members[0].network.counters().unwrap().rx_frames_copied, 0);
}
