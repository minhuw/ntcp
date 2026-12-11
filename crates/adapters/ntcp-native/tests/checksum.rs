mod common;

use common::*;
use ntcp_io::{PacketLayer, RxChecksum};
use ntcp_native::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};

const TICK: u64 = 100;
const LISTEN: u16 = 80;
const A_IP: Ipv4Addr = Ipv4Addr::new(10, 9, 0, 1);
const B_IP: Ipv4Addr = Ipv4Addr::new(10, 9, 0, 2);

fn cfg(addr: Ipv4Addr) -> NetworkConfig {
    let mut c = base_config(IpAddr::V4(addr));
    c.tcp.max_listeners = 1;
    c
}

fn make_station(addr: Ipv4Addr, offload: bool) -> Station {
    let wire = Wire::ip(Queue::default(), Queue::default())
        .with_max_packet_len(65535)
        .with_tcp_checksum_offload(offload);
    Station::from_wire(wire, cfg(addr), [5; 32])
}

fn step(a: &mut Station, b: &mut Station, now: &mut u64) {
    *now += TICK;
    a.network.drive(*now, BUDGET).unwrap();
    b.incoming.extend(a.sent());
    b.network.drive(*now, BUDGET).unwrap();
    a.incoming.extend(b.sent());
}

struct Lan {
    a: Station,
    b: Station,
    now: u64,
    server: ConnId,
    client: ConnId,
}

impl Lan {
    fn new() -> Self {
        let (mut a, mut b) = (make_station(A_IP, false), make_station(B_IP, false));
        let listener = a.network.listen(LISTEN, 4).unwrap();
        let client = b.network.connect(SocketAddr::new(A_IP.into(), LISTEN)).unwrap();
        let mut now = 0;
        for _ in 0..32 {
            step(&mut a, &mut b, &mut now);
        }
        let server = a.network.accept(listener).unwrap();
        b.network.set_nodelay(client, true).unwrap();
        Self { a, b, now, server, client }
    }

    fn peer_data(&mut self, data: &[u8]) -> Vec<u8> {
        self.b.network.try_write(self.client, data, WriteOptions::default()).unwrap();
        self.now += TICK;
        self.b.network.drive(self.now, BUDGET).unwrap();
        let mut sent = self.b.sent();
        assert_eq!(sent.len(), 1);
        sent.pop().unwrap()
    }

    fn deliver_all(&mut self, packets: &[Vec<u8>], l4: RxChecksum) -> Vec<u8> {
        self.a.incoming.extend_with_csum(packets.iter().cloned(), l4);
        self.now += TICK;
        self.a.network.drive(self.now, BUDGET).unwrap();
        self.a.outgoing.clear();
        read_all(&mut self.a.network, self.server)
    }

    fn deliver(&mut self, packet: &[u8], l4: RxChecksum) -> Vec<u8> {
        self.deliver_all(&[packet.to_vec()], l4)
    }
}

fn corrupt_tcp(packet: &[u8]) -> Vec<u8> {
    let mut c = packet.to_vec();
    *c.last_mut().unwrap() ^= 1;
    c
}

#[test]
fn checksum_and_header_errors_are_counted_as_linux_counts_them() {
    let mut lan = Lan::new();
    let before = lan.a.network.counters();
    assert_eq!((before.tcp_checksum_errors, before.ip_header_errors), (0, 0));
    let packet = lan.peer_data(b"request");
    assert!(lan.deliver(&corrupt_tcp(&packet), RxChecksum::Unknown).is_empty());
    let mut bad_hdr = packet.clone();
    bad_hdr[8] ^= 1;
    assert!(lan.deliver(&bad_hdr, RxChecksum::Unknown).is_empty());
    let c = lan.a.network.counters();
    assert_eq!((c.tcp_checksum_errors, c.ip_header_errors, c.discarded), (1, 1, before.discarded + 2));
    assert_eq!(lan.deliver(&packet, RxChecksum::Unknown), b"request");
    assert_eq!((lan.a.network.counters().tcp_checksum_errors, lan.a.network.counters().ip_header_errors), (1, 1));
}

#[test]
fn only_a_good_device_verdict_spares_the_tcp_checksum() {
    let mut lan = Lan::new();
    let good = lan.peer_data(b"first");
    assert_eq!(lan.deliver(&corrupt_tcp(&good), RxChecksum::Good), b"firsu");
    assert_eq!(lan.a.network.counters().tcp_checksum_errors, 0);
    for (l4, errors) in [(RxChecksum::Bad, 1), (RxChecksum::Unknown, 2)] {
        let pkt = lan.peer_data(b"again");
        assert!(lan.deliver(&corrupt_tcp(&pkt), l4).is_empty());
        assert_eq!(lan.a.network.counters().tcp_checksum_errors, errors);
        assert_eq!(lan.deliver(&pkt, l4), b"again");
    }
    let pkt = lan.peer_data(b"header");
    let mut bad_hdr = pkt.clone();
    bad_hdr[8] ^= 1;
    assert!(lan.deliver(&bad_hdr, RxChecksum::Good).is_empty());
    let c = lan.a.network.counters();
    assert_eq!((c.tcp_checksum_errors, c.ip_header_errors), (2, 1));
    assert_eq!(lan.deliver(&pkt, RxChecksum::Good), b"header");
}

#[test]
fn a_reassembled_segment_is_verified_in_software() {
    let mut lan = Lan::new();
    let packet = lan.peer_data(&[3; 600]);
    let pieces = fragment_ip(&corrupt_tcp(&packet), 276, 7);
    assert_eq!(pieces.len(), 3);
    assert!(lan.deliver_all(&pieces, RxChecksum::Good).is_empty());
    assert_eq!(lan.a.network.counters().tcp_checksum_errors, 1);
    let pieces = fragment_ip(&packet, 276, 8);
    assert_eq!(lan.deliver_all(&pieces, RxChecksum::Good), [3; 600]);
    assert_eq!(lan.a.network.reassembly_counters().completed, 2);
}

#[test]
fn a_handed_over_segment_is_verified_in_software() {
    let limits = SharedFlowLimits {
        members: 2,
        inbox_packets: 16,
        packet_bytes: 1500,
        redirected_flows: 4,
        ..SharedFlowLimits::default()
    };
    let ownership = FlowOwnership::Hash {
        key: DEFAULT_FLOW_KEY.to_vec(),
        table: (0..128).map(|i| i % 2).collect(),
    };
    let flows = SharedFlows::new(ownership, limits).unwrap();
    let mut members: Vec<_> = (0..2)
        .map(|k| {
            Station::build(PacketLayer::Ip, |w| {
                Network::with_shared_flows(cfg(A_IP), w.with_max_packet_len(65535), [5; 32], 0, None, &flows, k)
            })
            .unwrap()
        })
        .collect();
    let listener = members[1].network.listen(LISTEN, 4).unwrap();
    members[0].network.listen(LISTEN, 4).unwrap();
    let mut peer = make_station(B_IP, false);
    let local = SocketAddrV4::new(A_IP, LISTEN);
    let port = (40000..)
        .find(|&p| flows.owner(local, SocketAddrV4::new(B_IP, p)) == Some(1))
        .unwrap();
    let client = peer
        .network
        .connect_from(SocketAddr::new(A_IP.into(), LISTEN), Some(port))
        .unwrap();
    let mut now = 0;
    for _ in 0..32 {
        now += TICK;
        for m in &mut members {
            m.network.drive(now, BUDGET).unwrap();
            peer.incoming.extend(m.sent());
        }
        peer.network.drive(now, BUDGET).unwrap();
        members[0].incoming.extend_with_csum(peer.sent(), RxChecksum::Good);
    }
    members[1].network.accept(listener).unwrap();
    peer.network.try_write(client, b"handed", WriteOptions::default()).unwrap();
    now += TICK;
    peer.network.drive(now, BUDGET).unwrap();
    let packet = peer.sent().pop().unwrap();
    members[0].incoming.push_with_csum(corrupt_tcp(&packet), RxChecksum::Good);
    for m in &mut members {
        now += TICK;
        m.network.drive(now, BUDGET).unwrap();
        m.sent();
    }
    let (sender, owner) = (members[0].network.counters(), members[1].network.counters());
    assert_eq!((sender.handed_off, sender.tcp_checksum_errors, owner.tcp_checksum_errors), (owner.handoffs_received, 0, 1));
}

#[test]
fn offloaded_tcp_checksums_leave_as_software_computes_them() {
    let exchange = |offload: bool| {
        let (mut a, mut b) = (make_station(A_IP, offload), make_station(B_IP, false));
        assert_eq!(a.network.config().tcp.connection.tcp_checksum_offload, offload);
        let listener = b.network.listen(LISTEN, 4).unwrap();
        let client = a.network.connect(SocketAddr::new(B_IP.into(), LISTEN)).unwrap();
        let (mut now, mut server, mut sent, mut written) = (0, None, Vec::new(), 0);
        let data = vec![7; 60_000];
        for round in 0..400 {
            now += TICK;
            if written < data.len() {
                written += write_all(&mut a.network, client, &data[written..]);
            }
            if round == 300 {
                a.network.close(client).unwrap();
            }
            a.network.drive(now, BUDGET).unwrap();
            let frames = a.sent();
            sent.extend(frames.iter().cloned());
            b.incoming.extend(frames);
            b.network.drive(now, BUDGET).unwrap();
            a.incoming.extend(b.sent());
            server = server.or_else(|| b.network.accept(listener).ok());
            if let Some(s) = server {
                read_all(&mut b.network, s);
            }
        }
        assert_eq!((written, b.network.counters().tcp_checksum_errors), (data.len(), 0));
        (sent, a.ctrl.offloaded_count())
    };
    let (software, none) = exchange(false);
    let (offloaded, count) = exchange(true);
    assert_eq!((none, count), (0, offloaded.len()));
    assert!(software.len() > 40 && software == offloaded);
}
