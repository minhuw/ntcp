mod common;

use common::*;
use ntcp_io::{PacketLayer, RxChecksum};
use ntcp_native::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};

const TICK: u64 = 100;
const LISTEN: u16 = 80;
const A_IP: Ipv4Addr = Ipv4Addr::new(10, 9, 0, 1);
const B_IP: Ipv4Addr = Ipv4Addr::new(10, 9, 0, 2);

fn cfg(addr: Ipv4Addr) -> NetworkConfig { let mut c = base_config(IpAddr::V4(addr)); c.tcp.max_listeners = 1; c }
fn make_station(addr: Ipv4Addr, offload: bool) -> Station {
    Station::from_wire(Wire::ip(Queue::default(), Queue::default()).with_max_packet_len(65535).with_tcp_checksum_offload(offload), cfg(addr), [5; 32])
}
fn corrupt_tcp(pkt: &[u8]) -> Vec<u8> { let mut c = pkt.to_vec(); *c.last_mut().unwrap() ^= 1; c }

struct Lan { a: Station, b: Station, now: u64, server: ConnId, client: ConnId }
impl Lan {
    fn new() -> Self {
        let (mut a, mut b, mut now) = (make_station(A_IP, false), make_station(B_IP, false), 0);
        let (listener, client) = (a.network.listen(LISTEN, 4).unwrap(), b.network.connect(SocketAddr::new(A_IP.into(), LISTEN)).unwrap());
        for _ in 0..32 {
            now += TICK;
            a.network.drive(now, BUDGET).unwrap(); b.incoming.extend(a.sent());
            b.network.drive(now, BUDGET).unwrap(); a.incoming.extend(b.sent());
        }
        let server = a.network.accept(listener).unwrap();
        b.network.set_nodelay(client, true).unwrap();
        Self { a, b, now, server, client }
    }
    fn peer_data(&mut self, data: &[u8]) -> Vec<u8> {
        write_ok(&mut self.b.network, self.client, data);
        self.now += TICK; self.b.network.drive(self.now, BUDGET).unwrap();
        let mut sent = self.b.sent(); assert_eq!(sent.len(), 1); sent.pop().unwrap()
    }
    fn deliver_all(&mut self, pkts: &[Vec<u8>], l4: RxChecksum) -> Vec<u8> {
        self.a.incoming.extend_with_csum(pkts.iter().cloned(), l4);
        self.now += TICK; self.a.network.drive(self.now, BUDGET).unwrap(); self.a.outgoing.clear();
        read_all(&mut self.a.network, self.server)
    }
    fn deliver(&mut self, pkt: &[u8], l4: RxChecksum) -> Vec<u8> { self.deliver_all(&[pkt.to_vec()], l4) }
}

#[test]
fn rx_checksum_verdicts_reassembly_and_handoff_verification() {
    let mut lan = Lan::new();
    let before = lan.a.network.stack_counters();
    assert_eq!((before.tcp_checksum_errors, before.ip_header_errors), (0, 0));
    let packet = lan.peer_data(b"request");
    assert!(lan.deliver(&corrupt_tcp(&packet), RxChecksum::Unknown).is_empty());
    let mut bad_hdr = packet.clone(); bad_hdr[8] ^= 1;
    assert!(lan.deliver(&bad_hdr, RxChecksum::Unknown).is_empty());
    let c = lan.a.network.stack_counters();
    assert_eq!((c.tcp_checksum_errors, c.ip_header_errors, c.discarded), (1, 1, before.discarded + 2));
    assert_eq!((lan.deliver(&packet, RxChecksum::Unknown), lan.a.network.stack_counters().tcp_checksum_errors, lan.a.network.stack_counters().ip_header_errors), (b"request".to_vec(), 1, 1));

    let mut lan = Lan::new();
    let good = lan.peer_data(b"first");
    assert_eq!((lan.deliver(&corrupt_tcp(&good), RxChecksum::Good), lan.a.network.stack_counters().tcp_checksum_errors), (b"firsu".to_vec(), 0));
    for (l4, errs) in [(RxChecksum::Bad, 1), (RxChecksum::Unknown, 2)] {
        let pkt = lan.peer_data(b"again");
        assert!(lan.deliver(&corrupt_tcp(&pkt), l4).is_empty() && lan.a.network.stack_counters().tcp_checksum_errors == errs && lan.deliver(&pkt, l4) == b"again");
    }
    let pkt = lan.peer_data(b"header");
    let mut bad_hdr = pkt.clone(); bad_hdr[8] ^= 1;
    assert!(lan.deliver(&bad_hdr, RxChecksum::Good).is_empty() && (lan.a.network.stack_counters().tcp_checksum_errors, lan.a.network.stack_counters().ip_header_errors) == (2, 1) && lan.deliver(&pkt, RxChecksum::Good) == b"header");

    let mut lan = Lan::new();
    let packet = lan.peer_data(&[3; 600]);
    let pieces = fragment_ip(&corrupt_tcp(&packet), 276, 7);
    assert!(pieces.len() == 3 && lan.deliver_all(&pieces, RxChecksum::Good).is_empty() && lan.a.network.stack_counters().tcp_checksum_errors == 1);
    assert!(lan.deliver_all(&fragment_ip(&packet, 276, 8), RxChecksum::Good) == [3; 600] && lan.a.network.reassembly_counters().completed == 2);

    let limits = SharedFlowLimits { members: 2, inbox_packets: 16, packet_bytes: 1500, redirected_flows: 4, ..SharedFlowLimits::default() };
    let flows = SharedFlows::new(FlowOwnership::Hash { key: DEFAULT_FLOW_KEY.to_vec(), table: (0..128).map(|i| i % 2).collect() }, limits).unwrap();
    let mut members: Vec<_> = (0..2).map(|k| Station::build(PacketLayer::Ip, |w| Network::with_shared_flows(cfg(A_IP), w.with_max_packet_len(65535), [5; 32], 0, None, &flows, k)).unwrap()).collect();
    let listener = members[1].network.listen(LISTEN, 4).unwrap();
    members[0].network.listen(LISTEN, 4).unwrap();
    let (mut peer, local) = (make_station(B_IP, false), SocketAddrV4::new(A_IP, LISTEN));
    let port = (40000..).find(|&p| flows.owner(local, SocketAddrV4::new(B_IP, p)) == Some(1)).unwrap();
    let (client, mut now) = (peer.network.connect_from(SocketAddr::new(A_IP.into(), LISTEN), Some(port)).unwrap(), 0);
    for _ in 0..32 {
        now += TICK;
        for m in &mut members { m.network.drive(now, BUDGET).unwrap(); peer.incoming.extend(m.sent()); }
        peer.network.drive(now, BUDGET).unwrap();
        members[0].incoming.extend_with_csum(peer.sent(), RxChecksum::Good);
    }
    members[1].network.accept(listener).unwrap();
    write_ok(&mut peer.network, client, b"handed");
    now += TICK; peer.network.drive(now, BUDGET).unwrap();
    members[0].incoming.push_with_csum(corrupt_tcp(&peer.sent().pop().unwrap()), RxChecksum::Good);
    for m in &mut members { now += TICK; m.network.drive(now, BUDGET).unwrap(); m.sent(); }
    let (sender, owner) = (members[0].network.stack_counters(), members[1].network.stack_counters());
    assert_eq!((sender.handed_off, sender.tcp_checksum_errors, owner.tcp_checksum_errors), (owner.handoffs_received, 0, 1));
}

#[test]
fn offloaded_tcp_checksums_leave_as_software_computes_them() {
    let exchange = |offload: bool| {
        let (mut a, mut b) = (make_station(A_IP, offload), make_station(B_IP, false));
        assert_eq!(a.network.config().tcp.connection.tcp_checksum_offload, offload);
        let (listener, client) = (b.network.listen(LISTEN, 4).unwrap(), a.network.connect(SocketAddr::new(B_IP.into(), LISTEN)).unwrap());
        let (mut now, mut server, mut sent, mut written, data) = (0, None, Vec::new(), 0, vec![7; 60_000]);
        for round in 0..400 {
            now += TICK;
            if written < data.len() { written += write_all(&mut a.network, client, &data[written..]); }
            if round == 300 { a.network.close(client).unwrap(); }
            a.network.drive(now, BUDGET).unwrap();
            let frames = a.sent(); sent.extend(frames.iter().cloned()); b.incoming.extend(frames);
            b.network.drive(now, BUDGET).unwrap(); a.incoming.extend(b.sent());
            server = server.or_else(|| b.network.accept(listener).ok());
            if let Some(s) = server { read_all(&mut b.network, s); }
        }
        assert_eq!((written, b.network.stack_counters().tcp_checksum_errors), (data.len(), 0));
        (sent, a.ctrl.lock().offloaded_count)
    };
    let ((sw, none), (off, count)) = (exchange(false), exchange(true));
    assert!((none, count) == (0, off.len()) && sw.len() > 40 && sw == off);
}
