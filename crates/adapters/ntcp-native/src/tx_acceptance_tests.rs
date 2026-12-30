use super::*;
use crate::test_support::{
    BUDGET, CLIENT_MAC, Queue, SERVER_MAC, Stepped, TestIo, TestIoStats, drain_all_events,
    parse_eth_ipv4_tcp, tso_caps,
};
use ntcp_io::TcpSegmentationCapabilities;
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Call { Raw(TxToken), Scalar(TxToken), Group(TxToken) }
use Call::*;

// Keep every offer, including refusals. Only submitted frames reach the mock wire.
struct Recorder {
    wire: TestIo,
    calls: Vec<Call>,
    refuse_groups: bool,
}

impl PacketIo for Recorder {
    fn layer(&self) -> PacketLayer { self.wire.layer() }
    fn max_packet_len(&self) -> Option<usize> { self.wire.max_packet_len() }
    fn tcp_segmentation_capabilities(&self) -> Option<TcpSegmentationCapabilities> { self.wire.tso }
    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> { self.wire.receive(out) }
    fn transmit(&mut self, _: &[u8]) -> io::Result<TxOutcome> { panic!("untagged transmission") }
    fn transmit_tagged(&mut self, packet: &[u8], token: TxToken) -> io::Result<TxOutcome> {
        self.calls.push(Raw(token));
        self.wire.transmit(packet)
    }
    fn transmit_packet_tagged(
        &mut self,
        packet: &ntcp::TxPacket<'_>,
        request: TransmitRequest,
        token: TxToken,
    ) -> core::result::Result<TxOutcome, TransmitError> {
        if request.segmentation.is_some() {
            self.calls.push(Group(token));
            if self.refuse_groups { return Err(TransmitError::Unsupported); }
        } else {
            self.calls.push(Scalar(token));
        }
        self.wire.transmit_packet(packet, request)
    }
}

fn config(side: u8, local_mac: [u8; 6], peer: [u8; 6]) -> NetworkConfig {
    let mut cfg = NetworkConfig::new(IpAddr::from([10, 76, 0, side]), 1500, 256 << 20);
    cfg.link = Link::Ethernet { local_mac, next_hop: EthernetNextHop::Fixed(peer) };
    cfg.tcp.max_connections = 2;
    cfg.tcp.connection.timestamps = false;
    cfg.tcp.connection.nagle = false;
    cfg
}

fn recorder(tso: bool) -> Recorder {
    let mut wire = TestIo::new(&Queue::default(), &Queue::default(), TestIoStats::new());
    wire.verify_wire = true;
    if tso {
        // Bound the promoted group to two segments even in a longer reservation.
        wire.tso = Some(TcpSegmentationCapabilities { max_wire_bytes: 2 * 1514, ..tso_caps(1500, true) });
    }
    Recorder { wire, calls: Vec::new(), refuse_groups: false }
}

fn connected(tso: bool) -> (Network<Recorder>, ConnId, ntcp::ConnectionId) {
    let mut net = Network::new(config(2, SERVER_MAC, CLIENT_MAC), recorder(tso), [2; 32], 0).unwrap();
    let peer = SocketAddr::from(([10, 76, 0, 1], 9001));
    let old = net.connect(peer).unwrap();
    let stale = net.conn(old).unwrap().core;
    net.abort(old).unwrap();
    net.drive_step(100, BUDGET);
    drain_all_events(&mut net);
    net.drive_step(200, BUDGET);
    net.io.wire.outgoing.borrow_mut().clear();
    net.io.calls.clear();

    let wire = TestIo::new(&net.io.wire.outgoing, &net.io.wire.incoming, TestIoStats::new());
    let io = Recorder { wire, calls: Vec::new(), refuse_groups: false };
    let mut client = Network::new(config(1, CLIENT_MAC, SERVER_MAC), io, [1; 32], 0).unwrap();
    let listener = net.listen(9000, 2).unwrap();
    client.connect(SocketAddr::from(([10, 76, 0, 2], 9000))).unwrap();
    for now in [1000, 2000] {
        client.drive_step(now, BUDGET);
        net.drive_step(now, BUDGET);
    }
    assert_eq!(client.io.calls, [Scalar(TxToken::Control); 2]); // SYN and pure ACK
    assert_eq!(net.io.calls, [Scalar(TxToken::Control)]); // SYN-ACK
    // The child has a core slot. Occupy the first native slot before accepting it.
    let other = net.connect(peer).unwrap();
    let id = net.accept(listener).unwrap();
    let core = net.conn(id).unwrap().core;
    assert_ne!(id.slot(), core.index());
    assert_eq!(stale.index(), core.index());
    assert_ne!(stale.generation(), core.generation());
    assert!(matches!(net.conn(old), Err(Error::InvalidHandle)));
    net.abort(other).unwrap();
    net.drive_step(3000, BUDGET);
    net.io.wire.outgoing.borrow_mut().clear();
    net.io.calls.clear();
    (net, id, core)
}

fn data(core: ntcp::ConnectionId, start: u64, len: usize) -> TxToken {
    TxToken::data(core.index(), core.generation(), start, len)
}

#[test]
fn padded_scalar_retry_keeps_the_new_core_generation_and_range() {
    for tso in [false, true] {
        let (mut net, id, core) = connected(tso);
        net.write_whole(id, b"abc", WriteOptions::default());
        net.push_step(id, 4000);
        net.io.wire.stats.tx_blocked.set(true);
        net.write_whole(id, b"de", WriteOptions::default());
        assert!(net.push(id, 5000).unwrap().tx_blocked);
        let pending = net.tx.iter().find_map(|s| s.pending.as_ref()).unwrap();
        assert!(pending.is_scalar() && pending.has_context());
        net.io.wire.stats.tx_blocked.set(false);
        net.drive_step(6000, BUDGET);
        let retry = Scalar(data(core, 3, 2));
        assert_eq!(net.io.calls, [Scalar(data(core, 0, 3)), retry, retry]);
        let sent = net.io.wire.outgoing.borrow();
        assert_eq!((sent.len(), sent[1].len()), (2, 60));
        assert_eq!(parse_eth_ipv4_tcp(&sent[1]).unwrap().2, b"de");
    }
}

#[test]
fn fresh_group_then_promoted_prefix_and_scalar_fallback() {
    for refuse in [false, true] {
        let (mut net, id, core) = connected(true);
        net.write_whole(id, &[1; 2920], WriteOptions::default());
        assert_eq!(net.push(id, 4000).unwrap().transmitted, 2);
        net.io.wire.stats.tx_blocked.set(true);
        net.write_whole(id, &[2; 2923], WriteOptions::default());
        assert!(net.push(id, 5000).unwrap().tx_blocked);
        let pending = net.tx.iter().find_map(|s| s.pending.as_ref()).unwrap();
        assert!(pending.has_group());
        assert_eq!(net.endpoint.transmit_attempt_stream_start(pending.attempt), None);
        net.io.wire.stats.tx_blocked.set(false);
        net.io.refuse_groups = refuse;
        net.drive_step(6000, BUDGET);
        let group = Group(data(core, 2920, 2920));
        let mut expected = vec![Group(data(core, 0, 2920)), group, group, group];
        if refuse {
            // After one scalar fallback, the remaining full segment and short tail
            // can be promoted again at a different offset and length.
            expected.extend([
                Scalar(data(core, 2920, 1460)), Group(data(core, 4380, 1463)), Scalar(data(core, 4380, 1460)),
            ]);
        }
        expected.push(Scalar(data(core, 5840, 3)));
        assert_eq!(net.io.calls, expected);
        assert_eq!(net.io.wire.outgoing.borrow().len(), 5);
    }
}

#[test]
fn mtu_repair_retries_the_same_fragment_then_advances_by_its_length() {
    for tso in [false, true] {
        let (mut net, id, core) = connected(tso);
        net.write_whole(id, b"abc", WriteOptions::default());
        net.push_step(id, 4000);
        net.io.wire.stats.tx_blocked.set(true);
        net.write_whole(id, &[7; 1101], WriteOptions::default());
        assert!(net.push(id, 5000).unwrap().tx_blocked);
        net.host.set_link_mtu(net.ingress.link(), 576).unwrap();
        net.io.wire.stats.tx_blocked.set(false);
        let one = WorkBudget::new(0, 1, 64, 0);
        // Revisit the obsolete ticket in its slot, then take one repaired fragment.
        for _ in 0..=net.tx.len() {
            net.drive_step(net.now + 1, one);
            if net.io.calls.len() > 2 { break; }
        }
        assert_eq!(net.io.calls.len(), 3);
        net.io.wire.stats.tx_blocked.set(true);
        assert!(net.drive(5100, one).unwrap().tx_blocked);
        let pending = net.tx.iter().find_map(|s| s.pending.as_ref()).unwrap();
        assert!(net.endpoint.transmit_attempt_packet_ref(pending.attempt).unwrap().tx_timestamp.is_none());
        net.io.wire.stats.tx_blocked.set(false);
        net.drive_step(5200, BUDGET);
        let retry = Scalar(data(core, 539, 536));
        assert_eq!(net.io.calls, [
            Scalar(data(core, 0, 3)), Scalar(data(core, 3, 1101)), Scalar(data(core, 3, 536)),
            retry, retry, Scalar(data(core, 1075, 29)),
        ]);
    }
}

#[test]
fn keepalive_garbage_and_fin_have_no_stream_bytes() {
    let (mut net, id, core) = connected(false);
    net.endpoint.set_keepalive(core, Some(ntcp::KeepaliveConfig {
        idle_us: 10_000, send_garbage: true, ..Default::default()
    })).unwrap();
    net.io.wire.stats.tx_blocked.set(true);
    assert!(net.drive(15_000, BUDGET).unwrap().tx_blocked);
    net.io.wire.stats.tx_blocked.set(false);
    net.drive_step(16_000, BUDGET);
    net.shutdown_write(id).unwrap();
    net.drive_step(17_000, BUDGET);
    let sent = net.io.wire.outgoing.borrow();
    assert_eq!(parse_eth_ipv4_tcp(&sent[0]).unwrap().2, &[0]);
    assert_ne!(parse_eth_ipv4_tcp(&sent[1]).unwrap().1 & ntcp::wire::FIN, 0);
    assert!(net.io.calls.len() >= 3);
    assert!(net.io.calls.iter().all(|c| *c == Scalar(TxToken::Control)));
}

#[test]
fn arp_and_icmp_use_raw_control_tokens() {
    let mut cfg = config(2, SERVER_MAC, CLIENT_MAC);
    cfg.link = Link::Ethernet { local_mac: SERVER_MAC, next_hop: EthernetNextHop::Arp { prefix_len: 24, gateway: None } };
    let mut net = Network::new(cfg, recorder(false), [2; 32], 0).unwrap();
    net.connect(SocketAddr::from(([10, 76, 0, 1], 9001))).unwrap();
    net.drive_step(1000, BUDGET);
    assert_eq!(net.io.calls, [Raw(TxToken::Control)]);
    assert!(ntcp_arp::parse_frame(&net.io.wire.outgoing.borrow()[0]).is_ok());

    let mut net = Network::new(config(2, SERVER_MAC, CLIENT_MAC), recorder(false), [2; 32], 0).unwrap();
    let ip = ntcp::IpMetadata { source: IpAddr::from([10, 76, 0, 1]), destination: net.config.local_address };
    let header = ntcp_ip::Header { ip, hop_limit: 64, dscp: 0, ecn: 0, ipv4_options: Default::default() };
    let mut frame = vec![0; 60];
    frame[..6].copy_from_slice(&SERVER_MAC);
    frame[6..12].copy_from_slice(&CLIENT_MAC);
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let len = ntcp_icmp::encode_echo(ip, ntcp_icmp::EchoKind::Request, 1, 2, &mut frame[34..], 0).unwrap();
    ntcp_ip::encode_datagram(&mut frame[14..], header, 1, len, 0).unwrap();
    net.io.wire.incoming.borrow_mut().push_back(frame);
    net.drive_step(1000, BUDGET);
    assert_eq!(net.io.calls, [Raw(TxToken::Control)]);
    assert_eq!(net.icmp_counters().echo_replies, 1);
}

#[test]
fn unsupported_data_coordinates_do_not_certify_control() {
    let (mut net, id, core) = connected(false);
    assert_eq!(tx_token(None, Some(0), 1), TxToken::Invalid);
    assert_eq!(tx_token(Some(core), None, 1), TxToken::Invalid);
    assert_eq!(tx_token(Some(core), Some(u64::MAX), 1), TxToken::Invalid);
    assert_eq!(tx_token(Some(core), Some(0), 65_536), TxToken::Invalid);
    let start = (2 << 32) + 90;
    assert_eq!(tx_token(Some(core), Some(start), 6), data(core, start, 6));

    // Losing the coordinate must invalidate the recording while preserving the submission.
    net.io.wire.stats.tx_blocked.set(true);
    net.write_whole(id, b"data", WriteOptions::default());
    assert!(net.push(id, 4000).unwrap().tx_blocked);
    net.tx.iter_mut().find_map(|s| s.pending.as_mut()).unwrap().stream_start = None;
    net.io.wire.stats.tx_blocked.set(false);
    net.drive_step(5000, BUDGET);
    assert_eq!(net.io.calls, [Scalar(data(core, 0, 4)), Scalar(TxToken::Invalid)]);
    assert_eq!(parse_eth_ipv4_tcp(&net.io.wire.outgoing.borrow()[0]).unwrap().2, b"data");
}

#[test]
fn retransmitting_unacknowledged_data_repeats_the_original_range() {
    let (mut net, id, core) = connected(false);
    net.write_whole(id, b"unacknowledged", WriteOptions::default());
    net.push_step(id, 4000);
    net.drive_step(1_000_000, BUDGET);
    assert_eq!(net.io.calls, [Scalar(data(core, 0, 14)); 2]);
    let sent = net.io.wire.outgoing.borrow();
    assert_eq!(parse_eth_ipv4_tcp(&sent[0]).unwrap().0, parse_eth_ipv4_tcp(&sent[1]).unwrap().0);
}
