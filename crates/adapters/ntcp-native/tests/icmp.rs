mod common;

use common::*;
use ntcp_io::PacketLayer;
use ntcp_native::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const ICMP_BUDGET: WorkBudget = WorkBudget::new(32, 64, 32, 32);
const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const REMOTE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const MAC: [u8; 6] = [2, 0, 0, 0, 0, 2];
const REMOTE_MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];

fn v6(s: &str) -> Ipv6Addr {
    s.parse().unwrap()
}

fn local6() -> Ipv6Addr {
    v6("2001:db8::2")
}

fn remote6() -> Ipv6Addr {
    v6("2001:db8::1")
}

fn make_station(layer: PacketLayer, local: IpAddr, set: impl FnOnce(&mut NetworkConfig)) -> Station {
    let mut cfg = base_config(local);
    cfg.tcp.max_connections = 4;
    cfg.tcp.max_listeners = 1;
    set(&mut cfg);
    let wire = Wire::new(layer, Queue::default(), Queue::default()).with_max_packet_len(1514);
    Station::from_wire(wire, cfg, [5; 32])
}

fn exchange(s: &mut Station, frames: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    s.incoming.extend(frames);
    s.now += 100;
    s.network.drive(s.now, ICMP_BUDGET).unwrap();
    s.sent()
}

fn icmp4_payload(pkt: &[u8]) -> Vec<u8> {
    assert_eq!(pkt[0], 0x45);
    assert_eq!(usize::from(u16::from_be_bytes([pkt[2], pkt[3]])), pkt.len());
    assert_eq!((pkt[8], pkt[9]), (64, 1));
    assert_eq!((&pkt[12..16], &pkt[16..20]), (&LOCAL.octets()[..], &REMOTE.octets()[..]));
    assert_eq!((checksum(&pkt[..20]), checksum(&pkt[20..])), (0, 0));
    pkt[20..].to_vec()
}

fn icmp6_payload(pkt: &[u8]) -> Vec<u8> {
    assert_eq!(pkt[0] >> 4, 6);
    assert_eq!(usize::from(u16::from_be_bytes([pkt[4], pkt[5]])) + 40, pkt.len());
    assert_eq!((pkt[6], pkt[7]), (58, 64));
    assert_eq!((&pkt[8..24], &pkt[24..40]), (&local6().octets()[..], &remote6().octets()[..]));
    let msg = pkt[40..].to_vec();
    assert_eq!(checksum6(local6(), remote6(), 58, &msg), 0);
    msg
}

fn reply_to(ipv6_mode: bool, request: &[u8]) -> Vec<u8> {
    let mut reply = request.to_vec();
    reply[0] = if ipv6_mode { 129 } else { 0 };
    reply[2..4].fill(0);
    let sum = if ipv6_mode {
        checksum6(local6(), remote6(), 58, &reply)
    } else {
        checksum(&reply)
    };
    reply[2..4].copy_from_slice(&sum.to_be_bytes());
    reply
}

//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.2.6
//= type=test
//# Every host MUST implement an ICMP Echo server function that
//# receives Echo Requests and sends corresponding Echo Replies.
#[test]
fn an_echo_request_draws_exactly_one_reply() {
    let data: Vec<u8> = (0..100).collect();
    let mut s = make_station(PacketLayer::Ip, IpAddr::V4(LOCAL), |_| {});
    let req = icmp4_echo(0x1234, 7, &data);
    let sent = exchange(&mut s, vec![ipv4(REMOTE, LOCAL, 1, &req)]);
    assert_eq!(sent.len(), 1);
    assert_eq!(icmp4_payload(&sent[0]), reply_to(false, &req));
    assert!(exchange(&mut s, vec![]).is_empty());
    assert_eq!((s.network.icmp_counters().echo_replies, s.network.counters().transmitted, s.network.counters().discarded), (1, 1, 0));

    let mut s = make_station(PacketLayer::Ip, IpAddr::V6(local6()), |_| {});
    let req = icmp6_echo(remote6(), local6(), 0x4321, 9, &data);
    let sent = exchange(&mut s, vec![ipv6(remote6(), local6(), 58, &req)]);
    assert_eq!(sent.len(), 1);
    assert_eq!(icmp6_payload(&sent[0]), reply_to(true, &req));
    assert!(exchange(&mut s, vec![]).is_empty());
}

#[test]
fn counters_after_one_icmp_reply_and_a_backend_error() {
    let mut s = make_station(PacketLayer::Ip, IpAddr::V4(LOCAL), |_| {});
    s.network.connect((REMOTE, 80).into()).unwrap();
    assert_eq!(exchange(&mut s, vec![]).len(), 1);
    let before = s.network.counters();
    assert_eq!((before.transmitted, before.out_segments), (1, 1));
    s.incoming.extend((0..2).map(|n| ipv4(REMOTE, LOCAL, 1, &icmp4_echo(1, n, b"ping"))));
    s.ctrl.set_fail_after(Some(1));
    assert!(matches!(s.network.drive(s.now + 100, ICMP_BUDGET), Err(Error::Backend(_))));
    assert_eq!(s.outgoing.len(), 1);
    assert!(s.network.is_stopped());
    let after = s.network.counters();
    assert_eq!((after.transmitted, after.out_segments), (before.transmitted + 1, before.out_segments));
}

#[test]
fn an_echo_reply_waits_for_its_next_hop() {
    let req = icmp4_echo(1, 1, b"ping");
    let mut s = make_station(PacketLayer::Ethernet, IpAddr::V4(LOCAL), |c| {
        c.link = Link::Ethernet {
            local_mac: MAC,
            next_hop: EthernetNextHop::Arp { prefix_len: 24, gateway: None },
        };
    });
    let sent = exchange(&mut s, vec![eth_frame(MAC, REMOTE_MAC, 0x0800, &ipv4(REMOTE, LOCAL, 1, &req))]);
    assert_eq!(sent.len(), 1);
    let (dst, _, arp) = ntcp_arp::parse_frame(&sent[0]).unwrap();
    assert_eq!((dst, arp.target_ip), ([0xff; 6], REMOTE));
    assert_eq!(s.network.next_deadline(), Some(s.now + SECOND));
    let answer = arp_frame(MAC, &arp_reply(REMOTE_MAC, REMOTE, MAC, LOCAL));
    let sent = exchange(&mut s, vec![answer]);
    assert_eq!(sent.len(), 1);
    assert_eq!((&sent[0][..6], &sent[0][6..12], &sent[0][12..14]), (&REMOTE_MAC[..], &MAC[..], &[8, 0][..]));
    assert_eq!(icmp4_payload(&sent[0][14..14 + 20 + req.len()]), reply_to(false, &req));
    assert!(exchange(&mut s, vec![]).is_empty());

    let fixed = [2, 0, 0, 0, 0, 9];
    let mut s = make_station(PacketLayer::Ethernet, IpAddr::V6(local6()), |c| {
        c.link = Link::Ethernet { local_mac: MAC, next_hop: EthernetNextHop::Fixed(fixed) };
    });
    let req = icmp6_echo(remote6(), local6(), 1, 1, b"ping");
    let sent = exchange(&mut s, vec![eth_frame(MAC, REMOTE_MAC, 0x86dd, &ipv6(remote6(), local6(), 58, &req))]);
    assert_eq!(sent.len(), 1);
    assert_eq!((&sent[0][..6], &sent[0][6..12], &sent[0][12..14]), (&fixed[..], &MAC[..], &[0x86, 0xdd][..]));
    assert_eq!(icmp6_payload(&sent[0][14..]), reply_to(true, &req));
}

//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.2.1
//= type=test
//# A host SHOULD generate Destination Unreachable messages with
//# code:
//#
//# 2    (Protocol Unreachable), when the designated transport
//#      protocol is not supported; or
//#
//# 3    (Port Unreachable), when the designated transport
//#      protocol (e.g., UDP) is unable to demultiplex the
//#      datagram but has no protocol mechanism to inform the
//#      sender.
#[test]
fn udp_and_unknown_protocols_draw_unreachables() {
    let mut s = make_station(PacketLayer::Ip, IpAddr::V4(LOCAL), |_| {});
    let dg = udp4(REMOTE, LOCAL, 40_000, 9, &[5; 32]);
    let msg = icmp4_payload(&exchange(&mut s, vec![dg.clone()])[0]);
    assert_eq!((&msg[..2], &msg[4..8], &msg[8..]), (&[3, 3][..], &[0; 4][..], &dg[..]));
    let big = udp4(REMOTE, LOCAL, 40_000, 9, &[6; 1000]);
    let msg = icmp4_payload(&exchange(&mut s, vec![big.clone()])[0]);
    assert_eq!((msg.len(), &msg[8..]), (576 - 20, &big[..576 - 28]));
    let proto = ipv4(REMOTE, LOCAL, 99, b"payload");
    let msg = icmp4_payload(&exchange(&mut s, vec![proto.clone()])[0]);
    assert_eq!((&msg[..2], &msg[8..]), (&[3, 2][..], &proto[..]));
    assert_eq!(s.network.icmp_counters().errors, 3);
    let mut bad = udp4(REMOTE, LOCAL, 40_000, 9, b"x");
    bad[27] ^= 1;
    let mut bcast = udp4(REMOTE, LOCAL, 40_000, 9, b"x");
    bcast[16..20].copy_from_slice(&[255; 4]);
    assert!(exchange(&mut s, vec![bad, ipv4(REMOTE, LOCAL, 1, &msg), bcast]).is_empty());

    let mut s = make_station(PacketLayer::Ip, IpAddr::V6(local6()), |_| {});
    let dg6 = udp6(remote6(), local6(), 40_000, 9, &[5; 32]);
    let msg = icmp6_payload(&exchange(&mut s, vec![dg6.clone()])[0]);
    assert_eq!((&msg[..2], &msg[4..8], &msg[8..]), (&[1, 4][..], &[0; 4][..], &dg6[..]));
}

#[test]
fn icmp_rate_limits_and_unthrottled_echo_replies() {
    let mut s = make_station(PacketLayer::Ip, IpAddr::V4(LOCAL), |_| {});
    let burst = (0..20).map(|_| udp4(REMOTE, LOCAL, 40_000, 9, b"x")).collect();
    assert_eq!(exchange(&mut s, burst).len(), 6);
    let c = s.network.icmp_counters();
    assert_eq!((c.errors, c.rate_limited_host, c.rate_limited_global), (6, 14, 0));
    s.now = SECOND + 900;
    assert_eq!(exchange(&mut s, vec![udp4(REMOTE, LOCAL, 40_000, 9, b"x"); 2]).len(), 1);
    let pings = (0..32).map(|n| ipv4(REMOTE, LOCAL, 1, &icmp4_echo(1, n, b"p"))).collect();
    assert_eq!(exchange(&mut s, pings).len(), 32);
    assert_eq!(s.network.icmp_counters().echo_replies, 32);

    let mut s = make_station(PacketLayer::Ip, IpAddr::V4(LOCAL), |_| {});
    let mut sent = 0;
    for round in 0..8u8 {
        let dgs = (0..25u8).map(|n| udp4(Ipv4Addr::new(10, 1, round, n), LOCAL, 40_000, 9, b"x"));
        sent += exchange(&mut s, dgs.collect()).len();
    }
    let c = s.network.icmp_counters();
    assert!((25..=120).contains(&sent) && c.errors == sent as u64 && c.rate_limited_global == 200 - sent as u64);
}

#[test]
fn icmp_budget_queue_backpressure_and_disable() {
    let mut s = make_station(PacketLayer::Ip, IpAddr::V4(LOCAL), |_| {});
    s.incoming.extend((0..3).map(|n| ipv4(REMOTE, LOCAL, 1, &icmp4_echo(1, n, b"ping"))));
    s.now += 100;
    let report = s.network.drive(s.now, WorkBudget::new(32, 1, 32, 32)).unwrap();
    assert!(report.transmitted == 1 && report.more_work && s.network.next_deadline().is_none());
    assert_eq!(s.sent().len(), 1);
    assert_eq!(exchange(&mut s, vec![]).len(), 2);

    let mut s = make_station(PacketLayer::Ip, IpAddr::V4(LOCAL), |c| c.icmp_output_messages = 2);
    let idle = s.network.counters().buffer_bytes;
    s.ctrl.set_blocked(true);
    let reqs = (0..5).map(|n| ipv4(REMOTE, LOCAL, 1, &icmp4_echo(1, n, &[n as u8; 200])));
    assert!(exchange(&mut s, reqs.collect()).is_empty());
    let c = s.network.counters();
    assert_eq!((c.drops[DropReason::IcmpOutputDropped], s.network.icmp_counters().dropped), (3, 3));
    assert!(c.backend_backpressure >= 1 && c.buffer_bytes >= idle + 2 * 208);
    s.ctrl.set_blocked(false);
    let sent = exchange(&mut s, vec![]);
    assert_eq!(sent.len(), 2);
    for (n, pkt) in sent.iter().enumerate() {
        assert_eq!(&icmp4_payload(pkt)[6..8], &(n as u16).to_be_bytes());
    }
    assert_eq!(s.network.counters().buffer_bytes, idle);

    let mut s = make_station(PacketLayer::Ip, IpAddr::V4(LOCAL), |c| c.icmp_output_messages = 0);
    assert!(exchange(&mut s, vec![ipv4(REMOTE, LOCAL, 1, &icmp4_echo(1, 1, b"p")), udp4(REMOTE, LOCAL, 40_000, 9, b"x")]).is_empty());
    let c = s.network.counters();
    assert_eq!((c.drops[DropReason::IcmpOutputDropped], c.drops[DropReason::NoSocket]), (1, 1));
    let mut cfg = NetworkConfig::new(IpAddr::V4(LOCAL), 1500);
    let wire = Wire::ip(Queue::default(), Queue::default());
    let with = cfg.buffer_budget(0, &wire).unwrap();
    cfg.icmp_output_messages = 0;
    assert!(cfg.buffer_budget(0, &wire).unwrap() < with);
}
