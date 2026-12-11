mod common;

use common::*;
use ntcp_io::{DeviceCounters, PacketLayer};
use ntcp_native::*;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const REMOTE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const MAC: [u8; 6] = [2, 0, 0, 0, 0, 2];

const ROUTER_SOLICITATION: [u8; 48] = [
    0x60, 0, 0, 0, 0, 8, 58, 0xff, 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x45, 0x6a, 0xe4, 0xb4, 0xa9,
    0x53, 0x75, 0xa3, 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x85, 0, 0x34, 0x21,
    0, 0, 0, 0,
];

const LINK_CONTROL: [(u8, usize); 9] = [
    (130, 24),
    (131, 24),
    (132, 24),
    (133, 8),
    (134, 16),
    (135, 24),
    (136, 24),
    (137, 40),
    (143, 8),
];

fn station(layer: PacketLayer, local: IpAddr) -> Station {
    let mut cfg = base_config(local);
    cfg.tcp.max_connections = 4;
    cfg.tcp.max_listeners = 1;
    if layer == PacketLayer::Ethernet {
        cfg.link = Link::Ethernet {
            local_mac: MAC,
            next_hop: if local.is_ipv4() {
                EthernetNextHop::Arp {
                    prefix_len: 24,
                    gateway: None,
                }
            } else {
                EthernetNextHop::Fixed([2, 0, 0, 0, 0, 1])
            },
        };
    }
    let wire = Wire::new(layer, Queue::default(), Queue::default()).with_max_packet_len(65535);
    Station::from_wire(wire, cfg, [5; 32])
}

fn take(s: &mut Station, items: Vec<RxItem>) -> Vec<DropReason> {
    let before = s.network.counters();
    for item in items {
        s.incoming.push_item(item);
    }
    s.now += 100;
    let report = s.network.drive(s.now, BUDGET).unwrap();
    let after = s.network.counters();
    assert_eq!(after.discarded, after.drops.total());
    assert_eq!(report.discarded as u64, after.discarded - before.discarded);
    DropReason::ALL
        .iter()
        .flat_map(|&r| std::iter::repeat_n(r, (after.drops[r] - before.drops[r]) as usize))
        .collect()
}

fn take_ip(s: &mut Station, packet: Vec<u8>) -> Vec<DropReason> {
    take(s, vec![RxItem::Packet(packet, ntcp_io::RxChecksum::Unknown)])
}

fn syn_pkt(port: u16) -> Vec<u8> {
    tcp_packet(IpAddr::V4(REMOTE), IpAddr::V4(LOCAL), 40_000, port, 1, 0, SYN, &[])
}

fn icmp_pkt(kind: (u8, u8)) -> Vec<u8> {
    let quoted = tcp_packet(IpAddr::V4(LOCAL), IpAddr::V4(REMOTE), 80, 40_000, 1, 0, 0, &[]);
    ipv4(REMOTE, LOCAL, 1, &icmp4_msg(kind.0, kind.1, [0; 4], &quoted[..28]))
}

fn icmpv6_pkt(local: Ipv6Addr, mut msg: Vec<u8>) -> Vec<u8> {
    let src: Ipv6Addr = "fe80::1".parse().unwrap();
    let sum = checksum6(src, local, 58, &msg);
    msg[2..4].copy_from_slice(&sum.to_be_bytes());
    ipv6_with(src, local, 58, 255, &msg)
}

#[test]
fn the_backend_and_the_ip_layer() {
    let mut s = station(PacketLayer::Ip, IpAddr::V4(LOCAL));
    assert_eq!(take(&mut s, vec![RxItem::Error(io::ErrorKind::InvalidData)]), [DropReason::DevHdr]);
    let mut bad = udp4(REMOTE, LOCAL, 40_000, 9, b"x");
    bad[10] ^= 0xff;
    assert_eq!(take_ip(&mut s, bad), [DropReason::IpCsum]);
    assert_eq!(take_ip(&mut s, ipv4(REMOTE, LOCAL, 17, &[])[..12].to_vec()), [DropReason::PktTooSmall]);
    assert_eq!(s.network.counters().ip_header_errors, 2);
    assert_eq!(
        take_ip(&mut s, udp4(REMOTE, Ipv4Addr::new(192, 0, 2, 99), 40_000, 9, b"x")),
        [DropReason::IpInaddrerrors]
    );
    assert_eq!(take_ip(&mut s, ipv4(REMOTE, LOCAL, 99, b"payload")), [DropReason::IpNoproto]);
}

#[test]
fn udp_and_tcp_without_a_socket() {
    let mut s = station(PacketLayer::Ip, IpAddr::V4(LOCAL));
    assert_eq!(take_ip(&mut s, udp4(REMOTE, LOCAL, 40_000, 9, b"x")), [DropReason::NoSocket]);
    let mut bad_udp = udp4(REMOTE, LOCAL, 40_000, 9, b"x");
    *bad_udp.last_mut().unwrap() ^= 1;
    assert_eq!(take_ip(&mut s, bad_udp), [DropReason::UdpCsum]);
    assert_eq!(take_ip(&mut s, syn_pkt(9)), [DropReason::NoSocket]);
    let mut bad_tcp = syn_pkt(9);
    bad_tcp[36] ^= 1;
    assert_eq!(take_ip(&mut s, bad_tcp), [DropReason::TcpCsum]);
    assert_eq!(s.network.counters().tcp_checksum_errors, 1);
}

#[test]
fn icmp_messages_acted_on_by_nothing() {
    let mut s = station(PacketLayer::Ip, IpAddr::V4(LOCAL));
    assert_eq!(take_ip(&mut s, icmp_pkt((4, 0))), [DropReason::IcmpSourceQuench]);
    assert_eq!(take_ip(&mut s, icmp_pkt((3, 1))), [DropReason::IcmpNoSocket]);
    let mut bad = icmp_pkt((3, 1));
    bad[22] ^= 1;
    assert_eq!(take_ip(&mut s, bad), [DropReason::IcmpCsum]);
    let mut portless = icmp_pkt((3, 1))[20..].to_vec();
    portless[28..32].fill(0);
    portless[2..4].fill(0);
    let sum = checksum(&portless);
    portless[2..4].copy_from_slice(&sum.to_be_bytes());
    assert_eq!(take_ip(&mut s, ipv4(REMOTE, LOCAL, 1, &portless)), [DropReason::IcmpInvalid]);
}

#[test]
fn a_family_the_port_does_not_receive() {
    let mut s = station(PacketLayer::Ip, IpAddr::V4(LOCAL));
    assert_eq!(take_ip(&mut s, ROUTER_SOLICITATION.to_vec()), [DropReason::Ipv6Disabled]);
    for local in ["2001:db8::2", "fe80::2"] {
        let mut s = station(PacketLayer::Ip, local.parse().unwrap());
        assert_eq!(take_ip(&mut s, icmp_pkt((3, 1))), [DropReason::UnhandledProto]);
        assert_eq!(take_ip(&mut s, ROUTER_SOLICITATION.to_vec()), [DropReason::IpInaddrerrors]);
    }
}

#[test]
fn neighbor_discovery_and_mld_this_host_does_not_process() {
    let local6: Ipv6Addr = "2001:db8::2".parse().unwrap();
    for layer in [PacketLayer::Ip, PacketLayer::Ethernet] {
        let mut s = station(layer, IpAddr::V6(local6));
        let deliver = |s: &mut Station, pkt: Vec<u8>| match layer {
            PacketLayer::Ip => take_ip(s, pkt),
            PacketLayer::Ethernet => take_ip(s, eth_frame(MAC, [2, 0, 0, 0, 0, 1], 0x86dd, &pkt)),
        };
        for (kind, len) in LINK_CONTROL {
            let mut msg = vec![0; len];
            msg[0] = kind;
            let pkt = icmpv6_pkt(local6, msg);
            assert_eq!(deliver(&mut s, pkt.clone()), [DropReason::Ipv6NdiscIgnored]);
            let mut bad = pkt;
            bad[42] ^= 1;
            assert_eq!(deliver(&mut s, bad), [DropReason::IcmpCsum]);
        }
        assert_eq!(s.network.counters().drops[DropReason::IcmpInvalid], 0);
    }
}

#[test]
fn fragments_duplicated_invalid_and_timed_out() {
    let mut s = station(PacketLayer::Ip, IpAddr::V4(LOCAL));
    let dg = &udp4(REMOTE, LOCAL, 40_000, 9, &[3; 64])[20..];
    let first = ipv4_with(REMOTE, LOCAL, 17, 0x2000, &dg[..16]);
    assert_eq!(take_ip(&mut s, first.clone()), []);
    assert_eq!(take_ip(&mut s, first), [DropReason::DupFrag]);
    let ragged = ipv4_with(REMOTE, LOCAL, 17, 0x2000 | 4, &dg[32..39]);
    assert_eq!(take_ip(&mut s, ragged), [DropReason::FragInvalid]);
    s.now += 61_000_000;
    assert_eq!(take(&mut s, Vec::new()), [DropReason::FragReasmTimeout]);
}

#[test]
fn the_link_layer() {
    let mut s = station(PacketLayer::Ethernet, IpAddr::V4(LOCAL));
    let pkt = udp4(REMOTE, LOCAL, 40_000, 9, b"x");
    assert_eq!(
        take_ip(&mut s, eth_frame([2, 0, 0, 0, 0, 9], MAC_A, 0x0800, &pkt)),
        [DropReason::OtherHost]
    );
    assert_eq!(
        take_ip(&mut s, eth_frame(MAC, MAC_A, 0x88b5, b"local experiment")),
        [DropReason::UnhandledProto]
    );
    let mut arp = eth_frame(MAC, MAC_A, 0x0806, &[0; 8]);
    arp.truncate(22);
    assert_eq!(take_ip(&mut s, arp), [DropReason::ArpInvalid]);
    assert_eq!(take_ip(&mut s, eth_frame(MAC, MAC_A, 0x0800, &pkt)), [DropReason::NoSocket]);
}

#[test]
fn the_feed_is_off_by_default_bounded_and_drained_oldest_first() {
    let mut s = station(PacketLayer::Ip, IpAddr::V4(LOCAL));
    take_ip(&mut s, syn_pkt(9));
    let mut events = Vec::new();
    s.network.drain_drop_events(|e| events.push(e));
    assert!(events.is_empty());
    s.network.set_drop_feed(2).unwrap();
    take(&mut s, vec![RxItem::Error(io::ErrorKind::InvalidData)]);
    take_ip(&mut s, ipv4(REMOTE, LOCAL, 99, b"p"));
    let first = s.now;
    for _ in 0..4 {
        take_ip(&mut s, syn_pkt(9));
    }
    s.network.drain_drop_events(|e| events.push(e));
    let reasons: Vec<_> = events.iter().map(|e| e.reason).collect();
    assert_eq!(
        reasons,
        [DropReason::DevHdr, DropReason::IpNoproto, DropReason::NoSocket, DropReason::NoSocket]
    );
    assert!(events.windows(2).all(|w| w[0].at <= w[1].at));
    assert_eq!(events[2].at, first + 100);
    assert_eq!(
        events[2].subject,
        DropSubject::Transport {
            protocol: 6,
            source: (REMOTE, 40_000).into(),
            destination: (LOCAL, 9).into(),
        }
    );
    assert_eq!(s.network.counters().drop_events_lost, 2);
    s.network.set_drop_feed(0).unwrap();
    take_ip(&mut s, syn_pkt(9));
    events.clear();
    s.network.drain_drop_events(|e| events.push(e));
    assert!(events.is_empty());
    assert_eq!(s.network.counters().drops[DropReason::NoSocket], 6);
}

#[test]
fn device_buffer_shortage_and_stack_counters_separation() {
    let wire = Wire::ip(Queue::default(), Queue::default()).with_rx_frames_outstanding(4);
    let ctrl = wire.ctrl();
    let mut net = Network::new(NetworkConfig::new(IpAddr::V4(LOCAL), 1500), wire, [5; 32], 0).unwrap();
    let c = net.counters();
    assert_eq!((c.rx_nombuf, c.rx_missed, c.tx_nombuf), (0, 0, 0));
    let dev_vals = DeviceCounters {
        rx_nombuf: 13,
        rx_missed: 29,
        tx_nombuf: 5,
    };
    ctrl.set_device_counters(dev_vals);
    net.drive(100, BUDGET).unwrap();

    let calls_before = ctrl.device_counters_calls();
    let stack = net.stack_counters();
    assert_eq!(ctrl.device_counters_calls(), calls_before, "stack_counters must not call device_counters");
    assert_eq!((stack.rx_nombuf, stack.rx_missed, stack.tx_nombuf, stack.rx_frames_held), (0, 0, 0, 4));

    assert_eq!(net.device_counters(), dev_vals);
    assert_eq!(ctrl.device_counters_calls(), calls_before + 1);

    let full = net.counters();
    assert_eq!(ctrl.device_counters_calls(), calls_before + 2);
    assert_eq!(
        full,
        Counters {
            rx_nombuf: 13,
            rx_missed: 29,
            tx_nombuf: 5,
            ..stack
        }
    );
    assert_eq!((full.discarded, full.drops.total()), (0, 0));
}
