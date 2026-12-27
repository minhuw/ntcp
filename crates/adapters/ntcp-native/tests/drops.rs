mod common;

use common::*;
use ntcp_io::{DeviceCounters, Measurement, PacketIo, PacketLayer, TxOutcome};
use ntcp_native::*;
use std::{cell::Cell, io, net::{IpAddr, Ipv4Addr, Ipv6Addr}, rc::Rc};

const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const REMOTE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const MAC: [u8; 6] = [2, 0, 0, 0, 0, 2];
const ROUTER_SOLICITATION: [u8; 48] = [
    0x60, 0, 0, 0, 0, 8, 58, 0xff, 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x45, 0x6a, 0xe4, 0xb4, 0xa9,
    0x53, 0x75, 0xa3, 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x85, 0, 0x34, 0x21,
    0, 0, 0, 0,
];
const LINK_CONTROL: [(u8, usize); 9] = [(130, 24), (131, 24), (132, 24), (133, 8), (134, 16), (135, 24), (136, 24), (137, 40), (143, 8)];

fn station(layer: PacketLayer, local: IpAddr) -> Station {
    let mut cfg = base_config(local);
    (cfg.tcp.max_connections, cfg.tcp.max_listeners) = (4, 1);
    if layer == PacketLayer::Ethernet {
        cfg.link = Link::Ethernet {
            local_mac: MAC,
            next_hop: if local.is_ipv4() { EthernetNextHop::Arp { prefix_len: 24, gateway: None } } else { EthernetNextHop::Fixed([2, 0, 0, 0, 0, 1]) },
        };
    }
    Station::from_wire(Wire::new(layer, Queue::default(), Queue::default()).with_max_packet_len(65535), cfg, [5; 32])
}

fn take(s: &mut Station, items: Vec<RxItem>) -> Vec<DropReason> {
    let before = s.network.stack_counters();
    for item in items { s.incoming.push_item(item); }
    s.now += 100;
    let rep = s.network.drive(s.now, BUDGET).unwrap();
    let after = s.network.stack_counters();
    assert_eq!((after.discarded, rep.discarded as u64), (after.drops.total(), after.discarded - before.discarded));
    DropReason::ALL.iter().flat_map(|&r| std::iter::repeat_n(r, (after.drops[r] - before.drops[r]) as usize)).collect()
}
fn take_ip(s: &mut Station, pkt: Vec<u8>) -> Vec<DropReason> { take(s, vec![RxItem::Packet(pkt, ntcp_io::RxChecksum::Unknown)]) }
fn syn_pkt(port: u16) -> Vec<u8> { tcp_packet(IpAddr::V4(REMOTE), IpAddr::V4(LOCAL), 40_000, port, 1, 0, SYN, &[]) }
fn icmp_pkt(kind: (u8, u8)) -> Vec<u8> {
    ipv4(REMOTE, LOCAL, 1, &icmp4_msg(kind.0, kind.1, [0; 4], &tcp_packet(IpAddr::V4(LOCAL), IpAddr::V4(REMOTE), 80, 40_000, 1, 0, 0, &[])[..28]))
}

#[test]
fn drop_reasons_cover_backend_ip_udp_tcp_icmp_fragments_and_link() {
    let mut s = station(PacketLayer::Ip, IpAddr::V4(LOCAL));
    assert_eq!(take(&mut s, vec![RxItem::Error(io::ErrorKind::InvalidData)]), [DropReason::DevHdr]);
    let mut bad_ip = udp4(REMOTE, LOCAL, 40_000, 9, b"x"); bad_ip[10] ^= 0xff;
    assert_eq!(take_ip(&mut s, bad_ip), [DropReason::IpCsum]);
    assert_eq!(take_ip(&mut s, ipv4(REMOTE, LOCAL, 17, &[])[..12].to_vec()), [DropReason::PktTooSmall]);
    assert_eq!(s.network.stack_counters().ip_header_errors, 2);
    assert_eq!(take_ip(&mut s, udp4(REMOTE, Ipv4Addr::new(192, 0, 2, 99), 40_000, 9, b"x")), [DropReason::IpInaddrerrors]);
    assert_eq!(take_ip(&mut s, ipv4(REMOTE, LOCAL, 99, b"payload")), [DropReason::IpNoproto]);

    assert_eq!(take_ip(&mut s, udp4(REMOTE, LOCAL, 40_000, 9, b"x")), [DropReason::NoSocket]);
    let mut bad_udp = udp4(REMOTE, LOCAL, 40_000, 9, b"x"); *bad_udp.last_mut().unwrap() ^= 1;
    assert_eq!(take_ip(&mut s, bad_udp), [DropReason::UdpCsum]);
    assert_eq!(take_ip(&mut s, syn_pkt(9)), [DropReason::NoSocket]);
    let mut bad_tcp = syn_pkt(9); bad_tcp[36] ^= 1;
    assert_eq!((take_ip(&mut s, bad_tcp), s.network.stack_counters().tcp_checksum_errors), (vec![DropReason::TcpCsum], 1));

    assert_eq!(take_ip(&mut s, icmp_pkt((4, 0))), [DropReason::IcmpSourceQuench]);
    assert_eq!(take_ip(&mut s, icmp_pkt((3, 1))), [DropReason::IcmpNoSocket]);
    let mut bad_icmp = icmp_pkt((3, 1)); bad_icmp[22] ^= 1;
    assert_eq!(take_ip(&mut s, bad_icmp), [DropReason::IcmpCsum]);
    let mut portless = icmp_pkt((3, 1))[20..].to_vec();
    portless[28..32].fill(0); portless[2..4].fill(0);
    let sum = checksum(&portless);
    portless[2..4].copy_from_slice(&sum.to_be_bytes());
    assert_eq!(take_ip(&mut s, ipv4(REMOTE, LOCAL, 1, &portless)), [DropReason::IcmpInvalid]);

    let dg = &udp4(REMOTE, LOCAL, 40_000, 9, &[3; 64])[20..];
    let first = ipv4_with(REMOTE, LOCAL, 17, 0x2000, &dg[..16]);
    assert_eq!((take_ip(&mut s, first.clone()), take_ip(&mut s, first)), (vec![], vec![DropReason::DupFrag]));
    assert_eq!(take_ip(&mut s, ipv4_with(REMOTE, LOCAL, 17, 0x2000 | 4, &dg[32..39])), [DropReason::FragInvalid]);
    s.now += 61_000_000;
    assert_eq!(take(&mut s, Vec::new()), [DropReason::FragReasmTimeout]);

    let mut s = station(PacketLayer::Ethernet, IpAddr::V4(LOCAL));
    let pkt = udp4(REMOTE, LOCAL, 40_000, 9, b"x");
    assert_eq!(take_ip(&mut s, eth_frame([2, 0, 0, 0, 0, 9], MAC_A, 0x0800, &pkt)), [DropReason::OtherHost]);
    assert_eq!(take_ip(&mut s, eth_frame(MAC, MAC_A, 0x88b5, b"local experiment")), [DropReason::UnhandledProto]);
    let mut arp = eth_frame(MAC, MAC_A, 0x0806, &[0; 8]); arp.truncate(22);
    assert_eq!((take_ip(&mut s, arp), take_ip(&mut s, eth_frame(MAC, MAC_A, 0x0800, &pkt))), (vec![DropReason::ArpInvalid], vec![DropReason::NoSocket]));
}

#[test]
fn wrong_family_and_unprocessed_ipv6_link_control_are_classified() {
    let mut s = station(PacketLayer::Ip, IpAddr::V4(LOCAL));
    assert_eq!(take_ip(&mut s, ROUTER_SOLICITATION.to_vec()), [DropReason::Ipv6Disabled]);
    for local in ["2001:db8::2", "fe80::2"] {
        let mut s = station(PacketLayer::Ip, local.parse().unwrap());
        assert_eq!((take_ip(&mut s, icmp_pkt((3, 1))), take_ip(&mut s, ROUTER_SOLICITATION.to_vec())), (vec![DropReason::UnhandledProto], vec![DropReason::IpInaddrerrors]));
    }
    let (local6, src6): (Ipv6Addr, Ipv6Addr) = ("2001:db8::2".parse().unwrap(), "fe80::1".parse().unwrap());
    for layer in [PacketLayer::Ip, PacketLayer::Ethernet] {
        let mut s = station(layer, IpAddr::V6(local6));
        let deliver = |s: &mut Station, pkt| take_ip(s, if layer == PacketLayer::Ip { pkt } else { eth_frame(MAC, [2, 0, 0, 0, 0, 1], 0x86dd, &pkt) });
        for (kind, len) in LINK_CONTROL {
            let mut msg = vec![0; len]; msg[0] = kind;
            let sum = checksum6(src6, local6, 58, &msg);
            msg[2..4].copy_from_slice(&sum.to_be_bytes());
            let pkt = ipv6_with(src6, local6, 58, 255, &msg);
            assert_eq!(deliver(&mut s, pkt.clone()), [DropReason::Ipv6NdiscIgnored]);
            let mut bad = pkt; bad[42] ^= 1;
            assert_eq!(deliver(&mut s, bad), [DropReason::IcmpCsum]);
        }
        assert_eq!(s.network.stack_counters().drops[DropReason::IcmpInvalid], 0);
    }
}

#[test]
fn drop_feed_and_device_vs_stack_counters_behave_independently() {
    let mut s = station(PacketLayer::Ip, IpAddr::V4(LOCAL));
    take_ip(&mut s, syn_pkt(9));
    let mut events = Vec::new();
    s.network.drain_drop_events(|e| events.push(e));
    assert!(events.is_empty());
    s.network.set_drop_feed(2).unwrap();
    take(&mut s, vec![RxItem::Error(io::ErrorKind::InvalidData)]);
    take_ip(&mut s, ipv4(REMOTE, LOCAL, 99, b"p"));
    let first = s.now;
    for _ in 0..4 { take_ip(&mut s, syn_pkt(9)); }
    s.network.drain_drop_events(|e| events.push(e));
    let reasons: Vec<_> = events.iter().map(|e| e.reason).collect();
    assert_eq!(reasons, [DropReason::DevHdr, DropReason::IpNoproto, DropReason::NoSocket, DropReason::NoSocket]);
    assert!(events.windows(2).all(|w| w[0].at <= w[1].at) && events[2].at == first + 100);
    assert_eq!(events[2].subject, DropSubject::Transport { protocol: 6, source: (REMOTE, 40_000).into(), destination: (LOCAL, 9).into() });
    assert_eq!(s.network.stack_counters().drop_events_lost, 2);
    s.network.set_drop_feed(0).unwrap(); take_ip(&mut s, syn_pkt(9));
    events.clear(); s.network.drain_drop_events(|e| events.push(e));
    assert!(events.is_empty() && s.network.stack_counters().drops[DropReason::NoSocket] == 6);

    let wire = Wire::ip(Queue::default(), Queue::default()).with_rx_frames_outstanding(4);
    let ctrl = wire.ctrl();
    let mut net = Network::new(NetworkConfig::new(IpAddr::V4(LOCAL), 1500, 256 << 20), wire, [5; 32], 0).unwrap();
    let init = net.counters().unwrap();
    assert_eq!((init.rx_nombuf, init.rx_missed, init.tx_nombuf), (0, Measurement::default(), 0));
    let dev = DeviceCounters { rx_nombuf: 13, rx_missed: Measurement::Measured(29), tx_nombuf: 5 };
    ctrl.lock().device_counters = dev.clone();
    net.drive_step(100, BUDGET);
    let calls = ctrl.lock().device_counters_calls;
    let stack = net.stack_counters();
    assert_eq!((ctrl.lock().device_counters_calls, stack.rx_nombuf, stack.rx_missed.unmeasured_reason(), stack.tx_nombuf, stack.rx_frames_held), (calls, 0, Some("stack_counters does not read the device"), 0, 4));
    assert_eq!((net.device_counters().unwrap(), ctrl.lock().device_counters_calls), (dev, calls + 1));
    let full = net.counters().unwrap();
    assert_eq!((ctrl.lock().device_counters_calls, full.discarded, full.drops.total(), full), (calls + 2, 0, 0, Counters { rx_nombuf: 13, rx_missed: Measurement::Measured(29), tx_nombuf: 5, ..stack }));
}

#[test]
fn device_counters_error_and_default_unsupported_propagate_while_stack_counters_succeed() {
    struct FailingDevice { calls: Rc<Cell<usize>>, rx_frames_held: usize }
    impl PacketIo for FailingDevice {
        fn layer(&self) -> PacketLayer { PacketLayer::Ip }
        fn receive(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> { Ok(None) }
        fn transmit(&mut self, _: &[u8]) -> io::Result<TxOutcome> { Ok(TxOutcome::Submitted) }
        fn rx_frames_outstanding(&self) -> Option<usize> { Some(self.rx_frames_held) }
        fn device_counters(&self) -> io::Result<DeviceCounters> {
            self.calls.set(self.calls.get() + 1);
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "device counter read failed"))
        }
    }
    let calls = Rc::new(Cell::new(0));
    let cfg = NetworkConfig::new(IpAddr::V4(LOCAL), 1500, 256 << 20);
    let mut net = Network::new(cfg.clone(), FailingDevice { calls: calls.clone(), rx_frames_held: 3 }, [7; 32], 0).unwrap();
    net.drive_step(100, BUDGET);
    let stack = net.stack_counters();
    assert_eq!((calls.get(), stack.rx_frames_held, stack.rx_nombuf, stack.rx_missed.unmeasured_reason(), stack.tx_nombuf), (0, 3, 0, Some("stack_counters does not read the device"), 0));
    let err = net.device_counters().unwrap_err();
    assert_eq!((calls.get(), err.kind(), err.to_string().as_str()), (1, io::ErrorKind::BrokenPipe, "device counter read failed"));
    let err = net.counters().unwrap_err();
    assert_eq!((calls.get(), err.kind(), err.to_string().as_str()), (2, io::ErrorKind::BrokenPipe, "device counter read failed"));

    struct PlainDevice;
    impl PacketIo for PlainDevice {
        fn layer(&self) -> PacketLayer { PacketLayer::Ip }
        fn receive(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> { Ok(None) }
        fn transmit(&mut self, _: &[u8]) -> io::Result<TxOutcome> { Ok(TxOutcome::Submitted) }
    }
    let mut plain = Network::new(cfg, PlainDevice, [8; 32], 0).unwrap();
    plain.drive_step(100, BUDGET);
    let stack = plain.stack_counters();
    assert_eq!((stack.rx_nombuf, stack.rx_missed.unmeasured_reason(), stack.tx_nombuf), (0, Some("stack_counters does not read the device"), 0));
    assert_eq!(plain.device_counters().unwrap_err().kind(), io::ErrorKind::Unsupported);
    assert_eq!(plain.counters().unwrap_err().kind(), io::ErrorKind::Unsupported);
}
