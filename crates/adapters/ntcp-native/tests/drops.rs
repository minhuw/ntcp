// Discards by reason (`Counters::drops`, Linux's skb_drop_reason) for what
// the driver and the Host refuse, their sum `Counters::discarded`, and the
// opt-in per-discard feed (`Network::set_drop_feed`), as dropwatch reads
// drop_monitor's.
use ntcp_io::{PacketIo, PacketLayer, TxOutcome};
use ntcp_native::*;
use std::{
    cell::RefCell,
    collections::VecDeque,
    io,
    net::{IpAddr, Ipv4Addr},
    rc::Rc,
};

const BUDGET: WorkBudget = WorkBudget::new(32, 32, 32, 32);
const LOCAL: [u8; 4] = [192, 0, 2, 2];
const REMOTE: [u8; 4] = [192, 0, 2, 1];
const MAC: [u8; 6] = [2, 0, 0, 0, 0, 2];

// What a backend hands over next: a frame, or an error for one it could
// not deliver.
type Frames = Rc<RefCell<VecDeque<std::result::Result<Vec<u8>, io::ErrorKind>>>>;

struct Wire {
    layer: PacketLayer,
    incoming: Frames,
}
impl PacketIo for Wire {
    fn layer(&self) -> PacketLayer {
        self.layer
    }
    fn max_packet_len(&self) -> Option<usize> {
        Some(65535)
    }
    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> {
        match self.incoming.borrow_mut().pop_front() {
            None => Ok(None),
            Some(Err(kind)) => Err(kind.into()),
            Some(Ok(frame)) => {
                out[..frame.len()].copy_from_slice(&frame);
                Ok(Some(frame.len()))
            }
        }
    }
    fn transmit(&mut self, _: &[u8]) -> io::Result<TxOutcome> {
        Ok(TxOutcome::Submitted)
    }
}

struct Station {
    network: Network<Wire>,
    incoming: Frames,
    now: u64,
}
impl Station {
    fn new(layer: PacketLayer) -> Self {
        Self::at(layer, IpAddr::V4(Ipv4Addr::from(LOCAL)))
    }
    fn at(layer: PacketLayer, local: IpAddr) -> Self {
        let mut config = NetworkConfig::new(local, 1500);
        config.tcp.max_connections = 4;
        config.tcp.max_listeners = 1;
        if layer == PacketLayer::Ethernet {
            // ARP resolves IPv4 next hops; an IPv6 port has a fixed one.
            config.link = Link::Ethernet {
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
        let incoming = Frames::default();
        let wire = Wire {
            layer,
            incoming: incoming.clone(),
        };
        Self {
            network: Network::new(config, wire, [5; 32], 0).unwrap(),
            incoming,
            now: 0,
        }
    }
    // The reasons the Network recorded for `frames`, once per discard, after
    // checking that `discarded` and the drive's report count them all.
    fn take(
        &mut self,
        frames: Vec<std::result::Result<Vec<u8>, io::ErrorKind>>,
    ) -> Vec<DropReason> {
        let before = self.network.stack_counters();
        self.incoming.borrow_mut().extend(frames);
        self.now += 100;
        let report = self.network.drive(self.now, BUDGET).unwrap();
        let after = self.network.stack_counters();
        assert_eq!(after.discarded, after.drops.total());
        assert_eq!(report.discarded as u64, after.discarded - before.discarded);
        DropReason::ALL
            .iter()
            .flat_map(|&r| std::iter::repeat_n(r, (after.drops[r] - before.drops[r]) as usize))
            .collect()
    }
    fn ip(&mut self, packet: Vec<u8>) -> Vec<DropReason> {
        self.take(vec![Ok(packet)])
    }
}

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in bytes.chunks(2) {
        sum += u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

// An IPv4 packet, its header checksum filled in. `fragment`: the flags and
// offset field.
fn ipv4_with(
    source: [u8; 4],
    destination: [u8; 4],
    protocol: u8,
    fragment: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut packet = vec![0x45, 0, 0, 0, 0, 7, 0, 0, 64, protocol, 0, 0];
    packet[2..4].copy_from_slice(&(20 + payload.len() as u16).to_be_bytes());
    packet[6..8].copy_from_slice(&fragment.to_be_bytes());
    packet.extend(source);
    packet.extend(destination);
    let sum = checksum(&packet);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    packet.extend(payload);
    packet
}

fn ipv4(protocol: u8, payload: &[u8]) -> Vec<u8> {
    ipv4_with(REMOTE, LOCAL, protocol, 0x4000, payload)
}

// A TCP or UDP header and payload, its checksum filled in at `at`.
fn transport(protocol: u8, mut segment: Vec<u8>, at: usize) -> Vec<u8> {
    let mut pseudo = REMOTE.to_vec();
    pseudo.extend(LOCAL);
    pseudo.extend([0, protocol]);
    pseudo.extend((segment.len() as u16).to_be_bytes());
    pseudo.extend(&segment);
    let sum = checksum(&pseudo);
    segment[at..at + 2].copy_from_slice(&sum.to_be_bytes());
    segment
}

fn udp(destination: u16, payload: &[u8]) -> Vec<u8> {
    let mut segment = vec![0x9c, 0x40, 0, 0, 0, 0, 0, 0];
    segment[2..4].copy_from_slice(&destination.to_be_bytes());
    segment[4..6].copy_from_slice(&(8 + payload.len() as u16).to_be_bytes());
    segment.extend(payload);
    transport(17, segment, 6)
}

// A SYN from the remote end to `port`.
fn syn(port: u16) -> Vec<u8> {
    let mut segment = vec![
        0x9c, 0x40, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0x10, 0, 0, 0, 0, 0,
    ];
    segment[2..4].copy_from_slice(&port.to_be_bytes());
    transport(6, segment, 16)
}

// An ICMP message of `kind` (type, code) quoting a TCP segment this host
// could have sent to the remote end.
fn icmp(kind: (u8, u8)) -> Vec<u8> {
    let mut message = vec![kind.0, kind.1, 0, 0, 0, 0, 0, 0];
    let mut tcp = [0; 20];
    tcp[..8].copy_from_slice(&[0, 80, 0x9c, 0x40, 0, 0, 0, 1]);
    let quoted = ipv4_with(LOCAL, REMOTE, 6, 0x4000, &tcp);
    message.extend(&quoted[..28]);
    let sum = checksum(&message);
    message[2..4].copy_from_slice(&sum.to_be_bytes());
    message
}

fn ethernet(destination: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = destination.to_vec();
    frame.extend([2, 0, 0, 0, 0, 1]);
    frame.extend(ethertype.to_be_bytes());
    frame.extend(payload);
    frame.resize(frame.len().max(60), 0);
    frame
}

#[test]
fn the_backend_and_the_ip_layer() {
    let mut s = Station::new(PacketLayer::Ip);
    assert_eq!(
        s.take(vec![Err(io::ErrorKind::InvalidData)]),
        [DropReason::DevHdr]
    );
    let mut bad = ipv4(17, &udp(9, b"x"));
    bad[10] ^= 0xff;
    assert_eq!(s.ip(bad), [DropReason::IpCsum]);
    assert_eq!(
        s.ip(ipv4(17, &[])[..12].to_vec()),
        [DropReason::PktTooSmall]
    );
    assert_eq!(s.network.stack_counters().ip_header_errors, 2);
    let elsewhere = ipv4_with(REMOTE, [192, 0, 2, 99], 17, 0x4000, &udp(9, b"x"));
    assert_eq!(s.ip(elsewhere), [DropReason::IpInaddrerrors]);
    assert_eq!(s.ip(ipv4(99, b"payload")), [DropReason::IpNoproto]);
}

#[test]
fn udp_and_tcp_without_a_socket() {
    let mut s = Station::new(PacketLayer::Ip);
    assert_eq!(s.ip(ipv4(17, &udp(9, b"x"))), [DropReason::NoSocket]);
    let mut bad = udp(9, b"x");
    bad[8] ^= 1;
    assert_eq!(s.ip(ipv4(17, &bad)), [DropReason::UdpCsum]);
    assert_eq!(s.ip(ipv4(6, &syn(9))), [DropReason::NoSocket]);
    let mut bad = syn(9);
    bad[16] ^= 1;
    assert_eq!(s.ip(ipv4(6, &bad)), [DropReason::TcpCsum]);
    assert_eq!(s.network.stack_counters().tcp_checksum_errors, 1);
}

#[test]
fn icmp_messages_acted_on_by_nothing() {
    let mut s = Station::new(PacketLayer::Ip);
    assert_eq!(s.ip(ipv4(1, &icmp((4, 0)))), [DropReason::IcmpSourceQuench]);
    assert_eq!(s.ip(ipv4(1, &icmp((3, 1)))), [DropReason::IcmpNoSocket]);
    let mut bad = icmp((3, 1));
    bad[2] ^= 1;
    assert_eq!(s.ip(ipv4(1, &bad)), [DropReason::IcmpCsum]);
    // A quote of a TCP segment without ports.
    let mut portless = icmp((3, 1));
    portless[28..32].fill(0);
    portless[2..4].fill(0);
    let sum = checksum(&portless);
    portless[2..4].copy_from_slice(&sum.to_be_bytes());
    assert_eq!(s.ip(ipv4(1, &portless)), [DropReason::IcmpInvalid]);
}

// The Router Solicitation a kernel sent into a fresh TUN (xylem c68):
// fe80::456a:e4b4:a953:75a3 to ff02::2, hop limit 255, checksum valid.
const ROUTER_SOLICITATION: [u8; 48] = [
    0x60, 0, 0, 0, 0, 8, 58, 0xff, 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x45, 0x6a, 0xe4, 0xb4, 0xa9,
    0x53, 0x75, 0xa3, 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x85, 0, 0x34, 0x21,
    0, 0, 0, 0,
];

// A packet of a family the port does not receive is refused by its version
// before its upper layer is looked at: an ICMPv6 Router Solicitation on an
// IPv4 port is IPV6DISABLED (Linux's ip6_rcv_core with disable_ipv6), not
// an invalid ICMP message, and an ICMPv4 message on an IPv6 port is
// UNHANDLED_PROTO. On an IPv6 port the solicitation to the all-routers group
// this host never joins is dropped by destination as Linux's ip6_mc_input
// drops it, and no ICMP processing sees it.
#[test]
fn a_family_the_port_does_not_receive() {
    let mut s = Station::new(PacketLayer::Ip);
    assert_eq!(
        s.ip(ROUTER_SOLICITATION.to_vec()),
        [DropReason::Ipv6Disabled]
    );
    for local in ["2001:db8::2", "fe80::2"] {
        let mut s = Station::at(PacketLayer::Ip, local.parse().unwrap());
        assert_eq!(s.ip(ipv4(1, &icmp((3, 1)))), [DropReason::UnhandledProto]);
        assert_eq!(
            s.ip(ROUTER_SOLICITATION.to_vec()),
            [DropReason::IpInaddrerrors]
        );
    }
}

// An ICMPv6 message `message` (its checksum filled in) from fe80::1 to
// `local` with Hop Limit 255.
fn icmpv6(local: &str, mut message: Vec<u8>) -> Vec<u8> {
    let source: std::net::Ipv6Addr = "fe80::1".parse().unwrap();
    let destination: std::net::Ipv6Addr = local.parse().unwrap();
    let mut pseudo = source.octets().to_vec();
    pseudo.extend(destination.octets());
    pseudo.extend((message.len() as u32).to_be_bytes());
    pseudo.extend([0, 0, 0, 58]);
    pseudo.extend(&message);
    let sum = checksum(&pseudo);
    message[2..4].copy_from_slice(&sum.to_be_bytes());
    let mut packet = vec![0x60, 0, 0, 0];
    packet.extend((message.len() as u16).to_be_bytes());
    packet.extend([58, 255]);
    packet.extend(source.octets());
    packet.extend(destination.octets());
    packet.extend(message);
    packet
}

// Neighbor Discovery (RFC 4861 section 4) and MLD (RFC 2710 section 3, RFC
// 3810 section 5.2) messages of their minimum lengths, by type.
const LINK_CONTROL: [(u8, usize); 9] = [
    (130, 24), // MLD Query
    (131, 24), // MLDv1 Report
    (132, 24), // MLDv1 Done
    (133, 8),  // Router Solicitation
    (134, 16), // Router Advertisement
    (135, 24), // Neighbor Solicitation
    (136, 24), // Neighbor Advertisement
    (137, 40), // Redirect
    (143, 8),  // MLDv2 Report
];

// ND and MLD messages to the port's own unicast address that ntcp does not
// process (an ntcp-native port has no Neighbor Discovery: its next hop is
// the TUN or a fixed MAC) are IPV6_NDISC_IGNORED, not invalid ICMP
// messages: Linux's icmpv6_rcv hands them to ndisc_rcv and the MLD handlers,
// which process or ignore them without an ICMP error. A bad checksum is
// still ICMP_CSUM, checked first as Linux does.
#[test]
fn neighbor_discovery_and_mld_this_host_does_not_process() {
    const LOCAL6: &str = "2001:db8::2";
    for layer in [PacketLayer::Ip, PacketLayer::Ethernet] {
        let mut s = Station::at(layer, LOCAL6.parse().unwrap());
        let deliver = |s: &mut Station, packet: Vec<u8>| match layer {
            PacketLayer::Ip => s.ip(packet),
            _ => s.take(vec![Ok(ethernet(MAC, 0x86dd, &packet))]),
        };
        for (kind, len) in LINK_CONTROL {
            let mut message = vec![0; len];
            message[0] = kind;
            let packet = icmpv6(LOCAL6, message);
            assert_eq!(
                deliver(&mut s, packet.clone()),
                [DropReason::Ipv6NdiscIgnored],
                "{layer:?} type {kind}"
            );
            let mut bad = packet;
            bad[42] ^= 1;
            assert_eq!(
                deliver(&mut s, bad),
                [DropReason::IcmpCsum],
                "{layer:?} type {kind}"
            );
        }
        assert_eq!(s.network.stack_counters().drops[DropReason::IcmpInvalid], 0);
    }
}

#[test]
fn fragments_duplicated_invalid_and_timed_out() {
    let mut s = Station::new(PacketLayer::Ip);
    let datagram = udp(9, &[3; 64]);
    // The first 16 octets, more to come.
    let first = ipv4_with(REMOTE, LOCAL, 17, 0x2000, &datagram[..16]);
    assert_eq!(s.ip(first.clone()), []);
    assert_eq!(s.ip(first), [DropReason::DupFrag]);
    // A non-final fragment whose data is not a multiple of eight octets.
    let ragged = ipv4_with(REMOTE, LOCAL, 17, 0x2000 | 4, &datagram[32..39]);
    assert_eq!(s.ip(ragged), [DropReason::FragInvalid]);
    // The held fragment goes with its assembly at the reassembly timeout.
    s.now += 61_000_000;
    assert_eq!(s.take(Vec::new()), [DropReason::FragReasmTimeout]);
}

#[test]
fn the_link_layer() {
    let mut s = Station::new(PacketLayer::Ethernet);
    let packet = ipv4(17, &udp(9, b"x"));
    assert_eq!(
        s.take(vec![Ok(ethernet([2, 0, 0, 0, 0, 9], 0x0800, &packet))]),
        [DropReason::OtherHost]
    );
    assert_eq!(
        s.take(vec![Ok(ethernet(MAC, 0x88b5, b"local experiment"))]),
        [DropReason::UnhandledProto]
    );
    // An ARP frame whose body is no ARP message.
    let mut arp = ethernet(MAC, 0x0806, &[0; 8]);
    arp.truncate(22);
    assert_eq!(s.take(vec![Ok(arp)]), [DropReason::ArpInvalid]);
    assert_eq!(
        s.take(vec![Ok(ethernet(MAC, 0x0800, &packet))]),
        [DropReason::NoSocket]
    );
}

#[test]
fn the_feed_is_off_by_default_bounded_and_drained_oldest_first() {
    let mut s = Station::new(PacketLayer::Ip);
    s.ip(ipv4(6, &syn(9)));
    let mut events = Vec::new();
    s.network.drain_drop_events(|e| events.push(e));
    assert!(events.is_empty());
    s.network.set_drop_feed(2).unwrap();
    // One discard each in the driver, the Host and the Endpoint, then two
    // more than the Endpoint's feed holds.
    s.take(vec![Err(io::ErrorKind::InvalidData)]);
    s.ip(ipv4(99, b"p"));
    let first = s.now;
    for _ in 0..4 {
        s.ip(ipv4(6, &syn(9)));
    }
    s.network.drain_drop_events(|e| events.push(e));
    let reasons: Vec<_> = events.iter().map(|e| e.reason).collect();
    assert_eq!(
        reasons,
        [
            DropReason::DevHdr,
            DropReason::IpNoproto,
            DropReason::NoSocket,
            DropReason::NoSocket,
        ]
    );
    assert!(events.windows(2).all(|w| w[0].at <= w[1].at));
    let event = events[2];
    assert_eq!(event.at, first + 100);
    assert_eq!(
        event.subject,
        DropSubject::Transport {
            protocol: 6,
            source: (Ipv4Addr::from(REMOTE), 40_000).into(),
            destination: (Ipv4Addr::from(LOCAL), 9).into(),
        }
    );
    assert_eq!(s.network.stack_counters().drop_events_lost, 2);
    // Disabled again: counted, not reported.
    s.network.set_drop_feed(0).unwrap();
    s.ip(ipv4(6, &syn(9)));
    events.clear();
    s.network.drain_drop_events(|e| events.push(e));
    assert!(events.is_empty());
    assert_eq!(s.network.stack_counters().drops[DropReason::NoSocket], 6);
}

// Buffers the device ran short of (`PacketIo::device_counters`) are the
// backend's: Counters reports them as it reads them, and none is a discard
// of the stack's. A DPDK port's rx_nombuf/rx_missed are packets the device
// dropped before the stack saw them (Linux's rx_missed_errors in ethtool
// stats, not a kfree_skb reason).
#[test]
fn device_buffer_shortage_is_reported_apart_from_discards() {
    struct Device(Rc<std::cell::Cell<ntcp_io::DeviceCounters>>);
    impl PacketIo for Device {
        fn layer(&self) -> PacketLayer {
            PacketLayer::Ip
        }
        fn receive(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> {
            Ok(None)
        }
        fn transmit(&mut self, _: &[u8]) -> io::Result<TxOutcome> {
            Ok(TxOutcome::Submitted)
        }
        fn device_counters(&self) -> io::Result<ntcp_io::DeviceCounters> {
            Ok(self.0.get())
        }
    }
    let device = Rc::new(std::cell::Cell::new(ntcp_io::DeviceCounters::default()));
    let config = NetworkConfig::new(IpAddr::V4(Ipv4Addr::from(LOCAL)), 1500);
    let mut network = Network::new(config, Device(device.clone()), [5; 32], 0).unwrap();
    let c = network.counters().unwrap();
    assert_eq!((c.rx_nombuf, c.rx_missed, c.tx_nombuf), (0, 0, 0));
    device.set(ntcp_io::DeviceCounters {
        rx_nombuf: 7,
        rx_missed: 11,
        tx_nombuf: 3,
    });
    network.drive(100, BUDGET).unwrap();
    let c = network.counters().unwrap();
    assert_eq!((c.rx_nombuf, c.rx_missed, c.tx_nombuf), (7, 11, 3));
    assert_eq!((c.discarded, c.drops.total()), (0, 0));
}

#[test]
fn stack_counters_skips_device_counters_call() {
    struct CountingDevice {
        counters: Rc<std::cell::Cell<ntcp_io::DeviceCounters>>,
        calls: Rc<std::cell::Cell<usize>>,
        rx_frames_held: usize,
    }
    impl PacketIo for CountingDevice {
        fn layer(&self) -> PacketLayer {
            PacketLayer::Ip
        }
        fn receive(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> {
            Ok(None)
        }
        fn transmit(&mut self, _: &[u8]) -> io::Result<TxOutcome> {
            Ok(TxOutcome::Submitted)
        }
        fn rx_frames_outstanding(&self) -> Option<usize> {
            Some(self.rx_frames_held)
        }
        fn device_counters(&self) -> io::Result<ntcp_io::DeviceCounters> {
            self.calls.set(self.calls.get() + 1);
            Ok(self.counters.get())
        }
    }

    let device = Rc::new(std::cell::Cell::new(ntcp_io::DeviceCounters {
        rx_nombuf: 13,
        rx_missed: 29,
        tx_nombuf: 5,
    }));
    let calls = Rc::new(std::cell::Cell::new(0));
    let config = NetworkConfig::new(IpAddr::V4(Ipv4Addr::from(LOCAL)), 1500);
    let mut network = Network::new(
        config,
        CountingDevice {
            counters: device.clone(),
            calls: calls.clone(),
            rx_frames_held: 4,
        },
        [6; 32],
        0,
    )
    .unwrap();
    network.drive(100, BUDGET).unwrap();

    let stack = network.stack_counters();
    assert_eq!(calls.get(), 0, "stack_counters must not call device_counters");
    assert_eq!((stack.rx_nombuf, stack.rx_missed, stack.tx_nombuf), (0, 0, 0));
    assert_eq!(stack.rx_frames_held, 4);

    let dev = network.device_counters().unwrap();
    assert_eq!(calls.get(), 1);
    assert_eq!(
        dev,
        ntcp_io::DeviceCounters {
            rx_nombuf: 13,
            rx_missed: 29,
            tx_nombuf: 5,
        }
    );

    let full = network.counters().unwrap();
    assert_eq!(calls.get(), 2);
    assert_eq!(
        full,
        ntcp_native::Counters {
            rx_nombuf: 13,
            rx_missed: 29,
            tx_nombuf: 5,
            ..stack
        }
    );
}

#[test]
fn device_counters_error_propagates_while_stack_counters_succeeds() {
    struct FailingDevice {
        calls: Rc<std::cell::Cell<usize>>,
        rx_frames_held: usize,
    }
    impl PacketIo for FailingDevice {
        fn layer(&self) -> PacketLayer {
            PacketLayer::Ip
        }
        fn receive(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> {
            Ok(None)
        }
        fn transmit(&mut self, _: &[u8]) -> io::Result<TxOutcome> {
            Ok(TxOutcome::Submitted)
        }
        fn rx_frames_outstanding(&self) -> Option<usize> {
            Some(self.rx_frames_held)
        }
        fn device_counters(&self) -> io::Result<ntcp_io::DeviceCounters> {
            self.calls.set(self.calls.get() + 1);
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "device counter read failed",
            ))
        }
    }

    let calls = Rc::new(std::cell::Cell::new(0));
    let config = NetworkConfig::new(IpAddr::V4(Ipv4Addr::from(LOCAL)), 1500);
    let mut network = Network::new(
        config,
        FailingDevice {
            calls: calls.clone(),
            rx_frames_held: 3,
        },
        [7; 32],
        0,
    )
    .unwrap();
    network.drive(100, BUDGET).unwrap();

    // Infallible stack_counters succeeds without querying the failing backend.
    let stack = network.stack_counters();
    assert_eq!(calls.get(), 0);
    assert_eq!(stack.rx_frames_held, 3);
    assert_eq!((stack.rx_nombuf, stack.rx_missed, stack.tx_nombuf), (0, 0, 0));

    // Network::device_counters propagates the backend's error instead of zeros.
    let err = network.device_counters().unwrap_err();
    assert_eq!(calls.get(), 1);
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(err.to_string(), "device counter read failed");

    // Network::counters also propagates the backend's error instead of zeros.
    let err = network.counters().unwrap_err();
    assert_eq!(calls.get(), 2);
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(err.to_string(), "device counter read failed");
}

#[test]
fn default_device_counters_returns_unsupported_while_stack_counters_succeeds() {
    struct PlainDevice;
    impl PacketIo for PlainDevice {
        fn layer(&self) -> PacketLayer {
            PacketLayer::Ip
        }
        fn receive(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> {
            Ok(None)
        }
        fn transmit(&mut self, _: &[u8]) -> io::Result<TxOutcome> {
            Ok(TxOutcome::Submitted)
        }
    }

    let config = NetworkConfig::new(IpAddr::V4(Ipv4Addr::from(LOCAL)), 1500);
    let mut network = Network::new(config, PlainDevice, [8; 32], 0).unwrap();
    network.drive(100, BUDGET).unwrap();

    // Infallible stack_counters succeeds even when the backend has no device counters.
    let stack = network.stack_counters();
    assert_eq!((stack.rx_nombuf, stack.rx_missed, stack.tx_nombuf), (0, 0, 0));

    // A backend that does not override PacketIo::device_counters inherits
    // Err(Unsupported) from both Network::device_counters() and Network::counters().
    assert_eq!(
        network.device_counters().unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
    assert_eq!(
        network.counters().unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
}
