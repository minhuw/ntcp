mod common;

use common::*;
use ntcp_io::PacketLayer;
use ntcp_native::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

const TICK: u64 = 100;
const LISTEN: u16 = 80;
const LIMIT: usize = 576;
const DATAGRAMS: usize = 4;

fn addrs(ipv6: bool) -> (IpAddr, IpAddr) {
    if ipv6 {
        ("2001:db8::1".parse().unwrap(), "2001:db8::2".parse().unwrap())
    } else {
        ("10.9.0.1".parse().unwrap(), "10.9.0.2".parse().unwrap())
    }
}

fn cfg(addr: IpAddr, mtu: u32, datagrams: usize) -> NetworkConfig {
    let mut c = NetworkConfig::new(addr, mtu);
    c.tcp.max_connections = 4;
    c.tcp.max_listeners = 1;
    c.tcp.connection.send_capacity = 65536;
    c.tcp.connection.receive_capacity = 65536;
    c.reassembly_datagrams = datagrams;
    c
}

fn make_station(c: NetworkConfig) -> Station {
    let wire = Wire::ip(Queue::default(), Queue::default()).with_max_packet_len(65535);
    Station::from_wire(wire, c, [5; 32])
}

fn transfer_fragmented(
    ipv6: bool,
    datagrams: usize,
    len: usize,
    limit: u64,
    mut shape: impl FnMut(usize, &[u8], u32) -> Vec<Vec<u8>>,
) -> (Vec<u8>, Station, usize, usize, Option<u16>, Option<u64>, u64) {
    let (ip_a, ip_b) = addrs(ipv6);
    let (mut a, mut b) = (make_station(cfg(ip_a, 1500, datagrams)), make_station(cfg(ip_b, 1500, 0)));
    let listener = a.network.listen(LISTEN, 4).unwrap();
    let client = b.network.connect(SocketAddr::new(ip_a, LISTEN)).unwrap();
    let data = pattern(len);
    let (mut now, mut sent, mut server, mut received) = (0u64, 0, None, Vec::new());
    let (mut fragmented, mut pieces_count, mut offered, mut first_frag) = (0, 0, None, None);
    while now < limit && received.len() < len {
        now += TICK;
        a.network.drive(now, BUDGET).unwrap();
        for ip in a.sent() {
            if offered.is_none() && tcp_flags(&ip) & SYN != 0 {
                offered = tcp_option(&ip, 2).map(|o| u16::from_be_bytes([o[0], o[1]]));
            }
            b.incoming.push(ip);
        }
        b.network.drive(now, BUDGET).unwrap();
        for ip in b.sent() {
            if ip.len() <= LIMIT {
                a.incoming.push(ip);
            } else {
                let idx = fragmented;
                fragmented += 1;
                first_frag = first_frag.or(Some(now));
                let ps = shape(idx, &ip, 0x1000 + idx as u32);
                pieces_count += ps.len();
                a.incoming.extend(ps);
            }
        }
        server = server.or_else(|| a.network.accept(listener).ok());
        if sent < len {
            sent += write_all(&mut b.network, client, &data[sent..]);
        }
        if let Some(s) = server {
            received.extend(read_all(&mut a.network, s));
        }
    }
    (received, a, fragmented, pieces_count, offered, first_frag, now)
}

fn offer(s: &mut Station, now: &mut u64, next_id: &mut u32, dgs: &[Vec<u8>], limit: usize) -> Vec<Vec<u8>> {
    for ip in dgs {
        s.incoming.extend(fragment_ip(ip, limit, *next_id));
        *next_id += 1;
    }
    for _ in 0..10 {
        *now += TICK;
        s.network.drive(*now, BUDGET).unwrap();
    }
    s.sent()
}

fn syn_ack_seq(sent: &[Vec<u8>], port: u16) -> Option<u32> {
    sent.iter().find_map(|ip| {
        let tcp = tcp_slice(ip);
        (tcp[2..4] == port.to_be_bytes() && tcp[13] & (SYN | ACK) == SYN | ACK)
            .then(|| u32::from_be_bytes(tcp[4..8].try_into().unwrap()))
    })
}

fn sized_pkt(src: IpAddr, dst: IpAddr, port: u16, seq: u32, ack: u32, flags: u8, total_len: usize) -> Vec<u8> {
    let hdr = if src.is_ipv6() { 40 } else { 20 };
    let payload: Vec<u8> = (0..total_len - hdr - 20).map(|i| i as u8).collect();
    tcp_packet(src, dst, port, LISTEN, seq, ack, flags, &payload)
}

#[test]
fn by_default_a_network_reassembles_and_zero_discards_every_fragment() {
    let (a, _) = addrs(false);
    let default = NetworkConfig::new(a, 1500).reassembly_datagrams;
    assert_eq!(default, 64);
    let (got, s, frags, _, _, _, _) = transfer_fragmented(false, default, 16384, 2 * SECOND, |_, ip, id| {
        fragment_ip(ip, LIMIT, id)
    });
    assert_eq!(got, pattern(16384));
    assert_eq!(s.network.reassembly_counters().completed as usize, frags);

    let (got, s, frags, pieces, _, _, _) = transfer_fragmented(false, 0, 16384, 2 * SECOND, |_, ip, id| {
        fragment_ip(ip, LIMIT, id)
    });
    assert!(got.is_empty() && frags > 0);
    let rc = s.network.reassembly_counters();
    assert_eq!((rc.completed + rc.held, rc.discarded.assemblies as usize), (0, pieces));

    let wire = Wire::ip(Queue::default(), Queue::default());
    assert!(matches!(Network::new(cfg(a, 1500, usize::MAX), wire, [5; 32], 0), Err(Error::InvalidConfig(_))));
}

#[test]
fn enabled_reassembly_carries_a_fragmented_stream_in_both_families() {
    for ipv6 in [false, true] {
        let (got, s, frags, _, offered, _, _) =
            transfer_fragmented(ipv6, DATAGRAMS, 32768, 2 * SECOND, |_, ip, id| fragment_ip(ip, LIMIT, id));
        assert_eq!(got, pattern(32768));
        assert_eq!(offered, Some(if ipv6 { 1440 } else { 1460 }));
        let rc = s.network.reassembly_counters();
        assert_eq!((rc.completed as usize, rc.duplicates, s.network.counters().discarded), (frags, 0, 0));
    }
}

#[test]
fn a_conflicting_overlap_discards_and_expires_at_30s() {
    let (got, mut s, frags, _, _, first, end) =
        transfer_fragmented(false, DATAGRAMS, 32768, 10 * SECOND, |idx, ip, id| {
            let mut ps = fragment_ip(ip, LIMIT, id);
            ps.reverse();
            let room = (LIMIT - ip_header_len(ip)) & !7;
            let from = (room / 2) & !7;
            let mut straddle = fragment_piece(ip, id, from, (from + room).min(ip.len() - ip_header_len(ip)));
            if idx == 0 {
                *straddle.last_mut().unwrap() ^= 0xff;
            }
            ps.splice(1..1, [ps[0].clone(), straddle]);
            ps
        });
    assert_eq!(got, pattern(32768));
    let rc = s.network.reassembly_counters();
    assert_eq!((rc.discarded.conflict, rc.completed as usize, rc.expired), (1, frags - 1, 0));
    s.network.drive(first.unwrap() + 30 * SECOND, BUDGET).unwrap();
    assert_eq!(s.network.reassembly_counters().expired, 0);
    s.network.drive(end + 30 * SECOND, BUDGET).unwrap();
    assert_eq!(s.network.reassembly_counters().expired, 1);
}

#[test]
fn reassembly_capacity_ipv6_1280_and_retained_backpressure() {
    let (a4, b4) = addrs(false);
    let mut s = make_station(cfg(a4, 1500, DATAGRAMS));
    s.network.listen(LISTEN, 4).unwrap();
    let (mut now, mut id) = (0, 0);
    let sent = offer(&mut s, &mut now, &mut id, &[sized_pkt(b4, a4, 40000, 0, 0, SYN, 1500), sized_pkt(b4, a4, 40001, 0, 0, SYN, 1501)], LIMIT);
    assert!(syn_ack_seq(&sent, 40000).is_some() && syn_ack_seq(&sent, 40001).is_none());
    assert_eq!((s.network.reassembly_counters().completed, s.network.reassembly_counters().discarded.capacity), (1, 1));

    let (a6, b6) = addrs(true);
    for datagrams in [0, 1] {
        let mut s = make_station(cfg(a6, 1280, datagrams));
        s.network.listen(LISTEN, 4).unwrap();
        let sent = offer(&mut s, &mut 0, &mut 0, &[sized_pkt(b6, a6, 40000, 0, 0, SYN, 1500)], 1280);
        assert_eq!(syn_ack_seq(&sent, 40000).is_some(), datagrams != 0);
    }

    let mut s = make_station(cfg(a6, 1280, 1));
    let listener = s.network.listen(LISTEN, 4).unwrap();
    let (mut now, mut id) = (0, 0);
    let sent = offer(&mut s, &mut now, &mut id, &[sized_pkt(b6, a6, 40000, 0, 0, SYN, 60)], 1280);
    let isn = syn_ack_seq(&sent, 40000).unwrap();
    offer(&mut s, &mut now, &mut id, &[sized_pkt(b6, a6, 40000, 1, isn.wrapping_add(1), ACK, 60)], 1280);
    let server = s.network.accept(listener).unwrap();
    s.ctrl.set_blocked(true);
    s.network.try_write(server, &[7; 5], WriteOptions::default()).unwrap();
    offer(&mut s, &mut now, &mut id, &[], 1280);
    assert_eq!(s.network.try_write(server, &[7; 5], WriteOptions::default()).unwrap().accepted, 5);
    offer(&mut s, &mut now, &mut id, &[sized_pkt(b6, a6, 40000, 1, isn.wrapping_add(1), ACK, 1500)], 1280);
    assert_eq!(s.network.counters().retained_input, 1);
    s.ctrl.set_blocked(false);
    offer(&mut s, &mut now, &mut id, &[], 1280);
    assert_eq!(s.network.counters().retained_input, 0);
    let got = read_all(&mut s.network, server);
    assert_eq!(got.len(), 1440);
    assert!(got.iter().enumerate().all(|(i, &o)| o == i as u8));
}

#[test]
fn members_of_hashed_shared_flows_reassemble_alike() {
    let limits = SharedFlowLimits {
        members: 4,
        inbox_packets: 4,
        packet_bytes: 1500,
        redirected_flows: 4,
        ..SharedFlowLimits::default()
    };
    let addr = IpAddr::V4(Ipv4Addr::new(10, 9, 0, 1));
    let join = |flows: &SharedFlows, member, c: NetworkConfig| {
        Station::build(PacketLayer::Ip, |w| {
            Network::with_shared_flows(c, w, [5; 32], 0, None, flows, member)
        })
    };
    let hash = FlowOwnership::Hash { key: DEFAULT_FLOW_KEY.to_vec(), table: vec![0, 1, 2, 3] };
    let flows = SharedFlows::new(hash, limits).unwrap();
    let first = join(&flows, 0, cfg(addr, 1500, DATAGRAMS)).unwrap();
    assert!(matches!(join(&flows, 1, cfg(addr, 1500, 0)), Err(Error::InvalidConfig(_))));
    assert!(matches!(join(&flows, 1, cfg(addr, 1400, DATAGRAMS)), Err(Error::InvalidConfig(_))));
    let second = join(&flows, 1, cfg(addr, 1500, 2 * DATAGRAMS)).unwrap();
    drop((first, second));
    let small = join(&flows, 2, cfg(addr, 400, 1)).unwrap();
    assert!(join(&flows, 3, cfg(addr, 500, DATAGRAMS)).is_ok());
    assert!(matches!(join(&flows, 0, cfg(addr, 1500, DATAGRAMS)), Err(Error::InvalidConfig(_))));
    drop(small);
    let flows = SharedFlows::new(FlowOwnership::ByAddress, limits).unwrap();
    let _a = join(&flows, 0, cfg(addr, 1500, DATAGRAMS)).unwrap();
    assert!(join(&flows, 1, cfg(IpAddr::V4(Ipv4Addr::new(10, 9, 0, 2)), 1400, 0)).is_ok());
}
