mod common;

use common::*;
use ntcp_io::PacketLayer;
use ntcp_native::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

const STATION_MAC: [u8; 6] = [2, 0, 0, 0, 0, 0x77];
const IP_A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const IP_B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

fn station(cfg: NetworkConfig) -> Station {
    Station::build(PacketLayer::Ethernet, |w| Network::new(cfg, w, [7; 32], 0)).unwrap()
}

fn run(a: &mut Station, b: &mut Station, now: &mut u64, steps: usize, step: u64) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let (mut from_a, mut from_b) = (Vec::new(), Vec::new());
    for _ in 0..steps {
        *now += step;
        a.drive(*now);
        let sa = a.sent();
        b.deliver(&sa);
        from_a.extend(sa);
        b.drive(*now);
        let sb = b.sent();
        a.deliver(&sb);
        from_b.extend(sb);
    }
    (from_a, from_b)
}

fn established(a: &mut Station, b: &mut Station, now: &mut u64, listener: ListenerId) -> ConnId {
    for _ in 0..100 {
        run(a, b, now, 1, MS);
        match b.network.accept(listener) {
            Ok(s) => return s,
            Err(e) if e.is_would_block() => {}
            Err(e) => panic!("accept: {e:?}"),
        }
    }
    panic!("no connection");
}

//= https://www.rfc-editor.org/rfc/rfc826#name-abstract
//= type=test
//# It then causes
//# this packet to be broadcast to all stations on the Ethernet cable
//# originally determined by the routing mechanism.
//= https://www.rfc-editor.org/rfc/rfc1122#section-2.3.2.2
//= type=test
//# The link layer SHOULD save (rather than discard) at least
//# one (the latest) packet of each set of packets destined to
//# the same unresolved IP address, and transmit the saved
//# packet when the address has been resolved.
#[test]
fn stations_resolve_each_other_and_exchange_data_both_ways() {
    let mut a = station(eth_arp_config(IP_A, MAC_A, None));
    let mut b = station(eth_arp_config(IP_B, MAC_B, None));
    let listener = b.network.listen(80, 2).unwrap();
    let client = a.network.connect(SocketAddr::new(IP_B.into(), 80)).unwrap();
    let report = a.drive(10);
    let sent = a.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(arps(&sent), [(ntcp_ethernet::BROADCAST, arp_request(MAC_A, IP_A, IP_B))]);
    assert_eq!((report.transmitted, report.more_work, report.tx_blocked), (1, false, false));
    assert_eq!((a.network.next_deadline(), a.network.counters().out_segments), (Some(10 + SECOND), 0));
    for now in [20, 1000, 500_000] {
        let rep = a.drive(now);
        assert_eq!((rep.transmitted, rep.more_work, rep.tx_blocked, a.network.next_deadline()), (0, false, false, Some(10 + SECOND)));
        assert!(a.sent().is_empty());
    }
    b.deliver(&sent);
    b.drive(500_000);
    let reply = b.sent();
    assert_eq!(arps(&reply), [(MAC_A, arp_reply(MAC_B, IP_B, MAC_A, IP_A))]);
    a.deliver(&reply);
    let report = a.drive(500_010);
    let syn = a.sent();
    assert_eq!((eth_ipv4(&syn).len(), &syn[0][..6], &syn[0][6..12], report.transmitted), (1, &MAC_B[..], &MAC_A[..], 1));
    b.deliver(&syn);
    let mut now = 500_010;
    assert_eq!(a.network.counters().out_segments, 1);
    let server = established(&mut a, &mut b, &mut now, listener);

    let (up, down) = ((0..3000).map(|i| i as u8).collect::<Vec<_>>(), (0..2000).map(|i| (i * 7) as u8).collect::<Vec<_>>());
    let (mut su, mut sd, mut gu, mut gd, mut fa, mut fb) = (0, 0, Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for _ in 0..400 {
        su += write_all(&mut a.network, client, &up[su..]);
        sd += write_all(&mut b.network, server, &down[sd..]);
        let (sa, sb) = run(&mut a, &mut b, &mut now, 1, 50_000);
        fa.extend(sa);
        fb.extend(sb);
        gu.extend(read_all(&mut b.network, server));
        gd.extend(read_all(&mut a.network, client));
        if gu.len() == up.len() && gd.len() == down.len() {
            break;
        }
    }
    assert_eq!((gu, gd), (up, down));
    assert!(arps(&fa).is_empty() && arps(&fb).is_empty());
    assert!(eth_ipv4(&fa).iter().all(|f| f[..6] == MAC_B));
    assert!(eth_ipv4(&fb).iter().all(|f| f[..6] == MAC_A));
    let (ca, cb) = (a.network.counters(), b.network.counters());
    assert_eq!((ca.arp_sent, ca.arp_received, ca.resolution_failures), (1, 1, 0));
    assert_eq!((cb.arp_sent, cb.arp_received, cb.resolution_failures), (1, 1, 0));
}

#[test]
fn push_triggers_arp_resolution_and_delay_deadline() {
    // 1. Push to unresolved next hop holds frame and probes immediately.
    let mut a = station(eth_arp_config(IP_A, MAC_A, None));
    let mut b = station(eth_arp_config(IP_B, MAC_B, None));
    let listener = b.network.listen(80, 2).unwrap();
    let client = a.network.connect(SocketAddr::new(IP_B.into(), 80)).unwrap();
    let r = a.network.push(client, 10).unwrap();
    let sent = a.sent();
    assert_eq!(arps(&sent), [(ntcp_ethernet::BROADCAST, arp_request(MAC_A, IP_A, IP_B))]);
    assert_eq!((sent.len(), r.transmitted, r.more_work, r.tx_blocked, a.network.next_deadline()), (1, 1, false, false, Some(10 + SECOND)));
    let r2 = a.network.push(client, 20).unwrap();
    assert!((r2.transmitted, r2.tx_blocked, r2.more_work) == (0, true, false) && a.sent().is_empty());
    b.deliver(&sent);
    b.drive(30);
    a.deliver(&b.sent());
    a.drive(40);
    let syn = a.sent();
    assert_eq!((eth_ipv4(&syn).len(), &syn[0][..6]), (1, &MAC_B[..]));
    b.deliver(&syn);
    established(&mut a, &mut b, &mut 40, listener);

    // 2. Push to STALE entry arms DELAY (5 s) in next_deadline.
    let mut slow = eth_arp_config(IP_A, MAC_A, None);
    slow.tcp.connection.rto_min_us = 30 * SECOND;
    slow.tcp.connection.tlp = false;
    let mut a = station(slow);
    let mut b = station(eth_arp_config(IP_B, MAC_B, None));
    let listener = b.network.listen(80, 2).unwrap();
    let client = a.network.connect(SocketAddr::new(IP_B.into(), 80)).unwrap();
    let mut now = 0;
    established(&mut a, &mut b, &mut now, listener);
    run(&mut a, &mut b, &mut now, 10, 100_000);
    run(&mut a, &mut b, &mut now, 50, SECOND);
    now += 10;
    a.drive(now);
    assert!(a.network.next_deadline().is_none_or(|at| at > now + 6 * SECOND));
    a.network.try_write(client, b"stale", WriteOptions::default()).unwrap();
    assert_eq!(a.network.push(client, now).unwrap().transmitted, 1);
    assert_eq!(a.network.next_deadline(), Some(now + 5 * SECOND));
    a.network.drive(now, WorkBudget::new(0, 0, 0, 0)).unwrap();
    assert_eq!(a.network.next_deadline(), Some(now + 5 * SECOND));
}

#[test]
fn silent_peer_fails_resolution_and_aborted_held_records_drain() {
    let mut a = station(eth_arp_config(IP_A, MAC_A, None));
    let silent = Ipv4Addr::new(10, 0, 0, 9);
    let client = a.network.connect(SocketAddr::new(silent.into(), 80)).unwrap();
    let (mut reqs, mut now, mut drives) = (Vec::new(), 0, 0);
    while now < 3 * SECOND {
        let rep = a.drive(now);
        drives += 1;
        assert!(!rep.more_work && !rep.tx_blocked);
        let sent = a.sent();
        assert!(eth_ipv4(&sent).is_empty());
        reqs.extend(arps(&sent).into_iter().map(|r| (now, r)));
        now = a.network.next_deadline().unwrap();
    }
    assert_eq!(
        reqs,
        [0, SECOND, 2 * SECOND].map(|at| (at, (ntcp_ethernet::BROADCAST, arp_request(MAC_A, IP_A, silent))))
    );
    assert!(now == 3 * SECOND && drives <= 4);
    let rep = a.drive(now);
    assert!(a.sent().is_empty() && a.network.counters().resolution_failures == 1 && !rep.more_work && !rep.tx_blocked);
    let retry = a.network.next_deadline().unwrap();
    assert!(retry >= now + SECOND && a.network.connection_info(client).unwrap().state == State::SynSent);
    a.drive(retry);
    assert_eq!(arps(&a.sent()), [(ntcp_ethernet::BROADCAST, arp_request(MAC_A, IP_A, silent))]);
    a.network.abort(client).unwrap();
    a.drive(retry + 1);
    a.drive(retry + 4 * SECOND);
    assert!(eth_ipv4(&a.sent()).is_empty());

    // Aborted held connections do not block later resolution.
    let mut a = station(eth_arp_config(IP_A, MAC_A, None));
    let mut b = station(eth_arp_config(IP_B, MAC_B, None));
    let listener = b.network.listen(80, 4).unwrap();
    let silent_sa = SocketAddr::new(silent.into(), 80);
    let held: Vec<_> = (0..4).map(|_| a.network.connect(silent_sa).unwrap()).collect();
    a.drive(0);
    for id in held {
        a.network.abort(id).unwrap();
    }
    let mut now = 1;
    let late = loop {
        a.drive(now);
        drain_events(&mut a.network);
        now += 1;
        match a.network.connect(silent_sa) {
            Ok(id) => break id,
            Err(Error::Capacity) if now < 100 => {}
            Err(e) => panic!("{e:?}"),
        }
    };
    a.drive(now);
    a.network.abort(late).unwrap();
    while now < 5 * SECOND {
        now += SECOND / 4;
        a.drive(now);
    }
    assert!(a.network.counters().resolution_failures >= 1);
    a.sent();
    let c = a.network.connect(SocketAddr::new(IP_B.into(), 80)).unwrap();
    let s = established(&mut a, &mut b, &mut now, listener);
    a.network.try_write(c, b"after", WriteOptions::default()).unwrap();
    run(&mut a, &mut b, &mut now, 20, MS);
    assert_eq!(read_all(&mut b.network, s), b"after");
}

#[test]
fn gateway_static_neighbors_and_config_validation() {
    let gw = Ipv4Addr::new(10, 0, 0, 254);
    let gw_mac = [2, 0, 0, 0, 0, 0xfe];
    let mut a = station(eth_arp_config(IP_A, MAC_A, Some(gw)));
    a.network.connect(SocketAddr::new(Ipv4Addr::new(192, 0, 2, 7).into(), 80)).unwrap();
    a.drive(0);
    assert_eq!(arps(&a.sent()), [(ntcp_ethernet::BROADCAST, arp_request(MAC_A, IP_A, gw))]);
    a.deliver(&[arp_frame(MAC_A, &arp_reply(gw_mac, gw, MAC_A, IP_A))]);
    a.drive(100);
    let sent = a.sent();
    assert_eq!((sent.len(), &sent[0][..6], ethertype(&sent[0]), &sent[0][30..34]), (1, &gw_mac[..], 0x0800, &[192, 0, 2, 7][..]));

    let mut ca = eth_arp_config(IP_A, MAC_A, None);
    ca.static_neighbors = vec![(IP_B, MAC_B)];
    let mut cb = eth_arp_config(IP_B, MAC_B, None);
    cb.static_neighbors = vec![(IP_A, MAC_A)];
    let (mut a, mut b) = (station(ca), station(cb));
    let listener = b.network.listen(80, 2).unwrap();
    let client = a.network.connect(SocketAddr::new(IP_B.into(), 80)).unwrap();
    let mut now = 0;
    let server = established(&mut a, &mut b, &mut now, listener);
    a.network.try_write(client, b"static", WriteOptions::default()).unwrap();
    let (fa, fb) = run(&mut a, &mut b, &mut now, 20, 10_000);
    assert_eq!(read_all(&mut b.network, server), b"static");
    assert!(arps(&fa).is_empty() && arps(&fb).is_empty() && a.network.counters().arp_sent + b.network.counters().arp_sent == 0);

    let refused = |cfg: NetworkConfig| {
        matches!(Network::new(cfg, Wire::ethernet(Queue::default(), Queue::default()), [7; 32], 0), Err(Error::InvalidConfig(_)))
    };
    let with = |local: IpAddr, next_hop| {
        let mut c = eth_arp_config(IP_A, MAC_A, None);
        c.local_address = local;
        c.link = Link::Ethernet { local_mac: MAC_A, next_hop };
        c
    };
    let a4 = IpAddr::V4(IP_A);
    assert!(refused(with("2001:db8::1".parse().unwrap(), EthernetNextHop::Arp { prefix_len: 64, gateway: None })));
    for p in [0, 33] {
        assert!(refused(with(a4, EthernetNextHop::Arp { prefix_len: p, gateway: None })));
    }
    for bad_gw in [IP_A, Ipv4Addr::new(10, 0, 1, 1), Ipv4Addr::new(10, 0, 0, 255), Ipv4Addr::new(10, 0, 0, 0)] {
        assert!(refused(with(a4, EthernetNextHop::Arp { prefix_len: 24, gateway: Some(bad_gw) })));
    }
    let mut zero_entries = eth_arp_config(IP_A, MAC_A, None);
    zero_entries.neighbor_entries = 0;
    assert!(refused(zero_entries));
    for bad_static in [vec![(IP_A, MAC_B)], vec![(Ipv4Addr::new(10, 0, 9, 2), MAC_B)], vec![(IP_B, [0xff; 6])], vec![(IP_B, MAC_B), (IP_B, STATION_MAC)]] {
        let mut c = eth_arp_config(IP_A, MAC_A, None);
        c.static_neighbors = bad_static;
        assert!(refused(c));
    }
    let mut fixed = with(a4, EthernetNextHop::Fixed(MAC_B));
    fixed.static_neighbors = vec![(IP_B, MAC_B)];
    assert!(refused(fixed));
    assert!(!refused(with(a4, EthernetNextHop::Arp { prefix_len: 31, gateway: Some(Ipv4Addr::new(10, 0, 0, 0)) })));
}

//= https://www.rfc-editor.org/rfc/rfc826#name-abstract
//= type=test
//# ?Is the opcode ares_op$REQUEST?  (NOW look at the opcode!!)
//# Yes:
//# Swap hardware and protocol fields, putting the local
//# hardware and protocol addresses in the sender fields.
//# Set the ar$op field to ares_op$REPLY
//# Send the packet to the (new) target hardware address on
//# the same hardware on which the request was received.
#[test]
fn only_requests_for_the_local_address_are_answered() {
    let mut a = station(eth_arp_config(IP_A, MAC_A, None));
    let from_ip = Ipv4Addr::new(10, 0, 0, 77);
    a.deliver(&[arp_frame(ntcp_ethernet::BROADCAST, &arp_request(STATION_MAC, from_ip, Ipv4Addr::new(10, 0, 0, 5)))]);
    a.drive(0);
    assert!(a.sent().is_empty());
    a.deliver(&[arp_frame(ntcp_ethernet::BROADCAST, &arp_request(STATION_MAC, from_ip, IP_A))]);
    a.drive(1);
    assert_eq!(arps(&a.sent()), [(STATION_MAC, arp_reply(MAC_A, IP_A, STATION_MAC, from_ip))]);
    assert_eq!(a.network.counters().arp_received, 2);
    let disc = a.network.counters().discarded;
    a.deliver(&[arp_frame([2, 0, 0, 0, 0, 0x55], &arp_request(STATION_MAC, from_ip, IP_A))]);
    a.drive(2);
    assert!(a.sent().is_empty() && a.network.counters().arp_received == 2 && a.network.counters().discarded == disc + 1);
    a.deliver(&[eth_frame(ntcp_ethernet::BROADCAST, STATION_MAC, 0x0800, &[0x45; 20])]);
    a.drive(3);
    assert!(a.sent().is_empty() && a.network.counters().discarded == disc + 2);
}

//= https://www.rfc-editor.org/rfc/rfc826#name-abstract
//= type=test
//# After a suitable time, the daemon considers removing an entry.
//# It first sends (with a small number of retransmissions if needed)
//# an address resolution packet with opcode REQUEST directly to the
//# Ethernet address in the table.  If a REPLY is not seen in a short
//# amount of time, the entry is deleted.  The request is sent
//# directly so as not to bother every station on the Ethernet.
#[test]
fn idle_entries_are_validated_by_probe_unless_tcp_confirms_them() {
    let mut a = station(eth_arp_config(IP_A, MAC_A, None));
    let mut b = station(eth_arp_config(IP_B, MAC_B, None));
    let listener = b.network.listen(80, 2).unwrap();
    let client = a.network.connect(SocketAddr::new(IP_B.into(), 80)).unwrap();
    let mut now = 0;
    let server = established(&mut a, &mut b, &mut now, listener);
    run(&mut a, &mut b, &mut now, 10, 100_000);

    // Idle past ReachableTime -> B probes A once by unicast; A replies.
    let (fa, fb) = run(&mut a, &mut b, &mut now, 50, SECOND);
    assert!(eth_ipv4(&fa).is_empty() && eth_ipv4(&fb).is_empty());
    assert_eq!(arps(&fb), [(MAC_A, arp_request(MAC_B, IP_B, IP_A))]);
    assert!(arps(&fa).iter().all(|(_, p)| p.operation == ntcp_arp::Operation::Reply));

    // Forward progress followed by another transmission confirms entry without probing.
    a.network.try_write(client, b"progress", WriteOptions::default()).unwrap();
    let (mut fa, _) = run(&mut a, &mut b, &mut now, 10, 100_000);
    a.network.try_write(client, b" more", WriteOptions::default()).unwrap();
    fa.extend(run(&mut a, &mut b, &mut now, 90, 100_000).0);
    assert_eq!(read_all(&mut b.network, server), b"progress more");
    assert!(arps(&fa).iter().all(|(_, p)| p.operation == ntcp_arp::Operation::Reply));

    // Pending confirmation cleared by B's reply ACK, then idle -> loss triggers 3 unicast probes & deletion.
    b.network.try_write(server, b"reply", WriteOptions::default()).unwrap();
    run(&mut a, &mut b, &mut now, 10, 100_000);
    assert_eq!(read_all(&mut a.network, client), b"reply");
    run(&mut a, &mut b, &mut now, 50, SECOND);
    let start = now;
    a.network.try_write(client, b"lost", WriteOptions::default()).unwrap();
    let mut probes = Vec::new();
    for _ in 0..100 {
        now += 100_000;
        a.drive(now);
        let sent = a.sent();
        probes.extend(arps(&sent).into_iter().map(|p| (now, p)));
        b.deliver(&sent);
        b.drive(now);
        b.sent();
    }
    let at = probes[0].0;
    assert!((start + 5 * SECOND..=start + 5 * SECOND + 200_000).contains(&at) && probes.len() == 3);
    for (i, &(sent_at, (dst, probe))) in probes.iter().enumerate() {
        assert_eq!((dst, probe, sent_at), (MAC_B, arp_request(MAC_A, IP_A, IP_B), at + i as u64 * SECOND));
    }
    assert_eq!(a.network.counters().resolution_failures, 1);

    // Single acknowledged write without follow-up transmission leaves entry to unicast probe.
    let mut a = station(eth_arp_config(IP_A, MAC_A, None));
    let mut b = station(eth_arp_config(IP_B, MAC_B, None));
    let listener = b.network.listen(80, 2).unwrap();
    let client = a.network.connect(SocketAddr::new(IP_B.into(), 80)).unwrap();
    let mut now = 0;
    let server = established(&mut a, &mut b, &mut now, listener);
    run(&mut a, &mut b, &mut now, 10, 100_000);
    run(&mut a, &mut b, &mut now, 50, SECOND);
    let start = now;
    a.network.try_write(client, b"once", WriteOptions::default()).unwrap();
    let mut reqs = Vec::new();
    for _ in 0..80 {
        let (fa, _) = run(&mut a, &mut b, &mut now, 1, 100_000);
        reqs.extend(arps(&fa).into_iter().filter(|(_, p)| p.operation == ntcp_arp::Operation::Request).map(|p| (now, p)));
    }
    assert_eq!(read_all(&mut b.network, server), b"once");
    assert_eq!((reqs.len(), reqs[0].1), (1, (MAC_B, arp_request(MAC_A, IP_A, IP_B))));
    assert!((start + 5 * SECOND..=start + 5 * SECOND + 200_000).contains(&reqs[0].0));
}

#[test]
fn tx_cursor_rotates_pending_and_held_slots_without_starvation_and_keeps_free_order() {
    for max_connections in 1..=3usize {
        let mut cfg_a = eth_arp_config(IP_A, MAC_A, None);
        cfg_a.tcp.max_connections = max_connections;
        let mut a = station(cfg_a);
        let mut b = station(eth_arp_config(IP_B, MAC_B, None));
        let listener = b.network.listen(80, 4).unwrap();
        let live_count = if max_connections == 1 { 1 } else { max_connections - 1 };
        let clients: Vec<_> = (0..live_count)
            .map(|_| a.network.connect(SocketAddr::new(IP_B.into(), 80)).unwrap())
            .collect();
        let mut servers = Vec::new();
        let mut now = 1;
        for _ in 0..40 {
            run(&mut a, &mut b, &mut now, 1, MS);
            drain_events(&mut a.network);
            drain_events(&mut b.network);
            while let Ok(s) = b.network.accept(listener) {
                servers.push(s);
            }
            if servers.len() == live_count {
                break;
            }
        }
        assert_eq!(servers.len(), live_count);
        if max_connections >= 2 {
            a.network.connect(SocketAddr::new(Ipv4Addr::new(10, 0, 0, 99).into(), 80)).unwrap();
        }
        let expected: Vec<Vec<u8>> = (0..live_count).map(|i| vec![(0x41 + i) as u8; 3000]).collect();
        for (&c, data) in clients.iter().zip(&expected) {
            assert_eq!(a.network.try_write(c, data, WriteOptions::default()).unwrap().accepted, data.len());
        }
        a.ctrl.set_block_every(Some(2));
        let mut received = vec![Vec::new(); live_count];
        for _ in 0..400 {
            a.network.drive(now, WorkBudget::new(32, 1, 32, 32)).unwrap();
            b.deliver(&a.sent());
            b.drive(now);
            a.deliver(&b.sent());
            for (srv, buf) in servers.iter().zip(&mut received) {
                buf.extend(read_all(&mut b.network, *srv));
            }
            now += MS;
            if received.iter().zip(&expected).all(|(g, w)| g.len() == w.len()) {
                break;
            }
        }
        assert_eq!(received, expected);

        a.ctrl.set_block_every(None);
        let burst = pattern(6000);
        assert_eq!(a.network.try_write(clients[0], &burst, WriteOptions::default()).unwrap().accepted, burst.len());
        let (mut wire_seqs, mut got_burst) = (Vec::new(), Vec::new());
        for _ in 0..64 {
            a.drive(now);
            let sent = a.sent();
            for frame in &sent {
                if frame.len() >= 54 && ethertype(frame) == 0x0800 && frame[23] == 6 {
                    let ip = &frame[14..14 + ip_total_len(&frame[14..])];
                    if tcp_payload_len(ip) > 0 {
                        let tcp = tcp_slice(ip);
                        wire_seqs.push(u32::from_be_bytes(tcp[4..8].try_into().unwrap()));
                    }
                }
            }
            b.deliver(&sent);
            b.drive(now);
            a.deliver(&b.sent());
            got_burst.extend(read_all(&mut b.network, servers[0]));
            now += MS;
            if got_burst.len() == burst.len() {
                break;
            }
        }
        assert_eq!(got_burst, burst);
        assert!(wire_seqs.len() >= 4);
        assert!(wire_seqs.windows(2).all(|p| p[1].wrapping_sub(p[0]) < (1 << 31) && p[1] != p[0]));
    }
}
