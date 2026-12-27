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
    let (mut fa, mut fb) = (Vec::new(), Vec::new());
    for _ in 0..steps {
        *now += step;
        a.step(*now);
        let sa = a.sent();
        b.deliver(&sa); fa.extend(sa);
        b.step(*now);
        let sb = b.sent();
        a.deliver(&sb); fb.extend(sb);
    }
    (fa, fb)
}
fn established(a: &mut Station, b: &mut Station, now: &mut u64, listener: ListenerId) -> ConnId {
    for _ in 0..100 {
        run(a, b, now, 1, MS);
        match b.network.accept(listener) { Ok(s) => return s, Err(e) if e.is_would_block() => {} Err(e) => panic!("accept: {e:?}") }
    }
    panic!("no connection");
}
fn connected_pair(cfg_a: NetworkConfig) -> (Station, Station, ConnId, ConnId, u64) {
    let (mut a, mut b, mut now) = (station(cfg_a), station(eth_arp_config(IP_B, MAC_B, None)), 0);
    let listener = b.network.listen(80, 2).unwrap();
    let client = a.network.connect(SocketAddr::new(IP_B.into(), 80)).unwrap();
    let server = established(&mut a, &mut b, &mut now, listener);
    (a, b, client, server, now)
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
    let (mut a, mut b) = (station(eth_arp_config(IP_A, MAC_A, None)), station(eth_arp_config(IP_B, MAC_B, None)));
    let listener = b.network.listen(80, 2).unwrap();
    let client = a.network.connect(SocketAddr::new(IP_B.into(), 80)).unwrap();
    let report = a.drive(10);
    let sent = a.sent();
    assert_eq!((sent.len(), arps(&sent)), (1, vec![(ntcp_ethernet::BROADCAST, arp_request(MAC_A, IP_A, IP_B))]));
    assert_eq!((report.transmitted, report.more_work, report.tx_blocked, a.network.next_deadline(), a.network.stack_counters().out_segments), (1, false, false, Some(10 + SECOND), 0));
    for now in [20, 1000, 500_000] {
        let rep = a.drive(now);
        assert_eq!((rep.transmitted, rep.more_work, rep.tx_blocked, a.network.next_deadline()), (0, false, false, Some(10 + SECOND)));
        assert!(a.sent().is_empty());
    }
    b.deliver(&sent); b.step(500_000);
    let reply = b.sent();
    assert_eq!(arps(&reply), [(MAC_A, arp_reply(MAC_B, IP_B, MAC_A, IP_A))]);
    a.deliver(&reply);
    let report = a.drive(500_010);
    let syn = a.sent();
    assert_eq!((eth_ipv4(&syn).len(), &syn[0][..6], &syn[0][6..12], report.transmitted, a.network.stack_counters().out_segments), (1, &MAC_B[..], &MAC_A[..], 1, 1));
    b.deliver(&syn);
    let mut now = 500_010;
    let server = established(&mut a, &mut b, &mut now, listener);

    let (up, down): (Vec<u8>, Vec<u8>) = ((0..3000).map(|i| i as u8).collect(), (0..2000).map(|i| (i * 7) as u8).collect());
    let (mut su, mut sd, mut gu, mut gd, mut fa, mut fb) = (0, 0, Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for _ in 0..400 {
        su += write_all(&mut a.network, client, &up[su..]);
        sd += write_all(&mut b.network, server, &down[sd..]);
        let (sa, sb) = run(&mut a, &mut b, &mut now, 1, 50_000);
        fa.extend(sa); fb.extend(sb);
        gu.extend(read_all(&mut b.network, server)); gd.extend(read_all(&mut a.network, client));
        if gu.len() == up.len() && gd.len() == down.len() { break; }
    }
    assert_eq!((gu, gd), (up, down));
    assert!(arps(&fa).is_empty() && arps(&fb).is_empty() && eth_ipv4(&fa).iter().all(|f| f[..6] == MAC_B) && eth_ipv4(&fb).iter().all(|f| f[..6] == MAC_A));
    let (ca, cb) = (a.network.stack_counters(), b.network.stack_counters());
    assert_eq!((ca.arp_sent, ca.arp_received, ca.resolution_failures, cb.arp_sent, cb.arp_received, cb.resolution_failures), (1, 1, 0, 1, 1, 0));
}

#[test]
fn push_triggers_arp_resolution_and_delay_deadline() {
    let (mut a, mut b) = (station(eth_arp_config(IP_A, MAC_A, None)), station(eth_arp_config(IP_B, MAC_B, None)));
    let listener = b.network.listen(80, 2).unwrap();
    let client = a.network.connect(SocketAddr::new(IP_B.into(), 80)).unwrap();
    let r = a.network.push(client, 10).unwrap();
    let sent = a.sent();
    assert_eq!((arps(&sent), sent.len(), r.transmitted, r.more_work, r.tx_blocked, a.network.next_deadline()), (vec![(ntcp_ethernet::BROADCAST, arp_request(MAC_A, IP_A, IP_B))], 1, 1, false, false, Some(10 + SECOND)));
    let r2 = a.network.push(client, 20).unwrap();
    assert!((r2.transmitted, r2.tx_blocked, r2.more_work) == (0, true, false) && a.sent().is_empty());
    b.deliver(&sent); b.step(30); a.deliver(&b.sent()); a.step(40);
    let syn = a.sent();
    assert_eq!((eth_ipv4(&syn).len(), &syn[0][..6]), (1, &MAC_B[..]));
    b.deliver(&syn);
    established(&mut a, &mut b, &mut 40, listener);

    let mut slow = eth_arp_config(IP_A, MAC_A, None);
    (slow.tcp.connection.rto_min_us, slow.tcp.connection.tlp) = (30 * SECOND, false);
    let (mut a, mut b, client, _, mut now) = connected_pair(slow);
    run(&mut a, &mut b, &mut now, 10, 100_000);
    run(&mut a, &mut b, &mut now, 50, SECOND);
    now += 10; a.step(now);
    assert!(a.network.next_deadline().is_none_or(|at| at > now + 6 * SECOND));
    write_ok(&mut a.network, client, b"stale");
    assert_eq!((a.network.push(client, now).unwrap().transmitted, a.network.next_deadline()), (1, Some(now + 5 * SECOND)));
    a.network.drive_step(now, WorkBudget::new(0, 0, 0, 0));
    assert_eq!(a.network.next_deadline(), Some(now + 5 * SECOND));
}

/// The neighbor has gone silent, so a connection's frame waits for its address, a second for each question. A refused
/// writer that has room meanwhile is due at once, and not only when the frame is off.
#[test]
fn room_for_a_writer_is_told_while_its_frame_waits_for_an_address() {
    let (mut a, mut b, client, _, mut now) = connected_pair(eth_arp_config(IP_A, MAC_A, None));
    run(&mut a, &mut b, &mut now, 50, SECOND);
    while a.network.try_write(client, &[1; 1_000], WriteOptions::default()).is_ok() {}
    let asked = loop {
        a.step(now);
        if arps(&a.sent()).iter().any(|(to, _)| *to == ntcp_ethernet::BROADCAST) { break now; }
        now = a.network.next_deadline().unwrap();
    };
    drain_events(&mut a.network);
    assert_eq!(a.network.next_deadline(), Some(asked + SECOND));
    a.network.set_send_buffer(client, 65_536).unwrap();
    assert_eq!(a.network.next_deadline(), Some(now));
    let report = a.drive(now);
    assert!(report.events_pending && !report.more_work && a.network.next_deadline() == Some(now + SECOND), "{report:?}");
    assert_eq!(drain_events(&mut a.network), [Event::Writable(client)]);
}

#[test]
fn keepalive_times_out_when_busy_peers_fill_the_arp_table() {
    let mut cfg = eth_arp_config(IP_A, MAC_A, None);
    cfg.neighbor_entries = 16;
    cfg.tcp.max_connections = 17;
    cfg.tcp.connection.keepalive = Some(ntcp::KeepaliveConfig {
        idle_us: 60 * SECOND, interval_us: 75 * SECOND, probes: 9, send_garbage: false,
    });
    let (mut a, _silent, idle, _, now) = connected_pair(cfg);
    // Let the silent peer's entry go stale. The first probe is due in 12 s.
    let start = now + 48 * SECOND;
    a.step(start);
    let mut now = start;
    let mut busy = Vec::new();
    for n in 3..=18 {
        let ip = Ipv4Addr::new(10, 0, 0, n);
        let mut cfg = eth_arp_config(ip, [2, 0, 0, 0, 0, n], None);
        cfg.tcp.connection.adaptive_ack = false;
        cfg.tcp.connection.delayed_ack_us = 0;
        let mut peer = station(cfg);
        let listener = peer.network.listen(80, 1).unwrap();
        let client = a.network.connect(SocketAddr::new(ip.into(), 80)).unwrap();
        established(&mut a, &mut peer, &mut now, listener);
        busy.push((client, peer));
    }
    for elapsed in (3..687).step_by(3) {
        now = start + elapsed * SECOND;
        for (client, peer) in &mut busy {
            assert_eq!(write_ok(&mut a.network, *client, b"x"), 1);
            run(&mut a, peer, &mut now, 2, 0);
        }
    }
    a.step(start + 687 * SECOND - 1);
    assert_eq!(a.network.stack_counters().drops[DropReason::NeighQueueFull], 9);
    assert_eq!(a.network.connection_info(idle).unwrap().state, State::Established);
    a.step(start + 687 * SECOND);
    assert_eq!(a.network.connection_info(idle).unwrap().reason, Some(CloseReason::TimedOut));
}

#[test]
fn silent_peer_fails_resolution_and_aborted_held_records_drain() {
    let silent = Ipv4Addr::new(10, 0, 0, 9);
    let silent_sa = SocketAddr::new(silent.into(), 80);
    let mut a = station(eth_arp_config(IP_A, MAC_A, None));
    let client = a.network.connect(silent_sa).unwrap();
    let (mut reqs, mut now, mut drives) = (Vec::new(), 0, 0);
    while now < 3 * SECOND {
        let rep = a.drive(now); drives += 1;
        assert!(!rep.more_work && !rep.tx_blocked);
        let sent = a.sent();
        assert!(eth_ipv4(&sent).is_empty());
        reqs.extend(arps(&sent).into_iter().map(|r| (now, r)));
        now = a.network.next_deadline().unwrap();
    }
    assert_eq!(reqs, [0, SECOND, 2 * SECOND].map(|at| (at, (ntcp_ethernet::BROADCAST, arp_request(MAC_A, IP_A, silent)))));
    let rep = a.drive(now);
    assert!(now == 3 * SECOND && drives <= 4 && a.sent().is_empty() && a.network.stack_counters().resolution_failures == 1 && !rep.more_work && !rep.tx_blocked);
    let retry = a.network.next_deadline().unwrap();
    assert!(retry >= now + SECOND && a.network.connection_info(client).unwrap().state == State::SynSent);
    a.step(retry);
    assert_eq!(arps(&a.sent()), [(ntcp_ethernet::BROADCAST, arp_request(MAC_A, IP_A, silent))]);
    a.network.abort(client).unwrap();
    a.step(retry + 1); a.step(retry + 4 * SECOND);
    assert!(eth_ipv4(&a.sent()).is_empty());

    let (mut a, mut b) = (station(eth_arp_config(IP_A, MAC_A, None)), station(eth_arp_config(IP_B, MAC_B, None)));
    let listener = b.network.listen(80, 4).unwrap();
    let held: Vec<_> = (0..4).map(|_| a.network.connect(silent_sa).unwrap()).collect();
    a.step(0);
    for id in held { a.network.abort(id).unwrap(); }
    let mut now = 1;
    let late = loop {
        a.step(now); drain_events(&mut a.network); now += 1;
        match a.network.connect(silent_sa) { Ok(id) => break id, Err(Error::Capacity) if now < 100 => {} Err(e) => panic!("{e:?}") }
    };
    a.step(now); a.network.abort(late).unwrap();
    while now < 5 * SECOND { now += SECOND / 4; a.step(now); }
    // Aborting all holders immediately cancels the orphaned Incomplete neighbor hold.
    assert_eq!(a.network.stack_counters().resolution_failures, 0);
    a.sent();
    let c = a.network.connect(SocketAddr::new(IP_B.into(), 80)).unwrap();
    let s = established(&mut a, &mut b, &mut now, listener);
    write_ok(&mut a.network, c, b"after");
    run(&mut a, &mut b, &mut now, 20, MS);
    assert_eq!(read_all(&mut b.network, s), b"after");
}

#[test]
fn gateway_static_neighbors_and_config_validation() {
    let (gw, gw_mac) = (Ipv4Addr::new(10, 0, 0, 254), [2, 0, 0, 0, 0, 0xfe]);
    let mut a = station(eth_arp_config(IP_A, MAC_A, Some(gw)));
    a.network.connect(SocketAddr::new(Ipv4Addr::new(192, 0, 2, 7).into(), 80)).unwrap();
    a.step(0);
    assert_eq!(arps(&a.sent()), [(ntcp_ethernet::BROADCAST, arp_request(MAC_A, IP_A, gw))]);
    a.deliver(&[arp_frame(MAC_A, &arp_reply(gw_mac, gw, MAC_A, IP_A))]);
    a.step(100);
    let sent = a.sent();
    assert_eq!((sent.len(), &sent[0][..6], ethertype(&sent[0]), &sent[0][30..34]), (1, &gw_mac[..], 0x0800, &[192, 0, 2, 7][..]));

    let (mut ca, mut cb) = (eth_arp_config(IP_A, MAC_A, None), eth_arp_config(IP_B, MAC_B, None));
    (ca.static_neighbors, cb.static_neighbors) = (vec![(IP_B, MAC_B)], vec![(IP_A, MAC_A)]);
    let (mut a, mut b, mut now) = (station(ca), station(cb), 0);
    let listener = b.network.listen(80, 2).unwrap();
    let client = a.network.connect(SocketAddr::new(IP_B.into(), 80)).unwrap();
    let server = established(&mut a, &mut b, &mut now, listener);
    write_ok(&mut a.network, client, b"static");
    let (fa, fb) = run(&mut a, &mut b, &mut now, 20, 10_000);
    assert!(read_all(&mut b.network, server) == b"static" && arps(&fa).is_empty() && arps(&fb).is_empty() && a.network.stack_counters().arp_sent + b.network.stack_counters().arp_sent == 0);

    let refused = |cfg| matches!(Network::new(cfg, Wire::ethernet(Queue::default(), Queue::default()), [7; 32], 0), Err(Error::InvalidConfig(_)));
    let with = |local, next_hop| { let mut c = eth_arp_config(IP_A, MAC_A, None); c.local_address = local; c.link = Link::Ethernet { local_mac: MAC_A, next_hop }; c };
    let a4 = IpAddr::V4(IP_A);
    assert!(refused(with("2001:db8::1".parse().unwrap(), EthernetNextHop::Arp { prefix_len: 64, gateway: None })));
    for p in [0, 33] { assert!(refused(with(a4, EthernetNextHop::Arp { prefix_len: p, gateway: None }))); }
    for bad_gw in [IP_A, Ipv4Addr::new(10, 0, 1, 1), Ipv4Addr::new(10, 0, 0, 255), Ipv4Addr::new(10, 0, 0, 0)] {
        assert!(refused(with(a4, EthernetNextHop::Arp { prefix_len: 24, gateway: Some(bad_gw) })));
    }
    let mut zero = eth_arp_config(IP_A, MAC_A, None); zero.neighbor_entries = 0; assert!(refused(zero));
    for bad in [vec![(IP_A, MAC_B)], vec![(Ipv4Addr::new(10, 0, 9, 2), MAC_B)], vec![(IP_B, [0xff; 6])], vec![(IP_B, MAC_B), (IP_B, STATION_MAC)]] {
        let mut c = eth_arp_config(IP_A, MAC_A, None); c.static_neighbors = bad; assert!(refused(c));
    }
    let mut fixed = with(a4, EthernetNextHop::Fixed(MAC_B)); fixed.static_neighbors = vec![(IP_B, MAC_B)]; assert!(refused(fixed));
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
    a.step(0); assert!(a.sent().is_empty());
    a.deliver(&[arp_frame(ntcp_ethernet::BROADCAST, &arp_request(STATION_MAC, from_ip, IP_A))]);
    a.step(1);
    assert_eq!((arps(&a.sent()), a.network.stack_counters().arp_received), (vec![(STATION_MAC, arp_reply(MAC_A, IP_A, STATION_MAC, from_ip))], 2));
    let disc = a.network.stack_counters().discarded;
    a.deliver(&[arp_frame([2, 0, 0, 0, 0, 0x55], &arp_request(STATION_MAC, from_ip, IP_A))]);
    a.step(2);
    assert!(a.sent().is_empty() && a.network.stack_counters().arp_received == 2 && a.network.stack_counters().discarded == disc + 1);
    a.deliver(&[eth_frame(ntcp_ethernet::BROADCAST, STATION_MAC, 0x0800, &[0x45; 20])]);
    a.step(3);
    assert!(a.sent().is_empty() && a.network.stack_counters().discarded == disc + 2);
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
    let (mut a, mut b, client, server, mut now) = connected_pair(eth_arp_config(IP_A, MAC_A, None));
    run(&mut a, &mut b, &mut now, 10, 100_000);

    let (fa, fb) = run(&mut a, &mut b, &mut now, 50, SECOND);
    assert!(eth_ipv4(&fa).is_empty() && eth_ipv4(&fb).is_empty() && arps(&fb) == [(MAC_A, arp_request(MAC_B, IP_B, IP_A))]);
    assert!(arps(&fa).iter().all(|(_, p)| p.operation == ntcp_arp::Operation::Reply));

    write_ok(&mut a.network, client, b"progress");
    let (mut fa, _) = run(&mut a, &mut b, &mut now, 10, 100_000);
    write_ok(&mut a.network, client, b" more");
    fa.extend(run(&mut a, &mut b, &mut now, 90, 100_000).0);
    assert!(read_all(&mut b.network, server) == b"progress more" && arps(&fa).iter().all(|(_, p)| p.operation == ntcp_arp::Operation::Reply));

    write_ok(&mut b.network, server, b"reply");
    run(&mut a, &mut b, &mut now, 10, 100_000);
    assert_eq!(read_all(&mut a.network, client), b"reply");
    run(&mut a, &mut b, &mut now, 50, SECOND);
    let start = now;
    write_ok(&mut a.network, client, b"lost");
    let mut probes = Vec::new();
    for _ in 0..100 {
        now += 100_000; a.step(now);
        let sent = a.sent();
        probes.extend(arps(&sent).into_iter().map(|p| (now, p)));
        b.deliver(&sent); b.step(now); b.sent();
    }
    let at = probes[0].0;
    assert!((start + 5 * SECOND..=start + 5 * SECOND + 200_000).contains(&at) && probes.len() == 3 && a.network.stack_counters().resolution_failures == 1);
    for (i, &(t, (dst, p))) in probes.iter().enumerate() { assert_eq!((dst, p, t), (MAC_B, arp_request(MAC_A, IP_A, IP_B), at + i as u64 * SECOND)); }

    let (mut a, mut b, client, server, mut now) = connected_pair(eth_arp_config(IP_A, MAC_A, None));
    run(&mut a, &mut b, &mut now, 10, 100_000);
    run(&mut a, &mut b, &mut now, 50, SECOND);
    let start = now;
    write_ok(&mut a.network, client, b"once");
    let mut reqs = Vec::new();
    for _ in 0..80 {
        let (fa, _) = run(&mut a, &mut b, &mut now, 1, 100_000);
        reqs.extend(arps(&fa).into_iter().filter(|(_, p)| p.operation == ntcp_arp::Operation::Request).map(|p| (now, p)));
    }
    assert!(read_all(&mut b.network, server) == b"once" && (reqs.len(), reqs[0].1) == (1, (MAC_B, arp_request(MAC_A, IP_A, IP_B))));
    assert!((start + 5 * SECOND..=start + 5 * SECOND + 200_000).contains(&reqs[0].0));
}

#[test]
fn tx_cursor_rotates_pending_and_held_slots_without_starvation_and_keeps_free_order() {
    for max_conns in 1..=3usize {
        let mut cfg_a = eth_arp_config(IP_A, MAC_A, None);
        cfg_a.tcp.max_connections = max_conns;
        let (mut a, mut b) = (station(cfg_a), station(eth_arp_config(IP_B, MAC_B, None)));
        let listener = b.network.listen(80, 4).unwrap();
        let live = if max_conns == 1 { 1 } else { max_conns - 1 };
        let clients: Vec<_> = (0..live).map(|_| a.network.connect(SocketAddr::new(IP_B.into(), 80)).unwrap()).collect();
        let (mut servers, mut now) = (Vec::new(), 1);
        for _ in 0..40 {
            run(&mut a, &mut b, &mut now, 1, MS);
            drain_events(&mut a.network); drain_events(&mut b.network);
            while let Ok(s) = b.network.accept(listener) { servers.push(s); }
            if servers.len() == live { break; }
        }
        assert_eq!(servers.len(), live);
        if max_conns >= 2 { a.network.connect(SocketAddr::new(Ipv4Addr::new(10, 0, 0, 99).into(), 80)).unwrap(); }
        let expected: Vec<Vec<u8>> = (0..live).map(|i| vec![(0x41 + i) as u8; 3000]).collect();
        for (&c, data) in clients.iter().zip(&expected) { assert_eq!(write_ok(&mut a.network, c, data), data.len()); }
        a.ctrl.lock().block_every = Some(2);
        let mut received = vec![Vec::new(); live];
        for _ in 0..400 {
            a.network.drive_step(now, WorkBudget::new(32, 1, 32, 32));
            b.deliver(&a.sent()); b.step(now); a.deliver(&b.sent());
            for (srv, buf) in servers.iter().zip(&mut received) { buf.extend(read_all(&mut b.network, *srv)); }
            now += MS;
            if received.iter().zip(&expected).all(|(g, w)| g.len() == w.len()) { break; }
        }
        assert_eq!(received, expected);

        a.ctrl.lock().block_every = None;
        let burst = pattern(6000);
        assert_eq!(write_ok(&mut a.network, clients[0], &burst), burst.len());
        let (mut wire_seqs, mut got) = (Vec::new(), Vec::new());
        for _ in 0..64 {
            a.step(now);
            let sent = a.sent();
            for f in &sent {
                if f.len() >= 54 && ethertype(f) == 0x0800 && f[23] == 6 {
                    let ip = &f[14..14 + ip_total_len(&f[14..])];
                    if tcp_payload_len(ip) > 0 { wire_seqs.push(u32::from_be_bytes(tcp_slice(ip)[4..8].try_into().unwrap())); }
                }
            }
            b.deliver(&sent); b.step(now); a.deliver(&b.sent());
            got.extend(read_all(&mut b.network, servers[0]));
            now += MS;
            if got.len() == burst.len() { break; }
        }
        assert!(got == burst && wire_seqs.len() >= 4 && wire_seqs.windows(2).all(|p| p[1].wrapping_sub(p[0]) < (1 << 31) && p[1] != p[0]));
    }
}
