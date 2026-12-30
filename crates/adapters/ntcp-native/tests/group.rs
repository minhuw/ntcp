mod common;

use common::*;
use ntcp_io::{ClockDescriptor, ClockDomain, PacketIo, PacketLayer, TimestampUnit, TxOutcome};
use ntcp_native::*;
use std::{net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV6}, sync::{Arc, atomic::{AtomicUsize, Ordering}}};

fn group_cfg(c: &mut NetworkConfig, send_cap: usize) {
    (c.tcp.connection.send_capacity, c.tcp.connection.send_capacity_max, c.tcp.connection.receive_capacity) = (send_cap, 0, 4096);
    (c.tx_timestamp_phases, c.rx_timestamp_ranges) = (4, 4);
}
fn make_pair_addrs(ip_a: IpAddr, ip_b: IpAddr, ethernet: bool, send_cap: usize) -> (Pair, ConnId, ConnId) {
    let mut pair = Pair::build_addrs(ip_a, ip_b, ethernet, |c| group_cfg(c, send_cap), |c| group_cfg(c, 256), |w| w.with_max_packet_len(65589), |w| w.with_max_packet_len(65589));
    pair.step_us = 100;
    let client = pair.client.connect(pair.server_addr).unwrap();
    assert!(matches!(pair.client.try_write(client, b"early", WriteOptions::default()), Err(Error::WouldBlock(BlockReason::Connecting))));
    assert!(matches!(pair.client.try_read(client, &mut [0; 8]), Err(Error::WouldBlock(BlockReason::Connecting))));
    let server = pair.accept();
    pair.step_us = 10_000;
    (pair, client, server)
}
fn make_pair(ipv6: bool, ethernet: bool) -> (Pair, ConnId, ConnId) {
    let (a, b): (IpAddr, IpAddr) = if ipv6 { ("2001:db8::1".parse().unwrap(), "2001:db8::2".parse().unwrap()) } else { ([10, 73, 0, 1].into(), [10, 73, 0, 2].into()) };
    make_pair_addrs(a, b, ethernet, 256)
}

#[test]
fn ipv4_ipv6_and_ethernet_streams_preserve_partial_write_ranges() {
    for ipv6 in [false, true] {
        for ethernet in [false, true] {
            let (mut pair, client, server) = make_pair(ipv6, ethernet);
            let data: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
            let (mut sent, mut cursor, mut received, mut partial, mut out) = (0, 0u64, Vec::new(), false, [0; 113]);
            for _ in 0..10_000 {
                if sent < data.len() && let Ok(r) = pair.client.try_write(client, &data[sent..], WriteOptions::default()) {
                    assert!(r.accepted > 0 && r.range == TxStreamRange { start: sent as u64, end: (sent + r.accepted) as u64 });
                    partial |= r.accepted < data.len() - sent;
                    sent += r.accepted;
                }
                pair.step();
                while let Ok(ReadOutcome::Data { len, range, .. }) = pair.server.try_read(server, &mut out) {
                    assert_eq!(range, TxStreamRange { start: cursor, end: cursor + len as u64 });
                    cursor += len as u64;
                    received.extend_from_slice(&out[..len]);
                }
                if received.len() == data.len() { break; }
            }
            assert!(partial && received == data && sent == data.len() && pair.client.try_read(client, &mut []).unwrap() == ReadOutcome::EmptyBuffer);
            assert!(drain_events(&mut pair.client).contains(&Event::Connected(client)));
            assert!(matches!(pair.client.try_write(server, b"x", WriteOptions::default()), Err(Error::InvalidHandle)));
        }
    }
}

#[test]
fn backend_backpressure_retains_input_and_abort_withdraws_unsent_frame() {
    let (mut pair, client, server) = make_pair(false, false);
    pair.client_ctrl.set_blocked(true);
    assert_eq!(write_ok(&mut pair.client, client, b"client payload"), 14);
    pair.client.drive_step(pair.now, BUDGET);
    assert_eq!(write_ok(&mut pair.client, client, b" suffix"), 7);
    write_ok(&mut pair.server, server, b"server payload");
    for _ in 0..100 { pair.step(); if pair.client.stack_counters().retained_input > 0 { break; } }
    assert!(pair.client.stack_counters().retained_input > 0);
    pair.client_ctrl.set_blocked(false);
    let (mut from_a, mut from_b) = (Vec::new(), Vec::new());
    for _ in 0..100 {
        pair.step();
        from_b.extend(read_all(&mut pair.client, client));
        from_a.extend(read_all(&mut pair.server, server));
        if from_a.len() == 21 && from_b.len() == 14 { break; }
    }
    assert_eq!((&from_a[..], &from_b[..]), (&b"client payload suffix"[..], &b"server payload"[..]));
    assert!(pair.client.stack_counters().backend_backpressure > 0 && pair.client.stack_counters().retained_input == 0);

    let (mut pair, client, server) = make_pair(false, false);
    pair.client_ctrl.set_blocked(true);
    write_ok(&mut pair.client, client, b"withdrawn");
    assert!(pair.client.drive(pair.now, BUDGET).unwrap().tx_blocked);
    pair.client.abort(client).unwrap();
    pair.client_ctrl.set_blocked(false);
    let mut reset = false;
    for _ in 0..100 {
        pair.step();
        match pair.server.try_read(server, &mut [0; 64]) {
            Err(Error::ConnectionClosed(Some(CloseReason::Reset))) => { reset = true; break; }
            Err(e) if e.is_would_block() => {}
            other => panic!("withdrawn data reached peer: {other:?}"),
        }
    }
    assert!(reset && pair.client.stack_counters().retained_input == 0);
}

/// The server's link takes nothing. Of three connections two have a frame that waits for it, and the
/// first has sent more than there are places: two of its packets are retained. Its third one and one
/// of each other connection are left in the device. Returns the clients' and the server's ends.
fn full_places() -> (Pair, [ConnId; 3], [ConnId; 3]) {
    let mut pair = Pair::build(false, false, |_| {}, |c| c.retained_receive_packets = Some(2), |w| w, |w| w);
    let ends = [(); 3].map(|()| pair.connect_drained(true));
    let (clients, servers) = (ends.map(|e| e.0), ends.map(|e| e.1));

    // An earlier wait ends with a retained ACK, which nothing answers. Its time may not count later.
    write_ok(&mut pair.server, servers[0], b"a");
    pair.server.drive_step(pair.now, BUDGET);
    pair.server_ctrl.set_blocked(true);
    write_ok(&mut pair.server, servers[0], b"b");
    assert!(pair.server.drive(pair.now, BUDGET).unwrap().tx_blocked);
    while pair.to_server.is_empty() { pair.now += MS; pair.client.drive_step(pair.now, BUDGET); }
    pair.server.drive_step(pair.now, BUDGET);
    assert_eq!(pair.server.stack_counters().retained_input, 1);
    pair.server_ctrl.set_blocked(false);
    pair.steps(200);
    assert_eq!((read_all(&mut pair.client, clients[0]), pair.server.stack_counters().retained_input), (b"ab".to_vec(), 0));

    pair.server_ctrl.set_blocked(true);
    for id in &servers[..2] { write_ok(&mut pair.server, *id, b"held"); }
    assert!(pair.server.drive(pair.now, BUDGET).unwrap().tx_blocked);
    for (i, data) in [(0, b"1"), (0, b"2"), (0, b"3"), (1, b"b"), (2, b"f")] {
        write_ok(&mut pair.client, clients[i], data);
        pair.client.drive_step(pair.now, BUDGET);
    }
    assert_eq!(pair.to_server.len(), 5);
    pair.server.drive_step(pair.now, BUDGET);
    assert_eq!((pair.to_server.len(), pair.server.stack_counters().retained_input), (3, 2));
    (pair, clients, servers)
}
/// Drives the server of `full_places` every millisecond, `times` times, while its link takes nothing:
/// the rest stays in the device.
fn wait_with_full_places(pair: &mut Pair, times: usize) {
    for _ in 0..times {
        // The wait for the link has no timer of its own and relies on this.
        assert_eq!(pair.server.next_deadline(), Some(pair.now));
        pair.now += MS;
        let report = pair.server.drive(pair.now, BUDGET).unwrap();
        assert!(report.more_work && report.tx_blocked);
        assert_eq!((report.received, report.discarded, pair.to_server.len()), (0, 0, 3));
    }
}
/// The link takes frames again: everything arrives.
fn finish_full_places(mut pair: Pair, clients: [ConnId; 3], servers: [ConnId; 3], mut free: Vec<u8>) -> Counters {
    pair.server_ctrl.set_blocked(false);
    let (mut at_server, mut at_client) = ([Vec::new(), Vec::new()], [Vec::new(), Vec::new()]);
    for _ in 0..2_000 {
        pair.step();
        for i in 0..2 {
            at_server[i].extend(read_all(&mut pair.server, servers[i]));
            at_client[i].extend(read_all(&mut pair.client, clients[i]));
        }
        free.extend(read_all(&mut pair.server, servers[2]));
    }
    assert_eq!((at_server, at_client, &free[..]), ([b"123".to_vec(), b"b".to_vec()], [b"held".to_vec(), b"held".to_vec()], &b"f"[..]));
    pair.server.stack_counters()
}

/// One IEEE 802.3 PAUSE frame stops a link for up to 3.36 ms at 10 Gb/s. A link that takes frames
/// again within 4 ms, or that the caller didn't look at in the meantime, costs no packet.
#[test]
fn packets_without_a_place_wait_for_a_link_that_moves_again() {
    for (drives, late) in [(3, 0), (0, 50 * MS), (3, 50 * MS)] {
        let (mut pair, clients, servers) = full_places();
        wait_with_full_places(&mut pair, drives);
        pair.now += late;
        let c = finish_full_places(pair, clients, servers, Vec::new());
        assert_eq!((c.retained_input, c.drops[DropReason::SocketBacklog]), (0, 0), "{drives} drives, then {late} us later");
    }
}

/// A buffer reclaimed is progress, too: the 4 ms start anew.
#[test]
fn packets_without_a_place_wait_for_a_link_that_still_reclaims_buffers() {
    let (mut pair, clients, servers) = full_places();
    pair.server_ctrl.lock().reclaims = 20;
    wait_with_full_places(&mut pair, 20 + 3);
    let c = finish_full_places(pair, clients, servers, Vec::new());
    assert_eq!((c.retained_input, c.drops[DropReason::SocketBacklog]), (0, 0));
}

/// So is a frame taken, whichever connection sent it: retained packets may wait for the last one.
#[test]
fn packets_without_a_place_wait_for_a_link_that_takes_a_frame_now_and_then() {
    for waiting in 0..8 {
        let mut pair = Pair::build(false, false, |_| {}, |c| c.retained_receive_packets = Some(1), |w| w, |w| w);
        let ends = [(); 8].map(|()| pair.connect_drained(true));
        pair.server_ctrl.set_blocked(true);
        for (_, server) in ends { write_ok(&mut pair.server, server, b"held"); }
        pair.server.drive_step(pair.now, BUDGET);
        for data in [b"1", b"2"] {
            write_ok(&mut pair.client, ends[waiting].0, data);
            pair.client.drive_step(pair.now, BUDGET);
        }
        let mut got = Vec::new();
        for ms in 0..40 {
            let (taken, takes_one) = (pair.to_client.len(), ms % 3 == 2);
            for _ in 0..if takes_one { 16 } else { 1 } {
                pair.server_ctrl.set_blocked(!takes_one || pair.to_client.len() != taken);
                pair.server.drive_step(pair.now, WorkBudget::new(32, 1, 32, 32));
            }
            got.extend(read_all(&mut pair.server, ends[waiting].1));
            pair.now += MS;
        }
        assert_eq!((&got[..], pair.server.stack_counters().drops[DropReason::SocketBacklog]), (&b"12"[..], 0), "connection {waiting}");
    }
}

/// A retained packet that goes with its aborted connection leaves its place to the next one. That is
/// nothing the link did, so the 4 ms go on.
#[test]
fn a_place_an_aborted_connection_leaves_is_taken_by_the_next_packet() {
    let mut pair = Pair::build(false, false, |_| {}, |c| c.retained_receive_packets = Some(2), |w| w, |w| w);
    let [(gone, gone_s), (kept, kept_s)] = [(); 2].map(|()| pair.connect_drained(true));
    pair.server_ctrl.set_blocked(true);
    for id in [gone_s, kept_s] { write_ok(&mut pair.server, id, b"held"); }
    pair.server.drive_step(pair.now, BUDGET);
    for (id, data) in [(gone, b"1"), (kept, b"2"), (kept, b"3"), (kept, b"4")] {
        write_ok(&mut pair.client, id, data);
        pair.client.drive_step(pair.now, BUDGET);
    }
    let drive = |pair: &mut Pair, times: usize| {
        for _ in 0..times { pair.now += MS; pair.server.drive_step(pair.now, BUDGET); }
        (pair.to_server.len(), pair.server.stack_counters().drops[DropReason::SocketBacklog])
    };
    assert_eq!(drive(&mut pair, 3), (2, 0));
    pair.server.abort(gone_s).unwrap();
    assert_eq!(drive(&mut pair, 1), (1, 0));
    assert_eq!(drive(&mut pair, 2), (0, 1));
    pair.server_ctrl.set_blocked(false);
    pair.steps(2_000);
    assert_eq!(read_all(&mut pair.server, kept_s), b"234");
}

/// Once its frame is out, all that is retained for a connection goes on in one drive.
#[test]
fn a_connection_gets_all_its_retained_packets_at_once() {
    let mut pair = Pair::build(false, false, |_| {}, |_| {}, |w| w, |w| w);
    let (client, server) = pair.connect_drained(true);
    pair.server_ctrl.set_blocked(true);
    write_ok(&mut pair.server, server, b"held");
    pair.server.drive_step(pair.now, BUDGET);
    for data in [b"1", b"2", b"3", b"4"] { write_ok(&mut pair.client, client, data); pair.client.drive_step(pair.now, BUDGET); }
    pair.server.drive_step(pair.now, BUDGET);
    assert_eq!(pair.server.stack_counters().retained_input, 4);
    pair.server_ctrl.set_blocked(false);
    pair.server.drive_step(pair.now, WorkBudget::new(0, 32, 32, 32));
    pair.server.drive_step(pair.now, BUDGET);
    assert_eq!((read_all(&mut pair.server, server), pair.server.stack_counters().retained_input), (b"1234".to_vec(), 0));
}

/// Three packets are retained for each of three connections, and the link still blocks one of these.
/// The other two take turns, so that none waits until all packets of the other one are through. The
/// blocked one is tried once in a drive: with a budget of 7 the other six packets go on.
#[test]
fn connections_with_retained_packets_take_turns_beside_a_blocked_one() {
    for (receive, each) in [(3, "1"), (5, "12"), (7, "123")] {
        let mut pair = Pair::build(false, false, |_| {}, |c| c.retained_receive_packets = Some(16), |w| w, |w| w);
        let ends = [(); 3].map(|()| pair.connect_drained(true));
        pair.server_ctrl.set_blocked(true);
        for (_, server) in ends { write_ok(&mut pair.server, server, b"held"); }
        pair.server.drive_step(pair.now, BUDGET);
        for data in [b"1", b"2", b"3"] {
            for (client, _) in ends { write_ok(&mut pair.client, client, data); pair.client.drive_step(pair.now, BUDGET); }
        }
        pair.server.drive_step(pair.now, BUDGET);
        assert_eq!(pair.server.stack_counters().retained_input, 9);
        // Two of the three frames go out.
        pair.server_ctrl.set_blocked(false);
        pair.server.drive_step(pair.now, WorkBudget::new(0, 2, 32, 32));
        pair.server_ctrl.set_blocked(true);
        assert_eq!(pair.to_client.len(), 2);

        pair.server.drive_step(pair.now, WorkBudget::new(receive, 0, 32, 32));
        let mut got = ends.map(|(_, server)| String::from_utf8(read_all(&mut pair.server, server)).unwrap());
        got.sort();
        assert_eq!(got, ["", each, each], "a budget of {receive}");
    }
}

/// A bulk transfer to a server whose link takes nothing for 300 us in every millisecond, so that far
/// more segments are retained than a drive may receive. Hosts that answer no ARP have a packet
/// retained all the time. Their tries in vain may not use up the turns of the transfer: segments
/// received while older ones stay retained would look like a loss to the sender.
#[test]
fn retained_packets_are_not_overtaken_beside_a_host_that_answers_no_arp() {
    for silent in [0, 1, 5] {
        let ([ip_s, ip_p], [mac_s, mac_p]) = ([1, 2].map(|i| Ipv4Addr::new(10, 0, 0, i)), [1, 2].map(|i| [2, 0, 0, 0, 0, i]));
        let station = |ip, mac, other| {
            let mut c = eth_arp_config(ip, mac, None);
            (c.tcp.max_connections, c.neighbor_entries, c.retained_receive_packets) = (16, 16, Some(5_000));
            (c.tcp.connection.receive_capacity, c.tcp.connection.send_capacity) = (1 << 20, 1 << 20);
            c.static_neighbors = vec![other];
            Station::build(PacketLayer::Ethernet, |w| Network::new(c, w, [ip.octets()[3]; 32], 0)).unwrap()
        };
        let (mut server, mut peer) = (station(ip_s, mac_s, (ip_p, mac_p)), station(ip_p, mac_p, (ip_s, mac_s)));
        let listener = server.network.listen(80, 8).unwrap();
        let client = peer.network.connect(SocketAddr::new(ip_s.into(), 80)).unwrap();
        // The first SYN of each opens a connection, whose SYN-ACK is held. The second one is retained.
        for now in [1, 2] {
            for i in 0..silent {
                let from = Ipv4Addr::new(10, 0, 0, 100 + i);
                server.incoming.push(eth_frame(mac_s, [2, 0, 0, 0, 1, i], 0x0800, &tcp_packet(from.into(), ip_s.into(), 5_000, 80, 1, 0, SYN, &[])));
            }
            server.step(now);
        }
        server.sent();
        assert_eq!(server.network.stack_counters().retained_input, usize::from(silent));

        // 50 us from one end to the other.
        let mut under_way = std::collections::VecDeque::new();
        let data = pattern(8 << 20);
        let (mut now, mut id, mut sent, mut got, mut most) = (0, None, 0, Vec::new(), 0);
        while got.len() < data.len() {
            now += 10;
            assert!(now < SECOND, "{silent} silent hosts: {} octets", got.len());
            server.ctrl.set_blocked(id.is_some() && now % MS < 300);
            under_way.push_back((peer.sent(), server.sent()));
            if under_way.len() > 5 {
                let (to_server, to_peer) = under_way.pop_front().unwrap();
                server.deliver(&to_server);
                peer.deliver(&to_peer.into_iter().filter(|f| f[..6] == mac_p).collect::<Vec<_>>());
            }
            if id.is_some() { sent += write_all(&mut peer.network, client, &data[sent..]); }
            peer.step(now);
            server.step(now);
            most = most.max(server.network.stack_counters().retained_input);
            match id {
                None => id = server.network.accept(listener).ok(),
                Some(id) => got.extend(read_all(&mut server.network, id)),
            }
        }
        assert!(got == data, "{silent} silent hosts");
        assert!(most > 5 * BUDGET.receive, "{most} retained at most");
        assert_eq!(peer.network.transport_info(client).unwrap().total_retrans, 0, "{silent} silent hosts");
        assert_eq!(server.network.stack_counters().drops[DropReason::SocketBacklog], 0);
    }
}

/// With a receive budget of 1 and drives 5 ms apart, the link stands still before every blocked
/// connection had its turn. One of them isn't blocked any more: its new packet may not overtake the
/// retained one.
#[test]
fn a_new_packet_does_not_overtake_a_retained_one_once_the_link_stands_still() {
    let mut pair = Pair::build(false, false, |_| {}, |c| c.retained_receive_packets = Some(16), |w| w, |w| w);
    let ends = [(); 8].map(|()| pair.connect_drained(true));
    pair.server_ctrl.set_blocked(true);
    for (_, server) in ends { write_ok(&mut pair.server, server, b"held"); }
    pair.server.drive_step(pair.now, BUDGET);
    for (client, _) in ends.into_iter().rev() {
        write_ok(&mut pair.client, client, b"1");
        pair.client.drive_step(pair.now, BUDGET);
    }
    pair.server.drive_step(pair.now, BUDGET);
    assert_eq!((pair.to_server.len(), pair.server.stack_counters().retained_input), (0, 8));

    pair.server_ctrl.set_blocked(false);
    pair.server.drive_step(pair.now, WorkBudget::new(0, 1, 32, 32));
    pair.server_ctrl.set_blocked(true);
    let port = tcp_ports(&pair.to_client.pop().unwrap()).1;
    assert!(pair.to_client.is_empty());
    let (client, server) = ends.into_iter().find(|e| pair.client.connection_info(e.0).unwrap().local.port() == port).unwrap();
    write_ok(&mut pair.client, client, b"2");
    pair.client.drive_step(pair.now, BUDGET);
    let mut got = Vec::new();
    for _ in 0..20 {
        if pair.to_server.is_empty() { break; }
        pair.now += 5 * MS;
        pair.server.drive_step(pair.now, WorkBudget::new(1, 32, 32, 32));
        got.extend(read_all(&mut pair.server, server));
    }
    assert_eq!((pair.to_server.len(), &got[..]), (0, &b"1"[..]));
}

/// Once the link has got nothing done for 4 ms the network receives again: the connection that isn't
/// blocked is served, and what finds no place is dropped, counted and sent again.
#[test]
fn packets_without_a_place_are_dropped_once_the_link_stands_still() {
    let (mut pair, clients, servers) = full_places();
    wait_with_full_places(&mut pair, 4);
    pair.now += MS;
    let report = pair.server.drive(pair.now, BUDGET).unwrap();
    let c = pair.server.stack_counters();
    assert_eq!((report.received, report.discarded, pair.to_server.len(), c.retained_input), (3, 2, 0, 2));
    assert_eq!(c.drops[DropReason::SocketBacklog], 2);
    let free = read_all(&mut pair.server, servers[2]);
    assert_eq!(free, b"f");
    assert_eq!(finish_full_places(pair, clients, servers, free).retained_input, 0);
}

/// A link of `limit` packets each way that only the receiver empties, as a local socket.
struct ShortLink { wire: Wire, limit: usize }
impl PacketIo for ShortLink {
    fn layer(&self) -> PacketLayer { self.wire.layer() }
    fn max_packet_len(&self) -> Option<usize> { self.wire.max_packet_len() }
    fn receive(&mut self, out: &mut [u8]) -> std::io::Result<Option<usize>> { self.wire.receive(out) }
    fn transmit(&mut self, packet: &[u8]) -> std::io::Result<TxOutcome> {
        if self.wire.outgoing().len() >= self.limit { return Ok(TxOutcome::WouldBlock); }
        self.wire.transmit(packet)
    }
}

/// Hosts on the link that answer no ARP: the SYN-ACK for each is held, and its SYNs that come again
/// are retained. Nothing the link does helps these packets. So they may neither stop the input of
/// others nor cost them a packet, whether the link is idle in between or always has a frame of another
/// connection to send, as in the first case without such hosts. There the places are enough for what is
/// retained because of the link. One silent host takes every place; trying the packets of 40 again
/// would use up a receive budget of 32. With a single place reception needs it again for each SYN.
#[test]
fn hosts_that_answer_no_arp_do_not_stop_reception() {
    for (silent, places, busy) in [(0, 200, true), (1, 200, false), (1, 200, true), (1, 20, false), (1, 1, false), (40, 1_000, false), (40, 1_000, true)] {
        let ([ip_s, ip_p], [mac_s, mac_p, mac_x]) = ([1, 2].map(|i| Ipv4Addr::new(10, 0, 0, i)), [1, 2, 9].map(|i| [2, 0, 0, 0, 0, i]));
        let config = |ip, mac, other| {
            let mut c = eth_arp_config(ip, mac, None);
            (c.tcp.max_connections, c.neighbor_entries, c.retained_receive_packets) = (64, 64, Some(places));
            c.static_neighbors = vec![other];
            c
        };
        let (to_server, to_peer) = (Queue::default(), Queue::default());
        // The peer empties the link once a millisecond.
        let link = ShortLink { wire: Wire::ethernet(to_server.clone(), to_peer.clone()), limit: 2 };
        let mut server = Network::new(config(ip_s, mac_s, (ip_p, mac_p)), link, [1; 32], 0).unwrap();
        let mut peer = Network::new(config(ip_p, mac_p, (ip_s, mac_s)), Wire::ethernet(to_peer, to_server.clone()), [2; 32], 0).unwrap();
        server.set_drop_feed(10_000).unwrap();
        let listener = server.listen(80, 64).unwrap();
        let mut now = 0;
        let ends = [(); 6].map(|()| {
            let client = peer.connect(SocketAddr::new(ip_s.into(), 80)).unwrap();
            loop {
                now += MS;
                peer.drive_step(now, BUDGET);
                server.drive_step(now, BUDGET);
                if let Ok(id) = server.accept(listener) { break (client, id); }
                assert!(now < SECOND);
            }
        });
        for (client, id) in ends { peer.set_nodelay(client, true).unwrap(); server.set_nodelay(id, true).unwrap(); }
        let syn = |i: usize| if silent != 0 {
            let from = Ipv4Addr::new(10, 0, 0, 100 + (i % silent) as u8);
            to_server.push(eth_frame(mac_s, mac_x, 0x0800, &tcp_packet(from.into(), ip_s.into(), 5_000, 80, 1, 0, SYN, &[])));
        };
        for i in 0..400 { syn(i); }

        let what = format!("{silent} silent hosts, busy {busy}");
        let (mut asked, mut got, mut most, mut always_pending) = ([0; 6], [0; 6], 0, true);
        for ms in 0..400 {
            now += MS;
            syn(ms);
            if ms < 200 && ms % 20 == 0 { for i in 0..6 { write_ok(&mut peer, ends[i].0, b"r"); asked[i] += 1; } }
            // The last connection sends nothing of its own.
            if ms < 200 { for end in &ends[..if busy { 5 } else { 1 }] { write_ok(&mut server, end.1, b"x"); } }
            peer.drive_step(now, BUDGET);
            for end in ends { read_all(&mut peer, end.0); }
            // Three drives while the link takes at most two frames.
            for _ in 0..3 {
                let report = server.drive(now, BUDGET).unwrap();
                always_pending &= report.tx_blocked || ms >= 200;
                most = most.max(server.stack_counters().retained_input);
            }
            for i in 0..6 { got[i] += read_all(&mut server, ends[i].1).len(); }
            if ms % 20 == 10 { assert_eq!(got[5], asked[5], "{what}: input waits at {ms} ms"); }
        }
        assert_eq!((got, busy && !always_pending), (asked, false), "{what}");
        let (least, places_ran_out) = match silent { 0 => (0, false), 1 => (places, true), _ => (100, false) };
        assert!(most >= least, "{what}: {most} retained at most");
        assert!(silent != 0 || (1..places).contains(&most), "{what}: {most} retained at most");
        let mut dropped = 0;
        server.drain_drop_events(|event| if event.reason == DropReason::SocketBacklog {
            let DropSubject::Transport { source, .. } = event.subject else { panic!("{what}: {event:?}") };
            assert_ne!(source.ip(), IpAddr::V4(ip_p), "{what}");
            dropped += 1;
        });
        assert_eq!((dropped != 0, dropped), (places_ran_out, server.stack_counters().drops[DropReason::SocketBacklog]), "{what}");
    }
}

/// The server has lost a host's address and holds a retransmission for it when the host sends 10 full
/// segments, and then the answer to the ARP request. The segments are retained until it is read. With
/// one place left they all stay. With all places taken the oldest makes room, also when the last ones
/// come after 4 ms without anything to send. Its sender repeats it at once, as the later ones arrive.
#[test]
fn packets_that_wait_for_a_lost_address_keep_their_places() {
    for (places, wait, dropped) in [(11, 0, 0), (10, 0, 1), (9, 5, 2)] {
        let ([ip_s, ip_h], [mac_s, mac_h]) = ([1, 2].map(|i| Ipv4Addr::new(10, 0, 0, i)), [1, 2].map(|i| [2, 0, 0, 0, 0, i]));
        let station = |ip, mac, known: Option<_>| {
            let mut c = eth_arp_config(ip, mac, None);
            c.retained_receive_packets = Some(places);
            c.tcp.connection.receive_capacity = 65_536;
            c.tcp.connection.send_capacity = 65_536;
            c.static_neighbors.extend(known);
            Station::build(PacketLayer::Ethernet, |w| Network::new(c, w, [ip.octets()[3]; 32], 0)).unwrap()
        };
        let (mut server, mut host) = (station(ip_s, mac_s, None), station(ip_h, mac_h, Some((ip_s, mac_s))));
        let listener = server.network.listen(80, 4).unwrap();
        let client = host.network.connect(SocketAddr::new(ip_s.into(), 80)).unwrap();
        let mut now = 0;
        let id = loop {
            now += MS;
            host.step(now);
            server.deliver(&host.sent());
            server.step(now);
            host.deliver(&server.sent());
            if let Ok(id) = server.network.accept(listener) { break id; }
            assert!(now < SECOND);
        };
        for _ in 0..2 { now += MS; host.step(now); server.deliver(&host.sent()); server.step(now); host.deliver(&server.sent()); }

        // Nothing arrives at the host any more, until the server asks everyone for its address.
        write_ok(&mut server.network, id, b"a");
        let mut frames = Vec::new();
        while !arps(&frames).iter().any(|(to, _)| *to == ntcp_ethernet::BROADCAST) {
            now += 10 * MS;
            assert!(now < 200 * SECOND, "the address is not lost");
            server.step(now);
            frames = server.sent();
        }
        let data = pattern(10 * 1_448);
        assert_eq!(write_ok(&mut host.network, client, &data), data.len());
        host.step(now);
        let segments = host.sent();
        assert_eq!(segments.len(), 10);
        server.deliver(&segments[..1]);
        for _ in 0..wait { now += MS; server.step(now); }
        server.deliver(&segments[1..]);
        for _ in 0..3 { now += 20; server.step(now); }
        let drops = |server: &Station| server.network.stack_counters().drops[DropReason::SocketBacklog];
        assert_eq!((server.network.stack_counters().retained_input, drops(&server)), (10 - dropped, dropped as u64));

        server.incoming.push(arp_frame(mac_s, &arp_reply(mac_h, ip_h, mac_s, ip_s)));
        let (mut got, answered) = (Vec::new(), now);
        while got.len() < data.len() {
            now += 20;
            assert!(now < answered + 10 * MS, "{places} places: {} octets", got.len());
            server.step(now);
            host.deliver(&server.sent());
            host.step(now);
            server.deliver(&host.sent());
            got.extend(read_all(&mut server.network, id));
        }
        assert!(got == data);
        assert_eq!(drops(&server), dropped as u64);
    }
}

/// The 4 ms are time on the caller's clock, whatever its unit, and end with the last drive that offered
/// the blocked frame: one that only receives has seen nothing of the link.
#[test]
fn packets_without_a_place_wait_for_drives_that_offer_frames() {
    for unit in [1, 1_000] {
        let config = |c: &mut NetworkConfig| {
            c.retained_receive_packets = Some(1);
            c.tcp.connection.timebase.units_per_second = SECOND * unit;
        };
        let mut pair = Pair::build(false, false, config, config, |w| w, |w| w);
        pair.step_us = MS * unit;
        let (client, server) = pair.connect_drained(true);
        pair.server_ctrl.set_blocked(true);
        write_ok(&mut pair.server, server, b"held");
        pair.server.drive_step(pair.now, BUDGET);
        for data in [b"1", b"2"] { write_ok(&mut pair.client, client, data); pair.client.drive_step(pair.now, BUDGET); }
        pair.server.drive_step(pair.now, BUDGET);
        let only_receive = WorkBudget::new(32, 0, 32, 32);
        let mut dropped = Vec::new();
        for budget in [&[BUDGET; 2][..], &[only_receive; 10], &[BUDGET; 2]].concat() {
            pair.now += MS * unit;
            pair.server.drive_step(pair.now, budget);
            dropped.push(pair.server.stack_counters().drops[DropReason::SocketBacklog]);
        }
        assert_eq!((dropped, pair.to_server.len()), ([vec![0; 13], vec![1]].concat(), 0), "{unit} units a microsecond");
    }
}

/// `count` connections send `len` octets each way over a full link. Only receiving more makes room
/// on the other end's link, so an end that stopped would stop the other one for good. Returns the
/// packets each end dropped for want of a place.
fn exchange_over_a_full_link(count: usize, places: Option<usize>, len: usize, limit: usize) -> [u64; 2] {
    let ips: [IpAddr; 2] = [[10, 75, 0, 1].into(), [10, 75, 0, 2].into()];
    let (a, b) = Wire::ip_pair();
    let mut now = 0;
    let mut ends = [(a, 0), (b, 1)].map(|(wire, i)| {
        let mut c = base_config(ips[i]);
        (c.tcp.max_connections, c.retained_receive_packets) = (count, places);
        Network::new(c, ShortLink { wire, limit }, [i as u8 + 1; 32], now).unwrap()
    });
    let listener = ends[1].listen(PORT, count).unwrap();
    let mut ids = [Vec::new(), Vec::new()];
    for _ in 0..count {
        ids[0].push(ends[0].connect(SocketAddr::new(ips[1], PORT)).unwrap());
        while ids[1].len() < ids[0].len() {
            now += MS;
            assert!(now < 10 * SECOND, "handshakes did not finish");
            for end in &mut ends { end.drive_step(now, BUDGET); }
            ids[1].extend(ends[1].accept(listener));
        }
    }
    let data = pattern(len);
    let mut sent = [vec![0; count], vec![0; count]];
    let mut got = [vec![Vec::new(); count], vec![Vec::new(); count]];
    let end = now + 60 * SECOND;
    while got.iter().flatten().any(|g| g.len() < len) {
        now += MS;
        assert!(now < end, "{count} connections stopped at {:?}", got.map(|g| g.iter().map(Vec::len).sum::<usize>()));
        for i in 0..2 {
            for (c, &id) in ids[i].iter().enumerate() { sent[i][c] += write_all(&mut ends[i], id, &data[sent[i][c]..]); }
            ends[i].drive_step(now, BUDGET);
            for (c, &id) in ids[i].iter().enumerate() { got[i][c].extend(read_all(&mut ends[i], id)); }
        }
    }
    assert!(got.iter().flatten().all(|g| *g == data));
    ends.map(|end| end.stack_counters().drops[DropReason::SocketBacklog])
}

/// Both ends hold all the packets they have places for.
#[test]
fn two_ends_of_a_full_link_without_a_free_place_do_not_stop_each_other() {
    let dropped = exchange_over_a_full_link(1, None, 200_000, 4);
    assert!(dropped.iter().all(|&n| n != 0), "the places never ran out: {dropped:?}");
}

/// Places are left, but trying the packets of 40 blocked connections again uses up a receive budget
/// of 32.
#[test]
fn two_ends_of_a_full_link_with_more_blocked_connections_than_budget_do_not_stop_each_other() {
    assert_eq!((exchange_over_a_full_link(40, Some(4_000), 60_000, 4), BUDGET.receive), ([0, 0], 32));
}

#[test]
fn tx_timestamp_capacity_staged_drain_close_retention_and_hw_rejection() {
    let (mut pair, client, _) = make_pair(false, false);
    let hw = WriteOptions { timestamps: TxTimestampRequest { hardware_transmit: true, ..Default::default() } };
    let before = pair.client.send_progress(client).unwrap();
    assert!(matches!(pair.client.try_write(client, b"hw", hw), Err(Error::Unsupported(_))) && pair.client.send_progress(client).unwrap() == before && !pair.client.timestamp_capabilities().hardware_transmit);

    let opts = WriteOptions { timestamps: TxTimestampRequest { cookie: 41, scheduled: true, acknowledged: true, ..Default::default() } };
    pair.client.write_whole(client, b"one", opts);
    pair.client.write_whole(client, b"two", opts);
    let before = pair.client.send_progress(client).unwrap();
    assert!(matches!(pair.client.try_write(client, b"three", opts), Err(Error::WouldBlock(BlockReason::TimestampCapacity))) && pair.client.send_progress(client).unwrap() == before);
    pair.steps(100);
    assert!(pair.client.drain_timestamps(&mut []).more && matches!(pair.client.try_write(client, b"three", opts), Err(Error::WouldBlock(BlockReason::TimestampCapacity))));
    let events = drain_timestamps(&mut pair.client, client);
    assert_eq!((events.len(), events.iter().filter(|e| e.observation.stage == TxTimestampStage::Acknowledged).count()), (4, 2));
    assert!(events.iter().all(|e| e.observation.cookie == 41 && matches!(e.observation.outcome, TxTimestampOutcome::Recorded { .. })) && pair.client.try_write(client, b"three", opts).is_ok());

    let (mut pair, client, _) = make_pair(false, false);
    pair.client.write_whole(client, b"tracked", opts);
    pair.steps(100);
    assert!(pair.client.drain_timestamps(&mut []).more);
    pair.client.abort(client).unwrap();
    for _ in 0..100 { pair.step_draining(); }
    pair.now += pair.client.config().tcp.connection.time_wait_us;
    for _ in 0..10 { pair.step_draining(); }
    assert!(pair.client.connection_info(client).unwrap().application_closed);
    let mut out = [TimestampEvent { connection: client, observation: TxTimestampEvent { cookie: 0, target: 0, stage: TxTimestampStage::Scheduled, source: TxTimestampSource::Software, outcome: TxTimestampOutcome::Cancelled } }; 1];
    assert_eq!(pair.client.drain_timestamps(&mut out), DrainReport { written: 1, more: true });
    assert_eq!((out[0].connection, out[0].observation.cookie), (client, 41));
    pair.step();
    assert!(pair.client.connection_info(client).is_ok() && pair.client.drain_timestamps(&mut out) == DrainReport { written: 1, more: false });
    for _ in 0..10 { pair.step(); if matches!(pair.client.connection_info(client), Err(Error::InvalidHandle)) { break; } }
    assert!(matches!(pair.client.connection_info(client), Err(Error::InvalidHandle)));
}

#[test]
fn drive_error_contracts_uncertain_submit_and_ambiguous_jump() {
    let (mut pair, client, _) = make_pair(false, false);
    write_ok(&mut pair.client, client, b"pending");
    let calls = pair.client_ctrl.lock().tx_calls;
    let rep = pair.client.drive(pair.now, WorkBudget::new(0, 0, 0, 0)).unwrap();
    assert_eq!((rep.received, rep.transmitted, pair.client_ctrl.lock().tx_calls), (0, 0, calls));
    assert!(matches!(pair.client.drive(pair.now - 1, BUDGET), Err(Error::TimeWentBackwards)) && pair.client_ctrl.lock().tx_calls == calls);

    let opts = WriteOptions { timestamps: TxTimestampRequest { cookie: 99, scheduled: true, acknowledged: true, ..Default::default() } };
    pair.client.write_whole(client, b"uncertain", opts);
    pair.client_ctrl.set_tx_mode(TxMode::FailAfterSubmit);
    assert!(matches!(pair.client.drive(pair.now, BUDGET), Err(Error::Backend(_))));
    let calls = pair.client_ctrl.lock().tx_calls;
    assert!(pair.client.is_stopped() && pair.client.failure().is_some() && matches!(pair.client.drive(pair.now + 1, BUDGET), Err(Error::Stopped)));
    assert!(matches!(pair.client.try_write(client, b"retry", WriteOptions::default()), Err(Error::Stopped)) && pair.client_ctrl.lock().tx_calls == calls);
    let ts = drain_timestamps(&mut pair.client, client);
    assert!(drain_events(&mut pair.client).contains(&Event::NetworkStopped) && ts.len() == 2 && ts.iter().any(|e| e.observation.outcome == TxTimestampOutcome::Cancelled));

    let (mut pair, _, _) = make_pair(false, false);
    let jump = pair.now + (pair.client.config().tcp.connection.timebase.units_per_second / 1000) * (1 << 32);
    assert!(matches!(pair.client.drive(jump, BUDGET), Err(Error::Tcp(ntcp::EndpointError::Connection(ntcp::Error::AmbiguousTimeJump)))));
    assert!(pair.client.is_stopped() && matches!(pair.client.drive(jump, BUDGET), Err(Error::Stopped)));
}

#[test]
fn write_shutdown_half_close_idempotency_and_shared_payload_admission() {
    let (mut pair, client, server) = make_pair(false, false);
    write_ok(&mut pair.client, client, b"request");
    pair.client.shutdown_write(client).unwrap();
    pair.client.shutdown_write(client).unwrap();
    let (mut req, mut eof, mut out) = (Vec::new(), false, [0; 128]);
    for _ in 0..100 {
        pair.step();
        match pair.server.try_read(server, &mut out) {
            Ok(ReadOutcome::Data { len, .. }) => req.extend_from_slice(&out[..len]),
            Ok(ReadOutcome::Eof) => { eof = true; break; }
            Err(e) if e.is_would_block() => {}
            other => panic!("read: {other:?}"),
        }
    }
    assert!(eof && req == b"request");
    pair.client.shutdown_write(client).unwrap();
    write_ok(&mut pair.server, server, b"response");
    let mut resp = Vec::new();
    for _ in 0..100 { pair.step(); resp.extend(read_all(&mut pair.client, client)); if resp.len() == 8 { break; } }
    assert_eq!(resp, b"response");

    let (mut pair, client, server) = make_pair(false, false);
    let (released, orig) = (Arc::new(AtomicUsize::new(0)), pattern(1024));
    let cb = released.clone();
    let mut payload = Payload::from_vec(orig.clone()).with_release(move || { cb.fetch_add(1, Ordering::SeqCst); });
    let r = pair.client.try_write_shared(client, &mut payload).unwrap();
    assert!(r.accepted > 0 && r.accepted < orig.len() && payload.as_slice() == &orig[r.accepted..]);
    drop(payload);
    assert_eq!(released.load(Ordering::SeqCst), 0);
    let mut got = Vec::new();
    for _ in 0..100 { pair.step(); got.extend(read_all(&mut pair.server, server)); if released.load(Ordering::SeqCst) == 1 { break; } }
    assert_eq!((got, released.load(Ordering::SeqCst)), (orig[..r.accepted].to_vec(), 1));

    let (mut pair, client, _) = make_pair_addrs([10, 73, 0, 1].into(), [10, 73, 0, 2].into(), false, 4096);
    let (max, base) = (ntcp::Endpoint::MAX_SHARED_SEGMENTS, Payload::from_vec(vec![3; 2 * ntcp::Endpoint::MAX_SHARED_SEGMENTS + 2]));
    for n in 0..max { assert_eq!(pair.client.try_write_shared(client, &mut base.slice(2 * n..2 * n + 1).unwrap()).unwrap().accepted, 1); }
    assert!(matches!(pair.client.try_write_shared(client, &mut base.slice(2 * max..2 * max + 1).unwrap()), Err(Error::WouldBlock(BlockReason::SendBuffer))));
    assert_eq!(pair.client.try_write_shared(client, &mut base.slice(2 * max - 1..2 * max).unwrap()).unwrap().accepted, 1);
}

#[test]
fn shared_segment_limit_wakes_once_and_does_not_spin() {
    let (mut pair, client, server) = make_pair_addrs([10, 73, 0, 1].into(), [10, 73, 0, 2].into(), false, 4096);
    drain_events(&mut pair.client);
    let (max, base) = (ntcp::Endpoint::MAX_SHARED_SEGMENTS, Payload::from_vec(vec![3; 2 * ntcp::Endpoint::MAX_SHARED_SEGMENTS + 4]));
    for n in 0..max {
        assert_eq!(pair.client.try_write_shared(client, &mut base.slice(2 * n..2 * n + 1).unwrap()).unwrap().accepted, 1);
    }
    let mut extra = base.slice(2 * max..2 * max + 1).unwrap();
    assert!(matches!(pair.client.try_write_shared(client, &mut extra), Err(Error::WouldBlock(BlockReason::SendBuffer))));
    for _ in 0..8 {
        pair.now += pair.step_us;
        pair.client.drive_step(pair.now, BUDGET);
        assert!(drain_events(&mut pair.client).is_empty());
    }
    let mut writable = 0;
    for _ in 0..100 {
        pair.step();
        let _ = read_all(&mut pair.server, server);
        writable += count_event(&drain_events(&mut pair.client), Event::Writable(client));
        if writable != 0 { break; }
    }
    assert_eq!(writable, 1);
    for _ in 0..4 {
        pair.step();
        assert_eq!(count_event(&drain_events(&mut pair.client), Event::Writable(client)), 0);
    }
    assert_eq!(pair.client.try_write_shared(client, &mut extra).unwrap().accepted, 1);
}

#[test]
fn scalar_read_and_rx_hardware_clock_metadata() {
    let (mut pair, client, server) = make_pair(false, false);
    let mut out = [0; 32];
    assert!(matches!(pair.server.try_read_len(server, &mut out), Err(Error::WouldBlock(BlockReason::Receive))));
    assert!(matches!(pair.server.try_read_len(client, &mut []), Err(Error::InvalidHandle)));
    let clock = ClockDescriptor { domain: ClockDomain::Device(17), unit: TimestampUnit::RawTicks { identity: 23 } };
    pair.server_ctrl.lock().rx_hw_clock = Some(clock);
    write_ok(&mut pair.client, client, b"abcd");
    pair.client.shutdown_write(client).unwrap();
    pair.steps(2);
    assert!(drain_events(&mut pair.server).contains(&Event::Readable(server)));
    assert!(pair.server.try_read_len(server, &mut []).unwrap() == 0 && drain_events(&mut pair.server).is_empty());
    assert_eq!((pair.server.try_read_len(server, &mut out[..1]).unwrap(), out[0]), (1, b'a'));
    assert!(drain_events(&mut pair.server).contains(&Event::Readable(server)));
    let ReadOutcome::Data { len, range, last_byte_timestamps: Some(stamp) } = pair.server.try_read(server, &mut out[..1]).unwrap() else { panic!("stamped") };
    assert_eq!((len, out[0], range.start, range.end, stamp.start, stamp.end, pair.server.backend_clock(stamp.timestamps.hardware.unwrap().clock)), (1, b'b', 1, 2, 1, 2, Some(clock)));
    assert_eq!((pair.server.try_read_len(server, &mut out).unwrap(), &out[..2], pair.server.rx_timestamp_status(server).unwrap().retained_ranges), (2, &b"cd"[..], 0));
    assert!(drain_events(&mut pair.server).contains(&Event::Readable(server)));
    assert_eq!((pair.server.try_read_len(server, &mut out).unwrap(), pair.server.try_read(server, &mut out).unwrap()), (0, ReadOutcome::Eof));

    let (mut pair, client, server) = make_pair(false, false);
    pair.client.set_nodelay(client, true).unwrap();
    for (data, hw) in [(b"abc", Some(clock)), (b"def", Some(clock)), (b"ghi", None)] {
        pair.server_ctrl.lock().rx_hw_clock = hw;
        assert_eq!(write_ok(&mut pair.client, client, data), data.len());
        pair.step();
    }
    let mut ranges = [stamp; 2];
    let (_, count) = pair.server.try_read_with_rx_ranges(server, &mut out[..1], &mut ranges[..1]).unwrap();
    assert_eq!((out[0], count, ranges[0].start, ranges[0].end), (b'a', 1, 0, 1));
    assert!(matches!(pair.server.try_read_with_rx_ranges(server, &mut out[..4], &mut ranges[..1]), Err(Error::Capacity)));
    let (read, count) = pair.server.try_read_with_rx_ranges(server, &mut out[..4], &mut ranges).unwrap();
    let ReadOutcome::Data { len, range, last_byte_timestamps: Some(last) } = read else { panic!("stamped") };
    assert_eq!((len, &out[..len], range, count), (4, &b"bcde"[..], TxStreamRange { start: 1, end: 5 }, 2));
    assert_eq!(ranges.map(|r| (r.start, r.end)), [(1, 3), (3, 5)]);
    let tick_at_end = |spans: &[RxReadTimestamps], end: u64| {
        spans.iter().find(|r| (r.start..r.end).contains(&(end - 1))).and_then(|r| r.timestamps.hardware).map(|hw| hw.value)
    };
    assert_eq!((tick_at_end(&ranges[..count], 3), tick_at_end(&ranges[..count], 4)), (Some(1), Some(2)));
    assert_eq!(last.timestamps, ranges[1].timestamps);

    let (read, count) = pair.server.try_read_with_rx_ranges(server, &mut out, &mut ranges).unwrap();
    let ReadOutcome::Data { len, range, last_byte_timestamps: Some(last) } = read else { panic!("data") };
    assert_eq!((len, &out[..len], range, count), (4, &b"fghi"[..], TxStreamRange { start: 5, end: 9 }, 1));
    assert_eq!((ranges[0].start, ranges[0].end, tick_at_end(&ranges[..count], 6)), (5, 6, Some(2)));
    assert_eq!((tick_at_end(&ranges[..count], 7), last.timestamps.hardware), (None, None));

    let (mut pair, client, server) = make_pair(false, false);
    pair.client.set_nodelay(client, true).unwrap();
    for epoch in 0..3 {
        let desc = ClockDescriptor { domain: ClockDomain::Device(17), unit: TimestampUnit::RawTicks { identity: 23 + epoch } };
        pair.server_ctrl.lock().rx_hw_clock = Some(desc);
        write_ok(&mut pair.client, client, b"data");
        let (len, range, meta) = (0..100).find_map(|_| { pair.step(); if let Ok(ReadOutcome::Data { len, range, last_byte_timestamps }) = pair.server.try_read(server, &mut out) { Some((len, range, last_byte_timestamps)) } else { None } }).unwrap();
        assert_eq!((len, &out[..len], range), (4, &b"data"[..], TxStreamRange { start: epoch * 4, end: epoch * 4 + 4 }));
        let hw = meta.and_then(|m| m.timestamps.hardware);
        if epoch < 2 { assert_eq!(pair.server.backend_clock(hw.unwrap().clock), Some(desc)); } else { assert!(hw.is_none() && pair.server.stack_counters().timestamp_metadata_lost > 0); }
    }
}

#[test]
fn lifecycle_handles_scheduling_link_local_and_listener_events() {
    let (mut pair, old, _) = make_pair(false, false);
    drain_events(&mut pair.client); drain_events(&mut pair.server);
    pair.client.abort(old).unwrap();
    for _ in 0..100 { pair.step_draining(); if matches!(pair.client.connection_info(old), Err(Error::InvalidHandle)) { break; } }
    assert!(matches!(pair.client.connection_info(old), Err(Error::InvalidHandle)));
    let next = pair.client.connect(pair.server_addr).unwrap();
    assert!(next != old && matches!(pair.client.try_write(old, b"stale", WriteOptions::default()), Err(Error::InvalidHandle)));
    let _ = pair.accept();
    assert_eq!(pair.client.connection_info(next).unwrap().state, State::Established);

    let (mut pair, c0, _) = make_pair(false, false);
    drain_events(&mut pair.server);
    let conns = [c0, pair.client.connect(pair.server_addr).unwrap(), pair.client.connect(pair.server_addr).unwrap()];
    pair.steps(10);
    for expected in [1, 1, 0] {
        assert_eq!(count_event(&drain_events(&mut pair.server), Event::Acceptable(pair.listener)), expected);
        if expected > 0 { pair.server.accept(pair.listener).unwrap(); }
    }
    assert!(pair.server.accept(pair.listener).unwrap_err().is_would_block());
    let (busy, idle) = conns.split_last().unwrap();
    for &id in idle { pair.client.set_nodelay(id, true).unwrap(); }
    write_ok(&mut pair.client, *busy, b"hello");
    assert_eq!(pair.client.drive(pair.now + 1, BUDGET).unwrap().transmitted, 1);

    let (mut pair, client, server) = make_pair(false, false);
    drain_events(&mut pair.client); drain_events(&mut pair.server);
    pair.client.close(client).unwrap();
    pair.now += 10_000;
    pair.client.drive_step(pair.now, BUDGET);
    assert_eq!(pair.client.connection_info(client).unwrap().state, State::FinWait1);
    for _ in 0..30 { pair.step(); if pair.client.connection_info(client).unwrap().state != State::FinWait1 { break; } }
    assert!(pair.client.connection_info(client).unwrap().state == State::FinWait2 && matches!(pair.server.try_read(server, &mut [0; 8]), Ok(ReadOutcome::Eof)));
    pair.server.close(server).unwrap();
    pair.steps(2);
    assert_eq!(pair.client.connection_info(client).unwrap().state, State::TimeWait);
    pair.steps(3);
    assert!(pair.client.connection_info(client).is_ok() && drain_events(&mut pair.client).iter().any(|e| matches!(e, Event::Closed { connection, .. } if *connection == client)));

    for ethernet in [false, true] {
        let (mut pair, client, server) = make_pair_addrs("fe80::1".parse().unwrap(), "fe80::2".parse().unwrap(), ethernet, 256);
        assert!(matches!(pair.client.connect(SocketAddrV6::new("fe80::2".parse().unwrap(), PORT, 0, 7).into()), Err(Error::Unsupported(_))));
        pair.client_ctrl.set_blocked(true);
        write_ok(&mut pair.client, client, b"outbound");
        pair.client.drive_step(pair.now, BUDGET);
        write_ok(&mut pair.server, server, b"inbound");
        for _ in 0..100 { pair.step(); if pair.client.stack_counters().retained_input != 0 { break; } }
        assert!(pair.client.stack_counters().retained_input != 0);
        pair.client_ctrl.set_blocked(false);
        let mut got = Vec::new();
        for _ in 0..100 { pair.step(); got.extend(read_all(&mut pair.client, client)); if got.len() == 7 && pair.client.stack_counters().retained_input == 0 { break; } }
        assert_eq!((&got[..], pair.client.stack_counters().retained_input), (&b"inbound"[..], 0));
    }
}

#[test]
fn buffer_budget_and_memory_cap_for_tcp_init_mem() {
    let (addr, peer): (IpAddr, SocketAddr) = ([10, 73, 0, 1].into(), SocketAddr::from(([10, 73, 0, 2], PORT)));
    let mut plain = base_config(addr);
    group_cfg(&mut plain, 256);
    let wire = Wire::ip(Queue::default(), Queue::default());
    let budget = plain.buffer_budget(3, &wire).unwrap();
    let icmp_slots = ntcp_host::IcmpOutputLimits { messages: plain.icmp_output_messages, message_bytes: 1480, hop_limit: 64 }.queue_bytes();
    // What a network has before its first connection: its stores, the ICMP slots and the reservations.
    let idle = Network::new(plain.clone(), Wire::ip(Queue::default(), Queue::default()), [1; 32], 0).unwrap().stack_counters().buffer_bytes;
    let res = plain.tcp.output_reservations_charge(9, 1480, None);
    assert!(plain.buffer_budget(0, &wire) == Some(idle) && idle > icmp_slots + res.unwrap() && plain.tcp.output_reservations_charge(9, usize::MAX, None) == res);
    let admitted = |cap| {
        let mut c = plain.clone();
        c.tcp.max_buffer_bytes = cap;
        let mut net = Network::new(c, Wire::ip(Queue::default(), Queue::default()), [1; 32], 0).unwrap();
        ((0..9).take_while(|_| net.connect(peer).is_ok()).count(), net.connect(peer).unwrap_err(), net.stack_counters(), net.buffer_reserve_bytes())
    };
    let (n, err, c, reserve) = admitted(budget);
    assert!(n == 3 && matches!(err, Error::NoMemory) && c.memory_refused_opens == 2 && c.buffer_bytes + reserve == budget && c.memory_pressure);
    let (n, err, _, _) = admitted(budget - 1);
    assert!(n == 2 && matches!(err, Error::NoMemory));
    let (n, err, c, _) = admitted(usize::MAX);
    assert!(n == 8 && matches!(err, Error::Capacity) && c.memory_refused_opens == 0 && !c.memory_pressure);

    const GIB: usize = 1 << 30;
    assert_eq!(NetworkConfig::memory_cap_for(64 * GIB), (3 * GIB, 4 * GIB, 6 * GIB));
    assert_eq!(NetworkConfig::memory_cap_for(1_000_000_000), (11442 * 4096, 15258 * 4096, 22884 * 4096));
    assert_eq!(NetworkConfig::memory_cap_for(0), (96 * 4096, 128 * 4096, 192 * 4096));
    let (low, pressure, max) = NetworkConfig::memory_cap_for(16 * GIB);
    let mut cfg = plain;
    (cfg.tcp.max_buffer_bytes, cfg.tcp.buffer_pressure_bytes, cfg.tcp.buffer_low_bytes) = (max, Some(pressure), Some(low));
    assert_eq!((cfg.tcp.buffer_memory().low, cfg.tcp.buffer_memory().pressure, cfg.tcp.buffer_memory().high), (low, pressure, max));
    assert!(Network::new(cfg, Wire::ip(Queue::default(), Queue::default()), [1; 32], 0).is_ok());
}

#[test]
fn event_driven_exchanges_complete_under_backpressure_and_partial_reads() {
    const EXCHANGES: usize = 100;
    const SIZE: usize = 48;
    let (mut pair, c0, s0) = make_pair(false, false);
    let clients = [c0, pair.client.connect(pair.server_addr).unwrap(), pair.client.connect(pair.server_addr).unwrap(), pair.client.connect(pair.server_addr).unwrap()];
    let (mut servers, mut seed) = (vec![s0], 0x9e37_79b9_7f4a_7c15u64);
    let (mut done, mut awaited, mut unwritten, mut echo, mut buf) = (vec![0; 4], vec![0; 4], vec![true; 4], Vec::<usize>::new(), [0; SIZE]);
    for _ in 0..20_000 {
        if done.iter().all(|&n| n == EXCHANGES) { return; }
        pair.client_ctrl.set_blocked(xorshift(&mut seed).is_multiple_of(3));
        pair.server_ctrl.set_blocked(xorshift(&mut seed).is_multiple_of(3));
        pair.step();
        for ev in drain_events(&mut pair.server) {
            match ev {
                Event::Acceptable(_) => while let Ok(s) = pair.server.accept(pair.listener) { servers.push(s); },
                Event::Readable(id) | Event::Writable(id) => {
                    let i = servers.iter().position(|&s| s == id).unwrap();
                    echo.resize(servers.len(), 0);
                    if matches!(ev, Event::Readable(_)) && let Ok(ReadOutcome::Data { len, .. }) = pair.server.try_read(id, &mut buf[..1 + (xorshift(&mut seed) as usize % SIZE)]) { echo[i] += len; }
                    if echo[i] != 0 {
                        match pair.server.try_write(id, &buf[..echo[i]], WriteOptions::default()) { Ok(r) => echo[i] -= r.accepted, Err(e) => assert!(e.is_would_block(), "{e:?}") }
                    }
                }
                _ => {}
            }
        }
        for ev in drain_events(&mut pair.client) {
            let (Event::Connected(id) | Event::Readable(id) | Event::Writable(id)) = ev else { continue };
            let i = clients.iter().position(|&c| c == id).unwrap();
            if matches!(ev, Event::Readable(_)) && let Ok(ReadOutcome::Data { len, .. }) = pair.client.try_read(id, &mut buf[..1 + (xorshift(&mut seed) as usize % SIZE)]) {
                awaited[i] -= len;
                if awaited[i] == 0 { done[i] += 1; unwritten[i] = done[i] < EXCHANGES; }
            }
            if unwritten[i] && awaited[i] == 0 {
                match pair.client.try_write(id, &[7; SIZE], WriteOptions::default()) {
                    Ok(r) => { assert_eq!(r.accepted, SIZE); unwritten[i] = false; awaited[i] = SIZE; }
                    Err(e) => assert!(e.is_would_block(), "{e:?}"),
                }
            }
        }
    }
    panic!("exchanges stalled: {done:?}");
}

#[test]
fn listen_overflows_drops_and_retransmission_counters() {
    for full_syn in [true, false] {
        let mut pair = Pair::build(false, false, |_| {}, |c| {
            c.tcp.syn_cookies = ntcp::SynCookies::Off;
            if !full_syn { c.tcp.max_connections = 2; }
        }, |w| w, |w| w);
        pair.server.close_listener(pair.listener).unwrap(); pair.step(); pair.step_us = 10_000;
        let listener = pair.server.listen(PORT, if full_syn { 0 } else { 2 }).unwrap();
        let mut accepted = Vec::new();
        if !full_syn { pair.client.connect(pair.server_addr).unwrap(); pair.steps(10); accepted.push(pair.server.accept(listener).unwrap()); }
        let (first, second) = (pair.client.connect(pair.server_addr).unwrap(), pair.client.connect(pair.server_addr).unwrap());
        pair.step();
        assert_eq!((pair.server.stack_counters().listen_overflows, pair.server.stack_counters().listen_drops), (0, 1));
        if !full_syn { assert!(matches!(pair.server.connect(SocketAddr::from(([10, 75, 0, 1], PORT))), Err(Error::Capacity))); }
        for _ in 0..150 { pair.step(); accepted.extend(pair.server.accept(listener)); }
        let c = pair.server.stack_counters();
        assert_eq!((pair.client.connection_info(first).unwrap().state, accepted.len()), (State::Established, 2));
        assert_eq!((pair.client.connection_info(second).unwrap().state, c.listen_overflows, c.listen_drops), if full_syn { (State::Established, 0, 1) } else { (State::SynSent, 0, 2) });
    }

    let mut pair = Pair::new();
    pair.server.close_listener(pair.listener).unwrap(); pair.step(); pair.step_us = 10_000;
    let listener = pair.server.listen(PORT, 1).unwrap();
    let first = pair.client.connect(pair.server_addr).unwrap(); pair.steps(10);
    let (second, third) = (pair.client.connect(pair.server_addr).unwrap(), pair.client.connect(pair.server_addr).unwrap()); pair.steps(10);
    for id in [first, second, third] { assert_eq!(pair.client.connection_info(id).unwrap().state, State::Established); }
    assert_eq!((pair.server.stack_counters().listen_overflows, pair.server.stack_counters().listen_drops), (1, 1));
    let mut accepted = vec![pair.server.accept(listener).unwrap(), pair.server.accept(listener).unwrap()];
    assert!(matches!(pair.server.accept(listener), Err(Error::WouldBlock(_))));
    for _ in 0..150 { pair.step(); accepted.extend(pair.server.accept(listener)); }
    assert_eq!((accepted.len(), pair.server.stack_counters().listen_overflows, pair.server.stack_counters().listen_drops), (3, 1, 1));

    let (mut pair, client, server) = make_pair_addrs([10, 73, 0, 1].into(), [10, 73, 0, 2].into(), false, 8192);
    pair.step_us = MS;
    let mut received = 0;
    let mut drop_and_deliver = |pair: &mut Pair, len| {
        assert_eq!(write_ok(&mut pair.client, client, &vec![7; len]), len);
        pair.now += MS; pair.client.drive_step(pair.now, BUDGET);
        assert!(pair.to_server.remove(0).is_some());
        let target = received + len;
        for _ in 0..10_000 { pair.step(); received += read_all(&mut pair.server, server).len(); if received == target { return; } }
        panic!("stalled at {received}/{target}");
    };
    drop_and_deliver(&mut pair, 200);
    let c = pair.client.stack_counters();
    assert_eq!((c.retransmitted_segments, c.loss_probes, c.timeouts, c.sack_recoveries), (1, 1, 0, 0));
    drop_and_deliver(&mut pair, 4000);
    let c = pair.client.stack_counters();
    assert_eq!((c.retransmitted_segments, c.timeout_retransmitted_segments, c.loss_probes, c.timeouts, c.sack_recoveries, c.reno_recoveries, pair.server.stack_counters().retransmitted_segments), (2, 0, 1, 0, 1, 0, 0));
}
