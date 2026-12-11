mod common;

use common::*;
use ntcp_io::PacketLayer;
use ntcp_native::*;
use std::{
    collections::VecDeque,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

const PORT_MAC: [u8; 6] = MAC_A;
const PEER_MAC: [u8; 6] = MAC_B;
const STATION_MAC: [u8; 6] = [2, 0, 0, 0, 0, 0x77];
const STATION_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 77);
const PEER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 100);
const SILENT: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 9);
const OWNERS: usize = 5;

fn member_ip(k: usize) -> Ipv4Addr { Ipv4Addr::new(10, 0, 0, 1 + k as u8) }

fn table_with(members: usize, held: usize) -> SharedNeighbors {
    SharedNeighbors::new(PORT_MAC, SECOND, SharedNeighborLimits { members, entries: 8, held, replies: 4 }).unwrap()
}

fn table(members: usize) -> SharedNeighbors { table_with(members, members * OWNERS) }

fn member(shared: &SharedNeighbors, k: usize) -> Station {
    Station::build(PacketLayer::Ethernet, |w| {
        Network::with_shared_neighbors(eth_arp_config(member_ip(k), PORT_MAC, None), w, [7; 32], 0, shared)
    }).unwrap()
}

fn peer() -> Station {
    let mut cfg = eth_arp_config(PEER, PEER_MAC, None);
    cfg.tcp.max_connections = 8;
    Station::build(PacketLayer::Ethernet, |w| Network::new(cfg, w, [9; 32], 0)).unwrap()
}

fn source_ip(frame: &[u8]) -> Ipv4Addr { Ipv4Addr::new(frame[26], frame[27], frame[28], frame[29]) }

fn steer(frames: Vec<Vec<u8>>, queues: &[Queue], arp: usize) {
    for frame in frames {
        let idx = match ethertype(&frame) {
            0x0806 => arp,
            0x0800 => usize::from(frame[33]) - 1,
            _ => continue,
        };
        queues[idx].push(frame);
    }
}

fn queues(members: &[Station]) -> Vec<Queue> { members.iter().map(|m| m.incoming.clone()).collect() }

fn exchange_steered(members: &mut [Station], peer: &mut Station, now: u64, qs: &[Queue], arp: usize) {
    for m in members.iter_mut() { m.drive(now); peer.deliver(&m.sent()); }
    peer.drive(now);
    steer(peer.sent(), qs, arp);
}

fn exchange(members: &mut [Station], peer: &mut Station, now: u64, arp: usize) {
    let qs = queues(members);
    exchange_steered(members, peer, now, &qs, arp);
}

fn accept_all(members: &mut [Station], peer: &mut Station, listener: ListenerId, now: &mut u64, count: usize, limit: u64) -> Vec<ConnId> {
    let mut servers = Vec::new();
    while servers.len() < count && *now < limit {
        *now += MS;
        exchange(members, peer, *now, 0);
        while let Ok(s) = peer.network.accept(listener) { servers.push(s); }
    }
    assert_eq!(servers.len(), count);
    servers
}

#[test]
fn members_resolving_one_slow_next_hop_send_one_request_per_retrans_timer() {
    let shared = table(3);
    let mut members: Vec<_> = (0..3).map(|k| member(&shared, k)).collect();
    for m in &mut members {
        m.network.connect(SocketAddr::new(PEER.into(), 80)).unwrap();
    }
    let (mut reqs, mut now) = (Vec::new(), 0);
    while now < 2 * SECOND + SECOND / 2 {
        for m in &mut members {
            m.drive(now);
            let sent = m.sent();
            assert!(eth_ipv4(&sent).is_empty());
            reqs.extend(arps(&sent).into_iter().map(|r| (now, r)));
        }
        now += 50_000;
    }
    assert_eq!(
        reqs,
        [0, SECOND, 2 * SECOND].map(|at| (at, (ntcp_ethernet::BROADCAST, arp_request(PORT_MAC, member_ip(0), PEER))))
    );
    assert_eq!(shared.counters().requests_sent, 3);
    members[0].deliver(&[arp_frame(PORT_MAC, &arp_reply(PEER_MAC, PEER, PORT_MAC, member_ip(0)))]);
    for (k, m) in members.iter_mut().enumerate() {
        m.drive(now);
        let sent = m.sent();
        let syns = eth_ipv4(&sent);
        assert_eq!((syns.len(), &syns[0][..6], source_ip(syns[0])), (1, &PEER_MAC[..], member_ip(k)));
        assert!(arps(&sent).is_empty());
    }
    assert_eq!(shared.counters().requests_sent, 3);
}

#[test]
fn a_push_after_another_member_remapped_the_next_hop_sends_to_the_new_mac() {
    const MOVED: [u8; 6] = [2, 0, 0, 0, 0, 3];
    let shared = table(2);
    let mut members: Vec<_> = (0..2).map(|k| member(&shared, k)).collect();
    let mut peer = peer();
    let listener = peer.network.listen(80, 4).unwrap();
    let client = members[0].network.connect(SocketAddr::new(PEER.into(), 80)).unwrap();
    members[0].network.set_nodelay(client, true).unwrap();
    let mut now = 0;
    let _ = accept_all(&mut members, &mut peer, listener, &mut now, 1, SECOND);
    for _ in 0..5 { now += MS; exchange(&mut members, &mut peer, now, 0); }
    let push_mac = |m: &mut Station, now: u64, data: &[u8]| {
        m.network.try_write(client, data, WriteOptions::default()).unwrap();
        m.network.push(client, now).unwrap();
        let sent = m.sent();
        let frames = eth_ipv4(&sent);
        assert_eq!(frames.len(), 1);
        frames[0][..6].to_vec()
    };
    now += 10;
    assert_eq!(push_mac(&mut members[0], now, b"one"), PEER_MAC);
    members[1].deliver(&[arp_frame(ntcp_ethernet::BROADCAST, &arp_request(MOVED, PEER, PEER))]);
    now += 10;
    members[1].drive(now);
    members[1].sent();
    now += 10;
    assert_eq!(push_mac(&mut members[0], now, b"two"), MOVED);
}

#[test]
fn a_reply_delivered_to_one_member_releases_held_syns_on_every_member() {
    let shared = table(3);
    let mut members: Vec<_> = (0..3).map(|k| member(&shared, k)).collect();
    let mut peer = peer();
    let listener = peer.network.listen(80, 4).unwrap();
    let clients: Vec<_> = members
        .iter_mut()
        .map(|m| m.network.connect(SocketAddr::new(PEER.into(), 80)).unwrap())
        .collect();
    let mut sent = Vec::new();
    for m in &mut members {
        m.drive(10);
        sent.extend(m.sent());
    }
    assert_eq!(arps(&sent), [(ntcp_ethernet::BROADCAST, arp_request(PORT_MAC, member_ip(0), PEER))]);
    assert!(eth_ipv4(&sent).is_empty());
    peer.deliver(&sent);
    peer.drive(20);
    let answer = peer.sent();
    assert_eq!(arps(&answer), [(PORT_MAC, arp_reply(PEER_MAC, PEER, PORT_MAC, member_ip(0)))]);
    members[2].deliver(&answer);
    for k in [2, 0, 1] {
        members[k].drive(30);
        let s = members[k].sent();
        let syns = eth_ipv4(&s);
        assert_eq!((syns.len(), &syns[0][..6], &syns[0][6..12], source_ip(syns[0])), (1, &PEER_MAC[..], &PORT_MAC[..], member_ip(k)));
        peer.deliver(&s);
    }
    let mut now = 30;
    let servers = accept_all(&mut members, &mut peer, listener, &mut now, 3, 2 * SECOND);
    for (k, m) in members.iter_mut().enumerate() {
        m.network.try_write(clients[k], format!("member {k}").as_bytes(), WriteOptions::default()).unwrap();
    }
    let mut got = vec![Vec::new(); 3];
    for _ in 0..50 {
        now += MS;
        exchange(&mut members, &mut peer, now, 0);
        for &s in &servers {
            let ip = peer.network.connection_info(s).unwrap().peer.ip();
            let k = (0..3).find(|&k| ip == IpAddr::V4(member_ip(k))).unwrap();
            got[k].extend(read_all(&mut peer.network, s));
        }
    }
    for (k, data) in got.iter().enumerate() {
        assert_eq!(data, format!("member {k}").as_bytes());
        assert_eq!(members[k].network.connection_info(clients[k]).unwrap().state, State::Established);
    }
    assert_eq!((shared.counters().requests_sent, shared.counters().resolution_failures), (1, 0));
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
fn any_member_answers_for_every_members_address_and_for_no_other() {
    let shared = table(3);
    let mut members: Vec<_> = (0..3).map(|k| member(&shared, k)).collect();
    for (receiver, owner) in [(0, 2), (1, 0), (2, 2)] {
        members[receiver].deliver(&[arp_frame(ntcp_ethernet::BROADCAST, &arp_request(STATION_MAC, STATION_IP, member_ip(owner)))]);
        for m in &mut members {
            m.drive(10 + receiver as u64);
        }
        for (k, m) in members.iter().enumerate() {
            let sent = m.sent();
            if k == receiver {
                assert_eq!(arps(&sent), [(STATION_MAC, arp_reply(PORT_MAC, member_ip(owner), STATION_MAC, STATION_IP))]);
            } else {
                assert!(sent.is_empty(), "member {k}");
            }
        }
    }
    members[1].deliver(&[arp_frame(ntcp_ethernet::BROADCAST, &arp_request(STATION_MAC, STATION_IP, Ipv4Addr::new(10, 0, 0, 50)))]);
    for m in &mut members {
        m.drive(20);
        assert!(m.sent().is_empty() && m.network.counters().out_segments == 0);
    }
    assert_eq!(shared.counters().replies_sent, 3);
}

#[test]
fn members_on_separate_threads_exchange_data_with_a_peer() {
    const MEMBERS: usize = 3;
    let shared = table(MEMBERS);
    let start = std::time::Instant::now();
    let clock = move || start.elapsed().as_micros() as u64;
    let mut peer = peer();
    let listener = peer.network.listen(80, 4).unwrap();
    let incoming: Vec<Queue> = (0..MEMBERS).map(|_| Queue::default()).collect();
    let payload = |k: usize| -> Vec<u8> { (0..20_000).map(|i| (i * (k + 3)) as u8).collect() };
    let remaining = Arc::new(AtomicUsize::new(MEMBERS));
    let workers: Vec<_> = (0..MEMBERS)
        .map(|k| {
            let (shared, remaining, inc, out_q) = (shared.clone(), remaining.clone(), incoming[k].clone(), peer.incoming.clone());
            thread::spawn(move || -> Vec<u8> {
                let mut net = Network::with_shared_neighbors(
                    eth_arp_config(member_ip(k), PORT_MAC, None),
                    Wire::ethernet(inc, out_q),
                    [k as u8; 32],
                    clock(),
                    &shared,
                )
                .unwrap();
                let data = payload(k);
                let client = net.connect(SocketAddr::new(PEER.into(), 80)).unwrap();
                let (mut sent, mut echoed, mut done) = (0, Vec::new(), false);
                while remaining.load(Ordering::Acquire) > 0 && start.elapsed() < Duration::from_secs(30) {
                    net.drive(clock(), BUDGET).unwrap();
                    if sent < data.len() {
                        sent += write_all(&mut net, client, &data[sent..]);
                    }
                    echoed.extend(read_all(&mut net, client));
                    if !done && echoed.len() >= data.len() {
                        done = true;
                        remaining.fetch_sub(1, Ordering::Release);
                    }
                    thread::sleep(Duration::from_micros(100));
                }
                echoed
            })
        })
        .collect();
    let mut echoes: Vec<(ConnId, VecDeque<u8>)> = Vec::new();
    while !workers.iter().all(|w| w.is_finished()) && start.elapsed() < Duration::from_secs(40) {
        peer.drive(clock());
        steer(peer.sent(), &incoming, 1);
        while let Ok(s) = peer.network.accept(listener) {
            echoes.push((s, VecDeque::new()));
        }
        for (s, q) in &mut echoes {
            q.extend(read_all(&mut peer.network, *s));
            if !q.is_empty() {
                let n = write_all(&mut peer.network, *s, q.make_contiguous());
                q.drain(..n);
            }
        }
        thread::sleep(Duration::from_micros(100));
    }
    for (k, w) in workers.into_iter().enumerate() {
        assert_eq!(w.join().unwrap(), payload(k));
    }
    assert_eq!((echoes.len(), shared.counters().resolution_failures), (MEMBERS, 0));
}

#[test]
fn silent_next_hop_fails_all_members_and_leaving_member_frees_held_records() {
    // 1. Silent next hop fails every member cleanly without busy-looping.
    let shared = table(3);
    let mut members: Vec<_> = (0..3).map(|k| member(&shared, k)).collect();
    let clients: Vec<_> = members.iter_mut().map(|m| m.network.connect(SocketAddr::new(SILENT.into(), 80)).unwrap()).collect();
    let (mut reqs, mut now) = (Vec::new(), 0);
    while now < 3 * SECOND {
        let mut next = u64::MAX;
        for m in &mut members {
            let rep = m.drive(now);
            assert!(!rep.more_work && !rep.tx_blocked);
            let sent = m.sent();
            assert!(eth_ipv4(&sent).is_empty());
            reqs.extend(arps(&sent).into_iter().map(|r| (now, r)));
            next = next.min(m.network.next_deadline().unwrap());
        }
        now = next;
    }
    assert_eq!(
        reqs,
        [0, SECOND, 2 * SECOND].map(|at| (at, (ntcp_ethernet::BROADCAST, arp_request(PORT_MAC, member_ip(0), SILENT))))
    );
    for (k, m) in members.iter_mut().enumerate() {
        let rep = m.drive(now);
        assert!(m.sent().is_empty() && !rep.more_work && !rep.tx_blocked);
        assert!(m.network.next_deadline().unwrap() >= now + SECOND);
        assert_eq!((m.network.connection_info(clients[k]).unwrap().state, m.network.counters().resolution_failures), (State::SynSent, 1));
    }
    assert_eq!(shared.counters().resolution_failures, 1);

    // 2. Member leaving stops being answered for and frees its held record reservations.
    let shared = table_with(3, 2 * OWNERS);
    let (mut a, mut b) = (member(&shared, 0), member(&shared, 1));
    for _ in 0..OWNERS - 1 {
        a.network.connect(SocketAddr::new(SILENT.into(), 80)).unwrap();
    }
    a.drive(0);
    b.drive(0);
    assert_eq!(arps(&a.sent()).len(), 1);
    assert!(matches!(
        Network::with_shared_neighbors(
            eth_arp_config(member_ip(2), PORT_MAC, None),
            Wire::ethernet(Queue::default(), Queue::default()),
            [7; 32],
            0,
            &shared,
        ),
        Err(Error::Capacity)
    ));
    drop(a);
    b.deliver(&[
        arp_frame(ntcp_ethernet::BROADCAST, &arp_request(STATION_MAC, STATION_IP, member_ip(0))),
        arp_frame(ntcp_ethernet::BROADCAST, &arp_request(STATION_MAC, STATION_IP, member_ip(1))),
    ]);
    b.drive(10);
    assert_eq!(arps(&b.sent()), [(STATION_MAC, arp_reply(PORT_MAC, member_ip(1), STATION_MAC, STATION_IP))]);
    let mut c = member(&shared, 2);
    let mut p = peer();
    p.network.listen(80, 8).unwrap();
    for _ in 0..OWNERS - 1 {
        for m in [&mut b, &mut c] {
            m.network.connect(SocketAddr::new(PEER.into(), 80)).unwrap();
        }
    }
    b.drive(20);
    c.drive(20);
    let sent: Vec<_> = b.sent().into_iter().chain(c.sent()).collect();
    assert!(eth_ipv4(&sent).is_empty() && arps(&sent).len() == 1 && arps(&sent)[0].1.target_ip == PEER);
    p.deliver(&sent);
    p.drive(30);
    b.deliver(&p.sent());
    b.drive(40);
    c.drive(40);
    assert_eq!((eth_ipv4(&b.sent()).len(), eth_ipv4(&c.sent()).len()), (OWNERS - 1, OWNERS - 1));
}

#[test]
fn a_member_skips_housekeeping_while_another_holds_the_table() {
    let shared = table(2);
    let (entered, entered_rx) = mpsc::channel();
    let (release, release_rx) = mpsc::channel();
    let (drive_tx, drive_rx) = mpsc::channel::<u64>();
    let (driven, driven_rx) = mpsc::channel();
    let (a_in, a_out) = (Queue::default(), Queue::default());
    let worker = {
        let (shared, inc, out) = (shared.clone(), a_in.clone(), a_out.clone());
        thread::spawn(move || {
            let wire = Wire::ethernet(inc, out).with_arp_gate(ArpGate { entered, release: release_rx });
            let mut a = Network::with_shared_neighbors(eth_arp_config(member_ip(0), PORT_MAC, None), wire, [7; 32], 0, &shared).unwrap();
            driven.send(()).unwrap();
            while let Ok(now) = drive_rx.recv() {
                a.drive(now, BUDGET).unwrap();
                driven.send(()).unwrap();
            }
        })
    };
    driven_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    let mut b = [member(&shared, 1)];
    let mut p = peer();
    let listener = p.network.listen(80, 2).unwrap();
    let client = b[0].network.connect(SocketAddr::new(PEER.into(), 80)).unwrap();
    let qs = vec![a_in.clone(), b[0].incoming.clone()];
    let mut now = 0;
    let server = loop {
        now += MS;
        exchange_steered(&mut b, &mut p, now, &qs, 1);
        if let Ok(s) = p.network.accept(listener) {
            break s;
        }
        assert!(now < SECOND);
    };
    b[0].network.set_nodelay(client, true).unwrap();
    b[0].network.try_write(client, b"before", WriteOptions::default()).unwrap();
    for _ in 0..20 {
        now += MS;
        exchange_steered(&mut b, &mut p, now, &qs, 1);
    }
    assert_eq!(read_all(&mut p.network, server), b"before");

    let replies = shared.counters().replies_sent;
    a_in.push(arp_frame(ntcp_ethernet::BROADCAST, &arp_request(STATION_MAC, STATION_IP, member_ip(1))));
    now += MS;
    drive_tx.send(now).unwrap();
    entered_rx.recv_timeout(Duration::from_secs(10)).expect("A sends reply");
    b[0].network.try_write(client, b"while held", WriteOptions::default()).unwrap();
    let started = std::time::Instant::now();
    b[0].drive(now);
    assert!(started.elapsed() < Duration::from_secs(5), "B waited for A");
    let sent = b[0].sent();
    assert!(arps(&sent).is_empty() && eth_ipv4(&sent).len() == 1 && eth_ipv4(&sent)[0][..6] == PEER_MAC);
    assert!(b[0].network.next_deadline().is_some_and(|at| at <= now));
    release.send(()).unwrap();
    driven_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!(arps(&a_out.drain()), [(STATION_MAC, arp_reply(PORT_MAC, member_ip(1), STATION_MAC, STATION_IP))]);
    b[0].drive(now + 1);
    assert!(arps(&b[0].sent()).is_empty());
    p.deliver(&sent);
    for _ in 0..20 {
        now += MS;
        exchange_steered(&mut b, &mut p, now, &qs, 1);
    }
    assert_eq!((read_all(&mut p.network, server), shared.counters().replies_sent), (b"while held".to_vec(), replies + 1));
    drop(drive_tx);
    worker.join().unwrap();
}

#[cfg(unix)]
#[test]
fn a_member_woken_by_another_member_has_its_wake_descriptor_written() {
    use std::io::Read;
    let shared = table(2);
    let mut members: Vec<_> = (0..2).map(|k| member(&shared, k)).collect();
    let (mut reader, writer) = io::pipe().unwrap();
    members[0].network.set_neighbor_wake_fd(std::os::fd::OwnedFd::from(writer)).unwrap();
    members[0].network.connect(SocketAddr::new(PEER.into(), 80)).unwrap();
    members[0].drive(0);
    members[1].drive(0);
    assert_eq!(arps(&members[0].sent()).len(), 1);
    members[1].deliver(&[arp_frame(PORT_MAC, &arp_reply(PEER_MAC, PEER, PORT_MAC, member_ip(0)))]);
    members[1].drive(10);
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut count = [0; 8];
        tx.send(reader.read_exact(&mut count).map(|_| u64::from_ne_bytes(count))).unwrap();
    });
    assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap().unwrap(), 1);
    let rep = members[0].drive(10);
    assert!(eth_ipv4(&members[0].sent()).len() == 1 && rep.transmitted >= 1);
    let mut p = peer();
    let (_, writer) = io::pipe().unwrap();
    assert!(matches!(p.network.set_neighbor_wake_fd(std::os::fd::OwnedFd::from(writer)), Err(Error::Unsupported(_))));
}

#[test]
fn a_members_forward_progress_confirms_the_shared_entry_at_its_next_transmission() {
    let shared = table(2);
    let mut members: Vec<_> = (0..2).map(|k| member(&shared, k)).collect();
    let mut p = peer();
    let listener = p.network.listen(80, 4).unwrap();
    let clients: Vec<_> = members.iter_mut().map(|m| m.network.connect(SocketAddr::new(PEER.into(), 80)).unwrap()).collect();
    let mut now = 0;
    let servers = accept_all(&mut members, &mut p, listener, &mut now, 2, SECOND);
    let run_reqs = |members: &mut [Station], p: &mut Station, now: &mut u64, steps: usize, step: u64| {
        let mut reqs = Vec::new();
        for _ in 0..steps {
            *now += step;
            for m in members.iter_mut() {
                m.drive(*now);
                let sent = m.sent();
                reqs.extend(arps(&sent).into_iter().filter(|(_, a)| a.operation == ntcp_arp::Operation::Request).map(|r| (*now, r)));
                p.deliver(&sent);
            }
            p.drive(*now);
            steer(p.sent(), &queues(members), 0);
        }
        reqs
    };
    assert!(run_reqs(&mut members, &mut p, &mut now, 50, SECOND).is_empty());
    let start = now;
    members[0].network.try_write(clients[0], b"once", WriteOptions::default()).unwrap();
    let probes = run_reqs(&mut members, &mut p, &mut now, 80, 100_000);
    assert_eq!((probes.len(), probes[0].1), (1, (PEER_MAC, arp_request(PORT_MAC, member_ip(0), PEER))));
    assert!((start + 5 * SECOND..=start + 5 * SECOND + 200_000).contains(&probes[0].0));

    run_reqs(&mut members, &mut p, &mut now, 50, SECOND);
    members[1].network.try_write(clients[1], b"first", WriteOptions::default()).unwrap();
    let mut reqs = run_reqs(&mut members, &mut p, &mut now, 10, 100_000);
    members[1].network.try_write(clients[1], b" second", WriteOptions::default()).unwrap();
    reqs.extend(run_reqs(&mut members, &mut p, &mut now, 70, 100_000));
    assert!(reqs.is_empty());
    assert_eq!(read_all(&mut p.network, servers[0]).len() + read_all(&mut p.network, servers[1]).len(), 16);
    assert_eq!(shared.counters().resolution_failures, 0);
}
