// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;
use crate::runtime::tests::{new, pair, pump};
use crate::test_support::{MockIo, MockIoState, parse_tcp};
use std::sync::{Arc, Mutex};

type Wire = Arc<Mutex<MockIoState>>;

fn ip(v6: bool, last: u8) -> IpAddr {
    if v6 { format!("2001:db8::{last}") } else { format!("10.73.0.{last}") }.parse().unwrap()
}
fn remote(v6: bool, last: u8, port: u16) -> SocketAddr {
    SocketAddr::new(ip(v6, last), port)
}
fn external(v6: bool, last: u8) -> (Owner, Wire) {
    let mut cfg = SocketConfig::new("external", ip(v6, last));
    cfg.io.prefix = Some(if v6 { 64 } else { 24 });
    cfg.tcp.connection.timestamps = false;
    cfg.tcp.connection.delayed_ack_us = 0;
    let (io, wire) = MockIo::new(ntcp_io::PacketLayer::Ethernet, 1500);
    wire.lock().unwrap().max_packet_len = Some(2048);
    let mut owner = Owner::external_backend(&cfg, crate::EthernetPacketIo {
        io: Box::new(io), local_mac: [2; 6], next_hop_mac: Some([4; 6]),
    }).unwrap();
    owner.test_now = Some(0);
    (owner, wire)
}
fn deliver(from: &mut Owner, to: &mut Owner, wire: &Wire) -> Vec<(SocketAddr, SocketAddr, Vec<u8>)> {
    from.service_egress().unwrap();
    let mut seen = Vec::new();
    while let Some(frame) = wire.lock().unwrap().sent.pop_front() {
        let eth = ntcp_ethernet::parse_ethernet(&frame).unwrap();
        let (ip, tcp) = parse_tcp(eth.payload);
        seen.push((SocketAddr::new(ip.source, tcp.header.source_port), SocketAddr::new(ip.destination, tcp.header.destination_port), tcp.payload.to_vec()));
        to.input_ip_metadata(eth.payload, Default::default(), None);
    }
    from.events();
    to.events();
    seen
}
fn exchange(a: &mut Owner, b: &mut Owner, wa: &Wire, wb: &Wire) {
    for _ in 0..16 {
        if deliver(a, b, wa).is_empty() && deliver(b, a, wb).is_empty() { return; }
    }
    panic!("wire did not quiesce");
}
fn name(o: &mut Owner, id: u64) -> SocketAddr { o.execute(id, Op::Name(false)).unwrap().addr.unwrap() }
fn connection(o: &Owner, id: u64) -> ConnectionId {
    let Handle::Connection(cid) = o.sockets[&id].handle else { panic!() };
    cid
}
fn connect(o: &mut Owner, to: SocketAddr) -> Result<u64> {
    let id = new(o, SOCK_NONBLOCK);
    match o.execute(id, Op::Connect(to)) {
        Err(EINPROGRESS) => Ok(id),
        Err(e) => { o.execute(id, Op::Close).unwrap(); Err(e) }
        Ok(_) => panic!("nonblocking connect completed at once"),
    }
}
fn check_index(owner: &Owner) {
    let mut ports: Vec<u16> = owner.sockets.values().filter_map(|s| s.local.map(|l| l.port()))
        .chain(owner.connection_options.values().map(|p| p.3.port())).collect();
    ports.extend([*owner.ephemeral_ports.start(), *owner.ephemeral_ports.end()]);
    for port in ports {
        let mut users = [0u16; 4];
        for s in owner.sockets.values() {
            if s.local.is_some_and(|l| l.port() == port) { users[s.binding as usize] += 1; }
        }
        for p in owner.connection_options.values() {
            if p.3.port() == port { users[2 + p.4 as usize] += 1; }
        }
        assert_eq!(owner.port_index.users(port), users, "port {port}");
    }
    assert_eq!(owner.port_index.deferred_tuples(), owner.sockets.values().filter(|s| s.deferred_peer.is_some()).count());
}
fn time_wait_record(reuse: bool) -> (Owner, Owner, SocketAddr, SocketAddr) {
    let (mut a, mut b, client, server, _) = pair();
    a.test_now = Some(a.now());
    b.test_now = Some(b.now());
    a.execute(client, Op::Set(SOL_SOCKET, SO_REUSEADDR, reuse as i32)).unwrap();
    let (cid, local) = (connection(&a, client), name(&mut a, client));
    let peer = a.endpoint.tuple(cid).unwrap().remote;
    a.execute(client, Op::Close).unwrap();
    pump(&mut a, &mut b);
    b.execute(server, Op::Close).unwrap();
    pump(&mut a, &mut b);
    assert_eq!(a.endpoint.state(cid), Ok(State::TimeWait));
    a.endpoint.release(cid).unwrap();
    a.collect_connection_options();
    assert!(!a.endpoint.connection_exists(cid) && a.endpoint.time_wait_holds_port(local.port()));
    check_index(&a);
    (a, b, local, peer)
}

#[test]
fn entropy_completion_interrupt_short_failure_and_zero_progress() {
    let (mut bytes, mut calls) = ([0xa5; 32], 0);
    fill_with(&mut bytes, |out| {
        calls += 1;
        match calls {
            1 | 3 => Err(EINTR),
            2 => { assert_eq!(out.len(), 32); out[..3].copy_from_slice(&[1, 2, 3]); Ok(3) }
            4 => { assert_eq!(out.len(), 29); out.fill(4); Ok(out.len()) }
            _ => panic!("read after completion"),
        }
    }).unwrap();
    assert_eq!((&bytes[..3], &bytes[3..], calls), (&[1, 2, 3][..], &[4; 29][..], 4));
    for res in [Err(EPERM), Err(ENOSYS), Ok(0), Ok(33)] {
        let mut n = 0;
        assert_eq!(fill_with(&mut bytes, |_| { n += 1; if n == 1 { Ok(1) } else { res } }), Err(res.err().unwrap_or(EIO)));
        assert_eq!(n, 2);
    }
    fill_with(&mut [], |_| panic!("empty read")).unwrap();
    fill(&mut bytes).unwrap();
    random_secret().unwrap();
}

//= https://www.rfc-editor.org/rfc/rfc5927#section-4.2
//= type=test
//# As discussed in the previous sections, in order to perform any of the attacks described in this document, an attacker would need to guess (or know) the four-tuple that identifies the connection to be attacked. Increasing the port number range used for outgoing TCP connections, and randomizing the port number chosen for each outgoing TCP connection, would make it harder for an attacker to perform any of the attacks discussed in this document.
//= https://www.rfc-editor.org/rfc/rfc5927#section-4.2
//= type=test
//# [PORT-RANDOM] recommends that transport protocols randomize the ephemeral ports used by clients, and proposes a number of randomization algorithms.
#[test]
fn native_auto_ports_bind_listen_connect_and_deferred_fast_open() {
    for v6 in [false, true] {
        let ((mut a, wa), (mut b, wb)) = (external(v6, 2), external(v6, 3));
        let (bound, bind_ip) = (new(&mut a, SOCK_NONBLOCK), a.local);
        a.execute(bound, Op::Bind(SocketAddr::new(bind_ip, 0))).unwrap();
        let bound_port = name(&mut a, bound).port();
        assert!(ports::RANGE.contains(&bound_port));
        let listener_a = new(&mut a, SOCK_NONBLOCK);
        a.execute(listener_a, Op::Listen(4)).unwrap();
        let listen_port = name(&mut a, listener_a).port();
        assert!(ports::RANGE.contains(&listen_port) && listen_port != bound_port);
        let listener_b = new(&mut b, SOCK_NONBLOCK);
        b.execute(listener_b, Op::Set(IPPROTO_TCP, TCP_FASTOPEN, 4)).unwrap();
        b.execute(listener_b, Op::Listen(4)).unwrap();
        let peer = SocketAddr::new(b.local, name(&mut b, listener_b).port());
        for port in [bound_port, listen_port] {
            a.ephemeral_ports = port..=port;
            assert_eq!(connect(&mut a, peer), Err(EADDRNOTAVAIL));
        }
        a.ephemeral_ports = ports::RANGE;
        let client = connect(&mut a, peer).unwrap();
        let local = name(&mut a, client);
        assert!(ports::RANGE.contains(&local.port()) && ![bound_port, listen_port].contains(&local.port()));
        assert_eq!(a.endpoint.tuple(connection(&a, client)).unwrap().local, local);
        let syn = deliver(&mut a, &mut b, &wa);
        assert_eq!((syn[0].0, syn[0].1), (local, peer));
        exchange(&mut a, &mut b, &wa, &wb);
        a.execute(client, Op::FinishConnect).unwrap();
        let server = b.execute(listener_b, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
        assert_eq!(b.execute(server, Op::Name(true)).unwrap().addr.unwrap(), local);
        a.execute(client, Op::Write(b"native request".to_vec())).unwrap();
        exchange(&mut a, &mut b, &wa, &wb);
        assert_eq!(b.execute(server, Op::Read(32)).unwrap().bytes, b"native request");
        // bind(0) skips connected port.
        a.ephemeral_ports = local.port()..=local.port() + 1;
        let (second, third) = (new(&mut a, SOCK_NONBLOCK), new(&mut a, SOCK_NONBLOCK));
        a.execute(second, Op::Bind(SocketAddr::new(bind_ip, 0))).unwrap();
        assert_eq!(name(&mut a, second).port(), local.port() + 1);
        assert_eq!(a.execute(third, Op::Bind(SocketAddr::new(bind_ip, 0))).unwrap_err(), EADDRINUSE);
        a.ephemeral_ports = ports::RANGE;
        let warm = new(&mut a, SOCK_NONBLOCK);
        a.execute(warm, Op::Set(IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1)).unwrap();
        assert_eq!(a.execute(warm, Op::Connect(peer)).unwrap_err(), EINPROGRESS);
        exchange(&mut a, &mut b, &wa, &wb);
        b.execute(listener_b, Op::Accept(SOCK_NONBLOCK)).unwrap();
        assert!(a.endpoint.has_fast_open_cookie(a.now(), a.local, b.local).unwrap());
        let deferred = new(&mut a, SOCK_NONBLOCK);
        a.execute(deferred, Op::Set(IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1)).unwrap();
        a.execute(deferred, Op::Connect(peer)).unwrap();
        let def_local = name(&mut a, deferred);
        assert!(ports::RANGE.contains(&def_local.port()) && matches!(a.sockets[&deferred].handle, Handle::Fresh));
        assert!(deliver(&mut a, &mut b, &wa).is_empty());
        check_index(&a);
        a.ephemeral_ports = def_local.port()..=def_local.port();
        assert_eq!(connect(&mut a, peer), Err(EADDRNOTAVAIL));
        let elsewhere = connect(&mut a, SocketAddr::new(b.local, peer.port() + 1)).unwrap();
        assert_eq!(name(&mut a, elsewhere).port(), def_local.port());
        a.execute(elsewhere, Op::Close).unwrap();
        a.ephemeral_ports = ports::RANGE;
        let early = b"fast open";
        a.execute(deferred, Op::Send(vec![(early.as_ptr() as usize, early.len())], 0)).unwrap();
        let syn = deliver(&mut a, &mut b, &wa);
        assert_eq!((syn[0].0, syn[0].1, &syn[0].2[..]), (def_local, peer, &early[..]));
        exchange(&mut a, &mut b, &wa, &wb);
        let child = b.execute(listener_b, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
        assert_eq!(b.execute(child, Op::Read(32)).unwrap().bytes, b"fast open");
        check_index(&a);
        check_index(&b);
    }
}

//= https://www.rfc-editor.org/rfc/rfc6056#section-3.3.4
//= type=test
//# The array "table[]" assures that successive transport-protocol
//# instances with the same remote endpoint will use increasing ephemeral
//# port numbers.
#[test]
fn connects_share_ports_across_destinations_and_exhaust_per_destination() {
    for v6 in [false, true] {
        let (mut a, _) = external(v6, 2);
        a.ephemeral_ports = 40000..=40003;
        let first = remote(v6, 3, 80);
        let mut taken: Vec<u16> = (0..4).map(|_| { let id = connect(&mut a, first).unwrap(); name(&mut a, id).port() }).collect();
        assert_eq!(connect(&mut a, first), Err(EADDRNOTAVAIL));
        taken.sort_unstable();
        assert_eq!(taken, [40000, 40001, 40002, 40003]);
        for other in [remote(v6, 4, 80), remote(v6, 3, 81)] {
            for _ in 0..4 { connect(&mut a, other).unwrap(); }
            assert_eq!(connect(&mut a, other), Err(EADDRNOTAVAIL));
        }
        assert_eq!(a.connection_options.len(), 12);
        check_index(&a);
    }
}

//= https://www.rfc-editor.org/rfc/rfc6056#section-3.3.3
//= type=test
//# The function should use both IP addresses, the remote
//# port, and a secret key value to compute the offset.
#[test]
fn each_destination_starts_at_its_own_secret_offset() {
    let firsts = |secret: u8| -> Vec<u16> {
        let mut cfg = SocketConfig::new("test", Ipv4Addr::new(10, 73, 0, 2)).tcp;
        cfg.max_connections = 64;
        let mut o = Owner::with_config(Ipv4Addr::new(10, 73, 0, 2), (Ipv4Addr::new(10, 73, 0, 1), 24), [secret; 32], None, cfg).unwrap();
        o.test_now = Some(0);
        (3..19).map(|last| { let id = connect(&mut o, remote(false, last, 80)).unwrap(); name(&mut o, id).port() }).collect()
    };
    let (a, b) = (firsts(1), firsts(2));
    assert!(a.iter().all(|p| ports::RANGE.contains(p)));
    assert!(a.windows(2).any(|w| w[0] != w[1]));
    assert!(!a.windows(2).all(|w| w[1] == w[0] + 2 || w[1] == w[0] + 1));
    assert_eq!(a, firsts(1));
    assert!(a.iter().zip(&b).filter(|(x, y)| x == y).count() < 4, "{a:?} {b:?}");
}

#[test]
fn bound_listening_backendless_and_time_wait_port_ownership() {
    // Connects skip bound/listening ports; bind() skips active connect port.
    let (mut a, _) = external(false, 2);
    a.ephemeral_ports = 40000..=40001;
    let (bound, listener) = (new(&mut a, SOCK_NONBLOCK), new(&mut a, SOCK_NONBLOCK));
    a.execute(bound, Op::Bind(SocketAddr::new(a.local, 40000))).unwrap();
    a.execute(listener, Op::Bind(SocketAddr::new(a.local, 40001))).unwrap();
    a.execute(listener, Op::Listen(4)).unwrap();
    assert_eq!(connect(&mut a, remote(false, 3, 80)), Err(EADDRNOTAVAIL));
    a.execute(bound, Op::Close).unwrap();
    let id = connect(&mut a, remote(false, 3, 80)).unwrap();
    assert_eq!(name(&mut a, id).port(), 40000);
    assert_eq!(connect(&mut a, remote(false, 3, 80)), Err(EADDRNOTAVAIL));
    let rebind = new(&mut a, SOCK_NONBLOCK);
    assert_eq!(a.execute(rebind, Op::Bind(SocketAddr::new(a.local, 40000))).unwrap_err(), EADDRINUSE);
    check_index(&a);

    // Backendless owner takes ports from Linux range.
    let (mut o, _) = external(false, 2);
    o.ports[0].ethernet = None;
    for _ in 0..4 {
        let (id, local) = (new(&mut o, SOCK_NONBLOCK), o.local);
        o.execute(id, Op::Bind(SocketAddr::new(local, 0))).unwrap();
        assert!(ports::RANGE.contains(&name(&mut o, id).port()));
    }
    check_index(&o);

    // TIME-WAIT keeps tuple & port until expiry; another destination may share.
    let (mut a, _b, local, peer) = time_wait_record(false);
    a.ephemeral_ports = local.port()..=local.port();
    assert_eq!(connect(&mut a, peer), Err(EADDRNOTAVAIL));
    let id = new(&mut a, SOCK_NONBLOCK);
    assert_eq!(a.execute(id, Op::Bind(SocketAddr::new(a.local, 0))).unwrap_err(), EADDRINUSE);
    a.execute(id, Op::Close).unwrap();
    let elsewhere = connect(&mut a, SocketAddr::new(peer.ip(), peer.port() + 1)).unwrap();
    assert_eq!(name(&mut a, elsewhere).port(), local.port());
    a.test_now = Some(500_000_000);
    a.endpoint.on_timeout(a.now(), BUDGET).unwrap();
    assert!(!a.endpoint.time_wait_holds_port(local.port()));
    let again = connect(&mut a, peer).unwrap();
    assert_eq!(name(&mut a, again).port(), local.port());
    check_index(&a);

    // bind() to a TIME-WAIT or detached-closing port requires SO_REUSEADDR on both sides.
    for (tw_reuse, reuse) in [(false, false), (false, true), (true, false), (true, true)] {
        let (mut a, _b, local, _) = time_wait_record(tw_reuse);
        let id = new(&mut a, SOCK_NONBLOCK);
        a.execute(id, Op::Set(SOL_SOCKET, SO_REUSEADDR, reuse as i32)).unwrap();
        let wc = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), local.port());
        for addr in [local, wc] {
            assert_eq!(a.execute(id, Op::Bind(addr)).err(), (!(tw_reuse && reuse)).then_some(EADDRINUSE));
            if tw_reuse && reuse { break; }
        }
        if tw_reuse && reuse { a.execute(id, Op::Listen(4)).unwrap(); }
        let other = new(&mut a, SOCK_NONBLOCK);
        a.execute(other, Op::Bind(SocketAddr::new(a.local, local.port() + 1))).unwrap();
        check_index(&a);
    }
    for old_reuse in [false, true] {
        let (mut a, _b, client, _, _) = pair();
        a.execute(client, Op::Set(SOL_SOCKET, SO_REUSEADDR, old_reuse as i32)).unwrap();
        let local = name(&mut a, client);
        a.execute(client, Op::Close).unwrap();
        let id = new(&mut a, SOCK_NONBLOCK);
        a.execute(id, Op::Set(SOL_SOCKET, SO_REUSEADDR, 1)).unwrap();
        assert_eq!(a.execute(id, Op::Bind(local)).err(), (!old_reuse).then_some(EADDRINUSE));
        check_index(&a);
    }

    // Detached/released TIME-WAIT port stays owned until timeout collection.
    let (mut a, mut b, client, server, _) = pair();
    a.test_now = Some(a.now());
    b.test_now = Some(b.now());
    let (cid, local) = (connection(&a, client), name(&mut a, client));
    a.execute(client, Op::Close).unwrap();
    assert!(a.port_index.used(local.port()));
    pump(&mut a, &mut b);
    b.execute(server, Op::Close).unwrap();
    pump(&mut a, &mut b);
    assert_eq!(a.endpoint.state(cid), Ok(State::TimeWait));
    a.endpoint.release(cid).unwrap();
    assert!(a.endpoint.tuple(cid).is_err() && !a.endpoint.connection_exists(cid) && a.endpoint.time_wait_holds_port(local.port()));
    a.ephemeral_ports = local.port()..=local.port() + 1;
    assert_eq!(a.bind_port(false), Ok(local.port() + 1));
    a.test_now = Some(500_000_000);
    a.endpoint.on_timeout(a.now(), BUDGET).unwrap();
    pump(&mut a, &mut b);
    a.ephemeral_ports = local.port()..=local.port();
    assert_eq!(a.bind_port(false), Ok(local.port()));
    check_index(&a);
}
