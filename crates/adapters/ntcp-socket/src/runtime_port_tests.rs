// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;
use crate::runtime::tests::{new, pair, pump};
use crate::test_support::{MockIo, MockIoState, parse_tcp};
use std::sync::{Arc, Mutex};

type Wire = Arc<Mutex<MockIoState>>;
fn remote(v6: bool, last: u8, port: u16) -> SocketAddr { SocketAddr::new(if v6 { format!("2001:db8::{last}") } else { format!("10.73.0.{last}") }.parse().unwrap(), port) }
fn external(v6: bool, last: u8) -> (Owner, Wire) {
    let mut cfg = SocketConfig::new("external", remote(v6, last, 0).ip(), 128 << 20);
    (cfg.io.prefix, cfg.tcp.connection.timestamps, cfg.tcp.connection.delayed_ack_us, cfg.tcp.connection.adaptive_ack) = (Some(if v6 { 64 } else { 24 }), false, 0, false);
    let (io, wire) = MockIo::new(ntcp_io::PacketLayer::Ethernet, 1500); wire.lock().unwrap().max_packet_len = Some(2048);
    let mut o = Owner::external_backend(&cfg, crate::EthernetPacketIo { io: Box::new(io), local_mac: [2; 6], next_hop_mac: Some([4; 6]) }).unwrap();
    o.test_now = Some(0); (o, wire)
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
    from.events(); to.events(); seen
}
fn exchange(a: &mut Owner, b: &mut Owner, wa: &Wire, wb: &Wire) { for _ in 0..16 { if deliver(a, b, wa).is_empty() && deliver(b, a, wb).is_empty() { return; } } panic!("quiesce") }
fn name(o: &mut Owner, id: u64) -> SocketAddr { o.execute(id, Op::Name(false)).unwrap().addr.unwrap() }
fn connect(o: &mut Owner, to: SocketAddr) -> Result<u64> {
    let id = new(o, SOCK_NONBLOCK);
    match o.execute(id, Op::Connect(to)) { Err(EINPROGRESS) => Ok(id), Err(e) => { o.execute(id, Op::Close).unwrap(); Err(e) } Ok(_) => panic!() }
}
fn check_index(o: &Owner) {
    let ports: Vec<u16> = o.sockets.values().filter_map(|s| s.local.map(|l| l.port())).chain(o.connection_options.values().map(|p| p.3.port())).collect();
    for port in ports {
        let mut u = [0u16; 4];
        for s in o.sockets.values() { if s.local.is_some_and(|l| l.port() == port) { u[s.binding as usize] += 1; } }
        for p in o.connection_options.values() { if p.3.port() == port { u[2 + p.4 as usize] += 1; } }
        assert_eq!(o.port_index.users(port), u);
    }
    assert_eq!(o.port_index.deferred_tuples(), o.sockets.values().filter(|s| s.deferred_peer.is_some()).count());
}
fn time_wait_record(reuse: bool) -> (Owner, Owner, SocketAddr, SocketAddr) {
    let (mut a, mut b, c, s, _) = pair();
    (a.test_now, b.test_now) = (Some(a.now()), Some(b.now()));
    a.execute(c, Op::Set(SOL_SOCKET, SO_REUSEADDR, reuse as i32)).unwrap();
    let Handle::Connection(cid) = a.sockets[&c].handle else { panic!() };
    let (local, peer) = (name(&mut a, c), a.endpoint.tuple(cid).unwrap().remote);
    a.execute(c, Op::Close).unwrap(); pump(&mut a, &mut b); b.execute(s, Op::Close).unwrap(); pump(&mut a, &mut b);
    a.endpoint.release(cid).unwrap(); a.collect_connection_options();
    assert!(a.endpoint.time_wait_holds_port(local.port())); check_index(&a); (a, b, local, peer)
}

//= https://www.rfc-editor.org/rfc/rfc5927#section-4.2
//= type=test
//# As discussed in the previous sections, in order to perform any of the attacks described in this document, an attacker would need to guess (or know) the four-tuple that identifies the connection to be attacked. Increasing the port number range used for outgoing TCP connections, and randomizing the port number chosen for each outgoing TCP connection, would make it harder for an attacker to perform any of the attacks discussed in this document.
//= https://www.rfc-editor.org/rfc/rfc5927#section-4.2
//= type=test
//# [PORT-RANDOM] recommends that transport protocols randomize the ephemeral ports used by clients, and proposes a number of randomization algorithms.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.4.1
//= type=test
//# A connection is defined by a pair of sockets.  Connections can be
//# reused.
#[test]
fn native_auto_ports_bind_listen_connect_and_deferred_fast_open() {
    for v6 in [false, true] {
        let ((mut a, wa), (mut b, wb)) = (external(v6, 2), external(v6, 3));
        let (bound, la, lb) = (new(&mut a, SOCK_NONBLOCK), new(&mut a, SOCK_NONBLOCK), new(&mut b, SOCK_NONBLOCK));
        a.execute(bound, Op::Bind(SocketAddr::new(a.local, 0))).unwrap(); a.execute(la, Op::Listen(4)).unwrap();
        let (bp, lp) = (name(&mut a, bound).port(), name(&mut a, la).port());
        assert!(ports::RANGE.contains(&bp) && ports::RANGE.contains(&lp) && bp != lp);
        b.execute(lb, Op::Set(IPPROTO_TCP, TCP_FASTOPEN, 4)).unwrap(); b.execute(lb, Op::Listen(4)).unwrap();
        let peer = SocketAddr::new(b.local, name(&mut b, lb).port());
        for p in [bp, lp] { a.ephemeral_ports = p..=p; assert_eq!(connect(&mut a, peer), Err(EADDRNOTAVAIL)); }
        a.ephemeral_ports = ports::RANGE;
        let c = connect(&mut a, peer).unwrap(); let local = name(&mut a, c);
        assert!(ports::RANGE.contains(&local.port()) && ![bp, lp].contains(&local.port()));
        let syn = deliver(&mut a, &mut b, &wa); assert_eq!((syn[0].0, syn[0].1), (local, peer));
        exchange(&mut a, &mut b, &wa, &wb); a.execute(c, Op::FinishConnect).unwrap();
        let srv = b.execute(lb, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
        a.execute(c, Op::Write(b"req".to_vec())).unwrap(); exchange(&mut a, &mut b, &wa, &wb);
        assert_eq!((b.execute(srv, Op::Name(true)).unwrap().addr, b.execute(srv, Op::Read(16)).unwrap().bytes), (Some(local), b"req".to_vec()));
        a.ephemeral_ports = local.port()..=local.port() + 1;
        let (s2, s3) = (new(&mut a, SOCK_NONBLOCK), new(&mut a, SOCK_NONBLOCK));
        a.execute(s2, Op::Bind(SocketAddr::new(a.local, 0))).unwrap();
        assert_eq!((name(&mut a, s2).port(), a.execute(s3, Op::Bind(SocketAddr::new(a.local, 0))).unwrap_err()), (local.port() + 1, EADDRINUSE));
        a.ephemeral_ports = ports::RANGE;
        let (warm, def) = (new(&mut a, SOCK_NONBLOCK), new(&mut a, SOCK_NONBLOCK));
        for s in [warm, def] { a.execute(s, Op::Set(IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1)).unwrap(); }
        assert_eq!(a.execute(warm, Op::Connect(peer)).unwrap_err(), EINPROGRESS);
        exchange(&mut a, &mut b, &wa, &wb); b.execute(lb, Op::Accept(SOCK_NONBLOCK)).unwrap();
        a.execute(def, Op::Connect(peer)).unwrap(); let def_local = name(&mut a, def);
        assert!(ports::RANGE.contains(&def_local.port()) && deliver(&mut a, &mut b, &wa).is_empty());
        a.ephemeral_ports = def_local.port()..=def_local.port(); assert_eq!(connect(&mut a, peer), Err(EADDRNOTAVAIL));
        let elsew = connect(&mut a, SocketAddr::new(b.local, peer.port() + 1)).unwrap();
        assert_eq!(name(&mut a, elsew).port(), def_local.port()); a.execute(elsew, Op::Close).unwrap(); a.ephemeral_ports = ports::RANGE;
        let early = b"fast open"; a.execute(def, Op::Send(vec![(early.as_ptr() as usize, early.len())], 0)).unwrap();
        let syn = deliver(&mut a, &mut b, &wa); assert_eq!((syn[0].0, syn[0].1, &syn[0].2[..]), (def_local, peer, &early[..]));
        exchange(&mut a, &mut b, &wa, &wb); let ch = b.execute(lb, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
        assert_eq!(b.execute(ch, Op::Read(32)).unwrap().bytes, b"fast open"); check_index(&a); check_index(&b);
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
        let (mut a, _) = external(v6, 2); a.ephemeral_ports = 40000..=40003;
        for peer in [remote(v6, 3, 80), remote(v6, 4, 80), remote(v6, 3, 81)] {
            let mut taken: Vec<u16> = (0..4).map(|_| { let id = connect(&mut a, peer).unwrap(); name(&mut a, id).port() }).collect();
            taken.sort_unstable(); assert_eq!((taken, connect(&mut a, peer)), (vec![40000, 40001, 40002, 40003], Err(EADDRNOTAVAIL)));
        }
        assert_eq!(a.connection_options.len(), 12); check_index(&a);
    }
}

//= https://www.rfc-editor.org/rfc/rfc6056#section-3.3.3
//= type=test
//# The function should use both IP addresses, the remote
//# port, and a secret key value to compute the offset.
#[test]
fn each_destination_starts_at_its_own_secret_offset() {
    let firsts = |secret: u8| -> Vec<u16> {
        let mut cfg = SocketConfig::new("test", Ipv4Addr::new(10, 73, 0, 2), 128 << 20).tcp; cfg.max_connections = 64;
        let mut o = Owner::with_config(Ipv4Addr::new(10, 73, 0, 2), (Ipv4Addr::new(10, 73, 0, 1), 24), [secret; 32], None, cfg).unwrap();
        o.test_now = Some(0);
        (3..19).map(|last| { let id = connect(&mut o, remote(false, last, 80)).unwrap(); name(&mut o, id).port() }).collect()
    };
    let (a, b) = (firsts(1), firsts(2));
    assert!(a.iter().all(|p| ports::RANGE.contains(p)) && a == firsts(1) && a.windows(2).any(|w| w[0] != w[1]) && a.iter().zip(&b).filter(|(x, y)| x == y).count() < 4);
}

#[test]
fn entropy_errors_and_time_wait_port_ownership() {
    let (mut bytes, mut calls) = ([0xa5; 32], 0);
    fill_with(&mut bytes, |out| { calls += 1; match calls { 1 | 3 => Err(EINTR), 2 => { out[..3].copy_from_slice(&[1, 2, 3]); Ok(3) } 4 => { out.fill(4); Ok(out.len()) } _ => panic!() } }).unwrap();
    assert_eq!((&bytes[..3], &bytes[3..], calls), (&[1, 2, 3][..], &[4; 29][..], 4));
    for res in [Err(EPERM), Ok(0), Ok(33)] { let mut n = 0; assert_eq!(fill_with(&mut bytes, |_| { n += 1; if n == 1 { Ok(1) } else { res } }), Err(res.err().unwrap_or(EIO))); }
    fill_with(&mut [], |_| panic!()).unwrap(); fill(&mut bytes).unwrap(); random_secret().unwrap();

    let (mut a, _b, local, peer) = time_wait_record(false);
    a.ephemeral_ports = local.port()..=local.port();
    let id = new(&mut a, SOCK_NONBLOCK);
    assert_eq!((connect(&mut a, peer), a.execute(id, Op::Bind(SocketAddr::new(a.local, 0))).unwrap_err()), (Err(EADDRNOTAVAIL), EADDRINUSE));
    let other = connect(&mut a, SocketAddr::new(peer.ip(), peer.port() + 1)).unwrap();
    assert_eq!(name(&mut a, other).port(), local.port());
    a.test_now = Some(500_000_000); a.endpoint.on_timeout(a.now(), BUDGET).unwrap();
    let again = connect(&mut a, peer).unwrap();
    assert_eq!((a.endpoint.time_wait_holds_port(local.port()), name(&mut a, again).port()), (false, local.port()));
    for (tw, reuse) in [(false, true), (true, false), (true, true)] {
        let (mut a, _b, local, _) = time_wait_record(tw);
        let id = new(&mut a, SOCK_NONBLOCK); a.execute(id, Op::Set(SOL_SOCKET, SO_REUSEADDR, reuse as i32)).unwrap();
        assert_eq!(a.execute(id, Op::Bind(local)).err(), (!(tw && reuse)).then_some(EADDRINUSE)); check_index(&a);
    }
}
