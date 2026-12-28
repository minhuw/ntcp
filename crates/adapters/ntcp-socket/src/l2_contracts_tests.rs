// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
//! Unconditional L2a behavioral contract tests (default features, deterministic virtual clocks).

use super::l2::{EpollBridge, Node, established_pair, step_exchange};
use super::*;
use crate::test_support::{ipv4_tcp, parse_tcp};
use ntcp::wire::{self, ACK, FIN, PSH, SYN};
use std::time::Duration;

fn send_op(data: &[u8], flags: i32) -> Op {
    Op::Send(vec![(data.as_ptr() as usize, data.len())], flags)
}

fn peer_hdr(src_port: u16, dst_port: u16, seq: u32, ack: u32, flags: u8, win: u16) -> wire::Header {
    wire::Header {
        source_port: src_port,
        destination_port: dst_port,
        sequence: seq,
        acknowledgment: ack,
        flags,
        ae: false, window: win,
        urgent_pointer: 0,
    }
}

/// Contract #5 (`smoke/queued-bytes.pkt` + `ioctl/ioctl-siocinq-fin.pkt`):
/// SIOCINQ/FIONREAD lifecycle across fresh, listener, OOO-only, gap fill, drain,
/// pure FIN, and data+FIN EOF.
#[test]
fn siocinq_lifecycle_ooo_and_post_fin_pollin_eof() {
    let clocks = VirtualClocks::default_virtual();
    let mut srv = Node::ipv4(2, clocks.clone());
    let local = Ipv4Addr::new(10, 73, 0, 2);
    let peer = Ipv4Addr::new(10, 73, 0, 3);

    // 1. Fresh unconnected socket -> SIOCINQ == 0.
    let l = srv.socket(SOCK_NONBLOCK);
    assert_eq!(srv.owner.execute(l, Op::Available).unwrap().value, 0);

    // 2. Listener socket -> SIOCINQ returns EINVAL.
    srv.owner.execute(l, Op::Bind(SocketAddr::new(local.into(), 8080))).unwrap();
    srv.owner.execute(l, Op::Listen(4)).unwrap();
    assert_eq!(srv.owner.execute(l, Op::Available).unwrap_err(), EINVAL);

    // Helper to establish a scripted IPv4 peer connection to `l` (no timestamps).
    let open = |srv: &mut Node, sport: u16, iss: u32| -> (u64, u32) {
        let syn = ipv4_tcp(peer, local, peer_hdr(sport, 8080, iss, 0, SYN, 65535), &[2, 4, 5, 180], &[]);
        srv.inject_ip_and_step(&syn);
        let sa_pkt = srv.pop_sent_ip().expect("SYN-ACK");
        let (_, sa) = parse_tcp(&sa_pkt);
        assert_eq!(sa.header.flags & (SYN | ACK), SYN | ACK);
        let ack = ipv4_tcp(peer, local, peer_hdr(sport, 8080, iss + 1, sa.header.sequence.wrapping_add(1), ACK, 65535), &[], &[]);
        srv.inject_ip_and_step(&ack);
        let fd = srv.owner.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
        (fd, sa.header.sequence.wrapping_add(1))
    };

    // 3. OOO-only segment -> SIOCINQ == 0 and POLLIN == 0.
    let (fd, srv_nxt) = open(&mut srv, 40000, 1000);
    let ooo = ipv4_tcp(peer, local, peer_hdr(40000, 8080, 1004, srv_nxt, PSH | ACK, 65535), &[], b"def");
    srv.inject_ip_and_step(&ooo);
    let _ = srv.drain_sent_ips();
    assert_eq!(srv.owner.execute(fd, Op::Available).unwrap().value, 0);
    assert_eq!(srv.owner.execute(fd, Op::Ready).unwrap().value & EPOLLIN, 0);

    // 4. Fill gap -> SIOCINQ == 6 (idempotent), POLLIN ready.
    let gap = ipv4_tcp(peer, local, peer_hdr(40000, 8080, 1001, srv_nxt, PSH | ACK, 65535), &[], b"abc");
    srv.inject_ip_and_step(&gap);
    let _ = srv.drain_sent_ips();
    assert_eq!(srv.owner.execute(fd, Op::Available).unwrap().value, 6);
    assert_eq!(srv.owner.execute(fd, Op::Available).unwrap().value, 6);
    assert_ne!(srv.owner.execute(fd, Op::Ready).unwrap().value & EPOLLIN, 0);

    // 5. Partial read(2) -> SIOCINQ == 4, POLLIN still set; read(4) -> SIOCINQ == 0, POLLIN == 0.
    assert_eq!(srv.owner.execute(fd, Op::Read(2)).unwrap().bytes, b"ab");
    assert_eq!(srv.owner.execute(fd, Op::Available).unwrap().value, 4);
    assert_ne!(srv.owner.execute(fd, Op::Ready).unwrap().value & EPOLLIN, 0);
    assert_eq!(srv.owner.execute(fd, Op::Read(4)).unwrap().bytes, b"cdef");
    assert_eq!(srv.owner.execute(fd, Op::Available).unwrap().value, 0);
    assert_eq!(srv.owner.execute(fd, Op::Ready).unwrap().value & EPOLLIN, 0);

    // 6. Pure FIN -> SIOCINQ == 0, POLLIN set, read() == 0, SIOCINQ == 0.
    let fin = ipv4_tcp(peer, local, peer_hdr(40000, 8080, 1007, srv_nxt, FIN | ACK, 65535), &[], &[]);
    srv.inject_ip_and_step(&fin);
    let _ = srv.drain_sent_ips();
    assert_eq!(srv.owner.execute(fd, Op::Available).unwrap().value, 0);
    assert_ne!(srv.owner.execute(fd, Op::Ready).unwrap().value & EPOLLIN, 0);
    assert!(srv.owner.execute(fd, Op::Read(8)).unwrap().bytes.is_empty());
    assert_eq!(srv.owner.execute(fd, Op::Available).unwrap().value, 0);
    srv.owner.execute(fd, Op::Close).unwrap();
    srv.step();
    let _ = srv.drain_sent_ips();

    // 7. Data + FIN drained -> SIOCINQ == 0, POLLIN set, read() == 0, SIOCINQ == 0.
    let (fd2, srv_nxt2) = open(&mut srv, 40001, 2000);
    let dfin = ipv4_tcp(peer, local, peer_hdr(40001, 8080, 2001, srv_nxt2, FIN | PSH | ACK, 65535), &[], b"xy");
    srv.inject_ip_and_step(&dfin);
    let _ = srv.drain_sent_ips();
    assert_eq!(srv.owner.execute(fd2, Op::Available).unwrap().value, 2);
    assert_eq!(srv.owner.execute(fd2, Op::Read(2)).unwrap().bytes, b"xy");
    assert_eq!(srv.owner.execute(fd2, Op::Available).unwrap().value, 0);
    assert_ne!(srv.owner.execute(fd2, Op::Ready).unwrap().value & EPOLLIN, 0);
    assert!(srv.owner.execute(fd2, Op::Read(8)).unwrap().bytes.is_empty());
    assert_eq!(srv.owner.execute(fd2, Op::Available).unwrap().value, 0);
    srv.owner.execute(fd2, Op::Close).unwrap();
}

/// Contract #6 (`user-timeout-after-idle.pkt`, `user-timeout.pkt`) + Defect #8 converse (§5.1):
/// - Option validation & listener inheritance;
/// - Post-idle zero-window write anchors to `now + TCP_USER_TIMEOUT` and aborts with `ETIMEDOUT`;
/// - Converse (open window & zero window): periodic `send()` appends while unacked data persists
///   MUST NOT postpone `TCP_USER_TIMEOUT` beyond the original unacked data deadline.
#[test]
fn user_timeout_post_idle_zero_window_inheritance_and_converse_appends() {
    // Part A: Option validation & listener inheritance (`smoke/user-timeout.pkt`).
    let clocks = VirtualClocks::default_virtual();
    let (mut a, mut b) = (Node::ipv4(2, clocks.clone()), Node::ipv4(3, clocks.clone()));
    let l = b.socket(SOCK_NONBLOCK);
    assert_eq!(b.owner.execute(l, Op::Get(IPPROTO_TCP, TCP_USER_TIMEOUT)).unwrap().value, 0);
    assert_eq!(b.owner.execute(l, Op::Set(IPPROTO_TCP, TCP_USER_TIMEOUT, -1)).unwrap_err(), EINVAL);
    b.owner.execute(l, Op::Set(IPPROTO_TCP, TCP_USER_TIMEOUT, 2345)).unwrap();
    b.owner.execute(l, Op::Bind("10.73.0.3:8080".parse().unwrap())).unwrap();
    b.owner.execute(l, Op::Listen(4)).unwrap();
    let c = a.socket(SOCK_NONBLOCK);
    assert_eq!(a.owner.execute(c, Op::Connect("10.73.0.3:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
    step_exchange(&mut a, &mut b);
    b.owner.execute(l, Op::Set(IPPROTO_TCP, TCP_USER_TIMEOUT, 3456)).unwrap();
    let ch = b.owner.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    assert_eq!(b.owner.execute(ch, Op::Get(IPPROTO_TCP, TCP_USER_TIMEOUT)).unwrap().value, 2345);
    b.owner.execute(ch, Op::Set(IPPROTO_TCP, TCP_USER_TIMEOUT, 4567)).unwrap();
    assert_eq!(b.owner.execute(ch, Op::Get(IPPROTO_TCP, TCP_USER_TIMEOUT)).unwrap().value, 4567);
    b.owner.execute(ch, Op::Set(IPPROTO_TCP, TCP_USER_TIMEOUT, 0)).unwrap();
    assert_eq!(b.owner.execute(ch, Op::Get(IPPROTO_TCP, TCP_USER_TIMEOUT)).unwrap().value, 0);
    assert_eq!(b.owner.execute(l, Op::Get(IPPROTO_TCP, TCP_USER_TIMEOUT)).unwrap().value, 3456);

    // Part B: Post-idle zero-window ETIMEDOUT at `idle + TCP_USER_TIMEOUT` (`user-timeout-after-idle.pkt`).
    let clocks = VirtualClocks::new(1_000_000_000, 10_000, 1_700_000_000_000_000_000);
    let mut cli = Node::ipv4(2, clocks.clone());
    let local = Ipv4Addr::new(10, 73, 0, 2);
    let peer = Ipv4Addr::new(10, 73, 0, 3);
    let fd = cli.socket(SOCK_NONBLOCK);
    assert_eq!(cli.owner.execute(fd, Op::Connect("10.73.0.3:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
    let syn_pkt = cli.capture_ip_strict();
    let (_, syn) = parse_tcp(&syn_pkt);
    // Peer responds with SYN-ACK advertising window = 0.
    let sa = ipv4_tcp(peer, local, peer_hdr(8080, syn.header.source_port, 500, syn.header.sequence.wrapping_add(1), SYN | ACK, 0), &[2, 4, 5, 180], &[]);
    cli.inject_ip_and_step(&sa);
    let _ = cli.drain_sent_ips();
    let cid = cli.cid(fd);
    assert_eq!(cli.owner.endpoint.state(cid), Ok(State::Established));
    cli.owner.execute(fd, Op::Set(IPPROTO_TCP, TCP_USER_TIMEOUT, 100)).unwrap();

    // Idle past TCP_USER_TIMEOUT (200ms > 100ms) WITHOUT running on_timeout first.
    clocks.advance_transport_us(200_000);
    let mut req = cli.submit_wait(fd, send_op(b"zero", MSG_DONTWAIT), None);
    assert_eq!(cli.poll_wait(&mut req).unwrap().unwrap().value, 4);
    let send_at = clocks.transport_us();

    // Immediate timeout check at send_at must NOT abort (deadline = send_at + 100_000).
    cli.step();
    assert_eq!(cli.owner.endpoint.state(cid), Ok(State::Established));

    // Start blocking read waiting for error / data.
    cli.owner.execute(fd, Op::Flags(F_SETFL, 0)).unwrap();
    let mut read_req = cli.submit_wait(fd, Op::Read(1), None);
    assert!(cli.poll_wait(&mut read_req).is_none());

    // 1us before deadline -> still Established, blocking read still paused.
    clocks.set_transport_us(send_at + 99_999);
    cli.step();
    assert_eq!(cli.owner.endpoint.state(cid), Ok(State::Established));
    assert!(cli.poll_wait(&mut read_req).is_none());

    // Exactly at `send_at + TCP_USER_TIMEOUT` -> aborts with ETIMEDOUT!
    clocks.set_transport_us(send_at + 100_000);
    cli.step();
    assert_eq!(cli.owner.endpoint.state(cid), Ok(State::Closed));
    assert_eq!(cli.poll_wait(&mut read_req).unwrap().unwrap_err(), ETIMEDOUT);

    // Part C: Defect #8 converse (v3 §5.1) — open window, unacked data NEVER ACKed,
    // periodic `send()` appends MUST NOT postpone original `TCP_USER_TIMEOUT`.
    let clocks = VirtualClocks::new(1_000_000_000, 10_000, 1_700_000_000_000_000_000);
    let (mut a, _b, c, _srv, _) = established_pair(clocks.clone(), |_| {}, |_| {});
    let cid = a.cid(c);
    a.owner.execute(c, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap();
    a.owner.execute(c, Op::Set(IPPROTO_TCP, TCP_USER_TIMEOUT, 500)).unwrap();

    // Initial unacked send at T0. Drop all peer traffic so nothing is ever ACKed.
    let t0 = clocks.transport_us();
    let mut init_req = a.submit_wait(c, send_op(b"orig-unacked", MSG_DONTWAIT), None);
    assert_eq!(a.poll_wait(&mut init_req).unwrap().unwrap().value, 12);
    a.step();
    let _ = a.drain_sent_ips();

    // Periodically append small sends every 100ms while original data stays unacked.
    for step_ms in [100u64, 200, 300, 400] {
        clocks.set_transport_us(t0 + step_ms * 1_000);
        a.step();
        let _ = a.drain_sent_ips();
        assert_eq!(a.owner.endpoint.state(cid), Ok(State::Established), "unexpected early close at +{step_ms}ms");
        let mut app = a.submit_wait(c, send_op(b"+1", MSG_DONTWAIT), None);
        assert_eq!(a.poll_wait(&mut app).unwrap().unwrap().value, 2);
        a.step();
        let _ = a.drain_sent_ips();
    }
    // Just before original deadline (T0 + 499ms) -> still Established.
    clocks.set_transport_us(t0 + 499_000);
    a.step();
    assert_eq!(a.owner.endpoint.state(cid), Ok(State::Established));

    // At original deadline (T0 + 500ms) -> MUST fire ETIMEDOUT despite recent append at +400ms!
    clocks.set_transport_us(t0 + 500_000);
    a.step();
    assert_eq!(a.owner.endpoint.state(cid), Ok(State::Closed));
    assert_eq!(a.owner.execute(c, Op::Get(SOL_SOCKET, SO_ERROR)).unwrap().value, ETIMEDOUT);

    // Part D: Converse under zero window — periodic appends during zero window must not postpone timeout.
    let clocks = VirtualClocks::new(1_000_000_000, 10_000, 1_700_000_000_000_000_000);
    let mut cli = Node::ipv4(2, clocks.clone());
    let fd = cli.socket(SOCK_NONBLOCK);
    assert_eq!(cli.owner.execute(fd, Op::Connect("10.73.0.3:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
    let syn_pkt = cli.capture_ip_strict();
    let (_, syn) = parse_tcp(&syn_pkt);
    let sa = ipv4_tcp(peer, local, peer_hdr(8080, syn.header.source_port, 900, syn.header.sequence.wrapping_add(1), SYN | ACK, 0), &[2, 4, 5, 180], &[]);
    cli.inject_ip_and_step(&sa);
    let _ = cli.drain_sent_ips();
    let cid = cli.cid(fd);
    cli.owner.execute(fd, Op::Set(IPPROTO_TCP, TCP_USER_TIMEOUT, 100)).unwrap();
    let t0 = clocks.transport_us();
    let mut r0 = cli.submit_wait(fd, send_op(b"aaaa", MSG_DONTWAIT), None);
    assert_eq!(cli.poll_wait(&mut r0).unwrap().unwrap().value, 4);
    for delta in [40_000u64, 80_000] {
        clocks.set_transport_us(t0 + delta);
        cli.step();
        let _ = cli.drain_sent_ips();
        assert_eq!(cli.owner.endpoint.state(cid), Ok(State::Established));
        let mut rx = cli.submit_wait(fd, send_op(b"bb", MSG_DONTWAIT), None);
        assert_eq!(cli.poll_wait(&mut rx).unwrap().unwrap().value, 2);
    }
    clocks.set_transport_us(t0 + 100_000);
    cli.step();
    assert_eq!(cli.owner.endpoint.state(cid), Ok(State::Closed));
    assert_eq!(cli.owner.execute(fd, Op::Get(SOL_SOCKET, SO_ERROR)).unwrap().value, ETIMEDOUT);
}

/// A socket that was accepted from a peer played by hand, with 500 octets that the peer never takes. They are in
/// flight, or they wait behind a window that 500 octets before them have filled.
struct Stuck {
    a: Node,
    clocks: std::sync::Arc<VirtualClocks>,
    socket: u64,
    cid: ConnectionId,
    /// What the peer says to every segment, if it still answers: nothing taken, and a closed window.
    refusal: Option<Vec<u8>>,
}
impl Stuck {
    fn new(flying: bool, answers: bool, options: &[Op]) -> Self {
        let (local, peer) = (Ipv4Addr::new(10, 73, 0, 2), Ipv4Addr::new(10, 73, 0, 3));
        let clocks = VirtualClocks::default_virtual();
        let mut a = Node::ipv4(2, clocks.clone());
        let l = a.socket(SOCK_NONBLOCK);
        a.owner.execute(l, Op::Bind(SocketAddr::new(local.into(), 8080))).unwrap();
        a.owner.execute(l, Op::Listen(4)).unwrap();
        let room = if flying { 65_535 } else { 500 };
        a.inject_ip_and_step(&ipv4_tcp(peer, local, peer_hdr(40_000, 8080, 1_000, 0, SYN, room), &[2, 4, 5, 180], &[]));
        let first = parse_tcp(&a.pop_sent_ip().unwrap()).1.header.sequence.wrapping_add(1);
        let says = |taken, window| ipv4_tcp(peer, local, peer_hdr(40_000, 8080, 1_001, first.wrapping_add(taken), ACK, window), &[], &[]);
        a.inject_ip_and_step(&says(0, room));
        let socket = a.owner.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
        for option in options { a.owner.execute(socket, option.clone()).unwrap(); }
        let write = |a: &mut Node| {
            let mut send = a.submit_wait(socket, send_op(&[7; 500], 0), None);
            assert_eq!(a.poll_wait(&mut send).unwrap().unwrap().value, 500);
            a.step();
            a.drain_sent_ips().len()
        };
        let taken = if flying { 0 } else { assert_eq!(write(&mut a), 1); a.inject_ip_and_step(&says(500, 0)); 500 };
        assert_eq!(write(&mut a), usize::from(flying));
        let cid = a.cid(socket);
        Self { a, clocks, socket, cid, refusal: answers.then(|| says(taken, 0)) }
    }
    /// One turn of the runtime, the peer's answers, and 200 ms, which every timeout is a multiple of. Returns
    /// whether the connection was gone after the turn.
    fn tick(&mut self) -> bool {
        self.a.step();
        for _ in self.a.drain_sent_ips() { if let Some(refusal) = &self.refusal { self.a.queue_rx_ip(refusal); } }
        let gone = !self.a.owner.endpoint.state(self.cid).is_ok_and(|state| state != State::Closed);
        self.clocks.advance_all_us(200_000);
        gone
    }
}

/// A blocking close() under SO_LINGER, with a peer that takes nothing of what is left. It goes on for as long as
/// the application has asked for, whatever the limit for a closed connection is. Once it has returned nobody
/// waits for the connection any more, and that limit holds. The time before counts, too.
#[test]
fn a_lingering_close_has_its_time_and_the_connection_ends_after_it() {
    // SO_LINGER and TCP_USER_TIMEOUT in seconds, 0 for none. Whether what is left is in flight. For how many seconds
    // the peer has said before the close that its window is closed, or None if it has vanished. Then how many ms after
    // the close it returned, and how many the connection was gone. The timeouts come 0.2, 0.6, 1.4 s and so on after
    // the data, up to 51.0 and 102.2 s, and then every 60 s.
    for (linger, user, flying, closed_for, back, gone) in [
        (150, 0, true, None, 150_000, 162_200),
        (150, 0, true, Some(400), 150_000, 242_200), (150, 0, false, Some(400), 150_000, 182_200),
        (10, 0, true, None, 10_000, 102_200),
        // What holds whether somebody waits or not: 300 s without an answer, or the application's own timeout.
        (400, 0, true, None, 300_000, 300_000), (150, 60, true, None, 60_000, 60_000), (400, 600, true, None, 400_000, 600_000),
        (0, 0, true, None, 0, 102_200), (0, 0, true, Some(400), 0, 62_200),
    ] {
        let user_timeout = Op::Set(IPPROTO_TCP, TCP_USER_TIMEOUT, user * 1_000);
        let mut s = Stuck::new(flying, closed_for.is_some(), &[Op::SetLinger(i32::from(linger != 0), linger), user_timeout]);
        for _ in 0..closed_for.unwrap_or(0) * 5 { assert!(!s.tick()); }
        let (reply, returned) = mpsc::sync_channel(1);
        s.a.owner.admit_request(Request { id: s.socket, op: Op::Close, reply, deadline: None, send: None, closing: None, waiter: None });
        let (mut came_back, mut ended) = (None, None);
        for ms in (0..1_000_000).step_by(200) {
            if s.tick() { ended.get_or_insert(ms); }
            if let Ok(result) = returned.try_recv() { result.unwrap(); came_back = Some(ms); }
            if came_back.is_some() && ended.is_some() { break; }
        }
        assert_eq!((came_back, ended), (Some(back), Some(gone)), "SO_LINGER {linger}, TCP_USER_TIMEOUT {user}, in flight {flying}, closed for {closed_for:?}");
    }
}

/// TCP_USER_TIMEOUT below and above the 300 s that hold without it. On an open connection it takes their place,
/// whether the window is closed or not, and whether the peer answers or not. A connect() it only shortens.
#[test]
fn user_timeout_raises_and_lowers_the_time_of_an_open_socket_but_only_lowers_that_of_a_connect() {
    // Seconds, 0 for none. Then after how many the socket reports ETIMEDOUT.
    for (user, silent, closed_and_silent, closed_and_answered, connect) in [
        (0, Some(300_000), Some(300_200), None, 300_000), (60, Some(60_000), Some(60_000), Some(60_000), 60_000),
        (600, Some(600_000), Some(600_000), Some(600_000), 300_000),
    ] {
        let option = Op::Set(IPPROTO_TCP, TCP_USER_TIMEOUT, user * 1_000);
        for (flying, answers, at) in [(true, false, silent), (true, true, closed_and_answered), (false, false, closed_and_silent), (false, true, closed_and_answered)] {
            let mut s = Stuck::new(flying, answers, core::slice::from_ref(&option));
            let ended = (0..1_000_000).step_by(200).find(|_| s.tick());
            assert_eq!(ended, at, "TCP_USER_TIMEOUT {user}, in flight {flying}, answers {answers}");
            let error = s.a.owner.execute(s.socket, Op::Get(SOL_SOCKET, SO_ERROR)).unwrap().value;
            assert_eq!(error, if ended.is_some() { ETIMEDOUT } else { 0 });
        }
        let clocks = VirtualClocks::default_virtual();
        let mut a = Node::ipv4(2, clocks.clone());
        let c = a.socket(SOCK_NONBLOCK);
        a.owner.execute(c, option).unwrap();
        assert_eq!(a.owner.execute(c, Op::Connect("10.73.0.3:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
        let ended = (0..1_000_000).step_by(200).find(|_| {
            a.step();
            a.drain_sent_ips();
            clocks.advance_all_us(200_000);
            a.owner.execute(c, Op::Get(SOL_SOCKET, SO_ERROR)).unwrap().value == ETIMEDOUT
        });
        assert_eq!(ended, Some(connect), "TCP_USER_TIMEOUT {user}, connect()");
    }
}

/// Contract #7 (`ntcp-ported/mtu_probe/basic-v4.pkt`):
/// Upward route-MTU probing on a live established IPv4 socket via `Owner`/`ntcp-host`.
#[test]
fn ipv4_established_socket_upward_mtu_probe_after_route_increase() {
    use ntcp_host::path::{AdminChange, AdminPolicy, AdminTarget};

    // Part 1: Exact `mtu_probe/basic-v4.pkt` sequence through `Owner` + `Op::SetDestinationRoute`.
    let clocks = VirtualClocks::new(1_000_000_000, 100_000, 1_700_000_000_000_000_000);
    let mut sc = SocketConfig::new("pmtud-v4", Ipv4Addr::new(10, 73, 0, 2), 128 << 20);
    sc.tcp.connection.pmtud = Some(ntcp::PmtudConfig::new(1500));
    sc.tcp.connection.timestamps = false;
    sc.tcp.connection.delayed_ack_us = 0;
    sc.tcp.connection.adaptive_ack = false;
    sc.tcp.connection.initial_window = ntcp::InitialWindow::Iw10;
    let peer_ip: IpAddr = "10.73.0.3".parse().unwrap();
    sc.routes.push((
        peer_ip,
        ntcp::RoutePolicy {
            mtu: Some(640),
            advertised_mss: Some(600),
            initial_search_low: Some(552),
            ..Default::default()
        },
    ));
    let mut srv_owner = Owner::with_config(
        Ipv4Addr::new(10, 73, 0, 2),
        (Ipv4Addr::new(10, 73, 0, 1), 24),
        [2; 32],
        None,
        sc.tcp.clone(),
    )
    .unwrap();
    srv_owner.virtual_clocks = Some(clocks.clone());
    srv_owner.apply_socket_config(&sc).unwrap();

    let l = srv_owner.execute(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64;
    srv_owner.execute(l, Op::Bind("10.73.0.2:8080".parse().unwrap())).unwrap();
    srv_owner.execute(l, Op::Listen(4)).unwrap();

    let ip_meta = ntcp::IpMetadata { source: peer_ip, destination: srv_owner.local };
    let enc = |seq: u32, ack: u32, flags: u8, opts: &[u8]| {
        let mut buf = vec![0u8; 128];
        let n = wire::encode(ip_meta, peer_hdr(40000, 8080, seq, ack, flags, 50000), opts, &[], &mut buf).unwrap();
        buf.truncate(n);
        buf
    };
    let poll_seg = |o: &mut Owner| -> Option<(wire::Header, usize)> {
        let mut buf = [0u8; 2048];
        let tx = o.endpoint.poll_transmit(o.now(), &mut buf, BUDGET).unwrap().packet?;
        let seg = wire::parse(tx.ip, &buf[..tx.len]).unwrap();
        Some((seg.header, seg.payload.len()))
    };

    // Complete 3WHS under route MTU 640 (advertises MSS 600).
    srv_owner.input(clocks.transport_us(), ip_meta, 0, &enc(100, 0, SYN, &[2, 4, 5, 180])).unwrap();
    let (sa_hdr, _) = poll_seg(&mut srv_owner).expect("SYN-ACK");
    srv_owner.input(clocks.transport_us(), ip_meta, 0, &enc(101, sa_hdr.sequence.wrapping_add(1), ACK, &[])).unwrap();
    srv_owner.events();
    let fd = srv_owner.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    let Handle::Connection(cid) = srv_owner.sockets[&fd].handle else { panic!() };
    srv_owner.execute(fd, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap();
    assert_eq!(srv_owner.endpoint.path_mtu_info(cid).unwrap().unwrap().current_mtu, 640);
    assert_eq!(srv_owner.endpoint.transport_info(cid).unwrap().mss, 600);

    // Raise route MTU on the LIVE established IPv4 socket to 1500.
    srv_owner
        .execute(
            0,
            Op::SetDestinationRoute(
                peer_ip,
                Some(ntcp::RoutePolicy {
                    mtu: Some(1500),
                    advertised_mss: Some(1460),
                    initial_search_low: Some(552),
                    ..Default::default()
                }),
            ),
        )
        .unwrap();

    // Write 4000 bytes: first segment is 986-byte upward probe, trailing segments stay at 600.
    clocks.advance_transport_us(100_000);
    assert_eq!(srv_owner.execute(fd, Op::Write(vec![0x42; 4000])).unwrap().value, 4000);
    let mut seg_lens = Vec::new();
    while let Some((_, plen)) = poll_seg(&mut srv_owner) {
        seg_lens.push(plen);
    }
    assert_eq!(seg_lens, vec![986, 600, 600, 600, 600, 600, 14]);
    assert_eq!(srv_owner.endpoint.path_mtu_info(cid).unwrap().unwrap().current_mtu, 640);

    // Peer ACKs all 4000 bytes (including the 986-byte probe) -> effective MTU rises to 1026 (MSS 986).
    srv_owner
        .input(clocks.transport_us(), ip_meta, 0, &enc(101, sa_hdr.sequence.wrapping_add(1 + 4000), ACK, &[]))
        .unwrap();
    assert_eq!(srv_owner.endpoint.path_mtu_info(cid).unwrap().unwrap().current_mtu, 1026);
    assert_eq!(srv_owner.endpoint.transport_info(cid).unwrap().mss, 986);

    // Subsequent 2000-byte write segments at the enlarged 986-byte MSS.
    clocks.advance_transport_us(100_000);
    assert_eq!(srv_owner.execute(fd, Op::Write(vec![0x43; 2000])).unwrap().value, 2000);
    let mut seg_lens2 = Vec::new();
    while let Some((_, plen)) = poll_seg(&mut srv_owner) {
        seg_lens2.push(plen);
    }
    assert_eq!(seg_lens2, vec![986, 986, 28]);

    // Part 2: Live established IPv4 socket probing upward through `Owner` + `ntcp-host` + `MockIo`.
    let clocks = VirtualClocks::new(1_000_000_000, 10_000, 1_700_000_000_000_000_000);
    let (mut a, mut b, c, srv, _) = established_pair(
        clocks.clone(),
        |cfg| { cfg.tcp.connection.timestamps = false; },
        |cfg| { cfg.tcp.connection.timestamps = false; },
    );
    let cid = a.cid(c);
    a.owner.execute(c, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap();

    // Lower the live route estimate via ntcp-host AdminPolicy to 640.
    let set_route_policy = |node: &mut Node, cid: ConnectionId, policy: AdminPolicy| {
        let now = node.clocks.transport_us();
        let route = node.owner.host.as_ref().unwrap().binding(cid).unwrap().snapshot.key().route();
        let h = node.owner.host.as_mut().unwrap();
        let cap = h.administration();
        let expected = h.admin_routes(&cap).unwrap().find(|r| r.route == route).unwrap().generation;
        let cand = h.admin_validate(&cap, now, AdminChange { target: AdminTarget::Route(route), expected, policy }).unwrap();
        h.admin_apply(&cap, &mut node.owner.endpoint, cand).unwrap();
    };
    set_route_policy(&mut a, cid, AdminPolicy { discovery_disabled: false, estimate: Some(640) });
    a.step();
    assert_eq!(a.owner.execute(c, Op::Get(IPPROTO_IP, IP_MTU)).unwrap().value, 640);
    assert_eq!(a.owner.endpoint.path_mtu_info(cid).unwrap().unwrap().current_mtu, 640);

    // Clear administrative cap so upward probing toward link MTU 1500 can proceed once retry timer elapses.
    set_route_policy(&mut a, cid, AdminPolicy { discovery_disabled: false, estimate: None });
    let retry_at = a.owner.host.as_ref().unwrap().binding(cid).unwrap().snapshot.retry_not_before();
    clocks.set_transport_us(retry_at.max(clocks.transport_us() + 10_000));
    a.step();

    // Send stream data across multiple probing rounds; observe live upward probe > 640 and growth to 1500.
    let mut saw_probe_above_640 = false;
    let mut expected_stream = Vec::new();
    let mut got_stream = Vec::new();
    for round in 0..12u8 {
        let chunk = vec![0x30 + round; 8000];
        expected_stream.extend_from_slice(&chunk);
        assert_eq!(a.owner.execute(c, Op::Write(chunk)).unwrap().value, 8000);
        for _ in 0..16 {
            clocks.advance_transport_us(20_000);
            a.step();
            let a_pkts = a.drain_sent_ips();
            for p in &a_pkts {
                if p.len() > 640 {
                    saw_probe_above_640 = true;
                }
                b.queue_rx_ip(p);
            }
            b.step();
            for p in b.drain_sent_ips() {
                a.queue_rx_ip(&p);
            }
            while let Ok(r) = b.owner.execute(srv, Op::Read(BYTES)) {
                if r.bytes.is_empty() { break; }
                got_stream.extend(r.bytes);
            }
            if got_stream.len() == expected_stream.len() { break; }
        }
        if a.owner.endpoint.path_mtu_info(cid).unwrap().unwrap().current_mtu == 1500 {
            break;
        }
        let next_retry = a.owner.host.as_ref().unwrap().binding(cid).unwrap().snapshot.retry_not_before();
        if next_retry > clocks.transport_us() {
            clocks.set_transport_us(next_retry);
        }
    }
    assert!(saw_probe_above_640, "live IPv4 socket must emit upward MTU probe > 640");
    assert_eq!(a.owner.endpoint.path_mtu_info(cid).unwrap().unwrap().current_mtu, 1500);
    assert_eq!(a.owner.execute(c, Op::Get(IPPROTO_IP, IP_MTU)).unwrap().value, 1500);
    assert_eq!(got_stream, expected_stream);
}

/// Contract #13 (`smoke/connecting-send.pkt`):
/// Nonblocking `send()`/`MSG_DONTWAIT` during `SYN_SENT` returns `EAGAIN` (non-TFO),
/// while blocking `send()` pauses in `SYN_SENT` and immediately transmits on `SYN-ACK`.
#[test]
fn connecting_send_nonblocking_eagain_and_blocking_flushes_on_syn_ack() {
    let clocks = VirtualClocks::default_virtual();
    let (mut a, mut b) = (Node::ipv4(2, clocks.clone()), Node::ipv4(3, clocks));
    let l = b.socket(SOCK_NONBLOCK);
    b.owner.execute(l, Op::Bind("10.73.0.3:8080".parse().unwrap())).unwrap();
    b.owner.execute(l, Op::Listen(4)).unwrap();

    let c = a.socket(SOCK_NONBLOCK);
    assert_eq!(a.owner.execute(c, Op::Connect("10.73.0.3:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
    let syn = a.capture_ip_strict();
    assert_eq!(parse_tcp(&syn).1.header.flags & SYN, SYN);
    assert!(parse_tcp(&syn).1.payload.is_empty());

    // Nonblocking send (SOCK_NONBLOCK) while in SYN_SENT -> EAGAIN.
    let payload = b"abcd";
    assert_eq!(a.owner.execute(c, send_op(payload, 0)).unwrap_err(), EAGAIN);
    // Blocking socket with MSG_DONTWAIT while in SYN_SENT -> EAGAIN.
    a.owner.execute(c, Op::Flags(F_SETFL, 0)).unwrap();
    assert_eq!(a.owner.execute(c, send_op(payload, MSG_DONTWAIT)).unwrap_err(), EAGAIN);

    // Blocking send (Op::Wait(Op::Send)) pauses in SYN_SENT without emitting data.
    let send_rx = a.enqueue_wait(c, send_op(payload, 0), Some(Duration::from_secs(1)));
    a.step();
    assert!(send_rx.try_recv().is_err());
    a.assert_no_tx();

    // Deliver SYN -> peer emits SYN-ACK -> deliver SYN-ACK to client -> client completes 3WHS,
    // wakes blocking send (returns 4), and immediately transmits payload!
    b.inject_ip_and_step(&syn);
    let syn_ack = b.pop_sent_ip().expect("SYN-ACK");
    a.inject_ip_and_step(&syn_ack);
    assert_eq!(send_rx.try_recv().unwrap().unwrap().value, 4);

    // Client must emit 3WHS ACK + payload segment (possibly coalesced or back-to-back); deliver to server.
    let mut tx_pkts = a.drain_sent_ips();
    a.step();
    tx_pkts.extend(a.drain_sent_ips());
    assert!(
        tx_pkts.iter().any(|p| parse_tcp(p).1.payload == payload),
        "queued payload must flush immediately on SYN-ACK"
    );
    for p in tx_pkts {
        b.inject_ip_and_step(&p);
    }
    let srv = b.owner.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    assert_eq!(b.owner.execute(srv, Op::Read(16)).unwrap().bytes, payload);
}

/// Defect #7 hardening: `Op::Transfer` (`splice` AND `sendfile`) under a single 16 KiB `TxChunkSlab`
/// witnesses partial acceptance (`<= 16 KiB`) without panicking and completes cleanly across chunk reuse.
#[test]
fn transfer_splice_and_sendfile_partial_under_16k_tx_chunk_slab() {
    static VTABLE: ntcp_io::slab::TxChunkSlabVtable<ntcp_io::mem::AlignedRegion> =
        ntcp_io::slab::TxChunkSlabVtable::new();

    let make_pair_16k = || {
        let clocks = VirtualClocks::default_virtual();
        let mut ca = SocketConfig::new("l2a-16k", Ipv4Addr::new(10, 73, 0, 2), 128 << 20);
        ca.io.prefix = Some(24);
        ca.io.egress_capacity = 8;
        ca.tcp.connection.delayed_ack_us = 0;
        ca.tcp.connection.adaptive_ack = false;
        let mut cb = SocketConfig::new("l2b-16k", Ipv4Addr::new(10, 73, 0, 3), 128 << 20);
        cb.io.prefix = Some(24);
        cb.io.egress_capacity = 8;
        cb.tcp.connection.delayed_ack_us = 0;
        cb.tcp.connection.adaptive_ack = false;
        let mut a = Node::new(ca, 1500, clocks.clone(), [2, 0, 0, 0, 0, 2], [2, 0, 0, 0, 0, 3], |_| {});
        let mem = ntcp_io::mem::AlignedRegion::allocate(16 * 1024, ntcp_io::mem::HugepagePolicy::RegularOnly).unwrap();
        let slab = ntcp_io::slab::TxChunkSlab::from_memory(mem, 1, 16 * 1024, &VTABLE).unwrap();
        a.owner.endpoint.enable_tx_chunk_source(Box::new(slab.source())).unwrap();
        a.owner.tx_chunk_size = Some(16 * 1024);
        let mut b = Node::new(cb, 1500, clocks, [2, 0, 0, 0, 0, 3], [2, 0, 0, 0, 0, 2], |_| {});
        let l = b.socket(SOCK_NONBLOCK);
        b.owner.execute(l, Op::Bind("10.73.0.3:8080".parse().unwrap())).unwrap();
        b.owner.execute(l, Op::Listen(16)).unwrap();
        let c = a.socket(SOCK_NONBLOCK);
        assert_eq!(a.owner.execute(c, Op::Connect("10.73.0.3:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
        step_exchange(&mut a, &mut b);
        let srv = b.owner.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
        (a, b, c, srv, l)
    };

    // 1. Pipe-to-socket Op::Transfer (splice path) with 32 KiB payload under 1 x 16 KiB TX chunk.
    let (mut a, mut b, c, srv, _) = make_pair_16k();
    let payload: Vec<u8> = (0..32 * 1024).map(|i| (i % 251) as u8).collect();
    let (mut src, mut stg) = ([-1i32; 2], [-1i32; 2]);
    unsafe {
        assert_eq!(syscall(SYS_pipe2, src.as_mut_ptr(), O_NONBLOCK | O_CLOEXEC), 0);
        assert_eq!(syscall(SYS_pipe2, stg.as_mut_ptr(), O_NONBLOCK | O_CLOEXEC), 0);
        assert_eq!(syscall(SYS_write, src[1], payload.as_ptr(), payload.len()), payload.len() as i64);
    }
    let _fds: Vec<_> = src.into_iter().chain(stg).map(Retained).collect();
    let pipe_avail = |fd: i32| {
        let mut n = 0i32;
        assert_eq!(unsafe { syscall(SYS_ioctl, fd, FIONREAD, &mut n) }, 0);
        n as usize
    };

    let first = a
        .owner
        .execute(c, Op::Transfer { source: src[0], staging: stg, offset: None, count: payload.len(), flags: 0 })
        .unwrap()
        .value as usize;
    // Target-state arrival assertion: partial acceptance strictly witnessed!
    assert!(first > 0 && first <= 16 * 1024 && first < payload.len(), "expected partial splice <= 16 KiB, got {first}");
    assert_eq!(pipe_avail(src[0]), payload.len() - first);

    let mut total_sent = first;
    let mut received = Vec::new();
    for _ in 0..64 {
        step_exchange(&mut a, &mut b);
        while let Ok(r) = b.owner.execute(srv, Op::Read(BYTES)) {
            if r.bytes.is_empty() { break; }
            received.extend(r.bytes);
        }
        if total_sent < payload.len() {
            if let Ok(rep) = a.owner.execute(
                c,
                Op::Transfer { source: src[0], staging: stg, offset: None, count: payload.len() - total_sent, flags: 0 },
            ) {
                if rep.value > 0 {
                    total_sent += rep.value as usize;
                }
            }
        }
        if total_sent == payload.len() && received.len() == payload.len() {
            break;
        }
    }
    assert_eq!(total_sent, payload.len());
    assert_eq!(received, payload);
    assert_eq!(pipe_avail(src[0]), 0);

    // 2. File-to-socket Op::Transfer (sendfile path) with 32 KiB payload under 1 x 16 KiB TX chunk.
    let (mut a, mut b, c, srv, _) = make_pair_16k();
    let mut stg2 = [-1i32; 2];
    let mfd = unsafe { syscall(SYS_memfd_create, c"ntcp-sf-16k".as_ptr(), MFD_CLOEXEC) as i32 };
    assert!(mfd >= 0);
    let _mfd_guard = Retained(mfd);
    unsafe {
        assert_eq!(syscall(SYS_pipe2, stg2.as_mut_ptr(), O_NONBLOCK | O_CLOEXEC), 0);
        assert_eq!(syscall(SYS_write, mfd, payload.as_ptr(), payload.len()), payload.len() as i64);
    }
    let _stg2_guards = stg2.map(Retained);

    let mut off: off_t = 0;
    let first_sf = a
        .owner
        .execute(
            c,
            Op::Transfer {
                source: mfd,
                staging: stg2,
                offset: Some(&mut off as *mut off_t as usize),
                count: payload.len(),
                flags: 0,
            },
        )
        .unwrap()
        .value as usize;
    assert!(first_sf > 0 && first_sf <= 16 * 1024 && first_sf < payload.len(), "expected partial sendfile <= 16 KiB, got {first_sf}");
    assert_eq!(off as usize, first_sf);

    let mut sf_sent = first_sf;
    let mut sf_received = Vec::new();
    for _ in 0..64 {
        step_exchange(&mut a, &mut b);
        while let Ok(r) = b.owner.execute(srv, Op::Read(BYTES)) {
            if r.bytes.is_empty() { break; }
            sf_received.extend(r.bytes);
        }
        if sf_sent < payload.len() {
            if let Ok(rep) = a.owner.execute(
                c,
                Op::Transfer {
                    source: mfd,
                    staging: stg2,
                    offset: Some(&mut off as *mut off_t as usize),
                    count: payload.len() - sf_sent,
                    flags: 0,
                },
            ) {
                if rep.value > 0 {
                    sf_sent += rep.value as usize;
                }
            }
        }
        if sf_sent == payload.len() && sf_received.len() == payload.len() {
            break;
        }
    }
    assert_eq!(sf_sent, payload.len());
    assert_eq!(off as usize, payload.len());
    assert_eq!(sf_received, payload);
}

/// Defect #9 (9A, 9B, 9C) + Contract #8 (`epoll_out_edge*`, `notsent_lowat*`, `epoll_in_edge`):
/// Multi-alias `EPOLLET` + `TCP_NOTSENT_LOWAT` + `sk_stream_min_wspace` write hysteresis +
/// dupACK non-wakeup + unpolled edge retention + `epoll_in_edge`.
///
/// Calls `readiness::ntcp_managed_epoll_wait` DIRECTLY after ACK/window drain WITHOUT calling
/// `poll()` or `Op::Ready` first, deterministically catching:
/// - 9A (`readiness.rs:411` multi-alias fanout),
/// - 9B (`runtime.rs:1614` `EPOLLOUT` rising-edge generation bump),
/// - 9C (`runtime.rs:1345,1357` `queue_transmitting()` in `Owner::events()`).
#[test]
fn epollet_multi_alias_notsent_lowat_hysteresis_and_ack_drain_edges() {
    let clocks = VirtualClocks::new(1_000_000_000, 10_000, 1_700_000_000_000_000_000);
    let local = Ipv4Addr::new(10, 73, 0, 2);
    let peer = Ipv4Addr::new(10, 73, 0, 3);
    let mut cfg = SocketConfig::new("epollet", local, 128 << 20);
    cfg.io.prefix = Some(24);
    cfg.io.egress_capacity = 8;
    cfg.tcp.connection.delayed_ack_us = 0;
    cfg.tcp.connection.adaptive_ack = false;
    cfg.tcp.connection.timestamps = false;
    cfg.tcp.connection.nagle = false;
    cfg.tcp.connection.initial_window = ntcp::InitialWindow::Iw10;
    let mut srv = Node::new(cfg, 1500, clocks.clone(), [2, 0, 0, 0, 0, 2], [2, 0, 0, 0, 0, 3], |_| {});

    let l = srv.socket(SOCK_NONBLOCK);
    srv.owner.execute(l, Op::Bind(SocketAddr::new(local.into(), 8080))).unwrap();
    srv.owner.execute(l, Op::Listen(4)).unwrap();

    // Scripted peer opens with MSS=1000, wscale=0, initial window=0 (matching epoll_out_edge*.pkt).
    let syn = ipv4_tcp(
        peer, local, peer_hdr(40000, 8080, 100, 0, SYN, 32792),
        &[2, 4, 3, 232, 4, 2, 1, 1, 1, 3, 3, 0], &[],
    );
    srv.inject_ip_and_step(&syn);
    let sa_pkt = srv.pop_sent_ip().expect("SYN-ACK");
    let (_, sa) = parse_tcp(&sa_pkt);
    let mut snd_seq = sa.header.sequence.wrapping_add(1);
    clocks.advance_transport_us(100_000);
    let ack0 = ipv4_tcp(peer, local, peer_hdr(40000, 8080, 101, snd_seq, ACK, 0), &[], &[]);
    srv.inject_ip_and_step(&ack0);

    let id = srv.owner.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    srv.owner.execute(id, Op::Set(SOL_SOCKET, SO_SNDBUF, 4000)).unwrap();
    assert_eq!(srv.owner.execute(id, Op::Get(SOL_SOCKET, SO_SNDBUF)).unwrap().value, 8000);
    srv.owner.execute(id, Op::Set(IPPROTO_TCP, TCP_NOTSENT_LOWAT, 4000)).unwrap();
    assert_eq!(srv.owner.execute(id, Op::Get(IPPROTO_TCP, TCP_NOTSENT_LOWAT)).unwrap().value, 4000);

    let mut bridge = EpollBridge::new();
    let fd = bridge.install_fd(id);
    let alias = bridge.dup_alias(fd, id);
    let epfd = bridge.epoll_create();
    for reg in [fd, alias] {
        assert_eq!(bridge.epoll_ctl(epfd, EPOLL_CTL_ADD, reg, (EPOLLOUT | EPOLLIN | EPOLLET) as u32, reg as u64), 0);
    }

    let expect_edges = |owner: &mut Owner, want_count: usize, want_event: u32| {
        let evs = bridge.epoll_wait(owner, epfd, 2);
        assert_eq!(evs.len(), want_count, "unexpected epoll_wait event count: {evs:?}");
        if want_count == 2 {
            let mut got_ids: Vec<u64> = evs.iter().map(|e| e.u64).collect();
            got_ids.sort_unstable();
            let mut want_ids = vec![fd as u64, alias as u64];
            want_ids.sort_unstable();
            assert_eq!(got_ids, want_ids, "both dup aliases must wake on EPOLLET");
            for e in &evs {
                let ev_bits = e.events;
                assert_ne!(ev_bits & want_event, 0, "expected event bit {want_event:#x}, got {ev_bits:#x}");
            }
        }
    };

    // Initial registration sees EPOLLOUT on both aliases, then quiet.
    expect_edges(&mut srv.owner, 2, EPOLLOUT as u32);
    expect_edges(&mut srv.owner, 0, 0);

    // Cycle 1 (`epoll_out_edge_notsent_lowat.pkt`): partial write without EAGAIN, dupACK non-wakeup,
    // staged ACKs, then `ack 6001 win 2000` causes `service_egress()` to transmit `6001..8001` so
    // `unsent` drops 2000 -> 0 (< lowat/2) AFTER the first `events()` call!
    let big = vec![0x77u8; 59_000];
    assert_eq!(srv.owner.execute(id, send_op(&big, 0)).unwrap().value, 8000);
    expect_edges(&mut srv.owner, 0, 0);

    // DupACK with win=0 must NOT spuriously wake EPOLLET.
    let dup_ack = ipv4_tcp(peer, local, peer_hdr(40000, 8080, 101, snd_seq, ACK, 0), &[], &[]);
    srv.inject_ip_and_step(&dup_ack);
    expect_edges(&mut srv.owner, 0, 0);

    // Window reopen + ACKs 2001, 4001: still blocked (unsent stays >= 2000).
    for ack_delta in [0u32, 2000, 4000] {
        clocks.advance_transport_us(10_000);
        let pkt = ipv4_tcp(peer, local, peer_hdr(40000, 8080, 101, snd_seq.wrapping_add(ack_delta), ACK, 2000), &[], &[]);
        srv.inject_ip_and_step(&pkt);
        let emitted: usize = srv.drain_sent_ips().iter().map(|p| parse_tcp(p).1.payload.len()).sum();
        assert_eq!(emitted, 2000, "expected 2000 bytes emitted for ack_delta={ack_delta}");
        expect_edges(&mut srv.owner, 0, 0);
    }

    // ACK 6001 win 2000: BEFORE service_egress unsent==2000 (not writable); service_egress transmits
    // final 2000 bytes -> unsent==0 (< 2000) -> writable flips 0->1 -> second events() publishes via queue_transmitting()!
    // Directly call epoll_wait WITHOUT calling poll() or Op::Ready first!
    clocks.advance_transport_us(10_000);
    let ack6001 = ipv4_tcp(peer, local, peer_hdr(40000, 8080, 101, snd_seq.wrapping_add(6000), ACK, 2000), &[], &[]);
    srv.inject_ip_and_step(&ack6001);
    let emitted: usize = srv.drain_sent_ips().iter().map(|p| parse_tcp(p).1.payload.len()).sum();
    assert_eq!(emitted, 2000);
    expect_edges(&mut srv.owner, 2, EPOLLOUT as u32);
    expect_edges(&mut srv.owner, 0, 0);

    // Final ACK 8001 while already writable must NOT re-trigger EPOLLET.
    clocks.advance_transport_us(10_000);
    snd_seq = snd_seq.wrapping_add(8000);
    let ack8001 = ipv4_tcp(peer, local, peer_hdr(40000, 8080, 101, snd_seq, ACK, 2000), &[], &[]);
    srv.inject_ip_and_step(&ack8001);
    expect_edges(&mut srv.owner, 0, 0);

    // Cycle 2: Pure window-reopen unsent drain (NO ACKed bytes at all!) -> catches 9C independently of Signal::Acknowledged.
    // Set peer window = 0, write 3000 bytes (< 4000 so send_space == 5000 >= min_wspace, ONLY unsent >= 2000 blocks!).
    let win0 = ipv4_tcp(peer, local, peer_hdr(40000, 8080, 101, snd_seq, ACK, 0), &[], &[]);
    srv.inject_ip_and_step(&win0);
    assert_eq!(srv.owner.execute(id, send_op(&big[..3000], 0)).unwrap().value, 3000);
    expect_edges(&mut srv.owner, 0, 0);
    // Pure window update (same ack, win = 4000): NO bytes ACKed, service_egress transmits all 3000 -> unsent drops to 0!
    clocks.advance_transport_us(10_000);
    let win_open = ipv4_tcp(peer, local, peer_hdr(40000, 8080, 101, snd_seq, ACK, 4000), &[], &[]);
    srv.inject_ip_and_step(&win_open);
    let emitted: usize = srv.drain_sent_ips().iter().map(|p| parse_tcp(p).1.payload.len()).sum();
    assert_eq!(emitted, 3000);
    // Directly call epoll_wait WITHOUT calling poll() or Op::Ready first!
    expect_edges(&mut srv.owner, 2, EPOLLOUT as u32);
    expect_edges(&mut srv.owner, 0, 0);
    snd_seq = snd_seq.wrapping_add(3000);
    srv.inject_ip_and_step(&ipv4_tcp(peer, local, peer_hdr(40000, 8080, 101, snd_seq, ACK, 0), &[], &[]));

    // Cycle 3: Unpolled edge retention (`epoll_out_edge*.pkt` cycle 3).
    // Fill buffer (8000 bytes), NEVER call epoll_wait while blocked, drain all ACKs, then epoll_wait MUST still fire both aliases!
    assert_eq!(srv.owner.execute(id, send_op(&big, 0)).unwrap().value, 8000);
    for ack_delta in [0u32, 2000, 4000, 6000, 8000] {
        clocks.advance_transport_us(10_000);
        srv.inject_ip_and_step(&ipv4_tcp(peer, local, peer_hdr(40000, 8080, 101, snd_seq.wrapping_add(ack_delta), ACK, 2000), &[], &[]));
        let _ = srv.drain_sent_ips();
    }
    snd_seq = snd_seq.wrapping_add(8000);
    expect_edges(&mut srv.owner, 2, EPOLLOUT as u32);
    expect_edges(&mut srv.owner, 0, 0);

    // Cycle 4: `sk_stream_min_wspace` hysteresis without LOWAT (`TCP_NOTSENT_LOWAT = u32::MAX`).
    srv.owner.execute(id, Op::Set(IPPROTO_TCP, TCP_NOTSENT_LOWAT, -1)).unwrap();
    expect_edges(&mut srv.owner, 2, EPOLLOUT as u32);
    expect_edges(&mut srv.owner, 0, 0);
    srv.inject_ip_and_step(&ipv4_tcp(peer, local, peer_hdr(40000, 8080, 101, snd_seq, ACK, 0), &[], &[]));
    assert_eq!(srv.owner.execute(id, send_op(&big, 0)).unwrap().value, 8000);
    expect_edges(&mut srv.owner, 0, 0);
    // ack+0 (win 2000): emits 2000, 8000 queued -> 0; ack+2000: frees 2000 of 6000 (< half) -> 0;
    // ack+4000: frees 4000 of 4000 (>= half) -> wakes both aliases!
    for (ack_delta, expect_wake) in [(0u32, 0usize), (2000, 0), (4000, 2)] {
        clocks.advance_transport_us(10_000);
        srv.inject_ip_and_step(&ipv4_tcp(peer, local, peer_hdr(40000, 8080, 101, snd_seq.wrapping_add(ack_delta), ACK, 2000), &[], &[]));
        let _ = srv.drain_sent_ips();
        expect_edges(&mut srv.owner, expect_wake, EPOLLOUT as u32);
    }
    expect_edges(&mut srv.owner, 0, 0);
    for ack_delta in [6000u32, 8000] {
        clocks.advance_transport_us(10_000);
        srv.inject_ip_and_step(&ipv4_tcp(peer, local, peer_hdr(40000, 8080, 101, snd_seq.wrapping_add(ack_delta), ACK, 2000), &[], &[]));
        let _ = srv.drain_sent_ips();
    }
    snd_seq = snd_seq.wrapping_add(8000);

    // Cycle 5: Global `SocketPolicy.notsent_lowat` inheritance when socket raw LOWAT == 0.
    srv.owner.socket_policy.notsent_lowat = 4000;
    srv.owner.execute(id, Op::Set(IPPROTO_TCP, TCP_NOTSENT_LOWAT, 0)).unwrap();
    expect_edges(&mut srv.owner, 2, EPOLLOUT as u32);
    expect_edges(&mut srv.owner, 0, 0);
    srv.inject_ip_and_step(&ipv4_tcp(peer, local, peer_hdr(40000, 8080, 101, snd_seq, ACK, 0), &[], &[]));
    assert_eq!(srv.owner.execute(id, send_op(&big[..1999], 0)).unwrap().value, 1999);
    // Still writable (1999 < 2000); writing 1 more byte hits 2000 -> drops EPOLLOUT.
    assert_eq!(srv.owner.execute(id, send_op(&big[..1], 0)).unwrap().value, 1);
    expect_edges(&mut srv.owner, 0, 0);
    // Raising TCP_NOTSENT_LOWAT to u32::MAX makes socket immediately writable and wakes both aliases.
    srv.owner.execute(id, Op::Set(IPPROTO_TCP, TCP_NOTSENT_LOWAT, -1)).unwrap();
    expect_edges(&mut srv.owner, 2, EPOLLOUT as u32);
    expect_edges(&mut srv.owner, 0, 0);
    // Restoring raw 0 re-applies global lowat 4000 (not writable).
    srv.owner.execute(id, Op::Set(IPPROTO_TCP, TCP_NOTSENT_LOWAT, 0)).unwrap();
    expect_edges(&mut srv.owner, 0, 0);

    // Cycle 6 (`upstream/epoll/epoll_in_edge.pkt`): EPOLLET read edges across both aliases.
    srv.inject_ip_and_step(&ipv4_tcp(peer, local, peer_hdr(40000, 8080, 101, snd_seq, PSH | ACK, 65535), &[], b"hello"));
    let _ = srv.drain_sent_ips();
    // Drain any EPOLLOUT triggered by window opening alongside EPOLLIN.
    expect_edges(&mut srv.owner, 2, EPOLLIN as u32);
    expect_edges(&mut srv.owner, 0, 0);
    // Partial read does NOT re-trigger EPOLLET.
    assert_eq!(srv.owner.execute(id, Op::Read(2)).unwrap().bytes, b"he");
    expect_edges(&mut srv.owner, 0, 0);
    // New data arrival re-triggers EPOLLET on both aliases!
    srv.inject_ip_and_step(&ipv4_tcp(peer, local, peer_hdr(40000, 8080, 106, snd_seq, PSH | ACK, 65535), &[], b"world"));
    let _ = srv.drain_sent_ips();
    expect_edges(&mut srv.owner, 2, EPOLLIN as u32);
    expect_edges(&mut srv.owner, 0, 0);
    assert_eq!(srv.owner.execute(id, Op::Read(16)).unwrap().bytes, b"lloworld");
}

/// Contract #10 (`upstream/zerocopy/epoll_{edge,exclusive,oneshot}.pkt`):
/// End-to-end `SO_ZEROCOPY` + `EPOLLERR` coalescing (`ee_info=0..=ee_data=2`) under
/// `EPOLLET`, `EPOLLET | EPOLLEXCLUSIVE`, and `EPOLLONESHOT` (`EPOLL_CTL_MOD` rearm).
#[test]
fn zerocopy_epoll_edge_exclusive_and_oneshot_errqueue_coalescing() {
    let parse_zc_errqueue = |owner: &mut Owner, id: u64| -> (u8, u32, u32) {
        let mut ctrl = [0u8; 64];
        let mut h: msghdr = unsafe { std::mem::zeroed() };
        h.msg_control = ctrl.as_mut_ptr().cast();
        h.msg_controllen = ctrl.len();
        owner.execute(id, Op::ErrorQueueTo((&mut h as *mut msghdr) as usize)).unwrap();
        assert_eq!(h.msg_flags & MSG_ERRQUEUE, MSG_ERRQUEUE);
        // Layout: cmsghdr (16 bytes) + sock_extended_err (16 bytes):
        // offset 16..20 ee_errno, 20 ee_origin, 21 ee_type, 22 ee_code, 23 ee_pad, 24..28 ee_info, 28..32 ee_data.
        let origin = ctrl[20];
        let ee_info = u32::from_ne_bytes(ctrl[24..28].try_into().unwrap());
        let ee_data = u32::from_ne_bytes(ctrl[28..32].try_into().unwrap());
        (origin, ee_info, ee_data)
    };

    for mode in ["edge", "exclusive", "oneshot"] {
        let clocks = VirtualClocks::default_virtual();
        let (mut a, mut b, c, srv, _) = established_pair(clocks, |_| {}, |_| {});
        a.owner.execute(c, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
        a.owner.execute(c, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap();

        let mut bridge = EpollBridge::new();
        let fd = bridge.install_fd(c);
        let ep1 = bridge.epoll_create();
        let ep2 = (mode == "exclusive").then(|| bridge.epoll_create());

        let ev_flags = match mode {
            "edge" => (EPOLLOUT | EPOLLET) as u32,
            "exclusive" => (EPOLLOUT | EPOLLET | EPOLLEXCLUSIVE) as u32,
            _ => (EPOLLOUT | EPOLLONESHOT) as u32,
        };
        assert_eq!(bridge.epoll_ctl(ep1, EPOLL_CTL_ADD, fd, ev_flags, 101), 0);
        if let Some(ep2) = ep2 {
            assert_eq!(bridge.epoll_ctl(ep2, EPOLL_CTL_ADD, fd, ev_flags, 102), 0);
        }

        // For edge/exclusive, drain initial EPOLLOUT edge first.
        if mode != "oneshot" {
            let init = bridge.epoll_wait(&mut a.owner, ep1, 1);
            assert_eq!(init.len(), 1, "{mode}: initial EPOLLOUT");
            let ev_bits = init[0].events;
            assert_eq!(ev_bits, EPOLLOUT as u32);
            assert!(bridge.epoll_wait(&mut a.owner, ep1, 1).is_empty());
            if let Some(ep2) = ep2 {
                assert!(bridge.epoll_wait(&mut a.owner, ep2, 1).is_empty(), "exclusive second epfd must not double-wake");
            }
        }

        // Two MSG_ZEROCOPY sends -> completions 0 and 1 coalesce; epoll wakes with EPOLLERR | EPOLLOUT once.
        for chunk in [b"zc-0", b"zc-1"] {
            assert_eq!(a.owner.execute(c, send_op(chunk, MSG_ZEROCOPY)).unwrap().value, 4);
        }
        step_exchange(&mut a, &mut b);
        assert_eq!(b.owner.execute(srv, Op::Read(32)).unwrap().bytes, b"zc-0zc-1");

        let evs = bridge.epoll_wait(&mut a.owner, ep1, 1);
        assert_eq!(evs.len(), 1, "{mode}: first zerocopy EPOLLERR wake");
        let ev_bits = evs[0].events;
        assert_eq!(ev_bits, (EPOLLOUT | EPOLLERR) as u32);
        assert!(bridge.epoll_wait(&mut a.owner, ep1, 1).is_empty(), "{mode}: second epoll_wait must return 0");
        if let Some(ep2) = ep2 {
            assert!(bridge.epoll_wait(&mut a.owner, ep2, 1).is_empty(), "exclusive second epfd must stay quiet");
        }

        // Third MSG_ZEROCOPY send -> completion 2 coalesces into 0..=2.
        assert_eq!(a.owner.execute(c, send_op(b"zc-2", MSG_ZEROCOPY)).unwrap().value, 4);
        step_exchange(&mut a, &mut b);
        assert_eq!(b.owner.execute(srv, Op::Read(32)).unwrap().bytes, b"zc-2");

        if mode == "oneshot" {
            // Suppressed under EPOLLONESHOT until EPOLL_CTL_MOD rearms!
            assert!(bridge.epoll_wait(&mut a.owner, ep1, 1).is_empty(), "oneshot must suppress 3rd send before rearm");
            assert_eq!(bridge.epoll_ctl(ep1, EPOLL_CTL_MOD, fd, ev_flags, 101), 0);
            let rearmed = bridge.epoll_wait(&mut a.owner, ep1, 1);
            assert_eq!(rearmed.len(), 1, "oneshot must fire after EPOLL_CTL_MOD rearm");
            let ev_bits = rearmed[0].events;
            assert_eq!(ev_bits, (EPOLLOUT | EPOLLERR) as u32);
            assert!(bridge.epoll_wait(&mut a.owner, ep1, 1).is_empty());
        } else {
            let third = bridge.epoll_wait(&mut a.owner, ep1, 1);
            assert_eq!(third.len(), 1, "{mode}: 3rd send must re-fire EPOLLERR | EPOLLOUT");
            let ev_bits = third[0].events;
            assert_eq!(ev_bits, (EPOLLOUT | EPOLLERR) as u32);
            assert!(bridge.epoll_wait(&mut a.owner, ep1, 1).is_empty());
            if let Some(ep2) = ep2 {
                assert!(bridge.epoll_wait(&mut a.owner, ep2, 1).is_empty());
            }
        }

        // Single MSG_ERRQUEUE read drains the entire coalesced range ee_info=0..=ee_data=2!
        assert_eq!(parse_zc_errqueue(&mut a.owner, c), (5, 0, 2));
        // Error queue is now empty.
        let mut h: msghdr = unsafe { std::mem::zeroed() };
        assert_eq!(a.owner.execute(c, Op::ErrorQueueTo((&mut h as *mut msghdr) as usize)).unwrap_err(), EAGAIN);
    }
}

#[test]
fn the_limit_knows_the_copy_buffer_and_the_splice_pipe_from_the_start() {
    let node = Node::ipv4(2, VirtualClocks::default_virtual());
    let owner = &node.owner;
    let others = owner.defaults.output_reservations_charge(8, 0, None).unwrap() + owner.endpoint.fast_open_key_registry_usage().1;
    assert_eq!(owner.copy.len(), COPY_BYTES);
    let fixed = COPY_BYTES + file_transfer::STAGING_BYTES;
    // With the other stores. `a_limit_has_room_for_the_owners_buffers_and_one_connection_or_is_refused` has the exact sum.
    assert!(owner.endpoint.buffer_bytes() >= others + fixed, "{} {others}", owner.endpoint.buffer_bytes());
}
