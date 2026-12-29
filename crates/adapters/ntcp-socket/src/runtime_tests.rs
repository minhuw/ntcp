// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;
use crate::test_support::run_child;
use crate::timestamping as ts;
use ntcp_clock::TransportSample;

#[path = "large_write_tests.rs"]
mod large_write_tests;
#[path = "timestamp_tests.rs"]
pub(super) mod timestamp_tests;

use large_write_tests::{advance, logical_request};
use timestamp_tests::{timestamp_records, timestamp_set};

fn owner(last: u8) -> Owner { owner_with_config(last, SocketConfig::new("test", Ipv4Addr::new(10, 73, 0, last), 128 << 20).tcp) }
fn owner_with_config(last: u8, config: EndpointConfig) -> Owner {
    Owner::with_config(Ipv4Addr::new(10, 73, 0, last), (Ipv4Addr::new(10, 73, 0, 1), 24), [last; 32], None, config).unwrap()
}
pub(super) fn new(o: &mut Owner, flags: i32) -> u64 { o.execute(0, Op::New(flags)).unwrap().value as u64 }
fn cid_of(o: &Owner, id: u64) -> ConnectionId { let Handle::Connection(c) = o.sockets[&id].handle else { panic!() }; c }
pub(super) fn ip_packet(owner: &Owner, tx: ntcp::Transmit, tcp: &[u8]) -> Vec<u8> {
    let h = crate::ip::header_len(tx.ip.source);
    let mut pkt = vec![0; h + tcp.len()]; pkt[h..].copy_from_slice(tcp);
    let n = crate::ip::encode(&mut pkt, tx, &[], (owner.now() / 1000) as u32, tx.len).unwrap();
    pkt.truncate(n); pkt
}
pub(super) fn poll_packet(owner: &mut Owner) -> Option<Vec<u8>> {
    let mut tcp = vec![0; owner.output_packet_len() - crate::ip::header_len(owner.local)];
    let cp = ClockPair::sample(owner).unwrap();
    let tx = owner.endpoint.poll_transmit(owner.now(), &mut tcp, BUDGET).unwrap().packet?;
    let pkt = ip_packet(owner, tx, &tcp[..tx.len]);
    owner.timestamp_packet(tx.tx_timestamp, &pkt); owner.drain_timestamps(cp); Some(pkt)
}
pub(super) fn pump(a: &mut Owner, b: &mut Owner) {
    for _ in 0..32 {
        let mut prog = false;
        for rev in [false, true] {
            let (from, to) = if rev { (&mut *b, &mut *a) } else { (&mut *a, &mut *b) };
            for _ in 0..32 {
                let (mut bytes, cp) = ([0u8; 1480], ClockPair::sample(from).unwrap());
                let Some(p) = from.endpoint.poll_transmit(from.now(), &mut bytes, 32).unwrap().packet else { break };
                let frame = ip_packet(from, p, &bytes[..p.len]);
                from.timestamp_packet(p.tx_timestamp, &frame); from.drain_timestamps(cp);
                from.software_transmitted(p.tx_timestamp, timestamps::realtime());
                to.input(to.now(), p.ip, p.dscp << 2 | p.ecn, &bytes[..p.len]).unwrap(); prog = true;
            }
            from.events(); to.events();
        }
        if !prog { break; }
    }
}
pub(super) fn pair() -> (Owner, Owner, u64, u64, u64) {
    let (mut a, mut b) = (owner(2), owner(3));
    let l = new(&mut b, SOCK_NONBLOCK); b.execute(l, Op::Bind("10.73.0.3:16379".parse().unwrap())).unwrap(); b.execute(l, Op::Listen(16)).unwrap();
    let c = new(&mut a, SOCK_NONBLOCK);
    assert_eq!(a.execute(c, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINPROGRESS);
    assert_eq!(a.execute(c, Op::Ready).unwrap().value & EPOLLOUT, 0);
    pump(&mut a, &mut b); assert_ne!(b.execute(l, Op::Ready).unwrap().value & EPOLLIN, 0);
    let srv = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    (a, b, c, srv, l)
}
/// The peer's FIN and 1,000 octets are unread when the connection ends. Expected is what Linux 5.15 gives.
#[test]
fn after_the_peers_fin_recv_send_so_error_and_poll_are_as_on_linux() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum In { CloseWait, Closing, LastAck, TimeWait }
    fn move_all(from: &mut Owner, mut to: Option<&mut Owner>) {
        while let Some(p) = poll_packet(from) { if let Some(to) = to.as_deref_mut() { to.input_ip(&p, Default::default()); } }
        from.events(); if let Some(to) = to { to.events(); }
    }
    let reach = |want: In, ours: bool| {
        let (mut a, mut b, c, srv, _) = pair();
        (a.test_now, b.test_now) = (Some(a.now()), Some(b.now()));
        let close = |a: &mut Owner| { if ours { a.execute(c, Op::Write(vec![7; 500])).unwrap(); } if want != In::CloseWait { a.execute(c, Op::Shutdown(SHUT_WR)).unwrap(); } };
        if matches!(want, In::Closing | In::TimeWait) { close(&mut a); if want == In::TimeWait { pump(&mut a, &mut b); } else { move_all(&mut a, None); } }
        b.execute(srv, Op::Write(vec![8; 1_000])).unwrap(); b.execute(srv, Op::Shutdown(SHUT_WR)).unwrap(); move_all(&mut b, Some(&mut a));
        if want == In::TimeWait { return (a, b, c, srv); }
        if want != In::Closing { move_all(&mut a, None); close(&mut a); }
        move_all(&mut a, None);
        (a, b, c, srv)
    };
    let state = |a: &Owner, c| a.endpoint.state(cid_of(a, c)).unwrap();
    let end = |a: &mut Owner, b: &mut Owner, c, srv, want: In, reset: bool| {
        assert_eq!(format!("{:?}", state(a, c)), format!("{want:?}"));
        if want == In::TimeWait {
            // The peer hears the ACK of its FIN twice and answers the second one with a reset.
            let ack = poll_packet(a).unwrap(); assert!(poll_packet(a).is_none());
            for _ in 0..2 { b.input_ip(&ack, Default::default()); }
            move_all(b, Some(a));
        } else if reset {
            b.endpoint.abort(cid_of(b, srv)).unwrap(); move_all(b, Some(a));
        } else {
            while state(a, c) != State::Closed { a.test_now = a.endpoint.next_deadline(); a.endpoint.on_timeout(a.now(), BUDGET).unwrap(); move_all(a, None); }
        }
        assert_eq!(state(a, c), State::Closed);
    };
    let any = EPOLLIN | EPOLLOUT | EPOLLHUP | EPOLLRDHUP;
    for (want, reset, error) in [
        (In::CloseWait, true, EPIPE), (In::Closing, true, ECONNRESET), (In::LastAck, true, ECONNRESET), (In::TimeWait, true, 0),
        (In::CloseWait, false, ETIMEDOUT), (In::Closing, false, ETIMEDOUT), (In::LastAck, false, ETIMEDOUT),
    ] {
        for ours in [false, true] {
            if ours && want == In::TimeWait || !ours && !reset && want == In::CloseWait { continue; }
            let what = format!("{want:?}, {}, data of ours out: {ours}", if reset { "reset" } else { "timeout" });
            let recv = |a: &mut Owner, c| a.execute(c, Op::Read(5_000)).map(|r| r.value);
            let send = |a: &mut Owner, c| a.execute(c, Op::Write(vec![1])).map(|r| r.value);
            let (mut a, mut b, c, srv) = reach(want, ours); end(&mut a, &mut b, c, srv, want, reset);
            assert_eq!(a.execute(c, Op::Ready).unwrap().value, if error == 0 { any } else { any | EPOLLERR }, "poll: {what}");
            assert_eq!([recv(&mut a, c), recv(&mut a, c), recv(&mut a, c)], [Ok(1_000), Ok(0), Ok(0)], "recv: {what}");
            assert_eq!(a.execute(c, Op::Get(SOL_SOCKET, SO_ERROR)).unwrap().value, error, "SO_ERROR: {what}");
            let (mut a, mut b, c, srv) = reach(want, ours); end(&mut a, &mut b, c, srv, want, reset);
            assert_eq!([send(&mut a, c), send(&mut a, c)], [Err(if error == 0 { EPIPE } else { error }), Err(EPIPE)], "send: {what}");
            assert_eq!([recv(&mut a, c), recv(&mut a, c)], [Ok(1_000), Ok(0)], "recv after send: {what}");
        }
    }
}
fn pipe_pair() -> ([i32; 2], [i32; 2]) {
    let (mut src, mut stg) = ([-1; 2], [-1; 2]);
    unsafe { assert!(syscall(SYS_pipe2, src.as_mut_ptr(), O_NONBLOCK | O_CLOEXEC) == 0 && syscall(SYS_pipe2, stg.as_mut_ptr(), O_NONBLOCK | O_CLOEXEC) == 0); }
    (src, stg)
}
fn pipe_queued(fd: i32) -> i32 { let mut n = 0i32; assert_eq!(unsafe { syscall(SYS_ioctl, fd, FIONREAD, &mut n) }, 0); n }

pub(super) mod pacing_tests {
    use super::*;
    fn paced_owner(last: u8) -> Owner {
        let local = Ipv4Addr::new(10, 73, 0, last);
        let mut cfg = SocketConfig::new("test", local, 128 << 20);
        cfg.tcp.connection.pacing = Some(ntcp::PacingConfig { initial_window_burst: false, ..Default::default() });
        let mut o = Owner::with_config(local, (Ipv4Addr::new(10, 73, 0, 1), 24), [last; 32], None, cfg.tcp).unwrap();
        o.test_now = Some(1_000); o
    }
    pub(crate) fn paced_pair() -> (Owner, Owner, u64, u64, u64) {
        let (mut a, mut b) = (paced_owner(2), paced_owner(3));
        let l = new(&mut b, SOCK_NONBLOCK); b.execute(l, Op::Bind("10.73.0.3:16379".parse().unwrap())).unwrap(); b.execute(l, Op::Listen(16)).unwrap();
        let c = new(&mut a, SOCK_NONBLOCK); assert_eq!(a.execute(c, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINPROGRESS);
        pump(&mut a, &mut b); let s = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64; (a, b, c, s, l)
    }
    pub(crate) fn pacing_tick(a: &mut Owner, b: &mut Owner) {
        let now = [a.endpoint.next_deadline(), b.endpoint.next_deadline()].into_iter().flatten().min().expect("deadline");
        assert!(now > a.now());
        for o in [&mut *a, &mut *b] { o.test_now = Some(now); o.endpoint.on_timeout(now, BUDGET).unwrap(); }
        pump(a, b);
    }

    #[test]
    fn pacing_config_defaults_and_transfer() {
        assert!(!ntcp::ConnectionConfig::default().prr);
        let local = Ipv4Addr::new(10, 73, 0, 2); let mut cfg = SocketConfig::new("test", local, 128 << 20);
        (cfg.tcp.dscp, cfg.tcp.hop_limit) = (11, 33);
        let c = &mut cfg.tcp.connection;
        (c.send_capacity, c.receive_capacity, c.mss, c.nagle, c.user_timeout_us) = (32768, 16384, 1200, false, 8_765_432);
        c.keepalive = Some(ntcp::KeepaliveConfig { idle_us: 5_000_000, interval_us: 2_000_000, probes: 3, send_garbage: false });
        c.pacing = Some(ntcp::PacingConfig { rate_gain_percent: 150, max_bytes_per_second: Some(1200), max_burst_segments: 1, initial_window_burst: true });
        cfg.validate().unwrap();
        let (mut a, mut b) = (Owner::with_config(local, (local, 24), [2; 32], None, cfg.tcp).unwrap(), owner(3));
        (a.test_now, b.test_now) = (Some(1000), Some(1000));
        let (l, cl) = (new(&mut b, SOCK_NONBLOCK), new(&mut a, SOCK_NONBLOCK));
        b.execute(l, Op::Bind("10.73.0.3:16379".parse().unwrap())).unwrap(); b.execute(l, Op::Listen(4)).unwrap();
        for (lvl, opt, exp) in [(SOL_SOCKET, SO_SNDBUF, 32768), (SOL_SOCKET, SO_RCVBUF, 32768), (SOL_SOCKET, SO_KEEPALIVE, 1), (IPPROTO_TCP, TCP_NODELAY, 1), (IPPROTO_TCP, TCP_KEEPIDLE, 5), (IPPROTO_TCP, TCP_KEEPINTVL, 2), (IPPROTO_TCP, TCP_KEEPCNT, 3), (IPPROTO_IP, IP_TOS, 44)] {
            assert_eq!(a.execute(cl, Op::Get(lvl, opt)).unwrap().value, exp);
        }
        assert_eq!(a.execute(cl, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINPROGRESS);
        let mut bytes = [0; 1480]; let syn = a.endpoint.poll_transmit(a.now(), &mut bytes, BUDGET).unwrap().packet.unwrap();
        assert_eq!((syn.dscp, syn.hop_limit), (11, 33));
        b.input(b.now(), syn.ip, syn.dscp << 2 | syn.ecn, &bytes[..syn.len]).unwrap(); pump(&mut a, &mut b);
        let (srv, cid) = (b.execute(l, Op::Accept(0)).unwrap().value as u64, cid_of(&a, cl));
        a.execute(cl, Op::Write(vec![42; 3600])).unwrap(); pump(&mut a, &mut b);
        for _ in 0..20 { if a.endpoint.transport_info(cid).unwrap().send_used == 0 { break; } pacing_tick(&mut a, &mut b); }
        assert_eq!(b.execute(srv, Op::Read(3600)).unwrap().bytes, vec![42; 3600]);
    }
}

#[test]
fn clock_routes_tfo_control_and_tcp_info_prefix() {
    const HALF: u64 = (1 << 31) * 1_000;
    let mut a = owner(2); let origin = a.test_origin; a.test_origin = 0;
    let boot = || { let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 }; assert_eq!(unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut t) }, 0); t.tv_sec as u64 * 1_000_000 + t.tv_nsec as u64 / 1_000 };
    let (b0, ticks) = (boot(), a.clock().unwrap()); assert!((b0..=boot()).contains(&ticks));
    a.test_origin = origin;
    let fd = new(&mut a, SOCK_NONBLOCK); a.test_clock_failure = true;
    assert_eq!((a.clock(), a.execute(fd, Op::Connect("10.73.0.3:8080".parse().unwrap())).err()), (Err(EIO), Some(EIO)));
    let rt = Runtime::spawn(|| { let mut a = owner(2); a.enable_egress(1, None)?; a.test_clock_failure = true; Ok(a) }).unwrap();
    assert_eq!(rt.call(0, Op::New(SOCK_NONBLOCK)).err(), Some(EIO));
    let mut cfg = SocketConfig::new("test", Ipv4Addr::new(10, 73, 0, 2), 128 << 20).tcp; cfg.connection.timestamps = true;
    let mut a = owner_with_config(2, cfg); let start = a.clock().unwrap(); a.test_now = Some(start);
    assert_eq!((a.accept_sample(TransportSample { ticks: start + HALF, suspended: HALF }), a.accept_sample(TransportSample { ticks: start + 3 * HALF, suspended: 1 })), (Ok(start + HALF), Err(EIO)));

    let mut cfg = SocketConfig::new("test", "10.73.0.2".parse::<IpAddr>().unwrap(), 128 << 20); cfg.tcp.connection.pmtud = Some(ntcp::PmtudConfig::new(1500));
    let (remote, pol) = ("10.73.0.3".parse().unwrap(), ntcp::RoutePolicy { mtu: Some(640), advertised_mss: Some(600), initial_search_low: Some(552), ..Default::default() });
    cfg.routes.push((remote, pol));
    let mut a = owner_with_config(2, cfg.tcp.clone()); a.test_now = Some(1000); a.apply_socket_config(&cfg).unwrap();
    let (fd, mut bytes) = (new(&mut a, SOCK_NONBLOCK), [0; 2048]);
    assert_eq!(a.execute(fd, Op::Connect("10.73.0.3:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
    let p = a.endpoint.poll_transmit(1000, &mut bytes, 64).unwrap().packet.unwrap();
    assert_eq!((ntcp::wire::parse(p.ip, &bytes[..p.len]).unwrap().options.mss, a.endpoint.path_mtu_info(cid_of(&a, fd)).unwrap().unwrap().current_mtu), (Some(600), 640));
    a.execute(0, Op::SetDestinationRoute(remote, Some(ntcp::RoutePolicy { mtu: Some(1500), advertised_mss: Some(1460), initial_search_low: Some(552), ..Default::default() }))).unwrap();
    let fd2 = new(&mut a, SOCK_NONBLOCK); assert_eq!(a.execute(fd2, Op::Connect("10.73.0.3:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
    let next = cid_of(&a, fd2); assert_eq!(a.endpoint.transport_info(next).unwrap().advertised_mss, 1460);
    a.endpoint.enable_output_reservations().unwrap();
    let (_, tok) = a.endpoint.poll_reserved_transmit_for(1000, next, &mut bytes, 64).unwrap();
    assert_eq!(a.execute(0, Op::SetDestinationRoute(remote, Some(pol))).unwrap_err(), EAGAIN);
    assert!(a.endpoint.accept_transmit(1001, tok.unwrap()).unwrap());

    let mut o = owner(2); let mut sc = SocketConfig::new("test", Ipv4Addr::new(10, 73, 0, 2), 128 << 20); sc.socket.fast_open_client_enabled = false; o.apply_socket_config(&sc).unwrap();
    let id = new(&mut o, SOCK_NONBLOCK);
    assert_eq!(o.execute(id, Op::Set(IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1)).unwrap_err(), EOPNOTSUPP);
    o.execute(0, Op::SetFastOpenClientEnabled(true)).unwrap(); assert_eq!(o.execute(id, Op::Set(IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1)).unwrap().value, 0);

    let (mut a, _, c, _, _) = pair(); a.test_now = Some(a.now());
    let full = a.execute(c, Op::Transport(1)).unwrap().bytes; assert_eq!(full.len(), 280);
    for req in [0, 1, 192, 280, 512] { assert_eq!(a.execute(c, Op::TransportPrefix(1, req)).unwrap().bytes, full[..req.min(280)]); }
    a.execute(c, Op::Flags(F_SETFL, 0)).unwrap(); let (reply, _) = mpsc::sync_channel(1);
    for _ in 0..a.request_limit() { let mut r = Request { id: c, op: Op::Wait(Box::new(Op::Read(1)), None), reply: reply.clone(), deadline: None, send: None, closing: None, waiter: None }; assert!(!a.service(&mut r)); a.pending.push_back(r); }
    let (rtx, rrx) = mpsc::sync_channel(1); let mut ctrl = Request { id: 0, op: Op::SetFastOpenClientEnabled(false), reply: rtx, deadline: None, send: None, closing: None, waiter: None };
    assert!(!a.admission_full(&ctrl) && a.service(&mut ctrl) && rrx.try_recv().unwrap().is_ok());
}

#[test]
fn errorqueue_inq_reset_readiness_lowat_and_option_inheritance() {
    let (mut o, _, c, _, _) = pair(); o.execute(c, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
    for cap in [0usize, 15, 16, 47, 48] {
        let g = o.execute(c, Op::Ready).unwrap().readiness_generations[2]; o.execute(c, Op::WriteFlags(vec![1], MSG_ZEROCOPY)).unwrap();
        assert_ne!(o.execute(c, Op::Ready).unwrap().readiness_generations[2], g);
        let mut h: msghdr = unsafe { std::mem::zeroed() }; (h.msg_control, h.msg_controllen) = (ptr::dangling_mut::<c_void>(), 48);
        let addr = (&mut h as *mut msghdr) as usize; assert_eq!(o.execute(c, Op::ErrorQueueTo(addr)).unwrap_err(), EFAULT);
        let mut ctrl = [0xa5u8; 64]; (h.msg_control, h.msg_controllen) = (ctrl.as_mut_ptr().cast(), cap); o.execute(c, Op::ErrorQueueTo(addr)).unwrap();
        assert!(h.msg_flags == (MSG_ERRQUEUE | if cap < 48 { MSG_CTRUNC } else { 0 }) && h.msg_controllen == if cap < 16 { 0 } else { cap.min(48) } && ctrl[cap..].iter().all(|&b| b == 0xa5));
    }

    let (mut a, mut b, c, srv, _) = pair();
    a.execute(c, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap(); b.execute(srv, Op::Set(IPPROTO_TCP, TCP_INQ, 1)).unwrap();
    a.execute(c, Op::Write(b"abcdef".to_vec())).unwrap(); pump(&mut a, &mut b);
    let g0 = b.execute(srv, Op::Ready).unwrap().readiness_generations;
    assert_eq!((b.execute(srv, Op::Inq(0)).unwrap().value, b.execute(srv, Op::Peek(2)).unwrap().bytes, b.execute(srv, Op::Read(2)).unwrap().bytes), (6, b"ab".to_vec(), b"ab".to_vec()));
    assert_eq!(b.execute(srv, Op::Ready).unwrap().readiness_generations, g0);
    a.execute(c, Op::Shutdown(SHUT_WR)).unwrap(); pump(&mut a, &mut b);
    assert_eq!((b.execute(srv, Op::Inq(0)).unwrap().value, b.execute(srv, Op::Read(32)).unwrap().bytes, b.execute(srv, Op::Read(32)).unwrap().value, b.execute(srv, Op::Inq(0)).unwrap().value), (5, b"cdef".to_vec(), 0, 1));
    assert_eq!(a.execute(c, Op::Write(vec![1])).unwrap_err(), EPIPE);

    for via_so_err in [false, true] {
        let (mut a, mut b, c, srv, _) = pair(); b.execute(srv, Op::Set(IPPROTO_TCP, TCP_INQ, 1)).unwrap();
        a.execute(c, Op::Write(b"abcdef".to_vec())).unwrap(); pump(&mut a, &mut b); a.endpoint.abort(cid_of(&a, c)).unwrap(); pump(&mut a, &mut b);
        assert_eq!((b.execute(srv, Op::Available).unwrap().value, b.execute(srv, Op::Read(32)).unwrap().bytes, b.execute(srv, Op::Inq(0)).unwrap().value), (6, b"abcdef".to_vec(), 0));
        if via_so_err { assert_eq!(b.execute(srv, Op::Get(SOL_SOCKET, SO_ERROR)).unwrap().value, ECONNRESET); } else { assert_eq!(b.execute(srv, Op::Read(1)).unwrap_err(), ECONNRESET); }
        assert_eq!((b.execute(srv, Op::Read(1)).unwrap().value, b.execute(srv, Op::Inq(0)).unwrap().value), (0, 0));
    }

    // Stream option inheritance & TCP_NOTSENT_LOWAT hysteresis, edges, blocking send & pipe non-consumption.
    let (mut a, mut b) = (owner(2), owner(3)); let (l, cl) = (new(&mut b, 0), new(&mut a, SOCK_NONBLOCK));
    b.execute(l, Op::Bind("10.73.0.3:16379".parse().unwrap())).unwrap();
    for (opt, val) in [(TCP_INQ, 1), (TCP_CORK, 1), (TCP_NODELAY, 1), (TCP_NOTSENT_LOWAT, -1)] { b.execute(l, Op::Set(IPPROTO_TCP, opt, val)).unwrap(); }
    b.execute(l, Op::Listen(16)).unwrap(); assert_eq!(a.execute(cl, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINPROGRESS); pump(&mut a, &mut b);
    for opt in [TCP_INQ, TCP_CORK, TCP_NODELAY, TCP_NOTSENT_LOWAT] { b.execute(l, Op::Set(IPPROTO_TCP, opt, 0)).unwrap(); }
    let ch = b.execute(l, Op::Accept(0)).unwrap().value as u64;
    for (opt, val) in [(TCP_INQ, 1), (TCP_CORK, 1), (TCP_NODELAY, 1), (TCP_NOTSENT_LOWAT, -1)] { assert_eq!(b.execute(ch, Op::Get(IPPROTO_TCP, opt)).unwrap().value, val); }

    let (mut a, _, c, _, _) = pair(); let goal = send::batch_goal(&a.endpoint.transport_info(cid_of(&a, c)).unwrap());
    let g0 = a.execute(c, Op::Ready).unwrap().readiness_generations; a.execute(c, Op::Set(IPPROTO_TCP, TCP_NOTSENT_LOWAT, 4000)).unwrap();
    assert!(socket_options::edge_changed(EPOLLOUT as u32, Some(g0), a.execute(c, Op::Ready).unwrap().readiness_generations));
    a.execute(c, Op::Set(IPPROTO_TCP, TCP_CORK, 1)).unwrap();
    assert_eq!((a.execute(c, Op::WriteFlags(vec![1; 1999], MSG_MORE)).unwrap().value, a.execute(c, Op::Ready).unwrap().value & EPOLLOUT != 0), (1999, true));
    assert_eq!((a.execute(c, Op::WriteFlags(vec![2], MSG_MORE)).unwrap().value, a.execute(c, Op::Ready).unwrap().value & EPOLLOUT), (1, 0));
    let tail = vec![3; goal];
    assert_eq!((a.execute(c, Op::Send(vec![(tail.as_ptr() as usize, tail.len()), (0, 1)], MSG_MORE | MSG_EOR)).unwrap().value as usize, a.execute(c, Op::Write(vec![4])).unwrap_err()), (goal - 2000, EAGAIN));
    let (src, stg) = pipe_pair(); let _fds: Vec<_> = src.into_iter().chain(stg).map(Retained).collect();
    assert_eq!(unsafe { syscall(SYS_write, src[1], b"abc".as_ptr(), 3) }, 3);
    let xfer = Op::Transfer { source: src[0], staging: stg, offset: None, count: 3, flags: MSG_MORE };
    assert_eq!((a.execute(c, xfer.clone()).unwrap_err(), pipe_queued(src[0])), (EAGAIN, 3));
    a.execute(c, Op::Set(IPPROTO_TCP, TCP_NOTSENT_LOWAT, 0)).unwrap();
    assert_eq!((a.execute(c, xfer).unwrap().value, pipe_queued(src[0])), (3, 0));

    let (mut a, mut b) = (owner(2), owner(3)); a.socket_policy.notsent_lowat = 4000;
    let (l, c) = (new(&mut b, SOCK_NONBLOCK), new(&mut a, SOCK_NONBLOCK));
    b.execute(l, Op::Bind("10.73.0.3:16379".parse().unwrap())).unwrap(); b.execute(l, Op::Listen(4)).unwrap();
    assert_eq!(a.execute(c, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINPROGRESS); pump(&mut a, &mut b);
    let srv = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    a.execute(c, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
    timestamp_set(&mut a, c, ts::TX_SCHED | ts::TX_SOFTWARE | ts::TX_ACK | ts::SOFTWARE | ts::OPT_TSONLY | ts::OPT_ID | ts::OPT_ID_TCP);
    let bytes: Vec<u8> = (0..3 * goal).map(|i| (i % 251) as u8).collect();
    let (mut req, rx) = logical_request(&mut a, c, Op::Send(vec![(bytes.as_ptr() as usize, bytes.len())], MSG_ZEROCOPY | MSG_EOR));
    let mut got = Vec::new();
    for _ in 0..BUDGET + 2 { let done = a.service(&mut req); advance(&mut a, &mut b); while let Ok(p) = b.execute(srv, Op::Read(BYTES)) { got.extend(p.bytes); } if done { break; } }
    assert_eq!(rx.try_recv().unwrap().unwrap().value as usize, bytes.len()); a.execute(c, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap();
    for _ in 0..20 { advance(&mut a, &mut b); while let Ok(p) = b.execute(srv, Op::Read(BYTES)) { got.extend(p.bytes); } }
    assert!(got == bytes && timestamp_records(&a, c).len() == 3 && a.sockets[&c].completions.iter().filter_map(Completion::range).collect::<Vec<_>>() == [(0, 0)]);
}

#[test]
fn connect_timeouts_keepalive_detached_buffers_transfer_and_freebind() {
    let (mut a, mut b, c, srv, l) = pair();
    b.execute(l, Op::SetTimeout(false, 123456)).unwrap(); b.execute(l, Op::SetTimeout(true, u64::MAX)).unwrap();
    let (cl, mut bytes) = (new(&mut a, 0), [0; 1480]); assert_eq!(a.execute(cl, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINPROGRESS);
    let syn = a.endpoint.poll_transmit(a.now(), &mut bytes, BUDGET).unwrap().packet.unwrap(); b.input(b.now(), syn.ip, 0, &bytes[..syn.len]).unwrap();
    b.execute(l, Op::SetTimeout(false, 654321)).unwrap(); pump(&mut a, &mut b);
    let ch = b.execute(l, Op::Accept(0)).unwrap().value as u64;
    assert_eq!((b.execute(ch, Op::GetTimeout(false)).unwrap().timeout_us, b.execute(ch, Op::GetTimeout(true)).unwrap().timeout_us), (123456, u64::MAX));
    b.execute(ch, Op::Shutdown(SHUT_WR)).unwrap(); pump(&mut a, &mut b);
    assert_eq!((a.execute(cl, Op::FinishConnect).unwrap().value, a.execute(cl, Op::Read(8)).unwrap().value), (0, 0));

    let bad = new(&mut a, 0); (a.sockets.get_mut(&bad).unwrap().keepalive, a.sockets.get_mut(&bad).unwrap().probes) = (true, 1);
    assert!(a.execute(bad, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err() == EINVAL && matches!(a.sockets[&bad].handle, Handle::Fresh));
    let scid = cid_of(&b, srv); b.execute(srv, Op::Close).unwrap(); pump(&mut a, &mut b); b.release_detached(); assert!(b.detached_waiting.contains(&scid));
    a.execute(c, Op::Close).unwrap(); pump(&mut a, &mut b); b.release_detached(); assert!(!b.endpoint.connection_exists(scid));

    let mut idle = owner(2); let ids: Vec<_> = (0..600).map(|_| new(&mut idle, SOCK_NONBLOCK)).collect(); idle.events();
    let since = idle.changes; assert_eq!(idle.execute(ids[500], Op::Connect("10.73.0.9:80".parse().unwrap())).unwrap_err(), EINPROGRESS);
    idle.execute(ids[500], Op::Shutdown(SHUT_RDWR)).unwrap(); idle.events();
    let ch = idle.ready_changes(since, Vec::new()).unwrap(); assert!(ch.len() == 1 && ch[0].0 == ids[500] && ch[0].1 & EPOLLHUP != 0);

    for (name, min) in [(SO_SNDBUF, 4608), (SO_RCVBUF, 2304)] { for (req, exp) in [(0, min), (65536, 131072), (i32::MAX, 8 << 20)] { assert_eq!((socket_buffer_value(name, req), buffer_memory_from_size(name, socket_buffer_size(name, req))), (exp, exp)); } }
    let mut cfg = SocketConfig::new("test", Ipv4Addr::new(10, 73, 0, 3), 128 << 20).tcp;
    cfg.connection.set_receive_buffer(ntcp::BufferSizes { min: 4096, initial: 32768, max: 32 << 20 }).unwrap();
    let ((mut a, mut b), data) = ((owner(2), owner_with_config(3, cfg)), [7u8; 16384]);
    let (l, cl) = (new(&mut b, SOCK_NONBLOCK), new(&mut a, SOCK_NONBLOCK));
    b.execute(l, Op::Set(IPPROTO_IP, IP_FREEBIND, 1)).unwrap(); b.execute(l, Op::Bind("10.73.0.3:16379".parse().unwrap())).unwrap(); b.execute(l, Op::Listen(4)).unwrap();
    assert_eq!(a.execute(cl, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINPROGRESS); pump(&mut a, &mut b); b.execute(l, Op::Set(IPPROTO_IP, IP_FREEBIND, 0)).unwrap();
    let srv = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    assert_eq!((b.execute(srv, Op::Get(IPPROTO_IP, IP_FREEBIND)).unwrap().value, b.execute(l, Op::Get(IPPROTO_IP, IP_FREEBIND)).unwrap().value), (1, 0));
    let (mut read, srcs) = (0usize, vec![(data.as_ptr() as usize, data.len())]);
    for _ in 0..200 { while a.execute(cl, Op::Send(srcs.clone(), 0)).is_ok() {} pump(&mut a, &mut b); while let Ok(r) = b.execute(srv, Op::Read(1 << 16)) { read += r.bytes.len(); } for o in [&mut a, &mut b] { o.advance_clock(1000); o.endpoint.on_timeout(o.now(), BUDGET).unwrap(); } }
    assert!(read > 1 << 20 && b.execute(srv, Op::Get(SOL_SOCKET, SO_RCVBUF)).unwrap().value > 65536 && a.execute(cl, Op::Get(SOL_SOCKET, SO_SNDBUF)).unwrap().value > BYTES as i32);

    let (mut a, mut b, c, srv, _) = pair(); let (src, stg) = pipe_pair();
    unsafe { assert!(syscall(SYS_write, src[1], [7u8; 4096].as_ptr(), 4096) == 4096 && syscall(SYS_close, src[1]) == 0); }
    let (_fds, bar) = ([src[0], stg[0], stg[1]].map(Retained), Arc::new(std::sync::Barrier::new(2))); let b2 = bar.clone();
    let reader = std::thread::spawn(move || { let (mut cnt, mut buf) = (0, [0u8; 13]); b2.wait(); loop { let n = raw(unsafe { syscall(SYS_read, src[0], buf.as_mut_ptr(), 13) }).unwrap() as usize; if n == 0 { return cnt; } cnt += n; std::thread::yield_now(); } });
    bar.wait(); let mut sent = 0;
    loop { let n = a.transfer_once(c, src[0], stg, None, 19, MSG_MORE).unwrap(); if n == 0 { break; } sent += n as usize; std::thread::yield_now(); }
    assert_eq!(sent + reader.join().unwrap(), 4096);
    if sent != 0 { a.endpoint.finish_send(cid_of(&a, c), sent as u64, false, false, true).unwrap(); pump(&mut a, &mut b); assert_eq!(b.execute(srv, Op::Read(BYTES)).unwrap().bytes, vec![7; sent]); }
}

#[test]
fn close_queue_backpressure_and_startup_failure_join() {
    if !run_child("runtime::tests::close_queue_backpressure_and_startup_failure_join", "NTCP_TEST_STARTUP_CLOSE_CHILD") { return; }
    let (tx, rx) = mpsc::sync_channel(REQUESTS);
    for _ in 0..REQUESTS { let (reply, _) = mpsc::sync_channel(1); tx.send(Request { id: 1, op: Op::Ready, reply, deadline: None, send: None, closing: None, waiter: None }).unwrap(); }
    let rt = Runtime { tx, family: AF_INET, stop: Default::default(), worker: Mutex::new(None), virtual_clocks: None };
    let caller = std::thread::spawn(move || rt.call(1, Op::Close));
    for _ in 0..REQUESTS { assert!(matches!(rx.recv().unwrap().op, Op::Ready)); }
    let req = rx.recv().unwrap(); assert!(matches!(req.op, Op::Close)); req.reply.send(Ok(Reply::default())).unwrap(); assert!(caller.join().unwrap().is_ok());
    // A failed start has joined its worker: a thread's locals go before a join returns.
    // /proc/self/task may list the thread for a moment longer.
    struct Ended(Arc<std::sync::atomic::AtomicBool>);
    impl Drop for Ended { fn drop(&mut self) { std::thread::sleep(std::time::Duration::from_millis(20)); self.0.store(true, Ordering::SeqCst); } }
    thread_local! { static LOCAL: std::cell::RefCell<Option<Ended>> = const { std::cell::RefCell::new(None) }; }
    let ended = Arc::new(std::sync::atomic::AtomicBool::new(false)); let flag = ended.clone();
    let failed = Runtime::spawn(move || { LOCAL.set(Some(Ended(flag))); Err(EADDRINUSE) });
    assert!(failed.is_err_and(|e| e == EADDRINUSE) && ended.load(Ordering::SeqCst));
}

#[test]
fn syncnt_maxseg_marks_and_time_wait_metadata() {
    let (mut a, mut b) = (owner(2), owner(3)); a.test_now = Some(1_000_000);
    let (l, cl, mut bytes) = (new(&mut b, SOCK_NONBLOCK), new(&mut a, SOCK_NONBLOCK), [0; 1480]);
    b.execute(l, Op::Set(IPPROTO_TCP, TCP_SYNCNT, 2)).unwrap(); b.execute(l, Op::Bind("10.73.0.3:16379".parse().unwrap())).unwrap(); b.execute(l, Op::Listen(4)).unwrap();
    for bad in [0, -1, 128] { assert_eq!(a.execute(cl, Op::Set(IPPROTO_TCP, TCP_SYNCNT, bad)).unwrap_err(), EINVAL); }
    assert_eq!(a.execute(cl, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINPROGRESS);
    let syn = a.endpoint.poll_transmit(a.now(), &mut bytes, BUDGET).unwrap().packet.unwrap(); b.input(b.now(), syn.ip, 0, &bytes[..syn.len]).unwrap();
    b.execute(l, Op::Set(IPPROTO_TCP, TCP_SYNCNT, 3)).unwrap(); pump(&mut a, &mut b);
    let ch = b.execute(l, Op::Accept(0)).unwrap().value as u64; assert_eq!(b.execute(ch, Op::Get(IPPROTO_TCP, TCP_SYNCNT)).unwrap().value, 2);
    let cl2 = new(&mut a, SOCK_NONBLOCK); assert_eq!(a.execute(cl2, Op::Connect("10.73.0.9:16379".parse().unwrap())).unwrap_err(), EINPROGRESS);
    let cid2 = cid_of(&a, cl2); a.endpoint.poll_transmit(a.now(), &mut bytes, BUDGET).unwrap();
    a.test_now = a.endpoint.next_deadline(); a.endpoint.on_timeout(a.now(), BUDGET).unwrap(); a.endpoint.poll_transmit(a.now(), &mut bytes, BUDGET).unwrap();
    a.execute(cl2, Op::Set(IPPROTO_TCP, TCP_SYNCNT, 1)).unwrap(); a.test_now = a.endpoint.next_deadline(); a.endpoint.on_timeout(a.now(), BUDGET).unwrap(); a.events();
    assert_eq!((a.endpoint.state(cid2), a.execute(cl2, Op::FinishConnect).unwrap_err()), (Ok(State::Closed), ETIMEDOUT));

    let (mut a, mut b, c, srv, _) = pair();
    for bad in [-1, 87, 32768] { assert_eq!(b.execute(srv, Op::Set(IPPROTO_TCP, TCP_MAXSEG, bad)).unwrap_err(), EINVAL); }
    b.execute(srv, Op::Set(IPPROTO_TCP, TCP_MAXSEG, 300)).unwrap(); assert!(b.execute(srv, Op::Get(IPPROTO_TCP, TCP_MAXSEG)).unwrap().value <= 300);
    b.execute(srv, Op::Set(IPPROTO_TCP, TCP_MAXSEG, 0)).unwrap(); assert!(b.execute(srv, Op::Get(IPPROTO_TCP, TCP_MAXSEG)).unwrap().value > 1000);
    assert_eq!((a.execute(c, Op::Set(SOL_SOCKET, SO_MARK, 666)).unwrap_err(), a.execute(c, Op::Get(SOL_SOCKET, SO_MARK)).unwrap().value), (EOPNOTSUPP, 0));

    {
        use super::l2::mock_net::{self, NetProfile};
        use ntcp::wire::{ACK, FIN, RST};
        let xchg = |from: &mut Owner, to: &mut Owner| -> Vec<(ntcp::wire::Header, u32, Vec<u8>)> {
            from.service_egress().unwrap();
            let res: Vec<_> = {
                let mut st = mock_net::mock_io(from).lock().unwrap();
                let frames: Vec<_> = st.sent.drain(..).collect();
                let marks: Vec<_> = st.marks.drain(..).collect();
                assert_eq!(frames.len(), marks.len());
                frames.into_iter().zip(marks).map(|(frame, m)| {
                    let raw = ntcp_ethernet::parse_ethernet(&frame).unwrap().payload;
                    let len = u16::from_be_bytes([raw[2], raw[3]]) as usize;
                    let ip = raw[..len].to_vec();
                    let p = crate::ip::parse(&ip).unwrap();
                    (ntcp::wire::parse(p.ip, p.payload).unwrap().header, m, ip)
                }).collect()
            };
            for (_, _, ip) in &res { mock_net::deliver(to, ip.clone()); }
            res
        };
        let (mut a, mut b) = (mock_net::owner(1, NetProfile::Pipeline, 16), mock_net::owner(2, NetProfile::Pipeline, 16));
        mock_net::mock_io(&a).lock().unwrap().mark_supported = true;
        mock_net::mock_io(&b).lock().unwrap().mark_supported = true;
        let (l, cl) = (new(&mut b, SOCK_NONBLOCK), new(&mut a, SOCK_NONBLOCK));
        b.execute(l, Op::Set(SOL_SOCKET, SO_MARK, 7)).unwrap(); b.execute(l, Op::Bind("192.0.2.2:8080".parse().unwrap())).unwrap(); b.execute(l, Op::Listen(4)).unwrap();
        assert_eq!(a.execute(cl, Op::Connect("192.0.2.2:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
        xchg(&mut a, &mut b); assert_eq!(xchg(&mut b, &mut a)[0].1, 7); xchg(&mut a, &mut b);
        let srv = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64; let scid = cid_of(&b, srv);
        b.execute(srv, Op::Set(SOL_SOCKET, SO_MARK, 9)).unwrap(); b.execute(srv, Op::Close).unwrap();
        assert_eq!(xchg(&mut b, &mut a)[0].0.flags & FIN, FIN); xchg(&mut a, &mut b);
        a.execute(cl, Op::Close).unwrap(); let pfin = xchg(&mut a, &mut b); assert_eq!(xchg(&mut b, &mut a)[0].1, 9);
        b.endpoint.release(scid).unwrap(); mock_net::deliver(&mut b, pfin[0].2.clone());
        assert_eq!(xchg(&mut b, &mut a).iter().map(|p| (p.0.flags, p.1)).collect::<Vec<_>>(), [(ACK, 9)]);
        let stray = new(&mut a, SOCK_NONBLOCK); assert_eq!(a.execute(stray, Op::Connect("192.0.2.2:9001".parse().unwrap())).unwrap_err(), EINPROGRESS);
        xchg(&mut a, &mut b); assert_eq!(xchg(&mut b, &mut a).iter().map(|p| (p.0.flags & RST, p.1)).collect::<Vec<_>>(), [(RST, 0)]);
    }

    let enc = |ip: ntcp::IpMetadata, port: u16, seq: u32, ack: u32, flags: u8, data: &[u8]| {
        let mut buf = vec![0; 128]; let n = ntcp::wire::encode(ip, ntcp::wire::Header { source_port: port, destination_port: 8080, sequence: seq, acknowledgment: ack, flags, ae: false, window: 1024, urgent_pointer: 0 }, &[], data, &mut buf).unwrap(); buf.truncate(n); buf
    };
    let out = |b: &mut Owner, now: u64| { let mut buf = [0; 128]; let tx = b.endpoint.poll_transmit(now, &mut buf, BUDGET).unwrap().packet.unwrap(); ntcp::wire::parse(tx.ip, &buf[..tx.len]).unwrap().header };
    let mut cfg = SocketConfig::new("test", Ipv4Addr::new(10, 73, 0, 3), 128 << 20).tcp;
    (cfg.max_connections, cfg.connection.send_capacity, cfg.connection.receive_capacity, cfg.connection.mss, cfg.connection.timestamps, cfg.reuse_time_wait) = (8, 64, 64, 64, false, true);
    let mut b = owner_with_config(3, cfg); b.test_now = Some(1_000); let l = new(&mut b, SOCK_NONBLOCK);
    b.execute(l, Op::Bind("10.73.0.3:8080".parse().unwrap())).unwrap(); b.execute(l, Op::Listen(8)).unwrap();
    let (ip, tuple) = (ntcp::IpMetadata { source: "10.73.0.2".parse().unwrap(), destination: b.local }, ntcp::Tuple { local: "10.73.0.3:8080".parse().unwrap(), remote: "10.73.0.2:40000".parse().unwrap() });
    b.input_stamped(1_000, ip, 0, &enc(ip, 40000, 100, 0, ntcp::wire::SYN, &[]), Default::default()).unwrap(); let sa = out(&mut b, 1_000);
    b.input_stamped(2_000, ip, 0, &enc(ip, 40000, 101, sa.sequence.wrapping_add(1), ntcp::wire::ACK, &[]), Default::default()).unwrap();
    b.test_now = Some(2_000); let srv = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64; let old = b.endpoint.connection_id(tuple).unwrap();
    b.execute(srv, Op::Shutdown(SHUT_WR)).unwrap(); let fin = out(&mut b, 2_000);
    b.input_stamped(3_000, ip, 0, &enc(ip, 40000, 101, fin.sequence.wrapping_add(1), ntcp::wire::FIN | ntcp::wire::ACK, &[]), Default::default()).unwrap(); out(&mut b, 3_000);
    for i in 0..7 { b.input_stamped(3_000, ip, 0, &enc(ip, 41000 + i, 1000, 0, ntcp::wire::SYN, &[]), Default::default()).unwrap(); out(&mut b, 3_000); }
    let syn = enc(ip, 40000, 102, 0, ntcp::wire::SYN | ntcp::wire::PSH, b"data");
    assert_eq!(b.input_stamped(4_000, ip, 0, &syn, Default::default()), Err(EndpointError::LimitReached.into()));
    b.input_stamped(5_000, ip, 0, &enc(ip, 41000, 1001, 0, ntcp::wire::RST, &[]), Default::default()).unwrap();
    while b.endpoint.poll_transmit(5_000, &mut [0; 128], BUDGET).unwrap().more_work {}
    b.test_now = Some(6_000); b.execute(l, Op::Set(IPPROTO_IP, IP_TOS, 44)).unwrap(); b.sockets.get_mut(&l).unwrap().receive_timeout_us = 123_000;
    assert_eq!(b.input_stamped(6_000, ip, 0, &syn, Default::default()), Ok(ntcp::InputDisposition::Processed));
    let child = b.endpoint.connection_id(tuple).unwrap(); assert!(child != old && (b.connection_options[&child].0, b.child_timeouts[&child].1) == (44, 123_000));
    let sa = out(&mut b, 6_000); b.sockets.get_mut(&l).unwrap().receive_timeout_us = 456_000;
    b.input_stamped(7_000, ip, 0, &enc(ip, 40000, 103, sa.sequence.wrapping_add(1), ntcp::wire::ACK, &[]), Default::default()).unwrap();
    b.test_now = Some(7_000); let fd = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    assert_eq!((b.sockets[&fd].receive_timeout_us, b.execute(fd, Op::Read(8)).unwrap().bytes), (123_000, b"data".to_vec()));
}

#[test]
fn short_write_single_tx_chunk_nonblocking_and_blocking() {
    static VTABLE: ntcp_io::slab::TxChunkSlabVtable<ntcp_io::mem::AlignedRegion> =
        ntcp_io::slab::TxChunkSlabVtable::new();
    let mem = ntcp_io::mem::AlignedRegion::allocate(16 * 1024, ntcp_io::mem::HugepagePolicy::RegularOnly).unwrap();
    let slab = ntcp_io::slab::TxChunkSlab::from_memory(mem, 1, 16 * 1024, &VTABLE).unwrap();
    let (mut a, mut b) = (owner(2), owner(3));
    a.endpoint.enable_tx_chunk_source(Box::new(slab.source())).unwrap();
    a.tx_chunk_size = Some(16 * 1024);
    let l = new(&mut b, SOCK_NONBLOCK);
    b.execute(l, Op::Bind("10.73.0.3:16379".parse().unwrap())).unwrap();
    b.execute(l, Op::Listen(16)).unwrap();
    let c = new(&mut a, SOCK_NONBLOCK);
    assert_eq!(a.execute(c, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINPROGRESS);
    pump(&mut a, &mut b);
    let srv = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;

    // The one device chunk is reserved for copies. Limit the send buffer to one heap chunk
    // so the 32 KiB send still has to return a prefix, then continue as ACKs arrive.
    a.execute(c, Op::Set(SOL_SOCKET, SO_SNDBUF, 8 * 1024)).unwrap();
    let payload: Vec<u8> = (0..32 * 1024).map(|i| (i % 251) as u8).collect();
    let (reply, rx) = mpsc::sync_channel(1);
    let mut nb = Request {
        id: c,
        op: Op::Send(vec![(payload.as_ptr() as usize, payload.len())], MSG_DONTWAIT),
        reply,
        deadline: None,
        send: None,
        closing: None,
        waiter: None,
    };
    assert!(a.service(&mut nb));
    let n = rx.recv().unwrap().unwrap().value as usize;
    assert!(n > 0 && n <= 16 * 1024, "expected partial prefix <= 16 KiB, got {n}");
    let mut got = Vec::new();
    for _ in 0..32 {
        advance(&mut a, &mut b);
        while let Ok(r) = b.execute(srv, Op::Read(BYTES)) {
            if r.bytes.is_empty() { break; }
            got.extend(r.bytes);
        }
        if got.len() == n { break; }
    }
    assert_eq!(got, payload[..n]);

    // The blocking send completes across two or more turns.
    let (mut blk, brx) = logical_request(&mut a, c, Op::Send(vec![(payload.as_ptr() as usize, payload.len())], 0));
    let (mut got2, mut done) = (Vec::new(), false);
    for _ in 0..128 {
        if !done { done = a.service(&mut blk); }
        advance(&mut a, &mut b);
        while let Ok(r) = b.execute(srv, Op::Read(BYTES)) {
            if r.bytes.is_empty() { break; }
            got2.extend(r.bytes);
        }
        if done && got2.len() == payload.len() { break; }
    }
    assert!(done);
    assert_eq!(brx.recv().unwrap().unwrap().value as usize, payload.len());
    assert_eq!(got2, payload);
}

#[test]
fn send_advances_endpoint_clock_before_user_timeout_anchor() {
    let (mut a, mut b, c, srv, _) = pair();
    let cid = cid_of(&a, c);
    let base = a.now().max(b.now()).saturating_add(20_000);
    let later = base.saturating_add(800);
    a.test_now = Some(base);
    b.test_now = Some(base);
    a.endpoint.advance_clock(base).unwrap();
    a.endpoint.set_application_timeout(cid, Some(500)).unwrap();

    // Idle forward past the 500us user timeout without running on_timeout first.
    a.test_now = Some(later);
    b.test_now = Some(later);
    let data = b"fresh-clock";
    let (reply, rx) = mpsc::sync_channel(1);
    let mut req = Request {
        id: c,
        op: Op::Send(vec![(data.as_ptr() as usize, data.len())], MSG_DONTWAIT),
        reply,
        deadline: None,
        send: None,
        closing: None,
        waiter: None,
    };
    assert!(a.service(&mut req));
    assert_eq!(rx.recv().unwrap().unwrap().value, data.len() as i32);

    // Timeout check at `later` must NOT abort immediately since deadline is anchored to `later + 500`.
    a.endpoint.on_timeout(later, BUDGET).unwrap();
    assert_eq!(a.endpoint.state(cid), Ok(State::Established));
    pump(&mut a, &mut b);
    assert_eq!(b.execute(srv, Op::Read(64)).unwrap().bytes, data);

    // SO_ERROR GetErrorTo must not consume socket error on EFAULT.
    a.sockets.get_mut(&c).unwrap().error = ECONNREFUSED;
    let ro = unsafe { mmap(ptr::null_mut(), 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) };
    let no_acc = unsafe { mmap(ptr::null_mut(), 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) };
    assert!(ro != MAP_FAILED && no_acc != MAP_FAILED);
    unsafe { *ro.cast::<socklen_t>() = 4; assert_eq!(mprotect(ro, 4096, PROT_READ), 0); }
    let (mut val, mut len) = (0i32, 4u32);
    assert_eq!(a.execute(c, Op::GetErrorTo(no_acc as usize, (&raw mut len) as usize, 4)).unwrap_err(), EFAULT);
    assert_eq!(a.sockets[&c].error, ECONNREFUSED);
    assert_eq!(a.execute(c, Op::GetErrorTo((&raw mut val) as usize, ro as usize, 4)).unwrap_err(), EFAULT);
    assert_eq!(a.sockets[&c].error, ECONNREFUSED);
    a.execute(c, Op::GetErrorTo((&raw mut val) as usize, (&raw mut len) as usize, 4)).unwrap();
    assert_eq!((val, len, a.sockets[&c].error), (ECONNREFUSED, 4, 0));
    unsafe { assert_eq!((munmap(ro, 4096), munmap(no_acc, 4096)), (0, 0)); }
}

#[test]
fn transfer_reserves_bytes_and_timestamp_metadata_before_pipe_consumption() {
    let (mut a, mut b, client, server, _) = pair();
    let (mut source, mut staging) = ([-1; 2], [-1; 2]);
    unsafe {
        assert_eq!(syscall(SYS_pipe2, source.as_mut_ptr(), O_NONBLOCK | O_CLOEXEC), 0);
        assert_eq!(syscall(SYS_pipe2, staging.as_mut_ptr(), O_NONBLOCK | O_CLOEXEC), 0);
        assert_eq!(syscall(SYS_write, source[1], b"abc".as_ptr(), 3), 3);
    }
    let _fds: Vec<_> = source.into_iter().chain(staging).map(Retained).collect();
    let queued = || {
        let mut count = 0i32;
        assert_eq!(unsafe { syscall(SYS_ioctl, source[0], FIONREAD, &mut count) }, 0);
        count
    };
    let op = Op::Transfer { source: source[0], staging, offset: None, count: 3, flags: MSG_MORE };
    let written = a.execute(client, Op::Write(vec![7; BYTES])).unwrap().value as u64;
    assert!(written > 0 && written <= BYTES as u64);
    assert_eq!(a.execute(client, op.clone()).unwrap_err(), EAGAIN);
    assert_eq!(queued(), 3);
    pump(&mut a, &mut b);
    while b.execute(server, Op::Read(BYTES)).is_ok() {}
    advance(&mut a, &mut b);
    a.execute(client, Op::Set(SOL_SOCKET, SO_RCVBUF, 1)).unwrap();
    timestamp_set(&mut a, client, ts::TX_SCHED | ts::TX_SOFTWARE | ts::TX_ACK | ts::SOFTWARE | ts::OPT_TSONLY);
    let mut records = 0;
    loop {
        match a.execute(client, Op::WriteFlags(vec![9], MSG_MORE)) {
            Ok(_) => { records += 1; assert!(records < 128); }
            Err(error) => { assert_eq!(error, ENOBUFS); break; }
        }
    }
    assert_eq!(a.execute(client, op.clone()).unwrap_err(), ENOBUFS);
    assert_eq!(queued(), 3);
    a.execute(client, Op::Set(SOL_SOCKET, SO_RCVBUF, 65536)).unwrap();
    assert_eq!(a.execute(client, op.clone()).unwrap().value, 3);
    assert_eq!(queued(), 0);
    let cid = cid_of(&a, client);
    assert_eq!(a.endpoint.send_progress(cid).unwrap().queued_end, written + records + 3);
    assert_eq!(a.sockets[&client].timestamps.reserved(), (records as usize + 1) * 3);
    let (mut fresh, _, client, _, _) = pair();
    assert_eq!(unsafe { syscall(SYS_write, source[1], b"abc".as_ptr(), 3) }, 3);
    fresh.execute(client, Op::Set(IPPROTO_TCP, TCP_NOTSENT_LOWAT, 2)).unwrap();
    assert_eq!(fresh.execute(client, op).unwrap().value, 3);
    assert_eq!(queued(), 0);
    let mut packet = [0; 1480];
    assert!(fresh.endpoint.poll_transmit(fresh.now(), &mut packet, BUDGET).unwrap().packet.is_none());
}

fn blocking_read_req(id: u64, cap: usize) -> (Request, mpsc::Receiver<Result<Reply>>) {
    let (reply, rx) = mpsc::sync_channel(1);
    let req = Request {
        id,
        op: Op::Wait(Box::new(Op::Read(cap)), None),
        reply,
        deadline: None,
        send: None,
        closing: None,
        waiter: None,
    };
    (req, rx)
}

fn admit_blocking_read(owner: &mut Owner, id: u64, cap: usize) -> mpsc::Receiver<Result<Reply>> {
    let (req, rx) = blocking_read_req(id, cap);
    owner.admit_request(req);
    rx
}

fn fill_and_assert_read_overflow(owner: &mut Owner, id: u64, cap: usize) -> Vec<mpsc::Receiver<Result<Reply>>> {
    let limit = owner.wait_limit();
    let mut waiters = Vec::with_capacity(limit);
    for _ in 0..limit {
        let (req, rx) = blocking_read_req(id, cap);
        assert!(!owner.admission_full(&req));
        owner.admit_request(req);
        assert!(rx.try_recv().is_err());
        waiters.push(rx);
    }
    assert_eq!(owner.pending.len(), limit);
    let (overflow, overflow_rx) = blocking_read_req(id, cap);
    assert!(owner.admission_full(&overflow));
    owner.admit_request(overflow);
    assert_eq!(overflow_rx.try_recv().expect("overflow rejected immediately").unwrap_err(), ENOBUFS);
    assert_eq!(owner.pending.len(), limit);
    waiters
}

fn assert_exactly_one_woken_and_reopen_admission(
    owner: &mut Owner,
    id: u64,
    cap: usize,
    waiters: &[mpsc::Receiver<Result<Reply>>],
    expected: &[u8],
) {
    let woken: Vec<Reply> = waiters
        .iter()
        .filter_map(|rx| rx.try_recv().ok())
        .map(|res| res.expect("woken blocking read must succeed"))
        .collect();
    assert_eq!(woken.len(), 1);
    assert_eq!((woken[0].value as usize, woken[0].bytes.as_slice()), (expected.len(), expected));
    let limit = owner.wait_limit();
    assert_eq!(owner.pending.len(), limit - 1);
    let (probe, probe_rx) = blocking_read_req(id, cap);
    assert!(!owner.admission_full(&probe));
    owner.admit_request(probe);
    assert!(probe_rx.try_recv().is_err());
    assert_eq!(owner.pending.len(), limit);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.3
//= type=test
//# Queue for processing after entering ESTABLISHED state. If there is no room to queue this
//# request, respond with "error: insufficient resources".
fn blocking_receive_queues_wakes_and_rejects_overflow_in_syn_sent_and_syn_received() {
    use super::l2::{Node, step_exchange};
    use crate::test_support::parse_tcp;
    use ntcp::wire::{ACK, SYN};

    let syn_sent_setup = |port: u16| {
        let clocks = VirtualClocks::default_virtual();
        let (mut a, mut b) = (Node::ipv4(2, clocks.clone()), Node::ipv4(3, clocks));
        let remote: SocketAddr = format!("10.73.0.3:{port}").parse().unwrap();
        let l = b.socket(SOCK_NONBLOCK);
        b.owner.execute(l, Op::Bind(remote)).unwrap();
        b.owner.execute(l, Op::Listen(16)).unwrap();
        let c = a.socket(0);
        assert_eq!(a.owner.execute(c, Op::Connect(remote)).unwrap_err(), EINPROGRESS);
        assert_eq!(a.owner.endpoint.state(a.cid(c)), Ok(State::SynSent));
        let syn = a.capture_ip_strict();
        assert_eq!(parse_tcp(&syn).1.header.flags & (SYN | ACK), SYN);
        (a, b, c, l, syn)
    };

    // 1a. SYN-SENT: blocking Op::Wait(Op::Read) queues until ESTABLISHED and wakes on peer data.
    {
        let (mut a, mut b, c, l, syn) = syn_sent_setup(18100);
        let rx = admit_blocking_read(&mut a.owner, c, 64);
        assert_eq!(a.owner.pending.len(), 1);
        assert!(rx.try_recv().is_err());
        a.step();
        assert_eq!(a.owner.endpoint.state(a.cid(c)), Ok(State::SynSent));
        assert_eq!(a.owner.pending.len(), 1);
        assert!(rx.try_recv().is_err());

        b.inject_ip_and_step(&syn);
        let syn_ack = b.pop_sent_ip().expect("SYN-ACK");
        a.inject_ip_and_step(&syn_ack);
        assert_eq!(a.owner.endpoint.state(a.cid(c)), Ok(State::Established));
        assert!(rx.try_recv().is_err());
        assert_eq!(a.owner.pending.len(), 1);

        step_exchange(&mut a, &mut b);
        let srv = b.owner.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
        b.owner.execute(srv, Op::Write(b"syn-sent-data".to_vec())).unwrap();
        step_exchange(&mut a, &mut b);
        let reply = rx.try_recv().expect("queued SYN-SENT read must wake on data").unwrap();
        assert_eq!((reply.value, reply.bytes.as_slice()), (13, &b"syn-sent-data"[..]));
        assert!(a.owner.pending.is_empty());
    }

    // 1b. SYN-SENT: blocking Op::Wait(Op::Read) queues until ESTABLISHED and wakes on peer EOF (FIN).
    {
        let (mut a, mut b, c, l, syn) = syn_sent_setup(18101);
        let rx = admit_blocking_read(&mut a.owner, c, 64);
        assert_eq!(a.owner.pending.len(), 1);
        assert!(rx.try_recv().is_err());

        b.queue_rx_ip(&syn);
        step_exchange(&mut a, &mut b);
        assert_eq!(a.owner.endpoint.state(a.cid(c)), Ok(State::Established));
        assert!(rx.try_recv().is_err());
        assert_eq!(a.owner.pending.len(), 1);

        let srv = b.owner.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
        b.owner.execute(srv, Op::Shutdown(SHUT_WR)).unwrap();
        step_exchange(&mut a, &mut b);
        assert_eq!(a.owner.endpoint.state(a.cid(c)), Ok(State::CloseWait));
        let reply = rx.try_recv().expect("queued SYN-SENT read must wake on EOF").unwrap();
        assert_eq!((reply.value, reply.bytes.as_slice()), (0, &[][..]));
        assert!(a.owner.pending.is_empty());
    }

    // 1c. SYN-SENT: admission_full rejects excess blocking Op::Wait(Op::Read) with EAGAIN and recovers once woken.
    {
        let (mut a, mut b, c, l, syn) = syn_sent_setup(18102);
        let waiters = fill_and_assert_read_overflow(&mut a.owner, c, 16);
        assert_eq!(a.owner.endpoint.state(a.cid(c)), Ok(State::SynSent));

        b.queue_rx_ip(&syn);
        step_exchange(&mut a, &mut b);
        assert_eq!(a.owner.endpoint.state(a.cid(c)), Ok(State::Established));
        let srv = b.owner.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
        b.owner.execute(srv, Op::Write(b"ok".to_vec())).unwrap();
        step_exchange(&mut a, &mut b);
        assert_exactly_one_woken_and_reopen_admission(&mut a.owner, c, 16, &waiters, b"ok");
    }

    // Helper for SYN-RECEIVED via simultaneous open: a receives b's bare SYN and enters State::SynReceived.
    let syn_rcvd_setup = |port_a: u16, port_b: u16| {
        let clocks = VirtualClocks::default_virtual();
        let (mut a, mut b) = (Node::ipv4(2, clocks.clone()), Node::ipv4(3, clocks));
        let addr_a: SocketAddr = format!("10.73.0.2:{port_a}").parse().unwrap();
        let addr_b: SocketAddr = format!("10.73.0.3:{port_b}").parse().unwrap();
        let c_a = a.socket(0);
        let c_b = b.socket(0);
        a.owner.execute(c_a, Op::Bind(addr_a)).unwrap();
        b.owner.execute(c_b, Op::Bind(addr_b)).unwrap();
        assert_eq!(a.owner.execute(c_a, Op::Connect(addr_b)).unwrap_err(), EINPROGRESS);
        assert_eq!(b.owner.execute(c_b, Op::Connect(addr_a)).unwrap_err(), EINPROGRESS);
        let syn_a = a.capture_ip_strict();
        let syn_b = b.capture_ip_strict();
        a.inject_ip_and_step(&syn_b);
        assert_eq!(a.owner.endpoint.state(a.cid(c_a)), Ok(State::SynReceived));
        let syn_ack_a = a.pop_sent_ip().expect("simultaneous-open SYN-ACK from a");
        assert_eq!(parse_tcp(&syn_ack_a).1.header.flags & (SYN | ACK), SYN | ACK);
        (a, b, c_a, c_b, syn_a, syn_ack_a)
    };

    // 2a. SYN-RECEIVED: blocking Op::Wait(Op::Read) queues until ESTABLISHED and wakes on peer data.
    {
        let (mut a, mut b, c_a, c_b, syn_a, syn_ack_a) = syn_rcvd_setup(41100, 41101);
        let rx = admit_blocking_read(&mut a.owner, c_a, 64);
        assert_eq!(a.owner.pending.len(), 1);
        assert!(rx.try_recv().is_err());
        a.step();
        assert_eq!(a.owner.endpoint.state(a.cid(c_a)), Ok(State::SynReceived));
        assert_eq!(a.owner.pending.len(), 1);
        assert!(rx.try_recv().is_err());

        b.inject_ip_and_step(&syn_a);
        assert_eq!(b.owner.endpoint.state(b.cid(c_b)), Ok(State::SynReceived));
        let syn_ack_b = b.pop_sent_ip().expect("simultaneous-open SYN-ACK from b");
        a.inject_ip_and_step(&syn_ack_b);
        assert_eq!(a.owner.endpoint.state(a.cid(c_a)), Ok(State::Established));
        assert!(rx.try_recv().is_err());
        assert_eq!(a.owner.pending.len(), 1);

        b.queue_rx_ip(&syn_ack_a);
        step_exchange(&mut a, &mut b);
        assert_eq!(b.owner.endpoint.state(b.cid(c_b)), Ok(State::Established));
        b.owner.execute(c_b, Op::Write(b"syn-rcvd-data".to_vec())).unwrap();
        step_exchange(&mut a, &mut b);
        let reply = rx.try_recv().expect("queued SYN-RECEIVED read must wake on data").unwrap();
        assert_eq!((reply.value, reply.bytes.as_slice()), (13, &b"syn-rcvd-data"[..]));
        assert!(a.owner.pending.is_empty());
    }

    // 2b. SYN-RECEIVED: blocking Op::Wait(Op::Read) queues until ESTABLISHED and wakes on peer EOF (FIN).
    {
        let (mut a, mut b, c_a, c_b, syn_a, syn_ack_a) = syn_rcvd_setup(41102, 41103);
        let rx = admit_blocking_read(&mut a.owner, c_a, 64);
        assert_eq!(a.owner.pending.len(), 1);
        assert!(rx.try_recv().is_err());

        b.queue_rx_ip(&syn_a);
        b.queue_rx_ip(&syn_ack_a);
        step_exchange(&mut a, &mut b);
        assert_eq!(a.owner.endpoint.state(a.cid(c_a)), Ok(State::Established));
        assert_eq!(b.owner.endpoint.state(b.cid(c_b)), Ok(State::Established));
        assert!(rx.try_recv().is_err());
        assert_eq!(a.owner.pending.len(), 1);

        b.owner.execute(c_b, Op::Shutdown(SHUT_WR)).unwrap();
        step_exchange(&mut a, &mut b);
        assert_eq!(a.owner.endpoint.state(a.cid(c_a)), Ok(State::CloseWait));
        let reply = rx.try_recv().expect("queued SYN-RECEIVED read must wake on EOF").unwrap();
        assert_eq!((reply.value, reply.bytes.as_slice()), (0, &[][..]));
        assert!(a.owner.pending.is_empty());
    }

    // 2c. SYN-RECEIVED: admission_full rejects excess blocking Op::Wait(Op::Read) with EAGAIN and recovers once woken.
    {
        let (mut a, mut b, c_a, c_b, syn_a, syn_ack_a) = syn_rcvd_setup(41104, 41105);
        let waiters = fill_and_assert_read_overflow(&mut a.owner, c_a, 16);
        assert_eq!(a.owner.endpoint.state(a.cid(c_a)), Ok(State::SynReceived));

        b.queue_rx_ip(&syn_a);
        b.queue_rx_ip(&syn_ack_a);
        step_exchange(&mut a, &mut b);
        assert_eq!(a.owner.endpoint.state(a.cid(c_a)), Ok(State::Established));
        b.owner.execute(c_b, Op::Write(b"go".to_vec())).unwrap();
        step_exchange(&mut a, &mut b);
        assert_exactly_one_woken_and_reopen_admission(&mut a.owner, c_a, 16, &waiters, b"go");
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.3
//= type=test
//# If insufficient incoming segments are queued to satisfy the request, queue the request.
//# If there is no queue space to remember the RECEIVE, respond with "error: insufficient
//# resources".
fn blocking_receive_queues_wakes_and_rejects_overflow_in_established_and_fin_wait_states() {
    use super::l2::{established_pair, step_exchange};
    use crate::test_support::parse_tcp;
    use ntcp::wire::FIN;

    let blocking_established = || {
        let (mut a, b, c, srv, l) = established_pair(VirtualClocks::default_virtual(), |_| {}, |_| {});
        a.owner.execute(c, Op::Flags(F_SETFL, 0)).unwrap();
        assert_eq!(a.owner.endpoint.state(a.cid(c)), Ok(State::Established));
        (a, b, c, srv, l)
    };

    let blocking_fin_wait_1 = || {
        let (mut a, b, c, srv, l) = blocking_established();
        a.owner.execute(c, Op::Shutdown(SHUT_WR)).unwrap();
        a.step();
        let fin = a.pop_sent_ip().expect("FIN emitted for FIN-WAIT-1");
        assert_ne!(parse_tcp(&fin).1.header.flags & FIN, 0);
        assert_eq!(a.owner.endpoint.state(a.cid(c)), Ok(State::FinWait1));
        assert_eq!(b.owner.endpoint.state(b.cid(srv)), Ok(State::Established));
        (a, b, c, srv, l)
    };

    let blocking_fin_wait_2 = || {
        let (mut a, mut b, c, srv, l) = blocking_established();
        a.owner.execute(c, Op::Shutdown(SHUT_WR)).unwrap();
        step_exchange(&mut a, &mut b);
        assert_eq!(a.owner.endpoint.state(a.cid(c)), Ok(State::FinWait2));
        assert_eq!(b.owner.endpoint.state(b.cid(srv)), Ok(State::CloseWait));
        (a, b, c, srv, l)
    };

    // 1. ESTABLISHED: FIFO queueing & wakeup on arriving data, wakeup on FIN, and admission_full overflow.
    {
        let (mut a, mut b, c, srv, _) = blocking_established();
        let rx1 = admit_blocking_read(&mut a.owner, c, 64);
        let rx2 = admit_blocking_read(&mut a.owner, c, 64);
        assert_eq!(a.owner.pending.len(), 2);
        a.step();
        assert!(rx1.try_recv().is_err() && rx2.try_recv().is_err());

        b.owner.execute(srv, Op::Write(b"first".to_vec())).unwrap();
        step_exchange(&mut a, &mut b);
        let r1 = rx1.try_recv().expect("first waiter wakes on first segment").unwrap();
        assert_eq!((r1.value, r1.bytes.as_slice()), (5, &b"first"[..]));
        assert!(rx2.try_recv().is_err());
        assert_eq!(a.owner.pending.len(), 1);

        b.owner.execute(srv, Op::Write(b"second".to_vec())).unwrap();
        step_exchange(&mut a, &mut b);
        let r2 = rx2.try_recv().expect("second waiter wakes on second segment").unwrap();
        assert_eq!((r2.value, r2.bytes.as_slice()), (6, &b"second"[..]));
        assert!(a.owner.pending.is_empty());

        let rx_eof = admit_blocking_read(&mut a.owner, c, 64);
        assert_eq!(a.owner.pending.len(), 1);
        assert!(rx_eof.try_recv().is_err());
        b.owner.execute(srv, Op::Shutdown(SHUT_WR)).unwrap();
        step_exchange(&mut a, &mut b);
        assert_eq!(a.owner.endpoint.state(a.cid(c)), Ok(State::CloseWait));
        let eof = rx_eof.try_recv().expect("ESTABLISHED waiter wakes on peer FIN").unwrap();
        assert_eq!((eof.value, eof.bytes.as_slice()), (0, &[][..]));
        assert!(a.owner.pending.is_empty());
    }
    {
        let (mut a, mut b, c, srv, _) = blocking_established();
        let waiters = fill_and_assert_read_overflow(&mut a.owner, c, 16);
        b.owner.execute(srv, Op::Write(b"e1".to_vec())).unwrap();
        step_exchange(&mut a, &mut b);
        assert_eq!(a.owner.endpoint.state(a.cid(c)), Ok(State::Established));
        assert_exactly_one_woken_and_reopen_admission(&mut a.owner, c, 16, &waiters, b"e1");
    }

    // 2. FIN-WAIT-1: queueing & wakeup on arriving data (staying in FIN-WAIT-1), wakeup on peer FIN (-> CLOSING), and admission_full overflow.
    {
        let (mut a, mut b, c, srv, _) = blocking_fin_wait_1();
        let rx_data = admit_blocking_read(&mut a.owner, c, 64);
        assert_eq!(a.owner.pending.len(), 1);
        assert!(rx_data.try_recv().is_err());
        a.step();
        assert_eq!(a.owner.endpoint.state(a.cid(c)), Ok(State::FinWait1));
        assert!(rx_data.try_recv().is_err());

        b.owner.execute(srv, Op::Write(b"fin-wait-1-data".to_vec())).unwrap();
        b.step();
        let data_pkts = b.drain_sent_ips();
        assert!(!data_pkts.is_empty());
        for p in &data_pkts { a.queue_rx_ip(p); }
        a.step();
        let _ = a.drain_sent_ips();
        assert_eq!(a.owner.endpoint.state(a.cid(c)), Ok(State::FinWait1));
        let r = rx_data.try_recv().expect("FIN-WAIT-1 waiter wakes on peer data").unwrap();
        assert_eq!((r.value, r.bytes.as_slice()), (15, &b"fin-wait-1-data"[..]));
        assert!(a.owner.pending.is_empty());

        let rx_fin = admit_blocking_read(&mut a.owner, c, 64);
        assert_eq!(a.owner.pending.len(), 1);
        assert!(rx_fin.try_recv().is_err());
        b.owner.execute(srv, Op::Shutdown(SHUT_WR)).unwrap();
        b.step();
        let fin_pkts = b.drain_sent_ips();
        assert!(!fin_pkts.is_empty());
        for p in &fin_pkts { a.queue_rx_ip(p); }
        a.step();
        assert_eq!(a.owner.endpoint.state(a.cid(c)), Ok(State::Closing));
        let eof = rx_fin.try_recv().expect("FIN-WAIT-1 waiter wakes on peer FIN").unwrap();
        assert_eq!((eof.value, eof.bytes.as_slice()), (0, &[][..]));
        assert!(a.owner.pending.is_empty());
    }
    {
        let (mut a, mut b, c, srv, _) = blocking_fin_wait_1();
        let waiters = fill_and_assert_read_overflow(&mut a.owner, c, 16);
        assert_eq!(a.owner.endpoint.state(a.cid(c)), Ok(State::FinWait1));
        b.owner.execute(srv, Op::Write(b"w1".to_vec())).unwrap();
        b.step();
        for p in b.drain_sent_ips() { a.queue_rx_ip(&p); }
        a.step();
        assert_eq!(a.owner.endpoint.state(a.cid(c)), Ok(State::FinWait1));
        assert_exactly_one_woken_and_reopen_admission(&mut a.owner, c, 16, &waiters, b"w1");
    }

    // 3. FIN-WAIT-2: queueing & wakeup on arriving data (staying in FIN-WAIT-2), wakeup on peer FIN (-> TIME-WAIT), and admission_full overflow.
    {
        let (mut a, mut b, c, srv, _) = blocking_fin_wait_2();
        let rx_data = admit_blocking_read(&mut a.owner, c, 64);
        assert_eq!(a.owner.pending.len(), 1);
        assert!(rx_data.try_recv().is_err());
        a.step();
        assert_eq!(a.owner.endpoint.state(a.cid(c)), Ok(State::FinWait2));
        assert!(rx_data.try_recv().is_err());

        b.owner.execute(srv, Op::Write(b"fin-wait-2-data".to_vec())).unwrap();
        step_exchange(&mut a, &mut b);
        assert_eq!(a.owner.endpoint.state(a.cid(c)), Ok(State::FinWait2));
        let r = rx_data.try_recv().expect("FIN-WAIT-2 waiter wakes on peer data").unwrap();
        assert_eq!((r.value, r.bytes.as_slice()), (15, &b"fin-wait-2-data"[..]));
        assert!(a.owner.pending.is_empty());

        let rx_fin = admit_blocking_read(&mut a.owner, c, 64);
        assert_eq!(a.owner.pending.len(), 1);
        assert!(rx_fin.try_recv().is_err());
        b.owner.execute(srv, Op::Shutdown(SHUT_WR)).unwrap();
        step_exchange(&mut a, &mut b);
        assert_eq!(a.owner.endpoint.state(a.cid(c)), Ok(State::TimeWait));
        let eof = rx_fin.try_recv().expect("FIN-WAIT-2 waiter wakes on peer FIN").unwrap();
        assert_eq!((eof.value, eof.bytes.as_slice()), (0, &[][..]));
        assert!(a.owner.pending.is_empty());
    }
    {
        let (mut a, mut b, c, srv, _) = blocking_fin_wait_2();
        let waiters = fill_and_assert_read_overflow(&mut a.owner, c, 16);
        assert_eq!(a.owner.endpoint.state(a.cid(c)), Ok(State::FinWait2));
        b.owner.execute(srv, Op::Write(b"w2".to_vec())).unwrap();
        step_exchange(&mut a, &mut b);
        assert_eq!(a.owner.endpoint.state(a.cid(c)), Ok(State::FinWait2));
        assert_exactly_one_woken_and_reopen_admission(&mut a.owner, c, 16, &waiters, b"w2");
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.4
//= type=test
//# This command causes the connection specified to be closed. If the connection is not open
//# or the calling process is not authorized to use this connection, an error is returned.
fn shutdown_rejects_unopened_fresh_listener_and_terminal_sockets() {
    use super::l2::{Node, established_pair, step_exchange};

    let clocks = VirtualClocks::default_virtual();
    let (mut srv_node, mut cli_node) = (Node::ipv4(3, clocks.clone()), Node::ipv4(2, clocks));

    // 1. Unbound Handle::Fresh rejects SHUT_WR, SHUT_RDWR, and SHUT_RD with ENOTCONN without mutating state.
    let sock = srv_node.socket(SOCK_NONBLOCK);
    assert!(matches!(srv_node.owner.sockets[&sock].handle, Handle::Fresh));
    for how in [SHUT_WR, SHUT_RDWR, SHUT_RD] {
        assert_eq!(srv_node.owner.execute(sock, Op::Shutdown(how)).unwrap_err(), ENOTCONN);
    }
    assert!(
        matches!(srv_node.owner.sockets[&sock].handle, Handle::Fresh)
            && !srv_node.owner.sockets[&sock].write_shutdown
            && !srv_node.owner.sockets[&sock].read_shutdown
    );
    srv_node.assert_no_tx();

    // 2. Bound (still unopened) Handle::Fresh rejects SHUT_WR, SHUT_RDWR, and SHUT_RD with ENOTCONN.
    let addr: SocketAddr = "10.73.0.3:18200".parse().unwrap();
    srv_node.owner.execute(sock, Op::Bind(addr)).unwrap();
    assert!(matches!(srv_node.owner.sockets[&sock].handle, Handle::Fresh));
    for how in [SHUT_WR, SHUT_RDWR, SHUT_RD] {
        assert_eq!(srv_node.owner.execute(sock, Op::Shutdown(how)).unwrap_err(), ENOTCONN);
    }
    assert!(
        matches!(srv_node.owner.sockets[&sock].handle, Handle::Fresh)
            && !srv_node.owner.sockets[&sock].write_shutdown
            && !srv_node.owner.sockets[&sock].read_shutdown
    );
    srv_node.assert_no_tx();

    // 3. Handle::Listener rejects SHUT_WR, SHUT_RDWR, and SHUT_RD with ENOTCONN while staying live and acceptable.
    srv_node.owner.execute(sock, Op::Listen(4)).unwrap();
    assert!(matches!(srv_node.owner.sockets[&sock].handle, Handle::Listener(_)));
    for how in [SHUT_WR, SHUT_RDWR, SHUT_RD] {
        assert_eq!(srv_node.owner.execute(sock, Op::Shutdown(how)).unwrap_err(), ENOTCONN);
    }
    assert!(
        matches!(srv_node.owner.sockets[&sock].handle, Handle::Listener(_))
            && srv_node.owner.execute(sock, Op::Get(SOL_SOCKET, SO_ACCEPTCONN)).unwrap().value == 1
            && !srv_node.owner.sockets[&sock].write_shutdown
            && !srv_node.owner.sockets[&sock].read_shutdown
    );
    srv_node.assert_no_tx();

    // Verify rejected shutdowns left the listener operational for real incoming connections.
    let cli = cli_node.socket(SOCK_NONBLOCK);
    assert_eq!(cli_node.owner.execute(cli, Op::Connect(addr)).unwrap_err(), EINPROGRESS);
    step_exchange(&mut cli_node, &mut srv_node);
    let accepted = srv_node.owner.execute(sock, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    assert_eq!(srv_node.owner.endpoint.state(srv_node.cid(accepted)), Ok(State::Established));

    // 4. Nonexistent / already-closed socket handles return EBADF on SHUT_WR / SHUT_RDWR.
    srv_node.owner.execute(sock, Op::Close).unwrap();
    for bad in [sock, u64::MAX] {
        for how in [SHUT_WR, SHUT_RDWR] {
            assert_eq!(srv_node.owner.execute(bad, Op::Shutdown(how)).unwrap_err(), EBADF);
        }
    }

    // 5. Terminal TimeWait and Closed connections reject SHUT_WR and SHUT_RDWR with ENOTCONN without emitting packets.
    cli_node.owner.execute(cli, Op::Shutdown(SHUT_WR)).unwrap();
    step_exchange(&mut cli_node, &mut srv_node);
    srv_node.owner.execute(accepted, Op::Shutdown(SHUT_WR)).unwrap();
    step_exchange(&mut cli_node, &mut srv_node);
    assert_eq!(cli_node.owner.endpoint.state(cli_node.cid(cli)), Ok(State::TimeWait));
    for how in [SHUT_WR, SHUT_RDWR] {
        assert_eq!(cli_node.owner.execute(cli, Op::Shutdown(how)).unwrap_err(), ENOTCONN);
    }
    cli_node.assert_no_tx();

    let (mut a, mut b, c, srv, _) = established_pair(VirtualClocks::default_virtual(), |_| {}, |_| {});
    b.owner.endpoint.abort(b.cid(srv)).unwrap();
    step_exchange(&mut a, &mut b);
    assert_eq!(a.owner.endpoint.state(a.cid(c)), Ok(State::Closed));
    for how in [SHUT_WR, SHUT_RDWR] {
        assert_eq!(a.owner.execute(c, Op::Shutdown(how)).unwrap_err(), ENOTCONN);
    }
    a.assert_no_tx();
}
