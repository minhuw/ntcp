// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;

fn native_owner(cfg: EndpointConfig) -> Owner {
    let local = Ipv4Addr::new(10, 73, 0, 2);
    Owner::with_config(local, (local, 32), [2; 32], None, cfg).unwrap()
}
fn req(id: u64, op: Op) -> (Request, Receiver<Result<Reply>>) {
    let (reply, rx) = mpsc::sync_channel(1);
    (Request { id, op, reply, deadline: None, send: None, closing: None }, rx)
}
fn close_full_listener(start: impl FnOnce() -> Owner + Send + 'static + std::panic::UnwindSafe, packet: bool) {
    let (init_tx, init_rx) = mpsc::sync_channel(1);
    let rt = std::sync::Arc::new(Runtime::spawn(move || {
        let mut o = start();
        let l = o.execute(0, Op::New(0)).unwrap().value as u64;
        o.execute(l, Op::Bind(SocketAddr::new(o.local, 8080))).unwrap();
        o.execute(l, Op::Listen(1)).unwrap();
        let mut waiters = Vec::new();
        for _ in 0..o.request_limit() {
            let (mut r, rx) = req(l, Op::Wait(Box::new(Op::Accept(0)), None));
            assert!(!o.admission_full(&r) && !o.service(&mut r));
            o.pending.push_back(r);
            waiters.push(rx);
        }
        assert_eq!(o.pending.len(), o.request_limit());
        init_tx.send((l, waiters)).unwrap();
        Ok(o)
    }, packet).unwrap());
    let (l, waiters) = init_rx.recv().unwrap();
    assert_eq!(rt.call(0, Op::New(0)).unwrap_err(), EAGAIN);
    let (done_tx, done_rx) = mpsc::sync_channel(1);
    let join = std::thread::spawn({ let w = rt.clone(); move || done_tx.send(w.call(l, Op::Close)).unwrap() });
    let res = done_rx.recv_timeout(std::time::Duration::from_secs(2));
    rt.stop();
    join.join().unwrap();
    res.expect("close stranded behind blocking accepts").unwrap();
    for w in waiters { assert_eq!(w.try_recv().unwrap().unwrap_err(), EBADF); }
}

#[test]
fn admission_bounds_full_queue_close_and_backlog_clamp() {
    let cfg = SocketConfig::new("test", Ipv4Addr::new(10, 73, 0, 2)).tcp;
    close_full_listener({ let c = cfg.clone(); move || { let mut o = native_owner(c); o.enable_egress(1, None).unwrap(); o } }, false);
    #[cfg(feature = "packet-test")]
    close_full_listener(|| Owner::packet((Ipv4Addr::new(192, 0, 2, 1), crate::packet_profile::Profile::Pipeline)).unwrap(), true);

    let mut o = native_owner(cfg.clone());
    for op in [Op::Accept(0), Op::Close] {
        for _ in 0..o.request_limit() {
            let (r, _) = req(1, op.clone());
            assert!(!o.admission_full(&r));
            o.pending.push_back(r);
        }
        assert!(o.admission_full(&req(1, op).0));
    }
    assert_eq!(o.pending.len(), 2 * o.request_limit());
    assert!(o.admission_full(&req(1, Op::Accept(0)).0) && o.admission_full(&req(1, Op::Close).0));

    for (backlog, expected) in [(0, 0), (5, 5), (-1, cfg.max_connections), (i32::MAX, cfg.max_connections)] {
        let mut o = native_owner(cfg.clone());
        let l = o.execute(0, Op::New(0)).unwrap().value as u64;
        o.execute(l, Op::Bind(SocketAddr::new(o.local, 8080))).unwrap();
        o.execute(l, Op::Listen(backlog)).unwrap();
        let Handle::Listener(id) = o.sockets[&l].handle else { panic!("not listening") };
        assert_eq!(o.endpoint.listener_queue_info(id), Ok((0, expected)));
    }
}

#[cfg(feature = "packet-test")]
mod packet_admission {
    use super::super::memory::tests::{cid, exchange, owner, pair};
    use super::super::tests::new;
    use super::*;
    use crate::packet_profile::Profile;

    fn listen_at(o: &mut Owner, port: u16, backlog: i32) -> u64 {
        let fd = new(o, SOCK_NONBLOCK);
        o.execute(fd, Op::Bind(SocketAddr::new(o.local, port))).unwrap();
        o.execute(fd, Op::Listen(backlog)).unwrap();
        fd
    }
    fn present(o: &mut Owner, port: u16) -> bool { o.execute(0, Op::ListenerPresent(port)).unwrap().value != 0 }

    #[test]
    fn established_reset_before_accept_preserves_socket_error_data_and_readiness() {
        for size in [0, 10] {
            for error_first in 0..3 {
                let (mut a, mut b) = (owner(1, Profile::Pipeline, 16), owner(2, Profile::Pipeline, 16));
                let l = listen_at(&mut b, 8080, 2);
                let c = new(&mut a, SOCK_NONBLOCK);
                assert_eq!(a.execute(c, Op::Connect("192.0.2.2:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
                exchange(&mut a, &mut b);
                if size != 0 { assert_eq!(a.execute(c, Op::Write(vec![7; size])).unwrap().value as usize, size); exchange(&mut a, &mut b); }
                assert_ne!(b.execute(l, Op::Ready).unwrap().value & EPOLLIN, 0);
                a.endpoint.abort(cid(&a, c)).unwrap();
                exchange(&mut a, &mut b);
                assert_ne!(b.execute(l, Op::Ready).unwrap().value & EPOLLIN, 0);
                let s = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
                let info = b.execute(s, Op::Transport(1)).unwrap().bytes;
                assert_eq!((b.endpoint.state(cid(&b, s)).unwrap(), info[0], info[5] & 32), (State::Closed, 7, 0));
                assert_ne!(b.execute(s, Op::Ready).unwrap().value & EPOLLERR, 0);
                let drain = |b: &mut Owner, peek: bool| if size != 0 {
                    if peek { assert_eq!(b.execute(s, Op::Peek(32)).unwrap().bytes, vec![7; size]); }
                    assert_eq!(b.execute(s, Op::Read(32)).unwrap().bytes, vec![7; size]);
                };
                match error_first {
                    0 => { drain(&mut b, true); assert_eq!(b.execute(s, Op::Read(1)).unwrap_err(), ECONNRESET); }
                    1 => { assert_eq!(b.execute(s, Op::Write(vec![8; 10])).unwrap_err(), ECONNRESET); drain(&mut b, false); }
                    _ => {
                        assert_eq!((b.execute(s, Op::Get(SOL_SOCKET, SO_ERROR)).unwrap().value, b.execute(s, Op::Get(SOL_SOCKET, SO_ERROR)).unwrap().value), (ECONNRESET, 0));
                        drain(&mut b, false);
                    }
                }
                assert!(b.execute(s, Op::Read(1)).unwrap().bytes.is_empty());
                assert_eq!((b.execute(s, Op::Write(vec![8; 10])).unwrap_err(), b.execute(s, Op::Get(SOL_SOCKET, SO_ERROR)).unwrap().value), (EPIPE, 0));
                let ready = b.execute(s, Op::Ready).unwrap().value;
                assert!(ready & EPOLLERR == 0 && ready & EPOLLIN != 0);
                assert_eq!((b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap_err(), b.execute(l, Op::Ready).unwrap().value & EPOLLIN), (EAGAIN, 0));
                b.execute(s, Op::Close).unwrap();
                assert!(!b.sockets.contains_key(&s));
            }
        }
    }

    #[test]
    fn listener_query_checks_state_generation_children_clock_and_held_output() {
        let mut a = owner(1, Profile::Pipeline, 8);
        let fd = new(&mut a, SOCK_NONBLOCK);
        let addr: SocketAddr = "192.0.2.1:8080".parse().unwrap();
        a.execute(fd, Op::Bind(addr)).unwrap();
        assert!(!present(&mut a, 8080));
        a.execute(fd, Op::Listen(4)).unwrap();
        let Handle::Listener(first) = a.sockets[&fd].handle else { panic!() };
        assert!(present(&mut a, 8080) && !present(&mut a, 8081) && a.execute(0, Op::ListenerPresent(0)).unwrap_err() == EINVAL);
        a.endpoint.close_listener(first).unwrap();
        assert!(a.execute(fd, Op::Get(SOL_SOCKET, SO_ACCEPTCONN)).unwrap().value == 1 && !present(&mut a, 8080));
        a.endpoint.poll_transmit(a.now(), &mut [0; 2048], BUDGET).unwrap();
        let next = a.endpoint.listen(addr, 4).unwrap();
        assert!(first != next && !present(&mut a, 8080));
        a.set_handle(fd, Handle::Listener(next));
        assert!(present(&mut a, 8080));
        a.execute(fd, Op::Close).unwrap();
        assert!(!present(&mut a, 8080));

        let (mut a, mut b, clients, servers) = pair(Profile::Pipeline, 8);
        let l = b.sockets.iter().find_map(|(&id, s)| matches!(s.handle, Handle::Listener(_)).then_some(id)).unwrap();
        assert!(present(&mut b, 8080));
        b.execute(l, Op::Close).unwrap();
        assert!(!present(&mut b, 8080) && b.endpoint.state(cid(&b, servers[0])).unwrap() == State::Established);
        b.execute(servers[0], Op::Shutdown(SHUT_WR)).unwrap();
        exchange(&mut a, &mut b);
        a.execute(clients[0], Op::Shutdown(SHUT_WR)).unwrap();
        exchange(&mut a, &mut b);
        assert_eq!((b.endpoint.state(cid(&b, servers[0])).unwrap(), b.endpoint.state(cid(&b, servers[1])).unwrap()), (State::TimeWait, State::Established));
        assert!(!present(&mut b, 8080));

        let (mut a, mut b) = (owner(1, Profile::Pipeline, 8), owner(2, Profile::Pipeline, 8));
        let l = listen_at(&mut b, 8080, 4);
        let c = new(&mut a, SOCK_NONBLOCK);
        assert_eq!(a.execute(c, Op::Connect("192.0.2.2:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
        exchange(&mut a, &mut b);
        let Handle::Listener(lid) = b.sockets[&l].handle else { panic!() };
        assert_eq!(b.endpoint.listener_queue_info(lid).unwrap(), (1, 4));
        let child = b.endpoint.connection_id(ntcp::Tuple { local: "192.0.2.2:8080".parse().unwrap(), remote: a.sockets[&c].local.unwrap() }).unwrap();
        let snap = |b: &Owner| (
            format!("{:?}", b.endpoint.transport_info(child).unwrap()), b.endpoint.listener_queue_info(lid).unwrap(),
            b.endpoint.buffer_bytes(), b.endpoint.next_deadline(), b.endpoint.ready_connections().collect::<Vec<_>>(),
            (b.packets.as_ref().unwrap().input.len(), b.packets.as_ref().unwrap().output.len()),
        );
        let before = snap(&b);
        b.test_now = Some(b.now() + 123_000);
        for _ in 0..4 { assert!(present(&mut b, 8080)); }
        assert_eq!(snap(&b), before);
        let s = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
        assert_eq!(cid(&b, s), child);

        let (mut a, _b, clients, _) = pair(Profile::PipelineGso, 1);
        listen_at(&mut a, 8081, 4);
        let held = cid(&a, clients[0]);
        a.execute(clients[0], Op::Write(vec![7; 4380])).unwrap();
        a.service_egress().unwrap();
        assert!(a.endpoint.is_output_reserved(held));
        let attempt = a.egress.as_ref().unwrap().attempt(held);
        let before = (a.packets.as_ref().unwrap().output.front().unwrap().0.bytes.clone(), a.endpoint.transmit_segmentation(attempt).unwrap(), a.endpoint.next_deadline());
        assert!(present(&mut a, 8081) && a.endpoint.is_output_reserved(held) && a.egress.as_ref().unwrap().attempt(held) == attempt);
        assert_eq!((a.packets.as_ref().unwrap().output.front().unwrap().0.bytes.clone(), a.endpoint.transmit_segmentation(attempt).unwrap(), a.endpoint.next_deadline()), before);
    }
}
