// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;

fn native_owner(cfg: EndpointConfig) -> Owner { let l = Ipv4Addr::new(10, 73, 0, 2); Owner::with_config(l, (l, 32), [2; 32], None, cfg).unwrap() }
fn req(id: u64, op: Op) -> (Request, Receiver<Result<Reply>>) { let (reply, rx) = mpsc::sync_channel(1); (Request { id, op, reply, deadline: None, send: None, closing: None, waiter: None }, rx) }
fn close_full_listener(start: impl FnOnce() -> Owner + Send + 'static + std::panic::UnwindSafe) {
    let (tx, rx) = mpsc::sync_channel(1);
    let rt = std::sync::Arc::new(Runtime::spawn(move || {
        let mut o = start();
        let l = o.execute(0, Op::New(0)).unwrap().value as u64;
        (o.execute(l, Op::Bind(SocketAddr::new(o.local, 8080))).unwrap(), o.execute(l, Op::Listen(1)).unwrap());
        let ws: Vec<_> = (0..o.wait_limit()).map(|_| { let (mut r, rx) = req(l, Op::Wait(Box::new(Op::Accept(0)), None)); assert!(!o.admission_full(&r) && !o.service(&mut r)); o.pending.push_back(r); rx }).collect();
        tx.send((l, ws)).unwrap(); Ok(o)
    }).unwrap());
    let ((l, ws), (dtx, drx)) = (rx.recv().unwrap(), mpsc::sync_channel(1));
    // One more wait is one too many; the waits keep nothing else out.
    assert_eq!(rt.call(l, Op::Wait(Box::new(Op::Accept(0)), None)).unwrap_err(), ENOBUFS);
    assert!(rt.call(0, Op::New(0)).is_ok());
    let join = std::thread::spawn({ let w = rt.clone(); move || dtx.send(w.call(l, Op::Close)).unwrap() });
    let res = drx.recv_timeout(std::time::Duration::from_secs(2));
    (rt.stop(), join.join().unwrap(), res.expect("close stranded").unwrap());
    for w in ws { assert_eq!(w.try_recv().unwrap().unwrap_err(), EBADF); }
}

#[test]
fn admission_bounds_full_queue_close_and_backlog_clamp() {
    let cfg = SocketConfig::new("test", Ipv4Addr::new(10, 73, 0, 2), 128 << 20).tcp;
    close_full_listener({ let c = cfg.clone(); move || { let mut o = native_owner(c); o.enable_egress(1, None).unwrap(); o } });
    let mut o = native_owner(cfg.clone());
    for op in [Op::Accept(0), Op::Close] { for _ in 0..o.request_limit() { let (r, _) = req(1, op.clone()); assert!(!o.admission_full(&r)); o.pending.push_back(r); } assert!(o.admission_full(&req(1, op).0)); }
    assert_eq!(o.pending.len(), 2 * o.request_limit());
    // A full queue cannot refuse the second half of a read that has already delivered its data.
    assert!(!o.admission_full(&req(1, Op::Skip(5, Arc::new(Input::default()))).0));
    for (connections, listeners, waits) in [(1, 1, REQUESTS), (512, 512, 1536), (100_000, 64, 200_064)] {
        let mut cfg = cfg.clone();
        (cfg.max_connections, cfg.max_listeners) = (connections, listeners);
        assert_eq!(native_owner(cfg).wait_limit(), waits);
    }
    for (backlog, exp) in [(0, 0), (5, 5), (-1, cfg.max_connections), (i32::MAX, cfg.max_connections)] {
        let mut o = native_owner(cfg.clone());
        let l = o.execute(0, Op::New(0)).unwrap().value as u64;
        (o.execute(l, Op::Bind(SocketAddr::new(o.local, 8080))).unwrap(), o.execute(l, Op::Listen(backlog)).unwrap());
        let Handle::Listener(id) = o.sockets[&l].handle else { panic!() };
        assert_eq!(o.endpoint.listener_queue_info(id), Ok((0, exp)));
    }
}

mod packet_admission {
    use super::super::l2::mock_net::{NetProfile, cid, exchange, mock_io, owner, pair};
    use super::super::tests::new;
    use super::*;

    fn listen_at(o: &mut Owner, port: u16, backlog: i32) -> u64 { let fd = new(o, SOCK_NONBLOCK); (o.execute(fd, Op::Bind(SocketAddr::new(o.local, port))).unwrap(), o.execute(fd, Op::Listen(backlog)).unwrap()); fd }
    fn present(o: &Owner, port: u16) -> bool {
        o.sockets.values().any(|s| {
            let Handle::Listener(l) = s.handle else { return false };
            s.local.is_some_and(|a| a.port() == port) && o.endpoint.listener_queue_info(l).is_ok()
        })
    }

    #[test]
    fn established_reset_before_accept_preserves_socket_error_data_and_readiness() {
        for (size, mode) in [(0, 0), (10, 0), (10, 1), (10, 2)] {
            let (mut a, mut b) = (owner(1, NetProfile::Pipeline, 16), owner(2, NetProfile::Pipeline, 16));
            let (l, c) = (listen_at(&mut b, 8080, 2), new(&mut a, SOCK_NONBLOCK));
            (assert_eq!(a.execute(c, Op::Connect("192.0.2.2:8080".parse().unwrap())).unwrap_err(), EINPROGRESS), exchange(&mut a, &mut b));
            if size != 0 { assert_eq!(a.execute(c, Op::Write(vec![7; size])).unwrap().value as usize, size); exchange(&mut a, &mut b); }
            (a.endpoint.abort(cid(&a, c)).unwrap(), exchange(&mut a, &mut b));
            let s = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
            let info = b.execute(s, Op::Transport(1)).unwrap().bytes;
            assert!(b.endpoint.state(cid(&b, s)) == Ok(State::Closed) && (info[0], info[5] & 32) == (7, 0) && b.execute(s, Op::Ready).unwrap().value & EPOLLERR != 0);
            let drain = |b: &mut Owner| if size != 0 { assert_eq!((b.execute(s, Op::Peek(32)).unwrap().bytes, b.execute(s, Op::Read(32)).unwrap().bytes), (vec![7; size], vec![7; size])); };
            match mode {
                0 => { drain(&mut b); assert_eq!(b.execute(s, Op::Read(1)).unwrap_err(), ECONNRESET); }
                1 => { assert_eq!(b.execute(s, Op::Write(vec![8; 10])).unwrap_err(), ECONNRESET); drain(&mut b); }
                _ => { assert_eq!((b.execute(s, Op::Get(SOL_SOCKET, SO_ERROR)).unwrap().value, b.execute(s, Op::Get(SOL_SOCKET, SO_ERROR)).unwrap().value), (ECONNRESET, 0)); drain(&mut b); }
            }
            let ready = b.execute(s, Op::Ready).unwrap().value;
            assert!(b.execute(s, Op::Read(1)).unwrap().bytes.is_empty() && b.execute(s, Op::Write(vec![8; 10])).unwrap_err() == EPIPE && b.execute(s, Op::Get(SOL_SOCKET, SO_ERROR)).unwrap().value == 0 && ready & EPOLLERR == 0 && ready & EPOLLIN != 0 && b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap_err() == EAGAIN);
            (b.execute(s, Op::Close).unwrap(), assert!(!b.sockets.contains_key(&s)));
        }
    }

    fn wait(o: &mut Owner, id: u64, op: Op, deadline: Option<MonotonicTime>) -> Receiver<Result<Reply>> {
        let (mut r, rx) = req(id, Op::Wait(Box::new(op), None));
        r.deadline = deadline;
        o.admit_request(r);
        rx
    }

    #[test]
    fn a_waiter_among_hundreds_has_its_turn_in_the_next_pass() {
        let (mut a, mut b) = (owner(1, NetProfile::Pipeline, 64), owner(2, NetProfile::Pipeline, 64));
        let l = listen_at(&mut b, 8080, 8);
        b.execute(l, Op::Flags(F_SETFL, 0)).unwrap();
        let connect = |a: &mut Owner, b: &mut Owner| {
            let c = new(a, SOCK_NONBLOCK);
            a.execute(c, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap();
            assert_eq!(a.execute(c, Op::Connect("192.0.2.2:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
            exchange(a, b);
            c
        };
        let pairs: Vec<_> = (0..100).map(|_| { let c = connect(&mut a, &mut b); (c, b.execute(l, Op::Accept(0)).unwrap().value as u64) }).collect();
        let mut readers: Vec<VecDeque<_>> = pairs.iter().map(|p| VecDeque::from([wait(&mut b, p.1, Op::Read(64), None)])).collect();
        for (reader, p) in readers.iter_mut().zip(&pairs) { for _ in 0..2 { reader.push_back(wait(&mut b, p.1, Op::Read(64), None)); } }
        let mut acceptors: VecDeque<_> = (0..40).map(|_| wait(&mut b, l, Op::Accept(0), None)).collect();
        assert_eq!((b.pending.len(), b.pending.waits()), (340, 340));
        for (pass, i) in [99, 0, 57, 57, 98, 57].into_iter().enumerate() {
            a.execute(pairs[i].0, Op::Write(vec![pass as u8; 8])).unwrap();
            exchange(&mut a, &mut b);
            b.step_once().unwrap();
            // The oldest reader of this socket, and no one else.
            assert_eq!(readers[i].pop_front().unwrap().try_recv().unwrap().unwrap().bytes, vec![pass as u8; 8]);
            assert!(readers.iter().flatten().chain(&acceptors).all(|rx| rx.try_recv().is_err()));
        }
        for _ in 0..3 {
            connect(&mut a, &mut b);
            b.step_once().unwrap();
            assert!(acceptors.pop_front().unwrap().try_recv().unwrap().unwrap().value > 0);
            assert!(acceptors.iter().all(|rx| rx.try_recv().is_err()));
        }
        // One news for several waiters: they go one after the other, and never sleep in between.
        for _ in 0..3 { connect(&mut a, &mut b); }
        b.step_once().unwrap();
        while b.pending.has_woken() { b.step_once().unwrap(); }
        assert_eq!(acceptors.iter().map(|rx| rx.try_recv().is_ok()).collect::<Vec<_>>(), (0..37).map(|i| i < 3).collect::<Vec<_>>());
        // A timeout is as punctual as news, wherever the waiter stands.
        let late = wait(&mut b, pairs[50].1, Op::Read(1), Some(MonotonicTime::Real(Instant::now() + std::time::Duration::from_millis(5))));
        b.step_once().unwrap();
        assert!(late.try_recv().is_err());
        std::thread::sleep(std::time::Duration::from_millis(6));
        b.step_once().unwrap();
        assert_eq!(late.try_recv().unwrap().unwrap_err(), EAGAIN);
        // Nor does a close wait for the round, though no news tells that its output has gone.
        let closed = pairs[42].1;
        b.execute(closed, Op::Write(vec![9; 100])).unwrap();
        let (r, closing) = req(closed, Op::Close);
        b.admit_request(r);
        assert!(closing.try_recv().is_err() && b.pending.closes == 1);
        b.step_once().unwrap();
        b.step_once().unwrap();
        assert!(closing.try_recv().unwrap().is_ok() && b.pending.closes == 0);
        // The round reaches every waiter, also without news.
        let id = pairs[99].1;
        b.sockets.get_mut(&id).unwrap().flags = SOCK_NONBLOCK;
        for _ in 0..b.pending.len().div_ceil(BUDGET / 4) + 1 { b.step_once().unwrap(); }
        assert!(readers[99].iter().all(|rx| rx.try_recv().unwrap().unwrap_err() == EAGAIN));
        let waiting = b.pending.len();
        b.execute(pairs[7].1, Op::Close).unwrap();
        assert!(readers[7].iter().all(|rx| rx.try_recv().unwrap().unwrap_err() == EBADF) && b.pending.len() == waiting - 3);
    }

    /// A caller that may be interrupted: its request, and what it does when a signal comes.
    fn caller(o: &mut Owner, id: u64, op: Op) -> (std::sync::Arc<Waiter>, Receiver<Result<Reply>>) {
        let waiter = std::sync::Arc::new(Waiter::default());
        let (mut r, rx) = req(id, Op::Wait(Box::new(op), None));
        r.waiter = Some(waiter.answer());
        o.admit_request(r);
        (waiter, rx)
    }
    fn withdraw(o: &mut Owner, id: u64, waiter: &std::sync::Arc<Waiter>) { o.admit_request(req(id, Op::Withdraw(waiter.clone())).0); }

    #[test]
    fn a_withdrawn_request_has_one_answer_and_takes_nothing_with_it() {
        let (mut a, mut b, clients, servers) = pair(NetProfile::Pipeline, 128);
        let (client, server) = (clients[0], servers[0]);
        let answer = |rx: &Receiver<Result<Reply>>| rx.try_recv().unwrap().map(|r| r.bytes);
        // Few waiters, and so many that they do not all have a turn in each pass.
        b.execute(server, Op::Flags(F_SETFL, 0)).unwrap();
        a.execute(client, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap();
        for (crowd, gone) in [(2, vec![0]), (50, vec![0, 24, 47])] {
            let mut callers: Vec<_> = (0..crowd).map(|_| caller(&mut b, server, Op::Read(8))).collect();
            // The oldest, one in the middle and the youngest go. The others keep their order.
            for at in gone {
                let (waiter, rx) = callers.remove(at);
                assert!(rx.try_recv().is_err());
                withdraw(&mut b, server, &waiter);
                assert_eq!(answer(&rx), Err(EINTR));
                assert!(waiter.sleep(false, false) && b.pending.len() == callers.len());
                withdraw(&mut b, server, &waiter);
            }
            // Data for the oldest that is left. A withdrawal that comes too late changes nothing.
            for (i, (waiter, rx)) in callers.iter().enumerate() {
                a.execute(client, Op::Write(vec![i as u8; 8])).unwrap();
                exchange(&mut a, &mut b);
                b.step_once().unwrap();
                withdraw(&mut b, server, waiter);
                assert_eq!(answer(rx), Ok(vec![i as u8; 8]), "{i} of {crowd}");
                exchange(&mut a, &mut b);
            }
            assert!(b.pending.is_empty());
        }
        // A send tells what it has transferred, and the stream goes on from there.
        let data: Vec<u8> = (0..1 << 20).map(|i| (i % 251) as u8).collect();
        let (waiter, rx) = caller(&mut b, server, Op::Send(vec![(data.as_ptr() as usize, data.len())], 0));
        b.step_once().unwrap();
        assert!(rx.try_recv().is_err());
        withdraw(&mut b, server, &waiter);
        let sent = rx.try_recv().unwrap().unwrap().value as usize;
        assert!(sent != 0 && sent < data.len());
        let (waiter, rx) = caller(&mut b, server, Op::Send(vec![(data[sent..].as_ptr() as usize, 1000)], 0));
        withdraw(&mut b, server, &waiter);
        assert_eq!(rx.try_recv().unwrap().unwrap_err(), EINTR);
        let mut read = 0;
        while read < sent {
            exchange(&mut a, &mut b);
            let bytes = a.execute(client, Op::Read(BYTES)).unwrap().bytes;
            assert_eq!(bytes, data[read..read + bytes.len()]);
            read += bytes.len();
        }
        assert_eq!((read, a.execute(client, Op::Read(1)).unwrap_err()), (sent, EAGAIN));
        // A connect goes on without its caller, and nobody else is there to finish it.
        let l = listen_at(&mut b, 8082, 1);
        let c = new(&mut a, 0);
        assert_eq!(a.execute(c, Op::Connect("192.0.2.2:8082".parse().unwrap())).unwrap_err(), EINPROGRESS);
        let (waiter, rx) = caller(&mut a, c, Op::FinishConnect);
        withdraw(&mut a, c, &waiter);
        assert_eq!(rx.try_recv().unwrap().unwrap_err(), EINTR);
        assert_eq!(a.execute(c, Op::Connect("192.0.2.2:8082".parse().unwrap())).unwrap_err(), EALREADY);
        exchange(&mut a, &mut b);
        assert!(b.execute(l, Op::Accept(0)).is_ok() && a.execute(c, Op::Await(EPOLLOUT)).is_ok());
        assert!(a.execute(c, Op::Connect("192.0.2.2:8082".parse().unwrap())).is_ok());
        assert_eq!(a.execute(c, Op::Connect("192.0.2.2:8082".parse().unwrap())).unwrap_err(), EISCONN);
    }

    #[test]
    fn a_send_refused_for_lack_of_room_reports_what_it_has_sent() {
        let (_, mut b, _, servers) = pair(NetProfile::Pipeline, 8);
        let l = listen_at(&mut b, 8081, 1);
        for id in [l, servers[0]] { b.execute(id, Op::Flags(F_SETFL, 0)).unwrap(); }
        let waits: Vec<_> = (0..b.wait_limit()).map(|_| wait(&mut b, l, Op::Accept(0), None)).collect();
        let data = vec![7u8; 1 << 20];
        let send = || Op::Send(vec![(data.as_ptr() as usize, data.len())], 0);
        let sent = wait(&mut b, servers[0], send(), None).try_recv().unwrap().unwrap().value as usize;
        assert!(sent != 0 && sent < data.len());
        assert_eq!(wait(&mut b, servers[0], send(), None).try_recv().unwrap().unwrap_err(), ENOBUFS);
        assert_eq!(wait(&mut b, servers[0], Op::Read(1), None).try_recv().unwrap().unwrap_err(), ENOBUFS);
        assert!(waits.iter().all(|rx| rx.try_recv().is_err()));
    }

    #[test]
    fn listener_query_checks_state_generation_children_clock_and_held_output() {
        let (mut a, addr) = (owner(1, NetProfile::Pipeline, 8), "192.0.2.1:8080".parse().unwrap());
        let fd = new(&mut a, SOCK_NONBLOCK);
        (a.execute(fd, Op::Bind(addr)).unwrap(), assert!(!present(&a, 8080)), a.execute(fd, Op::Listen(4)).unwrap());
        let Handle::Listener(first) = a.sockets[&fd].handle else { panic!() };
        (assert!(present(&a, 8080) && !present(&a, 8081)), a.endpoint.close_listener(first).unwrap(), assert!(a.execute(fd, Op::Get(SOL_SOCKET, SO_ACCEPTCONN)).unwrap().value == 1 && !present(&a, 8080)), a.endpoint.poll_transmit(a.now(), &mut [0; 2048], BUDGET).unwrap());
        let next = a.endpoint.listen(addr, 4).unwrap();
        (assert!(first != next && !present(&a, 8080)), a.set_handle(fd, Handle::Listener(next)), assert!(present(&a, 8080) && a.execute(fd, Op::Close).is_ok() && !present(&a, 8080)));
        let (mut a, mut b, clients, servers) = pair(NetProfile::PipelineGso, 1);
        let l = b.sockets.iter().find_map(|(&id, s)| matches!(s.handle, Handle::Listener(_)).then_some(id)).unwrap();
        (assert!(present(&b, 8080) && b.execute(l, Op::Close).is_ok() && !present(&b, 8080) && b.endpoint.state(cid(&b, servers[0])) == Ok(State::Established)), listen_at(&mut a, 8081, 4), a.execute(clients[0], Op::Write(vec![7; 4380])).unwrap(), a.service_egress().unwrap());
        let held = cid(&a, clients[0]);
        let attempt = a.egress.as_ref().unwrap().attempt(held);
        let before = (mock_io(&a).lock().unwrap().sent.front().unwrap().clone(), a.endpoint.transmit_segmentation(attempt).unwrap(), a.endpoint.next_deadline());
        (a.test_now = Some(a.now() + 123_000), assert!(present(&a, 8081) && a.endpoint.is_output_reserved(held) && a.egress.as_ref().unwrap().attempt(held) == attempt));
        assert_eq!((mock_io(&a).lock().unwrap().sent.front().unwrap().clone(), a.endpoint.transmit_segmentation(attempt).unwrap(), a.endpoint.next_deadline()), before);
    }
}
