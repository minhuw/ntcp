// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;

fn assert_unchanged(
    a: &mut Owner, client: u64, deferred: Option<SocketAddr>, buffers: usize,
    options: &std::collections::HashMap<ConnectionId, (u8, i32, Option<bool>, SocketAddr, crate::runtime::ports::Binding)>, terminal: &[u8],
) {
    let s = &a.sockets[&client];
    assert!(matches!(s.handle, Handle::Fresh) && s.deferred_peer == deferred && (s.zc_next, s.zc_reserved) == (0, 0) && s.completions.is_empty());
    assert_eq!((a.endpoint.buffer_bytes(), tx_info(a, client).as_slice(), so_err(a, client)), (buffers, terminal, 0));
    assert_eq!(&a.connection_options, options);
}

#[test]
fn startup_capacity_is_real_transactional_admission_not_a_handshake_timeout() {
    for v6 in [false, true] {
        for mode in OPENS {
            let (mut a, _b, _, remote) = setup_bounded(v6, mode.warm(), 1);
            let holder = new(&mut a, SOCK_NONBLOCK);
            assert_eq!(a.execute(holder, Op::Connect(SocketAddr::new(remote.ip(), 8090))).unwrap_err(), EINPROGRESS);
            tfo_capture(&mut a);
            let client = socket(&mut a, mode, remote, false);
            let (buffers, options, terminal, deferred) = (a.endpoint.buffer_bytes(), a.connection_options.clone(), tx_info(&mut a, client), a.sockets[&client].deferred_peer);
            assert_eq!(a.execute(client, mode.op(remote)).unwrap_err(), ENOBUFS);
            assert_unchanged(&mut a, client, deferred, buffers, &options, &terminal);
            tfo_no_output(&mut a);
            if mode.warm() { assert!(a.endpoint.can_defer_fast_open(a.now(), a.local, remote).unwrap()); }
            let held = cid(&a, holder);
            a.endpoint.abort(held).unwrap();
            a.events();
            assert_eq!(a.execute(holder, Op::FinishConnect).unwrap_err(), ECONNABORTED);
            tfo_no_output(&mut a);
            assert!(!a.endpoint.connection_exists(held));
            let res = a.execute(client, mode.op(remote));
            if mode.warm() { assert_eq!(res.unwrap().value, 5); } else { assert_eq!(res.unwrap_err(), EINPROGRESS); }
            assert_eq!(segment(&tfo_capture(&mut a)).payload, if mode.warm() { &b"hello"[..] } else { &[][..] });
        }
    }
}

#[test]
fn startup_port_exhaustion_is_transactional_and_never_falls_back() {
    for v6 in [false, true] {
        for mode in OPENS {
            let (mut a, _b, _, remote) = setup(v6, mode.warm());
            let client = new(&mut a, SOCK_NONBLOCK);
            if mode.deferred() { set_opt(&mut a, client, IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1); }
            let backend = a.packets.take();
            let holder = new(&mut a, SOCK_NONBLOCK);
            a.execute(holder, Op::Bind(SocketAddr::new(a.local, 33000))).unwrap();
            a.ephemeral_ports = 33000..=33000;
            let (buffers, options, terminal) = (a.endpoint.buffer_bytes(), a.connection_options.clone(), tx_info(&mut a, client));
            let op = if mode.deferred() { Op::Connect(remote) } else { mode.op(remote) };
            assert_eq!(a.execute(client, op).unwrap_err(), EADDRNOTAVAIL);
            assert!(a.sockets[&client].local.is_none());
            assert_unchanged(&mut a, client, None, buffers, &options, &terminal);
            a.packets = backend;
            tfo_no_output(&mut a);
            if mode.warm() { assert!(a.endpoint.can_defer_fast_open(a.now(), a.local, remote).unwrap()); }
        }
    }
}

#[test]
fn startup_foreign_copy_and_address_rejections_preserve_attempt_ownership() {
    for v6 in [false, true] {
        for mode in OPENS {
            let (mut a, _b, _, remote) = setup(v6, mode.warm());
            let client = new(&mut a, SOCK_NONBLOCK);
            if mode.deferred() { set_opt(&mut a, client, IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1); }
            let (before, buffers, options) = (tx_info(&mut a, client), a.endpoint.buffer_bytes(), a.connection_options.clone());
            let unspec: IpAddr = if v6 { "::" } else { "0.0.0.0" }.parse().unwrap();
            for invalid in [SocketAddr::new(remote.ip(), 0), SocketAddr::new(unspec, 8080)] {
                let op = if mode.connect() || mode.deferred() { Op::Connect(invalid) } else { Op::SendTo(vec![(b"hello".as_ptr() as usize, 5)], MSG_FASTOPEN, Some(invalid), None) };
                assert_eq!(a.execute(client, op).unwrap_err(), EINVAL);
                assert_unchanged(&mut a, client, None, buffers, &options, &before);
                tfo_no_output(&mut a);
            }
            if !mode.connect() {
                if mode.deferred() { a.execute(client, Op::Connect(remote)).unwrap(); }
                let (deferred, options) = (a.sockets[&client].deferred_peer, a.connection_options.clone());
                let flags = if mode.deferred() { 0 } else { MSG_FASTOPEN };
                assert_eq!(a.execute(client, Op::SendTo(vec![(0, 5)], flags, Some(remote), None)).unwrap_err(), EFAULT);
                assert_unchanged(&mut a, client, deferred, buffers, &options, &before);
                tfo_no_output(&mut a);
            }
            if mode.warm() { assert!(a.endpoint.can_defer_fast_open(a.now(), a.local, remote).unwrap()); }
        }
    }
}

#[test]
fn handshake_feedback_rejects_forged_checksums_tuples_and_unsubmitted_sequences() {
    for v6 in [false, true] {
        let (kind, code) = if v6 { (1, 4) } else { (3, 3) };
        for mode in OPENS {
            let (mut a, _b, _, remote) = setup(v6, mode.warm());
            let client = socket(&mut a, mode, remote, false);
            let _ = a.execute(client, mode.op(remote));
            let id = cid(&a, client);
            let (mut pred, _, _, _) = setup(v6, mode.warm());
            let p_client = socket(&mut pred, mode, remote, false);
            let _ = pred.execute(p_client, mode.op(remote));
            let syn = tfo_capture(&mut pred);
            let hard = feedback(&syn, kind, code);
            assert!(!a.endpoint.is_output_reserved(id));
            tfo_deliver(&mut a, hard.clone());
            let info = a.endpoint.transport_info(id).unwrap();
            assert_eq!((a.endpoint.state(id).unwrap(), so_err(&mut a, client), info.retransmitted, info.rto_backoff), (State::SynSent, 0, 0, 0));
            if mode.warm() { assert!(a.endpoint.can_defer_fast_open(a.now(), a.local, remote).unwrap()); }
            let sent = tfo_capture(&mut a);
            assert_eq!(segment(&sent).header.sequence, segment(&syn).header.sequence);
            let before = a.endpoint.transport_info(id).unwrap();
            let ip_len = crate::ip::header_len(a.local);
            for index in [ip_len, ip_len + 4, ip_len + 7] {
                let mut wrong = sent.clone();
                wrong[index] ^= 0x40;
                tfo_deliver(&mut a, feedback(&wrong, kind, code));
                assert_eq!((a.endpoint.transport_info(id).unwrap(), so_err(&mut a, client)), (before, 0));
            }
            let mut corrupt = hard.clone();
            corrupt[if v6 { 42 } else { 22 }] ^= 1;
            assert_eq!(a.execute(0, Op::Inject(corrupt)).unwrap_err(), EINVAL);
            assert_eq!(a.endpoint.transport_info(id).unwrap(), before);
            tfo_deliver(&mut a, hard);
            assert_eq!((a.endpoint.state(id).unwrap(), so_err(&mut a, client)), (State::Closed, EHOSTUNREACH));
        }
    }
}
