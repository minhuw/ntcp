// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;

fn assert_unchanged(a: &mut Owner, c: u64, def: Option<SocketAddr>, bufs: usize, opts: &std::collections::HashMap<ConnectionId, (u8, i32, Option<bool>, SocketAddr, crate::runtime::ports::Binding)>, term: &[u8]) {
    let s = &a.sockets[&c];
    assert!(matches!(s.handle, Handle::Fresh) && s.deferred_peer == def && (s.zc_next, s.zc_reserved) == (0, 0) && s.completions.is_empty() && &a.connection_options == opts && (a.endpoint.buffer_bytes(), tx_info(a, c).as_slice(), so_err(a, c)) == (bufs, term, 0));
}

#[test]
fn startup_capacity_is_real_transactional_admission_not_a_handshake_timeout() {
    for (v6, mode) in [false, true].into_iter().flat_map(|v| OPENS.into_iter().map(move |m| (v, m))) {
        let (mut a, _b, _, remote) = setup_bounded(v6, mode.warm(), 1);
        let holder = new(&mut a, SOCK_NONBLOCK);
        (assert_eq!(a.execute(holder, Op::Connect(SocketAddr::new(remote.ip(), 8090))).unwrap_err(), EINPROGRESS), tfo_capture(&mut a));
        let c = socket(&mut a, mode, remote, false);
        let (bufs, opts, term, def) = (a.endpoint.buffer_bytes(), a.connection_options.clone(), tx_info(&mut a, c), a.sockets[&c].deferred_peer);
        (assert_eq!(a.execute(c, mode.op(remote)).unwrap_err(), ENOBUFS), assert_unchanged(&mut a, c, def, bufs, &opts, &term), tfo_no_output(&mut a));
        if mode.warm() { assert!(a.endpoint.can_defer_fast_open(a.now(), a.local, remote).unwrap()); }
        let held = cid(&a, holder);
        (a.endpoint.abort(held).unwrap(), a.events(), assert_eq!(a.execute(holder, Op::FinishConnect).unwrap_err(), ECONNABORTED), tfo_no_output(&mut a), assert!(!a.endpoint.connection_exists(held)));
        let res = a.execute(c, mode.op(remote));
        if mode.warm() { assert_eq!(res.unwrap().value, 5); } else { assert_eq!(res.unwrap_err(), EINPROGRESS); }
        assert_eq!(segment(&tfo_capture(&mut a)).payload, if mode.warm() { &b"hello"[..] } else { &[][..] });
    }
}

#[test]
fn startup_port_exhaustion_is_transactional_and_never_falls_back() {
    for (v6, mode) in [false, true].into_iter().flat_map(|v| OPENS.into_iter().map(move |m| (v, m))) {
        let (mut a, _b, _, remote) = setup(v6, mode.warm());
        let (c, holder, unspec) = (new(&mut a, SOCK_NONBLOCK), new(&mut a, SOCK_NONBLOCK), if v6 { "::" } else { "0.0.0.0" }.parse::<IpAddr>().unwrap());
        if mode.deferred() { set_opt(&mut a, c, IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1); }
        let (bufs, opts, term) = (a.endpoint.buffer_bytes(), a.connection_options.clone(), tx_info(&mut a, c));
        for invalid in [SocketAddr::new(remote.ip(), 0), SocketAddr::new(unspec, 8080)] {
            let op = if mode.connect() || mode.deferred() { Op::Connect(invalid) } else { Op::SendTo(vec![(b"hello".as_ptr() as usize, 5)], MSG_FASTOPEN, Some(invalid), None) };
            (assert_eq!(a.execute(c, op).unwrap_err(), EINVAL), assert_unchanged(&mut a, c, None, bufs, &opts, &term));
        }
        let backend = a.packets.take();
        (a.execute(holder, Op::Bind(SocketAddr::new(a.local, 33000))).unwrap(), a.ephemeral_ports = 33000..=33000);
        let op = if mode.deferred() { Op::Connect(remote) } else { mode.op(remote) };
        (assert!(a.execute(c, op).unwrap_err() == EADDRNOTAVAIL && a.sockets[&c].local.is_none()), assert_unchanged(&mut a, c, None, bufs, &opts, &term), a.packets = backend, tfo_no_output(&mut a));
        if mode.warm() { assert!(a.endpoint.can_defer_fast_open(a.now(), a.local, remote).unwrap()); }
    }
}

#[test]
fn handshake_feedback_rejects_forged_checksums_tuples_and_unsubmitted_sequences() {
    for (v6, mode) in [false, true].into_iter().flat_map(|v| OPENS.into_iter().map(move |m| (v, m))) {
        let (kind, code) = if v6 { (1, 4) } else { (3, 3) };
        let ((mut a, _, _, remote), (mut pred, _, _, _)) = (setup(v6, mode.warm()), setup(v6, mode.warm()));
        let (c, pc) = (socket(&mut a, mode, remote, false), socket(&mut pred, mode, remote, false));
        let (_, _) = (a.execute(c, mode.op(remote)), pred.execute(pc, mode.op(remote)));
        let (id, syn) = (cid(&a, c), tfo_capture(&mut pred));
        let hard = feedback(&syn, kind, code);
        (assert!(!a.endpoint.is_output_reserved(id)), tfo_deliver(&mut a, hard.clone()));
        let info = a.endpoint.transport_info(id).unwrap();
        assert_eq!((a.endpoint.state(id).unwrap(), so_err(&mut a, c), info.retransmitted, info.rto_backoff), (State::SynSent, 0, 0, 0));
        if mode.warm() { assert!(a.endpoint.can_defer_fast_open(a.now(), a.local, remote).unwrap()); }
        let sent = tfo_capture(&mut a);
        let (before, ip_len) = (a.endpoint.transport_info(id).unwrap(), crate::ip::header_len(a.local));
        assert_eq!(segment(&sent).header.sequence, segment(&syn).header.sequence);
        for index in [ip_len, ip_len + 4, ip_len + 7] {
            let mut wrong = sent.clone();
            (wrong[index] ^= 0x40, tfo_deliver(&mut a, feedback(&wrong, kind, code)), assert_eq!((a.endpoint.transport_info(id).unwrap(), so_err(&mut a, c)), (before, 0)));
        }
        let mut corrupt = hard.clone();
        corrupt[if v6 { 42 } else { 22 }] ^= 1;
        (assert_eq!((a.execute(0, Op::Inject(corrupt)).unwrap_err(), a.endpoint.transport_info(id).unwrap()), (EINVAL, before)), tfo_deliver(&mut a, hard), assert_eq!((a.endpoint.state(id).unwrap(), so_err(&mut a, c)), (State::Closed, EHOSTUNREACH)));
    }
}
