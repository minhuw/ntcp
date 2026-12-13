// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
// TCP Fast Open client and listener socket behavior over bounded in-memory
// PacketIo and production Egress. The tfo_* helpers are shared across packet suites.
use super::memory::tests::{cid, exchange, owner, receive, segment};
use super::tests::new;
use super::*;
use crate::packet_profile::Profile;

#[path = "runtime_handshake_early_tests.rs"]
mod handshake_early;

fn remote() -> SocketAddr { "192.0.2.2:8080".parse().unwrap() }
fn set(o: &mut Owner, id: u64, l: i32, opt: i32, v: i32) { o.execute(id, Op::Set(l, opt, v)).unwrap(); }
fn get(o: &mut Owner, id: u64, l: i32, opt: i32) -> i32 { o.execute(id, Op::Get(l, opt)).unwrap().value }
fn accept(o: &mut Owner, l: u64) -> u64 { o.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64 }
fn read_bytes(o: &mut Owner, id: u64, n: usize) -> Vec<u8> { o.execute(id, Op::Read(n)).unwrap().bytes }
fn accept_read(o: &mut Owner, l: u64, n: usize) -> Vec<u8> { let s = accept(o, l); read_bytes(o, s, n) }
fn send_buf(b: &[u8], f: i32) -> Op { Op::Send(vec![(b.as_ptr() as usize, b.len())], f) }
fn tfo_send(b: &[u8], f: i32) -> Op { Op::SendTo(vec![(b.as_ptr() as usize, b.len())], f, Some(remote()), None) }
fn wait_req(id: u64, op: Op) -> (Request, Receiver<Result<Reply>>) { let (reply, rx) = mpsc::sync_channel(1); (Request { id, op: Op::Wait(Box::new(op), None), reply, deadline: None, send: None, closing: None }, rx) }
fn drain_egress(a: &mut Owner) { a.service_egress().unwrap(); while a.execute(0, Op::Capture(65535)).is_ok() {} }
fn defer_connect(a: &mut Owner, id: u64) { set(a, id, IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1); assert_eq!(a.execute(id, Op::Connect(remote())).unwrap().value, 0); }
fn tfo_listener_at(b: &mut Owner, addr: SocketAddr, backlog: i32) -> u64 { let l = new(b, SOCK_NONBLOCK); (set(b, l, IPPROTO_TCP, TCP_FASTOPEN, 4), b.execute(l, Op::Bind(addr)).unwrap(), b.execute(l, Op::Listen(backlog)).unwrap()); l }
fn warm_cookie(a: &mut Owner, b: &mut Owner, l: u64, iw10: bool) {
    let c = new(a, SOCK_NONBLOCK);
    (set(a, c, IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1), assert_eq!(a.execute(c, Op::Connect(remote())).unwrap_err(), EINPROGRESS), exchange(a, b));
    let s = accept(b, l);
    if iw10 { for (ep, id) in [(&a.endpoint, cid(a, c)), (&b.endpoint, cid(b, s))] { let i = ep.transport_info(id).unwrap(); assert_eq!(i.cwnd, 10 * i.mss); } }
    (a.execute(c, Op::Close).unwrap(), b.execute(s, Op::Close).unwrap(), exchange(a, b), assert!(!a.sockets.contains_key(&c)));
}
fn tfo_setup(warm: bool) -> (Owner, Owner, u64) { tfo_setup_profile(warm, false, 4, Profile::Pipeline) }
fn tfo_setup_profile(warm: bool, linux: bool, backlog: i32, profile: Profile) -> (Owner, Owner, u64) {
    let (mut a, mut b) = (owner(1, profile, 8), owner(2, profile, 8));
    let l = tfo_listener_at(&mut b, remote(), backlog);
    #[cfg(feature = "tfo-linux-cookie")]
    if linux { crate::runtime::cookie_policy_tests::configure_key(&mut b, 7, Default::default()); b.execute(l, Op::SetFastOpenKey(LinuxSipHash24Key::new([7; 16]))).unwrap(); }
    let _ = linux;
    if warm { warm_cookie(&mut a, &mut b, l, matches!(profile, Profile::Upstream(_))); assert!(a.endpoint.has_fast_open_cookie(a.now(), a.local, b.local).unwrap()); }
    (a, b, l)
}
pub(super) fn tfo_capture(a: &mut Owner) -> Vec<u8> { a.service_egress().unwrap(); a.execute(0, Op::Capture(65535)).unwrap().bytes }
pub(super) fn tfo_deliver(b: &mut Owner, bytes: Vec<u8>) { b.execute(0, Op::Inject(bytes)).unwrap(); receive(b); }
pub(super) fn tfo_no_output(a: &mut Owner) { a.service_egress().unwrap(); assert_eq!(a.execute(0, Op::Capture(65535)).unwrap_err(), EAGAIN); }
fn pump_until_read(a: &mut Owner, b: &mut Owner, srv: u64, out: &mut Vec<u8>, target: usize, end_us: u64) {
    for now in (11000..end_us).step_by(10000) {
        (a.test_now, b.test_now) = (Some(now), Some(now));
        (a.endpoint.on_timeout(now, 64).unwrap(), b.endpoint.on_timeout(now, 64).unwrap(), exchange(a, b));
        if let Ok(r) = b.execute(srv, Op::Read(65535)) { out.extend(r.bytes); }
        if out.len() == target { break; }
    }
}
fn tfo_early_terminal_input(b: &mut Owner, syn: &[u8], flags: u8) {
    let ((ip, init), mut buf) = ((ntcp_ip::parse(syn, false).unwrap().ip, segment(syn)), [0; 128]);
    let n = ntcp::wire::encode(ip, ntcp::wire::Header { sequence: init.header.sequence.wrapping_add(1 + init.payload.len() as u32), flags, ..init.header }, &[], &[], &mut buf).unwrap();
    (b.input(b.now(), ip, 0, &buf[..n]).unwrap(), b.events());
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//= reason=Authorized passive children and explicitly selected active receive contexts select Rfc5681 before controller construction and negotiated effective-MSS recalculation, independently of ordinary IW10 and growth/recovery selection. Controller, public Endpoint and native Egress tests assert piecewise boundaries, physical output limits, authorization, transactional output and complete streams.
//# If the FastOpened flag is set, the server MUST follow [RFC5681] (based on [RFC3390]) to set the initial congestion window for sending more data packets.
#[test]
fn native_upstream_early_rfc5681_and_complete_bidirectional_streams() {
    for (reno, no_gso) in [(false, false), (true, true)] {
        let profile = Profile::Upstream(crate::packet_profile::UpstreamOptions { early_response: true, receive64k: true, immediate_ack: true, reno, no_gso, ..Default::default() });
        let cfg = crate::packet_profile::config(profile);
        assert!(cfg.connection.initial_window == ntcp::InitialWindow::Iw10 && cfg.connection.fast_open_early_response);
        let (mut a, mut b, l) = tfo_setup_profile(true, false, 4, profile);
        let c = new(&mut a, SOCK_NONBLOCK);
        (set(&mut a, c, IPPROTO_TCP, TCP_NODELAY, 1), assert_eq!(a.execute(c, tfo_send(b"request", MSG_FASTOPEN)).unwrap().value, 7));
        let syn = tfo_capture(&mut a);
        (assert_eq!(segment(&syn).payload, b"request"), tfo_deliver(&mut b, syn));
        let (s, response) = (accept(&mut b, l), (0..20000).map(|n| (n % 251) as u8).collect::<Vec<_>>());
        assert_eq!((read_bytes(&mut b, s, 7).as_slice(), b.execute(s, send_buf(&response, 0)).unwrap().value as usize), (&b"request"[..], response.len()));
        let synack = tfo_capture(&mut b);
        (assert!(segment(&synack).header.flags & ntcp::wire::SYN != 0 && segment(&synack).payload.is_empty()), tfo_deliver(&mut a, synack));
        let sinfo = b.endpoint.transport_info(cid(&b, s)).unwrap();
        assert_eq!((sinfo.mss, sinfo.cwnd, a.endpoint.transport_info(cid(&a, c)).unwrap().cwnd), (1448, 4344, 14480));
        let mut received = Vec::new();
        for _ in 0..3 { let pkt = tfo_capture(&mut b); assert_eq!(segment(&pkt).payload.len(), 1448); tfo_deliver(&mut a, pkt); received.extend(read_bytes(&mut a, c, 65535)); }
        (tfo_no_output(&mut b), assert_eq!((received.as_slice(), b.endpoint.state(cid(&b, s))), (&response[..4344], Ok(State::SynReceived))));
        (tfo_deliver(&mut b, tfo_capture(&mut a)), assert_eq!(b.endpoint.state(cid(&b, s)), Ok(State::Established)), exchange(&mut a, &mut b));
        received.extend(read_bytes(&mut a, c, 65535));
        assert_eq!(received, response);
        let (stream, mut pkts, mut bytes, mut client_stream) = (vec![81; 12000], Vec::new(), 0, Vec::new());
        a.execute(c, send_buf(&stream, 0)).unwrap();
        for _ in 0..16 {
            a.service_egress().unwrap();
            while let Ok(pkt) = a.execute(0, Op::Capture(65535)) { let len = segment(&pkt.bytes).payload.len(); assert!(len <= 1448); bytes += len; pkts.push(pkt.bytes); }
            if bytes == stream.len() { break; }
        }
        assert!(bytes > 4344 && bytes <= 14480 && bytes <= stream.len());
        for pkt in pkts { tfo_deliver(&mut b, pkt); }
        pump_until_read(&mut a, &mut b, s, &mut client_stream, stream.len(), 900_000);
        assert!(client_stream == stream && a.execute(c, Op::Read(1)).unwrap_err() == EAGAIN && b.execute(s, Op::Read(1)).unwrap_err() == EAGAIN && a.execute(c, Op::Ready).unwrap().value & EPOLLOUT != 0 && get(&mut a, c, SOL_SOCKET, SO_ERROR) == 0);
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-3
//= type=test
//= reason=Small rejected/partial SYN payloads are repaired in the first ACK. public_first_ack_capacity_conflicts_and_receiver_driven_completion validates 400 SYN bytes against newly learned MSS64/cwnd256, a 32-byte offered window, partial acceptance128 with zero window, and an IPv4 effective path MSS28/cwnd112; first ACK payloads are 64/32/0/28 and real receiver ACK/window progress completes each stream once. Native PacketIo/Egress independently emits 88 bytes first and 352 before ACK for 400 rejected SYN bytes with MSS88. Existing wrap/scalar/reserved evidence remains. Literal all-data-in-first-ACK wording remains TODO pending explicit AC27/T23 user disposition; no interpretation or standards deviation is approved.
//# 4. The client sends an ACK acknowledging the SYN and the server data. If the client's data is not acknowledged, the client retransmits the data in the ACK packet.
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//= reason=Small rejected/partial SYN payloads are repaired in the first ACK. public_first_ack_capacity_conflicts_and_receiver_driven_completion validates 400 SYN bytes against newly learned MSS64/cwnd256, a 32-byte offered window, partial acceptance128 with zero window, and an IPv4 effective path MSS28/cwnd112; first ACK payloads are 64/32/0/28 and real receiver ACK/window progress completes each stream once. Native PacketIo/Egress independently emits 88 bytes first and 352 before ACK for 400 rejected SYN bytes with MSS88. Existing wrap/scalar/reserved evidence remains. Literal all-data-in-first-ACK wording remains TODO pending explicit AC27/T23 user disposition; no interpretation or standards deviation is approved.
//# The client SHOULD retransmit any unacknowledged data in the first ACK packet in step 2.
#[test]
fn native_rejected_syn_repair_uses_first_ack_and_negotiated_capacity() {
    let (mut a, mut b, l) = tfo_setup(true);
    (set(&mut b, l, IPPROTO_TCP, TCP_MAXSEG, 88), b.endpoint.set_fast_open_hmac_key([93; 32]));
    let (c, data) = (new(&mut a, SOCK_NONBLOCK), (0..400).map(|n| (n % 251) as u8).collect::<Vec<_>>());
    assert_eq!(a.execute(c, tfo_send(&data, MSG_FASTOPEN)).unwrap().value, 400);
    let syn = tfo_capture(&mut a);
    let iss = segment(&syn).header.sequence;
    (assert_eq!(segment(&syn).payload, data), tfo_deliver(&mut b, syn.clone()));
    let synack = tfo_capture(&mut b);
    assert!(segment(&synack).options.mss == Some(88) && segment(&synack).header.acknowledgment == iss.wrapping_add(1) && segment(&synack).header.window >= 400);
    tfo_deliver(&mut a, synack);
    let info = a.endpoint.transport_info(cid(&a, c)).unwrap();
    assert_eq!((info.mss, info.cwnd), (88, 352));
    let repairs: Vec<_> = [0, 88, 176, 264].into_iter().map(|off| { let r = tfo_capture(&mut a); let p = segment(&r); assert_eq!((p.header.flags & (ntcp::wire::SYN | ntcp::wire::ACK), p.header.sequence, p.payload), (ntcp::wire::ACK, iss.wrapping_add(1 + off), &data[off as usize..off as usize + 88])); r }).collect();
    tfo_no_output(&mut a);
    for pkt in &repairs { tfo_deliver(&mut b, pkt.clone()); }
    let s = accept(&mut b, l);
    let mut received = read_bytes(&mut b, s, 65535);
    assert_eq!(received, data[..352]);
    (pump_until_read(&mut a, &mut b, s, &mut received, data.len(), 500_000), assert_eq!(received, data));
    (tfo_deliver(&mut b, syn), tfo_deliver(&mut b, repairs[0].clone()), assert_eq!(b.execute(s, Op::Read(1)).unwrap_err(), EAGAIN));
}

//= https://www.rfc-editor.org/rfc/rfc7413#appendix-A.2
//= type=test
//# The option enables Fast Open on the listener socket. The option value specifies the PendingFastOpenRequests threshold, i.e., the maximum length of pending SYNs with data payload. Once enabled, the TCP implementation will respond with TFO cookies per request.
#[test]
fn native_fast_open_exact_pending_threshold_cookie_responses_and_recovery() {
    let send_early = |a: &mut Owner, b: &mut Owner| {
        let c = new(a, SOCK_NONBLOCK);
        (set(a, c, SOL_SOCKET, SO_SNDBUF, 4096), set(a, c, SOL_SOCKET, SO_RCVBUF, 4096), assert_eq!(a.execute(c, tfo_send(b"early", MSG_FASTOPEN)).unwrap().value, 5));
        let syn = tfo_capture(a);
        tfo_deliver(b, syn.clone());
        (syn, tfo_capture(b))
    };
    for linux in [false, #[cfg(feature = "tfo-linux-cookie")] true] {
        let (mut a, mut b, l) = tfo_setup_profile(true, linux, 16, Profile::Pipeline);
        for (lvl, opt, val) in [(SOL_SOCKET, SO_SNDBUF, 4096), (SOL_SOCKET, SO_RCVBUF, 4096), (IPPROTO_TCP, TCP_FASTOPEN, 2)] { set(&mut b, l, lvl, opt, val); }
        assert_eq!(get(&mut b, l, IPPROTO_TCP, TCP_FASTOPEN), 2);
        let mut pending = Vec::new();
        for i in 0..3 {
            let (syn, sa) = send_early(&mut a, &mut b);
            assert_eq!((segment(&sa).header.acknowledgment, segment(&sa).options.fast_open), (segment(&syn).header.sequence.wrapping_add(if i < 2 { 6 } else { 1 }), if linux { None } else { segment(&syn).options.fast_open }));
            if i < 2 { let s = accept(&mut b, l); assert_eq!((read_bytes(&mut b, s, 5).as_slice(), b.endpoint.state(cid(&b, s))), (&b"early"[..], Ok(State::SynReceived))); pending.push((s, syn, sa)); }
            else { assert_eq!(b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap_err(), EAGAIN); }
        }
        let mut cold = owner(1, Profile::Pipeline, 8);
        let c = new(&mut cold, SOCK_NONBLOCK);
        (cold.execute(c, Op::Bind("192.0.2.1:49000".parse().unwrap())).unwrap(), assert_eq!(cold.execute(c, tfo_send(b"cold", MSG_FASTOPEN)).unwrap_err(), EINPROGRESS));
        let syn = tfo_capture(&mut cold);
        (assert!(segment(&syn).options.fast_open.unwrap().as_bytes().is_empty()), tfo_deliver(&mut b, syn.clone()));
        let rep = tfo_capture(&mut b);
        assert!(!segment(&rep).options.fast_open.unwrap().as_bytes().is_empty() && segment(&rep).header.acknowledgment == segment(&syn).header.sequence.wrapping_add(1));
        (tfo_deliver(&mut a, pending[0].2.clone()), tfo_deliver(&mut b, tfo_capture(&mut a)), assert_eq!(b.endpoint.state(cid(&b, pending[0].0)), Ok(State::Established)));
        let (syn, rep) = send_early(&mut a, &mut b);
        assert_eq!((segment(&rep).header.acknowledgment, accept_read(&mut b, l, 5).as_slice()), (segment(&syn).header.sequence.wrapping_add(6), &b"early"[..]));
        tfo_early_terminal_input(&mut b, &pending[1].1, ntcp::wire::RST);
        let (syn, rep) = send_early(&mut a, &mut b);
        (assert_eq!((segment(&rep).header.acknowledgment, b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap_err()), (segment(&syn).header.sequence.wrapping_add(1), EAGAIN)), set(&mut b, l, IPPROTO_TCP, TCP_FASTOPEN, 3));
        let (syn, rep) = send_early(&mut a, &mut b);
        (assert!(segment(&rep).header.acknowledgment == segment(&syn).header.sequence.wrapping_add(6) && b.execute(l, Op::Accept(SOCK_NONBLOCK)).is_ok()), set(&mut b, l, IPPROTO_TCP, TCP_FASTOPEN, 0));
        let (syn, rep) = send_early(&mut a, &mut b);
        assert!(segment(&rep).header.acknowledgment == segment(&syn).header.sequence.wrapping_add(1) && segment(&rep).options.fast_open.is_none() && b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap_err() == EAGAIN && b.endpoint.buffer_bytes() <= 32 * 1024 * 1024);
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#appendix-A.1
//= type=test
//# For a non-blocking socket, it returns the number of bytes buffered and sent in the SYN packet.
//= https://www.rfc-editor.org/rfc/rfc7413#appendix-A.2
//= type=test
//# The application only needs to enable the reception of Fast Open requests via a new TCP_FASTOPEN
//# setsockopt() socket option before listen().
//= https://www.rfc-editor.org/rfc/rfc7413#appendix-A.2
//= type=test
//# Traditionally, accept() returns only after a socket is connected. But, for a Fast Open connection,
//# accept() returns upon receiving a SYN with a valid Fast Open cookie and data, and the data is
//# available to be read through, e.g., recvmsg(), read().
#[test]
fn fast_open_deferred_fault_retry_partial_and_server_early_response_barrier() {
    let (mut a, mut b, l) = tfo_setup(true);
    let c = new(&mut a, SOCK_NONBLOCK);
    for opt in [TCP_FASTOPEN, TCP_FASTOPEN_CONNECT, TCP_NODELAY] { set(&mut a, c, IPPROTO_TCP, opt, 1); }
    (set(&mut a, c, SOL_SOCKET, SO_SNDBUF, 2304), set(&mut a, c, SOL_SOCKET, SO_RCVBUF, 4096));
    assert!(a.execute(c, Op::Connect(remote())).unwrap().value == 0 && a.execute(c, Op::Name(true)).unwrap().addr == Some(remote()) && a.execute(c, Op::Ready).unwrap().value & EPOLLOUT != 0);
    assert_eq!((a.execute(c, Op::Read(1)).unwrap_err(), a.execute(c, Op::Connect(remote())).unwrap_err(), a.execute(c, Op::Set(IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 0)).unwrap_err()), (EAGAIN, EISCONN, EINVAL));
    let (local, bytes) = (a.sockets[&c].local, vec![42; 4000]);
    (tfo_no_output(&mut a), assert_eq!(a.execute(c, Op::Send(vec![(bytes.as_ptr() as usize, 4), (1, 100)], 0)).unwrap_err(), EFAULT));
    assert!(matches!(a.sockets[&c].handle, Handle::Fresh) && a.sockets[&c].deferred_peer == Some(remote()) && a.sockets[&c].local == local);
    tfo_no_output(&mut a);
    let (n, conn) = (a.execute(c, send_buf(&bytes, 0)).unwrap().value as usize, cid(&a, c));
    let syn = tfo_capture(&mut a);
    assert!(n > 0 && n < bytes.len() && (a.endpoint.buffer_capacities(conn).unwrap(), a.endpoint.transport_info(conn).unwrap().send_used) == ((4608, 4096), n) && segment(&syn).header.flags & ntcp::wire::SYN != 0 && !segment(&syn).options.fast_open.unwrap().as_bytes().is_empty() && segment(&syn).payload == &bytes[..n] && a.execute(c, tfo_send(b"again", MSG_FASTOPEN)).unwrap_err() == EALREADY);
    tfo_deliver(&mut b, syn);
    let s = accept(&mut b, l);
    assert!(b.endpoint.state(cid(&b, s)) == Ok(State::SynReceived) && read_bytes(&mut b, s, BYTES) == bytes[..n] && b.execute(s, Op::Ready).unwrap().value & EPOLLOUT != 0 && b.execute(s, send_buf(b"reply", 0)).unwrap().value == 5);
    let sa = tfo_capture(&mut b);
    assert!(segment(&sa).header.flags & (ntcp::wire::SYN | ntcp::wire::ACK) == (ntcp::wire::SYN | ntcp::wire::ACK) && segment(&sa).payload.is_empty());
    (tfo_no_output(&mut b), tfo_deliver(&mut a, sa));
    let ack = tfo_capture(&mut a);
    (assert_eq!(segment(&ack).header.flags & ntcp::wire::SYN, 0), tfo_no_output(&mut b), tfo_deliver(&mut b, ack), exchange(&mut a, &mut b));
    assert_eq!((read_bytes(&mut a, c, 5).as_slice(), a.execute(c, send_buf(&bytes[n..], MSG_FASTOPEN)).unwrap().value as usize, a.execute(c, tfo_send(b"again", MSG_FASTOPEN)).unwrap_err()), (&b"reply"[..], bytes.len() - n, EISCONN));
    (exchange(&mut a, &mut b), assert_eq!(read_bytes(&mut b, s, BYTES), bytes[n..]));
}

//= https://www.rfc-editor.org/rfc/rfc7413#appendix-A.1
//= type=test
//# If the cookie is not available locally, it returns -1 with errno EINPROGRESS, and sends a SYN with a
//# TFO cookie request automatically. The caller needs to write the data again when the socket is
//# connected.
#[test]
fn fast_open_miss_nonblocking_and_dontwait_retries_do_not_accept_payload() {
    for flags in [0, MSG_DONTWAIT] {
        let (mut a, mut b, l) = tfo_setup(false);
        let c = new(&mut a, if flags == 0 { SOCK_NONBLOCK } else { 0 });
        (set(&mut a, c, IPPROTO_TCP, TCP_NODELAY, 1), assert_eq!(a.execute(c, Op::SendTo(vec![(1, 9)], MSG_FASTOPEN | flags, Some(remote()), None)).unwrap_err(), EFAULT), tfo_no_output(&mut a), assert_eq!(a.execute(c, tfo_send(b"hello", MSG_FASTOPEN | flags)).unwrap_err(), EINPROGRESS));
        let syn = tfo_capture(&mut a);
        assert!(a.endpoint.transport_info(cid(&a, c)).unwrap().send_used == 0 && segment(&syn).payload.is_empty() && segment(&syn).options.fast_open.unwrap().as_bytes().is_empty());
        (tfo_deliver(&mut b, syn), exchange(&mut a, &mut b));
        let s = accept(&mut b, l);
        (assert_eq!((b.execute(s, Op::Read(9)).unwrap_err(), a.execute(c, tfo_send(b"hello", flags)).unwrap().value), (EAGAIN, 5)), exchange(&mut a, &mut b));
        assert_eq!((read_bytes(&mut b, s, 9).as_slice(), a.execute(c, tfo_send(b"again", flags | MSG_FASTOPEN)).unwrap().value, a.execute(c, tfo_send(b"done", MSG_FASTOPEN)).unwrap_err()), (&b"hello"[..], 5, EISCONN));
        (exchange(&mut a, &mut b), assert_eq!(read_bytes(&mut b, s, 9), b"again"));
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#appendix-A.1
//= type=test
//# MSG_FASTOPEN marks the attempt to send data in the SYN like a combination of connect() and sendto(),
//# by performing an implicit connect() operation.
//= https://www.rfc-editor.org/rfc/rfc7413#appendix-A.1
//= type=test
//# It blocks until the handshake has completed and the data is buffered.
#[test]
fn fast_open_blocking_hit_and_miss_wait_handshake_and_complete_iovecs() {
    for (warm, deferred, first_len) in [(false, false, 900), (true, false, 900), (true, true, 900), (false, false, 2000), (true, false, 2000), (true, true, 2000)] {
        let (mut a, mut b, l) = tfo_setup(warm);
        let c = new(&mut a, 0);
        set(&mut a, c, IPPROTO_TCP, TCP_NODELAY, 1);
        if deferred { defer_connect(&mut a, c); }
        let (first, second) = (vec![1; first_len], vec![2; 1000]);
        let (mut req, rx) = wait_req(c, Op::SendTo(vec![(0, 0), (first.as_ptr() as usize, first_len), (second.as_ptr() as usize, 1000)], if deferred { 0 } else { MSG_FASTOPEN }, Some(remote()), None));
        assert!(!a.service(&mut req) && rx.try_recv().is_err() && !a.service(&mut req));
        let (syn, all) = (tfo_capture(&mut a), [first.as_slice(), second.as_slice()].concat());
        let p = segment(&syn);
        assert!(p.header.flags & ntcp::wire::SYN != 0 && if warm { !p.payload.is_empty() && p.payload == &all[..p.payload.len()] && !p.options.fast_open.unwrap().as_bytes().is_empty() } else { p.payload.is_empty() && p.options.fast_open.unwrap().as_bytes().is_empty() });
        (tfo_deliver(&mut b, syn), exchange(&mut a, &mut b));
        assert!(a.service(&mut req) && rx.recv().unwrap().unwrap().value as usize == first_len + 1000 && a.execute(c, tfo_send(b"done", MSG_FASTOPEN)).unwrap_err() == EISCONN);
        (exchange(&mut a, &mut b), assert_eq!(accept_read(&mut b, l, BYTES), all));
    }
}

#[test]
fn fast_open_options_mss_blocking_and_close_barrier() {
    let mut a = owner(1, Profile::Pipeline, 8);
    let (id, plain) = (new(&mut a, SOCK_NONBLOCK), new(&mut a, SOCK_NONBLOCK));
    for opt in [TCP_FASTOPEN, TCP_FASTOPEN_CONNECT] { assert_eq!((get(&mut a, id, IPPROTO_TCP, opt), a.execute(id, Op::Set(IPPROTO_TCP, opt, -1)).unwrap_err()), (0, EINVAL)); set(&mut a, id, IPPROTO_TCP, opt, 1); assert_eq!(get(&mut a, id, IPPROTO_TCP, opt), 1); set(&mut a, id, IPPROTO_TCP, opt, 0); }
    assert_eq!(a.execute(id, Op::Set(IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 2)).unwrap_err(), EINVAL);
    (a.execute(id, Op::Listen(2)).unwrap(), set(&mut a, id, IPPROTO_TCP, TCP_FASTOPEN, 3));
    assert_eq!((get(&mut a, id, IPPROTO_TCP, TCP_FASTOPEN), a.execute(id, Op::Set(IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1)).unwrap_err(), a.execute(plain, Op::Connect(remote())).unwrap_err()), (3, EINVAL, EINPROGRESS));
    assert!(segment(&tfo_capture(&mut a)).options.fast_open.is_none() && a.execute(plain, Op::Set(IPPROTO_TCP, TCP_FASTOPEN, 1)).unwrap_err() == EINVAL);

    let (mut a, _, _) = tfo_setup(true);
    let c = new(&mut a, SOCK_NONBLOCK);
    (defer_connect(&mut a, c), set(&mut a, c, SOL_SOCKET, 37, (crate::timestamping::TX_SOFTWARE | crate::timestamping::SOFTWARE) as i32));
    assert_eq!((a.execute(c, tfo_send(b"hello", 0)).unwrap_err(), a.execute(c, Op::Transfer { source: -1, staging: [-1; 2], offset: None, count: 1, flags: 0 }).unwrap_err()), (EOPNOTSUPP, EOPNOTSUPP));
    (a.execute(c, Op::Close).unwrap(), tfo_no_output(&mut a));
    let c = new(&mut a, SOCK_NONBLOCK);
    assert_eq!((a.execute(c, Op::Send(vec![(0, 0)], MSG_FASTOPEN)).unwrap_err(), a.execute(c, tfo_send(&[], MSG_FASTOPEN)).unwrap_err()), (EINVAL, EINPROGRESS));
    (assert!(segment(&tfo_capture(&mut a)).payload.is_empty()), a.socket_policy.notsent_lowat = 0);
    let c = new(&mut a, SOCK_NONBLOCK);
    (assert!(a.execute(c, Op::SendTo(vec![(0, 100)], MSG_FASTOPEN, Some(remote()), None)).unwrap_err() == EAGAIN && matches!(a.sockets[&c].handle, Handle::Fresh)), tfo_no_output(&mut a));

    let data: Vec<u8> = (0..2000).map(|n| (n % 251) as u8).collect();
    for deferred in [false, true] {
        let (mut a, mut b, l) = tfo_setup(true);
        let c = new(&mut a, 0);
        (set(&mut a, c, IPPROTO_TCP, TCP_MAXSEG, 1040), set(&mut a, c, IPPROTO_TCP, TCP_NODELAY, 1));
        if deferred { defer_connect(&mut a, c); }
        let (mut req, rx) = wait_req(c, tfo_send(&data, if deferred { 0 } else { MSG_FASTOPEN }));
        assert!(!a.service(&mut req) && req.send.as_ref().unwrap().accepted == 1000);
        let syn = tfo_capture(&mut a);
        (assert_eq!((segment(&syn).options.mss, segment(&syn).payload), (Some(1040), &data[..1000])), tfo_deliver(&mut b, syn), exchange(&mut a, &mut b), assert!(a.service(&mut req) && rx.recv().unwrap().unwrap().value == 2000), exchange(&mut a, &mut b), assert_eq!(accept_read(&mut b, l, BYTES), data));
    }
    for disabled in [false, true] {
        let (_, profile) = crate::packet_profile::profile("upstream,local=192.0.2.2,tfo-listen,budget224m,prealloc3").unwrap();
        let (mut b, mut a) = (owner(2, profile, 32), owner(1, Profile::Pipeline, 32));
        let l = new(&mut b, SOCK_NONBLOCK);
        assert_eq!(get(&mut b, l, IPPROTO_TCP, TCP_FASTOPEN), 128);
        if disabled { set(&mut b, l, IPPROTO_TCP, TCP_FASTOPEN, 0); }
        (b.execute(l, Op::Bind(remote())).unwrap(), b.execute(l, Op::Listen(4)).unwrap(), warm_cookie(&mut a, &mut b, l, false));
        let c = new(&mut a, SOCK_NONBLOCK);
        assert_eq!(a.execute(c, tfo_send(&[42; 10], MSG_FASTOPEN)).is_ok(), !disabled);
        let syn = tfo_capture(&mut a);
        (assert_eq!(segment(&syn).payload.len(), if disabled { 0 } else { 10 }), tfo_deliver(&mut b, syn));
        let res = b.execute(l, Op::Accept(SOCK_NONBLOCK));
        if disabled { assert_eq!(res.unwrap_err(), EAGAIN); } else { assert_eq!(read_bytes(&mut b, res.unwrap().value as u64, 10), [42; 10]); }
    }
    for (deferred, peer_fin) in [(false, false), (false, true), (true, true)] {
        let (mut a, mut b, l) = tfo_setup(true);
        let c = new(&mut a, 0);
        if deferred { defer_connect(&mut a, c); }
        let bytes = vec![42; if peer_fin { 2 } else { 2 * BYTES }];
        let (mut req, rx) = wait_req(c, tfo_send(&bytes, if deferred { 0 } else { MSG_FASTOPEN }));
        (assert!(!a.service(&mut req)), exchange(&mut a, &mut b));
        let s = accept(&mut b, l);
        if peer_fin {
            (b.execute(s, Op::Shutdown(SHUT_WR)).unwrap(), exchange(&mut a, &mut b));
            assert!(a.endpoint.state(cid(&a, c)) == Ok(State::CloseWait) && a.service(&mut req) && rx.try_recv().unwrap().unwrap().value == 2 && a.execute(c, tfo_send(b"still writable", 0)).unwrap().value == 14);
            (a.execute(c, Op::Shutdown(SHUT_WR)).unwrap(), assert_eq!(a.execute(c, tfo_send(b"closed", 0)).unwrap_err(), EPIPE));
        } else {
            assert!(!a.service(&mut req));
            let acc = req.send.as_ref().unwrap().accepted;
            (assert!(acc > 2 && acc < bytes.len()), b.endpoint.abort(cid(&b, s)).unwrap(), tfo_deliver(&mut a, tfo_capture(&mut b)), assert!(a.service(&mut req) && rx.try_recv().unwrap().unwrap().value as usize == acc));
        }
    }
    let (mut a, _, _) = tfo_setup(true);
    for _ in 0..8 { assert_eq!(a.packets.as_mut().unwrap().transmit(&[0]).unwrap(), TxOutcome::Submitted); }
    let (c, (reply, rx)) = (new(&mut a, SOCK_NONBLOCK), mpsc::sync_channel(1));
    (assert_eq!(a.execute(c, tfo_send(b"held", MSG_FASTOPEN)).unwrap().value, 4), a.service_egress().unwrap(), assert!(a.endpoint.is_output_reserved(cid(&a, c))));
    let mut req = Request { id: c, op: Op::Close, reply, deadline: None, send: None, closing: None };
    assert!(!a.service(&mut req) && a.sockets.contains_key(&c) && rx.try_recv().is_err());
    for _ in 0..8 { assert_eq!(a.execute(0, Op::Capture(65535)).unwrap().bytes, [0]); }
    (a.test_now = Some(a.now() + 1000), assert_eq!(segment(&tfo_capture(&mut a)).payload, b"held"), assert!(!a.service(&mut req) && !a.sockets.contains_key(&c)), a.service_egress().unwrap(), assert!(a.service(&mut req)), rx.recv().unwrap().unwrap());
}

#[test]
fn fast_open_early_child_zerocopy_and_terminal_drain() {
    let (mut a, mut b, l) = tfo_setup(true);
    (set(&mut b, l, SOL_SOCKET, SO_ZEROCOPY, 1), set(&mut b, l, IPPROTO_TCP, TCP_NODELAY, 1));
    let c = new(&mut a, SOCK_NONBLOCK);
    (assert_eq!(a.execute(c, tfo_send(b"request", MSG_FASTOPEN)).unwrap().value, 7), tfo_deliver(&mut b, tfo_capture(&mut a)), set(&mut b, l, SOL_SOCKET, SO_ZEROCOPY, 0));
    let s = accept(&mut b, l);
    let conn = cid(&b, s);
    assert_eq!((b.endpoint.state(conn).unwrap(), get(&mut b, s, SOL_SOCKET, SO_ZEROCOPY), b.connection_options[&conn].2, read_bytes(&mut b, s, 7).as_slice(), b.execute(s, send_buf(b"early", MSG_ZEROCOPY)).unwrap().value), (State::SynReceived, 1, Some(true), &b"request"[..], 5));
    let synack = tfo_capture(&mut b);
    (assert!(segment(&synack).payload.is_empty() && b.sockets[&s].completions.iter().filter_map(Completion::range).collect::<Vec<_>>() == [(0, 0)]), tfo_no_output(&mut b), tfo_deliver(&mut a, synack), tfo_deliver(&mut b, tfo_capture(&mut a)), exchange(&mut a, &mut b));
    assert_eq!((read_bytes(&mut a, c, 5).as_slice(), b.execute(s, send_buf(b"later!", MSG_ZEROCOPY)).unwrap().value, b.sockets[&s].completions.iter().filter_map(Completion::range).collect::<Vec<_>>()), (&b"early"[..], 6, vec![(0, 1)]));
    (exchange(&mut a, &mut b), assert_eq!(read_bytes(&mut a, c, 6), b"later!"));

    let (mut a, mut b, l) = tfo_setup(false);
    let c = new(&mut a, SOCK_NONBLOCK);
    (set(&mut b, l, SOL_SOCKET, SO_ZEROCOPY, 0), assert_eq!(a.execute(c, Op::Connect(remote())).unwrap_err(), EINPROGRESS), tfo_deliver(&mut b, tfo_capture(&mut a)), assert!(b.connection_options.values().all(|p| p.2.is_none())));
    (set(&mut b, l, SOL_SOCKET, SO_ZEROCOPY, 1), exchange(&mut a, &mut b), set(&mut b, l, SOL_SOCKET, SO_ZEROCOPY, 0));
    let srv = accept(&mut b, l);
    assert_eq!(get(&mut b, srv, SOL_SOCKET, SO_ZEROCOPY), 1);

    for (timeout, via_so_error) in [(false, false), (false, true), (true, false)] {
        let (mut a, mut b, l) = tfo_setup(true);
        let c = new(&mut a, SOCK_NONBLOCK);
        assert_eq!(a.execute(c, tfo_send(b"abc", MSG_FASTOPEN)).unwrap().value, 3);
        let syn = tfo_capture(&mut a);
        tfo_deliver(&mut b, syn.clone());
        let s = accept(&mut b, l);
        assert_eq!((b.endpoint.state(cid(&b, s)).unwrap(), read_bytes(&mut b, s, 1).as_slice(), segment(&tfo_capture(&mut b)).header.acknowledgment), (State::SynReceived, &b"a"[..], segment(&syn).header.sequence.wrapping_add(4)));
        let err = if timeout { b.test_now = Some(b.now() + 400_000_000); b.endpoint.on_timeout(b.now(), BUDGET).unwrap(); b.events(); ETIMEDOUT } else { tfo_early_terminal_input(&mut b, &syn, ntcp::wire::RST); ECONNRESET };
        assert!(b.endpoint.state(cid(&b, s)) == Ok(State::Closed) && b.execute(s, Op::Ready).unwrap().value & EPOLLERR != 0 && b.execute(s, Op::Peek(9)).unwrap().bytes == b"bc" && read_bytes(&mut b, s, 9) == b"bc");
        if via_so_error { assert_eq!(get(&mut b, s, SOL_SOCKET, SO_ERROR), err); } else { assert_eq!(b.execute(s, Op::Read(1)).unwrap_err(), err); }
        assert_eq!((b.execute(s, Op::Read(1)).unwrap().value, get(&mut b, s, SOL_SOCKET, SO_ERROR)), (0, 0));
    }
    for blocking in [false, true] {
        let (mut a, mut b, l) = tfo_setup(true);
        b.sockets.get_mut(&l).unwrap().flags = if blocking { 0 } else { SOCK_NONBLOCK };
        let (mut req, rx) = wait_req(l, Op::Accept(SOCK_NONBLOCK));
        if blocking { assert!(!b.service(&mut req)); } else { assert_eq!(b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap_err(), EAGAIN); }
        let c = new(&mut a, SOCK_NONBLOCK);
        assert_eq!(a.execute(c, tfo_send(b"early", MSG_FASTOPEN)).unwrap().value, 5);
        let syn = tfo_capture(&mut a);
        (tfo_deliver(&mut b, syn.clone()), tfo_capture(&mut b), tfo_early_terminal_input(&mut b, &syn, ntcp::wire::RST));
        assert!(b.execute(l, Op::Ready).unwrap().value & EPOLLIN != 0 && b.service(&mut req));
        let s = rx.try_recv().unwrap().unwrap().value as u64;
        assert!(b.endpoint.state(cid(&b, s)) == Ok(State::Closed) && b.execute(s, Op::Transport(1)).unwrap().bytes[5] & 32 != 0 && b.execute(s, Op::Shutdown(SHUT_RD)).unwrap_err() == ENOTCONN);
        assert_eq!((read_bytes(&mut b, s, 20).as_slice(), b.execute(s, Op::Read(1)).unwrap_err(), b.execute(s, Op::Read(1)).unwrap().value), (&b"early"[..], ECONNRESET, 0));
    }
}

#[test]
fn fast_open_completion_retry_permission_and_policy_scoping() {
    for fault in [false, true] {
        let (mut a, mut b, l) = tfo_setup(false);
        let c = new(&mut a, SOCK_NONBLOCK);
        (assert_eq!(a.execute(c, tfo_send(b"hello", MSG_FASTOPEN)).unwrap_err(), EINPROGRESS), exchange(&mut a, &mut b));
        let (s, conn) = (accept(&mut b, l), cid(&a, c));
        (set(&mut a, c, SOL_SOCKET, SO_ZEROCOPY, 1), set(&mut a, c, SOL_SOCKET, crate::timestamping::OLD, (crate::timestamping::TX_SOFTWARE | crate::timestamping::SOFTWARE) as i32));
        let before = a.endpoint.send_progress(conn).unwrap().queued_end;
        if fault { assert_eq!((a.execute(c, Op::Send(vec![(1, 5)], MSG_FASTOPEN | MSG_ZEROCOPY)).unwrap_err(), a.endpoint.send_progress(conn).unwrap().queued_end, a.sockets[&c].zc_next, a.sockets[&c].timestamps.reserved()), (EFAULT, before, 0, 0)); }
        else {
            (assert_eq!((a.execute(c, tfo_send(b"hello", MSG_FASTOPEN | MSG_ZEROCOPY)).unwrap().value, a.sockets[&c].zc_next), (5, 1)), exchange(&mut a, &mut b));
            assert!(read_bytes(&mut b, s, 9) == b"hello" && a.sockets[&c].completions.iter().any(|x| matches!(x, Completion::ZeroCopy(0, 0))) && a.sockets[&c].completions.iter().any(|x| matches!(x, Completion::Timestamp { .. })));
        }
        assert_eq!((a.execute(c, tfo_send(b"done", MSG_FASTOPEN)).unwrap_err(), a.execute(c, Op::Connect(remote())).unwrap_err(), b.execute(s, tfo_send(b"done", MSG_FASTOPEN)).unwrap_err()), (EISCONN, EISCONN, EISCONN));
    }
    let (mut a, mut b, l) = tfo_setup(true);
    let (id, def) = (new(&mut a, SOCK_NONBLOCK), new(&mut a, SOCK_NONBLOCK));
    (set(&mut a, id, SOL_SOCKET, SO_ZEROCOPY, 1), defer_connect(&mut a, def));
    let (budget, local) = (a.endpoint.buffer_bytes(), a.sockets[&def].local);
    a.execute(0, Op::SetFastOpenClientEnabled(false)).unwrap();
    for (v, err) in [(0, EOPNOTSUPP), (1, EOPNOTSUPP), (2, EINVAL)] { assert_eq!(a.execute(id, Op::Set(IPPROTO_TCP, TCP_FASTOPEN_CONNECT, v)).unwrap_err(), err); }
    assert!(a.execute(id, Op::SendTo(vec![(1, 500)], MSG_FASTOPEN | MSG_ZEROCOPY, Some(remote()), None)).unwrap_err() == EOPNOTSUPP && a.execute(def, Op::Send(vec![(1, 500)], 0)).unwrap_err() == EOPNOTSUPP && matches!(a.sockets[&id].handle, Handle::Fresh) && a.endpoint.buffer_bytes() == budget && a.sockets[&def].local == local);
    (tfo_no_output(&mut a), a.execute(0, Op::SetFastOpenClientEnabled(true)).unwrap(), assert_eq!(a.execute(def, tfo_send(b"hello", 0)).unwrap().value, 5), tfo_deliver(&mut b, tfo_capture(&mut a)), exchange(&mut a, &mut b), assert_eq!(accept_read(&mut b, l, 32), b"hello"));
    a.execute(0, Op::SetFastOpenClientEnabled(false)).unwrap();
    let plain = new(&mut a, SOCK_NONBLOCK);
    assert!(a.execute(def, tfo_send(b"normal", 0)).unwrap().value == 6 && a.execute(def, tfo_send(b"tagged", MSG_FASTOPEN)).unwrap_err() == EOPNOTSUPP && a.execute(plain, Op::Connect(remote())).unwrap_err() == EINPROGRESS && segment(&tfo_capture(&mut a)).options.fast_open.is_none());

    use ntcp::wire;
    let (lip, peer, other, data) = (Ipv4Addr::new(10, 73, 0, 2), "10.73.0.3:8080".parse().unwrap(), "10.73.0.3:8081".parse().unwrap(), [7u8; 1000]);
    let make = || { let mut o = Owner::with_config(lip, (lip, 32), [2; 32], None, SocketConfig::new("test", lip).tcp).unwrap(); o.test_now = Some(0); o };
    let poll_seg = |o: &mut Owner| { let mut buf = [0; 2048]; let tx = o.endpoint.poll_transmit(0, &mut buf, 64).unwrap().packet.unwrap(); let s = wire::parse(tx.ip, &buf[..tx.len]).unwrap(); (s.options.fast_open, s.payload.len(), s.header.acknowledgment) };
    let send_to = |o: &mut Owner, fd: u64| o.execute(fd, Op::SendTo(vec![(data.as_ptr() as usize, 1000)], MSG_FASTOPEN, Some(peer), None));
    let mut o = make();
    let l = new(&mut o, SOCK_NONBLOCK);
    assert_eq!((o.execute(l, Op::SetListenerFastOpenEarlyDataPolicy(FastOpenEarlyDataPolicy::ApplicationProtected)).unwrap_err(), o.execute(u64::MAX, Op::SetListenerFastOpenEarlyDataPolicy(FastOpenEarlyDataPolicy::RequireCookie)).unwrap_err()), (EOPNOTSUPP, EBADF));
    (o.execute(l, Op::Bind(SocketAddr::new(lip.into(), 8080))).unwrap(), o.execute(l, Op::Listen(4)).unwrap(), set(&mut o, l, IPPROTO_TCP, TCP_FASTOPEN, 1), o.execute(l, Op::SetListenerFastOpenEarlyDataPolicy(FastOpenEarlyDataPolicy::ApplicationProtected)).unwrap());
    let (ip, mut buf) = (ntcp::IpMetadata { source: Ipv4Addr::new(10, 73, 0, 3).into(), destination: lip.into() }, [0; 2048]);
    let n = wire::encode(ip, wire::Header { source_port: 40000, destination_port: 8080, sequence: 0, acknowledgment: 0, flags: wire::SYN, window: 10000, urgent_pointer: 0 }, &[], &[9; 1000], &mut buf).unwrap();
    (o.input(0, ip, 0, &buf[..n]).unwrap(), assert_eq!(poll_seg(&mut o).2, 1001));
    for mode in 0..4 {
        let mut o = make();
        let fd = new(&mut o, SOCK_NONBLOCK);
        if mode >= 2 { o.execute(0, Op::SetFastOpenClientDefaultPolicy(FastOpenClientPolicy::ApplicationProtected)).unwrap(); }
        if mode <= 1 { o.execute(fd, Op::SetFastOpenClientPolicy(Some((if mode == 1 { other } else { peer }, FastOpenClientPolicy::ApplicationProtected)))).unwrap(); }
        if mode == 3 { o.execute(fd, Op::SetFastOpenServerCookie(Some((peer, FastOpenCookie::request())))).unwrap(); }
        let early = mode != 1;
        assert_eq!(send_to(&mut o, fd).is_ok(), early);
        let (fo, plen, _) = poll_seg(&mut o);
        assert_eq!((plen, fo.is_none(), o.execute(fd, Op::SetFastOpenClientPolicy(None)).unwrap_err()), (if early { 1000 } else { 0 }, matches!(mode, 0 | 2), EINVAL));
    }
    let mut o = make();
    o.execute(0, Op::SetFastOpenClientDefaultPolicy(FastOpenClientPolicy::ApplicationProtected)).unwrap();
    let (fd, next) = (new(&mut o, SOCK_NONBLOCK), new(&mut o, SOCK_NONBLOCK));
    (set(&mut o, fd, IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1), o.execute(fd, Op::Connect(peer)).unwrap(), o.execute(0, Op::SetFastOpenClientDefaultPolicy(FastOpenClientPolicy::RequireCookie)).unwrap());
    assert_eq!((o.execute(fd, send_buf(&data, 0)).unwrap().value, poll_seg(&mut o).1, send_to(&mut o, next).unwrap_err()), (1000, 1000, EINPROGRESS));
}

struct Flight { a: Owner, b: Owner, listener: u64, client: u64, request: Request, result: Receiver<Result<Reply>>, payload: Vec<u8>, initial_done: bool }
impl Flight {
    fn new(deferred: bool, warm: bool, nb: bool, size: usize) -> Self {
        let (mut a, b, listener) = tfo_setup(warm);
        let client = new(&mut a, if nb { SOCK_NONBLOCK } else { 0 });
        set(&mut a, client, SOL_SOCKET, SO_ZEROCOPY, 1);
        if deferred { defer_connect(&mut a, client); }
        let payload = vec![7; size];
        let (mut request, result) = wait_req(client, tfo_send(&payload, MSG_ZEROCOPY | if deferred { 0 } else { MSG_FASTOPEN }));
        let initial_done = a.service(&mut request);
        Self { a, b, listener, client, request, result, payload, initial_done }
    }
    fn fail(&mut self, timeout: bool) {
        let f = cid(&self.a, self.client);
        if timeout {
            tfo_capture(&mut self.a);
            for _ in 0..20 { if self.a.endpoint.state(f) == Ok(State::Closed) { break; } let now = self.a.endpoint.next_deadline().unwrap(); (self.a.test_now = Some(now), self.a.endpoint.on_timeout(now, BUDGET).unwrap(), self.a.events(), drain_egress(&mut self.a)); }
        } else {
            (self.b.execute(self.listener, Op::Close).unwrap(), tfo_deliver(&mut self.b, tfo_capture(&mut self.a)));
            let r = tfo_capture(&mut self.b);
            (assert_ne!(segment(&r).header.flags & ntcp::wire::RST, 0), tfo_deliver(&mut self.a, r));
        }
        assert_eq!(self.a.endpoint.state(f), Ok(State::Closed));
    }
    fn complete(&mut self) { exchange(&mut self.a, &mut self.b); for _ in 0..16 { if self.a.service(&mut self.request) { break; } exchange(&mut self.a, &mut self.b); } }
    fn assert_zc(&self, next: u32, reserved: usize, len: usize, front: Option<(u32, u32)>) {
        let s = &self.a.sockets[&self.client];
        assert_eq!((s.zc_next, s.zc_reserved, s.completions.len()), (next, reserved, len));
        if let Some((lo, hi)) = front { assert!(matches!(s.completions.front(), Some(Completion::ZeroCopy(a, b)) if (*a, *b) == (lo, hi))); }
    }
}

#[test]
fn copied_initial_tfo_zerocopy_lifecycle_and_edge_cases() {
    let fill = |a: &mut Owner, c: u64, n: usize| { for i in 0..n { a.sockets.get_mut(&c).unwrap().completions.push_back(Completion::ZeroCopy(i as u32 * 2, i as u32 * 2)); } a.recount_timestamp_charge(c); };
    for (deferred, warm) in [(false, false), (false, true), (true, true)] {
        for timeout in [false, true] {
            let mut f = Flight::new(deferred, warm, false, 500);
            (f.assert_zc(0, usize::from(warm), 0, None), f.fail(timeout), assert!(f.a.service(&mut f.request) && f.result.try_recv().unwrap().unwrap_err() == if timeout { ETIMEDOUT } else { ECONNREFUSED }), f.assert_zc(0, 0, 0, None));
        }
        for (nb, size) in [(false, 500), (false, 5000), (true, 0), (true, 500)] {
            let mut f = Flight::new(deferred, warm, nb, size);
            if !nb { (assert!(!f.initial_done), f.assert_zc(0, usize::from(warm && size != 0), 0, None), f.complete()); }
            let res = f.result.try_recv().unwrap();
            let acc = if nb && (!warm || size == 0) { assert_eq!(res.unwrap_err(), EINPROGRESS); 0 } else { res.unwrap().value as usize };
            (f.payload.fill(9), f.assert_zc(u32::from(acc != 0), 0, usize::from(acc != 0), (acc != 0).then_some((0, 0))), exchange(&mut f.a, &mut f.b));
            let srv = accept(&mut f.b, f.listener);
            if acc != 0 { assert_eq!(read_bytes(&mut f.b, srv, BYTES), vec![7; acc]); }
        }
        for cancelled in [false, true] {
            let mut f = Flight::new(deferred, warm, false, 500);
            if cancelled { let mut s = f.request.send.take().unwrap(); assert_eq!(f.a.finish_send(f.client, &mut s, Err(ECANCELED)).unwrap_err(), ECANCELED); }
            else { f.request.deadline = Some(Instant::now() - std::time::Duration::from_millis(1)); assert!(f.a.service(&mut f.request) && f.result.try_recv().unwrap().unwrap_err() == EAGAIN); }
            f.assert_zc(0, 0, 0, None);
        }
        let (mut f, mut f2) = (Flight::new(deferred, warm, false, 500), Flight::new(deferred, warm, false, 500));
        let charge = f.a.timestamp_charge();
        (f.a.pending.push_back(f.request), f.a.execute(f.client, Op::Close).unwrap());
        assert!(!f.a.sockets.contains_key(&f.client) && f.a.pending.is_empty() && f.a.timestamp_charge() <= charge && f.result.try_recv().unwrap().map(|r| r.value) == if warm { Ok(500) } else { Err(EBADF) });
        (f2.a.execute(0, Op::SetFastOpenClientEnabled(false)).unwrap(), f2.complete(), assert_eq!(f2.result.try_recv().unwrap().unwrap().value, 500), f2.assert_zc(1, 0, 1, Some((0, 0))));
    }
    let mut f = Flight::new(false, true, false, 500);
    let old = cid(&f.a, f.client);
    (f.fail(false), assert_eq!((f.a.execute(f.client, tfo_send(b"observe", MSG_FASTOPEN)).unwrap_err(), f.a.execute(f.client, tfo_send(b"new", MSG_FASTOPEN | MSG_ZEROCOPY | MSG_DONTWAIT)).unwrap().value), (ECONNREFUSED, 3)));
    (assert!(old != cid(&f.a, f.client) && f.a.service(&mut f.request) && f.result.try_recv().unwrap().unwrap_err() == EBADF), f.assert_zc(1, 0, 1, Some((0, 0))));
    let mut f = Flight::new(true, true, false, 500);
    (exchange(&mut f.a, &mut f.b), assert!(f.a.execute(f.client, send_buf(b"next", MSG_ZEROCOPY)).unwrap().value == 4 && f.a.service(&mut f.request) && f.result.try_recv().unwrap().unwrap().value == 500), f.assert_zc(2, 0, 1, Some((0, 1))));
    let (mut a, mut b, l) = tfo_setup(true);
    let c = new(&mut a, 0);
    set(&mut a, c, SOL_SOCKET, SO_ZEROCOPY, 1);
    let mem = unsafe { libc::mmap(core::ptr::null_mut(), 8192, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0) };
    (assert_ne!(mem, libc::MAP_FAILED), unsafe { core::ptr::write_bytes(mem.cast::<u8>(), 7, 8192) });
    let (mut req, rx) = wait_req(c, Op::SendTo(vec![(mem as usize, 5000)], MSG_ZEROCOPY | MSG_FASTOPEN, Some(remote()), None));
    assert!(!a.service(&mut req));
    let prefix = req.send.as_ref().unwrap().accepted;
    (assert_eq!(unsafe { libc::mprotect(mem, 8192, libc::PROT_NONE) }, 0), exchange(&mut a, &mut b), assert!(a.service(&mut req) && rx.try_recv().unwrap().unwrap().value as usize == prefix && accept_read(&mut b, l, BYTES) == vec![7; prefix] && unsafe { libc::munmap(mem, 8192) } == 0));
    let mut f = Flight::new(false, true, false, 500);
    let lim = f.a.request_limit();
    (fill(&mut f.a, f.client, lim - 1), assert_eq!(f.a.reserve_send_completion(f.client, true, true, 0, true), Err(ENOBUFS)), f.fail(false), assert!(f.a.service(&mut f.request) && f.a.reserve_send_completion(f.client, true, true, 0, true).unwrap()));
    let mut f = Flight::new(true, true, false, 500);
    (f.a.sockets.get_mut(&f.client).unwrap().zc_next = u32::MAX, exchange(&mut f.a, &mut f.b), assert!(f.a.service(&mut f.request) && f.a.execute(f.client, send_buf(b"next", MSG_ZEROCOPY)).unwrap().value == 4), f.assert_zc(1, 0, 1, Some((u32::MAX, 0))));
    for full in [false, true] {
        let (mut a, _, _) = tfo_setup(true);
        let c = new(&mut a, SOCK_NONBLOCK);
        set(&mut a, c, SOL_SOCKET, SO_ZEROCOPY, 1);
        if full { let lim = a.request_limit(); fill(&mut a, c, lim); }
        assert!(a.execute(c, Op::SendTo(vec![(1, 500)], MSG_FASTOPEN | MSG_ZEROCOPY, Some(remote()), None)).unwrap_err() == if full { ENOBUFS } else { EFAULT } && matches!(a.sockets[&c].handle, Handle::Fresh) && (a.sockets[&c].zc_next, a.sockets[&c].zc_reserved) == (0, 0));
    }
}

fn warm_pair(profile: Profile, linux: bool) -> (Owner, Owner, u64, u64) {
    let (mut a, mut b) = (owner(1, profile, 128), owner(2, profile, 128));
    let (la, lb) = (tfo_listener_at(&mut a, "192.0.2.1:9000".parse().unwrap(), 4), tfo_listener_at(&mut b, "192.0.2.2:9001".parse().unwrap(), 4));
    #[cfg(feature = "tfo-linux-cookie")]
    if linux { (crate::runtime::cookie_policy_tests::configure_key(&mut a, 11, Default::default()), crate::runtime::cookie_policy_tests::configure_key(&mut b, 29, Default::default()), a.execute(la, Op::SetFastOpenKey(LinuxSipHash24Key::new([11; 16]))).unwrap(), b.execute(lb, Op::SetFastOpenKey(LinuxSipHash24Key::new([29; 16]))).unwrap()); }
    let _ = linux;
    for rev in [false, true] {
        let (from, to, l, addr) = if rev { (&mut b, &mut a, la, "192.0.2.1:9000") } else { (&mut a, &mut b, lb, "192.0.2.2:9001") };
        let c = new(from, SOCK_NONBLOCK);
        (set(from, c, IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1), assert_eq!(from.execute(c, Op::Connect(addr.parse().unwrap())).unwrap_err(), EINPROGRESS), exchange(from, to), accept(to, l), assert!(from.endpoint.has_fast_open_cookie(from.now(), from.local, to.local).unwrap()));
    }
    (a, b, la, lb)
}
fn stage(o: &mut Owner, authority: u64, addr: SocketAddr) -> u64 { let id = new(o, SOCK_NONBLOCK); (o.execute(id, Op::Bind(addr)).unwrap(), o.execute(id, Op::SetFastOpenReceiveAuthority(Some(authority))).unwrap()); id }
fn start(o: &mut Owner, id: u64, peer: SocketAddr, mode: &str, data: &[u8]) {
    match mode {
        "ordinary" => assert_eq!(o.execute(id, Op::Connect(peer)).unwrap_err(), EINPROGRESS),
        "msg" => assert_eq!(o.execute(id, Op::SendTo(vec![(data.as_ptr() as usize, data.len())], MSG_FASTOPEN, Some(peer), None)).unwrap().value, data.len() as i32),
        _ => { set(o, id, IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1); o.execute(id, Op::Connect(peer)).unwrap(); assert!(matches!(o.sockets[&id].handle, Handle::Fresh) && o.execute(id, Op::SetFastOpenReceiveAuthority(None)).unwrap_err() == EINVAL); o.execute(id, send_buf(data, 0)).unwrap(); }
    }
}

#[test]
fn native_simultaneous_tfo_streams_drain_and_stale_authority() {
    let (aa, ba) = ("192.0.2.1:42000".parse().unwrap(), "192.0.2.2:42001".parse().unwrap());
    for (mode, profile, linux) in [("msg", Profile::PipelineGso, false), ("deferred", Profile::Pipeline, false), ("ordinary", Profile::Pipeline, false), ("msg", Profile::Pipeline, cfg!(feature = "tfo-linux-cookie"))] {
        let (mut a, mut b, la, lb) = warm_pair(profile, linux);
        let (ca, cb) = (stage(&mut a, la, aa), stage(&mut b, lb, ba));
        (start(&mut a, ca, ba, mode, b"from-A"), start(&mut b, cb, aa, "msg", b"from-B"));
        let (ids, sa, sb) = ((cid(&a, ca), cid(&b, cb)), tfo_capture(&mut a), tfo_capture(&mut b));
        (tfo_deliver(&mut a, sb), tfo_deliver(&mut b, sa));
        assert_eq!((a.endpoint.state(ids.0), a.execute(ca, Op::Available).unwrap().value, a.execute(la, Op::Accept(SOCK_NONBLOCK)).unwrap_err(), read_bytes(&mut a, ca, 2).as_slice()), (Ok(State::SynReceived), 6, EAGAIN, &b"fr"[..]));
        let (ra, rb) = (tfo_capture(&mut a), tfo_capture(&mut b));
        (tfo_deliver(&mut a, rb), tfo_deliver(&mut b, ra), exchange(&mut a, &mut b));
        if mode == "ordinary" { a.execute(ca, Op::Write(b"from-A".to_vec())).unwrap(); exchange(&mut a, &mut b); }
        (assert_eq!((read_bytes(&mut a, ca, 64).as_slice(), read_bytes(&mut b, cb, 64).as_slice()), (&b"om-B"[..], &b"from-A"[..])), a.execute(ca, Op::FinishConnect).unwrap(), b.execute(cb, Op::FinishConnect).unwrap());
    }
    let (mut a, mut b, la, lb) = warm_pair(Profile::Pipeline, false);
    let (ca, cb) = (stage(&mut a, la, aa), stage(&mut b, lb, ba));
    (start(&mut a, ca, ba, "msg", b"from-A"), start(&mut b, cb, aa, "msg", b"from-B"));
    let (sa, sb) = (tfo_capture(&mut a), tfo_capture(&mut b));
    (tfo_deliver(&mut a, sb), tfo_deliver(&mut b, sa), b.execute(cb, Op::Close).unwrap(), tfo_deliver(&mut a, tfo_capture(&mut b)));
    assert_eq!((read_bytes(&mut a, ca, 64).as_slice(), a.execute(ca, Op::Read(1)).unwrap_err(), get(&mut a, ca, SOL_SOCKET, SO_ERROR)), (&b"from-B"[..], ECONNREFUSED, 0));
    let (mut a, _, la, _) = warm_pair(Profile::Pipeline, false);
    let fd = stage(&mut a, la, aa);
    (assert_eq!(a.execute(fd, Op::SetFastOpenReceiveAuthority(Some(fd))).unwrap_err(), EINVAL), a.execute(la, Op::Close).unwrap());
    let before = a.endpoint.buffer_bytes();
    assert!(a.execute(fd, Op::Connect(ba)).is_err() && matches!(a.sockets[&fd].handle, Handle::Fresh) && a.endpoint.buffer_bytes() == before);
    (a.execute(fd, Op::SetFastOpenReceiveAuthority(None)).unwrap(), assert_eq!(a.execute(fd, Op::Connect(ba)).unwrap_err(), EINPROGRESS));
}
