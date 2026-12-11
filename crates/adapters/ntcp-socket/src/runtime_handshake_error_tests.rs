// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
// Compare completion stages, retaining each API's distinct admission result.
use super::fast_open_tests::{tfo_capture, tfo_deliver, tfo_no_output};
use super::memory::tests::{cid, exchange};
use super::tests::new;
use super::*;
use crate::packet_profile::Profile;
use crate::test_support::{icmp4_error, icmp6_error, parse_tcp};

#[path = "runtime_handshake_startup_tests.rs"]
mod startup;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Open { Connect, MsgCold, MsgWarm, DeferredCold, DeferredWarm }
const OPENS: [Open; 5] = [Open::Connect, Open::MsgCold, Open::MsgWarm, Open::DeferredCold, Open::DeferredWarm];
impl Open {
    fn warm(self) -> bool { matches!(self, Self::MsgWarm | Self::DeferredWarm) }
    fn connect(self) -> bool { matches!(self, Self::Connect | Self::DeferredCold) }
    fn deferred(self) -> bool { matches!(self, Self::DeferredCold | Self::DeferredWarm) }
    fn op(self, remote: SocketAddr) -> Op {
        if self.connect() { Op::Connect(remote) }
        else { Op::SendTo(vec![(b"hello".as_ptr() as usize, 5)], if self.deferred() { 0 } else { MSG_FASTOPEN }, Some(remote), None) }
    }
}

fn segment(packet: &[u8]) -> ntcp::wire::Segment<'_> { parse_tcp(packet).1 }
fn so_err(a: &mut Owner, id: u64) -> i32 { a.execute(id, Op::Get(SOL_SOCKET, SO_ERROR)).unwrap().value }
fn tx_info(a: &mut Owner, id: u64) -> Vec<u8> { a.execute(id, Op::Transport(1)).unwrap().bytes }
fn set_opt(a: &mut Owner, id: u64, lvl: i32, opt: i32, val: i32) { a.execute(id, Op::Set(lvl, opt, val)).unwrap(); }
fn setup(v6: bool, warm: bool) -> (Owner, Owner, u64, SocketAddr) { setup_bounded(v6, warm, crate::packet_profile::LIMIT) }
fn setup_bounded(v6: bool, warm: bool, capacity: usize) -> (Owner, Owner, u64, SocketAddr) {
    let addrs: [IpAddr; 2] = if v6 { ["2001:db8::1", "2001:db8::2"] } else { ["192.0.2.1", "192.0.2.2"] }.map(|s| s.parse().unwrap());
    let mut owners = addrs.map(|local| {
        let mut o = Owner::packet_with_options((local, Profile::Pipeline), crate::packet_test::Options { queue_capacity: 8, egress_capacity: 2 }).unwrap();
        o.test_now = Some(1000);
        o
    });
    let [a, b] = &mut owners;
    let mut cfg = crate::packet_profile::config(Profile::Pipeline);
    cfg.max_connections = capacity;
    a.replace_packet_endpoint(cfg).unwrap();
    a.endpoint.enable_fast_open().unwrap();
    a.enable_egress(2, None).unwrap();
    let remote = SocketAddr::new(b.local, 8080);
    let listener = new(b, SOCK_NONBLOCK);
    set_opt(b, listener, IPPROTO_TCP, TCP_FASTOPEN, 4);
    b.execute(listener, Op::Bind(remote)).unwrap();
    b.execute(listener, Op::Listen(8)).unwrap();
    if warm {
        let client = new(a, SOCK_NONBLOCK);
        set_opt(a, client, IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1);
        assert_eq!(a.execute(client, Op::Connect(remote)).unwrap_err(), EINPROGRESS);
        exchange(a, b);
        let server = b.execute(listener, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
        let learning = cid(a, client);
        b.endpoint.abort(cid(b, server)).unwrap();
        exchange(a, b);
        assert_eq!(a.execute(client, Op::FinishConnect).unwrap_err(), ECONNRESET);
        a.execute(client, Op::Close).unwrap();
        b.execute(server, Op::Close).unwrap();
        exchange(a, b);
        assert!(!a.endpoint.connection_exists(learning) && a.endpoint.can_defer_fast_open(a.now(), a.local, remote).unwrap());
    }
    a.connection_options.retain(|&cid, _| a.endpoint.connection_exists(cid));
    let [a, b] = owners;
    (a, b, listener, remote)
}
fn socket(a: &mut Owner, mode: Open, remote: SocketAddr, blocking: bool) -> u64 {
    let id = new(a, if blocking { 0 } else { SOCK_NONBLOCK });
    set_opt(a, id, IPPROTO_TCP, TCP_NODELAY, 1);
    if mode.deferred() {
        set_opt(a, id, IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1);
        if mode.warm() {
            assert_eq!(a.execute(id, Op::Connect(remote)).unwrap().value, 0);
            assert!(matches!(a.sockets[&id].handle, Handle::Fresh));
            tfo_no_output(a);
        }
    }
    id
}
pub(super) fn feedback(packet: &[u8], kind: u8, code: u8) -> Vec<u8> {
    match crate::ip::parse(packet).unwrap().ip {
        ntcp::IpMetadata { source: IpAddr::V4(d), destination: IpAddr::V4(s) } => icmp4_error(s, d, kind, code, 0, packet),
        ntcp::IpMetadata { source: IpAddr::V6(d), destination: IpAddr::V6(s) } => icmp6_error(s, d, kind, code, 0, packet),
        _ => unreachable!(),
    }
}

#[derive(Clone, Copy, Debug)]
enum Failure { Refused, R2, Application, ApplicationHeld, SynBudget, Abort, Cancel, Abandon, Hard(u8) }
impl Failure {
    fn errno(self) -> i32 {
        match self {
            Self::Refused => ECONNREFUSED,
            Self::R2 | Self::Application | Self::ApplicationHeld | Self::SynBudget => ETIMEDOUT,
            Self::Abort | Self::Cancel | Self::Abandon => ECONNABORTED,
            Self::Hard(_) => EHOSTUNREACH,
        }
    }
    fn reason(self) -> CloseReason {
        match self {
            Self::Refused => CloseReason::Reset,
            Self::R2 | Self::Application | Self::ApplicationHeld | Self::SynBudget => CloseReason::TimedOut,
            Self::Abort | Self::Abandon => CloseReason::Aborted,
            Self::Cancel => CloseReason::Normal,
            Self::Hard(_) => CloseReason::NetworkError,
        }
    }
}
#[derive(Debug, PartialEq, Eq)]
struct Trace { completion: i32, so_error: i32, ready: i32, after_consume: i32, after_complete: i32 }

fn start_open(a: &mut Owner, client: u64, mode: Open, remote: SocketAddr, blocking: bool) -> (Request, Receiver<Result<Reply>>) {
    let initial = if blocking && mode.connect() { Op::BlockingConnect(remote) } else { mode.op(remote) };
    let (reply, rx) = mpsc::sync_channel(1);
    let mut request = Request { id: client, op: Op::Wait(Box::new(initial), None), reply, deadline: None, send: None, closing: None };
    if blocking {
        assert!(!a.service(&mut request));
        if !mode.connect() { assert_eq!(request.send.as_ref().unwrap().accepted, if mode.warm() { 5 } else { 0 }); }
    } else if mode.warm() { assert_eq!(a.execute(client, mode.op(remote)).unwrap().value, 5); }
    else { assert_eq!(a.execute(client, mode.op(remote)).unwrap_err(), EINPROGRESS); }
    (request, rx)
}

fn fatal_case(v6: bool, mode: Open, failure: Failure, blocking: bool, consume: bool) -> Trace {
    let (mut a, mut b, listener, remote) = setup(v6, mode.warm());
    let client = socket(&mut a, mode, remote, blocking);
    if matches!(failure, Failure::Application | Failure::ApplicationHeld) { set_opt(&mut a, client, IPPROTO_TCP, TCP_USER_TIMEOUT, 100); }
    if matches!(failure, Failure::SynBudget) { set_opt(&mut a, client, IPPROTO_TCP, TCP_SYNCNT, 1); }
    if matches!(failure, Failure::ApplicationHeld) {
        a.packets = Some(PacketBackend::new(Profile::Pipeline, a.local, 1).unwrap());
        let holder = new(&mut a, SOCK_NONBLOCK);
        assert_eq!(a.execute(holder, Op::Connect(SocketAddr::new(remote.ip(), 8090))).unwrap_err(), EINPROGRESS);
        a.service_egress().unwrap();
    }
    if matches!(failure, Failure::Abandon) { a.execute(0, Op::LocalResourceReject(true)).unwrap(); }
    let (mut request, rx) = start_open(&mut a, client, mode, remote, blocking);
    let (failed, started) = (cid(&a, client), a.now());
    if matches!(failure, Failure::SynBudget) { assert_eq!(a.endpoint.handshake_retransmission_limit(failed).unwrap(), NonZeroU8::new(1)); }
    assert_eq!((a.endpoint.state(failed).unwrap(), a.execute(client, Op::FinishConnect).unwrap_err()), (State::SynSent, EAGAIN));
    let before = a.execute(client, Op::Ready).unwrap();
    assert_eq!(before.value & (EPOLLOUT | EPOLLERR | EPOLLHUP), 0);
    let syn = if matches!(failure, Failure::Abandon | Failure::ApplicationHeld) {
        a.service_egress().unwrap();
        assert!(a.endpoint.is_output_reserved(failed));
        if matches!(failure, Failure::ApplicationHeld) {
            let holder = a.execute(0, Op::Capture(65535)).unwrap().bytes;
            assert_ne!(segment(&holder).header.source_port, a.endpoint.tuple(failed).unwrap().local.port());
            assert_eq!(a.endpoint.transport_info(failed).unwrap().rto_backoff, 0);
        }
        assert_eq!(a.execute(0, Op::Capture(65535)).unwrap_err(), EAGAIN);
        None
    } else {
        let syn = tfo_capture(&mut a);
        assert!(segment(&syn).header.flags & ntcp::wire::SYN != 0 && segment(&syn).payload == if mode.warm() { &b"hello"[..] } else { &[][..] });
        Some(syn)
    };
    match failure {
        Failure::Refused => {
            b.execute(listener, Op::Close).unwrap();
            tfo_deliver(&mut b, syn.unwrap());
            let reset = tfo_capture(&mut b);
            assert_ne!(segment(&reset).header.flags & ntcp::wire::RST, 0);
            tfo_deliver(&mut a, reset);
        }
        Failure::Hard(code) => {
            let f = feedback(&syn.unwrap(), if v6 { 1 } else { 3 }, code);
            let d = ntcp_icmp::decode_icmp(&f).unwrap();
            assert_eq!(if v6 { d.ipv6_network_error() } else { d.ipv4_network_error() }, Some(ntcp::NetworkError::HardUnreachable));
            tfo_deliver(&mut a, f);
        }
        Failure::Abort => a.endpoint.abort(failed).unwrap(),
        Failure::Cancel => a.endpoint.shutdown(failed).unwrap(),
        Failure::Abandon => {
            a.test_now = Some(started + a.reservation_timeout_us);
            a.expire_egress(a.now()).unwrap();
            a.execute(0, Op::LocalResourceReject(false)).unwrap();
        }
        Failure::ApplicationHeld => {
            a.test_now = Some(started + 100_000);
            a.expire_egress(a.now()).unwrap();
            assert!(!a.endpoint.is_output_reserved(failed));
        }
        Failure::Application | Failure::R2 | Failure::SynBudget => {
            let mut retries = 0;
            for _ in 0..32 {
                let now = a.endpoint.next_deadline().unwrap();
                a.test_now = Some(now - 1);
                a.endpoint.on_timeout(now - 1, BUDGET).unwrap();
                assert_eq!(a.endpoint.state(failed).unwrap(), State::SynSent);
                a.test_now = Some(now);
                a.endpoint.on_timeout(now, BUDGET).unwrap();
                a.events();
                if a.endpoint.state(failed).unwrap() == State::Closed { break; }
                a.service_egress().unwrap();
                while let Ok(retry) = a.execute(0, Op::Capture(65535)) {
                    assert_ne!(segment(&retry.bytes).header.flags & ntcp::wire::SYN, 0);
                    retries += 1;
                }
            }
            match failure {
                Failure::Application => assert_eq!((a.now() - started, retries), (100_000, 0)),
                Failure::SynBudget => assert_eq!((a.now() - started, retries), (3_000_000, 1)),
                Failure::R2 => assert!(a.now() - started >= 180_000_000 && retries > 1),
                _ => unreachable!(),
            }
        }
    }
    a.events();
    assert_eq!((a.endpoint.state(failed).unwrap(), a.endpoint.close_reason(failed).unwrap()), (State::Closed, Some(failure.reason())));
    let terminal = tx_info(&mut a, client);
    assert_eq!((terminal.len(), terminal[0], terminal[5] & 32), (280, 7, 0));
    let (ready, fatal) = (a.execute(client, Op::Ready).unwrap(), !matches!(failure, Failure::Cancel));
    assert_eq!(ready.value & EPOLLERR != 0, fatal);
    assert_eq!(ready.value & (EPOLLIN | EPOLLOUT | EPOLLHUP | EPOLLRDHUP), EPOLLIN | EPOLLOUT | EPOLLHUP | EPOLLRDHUP);
    let level = a.execute(client, Op::Ready).unwrap();
    assert_eq!((level.value, level.readiness_generations), (ready.value, ready.readiness_generations));
    assert_ne!(ready.readiness_generations, before.readiness_generations);
    let so_error = if consume {
        let e = so_err(&mut a, client);
        assert_eq!((e, so_err(&mut a, client)), (if fatal { failure.errno() } else { 0 }, 0));
        e
    } else { 0 };
    let after_consume = a.execute(client, Op::Ready).unwrap().value;
    let completion = if blocking {
        assert!(a.service(&mut request) && request.send.is_none());
        rx.try_recv().unwrap().unwrap_err()
    } else {
        a.execute(client, if mode == Open::DeferredWarm { Op::Connect(remote) } else { mode.op(remote) }).unwrap_err()
    };
    assert_eq!(completion, if consume { ECONNABORTED } else { failure.errno() });
    let s = &a.sockets[&client];
    assert!(!s.connect_pending && !s.connected && matches!(s.handle, Handle::Fresh) && s.zc_reserved == 0 && s.completions.is_empty());
    assert_eq!(so_err(&mut a, client), 0);
    if matches!(failure, Failure::SynBudget) { assert_eq!(a.execute(client, Op::Get(IPPROTO_TCP, TCP_SYNCNT)).unwrap().value, 1); }
    for op in [Op::FinishConnect, Op::Read(1), Op::Peek(1)] { assert_eq!(a.execute(client, op).unwrap_err(), ENOTCONN); }
    let after_complete = a.execute(client, Op::Ready).unwrap().value;
    assert_eq!(after_complete, 0);
    a.service_egress().unwrap();
    while a.execute(0, Op::Capture(65535)).is_ok() {}
    assert!(!a.endpoint.connection_exists(failed) && tx_info(&mut a, client) == terminal);
    for n in [0, 1, 7, 24, 148, 192, 193, 280, 512] {
        assert_eq!(a.execute(client, Op::TransportPrefix(1, n)).unwrap().bytes, terminal[..n.min(280)]);
    }
    // Failed startup (invalid destination or copy fault) preserves the terminal snapshot.
    assert_eq!(a.execute(client, Op::Connect(SocketAddr::new(remote.ip(), 0))).unwrap_err(), EINVAL);
    assert_eq!(a.execute(client, Op::SendTo(vec![(0, 2)], MSG_FASTOPEN, Some(remote), None)).unwrap_err(), EFAULT);
    assert_eq!(tx_info(&mut a, client), terminal);
    set_opt(&mut a, client, IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 0);
    assert_eq!(a.execute(client, Op::Connect(SocketAddr::new(remote.ip(), 8081))).unwrap_err(), EINPROGRESS);
    assert!(cid(&a, client) != failed && !a.connection_options.contains_key(&failed) && tx_info(&mut a, client)[0] == 2);
    if matches!(failure, Failure::Abandon | Failure::Abort | Failure::Cancel | Failure::Application | Failure::ApplicationHeld) && mode.warm() {
        assert!(a.endpoint.can_defer_fast_open(a.now(), a.local, remote).unwrap());
    }
    Trace { completion, so_error, ready: ready.value, after_consume, after_complete }
}

//= https://www.rfc-editor.org/rfc/rfc7413#appendix-A.1
//= type=test
//= reason=Shared active startup and consumable completion preserve ordinary connect errno semantics for MSG_FASTOPEN and deferred first writes. Paired IPv4/IPv6 packet and Owner tests cover validated refusal, R2/application/SYN-budget timeout, local abort, unsubmitted reservation abandonment, normal cancellation and every supported hard ICMP code; all soft/time/parameter/quench codes remain notifications through successful completion and stream delivery. Blocking/nonblocking completion, consumed SO_ERROR fallback, readiness generations, public descriptor aliases/poll/epoll, retry, terminal TCP_INFO prefixes and authorized receive drain retain their distinct channels. Initial admission returns and pre-start address/copy/resource/allocation/entropy rejections are separate stages, not universal send-buffer errno claims or Linux-kernel equivalence.
//# On errors, it returns the same errno as connect() if the handshake fails.
#[test]
fn paired_handshake_failure_completion_matrix() {
    for v6 in [false, true] {
        let failures = [
            Failure::Refused, Failure::R2, Failure::Application, Failure::ApplicationHeld,
            Failure::SynBudget, Failure::Abort, Failure::Cancel, Failure::Abandon,
            Failure::Hard(2), Failure::Hard(if v6 { 4 } else { 3 }),
        ];
        for failure in failures {
            for blocking in [false, true] {
                for consume in [false, true] {
                    let baseline = fatal_case(v6, Open::Connect, failure, blocking, consume);
                    for mode in OPENS.into_iter().skip(1) {
                        assert_eq!(fatal_case(v6, mode, failure, blocking, consume), baseline, "{v6} {mode:?} {failure:?} blocking={blocking} consumed={consume}");
                    }
                }
            }
        }
    }
}

#[test]
fn paired_handshake_soft_feedback_keeps_completion_and_stream_live() {
    for v6 in [false, true] {
        let mut codes: Vec<(u8, u8, i32)> = if v6 { [0, 1, 3, 5, 6, 7].into_iter().map(|c| (1, c, EHOSTUNREACH)).collect() }
            else { [0, 1, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15].into_iter().map(|c| (3, c, EHOSTUNREACH)).collect() };
        codes.extend((0..=1).map(|c| (if v6 { 3 } else { 11 }, c, ETIMEDOUT)));
        codes.extend((0..=2).map(|c| (if v6 { 4 } else { 12 }, c, EPROTO)));
        if !v6 { codes.push((4, 0, 0)); }
        for (kind, code, error) in codes {
            for mode in OPENS {
                for blocking in [false, true] {
                    for consume in [false, true] {
                        let (mut a, mut b, listener, remote) = setup(v6, mode.warm());
                        let client = socket(&mut a, mode, remote, blocking);
                        let (mut req, rx) = start_open(&mut a, client, mode, remote, blocking);
                        let id = cid(&a, client);
                        let syn = tfo_capture(&mut a);
                        let before = a.endpoint.transport_info(id).unwrap();
                        tfo_deliver(&mut a, feedback(&syn, kind, code));
                        assert_eq!((a.endpoint.state(id).unwrap(), a.endpoint.transport_info(id).unwrap(), a.sockets[&client].error), (State::SynSent, before, 0));
                        assert_eq!((a.execute(client, Op::Ready).unwrap().value & EPOLLERR != 0, a.execute(client, Op::FinishConnect).unwrap_err()), (error != 0, EAGAIN));
                        if blocking { assert!(!a.service(&mut req)); }
                        if consume {
                            assert_eq!((so_err(&mut a, client), so_err(&mut a, client), a.execute(client, Op::Ready).unwrap().value & EPOLLERR), (error, 0, 0));
                        }
                        tfo_deliver(&mut b, syn.clone());
                        exchange(&mut a, &mut b);
                        if blocking { assert!(a.service(&mut req) && rx.try_recv().unwrap().unwrap().value == if mode.connect() { 0 } else { 5 }); }
                        else { a.execute(client, Op::FinishConnect).unwrap(); }
                        exchange(&mut a, &mut b);
                        assert!(a.endpoint.state(id).unwrap() == State::Established && !a.sockets[&client].connect_pending);
                        tfo_deliver(&mut a, feedback(&syn, if v6 { 1 } else { 3 }, if v6 { 4 } else { 3 }));
                        assert_eq!(a.endpoint.state(id).unwrap(), State::Established);
                        let srv = b.execute(listener, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
                        if blocking && !mode.connect() || mode.warm() { assert_eq!(b.execute(srv, Op::Read(20)).unwrap().bytes, b"hello"); }
                        a.execute(client, Op::Send(vec![(b"next".as_ptr() as usize, 4)], 0)).unwrap();
                        exchange(&mut a, &mut b);
                        assert_eq!(b.execute(srv, Op::Read(20)).unwrap().bytes, b"next");
                        assert_eq!((so_err(&mut a, client), so_err(&mut a, client), a.execute(client, Op::Ready).unwrap().value & EPOLLERR), (if consume { 0 } else { error }, 0, 0));
                    }
                }
            }
        }
    }
}
