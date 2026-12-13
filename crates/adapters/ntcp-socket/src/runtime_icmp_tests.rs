// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
// ICMP error reports at the socket layer (SO_ERROR, Source Quench, reserved
// owners, listeners and reused tuples), over actual packet admission and shared egress.
use super::fast_open_tests::{tfo_capture, tfo_deliver};
use super::memory::tests::{cid, owner, path_mtu, ptb_checksums, ptb_pair, receive, segment};
use super::tests::new;
use super::*;
use crate::packet_profile::Profile;
use crate::test_support::icmp4_error;

fn icmp_err(packet: &[u8], kind: u8, code: u8) -> Vec<u8> {
    let dst = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    icmp4_error(Ipv4Addr::new(192, 0, 2, 254), dst, kind, code, 0, &packet[..28])
}

fn so_error(o: &mut Owner, id: u64) -> i32 {
    o.execute(id, Op::Get(SOL_SOCKET, SO_ERROR)).unwrap().value
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.2
//= type=test
//= reason=Real IPv4 packet admission and scheduler dispatch notify the selected socket via SO_ERROR; soft reports retain Established state, cwnd and successful writes. Other connections remain unchanged.
//# Since these Unreachable messages indicate soft error conditions, a
//# TCP implementation MUST NOT abort the connection (MUST-56), and it
//# SHOULD make the information available to the application (SHLD-25).
fn packet_icmp_error_codes_notify_without_soft_abort_and_isolate_connections() {
    for (kind, code, error, errno) in [
        (3, 0, ntcp::NetworkError::SoftUnreachable, EHOSTUNREACH),
        (3, 1, ntcp::NetworkError::SoftUnreachable, EHOSTUNREACH),
        (3, 5, ntcp::NetworkError::SoftUnreachable, EHOSTUNREACH),
        (3, 13, ntcp::NetworkError::SoftUnreachable, EHOSTUNREACH),
        (11, 0, ntcp::NetworkError::TimeExceeded, ETIMEDOUT),
        (12, 0, ntcp::NetworkError::ParameterProblem, EPROTO),
        (3, 2, ntcp::NetworkError::HardUnreachable, EHOSTUNREACH),
        (3, 3, ntcp::NetworkError::HardUnreachable, EHOSTUNREACH),
    ] {
        let (mut a, _, clients, _) = ptb_pair(8);
        let (id, other) = (cid(&a, clients[0]), cid(&a, clients[1]));
        a.execute(clients[0], Op::Write(vec![7; 1460])).unwrap();
        let pkt = tfo_capture(&mut a);
        let before = a.endpoint.transport_info(id).unwrap();
        let fb = icmp_err(&pkt, kind, code);
        assert_eq!(ntcp_icmp::decode_icmp(&fb).unwrap().ipv4_network_error(), Some(error));
        tfo_deliver(&mut a, fb.clone());
        assert_ne!(a.execute(clients[0], Op::Ready).unwrap().value & EPOLLERR, 0);
        assert_eq!((so_error(&mut a, clients[0]), so_error(&mut a, clients[0]), so_error(&mut a, clients[1])), (errno, 0, 0));
        assert_eq!((a.endpoint.state(other).unwrap(), path_mtu(&a, clients[1])), (State::Established, 1500));
        if error == ntcp::NetworkError::HardUnreachable {
            assert_eq!(a.endpoint.state(id).unwrap(), State::Closed);
            assert_eq!(a.execute(clients[0], Op::Transport(1)).unwrap().bytes[0], 7);
        } else {
            assert_eq!(a.endpoint.state(id).unwrap(), State::Established);
            assert_eq!((a.endpoint.transport_info(id).unwrap().cwnd, path_mtu(&a, clients[0])), (before.cwnd, 1500));
            assert_eq!(a.execute(clients[0], Op::Ready).unwrap().value & EPOLLERR, 0);
            tfo_deliver(&mut a, fb);
            assert_eq!(a.execute(clients[0], Op::Write(vec![8; 1460])).unwrap().value, 1460);
            assert_eq!(segment(&tfo_capture(&mut a)).payload, [8; 1460]);
            assert_eq!(so_error(&mut a, clients[0]), errno);
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.2
//= type=test
//= reason=Validated SourceQuench leaves the full core transport snapshot and application error state unchanged. Wrong address/ports/live sequence are ignored and corrupt checksums fail admission.
//# TCP implementations MUST silently discard any received ICMP Source
//# Quench messages (MUST-55).
fn packet_icmp_source_quench_and_bad_correlation_do_not_change_transport() {
    let (mut a, _, clients, _) = ptb_pair(8);
    let id = cid(&a, clients[0]);
    a.execute(clients[0], Op::Write(vec![7; 1460])).unwrap();
    let pkt = tfo_capture(&mut a);
    let snap = a.endpoint.transport_info(id).unwrap();
    tfo_deliver(&mut a, icmp_err(&pkt, 4, 0));
    assert_eq!(a.endpoint.transport_info(id).unwrap(), snap);
    assert_eq!((a.execute(clients[0], Op::Ready).unwrap().value & EPOLLERR, so_error(&mut a, clients[0])), (0, 0));
    let valid = icmp_err(&pkt, 3, 3);
    for idx in [16, 44, 48, 50, 52] {
        let mut wrong = valid.clone();
        wrong[idx] ^= 0x40;
        if idx == 16 { wrong[40] = wrong[16]; }
        wrong[38..40].fill(0);
        let csum = ntcp_ip::checksum(&wrong[28..48]);
        wrong[38..40].copy_from_slice(&csum.to_be_bytes());
        ptb_checksums(&mut wrong);
        ntcp_icmp::decode_icmp(&wrong).unwrap();
        tfo_deliver(&mut a, wrong);
        assert_eq!((a.endpoint.state(id).unwrap(), so_error(&mut a, clients[0])), (State::Established, 0), "idx {idx}");
    }
    for (kind, code) in [(3, 1), (3, 3), (4, 0), (11, 0), (12, 0)] {
        let valid = icmp_err(&pkt, kind, code);
        for off in [10, 22, 38] {
            let mut bad = valid.clone();
            bad[off] ^= 1;
            if off == 38 { ptb_checksums(&mut bad); }
            assert_eq!(a.execute(0, Op::Inject(bad)).unwrap_err(), EINVAL);
            assert!(a.packets.as_ref().unwrap().input.is_empty());
        }
    }
}

#[test]
fn packet_icmp_reserved_owner_retention_quench_and_stale_generation() {
    // Non-PMTU ICMP waits for reserved owner without blocking other flows.
    for (kind, code, hard) in [(3, 1, false), (3, 3, true), (11, 0, false)] {
        let (mut a, mut b, clients, servers) = ptb_pair(1);
        let held = cid(&a, clients[0]);
        a.execute(clients[0], Op::Write(vec![7; 4380])).unwrap();
        a.service_egress().unwrap();
        assert!(a.endpoint.is_output_reserved(held));
        let pkt = a.execute(0, Op::Capture(65535)).unwrap().bytes;
        a.execute(0, Op::Inject(icmp_err(&pkt, kind, code))).unwrap();
        receive(&mut a);
        assert!(a.egress.as_ref().unwrap().retained_rx(held));
        assert_eq!((a.endpoint.state(held).unwrap(), a.sockets[&clients[0]].soft_error, a.sockets[&clients[0]].error), (State::Established, 0, 0));
        b.execute(servers[1], Op::Write(b"other flow".to_vec())).unwrap();
        let other = tfo_capture(&mut b);
        tfo_deliver(&mut a, other);
        assert_eq!(a.execute(clients[1], Op::Read(64)).unwrap().bytes, b"other flow");
        for _ in 0..2 {
            a.test_now = Some(a.now() + 1000);
            assert_eq!(segment(&tfo_capture(&mut a)).payload, [7; 1460]);
        }
        assert!(!a.endpoint.is_output_reserved(held));
        receive(&mut a);
        assert!(!a.egress.as_ref().unwrap().retained_rx(held));
        assert_eq!(a.endpoint.state(held).unwrap(), if hard { State::Closed } else { State::Established });
        assert_ne!(so_error(&mut a, clients[0]), 0);
        assert_eq!(so_error(&mut a, clients[1]), 0);
    }

    // Source quench is not retained behind a reserved owner.
    let (mut a, _, clients, _) = ptb_pair(1);
    let held = cid(&a, clients[0]);
    a.execute(clients[0], Op::Write(vec![7; 4380])).unwrap();
    let pkt = tfo_capture(&mut a);
    assert!(a.endpoint.is_output_reserved(held));
    a.execute(0, Op::Inject(icmp_err(&pkt, 4, 0))).unwrap();
    receive(&mut a);
    assert!(!a.egress.as_ref().unwrap().retained_rx(held));
    assert_eq!((a.endpoint.state(held).unwrap(), a.sockets[&clients[0]].soft_error, a.sockets[&clients[0]].error, path_mtu(&a, clients[0])), (State::Established, 0, 0, 1500));

    // Retained generation cannot migrate to a reused tuple.
    let (mut a, _, clients, _) = ptb_pair(1);
    let old = cid(&a, clients[0]);
    let tuple = a.endpoint.tuple(old).unwrap();
    a.execute(clients[0], Op::Write(vec![7; 4380])).unwrap();
    let pkt = tfo_capture(&mut a);
    a.execute(0, Op::Inject(icmp_err(&pkt, 3, 3))).unwrap();
    receive(&mut a);
    assert!(a.egress.as_ref().unwrap().retained_rx(old));
    for _ in 0..2 {
        a.test_now = Some(a.now() + 1000);
        tfo_capture(&mut a);
    }
    assert!(a.endpoint.network_error(a.now(), tuple, segment(&pkt).header.sequence, ntcp::NetworkError::HardUnreachable).unwrap());
    a.endpoint.release(old).unwrap();
    a.remove_socket(clients[0]);
    let repl = new(&mut a, SOCK_NONBLOCK);
    a.execute(repl, Op::Bind(tuple.local)).unwrap();
    assert_eq!(a.execute(repl, Op::Connect(tuple.remote)).unwrap_err(), EINPROGRESS);
    let id = cid(&a, repl);
    assert_ne!(id, old);
    let syn = tfo_capture(&mut a);
    assert_eq!(a.endpoint.connection_id(tuple), Some(id));
    a.egress.as_mut().unwrap().replace_retained_rx(old, &icmp_err(&syn, 3, 3));
    receive(&mut a);
    assert!(!a.egress.as_ref().unwrap().retained_rx(old));
    assert_eq!((a.endpoint.state(id).unwrap(), so_error(&mut a, repl)), (State::SynSent, 0));
}

#[test]
fn packet_icmp_edges_precedence_and_passive_listener_reports() {
    // Consumable edges and fatal precedence over nonterminal reports.
    let (mut a, _, clients, _) = ptb_pair(8);
    a.execute(clients[0], Op::Write(vec![7; 1460])).unwrap();
    let pkt = tfo_capture(&mut a);
    tfo_deliver(&mut a, icmp_err(&pkt, 3, 1));
    let first = a.execute(clients[0], Op::Ready).unwrap();
    tfo_deliver(&mut a, icmp_err(&pkt, 11, 0));
    let second = a.execute(clients[0], Op::Ready).unwrap();
    assert_ne!(first.readiness_generations[2], second.readiness_generations[2]);
    tfo_deliver(&mut a, icmp_err(&pkt, 4, 0));
    assert_eq!(so_error(&mut a, clients[0]), ETIMEDOUT);
    assert_eq!(a.execute(clients[0], Op::Ready).unwrap().value & EPOLLERR, 0);
    tfo_deliver(&mut a, icmp_err(&pkt, 11, 0));
    assert_eq!(a.execute(clients[0], Op::Read(1)).unwrap_err(), EAGAIN);
    assert_eq!(a.execute(clients[0], Op::Write(vec![9; 1460])).unwrap().value, 1460);
    tfo_capture(&mut a);
    tfo_deliver(&mut a, icmp_err(&pkt, 3, 3));
    assert_eq!((so_error(&mut a, clients[0]), so_error(&mut a, clients[0])), (EHOSTUNREACH, 0));

    // Passive reports notify listener without failing accept or closing it.
    for code in [1, 3] {
        let mut a = owner(1, Profile::Pipeline, 8);
        let mut b = owner(2, Profile::Pipeline, 8);
        let l = new(&mut b, SOCK_NONBLOCK);
        b.execute(l, Op::Bind("192.0.2.2:8080".parse().unwrap())).unwrap();
        b.execute(l, Op::Listen(1)).unwrap();
        let c = new(&mut a, SOCK_NONBLOCK);
        assert_eq!(a.execute(c, Op::Connect("192.0.2.2:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
        let syn = tfo_capture(&mut a);
        tfo_deliver(&mut b, syn);
        let synack = tfo_capture(&mut b);
        tfo_deliver(&mut b, icmp_err(&synack, 3, code));
        assert_ne!(b.execute(l, Op::Ready).unwrap().value & EPOLLERR, 0);
        assert_eq!(b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap_err(), EAGAIN);
        assert_eq!((so_error(&mut b, l), b.execute(l, Op::Transport(1)).unwrap().bytes[0]), (EHOSTUNREACH, 10));
        tfo_deliver(&mut a, synack);
        let ack = tfo_capture(&mut a);
        tfo_deliver(&mut b, ack);
        if code == 1 {
            let acc = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
            assert_eq!(b.endpoint.state(cid(&b, acc)).unwrap(), State::Established);
            a.execute(c, Op::Write(b"ok".to_vec())).unwrap();
            let data = tfo_capture(&mut a);
            tfo_deliver(&mut b, data);
            assert_eq!(b.execute(acc, Op::Read(2)).unwrap().bytes, b"ok");
        } else {
            assert_eq!(segment(&tfo_capture(&mut b)).header.flags, ntcp::wire::RST);
            assert_eq!(b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap_err(), EAGAIN);
        }
        assert_eq!(so_error(&mut b, l), 0);
    }
}
