// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::fast_open_tests::{tfo_capture, tfo_deliver};
use super::memory::tests::{cid, owner, path_mtu, ptb_checksums, ptb_pair, receive, segment};
use super::tests::new;
use super::*;
use crate::packet_profile::Profile;
use crate::test_support::icmp4_error;

fn icmp_err(p: &[u8], kind: u8, code: u8) -> Vec<u8> {
    icmp4_error(Ipv4Addr::new(192, 0, 2, 254), Ipv4Addr::new(p[12], p[13], p[14], p[15]), kind, code, 0, &p[..28])
}
fn so_error(o: &mut Owner, id: u64) -> i32 { o.execute(id, Op::Get(SOL_SOCKET, SO_ERROR)).unwrap().value }

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.2
//= type=test
//= reason=Real IPv4 packet admission and scheduler dispatch notify the selected socket via SO_ERROR; soft reports retain Established state, cwnd and successful writes. Other connections remain unchanged.
//# Since these Unreachable messages indicate soft error conditions, a
//# TCP implementation MUST NOT abort the connection (MUST-56), and it
//# SHOULD make the information available to the application (SHLD-25).
fn packet_icmp_error_codes_notify_without_soft_abort_and_isolate_connections() {
    for (kind, code, error, errno) in [
        (3, 0, ntcp::NetworkError::SoftUnreachable, EHOSTUNREACH), (3, 1, ntcp::NetworkError::SoftUnreachable, EHOSTUNREACH),
        (11, 0, ntcp::NetworkError::TimeExceeded, ETIMEDOUT), (12, 0, ntcp::NetworkError::ParameterProblem, EPROTO),
        (3, 2, ntcp::NetworkError::HardUnreachable, EHOSTUNREACH), (3, 3, ntcp::NetworkError::HardUnreachable, EHOSTUNREACH),
    ] {
        let (mut a, _, cs, _) = ptb_pair(8);
        let (id, other) = (cid(&a, cs[0]), cid(&a, cs[1]));
        a.execute(cs[0], Op::Write(vec![7; 1460])).unwrap();
        let (pkt, before) = (tfo_capture(&mut a), a.endpoint.transport_info(id).unwrap());
        let fb = icmp_err(&pkt, kind, code);
        assert_eq!(ntcp_icmp::decode_icmp(&fb).unwrap().ipv4_network_error(), Some(error));
        tfo_deliver(&mut a, fb.clone());
        assert!(a.execute(cs[0], Op::Ready).unwrap().value & EPOLLERR != 0 && (so_error(&mut a, cs[0]), so_error(&mut a, cs[0]), so_error(&mut a, cs[1]), a.endpoint.state(other).unwrap()) == (errno, 0, 0, State::Established));
        if error == ntcp::NetworkError::HardUnreachable {
            assert_eq!((a.endpoint.state(id).unwrap(), a.execute(cs[0], Op::Transport(1)).unwrap().bytes[0]), (State::Closed, 7));
        } else {
            assert_eq!((a.endpoint.state(id).unwrap(), a.endpoint.transport_info(id).unwrap().cwnd, path_mtu(&a, cs[0])), (State::Established, before.cwnd, 1500));
            tfo_deliver(&mut a, fb); a.execute(cs[0], Op::Write(vec![8; 1460])).unwrap();
            assert_eq!((segment(&tfo_capture(&mut a)).payload, so_error(&mut a, cs[0])), (&[8; 1460][..], errno));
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
    let (mut a, _, cs, _) = ptb_pair(8);
    let id = cid(&a, cs[0]); a.execute(cs[0], Op::Write(vec![7; 1460])).unwrap();
    let (pkt, snap) = (tfo_capture(&mut a), a.endpoint.transport_info(id).unwrap());
    tfo_deliver(&mut a, icmp_err(&pkt, 4, 0));
    assert_eq!((a.endpoint.transport_info(id).unwrap(), a.execute(cs[0], Op::Ready).unwrap().value & EPOLLERR, so_error(&mut a, cs[0])), (snap, 0, 0));
    let valid = icmp_err(&pkt, 3, 3);
    for idx in [16, 44, 48, 50, 52] {
        let mut wrong = valid.clone(); wrong[idx] ^= 0x40; if idx == 16 { wrong[40] = wrong[16]; }
        wrong[38..40].fill(0); let sum = ntcp_ip::checksum(&wrong[28..48]); wrong[38..40].copy_from_slice(&sum.to_be_bytes());
        ptb_checksums(&mut wrong); tfo_deliver(&mut a, wrong);
        assert_eq!((a.endpoint.state(id).unwrap(), so_error(&mut a, cs[0])), (State::Established, 0));
    }
    for off in [10, 22, 38] {
        let mut bad = valid.clone(); bad[off] ^= 1; if off == 38 { ptb_checksums(&mut bad); }
        assert!(a.execute(0, Op::Inject(bad)).unwrap_err() == EINVAL && a.packets.as_ref().unwrap().input.is_empty());
    }
}

#[test]
fn packet_icmp_reserved_retention_edges_and_passive_listener_reports() {
    for (kind, code, hard, quench) in [(3, 1, false, false), (3, 3, true, false), (4, 0, false, true)] {
        let (mut a, mut b, cs, ss) = ptb_pair(1);
        let held = cid(&a, cs[0]); a.execute(cs[0], Op::Write(vec![7; 4380])).unwrap();
        let pkt = tfo_capture(&mut a); assert!(a.endpoint.is_output_reserved(held));
        a.execute(0, Op::Inject(icmp_err(&pkt, kind, code))).unwrap(); receive(&mut a);
        assert_eq!(a.egress.as_ref().unwrap().retained_rx(held), !quench);
        if quench { continue; }
        b.execute(ss[1], Op::Write(b"ok".to_vec())).unwrap(); let o = tfo_capture(&mut b); tfo_deliver(&mut a, o);
        assert_eq!(a.execute(cs[1], Op::Read(8)).unwrap().bytes, b"ok");
        for _ in 0..2 { a.test_now = Some(a.now() + 1000); tfo_capture(&mut a); }
        receive(&mut a);
        assert!(a.endpoint.state(held).unwrap() == if hard { State::Closed } else { State::Established } && so_error(&mut a, cs[0]) != 0 && so_error(&mut a, cs[1]) == 0);
    }
    let (mut a, _, cs, _) = ptb_pair(1);
    let (old, tuple) = (cid(&a, cs[0]), a.endpoint.tuple(cid(&a, cs[0])).unwrap());
    a.execute(cs[0], Op::Write(vec![7; 4380])).unwrap(); let pkt = tfo_capture(&mut a);
    a.execute(0, Op::Inject(icmp_err(&pkt, 3, 3))).unwrap(); receive(&mut a);
    for _ in 0..2 { a.test_now = Some(a.now() + 1000); tfo_capture(&mut a); }
    assert!(a.endpoint.network_error(a.now(), tuple, segment(&pkt).header.sequence, ntcp::NetworkError::HardUnreachable).unwrap());
    a.endpoint.release(old).unwrap(); a.remove_socket(cs[0]);
    let repl = new(&mut a, SOCK_NONBLOCK); a.execute(repl, Op::Bind(tuple.local)).unwrap();
    assert_eq!(a.execute(repl, Op::Connect(tuple.remote)).unwrap_err(), EINPROGRESS);
    let (id, syn) = (cid(&a, repl), tfo_capture(&mut a));
    a.egress.as_mut().unwrap().replace_retained_rx(old, &icmp_err(&syn, 3, 3)); receive(&mut a);
    assert_eq!((a.endpoint.state(id).unwrap(), so_error(&mut a, repl)), (State::SynSent, 0));

    for code in [1, 3] {
        let (mut a, mut b) = (owner(1, Profile::Pipeline, 8), owner(2, Profile::Pipeline, 8));
        let (l, c) = (new(&mut b, SOCK_NONBLOCK), new(&mut a, SOCK_NONBLOCK));
        b.execute(l, Op::Bind("192.0.2.2:8080".parse().unwrap())).unwrap(); b.execute(l, Op::Listen(1)).unwrap();
        assert_eq!(a.execute(c, Op::Connect("192.0.2.2:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
        let syn = tfo_capture(&mut a); tfo_deliver(&mut b, syn);
        let sa = tfo_capture(&mut b); tfo_deliver(&mut b, icmp_err(&sa, 3, code));
        assert!(b.execute(l, Op::Ready).unwrap().value & EPOLLERR != 0 && so_error(&mut b, l) == EHOSTUNREACH);
        tfo_deliver(&mut a, sa); let ack = tfo_capture(&mut a); tfo_deliver(&mut b, ack);
        if code == 1 { let acc = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64; assert_eq!(b.endpoint.state(cid(&b, acc)).unwrap(), State::Established); }
        else { assert_eq!(segment(&tfo_capture(&mut b)).header.flags, ntcp::wire::RST); }
    }
}
