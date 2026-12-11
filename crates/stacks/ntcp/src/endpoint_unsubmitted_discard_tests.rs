// SPDX-License-Identifier: MIT
extern crate std;
use super::*;
use crate::test_support::{addr4, establish_endpoints, make_endpoint};

fn ep_cfg() -> EndpointConfig {
    EndpointConfig {
        max_connections: 8,
        max_listeners: 2,
        connection: ConnectionConfig { mss: 1000, nagle: false, ..ConnectionConfig::default() },
        ..EndpointConfig::default()
    }
}

fn endpoint() -> Endpoint { make_endpoint(ep_cfg(), 1, 0) }

fn segment(p: Transmit, bytes: &[u8]) -> (u32, u8, usize) {
    let s = wire::parse(p.ip, &bytes[..p.len]).unwrap();
    (s.header.sequence, s.header.flags, s.payload.len())
}

fn soft_error(a: &mut Endpoint, id: ConnectionId) -> bool {
    let mut seen = false;
    while let Some(ev) = a.next_event() {
        if let Event::Connection(owner, e) = ev
            && owner == id
            && e.network_error == Some(crate::NetworkError::SoftUnreachable)
        {
            seen = true;
        }
    }
    seen
}

fn established() -> (Endpoint, Endpoint, ConnectionId, ConnectionId) {
    let (mut a, b, client, server) = establish_endpoints(ep_cfg(), ep_cfg(), 1);
    a.enable_output_reservations().unwrap();
    (a, b, client, server)
}

#[test]
fn discarded_syn_and_syn_ack_have_no_departure_and_retry_at_rto() {
    // Active SYN discard.
    let (mut a, mut b) = (endpoint(), endpoint());
    a.enable_output_reservations().unwrap();
    b.listen(addr4(2, 8080), 4).unwrap();
    let id = a.connect(0, addr4(1, 40000), addr4(2, 8080)).unwrap();
    let mut bytes = [0; 2048];
    let (out, token) = a.poll_reserved_transmit(0, &mut bytes, 16).unwrap();
    let (iss, flags, _) = segment(out.packet.unwrap(), &bytes);
    assert_ne!(flags & SYN, 0);
    let token = token.unwrap();
    let rto = a.transport_info(id).unwrap().rto_us;
    let failed = 3_000_000;
    assert!(a.discard_unsubmitted(failed, token, Some(crate::NetworkError::SoftUnreachable), crate::DropReason::NeighFailed).unwrap());
    assert!(!a.discard_unsubmitted(failed, token, None, crate::DropReason::NeighFailed).unwrap());
    assert!(!a.accept_transmit(failed, token).unwrap());
    assert!(!a.is_output_reserved(id) && soft_error(&mut a, id));
    let info = a.transport_info(id).unwrap();
    assert_eq!((info.state, info.retransmitted, info.rto_backoff, info.rto_us, a.close_reason(id).unwrap()), (State::SynSent, 0, 0, rto, None));
    assert!(a.next_deadline().is_some_and(|at| at >= failed + rto));
    a.on_timeout(failed + rto - 1, 16).unwrap();
    assert!(a.poll_reserved_transmit(failed + rto - 1, &mut bytes, 16).unwrap().1.is_none());
    let retry = failed + rto;
    a.on_timeout(retry, 16).unwrap();
    let (out, token) = a.poll_reserved_transmit(retry, &mut bytes, 16).unwrap();
    let p = out.packet.unwrap();
    assert_eq!(segment(p, &bytes).0, iss);
    assert!(a.accept_transmit(retry, token.unwrap()).unwrap());
    let info = a.transport_info(id).unwrap();
    assert_eq!((info.retransmitted, info.rto_backoff, info.rto_us), (0, 0, rto));
    b.input(retry + 1, p.ip, &bytes[..p.len]).unwrap();
    let reply = b.poll_transmit(retry + 1, &mut bytes, 16).unwrap().packet.unwrap();
    a.input(retry + 5_000, reply.ip, &bytes[..reply.len]).unwrap();
    let info = a.transport_info(id).unwrap();
    assert_eq!((info.state, info.rtt_us), (State::Established, Some(5_000)));

    // Passive SYN-ACK discard.
    let (mut a, mut b) = (endpoint(), endpoint());
    b.enable_output_reservations().unwrap();
    let listener = b.listen(addr4(2, 8080), 4).unwrap();
    a.connect(0, addr4(1, 40000), addr4(2, 8080)).unwrap();
    let syn = a.poll_transmit(0, &mut bytes, 16).unwrap().packet.unwrap();
    b.input(1, syn.ip, &bytes[..syn.len]).unwrap();
    let (out, token) = b.poll_reserved_transmit(1, &mut bytes, 16).unwrap();
    let p = out.packet.unwrap();
    let (iss, flags, _) = segment(p, &bytes);
    assert_eq!(flags & (SYN | wire::ACK), SYN | wire::ACK);
    let child = p.connection.expect("SYN-RECEIVED child");
    let rto = b.transport_info(child).unwrap().rto_us;
    let failed = 3_000_001;
    assert!(b.discard_unsubmitted(failed, token.unwrap(), Some(crate::NetworkError::SoftUnreachable), crate::DropReason::NeighFailed).unwrap());
    assert!(!b.is_output_reserved(child));
    let info = b.transport_info(child).unwrap();
    assert_eq!((info.state, info.retransmitted, info.rto_backoff, info.rto_us), (State::SynReceived, 0, 0, rto));
    assert!(b.next_deadline().is_some_and(|at| at >= failed + rto));
    b.on_timeout(failed + rto - 1, 16).unwrap();
    assert!(b.poll_reserved_transmit(failed + rto - 1, &mut bytes, 16).unwrap().1.is_none());
    let retry = failed + rto;
    b.on_timeout(retry, 16).unwrap();
    let (out, token) = b.poll_reserved_transmit(retry, &mut bytes, 16).unwrap();
    let p = out.packet.unwrap();
    assert_eq!(segment(p, &bytes).0, iss);
    assert!(b.accept_transmit(retry, token.unwrap()).unwrap());
    assert_eq!(b.transport_info(child).unwrap().retransmitted, 0);
    a.input(retry + 1, p.ip, &bytes[..p.len]).unwrap();
    let ack = a.poll_transmit(retry + 1, &mut bytes, 16).unwrap().packet.unwrap();
    b.input(retry + 2, ack.ip, &bytes[..ack.len]).unwrap();
    assert_eq!((b.accept(listener).unwrap(), b.state(child).unwrap()), (child, State::Established));
}

#[test]
fn repeatedly_discarded_syn_ends_at_deadline_with_error() {
    let mut a = endpoint();
    a.enable_output_reservations().unwrap();
    let id = a.connect(0, addr4(1, 40000), addr4(2, 8080)).unwrap();
    let mut bytes = [0; 2048];
    let (mut now, mut attempts, mut error) = (0, 0u64, false);
    while a.close_reason(id).unwrap().is_none() {
        let (out, token) = a.poll_reserved_transmit(now, &mut bytes, 16).unwrap();
        if let Some(token) = token {
            assert_ne!(segment(out.packet.unwrap(), &bytes).1 & SYN, 0);
            attempts += 1;
            let rto = a.transport_info(id).unwrap().rto_us;
            now += 3_000_000;
            assert!(a.discard_unsubmitted(now, token, Some(crate::NetworkError::SoftUnreachable), crate::DropReason::NeighFailed).unwrap());
            error |= soft_error(&mut a, id);
            assert!(a.next_deadline().is_some_and(|at| at >= now + rto));
        } else {
            now = a.next_deadline().unwrap();
            a.on_timeout(now, 16).unwrap();
        }
        assert!(attempts < 1_000);
    }
    let deadline = a.config.connection.user_timeout_us.max(180_000_000);
    assert!(error);
    assert_eq!(a.close_reason(id).unwrap(), Some(crate::CloseReason::TimedOut));
    assert!((deadline..deadline + 4_000_000).contains(&now));
    assert_eq!((attempts, a.transport_info(id).unwrap().retransmitted), (deadline.div_ceil(4_000_000), 0));
}

#[test]
fn discarded_fin_pure_ack_reset_and_retransmission() {
    let mut bytes = [0; 2048];

    // FIN discard restores selection.
    let (mut a, _, id, _) = established();
    let rto = a.transport_info(id).unwrap().rto_us;
    a.shutdown(id).unwrap();
    let (out, token) = a.poll_reserved_transmit(10, &mut bytes, 16).unwrap();
    let (fin, flags, _) = segment(out.packet.unwrap(), &bytes);
    assert!(flags & wire::FIN != 0 && a.state(id).unwrap() == State::FinWait1);
    assert!(a.discard_unsubmitted(10, token.unwrap(), None, crate::DropReason::NeighFailed).unwrap());
    assert_eq!((a.state(id).unwrap(), a.transport_info(id).unwrap().unacked), (State::Established, 0));
    let retry = a.next_deadline().unwrap();
    assert!(retry >= 10 + rto);
    assert!(a.poll_reserved_transmit(retry - 1, &mut bytes, 16).unwrap().0.packet.is_none());
    a.on_timeout(retry, 16).unwrap();
    let (out, token) = a.poll_reserved_transmit(retry, &mut bytes, 16).unwrap();
    let (again, flags, _) = segment(out.packet.unwrap(), &bytes);
    assert_eq!((again, flags & wire::FIN), (fin, wire::FIN));
    assert!(a.accept_transmit(retry, token.unwrap()).unwrap());
    assert_eq!((a.state(id).unwrap(), a.transport_info(id).unwrap().retransmitted), (State::FinWait1, 0));

    // Pure ACK and RST discards are dropped without retry.
    let (mut a, mut b, id, peer) = established();
    b.write(peer, &[3; 100]).unwrap();
    let p = b.poll_transmit(2, &mut bytes, 16).unwrap().packet.unwrap();
    a.input(2, p.ip, &bytes[..p.len]).unwrap();
    a.read(id, &mut [0; 100]).unwrap();
    let (mut t, mut token) = (2, None);
    while token.is_none() {
        a.on_timeout(t, 16).unwrap();
        let (out, attempt) = a.poll_reserved_transmit(t, &mut bytes, 16).unwrap();
        if let Some(p) = out.packet {
            let (_, flags, len) = segment(p, &bytes);
            assert_eq!((flags & (SYN | wire::FIN | RST), len), (0, 0));
        }
        token = attempt;
        t = a.next_deadline().unwrap_or(t + 1).max(t + 1);
    }
    assert!(a.discard_unsubmitted(t, token.unwrap(), None, crate::DropReason::NeighFailed).unwrap());
    assert!(!a.is_output_reserved(id) && a.poll_reserved_transmit(t, &mut bytes, 16).unwrap().0.packet.is_none());
    a.abort(id).unwrap();
    let (out, token) = a.poll_reserved_transmit(t, &mut bytes, 16).unwrap();
    assert_ne!(segment(out.packet.unwrap(), &bytes).1 & RST, 0);
    assert!(a.discard_unsubmitted(t, token.unwrap(), None, crate::DropReason::NeighFailed).unwrap());
    assert!(!a.is_output_reserved(id) && a.poll_reserved_transmit(t, &mut bytes, 16).unwrap().0.packet.is_none());

    // Discarded retransmission leaves count/backoff intact and retries after RTO.
    let (mut a, mut b, id, peer) = established();
    a.write(id, &[5; 600]).unwrap();
    let (out, token) = a.poll_reserved_transmit(2, &mut bytes, 16).unwrap();
    let (start, _, len) = segment(out.packet.unwrap(), &bytes);
    assert_eq!(len, 600);
    assert!(a.accept_transmit(2, token.unwrap()).unwrap());
    let expiry = a.next_deadline().unwrap();
    a.on_timeout(expiry, 16).unwrap();
    let timed_out = a.transport_info(id).unwrap();
    let (out, token) = a.poll_reserved_transmit(expiry, &mut bytes, 16).unwrap();
    assert_eq!(segment(out.packet.unwrap(), &bytes).0, start);
    let failed = expiry + 3_000_000;
    assert!(a.discard_unsubmitted(failed, token.unwrap(), Some(crate::NetworkError::SoftUnreachable), crate::DropReason::NeighFailed).unwrap());
    assert!(!a.is_output_reserved(id) && soft_error(&mut a, id));
    let info = a.transport_info(id).unwrap();
    assert_eq!((info.retransmitted, info.rto_backoff, a.close_reason(id).unwrap()), (timed_out.retransmitted, timed_out.rto_backoff, None));
    let (rto, mut now) = (info.rto_us, failed);
    let (p, token) = loop {
        a.on_timeout(now, 16).unwrap();
        let (out, token) = a.poll_reserved_transmit(now, &mut bytes, 16).unwrap();
        if let Some(p) = out.packet { break (p, token.unwrap()); }
        now = a.next_deadline().unwrap().max(now + 1);
        assert!(now < failed + 10 * rto);
    };
    assert!(now >= failed + rto && segment(p, &bytes).0 == start);
    assert!(a.accept_transmit(now, token).unwrap());
    b.input(now, p.ip, &bytes[..p.len]).unwrap();
    assert_eq!(b.readable_bytes(peer).unwrap(), 600);
}

#[test]
fn synchronous_refusal_of_fresh_data_is_not_counted_sent() {
    for refusals in [true, false] {
        let (mut a, _, id, _) = established();
        a.set_local_transmit_refusals(refusals);
        assert_eq!(a.local_transmit_refusals(), refusals);
        let mut bytes = [0; 2048];
        a.write(id, &[7; 300]).unwrap();
        let (out, token) = a.poll_reserved_transmit(2, &mut bytes, 16).unwrap();
        let (start, _, len) = segment(out.packet.unwrap(), &bytes);
        assert_eq!(len, 300);
        assert_eq!(a.reject_local_output(3, token.unwrap()).unwrap(), refusals);
        if !refusals {
            assert!(a.is_output_reserved(id) && a.drop_counts().total() == 0);
            continue;
        }
        let info = a.transport_info(id).unwrap();
        assert!(!a.is_output_reserved(id) && a.drop_counts()[crate::DropReason::BackendRefused] == 1);
        assert_eq!((info.unacked, info.notsent_bytes, info.retransmitted, info.rto_backoff), (0, 300, 0, 0));
        let (mut retry, mut sent) = (3, None);
        for _ in 0..8 {
            retry = a.next_deadline().unwrap();
            a.on_timeout(retry, 16).unwrap();
            let (out, tok) = a.poll_reserved_transmit(retry, &mut bytes, 16).unwrap();
            if let Some(p) = out.packet { sent = Some((p, tok.unwrap())); break; }
        }
        let (p, token) = sent.unwrap();
        assert_eq!(a.transport_info(id).unwrap().resource_probes, 1);
        assert_eq!(segment(p, &bytes), (start, wire::ACK | wire::PSH, 300));
        assert!(a.accept_transmit(retry, token).unwrap());
        assert_eq!(a.transport_info(id).unwrap().total_retrans, 0);
    }
}
