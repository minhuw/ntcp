// SPDX-License-Identifier: MIT
extern crate std;
use super::*;
use crate::test_support::{addr4, establish_endpoints, make_endpoint};
use crate::{DropReason, NetworkError};

fn ep_cfg() -> EndpointConfig {
    EndpointConfig { max_connections: 8, max_listeners: 2, connection: ConnectionConfig { mss: 1000, nagle: false, ..Default::default() }, ..Default::default() }
}
fn endpoint() -> Endpoint { make_endpoint(ep_cfg(), 1, 0) }
fn seg_of(p: Transmit, bytes: &[u8]) -> (u32, u8, usize) { let s = wire::parse(p.ip, &bytes[..p.len]).unwrap(); (s.header.sequence, s.header.flags, s.payload.len()) }
fn soft_err(a: &mut Endpoint, id: ConnectionId) -> bool {
    core::iter::from_fn(|| a.next_event()).any(|ev| matches!(ev, Event::Connection(o, e) if o == id && e.network_error == Some(NetworkError::SoftUnreachable)))
}
fn established() -> (Endpoint, Endpoint, ConnectionId, ConnectionId) {
    let (mut a, b, c, s) = establish_endpoints(ep_cfg(), ep_cfg(), 1); a.enable_output_reservations().unwrap(); (a, b, c, s)
}
fn poll_res(e: &mut Endpoint, now: Instant, buf: &mut [u8]) -> Option<(Transmit, crate::TransmitAttempt)> {
    let (out, tok) = e.poll_reserved_transmit(now, buf, 16).unwrap(); Some((out.packet?, tok.unwrap()))
}
fn discard(e: &mut Endpoint, now: Instant, tok: crate::TransmitAttempt, err: Option<NetworkError>) -> bool {
    e.discard_unsubmitted(now, tok, err, DropReason::NeighFailed).unwrap()
}

#[test]
fn discarded_syn_syn_ack_and_repeated_syn_retry_without_departure() {
    let mut bytes = [0; 2048];
    for passive in [false, true] {
        let (mut a, mut b) = (endpoint(), endpoint());
        let l = b.listen(addr4(2, 8080), 4).unwrap();
        let (mut sender, mut peer, id, failed) = if !passive {
            a.enable_output_reservations().unwrap(); let id = a.connect(0, addr4(1, 40000), addr4(2, 8080)).unwrap(); (a, b, id, 3_000_000)
        } else {
            b.enable_output_reservations().unwrap(); a.connect(0, addr4(1, 40000), addr4(2, 8080)).unwrap();
            let syn = a.poll_transmit(0, &mut bytes, 16).unwrap().packet.unwrap(); b.input(1, syn.ip, &bytes[..syn.len]).unwrap();
            (b, a, ConnectionId { slot: 0, generation: 0 }, 3_000_001)
        };
        let (p, tok) = poll_res(&mut sender, u64::from(passive), &mut bytes).unwrap();
        let (iss, flags, _) = seg_of(p, &bytes);
        let id = if passive { assert_eq!(flags & (SYN | wire::ACK), SYN | wire::ACK); p.connection.unwrap() } else { assert_ne!(flags & SYN, 0); id };
        let rto = sender.transport_info(id).unwrap().rto_us;
        assert!(discard(&mut sender, failed, tok, Some(NetworkError::SoftUnreachable)) && !sender.is_output_reserved(id));
        if !passive { assert!(!discard(&mut sender, failed, tok, None) && !sender.accept_transmit(failed, tok).unwrap() && soft_err(&mut sender, id) && sender.close_reason(id).unwrap().is_none()); }
        let info = sender.transport_info(id).unwrap();
        assert_eq!((info.state, info.retransmitted, info.rto_backoff, info.rto_us), (if passive { State::SynReceived } else { State::SynSent }, 0, 0, rto));
        assert!(sender.next_deadline().is_some_and(|at| at >= failed + rto));
        sender.on_timeout(failed + rto - 1, 16).unwrap(); assert!(poll_res(&mut sender, failed + rto - 1, &mut bytes).is_none());
        let retry = failed + rto; sender.on_timeout(retry, 16).unwrap();
        let (p, tok) = poll_res(&mut sender, retry, &mut bytes).unwrap();
        assert!(seg_of(p, &bytes).0 == iss && sender.accept_transmit(retry, tok).unwrap());
        let info = sender.transport_info(id).unwrap(); assert_eq!((info.retransmitted, info.rto_backoff, info.rto_us), (0, 0, rto));
        peer.input(retry + 1, p.ip, &bytes[..p.len]).unwrap();
        let rep = peer.poll_transmit(retry + 1, &mut bytes, 16).unwrap().packet.unwrap();
        sender.input(retry + if passive { 2 } else { 5_000 }, rep.ip, &bytes[..rep.len]).unwrap();
        if passive { assert_eq!((sender.accept(l).unwrap(), sender.state(id).unwrap()), (id, State::Established)); }
        else { let info = sender.transport_info(id).unwrap(); assert_eq!((info.state, info.rtt_us), (State::Established, Some(5_000))); }
    }

    let mut a = endpoint(); a.enable_output_reservations().unwrap(); let id = a.connect(0, addr4(1, 40000), addr4(2, 8080)).unwrap();
    let (mut now, mut attempts, mut error) = (0, 0u64, false);
    while a.close_reason(id).unwrap().is_none() {
        if let Some((p, tok)) = poll_res(&mut a, now, &mut bytes) {
            assert_ne!(seg_of(p, &bytes).1 & SYN, 0); attempts += 1; let rto = a.transport_info(id).unwrap().rto_us; now += 3_000_000;
            assert!(discard(&mut a, now, tok, Some(NetworkError::SoftUnreachable)) && a.next_deadline().is_some_and(|at| at >= now + rto));
            error |= soft_err(&mut a, id);
        } else { now = a.next_deadline().unwrap(); a.on_timeout(now, 16).unwrap(); }
        assert!(attempts < 1_000);
    }
    let dl = a.config.connection.user_timeout_us.max(180_000_000);
    assert!(error && a.close_reason(id).unwrap() == Some(crate::CloseReason::TimedOut) && (dl..dl + 4_000_000).contains(&now));
    assert_eq!((attempts, a.transport_info(id).unwrap().retransmitted), (dl.div_ceil(4_000_000), 0));
}

#[test]
fn discarded_fin_ack_rst_retransmission_and_local_refusal() {
    let mut bytes = [0; 2048];
    let (mut a, _, id, _) = established(); let rto = a.transport_info(id).unwrap().rto_us; a.shutdown(id).unwrap();
    let (p, tok) = poll_res(&mut a, 10, &mut bytes).unwrap(); let (fin, flags, _) = seg_of(p, &bytes);
    assert!(flags & wire::FIN != 0 && a.state(id).unwrap() == State::FinWait1 && discard(&mut a, 10, tok, None));
    assert_eq!((a.state(id).unwrap(), a.transport_info(id).unwrap().unacked), (State::Established, 0));
    let retry = a.next_deadline().unwrap(); assert!(retry >= 10 + rto && poll_res(&mut a, retry - 1, &mut bytes).is_none());
    a.on_timeout(retry, 16).unwrap(); let (p, tok) = poll_res(&mut a, retry, &mut bytes).unwrap();
    assert!((seg_of(p, &bytes).0, seg_of(p, &bytes).1 & wire::FIN) == (fin, wire::FIN) && a.accept_transmit(retry, tok).unwrap());
    assert_eq!((a.state(id).unwrap(), a.transport_info(id).unwrap().retransmitted), (State::FinWait1, 0));

    let (mut a, mut b, id, peer) = established(); b.write(peer, &[3; 100]).unwrap();
    let p = b.poll_transmit(2, &mut bytes, 16).unwrap().packet.unwrap(); a.input(2, p.ip, &bytes[..p.len]).unwrap(); a.read(id, &mut [0; 100]).unwrap();
    let (mut t, mut tok) = (2, None);
    while tok.is_none() {
        a.on_timeout(t, 16).unwrap();
        if let Some((p, att)) = poll_res(&mut a, t, &mut bytes) { let (_, fl, len) = seg_of(p, &bytes); assert_eq!((fl & (SYN | wire::FIN | RST), len), (0, 0)); tok = Some(att); }
        else { t = a.next_deadline().unwrap_or(t + 1).max(t + 1); }
    }
    assert!(discard(&mut a, t, tok.unwrap(), None) && !a.is_output_reserved(id) && poll_res(&mut a, t, &mut bytes).is_none());
    a.abort(id).unwrap(); let (p, tok) = poll_res(&mut a, t, &mut bytes).unwrap();
    assert!(seg_of(p, &bytes).1 & RST != 0 && discard(&mut a, t, tok, None) && !a.is_output_reserved(id) && poll_res(&mut a, t, &mut bytes).is_none());

    let (mut a, mut b, id, peer) = established(); a.write(id, &[5; 600]).unwrap();
    let (p, tok) = poll_res(&mut a, 2, &mut bytes).unwrap(); let (start, _, len) = seg_of(p, &bytes);
    assert!(len == 600 && a.accept_transmit(2, tok).unwrap());
    let expiry = a.next_deadline().unwrap(); a.on_timeout(expiry, 16).unwrap(); let timed_out = a.transport_info(id).unwrap();
    let (p, tok) = poll_res(&mut a, expiry, &mut bytes).unwrap(); assert_eq!(seg_of(p, &bytes).0, start);
    let failed = expiry + 3_000_000; assert!(discard(&mut a, failed, tok, Some(NetworkError::SoftUnreachable)) && !a.is_output_reserved(id) && soft_err(&mut a, id));
    let info = a.transport_info(id).unwrap(); assert_eq!((info.retransmitted, info.rto_backoff, a.close_reason(id).unwrap()), (timed_out.retransmitted, timed_out.rto_backoff, None));
    let (rto, mut now) = (info.rto_us, failed);
    let (p, tok) = loop { a.on_timeout(now, 16).unwrap(); if let Some(x) = poll_res(&mut a, now, &mut bytes) { break x; } now = a.next_deadline().unwrap().max(now + 1); assert!(now < failed + 10 * rto); };
    assert!(now >= failed + rto && seg_of(p, &bytes).0 == start && a.accept_transmit(now, tok).unwrap());
    b.input(now, p.ip, &bytes[..p.len]).unwrap(); assert_eq!(b.readable_bytes(peer).unwrap(), 600);

    for refusals in [true, false] {
        let (mut a, _, id, _) = established(); a.set_local_transmit_refusals(refusals); assert_eq!(a.local_transmit_refusals(), refusals);
        a.write(id, &[7; 300]).unwrap(); let (p, tok) = poll_res(&mut a, 2, &mut bytes).unwrap(); let (start, _, len) = seg_of(p, &bytes);
        assert!(len == 300 && a.reject_local_output(3, tok).unwrap() == refusals);
        if !refusals { assert!(a.is_output_reserved(id) && a.drop_counts().total() == 0); continue; }
        let info = a.transport_info(id).unwrap();
        assert!(!a.is_output_reserved(id) && a.drop_counts()[DropReason::BackendRefused] == 1 && (info.unacked, info.notsent_bytes, info.retransmitted, info.rto_backoff) == (0, 300, 0, 0));
        let (mut retry, mut sent) = (3, None);
        for _ in 0..8 { retry = a.next_deadline().unwrap(); a.on_timeout(retry, 16).unwrap(); if let Some(x) = poll_res(&mut a, retry, &mut bytes) { sent = Some(x); break; } }
        let (p, tok) = sent.unwrap();
        assert_eq!((a.transport_info(id).unwrap().resource_probes, seg_of(p, &bytes)), (1, (start, wire::ACK | wire::PSH, 300)));
        assert!(a.accept_transmit(retry, tok).unwrap() && a.transport_info(id).unwrap().total_retrans == 0);
    }
}
