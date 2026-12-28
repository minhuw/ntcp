use super::*;
use crate::test_support::encode_seg;

fn recorded(e: &mut Endpoint, f: impl FnOnce(&mut Endpoint)) -> Vec<DropReason> {
    let before = e.drop_counts(); f(e); let after = e.drop_counts(); assert_eq!(after.total(), e.drops().total());
    DropReason::ALL.iter().flat_map(|&r| core::iter::repeat_n(r, (after[r] - before[r]) as usize)).collect()
}
fn ts_cfg() -> EndpointConfig { cfg_with(|c| c.connection.timestamps = true) }
fn ab() -> IpMetadata { let (l, r) = addresses(); ip_meta(l, r) }
fn seg_bytes(h: wire::Header, ts: Option<(u32, u32)>, payload: &[u8]) -> Vec<u8> { encode_seg(ab(), h, wire::Options { timestamps: ts, ..Default::default() }, payload) }

struct Pair { a: Endpoint, b: Endpoint, client: ConnectionId, server: ConnectionId, next: wire::Header, ts: (u32, u32) }
impl Pair {
    fn new() -> Self {
        let (mut a, mut b, l, client) = pair_cfg(ts_cfg()); pump(&mut a, &mut b, 1_000); let server = b.accept(l).unwrap();
        assert_eq!(a.write(client, b"data").unwrap(), 4); let sent = packets(&mut a, 2_000); let s = seg(&sent[0]);
        let next = wire::Header { sequence: s.header.sequence.wrapping_add(4), flags: wire::ACK, ..s.header };
        let ts = s.options.timestamps.unwrap(); deliver(&mut b, 2_000, sent); pump(&mut a, &mut b, 2_000);
        Self { a, b, client, server, next, ts }
    }
    fn input_b(&mut self, bytes: &[u8]) -> Vec<DropReason> { recorded(&mut self.b, |b| { b.input(3_000, ab(), bytes).unwrap(); }) }
    fn with(&mut self, f: impl FnOnce(&mut wire::Header), payload: &[u8]) -> Vec<DropReason> {
        let mut h = self.next; f(&mut h); self.input_b(&seg_bytes(h, Some(self.ts), payload))
    }
}
fn syns(b: &mut Endpoint, count: u16) -> Vec<DropReason> {
    let (mut a, (local, remote)) = (ep(ts_cfg(), 7), addresses());
    for n in 0..count { a.connect(0, port_addr(local, 42_000 + n), remote).unwrap(); }
    let sent = packets(&mut a, 0); assert_eq!(sent.len(), usize::from(count)); recorded(b, |b| deliver(b, 0, sent))
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.3
//= type=test
//# This prevents connection state and replies from being erroneously
//# generated, and implementers should note that this guidance is
//# applicable to all incoming segments, not just SYNs, as specifically
//# indicated in RFC 1122.
#[test]
fn endpoint_drop_reasons_wire_policy_state_time_wait_egress_and_feed() {
    use DropReason as D;
    let ((local, remote), mut p) = (addresses(), Pair::new());
    let ba = ip_meta(remote, local);
    assert_eq!((p.with(|_| {}, &[]), p.with(|_| {}, b"more"), p.with(|h| h.destination_port = 9, &[])), (vec![], vec![], vec![D::NoSocket]));
    assert_eq!((p.input_b(&flip_csum(seg_bytes(p.next, Some(p.ts), b"x"))), p.b.checksum_errors()), (vec![D::TcpCsum], 1));
    let ok = seg_bytes(p.next, Some(p.ts), &[]);
    assert_eq!((p.input_b(&ok[..12]), p.input_b(&vec![0; 70_000])), (vec![D::PktTooSmall], vec![D::PktTooBig]));
    let mut bad_opt = enc(ab(), p.next, &[1, 1, 1, 1], &[]); bad_opt[20..24].copy_from_slice(&[1, 1, 5, 1]);
    let meta = RxPacketMetadata { tcp_checksum_verified: true, ..Default::default() };
    assert_eq!(recorded(&mut p.b, |b| { b.input_with_metadata(3_000, ab(), 0, Ipv4Options::default(), &bad_opt, meta).unwrap(); }), [D::TcpInvalidOption]);
    let mc = "224.0.0.1".parse().unwrap();
    for (ip, r) in [(IpMetadata { source: mc, ..ab() }, D::IpInvalidSource), (IpMetadata { destination: mc, ..ab() }, D::IpInvalidDest), (IpMetadata { source: "198.51.100.1".parse().unwrap(), ..ab() }, D::AddressPolicy)] {
        assert_eq!(recorded(&mut p.b, |b| in_drop(b, 3_000, ip, &ok)), [r]);
    }
    let (route, v6) = (completed_route(&[9]), IpMetadata { source: "2001:db8::1".parse().unwrap(), destination: "2001:db8::2".parse().unwrap() });
    for (ip, r) in [(ab(), D::IpSourceRouteRefused), (v6, D::IpInhdr)] { assert_eq!(recorded(&mut p.b, |b| { in_opt(b, 3_000, ip, route, &ok); }), [r]); }
    for (fl, r) in [(wire::RST, D::TcpReset), (wire::ACK, D::TcpFlags), (wire::FIN, D::TcpFlags)] { assert_eq!(p.with(|h| { h.source_port = 41_000; h.flags = fl; }, &[]), [r]); }

    let mut b = ep(ts_cfg(), 2); b.listen(remote, 0).unwrap(); assert_eq!((syns(&mut b, 2), b.listen_drops()), (vec![D::TcpSynQueueOverflow], 1));
    let (mut a, mut b) = (ep(ts_cfg(), 1), ep(ts_cfg(), 2)); b.listen(remote, 0).unwrap(); a.connect(0, local, remote).unwrap(); pump(&mut a, &mut b, 0);
    assert_eq!((syns(&mut b, 1), b.listen_overflows(), b.listen_drops()), (vec![D::TcpListenOverflow], 1, 1));
    for (c, bl, exp) in [(cfg_with(|c| { c.connection.timestamps = true; c.max_connections = 1; }), 1, D::TcpConnectionLimit), (cfg_with(|c| { c.connection.timestamps = true; c.max_buffer_bytes = connection_charge(c) + reserve_for(c, 1); }), 4, D::MemoryRefused)] {
        let mut b = ep(c, 2); b.listen(remote, bl).unwrap(); assert_eq!(syns(&mut b, 2), [exp]);
    }

    let mut a = ep(ts_cfg(), 1); a.connect(0, local, remote).unwrap(); let sh = hdr(&packets(&mut a, 0)[0]);
    let bad_sa = encode_seg(ba, raw_hdr(sh.destination_port, sh.source_port, 1_000, sh.sequence.wrapping_add(1_000), wire::SYN | wire::ACK), Default::default(), &[]);
    assert_eq!(recorded(&mut a, |a| { a.input(1, ba, &bad_sa).unwrap(); }), [D::TcpInvalidAckSequence]);

    let mut p = Pair::new();
    assert_eq!((p.input_b(&seg_bytes(p.next, Some((p.ts.0.wrapping_sub(10_000), p.ts.1)), b"x")), p.input_b(&seg_bytes(p.next, None, b"x"))), (vec![D::TcpRfc7323Paws], vec![D::TcpMissingTimestamp]));
    assert_eq!((p.with(|h| h.flags = wire::SYN, &[]), p.with(|h| h.sequence = h.sequence.wrapping_sub(4), b"data"), p.with(|h| h.sequence = h.sequence.wrapping_sub(100), b"data"), p.with(|h| h.sequence = h.sequence.wrapping_add(100_000), b"data")), (vec![D::TcpInvalidSyn], vec![D::TcpOldData], vec![D::TcpOldSequence], vec![D::TcpInvalidSequence]));
    assert_eq!((p.with(|h| h.sequence = h.sequence.wrapping_add(8), b"late"), p.with(|h| h.sequence = h.sequence.wrapping_add(8), b"late")), (vec![], vec![D::TcpOfoMerge]));
    assert_eq!((p.with(|h| h.acknowledgment = h.acknowledgment.wrapping_sub(100_000), &[]), p.with(|h| h.acknowledgment = h.acknowledgment.wrapping_add(100_000), &[]), p.with(|h| h.flags = wire::PSH, &[]), p.with(|h| { h.flags = wire::RST; h.sequence = h.sequence.wrapping_add(10); }, &[]), p.b.state(p.server)), (vec![D::TcpTooOldAck], vec![D::TcpAckUnsentData], vec![D::TcpFlags], vec![D::TcpReset], Ok(State::Established)));

    let mut p = Pair::new(); p.b.abort(p.server).unwrap(); assert_eq!(p.with(|_| {}, b"x"), [D::TcpClose]);
    let mut p = Pair::new(); p.b.read(p.server, &mut [0; 16]).unwrap(); p.b.close(p.server).unwrap(); assert_eq!(p.with(|_| {}, b"x"), [D::TcpAbortOnData]);
    let mut p = Pair::new(); p.a.shutdown(p.client).unwrap(); pump(&mut p.a, &mut p.b, 2_500); p.ts.0 = p.ts.0.wrapping_add(1_000);
    assert_eq!((p.b.state(p.server), p.with(|h| h.sequence = h.sequence.wrapping_add(1), b"x")), (Ok(State::CloseWait), vec![D::TcpOverWindow]));
    let mut p = Pair::new();
    for _ in 0..64 { let _ = p.a.write(p.client, &[7; 256]); pump(&mut p.a, &mut p.b, 2_500); }
    let mut held = p.b.readable_bytes(p.server).unwrap(); p.next.sequence = p.next.sequence.wrapping_add(held as u32 - 4); p.ts.0 = p.ts.0.wrapping_add(1_000);
    while held < 1024 { assert_eq!(p.with(|_| {}, &[7; 16]), []); let now = p.b.readable_bytes(p.server).unwrap(); assert!(now > held); p.next.sequence = p.next.sequence.wrapping_add((now - held) as u32); held = now; }
    assert_eq!(p.with(|_| {}, b"x"), [D::TcpZeroWindow]);

    let (mut b, _, sv, ip, h, ts) = time_wait_endpoint_with(ts_cfg(), false); b.release(sv).unwrap();
    for (s, exp) in [(tw_segment(ip, h, h.acknowledgment, h.sequence, wire::ACK, Some((ts.wrapping_sub(10_000), 0))), D::TcpRfc7323TwPaws), (tw_segment(ip, h, h.acknowledgment, 0, wire::SYN, Some((ts, 0))), D::TcpInvalidSyn)] {
        assert_eq!(recorded(&mut b, |b| { b.input(4_000, ip, &s).unwrap(); }), [exp]);
    }
    let reserve = |p: &mut Pair| { p.a.enable_output_reservations().unwrap(); p.a.write(p.client, b"tail").unwrap(); p.a.poll_reserved_transmit_for(3_000, p.client, &mut [0; 2048], 16).unwrap().1.unwrap() };
    let mut p = Pair::new(); let att = reserve(&mut p); assert_eq!(recorded(&mut p.a, |a| assert!(a.abandon_transmit(att).unwrap())), [D::SocketClose]);
    for r in [D::NeighFailed, D::NeighQueueFull] { let mut p = Pair::new(); let att = reserve(&mut p); assert_eq!(recorded(&mut p.a, |a| assert!(a.discard_unsubmitted(3_000, att, None, r).unwrap())), [r]); }
    let mut p = Pair::new(); p.a.enable_output_reservations().unwrap();
    let s = encode_seg(ba, wire::Header { source_port: p.next.destination_port, destination_port: 9, ..p.next }, Default::default(), &[]);
    assert_eq!(recorded(&mut p.a, |a| { a.input(3_000, ba, &s).unwrap(); }), [D::NoSocket]);
    let (poll, att) = p.a.poll_reserved_transmit(3_000, &mut [0; 256], 16).unwrap();
    assert_eq!((poll.packet.unwrap().connection, recorded(&mut p.a, |a| assert!(a.reject_unsubmitted(att.unwrap()).unwrap()))), (None, vec![D::StaleEgress]));

    let mut p = Pair::new(); assert_eq!(p.b.drops().feed_capacity(), 0); p.b.drops_mut().set_feed(2).unwrap();
    for _ in 0..3 { p.with(|h| h.flags = wire::SYN, &[]); }
    let ev = p.b.drops_mut().take_event().unwrap();
    assert_eq!((ev.reason, ev.at, ev.len, ev.subject), (D::TcpInvalidSyn, 3_000, 32, DropSubject::Transport { protocol: 6, source: local, destination: remote }));
    assert!(p.b.drops_mut().take_event().is_some() && p.b.drops_mut().take_event().is_none() && (p.b.drops().feed_lost(), p.b.drop_counts()[D::TcpInvalidSyn]) == (1, 3));
}

// An ACK that is refused and gets no answer leaves the endpoint nothing to send, but its count
// arrives all the same. Both kinds share one answer in 500 ms.
#[test]
fn refused_acks_without_an_answer_are_counted() {
    let mut p = Pair::new(); packets(&mut p.b, 3_000);
    for skipped in 0..3 {
        assert_eq!(p.with(|h| h.sequence = h.sequence.wrapping_add(1 << 20), &[]), [DropReason::TcpInvalidSequence]);
        assert_eq!(packets(&mut p.b, 3_000).len(), usize::from(skipped == 0));
        assert_eq!(p.b.loss_counters().acks_skipped_seq, skipped);
    }
    let old = seg_bytes(p.next, Some((p.ts.0.wrapping_sub(10_000), p.ts.1)), &[]);
    assert_eq!((p.input_b(&old), packets(&mut p.b, 3_000).len()), (vec![DropReason::TcpRfc7323Paws], 0));
    let counts = p.b.loss_counters();
    assert_eq!((counts.acks_skipped_seq, counts.acks_skipped_paws), (2, 1));
}

// The client's FIN comes once more and acknowledges the server's. In LAST-ACK that ends the
// connection: the segment has been used, nothing is sent, and neither work nor a timer is left. In
// CLOSING it is refused as before, and its answer goes out from TIME-WAIT.
#[test]
fn a_repeated_fin_closes_silently_and_is_answered_from_time_wait() {
    for closing in [false, true] {
        let mut p = Pair::new(); packets(&mut p.b, 3_000);
        let first = p.next.acknowledgment;
        if closing { p.b.shutdown(p.server).unwrap(); assert_eq!(packets(&mut p.b, 3_000).len(), 1); }
        assert_eq!(p.with(|h| h.flags |= wire::FIN, &[]), []);
        if !closing { p.b.shutdown(p.server).unwrap(); }
        packets(&mut p.b, 3_000);
        assert_eq!(p.b.state(p.server), Ok(if closing { State::Closing } else { State::LastAck }));

        let again = |h: &mut wire::Header| { h.flags |= wire::FIN; h.acknowledgment = first.wrapping_add(1); };
        let dropped = p.with(again, &[]);
        let sent: Vec<_> = packets(&mut p.b, 3_000).iter().map(|b| seg(b).header).collect();
        if closing {
            assert_eq!((p.b.state(p.server), dropped), (Ok(State::TimeWait), vec![DropReason::TcpOldSequence]));
            assert_eq!(sent.len(), 1);
            assert_eq!((sent[0].flags, sent[0].sequence), (wire::ACK, first.wrapping_add(1)));
            assert_eq!(sent[0].acknowledgment, p.next.sequence.wrapping_add(1));
        } else {
            assert_eq!((p.b.state(p.server), dropped), (Ok(State::Closed), vec![]));
            assert_eq!((sent.len(), p.b.next_deadline()), (0, None));
            let polled = p.b.poll_transmit(3_000, &mut [0; 2_048], 64).unwrap();
            assert!(polled.packet.is_none() && !polled.more_work);
        }
    }
}
