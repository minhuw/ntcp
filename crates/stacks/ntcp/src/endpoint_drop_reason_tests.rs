use super::*;
use crate::test_support::{encode_seg, seg_hdr};

fn recorded(e: &mut Endpoint, f: impl FnOnce(&mut Endpoint)) -> Vec<DropReason> {
    let before = e.drop_counts();
    f(e);
    let after = e.drop_counts();
    assert_eq!(after.total(), e.drops().total());
    DropReason::ALL.iter().flat_map(|&r| core::iter::repeat_n(r, (after[r] - before[r]) as usize)).collect()
}

fn cfg() -> EndpointConfig { let mut c = config(); c.connection.timestamps = true; c }
fn ab() -> IpMetadata { IpMetadata { source: addresses().0.ip(), destination: addresses().1.ip() } }

struct Pair { a: Endpoint, b: Endpoint, client: ConnectionId, server: ConnectionId, next: wire::Header, ts: (u32, u32) }

fn pair() -> Pair {
    let (local, remote) = addresses();
    let (mut a, mut b) = (Endpoint::new(cfg(), [1; 32], 0, test_policy).unwrap(), Endpoint::new(cfg(), [2; 32], 0, test_policy).unwrap());
    let l = b.listen(remote, 4).unwrap(); let client = a.connect(0, local, remote).unwrap();
    pump(&mut a, &mut b, 1_000); let server = b.accept(l).unwrap();
    assert_eq!(a.write(client, b"data").unwrap(), 4);
    let sent = packets(&mut a, 2_000); let seg = wire::parse(sent[0].0, &sent[0].1).unwrap();
    let mut next = seg.header; next.sequence = next.sequence.wrapping_add(4); next.flags = wire::ACK;
    let ts = seg.options.timestamps.unwrap();
    deliver(&mut b, 2_000, sent); pump(&mut a, &mut b, 2_000);
    Pair { a, b, client, server, next, ts }
}

fn segment(h: wire::Header, ts: Option<(u32, u32)>, payload: &[u8]) -> Vec<u8> {
    encode_seg(ab(), h, wire::Options { timestamps: ts, ..Default::default() }, payload)
}

impl Pair {
    fn input_b(&mut self, bytes: &[u8]) -> Vec<DropReason> { recorded(&mut self.b, |b| { b.input(3_000, ab(), bytes).unwrap(); }) }
    fn with(&mut self, f: impl FnOnce(&mut wire::Header), payload: &[u8]) -> Vec<DropReason> {
        let mut h = self.next; f(&mut h); self.input_b(&segment(h, Some(self.ts), payload))
    }
}

fn syns(b: &mut Endpoint, count: u16) -> Vec<DropReason> {
    let (mut a, (local, remote)) = (Endpoint::new(cfg(), [7; 32], 0, test_policy).unwrap(), addresses());
    for n in 0..count { let mut l = local; l.set_port(42_000 + n); a.connect(0, l, remote).unwrap(); }
    let sent = packets(&mut a, 0); assert_eq!(sent.len(), usize::from(count));
    recorded(b, |b| deliver(b, 0, sent))
}

#[test]
fn wire_ip_policy_listener_and_capacity_drop_reasons() {
    let mut p = pair();
    assert_eq!((p.with(|_| {}, &[]), p.with(|_| {}, b"more"), p.with(|h| h.destination_port = 9, &[])), (vec![], vec![], vec![DropReason::NoSocket]));

    let mut bad = segment(p.next, Some(p.ts), b"x"); bad[16] ^= 0xff;
    assert_eq!((p.input_b(&bad), p.b.checksum_errors()), (vec![DropReason::TcpCsum], 1));

    let ok = segment(p.next, Some(p.ts), &[]);
    assert_eq!((p.input_b(&ok[..12]), p.input_b(&vec![0; 70_000])), (vec![DropReason::PktTooSmall], vec![DropReason::PktTooBig]));

    let mut bad_opt = vec![0; 24];
    let len = wire::encode(ab(), p.next, &[1, 1, 1, 1], &[], &mut bad_opt).unwrap();
    bad_opt[20..24].copy_from_slice(&[1, 1, 5, 1]);
    let meta = crate::RxPacketMetadata { tcp_checksum_verified: true, ..Default::default() };
    assert_eq!(recorded(&mut p.b, |b| { b.input_with_metadata(3_000, ab(), 0, Ipv4Options::default(), &bad_opt[..len], meta).unwrap(); }), [DropReason::TcpInvalidOption]);

    let mc = "224.0.0.1".parse().unwrap();
    for (ip, r) in [(IpMetadata { source: mc, ..ab() }, DropReason::IpInvalidSource), (IpMetadata { destination: mc, ..ab() }, DropReason::IpInvalidDest), (IpMetadata { source: "198.51.100.1".parse().unwrap(), ..ab() }, DropReason::AddressPolicy)] {
        assert_eq!(recorded(&mut p.b, |b| assert_eq!(b.input(3_000, ip, &ok), Ok(InputDisposition::Dropped))), [r]);
    }
    let route = completed_route(&[9]);
    let v6 = IpMetadata { source: "2001:db8::1".parse().unwrap(), destination: "2001:db8::2".parse().unwrap() };
    for (ip, r) in [(ab(), DropReason::IpSourceRouteRefused), (v6, DropReason::IpInhdr)] {
        assert_eq!(recorded(&mut p.b, |b| { b.input_with_ipv4_options(3_000, ip, 0, route, &ok).unwrap(); }), [r]);
    }
    for (fl, r) in [(wire::RST, DropReason::TcpReset), (wire::ACK, DropReason::TcpFlags), (wire::FIN, DropReason::TcpFlags)] {
        assert_eq!(p.with(|h| { h.source_port = 41_000; h.flags = fl; }, &[]), [r]);
    }

    let (local, remote) = addresses();
    let mut b = Endpoint::new(cfg(), [2; 32], 0, test_policy).unwrap(); b.listen(remote, 0).unwrap();
    assert_eq!((syns(&mut b, 2), b.listen_drops()), (vec![DropReason::TcpSynQueueOverflow], 1));

    let (mut a, mut b) = (Endpoint::new(cfg(), [1; 32], 0, test_policy).unwrap(), Endpoint::new(cfg(), [2; 32], 0, test_policy).unwrap());
    b.listen(remote, 0).unwrap(); a.connect(0, local, remote).unwrap(); pump(&mut a, &mut b, 0);
    assert_eq!((syns(&mut b, 1), b.listen_overflows(), b.listen_drops()), (vec![DropReason::TcpListenOverflow], 1, 1));

    let mut c = cfg(); c.max_connections = 1;
    let mut b = Endpoint::new(c, [2; 32], 0, test_policy).unwrap(); b.listen(remote, 1).unwrap();
    assert_eq!(syns(&mut b, 2), [DropReason::TcpConnectionLimit]);

    let mut c = cfg(); c.max_buffer_bytes = connection_charge(&c);
    let mut b = Endpoint::new(c, [2; 32], 0, test_policy).unwrap(); b.listen(remote, 4).unwrap();
    assert_eq!(syns(&mut b, 2), [DropReason::MemoryRefused]);
}

#[test]
fn connection_state_time_wait_egress_reservation_and_feed_drop_reasons() {
    let (mut a, (local, remote)) = (Endpoint::new(cfg(), [1; 32], 0, test_policy).unwrap(), addresses());
    a.connect(0, local, remote).unwrap(); let syn = packets(&mut a, 0);
    let sh = wire::parse(syn[0].0, &syn[0].1).unwrap().header;
    let ba = IpMetadata { source: remote.ip(), destination: local.ip() };
    let bad_sa = encode_seg(ba, seg_hdr(sh.destination_port, sh.source_port, 1_000, sh.sequence.wrapping_add(1_000), wire::SYN | wire::ACK, 1024), Default::default(), &[]);
    assert_eq!(recorded(&mut a, |a| { a.input(1, ba, &bad_sa).unwrap(); }), [DropReason::TcpInvalidAckSequence]);

    let mut p = pair();
    assert_eq!(p.input_b(&segment(p.next, Some((p.ts.0.wrapping_sub(10_000), p.ts.1)), b"x")), [DropReason::TcpRfc7323Paws]);
    assert_eq!(p.input_b(&segment(p.next, None, b"x")), [DropReason::TcpMissingTimestamp]);
    assert_eq!(p.with(|h| h.flags = wire::SYN, &[]), [DropReason::TcpInvalidSyn]);
    assert_eq!(p.with(|h| h.sequence = h.sequence.wrapping_sub(4), b"data"), [DropReason::TcpOldData]);
    assert_eq!(p.with(|h| h.sequence = h.sequence.wrapping_sub(100), b"data"), [DropReason::TcpOldSequence]);
    assert_eq!(p.with(|h| h.sequence = h.sequence.wrapping_add(100_000), b"data"), [DropReason::TcpInvalidSequence]);
    assert_eq!((p.with(|h| h.sequence = h.sequence.wrapping_add(8), b"late"), p.with(|h| h.sequence = h.sequence.wrapping_add(8), b"late")), (vec![], vec![DropReason::TcpOfoMerge]));
    assert_eq!(p.with(|h| h.acknowledgment = h.acknowledgment.wrapping_sub(100_000), &[]), [DropReason::TcpTooOldAck]);
    assert_eq!(p.with(|h| h.acknowledgment = h.acknowledgment.wrapping_add(100_000), &[]), [DropReason::TcpAckUnsentData]);
    assert_eq!(p.with(|h| h.flags = wire::PSH, &[]), [DropReason::TcpFlags]);
    assert_eq!(p.with(|h| { h.flags = wire::RST; h.sequence = h.sequence.wrapping_add(10); }, &[]), [DropReason::TcpReset]);
    assert_eq!(p.b.state(p.server), Ok(State::Established));

    let mut p = pair(); p.b.abort(p.server).unwrap(); assert_eq!(p.with(|_| {}, b"x"), [DropReason::TcpClose]);
    let mut p = pair(); p.b.read(p.server, &mut [0; 16]).unwrap(); p.b.close(p.server).unwrap(); assert_eq!(p.with(|_| {}, b"x"), [DropReason::TcpAbortOnData]);
    let mut p = pair(); p.a.shutdown(p.client).unwrap(); pump(&mut p.a, &mut p.b, 2_500); p.ts.0 = p.ts.0.wrapping_add(1_000);
    assert_eq!((p.b.state(p.server), p.with(|h| h.sequence = h.sequence.wrapping_add(1), b"x")), (Ok(State::CloseWait), vec![DropReason::TcpOverWindow]));

    let mut p = pair();
    for _ in 0..64 { let _ = p.a.write(p.client, &[7; 256]); pump(&mut p.a, &mut p.b, 2_500); }
    let mut held = p.b.readable_bytes(p.server).unwrap();
    p.next.sequence = p.next.sequence.wrapping_add(held as u32 - 4); p.ts.0 = p.ts.0.wrapping_add(1_000);
    while held < 1024 {
        assert_eq!(p.with(|_| {}, &[7; 16]), []);
        let now = p.b.readable_bytes(p.server).unwrap(); assert!(now > held);
        p.next.sequence = p.next.sequence.wrapping_add((now - held) as u32); held = now;
    }
    assert_eq!(p.with(|_| {}, b"x"), [DropReason::TcpZeroWindow]);

    // TIME-WAIT record, reservation discards, stateless StaleEgress, and drop feed.
    let (mut b, _, sv, ip, h, ts) = time_wait_endpoint_with(cfg(), false); b.release(sv).unwrap();
    let (seq, ack) = (h.acknowledgment, h.sequence);
    let old = tw_segment(ip, h, seq, ack, wire::ACK, Some((ts.wrapping_sub(10_000), 0)));
    let syn = tw_segment(ip, h, seq, 0, wire::SYN, Some((ts, 0)));
    assert_eq!(recorded(&mut b, |b| { b.input(4_000, ip, &old).unwrap(); }), [DropReason::TcpRfc7323TwPaws]);
    assert_eq!(recorded(&mut b, |b| { b.input(4_000, ip, &syn).unwrap(); }), [DropReason::TcpInvalidSyn]);

    let reserve = |p: &mut Pair| { p.a.enable_output_reservations().unwrap(); p.a.write(p.client, b"tail").unwrap(); p.a.poll_reserved_transmit_for(3_000, p.client, &mut [0; 2048], 16).unwrap().1.unwrap() };
    let mut p = pair(); let att = reserve(&mut p);
    assert_eq!(recorded(&mut p.a, |a| assert!(a.abandon_transmit(att).unwrap())), [DropReason::SocketClose]);
    for reason in [DropReason::NeighFailed, DropReason::NeighQueueFull] {
        let mut p = pair(); let att = reserve(&mut p);
        assert_eq!(recorded(&mut p.a, |a| assert!(a.discard_unsubmitted(3_000, att, None, reason).unwrap())), [reason]);
    }
    let mut p = pair(); p.a.enable_output_reservations().unwrap();
    let mut h = p.next; (h.source_port, h.destination_port) = (p.next.destination_port, 9);
    let seg = encode_seg(ba, h, Default::default(), &[]);
    assert_eq!(recorded(&mut p.a, |a| { a.input(3_000, ba, &seg).unwrap(); }), [DropReason::NoSocket]);
    let (poll, att) = p.a.poll_reserved_transmit(3_000, &mut [0; 256], 16).unwrap();
    assert_eq!((poll.packet.unwrap().connection, recorded(&mut p.a, |a| assert!(a.reject_unsubmitted(att.unwrap()).unwrap()))), (None, vec![DropReason::StaleEgress]));

    let mut p = pair(); assert_eq!(p.b.drops().feed_capacity(), 0); p.b.drops_mut().set_feed(2).unwrap();
    for _ in 0..3 { p.with(|h| h.flags = wire::SYN, &[]); }
    let ev = p.b.drops_mut().take_event().unwrap();
    assert_eq!((ev.reason, ev.at, ev.len, ev.subject), (DropReason::TcpInvalidSyn, 3_000, 32, DropSubject::Transport { protocol: 6, source: local, destination: remote }));
    assert!(p.b.drops_mut().take_event().is_some() && p.b.drops_mut().take_event().is_none() && (p.b.drops().feed_lost(), p.b.drop_counts()[DropReason::TcpInvalidSyn]) == (1, 3));
}
