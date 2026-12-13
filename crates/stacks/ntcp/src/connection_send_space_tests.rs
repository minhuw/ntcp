use super::*;

fn pair_c(cap: usize, extra: impl FnOnce(&mut ConnectionConfig)) -> (Connection, Connection, PathService) {
    let (a, b, s, _) = managed_pair_configured(true, 1_000_000, |cfg| { cfg.pmtud = None; cfg.send_capacity = cap; extra(cfg); }); (a, b, s)
}
fn set_cap(a: &mut Connection, cap: usize) { a.set_buffer_capacities(cap, 65536, usize::MAX).unwrap(); }
fn read_all(b: &mut Connection, recv: &mut Vec<u8>) { let mut buf = vec![0; 65536]; while let Ok(n) = b.read(&mut buf) { if n == 0 { break; } recv.extend_from_slice(&buf[..n]); } }
fn segments(a: &mut Connection, now: Instant) -> Vec<Vec<u8>> { let (mut out, mut sent) = (vec![0; 65535], Vec::new()); while let Some(n) = a.transmit(now, &mut out).unwrap() { sent.push(out[..n].to_vec()); } sent }
fn payload(a: &Connection, bytes: &[u8]) -> (u32, usize) { let s = wire::parse(ip(a.tuple), bytes).unwrap(); (s.header.sequence, s.payload.len()) }
fn input_all(from: &Connection, to: &mut Connection, sent: &[Vec<u8>], now: Instant) { for b in sent { feed(from, to, b, now); } }
fn ack_segs(a: &mut Connection, b: &mut Connection, sent: &[Vec<u8>], now: Instant) { input_all(a, b, sent, now); let acks = segments(b, now); input_all(b, a, &acks, now); }
fn run_to_completion(a: &mut Connection, b: &mut Connection, data: Option<&[u8]>, recv: &mut Vec<u8>, total: usize, mut now: Instant) -> Instant {
    let (space, mut written) = (a.send_space(), 0);
    for _ in 0..20_000 {
        if let Some(src) = data {
            if written < total { match a.write(&src[written..]) { Ok(n) => written += n, Err(Error::WouldBlock) => {} Err(e) => panic!("{e:?}") } }
            assert!(a.send.len() <= space);
        }
        let (before, sent) = (a.data_flight(), segments(a, now)); input_all(a, b, &sent, now);
        assert!(if data.is_some() { a.data_flight() as usize <= space } else { a.data_flight() <= before || a.data_flight() as usize <= a.send_space() });
        read_all(b, recv); let acks = segments(b, now); input_all(b, a, &acks, now);
        if recv.len() == total && a.send.len() == 0 { if let Some(src) = data { assert_eq!(recv.as_slice(), src); } return now; }
        now = [a.next_deadline(), b.next_deadline()].into_iter().flatten().min().map_or(now + 1, |d| d.max(now + 1)); a.timeout(now).unwrap(); b.timeout(now).unwrap();
    }
    panic!("{} of {total} bytes delivered", recv.len());
}
fn finish(a: &mut Connection, b: &mut Connection, total: usize, now: Instant) -> Vec<u8> { let mut recv = Vec::new(); read_all(b, &mut recv); run_to_completion(a, b, None, &mut recv, total, now); recv }
fn flight_above_c(a: &mut Connection, q: usize, now: Instant) -> Vec<Vec<u8>> {
    assert_eq!(a.write(&vec![1; 3 * q]).unwrap(), 3 * q); let first = segments(a, now); assert_eq!((first.len(), a.data_flight() as usize), (3, 3 * q));
    assert_eq!(a.write(&vec![2; 3 * q]).unwrap(), 3 * q); set_cap(a, 2 * q + 700); assert_eq!(a.send_space(), 2 * q); first
}
fn active_managed(capacity: usize) -> Connection {
    let cfg = ConnectionConfig { pmtud: None, ..config(capacity, 1460) }; let (_, prepared, _) = authority(tuple(), cfg.timebase);
    *Connection::active_with_path(tuple(), cfg, 100, 0, Some(prepared), crate::ReceiveIpCapability::new(ContextId::new(101), false, 1500), None).unwrap()
}

//= https://www.rfc-editor.org/rfc/rfc1191#section-6.4
//= type=test
//= reason=Managed connections bound unacknowledged plus queued payload by a send-space ceiling C: the logical send-buffer capacity B rounded down to the greatest multiple of Q, the segment size in use under the current PMTU. User disposition (decision A, 2026-11-04, recorded): Q, the ordinary effective data payload segments actually carry (the PMTU less the fixed IP and TCP headers and negotiated timestamps, within the peer, user and local send ceilings), is this paragraph's segment size (PMTU - 40), because the literal PMTU - 40 would reintroduce the partial segment the rule avoids; the two agree only for option-free IPv4 without a lower transport ceiling (IPv4 PMTU 1500 with timestamps: Q = 1448 and B = 20000 give C = 18824, the literal formula 18980). User disposition (decision A, 2026-11-04, recorded): for a legal buffer below one segment C = B, because the literal greatest multiple, zero, would deadlock it; the peer and congestion windows still bound what is outstanding, so no credit is invented. C is derived on demand, so every PMTU decrease and increase, MSS negotiation, user-cap, header and buffer change applies before the next admission or output. Write admission and readiness use C, and every fresh-output branch (ordinary, Limited Transmit, PRR, RFC 6675 recovery, TLP, Fast Open and early-response data, reserved, shared and GSO totals, PLPMTUD probes) sends at most C less the unacknowledged payload, repairing instead when none is left; retransmission, exact-range repair, FIN, persist and keepalive take none of it, data admitted above a smaller C drains through ACKs, snd_wnd, max_snd_wnd and cwnd are unchanged and reported capacity stays B. Core tests (connection_send_space_tests.rs) cover B = 1, Q-1, Q, Q+1, 2Q-1 and multiples through receiver completion and the largest legal capacity arithmetically, peer windows 0, 1, Q-1, Q and Q+1, cwnd below and above C, PMTU and buffer changes below the flight, partial ACK, SACK and sequence wrap; native tests re-round SO_SNDBUF on PTB feedback with truthful getsockopt and writable edges, tun_echo admits whole segments across a PMTU change, and the integration/rfc_host mss send-space case captures distinct outstanding bytes reaching exactly C for a non-multiple B below the peer window and cwnd before any ACK advancement, then complete delivery verified by length and hash. Raw Endpoints keep B as their legacy contract.
//# TCP performance can be reduced if the sender's maximum window size is not an exact
//# multiple of the segment size in use (this is not the congestion window size, which is
//# always a multiple of the segment size). In many system (such as those derived from
//# 4.2BSD), the segment size is often set to 1024 octets, and the maximum window size (the
//# "send space") is usually a multiple of 1024 octets, so the proper relationship holds by
//# default. If PMTU Discovery is used, however, the segment size may not be a submultiple
//# of the send space, and it may change during a connection; this means that the TCP layer
//# may need to change the transmission window size when PMTU Discovery changes the PMTU
//# value. The maximum window size should be set to the greatest multiple of the segment
//# size (PMTU - 40) that is less than or equal to the sender's buffer space size.
#[test]
fn rounded_send_space_arithmetic_covers_every_boundary() {
    for q in [1, 536, 988, 1448, 1460, 65495] {
        let mut cases = vec![q, q + 1, 2 * q - 1, 2 * q, 7 * q, (1 << 30) - 1]; if q > 1 { cases.extend([1, q - 1]); }
        for b in cases { let c = rounded_send_space(b, q); assert!(c != 0 && c <= b && if b < q { c == b } else { c % q == 0 && b - c < q }); }
    }
    for (b, q, c) in [((1 << 30) - 1, 1448, 1_073_741_232), ((1 << 30) - 1, 65495, 1_073_725_030), (1, 1448, 1), (1447, 1448, 1447), (1449, 1448, 1448), (2895, 1448, 1448), (2896, 1448, 2896)] { assert_eq!(rounded_send_space(b, q), c); }
}

//= https://www.rfc-editor.org/rfc/rfc1191#section-6.4
//= type=test
//= reason=Managed connections bound unacknowledged plus queued payload by a send-space ceiling C: the logical send-buffer capacity B rounded down to the greatest multiple of Q, the segment size in use under the current PMTU. User disposition (decision A, 2026-11-04, recorded): Q, the ordinary effective data payload segments actually carry (the PMTU less the fixed IP and TCP headers and negotiated timestamps, within the peer, user and local send ceilings), is this paragraph's segment size (PMTU - 40), because the literal PMTU - 40 would reintroduce the partial segment the rule avoids; the two agree only for option-free IPv4 without a lower transport ceiling (IPv4 PMTU 1500 with timestamps: Q = 1448 and B = 20000 give C = 18824, the literal formula 18980). User disposition (decision A, 2026-11-04, recorded): for a legal buffer below one segment C = B, because the literal greatest multiple, zero, would deadlock it; the peer and congestion windows still bound what is outstanding, so no credit is invented. C is derived on demand, so every PMTU decrease and increase, MSS negotiation, user-cap, header and buffer change applies before the next admission or output. Write admission and readiness use C, and every fresh-output branch (ordinary, Limited Transmit, PRR, RFC 6675 recovery, TLP, Fast Open and early-response data, reserved, shared and GSO totals, PLPMTUD probes) sends at most C less the unacknowledged payload, repairing instead when none is left; retransmission, exact-range repair, FIN, persist and keepalive take none of it, data admitted above a smaller C drains through ACKs, snd_wnd, max_snd_wnd and cwnd are unchanged and reported capacity stays B. Core tests (connection_send_space_tests.rs) cover B = 1, Q-1, Q, Q+1, 2Q-1 and multiples through receiver completion and the largest legal capacity arithmetically, peer windows 0, 1, Q-1, Q and Q+1, cwnd below and above C, PMTU and buffer changes below the flight, partial ACK, SACK and sequence wrap; native tests re-round SO_SNDBUF on PTB feedback with truthful getsockopt and writable edges, tun_echo admits whole segments across a PMTU change, and the integration/rfc_host mss send-space case captures distinct outstanding bytes reaching exactly C for a non-multiple B below the peer window and cwnd before any ACK advancement, then complete delivery verified by length and hash. Raw Endpoints keep B as their legacy contract.
//# TCP performance can be reduced if the sender's maximum window size is not an exact
//# multiple of the segment size in use (this is not the congestion window size, which is
//# always a multiple of the segment size). In many system (such as those derived from
//# 4.2BSD), the segment size is often set to 1024 octets, and the maximum window size (the
//# "send space") is usually a multiple of 1024 octets, so the proper relationship holds by
//# default. If PMTU Discovery is used, however, the segment size may not be a submultiple
//# of the send space, and it may change during a connection; this means that the TCP layer
//# may need to change the transmission window size when PMTU Discovery changes the PMTU
//# value. The maximum window size should be set to the greatest multiple of the segment
//# size (PMTU - 40) that is less than or equal to the sender's buffer space size.
#[test]
fn managed_admission_uses_timestamp_segment_peer_mss_and_preserves_raw() {
    for ipv4 in [true, false] {
        let (mut a, _, _, _) = managed_pair_configured(ipv4, 1_000_000, |cfg| { cfg.timestamps = true; cfg.send_capacity = 20000; });
        let q = if ipv4 { 1448 } else { 1428 }; let c = 20000 / q * q;
        assert_eq!((a.mss, a.write(&[1; 30000]).unwrap(), a.write(&[1]), a.send_admission_room(None)), (q, c, Err(Error::WouldBlock), 0));
        let i = a.transport_info(); assert!((i.send_used, i.send_capacity, i.send_space, a.buffer_capacities().0) == (c, 20000, c, 20000) && (!ipv4 || c == 18824));
    }
    let (mut a, _, _, _) = managed_pair_with_peer(true, 1_000_000, |cfg| cfg.send_capacity = 4500, |p| p.mss = 1000);
    assert_eq!((a.mss, a.write(&[1; 9000]).unwrap(), a.transport_info().send_space), (1000, 4000, 4000));
    let (mut raw, _) = pair(ConnectionConfig { timestamps: true, ..config(20000, 1460) }, 100);
    assert_eq!((raw.write(&[1; 30000]).unwrap(), raw.transport_info().send_space), (20000, 20000));
}

//= https://www.rfc-editor.org/rfc/rfc1191#section-6.4
//= type=test
//= reason=Managed connections bound unacknowledged plus queued payload by a send-space ceiling C: the logical send-buffer capacity B rounded down to the greatest multiple of Q, the segment size in use under the current PMTU. User disposition (decision A, 2026-11-04, recorded): Q, the ordinary effective data payload segments actually carry (the PMTU less the fixed IP and TCP headers and negotiated timestamps, within the peer, user and local send ceilings), is this paragraph's segment size (PMTU - 40), because the literal PMTU - 40 would reintroduce the partial segment the rule avoids; the two agree only for option-free IPv4 without a lower transport ceiling (IPv4 PMTU 1500 with timestamps: Q = 1448 and B = 20000 give C = 18824, the literal formula 18980). User disposition (decision A, 2026-11-04, recorded): for a legal buffer below one segment C = B, because the literal greatest multiple, zero, would deadlock it; the peer and congestion windows still bound what is outstanding, so no credit is invented. C is derived on demand, so every PMTU decrease and increase, MSS negotiation, user-cap, header and buffer change applies before the next admission or output. Write admission and readiness use C, and every fresh-output branch (ordinary, Limited Transmit, PRR, RFC 6675 recovery, TLP, Fast Open and early-response data, reserved, shared and GSO totals, PLPMTUD probes) sends at most C less the unacknowledged payload, repairing instead when none is left; retransmission, exact-range repair, FIN, persist and keepalive take none of it, data admitted above a smaller C drains through ACKs, snd_wnd, max_snd_wnd and cwnd are unchanged and reported capacity stays B. Core tests (connection_send_space_tests.rs) cover B = 1, Q-1, Q, Q+1, 2Q-1 and multiples through receiver completion and the largest legal capacity arithmetically, peer windows 0, 1, Q-1, Q and Q+1, cwnd below and above C, PMTU and buffer changes below the flight, partial ACK, SACK and sequence wrap; native tests re-round SO_SNDBUF on PTB feedback with truthful getsockopt and writable edges, tun_echo admits whole segments across a PMTU change, and the integration/rfc_host mss send-space case captures distinct outstanding bytes reaching exactly C for a non-multiple B below the peer window and cwnd before any ACK advancement, then complete delivery verified by length and hash. Raw Endpoints keep B as their legacy contract.
//# TCP performance can be reduced if the sender's maximum window size is not an exact
//# multiple of the segment size in use (this is not the congestion window size, which is
//# always a multiple of the segment size). In many system (such as those derived from
//# 4.2BSD), the segment size is often set to 1024 octets, and the maximum window size (the
//# "send space") is usually a multiple of 1024 octets, so the proper relationship holds by
//# default. If PMTU Discovery is used, however, the segment size may not be a submultiple
//# of the send space, and it may change during a connection; this means that the TCP layer
//# may need to change the transmission window size when PMTU Discovery changes the PMTU
//# value. The maximum window size should be set to the greatest multiple of the segment
//# size (PMTU - 40) that is less than or equal to the sender's buffer space size.
#[test]
fn managed_boundary_buffers_admit_c_and_deliver_to_completion() {
    const Q: usize = 1460; let data: Vec<u8> = (0..3 * Q + 123).map(|i| (i % 251) as u8).collect();
    for b in [1, Q - 1, Q, Q + 1, 2 * Q - 1, 3 * Q, 3 * Q + 1] {
        let (mut a, mut peer, _) = pair_c(b, |_| {}); let c = if b < Q { b } else { b / Q * Q };
        assert_eq!((a.mss, a.send_space(), a.send_admission_room(None)), (Q, c, c));
        run_to_completion(&mut a, &mut peer, Some(&data), &mut Vec::new(), data.len(), 10);
    }
}

//= https://www.rfc-editor.org/rfc/rfc1191#section-6.4
//= type=test
//= reason=Managed connections bound unacknowledged plus queued payload by a send-space ceiling C: the logical send-buffer capacity B rounded down to the greatest multiple of Q, the segment size in use under the current PMTU. User disposition (decision A, 2026-11-04, recorded): Q, the ordinary effective data payload segments actually carry (the PMTU less the fixed IP and TCP headers and negotiated timestamps, within the peer, user and local send ceilings), is this paragraph's segment size (PMTU - 40), because the literal PMTU - 40 would reintroduce the partial segment the rule avoids; the two agree only for option-free IPv4 without a lower transport ceiling (IPv4 PMTU 1500 with timestamps: Q = 1448 and B = 20000 give C = 18824, the literal formula 18980). User disposition (decision A, 2026-11-04, recorded): for a legal buffer below one segment C = B, because the literal greatest multiple, zero, would deadlock it; the peer and congestion windows still bound what is outstanding, so no credit is invented. C is derived on demand, so every PMTU decrease and increase, MSS negotiation, user-cap, header and buffer change applies before the next admission or output. Write admission and readiness use C, and every fresh-output branch (ordinary, Limited Transmit, PRR, RFC 6675 recovery, TLP, Fast Open and early-response data, reserved, shared and GSO totals, PLPMTUD probes) sends at most C less the unacknowledged payload, repairing instead when none is left; retransmission, exact-range repair, FIN, persist and keepalive take none of it, data admitted above a smaller C drains through ACKs, snd_wnd, max_snd_wnd and cwnd are unchanged and reported capacity stays B. Core tests (connection_send_space_tests.rs) cover B = 1, Q-1, Q, Q+1, 2Q-1 and multiples through receiver completion and the largest legal capacity arithmetically, peer windows 0, 1, Q-1, Q and Q+1, cwnd below and above C, PMTU and buffer changes below the flight, partial ACK, SACK and sequence wrap; native tests re-round SO_SNDBUF on PTB feedback with truthful getsockopt and writable edges, tun_echo admits whole segments across a PMTU change, and the integration/rfc_host mss send-space case captures distinct outstanding bytes reaching exactly C for a non-multiple B below the peer window and cwnd before any ACK advancement, then complete delivery verified by length and hash. Raw Endpoints keep B as their legacy contract.
//# TCP performance can be reduced if the sender's maximum window size is not an exact
//# multiple of the segment size in use (this is not the congestion window size, which is
//# always a multiple of the segment size). In many system (such as those derived from
//# 4.2BSD), the segment size is often set to 1024 octets, and the maximum window size (the
//# "send space") is usually a multiple of 1024 octets, so the proper relationship holds by
//# default. If PMTU Discovery is used, however, the segment size may not be a submultiple
//# of the send space, and it may change during a connection; this means that the TCP layer
//# may need to change the transmission window size when PMTU Discovery changes the PMTU
//# value. The maximum window size should be set to the greatest multiple of the segment
//# size (PMTU - 40) that is less than or equal to the sender's buffer space size.
#[test]
fn pmtu_resize_fast_open_flight_controls_gso_shared_plpmtud_and_ptb_respect_c() {
    const Q: usize = 1460;
    let (mut a, mut b, mut s) = pair_c(2000, |_| {}); a.take_events(); assert_eq!((a.write(&[1; 5000]).unwrap(), a.write(&[1])), (1460, Err(Error::WouldBlock)));
    set_link_mtu(&mut a, &mut s, 900); assert_eq!((a.mss, a.send_space(), a.take_events().writable, a.write(&[2; 5000]).unwrap()), (860, 1720, false, 260));
    set_link_mtu(&mut a, &mut s, 1500); assert_eq!((a.mss, a.send_space(), a.send.len(), a.write(&[3]), a.take_events().writable), (1460, 1460, 1720, Err(Error::WouldBlock), false));
    let mut recv = Vec::new(); exchange(&mut a, &mut b, 10); read_all(&mut b, &mut recv); assert_eq!(recv.len(), 1460);
    exchange(&mut a, &mut b, 11); read_all(&mut b, &mut recv); assert_eq!((recv.len(), a.send.len(), a.take_events().writable, a.send_admission_room(None)), (1720, 0, true, 1460));

    let (mut a, mut b, mut s) = pair_c(4400, |_| {}); assert_eq!(a.write(&[1; 9000]).unwrap(), 4380);
    set_link_mtu(&mut a, &mut s, 1000); assert_eq!((a.mss, a.send_space(), a.send_admission_room(None)), (960, 3840, 0));
    a.take_events(); deliver(&mut a, &mut b, 10); deliver(&mut b, &mut a, 11); assert_eq!((a.send.len(), a.take_events().writable, a.send_admission_room(None), a.write(&[2; 9000]).unwrap()), (3420, false, 420, 420));

    let (mut a, _, _) = pair_c(4400, |_| {}); assert_eq!(a.write(&[1; 9000]).unwrap(), 4380); set_cap(&mut a, 3000);
    assert_eq!((a.buffer_capacities().0, a.send_space(), a.write(&[2])), (3000, 2920, Err(Error::WouldBlock)));
    a.take_events(); set_cap(&mut a, 6000); assert_eq!((a.transport_info().send_capacity, a.transport_info().send_space, a.take_events().writable), (6000, 5840, false));
    let shared = crate::Payload::from_vec(vec![3; 9000]); a.prepare_shared_storage(&shared, usize::MAX, usize::MAX).unwrap();
    assert_eq!((a.write_shared(shared, false, false, None).unwrap(), a.send_admission_room(None)), (1460, 0));

    for (cached, q) in [(Some(500), 500), (None, 536)] {
        let mut a = active_managed(1200); let early = a.prepare_fast_open_without_cookie(cached, &[1; 2000], usize::MAX).unwrap();
        assert!(early != 0 && a.send_space() == 1200 / q * q && early + a.write(&[2; 2000]).unwrap_or(0) == 1200 / q * q);
        let mut a = active_managed(1200); assert!(a.prepare_fast_open_without_cookie(cached, &[1; 2000], usize::MAX).unwrap() > 300);
        set_cap(&mut a, 300); let raw = segments(&mut a, 1); let syn = wire::parse(ip(tuple()), &raw[0]).unwrap(); assert!(syn.header.flags & SYN != 0 && syn.payload.len() == 300);
    }
    let (mut a, mut b, _) = pair_c(6 * Q, |_| {}); let first = flight_above_c(&mut a, Q, 10); let nxt = a.snd_nxt;
    assert!(a.congestion.cwnd() as usize > 6 * Q && segments(&mut a, 11).is_empty());
    ack_segs(&mut a, &mut b, &first[..1], 12); assert!(a.data_flight() as usize == 2 * Q && segments(&mut a, 13).is_empty());
    ack_segs(&mut a, &mut b, &first[1..2], 14); let fresh = segments(&mut a, 15); assert_eq!((fresh.len(), payload(&a, &fresh[0]), a.data_flight() as usize), (1, (nxt.0, Q), 2 * Q));
    let (nxt, dl) = (a.snd_nxt, rto(&mut a)); let retry = segments(&mut a, dl); assert_eq!((retry.len(), payload(&a, &retry[0]), a.snd_nxt), (1, (a.snd_una.0, Q), nxt));
    let recv = finish(&mut a, &mut b, 6 * Q, dl); assert!(recv[..3 * Q] == [1; 3 * Q][..] && recv[3 * Q..] == [2; 3 * Q][..]);

    for w in [None, Some(0), Some(1), Some(Q - 1), Some(Q), Some(Q + 1)] {
        let (mut a, mut b, _) = pair_c(6 * Q, |_| {}); a.write(&[1; 6 * Q]).unwrap(); set_cap(&mut a, 2 * Q + 700);
        if let Some(w) = w { a.snd_wnd = w as u32; a.arm_work(); }
        let (cwnd, wnd, sent) = (a.congestion.cwnd(), a.snd_wnd, segments(&mut a, 10));
        let (bytes, bound) = (sent.iter().map(|s| payload(&a, s).1).sum::<usize>(), (wnd as usize).min(2 * Q));
        assert!(bytes <= bound && (w.is_some_and(|x| x < Q) || bytes == bound / Q * Q) && (a.congestion.cwnd(), a.snd_wnd, a.data_flight() as usize) == (cwnd, wnd, bytes));
        input_all(&a, &mut b, &sent, 10); finish(&mut a, &mut b, 6 * Q, 11);
    }
    let (mut a, mut b, _) = pair_c(30_000, |_| {}); let c = 30_000 / Q * Q; assert_eq!(a.write(&[3; 30_000]).unwrap(), c);
    let (cwnd, sent) = (a.congestion.cwnd() as usize, segments(&mut a, 10));
    assert!(cwnd < c && a.data_flight() as usize == cwnd && a.congestion.cwnd() as usize == cwnd); input_all(&a, &mut b, &sent, 10); finish(&mut a, &mut b, c, 11);

    for shrink in [false, true] {
        let (mut a, mut b, _) = pair_c(6 * Q, |cfg| { cfg.sack = true; cfg.rack = true; cfg.tlp = true; });
        a.write(&[9; Q]).unwrap(); exchange(&mut a, &mut b, 10); a.write(&[1; 3 * Q]).unwrap(); let first = segments(&mut a, 20); a.write(&[2; 3 * Q]).unwrap(); let nxt = a.snd_nxt;
        if shrink { set_cap(&mut a, 2 * Q + 700); } else { a.snd_wnd = (3 * Q) as u32; assert!(segments(&mut a, 21).is_empty()); a.snd_wnd = (6 * Q) as u32; }
        let Some((LossTimer::Pto, pto)) = a.loss_timer else { panic!("{:?}", a.loss_timer) }; a.timeout(pto).unwrap(); let probe = segments(&mut a, pto);
        if shrink { assert_eq!((probe.len(), payload(&a, &probe[0]), a.snd_nxt), (1, (payload(&a, &first[2]).0, Q), nxt)); } else { assert_eq!(payload(&a, &probe[0]), (nxt.0, Q)); }
        input_all(&a, &mut b, &first, pto); input_all(&a, &mut b, &probe, pto); finish(&mut a, &mut b, 7 * Q, pto);
    }
    let (mut a, mut b, _) = pair_c(9 * Q, |cfg| cfg.sack = true); a.write(&[1; 9 * Q]).unwrap(); a.snd_wnd = (8 * Q) as u32; let first = segments(&mut a, 10); set_cap(&mut a, Q + 700);
    let (nxt, mut repairs) = (a.snd_nxt, Vec::new());
    for seg in &first[1..7] { ack_segs(&mut a, &mut b, core::slice::from_ref(seg), 11); repairs.extend(segments(&mut a, 11)); }
    assert!(a.sack_recovery.is_some() && a.snd_nxt == nxt && repairs.len() == 1 && payload(&a, &repairs[0]) == payload(&a, &first[0]));
    ack_segs(&mut a, &mut b, &repairs, 12); let rescue = segments(&mut a, 12);
    assert_eq!((rescue.len(), payload(&a, &rescue[0]), a.snd_nxt), (1, payload(&a, &first[7]), nxt)); finish(&mut a, &mut b, 9 * Q, 13);

    let (mut a, mut b, _) = pair_c(3 * Q, |_| {}); a.write(&[1; 3 * Q]).unwrap(); let first = segments(&mut a, 10);
    set_cap(&mut a, Q + 1); a.shutdown().unwrap(); let fin = segments(&mut a, 11); let seg = wire::parse(ip(a.tuple), &fin[0]).unwrap();
    assert!(fin.len() == 1 && seg.header.flags & FIN != 0 && seg.payload.is_empty());
    input_all(&a, &mut b, &first, 12); input_all(&a, &mut b, &fin, 12); let mut recv = Vec::new(); read_all(&mut b, &mut recv); assert_eq!(recv.len(), 3 * Q);

    let (mut a, _, _) = pair_c(3 * Q, |_| {}); a.write(&[1; 3 * Q]).unwrap(); set_cap(&mut a, 1); a.snd_wnd = 0; a.arm_work();
    let d = a.next_deadline().unwrap(); a.timeout(d).unwrap(); assert_eq!((segments(&mut a, d).len(), a.data_flight()), (1, 0));

    let (mut a, _, _) = pair_c(2 * Q + 700, |cfg| cfg.keepalive = Some(KeepaliveConfig { idle_us: 100_000, interval_us: 100_000, probes: 3, send_garbage: true }));
    let (space, nxt, d) = (a.send_space(), a.snd_nxt, a.keepalive_deadline.unwrap()); a.timeout(d).unwrap(); let probe = segments(&mut a, d);
    assert_eq!((probe.len(), payload(&a, &probe[0]), a.snd_nxt, a.data_flight(), a.fresh_send_allowance(), a.write(&[3; 3 * Q]).unwrap()), (1, (nxt.0.wrapping_sub(1), 1), nxt, 0, space, space));

    for b_cap in [1, Q - 1] {
        let (mut a, mut peer, _) = pair_c(3 * Q, |_| {}); let data: Vec<u8> = (0..3 * Q).map(|i| (i % 251) as u8).collect();
        a.write(&data).unwrap(); set_cap(&mut a, b_cap); let (mut now, mut recv) = (10, Vec::new());
        while recv.len() < 3 * Q {
            let sent = segments(&mut a, now); assert_eq!((sent.len(), payload(&a, &sent[0]).1), (1, b_cap.min(3 * Q - recv.len())));
            input_all(&a, &mut peer, &sent, now); read_all(&mut peer, &mut recv); let mut ack = segments(&mut peer, now);
            if ack.is_empty() { now = peer.next_deadline().unwrap(); assert!(a.sws_deadline.is_none_or(|d| now < d)); peer.timeout(now).unwrap(); ack = segments(&mut peer, now); }
            input_all(&peer, &mut a, &ack, now);
        }
        assert_eq!((recv, a.send.len(), a.data_flight()), (data, 0, 0));
    }
    let (gso, mut bytes) = (crate::GsoLimits { max_bytes: 8 * Q, max_segments: 8 }, vec![0; 65535]);
    for shared in [false, true] {
        let (mut a, _, _) = pair_c(6 * Q, |_| {});
        if shared { let d = crate::Payload::from_vec(vec![5; 6 * Q]); a.prepare_shared_storage(&d, usize::MAX, usize::MAX).unwrap(); assert_eq!(a.write_shared(d, false, false, None).unwrap(), 6 * Q); } else { a.write(&[5; 6 * Q]).unwrap(); }
        set_cap(&mut a, 2 * Q + 700); let mut total = 0;
        if shared { let mut parts = Vec::with_capacity(4); while a.transmit_shared_selected(10, &mut bytes, &mut parts).unwrap().is_some() { total += a.last_departure.unwrap().payload; test_support::commit_reserved(&mut a, 10); } }
        else {
            assert!(a.transmit_selected_with_gso(10, &mut bytes, true, Some(gso)).unwrap().is_some() && a.last_departure.unwrap().segmentation.map(|s| s.payload_len) == Some(2 * Q));
            total += a.last_departure.unwrap().payload; test_support::commit_reserved(&mut a, 10); assert!(a.transmit_selected(11, &mut bytes, true).unwrap().is_none());
        }
        assert_eq!((total, a.data_flight() as usize), (2 * Q, 2 * Q));
    }
    let (mut a, _, mut s) = pair_c(2 * Q + 700, |_| {}); assert!(a.write(&[5; 4 * Q]).unwrap() == 2 * Q && a.transmit_selected_with_gso(10, &mut bytes, true, Some(gso)).unwrap().is_some());
    let nxt = a.snd_nxt; set_link_mtu(&mut a, &mut s, 1290); test_support::commit_reserved(&mut a, 10);
    assert_eq!((a.mss, a.send_space(), a.snd_nxt, a.data_flight() as usize, a.fresh_send_allowance(), a.write(&[6])), (1250, 2500, nxt, 2 * Q, 0, Err(Error::WouldBlock)));
    assert!(a.transmit_selected_with_gso(11, &mut bytes, true, Some(gso)).unwrap().is_none());

    for limited in [false, true] {
        let (mut a, mut b, _, _) = managed_pair_configured(true, 1_000_000, |cfg| cfg.send_capacity = 30_000);
        a.write(b"x").unwrap(); deliver(&mut a, &mut b, 32); deliver(&mut b, &mut a, 33); a.write(&[7; 20000]).unwrap();
        if limited { set_cap(&mut a, 3 * Q + 1); }
        let sent = segments(&mut a, 40); assert!(a.pmtud.as_ref().unwrap().probe.is_some() == !limited && (!limited || (sent.len(), a.data_flight() as usize) == (3, 3 * Q)));
        input_all(&a, &mut b, &sent, 41); assert_eq!(finish(&mut a, &mut b, 20001, 42)[1..], [7; 20000][..]);
    }
    let (mut a, mut b, _, _) = managed_pair_configured(true, 1_000_000, |cfg| { cfg.pmtud = Some(crate::PmtudConfig { initial_search_low: Some(1500), ..crate::PmtudConfig::new(1500) }); cfg.sack = true; cfg.send_capacity = 6 * Q; });
    let first = flight_above_c(&mut a, Q, 20); let (nxt, start, len) = (a.snd_nxt, payload(&a, &first[1]).0, first[1].len() as u32 + 20);
    let report = crate::CorrelatedPmtu { segment: crate::CorrelatedSegment { start, end: start.wrapping_add(Q as u32), ip_packet_len: len, ip_header_len: 20 }, quoted_packet_len: len, candidate_mtu: 1000, current_path: true, path_estimate: a.managed_path.unwrap().snapshot.pmtu_estimate().ok() };
    assert!(a.correlated_pmtu_feedback(21, report, None).unwrap().feedback == crate::PmtuFeedback::Decreased { mtu: 1000 } && (a.mss, a.send_space(), a.fresh_send_allowance()) == (960, 2880, 0));
    let repairs = segments(&mut a, 22); assert!(repairs.iter().map(|s| payload(&a, s)).collect::<Vec<_>>() == [(start, 960)] && a.snd_nxt == nxt);
    input_all(&a, &mut b, &first, 23); input_all(&a, &mut b, &repairs, 23); finish(&mut a, &mut b, 6 * Q, 24);
}
