extern crate std;
use super::*;
use crate::test_support::{addr4, addr6};
use crate::{InitialWindow, Payload, TransmitAttempt};
use alloc::vec;

fn endpoint() -> Endpoint {
    Endpoint::new(
        EndpointConfig {
            max_connections: 4, max_listeners: 2,
            connection: ConnectionConfig {
                pmtud: Some(crate::PmtudConfig { initial_search_low: Some(1500), ..crate::PmtudConfig::new(1500) }),
                initial_window: InitialWindow::Iw10, nagle: false, sack: true, timestamps: false,
                ..ConnectionConfig::default()
            },
            ..EndpointConfig::default()
        },
        [1; 32], 0, |_| true,
    ).unwrap()
}

fn handshake(a: &mut Endpoint, b: &mut Endpoint, now: Instant) {
    let mut bytes = [0; 2048];
    for i in 0..3 {
        let (src, dst) = if i == 1 { (&mut *b, &mut *a) } else { (&mut *a, &mut *b) };
        let p = src.poll_transmit(now, &mut bytes, 16).unwrap().packet.unwrap();
        dst.input(now, p.ip, &bytes[..p.len]).unwrap();
    }
}

fn pair_with(ipv4: bool, output: impl FnOnce(&mut Endpoint)) -> (Endpoint, Endpoint, ConnectionId, ConnectionId, Tuple) {
    let (mut a, mut b) = (endpoint(), endpoint());
    let (local, remote) = if ipv4 { (addr4(1, 40000), addr4(2, 8080)) } else { (addr6(1, 40000), addr6(2, 8080)) };
    let listener = b.listen(remote, 4).unwrap();
    let client = a.connect(0, local, remote).unwrap();
    handshake(&mut a, &mut b, 1);
    let server = b.accept(listener).unwrap();
    output(&mut a);
    (a, b, client, server, Tuple { local, remote })
}

fn pair(ipv4: bool) -> (Endpoint, Endpoint, ConnectionId, ConnectionId, Tuple) {
    pair_with(ipv4, |a| { a.enable_output_reservations().unwrap(); a.enable_shared_output(8).unwrap(); })
}

fn reserve(a: &mut Endpoint, now: Instant, id: ConnectionId, shared: bool) -> Option<(Transmit, Vec<u8>, TransmitAttempt)> {
    let mut out = vec![0; 2048];
    let (poll, token) = if shared {
        let mut parts = Vec::with_capacity(8);
        let r = a.poll_reserved_transmit_shared_for(now, id, &mut out, &mut parts, 16).unwrap();
        let loaned: usize = parts.iter().map(Payload::len).sum();
        if let Some(p) = r.0.packet {
            out.truncate(p.len - loaned);
            for part in &parts { out.extend_from_slice(part.as_slice()); }
        }
        r
    } else {
        let r = a.poll_reserved_transmit_for(now, id, &mut out, 16).unwrap();
        if let Some(p) = r.0.packet { out.truncate(p.len); }
        r
    };
    Some((poll.packet?, out, token.unwrap()))
}

fn segment(p: &Transmit, bytes: &[u8]) -> (Seq, usize) {
    let s = wire::parse(p.ip, bytes).unwrap();
    (Seq(s.header.sequence), s.payload.len())
}

fn fin_of(p: &Transmit, bytes: &[u8]) -> bool { wire::parse(p.ip, bytes).unwrap().header.flags & wire::FIN != 0 }

fn feed(b: &mut Endpoint, a: &mut Endpoint, now: Instant) {
    let mut bytes = [0; 2048];
    while let Some(p) = b.poll_transmit(now, &mut bytes, 16).unwrap().packet {
        a.input(now, p.ip, &bytes[..p.len]).unwrap();
    }
}

#[test]
fn reserved_ptb_repair_split_by_racing_decrease_and_quoted_fin() {
    for (ipv4, shared) in [(true, false), (true, true), (false, false), (false, true)] {
        let (mut a, mut b, id, peer, tuple) = pair(ipv4);
        let (header, mss) = (if ipv4 { 20u16 } else { 40 }, if ipv4 { 1460usize } else { 1440 });
        let data: Vec<u8> = (0..3 * mss).map(|i| (i % 251) as u8).collect();
        if shared {
            assert_eq!(a.write_shared(id, Payload::from_vec(data.clone()), false, false, None).unwrap(), data.len());
        } else {
            assert_eq!(a.write(id, &data).unwrap(), data.len());
        }
        let (mut origs, mut out, mut now) = (Vec::new(), [0; 2048], 10);
        for _ in 0..3 {
            let (p, bytes, tok) = reserve(&mut a, now, id, shared).unwrap();
            assert!(a.accept_transmit(now, tok).unwrap() && p.len + usize::from(header) == 1500);
            origs.push((segment(&p, &bytes), p, bytes));
        }
        let (middle, base) = (origs[1].0, origs[0].0.0);
        for k in [0, 2] { b.input(now, origs[k].1.ip, &origs[k].2).unwrap(); }
        let mut held = Vec::new();
        while let Some(p) = b.poll_transmit(now, &mut out, 16).unwrap().packet { held.push((p, out[..p.len].to_vec())); }
        now += 1;
        assert!(a.pmtu_feedback(now, tuple, middle.0.0, 1500, header, 1400).unwrap());
        let (p, bytes, tok) = reserve(&mut a, now, id, shared).unwrap();
        let selected = segment(&p, &bytes);
        assert_eq!(selected, (middle.0, 1400 - usize::from(header) - 20));
        let smaller = if ipv4 { 600 } else { 1300 };
        a.set_first_hop_mtu(now, id, smaller).unwrap();
        assert!(a.reject_unsubmitted(tok).unwrap());
        let (p, bytes, tok) = reserve(&mut a, now, id, shared).unwrap();
        let prefix = segment(&p, &bytes);
        assert!(p.len + usize::from(header) <= smaller as usize && prefix.0 == middle.0 && prefix.1 < selected.1);
        assert!(a.accept_transmit(now, tok).unwrap() && !a.is_output_reserved(id) && reserve(&mut a, now, id, shared).is_none());
        b.input(now, p.ip, &bytes).unwrap();
        now += 1;
        for (p, bytes) in &held { a.input(now, p.ip, bytes).unwrap(); }
        feed(&mut b, &mut a, now);
        let (suffix, end) = (middle.0.wrapping_add(prefix.1 as u32), middle.0.wrapping_add(middle.1 as u32));
        let (p, bytes, tok) = reserve(&mut a, now, id, shared).unwrap();
        let (seq, sel) = segment(&p, &bytes);
        let split = suffix.wrapping_add(sel as u32);
        assert_eq!((seq, sel), (suffix, (end.distance_from(suffix) as usize).min(smaller as usize - usize::from(header) - 20)));
        let smallest = if ipv4 { 400 } else { 1280 };
        a.set_first_hop_mtu(now, id, smallest).unwrap();
        assert!(a.reject_unsubmitted(tok).unwrap());
        let (mut at, mut frags) = (suffix, 0);
        while at != split {
            let (p, bytes, tok) = reserve(&mut a, now, id, shared).unwrap();
            let (seq, len) = segment(&p, &bytes);
            assert!(p.len + usize::from(header) <= smallest as usize && seq == at && a.accept_transmit(now, tok).unwrap());
            b.input(now, p.ip, &bytes).unwrap();
            at = at.wrapping_add(len as u32);
            frags += 1;
            assert_eq!(a.is_output_reserved(id), at != split);
        }
        assert_eq!(frags > 1, ipv4);
        while at != end {
            let (p, bytes, tok) = reserve(&mut a, now, id, shared).unwrap();
            let (seq, len) = segment(&p, &bytes);
            assert!(seq == at && a.accept_transmit(now, tok).unwrap());
            b.input(now, p.ip, &bytes).unwrap();
            at = at.wrapping_add(len as u32);
        }
        assert!(reserve(&mut a, now, id, shared).is_none());
        feed(&mut b, &mut a, now);
        let mut got = vec![0; data.len()];
        assert_eq!((a.send_progress(id).unwrap().unacknowledged_sequence, b.read(peer, &mut got).unwrap()), (base.wrapping_add(data.len() as u32).0, data.len()));
        assert_eq!(got, data);
    }

    // Data+FIN quote carries FIN on partial-ACK repair only if quoted.
    for (ipv4, quoted) in [(true, true), (true, false), (false, true), (false, false)] {
        let (mut a, mut b, id, peer, tuple) = pair(ipv4);
        let (header, mss) = (if ipv4 { 20u16 } else { 40 }, if ipv4 { 1460usize } else { 1440 });
        let data: Vec<u8> = (0..2 * mss).map(|i| (i % 241) as u8).collect();
        a.write(id, &data).unwrap();
        if quoted { a.shutdown(id).unwrap(); }
        let mut sent = Vec::new();
        for _ in 0..2 {
            let (p, bytes, tok) = reserve(&mut a, 10, id, false).unwrap();
            assert!(a.accept_transmit(10, tok).unwrap());
            sent.push((segment(&p, &bytes), p, bytes));
        }
        assert_eq!(fin_of(&sent[1].1, &sent[1].2), quoted);
        let fin_only = if quoted { None } else {
            a.shutdown(id).unwrap();
            let (p, bytes, tok) = reserve(&mut a, 10, id, false).unwrap();
            assert!(a.accept_transmit(10, tok).unwrap() && fin_of(&p, &bytes) && segment(&p, &bytes).1 == 0);
            Some((p, bytes))
        };
        b.input(10, sent[0].1.ip, &sent[0].2).unwrap();
        let ((start, len), _, _) = sent[1];
        assert!(a.pmtu_feedback(11, tuple, start.0, 1500, header, 1280).unwrap());
        let (p, bytes, tok) = reserve(&mut a, 11, id, false).unwrap();
        let (seq, prefix) = segment(&p, &bytes);
        assert!((seq, prefix) == (start, 1280 - usize::from(header) - 20) && !fin_of(&p, &bytes) && a.accept_transmit(11, tok).unwrap() && reserve(&mut a, 11, id, false).is_none());
        b.input(12, p.ip, &bytes).unwrap();
        feed(&mut b, &mut a, 12);
        let (p, bytes, tok) = reserve(&mut a, 12, id, false).unwrap();
        assert!(segment(&p, &bytes) == (start.wrapping_add(prefix as u32), len - prefix) && fin_of(&p, &bytes) == quoted && a.accept_transmit(12, tok).unwrap());
        b.input(13, p.ip, &bytes).unwrap();
        if let Some((fp, fb)) = &fin_only { b.input(13, fp.ip, fb).unwrap(); }
        feed(&mut b, &mut a, 13);
        let mut got = vec![0; data.len() + 1];
        assert_eq!((a.send_progress(id).unwrap().unacknowledged_sequence, b.read(peer, &mut got).unwrap(), b.read(peer, &mut got).unwrap()), (start.wrapping_add(len as u32 + 1).0, data.len(), 0));
        assert_eq!(&got[..data.len()], &data[..]);
    }
}

#[test]
fn held_ptb_reservation_owner_end_generation_reuse_and_partial_gso() {
    for ipv4 in [true, false] {
        let (mut a, mut b, id, _, tuple) = pair(ipv4);
        let (header, mss) = (if ipv4 { 20u16 } else { 40 }, if ipv4 { 1460usize } else { 1440 });
        a.write(id, &vec![3; 3 * mss]).unwrap();
        let mut sent = Vec::new();
        for _ in 0..3 {
            let (p, bytes, tok) = reserve(&mut a, 10, id, false).unwrap();
            assert!(a.accept_transmit(10, tok).unwrap());
            sent.push(segment(&p, &bytes));
        }
        assert!(a.pmtu_feedback(10, tuple, sent[1].0.0, 1500, header, 1280).unwrap());
        let (p, bytes, tok) = reserve(&mut a, 10, id, false).unwrap();
        assert_eq!(segment(&p, &bytes).0, sent[1].0);
        assert_eq!((a.abort(id), a.close(id), a.release(id)), (Err(EndpointError::OutputReserved), Err(EndpointError::OutputReserved), Err(EndpointError::OutputReserved)));
        assert!(a.abandon_transmit(tok).unwrap() && !a.is_output_reserved(id) && !a.accept_transmit(10, tok).unwrap() && a.state(id).unwrap() == State::Closed);
        let mut out = [0; 2048];
        while let Some(p) = a.poll_transmit(11, &mut out, 16).unwrap().packet {
            let s = wire::parse(p.ip, &out[..p.len]).unwrap();
            assert!(s.payload.is_empty() && s.header.flags & wire::RST != 0);
        }
        assert!(!a.pmtu_feedback(11, tuple, sent[2].0.0, 1500, header, 1280).unwrap_or(false));
        a.release(id).unwrap();
        while a.poll_transmit(11, &mut out, 16).unwrap().packet.is_some() {}
        let local = if ipv4 { addr4(1, 40001) } else { addr6(1, 40001) };
        let next = a.connect(12, local, tuple.remote).unwrap();
        assert!(next.slot == id.slot && next.generation != id.generation && !a.accept_transmit(12, tok).unwrap());
        handshake(&mut a, &mut b, 12);
        let new_tuple = a.tuple(next).unwrap();
        a.write(next, &vec![4; 3 * mss]).unwrap();
        let mut fresh = Vec::new();
        for _ in 0..3 {
            let (p, bytes, tok) = reserve(&mut a, 13, next, false).unwrap();
            assert!(a.accept_transmit(13, tok).unwrap());
            fresh.push(segment(&p, &bytes));
        }
        assert!(fresh.windows(2).all(|w| w[0].0.wrapping_add(w[0].1 as u32) == w[1].0) && reserve(&mut a, 13, next, false).is_none());
        assert!(a.pmtu_feedback(14, new_tuple, fresh[2].0.0, 1500, header, 1280).unwrap());
        let (p, bytes, tok) = reserve(&mut a, 14, next, false).unwrap();
        assert!(segment(&p, &bytes).0 == fresh[2].0 && a.accept_transmit(14, tok).unwrap() && reserve(&mut a, 14, next, false).is_none());

        // Partial GSO aggregate + racing decrease + PTB repairs only the quoted accepted segment.
        let (mut a, mut b, id, peer, tuple) = pair_with(ipv4, |a| {
            a.enable_output_reservations_with_gso(1, crate::GsoLimits { max_bytes: 5000, max_segments: 4 }).unwrap();
        });
        let data: Vec<u8> = (0..4 * mss).map(|i| (i % 239) as u8).collect();
        a.write(id, &data).unwrap();
        let mut out = vec![0; 2048];
        let (poll, tok) = a.poll_reserved_transmit_for(10, id, &mut out, 16).unwrap();
        let (p, tok) = (poll.packet.unwrap(), tok.unwrap());
        let gso = a.transmit_segmentation(tok).unwrap();
        let (first, cwnd) = (segment(&p, &out[..p.len]), a.transport_info(id).unwrap().cwnd);
        assert!(gso.segment_payload_len == mss && gso.payload_len > mss && first.1 == mss);
        assert!(a.accept_transmit(10, tok).unwrap() && a.is_output_reserved(id));
        let (_, tok) = a.poll_reserved_transmit_for(10, id, &mut out, 16).unwrap();
        let smaller = if ipv4 { 1000 } else { 1280 };
        a.set_first_hop_mtu(10, id, smaller).unwrap();
        assert!(a.reject_unsubmitted(tok.unwrap()).unwrap() && a.transport_info(id).unwrap().retransmitted == 0);
        let (mut delayed, mut at, end) = (Vec::new(), first.0.wrapping_add(mss as u32), first.0.wrapping_add(gso.payload_len as u32));
        while a.is_output_reserved(id) {
            let (poll, tok) = a.poll_reserved_transmit_for(10, id, &mut out, 16).unwrap();
            let p = poll.packet.unwrap();
            let (seq, len) = segment(&p, &out[..p.len]);
            assert!(p.len + usize::from(header) <= smaller as usize && seq == at && a.accept_transmit(10, tok.unwrap()).unwrap());
            at = at.wrapping_add(len as u32);
            delayed.push((p, out[..p.len].to_vec()));
        }
        assert!(at == end && a.transport_info(id).unwrap().retransmitted == 0);
        let est = a.path_mtu_info(id).unwrap().unwrap().current_mtu;
        assert!(a.pmtu_feedback(11, tuple, first.0.0, 1500, header, 1280.min(smaller)).unwrap());
        assert_eq!(a.path_mtu_info(id).unwrap().unwrap().current_mtu, est);
        let info = a.transport_info(id).unwrap();
        let (rescaled, ssthresh) = (info.cwnd, info.ssthresh);
        assert!(rescaled <= cwnd && !info.recovery);
        let (mut repaired, quoted_end, mut t, mut restart) = (first.0, first.0.wrapping_add(mss as u32), 11, true);
        while repaired != quoted_end {
            let mut sent_n = 0;
            while let Some((p, bytes, tok)) = reserve(&mut a, t, id, false) {
                let (seq, len) = segment(&p, &bytes);
                assert!(a.accept_transmit(t, tok).unwrap());
                if seq.at_or_after(quoted_end) { assert!(seq.at_or_after(end)); }
                else { assert!(seq == repaired && !seq.wrapping_add(len as u32).after(quoted_end)); repaired = seq.wrapping_add(len as u32); sent_n += 1; }
                b.input(t, p.ip, &bytes).unwrap();
            }
            if restart { assert_eq!(sent_n, 1); restart = false; }
            let info = a.transport_info(id).unwrap();
            assert!(info.cwnd >= rescaled && info.ssthresh == ssthresh && !info.recovery);
            feed(&mut b, &mut a, t);
            t += 1;
        }
        for (p, bytes) in &delayed { b.input(t, p.ip, bytes).unwrap(); }
        feed(&mut b, &mut a, t);
        while let Some((p, bytes, tok)) = reserve(&mut a, t, id, false) {
            assert!(segment(&p, &bytes).0.at_or_after(end) && a.accept_transmit(t, tok).unwrap());
            b.input(t, p.ip, &bytes).unwrap();
            feed(&mut b, &mut a, t);
        }
        let mut got = vec![0; data.len()];
        assert_eq!((a.send_progress(id).unwrap().unacknowledged_sequence, b.read(peer, &mut got).unwrap()), (first.0.wrapping_add(data.len() as u32).0, data.len()));
        assert_eq!(got, data);
    }
}
