use super::*;
use crate::test_support::{addresses, make_endpoint};
use crate::{ConnectionId, Endpoint, EndpointConfig, ListenerId};
use alloc::{collections::BTreeMap, sync::Arc};
use core::sync::atomic::{AtomicUsize, Ordering};

fn persist_sender(iss: u32, scale: u64, nagle: bool) -> Connection {
    let cfg = ConnectionConfig {
        timestamps: true, sack: true, rack: true, prr: true, prr_pacing: false, pacing: None, tlp: true, initial_window: InitialWindow::Iw10, rto_min_us: 200_000,
        peer_max_ack_delay_us: 499_999, delayed_ack_us: 200_000, adaptive_ack: true, congestion_algorithm: CongestionAlgorithm::Cubic, nagle,
        timebase: CallerTimebase { units_per_second: 1_000_000 * scale, ..Default::default() }, ..config(65_536, 1460)
    };
    let mut a = Connection::active(tuple(), cfg, iss, 0).unwrap(); packet(&mut a, 0);
    let (meta, mut bytes) = (ip(reverse(tuple())), [0; 28]);
    let n = wire::encode(meta, Header { source_port: tuple().remote.port(), destination_port: tuple().local.port(), sequence: 900, acknowledgment: iss.wrapping_add(1), flags: SYN | ACK, ae: false, window: 0, urgent_pointer: 0 }, &[2, 4, 3, 232, 1, 1, 4, 2], &[], &mut bytes).unwrap();
    a.input(10_000 * scale, &wire::parse(meta, &bytes[..n]).unwrap()).unwrap(); packet(&mut a, 10_000 * scale);
    assert!(!a.timestamps && !a.scaling && a.mss == 1000 && a.congestion.cwnd() == 10_000);
    a.write(&[0x55; 1000]).unwrap(); assert_eq!(a.loss_timer, Some((LossTimer::Zwp, 210_000 * scale))); a
}
fn emit_hdr(a: &mut Connection, now: Instant) -> (Header, Vec<u8>) { let raw = packet(a, now); let s = wire::parse(ip(tuple()), &raw).unwrap(); (s.header, s.payload.to_vec()) }
fn ack_w(a: &mut Connection, now: Instant, ack: Seq, w: u16) { inject(a, now, Seq(901), ack, ACK, w, &[]); }

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.4
//= type=test
//= reason=A real receiver with full storage receives the current-sequence urgent control before the old-sequence window probe; application urgent notification advances without consuming receive space or queued sender data. The two controls consume only one persist-backoff event.
//# A TCP receiver MUST process the RST and URG fields of all incoming segments,
//# even when the receive window is zero (MUST-66).
fn empty_probe_reopening_backoff_reserved_urgent_and_flight() {
    for order in 0..3 {
        for (iss, scale, nagle) in [(0, 1, false), (u32::MAX, 1000, true)] {
            let mut a = persist_sender(iss, scale, nagle); let (base, now) = (Seq(iss.wrapping_add(1)), 210_000 * scale);
            if order != 0 { a.timeout(now).unwrap(); }
            if order == 2 { let (h, p) = emit_hdr(&mut a, now); assert_eq!((h.sequence, p.len(), h.flags, a.snd_nxt, a.flight(), a.rack.packet_counts().unacked, a.last_output_range, a.rto_deadline), (iss, 0, ACK, base, 0, 0, None, None)); }
            ack_w(&mut a, now, base, 2000); assert!(a.transport_info().rwnd_limited_us == 200_000 && !a.probe_pending && a.persist_deadline.is_none());
            let (h, p) = emit_hdr(&mut a, now); assert_eq!((h.sequence, p.len(), h.flags, a.snd_nxt, a.consecutive_timeouts, a.congestion.in_recovery()), (base.0, 1000, PSH | ACK, base.wrapping_add(1000), 0, false));
        }
    }
    for iss in [0, u32::MAX] {
        let mut a = persist_sender(iss, 1, true); let base = a.snd_nxt; a.timeout(210_000).unwrap(); packet(&mut a, 210_000); ack_w(&mut a, 210_001, base.wrapping_add(1), 2000);
        assert!(a.snd_una == base && a.snd_nxt == base && a.snd_wnd == 0 && a.send.len() == 1000 && emit_hdr(&mut a, 210_001).1.is_empty());
        ack_w(&mut a, 210_002, base, 2000); let before = (a.snd_nxt, a.congestion.cwnd(), a.rto_deadline);
        assert!(a.transmit(210_002, &mut [0; 19]) == Err(Error::OutputTooSmall) && (a.snd_nxt, a.congestion.cwnd(), a.rto_deadline) == before && (emit_hdr(&mut a, 210_002).1.len(), a.congestion.cwnd()) == (1000, 10_000));

        let mut a = persist_sender(iss, 1, true); let (base, bl) = (a.snd_nxt, (a.rto(), a.congestion.cwnd(), a.rtt_sample_after));
        for (now, next) in [(210_000, 610_000), (610_000, 1_410_000), (1_410_000, 3_010_000)] {
            a.timeout(now).unwrap(); let b = (a.persist_interval, a.loss_timer);
            assert!(a.transmit(now, &mut [0; 19]) == Err(Error::OutputTooSmall) && (a.persist_interval, a.loss_timer) == b);
            let (h, p) = emit_hdr(&mut a, now); assert_eq!((h.sequence, p.len(), a.loss_timer), (base.wrapping_add(u32::MAX).0, 0, Some((LossTimer::Zwp, next))));
            ack_w(&mut a, now + 1, base, 0);
            assert_eq!((a.loss_timer, a.snd_una, a.snd_nxt, (a.rto(), a.congestion.cwnd(), a.rtt_sample_after), a.transport_info().notsent_bytes), (Some((LossTimer::Zwp, next)), base, base, bl, 1000));
        }
        let mut a = persist_sender(iss, 1, true); let base = a.snd_nxt; ack_w(&mut a, 20_000, base, 2000); packet(&mut a, 20_000); let high = a.snd_nxt;
        ack_w(&mut a, 21_000, base, 0); let d = a.next_deadline().unwrap(); a.timeout(d).unwrap(); let (h, p) = emit_hdr(&mut a, d);
        assert_eq!((h.sequence, p.as_slice(), a.snd_una, a.snd_nxt, a.consecutive_timeouts, a.transport_info().notsent_bytes), (base.0, &[0x55][..], base, high, 0, 0));
        for opened in [false, true] {
            let (mut a, mut out) = (persist_sender(iss, 1, true), [0; 1500]); let base = a.snd_nxt;
            a.timeout(210_000).unwrap(); let n = a.transmit_selected(210_000, &mut out, true).unwrap().unwrap();
            assert!(wire::parse(ip(tuple()), &out[..n]).unwrap().payload.is_empty());
            let (mut d, interval) = (a.last_departure.unwrap(), a.persist_interval); assert!(d.persist && !d.stream && !d.rto && a.persist_unanswered_since.is_none());
            if opened { ack_w(&mut a, 211_000, base, 2000); } a.accept_reserved_output(212_000, &mut d, 0, 0, true).unwrap();
            let (es, ed) = if opened { (None, None) } else { (Some(212_000), Some(212_000 + interval)) };
            assert_eq!((d.persist, a.rto_deadline, a.snd_nxt, a.rack.packet_counts().unacked, a.persist_unanswered_since, a.persist_deadline), (false, None, base, 0, es, ed));
            a.accept_reserved_output(212_001, &mut d, 0, 0, true).unwrap(); assert_eq!(a.persist_deadline, ed);
        }
    }
    for res in [false, true] {
        let mut a = persist_sender(u32::MAX - 500, 1, true); assert_eq!(a.write_urgent(&[0x77; 65_000]).unwrap(), 64_536);
        let (base, mut out) = (a.snd_nxt, [0; 1500]); a.timeout(210_000).unwrap();
        for (i, seq) in [base, base.wrapping_add(u32::MAX)].into_iter().enumerate() {
            let n = a.transmit_selected(210_000, &mut out, res).unwrap().unwrap(); let p = wire::parse(ip(tuple()), &out[..n]).unwrap();
            assert_eq!((p.header.sequence, p.payload.len(), p.header.urgent_pointer), (seq.0, 0, u16::MAX));
            if res { let mut d = a.last_departure.unwrap(); assert_eq!(d.persist, i == 1); a.accept_reserved_output(210_000, &mut d, 0, 0, true).unwrap(); }
        }
        assert!(!a.probe_pending && a.transmit(210_000, &mut out) == Ok(None) && a.snd_nxt == base);
    }
    let (mut a, mut b) = pair(config(4, 4), 100); a.write(b"abcd").unwrap(); deliver(&mut a, &mut b, 40); deliver(&mut b, &mut a, 50); assert_eq!(b.receive_window(), 0);
    a.write_urgent(b"e").unwrap(); let (base, d, interval) = (a.snd_nxt, a.next_deadline().unwrap(), a.persist_interval); a.timeout(d).unwrap();
    let r1 = deliver(&mut a, &mut b, d); let n1 = wire::parse(ip(tuple()), &r1).unwrap();
    assert_eq!((n1.header.sequence, n1.payload.len(), b.take_events().urgent, a.persist_interval, a.probe_pending), (base.0, 0, Some(5), interval, true));
    let r2 = deliver(&mut a, &mut b, d); let n2 = wire::parse(ip(tuple()), &r2).unwrap();
    assert_eq!((n2.header.sequence, n2.payload.len(), a.probe_pending, a.persist_interval), (base.wrapping_add(u32::MAX).0, 0, false, 2 * interval));
    deliver(&mut b, &mut a, d + 1); assert!(a.snd_nxt == base && a.transmit(d + 1, &mut [0; 64]) == Ok(None));
}

struct PeerNet {
    a: Endpoint, b: Endpoint, aid: ConnectionId, bid: Option<ConnectionId>, listener: ListenerId, now: u64,
    queue: BTreeMap<u64, Vec<(bool, IpMetadata, Vec<u8>, u8)>>, reading: bool, drop_update: bool, delivered: Vec<u8>,
    first_read: Option<u64>, last_read: Option<u64>, shared_slots: usize, shared_seq: Option<u32>,
    shared_ranges: Vec<(usize, usize, usize)>, held: Vec<crate::Payload>, reject_mixed: bool, rejections: usize, shrink_after_reject: bool, accepted_shared: Vec<usize>,
}
impl PeerNet {
    fn new(ipv6: bool, sack: bool, ecn: bool, pmtud: bool) -> Self {
        let mut c = ConnectionConfig {
            mss: 1000, pmtud: pmtud.then_some(crate::PmtudConfig::new(1500)), send_capacity: 65536, receive_capacity: 65536, timestamps: false, sack, rack: sack, tlp: sack,
            prr: true, prr_pacing: false, pacing: None, initial_window: InitialWindow::Iw10, congestion_algorithm: CongestionAlgorithm::Cubic, rto_min_us: 200_000, delayed_ack_us: 0, ecn, ..Default::default()
        };
        let ep = |connection| make_endpoint(EndpointConfig { connection, max_connections: 2, max_listeners: 1, max_buffer_bytes: 16 * 1024 * 1024, ..Default::default() }, 42, 0);
        let (mut a, mut b, (local, remote)) = (ep(c.clone()), { c.receive_capacity = 10_000; ep(c) }, addresses(ipv6, 40000));
        let (listener, aid) = (b.listen(remote, 1).unwrap(), a.connect(0, local, remote).unwrap());
        Self { a, b, aid, bid: None, listener, now: 0, queue: BTreeMap::new(), reading: false, drop_update: false, delivered: Vec::new(), first_read: None, last_read: None,
            shared_slots: 0, shared_seq: None, shared_ranges: Vec::new(), held: Vec::new(), reject_mixed: false, rejections: 0, shrink_after_reject: false, accepted_shared: Vec::new() }
    }
    fn output(&mut self, from_a: bool) {
        for _ in 0..4096 {
            let mut bytes = vec![0; 2048];
            let out = if from_a && self.shared_slots != 0 {
                let mut parts = Vec::with_capacity(self.shared_slots);
                let (out, att) = self.a.poll_reserved_transmit_shared_for(self.now, self.aid, &mut bytes, &mut parts, 64).unwrap();
                if let Some(tx) = out.packet {
                    let count: usize = parts.iter().map(crate::Payload::len).sum();
                    if count != 0 && self.reading && self.reject_mixed {
                        assert!(self.a.reject_unsubmitted(att.unwrap()).unwrap()); self.reject_mixed = false; self.rejections += 1;
                        if self.shrink_after_reject { self.a.set_first_hop_mtu(self.now, self.aid, 440).unwrap(); self.shrink_after_reject = false; }
                        continue;
                    }
                    bytes.truncate(tx.len - count); for p in &parts { bytes.extend_from_slice(p.as_slice()); }
                    if count != 0 {
                        let seq = wire::parse(tx.ip, &bytes).unwrap().header.sequence; let mut off = seq.wrapping_sub(*self.shared_seq.get_or_insert(seq)) as usize;
                        for p in &parts { let &(s, ptr, l) = self.shared_ranges.iter().find(|&&(s, _, l)| off >= s && off < s + l).unwrap(); assert!(p.as_slice().as_ptr() as usize == ptr + off - s && p.len() <= s + l - off); off += p.len(); }
                        if self.reading { self.accepted_shared.push(count); }
                    }
                    assert!(self.a.accept_transmit(self.now, att.unwrap()).unwrap()); self.held.extend(parts);
                }
                out
            } else if from_a { self.a.poll_transmit(self.now, &mut bytes, 64).unwrap() } else { self.b.poll_transmit(self.now, &mut bytes, 64).unwrap() };
            if let Some(tx) = out.packet {
                bytes.truncate(tx.len); let s = wire::parse(tx.ip, &bytes).unwrap();
                if !from_a && self.drop_update && s.payload.is_empty() && s.header.window > 0 && s.header.flags == wire::ACK { self.drop_update = false; }
                else { self.queue.entry(self.now + 10_000).or_default().push((from_a, tx.ip, bytes, tx.ecn)); }
            }
            if !out.more_work && out.packet.is_none() { return; }
        }
        panic!("output did not quiesce");
    }
    fn read(&mut self) {
        if !self.reading { return; } let id = self.bid.unwrap();
        while self.b.readable_bytes(id).unwrap() != 0 { let mut buf = [0; 2048]; let n = self.b.read(id, &mut buf).unwrap(); self.first_read.get_or_insert(self.now); self.last_read = Some(self.now); self.delivered.extend_from_slice(&buf[..n]); }
    }
    fn until(&mut self, end: u64) {
        let step = |s: &mut Self, now: u64| {
            s.now = now; s.a.on_timeout(now, 64).unwrap(); s.b.on_timeout(now, 64).unwrap();
            if let Some(pkts) = s.queue.remove(&now) {
                for (fa, meta, bytes, ecn) in pkts {
                    if fa { s.b.input_with_traffic_class(now, meta, ecn, &bytes).unwrap(); } else { s.a.input_with_traffic_class(now, meta, ecn, &bytes).unwrap(); }
                    if s.bid.is_none() { s.bid = s.b.accept(s.listener).ok(); } s.read(); s.output(!fa);
                }
            }
            s.output(true); s.output(false); s.read();
            if s.reading { let i = s.a.transport_info(s.aid).unwrap(); assert!(!i.loss && !i.recovery && i.rto_backoff == 0 && i.cwnd >= 10 * i.mss); }
        };
        step(self, self.now);
        for _ in 0..20_000 {
            if self.now >= end { return; }
            let next = self.queue.first_key_value().map(|(t, _)| *t).into_iter().chain(self.a.next_deadline()).chain(self.b.next_deadline()).min().unwrap_or(end).min(end);
            step(self, next);
        }
        panic!("timers did not quiesce");
    }
    fn warm_shared(ipv6: bool, sack: bool, ecn: bool, pmtud: bool, slots: usize, reject: bool, shrink: bool) -> Self {
        let mut n = Self::new(ipv6, sack, ecn, pmtud); n.until(40_000); n.a.write(n.aid, &[0x11; 10_000]).unwrap(); n.until(100_000);
        n.a.enable_output_reservations().unwrap(); n.a.enable_shared_output(slots).unwrap(); (n.shared_slots, n.reject_mixed, n.shrink_after_reject) = (slots, reject, shrink); n
    }
    fn reopen_at(&mut self, at: u64) {
        self.until(at); let mut warm = [0; 10_000]; assert!(self.b.read(self.bid.unwrap(), &mut warm).unwrap() == 10_000 && warm == [0x11; 10_000]);
        self.reading = true; self.until(at + 500_000);
    }
}

#[test]
fn persist_reopen_real_peer_delivers_scalar_shared_and_shrunk_mtu_without_false_loss() {
    for (at, ipv6, sack, ecn, bytes, mode) in [(400_000, false, false, false, 1, 0), (400_000, false, true, true, 1000, 1),
        (400_000, true, true, false, 20_000, 2), (1_600_000, true, false, true, 1000, 1), (1_600_000, false, true, false, 20_000, 2), (1_600_000, true, true, true, 1, 0)] {
        let mut n = PeerNet::new(ipv6, sack, ecn, false); n.until(40_000); n.a.write(n.aid, &[0x11; 10_000]).unwrap(); n.until(90_000);
        let payload: Vec<_> = (0..bytes).map(|i| (i % 251) as u8).collect();
        if mode != 0 { n.until(if mode == 1 { 100_000 } else { at - 190_000 }); n.a.write(n.aid, &payload).unwrap(); }
        n.until(at); if mode == 0 { n.a.write(n.aid, &payload).unwrap(); } n.drop_update = mode == 2; n.reopen_at(at);
        assert_eq!((n.delivered, n.first_read, n.a.transport_info(n.aid).unwrap().unacked), (payload, Some(at + if mode == 2 { 40_000 } else { 20_000 }), 0));
    }
    for (ipv6, sack, ecn, split, slots, reject, size) in [(false, false, false, false, 1, false, 1000), (false, true, true, true, 1, true, 1000),
        (true, true, false, true, 2, true, 20_000), (true, false, true, false, 2, false, 20_000)] {
        let mut n = PeerNet::warm_shared(ipv6, sack, ecn, false, slots, reject, false);
        let (payload, completed, spans) = ((0..size).map(|i| (i % 251) as u8).collect::<Vec<_>>(), Arc::new(AtomicUsize::new(0)), if split { vec![(0, 1), (1, size)] } else { vec![(0, size)] });
        for &(s, e) in &spans {
            let done = completed.clone(); let owned = crate::Payload::from_vec(payload[s..e].to_vec()).with_release(move || { done.fetch_add(1, Ordering::SeqCst); });
            n.shared_ranges.push((s, owned.as_slice().as_ptr() as usize, e - s)); assert_eq!(n.a.write_shared(n.aid, owned, e != size, false, None).unwrap(), e - s);
        }
        n.reopen_at(400_000); assert_eq!((n.delivered, n.rejections, completed.load(Ordering::SeqCst), n.a.transport_info(n.aid).unwrap().unacked), (payload, usize::from(reject), 0, 0));
        if size == 1000 { assert_eq!(n.last_read, Some(if split && slots == 1 { 440_000 } else { 420_000 })); }
        n.held.clear(); assert_eq!(completed.load(Ordering::SeqCst), spans.len());
    }
    for (sack, ecn) in [(false, false), (true, true)] {
        let mut n = PeerNet::warm_shared(false, sack, ecn, true, 2, true, true); let data = crate::Payload::from_vec(vec![0x55; 1000]);
        n.shared_ranges.push((0, data.as_slice().as_ptr() as usize, 1000)); n.a.write_shared(n.aid, data, false, false, None).unwrap(); n.reopen_at(400_000);
        assert_eq!((n.rejections, n.accepted_shared, n.delivered, n.last_read, n.a.path_mtu_info(n.aid).unwrap().unwrap().current_mtu), (1, vec![400, 400, 200], vec![0x55; 1000], Some(420_000), 440));
    }
}

/// Only our FIN is in flight, and the peer closes its window without having taken it. What asks about the
/// window then is the FIN itself, one RTO after it was sent and twice as far apart each time. An empty
/// segment at the peer's RCV.NXT is an ordinary ACK: nobody has to answer it, and the FIN never got through.
/// The peer is played by hand and says no more than section 3.10.7.4 asks of it.
#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6
//= type=test
//# If the window shrinks to zero, the TCP
//# implementation MUST probe it in the standard way (described below)
//# (MUST-35).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.1
//= type=test
//# As long as the receiving TCP peer continues to send acknowledgments in response
//# to the probe segments, the sending TCP peer MUST allow the connection to stay
//# open (MUST-37).
fn a_fin_alone_probes_a_closed_window() {
    let user_timeout = ConnectionConfig::default().user_timeout_us;
    // For how long the window is closed, and whether the peer takes a FIN into it all the same. That the
    // window is open again reaches us only with the answer to a probe.
    for (closed_for, takes) in [(u64::MAX, true), (user_timeout + 100_000_000, false), (0, false)] {
        for (peer_closed, reserved) in [(false, false), (false, true), (true, false), (true, true)] {
            let (mut a, _) = pair(config(1_000, 1_000), 100);
            if peer_closed { inject(&mut a, 35, Seq(901), Seq(101), ACK | FIN, 1_000, &[]); packet(&mut a, 35); }
            let send = |a: &mut Connection, now| {
                let mut out = [0; 100];
                let n = crate::connection::test_support::select_and_commit(a, now, &mut out, reserved).unwrap();
                let s = seg_of(a, &out[..n]); (s.header.flags, Seq(s.header.sequence), s.payload.len())
            };
            a.shutdown().unwrap();
            let fin = (ACK | FIN, Seq(101), 0);
            assert_eq!(send(&mut a, 40), fin);
            ack_a(&mut a, 50, fin.1, 0); no_tx(&mut a, 50);
            let (mut now, mut wait) = (40, a.rto());
            loop {
                now += wait; wait = (2 * wait).min(60_000_000);
                assert_eq!((a.user_deadline(), a.next_deadline()), (None, Some(now)));
                a.timeout(now).unwrap();
                assert_eq!(send(&mut a, now), fin, "closed for {closed_for}, {now}");
                assert_eq!(a.user_deadline(), Some(now + user_timeout)); no_tx(&mut a, now);
                if takes || now >= closed_for { break; }
                // A refusal puts off the end, and sends nothing by itself.
                ack_a(&mut a, now + 10, fin.1, 0); no_tx(&mut a, now + 10);
            }
            ack_a(&mut a, now + 10, fin.1.wrapping_add(1), if takes { 0 } else { 1_000 });
            assert_eq!((a.state(), a.loss_timer), (if peer_closed { State::Closed } else { State::FinWait2 }, None));
            no_tx(&mut a, now + 10);
        }
    }
    // With an octet before it the probe is that octet. The FIN is one once the octet has been taken.
    let (mut a, _) = pair(config(1_000, 1_000), 100); a.write(b"x").unwrap(); a.shutdown().unwrap();
    let (h, p) = emit_hdr(&mut a, 40); assert_eq!((h.flags & FIN, p.as_slice()), (FIN, &b"x"[..]));
    ack_a(&mut a, 50, Seq(101), 0); let now = fire_loss(&mut a);
    let (h, p) = emit_hdr(&mut a, now); assert_eq!((h.flags & FIN, h.sequence, p.as_slice()), (0, 101, &b"x"[..]));
    ack_a(&mut a, now + 10, Seq(102), 0); let now = fire_loss(&mut a);
    let (h, p) = emit_hdr(&mut a, now); assert_eq!((h.flags, h.sequence, p.len()), (ACK | FIN, 102, 0));
}
