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
    a.write(&[0x55; 1000]).unwrap(); assert_eq!(a.loss_timer, Some((LossTimer::Zwp, 220_000 * scale))); a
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
            let mut a = persist_sender(iss, scale, nagle); let (base, now) = (Seq(iss.wrapping_add(1)), 220_000 * scale);
            if order != 0 { a.timeout(now).unwrap(); }
            if order == 2 { let (h, p) = emit_hdr(&mut a, now); assert_eq!((h.sequence, p.len(), h.flags, a.snd_nxt, a.flight(), a.rack.packet_counts().unacked, a.last_output_range, a.rto_deadline), (iss, 0, ACK, base, 0, 0, None, None)); }
            ack_w(&mut a, now, base, 2000); assert!(a.transport_info().rwnd_limited_us == 210_000 && !a.probe_pending && a.persist_deadline.is_none());
            let (h, p) = emit_hdr(&mut a, now); assert_eq!((h.sequence, p.len(), h.flags, a.snd_nxt, a.consecutive_timeouts, a.congestion.in_recovery()), (base.0, 1000, PSH | ACK, base.wrapping_add(1000), 0, false));
        }
    }
    for iss in [0, u32::MAX] {
        let mut a = persist_sender(iss, 1, true); let base = a.snd_nxt; a.timeout(220_000).unwrap(); packet(&mut a, 220_000); ack_w(&mut a, 220_001, base.wrapping_add(1), 2000);
        assert!(a.snd_una == base && a.snd_nxt == base && a.snd_wnd == 0 && a.send.len() == 1000 && emit_hdr(&mut a, 220_001).1.is_empty());
        ack_w(&mut a, 220_002, base, 2000); let before = (a.snd_nxt, a.congestion.cwnd(), a.rto_deadline);
        assert!(a.transmit(220_002, &mut [0; 19]) == Err(Error::OutputTooSmall) && (a.snd_nxt, a.congestion.cwnd(), a.rto_deadline) == before && (emit_hdr(&mut a, 220_002).1.len(), a.congestion.cwnd()) == (1000, 10_000));

        let mut a = persist_sender(iss, 1, true); let (base, bl) = (a.snd_nxt, (a.rto(), a.congestion.cwnd(), a.rtt_sample_after));
        for (now, next) in [(220_000, 640_000), (640_000, 1_480_000), (1_480_000, 3_160_000)] {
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
            a.timeout(220_000).unwrap(); let n = a.transmit_selected(220_000, &mut out, true).unwrap().unwrap();
            assert!(wire::parse(ip(tuple()), &out[..n]).unwrap().payload.is_empty());
            let (mut d, interval) = (a.last_departure.unwrap(), a.persist_interval); assert!(d.persist && !d.stream && !d.rto && a.persist_unanswered_since.is_none());
            if opened { ack_w(&mut a, 221_000, base, 2000); } a.accept_reserved_output(222_000, &mut d, 0, 0, true).unwrap();
            let (es, ed) = if opened { (None, None) } else { (Some(222_000), Some(222_000 + interval)) };
            assert_eq!((d.persist, a.rto_deadline, a.snd_nxt, a.rack.packet_counts().unacked, a.persist_unanswered_since, a.persist_deadline), (false, None, base, 0, es, ed));
            a.accept_reserved_output(222_001, &mut d, 0, 0, true).unwrap(); assert_eq!(a.persist_deadline, ed);
        }
    }
    for res in [false, true] {
        let mut a = persist_sender(u32::MAX - 500, 1, true); assert_eq!(a.write_urgent(&[0x77; 65_000]).unwrap(), 64_536);
        let (base, mut out) = (a.snd_nxt, [0; 1500]); a.timeout(220_000).unwrap();
        for (i, seq) in [base, base.wrapping_add(u32::MAX)].into_iter().enumerate() {
            let n = a.transmit_selected(220_000, &mut out, res).unwrap().unwrap(); let p = wire::parse(ip(tuple()), &out[..n]).unwrap();
            assert_eq!((p.header.sequence, p.payload.len(), p.header.urgent_pointer), (seq.0, 0, u16::MAX));
            if res { let mut d = a.last_departure.unwrap(); assert_eq!(d.persist, i == 1); a.accept_reserved_output(220_000, &mut d, 0, 0, true).unwrap(); }
        }
        assert!(!a.probe_pending && a.transmit(220_000, &mut out) == Ok(None) && a.snd_nxt == base);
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
        assert_eq!((n.delivered, n.first_read, n.a.transport_info(n.aid).unwrap().unacked), (payload, Some(at + if mode == 2 { 60_000 } else { 20_000 }), 0));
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
        // The peer's own FIN comes not at all, before ours leaves (LAST-ACK), or after it (CLOSING).
        for (peer_fin, reserved) in [(0, false), (0, true), (35, false), (35, true), (45, false), (45, true)] {
            let (mut a, _) = pair(config(1_000, 1_000), 100);
            let close_peer = |a: &mut Connection, now| if peer_fin == now { inject(a, now, Seq(901), Seq(101), ACK | FIN, 1_000, &[]); packet(a, now); };
            close_peer(&mut a, 35);
            let send = |a: &mut Connection, now| {
                let mut out = [0; 100];
                let n = crate::connection::test_support::select_and_commit(a, now, &mut out, reserved).unwrap();
                let s = seg_of(a, &out[..n]); (s.header.flags, Seq(s.header.sequence), s.payload.len())
            };
            a.shutdown().unwrap();
            let fin = (ACK | FIN, Seq(101), 0);
            assert_eq!(send(&mut a, 40), fin); close_peer(&mut a, 45);
            assert_eq!(a.state(), match peer_fin { 0 => State::FinWait1, 35 => State::LastAck, _ => State::Closing });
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
            assert_eq!((a.state(), a.loss_timer), (match peer_fin { 0 => State::FinWait2, 35 => State::Closed, _ => State::TimeWait }, None));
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

/// The peer of a connection that its application has left, played by hand. It answers every segment that
/// reaches it with what it has taken so far.
#[derive(Clone, Copy, Debug)]
enum Peer {
    /// Takes nothing and says this window.
    Says(u16),
    /// Nothing reaches it, and nothing comes back.
    Vanished,
    /// Takes nothing and says 0, but every so often its window is open for a moment. What leaves then is lost.
    OpensEvery(Instant),
    /// Takes nothing and says 0, but its window is open whenever a timeout is due.
    OpenWhenDue,
    /// An honest one, whose application reads so much every so often. That is its window.
    Reads(Instant, u16),
}
use Peer::*;

/// A connection that has given up writing (`leave`: close or shutdown) with a FIN left behind `octets`, and
/// what the peer has taken. With `sent` all of it may leave. Else the window was full before.
fn left_behind(octets: usize, sent: bool, rto_min_us: u64, leave: fn(&mut Connection) -> Result<(), Error>) -> (Connection, Seq) {
    left_behind_by(ConnectionConfig { rto_min_us, ..config(1_000, 1_000) }, octets, sent, leave)
}
fn left_behind_by(config: ConnectionConfig, octets: usize, sent: bool, leave: fn(&mut Connection) -> Result<(), Error>) -> (Connection, Seq) {
    let (mut a, _) = pair(config, 100);
    let mut una = Seq(101); a.update_time(40).unwrap();
    if !sent { a.write(&[1; 100]).unwrap(); packet(&mut a, 40); una = una.wrapping_add(100); ack_a(&mut a, 40, una, 0); }
    if octets != 0 { a.write(&vec![2; octets]).unwrap(); }
    leave(&mut a).unwrap();
    (a, una)
}
/// Plays the peer until the connection has ended, the peer has everything, or nothing is due up to `until`.
/// Gives what the peer has taken.
fn play(a: &mut Connection, mut una: Seq, peer: Peer, until: Instant) -> Seq {
    let (mut now, mut room, mut out) = (a.now, 0, [0; 2_000]);
    let mut own = match peer { OpensEvery(every) | Reads(every, _) => now + every, _ => u64::MAX };
    loop {
        while let Some(n) = a.transmit(now, &mut out).unwrap() {
            let s = seg_of(a, &out[..n]);
            if let (Reads(..), true) = (peer, Seq(s.header.sequence) == una) {
                let took = s.payload.len().min(room as usize); room -= took as u16; una = una.wrapping_add(took as u32);
                if s.header.flags & FIN != 0 && took == s.payload.len() { una = una.wrapping_add(1); ack_a(a, now, una, room); return una; }
            }
            match peer { Vanished => {} Says(window) => ack_a(a, now, una, window), _ => ack_a(a, now, una, room) }
        }
        if a.state() == State::Closed { return una; }
        let due = a.next_deadline().unwrap(); assert!(due > now, "still due at {now}");
        if due.min(own) > until { return una; }
        now = due.min(own);
        match peer {
            OpensEvery(every) if now == own => { own += every; ack_a(a, now, una, 1_000); while a.transmit(now, &mut out).unwrap().is_some() {} ack_a(a, now, una, 0); }
            Reads(every, octets) if now == own => { own += every; room += octets; ack_a(a, now, una, room); }
            _ => {
                if let OpenWhenDue = peer { ack_a(a, now - 10, una, 1_000); no_tx(a, now - 10); assert_eq!(a.next_deadline(), Some(now)); }
                a.timeout(now).unwrap();
            }
        }
    }
}

/// The application has closed the connection, and its peer takes nothing of what is left. The connection ends
/// at the first timeout that comes 102 s or more after the first one, or 300 s if nothing is in flight,
/// whatever the peer says about its window. If the application has only shut down its sending side, there is
/// no such limit, only the user timeout of 300 s: for a peer that doesn't answer, or that doesn't acknowledge
/// what fits into its window.
#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.1
//= type=test
//= reason=Only a connection that its application has closed ends although the peer answers.
//# The behavior
//# is subject to the implementation's resource management concerns, as
//# noted in [41].
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.1
//= type=test
//= reason=With shutdown() alone the application still holds the connection, and no limit applies.
//# As long as the receiving TCP peer continues to send acknowledgments in response
//# to the probe segments, the sending TCP peer MUST allow the connection to stay
//# open (MUST-37).
fn an_orphan_ends_if_its_peer_takes_nothing() {
    // The first interval is the minimum plus 20 us in flight or 17 us queued. It doubles up to 60 s.
    for (peer, sent, rto, end) in [
        (Says(0), true, 200_000, 102_210_220), (Says(0), true, 1_000_000, 123_001_260),
        (Says(0), false, 200_000, 342_208_687), (Says(0), false, 1_000_000, 303_001_071),
        (Vanished, true, 200_000, 102_210_220), (Vanished, true, 1_000_000, 123_001_260),
        // The third timeout, R1, comes 120 s after the first one. The end waits for the next.
        (Vanished, true, 30_000_000, 210_000_020),
        // It had offered 1,000 octets and has taken back all but one.
        (Says(1), true, 200_000, 102_210_220),
        // An open window brings the next timeout forward. What it lets out for the first time gets its own 102 s.
        (OpensEvery(100_000_000), true, 200_000, 103_000_300), (OpensEvery(100_000_000), false, 200_000, 203_000_255),
        (OpenWhenDue, true, 200_000, 102_210_220),
    ] {
        for octets in [0, 500] {
            let (mut a, una) = left_behind(octets, sent, rto, Connection::close);
            assert_eq!(play(&mut a, una, peer, 2_000_000_000), una);
            assert_eq!((a.now, a.state(), a.close_reason(), a.next_deadline()), (40 + end, State::Closed, Some(CloseReason::TimedOut), None), "{peer:?}, {octets} octets, sent {sent}, RTO {rto}");
            if let Vanished = peer { assert!(a.take_events().retransmission_warning, "R2 before R1, RTO {rto}"); }
            let (mut a, una) = left_behind(octets, sent, rto, Connection::shutdown);
            play(&mut a, una, peer, 2_000_000_000);
            let given_up = matches!((peer, octets), (Vanished, _) | (Says(1), 0)).then_some((300_000_040, CloseReason::TimedOut));
            assert_eq!(a.close_reason().map(|reason| (a.now, reason)), given_up, "{peer:?}, {octets} octets, sent {sent}, RTO {rto}, only shut down");
        }
    }
    // The same if the peer has closed its side as well, before ours (LAST-ACK) or at the same time (CLOSING).
    for state in [State::LastAck, State::Closing] {
        let (mut a, _) = pair(ConnectionConfig { rto_min_us: 200_000, ..config(1_000, 1_000) }, 100);
        if state == State::Closing { a.close().unwrap(); packet(&mut a, 40); }
        inject(&mut a, 40, Seq(901), Seq(101), ACK | FIN, 0, &[]); packet(&mut a, 40);
        if state == State::LastAck { a.close().unwrap(); ack_a(&mut a, 40, Seq(101), 1_000); packet(&mut a, 40); ack_a(&mut a, 40, Seq(101), 0); }
        assert_eq!(a.state(), state); play(&mut a, Seq(101), Says(0), 2_000_000_000);
        assert_eq!((a.now, a.close_reason()), (102_210_260, Some(CloseReason::TimedOut)), "{state:?}");
    }
}

/// A peer that takes something from time to time gets everything, however long that takes.
#[test]
fn an_orphan_outlasts_a_slow_peer() {
    for (every, octets, reads) in [(60_000_000, 1_000, 1), (90_000_000, 100, 5)] {
        for (sent, rto) in [(true, 200_000), (true, 1_000_000), (false, 200_000), (false, 1_000_000)] {
            let (mut a, una) = left_behind(500, sent, rto, Connection::close);
            assert_eq!(play(&mut a, una, Reads(every, octets), 2_000_000_000), una.wrapping_add(501), "{octets} octets every {every}, sent {sent}, RTO {rto}");
            assert_eq!((a.state(), a.close_reason()), (State::FinWait2, None)); assert!(a.now >= reads * every);
        }
    }
}

/// At any RTO an orphan is still there 100 s after the first time that something was sent again. One that was
/// closed before its handshake was complete keeps the time of a SYN.
#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
//= type=test
//# The value of R2 SHOULD correspond to at least 100 seconds (SHLD-11).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
//= type=test
//# In particular, R2 for a SYN segment MUST be set large enough to provide
//# retransmission of the segment for at least 3 minutes (MUST-23).
fn an_orphan_is_kept_for_100_s() {
    // For each RTO, how many whole seconds after the first timeout the last one before 100 s comes. Where that
    // is 99, a limit of less than 100 s would show.
    for (rto, last) in [(1_000, 66), (5_000, 82), (50_000, 51), (200_000, 50), (1_000_000, 62), (1_505, 99), (6_080, 99), (48_800, 99), (196_000, 99), (793_000, 99)] {
        for (peer, octets) in [(Vanished, 0), (Vanished, 500), (Says(0), 0), (Says(0), 500)] {
            let (mut a, una) = left_behind(octets, true, rto, Connection::close);
            play(&mut a, una, peer, 40); let first = a.next_deadline().unwrap();
            play(&mut a, una, peer, first + 100_000_000);
            assert_eq!((a.state(), a.close_reason(), (a.now - first) / 1_000_000), (State::FinWait1, None, last), "{peer:?}, {octets} octets, RTO {rto}");
            play(&mut a, una, peer, 2_000_000_000); assert_eq!(a.close_reason(), Some(CloseReason::TimedOut));
        }
    }
    let syn = packet(&mut Connection::active(tuple(), config(1_000, 1_000), 100, 0).unwrap(), 0);
    let mut b = Connection::passive(reverse(tuple()), config(1_000, 1_000), 900, 10, &seg_a(&syn)).unwrap();
    b.close().unwrap(); play(&mut b, Seq(900), Vanished, 2_000_000_000);
    assert_eq!((b.now, b.close_reason()), (300_000_010, Some(CloseReason::TimedOut)));
}

/// When a connection ends whose peer takes nothing, while the application still holds it. By default that is
/// after 300 s without an answer (R2), and never while the peer answers. A timeout of the application
/// (TCP_USER_TIMEOUT) takes the place of the default, shorter or longer, and counts whatever the peer says.
#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
//= type=test
//= reason=By its own timeout, below and above the default. In the handshake that only shortens R2, as in Linux.
//# (d) An application MUST (MUST-21) be able to set the value for R2 for a
//# particular connection.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
//= type=test
//# However, the values of R1 and R2 may be different for SYN and data
//# segments.
fn a_timeout_of_the_application_takes_the_place_of_the_default() {
    const S: Instant = 1_000_000;
    let end = |a: &Connection| a.close_reason().map(|reason| (a.now, reason));
    // If somebody has set R2 as well, also to the value of the default, the earlier of the two counts.
    for (r2, own, silent, answered) in [
        (None, None, 300, None), (None, Some(60), 60, Some(60)), (None, Some(299), 299, Some(299)), (None, Some(600), 600, Some(600)),
        (Some(300), Some(600), 300, Some(600)), (Some(400), Some(600), 400, Some(600)), (Some(600), Some(400), 400, Some(400)),
    ] {
        for (peer, sent) in [(Vanished, true), (Vanished, false), (Says(0), true), (Says(0), false), (Says(1), true)] {
            let (mut a, una) = left_behind(500, sent, 200_000, |_| Ok(()));
            if let Some(r2) = r2 { a.set_user_timeout(r2 * S).unwrap(); }
            a.set_application_timeout(own.map(|own| own * S)).unwrap();
            // One that is parked on the fast path takes its end from the same limits.
            assert_eq!(a.fast_path_parked_end(Some(40), 40), Some(40 + silent * S));
            play(&mut a, una, peer, 2_000 * S);
            let at = if let Vanished = peer { Some(silent) } else { answered };
            // Behind a closed window R2 counts from the first probe that brought no answer.
            let from = if matches!(peer, Vanished) && !sent && own != at { 200_057 } else { 40 };
            assert_eq!(end(&a), at.map(|at| (from + at * S, CloseReason::TimedOut)), "{peer:?}, sent {sent}, R2 {r2:?}, own {own:?}");
        }
    }
    // The default is back once the application has taken its timeout back.
    let (mut a, una) = left_behind(500, true, 200_000, |_| Ok(()));
    a.set_application_timeout(Some(600 * S)).unwrap(); a.set_application_timeout(None).unwrap(); play(&mut a, una, Vanished, 2_000 * S);
    assert_eq!(end(&a), Some((40 + 300 * S, CloseReason::TimedOut)));
    // A SYN has an R2 of its own, which only a shorter timeout moves. FIN-WAIT-2 waits for no acknowledgment.
    for (own, handshake) in [(None, 300), (Some(60), 60), (Some(600), 300)] {
        let own = own.map(|own| own * S);
        let mut a = Connection::active(tuple(), config(1_000, 1_000), 100, 0).unwrap(); a.set_application_timeout(own).unwrap();
        let syn = packet(&mut a, 0); play(&mut a, Seq(100), Vanished, 2_000 * S);
        assert_eq!(end(&a), Some((handshake * S, CloseReason::TimedOut)), "SYN-SENT, own {own:?}");
        let mut b = Connection::passive(reverse(tuple()), config(1_000, 1_000), 900, 10, &seg_a(&syn)).unwrap(); b.set_application_timeout(own).unwrap();
        play(&mut b, Seq(900), Vanished, 2_000 * S);
        assert_eq!(end(&b), Some((10 + handshake * S, CloseReason::TimedOut)), "SYN-RECEIVED, own {own:?}");
        let (mut a, una) = left_behind(0, true, 200_000, Connection::close); a.set_application_timeout(own).unwrap(); packet(&mut a, 40);
        ack_a(&mut a, 40, una.wrapping_add(1), 1_000); assert_eq!(a.state(), State::FinWait2); play(&mut a, una, Vanished, 2_000 * S);
        assert_eq!(end(&a), Some((40 + 300 * S, CloseReason::TimedOut)), "FIN-WAIT-2, own {own:?}");
    }
}

#[test]
fn fin_wait_2_can_still_read_after_the_user_timeout_until_close() {
    const S: Instant = 1_000_000;
    for own in [None, Some(60 * S), Some(600 * S)] {
        let (mut a, mut b) = pair(config(1_000, 1_000), 100);
        a.set_application_timeout(own).unwrap();
        a.shutdown().unwrap();
        deliver(&mut a, &mut b, 40);
        deliver(&mut b, &mut a, 50);
        a.timeout(700 * S).unwrap();
        assert_eq!((a.state(), a.next_deadline()), (State::FinWait2, None));
        b.write(b"late").unwrap();
        deliver(&mut b, &mut a, 700 * S);
        let mut data = [0; 4];
        assert_eq!(a.read(&mut data), Ok(4));
        assert_eq!(&data, b"late");
        a.immediate_ack();
        deliver(&mut a, &mut b, 700 * S);
        a.update_time(800 * S).unwrap();
        a.close().unwrap();
        assert_eq!(a.next_deadline(), Some(1100 * S));
        a.timeout(1100 * S).unwrap();
        assert_eq!(a.close_reason(), Some(CloseReason::TimedOut));
    }
}

#[test]
fn fin_wait_2_window_reopening_does_not_extend_the_orphan_deadline() {
    const S: Instant = 1_000_000;
    for close_at in [800 * S, 45] {
        let (mut a, una) = left_behind(0, true, 200_000, Connection::shutdown);
        packet(&mut a, 40);
        let ack = una.wrapping_add(1);
        if close_at < 50 {
            a.update_time(close_at).unwrap();
            a.close().unwrap();
        }
        ack_a(&mut a, 50, ack, 0);
        assert_eq!((a.state(), a.snd_wnd), (State::FinWait2, 0));
        if close_at > 50 {
            a.update_time(close_at).unwrap();
            a.close().unwrap();
        }
        let start = close_at.max(50);
        assert_eq!(a.next_deadline(), Some(start + 300 * S));
        ack_a(&mut a, start + 200 * S, ack, 1_000);
        assert_ne!(a.snd_wnd, 0);
        assert_eq!(a.next_deadline(), Some(start + 300 * S));
        a.timeout(start + 300 * S).unwrap();
        assert_eq!(a.close_reason(), Some(CloseReason::TimedOut));
    }
}

#[test]
fn unacknowledged_fin_still_times_out_after_shutdown() {
    let (mut a, una) = left_behind(0, true, 200_000, Connection::shutdown);
    a.set_user_timeout(120_000_000).unwrap();
    play(&mut a, una, Vanished, 200_000_000);
    assert_eq!((a.now, a.close_reason()), (120_000_040, Some(CloseReason::TimedOut)));
}

/// What moves the end of an orphan: the peer takes something, a late close, a flush, somebody who still waits
/// for the close, and a limit that somebody has set, the application's own timeout (TCP_USER_TIMEOUT) or R2.
#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.1
//= type=test
//= reason=The limit for a connection that its application has closed counts from the first timeout since the peer has taken something, also if that was before the close.
//# The behavior
//# is subject to the implementation's resource management concerns, as
//# noted in [41].
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
//= type=test
//= reason=After a close, too: R2 takes the place of the 102 s, whether it was set for the connection or in the configuration, and so does the application's own timeout.
//# (d) An application MUST (MUST-21) be able to set the value for R2 for a
//# particular connection.
fn what_moves_the_end_of_an_orphan() {
    let (rto, end) = (200_000, |a: &Connection| (a.now, a.close_reason()));
    // Right before the end the peer takes 100 octets and still says 0. All of the time starts again.
    let (mut a, una) = left_behind(500, true, rto, Connection::close); play(&mut a, una, Says(0), 102_000_000);
    let una = una.wrapping_add(100); ack_a(&mut a, 102_000_000, una, 0); play(&mut a, una, Says(0), 2_000_000_000);
    assert_eq!(end(&a), (204_210_220, Some(CloseReason::TimedOut)));
    // Stuck before the close: that time counts, too. The timeouts come 0.2, 0.6, 1.4 s and so on after the first
    // segment, up to 51.0 and 102.2 s, and then every 60 s. The first one after the close can be the end, but not
    // with something in flight behind a window of 0. Then it's the second, as in Linux.
    for (peer, sent, closed_at, at) in [
        (Vanished, true, 30_000_000, 102_210_220), (Vanished, true, 120_000_000, 162_210_220),
        (Says(0), true, 30_000_000, 102_210_220), (Says(0), true, 120_000_000, 222_210_220), (Says(0), true, 400_000_000, 462_210_220),
        (Says(0), false, 120_000_000, 342_208_687), (Says(0), false, 400_000_000, 402_208_687),
    ] {
        let (mut a, una) = left_behind(500, sent, rto, Connection::shutdown);
        play(&mut a, una, peer, closed_at); a.update_time(closed_at).unwrap(); a.close().unwrap(); play(&mut a, una, peer, 2_000_000_000);
        assert_eq!(end(&a), (40 + at, Some(CloseReason::TimedOut)), "{peer:?}, sent {sent}, closed at {closed_at}");
    }
    // Stuck for a second, then the peer takes exactly 2^32 octets, and after 250 s the next ones are stuck. SND.UNA is
    // the same in both cases, but none of the time before counts. The lap is set by hand.
    for peer in [Vanished, Says(0)] {
        let (mut a, una) = left_behind(500, true, rto, |_| Ok(())); play(&mut a, una, peer, 1_000_000); assert!(a.cold.orphan_waits.is_some());
        a.acknowledged += 1 << 32; a.update_time(250_000_000).unwrap(); a.progress_at = a.now; a.persist_unanswered_since = None; a.consecutive_timeouts = 0;
        a.timeout(250_000_000).unwrap(); a.close().unwrap(); play(&mut a, una, peer, 2_000_000_000);
        assert_eq!(end(&a), (410_810_080, Some(CloseReason::TimedOut)), "{peer:?}, one lap later");
    }
    // A flush takes back what has waited for the window for 400 s. What is written an hour later, or a FIN alone, has
    // all of its time. What is in flight stays, and so does its time.
    for (sent, later, at) in [(false, 0, 4_342_208_687), (false, 500, 4_342_208_687), (true, 0, 462_210_260)] {
        let (mut a, una) = left_behind(500, sent, rto, |_| Ok(())); play(&mut a, una, Says(0), 400_000_000); a.update_time(400_000_000).unwrap();
        if sent { a.write(&[3; 100]).unwrap(); assert_eq!(a.flush(), Ok(100)); } else { assert_eq!((a.flush(), a.next_deadline()), (Ok(500), None)); a.update_time(4_000_000_000).unwrap(); }
        if later != 0 { a.write(&vec![4; later]).unwrap(); }
        a.close().unwrap(); play(&mut a, una, Says(0), 9_000_000_000);
        assert_eq!(end(&a), (at, Some(CloseReason::TimedOut)), "flushed, sent {sent}, {later} octets later");
    }
    // While somebody waits for the close (SO_LINGER), these limits don't hold, but the time runs on. After that the
    // first timeout, here 162.2 s after the first segment, can be the end, or the second one, as after a late close.
    for (peer, sent, at) in [(Says(0), true, 222_210_220), (Says(0), false, 342_208_687), (Vanished, true, 162_210_220)] {
        let (mut a, una) = left_behind(500, sent, rto, Connection::close); a.cold.lingering = true;
        play(&mut a, una, peer, 150_000_000); assert_eq!(a.close_reason(), None, "{peer:?}, sent {sent}");
        a.cold.lingering = false; play(&mut a, una, peer, 2_000_000_000);
        assert_eq!(end(&a), (40 + at, Some(CloseReason::TimedOut)), "{peer:?}, sent {sent}");
        let (mut a, una) = left_behind(500, sent, rto, Connection::close); a.cold.lingering = true; play(&mut a, una, peer, 2_000_000_000);
        assert_eq!(a.close_reason(), matches!(peer, Vanished).then_some(CloseReason::TimedOut), "{peer:?}, sent {sent}");
    }
    // The application's own timeout counts if it's shorter, and with something in flight also if it's longer.
    for (peer, sent, timeout, at) in [
        (Says(0), true, 60_000_000, None), (Says(0), false, 60_000_000, None), (Vanished, true, 60_000_000, None),
        (Says(0), true, 600_000_000, None), (Says(0), false, 600_000_000, Some(342_208_727)),
        (Vanished, true, 200_000_000, None), (Vanished, true, 600_000_000, None), (Vanished, false, 600_000_000, Some(342_208_727)),
    ] {
        let (mut a, una) = left_behind(500, sent, rto, Connection::close); a.set_application_timeout(Some(timeout)).unwrap();
        let own = a.application_deadline().unwrap(); assert!(own - timeout <= 40); play(&mut a, una, peer, 2_000_000_000);
        assert_eq!(end(&a), (at.unwrap_or(own), Some(CloseReason::TimedOut)), "{peer:?}, sent {sent}, timeout {timeout}");
    }
    // R2 counts in the same way if somebody has set it, also to the 300 s of its default, by a call or in the
    // configuration. A peer that doesn't answer is given up at R2 itself. Of two limits the earlier one counts.
    for (peer, sent, r2, timeout, at) in [
        (Says(0), true, 900, None, 942_210_220), (Says(0), true, 300, None, 342_210_220), (Says(0), true, 20, None, 25_402_540),
        (Says(0), false, 900, None, 342_208_687), (Says(0), false, 20, None, 25_402_159),
        (Vanished, true, 900, None, 900_000_000), (Vanished, true, 20, None, 20_000_000),
        (Says(0), true, 900, Some(600), 600_000_000), (Says(0), true, 600, Some(900), 642_210_220),
        (Vanished, true, 900, Some(600), 600_000_000), (Vanished, true, 600, Some(900), 600_000_000),
    ] {
        for configured in [false, true] {
            let user_timeout_us = r2 * 1_000_000;
            if configured && r2 == 300 { continue; }
            let own = ConnectionConfig { rto_min_us: rto, ..config(1_000, 1_000) };
            let (mut a, una) = left_behind_by(if configured { ConnectionConfig { user_timeout_us, ..own } } else { own }, 500, sent, Connection::close);
            if !configured { a.set_user_timeout(user_timeout_us).unwrap(); }
            a.set_application_timeout(timeout.map(|s: u64| s * 1_000_000)).unwrap(); play(&mut a, una, peer, 2_000_000_000);
            assert_eq!(end(&a), (40 + at, Some(CloseReason::TimedOut)), "{peer:?}, sent {sent}, R2 {r2} s, configured {configured}, timeout {timeout:?}");
        }
    }
}

/// Two ntcp ends both out of receive memory: the server's flight raises the peer's SND.WL1 to the
/// flight's end, while the peer refuses that data and keeps RCV.NXT at SND.UNA. Both ends close their
/// windows to 0.
fn two_oom_peers(timestamps: bool, sack: bool, peer_has_flight: bool) -> (Connection, Connection, Instant) {
    let cfg = ConnectionConfig { delayed_ack_us: 0, timestamps, sack, rack: sack, prr: sack, ..config(4_096, 1_000) };
    let (mut srv, mut peer) = pair(cfg, 100);
    let mut now = 40;
    // Put unread data in both receive queues so memory exhaustion refuses subsequent segments.
    srv.write(&[0x11; 1_000]).unwrap();
    peer.write(&[0x22; 1_000]).unwrap();
    drain_to(&mut srv, &mut peer, now);
    drain_to(&mut peer, &mut srv, now);
    now += 10;
    drain_to(&mut srv, &mut peer, now);
    drain_to(&mut peer, &mut srv, now);
    assert!(srv.receive.readable() != 0 && peer.receive.readable() != 0);

    // Exhaust receive memory on both ends.
    srv.receive_room = 0;
    peer.receive_room = 0;
    now += 10;

    // Peer's flight leaves before srv closes its window (simultaneous flights crossing on the wire).
    let peer_flight = if peer_has_flight {
        peer.write(&[0x33; 1_000]).unwrap();
        drain_pkts(&mut peer, now)
    } else {
        Vec::new()
    };

    // Server sends a multi-segment flight; peer accepts its ACKs but refuses data, closing srv's window.
    srv.write(&[0x44; 3_000]).unwrap();
    drain_to(&mut srv, &mut peer, now);
    drain_to(&mut peer, &mut srv, now);

    now += 10;
    // Server refuses peer's arriving flight (or closes its window before peer queues unsent data)
    // and replies with ACK(SEQ = srv.snd_nxt, WND = 0), raising peer.wl1 to the flight's end.
    if peer_has_flight {
        for p in &peer_flight {
            in_pkt(&mut srv, now, p);
        }
        drain_to(&mut srv, &mut peer, now);
    } else {
        srv.ack_nomem = true;
        srv.immediate_ack();
        drain_to(&mut srv, &mut peer, now);
        peer.write(&[0x33; 1_000]).unwrap();
    }

    assert_eq!((peer.snd_wnd, srv.snd_wnd, peer.receive.next()), (0, 0, srv.snd_una));
    assert_eq!(peer.wl1, srv.snd_nxt);
    assert!(peer.wl1.after(srv.snd_una), "flight must raise peer SND.WL1 to the flight's end");
    assert_eq!(peer.flight() != 0, peer_has_flight);
    (srv, peer, now)
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.1
//= type=test
//# As long as the receiving TCP peer continues to send acknowledgments in response
//# to the probe segments, the sending TCP peer MUST allow the connection to stay
//# open (MUST-37).
fn probe_answer_below_wl1_keeps_connection_open() {
    const USER_TIMEOUT: Instant = 300_000_000;
    assert_eq!(ConnectionConfig::default().user_timeout_us, USER_TIMEOUT);

    // With SACK and RACK an ACK in order takes a way of its own.
    for (timestamps, sack) in [(false, false), (true, false), (false, true), (true, true)] {
        for peer_has_flight in [true, false] {
            let (mut srv, mut peer, start) = two_oom_peers(timestamps, sack, peer_has_flight);
            let (wl1, wl2) = (peer.wl1, peer.wl2);
            let end = start + USER_TIMEOUT + 120_000_000;
            let mut now = start;
            let mut probes_seen = 0u32;

            while now < end {
                let due = srv.next_deadline().into_iter().chain(peer.next_deadline()).min().unwrap();
                now = due.min(end);
                srv.timeout(now).unwrap();
                peer.timeout(now).unwrap();
                assert_eq!(
                    peer.state(),
                    State::Established,
                    "peer ended at {} s (timestamps={timestamps}, sack={sack}, flight={peer_has_flight}, reason={:?})",
                    (now - start) / 1_000_000,
                    peer.close_reason()
                );
                // Peer's own probes get no direct reply; only srv's 1-octet probes (at srv.snd_una < peer.wl1)
                // reach peer, and peer's ProtoMem zero-window ACKs go back to srv.
                let _ = drain_pkts(&mut peer, now);
                for p in drain_pkts(&mut srv, now) {
                    if p.len() == 1 {
                        assert_eq!(Seq(p.seq()), srv.snd_una);
                        assert!(wl1.after(Seq(p.seq())));
                        in_pkt(&mut peer, now, &p);
                        probes_seen += 1;
                        assert_eq!((peer.snd_wnd, peer.wl1, peer.wl2, peer.persist_unanswered_since), (0, wl1, wl2, None));
                        drain_to(&mut peer, &mut srv, now);
                    }
                }
            }
            assert!(probes_seen >= 5, "expected repeated probes over 420 s, saw {probes_seen}");
            assert_eq!((srv.state(), peer.state(), peer.snd_wnd, peer.wl1, peer.wl2), (State::Established, State::Established, 0, wl1, wl2));

            // An old-seq answer advertising a nonzero window still never changes SND.WND, SND.WL1 or SND.WL2.
            let next_probe = peer.next_deadline().unwrap();
            peer.timeout(next_probe).unwrap();
            let _ = drain_pkts(&mut peer, next_probe);
            assert_eq!(peer.user_deadline(), Some(next_probe + USER_TIMEOUT));
            let una = peer.snd_una;
            let raw_probe = srv.snd_una;
            if !timestamps {
                inject(&mut peer, next_probe + 1, raw_probe, una, ACK, 4_000, &[]);
                assert_eq!((peer.snd_wnd, peer.wl1, peer.wl2, peer.user_deadline()), (0, wl1, wl2, None));
            }
        }
    }

    // TCP_USER_TIMEOUT and orphan limit after close stay unchanged even while answers below SND.WL1 arrive.
    for (with_close, own_timeout, limit) in [
        (false, Some(60_000_000), 60_000_000),
        (true, None, 150_000_000),
    ] {
        let (srv, mut peer, start) = two_oom_peers(false, false, true);
        let (below_wl1, una) = (srv.snd_una, peer.snd_una);
        if let Some(us) = own_timeout {
            peer.set_application_timeout(Some(us)).unwrap();
        }
        if with_close {
            let mut buf = [0; 1_000];
            assert_eq!(peer.read(&mut buf), Ok(1_000));
            peer.close().unwrap();
        }
        let end = start + limit + 10_000_000;
        let mut now = start;
        while now < end && peer.state() != State::Closed {
            now = peer.next_deadline().unwrap().min(end);
            peer.timeout(now).unwrap();
            if peer.state() == State::Closed {
                break;
            }
            let _ = drain_pkts(&mut peer, now);
            // Answer each probe with a segment starting below peer.wl1.
            inject(&mut peer, now, below_wl1, una, ACK, 0, &[]);
        }
        assert_eq!(peer.close_reason(), Some(CloseReason::TimedOut), "close={with_close}, own={own_timeout:?}");
    }
}

#[test]
fn silent_peer_still_times_out_after_answers_below_wl1() {
    const USER_TIMEOUT: Instant = 300_000_000;
    assert_eq!(ConnectionConfig::default().user_timeout_us, USER_TIMEOUT);

    for (sack, peer_has_flight) in [(false, true), (false, false), (true, true), (true, false)] {
        let (srv, mut peer, start) = two_oom_peers(false, sack, peer_has_flight);
        let (wl1, wl2, una) = (peer.wl1, peer.wl2, peer.snd_una);

        // First probe is answered by srv's 1-octet probe below SND.WL1.
        let t1 = peer.next_deadline().unwrap();
        peer.timeout(t1).unwrap();
        let _ = drain_pkts(&mut peer, t1);
        assert_eq!(peer.user_deadline(), Some(t1 + USER_TIMEOUT));
        inject(&mut peer, t1 + 10, srv.snd_una, una, ACK, 0, &[0x44]);
        assert_eq!((peer.user_deadline(), peer.snd_wnd, peer.wl1, peer.wl2), (None, 0, wl1, wl2));

        // Now the server falls silent. The next probe starts the 300 s clock.
        let first_silent = peer.next_deadline().unwrap();
        peer.timeout(first_silent).unwrap();
        let _ = drain_pkts(&mut peer, first_silent);
        let dl = first_silent + USER_TIMEOUT;
        assert_eq!(peer.user_deadline(), Some(dl));

        // Old ACKs (SEG.ACK < SND.UNA) and unacceptable segments must not postpone timeout or move SND.WND.
        let before_una = s_add(una, u32::MAX);
        for (s, k, f) in [
            (wl1, before_una, ACK),
            (srv.snd_una, before_una, ACK),
            (wl1, s_add(peer.snd_nxt, 1), ACK),
            (s_add(srv.snd_una, u32::MAX), una, ACK),
            (wl1, una, RST | ACK),
            (wl1, una, SYN | ACK),
        ] {
            inject(&mut peer, first_silent + 10, s, k, f, 4_000, &[]);
            assert_eq!((peer.user_deadline(), peer.snd_wnd, peer.wl1, peer.wl2), (Some(dl), 0, wl1, wl2));
        }

        // Subsequent unanswered probes keep the original deadline and give up at dl.
        let mut now = first_silent + 10;
        while now < dl {
            let due = peer.next_deadline().unwrap();
            assert!(due <= dl);
            now = due;
            if now == dl {
                peer.timeout(dl - 1).unwrap();
                assert_eq!(peer.state(), State::Established);
                peer.timeout(dl).unwrap();
                break;
            }
            peer.timeout(now).unwrap();
            let _ = drain_pkts(&mut peer, now);
            assert_eq!((peer.state(), peer.user_deadline()), (State::Established, Some(dl)));
        }
        assert_eq!((peer.now, peer.state(), peer.close_reason()), (dl, State::Closed, Some(CloseReason::TimedOut)));
        assert!(start < first_silent);
    }
}
