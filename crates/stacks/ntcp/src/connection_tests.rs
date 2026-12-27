use super::*;
use alloc::{vec, vec::Vec};

struct Pkt { h: Header, o: wire::Options, p: Vec<u8>, raw: Vec<u8>, raw_opts: Vec<u8> }
impl Pkt {
    fn from(m: IpMetadata, raw: Vec<u8>) -> Self {
        let s = wire::parse(m, &raw).unwrap();
        let (h, o, p, raw_opts) = (s.header, s.options, s.payload.to_vec(), s.raw_options.to_vec());
        Self { h, o, p, raw, raw_opts }
    }
    fn seq(&self) -> u32 { self.h.sequence }
    fn ack(&self) -> u32 { self.h.acknowledgment }
    fn flags(&self) -> u8 { self.h.flags }
    fn len(&self) -> usize { self.p.len() }
}
fn tx(c: &mut Connection, now: Instant) -> Pkt { Pkt::from(ip(c.tuple()), packet(c, now)) }
fn send_w(c: &mut Connection, now: Instant, data: &[u8]) -> Pkt { c.write(data).unwrap(); tx(c, now) }
fn send_n(c: &mut Connection, now: Instant, b: u8, len: usize, n: usize) { c.write(&vec![b; len]).unwrap(); tx_n(c, now, n); }
fn fire_rto(c: &mut Connection) -> u64 { let d = c.rto_deadline.unwrap(); c.timeout(d).unwrap(); d }
fn fire_loss(c: &mut Connection) -> u64 { let d = c.loss_timer.unwrap().1; c.timeout(d).unwrap(); d }
fn fire_pto(c: &mut Connection) -> u64 { let d = c.tlp_deadline.unwrap(); c.timeout(d).unwrap(); d }
fn fire_dl(c: &mut Connection) -> u64 { let d = c.next_deadline().unwrap(); c.timeout(d).unwrap(); d }
fn ack_off(c: &mut Connection, now: Instant, base: Seq, off: u32, w: u16) { ack_a(c, now, base.wrapping_add(off), w); }
fn ack_nxt(c: &mut Connection, now: Instant, w: u16) { let n = c.snd_nxt; ack_a(c, now, n, w); }
fn ack_una(c: &mut Connection, now: Instant, w: u16) { let u = c.snd_una; ack_a(c, now, u, w); }
fn ack_u_off(c: &mut Connection, now: Instant, off: u32, w: u16) { let u = c.snd_una; ack_a(c, now, s_add(u, off), w); }
fn ack_b_off(c: &mut Connection, now: Instant, off: u32, w: u16) { let u = c.send_base; ack_a(c, now, s_add(u, off), w); }
fn del_p(from: &mut Connection, to: &mut Connection, now: Instant) -> Pkt { let p = tx(from, now); in_pkt(to, now, &p); p }
fn in_pkt(to: &mut Connection, now: Instant, p: &Pkt) { to.input(now, &wire::parse(ip(reverse(to.tuple())), &p.raw).unwrap()).unwrap(); }
fn in_ce(to: &mut Connection, now: Instant, p: &Pkt) { to.input_with_traffic_class(now, 3, &wire::parse(ip(reverse(to.tuple())), &p.raw).unwrap()).unwrap(); }
fn deliver_ce(from: &mut Connection, to: &mut Connection, now: Instant) -> Pkt { let p = tx(from, now); in_ce(to, now, &p); p }
fn small_noop<T: PartialEq + core::fmt::Debug>(c: &mut Connection, now: Instant, sz: usize, f: impl Fn(&Connection) -> T) { let b = f(c); small_tx(c, now, sz); assert_eq!(f(c), b); }
fn drain_to(from: &mut Connection, to: &mut Connection, now: Instant) -> usize { let (mut out, mut n) = (vec![0; 65535], 0); while let Some(l) = from.transmit(now, &mut out).unwrap() { to.input(now, &wire::parse(ip(from.tuple()), &out[..l]).unwrap()).unwrap(); n += 1; } n }
fn drain_pkts(c: &mut Connection, now: Instant) -> Vec<Pkt> { let (mut out, mut v) = (vec![0; 65535], Vec::new()); while let Some(l) = c.transmit(now, &mut out).unwrap() { v.push(Pkt::from(ip(c.tuple()), out[..l].to_vec())); } v }
fn s_add(s: Seq, n: u32) -> Seq { s.wrapping_add(n) }
fn s_u(s: Seq, n: u32) -> u32 { s.wrapping_add(n).0 }
fn cfg_with(cap: usize, mss: u16, f: impl FnOnce(&mut ConnectionConfig)) -> ConnectionConfig { let mut c = config(cap, mss); f(&mut c); c }
fn sack_o(c: &mut Connection, now: Instant, b: Seq, a: u32, r: &[(u32, u32)]) { let v: Vec<_> = r.iter().map(|&(l, h)| (s_u(b, l), s_u(b, h))).collect(); sack_ack(c, now, s_add(b, a), &v); }

//= https://www.rfc-editor.org/rfc/rfc8985#section-8
//= type=test
//# The RACK reordering timer, the TLP PTO timer, the RTO, and Zero
//# Window Probe (ZWP) timer [RFC793] are mutually exclusive and are used
//# in different scenarios.

//= https://www.rfc-editor.org/rfc/rfc8985#section-8
//= type=test
//# When arming a RACK reordering timer or TLP
//# PTO timer, the sender SHOULD cancel any other pending timers.

//= https://www.rfc-editor.org/rfc/rfc8985#section-5.4
//= type=test
//# RACK reordering timer
//# A timer that allows RACK to wait for reordering to resolve in
//# order to try to disambiguate reordering from loss when some
//# segments are marked as SACKed.
//#
//# TLP PTO
//# A timer event indicating that an ACK is overdue and the sender
//# should transmit a TLP segment to solicit SACK or ACK feedback.
//#
//# These timers augment the existing timers maintained by a sender,
//# including the RTO timer [RFC6298].  A RACK-TLP sender arms one of
//# these three timers -- RACK reordering timer, TLP PTO timer, or RTO
//# timer -- when it has unacknowledged segments in flight.
#[test]
fn selected_loss_timer_transition_matrix_and_independent_ack() {
    let (mut a, _) = tlp_baseline_pair(0);
    assert_eq!(a.loss_timer, None);
    send_n(&mut a, 100_000, 1, 4000, 4);
    assert_eq!((a.loss_timer, a.rto_deadline), (Some((LossTimer::Pto, 300_000)), Some(400_000)));
    a.ack_deadline = Some(150_000); assert_eq!(a.next_deadline(), Some(150_000));
    a.timeout(150_000).unwrap(); assert!(a.ack_pending && a.loss_timer == Some((LossTimer::Pto, 300_000)));
    packet(&mut a, 150_000); rack_sack(&mut a, 200_000, 0, &[(3000, 4000)]);
    assert_eq!((a.loss_timer, a.tlp_deadline), (Some((LossTimer::Rack, 225_000)), None));
    a.timeout(225_000).unwrap(); assert_eq!(a.loss_timer, Some((LossTimer::Rto, 400_000)));
    small_tx(&mut a, 225_000, 19); assert_eq!(a.loss_timer, Some((LossTimer::Rto, 400_000)));
    packet(&mut a, 225_000);
    let (rto, rto_expiry) = (a.rto(), 225_000 + a.rto());
    ack_una(&mut a, 226_000, 0); assert_eq!((a.loss_timer, a.persist_deadline), (Some((LossTimer::Rto, rto_expiry)), None));
    let cwnd = a.congestion.cwnd();
    a.timeout(rto_expiry).unwrap(); assert!(a.probe_pending && a.loss_timer.is_none());
    packet(&mut a, rto_expiry); assert_eq!((a.congestion.cwnd(), a.loss_timer), (cwnd, Some((LossTimer::Rto, rto_expiry + 2 * rto))));
    ack_nxt(&mut a, rto_expiry + 1, 0); assert_eq!(a.loss_timer, None);
    a.write(b"x").unwrap(); let (kind, expiry) = a.loss_timer.unwrap(); assert_eq!(kind, LossTimer::Zwp);
    a.timeout(expiry).unwrap(); small_tx(&mut a, expiry, 19); assert_eq!(a.loss_timer, None);
    packet(&mut a, expiry); assert_eq!(a.loss_timer.unwrap().0, LossTimer::Zwp);
    ack_nxt(&mut a, expiry + 1, 64); assert_eq!(a.loss_timer, None);
    a.shutdown().unwrap(); packet(&mut a, expiry + 2);
    assert!(a.tlp_deadline.is_some() && (a.state, a.loss_timer) == (State::FinWait1, a.tlp_deadline.map(|d| (LossTimer::Pto, d))));
    a.time_wait(); assert_eq!((a.loss_timer, a.next_deadline()), (None, a.time_wait_deadline));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.2
//= type=test
//# Second, when there is no SRTT estimate available, the PTO SHOULD be 1
//# second.
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
//= type=test
//# If either one of these two conditions is not met, then the sender
//# MUST skip sending a loss probe and MUST proceed to re-arm the RTO
//# timer, as specified at the end of this section.
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
//= type=test
//# After attempting to send a loss probe, regardless of whether a loss
//# probe was sent, the sender MUST re-arm the RTO timer, not the PTO
//# timer, if the FlightSize is not zero.
fn pto_arming_is_independent_of_expiry_gates_and_restores_rto() {
    for gate in 0..4 {
        let (mut a, _) = tlp_baseline_pair(0);
        if gate == 0 { a.rtt = RttEstimator::new(1_000_000); a.tlp_fresh_rtt = false; }
        send_n(&mut a, 100_000, 1, 1000, 1);
        if gate == 1 { a.tlp_fresh_rtt = false; }
        if gate == 2 { a.tlp_end = Some((a.snd_una, a.snd_nxt, true)); }
        let expiry = a.tlp_deadline.unwrap(); assert_eq!(expiry, if gate == 0 { 1_100_000 } else { 300_000 });
        if gate == 3 { a.snd_wnd = 0; }
        let (now, rto) = (expiry + 1_000_000, a.rto());
        a.timeout(now).unwrap();
        assert!(!a.tlp_pending && !a.retx_pending && (a.rto(), a.loss_timer) == (rto, Some((LossTimer::Rto, now + rto))));
        no_tx(&mut a, now);
    }
    let (mut a, _) = tlp_baseline_pair(0);
    a.tlp_end = Some((a.snd_una, s_add(a.snd_una, 1), true));
    send_n(&mut a, 100_000, 1, 1000, 1);
    a.rto_deadline = Some(150_000); a.schedule_tlp();
    assert_eq!(a.loss_timer, Some((LossTimer::Pto, 150_000)));
    a.timeout(150_000).unwrap(); assert!(!a.tlp_pending && a.loss_timer == Some((LossTimer::Rto, 450_000)));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-9.4
//= type=test
//# To mitigate this
//# complication, before sending a TLP loss probe retransmission, the
//# sender should attempt to wait long enough that the receiver has sent
//# any delayed ACKs that it is withholding.
fn pto_peer_ack_budget_covers_delayed_and_stretched_short_packets() {
    for stretched in [false, true] {
        let (mut a, _) = tlp_pair_with_peer_delay(0, 499_999);
        a.config.rto_min_us = 1_000_000; a.rtt = RttEstimator::new(1_000_000); a.rtt.sample(100_000); a.set_nagle(false);
        send_n(&mut a, 100_000, 1, 300, 1);
        if stretched { send_n(&mut a, 100_001, 2, 300, 1); }
        let deadline = a.loss_timer.unwrap().1;
        if !stretched {
            assert!(deadline >= 600_000);
            a.timeout(599_999).unwrap(); assert!(!a.tlp_pending);
            ack_nxt(&mut a, 600_000, 16_000); assert_eq!((a.loss_timer, a.tlp_end), (None, None));
        } else {
            assert_eq!(deadline, 300_001);
            a.timeout(300_000).unwrap(); assert!(!a.tlp_pending);
            a.timeout(300_001).unwrap(); assert!(a.tlp_pending);
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//# An implementation MUST manage the retransmission timer(s) in such a way that a segment
//# is never retransmitted too early, i.e., less than one RTO after the previous
//# transmission of that segment.
//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//= reason=First-send arming, advancing-ACK restart, running new-data nonrestart, earliest wire-span retry, output rollback and last-emission age are asserted; window probing/selected timer transitions are separately covered.
//# The following is the RECOMMENDED algorithm for managing the
//# retransmission timer:
//= https://www.rfc-editor.org/rfc/rfc6298#section-1
//= type=test
//= reason=Default/configured >=1s timer evidence plus explicitly selected subsecond compatibility departure; asserts no early retry, per-copy boundaries, ACK restart and failed-output preservation. Sampling cadence and estimator bounds are separately tested; not universal MUST conformance for subsecond floors.
//# However, a TCP MUST NOT be more aggressive than the following algorithms allow.
//= https://www.rfc-editor.org/rfc/rfc6928#section-2
//= type=test
//= reason=Inherited timer evidence; IW10 ACK restart/fallback and causal-round sampling are separately tested. Approved subsecond compatibility is separately excepted, not universal inherited RFC6298 conformance.
//# Implementations must also follow RFC 6298 [RFC6298] in order to avoid spurious RTO as described in Section 9.
fn rto_variable_packets_partial_ack_fresh_tail_and_failed_output() {
    for iss in [100, u32::MAX - 3] {
        for floor in [100_000, 1_000_000] {
            for mode in 0..3 {
                let (mut a, _) = pair(cfg_with(64, 8, |c| { c.rto_min_us = floor; c.sack = mode != 0; c.rack = mode == 2; }), iss);
                a.set_nagle(false); send_w(&mut a, 40, b"abcde");
                let partial = s_add(a.snd_una, 2); ack_a(&mut a, 50, partial, 64);
                let expiry = a.rto_deadline.unwrap(); send_w(&mut a, expiry - 1, b"fgh");
                assert_eq!(a.loss_timer, Some((LossTimer::Rto, expiry)));
                a.timeout(expiry - 1).unwrap(); assert!(!a.retx_pending);
                let old_rto = a.rto(); a.timeout(expiry).unwrap();
                small_noop(&mut a, expiry + 1, 22, |a| (a.loss_timer, a.now, a.rack.head_transmission(partial), a.sample));
                let s1 = tx(&mut a, expiry + 1);
                assert!(expiry + 1 - 40 >= old_rto && (&s1.p[..], s1.seq()) == (b"cde", partial.0));
                let tail = s_add(partial, 3); assert_eq!(a.rack.head_transmission(tail).unwrap().1, expiry - 1);
                ack_a(&mut a, expiry + 2, tail, 64);
                let (e2, iv) = (a.loss_timer.unwrap().1, a.rto());
                a.timeout(e2 - 1).unwrap(); assert!(!a.retx_pending);
                a.timeout(e2).unwrap(); assert!(tx(&mut a, e2).p == b"fgh" && e2 - (expiry - 1) >= iv);
            }
        }
    }
}

#[test]
fn pto_rto_sack_fallback_closing_and_tiny_rtt_timers() {
    for iss in [0, u32::MAX - 1999] {
        for acked in [0, 1] {
            let (mut a, _) = tlp_pair_with_peer_delay(iss, 499_999);
            let base = a.snd_una; send_n(&mut a, 100_000, 0x55, 4000, 4);
            assert_eq!(a.loss_timer, Some((LossTimer::Pto, 300_000)));
            let next = a.receive.next();
            inject_sack(&mut a, 200_000, next, s_add(base, acked), ACK, 65_535, b"", &[(s_u(base, 3999), s_u(base, 4000))]);
            assert!(a.sack_recovery.is_none() && (a.rack.counts().sacked, a.rack.ack_sample, a.rack.deadline) == (0, None, None));
            let (pto, rto) = (if acked == 0 { 300_000 } else { 400_000 }, a.rto());
            assert_eq!(a.loss_timer, Some((LossTimer::Pto, pto)));
            a.timeout(pto - 1).unwrap(); assert!(!a.tlp_pending);
            a.timeout(pto).unwrap(); assert!(a.tlp_pending && !a.retx_pending && a.loss_timer == Some((LossTimer::Rto, pto + rto)));
            small_tx(&mut a, pto, 22); assert!(a.tlp_pending);
            let s1 = tx(&mut a, pto);
            assert_eq!((s1.seq(), &s1.p[..], a.rack.head_transmission(s_add(base, 3000)), a.loss_timer), (s_u(base, 3000), &[0x55; 1000][..], Some((s_add(base, 4000), pto)), Some((LossTimer::Rto, pto + rto))));
            a.timeout(pto + rto).unwrap(); let s2 = tx(&mut a, pto + rto);
            assert!(a.rack.valid() && (s2.seq(), &s2.p[..]) == (s_u(base, acked), &[0x55; 1000][acked as usize..]));
        }
    }
    for iss in [100, u32::MAX - 255] {
        for overflow in [false, true] {
            let (mut a, _) = pair(ConnectionConfig { sack: true, rack: true, prr: true, initial_window: InitialWindow::Iw10, ..config(512, 128) }, iss);
            let (bytes, usage) = (512usize, 512 + crate::rack::ENTRY_BYTES * (512 - 512usize.div_ceil(128)));
            a.set_send_buffer(usage); a.set_nagle(false); let base = a.snd_una;
            send_w(&mut a, 100, b"abcd"); for _ in 4..bytes { send_w(&mut a, 100, b"x"); }
            let (end, cc) = (a.data_high(), a.congestion.clone());
            if overflow { for o in (5..bytes as u32).step_by(2) { sack_ack(&mut a, 200, base, &[(s_u(base, o), s_u(base, o + 1))]); if a.sack_fallback.is_some() { break; } } }
            if a.sack_fallback.is_none() { a.scoreboard.clear(); (a.sack_fallback, a.sack_guard, a.sack_recovery, a.sack_post_rto, a.prr, a.rack.deadline) = (Some(end), Some(end), None, None, None, None); a.congestion.cancel_sack_recovery(); }
            a.congestion = cc; assert!(a.rack.valid());
            let partial = s_add(base, 2); sack_ack(&mut a, 300, partial, &[(partial.0, end.0)]);
            assert_eq!((a.rack.head_transmission(partial), crate::rack::tests::original_packet(&a.rack, partial)), (Some((s_add(base, 4), 100)), Some((base, s_add(base, 4), 100, false))));
            let head = s_add(base, 257); sack_ack(&mut a, 301, head, &[(head.0, end.0)]);
            assert!((a.send.len(), a.sack_fallback) == (255, Some(end)) && a.scoreboard.ranges().is_empty() && a.prr.is_none() && a.sack_recovery.is_none() && !a.rack_enabled());
            let expiry = a.rto_deadline.unwrap();
            for i in 0..257u64 {
                let (sent, start) = (expiry - 257 + i, s_add(end, i as u32));
                let s = send_w(&mut a, sent, b"y");
                assert!(a.rack.valid() && (s.seq(), &s.p[..], a.rack.head_transmission(start)) == (start.0, b"y", Some((s_add(start, 1), sent))));
            }
            assert_eq!((a.send.len(), a.transport_info().send_used, a.rto_deadline, a.write(b"z")), (bytes, usage, Some(expiry), Err(Error::WouldBlock)));
            let tail = s_add(a.data_high(), u32::MAX);
            a.timeout(expiry).unwrap(); let s1 = tx(&mut a, expiry);
            assert!(a.rack.valid() && a.prr.is_none() && (s1.seq(), &s1.p[..], a.rack.head_transmission(head), a.rack.head_transmission(tail)) == (head.0, b"x", Some((s_add(head, 1), expiry)), Some((s_add(tail, 1), expiry - 1))));
            sack_ack(&mut a, expiry + 1, end, &[]);
            assert!(a.sack_fallback.is_none() && a.rack_enabled() && a.prr.is_none() && a.rack.head_transmission(end) == Some((s_add(end, 1), expiry - 257)));
            let (e2, iv) = (a.rto_deadline.unwrap(), a.rto());
            a.timeout(e2 - 1).unwrap(); assert!(!a.retx_pending);
            a.timeout(e2).unwrap(); let s2 = tx(&mut a, e2);
            assert!(e2 - (expiry - 257) >= iv && a.rack.valid() && (s2.seq(), &s2.p[..], a.rack.head_transmission(tail)) == (end.0, b"y", Some((s_add(tail, 1), expiry - 1))));
        }
    }
    for cw in [false, true] {
        let (mut a, _) = tlp_baseline_pair(0); if cw { a.state = State::CloseWait; }
        a.write(b"closing").unwrap(); a.shutdown().unwrap(); packet(&mut a, 100_000);
        assert_eq!((a.state, a.loss_timer.unwrap().0), (if cw { State::LastAck } else { State::FinWait1 }, LossTimer::Pto));
        if !cw { a.state = State::Closing; }
        ack_u_off(&mut a, 110_000, 1, 16_000);
        assert_eq!(a.loss_timer.unwrap().0, LossTimer::Pto);
        let d = fire_loss(&mut a); assert_eq!((&tx(&mut a, d).p[..], a.loss_timer.unwrap().0), (&b"losing"[..], LossTimer::Rto));
    }
    for fin in [false, true] {
        let (mut a, _) = pair(config(64, 8), 100);
        if fin { a.shutdown().unwrap(); } else { a.write(b"abc").unwrap(); }
        packet(&mut a, 40); let rto = a.rto();
        (a.rto_deadline, a.ack_deadline) = (Some(50), Some(50)); a.select_loss_timer();
        a.timeout(50).unwrap(); assert!(a.ack_pending && !a.retx_pending && (a.rto(), a.loss_timer) == (rto, Some((LossTimer::Rto, 40 + rto))));
        packet(&mut a, 50); a.timeout(40 + rto - 1).unwrap(); assert!(!a.retx_pending);
        a.timeout(40 + rto).unwrap(); assert!(a.retx_pending);
        let s1 = tx(&mut a, 40 + rto);
        if fin { assert_ne!(s1.flags() & FIN, 0); } else { assert_eq!(s1.p, b"abc"); }
    }
    for minimum in 0..=5 {
        let (mut a, _) = pair(ConnectionConfig { sack: true, rack: true, tlp: true, peer_max_ack_delay_us: 0, initial_window: InitialWindow::Iw10, ..config(16_000, 1000) }, 0);
        send_n(&mut a, 100_000, 1, 8000, 8); rack_sack(&mut a, 100_000 + minimum, 1000, &[]);
        assert!(a.rack_enabled() && a.rack.valid() && a.loss_timer.unwrap().0 == LossTimer::Pto);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.4
//= type=test
//= reason=Successful original validity, failure rollback, persist/challenge exclusion, partial ACK coverage and original packet caps are asserted at the wire boundary, including wrap and retransmit_beyond_window both false and true.
//# 4)  On first retransmission, or if the sequence number is out of
//# window by less than 2^Rcv.Wind.Shift, then do normal
//# retransmission(s) without regard to the receiver window as long
//# as the original segment was in window when it was sent.
fn scaled_retry_wire_commit_partial_ack_and_persist_are_independent() {
    for iss in [100, u32::MAX - 4] {
        for beyond in [false, true] {
            let (mut a, _) = pair(config(65_536, 8), iss);
            a.config.retransmit_beyond_window = beyond; assert!(a.scaling && a.peer_scale == 1);
            a.write(b"abcdefghijklmnop").unwrap(); tx_n(&mut a, 40, 2);
            let una = a.snd_una; let orig = a.rack.original_retry_span(una, a.snd_nxt).unwrap();
            assert!(orig.originally_in_window && orig.original_end == s_add(una, 8) && orig.successful_retries == 0);
            ack_a(&mut a, 50, una, 0); let p = fire_loss(&mut a);
            assert_eq!((&tx(&mut a, p).p[..], a.rack.original_retry_span(una, a.snd_nxt).unwrap()), (&b"a"[..], orig));
            ack_a(&mut a, p + 1, una, 1); (a.retx_pending, a.send_ip_payload_limit) = (true, 24);
            small_noop(&mut a, p + 2, 23, |a| a.rack.original_retry_span(una, a.snd_nxt).unwrap());
            a.challenge_ack_pending = true;
            assert!(tx(&mut a, p + 2).p.is_empty() && a.rack.original_retry_span(una, a.snd_nxt).unwrap() == orig);
            let s3 = tx(&mut a, p + 3); assert_eq!((s3.seq(), &s3.p[..]), (una.0, &b"abcd"[..]));
            let (pre, suf) = (a.rack.original_retry_span(una, a.snd_nxt).unwrap(), a.rack.original_retry_span(s_add(una, 4), a.snd_nxt).unwrap());
            assert_eq!((pre.successful_retries, pre.retry_end, suf.successful_retries, suf.original_start, suf.original_end), (1, s_add(una, 4), 0, una, s_add(una, 8)));
            a.send_ip_payload_limit = 65_535;
            for (off, t, exp, r) in [(2, p + 4, &b"cd"[..], 2), (4, p + 6, &b"efgh"[..], 1)] {
                ack_off(&mut a, t, una, off, 1); a.retx_pending = true;
                assert_eq!((&tx(&mut a, t + 1).p[..], retries_at(&a, a.snd_una)), (exp, r));
            }
            assert_eq!(retries_at(&a, s_add(una, 8)), 0);
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc7323#section-2.4
//= type=test
//= reason=With retransmit_beyond_window both false and true, first/original-valid retries and strict sub-scale segment-end (span.retry_end) overshoot < 2^peer_scale are asserted through wrap at scales 0/1/14 (zero overshoot past edge at scale 0). Subsequent retries whose end extends >= 2^peer_scale past edge, originally invalid spans, and missing ledger are clipped to the latest window; only unscaled opt-in can bypass it, and zero window still requires separate persist.
//# 5)  Subsequent retransmissions MAY only be sent if they are within
//# the window announced by the most recent <ACK>.
#[test]
fn scaled_retry_strict_sequence_distance_and_conservative_fallbacks() {
    for iss in [100, u32::MAX - 20000] {
        for beyond in [false, true] {
            for scale in [0, 1, 14] {
                let (mut a, _) = pair(config(131_072, 32_768), iss);
                (a.peer_scale, a.snd_wnd) = (scale, 65_536); send_n(&mut a, 40, 0x55, 32_768, 1);
                let (una, high) = (a.snd_una, a.snd_nxt); (a.config.retransmit_beyond_window, a.snd_wnd) = (beyond, 1);
                a.rack.commit_original_window(una, high, false); assert_eq!((a.retry_limit(una, 32_768), a.retry_limit(s_add(una, 20_000), 16)), (1, 0));
                a.rack.commit_original_window(una, high, true); assert_eq!((a.retry_limit(una, 32_768), a.retry_limit(s_add(una, 20_000), 16)), (32_768, 16));
                a.rack.commit_retry_span(una, high);
                let (edge, unit) = (s_add(una, 1), 1u32 << scale);
                assert_eq!((a.retry_limit(una, 32_768), a.retry_limit(una, unit), a.retry_limit(una, unit + 1)), (1, unit, 1));
                if scale == 0 {
                    assert_eq!((a.retry_limit(edge, 1), a.retry_limit(edge, 16)), (0, 0));
                } else {
                    assert_eq!((a.retry_limit(edge, unit - 1), a.retry_limit(edge, unit), a.retry_limit(s_add(edge, unit - 2), 1), a.retry_limit(s_add(edge, unit - 1), 1)), (unit - 1, 0, 1, 0));
                }
                for d in [unit, unit + 1] { assert_eq!(a.retry_limit(s_add(edge, d), 16), 0); }
                a.scaling = false; assert_eq!(a.retry_limit(una, 32_768), if beyond { 32_768 } else { 1 });
                a.scaling = true; a.rack.commit_original_window(una, high, false);
                assert_eq!((a.retry_limit(una, 32_768), a.retry_limit(s_add(una, 20_000), 16)), (1, 0));
                a.rack.abandon(high); assert!(a.rack.original_retry_span(una, high).is_none() && a.retry_limit(una, 32_768) == 1);
                a.config.retransmit_beyond_window = true; assert_eq!((a.retry_limit(una, 32_768), a.retry_limit(s_add(una, 20_000), 16)), (1, 0));
                a.scaling = false; assert_eq!(a.retry_limit(una, 32_768), 32_768);
                a.snd_wnd = 0; assert_eq!(a.retry_limit(una, 32_768), 0);
            }
        }
    }
}

#[test]
fn rack_ts_offset_and_scaled_recovery_retry_commits() {
    for g in [TimestampGranularity::Milliseconds, TimestampGranularity::Microseconds] {
        for sack in [false, true] {
            for offset in [42, u32::MAX - 250] {
                let (t2, t3) = (g.tick(200_000) as u32, g.tick(300_000) as u32);
                for echo in [t2, t3, t3 + 1] {
                    let (mut a, _) = pair(ConnectionConfig { timestamps: true, timestamp_granularity: g, sack, rack: sack, ..config(64, 20) }, 100);
                    a.set_timestamp_offset(offset); a.set_nagle(false);
                    a.rack = Rack::with_capacity(a.config.send_capacity + 2).unwrap(); a.rack.sample(100_000, 30);
                    let base = a.snd_una; send_w(&mut a, 200_000, b"a"); send_w(&mut a, 210_000, b"b");
                    (a.snd_wnd, a.retx_pending) = (1, true);
                    let s1 = tx(&mut a, 300_000); assert_eq!((&s1.p[..], s1.o.timestamps.unwrap().0), (&b"a"[..], t3.wrapping_add(offset)));
                    let next = a.receive.next(); timestamp_input(&mut a, 400_000, next, s_add(base, 1), ACK, Some((400, echo.wrapping_add(offset))), b"");
                    assert_eq!((a.snd_una, a.rack.ack_sample), (s_add(base, 1), None));
                    a.rack.detect(400_000, true, Some(100_000));
                    assert_eq!(a.rack.lowest_lost(a.mss as u32), (echo == t3).then_some((s_add(base, 1), s_add(base, 2))));
                }
            }
        }
    }
    for alg in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
        for iss in [100, u32::MAX - 20] {
            let (mut a, _) = primed_pair(ConnectionConfig { recovery_algorithm: alg, initial_window: InitialWindow::Iw10, ..config(65_536, 8) }, iss);
            a.write(b"abcdefghijklmnopqrstuvwx").unwrap(); for t in 40..43 { packet(&mut a, t); }
            let una = a.snd_una; for t in 50..54 { ack_a(&mut a, t, una, 1); }
            assert!(a.retx_pending); small_noop(&mut a, 54, 27, |a| a.rack.original_retry_span(una, a.snd_nxt).unwrap());
            let s1 = tx(&mut a, 54); assert_eq!((s1.seq(), &s1.p[..], retries_at(&a, una)), (una.0, &b"abcdefgh"[..], 1));
            if alg == RecoveryAlgorithm::NewReno { ack_off(&mut a, 55, una, 8, 1); assert_eq!((&tx(&mut a, 56).p[..], retries_at(&a, a.snd_una)), (&b"ijklmnop"[..], 1)); }
        }
    }
    for iss in [100, u32::MAX - 500] {
        let mut a = sack_flight(128, iss, 8); a.peer_scale = 1; let una = a.snd_una;
        sack_ack(&mut a, 200, una, &[(s_u(una, 128), s_u(una, 256)), (s_u(una, 384), s_u(una, 768))]);
        for (now, off) in [(201, 0), (202, 256)] {
            a.snd_wnd = 2; let seq = s_add(una, off); assert_eq!(retries_at(&a, seq), 0);
            small_noop(&mut a, now, 147, |a| a.rack.original_retry_span(seq, a.snd_nxt).unwrap());
            let s = tx(&mut a, now); assert_eq!((s.seq(), &s.p[..], retries_at(&a, seq)), (seq.0, &[0x77; 128][..], 1));
        }
        let next = a.receive.next(); inject_sack(&mut a, 210, next, s_add(una, 384), ACK, 1, &[], &[]);
        let s2 = tx(&mut a, 211);
        assert_eq!((s2.seq(), &s2.p[..], a.sack_recovery.unwrap().rescue_rxt, retries_at(&a, s_add(una, 896))), (s_u(una, 896), &[0x77; 128][..], Some(a.snd_nxt), 1));
        let mut a = sack_flight(128, iss, 8); a.peer_scale = 1; let (una, dl) = (a.snd_una, fire_rto(&mut a));
        a.snd_wnd = 2; assert_eq!(tx(&mut a, dl).p, &[0x77; 128]);
        sack_ack(&mut a, dl + 1, s_add(una, 256), &[(384, 512), (640, 768), (896, 1024)].map(|(l, r)| (s_u(una, l), s_u(una, r))));
        for (dt, off) in [(2, 256), (3, 512)] { a.snd_wnd = 2; let (s, seq) = (tx(&mut a, dl + dt), s_add(una, off)); assert_eq!((s.seq(), &s.p[..], retries_at(&a, seq)), (seq.0, &[0x77; 128][..], 1)); }
    }
    for iss in [100, u32::MAX - 1999] {
        let (mut a, _) = tlp_baseline_pair(iss); send_n(&mut a, 100_000, 0x55, 4000, 4);
        let (base, tail, pto) = (a.send_base, s_add(a.send_base, 3000), fire_pto(&mut a));
        a.snd_wnd = 2; small_noop(&mut a, pto, 1019, |a| a.rack.original_retry_span(tail, a.snd_nxt).unwrap());
        let s1 = tx(&mut a, pto); assert_eq!((s1.seq(), &s1.p[..], retries_at(&a, tail), a.retry_limit(tail, 1000)), (tail.0, &[0x55; 1000][..], 1, 0));
        ack_a(&mut a, pto + 1, base, 0); let (before, dl) = (a.rack.original_retry_span(base, a.snd_nxt).unwrap(), fire_loss(&mut a));
        assert_eq!((&tx(&mut a, dl).p[..], a.rack.original_retry_span(base, a.snd_nxt).unwrap()), (&[0x55; 1][..], before));
    }
}
fn config(capacity: usize, mss: u16) -> ConnectionConfig { ConnectionConfig { prr_pacing: false, send_capacity: capacity, receive_capacity: capacity, mss, ..ConnectionConfig::default() } }
fn tuple() -> Tuple { Tuple { local: "192.0.2.1:1000".parse().unwrap(), remote: "192.0.2.2:2000".parse().unwrap() } }
fn reverse(tuple: Tuple) -> Tuple { Tuple { local: tuple.remote, remote: tuple.local } }
fn ip(tuple: Tuple) -> IpMetadata { IpMetadata { source: tuple.local.ip(), destination: tuple.remote.ip() } }
fn packet(connection: &mut Connection, now: Instant) -> Vec<u8> { let mut out = vec![0; 65535]; let len = connection.transmit(now, &mut out).unwrap().expect("packet ready"); out.truncate(len); out }
fn deliver(from: &mut Connection, to: &mut Connection, now: Instant) -> Vec<u8> { let bytes = packet(from, now); to.input(now, &wire::parse(ip(from.tuple()), &bytes).unwrap()).unwrap(); bytes }
fn pair(cfg: ConnectionConfig, iss: u32) -> (Connection, Connection) {
    let mut a = Connection::active(tuple(), cfg.clone(), iss, 0).unwrap();
    let bytes = packet(&mut a, 0);
    let mut b = Connection::passive(reverse(tuple()), cfg, 900, 10, &wire::parse(ip(tuple()), &bytes).unwrap()).unwrap();
    deliver(&mut b, &mut a, 20); deliver(&mut a, &mut b, 30);
    assert!(a.state() == State::Established && b.state() == State::Established && a.take_events().connected && b.take_events().connected);
    (a, b)
}
fn seg_a(bytes: &[u8]) -> wire::Segment<'_> { wire::parse(ip(tuple()), bytes).unwrap() }
fn seg_b(bytes: &[u8]) -> wire::Segment<'_> { wire::parse(ip(reverse(tuple())), bytes).unwrap() }
fn seg_of<'a>(c: &Connection, bytes: &'a [u8]) -> wire::Segment<'a> { wire::parse(ip(c.tuple()), bytes).unwrap() }
fn tx_n(c: &mut Connection, now: Instant, n: usize) -> Vec<Vec<u8>> { (0..n).map(|_| packet(c, now)).collect() }
fn ack_a(c: &mut Connection, now: Instant, ack: Seq, wnd: u16) { let s = c.receive.next(); inject(c, now, s, ack, ACK, wnd, b""); }
fn ack_f(c: &mut Connection, now: Instant, ack: Seq, flags: u8, wnd: u16) { let s = c.receive.next(); inject(c, now, s, ack, flags, wnd, b""); }
fn no_tx(c: &mut Connection, now: Instant) { assert_eq!(c.transmit(now, &mut [0; 2048]), Ok(None)); }
fn small_tx(c: &mut Connection, now: Instant, n: usize) { assert_eq!(c.transmit(now, &mut vec![0; n]), Err(Error::OutputTooSmall)); }
fn retries_at(c: &Connection, seq: Seq) -> u32 { c.rack.original_retry_span(seq, c.snd_nxt).unwrap().successful_retries }
fn read_eq(c: &mut Connection, expected: &[u8]) { let mut out = vec![0; expected.len().max(1)]; assert_eq!(c.read(&mut out), Ok(expected.len())); assert_eq!(&out[..expected.len()], expected); }
fn hdr_b(seq: u32, ack: u32, flags: u8, window: u16) -> Header { Header { source_port: 2000, destination_port: 1000, sequence: seq, acknowledgment: ack, flags, ae: false, window, urgent_pointer: 0 } }
fn raw_in(to: &mut Connection, now: Instant, h: Header, opts: &[u8], data: &[u8]) { let (m, mut buf) = (ip(reverse(to.tuple())), vec![0; 64 + data.len()]); let n = wire::encode(m, h, opts, data, &mut buf).unwrap(); to.input(now, &wire::parse(m, &buf[..n]).unwrap()).unwrap(); }
fn pair_cfg(a_cfg: ConnectionConfig, b_cfg: ConnectionConfig, iss: u32, t1: u64, t2: u64) -> (Connection, Connection) {
    let mut a = Connection::active(tuple(), a_cfg, iss, 0).unwrap(); let syn = packet(&mut a, 0);
    let mut b = Connection::passive(reverse(tuple()), b_cfg, 900, t1, &seg_a(&syn)).unwrap();
    deliver(&mut b, &mut a, t2); deliver(&mut a, &mut b, t2); (a, b)
}

#[test]
fn receive_charge_settlement_across_growth_close_and_partial_reads() {
    let (_, mut r) = pair(ConnectionConfig::default(), 0);
    let (seq, ack) = (r.receive.next(), r.snd_una); inject(&mut r, 40, seq, ack, ACK, 65535, &[1; 1000]);
    let charged = r.receive.storage();
    assert_eq!((r.settle_receive_charge(), r.read(&mut [0; 1000]), r.settle_receive_charge()), (Some((0, charged)), Ok(1000), None));
    let prepaid = r.receive_forward(); let seq = r.receive.next();
    inject(&mut r, 50, seq, ack, ACK, 65535, &[2; 100]); let st = r.receive.storage();
    assert!(st < charged && r.receive_forward() == prepaid);
    r.state = State::Closed;
    assert_eq!((r.settle_receive_charge(), r.receive_forward(), r.settle_receive_charge(), r.receive_forward(), r.settle_receive_charge()), (None, charged - st, Some((charged, st)), 0, None));

    let (_, mut r) = pair(ConnectionConfig::default(), 0);
    let (seq, ack) = (r.receive.next(), r.snd_una); inject(&mut r, 40, seq, ack, ACK, 65535, &[1; 5000]);
    let alloc = r.receive.storage();
    let (c1, _, st1) = r.consume_stream(&mut [0; 1]); assert_eq!((c1, st1, r.settle_receive_storage(st1)), (1, alloc, Some((0, alloc))));
    let (c2, _, spare) = r.consume_stream(&mut [0; 4999]);
    assert_eq!((c2, spare, r.settle_receive_storage(spare), r.settle_receive_charge()), (4999, alloc - 5000, Some((alloc, spare + RECEIVE_FORWARD)), None));
}

#[path = "connection_persist_idle_restart_tests.rs"]
mod persist_idle_restart;

#[path = "connection_sender_metadata_tests.rs"]
mod sender_metadata;

#[path = "connection_pto_margin_tests.rs"]
mod pto_margin;

#[path = "connection_tlp_sack_tests.rs"]
mod tlp_sack_tests;

#[path = "connection_duplicate_count_tests.rs"]
mod duplicate_count;

#[path = "connection_adaptive_ack_tests.rs"]
mod adaptive_ack_tests;

#[path = "connection_statistics_tests.rs"]
mod statistics;

#[path = "connection_persist_reopen_tests.rs"]
mod persist_reopen;

#[path = "fast_open_connection_tests.rs"]
mod fast_open_tests;

#[path = "connection_early_response_tests.rs"]
mod early_response;

#[path = "connection_early_ack_handoff_tests.rs"]
mod early_ack_handoff;

#[path = "connection_handshake_limit_tests.rs"]
mod handshake_limit;

#[path = "connection_syn_echo_tests.rs"]
mod syn_echo;

#[path = "connection_syn_deferral_tests.rs"]
mod syn_deferral;

#[path = "connection_ecn_prr_tests.rs"]
mod ecn_prr;

#[path = "connection_tier1_standards_tests.rs"]
mod tier1_standards;

#[path = "connection_refused_segment_tests.rs"]
mod refused_segments;

#[test]
fn transport_info_ecn_epochs_and_fin_completion() {
    for (enabled, timeout) in [(false, false), (true, false), (true, true)] {
        let (_, mut a) = pair(ConnectionConfig { ecn: enabled, initial_window: InitialWindow::Iw10, congestion_algorithm: CongestionAlgorithm::Cubic, sack: true, rack: true, prr: true, ..config(8192, 1000) }, 0);
        assert!(!a.transport_info().ecn_response); send_n(&mut a, 40, 1, 4000, 4);
        assert_eq!((a.transport_info().cwnd, a.transport_info().ecn_response), (10000, false));
        let base = a.snd_una; ack_f(&mut a, 50, s_add(base, 1000), ACK | ECE, 8192);
        assert_eq!((a.transport_info().ecn_response, a.prr.is_some()), (enabled, enabled));
        if !enabled { continue; }
        let ti = a.transport_info(); assert_eq!((ti.cwnd, ti.ssthresh, a.data_flight(), a.ecn_cwr_pending), (5000, 7000, 3000, true));
        if timeout { fire_rto(&mut a); assert!(a.transport_info().loss && !a.transport_info().ecn_response); continue; }
        ack_off(&mut a, 60, base, 4000, 8192); assert!(a.transport_info().ecn_response);
        assert!(send_w(&mut a, 61, &[2; 1000]).flags() & CWR != 0 && !a.ecn_cwr_pending && a.transport_info().ecn_response);
        ack_off(&mut a, 70, base, 5000, 8192); assert!(!a.transport_info().ecn_response);
    }
    for (rec, sack) in [(RecoveryAlgorithm::Reno, false), (RecoveryAlgorithm::NewReno, false), (RecoveryAlgorithm::NewReno, true)] {
        for iss in [100, u32::MAX - 5999] {
            let (mut a, _) = pair(ConnectionConfig { ecn: true, initial_window: InitialWindow::Iw10, congestion_algorithm: CongestionAlgorithm::Cubic, recovery_algorithm: rec, sack, ..config(32_000, 1000) }, iss);
            let (base, next) = (a.snd_una, a.receive.next()); send_n(&mut a, 40, 1, 6000, 6);
            let ack = s_add(base, 3000); ack_f(&mut a, 50, ack, ACK | ECE, 32_000); assert!(a.transport_info().ecn_response);
            send_n(&mut a, 60, 2, 1000, 1); let end = s_add(base, 7000); assert_eq!(a.snd_nxt, end);
            if sack { inject_sack(&mut a, 70, next, ack, ACK, 32_000, &[], &[(s_u(base, 4000), end.0)]); } else { for _ in 0..3 { ack_a(&mut a, 70, ack, 32_000); } }
            assert!(a.transport_info().recovery && a.transport_info().ecn_response);
            ack_a(&mut a, 80, end, 32_000); let info = a.transport_info();
            assert!(!info.recovery && !info.loss && !info.ecn_response && a.transport_info() == info);
        }
    }
    for iss in [100, u32::MAX - 4000] {
        let (mut a, _) = pair(ConnectionConfig { ecn: true, initial_window: InitialWindow::Iw10, congestion_algorithm: CongestionAlgorithm::Cubic, ..config(8192, 1000) }, iss);
        let base = a.snd_una; send_n(&mut a, 40, 1, 4000, 4);
        ack_f(&mut a, 50, s_add(base, 1000), ACK | ECE, 8192);
        let end = s_add(base, 4000); ack_a(&mut a, 60, end, 8192); assert!(a.transport_info().ecn_response && a.send_base == end);
        a.shutdown().unwrap(); let fin = tx(&mut a, 70); assert!(fin.flags() & FIN != 0 && fin.p.is_empty());
        ack_a(&mut a, 80, s_add(end, 1), 8192);
        assert_eq!((a.state(), a.send_base, a.snd_una, a.transport_info().ecn_response), (State::FinWait2, end, s_add(end, 1), false));
    }
}

#[test]
fn transport_info_notsent_idle_rwnd_sndbuf_and_fin_limits() {
    for iss in [100, u32::MAX - 3] {
        let (mut a, _) = pair(ConnectionConfig { nagle: false, ..config(64, 8) }, iss);
        a.write(&[7; 16]).unwrap(); assert_eq!(a.transport_info().notsent_bytes, 16);
        small_noop(&mut a, 40, 20, |a| a.transport_info());
        packet(&mut a, 40); assert_eq!(a.transport_info().notsent_bytes, 8);
        let ack = s_add(a.send_base, 3); ack_a(&mut a, 50, ack, 64);
        assert_eq!((a.transport_info().send_used, a.transport_info().notsent_bytes), (13, 8));
        a.retx_pending = true; assert_eq!((tx(&mut a, 60).seq(), a.transport_info().notsent_bytes), (ack.0, 8));
        packet(&mut a, 70); assert_eq!(a.transport_info().notsent_bytes, 0);
        a.shutdown().unwrap(); packet(&mut a, 80); assert_eq!(a.transport_info().notsent_bytes, 0);
        ack_nxt(&mut a, 90, 64); assert_eq!(a.transport_info().send_used, 0);
        let done = a.transport_info().busy_time_us; a.update_time(100_000).unwrap(); assert_eq!(a.transport_info().busy_time_us, done);
    }
    let (mut a, _) = pair(config(64, 8), 100);
    a.update_time(1_000_020).unwrap(); assert_eq!(a.transport_info().last_data_recv_ms, 1000);
    let (next, ack) = (a.receive.next(), a.snd_una);
    inject(&mut a, 1_010_020, next, ack, ACK, 64, &[]); assert_eq!(a.transport_info().last_data_recv_ms, 1010);
    inject(&mut a, 1_020_020, next, ack, ACK, 64, b"abc"); assert_eq!(a.transport_info().last_data_recv_ms, 0);
    inject(&mut a, 1_030_020, next, ack, ACK, 64, b"abc"); inject(&mut a, 1_040_020, s_add(next, 1000), ack, ACK, 64, b"bad");
    assert_eq!(a.transport_info().last_data_recv_ms, 20);
    inject(&mut a, 1_050_020, s_add(next, 8), ack, ACK, 64, b"ooo");
    assert_eq!((a.transport_info().last_data_recv_ms, a.readable_bytes(), a.read(&mut [0; 3]), a.transport_info_at(1_060_020).last_data_recv_ms), (0, 3, Ok(3), 10));
    inject(&mut a, 1_060_020, s_add(next, 3), ack, ACK, 64, b"defgh"); assert_eq!(a.read(&mut [0; 8]), Ok(8));
    inject(&mut a, 1_070_020, s_add(next, 11), ack, ACK | FIN, 64, &[]);
    assert_eq!((a.transport_info().last_data_recv_ms, a.readable_bytes(), a.read(&mut [0; 3]), a.transport_info().busy_time_us), (10, 0, Ok(0), 0));

    for scale in [1, 1000] {
        let (mut a, _) = pair(cfg_with(4096, 1000, |c| { c.nagle = false; c.timebase.units_per_second = 1_000_000 * scale; }), 100);
        let (start, ack) = (100 * scale, a.snd_una);
        ack_a(&mut a, start, ack, 0); assert_eq!(a.transport_info_at(start + 50_000 * scale).rwnd_limited_us, 0);
        a.write(&[1; 1000]).unwrap(); assert_eq!(a.transport_info_at(start + 100_000 * scale).rwnd_limited_us, 100_000);
        ack_a(&mut a, start + 200_000 * scale, ack, 2000); assert_eq!(a.transport_info().rwnd_limited_us, 200_000);
        packet(&mut a, start + 200_000 * scale); let ack = a.snd_nxt;
        ack_a(&mut a, start + 230_000 * scale, ack, 10); a.write(&[2; 1000]).unwrap();
        ack_a(&mut a, start + 330_000 * scale, ack, 2000);
        let i = a.transport_info(); assert_eq!((i.rwnd_limited_us, i.busy_time_us, i.sndbuf_limited_us), (300_000, 330_000, 0));
        packet(&mut a, start + 330_000 * scale); ack_nxt(&mut a, start + 350_000 * scale, 2000);
        assert_eq!(a.transport_info().busy_time_us, 350_000);
        a.update_time(start + 450_000 * scale).unwrap(); assert_eq!(a.transport_info().busy_time_us, 350_000);
    }
    for probe_first in [false, true] {
        let cfg = ConnectionConfig { timestamps: true, sack: true, rack: true, prr: true, tlp: true, initial_window: InitialWindow::Iw10, rto_min_us: 200_000, peer_max_ack_delay_us: 200_000, delayed_ack_us: 0, recovery_algorithm: RecoveryAlgorithm::Reno, ..config(65_536, 1460) };
        let mut a = Connection::active(tuple(), cfg, 100, 0).unwrap(); packet(&mut a, 0);
        raw_in(&mut a, 10_000, hdr_b(900, 101, SYN | ACK, 0), &[2, 4, 3, 232, 1, 1, 4, 2], &[]); packet(&mut a, 10_000);
        assert!(!a.timestamps && !a.scaling && a.transport_info().rwnd_limited_us == 0);
        a.write(&[1; 1000]).unwrap();
        assert_eq!((a.transport_info_at(110_000).rwnd_limited_us, a.loss_timer), (100_000, Some((LossTimer::Zwp, 220_000))));
        if probe_first { a.timeout(220_000).unwrap(); let p = tx(&mut a, 220_000); assert_eq!((p.seq(), p.len(), a.snd_nxt, a.congestion.cwnd()), (100, 0, Seq(101), 10_000)); }
        inject(&mut a, 220_000, Seq(901), Seq(101), ACK, 2000, &[]);
        assert_eq!((a.snd_wnd, a.probe_pending, a.transport_info().rwnd_limited_us), (2000, false, 210_000));
        let d1 = tx(&mut a, 220_000); assert_eq!((d1.seq(), d1.len(), d1.flags()), (101, 1000, PSH | ACK));
        inject(&mut a, 250_000, Seq(901), Seq(1101), ACK, 10, &[]); a.write(&[2; 1000]).unwrap(); no_tx(&mut a, 250_000);
        inject(&mut a, 350_000, Seq(901), Seq(1101), ACK, 2000, &[]);
        assert_eq!((a.transport_info().rwnd_limited_us, a.transport_info().busy_time_us), (310_000, 340_000));
        let d2 = tx(&mut a, 350_000); assert_eq!((d2.seq(), d2.len(), d2.flags()), (1101, 1000, PSH | ACK));
        inject(&mut a, 370_000, Seq(901), Seq(2101), ACK, 2000, &[]); assert_eq!(a.transport_info().busy_time_us, 360_000);
    }
    for iss in [100, u32::MAX] {
        for scale in [1, 1000] {
            let (mut a, _) = pair(cfg_with(64, 8, |c| c.timebase.units_per_second = 1_000_000 * scale), iss);
            let (start, ack) = (100 * scale, a.snd_una); ack_a(&mut a, start, ack, 0); a.shutdown().unwrap();
            let (now, ticks, ev, open) = (a.now, a.transport_ticks, a.events.clone(), start + 100_000 * scale);
            let info = a.transport_info_at(open);
            assert_eq!((a.send.len(), info.busy_time_us, info.rwnd_limited_us, info.notsent_bytes, info.sndbuf_limited_us), (0, 100_000, 100_000, 0, 0));
            assert_eq!((a.transport_info_at(open), a.now, a.transport_ticks, &a.events), (info, now, ticks, &ev));
            a.update_time(open).unwrap(); assert_eq!(a.transport_info(), info);
            ack_a(&mut a, open, ack, 1); let fin = tx(&mut a, open);
            assert!(fin.flags() == ACK | FIN && fin.p.is_empty() && a.snd_nxt == s_add(ack, 1));
            assert_eq!(a.transport_info_at(open + 10_000 * scale).rwnd_limited_us, 100_000);
            ack_nxt(&mut a, open + 10_000 * scale, 1); let done = a.transport_info();
            assert_eq!((done.busy_time_us, done.rwnd_limited_us, done.notsent_bytes), (110_000, 100_000, 0));
            a.update_time(open + 110_000 * scale).unwrap();
            assert_eq!((a.transport_info().busy_time_us, a.transport_info().rwnd_limited_us), (done.busy_time_us, done.rwnd_limited_us));
        }
    }
    for iss in [100, u32::MAX - 5_000] {
        let (mut a, _) = pair(ConnectionConfig { initial_window: InitialWindow::Iw10, nagle: false, ..config(32_768, 1_000) }, iss);
        send_n(&mut a, 40, 1, 10_000, 10); assert_eq!(a.flight(), a.congestion.cwnd());
        a.shutdown().unwrap(); a.snd_wnd = a.flight();
        let i = a.transport_info_at(100_040); assert_eq!((i.busy_time_us, i.rwnd_limited_us, i.notsent_bytes), (100_010, 100_000, 0));
        a.prr = Some(Prr::new(a.rack.diagnostic_packet_counts().unacked)); assert_eq!(a.transport_info_at(100_040).rwnd_limited_us, 0);
        a.snd_wnd += 1; no_tx(&mut a, 40); a.snd_wnd -= 1;
        a.prr.as_mut().unwrap().acknowledge(1, 0, 5, false); assert_eq!((a.prr.unwrap().credit(), a.transport_info_at(100_040).rwnd_limited_us), (1, 100_000));
        a.sack_recovery = Some(SackRecovery { recovery_point: a.snd_nxt, high_rxt: a.snd_una, rescue_rxt: None, entry_pending: false, pipe: a.flight() });
        assert_eq!(a.transport_info_at(100_040).rwnd_limited_us, 100_000);
        a.sack_recovery.as_mut().unwrap().entry_pending = true; assert_eq!(a.transport_info_at(100_040).rwnd_limited_us, 0);
        a.prr = None; assert_eq!(a.transport_info_at(100_040).rwnd_limited_us, 100_000);
        a.sack_recovery = None; a.snd_wnd += 1;
        let fin = tx(&mut a, 40); assert!(fin.flags() == ACK | FIN && fin.p.is_empty() && a.transport_info_at(100_040).rwnd_limited_us == 0);
    }
    let (mut a, _) = pair(ConnectionConfig { nagle: false, ..config(16, 8) }, 100);
    a.update_time(100).unwrap(); assert_eq!((a.write(&[1; 24]), a.transport_info_at(200).sndbuf_limited_us), (Ok(16), 0));
    tx_n(&mut a, 200, 2); assert_eq!(a.write(&[2]), Err(Error::WouldBlock));
    let i = a.transport_info_at(20_200); assert_eq!((i.busy_time_us, i.sndbuf_limited_us, i.rwnd_limited_us), (20_100, 20_000, 0));
    ack_b_off(&mut a, 20_200, 3, 64); assert_eq!((a.transport_info_at(40_200).sndbuf_limited_us, a.write(&[2; 3])), (20_000, Ok(3)));
    packet(&mut a, 20_200); assert_eq!(a.transport_info_at(40_200).sndbuf_limited_us, 40_000);
    ack_nxt(&mut a, 40_200, 64); assert_eq!(a.transport_info_at(100_000).busy_time_us, 40_100);

    let (mut a, _) = pair(ConnectionConfig { nagle: false, ..config(128, 8) }, 100);
    a.update_time(100).unwrap(); assert_eq!(a.write(&[1; 129]), Ok(128));
    let cwnd = a.congestion.cwnd(); while a.flight() < cwnd { packet(&mut a, 100); }
    ack_una(&mut a, 100, 0); let i = a.transport_info_at(100_100);
    assert!(i.notsent_bytes > 0 && (i.busy_time_us, i.rwnd_limited_us, i.sndbuf_limited_us) == (100_000, 0, 0));

    for scale in [1, 1000] {
        let mut a = Connection::active(tuple(), cfg_with(64, 8, |c| c.timebase.units_per_second = 1_000_000 * scale), 100, 0).unwrap();
        packet(&mut a, 0); inject(&mut a, 0, Seq(900), Seq(101), SYN | ACK, 64, &[]); a.write(b"busy").unwrap();
        a.update_time(u64::MAX - 2).unwrap(); a.update_time(u64::MAX - 1).unwrap();
        assert_eq!((a.transport_ticks[0], a.transport_info_at(0).busy_time_us, a.transport_info_at(u64::MAX).busy_time_us, a.update_time(0)), (u64::MAX - 1, (u64::MAX - 1) / scale, u64::MAX / scale, Err(Error::TimeWentBackwards)));
        a.update_time(u64::MAX).unwrap(); a.update_time(u64::MAX).unwrap(); assert_eq!(a.transport_ticks[0], u64::MAX);
    }
    let (mut a, _) = pair(cfg_with(64, 8, |c| c.timebase.units_per_second = 1_000_000_000), 100);
    a.write(&[1; 8]).unwrap(); let (now, ticks, ev) = (a.now, a.transport_ticks, a.events.clone());
    let info = crate::allocation_tests::fail_after(0, || a.transport_info_at(now + 2500));
    assert_eq!((info.busy_time_us, a.transport_info_at(now + 2500), a.now, a.transport_ticks, &a.events), (2, info, now, ticks, &ev));
    for d in 1..=2500 { a.update_time(now + d).unwrap(); }
    assert_eq!((a.transport_info().busy_time_us, a.transport_ticks[0]), (2, 2500));
    a.abort(); a.update_time(now + 1_000_000).unwrap();
    assert_eq!((a.transport_info().busy_time_us, a.transport_info_at(u64::MAX).last_data_recv_ms), (2, u32::MAX));
}

#[test]
fn buffer_resize_pre_syn_live_and_scaled_credit() {
    let mut c = Connection::active(tuple(), ConnectionConfig { send_capacity: 1024, receive_capacity: 1, mss: 64, ..ConnectionConfig::default() }, 100, 0).unwrap();
    let charge = c.buffer_charge();
    let (res, failed) = crate::allocation_tests::fail_after(0, || (c.set_buffer_capacities(1024, 262144, 0), SendBuffer::new(1).is_err()));
    assert_eq!((res, failed, c.buffer_charge(), c.buffer_capacities(), c.syn_window, c.local_scale), (Ok(()), true, charge, (1024, 262144), 65535, 3));

    for passive in [false, true] {
        for failed_out in [false, true] {
            for (rcv, wnd, sc) in [(32, 32, 0), (262144, 65535, 3)] {
                let cfg = ConnectionConfig { send_capacity: 1024, receive_capacity: 1024, mss: 64, ..ConnectionConfig::default() };
                let mut peer = Connection::active(reverse(tuple()), cfg.clone(), 900, 0).unwrap(); let syn_b = packet(&mut peer, 0);
                let mut c = if passive { Connection::passive(tuple(), cfg, 100, 0, &seg_b(&syn_b)).unwrap() } else { Connection::active(tuple(), cfg, 100, 0).unwrap() };
                if failed_out { c.set_buffer_capacities(1024, 131072, usize::MAX).unwrap(); assert_eq!((c.transmit(0, &mut []), c.snd_nxt), (Err(Error::OutputTooSmall), c.iss)); }
                c.set_buffer_capacities(1024, rcv, usize::MAX).unwrap();
                let offer = tx(&mut c, 0); assert_eq!((offer.h.window, offer.o.window_scale), (wnd, Some(sc)));
                let edge = c.advertised_edge;
                c.set_buffer_capacities(1024, 16, usize::MAX).unwrap(); c.set_buffer_capacities(1024, 524288, usize::MAX).unwrap();
                assert_eq!((c.advertised_edge, c.local_scale), (edge, sc));
                let dl = fire_rto(&mut c); let retry = tx(&mut c, dl); assert_eq!((retry.h.window, retry.o.window_scale), (wnd, Some(sc)));
            }
        }
    }
    for fin in [false, true] {
        let cfg = ConnectionConfig { send_capacity: 1024, receive_capacity: 1024, mss: 64, ..ConnectionConfig::default() };
        let mut peer = Connection::active(reverse(tuple()), cfg.clone(), 900, 0).unwrap(); let syn_b = packet(&mut peer, 0);
        let mut syn = seg_b(&syn_b); syn.payload = b"accepted handshake payload"; if fin { syn.header.flags |= FIN; }
        let mut c = Connection::passive(tuple(), cfg, 100, 0, &syn).unwrap(); let next = c.receive.next();
        for rcv in [8, 32, 262144] { c.set_buffer_capacities(1024, rcv, usize::MAX).unwrap(); assert_eq!((c.receive.next(), c.receive_used, c.syn_window as usize), (next, syn.payload.len(), rcv.min(65535))); }
        let offer = tx(&mut c, 0); assert_eq!((offer.h.window, offer.o.window_scale), (65535, Some(3)));
        inject(&mut c, 10, next, Seq(101), ACK, 1024, b""); read_eq(&mut c, syn.payload);
    }
    let (mut a, mut b) = pair(ConnectionConfig { send_capacity: 128, receive_capacity: 128, mss: 32, nagle: false, rack: true, sack: true, ..ConnectionConfig::default() }, u32::MAX - 40);
    a.write(b"abcdefghijklmnopqrstuvwxyz").unwrap(); deliver(&mut a, &mut b, 40);
    let (scale, promised, next, before_rack) = (b.local_scale, b.advertised_edge, b.receive.next(), alloc::format!("{:?}", a.rack));
    let (snd_una, data_high, base) = (a.snd_una, a.data_high(), a.send_base.0);
    a.scoreboard.update(snd_una, data_high, &[Some((base + 2, base + 4)), None, None, None]);
    let before_sack = a.scoreboard.ranges().to_vec();
    crate::allocation_tests::fail_after(0, || a.set_buffer_capacities(256, 256, usize::MAX)).unwrap();
    assert_eq!((a.buffer_capacities(), a.send.len(), a.scoreboard.ranges(), alloc::format!("{:?}", a.rack)), ((256, 256), 26, before_sack.as_slice(), before_rack));
    a.set_buffer_capacities(4, 4, usize::MAX).unwrap(); assert_eq!((a.write(b"!"), a.take_events().writable), (Err(Error::WouldBlock), false));
    for (adv, len, w) in [(10, 16, false), (13, 3, true)] {
        a.with_local_tx(|a, pool| a.accept_ack(pool, s_add(a.send_base, adv), false, None, false, 0));
        assert_eq!((a.send.len(), a.take_events().writable), (len, w));
    }
    b.set_buffer_capacities(4, 4, usize::MAX).unwrap(); assert_eq!((b.advertised_edge, b.receive.next(), b.receive_window()), (promised, next, promised.distance_from(next)));
    b.set_buffer_capacities(256, 262144, usize::MAX).unwrap(); read_eq(&mut b, b"abcdefghijklmnopqrstuvwxyz");
    assert_eq!((b.local_scale, b.advertised_window(false)), (scale, u16::MAX));

    let (mut a, mut b) = pair(ConnectionConfig { send_capacity: 1024, receive_capacity: 131072, mss: 32, nagle: false, ..ConnectionConfig::default() }, u32::MAX - 12);
    assert_eq!(b.local_scale, 2); a.write(b"abcdefghijklmnopqrstuvwxyz").unwrap(); deliver(&mut a, &mut b, 40);
    let (edge, clamp) = (b.advertised_edge, b.receive_capacity);
    b.set_buffer_capacities(1024, 4, usize::MAX).unwrap(); b.immediate_ack(); let p1 = tx(&mut b, 50);
    assert!((b.advertised_edge, b.local_scale) == (edge, 2) && window_bound(&b, clamp).at_or_after(b.advertised_edge) && (u32::from(p1.h.window) << 2) <= b.receive_window());
    read_eq(&mut b, b"abcdefghijklmnopqrstuvwxyz"); b.set_buffer_capacities(1024, 262144, usize::MAX).unwrap();
    let p2 = tx(&mut b, 60); assert!((b.local_scale, p2.h.window) == (2, u16::MAX) && b.advertised_edge.after(edge) && window_bound(&b, b.receive_capacity).at_or_after(b.advertised_edge));
}

#[test]
fn caller_units_equivalence_nanoseconds_guards_and_wrap() {
    for g in [TimestampGranularity::Milliseconds, TimestampGranularity::Microseconds] {
        for rack in [false, true] {
            let trace = |scale: u64| {
                let cfg = ConnectionConfig { timestamps: true, timestamp_granularity: g, timebase: CallerTimebase { units_per_second: 1_000_000 * scale, ..Default::default() }, sack: true, rack, tlp: rack, nagle: false, peer_max_ack_delay_us: 0, rto_min_us: 200_000, keepalive: Some(KeepaliveConfig { idle_us: 7_200_000_000, interval_us: 75_000_000, probes: 9, send_garbage: false }), ..config(16_000, 1000) };
                let start = (u64::from(u32::MAX) - 100) * g.tick_us(); let at = |us| (start + us) * scale;
                let mut a = Connection::active(tuple(), cfg.clone(), 100, at(0)).unwrap(); let syn_b = packet(&mut a, at(0));
                let mut b = Connection::passive(reverse(tuple()), cfg, 900, at(50_000), &seg_a(&syn_b)).unwrap();
                let (synack, ack) = (deliver(&mut b, &mut a, at(100_000)), deliver(&mut a, &mut b, at(100_000)));
                assert_eq!((a.rtt.srtt(), a.transport_info().rtt_us, a.rto()), (Some(100_000 * scale), Some(100_000), 300_000 * scale));
                a.write(&[1; 1976]).unwrap(); let first = deliver(&mut a, &mut b, at(100_001)); assert_eq!(b.ack_deadline, Some(at(300_001)));
                let (data_rto, pto) = (a.rto_deadline.unwrap() / scale, a.tlp_deadline.map(|t| t / scale));
                let (second, data_ack) = (deliver(&mut a, &mut b, at(100_001)), deliver(&mut b, &mut a, at(200_001)));
                let info = a.transport_info(); assert_eq!((info.rtt_us, info.rttvar_us, info.rto_us), (Some(100_000), 37_500, 300_000));
                a.set_keepalive(Some(KeepaliveConfig { idle_us: 100, interval_us: 50, probes: 2, send_garbage: false })).unwrap();
                assert_eq!(a.keepalive_deadline, Some(at(200_101))); a.timeout(at(200_101)).unwrap();
                let ka = packet(&mut a, at(200_101)); assert_eq!(a.keepalive_deadline, Some(at(200_151)));
                a.set_keepalive(None).unwrap(); a.write(b"timeout").unwrap(); assert_eq!(a.sws_deadline, Some(at(700_101)));
                a.set_user_timeout(123).unwrap(); a.set_application_timeout(Some(321)).unwrap();
                assert_eq!((a.user_deadline(), a.application_deadline(), a.next_deadline()), (Some(at(200_224)), Some(at(200_422)), Some(at(200_224))));
                (a.challenge_ack_start, a.challenge_ack_sent) = (Some(at(200_101)), a.config.challenge_ack_limit);
                a.refresh_challenge_budget(at(1_200_100)); assert_eq!(a.challenge_ack_sent, a.config.challenge_ack_limit);
                a.refresh_challenge_budget(at(1_200_101)); assert_eq!(a.challenge_ack_sent, 0);
                a.update_time(at(200_102)).unwrap(); assert_eq!(a.update_time(at(200_101)), Err(Error::TimeWentBackwards));
                a.time_wait(); assert_eq!(a.time_wait_deadline, Some(at(120_200_102)));
                (vec![syn_b, synack, ack, first, second, data_ack, ka], info, data_rto, pto)
            };
            assert_eq!(trace(1), trace(1000));
        }
    }
    for rack in [false, true] {
        let cfg = ConnectionConfig { sack: true, rack, tlp: rack, peer_max_ack_delay_us: 0, timebase: CallerTimebase { units_per_second: 1_000_000_000, ..Default::default() }, ..config(16_000, 1000) };
        let (mut a, _) = pair_cfg(cfg.clone(), cfg, 100, 0, 500);
        assert_eq!((a.rtt.srtt(), a.rtt.variance(), a.transport_info().rtt_us, a.rack_enabled()), (Some(500), 250, Some(0), rack));
        send_n(&mut a, 1000, 1, 2000, 2); rack_sack(&mut a, 1500, 0, &[(1000, 2000)]);
        assert_eq!((a.rack.ack_sample, a.rack_enabled(), a.rack.deadline), (Some(500), rack, rack.then_some(1625)));
    }
    for scale in [1, 1000] {
        let cfg = ConnectionConfig { timebase: CallerTimebase { units_per_second: 1_000_000 * scale, ..Default::default() }, rto_min_us: 200_000, user_timeout_us: 1, ..config(64, 8) };
        let mut a = Connection::active(tuple(), cfg.clone(), 100, 0).unwrap(); assert_eq!(a.user_deadline(), Some(180_000_000 * scale));
        packet(&mut a, 0); a.timeout(1_000_000 * scale).unwrap(); let syn_b = packet(&mut a, 1_000_000 * scale);
        let mut b = Connection::passive(reverse(tuple()), cfg, 900, 1_000_000 * scale, &seg_a(&syn_b)).unwrap();
        deliver(&mut b, &mut a, 1_100_000 * scale); deliver(&mut a, &mut b, 1_100_000 * scale); assert_eq!(a.rto(), 3_000_000 * scale);
        a.set_user_timeout(u64::MAX).unwrap(); a.write(b"a").unwrap(); deliver(&mut a, &mut b, 1_100_000 * scale);
        b.timeout(1_300_000 * scale).unwrap(); deliver(&mut b, &mut a, 1_300_000 * scale); assert_eq!(a.rto(), 600_000 * scale);
        a.write(b"b").unwrap(); ack_una(&mut a, 1_300_000 * scale, 0);
        (a.persist_interval, a.probe_pending) = (40_000_000 * scale, true); packet(&mut a, 1_300_000 * scale); assert_eq!(a.persist_interval, 60_000_000 * scale);
        for g in [TimestampGranularity::Milliseconds, TimestampGranularity::Microseconds] {
            let cfg = ConnectionConfig { timestamps: true, timestamp_granularity: g, timestamp_bytes_per_tick: 1, timebase: CallerTimebase { units_per_second: 1_000_000 * scale, ..Default::default() }, ..config(64, 8) };
            let (period, wrap) = (g.tick_us() * scale, (1u64 << 32) * g.tick_us() * scale);
            let mut a = Connection::active(tuple(), cfg.clone(), 100, wrap - period).unwrap(); packet(&mut a, wrap - period); a.syn_pending = true;
            assert_eq!((a.next_deadline(), a.timestamp_value(wrap - period), a.timestamp_value(wrap)), (Some(wrap), u32::MAX, 0));
            a.update_time(wrap).unwrap(); assert_eq!(a.update_time(wrap - 1), Err(Error::TimeWentBackwards));
            (a.timestamps, a.state, a.snd_una, a.ts_recent, a.ts_recent_at) = (true, State::Established, a.snd_nxt, 100, wrap);
            let (next, ack) = (a.receive.next(), a.snd_una);
            timestamp_input(&mut a, wrap + PAWS_RECENT_EXPIRY_US * scale - 1, next, ack, ACK, Some((99, 0)), b""); assert_eq!(a.ts_recent, 100);
            timestamp_input(&mut a, wrap + PAWS_RECENT_EXPIRY_US * scale, next, ack, ACK, Some((99, 0)), b""); assert_eq!(a.ts_recent, 99);
            let mut end = Connection::active(tuple(), cfg, 100, u64::MAX - 1).unwrap(); packet(&mut end, u64::MAX - 1); end.syn_pending = true;
            end.set_user_timeout(u64::MAX).unwrap(); end.set_application_timeout(Some(u64::MAX)).unwrap();
            assert_eq!((end.rto_deadline, end.next_deadline(), end.user_deadline(), end.application_deadline()), (Some(u64::MAX), Some(u64::MAX), Some(u64::MAX), Some(u64::MAX)));
            end.time_wait(); assert_eq!(end.time_wait_deadline, Some(u64::MAX));
        }
    }
}

// Establish actual cumulative progress beyond ISS, retaining the original
// congestion window so each recovery scenario still starts at its chosen IW.
fn prime_newreno(sender: &mut Connection) {
    let cc = sender.congestion.clone(); send_w(sender, sender.now + 1, b"x");
    let (next, end, w) = (sender.receive.next(), sender.snd_nxt, (sender.snd_wnd >> sender.peer_scale) as u16);
    inject(sender, sender.now + 1, next, end, ACK, w, b""); sender.congestion = cc; sender.congestion.observe_ack(end);
}
fn primed_pair(cfg: ConnectionConfig, iss: u32) -> (Connection, Connection) {
    let (mut a, mut b) = pair(cfg, iss); let cc = a.congestion.clone();
    a.write(b"x").unwrap(); deliver(&mut a, &mut b, 31); b.immediate_ack(); deliver(&mut b, &mut a, 32);
    a.congestion = cc; a.congestion.observe_ack(a.snd_una); (a, b)
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
//= type=test
//= reason=Initial ssthresh is the maximum serial-safe window; real initial-guard and first-loss traces assert it and its reduction.
//# The initial value of ssthresh SHOULD be set arbitrarily high (e.g., to the size of the largest
//# possible advertised window), but ssthresh MUST be reduced in response to congestion.
//= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
//= type=test
//= reason=Inclusive initial ISS is stored as exclusive ISS+1; unknown ACK history retains the strict initial guard, while real handshake history permits the optional section4.1 exception. Loss-epoch equality and timeout guards are retained.
//# When the TCP protocol control block is initialized, recover is set to the initial send sequence
//# number.
//= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
//= type=test
//= reason=Unknown-history initial and retained loss-epoch third-duplicate suppression leaves threshold unchanged; initial validated handshake history enables the optional section4.1 exception. Active-recovery RTO and ECN shared epochs remain guarded.
//# When the third duplicate ACK is received, the TCP sender first checks the value of recover to
//# see if the Cumulative Acknowledgment field covers more than recover. If so, the value of
//# recover is incremented to the value of the highest sequence number transmitted by the TCP so
//# far. The TCP then enters fast retransmit (step 2 of Section 3.2 of [RFC5681]). If not, the TCP
//# does not enter fast retransmit and does not reset ssthresh.
//= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
//= type=test
//= reason=Basic NewReno uses exclusive boundaries requiring strictly greater cumulative ACK. The optional section4.1 heuristic applies only to the initial boundary with validated ACK history; retained loss boundaries remain strict, including after RTO and wrap.
//# Because the acknowledgment field contains the sequence number that the sender next expects to
//# receive, the acknowledgment "ack_number" covers more than recover when ack_number - 1 >
//# recover; i.e., at least one byte more of data is acknowledged beyond the highest byte that was
//# outstanding when fast retransmit was last entered.
//= https://www.rfc-editor.org/rfc/rfc6582#section-6
//= type=test
//= reason=Basic NewReno uses exclusive boundaries requiring strictly greater cumulative ACK. The optional section4.1 heuristic applies only to the initial boundary with validated ACK history; retained loss boundaries remain strict, including after RTO and wrap.
//# Entry into fast recovery is only possible when the Cumulative Acknowledgment field covers more
//# than the state variable recover.
fn newreno_initial_boundary_and_loss_epoch_are_distinct() {
    for iss in [100, u32::MAX - 1, u32::MAX] {
        for alg in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
            let (mut a, _) = pair(ConnectionConfig { recovery_algorithm: alg, ..config(128, 4) }, iss);
            a.congestion = Congestion::new(4, alg, a.config.initial_window, Seq(iss));
            assert_eq!(a.congestion.ssthresh(), 0x7fff_ffff); send_n(&mut a, 40, 1, 32, 4);
            let base = a.snd_una; for _ in 0..3 { ack_a(&mut a, 50, base, 128); }
            assert_eq!(a.retx_pending, alg == RecoveryAlgorithm::Reno);
            if alg == RecoveryAlgorithm::Reno { continue; }
            assert_eq!(a.congestion.ssthresh(), 0x7fff_ffff); ack_off(&mut a, 60, base, 1, 128);
            for _ in 0..3 { ack_off(&mut a, 70, base, 1, 128); }
            assert!(a.retx_pending && a.congestion.ssthresh() == 8);
            let end = a.snd_nxt; packet(&mut a, 80); ack_a(&mut a, 90, end, 128);
            assert_eq!(a.congestion.cwnd(), 8); tx_n(&mut a, 100, 2);
            let t = a.congestion.ssthresh(); for _ in 0..3 { ack_a(&mut a, 110, end, 128); }
            assert!(!a.retx_pending && a.congestion.ssthresh() == t);
            let dl = fire_rto(&mut a); packet(&mut a, dl);
            let t = a.congestion.ssthresh(); for _ in 0..3 { ack_a(&mut a, dl + 1, end, 128); }
            assert!(!a.retx_pending && a.congestion.ssthresh() == t);
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6582#section-1
//= type=test
//= reason=Local receive-SACK permission is directional. Actual ACK scoreboard evidence selects RFC6675; absent evidence ordinary NewReno repairs two holes, for local sack=true/peer sack=false with RACK/PRR on or off. Limited Transmit requires new SACK only where both sides agreed on it; existing first-flight directional SACK tests remain intact.
//# This document applies to TCP connections that are unable to use the TCP Selective
//# Acknowledgment (SACK) option, either because the option is not locally supported or because the
//# TCP peer did not indicate a willingness to use SACK.
fn unavailable_sack_feedback_uses_newreno_without_bilateral_permission() {
    for (rack, prr) in [(false, false), (true, false), (true, true)] {
        for iss in [100, u32::MAX - 20] {
            let cfg = ConnectionConfig { sack: true, rack, prr, initial_window: InitialWindow::Iw10, ..config(128, 4) };
            let (mut a, mut b) = pair_cfg(cfg.clone(), ConnectionConfig { sack: false, ..cfg }, iss, 10, 20);
            assert!(a.sack_receive && !a.sack_send);
            a.write(b"x").unwrap(); deliver(&mut a, &mut b, 31); b.immediate_ack(); deliver(&mut b, &mut a, 32);
            a.write(&[0x55; 40]).unwrap(); let flight = tx_n(&mut a, 40, 10);
            let (base, cwnd) = (a.snd_una, a.congestion.cwnd());
            for (_, bytes) in flight.iter().enumerate().skip(1).filter(|&(i, _)| i != 2) {
                b.input(50, &seg_a(bytes)).unwrap(); let ack = deliver(&mut b, &mut a, 50);
                assert!(seg_b(&ack).options.sack_blocks.iter().all(Option::is_none));
                if a.duplicate_acks <= 2 { assert!(a.limited_pending && a.congestion.cwnd() == cwnd); }
            }
            assert!(a.congestion.in_fast_recovery() && a.sack_recovery.is_none() && a.prr.is_some() == prr);
            assert_eq!(seg_a(&deliver(&mut a, &mut b, 60)).header.sequence, base.0);
            deliver(&mut b, &mut a, 61); assert!(a.congestion.in_fast_recovery() && a.retx_pending);
            assert_eq!(seg_a(&deliver(&mut a, &mut b, 62)).header.sequence, s_u(base, 8));
            deliver(&mut b, &mut a, 63); assert!(!a.congestion.in_recovery() && a.flight() == 0);
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.3
//= type=test
//= reason=NewReno/SACK/RACK entries without PRR and covering ACK exits give cwnd2000 below ssthresh4000; first next MSS ACK leaves cwnd unchanged, second grows by one MSS; RTO restores slow start. No global PRR/half-flight claim.
//# has been successfully retransmitted, cwnd MUST be set to no more than ssthresh and congestion
//# avoidance MUST be used to further increase cwnd.
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.3
//= type=test
//= reason=NewReno/SACK/RACK entries without PRR and covering ACK exits give cwnd2000 below ssthresh4000; first next MSS ACK leaves cwnd unchanged, second grows by one MSS; RTO restores slow start. No global PRR/half-flight claim.
//# Finally, after all loss in the given window of segments has been successfully retransmitted,
//# cwnd MUST be set to no more than ssthresh and congestion avoidance MUST be used to further
//# increase cwnd.
fn enhanced_exit_uses_avoidance_below_threshold_until_rto() {
    for mode in 0..3 {
        for iss in [100, u32::MAX - 20] {
            let (mut a, _) = pair(ConnectionConfig { sack: mode != 0, rack: mode >= 2, prr: mode == 3, initial_window: InitialWindow::Iw10, ..config(8192, 1000) }, iss);
            prime_newreno(&mut a); send_n(&mut a, 100_000, 1, 8000, 8);
            let (base, end, seq) = (a.snd_una, a.snd_nxt, a.receive.next());
            if mode == 0 { for _ in 0..3 { ack_a(&mut a, 200_000, base, 8192); } }
            else {
                inject_sack(&mut a, 200_000, seq, base, ACK, 8192, b"", &[(s_u(base, 1000), end.0)]);
                if a.sack_recovery.is_none() { a.timeout(a.rack.deadline.unwrap()).unwrap(); }
                assert!(a.sack_recovery.is_some() && a.prr.is_some() == (mode == 3));
            }
            let now = a.now + 1; packet(&mut a, now); ack_a(&mut a, now + 1, end, 8192);
            assert!(!a.congestion.in_recovery() && (a.congestion.cwnd(), a.congestion.ssthresh()) == (2000, 4000));
            send_n(&mut a, now + 2, 2, 4000, 2);
            ack_off(&mut a, now + 100_002, end, 1000, 8192); assert_eq!(a.congestion.cwnd(), 2000);
            ack_off(&mut a, now + 100_003, end, 2000, 8192); assert_eq!(a.congestion.cwnd(), 3000);
            tx_n(&mut a, now + 100_004, 2); let dl = fire_rto(&mut a); assert_eq!(a.congestion.cwnd(), 1000);
            packet(&mut a, dl); ack_u_off(&mut a, dl + 1, 1000, 8192); assert_eq!(a.congestion.cwnd(), 2000);
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
//= type=test
//= reason=Actual bounded flight output followed one RTT later by delayed or one-byte divided ACKs: exact cumulative byte ledger and at most one SMSS increase for each of three flights, including wrap.
//# * SHOULD increment cwnd per equation (2) once per RTT

//= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
//= type=test
//= reason=Actual bounded flight output followed one RTT later by delayed or one-byte divided ACKs: exact cumulative byte ledger and at most one SMSS increase for each of three flights, including wrap.
//# * MUST NOT increment cwnd by more than SMSS bytes

//= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
//= type=test
//= reason=Actual bounded flight output followed one RTT later by delayed or one-byte divided ACKs: exact cumulative byte ledger and at most one SMSS increase for each of three flights, including wrap.
//# Note that during congestion avoidance, cwnd MUST NOT be

//= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
//= type=test
//= reason=Connection ACK parsing frees only new cumulative payload bytes, with one-byte division and delayed cumulative ACK byte ledger through wrap; data_flight_excludes_control_and_retains_sacked_payload separately excludes FIN ACK growth and SACK-only release.
//# where N is the number of previously unacknowledged bytes acknowledged in the incoming ACK.

//= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
//= type=test
//= reason=Actual bounded flight output followed one RTT later by delayed or one-byte divided ACKs: exact cumulative byte ledger and at most one SMSS increase for each of three flights, including wrap.
//# The RECOMMENDED way to increase cwnd during congestion avoidance is to count the number of
//# bytes that have been acknowledged by ACKs for new data. (A drawback of this implementation is
//# that it requires maintaining an additional state variable.) When the number of bytes
//# acknowledged reaches cwnd, then cwnd can be incremented by up to SMSS bytes. Note that during
//# congestion avoidance, cwnd MUST NOT be increased by more than SMSS bytes per RTT. This method
//# both allows TCPs to increase cwnd by one segment per RTT in the face of delayed ACKs and
//# provides robustness against ACK Division attacks.

//= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
//= type=test
//= reason=Asserts exact +1 SMSS per RTT congestion avoidance growth across 3 consecutive full-window flights under delayed and divided ACKs.
//# During congestion avoidance, cwnd is incremented by roughly 1 full-
//# sized segment per round-trip time (RTT).  Congestion avoidance
//# continues until congestion is detected.

//= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
//= type=test
//= reason=Asserts wire RTO collapses cwnd to 1*SMSS, grows via slow start to ssthresh (1000->2000), and switches to congestion avoidance for the next 3 RTT flights.
//# Therefore, after
//# retransmitting the dropped segment the TCP sender uses the slow start
//# algorithm to increase the window from 1 full-sized segment to the new
//# value of ssthresh, at which point congestion avoidance again takes
//# over.
#[test]
fn congestion_avoidance_rtt_flights_resist_delayed_and_divided_acks() {
    for divided in [false, true] {
        let (mut a, _) = pair(config(32768, 1000), u32::MAX - 2000);
        prime_newreno(&mut a); send_n(&mut a, 100_000, 1, 4000, 4);
        let d = fire_rto(&mut a); packet(&mut a, d); let base = a.snd_una;
        ack_off(&mut a, d + 100_000, base, 1000, 32768); assert_eq!((a.congestion.cwnd(), a.congestion.ssthresh()), (2000, 2000));
        ack_off(&mut a, d + 100_001, base, 4000, 32768); let mut now = d + 100_002;
        for _ in 0..3 {
            let (cwnd, before, base) = (a.congestion.cwnd(), a.acknowledged(), a.snd_una);
            a.write(&vec![2; cwnd as usize]).unwrap();
            let pkts = drain_pkts(&mut a, now); assert!(pkts.iter().all(|p| p.raw.len() > 20) && (pkts.len() as u32, a.data_flight()) == (cwnd / 1000, cwnd));
            no_tx(&mut a, now + 99_999); now += 100_000;
            let (step, mut cov) = (if divided { 1 } else { 2000 }, 0);
            while cov < cwnd {
                cov = (cov + step).min(cwnd); ack_off(&mut a, now, base, cov, 32768);
                assert_eq!((a.acknowledged() - before, a.data_flight(), a.congestion.cwnd()), (u64::from(cov), cwnd - cov, cwnd + if cov == cwnd { 1000 } else { 0 }));
            }
            now += 1;
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5681#section-2
//= type=test
//= reason=Integrated outstanding-data, empty-payload, SYN/FIN, cumulative-equality and unchanged/nonzero-window predicate matrix; an advancing ACK resets the duplicate count, a data-bearing one leaves it, and the third eligible duplicate repairs current UNA.
//# DUPLICATE ACKNOWLEDGMENT: An acknowledgment is considered a "duplicate" in the following
//# algorithms when (a) the receiver of the ACK has outstanding data, (b) the incoming
//# acknowledgment carries no data, (c) the SYN and FIN bits are both off, (d) the acknowledgment
//# number is equal to the greatest acknowledgment received on the given connection (TCP.UNA from
//# [RFC793]) and (e) the advertised window in the incoming acknowledgment equals the advertised
//# window in the last incoming acknowledgment.
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
//= type=test
//= reason=Integrated advancing ACK reset trace denies premature retransmission and checks repair sequence at the third eligible duplicate after reset, with an ineligible ACK of the same UNA between them. Initial NewReno guard is separately asserted, not waived as a duplicate-eligibility exception.
//# The fast retransmit algorithm uses the arrival of 3 duplicate ACKs (as defined in section 2,
//# without any intervening ACKs which move SND.UNA) as an indication that a segment has been lost.
//# After receiving 3 duplicate ACKs, TCP performs a retransmission of what appears to be the
//# missing segment, without waiting for the retransmission timer to expire.
fn duplicate_ack_eligibility_and_intervening_advancement_reset() {
    for v in 0..8 {
        let (mut a, _) = pair(config(128, 4), 100); prime_newreno(&mut a);
        if v == 7 { a.shutdown().unwrap(); packet(&mut a, 40); assert_eq!((a.flight(), a.data_flight()), (1, 0)); }
        else if v != 0 { send_n(&mut a, 40, 1, 16, 4); }
        let (seq, una) = (a.receive.next(), a.snd_una);
        let (ack, fl, w, pay): (_, _, _, &[u8]) = match v {
            1 => (una, ACK, 128, b"data"), 2 => (una, ACK | SYN, 128, b""), 3 => (una, ACK | FIN, 128, b""),
            4 => (s_add(una, u32::MAX), ACK, 128, b""), 5 => (una, ACK, 127, b""), 6 => (una, ACK, 0, b""), _ => (una, ACK, 128, b""),
        };
        inject(&mut a, 50, seq, ack, fl, w, pay); assert!(!a.retx_pending && a.duplicate_acks == 0);
    }
    let (mut a, _) = pair(config(128, 4), u32::MAX - 7); prime_newreno(&mut a); send_n(&mut a, 40, 1, 16, 4);
    let (seq, una) = (a.receive.next(), a.snd_una);
    for _ in 0..2 { ack_a(&mut a, 50, una, 128); }
    ack_off(&mut a, 60, una, 1, 128); assert_eq!(a.duplicate_acks, 0);
    for _ in 0..2 { ack_off(&mut a, 70, una, 1, 128); }
    inject(&mut a, 71, seq, s_add(una, 1), ACK, 128, b"x"); assert!(!a.retx_pending && a.duplicate_acks == 2);
    ack_off(&mut a, 80, una, 1, 128); assert!(a.retx_pending);
    assert_eq!(tx(&mut a, 81).seq(), s_u(una, 1));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
//= type=test
//= reason=Non-SACK and SACK receivers immediately emit cumulative ACKs after only part of an existing gap is filled, and after full fill; each input produces at most one committed ACK.
//# In addition, a TCP receiver SHOULD send an immediate ACK when the incoming segment fills in all
//# or part of a gap in the sequence space.
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
//= type=test
//= reason=Non-SACK and SACK receivers immediately emit cumulative ACKs after only part of an existing gap is filled, and after full fill; each input produces at most one committed ACK.
//# To provide feedback to senders recovering from losses, the receiver SHOULD send an immediate
//# ACK when it receives a data segment that fills in all or part of a gap in the sequence space.
fn partial_gap_ack_is_immediate_and_output_is_coalesced() {
    for sack in [false, true] {
        let (mut a, _) = pair(ConnectionConfig { sack, ..config(128, 8) }, 100);
        let (base, ack) = (a.receive.next(), a.snd_nxt);
        for (off, data, imm) in [(8, &b"ijkl"[..], true), (0, &b"ab"[..], true), (2, &b"cd"[..], true), (4, &b"efgh"[..], true), (12, &b"mn"[..], false)] {
            inject(&mut a, 40, s_add(base, off), ack, ACK, 128, data); assert_eq!(a.ack_pending, imm);
            if !imm { a.timeout(200_040).unwrap(); }
            let now = a.now; assert_eq!(tx(&mut a, now).ack(), a.receive.next().0);
            no_tx(&mut a, now); a.timeout(now).unwrap(); no_tx(&mut a, now);
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5681#section-2
//= type=test
//= reason=Separate payload FlightSize from transport sequence-space flight: SYN0/FIN0 payload accounting, SACK-only preservation, divided cumulative release and unchanged cwnd on FIN-only ACK are directly asserted through wrap. RFC9937 PRR snapshots unsacked payload and includes the triggering ACK delivery.
//# FLIGHT SIZE: The amount of data that has been sent but not yet cumulatively acknowledged.
fn data_flight_excludes_control_and_retains_sacked_payload() {
    let mut a = Connection::active(tuple(), sack_config(128), u32::MAX, 0).unwrap(); packet(&mut a, 0);
    assert_eq!((a.flight(), a.data_flight()), (1, 0));
    let (mut a, _) = pair(ConnectionConfig { initial_window: InitialWindow::Iw10, ..sack_config(128) }, u32::MAX - 100);
    a.write(&[1; 512]).unwrap(); a.shutdown().unwrap(); tx_n(&mut a, 40, 4);
    let (base, end) = (a.snd_una, a.data_high()); assert_eq!((a.flight(), a.data_flight()), (513, 512));
    sack_ack(&mut a, 50, base, &[(s_u(base, 128), end.0)]);
    assert_eq!((a.flight(), a.data_flight(), a.send.len(), a.congestion.ssthresh()), (513, 512, 512, 256));
    sack_ack(&mut a, 60, s_add(base, 1), &[]); assert_eq!((a.flight(), a.data_flight(), a.send.len()), (512, 511, 511));
    sack_ack(&mut a, 70, end, &[]); assert_eq!((a.flight(), a.data_flight()), (1, 0));
    let cwnd = a.congestion.cwnd(); sack_ack(&mut a, 80, s_add(end, 1), &[]);
    assert_eq!((a.flight(), a.data_flight(), a.congestion.cwnd()), (0, 0, cwnd));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
//= type=test
//= reason=Actual fourth eligible duplicate grants one fresh SMSS, with sequence and payload assertions; exhausted cwnd and rwnd independently deny further output.
//# When previously unsent data is available and the new value of cwnd and the receiver's
//# advertised window allow, a TCP SHOULD send 1*SMSS bytes of previously unsent data.
fn fourth_duplicate_grants_fresh_mss_only_with_both_windows() {
    for w in [20, 24, 128] {
        let (mut a, _) = primed_pair(config(128, 4), 100); send_n(&mut a, 40, 1, 32, 4);
        let (una, end) = (a.snd_una, a.snd_nxt); ack_a(&mut a, 49, una, w);
        for _ in 0..3 { ack_a(&mut a, 50, una, w); }
        packet(&mut a, 51); assert_eq!((tx(&mut a, 51).seq(), a.flight()), (end.0, 20)); no_tx(&mut a, 51);
        ack_a(&mut a, 52, una, w); assert_eq!(a.congestion.cwnd(), 24);
        if w == 20 { no_tx(&mut a, 53); } else { let s = tx(&mut a, 53); assert_eq!((s.seq(), s.len()), (s_u(end, 4), 4)); no_tx(&mut a, 53); }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.3
//= type=test
//= reason=Ordinary Reno/NewReno wire retransmissions, successive flights and wrap assert both window/threshold reductions; lost-fast-retransmission RTO uses bounded prior threshold rather than unchanged flight. Repeat RTO retains threshold. RACK lost-retransmission response is separately asserted in rack_replacement_loss_renews_response_without_cumulative_progress.
//# Loss in two successive windows of data, or the loss of a retransmission, should be taken as two
//# indications of congestion and, therefore, cwnd (and ssthresh) MUST be lowered twice in this
//# case.
fn successive_loss_windows_and_lost_fast_retransmission_reduce_twice() {
    for alg in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
        for lost_retx in [false, true] {
            for iss in [100, u32::MAX - 20] {
                let (mut a, _) = pair(ConnectionConfig { recovery_algorithm: alg, initial_window: InitialWindow::Iw10, ..config(128, 4) }, iss);
                prime_newreno(&mut a); send_n(&mut a, 40, 1, 40, 10);
                let (una, end) = (a.snd_una, a.snd_nxt); for _ in 0..3 { ack_a(&mut a, 50, una, 128); }
                assert_eq!((a.congestion.cwnd(), a.congestion.ssthresh()), (32, 20)); packet(&mut a, 51);
                if lost_retx {
                    let d = fire_rto(&mut a); assert_eq!((a.congestion.cwnd(), a.congestion.ssthresh()), (4, 10));
                    packet(&mut a, d); fire_rto(&mut a); assert_eq!(a.congestion.ssthresh(), 10);
                } else {
                    ack_a(&mut a, 60, end, 128); let cwnd = a.congestion.cwnd();
                    assert_eq!(cwnd, if alg == RecoveryAlgorithm::Reno { 20 } else { 8 });
                    send_n(&mut a, 70, 2, 40, cwnd as usize / 4); ack_off(&mut a, 80, end, 1, 128);
                    for _ in 0..3 { ack_off(&mut a, 90, end, 1, 128); }
                    assert!(a.retx_pending && a.congestion.ssthresh() < 20 && a.congestion.cwnd() < 32 && a.congestion.ssthresh() == ((cwnd - 1) / 2).max(8));
                }
            }
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
//= type=test
//= reason=Actual output counts after delayed data, piggyback reply and deadline/second-packet races; partial_gap_ack_is_immediate_and_output_is_coalesced covers gap and partial-fill immediate feedback. No receive-credit update is counted as a data ACK.
//# A TCP receiver MUST NOT generate more than one ACK for every incoming segment, other than to
//# update the offered window as the receiving application consumes new data (see [RFC813] and page
//# 42 of [RFC793]).

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# This acknowledgment should be piggybacked on a segment being
//# transmitted if possible without incurring undue delay.
#[test]
fn ack_output_coalesces_duplex_piggyback_and_timer_races() {
    for pig in [false, true] {
        let (mut a, _) = pair(config(128, 8), 100); let (next, ack) = (a.receive.next(), a.snd_nxt);
        inject(&mut a, 40, next, ack, ACK, 128, b"ab"); assert_eq!(a.ack_deadline, Some(200_040));
        if pig { a.write(b"reply").unwrap(); } else { a.timeout(200_040).unwrap(); }
        let now = a.now; assert_eq!(tx(&mut a, now).ack(), s_u(next, 2));
        no_tx(&mut a, now); a.timeout(200_040).unwrap(); no_tx(&mut a, 200_040);
        let (next, ack) = (a.receive.next(), a.snd_nxt);
        inject(&mut a, 200_050, next, ack, ACK, 128, b"cd"); inject(&mut a, 400_050, s_add(next, 2), ack, ACK, 128, b"ef");
        a.timeout(400_050).unwrap(); packet(&mut a, 400_050); no_tx(&mut a, 400_050);
    }
}

/// Something is to be sent again from `left` on, but `window` forbids it. Then nothing goes out and no
/// timer is due at once. An ACK that comes due has SND.NXT: a peer that has the octets from `left` on
/// would refuse it as old. Once the window is open the resend goes out.
fn ack_in_place_of_the_resend_has_snd_nxt(a: &mut Connection, now: Instant, left: Seq, window: u16) {
    let (next, una, end) = (a.receive.next(), a.snd_una, a.snd_nxt);
    assert!(end.after(left) && u32::from(window) <= left.distance_from(una));
    no_tx(a, now); assert!(a.next_deadline().unwrap() > now);
    inject(a, now, next, una, ACK, window, b"data");
    let ack = tx(a, now);
    assert_eq!((ack.seq(), ack.ack(), ack.h.flags, ack.p.len()), (end.0, s_u(next, 4), ACK, 0));
    no_tx(a, now);
    ack_a(a, now, una, 8_000);
    let again = tx(a, now);
    assert_eq!((again.seq(), again.p.len()), (left.0, 1_000));
}

fn resend_cfg(f: impl FnOnce(&mut ConnectionConfig)) -> ConnectionConfig {
    cfg_with(16_000, 1_000, |c| {
        (c.initial_window, c.delayed_ack_us, c.nagle) = (InitialWindow::Iw10, 0, false);
        f(c);
    })
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# Send an acknowledgment of the form:
//#
//# <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>
#[test]
fn an_ack_has_its_own_number_while_the_window_forbids_the_resend_after_an_rto() {
    for iss in [100, u32::MAX - 1_500] {
        let (mut a, _) = pair(resend_cfg(|_| {}), iss);
        let una = a.snd_una; send_n(&mut a, 40, 7, 3_000, 3);
        let now = fire_rto(&mut a);
        assert_eq!(tx(&mut a, now).seq(), una.0);
        ack_off(&mut a, now + 10, una, 1_000, 0);
        assert!(a.sack_post_rto.is_some());
        ack_in_place_of_the_resend_has_snd_nxt(&mut a, now + 10, s_add(una, 1_000), 0);
    }
}

#[test]
fn an_ack_has_its_own_number_while_the_window_forbids_the_resend_in_sack_recovery() {
    for rack in [false, true] {
        let (mut a, _) = pair(resend_cfg(|c| (c.sack, c.rack) = (true, rack)), 100);
        let una = a.snd_una; send_n(&mut a, 40, 7, 5_000, 5);
        let (next, blocks) = (a.receive.next(), [(s_u(una, 1_000), s_u(una, 5_000))]);
        inject_sack(&mut a, 100_000, next, una, ACK, 8_000, b"", &blocks);
        if a.sack_recovery.is_none() { let at = a.rack.deadline.unwrap(); a.timeout(at).unwrap(); }
        assert!(a.sack_recovery.is_some());
        let now = a.now;
        inject_sack(&mut a, now, next, una, ACK, 0, b"", &blocks);
        ack_in_place_of_the_resend_has_snd_nxt(&mut a, now, una, 0);
    }
}

#[test]
fn a_tail_probe_outside_the_window_does_not_postpone_the_head_timeout() {
    for margin in [2_000, 200_000] {
        let (mut a, _) = pair(resend_cfg(|c| {
            (c.sack, c.rack, c.tlp) = (true, true, true);
            c.rto_min_us = 200_000;
            c.tlp_timer_margin_us = margin;
        }), u32::MAX - 500);
        a.scaling = false;
        let una = a.snd_una;
        send_n(&mut a, 40, 7, 2_000, 2);
        ack_a(&mut a, 50, una, 1_000);
        let rto = a.rto_deadline.unwrap();
        let pto = fire_pto(&mut a);
        assert_eq!(pto == rto, margin == 200_000);
        no_tx(&mut a, pto);
        let due = rto.max(pto + 1);
        assert_eq!(a.loss_timer, Some((LossTimer::Rto, due)));
        a.timeout(due).unwrap();
        let resend = tx(&mut a, due);
        assert_eq!((resend.seq(), resend.len()), (una.0, 1_000));
    }
}

#[test]
fn a_tail_probe_that_still_fits_in_part_restarts_the_rto_on_send() {
    for (scaled, reserved) in [(false, false), (false, true), (true, true)] {
        let (mut a, _) = pair(resend_cfg(|c| {
            (c.sack, c.rack, c.tlp) = (true, true, true);
            c.rto_min_us = 200_000;
            c.tlp_timer_margin_us = 200_000;
        }), 100);
        a.scaling = scaled;
        let una = a.snd_una;
        send_n(&mut a, 40, 7, 2_000, 2);
        ack_a(&mut a, 50, una, 1_500);
        let rto = a.rto_deadline.unwrap();
        let pto = fire_pto(&mut a);
        assert_eq!(pto, rto);
        let mut out = [0; 2048];
        let n = a.transmit_selected(pto, &mut out, reserved).unwrap().unwrap();
        let probe = seg_a(&out[..n]);
        assert_eq!((probe.header.sequence, probe.payload.len()), (s_u(una, 1_000), if scaled { 1_000 } else { 500 }));
        let sent = if reserved { pto + 10 } else { pto };
        if reserved { super::test_support::commit_reserved(&mut a, sent); }
        assert_eq!(a.loss_timer, Some((LossTimer::Rto, sent + a.rto())), "scaled={scaled} reserved={reserved}");
    }
}

// With window scaling a segment may go out once more past a window that got smaller, so it is off here.
#[test]
fn an_ack_has_its_own_number_while_the_window_forbids_the_tail_loss_probe() {
    let (mut a, _) = pair(resend_cfg(|c| (c.sack, c.rack, c.tlp) = (true, true, true)), 100);
    a.scaling = false;
    let una = a.snd_una; send_n(&mut a, 40, 7, 2_000, 2);
    ack_a(&mut a, 50, una, 1_000);
    let now = fire_pto(&mut a);
    assert!(a.tlp_pending);
    ack_in_place_of_the_resend_has_snd_nxt(&mut a, now, s_add(una, 1_000), 1_000);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=Positive-window ECE no-growth remains in ecn_duplicate_entry_below_threshold_and_covering_ack_exit. Narrow SHOULD departure: only zero-cwnd/zero-flight NewReno full exit restores RFC6582 option1 to avoid a permanent no-ACK/no-RTO deadlock, with an RTO-length ECN send pause. This test traces partial-zero, actual full covering ACK with ECE, queued write, denied pre-pause output, and fresh CWR data after pause.
//# The sending TCP SHOULD NOT increase the congestion window in response to the receipt of an ECN-Echo ACK packet.
fn newreno_partial_zero_full_ece_restarts_after_ecn_pause() {
    for iss in [100, u32::MAX - 20] {
        for ece in [false, true] {
            let (mut a, mut b) = primed_pair(ConnectionConfig { initial_window: InitialWindow::Iw10, ..config(128, 4) }, iss);
            a.write(&[0x55; 40]).unwrap(); let flight = tx_n(&mut a, 40, 10);
            for (c, bytes) in flight[1..9].iter().enumerate() {
                b.input(50, &seg_a(bytes)).unwrap(); let ack = packet(&mut b, 50);
                if c < 3 { a.input(50, &seg_b(&ack)).unwrap(); }
            }
            deliver(&mut a, &mut b, 60); deliver(&mut b, &mut a, 61); assert_eq!((a.congestion.cwnd(), a.data_flight()), (0, 4));
            deliver(&mut a, &mut b, 62); b.timeout(200_062).unwrap();
            let ack = tx(&mut b, 200_062); let end = Seq(ack.ack()); assert_eq!(end, a.snd_nxt);
            inject(&mut a, 200_062, Seq(ack.seq()), end, ACK | if ece { ECE } else { 0 }, ack.h.window, b"");
            assert!(!a.congestion.in_recovery() && (a.congestion.cwnd(), a.congestion.ssthresh(), a.flight(), a.rto_deadline) == (8, 20, 0, None));
            a.write(b"live").unwrap();
            let now = if ece {
                let p = a.ecn_pause.unwrap(); assert!(a.rare_timers.get() && a.next_deadline() <= Some(p));
                no_tx(&mut a, p - 1); assert_eq!(a.congestion.cwnd(), 8); a.timeout(p).unwrap(); p
            } else { 200_063 };
            let s1 = del_p(&mut a, &mut b, now);
            assert!(s1.flags() & CWR != 0 && (s1.seq(), &s1.p[..]) == (end.0, &b"live"[..]));
        }
    }
}

fn opening_for_close(cfg: ConnectionConfig, iss: u32, simultaneous: bool) -> (Connection, Vec<u8>) {
    let mut peer = Connection::active(reverse(tuple()), cfg.clone(), 900, 0).unwrap();
    let bytes = packet(&mut peer, 0); let syn = seg_b(&bytes);
    let c = if simultaneous { let mut c = Connection::active(tuple(), cfg, iss, 0).unwrap(); packet(&mut c, 0); c.input(10, &syn).unwrap(); c }
    else { Connection::passive(tuple(), cfg, iss, 10, &syn).unwrap() };
    (c, bytes)
}

//= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
//= type=test
//= reason=on_timeout stores exclusive highest_sent and clears recovery; timeout_marker_boundaries_and_wrap directly asserts active flag clear and marker replacement. newreno_partial_ack_wire_timer_and_exit_boundaries asserts active wire RTO at exact expiry.
//# After a retransmit timeout, record the highest sequence number transmitted in the variable recover, and exit the fast recovery procedure if applicable.
//= https://www.rfc-editor.org/rfc/rfc6582#section-3.1
//= type=test
//= reason=No-SACK NewReno wire entry, partial-ACK continuation, full-ACK exit and active-recovery RTO exit are asserted by newreno_partial_ack_wire_timer_and_exit_boundaries. timeout_marker_boundaries_and_wrap asserts timeout marker replacement; initial guard and strict admission are asserted by newreno_initial_boundary_and_loss_epoch_are_distinct.
//# The NewReno modification applies to the fast recovery procedure that begins when three duplicate ACKs are received and ends when either a retransmission timeout occurs or an ACK arrives that acknowledges all of the data up to and including the data that was outstanding when the fast recovery procedure began.
//= https://www.rfc-editor.org/rfc/rfc6582#section-5
//= type=test
//= reason=newreno_partial_ack_wire_timer_and_exit_boundaries asserts immediate ACK pending and no delayed deadline for OOO pure data and hole-fill partial ACKs, with other pure-data holes still outstanding.
//# [RFC5681] specifies that "Out-of-order data segments SHOULD be acknowledged
//# immediately, in order to accelerate loss recovery".
//= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
//= type=test
//= reason=NewReno partial ACK schedules retx_pending; committed output starts at snd_una. newreno_partial_ack_wire_timer_and_exit_boundaries asserts each missing sequence/payload, continued recovery and failed-output rollback, including wrap.
//# In this case, retransmit the first unacknowledged segment.
//= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
//= type=test
//= reason=No-SACK IW10 wire trace: partial ACK head retransmission, pure-data hole fills, first/later advancing ACK timer restart, stale duplicate nonrestart, output rollback, full-ACK zero/nonzero flight burst cap and active recovery RTO; controller timeout_marker_boundaries_and_wrap asserts replaced exclusive marker.
//# For the first partial ACK that arrives during fast recovery, also reset the
//# retransmit timer.
//= https://www.rfc-editor.org/rfc/rfc6582#section-5
//= type=test
//= reason=newreno_partial_ack_wire_timer_and_exit_boundaries receives pure-data hole fills while another hole remains, asserts ack_pending and ack_deadline=None despite delayed ACK enabled, and immediately emits cumulative partial ACKs.
//# Echoing [RFC5681], our recommendation is that the data receiver send an
//# immediate acknowledgment for an out-of-order segment, even when that
//# out-of-order segment fills a hole in the buffer.
//= https://www.rfc-editor.org/rfc/rfc6582#section-6
//= type=test
//= reason=Selected full-ACK option1 cwnd=min(ssthresh,max(FlightSize,SMSS)+SMSS). Lost-duplicate-ACK wire trace newreno_partial_ack_wire_timer_and_exit_boundaries polls to exhaustion: two fresh MSS at zero flight, one at residual one-MSS flight.
//# In Section 3.2, step 3 above, it is noted that implementations should take
//# measures to avoid a possible burst of data when leaving fast recovery, in case
//# the amount of new data that the sender is eligible to send due to the new value
//# of the congestion window is large.
//= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
//= type=test
//= reason=newreno_partial_ack_wire_timer_and_exit_boundaries asserts no fresh output with flight>=cwnd, one fresh MSS with credit, rwnd/SWS suppression then permission, MSS payload bounds and failed-output rollback.
//# Send a new segment if permitted by the new value of cwnd.
//= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
//= type=test
//= reason=No-SACK NewReno RFC5681 section3.2 layer: duplicate_ack_eligibility_and_intervening_advancement_reset, limited_transmit_is_one_packet_per_duplicate_and_excluded_from_threshold, fourth_duplicate_grants_fresh_mss_only_with_both_windows and wire partial/exit traces assert eligibility, exclusions, inflation and bounded output. Initial guard and zero partial deflation have dedicated tests; this is not a global enhanced-PRR/half-flight assertion.
//# The procedures specified in Section 3.2 of [RFC5681] are followed, with the modifications
//# listed below.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.3
//= type=test
//# More complete discussion of
//# delayed ACK behavior is in Section 4.2 of RFC 5681 [8], including
//# recommendations to immediately acknowledge out-of-order segments,
//# segments above a gap in sequence space, or segments that fill all or
//# part of a gap, in order to accelerate loss recovery.
#[test]
fn newreno_partial_ack_wire_timer_and_exit_boundaries() {
    for iss in [100, u32::MAX - 20] {
        for (credit, lim_w, to_exit) in [(false, false, false), (true, false, false), (true, true, false), (false, false, true)] {
            let fresh = if credit { 4 } else { 0 };
            let (mut a, mut b) = primed_pair(ConnectionConfig { initial_window: InitialWindow::Iw10, ..config(128, 4) }, iss);
            a.set_nagle(false); let data: Vec<u8> = (0..80).collect(); a.write(&data).unwrap();
            let base = a.snd_una; let flight = tx_n(&mut a, 40, 10); let orig_end = a.snd_nxt;
            for i in [1, 3, 5, 7, 8, 9] {
                b.input(50, &seg_a(&flight[i])).unwrap(); assert!(b.ack_pending && b.ack_deadline.is_none());
                let ack = packet(&mut b, 50); if i <= 5 { a.input(50, &seg_b(&ack)).unwrap(); }
            }
            assert!(a.congestion.in_recovery() && (a.flight(), a.congestion.cwnd()) == (40, 32));
            if to_exit {
                assert_eq!(tx(&mut a, 60).p, &data[..4]); let dl = a.rto_deadline.unwrap();
                ack_una(&mut a, 61, 128); assert_eq!(a.rto_deadline, Some(dl));
                a.timeout(dl - 1).unwrap(); assert!(a.congestion.in_recovery()); no_tx(&mut a, dl - 1);
                a.timeout(dl).unwrap(); assert!(!a.congestion.in_recovery() && a.congestion.cwnd() == 4);
                small_tx(&mut a, dl, 19); assert!(a.retx_pending); let s2 = tx(&mut a, dl);
                assert_eq!((s2.seq(), &s2.p[..], a.snd_nxt, a.rto_deadline), (base.0, &data[..4], orig_end, Some(dl + a.rto())));
                continue;
            }
            for (idx, now) in [(0u32, 60u64), (2, 80), (4, 100), (6, 120)] {
                small_noop(&mut a, now, 19, |a| (a.snd_nxt, a.rto_deadline, a.retx_pending, a.now));
                let s1 = del_p(&mut a, &mut b, now);
                assert_eq!((s1.seq(), &s1.p[..], a.rto_deadline), (s_u(base, idx * 4), &data[idx as usize * 4..idx as usize * 4 + 4], Some(now + a.rto())));
                if idx == 2 || idx == 4 { assert!(a.flight() >= a.congestion.cwnd()); no_tx(&mut a, now); }
                if idx == 6 && fresh != 0 {
                    if lim_w { ack_una(&mut a, now, 18); assert_eq!(a.snd_wnd, 18); no_tx(&mut a, now); ack_una(&mut a, now, 20); assert_eq!(a.snd_wnd, 20); }
                    let dl = a.rto_deadline; small_noop(&mut a, now, 19, |a| (a.snd_nxt, a.rto_deadline));
                    let sf = tx(&mut a, now); assert_eq!((sf.seq(), &sf.p[..], a.rto_deadline), (orig_end.0, &data[40..40 + fresh], dl));
                }
                assert!(b.ack_pending && b.ack_deadline.is_none());
                let ack_b = deliver(&mut b, &mut a, now + 1); let cov = if idx == 6 { 40 } else { idx * 4 + 8 };
                assert_eq!((seg_b(&ack_b).header.acknowledgment, a.acknowledged()), (s_u(base, cov), 1 + cov as u64));
                if idx != 6 {
                    assert_eq!((a.flight(), a.congestion.cwnd(), a.congestion.in_recovery(), a.rto_deadline), (40 - cov, 32 - cov + (idx / 2 + 1) * 4, true, Some(now + 1 + a.rto())));
                    let dl = a.rto_deadline; ack_u_off(&mut a, now + 2, u32::MAX, 128); assert_eq!(a.rto_deadline, dl);
                }
            }
            assert!(!a.congestion.in_recovery() && (a.flight(), a.congestion.cwnd()) == (fresh as u32, 8));
            let dl = a.rto_deadline; ack_una(&mut a, 125, 128); assert_eq!(a.rto_deadline, dl);
            let pkts = drain_pkts(&mut a, 130);
            for (k, p) in pkts.iter().enumerate() { let off = 40 + fresh + k * 4; assert_eq!((p.seq(), &p.p[..]), (s_u(base, off as u32), &data[off..off + 4])); }
            assert_eq!((pkts.len(), a.flight()), (if fresh == 4 { 1 } else { 2 }, 8));
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc5681#section-2
//= type=test
//= reason=Exercises Reno and NewReno active fast recovery after window update, duplex data ACK, OOO data ACK, and NewReno partial ACK; verifies duplicate ACKs never re-arm Limited Transmit or send data beyond SND.UNA + min(cwnd, rwnd).
//# At any given time, a TCP MUST NOT send
//# data with a sequence number higher than the sum of the highest
//# acknowledged sequence number and the minimum of cwnd and rwnd.

//= https://www.rfc-editor.org/rfc/rfc5681#section-3
//= type=test
//= reason=Verifies active Reno and NewReno fast recovery never transmits data when flight >= cwnd after post-reset duplicate ACKs (no +2*SMSS Limited Transmit overshoot).
//# In some situations, it may be
//# beneficial for a TCP sender to be more conservative than the
//# algorithms allow; however, a TCP MUST NOT be more aggressive than the
//# following algorithms allow (that is, MUST NOT send data when the
//# value of cwnd computed by the following algorithms would not allow
//# the data to be sent).

//= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
//= type=test
//= reason=Verifies Limited Transmit applies only outside fast recovery; 1st/2nd duplicate ACKs after window update, duplex/OOO ACK, or NewReno partial ACK during active fast recovery never arm limited_pending or send beyond cwnd.
//# On the first and second duplicate ACKs received at a sender, a
//# TCP SHOULD send a segment of previously unsent data per [RFC3042]
//# provided that the receiver's advertised window allows, the total
//# FlightSize would remain less than or equal to cwnd plus 2*SMSS,
//# and that new data is available for transmission.

//= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
//= type=test
//= reason=Verifies Step 5 emits 1*SMSS of unsent data only once Step 4 cwnd inflation and rwnd allow (flight < min(cwnd, rwnd)) and emits nothing while flight >= cwnd or flight >= rwnd even after counter resets.
//# When previously unsent data is available and the new value of
//# cwnd and the receiver's advertised window allow, a TCP SHOULD
//# send 1*SMSS bytes of previously unsent data.

//= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
//= type=test
//= reason=Verifies non-SACK NewReno follows RFC 5681 section 3.2 Step 4/5 without re-arming Limited Transmit across window updates, duplex/OOO ACKs, and partial ACKs during active fast recovery.
//# The procedures specified in Section 3.2 of [RFC5681] are followed,
//# with the modifications listed below.

//= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
//= type=test
//= reason=Verifies NewReno stays in fast recovery across partial ACKs and handles subsequent duplicate ACKs strictly via Step 4 cwnd += SMSS without re-arming Limited Transmit or overshooting cwnd.
//# Do not exit the fast
//# recovery procedure (i.e., if any duplicate ACKs subsequently
//# arrive, execute step 4 of Section 3.2 of [RFC5681]).

//= https://www.rfc-editor.org/rfc/rfc6582#section-6
//= type=test
//= reason=Verifies active fast recovery relies on separate Congestion::in_fast_recovery() flag rather than duplicate_acks across window updates, duplex/OOO ACKs, and partial ACKs.
//# An implementation may want to use a separate flag to record whether
//# or not it is presently in the fast recovery procedure.

//= https://www.rfc-editor.org/rfc/rfc6582#section-6
//= type=test
//= reason=Injects window updates, duplex data ACKs, OOO ACKs, and partial ACKs (which reset duplicate_acks = 0) during active Reno and NewReno fast recovery and verifies subsequent duplicate ACKs never re-arm Limited Transmit or re-enter fast retransmit.
//# The use of
//# the value of the duplicate acknowledgment counter for this purpose is
//# not reliable, because it can be reset upon window updates and out-of-
//# order acknowledgments.
#[test]
fn fast_recovery_post_reset_dupacks_never_rearm_limited_transmit_or_overshoot_cwnd() {
    for iss in [100u32, u32::MAX - 24] {
        for alg in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
            for reset_kind in [0u8, 1, 2] {
                let (mut a, _) = primed_pair(
                    ConnectionConfig {
                        initial_window: InitialWindow::Iw10,
                        recovery_algorithm: alg,
                        sack: false,
                        rack: false,
                        prr: false,
                        ecn: false,
                        nagle: false,
                        ..config(128, 4)
                    },
                    iss,
                );
                ack_una(&mut a, 35, 128);
                let base = a.snd_una;
                let data: Vec<u8> = (0..80u8).collect();
                a.write(&data).unwrap();
                let _ = tx_n(&mut a, 40, 10);
                assert_eq!((a.flight(), a.congestion.cwnd()), (40, 40));
                no_tx(&mut a, 40);
                // Enter fast recovery via 3 consecutive dupACKs without sending LT segments.
                for d in 1..=3 {
                    ack_a(&mut a, 50 + d, base, 128);
                }
                assert!(a.congestion.in_fast_recovery() && a.retx_pending && !a.limited_pending);
                assert_eq!((a.congestion.ssthresh(), a.congestion.cwnd()), (20, 32));
                let retx = tx(&mut a, 55);
                assert_eq!((retx.seq(), &retx.p[..], a.flight()), (base.0, &data[..4], 40));
                no_tx(&mut a, 55);

                // Inject an intervening non-duplicate ACK, which leaves duplicate_acks = 3.
                let rcv_nxt = a.receive.next();
                let cur_wnd = match reset_kind {
                    0 => {
                        // Window update (128 -> 124).
                        ack_a(&mut a, 60, base, 124);
                        124u16
                    }
                    1 => {
                        // Duplex in-order data ACK.
                        inject(&mut a, 60, rcv_nxt, base, ACK, 128, b"d");
                        128u16
                    }
                    _ => {
                        // Out-of-order data ACK (draining immediate pure ACK reply).
                        inject(&mut a, 60, s_add(rcv_nxt, 4), base, ACK, 128, b"o");
                        let reply = tx(&mut a, 60);
                        assert!(reply.p.is_empty());
                        128u16
                    }
                };
                assert!(a.congestion.in_fast_recovery());
                assert_eq!((a.duplicate_acks, a.limited_pending, a.congestion.cwnd()), (3, false, 32));
                no_tx(&mut a, 60);

                // 1st dupACK after it: cwnd 32 -> 36, flight == 40 > cwnd -> MUST NOT send.
                ack_a(&mut a, 65, base, cur_wnd);
                assert_eq!(
                    (a.congestion.in_fast_recovery(), a.duplicate_acks, a.limited_pending, a.limited_sent, a.congestion.cwnd()),
                    (true, 3, false, 0, 36)
                );
                no_tx(&mut a, 65);

                // 2nd dupACK after it: cwnd 36 -> 40, flight == 40 == cwnd -> MUST NOT send.
                ack_a(&mut a, 66, base, cur_wnd);
                assert_eq!(
                    (a.congestion.in_fast_recovery(), a.duplicate_acks, a.limited_pending, a.limited_sent, a.congestion.cwnd()),
                    (true, 3, false, 0, 40)
                );
                no_tx(&mut a, 66);

                // 3rd dupACK after it: cwnd 40 -> 44, flight == 40 < cwnd -> exactly 1*SMSS allowed,
                // no second ssthresh cut, no re-entry retx, no Limited Transmit accounting.
                ack_a(&mut a, 67, base, cur_wnd);
                assert_eq!(
                    (a.congestion.in_fast_recovery(), a.congestion.ssthresh(), a.retx_pending, a.duplicate_acks, a.limited_pending, a.congestion.cwnd()),
                    (true, 20, false, 3, false, 44)
                );
                let fresh = tx(&mut a, 67);
                assert_eq!((fresh.seq(), &fresh.p[..], a.flight(), a.limited_sent), (s_u(base, 40), &data[40..44], 44, 0));
                no_tx(&mut a, 67);

                // Shrink rwnd to 44 (another window update), then another dupACK inflates cwnd to 48 > rwnd:
                // flight == 44 == min(cwnd, rwnd) -> MUST NOT overshoot rwnd either.
                let wl_seq = a.wl1;
                inject(&mut a, 68, wl_seq, base, ACK, 44, b"");
                inject(&mut a, 69, wl_seq, base, ACK, 44, b"");
                assert_eq!((a.congestion.cwnd(), a.snd_wnd, a.limited_pending), (48, 44, false));
                no_tx(&mut a, 69);
            }
        }

        // NewReno partial ACK resets duplicate_acks = 0 during active fast recovery:
        // subsequent 1st, 2nd, and 3rd dupACKs must stay in fast recovery and obey Step 4/5 strictly.
        let (mut a, _) = primed_pair(
            ConnectionConfig {
                initial_window: InitialWindow::Iw10,
                recovery_algorithm: RecoveryAlgorithm::NewReno,
                sack: false,
                rack: false,
                prr: false,
                ecn: false,
                nagle: false,
                ..config(128, 4)
            },
            iss,
        );
        ack_una(&mut a, 35, 128);
        let base = a.snd_una;
        let data: Vec<u8> = (0..80u8).collect();
        a.write(&data).unwrap();
        let _ = tx_n(&mut a, 40, 10);
        for d in 1..=3 {
            ack_a(&mut a, 50 + d, base, 128);
        }
        let r0 = tx(&mut a, 55);
        assert_eq!(r0.seq(), base.0);
        // Partial ACK advances 8 bytes: flight 40 -> 32, cwnd 32 - 8 + 4 = 28 (< flight 32).
        ack_off(&mut a, 60, base, 8, 128);
        assert!(a.congestion.in_fast_recovery() && a.retx_pending);
        assert_eq!((a.flight(), a.congestion.cwnd(), a.duplicate_acks, a.limited_pending), (32, 28, 0, false));
        let r1 = tx(&mut a, 60);
        assert_eq!((r1.seq(), &r1.p[..]), (s_u(base, 8), &data[8..12]));
        no_tx(&mut a, 60);

        // 1st dupACK after partial ACK: cwnd 28 -> 32 == flight -> MUST NOT re-arm LT or send.
        ack_off(&mut a, 65, base, 8, 128);
        assert_eq!(
            (a.congestion.in_fast_recovery(), a.duplicate_acks, a.limited_pending, a.limited_sent, a.congestion.cwnd()),
            (true, 0, false, 0, 32)
        );
        no_tx(&mut a, 65);

        // 2nd dupACK after partial ACK: cwnd 32 -> 36 > flight 32 -> sends exactly 1*SMSS [40..44), then stops.
        ack_off(&mut a, 66, base, 8, 128);
        assert_eq!((a.duplicate_acks, a.limited_pending, a.congestion.cwnd()), (0, false, 36));
        let f1 = tx(&mut a, 66);
        assert_eq!((f1.seq(), &f1.p[..], a.flight(), a.limited_sent), (s_u(base, 40), &data[40..44], 36, 0));
        no_tx(&mut a, 66);

        // 3rd dupACK after partial ACK: cwnd 36 -> 40, ssthresh stays 20, sends exactly 1*SMSS [44..48), then stops.
        ack_off(&mut a, 67, base, 8, 128);
        assert_eq!(
            (a.congestion.in_fast_recovery(), a.congestion.ssthresh(), a.retx_pending, a.duplicate_acks, a.limited_pending, a.congestion.cwnd()),
            (true, 20, false, 0, false, 40)
        );
        let f2 = tx(&mut a, 67);
        assert_eq!((f2.seq(), &f2.p[..], a.flight(), a.limited_sent), (s_u(base, 44), &data[44..48], 40, 0));
        no_tx(&mut a, 67);

        // Full ACK covering recover exits cleanly.
        ack_off(&mut a, 70, base, 40, 128);
        assert!(!a.congestion.in_fast_recovery());
    }
}

//= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
//= type=test
//= reason=Wire NewReno full-ACK Option (1) test covering both non-degenerate flight regimes above recover: SMSS < FlightSize < ssthresh - SMSS (cwnd = FlightSize + SMSS) and FlightSize + SMSS >= ssthresh (cwnd = ssthresh), across normal and wraparound ISS.
//# If this ACK acknowledges all of the data up to and including
//# recover, then the ACK acknowledges all the intermediate segments
//# sent between the original transmission of the lost segment and
//# the receipt of the third duplicate ACK.  Set cwnd to either (1)
//# min (ssthresh, max(FlightSize, SMSS) + SMSS) or (2) ssthresh,
//# where ssthresh is the value set when fast retransmit was entered,
//# and where FlightSize in (1) is the amount of data presently
//# outstanding.
#[test]
fn newreno_full_ack_wire_option1_nondegenerate_flight_regimes() {
    for iss in [100u32, u32::MAX - 24] {
        // 3 new segments above recover -> FlightSize = 12 (SMSS=4 < 12 < ssthresh-SMSS=16) -> cwnd = 16, emits 1 seg.
        // 4 new segments above recover -> FlightSize = 16 (16 + 4 == ssthresh=20) -> cwnd = 20, emits 1 seg.
        // 5 new segments above recover -> FlightSize = 20 (20 + 4 > ssthresh=20) -> cwnd = 20, emits 0 segs.
        for (extra_segs, expected_cwnd, expected_emitted) in [(3usize, 16u32, 1usize), (4, 20, 1), (5, 20, 0)] {
            let (mut a, _) = primed_pair(
                ConnectionConfig {
                    initial_window: InitialWindow::Iw10,
                    recovery_algorithm: RecoveryAlgorithm::NewReno,
                    sack: false,
                    rack: false,
                    prr: false,
                    ecn: false,
                    nagle: false,
                    ..config(128, 4)
                },
                iss,
            );
            ack_una(&mut a, 35, 128);
            let base = a.snd_una;
            let data: Vec<u8> = (0..100u8).collect();
            a.write(&data).unwrap();
            let _ = tx_n(&mut a, 40, 10);
            let recover = a.snd_nxt;
            assert_eq!((a.flight(), a.congestion.cwnd()), (40, 40));
            for d in 1..=3 {
                ack_a(&mut a, 50 + d, base, 128);
            }
            assert_eq!((a.congestion.ssthresh(), a.congestion.cwnd()), (20, 32));
            let _ = tx(&mut a, 55); // fast retransmit [0..4)
            // Inflate cwnd via 2 dupACKs to 40 (== flight), then extra_segs dupACKs sending new data above recover.
            for k in 0..(2 + extra_segs) {
                ack_a(&mut a, 60 + k as u64, base, 128);
                if k >= 2 {
                    let seg = tx(&mut a, 60 + k as u64);
                    assert_eq!(seg.seq(), s_u(recover, ((k - 2) * 4) as u32));
                }
                no_tx(&mut a, 60 + k as u64);
            }
            assert_eq!(a.snd_nxt, s_add(recover, (extra_segs * 4) as u32));
            // Full ACK covering recover leaves exactly extra_segs * 4 bytes in flight.
            ack_a(&mut a, 80, recover, 128);
            assert_eq!(
                (a.congestion.in_fast_recovery(), a.flight(), a.congestion.ssthresh(), a.congestion.cwnd()),
                (false, (extra_segs * 4) as u32, 20, expected_cwnd)
            );
            let emitted = drain_pkts(&mut a, 81);
            assert_eq!((emitted.len(), a.flight()), (expected_emitted, expected_cwnd));
            no_tx(&mut a, 81);
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
//= type=test
//= reason=Actual ten-segment loss trace with lost duplicate ACKs yields literal32-36+4=0, not an MSS floor. Partial hole repair ignores fresh-data credit; lost repair RTO restores one-MSS progress. Controller signed-expression vectors cover positive remainder and negative saturation. newreno_partial_zero_full_ece_restarts_after_ecn_pause covers zero/full-ECE liveness with an explicitly scoped RFC3168 SHOULD departure.
//# Deflate the congestion window by the amount of new data acknowledged by the Cumulative
//# Acknowledgment field. If the partial ACK acknowledges at least one SMSS of new data, then add
//# back SMSS bytes to the congestion window.
fn newreno_nearly_full_partial_ack_zero_window_progress() {
    for iss in [100, u32::MAX - 20] {
        for dups in [3, 8] {
            let (mut a, mut b) = primed_pair(ConnectionConfig { initial_window: InitialWindow::Iw10, ..config(128, 4) }, iss);
            a.write(&[0x55; 40]).unwrap(); let flight = tx_n(&mut a, 40, 10);
            for (c, bytes) in flight[1..9].iter().enumerate() {
                b.input(50, &seg_a(bytes)).unwrap(); let ack = packet(&mut b, 50);
                if c < dups { a.input(50, &seg_b(&ack)).unwrap(); }
            }
            let cwnd = a.congestion.cwnd(); assert_eq!((a.flight(), cwnd), (40, if dups == 3 { 32 } else { 52 }));
            deliver(&mut a, &mut b, 60); deliver(&mut b, &mut a, 61);
            assert_eq!((a.acknowledged(), a.flight(), a.congestion.in_recovery(), a.congestion.cwnd()), (37, 4, true, if dups == 3 { 0 } else { 20 }));
            if dups == 3 {
                assert_eq!((cwnd as i64 - 36 + 4, &tx(&mut a, 62).p[..], a.congestion.cwnd()), (0, &[0x55; 4][..], 0));
                no_tx(&mut a, 63); let d = fire_rto(&mut a); assert!(!a.congestion.in_recovery() && a.congestion.cwnd() == 4);
                deliver(&mut a, &mut b, d); b.timeout(d + 200_000).unwrap(); deliver(&mut b, &mut a, d + 200_000); assert_eq!(a.flight(), 0);
            } else {
                assert_eq!(seg_a(&deliver(&mut a, &mut b, 62)).payload, &[0x55; 4]);
                b.timeout(200_062).unwrap(); deliver(&mut b, &mut a, 200_062); assert!(!a.congestion.in_recovery());
            }
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//= reason=Passive and simultaneous-open SYN-ACK RTO, wrap and failed output; first data exactly now+3s, fresh unambiguous data sample releases guard and next output arms now+1.1s, the sample's 100 ms included. Active role separately covered by tlp_small_rto_floor_preserves_initial_and_syn_timeout_guard.
//# (5.7) If the timer expires awaiting the ACK of a SYN segment and the TCP
//# implementation is using an RTO less than 3 seconds, the RTO MUST be
//# re-initialized to 3 seconds when data transmission begins (i.e., after the
//# three-way handshake completes).
fn synack_timeout_roles_first_data_and_fresh_sample_guard() {
    for sim in [false, true] {
        for iss in [100, u32::MAX] {
            let (mut a, _) = opening_for_close(config(64, 8), iss, sim);
            assert_eq!(tx(&mut a, 20).flags() & (SYN | ACK), SYN | ACK);
            let dl = 1_000_020; assert_eq!(a.rto_deadline, Some(dl));
            a.timeout(dl - 1).unwrap(); no_tx(&mut a, dl - 1); a.timeout(dl).unwrap();
            small_noop(&mut a, dl, 19, |a| (a.snd_nxt, a.rto_deadline, a.syn_pending, a.now));
            packet(&mut a, dl); assert!(!a.syn_delivered && (a.rto(), a.rto_deadline) == (2_000_000, Some(3_000_020)));
            ack_a(&mut a, dl + 10, s_add(Seq(iss), 1), 64); assert_eq!((a.state(), a.syn_timed_out, a.rto()), (State::Established, true, 3_000_000));
            assert_eq!((&send_w(&mut a, dl + 20, b"abcdefgh").p[..], a.rto_deadline), (&b"abcdefgh"[..], Some(dl + 3_000_020)));
            ack_nxt(&mut a, dl + 100_020, 64); assert_eq!((a.syn_timed_out, a.rto(), a.rto_deadline), (false, 1_100_000, None));
            send_w(&mut a, dl + 100_030, b"fresh"); assert_eq!(a.rto_deadline, Some(dl + 1_200_030));
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.4
//= type=test
//= reason=Passive and simultaneous CLOSE before/after SYN-ACK, transactional output, wrap, and separate SYN/FIN ACK boundaries.
//# If no SENDs have been issued and there is no pending data to send, then form a
//# FIN segment and send it, and enter FIN-WAIT-1 state; otherwise, queue for
//# processing after entering ESTABLISHED state.
fn syn_received_close_commits_early_fin_without_completing_handshake() {
    for sim in [false, true] {
        for synack_sent in [false, true] {
            for iss in [100, u32::MAX - 1, u32::MAX] {
                for both in [false, true] {
                    let (mut a, _) = opening_for_close(config(64, 8), iss, sim);
                    if synack_sent { packet(&mut a, 20); }
                    a.shutdown().unwrap(); assert!(!a.handshake_complete() && a.state() == State::SynReceived);
                    if !synack_sent {
                        small_noop(&mut a, 20, 19, |a| (a.now, a.snd_nxt, a.syn_pending, a.rto_deadline));
                        let sa = tx(&mut a, 20); assert!(sa.p.is_empty() && (sa.flags() & (SYN | ACK | FIN), sa.seq()) == (SYN | ACK, iss));
                    }
                    small_noop(&mut a, 30, 19, |a| (a.now, a.snd_nxt, a.state, a.fin_sequence, a.rto_deadline, a.sample));
                    let fin = tx(&mut a, 30);
                    assert!(fin.p.is_empty() && !a.handshake_complete() && !a.synchronized() && !a.events_pending() && (fin.flags() & (SYN | ACK | FIN), fin.seq(), a.state(), a.snd_nxt, a.read(&mut [0; 1])) == (ACK | FIN, iss.wrapping_add(1), State::FinWait1, Seq(iss.wrapping_add(2)), Err(Error::WouldBlock)));
                    no_tx(&mut a, 31);
                    for (t, bad) in [(32, iss), (33, iss.wrapping_add(3))] { inject(&mut a, t, Seq(901), Seq(bad), ACK, 64, b"bad"); assert!(!a.handshake_complete()); packet(&mut a, t); }
                    inject(&mut a, 40, Seq(901), Seq(iss.wrapping_add(if both { 2 } else { 1 })), ACK, 64, b"");
                    let ev = a.take_events();
                    assert!(a.handshake_complete() && a.synchronized() && ev.connected && !ev.writable && ev.acknowledged.is_none() && (a.state(), a.acknowledged()) == (if both { State::FinWait2 } else { State::FinWait1 }, 0));
                    if !both { inject(&mut a, 50, Seq(901), Seq(iss.wrapping_add(2)), ACK, 64, b""); assert!(a.state() == State::FinWait2 && !a.take_events().connected); }
                    a.abort(); assert!(a.reset_pending() && a.handshake_complete()); packet(&mut a, 60); assert!(!a.reset_pending());
                }
            }
        }
    }
}

#[test]
fn early_fin_handshake_lifecycle_matrix() {
    for iss in [100, u32::MAX] {
        for sim in [false, true] {
            for ack_fin in [false, true] {
                let (mut a, _) = opening_for_close(config(64, 8), iss, sim);
                a.shutdown().unwrap(); packet(&mut a, 20); packet(&mut a, 30); assert!(!a.handshake_complete());
                inject(&mut a, 40, Seq(901), Seq(iss.wrapping_add(if ack_fin { 2 } else { 1 })), ACK | FIN, 64, b"reply");
                let ev = a.take_events();
                assert!(a.handshake_complete() && ev.connected && ev.half_closed && (a.acknowledged(), a.state()) == (0, if ack_fin { State::TimeWait } else { State::Closing }));
                read_eq(&mut a, b"reply"); assert_eq!(a.read(&mut [0; 8]), Ok(0));
                let ack = tx(&mut a, 41); assert_eq!((ack.flags() & (ACK | SYN | FIN), ack.seq(), ack.ack()), (ACK, iss.wrapping_add(2), 907));
                if !ack_fin { inject(&mut a, 50, Seq(907), Seq(iss.wrapping_add(2)), ACK, 64, b""); assert!(a.state() == State::TimeWait && !a.take_events().connected); }
                assert!(a.time_wait_valid(50));
            }
        }
    }
    for sim in [false, true] {
        for mode in 0..3 {
            let (mut a, _) = opening_for_close(config(64, 8), 100, sim);
            match mode {
                0 => assert_eq!(a.write(b"queued"), Ok(6)),
                1 => { assert_eq!(a.write(b"discard"), Ok(7)); a.snd_wnd = 0; assert_eq!(a.flush(), Ok(7)); }
                _ => assert_eq!(a.write(b""), Ok(0)),
            }
            assert!(a.send_issued); a.shutdown().unwrap(); assert!(tx(&mut a, 20).p.is_empty()); no_tx(&mut a, 30); assert_eq!(a.state(), State::SynReceived);
            inject(&mut a, 40, Seq(901), Seq(101), ACK, 64, b""); let fin = tx(&mut a, 50);
            assert_eq!((&fin.p[..], fin.flags() & FIN, fin.seq(), a.fin_sequence), (if mode == 0 { &b"queued"[..] } else { &b""[..] }, FIN, 101, Some(Seq(if mode == 0 { 107 } else { 101 }))));
        }
        let mut cfg = config(64, 8); cfg.user_timeout_us = 1_000_000;
        let (mut a, syn_b) = opening_for_close(cfg, u32::MAX, sim);
        a.set_application_timeout(Some(200_000_000)).unwrap(); a.shutdown().unwrap(); packet(&mut a, 20); packet(&mut a, 30);
        assert_eq!((a.user_deadline(), a.application_deadline()), (Some(a.progress_at + 180_000_000), Some(a.application_progress_at + 200_000_000)));
        for dup in [true, false] {
            let now = if dup { a.input(40, &seg_b(&syn_b)).unwrap(); 40 } else { fire_rto(&mut a) };
            assert!(a.syn_pending && !a.handshake_complete()); small_noop(&mut a, now, 19, |a| (a.now, a.snd_nxt, a.syn_pending, a.rto_deadline));
            let sa = tx(&mut a, now); assert!(sa.p.is_empty() && a.rto_deadline.is_some() && (sa.flags() & (SYN | ACK | FIN), sa.seq(), a.snd_nxt, a.state()) == (SYN | ACK, u32::MAX, Seq(1), State::FinWait1));
        }
        let now = a.now + 10; inject(&mut a, now, Seq(901), Seq(0), ACK, 64, b"");
        assert!(a.handshake_complete() && a.syn_delivered && a.syn_timed_out && (a.state(), a.acknowledged(), a.rto(), a.rto_deadline, a.user_deadline()) == (State::FinWait1, 0, 3_000_000, Some(now + 3_000_000), Some(now + 1_000_000)));
        a.user_timeout_us = 300_000_000; let end = fire_rto(&mut a); assert!(!a.syn_pending);
        let fin = tx(&mut a, end); assert!(fin.p.is_empty() && (fin.flags() & (SYN | ACK | FIN), fin.seq()) == (ACK | FIN, 0));
        inject(&mut a, end + 10, Seq(901), Seq(1), ACK, 64, b""); assert_eq!(a.state(), State::FinWait2);

        let cfg = ConnectionConfig { timestamps: true, sack: true, ..config(131072, 1460) };
        let mut peer = Connection::active(reverse(tuple()), cfg.clone(), 900, 0).unwrap(); let syn_b = packet(&mut peer, 0); let syn = seg_b(&syn_b);
        let mut a = if sim { let mut a = Connection::active(tuple(), cfg, 100, 0).unwrap(); deliver(&mut a, &mut peer, 0); a.input(10, &syn).unwrap(); a } else { Connection::passive(tuple(), cfg, 100, 10, &syn).unwrap() };
        a.shutdown().unwrap(); let (sa, fin) = (tx(&mut a, 20), tx(&mut a, 30));
        assert!(fin.o.timestamps.is_some() && fin.o.window_scale.is_none() && !fin.o.sack_permitted && a.scaling && a.timestamps && a.sack_receive && a.sack_send && (a.snd_wnd, a.peer_scale) == (65535, 2));
        a.input(40, &syn).unwrap(); let r = tx(&mut a, 40);
        assert_eq!((r.flags() & (SYN | ACK | FIN), r.o.window_scale, r.o.timestamps, r.o.sack_permitted, r.h.window), (SYN | ACK, sa.o.window_scale, sa.o.timestamps, true, sa.h.window));
        inject(&mut a, 50, Seq(901), Seq(101), ACK, 1, b"bad"); assert!(!a.handshake_complete());
        raw_in(&mut a, 60, hdr_b(901, 101, ACK, 1), &[1, 1, 8, 10, 255, 255, 255, 255, 0, 0, 0, 0], b"bad");
        assert!(!a.handshake_complete() && (a.snd_wnd, a.readable_bytes()) == (65535, 0)); packet(&mut a, 60);
        if !sim { in_pkt(&mut peer, 10_000, &sa); }
        let comp = deliver(&mut peer, &mut a, 10_010);
        assert!(a.take_events().connected && (seg_b(&comp).header.flags & SYN != 0, a.handshake_complete(), a.state(), a.snd_una, a.acknowledged(), a.snd_wnd, a.peer_scale) == (sim, true, State::FinWait1, Seq(101), 0, if sim { 65535 } else { 131072 }, 2));
        raw_in(&mut a, 11_000, hdr_b(901, 102, ACK, 10), &[1, 1, 8, 10, 0, 0, 0, 11, 0, 0, 0, 0], b"x");
        assert!(!a.take_events().connected && (a.state(), a.snd_wnd, a.read(&mut [0; 1])) == (State::FinWait2, 40, Ok(1)));

        let (m, mut buf) = (ip(reverse(tuple())), [0; 64]);
        let sz = wire::encode(m, Header { urgent_pointer: 4, ..hdr_b(900, 0, SYN | PSH | URG, 64) }, &[], b"abc", &mut buf).unwrap();
        let syn = wire::parse(m, &buf[..sz]).unwrap();
        let mut a = if sim { let mut a = Connection::active(tuple(), config(64, 8), 100, 0).unwrap(); packet(&mut a, 0); a.input(10, &syn).unwrap(); a } else { Connection::passive(tuple(), config(64, 8), 100, 10, &syn).unwrap() };
        a.shutdown().unwrap(); packet(&mut a, 20); packet(&mut a, 30);
        assert_eq!((a.state(), a.readable_bytes(), a.urgent_remaining(), a.read(&mut [0; 3]), a.events_pending()), (State::FinWait1, 0, 0, Err(Error::WouldBlock), false));
        inject(&mut a, 40, Seq(904), Seq(101), ACK, 64, b""); let ev = a.take_events();
        assert!(a.handshake_complete() && a.state() == State::FinWait1 && ev.connected && ev.readable && ev.pushed && (ev.urgent, a.urgent_remaining(), a.read(&mut [0; 3])) == (Some(3), 3, Ok(3)));

        let (mut a, _) = opening_for_close(config(64, 8), 100, sim); a.shutdown().unwrap(); packet(&mut a, 20); packet(&mut a, 30);
        inject(&mut a, 40, Seq(902), Seq(102), RST | ACK, 64, b"bad");
        assert_eq!((a.state(), a.handshake_complete(), tx(&mut a, 40).flags() & (RST | SYN | FIN | ACK)), (State::FinWait1, false, ACK));
        inject(&mut a, 50, Seq(901), Seq(102), RST | ACK, 64, b"bad");
        assert_eq!((a.close_reason(), a.handshake_complete(), a.reset_pending(), a.next_deadline(), a.take_events().closed), (Some(CloseReason::Reset), false, false, None, if sim { Some(CloseReason::Reset) } else { None }));

        let (mut a, _) = opening_for_close(config(64, 8), 100, sim); a.snd_wnd = 0; a.shutdown().unwrap();
        assert_eq!(tx(&mut a, 20).flags() & (SYN | ACK | FIN), SYN | ACK); no_tx(&mut a, 30); assert_eq!(a.state(), State::SynReceived);
        inject(&mut a, 40, Seq(901), Seq(101), ACK, 0, b""); assert!(a.handshake_complete() && a.state() == State::Established && a.persist_deadline.is_some()); no_tx(&mut a, 50);
        inject(&mut a, 60, Seq(901), Seq(101), ACK, 64, b""); let fin = tx(&mut a, 70);
        assert_eq!((fin.flags() & (SYN | ACK | FIN), fin.seq(), a.state()), (ACK | FIN, 101, State::FinWait1));
    }
    let (_, syn_b) = opening_for_close(config(64, 8), 100, false);
    let mut a = Connection::active(tuple(), config(64, 8), 100, 0).unwrap(); a.write(b"prior").unwrap(); packet(&mut a, 0);
    a.input(10, &seg_b(&syn_b)).unwrap(); a.snd_wnd = 0; assert_eq!(a.flush(), Ok(5)); a.snd_wnd = 64; a.shutdown().unwrap();
    packet(&mut a, 20); no_tx(&mut a, 30); assert_eq!(a.state(), State::SynReceived);
    inject(&mut a, 40, Seq(901), Seq(101), ACK, 64, b""); packet(&mut a, 50); assert_eq!(a.state(), State::FinWait1);
    let (mut a, _) = opening_for_close(config(64, 8), 100, false);
    a.with_local_tx(|a, pool| a.send.write(pool, &[0; 64])); assert!((a.write(b"failed"), a.send_issued) == (Err(Error::WouldBlock), false));
    a.snd_wnd = 0; a.flush().unwrap(); a.snd_wnd = 64; a.shutdown().unwrap();
    assert!((a.write(b"late"), a.send_issued) == (Err(Error::InvalidState), false));
    packet(&mut a, 20); packet(&mut a, 30); assert_eq!(a.state(), State::FinWait1);
    let (mut a, _) = opening_for_close(config(64, 8), 100, false); a.shutdown().unwrap(); packet(&mut a, 20); packet(&mut a, 30);
    a.timeout(a.user_deadline().unwrap()).unwrap();
    assert_eq!((a.close_reason(), a.handshake_complete(), a.next_deadline(), a.reset_pending()), (Some(CloseReason::TimedOut), false, None, false));
}

#[test]
fn send_state_matrix_preserves_queue_on_rejection() {
    for state in [State::Closed, State::SynSent, State::SynReceived, State::Established, State::FinWait1, State::FinWait2, State::CloseWait, State::Closing, State::LastAck, State::TimeWait] {
        let (mut a, _) = pair(config(4, 4), 100); a.state = state;
        let before = (a.send.len(), a.snd_una, a.snd_nxt, a.acknowledged());
        if matches!(state, State::SynSent | State::SynReceived | State::Established | State::CloseWait) {
            assert_eq!((a.write(b"abc"), a.write(b"de"), a.write(b"f")), (Ok(3), Ok(1), Err(Error::WouldBlock)));
            let mut q = [0; 4]; assert_eq!((a.send.copy(a.local_tx.as_ref().unwrap().arena(), 0, &mut q), &q, a.snd_una, a.snd_nxt, a.acknowledged()), (4, b"abcd", before.1, before.2, before.3));
        } else { assert_eq!((a.write(b"late"), a.send.len(), a.snd_una, a.snd_nxt, a.acknowledged()), (Err(Error::InvalidState), before.0, before.1, before.2, before.3)); }
        assert_eq!(a.state(), state);
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.4
//= type=test
//= reason=Unpushed writes flush before FIN; read half remains available.
//# Close also implies push function.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.3
//= type=test
//= reason=CLOSE-WAIT drains accepted bytes then returns EOF (0), the nonblocking API equivalent of closing notification.
//# Since the remote side has already sent FIN, RECEIVEs must be satisfied by data already
//# on hand, but not yet delivered to the user. If no text is awaiting delivery, the RECEIVE
//# will get an "error: connection closing" response. Otherwise, any remaining data can be
//# used to satisfy the RECEIVE.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8
//= type=test
//# The CLOSE user call implies a push function (see Section 3.9.1), as
//# does the FIN control flag in an incoming segment.
#[test]
fn shutdown_pushes_unpushed_fifo_and_close_wait_drains_before_eof() {
    let (mut a, mut b) = pair(config(64, 4), u32::MAX - 2); a.set_nagle(false);
    a.write_with_push(b"abc", false).unwrap(); a.write_with_push(b"def", false).unwrap(); a.shutdown().unwrap();
    let s1 = del_p(&mut a, &mut b, 40); assert_eq!((&s1.p[..], s1.flags() & FIN), (&b"abcd"[..], 0));
    let s2 = del_p(&mut a, &mut b, 50); assert!(b.take_events().half_closed && (&s2.p[..], s2.flags() & FIN != 0, b.state()) == (&b"ef"[..], true, State::CloseWait));
    for exp in [b"ab", b"cd", b"ef"] { read_eq(&mut b, exp); }
    assert_eq!((b.read(&mut [0; 2]), b.write(b"reply")), (Ok(0), Ok(5)));
    deliver(&mut b, &mut a, 60); read_eq(&mut a, b"repl");
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//= reason=Focused edge test covers duplicate-prefix and out-of-window suffix trimming, wrap and zero-window rejection.
//# If a segment's contents straddle the boundary between old and new, only the new parts
//# are processed.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//= reason=Rejected input leaves receive state unchanged and replies with current ACK; invalid RST is silent.
//# If an incoming segment is not acceptable, an acknowledgment should be sent in reply
//# (unless the RST bit is set, if so drop the segment and return):
//# <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK> o After sending the acknowledgment, drop the
//# unacceptable segment and return.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
//= type=test
//= reason=Output ACK field is the receive frontier; established reply flags and sequence are explicitly checked.
//# If the ACK control bit is set, this field contains the value of the next sequence number
//# the sender of the segment is expecting to receive. Once a connection is established,
//# this is always sent.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
//= type=test
//= reason=Ordinary shared acceptability check follows PAWS; outside-window old-data D-SACK path reports evidence without admitting text or metadata.
//# R2)  If the segment is outside the window, reject it (normal TCP
//# processing).

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10
//= type=test
//# When a segment overlaps other already received segments, we
//# reconstruct the segment to contain just the new data and adjust the
//# header fields to be consistent.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# In the following it is assumed that the segment is the
//# idealized segment that begins at RCV.NXT and does not exceed
//# the window.  One could tailor actual segments to fit this
//# assumption by trimming off any portions that lie outside the
//# window (including SYN and FIN) and only processing further
//# if the segment then begins at RCV.NXT.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# Send an acknowledgment of the form:
//#
//# <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8
//= type=test
//# Note that,
//# once in the ESTABLISHED state, all segments must carry current
//# acknowledgment information.
#[test]
fn receive_acceptability_edges_trim_duplicates_and_wrap() {
    for next in [Seq(901), Seq(u32::MAX - 1)] {
        for (off, pay, fl, used, rdb, reply) in [(u32::MAX - 1, &b"xxAB"[..], ACK, 2, 2, true), (30, &b"WXYZ"[..], ACK, 2, 0, true), (32, &b"bad"[..], ACK, 0, 0, true), (u32::MAX - 3, &b"old"[..], ACK, 0, 0, true), (32, &b"bad"[..], RST | ACK, 0, 0, false)] {
            let (mut a, _) = pair(config(32, 8), 100); a.receive.reset_start(next).unwrap(); a.advertised_edge = s_add(next, 32);
            let ack = a.snd_una; inject(&mut a, 40, s_add(next, off), ack, fl, 32, pay);
            assert_eq!((a.state(), a.receive_used, a.readable_bytes(), a.receive.next()), (State::Established, used, rdb, s_add(next, rdb as u32)));
            let pkts = drain_pkts(&mut a, 40); assert_eq!(pkts.len(), usize::from(reply));
            if let Some(s) = pkts.first() { assert_eq!((s.flags(), s.seq(), s.ack(), s.p.is_empty()), (ACK, a.snd_nxt.0, a.receive.next().0, true)); }
            if rdb != 0 { read_eq(&mut a, b"AB"); }
        }
        for (off, pay, reply) in [(0, &b""[..], false), (1, &b""[..], true), (0, &b"bad"[..], true)] {
            let (mut a, _) = pair(config(32, 8), 100); a.receive.reset_start(next).unwrap(); a.advertised_edge = next;
            let ack = a.snd_una; inject(&mut a, 40, s_add(next, off), ack, ACK, 32, pay);
            assert_eq!((a.receive.next(), a.receive_used, a.ack_pending, a.state()), (next, 0, reply, State::Established));
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
//= type=test
//= reason=Both initial-window policies, active and passive handshakes: accept_ack suppresses congestion growth for SYN ACK; test compares unchanged active/passive cwnd after handshake. No claim about IW formula correctness.
//# As specified in [RFC3390], the SYN/ACK and the acknowledgment of the SYN/ACK MUST NOT
//# increase the size of the congestion window.
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
//= type=test
//= reason=set_mss scales cwnd by new/old MSS on a decrease; negotiated/path/timestamp vectors assert exact byte ratio. No claim that discovery itself is supplied by TCP.
//# When initial congestion windows of more than one segment are implemented along with Path
//# MTU Discovery [RFC1191], and the MSS being used is found to be too large, the congestion
//# window cwnd SHOULD be reduced to prevent large bursts of smaller segments.
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
//= type=test
//= reason=set_mss scales cwnd by new/old MSS on a decrease; negotiated/path/timestamp vectors assert exact byte ratio. No claim that discovery itself is supplied by TCP.
//# Specifically, cwnd SHOULD be reduced by the ratio of the old segment size to the new
//# segment size.
//= https://www.rfc-editor.org/rfc/rfc6928#section-12
//= type=test
//= reason=No monitoring-backed default deployment is claimed: InitialWindow default and ConnectionConfig default select Rfc5681, and test explicitly asserts this. Iw10 is only explicit opt-in; deployment monitoring remains owed by the enabling actor outside this implementation audit; bounded cache/fallback is implemented.
//# An increased initial window MUST NOT be turned on by default on systems without such
//# monitoring capabilities.
//= https://www.rfc-editor.org/rfc/rfc6928#section-2
//= type=test
//= reason=IW10 is optional and InitialWindow::default is Rfc5681; config default assertion confirms opt-in. This permission does not discharge IW10 fallback/monitoring obligations. Default RFC5681 arithmetic is covered by default_initial_window_piecewise_boundaries and initial_window_uses_negotiated_effective_mss.
//# This increase is optional: a TCP MAY start with an initial window that is smaller than
//# 10 segments.
//= https://www.rfc-editor.org/rfc/rfc6928#section-2
//= type=test
//= reason=Explicit InitialWindow::Iw10 computes min(10*MSS,max(2*MSS,14600)) with conservative integer cap. Tests assert representative small/normal/jumbo/overflow vectors, negotiated MSS/path/options and initial handshake value. Default RFC5681 arithmetic is covered separately by default_initial_window_piecewise_boundaries and initial_window_uses_negotiated_effective_mss.
//# min (10*MSS, max (2*MSS, 14600)) (1)
//= https://www.rfc-editor.org/rfc/rfc6928#section-2
//= type=test
//= reason=IW10 first data-flight bound and handshake no-growth: negotiation test checks cwnd after active/passive handshake; idle/data-RTO trace emits exactly ten MSS before blocking. IW10 first-retry relaxation and bounded loss fallback are covered separately; no deployment monitoring claim.
//# This change applies to the initial window of the connection in the first round-trip time
//# (RTT) of data transmission during or following the TCP three-way handshake. Neither the
//# SYN/ACK nor its ACK in the three-way handshake should increase the initial window size.
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
//= type=test
//= reason=Negotiated MSS, timestamp overhead and path limits select the piecewise default window; actual first-flight output is bounded, including failed encoding.
//# IW, the initial value of cwnd, MUST be set using the following guidelines as an upper bound.
//= https://www.rfc-editor.org/rfc/rfc6928#section-1
//= type=test
//= reason=Settable Rfc5681/Iw10 selection with default-disabled IW10; deployment monitoring/application interactions remain enabling-actor obligations explicitly excluded from this implementation audit, not satisfied. No evidence for IW>10 is claimed.
//# We recommend that all TCP implementations have a settable TCP IW parameter, as long as there is a reasonable effort to monitor for possible interactions with other Internet applications and services as described in Section 12. Furthermore, Section 10 details why 10 segments may be an appropriate value, and while that value may continue to rise in the future, this document does not include any supporting evidence for values of IW larger than 10.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.4
//= type=test
//# In all cases, sending data is also subject to
//# the limitation imposed by the slow start algorithm [8].

//= https://www.rfc-editor.org/rfc/rfc5681#section-2
//= type=test
//= reason=Verifies SMSS derivation from peer RMSS, local/path MTU payload limits, TCP timestamp option deduction, and lower_mss scaling.
//# SENDER MAXIMUM SEGMENT SIZE (SMSS): The SMSS is the size of the
//# largest segment that the sender can transmit.  This value can be
//# based on the maximum transmission unit of the network, the path
//# MTU discovery [RFC1191, RFC4821] algorithm, RMSS (see next item),
//# or other factors.  The size does not include the TCP/IP headers
//# and options.

//= https://www.rfc-editor.org/rfc/rfc9406#section-3
//= type=test
//= reason=Verifies SMSS derivation from peer RMSS, local/path MTU payload limits, TCP timestamp option deduction, and lower_mss scaling feeding HyStart++ L*SMSS caps.
//# SENDER MAXIMUM SEGMENT SIZE (SMSS): The size of the largest segment
//# that the sender can transmit. This value can be based on the maximum
//# transmission unit of the network, the Path MTU Discovery algorithm
//# [RFC1191] [RFC4821], RMSS (see next item), or other factors. The size
//# does not include the TCP/IP headers and options.
#[test]
fn initial_window_uses_negotiated_effective_mss() {
    assert_eq!(ConnectionConfig::default().initial_window, InitialWindow::Rfc5681);
    for policy in [InitialWindow::Rfc5681, InitialWindow::Iw10] {
        for (cfg_m, peer_m, ts, plim, eff, def_iw, iw10) in [
            (1_000, 1_000, false, 65_515, 1_000, 4_000, 10_000), (1_460, 1_460, false, 65_515, 1_460, 4_380, 14_600),
            (3_000, 3_000, false, 65_515, 3_000, 6_000, 14_600), (8_000, 8_000, false, 65_515, 8_000, 16_000, 16_000),
            (3_000, 1_000, false, 65_515, 1_000, 4_000, 10_000), (3_000, 1_460, false, 65_515, 1_460, 4_380, 14_600),
            (1_000, 3_000, false, 65_515, 1_000, 4_000, 10_000), (1_095, 1_095, false, 65_515, 1_095, 4_380, 10_950),
            (1_096, 1_096, false, 65_515, 1_096, 3_288, 10_960), (2_190, 2_190, false, 65_515, 2_190, 6_570, 14_600),
            (2_191, 2_191, false, 65_515, 2_191, 4_382, 14_600), (3_000, 1_460, true, 65_515, 1_448, 4_344, 14_480),
            (3_000, 3_000, true, 1_032, 1_000, 4_000, 10_000),
        ] {
            let mut a = Connection::active(tuple(), ConnectionConfig { initial_window: policy, nagle: false, timestamps: ts, send_ip_payload_limit: plim, ..config(65_536, cfg_m) }, 100, 0).unwrap();
            let syn_b = packet(&mut a, 0);
            let mut b = Connection::passive(reverse(tuple()), ConnectionConfig { initial_window: policy, timestamps: ts, ..config(65_536, peer_m) }, 900, 10, &seg_a(&syn_b)).unwrap();
            let p_iw = b.congestion.cwnd(); deliver(&mut b, &mut a, 20); deliver(&mut a, &mut b, 30);
            assert_eq!((a.mss, a.congestion.cwnd(), b.congestion.cwnd(), a.initial_window()), (eff, if policy == InitialWindow::Iw10 { iw10 } else { def_iw }, p_iw, a.congestion.cwnd()));
            a.write(&vec![7; 2 * a.initial_window() as usize]).unwrap(); small_tx(&mut a, 40, 19);
            let pkts = drain_pkts(&mut a, 40); let sent: usize = pkts.iter().map(|p| { assert!(p.len() <= eff); p.len() }).sum();
            assert!(sent <= a.initial_window() as usize && sent / eff == a.initial_window() as usize / eff && (policy != InitialWindow::Rfc5681 || sent == a.initial_window() as usize));
            let (before, low) = (a.congestion.cwnd(), eff / 2); a.lower_mss(low as u16 + if ts { 12 } else { 0 }).unwrap();
            assert_eq!((a.mss, a.congestion.cwnd()), (low, (before as u64 * low as u64 / eff as u64) as u32));
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
//= type=test
//= reason=Default RFC5681 SYN/SYNACK timeout reduces to one effective MSS. Opt-in IW10 preserves IW after one committed SYN retry and reduces only after more than one; failed output does not count. This is an inference policy, not proof of physical loss.
//# Further, if the SYN or SYN/ACK is lost, the initial window used by a sender after a
//# correctly transmitted SYN MUST be one segment consisting of at most SMSS bytes.
//= https://www.rfc-editor.org/rfc/rfc6928#section-2
//= type=test
//= reason=IW10 retains its initial window after a first potentially spurious SYN timeout; only successfully encoded retransmissions count. More than one committed SYN/SYNACK retry reduces to one MSS; failed output and both endpoint roles tested. This is conservative inference, not physical loss proof.
//# For this reason, it is RECOMMENDED that implementations refrain from resetting the initial window to 1 segment, unless there have been more than one SYN or SYN/ACK retransmissions or true loss detection has been made.
fn initial_window_syn_loss_and_output_retries_remain_conservative() {
    for policy in [InitialWindow::Rfc5681, InitialWindow::Iw10] {
        for lose_sa in [false, true] {
            for retries in [1, 2] {
                let cfg = ConnectionConfig { initial_window: policy, ..config(65_536, 3_000) };
                let mut a = Connection::active(tuple(), cfg.clone(), 100, 0).unwrap();
                small_noop(&mut a, 0, 19, |a| (a.congestion.cwnd(), a.rto_deadline));
                let syn_b = packet(&mut a, 0);
                let mut b = Connection::passive(reverse(tuple()), ConnectionConfig { mss: 1_000, ..cfg }, 900, 10, &seg_a(&syn_b)).unwrap();
                if lose_sa { packet(&mut b, 10); }
                let s = if lose_sa { &mut b } else { &mut a }; let (mut now, mut rb) = (0, Vec::new());
                for r in 1..=retries {
                    now = fire_rto(s); small_noop(s, now, 19, |s| s.syn_retransmissions); rb = packet(s, now);
                    assert_eq!((s.syn_retransmissions, s.congestion.cwnd()), (r, if policy == InitialWindow::Iw10 && r == 1 { s.initial_window() } else { s.mss as u32 }));
                }
                if lose_sa { a.input(now + 10, &seg_b(&rb)).unwrap(); } else { deliver(&mut b, &mut a, now + 10); }
                deliver(&mut a, &mut b, now + 20);
                let (sel, red) = (if policy == InitialWindow::Iw10 { 10_000 } else { 4_000 }, policy == InitialWindow::Rfc5681 || retries > 1);
                assert_eq!((a.congestion.cwnd(), b.congestion.cwnd()), (if !lose_sa && red { 1_000 } else { sel }, if lose_sa && red { 1_000 } else { sel }));
            }
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
//= type=test
//= reason=Both Reno/NewReno and default/IW10 retain a one-effective-MSS loss window. Helper verifies cwnd reset and ACK-driven transition; IW10 wire test asserts exactly one retransmission and no second output.
//# Furthermore, upon a timeout (as specified in [RFC2988]) cwnd MUST be set to no more than
//# the loss window, LW, which equals 1 full-sized segment (regardless of the value of IW).
//= https://www.rfc-editor.org/rfc/rfc6928#section-2
//= type=test
//= reason=Selected IW10 restart choice uses min(current cwnd, IW10); helper covers grown and reduced cwnd and changing MSS, and wire idle trace asserts burst limited to ten MSS. iw10_transmit_idle_restart_and_data_rto covers the last-data idle trigger despite received requests and emitted pure ACKs; this evidence is the optional window value only.
//# Optionally, a TCP MAY set the restart window to the minimum of the value used for the
//# initial window and the current value of cwnd (in other words, using a larger value for
//# the restart window should never increase the size of cwnd).
//= https://www.rfc-editor.org/rfc/rfc6928#section-2
//= type=test
//= reason=IW10 first data-flight bound and handshake no-growth: negotiation test checks cwnd after active/passive handshake; idle/data-RTO trace emits exactly ten MSS before blocking. IW10 first-retry relaxation and bounded loss fallback are covered separately; no deployment monitoring claim.
//# This change applies to the initial window of the connection in the first round-trip time
//# (RTT) of data transmission during or following the TCP three-way handshake. Neither the
//# SYN/ACK nor its ACK in the three-way handshake should increase the initial window size.
//= https://www.rfc-editor.org/rfc/rfc6928#section-2
//= type=test
//= reason=IW10 loss window remains one effective MSS; helper and wire trace assert timeout reduction, one retransmit and denied next output.
//# These changes do NOT change the loss window, which must remain 1 segment of MSS bytes
//# (to permit the lowest possible window size in the case of severe congestion).
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.1
//= type=test
//= reason=Default and IW10 restart after idle despite a received request and emitted pure ACK; failed output preserves cwnd and successful data stays within RW.
//# Therefore, a TCP SHOULD set cwnd to no more than RW before beginning transmission
//# if the TCP has not sent data in an interval exceeding the retransmission timeout.
fn iw10_transmit_idle_restart_and_data_rto() {
    for (policy, mss) in [(InitialWindow::Rfc5681, 1_000), (InitialWindow::Rfc5681, 1_460), (InitialWindow::Iw10, 1_000), (InitialWindow::Iw10, 1_460)] {
        let (mut a, mut b) = pair(ConnectionConfig { initial_window: policy, nagle: false, ..config(65_536, mss) }, 100);
        let iw = a.initial_window(); a.write(&vec![1; mss as usize]).unwrap();
        deliver(&mut a, &mut b, 40); b.immediate_ack(); deliver(&mut b, &mut a, 50); assert!(a.congestion.cwnd() > iw);
        let (now, grown) = (50 + a.rto(), a.congestion.cwnd());
        b.write(&[9]).unwrap(); deliver(&mut b, &mut a, now); a.immediate_ack();
        assert!(tx(&mut a, now).p.is_empty() && (a.last_sent, a.congestion.cwnd()) == (40, grown));
        a.write(&vec![2; 2 * iw as usize]).unwrap(); small_noop(&mut a, now, 19, |a| a.congestion.cwnd());
        let sent: usize = drain_pkts(&mut a, now).iter().map(Pkt::len).sum(); assert_eq!((sent, a.congestion.cwnd()), (iw as usize, iw));
        let dl = fire_rto(&mut a); assert_eq!((a.congestion.cwnd(), tx(&mut a, dl).len(), a.congestion.cwnd()), (mss as u32, mss as usize, mss as u32));
        no_tx(&mut a, dl);
    }
}

fn inject(to: &mut Connection, now: Instant, seq: Seq, ack: Seq, flags: u8, window: u16, payload: &[u8]) {
    let (m, mut b) = (ip(reverse(to.tuple())), vec![0; 20 + payload.len()]);
    let n = wire::encode(m, Header { source_port: to.tuple.remote.port(), destination_port: to.tuple.local.port(), sequence: seq.0, acknowledgment: ack.0, flags, ae: false, window, urgent_pointer: 0 }, &[], payload, &mut b).unwrap();
    to.input(now, &wire::parse(m, &b[..n]).unwrap()).unwrap();
}

#[allow(clippy::too_many_arguments)]
fn inject_sack(to: &mut Connection, now: Instant, seq: Seq, ack: Seq, flags: u8, window: u16, payload: &[u8], blocks: &[(u32, u32)]) {
    let mut opts = vec![];
    if to.timestamps { opts.extend_from_slice(&[1, 1, 8, 10]); opts.extend_from_slice(&((now / 1_000) as u32).to_be_bytes()); opts.extend_from_slice(&to.ts_recent.to_be_bytes()); }
    if !blocks.is_empty() { opts.extend_from_slice(&[1, 1, 5, (2 + 8 * blocks.len()) as u8]); for &(l, r) in blocks { opts.extend_from_slice(&l.to_be_bytes()); opts.extend_from_slice(&r.to_be_bytes()); } }
    raw_in(to, now, Header { source_port: to.tuple.remote.port(), destination_port: to.tuple.local.port(), sequence: seq.0, acknowledgment: ack.0, flags, ae: false, window, urgent_pointer: 0 }, &opts, payload);
}

fn rack_flight(iss: u32) -> Connection {
    let cfg = ConnectionConfig { sack: true, rack: true, prr: true, initial_window: InitialWindow::Iw10, ..config(65_536, 1000) };
    let (mut a, _) = pair_cfg(cfg.clone(), cfg, iss, 0, 100_000);
    send_n(&mut a, 100_000, 0x55, 10_000, 10); assert_eq!(a.transport_info().unacked, 10); a
}

//= https://www.rfc-editor.org/rfc/rfc2883#section-5
//= type=test
//= reason=Verifies reordered ACKs (packet_ack < snd_una) classify blocks[0] strictly against the cumulative ACK carried in the same packet across normal and wraparound sequence numbers.
//# In order for the sender to check that the first (D)SACK block of an
//# acknowledgement in fact acknowledges duplicate data, the sender
//# should compare the sequence space in the first SACK block to the
//# cumulative ACK which is carried IN THE SAME PACKET.

//= https://www.rfc-editor.org/rfc/rfc2883#section-5
//= type=test
//= reason=Verifies reordered ACK packet_ack=3000 with live snd_una=4000 does not misclassify ordinary (3100,3900) or straddling (3500,4500) SACK blocks as D-SACK while correctly detecting contained and below-packet-ACK D-SACK across wrap.
//# An implementation MUST NOT compare the
//# sequence space in the SACK block to the TCP state variable snd.una
//# (which carries the total cumulative ACK), as this may result in the
//# wrong conclusion if ACK packets are reordered.
#[test]
fn reordered_ack_sack_dsack_security_overflow_and_default() {
    for iss in [0, u32::MAX - 4999] {
        for rack in [false, true] {
            let mut a = rack_flight(iss); a.config.rack = rack;
            rack_sack(&mut a, 200_000, 4000, &[(7000, 8000)]); assert!(a.prr.is_none());
            if rack { a.timeout(225_000).unwrap(); assert!(a.prr.is_some()); }
            let (del_b, base) = (a.prr.map_or(0, |p| p.counters().1), s_add(a.iss, 1));
            let snap = |a: &Connection| ((a.snd_una, a.send_base, a.send.len(), a.snd_nxt), (a.snd_wnd, a.wl1, a.wl2, a.max_snd_wnd), a.rto_deadline);
            let before = snap(&a);
            inject_sack(&mut a, 226_000, Seq(901), s_add(base, 3000), ACK | ECE, 1, &[], &[(s_u(base, 5000), s_u(base, 7000))]);
            assert!(a.ecn_feedback() && (snap(&a), a.congestion.ssthresh()) == (before, 3000) && a.scoreboard.ranges() == [(s_add(base, 5000), s_add(base, 8000))]);
            let (prr, rec) = (a.prr.unwrap(), a.sack_recovery.unwrap());
            assert!(prr.counters().1 == del_b + 2 && prr.credit() > 0 && rec.pipe == a.recovery_pipe(rec.high_rxt));
            small_noop(&mut a, 226_000, 20, |a| (a.prr.unwrap().counters(), a.prr.unwrap().credit(), a.sack_recovery.unwrap().high_rxt));
            rack_sack(&mut a, 227_000, 3000, &[(5000, 7000)]);
            assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit(), a.rack.ack_sample), (prr.counters(), prr.credit(), None));
            let (_, bytes) = prr_packet(&mut a, 227_000); assert!(bytes > 0 && bytes <= a.mss && a.prr.unwrap().counters().2 == 1);
            let comm = a.prr.unwrap(); rack_sack(&mut a, 228_000, 3000, &[(5000, 7000)]);
            assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit()), (comm.counters(), comm.credit()));
            rack_sack(&mut a, 229_000, 8000, &[]);
            assert_eq!((a.prr.unwrap().counters().1, a.scoreboard.ranges().is_empty(), a.send.len()), (del_b + 3, true, 2000));
        }
        let mut a = rack_flight(iss); a.config.rack = false; rack_sack(&mut a, 200_000, 4000, &[]);
        let (st, ad, base) = ((a.snd_una, a.send_base, a.send.len()), a.rack.adaptation(), s_add(a.iss, 1));
        rack_sack(&mut a, 201_000, 3000, &[(3100, 3900)]); assert_eq!((a.rack.adaptation(), a.scoreboard.ranges().is_empty(), a.rack.ack_sample), (ad, true, None));
        rack_sack(&mut a, 202_000, 3000, &[(3500, 4500)]); assert_eq!((a.scoreboard.ranges(), a.rack.adaptation()), (&[(s_add(base, 4000), s_add(base, 4500))][..], ad));
        rack_sack(&mut a, 203_000, 3000, &[(3200, 3300), (3100, 3900)]); assert_eq!((a.rack.adaptation().0, a.rack.ack_sample, (a.snd_una, a.send_base, a.send.len())), (ad.0 + 1, None, st));
        let mut b = rack_flight(iss); b.config.rack = false; rack_sack(&mut b, 200_000, 4000, &[]);
        let ad = b.rack.adaptation(); rack_sack(&mut b, 201_000, 3000, &[(2000, 2500)]);
        assert_eq!((b.rack.adaptation().0, b.scoreboard.ranges().is_empty(), b.rack.ack_sample, (b.snd_una, b.send_base, b.send.len())), (ad.0 + 1, true, None, st));

        let mut a = rack_flight(iss); a.config.rack = false; rack_sack(&mut a, 200_000, 4000, &[]);
        let (base, st) = (s_add(a.iss, 1), (a.snd_una, a.send_base, a.send.len(), a.snd_wnd));
        for (i, blk) in [(5000, 5000), (7000, 5000), (5000, 10_001), (5000 + (1 << 31), 7000), (2000, 5000)].into_iter().enumerate() {
            rack_sack(&mut a, 201_000 + i as u64, 3000, &[blk]); assert!(a.scoreboard.ranges().is_empty() && a.prr.is_none() && a.rack.ack_sample.is_none());
        }
        let seq = a.receive.next();
        for (i, ack) in [s_add(a.snd_nxt, 1), s_add(a.snd_una, 0u32.wrapping_sub(a.max_snd_wnd + 1))].into_iter().enumerate() {
            inject_sack(&mut a, 202_000 + i as u64, seq, ack, ACK | ECE, 1, &[], &[(s_u(base, 5000), s_u(base, 7000))]);
            assert!(a.scoreboard.ranges().is_empty() && a.prr.is_none());
        }
        assert_eq!((a.snd_una, a.send_base, a.send.len(), a.snd_wnd), st);
        a.sack_fallback = Some(a.data_high()); rack_sack(&mut a, 203_000, 3000, &[(5000, 7000)]);
        assert!(a.scoreboard.ranges().is_empty() && a.prr.is_none() && a.sack_fallback == Some(a.data_high()));

        let mut a = rack_flight(iss); a.config.rack = false;
        rack_sack(&mut a, 200_000, 4000, &[(7000, 8000)]); rack_sack(&mut a, 201_000, 3000, &[(5000, 7000)]); assert!(a.prr.is_some());
        let st = (a.snd_una, a.send_base, a.send.len(), a.snd_nxt);
        a.scoreboard = Scoreboard::with_capacity(2).unwrap(); rack_sack(&mut a, 202_000, 3000, &[(5000, 5001), (7000, 7001)]);
        assert!(a.scoreboard.ranges().is_empty() && a.prr.is_none() && a.sack_recovery.is_none() && (a.sack_fallback, (a.snd_una, a.send_base, a.send.len(), a.snd_nxt)) == (Some(a.data_high()), st));
        rack_sack(&mut a, 203_000, 3000, &[(5000, 7000)]); assert!(a.scoreboard.ranges().is_empty() && a.prr.is_none());

        let (mut a, _) = pair(config(16_384, 1000), iss); assert!(!a.sack_receive && !a.config.sack);
        send_n(&mut a, 100_000, 0x55, 4000, 4); rack_sack(&mut a, 200_000, 1000, &[]);
        let st = (a.snd_una, a.send_base, a.send.len(), a.snd_wnd, a.congestion.cwnd());
        rack_sack(&mut a, 201_000, 0, &[(2000, 4000)]);
        assert!((a.snd_una, a.send_base, a.send.len(), a.snd_wnd, a.congestion.cwnd()) == st && a.scoreboard.ranges().is_empty() && a.sack_recovery.is_none() && a.prr.is_none() && a.duplicate_acks == 0);
    }
}

fn strict_ack(a: &mut Connection, now: u64, ack: u32, blocks: &[(u32, u32)]) {
    let (una, unsacked, before, old_pipe, sackd, old_th) = (a.snd_una, oracle_unsacked_packets(a), a.prr, a.rack.pipe(), a.flight() - a.scoreboard.unsacked_bytes(a.snd_una, a.data_high()), a.congestion.ssthresh());
    rack_sack(a, now, ack, blocks);
    if let Some(p) = a.prr {
        let (fs, del, out) = p.counters();
        let new_sackd = a.flight() - a.scoreboard.unsacked_bytes(a.snd_una, a.data_high());
        let bytes = i64::from(a.snd_una.distance_from(una)) + i64::from(new_sackd) - i64::from(sackd); assert!(bytes >= 0);
        let (delta, new_ep) = (unsacked - oracle_unsacked_packets(a), before.is_none() || a.congestion.ssthresh() != old_th);
        let (bd, bo) = if new_ep { (0, 0) } else { let (_, d, o) = before.unwrap().counters(); (d, o) };
        assert_eq!((del, out, fs), (bd + u64::from(delta), bo, if new_ep { unsacked } else { before.unwrap().counters().0 }));
        let (bp, pipe, tgt) = (a.sack_recovery.unwrap().pipe, a.prr_in_flight(), a.congestion.ssthresh().div_ceil(a.mss as u32));
        if delta == 0 { assert_eq!(p.credit(), before.map_or(0, |p| p.credit())); } else {
            let safe = a.snd_una != una && !a.retx_pending && bp >= old_pipe.saturating_sub(bytes as u32);
            let mut exp = if pipe > tgt { (del * u64::from(tgt)).div_ceil(u64::from(fs)).saturating_sub(out) } else { del.saturating_sub(out).max(u64::from(delta)).saturating_add(u64::from(safe)).min(u64::from(tgt - pipe)) };
            if out == 0 && exp == 0 { exp = 1; }
            assert_eq!((u64::from(p.credit()), a.congestion.cwnd()), (exp, (pipe + p.credit()) * a.mss as u32));
        }
    }
}
fn oracle_unsacked_packets(a: &Connection) -> u32 { let c = a.rack.diagnostic_packet_counts(); c.unacked - c.sacked }

#[test]
//= https://www.rfc-editor.org/rfc/rfc9937#section-5
//= type=test
//= reason=PRR uses the ssthresh target; strict_ack covers loss and cubic_ecn_prr covers eligible ECN and SafeACK credit. Optional ECN PRR is omitted/cancelled if the post-MSS logical target differs from ssthresh, preserving direct CUBIC below the threshold floor.
//# PRR MAY be used in conjunction with any congestion control algorithm
//# that intends to make a multiplicative decrease in its sending rate
//# over approximately the time scale of one round-trip time, as long as
//# the current volume of in-flight data is limited by a congestion
//# window (cwnd) and the target volume of in-flight data during that
//# reduction is a fixed value given by ssthresh.
//= https://www.rfc-editor.org/rfc/rfc9937#section-6.1
//= type=test
//= reason=include_entry_delivery is called only for ACK-driven new episodes; later ACKs leave the denominator fixed. A new congestion response completes and replaces the old episode, not a mutation of its denominator.
//# Upon entering fast
//# recovery, PRR initializes RecoverFS, and RecoverFS remains constant
//# during a given fast recovery episode.
fn rfc9937_entry_excludes_prior_sack_and_includes_current_cumulative_and_sack() {
    for iss in [0, u32::MAX - 4999] {
        let mut a = rack_flight(iss); a.config.rack = false;
        strict_ack(&mut a, 200_000, 0, &[(8000, 9000)]); assert!(a.prr.is_none());
        strict_ack(&mut a, 201_000, 1000, &[(4000, 10_000)]); assert_eq!(a.prr.unwrap().counters(), (9, 6, 0));
        strict_ack(&mut a, 202_000, 2000, &[(4000, 10_000)]); assert_eq!(a.prr.unwrap().counters(), (9, 7, 0));
        strict_ack(&mut a, 203_000, 10_000, &[]); assert!(a.prr.is_none() && a.congestion.cwnd() == a.congestion.ssthresh());
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
//= type=test
//= reason=Current entry ACK is processed; ending ACK clears PRR without running its per-ACK steps, before ordinary output. No deferred causative ACK replay; timer/default trace asserts that separately.
//# On every ACK starting or during fast recovery, excluding the ACK that
//# concludes a PRR episode, PRR executes the following steps.
//= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
//= type=test
//= reason=strict_ack independently checks per-ACK byte window and credit; shrinking nonzero rwnd clips committed output without consuming unsent credit. Normal supported TCP window range is bounded by MAX_WINDOW.
//# cwnd = inflight + SndCnt
//= https://www.rfc-editor.org/rfc/rfc9937#section-6.3
//= type=test
//= reason=Committed active-PRR payload increments out by actual bytes; timer-entry reservations charge accepted fragments and discard unused admission after the repair. Failed encoding changes neither. Strict mode cancels PRR before persist; legacy probe bypass is excluded.
//# On any data transmission or retransmission, PRR executes the
//# following:
//#
//#    prr_out += (data sent)
//= https://www.rfc-editor.org/rfc/rfc9937#section-6.4
//= type=test
//= reason=Ending ACK sets cwnd to episode target even with short output or window stall; no-SACK completion independently asserts target and unchanged episode counters.
//# On the completion of a PRR episode, PRR executes the following:
//#
//#    cwnd = ssthresh
fn rfc9937_safe_ack_short_output_window_stall_and_ending_ack() {
    for iss in [0, u32::MAX - 4999] {
        let mut a = rack_flight(iss); a.write(&[0x66; 10_000]).unwrap();
        strict_ack(&mut a, 200_000, 0, &[(7000, 10_000)]); assert_eq!(a.prr.unwrap().credit(), 3); prr_packet(&mut a, 200_000);
        strict_ack(&mut a, 201_000, 1000, &[(7000, 10_000)]); assert_eq!((a.prr.unwrap().credit(), a.congestion.cwnd()), (4, 4000));
        ack_una(&mut a, 202_000, 250); let before = a.prr.unwrap(); small_noop(&mut a, 202_000, 20, |a| a.prr.unwrap().counters());
        a.send_ip_payload_limit = 270; let mut sm = [0; 270]; let sz = a.transmit(202_000, &mut sm).unwrap().unwrap();
        assert_eq!((seg_a(&sm[..sz]).payload.len(), a.prr.unwrap().counters(), a.prr.unwrap().credit()), (250, (10, 4, 2), before.credit() - 1));
        strict_ack(&mut a, 203_000, 10_000, &[]); assert!(a.prr.is_none() && a.congestion.cwnd() == 5000);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
//= type=test
//= reason=Nonzero delivery only; failure consumes nothing, successful short output prevents another floor. This test injects the equation state then exercises real transactional output; timer entry has a separate bounded first-repair contract.
//# if (prr_out is 0 AND SndCnt is 0) {
//#    // Force a fast retransmit upon entering recovery
//#    SndCnt = SMSS
//# }
fn rfc9937_forced_credit_failed_and_short_output_does_not_force_again() {
    let mut a = rack_flight(0); strict_ack(&mut a, 200_000, 0, &[(7000, 8000)]);
    a.timeout(225_000).unwrap(); a.prr.as_mut().unwrap().acknowledge(1, 5, 5, false);
    let before = a.prr.unwrap(); assert_eq!(before.credit(), 1); small_tx(&mut a, 225_000, 20);
    strict_ack(&mut a, 226_000, 0, &[(7000, 8000)]); assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit()), (before.counters(), 1));
    a.send_ip_payload_limit = 270; let mut sm = [0; 270]; let sz = a.transmit(226_000, &mut sm).unwrap().unwrap();
    assert_eq!((seg_a(&sm[..sz]).payload.len(), a.prr.unwrap().credit(), a.prr.unwrap().counters().2), (250, 0, 1));
    a.prr.as_mut().unwrap().acknowledge(1, 6, 2, false); assert_eq!(a.prr.unwrap().credit(), 0);
}

#[test]
fn rfc9937_no_sack_wire_delivery_cap_zero_ack_and_completion() {
    for iss in [0, u32::MAX - 4999] {
        for zw in [false, true] {
            let cfg = ConnectionConfig { prr: true, initial_window: InitialWindow::Iw10, ..config(65_536, 1000) };
            let (mut a, mut b) = pair_cfg(cfg.clone(), cfg, iss, 0, 100_000);
            a.write(&[0x55; 1000]).unwrap(); deliver(&mut a, &mut b, 100_001); b.immediate_ack(); deliver(&mut b, &mut a, 100_002);
            assert!(!a.sack_receive && !a.sack_send); send_n(&mut a, 100_003, 0x55, 10_000, 10);
            let (base, w) = (a.snd_una, (a.snd_wnd >> a.peer_scale) as u16);
            for _ in 0..3 { ack_a(&mut a, 200_000, base, w); }
            assert!(a.sack_recovery.is_none() && a.prr.is_some() && (a.prr.unwrap().counters(), a.congestion.cwnd()) == ((10, 1, 0), (6 + a.prr.unwrap().credit()) * 1000));
            small_noop(&mut a, 200_000, 20, |a| a.prr.unwrap().counters());
            a.send_ip_payload_limit = 270; let mut sm = [0; 270]; let sz = a.transmit(200_000, &mut sm).unwrap().unwrap();
            let r = seg_a(&sm[..sz]); assert_eq!((r.header.sequence, r.payload.len(), a.prr.unwrap().counters().2, a.rack.pipe(), a.prr.unwrap().credit()), (base.0, 250, 1, 9250, 0));
            a.send_ip_payload_limit = 1500; no_tx(&mut a, 200_000); let prior = a.congestion.cwnd();
            ack_off(&mut a, 200_001, base, 1000, w); assert!(prior > 6000 && (a.prr.unwrap().counters().1, a.prr.unwrap().credit(), a.congestion.cwnd()) == (2, 1, 7000));
            // Nine packets are out and one of them is the hole, so eight duplicates count: two are left from before the
            // partial ACK, and six of these twenty.
            for _ in 0..20 { ack_off(&mut a, 200_002, base, 1000, w); }
            assert_eq!(a.prr.unwrap().counters().1, 8); let (bef, cwnd) = (a.prr.unwrap(), a.congestion.cwnd());
            ack_off(&mut a, 200_003, base, 1000, w); assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit(), a.congestion.cwnd()), (bef.counters(), bef.credit(), cwnd));
            assert_eq!(a.prr.unwrap().counters(), (10, 8, 1));
            if zw {
                ack_off(&mut a, 200_004, base, 1000, 0); assert!(a.prr.is_none() && !a.congestion.in_recovery() && a.congestion.cwnd() == a.congestion.ssthresh());
                let dl = fire_rto(&mut a); assert!(a.probe_pending); small_tx(&mut a, dl, 20); assert_eq!(tx(&mut a, dl).len(), 1);
                ack_off(&mut a, dl + 1, base, 1000, w); for _ in 0..3 { ack_off(&mut a, dl + 2, base, 1000, w); }
                assert!(a.prr.is_none() && !a.congestion.in_recovery());
            } else { ack_off(&mut a, 200_004, base, 10_000, w); assert!(a.prr.is_none() && a.congestion.cwnd() == a.congestion.ssthresh()); }
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9937#section-5
//= type=test
//= reason=Opt-in prr=true/rack=true composes PRR with modified RACK loss recovery; lost-copy ACK and timer detection preserve the active episode and target. Default prr=false is not evidence of enabling PRR by default.
//# Because of the
//# performance properties of RACK-TLP, including resilience to tail
//# loss, reordering, and lost retransmissions, it is RECOMMENDED that
//# PRR is implemented together with RACK-TLP loss recovery [RFC8985].
//= https://www.rfc-editor.org/rfc/rfc9937#section-6.1
//= type=test
//= reason=Rfc9937 only: lost retransmission detection preserves initial episode counters; entry and no-SACK traces independently assert initialization on actual congestion responses.
//# At the beginning of a congestion control response episode initiated
//# by the congestion control algorithm, a data sender using PRR MUST
//# initialize the PRR state.
//= https://www.rfc-editor.org/rfc/rfc9937#section-6.4
//= type=test
//= reason=Lost-copy ACK/timer detection alone does not initiate a congestion response or end active PRR; boundary ACK traces separately assert completion and unchanged ending counters.
//# A PRR episode ends upon either completing fast recovery or before
//# initiating a new PRR episode due to a new congestion control response
//# episode.
fn rfc9937_lost_retransmission_ack_and_timer_preserve_episode() {
    for iss in [0, u32::MAX - 4999] {
        let mut a = rack_flight(iss); strict_ack(&mut a, 200_000, 0, &[(7000, 10_000)]);
        for _ in 0..3 { prr_packet(&mut a, 200_000); }
        strict_ack(&mut a, 300_000, 0, &[(1000, 2000), (7000, 10_000)]);
        assert_eq!((a.prr.unwrap().counters(), a.congestion.ssthresh()), ((10, 4, 3), 5000));
        let bef = a.prr.unwrap(); strict_ack(&mut a, 300_001, 0, &[(1000, 2000), (7000, 10_000)]);
        assert_eq!((a.prr.unwrap().counters(), a.congestion.ssthresh()), (bef.counters(), 5000));
        prr_packet(&mut a, 300_001); strict_ack(&mut a, 301_000, 0, &[(1000, 2000), (6000, 10_000)]);
        assert_eq!(prr_packet(&mut a, 301_000).0, s_u(a.iss, 3001));
        strict_ack(&mut a, 450_000, 0, &[(1000, 2000), (3000, 4000), (6000, 10_000)]);
        let (dl, bt) = (a.rack.deadline.unwrap(), a.prr.unwrap());
        assert!(a.rack.counts().retransmitted > 0 && (a.congestion.ssthresh(), a.rack.pipe()) == (5000, 1000));
        a.timeout(dl).unwrap();
        assert_eq!((a.congestion.ssthresh(), a.prr.unwrap().counters(), a.prr.unwrap().credit(), a.rack.pipe()), (5000, bt.counters(), bt.credit(), 0));
    }
}

#[test]
fn strict_prr_zero_window_cancels_epoch_before_persist_and_rearms_rto() {
    for iss in [0, u32::MAX - 4999] {
        let mut a = rack_flight(iss); strict_ack(&mut a, 200_000, 0, &[(7000, 10_000)]);
        while a.prr.unwrap().credit() != 0 { prr_packet(&mut a, 200_000); }
        let (pt, tgt, una) = (a.sack_recovery.unwrap().recovery_point, a.congestion.ssthresh(), a.snd_una);
        ack_a(&mut a, 201_000, una, 0);
        assert!(a.prr.is_none() && a.sack_recovery.is_none() && (a.sack_guard, a.congestion.cwnd(), a.rack.deadline, a.persist_deadline) == (Some(pt), tgt, None, None));
        let p = fire_rto(&mut a); small_tx(&mut a, p, 20); assert!(a.probe_pending && tx(&mut a, p).len() == 1 && a.rto_deadline.is_some() && a.persist_deadline.is_none());
        ack_a(&mut a, p + 1, una, 0); assert!(a.user_deadline().is_none());
        ack_a(&mut a, p + 2, una, 65_535); assert!(a.persist_deadline.is_none() && a.rto_deadline.is_some() && a.prr.is_none() && !a.start_sack_recovery());
        let r = fire_rto(&mut a); assert_eq!(tx(&mut a, r).len(), 1);
    }
}

#[test]
fn strict_prr_bare_dups_ecn_timer_zwp_capacity_and_traces() {
    assert!(!ConnectionConfig::default().prr);
    let mut a = rack_flight(0); (a.ecn_sent_setup, a.ecn_peer_setup, a.ecn_peer_plain) = (true, true, false); assert!(a.ecn_feedback());
    strict_ack(&mut a, 200_000, 0, &[(7000, 10_000)]);
    let (bef, tgt, cwnd, una) = (a.prr.unwrap(), a.congestion.ssthresh(), a.congestion.cwnd(), a.snd_una);
    for now in 201_000..201_004 { ack_f(&mut a, now, una, ACK | ECE, 65_535); assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit(), a.congestion.ssthresh(), a.congestion.cwnd()), (bef.counters(), bef.credit(), tgt, cwnd)); }
    prr_packet(&mut a, 201_004); strict_ack(&mut a, 201_005, 1000, &[(7000, 10_000)]); assert_eq!(a.prr.unwrap().credit(), 4);

    for iss in [0, u32::MAX - 4999] {
        let mut a = rack_flight(iss); a.config.rack = false; rack_sack(&mut a, 200_000, 1000, &[]);
        let (cwnd_before, ssthresh_before) = (a.congestion.cwnd(), a.congestion.ssthresh());
        for _ in 0..3 { rack_sack(&mut a, 201_000, 1000, &[]); }
        assert!(a.prr.is_none() && a.sack_recovery.is_none() && !a.congestion.in_recovery());
        assert_eq!((a.duplicate_acks, a.cold.loss_events.reno_recoveries, a.congestion.cwnd(), a.congestion.ssthresh()), (0, 0, cwnd_before, ssthresh_before));
        no_tx(&mut a, 201_000);
        rack_sack(&mut a, 202_000, 1000, &[(3000, 4000)]);
        rack_sack(&mut a, 202_010, 1000, &[(3000, 5000)]);
        rack_sack(&mut a, 202_020, 1000, &[(3000, 6000)]);
        assert!(a.prr.is_some() && a.sack_recovery.is_some());
        assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit(), prr_packet(&mut a, 202_020), a.prr.unwrap().counters(), a.prr.unwrap().credit()), ((7, 1, 0), 1, (s_u(a.iss, 1001), 1000), (7, 1, 1), 0));
        for _ in 0..3 { rack_sack(&mut a, 202_030, 1000, &[]); }
        assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit()), ((7, 1, 1), 0));
        no_tx(&mut a, 202_030);
        rack_sack(&mut a, 202_040, 1000, &[(3000, 6000), (7000, 8000)]);
        assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit(), prr_packet(&mut a, 202_040)), ((7, 2, 1), 1, (s_u(a.iss, 2001), 1000)));
        rack_sack(&mut a, 203_000, 10_000, &[]); assert!(a.prr.is_none() && a.congestion.cwnd() == 4500);

        let mut a = rack_flight(iss); strict_ack(&mut a, 200_000, 0, &[(7000, 8000)]); assert!(a.prr.is_none());
        a.timeout(225_000).unwrap();
        let pipe = a.rack.pipe();
        assert!(a.congestion.recovery_target() > a.congestion.cwnd() && (a.prr.unwrap().counters(), a.prr.unwrap().credit(), a.congestion.cwnd(), prr_packet(&mut a, 225_000), a.prr.unwrap().counters()) == ((9, 0, 0), 1, pipe + 1000, (iss.wrapping_add(1), 1000), (9, 0, 1)));
        no_tx(&mut a, 225_000); strict_ack(&mut a, 226_000, 0, &[(7000, 8000)]); assert_eq!(a.prr.unwrap().credit(), 0);
        strict_ack(&mut a, 227_000, 0, &[(7000, 9000)]); assert_eq!(a.prr.unwrap().counters().1, 1);
        prr_packet(&mut a, 227_000); assert_eq!(a.prr.unwrap().counters().2, 2);
        strict_ack(&mut a, 228_000, 8000, &[(8000, 9000)]); assert_eq!(a.prr.unwrap().counters().1, 8);
        fire_rto(&mut a); assert!(a.prr.is_none());
        let mut a = rack_flight(iss); a.config.rack = false; strict_ack(&mut a, 200_000, 1000, &[(4000, 10_000)]);
        assert_eq!(a.prr.unwrap().counters(), (10, 7, 0)); prr_packet(&mut a, 200_000); strict_ack(&mut a, 200_001, 1000, &[(4000, 10_000)]);

        for losses in [&[0][..], &[0, 3][..], &[0, 1][..], &[0, 1, 2][..], &[0, 1, 2, 3, 4][..]] {
            let mut finals = Vec::new();
            for reord in [false, true] {
                let mut a = rack_flight(iss); a.write(&[0x66; 20_000]).unwrap();
                let (base, mut rcv, mut pend, mut now) = (a.send_base, [false; 30_000], Vec::new(), 200_000u64);
                let (mut acts, mut vol, mut und, mut below, mut tgt) = (0, 0u64, 0u64, false, 0u32);
                for i in 0..10 { if !losses.contains(&i) { pend.push((i * 1000, (i + 1) * 1000, 0u64)); } }
                if reord { let o = pend.remove(0); pend.insert(3, o); }
                for (i, ev) in pend.iter_mut().enumerate() { ev.2 = 200_000 + i as u64 * 1000; }
                let mut idx = 0;
                while idx < pend.len() {
                    let (l, r, arr) = pend[idx]; idx += 1; now = now.max(arr); a.timeout(now).unwrap(); rcv[l..r].fill(true);
                    let ack = rcv.iter().take_while(|&&x| x).count();
                    let (mut blks, mut j) = (Vec::new(), ack);
                    while j < rcv.len() { if !rcv[j] { j += 1; continue; } let s = j; while j < rcv.len() && rcv[j] { j += 1; } blks.push((s as u32, j as u32)); }
                    assert!(blks.len() <= 4);
                    let bnd = a.sack_recovery.map_or(usize::MAX, |r| r.recovery_point.distance_from(base) as usize);
                    if ack >= bnd {
                        let del = a.scoreboard.unsacked_bytes(a.snd_una, s_add(base, bnd as u32));
                        let (fp, (_, ed, eo)) = (a.rack.pipe() - del, a.prr.unwrap().counters());
                        let rem = u64::from(tgt.saturating_sub(fp));
                        strict_ack(&mut a, now, ack as u32, &blks); assert!(a.prr.is_none() && (a.congestion.cwnd(), a.rack.pipe()) == (tgt, fp));
                        let pkts = drain_pkts(&mut a, now); let (ho, hp) = (pkts.iter().map(|p| p.len() as u64).sum::<u64>(), pkts.len() as u64);
                        assert!(ho <= rem); let d = u64::from(del) / 1000;
                        vol += d.saturating_sub(hp); und += hp.saturating_sub(d);
                        assert_eq!((vol - und, a.rack.pipe(), a.flight(), a.congestion.cwnd()), (ed + d - eo - hp, tgt, tgt, tgt));
                        finals.push((a.rack.pipe(), tgt)); break;
                    }
                    let bd = a.prr.map_or(0, |p| p.counters().1); strict_ack(&mut a, now, ack as u32, &blks);
                    if a.prr.is_some() {
                        let (ad, bo) = (a.prr.unwrap().counters().1 - bd, a.prr.unwrap().counters().2);
                        tgt = a.congestion.ssthresh(); below |= a.rack.pipe() < tgt;
                        loop {
                            let bef = a.prr.unwrap(); let att = a.transmit(now, &mut [0; 20]);
                            assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit()), (bef.counters(), bef.credit()));
                            if att == Ok(None) { break; }
                            assert_eq!(att, Err(Error::OutputTooSmall)); let s = tx(&mut a, now);
                            assert!(s.len() > 0 && s.len() <= a.mss && bef.credit() != 0 && a.prr.unwrap().counters().2 == bef.counters().2 + 1 && a.prr.unwrap().counters().2 <= a.prr.unwrap().counters().1);
                            let sent = Seq(s.seq()).distance_from(base) as usize; pend.push((sent, sent + s.len(), now + 100_000)); acts += 1;
                        }
                        let act = a.prr.unwrap().counters().2 - bo; vol += ad.saturating_sub(act); und += act.saturating_sub(ad);
                    } else {
                        for s in drain_pkts(&mut a, now) { if !s.p.is_empty() { let sent = Seq(s.seq()).distance_from(base) as usize; pend.push((sent, sent + s.len(), now + 100_000)); } }
                    }
                    assert!(now < 1_000_000);
                }
                assert!(a.prr.is_none() && acts > 0 && below && if losses.len() < 5 { vol > und } else { vol == und });
            }
            assert_eq!((finals.len(), finals[0]), (2, finals[1]));
        }
    }
    let mut a = rack_flight(0); strict_ack(&mut a, 200_000, 0, &[(3000, 10_000)]);
    for _ in 0..3 { prr_packet(&mut a, 200_000); }
    for _ in 0..256 {
        if a.prr.unwrap().credit() == 0 { a.prr.as_mut().unwrap().acknowledge(1, 0, 5, false); }
        let bef = a.prr.unwrap(); assert!(send_w(&mut a, 200_000, &[0x66]).len() == 1 && bef.credit() != 0 && bef.counters().2 < bef.counters().1 && a.rack.valid() && a.prr.unwrap().counters().2 == bef.counters().2 + 1);
    }
    assert!(a.prr.is_some());
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-9.2
//= type=test
//= reason=Strict PRR with modified RACK recovery: reordered originals, committed retransmissions and repeated copy loss exercise Rack::pipe and both credit branches. This is not literal RFC6675 Scoreboard::pipe evidence; the non-RACK ACK-driven trace covers that composition separately.
//# Therefore, the algorithm [RFC6675]
//# MUST NOT be used with RACK-TLP; instead, a modified recovery
//# algorithm that carefully addresses such a case is needed.
//= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
//= type=test
//= reason=Uses selected estimator, not raw cumulative flight, in packets as Linux's tcp_packets_in_flight: RACK's packet tally excludes lost and SACKed packets and restores committed copies; every packet here is one SMSS, so the asserted byte pipe is the packet count times 1000. RFC6675/non-SACK estimators have separate exact tests.
//# inflight = (estimated volume of in-flight data)
fn strict_prr_rack_pipe_reordered_originals_and_lost_retransmissions() {
    for iss in [0, u32::MAX - 4999] {
        let mut a = rack_flight(iss); strict_ack(&mut a, 200_000, 0, &[(7000, 8000)]); assert_eq!(a.rack.pipe(), 9000);
        a.timeout(225_000).unwrap(); assert_eq!((a.rack.pipe(), a.prr_in_flight(), a.prr.unwrap().credit()), (2000, 2, 1));
        strict_ack(&mut a, 226_000, 0, &[(3000, 4000), (7000, 8000)]); assert!(a.transport_info().reordering > 3 && a.rack.pipe() == 2000);
        prr_packet(&mut a, 226_000); assert_eq!(a.rack.pipe(), 3000);
        strict_ack(&mut a, 227_000, 0, &[(3000, 5000), (7000, 8000)]); assert_eq!(a.rack.pipe(), 3000);
        prr_packet(&mut a, 227_000); assert_eq!(a.rack.pipe(), 4000);

        let mut a = rack_flight(iss); strict_ack(&mut a, 200_000, 0, &[(7000, 10_000)]); assert_eq!(a.rack.pipe(), 0);
        for _ in 0..3 { prr_packet(&mut a, 200_000); } assert_eq!(a.rack.pipe(), 3000);
        strict_ack(&mut a, 300_000, 0, &[(1000, 2000), (7000, 10_000)]);
        assert_eq!((a.congestion.ssthresh(), a.rack.pipe(), a.prr_in_flight(), prr_packet(&mut a, 300_000).0, a.rack.pipe()), (5000, 1000, 1, s_u(a.iss, 1), 2000));
        strict_ack(&mut a, 400_000, 2000, &[(7000, 10_000)]);
        assert_eq!((a.congestion.ssthresh(), a.rack.pipe(), prr_packet(&mut a, 400_000).0, a.rack.pipe()), (5000, 0, s_u(a.iss, 2001), 1000));

        let mut a = rack_flight(iss); a.write(&[0x66; 10_000]).unwrap(); strict_ack(&mut a, 200_000, 0, &[(3000, 10_000)]);
        while a.prr.unwrap().credit() != 0 { prr_packet(&mut a, 200_000); } assert_eq!(a.rack.pipe(), 5000);
        strict_ack(&mut a, 300_000, 0, &[(1000, 2000), (3000, 10_000)]);
        assert_eq!((a.congestion.ssthresh(), a.rack.pipe(), a.prr.unwrap().counters(), a.prr.unwrap().credit(), prr_packet(&mut a, 300_000).1), (5000, 3000, (10, 8, 5), 2, 1000));
        fire_rto(&mut a); assert!(a.prr.is_none());
    }
}

//= https://www.rfc-editor.org/rfc/rfc9937#section-5
//= type=test
//= reason=Selected RFC6675 SACK, RACK and non-SACK NewReno compositions are covered separately by strict_prr_rack_pipe_reordered_originals_and_lost_retransmissions and rfc9937_no_sack_wire_delivery_cap_zero_ack_and_completion; no FACK claim.
//# Thus, PRR MAY be used in
//# conjunction with the loss detection algorithms specified or described
//# in the following documents: Reno [RFC5681], NewReno [RFC6582], SACK
//# [RFC6675], Forward Acknowledgment (FACK) [FACK], and Recent
//# Acknowledgment Tail Loss Probe (RACK-TLP) [RFC8985].

//= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
//= type=test
//= reason=rack=false, negotiated SACK and valid byte ledger: literal Scoreboard::pipe values and successful committed HighRxt are asserted for RFC 6675 selection, independently of the RACK estimator. PRR's own inflight counts packets (Linux tcp_packets_in_flight), as the strict_ack oracle checks.
//# To
//# calculate inflight, connections with SACK enabled and using [RFC6675]
//# loss detection MAY use the "pipe" algorithm as specified in
//# [RFC6675].

//= https://www.rfc-editor.org/rfc/rfc2018#section-5.1
//= type=test
//= reason=Asserts sack_recovery remains None on the 1st and 2nd out-of-order SACK ACKs and enters recovery only on the 3rd dup-ACK or 3-discontiguous-block loss evidence.
//# In particular, to
//# preserve robustness in the presence of packets reordered by the
//# network, recovery is not triggered by a single ACK reporting out-of-
//# order packets at the receiver.
#[test]
fn strict_prr_nonrack_ack_driven_entry_and_scoreboard_pipe() {
    for iss in [0, u32::MAX - 4999] {
        for (acks, del, pipe, rfs, whole) in [
            (vec![vec![(9000, 9001)], vec![(9000, 9002)], vec![(9000, 9003)]], 0, 9997, 10, Some(vec![(8000, 9003)])),
            (vec![vec![(3000, 3001), (6000, 6001), (9000, 9001)]], 0, 6997, 10, Some(vec![(2000, 3001), (6000, 6001), (9000, 9001)])),
            (vec![vec![(7000, 8000)], vec![(7000, 9000)], vec![(7000, 10_000)]], 1, 0, 8, None),
        ] {
            let mut a = rack_flight(iss); a.config.rack = false; let (base, pt) = (a.snd_una, a.data_high());
            for (i, blks) in acks.iter().enumerate() {
                assert!(a.sack_recovery.is_none()); strict_ack(&mut a, 200_000 + i as u64, 0, blks);
                if i + 1 < acks.len() { assert!(a.prr.is_none() && a.sack_recovery.is_none()); }
            }
            let (mut now, rec) = (200_000 + acks.len() as u64, a.sack_recovery.unwrap());
            assert!(rec.entry_pending && (rec.recovery_point, rec.high_rxt, rec.rescue_rxt, rec.pipe, a.recovery_pipe(base), a.congestion.ssthresh(), a.prr.unwrap().counters()) == (pt, base, None, pipe, pipe, 5000, (rfs, del, 0)));
            let (mut del, mut last) = (del, acks.last().unwrap().clone());
            if let Some(blks) = whole { assert_eq!(a.prr.unwrap().credit(), 0); no_tx(&mut a, now); assert!(a.sack_recovery.unwrap().entry_pending); strict_ack(&mut a, now, 0, &blks); (del, last, now) = (1, blks, now + 1); }
            let pipe = a.sack_recovery.unwrap().pipe; assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit()), ((rfs, del, 0), 1));
            small_noop(&mut a, now, 20, |a| { let r = a.sack_recovery.unwrap(); (r.entry_pending, r.high_rxt, r.rescue_rxt, r.pipe, a.prr.unwrap().counters(), a.prr.unwrap().credit()) });
            assert_eq!(prr_packet(&mut a, now), (base.0, 1000));
            let (comm, end) = (a.sack_recovery.unwrap(), s_add(base, 1000));
            assert!(!comm.entry_pending && (comm.high_rxt, comm.rescue_rxt, comm.recovery_point, comm.pipe, a.recovery_pipe(end), a.prr.unwrap().counters(), a.prr.unwrap().credit()) == (end, Some(end), pt, pipe + 1000, pipe + 1000, (rfs, del, 1), 0));
            no_tx(&mut a, now); strict_ack(&mut a, now + 1, 0, &last);
            assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit(), a.sack_recovery.unwrap().pipe), ((rfs, del, 1), 0, pipe + 1000));
            no_tx(&mut a, now + 1); strict_ack(&mut a, now + 2, 10_000, &[]);
            assert!(a.sack_recovery.is_none() && a.prr.is_none() && (a.snd_una, a.congestion.cwnd(), a.recovery_pipe(end)) == (pt, 5000, 0)); no_tx(&mut a, now + 2);
        }
    }
}

fn rack_sack(a: &mut Connection, now: u64, ack_offset: u32, blocks: &[(u32, u32)]) {
    let base = s_add(a.iss, 1);
    let b: Vec<_> = blocks.iter().map(|&(l, r)| (s_u(base, l), s_u(base, r))).collect();
    inject_sack(a, now, a.receive.next(), s_add(base, ack_offset), ACK, 65_535, &[], &b);
}

#[test]
fn rack_single_sack_window_and_cubic_two_rtt_pto_cap() {
    for iss in [100, u32::MAX - 4999] {
        for (segs, idx) in [(4, 3), (10, 7)] {
            let cfg = ConnectionConfig { sack: true, rack: true, prr: true, initial_window: InitialWindow::Iw10, ..config(65_536, 1000) };
            let (mut a, _) = pair_cfg(cfg.clone(), cfg, iss, 0, 100_000);
            send_n(&mut a, 100_000, 0x55, segs * 1000, segs); rack_sack(&mut a, 200_000, 0, &[(idx * 1000, (idx + 1) * 1000)]);
            assert_eq!((a.rtt.srtt(), a.rack.deadline, a.next_deadline()), (Some(100_000), Some(225_000), Some(225_000)));
            a.timeout(224_999).unwrap(); assert!(!a.transport_info().recovery); no_tx(&mut a, 224_999);
            a.timeout(225_000).unwrap(); assert!(a.transport_info().recovery);
            let r = tx(&mut a, 225_000); assert_eq!((r.seq(), r.len()), (iss.wrapping_add(1), 1000));
        }
    }
    for pd in [0, 200_000, 499_999] {
        let cfg = ConnectionConfig { sack: true, rack: true, prr: true, tlp: true, timestamps: true, initial_window: InitialWindow::Iw10, congestion_algorithm: CongestionAlgorithm::Cubic, peer_max_ack_delay_us: pd, rto_min_us: 200_000, ..config(65_536, 1000) };
        let mut peer = Connection::active(tuple(), ConnectionConfig { timestamps: false, ..cfg.clone() }, 0, 0).unwrap();
        let syn_b = packet(&mut peer, 0); let mut s = Connection::passive(reverse(tuple()), cfg, 0, 0, &seg_a(&syn_b)).unwrap();
        let sa = packet(&mut s, 0); peer.input(100_000, &seg_of(&s, &sa)).unwrap(); deliver(&mut peer, &mut s, 100_000);
        assert!(!s.timestamps && (s.rtt.srtt(), s.rtt.variance(), s.rto()) == (Some(100_000), 50_000, 300_000));
        send_n(&mut s, 100_000, 0x55, 1000, 1); rack_sack(&mut s, 200_000, 1000, &[]);
        assert_eq!((s.rtt.srtt(), s.rtt.variance(), s.rto(), s.congestion.cwnd()), (Some(100_000), 37_500, 300_000, 10_000));
        send_n(&mut s, 200_000, 0x66, 1000, 1); let pto = 200_000 + (200_000 + pd).min(300_000);
        assert_eq!((s.rto_deadline, s.loss_timer), (Some(500_000), Some((LossTimer::Pto, pto))));
        s.timeout(pto - 1).unwrap(); assert!(!s.tlp_pending); s.timeout(pto).unwrap(); assert!(s.tlp_pending && !s.retx_pending);
        let p = tx(&mut s, pto); assert_eq!((p.seq(), p.len(), s.congestion.cwnd(), s.rto(), s.loss_timer), (1001, 1000, 10_000, 300_000, Some((LossTimer::Rto, pto + 300_000))));
        s.timeout(pto + 300_000).unwrap(); assert!(s.retx_pending && (s.congestion.cwnd(), s.rto()) == (1000, 600_000));
        let r = tx(&mut s, pto + 300_000); assert_eq!((r.seq(), r.len(), s.rtt.srtt(), s.rtt.variance()), (1001, 1000, Some(100_000), 37_500));
    }
}

fn tlp_baseline_pair(iss: u32) -> (Connection, Connection) { tlp_pair_with_peer_delay(iss, 0) }
fn tlp_pair_with_peer_delay(iss: u32, peer_max_ack_delay_us: u64) -> (Connection, Connection) {
    let cfg = ConnectionConfig { sack: true, rack: true, prr: true, tlp: true, tlp_timer_margin_us: 0, peer_max_ack_delay_us, rto_min_us: 200_000, ..config(65_536, 1000) };
    let (a, b) = pair_cfg(cfg.clone(), cfg, iss, 0, 100_000);
    assert!(a.rto() == 300_000 && a.tlp_fresh_rtt); (a, b)
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-9.3
//= type=test
//= reason=Partial/repeated SACK does not mint retransmission credit after initial entry output.
//# A segment marked
//# as lost by RACK-TLP MUST NOT be retransmitted until congestion
//# control deems this appropriate.
fn tlp_partial_sack_then_full_tail_delivery_cannot_inflate_prr_credit() {
    for iss in [0, u32::MAX - 1999] {
        let (mut a, _) = tlp_baseline_pair(iss); let base = a.send_base; send_n(&mut a, 100_000, 0x55, 4000, 4);
        rack_sack(&mut a, 200_000, 0, &[(3500, 4000)]); assert!(a.prr.is_none());
        a.timeout(300_000).unwrap(); let p = tx(&mut a, 300_000); assert_eq!((p.seq(), p.len()), (s_u(base, 3000), 1000));
        rack_sack(&mut a, 400_000, 0, &[(3000, 4000)]); assert!(a.sack_recovery.is_some() && (a.prr.unwrap().counters().1, a.prr.unwrap().credit()) == (1, 1));
        let r = tx(&mut a, 400_000); assert_eq!((r.seq(), r.len(), a.prr.unwrap().credit()), (base.0, 1000, 0));
        rack_sack(&mut a, 400_001, 0, &[(0, 500), (3000, 4000)]); assert_eq!((a.prr.unwrap().counters().1, a.prr.unwrap().counters().2, a.prr.unwrap().credit()), (1, 1, 0)); no_tx(&mut a, 400_001);
        rack_sack(&mut a, 400_002, 0, &[(0, 500), (3000, 4000)]); assert_eq!(a.prr.unwrap().counters(), (4, 1, 1)); no_tx(&mut a, 400_002);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.4.2
//= type=test
//= reason=Asserts TLP reduction and recovery of later original loss without a second same-flight reduction.
//# The sender then
//# SHOULD invoke a congestion control response equivalent to a fast
//# recovery.
//= https://www.rfc-editor.org/rfc/rfc8985#section-9.3
//= type=test
//= reason=Later original loss in the already-reduced TLP flight starts recovery without a second reduction.
//# If multiple original transmissions or retransmissions were lost in a
//# window, the congestion control specified in [RFC5681] only reacts
//# once per window.
fn tlp_repaired_loss_epoch_never_bars_recovery_of_later_original_loss() {
    for iss in [0, u32::MAX - 4999] {
        let cfg = ConnectionConfig { sack: true, rack: true, prr: true, tlp: true, peer_max_ack_delay_us: 0, rto_min_us: 200_000, initial_window: InitialWindow::Iw10, ..config(65_536, 1000) };
        let (mut a, _) = pair_cfg(cfg.clone(), cfg, iss, 0, 100_000); let base = a.send_base; send_n(&mut a, 100_000, 0x55, 4000, 4);
        let pto = fire_pto(&mut a); assert_eq!(pto, 302_000); packet(&mut a, pto);
        send_n(&mut a, pto + 1, 0x66, 6000, 6); assert_eq!(a.snd_nxt, s_add(base, 10_000));
        rack_sack(&mut a, pto + 100_001, 5000, &[]);
        assert!(a.tlp_end.is_none() && !a.congestion.in_recovery() && a.sack_recovery.is_none() && (a.congestion.cwnd(), a.congestion.ssthresh()) == (5000, 5000));
        rack_sack(&mut a, pto + 200_001, 5000, &[(6000, 10_000)]);
        assert!(a.sack_recovery.is_some() && (a.rack.counts().lost, a.congestion.ssthresh()) == (1, 5000));
        let p = tx(&mut a, pto + 200_001); assert_eq!((p.seq(), &p.p[..]), (s_u(base, 5000), &[0x66; 1000][..]));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
//= type=test
//= reason=Immediate SACK of partly retransmitted original cannot replenish freshness.
//# Second, the sender has obtained an RTT measurement since the last
//# loss probe transmission or the start of the connection, whichever
//# was later.
fn tlp_options_clipped_suffix_full_sack_cannot_grant_fresh_rtt() {
    for iss in [0, u32::MAX - 1999] {
        let (mut a, _) = tlp_baseline_pair(iss); a.send_ip_payload_limit = 1020; let base = a.send_base;
        send_n(&mut a, 100_000, 0x55, 4000, 4); let next = a.receive.next();
        inject_sack(&mut a, 200_000, s_add(next, 1000), base, ACK, 65_535, &[0x66; 100], &[]); assert_eq!(a.tlp_deadline, Some(300_000));
        a.timeout(300_000).unwrap(); let p = tx(&mut a, 300_000);
        assert_eq!((p.seq(), p.len(), p.o.sack_blocks[0].is_some(), a.tlp_fresh_rtt, a.sample.is_none()), (s_u(base, 3012), 988, true, false, true));
        rack_sack(&mut a, 300_001, 0, &[(3000, 4000)]);
        assert!(a.rack.ack_sample.is_none() && !a.tlp_fresh_rtt && a.sack_recovery.is_none() && (a.rtt.srtt(), a.rack.deadline, a.tlp_deadline) == (Some(100_000), None, None));
    }
}

//= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
//= type=test
//= reason=Checks tail retransmission, output retry state, RTO fallback and no repeated probe.
//# If such an unsent segment is not available, then the sender SHOULD
//# retransmit the highest-sequence segment sent so far and set
//# TLP.is_retrans to true.

//= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
//= type=test
//= reason=Output-too-small does not change RACK retransmitted counts or probe state; successful output does.
//# The sender MUST follow the RACK transmission procedures in the "Upon
//# Transmitting a Data Segment" section upon sending either a
//# retransmission or a new data loss probe.

//= https://www.rfc-editor.org/rfc/rfc8985#section-7.1
//= type=test
//= reason=RTO after pending/committed probe clears episode and preserves last-resort recovery.
//# Reset TLP.is_retrans and TLP.end_seq when initiating a connection,
//# fast recovery, or RTO recovery.

//= https://www.rfc-editor.org/rfc/rfc8985#section-7.1
//= type=test
//# TLP_init():
//# TLP.end_seq = None
//# TLP.is_retrans = false
#[test]
fn tlp_four_packets_partial_byte_sack_output_retry_and_rto_sequence() {
    for iss in [0, u32::MAX - 1999] {
        let (mut a, _) = tlp_baseline_pair(iss); let base = a.send_base; a.write(&[0x55; 4000]).unwrap();
        for i in 0..4u32 { let p = tx(&mut a, 100_000); assert_eq!((p.seq(), &p.p[..]), (s_u(base, i * 1000), &[0x55; 1000][..])); }
        assert_eq!(a.tlp_deadline, Some(300_000)); rack_sack(&mut a, 200_000, 0, &[(3999, 4000)]);
        assert!(a.sack_recovery.is_none() && (a.rack.counts().sacked, a.rack.deadline, a.tlp_deadline) == (0, None, Some(300_000)));
        a.timeout(300_000).unwrap();
        small_noop(&mut a, 300_000, 19, |a| (a.tlp_pending, a.snd_nxt, a.sample, a.tlp_end, a.tlp_flight, a.tlp_fresh_rtt, a.rto_deadline, a.congestion.cwnd(), a.rack.counts().retransmitted));
        assert!(a.tlp_pending); let p = tx(&mut a, 300_000);
        assert_eq!((p.seq(), &p.p[..], a.rto_deadline, a.congestion.cwnd(), a.tlp_deadline, a.tlp_fresh_rtt, a.rack.counts().retransmitted, a.limited_sent, a.limited_pending), (s_u(base, 3000), &[0x55; 1000][..], Some(600_000), 4000, None, false, 1, 0, false));
        no_tx(&mut a, 300_001); rack_sack(&mut a, 400_000, 0, &[(3999, 4000)]); assert_eq!(a.tlp_deadline, None);
        a.timeout(599_999).unwrap(); no_tx(&mut a, 599_999); a.timeout(600_000).unwrap();
        assert_eq!((a.tlp_end, a.congestion.cwnd(), a.rto()), (None, 1000, 600_000));
        let p2 = tx(&mut a, 600_000); assert_eq!((p2.seq(), p2.len()), (base.0, 1000));
        rack_sack(&mut a, 1_100_000, 1000, &[(3999, 4000)]);
        for off in [1000, 2000] { let p3 = tx(&mut a, 1_100_000); assert_eq!((p3.seq(), p3.len()), (s_u(base, off), 1000)); }
        rack_sack(&mut a, 1_200_000, 3000, &[(3999, 4000)]);
        let p4 = tx(&mut a, 1_200_000); assert_eq!((p4.seq(), &p4.p[..]), (s_u(base, 3000), &[0x55; 1000][..]));
        rack_sack(&mut a, 1_300_000, 4000, &[]); assert_eq!((a.flight(), a.rto_deadline, a.tlp_deadline), (0, None, None));
    }
}

//= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
//= type=test
//= reason=At full cwnd one new segment probe increases flight by one MSS and a second output is blocked.
//# When the PTO timer expires, the sender MUST check whether both of the
//# following conditions are met before sending a loss probe:

//= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
//= type=test
//= reason=Asserts new-data choice, one MSS cwnd overcommit, flight charge and no loss response for its ACK.
//# If both conditions are met, then the sender SHOULD transmit a
//# previously unsent data segment, if one exists and the receive window
//# allows, and increment the FlightSize accordingly.

//= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
//= type=test
//= reason=Blocks a second output while probe is outstanding despite additional unsent data.
//# First, there is no other previous loss probe still in flight.

//= https://www.rfc-editor.org/rfc/rfc8985#section-7.4.2
//= type=test
//= reason=New-data probe ACK clears episode without threshold reduction.
//# TLP_process_ack(ACK):
//# If TLP.end_seq is not None AND ACK's ack. number >= TLP.end_seq:
//# If not TLP.is_retrans:
//# TLP.end_seq = None    /* TLP of new data delivered */
//# Else if ACK has a DSACK option matching TLP.end_seq:
//# TLP.end_seq = None    /* Case 1, above */
//# Else If ACK's ack. number > TLP.end_seq:
//# TLP.end_seq = None    /* Repaired the single loss */
//# (Invoke congestion control to react to
//# the loss event the probe has repaired)
//# Else If ACK is a DupAck without any SACK option:
//# TLP.end_seq = None     /* Case 2, above */

//= https://www.rfc-editor.org/rfc/rfc8985#section-9.3
//= type=test
//= reason=Checks full-window overcommit, flight=5000 for cwnd=4000, no second output and cumulative ACK exit.
//# The only exception -- the only way in which RACK-TLP modulates the
//# congestion control algorithm -- is that one outstanding loss probe
//# can be sent even if the congestion window is fully used.  However,
//# this temporary overcommit is accounted for and credited in the in-
//# flight data tracked for congestion control, so that congestion
//# control will erase the overcommit upon the next ACK.

//= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
//= type=test
//# TLP_send_probe():
//#
//# If TLP.end_seq is None and
//# Sender has taken a new RTT sample since last probe or
//# the start of connection:
//# TLP.is_retrans = false
//# Segment = send buffer segment starting at SND.NXT
//# If Segment exists and fits the peer receive window limit:
//# /* Transmit the lowest-sequence unsent Segment */
//# Transmit Segment
//# RACK_transmit_data(Segment)
//# TLP.end_seq = SND.NXT
//# Increase FlightSize by Segment length
//# Else:
//# /* Retransmit the highest-sequence Segment sent */
//# Segment = send buffer segment ending at SND.NXT
//# Transmit Segment
//# RACK_retransmit_data(Segment)
//# TLP.end_seq = SND.NXT
//# TLP.is_retrans = true
//#
//# If FlightSize is not zero:
//# Rearm RTO timer to fire at timeout = now + RTO
#[test]
fn tlp_prefers_new_data_beyond_cwnd_and_ack_is_not_loss() {
    for iss in [0, u32::MAX - 1999] {
        let (mut a, _) = tlp_baseline_pair(iss); let base = a.send_base; send_n(&mut a, 100_000, 0x55, 6000, 4); no_tx(&mut a, 100_000);
        a.timeout(300_000).unwrap(); let p = tx(&mut a, 300_000);
        assert_eq!((a.last_output_ecn(), p.seq(), p.len(), p.flags() & CWR, a.flight(), a.tlp_end, a.rto_deadline), (2, s_u(base, 4000), 1000, 0, 5000, Some((s_add(base, 4000), s_add(base, 5000), false)), Some(600_000)));
        no_tx(&mut a, 300_001); let th = a.congestion.ssthresh(); rack_sack(&mut a, 400_000, 5000, &[]);
        assert!(a.tlp_end.is_none() && a.congestion.ssthresh() == th && !a.congestion.in_recovery());
    }
}

//= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
//= type=test
//= reason=No fresh RTT after retransmitted probe, no second PTO; a new sampled flight permits another.
//# When the PTO timer expires, the sender MUST check whether both of the
//# following conditions are met before sending a loss probe:

//= https://www.rfc-editor.org/rfc/rfc8985#section-7.4.2
//= type=test
//= reason=Checks equality, matching and unrelated DSACK, bare DupACK, later ACK loss reduction and fresh-sample gate.
//# If the TLP
//# sender does not receive such an indication, then it MUST assume that
//# the original data segment, the TLP retransmission, or a corresponding
//# ACK was lost for congestion control purposes.

//= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
//= type=test
//= reason=Retransmitted probe does not yield a new ordinary RTT sample; new unambiguous data ACK restores freshness.
//# Second, the sender has obtained an RTT measurement since the last
//# loss probe transmission or the start of the connection, whichever
//# was later.

//= https://www.rfc-editor.org/rfc/rfc8985#section-7.4.2
//= type=test
//= reason=Checks retransmission equality, DSACK match/unrelated, DupACK and beyond-end loss.
//# TLP_process_ack(ACK):
//# If TLP.end_seq is not None AND ACK's ack. number >= TLP.end_seq:
//# If not TLP.is_retrans:
//# TLP.end_seq = None    /* TLP of new data delivered */
//# Else if ACK has a DSACK option matching TLP.end_seq:
//# TLP.end_seq = None    /* Case 1, above */
//# Else If ACK's ack. number > TLP.end_seq:
//# TLP.end_seq = None    /* Repaired the single loss */
//# (Invoke congestion control to react to
//# the loss event the probe has repaired)
//# Else If ACK is a DupAck without any SACK option:
//# TLP.end_seq = None     /* Case 2, above */

//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=First-fresh CWR tests cover RTO, Reno/NewReno fast retransmit, SACK and RACK/PRR reductions; TLP repaired-loss trace asserts CWR only after actual reduction. ECN and idle tests plus shared successful fresh-data commit cover other causes and failed encoding.
//# When an ECN-Capable TCP sender reduces its congestion window for any reason (because of a retransmit timeout, a Fast Retransmit, or in response to an ECN Notification), the TCP sender sets the CWR flag in the TCP header of the first new data packet sent after the window reduction.

//= https://www.rfc-editor.org/rfc/rfc8985#section-5.3
//= type=test
//# TLP.is_retrans
//# A boolean indicating whether there is an unacknowledged TLP
//# retransmission.
//#
//# TLP.end_seq
//# The value of SND.NXT at the time of sending a TLP probe.
//#
//# TLP.max_ack_delay:
//# The sender's budget for the maximum delayed ACK interval.

//= https://www.rfc-editor.org/rfc/rfc8985#section-7.4.2
//= type=test
//# If the TLP retransmission is spurious, a receiver that uses DSACK
//# would return an ACK that covers TLP.end_seq with a DSACK option (Case
//# 1).  If the receiver does not support DSACK, it would return a DupAck
//# without any SACK option (Case 2).  If the sender receives an ACK
//# matching either case, then the sender estimates that the receiver
//# received both the original data segment and the TLP probe
//# retransmission.  The sender considers the TLP episode to be done and
//# records that fact by setting TLP.end_seq to None.
//#
//# Upon receiving an ACK that covers some sequence number after
//# TLP.end_seq, the sender should have received any ACKs for the
//# original segment and TLP probe retransmission segment.  At that time,
//# if the TLP.end_seq is still set and thus indicates that the TLP probe
//# retransmission remains unacknowledged, then the sender should presume
//# that at least one of its data segments was lost.
#[test]
fn tlp_retransmit_ack_equality_dsack_dupack_and_single_loss_response() {
    for iss in [0, u32::MAX - 1999] {
        for case in 0..4 {
            let (mut a, _) = tlp_baseline_pair(iss); send_n(&mut a, 100_000, 0x55, 4000, 4);
            a.timeout(300_000).unwrap(); let p = tx(&mut a, 300_000); assert_eq!((a.last_output_ecn(), p.flags() & CWR), (0, 0));
            let th = a.congestion.ssthresh();
            rack_sack(&mut a, 400_000, 4000, match case { 1 => &[(3000, 4000)][..], 3 => &[(2000, 3000)][..], _ => &[] });
            assert_eq!((a.congestion.ssthresh(), a.tlp_end.is_none(), a.tlp_fresh_rtt), (th, case == 1, false));
            if case == 2 { rack_sack(&mut a, 400_001, 4000, &[]); assert_eq!(a.tlp_end, None); }
            send_n(&mut a, 400_002, 0x66, 1000, 1); assert_eq!(a.loss_timer.unwrap().0, LossTimer::Pto);
            rack_sack(&mut a, 500_002, 5000, &[]);
            assert_eq!((a.tlp_end, a.congestion.ssthresh(), a.congestion.in_recovery(), a.tlp_fresh_rtt, a.tlp_deadline), (None, if case == 0 || case == 3 { 2000 } else { th }, false, true, None));
            let f = send_w(&mut a, 500_003, &[0x77; 1000]);
            assert_eq!((a.last_output_ecn(), f.flags() & CWR != 0, a.ecn_cwr_pending, a.tlp_deadline.is_some()), (2, case == 0 || case == 3, false, true));
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.4.2
//= type=test
//= reason=The originals were only late: the receiver takes them, the probe's copy and a pure ACK in one batch. Its one ACK still reports the copy, so the sender counts no repaired loss and reduces nothing.
//# If the TLP retransmission is spurious, a receiver that uses DSACK
//# would return an ACK that covers TLP.end_seq with a DSACK option (Case
//# 1).
fn tlp_copy_of_late_originals_with_a_pure_ack_behind_it_is_no_loss() {
    for iss in [0, u32::MAX - 1999] {
        let (mut a, mut b) = tlp_baseline_pair(iss); let base = a.send_base;
        a.write(&[0x55; 4000]).unwrap(); let mut batch = tx_n(&mut a, 100_000, 4);
        let (cwnd, ssthresh) = (a.congestion.cwnd(), a.congestion.ssthresh());
        let pto = fire_pto(&mut a); batch.push(packet(&mut a, pto));
        // An octet from the receiver, which the sender acknowledges behind the probe.
        let octet = send_w(&mut b, pto, b"x"); in_pkt(&mut a, pto, &octet); a.immediate_ack(); batch.push(packet(&mut a, pto));
        assert_eq!([4, 5].map(|i| (seg_a(&batch[i]).header.sequence, seg_a(&batch[i]).payload.len())), [(s_u(base, 3000), 1000), (s_u(base, 4000), 0)]);

        let now = pto + 1_000; for p in &batch { b.input(now, &seg_a(p)).unwrap(); }
        let ack = del_p(&mut b, &mut a, now); no_tx(&mut b, now);
        assert_eq!((ack.ack(), ack.o.sack_blocks[0], a.tlp_end), (s_u(base, 4000), Some((s_u(base, 3000), s_u(base, 4000))), None));
        // Newer data that is acknowledged is what would show a loss that the probe repaired.
        a.write(&[0x66; 1000]).unwrap(); del_p(&mut a, &mut b, now); b.immediate_ack(); del_p(&mut b, &mut a, now + 100_000);
        assert_eq!((a.snd_una, a.cold.loss_events.loss_probe_recoveries, a.congestion.ssthresh()), (s_add(base, 5000), 0, ssthresh));
        assert!(a.congestion.cwnd() >= cwnd, "{} of {cwnd}", a.congestion.cwnd());
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-1
//= type=test
//= reason=Opt-in packet-level feedback enters RACK recovery and retransmits earlier losses.
//# This document presents RACK-TLP, a TCP loss detection algorithm that
//# improves upon the widely implemented duplicate acknowledgment
//# (DupAck) counting approach described in [RFC5681] and [RFC6675]; it
//# is RECOMMENDED as an alternative to that earlier approach.
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.1
//= type=test
//= reason=Feedback-triggered fast recovery clears probe episode.
//# Reset TLP.is_retrans and TLP.end_seq when initiating a connection,
//# fast recovery, or RTO recovery.
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.4.1
//= type=test
//= reason=Actual packet delivery of tail probe solicits SACK and causes earlier losses, threshold reduction and retransmission.
//# More specifically, RACK_detect_loss() (Step 5) would mark those
//# earlier segments as lost.  Then the sender would trigger a fast
//# recovery to recover those losses.
fn tlp_packet_feedback_detects_earlier_losses_and_enters_rack_recovery() {
    for iss in [0, u32::MAX - 1999] {
        let (mut a, mut b) = tlp_baseline_pair(iss); let base = a.send_base; send_n(&mut a, 100_000, 0x55, 4000, 4);
        a.timeout(300_000).unwrap(); assert_eq!(del_p(&mut a, &mut b, 300_000).seq(), s_u(base, 3000));
        let fb = del_p(&mut b, &mut a, 400_000);
        assert!(a.sack_recovery.is_some() && (fb.ack(), fb.o.sack_blocks[0], a.tlp_end, a.tlp_deadline, a.congestion.ssthresh(), a.rack.counts().lost) == (base.0, Some((s_u(base, 3000), s_u(base, 4000))), None, None, 2000, 3));
        let p = tx(&mut a, 400_000); assert_eq!((p.seq(), &p.p[..]), (base.0, &[0x55; 1000][..]));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.2
//= type=test
//= reason=Checks advancing ACK reschedule and cancellation for full SACK, zero window and invalid ledger.
//# The sender SHOULD start or
//# restart a loss probe PTO timer after transmitting new data (that was
//# not itself a loss probe) or upon receiving an ACK that cumulatively
//# acknowledges new data unless it is already in fast recovery, RTO
//# recovery, or segments have been SACKed (i.e., RACK.segs_sacked is not
//# zero).
fn tlp_zero_window_complete_sack_and_recovery_cancel_probe() {
    for mode in 0..4 {
        let (mut a, _) = tlp_baseline_pair(0); send_n(&mut a, 100_000, 0x55, 4000, 4);
        a.timeout(300_000).unwrap(); assert!(a.tlp_pending);
        match mode {
            0 => { inject_sack(&mut a, 300_001, Seq(901), Seq(1), ACK, 0, &[], &[]); assert!(a.persist_deadline.is_none() && a.loss_timer.unwrap().0 == LossTimer::Rto); }
            1 => { rack_sack(&mut a, 300_001, 0, &[(3000, 4000)]); assert_eq!((a.rack.counts().sacked, a.rack.deadline), (1, Some(325_001))); }
            2 => { rack_sack(&mut a, 300_001, 1000, &[]); assert_eq!(a.tlp_deadline, Some(525_001)); }
            _ => { a.rack.abandon(a.data_high()); a.arm_work(); }
        }
        assert!(!a.tlp_pending && a.tlp_end.is_none() && (mode == 2 || a.tlp_deadline.is_none()));
    }
}

//= https://www.rfc-editor.org/rfc/rfc6298#section-2
//= type=test
//= reason=Active lost SYN with negotiated SACK/RACK/TLP and configured 200ms floor verifies initial 1s RTO and 2s backoff before any RTT sample.
//# (2.1) Until a round-trip time (RTT) measurement has been made for a
//# segment sent between the sender and receiver, the sender SHOULD
//# set RTO <- 1 second, though the "backing off" on repeated
//# retransmission discussed in (5.5) still applies.

//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//= reason=Active lost SYN with negotiated SACK/RACK/TLP and configured 200ms floor re-initializes RTO to 3s on handshake completion until a fresh RTT sample arrives.
//# (5.7) If the timer expires awaiting the ACK of a SYN segment and the
//# TCP implementation is using an RTO less than 3 seconds, the RTO
//# MUST be re-initialized to 3 seconds when data transmission
//# begins (i.e., after the three-way handshake completes).

//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//= reason=Active lost SYN with negotiated SACK/RACK/TLP and configured 200ms floor arms RTO on first data send.
//# (5.1) Every time a packet containing data is sent (including a retransmission), if the
//# timer is not running, start it running so that it will expire after RTO seconds (for
//# the current value of RTO).

//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//= reason=Active lost SYN with negotiated SACK/RACK/TLP and configured 200ms floor.
//# Note that after retransmitting, once a new RTT measurement is obtained (which can only
//# happen when new data has been sent and acknowledged), the computations outlined in
//# Section 2 are performed, including the computation of RTO, which may result in
//# "collapsing" RTO back down after it has been subject to exponential back off (rule
//# 5.5).
#[test]
fn tlp_small_rto_floor_preserves_initial_and_syn_timeout_guard() {
    let cfg = ConnectionConfig { sack: true, rack: true, tlp: true, peer_max_ack_delay_us: 0, rto_min_us: 200_000, ..config(65_536, 1000) };
    let mut a = Connection::active(tuple(), cfg.clone(), 0, 0).unwrap(); assert_eq!(a.rto(), 1_000_000);
    packet(&mut a, 0); a.timeout(1_000_000).unwrap(); let syn_b = packet(&mut a, 1_000_000);
    assert!(!a.syn_delivered && (a.rto(), a.rto_deadline) == (2_000_000, Some(3_000_000)));
    let mut b = Connection::passive(reverse(tuple()), cfg, 900, 1_000_000, &seg_a(&syn_b)).unwrap();
    deliver(&mut b, &mut a, 1_100_000); deliver(&mut a, &mut b, 1_100_000);
    assert_eq!((a.state(), a.rto(), a.tlp_fresh_rtt), (State::Established, 3_000_000, false));
    a.write(&[0x55; 1000]).unwrap(); deliver(&mut a, &mut b, 1_100_000);
    assert_eq!((a.rto_deadline, a.tlp_deadline), (Some(4_100_000), Some(2_100_000)));
    b.timeout(1_300_000).unwrap(); deliver(&mut b, &mut a, 1_300_000);
    assert_eq!((a.syn_timed_out, a.tlp_fresh_rtt, a.rto()), (false, true, 600_000));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
//= type=test
//= reason=Failed output preserves sample/probe state and subsequent RTO emits the first outstanding packet.
//# After attempting to send a loss probe, regardless of whether a loss
//# probe was sent, the sender MUST re-arm the RTO timer, not the PTO
//# timer, if the FlightSize is not zero.
fn tlp_failed_output_falls_back_to_rto_without_consuming_a_probe() {
    let (mut a, _) = tlp_baseline_pair(0); send_n(&mut a, 100_000, 0x55, 5000, 4);
    a.timeout(300_000).unwrap(); small_tx(&mut a, 300_000, 19);
    assert_eq!((a.snd_nxt, a.flight(), a.tlp_end, a.tlp_flight, a.tlp_pending, a.tlp_fresh_rtt), (Seq(4001), 4000, None, None, true, true));
    a.timeout(600_000).unwrap(); assert_eq!((a.tlp_pending, a.tlp_end, a.rack.counts().retransmitted, a.rto()), (false, None, 0, 600_000));
    let p = tx(&mut a, 600_000); assert_eq!((p.seq(), &p.p[..], a.tlp_deadline), (1, &[0x55; 1000][..], None));
}

#[test]
fn tlp_fin_tail_ts_gates_and_app_timeout() {
    for iss in [0, u32::MAX - 500] {
        for mode in 0..4 {
            for ack in [false, true] {
                let (mut a, _) = tlp_baseline_pair(iss); let (base, pay) = (a.send_base, match mode { 0 => 0, 2 => 4000, _ => 500 });
                if pay != 0 { a.write(&vec![0x55; pay]).unwrap(); }
                if mode == 2 { tx_n(&mut a, 100_000, 4); }
                a.shutdown().unwrap(); let orig = tx(&mut a, 100_000);
                assert!(orig.flags() & FIN != 0 && orig.len() == if mode == 1 || mode == 3 { 500 } else { 0 });
                let fin = s_add(base, pay as u32); if mode == 3 { rack_sack(&mut a, 110_000, 500, &[]); }
                let (pto, rto, cwnd, nxt, acked) = (a.tlp_deadline.unwrap(), a.rto(), a.congestion.cwnd(), a.snd_nxt, a.acknowledged);
                assert_eq!(a.loss_timer, Some((LossTimer::Pto, pto))); a.timeout(pto - 1).unwrap(); no_tx(&mut a, pto - 1);
                a.timeout(pto).unwrap();
                small_noop(&mut a, pto, 19, |a| (a.tlp_pending, a.now, a.sample, a.tlp_end, a.tlp_flight, a.tlp_fresh_rtt, a.rto_deadline, a.fin_sent_at, a.rack.counts().retransmitted));
                assert!(a.tlp_pending); let p = tx(&mut a, pto);
                assert_eq!((p.seq(), p.len(), p.flags() & FIN != 0, a.snd_nxt, a.acknowledged, a.rack.counts().retransmitted, a.tlp_end, a.tlp_fresh_rtt, a.sample.is_none(), a.congestion.cwnd(), a.rto(), a.loss_timer), (if mode == 1 { base.0 } else { fin.0 }, if mode == 1 { 500 } else { 0 }, true, nxt, acked, u32::from(mode == 1), Some((Seq(p.seq()), nxt, true)), false, true, cwnd, rto, Some((LossTimer::Rto, pto + rto))));
                no_tx(&mut a, pto + 1);
                if ack {
                    rack_sack(&mut a, pto + 10_000, pay as u32 + 1, &[]);
                    assert_eq!((a.state, a.acknowledged, a.flight(), a.loss_timer, a.tlp_fresh_rtt), (State::FinWait2, pay as u64, 0, None, mode == 2));
                    if mode == 0 || mode == 3 { assert_eq!(a.congestion.cwnd(), cwnd); }
                    assert!(!a.tlp_ack(nxt, false, true, &[Some((p.seq(), nxt.0)), None, None, None], true) && (a.tlp_end, a.acknowledged) == (None, pay as u64));
                } else {
                    a.timeout(pto + rto - 1).unwrap(); assert!(!a.retx_pending); a.timeout(pto + rto).unwrap();
                    assert!(a.retx_pending && (a.rto(), a.tlp_end) == (rto * 2, None));
                    let r = tx(&mut a, pto + rto); assert_eq!((r.seq(), a.rto_deadline), (a.snd_una.0, Some(pto + rto * 3)));
                    if mode != 2 { assert_ne!(r.flags() & FIN, 0); }
                }
            }
        }
    }
    let (mut a, _) = tlp_baseline_pair(u32::MAX); (a.timestamps, a.config.timestamp_bytes_per_tick) = (true, 1);
    a.shutdown().unwrap(); packet(&mut a, 100_000); assert_eq!(a.timestamp_bytes, 1);
    let pto = fire_pto(&mut a); a.timestamp_tick = a.config.timestamp_granularity.tick_in(pto, a.config.timebase); a.timestamp_bytes = 1;
    let bef = (a.now, a.fin_sent_at, a.tlp_fresh_rtt, a.snd_nxt, a.rto_deadline);
    assert_eq!(a.transmit(pto, &mut [0; 1500]), Err(Error::TimestampBudgetExceeded));
    assert!(a.tlp_pending && a.tlp_end.is_none() && (a.now, a.fin_sent_at, a.tlp_fresh_rtt, a.snd_nxt, a.rto_deadline) == bef);
    let rto = fire_rto(&mut a); assert!(a.retx_pending && !a.tlp_pending && a.rto() == 600_000);
    let s = tx(&mut a, rto); assert!(s.seq() == 0 && s.flags() & FIN != 0 && s.p.is_empty() && (a.timestamp_bytes, a.rack.counts().retransmitted) == (1, 0));

    for gate in 0..3 {
        let (mut a, _) = tlp_baseline_pair(0); if gate == 2 { send_n(&mut a, 100_000, 0x55, 4000, 4); }
        a.shutdown().unwrap(); packet(&mut a, 100_000); let pto = a.tlp_deadline.unwrap();
        match gate { 0 => a.tlp_fresh_rtt = false, 1 => { ack_una(&mut a, 100_001, 0); assert_eq!(a.tlp_deadline, None); } _ => a.snd_wnd = 4000 }
        a.timeout(pto).unwrap(); no_tx(&mut a, pto); assert!(a.tlp_end.is_none() && (a.tlp_fresh_rtt || gate == 0));
    }
    let (mut a, _) = tlp_pair_with_peer_delay(0, 200_000); a.timeout(2_100_000).unwrap(); a.set_application_timeout(Some(3_000_000)).unwrap();
    a.shutdown().unwrap(); packet(&mut a, 2_100_000); assert_eq!(a.application_deadline(), Some(5_100_000));
    for r in [2_400_000, 2_700_000, 3_300_000] { a.timeout(r).unwrap(); assert!(tx(&mut a, r).flags() & FIN != 0 && a.application_deadline() == Some(5_100_000)); }
    a.timeout(5_099_999).unwrap(); assert_ne!(a.state, State::Closed); a.timeout(5_100_000).unwrap(); assert_eq!(a.reason, Some(CloseReason::TimedOut));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.2
//= type=test
//= reason=Asserts capped tie, no RTO backoff and successful probe RTO rearm, not the unestimated RTT branch.
//# Summarizing these considerations in pseudocode form, a sender SHOULD
//# use the following logic to select the duration of a PTO:
//= https://www.rfc-editor.org/rfc/rfc8985#section-4
//= type=test
//= reason=Asserts default-off TLP and rejects all TLP/RACK/SACK invalid combinations.
//# TLP requires RACK.
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.2
//= type=test
//= reason=Directly asserts cap tie and RTO rearm after successful probe.
//# TLP_calc_PTO():
//# If SRTT is available:
//# PTO = 2 * SRTT
//# If FlightSize is one segment:
//# PTO += TLP.max_ack_delay
//# Else:
//# PTO = 1 sec
//#
//# If Now() + PTO > TCP_RTO_expiration():
//# PTO = TCP_RTO_expiration() - Now()
fn tlp_opt_in_rto_floor_validation_fresh_rtt_and_capped_pto() {
    assert!(!ConnectionConfig::default().tlp && ConnectionConfig::default().rto_min_us == 1_000_000);
    for (sack, rack) in [(false, false), (true, false), (false, true)] { assert!(matches!(Connection::active(tuple(), ConnectionConfig { tlp: true, peer_max_ack_delay_us: 0, sack, rack, ..config(4096, 1000) }, 0, 0), Err(Error::InvalidArgument))); }
    for floor in [0, 60_000_001, u64::MAX] { assert!(matches!(Connection::active(tuple(), ConnectionConfig { rto_min_us: floor, ..config(4096, 1000) }, 0, 0), Err(Error::InvalidArgument))); }
    let (mut a, _) = tlp_baseline_pair(0); a.tlp_fresh_rtt = false; send_n(&mut a, 100_000, 0x55, 1000, 1);
    assert_eq!(a.tlp_deadline, Some(300_000)); (a.tlp_fresh_rtt, a.rto_deadline) = (true, Some(150_000)); a.schedule_tlp();
    assert_eq!(a.tlp_deadline, Some(150_000)); a.timeout(150_000).unwrap(); assert!(a.tlp_pending && !a.retx_pending && a.rto() == 300_000);
    packet(&mut a, 150_000); assert_eq!((a.rto_deadline, a.congestion.cwnd()), (Some(450_000), 4000));
}

fn prr_packet(a: &mut Connection, now: u64) -> (u32, usize) {
    let bef = a.prr.unwrap(); small_noop(a, now, 20, |a| (a.prr.unwrap().counters(), a.prr.unwrap().credit()));
    let s = tx(a, now); let n = s.len();
    assert!(n > 0 && bef.credit() != 0 && n <= a.mss && Seq(s.seq()).distance_from(a.snd_una) + n as u32 <= a.snd_wnd && (a.prr.unwrap().counters().2, a.prr.unwrap().credit()) == (bef.counters().2 + 1, bef.credit() - 1));
    (s.seq(), n)
}

//= https://www.rfc-editor.org/rfc/rfc9937#section-13
//= type=test
//= reason=Asserts sub-segment partial SACK (250B of 1000B unit) delivers 0 PRR packets while full-unit SACK and cumulative completion advance PRR packet accounting across normal and wrapped sequence numbers.
//# Implementers that change PRR from counting bytes to segments have to
//# be cautious about the effects of ACK splitting attacks [Savage99],
//# where the receiver acknowledges partial segments for the purpose of
//# confusing the sender's congestion accounting.
#[test]
fn prr_delivery_snapshot_short_tail_target_and_stall() {
    let mut a = rack_flight(0); strict_ack(&mut a, 200_000, 0, &[(7000, 10_000)]);
    assert_eq!((a.congestion.recovery_target(), a.prr_target()), (5000, 5));
    a.mss = 1500; assert_eq!(a.prr_target(), 4); a.mss = 6000; assert_eq!(a.prr_target(), 1);
    for iss in [0, u32::MAX - 4999] {
        let mut a = rack_flight(iss); rack_sack(&mut a, 200_000, 0, &[(7000, 8000)]); a.timeout(225_000).unwrap(); assert!(a.prr.is_some());
        for (ack, blks, exp, pkts) in [(0, vec![(7500, 8500), (8000, 9000)], 1000, 1), (0, vec![], 0, 0), (0, vec![(7000, 9000)], 0, 0), (1000, vec![(7000, 9000)], 1000, 1), (8000, vec![(8000, 9000)], 6000, 6), (9000, vec![], 0, 0), (9000, vec![(9500, 9750)], 250, 0)] {
            let (una, sackd, del) = (a.snd_una, a.flight() - a.scoreboard.unsacked_bytes(a.snd_una, a.data_high()), a.prr.unwrap().counters().1);
            rack_sack(&mut a, 226_000, ack, &blks);
            let ns = a.flight() - a.scoreboard.unsacked_bytes(a.snd_una, a.data_high());
            assert!(a.rack.valid() && a.sack_recovery.is_some() && (i64::from(a.snd_una.distance_from(una)) + i64::from(ns) - i64::from(sackd), a.prr.unwrap().counters().1 - del) == (exp, pkts));
        }
        fire_rto(&mut a); assert!(a.prr.is_none() && a.sack_recovery.is_none());

        let mut a = rack_flight(iss); rack_sack(&mut a, 200_000, 0, &[(7000, 8000)]); a.timeout(225_000).unwrap();
        for i in 0..=(a.scoreboard.admitted_entries() / 2) as u32 { rack_sack(&mut a, 226_000, 0, &[(i * 2, i * 2 + 1)]); }
        assert!(a.rack.valid() && a.prr.is_none() && a.sack_recovery.is_none() && a.sack_fallback.is_some() && a.scoreboard.ranges().is_empty());

        let mut a = rack_flight(iss); a.config.rack = false; let nxt = a.snd_nxt;
        rack_sack(&mut a, 200_000, 1000, &[(4000, 10_000)]);
        assert!(a.sack_recovery.unwrap().entry_pending && (a.snd_nxt, a.snd_una, a.prr.unwrap().counters().0) == (nxt, s_add(a.iss, 1001), 10));
        rack_sack(&mut a, 300_000, 10_000, &[]); assert!(a.prr.is_none() && !a.start_sack_recovery());

        let mut a = rack_flight(iss); a.rack.commit_original_window(a.snd_una, s_add(a.snd_una, 1000), false);
        rack_sack(&mut a, 200_000, 0, &[(1000, 7000)]); a.timeout(225_000).unwrap(); assert_eq!(a.prr.unwrap().credit(), 2);
        let (una, w) = (a.snd_una, (250 >> a.peer_scale) as u16); ack_a(&mut a, 225_000, una, w); assert_eq!(a.snd_wnd, 250);
        assert_eq!((prr_packet(&mut a, 225_000), a.prr.unwrap().counters().2), ((una.0, 250), 1));
        ack_a(&mut a, 225_000, una, 65_535); assert_eq!((prr_packet(&mut a, 225_000), a.prr.unwrap().credit()), ((s_u(una, 250), 750), 0));
        a.write(&[0x66; 1250]).unwrap(); rack_sack(&mut a, 226_000, 0, &[(1000, 7500)]); assert_eq!(a.prr.unwrap().credit(), 0); no_tx(&mut a, 226_000);
        rack_sack(&mut a, 226_000, 0, &[(1000, 8000)]); let nxt = a.snd_nxt;
        assert_eq!((a.prr_in_flight(), a.prr.unwrap().credit(), prr_packet(&mut a, 226_000), a.prr.unwrap().credit()), (4, 1, (nxt.0, 1000), 0));
        rack_sack(&mut a, 226_000, 0, &[(1000, 9000)]); assert_eq!(a.prr.unwrap().credit(), 1);
        let w = ((a.flight() + 126) >> a.peer_scale) as u16; ack_a(&mut a, 226_000, una, w);
        assert_eq!((a.snd_wnd - a.flight(), prr_packet(&mut a, 226_000), a.prr.unwrap().credit()), (126, (s_u(nxt, 1000), 126), 0));
        let bef = a.prr.unwrap().counters(); no_tx(&mut a, 226_000); assert_eq!(a.prr.unwrap().counters(), bef);
        rack_sack(&mut a, 226_000, 0, &[(1000, 10_000)]); assert_eq!((a.prr.unwrap().credit(), prr_packet(&mut a, 226_000)), (1, (s_u(nxt, 1126), 124)));

        let cfg = ConnectionConfig { sack: true, rack: true, prr: true, nagle: false, initial_window: InitialWindow::Iw10, ..config(65_536, 1000) };
        let (mut a, _) = pair_cfg(cfg.clone(), cfg, iss, 0, 100_000); let base = a.snd_una;
        send_n(&mut a, 100_000, 0x55, 9400, 10); assert_eq!(a.data_flight(), 9400);
        strict_ack(&mut a, 200_000, 0, &[(7000, 9400)]); assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit()), ((10, 3, 0), 3));
        let rep: Vec<_> = crate::connection::test_support::drain_wire(&mut a, 200_000, 1500, 2000).into_iter().filter(|&(_, l, _)| l != 0).map(|(s, l, _)| (Seq(s).distance_from(base), l)).collect();
        assert_eq!((rep, a.prr.unwrap().counters(), a.rack.lowest_lost(1000)), (vec![(0, 1000), (1000, 1000), (2000, 1000)], (10, 3, 3), Some((s_add(base, 3000), s_add(base, 4000)))));

        for rwnd_stall in [false, true] {
            let mut res = vec![];
            for stalled in [false, true] {
                let mut a = rack_flight(iss); rack_sack(&mut a, 200_000, 0, &[(1000, 7000)]); a.timeout(225_000).unwrap(); prr_packet(&mut a, 225_000);
                let (sw, bnd) = ((a.flight() >> a.peer_scale) as u16, a.sack_recovery.unwrap().recovery_point);
                if !stalled || rwnd_stall { a.write(&[0x66; 3000]).unwrap(); }
                if stalled && rwnd_stall { ack_una(&mut a, 225_000, sw); }
                for r in [8000, 9000] {
                    let (base, seq, una) = (s_add(a.iss, 1), a.receive.next(), a.snd_una);
                    inject_sack(&mut a, 226_000, seq, una, ACK, if stalled && rwnd_stall { sw } else { 65_535 }, &[], &[(s_u(base, 1000), s_u(base, r))]);
                    if stalled { no_tx(&mut a, 226_000); assert_eq!(a.prr.unwrap().counters().2, 1); }
                    else { for _ in 0..if r == 8000 { 2 } else { 1 } { assert_eq!(prr_packet(&mut a, 226_000).1, 1000); } }
                }
                if stalled {
                    assert_eq!((a.prr.unwrap().credit(), a.prr.unwrap().counters().1 - a.prr.unwrap().counters().2), (3, 7));
                    if rwnd_stall { ack_una(&mut a, 226_000, 65_535); } else { a.write(&[0x66; 3000]).unwrap(); }
                    for _ in 0..3 { assert_eq!(prr_packet(&mut a, 226_000).1, 1000); }
                }
                assert_eq!((a.sack_recovery.unwrap().recovery_point, a.sack_recovery.unwrap().entry_pending, a.prr.unwrap().credit()), (bnd, false, 0));
                no_tx(&mut a, 226_000); res.push((a.prr.unwrap().counters(), a.snd_nxt, a.rack.pipe()));
            }
            assert_eq!(res[0], res[1]);
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//= reason=Checks next_deadline, deferred entry and emitted retransmission after timer expiry.
//# For timely loss detection, it is RECOMMENDED that the
//# sender install a reordering timer.

//= https://www.rfc-editor.org/rfc/rfc8985#section-9.3
//= type=test
//= reason=Exercises RACK timer recovery, unique delivery credit and PRR output gating.
//# The Proportional Rate
//# Reduction (PRR) algorithm [RFC6937] is RECOMMENDED for the specific
//# congestion control actions taken upon the losses detected by RACK-
//# TLP.

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//= reason=Services deadline and confirms deferred recovery and output selection.
//# When an ACK
//# is received or the RACK reordering timer expires, call
//# RACK_detect_loss_and_arm_timer().

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//# Whether or not reordering has been observed, RACK uses the reordering
//# window to assess whether any segments can be marked as lost.  As a
//# consequence, the sender also enters fast recovery when there are any
//# number of SACKed segments, as long as the reorder window has passed
//# for some non-SACKed segments.

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//# RACK_detect_loss_and_arm_timer():
//# timeout = RACK_detect_loss()
//# If timeout != 0
//# Arm the RACK timer to call
//# RACK_detect_loss_and_arm_timer() after timeout
#[test]
fn rack_shift_timer_loss_and_reordered_sack_counts() {
    for iss in [0, u32::MAX - 4999] {
        for low in [3000, 5000] {
            let mut a = rack_flight(iss); rack_sack(&mut a, 200_000, 0, &[(7000, 8000)]);
            assert_eq!((a.rack.deadline, a.next_deadline(), a.transport_info().recovery), (Some(225_000), Some(225_000), false));
            a.timeout(227_000).unwrap(); let bef = a.transport_info();
            assert_eq!((bef.recovery, bef.lost, bef.reordering), (true, 7, 3));
            small_noop(&mut a, 227_000, 20, |a| a.transport_info());
            assert_eq!((tx(&mut a, 227_000).seq(), a.transport_info().lost, a.transport_info().retransmitted), (iss.wrapping_add(1), 7, 1));
            rack_sack(&mut a, 229_000, 0, &[(low, low + 1000), (7000, 8000)]);
            assert_eq!((a.transport_info().lost, a.transport_info().reordering, tx(&mut a, 229_000).seq(), a.transport_info().retransmitted), (6, if low == 3000 { 5 } else { 3 }, iss.wrapping_add(1001), 2));
            rack_sack(&mut a, 229_000, 0, &[(low, low + 1000), (7000, 8000)]); assert_eq!(a.prr.unwrap().credit(), 0);
            rack_sack(&mut a, 231_000, 0, &[(low, low + 2000), (7000, 8000)]); assert_eq!(a.transport_info().lost, 5);
            rack_sack(&mut a, 233_000, 0, &[(low, low + 2000), (7000, 9000)]);
            rack_sack(&mut a, 235_000, 0, &[(low, low + 2000), (7000, 10_000)]);
            rack_sack(&mut a, 335_000, 10_000, &[]); let i = a.transport_info();
            assert_eq!((i.recovery, i.unacked, i.sacked, i.lost, i.retransmitted), (false, 0, 0, 0, 0));
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//= reason=Same-ACK DSACK growth takes precedence at fast/RTO exit; 16 real DSACK-free RTO exits decay persistence across wrap.
//# Else if exiting Fast or RTO recovery:
//# RACK.reo_wnd_persist -= 1
//# If RACK.reo_wnd_persist <= 0:
//# RACK.reo_wnd_mult = 1

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//# Therefore,
//# RACK persists using the inflated RACK.reo_wnd for up to 16 loss
//# recoveries, after which it resets RACK.reo_wnd to its starting value,
//# min_RTT / 4.
#[test]
fn rack_dsack_exit_precedence_and_sixteen_rto_exits() {
    for iss in [0, u32::MAX - 4999] {
        for rto_exit in [false, true] {
            let mut a = rack_flight(iss); rack_sack(&mut a, 200_000, 0, &[(7000, 8000)]); a.timeout(225_000).unwrap(); packet(&mut a, 225_000);
            let mut now = if rto_exit { let d = fire_rto(&mut a); packet(&mut a, d); assert!(a.sack_post_rto.is_some()); d } else { 325_000 };
            rack_sack(&mut a, now + 100_000, 10_000, &[(0, 1000)]);
            assert!(a.sack_recovery.is_none() && a.sack_post_rto.is_none() && a.rack.adaptation() == (2, 16));
            now += 100_001;
            for r in 1..=16 {
                send_n(&mut a, now, 0x55, 1000, 1); now = fire_rto(&mut a); assert!(a.sack_post_rto.is_some()); packet(&mut a, now); now += 100_000;
                rack_sack(&mut a, now, 10_000 + r * 1000, &[]); assert!(a.sack_post_rto.is_none() && a.rack.adaptation() == (if r == 16 { 1 } else { 2 }, 16 - r as u8));
                rack_sack(&mut a, now + 1, 10_000 + r * 1000, &[]); assert_eq!(a.rack.adaptation().1, 16 - r as u8); now += 2;
            }
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//= reason=Original out-of-order delivery establishes reordering before three additional complete segments are newly SACKed by one ACK; recovery waits until the reordering deadline.
//# Otherwise, if some reordering has been observed, then RACK does not
//# trigger fast recovery based on DupThresh.
fn rack_observed_reordering_three_sacks_wait_for_window() {
    for iss in [0, u32::MAX - 4999] {
        let mut a = rack_flight(iss); rack_sack(&mut a, 200_000, 0, &[(7000, 8000)]);
        rack_sack(&mut a, 201_000, 0, &[(4000, 5000), (7000, 8000)]); assert!(a.transport_info().reordering > 3 && a.transport_info().sacked == 2);
        rack_sack(&mut a, 202_000, 0, &[(4000, 5000), (6000, 10_000)]);
        assert_eq!((a.transport_info().sacked, a.transport_info().lost, a.transport_info().recovery, a.rack.deadline), (5, 0, false, Some(227_000)));
        a.timeout(226_999).unwrap(); assert!(!a.transport_info().recovery); a.timeout(227_000).unwrap();
        assert_eq!((a.transport_info().recovery, a.transport_info().lost, tx(&mut a, 227_000).seq()), (true, 5, iss.wrapping_add(1)));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-9.2
//= type=test
//= reason=Packet feedback loses two retransmissions on separate ACKs and selects them again below HighRxt, with PRR both enabled and disabled.
//# Therefore, the algorithm [RFC6675]
//# MUST NOT be used with RACK-TLP; instead, a modified recovery
//# algorithm that carefully addresses such a case is needed.
//= https://www.rfc-editor.org/rfc/rfc8985#section-9.3
//= type=test
//= reason=Without active PRR, reduce once per committed-copy window; active PRR preserves its target. Output failure commits no transmission or credit.
//# In the absence of PRR [RFC6937], when RACK-TLP detects a lost
//# retransmission, the congestion control MUST trigger an additional
//# congestion response per the aforementioned principle in [RFC5681].
//= https://www.rfc-editor.org/rfc/rfc8985#section-9.3
//= type=test
//# If multiple original transmissions or retransmissions were lost in a
//# window, the congestion control specified in [RFC5681] only reacts
//# once per window.
fn rack_lost_retransmissions_select_again_and_reduce_once_per_window() {
    for iss in [0, u32::MAX - 4999] {
        for (cfg_prr, prr) in [(false, false), (true, false), (true, true)] {
            let mut a = rack_flight(iss); a.config.prr = prr; rack_sack(&mut a, 200_000, 0, &[(7000, 8000)]); a.timeout(225_000).unwrap();
            for (now, off) in [(225_000, 0), (226_000, 1000), (227_000, 2000)] {
                if off != 0 { rack_sack(&mut a, now, 0, &[(7000, 8000 + off)]); }
                assert_eq!(tx(&mut a, now).seq(), iss.wrapping_add(1 + off));
            }
            assert_eq!((a.congestion.ssthresh(), a.prr.is_some()), (5000, prr)); a.config.prr = cfg_prr;
            rack_sack(&mut a, 326_000, 0, &[(1000, 2000), (7000, 10_000)]);
            let credit = a.recovery_credit(a.sack_recovery.unwrap());
            assert_eq!((a.congestion.cwnd(), a.congestion.ssthresh(), credit), if prr { ((a.prr_in_flight() + a.prr.unwrap().credit()) * 1000, 5000, 1000) } else { (2500, 2500, 1500) });
            small_noop(&mut a, 326_000, 20, |a| (a.transport_info(), a.prr.map(|p| p.credit())));
            let s2 = tx(&mut a, 326_000); assert!(s2.len() as u32 <= credit && s2.seq() == iss.wrapping_add(1));
            rack_sack(&mut a, 426_000, 2000, &[(7000, 10_000)]);
            assert_eq!((a.congestion.ssthresh(), tx(&mut a, 426_000).seq()), (if prr { 5000 } else { 2500 }, iss.wrapping_add(2001)));
            rack_sack(&mut a, 427_000, 2000, &[(7000, 10_000)]); assert_eq!(a.congestion.ssthresh(), if prr { 5000 } else { 2500 });
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-9.3
//= type=test
//= reason=Loss of a committed replacement triggers another response only without active PRR; active PRR keeps its target. Covers unchanged cumulative hole/SND.NXT, wrap, timestamp ties and failed encoding.
//# In the absence of PRR [RFC6937], when RACK-TLP detects a lost
//# retransmission, the congestion control MUST trigger an additional
//# congestion response per the aforementioned principle in [RFC5681].
fn rack_replacement_loss_renews_response_without_cumulative_progress() {
    for iss in [0, u32::MAX - 4999] {
        for (cfg_prr, prr) in [(false, false), (true, false), (true, true)] {
            for same_ts in [false, true] {
                let mut a = rack_flight(iss); a.config.prr = prr; rack_sack(&mut a, 200_000, 0, &[(7000, 8000)]); a.timeout(225_000).unwrap();
                for (now, off) in [(225_000, 0), (226_000, 1000), (227_000, 2000)] {
                    if off != 0 { rack_sack(&mut a, now, 0, &[(7000, 8000 + off)]); }
                    a.snd_wnd = 2; assert_eq!((tx(&mut a, now).seq(), retries_at(&a, s_add(a.iss, 1 + off))), (iss.wrapping_add(1 + off), 1));
                }
                assert_eq!(a.prr.is_some(), prr); a.config.prr = cfg_prr; let fl = (a.snd_una, a.snd_nxt);
                rack_sack(&mut a, 326_000, 0, &[(1000, 2000), (7000, 10_000)]); assert_eq!(a.congestion.ssthresh(), if prr { 5000 } else { 2500 });
                small_noop(&mut a, 326_000, 20, |a| (alloc::format!("{:?}", a.rack), a.prr.map(|p| p.credit())));
                rack_sack(&mut a, 326_000, 0, &[(1000, 2000), (7000, 10_000)]); assert_eq!(a.congestion.ssthresh(), if prr { 5000 } else { 2500 });
                a.snd_wnd = 1000; assert_eq!((tx(&mut a, 326_000).seq(), retries_at(&a, a.snd_una)), (iss.wrapping_add(1), 2));
                let sent = if same_ts { 326_000 } else { 327_000 };
                rack_sack(&mut a, sent, 0, &[(1000, 3000), (7000, 10_000)]); assert_eq!(tx(&mut a, sent).seq(), iss.wrapping_add(3001));
                rack_sack(&mut a, sent + 100_000, 0, &[(1000, 4000), (7000, 10_000)]);
                assert_eq!(((a.snd_una, a.snd_nxt), (a.congestion.cwnd(), a.congestion.ssthresh())), (fl, if prr { ((a.prr_in_flight() + a.prr.unwrap().credit()) * 1000, 5000) } else { (2000, 2000) }));
                a.snd_wnd = 1000; assert_eq!((tx(&mut a, sent + 100_000).seq(), retries_at(&a, a.snd_una)), (iss.wrapping_add(1), 3));
            }
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-9.3
//= type=test
//= reason=After initial MSS consumes PRR credit, further timer-marked loss cannot emit without new delivery credit.
//# A segment marked
//# as lost by RACK-TLP MUST NOT be retransmitted until congestion
//# control deems this appropriate.
fn rack_mixed_immediate_deferred_loss_timer_cannot_mint_prr_entry_credit() {
    for iss in [0, u32::MAX - 1999] {
        let (mut a, _) = tlp_baseline_pair(iss); a.config.tlp = false; a.write(&[0x55; 4000]).unwrap();
        for now in [100_000, 200_000, 300_000, 300_000] { packet(&mut a, now); }
        rack_sack(&mut a, 400_000, 0, &[(3000, 4000)]);
        assert_eq!((a.rack.counts().lost, a.rack.deadline, a.sack_recovery.unwrap().entry_pending, a.prr.unwrap().credit()), (2, Some(425_000), true, 1));
        packet(&mut a, 400_000); assert_eq!((a.sack_recovery.unwrap().entry_pending, a.prr.unwrap().credit()), (false, 0));
        let w = a.congestion.cwnd(); a.timeout(425_000).unwrap();
        assert_eq!((a.congestion.cwnd(), a.rack.counts().lost, a.prr.unwrap().credit()), (w, 3, 0)); no_tx(&mut a, 425_000);
    }
}

#[test]
fn rack_burst_push_splits_nofack_and_fallback_matrix() {
    for push in [false, true] {
        let mut a = rack_flight(0); rack_sack(&mut a, 200_000, 10_000, &[]);
        a.congestion = Congestion::new(1000, RecoveryAlgorithm::NewReno, InitialWindow::Iw10, Seq(u32::MAX));
        a.write_with_push(&[0x55; 15_000], push).unwrap();
        for i in 0..10 { if i == 9 { small_tx(&mut a, 200_000, 20); } assert_eq!(tx(&mut a, 200_000).flags() & PSH != 0, push && i == 9); }
        for (now, r) in [(201_000, 12_000), (202_000, 13_000)] { rack_sack(&mut a, now, 10_000, &[(11_000, r)]); assert_eq!(tx(&mut a, now).flags() & PSH, 0); }
        rack_sack(&mut a, 203_000, 13_000, &[]); for i in 0..2 { assert_eq!(tx(&mut a, 203_000).flags() & PSH != 0, push && i == 1); }
    }
    for (iss, holes) in [(0, 1), (0, 2), (u32::MAX - 12_000, 1), (u32::MAX - 12_000, 2)] {
        for push in [false, true] {
            for unsent in [false, true] {
                let mut a = rack_flight(iss); rack_sack(&mut a, 200_000, 10_000, &[]);
                a.write_with_push(&[0x55; 6000], push).unwrap(); tx_n(&mut a, 200_000, 6);
                if unsent { a.write_with_push(&[0x66; 1000], push).unwrap(); }
                rack_sack(&mut a, 300_000, 10_000, &[(10_000 + holes * 1000, 16_000)]);
                for i in 0..holes { small_tx(&mut a, 300_000, 20); let s = tx(&mut a, 300_000); assert_eq!((s.seq(), s.len(), s.flags() & PSH != 0), (s_u(a.iss, 10_001 + i * 1000), 1000, push && !unsent && holes > 1 && i + 1 == holes)); }
                assert_eq!(a.send.pushed(5999, 1), push);
            }
        }
    }
    for iss in [0, u32::MAX - 4999] {
        let mut a = rack_flight(iss);
        rack_sack(&mut a, 200_000, 0, &[(2000, 3000)]); rack_sack(&mut a, 201_000, 0, &[(2000, 3000), (6000, 7000)]);
        rack_sack(&mut a, 202_000, 0, &[(2000, 3000), (6000, 7000), (8000, 9000)]); assert_eq!(a.transport_info().lost, 6); packet(&mut a, 202_000);
        rack_sack(&mut a, 209_000, 0, &[(2000, 4000), (6000, 7000), (8000, 9000)]); assert_eq!((a.transport_info().lost, a.transport_info().reordering), (5, 6));
        packet(&mut a, 209_000); assert_eq!(a.prr.unwrap().credit(), 0);
        rack_sack(&mut a, 209_000, 0, &[(2000, 4000), (6000, 7000), (8000, 9000)]); assert_eq!(a.prr.unwrap().credit(), 0);
        for (now, cum, blks, lost) in [(219_000, 0, &[(2000, 4000), (6000, 7000), (8000, 10_000)][..], 5), (302_000, 1000, &[(2000, 4000), (6000, 7000), (8000, 10_000)], 4), (319_000, 4000, &[(6000, 7000), (8000, 10_000)], 3)] {
            rack_sack(&mut a, now, cum, blks); assert_eq!(a.transport_info().lost, lost);
        }
        rack_sack(&mut a, 329_000, 7000, &[(8000, 10_000)]); rack_sack(&mut a, 429_000, 10_000, &[]);
        let i = a.transport_info(); assert_eq!((i.unacked, i.sacked, i.lost, i.retransmitted, i.recovery), (0, 0, 0, 0, false));
    }
    for iss in [0, u32::MAX - 99] {
        let (mut a, _) = tlp_baseline_pair(iss); a.set_nagle(false); let base = a.send_base;
        send_w(&mut a, 100_000, &[0x55; 2]); for _ in 0..255 { send_w(&mut a, 100_000, &[0x55; 1]); }
        assert!(a.rack.counts().unacked == 256 && a.start_sack_recovery()); rack_sack(&mut a, 200_000, 1, &[(256, 257)]);
        assert!(a.rack.valid() && a.prr.is_some() && (a.snd_una, a.flight(), a.scoreboard.unsacked_bytes(a.snd_una, a.data_high()), a.rack.head_transmission(a.snd_una).unwrap().1) == (s_add(base, 1), 256, 255, 100_000));
    }
    let mut a = rack_flight(0); rack_sack(&mut a, 200_000, 0, &[(7501, 7999)]);
    assert_eq!((a.transport_info().sacked, a.rack.deadline), (0, None)); a.timeout(225_000).unwrap(); assert!(!a.transport_info().recovery);
    rack_sack(&mut a, 300_000, 0, &[(7000, 8000)]); a.timeout(a.rack.deadline.unwrap()).unwrap(); packet(&mut a, 350_000);
    assert_eq!(a.transport_info().sacked, 1); rack_sack(&mut a, 400_000, 7999, &[]); assert_eq!(a.prr.unwrap().credit(), 3);
    let mut a = rack_flight(0); assert!(a.congestion.on_ecn(a.snd_una, a.flight(), a.data_high())); let th = a.congestion.ssthresh();
    rack_sack(&mut a, 200_000, 0, &[(7000, 8000)]); a.timeout(225_000).unwrap(); assert_eq!(a.congestion.ssthresh(), th); packet(&mut a, 225_000);
    let rto = fire_rto(&mut a); assert!(a.prr.is_none() && (a.transport_info().sacked, a.congestion.cwnd()) == (0, 1000));
    packet(&mut a, rto); assert!(a.transport_info().lost > 0);
    let (mut a, mut b) = pair(ConnectionConfig { sack: false, rack: true, prr: true, ..config(4096, 1000) }, 0); assert!(!a.rack_enabled());
    a.write(&[1; 1000]).unwrap(); deliver(&mut a, &mut b, 100); b.immediate_ack(); deliver(&mut b, &mut a, 200);
    assert!(a.transport_info().unacked == 0 && a.prr.is_none());
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-4
//= type=test
//= reason=Peer without negotiated SACK uses NewReno selection with RFC9937 accounting in packets, not RACK detection.
//# The connection MUST use selective acknowledgment (SACK) options
//# [RFC2018], and the sender MUST keep SACK scoreboard information
//# on a per-connection basis ("SACK scoreboard" has the same meaning
//# here as in [RFC6675], Section 3).
//= https://www.rfc-editor.org/rfc/rfc6582#section-1
//= type=test
//= reason=No-SACK NewReno only; initial guard, literal partial deflation, wire repair and RTO have dedicated assertions, not a global enhanced-recovery claim.
//# This document applies to TCP connections that are unable to use the TCP Selective
//# Acknowledgment (SACK) option, either because the option is not locally supported or
//# because the TCP peer did not indicate a willingness to use SACK.
fn rack_peer_without_sack_uses_newreno_selection_with_packet_prr() {
    let cfg = ConnectionConfig { sack: true, rack: true, prr: true, ..config(65_536, 1000) };
    let (mut a, b) = pair_cfg(cfg.clone(), ConnectionConfig { sack: false, ..cfg }, 0, 0, 100_000);
    assert!(a.sack_receive && !a.sack_send); prime_newreno(&mut a); send_n(&mut a, 100_010, 1, 4000, 4);
    let ack = a.snd_una; inject_sack(&mut a, 199_999, b.snd_nxt, ack, ACK, 32_768, &[], &[]);
    let w = (a.snd_wnd >> a.peer_scale) as u16;
    for now in 200_000..200_003 { inject_sack(&mut a, now, b.snd_nxt, ack, ACK, w, &[], &[]); }
    assert!(a.retx_pending && a.prr.is_some() && !a.rack_enabled() && (a.prr.unwrap().counters().1, tx(&mut a, 200_003).seq()) == (1, ack.0));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
//= type=test
//= reason=SACK offered but not taken up by the peer, PRR on, 4 or 16 of 80 segments lost in a row or spread, two more flights unsent behind them; and a captured loss of 8 segments and then 10 of the new data that this recovery sent. Each partial ACK resends the next hole at once, although the duplicate ACKs before it let new data out, and no timeout comes.
//# In this case, retransmit the first unacknowledged segment.
fn prr_without_sack_repairs_each_hole_with_unsent_data_behind() {
    use alloc::collections::{BTreeSet, VecDeque};
    const RTT: u64 = 1_000;
    // Sends what may go out. The peer answers each segment one round trip later, one in `lost` never the first time.
    fn emit(a: &mut Connection, now: u64, base: Seq, lost: &mut BTreeSet<u32>, wire: &mut VecDeque<(u64, u32)>) -> Vec<u32> {
        let sent: Vec<u32> = drain_pkts(a, now).iter().map(|p| Seq(p.seq()).distance_from(base) / 1000).collect();
        wire.extend(sent.iter().filter(|&i| !lost.remove(i)).map(|&i| (now + RTT, i))); sent
    }
    for iss in [0, u32::MAX - 99_999] {
        let row = |losses: u32, step: u32| -> Vec<u32> { (0..losses).map(|i| 20 + i * step).collect() };
        // The last one is from a capture: the second recovery begins as the first one ends, with half as much again out as
        // the window. PRR then allows less than half a packet for each one delivered, so its duplicates soon run out.
        for (flight, total, holes, recoveries) in [(80, 240, row(4, 1), 1), (80, 240, row(4, 12), 1), (80, 240, row(16, 1), 1), (80, 240, row(16, 3), 1), (149, 1040, (0..8).chain(752..762).collect(), 2)] {
            let cfg = ConnectionConfig { sack: true, rack: true, tlp: true, prr: true, congestion_algorithm: CongestionAlgorithm::Cubic, initial_window: InitialWindow::Iw10, nagle: false, ..config(1 << 20, 1000) };
            let (mut a, _) = pair_cfg(cfg, config(1 << 20, 1000), iss, 0, RTT); assert!(a.sack_receive && !a.sack_send);
            let (w, mut now, mut wire) = (u16::MAX, 2 * RTT, VecDeque::new());
            let start = a.snd_una; a.write(&vec![0x55; (flight as usize - 10) * 1000]).unwrap(); emit(&mut a, now, start, &mut BTreeSet::new(), &mut wire);
            while let Some((at, i)) = wire.pop_front() { now = at; ack_off(&mut a, now, start, (i + 1) * 1000, w); emit(&mut a, now, start, &mut BTreeSet::new(), &mut wire); }
            assert_eq!(a.flight(), 0); a.congestion.prr_window(flight * 1000);

            let (base, mut lost, mut have, mut next) = (a.snd_una, holes.iter().copied().collect(), BTreeSet::new(), 0u32);
            a.write(&vec![0x55; total as usize * 1000]).unwrap(); assert_eq!(emit(&mut a, now, base, &mut lost, &mut wire).len(), flight as usize);
            let (mut resent, mut waited) = (Vec::new(), 0);
            while a.snd_una != s_add(base, total * 1000) {
                let Some((at, i)) = wire.pop_front() else {
                    panic!("silence with {holes:?} lost: resent {resent:?}, segment {next} is missing, {} are unsent, credit {}, RTO due in {} us", total - a.snd_nxt.distance_from(base) / 1000, a.prr.map_or(0, |p| p.credit()), a.rto_deadline.unwrap() - now);
                };
                now = at; have.insert(i); let before = next; while have.remove(&next) { next += 1; }
                let unsent = a.snd_nxt.distance_from(base) / 1000;
                ack_off(&mut a, now, base, next * 1000, w); let sent = emit(&mut a, now, base, &mut lost, &mut wire);
                resent.extend(sent.iter().filter(|&&i| i < unsent)); waited += u32::from(next != before && a.congestion.in_recovery() && sent.first() != Some(&next));
            }
            assert_eq!((resent, waited, a.cold.loss_events.timeouts, a.cold.loss_events.reno_recoveries), (holes, 0, 0, recoveries));
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
//= type=test
//= reason=No SACK, PRR on, 40 segments and two of Limited Transmit out, the first two lost, 0 to 18 duplicates before the partial ACK. The next hole leaves at that ACK also where PRR allows nothing, and also if a duplicate comes before the output. PRR counts the resend against later credit. ACKs inside that resend draw nothing. A duplicate can release the suffix only with ordinary PRR credit.
//# In this case, retransmit the first unacknowledged segment.
fn prr_without_sack_gives_the_next_hole_a_packet_and_new_data_none() {
    // PRR's sum of what may be sent, with ssthresh 20 and RecoverFS 42
    let allowed = |delivered: u32| (delivered * 20).div_ceil(42);
    for iss in [0, u32::MAX - 49_999] {
        for (dups, together) in (0..=18).flat_map(|n| [(n, false), (n, true)]) {
            let cfg = ConnectionConfig { sack: true, rack: true, prr: true, initial_window: InitialWindow::Iw10, nagle: false, ..config(1 << 20, 1000) };
            let (mut a, _) = pair_cfg(cfg, config(1 << 20, 1000), iss, 0, 1000); let w = u16::MAX;
            let start = a.snd_una; a.write(&[0x44; 30_000]).unwrap(); drain_pkts(&mut a, 2000);
            for n in 1..=30 { ack_off(&mut a, 3000, start, n * 1000, w); drain_pkts(&mut a, 3000); } assert_eq!((a.flight(), a.congestion.cwnd()), (0, 40_000));

            let base = a.snd_una; a.write(&vec![0x55; 100_000]).unwrap(); assert_eq!(drain_pkts(&mut a, 5000).len(), 40);
            let segments = |a: &mut Connection| -> Vec<u32> { drain_pkts(a, 6000).iter().map(|p| Seq(p.seq()).distance_from(base) / 1000).collect() };
            for new in [40, 41, 0] { ack_off(&mut a, 6000, base, 0, w); assert_eq!(segments(&mut a), [new]); }
            assert_eq!((a.prr.unwrap().counters(), a.prr_target()), ((42, 1, 1), 20));
            let (mut delivered, mut out) = (1, 1);
            for _ in 0..dups { ack_off(&mut a, 6000, base, 0, w); delivered += 1; let n = segments(&mut a).len() as u32; assert_eq!(n, allowed(delivered) - out); out += n; }

            ack_off(&mut a, 6000, base, 1000, w); delivered += 1;
            if together { ack_off(&mut a, 6000, base, 1000, w); delivered += 1; }
            let sent = segments(&mut a); assert_eq!((sent[0], sent.len() as u32), (1, (allowed(delivered) - out).max(1)), "{dups} {together}"); out += sent.len() as u32;
            for _ in 0..6 { ack_off(&mut a, 6000, base, 1000, w); delivered += 1; let n = segments(&mut a).len() as u32; assert_eq!(n, allowed(delivered).saturating_sub(out), "{dups} {together}"); out += n; }
            for part in [250, 500, 750] {
                ack_off(&mut a, 6000, base, 1000 + part, w);
                assert_eq!(a.prr.unwrap().counters().1, u64::from(delivered));
                if together { ack_off(&mut a, 6000, base, 1000 + part, w); delivered += 1; }
                // At equality the reduction branch caps ordinary credit at zero.
                let pipe = a.prr.unwrap().non_sack_pipe(a.prr_in_flight());
                assert!(pipe >= 20);
                if pipe > 20 && allowed(delivered) > out {
                    let repair = tx(&mut a, 6000);
                    assert_eq!((repair.seq(), repair.len()), (s_u(base, 1000 + part), (1000 - part) as usize));
                    out += 1;
                }
                assert_eq!(a.prr.unwrap().counters().2, u64::from(out));
                no_tx(&mut a, 6000);
            }
        }
    }
}

#[test]
fn prr_partial_ack_guarantees_only_the_first_resend_of_a_hole() {
    for (scaling, tso) in [(true, true), (true, false), (false, true), (false, false)] {
        for (shrink_window, shrink_mss) in [(false, false), (true, false), (false, true)] {
            for next in [1000, 1001] {
                let cfg = ConnectionConfig { sack: true, rack: true, tlp: true, prr: true, nagle: false, initial_window: InitialWindow::Iw10, ..config(65_536, 1000) };
                let (w, options) = (u16::MAX, [2, 4, 3, 232, 1, 3, 3, 0]);
                let mut a = Connection::active(tuple(), cfg, 0, 0).unwrap(); packet(&mut a, 0);
                raw_in(&mut a, 10, hdr_b(900, 1, SYN | ACK, w), &options[..if scaling { 8 } else { 4 }], &[]);
                packet(&mut a, 10);
                let base = a.snd_una; ack_a(&mut a, 20, base, w);
                assert_eq!((a.scaling, a.sack_send), (scaling, false));
                if tso {
                    a.write(&[1; 2000]).unwrap();
                    let limits = crate::GsoLimits { max_bytes: 8000, max_segments: 2 };
                    a.transmit_selected_with_gso(30, &mut [0; 4096], true, Some(limits)).unwrap().unwrap();
                    let mut d = a.last_departure.unwrap();
                    assert_eq!(d.segmentation.unwrap().segment_payload_len, 1000);
                    a.with_local_tx(|c, pool| c.accept_reserved_group_in(pool, 30, &mut d, 0, 2000, true));
                } else { send_n(&mut a, 30, 1, 2000, 2); }
                for _ in 0..8 { assert_eq!(send_w(&mut a, 30, &[2; 100]).len(), 100); }
                for _ in 0..3 { ack_a(&mut a, 40, base, w); }
                assert_eq!(tx(&mut a, 40).len(), 1000);
                a.write(&[3; 6000]).unwrap();
                let entries = a.rack.len(); assert!(a.rack.capacity() < 80);
                // Each shorter retry used to split the ledger until PRR disappeared on advance 55.
                for off in 1..=80 {
                    let limit = 1000 - 2 * off as u16;
                    if shrink_mss { a.lower_mss(limit).unwrap(); }
                    ack_off(&mut a, 50, base, off, if shrink_window && off < 55 { limit } else { w });
                    no_tx(&mut a, 50);
                    assert!(a.prr.is_some() && a.rack.len() <= entries + 1);
                }
                ack_off(&mut a, 60, base, next, w);
                assert_eq!(tx(&mut a, 60).seq(), s_u(base, next));
                assert_eq!(a.prr.unwrap().counters(), (10, 2, 2)); no_tx(&mut a, 60);
                if shrink_mss { // The remaining bytes of this original packet have never been resent.
                    ack_off(&mut a, 61, base, next + 840, w);
                    assert_eq!(tx(&mut a, 61).seq(), s_u(base, next + 840)); no_tx(&mut a, 61);
                }
                assert!(a.prr.is_some() && a.rack.len() <= entries + 1);
            }
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
//= type=test
//= reason=Three data segments and a FIN of its own, the first lost, SACK never offered or not taken up. PRR's packets don't include the FIN, so its count of duplicates ends at two; the third one, which the FIN draws, gives the resend its packet all the same.
//# if (prr_out is 0 AND SndCnt is 0) {
//#    // Force a fast retransmit upon entering recovery
//#    SndCnt = SMSS
//# }
fn prr_without_sack_resends_at_the_duplicate_that_its_own_fin_draws() {
    for iss in [0, u32::MAX - 4_500] {
        for offered in [false, true] {
            let cfg = ConnectionConfig { sack: offered, rack: offered, tlp: offered, prr: true, initial_window: InitialWindow::Iw10, nagle: false, ..config(65_536, 1000) };
            let (mut a, mut b) = pair_cfg(cfg, config(65_536, 1000), iss, 0, 10); assert_eq!((a.sack_receive, a.sack_send), (offered, false));
            // The window on a SYN isn't scaled, so an ACK before the loss gives the one that the duplicates repeat.
            a.write(&[0x44; 2000]).unwrap(); drain_to(&mut a, &mut b, 11); drain_to(&mut b, &mut a, 12); assert_eq!(a.flight(), 0);
            a.write(&[0x55; 3000]).unwrap(); let mut sent = drain_pkts(&mut a, 20); a.shutdown().unwrap(); sent.extend(drain_pkts(&mut a, 20));
            assert_eq!(sent.iter().map(|p| (p.len(), p.flags() & FIN)).collect::<Vec<_>>(), [(1000, 0), (1000, 0), (1000, 0), (0, FIN)]);
            for (t, p) in (30..).zip(&sent[1..]) { no_tx(&mut a, t); in_pkt(&mut b, t, p); assert_eq!(del_p(&mut b, &mut a, t).ack(), sent[0].seq()); }
            let again = del_p(&mut a, &mut b, 32); assert_eq!((again.seq(), again.len()), (sent[0].seq(), 1000)); no_tx(&mut a, 32);
            del_p(&mut b, &mut a, 42); assert_eq!((a.state(), a.snd_una), (State::FinWait2, s_add(Seq(iss), 5002)));
            assert_eq!((a.cold.loss_events.reno_recoveries, a.cold.loss_events.timeouts), (1, 0));
        }
    }
}

#[test]
fn prr_without_sack_resends_once_for_surplus_duplicates_with_up_to_three_packets_out() {
    for iss in [0, u32::MAX - 500] {
        for (offered, out, early) in [false, true].into_iter().flat_map(|o| (1..=3).flat_map(move |n| [(o, n, 0), (o, n, 4)])) {
            let cfg = ConnectionConfig { sack: offered, rack: offered, tlp: offered, prr: true, initial_window: InitialWindow::Iw10, nagle: false, ..config(65_536, 1000) };
            let (mut a, _) = pair_cfg(cfg, config(65_536, 1000), iss, 0, 10);
            let (base, w) = (a.snd_una, (a.snd_wnd >> a.peer_scale) as u16); ack_a(&mut a, 11, base, w); send_n(&mut a, 20, 0x55, out * 1000, out);
            for _ in 0..2 { ack_a(&mut a, 30, base, w); no_tx(&mut a, 30); }
            // The third one starts the recovery; `early` more arrive before the resend has left, and new data waits.
            for _ in 0..=early { ack_a(&mut a, 31, base, w); } a.write(&[0x66; 9000]).unwrap();
            let again = tx(&mut a, 32); assert_eq!((again.seq(), again.len()), (base.0, 1000)); no_tx(&mut a, 32);
            for t in 33..63 { ack_a(&mut a, t, base, w); no_tx(&mut a, t); }
            ack_nxt(&mut a, 63, w); assert!(!drain_pkts(&mut a, 63).is_empty());
            assert_eq!((a.cold.loss_events.reno_recoveries, a.cold.loss_events.timeouts), (1, 0));
        }
    }
}

#[test]
fn prr_without_sack_gives_a_packet_to_the_duplicate_that_starts_the_recovery_and_not_to_an_ecn_episode() {
    fn octets(a: &mut Connection, now: u64) -> usize { drain_pkts(a, now).iter().map(Pkt::len).sum() }
    for (offered, data) in [(false, false), (false, true), (true, false), (true, true)] {
        let peer = ConnectionConfig { ecn: true, ..config(65_536, 1000) };
        let cfg = ConnectionConfig { sack: offered, rack: offered, tlp: offered, prr: true, congestion_algorithm: CongestionAlgorithm::Cubic, initial_window: InitialWindow::Iw10, nagle: false, ..peer.clone() };
        let (mut a, _) = pair_cfg(cfg, peer, 0, 0, 10); let mut w = (a.snd_wnd >> a.peer_scale) as u16;
        send_n(&mut a, 11, 0x44, 1000, 1); ack_nxt(&mut a, 12, w); let base = a.snd_una; send_n(&mut a, 20, 0x55, 1000, 1);
        // One packet is out. ECN-Echo comes on data or on a window update, so no duplicate starts the episode.
        let next = a.receive.next(); w += u16::from(!data); inject(&mut a, 30, next, base, ACK | ECE, w, if data { b"data" } else { b"" });
        a.write(&[0x66; 9000]).unwrap(); assert_eq!((a.congestion.ecn_prr_end(), octets(&mut a, 30)), (Some(a.snd_nxt), 0));
        for t in 31..33 { ack_a(&mut a, t, base, w); assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit(), octets(&mut a, t)), ((1, 0, 0), 0, 0)); }
        // The third one starts a recovery, which ends the episode and resends; those after it release nothing.
        ack_a(&mut a, 33, base, w); let again = tx(&mut a, 33); assert_eq!((again.seq(), again.len(), a.prr.unwrap().counters()), (base.0, 1000, (1, 1, 1)));
        for t in 34..64 { ack_a(&mut a, t, base, w); assert_eq!(octets(&mut a, t), 0); }
        assert_eq!((a.congestion.ecn_prr_end(), a.cold.loss_events.reno_recoveries, a.cold.loss_events.timeouts), (None, 1, 0));
    }
}

#[test]
fn prr_without_sack_counts_no_more_duplicates_than_packets_out_less_the_holes() {
    for iss in [0, u32::MAX - 4999] {
        let cfg = ConnectionConfig { sack: true, rack: true, prr: true, initial_window: InitialWindow::Iw10, nagle: false, ..config(65_536, 1000) };
        let (mut a, _) = pair_cfg(cfg, config(65_536, 1000), iss, 0, 100_000);
        prime_newreno(&mut a); send_n(&mut a, 100_010, 0x55, 10_000, 10);
        let (base, w) = (a.snd_una, (a.snd_wnd >> a.peer_scale) as u16);
        for _ in 0..3 { ack_a(&mut a, 200_000, base, w); } assert_eq!((tx(&mut a, 200_000).seq(), a.prr.unwrap().counters()), (base.0, (10, 1, 1)));
        // Nine packets lie behind the hole, so the fourth to the ninth duplicate count and none after them.
        for _ in 4..=9 { ack_a(&mut a, 200_001, base, w); }
        let (counted, cwnd) = (a.prr.unwrap(), a.congestion.cwnd()); assert_eq!((counted.counters(), counted.credit(), cwnd), ((10, 7, 1), 4, 5000));
        for _ in 0..30 { ack_a(&mut a, 200_002, base, w); }
        assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit(), a.congestion.cwnd()), (counted.counters(), 4, cwnd));
        a.write(&[0x66; 20_000]).unwrap(); assert_eq!(drain_pkts(&mut a, 200_003).len(), 4); no_tx(&mut a, 200_003);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc2018#section-2
//= type=test
//# It MUST NOT be sent on non-SYN segments.
//= https://www.rfc-editor.org/rfc/rfc2018#section-4
//= type=test
//= reason=All active/passive permission combinations, both directions and timestamp modes inject kind 4 on accepted non-SYN OOO data. ACK wire output retains only SYN-negotiated kind-5 permission; disabled directions retain data but emit no SACK.
//# If the data receiver has not received a SACK-Permitted option for a given
//# connection, it MUST NOT send SACK options on that connection.
fn sack_negotiation_directional_and_disabled_layout() {
    assert!(!ConnectionConfig::default().sack);
    for active in [false, true] {
        for passive in [false, true] {
            for ts in [false, true] {
                let cfg = ConnectionConfig { sack: active, timestamps: ts, ..config(1024, 128) };
                let mut a = Connection::active(tuple(), cfg.clone(), 100, 0).unwrap(); small_tx(&mut a, 0, 8); assert!(!a.sack_receive);
                let syn_b = packet(&mut a, 0);
                assert_eq!((&syn_b[20..24], &syn_b[syn_b.len() - 4..]), (&[2, 4, 0, 128][..], &[1, 3, 3, 0][..]));
                if active { assert_eq!(&syn_b[24..28], if ts { &[4, 2, 8, 10][..] } else { &[1, 1, 4, 2][..] }); }
                let syn = seg_a(&syn_b); assert_eq!((syn.options.sack_permitted, syn_b.len()), (active, 28 + if ts { 12 } else { 4 * usize::from(active) }));
                let mut b = Connection::passive(reverse(tuple()), ConnectionConfig { sack: passive, ..cfg }, 900, 10, &syn).unwrap();
                assert_eq!(del_p(&mut b, &mut a, 20).o.sack_permitted, active && passive);
                let ack = del_p(&mut a, &mut b, 30); assert!(ack.flags() & SYN == 0 && !ack.o.sack_permitted);
                let data = send_w(&mut a, 31, b"data"); assert!(data.p == b"data" && !data.o.sack_permitted);
                assert_eq!(((a.sack_receive, a.sack_send), (b.sack_receive, b.sack_send)), ((active, active && passive), (active && passive, active && passive)));
                for r in [&mut a, &mut b] {
                    let (perm, next, m) = (r.sack_send, r.receive.next(), ip(reverse(r.tuple())));
                    let mut opts = vec![1; 4]; if ts { opts.extend_from_slice(&[1, 1, 8, 10, 0, 0, 0, 0]); opts.extend_from_slice(&r.ts_recent.to_be_bytes()); }
                    let mut buf = [0; 128];
                    let len = wire::encode(m, Header { source_port: r.tuple.remote.port(), destination_port: r.tuple.local.port(), sequence: s_u(next, 10), acknowledgment: r.snd_una.0, flags: ACK, ae: false, window: 1024, urgent_pointer: 0 }, &opts, b"ooo", &mut buf).unwrap();
                    buf[20..24].copy_from_slice(&[4, 2, 1, 1]); buf[16..18].fill(0);
                    let c = wire::checksum(m, &buf[..len]).unwrap(); buf[16..18].copy_from_slice(&c.to_be_bytes());
                    let inj = wire::parse(m, &buf[..len]).unwrap(); assert!(inj.options.sack_permitted && inj.header.flags & SYN == 0);
                    r.input(40, &inj).unwrap(); let blk = Some((s_u(next, 10), s_u(next, 13)));
                    assert!(r.accepted_metadata && r.sack_send == perm && r.receive.sack_blocks(4)[0] == blk);
                    let ack = tx(r, 41); assert!((ack.ack(), ack.o.sack_blocks[0]) == (next.0, perm.then_some((s_u(next, 10), s_u(next, 13)))) && ack.o.sack_blocks[1..].iter().all(Option::is_none));
                }
            }
        }
    }
}

#[test]
fn sack_passive_budget_disabled_and_simultaneous_open() {
    let (m, mut buf) = (ip(tuple()), [0; 64]);
    let len = wire::encode(m, Header { source_port: 1000, destination_port: 2000, sequence: 100, acknowledgment: 0, flags: SYN, ae: false, window: 1024, urgent_pointer: 0 }, &[2, 4, 0, 128, 1, 1, 4, 2], &[], &mut buf).unwrap();
    let syn = wire::parse(m, &buf[..len]).unwrap();
    let mut b = Connection::passive(reverse(tuple()), ConnectionConfig { sack: true, ..config(1024, 128) }, 900, 10, &syn).unwrap();
    let reply = packet(&mut b, 20); assert_eq!(&reply[20..], &[2, 4, 0, 128, 1, 1, 4, 2]);
    b.input(30, &syn).unwrap(); assert!(packet(&mut b, 40) == reply && b.sack_receive && b.sack_send);

    for sack in [false, true] {
        for ts in [false, true] {
            let bnd = match (ts, sack) { (true, true) => 44, (true, false) => 40, (false, true) => 32, (false, false) => 28 };
            let mut cfg = ConnectionConfig { sack, timestamps: ts, nagle: false, send_ip_payload_limit: bnd - 1, ..config(1024, 128) };
            assert!(matches!(Connection::active(tuple(), cfg.clone(), 100, 0), Err(Error::InvalidArgument)));
            cfg.send_ip_payload_limit = bnd; let mut a = Connection::active(tuple(), cfg.clone(), 100, 0).unwrap();
            let syn_b = packet(&mut a, 0); let exp_len = if ts && sack { 40 } else { bnd as usize }; assert_eq!(syn_b.len(), exp_len);
            let mut b = Connection::passive(reverse(tuple()), cfg, 900, 10, &seg_a(&syn_b)).unwrap();
            assert_eq!(deliver(&mut b, &mut a, 20).len(), exp_len); deliver(&mut a, &mut b, 30);
            let pay = usize::from(bnd) - 20 - if ts { 12 } else { 0 }; assert_eq!(a.mss, pay);
            a.write(&[7; 32]).unwrap(); let d = del_p(&mut a, &mut b, 40);
            assert_eq!((d.raw.len(), &d.p[..], d.raw_opts.len()), (bnd as usize, vec![7; pay].as_slice(), if ts { 12 } else { 0 }));
            a.lower_mss(if ts { 16 } else { 4 }).unwrap(); assert_eq!((a.mss, packet(&mut a, 50).len()), (4, 24 + if ts { 12 } else { 0 }));
        }
    }
    let (mut a, _) = pair(config(1024, 128), 100); prime_newreno(&mut a); a.write(&[1; 512]).unwrap(); for t in 40..44 { packet(&mut a, t); }
    let (una, next, tmr) = (a.snd_una, a.receive.next(), a.rto_deadline);
    for t in 50..53 { inject_sack(&mut a, t, next, una, ACK, 1024, &[], &[(s_u(una, 128), s_u(una, 512))]); }
    assert!(a.retx_pending && (a.rto_deadline, a.send.len()) == (tmr, 512));
    let s = tx(&mut a, 60); assert!(s.seq() == una.0 && s.o.sack_blocks.iter().all(Option::is_none));

    for ts in [false, true] {
        let cfg = ConnectionConfig { sack: true, timestamps: ts, ..config(1024, 128) };
        let (mut a, mut b) = (Connection::active(tuple(), cfg.clone(), 100, 0).unwrap(), Connection::active(reverse(tuple()), cfg, 900, 0).unwrap());
        let (a_syn, b_syn) = (packet(&mut a, 0), packet(&mut b, 0));
        let mut exp = vec![2, 4, 0, 128]; exp.extend_from_slice(if ts { &[4, 2, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0][..] } else { &[1, 1, 4, 2][..] }); exp.extend_from_slice(&[1, 3, 3, 0]);
        assert_eq!((&a_syn[20..], &b_syn[20..]), (exp.as_slice(), exp.as_slice()));
        let dl = fire_rto(&mut a); let retry = packet(&mut a, dl); let mut ro = exp.clone();
        if ts { ro[8..12].copy_from_slice(&((dl / 1_000) as u32).to_be_bytes()); }
        assert_eq!(&retry[20..], ro);
        a.input(dl + 10, &seg_b(&b_syn)).unwrap(); b.input(dl + 10, &seg_a(&a_syn)).unwrap();
        let (ar, br) = (packet(&mut a, dl + 20), packet(&mut b, dl + 20));
        if ts { exp[8..12].copy_from_slice(&(((dl + 20) / 1_000) as u32).to_be_bytes()); }
        assert!(seg_a(&ar).options.sack_permitted && (&ar[20..], &br[20..]) == (exp.as_slice(), exp.as_slice()));
        a.input(dl + 30, &seg_b(&br)).unwrap(); b.input(dl + 30, &seg_a(&ar)).unwrap();
        assert!((a.state, b.state) == (State::Established, State::Established) && a.sack_send && a.sack_receive && b.sack_send && b.sack_receive && !del_p(&mut a, &mut b, dl + 40).o.sack_permitted);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6675#section-4
//= type=test
//= reason=SMSS 128 remains the loss threshold with a piggybacked-SACK budget of 116; 240 and 256 SACKed bytes do not outrank fresh data, but 257 do. Failed encoding does not advance recovery markers.
//# (1.c) IsLost (S2) returns true.
fn sack_nextseg_piggyback_budget_does_not_change_loss_threshold() {
    for cov in [240, 256, 257] {
        let mut a = sack_flight(128, 100, 12); let (una, pt) = (a.snd_una, a.data_high());
        let tail = (s_u(una, 1024), s_u(una, 1024 + cov));
        sack_ack(&mut a, 200, una, &[(s_u(una, 128), s_u(una, 896)), tail]); packet(&mut a, 201); a.write(&[9; 128]).unwrap();
        let next = a.receive.next(); inject_sack(&mut a, 210, s_add(next, 1), s_add(una, 896), ACK, 8192, &[1], &[tail]);
        assert_eq!(a.scoreboard.is_lost(a.snd_una, 128), cov > 256); let rec = a.sack_recovery.unwrap();
        small_noop(&mut a, 211, 8, |a| { let u = a.sack_recovery.unwrap(); (a.snd_nxt, a.rto_deadline, u.high_rxt, u.rescue_rxt, u.pipe) });
        let s = tx(&mut a, 211);
        assert!(s.len() == 116 && s.o.sack_blocks[0].is_some() && (s.seq(), a.sack_recovery.unwrap().recovery_point) == (if cov > 256 { a.snd_una.0 } else { pt.0 }, pt));
        if cov <= 256 { assert_eq!((&s.p[..], a.snd_nxt, a.sack_recovery.unwrap().high_rxt), (&[9; 116][..], s_add(pt, 116), rec.high_rxt)); }
        else { assert_eq!((a.snd_nxt, a.sack_recovery.unwrap().high_rxt), (pt, s_add(a.snd_una, 116))); }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=One SACK ACK leaves pipe 256 under cwnd 512; successive pulls send two packets and stop at credit or window limits. Options clip packets without lowering SMSS credit; failed output preserves pending work and accounting.
//# (3.3) If (cwnd - pipe) >= 1 SMSS, there exists previously unsent data, and
//# the receiver's advertised window allows, transmit up to 1 SMSS of data
//# starting with the octet HighData+1 and update HighData to reflect this
//# transmission, then return to (3.2).
//= https://www.rfc-editor.org/rfc/rfc3042#section-2
//= type=test
//= reason=Non-RACK/non-PRR RFC6675 profile: two-MSS SACK delivery permits two outputs on one ACK, not Reno one-packet credit. Assert total sequence-space flight <= cwnd+2*SMSS, peer-window bound and exhaustion with/without outgoing SACK option clipping.
//# The amount of outstanding data would remain less than or equal to the congestion window
//# plus 2 segments. In other words, the sender can only send two segments beyond the
//# congestion window (cwnd).
//= https://www.rfc-editor.org/rfc/rfc3042#section-2
//= type=test
//= reason=Peer window with one-MSS headroom limits repeated SetPipe admission to one packet; every matrix case checks total flight <= peer window.
//# The receiver's advertised window allows the transmission of the segment.
fn sack_limited_transmit_repeats_setpipe_on_same_ack() {
    for (pig, w, q, pkts) in [(false, 8192, 1024, 2), (true, 8192, 1024, 2), (false, 640, 1024, 1), (false, 8192, 640, 1)] {
        let (mut a, _) = pair(sack_config(128), 100); a.write(&vec![1; q]).unwrap(); for t in 40..44 { packet(&mut a, t); }
        let (una, end, next) = (a.snd_una, a.snd_nxt, a.receive.next()); assert_eq!((a.flight(), a.congestion.cwnd()), (512, 512));
        inject_sack(&mut a, 50, if pig { s_add(next, 1) } else { next }, una, ACK, w, if pig { &[1] } else { &[] }, &[(s_u(una, 128), s_u(una, 384))]);
        assert_eq!((a.recovery_pipe(una), a.duplicate_acks, a.limited_pending), (256, 1, true));
        let b = if pig { 116 } else { 128 };
        for i in 0..pkts {
            small_noop(&mut a, 51, 8, |a| (a.limited_pending, a.snd_nxt, a.limited_sent, a.limited_end, a.rto_deadline));
            let s = tx(&mut a, 51); assert_eq!((s.seq(), s.len(), a.limited_sent, a.limited_end), (s_u(end, i * b), b as usize, (i + 1) * b, Some(a.snd_nxt)));
        }
        assert!(!a.limited_pending); no_tx(&mut a, 52);
        assert!(a.duplicate_acks == 1 && a.recovery_pipe(una) <= a.congestion.cwnd() && a.flight() <= a.snd_wnd && a.flight() <= a.congestion.cwnd() + 2 * a.mss as u32);
    }
}

fn sack_config(mss: u16) -> ConnectionConfig { ConnectionConfig { sack: true, nagle: false, delayed_ack_us: 0, ..config(8192, mss) } }
fn sack_ack(a: &mut Connection, now: Instant, ack: Seq, blocks: &[(u32, u32)]) { inject_sack(a, now, a.receive.next(), ack, ACK, 8192, &[], blocks); }
fn sack_flight(mss: u16, iss: u32, segments: usize) -> Connection {
    let (mut a, mut b) = pair(sack_config(mss), iss);
    for r in 0..segments { a.write(&vec![0x55; mss as usize]).unwrap(); deliver(&mut a, &mut b, 40 + r as u64 * 2); deliver(&mut b, &mut a, 41 + r as u64 * 2); b.read(&mut vec![0; mss as usize]).unwrap(); }
    a.write(&vec![0x77; mss as usize * segments]).unwrap(); for i in 0..segments { packet(&mut a, 100 + i as u64); } a
}

//= https://www.rfc-editor.org/rfc/rfc2018#section-4
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Enabled receiver emits kind 5 after SYN permission; reordered data yields SACK and gap fill removes it.
//# If the data receiver has received a SACK-Permitted option on the SYN for
//# this connection, the data receiver MAY elect to generate SACK options as
//# described below.

//= https://www.rfc-editor.org/rfc/rfc2018#section-4
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Ordinary reordered arrivals schedule immediate ACKs, output includes retained ranges; tests parse emitted ACKs.
//# If the data receiver generates SACK options under any circumstance, it
//# SHOULD generate them under all permitted circumstances.

//= https://www.rfc-editor.org/rfc/rfc2018#section-4
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Ordinary reordered arrivals schedule immediate ACKs, output includes retained ranges; tests parse emitted ACKs.
//# If sent at all, SACK options SHOULD be included in all ACKs which do not ACK
//# the highest sequence number in the data receiver's queue.

//= https://www.rfc-editor.org/rfc/rfc2018#section-4
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Ordinary reordered arrivals schedule immediate ACKs, output includes retained ranges; tests parse emitted ACKs.
//# The receiver SHOULD send an ACK for every valid segment that arrives
//# containing new data, and each of these "duplicate" ACKs SHOULD bear a SACK
//# option.

//= https://www.rfc-editor.org/rfc/rfc2018#section-3
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Wire ACK remains cumulative across SACK reports and advances to end only after gap fill.
//# When missing segments are received, the data receiver acknowledges the data
//# normally by advancing the left window edge in the Acknowledgement Number
//# Field of the TCP header. The SACK option does not change the meaning of the
//# Acknowledgement Number field.

//= https://www.rfc-editor.org/rfc/rfc2018#section-3
//= type=test
//= reason=Verifies Kind 5 SACK reports non-contiguous queued out-of-order segments p2 and p3 and clears once gap fill makes the receive queue contiguous.
//# The SACK option is to be sent by a data receiver to inform the data
//# sender of non-contiguous blocks of data that have been received and
//# queued.

//= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
//= type=test
//= reason=Receiver ACK scheduling applies regardless of sender recovery choice; SACK receive trace polls immediate ACK after reordered data and full gap fill and checks cumulative sequence. Partial-only gap fill is asserted by partial_gap_ack_is_immediate_and_output_is_coalesced.
//# A TCP receiver SHOULD send an immediate duplicate ACK when an out- of-order segment
//# arrives.

//= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
//= type=test
//= reason=Receiver scheduling after reorder/full gap fill is directly observed in SACK wire trace, with expected cumulative ACK sequence. Applies regardless of local sender recovery profile; partial-only gap fill is asserted by partial_gap_ack_is_immediate_and_output_is_coalesced.
//# Out-of-order data segments SHOULD be acknowledged immediately, in order to accelerate
//# loss recovery.

//= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
//= type=test
//= reason=Receiver scheduling after reorder/full gap fill is directly observed in SACK wire trace, with expected cumulative ACK sequence. Applies regardless of local sender recovery profile; partial-only gap fill is asserted by partial_gap_ack_is_immediate_and_output_is_coalesced.
//# To trigger the fast retransmit algorithm, the receiver SHOULD send an immediate
//# duplicate ACK when it receives a data segment above a gap in the sequence space.

//= https://www.rfc-editor.org/rfc/rfc2883#section-2
//= type=test
//= reason=D-SACK alters option contents only; cumulative ACK still follows receive frontier and ACK scheduling remains normal TCP.
//# This document does not make any changes to TCP's use of the
//# cumulative acknowledgement field, or to the TCP receiver's decision
//# of *when* to send an acknowledgement packet.

//= https://www.rfc-editor.org/rfc/rfc2883#section-2
//= type=test
//= reason=Existing SACK negotiation gates duplicate reports, no separate D-SACK capability flag or handshake option.
//# The use of D-SACK does not require separate negotiation between a TCP
//# sender and receiver that have already negotiated SACK capability.

//= https://www.rfc-editor.org/rfc/rfc2883#section-4
//= type=test
//= reason=Planning/retry does not consume pending report; successful SACK-bearing ACK consumes it once. Second identical report requires fresh duplicate recording.
//# (2) Each duplicate contiguous sequence of data received is reported
//# in at most one D-SACK block.  (I.e., the receiver sends two identical
//# D-SACK blocks in subsequent packets only if the receiver receives two
//# duplicate segments.)

//= https://www.rfc-editor.org/rfc/rfc2883#section-4
//= type=test
//= reason=Pending raw duplicate occupies first block, ahead of containing/other ordinary SACK ranges; option budget may decline duplicate report, not mislabel an ordinary block as DSACK.
//# When D-SACK is used, the
//# first block of the SACK option should be a D-SACK block specifying
//# the sequence numbers for the duplicate segment that triggers the
//# acknowledgement.
#[test]
fn sack_receiver_reorder_gap_fill_and_dsack_transaction() {
    for iss in [100, u32::MAX - 20] {
        let (mut a, mut b) = pair(sack_config(128), iss);
        a.write(&[1; 384]).unwrap();
        let (p1, p2, p3) = (tx(&mut a, 40), tx(&mut a, 41), tx(&mut a, 42));
        let st = p1.seq();
        in_pkt(&mut b, 50, &p2);
        let s1 = tx(&mut b, 51);
        assert_eq!((s1.ack(), s1.o.sack_blocks[0]), (st, Some((st.wrapping_add(128), st.wrapping_add(256)))));
        in_pkt(&mut b, 52, &p3); packet(&mut b, 53); in_pkt(&mut b, 54, &p3); small_tx(&mut b, 55, 20);
        assert_eq!(tx(&mut b, 55).o.sack_blocks[..2], [Some((st.wrapping_add(256), st.wrapping_add(384))), Some((st.wrapping_add(128), st.wrapping_add(384)))]);
        b.immediate_ack();
        assert_eq!(tx(&mut b, 56).o.sack_blocks[0], Some((st.wrapping_add(128), st.wrapping_add(384))));
        in_pkt(&mut b, 57, &p1);
        let s4 = tx(&mut b, 58);
        assert!(s4.ack() == st.wrapping_add(384) && s4.o.sack_blocks.iter().all(Option::is_none));
        b.read(&mut [0; 384]).unwrap(); in_pkt(&mut b, 59, &p1); assert!(!b.accepted_metadata);
        assert_eq!(tx(&mut b, 60).o.sack_blocks[0], Some((st, st.wrapping_add(128))));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc2018#section-4
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Output uses available TCP/path option budget; tests assert 4 ordinary slots or 3 with timestamps, payload clipping and failed-output rollback.
//# * The data receiver SHOULD include as many distinct SACK blocks as possible
//# in the SACK option.
fn sack_options_budget_ts_payload_fin_and_failed_output() {
    for timestamps in [false, true] {
        let (mut a, _) = pair(ConnectionConfig { timestamps, send_ip_payload_limit: 160, ..sack_config(128) }, 100);
        let (next, una) = (a.receive.next(), a.snd_una);
        for (i, off) in [10, 30, 50, 70].into_iter().enumerate() { inject_sack(&mut a, 1000 + i as u64, s_add(next, off), una, ACK, 8192, &[1; 5], &[]); packet(&mut a, 1000 + i as u64); }
        inject_sack(&mut a, 2000, s_add(next, 70), una, ACK, 8192, &[1; 5], &[]);
        a.write(&[2; 128]).unwrap(); a.shutdown().unwrap();
        small_noop(&mut a, 3000, 20, |a| (a.snd_nxt, a.fin_sequence, a.now, a.rto_deadline, a.last_ack_sent));
        let s1 = tx(&mut a, 3000);
        assert!(s1.raw.len() <= 160 && (s1.o.sack_blocks.iter().flatten().count(), s1.len(), s1.flags() & (FIN | PSH)) == (if timestamps { 3 } else { 4 }, a.mss - if timestamps { 28 } else { 36 }, 0));
        let s2 = tx(&mut a, 4000);
        assert_eq!((s2.flags() & (FIN | PSH), a.fin_sequence), (FIN | PSH, Some(Seq(s2.seq()).wrapping_add(s2.len() as u32))));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Validated negotiated ACKs, including reordered ACKs, update live in-flight ranges; malformed/future/DSACK-only blocks cannot count as fresh delivery.
//# Upon the receipt of any ACK containing SACK information, the scoreboard MUST
//# be updated via the Update () routine.
//= https://www.rfc-editor.org/rfc/rfc2883#section-4.3
//= type=test
//= reason=Wrapped prior-cycle D-SACK below UNA or within already-SACKed data remains advisory during RACK/PRR recovery: no send storage release, UNA advance, congestion undo, new delivery or RTT credit. Reordering adaptation is bounded; duplicate reports cannot authenticate a sequence cycle.
//# TCP senders receiving D-SACK blocks should be aware that a segment
//# reported as a duplicate segment could possibly have been from a prior
//# cycle through the sequence number space.
fn sack_invalid_future_out_of_bounds_ack_and_dsack_are_not_delivery() {
    let mut a = sack_flight(128, 100, 6);
    let (una, end, next, timer) = (a.snd_una, a.data_high(), a.receive.next(), a.rto_deadline);
    for (i, (ack, blk)) in [
        (s_add(end, 1), (s_u(una, 128), end.0)), (s_add(una, 0u32.wrapping_sub(a.max_snd_wnd + 1)), (s_u(una, 128), end.0)),
        (una, (s_u(una, 128), s_u(end, 1))), (una, (end.0, una.0)), (una, (una.0, una.0)),
        (una, (s_u(una, 1 << 31), end.0)), (una, (s_u(una, u32::MAX - 9), una.0)),
    ].into_iter().enumerate() {
        inject_sack(&mut a, 200 + i as u64, next, ack, ACK, 8192, &[], &[blk]);
        assert!(a.duplicate_acks == 0 && a.sack_recovery.is_none() && a.scoreboard.pipe(una, end, una, 128) == end.distance_from(una));
    }
    assert_eq!((a.rto_deadline, a.send.len()), (timer, 768));
    sack_o(&mut a, 220, una, 0, &[(140, 150), (128, 256)]); assert_eq!(a.duplicate_acks, 1);
    sack_o(&mut a, 221, una, 0, &[(140, 150), (128, 256)]); assert_eq!((a.duplicate_acks, a.send.len()), (1, 768));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6675#section-4
//= type=test
//= reason=Negotiated non-RACK/non-PRR SACK; full-budget and piggybacked-SACK regressions exercise lost/new/speculative/rescue priority. IsLost uses SMSS independently of output clipping; markers commit only after encoding.
//# NextSeg () MUST return the
//# sequence number range of the next segment that is to be
//# transmitted, per the following rules:
//= https://www.rfc-editor.org/rfc/rfc2018#section-8
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Only validated cumulative ACK calls SendBuffer::acknowledge; test asserts 1024 bytes retained across selective recovery and zero only after full ACK.
//# Since the data receiver may later discard data reported in a SACK option,
//# the sender MUST NOT discard data before it is acknowledged by the
//# Acknowledgment Number field in the TCP header.
//= https://www.rfc-editor.org/rfc/rfc6675#section-4
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Update/IsLost/SetPipe are byte-range scoreboard functions; NextSeg is in poll-driven output selection, not a literal function. Focused scoreboard reference and priority tests provide behavioral evidence.
//# For the purposes of the algorithm defined in this document, the scoreboard
//# SHOULD implement the following functions:
//= https://www.rfc-editor.org/rfc/rfc6675#section-4
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. SACK updates never release send bytes; cumulative ACK is the release path and is asserted separately.
//# Note: SACK information is advisory and therefore SACKed data MUST NOT be
//# removed from the TCP's retransmission buffer until the data is cumulatively
//# acknowledged [RFC2018].
//= https://www.rfc-editor.org/rfc/rfc6675#section-4
//= type=test
//= reason=Negotiated non-RACK/non-PRR SACK; lowest_hole uses SMSS for IsLost and output is clipped to the packet budget. Integrated 240/256/257-byte SACK cases verify the strict loss threshold and fresh-data priority with SMSS 128 and budget 116.
//# (1) If there exists a smallest unSACKed sequence number 'S2' that meets the
//# following three criteria for determining loss, the sequence range of one
//# segment of up to SMSS octets starting with S2 MUST be returned.
//= https://www.rfc-editor.org/rfc/rfc6675#section-4
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. No remaining permitted candidate yields Ok(None); rescue test separately denies repeated rescue.
//# (5) If the conditions for each of (1), (2), (3), and (4) are not met, then
//# NextSeg () MUST indicate failure, and no segment is returned.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Exclusive recovery boundary is cumulatively ACKed; recovery terminates, send storage releases and cwnd is deflated.
//# (A) An incoming cumulative ACK for a sequence number greater than
//# RecoveryPoint signals the end of loss recovery, and the loss recovery phase
//# MUST be terminated.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Output uses scoreboard lowest/tail-hole selection and fails without a candidate; test checks multiple output ranges then Ok(None).
//# (C.1) The scoreboard MUST be queried via NextSeg () for the sequence number
//# range of the next segment to transmit (if any), and the given segment sent.
//= https://www.rfc-editor.org/rfc/rfc2018#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Equivalent byte-range strategy skips SACKed intervals in retransmission selection; test sends only missing offsets 0 and 256. RTO intentionally clears advice.
//# After the SACKed bit is turned on (as the result of processing a received
//# SACK option), the data sender will skip that segment during any later
//# retransmission.
//= https://www.rfc-editor.org/rfc/rfc2018#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Byte buffer is retained across SACKs and released only by cumulative ACK.
//# A segment will not be dequeued and its buffer freed until the left window
//# edge is advanced over it.
//= https://www.rfc-editor.org/rfc/rfc6675#section-4
//= type=test
//= reason=Negotiated non-RACK/non-PRR SACK; lowest_hole uses SMSS for IsLost and output is clipped to the packet budget. Integrated 240/256/257-byte SACK cases verify the strict loss threshold and fresh-data priority with SMSS 128 and budget 116.
//# (1.a) S2 is greater than HighRxt.
//= https://www.rfc-editor.org/rfc/rfc6675#section-4
//= type=test
//= reason=Negotiated non-RACK/non-PRR SACK; lowest_hole uses SMSS for IsLost and output is clipped to the packet budget. Integrated 240/256/257-byte SACK cases verify the strict loss threshold and fresh-data priority with SMSS 128 and budget 116.
//# (1.b) S2 is less than the highest octet covered by any received SACK.
//= https://www.rfc-editor.org/rfc/rfc6675#section-4
//= type=test
//= reason=Negotiated non-RACK/non-PRR SACK; lowest_hole uses SMSS for IsLost and output is clipped to the packet budget. Integrated 240/256/257-byte SACK cases verify the strict loss threshold and fresh-data priority with SMSS 128 and budget 116.
//# (1.c) IsLost (S2) returns true.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Entry records SND.NXT as a fixed boundary; a cumulative ACK at that exclusive boundary ends recovery.
//# (4.1) RecoveryPoint = HighData When the TCP sender receives a cumulative ACK
//# for this data octet, the loss recovery phase is terminated.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. entry_pending retransmits snd_una regardless of advisory SACK, bounded by real data high, output and peer window; sack_entry_retransmits_sacked_head_transactionally checks committed exclusive HighRxt/RescueRxt and SetPipe after success, not failure.
//# (4.3) Retransmit the first data segment presumed dropped -- the segment
//# starting with sequence number HighACK + 1. To prevent repeated
//# retransmission of the same data or a premature rescue retransmission, set
//# both HighRxt and RescueRxt to the highest sequence number in the
//# retransmitted segment.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Entry initializes pipe from scoreboard and successful entry retransmission recomputes SetPipe with committed HighRxt, including when advisory SACK covers the head.
//# (4.4) Run SetPipe () Set a "pipe" variable to the number of outstanding
//# octets currently "in the pipe"; this is the data which has been sent by the
//# TCP sender but for which no cumulative or selective acknowledgment has been
//# received and the data has not been determined to have been dropped in the
//# network. It is assumed that the data is still traversing the network path.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. No candidate returns no segment; multiloss and rescue tests assert Ok(None).
//# If NextSeg () returns failure (no data to send), return without sending
//# anything (i.e., terminate steps C.1 -- C.5).
//= https://www.rfc-editor.org/rfc/rfc6675#section-6
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Optional timer variant uses the shared successful-retransmission commit path. sack_multiloss_selective_recovery_and_transactional_entry asserts exact send_time+rto after both retransmissions, failed-output stability and nonadvancing-SACK nonrestart; sack_rto_discards_advice_retransmits_head_and_guards_epoch checks entry and expiry.
//# Therefore, we give implementers the latitude to use the standard
//# [RFC6298]-style RTO management or, optionally, a more careful variant that
//# re-arms the RTO timer on each retransmission that is sent during recovery
//# MAY be used.
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.3
//= type=test
//= reason=Recommendation to employ multi-loss recovery: default NewReno handles partial ACKs; opt-in negotiated SACK repairs multiple holes. These tests evidence algorithm selection and multi-loss repair only, not every section4.3 general bound (TODOs remain).
//# We RECOMMEND that TCP implementors employ some form of advanced loss recovery that can
//# cope with multiple losses in a window of data. The algorithms detailed in [RFC3782] and
//# [RFC3517] conform to the general principles outlined above. We note that while these are
//# not the only two algorithms that conform to the above general principles these two
//# algorithms have been vetted by the community and are currently on the Standards Track.
fn sack_multiloss_selective_recovery_and_transactional_entry() {
    for iss in [100, u32::MAX - 1000] {
        let mut a = sack_flight(128, iss, 8);
        let (una, point) = (a.snd_una, a.data_high());
        let blks = [(s_u(una, 128), s_u(una, 256)), (s_u(una, 384), point.0)];
        sack_ack(&mut a, 200, una, &blks);
        let (rec, orig_dl) = (a.sack_recovery.unwrap(), a.rto_deadline);
        assert!(rec.entry_pending && rec.high_rxt == una);
        small_tx(&mut a, 201, 8);
        assert!(a.rto_deadline == orig_dl && a.sack_recovery.unwrap().entry_pending && a.sack_recovery.unwrap().rescue_rxt.is_none());
        let f1 = tx(&mut a, 201);
        assert_eq!((f1.seq(), f1.len(), a.rto_deadline, a.sack_recovery.unwrap().high_rxt), (una.0, 128, Some(201 + a.rto()), s_add(una, 128)));
        let dl1 = a.rto_deadline; small_tx(&mut a, 202, 8); assert_eq!(a.rto_deadline, dl1);
        let f2 = tx(&mut a, 202);
        assert_eq!((f2.seq(), f2.len(), a.rto_deadline), (s_u(una, 256), 128, Some(202 + a.rto())));
        let dl2 = a.rto_deadline; sack_ack(&mut a, 203, una, &blks);
        assert_eq!((a.snd_una, a.rto_deadline), (una, dl2));
        no_tx(&mut a, 203); assert_eq!((a.send.len(), a.acknowledged), (1024, 1024));
        sack_ack(&mut a, 210, point, &[]); assert!(a.sack_recovery.is_none() && (a.send.len(), a.congestion.cwnd()) == (0, 256));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Non-RACK/non-PRR entry with a valid SACKed head retransmits snd_una across wrap, clips to output/peer/data limits, and commits exclusive HighRxt/RescueRxt and recomputed pipe only after successful encoding.
//# (4.3) Retransmit the first data segment presumed dropped -- the segment
//# starting with sequence number HighACK + 1. To prevent repeated
//# retransmission of the same data or a premature rescue retransmission, set
//# both HighRxt and RescueRxt to the highest sequence number in the
//# retransmitted segment.
fn sack_entry_retransmits_sacked_head_transactionally() {
    for iss in [100, u32::MAX - 1000] {
        for (tail, w, ooo, exp) in [(1024, 8192, false, 128), (1024, 63, false, 63), (1024, 8192, true, 116), (31, 8192, false, 31)] {
            let mut a = sack_flight(128, iss, 8); a.scaling = false;
            let una = s_add(a.data_high(), 0u32.wrapping_sub(tail));
            sack_ack(&mut a, 190, una, &[]);
            if ooo { let s = s_add(a.receive.next(), 10); inject_sack(&mut a, 191, s, una, ACK, w, b"ooo", &[]); }
            let seq = a.receive.next();
            for (i, sz) in [8, 16, 24].into_iter().enumerate() { inject_sack(&mut a, 200 + i as u64, seq, una, ACK, w, &[], &[(una.0, s_u(una, sz))]); }
            assert_eq!(a.scoreboard.ranges(), &[(una, s_add(una, 24))]);
            assert!(a.sack_recovery.unwrap().entry_pending);
            small_noop(&mut a, 203, 8, |a| { let r = a.sack_recovery.unwrap(); (r.high_rxt, r.rescue_rxt, r.pipe, r.entry_pending, a.rto_deadline) });
            let s = tx(&mut a, 204);
            let (rec, end) = (a.sack_recovery.unwrap(), s_add(una, exp as u32));
            assert_eq!((s.seq(), &s.p[..]), (una.0, &[0x77; 128][..exp]));
            assert!(!rec.entry_pending && (rec.high_rxt, rec.rescue_rxt, rec.pipe, a.scoreboard.ranges()) == (end, Some(end), a.recovery_pipe(end), &[(una, s_add(una, 24))][..]));
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Non-RACK/non-PRR recovery sends new bytes beyond fixed RecoveryPoint, SACKs their suffix, exits with advice retained across wrap, recomputes pipe and uses retained advice to trigger later recovery on one new SACK ACK.
//# Any information contained in the scoreboard for sequence numbers greater
//# than the new value of HighACK SHOULD NOT be cleared when leaving the loss
//# recovery phase.
fn sack_recovery_exit_retains_new_data_advice_for_later_recovery() {
    for iss in [100, u32::MAX - 1800] {
        let mut a = sack_flight(128, iss, 12);
        let (una, pt) = (a.snd_una, a.data_high());
        a.write(&[9; 512]).unwrap();
        sack_ack(&mut a, 200, una, &[(s_u(una, 128), pt.0)]); packet(&mut a, 201);
        for i in 0..4 { let s = tx(&mut a, 202 + i); assert_eq!((s.seq(), &s.p[..], a.sack_recovery.unwrap().recovery_point), (s_u(pt, i as u32 * 128), &[9; 128][..], pt)); }
        let ret = (s_add(pt, 128), s_add(pt, 512));
        sack_ack(&mut a, 210, una, &[(ret.0.0, ret.1.0)]);
        assert_eq!(a.sack_recovery.unwrap().pipe, a.recovery_pipe(a.sack_recovery.unwrap().high_rxt));
        sack_ack(&mut a, 211, pt, &[]);
        assert!(a.sack_recovery.is_none() && !a.congestion.in_recovery() && (a.scoreboard.ranges(), a.send.len(), a.recovery_pipe(pt)) == (&[ret][..], 512, 0));
        assert_eq!(send_w(&mut a, 212, &[8; 128]).seq(), ret.1.0);
        let high = a.snd_nxt; sack_ack(&mut a, 213, pt, &[(ret.1.0, high.0)]);
        let rec = a.sack_recovery.unwrap();
        assert!(rec.entry_pending && (rec.recovery_point, rec.pipe, a.scoreboard.ranges()) == (s_add(pt, 640), 0, &[(ret.0, s_add(pt, 640))][..]));
        let s3 = tx(&mut a, 214); assert_eq!((s3.seq(), &s3.p[..]), (pt.0, &[9; 128][..]));
    }
}

//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. A single ACK carrying three one-byte discontiguous SACK ranges starts recovery immediately and emits one SMSS starting at snd_una regardless of advisory SACK edges.
//# (2) If DupAcks < DupThresh but IsLost (HighACK + 1) returns true --
//# indicating at least three segments have arrived above the current cumulative
//# acknowledgment point, which is taken to indicate loss -- go to step (4).

//= https://www.rfc-editor.org/rfc/rfc2018#section-5
//= type=test
//= reason=Asserts sender SACK recovery and cumulative ACK advancement handle unaligned 1-byte SACK blocks and partial 7-byte ACKs against 128-byte segments without difficulty.
//# If the data sender performs re-packetization
//# before retransmission, the block boundaries in a SACK option that it
//# receives may not fall on boundaries of segments in the retransmission
//# queue; however, this does not pose a serious difficulty for the
//# sender.
#[test]
fn sack_discontiguous_evidence_and_unaligned_retransmit() {
    let mut a = sack_flight(128, 100, 8); let una = a.snd_una;
    sack_o(&mut a, 200, una, 0, &[(17, 18), (91, 92), (201, 202)]); assert!(a.sack_recovery.is_some());
    let s1 = tx(&mut a, 201); assert_eq!((s1.seq(), s1.len()), (una.0, 128));
    sack_o(&mut a, 202, una, 7, &[]);
    assert_eq!((a.snd_una, a.send.len(), a.sack_recovery.unwrap().recovery_point), (s_add(una, 7), 1017, s_add(una, 1024)));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. New SACK evidence increments once even on duplex/window-changing ACK; repeated blocks do not earn new credit.
//# If the incoming ACK is a duplicate acknowledgment per the definition in
//# Section 2 (regardless of its status as a cumulative acknowledgment), and the
//# TCP is not currently in loss recovery, the TCP MUST increase DupAcks by one
//# and take the following steps:
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated non-RACK/non-PRR SACK; each output poll recomputes SetPipe and sends up to the packet budget while SMSS credit and peer window permit. Integrated tests exhaust two-SMSS credit from one ACK, check window/option limits and failed-output rollback.
//# (3) The TCP MAY transmit previously unsent data segments as per Limited
//# Transmit [RFC5681], except that the number of octets which may be sent is
//# governed by pipe and cwnd as follows:
//= https://www.rfc-editor.org/rfc/rfc6675#section-2
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. New in-flight SACK bytes qualify even when ACK carries duplex data or changes window; advancing-ACK test separately checks reset then increment.
//# For the purposes of this specification, we define a "duplicate
//# acknowledgment" as a segment that arrives carrying a SACK block that
//# identifies previously unacknowledged and un-SACKed octets between HighACK
//# and HighData. Note that an ACK which carries new SACK data is counted as a
//# duplicate acknowledgment under this definition even if it carries new data,
//# changes the advertised window, or moves the cumulative acknowledgment point,
//# which is different from the definition of duplicate acknowledgment in
//# [RFC5681].
//= https://www.rfc-editor.org/rfc/rfc6675#section-2
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Threshold is three fresh-evidence ACKs; recovery starts on third, not repeated SACK blocks.
//# Per [RFC5681], this threshold is defined to be 3 duplicate acknowledgments.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Three fresh evidence ACKs start recovery; repeated evidence is not counted.
//# (1) If DupAcks >= DupThresh, go to step (4).
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Limited-transmit pipe passes snd_una (exclusive HighACK) as high_rxt.
//# (3.1) Set HighRxt to HighACK.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated non-RACK/non-PRR SACK; each output poll recomputes SetPipe and sends up to the packet budget while SMSS credit and peer window permit. Integrated tests exhaust two-SMSS credit from one ACK, check window/option limits and failed-output rollback.
//# (3.2) Run SetPipe ().
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated non-RACK/non-PRR SACK; each output poll recomputes SetPipe and sends up to the packet budget while SMSS credit and peer window permit. Integrated tests exhaust two-SMSS credit from one ACK, check window/option limits and failed-output rollback.
//# (3.3) If (cwnd - pipe) >= 1 SMSS, there exists previously unsent data, and
//# the receiver's advertised window allows, transmit up to 1 SMSS of data
//# starting with the octet HighData+1 and update HighData to reflect this
//# transmission, then return to (3.2).
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Event input returns; output is poll-driven and repeated evidence gives no extra credit.
//# (3.4) Terminate processing of this ACK.
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
//= type=test
//= reason=Negotiated SACK (non-RACK/non-PRR test profile): empty/repeated SACK grants no Limited Transmit output; new SACK including duplex data grants one packet. No assertion that bare non-SACK DupACKs are SACK delivery.
//# Note that a sender using SACK [RFC2018] MUST NOT send new data unless the incoming
//# duplicate acknowledgment contains new SACK information.
//= https://www.rfc-editor.org/rfc/rfc5681#section-2
//= type=test
//= reason=Negotiated SACK fresh byte evidence defines duplicate ACK, including duplex input; repeated/no SACK cannot grant new credit. Non-SACK five-predicate definition remains TODO.
//# Alternatively, a TCP that utilizes selective acknowledgments (SACKs) [RFC2018, RFC2883]
//# can leverage the SACK information to determine when an incoming ACK is a "duplicate"
//# (e.g., if the ACK contains previously unknown SACK information).
//= https://www.rfc-editor.org/rfc/rfc3042#section-2
//= type=test
//= reason=Empty and repeated SACK produce no fresh packet. Newly SACKed sent ranges grant new sequence data, including a duplex ACK; tests hold cwnd constant.
//# Note: If the connection is using selective acknowledgments [RFC2018], the data sender MUST
//# NOT send new segments in response to duplicate ACKs that contain no new SACK information,
//# as a misbehaving receiver can generate such ACKs to trigger inappropriate transmission of
//# data segments.
//= https://www.rfc-editor.org/rfc/rfc3042#section-2
//= type=test
//= reason=Both fresh SACK ACKs and their Limited Transmit output preserve the original cwnd.
//# The congestion window (cwnd) MUST NOT be changed when these new segments are transmitted.
fn sack_limited_transmit_requires_new_evidence_including_duplex_ack() {
    let (mut a, _) = pair(sack_config(128), 100); send_n(&mut a, 40, 1, 1024, 4);
    let (cwnd, una, end, next) = (a.congestion.cwnd(), a.snd_una, a.snd_nxt, a.receive.next());
    sack_ack(&mut a, 50, una, &[]); no_tx(&mut a, 51);
    inject_sack(&mut a, 52, next, una, ACK, 8000, b"duplex", &[(s_u(una, 128), s_u(una, 256))]);
    assert_eq!((a.duplicate_acks, a.congestion.cwnd()), (1, cwnd));
    assert_eq!((tx(&mut a, 53).seq(), a.limited_sent, a.congestion.cwnd()), (end.0, 128, cwnd));
    sack_o(&mut a, 54, una, 0, &[(128, 256)]); no_tx(&mut a, 55);
    sack_o(&mut a, 56, una, 0, &[(256, 384)]); packet(&mut a, 57); assert_eq!((a.limited_sent, a.congestion.cwnd()), (256, cwnd));
    sack_ack(&mut a, 58, una, &[(s_u(una, 384), end.0)]); assert!(a.sack_recovery.is_some() && a.congestion.ssthresh() == 256);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc2018#section-5.1
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Congestion controller halves eligible flight, excludes limited bytes and avoids duplicate ECN reductions. This cites integration, not all congestion-control recommendations.
//# However, the congestion control algorithms present in the de facto standard
//# TCP implementations MUST be preserved [Stevens94].
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Congestion on_sack_recovery sets cwnd=ssthresh=half eligible flight with RFC5681 minimum; outstanding limited bytes excluded even after partial ACK. ECN epoch guards prevent second reduction.
//# (4.2) ssthresh = cwnd = (FlightSize / 2) The congestion window (cwnd) and
//# slow start threshold (ssthresh) are reduced to half of FlightSize per
//# [RFC5681]. Additionally, note that [RFC5681] requires that any segments sent
//# as part of the Limited Transmit mechanism not be counted in FlightSize for
//# the purpose of the above equation.
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
//= type=test
//= reason=Non-SACK third DupACK threshold uses flight minus limited_sent; wire assertion flight=24, limited=8, ssthresh=8 at MSS4. Negotiated SACK partial advancing ACK trace additionally retains unacknowledged Limited Transmit exclusion. ECN reduction epoch sharing is separately scoped.
//# When the third duplicate ACK is received, a TCP MUST set ssthresh to no more than the
//# value given in equation (4).
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
//= type=test
//= reason=Non-SACK third DupACK threshold uses flight minus limited_sent; wire assertion flight=24, limited=8, ssthresh=8 at MSS4. Negotiated SACK partial advancing ACK trace additionally retains unacknowledged Limited Transmit exclusion. ECN reduction epoch sharing is separately scoped.
//# When [RFC3042] is in use, additional data sent in limited transmit MUST NOT be included
//# in this calculation.
fn sack_advancing_ack_keeps_unacked_limited_bytes_out_of_reduction() {
    let (mut a, _) = pair(sack_config(128), 100); send_n(&mut a, 40, 1, 1024, 4);
    let una = a.snd_una;
    sack_o(&mut a, 50, una, 0, &[(128, 256)]); packet(&mut a, 51);
    sack_o(&mut a, 52, una, 0, &[(256, 384)]); packet(&mut a, 53); assert_eq!(a.limited_sent, 256);
    let end = a.snd_nxt; sack_ack(&mut a, 54, s_add(una, 64), &[(s_u(una, 128), end.0)]);
    assert!(a.sack_recovery.is_some() && (a.limited_sent, a.congestion.ssthresh()) == (256, 256));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6675#section-5.1
//= type=test
//# RecoveryPoint MUST be set to HighData.
//= https://www.rfc-editor.org/rfc/rfc2018#section-5.1
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Timeout clears scoreboard and RTO sends left edge before acting on fresh SACKs. Implementation satisfies even the original stronger wording; verified erratum 1610 changes MUST to SHOULD, rejected erratum 6602 is not applied.
//# Because the data receiver is allowed to discard SACKed data, when a
//# retransmit timeout occurs the data sender MUST ignore prior SACK information
//# in determining which data to retransmit.
//= https://www.rfc-editor.org/rfc/rfc2018#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Timeout clears advisory ranges; test observes full pipe after timeout.
//# After a retransmit timeout the data sender SHOULD turn off all of the SACKed
//# bits, since the timeout might indicate that the data receiver has reneged.
//= https://www.rfc-editor.org/rfc/rfc2018#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. sack_rto_discards_advice_retransmits_head_and_guards_epoch accepts a valid first SACK block covering snd_una through data_high before RTO, then verifies wire head sequence/payload and guard after timeout clears advice.
//# The data sender MUST retransmit the segment at the left edge of the window
//# after a retransmit timeout, whether or not the SACKed bit is on for that
//# segment.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5.1
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Clears prior advice and sends the head. Erratum 1610 permits a weaker SHOULD but implementation takes conservative clearing path.
//# As a result, [RFC2018] suggests that a TCP sender SHOULD expunge the SACK
//# information gathered from a receiver upon a retransmission timeout (RTO)
//# "since the timeout might indicate that the data receiver has reneged."
//# Additionally, a TCP sender MUST "ignore prior SACK information in
//# determining which data to retransmit." However, since the publication of
//# [RFC2018], this has come to be viewed by some as too strong.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5.1
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. The timeout sets sack_guard to SND.NXT, including any outstanding FIN.
//# If an RTO occurs during loss recovery as specified in this document,
//# RecoveryPoint MUST be set to HighData.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5.1
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. The timeout ends recovery and preserves SND.NXT in sack_guard.
//# Further, the new value of RecoveryPoint MUST be preserved and the loss
//# recovery algorithm outlined in this document MUST be terminated.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5.1
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Fresh SACKs cannot start another recovery until the cumulative ACK reaches sack_guard.
//# In addition, a new recovery phase (as described in Section 5) MUST NOT be
//# initiated until HighACK is greater than or equal to the new value of
//# RecoveryPoint.
//= https://www.rfc-editor.org/rfc/rfc6675#section-6
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Optional timer variant uses the shared successful-retransmission commit path. sack_multiloss_selective_recovery_and_transactional_entry asserts exact send_time+rto after both retransmissions, failed-output stability and nonadvancing-SACK nonrestart; sack_rto_discards_advice_retransmits_head_and_guards_epoch checks entry and expiry.
//# Therefore, we give implementers the latitude to use the standard
//# [RFC6298]-style RTO management or, optionally, a more careful variant that
//# re-arms the RTO timer on each retransmission that is sent during recovery
//# MAY be used.
//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//= reason=Negotiated non-RACK/non-PRR SACK RTO clears prior SACK advice.
//# (5.4) Retransmit the earliest segment that has not been acknowledged by the TCP
//# receiver.
fn sack_rto_discards_advice_retransmits_head_and_guards_epoch() {
    let mut a = sack_flight(128, 100, 8);
    let (una, pt) = (a.snd_una, a.data_high());
    sack_ack(&mut a, 200, una, &[(s_u(una, 128), pt.0)]);
    small_noop(&mut a, 201, 8, |a| a.rto_deadline); packet(&mut a, 201);
    let dl = 201 + a.rto(); assert_eq!(a.rto_deadline, Some(dl));
    sack_ack(&mut a, 202, una, &[(una.0, pt.0)]);
    assert_eq!((a.scoreboard.ranges(), a.snd_una, a.rto_deadline), (&[(una, pt)][..], una, Some(dl)));
    a.timeout(dl).unwrap();
    assert!(a.sack_recovery.is_none() && a.sample.is_none() && (a.sack_guard, a.scoreboard.pipe(una, pt, una, 128)) == (Some(pt), 1024));
    let s1 = tx(&mut a, dl); assert_eq!((s1.seq(), &s1.p[..]), (una.0, &[0x77; 128][..]));
    sack_ack(&mut a, dl + 1, una, &[(s_u(una, 128), pt.0)]); assert!(a.sack_recovery.is_none() && a.send.len() == 1024);
    sack_ack(&mut a, dl + 2, pt, &[]); assert!(a.sack_guard.is_none() && a.send.len() == 0);
}

//= https://www.rfc-editor.org/rfc/rfc6675#section-5.1
//= type=test
//= reason=Enters RFC 6675 SACK loss recovery (old_pt), sends new data via NextSeg Rule (2) advancing HighData to new_pt > old_pt, fires RTO during recovery, asserts sack_guard == Some(new_pt) and sack_recovery.is_none(), verifies ACK at old_pt with higher SACK still blocks re-entry, and verifies ACK at new_pt clears sack_guard and permits subsequent recovery.
//# If an RTO occurs during loss recovery as specified in this document,
//# RecoveryPoint MUST be set to HighData.
#[test]
fn sack_rto_during_recovery_updates_recovery_point_to_new_high_data() {
    for iss in [100u32, u32::MAX - 1600] {
        let mut a = sack_flight(128, iss, 12);
        let (una, old_pt) = (a.snd_una, a.data_high());
        a.write(&[9; 128]).unwrap();
        // Enter RFC 6675 loss recovery with RecoveryPoint == old_pt.
        sack_o(&mut a, 200, una, 0, &[(128, 256), (512, 1152)]);
        assert_eq!(a.sack_recovery.unwrap().recovery_point, old_pt);
        for (now, off) in [(201, 0), (202, 256), (203, 384)] {
            assert_eq!(tx(&mut a, now).seq(), s_u(una, off));
        }
        no_tx(&mut a, 204);
        // Partial ACK frees pipe credit; NextSeg Rule (2) transmits new data advancing HighData to new_pt > old_pt.
        sack_o(&mut a, 210, una, 256, &[(512, 1152)]);
        let s_new = tx(&mut a, 211);
        let new_pt = a.data_high();
        assert_eq!((s_new.seq(), s_new.len(), new_pt), (old_pt.0, 128, s_add(old_pt, 128)));
        assert!(new_pt.after(old_pt) && a.sack_recovery.unwrap().recovery_point == old_pt);

        // Fire RTO during active SACK loss recovery: RecoveryPoint MUST be updated to HighData (new_pt).
        let dl = fire_rto(&mut a);
        assert!(a.sack_recovery.is_none());
        assert_eq!(a.sack_guard, Some(new_pt));
        let rto_seg = tx(&mut a, dl);
        assert_eq!(rto_seg.seq(), s_u(una, 256));

        // Cumulative ACK at old_pt (< new_pt) with 3 discontiguous SACK blocks above old_pt (IsLost == true)
        // MUST keep sack_guard == Some(new_pt) and MUST NOT initiate a new recovery phase.
        sack_ack(
            &mut a,
            dl + 1,
            old_pt,
            &[
                (s_u(old_pt, 16), s_u(old_pt, 17)),
                (s_u(old_pt, 32), s_u(old_pt, 33)),
                (s_u(old_pt, 48), s_u(old_pt, 49)),
            ],
        );
        assert_eq!((a.sack_guard, a.sack_recovery.is_some()), (Some(new_pt), false));
        // Two more fresh SACK ACKs at old_pt (reaching DupAcks == 3) still MUST NOT re-enter recovery.
        sack_ack(&mut a, dl + 2, old_pt, &[(s_u(old_pt, 64), s_u(old_pt, 65))]);
        sack_ack(&mut a, dl + 3, old_pt, &[(s_u(old_pt, 80), s_u(old_pt, 81))]);
        assert_eq!((a.sack_guard, a.sack_recovery.is_some()), (Some(new_pt), false));

        // Cumulative ACK covering new_pt lifts sack_guard and permits subsequent SACK loss recovery.
        sack_ack(&mut a, dl + 4, new_pt, &[]);
        assert_eq!((a.sack_guard, a.send.len()), (None, 0));

        a.write(&[0x33; 512]).unwrap();
        let next_una = a.snd_una;
        for i in 0..4u64 {
            // Drain slowly as cwnd grows after RTO.
            let _ = tx(&mut a, dl + 10 + i);
            if i == 0 {
                // Grow cwnd to 4*SMSS so all 4 segments are in flight.
                ack_off(&mut a, dl + 15, next_una, 128, 8192);
                a.write(&[0x44; 512]).unwrap();
                for j in 0..2u64 {
                    let _ = tx(&mut a, dl + 16 + j);
                }
                ack_off(&mut a, dl + 20, next_una, 384, 8192);
                break;
            }
        }
        let f_una = a.snd_una;
        let _ = tx_n(&mut a, dl + 25, 4);
        let f_end = a.data_high();
        sack_ack(&mut a, dl + 30, f_una, &[(s_u(f_una, 128), f_end.0)]);
        assert!(a.sack_recovery.is_some());
    }
}

//= https://www.rfc-editor.org/rfc/rfc6675#section-5.1
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Fresh post-RTO SACKs update scoreboard and select missing offset 256 without fast-recovery reentry.
//# Further, a SACK TCP sender SHOULD utilize all SACK information made
//# available during the loss recovery following an RTO.

//= https://www.rfc-editor.org/rfc/rfc6675#section-5.1
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Fresh post-RTO SACKs update scoreboard and select missing offset 256 without fast-recovery reentry.
//# As described in Sections 4 and 5, Update () SHOULD continue to be used
//# appropriately upon receipt of ACKs.

//= https://www.rfc-editor.org/rfc/rfc6675#section-5.1
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Fresh post-RTO SACKs update scoreboard and select missing offset 256 without fast-recovery reentry.
//# In this case, a TCP sender SHOULD use this SACK information when determining
//# what data should be sent in each segment following an RTO.

//= https://www.rfc-editor.org/rfc/rfc6675#section-5.1
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Post-RTO selection fills fresh holes without the normal fast-recovery NextSeg priorities/rescue and stays guarded until old flight is cumulatively covered.
//# The exact algorithm for this selection is not specified in this document
//# (specifically NextSeg () is inappropriate during loss recovery after an
//# RTO).

//= https://www.rfc-editor.org/rfc/rfc2018#section-5.1
//= type=test
//= reason=Verifies RTO fallback loss detection on a SACK connection retransmits snd_una on timeout and guides post-RTO recovery until the guarded boundary is cumulatively acknowledged.
//# The use of time-outs as a fall-back mechanism for detecting dropped
//# packets is unchanged by the SACK option.
#[test]
fn sack_after_rto_uses_fresh_holes_without_reentering_recovery() {
    let mut a = sack_flight(128, 100, 8); let (una, pt) = (a.snd_una, a.data_high());
    let dl = fire_rto(&mut a);
    let s1 = tx(&mut a, dl); assert_eq!((s1.seq(), &s1.p[..]), (una.0, &[0x77; 128][..]));
    sack_ack(&mut a, dl + 1, s_add(una, 256), &[(s_u(una, 384), pt.0)]);
    assert!(a.sack_recovery.is_none() && a.sack_guard == Some(pt));
    let s2 = tx(&mut a, dl + 2); assert_eq!((s2.seq(), s2.len()), (s_u(una, 256), 128));
    no_tx(&mut a, dl + 3); sack_ack(&mut a, dl + 4, pt, &[]); assert!(a.sack_post_rto.is_none());
}

#[test]
fn sack_scoreboard_capacity_fallback_and_64_fragments() {
    let mut a = sack_flight(128, u32::MAX - 100, 8);
    let (una, end, ptr) = (a.snd_una, a.data_high(), a.scoreboard.ranges().as_ptr());
    for i in 0..4 { sack_o(&mut a, 200 + i as u64, una, 0, &[(256 * i + 128, 256 * i + 256)]); }
    assert!(a.sack_fallback.is_none() && (a.scoreboard.ranges().len(), a.scoreboard.ranges().as_ptr(), a.scoreboard.unsacked_bytes(una, end), a.send.len()) == (4, ptr, 512, 1024));
    let dl = fire_rto(&mut a); assert!(a.scoreboard.ranges().is_empty());
    let s1 = tx(&mut a, dl); assert!(s1.seq() == una.0 && !s1.p.is_empty() && a.send.len() == 1024);
    sack_ack(&mut a, dl + 1, end, &[]); assert_eq!(a.send.len(), 0);
    let mut a = sack_flight(128, u32::MAX - 100, 8);
    let (una, end) = (a.snd_una, a.data_high());
    for i in 0..=(a.scoreboard.admitted_entries() / 2) as u32 { sack_o(&mut a, 200 + u64::from(i), una, 0, &[(2 * i + 1, 2 * i + 2)]); }
    assert!(a.sack_fallback == Some(end) && a.scoreboard.ranges().is_empty() && a.rack.valid() && a.send.len() == 1024);
    let dl = fire_rto(&mut a); assert_eq!(tx(&mut a, dl).seq(), una.0);
    sack_ack(&mut a, dl + 1, end, &[]); assert_eq!((a.send.len(), a.sack_fallback), (0, None));
    let (mut a, _) = pair(sack_config(128), 100);
    let (next, una) = (a.receive.next(), a.snd_una);
    for i in 0..64 { inject_sack(&mut a, 40 + i as u64, s_add(next, 2 * i + 1), una, ACK, 8192, &[1], &[]); packet(&mut a, 40 + i as u64); }
    inject_sack(&mut a, 110, s_add(next, 201), una, ACK, 8192, &[2], &[]);
    assert!(!a.sack_omit && a.receive_used == 65); small_tx(&mut a, 111, 8); assert!(!a.sack_omit);
    let s1 = tx(&mut a, 111); assert_eq!((s1.ack(), s1.o.sack_blocks[0]), (next.0, Some((s_u(next, 201), s_u(next, 202)))));
    inject_sack(&mut a, 112, next, una, ACK, 8192, &[3; 128], &[]);
    assert_eq!((tx(&mut a, 113).ack(), a.read(&mut [0; 128]), a.read(&mut [0; 1])), (s_u(next, 128), Ok(128), Err(Error::WouldBlock)));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6675#section-4
//= type=test
//= reason=Together with multiloss and speculative/rescue tests, checks the selected sequence ranges and NextSeg priorities.
//# NextSeg () MUST return the
//# sequence number range of the next segment that is to be
//# transmitted, per the following rules:
//= https://www.rfc-editor.org/rfc/rfc6675#section-4
//= type=test
//= reason=Negotiated non-RACK/non-PRR SACK; full-budget and piggybacked-SACK regressions exercise lost/new/speculative/rescue priority. IsLost uses SMSS independently of output clipping; markers commit only after encoding.
//# NextSeg () MUST return the sequence number range of the next segment that is
//# to be transmitted, per the following rules:
//= https://www.rfc-editor.org/rfc/rfc6675#section-4
//= type=test
//= reason=Negotiated non-RACK/non-PRR SACK; full-budget and budget-116 tests send fresh data before nonlost holes and keep RecoveryPoint fixed.
//# (2) If no sequence number 'S2' per rule (1) exists but there exists
//# available unsent data and the receiver's advertised window allows, the
//# sequence range of one segment of up to SMSS octets of previously unsent data
//# starting with sequence number HighData+1 MUST be returned.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated non-RACK/non-PRR SACK; active recovery polls consume pipe/cwnd credit and stop below SMSS; separate limited-transmit regression checks the pre-recovery loop.
//# (C) If cwnd - pipe >= 1 SMSS, the sender SHOULD transmit one or more
//# segments as follows:
//= https://www.rfc-editor.org/rfc/rfc6675#section-2
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. data_high is the exclusive transmitted data edge; new output advances snd_nxt but excludes FIN.
//# "HighData" is the highest sequence number transmitted at a given point.
//= https://www.rfc-editor.org/rfc/rfc6675#section-2
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Recovery pipe bounds output; independent scoreboard per-byte oracle checks computation.
//# "Pipe" is a sender's estimate of the number of bytes outstanding in the
//# network. This is used during recovery for limiting the sender's sending
//# rate. The pipe variable allows TCP to use fundamentally different congestion
//# control than the algorithm specified in [RFC5681]. The congestion control
//# algorithm using the pipe estimate is often referred to as the "pipe
//# algorithm".
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Poll-driven output continues recovery candidates until cwnd credit exhausted.
//# (4.5) In order to take advantage of potential additional available cwnd,
//# proceed to step (C) below.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. ACK below recovery boundary recomputes pipe; test gains credit after partial ACK then sends new data.
//# (B.2) Use SetPipe () to re-calculate the number of octets still in the
//# network.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Successful new data advances exclusive snd_nxt; test checks one-SMSS advance while recovery point remains fixed.
//# (C.3) If any of the data octets sent in (C.1) are above HighData, HighData
//# must be updated to reflect the transmission of previously unsent data.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Non-RACK pipe increments by actual successfully encoded bytes; test fills pipe exactly to cwnd and denies next poll.
//# (C.4) The estimate of the amount of data outstanding in the network must be
//# updated by incrementing pipe by the number of octets transmitted in (C.1).
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. One segment per output poll; successive polls select ranges until credit less than SMSS, equivalent to loop.
//# (C.5) If cwnd - pipe >= 1 SMSS, return to (C.1)
fn sack_nextseg_new_data_precedes_speculative_holes_and_bounds_pipe() {
    let mut a = sack_flight(128, 100, 12); let (una, pt) = (a.snd_una, a.data_high());
    a.write(&[9; 128]).unwrap(); sack_o(&mut a, 200, una, 0, &[(128, 256), (512, 1152)]);
    for (now, off) in [(201, 0), (202, 256), (203, 384)] { let s = tx(&mut a, now); assert_eq!((a.last_output_ecn(), s.flags() & CWR, s.seq()), (0, 0, s_u(una, off))); }
    assert_eq!(a.sack_recovery.unwrap().pipe, a.congestion.cwnd()); no_tx(&mut a, 204);
    sack_o(&mut a, 210, una, 256, &[(512, 1152)]);
    let s2 = tx(&mut a, 211);
    assert_eq!((s2.seq(), &s2.p[..], a.last_output_ecn(), s2.flags() & CWR != 0, a.ecn_cwr_pending, a.sack_recovery.unwrap().recovery_point, a.snd_nxt), (pt.0, &[9; 128][..], 2, true, false, pt, s_add(pt, 128)));
    no_tx(&mut a, 212);
}

//= https://www.rfc-editor.org/rfc/rfc6675#section-4
//= type=test
//= reason=Negotiated non-RACK/non-PRR SACK; full-budget and piggybacked-SACK regressions exercise lost/new/speculative/rescue priority. IsLost uses SMSS independently of output clipping; markers commit only after encoding.
//# NextSeg () MUST return the
//# sequence number range of the next segment that is to be
//# transmitted, per the following rules:

//= https://www.rfc-editor.org/rfc/rfc6675#section-4
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. With no new/lost segment, speculative offset 768 is sent before tail rescue, then high_rxt advances.
//# (3) If the conditions for rules (1) and (2) fail, but there exists an
//# unSACKed sequence number 'S3' that meets the criteria for detecting loss
//# given in steps (1.a) and (1.b) above (specifically excluding step (1.c)),
//# then one segment of up to SMSS octets starting with S3 SHOULD be returned.

//= https://www.rfc-editor.org/rfc/rfc6675#section-4
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Rule (3) runs first when available; once Rules (1)-(3) fail and outstanding unSACKed data remains, a single rescue retransmission is permitted and a second rescue is denied.
//# (4) If the conditions for (1), (2), and (3) fail, but there exists
//# outstanding unSACKed data, we provide the opportunity for a
//# single "rescue" retransmission per entry into loss recovery.

//= https://www.rfc-editor.org/rfc/rfc6675#section-4
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Rescue contains the highest outstanding unsacked byte; success sets RescueRxt to fixed recovery boundary, retry does not consume it and a second rescue is denied.
//# If HighACK is greater than RescueRxt (or RescueRxt is undefined), then one
//# segment of up to SMSS octets that MUST include the highest outstanding
//# unSACKed sequence number SHOULD be returned, and RescueRxt set to
//# RecoveryPoint.

//= https://www.rfc-editor.org/rfc/rfc6675#section-4
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Rescue leaves high_rxt unchanged, explicitly asserted.
//# HighRxt MUST NOT be updated.

//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Successful nonrescue output advances high_rxt; rescue explicitly leaves it unchanged; failed encode does not commit either.
//# (C.2) If any of the data octets sent in (C.1) are below HighData, HighRxt
//# MUST be set to the highest sequence number of the retransmitted segment
//# unless NextSeg () rule (4) was invoked for this retransmission.

//= https://www.rfc-editor.org/rfc/rfc6675#section-9
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Section 9 restates rule (3), not a new algorithm; speculative retransmission is selected and asserted before rescue.
//# Rule (3) of NextSeg() has been changed from MAY to SHOULD, to appropriately
//# reflect the opinion of the authors and working group that it should be left
//# in, rather than out, if an implementor does not have a compelling reason to
//# do otherwise.

//= https://www.rfc-editor.org/rfc/rfc6675#section-2
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. high_rxt is exclusive; only successful nonrescue retransmissions advance it.
//# "HighRxt" is the highest sequence number which has been retransmitted during
//# the current loss recovery phase.

//= https://www.rfc-editor.org/rfc/rfc6675#section-2
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. rescue_rxt grants a single tail retransmission and tracks recovery boundary after success.
//# "RescueRxt" is the highest sequence number which has been optimistically
//# retransmitted to prevent stalling of the ACK clock when there is loss at the
//# end of the window and no new data is available for transmission.
#[test]
fn sack_nextseg_speculative_then_single_transactional_tail_rescue() {
    for spec in [false, true] {
        let mut a = sack_flight(128, 100, 8); let (una, pt) = (a.snd_una, a.data_high());
        sack_o(&mut a, 200, una, 0, &[(128, 256), (384, 768)]); packet(&mut a, 201); packet(&mut a, 202); no_tx(&mut a, 203);
        let blk = [(s_u(una, 896), pt.0)]; sack_ack(&mut a, 210, s_add(una, 384), if spec { &blk } else { &[] });
        if spec { let s = tx(&mut a, 211); assert_eq!((s.seq(), s.len(), a.sack_recovery.unwrap().high_rxt), (s_u(una, 768), 128, s_add(una, 896))); }
        let old = a.sack_recovery.unwrap();
        small_noop(&mut a, 212, 8, |a| { let r = a.sack_recovery.unwrap(); (r.rescue_rxt, r.pipe) });
        let r = tx(&mut a, 212);
        assert_eq!((r.seq(), r.len(), a.sack_recovery.unwrap().high_rxt, a.sack_recovery.unwrap().rescue_rxt), (s_u(una, if spec { 768 } else { 896 }), 128, old.high_rxt, Some(pt)));
        no_tx(&mut a, 213); sack_o(&mut a, 214, una, 512, &[]); no_tx(&mut a, 215);
    }
}

fn recover_lost_fin(sack: bool, holes: &[usize]) {
    for prr in [true, false] {
        let cfg = ConnectionConfig { sack, rack: sack && prr, prr, initial_window: InitialWindow::Iw10, ..sack_config(128) };
        let (mut a, mut b) = primed_pair(cfg, u32::MAX - 512);
        a.write(&[7; 1024]).unwrap(); let data = drain_pkts(&mut a, 1000); assert_eq!(data.len(), 8);
        a.shutdown().unwrap(); let fin = tx(&mut a, 1000);
        assert_eq!((fin.len(), fin.flags() & FIN), (0, FIN));
        // Drop the FIN and the specified data segments. The round trip is 1 ms.
        let mut now = 2000;
        for (i, p) in data.iter().enumerate() {
            if holes.contains(&i) { continue; }
            in_pkt(&mut b, 1500, p); in_pkt(&mut a, now, &tx(&mut b, 1500));
        }
        assert!(a.congestion.in_recovery() && a.sack_recovery.is_some() == sack && a.prr.is_some() == prr);
        for &i in holes {
            let repair = tx(&mut a, now);
            assert_eq!((repair.seq(), repair.len(), repair.flags() & FIN), (data[i].seq(), 128, 0));
            in_pkt(&mut b, now + 500, &repair); now += 1000;
            in_pkt(&mut a, now, &tx(&mut b, now - 500));
        }
        assert_eq!((a.snd_una.0, a.flight(), a.data_flight()), (fin.seq(), 1, 0));
        let retry = drain_pkts(&mut a, now);
        assert_eq!(retry.len(), 1, "no FIN on the last data ACK, sack={sack} prr={prr} holes={holes:?}");
        assert_eq!((retry[0].seq(), retry[0].len(), retry[0].flags() & FIN), (fin.seq(), 0, FIN));
        assert!(a.congestion.in_recovery());
        in_pkt(&mut b, now + 500, &retry[0]); in_pkt(&mut a, now + 1000, &tx(&mut b, now + 500));
        assert_eq!((a.state(), a.flight(), a.cold.loss_events.timeouts), (State::FinWait2, 0, 0));
        assert_eq!(a.cold.loss_events.reno_recoveries + a.cold.loss_events.sack_recoveries, 1);
        assert!(!a.congestion.in_recovery() && a.sack_recovery.is_none() && a.prr.is_none());
    }
}

#[test]
fn fin_recovery_one_loss_with_sack() { recover_lost_fin(true, &[0]); }
#[test]
fn fin_recovery_one_loss_without_sack() { recover_lost_fin(false, &[0]); }
#[test]
fn fin_recovery_several_losses_with_sack() { recover_lost_fin(true, &[0, 2]); }
#[test]
fn fin_recovery_several_losses_without_sack() { recover_lost_fin(false, &[0, 2]); }

#[test]
fn fin_recovery_after_timeout_resends_the_lost_tail() {
    for (sack, rack) in [(false, false), (true, false), (true, true)] {
        for separate in [false, true] {
            let cfg = ConnectionConfig { sack, rack, ..sack_config(128) };
            let (mut a, mut b) = primed_pair(cfg, u32::MAX - 128);
            a.write(&[7; 256]).unwrap();
            if separate { assert_eq!(drain_pkts(&mut a, 1000).len(), 2); }
            a.shutdown().unwrap();
            let lost = drain_pkts(&mut a, 1000);
            let tail = lost.last().unwrap();
            assert_eq!((tail.len(), tail.flags() & FIN), (if separate { 0 } else { 128 }, FIN));
            let fin = tail.seq().wrapping_add(tail.len() as u32);

            // Lose both data segments and the FIN. Only the head goes out on the timeout itself.
            let now = fire_rto(&mut a);
            let head = del_p(&mut a, &mut b, now);
            assert_eq!((head.len(), head.flags() & FIN), (128, 0));
            no_tx(&mut a, now);
            del_p(&mut b, &mut a, now + 1000);
            let retries = drain_pkts(&mut a, now + 1000);
            assert_eq!(retries.len(), 1 + usize::from(separate), "sack={sack} rack={rack} separate={separate}");
            let last = retries.last().unwrap();
            assert_eq!((last.seq().wrapping_add(last.len() as u32), last.flags() & FIN), (fin, FIN));
            for p in &retries { in_pkt(&mut b, now + 1500, p); }
            del_p(&mut b, &mut a, now + 2000);
            no_tx(&mut a, now + 2000);
            assert_eq!((a.state(), a.flight(), a.cold.loss_events.timeouts), (State::FinWait2, 0, 1),
                "sack={sack} rack={rack} separate={separate}");
        }
    }
}

#[test]
fn fin_recovery_after_timeout_respects_rack_age_and_cumulative_ack() {
    for rack in [false, true] {
        for acknowledged in [false, true] {
            let (mut a, _) = pair(ConnectionConfig { rack, ..sack_config(128) }, 100);
            let head = send_w(&mut a, 40, &[7; 128]);
            let due = a.rto_deadline.unwrap();
            a.shutdown().unwrap();
            let fin = tx(&mut a, due - 1);
            assert_eq!((fin.len(), fin.flags() & FIN), (0, FIN));
            a.timeout(due).unwrap();
            let retry = tx(&mut a, due);
            assert_eq!((retry.seq(), retry.len(), retry.flags() & FIN), (head.seq(), 128, 0));
            no_tx(&mut a, due);
            let ack = if acknowledged { a.snd_nxt } else { Seq(fin.seq()) };
            ack_a(&mut a, due + 1000, ack, 8192);
            if !acknowledged && !rack {
                let retry = tx(&mut a, due + 1000);
                assert_eq!((retry.seq(), retry.len(), retry.flags() & FIN), (fin.seq(), 0, FIN));
            }
            no_tx(&mut a, due + 1000);
            assert_eq!(a.rto_deadline.is_some(), !acknowledged);
        }
    }
}

#[test]
fn fin_recovery_skips_a_received_fin_or_one_first_sent_during_recovery() {
    for sack in [false, true] {
        for late in [false, true] {
            let cfg = ConnectionConfig { sack, initial_window: InitialWindow::Iw10, ..sack_config(128) };
            let (mut a, mut b) = primed_pair(cfg, 100);
            a.write(&[7; 1024]).unwrap(); let mut sent = drain_pkts(&mut a, 40);
            let end = a.snd_nxt;
            if !late { a.shutdown().unwrap(); sent.push(tx(&mut a, 40)); }
            for p in &sent[1..] { in_pkt(&mut b, 50, p); del_p(&mut b, &mut a, 50); }
            let repair = tx(&mut a, 50); assert_eq!((repair.seq(), repair.len()), (sent[0].seq(), 128));
            assert!(a.congestion.in_recovery());
            if late { a.shutdown().unwrap(); sent.push(tx(&mut a, 50)); }
            let fin = sent.last().unwrap(); assert_eq!((fin.seq(), fin.flags() & FIN), (end.0, FIN));
            no_tx(&mut a, 50); in_pkt(&mut b, 60, &repair); del_p(&mut b, &mut a, 60);
            assert_eq!(a.snd_una, if late { end } else { a.snd_nxt });
            assert!(!a.congestion.in_recovery() && a.sack_recovery.is_none()); no_tx(&mut a, 60);
            if late { in_pkt(&mut b, 70, fin); del_p(&mut b, &mut a, 70); }
            assert_eq!(a.state(), State::FinWait2); no_tx(&mut a, 70);
        }
    }
}

#[test]
fn sack_fin_and_ecn_recovery_boundaries() {
    let mut a = sack_flight(128, 100, 8); a.shutdown().unwrap();
    let fin = tx(&mut a, 150); assert!(fin.flags() & FIN == FIN && fin.p.is_empty());
    let (una, end) = (a.snd_una, a.fin_sequence.unwrap());
    sack_ack(&mut a, 200, una, &[(s_u(una, 128), s_u(end, 1))]); assert!(a.sack_recovery.is_none());
    sack_ack(&mut a, 201, una, &[(s_u(una, 128), end.0)]); assert_eq!(a.sack_recovery.unwrap().recovery_point, s_add(end, 1));
    assert_eq!(tx(&mut a, 202).flags() & FIN, 0);
    sack_ack(&mut a, 203, end, &[]); assert!(a.sack_recovery.is_some() && (a.send.len(), a.flight()) == (0, 1));
    let retry = tx(&mut a, 203); assert_eq!((retry.seq(), retry.len(), retry.flags() & FIN), (end.0, 0, FIN));
    // Lose the retry too. A SACK for the FIN cannot trigger another one.
    for now in 204..208 { sack_ack(&mut a, now, end, &[(end.0, s_u(end, 1))]); no_tx(&mut a, now); }
    assert!(a.sack_recovery.is_some() && a.scoreboard.is_empty());
    let dl = fire_rto(&mut a); let f2 = tx(&mut a, dl); assert_eq!((f2.seq(), f2.flags() & FIN), (end.0, FIN));
    sack_ack(&mut a, dl + 1, s_add(end, 1), &[]); assert_eq!(a.state, State::FinWait2);
    let mut a = sack_flight(128, 100, 8);
    let (una, pt, next) = (a.snd_una, a.data_high(), a.receive.next());
    inject_sack(&mut a, 200, next, una, ACK | ECE, 8192, &[], &[(s_u(una, 128), pt.0)]);
    assert!(a.sack_recovery.is_some() && a.ecn_cwr_pending && (a.congestion.ssthresh(), a.congestion.cwnd()) == (512, 512));
    let s1 = tx(&mut a, 201); assert!(a.ecn_cwr_pending && (s1.seq(), s1.flags() & CWR, a.last_output_ecn()) == (una.0, 0, 0));
    inject_sack(&mut a, 202, next, una, ACK | ECE, 8192, &[], &[(s_u(una, 128), pt.0)]);
    assert_eq!(a.congestion.cwnd(), 512); no_tx(&mut a, 203);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Cumulative ACK resets duplicate counter before new SACK evidence increments it; test explicitly observes count one after advancing ACK.
//# If the incoming ACK is a cumulative acknowledgment, the TCP MUST reset
//# DupAcks to zero.
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Recovery ACK processing updates scoreboard/pipe and exits on boundary; partial cumulative ACK keeps recovery active without cwnd growth.
//# Once a TCP is in the loss recovery phase, the following procedure MUST be
//# used for each arriving ACK:
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. ACK below recovery boundary updates scoreboard and recomputes recovery.pipe; partial ACK remains in recovery.
//# (B) Upon receipt of an ACK that does not cover RecoveryPoint, the following
//# actions MUST be taken:
//= https://www.rfc-editor.org/rfc/rfc6675#section-2
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. snd_una is the exclusive cumulative edge, equivalent to HighACK+1.
//# "HighACK" is the sequence number of the highest byte of data that has been
//# cumulatively ACKed at a given point.
//= https://www.rfc-editor.org/rfc/rfc6675#section-2
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. duplicate_acks resets on cumulative ACK and increments on new delivery evidence.
//# "DupAcks" is the number of duplicate acknowledgments received since the last
//# cumulative acknowledgment.
//= https://www.rfc-editor.org/rfc/rfc6675#section-2
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Advancing ACK with new SACK evidence remains counted as one duplicate after reset.
//# For the purposes of this specification, we define a "duplicate
//# acknowledgment" as a segment that arrives carrying a SACK block that
//# identifies previously unacknowledged and un-SACKed octets between HighACK
//# and HighData. Note that an ACK which carries new SACK data is counted as a
//# duplicate acknowledgment under this definition even if it carries new data,
//# changes the advertised window, or moves the cumulative acknowledgment point,
//# which is different from the definition of duplicate acknowledgment in
//# [RFC5681].
//= https://www.rfc-editor.org/rfc/rfc6675#section-5
//= type=test
//= reason=Negotiated SACK; RFC 6675 algorithm evidence is for rack=false, prr=false. Every valid recovery ACK records SACK union before cumulative ACK and recovery state processing.
//# (B.1) Use Update () to record the new SACK information conveyed by the
//# incoming ACK.
fn sack_advancing_ack_resets_count_before_new_evidence_and_partial_cwnd() {
    let mut a = sack_flight(128, 100, 8); let una = a.snd_una;
    sack_o(&mut a, 200, una, 0, &[(128, 256)]); assert_eq!(a.duplicate_acks, 1);
    sack_o(&mut a, 201, una, 17, &[(256, 384)]); assert_eq!(a.duplicate_acks, 1);
    sack_o(&mut a, 202, una, 17, &[(384, 512)]); assert!(a.sack_recovery.is_some());
    let cwnd = a.congestion.cwnd(); packet(&mut a, 203); sack_o(&mut a, 204, una, 30, &[]);
    assert!(a.congestion.cwnd() == cwnd && a.sack_recovery.is_some());
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.1
//= type=test
//# *  TCPhdrsize is the size of the fixed TCP header and any options.
//#    This is 20 in the (rare) case that no options are present but may
//#    be larger if TCP Options are to be sent.  Note that some options
//#    might not be included on all segments, but that for each segment
//#    sent, the sender should adjust the data length accordingly, within
//#    the Eff.snd.MSS.
#[test]
fn sack_option_budgets_small_mss_rescue_post_rto_and_dsack() {
    let (mut a, _) = pair(ConnectionConfig { timestamps: true, send_ip_payload_limit: 148, ..sack_config(128) }, 100);
    let (next, una) = (a.receive.next(), a.snd_una);
    for o in [10, 30, 50] { inject_sack(&mut a, 40, s_add(next, o), una, ACK, 8192, &[2; 5], &[]); }
    a.write(&[7; 128]).unwrap();
    small_noop(&mut a, 1_000, 147, |a| (a.now, a.snd_nxt, a.last_timestamp_sent_at, a.ack_pending));
    let d = tx(&mut a, 1_000);
    assert_eq!((d.raw.len(), d.raw_opts.len(), &d.raw_opts[..12], &d.raw_opts[12..16]), (148, 40, &[1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0][..], &[1, 1, 5, 26][..]));
    assert_eq!(d.o.sack_blocks[..3], [Some((s_u(next, 50), s_u(next, 55))), Some((s_u(next, 10), s_u(next, 15))), Some((s_u(next, 30), s_u(next, 35)))]);
    assert_eq!((&d.p[..], d.len() + d.raw_opts.len()), (&[7; 88][..], 128));
    for (mss, timestamps) in [(8, false), (24, true)] {
        let (mut a, _) = pair(ConnectionConfig { timestamps, ..sack_config(mss) }, 100);
        let (next, una) = (a.receive.next(), a.snd_una);
        inject_sack(&mut a, 40, s_add(next, 10), una, ACK, 8192, &[2; 5], &[]); a.write(&[1; 8]).unwrap(); small_tx(&mut a, 41, 20);
        let s1 = tx(&mut a, 41); assert!(s1.p.is_empty() && s1.o.sack_blocks[0] == Some((s_u(next, 10), s_u(next, 15))));
        let s2 = tx(&mut a, 42); assert!(!s2.p.is_empty() && s2.len() + s2.raw_opts.len() <= mss as usize);
        let (mut a, _) = pair(ConnectionConfig { timestamps, ..sack_config(mss) }, 100);
        let una = a.snd_una; assert_eq!(&send_w(&mut a, 40, &[7; 8]).p[..], &[7; 8]);
        let t = fire_rto(&mut a); assert!(a.retx_pending);
        let next = a.receive.next(); inject_sack(&mut a, t, s_add(next, 10), una, ACK, 8192, &[2; 5], &[]);
        small_tx(&mut a, t, 20); assert!(a.retx_pending);
        let s1 = tx(&mut a, t); assert!(s1.p.is_empty() && s1.o.sack_blocks[0].is_some() && a.retx_pending);
        let s2 = tx(&mut a, t); assert_eq!((s2.seq(), &s2.p[..], a.retx_pending), (una.0, &[7; 8][..], false));
    }
    for timestamps in [false, true] {
        for probing in [false, true] {
            let lim = if timestamps { 44 } else { 32 };
            let (mut a, _) = pair(ConnectionConfig { timestamps, send_ip_payload_limit: lim, keepalive: Some(KeepaliveConfig { idle_us: 100_000, interval_us: 100_000, probes: 3, send_garbage: true }), ..sack_config(64) }, 100);
            if probing { send_w(&mut a, 40, &[7; 3]); }
            let (next, una) = (a.receive.next(), a.snd_una);
            inject_sack(&mut a, 41, s_add(next, 10), una, ACK, if probing { 0 } else { 8192 }, &[2; 5], &[]);
            let dl = if probing { a.loss_timer.map(|(_, d)| d) } else { a.keepalive_deadline }.unwrap();
            a.timeout(dl).unwrap(); assert!(if probing { a.probe_pending } else { a.keepalive_pending });
            let s = tx(&mut a, dl); assert!(s.raw.len() <= lim as usize && s.len() == 1);
        }
    }
    let mut a = sack_flight(128, 100, 8); a.scaling = false; let una = a.snd_una;
    sack_o(&mut a, 200, una, 0, &[(128, 256), (384, 768)]);
    for (now, off) in [(201, 0), (202, 256)] { assert_eq!(tx(&mut a, now).seq(), s_u(una, off)); }
    let next = a.receive.next(); inject_sack(&mut a, 210, next, s_add(una, 384), ACK, 576, &[], &[]);
    let old = a.sack_recovery.unwrap().rescue_rxt; no_tx(&mut a, 211); assert_eq!(a.sack_recovery.unwrap().rescue_rxt, old);
    inject_sack(&mut a, 212, next, s_add(una, 384), ACK, 8192, &[], &[]);
    let s2 = tx(&mut a, 213); assert_eq!((s2.seq(), s2.len(), a.sack_recovery.unwrap().rescue_rxt), (s_u(una, 896), 128, Some(s_add(una, 1024))));
    let mut a = sack_flight(128, 100, 8); let (una, pt) = (a.snd_una, a.data_high());
    let dl = fire_rto(&mut a); packet(&mut a, dl);
    sack_o(&mut a, dl + 1, una, 256, &[(384, 512), (640, 768), (896, 1024)]); assert_eq!(a.congestion.cwnd(), 256);
    for (dt, off) in [(2, 256), (3, 512)] { let s = tx(&mut a, dl + dt); assert_eq!((s.seq(), s.len()), (s_u(una, off), 128)); }
    no_tx(&mut a, dl + 4); assert!(a.sack_recovery.is_none() && a.sample.is_none() && (a.sack_guard, a.send.len()) == (Some(pt), 768));
    a.write(&[9; 256]).unwrap(); sack_o(&mut a, dl + 5, una, 768, &[(896, 1024)]); assert_eq!(a.congestion.cwnd(), 384);
    for (dt, off) in [(6, 768), (7, 1024), (8, 1152)] { let s = tx(&mut a, dl + dt); assert_eq!((s.seq(), s.len()), (s_u(una, off), 128)); }
    assert_eq!(a.post_rto_pipe(), 384); no_tx(&mut a, dl + 9); sack_ack(&mut a, dl + 10, pt, &[]); assert!(a.sack_post_rto.is_none());
    let (mut a, _) = pair(sack_config(128), 100); let (next, una) = (a.receive.next(), a.snd_una);
    inject_sack(&mut a, 40, s_add(next, 10), una, ACK, 8192, &[1; 10], &[]);
    inject_sack(&mut a, 41, s_add(next, 12), una, ACK, 8192, &[1; 3], &[]);
    inject_sack(&mut a, 42, s_add(next, 30), una, ACK | FIN, 8192, &[], &[]);
    let s = tx(&mut a, 43); assert_eq!((s.o.sack_blocks[0], s.o.sack_blocks[1]), (Some((s_u(next, 10), s_u(next, 20))), None));
}

//= https://www.rfc-editor.org/rfc/rfc2018#section-4
//= type=test
//= reason=Six batched arrivals preserve individual full-report ACK work; failed encoding commits neither report history nor pending anchors, and successful first-block history differs from unreported arrival order.
//# * The SACK option SHOULD be filled out by repeating the most recently
//# reported SACK blocks (based on first SACK blocks in previous SACK options)
//# that are not subsets of a SACK block already included in the SACK option
//# being constructed.

//= https://www.rfc-editor.org/rfc/rfc2018#section-4
//= type=test
//= reason=Six arrivals before output produce six SACK-bearing ACKs within poll-driven work, without collapsing the pending arrival bitmap to one ACK boolean.
//# The receiver SHOULD send an ACK for every valid segment that arrives
//# containing new data, and each of these "duplicate" ACKs SHOULD bear a SACK
//# option.

//= https://www.rfc-editor.org/rfc/rfc2018#section-4
//= type=test
//= reason=Explicitly asserts non-monotonic following SACK blocks [blk(30), blk(10), blk(110), blk(50)] after the triggering first block.
//# After the first SACK block, the
//# following SACK blocks in the SACK option may be listed in
//# arbitrary order.
#[test]
fn sack_history_and_batched_reports_commit_only_after_encode() {
    for iss in [100, u32::MAX - 100] {
        let (mut a, _) = pair(sack_config(128), iss);
        let (next, una) = (a.receive.next(), a.snd_una);
        let blk = |o| Some((s_u(next, o), s_u(next, o + 1)));
        for o in [10, 30, 50, 70, 90, 110] { inject_sack(&mut a, 40, s_add(next, o), una, ACK, 8192, &[1], &[]); }
        let mut firsts = Vec::new();
        for o in [110, 10, 30, 50, 70, 90] {
            let pl = a.receive.sack_blocks(4); assert_eq!(pl[0], blk(o));
            small_noop(&mut a, 41, 8, |a| (alloc::format!("{:?}", a.receive), a.receive.sack_blocks(4)));
            let r = tx(&mut a, 41); assert_eq!(r.o.sack_blocks, pl); firsts.push(r.o.sack_blocks[0]);
            if o == 30 { assert_eq!(r.o.sack_blocks, [blk(30), blk(10), blk(110), blk(50)]); }
        }
        assert_eq!(firsts.len(), 6); no_tx(&mut a, 41);
        inject_sack(&mut a, 42, s_add(next, 130), una, ACK, 8192, &[1], &[]);
        assert_eq!(tx(&mut a, 42).o.sack_blocks, [blk(130), blk(90), blk(70), blk(50)]);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc2018#section-4
//= type=test
//= reason=Full 4/3-slot reports alternate with data at MSS 1/4/12/13; no full report is discarded to make progress, output failure preserves report work, and all payload reaches the wire.
//# * The data receiver SHOULD include as many distinct SACK blocks as possible
//# in the SACK option.
fn sack_full_reports_do_not_starve_low_mss_data() {
    for timestamps in [false, true] {
        for mss in [1, 4, 12, 13] {
            let (mut a, _) = pair(ConnectionConfig { timestamps, ..sack_config(mss) }, 100);
            let (next, una) = (a.receive.next(), a.snd_una);
            for o in [10, 30, 50, 70, 90, 110] { inject_sack(&mut a, 40, s_add(next, o), una, ACK, 8192, &[1], &[]); }
            a.write(&[7; 20]).unwrap();
            let (slots, mut sent, mut full) = (if timestamps { 3 } else { 4 }, 0, 0);
            for now in 41..141 {
                small_tx(&mut a, now, 8); let r = tx(&mut a, now);
                if r.p.is_empty() { assert_eq!(r.o.sack_blocks.iter().flatten().count(), slots); full += 1; }
                else { assert!(r.p.iter().all(|&b| b == 7)); sent += r.len(); let ack = a.snd_nxt; sack_ack(&mut a, now, ack, &[]); }
                if sent == 20 && !a.ack_pending { break; }
            }
            assert!(sent == 20 && full >= 6 && !a.ack_pending);
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
//= type=test
//= reason=Timestamp-valid 128 disjoint bytes are retained across sequence wrap, failed output and bridging, while a PAWS-stale extra byte is rejected rather than fabricated.
//# R5)  Otherwise, treat the segment as a normal in-window,
//# out-of-sequence TCP segment (e.g., queue it for later delivery
//# to the user).
fn timestamp_fragmentation_retains_every_allowed_byte() {
    let (mut a, _) = pair(ConnectionConfig { timestamps: true, receive_capacity: 32768, ..sack_config(128) }, u32::MAX - 100);
    let (next, una) = (a.receive.next(), a.snd_una);
    timestamp_input(&mut a, 39_000, next, una, ACK, Some((40, 0)), b"i");
    assert_eq!(a.read(&mut [0; 1]), Ok(1)); packet(&mut a, 39_000);
    let next = a.receive.next();
    for o in (1..256).step_by(2) { timestamp_input(&mut a, 40_000, s_add(next, o), una, ACK, Some((40, 0)), &[1]); }
    assert_eq!(a.receive_used, 128); small_tx(&mut a, 41_000, 8); packet(&mut a, 41_000);
    timestamp_input(&mut a, 42_000, s_add(next, 300), una, ACK, Some((1, 0)), &[9]); assert_eq!(a.receive_used, 128);
    timestamp_input(&mut a, 43_000, next, una, ACK, Some((43, 0)), &[2; 256]);
    let mut out = [0; 256]; assert_eq!((a.receive_used, a.read(&mut out)), (256, Ok(256)));
    assert!(out.iter().enumerate().all(|(i, &b)| b == if i % 2 == 0 { 2 } else { 1 }) && a.receive_used == 0);
}

#[test]
fn sack_future_ack_and_paws_cannot_forge_old_duplicate_evidence() {
    let (mut a, mut b) = pair(ConnectionConfig { timestamps: true, ..sack_config(128) }, 100);
    a.write(&[1; 20]).unwrap();
    let old = del_p(&mut a, &mut b, 2_000); deliver(&mut b, &mut a, 3_000); b.read(&mut [0; 20]).unwrap();
    let fut = s_add(b.snd_nxt, 1);
    inject_sack(&mut b, 4_000, Seq(old.seq()), fut, ACK, 8192, &[1; 20], &[]);
    assert!(tx(&mut b, 4_000).o.sack_blocks.iter().all(Option::is_none));
    (b.ts_recent, b.ts_recent_at) = (100, 4_000); in_pkt(&mut b, 5_000, &old);
    assert!(tx(&mut b, 5_000).o.sack_blocks.iter().all(Option::is_none));
}

//= https://www.rfc-editor.org/rfc/rfc2018#section-1
//= type=test
//= reason=Exercises simultaneous bidirectional lossy/reordered SACK data transfer where each simplex direction tracks SACK reporting and recovery independently.
//# We will consider a particular simplex data flow; any
//# data flowing in the reverse direction over the same connection can be
//# treated independently.
#[test]
fn sack_tiny_mss_shrink_and_seeded_lossy_reordered_duplex() {
    for mss in [1, 4, 12, 13] {
        let (mut a, _) = pair(sack_config(mss), 100); a.scaling = false;
        let (una, next) = (a.snd_una, a.receive.next());
        inject_sack(&mut a, 40, s_add(next, 4), una, ACK, 8192, &[2], &[]);
        let s = send_w(&mut a, 41, &[1; 20]); assert!(s.len() <= mss as usize && s.o.sack_blocks.iter().flatten().count() <= 1);
    }
    let mut a = sack_flight(128, 100, 8); a.scaling = false;
    let (una, end, next) = (a.snd_una, a.data_high(), a.receive.next());
    sack_ack(&mut a, 200, una, &[(s_u(una, 128), end.0)]);
    inject_sack(&mut a, 201, next, una, ACK, 7, &[], &[]);
    assert!(tx(&mut a, 202).len() == 7 && !a.sack_recovery.unwrap().entry_pending);
    a.lower_mss(32).unwrap(); assert!(a.mss == 32 && a.rto_deadline.is_some());
    for seed in [1u64, 17, 0xdead_beef] {
        let (mut a, mut b) = pair(sack_config(128), u32::MAX - 200);
        let (left, right): (Vec<u8>, Vec<u8>) = ((0..4096).map(|i| (i % 251) as u8).collect(), (0..3072).map(|i| (i % 239) as u8).collect());
        a.write(&left).unwrap(); b.write(&right).unwrap(); a.shutdown().unwrap(); b.shutdown().unwrap();
        let (mut ar, mut br, mut pend, mut rng, mut buf) = (vec![], vec![], Vec::<(bool, Vec<u8>)>::new(), crate::test_support::Rng(seed), [0; 2048]);
        for tick in 1..20_000 {
            let now = 100 + tick * 10_000;
            for (d, c) in [(true, &mut a), (false, &mut b)] {
                if c.next_deadline().is_some_and(|dl| now >= dl) { c.timeout(now).unwrap(); }
                for _ in 0..8 { let Some(l) = c.transmit(now, &mut buf).unwrap() else { break; }; if rng.next_u64() % 7 != 0 { pend.push((d, buf[..l].to_vec())); } }
            }
            for _ in 0..4 {
                if pend.is_empty() { break; }
                let (d, raw) = pend.swap_remove(rng.next_u64() as usize % pend.len());
                if d { b.input(now, &seg_a(&raw)).unwrap(); } else { a.input(now, &seg_b(&raw)).unwrap(); }
            }
            for (c, r) in [(&mut a, &mut ar), (&mut b, &mut br)] { while let Ok(n) = c.read(&mut buf) { if n == 0 { break; } r.extend_from_slice(&buf[..n]); } }
            if ar == right && br == left && a.flight() == 0 && b.flight() == 0 { break; }
        }
        assert_eq!((ar, br, a.flight(), b.flight()), (right, left, 0, 0), "seed={seed}");
        assert!(matches!(a.state, State::TimeWait | State::Closed) && matches!(b.state, State::TimeWait | State::Closed));
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.2
//= type=test
//# Queue the data for transmission after entering ESTABLISHED state.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.2
//= type=test
//= reason=Handshake SEND queue; focused send_state_matrix_preserves_queue_on_rejection additionally tests exhaustion.
//# Queue the data for transmission after entering ESTABLISHED state. If no space to queue,
//# respond with "error: insufficient resources".
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.1
//= type=test
//= reason=ISS/ISS+1 are checked on committed SYN output; active API enqueues SYN and driver polls, rather than emitting inline.
//# A SYN segment of the form <SEQ=ISS><CTL=SYN> is sent. Set SND.UNA to ISS, SND.NXT to
//# ISS+1, enter SYN-SENT state, and return.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.2
//= type=test
//= reason=Passive constructor consumes SYN sequence, learns peer, and schedules SYN-ACK. SYN text buffering/delivery scope separately cited.
//# Set RCV.NXT to SEG.SEQ+1, IRS is set to SEG.SEQ, and any other control or text should be
//# queued for processing later. ISS should be selected and a SYN segment sent of the form:
//# <SEQ=ISS><ACK=RCV.NXT><CTL=SYN,ACK>
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.2
//= type=test
//= reason=Passive state is SYN-RECEIVED; transmit commits ISS+1 only after SYN-ACK encoding succeeds.
//# SND.NXT is set to ISS+1 and SND.UNA to ISS. The connection state should be changed to
//# SYN-RECEIVED.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.3
//= type=test
//= reason=SYN-ACK establishes active side and schedules ACK, which may carry queued data; no inline output.
//# If SND.UNA > ISS (our SYN has been ACKed), change the connection state to ESTABLISHED,
//# form an ACK segment <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.3
//= type=test
//# If the SYN bit is on and the security/compartment is
//# acceptable, then RCV.NXT is set to SEG.SEQ+1, IRS is set to
//# SEG.SEQ.  SND.UNA should be advanced to equal SEG.ACK (if there
//# is an ACK), and any segments on the retransmission queue that
//# are thereby acknowledged should be removed.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.4.1
//= type=test
//# The synchronization requires each side to send its own initial
//# sequence number and to receive a confirmation of it in acknowledgment
//# from the remote TCP peer.  Each side must also receive the remote
//# peer's initial sequence number and send a confirming acknowledgment.
#[test]
fn handshake_queues_sends_until_established() {
    let cfg = config(64, 8);
    let mut a = Connection::active(tuple(), cfg.clone(), 100, 0).unwrap(); assert_eq!(a.write(b"active"), Ok(6));
    let syn = tx(&mut a, 0);
    assert!(syn.p.is_empty() && (a.state(), a.snd_nxt, a.snd_una, syn.flags() & (SYN | ACK), syn.seq()) == (State::SynSent, Seq(101), Seq(100), SYN, 100));
    no_tx(&mut a, 1);
    let mut b = Connection::passive(reverse(tuple()), cfg, 900, 10, &seg_a(&syn.raw)).unwrap();
    assert_eq!((b.write(b"passive"), b.irs, b.receive.next(), b.snd_una), (Ok(7), Some(Seq(100)), Seq(101), Seq(900)));
    let sa = del_p(&mut b, &mut a, 20);
    assert!(sa.p.is_empty() && (sa.flags() & (SYN | ACK), sa.seq(), sa.ack(), b.state(), b.snd_nxt) == (SYN | ACK, 900, 101, State::SynReceived, Seq(901)));
    no_tx(&mut b, 21); assert_eq!((a.state(), a.snd_una), (State::Established, Seq(101)));
    let fa = del_p(&mut a, &mut b, 30);
    assert_eq!((fa.flags() & (SYN | ACK), fa.seq(), fa.ack(), &fa.p[..], b.state()), (ACK, 101, 901, &b"active"[..], State::Established));
    assert_eq!(&del_p(&mut b, &mut a, 40).p[..], b"passive");
    read_eq(&mut b, b"active"); read_eq(&mut a, b"passive");
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.3
//= type=test
//# If there are other controls or text in the segment, queue them for
//# processing after the ESTABLISHED state has been reached, return.
fn simultaneous_open_defers_syn_text_and_push_until_established() {
    let mut a = Connection::active(tuple(), config(64, 8), 100, 0).unwrap(); packet(&mut a, 0);
    inject(&mut a, 10, Seq(u32::MAX - 1), Seq(0), SYN | PSH, 64, b"abc");
    assert!(!a.events_pending() && (a.state(), a.read(&mut [0; 8])) == (State::SynReceived, Err(Error::WouldBlock)));
    let sa = tx(&mut a, 20); assert_eq!((sa.flags() & (SYN | ACK), sa.ack()), (SYN | ACK, u32::MAX));
    inject(&mut a, 30, Seq(2), Seq(101), ACK, 64, b"");
    let ev = a.take_events(); assert!(a.state() == State::Established && ev.connected && ev.readable && ev.pushed);
    read_eq(&mut a, b"abc"); assert_eq!(a.read(&mut [0; 8]), Err(Error::WouldBlock));
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.4
//= type=test
//# Queue this until all preceding SENDs have been segmentized, then form a
//# FIN segment and send it.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.4
//= type=test
//= reason=SYN precedes queued data, FIN follows it; sequence numbers checked across wrap, handshake_queues_sends_until_established checks SYN consumes one.
//# For sequence number purposes, the SYN is considered to occur before the first actual
//# data octet of the segment in which it occurs, while the FIN is considered to occur after
//# the last actual data octet in a segment in which it occurs.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.4
//= type=test
//# The SYN and FIN are the only controls requiring this
//# protection, and these controls are used only at connection opening
//# and closing.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8
//= type=test
//# The amount by which the variables are advanced is the
//# length of the data and SYN or FIN flags in the segment.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.4
//= type=test
//# Closing connections is
//# intended to be a graceful operation in the sense that outstanding
//# SENDs will be transmitted (and retransmitted), as flow control
//# permits, until all have been serviced.  Thus, it should be acceptable
//# to make several SEND calls, followed by a CLOSE, and expect all the
//# data to be sent to the destination.
#[test]
fn fin_follows_all_queued_sends_across_segments() {
    let (mut a, mut b) = pair(config(64, 4), u32::MAX - 2);
    a.set_nagle(false); a.write(b"abcdef").unwrap(); a.write(b"ghij").unwrap(); a.shutdown().unwrap();
    for (i, exp) in [&b"abcd"[..], &b"efgh"[..], &b"ij"[..]].into_iter().enumerate() {
        let s = del_p(&mut a, &mut b, 40 + i as u64);
        assert_eq!((&s.p[..], s.seq(), s.flags() & FIN != 0), (exp, (u32::MAX - 1).wrapping_add(i as u32 * 4), i == 2));
        assert_eq!((a.state(), b.state()), if i < 2 { (State::Established, State::Established) } else { (State::FinWait1, State::CloseWait) });
    }
    read_eq(&mut b, b"abcdefghij"); assert_eq!(b.read(&mut [0; 16]), Ok(0));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.4
//= type=test
//= reason=Full IW10 payload flight permits a standalone FIN, but exhausted peer window and zero PRR credit still defer it; failed encoding cannot commit sequence, state or timers.
//# Queue this until all preceding SENDs have been segmentized, then form a
//# FIN segment and send it.
fn standalone_fin_at_full_cwnd_preserves_window_prr_and_output_commit() {
    let cfg = ConnectionConfig { initial_window: InitialWindow::Iw10, nagle: false, ..config(32_768, 1_000) };
    for iss in [100, u32::MAX - 5_000] {
        let (mut a, _) = pair(cfg.clone(), iss); assert_eq!(a.congestion.cwnd(), 10_000);
        a.write(&[1; 10_000]).unwrap();
        for _ in 0..10 { let s = tx(&mut a, 40); assert_eq!((s.len(), s.flags() & FIN), (1_000, 0)); }
        assert_eq!(a.flight(), a.congestion.cwnd()); a.shutdown().unwrap();
        let (next, wnd) = (a.snd_nxt, a.snd_wnd);
        for cw in [0, a.flight()] { a.snd_wnd = cw; no_tx(&mut a, 50); assert_eq!((a.fin_sequence, a.snd_nxt, a.state()), (None, next, State::Established)); }
        a.snd_wnd = wnd; a.prr = Some(Prr::new(a.rack.diagnostic_packet_counts().unacked));
        assert_eq!(a.prr.unwrap().credit(), 0); no_tx(&mut a, 50); assert_eq!(a.prr.unwrap().credit(), 0); a.prr = None;
        small_noop(&mut a, 50, 19, |a| (a.now, a.rto_deadline, a.last_sent, a.fin_sent_at, a.fin_sequence, a.snd_nxt, a.state()));
        let fin = tx(&mut a, 50);
        assert!(fin.p.is_empty() && (fin.flags(), fin.seq(), a.fin_sequence, a.snd_nxt, a.state(), a.congestion.cwnd()) == (FIN | ACK, next.0, Some(next), s_add(next, 1), State::FinWait1, 10_000));
        no_tx(&mut a, 50);
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//= reason=SND.WL1 and SND.WL2 order the ACKs that leave SND.UNA where it is. One that advances it brings its window in any case, as in Linux's tcp_may_update_window and as section 3.8.6 suggests for the highest acknowledgment number.
//# If (SND.WL1 < SEG.SEQ or (SND.WL1 = SEG.SEQ and SND.WL2 =< SEG.ACK)), set
//# SND.WND <- SEG.WND, set SND.WL1 <- SEG.SEQ, and set SND.WL2 <- SEG.ACK.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# If SND.UNA =< SEG.ACK =< SND.NXT, the send window should
//# be updated.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6
//= type=test
//# A refinement to avoid this problem is to act on
//# the window information from segments that carry the highest
//# acknowledgment number (that is, segments with an acknowledgment
//# number equal to or greater than the highest previously received).
#[test]
fn window_updates_order_by_ack_then_sequence() {
    for iss in [100, u32::MAX - 4] {
        let (mut a, _) = pair(config(64, 8), iss); send_w(&mut a, 40, b"abcdefgh");
        let (seq, ack) = (a.receive.next(), a.snd_una);
        for (i, (so, ko, w, ok)) in [(1, 0, 40, true), (1, 0, 41, true), (1, 1, 42, true), (1, 0, 43, false), (0, 2, 44, true), (2, 2, 45, true), (1, 2, 46, false), (3, 1, 47, false)].into_iter().enumerate() {
            let (s, k, b) = (s_add(seq, so), s_add(ack, ko), (a.snd_wnd, a.wl1, a.wl2));
            inject(&mut a, 50 + i as u64, s, k, ACK, w, b"");
            assert_eq!((a.snd_wnd, a.wl1, a.wl2), if ok { (u32::from(w), s, k) } else { b });
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# This should not occur since a FIN has been received from the remote side. Ignore
//# the segment text.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//= reason=Closing-state test additionally checks URG after FIN cannot advance the urgent endpoint.
//# This should not occur since a FIN has been received from the remote side. Ignore the
//# URG.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.3
//= type=test
//# Return "error: connection closing".
#[test]
fn text_after_fin_is_ignored_in_closing_states() {
    for closing in [false, true] {
        let (mut a, mut b) = pair(config(64, 8), 100);
        if closing { a.shutdown().unwrap(); packet(&mut a, 40); }
        b.write(b"last").unwrap(); b.shutdown().unwrap(); deliver(&mut b, &mut a, 50);
        assert_eq!(a.state(), if closing { State::Closing } else { State::CloseWait });
        for step in 0..2 {
            a.take_events();
            let (next, ack, st, tot, urg) = (a.receive.next(), a.snd_una, a.state(), a.received_total, (a.rcv_up, a.urgent_remaining()));
            inject(&mut a, 60 + step * 20, next, ack, ACK | PSH | URG, 64, b"bad");
            assert_eq!(((a.rcv_up, a.urgent_remaining()), a.state(), a.receive.next(), a.received_total, a.receive.readable()), (urg, st, next, tot, if step == 0 { 4 } else { 0 }));
            let ev = a.take_events(); assert!(!ev.readable && !ev.pushed);
            if step == 0 {
                read_eq(&mut a, b"last");
                if closing { let k = a.snd_nxt; inject(&mut a, 70, next, k, ACK, 64, b""); assert_eq!(a.state(), State::TimeWait); }
                else { a.shutdown().unwrap(); packet(&mut a, 70); assert_eq!(a.state(), State::LastAck); }
            }
            assert_eq!(a.read(&mut [0; 8]), Ok(0));
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.2.2
//= type=test
//# A TCP implementation MUST include a SWS avoidance algorithm in the receiver
//# (MUST-39).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//= reason=RCV.NXT advances over contiguous data. SHLD-14 records scale rounding and zero windows for lack of memory. Both preserve prior credit for input.
//# Once the TCP endpoint takes responsibility for the data, it advances RCV.NXT over the
//# data accepted, and adjusts RCV.WND as appropriate to the current buffer availability.
//# The total of RCV.NXT and RCV.WND should not be reduced.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.2
//= type=test
//# Segmentize the buffer and send it with a piggybacked
//# acknowledgment (acknowledgment value = RCV.NXT).  If there is
//# insufficient space to remember this buffer, simply return "error:
//# insufficient resources".

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.3
//= type=test
//# When the TCP endpoint takes responsibility for delivering data to
//# the user, that fact must be communicated to the sender via an
//# acknowledgment.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# When the TCP endpoint takes responsibility for delivering
//# the data to the user, it must also acknowledge the receipt
//# of the data.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8
//= type=test
//# When the sender creates a segment and transmits it, the sender
//# advances SND.NXT.  When the receiver accepts a segment, it advances
//# RCV.NXT and sends an acknowledgment.  When the data sender receives
//# an acknowledgment, it advances SND.UNA.
#[test]
fn handshake_data_backpressure_partial_reads_and_sequence_wrap() {
    let (mut a, mut b) = pair(config(8, 4), u32::MAX - 2);
    assert_eq!((a.write(b"abcdefghij"), a.write(b"i"), b.read(&mut [0; 1]), b.read(&mut [])), (Ok(8), Err(Error::WouldBlock), Err(Error::WouldBlock), Err(Error::InvalidArgument)));
    deliver(&mut a, &mut b, 40); assert!(!b.ack_pending && b.ack_deadline == Some(200_040));
    deliver(&mut a, &mut b, 50); assert!(b.ack_pending); deliver(&mut b, &mut a, 60);
    assert_eq!((a.acknowledged(), a.take_events().acknowledged, a.write(b"ijkl")), (8, Some(8), Ok(4)));
    read_eq(&mut b, b"ab"); assert!(!b.ack_pending); read_eq(&mut b, b"cd"); assert!(!b.ack_pending);
    read_eq(&mut b, b"efgh"); assert!(b.ack_pending);
    deliver(&mut b, &mut a, 70); deliver(&mut a, &mut b, 80); read_eq(&mut b, b"ijkl"); assert_eq!(b.received_total, 12);
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.4
//= type=test
//# However, there MUST be a way for an application to disable the Nagle algorithm
//# on an individual connection (MUST-17).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.4
//= type=test
//# A TCP implementation SHOULD implement the Nagle algorithm to coalesce short
//# segments (SHLD-7).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.2.1
//= type=test
//# A TCP implementation MUST include a SWS avoidance algorithm in the sender
//# (MUST-38).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.3
//= type=test
//# A TCP endpoint SHOULD implement a delayed ACK (SHLD-18), but an ACK should not
//# be excessively delayed; in particular, the delay MUST be less than 0.5 seconds
//# (MUST-40).
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
//= type=test
//= reason=Receiver role, all recovery profiles. Default 200ms timer; configuration rejects >=500ms. Existing tests assert no early output, timeout at first packet+200ms, and immediate second full-RMSS ACK; caller must service scheduled timeout/poll. Not a guarantee when host ignores deadlines.
//# The delayed ACK algorithm specified in [RFC1122] SHOULD be used by a TCP receiver.
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
//= type=test
//= reason=Receiver role, all recovery profiles. Default 200ms timer; configuration rejects >=500ms. Existing tests assert no early output, timeout at first packet+200ms, and immediate second full-RMSS ACK; caller must service scheduled timeout/poll. Not a guarantee when host ignores deadlines.
//# When using delayed ACKs, a TCP receiver MUST NOT excessively delay acknowledgments.
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
//= type=test
//= reason=Receiver role, all recovery profiles. Default 200ms timer; configuration rejects >=500ms. Existing tests assert no early output, timeout at first packet+200ms, and immediate second full-RMSS ACK; caller must service scheduled timeout/poll. Not a guarantee when host ignores deadlines.
//# Specifically, an ACK SHOULD be generated for at least every second full-sized segment,
//# and MUST be generated within 500 ms of the arrival of the first unacknowledged packet.
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
//= type=test
//= reason=Receiver role, all recovery profiles. Default 200ms timer; configuration rejects >=500ms. Existing tests assert no early output, timeout at first packet+200ms, and immediate second full-RMSS ACK; caller must service scheduled timeout/poll. Not a guarantee when host ignores deadlines.
//# Finally, we repeat that an ACK MUST NOT be delayed for more than 500 ms waiting on a
//# second full-sized segment to arrive.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.2.1
//= type=test
//# To avoid a resulting deadlock, it is necessary to have a
//# timeout to force transmission of data, overriding the SWS avoidance
//# algorithm.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.2.1
//= type=test
//# (4)  or if the override timeout occurs.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.2.1
//= type=test
//# The override
//# timeout should be in the range 0.1 - 1.0 seconds.
#[test]
fn delayed_ack_nagle_and_override_deadlines() {
    let (mut a, mut b) = pair(config(64, 4), 100);
    a.write(b"abcd").unwrap(); deliver(&mut a, &mut b, 40); no_tx(&mut a, 50); no_tx(&mut b, 50);
    b.timeout(200_040).unwrap(); deliver(&mut b, &mut a, 200_040);
    a.write(b"e").unwrap(); deliver(&mut a, &mut b, 200_050);
    a.write(b"f").unwrap(); no_tx(&mut a, 200_060); a.timeout(700_050).unwrap(); no_tx(&mut a, 700_050);
    a.set_nagle(false); assert_eq!(&tx(&mut a, 700_050).p[..], b"f");
    let (mut a, _) = pair(config(64, 4), 100); a.set_nagle(false); ack_nxt(&mut a, 40, 2);
    a.write(b"abcdef").unwrap(); no_tx(&mut a, 50); a.timeout(500_040).unwrap(); assert_eq!(&tx(&mut a, 500_040).p[..], b"ab");
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.5
//= type=test
//# A TCP implementation MUST support simultaneous open attempts (MUST- 10).

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.3
//= type=test
//# Otherwise, enter SYN-RECEIVED, form a SYN,ACK segment
//#
//#       <SEQ=ISS><ACK=RCV.NXT><CTL=SYN,ACK>
//#
//# -  and send it.
#[test]
fn simultaneous_open_and_lost_final_ack() {
    let cfg = config(64, 8);
    let (mut a, mut b) = (Connection::active(tuple(), cfg.clone(), 10, 0).unwrap(), Connection::active(reverse(tuple()), cfg, 50, 0).unwrap());
    let (as1, bs1) = (tx(&mut a, 0), tx(&mut b, 0));
    in_pkt(&mut a, 10, &bs1); in_pkt(&mut b, 10, &as1); assert_eq!(a.state(), State::SynReceived);
    let (sa, sb) = (tx(&mut a, 20), tx(&mut b, 20));
    assert_eq!((sa.seq(), sb.seq(), sa.flags(), sb.flags()), (10, 50, SYN | ACK | ECE, SYN | ACK | ECE));
    in_pkt(&mut a, 30, &sb); in_pkt(&mut b, 30, &sa);
    assert!(a.state() == State::Established && b.state() == State::Established && a.ecn_send() && b.ecn_send());
    packet(&mut a, 40); in_pkt(&mut a, 50, &sb); assert_eq!((tx(&mut a, 50).flags(), a.snd_nxt), (ACK, Seq(11)));
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
//= type=test
//# The following procedure MUST be used to handle excessive retransmissions of data
//# segments (MUST-20):

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
//= type=test
//# SYN retransmissions MUST be handled in the general way just described for data
//# retransmissions, including notification of the application layer.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
//= type=test
//# (e) TCP implementations SHOULD inform the application of the delivery problem
//# (unless such information has been disabled by the application; see the
//# "Asynchronous Reports" section (Section 3.9.1.8)), when R1 is reached and before R2
//# (SHLD-9).

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
//= type=test
//# The value of R2 SHOULD correspond to at least 100 seconds (SHLD-11).

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.8
//= type=test
//= reason=Default SYN/data R2 terminal behavior; the send queue is freed at the timeout, received data and the terminal handle at release; timer servicing belongs to driver; explicit application stall timeout is separate.
//# For any state if the user timeout expires, flush all queues, signal the user "error:
//# connection aborted due to user timeout" in general and for any outstanding calls, delete
//# the TCB, enter the CLOSED state, and return.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
//= type=test
//# (a)  There are two thresholds R1 and R2 measuring the amount of
//#      retransmission that has occurred for the same segment.  R1 and
//#      R2 might be measured in time units or as a count of
//#      retransmissions (with the current RTO and corresponding backoffs
//#      as a conversion factor, if needed).

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
//= type=test
//# (c)  When the number of transmissions of the same segment reaches a
//#      threshold R2 greater than R1, close the connection.
#[test]
fn syn_and_data_failures_warn_before_default_r2_expires() {
    for hs in [true, false] {
        let cfg = config(64, 8); assert!(cfg.user_timeout_us >= 100_000_000);
        let mut a = if hs { Connection::active(tuple(), cfg, 100, 0).unwrap() } else { pair(cfg, 100).0 };
        a.take_events(); if !hs { a.write(b"lost").unwrap(); }
        let orig = tx(&mut a, 40);
        for i in 0..3 {
            let dl = fire_rto(&mut a);
            assert_eq!((a.take_events().retransmission_warning, a.take_route_advice()), (i == 2, i == 2));
            assert_ne!(a.state(), State::Closed);
            let r = tx(&mut a, dl); assert_eq!((r.seq(), &r.p[..], r.flags() & SYN), (orig.seq(), &orig.p[..], orig.flags() & SYN));
        }
        let dl = a.user_deadline().unwrap();
        a.timeout(dl - 1).unwrap(); assert_ne!(a.state(), State::Closed);
        a.timeout(dl).unwrap(); assert_eq!(a.take_events().closed, Some(CloseReason::TimedOut));
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.2
//= type=test
//# The transmitter SHOULD collapse successive bits when it packetizes data, to send
//# the largest possible segment (SHLD-27).

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.2
//= type=test
//# However, a TCP implementation SHOULD send a maximum-sized segment whenever
//# possible (SHLD-28) to improve performance (see Section 3.8.6.2.1).

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.2
//= type=test
//= reason=FIFO byte queue across successive writes, not per-write completion records.
//# Multiple SENDs are served in first come, first served order, so the TCP endpoint will
//# queue those it cannot service immediately.
#[test]
fn successive_writes_coalesce_to_mss_and_push_the_final_segment() {
    let (mut a, _) = pair(config(64, 8), 100); a.set_nagle(false);
    for b in [&b"ab"[..], &b"cdef"[..], &b"ghijk"[..]] { assert_eq!(a.write(b), Ok(b.len())); }
    for e in [&b"abcdefgh"[..], &b"ijk"[..]] { let s = tx(&mut a, 40); assert!(&s.p[..] == e && s.flags() & PSH != 0); }
    no_tx(&mut a, 40);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.2
//= type=test
//= reason=Scaling-capable endpoint offers WS in active SYN and echoes only peer-offered WS in passive SYN-ACK; scale fixed for connection.
//# The three-byte Window Scale option MAY be sent in a <SYN> segment by
//# a TCP.
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.2
//= type=test
//= reason=Scaling-capable endpoint offers WS in active SYN and echoes only peer-offered WS in passive SYN-ACK; scale fixed for connection.
//# Thus, a TCP that is prepared to scale windows SHOULD send the option,
//# even if its own scale factor is 1 and the exponent 0.
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.2
//= type=test
//= reason=Scaling-capable endpoint offers WS in active SYN and echoes only peer-offered WS in passive SYN-ACK; scale fixed for connection.
//# This option MAY be sent in an initial <SYN> segment (i.e., a segment
//# with the SYN bit on and the ACK bit off).
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.2
//= type=test
//= reason=Scaling-capable endpoint offers WS in active SYN and echoes only peer-offered WS in passive SYN-ACK; scale fixed for connection.
//# If a Window Scale option
//# was received in the initial <SYN> segment, then this option MAY be
//# sent in the <SYN,ACK> segment.
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.3
//= type=test
//= reason=SYN-only WS output sends capacity-derived local_scale, including passive echo after peer offer; selected R=2 is asserted on wire.
//# o  If a TCP receives a <SYN> segment containing a Window Scale
//# option, it SHOULD send its own Window Scale option in the
//# <SYN,ACK> segment.
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.3
//= type=test
//= reason=SYN-only WS output sends capacity-derived local_scale, including passive echo after peer offer; selected R=2 is asserted on wire.
//# o  The Window Scale option MUST be sent with shift.cnt = R, where R
//# is the value that the TCP would like to use for its receive
//# window.
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.1
//= type=test
//= reason=Wire tests inject changed WS on established data/ACK, including zero/nonzero/absent negotiation, and assert fixed shifts, unchanged effective window expansion and no outgoing non-SYN WS.
//# This option is sent only in a <SYN> segment (a
//# segment with the SYN bit on), hence the window scale is fixed in each
//# direction when a connection is opened.
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.2
//= type=test
//= reason=WS wire kind fixed at 3 in SYN layout; independent option parser/clamp assertions use literal kind 3.
//# Kind: 3
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.2
//= type=test
//= reason=WS emits [NOP,3,3,local_scale], parser only accepts option length 3.
//# Length: 3 bytes
fn syn_option_layout_and_short_output_are_transactional() {
    for (sa, sc) in [(false, true), (true, false), (true, true)] {
        for lts in [false, true] {
            for pts in [false, true] {
                if !sa && pts { continue; }
                for (ls, ps) in [(false, false), (false, true), (true, false), (true, true)] {
                    let cfg = ConnectionConfig { ecn: false, receive_ip_payload_limit: 200, sack: ls, timestamps: lts, send_ip_payload_limit: match (lts, ls) { (true, true) => 44, (true, false) => 40, (false, true) => 32, (false, false) => 28 }, ..config(131072, 300) };
                    let mut c = if sa {
                        let mut o = vec![2, 4, 1, 44];
                        if ps { o.extend_from_slice(&[1, 1, 4, 2]); }
                        if sc { o.extend_from_slice(&[1, 3, 3, 7]); }
                        if pts { o.extend_from_slice(&[1, 1, 8, 10, 0, 0, 0, 2, 0, 0, 0, 0]); }
                        let (mut inp, m) = ([0; 60], ip(reverse(tuple())));
                        let n = wire::encode(m, hdr_b(900, 0, SYN, 65535), &o, &[], &mut inp).unwrap();
                        Connection::passive(tuple(), cfg, 100, 3_000, &wire::parse(m, &inp[..n]).unwrap()).unwrap()
                    } else { Connection::active(tuple(), cfg, 100, 3_000).unwrap() };
                    let (ts, so) = (lts && (!sa || pts), ls && (!sa || ps));
                    let mut exp = vec![2, 4, 0, 180];
                    if ts { exp.extend_from_slice(if so { &[4, 2, 8, 10] } else { &[1, 1, 8, 10] }); exp.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, if sa { 2 } else { 0 }]); }
                    else if so { exp.extend_from_slice(&[1, 1, 4, 2]); }
                    if sc { exp.extend_from_slice(&[1, 3, 3, 2]); }
                    let (sz, snap) = (20 + exp.len(), |c: &Connection| (c.now, c.snd_nxt, c.last_sent, c.last_ack_sent, c.advertised_edge, c.ts_recent, c.last_timestamp_sent_at, c.sample, c.next_deadline(), c.syn_pending, (c.ack_pending, c.sack_receive, c.sack_send, c.timestamps, c.scaling, c.state)));
                    let before = snap(&c);
                    for len in 0..sz { let mut s = vec![0xa5; len]; assert_eq!(c.transmit(4_000, &mut s), Err(Error::OutputTooSmall)); assert!(s.iter().all(|&b| b == 0xa5) && snap(&c) == before); }
                    let mut out = vec![0; sz]; assert_eq!(c.transmit(4_000, &mut out), Ok(Some(sz)));
                    let s = seg_a(&out);
                    assert_eq!((s.raw_options, s.header.flags, s.header.window, s.options.mss, s.options.window_scale, s.options.timestamps, s.options.sack_permitted, c.sack_receive), (exp.as_slice(), SYN | if sa { ACK } else { 0 }, 65535, Some(180), sc.then_some(2), ts.then_some((4, if sa { 2 } else { 0 })), so, so));
                    assert!(s.payload.is_empty() && !c.syn_pending);
                }
            }
        }
    }
}

#[test]
fn output_small_and_none_do_not_commit_protocol_state() {
    let mut a = Connection::active(tuple(), config(64, 8), 42, 0).unwrap();
    small_noop(&mut a, 100, 27, |a| (a.syn_pending, a.snd_nxt, a.next_deadline(), a.now, a.advertised_edge));
    assert_eq!(a.write(b"queued"), Ok(6)); assert!(tx(&mut a, 100).p.is_empty());
    let b = (a.snd_nxt, a.next_deadline(), a.now); no_tx(&mut a, 200); assert_eq!((a.snd_nxt, a.next_deadline(), a.now), b);
    //= https://www.rfc-editor.org/rfc/rfc7323#section-5.4
    //= type=test
    //= reason=Every input/transmit checks nondecreasing Instant, TSval derived by fixed selected local tick scaling (default milliseconds) modulo2^32; repeated Instant intentionally repeats TSval. Physical rate/precision remain caller obligations; endpoint timestamp half-range gap checks are separate.
    //# The PAWS mechanism also puts a strong monotonicity requirement on the
    //# sender's timestamp clock.
    assert_eq!(a.transmit(99, &mut [0; 128]), Err(Error::TimeWentBackwards));
    let (mut a, _) = pair(config(64, 8), 42); a.write(b"data").unwrap();
    small_noop(&mut a, 100, 23, |a| (a.snd_nxt, a.next_deadline(), a.now, a.advertised_edge));
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.8
//= type=test
//# For any state if the retransmission timeout expires on a segment in the
//# retransmission queue, send the segment at the front of the retransmission
//# queue again, reinitialize the retransmission timer, and return.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//= reason=Partial cumulative ACK removes only covered bytes and reports progress; future ACK rejection additionally in rfc5961_ack_bounds_are_inclusive_and_reject_all_incoming_side_effects.
//# If SND.UNA < SEG.ACK =< SND.NXT, then set SND.UNA <- SEG.ACK. Any segments on the
//# retransmission queue that are thereby entirely acknowledged are removed. Users should
//# receive positive acknowledgments for buffers that have been SENT and fully acknowledged
//# (i.e., SEND buffer should be returned with "ok" response). If the ACK is a duplicate
//# (SEG.ACK =< SND.UNA), it can be ignored. If the ACK acks something not yet sent (SEG.ACK
//# > SND.NXT), then send an ACK, drop the segment, and return.
//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//= reason=Partial-ACK/wrap trace verifies successful emission times and original packet boundaries; rto_variable_packets_partial_ack_fresh_tail_and_failed_output also covers configured floors and SACK/RACK.
//# An implementation MUST manage the retransmission timer(s) in such a way that a segment
//# is never retransmitted too early, i.e., less than one RTO after the previous
//# transmission of that segment.
//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//= reason=Ordinary non-SACK RTO with partial cumulative ACK and sequence wrap.
//# (5.5) The host MUST set RTO <- RTO * 2 ("back off the timer").
//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//= reason=Partial-ACK/wrap trace verifies successful emission times and original packet boundaries; rto_variable_packets_partial_ack_fresh_tail_and_failed_output also covers configured floors and SACK/RACK.
//# (5.1) Every time a packet containing data is sent (including a retransmission), if the
//# timer is not running, start it running so that it will expire after RTO seconds (for
//# the current value of RTO).
//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//= reason=Ordinary non-SACK RTO with partial cumulative ACK and sequence wrap.
//# (5.2) When all outstanding data has been acknowledged, turn off the retransmission
//# timer.
//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//= reason=Partial-ACK/wrap trace verifies successful emission times and original packet boundaries; rto_variable_packets_partial_ack_fresh_tail_and_failed_output also covers configured floors and SACK/RACK.
//# (5.3) When an ACK is received that acknowledges new data, restart the retransmission
//# timer so that it will expire after RTO seconds (for the current value of RTO).
//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//= reason=Ordinary non-SACK RTO with partial cumulative ACK and sequence wrap.
//# (5.4) Retransmit the earliest segment that has not been acknowledged by the TCP
//# receiver.
//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//= reason=Ordinary non-SACK RTO with partial cumulative ACK and sequence wrap.
//# (5.6) Start the retransmission timer, such that it expires after RTO seconds (for the
//# value of RTO after the doubling operation outlined in 5.5).

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.4
//= type=test
//# A new acknowledgment (called an "acceptable ack") is one for which
//# the inequality below holds:
//#
//#    SND.UNA < SEG.ACK =< SND.NXT

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.4
//= type=test
//# A segment on the retransmission queue is fully acknowledged if the
//# sum of its sequence number and length is less than or equal to the
//# acknowledgment value in the incoming segment.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8
//= type=test
//# Because segments may be lost due to errors
//# (checksum test failure) or network congestion, TCP uses
//# retransmission to ensure delivery of every segment.
#[test]
fn retransmission_uses_partial_ack_base_and_never_sends_unsent_tail() {
    let (mut a, mut b) = pair(config(64, 8), u32::MAX - 4);
    a.set_nagle(false); send_w(&mut a, 40, b"abcdefghijk");
    let ack = s_add(a.send_base, 3); ack_a(&mut a, 50, ack, 64);
    let high = a.snd_nxt; assert_eq!((a.acknowledged(), a.rto_deadline), (3, Some(50 + a.rto())));
    ack_a(&mut a, 60, ack, 64); let dl = a.rto_deadline.unwrap(); assert_eq!(dl, 50 + a.rto());
    a.timeout(dl - 1).unwrap(); assert!(!a.retx_pending);
    a.timeout(dl).unwrap(); assert!(a.retx_pending && a.snd_nxt == high);
    small_noop(&mut a, dl, 24, |a| (a.retx_pending, a.next_deadline()));
    let r = tx(&mut a, dl);
    assert_eq!((r.seq(), &r.p[..], a.snd_nxt, a.sample.is_none()), (ack.0, &b"defgh"[..], high, true));
    assert!(a.rto() >= 2_000_000 && a.rto_deadline == Some(dl + a.rto()));
    let (iv, s2) = (a.rto(), dl + a.rto()); a.timeout(s2 - 1).unwrap();
    let fr = tx(&mut a, s2 - 1); assert_eq!((fr.seq(), &fr.p[..], a.rto_deadline, a.retx_pending), (high.0, &b"ijk"[..], Some(s2), false));
    a.timeout(s2).unwrap(); let r2 = tx(&mut a, s2);
    assert_eq!((r2.seq(), &r2.p[..], s2 - dl, a.rto_deadline), (ack.0, &b"defgh"[..], iv, Some(s2 + a.rto())));
    let (mut c, mut d) = pair(config(64, 8), 100); send_w(&mut c, 40, b"lost");
    let dl = fire_rto(&mut c); deliver(&mut c, &mut d, dl); d.timeout(dl + 200_000).unwrap(); deliver(&mut d, &mut c, dl + 200_000);
    assert_eq!((c.acknowledged(), c.rto_deadline, d.read(&mut [0; 4]), b.read(&mut [0; 1])), (4, None, Ok(4), Err(Error::WouldBlock)));
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.6
//= type=test
//# The user who CLOSEs may continue to RECEIVE until the TCP receiver is told that
//# the remote peer has CLOSED also.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# if the FIN segment is now acknowledged, then enter FIN- WAIT-2 and continue
//# processing in that state.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# The only thing that can arrive in this state is a retransmission of the remote
//# FIN. Acknowledge it, and restart the 2 MSL timeout.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# If our FIN is now acknowledged, delete the TCB, enter the CLOSED
//# state, and return.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.2
//= type=test
//# Return "error: connection closing" and do not service request.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.4
//= type=test
//= reason=CLOSE-WAIT sends final reply data with FIN and enters LAST-ACK only on committed output.
//# Queue this request until all preceding SENDs have been segmentized; then send a FIN
//# segment, enter LAST-ACK state.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//= reason=FIN advances receive sequence and half_closed event, sends ACK, preserves buffered bytes for subsequent read.
//# If the FIN bit is set, signal the user "connection closing" and return any pending
//# RECEIVEs with same message, advance RCV.NXT over the FIN, and send an acknowledgment for
//# the FIN. Note that FIN implies PUSH for any segment text not yet delivered to the user.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# In addition to the processing for the ESTABLISHED state,
//# if the retransmission queue is empty, the user's CLOSE
//# can be acknowledged ("ok") but do not delete the TCB.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# Enter the CLOSE-WAIT state.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# Enter the TIME-WAIT state.  Start the time-wait timer,
//# turn off the other timers.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# Remain in the TIME-WAIT state.  Restart the 2 MSL time-
//# wait timeout.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.6
//= type=test
//# In this case, a FIN segment can be constructed and placed on the
//# outgoing segment queue.  No further SENDs from the user will be
//# accepted by the TCP implementation, and it enters the FIN-WAIT-1
//# state.  RECEIVEs are allowed in this state.  All segments
//# preceding and including FIN will be retransmitted until
//# acknowledged.  When the other TCP peer has both acknowledged the
//# FIN and sent a FIN of its own, the first TCP peer can ACK this
//# FIN.  Note that a TCP endpoint receiving a FIN will ACK but not
//# send its own FIN until its user has CLOSED the connection also.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.6
//= type=test
//# If an unsolicited FIN arrives from the network, the receiving TCP
//# endpoint can ACK it and tell the user that the connection is
//# closing.  The user will respond with a CLOSE, upon which the TCP
//# endpoint can send a FIN to the other TCP peer after sending any
//# remaining data.  The TCP endpoint then waits until its own FIN is
//# acknowledged whereupon it deletes the connection.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.6.1
//= type=test
//# The normal TCP close sequence delivers buffered data reliably in both
//# directions.  Since the two directions of a TCP connection are closed
//# independently, it is possible for a connection to be "half closed",
//# i.e., closed in only one direction, and a host is permitted to
//# continue sending data in the open direction on a half-closed
//# connection.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.4
//= type=test
//# It should also be clear that
//# users should continue to RECEIVE on CLOSING connections since the
//# remote peer may be trying to transmit the last of its data.  Thus,
//# CLOSE means "I have no more to send" but does not mean "I will not
//# receive any more."
#[test]
fn fin_half_close_time_wait_and_duplicate_fin_restart() {
    let (mut a, mut b) = pair(config(64, 8), 100);
    a.write(b"last").unwrap(); a.shutdown().unwrap(); assert_eq!(a.write(b"no"), Err(Error::InvalidState));
    deliver(&mut a, &mut b, 40);
    assert_eq!((a.state(), a.write(b"no"), a.send.len(), b.state()), (State::FinWait1, Err(Error::InvalidState), 4, State::CloseWait));
    let ev = b.take_events(); assert!(ev.readable && ev.half_closed && (b.read(&mut [0; 8]), b.read(&mut [0; 8])) == (Ok(4), Ok(0)));
    deliver(&mut b, &mut a, 50); assert_eq!((a.state(), a.write(b"no"), a.send.len()), (State::FinWait2, Err(Error::InvalidState), 0));
    b.write(b"reply").unwrap(); b.shutdown().unwrap(); let fin = del_p(&mut b, &mut a, 60);
    assert_eq!((b.state(), b.write(b"no"), b.send.len(), a.state(), a.write(b"no"), a.send.len(), a.take_events().closed), (State::LastAck, Err(Error::InvalidState), 5, State::TimeWait, Err(Error::InvalidState), 0, Some(CloseReason::Normal)));
    let dl = a.next_deadline().unwrap(); in_pkt(&mut a, 70, &fin);
    assert_eq!((dl, a.next_deadline()), (60 + 120_000_000, Some(70 + 120_000_000)));
    deliver(&mut a, &mut b, 80); assert_eq!((b.state(), b.close_reason(), b.next_deadline()), (State::Closed, Some(CloseReason::Normal), None));
    no_tx(&mut b, 80); assert_eq!((a.read(&mut [0; 8]), a.read(&mut [0; 8])), (Ok(5), Ok(0)));
    a.timeout(dl).unwrap(); assert_eq!(a.state(), State::TimeWait);
    fire_dl(&mut a); assert_eq!(a.state(), State::Closed);
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# if the ACK acknowledges our FIN, then enter the TIME-WAIT state;
//# otherwise, ignore the segment.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//= reason=Unacknowledged local FIN enters CLOSING; fin_half_close_time_wait_and_duplicate_fin_restart covers acknowledged branch and timer cancellation.
//# If our FIN has been ACKed (perhaps in this segment), then enter TIME-WAIT, start the
//# time-wait timer, turn off the other timers; otherwise, enter the CLOSING state.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.6
//= type=test
//# A simultaneous CLOSE by users at both ends of a connection causes
//# FIN segments to be exchanged (Figure 13).  When all segments
//# preceding the FINs have been processed and acknowledged, each TCP
//# peer can ACK the FIN it has received.  Both will, upon receiving
//# these ACKs, delete the connection.
#[test]
fn simultaneous_close_and_fin_retransmission() {
    let (mut a, mut b) = pair(config(64, 8), 100); a.shutdown().unwrap(); b.shutdown().unwrap();
    let (af, bf) = (tx(&mut a, 40), tx(&mut b, 40)); in_pkt(&mut a, 50, &bf); in_pkt(&mut b, 50, &af);
    assert_eq!((a.state(), b.state(), a.write(b"no"), a.send.len()), (State::Closing, State::Closing, Err(Error::InvalidState), 0));
    ack_una(&mut a, 55, 64); assert_eq!((a.state(), a.time_wait_deadline), (State::Closing, None));
    packet(&mut b, 60); deliver(&mut a, &mut b, 60); assert_eq!(b.state(), State::TimeWait);
    let dl = fire_rto(&mut a); assert_ne!(del_p(&mut a, &mut b, dl).flags() & FIN, 0);
    deliver(&mut b, &mut a, dl); assert_eq!(a.state(), State::TimeWait);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# if the ACK acknowledges our FIN, then enter the TIME-WAIT state;
//# otherwise, ignore the segment.
fn closing_enters_time_wait_without_second_ack() {
    let (mut a, mut b) = pair(config(64, 8), 100); a.shutdown().unwrap(); b.shutdown().unwrap();
    let (af, bf) = (tx(&mut a, 40), tx(&mut b, 40)); in_pkt(&mut a, 50, &bf); in_pkt(&mut b, 50, &af);
    assert_eq!((a.state(), b.state()), (State::Closing, State::Closing));
    let (aa, ba) = (tx(&mut a, 50), tx(&mut b, 50));
    assert!(aa.flags() == ACK && aa.p.is_empty() && ba.flags() == ACK && ba.p.is_empty());
    no_tx(&mut a, 50); no_tx(&mut b, 50); in_pkt(&mut a, 60, &ba); in_pkt(&mut b, 60, &aa);
    assert_eq!((a.state(), b.state()), (State::TimeWait, State::TimeWait)); no_tx(&mut a, 60); no_tx(&mut b, 60);
    let (mut a, mut b) = pair(config(64, 8), 100);
    a.shutdown().unwrap(); deliver(&mut a, &mut b, 40); deliver(&mut b, &mut a, 50); assert_eq!(a.state(), State::FinWait2);
    b.shutdown().unwrap(); let fin = del_p(&mut b, &mut a, 60); assert_eq!(a.state(), State::TimeWait);
    let ack = tx(&mut a, 60); assert_eq!((fin.flags() & FIN, ack.flags(), ack.ack()), (FIN, ACK, fin.seq().wrapping_add(1))); no_tx(&mut a, 60);
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# 3) If the RST bit is set and the sequence number does not exactly match the
//# next expected sequence value, yet is within the current receive window, TCP
//# endpoints MUST send an acknowledgment (challenge ACK):

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# After sending the challenge ACK, TCP endpoints MUST drop the unacceptable
//# segment and stop processing the incoming packet further.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# if the ACK bit is off, drop the segment and return

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.3
//= type=test
//= reason=ACK-only/text without SYN cannot establish a SYN-SENT connection.
//# Fifth, if neither of the SYN or RST bits is set, then drop the segment and return.

//= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
//= type=test
//= reason=After dropping a non-exact in-window RST and sending a challenge ACK, delivers and reads subsequent normal data segment 'x' before an exact-match RST closes the connection.
//# Further
//# segments destined to this connection will be processed as normal.
#[test]
fn invalid_ack_reset_and_unsynchronized_text_are_not_processed() {
    let (mut a, _) = pair(config(64, 8), 100); send_w(&mut a, 40, b"retained");
    let (next, high) = (a.receive.next(), a.snd_nxt);
    inject(&mut a, 50, next, s_add(high, 1), ACK, 0, b"bad"); assert_eq!((a.send.len(), a.receive.readable(), a.snd_wnd), (8, 0, 64));
    packet(&mut a, 55); inject(&mut a, 60, next, high, FIN | PSH, 0, b"bad");
    assert!(!a.events_pending() && (a.receive.readable(), a.receive.next(), a.state(), a.send.len(), a.snd_wnd) == (0, next, State::Established, 8, 64));
    no_tx(&mut a, 60); inject(&mut a, 70, s_add(next, 64), high, RST | ACK, 0, b""); assert!(a.state() == State::Established && !a.ack_pending);
    inject(&mut a, 80, s_add(next, 1), high, RST | ACK, 0, b"rejected");
    assert!(a.challenge_ack_pending && (a.state(), a.receive.readable(), a.receive.next(), a.send.len()) == (State::Established, 0, next, 8));
    let r1 = tx(&mut a, 80); assert_eq!((r1.flags(), r1.ack()), (ACK, next.0));
    inject(&mut a, 85, next, high, ACK, 64, b"x"); read_eq(&mut a, b"x");
    let next = a.receive.next(); inject(&mut a, 90, next, s_add(high, 999), RST | ACK, 0, b"");
    assert_eq!((a.close_reason(), a.state()), (Some(CloseReason::Reset), State::Closed));
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.3
//= type=test
//# Otherwise (no ACK), drop the segment and return.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.3
//= type=test
//# If SEG.ACK =< ISS or SEG.ACK > SND.NXT, send a reset (unless the RST bit
//# is set, if so drop the segment and return)
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.3
//= type=test
//= reason=SYN-SENT validates ACK before RST; no response to unacceptable RST. Erratum 8167 remains separate.
//# If SEG.ACK =< ISS or SEG.ACK > SND.NXT, send a reset (unless the RST bit is set, if so
//# drop the segment and return) <SEQ=SEG.ACK><CTL=RST>
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.3
//= type=test
//= reason=SYN-SENT reset acceptance uses ACK of SYN, not RCV.NXT; terminal reason distinguishes reset.
//# If the ACK was acceptable, then signal to the user "error: connection reset", drop the
//# segment, enter CLOSED state, delete TCB, and return. Otherwise (no ACK), drop the
//# segment and return.
//= https://www.rfc-editor.org/rfc/rfc5961#section-1.1
//= type=test
//= reason=All three defenses are selected for ordinary endpoint operation; RST/SYN/ACK assertion matrices establish the operative behavior, not cryptographic/on-path protection or administrator threat assessment.
//# The mitigations suggested in this document
//# SHOULD be implemented in devices that regularly need to maintain TCP
//# connections of the kind most vulnerable to the attacks described in
//# this document.
// Actor/condition: TCP endpoint; selected blind-attack mitigation.
//= https://www.rfc-editor.org/rfc/rfc5961#section-1.1
//= type=test
//= reason=All three defenses are selected for ordinary endpoint operation; RST/SYN/ACK assertion matrices establish the operative behavior, not cryptographic/on-path protection or administrator threat assessment.
//# These mitigations
//# MAY be implemented in other cases.
// Actor/condition: TCP endpoint; selected blind-attack mitigation.
//= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
//= type=test
//= reason=SYN-SENT reset validation assertion matrix includes arbitrary peer sequences, invalid/missing ACK silence and valid reset closure.
//# In all
//# other cases the receiver MUST silently discard the segment.
// Actor/condition: TCP endpoint; SYN-SENT reset validation.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.3
//= type=test
//# and discard the segment.  Return.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.5.3
//= type=test
//# In the SYN-SENT state (a RST received in
//# response to an initial SYN), the RST is acceptable if the ACK field
//# acknowledges the SYN.

//= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
//= type=test
//= reason=Verifies SYN-SENT accepts RST iff ACK acknowledges SYN (SEG.ACK == ISS+1) across arbitrary SEG.SEQ and u32::MAX wraparound.
//# In the SYN-SENT state (a RST received in response to an initial SYN),
//# the RST is acceptable if the ACK field acknowledges the SYN.
#[test]
fn syn_sent_resets_require_ack_and_abort_outputs_once() {
    for iss in [100u32, u32::MAX] {
        for seq in [0, 0x1234_5678, u32::MAX] {
            let mut a = Connection::active(tuple(), config(64, 8), iss, 0).unwrap(); packet(&mut a, 0);
            for (f, k) in [(RST, iss.wrapping_add(1)), (RST | ACK, iss), (RST | ACK, iss.wrapping_add(2))] {
                inject(&mut a, 10, Seq(seq), Seq(k), f, 0, b""); assert_eq!(a.state(), State::SynSent); no_tx(&mut a, 10);
            }
            for k in [iss.wrapping_sub(1), iss, iss.wrapping_add(2)] {
                inject(&mut a, 15, Seq(seq), Seq(k), SYN | ACK, 64, b"bad");
                let r = tx(&mut a, 15);
                assert!(r.p.is_empty() && !a.events_pending() && (r.flags(), r.seq(), a.state(), a.snd_una, a.snd_nxt, a.irs, a.receive.readable()) == (RST, k, State::SynSent, Seq(iss), Seq(iss.wrapping_add(1)), None, 0));
                if k == iss.wrapping_sub(1) { let s = tx(&mut a, 15); assert_eq!((s.flags() & (SYN | ACK | RST), s.seq(), s.len()), (SYN, iss, 0)); }
                no_tx(&mut a, 15);
            }
            inject(&mut a, 20, Seq(seq), Seq(iss.wrapping_add(1)), RST | ACK, 0, b"");
            assert_eq!((a.state(), a.close_reason()), (State::Closed, Some(CloseReason::Reset))); no_tx(&mut a, 20);
        }
    }
    let (mut a, mut b) = pair(config(64, 8), 100); a.abort();
    assert_eq!((a.state(), a.close_reason()), (State::Closed, Some(CloseReason::Aborted)));
    small_tx(&mut a, 40, 1); deliver(&mut a, &mut b, 40); assert_eq!(b.close_reason(), Some(CloseReason::Reset)); no_tx(&mut a, 50);
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.5.1
//= type=test
//= reason=RST then SYN at the same instant, same ISS and fresh TSval, across wrap and direct/reserved output; one copy per connection, none after another SYN retransmission, none for a bad TSecr.
//# TCP Peer A will continue to
//# try to establish the connection; the problem is now reduced to the
//# basic three-way handshake of Figure 6.
//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//= reason=The refused SYN's copy is ACK-driven; the RTO never fires early: nothing leaves at the first copy's deadline or at expiry-1, and the next copy leaves a full unbacked-off RTO after the second.
//# An implementation MUST manage the retransmission timer(s) in such a way that a segment
//# is never retransmitted too early, i.e., less than one RTO after the previous
//# transmission of that segment.
#[test]
fn refused_syn_is_sent_again_once_after_the_reset() {
    for (iss, res) in [(100u32, false), (100, true), (u32::MAX, false), (u32::MAX, true)] {
        let open = || Connection::active(tuple(), ConnectionConfig { timestamps: true, ecn: false, ..config(64, 8) }, iss, 0).unwrap();
        let out = |a: &mut Connection, now| { let mut b = vec![0; 2048]; test_support::select_and_commit(a, now, &mut b, res).map(|n| { b.truncate(n); Pkt::from(ip(tuple()), b) }) };
        let bad = iss.wrapping_sub(5_000);
        let refuse = |a: &mut Connection, now| {
            timestamp_input(a, now, Seq(7), Seq(bad), ACK, Some((9, 1)), b"");
            let r = out(a, now).unwrap(); assert_eq!((r.flags(), r.seq(), r.ack(), r.raw_opts.len(), r.len()), (RST, bad, 0, 0, 0));
        };
        let is_syn = |p: &Pkt, first: &Pkt| assert!((p.flags(), p.seq(), p.h.window) == (first.flags(), iss, first.h.window) && p.o.timestamps.unwrap().0 > first.o.timestamps.unwrap().0);
        // The first refusal: RST, then the SYN, with its own full RTO.
        let mut a = open(); let first = out(&mut a, 0).unwrap(); assert_eq!((first.flags() & (SYN | ACK), a.next_deadline()), (SYN, Some(1_000_000)));
        refuse(&mut a, 300_000); is_syn(&out(&mut a, 300_000).unwrap(), &first); assert!(out(&mut a, 300_000).is_none());
        assert_eq!((a.state(), a.next_deadline(), a.rto(), a.loss_events.timeouts, a.consecutive_timeouts, a.syn_timed_out, a.sample), (State::SynSent, Some(1_300_000), 1_000_000, 0, 0, false, None));
        // The second: RST only, timer untouched.
        refuse(&mut a, 400_000); assert!(out(&mut a, 400_000).is_none() && a.next_deadline() == Some(1_300_000));
        for now in [1_000_000, 1_299_999] { a.timeout(now).unwrap(); assert!(out(&mut a, now).is_none()); }
        a.timeout(1_300_000).unwrap(); is_syn(&out(&mut a, 1_300_000).unwrap(), &first); assert_eq!((a.next_deadline(), a.loss_events.timeouts), (Some(3_300_000), 1));
        refuse(&mut a, 1_400_000); assert!(out(&mut a, 1_400_000).is_none() && a.next_deadline() == Some(3_300_000));
        // After an RTO retransmission: RST only, and only the timeout's SYN if that has not left yet.
        for sent in [true, false] {
            let mut a = open(); out(&mut a, 0).unwrap(); a.timeout(1_000_000).unwrap();
            if sent { out(&mut a, 1_000_000).unwrap(); }
            refuse(&mut a, 1_000_000); assert_eq!(out(&mut a, 1_000_000).is_some(), !sent);
            refuse(&mut a, 1_100_000); assert!(out(&mut a, 1_100_000).is_none() && a.next_deadline() == Some(3_000_000));
        }
        // An ACK that arrives before the first SYN left refuses nothing.
        let mut a = open(); refuse(&mut a, 0); out(&mut a, 0).unwrap(); assert!(out(&mut a, 0).is_none());
        refuse(&mut a, 100_000); is_syn(&out(&mut a, 100_000).unwrap(), &first);
        // A SYN,ACK with a bad TSecr draws the RST only and does not use the copy up.
        let mut a = open(); let first = out(&mut a, 0).unwrap(); let ack = a.snd_nxt;
        timestamp_input(&mut a, 200_000, Seq(7), ack, SYN | ACK, Some((9, first.o.timestamps.unwrap().0.wrapping_add(1))), b"");
        assert_eq!(out(&mut a, 200_000).unwrap().flags(), RST); assert!(out(&mut a, 200_000).is_none() && a.next_deadline() == Some(1_000_000));
        refuse(&mut a, 300_000); is_syn(&out(&mut a, 300_000).unwrap(), &first);
    }
}

//= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
//= type=test
//= reason=A SYN the peer refused was not lost: its copy leaves the initial window, RTO and ECN/AccECN offer as a first SYN's, in both initial-window policies; a timeout after it still counts as the first loss. Only the retransmission limit counts the copy, like every SYN retransmission.
//# Further, if the SYN or SYN/ACK is lost, the initial window used by a sender after a
//# correctly transmitted SYN MUST be one segment consisting of at most SMSS bytes.
#[test]
fn refused_syn_is_not_a_loss() {
    for policy in [InitialWindow::Rfc5681, InitialWindow::Iw10] {
        for (ecn, accecn) in [(false, false), (true, false), (true, true)] {
            let cfg = ConnectionConfig { initial_window: policy, ecn, accecn, nagle: false, ..config(65_536, 1_000) };
            let refuse = |a: &mut Connection, now| { inject(a, now, Seq(7), Seq(50), ACK, 64, b""); assert_eq!(tx(a, now).flags(), RST); };
            let mode = |p: &Pkt| (p.flags(), p.h.ae);
            // Compare the window, burst and ECN after a handshake with and without the refusal.
            let run = |refused: bool| {
                let mut a = Connection::active(tuple(), cfg.clone(), 100, 0).unwrap(); let mut syn = tx(&mut a, 0);
                if refused { refuse(&mut a, 10); let again = tx(&mut a, 10); assert_eq!(mode(&again), mode(&syn)); syn = again; }
                let mut b = Connection::passive(reverse(tuple()), cfg.clone(), 900, 20, &seg_a(&syn.raw)).unwrap();
                deliver(&mut b, &mut a, 30); deliver(&mut a, &mut b, 30);
                assert!(a.state() == State::Established && b.state() == State::Established && !a.syn_loss_detected && !a.iw_setup_loss());
                assert_eq!(a.rtt.srtt().is_none(), refused); // Karn: the SYN,ACK could answer either copy.
                a.write(&[7; 20_000]).unwrap(); let (mut out, mut burst) = ([0; 2048], 0);
                while let Some(n) = a.transmit(40, &mut out).unwrap() { burst += seg_a(&out[..n]).payload.len(); }
                assert_eq!(a.rto(), if refused { 1_000_000 } else { 1_000_030 });
                (a.congestion.cwnd(), burst, a.accecn, a.ecn_sent_setup, a.ecn_sent_plain)
            };
            let clean = run(false); assert_eq!(clean.0, if policy == InitialWindow::Iw10 { 10_000 } else { 4_000 });
            assert!(clean.1 as u32 > clean.0 - 1_000); assert_eq!(run(true), clean);
            // One timeout after the refusal is the first loss.
            let mut a = Connection::active(tuple(), cfg.clone(), 100, 0).unwrap();
            let first = tx(&mut a, 0); refuse(&mut a, 10); tx(&mut a, 10);
            let dl = fire_rto(&mut a); assert_eq!((dl, a.state()), (1_000_010, State::SynSent)); let third = tx(&mut a, dl);
            assert_eq!(mode(&third), if accecn { mode(&first) } else { (SYN, false) });
            assert_eq!(a.congestion.cwnd(), if policy == InitialWindow::Iw10 { a.initial_window() } else { a.mss as u32 });
            // The limit is the number of SYN retransmissions, the refusal's copy included (Linux icsk_retransmits).
            for refused in [false, true] {
                for limit in [1u8, 2, 6] {
                    let mut a = Connection::active(tuple(), cfg.clone(), 100, 0).unwrap(); a.set_handshake_retransmission_limit(core::num::NonZeroU8::new(limit));
                    tx(&mut a, 0); if refused { refuse(&mut a, 0); tx(&mut a, 0); }
                    let timeouts = limit - u8::from(refused);
                    for _ in 0..timeouts { let dl = fire_rto(&mut a); assert_eq!(tx(&mut a, dl).flags() & SYN, SYN); }
                    let dl = fire_rto(&mut a); no_tx(&mut a, dl);
                    let waited: u64 = (0..=timeouts).map(|n| (1_000_000 << n).min(60_000_000)).sum();
                    assert_eq!((a.state(), a.close_reason(), dl), (State::Closed, Some(CloseReason::TimedOut), waited), "refused {refused} limit {limit}");
                }
            }
            // A copy that never left before the RTO is the timeout's: the next timeout is the second.
            let mut a = Connection::active(tuple(), cfg.clone(), 100, 0).unwrap(); tx(&mut a, 0); refuse(&mut a, 10);
            for _ in 0..2 { let dl = fire_rto(&mut a); tx(&mut a, dl); no_tx(&mut a, dl); }
            assert_eq!((a.loss_events.timeouts, a.congestion.cwnd()), (2, a.mss as u32));
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.1
//= type=test
//# Probing of zero (offered) windows MUST be supported (MUST-36).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.1
//= type=test
//# As long as the receiving TCP peer continues to send acknowledgments in response
//# to the probe segments, the sending TCP peer MUST allow the connection to stay
//# open (MUST-37).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.1
//= type=test
//= reason=Receiver replies to persist probes with current next sequence/window; responsive sender survives.
//# When the receiving TCP peer has a zero window and a segment arrives, it must still send
//# an acknowledgment showing its next expected sequence number and current window (zero).
fn zero_window_probe_recovers_lost_update_and_responsive_peer_survives() {
    let (mut a, mut b) = pair(ConnectionConfig { user_timeout_us: 5_000_000, ..config(4, 4) }, 100);
    a.write(b"abcd").unwrap(); deliver(&mut a, &mut b, 40); deliver(&mut b, &mut a, 50);
    assert_eq!(a.snd_wnd, 0); a.write(b"efgh").unwrap();
    for _ in 0..3 { let w = fire_loss(&mut a); deliver(&mut a, &mut b, w); deliver(&mut b, &mut a, w); assert_eq!(a.state(), State::Established); }
    assert_eq!(b.read(&mut [0; 4]), Ok(4)); packet(&mut b, a.now + 10); assert_eq!(a.user_deadline(), None);
    let w = fire_loss(&mut a); deliver(&mut a, &mut b, w); b.timeout(w + 200_000).unwrap(); deliver(&mut b, &mut a, w + 200_000);
    assert!(a.snd_wnd > 0); a.set_nagle(false); deliver(&mut a, &mut b, w + 200_010); assert_eq!(b.read(&mut [0; 4]), Ok(4));
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# All incoming segments
//# whose ACK value doesn't satisfy the above condition MUST be
//# discarded and an ACK sent back.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# If the segment acknowledgment is not acceptable, form a
//#    reset segment
//#
//#       <SEQ=SEG.ACK><CTL=RST>
//#
//# +  and send it.
#[test]
fn passive_handshake_applies_blind_ack_check_before_state_specific_reset() {
    let mut act = Connection::active(tuple(), config(64, 8), 100, 0).unwrap();
    let mut pas = Connection::passive(reverse(tuple()), config(64, 8), 200, 0, &seg_a(&packet(&mut act, 0))).unwrap();
    packet(&mut pas, 0); inject(&mut pas, 1, Seq(101), Seq(202), ACK, 64, &[]);
    let r1 = tx(&mut pas, 1); assert_eq!((r1.flags(), r1.seq(), pas.state()), (ACK, 201, State::SynReceived));
    inject(&mut pas, 2, Seq(101), Seq(200), ACK, 64, &[]);
    let r2 = tx(&mut pas, 2); assert_eq!((r2.flags(), r2.seq()), (RST, 200));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.5
//= type=test
//# The urgent pointer MUST point to the sequence number of the octet following the
//# urgent data (MUST-62).
fn zero_urgent_offset_can_advance_the_stream_urgent_mark() {
    let (_, mut r) = pair(config(64, 4), 100); r.take_events();
    let (s, k) = (s_add(r.receive.next(), 2), r.snd_nxt);
    inject(&mut r, 40, s, k, ACK | URG, 64, &[]);
    assert_eq!((r.urgent_remaining(), r.take_events().urgent), (2, Some(2)));
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.5
//= type=test
//# However, TCP implementations MUST still include support for the urgent mechanism
//# (MUST-30).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# Segments with higher beginning sequence numbers SHOULD be held for later
//# processing (SHLD-31).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# o A TCP implementation MAY send an ACK segment acknowledging RCV.NXT when a
//# valid segment arrives that is in the window but not at the left window edge
//# (MAY-13).
//= https://www.rfc-editor.org/rfc/rfc6582#section-5
//= type=test
//= reason=newreno_partial_ack_wire_timer_and_exit_boundaries asserts immediate ACK pending and no delayed deadline for OOO pure data and hole-fill partial ACKs, with other pure-data holes still outstanding.
//# [RFC5681] specifies that "Out-of-order data segments SHOULD be acknowledged
//# immediately, in order to accelerate loss recovery".
//= https://www.rfc-editor.org/rfc/rfc6582#section-5
//= type=test
//= reason=newreno_partial_ack_wire_timer_and_exit_boundaries receives pure-data hole fills while another hole remains, asserts ack_pending and ack_deadline=None despite delayed ACK enabled, and immediately emits cumulative partial ACKs.
//# Echoing [RFC5681], our recommendation is that the data receiver send an immediate
//# acknowledgment for an out-of-order segment, even when that out-of-order segment fills
//# a hole in the buffer.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# Segments are processed in sequence.  Initial tests on
//# arrival are used to discard old duplicates, but further
//# processing is done in SEG.SEQ order.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.5
//= type=test
//# The method employs an urgent field that is carried in all segments
//# transmitted.  The URG control flag indicates that the urgent field is
//# meaningful and must be added to the segment sequence number to yield
//# the urgent pointer.
#[test]
fn out_of_order_data_fin_and_inline_urgent() {
    let (mut a, mut b) = pair(config(64, 4), u32::MAX - 2);
    a.write_urgent(b"abcdef").unwrap(); let p1 = tx(&mut a, 40);
    a.set_nagle(false); a.shutdown().unwrap(); let p2 = tx(&mut a, 50);
    in_pkt(&mut b, 60, &p2); assert!(b.ack_pending && !b.receive.eof() && (b.receive.readable(), b.take_events().urgent) == (0, Some(6)));
    in_pkt(&mut b, 70, &p1); assert_eq!(b.state(), State::CloseWait);
    read_eq(&mut b, b"abcdef"); assert_eq!((b.read(&mut [0; 8]), b.take_events().urgent), (Ok(0), None));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.4
//= type=test
//# Consequently, if a keep-alive mechanism is implemented it MUST NOT interpret
//# failure to respond to any specific probe as a dead connection (MUST-29).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.4
//= type=test
//# Implementers MAY include "keep-alives" in their TCP implementations (MAY-5),
//# although this practice is not universally accepted.
fn syn_timeout_data_rto_user_timeout_and_keepalive() {
    let cfg = config(64, 8);
    let mut a = Connection::active(tuple(), cfg.clone(), 100, 0).unwrap(); packet(&mut a, 0); a.timeout(1_000_000).unwrap();
    let mut b = Connection::passive(reverse(tuple()), cfg, 200, 1_000_000, &seg_a(&packet(&mut a, 1_000_000))).unwrap();
    deliver(&mut b, &mut a, 1_000_010); deliver(&mut a, &mut b, 1_000_020);
    send_w(&mut a, 1_000_030, b"data"); assert!(a.rto_deadline.unwrap() >= 4_000_030);
    a.timeout(a.progress_at + a.user_timeout_us).unwrap(); assert_eq!(a.close_reason(), Some(CloseReason::TimedOut));
    let (mut a, mut b) = pair(ConnectionConfig { keepalive: Some(KeepaliveConfig { idle_us: 7_200_000_000, interval_us: 1_000_000, probes: 2, send_garbage: false }), ..config(64, 8) }, 100);
    let dl = a.keepalive_deadline.unwrap(); a.timeout(dl).unwrap(); deliver(&mut a, &mut b, dl); deliver(&mut b, &mut a, dl);
    assert_eq!(a.keepalive_probes, 0);
    for _ in 0..2 { let dl = a.keepalive_deadline.unwrap(); a.timeout(dl).unwrap(); packet(&mut a, dl); }
    assert_eq!(a.state(), State::Established); a.timeout(a.keepalive_deadline.unwrap()).unwrap(); assert_eq!(a.close_reason(), Some(CloseReason::TimedOut));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
//= type=test
//# The window size MUST be treated as an unsigned number, or else large window
//# sizes will appear like negative windows and TCP will not work (MUST-1).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
//= type=test
//# It is RECOMMENDED that implementations will reserve 32-bit fields for the send
//# and receive window sizes in the connection record and do all window computations
//# with 32 bits (REC- 1).
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.2
//= type=test
//= reason=SYN windows are learned raw and advertised_window returns raw syn_window; ordinary ACK scaling is separate.
//# The window field in a segment where the SYN bit is set (i.e., a <SYN>
//# or <SYN,ACK>) MUST NOT be scaled.
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.3
//= type=test
//= reason=Incoming non-SYN SEG.WND is expanded with fixed negotiated peer_scale; raw SYN values stay unscaled.
//# o  The window field (SEG.WND) in the header of every incoming
//# segment, with the exception of <SYN> segments, MUST be left-
//# shifted by Snd.Wind.Shift bits before updating SND.WND:
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.3
//= type=test
//= reason=snd_wnd and receive acceptance credit are 32-bit; internal/congestion bytes are not scaled header values.
//# The scale factor applies only to the window field as transmitted in
//# the TCP header; each TCP using extended windows will maintain the
//# window values locally as 32-bit numbers.
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.1
//= type=test
//= reason=Capacity-derived exponent is frozen after first successful SYN output; maximum negotiated true window bounded by receive allocation.
//# The maximum receive window, and therefore the scale factor, is
//# determined by the maximum receive buffer space.
fn window_scaling_is_negotiated_but_syn_windows_are_unscaled() {
    let (mut a, mut b) = pair(config(131072, 1460), 100);
    assert!(a.scaling && b.scaling && (a.local_scale, a.peer_scale, a.snd_wnd) == (2, 2, 65535) && b.snd_wnd > 65535);
    b.immediate_ack(); deliver(&mut b, &mut a, 40);
    assert!(a.snd_wnd > 65535 && a.snd_wnd <= 131072 && b.receive_window() <= 131072);
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.5
//= type=test
//# The TCP implementation MUST (MUST-33) provide a way for the application to learn
//# how much urgent data remains to be read from the connection, or at least to
//# determine whether more urgent data remains to be read [19].
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.5
//= type=test
//= reason=SYN data is buffered internally, not readable nor notified to application before handshake completes.
//# so long as the receiving TCP endpoint doesn't deliver the data to the user until it is
//# clear the data is valid (e.g., the data is buffered at the receiver until the connection
//# reaches the ESTABLISHED state, given that the three-way handshake reduces the
//# possibility of false connections).

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
//= type=test
//# The sequence number of the first data octet in this segment (except
//# when the SYN flag is set).  If SYN is set, the sequence number is
//# the initial sequence number (ISN) and the first data octet is
//# ISN+1.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.4
//= type=test
//# The segment length
//# (SEG.LEN) includes both data and sequence space-occupying controls.
//# When a SYN is present, then SEG.SEQ is the sequence number of the
//# SYN.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.5
//= type=test
//# Whenever this point is in advance of
//# the receive sequence number (RCV.NXT) at the receiving TCP endpoint,
//# then the TCP implementation must tell the user to go into "urgent
//# mode"; when the receive sequence number catches up to the urgent
//# pointer, the TCP implementation must tell user to go into "normal
//# mode".

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.3
//= type=test
//# If there is urgent data, the user will have been informed as soon as
//# it arrived via a TCP-to-user signal.  The receiving user should thus
//# be in "urgent mode".  If the URGENT flag is on, additional urgent
//# data remains.  If the URGENT flag is off, this call to RECEIVE has
//# returned all the urgent data, and the user may now leave "urgent
//# mode".
#[test]
fn syn_text_is_retained_but_not_readable_before_establishment() {
    let (m, mut buf) = (ip(tuple()), [0; 64]);
    let sz = wire::encode(m, Header { source_port: 1000, destination_port: 2000, sequence: u32::MAX - 1, acknowledgment: 0, flags: SYN | URG | PSH, ae: false, window: 64, urgent_pointer: 4 }, &[], b"abc", &mut buf).unwrap();
    let syn = wire::parse(m, &buf[..sz]).unwrap();
    let mut unc = Connection::passive(reverse(tuple()), config(64, 8), 900, 0, &syn).unwrap(); unc.abort();
    assert_eq!((unc.receive.readable(), unc.terminal_readable_bytes(), unc.peek_terminal(&mut [0; 8]), unc.read_terminal(&mut [0; 8]), unc.receive_used), (0, 0, Ok(0), Ok(0), 0));
    let mut b = Connection::passive(reverse(tuple()), config(64, 8), 900, 0, &syn).unwrap();
    assert!(!b.events_pending() && (b.receive.next(), b.read(&mut [0; 8]), b.peek(&mut [0; 8]), b.urgent_remaining()) == (Seq(u32::MAX), Err(Error::WouldBlock), Err(Error::WouldBlock), 0));
    let sa = tx(&mut b, 10); assert_eq!((sa.ack(), sa.h.window), (u32::MAX, 64));
    inject(&mut b, 20, Seq(2), Seq(901), ACK, 64, b"");
    let ev = b.take_events(); assert!(ev.connected && ev.readable && ev.pushed && (ev.urgent, b.urgent_remaining()) == (Some(3), 3));
    let mut out = [0; 8]; assert_eq!((b.read(&mut out[..1]), b.urgent_remaining(), b.read(&mut out[1..]), &out[..3], b.urgent_remaining()), (Ok(1), 2, Ok(2), &b"abc"[..], 0));
}

#[test]
fn receive_credit_readable_bytes_peek_and_terminal_drain() {
    let (mut a, mut b) = pair(config(4, 4), 100);
    a.write(b"abcd").unwrap(); deliver(&mut a, &mut b, 40); deliver(&mut b, &mut a, 50); assert_eq!(b.read(&mut [0; 4]), Ok(4));
    let (next, ack) = (b.receive.next(), b.snd_nxt);
    inject(&mut b, 60, next, ack, ACK, 4, b"X"); assert_eq!(b.receive.readable(), 0);
    packet(&mut b, 70); inject(&mut b, 80, next, ack, ACK, 4, b"X"); assert_eq!(b.receive.readable(), 1);
    let (m, mut buf) = (ip(tuple()), [0; 64]);
    let n = wire::encode(m, Header { source_port: 1000, destination_port: 2000, sequence: 100, acknowledgment: 0, flags: SYN | URG, ae: false, window: 64, urgent_pointer: 4 }, &[], b"abc", &mut buf).unwrap();
    let mut b = Connection::passive(reverse(tuple()), config(64, 8), 900, 0, &wire::parse(m, &buf[..n]).unwrap()).unwrap();
    assert_eq!(b.readable_bytes(), 0); packet(&mut b, 10); inject(&mut b, 20, Seq(104), Seq(901), ACK, 64, b"");
    assert_eq!((b.readable_bytes(), b.read(&mut [0; 1]), b.readable_bytes()), (3, Ok(1), 2)); b.abort(); assert_eq!(b.readable_bytes(), 0);
    let (mut a, mut b) = pair(config(64, 8), 100); a.write(b"abc").unwrap(); deliver(&mut a, &mut b, 40);
    let (u, rd, e, ak, mut out) = (b.receive_used, b.received_read, window_bound(&b, b.receive_capacity), b.ack_pending, [0; 8]);
    for _ in 0..2 { assert_eq!((b.peek(&mut out), &out[..3], b.receive_used, b.received_read, window_bound(&b, b.receive_capacity), b.ack_pending), (Ok(3), &b"abc"[..], u, rd, e, ak)); }
    assert_eq!(b.read(&mut out), Ok(3)); b.read_closed = true; assert_eq!(b.peek(&mut out), Err(Error::InvalidState));
    let (mut a, mut b) = pair(config(64, 8), 100); assert_eq!(b.read_terminal(&mut [0; 8]), Err(Error::InvalidState));
    a.write(b"abc").unwrap(); deliver(&mut a, &mut b, 40);
    let (next, ack) = (b.receive.next(), b.snd_nxt);
    inject(&mut b, 50, s_add(next, 4), ack, ACK, 64, b"ooo"); assert_eq!(b.receive_used, 6);
    inject(&mut b, 60, next, ack, RST | ACK, 64, b"ignored");
    assert_eq!((b.state(), b.readable_bytes(), b.read(&mut [0; 8]), b.terminal_readable_bytes()), (State::Closed, 0, Err(Error::InvalidState), 3));
    let rb = b.received_read;
    for _ in 0..2 { assert!(!b.ack_pending && (b.peek_terminal(&mut out), &out[..3], b.receive_used, b.received_read) == (Ok(3), &b"abc"[..], 6, rb)); }
    assert_eq!((b.read_terminal(&mut out[..1]), &out[..1], b.terminal_readable_bytes()), (Ok(1), &b"a"[..], 2));
    assert_eq!(b.read_terminal(&mut out), Ok(2)); assert_eq!(&out[..2], b"bc"); assert_eq!((b.received_read, b.receive_used, b.read_terminal(&mut out), b.ack_pending), (rb + 3, 3, Ok(0), false));
    no_tx(&mut b, 70);
    let (mut a, mut b) = pair(config(64, 8), 100); a.write(b"abc").unwrap(); deliver(&mut a, &mut b, 40); b.close().unwrap();
    assert_eq!((b.state(), b.terminal_readable_bytes(), b.read_terminal(&mut out)), (State::Closed, 0, Ok(0)));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.4
//= type=test
//# A TCP receiver MUST process the RST and URG fields of all incoming segments,
//# even when the receive window is zero (MUST-66).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.5.3
//= type=test
//# TCP implementations SHOULD allow a received RST segment to include data
//# (SHLD-2).
fn zero_window_still_processes_reset_and_urgent_controls_with_text() {
    let (mut a, mut b) = pair(config(4, 4), 100);
    a.write(b"abcd").unwrap(); deliver(&mut a, &mut b, 40); deliver(&mut b, &mut a, 50); assert_eq!(b.receive_window(), 0);
    let (bs, ba) = (b.receive.next().0, b.snd_nxt.0);
    raw_in(&mut b, 60, Header { source_port: 1000, destination_port: 2000, sequence: bs, acknowledgment: ba, flags: ACK | URG, ae: false, window: 4, urgent_pointer: 1 }, &[], b"x");
    assert_eq!((b.receive.readable(), b.take_events().urgent, b.urgent_remaining()), (4, Some(5), 5));
    let (next, ack) = (b.receive.next(), s_add(b.snd_nxt, 999)); inject(&mut b, 70, next, ack, RST | ACK, 4, b"ignored");
    assert_eq!(b.close_reason(), Some(CloseReason::Reset));
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.5
//= type=test
//= reason=Exercises a 70000-byte urgent run across sequence wrap, not every possible length.
//# A TCP implementation MUST support a sequence of urgent data of any length
//# (MUST-31) [19].
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.5
//= type=test
//# A TCP implementation MUST (MUST-32) inform the application layer asynchronously
//# whenever it receives an urgent pointer and there was previously no pending
//# urgent data, or whenever the urgent pointer advances in the data stream.
//= https://www.rfc-editor.org/rfc/rfc7323#appendix-A
//= type=test
//= reason=Appendix A suggestion implemented as saturating wire offset; retained full urgent endpoint lets later packets advance receiver urgent pointer without leaving urgent mode.
//# If it does overflow, than a value of 65535
//# should be inserted into the Urgent Pointer.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.2
//= type=test
//# If the URGENT flag is set, then SND.UP <- SND.NXT and set the
//# urgent pointer in the outgoing segments.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.3
//= type=test
//# If RCV.UP is in advance of the data currently being passed to the
//# user, notify the user of the presence of urgent data.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
//= type=test
//# This field communicates the current value of the urgent pointer as
//# a positive offset from the sequence number in this segment.  The
//# urgent pointer points to the sequence number of the octet following
//# the urgent data.
#[test]
fn urgent_run_larger_than_pointer_keeps_urg_set_from_first_packet() {
    let (mut a, mut b) = pair(config(131072, 1460), u32::MAX - 100); assert_eq!(a.write_urgent(&vec![42; 70000]), Ok(70000));
    let f1 = del_p(&mut a, &mut b, 40); assert!(f1.flags() & URG != 0 && (f1.h.urgent_pointer, b.take_events().urgent) == (65535, Some(65535)));
    assert!(del_p(&mut a, &mut b, 50).flags() & URG != 0 && (b.take_events().urgent, b.urgent_remaining()) == (Some(65535 + 1460), 65535 + 1460));
}

#[test]
fn configured_recovery_reaches_active_and_passive_connections() {
    assert_eq!(ConnectionConfig::default().recovery_algorithm, RecoveryAlgorithm::NewReno);
    for ch in [None, Some(RecoveryAlgorithm::Reno), Some(RecoveryAlgorithm::NewReno)] {
        let cfg = cfg_with(64, 4, |c| if let Some(alg) = ch { c.recovery_algorithm = alg; });
        let nr = cfg.recovery_algorithm == RecoveryAlgorithm::NewReno;
        let (a, b) = pair(cfg, u32::MAX - 7);
        for mut s in [a, b] {
            prime_newreno(&mut s); send_n(&mut s, 40, 1, 16, 4);
            let una = s.snd_una; for _ in 0..3 { ack_a(&mut s, 41, una, 64); }
            assert!(s.retx_pending); packet(&mut s, 42); ack_off(&mut s, 43, una, 4, 64);
            assert_eq!((s.retx_pending, s.congestion.cwnd()), (nr, if nr { 20 } else { 8 }));
            if nr { assert_eq!(tx(&mut s, 44).seq(), s_u(una, 4)); }
            ack_off(&mut s, 45, una, 16, 64); assert!(!s.retx_pending && s.flight() == 0);
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.4
//= type=test
//= reason=Repeated shutdown is idempotent and never creates a second FIN.
//# An "ok" response would be acceptable, too, as long as a second FIN is not emitted (the
//# first FIN may be retransmitted, though).
//= https://www.rfc-editor.org/rfc/rfc6582#section-5
//= type=test
//= reason=newreno_partial_ack_wire_timer_and_exit_boundaries asserts immediate ACK pending and no delayed deadline for OOO pure data and hole-fill partial ACKs, with other pure-data holes still outstanding.
//# [RFC5681] specifies that "Out-of-order data segments SHOULD be acknowledged
//# immediately, in order to accelerate loss recovery".
// Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Ordinary end-to-end single-loss fast retransmit after cumulative progress beyond initial ISS.
//= https://www.rfc-editor.org/rfc/rfc6582#section-3.1
//= type=test
//= reason=No-SACK NewReno wire entry, partial-ACK continuation, full-ACK exit and active-recovery RTO exit are asserted by newreno_partial_ack_wire_timer_and_exit_boundaries. timeout_marker_boundaries_and_wrap asserts timeout marker replacement; initial guard and strict admission are asserted by newreno_initial_boundary_and_loss_epoch_are_distinct.
//# The NewReno modification applies to the fast recovery procedure that begins when three
//# duplicate ACKs are received and ends when either a retransmission timeout occurs or an
//# ACK arrives that acknowledges all of the data up to and including the data that was
//# outstanding when the fast recovery procedure began.
//= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
//= type=test
//= reason=No-SACK NewReno only; initial guard, literal partial deflation, wire repair and RTO have dedicated assertions, not a global enhanced-recovery claim. Ordinary end-to-end single-loss fast retransmit after cumulative progress beyond initial ISS.
//# The procedures specified in Section 3.2 of [RFC5681] are followed, with the
//# modifications listed below.
//= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
//= type=test
//= reason=No-SACK NewReno only; initial guard, literal partial deflation, wire repair and RTO have dedicated assertions, not a global enhanced-recovery claim. Ordinary end-to-end single-loss fast retransmit after cumulative progress beyond initial ISS.
//# When the TCP protocol control block is initialized, recover is set to the initial send
//# sequence number.
//= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
//= type=test
//= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Ordinary end-to-end single-loss fast retransmit after cumulative progress beyond initial ISS.
//# This document also does not address issues of adjusting the duplicate acknowledgment
//# threshold, but assumes the threshold specified in the IETF standards; the current
//# standard is [RFC5681], which specifies a threshold of three duplicate acknowledgments.
//= https://www.rfc-editor.org/rfc/rfc6582#section-5
//= type=test
//= reason=newreno_partial_ack_wire_timer_and_exit_boundaries receives pure-data hole fills while another hole remains, asserts ack_pending and ack_deadline=None despite delayed ACK enabled, and immediately emits cumulative partial ACKs.
//# Echoing [RFC5681], our recommendation is that the data receiver send an immediate
//# acknowledgment for an out-of-order segment, even when that out-of-order segment fills
//# a hole in the buffer.
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
//= type=test
//= reason=Non-SACK Reno/NewReno fallback uses three eligible duplicate ACKs without RTO backoff; wire trace asserts retransmission of SND.UNA payload. Negotiated SACK/RACK loss inference is separately RFC6675/8985, not this fallback test.
//# The TCP sender SHOULD use the "fast retransmit" algorithm to detect and repair loss,
//# based on incoming duplicate ACKs.
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
//= type=test
//= reason=Non-SACK Reno/NewReno fast entry: helper asserts cwnd=ssthresh+3SMSS (7000=4000+3000); wire test asserts SND.UNA retransmission. Negotiated SACK/RACK/PRR instead follow section4.3 modified recovery and do not use Reno inflation.
//# The lost segment starting at SND.UNA MUST be retransmitted and cwnd set to ssthresh plus
//# 3*SMSS.
fn fast_retransmit_uses_three_duplicate_acks_and_fin_shutdown_is_idempotent() {
    let (mut a, mut b) = primed_pair(config(64, 4), 100); send_w(&mut a, 40, b"abcdefghijklmnop");
    for now in [50, 60, 70] { deliver(&mut a, &mut b, now); deliver(&mut b, &mut a, now); }
    assert!(a.retx_pending && a.rtt.rto() == 1_000_017);
    let s = del_p(&mut a, &mut b, 80); assert_eq!((&s.p[..], s.seq()), (&b"abcd"[..], 102));
    deliver(&mut b, &mut a, 90); assert!(!a.retx_pending && a.acknowledged() == 17);
    a.shutdown().unwrap(); a.shutdown().unwrap(); deliver(&mut a, &mut b, 100); a.shutdown().unwrap();
    deliver(&mut b, &mut a, 110); a.shutdown().unwrap(); b.shutdown().unwrap();
    deliver(&mut b, &mut a, 120); b.shutdown().unwrap(); a.shutdown().unwrap(); deliver(&mut a, &mut b, 130); b.shutdown().unwrap();
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
//= type=test
//# In particular, R2 for a SYN segment MUST be set large enough to provide
//# retransmission of the segment for at least 3 minutes (MUST-23).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
//= type=test
//# (d) An application MUST (MUST-21) be able to set the value for R2 for a
//# particular connection.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
//= type=test
//# The value of R1 SHOULD correspond to at least 3 retransmissions, at the current
//# RTO (SHLD-10).

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
//= type=test
//# However, the values of R1 and R2 may be different for SYN and data
//# segments.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.2
//= type=test
//# If a timeout is specified, the current user timeout for this
//# connection is changed to the new one.
#[test]
fn handshake_minimum_timeout_warning_and_fresh_app_clock() {
    let mut a = Connection::active(tuple(), cfg_with(64, 8, |c| c.user_timeout_us = 1_000), 100, 0).unwrap();
    assert_eq!(a.user_deadline(), Some(180_000_000)); packet(&mut a, 0);
    for i in 0..3 { let dl = fire_rto(&mut a); assert_eq!((a.take_events().retransmission_warning, a.take_route_advice(), a.take_route_advice()), (i == 2, i == 2, false)); packet(&mut a, dl); }
    a.timeout(179_999_999).unwrap(); assert_eq!(a.state(), State::SynSent);
    a.timeout(180_000_000).unwrap(); assert_eq!(a.close_reason(), Some(CloseReason::TimedOut));
    let (mut a, _) = pair(config(64, 8), 100);
    a.set_user_timeout(10_000).unwrap(); assert_eq!(a.set_user_timeout(0), Err(Error::InvalidArgument));
    a.update_time(10_000_000).unwrap(); a.write(b"new").unwrap();
    assert_eq!((a.user_deadline(), a.update_time(9_999_999)), (Some(10_010_000), Err(Error::TimeWentBackwards)));
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.2
//= type=test
//# Source Quench
//# TCP implementations MUST silently discard any received ICMP Source
//# Quench messages (MUST-55).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.2
//= type=test
//= reason=The soft-error event is observable and the connection remains Established; outer ICMP validation belongs to the adapter.
//# Since these Unreachable messages indicate soft error conditions, a
//# TCP implementation MUST NOT abort the connection (MUST-56), and it
//# SHOULD make the information available to the application (SHLD-25).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.2
//= type=test
//# These are hard error conditions, so TCP implementations SHOULD abort the
//# connection (SHLD-26).
//= https://www.rfc-editor.org/rfc/rfc5927#section-5.2
//= type=test
//= reason=Selected connection-local policy: network_error mutates only the matched Connection and PMTU feedback has no cross-connection cache. The existing validation test checks live-sequence rejection and error processing on that instance.
//# Additionally, they do not extrapolate ICMP errors across TCP connections. This
//# policy is based on the premise that TCP should be as robust as possible. Aborting
//# the connection would be to ignore the valuable feature of the Internet -- that for
//# many internal failures, it reconstructs its function without any disruption of the
//# endpoints [RFC0816].

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6
//= type=test
//# The sending TCP endpoint packages the data to be transmitted into
//# segments that fit the current window, and may repackage segments on
//# the retransmission queue.  Such repackaging is not required but may
//# be helpful.
#[test]
fn network_errors_validate_quote_and_mss_reduction_repacketizes() {
    let (mut a, mut b) = pair(config(64, 8), 100); let orig = send_w(&mut a, 40, b"abcdefgh");
    for (s, e) in [(100, NetworkError::HardUnreachable), (110, NetworkError::HardUnreachable), (101, NetworkError::SourceQuench)] { assert_eq!(a.network_error(50, s, e), Ok(false)); }
    assert!(!a.events_pending());
    for (t, s, e) in [(60, 101, NetworkError::SoftUnreachable), (70, 108, NetworkError::TimeExceeded)] {
        assert_eq!((a.network_error(t, s, e), a.take_events().network_error, a.state()), (Ok(true), Some(e), State::Established));
    }
    assert_eq!((a.lower_mss(0), a.lower_mss(9)), (Err(Error::InvalidArgument), Err(Error::InvalidArgument)));
    let high = a.snd_nxt; a.lower_mss(3).unwrap();
    assert!(a.retx_pending && &tx(&mut a, 80).p[..] == b"abc" && a.snd_nxt == high && a.sample.is_none());
    assert_eq!((a.network_error(90, 101, NetworkError::ParameterProblem), a.close_reason(), a.take_events().network_error), (Ok(true), None, Some(NetworkError::ParameterProblem)));
    in_pkt(&mut b, 100, &orig); b.timeout(200_100).unwrap(); deliver(&mut b, &mut a, 200_100);
    assert_eq!((a.acknowledged(), a.state()), (8, State::Established)); read_eq(&mut b, b"abcdefgh");
    a.write(b"new").unwrap(); deliver(&mut a, &mut b, 200_110);
    assert_eq!((a.network_error(200_120, 109, NetworkError::HardUnreachable), a.close_reason()), (Ok(true), Some(CloseReason::NetworkError)));
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.1
//= type=test
//# If an MSS Option is not received at connection setup, TCP implementations MUST
//# assume a default send MSS of 536 (576 - 40) for IPv4 or 1220 (1280 - 60) for
//# IPv6 (MUST-15).

//= https://www.rfc-editor.org/rfc/rfc7323#section-2.2
//= type=test
//= reason=Active always offers WS; passive enables only after peer offer. Missing peer WS disables effective shifts in both directions, not necessarily the stored capacity-derived exponent.
//# This option is an offer, not a promise; both sides MUST send Window
//# Scale options in their <SYN> segments to enable window scaling in
//# either direction.

//= https://www.rfc-editor.org/rfc/rfc7323#section-2.3
//= type=test
//= reason=Effective incoming/outgoing shifts use negotiated scaling; absent peer WS means zero effective shifts even though local_scale retains its configured value.
//# o  Upon receiving a <SYN> segment with a Window Scale option
//# containing shift.cnt = S, a TCP MUST set Snd.Wind.Shift to S and
//# MUST set Rcv.Wind.Shift to R; otherwise, it MUST set both
//# Snd.Wind.Shift and Rcv.Wind.Shift to zero.

//= https://www.rfc-editor.org/rfc/rfc5681#section-2
//= type=test
//= reason=Asserts 536-byte IPv4 default RMSS (and 1220-byte IPv6 default) when the peer omits the MSS option during connection startup.
//# RECEIVER MAXIMUM SEGMENT SIZE (RMSS): The RMSS is the size of the
//# largest segment the receiver is willing to accept.  This is the
//# value specified in the MSS option sent by the receiver during
//# connection startup.  Or, if the MSS option is not used, it is 536
//# bytes [RFC1122].  The size does not include the TCP/IP headers and
//# options.

//= https://www.rfc-editor.org/rfc/rfc9406#section-3
//= type=test
//= reason=Asserts 536-byte IPv4 default RMSS (and 1220-byte IPv6 default) when the peer omits the MSS option during connection startup.
//# RECEIVER MAXIMUM SEGMENT SIZE (RMSS): The size of the largest segment
//# that the receiver is willing to accept. This is the value specified
//# in the MSS option sent by the receiver during connection startup. Or,
//# if the MSS option is not used, it is 536 bytes [RFC1122]. The size
//# does not include the TCP/IP headers and options.
#[test]
fn invalid_configuration_and_unscaled_peer_defaults() {
    assert!(Connection::active(tuple(), config(64, 65495), 100, 0).is_ok());
    assert!(matches!(Connection::active(tuple(), config(64, 65496), 100, 0), Err(Error::InvalidArgument)));
    assert!(matches!(Connection::active(tuple(), cfg_with(64, 8, |c| c.delayed_ack_us = 500_000), 100, 0), Err(Error::InvalidArgument)));
    let syn = Segment { header: Header { source_port: 1000, destination_port: 2000, sequence: 100, acknowledgment: 0, flags: SYN, ae: false, window: 65535, urgent_pointer: 0 }, options: wire::Options::default(), raw_options: &[], payload: &[] };
    let mut b = Connection::passive(reverse(tuple()), ConnectionConfig::default(), 900, 0, &syn).unwrap();
    assert_eq!((b.mss, b.scaling, tx(&mut b, 10).o.window_scale), (536, false, None));
    let v6 = Tuple { local: "[2001:db8::1]:1000".parse().unwrap(), remote: "[2001:db8::2]:2000".parse().unwrap() };
    assert_eq!(Connection::passive(v6, ConnectionConfig::default(), 900, 0, &syn).unwrap().mss, 1220);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6
//= type=test
//# A TCP receiver SHOULD NOT shrink the window, i.e., move the right
//# window edge to the left (SHLD-14).
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.3
//= type=test
//= reason=Ordinary outgoing receive window divides by scale unit (floor), SYN is raw; window and encoded edge tested through sub-scale advances.
//# o  The window field (SEG.WND) of every outgoing segment, with the
//# exception of <SYN> segments, MUST be right-shifted by
//# Rcv.Wind.Shift bits:
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.4
//= type=test
//= reason=Scale rounding preserves the previous edge. ack_nomem_reopens_at_ssthresh_and_honors_only_unexpired_promises checks delivery up to the saved edge and refusal beyond it across sequence wrap.
//# 1)  The receiver MUST honor, as in window, any segment that would
//# have been in window for any <ACK> sent by the receiver.
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.4
//= type=test
//= reason=The maximum survives rounding of the window field. ack_nomem_read_follows_the_reserved_window checks the window after withdrawal of a pure ACK.
//# 2)  When window scaling is in effect, the receiver SHOULD track the
//# actual maximum window sequence number (which is likely to be
//# greater than the window announced by the most recent <ACK>, if
//# more than one segment has arrived since the application consumed
//# any data in the receive buffer).
//= https://www.rfc-editor.org/rfc/rfc7323#section-7
//= type=test
//= reason=Receive window bounded by the configured receive size (window_clamp) less the window the held frames take at the scaling ratio (tcp_space, in order and beyond a gap), and by rcv_ssthresh, never rounded up; no speculative unlimited window growth.
//# Hence, implementers should take care to not open the TCP window
//# drastically beyond the requirements of the connection.
fn scaled_window_rounding_never_overruns_storage_or_revokes_old_credit() {
    let (mut a, mut b) = pair(config(65536, 1460), 100);
    let back = window_bound(&b, b.receive_capacity);
    for step in 0..32 {
        let now = 40 + step * 10; a.write(b"x").unwrap(); deliver(&mut a, &mut b, now); b.immediate_ack();
        let prom = b.advertised_edge; let ack = del_p(&mut b, &mut a, now);
        let edge = Seq(ack.ack()).wrapping_add((ack.h.window as u32) << b.local_scale);
        assert!(back.at_or_after(edge) && back.at_or_after(b.advertised_edge) && b.advertised_edge.at_or_after(prom));
    }
    assert_eq!(b.read(&mut [0; 32]), Ok(32));
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.2.2
//= type=test
//# Keeping the right window edge fixed as data arrives and is
//# acknowledged requires that the receiver offer less than its full
//# buffer space, i.e., the receiver must specify a RCV.WND that keeps
//# RCV.NXT+RCV.WND constant as RCV.NXT increases.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.2.2
//= type=test
//# The suggested SWS avoidance algorithm for the receiver is to keep
//# RCV.NXT+RCV.WND fixed until the reduction satisfies:
//#
//#              RCV.BUFF - RCV.USER - RCV.WND  >=
//#
//#                     min( Fr * RCV.BUFF, Eff.snd.MSS )
//#
//# where Fr is a fraction whose recommended value is 1/2, and
//# Eff.snd.MSS is the effective send MSS for the connection (see
//# Section 3.7.1).  When the inequality is satisfied, RCV.WND is set to
//# RCV.BUFF-RCV.USER.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.2.2
//= type=test
//# Note also that the receiver must use its
//# own Eff.snd.MSS, making the assumption that it is the same as the
//# sender's.
#[test]
fn read_credit_unscaled_scaled_and_coalesced_window_updates() {
    assert!(ConnectionConfig::default().coalesce_read_window_updates);
    let feed = |b: &mut Connection, t, n, v| { let (nx, ak) = (b.receive.next(), b.snd_una); inject(b, t, nx, ak, ACK, 20000, &vec![v; n]); };
    let mut raw = [0; 64];
    let n = wire::encode(ip(tuple()), Header { source_port: 1000, destination_port: 2000, sequence: 0, acknowledgment: 0, flags: SYN, ae: false, window: 20000, urgent_pointer: 0 }, &[2, 4, 3, 232], b"", &mut raw).unwrap();
    let mut b = Connection::passive(reverse(tuple()), ConnectionConfig { delayed_ack_us: 0, ..config(8 << 20, 1460) }, 900, 0, &seg_a(&raw[..n])).unwrap();
    packet(&mut b, 10); let ak = b.snd_nxt; inject(&mut b, 20, Seq(1), ak, ACK, 20000, b"");
    assert_eq!((b.scaling, b.window_threshold()), (false, 1000));
    for (t, cnt, w) in [(30, 500, u16::MAX - 500), (40, 500, u16::MAX), (50, 1000, u16::MAX), (60, 2000, u16::MAX)] {
        feed(&mut b, t, cnt, 1); assert_eq!(tx(&mut b, t).h.window, w);
        let p = b.advertised_edge; assert_eq!(b.read(&mut vec![0; cnt]), Ok(cnt));
        assert_eq!((b.advertised_window(false), b.advertised_edge, b.ack_pending), (w, p, false)); no_tx(&mut b, t + 1);
    }
    let nx = b.receive.next(); inject(&mut b, 70, nx, ak, ACK | FIN, 20000, b""); assert_eq!(tx(&mut b, 70).ack(), s_u(nx, 1));
    for mss in [1000, 1460] {
        let (_, mut b) = pair(ConnectionConfig { delayed_ack_us: 0, coalesce_read_window_updates: false, ..config(8 << 20, mss) }, u32::MAX - 2048);
        assert_eq!(b.local_scale, 8);
        let (sz, fr) = if mss == 1000 { (1000, 1) } else { (736, 8) };
        for _ in 0..fr { feed(&mut b, 40, sz, 1); }
        drain_pkts(&mut b, 40); let p = b.advertised_edge;
        assert_eq!(b.read(&mut vec![0; sz]), Ok(sz));
        if mss == 1460 { assert!(!b.ack_pending); no_tx(&mut b, 41); assert_eq!(b.read(&mut [0; 736]), Ok(736)); assert!(!b.ack_pending); no_tx(&mut b, 42); assert_eq!(b.read(&mut [0; 736]), Ok(736)); }
        assert!(b.ack_pending); let s = tx(&mut b, 43);
        let ee = Seq(s.ack()).wrapping_add(u32::from(s.h.window) << b.local_scale);
        assert_eq!((ee.distance_from(p), b.advertised_edge), (if mss == 1000 { 1024 } else { 2048 }, ee));
        assert!(window_bound(&b, b.receive_capacity).at_or_after(ee)); no_tx(&mut b, 44);
    }
    for (cap, mss) in [(64, 8), (65536, 1460), (8 << 20, 1000), (8 << 20, 1460)] {
        for iss in [100, u32::MAX - 32] {
            let (_, mut b) = pair(ConnectionConfig { delayed_ack_us: 0, coalesce_read_window_updates: true, ..config(cap, mss) }, iss);
            b.immediate_ack(); packet(&mut b, 40);
            let (cnt, mut rem) = (usize::from(mss), cap * 3 / 4);
            while rem != 0 { let r = rem.min(32768).min(cap / 4); feed(&mut b, 41, r, 1); packet(&mut b, 41); rem -= r; }
            let (p, old, unit) = (b.advertised_edge, b.receive_window(), 1usize << b.local_scale);
            let below = old as usize - unit; assert!(old as usize == cap / 4 && below >= cnt);
            assert_eq!(b.read(&mut vec![0; below]), Ok(below)); assert!(!b.ack_pending); no_tx(&mut b, 42); assert_eq!(b.advertised_edge, p);
            assert_eq!(b.read(&mut vec![0; unit]), Ok(unit)); assert!(b.ack_pending);
            small_noop(&mut b, 43, 19, |b| (b.ack_pending, b.advertised_edge));
            let s = tx(&mut b, 44); let e = Seq(s.ack()).wrapping_add(u32::from(s.h.window) << b.local_scale);
            assert_eq!((u32::from(s.h.window) << b.local_scale, e.distance_from(p), b.advertised_edge), (2 * old, old, e));
            assert!(window_bound(&b, b.receive_capacity).at_or_after(e)); no_tx(&mut b, 45);
            feed(&mut b, 46, cnt, 1); packet(&mut b, 46); let p = b.advertised_edge;
            assert_eq!(b.read(&mut vec![0; cnt]), Ok(cnt)); assert!(!b.ack_pending);
            feed(&mut b, 47, cnt, 2); assert!(b.ack_pending);
            let (u, rx_e) = ((cap / 4).min(32768), crate::rx_queue::RX_ENTRY_TRUESIZE);
            let free = cap - b.receive.held_frames().iter().map(|f| f.2 + rx_e).sum::<usize>() * u / (u + rx_e);
            let old = b.receive_window() as usize;
            let cand = (free.max(old) >> b.local_scale).min(65535) << b.local_scale;
            let adv = cand.saturating_sub(old) >= b.window_threshold() as usize;
            assert!(!adv, "{cap} {mss}"); packet(&mut b, 47);
            assert!(b.advertised_edge.after(p) == adv && window_bound(&b, b.receive_capacity).at_or_after(b.advertised_edge));
            assert_eq!(b.read(&mut vec![0; cnt]), Ok(cnt));
        }
    }
    for cap in [64u32, 65] {
        for old in [31, 32, 33] {
            let (_, mut b) = pair(ConnectionConfig { delayed_ack_us: 0, ..config(32, 8) }, u32::MAX - 4);
            b.set_receive_buffer(cap as usize); packet(&mut b, 40);
            let (nx, pl) = (b.receive.next(), (cap - old) as usize); feed(&mut b, 41, pl, 1); packet(&mut b, 41);
            assert_eq!((b.receive_window(), b.ack_pending), (old, false));
            let (exp, mut out) = (old <= cap / 2, [0; 64]);
            assert_eq!((b.read_stream(&mut out), b.ack_pending), (Ok((pl, exp, b.receive.storage())), exp));
            let len = b.transmit(42, &mut out).unwrap();
            if exp { let s = seg_b(&out[..len.unwrap()]); assert_eq!((u32::from(s.header.window), s.header.acknowledgment), (cap, s_u(nx, pl as u32))); } else { assert_eq!(len, None); }
        }
    }
    for iss in [100, u32::MAX - 32] {
        for coalesce in [false, true] {
            let cfg = ConnectionConfig { delayed_ack_us: 0, coalesce_read_window_updates: coalesce, ..config(262144, 40000) };
            let n = wire::encode(ip(tuple()), Header { source_port: 1000, destination_port: 2000, sequence: iss, acknowledgment: 0, flags: SYN, ae: false, window: u16::MAX, urgent_pointer: 0 }, &[2, 4, 156, 64], b"", &mut raw).unwrap();
            let mut b = Connection::passive(reverse(tuple()), cfg, 900, 0, &seg_a(&raw[..n])).unwrap();
            let sa = tx(&mut b, 10); assert_eq!((sa.o.window_scale, sa.h.window), (None, u16::MAX));
            let ak = b.snd_nxt; inject(&mut b, 20, Seq(iss).wrapping_add(1), ak, ACK, u16::MAX, b"");
            assert_eq!((b.state(), b.scaling, b.window_threshold()), (State::Established, false, 40000));
            for step in 0..5 {
                let nx = b.receive.next(); inject(&mut b, 30 + step, nx, ak, ACK, u16::MAX, &vec![1; 40000]);
                let s = tx(&mut b, 30 + step); assert_eq!((s.ack(), s.h.window), (s_u(nx, 40000), if step < 4 { u16::MAX } else { 25535 }));
            }
            let (p, mut dr) = (b.advertised_edge, vec![0; 200000]);
            assert!(b.receive_window() == 25535 && b.read(&mut dr) == Ok(200000) && dr.iter().all(|&x| x == 1));
            assert_eq!((b.receive_used, b.advertised_window(false), b.ack_pending, b.read_window_threshold(b.receive_window()), b.advertised_edge), (0, u16::MAX, true, if coalesce { 25535 } else { 40000 }, p));
            small_noop(&mut b, 40, 19, |b| b.advertised_edge);
            let s = tx(&mut b, 41);
            assert_eq!((s.flags(), s.h.window, s.p.is_empty(), b.advertised_edge.distance_from(p)), (ACK, u16::MAX, true, 40000));
            assert!(window_bound(&b, b.receive_capacity).at_or_after(b.advertised_edge)); no_tx(&mut b, 42);
        }
    }
    let (_, mut b) = pair(ConnectionConfig { delayed_ack_us: 0, coalesce_read_window_updates: true, ..config(65536, 1460) }, u32::MAX - 32);
    b.immediate_ack(); packet(&mut b, 40); for _ in 0..3 { feed(&mut b, 41, 21845, 1); packet(&mut b, 41); }
    assert_eq!((b.receive_window(), b.advertised_window(false)), (1, 0)); let p = b.advertised_edge;
    assert_eq!((b.read(&mut vec![0; 21845]), b.read_window_threshold(b.receive_window()), b.ack_pending), (Ok(21845), b.window_threshold(), true));
    small_noop(&mut b, 42, 19, |b| b.advertised_edge);
    let nx = b.receive.next(); feed(&mut b, 43, 1, b'x');
    assert_eq!((b.receive.next(), b.advertised_edge), (s_add(nx, 1), p));
    assert!(tx(&mut b, 43).h.window != 0 && b.advertised_edge.after(p) && window_bound(&b, b.receive_capacity).at_or_after(b.advertised_edge));
    let (_, mut b) = pair(ConnectionConfig { delayed_ack_us: 0, receive_capacity_max: 1 << 17, ..config(4, 1) }, u32::MAX - 1);
    assert_eq!((b.scaling, b.local_scale), (true, 2)); feed(&mut b, 40, 1, b'x');
    assert_eq!((tx(&mut b, 40).h.window, b.receive_window()), (0, 3));
    assert_eq!((b.read_stream(&mut [0]), tx(&mut b, 41).h.window), (Ok((1, true, b.receive.storage())), 1));
    for cap in [1, 2, 3, 16, 64] {
        let (_, mut b) = pair(ConnectionConfig { coalesce_read_window_updates: true, ..config(cap, 32) }, u32::MAX);
        let th = (cap / 2).max(1); assert_eq!(b.read_window_threshold(b.receive_window()), cap as u32);
        feed(&mut b, 40, cap, 1); packet(&mut b, 40); assert_eq!(b.receive_window(), 0);
        if th < cap { assert_eq!(b.read(&mut vec![0; th]), Ok(th)); assert!(!b.ack_pending); }
        let rest = cap - if th < cap { th } else { 0 };
        assert_eq!(b.read(&mut vec![0; rest]), Ok(rest)); assert!(b.ack_pending); packet(&mut b, 41); assert_eq!(b.receive_window(), cap as u32);
    }
    for (cap, mss) in [(0, 8), ((65535usize << 14) + 1, 8), (64, 0), (64, 65496)] {
        assert!(matches!(Connection::active(tuple(), ConnectionConfig { coalesce_read_window_updates: true, ..config(cap, mss) }, 100, 0), Err(Error::InvalidArgument)));
    }
    let (_, mut b) = pair(config(64, 8), 100);
    (b.config.coalesce_read_window_updates, b.receive_capacity, b.local_scale, b.advertised_edge, b.mss) = (true, 65535 << 14, 14, s_add(b.receive.next(), 65535 << 14), 65495);
    assert_eq!(b.read_window_threshold(b.receive_window()), 65535 << 14);
    b.scaling = false; assert_eq!(b.read_window_threshold(b.receive_window()), 65535 << 14);
    for (cap, mss, coalesce, sz) in [(64, 32, false, 64), (65536, 1460, false, 1024), (64, 32, true, 64), (65536, 1460, true, 1024)] {
        let (_, mut b) = pair(ConnectionConfig { delayed_ack_us: 0, coalesce_read_window_updates: coalesce, ..config(cap, mss) }, u32::MAX - 32);
        b.immediate_ack(); packet(&mut b, 40); let mut rem = cap;
        while rem != 0 { let c = rem.min(sz); feed(&mut b, 41, c, 1); drain_pkts(&mut b, 41); rem -= c; }
        assert_eq!((b.receive_window(), b.advertised_window(false)), (0, 0));
        let (p, th) = (b.advertised_edge, b.window_threshold() as usize);
        let below = if sz >= th { th - 1 } else { sz };
        assert_eq!((b.read(&mut vec![0; below]), b.ack_pending, b.advertised_window(false)), (Ok(below), false, 0)); no_tx(&mut b, 42);
        let cr = th.next_multiple_of(sz); assert_eq!(b.read(&mut vec![0; cr - below]), Ok(cr - below)); assert!(b.ack_pending);
        small_noop(&mut b, 43, 19, |b| (b.receive_window(), b.advertised_edge, b.ack_pending));
        assert_eq!((u32::from(tx(&mut b, 43).h.window) << b.local_scale, b.advertised_edge.distance_from(p)), (cr as u32, cr as u32)); no_tx(&mut b, 44);
    }
}

/// A connection whose peer filled the window down to `left` octets and then sent payloads of one octet
/// until their memory passed the limit. The buffer may not grow, so the prune cuts the window ceiling.
fn pruned(capacity: usize, scale: u8, left: u32) -> Connection {
    let cfg = ConnectionConfig { delayed_ack_us: 0, timestamps: false, receive_capacity_max: 65_535 << scale, ..config(capacity, 1_460) };
    let (_, mut b) = pair(cfg, 100);
    assert_eq!((b.scaling, b.local_scale, b.receive_tuned), (true, scale, true));
    b.receive_memory_low = false;
    while b.receive_window() > left { take(&mut b, 500); }
    while b.cold.receive_events.prune_called == 0 { take(&mut b, 1); }
    b
}
fn take(b: &mut Connection, len: usize) {
    let (next, ack) = (b.receive.next(), b.snd_una);
    assert!(b.receive_window() as usize >= len);
    inject(b, 40, next, ack, ACK, 20_000, &vec![1; len]);
}

/// After a prune the window ceiling is two segments. The peer has less than one left and waits, so the
/// read that empties the queue has to offer it a whole one, whatever the window scale rounds away.
#[test]
fn a_read_after_a_prune_opens_the_window_for_a_whole_segment() {
    for scale in 0..=14 {
        for left in [0, 1_024, 1_459] {
            let mut b = pruned(32_768, scale, 1_800);
            assert!(b.receive_window() >= left);
            while b.receive_window() > left { take(&mut b, 1); }
            drain_pkts(&mut b, 40);
            assert!(b.receive_window() < 1_460, "scale {scale}, {left} left: {}", b.receive_window());
            let unread = b.receive.readable();
            assert_eq!(b.read(&mut vec![0; unread]), Ok(unread));
            assert!(b.ack_pending, "scale {scale}: {left} octets left, all is read, and no update");
            let window = u32::from(tx(&mut b, 41).h.window) << scale;
            assert!((1_460..2 * 1_460 + (1 << scale)).contains(&window), "scale {scale}, {left} left: {window}");
        }
    }
    // What the window field can say in whole units is never more than the buffer.
    assert_eq!(pruned(4_096, 14, u32::MAX).rcv_ssthresh, 4_096);
}

#[test]
fn ack_nomem_reopens_at_ssthresh_and_honors_only_unexpired_promises() {
    // A full turn on the fast path leaves the same sequence numbers on the wire.
    for (before, after) in [(0, 0), (1u64 << 32, 0), (0, 1u64 << 32)] {
        let cfg = ConnectionConfig { delayed_ack_us: 0, receive_capacity_max: 131070, ..config(32768, 1460) };
        let (_, mut b) = pair(cfg, u32::MAX - 100);
        b.fast_path_sync_receive(b.receive.next(), before, b.receive_window(), 40);
        take(&mut b, 1);
        packet(&mut b, 40);
        let (next, ack, edge) = (b.receive.next(), b.snd_una, b.advertised_edge);
        (b.memory_pressure, b.receive_room) = (true, 0);
        for _ in 0..2 {
            inject(&mut b, 41, next, ack, ACK, 8192, b"x");
            assert_eq!((b.dropped.take(), tx(&mut b, 41).h.window), (Some(DropReason::ProtoMem), 0));
        }
        (b.memory_pressure, b.receive_room) = (false, usize::MAX);
        read_eq(&mut b, &[1]);
        let opened = u32::from(tx(&mut b, 42).h.window) << b.local_scale;
        assert_eq!(opened, b.rcv_ssthresh);
        assert!(opened > 0 && opened < edge.distance_from(next));
        b.fast_path_sync_receive(next, after, opened, 42);
        inject(&mut b, 43, edge, ack, ACK, 8192, b"x");
        assert_eq!((b.dropped.take(), b.receive_used), (Some(DropReason::TcpInvalidSequence), 0));
        inject(&mut b, 44, edge.wrapping_add(u32::MAX), ack, ACK, 8192, b"z");
        if after != 0 {
            assert_eq!((b.dropped.take(), b.receive_used), (Some(DropReason::TcpInvalidSequence), 0));
        } else {
            assert_eq!(b.receive_used, 1);
            let mut text = vec![1; edge.distance_from(next) as usize - 1];
            inject(&mut b, 45, next, ack, ACK, 8192, &text);
            text.push(b'z');
            read_eq(&mut b, &text);
        }
    }
}

/// The ceiling a prune sets is far below what the peer was offered. What it was offered stays, up to
/// the unit of the window field (RFC 7323, 2.4), while it is used and while the queue is read.
#[test]
fn a_prune_does_not_move_the_right_edge_back() {
    for scale in 0..=14 {
        let mut b = pruned(32_768, scale, u32::MAX);
        let (mut edge, unit) = (b.advertised_edge, 1 << scale);
        assert!(b.receive_window() > b.rcv_ssthresh);
        for step in 0..400 {
            if step % 9 == 8 { let unread = b.receive.readable(); assert_eq!(b.read(&mut vec![0; unread.max(1)]).unwrap_or(0), unread); }
            else if b.receive_window() >= 1_460 { take(&mut b, 1_460); }
            for p in drain_pkts(&mut b, 40) {
                let new = Seq(p.h.acknowledgment).wrapping_add(u32::from(p.h.window) << scale);
                assert!(new.at_or_after(edge) || edge.distance_from(new) < unit, "scale {scale}, step {step}: back by {}", edge.distance_from(new));
                if new.after(edge) { edge = new; }
            }
        }
        assert!(edge.distance_from(b.advertised_edge) < unit);
    }
}

#[test]
fn read_credit_ack_triggers_fin_and_eof_silence() {
    for iss in [100, u32::MAX - 32] {
        for tr in 0..4 {
            let (_, mut b) = pair(config(64, 8), iss);
            let (nx, ak) = (b.receive.next(), b.snd_una); inject(&mut b, 40, nx, ak, ACK, 20000, &[1; 8]);
            let dl = b.ack_deadline.unwrap();
            match tr { 1 => b.immediate_ack(), 2 => { b.write(b"reply").unwrap(); } 3 => { let nx = b.receive.next(); inject(&mut b, 41, nx, ak, ACK | FIN, 20000, b""); assert!(b.receive.eof()); } _ => {} }
            let st = (b.ack_pending, b.ack_deadline); assert_eq!((b.read(&mut [0; 8]), (b.ack_pending, b.ack_deadline)), (Ok(8), st));
            let now = if tr == 0 { no_tx(&mut b, 42); b.timeout(dl).unwrap(); dl } else { 42 };
            let s = tx(&mut b, now);
            assert_eq!((s.flags() & ACK, s.ack(), s.h.window, &s.p[..]), (ACK, b.receive.next().0, 64, if tr == 2 { &b"reply"[..] } else { b"" }));
            no_tx(&mut b, now + 1); if tr == 3 { assert_eq!(b.read(&mut [0; 8]), Ok(0)); no_tx(&mut b, now + 2); }
        }
        let (_, mut b) = pair(config(64, 8), iss); let (nx, ak) = (b.receive.next(), b.snd_una);
        inject(&mut b, 40, nx, ak, ACK | FIN, 20000, &[1; 48]); packet(&mut b, 40);
        assert_eq!(b.read(&mut [0; 48]), Ok(48)); no_tx(&mut b, 41);
    }
    for cap in [4096, 1 << 20] {
        let ack_of = |fin: u8| {
            let (_, mut b) = pair(config(cap, 1000), 100); let (nx, ak) = (b.receive.next(), b.snd_una);
            inject(&mut b, 40, nx, ak, ACK | PSH | fin, 20000, &[7; 1000]);
            let now = if b.ack_pending { 40 } else { let d = b.ack_deadline.unwrap(); b.timeout(d).unwrap(); d };
            let h = tx(&mut b, now).h; assert_eq!(h.acknowledgment, b.receive.next().0);
            let sh = if b.scaling { b.local_scale } else { 0 }; assert_eq!(sh != 0, cap > 65535);
            (b, h.window, Seq(h.acknowledgment).wrapping_add(u32::from(h.window) << sh), now)
        };
        let (_, _, open, _) = ack_of(0); let (mut b, w, edge, now) = ack_of(FIN); assert!(b.receive.eof() && w != 0);
        if b.local_scale == 0 { assert_eq!((edge, usize::from(w)), (open, cap - 1001)); }
        else { assert!(edge.distance_from(open).min(open.distance_from(edge)) < 1 << b.local_scale); }
        assert_eq!(b.read(&mut [0; 1000]), Ok(1000)); no_tx(&mut b, now + 1);
    }
    let (mut a, mut b) = pair(config(64, 8), 100); b.shutdown().unwrap(); deliver(&mut b, &mut a, 40); deliver(&mut a, &mut b, 50);
    for now in 60..100 { assert_eq!((a.read(&mut [0; 8]), a.transmit(now, &mut [0; 64])), (Ok(0), Ok(None))); }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
//= type=test
//= reason=Non-SACK Limited Transmit: each of first two duplicate ACKs yields one unsent SMSS; output then stops, total extra flight is two MSS, and third ACK threshold excludes those bytes. SACK fresh-evidence gating is tested separately; not a PRR output claim.
//# On the first and second duplicate ACKs received at a sender, a TCP SHOULD send a segment
//# of previously unsent data per [RFC3042] provided that the receiver's advertised window
//# allows, the total FlightSize would remain less than or equal to cwnd plus 2*SMSS, and
//# that new data is available for transmission.
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
//= type=test
//= reason=Non-SACK third DupACK threshold uses flight minus limited_sent; wire assertion flight=24, limited=8, ssthresh=8 at MSS4. Negotiated SACK partial advancing ACK trace additionally retains unacknowledged Limited Transmit exclusion. ECN reduction epoch sharing is separately scoped.
//# When the third duplicate ACK is received, a TCP MUST set ssthresh to no more than the
//# value given in equation (4).
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
//= type=test
//= reason=Non-SACK third DupACK threshold uses flight minus limited_sent; wire assertion flight=24, limited=8, ssthresh=8 at MSS4. Negotiated SACK partial advancing ACK trace additionally retains unacknowledged Limited Transmit exclusion. ECN reduction epoch sharing is separately scoped.
//# When [RFC3042] is in use, additional data sent in limited transmit MUST NOT be included
//# in this calculation.
//= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
//= type=test
//= reason=Explicit before-ACK/after-ACK/after-output cwnd invariance for first two ordinary duplicates; sack_limited_transmit_requires_new_evidence_including_duplex_ack asserts SACK invariance and evidence gating separately.
//# Further, the TCP sender MUST NOT change cwnd to reflect these two segments [RFC3042].
//= https://www.rfc-editor.org/rfc/rfc3042#section-2
//= type=test
//= reason=Non-SACK first two consecutive duplicates grant fresh output; an advancing ACK resets the epoch, an ineligible one leaves it. Wire tests assert fresh sequence, one packet per grant, cwnd invariance, and denial with exhausted window or queue. Negotiated SACK uses RFC6675 SetPipe, not a claim of one output packet per SACK ACK.
//# When a TCP sender has previously unsent data queued for transmission it SHOULD use the
//# Limited Transmit algorithm, which calls for a TCP sender to transmit new data upon the
//# arrival of the first two consecutive duplicate ACKs when the following conditions are
//# satisfied:
//= https://www.rfc-editor.org/rfc/rfc3042#section-2
//= type=test
//= reason=Before duplicate ACK, after input and after output cwnd are equal for both grants; third duplicate enters fast retransmit independently.
//# The congestion window (cwnd) MUST NOT be changed when these new segments are transmitted.
//= https://www.rfc-editor.org/rfc/rfc3042#section-2
//= type=test
//= reason=Four original MSS fill cwnd; two duplicate ACKs each admit one fresh MSS and then stop. Final flight=cwnd+2*SMSS; third ACK repairs original UNA.
//# The amount of outstanding data would remain less than or equal to the congestion window
//# plus 2 segments. In other words, the sender can only send two segments beyond the
//# congestion window (cwnd).
fn limited_transmit_is_one_packet_per_duplicate_and_excluded_from_threshold() {
    let (mut a, mut b) = primed_pair(config(64, 4), 100); a.write(b"abcdefghijklmnopqrstuvwxyzABCDEF").unwrap();
    let pkts = tx_n(&mut a, 40, 4); assert_eq!(a.flight(), 16); no_tx(&mut a, 40);
    let cwnd = a.congestion.cwnd();
    for (now, raw) in [(50, &pkts[1]), (60, &pkts[2])] {
        b.input(now, &seg_a(raw)).unwrap(); deliver(&mut b, &mut a, now);
        assert_eq!((a.limited_pending, a.congestion.cwnd()), (true, cwnd));
        let nx = a.snd_nxt; let s = tx(&mut a, now);
        assert_eq!((s.seq(), s.len(), a.congestion.cwnd(), a.limited_pending), (nx.0, 4, cwnd, false)); no_tx(&mut a, now);
    }
    assert_eq!((a.flight(), a.limited_sent), (24, 8));
    b.input(70, &seg_a(&pkts[3])).unwrap(); deliver(&mut b, &mut a, 70);
    assert_eq!((a.retx_pending, a.congestion.ssthresh(), &tx(&mut a, 80).p[..]), (true, 8, &b"abcd"[..]));
}

//= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
//= type=test
//= reason=Non-SACK/non-ECE wire test verifying third duplicate ACK sets ssthresh to max((FlightSize - limited_sent)/2, 2*SMSS) even after intervening window update, duplex data ACK, or partial advancing ACK before Limited Transmit segments are acknowledged.
//# When the third duplicate ACK is received, a TCP MUST set ssthresh
//# to no more than the value given in equation (4).

//= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
//= type=test
//= reason=Non-SACK/non-ECE wire test verifying still-unacknowledged Limited Transmit bytes remain tracked in limited_sent across intervening window updates, duplex data ACKs, and partial advancing ACKs (and are pruned cleanly as covered) so equation (4) excludes them.
//# When [RFC3042]
//# is in use, additional data sent in limited transmit MUST NOT be
//# included in this calculation.
#[test]
fn non_sack_limited_transmit_excluded_from_ssthresh_after_window_update_duplex_and_partial_ack() {
    for iss in [100u32, u32::MAX - 24] {
        for alg in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
            // Cases 0 & 1: intervening window update and duplex data ACK preserve limited_sent = 8.
            for intervening in [0u8, 1] {
                let (mut a, _) = primed_pair(
                    ConnectionConfig {
                        initial_window: InitialWindow::Iw10,
                        recovery_algorithm: alg,
                        sack: false,
                        rack: false,
                        prr: false,
                        ecn: false,
                        nagle: false,
                        ..config(128, 4)
                    },
                    iss,
                );
                ack_una(&mut a, 35, 128);
                let base = a.snd_una;
                a.write(&vec![0x66; 80]).unwrap();
                let _ = tx_n(&mut a, 40, 10);
                assert_eq!((a.flight(), a.congestion.cwnd()), (40, 40));
                for k in 0..2u64 {
                    ack_a(&mut a, 50 + k, base, 128);
                    let lt = tx(&mut a, 50 + k);
                    assert_eq!((lt.seq(), lt.len()), (s_u(base, 40 + k as u32 * 4), 4));
                }
                assert_eq!((a.flight(), a.limited_sent, a.congestion.cwnd()), (48, 8, 40));
                let cur_wnd = if intervening == 0 {
                    // Window update 128 -> 124 leaves the count and MUST preserve limited_sent = 8.
                    ack_a(&mut a, 55, base, 124);
                    124u16
                } else {
                    // Duplex data ACK leaves the count and MUST preserve limited_sent = 8.
                    let rcv_nxt = a.receive.next();
                    inject(&mut a, 55, rcv_nxt, base, ACK, 128, b"x");
                    128u16
                };
                assert_eq!((a.duplicate_acks, a.limited_pending, a.limited_sent), (2, false, 8));
                no_tx(&mut a, 55);
                ack_a(&mut a, 61, base, cur_wnd);
                // Eligible FlightSize = 48 - 8 = 40 -> ssthresh = 20 (NOT 48 / 2 = 24), cwnd = 20 + 12 = 32.
                assert!(a.congestion.in_fast_recovery() && a.retx_pending);
                assert_eq!((a.limited_sent, a.congestion.ssthresh(), a.congestion.cwnd()), (8, 20, 32));
                assert_eq!(tx(&mut a, 65).seq(), base.0);
            }

            // Case 2a: intervening partial advancing ACK (before LT bytes, rwnd caps further LT) preserves limited_sent = 8.
            {
                let (mut a, _) = primed_pair(
                    ConnectionConfig {
                        initial_window: InitialWindow::Iw10,
                        recovery_algorithm: alg,
                        sack: false,
                        rack: false,
                        prr: false,
                        ecn: false,
                        nagle: false,
                        ..config(128, 4)
                    },
                    iss,
                );
                ack_una(&mut a, 35, 128);
                let base = a.snd_una;
                a.write(&vec![0x77; 80]).unwrap();
                let _ = tx_n(&mut a, 40, 10);
                for k in 0..2u64 {
                    ack_a(&mut a, 50 + k, base, 128);
                    let _ = tx(&mut a, 50 + k);
                }
                assert_eq!((a.flight(), a.limited_sent), (48, 8));
                // Partial advancing ACK covers [0..4) with rwnd = 44 (== remaining flight) so no extra LT is sent.
                ack_off(&mut a, 55, base, 4, 44);
                assert_eq!((a.flight(), a.duplicate_acks, a.limited_pending, a.limited_sent), (44, 0, false, 8));
                for d in 1..=3u64 {
                    ack_off(&mut a, 60 + d, base, 4, 44);
                    if d < 3 {
                        no_tx(&mut a, 60 + d);
                    }
                }
                // Eligible FlightSize = 44 - 8 = 36 -> ssthresh = 18 (NOT 44 / 2 = 22).
                assert!(a.congestion.in_fast_recovery() && a.retx_pending);
                assert_eq!((a.limited_sent, a.congestion.ssthresh()), (8, 18));
                assert_eq!(tx(&mut a, 65).seq(), s_u(base, 4));
            }

            // Case 2b: partial advancing ACK followed by 2 more LT segments excludes ALL 16 LT bytes,
            // and subsequent partial/full ACKs prune limited_sent byte-accurately.
            {
                let (mut a, _) = primed_pair(
                    ConnectionConfig {
                        initial_window: InitialWindow::Iw10,
                        recovery_algorithm: alg,
                        sack: false,
                        rack: false,
                        prr: false,
                        ecn: false,
                        nagle: false,
                        ..config(128, 4)
                    },
                    iss,
                );
                ack_una(&mut a, 35, 128);
                let base = a.snd_una;
                a.write(&vec![0x88; 80]).unwrap();
                let _ = tx_n(&mut a, 40, 10);
                for k in 0..2u64 {
                    ack_a(&mut a, 50 + k, base, 128);
                    let _ = tx(&mut a, 50 + k);
                }
                ack_off(&mut a, 55, base, 4, 128);
                assert_eq!((a.flight(), a.congestion.cwnd(), a.limited_sent), (44, 44, 8));
                for k in 0..2u64 {
                    ack_off(&mut a, 60 + k, base, 4, 128);
                    let lt = tx(&mut a, 60 + k);
                    assert_eq!((lt.seq(), lt.len()), (s_u(base, 48 + k as u32 * 4), 4));
                }
                assert_eq!((a.flight(), a.limited_sent), (52, 16));
                ack_off(&mut a, 65, base, 4, 128);
                // Eligible FlightSize = 52 - 16 = 36 -> ssthresh = 18 (NOT (52 - 8) / 2 = 22).
                assert_eq!((a.congestion.in_fast_recovery(), a.limited_sent, a.congestion.ssthresh()), (true, 16, 18));
                let _ = tx(&mut a, 66);
                // Advancing ACK halfway through [40..56) LT bytes prunes limited_sent to 8; full ACK clears to 0.
                ack_off(&mut a, 70, base, 48, 128);
                assert_eq!(a.limited_sent, 8);
                ack_off(&mut a, 75, base, 56, 128);
                assert_eq!((a.limited_sent, a.limited_end), (0, None));
            }
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3042#section-2
//= type=test
//= reason=Ordinary first two duplicate ACKs: no peer-window headroom emits nothing; one-MSS headroom emits one fresh packet only. Queue exhaustion independently emits nothing. Failed encoding preserves grant/accounting and successful output preserves cwnd.
//# The receiver's advertised window allows the transmission of the segment.
fn limited_transmit_window_queue_and_failed_output() {
    for (w, q, n) in [(16, 32, 0), (20, 32, 1), (64, 16, 0)] {
        let (mut a, _) = primed_pair(config(64, 4), u32::MAX - 7); send_n(&mut a, 40, 1, q, 4);
        let una = a.snd_una; if a.snd_wnd != u32::from(w) { ack_a(&mut a, 45, una, w); }
        let (cwnd, end) = (a.congestion.cwnd(), a.snd_nxt);
        for d in 1..=2 {
            let now = 50 + u64::from(d) * 10; ack_a(&mut a, now, una, w); assert_eq!((a.duplicate_acks, a.limited_pending), (d, true));
            if d <= n { small_noop(&mut a, now, 8, |a| (a.snd_nxt, a.limited_sent, a.limited_pending)); let s = tx(&mut a, now); assert_eq!((s.seq(), s.len()), (end.0, 4)); }
            no_tx(&mut a, now); assert_eq!((a.congestion.cwnd(), a.limited_sent), (cwnd, u32::from(n) * 4));
            assert!(a.flight() <= u32::from(w) && a.flight() <= cwnd + 2 * a.mss as u32);
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6298#section-3
//= type=test
//= reason=Ordinary retransmitted flight followed by newly sent data.
//# TCP MUST use Karn's algorithm [KP87] for taking RTT samples.
//= https://www.rfc-editor.org/rfc/rfc6298#section-3
//= type=test
//= reason=Ordinary retransmitted flight followed by newly sent data.
//# That is, RTT samples MUST NOT be made using segments that were retransmitted (and thus
//# for which it is ambiguous whether the reply was for the first instance of the packet
//# or a later instance).
//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//= reason=Ordinary retransmitted flight followed by newly sent data.
//# Note that after retransmitting, once a new RTT measurement is obtained (which can only
//# happen when new data has been sent and acknowledged), the computations outlined in
//# Section 2 are performed, including the computation of RTO, which may result in
//# "collapsing" RTO back down after it has been subject to exponential back off (rule
//# 5.5).
fn karn_discards_retransmission_samples_but_can_time_fresh_sequence_space() {
    let (mut a, _) = pair(config(64, 4), 100); a.write(b"abcdefghijkl").unwrap(); tx_n(&mut a, 40, 2);
    let dl = fire_rto(&mut a); packet(&mut a, dl); assert!(a.sample.is_none());
    ack_a(&mut a, dl + 10, Seq(105), 64); assert_eq!((&tx(&mut a, dl + 20).p[..], a.sample), (&b"efgh"[..], None));
    assert_eq!((&tx(&mut a, dl + 20).p[..], a.sample), (&b"ijkl"[..], Some((Seq(113), dl + 20))));
    ack_a(&mut a, dl + 30, Seq(113), 64); assert_eq!((a.sample, a.rto()), (None, 1_000_018));
}

#[test]
fn keepalive_in_idle_half_closed_states() {
    for peer_closed in [false, true] {
        for enable_late in [false, true] {
            let (mut a, mut b) = pair(config(4096, 100), 100);
            let keep = Some(KeepaliveConfig { idle_us: 100, interval_us: 50, probes: 2, send_garbage: false });
            if !enable_late { a.set_keepalive(keep).unwrap(); }
            if peer_closed {
                b.shutdown().unwrap();
                deliver(&mut b, &mut a, 40);
                deliver(&mut a, &mut b, 40);
                assert_eq!(a.state(), State::CloseWait);
            } else {
                a.shutdown().unwrap();
                deliver(&mut a, &mut b, 40);
                deliver(&mut b, &mut a, 40);
                assert_eq!(a.state(), State::FinWait2);
            }
            if enable_late { a.set_keepalive(keep).unwrap(); }
            for due in [140, 190] {
                assert_eq!(a.next_deadline(), Some(due));
                a.timeout(due).unwrap();
                let p = tx(&mut a, due);
                assert_eq!((p.seq(), p.len(), p.flags() & FIN), (a.snd_una.0.wrapping_sub(1), 0, 0));
            }
            a.timeout(240).unwrap();
            assert_eq!(a.close_reason(), Some(CloseReason::TimedOut));
        }
    }
}

#[test]
fn close_in_fin_wait_2_cancels_an_armed_or_due_keepalive() {
    for due in [false, true] {
        let (mut a, mut b) = pair(config(4096, 100), 100);
        a.shutdown().unwrap();
        deliver(&mut a, &mut b, 40);
        deliver(&mut b, &mut a, 40);
        a.set_keepalive(Some(KeepaliveConfig { idle_us: 100, interval_us: 50, probes: 2, send_garbage: false })).unwrap();
        assert_eq!(a.next_deadline(), Some(140));
        if due { a.timeout(140).unwrap(); }
        let closed = a.now;
        a.close().unwrap();
        no_tx(&mut a, 150);
        assert_eq!(a.next_deadline(), Some(closed + a.user_timeout()));
    }
}

#[test]
fn accepting_a_reserved_keepalive_restarts_only_an_active_probe_interval() {
    #[derive(Debug)]
    enum Action { Idle, Write, Receive, Shutdown, Close, Reconfigure }
    use Action::*;
    for action in [Idle, Write, Receive, Shutdown, Close, Reconfigure] {
        let (mut a, mut b) = pair(config(4096, 100), 100);
        if matches!(action, Close) {
            a.shutdown().unwrap();
            deliver(&mut a, &mut b, 40);
            deliver(&mut b, &mut a, 40);
            assert_eq!(a.state(), State::FinWait2);
        }
        let keep = KeepaliveConfig { idle_us: 100, interval_us: 50, probes: 2, send_garbage: false };
        a.set_keepalive(Some(keep)).unwrap();
        let at = fire_dl(&mut a);
        assert!(a.transmit_selected(at, &mut [0; 1500], true).unwrap().is_some());
        let interval = (1, Some(at + 50));
        assert_eq!((a.cold.keepalive_probes, a.keepalive_deadline), interval);
        let expected = match action {
            Idle => interval,
            Write => { assert_eq!(a.write(b"x"), Ok(1)); (1, None) }
            Receive => { ack_nxt(&mut a, at + 5, 4096); (0, Some(at + 105)) }
            Shutdown => { a.shutdown().unwrap(); (1, None) }
            Close => { a.close().unwrap(); (1, None) }
            Reconfigure => {
                a.set_keepalive(Some(KeepaliveConfig { idle_us: 200, ..keep })).unwrap();
                (0, Some(at + 200))
            }
        };
        assert_eq!((a.cold.keepalive_probes, a.keepalive_deadline), expected, "{action:?}");
        super::test_support::commit_reserved(&mut a, at + 10);
        let accepted = if matches!(action, Idle) { (1, Some(at + 60)) } else { expected };
        assert_eq!((a.cold.keepalive_probes, a.keepalive_deadline), accepted, "{action:?}");
    }
}

#[test]
fn keepalive_uses_the_application_timeout_after_two_unanswered_probes() {
    for (timeout, probes) in [(10, 2), (310, 5)] {
        let (mut a, mut b) = pair(config(4096, 100), 100);
        a.set_application_timeout(Some(timeout)).unwrap();
        a.set_keepalive(Some(KeepaliveConfig { idle_us: 100, interval_us: 50, probes: 3, send_garbage: false })).unwrap();
        let first = a.next_deadline().unwrap();
        a.timeout(first).unwrap();
        deliver(&mut a, &mut b, first);
        deliver(&mut b, &mut a, first + 10);
        let next = first + 110;
        for i in 0..probes {
            let due = next + i * 50;
            assert_eq!(a.next_deadline(), Some(due));
            a.timeout(due).unwrap();
            assert_eq!(a.state(), State::Established, "timeout={timeout} probe={i}");
            packet(&mut a, due);
        }
        a.timeout(next + probes * 50).unwrap();
        assert_eq!(a.close_reason(), Some(CloseReason::TimedOut), "timeout={timeout}");
    }
}

#[test]
fn non_sack_rto_go_back_n_and_lost_fin() {
    for iss in [100, u32::MAX - 150] {
        let (mut a, _) = pair(config(4096, 100), iss); a.set_nagle(false); a.write(&[7; 1200]).unwrap();
        let base = a.snd_una; assert!(drain_pkts(&mut a, 40).len() >= 4);
        let (high, dl) = (a.snd_nxt, fire_rto(&mut a)); assert_eq!(a.congestion.cwnd(), 100);
        let sent = |a: &mut Connection, now| drain_pkts(a, now).into_iter().map(|p| (Seq(p.seq()).distance_from(base), p.len())).collect::<Vec<_>>();
        assert_eq!(sent(&mut a, dl), [(0, 100)]);
        ack_off(&mut a, dl + 10, base, 100, 4096); assert_eq!((sent(&mut a, dl + 10), a.snd_nxt), (vec![(100, 100), (200, 100)], high));
        ack_off(&mut a, dl + 20, base, 300, 4096); assert_eq!(sent(&mut a, dl + 20), (3..6).map(|i| (i * 100, 100)).collect::<Vec<_>>());
        let mut now = dl + 20;
        while a.sack_post_rto.is_some() { now += 10; assert!(now < a.rto_deadline.unwrap()); let ak = a.data_high(); ack_a(&mut a, now, ak, 4096); drain_pkts(&mut a, now); }
        assert!(a.snd_una.at_or_after(high) && a.consecutive_timeouts == 0 && (a.snd_nxt.after(high) || a.send.len() == 0));
    }
    let (mut a, mut b) = pair(config(64, 8), 100); a.write(b"last").unwrap(); a.shutdown().unwrap(); packet(&mut a, 40);
    let (high, dl) = (a.snd_nxt, fire_rto(&mut a)); let s = del_p(&mut a, &mut b, dl);
    assert_eq!((&s.p[..], s.flags() & FIN != 0, a.snd_nxt, b.read(&mut [0; 8]), b.read(&mut [0; 8])), (&b"last"[..], true, high, Ok(4), Ok(0)));
    deliver(&mut b, &mut a, dl); assert_eq!((a.state(), a.rto_deadline), (State::FinWait2, None));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.4
//= type=test
//# This interval MUST be configurable (MUST-27) and MUST default to no less than
//# two hours (MUST-28).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.4
//= type=test
//= reason=Default configuration is off; per-connection enable, override and disable update the timers.
//# If
//# keep-alives are included, the application MUST be able to turn them
//# on or off for each TCP connection (MUST-24), and they MUST default to
//# off (MUST-25).
fn keepalive_can_be_disabled_or_overridden_without_reusing_stale_deadlines() {
    assert_eq!((ConnectionConfig::default().keepalive, KeepaliveConfig::default().idle_us), (None, 7_200_000_000));
    let (mut a, _) = pair(config(64, 8), 100); a.update_time(1_000_000).unwrap();
    let ka = KeepaliveConfig { idle_us: 100, interval_us: 50, probes: 2, send_garbage: false };
    a.set_keepalive(Some(ka)).unwrap(); assert_eq!(a.next_deadline(), Some(1_000_100));
    a.timeout(1_000_100).unwrap(); packet(&mut a, 1_000_100); assert_eq!(a.keepalive_probes, 1);
    a.update_time(1_000_120).unwrap(); a.set_keepalive(Some(ka)).unwrap(); assert_eq!((a.keepalive_probes, a.next_deadline()), (0, Some(1_000_220)));
    a.timeout(1_000_220).unwrap(); assert!(a.keepalive_pending);
    a.set_keepalive(None).unwrap(); assert_eq!((a.keepalive_pending, a.next_deadline()), (false, None)); no_tx(&mut a, 1_000_220);
    for inv in [KeepaliveConfig { idle_us: 0, ..ka }, KeepaliveConfig { interval_us: 0, ..ka }, KeepaliveConfig { probes: 1, ..ka }] {
        assert_eq!(a.set_keepalive(Some(inv)), Err(Error::InvalidArgument));
    }
    assert!(Connection::active(tuple(), cfg_with(64, 8, |c| c.keepalive = Some(ka)), 100, 0).is_ok());
}
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.4
//= type=test
//# Delete the TCB and return "error: closing" responses to any queued
//# SENDs, or RECEIVEs.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
//= type=test
//# The application can close the connection (i.e.,
//# give up on the open attempt) sooner, of course.
#[test]
fn syn_sent_shutdown_cancels_unsent_and_sent_open() {
    for sent in [false, true] {
        let mut a = Connection::active(tuple(), config(64, 8), 100, 0).unwrap(); a.write(b"queued").unwrap();
        if sent { packet(&mut a, 0); inject(&mut a, 10, Seq(0), Seq(999), ACK, 64, b""); assert!(a.pending_rst.is_some()); }
        a.shutdown().unwrap();
        assert_eq!((a.state(), a.close_reason(), a.take_events().closed, a.write(b"late"), a.read(&mut [0; 1]), a.next_deadline(), a.transmit(20, &mut [])), (State::Closed, Some(CloseReason::Normal), Some(CloseReason::Normal), Err(Error::InvalidState), Err(Error::InvalidState), None, Ok(None)));
        a.timeout(180_000_000).unwrap(); no_tx(&mut a, 180_000_000); a.shutdown().unwrap();
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.5
//= type=test
//= reason=Default abort_with_ack=false retains the illustrated bare reset; enabled formatting has separate byte-exact coverage.
//# Send a reset segment:
//# <SEQ=SND.NXT><CTL=RST>
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.5
//= type=test
//# All queued SENDs and RECEIVEs should be given "connection reset"
//# notification. Delete the TCB, enter CLOSED state, and return.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.5
//= type=test
//# Respond with "ok" and delete the TCB, enter CLOSED state, and return.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.3
//= type=test
//# Otherwise, return "error: connection does not exist".

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.5.2
//= type=test
//# A TCP user or application can issue a reset on a connection at any
//# time, though reset events are also generated by the protocol itself
//# when various error conditions occur, as described below.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.5.2
//= type=test
//# If the incoming segment has an ACK field, the reset takes its
//# sequence number from the ACK field of the segment; otherwise, the
//# reset has sequence number zero and the ACK field is set to the
//# sum of the sequence number and segment length of the incoming
//# segment.  The connection remains in the same state.
#[test]
fn abort_state_matrix_cancels_work_and_only_resets_required_states() {
    for st in [State::SynSent, State::SynReceived, State::Established, State::FinWait1, State::FinWait2, State::CloseWait, State::Closing, State::LastAck, State::TimeWait] {
        let (mut a, _) = pair(config(64, 8), 100); a.write(b"queued").unwrap(); a.state = st; a.pending_rst = Some((Seq(999), true)); a.abort();
        assert_eq!((a.state(), a.close_reason(), a.take_events().closed, a.next_deadline(), a.write(b"late"), a.read(&mut [0; 1])), (State::Closed, Some(CloseReason::Aborted), Some(CloseReason::Aborted), None, Err(Error::InvalidState), Err(Error::InvalidState)));
        a.abort();
        if matches!(st, State::SynReceived | State::Established | State::FinWait1 | State::FinWait2 | State::CloseWait) {
            small_tx(&mut a, 40, 19); let r = tx(&mut a, 40); assert_eq!((r.flags(), r.seq(), r.p.is_empty()), (RST, a.snd_nxt.0, true));
        }
        assert_eq!(a.transmit(50, &mut []), Ok(None));
    }
    for enabled in [false, true] {
        let cfg = ConnectionConfig { abort_with_ack: enabled, ..config(64, 8) };
        let mut a = Connection::active(tuple(), cfg.clone(), u32::MAX, 0).unwrap();
        let mut b = Connection::passive(reverse(tuple()), cfg, 900, 10, &seg_a(&packet(&mut a, 0))).unwrap();
        packet(&mut b, 20); let (nx, una) = (b.receive.next(), b.snd_una); inject(&mut b, 30, nx, una, ACK, 64, b"");
        let h = tx(&mut b, 30).h; assert_eq!((h.flags, h.sequence, h.acknowledgment, h.window, b.state()), (RST, una.0, 0, 0, State::SynReceived));
        inject(&mut a, 30, Seq(900), Seq(1), SYN | ACK, 64, b"");
        let h = tx(&mut a, 30).h; assert_eq!((h.flags, h.sequence, h.acknowledgment, h.window, a.state()), (RST, 1, 0, 0, State::SynSent));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
//= type=test
//= reason=Byte-exact default/opt-in abort resets, completed/incomplete handshake, state matrix, sequence/timestamp wrap and failed-output retry. Bare RST echoes zero; RST|ACK echoes TS.Recent.
//# When the ACK bit is set
//# in an outgoing segment, the sender MUST echo a recently received
//# TSval sent by the remote TCP in the TSval field of a Timestamps
//# option.
fn abort_with_ack_is_scoped_and_byte_exact() {
    assert!(!ConnectionConfig::default().abort_with_ack);
    for (en, ts, comp) in [(false, false, false), (false, false, true), (false, true, false), (false, true, true), (true, false, false), (true, false, true), (true, true, false), (true, true, true)] {
        for st in [State::Closed, State::SynSent, State::SynReceived, State::Established, State::FinWait1, State::FinWait2, State::CloseWait, State::Closing, State::LastAck, State::TimeWait] {
            let (a, b) = pair(ConnectionConfig { abort_with_ack: en, timestamps: ts, ..config(64, 8) }, u32::MAX);
            for mut c in [a, b] {
                (c.state, c.handshake_complete, c.ts_recent, c.reset_reactive, c.reset_reply) = (st, comp, u32::MAX, true, true);
                c.set_timestamp_offset(u32::MAX);
                let (seq, ack, window) = (c.snd_nxt, c.receive.next(), c.advertised_window(false));
                let emits = matches!(st, State::SynReceived | State::Established | State::FinWait1 | State::FinWait2 | State::CloseWait);
                let wa = en && comp && st != State::SynReceived;
                c.abort(); c.abort();
                if !emits { assert_eq!(c.transmit(2_000, &mut []), Ok(None)); continue; }
                let sz = if ts { 32 } else { 20 };
                small_noop(&mut c, 2_000, sz - 1, |c| (c.pending_rst, c.now, c.last_timestamp_sent_at));
                let raw = packet(&mut c, 2_000);
                let mut opts = Vec::new();
                if ts { opts.extend_from_slice(&[1, 1, 8, 10]); opts.extend_from_slice(&1u32.to_be_bytes()); opts.extend_from_slice(&(if wa { u32::MAX } else { 0 }).to_be_bytes()); }
                let mut exp = vec![0; sz];
                let h = Header { source_port: c.tuple.local.port(), destination_port: c.tuple.remote.port(), sequence: seq.0, acknowledgment: ack.0, flags: RST | if wa { ACK } else { 0 }, ae: false, window, urgent_pointer: 0 };
                assert_eq!((wire::encode(ip(c.tuple()), h, &opts, &[], &mut exp).unwrap(), &raw, c.transmit(3_000, &mut [])), (sz, &exp, Ok(None)));
            }
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.3
//= type=test
//# An ACK SHOULD be generated for at least every second full-sized segment
//# or 2*RMSS bytes of new data (where RMSS is the MSS specified by the TCP
//# endpoint receiving the segments to be acknowledged, or the default value
//# if not specified) (SHLD-19).
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
//= type=test
//= reason=Newly received small segments now count toward second-segment feedback regardless of RMSS, without changing PMTU or MSS. Both small-segment tests assert immediate second ACK, transactional failed output, piggyback reset and RMSS-sized feedback; operative delayed timer is separately asserted.
//# In some cases, the sender and receiver may not agree on what constitutes a full-sized segment.
//# An implementation is deemed to comply with this requirement if it sends at least one
//# acknowledgment every time it receives 2*RMSS bytes of new data from the sender, where RMSS is
//# the Maximum Segment Size specified by the receiver to the sender (or the default value of 536
//# bytes, per [RFC1122], if the receiver does not specify an MSS option during connection
//# establishment). The sender may be forced to use a segment size less than RMSS due to the
//# maximum transmission unit (MTU), the path MTU discovery algorithm or other factors. For
//# instance, consider the case when the receiver announces an RMSS of X bytes but the sender ends
//# up using a segment size of Y bytes (Y < X) due to path MTU discovery (or the sender's MTU
//# size). The receiver will generate stretch ACKs if it waits for 2*X bytes to arrive before an
//# ACK is sent. Clearly this will take more than 2 segments of size Y bytes. Therefore, while a
//# specific algorithm is not defined, it is desirable for receivers to attempt to prevent this
//# situation, for example, by acknowledging at least every second segment, regardless of size.
//# Finally, we repeat that an ACK MUST NOT be delayed for more than 500 ms waiting on a second
//# full-sized segment to arrive.
fn delayed_ack_counts_small_segments_and_commits_only_with_output() {
    let (mut a, _) = pair(config(128, 8), 100); a.mss = 4; let ak = a.snd_nxt;
    for i in 0..2 { let nx = a.receive.next(); inject(&mut a, 40 + i, nx, ak, ACK, 128, b"ab"); assert_eq!((a.unacked_bytes, a.unacked_segments, a.ack_pending), (2 * (i + 1) as u32, (i + 1) as u8, i == 1)); }
    small_noop(&mut a, 50, 19, |a| (a.unacked_bytes, a.unacked_segments, a.ack_pending, a.now));
    packet(&mut a, 50); assert_eq!(a.unacked_bytes, 0);
    let nx = a.receive.next(); inject(&mut a, 60, nx, ak, ACK, 128, b"ab"); assert_eq!((a.ack_pending, a.unacked_bytes), (false, 2));
    no_tx(&mut a, 70); assert_eq!(a.unacked_bytes, 2); send_w(&mut a, 70, b"reply"); assert_eq!(a.unacked_bytes, 0);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
//= type=test
//= reason=Receiver role, all recovery profiles. Default 200ms timer; configuration rejects >=500ms. Existing tests assert no early output, timeout at first packet+200ms, and immediate second full-RMSS ACK; caller must service scheduled timeout/poll. Not a guarantee when host ignores deadlines.
//# The delayed ACK algorithm specified in [RFC1122] SHOULD be used by a TCP receiver.
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
//= type=test
//= reason=Receiver role, all recovery profiles. Default 200ms timer; configuration rejects >=500ms. Existing tests assert no early output, timeout at first packet+200ms, and immediate second full-RMSS ACK; caller must service scheduled timeout/poll. Not a guarantee when host ignores deadlines.
//# When using delayed ACKs, a TCP receiver MUST NOT excessively delay acknowledgments.
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
//= type=test
//= reason=Receiver role, all recovery profiles. Default 200ms timer; configuration rejects >=500ms. Existing tests assert no early output, timeout at first packet+200ms, and immediate second full-RMSS ACK; caller must service scheduled timeout/poll. Not a guarantee when host ignores deadlines.
//# Specifically, an ACK SHOULD be generated for at least every second full-sized segment,
//# and MUST be generated within 500 ms of the arrival of the first unacknowledged packet.
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
//= type=test
//= reason=Receiver role, all recovery profiles. Default 200ms timer; configuration rejects >=500ms. Existing tests assert no early output, timeout at first packet+200ms, and immediate second full-RMSS ACK; caller must service scheduled timeout/poll. Not a guarantee when host ignores deadlines.
//# Finally, we repeat that an ACK MUST NOT be delayed for more than 500 ms waiting on a
//# second full-sized segment to arrive.
fn delayed_ack_uses_advertised_receive_mss_not_peer_send_mss() {
    for rl in [28, 100] {
        let mut a = Connection::active(tuple(), cfg_with(128, 16, |c| c.receive_ip_payload_limit = rl), 100, 0).unwrap();
        let syn_p = tx(&mut a, 0); let rmss = syn_p.o.mss.unwrap(); assert_eq!(rmss, 16.min(rl - 20));
        let mut b = Connection::passive(reverse(tuple()), config(128, 4), 900, 10, &seg_a(&syn_p.raw)).unwrap();
        deliver(&mut b, &mut a, 20); deliver(&mut a, &mut b, 30); assert_eq!(a.mss, 4); let ak = a.snd_nxt;
        for (i, now) in [40, 50].into_iter().enumerate() { let nx = a.receive.next(); inject(&mut a, now, nx, ak, ACK, 128, b"abcd"); assert_eq!((a.unacked_segments, a.ack_pending), ((i + 1) as u8, i == 1)); if i == 0 { no_tx(&mut a, now); } }
        assert_eq!(a.ack_deadline, None); packet(&mut a, 50);
        for i in 0..2 { let (now, nx) = (200_050 + i, a.receive.next()); inject(&mut a, now, nx, ak, ACK, 128, &vec![0; rmss as usize]); assert_eq!((a.unacked_segments, a.unacked_bytes, a.ack_pending), ((i + 1) as u8, (i + 1) as u32 * u32::from(rmss), i == 1)); if i == 0 { no_tx(&mut a, now); } }
        packet(&mut a, 200_052); assert_eq!((a.unacked_segments, a.unacked_bytes), (0, 0));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.1
//= type=test
//= reason=Asserts the initial RTO deadline and successive doubled intervals, including failed output attempts.
//# The transmitting host SHOULD send the first zero-window probe when a
//# zero window has existed for the retransmission timeout period (SHLD-
//# 29) (Section 3.8.1), and SHOULD increase exponentially the interval
//# between successive probes (SHLD-30).
fn persist_uses_updated_rto_once_per_episode() {
    let (mut a, _) = pair(config(64, 4), 100); send_w(&mut a, 40, b"abcdefgh");
    let old = a.rto(); ack_nxt(&mut a, 2_000_040, 0); let r1 = a.rto();
    assert!(r1 > old && (a.persist_interval, a.persist_deadline) == (r1, Some(a.now + r1)));
    let dl = a.loss_timer.unwrap().1; a.arm_work(); assert_eq!(a.persist_deadline, Some(dl));
    a.timeout(dl).unwrap(); a.arm_work(); assert_eq!((a.persist_deadline, a.probe_pending), (None, true));
    small_noop(&mut a, dl, 19, |a| a.persist_interval); packet(&mut a, dl); assert_eq!(a.persist_interval, 2 * r1);
    let s2 = a.loss_timer.unwrap().1; ack_nxt(&mut a, dl + 1, 0); a.arm_work();
    assert_eq!((a.persist_deadline, a.persist_interval), (Some(s2), 2 * r1));
    a.timeout(s2).unwrap(); packet(&mut a, s2); assert_eq!(a.persist_interval, 4 * r1);
    ack_nxt(&mut a, s2 + 1, 64); assert_eq!((a.persist_interval, a.persist_deadline), (0, None));
    ack_nxt(&mut a, s2 + 2, 0); assert_eq!((a.persist_interval, a.persist_deadline), (a.rto(), Some(s2 + 2 + a.rto())));
}

// The first eight octets are in flight when the window closes, and six probes find it closed. The next one is 60 s away.
fn probed_six_times_with_data_in_flight(data: &[u8]) -> (Connection, Seq, u64) {
    let (mut a, _) = pair(config(64, 8), 100); assert_eq!(&send_w(&mut a, 40, data).p[..], b"abcdefgh");
    let una = a.snd_una; ack_a(&mut a, 50, una, 0);
    let (rto, mut at) = (a.rto(), 0);
    for n in 1..=6 {
        at = fire_rto(&mut a); assert_eq!(&tx(&mut a, at).p[..], b"a"); ack_a(&mut a, at + 1, una, 0);
        let wait = (rto << n).min(60_000_000);
        assert_eq!((a.rto(), a.persist_interval, a.rto_deadline), (rto, wait, Some(at + wait)));
    }
    (a, una, at + 1)
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6
//= type=test
//= reason=When a zero window opens, data in flight is sent again after one RTO, however long the wait for the next probe still is. An earlier deadline stays, and so does a longer pause for ECN.
//# If this happens, the sender SHOULD NOT send new data
//# (SHLD-15), but SHOULD retransmit normally the old unacknowledged data
//# between SND.UNA and SND.UNA+SND.WND (SHLD-16).
#[test]
fn a_lost_segment_waits_one_rto_when_a_zero_window_opens() {
    let (mut a, una, now) = probed_six_times_with_data_in_flight(b"abcdefgh"); let rto = a.rto();
    ack_a(&mut a, now, una, 64);
    assert_eq!((a.persist_interval, a.loss_timer), (0, Some((LossTimer::Rto, now + rto))));
    let at = fire_rto(&mut a); assert_eq!(&tx(&mut a, at).p[..], b"a");
    ack_a(&mut a, at + 1, s_add(una, 1), 64); assert_eq!(&tx(&mut a, at + 1).p[..], b"bcdefgh");

    let (mut a, una, _) = probed_six_times_with_data_in_flight(b"abcdefgh"); let probe = a.rto_deadline.unwrap();
    ack_a(&mut a, probe - 1, una, 64); assert_eq!(a.rto_deadline, Some(probe));

    let (mut a, una, now) = probed_six_times_with_data_in_flight(b"abcdefgh");
    a.ecn_pause = Some(now + 3 * rto); ack_a(&mut a, now, una, 64); assert_eq!(a.rto_deadline, Some(now + 3 * rto));
}

//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//= reason=An octet of a probe that is acknowledged while more is in flight restarts the timer, and the interval of the probes with it. An ACK of nothing new leaves both.
//# (5.3) When an ACK is received that acknowledges new data, restart the
//# retransmission timer so that it will expire after RTO seconds
//# (for the current value of RTO).
#[test]
fn a_probe_that_is_taken_starts_the_interval_again() {
    let (mut a, una, _) = probed_six_times_with_data_in_flight(b"abcdefgh");
    let at = fire_rto(&mut a); assert_eq!(&tx(&mut a, at).p[..], b"a");
    ack_a(&mut a, at + 1, s_add(una, 1), 0); let rto = a.rto();
    assert_eq!((a.persist_interval, a.rto_deadline), (rto, Some(at + 1 + rto)));
    for n in 1..=3 {
        let at = fire_rto(&mut a); assert_eq!(&tx(&mut a, at).p[..], b"b"); ack_a(&mut a, at + 1, s_add(una, 1), 0);
        assert_eq!((a.persist_interval, a.rto_deadline), (rto << n, Some(at + (rto << n))));
    }
}

// All that was in flight is acknowledged with the window still closed, and more is queued.
#[test]
fn the_next_probe_is_one_rto_away_when_the_peer_has_taken_all() {
    for early in [false, true] {
        let (mut a, una, now) = probed_six_times_with_data_in_flight(b"abcdefghijkl"); let probe = a.rto_deadline.unwrap();
        let now = if early { probe - 1 } else { now };
        ack_a(&mut a, now, s_add(una, 8), 0); let rto = a.rto();
        let due = if early { probe } else { now + rto };
        assert_eq!((a.flight(), a.persist_interval, a.rto_deadline, a.persist_deadline), (0, rto, None, Some(due)));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.4.2
//= type=test
//# For this specification the MSL is taken to be 2 minutes.
fn time_wait_defaults_to_120_seconds_beside_a_two_minute_msl() {
    let cfg = ConnectionConfig::default(); assert_eq!((cfg.timebase.max_segment_lifetime_us, cfg.time_wait_us), (120_000_000, 120_000_000));
    let mut a = Connection::active(tuple(), config(64, 8), 100, 5).unwrap(); a.time_wait(); assert_eq!(a.time_wait_deadline, Some(120_000_005));
    for ups in [1_000_000, 1_000_000_000] {
        for tw in [1, 2, 1_000, 59_999_999, 120_000_000, 240_000_001, u64::MAX] {
            let mut a = Connection::active(tuple(), cfg_with(64, 8, |c| { c.timebase.units_per_second = ups; c.time_wait_us = tw; }), 100, 5).unwrap();
            a.time_wait(); let dl = 5u64.saturating_add(tw.saturating_mul(ups / 1_000_000));
            assert_eq!((a.time_wait_deadline, a.next_deadline()), (Some(dl), Some(dl)));
            a.timeout(dl - 1).unwrap(); assert_eq!((a.state(), a.time_wait_valid(dl - 1), a.time_wait_valid(dl)), (State::TimeWait, true, false));
            if dl < u64::MAX { a.timeout(dl).unwrap(); assert_eq!((a.state(), a.next_deadline()), (State::Closed, None)); }
        }
    }
    assert!(matches!(Connection::active(tuple(), cfg_with(64, 8, |c| c.time_wait_us = 0), 100, 0), Err(Error::InvalidArgument)));
    let (mut a, mut b) = pair(cfg_with(64, 8, |c| c.time_wait_us = 1), 100);
    a.shutdown().unwrap(); deliver(&mut a, &mut b, 40); deliver(&mut b, &mut a, 50); assert_eq!(a.state(), State::FinWait2);
    b.shutdown().unwrap(); deliver(&mut b, &mut a, 60); assert_eq!((a.state(), b.state()), (State::TimeWait, State::LastAck));
    a.timeout(60).unwrap(); assert_eq!(a.state(), State::TimeWait); deliver(&mut a, &mut b, 60);
    assert_eq!((b.state(), b.close_reason(), a.next_deadline()), (State::Closed, Some(CloseReason::Normal), Some(61)));
    a.timeout(61).unwrap(); assert_eq!(a.state(), State::Closed); no_tx(&mut a, 61);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.1
//= type=test
//# TCP endpoints MUST implement both sending and receiving the MSS Option
//# (MUST-14).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.1
//= type=test
//# TCP implementations SHOULD send an MSS Option in every SYN segment when its
//# receive MSS differs from the default 536 for IPv4 or 1220 for IPv6 (SHLD-5),
//# and MAY send it always (MAY-3).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.1
//= type=test
//# The maximum size of a segment that a TCP endpoint really sends, the
//# "effective send MSS", MUST be the smaller (MUST-16) of the send MSS
//# (that reflects the available reassembly buffer size at the remote
//# host, the EMTU_R [19]) and the largest transmission size permitted by
//# the IP layer (EMTU_S [19]):
fn mss_offers_and_asymmetric_send_limits_for_both_address_families() {
    let v6 = Tuple { local: "[2001:db8::1]:1000".parse().unwrap(), remote: "[2001:db8::2]:2000".parse().unwrap() };
    for t in [tuple(), v6] {
        let def = if t.local.is_ipv4() { 536 } else { 1220 };
        for (lm, pm) in [(def, 300), (300, def), (1460, 1460)] {
            let mut a = Connection::active(t, config(8192, lm), 100, 0).unwrap();
            let raw = packet(&mut a, 0); let syn = wire::parse(ip(t), &raw).unwrap(); assert_eq!(syn.options.mss, Some(lm));
            let mut b = Connection::passive(reverse(t), config(8192, pm), 900, 10, &syn).unwrap();
            assert_eq!(del_p(&mut b, &mut a, 20).o.mss, Some(pm)); deliver(&mut a, &mut b, 30);
            let eff = usize::from(lm.min(pm).min(if t.local.is_ipv4() { u16::MAX } else { 1220 })); assert_eq!((a.mss, b.mss), (eff, eff));
            for s in [&mut a, &mut b] { let d = send_w(s, 40, &vec![42; 4096]); assert_eq!((d.len(), d.o.mss), (eff, None)); }
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.4
//= type=test
//# and they MUST default to off (MUST-25).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.4
//= type=test
//# Keep-alive packets MUST only be sent when no sent data is outstanding, and
//# no data or acknowledgment packets have been received for the connection
//# within an interval (MUST-26).
fn keepalive_defaults_off_and_is_suppressed_by_outstanding_data() {
    assert_eq!(ConnectionConfig::default().keepalive, None);
    let (mut a, _) = pair(config(64, 8), 100); a.timeout(7_200_000_100).unwrap();
    assert_eq!((a.keepalive_deadline, a.keepalive_pending), (None, false)); no_tx(&mut a, 7_200_000_100);
    let (mut a, _) = pair(config(64, 8), 100);
    a.set_keepalive(Some(KeepaliveConfig { idle_us: 100, interval_us: 50, probes: 2, send_garbage: false })).unwrap();
    a.timeout(a.keepalive_deadline.unwrap()).unwrap(); assert!(a.keepalive_pending);
    a.write(b"data").unwrap(); assert!(!a.keepalive_pending); packet(&mut a, 130);
    assert_eq!((a.flight(), a.keepalive_deadline), (4, None)); a.timeout(230).unwrap(); no_tx(&mut a, 230);
    ack_nxt(&mut a, 240, 64); assert_eq!(a.keepalive_deadline, Some(340));
    a.timeout(339).unwrap(); no_tx(&mut a, 339); a.timeout(340).unwrap();
    let p = tx(&mut a, 340); assert_eq!((p.seq(), p.p.is_empty()), (s_u(a.snd_nxt, u32::MAX), true));
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.6
//= type=test
//# If the local TCP connection is closed by the remote side due to a FIN or RST
//# received from the remote side, then the local application MUST be informed
//# whether it closed normally or was aborted (MUST-12).

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.6
//= type=test
//# The TCP implementation will signal a
//# user, even if no RECEIVEs are outstanding, that the remote peer has
//# closed, so the user can terminate their side gracefully.
#[test]
fn remote_fin_and_reset_have_distinct_close_notifications() {
    let (mut a, mut b) = pair(config(64, 8), 100); b.shutdown().unwrap(); deliver(&mut b, &mut a, 40);
    let ev = a.take_events(); assert_eq!((ev.half_closed, ev.closed, a.read(&mut [0; 1])), (true, None, Ok(0)));
    a.shutdown().unwrap(); deliver(&mut a, &mut b, 50); deliver(&mut b, &mut a, 60);
    assert_eq!((a.take_events().closed, a.close_reason()), (Some(CloseReason::Normal), Some(CloseReason::Normal)));
    let (mut a, _) = pair(config(64, 8), 100); let ak = a.snd_nxt; ack_f(&mut a, 40, ak, RST, 64);
    let ev = a.take_events(); assert_eq!((ev.half_closed, ev.closed, a.close_reason(), a.read(&mut [0; 1])), (false, Some(CloseReason::Reset), Some(CloseReason::Reset), Err(Error::InvalidState)));
}
#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6
//= type=test
//# However, a sending TCP peer MUST
//# be robust against window shrinking, which may cause the "usable
//# window" (see Section 3.8.6.2.1) to become negative (MUST-34).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6
//= type=test
//# If this happens, the sender SHOULD NOT send new data (SHLD-15), but
//# SHOULD retransmit normally the old unacknowledged data between
//# SND.UNA and SND.UNA+SND.WND (SHLD-16).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6
//= type=test
//# but SHOULD NOT
//# time out the connection if data beyond the right window edge is not
//# acknowledged (SHLD-17).
// Scope: Shrinking windows retain payload; original validity and retry coverage implement scaled first/sub-scale permission with conservative overflow fallback and separate persist.
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.4
//= type=test
//= reason=Shrinking windows retain payload; capacity-backed original validity and retry coverage implement scaled first/sub-scale retry permission with conservative overflow fallback and separate persist behavior.
//# Implementations MUST ensure that they handle a shrinking
//# window, as specified in Section 4.2.2.16 of [RFC1122].
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.4
//= type=test
//= reason=Fresh-data branch saturates latest-window credit after flight subtraction; no new data after shrinking below flight; retransmit policy never sends unsent tail.
//# 3)  The initial transmission MUST be within the window announced by
//# the most recent <ACK>.
// Scope: Capacity-backed original identity and per-coverage successful retries implement first/sub-scale permission; normal retries share pure planning and post-encode commit, with persist separate.
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.4
//= type=test
//= reason=Capacity-backed original identity and per-coverage successful retries implement first/sub-scale permission; all normal retry paths share pure planning and post-encode commit, while zero-window persist is separate.
//# 4)  On first retransmission, or if the sequence number is out of
//# window by less than 2^Rcv.Wind.Shift, then do normal
//# retransmission(s) without regard to the receiver window as long
//# as the original segment was in window when it was sent.
fn nonzero_shrink_below_flight_retains_bytes_retransmits_inside_and_reopens() {
    for iss in [100, u32::MAX - 4] {
        let (mut a, _) = pair(cfg_with(64, 8, |c| c.user_timeout_us = 5_000_000), iss);
        a.scaling = false; send_w(&mut a, 40, b"abcdefghijkl");
        let (una, high) = (a.snd_una, a.snd_nxt); ack_a(&mut a, 50, una, 3);
        assert_eq!((a.flight(), a.send.len()), (8, 12)); no_tx(&mut a, 60);
        let w = fire_rto(&mut a); small_noop(&mut a, w + 1, 22, |a| (a.snd_nxt, a.rto_deadline, a.now, a.retx_pending));
        let s = tx(&mut a, w + 1); assert_eq!((s.seq(), &s.p[..], a.snd_nxt), (una.0, &b"abc"[..], high));
        for now in [4_000_000, 8_000_080, 12_000_000, 16_000_240] {
            ack_a(&mut a, now, una, 3); assert_eq!(a.user_deadline(), None); a.timeout(now).unwrap(); assert_eq!(a.state(), State::Established);
            if a.retx_pending && now != 16_000_240 { assert_eq!(&tx(&mut a, now).p[..], b"abc"); }
            assert_eq!((a.snd_nxt, a.send.len()), (high, 12));
        }
        ack_a(&mut a, 16_000_241, una, 64);
        assert_eq!((a.user_deadline(), &tx(&mut a, 16_000_241).p[..], a.snd_nxt), (Some(21_000_241), &b"abc"[..], high));
        ack_a(&mut a, 16_000_242, high, 64); assert_eq!((a.acknowledged(), &tx(&mut a, 16_000_243).p[..]), (8, &b"ijkl"[..]));
        ack_nxt(&mut a, 16_000_244, 64); assert_eq!((a.acknowledged(), a.send.len()), (12, 0));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6
//= type=test
//# but SHOULD NOT
//# time out the connection if data beyond the right window edge is not
//# acknowledged (SHLD-17).
fn shrink_liveness_rejects_stale_feedback_and_keeps_ordinary_boundary_timeout() {
    for iss in [100, u32::MAX - 4] {
        for w in [1, 7, 8, 9] {
            let (mut a, _) = pair(cfg_with(64, 8, |c| c.user_timeout_us = 5_000_000), iss);
            send_w(&mut a, 40, b"abcdefgh");
            let (seq, una) = (s_add(a.receive.next(), 1), a.snd_una);
            inject(&mut a, 50, seq, una, ACK, w, b""); let base = a.user_deadline();
            inject(&mut a, 100, seq, una, ACK, w, b"");
            if w < 8 { assert_eq!(a.user_deadline(), None); let t = fire_rto(&mut a); packet(&mut a, t); assert_eq!(a.user_deadline(), Some(t + 5_000_000)); }
            else { assert_eq!(a.user_deadline(), base); }
            let (dl, fb) = (a.user_deadline().unwrap(), a.now + 1);
            for (s, k, f) in [(seq, s_add(una, u32::MAX), ACK), (a.receive.next(), una, ACK), (seq, s_add(a.snd_nxt, 1), ACK), (seq, una, RST | ACK), (seq, una, SYN | ACK)] {
                inject(&mut a, fb, s, k, f, 64, b""); assert_eq!((a.user_deadline(), a.snd_wnd), (Some(dl), w as u32));
            }
            a.timeout(dl - 1).unwrap(); assert_eq!(a.state(), State::Established);
            a.timeout(dl).unwrap(); assert_eq!(a.close_reason(), Some(CloseReason::TimedOut));
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.1
//= type=test
//# The maximum size of a segment that a TCP endpoint really sends, the
//# "effective send MSS", MUST be the smaller (MUST-16) of the send MSS
//# (that reflects the available reassembly buffer size at the remote
//# host, the EMTU_R [19]) and the largest transmission size permitted by
//# the IP layer (EMTU_S [19]):
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.1
//= type=test
//# where MMS_R is the maximum size for a transport-layer message that
//# can be received (and reassembled at the IP layer) (MUST-67).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.3
//= type=test
//# As a result, when the effective MTU of an interface varies packet-to-
//# packet, TCP implementations SHOULD use the smallest effective MTU of
//# the interface to calculate the value to advertise in the MSS Option
//# (SHLD-6).
fn ip_limits_bound_receive_offer_send_payload_options_and_allocations() {
    let v6 = Tuple { local: "[2001:db8::1]:1000".parse().unwrap(), remote: "[2001:db8::2]:2000".parse().unwrap() };
    for t in [tuple(), v6] {
        let fl = if t.local.is_ipv4() { 65515 } else { 65535 };
        for (cfg_m, rx, tx_l, pm) in [(64, 25, 40, 64), (64, 100, 40, 9), (64, 21, 28, 64), (8, 100, 100, 64), (fl - 20, u16::MAX, u16::MAX, fl - 20)] {
            let mut a = Connection::active(t, cfg_with(131072, cfg_m, |c| { c.receive_ip_payload_limit = rx; c.send_ip_payload_limit = tx_l; }), 100, 0).unwrap();
            assert_eq!(a.config.mss, cfg_m); small_noop(&mut a, 1, 27, |a| (a.snd_nxt, a.now, a.next_deadline(), a.syn_pending));
            let raw = packet(&mut a, 1); assert!(raw.len() == 28 && raw.len() <= tx_l as usize);
            let syn = wire::parse(ip(t), &raw).unwrap(); assert!(syn.options.mss == Some(cfg_m.min(rx.min(fl) - 20)) && syn.options.window_scale.is_some());
            let mut b = Connection::passive(reverse(t), config(131072, pm), 900, 10, &syn).unwrap();
            deliver(&mut b, &mut a, 20); assert_eq!(deliver(&mut a, &mut b, 30).len(), 20);
            let sl = tx_l.min(if t.local.is_ipv4() { fl } else { 1240 }); let eff = cfg_m.min(pm).min(sl - 20) as usize;
            assert_eq!(a.mss, eff); a.write(&vec![42; eff + 1]).unwrap();
            small_noop(&mut a, 40, 19 + eff, |a| (a.snd_nxt, a.now, a.next_deadline()));
            let d = tx(&mut a, 40); assert!(d.raw.len() == 20 + eff && d.raw.len() <= sl as usize && d.len() == eff);
            a.lower_mss(1).unwrap(); assert_eq!(packet(&mut a, 50).len(), 21); a.abort(); assert_eq!(packet(&mut a, 60).len(), 20);
        }
        for (rx, tx_l) in [(0, 100), (20, 100), (100, 0), (100, 20), (100, 21), (100, 27)] {
            assert!(matches!(Connection::active(t, cfg_with(64, 8, |c| { c.receive_ip_payload_limit = rx; c.send_ip_payload_limit = tx_l; }), 100, 0), Err(Error::InvalidArgument)));
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# o  RFC 5961 [9], Section 5 describes a potential blind data
//# injection attack, and mitigation that implementations MAY
//# choose to include (MAY-12).

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# TCP stacks that implement RFC
//# 5961 MUST add an input check that the ACK value is
//# acceptable only if it is in the range of ((SND.UNA -
//# MAX.SND.WND) =< SEG.ACK =< SND.NXT).

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# All incoming segments
//# whose ACK value doesn't satisfy the above condition MUST be
//# discarded and an ACK sent back.

//= https://www.rfc-editor.org/rfc/rfc5961#section-1.1
//= type=test
//= reason=All three defenses are selected for ordinary endpoint operation; RST/SYN/ACK assertion matrices establish the operative behavior, not cryptographic/on-path protection or administrator threat assessment.
//# The mitigations suggested in this document
//# SHOULD be implemented in devices that regularly need to maintain TCP
//# connections of the kind most vulnerable to the attacks described in
//# this document.
// Actor/condition: TCP endpoint; selected blind-attack mitigation.

//= https://www.rfc-editor.org/rfc/rfc5961#section-1.1
//= type=test
//= reason=All three defenses are selected for ordinary endpoint operation; RST/SYN/ACK assertion matrices establish the operative behavior, not cryptographic/on-path protection or administrator threat assessment.
//# These mitigations
//# MAY be implemented in other cases.
// Actor/condition: TCP endpoint; selected blind-attack mitigation.

//= https://www.rfc-editor.org/rfc/rfc5961#section-5.2
//= type=test
//= reason=Selected DATA/FIN mitigation: inclusive serial ACK bounds, adjacent rejection, challenge fields and no receive/URG/FIN/window/send/timer effects are asserted. RST/SYN state validation remains prior to ordinary ACK/data handling.
//# All TCP stacks MAY implement the following mitigation.
// Actor/condition: TCP endpoint; ACK-bearing segments after state/control validation.

//= https://www.rfc-editor.org/rfc/rfc5961#section-5.2
//= type=test
//= reason=Selected DATA/FIN mitigation: inclusive serial ACK bounds, adjacent rejection, challenge fields and no receive/URG/FIN/window/send/timer effects are asserted. RST/SYN state validation remains prior to ordinary ACK/data handling.
//# TCP stacks
//# that implement this mitigation MUST add an additional input check to
//# any incoming segment.
// Actor/condition: TCP endpoint; ACK-bearing segments after state/control validation.

//= https://www.rfc-editor.org/rfc/rfc5961#section-5.2
//= type=test
//= reason=Selected DATA/FIN mitigation: inclusive serial ACK bounds, adjacent rejection, challenge fields and no receive/URG/FIN/window/send/timer effects are asserted. RST/SYN state validation remains prior to ordinary ACK/data handling.
//# All incoming segments whose ACK value doesn't satisfy the
//# above condition MUST be discarded and an ACK sent back.
// Actor/condition: TCP endpoint; ACK-bearing segments after state/control validation.

//= https://www.rfc-editor.org/rfc/rfc5961#section-5.2
//= type=test
//= reason=Inclusive lower/upper bounds, adjacent invalid values and modular wrap are explicitly asserted.
//# The ACK value is considered acceptable only if it is in the range of ((SND.UNA - MAX.SND.WND) <= SEG.ACK <= SND.NXT).
// Actor/condition: TCP endpoint; selected ACK bound mitigation.

//= https://www.rfc-editor.org/rfc/rfc5961#section-5.2
//= type=test
//= reason=Injects ACK|URG|FIN across inclusive and adjacent out-of-range ACK boundaries, asserting CloseWait only for in-range ACKs and Established for out-of-range spoofed FINs.
//# This mitigation also helps in improving robustness on accepting
//# spoofed FIN segments (FIN attacks).  Among other things, this
//# mitigation requires that the attacker also needs to get the
//# acknowledgment number to fall in the range mentioned above in order
//# to successfully spoof a FIN segment leading to the closure of the
//# connection.  Thus, this mitigation greatly improves the robustness to
//# spoofed FIN segments.
#[test]
fn rfc5961_ack_bounds_are_inclusive_and_reject_all_incoming_side_effects() {
    for iss in [100, u32::MAX - 4] {
        for bnd in 0..4 {
            let (mut a, _) = pair(config(64, 8), iss);
            // Advance SND.UNA past ISS + 1 + MAX.SND.WND so draft-ietf-tcpm-tcp-ghost-acks
            // transitions NO.ISS.CHECK to true and classic RFC 5961 §5.2 lower bound applies.
            let mut t = 35u64;
            while a.snd_una.distance_from(s_add(Seq(iss), 1)) < a.max_snd_wnd {
                send_w(&mut a, t, b"12345678");
                let high = a.snd_nxt;
                ack_a(&mut a, t + 1, high, 64);
                t += 2;
            }
            a.take_events();
            send_w(&mut a, t + 10, b"retained");
            let (old, high, nx) = (s_add(a.snd_una, 0u32.wrapping_sub(a.max_snd_wnd)), a.snd_nxt, a.receive.next());
            let ak = [old, high, s_add(old, u32::MAX), s_add(high, 1)][bnd];
            let bef = (a.snd_una, a.snd_wnd, a.wl1, a.wl2, a.progress_at, a.last_received, a.rto_deadline);
            inject(&mut a, t + 20, s_add(nx, 1), ak, ACK | URG | FIN, 1, b"bad");
            if bnd < 2 {
                assert_eq!((a.urgent_remaining(), a.send.len()), (1, if bnd == 0 { 8 } else { 0 }));
                inject(&mut a, t + 30, nx, high, ACK, 64, b"x"); read_eq(&mut a, b"x"); assert_eq!(a.urgent_remaining(), 0); read_eq(&mut a, b"bad"); assert_eq!(a.state(), State::CloseWait);
            } else {
                assert_eq!(((a.snd_una, a.snd_wnd, a.wl1, a.wl2, a.progress_at, a.last_received, a.rto_deadline), (a.urgent_remaining(), a.send.len(), a.receive.next(), a.state(), a.events_pending())), (bef, (0, 8, nx, State::Established, false)));
                let r = tx(&mut a, t + 20); assert_eq!((r.flags(), r.seq(), r.ack()), (ACK, high.0, nx.0));
                inject(&mut a, t + 30, nx, high, ACK, 64, b"x"); assert_eq!((a.read(&mut [0; 8]), a.state()), (Ok(1), State::Established));
            }
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# 2)  If the RST bit is set and the sequence number exactly
//# matches the next expected sequence number (RCV.NXT), then
//# TCP endpoints MUST reset the connection in the manner
//# prescribed below according to the connection state.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# RFC 5961 recommends that in
//# these synchronized states, if the SYN bit is set,
//# irrespective of the sequence number, TCP endpoints MUST send
//# a "challenge ACK" to the remote peer:
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# o  After sending the acknowledgment, TCP implementations MUST
//# drop the unacceptable segment and stop processing further.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//= reason=Exact-sequence inbound reset terminates, cancels all protocol output/deadlines, reports Reset and frees the send queue; received data and the terminal handle go at explicit release.
//# If the RST bit is set, then any outstanding RECEIVEs and SEND should receive "reset"
//# responses. All segment queues should be flushed. Users should also receive an
//# unsolicited general "connection reset" signal. Enter the CLOSED state, delete the TCB,
//# and return.
//= https://www.rfc-editor.org/rfc/rfc5961#section-1.1
//= type=test
//= reason=All three defenses are selected for ordinary endpoint operation; RST/SYN/ACK assertion matrices establish the operative behavior, not cryptographic/on-path protection or administrator threat assessment.
//# The mitigations suggested in this document
//# SHOULD be implemented in devices that regularly need to maintain TCP
//# connections of the kind most vulnerable to the attacks described in
//# this document.
// Actor/condition: TCP endpoint; selected blind-attack mitigation.
//= https://www.rfc-editor.org/rfc/rfc5961#section-1.1
//= type=test
//= reason=All three defenses are selected for ordinary endpoint operation; RST/SYN/ACK assertion matrices establish the operative behavior, not cryptographic/on-path protection or administrator threat assessment.
//# These mitigations
//# MAY be implemented in other cases.
// Actor/condition: TCP endpoint; selected blind-attack mitigation.
//= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
//= type=test
//= reason=Selected RST/SYN defenses: existing state/sequence matrix asserts exact reset termination, outside reset silence, nonexact in-window challenge and SYN challenge fields/drop. Matrix exercises sequence wrap and rejects appended text/URG/FIN/ACK effects.
//# Instead, implementations SHOULD implement the following steps in
//# place of those specified in [RFC0793] (as listed above).
// Actor/condition: TCP endpoint; selected blind-attack mitigation.
//= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
//= type=test
//= reason=Selected RST/SYN defenses: existing state/sequence matrix asserts exact reset termination, outside reset silence, nonexact in-window challenge and SYN challenge fields/drop. Matrix exercises sequence wrap and rejects appended text/URG/FIN/ACK effects.
//# 2) If the RST bit is set and the sequence number exactly matches the
//# next expected sequence number (RCV.NXT), then TCP MUST reset the
//# connection.
// Actor/condition: TCP endpoint; selected blind-attack mitigation.
//= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
//= type=test
//= reason=Selected RST/SYN defenses: existing state/sequence matrix asserts exact reset termination, outside reset silence, nonexact in-window challenge and SYN challenge fields/drop. Matrix exercises sequence wrap and rejects appended text/URG/FIN/ACK effects.
//# 3) If the RST bit is set and the sequence number does not exactly
//# match the next expected sequence value, yet is within the current
//# receive window (RCV.NXT < SEG.SEQ < RCV.NXT+RCV.WND), TCP MUST
//# send an acknowledgment (challenge ACK):
// Actor/condition: TCP endpoint; selected blind-attack mitigation.
//= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
//= type=test
//= reason=Selected RST/SYN defenses: existing state/sequence matrix asserts exact reset termination, outside reset silence, nonexact in-window challenge and SYN challenge fields/drop. Matrix exercises sequence wrap and rejects appended text/URG/FIN/ACK effects.
//# After sending the challenge ACK, TCP MUST drop the unacceptable
//# segment and stop processing the incoming packet further.
// Actor/condition: TCP endpoint; selected blind-attack mitigation.
//= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
//= type=test
//= reason=Selected RST/SYN defenses: existing state/sequence matrix asserts exact reset termination, outside reset silence, nonexact in-window challenge and SYN challenge fields/drop. Matrix exercises sequence wrap and rejects appended text/URG/FIN/ACK effects.
//# In all other cases, where
//# the SEQ-field does not match and is outside the window, the receiver
//# MUST silently discard the segment.
// Actor/condition: TCP endpoint; selected blind-attack mitigation.
//= https://www.rfc-editor.org/rfc/rfc5961#section-4.2
//= type=test
//= reason=Selected RFC5961 mitigation challenges and drops synchronized non-handshake SYN regardless of TS presence/sequence, under the existing bounded challenge budget. Narrow RFC7323 missing-TS SHOULD departure accepts no data/ACK/metadata/TS updates; valid/stale TS still traverse PAWS and RST remains exempt. Precedence/output rollback matrix covers all three TS cases.
//# Instead, the handling of the SYN in the synchronized state SHOULD be
//# performed as follows:
// Actor/condition: TCP endpoint; selected blind-attack mitigation.
//= https://www.rfc-editor.org/rfc/rfc5961#section-4.2
//= type=test
//= reason=Selected RFC5961 mitigation challenges and drops synchronized non-handshake SYN regardless of TS presence/sequence, under the existing bounded challenge budget. Narrow RFC7323 missing-TS SHOULD departure accepts no data/ACK/metadata/TS updates; valid/stale TS still traverse PAWS and RST remains exempt. Precedence/output rollback matrix covers all three TS cases.
//# 1) If the SYN bit is set, irrespective of the sequence number, TCP
//# MUST send an ACK (also referred to as challenge ACK) to the remote
//# peer:
// Actor/condition: TCP endpoint; selected blind-attack mitigation.
//= https://www.rfc-editor.org/rfc/rfc5961#section-4.2
//= type=test
//= reason=Selected RFC5961 mitigation challenges and drops synchronized non-handshake SYN regardless of TS presence/sequence, under the existing bounded challenge budget. Narrow RFC7323 missing-TS SHOULD departure accepts no data/ACK/metadata/TS updates; valid/stale TS still traverse PAWS and RST remains exempt. Precedence/output rollback matrix covers all three TS cases.
//# After sending the acknowledgment, TCP MUST drop the unacceptable
//# segment and stop processing further.
// Actor/condition: TCP endpoint; selected blind-attack mitigation.
//= https://www.rfc-editor.org/rfc/rfc5961#section-4.2
//= type=test
//= reason=Selected RST/SYN defenses: existing state/sequence matrix asserts exact reset termination, outside reset silence, nonexact in-window challenge and SYN challenge fields/drop. Matrix exercises sequence wrap and rejects appended text/URG/FIN/ACK effects.
//# Upon receipt of a valid RST, the local TCP
//# endpoint MUST terminate its connection.
// Actor/condition: TCP endpoint; selected blind-attack mitigation.
//= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
//= type=test
//= reason=This is the operative replacement list, not the preceding historical RFC793 rule. State matrix asserts outside-window RST does not schedule ACK or mutate state; verified erratum 4845 corrects only the historical list inequality.
//# 1) If the RST bit is set and the sequence number is outside the current receive window, silently drop the segment.
// Actor/condition: TCP endpoint; replacement RST mitigation, outside window.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# 1)  If the RST bit is set and the sequence number is outside
//#     the current receive window, silently drop the segment.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# If the RST bit is set, then enter the CLOSED state, delete
//# the TCB, and return.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.5
//= type=test
//# If the TCP peer is in one of the synchronized states (ESTABLISHED,
//# FIN-WAIT-1, FIN-WAIT-2, CLOSE-WAIT, CLOSING, LAST-ACK, TIME-WAIT), it
//# aborts the connection and informs its user.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.5.3
//= type=test
//# In all states except SYN-SENT, all reset (RST) segments are validated
//# by checking their SEQ fields.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.5.3
//= type=test
//# If the
//# receiver was in any other state, it aborts the connection and advises
//# the user and goes to the CLOSED state.

//= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
//= type=test
//= reason=State matrix across all 8 non-SYN-SENT states verifies exact RCV.NXT RST aborts and non-exact in-window RST generates a challenge ACK (with TIME-WAIT zero acceptability window).
//# In all states except SYN-SENT, all reset (RST) segments are validated
//# by checking their SEQ-fields [sequence numbers].  A reset is valid if
//# its sequence number exactly matches the next expected sequence
//# number.  If the RST arrives and its sequence number field does NOT
//# match the next expected sequence number but is within the window,
//# then the receiver should generate an ACK.
#[test]
fn rfc5961_reset_and_syn_state_matrix_drops_text_urgent_fin_and_ack() {
    for st in [State::SynReceived, State::Established, State::FinWait1, State::FinWait2, State::CloseWait, State::Closing, State::LastAck, State::TimeWait] {
        for ctl in [RST, SYN] {
            for off in [0, 1, 64, u32::MAX] {
                let (mut a, _) = pair(config(64, 8), u32::MAX - 4); send_w(&mut a, 40, b"retained");
                // Only a normal close leads to TIME-WAIT, and a reset there leaves it at that.
                let reason = if st == State::TimeWait { a.terminal(CloseReason::Normal); CloseReason::Normal } else { CloseReason::Reset };
                (a.state, a.receive, a.advertised_edge) = (st, RxQueue::new(Seq(u32::MAX)), Seq(63));
                let (nx, high, bef) = (a.receive.next(), a.snd_nxt, (a.snd_una, a.snd_wnd, a.wl1, a.wl2, a.progress_at, a.last_received));
                inject(&mut a, 50, s_add(nx, off), high, ctl | ACK | URG | FIN, 0, b"bad");
                if ctl == RST && off == 0 { assert_eq!((a.state(), a.close_reason(), a.next_deadline()), (State::Closed, Some(reason), None)); }
                else {
                    assert_eq!((a.state(), (a.snd_una, a.snd_wnd, a.wl1, a.wl2, a.progress_at, a.last_received), a.ack_pending || a.challenge_ack_pending), (st, bef, ctl == SYN || off == 1 && st != State::TimeWait));
                    if a.ack_pending || a.challenge_ack_pending { let r = tx(&mut a, 50); assert_eq!((r.flags(), r.seq(), r.ack()), (ACK, high.0, nx.0)); }
                }
                assert_eq!((a.receive.next(), a.receive.readable(), a.receive.eof(), a.rcv_up, a.send.len()), (nx, 0, false, None, 8));
            }
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
//= type=test
//= reason=Packet assertions cover real pending RTO/TLP/persist, new/urgent data, FIN and failed output; sender work and deadlines are unchanged and the next poll emits preserved work.
//# <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>
//= https://www.rfc-editor.org/rfc/rfc5961#section-4.2
//= type=test
//= reason=Packet assertions cover real pending RTO/TLP/persist, new/urgent data, FIN and failed output; sender work and deadlines are unchanged and the next poll emits preserved work.
//# <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>
#[test]
fn rfc5961_challenge_preempts_sender_work_transactionally() {
    for ctl in [RST, SYN] {
        for work in ["rto", "tlp", "persist", "new"] {
            let (mut a, _) = if work == "tlp" { tlp_baseline_pair(u32::MAX - 500) } else { pair(config(4096, 1000), u32::MAX - 500) };
            a.set_nagle(false); let mut now = 100_001;
            if work != "new" {
                send_w(&mut a, now, &[7; 1000]); if work == "persist" { ack_una(&mut a, now, 0); }
                now = match work { "tlp" => fire_pto(&mut a), "persist" => fire_loss(&mut a), _ => fire_rto(&mut a) };
            }
            assert_eq!((a.retx_pending, a.tlp_pending, a.probe_pending), (work == "rto", work == "tlp", work == "persist"));
            a.write_urgent(b"tail").unwrap(); a.shutdown().unwrap();
            let (high, nx) = (a.snd_nxt, a.receive.next());
            let snap = |c: &Connection| ([c.rto_deadline, c.tlp_deadline, c.rack.deadline, c.persist_deadline, c.sws_deadline, c.keepalive_deadline, c.time_wait_deadline, c.ecn_pause], (c.snd_una, c.snd_nxt, c.sample, c.last_sent, c.send.len(), c.retx_pending, c.tlp_pending, c.probe_pending, c.limited_pending, c.persist_interval, c.fin_sequence, c.retransmit_burst));
            let bef = snap(&a);
            inject(&mut a, now, s_add(nx, 1), high, ctl | ACK | FIN | URG, 0, b"bad");
            assert_eq!((a.challenge_ack_pending, a.accepted_metadata, a.receive.next()), (true, false, nx));
            small_tx(&mut a, now + 1, 19); assert_eq!((a.challenge_ack_pending, a.now, a.challenge_ack_sent, snap(&a)), (true, now, 0, bef));
            let p = tx(&mut a, now + 2);
            assert_eq!((p.flags(), p.seq(), p.ack(), p.h.urgent_pointer, p.p.is_empty(), a.last_output_ecn, a.challenge_ack_pending, a.challenge_ack_sent, snap(&a)), (ACK, high.0, nx.0, 0, true, 0, false, 1, bef));
            let p2 = tx(&mut a, now + 3); assert!(!p2.p.is_empty() && p2.p[0] == if work == "new" || work == "tlp" { b't' } else { 7 });
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
//= type=test
//= reason=Real passive and simultaneous-open SYN-RECEIVED RST challenges preempt pending initial/retransmitted SYN-ACK without consuming handshake work or changing timers; failed encode retries are pure ACKs.
//# <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>
fn rfc5961_rst_challenge_preserves_pending_handshake_output() {
    for (sim, sent) in [(false, false), (false, true), (true, false), (true, true)] {
        let (mut a, _) = opening_for_close(config(64, 8), 100, sim);
        if sent { packet(&mut a, 20); fire_rto(&mut a); }
        assert!(a.syn_pending);
        let (now, nx, high, bef) = (a.now, a.receive.next(), a.snd_nxt, (a.syn_pending, a.rto_deadline, a.next_deadline(), a.sample));
        inject(&mut a, now, s_add(nx, 1), high, RST, 0, b"bad"); assert!(a.challenge_ack_pending); small_tx(&mut a, now, 19);
        let p = tx(&mut a, now); assert_eq!((p.flags(), p.seq(), p.ack(), p.p.is_empty(), (a.syn_pending, a.rto_deadline, a.next_deadline(), a.sample)), (ACK, high.0, nx.0, true, bef));
        let p2 = tx(&mut a, now); assert_eq!((p2.flags() & (SYN | ACK | FIN | RST), p2.seq()), (SYN | ACK, a.iss.0));
    }
    for ctl in [SYN, RST] {
        for ts in [None, Some((0, u32::MAX)), Some((500, u32::MAX))] {
            for off in [1, 1 << 30] {
                let (mut a, _) = pair(ConnectionConfig { timestamps: true, ..config(64, 8) }, 100);
                (a.ts_recent, a.ts_latest, a.ecn_echo, a.ecn_cwr_pending) = (100, 100, true, true); a.write(b"queued").unwrap();
                let (nx, high, bef) = (a.receive.next(), a.snd_nxt, (a.ts_recent, a.ts_latest, a.ts_recent_at, a.last_received, a.snd_wnd, a.rcv_up));
                let seg = Segment { header: Header { source_port: 2000, destination_port: 1000, sequence: s_u(nx, off), acknowledgment: high.0, flags: ctl | ACK | FIN | URG | CWR, ae: false, window: 0, urgent_pointer: 9 }, options: wire::Options { timestamps: ts, ..wire::Options::default() }, raw_options: &[], payload: b"rejected" };
                a.input_with_traffic_class(1000, 3, &seg).unwrap();
                let exp = ctl == SYN || (ctl == RST && off == 1);
                assert_eq!(((a.ts_recent, a.ts_latest, a.ts_recent_at, a.last_received, a.snd_wnd, a.rcv_up), a.accepted_metadata, a.receive.next(), a.challenge_ack_pending), (bef, false, nx, exp));
                if exp {
                    small_noop(&mut a, 1001, 31, |a| (a.challenge_ack_pending, a.challenge_ack_sent, a.last_timestamp_sent_at, a.now));
                    let p = tx(&mut a, 1001);
                    assert_eq!((p.flags(), p.seq(), p.ack(), p.o.timestamps, p.p.is_empty(), a.last_output_ecn, a.ecn_cwr_pending), (ACK | ECE, high.0, nx.0, Some((1, 100)), true, 0, true));
                }
            }
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5961#section-7
//= type=test
//= reason=Asserts nonzero validation, emission cap, coalescing/failed-output accounting, exact interval reset, independent connections and unthrottled normal ACKs.
//# 2) The values for both the time and number of ACKs SHOULD be tunable
//# by the system administrator to accommodate different perceived
//# levels of threat and/or system resources.
//= https://www.rfc-editor.org/rfc/rfc5961#section-7
//= type=test
//= reason=Asserts nonzero validation, emission cap, coalescing/failed-output accounting, exact interval reset, independent connections and unthrottled normal ACKs.
//# An implementation SHOULD include an ACK throttling mechanism to be
//# conservative.
//= https://www.rfc-editor.org/rfc/rfc5961#section-7
//= type=test
//= reason=Asserts nonzero validation, emission cap, coalescing/failed-output accounting, exact interval reset, independent connections and unthrottled normal ACKs.
//# The time limit SHOULD be tunable to help timeout brute force attacks
//# faster than a potential legitimate flood of RSTs.
//= https://www.rfc-editor.org/rfc/rfc5961#section-7
//= type=test
//= reason=Asserts nonzero validation, emission cap, coalescing/failed-output accounting, exact interval reset, independent connections and unthrottled normal ACKs.
//# 1) The system administrator can configure the number of challenge ACKs that can be sent out in a given interval. For example, in any 5 second window, no more than 10 challenge ACKs should be sent.
fn rfc5961_challenge_budget_reset_isolation_and_validation() {
    let cfg = ConnectionConfig { challenge_ack_limit: 2, challenge_ack_interval_us: 100, ..config(64, 8) };
    let (mut a, mut b) = pair(cfg.clone(), 100); let (nx, high) = (a.receive.next(), a.snd_nxt);
    for now in [40, 41] {
        for _ in 0..10 { inject(&mut a, now, s_add(nx, 1), high, RST, 0, b""); }
        assert!(a.challenge_ack_pending); small_tx(&mut a, now, 19); packet(&mut a, now); assert_eq!(a.challenge_ack_sent, (now - 39) as u32);
    }
    for now in [42, 139] { inject(&mut a, now, s_add(nx, 1), high, RST, 0, b""); assert!(!a.challenge_ack_pending); no_tx(&mut a, now); }
    let (bn, bh) = (b.receive.next(), b.snd_nxt); inject(&mut b, 139, s_add(bn, 1), bh, RST, 0, b""); packet(&mut b, 139); assert_eq!(b.challenge_ack_sent, 1);
    inject(&mut a, 140, s_add(nx, 1), high, RST, 0, b""); packet(&mut a, 140); assert_eq!(a.challenge_ack_sent, 1);
    a.immediate_ack(); packet(&mut a, 141); assert_eq!(a.challenge_ack_sent, 1);
    inject(&mut a, 142, nx, high, RST, 0, b""); assert_eq!((a.state(), a.challenge_ack_pending), (State::Closed, false));
    for c in [ConnectionConfig { challenge_ack_limit: 0, ..cfg.clone() }, ConnectionConfig { challenge_ack_interval_us: 0, ..cfg }] { assert!(matches!(Connection::active(tuple(), c, 100, 0), Err(Error::InvalidArgument))); }
}

//= https://www.rfc-editor.org/rfc/rfc5961#section-5.2
//= type=test
//= reason=Negotiated scale, growth/shrink/zero updates, historical maximum >65535 and modular inclusive ACK lower bound are asserted.
//# A new state variable MAX.SND.WND is defined as the largest window that the local sender has ever received from its peer. This window may be scaled to a value larger than 65,535 bytes ([RFC1323]).

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# The new state variable
//# MAX.SND.WND is defined as the largest window that the local
//# sender has ever received from its peer (subject to window
//# scaling) or may be hard-coded to a maximum permissible
//# window value.
#[test]
fn rfc5961_max_sender_window_scaled_history() {
    let (mut a, _) = pair(config(262144, 1000), u32::MAX - 4);
    assert!(a.scaling && a.peer_scale > 0 && (a.snd_wnd, a.max_snd_wnd) == (65535, 65535));
    let mut max_w = a.max_snd_wnd;
    for (i, w) in [10000, 60000].into_iter().enumerate() { ack_una(&mut a, 40 + i as u64, w); max_w = max_w.max(a.snd_wnd); assert_eq!((a.snd_wnd, a.max_snd_wnd), ((w as u32) << a.peer_scale, max_w)); }
    assert!(max_w > 65535);
    // Advance SND.UNA past ISS + 1 + max_w so draft-ietf-tcpm-tcp-ghost-acks
    // transitions NO.ISS.CHECK to true before testing the classic RFC 5961 §5.2 lower bound.
    let mut t = 45u64;
    let iss_plus_one = s_add(Seq(u32::MAX - 4), 1);
    while a.snd_una.distance_from(iss_plus_one) < max_w {
        let chunk = (a.congestion.cwnd() as usize).min(a.send.remaining()).min(max_w as usize);
        if chunk != 0 { a.write(&vec![1; chunk]).unwrap(); }
        while a.transmit(t, &mut [0; 1500]).unwrap().is_some() {}
        let high = a.snd_nxt;
        ack_a(&mut a, t + 1, high, 60000);
        t += 2;
    }
    for (i, w) in [1000, 0].into_iter().enumerate() { ack_una(&mut a, t + i as u64, w); max_w = max_w.max(a.snd_wnd); assert_eq!((a.snd_wnd, a.max_snd_wnd), ((w as u32) << a.peer_scale, max_w)); }
    let (nx, old) = (a.receive.next(), s_add(a.snd_una, 0u32.wrapping_sub(max_w)));
    inject(&mut a, t + 10, nx, old, ACK, 0, b"accepted"); assert_eq!(a.receive.readable(), 8);
    let nx = a.receive.next(); inject(&mut a, t + 11, nx, s_add(old, u32::MAX), ACK, 0, b"bad"); assert_eq!((a.receive.readable(), a.max_snd_wnd), (8, max_w));
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# 2)  If the RST bit is set and the sequence number exactly
//# matches the next expected sequence number (RCV.NXT), then
//# TCP endpoints MUST reset the connection in the manner
//# prescribed below according to the connection state.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# If the connection was initiated with a passive OPEN, then
//# return this connection to the LISTEN state and return.
//# Otherwise, handle per the directions for synchronized states
//# below.
#[test]
fn passive_syn_received_exception_releases_child_without_user_notification() {
    for ctl in [RST, SYN] {
        let mut a = Connection::active(tuple(), config(64, 8), 100, 0).unwrap();
        let mut b = Connection::passive(reverse(tuple()), config(64, 8), 900, 10, &seg_a(&packet(&mut a, 0))).unwrap();
        packet(&mut b, 20); let (nx, high) = (b.receive.next(), b.snd_nxt);
        inject(&mut b, 30, nx, high, ctl | ACK | URG | FIN, 0, b"ignored");
        assert_eq!((b.state(), b.events_pending(), b.receive.readable(), b.rcv_up, b.next_deadline()), (State::Closed, false, 0, None, None)); no_tx(&mut b, 40);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.1
//= type=test
//# A TCP implementation MAY keep its offered receive window closed
//# indefinitely (MAY-8).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6
//= type=test
//# A TCP receiver SHOULD NOT shrink the window, i.e., move the right
//# window edge to the left (SHLD-14).
fn receiver_zero_window_persists_without_reads_and_sender_probes_after_shrink() {
    let (mut a, mut b) = pair(config(4, 4), u32::MAX - 2); a.write(b"abcd").unwrap(); let edge = b.advertised_edge;
    deliver(&mut a, &mut b, 40); assert_eq!((del_p(&mut b, &mut a, 50).h.window, b.advertised_edge), (0, edge));
    a.write(b"efgh").unwrap();
    for _ in 0..10 {
        let dl = fire_loss(&mut a); assert_eq!(del_p(&mut a, &mut b, dl).len(), 0); b.timeout(dl).unwrap();
        assert_eq!((del_p(&mut b, &mut a, dl).h.window, b.receive.readable(), b.advertised_edge, b.user_deadline(), a.state()), (0, 4, edge, None, State::Established));
    }
    let w = fire_loss(&mut a); packet(&mut a, w); let dl = a.user_deadline().unwrap();
    a.timeout(dl).unwrap(); b.timeout(dl).unwrap();
    assert_eq!((a.close_reason(), b.state(), b.advertised_window(false)), (Some(CloseReason::TimedOut), State::Established, 0));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6
//= type=test
//# If the window shrinks to zero, the TCP
//# implementation MUST probe it in the standard way (described below)
//# (MUST-35).
fn shrink_to_zero_with_outstanding_bytes_probes_and_validates_liveness_feedback() {
    for iss in [100, u32::MAX - 4] {
        let (mut a, _) = pair(config(64, 8), iss); send_w(&mut a, 40, b"abcdefgh");
        let (una, high) = (a.snd_una, a.snd_nxt); ack_a(&mut a, 50, una, 0);
        assert_eq!((a.loss_timer.unwrap().0, a.user_deadline()), (LossTimer::Rto, None));
        let w = fire_loss(&mut a); let p = tx(&mut a, w);
        assert_eq!((p.seq(), &p.p[..], a.snd_nxt, a.send.len()), (una.0, &b"a"[..], high, 8));
        let dl = a.user_deadline(); ack_off(&mut a, w + 1, una, u32::MAX, 64); assert_eq!((a.user_deadline(), a.snd_wnd), (dl, 0));
        assert!(tx(&mut a, w + 1).p.is_empty());
        ack_a(&mut a, w + 2, una, 0); assert_eq!(a.user_deadline(), None);
        ack_a(&mut a, w + 3, una, 64); assert_eq!((a.persist_deadline, a.user_deadline()), (None, Some(w + 3 + a.user_timeout())));
        let w = fire_rto(&mut a); assert_eq!(&tx(&mut a, w).p[..], b"a");
    }
}
#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6
//= type=test
//# but SHOULD NOT
//# time out the connection if data beyond the right window edge is not
//# acknowledged (SHLD-17).
fn shrink_peer_replying_only_to_retransmissions_survives_long_backoff() {
    for iss in [100, u32::MAX - 4] {
        let (mut a, _) = pair(cfg_with(64, 8, |c| c.user_timeout_us = 5_000_000), iss);
        a.scaling = false; send_w(&mut a, 40, b"abcdefgh"); let una = a.snd_una; ack_a(&mut a, 50, una, 3);
        for _ in 0..6 {
            assert!(a.user_deadline().is_none() && a.next_deadline() == a.rto_deadline);
            let w = fire_dl(&mut a); let r = tx(&mut a, w);
            assert_eq!((a.state(), r.seq(), &r.p[..], a.user_deadline()), (State::Established, una.0, &b"abc"[..], Some(w + 5_000_000)));
            ack_a(&mut a, w + 1, una, 3); assert_eq!((a.shrink_unanswered_since, a.flight(), a.send.len()), (None, 8, 8));
        }
        assert!(a.rto() > a.user_timeout()); let w = fire_dl(&mut a); packet(&mut a, w); ack_a(&mut a, w + 1, una, 8);
        assert_eq!((a.shrink_unanswered_since, a.user_deadline()), (None, Some(w + 1 + 5_000_000)));
        a.timeout(a.user_deadline().unwrap()).unwrap(); assert_eq!(a.close_reason(), Some(CloseReason::TimedOut));
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6
//= type=test
//= reason=Checks both retransmission policies and survival beyond the user timeout while the shrunken peer answers without ACK progress.
//# The sender MAY also
//# retransmit old data beyond SND.UNA+SND.WND (MAY-7), but SHOULD NOT
//# time out the connection if data beyond the right window edge is not
//# acknowledged (SHLD-17).
#[test]
fn optional_beyond_window_retransmission_never_sends_new_bytes() {
    for (iss, en) in [(100, false), (100, true), (u32::MAX - 3, false), (u32::MAX - 3, true)] {
        let (mut a, _) = pair(cfg_with(64, 8, |c| { c.retransmit_beyond_window = en; c.user_timeout_us = 5_000_000; }), iss);
        a.scaling = false; send_w(&mut a, 40, b"abcdefghijklmnop");
        let (una, nx, want) = (a.snd_una, a.snd_nxt, if en { &b"abcdefgh"[..] } else { b"abc" });
        ack_a(&mut a, 50, una, 3); no_tx(&mut a, 60);
        let mut last = fire_rto(&mut a); let s = tx(&mut a, last);
        assert_eq!((s.seq(), &s.p[..], a.last_output_ecn(), a.snd_nxt, a.send.len()), (una.0, want, 0, nx, 16));
        for _ in 0..6 {
            ack_a(&mut a, last + 1, una, 3); assert_eq!(a.user_deadline(), None); last = fire_rto(&mut a);
            assert_eq!((a.state(), &tx(&mut a, last).p[..], a.snd_nxt), (State::Established, want, nx));
        }
        assert!(last - 50 > a.user_timeout()); ack_a(&mut a, last + 1, una, 0);
        let dl = fire_loss(&mut a); assert_eq!((&tx(&mut a, dl).p[..], a.snd_nxt), (&b"a"[..], nx));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=Negotiated non-SACK Reno/NewReno: ecn_duplicate_and_advancing_ack_growth_boundaries asserts entry/later duplicate-ECE suppression and advancing/non-ECE contrasts; ecn_duplicate_entry_below_threshold_and_covering_ack_exit traces successive reductions to cwnd<ssthresh, capped ECE entry and covering-ECE exit, normal non-ECE exit and preserved wire retransmission. No general inherited recovery-compliance claim.
//# The sending
//# TCP SHOULD NOT increase the congestion window in response to the
//# receipt of an ECN-Echo ACK packet.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=Connection-boundary otherwise-identical ACK traces contrast ordinary MSS growth with advancing ECE suppression and non-ECE duplicate recovery inflation, for Reno/NewReno and ECN on/off.
//# TCP also follows the normal procedures for increasing the congestion window when it receives ACK packets without the ECN-Echo bit set [RFC2581].
fn ecn_duplicate_and_advancing_ack_growth_boundaries() {
    for alg in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
        for (en, mk) in [(false, false), (false, true), (true, false), (true, true)] {
            let cfg = cfg_with(8192, 64, |c| { c.recovery_algorithm = alg; c.ecn = en; });
            let (mut a, _) = pair(cfg.clone(), u32::MAX - 255); prime_newreno(&mut a); send_n(&mut a, 40, 1, 256, 4);
            let (una, flags, ece) = (a.snd_una, ACK | if mk { ECE } else { 0 }, en && mk);
            for c in 1..=5 {
                let bef = a.congestion.cwnd(); ack_f(&mut a, 41, una, flags, 8192);
                if ece { assert!(a.congestion.cwnd() <= bef); }
                if c == 3 {
                    let th = a.congestion.ssthresh(); assert!(a.retx_pending); small_tx(&mut a, 41, 20); assert!(a.retx_pending);
                    let r = tx(&mut a, 41); assert_eq!((r.seq(), r.flags() & CWR, a.last_output_ecn(), a.congestion.ssthresh()), (una.0, 0, 0, th));
                }
                if c > 3 && !ece { assert_eq!(a.congestion.cwnd(), bef + 64); }
            }
            let (mut a, _) = pair(cfg, 10); send_n(&mut a, 40, 1, 128, 2);
            let (bef, ak) = (a.congestion.cwnd(), s_add(a.snd_una, 64)); ack_f(&mut a, 41, ak, flags, 8192);
            if ece { assert!(a.congestion.cwnd() < bef); } else { assert_eq!(a.congestion.cwnd(), bef + 64); }
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=Reno/NewReno wire/control traces use successive ECE reductions to reach cwnd=64 below ssthresh=128, then assert duplicate-ECE recovery entry, Not-ECT retransmission and covering-ECE exit keep cwnd=64; otherwise-identical non-ECE exit restores 128. Includes sequence wrap; no private congestion state overrides.
//# The sending
//# TCP SHOULD NOT increase the congestion window in response to the
//# receipt of an ECN-Echo ACK packet.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=Otherwise-identical Reno/NewReno recovery traces contrast ECE exit capped at 64 with non-ECE exit restoring ssthresh/flight-bound 128, after duplicate-ECE entry below threshold.
//# TCP also follows the normal procedures for increasing the congestion window when it receives ACK packets without the ECN-Echo bit set [RFC2581].
fn ecn_duplicate_entry_below_threshold_and_covering_ack_exit() {
    for alg in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
        for (iss, ex) in [(100, false), (100, true), (u32::MAX - 95, false), (u32::MAX - 95, true)] {
            let (mut a, _) = pair(cfg_with(8192, 64, |c| { c.recovery_algorithm = alg; c.ecn = true; }), iss);
            for (now, exp) in [(40, 128), (50, 64)] {
                let d = send_w(&mut a, now, &[1; 64]);
                assert_eq!((d.seq(), &d.p[..], a.last_output_ecn(), d.flags() & CWR != 0), (a.snd_una.0, &[1; 64][..], 2, now == 50));
                let end = a.snd_nxt; ack_f(&mut a, now + 1, end, ACK | ECE, 8192);
                assert_eq!((a.flight(), a.congestion.cwnd(), a.congestion.ssthresh(), a.retx_pending), (0, exp, 128, false));
            }
            let d = send_w(&mut a, 60, &[2; 64]); let (una, end) = (a.snd_una, a.snd_nxt);
            assert_eq!((d.seq(), &d.p[..], d.flags() & CWR != 0, a.flight()), (una.0, &[2; 64][..], true, 64));
            for c in 1..=3 { ack_f(&mut a, 60 + c, una, ACK | ECE, 8192); assert_eq!((a.congestion.cwnd(), a.congestion.ssthresh(), a.congestion.in_recovery(), a.retx_pending), (64, 128, c == 3, c == 3)); }
            let r = tx(&mut a, 63);
            assert_eq!((r.seq(), &r.p[..], r.flags() & CWR, a.last_output_ecn(), a.snd_nxt, a.retx_pending), (una.0, &[2; 64][..], 0, 0, end, false));
            ack_f(&mut a, 64, end, ACK | if ex { ECE } else { 0 }, 8192);
            assert_eq!((a.congestion.cwnd(), a.congestion.ssthresh(), a.congestion.in_recovery(), a.retx_pending, a.flight(), a.send.len(), a.rto_deadline), (if ex { 64 } else { 128 }, 128, false, false, 0, 0, None));
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.6
//= type=test
//= reason=Validated exact-sequence zero-window ACK probes latch CE and return ECE without admitting payload or granting receive credit; boundary tests assert invalid sequence/ACK rejection, ECN-off, failed output and unchanged receive stream. Sender probes remain Not-ECT without CWR.
//# Therefore, if
//# a window probe arrives with the CE codepoint set, then the receiver
//# SHOULD respond to the ECN indications.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Negotiated receive commitment gates CE handling after sequence/control/ACK validation, including exact-sequence zero-window probes without receive credit. Tests cover normal CE, repeated feedback, fallback commitment, invalid packets and ECN-off receive.
//# * If a host has sent at least one ECN-setup SYN or ECN-setup SYN-
//# ACK packet, and has received no non-ECN-setup SYN or non-ECN-
//# setup SYN-ACK packet, then if that host receives TCP data
//# packets with ECT and CE codepoints set in the IP header, then
//# that host MUST process these packets as specified for an ECN-
//# capable connection.
fn ecn_zero_window_ce_probe_validation_and_no_receive_credit() {
    for en in [false, true] {
        let (mut a, mut b) = pair(cfg_with(64, 64, |c| c.ecn = en), u32::MAX - 63);
        a.write(&[1; 64]).unwrap(); deliver(&mut a, &mut b, 40); deliver(&mut b, &mut a, 40); assert_eq!(b.receive_window(), 0);
        a.write(&[2; 64]).unwrap(); let dl = fire_loss(&mut a); a.ecn_cwr_pending = en;
        let raw = packet(&mut a, dl); let mut pr = seg_a(&raw); let nx = b.receive.next();
        assert_eq!((pr.payload.len(), a.last_output_ecn(), pr.header.flags & CWR, a.ecn_cwr_pending, pr.header.sequence), (0, 0, 0, en, s_u(nx, u32::MAX)));
        pr.payload = &[2];
        for (s, k, f) in [(s_u(nx, 1), b.snd_una.0, ACK), (s_u(nx, u32::MAX), b.snd_una.0, ACK), (nx.0, s_u(b.snd_nxt, 1), ACK), (nx.0, s_u(b.snd_una, 0u32.wrapping_sub(b.max_snd_wnd + 1)), ACK), (nx.0, b.snd_una.0, 0)] {
            (pr.header.sequence, pr.header.acknowledgment, pr.header.flags) = (s, k, f);
            b.input_with_traffic_class(dl, 3, &pr).unwrap(); assert_eq!((b.ecn_echo, b.receive.next()), (false, nx));
        }
        (pr.header.sequence, pr.header.acknowledgment, pr.header.flags) = (nx.0, b.snd_una.0, ACK);
        b.input_with_traffic_class(dl, 3, &pr).unwrap(); assert_eq!((b.ecn_echo, b.receive.next(), b.receive_window()), (en, nx, 0));
        small_tx(&mut b, dl, 19); assert_eq!(b.ecn_echo, en);
        let ak = tx(&mut b, dl); assert_eq!((ak.ack(), ak.h.window, ak.flags() & ECE != 0, b.last_output_ecn()), (nx.0, 0, en, 0));
        read_eq(&mut b, &[1; 64]);
    }
}

//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.3
//= type=test
//= reason=Receive CE latch survives to the next ACK; two-packet aggregate tests mark either first or second segment, assert cumulative coverage of both and ECE, and contrast ECN-off. Immediate ACK scheduling on CE is retained.
//# When TCP receives a CE data packet at the destination end-system, the TCP data receiver sets the ECN-Echo flag in the TCP header of the subsequent ACK packet. If there is any ACK withholding implemented, as in current "delayed-ACK" TCP implementations where the TCP receiver can send an ACK for two arriving data packets, then the ECN-Echo flag in the ACK packet will be set to '1' if the CE codepoint is set in any of the data packets being acknowledged. That is, if any of the received data packets are CE packets, then the returning ACK has the ECN-Echo flag set.

//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1.1
//= type=test
//= reason=Setup flags alone establish ECN capability; explicit ECN-off receive tests inject CE and ECT without enabling ECN or ECE, then assert outgoing data remains Not-ECT.
//# a host is forbidden from using the reception of ECT data packets as an implicit signal that the other host is ECN- capable.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.5
//= type=test
//# -  MUST NOT use reception of packets with ECT set in the IP-ECN
//# field as an implicit signal that the peer is ECN-capable.
#[test]
fn ecn_delayed_ack_aggregate_and_nonnegotiated_ect() {
    for (en, mk) in [(false, 0), (false, 1), (true, 0), (true, 1)] {
        let (mut a, mut b) = pair(cfg_with(1024, 64, |c| c.ecn = en), 10); a.write(&[1; 128]).unwrap();
        for (i, raw) in tx_n(&mut a, 40, 2).iter().enumerate() {
            b.input_with_traffic_class(40, if i == mk { 3 } else { 2 }, &seg_a(raw)).unwrap();
            assert_eq!(b.ecn_send(), en); if i == 0 && mk == 1 { no_tx(&mut b, 40); }
        }
        let ak = tx(&mut b, 40); assert_eq!((ak.ack(), ak.flags() & ECE != 0), (a.snd_nxt.0, en));
        send_w(&mut b, 41, &[2; 64]); assert_eq!(b.last_output_ecn(), if en { 2 } else { 0 });
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Terminal entry disables receive/send ECN commitment and clears echo/CWR; TIME-WAIT/CLOSED tests assert ignored negotiation and fresh same-tuple connections require new setup.
//# When a TCP host enters TIME-WAIT or CLOSED state, it should ignore any previous state about the negotiation of ECN for that connection.
fn ecn_terminal_and_reused_tuple_require_new_negotiation() {
    for tw in [false, true] {
        let (mut a, _) = pair(config(1024, 64), 10); assert!(a.ecn_send()); (a.ecn_echo, a.ecn_cwr_pending) = (true, true);
        if tw { a.time_wait(); } else { a.terminal(CloseReason::Reset); }
        assert!(!a.ecn_send() && !a.ecn_feedback() && !a.ecn_echo && !a.ecn_cwr_pending);
        let (mut fr, _) = pair(cfg_with(1024, 64, |c| c.ecn = false), 1000);
        assert!(fr.tuple() == a.tuple() && !fr.ecn_send() && !fr.ecn_feedback());
        assert_eq!((send_w(&mut fr, 40, &[0; 64]).flags() & (ECE | CWR), fr.last_output_ecn()), (0, 0));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=First-fresh CWR tests cover RTO, Reno/NewReno fast retransmit, SACK and RACK/PRR reductions; TLP repaired-loss trace asserts CWR only after actual reduction. ECN and idle tests plus shared successful fresh-data commit cover other causes and failed encoding.
//# When an ECN-Capable TCP sender reduces its congestion window for any reason (because of a retransmit timeout, a Fast Retransmit, or in response to an ECN Notification), the TCP sender sets the CWR flag in the TCP header of the first new data packet sent after the window reduction.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Shared fresh-data-only CWR predicate and transactional commit preserve signaling through failed outputs, pure ACK, persist, keepalive, FIN-only and retransmissions; tests assert first-fresh CWR and clearing after ECN, RTO, Reno/NewReno, SACK, RACK/PRR, TLP repaired loss and idle reduction.
//# * If a host ever sets the ECT codepoint on a data packet, then
//# that host MUST correctly set/clear the CWR TCP bit on all
//# subsequent packets in the connection.
fn ecn_first_fresh_cwr_after_each_loss_recovery_mode() {
    for mode in 0..5 {
        for iss in [100, u32::MAX - 20_000] {
            let mut a = match mode {
                3 => sack_flight(1000, iss, 6), 4 => rack_flight(iss),
                _ => { let (mut a, _) = pair(cfg_with(32_000, 1000, |c| c.recovery_algorithm = if mode == 1 { RecoveryAlgorithm::Reno } else { RecoveryAlgorithm::NewReno }), iss); prime_newreno(&mut a); send_n(&mut a, 100_000, 1, 4000, 4); a }
            };
            let (nx, una) = (a.snd_nxt, a.snd_una);
            let now = match mode {
                0 => fire_rto(&mut a),
                1 | 2 => { for _ in 0..3 { ack_a(&mut a, 200_000, una, 32_000); } 200_000 }
                3 => { sack_ack(&mut a, 200_000, una, &[(s_u(una, 1000), nx.0)]); 200_000 }
                _ => { rack_sack(&mut a, 200_000, 0, &[(7000, 8000)]); a.timeout(225_000).unwrap(); 225_000 }
            };
            assert!(a.ecn_cwr_pending); small_tx(&mut a, now, 20);
            assert!(a.ecn_cwr_pending && (tx(&mut a, now).flags() & CWR, a.last_output_ecn()) == (0, 0));
            if mode >= 3 { sack_ack(&mut a, now + 1, nx, &[]); } else { ack_a(&mut a, now + 1, nx, 32_000); }
            a.write(&[2; 2000]).unwrap(); a.set_nagle(false); small_tx(&mut a, now + 2, 20); assert!(a.ecn_cwr_pending);
            let f = tx(&mut a, now + 2); assert_eq!((f.seq(), f.flags() & CWR != 0, a.last_output_ecn()), (nx.0, true, 2));
            ack_nxt(&mut a, now + 3, 8192); assert_eq!((tx(&mut a, now + 4).flags() & CWR, a.last_output_ecn()), (0, 2));
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-5.2
//= type=test
//= reason=Shared fresh-data output predicate excludes setup, pure ACK, reset, FIN-only, keepalive, persist and retransmitted packets. Fresh FIFO bytes (including Limited Transmit, recovery new data, data/FIN and original TLP) advance tracked sequence space and remain subject to loss recovery. Assertions cover special ECT/Not-ECT outputs, original TLP loss RTO and corrupted CE loss congestion response; no router marking claim.
//# To ensure the reliable delivery of the congestion indication
//# of the CE codepoint, an ECT codepoint MUST NOT be set in a packet
//# unless the loss of that packet in the network would be detected by
//# the end nodes and interpreted as an indication of congestion.
fn ecn_limited_transmit_and_original_tlp_loss_remain_congestion_signals() {
    let (mut a, _) = pair(config(8192, 64), 10); prime_newreno(&mut a); send_n(&mut a, 40, 1, 384, 4);
    let (una, cwnd) = (a.snd_una, a.congestion.cwnd());
    for _ in 0..2 { ack_a(&mut a, 41, una, 8192); assert_eq!((tx(&mut a, 41).flags() & CWR, a.last_output_ecn(), a.congestion.cwnd()), (0, 2, cwnd)); }
    assert_eq!(a.limited_sent, 128); ack_a(&mut a, 42, una, 8192);
    assert_eq!((a.congestion.ssthresh(), tx(&mut a, 42).flags() & CWR, a.last_output_ecn()), (128, 0, 0));
    let (mut a, _) = tlp_baseline_pair(u32::MAX - 1999); send_n(&mut a, 100_000, 1, 6000, 4);
    a.timeout(300_000).unwrap(); packet(&mut a, 300_000);
    assert!(a.last_output_ecn() == 2 && a.tlp_end.is_some_and(|(_, _, r)| !r));
    let (bef, dl) = (a.congestion.cwnd(), fire_rto(&mut a));
    assert!(a.congestion.cwnd() < bef && a.ecn_cwr_pending); packet(&mut a, dl); assert_eq!(a.last_output_ecn(), 0);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Shared fresh-data-only CWR predicate and transactional commit preserve signaling through failed outputs, pure ACK, persist, keepalive, FIN-only and retransmissions; tests assert first-fresh CWR and clearing after ECN, RTO, Reno/NewReno, SACK, RACK/PRR, TLP repaired loss and idle reduction.
//# * If a host ever sets the ECT codepoint on a data packet, then
//# that host MUST correctly set/clear the CWR TCP bit on all
//# subsequent packets in the connection.
//= https://www.rfc-editor.org/rfc/rfc3168#section-5.2
//= type=test
//= reason=Shared fresh-data output predicate excludes setup, pure ACK, reset, FIN-only, keepalive, persist and retransmitted packets. Fresh FIFO bytes (including Limited Transmit, recovery new data, data/FIN and original TLP) advance tracked sequence space and remain subject to loss recovery. Assertions cover special ECT/Not-ECT outputs, original TLP loss RTO and corrupted CE loss congestion response; no router marking claim.
//# To ensure the reliable delivery of the congestion indication
//# of the CE codepoint, an ECT codepoint MUST NOT be set in a packet
//# unless the loss of that packet in the network would be detected by
//# the end nodes and interpreted as an indication of congestion.
fn ecn_special_controls_preserve_cwr_for_fresh_fin_data() {
    for g in [false, true] {
        let (mut a, _) = pair(config(1024, 64), 10); a.ecn_cwr_pending = true; a.immediate_ack();
        assert_eq!((tx(&mut a, 40).flags() & CWR, a.last_output_ecn(), a.ecn_cwr_pending), (0, 0, true));
        a.set_keepalive(Some(KeepaliveConfig { idle_us: 100, interval_us: 50, probes: 2, send_garbage: g })).unwrap();
        let dl = a.keepalive_deadline.unwrap(); a.timeout(dl).unwrap();
        assert_eq!((tx(&mut a, dl).flags() & CWR, a.last_output_ecn(), a.ecn_cwr_pending), (0, 0, true));
        a.write(&[1; 64]).unwrap(); a.shutdown().unwrap(); let df = tx(&mut a, dl + 1);
        assert_eq!((&df.p[..], df.flags() & (CWR | FIN), a.last_output_ecn(), a.ecn_cwr_pending), (&[1; 64][..], CWR | FIN, 2, false));
        a.abort(); assert_eq!((tx(&mut a, dl + 2).flags() & (RST | CWR), a.last_output_ecn()), (RST, 0));
    }
    let (mut a, _) = pair(config(1024, 64), 10); a.ecn_cwr_pending = true; a.shutdown().unwrap();
    assert_eq!((tx(&mut a, 40).flags() & (FIN | CWR), a.last_output_ecn(), a.ecn_cwr_pending), (FIN, 0, true));
}

#[test]
fn ecn_duplex_reordering_initiation_and_cwr_control() {
    for iss in [100, u32::MAX - 63] {
        let (mut a, mut b) = pair(config(1024, 64), iss); a.write(&[1; 192]).unwrap(); let pkts = tx_n(&mut a, 40, 3);
        let old = b.snd_una; b.write(&[2; 128]).unwrap(); deliver(&mut b, &mut a, 41); packet(&mut b, 41);
        a.immediate_ack(); deliver(&mut a, &mut b, 42); assert_eq!((b.snd_una, b.flight()), (s_add(old, 64), 64));
        let cwnd = b.congestion.cwnd(); let mut ce = seg_a(&pkts[1]); assert_eq!(Seq(ce.header.acknowledgment), old);
        ce.header.flags |= ECE; b.input_with_traffic_class(43, 3, &ce).unwrap();
        assert!(b.ecn_echo && (b.congestion.cwnd(), b.ecn_cwr_pending) == (cwnd, false) && tx(&mut b, 43).flags() & ECE != 0);
        let mut c0 = seg_a(&pkts[0]); c0.header.flags |= CWR; b.input(44, &c0).unwrap();
        assert!(b.ecn_echo && tx(&mut b, 44).flags() & ECE != 0);
        let mut c2 = seg_a(&pkts[2]); c2.header.flags |= CWR; b.input(45, &c2).unwrap();
        assert_eq!((b.ecn_echo, b.ecn_ce_end, b.read(&mut [0; 192])), (false, None, Ok(192)));
    }
    for (ci, neg) in [(false, false), (true, true)] {
        let mut a = Connection::active(tuple(), cfg_with(1024, 64, |c| c.ecn_initiate = ci), 10, 0).unwrap();
        let syn = tx(&mut a, 1); assert_eq!(syn.flags() & (ECE | CWR), if ci { ECE | CWR } else { 0 });
        let mut b = Connection::passive(reverse(tuple()), cfg_with(1024, 64, |c| c.ecn_initiate = false), 900, 1, &seg_a(&syn.raw)).unwrap();
        assert_eq!(del_p(&mut b, &mut a, 2).flags() & (ECE | CWR), if neg { ECE } else { 0 });
        deliver(&mut a, &mut b, 3); assert_eq!((a.ecn_send(), b.ecn_send()), (neg, neg));
        send_w(&mut a, 4, &[1; 64]); assert_eq!(a.last_output_ecn(), if neg { 2 } else { 0 });
    }
    let (mut a, mut b) = pair(config(1024, 64), 10); let d = send_w(&mut a, 40, &[0; 64]);
    let mut ctl = seg_a(&d.raw); b.input_with_traffic_class(40, 3, &ctl).unwrap(); assert!(b.ecn_echo);
    (ctl.header.sequence, ctl.header.flags, ctl.payload) = (a.snd_nxt.0, ACK | CWR, &[]);
    b.input_with_traffic_class(40, 3, &ctl).unwrap(); assert_eq!((b.ecn_echo, b.ecn_ce_end), (false, None));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=Reno/NewReno helper epoch/threshold assertions plus connection emitted-retransmission-versus-pending-loss RTO assertions. No router congestion-detection claim.
//# TCP should not react to congestion indications more than once every window of data (or more loosely, more than once every round-trip time). That is, the TCP sender's congestion window should be reduced only once in response to a series of dropped and/or CE packets from a single window of data. In addition, the TCP source should not decrease the slow-start threshold, ssthresh, if it has been decreased within the last round trip time. However, if any retransmitted packets are dropped, then this is interpreted by the source TCP as a new instance of congestion.
// Actor/condition: TCP endpoint; mixed ECN/loss epoch and lost retransmission.
//= https://www.rfc-editor.org/rfc/rfc3168#section-5
//= type=test
//= reason=Original-flight reduction epoch assertions combine ECN and actual loss; retransmission loss remains a new event, as refined in section 6.1.2.
//# An additional goal is that the end-systems should react to congestion at most once per window of data (i.e., at most once per round-trip time), to avoid reacting multiple times to multiple indications of congestion within a round-trip time.
// Actor/condition: TCP endpoint; multiple indications within original-flight epoch.
fn ecn_rto_distinguishes_emitted_retransmission_from_pending_original_loss() {
    for (iss, emit) in [(100, false), (100, true), (u32::MAX - 20_000, false), (u32::MAX - 20_000, true)] {
        let (mut a, _) = pair(config(32_000, 1000), iss);
        for _ in 0..12 { send_w(&mut a, 40, &[1; 1000]); ack_nxt(&mut a, 40, 32_000); }
        send_n(&mut a, 41, 2, 16_000, 16); assert_eq!(a.flight(), 16_000); let una = a.snd_una;
        for _ in 0..3 { ack_f(&mut a, 42, una, ACK | ECE, 32_000); }
        assert_eq!((a.congestion.ssthresh(), a.retx_pending), (8000, true)); packet(&mut a, 43);
        ack_off(&mut a, 44, una, 12_000, 32_000); assert_eq!((a.flight(), a.retx_pending), (4000, true));
        small_tx(&mut a, 45, 20);
        if emit { let s = tx(&mut a, 45); assert_eq!((s.seq(), s.len()), (a.snd_una.0, 1000)); }
        let dl = fire_rto(&mut a); let th = if emit { 2000 } else { 8000 };
        assert_eq!((a.congestion.ssthresh(), a.congestion.cwnd()), (th, 1000));
        packet(&mut a, dl); fire_rto(&mut a); assert_eq!(a.congestion.ssthresh(), th);
    }
}

//= https://www.rfc-editor.org/rfc/rfc3168#section-5
//= type=test
//= reason=TCP sender reduction only: helper asserts cwnd/threshold reduction, mixed loss/ECN epoch and no duplicate response; connection asserts repeated ECE and no ECN-driven retransmission. Generic non-TCP transports are not provided.
//# Upon the receipt by an ECN-Capable transport of a single CE packet,
//# the congestion control algorithms followed at the end-systems MUST be
//# essentially the same as the congestion control response to a *single*
//# dropped packet.
// Actor/condition: TCP sender/congestion controller; single CE indication in eligible original-flight epoch.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Negotiated receive commitment gates CE handling after sequence/control/ACK validation, including exact-sequence zero-window probes without receive credit. Tests cover normal CE, repeated feedback, fallback commitment, invalid packets and ECN-off receive.
//# * If a host has sent at least one ECN-setup SYN or ECN-setup SYN-
//# ACK packet, and has received no non-ECN-setup SYN or non-ECN-
//# setup SYN-ACK packet, then if that host receives TCP data
//# packets with ECT and CE codepoints set in the IP header, then
//# that host MUST process these packets as specified for an ECN-
//# capable connection.
// Actor/condition: TCP receiver; sent setup and received no plain setup; ECN data received.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.5
//= type=test
//= reason=Sender retransmission Not-ECT asserted at endpoint; receiver invalid/out-of-window CE rejection asserted at sequence/ACK boundaries. TCP roles only, no network marking behavior.
//# This document specifies ECN-capable TCP implementations MUST NOT set
//# either ECT codepoint (ECT(0) or ECT(1)) in the IP header for
//# retransmitted data packets, and that the TCP data receiver SHOULD
//# ignore the ECN field on arriving data packets that are outside of the
//# receiver's current window.
// Actor/condition: TCP sender and receiver; retransmitted data output and out-of-window received data.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.5
//= type=test
//= reason=Sender retransmission Not-ECT asserted at endpoint; receiver invalid/out-of-window CE rejection asserted at sequence/ACK boundaries. TCP roles only, no network marking behavior.
//# To prevent such a denial-of-service attack, we
//# specify that a legitimate TCP data sender MUST NOT set an ECT
//# codepoint on retransmitted data packets, and that the TCP data
//# receiver SHOULD ignore the CE codepoint on out-of-window packets.
// Actor/condition: TCP sender and receiver; retransmitted data output and out-of-window received data.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.3
//= type=test
//= reason=Receive CE latch survives to the next ACK; two-packet aggregate tests mark either first or second segment, assert cumulative coverage of both and ECE, and contrast ECN-off. Immediate ACK scheduling on CE is retained.
//# When TCP receives a CE data packet at the destination end-system, the TCP data receiver sets the ECN-Echo flag in the TCP header of the subsequent ACK packet. If there is any ACK withholding implemented, as in current "delayed-ACK" TCP implementations where the TCP receiver can send an ACK for two arriving data packets, then the ECN-Echo flag in the ACK packet will be set to '1' if the CE codepoint is set in any of the data packets being acknowledged. That is, if any of the received data packets are CE packets, then the returning ACK has the ECN-Echo flag set.
// Actor/condition: TCP endpoint; CE data including delayed-ACK aggregation.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.3
//= type=test
//= reason=Dropped feedback/repeated echo, unmarked CWR clearing, subsequent CE and CE-marked CWR assertions establish latch behavior. Erratum 3639 clarifies CWR-before-CE; reordered older CWR is guarded by CE epoch sequence.
//# After a TCP receiver sends an ACK packet with the ECN-Echo bit set, that TCP receiver continues to set the ECN-Echo flag in all the ACK packets it sends (whether they acknowledge CE data packets or non-CE data packets) until it receives a CWR packet (a packet with the CWR flag set). After the receipt of the CWR packet, acknowledgments for subsequent non-CE data packets do not have the ECN-Echo flag set.
// Actor/condition: TCP endpoint; echo persistence until CWR and later CE.

//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.3
//= type=test
//# If another CE packet is received by the data receiver, the receiver would once again send ACK packets with the ECN-Echo flag set.
#[test]
fn ecn_validation_wrap_repeated_marks_and_transactional_output() {
    let (mut a, mut b) = pair(config(1024, 64), u32::MAX - 63); a.write(&[1; 128]).unwrap();
    let d1 = tx(&mut a, 40); assert_eq!(a.last_output_ecn(), 2); let d2 = tx(&mut a, 40);
    let mut seg = seg_a(&d1.raw);
    for (s, k, f) in [(d1.seq().wrapping_sub(64), d1.ack(), ACK), (d1.seq().wrapping_add(4096), d1.ack(), ACK), (d1.seq(), d1.ack(), 0), (d1.seq(), d1.ack().wrapping_add(1), ACK), (d1.seq(), d1.ack().wrapping_sub(b.max_snd_wnd + 1), ACK)] {
        (seg.header.sequence, seg.header.acknowledgment, seg.header.flags) = (s, k, f);
        b.input_with_traffic_class(40, 3, &seg).unwrap(); assert!(!b.ecn_echo);
    }
    in_ce(&mut b, 40, &d1); assert!(b.ecn_echo);
    let ece = tx(&mut b, 40); let mut fb = seg_b(&ece.raw); let (cwnd, vak) = (a.congestion.cwnd(), fb.header.acknowledgment);
    fb.header.acknowledgment = s_u(a.snd_nxt, 1); a.input(40, &fb).unwrap(); assert_eq!((a.congestion.cwnd(), a.ecn_cwr_pending), (cwnd, false));
    assert!(tx(&mut a, 40).p.is_empty());
    fb.header.acknowledgment = vak; a.input(40, &fb).unwrap(); let red = a.congestion.cwnd(); assert!(red < cwnd && !a.retx_pending);
    for _ in 0..2 { a.input(40, &fb).unwrap(); assert_eq!(a.congestion.cwnd(), red); }
    in_ce(&mut b, 40, &d2); deliver(&mut b, &mut a, 40); assert_eq!(a.congestion.cwnd(), red);
    a.write(&[2; 64]).unwrap(); small_noop(&mut a, 41, 20, |a| (a.snd_nxt, a.last_output_ecn(), a.ecn_cwr_pending, a.now));
    let cwr = tx(&mut a, 41); assert_ne!(cwr.flags() & CWR, 0); in_ce(&mut b, 41, &cwr); assert!(b.ecn_echo);
    deliver(&mut b, &mut a, 41); assert!(a.ecn_cwr_pending);
    a.write(&[3; 64]).unwrap(); deliver(&mut a, &mut b, 42); assert_eq!((b.ecn_echo, b.ecn_ce_end), (false, None));
    in_ce(&mut b, 42, &cwr); assert!(!b.ecn_echo); a.abort(); packet(&mut a, 42); assert_eq!(a.last_output_ecn(), 0);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-5.2
//= type=test
//= reason=Shared fresh-data output predicate excludes setup, pure ACK, reset, FIN-only, keepalive, persist and retransmitted packets. Fresh FIFO bytes (including Limited Transmit, recovery new data, data/FIN and original TLP) advance tracked sequence space and remain subject to loss recovery. Assertions cover special ECT/Not-ECT outputs, original TLP loss RTO and corrupted CE loss congestion response; no router marking claim.
//# To ensure the reliable delivery of the congestion indication
//# of the CE codepoint, an ECT codepoint MUST NOT be set in a packet
//# unless the loss of that packet in the network would be detected by
//# the end nodes and interpreted as an indication of congestion.
// Actor/condition: TCP sender and IP adapter; all ECT outputs.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Shared fresh-data-only CWR predicate and transactional commit preserve signaling through failed outputs, pure ACK, persist, keepalive, FIN-only and retransmissions; tests assert first-fresh CWR and clearing after ECN, RTO, Reno/NewReno, SACK, RACK/PRR, TLP repaired loss and idle reduction.
//# * If a host ever sets the ECT codepoint on a data packet, then
//# that host MUST correctly set/clear the CWR TCP bit on all
//# subsequent packets in the connection.
// Actor/condition: TCP sender; ever transmitted ECT within this connection.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=One-MSS ECE rate reduction: existing assertion proves no fresh output before RTO-length pause and output at expiry, not merely an MSS cwnd floor.
//# Therefore, the sending TCP MUST reset the
//# retransmit timer on receiving the ECN-Echo packet when the congestion
//# window is one.
// Actor/condition: TCP sender; accepted ECE at one-MSS cwnd.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.6
//= type=test
//= reason=Persist probe output explicitly excludes fresh data; assertions prove Not-ECT, no CWR, pending CWR preserved for later eligible data.
//# Therefore, the TCP data sender MUST NOT set either an ECT codepoint
//# or the CWR bit on window probe packets.
// Actor/condition: TCP sender; zero-window probe output.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=Existing assertion blocks fresh output until RTO-length pause deadline and permits fresh ECT/CWR output at expiry.
//# The sending TCP will then be able to send a new packet only when the retransmit timer expires.
// Actor/condition: TCP endpoint; ECE at one-MSS cwnd.
fn ecn_one_mss_waits_rto_and_zero_window_probe_is_not_ect() {
    let (mut a, mut b) = pair(config(1024, 64), 10);
    a.congestion.on_timeout(64, s_add(a.snd_una, u32::MAX)); a.write(&[1; 128]).unwrap();
    deliver_ce(&mut a, &mut b, 40); deliver(&mut b, &mut a, 40); assert_eq!(a.congestion.cwnd(), 64);
    let p = a.ecn_pause.unwrap(); no_tx(&mut a, p - 1); a.timeout(p).unwrap();
    assert_eq!((tx(&mut a, p).flags() & CWR != 0, a.last_output_ecn()), (true, 2));
    (a.snd_wnd, a.ecn_cwr_pending) = (0, true); a.arm_work(); let dl = fire_loss(&mut a);
    assert_eq!((tx(&mut a, dl).flags() & CWR, a.last_output_ecn(), a.ecn_cwr_pending), (0, 0, true));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.6
//= type=test
//= reason=Accepted duplicate ECE starts one pause but repetitions, partial progress within that flight and replay after expiry cannot double or prolong it. PTO cannot bypass the pause, pure ACK remains live, and genuine loss RTO remains independent.
//# If congestion events indicated by ECN-Echo ACKs persist,
//# a sender with a _cwnd_ of 1 SMSS MUST reduce its sending rate even
//# further.
fn persistent_ecn_duplicate_flight_timer_and_control_liveness() {
    for alg in [CongestionAlgorithm::Cubic, CongestionAlgorithm::Reno] {
        let (mut a, mut b) = pair(cfg_with(4096, 64, |c| { (c.congestion_algorithm, c.sack, c.rack, c.tlp) = (alg, true, true, true); }), u32::MAX - 32);
        a.congestion.on_timeout(64, s_add(a.snd_una, u32::MAX)); a.write(&[1; 128]).unwrap();
        in_ce(&mut b, 50, &tx(&mut a, 40)); let raw = packet(&mut b, 50); let mut fb = seg_b(&raw);
        let end = fb.header.acknowledgment; fb.header.acknowledgment = a.snd_una.0; a.input(50, &fb).unwrap();
        let (p, bo) = (a.ecn_pause.unwrap(), a.ecn_backoff);
        assert_eq!((a.loss_timer, a.tlp_deadline), (Some((LossTimer::Rto, p)), None));
        for now in [51, 52] { a.input(now, &fb).unwrap(); assert_eq!((a.ecn_pause, a.ecn_backoff, a.loss_timer), (Some(p), bo, Some((LossTimer::Rto, p)))); }
        fb.header.flags &= !ECE; a.input(52, &fb).unwrap(); assert_eq!((a.ecn_backoff, a.ecn_pause), (bo, Some(p)));
        fb.header.flags |= ECE; fb.header.acknowledgment = s_u(a.snd_una, 1); a.input(53, &fb).unwrap();
        let (tm, dl) = a.loss_timer.unwrap(); assert!(dl >= p && (a.ecn_pause, a.ecn_backoff, tm) == (Some(p), bo, LossTimer::Rto));
        a.immediate_ack(); assert!(tx(&mut a, 54).p.is_empty()); no_tx(&mut a, dl - 1); a.timeout(dl).unwrap();
        assert!((a.retx_pending, a.consecutive_timeouts) == (true, 1) && !tx(&mut a, dl).p.is_empty() && (a.last_output_ecn(), a.ecn_backoff) == (0, bo));
        fb.header.acknowledgment = end; a.input(dl + 1, &fb).unwrap(); assert_eq!((a.ecn_pause, a.ecn_backoff), (None, bo));
        packet(&mut a, dl + 2); a.input(dl + 3, &fb).unwrap(); assert_eq!((a.ecn_pause, a.ecn_backoff), (None, bo));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.6
//= type=test
//= reason=Real CE/ECE/CWR wire flights at one MSS demonstrate increasing silence despite fresh low RTT samples, duplicate/reordered feedback immunity, congestion-free progress reset, sequence wrap, caller-unit cap and transactional output for CUBIC and Reno.
//# If congestion events indicated by ECN-Echo ACKs persist,
//# a sender with a _cwnd_ of 1 SMSS MUST reduce its sending rate even
//# further.
//= https://www.rfc-editor.org/rfc/rfc9438#section-5.5
//= type=test
//= reason=Eighteen independently delivered marked flights double the independent timer to the existing 60-second cap without loss timeouts; expiry and successful fresh output remain live.
//# CUBIC also satisfies the "full backoff" requirement as described in
//# [RFC5033].  After reducing the sending rate to one packet per RTT in
//# response to congestion events detected by ECN-Echo ACKs, CUBIC then
//# exponentially increases the transmission timer for each packet
//# retransmission while congestion persists.
fn persistent_ecn_wire_flights_backoff_reset_and_cap() {
    for (alg, prr) in [(CongestionAlgorithm::Cubic, false), (CongestionAlgorithm::Reno, false), (CongestionAlgorithm::Cubic, true), (CongestionAlgorithm::Reno, true)] {
        for sc in [1, 1000] {
            let (mut a, mut b) = pair(cfg_with(4096, 64, |c| { (c.congestion_algorithm, c.prr, c.rto_min_us, c.timebase.units_per_second) = (alg, prr, 1000, 1_000_000 * sc); }), u32::MAX - 100);
            a.congestion.on_timeout(64, s_add(a.snd_una, u32::MAX)); a.write(&[1; 64]).unwrap();
            let (mut now, mut iv, mut prev): (u64, u64, Option<Vec<u8>>) = (40 * sc, 0, None);
            for _ in 0..18 {
                let d = tx(&mut a, now); assert_eq!((d.len(), a.last_output_ecn()), (64, 2));
                if let Some(old) = &prev {
                    let bef = (a.ecn_backoff, a.ecn_pause); let mut s = seg_b(old);
                    a.input(now, &s).unwrap(); s.header.flags &= !ECE; a.input(now, &s).unwrap(); assert_eq!((a.ecn_backoff, a.ecn_pause), bef);
                }
                in_ce(&mut b, now, &d); now += 10 * sc; let raw = packet(&mut b, now); let fb = seg_b(&raw);
                assert_ne!(fb.header.flags & ECE, 0); a.input(now, &fb).unwrap();
                iv = if iv == 0 { a.rto() } else { (iv * 2).min(60_000_000 * sc) };
                assert!(a.rto() <= 2000 * sc && (a.ecn_backoff, a.ecn_pause, a.congestion.cwnd(), a.consecutive_timeouts, a.loss_timer) == (Some((a.snd_nxt, iv)), Some(now + iv), 64, 0, None));
                a.write(&[2; 64]).unwrap(); let snap = (a.ecn_backoff, a.ecn_pause, a.rto_deadline);
                a.input(now + sc, &fb).unwrap(); let mut cd = seg_b(&raw); cd.header.flags &= !ECE; a.input(now + sc, &cd).unwrap();
                if let Some(old) = &prev { let mut s = seg_b(old); a.input(now + sc, &s).unwrap(); s.header.flags &= !ECE; a.input(now + sc, &s).unwrap(); }
                assert_eq!((a.ecn_backoff, a.ecn_pause, a.rto_deadline), snap); prev = Some(raw);
                let dl = now + iv; no_tx(&mut a, dl - 1); a.timeout(dl).unwrap(); assert_eq!((a.ecn_pause, a.ecn_backoff), (None, snap.0));
                small_noop(&mut a, dl, 20, |a| (a.snd_nxt, a.ecn_backoff, a.ecn_cwr_pending, a.now)); now = dl;
            }
            assert_eq!(iv, 60_000_000 * sc); let d = del_p(&mut a, &mut b, now); assert!(d.flags() & CWR != 0 && !b.ecn_echo);
            now += 10 * sc; b.immediate_ack(); deliver(&mut b, &mut a, now); assert_eq!((a.ecn_backoff, a.ecn_pause), (None, None));
            a.congestion.on_timeout(64, s_add(a.snd_una, u32::MAX)); a.write(&[3; 64]).unwrap(); deliver_ce(&mut a, &mut b, now);
            now += 10 * sc; deliver(&mut b, &mut a, now); assert_eq!((a.ecn_backoff, a.ecn_pause), (Some((a.snd_nxt, a.rto())), Some(now + a.rto())));
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Setup/opt-out evidence: exact SYN/SYN-ACK flag interpretation, plain setup forbids ECT, all SYN-ACK ECE/CWR forms are asserted. Earlier receive commitment is separately retained.
//# * A host MUST NOT set ECT on data packets unless it has sent at
//# least one ECN-setup SYN or ECN-setup SYN-ACK packet, and has
//# received at least one ECN-setup SYN or ECN-setup SYN-ACK packet,
//# and has sent no non-ECN-setup SYN or non-ECN-setup SYN-ACK
//# packet.
// Actor/condition: TCP sender; ECT eligibility after bilateral setup with no local plain setup.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Setup/opt-out evidence: exact SYN/SYN-ACK flag interpretation, plain setup forbids ECT, all SYN-ACK ECE/CWR forms are asserted. Earlier receive commitment is separately retained.
//# If a host has received at least one non-ECN-setup SYN
//# or non-ECN-setup SYN-ACK packet, then it SHOULD NOT set ECT on
//# data packets.
// Actor/condition: TCP sender; received any plain setup packet.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Negotiated receive commitment gates CE handling after sequence/control/ACK validation, including exact-sequence zero-window probes without receive credit. Tests cover normal CE, repeated feedback, fallback commitment, invalid packets and ECN-off receive.
//# * If a host has sent at least one ECN-setup SYN or ECN-setup SYN-
//# ACK packet, and has received no non-ECN-setup SYN or non-ECN-
//# setup SYN-ACK packet, then if that host receives TCP data
//# packets with ECT and CE codepoints set in the IP header, then
//# that host MUST process these packets as specified for an ECN-
//# capable connection.
// Actor/condition: TCP receiver; sent setup and received no plain setup; ECN data received.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Setup/opt-out evidence: exact SYN/SYN-ACK flag interpretation, plain setup forbids ECT, all SYN-ACK ECE/CWR forms are asserted. Earlier receive commitment is separately retained.
//# * A host that is not willing to use ECN on a TCP connection SHOULD
//# clear both the ECE and CWR flags in all non-ECN-setup SYN and/or
//# SYN-ACK packets that it sends to indicate this unwillingness.
// Actor/condition: TCP setup sender; unwilling to use ECN.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Setup/opt-out evidence: exact SYN/SYN-ACK flag interpretation, plain setup forbids ECT, all SYN-ACK ECE/CWR forms are asserted. Earlier receive commitment is separately retained.
//# Receivers MUST correctly handle all forms of the non-ECN-setup
//# SYN and SYN-ACK packets.
// Actor/condition: TCP setup receiver; any non-ECN-setup SYN/SYN-ACK flag combination.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Explicit receive commitment assertion after delayed setup SYN-ACK and local plain-SYN fallback; sender no longer sets ECT, receiver still latches CE.
//# However, the commitment to respond appropriately to incoming packets with the CE codepoint set remains even if the TCP sender in a later transmission, within this TCP connection, sends a SYN packet without ECE and CWR set.
// Actor/condition: TCP endpoint; ECN setup followed by local plain-SYN fallback.
fn ecn_fallback_retains_receive_commitment() {
    let cfg = config(1024, 64);
    let mut a = Connection::active(tuple(), cfg.clone(), 10, 0).unwrap();
    let mut b = Connection::passive(reverse(tuple()), cfg, 900, 0, &seg_a(&packet(&mut a, 0))).unwrap();
    let sa = tx(&mut b, 0); a.timeout(1_000_000).unwrap(); packet(&mut a, 1_000_000);
    in_pkt(&mut a, 1_000_000, &sa); deliver(&mut a, &mut b, 1_000_000);
    assert_eq!((a.ecn_send(), a.ecn_feedback()), (false, true));
    b.write(&[0; 64]).unwrap(); deliver_ce(&mut b, &mut a, 1_000_001);
    assert_eq!((b.last_output_ecn(), a.ecn_echo), (2, true));
}
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Setup/opt-out evidence: exact SYN/SYN-ACK flag interpretation, plain setup forbids ECT, all SYN-ACK ECE/CWR forms are asserted. Earlier receive commitment is separately retained.
//# * A host MUST NOT set ECT on data packets unless it has sent at
//# least one ECN-setup SYN or ECN-setup SYN-ACK packet, and has
//# received at least one ECN-setup SYN or ECN-setup SYN-ACK packet,
//# and has sent no non-ECN-setup SYN or non-ECN-setup SYN-ACK
//# packet.
// Actor/condition: TCP sender; ECT eligibility after bilateral setup with no local plain setup.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Setup/opt-out evidence: exact SYN/SYN-ACK flag interpretation, plain setup forbids ECT, all SYN-ACK ECE/CWR forms are asserted. Earlier receive commitment is separately retained.
//# If a host has received at least one non-ECN-setup SYN
//# or non-ECN-setup SYN-ACK packet, then it SHOULD NOT set ECT on
//# data packets.
// Actor/condition: TCP sender; received any plain setup packet.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Setup/opt-out evidence: exact SYN/SYN-ACK flag interpretation, plain setup forbids ECT, all SYN-ACK ECE/CWR forms are asserted. Earlier receive commitment is separately retained.
//# * A host that is not willing to use ECN on a TCP connection SHOULD
//# clear both the ECE and CWR flags in all non-ECN-setup SYN and/or
//# SYN-ACK packets that it sends to indicate this unwillingness.
// Actor/condition: TCP setup sender; unwilling to use ECN.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Setup/opt-out evidence: exact SYN/SYN-ACK flag interpretation, plain setup forbids ECT, all SYN-ACK ECE/CWR forms are asserted. Earlier receive commitment is separately retained.
//# Receivers MUST correctly handle all forms of the non-ECN-setup
//# SYN and SYN-ACK packets.
// Actor/condition: TCP setup receiver; any non-ECN-setup SYN/SYN-ACK flag combination.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1.2
//= type=test
//= reason=Exact flag-combination assertion enables ECN only for ECE-only SYN-ACK, rejecting reflected ECE|CWR.
//# the sending TCP correctly interprets a receiver's reflection of its own flags in the Reserved field as an indication that the receiver is not ECN-capable.
// Actor/condition: TCP endpoint; SYN-ACK reflects both ECE/CWR.
#[test]
fn ecn_setup_output_is_atomic_and_synack_flags_are_not_echoed_reserved_bits() {
    for f in [0, ECE, CWR, ECE | CWR] {
        let cfg = config(1024, 64); let mut a = Connection::active(tuple(), cfg.clone(), 10, 0).unwrap();
        small_tx(&mut a, 1, 19); assert_eq!((a.ecn_sent_setup, a.ecn_sent_plain, a.last_output_ecn()), (false, false, 0));
        let mut b = Connection::passive(reverse(tuple()), cfg, 900, 1, &seg_a(&packet(&mut a, 1))).unwrap();
        let raw = packet(&mut b, 1); let mut s = seg_b(&raw); s.header.flags = SYN | ACK | f;
        a.input(1, &s).unwrap(); assert_eq!(a.ecn_send(), f == ECE);
        send_w(&mut a, 1, &[1; 64]); assert_eq!(a.last_output_ecn(), if f == ECE { 2 } else { 0 });
    }
    // Passive Classic ECN receiver handles all 3 non-ECN-setup SYN forms (0, SYN|ECE, SYN|CWR)
    // with a plain SYN-ACK (!ECE && !CWR) and non-ECN mode, and only negotiates on SYN|ECE|CWR.
    for f in [0, ECE, CWR, ECE | CWR] {
        let cfg = config(1024, 64);
        let mut a = Connection::active(tuple(), cfg.clone(), 10, 0).unwrap();
        let syn_raw = packet(&mut a, 1);
        let mut syn = seg_a(&syn_raw);
        syn.header.flags = SYN | f;
        let mut b = Connection::passive(reverse(tuple()), cfg, 900, 1, &syn).unwrap();
        let sa = tx(&mut b, 1);
        let expect_ecn = f == (ECE | CWR);
        assert_eq!(
            (sa.flags() & (SYN | ACK | ECE | CWR), b.last_output_ecn()),
            (SYN | ACK | if expect_ecn { ECE } else { 0 }, 0)
        );
        in_pkt(&mut a, 2, &sa);
        deliver(&mut a, &mut b, 2);
        assert_eq!(
            (b.state(), b.ecn_send(), b.ecn_feedback()),
            (State::Established, expect_ecn, expect_ecn)
        );
        send_w(&mut b, 3, &[2; 64]);
        assert_eq!(b.last_output_ecn(), if expect_ecn { 2 } else { 0 });
        let d = send_w(&mut a, 4, &[3; 64]);
        in_ce(&mut b, 4, &d);
        assert_eq!(b.ecn_echo, expect_ecn);
        b.immediate_ack();
        let ak = tx(&mut b, 4);
        assert_eq!((ak.flags() & ECE != 0, b.last_output_ecn()), (expect_ecn, 0));
    }
}

#[test]
fn shrink_silence_times_out_from_first_committed_unanswered_retransmission() {
    for iss in [100, u32::MAX - 4] {
        let (mut a, _) = pair(cfg_with(64, 8, |c| c.user_timeout_us = 5_000_000), iss);
        send_w(&mut a, 40, b"abcdefgh"); let (seq, una) = (s_add(a.receive.next(), 1), a.snd_una);
        inject(&mut a, 50, seq, una, ACK, 3, b""); no_tx(&mut a, 60); assert_eq!(a.shrink_unanswered_since, None);
        let w = fire_dl(&mut a); assert_eq!(a.user_deadline(), None);
        small_noop(&mut a, w + 1, 22, |a| (a.now, a.next_deadline(), a.retx_pending, a.shrink_unanswered_since));
        let sent = w + 6_000_000; a.timeout(sent).unwrap(); assert_eq!(a.state(), State::Established); packet(&mut a, sent);
        let dl = sent + 5_000_000; assert_eq!((a.shrink_unanswered_since, a.user_deadline()), (Some(sent), Some(dl)));
        let w = fire_dl(&mut a); assert!(w < dl); packet(&mut a, w);
        assert_eq!((a.shrink_unanswered_since, a.user_deadline()), (Some(sent), Some(dl)));
        for (s, k) in [(seq, s_add(una, u32::MAX)), (a.receive.next(), una)] {
            inject(&mut a, w + 1, s, k, ACK, 64, b""); assert_eq!((a.shrink_unanswered_since, a.user_deadline(), a.snd_wnd), (Some(sent), Some(dl), 3));
        }
        assert_eq!(a.next_deadline(), Some(dl)); a.timeout(dl - 1).unwrap(); assert_eq!(a.state(), State::Established);
        a.timeout(dl).unwrap(); assert_eq!((a.close_reason(), a.shrink_unanswered_since), (Some(CloseReason::TimedOut), None));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1.1
//= type=test
//= reason=Optional timeout fallback selected; asserts plain setup after timeout and ECT suppression, retaining earlier receive commitment. No RST-triggered retry claim.
//# A host that receives no reply to an ECN-setup SYN within the normal
//# SYN retransmission timeout interval MAY resend the SYN and any
//# subsequent SYN retransmissions with CWR and ECE cleared.
// Actor/condition: TCP setup initiator/responder; no setup reply before SYN retransmission timeout.
fn ecn_synack_timeout_fallback_and_invalid_handshake_ack() {
    let cfg = config(1024, 64); let mut a = Connection::active(tuple(), cfg.clone(), 10, 0).unwrap();
    let syn = tx(&mut a, 0); let mut b = Connection::passive(reverse(tuple()), cfg, 900, 0, &seg_a(&syn.raw)).unwrap();
    packet(&mut b, 0); let mut inv = seg_a(&syn.raw); (inv.header.flags, inv.header.acknowledgment) = (SYN | ACK, 123);
    b.input(0, &inv).unwrap(); assert!(!b.ecn_peer_plain); b.timeout(1_000_000).unwrap();
    let fb = del_p(&mut b, &mut a, 1_000_000); assert_eq!(fb.flags(), SYN | ACK);
    deliver(&mut a, &mut b, 1_000_000); assert_eq!((a.ecn_send(), b.ecn_send(), b.ecn_feedback()), (false, false, true));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.3
//= type=test
//= reason=Dropped feedback/repeated echo, unmarked CWR clearing, subsequent CE and CE-marked CWR assertions establish latch behavior. Erratum 3639 clarifies CWR-before-CE; reordered older CWR is guarded by CE epoch sequence.
//# After a TCP receiver sends an ACK packet with the ECN-Echo bit set, that TCP receiver continues to set the ECN-Echo flag in all the ACK packets it sends (whether they acknowledge CE data packets or non-CE data packets) until it receives a CWR packet (a packet with the CWR flag set). After the receipt of the CWR packet, acknowledgments for subsequent non-CE data packets do not have the ECN-Echo flag set.
// Actor/condition: TCP endpoint; echo persistence until CWR and later CE.
fn ecn_reordered_cwr_cannot_clear_newer_ce() {
    let (mut a, mut b) = pair(config(1024, 64), u32::MAX - 127); a.write(&[1; 192]).unwrap();
    let pkts = tx_n(&mut a, 40, 3); b.input_with_traffic_class(40, 3, &seg_a(&pkts[2])).unwrap();
    let mut old = seg_a(&pkts[1]); old.header.flags |= CWR; b.input(40, &old).unwrap();
    assert!(b.ecn_echo && tx(&mut b, 40).flags() & ECE != 0);
}
/// As in Linux's `tcp_ecn_accept_cwr`: a sender that has cut its window may have no more than one packet
/// out, so its data does not wait for the application or the delay.
#[test]
fn data_with_cwr_is_acked_at_once() {
    for (flags, second, acked) in [(ACK | PSH, &[1; 20][..], false), (ACK | PSH | CWR, &[1; 20], true), (ACK | CWR, b"", false)] {
        for unread_first in [false, true] {
            let (_, mut b) = pair(config(1024, 64), 100);
            assert!(b.classic_ecn_feedback());
            let ack = b.snd_nxt;
            if unread_first {
                let seq = b.receive.next();
                inject(&mut b, 40, seq, ack, ACK | PSH, 1024, &[1; 20]);
                no_tx(&mut b, 40);
            }
            let seq = b.receive.next();
            inject(&mut b, 50, seq, ack, flags, 1024, second);
            assert_eq!(b.ack_pending, acked, "flags {flags:#x}, {} octets, one unread before {unread_first}", second.len());
            if acked {
                tx(&mut b, 50);
                assert_eq!(b.last_ack_sent, b.receive.next());
            }
            no_tx(&mut b, 50);
        }
    }
}
#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=First-fresh CWR tests cover RTO, Reno/NewReno fast retransmit, SACK and RACK/PRR reductions; TLP repaired-loss trace asserts CWR only after actual reduction. ECN and idle tests plus shared successful fresh-data commit cover other causes and failed encoding.
//# When an ECN-Capable TCP sender reduces its congestion window for any reason (because of a retransmit timeout, a Fast Retransmit, or in response to an ECN Notification), the TCP sender sets the CWR flag in the TCP header of the first new data packet sent after the window reduction.
// Actor/condition: TCP endpoint; any reduction cause including timeout, fast retransmit and ECN.
fn ecn_idle_window_reduction_signals_cwr_on_committed_fresh_data() {
    let (mut a, mut b) = pair(config(1024, 64), 10); a.write(&[0; 64]).unwrap(); deliver(&mut a, &mut b, 40);
    b.timeout(200_040).unwrap(); deliver(&mut b, &mut a, 200_040); assert!(a.congestion.cwnd() > a.initial_window());
    a.write(&[0; 64]).unwrap(); let now = 200_040 + a.rto(); small_noop(&mut a, now, 19, |a| a.congestion.cwnd());
    assert_eq!((tx(&mut a, now).flags() & CWR != 0, a.congestion.cwnd(), a.last_output_ecn()), (true, a.initial_window(), 2));
}

//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//# * If a host ever sets the ECT codepoint on a data packet, then that host MUST correctly set/clear the CWR TCP bit on all subsequent packets in the connection.

//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//# When an ECN-Capable TCP sender reduces its congestion window for any reason (because of a retransmit timeout, a Fast Retransmit, or in response to an ECN Notification), the TCP sender sets the CWR flag in the TCP header of the first new data packet sent after the window reduction.
#[test]
fn ecn_rack_retransmission_lost_arms_cwr_for_next_fresh_data() {
    for iss in [0, u32::MAX - 4999] {
        for timer_driven in [false, true] {
            let mut a = rack_flight(iss);
            a.config.prr = false;
            a.config.nagle = false;
            let base = s_add(a.iss, 1);
            assert!(a.ecn_send() && a.classic_ecn_feedback());

            // Enter SACK/RACK recovery without PRR and emit retransmissions for segs 0 and 1.
            if timer_driven {
                rack_sack(&mut a, 200_000, 0, &[(3000, 10_000)]);
            } else {
                rack_sack(&mut a, 200_000, 0, &[(2000, 10_000)]);
            }
            assert!(a.sack_recovery.is_some() && a.prr.is_none() && a.ecn_cwr_pending);
            let initial_ssthresh = a.congestion.ssthresh();
            assert_eq!(initial_ssthresh, 5000);

            let r0 = tx(&mut a, 225_000);
            assert_eq!((r0.seq(), r0.flags() & CWR, a.last_output_ecn(), a.ecn_cwr_pending), (s_u(base, 0), 0, 0, true));
            let r1 = tx(&mut a, 226_000);
            assert_eq!((r1.seq(), r1.flags() & CWR, a.last_output_ecn(), a.ecn_cwr_pending), (s_u(base, 1000), 0, 0, true));

            if timer_driven {
                // Deliver non-retransmitted seg 2 below fack so RACK observes reordering and arms a reorder timer.
                rack_sack(&mut a, 227_000, 0, &[(2000, 10_000)]);
                assert!(a.rack.reordering_seen_for_test());
            }

            // Emit the initial recovery CWR on a fresh segment while staying in SACK recovery.
            a.write(&[0xAA; 1000]).unwrap();
            let fresh1 = tx(&mut a, 227_000);
            assert_eq!(
                (fresh1.seq(), fresh1.flags() & CWR != 0, a.last_output_ecn(), a.ecn_cwr_pending),
                (s_u(base, 10_000), true, 2, false)
            );
            assert!(a.sack_recovery.is_some() && a.prr.is_none());

            // SACK seg 1's retransmission so detect_rack marks seg 0's retransmission lost (ACK-driven or RACK-timer-driven).
            rack_sack(&mut a, 326_000, 0, &[(1000, 10_000)]);
            let now_lost = if timer_driven {
                assert_eq!((a.congestion.ssthresh(), a.ecn_cwr_pending), (initial_ssthresh, false));
                let dl = a.rack.deadline.expect("RACK reorder timer must be armed for lost retransmission");
                assert!(dl > 326_000 && a.loss_timer == Some((LossTimer::Rack, dl)));
                a.timeout(dl - 1).unwrap();
                assert_eq!((a.congestion.ssthresh(), a.ecn_cwr_pending), (initial_ssthresh, false));
                a.timeout(dl).unwrap();
                dl
            } else {
                326_000
            };

            assert!(a.congestion.ssthresh() < initial_ssthresh && a.congestion.cwnd() < initial_ssthresh);
            assert!(a.ecn_cwr_pending, "detect_rack -> retransmission_lost must arm ecn_cwr_pending");

            // Retransmitting seg 0 again must be Not-ECT, omit CWR, and preserve ecn_cwr_pending.
            let r0_again = tx(&mut a, now_lost);
            assert_eq!(
                (r0_again.seq(), r0_again.flags() & CWR, a.last_output_ecn(), a.ecn_cwr_pending),
                (s_u(base, 0), 0, 0, true)
            );

            // Exit recovery and transmit two fresh segments: first MUST set CWR, second MUST clear CWR.
            let nxt = a.snd_nxt;
            sack_ack(&mut a, now_lost + 1, nxt, &[]);
            assert!(a.sack_recovery.is_none());
            a.write(&[0xBB; 2000]).unwrap();
            let fresh2 = tx(&mut a, now_lost + 2);
            assert_eq!(
                (fresh2.seq(), fresh2.flags() & CWR != 0, a.last_output_ecn(), a.ecn_cwr_pending),
                (s_u(base, 11_000), true, 2, false)
            );
            let fresh3 = tx(&mut a, now_lost + 3);
            assert_eq!(
                (fresh3.seq(), fresh3.flags() & CWR, a.last_output_ecn()),
                (s_u(base, 12_000), 0, 2)
            );
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1.1
//= type=test
//# We note that in this case, following the procedures above, neither Host A nor Host B may set the ECT bit on data packets.
#[test]
fn ecn_fallback_four_step_syn_received_disables_ect_both_peers() {
    for iss in [10, u32::MAX - 63] {
        let cfg = config(1024, 64);

        // (1) Host A sends an ECN-setup SYN (ECE | CWR).
        let mut a = Connection::active(tuple(), cfg.clone(), iss, 0).unwrap();
        let syn1 = tx(&mut a, 0);
        assert_eq!(
            (syn1.flags() & (SYN | ACK | ECE | CWR), a.last_output_ecn()),
            (SYN | ECE | CWR, 0)
        );

        // (2) Host B replies with an ECN-setup SYN-ACK (ECE), which is dropped.
        let mut b = Connection::passive(reverse(tuple()), cfg, 900, 0, &seg_a(&syn1.raw)).unwrap();
        assert_eq!(b.state(), State::SynReceived);
        let sa1 = tx(&mut b, 0);
        assert_eq!(
            (sa1.flags() & (SYN | ACK | ECE | CWR), b.last_output_ecn()),
            (SYN | ACK | ECE, 0)
        );

        // (3) Host A times out and retransmits a plain non-ECN-setup SYN (!ECE && !CWR) to Host B in SynReceived.
        let dl = fire_rto(&mut a);
        let syn2 = tx(&mut a, dl);
        assert_eq!(
            (syn2.seq(), syn2.flags() & (SYN | ACK | ECE | CWR), a.last_output_ecn()),
            (syn1.seq(), SYN, 0)
        );
        in_pkt(&mut b, dl, &syn2);
        assert_eq!(b.state(), State::SynReceived);

        // (4) Host B replies with a plain SYN-ACK (!ECE && !CWR) and both peers send Not-ECT on data packets.
        let sa2 = tx(&mut b, dl);
        assert_eq!(
            (sa2.flags() & (SYN | ACK | ECE | CWR), b.last_output_ecn()),
            (SYN | ACK, 0)
        );
        in_pkt(&mut a, dl, &sa2);
        let ack3 = tx(&mut a, dl);
        assert_eq!((ack3.flags() & (SYN | ACK | ECE | CWR), a.last_output_ecn()), (ACK, 0));
        in_pkt(&mut b, dl, &ack3);

        assert_eq!((a.state(), b.state()), (State::Established, State::Established));
        assert_eq!((a.ecn_send(), b.ecn_send()), (false, false));

        a.write(&[1; 64]).unwrap();
        let da = del_p(&mut a, &mut b, dl + 1);
        assert_eq!((a.last_output_ecn(), da.flags() & (ECE | CWR)), (0, 0));
        read_eq(&mut b, &[1; 64]);

        b.write(&[2; 64]).unwrap();
        let db = del_p(&mut b, &mut a, dl + 2);
        assert_eq!((b.last_output_ecn(), db.flags() & (ECE | CWR)), (0, 0));
        read_eq(&mut a, &[2; 64]);
    }
}

//= https://www.rfc-editor.org/rfc/rfc3168#section-18.2
//= type=test
//# However, to be accepted by the data sender, such a spoofed acknowledgement packet would have to have the correct 32- bit sequence number as well as a valid acknowledgement number.
#[test]
fn ecn_spoofed_ece_requires_valid_seq_and_ack() {
    for iss in [100, u32::MAX - 63] {
        let (mut a, mut b) = pair(config(1024, 64), iss);
        a.write(&[1; 64]).unwrap();
        deliver(&mut a, &mut b, 40);
        b.immediate_ack();
        deliver(&mut b, &mut a, 41);
        assert_eq!(a.flight(), 0);

        send_n(&mut a, 42, 2, 256, 4);
        assert_eq!(a.flight(), 256);
        assert!(a.ecn_send() && a.classic_ecn_feedback() && !a.ecn_cwr_pending);

        let (cwnd, una, nxt, rcv_nxt, rcv_wnd, oldest_ack) = (
            a.congestion.cwnd(),
            a.snd_una,
            a.snd_nxt,
            a.receive.next(),
            a.receive_window(),
            a.ack_min_peek(),
        );
        assert!(rcv_wnd > 0);

        // Spoofed ECE packets:
        // (a) out-of-window low/high SEG.SEQ + valid SEG.ACK,
        // (b) ACK=0 with ECE=1 + valid SEG.SEQ/SEG.ACK,
        // (c) RFC 5961 invalid SEG.ACK < oldest_ack + valid SEG.SEQ,
        // (d) old SEG.ACK < SND.UNA and future SEG.ACK > SND.NXT + valid SEG.SEQ.
        let spoofed = [
            (s_add(rcv_nxt, u32::MAX), nxt, ACK | ECE),
            (s_add(rcv_nxt, rcv_wnd + 1), nxt, ACK | ECE),
            (rcv_nxt, nxt, ECE),
            (rcv_nxt, s_add(oldest_ack, u32::MAX), ACK | ECE),
            (rcv_nxt, s_add(una, u32::MAX), ACK | ECE),
            (rcv_nxt, s_add(nxt, 1), ACK | ECE),
        ];
        for (i, (seq, ack, flags)) in spoofed.into_iter().enumerate() {
            let t = 50 + i as u64;
            inject(&mut a, t, seq, ack, flags, 1024, b"");
            assert_eq!(
                (a.congestion.cwnd(), a.ecn_cwr_pending, a.snd_una),
                (cwnd, false, una),
                "spoofed ECE case {i} must leave cwnd and ecn_cwr_pending unchanged"
            );
            let _ = drain_pkts(&mut a, t);
        }

        // Control: valid SEG.SEQ and valid SEG.ACK with ACK|ECE reduces cwnd and arms CWR.
        inject(&mut a, 60, rcv_nxt, nxt, ACK | ECE, 1024, b"");
        assert!(a.congestion.cwnd() < cwnd && a.ecn_cwr_pending && a.snd_una == nxt);
        a.write(&[3; 64]).unwrap();
        let cwr = tx(&mut a, 61);
        assert_eq!((cwr.flags() & CWR != 0, a.last_output_ecn(), a.ecn_cwr_pending), (true, 2, false));
    }
}

//= https://www.rfc-editor.org/rfc/rfc3168#section-18.2
//= type=test
//# Packets with a spoofed IP source address of the TCP data sender could include the CWR bit set. Again, to be accepted, such a packet would have to have a valid sequence number.
#[test]
fn ecn_spoofed_cwr_requires_valid_seq_and_ack() {
    for iss in [100, u32::MAX - 63] {
        let (mut a, mut b) = pair(config(1024, 64), iss);
        let d = send_w(&mut a, 40, &[1; 64]);
        in_ce(&mut b, 40, &d);
        assert!(b.ecn_echo);
        let ece_ack = tx(&mut b, 40);
        assert_ne!(ece_ack.flags() & ECE, 0);

        let (rcv_nxt, rcv_wnd, nxt, oldest_ack) = (
            b.receive.next(),
            b.receive_window(),
            b.snd_nxt,
            b.ack_min_peek(),
        );
        assert!(rcv_wnd > 0);

        // Inject spoofed plain ACK|CWR and data+CWR with out-of-window low/high SEG.SEQ
        // and invalid ACK (ACK=0, SEG.ACK < oldest_ack, SEG.ACK > SND.NXT).
        let spoofed: [(Seq, Seq, u8, &[u8]); 10] = [
            (s_add(rcv_nxt, u32::MAX), nxt, ACK | CWR, b""),
            (s_add(rcv_nxt, 0u32.wrapping_sub(32)), nxt, ACK | CWR, &[9; 16]),
            (s_add(rcv_nxt, rcv_wnd + 1), nxt, ACK | CWR, b""),
            (s_add(rcv_nxt, rcv_wnd), nxt, ACK | CWR, &[9; 16]),
            (rcv_nxt, nxt, CWR, b""),
            (rcv_nxt, nxt, CWR, &[9; 16]),
            (rcv_nxt, s_add(oldest_ack, u32::MAX), ACK | CWR, b""),
            (rcv_nxt, s_add(oldest_ack, u32::MAX), ACK | CWR, &[9; 16]),
            (rcv_nxt, s_add(nxt, 1), ACK | CWR, b""),
            (rcv_nxt, s_add(nxt, 1), ACK | CWR, &[9; 16]),
        ];
        for (i, (seq, ack, flags, payload)) in spoofed.into_iter().enumerate() {
            let t = 50 + i as u64;
            inject(&mut b, t, seq, ack, flags, 1024, payload);
            assert!(b.ecn_echo, "spoofed CWR case {i} must not clear ecn_echo");
            assert_eq!(b.receive.next(), rcv_nxt, "spoofed CWR case {i} must not advance RCV.NXT");
            for p in drain_pkts(&mut b, t) {
                assert_ne!(p.flags() & ECE, 0, "challenge/ack after spoofed CWR case {i} must keep ECE set");
            }
            b.immediate_ack();
            let resp = tx(&mut b, t);
            assert_ne!(resp.flags() & ECE, 0, "subsequent ACK after spoofed CWR case {i} must keep ECE set");
        }

        // Control: valid SEG.SEQ and valid SEG.ACK with ACK|CWR clears ecn_echo.
        inject(&mut b, 70, rcv_nxt, nxt, ACK | CWR, 1024, b"");
        assert_eq!((b.ecn_echo, b.ecn_ce_end), (false, None));
        b.immediate_ack();
        assert_eq!(tx(&mut b, 70).flags() & ECE, 0);
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.2
//= type=test
//# A TCP endpoint MAY implement PUSH flags on SEND calls (MAY-15).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.2
//= type=test
//# When an application issues a series of SEND calls without setting the PUSH
//# flag, the TCP implementation MAY aggregate the data internally without
//# sending it (MAY-16).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.2
//= type=test
//= reason=Explicit PUSH marks survive packetization and partial acknowledgment; Nagle still applies.
//# If the PUSH flag is set, the application intends the data to be transmitted promptly to
//# the receiver, and the PSH bit will be set in the last TCP segment created from the
//# buffer.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.2
//= type=test
//# The PSH bit is not a record marker and is independent of segment
//# boundaries.
#[test]
fn explicit_push_aggregates_crosses_marks_and_retransmits_after_partial_ack() {
    let (mut a, _) = pair(config(16, 8), u32::MAX - 3); a.set_nagle(false);
    a.write_with_push(b"ab", false).unwrap(); no_tx(&mut a, 40);
    a.write_with_push(b"cd", true).unwrap(); a.write_with_push(b"efghij", false).unwrap();
    small_noop(&mut a, 40, 27, |a| (a.snd_nxt, a.send.len(), a.next_deadline()));
    let s = tx(&mut a, 40); assert_eq!((&s.p[..], s.flags() & PSH != 0), (&b"abcdefgh"[..], true));
    for (t, off, want) in [(50, 2, &b"cdefgh"[..]), (65, 4, &b"gh"[..])] {
        ack_b_off(&mut a, t, off, 16); a.retx_pending = true; let s = tx(&mut a, t + 1); assert_eq!((&s.p[..], s.flags() & PSH != 0), (want, true));
    }
    ack_nxt(&mut a, 70, 16); no_tx(&mut a, 80); a.write_with_push(b"", true).unwrap();
    let s = tx(&mut a, 80); assert_eq!((&s.p[..], s.flags() & PSH != 0), (&b"ij"[..], true));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.2
//= type=test
//= reason=Tests automatic-PUSH write packetization and deadline-serviced aggregation; explicit PUSH is implemented, so the conditional is not a claim about write_with_push(false).
//# If
//# PUSH flags are not implemented, then the sending TCP peer: (1) MUST
//# NOT buffer data indefinitely (MUST-60), and (2) MUST set the PSH bit
//# in the last buffered segment (i.e., when there is no more queued data
//# to be sent) (MUST-61).
fn automatic_push_final_segment_partial_write_and_bounded_aggregation() {
    let (mut a, _) = pair(config(10, 8), 100); a.set_nagle(false);
    assert_eq!((a.write(b"abcdefghijkl"), a.write_with_push(b"x", false)), (Ok(10), Err(Error::WouldBlock)));
    for (e, p) in [(&b"abcdefgh"[..], false), (&b"ij"[..], true)] { let s = tx(&mut a, 40); assert_eq!((&s.p[..], s.flags() & PSH != 0), (e, p)); }
    let (mut a, _) = pair(config(16, 8), 100); a.write_with_push(b"abc", false).unwrap(); no_tx(&mut a, 40);
    let dl = a.sws_deadline.unwrap(); a.timeout(dl).unwrap(); assert_eq!(&tx(&mut a, dl).p[..], b"abc");
    let (mut a, _) = pair(config(16, 8), 100); a.write_with_push(b"abc", false).unwrap(); a.shutdown().unwrap();
    let s = tx(&mut a, 40); assert_eq!((&s.p[..], s.flags() & FIN != 0), (&b"abc"[..], true));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.7
//= type=test
//# The FLUSH call MAY be implemented (MAY-14).
fn flush_retains_advertised_urgency_and_push_after_partial_ack() {
    let (mut a, _) = pair(config(16, 8), u32::MAX - 3);
    a.write_with_push(b"ab", true).unwrap(); a.write_urgent(b"cdefghijklmnop").unwrap(); packet(&mut a, 40);
    ack_b_off(&mut a, 50, 2, 6); let (nx, ue) = (a.snd_nxt, s_add(a.send_base, 14));
    assert_eq!((a.flush(), a.send.len(), a.snd_nxt, a.snd_up, a.advertised_snd_up, a.take_events().writable, a.send_admission_room(None)), (Ok(0), 14, nx, Some(ue), Some(ue), false, 2));
    a.retx_pending = true; let s = tx(&mut a, 60); assert_eq!((&s.p[..], s.flags() & PSH != 0, s.h.urgent_pointer), (&b"cdefgh"[..], true, 14));
    ack_a(&mut a, 70, nx, 16); assert_eq!(&tx(&mut a, 71).p[..], b"ijklmnop");
    ack_a(&mut a, 72, ue, 16); assert_eq!(a.advertised_snd_up, None);
    let nx = a.snd_nxt; let s = send_w(&mut a, 80, b"new");
    assert_eq!((s.seq(), &s.p[..], s.flags() & (PSH | URG)), (nx.0, &b"new"[..], PSH));
    a.shutdown().unwrap(); assert_eq!(a.flush(), Err(Error::InvalidState)); a.abort(); assert_eq!(a.flush(), Err(Error::InvalidState));
    let mut a = Connection::active(tuple(), config(16, 8), 100, 0).unwrap(); a.write_urgent(b"queued").unwrap();
    assert_eq!((a.flush(), a.snd_nxt, a.snd_up), (Ok(6), Seq(100), None)); a.write(b"new").unwrap(); packet(&mut a, 0); assert_eq!(a.snd_nxt, Seq(101));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.7
//= type=test
//# The FLUSH call MAY be implemented (MAY-14).
fn flush_cannot_reclassify_replacement_bytes_as_urgent_at_peer() {
    for iss in [100, u32::MAX - 3] {
        let (mut a, mut b) = pair(config(16, 8), iss); a.write_urgent(b"abcdefghijklmnop").unwrap();
        assert_eq!(del_p(&mut a, &mut b, 40).h.urgent_pointer, 16);
        assert_eq!((a.flush(), a.write(b"ordinary")), (Ok(0), Err(Error::WouldBlock)));
        read_eq(&mut b, b"abcdefgh"); assert_eq!(b.urgent_remaining(), 8); deliver(&mut b, &mut a, 50);
        assert_eq!((a.write(b"ordinary"), &del_p(&mut a, &mut b, 60).p[..]), (Ok(8), &b"ijklmnop"[..]));
        read_eq(&mut b, b"ijklmnop"); assert_eq!(b.urgent_remaining(), 0); deliver(&mut b, &mut a, 70);
        let s = del_p(&mut a, &mut b, 80); assert_eq!((&s.p[..], s.flags() & URG, b.urgent_remaining(), a.send.capacity()), (&b"ordinary"[..], 0, 0, 16));
        read_eq(&mut b, b"ordinary");
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.7
//= type=test
//# The FLUSH call MAY be implemented (MAY-14).

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.7
//= type=test
//# Some TCP implementations have included a FLUSH call, which will empty
//# the TCP send queue of any data that the user has issued SEND calls
//# for but is still to the right of the current send window.  That is,
//# it flushes as much queued send data as possible without losing
//# sequence number synchronization.
#[test]
fn flush_retains_offered_window_not_congestion_window() {
    for (w, d) in [(8, 4), (12, 0), (16, 0), (0, 12)] {
        let (mut a, _) = pair(config(16, 2), u32::MAX - 3); let base = a.send_base;
        ack_a(&mut a, 40, base, w); assert!(a.snd_wnd == w as u32 && a.congestion.cwnd() < 12);
        a.write(b"abcdefghijkl").unwrap(); assert_eq!(a.flight(), 0); a.take_events();
        assert_eq!((a.flush(), a.send.len(), a.snd_nxt, a.take_events().writable), (Ok(d), 12 - d, base, d != 0));
        ack_a(&mut a, 50, base, 16); let s = send_w(&mut a, 60, b"XY");
        assert_eq!((s.seq(), &s.p[..]), (base.0, if w == 0 { &b"XY"[..] } else { b"ab" }));
    }
}

#[test]
fn flush_shrunk_handshake_and_unadvertised_suffix() {
    for w in [0, 2, 8] {
        let (mut a, _) = pair(config(16, 8), u32::MAX - 3);
        a.write(b"abcdefgh").unwrap(); send_w(&mut a, 40, b"ijklmnop");
        let (nx, ak) = (a.snd_nxt, s_add(a.send_base, 5)); assert_eq!(ak, Seq(2)); ack_a(&mut a, 50, ak, w);
        let ret = 3usize.max(w as usize); assert_eq!((a.flush(), a.send.len(), a.snd_nxt), (Ok(11 - ret), ret, nx));
        ack_a(&mut a, 60, ak, 16); a.retx_pending = true; let s = tx(&mut a, 61);
        assert_eq!((s.seq(), &s.p[..], s.flags() & PSH != 0), (ak.0, &b"fgh"[..], true));
        ack_a(&mut a, 70, nx, 16); let s = send_w(&mut a, 71, b"XY");
        assert_eq!((s.seq(), &s.p[..]), (nx.0, if w == 8 { &b"ijklmXY"[..] } else { b"XY" }));
    }
    for (iss, sent) in [(100, false), (100, true), (u32::MAX, false), (u32::MAX, true)] {
        let mut a = Connection::active(tuple(), config(16, 8), iss, 0).unwrap(); if sent { packet(&mut a, 0); }
        a.write(b"queued").unwrap(); let nx = a.snd_nxt;
        assert_eq!((a.flush(), a.snd_nxt, a.send_base), (Ok(6), nx, Seq(iss).wrapping_add(1)));
        for w in [0, 1, 8] {
            let mut peer = Connection::active(tuple(), config(16, 8), 900, 0).unwrap();
            let raw = packet(&mut peer, 0); let mut syn = seg_a(&raw); syn.header.window = w;
            let mut b = Connection::passive(reverse(tuple()), config(16, 8), iss, 0, &syn).unwrap();
            if sent { packet(&mut b, 0); } assert_eq!(b.state(), State::SynReceived); b.write(b"abcdefghijkl").unwrap();
            let (nx, ret) = (b.snd_nxt, w.saturating_sub(1) as usize);
            assert_eq!((b.flush(), b.send.len(), b.snd_nxt, b.send_base), (Ok(12 - ret), ret, nx, Seq(iss).wrapping_add(1)));
        }
    }
    let (mut a, _) = pair(config(24, 8), u32::MAX - 3); a.write_urgent(b"abcdefghijklmnop").unwrap(); packet(&mut a, 40);
    let cm = a.advertised_snd_up; a.write_urgent(b"qrstuvwx").unwrap(); small_tx(&mut a, 50, 27); assert_eq!(a.advertised_snd_up, cm);
    ack_una(&mut a, 51, 8); assert_eq!((a.flush(), a.send.len(), a.snd_up, a.send.capacity()), (Ok(8), 16, cm, 24));
    let (mut a, _) = pair(config(16, 8), 100); a.write_urgent(b"abcdefghijklmnop").unwrap(); small_tx(&mut a, 40, 27);
    ack_una(&mut a, 41, 0); assert_eq!((a.flush(), a.snd_up, a.advertised_snd_up), (Ok(16), None, None));
    ack_una(&mut a, 42, 16); assert_eq!(send_w(&mut a, 50, b"ordinary").flags() & URG, 0);
    let (mut a, _) = pair(config(131072, 1460), u32::MAX - 100); a.write_urgent(&vec![42; 70000]).unwrap();
    packet(&mut a, 40); packet(&mut a, 50); a.retx_pending = true; packet(&mut a, 60); ack_una(&mut a, 61, 0);
    assert_eq!((a.flush(), a.send.len(), a.snd_up, a.send.capacity()), (Ok(70000 - 65535 - 1460), 65535 + 1460, a.advertised_snd_up, 131072));
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.3
//= type=test
//# A TCP receiver MAY pass a received PSH bit to the application layer
//# via the PUSH flag in the interface (MAY-17), but it is not required
//# (this was clarified in RFC 1122, Section 4.2.2.2).

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.3
//= type=test
//# Reassemble queued incoming segments into receive buffer and return
//# to user.  Mark "push seen" (PUSH) if this is the case.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# Once in the ESTABLISHED state, it is possible to deliver
//# segment data to user RECEIVE buffers.  Data from segments
//# can be moved into buffers until either the buffer is full or
//# the segment is empty.  If the segment empties and carries a
//# PUSH flag, then the user is informed, when the buffer is
//# returned, that a PUSH has been received.
#[test]
fn receive_push_waits_for_gap_and_ignores_duplicate_empty_and_trimmed_marks() {
    let (_, mut b) = pair(config(16, 8), u32::MAX - 2); let st = b.receive.next();
    inject(&mut b, 40, s_add(st, 2), Seq(901), ACK | PSH, 16, b"cd"); assert!(!b.take_events().pushed);
    inject(&mut b, 50, st, Seq(901), ACK, 16, b"ab"); let ev = b.take_events(); assert!(ev.pushed && ev.readable);
    inject(&mut b, 60, s_add(st, 2), Seq(901), ACK | PSH, 16, b"cd"); assert!(!b.take_events().pushed);
    let nx = b.receive.next(); inject(&mut b, 70, nx, Seq(901), ACK | PSH, 16, b""); assert!(!b.take_events().pushed);
    inject(&mut b, 80, nx, Seq(901), ACK | PSH, 16, b"efghijklmnopq"); assert!(!b.take_events().pushed);
    assert_eq!(b.read(&mut [0; 16]), Ok(16)); packet(&mut b, 80); let nx = b.receive.next();
    inject(&mut b, 90, nx, Seq(901), ACK | PSH, 16, b"x"); inject(&mut b, 100, s_add(nx, 1), Seq(901), ACK | PSH, 16, b"y");
    assert!(b.take_events().pushed && !b.take_events().pushed);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.6.1
//= type=test
//# A host MAY implement a "half-duplex" TCP close sequence, so that an
//# application that has called CLOSE cannot continue to read data from
//# the connection (MAY-1).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.6.1
//= type=test
//# If such a host issues a CLOSE call while received data is still pending in
//# the TCP connection, or if new data is received after CLOSE is called, its
//# TCP implementation SHOULD send a RST to show that data was lost (SHLD-3).
fn optional_close_resets_only_accepted_data_loss_shutdown_still_reads() {
    for off in [0, 2] {
        let (mut a, _) = pair(config(16, 8), 100); inject(&mut a, 40, Seq(901 + off), Seq(101), ACK | PSH, 16, b"x");
        a.close().unwrap(); let ev = a.take_events();
        assert_eq!((a.read(&mut [0]), ev.closed, ev.readable, ev.pushed), (Err(Error::InvalidState), Some(CloseReason::Aborted), false, false));
        assert_ne!(tx(&mut a, 50).flags() & RST, 0);
    }
    let (mut a, _) = pair(config(16, 8), 100); inject(&mut a, 40, Seq(901), Seq(101), ACK, 16, b"x");
    assert_eq!(a.read(&mut [0]), Ok(1)); a.take_events(); a.close().unwrap(); assert_ne!(tx(&mut a, 50).flags() & FIN, 0);
    for (s, k, f) in [(901, 102, ACK), (950, 102, ACK), (902, 102, PSH), (902, 999, ACK)] { inject(&mut a, 60, Seq(s), Seq(k), f, 16, b"x"); assert_ne!(a.state(), State::Closed); }
    inject(&mut a, 70, Seq(904), Seq(102), ACK | PSH, 16, b"x");
    assert!((a.state(), a.take_events().closed) == (State::Closed, Some(CloseReason::Aborted)) && tx(&mut a, 80).flags() & RST != 0);
    let (mut a, _) = pair(config(16, 8), 100); a.shutdown().unwrap(); packet(&mut a, 40);
    inject(&mut a, 50, Seq(901), Seq(102), ACK | FIN, 16, b"reply"); read_eq(&mut a, b"reply"); assert_eq!(a.read(&mut [0; 8]), Ok(0));
    let (mut a, _) = pair(config(16, 8), 100); a.close().unwrap(); packet(&mut a, 40);
    inject(&mut a, 50, Seq(901), Seq(102), ACK | FIN, 16, b""); assert_eq!((a.state(), a.take_events().readable), (State::TimeWait, false));
}

#[test]
fn half_duplex_reset_and_close_after_shutdown_matrix() {
    for en in [false, true] {
        for ts_m in 0..3 {
            for iss in [100, u32::MAX - 1, u32::MAX] {
                for fa in 0..3 {
                    for off in [0, 2] {
                        let (a, b) = pair(ConnectionConfig { abort_with_ack: en, timestamps: ts_m == 1, ..config(64, 8) }, iss);
                        for mut a in [a, b] {
                            let (nx, fs) = (a.receive.next(), a.snd_nxt); a.close().unwrap(); packet(&mut a, 40); assert_eq!(a.state(), State::FinWait1);
                            let (ak, ts) = (s_add(fs, u32::from(fa != 0)), (ts_m != 0).then_some((u32::MAX, 0)));
                            if ts_m != 0 { a.ts_recent = u32::MAX - 1; }
                            if fa == 2 { timestamp_input(&mut a, 50, nx, ak, ACK, ts, b""); assert_eq!(a.state(), State::FinWait2); }
                            timestamp_input(&mut a, 60, s_add(nx, off), ak, ACK | PSH | FIN | URG, ts, b"lost");
                            assert_eq!((a.state(), a.close_reason(), a.next_deadline(), a.receive_used, a.receive.has_data(), a.receive.next(), a.terminal_readable_bytes()), (State::Closed, Some(CloseReason::Aborted), None, 0, false, nx, 0));
                            let ev = a.take_events(); assert_eq!((ev.closed, ev.readable, ev.pushed, ev.writable, ev.half_closed, ev.urgent), (Some(CloseReason::Aborted), false, false, false, false, None));
                            let bef = a.pending_rst; small_noop(&mut a, 70, 19, |a| (a.pending_rst, a.reset_reactive, a.reset_reply, a.now));
                            a.abort(); timestamp_input(&mut a, 70, nx, ak, ACK, ts, b"later"); assert_eq!(a.pending_rst, bef);
                            let r = tx(&mut a, 80);
                            assert_eq!((r.flags(), r.seq(), r.ack(), r.h.window, r.p.is_empty(), r.o.timestamps, a.reset_pending(), a.reset_reactive, a.transmit(90, &mut [])), (RST, ak.0, 0, 0, true, None, false, false, Ok(None)));
                        }
                    }
                }
            }
        }
        for iss in [100, u32::MAX] {
            for inv in 0..7 {
                let (mut a, _) = pair(ConnectionConfig { timestamps: true, abort_with_ack: en, ..config(64, 8) }, iss);
                let nx = a.receive.next(); a.close().unwrap(); packet(&mut a, 40); a.ts_recent = 100;
                let old = s_add(a.snd_una, 0u32.wrapping_sub(a.max_snd_wnd));
                let (s, k, f, ts) = match inv {
                    0 => (nx, a.snd_nxt, ACK, None), 1 => (nx, a.snd_nxt, ACK, Some((99, 0))), 2 => (s_add(nx, 64), a.snd_nxt, ACK, Some((101, 0))),
                    3 => (nx, a.snd_nxt, PSH, Some((101, 0))), 4 => (nx, s_add(a.snd_nxt, 1), ACK, Some((101, 0))),
                    5 => (nx, s_add(old, u32::MAX), ACK, Some((101, 0))), _ => (nx, a.snd_nxt, SYN | ACK, Some((101, 0))),
                };
                let bef = (a.receive.next(), a.snd_una, a.ts_recent, a.ts_latest);
                timestamp_input(&mut a, 50, s, k, f, ts, b"bad");
                assert_eq!((a.state(), a.reset_pending(), a.receive_used, (a.receive.next(), a.snd_una, a.ts_recent, a.ts_latest)), (State::FinWait1, false, 0, bef));
                let mut out = [0; 128]; if let Some(n) = a.transmit(60, &mut out).unwrap() { assert_eq!(seg_a(&out[..n]).header.flags & (RST | ACK), ACK); }
                let ak = a.snd_nxt; timestamp_input(&mut a, 70, nx, ak, ACK, Some((101, 0)), b"new");
                assert_eq!((a.pending_rst, a.state()), (Some((ak, false)), State::Closed));
            }
            for sim in [false, true] {
                let (mut a, _) = opening_for_close(ConnectionConfig { abort_with_ack: en, ..config(64, 8) }, iss, sim);
                a.close().unwrap(); packet(&mut a, 20); packet(&mut a, 30); let nx = a.receive.next();
                inject(&mut a, 40, nx, Seq(iss), ACK, 64, b"bad");
                assert!(!a.handshake_complete() && a.state() != State::Closed && a.receive_used == 0); packet(&mut a, 40);
                let ak = Seq(iss.wrapping_add(1));
                inject(&mut a, 50, if sim { s_add(nx, u32::MAX) } else { nx }, ak, ACK | if sim { SYN } else { 0 }, 64, b"lost");
                assert_eq!((a.handshake_complete(), a.state(), a.pending_rst), (true, State::Closed, Some((ak, false))));
                let r = tx(&mut a, 60); assert_eq!((r.flags(), r.seq()), (RST, ak.0));
            }
        }
    }
    for pas in [false, true] {
        let (mut a, _) = pair(config(16, 8), 100); if pas { inject(&mut a, 40, Seq(901), Seq(101), ACK | FIN, 16, b""); }
        a.shutdown().unwrap(); packet(&mut a, 50); if !pas { inject(&mut a, 60, Seq(901), Seq(101), ACK | FIN, 16, b""); packet(&mut a, 60); }
        let st = if pas { State::LastAck } else { State::Closing }; assert_eq!(a.state(), st);
        a.close().unwrap(); a.close().unwrap(); assert_eq!((a.state(), a.snd_nxt), (st, Seq(102))); no_tx(&mut a, 70);
    }
    for ph in 0..3 {
        for un in [false, true] {
            let (mut a, _) = pair(config(16, 8), 100); a.shutdown().unwrap();
            if ph >= 1 { assert!(tx(&mut a, 40).flags() & FIN != 0 && a.state() == State::FinWait1); }
            if ph == 2 { inject(&mut a, 50, Seq(901), Seq(102), ACK, 16, b""); assert_eq!(a.state(), State::FinWait2); }
            if un { let ak = a.snd_nxt; inject(&mut a, 60, Seq(901), ak, ACK, 16, b"x"); }
            let (st, nx) = (a.state(), a.snd_nxt); a.close().unwrap(); assert_eq!(a.read(&mut [0]), Err(Error::InvalidState));
            if un { assert!((a.state(), a.close_reason()) == (State::Closed, Some(CloseReason::Aborted)) && tx(&mut a, 70).flags() & RST != 0); }
            else { assert_eq!((a.state(), a.snd_nxt), (st, nx)); a.close().unwrap(); if ph == 0 { assert_ne!(tx(&mut a, 70).flags() & FIN, 0); } assert_eq!(a.snd_nxt, Seq(102)); no_tx(&mut a, 70); }
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.4
//= type=test
//= reason=Checks both default empty and configured one-octet payloads, without advancing the stream.
//# An implementation SHOULD send a keep-alive segment with no data
//# (SHLD-12); however, it MAY be configurable to send a keep-alive
//# segment containing one garbage octet (MAY-6), for compatibility with
//# erroneous TCP implementations.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.4
//= type=test
//# Such a segment generally contains SEG.SEQ =
//# SND.NXT-1 and may or may not contain one garbage octet of data.
#[test]
fn keepalive_garbage_is_initialized_atomic_and_outside_stream_accounting() {
    assert!(!KeepaliveConfig::default().send_garbage);
    for g in [false, true] {
        let (mut a, mut b) = pair(config(16, 8), u32::MAX);
        a.set_keepalive(Some(KeepaliveConfig { idle_us: 100, interval_us: 50, probes: 2, send_garbage: g })).unwrap();
        let dl = a.keepalive_deadline.unwrap(); a.timeout(dl).unwrap();
        let bef = (a.snd_nxt, a.snd_una, a.acknowledged, a.sample, a.rto_deadline);
        small_noop(&mut a, dl, 19, |a| (a.snd_nxt, a.snd_una, a.acknowledged, a.sample, a.rto_deadline, a.keepalive_probes, a.next_deadline(), a.last_sent));
        if g { small_noop(&mut a, dl, 20, |a| (a.snd_nxt, a.snd_una, a.acknowledged, a.sample, a.rto_deadline, a.keepalive_probes, a.next_deadline(), a.last_sent)); }
        assert!(a.keepalive_pending); let s = del_p(&mut a, &mut b, dl);
        assert_eq!((s.seq(), &s.p[..], s.flags(), (a.snd_nxt, a.snd_una, a.acknowledged, a.sample, a.rto_deadline), a.send.len(), a.keepalive_probes, b.read(&mut [0]), b.take_events().pushed), (u32::MAX, if g { &b"\0"[..] } else { b"" }, ACK, bef, 0, 1, Err(Error::WouldBlock), false));
        deliver(&mut b, &mut a, dl); assert_eq!(a.acknowledged, 0);
    }
}
#[test]
//= https://www.rfc-editor.org/rfc/rfc2883#section-4
//= type=test
//= reason=Latest checked arrival with data supersedes D-SACK before sequence/ACK rejection, missing TS and PAWS drops; a pure ACK and failed output without new input preserve it. Cumulative and queued duplicates are exercised across wrap.
//# (1) A D-SACK block is only used to report a duplicate contiguous
//# sequence of data received by the receiver in the most recent packet.
fn dsack_latest_checked_arrival_supersedes_pending_report() {
    for q in [false, true] {
        for newer in [None, Some(0), Some(1), Some(2), Some(3), Some(4)] {
            let (mut a, mut b) = pair(ConnectionConfig { timestamps: true, ..sack_config(128) }, u32::MAX - 4);
            let raw = send_w(&mut a, 2_000, b"abcdefgh").raw; let mut d = seg_a(&raw);
            if q { d.header.sequence = d.header.sequence.wrapping_add(2); }
            let mut buf = [0; 128]; let n = wire::encode(ip(tuple()), d.header, d.raw_options, d.payload, &mut buf).unwrap();
            let d = seg_a(&buf[..n]); b.input(2_000, &d).unwrap(); packet(&mut b, 2_000); b.input(3_000, &d).unwrap();
            let dup = (d.header.sequence, d.header.sequence.wrapping_add(8));
            assert_eq!(b.receive.sack_blocks(3)[0], Some(dup)); small_tx(&mut b, 3_000, 19); assert_eq!(b.receive.sack_blocks(3)[0], Some(dup));
            let (nx, ak, ed) = (b.receive.next(), b.snd_una, window_bound(&b, b.receive_capacity));
            match newer {
                None => {} Some(0) => timestamp_input(&mut b, 4_000, nx, ak, ACK, Some((4, 0)), b""),
                Some(1) => timestamp_input(&mut b, 4_000, ed, ak, ACK, Some((4, 0)), b"rejected"),
                Some(2) => timestamp_input(&mut b, 4_000, nx, s_add(ak, 1), ACK, Some((4, 0)), b"bad ACK"),
                Some(3) => timestamp_input(&mut b, 4_000, nx, ak, ACK, None, b"missing"),
                Some(4) => timestamp_input(&mut b, 4_000, nx, ak, ACK, Some((u32::MAX, 0)), b"stale"), _ => unreachable!(),
            }
            small_tx(&mut b, 4_000, 19); let r = tx(&mut b, 4_000);
            assert_eq!((r.o.sack_blocks[0], r.o.sack_blocks[1]), if matches!(newer, None | Some(0)) { (Some(dup), q.then_some(dup)) } else { (q.then_some(dup), None) });
            b.immediate_ack(); assert_eq!(tx(&mut b, 5_000).o.sack_blocks[1], None);
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc2883#section-4.3
//= type=test
//= reason=Prior-cycle reports with wrapped old or already-SACKed intervals are advisory even during RACK/PRR recovery: no UNA/storage release, congestion undo, fresh delivery or RTT credit.
//# TCP senders receiving D-SACK blocks should be aware that a segment
//# reported as a duplicate segment could possibly have been from a prior
//# cycle through the sequence number space.
fn dsack_prior_cycle_wrap_is_advisory_during_recovery() {
    for above in [false, true] {
        let mut a = rack_flight(u32::MAX - 4999); let base = a.send_base;
        rack_sack(&mut a, 200_000, 6000, &[(8000, 10_000)]); a.timeout(225_000).unwrap(); packet(&mut a, 225_000); assert!(a.sack_recovery.is_some());
        let snap = |c: &Connection| (c.snd_una, c.send.len(), c.congestion.cwnd(), c.congestion.ssthresh(), c.rtt.srtt(), c.rtt.rto(), c.sample, c.prr.unwrap().counters());
        let (bef, una) = (snap(&a), a.snd_una);
        sack_o(&mut a, 226_000, base, una.distance_from(base), if above { &[(8100, 8200), (8000, 10_000)] } else { &[(4000, 6000)] });
        assert!(snap(&a) == bef && a.sack_recovery.is_some() && a.rack.ack_sample.is_none() && a.rack.adaptation().0 <= 2);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
//= type=test
//= reason=Forged nonzero SYN and synchronized no-ACK echoes cannot acknowledge data or consume/update RTT samples; SYN TSval still initializes PAWS.
//# When the ACK bit is not set, the receiver MUST ignore
//# the value of the TSecr field.
fn timestamps_non_ack_echo_is_ignored() {
    let cfg = ConnectionConfig { timestamps: true, ..sack_config(128) };
    let mut a = Connection::active(tuple(), cfg.clone(), 100, 0).unwrap(); packet(&mut a, 1_000);
    let (bef, end) = ((a.snd_una, a.rtt.srtt(), a.rtt.rto()), a.snd_nxt);
    timestamp_input(&mut a, 2_000, Seq(900), end, SYN, Some((9, 1)), b"");
    assert_eq!(((a.snd_una, a.rtt.srtt(), a.rtt.rto()), a.ts_recent, a.sample), (bef, 9, None));
    let (mut a, _) = pair(cfg, 100); send_w(&mut a, 2_000, b"sample");
    let snap = |c: &Connection| (c.snd_una, c.snd_wnd, c.send.len(), c.sample, c.rtt.srtt(), c.rtt.rto(), c.receive.next());
    let (bef, nx, end) = (snap(&a), a.receive.next(), a.snd_nxt);
    timestamp_input(&mut a, 3_000, nx, end, 0, Some((3, 2)), b"ignored"); assert_eq!(snap(&a), bef);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
//= type=test
//= reason=Established fallback accepts TS-bearing ACK/data normally without late negotiation, PAWS/echo state changes or outgoing TS; forged echo cannot suppress normal local-clock RTT.
//# If a TSopt is received on a connection where TSopt was not negotiated
//# in the initial three-way handshake, the TSopt MUST be ignored and the
//# packet processed normally.
fn timestamps_unnegotiated_established_options_are_ignored() {
    let mut a = Connection::active(tuple(), ConnectionConfig { timestamps: true, ..sack_config(128) }, 100, 0).unwrap();
    let mut b = Connection::passive(reverse(tuple()), sack_config(128), 900, 10, &seg_a(&packet(&mut a, 0))).unwrap();
    deliver(&mut b, &mut a, 20); deliver(&mut a, &mut b, 30); assert!(!a.timestamps && !b.timestamps);
    a.rtt = RttEstimator::new(1_000_000); send_w(&mut a, 2_000_000, b"sample");
    let (bef, nx, ak) = ((a.ts_recent, a.ts_recent_at, a.ts_latest), a.receive.next(), a.snd_nxt);
    timestamp_input(&mut a, 2_600_000, nx, ak, ACK, Some((0x8000_0000, u32::MAX)), b"normal");
    assert_eq!((a.snd_una, a.snd_wnd, a.rtt.rto(), (a.ts_recent, a.ts_recent_at, a.ts_latest), a.timestamps, a.read(&mut [0; 6]), tx(&mut a, 2_600_000).o.timestamps), (ak, 1024, 1_800_000, bef, false, Ok(6), None));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
//= type=test
//= reason=Older TS queued data is delivered after newer hole filler without second PAWS; a fresh raw arrival with the same old TS is still rejected.
//# It is important to note that the timestamp MUST be checked only when
//# a segment first arrives at the receiver, regardless of whether it is
//# in sequence or it must be queued for later delivery.
fn timestamps_queued_old_data_is_not_rechecked_after_hole_fill() {
    let (mut a, _) = pair(ConnectionConfig { timestamps: true, ..sack_config(128) }, 100);
    let (nx, ak) = (a.receive.next(), a.snd_una);
    timestamp_input(&mut a, 1_000, s_add(nx, 1), ak, ACK, Some((1, 0)), b"b"); assert_eq!(a.receive.next(), nx); packet(&mut a, 1_000);
    timestamp_input(&mut a, 2_000, nx, ak, ACK, Some((2, 0)), b"a"); assert_eq!((a.ts_recent, a.receive.next()), (2, s_add(nx, 2))); read_eq(&mut a, b"ab");
    timestamp_input(&mut a, 3_000, s_add(nx, 2), ak, ACK, Some((1, 0)), b"c"); assert_eq!((a.receive.next(), a.read(&mut [0; 2])), (s_add(nx, 2), Err(Error::WouldBlock)));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-4.3
//= type=test
//= reason=Equality at both TS.Recent and Last.ACK.sent refreshes timestamp age; later sequence cannot replace echo, older TS fails PAWS, serial wrap accepts zero.
//# SEG.TSval >= TS.Recent and SEG.SEQ <= Last.ACK.sent
//#
//# then SEG.TSval is copied to TS.Recent; otherwise, it is ignored.
fn timestamps_echo_predicates_are_inclusive() {
    let (mut a, _) = pair(ConnectionConfig { timestamps: true, ..sack_config(128) }, 100);
    let (nx, ak) = (a.receive.next(), a.snd_una); (a.ts_recent, a.ts_latest) = (u32::MAX, u32::MAX);
    timestamp_input(&mut a, 1_000, nx, ak, ACK, Some((u32::MAX, 0)), b""); assert_eq!(a.ts_recent_at, 1_000);
    timestamp_input(&mut a, 2_000, s_add(nx, 1), ak, ACK, Some((0, 0)), b"b"); assert_eq!(a.ts_recent, u32::MAX);
    timestamp_input(&mut a, 3_000, nx, ak, ACK, Some((0, 0)), b"a"); assert_eq!((a.ts_recent, tx(&mut a, 3_000).o.timestamps), (0, Some((3, 0))));
    timestamp_input(&mut a, 4_000, s_add(nx, 2), ak, ACK, Some((u32::MAX, 0)), b"stale"); assert_eq!((a.ts_recent_at, a.receive.next()), (3_000, s_add(nx, 2)));
}

//= https://www.rfc-editor.org/rfc/rfc7323#section-2.2
//= type=test
//= reason=SYN and SYN-ACK explicitly encode Some(0) for small buffers, distinct from absent WS; both have unscaled effective windows.
//# MAY be zero (offering to scale, while applying a scale factor of 1 to
//# the receive window).
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.2
//= type=test
//= reason=Changed WS on established data and ACK cannot change negotiated shifts or effective subsequent windows, with zero/nonzero and absent negotiation.
//# A Window Scale option in a segment
//# without a SYN bit MUST be ignored.
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.1
//= type=test
//= reason=Established data/ACK WS does not renegotiate either direction or affect effective subsequent windows.
//# This option is sent only in a <SYN> segment (a
//# segment with the SYN bit on), hence the window scale is fixed in each
//# direction when a connection is opened.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
//= type=test
//# The number of data octets beginning with the one indicated in the
//# acknowledgment field that the sender of this segment is willing to
//# accept.  The value is shifted when the window scaling extension is
//# used [47].

//= https://www.rfc-editor.org/rfc/rfc7323#section-2.2
//= type=test
//= reason=Asserts SYN and SYN-ACK explicitly emit WSopt with exponent 0 (Some(0)) for small receive buffers (cap=64), distinct from absent WSopt.
//# Thus, a TCP that is prepared to scale windows SHOULD send
//# the option, even if its own scale factor is 1 and the exponent 0.

//= https://www.rfc-editor.org/rfc/rfc7323#section-2.2
//= type=test
//= reason=Asserts both active and passive sides disable window scaling in both directions when peer omits WSopt (off=false -> scaling=false, unscaled windows).
//# This option is an offer, not a promise; both sides MUST send Window
//# Scale options in their <SYN> segments to enable window scaling in
//# either direction.
#[test]
fn window_scale_zero_offer_absence_and_non_syn_options() {
    for (cap, off) in [(64, false), (64, true), (131072, false), (131072, true)] {
        let cfg = config(cap, 128); let mut a = Connection::active(tuple(), cfg.clone(), 100, 0).unwrap();
        let syn = tx(&mut a, 0); let exp = if cap == 64 { 0 } else { 2 }; assert_eq!(syn.o.window_scale, Some(exp));
        let mut opts = vec![2, 4, 0, 128]; if off { opts.extend_from_slice(&[1, 3, 3, exp]); }
        let mut raw = [0; 64]; let n = wire::encode(ip(tuple()), syn.h, &opts, b"", &mut raw).unwrap();
        let mut b = Connection::passive(reverse(tuple()), cfg, 900, 10, &seg_a(&raw[..n])).unwrap();
        assert_eq!(del_p(&mut b, &mut a, 20).o.window_scale, off.then_some(exp));
        deliver(&mut a, &mut b, 30); assert_eq!((a.scaling, b.scaling), (off, off));
        let (bef, sh, nx, ak) = ((a.scaling, a.local_scale, a.peer_scale), if off { exp } else { 0 }, a.receive.next(), a.snd_una);
        for (i, pl) in [b"x".as_slice(), b"".as_slice()].into_iter().enumerate() {
            let n = wire::encode(ip(reverse(tuple())), hdr_b(s_u(nx, i as u32), ak.0, SYN | ACK, 7), &[1, 3, 3, 14], pl, &mut raw).unwrap();
            raw[13] = ACK; raw[16..18].fill(0); let s = wire::checksum(ip(reverse(tuple())), &raw[..n]).unwrap();
            raw[16..18].copy_from_slice(&s.to_be_bytes()); a.input(40 + i as u64, &seg_b(&raw[..n])).unwrap();
            assert_eq!(((a.scaling, a.local_scale, a.peer_scale), a.snd_wnd), (bef, 7u32 << sh));
        }
        inject(&mut a, 42, s_add(nx, 1), ak, ACK, 9, b""); assert_eq!(a.snd_wnd, 9u32 << sh); a.immediate_ack();
        let (ew, prom) = (if off { ((cap - 1) >> sh).min(65535) as u16 } else { (cap.min(65535) - 1) as u16 }, a.advertised_edge);
        let s = tx(&mut a, 43); assert_eq!((s.h.window, s.o.window_scale), (ew, None));
        if !off { assert_eq!(a.advertised_edge, prom); }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.4
//= type=test
//= reason=Delayed byte beyond quantized latest edge but below prior committed ACK edge is accepted and delivered after batched hole fill across wrap; receive allocation stays bounded. Arbitrary 65-range fragmentation remains a separate TODO.
//# 1)  The receiver MUST honor, as in window, any segment that would
//# have been in window for any <ACK> sent by the receiver.
fn scaled_window_accepts_previously_promised_retracted_byte() {
    for iss in [100, u32::MAX - 4] {
        let (_, mut b) = pair(config(65536, 1460), iss); b.immediate_ack(); packet(&mut b, 40);
        let (nx, ak, prom) = (b.receive.next(), b.snd_una, b.advertised_edge); assert_eq!(prom.distance_from(nx), 65536);
        inject(&mut b, 41, nx, ak, ACK, 8192, b"a"); b.immediate_ack(); let s = tx(&mut b, 42);
        let ee = Seq(s.ack()).wrapping_add(u32::from(s.h.window) << b.local_scale);
        assert_eq!((s.h.window, ee, b.advertised_edge), (32767, s_add(prom, u32::MAX), prom));
        inject(&mut b, 43, ee, ak, ACK, 8192, b"z"); assert_eq!((b.receive_used, b.receive.next()), (2, s_add(nx, 1)));
        inject(&mut b, 44, s_add(nx, 1), ak, ACK, 8192, &[b'b'; 32767]);
        inject(&mut b, 44, s_add(nx, 32768), ak, ACK, 8192, &[b'c'; 32767]);
        let mut out = vec![0; 65536];
        assert_eq!((b.receive.next(), b.receive_used, b.receive_window(), b.read(&mut out)), (prom, b.receive_capacity, 0, Ok(65536)));
        assert!(out[0] == b'a' && out[1..32768].iter().all(|&v| v == b'b') && out[32768..65535].iter().all(|&v| v == b'c') && out[65535] == b'z');
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-4.1
//= type=test
//= reason=Matching echo on duplicate/SACK-only ACK leaves ordinary pending sample untouched; RACK samples local original send time independently of forged or matching TSecr, without advancing UNA.
//# RTTM Rule: A TSecr value received in a segment MAY be used to update
//# the averaged RTT measurement only if the segment advances
//# the left edge of the send window, i.e., SND.UNA is
//# increased.
fn timestamps_nonadvancing_echo_does_not_consume_ordinary_sample() {
    for (rack, echo) in [(false, 2), (false, u32::MAX), (true, 2), (true, u32::MAX)] {
        let (mut a, _) = pair(ConnectionConfig { timestamps: true, rack, initial_window: InitialWindow::Iw10, ..sack_config(128) }, 100);
        a.rtt = RttEstimator::new(1_000_000); a.write(&[1; 256]).unwrap(); packet(&mut a, 2_000);
        let s2 = tx(&mut a, 2_000).seq(); let (end, pend, una, nx) = (a.snd_nxt, a.sample, a.snd_una, a.receive.next());
        timestamp_input(&mut a, 2_500, nx, una, ACK, Some((2, echo)), b""); assert_eq!((a.sample, a.rtt.srtt()), (pend, None));
        let mut o = vec![1, 1, 8, 10, 0, 0, 0, 3]; o.extend_from_slice(&echo.to_be_bytes());
        o.extend_from_slice(&[1, 1, 5, 10]); o.extend_from_slice(&s2.to_be_bytes()); o.extend_from_slice(&end.0.to_be_bytes());
        raw_in(&mut a, 3_000, hdr_b(nx.0, una.0, ACK, 8192), &o, b"");
        assert_eq!((a.snd_una, a.sample, a.rtt.srtt(), a.rack.ack_sample), (una, pend, rack.then_some(1_000), Some(1_000)));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-4.2
//= type=test
//= reason=Dense SACK and cumulative ACKs share one update per causal round; four bulk flights assert exact RFC6298 estimator history and actual update counts.
//# to update the RTT estimator, an implementation SHOULD try to adhere
//# to the spirit of the history specified in [RFC6298].
fn timestamps_bulk_flight_history_and_mixed_rack_samples() {
    for rack in [false, true] {
        let (mut a, _) = pair(ConnectionConfig { timestamps: true, rack, initial_window: InitialWindow::Iw10, ..sack_config(128) }, 100);
        a.rtt = RttEstimator::new(1_000_000); let mut exp = RttEstimator::new(1_000_000);
        for rd in 0..4u64 {
            let (sent, lat) = (2_000_000 + rd * 2_000_000, if rd < 2 { 100_000 } else { 200_000 });
            a.write(&[1; 8 * 116]).unwrap();
            let ends: Vec<_> = (0..8).map(|_| { let s = tx(&mut a, sent); assert_eq!(s.len(), 116); Seq(s.seq()).wrapping_add(116) }).collect();
            let (pend, nx, una) = (a.sample, a.receive.next(), a.snd_una);
            if rack {
                exp.sample(lat);
                for end in &ends {
                    let mut o = vec![1, 1, 8, 10]; o.extend_from_slice(&((sent / 1000) as u32).to_be_bytes()); o.extend_from_slice(&u32::MAX.to_be_bytes());
                    o.extend_from_slice(&[1, 1, 5, 10]); o.extend_from_slice(&s_u(ends[0], 0u32.wrapping_sub(116)).to_be_bytes()); o.extend_from_slice(&end.0.to_be_bytes());
                    raw_in(&mut a, sent + lat, hdr_b(nx.0, una.0, ACK, 8192), &o, b"");
                    assert_eq!((a.rtt.srtt(), a.rtt.variance(), a.rtt.rto(), a.sample), (exp.srtt(), exp.variance(), exp.rto(), pend));
                }
            }
            for (i, end) in ends.into_iter().enumerate() {
                let tk = (sent / 1000) as u32;
                timestamp_input(&mut a, sent + lat + 1000 + i as u64, nx, end, ACK, Some((tk, tk)), b"");
                if i == 0 && !rack { exp.sample(lat + 1000); }
                assert_eq!((a.sample, a.rtt.srtt(), a.rtt.variance(), a.rtt.rto()), (None, exp.srtt(), exp.variance(), exp.rto()));
            }
            assert_eq!(a.send.len(), 0);
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc6298#section-3
//= type=test
//= reason=Continuous eight/64-packet sliding flights, immediate/delayed/stretched ACKs and repeated millisecond TSvals assert eight actual estimator updates in eight causal RTTs, with and without timestamps/RACK. All-invalid echo streams assert exact local SRTT/RTTVAR/RTO for three different forgeries, independent of TSecr.
//# A TCP implementation MUST take at least one RTT measurement per RTT (unless that is
//# not possible per Karn's algorithm).

//= https://www.rfc-editor.org/rfc/rfc8961#section-4
//= type=test
//# (b)  FT observations SHOULD be taken and incorporated into the
//# RTO at least once per RTT or as frequently as data is
//# exchanged in cases where that happens less frequently than
//# once per RTT.
#[test]
fn rtt_cadence_continuous_delayed_stretched_and_same_tick() {
    for w in [8usize, 64] {
        for ts in [false, true] {
            for &fg in if ts { &[0u32, 1, 0x8000_0000, 0x4000_0000][..] } else { &[0][..] } {
                for rack in [false, true] {
                    for bat in [1usize, 2, 8] {
                        for step in [100u64, 1_000, 10_000] {
                            let (mut a, _) = pair(ConnectionConfig { timestamps: ts, rack, nagle: false, initial_window: InitialWindow::Iw10, ..sack_config(128) }, u32::MAX - 100);
                            (a.timestamp_offset, a.rtt, a.rtt_sample_after) = (u32::MAX - 2000, RttEstimator::new(1_000_000), 0);
                            let (mut exp, mut expl, mut fl) = (RttEstimator::new(1_000_000), RttEstimator::new(1_000_000), alloc::collections::VecDeque::new());
                            let one = |a: &mut Connection, t| { let s = send_w(a, t, b"x"); assert_eq!(&s.p[..], b"x"); (Seq(s.seq()).wrapping_add(1), t, s.o.timestamps.map(|v| v.0)) };
                            for i in 0..w { fl.push_back(one(&mut a, 2_000_000 + i as u64 * step)); }
                            for g in 0..w * 8 / bat {
                                let del: Vec<_> = (0..bat).map(|_| fl.pop_front().unwrap()).collect();
                                let &(ak, sent, ec) = del.last().unwrap(); let (now, nx) = (sent + w as u64 * step, a.receive.next());
                                if ts {
                                    if fg != 0 { assert!(a.sample.is_none_or(|(e, s)| !ak.at_or_after(e) || ec.unwrap().wrapping_add(fg) != a.timestamp_value(s))); }
                                    timestamp_input(&mut a, now, nx, ak, ACK, Some((now as u32 / 1000, ec.unwrap().wrapping_add(fg))), b"");
                                } else { inject(&mut a, now, nx, ak, ACK, 8192, b""); }
                                if g * bat % w == 0 {
                                    let (_, s0, e0) = del[0];
                                    exp.sample(now - if !ts || (fg == 0 && e0 == ec) { s0 } else { sent });
                                    if fg != 0 { expl.sample(w as u64 * step); }
                                }
                                assert_eq!((a.rtt.srtt(), a.rtt.variance(), a.rtt.rto()), (exp.srtt(), exp.variance(), exp.rto()));
                                if fg != 0 { assert_eq!((a.rtt.srtt(), a.rtt.variance(), a.rtt.rto()), (expl.srtt(), expl.variance(), expl.rto())); }
                                for i in 0..del.len() { fl.push_back(one(&mut a, now + i as u64 * step)); }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn rtt_cadence_invalid_echo_and_tsecr_rto_collapse() {
    for rack in [false, true] {
        let cfg = ConnectionConfig { timestamps: true, rack, nagle: false, initial_window: InitialWindow::Iw10, ..sack_config(128) };
        let (mut a, _) = pair(cfg.clone(), u32::MAX - 100); (a.timestamp_offset, a.rtt, a.rtt_sample_after) = (u32::MAX - 2000, RttEstimator::new(1_000_000), 0);
        a.write(&[1; 232]).unwrap(); packet(&mut a, 2_000_000); let f1 = a.snd_nxt; packet(&mut a, 2_000_000);
        let (end, nx, ec) = (a.snd_nxt, a.receive.next(), a.timestamp_value(2_000_000));
        timestamp_input(&mut a, 2_100_000, nx, f1, ACK, Some((3000, ec.wrapping_sub(1))), b"");
        assert_eq!((a.rtt.srtt(), a.rtt.variance(), a.rtt.rto(), a.sample), (Some(100_000), 50_000, 1_100_000, None));
        timestamp_input(&mut a, 2_100_000, nx, end, ACK, Some((3000, ec)), b"");
        assert_eq!((a.rtt.srtt(), a.rtt.variance(), a.rtt.rto()), (Some(100_000), 50_000, 1_100_000));
        let (mut a, _) = pair(cfg, 100); (a.rtt, a.rtt_sample_after) = (RttEstimator::new(1_000_000), 0);
        send_w(&mut a, 2_000_000, b"lost"); a.timeout(3_000_000).unwrap(); packet(&mut a, 3_000_000);
        let (end, nx, ec) = (a.snd_nxt, a.receive.next(), a.timestamp_value(3_000_000));
        timestamp_input(&mut a, 3_100_000, nx, end, ACK, Some((4000, ec)), b""); assert_eq!((a.rtt.srtt(), a.rtt.variance()), (Some(100_000), 50_000));
        send_w(&mut a, 3_100_000, b"fresh"); let (end, ec) = (a.snd_nxt, a.timestamp_value(3_100_000));
        timestamp_input(&mut a, 3_200_000, nx, end, ACK, Some((4000, ec)), b""); assert_eq!((a.rtt.srtt(), a.rtt.variance()), (Some(100_000), 37_500));
    }
    for ts in [false, true] {
        let (mut a, _) = pair(cfg_with(1024, 128, |c| { c.timestamps = ts; c.nagle = false; }), 10);
        a.rtt = RttEstimator::new(1_000_000); send_w(&mut a, 1_000_000, b"first");
        let (nx, ak, ec) = (a.receive.next(), a.snd_nxt, a.timestamp_value(1_000_000));
        timestamp_input(&mut a, 1_100_000, nx, ak, ACK, ts.then_some((5, ec)), b""); assert_eq!(a.rtt.srtt(), Some(100_000));
        let rto = a.rtt.rto(); send_w(&mut a, 2_000_000, b"lost");
        a.timeout(2_000_000 + rto).unwrap(); packet(&mut a, 2_000_000 + rto);
        let sent = 2_000_000 + 3 * rto; a.timeout(sent).unwrap(); packet(&mut a, sent); assert_eq!(a.rtt.rto(), 4 * rto);
        let (ak, ec) = (a.snd_nxt, a.timestamp_value(sent));
        timestamp_input(&mut a, sent + 100_000, nx, ak, ACK, ts.then_some((6, ec)), b""); assert_eq!(a.snd_una, ak);
        if ts { let mut e = RttEstimator::new(1_000_000); e.sample(100_000); e.sample(100_000); assert!(a.rtt.rto() == e.rto() && a.rtt.rto() < 4 * rto); }
        else { assert_eq!(a.rtt.rto(), 4 * rto); }
    }
}

fn timestamp_input(c: &mut Connection, now: u64, sequence: Seq, acknowledgment: Seq, flags: u8, ts: Option<(u32, u32)>, payload: &[u8]) {
    let mut o = [1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0];
    if let Some((v, e)) = ts { o[4..8].copy_from_slice(&v.to_be_bytes()); o[8..].copy_from_slice(&e.to_be_bytes()); }
    let (mut b, m) = (vec![0; 32 + payload.len()], ip(reverse(c.tuple)));
    let n = wire::encode(m, Header { source_port: c.tuple.remote.port(), destination_port: c.tuple.local.port(), sequence: sequence.0, acknowledgment: acknowledgment.0, flags, ae: false, window: 1024, urgent_pointer: 0 }, if ts.is_some() { &o } else { &[] }, payload, &mut b).unwrap();
    c.input(now, &wire::parse(m, &b[..n]).unwrap()).unwrap();
}

//= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
//= type=test
//= reason=Timestamp negotiation is config/peer-SYN gated; SYN TSecr=0, ACK replies echo ts_recent, bool timestamps retains negotiated state.
//# If
//# the ACK bit is not set in the outgoing TCP header, the sender of that
//# segment SHOULD set the TSecr field to zero.
//= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
//= type=test
//= reason=Timestamp negotiation is config/peer-SYN gated; SYN TSecr=0, ACK replies echo ts_recent, bool timestamps retains negotiated state.
//# When the ACK bit is set
//# in an outgoing segment, the sender MUST echo a recently received
//# TSval sent by the remote TCP in the TSval field of a Timestamps
//# option.
//= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
//= type=test
//= reason=Timestamp negotiation is config/peer-SYN gated; SYN TSecr=0, ACK replies echo ts_recent, bool timestamps retains negotiated state.
//# A TCP MAY send the TSopt in an initial <SYN> segment (i.e., segment
//# containing a SYN bit and no ACK bit), and MAY send a TSopt in
//# <SYN,ACK> only if it received a TSopt in the initial <SYN> segment
//# for the connection.
//= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
//= type=test
//= reason=Negotiated non-RST output always allocates TS; timestamp-enabled path budget minimum 40 preserves SYN options, ordinary data/ACK/FIN/probe/keepalive and user-abort RST retain TS. Reactive RSTs carry none (section 5.2 exception).
//# Once TSopt has been successfully negotiated, that is both <SYN> and
//# <SYN,ACK> contain TSopt, the TSopt MUST be sent in every non-<RST>
//# segment for the duration of the connection, and SHOULD be sent in an
//# <RST> segment (see Section 5.2 for details).
//= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
//= type=test
//= reason=Timestamp negotiation is config/peer-SYN gated; SYN TSecr=0, ACK replies echo ts_recent, bool timestamps retains negotiated state.
//# The TCP SHOULD remember
//# this state by setting a flag, referred to as Snd.TS.OK, to one.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.2
//= type=test
//= reason=learn_syn copies offered TSval into TS.Recent and ts_latest on both active/passive negotiation.
//# TSval timestamps sent on <SYN> and <SYN,ACK> segments are used to
//# initialize PAWS.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.4.1
//= type=test
//# Please note that for modern networks that support high data
//# rates where the connection might start and quickly advance sequence
//# numbers to overlap within the MSL, it is recommended to implement the
//# Timestamp Option as mentioned later in Section 3.4.3.
#[test]
fn timestamps_negotiate_fallback_and_atomic_output() {
    for (at, pt) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut a = Connection::active(tuple(), cfg_with(1024, 128, |c| c.timestamps = at), 10, 1_000).unwrap();
        let syn = tx(&mut a, 2_000); assert_eq!(syn.o.timestamps, at.then_some((2, 0)));
        let mut b = Connection::passive(reverse(tuple()), cfg_with(1024, 128, |c| c.timestamps = pt), 20, 3_000, &seg_a(&syn.raw)).unwrap();
        small_noop(&mut b, 4_000, 23, |b| (b.now, b.snd_nxt, b.last_ack_sent, b.ts_recent, b.sample, b.next_deadline()));
        assert_eq!(del_p(&mut b, &mut a, 4_000).o.timestamps, (at && pt).then_some((4, 2)));
        assert_eq!(del_p(&mut a, &mut b, 5_000).o.timestamps, (at && pt).then_some((5, 4)));
        assert_eq!((b.state, a.timestamps, b.timestamps), (State::Established, at && pt, at && pt));
        b.write(b"hello").unwrap(); assert_eq!(del_p(&mut b, &mut a, 6_000).o.timestamps.is_some(), a.timestamps);
    }
    assert!(matches!(Connection::active(tuple(), cfg_with(1024, 128, |c| { c.timestamps = true; c.send_ip_payload_limit = 39; }), 0, 0), Err(Error::InvalidArgument)));
}

//= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
//= type=test
//= reason=Cross-reference to section 4.3: earliest delayed echo, OOO retained echo and hole-fill replacement use TS.Recent/Last.ACK.sent algorithm.
//# The exact rules on which TSval MUST be echoed are given in
//# Section 4.3.
//= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
//= type=test
//= reason=Negotiated missing-TS data/ACK silently drops without abort; RST exempt. Only synchronized non-handshake SYN is challenged and dropped under selected RFC5961 MUST, never accepted or used to update TS/ACK/payload/metadata. Handshake paths retain TS checks. Narrow justified departure from silent SHOULD, not a blanket waiver.
//# non-<RST> segment is received without a TSopt, a TCP SHOULD silently
//# drop the segment.
//= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
//= type=test
//= reason=Negotiated missing-TS data/ACK silently drops without abort; RST exempt. Only synchronized non-handshake SYN is challenged and dropped under selected RFC5961 MUST, never accepted or used to update TS/ACK/payload/metadata. Handshake paths retain TS checks. Narrow justified departure from silent SHOULD, not a blanket waiver.
//# A TCP MUST NOT abort a TCP connection because any
//# segment lacks an expected TSopt.
//= https://www.rfc-editor.org/rfc/rfc7323#section-4.3
//= type=test
//= reason=TS.Recent updates only for sequence<=Last.ACK.sent and nondecreasing/expired TSval. Existing test asserts delayed earliest echo, unchanged echo across OOO hole, and replacement/frontier advance on hole fill.
//# Thus,
//# when delayed ACKs are in use, the receiver SHOULD reply with the
//# TSval field from the earliest unacknowledged segment.
//= https://www.rfc-editor.org/rfc/rfc7323#section-4.3
//= type=test
//= reason=TS.Recent updates only for sequence<=Last.ACK.sent and nondecreasing/expired TSval. Existing test asserts delayed earliest echo, unchanged echo across OOO hole, and replacement/frontier advance on hole fill.
//# An <ACK> for an out-of-order segment
//# SHOULD, therefore, contain the timestamp from the most recent
//# segment that advanced RCV.NXT.
//= https://www.rfc-editor.org/rfc/rfc7323#section-4.3
//= type=test
//= reason=TS.Recent updates only for sequence<=Last.ACK.sent and nondecreasing/expired TSval. Existing test asserts delayed earliest echo, unchanged echo across OOO hole, and replacement/frontier advance on hole fill.
//# Thus, the timestamp from the
//# latest segment (which filled the hole) MUST be echoed.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.2
//= type=test
//= reason=Valid TS.Recent uses modular serial nondecrease; expiry explicitly invalidates old baseline at 2147s; same SYN initializes it.
//# The choice of incoming timestamps to be saved for this comparison
//# MUST guarantee a value that is monotonically non-decreasing.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.2
//= type=test
//= reason=RST bypasses PAWS and terminates/challenges before TS.Recent/ts_latest updates; no timestamp or stale timestamp cannot veto sequence-valid RST.
//# When an <RST> segment is
//# received, it MUST NOT be subjected to the PAWS check by verifying an
//# acceptable value in SEG.TSval, and information from the Timestamps
//# option MUST NOT be used to update connection state information.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
//= type=test
//= reason=Negotiated PAWS/missing TS gate precedes receive-window, RST-exempt, ACK and metadata processing. R1 drop schedules ACK; regular R2/R4/R5 follows for accepted TS.
//# If the PAWS algorithm is used, the following processing MUST be
//# performed on all incoming segments for a synchronized connection.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
//= type=test
//= reason=Negotiated PAWS/missing TS gate precedes receive-window, RST-exempt, ACK and metadata processing. R1 drop schedules ACK; regular R2/R4/R5 follows for accepted TS.
//# Also, PAWS processing MUST take precedence over the regular TCP
//# acceptability check (Section 3.3 in [RFC0793]), which is performed
//# after verification of the received Timestamps option:
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
//= type=test
//= reason=Older timestamp data queued before a newer hole filler is delivered/read without a second PAWS check; a fresh raw arrival with the same old TS is rejected after the baseline advances.
//# It is important to note that the timestamp MUST be checked only when
//# a segment first arrives at the receiver, regardless of whether it is
//# in sequence or it must be queued for later delivery.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.5
//= type=test
//= reason=Stores ts_recent_at on eligible TS.Recent refresh, not pending ACKs; 2147s expiry boundary tests reject at -1us and accept at equality/+1us in both local modes.
//# To detect how long the connection has been idle, the TCP MAY update a
//# clock or timestamp value associated with the connection whenever
//# TS.Recent is updated, for example.
//= https://www.rfc-editor.org/rfc/rfc7323#section-4.3
//= type=test
//= reason=Negotiated ordinary ACK output echoes single retained TS.Recent; reactive RSTs carry no TS (section 5.2 exception).
//# (3)  When a TSopt is sent, its TSecr field is set to the current
//# TS.Recent value.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
//= type=test
//= reason=R1 stale negotiated non-RST schedules immediate ACK and returns without accepting data; missing TS is silent per section 3.2.
//# Send an acknowledgment in reply as specified in Section 3.9
//# of [RFC0793], page 69, and drop the segment.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.5
//= type=test
//= reason=Tracks last TS.Recent refresh and invalidates at 2147s, before the RFC 24-day maximum; peer clocks <=1MHz are supported independent of local ticks, with TCP validation and R3 refresh retained.
//# We therefore require that an implementation of PAWS include a
//# mechanism to "invalidate" the TS.Recent value when a connection is
//# idle for more than 24 days.
//= https://www.rfc-editor.org/rfc/rfc7323#section-4.3
//= type=test
//= reason=Retains one pending echo value and last successfully committed ACK; separate ts_latest is TIME-WAIT freshness bookkeeping, not extra unprocessed echo queue.
//# TS.Recent holds a timestamp to be echoed in TSecr whenever a
//# segment is sent, and Last.ACK.sent holds the ACK field from the
//# last segment sent.  Last.ACK.sent will equal RCV.NXT except when
//# <ACK>s have been delayed.
//= https://www.rfc-editor.org/rfc/rfc7323#section-4.3
//= type=test
//= reason=Synchronized valid baseline uses serial timestamp comparison and last ACK sequence gate; expired baseline handled by section5.5 exception to stale test.
//# SEG.TSval >= TS.Recent and SEG.SEQ <= Last.ACK.sent
//#
//# then SEG.TSval is copied to TS.Recent; otherwise, it is ignored.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.2
//= type=test
//= reason=TS values use same modular serial comparisons as sequence values. Wrap accepted, older values rejected; ambiguous half-space accepted only after baseline expiry.
//# s < t  if 0 < (t - s) < 2^31,
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
//= type=test
//= reason=Shared negotiated PAWS gate precedes window and ACK metadata acceptance, with explicit RST and expired-baseline exemptions.
//# R1)  If there is a Timestamps option in the arriving segment,
//# SEG.TSval < TS.Recent, TS.Recent is valid (see later
//# discussion), and if the RST bit is not set, then treat the
//# arriving segment as not acceptable:
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
//= type=test
//= reason=Accepted synchronized non-RST traffic uses serial nondecrease and last successful ACK gate; expired baseline is separate section5.5 path.
//# R3)  If an arriving segment satisfies SEG.TSval >= TS.Recent and
//# SEG.SEQ <= Last.ACK.sent (see Section 4.3), then record its
//# timestamp in TS.Recent.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
//= type=test
//= reason=PAWS-valid in-sequence text advances receive frontier; later gap fill advances through queued data. Negotiated TS assertion covers this path.
//# R4)  If an arriving segment is in sequence (i.e., at the left window
//# edge), then accept it normally.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
//= type=test
//= reason=Timestamp-validated in-window out-of-sequence data is queued as frames in the out-of-order map, without a range-count admission gate; only the receive memory rules bound it (collapse, prune, PROTO_MEM drop, as Linux). Alternating-window and timestamp fragmentation tests cover more than 64 intervals, gap filling, retained delivery and wrap.
//# R5)  Otherwise, treat the segment as a normal in-window,
//# out-of-sequence TCP segment (e.g., queue it for later delivery
//# to the user).
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.5
//= type=test
//= reason=2147s expired baseline does not reject older/half-space value; sequence/ACK validation still gates R3 refresh and receive frontier advance.
//# If
//# TS.Recent is found to be invalid, then the segment is accepted,
//# regardless of the failure of the timestamp check, and rule R3 updates
//# TS.Recent with the TSval from the new segment.

//= https://www.rfc-editor.org/rfc/rfc7323#section-7
//= type=test
//= reason=Negotiated data segment arriving without TSopt is silently discarded without advancing receive state or scheduling an ACK.
//# If the Timestamps option was removed from a subsequent data segment
//# after a successful negotiation (e.g., as part of resegmentation), the
//# segment is discarded by the receiver without further processing.
#[test]
fn timestamps_paws_echo_order_wrap_idle_and_rst_exemption() {
    for gr in [TimestampGranularity::Milliseconds, TimestampGranularity::Microseconds] {
        let cfg = cfg_with(1024, 128, |c| { c.timestamps = true; c.timestamp_granularity = gr; });
        let (mut a, _) = pair(cfg.clone(), 10); (a.ts_recent, a.ts_latest) = (u32::MAX - 2, u32::MAX - 2);
        let (nx, ak) = (a.receive.next(), a.snd_nxt);
        timestamp_input(&mut a, 1_000, nx, ak, ACK, None, b"missing"); assert_eq!((a.receive.next(), a.ack_pending), (nx, false));
        timestamp_input(&mut a, 2_000, nx, ak, ACK, Some((u32::MAX - 3, 0)), b"stale"); assert_eq!((a.receive.next(), a.ack_pending), (nx, true)); packet(&mut a, 2_000);
        timestamp_input(&mut a, 3_000, nx, ak, ACK, Some((u32::MAX - 1, 0)), b"a");
        timestamp_input(&mut a, 4_000, s_add(nx, 1), ak, ACK, Some((1, 0)), b"b"); assert_eq!(a.ts_recent, u32::MAX - 1);
        a.immediate_ack(); assert_eq!((tx(&mut a, 4_000).o.timestamps, a.last_ack_sent), (Some((gr.tick(4_000) as u32, u32::MAX - 1)), s_add(nx, 2)));
        timestamp_input(&mut a, 5_000, s_add(nx, 3), ak, ACK, Some((4, 0)), b"d"); assert_eq!(a.ts_recent, u32::MAX - 1); packet(&mut a, 5_000);
        timestamp_input(&mut a, 6_000, s_add(nx, 2), ak, ACK, Some((3, 0)), b"c"); assert_eq!((a.ts_recent, a.receive.next()), (3, s_add(nx, 4))); packet(&mut a, 6_000);
        timestamp_input(&mut a, 6_000 + PAWS_RECENT_EXPIRY_US - 1, s_add(nx, 4), ak, ACK, Some((2, 0)), b"stale"); assert_eq!((a.receive.next(), a.ts_recent), (s_add(nx, 4), 3));
        let idle = 6_000 + PAWS_RECENT_EXPIRY_US;
        timestamp_input(&mut a, idle, s_add(nx, 4), ak, ACK, Some((0x8000_0003, 0)), b"e"); assert_eq!((a.ts_recent, a.receive.next()), (0x8000_0003, s_add(nx, 5)));
        let rec = a.ts_recent;
        // Non-exact in-window RST carrying a strictly newer TSval triggers challenge ACK and MUST NOT mutate TS state.
        timestamp_input(&mut a, idle + 1, s_add(nx, 6), ak, RST, Some((rec.wrapping_add(50), 0)), b"");
        assert_eq!((a.state, a.challenge_ack_pending, a.ts_recent, a.ts_latest, a.ts_recent_at), (State::Established, true, rec, rec, idle));
        assert_eq!(tx(&mut a, idle + 1).o.timestamps, Some((gr.tick(idle + 1) as u32, rec)));
        // Exact-match RST with genuinely stale TSval (rec - 1 = 0x8000_0002 < 0x8000_0003) bypasses PAWS and closes without mutating TS state.
        timestamp_input(&mut a, idle + 2, s_add(nx, 5), ak, RST, Some((rec.wrapping_sub(1), 0)), b"");
        assert_eq!((a.state, a.close_reason(), a.ts_recent, a.ts_latest, a.ts_recent_at), (State::Closed, Some(CloseReason::Reset), rec, rec, idle));
        // Exact-match RST with genuinely stale wrapped TSval (u32::MAX < 0 in modular 32-bit space) also bypasses PAWS without mutating TS state.
        let (mut a, _) = pair(cfg.clone(), 10); (a.ts_recent, a.ts_latest, a.ts_recent_at) = (0, 0, 1_000);
        let (nx, ak) = (a.receive.next(), a.snd_nxt);
        timestamp_input(&mut a, 2_000, nx, ak, RST, Some((u32::MAX, 0)), b"");
        assert_eq!((a.state, a.close_reason(), a.ts_recent, a.ts_latest, a.ts_recent_at), (State::Closed, Some(CloseReason::Reset), 0, 0, 1_000));
        // Missing-TSopt exact RST also bypasses PAWS and closes without mutating TS state.
        let (mut a, _) = pair(cfg, 10); let (nx, ak, ts0, at0) = (a.receive.next(), a.snd_nxt, a.ts_recent, a.ts_recent_at);
        timestamp_input(&mut a, 40, nx, ak, RST, None, b"");
        assert_eq!((a.state, a.close_reason(), a.ts_recent, a.ts_latest, a.ts_recent_at), (State::Closed, Some(CloseReason::Reset), ts0, ts0, at0));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6298#section-3
//= type=test
//= reason=After an RTO the ACK of the retransmission is timed by its TSecr alone: matching, older and wrapped echoes sample now less the echoed tick; a zero echo is unset.
//# The only case when TCP can safely take RTT samples from retransmitted segments
//# is when the TCP timestamp option [JBB92] is employed, since the timestamp option
//# removes the ambiguity regarding which instance of the data segment triggered the
//# acknowledgment.
//= https://www.rfc-editor.org/rfc/rfc7323#section-4.1
//= type=test
//= reason=Matching TSecr on duplicate and SACK-only ACK cannot consume/update the ordinary pending RTTM sample or advance UNA. Under negotiated TS, original-transmission RACK samples now-minus-local-send-time independently of matching/forged TSecr; only RACK-enabled connections feed that separate sample into RTO.
//# RTTM Rule: A TSecr value received in a segment MAY be used to update
//# the averaged RTT measurement only if the segment advances
//# the left edge of the send window, i.e., SND.UNA is
//# increased.
//= https://www.rfc-editor.org/rfc/rfc7323#section-4.2
//= type=test
//= reason=Ordinary RTTM and local-clock RACK delivery share a causal-round gate: next eligible original must be sent at or after the prior sampling ACK. Continuous sliding, delayed/stretched and same-tick flights count actual updates; dense SACK and mixed cumulative delivery retain exact RFC6298 history. Conservative one-per-RTT sampling avoids fixed-weight history truncation; Appendix G and many-per-window sampling are suggestions, not mandatory formulas.
//# to update the RTT estimator, an implementation SHOULD try to adhere
//# to the spirit of the history specified in [RFC6298].
fn timestamps_rtt_validated_echo_and_karn() {
    let cfg = cfg_with(1024, 128, |c| { c.timestamps = true; c.nagle = false; });
    for echo in [2000, 1999, 0, u32::MAX, 200_000] {
        let (mut a, _) = pair(cfg.clone(), 10); a.rtt = RttEstimator::new(1_000_000); send_w(&mut a, 2_000_000, b"sample");
        assert!(a.sample.is_some()); let (nx, ak) = (a.receive.next(), a.snd_nxt);
        timestamp_input(&mut a, 2_600_000, nx, ak, ACK, Some((5, echo)), b"");
        assert_eq!((a.rtt.srtt(), a.rtt.variance(), a.rtt.rto(), a.sample), (Some(600_000), 300_000, 1_800_000, None));
    }
    for (echo, rtt) in [(3000, Some(600_000)), (2000, Some(1_600_000)), (0, None), (u32::MAX, None)] {
        let (mut a, _) = pair(cfg.clone(), 10); (a.rtt, a.rtt_sample_after) = (RttEstimator::new(1_000_000), 0);
        send_w(&mut a, 2_000_000, b"lost"); a.timeout(3_000_000).unwrap();
        assert_eq!((tx(&mut a, 3_000_000).o.timestamps.unwrap().0, a.sample), (3000, None));
        let (rto, nx, ak) = (a.rtt.rto(), a.receive.next(), a.snd_nxt);
        timestamp_input(&mut a, 3_600_000, nx, ak, ACK, Some((6, echo)), b"");
        assert_eq!((a.rtt.srtt(), a.rtt.rto()), (rtt, rtt.map_or(rto, |r| 3 * r)));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
//= type=test
//= reason=Negotiated TS survives ordinary data/FIN/keepalive and clock wrap under minimum path budget; assertions include output rollback.
//# Once TSopt has been successfully negotiated, that is both <SYN> and
//# <SYN,ACK> contain TSopt, the TSopt MUST be sent in every non-<RST>
//# segment for the duration of the connection, and SHOULD be sent in an
//# <RST> segment (see Section 5.2 for details).
//= https://www.rfc-editor.org/rfc/rfc7323#section-4.1
//= type=test
//= reason=Native and tun_echo time is the characterized CLOCK_BOOTTIME provider, which rejects decreasing samples and measures suspend; other embedders owe physically monotonic, consistent-rate time with sufficient precision for protocol timing; violation leaves timing guarantees unspecified, never Rust UB or memory-safety violations. CallerTimebase accepts microsecond/nanosecond units and MSL <=255s, independently of wire ms/us periods. Nondecreasing input, endpoint timestamp half-range gaps and resource bounds are checked; physical rate/drift/precision and actual network MSL cannot be established here. Peer PAWS expires independently at2147s. Fixed wire cadence and opt-in microsecond frequency remain scoped policy exceptions, not literal conformance.
//# Values of this
//# clock MUST be at least approximately proportional to real time, in
//# order to measure actual RTT.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.4
//= type=test
//= reason=Native and tun_echo time is the characterized CLOCK_BOOTTIME provider, which rejects decreasing samples and measures suspend; other embedders owe physically monotonic, consistent-rate time with sufficient precision for protocol timing; violation leaves timing guarantees unspecified, never Rust UB or memory-safety violations. CallerTimebase accepts microsecond/nanosecond units and MSL <=255s, independently of wire ms/us periods. Nondecreasing input, endpoint timestamp half-range gaps and resource bounds are checked; physical rate/drift/precision and actual network MSL cannot be established here. Peer PAWS expires independently at2147s. Fixed wire cadence and opt-in microsecond frequency remain scoped policy exceptions, not literal conformance.
//# The recycling time of the timestamp clock MUST be greater than
//# MSL seconds.
//= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
//= type=test
//= reason=Wire TS fields u32 network-order; TSval uses selected local ticks (default milliseconds) modulo 32 bits. Physical rate guarantees separately TODO.
//# The Timestamps option carries two four-byte timestamp fields.  The
//# TSval field contains the current value of the timestamp clock of the
//# TCP sending the option.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.4
//= type=test
//= reason=Approved timestamp frequency policy exception: default1ms is within the quoted chosen1ms..1s range; explicit opt-in1us is outside it, like Linux tcp_usec_ts at pinned22430ae5d90ab288b0ee2ad99ae941f4a666b694 include/net/tcp.h. No literal range compliance is claimed for microseconds. Independent2147s peer PAWS expiry remains; native monotonicity comes from the characterized CLOCK_BOOTTIME provider; physical rate/precision and actual network MSL are not measured or declared resolution gates, and other embedders' clocks remain caller obligations.
//# Based upon these considerations, we choose a timestamp clock
//# frequency in the range 1 ms to 1 sec per tick.
fn timestamps_ip_budget_data_fin_keepalive_and_clock_wrap() {
    for v6 in [false, true] {
        let cfg = cfg_with(1024, 128, |c| { (c.timestamps, c.send_ip_payload_limit, c.nagle) = (true, 40, false); c.keepalive = Some(KeepaliveConfig { idle_us: 100_000, ..KeepaliveConfig::default() }); });
        let t = if v6 { Tuple { local: "[2001:db8::1]:1000".parse().unwrap(), remote: "[2001:db8::2]:2000".parse().unwrap() } } else { tuple() };
        let now = (u32::MAX as u64) * 1000; let mut a = Connection::active(t, cfg.clone(), 10, now).unwrap();
        let syn = packet(&mut a, now); assert_eq!(syn.len(), 40);
        let mut b = Connection::passive(reverse(t), cfg, 20, now, &wire::parse(ip(t), &syn).unwrap()).unwrap();
        deliver(&mut b, &mut a, now + 1_000); assert_eq!(del_p(&mut a, &mut b, now + 2_000).o.timestamps.unwrap().0, 1);
        a.write(b"12345678").unwrap(); small_noop(&mut a, now + 3_000, 39, |a| (a.now, a.snd_nxt, a.last_ack_sent, a.sample));
        assert_eq!(deliver(&mut a, &mut b, now + 3_000).len(), 40); b.immediate_ack(); deliver(&mut b, &mut a, now + 4_000);
        a.timeout(now + 104_000).unwrap(); assert_eq!(packet(&mut a, now + 104_000).len(), 32);
        a.shutdown().unwrap(); let fin = tx(&mut a, now + 105_000); assert!(fin.raw.len() == 32 && fin.flags() & FIN != 0);
    }
}
#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
//= type=test
//= reason=Negotiated TS probe and user-abort RST asserted; same-feature simultaneous opens retain negotiation.
//# Once TSopt has been successfully negotiated, that is both <SYN> and
//# <SYN,ACK> contain TSopt, the TSopt MUST be sent in every non-<RST>
//# segment for the duration of the connection, and SHOULD be sent in an
//# <RST> segment (see Section 5.2 for details).
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.2
//= type=test
//= reason=Local user abort on negotiated connection emits TS; only reactive RSTs omit it.
//# If an <RST> is being generated
//# because of a user abort, and Snd.TS.OK is set, then a Timestamps
//# option SHOULD be included in the <RST>.
fn timestamps_lower_mss_probe_garbage_keepalive_abort_and_simultaneous_open() {
    let cfg = cfg_with(1024, 128, |c| { c.timestamps = true; c.nagle = false; });
    let (mut a, _) = pair(cfg.clone(), 10); a.lower_mss(64).unwrap(); assert_eq!((a.mss, send_w(&mut a, 1_000, &[1; 100]).raw.len()), (52, 84));
    (a.probe_pending, a.snd_wnd) = (true, 0); let pr = tx(&mut a, 2_000); assert!(pr.raw.len() == 33 && pr.o.timestamps.is_some());
    let (mut a, _) = pair(cfg.clone(), 10);
    a.cold.keepalive = Some(KeepaliveConfig { send_garbage: true, ..KeepaliveConfig::default() }); (a.has_keepalive, a.keepalive_pending) = (true, true);
    assert_eq!(packet(&mut a, 1_000).len(), 33); a.abort(); let r = tx(&mut a, 2_000); assert!(r.flags() & RST != 0 && r.o.timestamps.unwrap().0 == 2);
    let (mut a, mut b) = (Connection::active(tuple(), cfg.clone(), 10, 0).unwrap(), Connection::active(reverse(tuple()), cfg, 20, 0).unwrap());
    let (as1, bs1) = (tx(&mut a, 1_000), tx(&mut b, 1_000)); in_pkt(&mut a, 2_000, &bs1); in_pkt(&mut b, 2_000, &as1);
    let (as2, bs2) = (tx(&mut a, 3_000), tx(&mut b, 3_000)); in_pkt(&mut a, 4_000, &bs2); in_pkt(&mut b, 4_000, &as2);
    assert_eq!((a.state, b.state, a.ts_recent, b.ts_recent), (State::Established, State::Established, 3, 3));
}
#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.1
//= type=test
//# As long as the receiving TCP peer continues to send acknowledgments in response
//# to the probe segments, the sending TCP peer MUST allow the connection to stay
//# open (MUST-37).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.1
//= type=test
//# The behavior
//# is subject to the implementation's resource management concerns, as
//# noted in [41].
fn application_stall_bounds_responsive_persist_and_window_shrink() {
    for (w, ex) in [(0, false), (0, true), (3, false), (3, true)] {
        let (mut a, _) = pair(config(64, 8), 100); if ex { a.set_application_timeout(Some(5_000_000)).unwrap(); }
        send_w(&mut a, 40, b"abcdefgh"); let una = a.snd_una; ack_a(&mut a, 50, una, w); let dl = 5_000_030;
        for now in [1_000_000, 2_000_000, 4_000_000, dl - 1] {
            a.timeout(now).unwrap(); a.transmit(now, &mut [0; 128]).unwrap(); ack_a(&mut a, now, una, w);
            assert_eq!((a.user_deadline(), a.application_deadline(), a.state()), (None, ex.then_some(dl), State::Established));
        }
        a.timeout(dl).unwrap();
        if ex { assert_eq!((a.close_reason(), a.take_events().closed), (Some(CloseReason::TimedOut), Some(CloseReason::TimedOut))); }
        else { assert_eq!(a.state(), State::Established); }
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.4.2
//= type=test
//# Note that if a TCP endpoint is reinitialized in
//# some sense, yet retains its memory of sequence numbers in use, then
//# it need not wait at all; it must only be sure to use sequence numbers
//# larger than those recently used.
#[test]
fn time_wait_reuse_and_application_progress() {
    let (mut a, _) = pair(config(1024, 128), 10);
    for fr in [0, 1, 0x7fff_ffff, 0x8000_0000, u32::MAX] {
        a.snd_nxt = Seq(fr);
        for c in [0, 1, 12345, 0x7fff_ffff, 0x8000_0000, u32::MAX] { let iss = a.reuse_iss(c); assert!(Seq(iss).after(Seq(fr)) && (!Seq(c).after(Seq(fr)) || iss == c)); }
    }
    a.snd_nxt = Seq(100_000); assert_ne!(a.reuse_iss(1), a.reuse_iss(2));
    for gr in [TimestampGranularity::Milliseconds, TimestampGranularity::Microseconds] {
        let (mut a, _) = pair(ConnectionConfig { timestamp_granularity: gr, ..config(1024, 128) }, 10);
        a.time_wait(); (a.timestamps, a.ts_recent, a.ts_latest) = (true, 1, 9);
        let mut syn = Segment { header: hdr_b(1, 0, SYN, 1024), options: wire::Options { timestamps: Some((8, 0)), ..wire::Options::default() }, raw_options: &[], payload: &[] };
        assert!(!a.reuse_syn(40, &syn, true)); a.ts_latest = u32::MAX; syn.options.timestamps = Some((0, 0)); assert!(a.reuse_syn(40, &syn, true));
        syn.options.timestamps = Some((0x7fff_ffff, 0)); assert!(!a.reuse_syn(40, &syn, true));
        a.timestamps = false; assert!(a.reuse_syn(40, &syn, true) && !a.reuse_syn(40, &syn, false) && !a.reuse_syn(240_000_030, &syn, true));
    }
    let (mut a, _) = pair(config(64, 8), 100);
    assert_eq!(a.set_application_timeout(Some(0)), Err(Error::InvalidArgument)); a.set_application_timeout(Some(1_000)).unwrap();
    a.write(b"abcdefgh").unwrap(); assert_eq!(a.application_deadline(), Some(1_030));
    small_noop(&mut a, 100, 1, |a| (a.application_deadline(), a.acknowledged)); packet(&mut a, 100); assert_eq!(a.application_deadline(), Some(1_030));
    let una = a.snd_una; ack_off(&mut a, 200, una, 4, 64); assert_eq!((a.acknowledged, a.application_deadline()), (4, Some(1_200)));
    ack_off(&mut a, 300, una, 4, 0); ack_off(&mut a, 400, una, 4, 64); assert_eq!(a.application_deadline(), Some(1_200));
    ack_off(&mut a, 500, una, 8, 64); assert_eq!((a.application_deadline(), a.acknowledged), (None, 8));
    a.timeout(2_000).unwrap(); a.write(b"new").unwrap(); assert_eq!(a.application_deadline(), Some(3_000));
    a.set_application_timeout(None).unwrap(); assert_eq!((a.application_deadline(), a.user_deadline()), (None, Some(2_000 + a.user_timeout_us)));
}
#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.3
//= type=test
//= reason=Invalid SYN Window Scale is clamped to 14 and emits at most one invalid_window_scale event per connection; the existing coalesced bounded endpoint event queue carries the diagnostic. Values 15/255 and repeated negotiation are covered without unbounded logging.
//# If a
//# Window Scale option is received with a shift.cnt value larger than
//# 14, the TCP SHOULD log the error but MUST use 14 instead of the
//# specified value.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.4
//= type=test
//= reason=Successful TS-bearing sequence-space bytes (including retransmitted copies and SYN/FIN) are transactionally limited by configured nonzero timestamp_bytes_per_tick <2^31. Exhaustion returns TimestampBudgetExceeded with caller time and protocol state unchanged; next tick resets credit. Boundary/wrap/output rollback tests verify the gate. Physical clock truth remains separately external.
//# It MUST tick at least once for each 2^31 bytes sent.
fn timestamp_contract_offset_budget_and_scale_diagnostic() {
    for u in [0, 1_000, 1_000_001, u64::MAX] { assert!(matches!(Connection::active(tuple(), cfg_with(64, 8, |c| c.timebase.units_per_second = u), 100, 0), Err(Error::InvalidArgument))); }
    let cfg = ConnectionConfig { timestamps: true, timestamp_bytes_per_tick: 8, ..config(64, 20) };
    let mut a = Connection::active(tuple(), cfg.clone(), 100, 0).unwrap(); a.set_timestamp_offset(u32::MAX);
    let mut raw = packet(&mut a, 1_000); let syn = seg_a(&raw); assert_eq!(syn.options.timestamps, Some((0, 0)));
    let sb = 20 + syn.raw_options.windows(3).position(|w| w[..2] == [3, 3]).unwrap() + 2;
    let patch = |b: &mut [u8], v: u8| { b[sb] = v; b[16..18].fill(0); let c = wire::checksum(ip(tuple()), b).unwrap(); b[16..18].copy_from_slice(&c.to_be_bytes()); };
    patch(&mut raw, 15); let syn = seg_a(&raw); assert_eq!((syn.options.window_scale, syn.options.invalid_window_scale), (Some(14), Some(15)));
    let mut inv = Connection::passive(reverse(tuple()), cfg.clone(), 800, 1_000, &syn).unwrap(); assert_eq!((inv.peer_scale, inv.take_events().invalid_window_scale), (14, Some(15)));
    patch(&mut raw, 255); let syn = seg_a(&raw); let mut b = Connection::passive(reverse(tuple()), cfg, 900, 1_000, &syn).unwrap();
    b.set_timestamp_offset(42); assert_eq!((b.peer_scale, b.take_events().invalid_window_scale), (14, Some(255)));
    b.learn_syn(&syn, false); assert_eq!(b.take_events().invalid_window_scale, None); deliver(&mut b, &mut a, 2_000); deliver(&mut a, &mut b, 2_000);
    let f1 = send_w(&mut a, 3_000, b"abcdefghijklmnop"); assert_eq!(f1.o.timestamps.unwrap().0, 2);
    let bef = (a.now, a.snd_nxt, a.timestamp_bytes, a.sample, a.rto_deadline);
    assert_eq!((a.transmit(3_000, &mut [0; 128]), (a.now, a.snd_nxt, a.timestamp_bytes, a.sample, a.rto_deadline)), (Err(Error::TimestampBudgetExceeded), bef));
    in_pkt(&mut b, 3_500, &f1); b.immediate_ack(); deliver(&mut b, &mut a, 4_000);
    assert!(a.rtt.srtt() == Some(1_000) && a.transmit(4_000, &mut [0; 128]).unwrap().is_some());
    let (now, res) = (a.now, a.now + (1u64 << 31) * 1_000); a.update_time(res).unwrap();
    assert_eq!((a.now, a.sample, a.last_timestamp_sent_at, a.update_time(now - 1)), (res, None, None, Err(Error::TimeWentBackwards)));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.4
//= type=test
//= reason=Approved frequency exception: default milliseconds lies in the chosen1ms..1s range, explicit microseconds lies outside it. Both local/peer modes, secret-offset wrap, mixed echoes and caller-unit validation are asserted, not universal literal range compliance or physical clock evidence.
//# Based upon these considerations, we choose a timestamp clock
//# frequency in the range 1 ms to 1 sec per tick.
fn timestamp_units_mixed_peer_echo_wrap_and_timebase() {
    use crate::{Endpoint, EndpointConfig};
    assert_eq!(ConnectionConfig::default().timestamp_granularity, TimestampGranularity::Milliseconds);
    for gr in [TimestampGranularity::Milliseconds, TimestampGranularity::Microseconds] {
        for pgr in [TimestampGranularity::Milliseconds, TimestampGranularity::Microseconds] {
            let cfg = ConnectionConfig { timestamps: true, timestamp_granularity: gr, nagle: false, ..config(256, 64) };
            let now = u32::MAX as u64 * gr.tick_us();
            let mut a = Connection::active(tuple(), cfg.clone(), 100, now).unwrap(); a.set_timestamp_offset(42);
            let syn = tx(&mut a, now); assert_eq!(syn.o.timestamps, Some((41, 0)));
            let mut b = Connection::passive(reverse(tuple()), ConnectionConfig { timestamp_granularity: pgr, ..cfg.clone() }, 900, now, &seg_a(&syn.raw)).unwrap();
            b.set_timestamp_offset(u32::MAX); let pv = (pgr.tick(now + 1) as u32).wrapping_add(u32::MAX);
            assert_eq!(del_p(&mut b, &mut a, now + 1).o.timestamps, Some((pv, 41)));
            assert_eq!(del_p(&mut a, &mut b, now + 2).o.timestamps, Some((a.timestamp_value(now + 2), pv)));
            for c in [&mut a, &mut b] {
                let old = c.timestamp_value(now + 2); c.immediate_ack();
                assert_eq!(tx(c, now + 3).o.timestamps.unwrap().0.wrapping_sub(old), u32::from(c.config.timestamp_granularity == TimestampGranularity::Microseconds));
                assert_eq!(c.timestamp_value(u64::MAX), (c.config.timestamp_granularity.tick(u64::MAX) as u32).wrapping_add(c.timestamp_offset));
            }
            (a.sample, a.last_timestamp_sent_at) = (Some((a.snd_nxt, now)), Some(now));
            let half = (1u64 << 31) * gr.tick_us();
            a.update_time(now + half - gr.tick_us()).unwrap(); assert!(a.sample.is_some());
            a.update_time(now + half).unwrap(); assert_eq!((a.sample, a.last_timestamp_sent_at), (None, None));
            let mut ep = Endpoint::new(EndpointConfig { connection: cfg, ..EndpointConfig::default() }, [1; 32], 0, |_| true).unwrap();
            assert_eq!(ep.on_timeout(half, 64), Err(crate::EndpointError::Connection(Error::AmbiguousTimeJump)));
            ep.on_timeout(half - 1, 64).unwrap(); ep.on_timeout(half, 64).unwrap();
        }
    }
}

#[test]
fn timestamp_credit_staleness_and_paws_expiry_matrix() {
    for gr in [TimestampGranularity::Milliseconds, TimestampGranularity::Microseconds] {
        let mut cfg = ConnectionConfig { timestamps: true, timestamp_granularity: gr, timestamp_bytes_per_tick: 1, ..config(64, 20) };
        let mut a = Connection::active(tuple(), cfg.clone(), 100, u64::MAX).unwrap(); packet(&mut a, u64::MAX); a.syn_pending = true; assert_eq!(a.next_deadline(), Some(u64::MAX));
        cfg.timestamps = false; let (mut a, _) = pair(cfg.clone(), 100); a.sample = Some((a.snd_nxt, 30)); a.update_time(30 + (1u64 << 31)).unwrap(); assert_eq!(a.sample, Some((a.snd_nxt, 30)));
        crate::Endpoint::new(crate::EndpointConfig { connection: cfg, ..crate::EndpointConfig::default() }, [1; 32], 0, |_| true).unwrap().on_timeout(1u64 << 40, 64).unwrap();
        for bud in [1, 8, 52] {
            let (mut a, mut b) = pair(ConnectionConfig { timestamps: true, timestamp_granularity: gr, nagle: false, timestamp_bytes_per_tick: bud, ..config(256, 64) }, 100);
            assert_eq!(a.mss, 52); let data = [b'x'; 104]; a.write(&data).unwrap(); a.shutdown().unwrap();
            let (st, mut rec, mut now) = (a.snd_nxt, Vec::new(), 1_000);
            while a.fin_sequence.is_none() {
                small_noop(&mut a, now, 31, |a| (a.now, a.snd_nxt, a.timestamp_bytes, a.sample, a.rto_deadline));
                let s = del_p(&mut a, &mut b, now); let fin = s.flags() & FIN != 0;
                assert!(s.len() as u32 + u32::from(fin) <= bud && s.seq() == s_u(st, rec.len() as u32) && !(s.len() as u32 == bud && fin));
                rec.extend_from_slice(&s.p);
                if !fin {
                    let bef = (a.now, a.snd_nxt, a.sample, a.rto_deadline);
                    assert_eq!((a.next_deadline(), a.transmit(now, &mut [0; 256]), (a.now, a.snd_nxt, a.sample, a.rto_deadline)), (Some(now + gr.tick_us()), Err(Error::TimestampBudgetExceeded), bef));
                }
                b.immediate_ack(); deliver(&mut b, &mut a, now + gr.tick_us() / 10); now += gr.tick_us(); a.timeout(now).unwrap();
                assert!(a.next_deadline().is_none_or(|d| d > now) && now <= 106_000);
            }
            assert_eq!((rec.as_slice(), a.fin_sequence, a.state, a.rto_deadline), (&data[..], Some(s_add(st, data.len() as u32)), State::FinWait2, None));
            read_eq(&mut b, &data);
        }
        let (mut a, mut b) = pair(ConnectionConfig { timestamps: true, timestamp_granularity: gr, timestamp_bytes_per_tick: 8, nagle: false, ..config(256, 64) }, 100);
        a.write(b"seven!!").unwrap(); deliver(&mut a, &mut b, 1_000);
        assert_eq!((&send_w(&mut a, 1_000, b"tail").p[..], a.timestamp_bytes, a.next_deadline()), (&b"t"[..], 8, Some(1_000 + gr.tick_us())));
        let bef = (a.now, a.snd_nxt, a.rto_deadline); assert_eq!((a.transmit(1_000, &mut [0; 256]), (a.now, a.snd_nxt, a.rto_deadline)), (Err(Error::TimestampBudgetExceeded), bef));
        a.snd_wnd = 0; a.arm_work(); let loss = a.loss_timer; a.timeout(2_000).unwrap();
        assert!(a.loss_timer == loss && a.next_deadline().is_some_and(|d| d > 2_000)); no_tx(&mut a, 2_000);
        a.snd_wnd = 256; a.arm_work(); a.retx_pending = true; let r = tx(&mut a, 2_000);
        assert_eq!((&r.p[..], a.timestamp_bytes, r.seq()), (&b"seven!!"[..], 7, 101));
        let mut c = Connection::active(tuple(), ConnectionConfig { timestamps: true, timestamp_granularity: gr, timestamp_bytes_per_tick: 1, ..config(64, 20) }, 100, 0).unwrap();
        packet(&mut c, 0); assert_eq!(c.timestamp_bytes, 1); c.syn_pending = true;
        assert_eq!((c.transmit(0, &mut [0; 256]), c.next_deadline()), (Err(Error::TimestampBudgetExceeded), Some(gr.tick_us())));
        c.timeout(1_000).unwrap(); assert_eq!(tx(&mut c, 1_000).flags() & SYN, SYN);
        for ts in [false, true] {
            let (mut a, _) = pair(ConnectionConfig { timestamps: ts, timestamp_granularity: gr, sack: true, rack: true, ..config(256, 64) }, 100);
            send_w(&mut a, 1_000, b"old"); let (sm, sr, dl, end) = (a.sample, a.rtt.srtt(), a.rto_deadline, a.snd_nxt);
            let rec = 1_000 + (1u64 << 32) * if ts { gr.tick_us() } else { 1_000 }; a.immediate_ack();
            small_tx(&mut a, rec, 19); assert_eq!((a.now, a.sample, a.rto_deadline), (1_000, sm, dl));
            a.update_time(rec).unwrap(); assert_eq!((a.sample, a.last_timestamp_sent_at, a.rack.valid(), a.rto_deadline, a.send.len()), (None, None, false, dl, 3));
            let (nx, pv) = (a.receive.next(), a.ts_recent); timestamp_input(&mut a, rec, nx, end, ACK, Some((pv, gr.tick(1_000) as u32)), b"");
            assert_eq!((a.snd_una, a.rtt.srtt(), a.send.len(), a.rto_deadline), (end, sr, 0, None));
        }
        for (off, rec) in [(0, 3u32), (0, u32::MAX - 2), (u32::MAX, 3), (u32::MAX, u32::MAX - 2)] {
            for age in [PAWS_RECENT_EXPIRY_US - 1, PAWS_RECENT_EXPIRY_US, PAWS_RECENT_EXPIRY_US + 1] {
                let (mut a, _) = pair(ConnectionConfig { timestamps: true, timestamp_granularity: gr, ..config(256, 64) }, u32::MAX - 2);
                a.set_timestamp_offset(off); (a.ts_recent, a.ts_latest, a.ts_recent_at) = (rec, rec, 123_456);
                let (now, nx, ak, stale, bef) = (123_456 + age, a.receive.next(), a.snd_nxt, rec.wrapping_sub(4), (rec, 123_456, rec));
                timestamp_input(&mut a, now, s_add(nx, 10_000), ak, ACK, Some((stale, 0)), b"x");
                assert_eq!((a.receive.next(), (a.ts_recent, a.ts_recent_at, a.ts_latest)), (nx, bef));
                for bad in [s_add(ak, 1), s_add(a.snd_una, 0u32.wrapping_sub(a.max_snd_wnd)).wrapping_add(u32::MAX)] {
                    timestamp_input(&mut a, now, nx, bad, ACK, Some((stale, 0)), b"x"); assert_eq!((a.receive.next(), (a.ts_recent, a.ts_recent_at, a.ts_latest)), (nx, bef));
                }
                timestamp_input(&mut a, now, nx, ak, ACK, None, b"x"); assert_eq!(a.receive.next(), nx); a.immediate_ack();
                assert_eq!((tx(&mut a, now).o.timestamps.unwrap(), (a.ts_recent, a.ts_recent_at, a.ts_latest)), ((a.timestamp_value(now), rec), bef));
                timestamp_input(&mut a, now, nx, ak, ACK, Some((stale, 0)), b"x");
                if age < PAWS_RECENT_EXPIRY_US { assert_eq!((a.receive.next(), (a.ts_recent, a.ts_recent_at, a.ts_latest)), (nx, bef)); }
                else {
                    assert_eq!((a.receive.next(), (a.ts_recent, a.ts_recent_at, a.ts_latest)), (s_add(nx, 1), (stale, now, stale)));
                    timestamp_input(&mut a, now + 1, s_add(nx, 1), ak, ACK, Some((stale.wrapping_sub(1), 0)), b"y");
                    assert_eq!((a.receive.next(), (a.ts_recent, a.ts_recent_at, a.ts_latest)), (s_add(nx, 1), (stale, now, stale)));
                }
            }
        }
    }
    let (mut a, _) = pair(ConnectionConfig { timestamps: true, timestamp_granularity: TimestampGranularity::Milliseconds, ..config(256, 64) }, 100);
    send_w(&mut a, 1_999, b"old"); let sm = a.sample; assert!(sm.is_some());
    let bnd = 1_999 + ((1u64 << 31) - 1) * 1_000;
    a.update_time(bnd).unwrap(); assert_eq!(a.sample, sm);
    a.update_time(bnd + 1).unwrap(); assert_eq!((a.sample, a.last_timestamp_sent_at), (None, None));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.4
//= type=test
//= reason=Approved fixed-tick SHOULD exception preserves network-rate small-window output: two one-byte windows in one default1ms tick with local Karn-safe RTT updates. Separate per-2^31-byte MUST credit remains enforced; no pacing or synthetic ticks.
//# In fact,
//# in order to be useful to the sender for round-trip timing, the
//# clock SHOULD tick at least once per window's worth of data, and
//# even with the window extension defined in Section 2.2, 2^31
//# bytes must be at least two windows.
fn timestamp_fixed_tick_preserves_small_window_network_rate_and_local_rtt() {
    let (mut a, mut b) = pair(ConnectionConfig { timestamps: true, nagle: false, receive_capacity: 1, ..config(256, 64) }, 100);
    let (mut er, mut vs) = (a.rtt.clone(), Vec::new());
    for now in [100, 110] {
        assert_eq!(a.snd_wnd, 1); a.write(b"x").unwrap(); let s = del_p(&mut a, &mut b, now);
        assert_eq!(&s.p[..], b"x"); vs.push(s.o.timestamps.unwrap().0);
        assert_eq!(b.read(&mut [0; 1]).unwrap(), 1); b.immediate_ack(); deliver(&mut b, &mut a, now + 10); er.sample(10);
        assert_eq!((a.send.len(), a.rtt.srtt(), a.rtt.variance(), a.rtt.rto()), (0, er.srtt(), er.variance(), er.rto()));
    }
    assert_eq!(vs[0], vs[1]);
}

#[test]
fn timestamp_mixed_units_and_long_idle_endpoint_interop() {
    use crate::{Endpoint, EndpointConfig};
    let xfer = |f: &mut Endpoint, t: &mut Endpoint, now: Instant| {
        let mut out = [0; 256]; let p = f.poll_transmit(now, &mut out, 64).unwrap().packet.unwrap();
        t.input(now, p.ip, &out[..p.len]).unwrap(); out[..p.len].to_vec()
    };
    let ep_pair = |gr, peer_ts| {
        let cfg = EndpointConfig { max_connections: 2, connection: ConnectionConfig { timestamps: true, timestamp_granularity: gr, nagle: false, ..config(256, 64) }, ..EndpointConfig::default() };
        let mut pcfg = cfg.clone(); (pcfg.connection.timestamps, pcfg.connection.timestamp_granularity) = (peer_ts, TimestampGranularity::Milliseconds);
        let (mut a, mut b) = (Endpoint::new(cfg, [1; 32], 0, |_| true).unwrap(), Endpoint::new(pcfg, [2; 32], 0, |_| true).unwrap());
        let l = b.listen(tuple().remote, 1).unwrap(); let id = a.connect(0, tuple().local, tuple().remote).unwrap();
        xfer(&mut a, &mut b, 0); xfer(&mut b, &mut a, 10); let hs = xfer(&mut a, &mut b, 20);
        let peer = b.accept(l).unwrap(); (a, b, id, peer, hs)
    };
    let m = 60_000_000;
    for (gr, iv, ex) in [(TimestampGranularity::Microseconds, 30 * m, 1u32), (TimestampGranularity::Microseconds, 40 * m, 1), (ConnectionConfig::default().timestamp_granularity, 40 * m, 1), (TimestampGranularity::Microseconds, 20 * m, 3)] {
        let (mut a, mut b, id, peer, hs) = ep_pair(gr, true);
        let (mut prev, mut clk) = (seg_a(&hs).options.timestamps.unwrap().0, 20u64);
        for k in 1..=ex {
            let now = 20 + iv * u64::from(k);
            while clk < now { clk = (clk + 600_000_000).min(now); assert!(!a.on_timeout(clk, 64).unwrap() && !b.on_timeout(clk, 64).unwrap()); }
            assert_eq!(a.write(id, b"x").unwrap(), 1); let raw = xfer(&mut a, &mut b, now); let d = seg_a(&raw);
            let ts = d.options.timestamps.unwrap().0; assert_eq!((d.payload, ts.wrapping_sub(prev)), (&b"x"[..], (iv / gr.tick_us()) as u32));
            prev = ts; assert_eq!((b.readable_bytes(peer).unwrap(), b.read(peer, &mut [0; 1]).unwrap()), (1, 1));
            let at = now + 500_000; b.on_timeout(at, 64).unwrap(); let raw_a = xfer(&mut b, &mut a, at); let ak = seg_b(&raw_a);
            assert_eq!((ak.payload.is_empty(), ak.header.flags & ACK, ak.header.acknowledgment, a.acknowledged(id).unwrap()), (true, ACK, d.header.sequence.wrapping_add(1), u64::from(k)));
            clk = at;
        }
    }
    for (gr, neg) in [(TimestampGranularity::Milliseconds, false), (TimestampGranularity::Milliseconds, true), (TimestampGranularity::Microseconds, false), (TimestampGranularity::Microseconds, true)] {
        let (mut a, mut b, id, peer, _) = ep_pair(gr, neg); assert_eq!(a.next_deadline(), None);
        let (day, step, mut clk) = (86_400_000_000, (1u64 << 30) * gr.tick_us(), 20u64);
        while clk < 26 * day { clk = clk.saturating_add(step).min(26 * day); assert!(!a.on_timeout(clk, 64).unwrap() && !b.on_timeout(clk, 64).unwrap()); }
        assert_eq!(a.write(id, b"resumed").unwrap(), 7); xfer(&mut a, &mut b, 26 * day);
        let mut rd = [0; 7]; assert_eq!((b.read(peer, &mut rd).unwrap(), &rd), (7, b"resumed"));
        b.on_timeout(26 * day + 500_000, 64).unwrap(); xfer(&mut b, &mut a, 26 * day + 500_000); assert_eq!(a.acknowledged(id).unwrap(), 7);
        clk = 26 * day + 500_000; while clk < 52 * day { clk = clk.saturating_add(step).min(52 * day); a.on_timeout(clk, 64).unwrap(); b.on_timeout(clk, 64).unwrap(); }
        a.abort(id).unwrap(); a.release(id).unwrap(); xfer(&mut a, &mut b, 52 * day); assert_eq!(b.state(peer).unwrap(), State::Closed);
        a.on_timeout(52 * day + 240_000_000, 64).unwrap(); a.poll_transmit(52 * day + 240_000_000, &mut [0; 256], 64).unwrap(); assert!(!a.connection_exists(id));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6928#section-2
//= type=test
//= reason=Initial/restart epoch retains original byte range and bytes sent before first advancing data ACK. RTO, Reno/SACK/RACK loss and TLP repair latch inferred loss; >4096 bytes selects future RFC3390 restart bound without increasing cwnd. Wrap, initial/restart, fast/RTO, 4096/4097 and actual future burst tests cover fallback.
//# Furthermore, to limit any negative effect that a larger initial window may have on links with limited bandwidth or buffer space, implementations SHOULD fall back to RFC 3390 for the restart window (RW) if any packet loss is detected during either the initial window or a restart window, and more than 4 KB of data is sent.
//= https://www.rfc-editor.org/rfc/rfc6928#section-9
//= type=test
//= reason=IW10 divided/delayed new ACKs with outstanding flight restart at ACKtime+current RTO after estimator update; duplicate ACK does not restart, last new ACK cancels. RFC6298 universal timing audit remains separate.
//# To minimize spurious retransmissions, implementations MUST follow RFC 6298 [RFC6298] to restart the retransmission timer with the current value of RTO for each ACK received that acknowledges new data.
fn iw10_loss_fallback_boundaries_restart_and_new_ack_timer() {
    for total in [4_096, 4_097] {
        for (fast, rest) in [(false, false), (false, true), (true, false), (true, true)] {
            let (mut a, _) = pair(ConnectionConfig { initial_window: InitialWindow::Iw10, recovery_algorithm: if fast && !rest { RecoveryAlgorithm::Reno } else { RecoveryAlgorithm::NewReno }, nagle: false, rto_min_us: 1_000, ..config(65_536, 1_000) }, u32::MAX - 2_000);
            ack_una(&mut a, 35, 32_767);
            if rest { send_w(&mut a, 40, b"warmup"); ack_nxt(&mut a, 100, 32_767); a.update_time(2_000_000).unwrap(); }
            a.write(&vec![7; total]).unwrap(); a.flush().unwrap();
            let (sa, st) = (if rest { 2_000_001 } else { 1_000 }, a.snd_nxt);
            let sent: usize = drain_pkts(&mut a, sa).iter().map(Pkt::len).sum();
            assert_eq!((sent, a.iw_epoch.unwrap().bytes), (total, total as u32));
            if fast { for i in 1..=3 { ack_a(&mut a, sa + i, st, 32_767); } assert!(a.retx_pending); }
            else { fire_rto(&mut a); assert_eq!(a.congestion.cwnd(), 1_000); }
            assert_eq!((a.iw_setup_loss(), a.iw_fallback), (true, total > 4_096));
            let (end, now, pr) = (a.snd_nxt, a.now + 100, a.rto());
            for off in [500, 1_000, total as u32] {
                ack_off(&mut a, now + u64::from(off), st, off, 32_767);
                if off < total as u32 { let dl = Some(a.now + a.rto()); assert_eq!(a.rto_deadline, dl); let t = a.now + 1; ack_off(&mut a, t, st, off, 32_767); assert_eq!(a.rto_deadline, dl); }
                else { assert_eq!(a.rto_deadline, None); }
            }
            assert!(a.snd_una == end && (!fast || a.rto() != pr));
            a.congestion = Congestion::new(1_000, RecoveryAlgorithm::NewReno, InitialWindow::Iw10, a.iss);
            a.write(&vec![9; 20_000]).unwrap(); let t = a.now + a.rto() + 1;
            assert_eq!(drain_pkts(&mut a, t).iter().map(Pkt::len).sum::<usize>(), if total > 4_096 { 4_000 } else { 10_000 });
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc6928#section-2
//= type=test
//= reason=Partial ACK closes iw_epoch.open while preserving loss detection over remaining IW bytes; completing ACK reaching epoch.end retires iw_epoch=None so 4 GiB wrap-around loss never falsely latches iw_fallback or iw_setup_loss.
//# Furthermore, to limit any negative effect that a larger initial window may have on links with limited bandwidth or buffer space, implementations SHOULD fall back to RFC 3390 for the restart window (RW) if any packet loss is detected during either the initial window or a restart window, and more than 4 KB of data is sent.
#[test]
fn iw10_epoch_retires_on_end_ack_preventing_4gib_wrap_aliasing() {
    for iss in [100u32, u32::MAX - 2_000] {
        let cfg = ConnectionConfig {
            initial_window: InitialWindow::Iw10,
            nagle: false,
            rto_min_us: 1_000,
            ..config(65_536, 1_000)
        };
        let (mut a, _) = pair(cfg, iss);
        ack_una(&mut a, 35, 32_767);
        let base = a.snd_una;
        a.write(&[7; 6_000]).unwrap();
        let sent: usize = drain_pkts(&mut a, 40).iter().map(Pkt::len).sum();
        assert_eq!(sent, 6_000);
        assert_eq!(a.iw_epoch.unwrap().bytes, 6_000);
        assert!(a.iw_epoch.unwrap().open);

        // Partial ACK closes epoch.open (so new segments do not extend bytes) while retaining epoch for remaining IW bytes.
        ack_off(&mut a, 50, base, 1_000, 32_767);
        let ep = a.iw_epoch.expect("partial ACK must retain iw_epoch until epoch.end is ACKed");
        assert!(!ep.open && ep.bytes == 6_000);
        a.write(&[8; 2_000]).unwrap();
        assert_eq!(drain_pkts(&mut a, 55).iter().map(Pkt::len).sum::<usize>(), 2_000);
        assert_eq!(a.iw_epoch.unwrap().bytes, 6_000);

        // Cumulative ACK reaching epoch.end retires iw_epoch completely.
        ack_off(&mut a, 65, base, 6_000, 32_767);
        assert!(a.iw_epoch.is_none(), "ACK reaching epoch.end must retire iw_epoch");
        ack_off(&mut a, 70, base, 8_000, 32_767);
        assert!(a.flight() == 0 && a.iw_epoch.is_none());

        // Advance sequence numbers by 4 GiB back onto the original IW range [base, base+6000) without an idle restart.
        let mut t = 80u64;
        a.send_base = base;
        a.snd_una = base;
        a.snd_nxt = base;
        a.snd_sml = base;
        a.last_sent = t;
        a.write(&[9; 5_000]).unwrap();
        assert_eq!(drain_pkts(&mut a, t).iter().map(Pkt::len).sum::<usize>(), 5_000);
        assert!(a.iw_epoch.is_none(), "steady-state TX after 4 GiB wrap must not reopen iw_epoch");

        // Trigger both 3-dupACK and RTO loss on the wrapped range [base, base+5000): MUST NOT poison iw_fallback or iw_setup_loss.
        for _ in 1..=3 {
            t += 1;
            ack_a(&mut a, t, base, 32_767);
        }
        assert!(a.retx_pending && !a.iw_setup_loss() && !a.iw_fallback);
        fire_rto(&mut a);
        assert!(!a.iw_setup_loss() && !a.iw_fallback && a.restart_window() == 10_000);
    }
}

//= https://www.rfc-editor.org/rfc/rfc9937#section-6.1
//= type=test
//= reason=Non-SACK and simplex-SACK 3-dupACK fast-recovery entry initializes PRR only when Rack is valid (matching SACK and ECN PRR entry), avoiding RecoverFS=0 deadlock when Rack is abandoned; also verifies non-SACK NewReno PRR zero-credit pending-retransmit pure ACK carries SEG.SEQ=SND.NXT rather than SND.NXT-1.
//# At the beginning of a congestion control response episode initiated
//# by the congestion control algorithm, a data sender using PRR MUST
//# initialize the PRR state.
#[test]
fn rfc9937_abandoned_rack_nonsack_prr_init_and_zero_credit_pure_ack_seq() {
    // Part 1: Non-SACK and simplex-SACK (!sack_send) 3-dupACK fast recovery with abandoned Rack
    // must NOT initialize Prr::new(0) (which deadlocks fast retransmit until RTO).
    for iss in [100u32, u32::MAX - 4_000] {
        for simplex_sack in [false, true] {
            let mut a = Connection::active(
                tuple(),
                ConnectionConfig {
                    prr: true,
                    sack: simplex_sack,
                    rack: false,
                    initial_window: InitialWindow::Iw10,
                    nagle: false,
                    ..config(65_536, 1_000)
                },
                iss,
                0,
            )
            .unwrap();
            let syn = packet(&mut a, 0);
            let mut b = Connection::passive(
                reverse(tuple()),
                ConnectionConfig {
                    sack: false, // peer does not advertise SACK -> !a.sack_send
                    ..config(65_536, 1_000)
                },
                900,
                10,
                &seg_a(&syn),
            )
            .unwrap();
            deliver(&mut b, &mut a, 20);
            deliver(&mut a, &mut b, 30);
            assert!(!a.sack_send);

            let (base, win) = (a.snd_una, (a.snd_wnd >> a.peer_scale) as u16);
            ack_a(&mut a, 35, base, win);
            send_n(&mut a, 40, 0x55, 10_000, 10);
            let high = a.snd_nxt;
            a.rack.abandon(high);
            assert!(!a.rack.valid() && a.rack.diagnostic_packet_counts().unacked == 0);

            for k in 1..=3u64 {
                ack_a(&mut a, 50 + k, base, win);
            }
            assert!(a.congestion.in_recovery() && a.retx_pending);
            assert!(a.prr.is_none(), "abandoned Rack must skip PRR init instead of Prr::new(0) deadlock");
            let retx = tx(&mut a, 55);
            assert_eq!((retx.seq(), retx.len()), (base.0, 1_000), "fast retransmit must emit immediately");
            assert!(!a.retx_pending);
            ack_a(&mut a, 60, high, win);
            assert!(!a.congestion.in_recovery() && a.snd_una == high);
        }

        // Contrast: valid Rack initializes PRR with RecoverFS == 10 and completes cleanly.
        let (mut a, _) = pair(
            ConnectionConfig {
                prr: true,
                sack: false,
                rack: false,
                initial_window: InitialWindow::Iw10,
                nagle: false,
                ..config(65_536, 1_000)
            },
            iss,
        );
        let (base, win) = (a.snd_una, (a.snd_wnd >> a.peer_scale) as u16);
        ack_a(&mut a, 35, base, win);
        send_n(&mut a, 40, 0x55, 10_000, 10);
        let high = a.snd_nxt;
        for k in 1..=3u64 {
            ack_a(&mut a, 50 + k, base, win);
        }
        assert_eq!(a.prr.unwrap().counters().0, 10);
        let retx = tx(&mut a, 55);
        assert_eq!((retx.seq(), retx.len()), (base.0, 1_000));
        ack_a(&mut a, 60, high, win);
        assert!(a.prr.is_none() && a.congestion.cwnd() == a.congestion.ssthresh());

        // Part 2: Non-SACK NewReno PRR with retx_pending && prr.credit() == 0 && ack_pending
        // must emit pure ACK with SEG.SEQ == SND.NXT (never SND.NXT - 1), preserving retx_pending
        // until subsequent ACK grants PRR credit.
        let (mut a, _) = pair(
            ConnectionConfig {
                prr: true,
                sack: false,
                rack: false,
                initial_window: InitialWindow::Iw10,
                recovery_algorithm: RecoveryAlgorithm::NewReno,
                delayed_ack_us: 0,
                nagle: false,
                ..config(65_536, 1_000)
            },
            iss,
        );
        let (base, win) = (a.snd_una, (a.snd_wnd >> a.peer_scale) as u16);
        ack_a(&mut a, 35, base, win);
        send_n(&mut a, 40, 0x55, 10_000, 10);
        let snd_nxt = a.snd_nxt;
        for k in 1..=3u64 {
            ack_a(&mut a, 50 + k, base, win);
        }
        assert_eq!(a.prr.unwrap().credit(), 1);
        let r1 = tx(&mut a, 55);
        assert_eq!((r1.seq(), r1.len()), (base.0, 1_000));
        assert_eq!(a.prr.unwrap().counters(), (10, 1, 1));
        assert_eq!(a.prr.unwrap().credit(), 0);

        // The ACK stops inside the first resend. NewReno arms retx_pending but gets no extra credit.
        ack_off(&mut a, 60, base, 500, win);
        assert!(a.retx_pending && a.prr.unwrap().credit() == 0);
        let out_before = a.prr.unwrap().counters().2;

        // Peer data arrives -> arms ack_pending while retx_pending && prr.credit() == 0.
        let rcv_next = a.receive.next();
        inject(&mut a, 61, rcv_next, base.wrapping_add(500), ACK | PSH, win, b"ping");
        assert!(a.ack_pending && a.retx_pending && a.prr.unwrap().credit() == 0);

        let pure_ack = tx(&mut a, 61);
        assert_eq!(pure_ack.len(), 0);
        assert_eq!(pure_ack.flags(), ACK);
        assert_eq!(
            pure_ack.seq(),
            snd_nxt.0,
            "pure ACK during zero-credit PRR must use SEG.SEQ == SND.NXT, not SND.NXT - 1"
        );
        assert_eq!(pure_ack.ack(), rcv_next.wrapping_add(4).0);
        assert!(a.retx_pending, "pure ACK must preserve retx_pending until PRR grants credit");
        assert_eq!(a.prr.unwrap().counters().2, out_before);

        // The first duplicate still leaves credit at zero. The second grants an ordinary retry.
        ack_off(&mut a, 64, base, 500, win);
        no_tx(&mut a, 64);
        ack_off(&mut a, 65, base, 500, win);
        assert_eq!(a.prr.unwrap().credit(), 1);
        let r2 = tx(&mut a, 65);
        assert_eq!((r2.seq(), r2.len()), (base.wrapping_add(500).0, 500));
        assert!(!a.retx_pending);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6928#section-3
//= type=test
//= reason=Default storage advertises >=10 local RMSS on initial SYN/SYNACK; explicitly configured slow-link storage advertises <10. No bandwidth autodetection or deployment performance claim.
//# Some implementations advertise a small initial receive window (Table 2 in [Duk10]), effectively limiting how much window a remote host may use. In order to realize the full benefit of the large initial window, implementations are encouraged to advertise an initial receive window of at least 10 segments, except for the circumstances where a larger initial window is deemed harmful. (See Section 8 below.)
//= https://www.rfc-editor.org/rfc/rfc6928#section-8
//= type=test
//= reason=Manual receive_capacity=4000 with local RMSS=1000 advertises four segments on both handshake directions; default capacity advertises >=10. Manual mitigation selected, no low-speed autodetection claim.
//# The negative impact can be mitigated by hosts directly connected to a low-speed link advertising an initial receive window smaller than 10 segments. This can be achieved either through manual configuration by the users or through the host stack auto-detecting the low- bandwidth links.
fn iw10_initial_receive_window_and_manual_slow_link() {
    for cap in [65_536, 4_000] {
        let cfg = ConnectionConfig { initial_window: InitialWindow::Iw10, ..config(cap, 1_000) };
        let mut a = Connection::active(tuple(), cfg.clone(), 100, 0).unwrap(); let syn = tx(&mut a, 0);
        assert_eq!((syn.h.window, syn.h.window >= 10 * cfg.mss), (cap.min(65_535) as u16, cap >= 10_000));
        let mut b = Connection::passive(reverse(tuple()), cfg, 900, 10, &seg_a(&syn.raw)).unwrap();
        assert_eq!(tx(&mut b, 10).h.window, syn.h.window);
    }
}

#[test]
fn iw10_sack_rack_epoch_and_reactive_reset_validation() {
    for rack in [false, true] {
        let (mut a, _) = pair(ConnectionConfig { initial_window: InitialWindow::Iw10, sack: true, rack, nagle: false, ..config(65_536, 1_000) }, u32::MAX - 2_000);
        a.rack.sample(1_000, 30); a.write(&[7; 5_000]).unwrap(); let st = a.snd_nxt;
        for n in 1..=5 { packet(&mut a, n * 1_000); }
        let (nx, high) = (a.receive.next(), a.snd_nxt);
        inject_sack(&mut a, 10_000, nx, st, ACK, 32_767, b"", &[(s_u(st, 1_000), high.0)]);
        if !a.iw_fallback { a.timeout(a.rack.deadline.unwrap()).unwrap(); }
        assert!(a.iw_fallback && a.iw_setup_loss() && a.restart_window() == 4_000);
    }
    for b in [0, 1 << 31] { assert!(matches!(Connection::active(tuple(), cfg_with(64, 8, |c| c.timestamp_bytes_per_tick = b), 100, 0), Err(Error::InvalidArgument))); }
    for m in [0, 255_000_001] { assert!(matches!(Connection::active(tuple(), cfg_with(64, 8, |c| c.timebase.max_segment_lifetime_us = m), 100, 0), Err(Error::InvalidArgument))); }
    assert!((1u64 << 32) * 1_000 > CallerTimebase::default().max_segment_lifetime_us);
    for b in [28, 31, 32] {
        let mut a = Connection::active(tuple(), ConnectionConfig { send_ip_payload_limit: b, ..config(64, 8) }, 100, 0).unwrap();
        packet(&mut a, 0); timestamp_input(&mut a, 1_000, Seq(900), Seq(99), ACK, Some((77, 0)), b"");
        let r = tx(&mut a, 1_000); assert_eq!((r.flags(), r.o.timestamps), (RST, None));
    }
}
#[test]
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.6
//= type=test
//= reason=Actual ten-MSS loss lowers threshold immediately to7000, existing PRR controls repairs and exits to reduced cwnd for both recovery selectors; peer/packet format unchanged. Floor helpers complement this flight vector.
//# ssthresh =  flight_size * β      new  ssthresh
//# cubic
//# cwnd      = cwnd                 save  cwnd
//# prior
//# ⎧max(ssthresh, 2)    reduction on loss, cwnd >= 2 SMSS
//# cwnd =      ⎨max(ssthresh, 1)    reduction on ECE, cwnd >= 1 SMSS
//# ⎩
//# ssthresh =  max(ssthresh, 2)     ssthresh >= 2 SMSS
//#
//# Figure 5
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.6
//= type=test
//= reason=Actual ten-MSS loss lowers threshold immediately to7000, existing PRR controls repairs and exits to reduced cwnd for both recovery selectors; peer/packet format unchanged. Floor helpers complement this flight vector.
//# In the case of packet loss, the
//# sender MUST reduce _cwnd_ and _ssthresh_ immediately upon entering
//# loss recovery, similar to [RFC5681] (and [RFC6675]).
//= https://www.rfc-editor.org/rfc/rfc9438#section-5.10
//= type=test
//= reason=Actual ten-MSS loss lowers threshold immediately to7000, existing PRR controls repairs and exits to reduced cwnd for both recovery selectors; peer/packet format unchanged. Floor helpers complement this flight vector.
//# CUBIC requires only changes to congestion control at the sender, and
//# it does not require any changes at receivers.  That is, a CUBIC
//# sender works correctly with Reno receivers.  In addition, CUBIC does
//# not require any changes to routers and does not require any
//# assistance from routers.
fn cubic_ten_mss_loss_threshold_and_existing_prr_wire_exit() {
    assert_eq!(ConnectionConfig::default().congestion_algorithm, CongestionAlgorithm::Reno);
    for (alg, rec) in [(CongestionAlgorithm::Reno, RecoveryAlgorithm::Reno), (CongestionAlgorithm::Reno, RecoveryAlgorithm::NewReno), (CongestionAlgorithm::Cubic, RecoveryAlgorithm::Reno), (CongestionAlgorithm::Cubic, RecoveryAlgorithm::NewReno)] {
        for iss in [100, u32::MAX - 4999] {
            let (mut a, b) = primed_pair(ConnectionConfig { congestion_algorithm: alg, recovery_algorithm: rec, initial_window: InitialWindow::Iw10, prr: true, nagle: false, ..config(32_000, 1000) }, iss);
            assert_eq!((alloc::format!("{:?}", a.congestion).contains("cubic: Some"), alloc::format!("{:?}", b.congestion).contains("cubic: Some")), (alg == CongestionAlgorithm::Cubic, alg == CongestionAlgorithm::Cubic));
            let base = a.snd_una; a.write(&[0x55; 20_000]).unwrap();
            for raw in tx_n(&mut a, 100_000, 10) { assert_eq!(seg_a(&raw).payload.len(), 1000); }
            assert_eq!(a.data_flight(), 10_000); no_tx(&mut a, 100_000);
            let w = (a.snd_wnd >> a.peer_scale) as u16; for now in 200_000..200_003 { ack_a(&mut a, now, base, w); }
            let th = if alg == CongestionAlgorithm::Cubic { 7000 } else { 5000 };
            assert_eq!((a.congestion.ssthresh(), a.prr.unwrap().credit()), (th, 1));
            small_noop(&mut a, 200_003, 20, |a| (alloc::format!("{:?}", a.congestion), a.prr.unwrap().counters()));
            let r = tx(&mut a, 200_003); assert!(r.seq() == base.0 && r.len() == 1000 && r.p.iter().all(|&x| x == 0x55) && a.prr.unwrap().counters() == (10, 1, 1));
            ack_off(&mut a, 300_000, base, 10_000, w); assert!(a.prr.is_none() && a.congestion.cwnd() == th);
            for i in 0..th / 1000 { let s = tx(&mut a, 300_000); assert_eq!((s.seq(), s.len()), (s_u(base, 10_000 + i * 1000), 1000)); }
            no_tx(&mut a, 300_000); assert_eq!(a.data_flight(), th);
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.1.2
//= type=test
//= reason=Real handshake supplies SRTT; actual loss/recovery/CA ACKs, unfilled suffix and idle/output failure prove composed byte growth and caller-unit timing.
//# *  _RTT_: Smoothed round-trip time in seconds, calculated as
//# described in [RFC6298].
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.2
//= type=test
//= reason=Real handshake supplies SRTT; actual loss/recovery/CA ACKs, unfilled suffix and idle/output failure prove composed byte growth and caller-unit timing.
//# CUBIC maintains the ACK clocking of Reno by increasing the congestion
//# window only at the reception of a new ACK.  It does not make any
//# changes to the TCP Fast Recovery and Fast Retransmit algorithms
//# [RFC6582] [RFC6675].
fn cubic_wire_growth_idle_and_transactional_clocks_in_caller_units() {
    let trace = |sc: u64| {
        let cfg = ConnectionConfig { congestion_algorithm: CongestionAlgorithm::Cubic, recovery_algorithm: RecoveryAlgorithm::Reno, initial_window: InitialWindow::Iw10, timebase: CallerTimebase { units_per_second: 1_000_000 * sc, ..CallerTimebase::default() }, prr: true, nagle: false, ..config(32_000, 1000) };
        let mut a = Connection::active(tuple(), cfg.clone(), 100, 0).unwrap();
        let mut b = Connection::passive(reverse(tuple()), cfg, 900, 50_000 * sc, &seg_a(&packet(&mut a, 0))).unwrap();
        deliver(&mut b, &mut a, 100_000 * sc); deliver(&mut a, &mut b, 100_000 * sc); assert_eq!(a.rtt.srtt(), Some(100_000 * sc));
        let base = a.snd_una; send_w(&mut a, 200_000 * sc, &[0x55; 1000]); ack_off(&mut a, 300_000 * sc, base, 1000, 32_000); assert_eq!(a.congestion.cwnd(), 10_000);
        let base = a.snd_una; send_n(&mut a, 400_000 * sc, 0x55, 20_000, 10);
        for i in 0..3 { ack_a(&mut a, (500_000 + i) * sc, base, 32_000); }
        packet(&mut a, 500_003 * sc); ack_off(&mut a, 600_000 * sc, base, 10_000, 32_000); assert_eq!(a.congestion.cwnd(), 7000);
        tx_n(&mut a, 700_000 * sc, 7); ack_off(&mut a, 800_000 * sc, base, 17_000, 32_000);
        let gr = a.congestion.cwnd(); assert!(gr > 7000 && gr < 8000);
        tx_n(&mut a, 800_000 * sc, 3); ack_off(&mut a, 900_000 * sc, base, 20_000, 32_000); assert_eq!(a.congestion.cwnd(), gr);
        a.write(&[0x66; 20_000]).unwrap(); small_noop(&mut a, 10_000_000 * sc, 20, |a| alloc::format!("{:?}", a.congestion));
        let (st, rs) = (a.snd_una, gr.min(a.restart_window())); drain_pkts(&mut a, 10_000_000 * sc);
        let fl = rs / 1000 * 1000; assert_eq!(a.data_flight(), fl); ack_off(&mut a, 10_100_000 * sc, st, fl, 32_000);
        let res = a.congestion.cwnd(); assert!(res > rs && res < rs + 1000 && (100_000..120_000).contains(&(a.rtt.srtt().unwrap() / sc)));
        (gr, res)
    };
    assert_eq!(trace(1), trace(1000));
}

#[test]
fn cubic_sack_rack_prr_and_receiver_limited_flight() {
    for alg in [CongestionAlgorithm::Reno, CongestionAlgorithm::Cubic] {
        for iss in [0, u32::MAX - 4999] {
            let (mut a, _) = primed_pair(ConnectionConfig { congestion_algorithm: alg, initial_window: InitialWindow::Iw10, sack: true, rack: true, prr: true, nagle: false, ..config(32_000, 1000) }, iss);
            let (base, nx, w) = (a.snd_una, a.receive.next(), (a.snd_wnd >> a.peer_scale) as u16); send_n(&mut a, 100_000, 0x55, 20_000, 10);
            inject_sack(&mut a, 200_000, nx, base, ACK, w, b"", &[(s_u(base, 7000), s_u(base, 10_000))]);
            let te = a.prr.is_none(); if te { a.timeout(a.rack.deadline.unwrap()).unwrap(); }
            let th = if alg == CongestionAlgorithm::Cubic { 7000 } else { 5000 };
            let rfs = a.prr.unwrap().counters().0; assert_eq!((a.congestion.ssthresh(), a.sack_recovery.is_some(), rfs), (th, true, if te { 7 } else { 10 }));
            let now = a.now; let r = tx(&mut a, now); assert_eq!((r.seq(), r.len(), a.prr.unwrap().counters()), (base.0, 1000, (rfs, 3, 1)));
            inject_sack(&mut a, now + 100_000, nx, s_add(base, 10_000), ACK, w, b"", &[]);
            assert!(a.sack_recovery.is_none() && a.prr.is_none() && a.congestion.cwnd() == th);
        }
        let (mut a, _) = pair(ConnectionConfig { congestion_algorithm: alg, initial_window: InitialWindow::Iw10, nagle: false, ..config(32_000, 1000) }, 100);
        let base = a.snd_una; send_n(&mut a, 100_000, 0x55, 10_000, 10);
        // The flight was as large as cwnd, so its ACKs grow cwnd, whatever window they announce.
        ack_off(&mut a, 200_000, base, 1000, 2000); assert_eq!(a.congestion.cwnd(), 11_000);
        ack_off(&mut a, 300_000, base, 10_000, 2000);
        // The next one ends at the window.
        if alg == CongestionAlgorithm::Cubic { assert_eq!(a.congestion.cwnd(), 20_000); send_n(&mut a, 300_000, 0x66, 20_000, 2); ack_off(&mut a, 400_000, base, 12_000, 2000); assert_eq!(a.congestion.cwnd(), 20_000); }
    }
}

/// A peer that ACKs before its application reads, as Linux does: the ACK of a flight announces a
/// window smaller by that flight, and the read announces all of it again. One ACK may be for two
/// segments or, behind receive offload, for the whole flight. cwnd reaches the window
/// all the same, for the flights are as large as cwnd until then. From there on the window is the
/// limit and cwnd stays: at most two windows after slow start; in congestion avoidance above the
/// window by what the last flight that filled cwnd adds. That is less than two segments with
/// this short round trip, and more with a long one.
#[test]
fn cwnd_reaches_a_window_that_the_acks_announce_smaller() {
    const FULL: u32 = 40_000;
    fn rounds(a: &mut Connection, now: &mut Instant, (ack_first, per_ack): (bool, u32), count: u32) {
        for _ in 0..count {
            let _ = a.write(&[7; 100_000]);
            let (base, sent) = (a.snd_una, drain_pkts(a, *now).len() as u32);
            assert!(sent != 0 && a.flight() <= FULL);
            *now += 200;
            let mut acked = 0;
            while acked < sent {
                acked = sent.min(acked + per_ack);
                let unread = if ack_first { acked * 1000 } else { 0 };
                ack_off(a, *now, base, acked * 1000, (FULL.saturating_sub(unread) >> a.peer_scale) as u16);
            }
            if ack_first { ack_una(a, *now, (FULL >> a.peer_scale) as u16); }
        }
    }
    for alg in [CongestionAlgorithm::Reno, CongestionAlgorithm::Cubic] {
        for (cubic_hystart, acks) in [false, true].into_iter().flat_map(|h| [(h, (true, 1000)), (h, (true, 2)), (h, (false, 1000)), (h, (false, 2))]) {
            let what = (alg, cubic_hystart, acks);
            let (mut a, _) = pair(ConnectionConfig { congestion_algorithm: alg, cubic_hystart, ratelimited_increase: true, initial_window: InitialWindow::Iw10, nagle: false, ..config(1 << 20, 1000) }, u32::MAX - 100_000);
            let mut now = 1_000;
            rounds(&mut a, &mut now, acks, 80);
            let cwnd = a.congestion.cwnd();
            rounds(&mut a, &mut now, acks, 80);
            assert!((FULL..=2 * FULL).contains(&cwnd) && a.congestion.cwnd() == cwnd, "{what:?}: cwnd {cwnd}, then {}", a.congestion.cwnd());

            // A timeout with the whole window in flight, so ssthresh is below the window.
            let _ = drain_pkts(&mut a, now);
            now = fire_rto(&mut a);
            rounds(&mut a, &mut now, acks, 150);
            let (cwnd, ssthresh) = (a.congestion.cwnd(), a.congestion.ssthresh());
            assert!(ssthresh < FULL && (FULL + 1000..FULL + 2000).contains(&cwnd), "{what:?}: after a timeout cwnd {cwnd}, ssthresh {ssthresh}");
        }
    }
}

#[path = "connection_advertised_mss_tests.rs"]
mod advertised_mss;
#[path = "connection_nagle_tests.rs"]
mod nagle;
#[path = "connection_output_tests.rs"]
mod output_policy;
#[path = "connection_reservation_tests.rs"]
mod output_reservation_policy;
#[path = "pmtud_isolated_cc_tests.rs"]
mod pmtud_isolated_cc;
#[path = "pmtud_detector_boundary_tests.rs"]
mod pmtud_detector_boundary;
#[path = "pmtud_lifecycle_tests.rs"]
mod pmtud_lifecycle;
#[path = "pmtud_tests.rs"]
mod pmtud_policy;
#[path = "pmtud_reset_trace_tests.rs"]
mod pmtud_reset_trace;
#[path = "connection_ptb_tests.rs"]
mod ptb_repair;
#[path = "connection_ptb_scheduler_tests.rs"]
mod ptb_scheduler;
#[path = "connection_ptb_boundary_tests.rs"]
mod ptb_boundary;
#[path = "connection_reservation_rtt_tests.rs"]
mod reservation_rtt;

#[path = "connection_route_mtu_tests.rs"]
mod route_mtu;

#[path = "pmtud_config_tests.rs"]
mod pmtud_config;
#[path = "pmtud_growth_tests.rs"]
mod pmtud_growth;
#[path = "connection_managed_tests.rs"]
mod managed_paths;
#[test]
fn tx_timestamp_and_logical_send_finish_matrix() {
    use crate::{TxTimestampOutcome, TxTimestampSource::{Hardware, Software}, TxTimestampStage::*};
    let (mut a, _) = pair(config(32, 4), 100); a.set_cork(true); a.write_with_options(b"abcdef", true, false).unwrap();
    let end = a.acknowledged + 6; a.write_with_options(b"gh", true, false).unwrap(); a.finish_send(end, false, true, false);
    assert!(a.send.record_len(0, 8) == 6 && a.send.pushed(5, 1) && !a.send.pushed(6, 2) && a.more);
    a.finish_send(end, true, false, true); assert!(a.cork_flush.is_some());
    a.with_local_tx(|a, pool| a.send.acknowledge(pool, 6).unwrap()); a.acknowledged += 6; a.finish_send(end, false, true, false);
    assert!(a.send.record_len(0, 2) == 2 && !a.send.pushed(0, 2));
    for iss in [100, u32::MAX - 3] {
        let (mut a, _) = pair(cfg_with(8, 4, |c| c.nagle = false), iss); a.tx_timestamps.resize(4, usize::MAX).unwrap();
        let req = |cookie| TxTimestampRequest { cookie, scheduled: true, acknowledged: true, ..Default::default() };
        assert_eq!((a.write_with_timestamp(b"abc", true, false, None, req(1)), a.write_with_timestamp(b"defghijkl", false, false, None, req(2)), a.write_with_timestamp(b"x", false, false, None, req(3)), a.write_with_timestamp(b"", false, false, None, req(4))), (Ok(3), Ok(5), Err(Error::WouldBlock), Ok(0)));
        assert_eq!((a.transmit(40, &mut []), a.tx_timestamps.next()), (Err(Error::OutputTooSmall), None));
        assert_eq!((&tx(&mut a, 41).p[..], a.last_output_range), (&b"abcd"[..], Some(TxStreamRange { start: 0, end: 4 })));
        let tb = a.config.timebase; let rec = |v| TxTimestampOutcome::Recorded { value: v, clock: TxTimestampClock::CallerTicks(tb) };
        let e1 = a.tx_timestamps.next().unwrap(); assert_eq!((e1.cookie, e1.target, e1.stage, e1.source, e1.outcome, a.tx_timestamps.next()), (1, 2, Scheduled, Software, rec(41), None));
        assert_eq!(&tx(&mut a, 42).p[..], b"efgh"); let e2 = a.tx_timestamps.next().unwrap(); assert_eq!((e2.cookie, e2.target, e2.stage, e2.outcome), (2, 7, Scheduled, rec(42)));
        let (base, nx) = (Seq(iss).wrapping_add(1), a.receive.next());
        inject_sack(&mut a, 50, nx, base, ACK, 8, &[], &[(s_u(base, 4), s_u(base, 8))]);
        ack_off(&mut a, 51, base, 2, 8); assert_eq!(a.tx_timestamps.next(), None);
        ack_off(&mut a, 52, base, 3, 8); ack_off(&mut a, 53, base, 8, 8); ack_off(&mut a, 54, base, 8, 8); a.update_time(100).unwrap();
        for (c, t, v) in [(1, 2, 52), (2, 7, 53)] { let e = a.tx_timestamps.next().unwrap(); assert_eq!((e.cookie, e.target, e.stage, e.outcome), (c, t, Acknowledged, rec(v))); }
        assert_eq!(a.tx_timestamps.next(), None); a.tx_timestamps.resize(0, 0).unwrap(); assert_eq!(a.tx_timestamps.storage_bytes(), 0);
        let (mut a, _) = pair(cfg_with(16, 8, |c| c.nagle = false), iss); a.tx_timestamps.resize(6, usize::MAX).unwrap();
        let req = |cookie| TxTimestampRequest { cookie, scheduled: true, hardware_transmit: true, acknowledged: true, ..Default::default() };
        a.write_with_timestamp(b"abcdefgh", false, false, None, req(10)).unwrap(); a.write_with_timestamp(b"ijklmnop", false, false, None, req(20)).unwrap();
        packet(&mut a, 40); let or = a.last_output_range.unwrap(); assert_eq!(or, TxStreamRange { start: 0, end: 8 });
        let base = Seq(iss).wrapping_add(1); ack_a(&mut a, 41, base, 8); assert_eq!((a.flush(), a.send.len()), (Ok(8), 8));
        assert_eq!(a.write_with_timestamp(b"QRSTUVWX", false, false, None, req(30)), Err(Error::WouldBlock));
        let e = a.tx_timestamps.next().unwrap(); assert_eq!((e.cookie, e.stage), (10, Scheduled));
        for st in [Scheduled, Transmit, Acknowledged] { let e = a.tx_timestamps.next().unwrap(); assert_eq!((e.cookie, e.target, e.stage, e.outcome), (20, 15, st, TxTimestampOutcome::Cancelled)); }
        assert_eq!((a.tx_timestamps.next(), a.write_with_timestamp(b"QRSTUVWX", false, false, None, req(30))), (None, Ok(8)));
        let clk = TxTimestampClock::DeviceTicks { identity: 7, units_per_second: None };
        a.tx_timestamps.observe(or, Transmit, Hardware, 123, clk); let e = a.tx_timestamps.next().unwrap();
        assert_eq!(((e.cookie, e.target, e.stage), a.tx_timestamps.next()), ((10, 7, Transmit), None));
        ack_off(&mut a, 50, base, 8, 16); assert_eq!(a.tx_timestamps.next().unwrap().cookie, 10);
        let s = tx(&mut a, 60); let rr = a.last_output_range.unwrap();
        assert_eq!((s.seq(), &s.p[..], rr), (s_u(base, 8), &b"QRSTUVWX"[..], TxStreamRange { start: 8, end: 16 }));
        let e = a.tx_timestamps.next().unwrap(); assert_eq!((e.cookie, e.target, e.stage), (30, 15, Scheduled));
        ack_off(&mut a, 70, base, 16, 16); assert_eq!(a.tx_timestamps.next().unwrap().cookie, 30);
        a.tx_timestamps.observe(or, Transmit, Hardware, 124, clk); assert_eq!(a.tx_timestamps.next(), None);
        a.tx_timestamps.observe(rr, Transmit, Hardware, 125, clk); assert_eq!((a.tx_timestamps.next().unwrap().cookie, a.tx_timestamps.next(), a.acknowledged()), (30, None, 16));
        a.tx_timestamps.resize(0, 0).unwrap();
    }
    let (mut a, _) = pair(cfg_with(16, 8, |c| c.nagle = false), 100);
    let r = TxTimestampRequest { cookie: 1, scheduled: true, ..Default::default() }; a.tx_timestamps.resize(2, usize::MAX).unwrap();
    assert_eq!((a.write_with_timestamp(b"", true, true, Some(0), r), a.write_with_timestamp(b"abc", true, true, Some(1), r), a.write_with_timestamp(b"xyz", false, false, Some(1), r)), (Ok(0), Ok(1), Err(Error::WouldBlock)));
    a.tx_timestamps.resize(1, usize::MAX).unwrap(); a.tx_timestamps.cancel_from(0); a.tx_timestamps.next().unwrap(); a.shutdown().unwrap();
    assert_eq!(a.write_with_timestamp(b"x", false, false, None, r), Err(Error::InvalidState)); a.tx_timestamps.resize(0, 0).unwrap();
    let (mut a, _) = pair(config(8, 4), 100); a.tx_timestamps.resize(1, usize::MAX).unwrap(); a.acknowledged = u64::MAX - 2;
    assert_eq!(a.write_with_timestamp(b"abc", false, false, None, r), Ok(2)); packet(&mut a, 40);
    assert_eq!((a.tx_timestamps.next().unwrap().target, a.last_output_range.unwrap().end, a.write_with_timestamp(b"x", false, false, None, r)), (u64::MAX - 1, u64::MAX, Err(Error::WouldBlock)));
    a.tx_timestamps.resize(0, 0).unwrap();
}
#[path = "connection_rx_tests.rs"]
mod rx_metadata;

#[test]
fn receive_space_update_time_and_read_window_eof() {
    for tpu in [1, 1_000] {
        let mut c = Connection::active(tuple(), cfg_with(4_096, 512, |c| { c.receive_capacity_max = 65_536; c.timebase.units_per_second = 1_000_000 * tpu; }), 100, 37).unwrap();
        assert!(!c.receive_space_adjust_due()); c.rcv_rtt_update(u32::MAX, true); assert!(c.rcv_rtt_us8 == u32::MAX && !c.receive_space_adjust_due());
        let dl = 37 + 536_870_911 * tpu; c.update_time(dl - 1).unwrap(); assert!(!c.receive_space_adjust_due());
        c.update_time(dl).unwrap(); assert!(c.receive_space_adjust_due());
    }
    let (mut a, _) = pair(ConnectionConfig { timestamps: true, ..config(256, 64) }, 100);
    send_w(&mut a, 1_999, b"old"); let (sm, st, tk) = (a.sample, a.last_timestamp_sent_at, a.transport_ticks);
    assert!(sm.is_some() && st.is_some());
    for _ in 0..3 { a.update_time(1_999).unwrap(); assert_eq!((a.now, a.transport_ticks), (1_999, tk)); }
    let bnd = 1_999 + ((1u64 << 31) - 1) * 1_000; a.update_time(bnd).unwrap(); let tk = a.transport_ticks;
    assert_ne!(tk, [0; 3]); a.update_time(bnd).unwrap(); assert_eq!((a.sample, a.last_timestamp_sent_at, a.transport_ticks), (sm, st, tk));
    a.update_time(bnd + 1).unwrap(); assert_eq!((a.sample, a.last_timestamp_sent_at, a.update_time(bnd)), (None, None, Err(Error::TimeWentBackwards)));
    let (mut a, mut b) = pair(config(256, 64), 100); a.write(&[7; 256]).unwrap();
    for _ in 0..4 { deliver(&mut a, &mut b, 200); }
    deliver(&mut b, &mut a, 200); assert_eq!((b.ack_pending, b.ack_deadline), (false, None));
    b.immediate_ack(); assert_eq!((b.read_stream(&mut [0; 64]), b.ack_pending, b.ack_deadline), (Ok((64, false, b.receive.storage())), true, None));
    (b.ack_pending, b.ack_deadline) = (true, Some(50_000));
    assert_eq!((b.read_stream(&mut [0; 192]), b.ack_pending, b.ack_deadline), (Ok((192, true, b.receive.storage())), true, None));
    deliver(&mut b, &mut a, 300); a.write(&[9; 128]).unwrap(); a.shutdown().unwrap(); drain_to(&mut a, &mut b, 400);
    assert!(b.receive.eof()); deliver(&mut b, &mut a, 400);
    assert_eq!((b.ack_pending, b.ack_deadline, b.read_stream(&mut [0; 128]), b.ack_pending, b.ack_deadline), (false, None, Ok((128, false, b.receive.storage())), false, None));
}

fn window_bound(b: &Connection, clamp: usize) -> Seq {
    b.receive.next().wrapping_add((b.receive.readable() as u32 + u32::from(b.receive.eof())).wrapping_neg()).wrapping_add(clamp as u32)
}

#[test]
fn active_fin_and_abort_with_ack_carry_fresh_tsval() {
    use crate::{Endpoint, EndpointConfig};

    let build_seg = |meta: IpMetadata, h: wire::Header, opts: wire::Options, payload: &[u8]| {
        let mut raw_opts = [0u8; 40];
        let olen = wire::write_options(&opts, &mut raw_opts);
        let mut buf = vec![0u8; 64 + olen + payload.len()];
        let len = wire::encode(meta, h, &raw_opts[..olen], payload, &mut buf).unwrap();
        buf.truncate(len);
        buf
    };

    // Direct Connection coverage (passive fin_tsval & reset_tsval across offset wrap and abort_with_ack).
    for offset in [0u32, 100, u32::MAX - 500] {
        for abort_with_ack in [false, true] {
            let cfg = ConnectionConfig {
                timestamps: true,
                sack: true,
                delayed_ack_us: 0,
                timestamp_granularity: TimestampGranularity::Milliseconds,
                abort_with_ack,
                ..config(65_536, 1460)
            };
            let peer_ip = ip(tuple());
            let iss = 0x1000_0000u32;
            let syn_raw = build_seg(
                peer_ip,
                wire::Header {
                    source_port: tuple().local.port(),
                    destination_port: tuple().remote.port(),
                    sequence: 1000,
                    acknowledgment: 0,
                    flags: SYN,
                    ae: false, window: 20_000,
                    urgent_pointer: 0,
                },
                wire::Options { mss: Some(1000), sack_permitted: true, timestamps: Some((100, 0)), ..Default::default() },
                &[],
            );
            let syn = wire::parse(peer_ip, &syn_raw).unwrap();

            // Subcase A: post-idle graceful close() emits FIN+ACK with advanced clock TSval & latest TSecr.
            let mut fin_conn = Connection::passive(reverse(tuple()), cfg.clone(), iss, 0, &syn).unwrap();
            fin_conn.set_timestamp_offset(offset);
            let syn_ack = tx(&mut fin_conn, 0);
            assert_eq!((syn_ack.flags(), syn_ack.o.timestamps), (SYN | ACK, Some((offset, 100))));
            let ack_raw = build_seg(
                peer_ip,
                wire::Header {
                    source_port: tuple().local.port(),
                    destination_port: tuple().remote.port(),
                    sequence: 1001,
                    acknowledgment: iss.wrapping_add(1),
                    flags: ACK,
                    ae: false, window: 20_000,
                    urgent_pointer: 0,
                },
                wire::Options { timestamps: Some((200, offset)), ..Default::default() },
                &[],
            );
            fin_conn.input(100_000, &wire::parse(peer_ip, &ack_raw).unwrap()).unwrap();
            assert_eq!(fin_conn.state(), State::Established);
            // Idle 1 second (+1_000_000 us -> t = 1_100_000 us = 1100 ms ticks from t = 0).
            fin_conn.close().unwrap();
            let fin = tx(&mut fin_conn, 1_100_000);
            assert_eq!(fin_conn.state(), State::FinWait1);
            let expected_ts = offset.wrapping_add(1100);
            assert_eq!(
                (fin.flags(), fin.seq(), fin.ack(), fin.p.is_empty(), fin.o.timestamps),
                (FIN | ACK, iss.wrapping_add(1), 1001, true, Some((expected_ts, 200)))
            );
            assert!(expected_ts != offset && expected_ts != offset.wrapping_add(100));
            // Retransmitted FIN after RTO also advances TSval cleanly.
            let rto_at = fin_conn.rto_deadline.unwrap();
            assert!(rto_at > 1_100_000);
            fin_conn.timeout(rto_at).unwrap();
            let rfin = tx(&mut fin_conn, rto_at);
            assert_eq!(
                (rfin.flags(), rfin.o.timestamps),
                (FIN | ACK, Some((fin_conn.timestamp_value(rto_at), 200)))
            );
            assert_ne!(rfin.o.timestamps.unwrap().0, expected_ts);

            // Subcase B: post-idle close() with unread data emits RST+ACK (or bare RST) with advanced clock TSval & latest TSecr.
            let mut rst_conn = Connection::passive(reverse(tuple()), cfg, iss, 0, &syn).unwrap();
            rst_conn.set_timestamp_offset(offset);
            let sa = tx(&mut rst_conn, 0);
            assert_eq!(sa.o.timestamps, Some((offset, 100)));
            rst_conn.input(100_000, &wire::parse(peer_ip, &ack_raw).unwrap()).unwrap();
            let data = [0x42u8; 1000];
            let data_raw = build_seg(
                peer_ip,
                wire::Header {
                    source_port: tuple().local.port(),
                    destination_port: tuple().remote.port(),
                    sequence: 1001,
                    acknowledgment: iss.wrapping_add(1),
                    flags: ACK,
                    ae: false, window: 20_000,
                    urgent_pointer: 0,
                },
                wire::Options { timestamps: Some((201, offset)), ..Default::default() },
                &data,
            );
            rst_conn.input(100_000, &wire::parse(peer_ip, &data_raw).unwrap()).unwrap();
            let data_ack = tx(&mut rst_conn, 100_000);
            assert_eq!(
                (data_ack.flags(), data_ack.ack(), data_ack.o.timestamps, rst_conn.receive.readable()),
                (ACK, 2001, Some((offset.wrapping_add(100), 201)), 1000)
            );
            // Idle 1 second with unread data queued, then close().
            rst_conn.close().unwrap();
            assert_eq!((rst_conn.state(), rst_conn.close_reason()), (State::Closed, Some(CloseReason::Aborted)));
            let rst = tx(&mut rst_conn, 1_100_000);
            if abort_with_ack {
                assert_eq!(
                    (rst.flags(), rst.seq(), rst.ack(), rst.p.is_empty(), rst.o.timestamps),
                    (RST | ACK, iss.wrapping_add(1), 2001, true, Some((expected_ts, 201)))
                );
            } else {
                assert_eq!(
                    (rst.flags(), rst.seq(), rst.p.is_empty(), rst.o.timestamps),
                    (RST, iss.wrapping_add(1), true, Some((expected_ts, 0)))
                );
            }
        }
    }

    // End-to-end Endpoint check (IPv4 & IPv6) verifying Endpoint::close() + post-idle poll_transmit(1_100_000).
    for ipv6 in [false, true] {
        let (cli, srv): (SocketAddr, SocketAddr) = if ipv6 {
            ("[2001:db8::1]:41000".parse().unwrap(), "[2001:db8::2]:8080".parse().unwrap())
        } else {
            (tuple().local, tuple().remote)
        };
        let peer_ip = IpMetadata { source: cli.ip(), destination: srv.ip() };
        for unread_abort in [false, true] {
            let mut ep_cfg = EndpointConfig::default();
            ep_cfg.max_connections = 4;
            ep_cfg.connection.timestamps = true;
            ep_cfg.connection.sack = true;
            ep_cfg.connection.delayed_ack_us = 0;
            ep_cfg.connection.abort_with_ack = true;
            let mut ep = Endpoint::new(ep_cfg, [7; 32], 0, |_| true).unwrap();
            let l = ep.listen(srv, 4).unwrap();

            let syn_raw = build_seg(
                peer_ip,
                wire::Header { source_port: cli.port(), destination_port: srv.port(), sequence: 5000, acknowledgment: 0, flags: SYN, ae: false, window: 20_000, urgent_pointer: 0 },
                wire::Options { mss: Some(1000), sack_permitted: true, timestamps: Some((100, 0)), ..Default::default() },
                &[],
            );
            ep.input(0, peer_ip, &syn_raw).unwrap();
            let mut out = [0u8; 2048];
            let sa_tx = ep.poll_transmit(0, &mut out, 16).unwrap().packet.unwrap();
            let sa = wire::parse(sa_tx.ip, &out[..sa_tx.len]).unwrap();
            let (srv_iss, base_ts) = (sa.header.sequence, sa.options.timestamps.unwrap().0);
            assert_eq!(sa.options.timestamps, Some((base_ts, 100)));

            let ack_raw = build_seg(
                peer_ip,
                wire::Header { source_port: cli.port(), destination_port: srv.port(), sequence: 5001, acknowledgment: srv_iss.wrapping_add(1), flags: ACK, ae: false, window: 20_000, urgent_pointer: 0 },
                wire::Options { timestamps: Some((200, base_ts)), ..Default::default() },
                &[],
            );
            ep.input(100_000, peer_ip, &ack_raw).unwrap();
            let child = ep.accept(l).unwrap();
            assert_eq!(ep.state(child), Ok(State::Established));

            if unread_abort {
                let data_raw = build_seg(
                    peer_ip,
                    wire::Header { source_port: cli.port(), destination_port: srv.port(), sequence: 5001, acknowledgment: srv_iss.wrapping_add(1), flags: ACK, ae: false, window: 20_000, urgent_pointer: 0 },
                    wire::Options { timestamps: Some((201, base_ts)), ..Default::default() },
                    &[0x33u8; 1000],
                );
                ep.input(100_000, peer_ip, &data_raw).unwrap();
                let ack_tx = ep.poll_transmit(100_000, &mut out, 16).unwrap().packet.unwrap();
                let ack_seg = wire::parse(ack_tx.ip, &out[..ack_tx.len]).unwrap();
                assert_eq!((ack_seg.header.flags, ack_seg.header.acknowledgment, ack_seg.options.timestamps), (ACK, 6001, Some((base_ts.wrapping_add(100), 201))));
            }

            // Close after 1 second idle and poll at t = 1_100_000 us.
            ep.close(child).unwrap();
            let fin_or_rst_tx = ep.poll_transmit(1_100_000, &mut out, 16).unwrap().packet.unwrap();
            let seg = wire::parse(fin_or_rst_tx.ip, &out[..fin_or_rst_tx.len]).unwrap();
            if unread_abort {
                assert_eq!(
                    (seg.header.flags, seg.header.sequence, seg.header.acknowledgment, seg.options.timestamps),
                    (RST | ACK, srv_iss.wrapping_add(1), 6001, Some((base_ts.wrapping_add(1100), 201)))
                );
            } else {
                assert_eq!(
                    (seg.header.flags, seg.header.sequence, seg.header.acknowledgment, seg.options.timestamps),
                    (FIN | ACK, srv_iss.wrapping_add(1), 5001, Some((base_ts.wrapping_add(1100), 200)))
                );
            }
        }
    }
}

#[test]
fn gso_repair_restamp_preserves_monotonic_tsval_across_all_segments_without_paws_drops() {
    // Regression [Astra P1 #6]: GSO repair MUST persist the updated TSval from restamp() back
    // into the template header before segmenting so ALL segments of a retried GSO train carry
    // monotonic TSval across a millisecond tick without triggering PAWS drops on a real receiver.
    use crate::{Endpoint, EndpointConfig, GsoLimits, InputDisposition, PmtudConfig};

    for (shrink_mtu, expect_trimmed) in [(80u32, true), (600u32, false)] {
        let cfg = ConnectionConfig {
            timestamps: true,
            timestamp_granularity: TimestampGranularity::Milliseconds,
            sack: true,
            nagle: false,
            delayed_ack_us: 0,
            initial_window: InitialWindow::Iw10,
            pmtud: Some(PmtudConfig::new(1500)),
            ..config(65_536, 500)
        };
        let mut cli = Endpoint::new(
            EndpointConfig { max_connections: 2, connection: cfg.clone(), ..EndpointConfig::default() },
            [1; 32], 0, |_| true,
        ).unwrap();
        let mut srv = Endpoint::new(
            EndpointConfig { max_connections: 2, connection: cfg, ..EndpointConfig::default() },
            [2; 32], 0, |_| true,
        ).unwrap();
        srv.enable_output_reservations_with_gso(
            2,
            GsoLimits { max_bytes: 16_384, max_segments: 16 },
        ).unwrap();

        let l = srv.listen(tuple().remote, 1).unwrap();
        let cid = cli.connect(0, tuple().local, tuple().remote).unwrap();
        let mut buf = [0u8; 4096];
        let p = cli.poll_transmit(0, &mut buf, 8).unwrap().packet.unwrap();
        srv.input(1, p.ip, &buf[..p.len]).unwrap();
        let (p_sa, att_sa) = srv.poll_reserved_transmit(2, &mut buf, 8).unwrap();
        let p_sa = p_sa.packet.unwrap();
        cli.input(3, p_sa.ip, &buf[..p_sa.len]).unwrap();
        srv.accept_transmit(3, att_sa.unwrap()).unwrap();
        let p_ack = cli.poll_transmit(4, &mut buf, 8).unwrap().packet.unwrap();
        srv.input(5, p_ack.ip, &buf[..p_ack.len]).unwrap();
        let sid = srv.accept(l).unwrap();

        // Deliver 3 OOO segments from cli -> srv so srv carries TS (12B) + 3 SACK blocks (28B) = 40B options (60B header).
        cli.write(cid, &vec![0xaa; 3000]).unwrap();
        let mut cli_pkts = Vec::new();
        for k in 0..6u64 {
            let pkt = cli.poll_transmit(10 + k, &mut buf, 8).unwrap().packet.unwrap();
            cli_pkts.push((pkt.ip, buf[..pkt.len].to_vec()));
        }
        for idx in [1usize, 3, 5] {
            srv.input(20 + idx as u64, cli_pkts[idx].0, &cli_pkts[idx].1).unwrap();
        }
        // Drain pending ACK on srv before queuing GSO data.
        while let (p, Some(att)) = srv.poll_reserved_transmit_for(30, sid, &mut buf, 8).unwrap() {
            let pkt = p.packet.unwrap();
            cli.input(30, pkt.ip, &buf[..pkt.len]).unwrap();
            srv.accept_transmit(30, att).unwrap();
        }

        // Build a GSO reservation at t = 1_000 us (1 ms tick).
        let payload: Vec<u8> = (0..1000usize).map(|i| (i.wrapping_mul(37) ^ 0x5a) as u8).collect();
        srv.write(sid, &payload).unwrap();
        let (gso_poll, gso_att) = srv.poll_reserved_transmit_for(1_000, sid, &mut buf, 8).unwrap();
        let gso_att = gso_att.unwrap();
        assert!(srv.transmit_segmentation(gso_att).is_some(), "must build GSO reservation");
        let gso_pkt = gso_poll.packet.unwrap();
        let gso_seg = wire::parse(gso_pkt.ip, &buf[..gso_pkt.len]).unwrap();
        let ts_initial = gso_seg.options.timestamps.unwrap().0;
        assert_eq!(gso_seg.raw_options.len(), 40);

        // Advance clock across 24 ms ticks to t = 25_000 us, shrink first-hop MTU, and reject GSO!
        srv.set_first_hop_mtu(25_000, sid, shrink_mtu).unwrap();
        srv.reject_unsubmitted(gso_att).unwrap();

        let expected_ts = ts_initial.wrapping_add(24);
        let mut seg_count = 0usize;
        let mut prev_ts = ts_initial;
        let mut saw_trimmed = false;
        while srv.is_output_reserved(sid) {
            let (fp, fa) = srv.poll_reserved_transmit_for(25_000, sid, &mut buf, 8).unwrap();
            let pkt = fp.packet.unwrap();
            assert!(pkt.len + 20 <= shrink_mtu as usize);
            let seg = wire::parse(pkt.ip, &buf[..pkt.len]).unwrap();
            let ts = seg.options.timestamps.unwrap().0;
            assert_eq!(
                ts, expected_ts,
                "shrink_mtu={shrink_mtu} seg#{seg_count}: every repaired GSO segment MUST carry restamped TSval {expected_ts}, not stale {ts_initial}"
            );
            assert!(Seq(ts).at_or_after(Seq(prev_ts)));
            prev_ts = ts;
            if seg.raw_options.len() < 40 {
                saw_trimmed = true;
            }
            let rcv_before = cli.slots[cid.index()].as_ref().unwrap().connection.receive.next();
            let disp = cli.input(25_000, pkt.ip, &buf[..pkt.len]).unwrap();
            assert_eq!(disp, InputDisposition::Processed, "receiver MUST NOT PAWS-drop segment #{seg_count}");
            let rcv_after = cli.slots[cid.index()].as_ref().unwrap().connection.receive.next();
            assert_eq!(
                rcv_after.distance_from(rcv_before) as usize,
                seg.payload.len(),
                "receiver RCV.NXT MUST advance by full segment payload on segment #{seg_count} (0 PAWS drops)"
            );
            srv.accept_transmit(25_000, fa.unwrap()).unwrap();
            seg_count += 1;
        }
        assert!(seg_count >= 2, "must emit multiple repaired segments");
        assert_eq!(saw_trimmed, expect_trimmed);

        let mut received = vec![0u8; payload.len()];
        assert_eq!(cli.read(cid, &mut received).unwrap(), payload.len());
        assert_eq!(received, payload, "full in-order delivery after GSO restamp repair");
    }
}

#[test]
fn pmtu_feedback_matches_trimmed_ipv4_gso_repair_wire_header_length() {
    // Regression [Astra P1 #7]: GSO MTU-shrink repair MUST record the actual trimmed TCP header
    // length into pmtud flight tracking so an ICMP PTB quoting the exact 80B IPv4 wire packet
    // matches (while the stale untrimmed header length is rejected).
    use crate::{Endpoint, EndpointConfig, GsoLimits, PmtudConfig};

    let cfg = ConnectionConfig {
        timestamps: true,
        sack: true,
        nagle: false,
        delayed_ack_us: 0,
        initial_window: InitialWindow::Iw10,
        pmtud: Some(PmtudConfig::new(1500)),
        ..config(65_536, 500)
    };
    let mut cli = Endpoint::new(
        EndpointConfig { max_connections: 2, connection: cfg.clone(), ..EndpointConfig::default() },
        [1; 32], 0, |_| true,
    ).unwrap();
    let mut srv = Endpoint::new(
        EndpointConfig { max_connections: 2, connection: cfg, ..EndpointConfig::default() },
        [2; 32], 0, |_| true,
    ).unwrap();
    srv.enable_output_reservations_with_gso(
        2,
        GsoLimits { max_bytes: 16_384, max_segments: 16 },
    ).unwrap();

    let l = srv.listen(tuple().remote, 1).unwrap();
    let cid = cli.connect(0, tuple().local, tuple().remote).unwrap();
    let mut buf = [0u8; 4096];
    let p = cli.poll_transmit(0, &mut buf, 8).unwrap().packet.unwrap();
    srv.input(1, p.ip, &buf[..p.len]).unwrap();
    let (p_sa, att_sa) = srv.poll_reserved_transmit(2, &mut buf, 8).unwrap();
    let p_sa = p_sa.packet.unwrap();
    cli.input(3, p_sa.ip, &buf[..p_sa.len]).unwrap();
    srv.accept_transmit(3, att_sa.unwrap()).unwrap();
    let p_ack = cli.poll_transmit(4, &mut buf, 8).unwrap().packet.unwrap();
    srv.input(5, p_ack.ip, &buf[..p_ack.len]).unwrap();
    let sid = srv.accept(l).unwrap();

    // Create 3 OOO SACK blocks on srv so GSO template has 60B TCP header (20 + 12 TS + 28 SACK).
    cli.write(cid, &vec![0xaa; 3000]).unwrap();
    let mut cli_pkts = Vec::new();
    for k in 0..6u64 {
        let pkt = cli.poll_transmit(10 + k, &mut buf, 8).unwrap().packet.unwrap();
        cli_pkts.push((pkt.ip, buf[..pkt.len].to_vec()));
    }
    for idx in [1usize, 3, 5] {
        srv.input(20 + idx as u64, cli_pkts[idx].0, &cli_pkts[idx].1).unwrap();
    }
    while let (_, Some(att)) = srv.poll_reserved_transmit_for(30, sid, &mut buf, 8).unwrap() {
        srv.accept_transmit(30, att).unwrap();
    }

    // Build GSO reservation with 1000B payload (60B template header), shrink first-hop MTU to 80B,
    // reject, and repair all fragments (tracking exact wire IP size = 20 + pkt.len == 80B).
    srv.write(sid, &vec![0x33; 1000]).unwrap();
    let (gso_poll, gso_att) = srv.poll_reserved_transmit_for(40, sid, &mut buf, 8).unwrap();
    let gso_att = gso_att.unwrap();
    assert!(srv.transmit_segmentation(gso_att).is_some());
    assert_eq!(wire::parse(gso_poll.packet.unwrap().ip, &buf[..gso_poll.packet.unwrap().len]).unwrap().raw_options.len(), 40);

    srv.set_first_hop_mtu(45, sid, 80).unwrap();
    srv.reject_unsubmitted(gso_att).unwrap();
    let mut last_full_80: Option<(u32, u32, usize)> = None;
    while srv.is_output_reserved(sid) {
        let (fp, fa) = srv.poll_reserved_transmit_for(45, sid, &mut buf, 8).unwrap();
        let pkt = fp.packet.unwrap();
        let seg = wire::parse(pkt.ip, &buf[..pkt.len]).unwrap();
        let hdr_len = 20 + seg.raw_options.len();
        if 20 + pkt.len == 80 && hdr_len < 60 {
            last_full_80 = Some((seg.header.sequence, (20 + pkt.len) as u32, seg.payload.len()));
        }
        srv.accept_transmit(45, fa.unwrap()).unwrap();
    }
    let (seq, wire_ip_len, payload_len) = last_full_80.expect("must emit trimmed 80B IPv4 GSO repair segment");
    assert_eq!(wire_ip_len, 80);
    let stale_untrimmed_ip_len = (20 + 60 + payload_len) as u32;
    assert!(stale_untrimmed_ip_len > 80);

    // Stale untrimmed IP length MUST NOT match pmtud flight tracking; exact 80B wire length MUST match!
    assert!(
        !srv.pmtu_feedback(50, reverse(tuple()), seq, stale_untrimmed_ip_len, 20, 68).unwrap(),
        "stale untrimmed GSO header length ({stale_untrimmed_ip_len}B) MUST NOT match"
    );
    assert!(
        srv.pmtu_feedback(51, reverse(tuple()), seq, wire_ip_len, 20, 68).unwrap(),
        "exact trimmed 80B IPv4 GSO repair wire length MUST match ICMP PTB feedback"
    );
    assert_eq!(srv.path_mtu_info(sid).unwrap().unwrap().current_mtu, 68);
}

#[test]
fn shared_output_repair_repeats_normal_sack_across_all_fragments() {
    // Regression [Astra P2 #12]: shared output repair (`fragment_shared`) MUST repeat normal
    // template SACK blocks on every subsequent fragment that has room (even after an earlier
    // constrained fragment trimmed SACK), while omitting only a leading one-shot D-SACK block
    // after fragment 0.
    use crate::output_reservation::OutputReservation;

    let build_shared = |ack: u32, sacks: [Option<(u32, u32)>; 4], data: &[u8]| {
        let mut res = OutputReservation::new();
        res.shared = Vec::with_capacity(4);
        let tok = res.token().unwrap();
        let opts = wire::Options {
            timestamps: Some((100, 50)),
            sack_blocks: sacks,
            ..Default::default()
        };
        let mut raw_opts = [0u8; 40];
        let olen = wire::write_options(&opts, &mut raw_opts);
        let h = Header {
            source_port: tuple().local.port(),
            destination_port: tuple().remote.port(),
            sequence: 10_000,
            acknowledgment: ack,
            flags: ACK | PSH,
            ae: false,
            window: 32_768,
            urgent_pointer: 0,
        };
        let mut hdr_buf = [0u8; 60];
        let payload = [crate::Payload::new(data.to_vec())];
        let hlen = wire::encode_shared_with(ip(tuple()), h, &raw_opts[..olen], &payload, &mut hdr_buf, false).unwrap();
        let tx = crate::Transmit {
            connection: None, tx_timestamp: None, ipv4_options: Default::default(), ecn: 0,
            ip: ip(tuple()), len: hlen + data.len(), hop_limit: 64, dscp: 0, flow_label: 0, mark: 0,
        };
        let mut pool = crate::tx_pool::TxPool::heap_default();
        res.capture_shared(&mut pool, &tx, &hdr_buf[..hlen], &payload, tok).unwrap();
        res
    };

    let parse_shared = |pkt: crate::Transmit, hdr_out: &[u8], parts: &[crate::Payload]| {
        let plen: usize = parts.iter().map(crate::Payload::len).sum();
        let mut wire_bytes = hdr_out[..pkt.len - plen].to_vec();
        for p in parts {
            wire_bytes.extend_from_slice(p.as_slice());
        }
        let seg = wire::parse(pkt.ip, &wire_bytes).unwrap();
        (seg.options.sack_blocks, seg.payload.len())
    };

    // Subcase A: 3 normal SACK blocks; fragment 0 is tight (limit=48 -> trims to 1 SACK + 4B),
    // fragments 1 & 2 have room (limit=80 / 120) -> MUST repeat ALL 3 normal SACK blocks!
    let normal_sacks = [Some((2000, 3000)), Some((4000, 5000)), Some((6000, 7000)), None];
    let mut res = build_shared(1000, normal_sacks, &[0x55; 64]);
    let mut out = [0u8; 128];
    let mut parts = Vec::with_capacity(4);

    let p0 = res.fragment_shared(48, &mut out, &mut parts, 100, false).unwrap();
    let (s0_sacks, s0_len) = parse_shared(p0, &out, &parts);
    assert_eq!(s0_sacks, [Some((2000, 3000)), None, None, None]);
    assert_eq!(s0_len, 4);
    {
        let r = res.current.as_mut().unwrap();
        assert_eq!(r.emitted_sacks, 0, "fragment_shared must not consume normal template SACKs");
        assert!(!r.finished);
        r.offset += r.emitted_bytes;
        r.sacks += r.emitted_sacks;
    }

    let p1 = res.fragment_shared(80, &mut out, &mut parts, 101, false).unwrap();
    let (s1_sacks, s1_len) = parse_shared(p1, &out, &parts);
    assert_eq!(
        s1_sacks, normal_sacks,
        "fragment 1 MUST restore and repeat all 3 normal SACK blocks when room permits"
    );
    assert_eq!(s1_len, 20);
    {
        let r = res.current.as_mut().unwrap();
        assert!(!r.finished);
        r.offset += r.emitted_bytes;
        r.sacks += r.emitted_sacks;
    }

    let p2 = res.fragment_shared(120, &mut out, &mut parts, 102, false).unwrap();
    let (s2_sacks, s2_len) = parse_shared(p2, &out, &parts);
    assert_eq!(s2_sacks, normal_sacks, "fragment 2 MUST also repeat all 3 normal SACK blocks");
    assert_eq!(s2_len, 40);
    assert!(res.current.as_ref().unwrap().finished);

    // Subcase B: leading one-shot D-SACK (below ack=1000) + 2 normal SACK blocks ->
    // fragment 0 emits D-SACK + 2 normal; fragments 1+ omit D-SACK but keep both normal SACK blocks!
    let dsack_plus_normal = [Some((500, 900)), Some((2000, 3000)), Some((4000, 5000)), None];
    let mut res_d = build_shared(1000, dsack_plus_normal, &[0x66; 64]);
    let pd0 = res_d.fragment_shared(80, &mut out, &mut parts, 100, false).unwrap();
    let (sd0_sacks, _) = parse_shared(pd0, &out, &parts);
    assert_eq!(sd0_sacks, dsack_plus_normal);
    {
        let r = res_d.current.as_mut().unwrap();
        r.offset += r.emitted_bytes;
        r.sacks += r.emitted_sacks;
    }
    let pd1 = res_d.fragment_shared(80, &mut out, &mut parts, 101, false).unwrap();
    let (sd1_sacks, _) = parse_shared(pd1, &out, &parts);
    assert_eq!(
        sd1_sacks,
        [Some((2000, 3000)), Some((4000, 5000)), None, None],
        "fragment 1 MUST omit one-shot leading D-SACK while repeating normal SACK blocks"
    );
}

#[test]
fn syn_cookie_set_window_pins_local_scale_and_advertised_edge() {
    // Coordination helper for SYN-cookie adoption (Astra P1 #5): pin negotiated local_scale
    // and advertised SYN-ACK window directly without inflating receive_capacity.
    let cfg = ConnectionConfig { receive_capacity: 65_535, ..config(65_535, 1000) };
    let mut cli = Connection::active(tuple(), cfg.clone(), 1000, 0).unwrap();
    let syn_raw = packet(&mut cli, 0);
    let syn = wire::parse(ip(tuple()), &syn_raw).unwrap();
    let mut srv = Connection::passive(reverse(tuple()), cfg.clone(), 5000, 1, &syn).unwrap();
    assert!(srv.scaling);
    assert_eq!(srv.local_scale, 0);
    assert_eq!(srv.buffer_capacities().1, 65_535);

    srv.set_syn_cookie_window(Some(7), 512);
    assert_eq!(srv.local_scale, 7);
    assert_eq!(srv.cold.syn_window, 512);
    assert_eq!(srv.buffer_capacities().1, 65_535, "receive_capacity MUST NOT be inflated");
    assert_eq!(srv.advertised_edge, srv.receive.next().wrapping_add(512));

    // Scale above RFC 7323 max (14) clamps cleanly to 14.
    srv.set_syn_cookie_window(Some(20), 1024);
    assert_eq!(srv.local_scale, 14);
    assert_eq!(srv.cold.syn_window, 1024);
    assert_eq!(srv.advertised_edge, srv.receive.next().wrapping_add(1024));

    // When peer did not negotiate window scaling, local_scale stays 0 while syn_window still updates.
    let noscale_syn_raw = {
        let mut b = [0u8; 64];
        let n = wire::encode(
            ip(tuple()),
            Header {
                source_port: tuple().local.port(), destination_port: tuple().remote.port(),
                sequence: 2000, acknowledgment: 0, flags: SYN, ae: false, window: 32_768, urgent_pointer: 0,
            },
            &[], &[], &mut b,
        ).unwrap();
        b[..n].to_vec()
    };
    let noscale_syn = wire::parse(ip(tuple()), &noscale_syn_raw).unwrap();
    let mut srv_noscale = Connection::passive(reverse(tuple()), cfg, 6000, 1, &noscale_syn).unwrap();
    assert!(!srv_noscale.scaling);
    srv_noscale.set_syn_cookie_window(Some(7), 2048);
    assert_eq!(srv_noscale.local_scale, 0);
    assert_eq!(srv_noscale.cold.syn_window, 2048);
    assert_eq!(srv_noscale.advertised_edge, srv_noscale.receive.next().wrapping_add(2048));
}

#[test]
fn syn_cookie_set_rcv_mss_updates_receive_mss_and_delayed_ack_threshold() {
    // Regression [Astra P2 #8]: cookie SYN-ACK advertising 536 MUST pin reconstructed
    // child's receive_mss / received_mss / rcvq_space and delayed-ACK 2*RMSS threshold
    // rather than retaining the provider's 1460 MSS.
    let cfg = ConnectionConfig {
        receive_capacity: 65_535,
        delayed_ack_us: 200_000,
        adaptive_ack: false,
        timestamps: false,
        ..config(65_535, 1460)
    };
    let mut cli = Connection::active(tuple(), cfg.clone(), 1000, 0).unwrap();
    let syn_raw = packet(&mut cli, 0);
    let syn = wire::parse(ip(tuple()), &syn_raw).unwrap();
    let mut srv = Connection::passive(reverse(tuple()), cfg, 5000, 1, &syn).unwrap();
    deliver(&mut srv, &mut cli, 2);
    deliver(&mut cli, &mut srv, 3);
    assert_eq!(srv.receive_mss(), 1460);

    // Pin cookie-advertised receive MSS of 536.
    srv.set_syn_cookie_rcv_mss(536);
    assert_eq!(srv.receive_mss(), 536);
    assert_eq!(srv.received_mss.value(srv.receive_mss()), 536);
    assert_eq!(srv.cold.rcvq_space, srv.receive_capacity.min(10 * 536));

    // A single 1072-byte (= 2 * 536) segment MUST trigger immediate delayed ACK
    // (whereas 2 * 1460 = 2920 would have withheld the ACK).
    let nx = srv.receive.next();
    let ak = srv.snd_nxt;
    inject(&mut srv, 10, nx, ak, ACK, 65_535, &vec![0x5a; 1072]);
    assert!(
        srv.ack_pending,
        "2*536=1072 bytes MUST trigger immediate ACK after set_syn_cookie_rcv_mss(536)"
    );
    packet(&mut srv, 10);

    // Preserves the wire-advertised MSS even when above current receive_mss_offer
    // (e.g. mid-handshake receive-capability shrink); 0 clamps to 1.
    srv.set_syn_cookie_rcv_mss(9000);
    assert_eq!(srv.receive_mss(), 9000);
    srv.set_syn_cookie_rcv_mss(0);
    assert_eq!(srv.receive_mss(), 1);
    assert_eq!(srv.received_mss.value(srv.receive_mss()), 1);
}

#[test]
fn gso_packet_limit_matches_prediction_and_segments_cleanly() {
    // Regression [Astra P1 #1]: negotiated MSS=1000, timestamps=false, reservation
    // packet_limit=520, write=1000 -> effective payload MSS = 500 -> prediction and
    // output planning MUST agree and emit 2x520B wire segments (500B payload each)
    // without triggering debug_assert!(may_segment_gso...) panic.
    use crate::test_support::{addr4, exchange_endpoints};
    let mk = || {
        let c = ConnectionConfig {
            mss: 1000,
            timestamps: false,
            sack: true,
            rack: true,
            nagle: false,
            delayed_ack_us: 0,
            initial_window: InitialWindow::Iw10,
            send_capacity: 16_384,
            receive_capacity: 16_384,
            ..Default::default()
        };
        crate::Endpoint::new(
            crate::EndpointConfig { max_connections: 4, max_listeners: 2, connection: c, ..Default::default() },
            [1; 32],
            0,
            |_| true,
        )
        .unwrap()
    };
    let (mut a, mut b) = (mk(), mk());
    let (local, remote) = (addr4(1, 41_000), addr4(2, 8080));
    let listener = b.listen(remote, 4).unwrap();
    let client = a.connect(0, local, remote).unwrap();
    exchange_endpoints(&mut a, &mut b, 1);
    let server = b.accept(listener).unwrap();

    a.enable_output_reservations_with_packet_bytes(
        2,
        520,
        Some(crate::GsoLimits { max_bytes: 4096, max_segments: 4 }),
    )
    .unwrap();
    let payload: Vec<u8> = (0..1000).map(|i| (i & 0xff) as u8).collect();
    assert_eq!(a.write(client, &payload).unwrap(), 1000);

    // Prediction MUST factor in packet_limit=520 (effective payload MSS=500 < 1000).
    let conn = &a.slots[client.index()].as_ref().unwrap().connection;
    assert_eq!(conn.mss, 1000);
    assert!(!conn.timestamps);
    assert!(
        conn.may_segment_gso_with_packet_limit(520),
        "packet_limit=520 shrinks effective payload MSS to 500 so 1000B write MUST predict GSO"
    );

    // Poll reserved GSO transmit -> must NOT panic in debug builds!
    let mut out = [0u8; 2048];
    let (poll, att) = a.poll_reserved_transmit_for(2, client, &mut out, 1).unwrap();
    assert!(poll.packet.is_some());
    let att = att.unwrap();
    let limits = crate::TransmitGroupLimits {
        max_bytes: 4096,
        max_segments: 4,
        allow_psh: true,
        allow_cwr: true,
        allow_options: true,
    };
    let grp = a.prepare_transmit_group(att, limits).unwrap().unwrap();
    let view = a.transmit_group(grp).unwrap();
    assert_eq!(view.segment_count, 2);
    assert_eq!(view.segment_payload_len, 500);
    assert_eq!(view.payload_len, 1000);
    assert_eq!(view.options.len(), 0);
    let grp_bytes: Vec<u8> = a
        .with_transmit_group_parts(grp, |parts| {
            parts.iter().flat_map(|p| p.bytes().iter().copied()).collect()
        })
        .unwrap();
    assert_eq!(grp_bytes, payload);

    // Slice into 2 x 520B wire segments (20B TCP header + 500B payload each) and deliver.
    let mut segs = Vec::new();
    for n in 0..view.segment_count {
        let mut h = view.header;
        h.sequence = h.sequence.wrapping_add((n * 500) as u32);
        if n + 1 != view.segment_count {
            h.flags &= !(PSH | FIN);
        }
        let mut seg_buf = [0u8; 600];
        let seg_len = wire::encode(
            view.packet.ip,
            h,
            view.options,
            &grp_bytes[n * 500..(n + 1) * 500],
            &mut seg_buf,
        )
        .unwrap();
        assert_eq!(seg_len, 520);
        segs.push(seg_buf[..seg_len].to_vec());
    }
    let pkt_ip = view.packet.ip;
    assert!(a.accept_transmit_group(2, grp).unwrap());
    for seg in &segs {
        b.input(3, pkt_ip, seg).unwrap();
    }
    let mut recv = [0u8; 1024];
    assert_eq!(b.read(server, &mut recv).unwrap(), 1000);
    assert_eq!(&recv[..1000], payload.as_slice());
}

#[test]
fn managed_pmtu_certify_matches_scalar_split_and_gso_final_fin() {
    // Regression [Astra P1 #6]:
    // (a) Scalar reservation split (`repaired_fragment`): `pmtud.sent()` and
    //     `certify_submission()` MUST share the exact fragment sequence range so
    //     repaired scalar fragments certify and advance `search_low` on ACK.
    // (b) GSO final segment with `FIN`: `pmtud.sent()` and `certify_submission()`
    //     MUST both include the FIN sequence octet so the final FIN-bearing GSO
    //     segment certifies and advances `search_low` when ACK covers data+FIN.
    use crate::test_support::{addr4, drain_endpoint, exchange_endpoints, SimpleProvider};
    use ntcp_path::ContextId;

    let make_managed_pair = |with_gso: bool, mss: u16| {
        let local = addr4(1, 42_000);
        let remote = addr4(2, 8080);
        let ctx = ContextId::new(202);
        let local_v4 = match local.ip() {
            core::net::IpAddr::V4(v4) => v4,
            _ => unreachable!(),
        };
        let mut provider = SimpleProvider::new(202, local_v4);
        let c_a = ConnectionConfig {
            pmtud: Some(crate::PmtudConfig {
                initial_search_low: Some(576),
                ..crate::PmtudConfig::new(1500)
            }),
            mss,
            timestamps: false,
            sack: true,
            rack: true,
            nagle: false,
            delayed_ack_us: 0,
            initial_window: InitialWindow::Iw10,
            send_capacity: 16_384,
            receive_capacity: 16_384,
            ..Default::default()
        };
        let c_b = ConnectionConfig { pmtud: None, ..c_a.clone() };
        let open_transport = crate::ActiveOpenOptions::from(&c_a);
        let mut a = crate::Endpoint::new(
            crate::EndpointConfig { max_connections: 4, max_listeners: 2, connection: c_a, ..Default::default() },
            [3; 32],
            0,
            |_| true,
        )
        .unwrap();
        a.enable_managed_paths(ctx).unwrap();
        let mut b = crate::Endpoint::new(
            crate::EndpointConfig { max_connections: 4, max_listeners: 2, connection: c_b, ..Default::default() },
            [4; 32],
            0,
            |_| true,
        )
        .unwrap();
        let listener = b.listen(remote, 4).unwrap();
        let client = a
            .connect_with_path_provider(
                0,
                local,
                remote,
                crate::ManagedOpenOptions {
                    transport: open_transport,
                    dscp: 0,
                    ipv4_options: crate::OutgoingIpv4Options::default(),
                    registration: None,
                    receive_authority: None,
                },
                &mut provider,
            )
            .unwrap();
        exchange_endpoints(&mut a, &mut b, 1);
        let server = b.accept(listener).unwrap();
        if with_gso {
            a.enable_output_reservations_with_gso(
                2,
                crate::GsoLimits { max_bytes: 4096, max_segments: 4 },
            )
            .unwrap();
        } else {
            a.enable_output_reservations_with_capacity(2).unwrap();
        }
        (a, b, client, server)
    };

    // (a) Scalar reservation split (`repaired_fragment`) certifies each fragment cleanly.
    {
        let (mut a, mut b, client, _server) = make_managed_pair(false, 1460);
        assert_eq!(a.path_mtu_info(client).unwrap().unwrap().search_low, 576);
        a.write(client, &[0x42; 1400]).unwrap();
        let mut out = [0u8; 2048];
        let (poll, att) = a.poll_reserved_transmit_for(10, client, &mut out, 1).unwrap();
        assert_eq!(poll.packet.unwrap().len, 1420);
        // Shrink endpoint MTU to 900 and reject unsubmitted so the reservation splits into fragments.
        a.set_endpoint_first_hop_mtu(11, 900).unwrap();
        assert!(a.reject_unsubmitted(att.unwrap()).unwrap());

        let mut fragments = Vec::new();
        while let (p, Some(tok)) = a.poll_reserved_transmit_for(11, client, &mut out, 1).unwrap() {
            let pkt = p.packet.unwrap();
            assert!(pkt.len + 20 <= 900, "repaired scalar fragment must fit 900B IP MTU");
            let wire_bytes = out[..pkt.len].to_vec();
            let receipt = crate::PhysicalReceipt {
                ip_packet_len: (pkt.len + 20) as u32,
                dont_fragment: true,
            };
            assert!(a.accept_transmit_submitted(11, tok, receipt).unwrap());
            fragments.push((pkt.ip, wire_bytes));
            if !a.is_output_reserved(client) {
                break;
            }
        }
        assert!(fragments.len() >= 2, "1400B scalar reservation must split into >=2 fragments");
        for (pkt_ip, raw) in &fragments {
            b.input(12, *pkt_ip, raw).unwrap();
        }
        for (ack_pkt, ack_raw) in drain_endpoint(&mut b, 12) {
            a.input(13, ack_pkt.ip, &ack_raw).unwrap();
        }
        let info = a.path_mtu_info(client).unwrap().unwrap();
        assert_eq!(
            info.search_low, 900,
            "certified scalar split fragment (900B IP) MUST raise search_low from 576 to 900"
        );
    }

    // (b) GSO final segment with FIN certifies with FIN included in sequence range.
    {
        let (mut a, mut b, client, _server) = make_managed_pair(true, 1000);
        assert_eq!(a.path_mtu_info(client).unwrap().unwrap().search_low, 576);
        a.write(client, &[0x77; 1800]).unwrap();
        a.shutdown(client).unwrap();
        let mut out = [0u8; 2048];
        let (poll, att) = a.poll_reserved_transmit_for(10, client, &mut out, 1).unwrap();
        assert!(poll.packet.is_some());
        let limits = crate::TransmitGroupLimits {
            max_bytes: 4096,
            max_segments: 4,
            allow_psh: true,
            allow_cwr: true,
            allow_options: true,
        };
        let grp = a.prepare_transmit_group(att.unwrap(), limits).unwrap().unwrap();
        let view = a.transmit_group(grp).unwrap();
        assert_eq!(view.segment_count, 2);
        assert_eq!(view.segment_payload_len, 1000);
        assert_eq!(view.payload_len, 1800);
        assert_ne!(view.header.flags & FIN, 0, "final GSO segment MUST carry FIN");
        let grp_bytes: Vec<u8> = a
            .with_transmit_group_parts(grp, |parts| {
                parts.iter().flat_map(|p| p.bytes().iter().copied()).collect()
            })
            .unwrap();
        let mut segs = Vec::new();
        for n in 0..view.segment_count {
            let mut h = view.header;
            let start = n * view.segment_payload_len;
            let end = (start + view.segment_payload_len).min(grp_bytes.len());
            h.sequence = h.sequence.wrapping_add(start as u32);
            if n + 1 != view.segment_count {
                h.flags &= !(PSH | FIN);
            }
            let mut buf = [0u8; 1200];
            let len = wire::encode(view.packet.ip, h, view.options, &grp_bytes[start..end], &mut buf).unwrap();
            segs.push(buf[..len].to_vec());
        }
        let pkt_ip = view.packet.ip;
        // Accept GSO group with receipt for full segment size (1040B IP; tail segment is 840B IP).
        assert!(
            a.accept_transmit_group_submitted(
                10,
                grp,
                crate::PhysicalReceipt { ip_packet_len: 1040, dont_fragment: true },
            )
            .unwrap()
        );
        // Drop Seg 0 (1040B) so ONLY Seg 1 (840B + FIN) is delivered cleanly without ambiguity;
        // retransmit Seg 0 after RTO so Seg 0 becomes ambiguous and ONLY Seg 1 can prove search_low=840!
        b.input(11, pkt_ip, &segs[1]).unwrap();
        for (ack_pkt, ack_raw) in drain_endpoint(&mut b, 11) {
            a.input(12, ack_pkt.ip, &ack_raw).unwrap();
        }
        let rto = a.next_deadline().unwrap();
        a.on_timeout(rto, 16).unwrap();
        let (r_poll, r_att) = a.poll_reserved_transmit_for(rto, client, &mut out, 1).unwrap();
        let r_pkt = r_poll.packet.unwrap();
        let r_wire = out[..r_pkt.len].to_vec();
        assert!(
            a.accept_transmit_submitted(
                rto,
                r_att.unwrap(),
                crate::PhysicalReceipt { ip_packet_len: (r_pkt.len + 20) as u32, dont_fragment: true },
            )
            .unwrap()
        );
        b.input(rto + 1, r_pkt.ip, &r_wire).unwrap();
        for (ack_pkt, ack_raw) in drain_endpoint(&mut b, rto + 1) {
            a.input(rto + 2, ack_pkt.ip, &ack_raw).unwrap();
        }
        let info = a.path_mtu_info(client).unwrap().unwrap();
        assert_eq!(
            info.search_low, 840,
            "certified final GSO segment with FIN (840B IP) MUST raise search_low from 576 to 840"
        );
    }
}

#[test]
fn managed_pmtu_gso_retry_after_scalar_repoll_certifies_final_fin() {
    // Regression [Astra3 P2 #8]: after rejecting an initial GSO attempt, re-polling the
    // first scalar fragment (which sets `repaired_fragment = true, fragment_fin = false`),
    // and then reassembling a GSO group including the final FIN-bearing segment,
    // `Departure::submitted_range` MUST still include FIN for the tail GSO segment so
    // `certify_submission()` matches `Pmtud::sent()` and advances `search_low`.
    use crate::test_support::{addr4, drain_endpoint, exchange_endpoints, SimpleProvider};
    use ntcp_path::ContextId;

    let local = addr4(1, 42_100);
    let remote = addr4(2, 8081);
    let ctx = ContextId::new(203);
    let local_v4 = match local.ip() {
        core::net::IpAddr::V4(v4) => v4,
        _ => unreachable!(),
    };
    let mut provider = SimpleProvider::new(203, local_v4);
    let c_a = ConnectionConfig {
        pmtud: Some(crate::PmtudConfig {
            initial_search_low: Some(576),
            ..crate::PmtudConfig::new(1500)
        }),
        mss: 1000,
        timestamps: false,
        sack: true,
        rack: true,
        nagle: false,
        delayed_ack_us: 0,
        initial_window: InitialWindow::Iw10,
        send_capacity: 16_384,
        receive_capacity: 16_384,
        ..Default::default()
    };
    let c_b = ConnectionConfig { pmtud: None, ..c_a.clone() };
    let open_transport = crate::ActiveOpenOptions::from(&c_a);
    let mut a = crate::Endpoint::new(
        crate::EndpointConfig { max_connections: 4, max_listeners: 2, connection: c_a, ..Default::default() },
        [5; 32],
        0,
        |_| true,
    )
    .unwrap();
    a.enable_managed_paths(ctx).unwrap();
    let mut b = crate::Endpoint::new(
        crate::EndpointConfig { max_connections: 4, max_listeners: 2, connection: c_b, ..Default::default() },
        [6; 32],
        0,
        |_| true,
    )
    .unwrap();
    let listener = b.listen(remote, 4).unwrap();
    let client = a
        .connect_with_path_provider(
            0,
            local,
            remote,
            crate::ManagedOpenOptions {
                transport: open_transport,
                dscp: 0,
                ipv4_options: crate::OutgoingIpv4Options::default(),
                registration: None,
                receive_authority: None,
            },
            &mut provider,
        )
        .unwrap();
    exchange_endpoints(&mut a, &mut b, 1);
    let _server = b.accept(listener).unwrap();
    a.enable_output_reservations_with_gso(
        2,
        crate::GsoLimits { max_bytes: 4096, max_segments: 4 },
    )
    .unwrap();

    assert_eq!(a.path_mtu_info(client).unwrap().unwrap().search_low, 576);
    a.write(client, &[0x78; 1800]).unwrap();
    a.shutdown(client).unwrap();

    // Poll initial GSO attempt, reject unsubmitted, then re-poll scalar fragment 0
    // (sets `repaired_fragment = true, fragment_fin = false`) before preparing GSO group!
    let mut out = [0u8; 2048];
    let (poll1, att1) = a.poll_reserved_transmit_for(10, client, &mut out, 1).unwrap();
    assert!(poll1.packet.is_some());
    assert!(a.reject_unsubmitted(att1.unwrap()).unwrap());
    let (poll2, att2) = a.poll_reserved_transmit_for(10, client, &mut out, 1).unwrap();
    assert!(poll2.packet.is_some());

    let limits = crate::TransmitGroupLimits {
        max_bytes: 4096,
        max_segments: 4,
        allow_psh: true,
        allow_cwr: true,
        allow_options: true,
    };
    let grp = a.prepare_transmit_group(att2.unwrap(), limits).unwrap().unwrap();
    let view = a.transmit_group(grp).unwrap();
    assert_eq!(view.segment_count, 2);
    assert_eq!(view.payload_len, 1800);
    assert_ne!(view.header.flags & FIN, 0);
    let grp_bytes: Vec<u8> = a
        .with_transmit_group_parts(grp, |parts| {
            parts.iter().flat_map(|p| p.bytes().iter().copied()).collect()
        })
        .unwrap();
    let mut segs = Vec::new();
    for n in 0..view.segment_count {
        let mut h = view.header;
        let start = n * view.segment_payload_len;
        let end = (start + view.segment_payload_len).min(grp_bytes.len());
        h.sequence = h.sequence.wrapping_add(start as u32);
        if n + 1 != view.segment_count {
            h.flags &= !(PSH | FIN);
        }
        let mut buf = [0u8; 1200];
        let len = wire::encode(view.packet.ip, h, view.options, &grp_bytes[start..end], &mut buf).unwrap();
        segs.push(buf[..len].to_vec());
    }
    let pkt_ip = view.packet.ip;
    assert!(
        a.accept_transmit_group_submitted(
            10,
            grp,
            crate::PhysicalReceipt { ip_packet_len: 1040, dont_fragment: true },
        )
        .unwrap()
    );
    // Drop Seg 0 (1040B) and deliver only Seg 1 (840B + FIN) cleanly so Seg 0 becomes
    // ambiguous upon RTO retransmission and ONLY Seg 1 (+FIN) can advance search_low to 840!
    b.input(11, pkt_ip, &segs[1]).unwrap();
    for (ack_pkt, ack_raw) in drain_endpoint(&mut b, 11) {
        a.input(12, ack_pkt.ip, &ack_raw).unwrap();
    }
    let rto = a.next_deadline().unwrap();
    a.on_timeout(rto, 16).unwrap();
    let (r_poll, r_att) = a.poll_reserved_transmit_for(rto, client, &mut out, 1).unwrap();
    let r_pkt = r_poll.packet.unwrap();
    let r_wire = out[..r_pkt.len].to_vec();
    assert!(
        a.accept_transmit_submitted(
            rto,
            r_att.unwrap(),
            crate::PhysicalReceipt { ip_packet_len: (r_pkt.len + 20) as u32, dont_fragment: true },
        )
        .unwrap()
    );
    b.input(rto + 1, r_pkt.ip, &r_wire).unwrap();
    for (ack_pkt, ack_raw) in drain_endpoint(&mut b, rto + 1) {
        a.input(rto + 2, ack_pkt.ip, &ack_raw).unwrap();
    }
    let info = a.path_mtu_info(client).unwrap().unwrap();
    assert_eq!(
        info.search_low, 840,
        "GSO group after scalar re-poll MUST still certify final FIN-bearing segment (840B IP)"
    );
}

#[test]
fn ptb_quoted_span_with_8_byte_accecn_option_does_not_mark_next_segment() {
    // Regression [Astra3 P2 #9]: when a quoted IP packet carries an 8-byte AccECN
    // option, `Endpoint::quoted_segment` / `Connection::quoted_span_for_packet` MUST
    // account for the actual TCP header length (28B, not 20B) so PTB repair never
    // treats option bytes as TCP payload or marks the first 8 bytes of the next segment.
    use crate::test_support::{addr4, drain_endpoint, exchange_endpoints, SimpleProvider};
    use ntcp_path::ContextId;

    for with_pmtud in [true, false] {
        let local = addr4(1, 42_200 + u16::from(with_pmtud));
        let remote = addr4(2, 8082);
        let ctx = ContextId::new(204 + u64::from(with_pmtud));
        let local_v4 = match local.ip() {
            core::net::IpAddr::V4(v4) => v4,
            _ => unreachable!(),
        };
        let mut provider = SimpleProvider::new(204 + u64::from(with_pmtud), local_v4);
        let c_a = ConnectionConfig {
            pmtud: with_pmtud.then(|| crate::PmtudConfig::new(1500)),
            accecn: true,
            ecn: true,
            mss: 1460,
            timestamps: false,
            sack: true,
            rack: false,
            nagle: false,
            delayed_ack_us: 0,
            initial_window: InitialWindow::Iw10,
            send_capacity: 16_384,
            receive_capacity: 16_384,
            ..Default::default()
        };
        let c_b = ConnectionConfig { pmtud: None, ..c_a.clone() };
        let open_transport = crate::ActiveOpenOptions::from(&c_a);
        let mut a = crate::Endpoint::new(
            crate::EndpointConfig { max_connections: 4, max_listeners: 2, connection: c_a, ..Default::default() },
            [9; 32],
            0,
            |_| true,
        )
        .unwrap();
        a.enable_managed_paths(ctx).unwrap();
        let mut b = crate::Endpoint::new(
            crate::EndpointConfig { max_connections: 4, max_listeners: 2, connection: c_b, ..Default::default() },
            [10; 32],
            0,
            |_| true,
        )
        .unwrap();
        let listener = b.listen(remote, 4).unwrap();
        let client = a
            .connect_with_path_provider(
                0,
                local,
                remote,
                crate::ManagedOpenOptions {
                    transport: open_transport,
                    dscp: 0,
                    ipv4_options: crate::OutgoingIpv4Options::default(),
                    registration: None,
                    receive_authority: None,
                },
                &mut provider,
            )
            .unwrap();
        exchange_endpoints(&mut a, &mut b, 1);
        let server = b.accept(listener).unwrap();

        // Have server send 1 small ECT(0) segment so client's r_e0b changes and its very
        // next data packet emits a 1-field (8-byte padded) AccECN option (28B TCP header).
        b.write(server, b"ping").unwrap();
        for (pkt, raw) in drain_endpoint(&mut b, 5) {
            a.input_with_traffic_class(6, pkt.ip, pkt.ecn, &raw).unwrap();
        }

        // Client writes 2 full segments: Seg 1 has 8-byte AccECN option (1452B payload, 28B TCP,
        // 1500B IP), Seg 2 has plain 20B TCP header (1460B payload, 1500B IP).
        a.write(client, &[0xAB; 2912]).unwrap();
        let out_pkts = drain_endpoint(&mut a, 10);
        assert_eq!(out_pkts.len(), 2);
        let seg1 = wire::parse(out_pkts[0].0.ip, &out_pkts[0].1).unwrap();
        let seg2 = wire::parse(out_pkts[1].0.ip, &out_pkts[1].1).unwrap();
        assert!(seg1.options.accecn.is_some(), "Seg 1 must carry an AccECN option");
        assert_eq!(seg1.raw_options.len(), 8, "Seg 1 must carry an 8-byte AccECN option");
        assert_eq!(seg1.payload.len(), 1452);
        assert_eq!(out_pkts[0].1.len() + 20, 1500);
        assert_eq!(seg2.header.sequence, seg1.header.sequence.wrapping_add(1452));
        assert_eq!(seg2.payload.len(), 1460);

        let scoped = crate::ScopedTuple::new(
            crate::Tuple { local, remote },
            None,
        )
        .unwrap();
        let (owner, correlated) = a.quoted_segment(scoped, seg1.header.sequence, 1500, 20).unwrap();
        assert_eq!(owner, client);
        let correlated = correlated.expect("in-window Seg 1 quote must correlate");
        assert_eq!(
            (correlated.start, correlated.end),
            (seg1.header.sequence, seg1.header.sequence.wrapping_add(1452)),
            "with_pmtud={with_pmtud}: quoted_segment MUST exclude 8-byte AccECN option from TCP payload span"
        );

        if with_pmtud {
            let report = crate::CorrelatedPmtu {
                segment: correlated,
                quoted_packet_len: 1500,
                candidate_mtu: 1200,
                current_path: true,
                path_estimate: Some(1500),
            };
            let outcome = a.correlated_pmtu_feedback(12, client, report).unwrap();
            assert_eq!(outcome.feedback, crate::PmtuFeedback::Decreased { mtu: 1200 });

            // Emit first PTB repair fragment, deliver to peer + return ACK so remaining
            // PTB work drains, and verify EVERY repaired byte stays strictly inside Seg 1
            // ([seq1 .. seq1 + 1452)) — ZERO bytes of Seg 2 are ever marked or retransmitted!
            let seg1_end = Seq(seg1.header.sequence.wrapping_add(1452));
            let mut repaired_end = Seq(seg1.header.sequence);
            let mut t = 13u64;
            for _ in 0..4 {
                let mut progressed = false;
                for (pkt, raw) in drain_endpoint(&mut a, t) {
                    let parsed = wire::parse(pkt.ip, &raw).unwrap();
                    let end = Seq(parsed.header.sequence).wrapping_add(parsed.payload.len() as u32);
                    assert!(
                        !end.after(seg1_end),
                        "PTB repair must NEVER spill into Seg 2 (got end={}, seg1_end={})",
                        end.0,
                        seg1_end.0
                    );
                    if end.after(repaired_end) {
                        repaired_end = end;
                    }
                    b.input(t + 1, pkt.ip, &raw).unwrap();
                    for (ack_pkt, ack_raw) in drain_endpoint(&mut b, t + 1) {
                        a.input(t + 2, ack_pkt.ip, &ack_raw).unwrap();
                    }
                    progressed = true;
                    t += 5;
                }
                if !progressed {
                    break;
                }
            }
            assert_eq!(
                repaired_end, seg1_end,
                "PTB repair must cover exact Seg 1 payload [seq1 .. seq1+1452) and nothing of Seg 2"
            );
        }
    }
}

#[test]
fn ptb_explicit_mtu_prefers_exact_ip_len_over_shorter_retransmit_plus_20() {
    // Regression [Astra4 P2 #8]: when PMTU history holds a 1,500B original AND a 1,480B
    // retransmit at the same start seq (1480 + 20 == 1500), an explicit non-zero MTU PTB
    // MUST match the 1,500B original (and MUST NOT apply legacy IPv4 +20 matching even if
    // the 1,500B original was evicted), preserving the final 20 bytes of the 1,500B original.
    let cfg = ConnectionConfig {
        pmtud: Some(crate::PmtudConfig {
            initial_search_low: Some(1500),
            ..crate::PmtudConfig::new(1500)
        }),
        mss: 1460,
        timestamps: false,
        sack: true,
        rack: true,
        nagle: false,
        delayed_ack_us: 0,
        initial_window: InitialWindow::Iw10,
        send_capacity: 131_072,
        receive_capacity: 131_072,
        ..Default::default()
    };

    // Subcase A: 1,480B retransmit sits at an EARLIER ring slot than the 1,500B original
    // (after ring wrap) -> exact 1,500B match MUST win over 1,480 + 20 for BOTH explicit MTU
    // and legacy candidate=0!
    {
        let (mut a, _) = pair(cfg.clone(), 100);
        // Advance ring cursor `next` to 63 by sending & acking 63 packets first so the next
        // 1,500B original lands in slot 63 and the following 1,480B retransmit wraps to slot 0!
        for step in 0..63u64 {
            let s = a.snd_una;
            a.write(&[0x31; 1460]).unwrap();
            let raw = packet(&mut a, 40 + step);
            assert_eq!(raw.len() + 20, 1500);
            ack_a(&mut a, 40 + step, s.wrapping_add(1460), 65_535);
        }
        let seq1 = a.snd_una;
        a.write(&[0x32; 1460]).unwrap();
        let orig = packet(&mut a, 200);
        assert_eq!(orig.len() + 20, 1500);
        // Record a 1,480B retransmit at the same seq1 (lands in slot 0, BEFORE slot 63!).
        a.cold
            .pmtud
            .as_mut()
            .unwrap()
            .sent(seq1, seq1.wrapping_add(1440), 1480, 20, true);

        // Explicit MTU and unknown-candidate `quoted_span_for_packet` MUST return full 1460B span!
        assert_eq!(
            a.quoted_span_for_packet(seq1.0, 1500, 20),
            Some((seq1.0, seq1.wrapping_add(1460).0)),
            "quoted_span_for_packet MUST prefer exact 1500B match over slot-0 1480B+20"
        );
        assert_eq!(
            a.quoted_span_for_packet_with_candidate(seq1.0, 1500, 20, Some(1400)),
            Some((seq1.0, seq1.wrapping_add(1460).0)),
            "explicit non-zero candidate MUST match exact 1500B original"
        );
        // Even legacy candidate=0 MUST prefer exact 1500B match before considering +20!
        assert_eq!(
            a.quoted_span_for_packet_with_candidate(seq1.0, 1500, 20, Some(0)),
            Some((seq1.0, seq1.wrapping_add(1460).0)),
            "candidate=0 MUST still prefer exact 1500B match over 1480B+20"
        );
        // Legacy candidate=0 with buggy 4.2BSD +20 length (1520) STILL matches 1500B original!
        assert_eq!(
            a.quoted_span_for_packet_with_candidate(seq1.0, 1520, 20, Some(0)),
            Some((seq1.0, seq1.wrapping_add(1460).0)),
            "legacy zero-MTU PTB with 1520B (+20) MUST still match 1500B original"
        );

        // `pmtu_feedback` with explicit MTU 1400 MUST mark all 1460 payload bytes (not 1440)!
        assert!(a.pmtu_feedback(210, seq1.0, 1500, 20, 1400).unwrap());
        assert_eq!(
            a.cold.ptb.pending, 1460,
            "PTB with explicit MTU MUST mark all 1,460 payload bytes of the 1,500B original"
        );
    }

    // Subcase B: 1,500B original evicted from PMTU ring while 1,480B retransmit remains ->
    // explicit non-zero MTU PTB MUST NOT match 1,480B via legacy +20 and miss final 20 bytes!
    {
        let (mut a, _) = pair(cfg, 200);
        let seq1 = a.snd_una;
        a.write(&[0x33; 1460]).unwrap();
        let orig = packet(&mut a, 40);
        assert_eq!(orig.len() + 20, 1500);
        // Evict seq1's 1,500B entry from the 64-slot PMTU ring by recording 64 later sends.
        for k in 1..=64u32 {
            let s = seq1.wrapping_add(k * 1460);
            a.cold
                .pmtud
                .as_mut()
                .unwrap()
                .sent(s, s.wrapping_add(1460), 1500, 20, false);
        }
        // Record a 1,480B retransmit at seq1 (1480 + 20 == 1500).
        a.cold
            .pmtud
            .as_mut()
            .unwrap()
            .sent(seq1, seq1.wrapping_add(1440), 1480, 20, true);

        assert_eq!(
            a.quoted_span_for_packet(seq1.0, 1500, 20),
            Some((seq1.0, seq1.wrapping_add(1460).0)),
            "quoted_span_for_packet MUST NOT match evicted original against 1480B retransmit via +20"
        );
        assert_eq!(
            a.quoted_span_for_packet_with_candidate(seq1.0, 1500, 20, Some(1400)),
            Some((seq1.0, seq1.wrapping_add(1460).0)),
            "explicit MTU=1400 MUST NOT match 1480B retransmit via legacy +20"
        );
    }
}

#[test]
fn ptb_rack_fallback_does_not_shrink_original_span_after_shorter_retransmit() {
    // Regression [Astra4 P2 #9]: when a 1,500B original packet is evicted from the PMTU ring
    // and a shorter prefix was retransmitted at MTU 1,492 (1,452B payload), `quoted_span_for_packet`
    // MUST NOT invert `rack.head_transmission()` against 1,500B to invent a bogus 28B TCP header
    // and miss the final 8 bytes of the 1,500B original.
    let cfg = ConnectionConfig {
        pmtud: Some(crate::PmtudConfig {
            initial_search_low: Some(1500),
            ..crate::PmtudConfig::new(1500)
        }),
        mss: 1460,
        timestamps: false,
        sack: true,
        rack: true,
        prr: false,
        tlp: false,
        frto: false,
        nagle: false,
        delayed_ack_us: 0,
        initial_window: InitialWindow::Iw10,
        send_capacity: 131_072,
        receive_capacity: 131_072,
        ..Default::default()
    };
    let (mut a, _) = pair(cfg, 300);
    let seq1 = a.snd_una;
    a.write(&[0x44; 4 * 1460]).unwrap();
    for step in 0..4u64 {
        let raw = packet(&mut a, 40 + step);
        assert_eq!(raw.len() + 20, 1500);
    }

    // Evict seq1's 1,500B original entry from the 64-slot PMTU ring.
    for k in 4..68u32 {
        let s = seq1.wrapping_add(k * 1460);
        a.cold
            .pmtud
            .as_mut()
            .unwrap()
            .sent(s, s.wrapping_add(1460), 1500, 20, false);
    }

    // Shrink first-hop MTU to 1,492 (1,452B payload) and trigger a shorter prefix retransmit
    // of seq1 via SACK fast recovery so `rack.head_transmission(seq1)` returns `seq1 + 1452`!
    a.set_first_hop_mtu(100, 1492).unwrap();
    let rcv_nxt = a.receive.next();
    inject_sack(
        &mut a,
        110,
        rcv_nxt,
        seq1,
        ACK,
        65_535,
        &[],
        &[(seq1.wrapping_add(1460).0, seq1.wrapping_add(4 * 1460).0)],
    );
    assert!(a.sack_recovery.is_some());
    let retx = packet(&mut a, 110);
    let retx_seg = wire::parse(ip(a.tuple()), &retx).unwrap();
    assert_eq!(retx_seg.header.sequence, seq1.0);
    assert_eq!(retx_seg.payload.len(), 1452);
    assert_eq!(retx.len() + 20, 1492);
    assert_eq!(
        a.rack.head_transmission(seq1).map(|(end, _)| end),
        Some(seq1.wrapping_add(1452)),
        "test setup: RACK head_transmission must point to shorter 1452B retransmit"
    );

    // Delayed PTB for the original 1,500B packet arrives: MUST return full 1,460B span
    // (NOT shrink to 1,452B by inventing a bogus 28B TCP header)!
    assert_eq!(
        a.quoted_span_for_packet(seq1.0, 1500, 20),
        Some((seq1.0, seq1.wrapping_add(1460).0)),
        "PTB RACK fallback MUST NOT invert shorter 1492B retransmit to under-mark final 8 bytes of 1500B original"
    );
    // And marking that quoted span via `note_ptb_drop` MUST include the final 8 bytes [1452..1460)
    // (which were not yet retransmitted), whereas a shrunk 1,452B span would mark 0 remaining bytes!
    let (start, end) = a.quoted_span_for_packet(seq1.0, 1500, 20).unwrap();
    assert!(a.note_ptb_drop(Seq(start), Seq(end)));
    assert_eq!(
        a.cold.ptb.pending, 8,
        "final 8 never-retransmitted bytes [seq1+1452..seq1+1460) MUST be marked for PTB repair (not 0)"
    );
}

#[test]
fn ptb_gso_rack_fallback_preserves_exact_segment_boundary_after_route_rebind() {
    // Regression [Astra5 P2 #14]: 2-segment GSO (2 x 1448B payload, 1500B IPv4, 32B TCP
    // header with 12B SACK option) after managed route rebind clears the PMTU flight ring.
    // `orig.original_end` is the GSO aggregate end (+2896), whereas `rack.head_transmission`
    // is the authentic physical segment end (+1448) when `orig.successful_retries == 0`.
    // PTB fallback MUST mark exact `[seq1, seq1 + 1448)` and NEVER leak 12 bytes from seg 2!
    use crate::test_support::{addr4, drain_endpoint, SimpleProvider};
    use ntcp_path::{ContextId, IpPrefix, NextHop, Route};

    let ctx = ContextId::new(142);
    let local = addr4(1, 46_014);
    let remote = addr4(2, 8014);
    let local_v4 = match local.ip() {
        core::net::IpAddr::V4(v4) => v4,
        _ => unreachable!(),
    };
    let mut provider = SimpleProvider::new(142, local_v4);

    let c_a = ConnectionConfig {
        pmtud: Some(crate::PmtudConfig {
            initial_search_low: Some(1500),
            ..crate::PmtudConfig::new(1500)
        }),
        mss: 1460,
        timestamps: false,
        sack: true,
        rack: true,
        prr: false,
        tlp: false,
        frto: false,
        nagle: false,
        delayed_ack_us: 0,
        initial_window: InitialWindow::Iw10,
        send_capacity: 65_536,
        receive_capacity: 65_536,
        ..Default::default()
    };
    let c_b = ConnectionConfig { pmtud: None, ..c_a.clone() };
    let open_transport = crate::ActiveOpenOptions::from(&c_a);
    let mut a = crate::Endpoint::new(
        crate::EndpointConfig { max_connections: 4, max_listeners: 2, connection: c_a, ..Default::default() },
        [15; 32],
        0,
        |_| true,
    )
    .unwrap();
    a.enable_managed_paths(ctx).unwrap();
    let mut b = crate::Endpoint::new(
        crate::EndpointConfig { max_connections: 4, max_listeners: 2, connection: c_b, ..Default::default() },
        [16; 32],
        0,
        |_| true,
    )
    .unwrap();
    let listener = b.listen(remote, 4).unwrap();
    let client = a
        .connect_with_path_provider(
            0,
            local,
            remote,
            crate::ManagedOpenOptions {
                transport: open_transport,
                dscp: 0,
                ipv4_options: crate::OutgoingIpv4Options::default(),
                registration: None,
                receive_authority: None,
            },
            &mut provider,
        )
        .unwrap();
    // Complete 3-way handshake with a 100ms RTT so `RACK.min_rtt = 100ms` (reo_wnd = 25ms)
    // and unrelated RACK recovery does not fire on Seg 2 during the microseconds-apart PTB steps.
    for (pkt, raw) in drain_endpoint(&mut a, 0) {
        b.input(50_000, pkt.ip, &raw).unwrap();
    }
    for (pkt, raw) in drain_endpoint(&mut b, 50_000) {
        a.input(100_000, pkt.ip, &raw).unwrap();
    }
    for (pkt, raw) in drain_endpoint(&mut a, 100_000) {
        b.input(150_000, pkt.ip, &raw).unwrap();
    }
    let server = b.accept(listener).unwrap();
    a.enable_output_reservations_with_gso(
        2,
        crate::GsoLimits { max_bytes: 8192, max_segments: 4 },
    )
    .unwrap();

    let mut out = [0u8; 4096];

    // Deliver an out-of-order segment from `b` to `a` (drop seg 1, deliver seg 2) so `a`
    // attaches a 12-byte SACK option (32-byte TCP header) on every outgoing GSO segment!
    b.write(server, &[0x51; 2 * 1460]).unwrap();
    let b_pkts = drain_endpoint(&mut b, 200_005);
    assert_eq!(b_pkts.len(), 2);
    a.input(200_006, b_pkts[1].0.ip, &b_pkts[1].1).unwrap();
    // Drain the immediate SACK ACK first so the subsequent write emits clean 2x1448B GSO.
    let (ack_p, ack_att) = a.poll_reserved_transmit_for(200_007, client, &mut out, 1).unwrap();
    assert!(ack_p.packet.is_some());
    assert!(a.accept_transmit(200_007, ack_att.unwrap()).unwrap());

    // Emit 2-segment GSO (2 x 1448B payload, 32B TCP header with 12B SACK option, 1500B IPv4).
    a.write(client, &[0x52; 2 * 1448]).unwrap();
    let (gso_p, gso_att) = a.poll_reserved_transmit_for(300_000, client, &mut out, 1).unwrap();
    assert!(gso_p.packet.is_some());
    let limits = crate::TransmitGroupLimits {
        max_bytes: 8192,
        max_segments: 4,
        allow_psh: true,
        allow_cwr: true,
        allow_options: true,
    };
    let grp = a.prepare_transmit_group(gso_att.unwrap(), limits).unwrap().unwrap();
    let view = a.transmit_group(grp).unwrap();
    assert_eq!(view.segment_count, 2);
    assert_eq!(view.segment_payload_len, 1448);
    assert_eq!(view.options.len(), 12, "GSO segments must carry 12-byte SACK option (32B TCP header)");
    assert_eq!(view.payload_len, 2 * 1448);
    let seq1 = Seq(view.header.sequence);
    let seq2 = seq1.wrapping_add(1448);
    let seq_end = seq1.wrapping_add(2 * 1448);
    assert!(
        a.accept_transmit_group_submitted(
            300_000,
            grp,
            crate::PhysicalReceipt { ip_packet_len: 1500, dont_fragment: true },
        )
        .unwrap()
    );

    // Trigger a real managed route rebind to clear the PMTU flight ring while RACK retains
    // the 2-segment GSO aggregate with `successful_retries == 0`.
    let old = a.managed_path(client).unwrap().binding;
    let replacement = Route {
        destination: IpPrefix::new(core::net::Ipv4Addr::UNSPECIFIED.into(), 0).unwrap(),
        source: None,
        dscp: None,
        link: provider.link,
        next_hop: NextHop::OnLink,
        metric: 1,
    };
    provider
        .service
        .replace_route(old.snapshot.key().route(), replacement)
        .unwrap();
    let (new_client, new_snapshot) = provider
        .service
        .rebind(old.client, old.snapshot.key().request())
        .unwrap();
    assert_ne!(new_snapshot.path(), old.snapshot.path());
    a.apply_path_budget(
        client,
        crate::PreparedPath { client: new_client, snapshot: new_snapshot },
    )
    .unwrap();

    let scoped = crate::ScopedTuple::new(crate::Tuple { local, remote }, None).unwrap();

    // PTB quoting Segment 1 (1500B IPv4, 20B IP header): MUST return exact [seq1, seq1 + 1448)
    // and NEVER spill 12 bytes into unquoted Segment 2!
    let (owner1, seg1_corr) = a.quoted_segment(scoped, seq1.0, 1500, 20).unwrap();
    assert_eq!(owner1, client);
    let seg1_corr = seg1_corr.expect("in-window GSO segment 1 quote must correlate");
    assert_eq!(
        (seg1_corr.start, seg1_corr.end),
        (seq1.0, seq2.0),
        "GSO RACK fallback MUST return exact 1448B boundary for segment 1 (NOT 1460B)"
    );

    // PTB quoting Segment 2 (1500B IPv4, 20B IP header): MUST return exact [seq2, seq_end)!
    let (owner2, seg2_corr) = a.quoted_segment(scoped, seq2.0, 1500, 20).unwrap();
    assert_eq!(owner2, client);
    let seg2_corr = seg2_corr.expect("in-window GSO segment 2 quote must correlate");
    assert_eq!(
        (seg2_corr.start, seg2_corr.end),
        (seq2.0, seq_end.0),
        "GSO RACK fallback MUST return exact 1448B boundary for segment 2"
    );

    // Feed correlated PTB feedback (MTU=1200) for Segment 1 and verify EVERY repaired byte
    // stays strictly inside [seq1, seq1 + 1448) — ZERO bytes of Segment 2 retransmitted!
    let report = crate::CorrelatedPmtu {
        segment: seg1_corr,
        quoted_packet_len: 1500,
        candidate_mtu: 1200,
        current_path: true,
        path_estimate: Some(1500),
    };
    let outcome = a.correlated_pmtu_feedback(300_012, client, report).unwrap();
    assert_eq!(outcome.feedback, crate::PmtuFeedback::Decreased { mtu: 1200 });

    // First PTB repair fragment (under PTB restart gate: 1 fragment before ACK progress).
    let (p1, att1) = a.poll_reserved_transmit_for(300_013, client, &mut out, 1).unwrap();
    let pkt1 = p1.packet.expect("first PTB repair fragment must emit");
    let seg1_f1 = wire::parse(pkt1.ip, &out[..pkt1.len]).unwrap();
    let f1_len = seg1_f1.payload.len();
    let f1_end = Seq(seg1_f1.header.sequence).wrapping_add(f1_len as u32);
    assert_eq!(seg1_f1.header.sequence, seq1.0);
    assert!(!f1_end.after(seq2));
    let raw1 = out[..pkt1.len].to_vec();
    assert!(a.accept_transmit(300_013, att1.unwrap()).unwrap());
    b.input(300_014, pkt1.ip, &raw1).unwrap();
    for (ack_pkt, ack_raw) in drain_endpoint(&mut b, 300_014) {
        a.input(300_015, ack_pkt.ip, &ack_raw).unwrap();
    }

    // Second PTB repair fragment MUST finish at exact `seq2` (1448 total bytes, NEVER 1460),
    // and NO further PTB bytes may remain pending!
    let (p2, att2) = a.poll_reserved_transmit_for(300_016, client, &mut out, 1).unwrap();
    let pkt2 = p2.packet.expect("second PTB repair fragment must emit");
    let seg1_f2 = wire::parse(pkt2.ip, &out[..pkt2.len]).unwrap();
    let f2_len = seg1_f2.payload.len();
    let f2_end = Seq(seg1_f2.header.sequence).wrapping_add(f2_len as u32);
    assert_eq!(seg1_f2.header.sequence, f1_end.0);
    assert_eq!(
        f2_end, seq2,
        "PTB repair MUST end at exact seg 1 boundary {} (never spilling 12 bytes into seg 2!)",
        seq2.0
    );
    assert_eq!(
        f1_len + f2_len,
        1448,
        "PTB repair for GSO segment 1 MUST retransmit exact 1448 bytes (never 1460)"
    );
    assert!(a.accept_transmit(300_016, att2.unwrap()).unwrap());
    let (p3, att3) = a.poll_reserved_transmit_for(300_016, client, &mut out, 1).unwrap();
    assert!(
        p3.packet.is_none() && att3.is_none(),
        "ZERO bytes of unquoted GSO segment 2 may be queued for PTB repair"
    );
}

#[test]
fn ptb_gso_rack_fallback_committed_1us_apart_and_duplicate_ptb_after_partial_repair() {
    // Regression [Astra6 P2 #13]: immutable `original_tcp_hdr_len` in RACK MUST preserve
    // the exact 32-byte TCP header (1448B payload) of GSO segments after route rebind clears
    // `pmtud.sent`, both when:
    //   (A) the 2x1448B GSO segments are committed 1 us apart (distinct `sent` timestamps), and
    //   (B) a duplicate 1500B PTB arrives after the first `[0, 1148)` repair fragment is accepted
    //       (`successful_retries == 1`), so ONLY `[1148, 1448)` is repaired (0 bytes from seg 2).
    use crate::test_support::{addr4, drain_endpoint, SimpleProvider};
    use ntcp_path::{ContextId, IpPrefix, NextHop, Route};

    for subcase in ["1us_apart", "duplicate_ptb_after_partial_repair"] {
        let idx = u64::from(subcase == "duplicate_ptb_after_partial_repair");
        let ctx = ContextId::new(143 + idx);
        let local = addr4(1, 46_020 + idx as u16);
        let remote = addr4(2, 8020 + idx as u16);
        let local_v4 = match local.ip() {
            core::net::IpAddr::V4(v4) => v4,
            _ => unreachable!(),
        };
        let mut provider = SimpleProvider::new(143 + idx, local_v4);
        let c_a = ConnectionConfig {
            pmtud: Some(crate::PmtudConfig {
                initial_search_low: Some(1500),
                ..crate::PmtudConfig::new(1500)
            }),
            mss: 1460,
            timestamps: false,
            sack: true,
            rack: true,
            prr: false,
            tlp: false,
            frto: false,
            nagle: false,
            delayed_ack_us: 0,
            initial_window: InitialWindow::Iw10,
            send_capacity: 65_536,
            receive_capacity: 65_536,
            ..Default::default()
        };
        let c_b = ConnectionConfig { pmtud: None, ..c_a.clone() };
        let open_transport = crate::ActiveOpenOptions::from(&c_a);
        let mut a = crate::Endpoint::new(
            crate::EndpointConfig { max_connections: 4, max_listeners: 2, connection: c_a, ..Default::default() },
            [17 + idx as u8; 32],
            0,
            |_| true,
        )
        .unwrap();
        a.enable_managed_paths(ctx).unwrap();
        let mut b = crate::Endpoint::new(
            crate::EndpointConfig { max_connections: 4, max_listeners: 2, connection: c_b, ..Default::default() },
            [19 + idx as u8; 32],
            0,
            |_| true,
        )
        .unwrap();
        let listener = b.listen(remote, 4).unwrap();
        let client = a
            .connect_with_path_provider(
                0,
                local,
                remote,
                crate::ManagedOpenOptions {
                    transport: open_transport,
                    dscp: 0,
                    ipv4_options: crate::OutgoingIpv4Options::default(),
                    registration: None,
                    receive_authority: None,
                },
                &mut provider,
            )
            .unwrap();
        for (pkt, raw) in drain_endpoint(&mut a, 0) {
            b.input(50_000, pkt.ip, &raw).unwrap();
        }
        for (pkt, raw) in drain_endpoint(&mut b, 50_000) {
            a.input(100_000, pkt.ip, &raw).unwrap();
        }
        for (pkt, raw) in drain_endpoint(&mut a, 100_000) {
            b.input(150_000, pkt.ip, &raw).unwrap();
        }
        let server = b.accept(listener).unwrap();
        a.enable_output_reservations_with_gso(
            2,
            crate::GsoLimits { max_bytes: 8192, max_segments: 4 },
        )
        .unwrap();

        let mut out = [0u8; 4096];
        // Deliver OOO segment from `b` to `a` so `a` carries a 12B SACK option (32B TCP header).
        b.write(server, &[0x61; 2 * 1460]).unwrap();
        let b_pkts = drain_endpoint(&mut b, 200_005);
        assert_eq!(b_pkts.len(), 2);
        a.input(200_006, b_pkts[1].0.ip, &b_pkts[1].1).unwrap();
        let (ack_p, ack_att) = a.poll_reserved_transmit_for(200_007, client, &mut out, 1).unwrap();
        assert!(ack_p.packet.is_some());
        assert!(a.accept_transmit(200_007, ack_att.unwrap()).unwrap());

        // Emit 2-segment GSO (2 x 1448B payload, 32B TCP header, 1500B IPv4).
        a.write(client, &[0x62; 2 * 1448]).unwrap();
        let (gso_p1, gso_att1) = a.poll_reserved_transmit_for(300_000, client, &mut out, 1).unwrap();
        let pkt_g1 = gso_p1.packet.expect("GSO reservation must emit");
        let (seq1, seq2) = if subcase == "1us_apart" {
            // Commit segment 1 at t = 300_000 and segment 2 at t = 300_001 (1 us apart!).
            let s1 = {
                let parsed1 = wire::parse(pkt_g1.ip, &out[..pkt_g1.len]).unwrap();
                assert_eq!((parsed1.raw_options.len(), parsed1.payload.len()), (12, 1448));
                parsed1.header.sequence
            };
            assert!(a.accept_transmit(300_000, gso_att1.unwrap()).unwrap());
            let (gso_p2, gso_att2) = a.poll_reserved_transmit_for(300_001, client, &mut out, 1).unwrap();
            let pkt_g2 = gso_p2.packet.expect("GSO segment 2 must emit");
            let s2 = {
                let parsed2 = wire::parse(pkt_g2.ip, &out[..pkt_g2.len]).unwrap();
                assert_eq!((parsed2.raw_options.len(), parsed2.payload.len()), (12, 1448));
                assert_eq!(parsed2.header.sequence, s1.wrapping_add(1448));
                parsed2.header.sequence
            };
            assert!(a.accept_transmit(300_001, gso_att2.unwrap()).unwrap());
            (Seq(s1), Seq(s2))
        } else {
            let limits = crate::TransmitGroupLimits {
                max_bytes: 8192,
                max_segments: 4,
                allow_psh: true,
                allow_cwr: true,
                allow_options: true,
            };
            let grp = a.prepare_transmit_group(gso_att1.unwrap(), limits).unwrap().unwrap();
            let view = a.transmit_group(grp).unwrap();
            assert_eq!((view.segment_count, view.segment_payload_len, view.options.len()), (2, 1448, 12));
            let s1 = Seq(view.header.sequence);
            let s2 = s1.wrapping_add(1448);
            assert!(
                a.accept_transmit_group_submitted(
                    300_000,
                    grp,
                    crate::PhysicalReceipt { ip_packet_len: 1500, dont_fragment: true },
                )
                .unwrap()
            );
            (s1, s2)
        };

        // Trigger real managed route rebind to clear `pmtud.sent`.
        let old = a.managed_path(client).unwrap().binding;
        let replacement = Route {
            destination: IpPrefix::new(core::net::Ipv4Addr::UNSPECIFIED.into(), 0).unwrap(),
            source: None,
            dscp: None,
            link: provider.link,
            next_hop: NextHop::OnLink,
            metric: 1,
        };
        provider.service.replace_route(old.snapshot.key().route(), replacement).unwrap();
        let (new_client, new_snapshot) =
            provider.service.rebind(old.client, old.snapshot.key().request()).unwrap();
        a.apply_path_budget(
            client,
            crate::PreparedPath { client: new_client, snapshot: new_snapshot },
        )
        .unwrap();

        let scoped = crate::ScopedTuple::new(crate::Tuple { local, remote }, None).unwrap();
        let (owner1, corr1) = a.quoted_segment(scoped, seq1.0, 1500, 20).unwrap();
        assert_eq!(owner1, client);
        let corr1 = corr1.expect("segment 1 quote must correlate");
        assert_eq!(
            (corr1.start, corr1.end),
            (seq1.0, seq2.0),
            "{subcase}: quoted_segment MUST return exact 1448B boundary (0 bytes from seg 2)"
        );

        let report1 = crate::CorrelatedPmtu {
            segment: corr1,
            quoted_packet_len: 1500,
            candidate_mtu: 1200,
            current_path: true,
            path_estimate: Some(1500),
        };
        let outcome1 = a.correlated_pmtu_feedback(300_012, client, report1).unwrap();
        assert_eq!(outcome1.feedback, crate::PmtuFeedback::Decreased { mtu: 1200 });

        // Emit and accept 1st PTB repair fragment [seq1, seq1 + 1148).
        let (p1, att1) = a.poll_reserved_transmit_for(300_013, client, &mut out, 1).unwrap();
        let pkt1 = p1.packet.expect("first PTB repair fragment must emit");
        let seg1_f1 = wire::parse(pkt1.ip, &out[..pkt1.len]).unwrap();
        assert_eq!((seg1_f1.header.sequence, seg1_f1.payload.len()), (seq1.0, 1148));
        let raw1 = out[..pkt1.len].to_vec();
        assert!(a.accept_transmit(300_013, att1.unwrap()).unwrap());

        if subcase == "duplicate_ptb_after_partial_repair" {
            // Duplicate 1500B PTB arrives AFTER [seq1, seq1 + 1148) was accepted (`successful_retries == 1`)!
            let (_, dup_corr) = a.quoted_segment(scoped, seq1.0, 1500, 20).unwrap();
            let dup_corr = dup_corr.expect("duplicate PTB quote must correlate");
            assert_eq!(
                (dup_corr.start, dup_corr.end),
                (seq1.0, seq2.0),
                "duplicate PTB after [0, 1148) repair MUST still resolve exact [seq1, seq1+1448) (0 bytes from seg 2)"
            );
            let dup_report = crate::CorrelatedPmtu {
                segment: dup_corr,
                quoted_packet_len: 1500,
                candidate_mtu: 1200,
                current_path: true,
                path_estimate: Some(1200),
            };
            let _ = a.correlated_pmtu_feedback(300_014, client, dup_report).unwrap();
        }

        // Deliver fragment 1 to `b` and return ACK -> remaining PTB repair MUST be exact [seq1+1148, seq1+1448)!
        b.input(300_015, pkt1.ip, &raw1).unwrap();
        for (ack_pkt, ack_raw) in drain_endpoint(&mut b, 300_015) {
            a.input(300_016, ack_pkt.ip, &ack_raw).unwrap();
        }
        let (p2, att2) = a.poll_reserved_transmit_for(300_017, client, &mut out, 1).unwrap();
        let pkt2 = p2.packet.expect("second PTB repair fragment must emit");
        let seg1_f2 = wire::parse(pkt2.ip, &out[..pkt2.len]).unwrap();
        assert_eq!(
            (seg1_f2.header.sequence, seg1_f2.payload.len()),
            (seq1.wrapping_add(1148).0, 300),
            "{subcase}: remaining PTB repair MUST be exact [1148, 1448) (0 bytes from seg 2)"
        );
        assert!(a.accept_transmit(300_017, att2.unwrap()).unwrap());
        let (p3, att3) = a.poll_reserved_transmit_for(300_017, client, &mut out, 1).unwrap();
        assert!(
            p3.packet.is_none() && att3.is_none(),
            "{subcase}: ZERO bytes of seg 2 may be retransmitted"
        );
    }
}

#[test]
fn ptb_rack_fallback_after_tlp_and_route_rebind_repairs_full_1460_tail() {
    // Regression [Astra6 P2 #14]: 1460B original segment (20B TCP hdr, 1500B IPv4) +
    // interior TLP `[1420, 1440)` + route rebind clearing `pmtud.sent` + delayed 1500B PTB:
    // immutable `original_tcp_hdr_len == 20` MUST resolve exact `[0, 1460)` so the tail
    // `[1440, 1460)` is marked and repaired immediately (NOT stranded for a 1.2s RTO)!
    let cfg = ConnectionConfig {
        pmtud: Some(crate::PmtudConfig {
            initial_search_low: Some(1500),
            ..crate::PmtudConfig::new(1500)
        }),
        mss: 1460,
        timestamps: false,
        sack: true,
        rack: true,
        tlp: true,
        prr: false,
        frto: false,
        nagle: false,
        delayed_ack_us: 0,
        initial_window: InitialWindow::Iw10,
        send_capacity: 65_536,
        receive_capacity: 65_536,
        ..Default::default()
    };
    let (mut a, _) = pair(cfg, 414);
    let seq1 = a.snd_una;

    // Send 1460B original segment [0, 1460) with 20B TCP header (1500B IPv4).
    a.write(&[0x74; 1460]).unwrap();
    let orig = packet(&mut a, 40);
    let orig_seg = wire::parse(ip(a.tuple()), &orig).unwrap();
    assert_eq!((orig_seg.header.sequence, orig_seg.payload.len(), orig.len() + 20), (seq1.0, 1460, 1500));
    assert_eq!(a.rack.original_tcp_hdr_len(seq1), Some(20));

    // Record interior TLP retransmit [1420, 1440) (splitting RACK into [0, 1420), [1420, 1440), [1440, 1460)).
    let tlp_start = seq1.wrapping_add(1420);
    let tlp_end = seq1.wrapping_add(1440);
    a.rack.transmit(tlp_start, tlp_end, 100_000, true);
    a.rack.commit_retry_span(tlp_start, tlp_end);
    if let Some(sel) = a.rack.departure_selection() {
        let ok = a.rack.commit_departure(sel, tlp_start, tlp_end, 100_000);
        assert!(ok);
    }
    assert_eq!(a.rack.original_tcp_hdr_len(seq1), Some(20));
    assert_eq!(a.rack.original_tcp_hdr_len(tlp_start), Some(20));
    assert_eq!(a.rack.original_tcp_hdr_len(tlp_end), Some(20));

    // Simulate route rebind clearing `pmtud.sent`.
    a.cold.pmtud.as_mut().unwrap().replace_network_authority();

    // Delayed 1500B PTB quotes [seq1, 1500, 20]: MUST return exact [0, 1460) (NOT truncated to 1420)!
    assert_eq!(
        a.quoted_span_for_packet(seq1.0, 1500, 20),
        Some((seq1.0, seq1.wrapping_add(1460).0)),
        "PTB fallback after TLP [1420, 1440) + route rebind MUST return exact [0, 1460)"
    );

    // Mark PTB drop for [0, 1460) and shrink MTU to 1400 (1360B payload):
    // MUST immediately mark [0, 1420) + [1440, 1460) (or all 1460B un-retransmitted/pending)
    // and emit PTB repair covering the tail [1440, 1460) without waiting for RTO!
    a.set_first_hop_mtu(100_010, 1400).unwrap();
    let (start, end) = a.quoted_span_for_packet(seq1.0, 1500, 20).unwrap();
    assert!(a.note_ptb_drop(Seq(start), Seq(end)));
    let mut repaired_end = seq1;
    let mut t = 100_020u64;
    for _ in 0..4 {
        let mut out = [0u8; 2048];
        let Some(len) = a.transmit(t, &mut out).unwrap() else {
            break;
        };
        let seg = wire::parse(ip(a.tuple()), &out[..len]).unwrap();
        let seg_end = Seq(seg.header.sequence).wrapping_add(seg.payload.len() as u32);
        if seg_end.after(repaired_end) {
            repaired_end = seg_end;
        }
        // Peer ACKs each repaired prefix so PTB restart gate releases the remaining tail immediately.
        ack_a(&mut a, t + 5, seg_end, 65_535);
        t += 10;
    }
    assert_eq!(
        repaired_end,
        seq1.wrapping_add(1460),
        "tail [1440, 1460) MUST be repaired immediately by PTB (NOT stranded until 1.2s RTO)"
    );
}

#[test]
fn fast_path_gso_ptb_repairs_only_quoted_wire_segment_and_short_tail() {
    // Regression [Astra R7 P1 #12]: flushing fast-path GSO into `Connection` MUST record ONE
    // `pmtud.sent` entry per actual physical wire segment (with that segment's exact IP length,
    // including a shorter trailing segment) — NOT one batch-wide span!
    // Subcase A: 2x1448B fast-path GSO, MTU 1200 PTB quoting seg 1 -> repairs ONLY `[0, 1448)`
    // = 1448B, ZERO bytes from `[1448, 2896)`.
    // Subcase B: 2x1448B + 500B trailing short segment -> PTB quoting the trailing 500B segment
    // (IP len 552) matches exact `[2896, 3396)` and repairs ONLY those 500B!
    let cfg = ConnectionConfig {
        pmtud: Some(crate::PmtudConfig {
            initial_search_low: Some(1500),
            ..crate::PmtudConfig::new(1500)
        }),
        mss: 1460,
        timestamps: true,
        sack: true,
        rack: true,
        tlp: false,
        prr: false,
        frto: false,
        nagle: false,
        delayed_ack_us: 0,
        initial_window: InitialWindow::Iw10,
        send_capacity: 65_536,
        receive_capacity: 65_536,
        ..Default::default()
    };

    // Subcase A: 2x1448B fast-path GSO batch.
    {
        let (mut a, _) = pair(cfg.clone(), 712);
        let seq1 = a.snd_una;
        let payload = vec![0xA2u8; 2 * 1448];
        let flights = [crate::FastPathFlightSlice {
            seq_start: seq1.0,
            seq_end: seq1.wrapping_add(payload.len() as u32).0,
            tx_instant: 40,
            payload: &payload,
            seg_mss: 1448,
        }];
        let mut pool = a.local_tx.take().unwrap();
        a.fast_path_stage_flights(&mut pool, usize::MAX, &flights, true)
            .unwrap();
        a.local_tx = Some(pool);
        a.fast_path_commit_staged_fast_flights(&flights, false, 40);

        // Quoted segment 1 (1500B IPv4 = 20B IP + 32B TCP + 1448B payload) MUST resolve exact [0, 1448).
        assert_eq!(
            a.quoted_span_for_packet(seq1.0, 1500, 20),
            Some((seq1.0, seq1.wrapping_add(1448).0)),
            "fast-path 2x1448B GSO PTB quoting seg 1 MUST return exact [0, 1448)"
        );
        assert_eq!(
            a.quoted_span_for_packet(seq1.wrapping_add(1448).0, 1500, 20),
            Some((seq1.wrapping_add(1448).0, seq1.wrapping_add(2896).0)),
            "fast-path 2x1448B GSO PTB quoting seg 2 MUST return exact [1448, 2896)"
        );

        a.set_first_hop_mtu(100, 1200).unwrap();
        let (start, end) = a.quoted_span_for_packet(seq1.0, 1500, 20).unwrap();
        assert!(a.note_ptb_drop(Seq(start), Seq(end)));

        let mut repaired = 0usize;
        let mut max_end = seq1;
        let mut t = 110u64;
        for _ in 0..8 {
            let mut out = [0u8; 2048];
            let Some(len) = a.transmit(t, &mut out).unwrap() else {
                break;
            };
            let seg = wire::parse(ip(a.tuple()), &out[..len]).unwrap();
            let s = Seq(seg.header.sequence);
            let e = s.wrapping_add(seg.payload.len() as u32);
            assert!(
                !e.after(seq1.wrapping_add(1448)),
                "PTB repair MUST NOT transmit any byte from seg 2 [1448, 2896); got [{:?}, {:?})",
                s,
                e
            );
            repaired += seg.payload.len();
            if e.after(max_end) {
                max_end = e;
            }
            ack_a(&mut a, t + 5, e, 65_535);
            t += 10;
        }
        assert_eq!(repaired, 1448, "MTU 1200 PTB quoting seg 1 MUST repair exact 1448B");
        assert_eq!(max_end, seq1.wrapping_add(1448));
    }

    // Subcase B: 2x1448B + 500B trailing short wire segment (IPv4 len = 20 + 32 + 500 = 552).
    {
        let (mut a, _) = pair(cfg, 713);
        let seq1 = a.snd_una;
        let payload = vec![0xB3u8; 2 * 1448 + 500];
        let flights = [crate::FastPathFlightSlice {
            seq_start: seq1.0,
            seq_end: seq1.wrapping_add(payload.len() as u32).0,
            tx_instant: 40,
            payload: &payload,
            seg_mss: 1448,
        }];
        let mut pool = a.local_tx.take().unwrap();
        a.fast_path_stage_flights(&mut pool, usize::MAX, &flights, true)
            .unwrap();
        a.local_tx = Some(pool);
        a.fast_path_commit_staged_fast_flights(&flights, false, 40);

        let tail_start = seq1.wrapping_add(2 * 1448);
        let tail_end = tail_start.wrapping_add(500);
        assert_eq!(
            a.quoted_span_for_packet(tail_start.0, 552, 20),
            Some((tail_start.0, tail_end.0)),
            "shorter trailing GSO segment MUST be recorded with its exact 552B wire IP length"
        );
        // Directly verify `pmtud.sent` recorded 3 exact wire segments (1500B, 1500B, 552B).
        let pmtud = a.cold.pmtud.as_ref().unwrap();
        assert_eq!(pmtud.quoted_span(seq1, 1500, 20, 1200), Some((seq1, seq1.wrapping_add(1448))));
        assert_eq!(
            pmtud.quoted_span(seq1.wrapping_add(1448), 1500, 20, 1200),
            Some((seq1.wrapping_add(1448), tail_start))
        );
        assert_eq!(pmtud.quoted_span(tail_start, 552, 20, 400), Some((tail_start, tail_end)));
        assert_eq!(
            pmtud.quoted_span(tail_start, 1500, 20, 1200),
            None,
            "pmtud.sent entry for trailing 500B wire segment must have exact 552B IP length (NOT 1500B)"
        );
    }
}

#[test]
fn uncommitted_reserved_retransmit_does_not_corrupt_original_ptb_span() {
    // Regression [Astra R7 P2 #13]: 1460B original segment (20B TCP hdr -> 1500B IPv4),
    // route rebind clears `pmtud.sent`, sender reserves an UNCOMMITTED 1448B SACK-option
    // retransmit (32B TCP hdr -> 1500B IPv4), and 1500B PTB for the original 1460B packet
    // arrives while that reservation is still uncommitted.
    // Recording `pmtud.sent` strictly at physical commit MUST leave the original `[0, 1460)`
    // unshadowed so PTB reconstructs & repairs the exact full 1460B!
    use crate::test_support::{addr4, drain_endpoint, exchange_endpoints, SimpleProvider};
    use ntcp_path::ContextId;

    let local = addr4(1, 44_013);
    let remote = addr4(2, 8080);
    let ctx = ContextId::new(713);
    let local_v4 = match local.ip() {
        core::net::IpAddr::V4(v4) => v4,
        _ => unreachable!(),
    };
    let mut provider = SimpleProvider::new(713, local_v4);
    let c_a = ConnectionConfig {
        pmtud: Some(crate::PmtudConfig {
            initial_search_low: Some(1500),
            ..crate::PmtudConfig::new(1500)
        }),
        mss: 1460,
        timestamps: false,
        sack: true,
        rack: true,
        tlp: false,
        prr: false,
        frto: false,
        nagle: false,
        delayed_ack_us: 0,
        initial_window: InitialWindow::Iw10,
        send_capacity: 65_536,
        receive_capacity: 65_536,
        ..Default::default()
    };
    let c_b = ConnectionConfig { pmtud: None, ..c_a.clone() };
    let open_transport = crate::ActiveOpenOptions::from(&c_a);
    let mut a = crate::Endpoint::new(
        crate::EndpointConfig { max_connections: 4, max_listeners: 2, connection: c_a, ..Default::default() },
        [13; 32],
        0,
        |_| true,
    )
    .unwrap();
    a.enable_managed_paths(ctx).unwrap();
    let mut b = crate::Endpoint::new(
        crate::EndpointConfig { max_connections: 4, max_listeners: 2, connection: c_b, ..Default::default() },
        [14; 32],
        0,
        |_| true,
    )
    .unwrap();
    let listener = b.listen(remote, 4).unwrap();
    let client = a
        .connect_with_path_provider(
            0,
            local,
            remote,
            crate::ManagedOpenOptions {
                transport: open_transport,
                dscp: 0,
                ipv4_options: crate::OutgoingIpv4Options::default(),
                registration: None,
                receive_authority: None,
            },
            &mut provider,
        )
        .unwrap();
    exchange_endpoints(&mut a, &mut b, 1);
    let server = b.accept(listener).unwrap();
    a.enable_output_reservations_with_capacity(2).unwrap();
    a.slots[client.index()].as_mut().unwrap().connection.local_refusals = true;

    // Send 4 x 1460B segments; drop seg 1 `[seq1, seq1+1460)`, deliver segs 2..4 to `b`.
    let seq1 = a.slots[client.index()].as_ref().unwrap().connection.snd_una;
    a.write(client, &[0xD1; 4 * 1460]).unwrap();
    let mut out = [0u8; 2048];
    let mut pkts = Vec::new();
    for _ in 0..4 {
        let (poll, att) = a.poll_reserved_transmit_for(100, client, &mut out, 1).unwrap();
        let p = poll.packet.expect("data packet");
        let seg = wire::parse(p.ip, &out[..p.len]).unwrap();
        assert_eq!((seg.payload.len(), p.len + 20), (1460, 1500));
        pkts.push((p.ip, out[..p.len].to_vec()));
        assert!(a.accept_transmit(100, att.unwrap()).unwrap());
    }

    // Deliver segs 2..4 to `b` (creating SACK hole for seg 1), and inject one tiny OOO segment
    // from `b` into `a` so `a`'s reserved retransmit carries a 12B SACK option (1448B payload!).
    for (p_ip, raw) in &pkts[1..] {
        b.input(110, *p_ip, raw).unwrap();
    }
    let b_acks = drain_endpoint(&mut b, 110);
    // Inject a 10B OOO segment from `b` into `a` so `a` has a SACK block to emit on its retx.
    let (b_nxt, b_ack) = {
        let bc = &b.slots[server.index()].as_ref().unwrap().connection;
        (bc.snd_nxt, bc.receive.next())
    };
    let mut ooo_buf = [0u8; 128];
    let ooo_len = wire::encode(
        IpMetadata { source: remote.ip(), destination: local.ip() },
        Header {
            source_port: remote.port(),
            destination_port: local.port(),
            sequence: b_nxt.wrapping_add(100).0,
            acknowledgment: b_ack.0,
            flags: ACK,
            ae: false,
            window: 65_535,
            urgent_pointer: 0,
        },
        &[],
        &[0xEE; 10],
        &mut ooo_buf,
    )
    .unwrap();
    a.input(115, IpMetadata { source: remote.ip(), destination: local.ip() }, &ooo_buf[..ooo_len])
        .unwrap();

    // Route rebind clears `pmtud.sent` (forcing RACK-based PTB fallback for the 1460B original).
    let old = a.managed_path(client).unwrap().binding;
    let replacement = ntcp_path::Route {
        destination: ntcp_path::IpPrefix::new(core::net::Ipv4Addr::UNSPECIFIED.into(), 0).unwrap(),
        source: None,
        dscp: None,
        link: provider.link,
        next_hop: ntcp_path::NextHop::OnLink,
        metric: 1,
    };
    provider.service.replace_route(old.snapshot.key().route(), replacement).unwrap();
    let (new_client, new_snapshot) =
        provider.service.rebind(old.client, old.snapshot.key().request()).unwrap();
    a.apply_path_budget(
        client,
        crate::PreparedPath { client: new_client, snapshot: new_snapshot },
    )
    .unwrap();

    // Feed `b`'s SACK ACKs into `a` -> enters recovery, arms retransmit of seg 1.
    for (ack_pkt, ack_raw) in &b_acks {
        a.input(120, ack_pkt.ip, ack_raw).unwrap();
    }
    // Poll UNCOMMITTED reserved retransmit -> carries 12B SACK option -> 1448B payload, 1500B IPv4!
    let (r_poll, r_att) = a.poll_reserved_transmit_for(125, client, &mut out, 1).unwrap();
    let r_pkt = r_poll.packet.expect("reserved SACK-option retransmit");
    let r_seg = wire::parse(r_pkt.ip, &out[..r_pkt.len]).unwrap();
    assert_eq!(
        (r_seg.header.sequence, r_seg.payload.len(), r_pkt.len + 20),
        (seq1.0, 1448, 1500),
        "reserved retransmit with SACK option must be 1448B payload / 1500B IPv4"
    );

    // While the 1448B retransmit is STILL UNCOMMITTED, 1500B PTB for the original 1460B arrives!
    let scoped = crate::ScopedTuple::new(crate::Tuple { local, remote }, None).unwrap();
    let (owner, corr) = a.quoted_segment(scoped, seq1.0, 1500, 20).unwrap();
    assert_eq!(owner, client);
    let corr = corr.expect("PTB for original 1460B packet must correlate");
    assert_eq!(
        (corr.start, corr.end),
        (seq1.0, seq1.wrapping_add(1460).0),
        "uncommitted 1448B SACK-option retx MUST NOT shadow original 1460B PTB span"
    );

    // Discard the uncommitted 1448B reservation, apply MTU 1200 PTB with the uncorrupted
    // `[0, 1460)` span, and verify the FULL `[0, 1460)` repairs cleanly!
    assert!(
        a.discard_unsubmitted(126, r_att.unwrap(), None, crate::DropReason::NeighQueueFull)
            .unwrap()
    );
    let report = crate::CorrelatedPmtu {
        segment: corr,
        quoted_packet_len: 1500,
        candidate_mtu: 1200,
        current_path: true,
        path_estimate: Some(1500),
    };
    let outcome = a.correlated_pmtu_feedback(126, client, report).unwrap();
    assert_eq!(outcome.feedback, crate::PmtuFeedback::Decreased { mtu: 1200 });

    let mut repaired_spans = Vec::new();
    let mut max_repaired = seq1;
    let mut t = 130u64;
    for _ in 0..12 {
        let (p, tok) = a.poll_reserved_transmit_for(t, client, &mut out, 1).unwrap();
        let Some(pkt) = p.packet else {
            if let Some(dl) = a.next_deadline()
                && dl > t
            {
                t = dl;
                a.on_timeout(t, 8).unwrap();
                continue;
            }
            break;
        };
        let seg = wire::parse(pkt.ip, &out[..pkt.len]).unwrap();
        let raw = out[..pkt.len].to_vec();
        assert!(a.accept_transmit(t, tok.unwrap()).unwrap());
        if !seg.payload.is_empty() {
            let s = Seq(seg.header.sequence);
            let e = s.wrapping_add(seg.payload.len() as u32);
            repaired_spans.push((s.distance_from(seq1), e.distance_from(seq1)));
            if e.after(max_repaired) {
                max_repaired = e;
            }
        }
        b.input(t + 1, pkt.ip, &raw).unwrap();
        for (ap, ar) in drain_endpoint(&mut b, t + 1) {
            a.input(t + 2, ap.ip, &ar).unwrap();
        }
        t += 5;
        if max_repaired.at_or_after(seq1.wrapping_add(1460)) {
            break;
        }
    }
    assert!(
        max_repaired.at_or_after(seq1.wrapping_add(1460)),
        "full original [0, 1460) span must be repaired after PTB during uncommitted retx (repaired={repaired_spans:?})"
    );
}

#[test]
fn set_user_mss_deducts_ipv6_extension_headers_when_pmtud_off() {
    // Regression [Astra R7 P2 #14]: `set_user_mss()` MUST deduct IPv6 extension headers
    // (RFC 6691 §2) even when PMTUD is off, matching initial connection construction!
    use core::net::{IpAddr, Ipv6Addr, SocketAddr};

    let tuple_v6 = Tuple {
        local: SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)), 41_014),
        remote: SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)), 80),
    };
    let ext_hdr_bytes = 56u16;
    let ip_hdr_len = 40u16 + ext_hdr_bytes; // 96B total IPv6 header (base 40 + 56B ext headers)

    for timestamps in [false, true] {
        let ts = if timestamps { 12u16 } else { 0u16 };
        let base_cfg = ConnectionConfig {
            pmtud: None,
            mss: 1220,
            timestamps,
            user_mss: None,
            ..Default::default()
        };
        let init_user_cfg = ConnectionConfig {
            user_mss: Some(1000),
            ..base_cfg.clone()
        };

        let c_init = Connection::active_in_endpoint(
            tuple_v6,
            SharedConfig::try_new(init_user_cfg).unwrap(),
            1000,
            0,
            None,
            None,
            Some(ip_hdr_len),
        )
        .unwrap();
        let mut c_dyn = Connection::active_in_endpoint(
            tuple_v6,
            SharedConfig::try_new(base_cfg).unwrap(),
            1000,
            0,
            None,
            None,
            Some(ip_hdr_len),
        )
        .unwrap();

        // Pre-handshake (SynSent, before peer negotiates timestamps): ts = 0.
        let expected_pre_default = usize::from(1280 - 40 - ext_hdr_bytes - 20); // 1164
        let expected_pre_user = usize::from(1000 - ext_hdr_bytes); // 944
        assert_eq!(c_dyn.mss, expected_pre_default, "initial SynSent default MSS (ts={timestamps})");
        assert_eq!(c_init.mss, expected_pre_user, "initial SynSent user_mss=1000 MSS (ts={timestamps})");

        c_dyn.set_user_mss(Some(1000)).unwrap();
        assert_eq!(
            c_dyn.mss, c_init.mss,
            "SynSent set_user_mss(Some(1000)) with PMTUD off MUST deduct 56B IPv6 extension headers"
        );
        c_dyn.set_user_mss(None).unwrap();
        assert_eq!(c_dyn.mss, expected_pre_default);

        // Post-handshake with negotiated timestamps: MUST deduct BOTH 56B IPv6 ext headers AND 12B TS!
        c_dyn.timestamps = timestamps;
        let expected_est_default = usize::from(1280 - 40 - ext_hdr_bytes - 20 - ts); // 1164 / 1152
        let expected_est_user = usize::from(1000 - ext_hdr_bytes - ts); // 944 / 932
        c_dyn.set_user_mss(Some(1000)).unwrap();
        assert_eq!(
            c_dyn.mss, expected_est_user,
            "established set_user_mss(Some(1000)) MUST deduct 56B IPv6 ext headers + {ts}B TS"
        );
        c_dyn.set_user_mss(None).unwrap();
        assert_eq!(
            c_dyn.mss, expected_est_default,
            "established set_user_mss(None) MUST keep deducting 56B IPv6 ext headers + {ts}B TS"
        );
    }
}

#[test]
fn partial_read_during_reserved_zero_window_ack_discard_does_not_relatch_ack_nomem() {
    // Regression [Astra R7 P2 #17]: 1500B receive cap with 1100B already readable -> rmem drop
    // reserves a zero-window ACK -> pressure lifts -> app does a PARTIAL read of 1000B (leaving
    // 100B still readable!) -> reserved zero-window ACK is discarded (`discard_unsubmitted`).
    // Rollback MUST NOT re-latch `ack_nomem = true`: next ACK MUST advertise positive reopened
    // window (`> 0`, matching `advertised_window(false)`) and peer MUST transmit immediately!
    use crate::test_support::{addr4, exchange_endpoints};

    let make_pair = || {
        let cli_cfg = ConnectionConfig {
            timestamps: false,
            ecn: true,
            ecn_initiate: true,
            accecn: true,
            sack: true,
            nagle: false,
            delayed_ack_us: 0,
            ..Default::default()
        };
        let srv_cfg = ConnectionConfig {
            receive_capacity: 1500,
            receive_capacity_min: 1500,
            receive_capacity_max: 1500,
            ..cli_cfg.clone()
        };
        let mut cli = crate::Endpoint::new(
            crate::EndpointConfig { max_connections: 4, max_listeners: 2, connection: cli_cfg, ..Default::default() },
            [17; 32],
            0,
            |_| true,
        )
        .unwrap();
        let mut srv = crate::Endpoint::new(
            crate::EndpointConfig { max_connections: 4, max_listeners: 2, connection: srv_cfg, ..Default::default() },
            [18; 32],
            0,
            |_| true,
        )
        .unwrap();
        let (local, remote) = (addr4(1, 41_017), addr4(2, 8080));
        let listener = srv.listen(remote, 4).unwrap();
        let cid = cli.connect(0, local, remote).unwrap();
        exchange_endpoints(&mut cli, &mut srv, 1);
        let sid = srv.accept(listener).unwrap();
        srv.enable_output_reservations().unwrap();
        (cli, srv, cid, sid)
    };

    // Subcase A: exact Astra reproducer — partial read of 1000/1100B during reserved zero-window ACK + discard.
    {
        let (mut cli, mut srv, cid, sid) = make_pair();
        let mut b = [0u8; 2048];
        // Deliver 1100B as two segments (1000B + 100B) into server's 1500B receive buffer
        // so reading 1000B frees the first RxQueue frame while leaving 100B still readable!
        cli.write(cid, &[0x41; 1000]).unwrap();
        let p_init1 = cli.poll_transmit(10, &mut b, 8).unwrap().packet.unwrap();
        srv.input_with_traffic_class(11, p_init1.ip, p_init1.ecn, &b[..p_init1.len]).unwrap();
        cli.write(cid, &[0x41; 100]).unwrap();
        let p_init2 = cli.poll_transmit(11, &mut b, 8).unwrap().packet.unwrap();
        srv.input_with_traffic_class(12, p_init2.ip, p_init2.ecn, &b[..p_init2.len]).unwrap();
        assert_eq!(srv.readable_bytes(sid), Ok(1100));
        // Drain ACK of initial 1100B.
        let (p_a0, att0) = srv.poll_reserved_transmit_for(12, sid, &mut b, 8).unwrap();
        let pkt_a0 = p_a0.packet.unwrap();
        assert!(srv.accept_transmit(12, att0.unwrap()).unwrap());
        cli.input_with_traffic_class(13, pkt_a0.ip, pkt_a0.ecn, &b[..pkt_a0.len]).unwrap();

        // Induce rmem pressure; client sends 300B -> server drops on ProtoMem & latches `ack_nomem`.
        srv.config.max_buffer_bytes = srv.buffer_bytes();
        cli.write(cid, &[0x42; 300]).unwrap();
        let p_drop = cli.poll_transmit(14, &mut b, 8).unwrap().packet.unwrap();
        srv.input_with_traffic_class(15, p_drop.ip, p_drop.ecn, &b[..p_drop.len]).unwrap();
        assert_eq!(srv.readable_bytes(sid), Ok(1100));

        // Poll reserved zero-window ACK (do NOT accept yet!).
        let mut ack_buf = [0u8; 2048];
        let (poll_zw, att_zw) = srv.poll_reserved_transmit_for(16, sid, &mut ack_buf, 8).unwrap();
        let p_zw = poll_zw.packet.expect("rmem drop must reserve zero-window ACK");
        assert_eq!(wire::parse(p_zw.ip, &ack_buf[..p_zw.len]).unwrap().header.window, 0);

        // Pressure lifts, and app performs a PARTIAL read of 1000B (100B still readable!).
        srv.config.max_buffer_bytes = usize::MAX;
        let mut out = [0u8; 1000];
        assert_eq!(srv.read(sid, &mut out), Ok(1000));
        assert_eq!(srv.readable_bytes(sid), Ok(100));

        // Now permanently discard the older reserved zero-window ACK!
        assert!(
            srv.discard_unsubmitted(17, att_zw.unwrap(), None, crate::DropReason::NeighQueueFull)
                .unwrap()
        );
        let expected_win = srv.slots[sid.index()]
            .as_ref()
            .unwrap()
            .connection
            .advertised_window(false) as u16;
        assert!(
            expected_win >= 1000,
            "after partial read of 1000/1100B in 1500B buffer, reopened window must be >= 1000 (got {expected_win})"
        );
        assert!(
            !srv.slots[sid.index()].as_ref().unwrap().connection.ack_nomem,
            "discarding older zero-window ACK after partial read MUST NOT re-latch ack_nomem"
        );

        // Next ACK MUST advertise reopened positive window (NOT 0), allowing peer to transmit immediately!
        let (poll_open, att_open) = srv.poll_reserved_transmit_for(18, sid, &mut ack_buf, 8).unwrap();
        let p_open = poll_open
            .packet
            .expect("reopened window must schedule immediate ACK after discard");
        let open_win = wire::parse(p_open.ip, &ack_buf[..p_open.len]).unwrap().header.window;
        assert_eq!(
            open_win, expected_win,
            "next advertised window MUST match reopened buffer space (NOT 0)"
        );
        assert!(srv.accept_transmit(18, att_open.unwrap()).unwrap());

        cli.input_with_traffic_class(19, p_open.ip, p_open.ecn, &ack_buf[..p_open.len]).unwrap();
        cli.write(cid, &[0x43; 800]).unwrap();
        let p_peer = cli
            .poll_transmit(20, &mut b, 8)
            .unwrap()
            .packet
            .expect("peer MUST transmit immediately once window reopens");
        assert!(wire::parse(p_peer.ip, &b[..p_peer.len]).unwrap().payload.len() >= 800);
    }

    // Subcase B (Model #5 proof witness): raising `set_receive_buffer` during reserved zero-window
    // ACK + discard ALSO MUST NOT re-latch `ack_nomem = true`.
    {
        let (mut cli, mut srv, cid, sid) = make_pair();
        let mut b = [0u8; 2048];
        cli.write(cid, &[0x51; 1100]).unwrap();
        let p_init = cli.poll_transmit(10, &mut b, 8).unwrap().packet.unwrap();
        srv.input_with_traffic_class(11, p_init.ip, p_init.ecn, &b[..p_init.len]).unwrap();
        let (_, att0) = srv.poll_reserved_transmit_for(12, sid, &mut b, 8).unwrap();
        assert!(srv.accept_transmit(12, att0.unwrap()).unwrap());

        srv.config.max_buffer_bytes = srv.buffer_bytes();
        cli.write(cid, &[0x52; 300]).unwrap();
        let p_drop = cli.poll_transmit(14, &mut b, 8).unwrap().packet.unwrap();
        srv.input_with_traffic_class(15, p_drop.ip, p_drop.ecn, &b[..p_drop.len]).unwrap();

        let mut ack_buf = [0u8; 2048];
        let (poll_zw, att_zw) = srv.poll_reserved_transmit_for(16, sid, &mut ack_buf, 8).unwrap();
        assert_eq!(
            wire::parse(poll_zw.packet.unwrap().ip, &ack_buf[..poll_zw.packet.unwrap().len])
                .unwrap()
                .header
                .window,
            0
        );
        srv.config.max_buffer_bytes = usize::MAX;
        srv.slots[sid.index()]
            .as_mut()
            .unwrap()
            .connection
            .set_receive_buffer(4096);
        assert!(
            srv.discard_unsubmitted(17, att_zw.unwrap(), None, crate::DropReason::NeighQueueFull)
                .unwrap()
        );
        assert!(
            !srv.slots[sid.index()].as_ref().unwrap().connection.ack_nomem,
            "raising receive_buffer during reserved zero-window ACK + discard MUST NOT re-latch ack_nomem"
        );
    }
}

#[test]
fn compressed_time_wait_record_preserves_accecn_ace_on_retransmitted_fin() {
    // Regression [Astra R7 P2 #18]: releasing a full AccECN connection in `TimeWait` into a
    // compressed `time_wait::Record` (`time_wait_connections() == 1`) MUST preserve receiver
    // `ACE` (`r_cep & 7`) on retransmitted peer `FIN` ACKs (e.g., `ACE == 5` or `6`, NOT `0`),
    // while non-AccECN compressed TIME-WAIT records continue emitting `ACE == 0`!
    use crate::test_support::{addr4, exchange_endpoints};

    for (accecn, inject_ce, expected_ace, seed) in [
        (true, false, 5u8, 118u8),
        (true, true, 6u8, 119u8),
        (false, false, 0u8, 120u8),
    ] {
        let cfg = ConnectionConfig {
            timestamps: false,
            ecn: accecn,
            ecn_initiate: accecn,
            accecn,
            sack: true,
            nagle: false,
            delayed_ack_us: 0,
            ..Default::default()
        };
        let mut cli = crate::Endpoint::new(
            crate::EndpointConfig { max_connections: 4, max_listeners: 2, connection: cfg.clone(), ..Default::default() },
            [seed; 32],
            0,
            |_| true,
        )
        .unwrap();
        let mut srv = crate::Endpoint::new(
            crate::EndpointConfig { max_connections: 4, max_listeners: 2, connection: cfg, ..Default::default() },
            [seed.wrapping_add(1); 32],
            0,
            |_| true,
        )
        .unwrap();
        let (local, remote) = (addr4(1, 41_100 + u16::from(seed)), addr4(2, 8080));
        let listener = srv.listen(remote, 4).unwrap();
        let cid = cli.connect(0, local, remote).unwrap();
        exchange_endpoints(&mut cli, &mut srv, 1);
        let sid = srv.accept(listener).unwrap();

        let mut b = [0u8; 2048];
        if inject_ce {
            // Deliver one CE-marked data segment from server to client so client's r_cep advances 5 -> 6!
            srv.write(sid, &[0xCE; 100]).unwrap();
            let p_ce = srv.poll_transmit(5, &mut b, 8).unwrap().packet.unwrap();
            cli.input_with_traffic_class(6, p_ce.ip, 3, &b[..p_ce.len]).unwrap();
            let p_ack = cli.poll_transmit(7, &mut b, 8).unwrap().packet.unwrap();
            assert_eq!(wire::parse(p_ack.ip, &b[..p_ack.len]).unwrap().header.ace(), 6);
            srv.input_with_traffic_class(8, p_ack.ip, p_ack.ecn, &b[..p_ack.len]).unwrap();
        }

        // Orderly close: client sends FIN -> server ACKs -> server sends FIN -> client enters TimeWait!
        cli.shutdown(cid).unwrap();
        let p_cfin = cli.poll_transmit(10, &mut b, 8).unwrap().packet.unwrap();
        srv.input_with_traffic_class(11, p_cfin.ip, p_cfin.ecn, &b[..p_cfin.len]).unwrap();
        let p_sack = srv.poll_transmit(12, &mut b, 8).unwrap().packet.unwrap();
        cli.input_with_traffic_class(13, p_sack.ip, p_sack.ecn, &b[..p_sack.len]).unwrap();
        assert_eq!(cli.state(cid), Ok(crate::State::FinWait2));

        srv.shutdown(sid).unwrap();
        let mut fin_buf = [0u8; 2048];
        let p_sfin = srv.poll_transmit(14, &mut fin_buf, 8).unwrap().packet.unwrap();
        cli.input_with_traffic_class(15, p_sfin.ip, p_sfin.ecn, &fin_buf[..p_sfin.len]).unwrap();
        assert_eq!(cli.state(cid), Ok(crate::State::TimeWait));

        // Emit final TimeWait ACK, then release the full connection into compressed TIME-WAIT!
        let p_tw_ack = cli.poll_transmit(16, &mut b, 8).unwrap().packet.unwrap();
        assert_eq!(
            wire::parse(p_tw_ack.ip, &b[..p_tw_ack.len]).unwrap().header.ace(),
            expected_ace
        );
        cli.release(cid).unwrap();
        assert_eq!(
            cli.time_wait_connections(),
            1,
            "releasing TimeWait connection after final ACK MUST compress into time_wait::Record"
        );
        assert!(
            cli.slots[cid.index()].is_none(),
            "full connection slot must be released once compressed into TIME-WAIT"
        );

        // Send retransmitted peer FIN to the compressed TIME-WAIT record!
        cli.input_with_traffic_class(20, p_sfin.ip, p_sfin.ecn, &fin_buf[..p_sfin.len]).unwrap();
        let p_re_ack = cli
            .poll_transmit(21, &mut b, 8)
            .unwrap()
            .packet
            .expect("compressed TIME-WAIT record must reply to retransmitted FIN");
        let re_seg = wire::parse(p_re_ack.ip, &b[..p_re_ack.len]).unwrap();
        assert_eq!(
            re_seg.header.ace(),
            expected_ace,
            "accecn={accecn} inject_ce={inject_ce}: compressed TIME-WAIT reply ACK MUST carry ACE=={expected_ace} (NOT 0)"
        );
    }
}

#[test]
fn set_receive_buffer_same_capacity_preserves_ack_nomem_under_global_pressure() {
    // Regression [Round-8 P2 #3]: calling `set_receive_buffer(same_capacity)` while global
    // `max_buffer_bytes` memory exhaustion is ongoing MUST NOT clear `ack_nomem`, whereas
    // raising capacity above an exceeded per-socket limit with global pressure off DOES clear it.
    use crate::test_support::{addr4, exchange_endpoints};

    let cfg = ConnectionConfig {
        mss: 1000,
        timestamps: false,
        sack: true,
        nagle: false,
        delayed_ack_us: 0,
        adaptive_ack: false,
        receive_capacity: 4096,
        receive_capacity_min: 1024,
        receive_capacity_max: 16384,
        send_capacity: 65536,
        ..Default::default()
    };
    let mut cli = crate::Endpoint::new(
        crate::EndpointConfig { max_connections: 4, max_listeners: 2, connection: cfg.clone(), ..Default::default() },
        [131u8; 32],
        0,
        |_| true,
    )
    .unwrap();
    let mut srv = crate::Endpoint::new(
        crate::EndpointConfig { max_connections: 4, max_listeners: 2, connection: cfg, ..Default::default() },
        [132u8; 32],
        0,
        |_| true,
    )
    .unwrap();
    let (local, remote) = (addr4(1, 43_100), addr4(2, 8080));
    let l = srv.listen(remote, 4).unwrap();
    let cid = cli.connect(0, local, remote).unwrap();
    exchange_endpoints(&mut cli, &mut srv, 1);
    let sid = srv.accept(l).unwrap();

    // Deliver 1000B in-order, then clamp global `max_buffer_bytes` so the next segment drops with
    // ProtoMem while socket queue is still within its own per-socket limit (`ack_nomem = true`).
    let mut b = [0u8; 2048];
    cli.write(cid, &[0x61; 1000]).unwrap();
    let p0 = cli.poll_transmit(10, &mut b, 8).unwrap().packet.unwrap();
    srv.input_with_traffic_class(11, p0.ip, p0.ecn, &b[..p0.len]).unwrap();
    let _ = srv.poll_transmit(12, &mut b, 8).unwrap();

    srv.config.max_buffer_bytes = srv.buffer_bytes();
    cli.write(cid, &[0x62; 500]).unwrap();
    let p1 = cli.poll_transmit(14, &mut b, 8).unwrap().packet.unwrap();
    srv.input_with_traffic_class(15, p1.ip, p1.ecn, &b[..p1.len]).unwrap();
    let conn = &mut srv.slots[sid.index()].as_mut().unwrap().connection;
    assert!(conn.ack_nomem, "global ProtoMem drop must latch ack_nomem");
    assert!(conn.receive_queue_within_limit(), "per-socket queue is still within limit");

    // Calling `set_receive_buffer(same_capacity)` MUST preserve `ack_nomem = true`!
    let cur_cap = conn.receive_capacity;
    conn.set_receive_buffer(cur_cap);
    assert!(
        conn.ack_nomem,
        "set_receive_buffer(same_capacity) under global exhaustion MUST NOT clear ack_nomem"
    );

    // Subcase B: per-socket limit exceeded with global pressure off -> raising capacity DOES clear it!
    srv.config.max_buffer_bytes = usize::MAX;
    srv.slots[sid.index()].as_mut().unwrap().connection.memory_pressure = false;
    srv.slots[sid.index()].as_mut().unwrap().connection.set_receive_buffer(16384);
    cli.write(cid, &[0x63; 5000]).unwrap();
    for step in 0..8u64 {
        let Some(p) = cli.poll_transmit(20 + step, &mut b, 8).unwrap().packet else { break };
        srv.input_with_traffic_class(21 + step, p.ip, p.ecn, &b[..p.len]).unwrap();
    }
    let conn = &mut srv.slots[sid.index()].as_mut().unwrap().connection;
    conn.memory_pressure = false;
    conn.set_receive_buffer(1024);
    assert!(!conn.receive_queue_within_limit(), "5000B+ queued must exceed 1024B/SOCK_MIN_RCVBUF limit");
    conn.ack_nomem = true;
    conn.set_receive_buffer(16384);
    assert!(conn.receive_queue_within_limit());
    assert!(
        !conn.ack_nomem,
        "raising receive_buffer above exceeded per-socket limit without global pressure MUST clear ack_nomem"
    );
}

#[test]
fn consecutive_rto_during_frto_step2_does_not_cancel_second_rto_head_on_first_dsack() {
    // Regression [Round-8 P1 #5]: when a 2nd RTO fires during active F-RTO Step 2, installing a
    // fresh `CongestionUndo` resets `has_episode_retrans = false` so 1st RTO's late D-SACK cannot
    // cancel the 2nd RTO's pending head retransmit.
    let cfg = ConnectionConfig {
        mss: 1000,
        timestamps: false,
        sack: true,
        rack: false,
        frto: true,
        dsack_undo: true,
        tlp: false,
        nagle: false,
        delayed_ack_us: 0,
        adaptive_ack: false,
        initial_window: InitialWindow::Iw10,
        ..Default::default()
    };
    let (mut a, _) = pair(cfg, 100);
    let base = a.snd_una;
    a.write(&[0x71; 6000]).unwrap();
    for step in 0..6u64 {
        let _ = packet(&mut a, 200 + step);
    }
    // 1st RTO -> F-RTO Step 1 -> commit RTO head Seg 0 `[0, 1000)`.
    let rto1 = a.next_deadline().expect("1st RTO");
    a.timeout(rto1).unwrap();
    let rto1_pkt = packet(&mut a, rto1);
    assert_eq!(wire::parse(a.ip, &rto1_pkt).unwrap().header.sequence, base.0);
    // Feed ACK advancing `snd_una` to `base+1000` -> enters F-RTO Step 2!
    a.write(&[0x72; 2000]).unwrap();
    ack_a(&mut a, rto1 + 5, base.wrapping_add(1000), 65_535);
    assert!(a.cold.frto_in_step2(), "must enter F-RTO Step 2");
    // Send 1 F-RTO Step 2 probe so F-RTO stays active in Step 2.
    let _ = packet(&mut a, rto1 + 6);
    assert!(a.cold.frto_active(), "must remain in F-RTO Step 2");

    // 2nd RTO fires while F-RTO Step 2 is STILL active (head is now `base+1000`)!
    let rto2 = a.rto_deadline.expect("2nd RTO");
    a.timeout(rto2).unwrap();
    if !a.retx_pending {
        let rto2b = a.rto_deadline.expect("2nd RTO after head_sent adjust");
        a.timeout(rto2b).unwrap();
    }
    let rto2 = a.now;
    assert!(a.retx_pending, "2nd RTO must schedule head repair at base+1000");
    assert!(
        !a.cold.congestion_undo.as_ref().unwrap().has_episode_retrans,
        "2nd RTO during active F-RTO MUST install fresh undo episode with has_episode_retrans=false"
    );

    // 1st RTO's D-SACK `(base, base+1000)` arrives BEFORE 2nd RTO commits Seg 1!
    let peer_ip = IpMetadata { source: a.tuple.remote.ip(), destination: a.tuple.local.ip() };
    let mut buf = [0u8; 128];
    let n = wire::encode(
        peer_ip,
        Header {
            source_port: a.tuple.remote.port(),
            destination_port: a.tuple.local.port(),
            sequence: a.receive.next().0,
            acknowledgment: base.wrapping_add(1000).0,
            flags: ACK,
            ae: false,
            window: 65_535,
            urgent_pointer: 0,
        },
        &[
            1, 1, 5, 10,
            (base.0 >> 24) as u8, (base.0 >> 16) as u8, (base.0 >> 8) as u8, base.0 as u8,
            (base.wrapping_add(1000).0 >> 24) as u8, (base.wrapping_add(1000).0 >> 16) as u8,
            (base.wrapping_add(1000).0 >> 8) as u8, base.wrapping_add(1000).0 as u8,
        ],
        &[],
        &mut buf,
    )
    .unwrap();
    let parsed = wire::parse(peer_ip, &buf[..n]).unwrap();
    a.input(rto2 + 1, &parsed).unwrap();
    assert!(
        a.retx_pending,
        "P1 #5: 1st RTO D-SACK MUST NOT cancel 2nd RTO pending head repair at base+1000"
    );
    let rto2_pkt = packet(&mut a, rto2 + 2);
    assert_eq!(
        wire::parse(a.ip, &rto2_pkt).unwrap().header.sequence,
        base.wrapping_add(1000).0,
        "2nd RTO head Seg 1 must still be transmitted immediately"
    );
}

//= https://www.rfc-editor.org/rfc/rfc3708#section-3
//= type=test
//= reason=Verifies a D-SACK covering any never-retransmitted byte (even when spanning a multi-retransmitted segment) is classified as network duplication under Rule (A.4) and permanently disables undo.
//# (A.4) If the segment was not retransmitted the incoming DSACK
//# indicates that the network duplicated the segment in
//# question.
#[test]
fn mixed_spanning_dsack_with_multi_retx_and_never_retx_disables_undo() {
    // Regression [Round-8 P2 #6]: a single D-SACK spanning BOTH a multi-retransmitted segment
    // (`count >= 2`) AND an adjacent never-retransmitted segment (`count == 0`) MUST classify as
    // `NeverRetransmitted` (RFC 3708 Rule A.4) and permanently disable D-SACK undo!
    let cfg = ConnectionConfig {
        mss: 1000,
        timestamps: false,
        sack: true,
        rack: false,
        frto: false,
        dsack_undo: true,
        tlp: false,
        nagle: false,
        delayed_ack_us: 0,
        adaptive_ack: false,
        initial_window: InitialWindow::Iw10,
        ..Default::default()
    };
    let (mut a, _) = pair(cfg, 100);
    let base = a.snd_una;
    a.write(&[0x81; 3000]).unwrap();
    for step in 0..3u64 {
        let _ = packet(&mut a, 200 + step);
    }
    // 1st RTO retransmits Seg 0 `[0, 1000)`.
    let rto1 = a.next_deadline().unwrap();
    a.timeout(rto1).unwrap();
    let _ = packet(&mut a, rto1);
    // 2nd RTO retransmits Seg 0 `[0, 1000)` a SECOND time (`count == 2`), while Seg 1 `[1000, 2000)`
    // was NEVER retransmitted (`count == 0`).
    let rto2 = a.next_deadline().unwrap();
    a.timeout(rto2).unwrap();
    let _ = packet(&mut a, rto2);
    assert!(!a.cold.dsack_undo_disabled);

    // Deliver cumulative ACK 2000 with spanning D-SACK `[base, base+2000)` covering BOTH Seg 0
    // (retransmitted 2x) AND Seg 1 (never retransmitted)!
    let peer_ip = IpMetadata { source: a.tuple.remote.ip(), destination: a.tuple.local.ip() };
    let mut buf = [0u8; 128];
    let left = base.0;
    let right = base.wrapping_add(2000).0;
    let n = wire::encode(
        peer_ip,
        Header {
            source_port: a.tuple.remote.port(),
            destination_port: a.tuple.local.port(),
            sequence: a.receive.next().0,
            acknowledgment: right,
            flags: ACK,
            ae: false,
            window: 65_535,
            urgent_pointer: 0,
        },
        &[
            1, 1, 5, 10,
            (left >> 24) as u8, (left >> 16) as u8, (left >> 8) as u8, left as u8,
            (right >> 24) as u8, (right >> 16) as u8, (right >> 8) as u8, right as u8,
        ],
        &[],
        &mut buf,
    )
    .unwrap();
    let parsed = wire::parse(peer_ip, &buf[..n]).unwrap();
    a.input(rto2 + 5, &parsed).unwrap();
    assert!(
        a.cold.dsack_undo_disabled,
        "P2 #6: spanning D-SACK covering multi-retransmitted + never-retransmitted bytes MUST trigger RFC 3708 Rule A.4"
    );
}

#[test]
fn cubic_lower_mss_during_rto_recovery_rescales_undo_snapshot() {
    // Regression [Round-8 P2 #7]: lowering MSS via `lower_mss()` during active CUBIC recovery
    // MUST rescale the saved `CongestionUndo` snapshot (`prior_cwnd`, `prior_ssthresh`,
    // `pipe_prev`, and saved `Cubic::w_max`) so a subsequent spurious RTO undo restores at the
    // lowered MSS scale rather than the stale pre-decrease 2x scale.
    let cfg = ConnectionConfig {
        mss: 1000,
        timestamps: false,
        sack: true,
        rack: false,
        frto: false,
        dsack_undo: true,
        tlp: false,
        nagle: false,
        delayed_ack_us: 0,
        adaptive_ack: false,
        congestion_algorithm: crate::CongestionAlgorithm::Cubic,
        initial_window: InitialWindow::Iw10,
        ..Default::default()
    };
    let (mut a, _) = pair(cfg, 100);
    // Put CUBIC into congestion avoidance with finite `ssthresh = 7000`, `W_max = 10000`.
    let base = a.snd_una;
    let pre_end = Seq(base.0.wrapping_sub(1));
    let _ = a.congestion.on_ecn(pre_end, 10_000, pre_end);
    a.congestion.prepare_ack(100_000, Some(50_000), base, 0);
    let _ = a.congestion.on_ack_with_ecn(base, 1000, 0, false, None);
    let pre_ss = a.congestion.ssthresh();
    let pre_wmax = a.congestion.cubic_w_max().expect("CUBIC active");
    assert_eq!((pre_ss, pre_wmax), (7000, 10_000));

    // Write & send 4 segments (4000B < pre_ss=7000 -> pipe_prev = 7000), trigger RTO!
    a.write(&[0x91; 4000]).unwrap();
    for step in 0..4u64 {
        let _ = packet(&mut a, 200 + step);
    }
    let rto = a.next_deadline().unwrap();
    a.timeout(rto).unwrap();
    let _ = packet(&mut a, rto);

    // Lower MSS 1000 -> 500 WHILE recovery & undo snapshot are live!
    a.lower_mss(500).unwrap();
    assert_eq!(a.mss, 500);
    let undo = a.cold.congestion_undo.as_ref().expect("live undo snapshot");
    assert_eq!(undo.prior_ssthresh, 3500, "saved prior_ssthresh must scale 7000 -> 3500");
    assert_eq!(undo.pipe_prev, 3500, "saved pipe_prev must scale 7000 -> 3500");
    assert_eq!(
        undo.cubic.as_ref().map(|c| c.w_max()),
        Some(5000),
        "saved CUBIC W_max must scale 10000 -> 5000"
    );

    // Advance `snd_una` past Seg 0 first (avoiding RFC 3708 Rule A.1 on empty scoreboard when
    // `d_left == pre_ack_snd_una`), then trigger spurious D-SACK undo for Seg 0 `[base, base+1000)`
    // with full ACK of 4000B!
    ack_a(&mut a, rto + 2, base.wrapping_add(1000), 65_535);
    assert_ne!(
        a.congestion.ssthresh(),
        3500,
        "pre-undo ssthresh after RTO + lower_mss must differ from 3500 so undo restoration is proved"
    );
    let peer_ip = IpMetadata { source: a.tuple.remote.ip(), destination: a.tuple.local.ip() };
    let left = base.0;
    let right = base.wrapping_add(1000).0;
    let ack = base.wrapping_add(4000).0;
    let mut buf = [0u8; 128];
    let n = wire::encode(
        peer_ip,
        Header {
            source_port: a.tuple.remote.port(),
            destination_port: a.tuple.local.port(),
            sequence: a.receive.next().0,
            acknowledgment: ack,
            flags: ACK,
            ae: false,
            window: 65_535,
            urgent_pointer: 0,
        },
        &[
            1, 1, 5, 10,
            (left >> 24) as u8, (left >> 16) as u8, (left >> 8) as u8, left as u8,
            (right >> 24) as u8, (right >> 16) as u8, (right >> 8) as u8, right as u8,
        ],
        &[],
        &mut buf,
    )
    .unwrap();
    let parsed = wire::parse(peer_ip, &buf[..n]).unwrap();
    a.input(rto + 5, &parsed).unwrap();
    assert_eq!(
        a.congestion.ssthresh(),
        3500,
        "P2 #7: post-undo ssthresh MUST match lowered MSS scale (3500, NOT stale 7000)"
    );
    assert_eq!(
        a.congestion.cubic_w_max(),
        Some(5000),
        "P2 #7: post-undo CUBIC W_max MUST match lowered MSS scale (5000, NOT stale 10000)"
    );
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.5.2
//= type=test
//# 3. If the connection is in a synchronized state (ESTABLISHED, FIN-WAIT-1,
//# FIN-WAIT-2, CLOSE-WAIT, CLOSING, LAST-ACK, TIME-WAIT), any unacceptable
//# segment (out-of-window sequence number or unacceptable acknowledgment
//# number) must be responded to with an empty acknowledgment segment
//# (without any user data) containing the current send sequence number and
//# an acknowledgment indicating the next sequence number expected to be
//# received, and the connection remains in the same state.
fn synchronized_unacceptable_segments_emit_empty_ack_without_user_data_or_retransmit() {
    // Exercise every synchronized state with pending sender work (unsent user data, urgent data,
    // pending FIN, and/or RTO retransmission) across normal and wrapping ISNs for both
    // out-of-window sequence numbers and unacceptable (future and ghost/too-old) ACKs.
    for iss in [100u32, u32::MAX - 4] {
        for (st, work) in [
            (State::Established, "unsent"),
            (State::Established, "retx"),
            (State::FinWait1, "retx"),
            (State::FinWait2, "idle"),
            (State::CloseWait, "unsent"),
            (State::CloseWait, "retx"),
            (State::Closing, "retx"),
            (State::LastAck, "retx"),
            (State::TimeWait, "idle"),
        ] {
            for kind in ["oob_seq", "future_ack", "old_ack"] {
                let mut cfg = config(64, 8);
                cfg.nagle = false;
                let (mut a, _) = pair(cfg, iss);
                let mut now = 40u64;
                match st {
                    State::Established => {
                        if work == "unsent" {
                            a.write_urgent(b"pending!").unwrap();
                        } else {
                            send_w(&mut a, now, b"inflight");
                            now = fire_rto(&mut a);
                            assert!(a.retx_pending);
                        }
                    }
                    State::FinWait1 => {
                        a.write(b"bye!").unwrap();
                        a.shutdown().unwrap();
                        let _ = tx(&mut a, now);
                        assert_eq!(a.state(), State::FinWait1);
                        now = fire_rto(&mut a);
                        assert!(a.retx_pending);
                    }
                    State::FinWait2 => {
                        a.shutdown().unwrap();
                        let fin = tx(&mut a, now);
                        assert_eq!(a.state(), State::FinWait1);
                        assert!(fin.flags() & FIN != 0);
                        let high = a.snd_nxt;
                        ack_a(&mut a, now + 1, high, 64);
                        assert_eq!(a.state(), State::FinWait2);
                        now += 2;
                    }
                    State::CloseWait => {
                        let (nx, una) = (a.receive.next(), a.snd_una);
                        inject(&mut a, now, nx, una, ACK | FIN, 64, b"");
                        let _ = tx(&mut a, now);
                        assert_eq!(a.state(), State::CloseWait);
                        now += 1;
                        if work == "unsent" {
                            a.write_urgent(b"cw_data!").unwrap();
                        } else {
                            send_w(&mut a, now, b"cw_inflt");
                            now = fire_rto(&mut a);
                            assert!(a.retx_pending);
                        }
                    }
                    State::Closing => {
                        a.write(b"sim!").unwrap();
                        a.shutdown().unwrap();
                        let _ = tx(&mut a, now);
                        assert_eq!(a.state(), State::FinWait1);
                        let (nx, una) = (a.receive.next(), a.snd_una);
                        inject(&mut a, now + 1, nx, una, ACK | FIN, 64, b"");
                        let _ = tx(&mut a, now + 1);
                        assert_eq!(a.state(), State::Closing);
                        now = fire_rto(&mut a);
                        assert!(a.retx_pending);
                    }
                    State::LastAck => {
                        let (nx, una) = (a.receive.next(), a.snd_una);
                        inject(&mut a, now, nx, una, ACK | FIN, 64, b"");
                        let _ = tx(&mut a, now);
                        assert_eq!(a.state(), State::CloseWait);
                        a.write(b"last").unwrap();
                        a.shutdown().unwrap();
                        let _ = tx(&mut a, now + 1);
                        assert_eq!(a.state(), State::LastAck);
                        now = fire_rto(&mut a);
                        assert!(a.retx_pending);
                    }
                    State::TimeWait => {
                        a.shutdown().unwrap();
                        let _ = tx(&mut a, now);
                        let (nx, high) = (a.receive.next(), a.snd_nxt);
                        inject(&mut a, now + 1, nx, high, ACK | FIN, 64, b"");
                        let _ = tx(&mut a, now + 1);
                        assert_eq!(a.state(), State::TimeWait);
                        now += 2;
                    }
                    _ => unreachable!(),
                }
                assert_eq!(a.state(), st);
                let (nx, una, high) = (a.receive.next(), a.snd_una, a.snd_nxt);
                let (seq, ak) = match kind {
                    "oob_seq" => (s_add(nx, 64), una),
                    "future_ack" => (nx, s_add(high, 1)),
                    "old_ack" => (nx, Seq(iss)),
                    _ => unreachable!(),
                };
                let pre_ch_sent = a.challenge_ack_sent;
                let pre_retx = a.retx_pending;
                let pre_send_len = a.send.len();
                inject(&mut a, now, seq, ak, ACK | FIN | URG, 64, b"bad");
                assert_eq!(
                    (a.state(), a.receive.next(), a.snd_una, a.snd_nxt, a.send.len()),
                    (st, nx, una, high, pre_send_len),
                    "state={st:?} work={work} kind={kind} must keep state and TCB pointers unchanged"
                );
                // Failed encode must remain transactional.
                small_tx(&mut a, now + 1, 19);
                assert_eq!(a.challenge_ack_sent, pre_ch_sent);
                // First output MUST be an empty <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK> without data/FIN/URG.
                let reply = tx(&mut a, now + 2);
                assert_eq!(
                    (reply.flags(), reply.seq(), reply.ack(), reply.h.urgent_pointer, reply.p.is_empty()),
                    (ACK, high.0, nx.0, 0, true),
                    "state={st:?} work={work} kind={kind} must emit empty ACK at SND.NXT/RCV.NXT"
                );
                assert_eq!(a.state(), st);
                assert_eq!(
                    a.challenge_ack_sent,
                    pre_ch_sent + u32::from(kind != "oob_seq"),
                    "only RFC 5961 unacceptable-ACK challenge consumes challenge_ack_sent"
                );
                assert_eq!(a.retx_pending, pre_retx);
                // Preserved sender work MUST follow on the subsequent poll without being lost.
                if work == "unsent" {
                    let data = tx(&mut a, now + 3);
                    assert_eq!((data.seq(), data.p.len()), (high.0, 8));
                    assert!(data.flags() & URG != 0);
                } else if work == "retx" {
                    let retx = tx(&mut a, now + 3);
                    assert_eq!(retx.seq(), una.0);
                    assert!(!retx.p.is_empty());
                } else {
                    no_tx(&mut a, now + 3);
                }
            }
        }
    }
    // Duplicate out-of-window data with SACK enabled and queued unsent data must emit an empty
    // D-SACK ACK first, then transmit the queued unsent data on the following poll.
    let (mut a, mut b) = pair(sack_config(128), 100);
    a.write(b"duplicate").unwrap();
    let d = del_p(&mut a, &mut b, 40);
    let _ = tx(&mut b, 41);
    b.write(b"queued_user_payload").unwrap();
    in_pkt(&mut b, 42, &d);
    let dsack_ack = tx(&mut b, 43);
    assert_eq!(
        (dsack_ack.flags(), dsack_ack.p.is_empty(), dsack_ack.o.sack_blocks[0]),
        (ACK, true, Some((d.seq(), d.seq().wrapping_add(d.len() as u32))))
    );
    let user = tx(&mut b, 44);
    assert_eq!(&user.p[..], b"queued_user_payload");
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.1
//= type=test
//# Eff.snd.MSS = min(SendMSS+20, MMS_S) - TCPhdrsize - IPoptionsize
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.1
//= type=test
//# * IPoptionsize is the size of any IPv4 options or IPv6 extension headers
//# associated with a TCP connection. Note that some options or extension headers
//# might not be included on all packets, but that for each segment sent, the
//# sender should adjust the data length accordingly, within the Eff.snd.MSS.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.1
//= type=test
//# By ignoring both IP and TCP Options when calculating the value for the MSS
//# Option, if there are any IP or TCP Options to be sent in a packet, then the
//# sender must decrease the size of the TCP data accordingly.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.1
//= type=test
//# When TCP is used in a situation where either the IP or TCP headers are not
//# fixed, the sender must reduce the amount of TCP data in any given packet by
//# the number of octets used by the IP and TCP options.
fn raw_non_pmtud_ip_options_and_ext_headers_reduce_effective_send_mss() {
    // 1) Active raw IPv4 connection (pmtud = None, managed_path = None) with 12-byte IPv4 options
    //    configured before handshake, when peer SendMSS < send_ip_payload_limit - 20 (explicit 536
    //    and omitted -> default 536), both with and without Timestamps + per-segment SACK options.
    for timestamps in [false, true] {
        for peer_offer in [Some(536u16), None] {
            let ts_len = if timestamps { 12usize } else { 0 };
            let cfg = ConnectionConfig {
                mss: 1460,
                send_ip_payload_limit: 1440,
                receive_ip_payload_limit: 1480,
                timestamps,
                sack: true,
                nagle: false,
                ..config(65_536, 1460)
            };
            let mut a = Connection::active(tuple(), cfg, 100, 0).unwrap();
            a.set_ip_header_len(32); // 20B fixed IPv4 + 12B IPv4 options (IPoptionsize = 12)
            let syn = tx(&mut a, 1);
            // Advertised MSS option MUST ignore IP and TCP options.
            assert_eq!(syn.o.mss, Some(1460));
            // Complete handshake with peer SYN-ACK carrying peer_offer (or default 536).
            let mut raw_opts = [0u8; 40];
            let sa_opts = wire::Options {
                mss: peer_offer,
                timestamps: timestamps.then_some((10, 0)),
                sack_permitted: true,
                ..wire::Options::default()
            };
            let olen = wire::write_options(&sa_opts, &mut raw_opts);
            raw_in(
                &mut a,
                10,
                hdr_b(900, 101, SYN | ACK, 65_535),
                &raw_opts[..olen],
                b"",
            );
            let _ = tx(&mut a, 10);
            let expected_mss = 536 - ts_len - 12;
            assert_eq!(a.mss, expected_mss, "learn_syn must subtract IPoptionsize=12 and TS={ts_len}");
            a.write(&vec![0xAB; 2048]).unwrap();
            let seg = tx(&mut a, 20);
            assert_eq!(seg.p.len(), expected_mss);
            // Total IPv4 datagram: 32 (IP+opts) + 20 (TCP) + ts_len + data == 576 (SendMSS + 40).
            assert_eq!(32 + 20 + seg.raw_opts.len() + seg.p.len(), 576);
            // Per-segment SACK block (12B) further reduces TCP data so IP datagram stays <= 576.
            let nx = a.receive.next();
            let una = a.snd_una;
            if timestamps {
                timestamp_input(&mut a, 25, s_add(nx, 10), una, ACK, Some((25, 0)), b"ooo!!");
            } else {
                inject(&mut a, 25, s_add(nx, 10), una, ACK, 65_535, b"ooo!!");
            }
            let seg_sack = tx(&mut a, 26);
            assert_eq!(seg_sack.p.len(), expected_mss - 12);
            assert_eq!(32 + 20 + seg_sack.raw_opts.len() + seg_sack.p.len(), 576);
        }
    }

    // 2) Passive raw IPv4 connection where IPv4 options arrive/change via set_ip_header_len
    //    after handshake (save_ipv4_options / SHLD-24) and via lower_mss.
    for timestamps in [false, true] {
        let ts_len = if timestamps { 12usize } else { 0 };
        let cfg_a = ConnectionConfig {
            mss: 536,
            receive_ip_payload_limit: 556,
            send_ip_payload_limit: 556,
            timestamps,
            nagle: false,
            ..config(65_536, 536)
        };
        let cfg_b = ConnectionConfig {
            mss: 1460,
            receive_ip_payload_limit: 1480,
            send_ip_payload_limit: 1440,
            timestamps,
            nagle: false,
            ..config(65_536, 1460)
        };
        let (_, mut b) = pair_cfg(cfg_a, cfg_b, 100, 0, 10);
        assert_eq!(b.mss, 536 - ts_len);
        // Apply 12-byte IPv4 options via set_ip_header_len -> refresh_path_mss_with.
        b.set_ip_header_len(32);
        assert_eq!(b.mss, 536 - ts_len - 12);
        b.write(&vec![0xCD; 1200]).unwrap();
        let seg1 = tx(&mut b, 20);
        assert_eq!(seg1.p.len(), 536 - ts_len - 12);
        assert_eq!(32 + 20 + seg1.raw_opts.len() + seg1.p.len(), 576);
        // Growing IPv4 options to 20 bytes while data is in flight reduces MSS and schedules repair.
        b.set_ip_header_len(40);
        assert_eq!(b.mss, 536 - ts_len - 20);
        assert!(b.retx_pending);
        let seg2 = tx(&mut b, 21);
        assert_eq!(seg2.p.len(), 536 - ts_len - 20);
        assert_eq!(40 + 20 + seg2.raw_opts.len() + seg2.p.len(), 576);
        // lower_mss accounts for IPoptionsize (20B) + Timestamps.
        assert_eq!(b.lower_mss(537), Err(Error::InvalidArgument));
        b.lower_mss(520).unwrap();
        assert_eq!(b.mss, 520 - ts_len - 20);
        // Removing IPv4 options restores Eff.snd.MSS without spurious retransmission.
        b.retx_pending = false;
        b.set_ip_header_len(20);
        assert_eq!(b.mss, 520 - ts_len);
        assert!(!b.retx_pending);
    }

    // 3) Raw IPv6 connection (pmtud = None, managed_path = None) with 24-byte extension headers
    //    (ip_header_len = 64): both peer-SendMSS-bound (600) and MMS_S-bound (1240).
    let v6 = Tuple {
        local: "[2001:db8::1]:1000".parse().unwrap(),
        remote: "[2001:db8::2]:2000".parse().unwrap(),
    };
    for (peer_mss, timestamps) in [(600u16, false), (600, true), (1440, false), (1440, true)] {
        let ts_len = if timestamps { 12usize } else { 0 };
        let cfg_a = ConnectionConfig {
            mss: 1440,
            send_ip_payload_limit: 1240,
            receive_ip_payload_limit: 1460,
            timestamps,
            nagle: false,
            ..config(65_536, 1440)
        };
        let cfg_b = ConnectionConfig {
            mss: peer_mss,
            send_ip_payload_limit: 1460,
            receive_ip_payload_limit: peer_mss + 20,
            timestamps,
            nagle: false,
            ..config(65_536, peer_mss)
        };
        let mut a = Connection::active(v6, cfg_a, 100, 0).unwrap();
        a.set_ip_header_len(64); // 40B fixed IPv6 + 24B extension headers
        let syn_raw = packet(&mut a, 1);
        let syn = wire::parse(ip(v6), &syn_raw).unwrap();
        let mut b = Connection::passive(reverse(v6), cfg_b, 900, 5, &syn).unwrap();
        deliver(&mut b, &mut a, 10);
        let _ = packet(&mut a, 10);
        let expected = (usize::from(peer_mss) - ts_len - 24).min(1240 - 20 - ts_len - 24);
        assert_eq!(a.mss, expected);
        a.write(&vec![0xEF; 2048]).unwrap();
        let raw = packet(&mut a, 20);
        let parsed = wire::parse(ip(v6), &raw).unwrap();
        assert_eq!(parsed.payload.len(), expected);
        assert!(24 + raw.len() <= 1240);
        assert!(24 + raw.len() <= usize::from(peer_mss) + 20);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.3
//= type=test
//# Note that data following the urgent pointer (non-urgent data) cannot be
//# delivered to the user in the same buffer with preceding urgent data unless
//# the boundary is clearly marked for the user.
fn urgent_read_stops_at_urgent_boundary_before_trailing_non_urgent_data() {
    for iss in [100u32, u32::MAX - 2] {
        // 1) Single segment containing both urgent prefix ("abc") and trailing non-urgent suffix ("DEF").
        let (_, mut b) = pair(config(64, 16), iss);
        let (nx, una) = (b.receive.next(), b.snd_una);
        raw_in(
            &mut b,
            40,
            Header {
                source_port: 1000,
                destination_port: 2000,
                sequence: nx.0,
                acknowledgment: una.0,
                flags: ACK | URG | PSH,
                ae: false,
                window: 64,
                urgent_pointer: 3,
            },
            &[],
            b"abcDEF",
        );
        assert_eq!((b.readable_bytes(), b.urgent_remaining()), (6, 3));
        let mut buf = [0u8; 16];
        // peek() and read() MUST both stop at the urgent boundary so urgent & non-urgent never mix.
        assert_eq!(b.peek(&mut buf), Ok(3));
        assert_eq!(&buf[..3], b"abc");
        assert_eq!(b.read(&mut buf), Ok(3));
        assert!(!b.would_wait_after_read(6, 3));
        assert_eq!(&buf[..3], b"abc");
        assert_eq!((b.urgent_remaining(), b.readable_bytes()), (0, 3));
        // Following read returns the trailing non-urgent data cleanly.
        assert_eq!(b.peek(&mut buf), Ok(3));
        assert_eq!(&buf[..3], b"DEF");
        assert_eq!(b.read(&mut buf), Ok(3));
        assert!(b.would_wait_after_read(3, 3));
        assert_eq!(&buf[..3], b"DEF");
        assert_eq!((b.urgent_remaining(), b.readable_bytes()), (0, 0));

        // 2) Separate urgent and non-urgent segments buffered before reading, plus partial urgent read.
        let (mut a, mut b) = pair(config(64, 16), iss);
        a.set_nagle(false);
        assert_eq!(a.write_urgent(b"URG!"), Ok(4));
        deliver(&mut a, &mut b, 50);
        assert_eq!(a.write(b"normal"), Ok(6));
        deliver(&mut a, &mut b, 51);
        assert_eq!((b.readable_bytes(), b.urgent_remaining()), (10, 4));
        assert_eq!(b.read(&mut buf[..2]), Ok(2));
        assert_eq!((&buf[..2], b.urgent_remaining()), (&b"UR"[..], 2));
        assert_eq!(b.read(&mut buf), Ok(2));
        assert_eq!((&buf[..2], b.urgent_remaining(), b.readable_bytes()), (&b"G!"[..], 0, 6));
        assert_eq!(b.read(&mut buf), Ok(6));
        assert_eq!((&buf[..6], b.urgent_remaining(), b.readable_bytes()), (&b"normal"[..], 0, 0));

        // 3) Re-entering urgent mode after leaving it: zero-copy read_frames_stream splits both a
        //    straddling single frame ("XYzz") and separate urgent/non-urgent frames ("123", "456").
        let nx = b.receive.next();
        let una = b.snd_una;
        raw_in(
            &mut b,
            60,
            Header {
                source_port: 1000,
                destination_port: 2000,
                sequence: nx.0,
                acknowledgment: una.0,
                flags: ACK | URG,
                ae: false,
                window: 64,
                urgent_pointer: 2,
            },
            &[],
            b"XYzz",
        );
        assert_eq!(b.peek_frames_bytes(4), 2);
        let mut frames: [Option<crate::RxFrame>; 4] = [None, None, None, None];
        let (fc, bc, _, _) = b.read_frames_stream(&mut frames).unwrap();
        assert_eq!((fc, bc, b.urgent_remaining()), (1, 2, 0));
        assert_eq!(&frames[0].take().unwrap()[..], b"XY");
        let (fc, bc, _, _) = b.read_frames_stream(&mut frames).unwrap();
        assert_eq!((fc, bc, b.urgent_remaining()), (1, 2, 0));
        assert_eq!(&frames[0].take().unwrap()[..], b"zz");

        let nx = b.receive.next();
        raw_in(
            &mut b,
            65,
            Header {
                source_port: 1000,
                destination_port: 2000,
                sequence: nx.0,
                acknowledgment: una.0,
                flags: ACK | URG,
                ae: false,
                window: 64,
                urgent_pointer: 3,
            },
            &[],
            b"123",
        );
        inject(&mut b, 66, s_add(nx, 3), una, ACK, 64, b"456");
        let (fc, bc, _, _) = b.read_frames_stream(&mut frames).unwrap();
        assert_eq!((fc, bc, b.urgent_remaining()), (1, 3, 0));
        assert_eq!(&frames[0].take().unwrap()[..], b"123");
        let (fc, bc, _, _) = b.read_frames_stream(&mut frames).unwrap();
        assert_eq!((fc, bc, b.urgent_remaining()), (1, 3, 0));
        assert_eq!(&frames[0].take().unwrap()[..], b"456");

        // 4) Terminal drain (peek_terminal / read_terminal) preserves the exact urgent boundary.
        let nx = b.receive.next();
        raw_in(
            &mut b,
            70,
            Header {
                source_port: 1000,
                destination_port: 2000,
                sequence: nx.0,
                acknowledgment: una.0,
                flags: ACK | URG | FIN,
                ae: false,
                window: 64,
                urgent_pointer: 2,
            },
            &[],
            b"uvWXYZ",
        );
        b.shutdown().unwrap();
        let _ = tx(&mut b, 71);
        let b_high = b.snd_nxt;
        ack_a(&mut b, 72, b_high, 64);
        assert_eq!(b.state(), State::Closed);
        assert_eq!(b.peek_terminal(&mut buf), Ok(2));
        assert_eq!(&buf[..2], b"uv");
        assert_eq!(b.read_terminal(&mut buf), Ok(2));
        assert_eq!((&buf[..2], b.urgent_remaining()), (&b"uv"[..], 0));
        assert_eq!(b.read_terminal(&mut buf), Ok(4));
        assert_eq!(&buf[..4], b"WXYZ");
        assert_eq!(b.read_terminal(&mut buf), Ok(0));
    }
}

#[test]
fn urgent_boundary_fast_path_frames_timestamps_and_waiting_edge_cases() {
    use crate::{
        CallerTimebase, Endpoint, EndpointConfig, FastPathGraduateRejectReason, Ipv4Options,
        RxPacketTimestamps, RxReadTimestamps, RxTimestamp, StreamRead, StreamReadFrames,
        TimestampClock,
    };

    // 1) Fast-path eligibility (`fast_path_check_core`): an empty RX queue with an ahead-of-stream
    //    urgent pointer (`has_rcv_up == true`) MUST keep rejecting fast-path graduation even after
    //    `slow_path` clears to `false` on a subsequent in-order ACK.
    {
        let cfg = ConnectionConfig {
            timestamps: false,
            sack: true,
            rack: true,
            ecn: false,
            nagle: false,
            delayed_ack_us: 0,
            ..config(4096, 1000)
        };
        let (mut a, mut b) = pair(cfg, 5000);
        // Exchange one RTT so RTT is sampled, leaving both sides idle with empty queues.
        assert_eq!(a.write(b"x"), Ok(1));
        deliver(&mut a, &mut b, 40);
        let mut tmp = [0u8; 8];
        assert_eq!(b.read(&mut tmp), Ok(1));
        deliver(&mut b, &mut a, 50);

        let (nx, una) = (b.receive.next(), b.snd_una);
        raw_in(
            &mut b,
            60,
            Header {
                source_port: 1000,
                destination_port: 2000,
                sequence: nx.0,
                acknowledgment: una.0,
                flags: ACK | URG,
                ae: false,
                window: 4096,
                urgent_pointer: 5,
            },
            &[],
            b"",
        );
        // Send 1 byte from b -> a and receive a's in-order advancing ACK so `leave_slow_path()`
        // clears `b.slow_path = false` while `b.has_rcv_up` is still true on the empty RX queue.
        assert_eq!(b.write(b"y"), Ok(1));
        deliver(&mut b, &mut a, 61);
        assert_eq!(a.read(&mut tmp), Ok(1));
        deliver(&mut a, &mut b, 62);
        assert!(b.has_rcv_up);
        assert!(!b.slow_path, "in-order ACK cleared slow_path while rcv_up is still ahead");
        assert_eq!(b.urgent_remaining(), 5);
        assert!(b.fast_path_check_with_flights(70, 4, 1000, 4096).is_err());
        assert_eq!(
            b.fast_path_diagnose_graduate_reject(70, 4, 1000, 4096, true, false),
            Some(FastPathGraduateRejectReason::SocketOrFeatureIneligible)
        );
        // Once the 5 urgent bytes arrive and are consumed, `has_rcv_up` clears and fast-path
        // graduation succeeds (`None` rejection) — proving `has_rcv_up` was the sole blocker.
        assert_eq!(a.write(b"12345"), Ok(5));
        deliver(&mut a, &mut b, 71);
        assert_eq!(b.read(&mut tmp), Ok(5));
        assert_eq!((&tmp[..5], b.has_rcv_up, b.urgent_remaining()), (&b"12345"[..], false, 0));
        deliver(&mut b, &mut a, 72);
        assert_eq!(
            b.fast_path_diagnose_graduate_reject(73, 4, 1000, 4096, true, false),
            None
        );
    }

    // 2) Multi-frame urgent boundary (`peek_frames_bytes` == `read_frames_with_urgent_limit`):
    //    frame 0 = 2B, frame 1 = 5B, `rem = 4`, `max_frames = 2` -> BOTH peek and read return 2B
    //    (frame 0 only), NOT 4B, before splitting frame 1 on the next call.
    {
        let (_, mut b) = pair(config(1024, 64), 7000);
        let (nx, una) = (b.receive.next(), b.snd_una);
        raw_in(
            &mut b,
            40,
            Header {
                source_port: 1000,
                destination_port: 2000,
                sequence: nx.0,
                acknowledgment: una.0,
                flags: ACK | URG,
                ae: false,
                window: 1024,
                urgent_pointer: 4,
            },
            &[],
            b"ab",
        );
        inject(&mut b, 41, s_add(nx, 2), una, ACK, 1024, b"cdefg");
        assert_eq!((b.readable_bytes(), b.urgent_remaining()), (7, 4));
        assert_eq!(b.peek_frames_bytes(2), 2);
        let mut frames: [Option<crate::RxFrame>; 2] = [None, None];
        let (fc, bc, _, _) = b.read_frames_stream(&mut frames).unwrap();
        assert_eq!((fc, bc, b.urgent_remaining()), (1, 2, 2));
        assert_eq!(&frames[0].take().unwrap()[..], b"ab");

        assert_eq!(b.peek_frames_bytes(2), 2);
        let (fc, bc, _, _) = b.read_frames_stream(&mut frames).unwrap();
        assert_eq!((fc, bc, b.urgent_remaining()), (1, 2, 0));
        assert_eq!(&frames[0].take().unwrap()[..], b"cd");

        assert_eq!(b.peek_frames_bytes(2), 3);
        let (fc, bc, _, _) = b.read_frames_stream(&mut frames).unwrap();
        assert_eq!((fc, bc, b.urgent_remaining()), (1, 3, 0));
        assert_eq!(&frames[0].take().unwrap()[..], b"efg");
    }

    // Helper: establish a client/server Endpoint pair with RX timestamps enabled on server.
    let setup_ep = || {
        let cfg = ConnectionConfig {
            timestamps: false,
            sack: false,
            nagle: false,
            delayed_ack_us: 0,
            ..config(4096, 1000)
        };
        let mut cli = Endpoint::new(
            EndpointConfig { max_connections: 2, connection: cfg.clone(), ..Default::default() },
            [1; 32],
            0,
            |_| true,
        )
        .unwrap();
        let mut srv = Endpoint::new(
            EndpointConfig { max_connections: 2, connection: cfg, ..Default::default() },
            [2; 32],
            0,
            |_| true,
        )
        .unwrap();
        let l = srv.listen(tuple().remote, 1).unwrap();
        let cid = cli.connect(0, tuple().local, tuple().remote).unwrap();
        let mut wire_buf = [0u8; 2048];
        let p = cli.poll_transmit(0, &mut wire_buf, 8).unwrap().packet.unwrap();
        srv.input(1, p.ip, &wire_buf[..p.len]).unwrap();
        let p = srv.poll_transmit(2, &mut wire_buf, 8).unwrap().packet.unwrap();
        cli.input(3, p.ip, &wire_buf[..p.len]).unwrap();
        let p = cli.poll_transmit(4, &mut wire_buf, 8).unwrap().packet.unwrap();
        srv.input(5, p.ip, &wire_buf[..p.len]).unwrap();
        let sid = srv.accept(l).unwrap();
        srv.set_rx_timestamp_capacity(sid, 8).unwrap();
        (cli, srv, cid, sid)
    };
    let sw_ts = |v: u64| RxPacketTimestamps {
        software: Some(RxTimestamp {
            value: v,
            clock: TimestampClock::CallerTicks(CallerTimebase::default()),
        }),
        hardware: None,
    };

    // 2b + 3) Endpoint `read_with_state` AND `read_frames_with_state` RX timestamp capping and
    //         `waiting` flags across urgent/non-urgent boundaries.
    {
        let (mut cli, mut srv, cid, sid) = setup_ep();
        let mut wire_buf = [0u8; 2048];
        let (t1, t2) = (sw_ts(100), sw_ts(200));

        // Deliver 3B urgent (T1) and 4B non-urgent (T2) before reading with `read_with_state`.
        assert_eq!(cli.write_urgent(cid, b"URG"), Ok(3));
        let p1 = cli.poll_transmit(10, &mut wire_buf, 8).unwrap().packet.unwrap();
        let b1 = wire_buf[..p1.len].to_vec();
        assert_eq!(cli.write(cid, b"norm"), Ok(4));
        let p2 = cli.poll_transmit(11, &mut wire_buf, 8).unwrap().packet.unwrap();
        let b2 = wire_buf[..p2.len].to_vec();

        srv.input_with_timestamps(12, p1.ip, 0, Ipv4Options::default(), &b1, t1).unwrap();
        srv.input_with_timestamps(13, p2.ip, 0, Ipv4Options::default(), &b2, t2).unwrap();

        let mut out = [0u8; 16];
        let mut ts = None;
        let r1 = srv.read_with_state(sid, &mut out, Some(&mut ts)).unwrap();
        assert!(
            matches!(r1, StreamRead::Read { available: 7, result: Ok((3, false)), .. }),
            "read_with_state must stop at urgent boundary (3B) with waiting=false"
        );
        assert_eq!(&out[..3], b"URG");
        assert_eq!(
            ts,
            Some(RxReadTimestamps { start: 0, end: 3, timestamps: t1 }),
            "read_with_state timestamps must span ONLY the 3 urgent bytes"
        );

        let r2 = srv.read_with_state(sid, &mut out, Some(&mut ts)).unwrap();
        assert!(
            matches!(r2, StreamRead::Read { available: 4, result: Ok((4, true)), .. }),
            "second read_with_state drains trailing 4B with waiting=true"
        );
        assert_eq!(&out[..4], b"norm");
        assert_eq!(ts, Some(RxReadTimestamps { start: 3, end: 7, timestamps: t2 }));

        // Multi-frame `read_frames_with_state`: frame 0 = 2B (T3, urgent_pointer=4) + frame 1 = 5B (T4).
        let (t3, t4) = (sw_ts(300), sw_ts(400));
        let seg1 = wire::parse(p1.ip, &b1).unwrap();
        let base_seq = seg1.header.sequence.wrapping_add(7);
        let ack_num = seg1.header.acknowledgment;
        let f0 = wire_encode_plain(
            p1.ip,
            Header {
                source_port: seg1.header.source_port,
                destination_port: seg1.header.destination_port,
                sequence: base_seq,
                acknowledgment: ack_num,
                flags: ACK | URG,
                ae: false,
                window: 4096,
                urgent_pointer: 4,
            },
            b"ab",
        );
        let f1 = wire_encode_plain(
            p1.ip,
            Header {
                source_port: seg1.header.source_port,
                destination_port: seg1.header.destination_port,
                sequence: base_seq.wrapping_add(2),
                acknowledgment: ack_num,
                flags: ACK,
                ae: false,
                window: 4096,
                urgent_pointer: 0,
            },
            b"cdefg",
        );
        srv.input_with_timestamps(20, p1.ip, 0, Ipv4Options::default(), &f0, t3).unwrap();
        srv.input_with_timestamps(21, p1.ip, 0, Ipv4Options::default(), &f1, t4).unwrap();

        let mut f_out: [Option<crate::RxFrame>; 2] = [None, None];
        let rf1 = srv.read_frames_with_state(sid, &mut f_out, Some(&mut ts)).unwrap();
        assert!(
            matches!(rf1, StreamReadFrames::Read { available: 7, result: Ok((1, 2, false)), .. }),
            "expected frame 0 only (2B) with waiting=false"
        );
        assert_eq!(&f_out[0].take().unwrap()[..], b"ab");
        assert_eq!(
            ts,
            Some(RxReadTimestamps { start: 7, end: 9, timestamps: t3 }),
            "read_frames_with_state timestamps must match actual 2B read, not 4B"
        );

        let rf2 = srv.read_frames_with_state(sid, &mut f_out, Some(&mut ts)).unwrap();
        assert!(
            matches!(rf2, StreamReadFrames::Read { available: 5, result: Ok((1, 2, false)), .. }),
            "expected split urgent prefix of frame 1 (2B) with waiting=false"
        );
        assert_eq!(&f_out[0].take().unwrap()[..], b"cd");
        assert_eq!(ts, Some(RxReadTimestamps { start: 9, end: 11, timestamps: t4 }));

        let rf3 = srv.read_frames_with_state(sid, &mut f_out, Some(&mut ts)).unwrap();
        assert!(
            matches!(rf3, StreamReadFrames::Read { available: 3, result: Ok((1, 3, true)), .. }),
            "expected remaining non-urgent 3B with waiting=true"
        );
        assert_eq!(&f_out[0].take().unwrap()[..], b"efg");
        assert_eq!(ts, Some(RxReadTimestamps { start: 11, end: 14, timestamps: t4 }));
    }

    // 4) Ahead-of-stream urgent pointer (`available = 3, rcv_up = 5`): consuming all 3 available
    //    bytes MUST report `waiting == true` for BOTH `read_with_state` and `read_frames_with_state`.
    for use_frames in [false, true] {
        let (mut cli, mut srv, cid, sid) = setup_ep();
        let mut wire_buf = [0u8; 2048];
        // Learn exact sequence/ack numbers via a 1-byte probe, then consume it.
        assert_eq!(cli.write(cid, b"!"), Ok(1));
        let p = cli.poll_transmit(10, &mut wire_buf, 8).unwrap().packet.unwrap();
        let raw = wire_buf[..p.len].to_vec();
        let seg = wire::parse(p.ip, &raw).unwrap();
        srv.input(11, p.ip, &raw).unwrap();
        assert_eq!(srv.read(sid, &mut [0; 4]), Ok(1));

        let pkt = wire_encode_plain(
            p.ip,
            Header {
                source_port: seg.header.source_port,
                destination_port: seg.header.destination_port,
                sequence: seg.header.sequence.wrapping_add(1),
                acknowledgment: seg.header.acknowledgment,
                flags: ACK | URG,
                ae: false,
                window: 4096,
                urgent_pointer: 5,
            },
            b"xyz",
        );
        srv.input(12, p.ip, &pkt).unwrap();
        assert_eq!(srv.urgent_remaining(sid), Ok(5));
        if use_frames {
            let mut f_out: [Option<crate::RxFrame>; 4] = [None, None, None, None];
            let r = srv.read_frames_with_state(sid, &mut f_out, None).unwrap();
            assert!(
                matches!(r, StreamReadFrames::Read { available: 3, result: Ok((1, 3, true)), .. }),
                "ahead-of-stream rcv_up read_frames_with_state must report waiting=true"
            );
            assert_eq!(&f_out[0].take().unwrap()[..], b"xyz");
        } else {
            let mut out = [0u8; 16];
            let r = srv.read_with_state(sid, &mut out, None).unwrap();
            assert!(
                matches!(r, StreamRead::Read { available: 3, result: Ok((3, true)), .. }),
                "ahead-of-stream rcv_up read_with_state must report waiting=true"
            );
            assert_eq!(&out[..3], b"xyz");
        }
        assert_eq!(srv.urgent_remaining(sid), Ok(2));
    }
}

fn wire_encode_plain(ip: IpMetadata, header: Header, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 64 + payload.len()];
    let len = wire::encode(ip, header, &[], payload, &mut out).unwrap();
    out.truncate(len);
    out
}

#[test]
fn accecn_non_sack_ooo_duplicate_credit_clamp_preserves_inflight_ooo_and_trims_single_mss_dup() {
    let accecn_cfg = ConnectionConfig {
        ecn: true,
        accecn: true,
        sack: false,
        timestamps: false,
        nagle: false,
        delayed_ack_us: 0,
        mss: 1000,
        initial_window: InitialWindow::Iw10,
        send_capacity: 65_536,
        receive_capacity: 65_536,
        ..ConnectionConfig::default()
    };
    let t = tuple();
    let rt = reverse(t);
    let ip_c = IpMetadata { source: t.local.ip(), destination: t.remote.ip() };
    let ip_s = IpMetadata { source: t.remote.ip(), destination: t.local.ip() };

    let tx_ecn = |c: &mut Connection, now: u64| -> Option<(Vec<u8>, u8)> {
        let mut out = vec![0u8; 2048];
        let n = c.transmit(now, &mut out).unwrap()?;
        out.truncate(n);
        Some((out, c.last_output_ecn()))
    };
    let rx_tc = |c: &mut Connection, ip: IpMetadata, now: u64, tc: u8, bytes: &[u8]| {
        let seg = wire::parse(ip, bytes).unwrap();
        c.input_with_traffic_class(now, tc, &seg).unwrap();
    };
    let encode_opts = |ip: IpMetadata, h: Header, opts: &wire::Options| -> Vec<u8> {
        let mut raw_opts = [0u8; 40];
        let olen = wire::write_options(opts, &mut raw_opts);
        let mut out = vec![0u8; 20 + olen];
        let n = wire::encode(ip, h, &raw_opts[..olen], &[], &mut out).unwrap();
        out.truncate(n);
        out
    };

    let establish = || {
        let mut cli = Connection::active(t, accecn_cfg.clone(), 10_000, 1).unwrap();
        let (syn, syn_ecn) = tx_ecn(&mut cli, 1).unwrap();
        let syn_seg = wire::parse(ip_c, &syn).unwrap();
        let mut srv =
            Connection::passive_with_tc(rt, accecn_cfg.clone(), 50_000, 2, &syn_seg, syn_ecn)
                .unwrap();
        let (sa, sa_ecn) = tx_ecn(&mut srv, 2).unwrap();
        rx_tc(&mut cli, ip_s, 3, sa_ecn, &sa);
        let (a3, a3_ecn) = tx_ecn(&mut cli, 4).unwrap();
        rx_tc(&mut srv, ip_c, 5, a3_ecn, &a3);
        // Grow cwnd organically from IW10 (10_000) to >= 13_000 via 4 clean 1000B RTT exchanges.
        let mut now = 6u64;
        for _ in 0..4 {
            assert_eq!(cli.write(&[0x11; 1000]), Ok(1000));
            while let Some((p, e)) = tx_ecn(&mut cli, now) {
                rx_tc(&mut srv, ip_c, now + 1, e, &p);
                now += 2;
            }
            let mut drain = [0u8; 1024];
            assert_eq!(srv.read(&mut drain), Ok(1000));
            while let Some((a, ae)) = tx_ecn(&mut srv, now) {
                rx_tc(&mut cli, ip_s, now + 1, ae, &a);
                now += 2;
            }
            now += 10;
        }
        (cli, srv, now)
    };

    // Subcase A: non-SACK flight = 11_800B (1000B lost head + 10_800B OOO ECT(0)) plus one
    // duplicate 1000B OOO ECT(0) segment (`credit = 11_800 >= flight_after = 11_800`).
    // Clamping to `max_ooo = flight_after - mss = 10_800` preserves OOO credit so the later
    // Not-ECT head retransmission + optionless cumulative ACK does NOT hallucinate `+8` CE!
    {
        let (mut cli, mut srv, mut now) = establish();
        assert_eq!(cli.write(&vec![0xaa; 11_800]), Ok(11_800));
        let mut pkts = Vec::new();
        while let Some((p, ecn)) = tx_ecn(&mut cli, now) {
            pkts.push((p, ecn));
            now += 1;
        }
        assert_eq!(pkts.len(), 12);
        // Drop packet 0 (1000B head), deliver packets 1..12 (10_800B OOO) AND duplicate the last
        // 1000B OOO packet (`pkts[10]`) so `r_e0b` advances by 11_800B (`credit == flight_after`).
        for (pkt, ecn) in pkts[1..].iter().chain(core::iter::once(&pkts[10])) {
            assert_eq!(*ecn, 2);
            rx_tc(&mut srv, ip_c, now, *ecn, pkt);
            now += 1;
            while let Some((ack_pkt, s_ecn)) = tx_ecn(&mut srv, now) {
                rx_tc(&mut cli, ip_s, now, s_ecn, &ack_pkt);
                now += 1;
            }
        }
        assert_eq!(cli.accecn_counters().1, 5);
        // Retransmit the dropped 1000B head via RTO (Not-ECT, `ecn == 0`).
        let rto = cli.next_deadline().unwrap();
        cli.timeout(rto).unwrap();
        let (retx, retx_ecn) = tx_ecn(&mut cli, rto).unwrap();
        assert_eq!(retx_ecn, 0);
        rx_tc(&mut srv, ip_c, rto + 1, retx_ecn, &retx);
        let (ack, ack_ecn) = tx_ecn(&mut srv, rto + 2).unwrap();
        let ack_seg = wire::parse(ip_s, &ack).unwrap();
        assert!(ack_seg.options.accecn.is_none(), "Not-ECT hole fill produces optionless cum ACK");
        rx_tc(&mut cli, ip_s, rto + 3, ack_ecn, &ack);
        assert_eq!(
            cli.accecn_counters().1,
            srv.accecn_counters().0,
            "non-SACK OOO credit clamp MUST NOT hallucinate a phantom +8 CE wrap"
        );
        assert_eq!(cli.accecn_counters().1, 5);
        assert!(cli.ecn_pause.is_none());
    }

    // Subcase B: `flight_after = 1000 == mss` (`DupCleanInFlight`): duplicate clean S0 while S1 is
    // still in flight MUST still trim duplicate credit to `max_ooo = 0` so an 8x CE burst starting
    // on S1 (with options stripped) is NOT masked.
    {
        let (mut cli, mut srv, mut now) = establish();
        let base_e0b = srv.accecn_counters().2.0;
        assert_eq!(cli.write(&vec![0xbb; 2_000]), Ok(2_000));
        let (p0, e0) = tx_ecn(&mut cli, now).unwrap();
        let (p1, e1) = tx_ecn(&mut cli, now + 1).unwrap();
        assert_eq!((e0, e1), (2, 2));
        // Deliver S0 clean, then feed an ACK acknowledging S0 with `EE0B = base_e0b + 2000`
        // (simulating a network duplicate of S0 while S1 = 1000B == mss remains in flight).
        rx_tc(&mut srv, ip_c, now + 2, 2, &p0);
        let mut h = Header {
            source_port: rt.local.port(),
            destination_port: rt.remote.port(),
            sequence: srv.snd_nxt.0,
            acknowledgment: cli.snd_una.wrapping_add(1000).0,
            flags: ACK,
            ae: false,
            window: 65_535,
            urgent_pointer: 0,
        };
        h.set_ace(5);
        let opt = wire::AccEcnOption::new(wire::AccEcnOrder::Order0, 1, base_e0b + 2000, 0, 0);
        let ack_raw = encode_opts(ip_s, h, &wire::Options { accecn: opt, ..wire::Options::default() });
        rx_tc(&mut cli, ip_s, now + 3, 0, &ack_raw);
        assert_eq!(
            cli.cold.accecn.cum_ect_acked, cli.cold.accecn.cum_opt_bytes,
            "flight_after == mss must trim duplicate credit completely (max_ooo == 0)"
        );
        // Now deliver S1 + 7 more 1000B segments all CE-marked (8 CE -> wire ACE wraps 5 -> 5),
        // returning an optionless cumulative ACK -> MUST detect the +8 wrap (`s_cep: 5 -> 13`).
        rx_tc(&mut srv, ip_c, now + 4, 3, &p1);
        assert_eq!(cli.write(&vec![0xcc; 7_000]), Ok(7_000));
        now += 5;
        while let Some((p, ecn)) = tx_ecn(&mut cli, now) {
            assert_eq!(ecn, 2);
            rx_tc(&mut srv, ip_c, now, 3, &p);
            now += 1;
        }
        assert_eq!(srv.accecn_counters().0, 13);
        let mut h2 = Header {
            source_port: rt.local.port(),
            destination_port: rt.remote.port(),
            sequence: srv.snd_nxt.0,
            acknowledgment: cli.snd_nxt.0,
            flags: ACK,
            ae: false,
            window: 65_535,
            urgent_pointer: 0,
        };
        h2.set_ace(5); // 13 & 7 == 5 (full mod-8 wrap!)
        let ack2_raw = encode_opts(ip_s, h2, &wire::Options::default());
        rx_tc(&mut cli, ip_s, now + 1, 0, &ack2_raw);
        assert_eq!(cli.accecn_counters().1, 13);
    }
}

//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//= reason=Verifies post-SYN-timeout re-initialization of internal RttEstimator RTO to max(current, 3s) on 3WHS completion across active, passive, and simultaneous roles (plus subsecond rto_min_us and ns timebase), producing 3s -> 6s -> 12s data and FIN RTO backoff, preserving 4s -> 8s after 2 SYN retries, and ensuring pacing/GSO/fast_path_rto_ticks observe >= 3s.
//# (5.7) If the timer expires awaiting the ACK of a SYN segment and the
//# TCP implementation is using an RTO less than 3 seconds, the RTO
//# MUST be re-initialized to 3 seconds when data transmission
//# begins (i.e., after the three-way handshake completes).

//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//= reason=Verifies post-SYN-timeout data and FIN RTO expiration doubles the re-initialized 3s RTO to 6s -> 12s (and 4s -> 8s after 2 SYN retries) rather than doubling stale 2s -> 4s.
//# (5.5) The host MUST set RTO <- RTO * 2 ("back off the timer").

//= https://www.rfc-editor.org/rfc/rfc6298#section-5
//= type=test
//= reason=End-to-end verification of the recommended RFC 6298 Section 5 timer algorithm including post-SYN-timeout 3s re-initialization, 3s -> 6s -> 12s exponential backoff on data and FIN, non-early expiry, and fresh-RTT collapse.
//# The following is the RECOMMENDED algorithm for managing the
//# retransmission timer:
#[test]
fn syn_timeout_reinitializes_rto_for_data_fin_backoff_and_pacing() {
    // 1. Active, passive, and simultaneous roles across default 1s floor, 200ms floor,
    //    and microsecond/nanosecond timebases: 1 SYN/SYN-ACK timeout -> 3s -> 6s -> 12s data RTO backoff.
    for role in [0u8, 1, 2] {
        for (rto_min_us, scale) in [(1_000_000u64, 1u64), (200_000, 1), (1_000_000, 1_000)] {
            let sec = 1_000_000 * scale;
            let cfg = ConnectionConfig {
                rto_min_us,
                timebase: CallerTimebase { units_per_second: sec, ..Default::default() },
                nagle: false,
                ..config(65_536, 1000)
            };
            let mut a = match role {
                0 => {
                    let mut c = Connection::active(tuple(), cfg.clone(), 100, 0).unwrap();
                    assert_eq!((c.rto(), c.rtt.rto()), (sec, sec));
                    packet(&mut c, 0);
                    let dl = fire_rto(&mut c);
                    assert_eq!(dl, sec);
                    let syn_retry = packet(&mut c, dl);
                    assert!(!c.syn_delivered && (c.rto(), c.rtt.rto(), c.rto_deadline) == (2 * sec, 2 * sec, Some(3 * sec)));
                    let mut b = Connection::passive(reverse(tuple()), cfg, 900, dl, &seg_a(&syn_retry)).unwrap();
                    deliver(&mut b, &mut c, dl + 10 * scale);
                    deliver(&mut c, &mut b, dl + 10 * scale);
                    c
                }
                _ => {
                    let sim = role == 2;
                    let (mut c, _) = opening_for_close(cfg, 100, sim);
                    packet(&mut c, 20 * scale);
                    let dl = fire_rto(&mut c);
                    assert_eq!(dl, 20 * scale + sec);
                    packet(&mut c, dl);
                    assert!(!c.syn_delivered && (c.rto(), c.rtt.rto(), c.rto_deadline) == (2 * sec, 2 * sec, Some(dl + 2 * sec)));
                    ack_a(&mut c, dl + 10 * scale, Seq(101), 64);
                    c
                }
            };
            assert_eq!(
                (a.state(), a.syn_delivered, a.syn_timed_out, a.rtt.srtt(), a.rto(), a.rtt.rto(), a.fast_path_rto_ticks()),
                (State::Established, true, true, None, 3 * sec, 3 * sec, 3 * sec)
            );
            let t0 = a.now + 20 * scale;
            let d0 = send_w(&mut a, t0, b"payload1");
            assert_eq!((&d0.p[..], a.rto_deadline), (&b"payload1"[..], Some(t0 + 3 * sec)));
            // Must not fire before 3s.
            a.timeout(t0 + 3 * sec - 1).unwrap();
            no_tx(&mut a, t0 + 3 * sec - 1);
            // 1st post-handshake data timeout: 3s -> 6s (NOT stale 2s -> 4s).
            let t1 = fire_rto(&mut a);
            assert_eq!(t1, t0 + 3 * sec);
            let d1 = tx(&mut a, t1);
            assert_eq!(
                (d1.seq(), &d1.p[..], a.rto(), a.rtt.rto(), a.rto_deadline),
                (d0.seq(), &b"payload1"[..], 6 * sec, 6 * sec, Some(t1 + 6 * sec))
            );
            // Old buggy 4s deadline must NOT trigger retransmission.
            a.timeout(t1 + 4 * sec).unwrap();
            no_tx(&mut a, t1 + 4 * sec);
            a.timeout(t1 + 6 * sec - 1).unwrap();
            no_tx(&mut a, t1 + 6 * sec - 1);
            // 2nd post-handshake data timeout: 6s -> 12s.
            let t2 = fire_rto(&mut a);
            assert_eq!(t2, t1 + 6 * sec);
            let d2 = tx(&mut a, t2);
            assert_eq!(
                (d2.seq(), &d2.p[..], a.rto(), a.rtt.rto(), a.rto_deadline),
                (d0.seq(), &b"payload1"[..], 12 * sec, 12 * sec, Some(t2 + 12 * sec))
            );
            // Fresh unambiguous post-backoff segment collapses RTO back down and clears syn_timed_out.
            ack_nxt(&mut a, t2 + 50 * scale, 64);
            assert_eq!((a.syn_timed_out, a.rto(), a.rtt.rto(), a.rto_deadline), (true, 12 * sec, 12 * sec, None));
            let t3 = t2 + 60 * scale;
            send_w(&mut a, t3, b"fresh");
            assert_eq!(a.rto_deadline, Some(t3 + 12 * sec));
            ack_nxt(&mut a, t3 + 100_000 * scale, 64);
            let expected_collapsed = (100_000 + rto_min_us) * scale;
            assert_eq!((a.syn_timed_out, a.rto(), a.rtt.rto(), a.rto_deadline), (false, expected_collapsed, expected_collapsed, None));
        }
    }

    // 2. Post-SYN-timeout pure FIN RTO backoff: 3s -> 6s -> 12s.
    {
        let cfg = ConnectionConfig { nagle: false, ..config(65_536, 1000) };
        let mut a = Connection::active(tuple(), cfg.clone(), 200, 0).unwrap();
        packet(&mut a, 0);
        let dl = fire_rto(&mut a);
        let syn_retry = packet(&mut a, dl);
        let mut b = Connection::passive(reverse(tuple()), cfg, 900, dl, &seg_a(&syn_retry)).unwrap();
        deliver(&mut b, &mut a, dl + 10);
        deliver(&mut a, &mut b, dl + 10);
        assert_eq!((a.state(), a.rto(), a.rtt.rto()), (State::Established, 3_000_000, 3_000_000));
        let t0 = dl + 20;
        a.shutdown().unwrap();
        let fin0 = tx(&mut a, t0);
        assert_eq!((fin0.flags() & FIN, fin0.len(), a.state(), a.rto_deadline), (FIN, 0, State::FinWait1, Some(t0 + 3_000_000)));
        let t1 = fire_rto(&mut a);
        assert_eq!(t1, t0 + 3_000_000);
        let fin1 = tx(&mut a, t1);
        assert_eq!((fin1.flags() & FIN, fin1.seq(), a.rto(), a.rtt.rto(), a.rto_deadline), (FIN, fin0.seq(), 6_000_000, 6_000_000, Some(t1 + 6_000_000)));
        a.timeout(t1 + 4_000_000).unwrap();
        no_tx(&mut a, t1 + 4_000_000);
        let t2 = fire_rto(&mut a);
        assert_eq!(t2, t1 + 6_000_000);
        let fin2 = tx(&mut a, t2);
        assert_eq!((fin2.flags() & FIN, fin2.seq(), a.rto(), a.rtt.rto(), a.rto_deadline), (FIN, fin0.seq(), 12_000_000, 12_000_000, Some(t2 + 12_000_000)));
    }

    // 3. Two SYN timeouts (1s -> 2s -> 4s >= 3s): preserves 4s on handshake completion and backs off 4s -> 8s.
    for active in [true, false] {
        let cfg = ConnectionConfig { nagle: false, ..config(65_536, 1000) };
        let mut a = if active {
            let mut c = Connection::active(tuple(), cfg.clone(), 300, 0).unwrap();
            packet(&mut c, 0);
            let d1 = fire_rto(&mut c);
            packet(&mut c, d1);
            assert_eq!((c.rto(), c.rtt.rto(), c.rto_deadline), (2_000_000, 2_000_000, Some(d1 + 2_000_000)));
            let d2 = fire_rto(&mut c);
            let syn2 = packet(&mut c, d2);
            assert_eq!((c.rto(), c.rtt.rto(), c.rto_deadline), (4_000_000, 4_000_000, Some(d2 + 4_000_000)));
            let mut b = Connection::passive(reverse(tuple()), cfg, 900, d2, &seg_a(&syn2)).unwrap();
            deliver(&mut b, &mut c, d2 + 10);
            deliver(&mut c, &mut b, d2 + 10);
            c
        } else {
            let (mut c, _) = opening_for_close(cfg, 300, false);
            packet(&mut c, 20);
            let d1 = fire_rto(&mut c);
            packet(&mut c, d1);
            let d2 = fire_rto(&mut c);
            packet(&mut c, d2);
            assert_eq!((c.rto(), c.rtt.rto()), (4_000_000, 4_000_000));
            ack_a(&mut c, d2 + 10, Seq(301), 64);
            c
        };
        assert_eq!((a.state(), a.syn_timed_out, a.rto(), a.rtt.rto()), (State::Established, true, 4_000_000, 4_000_000));
        let t0 = a.now + 20;
        send_w(&mut a, t0, b"two-syn-retries");
        assert_eq!(a.rto_deadline, Some(t0 + 4_000_000));
        let t1 = fire_rto(&mut a);
        assert_eq!(t1, t0 + 4_000_000);
        packet(&mut a, t1);
        assert_eq!((a.rto(), a.rtt.rto(), a.rto_deadline), (8_000_000, 8_000_000, Some(t1 + 8_000_000)));
    }

    // 4. Pacing and GSO fallback paths read self.rtt.rto() and therefore observe 3s (not stale 2s).
    {
        let pacing = PacingConfig {
            rate_gain_percent: 100,
            max_burst_segments: 1,
            initial_window_burst: false,
            ..Default::default()
        };
        let cfg = ConnectionConfig {
            pacing: Some(pacing),
            initial_window: InitialWindow::Iw10,
            nagle: false,
            ..config(65_536, 1000)
        };
        let mut a = Connection::active(tuple(), cfg.clone(), 400, 0).unwrap();
        packet(&mut a, 0);
        let d1 = fire_rto(&mut a);
        let syn_retry = packet(&mut a, d1);
        let mut b = Connection::passive(reverse(tuple()), cfg, 900, d1, &seg_a(&syn_retry)).unwrap();
        deliver(&mut b, &mut a, d1 + 10);
        deliver(&mut a, &mut b, d1 + 10);
        assert_eq!((a.state(), a.rtt.srtt(), a.rtt.rto(), a.congestion.cwnd()), (State::Established, None, 3_000_000, 10_000));
        a.write(&[0xab; 2000]).unwrap();
        let t0 = d1 + 20;
        packet(&mut a, t0);
        // With cwnd = 10_000, MSS = 1000, gain = 100%, rtt fallback = 3_000_000 us:
        // pacing spacing for 1000 bytes is 300_000 us (stale 2s would give 200_000 us).
        assert_eq!(a.pacing_deadline, Some(t0 + 300_000));
        no_tx(&mut a, t0 + 200_000);
        no_tx(&mut a, t0 + 299_999);
        assert_eq!(tx(&mut a, t0 + 300_000).len(), 1000);

        // Non-paced GSO output_group_flush fallback also observes 3s RTO rather than 2s.
        let gso_cfg = ConnectionConfig {
            pacing: None,
            output_group_flush: true,
            initial_window: InitialWindow::Iw10,
            nagle: false,
            ..config(65_536, 1000)
        };
        let mut g = Connection::active(tuple(), gso_cfg.clone(), 500, 0).unwrap();
        packet(&mut g, 0);
        let gd1 = fire_rto(&mut g);
        let gsyn = packet(&mut g, gd1);
        let mut gb = Connection::passive(reverse(tuple()), gso_cfg, 900, gd1, &seg_a(&gsyn)).unwrap();
        deliver(&mut gb, &mut g, gd1 + 10);
        deliver(&mut g, &mut gb, gd1 + 10);
        assert_eq!((g.rtt.srtt(), g.rtt.rto(), g.fast_path_rto_ticks()), (None, 3_000_000, 3_000_000));
        // For cwnd = 1_500_000, slow start gain = 200%, 1ms pacing target:
        // at rtt = 3_000_000 us -> bytes = 1_500_000 * 200 * 1000 / (3_000_000 * 100) = 1000 -> target.max(2) = 2;
        // at stale rtt = 2_000_000 us -> bytes = 1500; with cwnd = 4_500_000:
        // at 3s -> 3000 / 1000 = 3 segments; at stale 2s -> 4500 / 1000 = 4 segments!
        assert_eq!(g.gso_segment_cap(4_500_000, 1000, 16), 3);
    }
}

//= https://www.rfc-editor.org/rfc/rfc2018#section-3
//= type=test
//= reason=Verifies Kind 5 SACK option is suppressed during SYN-SENT, SYN-RECEIVED (including OOO/SACK input and SYN-ACK retries), and TIME-WAIT (even with pending D-SACK state), incoming Kind 5 on SYN/SYN-ACK is ignored, and Kind 5 is emitted over Established connections.
//# The SACK option is to be used to convey extended acknowledgment
//# information from the receiver to the sender over an established TCP
//# connection.
#[test]
fn sack_option_emitted_only_over_established_connection() {
    let encode_with_sack = |meta: IpMetadata, h: Header, sack_permitted: bool, blocks: &[(u32, u32)], payload: &[u8]| -> Vec<u8> {
        let mut opts = wire::Options { sack_permitted, ..wire::Options::default() };
        for (i, &b) in blocks.iter().take(4).enumerate() {
            opts.sack_blocks[i] = Some(b);
        }
        let mut opt_buf = [0u8; 40];
        let opt_len = wire::write_options(&opts, &mut opt_buf);
        let mut buf = vec![0u8; 20 + opt_len + payload.len()];
        let n = wire::encode(meta, h, &opt_buf[..opt_len], payload, &mut buf).unwrap();
        buf.truncate(n);
        buf
    };

    // 1. SYN-SENT (active): SYN carries Kind 4 only (no Kind 5); non-SYN with Kind 5 is dropped;
    //    SYN-ACK carrying bogus Kind 5 is ignored on scoreboard and 3rd-leg ACK carries no Kind 5.
    {
        let cfg = sack_config(128);
        let mut a = Connection::active(tuple(), cfg.clone(), 100, 0).unwrap();
        let syn = tx(&mut a, 0);
        assert!(syn.o.sack_permitted && syn.o.sack_blocks.iter().all(Option::is_none));
        assert_eq!(a.state(), State::SynSent);

        // Non-SYN ACK carrying Kind 5 in SYN-SENT is rejected (no scoreboard mutation, no Kind 5).
        let bad_ack = encode_with_sack(
            ip(reverse(tuple())),
            Header { source_port: tuple().remote.port(), destination_port: tuple().local.port(), sequence: 901, acknowledgment: 101, flags: ACK, ae: false, window: 8192, urgent_pointer: 0 },
            false,
            &[(101, 110)],
            b"ooo",
        );
        a.input(5, &wire::parse(ip(reverse(tuple())), &bad_ack).unwrap()).unwrap();
        assert_eq!(a.state(), State::SynSent);
        assert!(a.scoreboard.is_empty());
        no_tx(&mut a, 5);

        // SYN-ACK carrying Kind 4 AND bogus Kind 5 transitions to Established, ignoring Kind 5.
        let synack_with_sack = encode_with_sack(
            ip(reverse(tuple())),
            Header { source_port: tuple().remote.port(), destination_port: tuple().local.port(), sequence: 900, acknowledgment: 101, flags: SYN | ACK, ae: false, window: 8192, urgent_pointer: 0 },
            true,
            &[(101, 200)],
            &[],
        );
        a.input(10, &wire::parse(ip(reverse(tuple())), &synack_with_sack).unwrap()).unwrap();
        assert_eq!((a.state(), a.sack_send, a.sack_receive, a.scoreboard.is_empty()), (State::Established, true, true, true));
        let third_ack = tx(&mut a, 10);
        assert!(third_ack.flags() == ACK && third_ack.o.sack_blocks.iter().all(Option::is_none));
    }

    // 2. SYN-RECEIVED (passive): SYN carrying Kind 4 + bogus Kind 5 emits SYN-ACK with no Kind 5;
    //    OOO/SACK input with invalid ACK in SYN-RECEIVED triggers ACK without Kind 5;
    //    SYN-ACK RTO retry emits no Kind 5; once Established, OOO data emits Kind 5.
    {
        let cfg = sack_config(128);
        let syn_with_sack = encode_with_sack(
            ip(tuple()),
            Header { source_port: tuple().local.port(), destination_port: tuple().remote.port(), sequence: 100, acknowledgment: 0, flags: SYN, ae: false, window: 8192, urgent_pointer: 0 },
            true,
            &[(500, 600)],
            &[],
        );
        let mut b = Connection::passive(reverse(tuple()), cfg, 900, 0, &wire::parse(ip(tuple()), &syn_with_sack).unwrap()).unwrap();
        assert_eq!((b.state(), b.sack_send, b.sack_receive, b.scoreboard.is_empty()), (State::SynReceived, true, false, true));
        let synack = tx(&mut b, 10);
        assert!(synack.flags() & (SYN | ACK) == SYN | ACK && synack.o.sack_permitted && synack.o.sack_blocks.iter().all(Option::is_none) && b.sack_receive);

        // OOO segment carrying Kind 5 and stale ACK while still in SYN-RECEIVED:
        // replies with ACK (no Kind 5) and leaves scoreboard empty.
        let ooo_pre_est = encode_with_sack(
            ip(tuple()),
            Header { source_port: tuple().local.port(), destination_port: tuple().remote.port(), sequence: 120, acknowledgment: 900, flags: ACK, ae: false, window: 8192, urgent_pointer: 0 },
            false,
            &[(901, 950)],
            b"early-ooo",
        );
        b.input(20, &wire::parse(ip(tuple()), &ooo_pre_est).unwrap()).unwrap();
        assert_eq!((b.state(), b.synchronized(), b.scoreboard.is_empty()), (State::SynReceived, false, true));
        let pre_ack = tx(&mut b, 20);
        assert!(pre_ack.o.sack_blocks.iter().all(Option::is_none));

        // Retransmitted SYN-ACK on RTO also carries no Kind 5.
        let dl = fire_rto(&mut b);
        let synack_retry = tx(&mut b, dl);
        assert!(synack_retry.flags() & (SYN | ACK) == SYN | ACK && synack_retry.o.sack_blocks.iter().all(Option::is_none));

        // Complete 3WHS -> Established; OOO segment now triggers Kind 5 SACK option, gap fill clears it.
        inject(&mut b, dl + 10, Seq(101), Seq(901), ACK, 8192, b"");
        assert_eq!((b.state(), b.synchronized()), (State::Established, true));
        inject(&mut b, dl + 20, Seq(229), Seq(901), ACK, 8192, &[0x22; 128]);
        let est_sack = tx(&mut b, dl + 20);
        assert_eq!((est_sack.ack(), est_sack.o.sack_blocks[0]), (101, Some((229, 357))));
        inject(&mut b, dl + 30, Seq(101), Seq(901), ACK, 8192, &[0x11; 128]);
        let filled = tx(&mut b, dl + 30);
        assert!(filled.ack() == 357 && filled.o.sack_blocks.iter().all(Option::is_none));
    }

    // 3. TIME-WAIT: initial FIN ACK, duplicate-data/retransmitted-FIN ACKs, and even a
    //    TIME-WAIT connection whose RxQueue holds pending SACK/D-SACK blocks all suppress
    //    Kind 5 via `!syn && self.synchronized()`.
    {
        let (mut a, mut b) = pair(sack_config(128), 100);
        b.write(&[0x33; 128]).unwrap();
        let d1 = del_p(&mut b, &mut a, 40);
        deliver(&mut a, &mut b, 41);
        a.read(&mut [0; 128]).unwrap();
        // Close a -> FinWait2, b -> CloseWait.
        a.shutdown().unwrap();
        deliver(&mut a, &mut b, 50);
        deliver(&mut b, &mut a, 51);
        assert_eq!((a.state(), b.state()), (State::FinWait2, State::CloseWait));
        // Deliver b's FIN -> a enters TIME-WAIT.
        b.shutdown().unwrap();
        let b_fin = del_p(&mut b, &mut a, 61);
        assert_eq!((a.state(), a.synchronized()), (State::TimeWait, false));
        let tw_ack1 = tx(&mut a, 61);
        assert!(tw_ack1.flags() == ACK && tw_ack1.o.sack_blocks.iter().all(Option::is_none));
        // Duplicate data and retransmitted FIN in TIME-WAIT both suppress Kind 5.
        in_pkt(&mut a, 65, &d1);
        let tw_dup_ack = tx(&mut a, 65);
        assert!(tw_dup_ack.flags() == ACK && tw_dup_ack.o.sack_blocks.iter().all(Option::is_none));
        in_pkt(&mut a, 70, &b_fin);
        // Even if RxQueue has pending D-SACK evidence, !self.synchronized() suppresses Kind 5.
        a.receive.record_duplicate(Seq(d1.seq()), d1.len());
        assert!(a.receive.has_sack_blocks());
        let tw_ack2 = tx(&mut a, 70);
        assert!(tw_ack2.flags() == ACK && tw_ack2.o.sack_blocks.iter().all(Option::is_none));
    }
}

//= https://www.rfc-editor.org/rfc/rfc2883#section-2
//= type=test
//= reason=Verifies delayed_ack_us=200_000 receivers with sack=false and sack=true produce identical cumulative ACK numbers and identical immediate-vs-delayed ACK timing across in-order, OOO, full duplicate, OOO duplicate, encompassing gap-fill duplicate, and straddling duplicate arrivals across normal and wraparound ISS.
//# This document does not make any changes to TCP's use of the
//# cumulative acknowledgement field, or to the TCP receiver's decision
//# of *when* to send an acknowledgement packet.
#[test]
fn dsack_does_not_change_cumulative_ack_or_delayed_ack_timing() {
    for iss in [1000u32, u32::MAX - 250] {
        let mk_cfg = |sack: bool| ConnectionConfig {
            sack,
            nagle: false,
            delayed_ack_us: 200_000,
            adaptive_ack: false,
            ..config(16_384, 500)
        };
        let (a_no, mut b_no) = pair(mk_cfg(false), iss);
        let (a_sa, mut b_sa) = pair(mk_cfg(true), iss);
        let base = a_no.snd_una;
        assert_eq!(base, a_sa.snd_una);
        assert_eq!(b_no.receive.next(), base);
        assert_eq!(b_sa.receive.next(), base);
        let una_no = b_no.snd_una;
        let una_sa = b_sa.snd_una;

        let feed = |b_no: &mut Connection, b_sa: &mut Connection, now: Instant, off: u32, len: usize| {
            let payload = vec![0x42u8; len];
            inject(b_no, now, s_add(base, off), una_no, ACK, 8192, &payload);
            inject(b_sa, now, s_add(base, off), una_sa, ACK, 8192, &payload);
            assert_eq!(
                (b_no.receive.next(), b_no.ack_pending, b_no.ack_deadline),
                (b_sa.receive.next(), b_sa.ack_pending, b_sa.ack_deadline),
                "iss={iss} now={now} off={off} len={len}: D-SACK MUST NOT alter cumulative ACK or ACK timing"
            );
        };

        // 1. Single in-order segment [0..100): both delay ACK for 200ms, then emit identical ACK 100.
        feed(&mut b_no, &mut b_sa, 100_000, 0, 100);
        no_tx(&mut b_no, 100_000);
        no_tx(&mut b_sa, 100_000);
        assert_eq!(b_no.ack_deadline, Some(300_000));
        b_no.timeout(300_000).unwrap();
        b_sa.timeout(300_000).unwrap();
        let (p_no, p_sa) = (tx(&mut b_no, 300_000), tx(&mut b_sa, 300_000));
        assert_eq!((p_no.ack(), p_sa.ack()), (s_u(base, 100), s_u(base, 100)));
        assert!(p_sa.o.sack_blocks.iter().all(Option::is_none));

        // 2. Out-of-order segment [200..300): both send immediate ACK 100; SACK carries (200,300).
        feed(&mut b_no, &mut b_sa, 310_000, 200, 100);
        let (p_no, p_sa) = (tx(&mut b_no, 310_000), tx(&mut b_sa, 310_000));
        assert_eq!((p_no.ack(), p_sa.ack()), (s_u(base, 100), s_u(base, 100)));
        assert_eq!(p_sa.o.sack_blocks[0], Some((s_u(base, 200), s_u(base, 300))));

        // 3. Full duplicate below RCV.NXT [0..100): both send immediate ACK 100; SACK carries D-SACK + OOO.
        feed(&mut b_no, &mut b_sa, 320_000, 0, 100);
        let (p_no, p_sa) = (tx(&mut b_no, 320_000), tx(&mut b_sa, 320_000));
        assert_eq!((p_no.ack(), p_sa.ack()), (s_u(base, 100), s_u(base, 100)));
        assert_eq!(
            p_sa.o.sack_blocks[..2],
            [
                Some((s_u(base, 0), s_u(base, 100))),
                Some((s_u(base, 200), s_u(base, 300))),
            ]
        );

        // 4. Duplicate of OOO segment [200..300): both send immediate ACK 100; SACK carries D-SACK + enclosing.
        feed(&mut b_no, &mut b_sa, 330_000, 200, 100);
        let (p_no, p_sa) = (tx(&mut b_no, 330_000), tx(&mut b_sa, 330_000));
        assert_eq!((p_no.ack(), p_sa.ack()), (s_u(base, 100), s_u(base, 100)));
        assert_eq!(
            p_sa.o.sack_blocks[..2],
            [
                Some((s_u(base, 200), s_u(base, 300))),
                Some((s_u(base, 200), s_u(base, 300))),
            ]
        );

        // 5. Encompassing gap-fill duplicate starting at RCV.NXT [100..400) absorbing OOO [200..300)
        //    (advanced_data == count == 300 and runs becomes empty): BOTH send immediate ACK 400!
        feed(&mut b_no, &mut b_sa, 340_000, 100, 300);
        let (p_no, p_sa) = (tx(&mut b_no, 340_000), tx(&mut b_sa, 340_000));
        assert_eq!((p_no.ack(), p_sa.ack()), (s_u(base, 400), s_u(base, 400)));
        assert_eq!(p_sa.o.sack_blocks[0], Some((s_u(base, 200), s_u(base, 300))));
        assert!(p_sa.o.sack_blocks[1..].iter().all(Option::is_none));

        // 6. Exact-right-edge encompassing gap-fill duplicate: OOO [500..600), then [400..600)
        //    (advanced_data == count == 200 and runs becomes empty): BOTH send immediate ACK 600!
        feed(&mut b_no, &mut b_sa, 350_000, 500, 100);
        let _ = (tx(&mut b_no, 350_000), tx(&mut b_sa, 350_000));
        feed(&mut b_no, &mut b_sa, 360_000, 400, 200);
        let (p_no, p_sa) = (tx(&mut b_no, 360_000), tx(&mut b_sa, 360_000));
        assert_eq!((p_no.ack(), p_sa.ack()), (s_u(base, 600), s_u(base, 600)));
        assert_eq!(p_sa.o.sack_blocks[0], Some((s_u(base, 500), s_u(base, 600))));

        // 7. Straddling duplicate [550..650) overlapping RCV.NXT=600: BOTH send immediate ACK 650!
        feed(&mut b_no, &mut b_sa, 370_000, 550, 100);
        let (p_no, p_sa) = (tx(&mut b_no, 370_000), tx(&mut b_sa, 370_000));
        assert_eq!((p_no.ack(), p_sa.ack()), (s_u(base, 650), s_u(base, 650)));
        assert_eq!(p_sa.o.sack_blocks[0], Some((s_u(base, 550), s_u(base, 600))));

        // 8. Clean single in-order segment [650..750) after D-SACK consumed: BOTH delay 200ms again!
        feed(&mut b_no, &mut b_sa, 380_000, 650, 100);
        no_tx(&mut b_no, 380_000);
        no_tx(&mut b_sa, 380_000);
        assert_eq!(b_no.ack_deadline, Some(580_000));
        b_no.timeout(580_000).unwrap();
        b_sa.timeout(580_000).unwrap();
        let (p_no, p_sa) = (tx(&mut b_no, 580_000), tx(&mut b_sa, 580_000));
        assert_eq!((p_no.ack(), p_sa.ack()), (s_u(base, 750), s_u(base, 750)));
        assert!(p_sa.o.sack_blocks.iter().all(Option::is_none));
    }
}

//= https://www.rfc-editor.org/rfc/rfc3042#section-4
//= type=test
//= reason=Verifies with unsent data queued across normal and wraparound ISS that forged future SACK (> HighData), below-SND.UNA D-SACK-only, contained D-SACK-only, and inverted/empty/wrapped invalid SACK blocks never arm limited_pending or emit output, while valid 1st and 2nd fresh SACK dupACKs transmit new data at snd_nxt with cwnd and rto_deadline unchanged.
//# Thus, with SACK, the TCP sender can verify that an
//# arriving duplicate ACK acknowledges data that the TCP sender has
//# actually sent, and for which no previous acknowledgment has been
//# received, before sending new data as a result of that acknowledgment.
#[test]
fn sack_limited_transmit_verifies_sent_unacked_and_preserves_rto_deadline() {
    for iss in [100u32, u32::MAX - 200] {
        let (mut a, _) = pair(sack_config(128), iss);
        let init_base = a.snd_una;
        // Queue 1280B (10 MSS): send initial IW=4 segments [0..512), ACK first segment [0..128)
        // so previously acknowledged sequence space exists below SND.UNA, then send 2 more
        // segments [512..768) so flight == cwnd == 640 while 512B (4 MSS) of unsent data remain queued.
        a.write(&[0x5A; 1280]).unwrap();
        for i in 0..4u64 {
            let _ = tx(&mut a, 40 + i);
        }
        ack_a(&mut a, 50, s_add(init_base, 128), 8192);
        for i in 0..2u64 {
            let _ = tx(&mut a, 55 + i);
        }
        let (una, end, cwnd, rto) = (a.snd_una, a.snd_nxt, a.congestion.cwnd(), a.rto_deadline);
        assert_eq!((una, end, a.flight(), cwnd), (s_add(init_base, 128), s_add(init_base, 768), 640, 640));
        assert!(rto.is_some());
        no_tx(&mut a, 60);

        // 1. Forged future SACK (> HighData), below-SND.UNA D-SACK-only, and inverted/empty/wrapped
        //    invalid SACK blocks MUST NOT arm limited_pending or emit any new segment.
        for (idx, blocks) in [
            &[(s_u(una, 128), s_u(end, 1))][..],           // future right edge > HighData
            &[(end.0, s_u(end, 128))][..],                 // wholly unsent future range > HighData
            &[(init_base.0, una.0)][..],                   // below-SND.UNA D-SACK-only
            &[(s_u(una, 256), s_u(una, 128))][..],         // inverted range
            &[(s_u(una, 128), s_u(una, 128))][..],         // empty range
            &[(s_u(una, 1 << 31), end.0)][..],             // half-space wrapped range
        ]
        .into_iter()
        .enumerate()
        {
            let t = 100 + idx as u64 * 2;
            sack_ack(&mut a, t, una, blocks);
            assert!(
                !a.limited_pending && a.duplicate_acks == 0 && a.limited_sent == 0,
                "iss={iss} case={idx}: invalid/non-fresh SACK MUST NOT arm Limited Transmit"
            );
            no_tx(&mut a, t + 1);
            assert_eq!((a.congestion.cwnd(), a.rto_deadline), (cwnd, rto));
        }

        // 2. Valid 1st fresh SACK dupACK -> transmits 1st fresh Limited Transmit segment at snd_nxt
        //    with cwnd and rto_deadline unchanged.
        sack_ack(&mut a, 200, una, &[(s_u(una, 128), s_u(una, 256))]);
        assert!(a.limited_pending && a.duplicate_acks == 1 && a.congestion.cwnd() == cwnd);
        let lt1 = tx(&mut a, 201);
        assert_eq!((lt1.seq(), lt1.len(), a.limited_sent), (end.0, 128, 128));
        assert_eq!((a.congestion.cwnd(), a.rto_deadline), (cwnd, rto));
        no_tx(&mut a, 202);

        // 3. Contained D-SACK-only repeat of already-SACKed block AND forged future SACK > new HighData
        //    MUST NOT arm limited_pending or emit output.
        for (idx, blocks) in [
            &[(s_u(una, 140), s_u(una, 200)), (s_u(una, 128), s_u(una, 256))][..],
            &[(s_u(end, 128), s_u(end, 256))][..],
        ]
        .into_iter()
        .enumerate()
        {
            let t = 210 + idx as u64 * 2;
            sack_ack(&mut a, t, una, blocks);
            assert!(
                !a.limited_pending && a.duplicate_acks == 1 && a.limited_sent == 128,
                "iss={iss} post-lt1 case={idx}: contained D-SACK / future SACK MUST NOT arm LT"
            );
            no_tx(&mut a, t + 1);
            assert_eq!((a.congestion.cwnd(), a.rto_deadline), (cwnd, rto));
        }

        // 4. Valid 2nd fresh SACK dupACK -> transmits 2nd fresh Limited Transmit segment at snd_nxt
        //    with cwnd and rto_deadline unchanged.
        sack_ack(&mut a, 220, una, &[(s_u(una, 256), s_u(una, 384))]);
        assert!(a.limited_pending && a.duplicate_acks == 2 && a.congestion.cwnd() == cwnd);
        let lt2 = tx(&mut a, 221);
        assert_eq!((lt2.seq(), lt2.len(), a.limited_sent), (s_u(end, 128), 128, 256));
        assert_eq!((a.congestion.cwnd(), a.rto_deadline), (cwnd, rto));
        no_tx(&mut a, 222);
    }
}

//= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
//= type=test
//= reason=Verifies non-AccECN reserved ACK rejection and synthetic discard roll back Last.ACK.sent so subsequent delayed-ACK segments preserve and echo the earliest unacknowledged TSval.
//# The exact rules on which TSval MUST be echoed are given in
//# Section 4.3.

//= https://www.rfc-editor.org/rfc/rfc7323#section-4.3
//= type=test
//= reason=Rejecting or synthetically discarding a reserved ACK on a default non-AccECN connection keeps Last.ACK.sent at the last actually transmitted ACK so the next segment cannot overwrite the earliest unacknowledged TSval.
//# Thus,
//# when delayed ACKs are in use, the receiver SHOULD reply with the
//# TSval field from the earliest unacknowledged segment.

//= https://www.rfc-editor.org/rfc/rfc7323#section-4.3
//= type=test
//= reason=Asserts Last.ACK.sent is rolled back on non-AccECN reject_reserved_output and synthetic discard, and committed only when accept_reserved_output succeeds.
//# TS.Recent holds a timestamp to be echoed in TSecr whenever a
//# segment is sent, and Last.ACK.sent holds the ACK field from the
//# last segment sent.  Last.ACK.sent will equal RCV.NXT except when
//# <ACK>s have been delayed.
#[test]
fn non_accecn_reserved_ack_rejection_and_synthetic_discard_restore_last_ack_sent() {
    let cfg = cfg_with(4096, 512, |c| {
        c.timestamps = true;
        c.ecn = false;
    });
    let (mut a, _) = pair(cfg, 100);
    assert!(a.timestamps && !a.accecn);
    let mut buf = [0u8; 1500];
    let (s0, ak) = (a.receive.next(), a.snd_nxt);
    assert_eq!(a.last_ack_sent, s0);

    // 1. Reject reserved pure ACK: Last.ACK.sent must roll back to s0 so seg 2 cannot overwrite TS.Recent=10.
    timestamp_input(&mut a, 1_000, s0, ak, ACK, Some((10, 0)), b"abcd");
    assert_eq!((a.ts_recent, a.last_ack_sent, a.receive.next()), (10, s0, s_add(s0, 4)));
    let dl1 = a.ack_deadline.unwrap();
    a.timeout(dl1).unwrap();
    assert!(a.transmit_selected(dl1, &mut buf, true).unwrap().is_some());
    assert_eq!(a.last_ack_sent, s_add(s0, 4));
    a.reject_reserved_output();
    assert_eq!(a.last_ack_sent, s0);

    timestamp_input(&mut a, dl1 + 1, s_add(s0, 4), ak, ACK, Some((20, 0)), b"efgh");
    assert_eq!((a.ts_recent, a.receive.next()), (10, s_add(s0, 8)));
    let ack1_at = a.ack_deadline.unwrap();
    a.timeout(ack1_at).unwrap();
    let ack1 = tx(&mut a, ack1_at);
    assert_eq!((ack1.ack(), ack1.o.timestamps.unwrap().1, a.last_ack_sent), (s_u(s0, 8), 10, s_add(s0, 8)));

    // 2. Synthetically discarded reserved pure ACK: Last.ACK.sent must roll back to s0+8 so seg 4 preserves TS.Recent=30.
    let s2 = s_add(s0, 8);
    timestamp_input(&mut a, ack1_at + 10, s2, ak, ACK, Some((30, 0)), b"ijkl");
    assert_eq!((a.ts_recent, a.last_ack_sent), (30, s2));
    let dl2 = a.ack_deadline.unwrap();
    a.timeout(dl2).unwrap();
    assert!(a.transmit_selected(dl2, &mut buf, true).unwrap().is_some());
    let mut d = a.cold.last_departure.unwrap();
    a.with_local_tx(|c, pool| c.accept_synthetically_discarded_output_in(pool, dl2, &mut d, 0, 0, true));
    assert_eq!(a.last_ack_sent, s2);

    timestamp_input(&mut a, dl2 + 1, s_add(s2, 4), ak, ACK, Some((40, 0)), b"mnop");
    assert_eq!((a.ts_recent, a.receive.next()), (30, s_add(s2, 8)));
    let ack2_at = a.ack_deadline.unwrap();
    a.timeout(ack2_at).unwrap();
    let ack2 = tx(&mut a, ack2_at);
    assert_eq!((ack2.ack(), ack2.o.timestamps.unwrap().1, a.last_ack_sent), (s_u(s2, 8), 30, s_add(s2, 8)));

    // 3. Accepted reserved pure ACK commits Last.ACK.sent = s2+12 so seg 6 updates TS.Recent to 60.
    let s4 = s_add(s2, 8);
    timestamp_input(&mut a, ack2_at + 10, s4, ak, ACK, Some((50, 0)), b"qrst");
    let dl3 = a.ack_deadline.unwrap();
    a.timeout(dl3).unwrap();
    assert!(a.transmit_selected(dl3, &mut buf, true).unwrap().is_some());
    let mut d = a.cold.last_departure.unwrap();
    a.accept_reserved_output(dl3, &mut d, 0, 0, true).unwrap();
    assert_eq!(a.last_ack_sent, s_add(s4, 4));
    timestamp_input(&mut a, dl3 + 1, s_add(s4, 4), ak, ACK, Some((60, 0)), b"uvwx");
    assert_eq!(a.ts_recent, 60);
}

//= https://www.rfc-editor.org/rfc/rfc7323#section-4.3
//= type=test
//= reason=Verifies SYN-RECEIVED retransmitted bare SYN and held TIME-WAIT retransmitted FIN+ACK execute Rule (2) to refresh ts_recent/ts_latest/ts_recent_at and echo updated TSecr, while rejecting stale PAWS SYN and RFC 5961 out-of-range TIME-WAIT ACKs without mutating TS state.
//# SEG.TSval >= TS.Recent and SEG.SEQ <= Last.ACK.sent
//#
//# then SEG.TSval is copied to TS.Recent; otherwise, it is ignored.

//= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
//= type=test
//= reason=Verifies synchronized SYN-RECEIVED retransmitted bare SYN and held TIME-WAIT retransmitted FIN+ACK run Rule R3 before returning and reject stale TSval / out-of-range ACK cleanly.
//# R3)  If an arriving segment satisfies SEG.TSval >= TS.Recent and
//# SEG.SEQ <= Last.ACK.sent (see Section 4.3), then record its
//# timestamp in TS.Recent.
#[test]
fn syn_received_retransmitted_syn_and_time_wait_retransmitted_fin_update_ts_recent() {
    let cfg = cfg_with(4096, 512, |c| {
        c.timestamps = true;
        c.timestamp_granularity = TimestampGranularity::Milliseconds;
    });

    // Part 1: SYN-RECEIVED retransmitted bare <SYN> refreshes ts_recent/ts_latest/ts_recent_at and SYN-ACK echo.
    let mut a = Connection::active(tuple(), cfg.clone(), 500, 100_000).unwrap();
    let syn1 = tx(&mut a, 100_000);
    let ts1 = syn1.o.timestamps.unwrap().0;
    assert_eq!(ts1, 100);
    let mut b = Connection::passive(
        reverse(tuple()),
        cfg.clone(),
        900,
        100_000,
        &wire::parse(ip(tuple()), &syn1.raw).unwrap(),
    )
    .unwrap();
    let sa1 = tx(&mut b, 100_000);
    assert_eq!((b.state, b.ts_recent, b.ts_latest, b.ts_recent_at, sa1.o.timestamps.unwrap().1), (State::SynReceived, 100, 100, 100_000, 100));

    // Stale retransmitted bare <SYN> fails PAWS and leaves TS state unchanged.
    let irs = Seq(syn1.seq());
    timestamp_input(&mut b, 110_000, irs, Seq(0), SYN, Some((99, 0)), b"");
    assert_eq!((b.dropped, b.ts_recent, b.ts_latest, b.ts_recent_at), (Some(DropReason::TcpRfc7323Paws), 100, 100, 100_000));
    let _ = drain_pkts(&mut b, 110_000);

    // PAWS-valid retransmitted bare <SYN> with TSval=150 updates ts_recent/ts_latest/ts_recent_at and retransmitted <SYN,ACK> echoes 150.
    timestamp_input(&mut b, 150_000, irs, Seq(0), SYN, Some((150, 0)), b"");
    assert_eq!((b.state, b.ts_recent, b.ts_latest, b.ts_recent_at), (State::SynReceived, 150, 150, 150_000));
    let sa2 = tx(&mut b, 150_000);
    assert_eq!((sa2.flags(), sa2.o.timestamps.unwrap().1), (SYN | ACK, 150));

    // Part 2: Held Connection TIME-WAIT retransmitted <FIN,ACK> enforces RFC 5961 §5.2 ACK range and updates ts_recent/ts_recent_at.
    let (mut c1, mut c2) = pair(cfg, 1000);
    c1.shutdown().unwrap();
    let _ = del_p(&mut c1, &mut c2, 50_000);
    c2.shutdown().unwrap();
    let _ = del_p(&mut c2, &mut c1, 60_000);
    let _ = del_p(&mut c1, &mut c2, 70_000);
    assert_eq!(c1.state, State::TimeWait);
    let (base_ts, base_at, base_dl, rcv_nxt, snd_nxt, ack_min) = (
        c1.ts_recent,
        c1.ts_recent_at,
        c1.time_wait_deadline.unwrap(),
        c1.receive.next(),
        c1.snd_nxt,
        c1.ack_min_peek(),
    );

    // Out-of-range ACKs on retransmitted <FIN,ACK> drop with challenge ACK and leave TS/deadline unchanged.
    timestamp_input(&mut c1, 80_000, s_add(rcv_nxt, u32::MAX), s_add(snd_nxt, 1), FIN | ACK, Some((base_ts.wrapping_add(90), 0)), b"");
    assert_eq!(
        (c1.dropped, c1.challenge_ack_pending, c1.ts_recent, c1.ts_latest, c1.ts_recent_at, c1.time_wait_deadline),
        (Some(DropReason::TcpAckUnsentData), true, base_ts, base_ts, base_at, Some(base_dl))
    );
    let ch1 = tx(&mut c1, 80_000);
    assert_eq!(ch1.o.timestamps.unwrap().1, base_ts);

    timestamp_input(&mut c1, 81_000, s_add(rcv_nxt, u32::MAX), s_add(ack_min, u32::MAX), FIN | ACK, Some((base_ts.wrapping_add(91), 0)), b"");
    assert_eq!(
        (c1.dropped, c1.challenge_ack_pending, c1.ts_recent, c1.ts_latest, c1.ts_recent_at, c1.time_wait_deadline),
        (Some(DropReason::TcpTooOldAck), true, base_ts, base_ts, base_at, Some(base_dl))
    );
    let ch2 = tx(&mut c1, 81_000);
    assert_eq!(ch2.o.timestamps.unwrap().1, base_ts);

    // Valid-ACK retransmitted <FIN,ACK> refreshes ts_recent, ts_latest, ts_recent_at, restarts TIME-WAIT deadline, and echoes updated TSecr.
    let new_ts = base_ts.wrapping_add(50);
    timestamp_input(&mut c1, 90_000, s_add(rcv_nxt, u32::MAX), snd_nxt, FIN | ACK, Some((new_ts, 0)), b"");
    assert_eq!((c1.ts_recent, c1.ts_latest, c1.ts_recent_at), (new_ts, new_ts, 90_000));
    assert!(c1.time_wait_deadline.unwrap() > base_dl);
    let tw_ack = tx(&mut c1, 90_000);
    assert_eq!(tw_ack.o.timestamps.unwrap().1, new_ts);
}

/// Several segments that one step takes in are answered together, so the ACKs must come out as if
/// each had been answered as it arrived, without those that a later segment has made pointless.
#[test]
//= https://www.rfc-editor.org/rfc/rfc5681#section-4.2
//= type=test
//= reason=Segments beyond a gap that arrive in one step get one duplicate ACK each, with and without SACK, so that three of them make the peer resend; once the gap is filled the new number is told once.
//# To trigger the fast retransmit algorithm, the receiver SHOULD send an immediate
//# duplicate ACK when it receives a data segment above a gap in the sequence space.
fn segments_of_one_step_get_the_acks_they_would_get_one_by_one() {
    let run = |l, r| vec![(l, r)];
    for sack in [true, false] {
        for (segments, order, expected, resent) in [
            // One per segment while the gap is open, and the peer resends what is missing.
            (4, &[1usize, 2, 3][..], vec![(0, run(128, 512)); 3], true),
            // The gap is filled: nothing is left to report.
            (4, &[1, 2, 3, 0], vec![(512, vec![])], false),
            (4, &[3, 2, 1, 0], vec![(512, vec![])], false),
            // Another gap is still open: one ACK tells the new number and what lies beyond it.
            (4, &[1, 3, 0], vec![(256, run(384, 512))], false),
            // A gap that opens after the fill has its own duplicate ACK.
            (4, &[1, 0, 3], vec![(256, run(384, 512)); 2], false),
            // The last segment carries a FIN.
            (3, &[1, 2, 0], vec![(385, vec![])], false),
        ] {
            let (mut a, mut b) = pair(ConnectionConfig { sack, ..sack_config(128) }, u32::MAX - 200);
            a.write(&vec![1; segments * 128]).unwrap();
            if segments == 3 { a.shutdown().unwrap(); }
            let sent = drain_pkts(&mut a, 40);
            assert_eq!(sent.len(), segments);
            let base = Seq(sent[0].seq());
            for &i in order { in_pkt(&mut b, 50, &sent[i]); }
            let acks = drain_pkts(&mut b, 51);
            let told: Vec<_> = acks.iter().map(|x| {
                let blocks = x.o.sack_blocks.iter().flatten().map(|&(l, r)| (Seq(l).distance_from(base), Seq(r).distance_from(base)));
                (Seq(x.ack()).distance_from(base), blocks.collect::<Vec<_>>())
            }).collect();
            let expected: Vec<_> = expected.into_iter().map(|(ack, blocks)| (ack, if sack { blocks } else { vec![] })).collect();
            assert_eq!(told, expected, "sack {sack}, segments in the order {order:?}");
            for x in &acks { in_pkt(&mut a, 52, x); }
            assert_eq!(drain_pkts(&mut a, 53).iter().any(|x| x.seq() == base.0 && x.len() == 128), resent, "sack {sack}, {order:?}");
        }
    }
    // Six runs are left when the first gap is filled, more than one ACK can hold: each gets its report.
    let (mut a, _) = pair(sack_config(128), u32::MAX - 100);
    let (next, una) = (a.receive.next(), a.snd_una);
    for o in [10, 30, 50, 70, 90, 110, 130, 0] { inject_sack(&mut a, 40, s_add(next, o), una, ACK, 8192, &[1; 10], &[]); }
    let acks = drain_pkts(&mut a, 41);
    assert!(acks.iter().all(|x| x.ack() == s_u(next, 20)));
    let mut firsts: Vec<_> = acks.iter().map(|x| Seq(x.o.sack_blocks[0].unwrap().0).distance_from(next)).collect();
    firsts.sort_unstable();
    assert_eq!(firsts, [30, 50, 70, 90, 110, 130]);
    // A run of several segments needs one report too, and takes none from the others.
    let (mut a, _) = pair(sack_config(128), u32::MAX - 100);
    let (next, una) = (a.receive.next(), a.snd_una);
    for o in [20, 30, 40, 50, 70, 90, 110, 130, 150, 0] { inject_sack(&mut a, 40, s_add(next, o), una, ACK, 8192, &[1; 10], &[]); }
    let acks = drain_pkts(&mut a, 41);
    let mut firsts: Vec<_> = acks.iter().map(|x| Seq(x.o.sack_blocks[0].unwrap().0).distance_from(next)).collect();
    firsts.sort_unstable();
    assert_eq!(firsts, [20, 70, 90, 110, 130, 150]);
    // They are told now: with the next gap filled only the run that is new is reported, by the ACK of the number.
    for (o, len) in [(170, 10), (10, 10)] { inject_sack(&mut a, 42, s_add(next, o), una, ACK, 8192, &[1; 10][..len], &[]); }
    let acks = drain_pkts(&mut a, 43);
    assert_eq!(acks.iter().map(|x| (x.ack(), x.o.sack_blocks[0])).collect::<Vec<_>>(), [(s_u(next, 60), Some((s_u(next, 170), s_u(next, 180))))]);
}

/// Both ends have a gap, their windows may be full, and nobody reads: duplicate ACKs answer data only,
/// so what one step owes is sent once and the ends fall silent.
#[test]
fn duplicate_acks_beyond_a_gap_start_no_exchange_of_acks() {
    for (sack, full) in [(true, false), (false, false), (true, true), (false, true)] {
        let mut cfg = ConnectionConfig { sack, ..sack_config(128) };
        if full { cfg.receive_capacity = 512; }
        let (mut a, mut b) = pair(cfg, u32::MAX - 300);
        // Behind a full window more data waits, for which the ends probe.
        let len = if full { 640 } else { 512 };
        a.write(&vec![1; len]).unwrap(); b.write(&vec![2; len]).unwrap();
        let (from_a, from_b) = (drain_pkts(&mut a, 40), drain_pkts(&mut b, 40));
        assert!(from_a.len() == 4 && from_b.len() == 4);
        for i in 1..4 { in_pkt(&mut b, 50, &from_a[i]); in_pkt(&mut a, 50, &from_b[i]); }
        // At one instant, so that no timer helps to end it.
        let (mut data, mut acks, mut quiet) = (0, 0, false);
        for _ in 0..50 {
            let (x, y) = (drain_pkts(&mut a, 51), drain_pkts(&mut b, 51));
            quiet = x.is_empty() && y.is_empty();
            for p in x.iter().chain(&y) { if p.p.is_empty() { acks += 1; } else { data += 1; } }
            for p in &x { in_pkt(&mut b, 51, p); }
            for p in &y { in_pkt(&mut a, 51, p); }
            if quiet { break; }
        }
        assert!(quiet && data >= 2 && acks <= 6 + data, "sack {sack}, full {full}: {data} data segments, {acks} ACKs, quiet {quiet}");
        assert!((a.receive_window() == 0) == full && (b.receive_window() == 0) == full);
        // A minute with timers: nothing, or probes of the full windows and their answers.
        let mut later = 0;
        for ms in 1..60_000u64 {
            let now = 51 + ms * 1_000;
            for c in [&mut a, &mut b] { if c.next_deadline().is_some_and(|d| d <= now) { c.timeout(now).unwrap(); } }
            let (x, y) = (drain_pkts(&mut a, now), drain_pkts(&mut b, now));
            later += x.len() + y.len();
            for p in &x { in_pkt(&mut b, now, p); }
            for p in &y { in_pkt(&mut a, now, p); }
        }
        assert!(if full { (1..=40).contains(&later) } else { later == 0 }, "sack {sack}, full {full}: {later} packets in a minute");
    }
}
