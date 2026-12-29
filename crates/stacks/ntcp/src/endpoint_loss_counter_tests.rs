extern crate std;
use super::*;
use crate::LossCounters;
use crate::test_support::{addr4, drain_endpoint, gso_limits, ip_meta, make_endpoint, v4};
use std::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Output { Direct, Reserved, Grouped }

const OUTPUTS: [Output; 3] = [Output::Direct, Output::Reserved, Output::Grouped];
const HOP: Instant = 1_000;
const SEG: usize = 988;

fn cut(e: &Endpoint, group: crate::TransmitGroup) -> Vec<Vec<u8>> {
    let view = e.transmit_group(group).unwrap();
    let payload: Vec<u8> = e.with_transmit_group_parts(group, |ps| ps.iter().flat_map(|p| p.bytes()).copied().collect()).unwrap();
    assert_eq!(payload.len(), view.payload_len); let size = view.segment_payload_len;
    (0..view.segment_count).map(|n| {
        let mut h = view.header; h.sequence = h.sequence.wrapping_add((n * size) as u32);
        if n + 1 != view.segment_count { h.flags &= !(wire::PSH | wire::FIN); }
        if n != 0 { h.flags &= !wire::CWR; }
        let mut out = [0; 2048];
        let len = wire::encode(view.packet.ip, h, view.options, &payload[n * size..((n + 1) * size).min(payload.len())], &mut out).unwrap();
        out[..len].to_vec()
    }).collect()
}

struct Run {
    a: Endpoint, b: Endpoint, l: ListenerId, client: ConnectionId, server: Option<ConnectionId>,
    output: Output, now: Instant, from_a: Vec<Vec<u8>>, from_b: Vec<Vec<u8>>, answers: Vec<Vec<u8>>,
    groups: usize, received: Vec<u8>, refuse: Option<(usize, crate::DropReason)>,
}

impl Run {
    fn new(output: Output, adjust: impl Fn(&mut ConnectionConfig)) -> Self {
        let mut cc = ConnectionConfig { mss: 1000, nagle: false, sack: true, rack: true, tlp: true, prr: true, prr_pacing: false, timestamps: true, initial_window: crate::InitialWindow::Iw10, send_capacity: 32_768, receive_capacity: 32_768, ..Default::default() };
        adjust(&mut cc);
        let cfg = EndpointConfig { max_connections: 4, max_listeners: 2, connection: cc, ..Default::default() };
        let (mut a, mut b) = (make_endpoint(cfg.clone(), 1, 0), make_endpoint(cfg, 1, 0));
        match output { Output::Direct => {} Output::Reserved => a.enable_output_reservations().unwrap(), Output::Grouped => a.enable_output_reservations_with_gso(1, crate::GsoLimits { max_bytes: 8000, max_segments: 8 }).unwrap() }
        let (l, client) = (b.listen(addr4(2, 8080), 4).unwrap(), a.connect(0, addr4(1, 40000), addr4(2, 8080)).unwrap());
        Self { a, b, l, client, server: None, output, now: 0, from_a: Vec::new(), from_b: Vec::new(), answers: Vec::new(), groups: 0, received: Vec::new(), refuse: None }
    }
    fn established(output: Output, adjust: impl Fn(&mut ConnectionConfig)) -> Self {
        let mut r = Self::new(output, adjust); r.run(|_| false, |_| false, |r| r.server.is_some() && r.a.transport_info(r.client).unwrap().state == State::Established); r
    }
    fn poll_a(&mut self) -> Vec<Vec<u8>> {
        if self.output == Output::Direct { return drain_endpoint(&mut self.a, self.now).into_iter().map(|(_, b)| b).collect(); }
        let (mut out, mut wire) = ([0; 2048], Vec::new());
        while let (poll, Some(att)) = self.a.poll_reserved_transmit_for(self.now, self.client, &mut out, 16).unwrap() {
            let p = poll.packet.unwrap();
            if let Some((n, reason)) = self.refuse && n == self.from_a.len() + wire.len() {
                assert!(self.a.discard_unsubmitted(self.now, att, None, reason).unwrap() && !self.a.is_output_reserved(self.client));
                wire.push(out[..p.len].to_vec()); continue;
            }
            if self.output == Output::Grouped && let Some(g) = self.a.prepare_transmit_group(att, gso_limits()).unwrap() {
                wire.extend(cut(&self.a, g)); self.groups += 1; assert!(self.a.accept_transmit_group(self.now, g).unwrap());
            } else { wire.push(out[..p.len].to_vec()); assert!(self.a.accept_transmit(self.now, att).unwrap()); }
        }
        wire
    }
    fn poll_b(&mut self) -> Vec<Vec<u8>> { drain_endpoint(&mut self.b, self.now).into_iter().map(|(_, b)| b).collect() }
    fn run(&mut self, mut lose_a: impl FnMut(usize) -> bool, mut lose_b: impl FnMut(usize) -> bool, done: impl Fn(&Self) -> bool) {
        let (ab, ba) = (ip_meta(v4(1), v4(2)), ip_meta(v4(2), v4(1)));
        for _ in 0..10_000 {
            if self.server.is_none() { self.server = self.b.accept(self.l).ok(); }
            if let Some(s) = self.server { let mut buf = [0; 4096]; while let Ok(n) = self.b.read(s, &mut buf) && n != 0 { self.received.extend_from_slice(&buf[..n]); } }
            if done(self) { return; }
            for e in [&mut self.a, &mut self.b] { if e.next_deadline().is_some_and(|at| at <= self.now) { e.on_timeout(self.now, 16).unwrap(); } }
            let (from_a, mut from_b) = (self.poll_a(), core::mem::take(&mut self.answers)); from_b.extend(self.poll_b());
            if from_a.is_empty() && from_b.is_empty() { self.now = [self.a.next_deadline(), self.b.next_deadline()].into_iter().flatten().min().expect("idle").max(self.now); continue; }
            self.now += HOP;
            for seg in from_a { if !lose_a(self.from_a.len()) { self.b.input(self.now, ab, &seg).unwrap(); let ans = self.poll_b(); self.answers.extend(ans); } self.from_a.push(seg); }
            for seg in from_b { if !lose_b(self.from_b.len()) { self.a.input(self.now, ba, &seg).unwrap(); } self.from_b.push(seg); }
        }
        panic!("not done");
    }
    fn transfer(&mut self, len: usize, lose_a: impl FnMut(usize) -> bool, lose_b: impl FnMut(usize) -> bool) {
        let (data, start): (Vec<u8>, _) = ((0..len).map(|i| (i * 7) as u8).collect(), self.received.len());
        assert_eq!(self.a.write(self.client, &data).unwrap(), len); let end = start + len;
        self.run(lose_a, lose_b, |r| r.received.len() == end && r.a.send_progress(r.client).unwrap().acknowledged as usize == end);
        assert_eq!(self.received[start..], data[..]);
    }
    fn total_retrans(&self) -> u64 { self.a.transport_info(self.client).unwrap().total_retrans }
}

fn each_output(scenario: impl Fn(&mut Run), new: impl Fn(Output) -> Run) -> (LossCounters, LossCounters, u64) {
    let mut first: Option<(Vec<Vec<u8>>, LossCounters, LossCounters, u64)> = None;
    for output in OUTPUTS {
        let mut r = new(output); scenario(&mut r);
        let res = (r.from_a.clone(), r.a.loss_counters(), r.b.loss_counters(), r.total_retrans());
        assert_eq!(res.3, res.1.retransmitted_segments, "{output:?}");
        if let Some(f) = &first { assert_eq!(f, &res, "{output:?}"); } else { first = Some(res); }
    }
    let (_, a, b, total) = first.unwrap(); (a, b, total)
}

#[test]
fn loss_counters_across_outputs_timeouts_probes_sack_reno_and_lifetime() {
    let t = LossCounters { retransmitted_segments: 1, timeout_retransmitted_segments: 1, timeouts: 1, ..Default::default() };
    assert_eq!(each_output(|r| r.run(|n| n == 0, |n| n == 0, |r| r.server.is_some() && r.a.transport_info(r.client).unwrap().state == State::Established), |o| Run::new(o, |_| {})), (t, t, 1));
    let (a, b, total) = each_output(|r| { let s = r.from_a.len(); r.transfer(500, |n| (s..s + 3).contains(&n), |_| false); assert_eq!(r.from_a.len(), s + 4); }, |o| Run::established(o, |_| {}));
    assert_eq!((a, b, total), (LossCounters { retransmitted_segments: 3, timeout_retransmitted_segments: 2, timeouts: 2, loss_failures: 1, loss_probes: 1, ..Default::default() }, LossCounters::default(), 3));

    let (a, _, total) = each_output(|r| { let s = r.from_a.len(); r.transfer(2 * SEG, |n| n == s + 1, |_| false); assert_eq!(r.a.loss_counters().loss_probe_recoveries, 0); r.transfer(SEG, |_| false, |_| false); }, |o| Run::established(o, |_| {}));
    assert_eq!((a, total), (LossCounters { retransmitted_segments: 1, loss_probes: 1, loss_probe_recoveries: 1, ..Default::default() }, 1));
    let (a, _, total) = each_output(|r| { let acks = r.from_b.len(); r.transfer(SEG, |_| false, |n| n == acks); r.run(|_| false, |_| false, |r| r.a.loss_counters().dsack_received != 0); }, |o| Run::established(o, |_| {}));
    assert_eq!((a, total), (LossCounters { retransmitted_segments: 1, loss_probes: 1, dsack_received: 1, ..Default::default() }, 1));

    for rack in [false, true] {
        let (a, _, total) = each_output(|r| { let s = r.from_a.len(); r.transfer(6 * SEG, |n| n == s, |_| false); if r.output == Output::Grouped { assert_ne!(r.groups, 0); } }, |o| Run::established(o, |c| { c.rack = rack; c.tlp = rack; }));
        assert_eq!((a, total), (LossCounters { retransmitted_segments: 1, sack_recoveries: 1, ..Default::default() }, 1));
    }
    let (a, _, total) = each_output(|r| { let s = r.from_a.len(); r.transfer(6 * SEG, |n| n == s, |_| false); }, |o| Run::established(o, |c| { c.sack = false; c.rack = false; c.tlp = false; }));
    assert_eq!((a, total), (LossCounters { retransmitted_segments: 1, reno_recoveries: 1, ..Default::default() }, 1));

    let mut r = Run::established(Output::Direct, |_| {}); let sent = r.from_a.len();
    r.transfer(500, |n| (sent..sent + 3).contains(&n), |_| false); let counted = r.a.loss_counters(); assert_eq!(counted.timeouts, 2);
    r.a.abort(r.client).unwrap(); r.a.release(r.client).unwrap(); let now = r.now + HOP; r.a.poll_transmit(now, &mut [0; 2048], 16).unwrap();
    assert_eq!(r.a.loss_counters(), counted); let second = r.a.connect(now, addr4(1, 40001), addr4(2, 8080)).unwrap();
    assert!(!drain_endpoint(&mut r.a, now).is_empty()); let dl = r.a.next_deadline().unwrap(); r.a.on_timeout(dl, 16).unwrap();
    assert!(!drain_endpoint(&mut r.a, dl).is_empty() && r.a.transport_info(second).unwrap().total_retrans == 1);
    assert_eq!(r.a.loss_counters(), LossCounters { retransmitted_segments: counted.retransmitted_segments + 1, timeout_retransmitted_segments: counted.timeout_retransmitted_segments + 1, timeouts: counted.timeouts + 1, ..counted });

    let (mut r, mut out) = (Run::established(Output::Reserved, |c| c.tlp = false), [0; 2048]);
    r.a.write(r.client, &[1; 500]).unwrap(); let att = r.a.poll_reserved_transmit_for(r.now, r.client, &mut out, 16).unwrap().1.unwrap();
    assert!(r.a.accept_transmit(r.now, att).unwrap());
    while r.a.loss_counters().timeouts == 0 { r.now = r.a.next_deadline().unwrap(); r.a.on_timeout(r.now, 16).unwrap(); }
    for sub in [false, true] {
        let att = r.a.poll_reserved_transmit_for(r.now, r.client, &mut out, 16).unwrap().1.unwrap(); assert_eq!(r.a.loss_counters().retransmitted_segments, 0);
        assert!(if sub { r.a.accept_transmit(r.now, att).unwrap() } else { r.a.reject_unsubmitted(att).unwrap() });
    }
    assert_eq!((r.a.loss_counters(), r.total_retrans()), (t, 1));
}

#[test]
fn refused_segments_follow_loss_probe_recovery_and_timeout_paths() {
    let check = |adjust: &dyn Fn(&mut ConnectionConfig), len: usize, nth: usize| -> LossCounters {
        let mut counters = None;
        for (reason, refusals) in [(crate::DropReason::NeighFailed, false), (crate::DropReason::NeighQueueFull, false), (crate::DropReason::NeighFailed, true)] {
            let (mut lost, mut refused) = (Run::established(Output::Reserved, adjust), Run::established(Output::Reserved, adjust));
            lost.a.set_local_transmit_refusals(refusals); refused.a.set_local_transmit_refusals(refusals);
            let sent = lost.from_a.len(); assert_eq!(refused.from_a, lost.from_a); refused.refuse = Some((sent + nth, reason));
            lost.transfer(len, |n| n == sent + nth, |_| false); refused.transfer(len, |n| n == sent + nth, |_| false);
            assert_eq!((&refused.from_a, &refused.from_b, refused.now, refused.a.loss_counters()), (&lost.from_a, &lost.from_b, lost.now, lost.a.loss_counters()), "{reason}");
            assert_eq!(std::format!("{:?}", refused.a.transport_info(refused.client).unwrap()), std::format!("{:?}", lost.a.transport_info(lost.client).unwrap()), "{reason}");
            assert_eq!((refused.a.drop_counts()[reason], refused.a.drop_counts().total(), lost.a.drop_counts().total()), (1, 1, 0));
            let c = lost.a.loss_counters(); assert!(counters.is_none_or(|f| f == c)); counters = Some(c);
        }
        counters.unwrap()
    };
    let c = check(&|_| {}, SEG, 0); assert_eq!((c.loss_probes, c.timeouts), (1, 0));
    let c = check(&|_| {}, 10 * SEG, 3); assert!(c.sack_recoveries == 1 && c.timeouts == 0 && c.retransmitted_segments >= 1);
    let c = check(&|c| c.tlp = false, SEG, 0); assert_eq!((c.timeouts, c.loss_probes), (1, 0));
}

/// Without a duplicate ACK or a SACK block a timeout counts in none of the five, nor does a duplicate
/// ACK from before an earlier timeout count again.
#[test]
fn timeout_without_sign_of_loss() {
    let (a, b, total) = each_output(
        |r| {
            let s = r.from_a.len();
            r.transfer(SEG, |n| n == s, |_| false);
        },
        |o| Run::established(o, |c| { c.tlp = false; }),
    );
    let expected = LossCounters {
        retransmitted_segments: 1,
        timeout_retransmitted_segments: 1,
        timeouts: 1,
        ..Default::default()
    };
    assert_eq!((a, b, total), (expected, LossCounters::default(), 1));

    // The first flight draws one duplicate ACK before its timeout, the second none.
    let (a, _, _) = each_output(
        |r| {
            r.transfer(SEG, |_| false, |_| false);
            let s1 = r.from_a.len();
            r.transfer(2 * SEG, |n| n == s1, |_| false);
            let s2 = r.from_a.len();
            r.transfer(SEG, |n| n == s2, |_| false);
        },
        |o| Run::established(o, |c| { c.sack = false; c.rack = false; c.tlp = false; }),
    );
    assert_eq!(a, LossCounters {
        retransmitted_segments: 2,
        timeout_retransmitted_segments: 2,
        timeouts: 2,
        reno_failures: 1,
        ..Default::default()
    });
}

/// After two duplicate ACKs, with SACK off and with our offer declined.
#[test]
fn timeout_reno_failures_after_duplicate_acks_without_sack() {
    let (a, b, total) = each_output(
        |r| {
            r.transfer(SEG, |_| false, |_| false);
            let s = r.from_a.len();
            r.transfer(3 * SEG, |n| n == s, |_| false);
        },
        |o| Run::established(o, |c| { c.sack = false; c.rack = false; c.tlp = false; }),
    );
    assert_eq!((a, b, total), (LossCounters {
        retransmitted_segments: 1,
        timeout_retransmitted_segments: 1,
        timeouts: 1,
        reno_failures: 1,
        ..Default::default()
    }, LossCounters::default(), 1));

    // The peer declines SACK.
    let cfg_a = ConnectionConfig { mss: 1000, nagle: false, sack: true, rack: true, tlp: false, prr: true, prr_pacing: false, timestamps: true, initial_window: crate::InitialWindow::Iw10, send_capacity: 32_768, receive_capacity: 32_768, ..Default::default() };
    let mut cfg_b = cfg_a.clone();
    (cfg_b.sack, cfg_b.rack, cfg_b.tlp) = (false, false, false);
    let ec = |c| EndpointConfig { max_connections: 4, max_listeners: 2, connection: c, ..Default::default() };
    let (mut a_ep, mut b_ep) = (make_endpoint(ec(cfg_a), 1, 0), make_endpoint(ec(cfg_b), 1, 0));
    let (l, client) = (b_ep.listen(addr4(2, 8080), 4).unwrap(), a_ep.connect(0, addr4(1, 40000), addr4(2, 8080)).unwrap());
    let mut r = Run { a: a_ep, b: b_ep, l, client, server: None, output: Output::Direct, now: 0, from_a: Vec::new(), from_b: Vec::new(), answers: Vec::new(), groups: 0, received: Vec::new(), refuse: None };
    r.run(|_| false, |_| false, |r| r.server.is_some() && r.a.transport_info(r.client).unwrap().state == State::Established);
    r.transfer(SEG, |_| false, |_| false);
    let s = r.from_a.len();
    r.transfer(3 * SEG, |n| n == s, |_| false);
    assert_eq!(r.a.loss_counters(), LossCounters {
        retransmitted_segments: 1,
        timeout_retransmitted_segments: 1,
        timeouts: 1,
        reno_failures: 1,
        ..Default::default()
    });
}

/// With a SACK block above SND.UNA, also if no duplicate ACK has come since SND.UNA moved.
#[test]
fn timeout_sack_failures_with_scoreboard_outside_recovery() {
    let (a, b, total) = each_output(
        |r| {
            let s = r.from_a.len();
            r.transfer(2 * SEG, |n| n == s, |_| false);
        },
        |o| Run::established(o, |c| { c.sack = true; c.rack = false; c.tlp = false; }),
    );
    assert_eq!((a, b, total), (LossCounters {
        retransmitted_segments: 1,
        timeout_retransmitted_segments: 1,
        timeouts: 1,
        sack_failures: 1,
        ..Default::default()
    }, LossCounters::default(), 1));

    let mut r = Run::established(Output::Direct, |c| { c.sack = true; c.rack = false; c.tlp = false; });
    let (ab, ba) = (ip_meta(v4(1), v4(2)), ip_meta(v4(2), v4(1)));
    assert_eq!(r.a.write(r.client, &[0x33; 3 * SEG]).unwrap(), 3 * SEG);
    let segs = r.poll_a();
    assert_eq!(segs.len(), 3);
    r.now += HOP;
    // Segment 1 is lost, and 2 arrives before 0: the ACK of 0 moves SND.UNA and repeats the block.
    for idx in [2usize, 0] {
        r.b.input(r.now, ab, &segs[idx]).unwrap();
        let acks = r.poll_b();
        assert_eq!(acks.len(), 1);
        r.now += HOP;
        r.a.input(r.now, ba, &acks[0]).unwrap();
    }
    assert_eq!(r.a.loss_counters().timeouts, 0);
    while r.a.loss_counters().timeouts == 0 {
        r.now = r.a.next_deadline().unwrap().max(r.now);
        r.a.on_timeout(r.now, 16).unwrap();
    }
    assert_eq!(r.a.loss_counters(), LossCounters {
        timeouts: 1,
        sack_failures: 1,
        ..Default::default()
    });
}

#[test]
fn timeout_reno_recovery_failures_during_fast_recovery() {
    let (a, b, total) = each_output(
        |r| {
            r.transfer(SEG, |_| false, |_| false);
            let s = r.from_a.len();
            // The first segment and its fast retransmit are lost.
            r.transfer(5 * SEG, |n| n == s || n == s + 5, |_| false);
        },
        |o| Run::established(o, |c| { c.sack = false; c.rack = false; c.tlp = false; }),
    );
    assert_eq!((a, b, total), (LossCounters {
        retransmitted_segments: 2,
        timeout_retransmitted_segments: 1,
        timeouts: 1,
        reno_recovery_failures: 1,
        reno_recoveries: 1,
        ..Default::default()
    }, LossCounters::default(), 2));
}

/// In a recovery by RFC 6675 and in one by RFC 8985.
#[test]
fn timeout_sack_recovery_failures_during_sack_recovery() {
    for rack in [false, true] {
        let (a, b, total) = each_output(
            |r| {
                let s = r.from_a.len();
                // The first segment and its fast retransmit are lost.
                r.transfer(5 * SEG, |n| n == s || n == s + 5, |_| false);
            },
            |o| Run::established(o, |c| { c.sack = true; c.rack = rack; c.tlp = false; }),
        );
        assert_eq!((a, b, total), (LossCounters {
            retransmitted_segments: 2,
            timeout_retransmitted_segments: 1,
            timeouts: 1,
            sack_recovery_failures: 1,
            sack_recoveries: 1,
            ..Default::default()
        }, LossCounters::default(), 2), "rack={rack}");
    }
}

/// While an earlier timeout isn't repaired: each backed-off expiry, of a SYN too, and a timeout after a
/// partial ACK, whatever duplicate ACKs or SACK blocks came since.
#[test]
fn timeout_loss_failures_on_backed_off_and_post_rto_partial_ack() {
    // Two SYNs are lost: the first expiry has seen no loss yet, the second is backed off.
    let (a, b, total) = each_output(
        |r| r.run(|n| n < 2, |_| false, |r| r.server.is_some() && r.a.transport_info(r.client).unwrap().state == State::Established),
        |o| Run::new(o, |_| {}),
    );
    assert_eq!((a, b, total), (LossCounters {
        retransmitted_segments: 2,
        timeout_retransmitted_segments: 2,
        timeouts: 2,
        loss_failures: 1,
        ..Default::default()
    }, LossCounters::default(), 2));

    // The same with a data segment that is lost three times.
    let (a, b, total) = each_output(
        |r| {
            let s = r.from_a.len();
            r.transfer(SEG, |n| (s..s + 3).contains(&n), |_| false);
            assert_eq!(r.from_a.len(), s + 4);
        },
        |o| Run::established(o, |c| { c.tlp = false; }),
    );
    assert_eq!((a, b, total), (LossCounters {
        retransmitted_segments: 3,
        timeout_retransmitted_segments: 3,
        timeouts: 3,
        loss_failures: 2,
        ..Default::default()
    }, LossCounters::default(), 3));

    for sack in [false, true] {
        let (a, b, _) = each_output(
            |r| {
                let s = r.from_a.len();
                // All three are lost. The timer resends 0, whose ACK is a partial one, then 1 is lost
                // again and 2 arrives.
                r.transfer(3 * SEG, |n| (s..s + 3).contains(&n) || n == s + 4, |_| false);
            },
            |o| Run::established(o, |c| { c.sack = sack; c.rack = false; c.tlp = false; c.frto = false; }),
        );
        assert_eq!((a.timeouts, a.loss_failures, a.sack_failures, a.reno_failures, a.sack_recovery_failures, a.reno_recovery_failures, b),
            (2, 1, 0, 0, 0, 0, LossCounters::default()), "sack={sack}");
    }
}
