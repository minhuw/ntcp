extern crate std;
use super::*;
use crate::LossCounters;
use crate::test_support::{addr4, drain_endpoint, gso_limits, ip_meta, make_endpoint, v4};
use std::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Output { Direct, Reserved, Grouped }

const OUTPUTS: [Output; 3] = [Output::Direct, Output::Reserved, Output::Grouped];
const HOP: Instant = 1_000;
const SEGMENT: usize = 988;

fn ab() -> IpMetadata { ip_meta(v4(1), v4(2)) }
fn ba() -> IpMetadata { ip_meta(v4(2), v4(1)) }

fn cut(endpoint: &Endpoint, group: crate::TransmitGroup) -> Vec<Vec<u8>> {
    let view = endpoint.transmit_group(group).unwrap();
    let payload = endpoint.with_transmit_group_parts(group, |parts| {
        let mut out = Vec::new();
        for p in parts { out.extend_from_slice(p.bytes()); }
        out
    }).unwrap();
    assert_eq!(payload.len(), view.payload_len);
    let size = view.segment_payload_len;
    (0..view.segment_count).map(|n| {
        let mut h = view.header;
        h.sequence = h.sequence.wrapping_add((n * size) as u32);
        if n + 1 != view.segment_count { h.flags &= !(wire::PSH | wire::FIN); }
        if n != 0 { h.flags &= !wire::CWR; }
        let mut out = [0; 2048];
        let len = wire::encode(view.packet.ip, h, view.options, &payload[n * size..((n + 1) * size).min(payload.len())], &mut out).unwrap();
        out[..len].to_vec()
    }).collect()
}

struct Run {
    a: Endpoint,
    b: Endpoint,
    listener: ListenerId,
    client: ConnectionId,
    server: Option<ConnectionId>,
    output: Output,
    now: Instant,
    from_a: Vec<Vec<u8>>,
    from_b: Vec<Vec<u8>>,
    answers: Vec<Vec<u8>>,
    groups: usize,
    received: Vec<u8>,
    refuse: Option<(usize, crate::DropReason)>,
}

impl Run {
    fn new(output: Output, adjust: impl Fn(&mut ConnectionConfig)) -> Self {
        let mut cc = ConnectionConfig {
            mss: 1000, nagle: false, sack: true, rack: true, tlp: true, prr: true,
            prr_pacing: false, timestamps: true, initial_window: crate::InitialWindow::Iw10,
            send_capacity: 32_768, receive_capacity: 32_768, ..ConnectionConfig::default()
        };
        adjust(&mut cc);
        let cfg = EndpointConfig { max_connections: 4, max_listeners: 2, connection: cc, ..EndpointConfig::default() };
        let (mut a, mut b) = (make_endpoint(cfg.clone(), 1, 0), make_endpoint(cfg, 1, 0));
        match output {
            Output::Direct => {}
            Output::Reserved => a.enable_output_reservations().unwrap(),
            Output::Grouped => a.enable_output_reservations_with_gso(1, crate::GsoLimits { max_bytes: 8000, max_segments: 8 }).unwrap(),
        }
        let listener = b.listen(addr4(2, 8080), 4).unwrap();
        let client = a.connect(0, addr4(1, 40000), addr4(2, 8080)).unwrap();
        Self { a, b, listener, client, server: None, output, now: 0, from_a: Vec::new(), from_b: Vec::new(), answers: Vec::new(), groups: 0, received: Vec::new(), refuse: None }
    }

    fn established(output: Output, adjust: impl Fn(&mut ConnectionConfig)) -> Self {
        let mut run = Self::new(output, adjust);
        run.run(|_| false, |_| false, |r| r.server.is_some() && r.a.transport_info(r.client).unwrap().state == State::Established);
        run
    }

    fn poll_a(&mut self) -> Vec<Vec<u8>> {
        if self.output == Output::Direct {
            return drain_endpoint(&mut self.a, self.now).into_iter().map(|(_, b)| b).collect();
        }
        let mut out = [0; 2048];
        let mut wire = Vec::new();
        while let (poll, Some(attempt)) = self.a.poll_reserved_transmit_for(self.now, self.client, &mut out, 16).unwrap() {
            let p = poll.packet.unwrap();
            if let Some((n, reason)) = self.refuse && n == self.from_a.len() + wire.len() {
                assert!(self.a.discard_unsubmitted(self.now, attempt, None, reason).unwrap());
                assert!(!self.a.is_output_reserved(self.client));
                wire.push(out[..p.len].to_vec());
                continue;
            }
            if self.output == Output::Grouped && let Some(group) = self.a.prepare_transmit_group(attempt, gso_limits()).unwrap() {
                wire.extend(cut(&self.a, group));
                self.groups += 1;
                assert!(self.a.accept_transmit_group(self.now, group).unwrap());
            } else {
                wire.push(out[..p.len].to_vec());
                assert!(self.a.accept_transmit(self.now, attempt).unwrap());
            }
        }
        wire
    }

    fn poll_b(&mut self) -> Vec<Vec<u8>> {
        drain_endpoint(&mut self.b, self.now).into_iter().map(|(_, b)| b).collect()
    }

    fn run(&mut self, mut lose_a: impl FnMut(usize) -> bool, mut lose_b: impl FnMut(usize) -> bool, done: impl Fn(&Self) -> bool) {
        for _ in 0..10_000 {
            if self.server.is_none() { self.server = self.b.accept(self.listener).ok(); }
            if let Some(server) = self.server {
                let mut buf = [0; 4096];
                while let Ok(n) = self.b.read(server, &mut buf) && n != 0 {
                    self.received.extend_from_slice(&buf[..n]);
                }
            }
            if done(self) { return; }
            for e in [&mut self.a, &mut self.b] {
                if e.next_deadline().is_some_and(|at| at <= self.now) { e.on_timeout(self.now, 16).unwrap(); }
            }
            let from_a = self.poll_a();
            let mut from_b = core::mem::take(&mut self.answers);
            from_b.extend(self.poll_b());
            if from_a.is_empty() && from_b.is_empty() {
                self.now = [self.a.next_deadline(), self.b.next_deadline()].into_iter().flatten().min().expect("idle before done").max(self.now);
                continue;
            }
            self.now += HOP;
            for seg in from_a {
                if !lose_a(self.from_a.len()) {
                    self.b.input(self.now, ab(), &seg).unwrap();
                    let ans = self.poll_b();
                    self.answers.extend(ans);
                }
                self.from_a.push(seg);
            }
            for seg in from_b {
                if !lose_b(self.from_b.len()) { self.a.input(self.now, ba(), &seg).unwrap(); }
                self.from_b.push(seg);
            }
        }
        panic!("not done");
    }

    fn transfer(&mut self, len: usize, lose_a: impl FnMut(usize) -> bool, lose_b: impl FnMut(usize) -> bool) {
        let data: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
        let start = self.received.len();
        assert_eq!(self.a.write(self.client, &data).unwrap(), len);
        let end = start + len;
        self.run(lose_a, lose_b, |r| r.received.len() == end && r.a.send_progress(r.client).unwrap().acknowledged as usize == end);
        assert_eq!(self.received[start..], data[..]);
    }

    fn total_retrans(&self) -> u64 { self.a.transport_info(self.client).unwrap().total_retrans }
}

fn each_output(scenario: impl Fn(&mut Run), new: impl Fn(Output) -> Run) -> (LossCounters, LossCounters, u64) {
    let mut first: Option<(Vec<Vec<u8>>, LossCounters, LossCounters, u64)> = None;
    for output in OUTPUTS {
        let mut run = new(output);
        scenario(&mut run);
        let res = (run.from_a.clone(), run.a.loss_counters(), run.b.loss_counters(), run.total_retrans());
        assert_eq!(res.3, res.1.retransmitted_segments, "{output:?}");
        if let Some(f) = &first { assert_eq!(f, &res, "{output:?}"); } else { first = Some(res); }
    }
    let (_, a, b, total) = first.unwrap();
    (a, b, total)
}

#[test]
fn handshake_and_backed_off_timeouts_count_retransmissions() {
    let (a, b, total) = each_output(
        |r| r.run(|n| n == 0, |n| n == 0, |r| r.server.is_some() && r.a.transport_info(r.client).unwrap().state == State::Established),
        |o| Run::new(o, |_| {}),
    );
    let t = LossCounters { retransmitted_segments: 1, timeout_retransmitted_segments: 1, timeouts: 1, ..Default::default() };
    assert_eq!((a, b, total), (t, t, 1));

    let (a, b, total) = each_output(
        |r| {
            let sent = r.from_a.len();
            r.transfer(500, |n| (sent..sent + 3).contains(&n), |_| false);
            assert_eq!(r.from_a.len(), sent + 4);
        },
        |o| Run::established(o, |_| {}),
    );
    assert_eq!(a, LossCounters { retransmitted_segments: 3, timeout_retransmitted_segments: 2, timeouts: 2, loss_probes: 1, ..Default::default() });
    assert_eq!((b, total), (LossCounters::default(), 3));
}

#[test]
fn loss_probe_repair_and_needless_probe_dsack() {
    let (a, _, total) = each_output(
        |r| {
            let sent = r.from_a.len();
            r.transfer(2 * SEGMENT, |n| n == sent + 1, |_| false);
            assert_eq!(r.a.loss_counters().loss_probe_recoveries, 0);
            r.transfer(SEGMENT, |_| false, |_| false);
        },
        |o| Run::established(o, |_| {}),
    );
    assert_eq!((a, total), (LossCounters { retransmitted_segments: 1, loss_probes: 1, loss_probe_recoveries: 1, ..Default::default() }, 1));

    let (a, _, total) = each_output(
        |r| {
            let acks = r.from_b.len();
            r.transfer(SEGMENT, |_| false, |n| n == acks);
            r.run(|_| false, |_| false, |r| r.a.loss_counters().dsack_received != 0);
        },
        |o| Run::established(o, |_| {}),
    );
    assert_eq!((a, total), (LossCounters { retransmitted_segments: 1, loss_probes: 1, dsack_received: 1, ..Default::default() }, 1));
}

#[test]
fn sack_and_newreno_recovery_entries_count() {
    for rack in [false, true] {
        let (a, _, total) = each_output(
            |r| {
                let sent = r.from_a.len();
                r.transfer(6 * SEGMENT, |n| n == sent, |_| false);
                if r.output == Output::Grouped { assert_ne!(r.groups, 0); }
            },
            |o| Run::established(o, |c| { c.rack = rack; c.tlp = rack; }),
        );
        assert_eq!((a, total), (LossCounters { retransmitted_segments: 1, sack_recoveries: 1, ..Default::default() }, 1));
    }

    let (a, _, total) = each_output(
        |r| { let sent = r.from_a.len(); r.transfer(6 * SEGMENT, |n| n == sent, |_| false); },
        |o| Run::established(o, |c| { c.sack = false; c.rack = false; c.tlp = false; }),
    );
    assert_eq!((a, total), (LossCounters { retransmitted_segments: 1, reno_recoveries: 1, ..Default::default() }, 1));
}

#[test]
fn counts_outlive_connection_and_unsubmitted_retransmissions_do_not_count() {
    let mut run = Run::established(Output::Direct, |_| {});
    let sent = run.from_a.len();
    run.transfer(500, |n| (sent..sent + 3).contains(&n), |_| false);
    let counted = run.a.loss_counters();
    assert_eq!(counted.timeouts, 2);
    run.a.abort(run.client).unwrap();
    run.a.release(run.client).unwrap();
    let now = run.now + HOP;
    run.a.poll_transmit(now, &mut [0; 2048], 16).unwrap();
    assert_eq!(run.a.loss_counters(), counted);
    let second = run.a.connect(now, addr4(1, 40001), addr4(2, 8080)).unwrap();
    assert!(!drain_endpoint(&mut run.a, now).is_empty());
    let deadline = run.a.next_deadline().unwrap();
    run.a.on_timeout(deadline, 16).unwrap();
    assert!(!drain_endpoint(&mut run.a, deadline).is_empty());
    assert_eq!(run.a.transport_info(second).unwrap().total_retrans, 1);
    assert_eq!(run.a.loss_counters(), LossCounters {
        retransmitted_segments: counted.retransmitted_segments + 1,
        timeout_retransmitted_segments: counted.timeout_retransmitted_segments + 1,
        timeouts: counted.timeouts + 1,
        ..counted
    });

    let mut run = Run::established(Output::Reserved, |c| c.tlp = false);
    let mut out = [0; 2048];
    run.a.write(run.client, &[1; 500]).unwrap();
    let attempt = run.a.poll_reserved_transmit_for(run.now, run.client, &mut out, 16).unwrap().1.unwrap();
    assert!(run.a.accept_transmit(run.now, attempt).unwrap());
    while run.a.loss_counters().timeouts == 0 {
        run.now = run.a.next_deadline().unwrap();
        run.a.on_timeout(run.now, 16).unwrap();
    }
    for submitted in [false, true] {
        let attempt = run.a.poll_reserved_transmit_for(run.now, run.client, &mut out, 16).unwrap().1.unwrap();
        assert_eq!(run.a.loss_counters().retransmitted_segments, 0);
        if submitted { assert!(run.a.accept_transmit(run.now, attempt).unwrap()); }
        else { assert!(run.a.reject_unsubmitted(attempt).unwrap()); }
    }
    assert_eq!(run.a.loss_counters(), LossCounters { retransmitted_segments: 1, timeout_retransmitted_segments: 1, timeouts: 1, ..Default::default() });
    assert_eq!(run.total_retrans(), 1);
}

fn refused_as_lost(adjust: impl Fn(&mut ConnectionConfig) + Copy, len: usize, nth: usize) -> LossCounters {
    let mut counters = None;
    for (reason, refusals) in [
        (crate::DropReason::NeighFailed, false),
        (crate::DropReason::NeighQueueFull, false),
        (crate::DropReason::NeighFailed, true),
    ] {
        let (mut lost, mut refused) = (Run::established(Output::Reserved, adjust), Run::established(Output::Reserved, adjust));
        lost.a.set_local_transmit_refusals(refusals);
        refused.a.set_local_transmit_refusals(refusals);
        let sent = lost.from_a.len();
        assert_eq!(refused.from_a, lost.from_a);
        refused.refuse = Some((sent + nth, reason));
        lost.transfer(len, |n| n == sent + nth, |_| false);
        refused.transfer(len, |n| n == sent + nth, |_| false);
        assert_eq!((&refused.from_a, &refused.from_b, refused.now), (&lost.from_a, &lost.from_b, lost.now), "{reason}");
        assert_eq!(refused.a.loss_counters(), lost.a.loss_counters(), "{reason}");
        assert_eq!(std::format!("{:?}", refused.a.transport_info(refused.client).unwrap()), std::format!("{:?}", lost.a.transport_info(lost.client).unwrap()), "{reason}");
        assert_eq!((refused.a.drop_counts()[reason], refused.a.drop_counts().total(), lost.a.drop_counts().total()), (1, 1, 0));
        let c = lost.a.loss_counters();
        assert!(counters.is_none_or(|first| first == c));
        counters = Some(c);
    }
    counters.unwrap()
}

#[test]
fn refused_segments_follow_loss_probe_recovery_and_timeout_paths() {
    let c = refused_as_lost(|_| {}, SEGMENT, 0);
    assert_eq!((c.loss_probes, c.timeouts), (1, 0));
    let c = refused_as_lost(|_| {}, 10 * SEGMENT, 3);
    assert_eq!((c.sack_recoveries, c.timeouts), (1, 0));
    assert!(c.retransmitted_segments >= 1);
    let c = refused_as_lost(|c| c.tlp = false, SEGMENT, 0);
    assert_eq!((c.timeouts, c.loss_probes), (1, 0));
}
