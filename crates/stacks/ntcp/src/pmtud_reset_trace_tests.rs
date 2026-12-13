use super::*;
use crate::{Endpoint, EndpointConfig, PmtudConfig};
use alloc::collections::VecDeque;

const DELAY: u64 = 10_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Step {
    count: u32, mtu: u32, low: u32, mss: u32, cwnd: u32, ssthresh: u32,
    at: u64, flight: u32, window: u32, deadline: Option<u64>, rto: u64,
}

struct Sent { at: u64, payload: usize, dropped: bool }

struct Trace {
    a: Connection, b: Endpoint, listener: crate::ListenerId, child: Option<crate::ConnectionId>,
    now: u64, queue: VecDeque<(u64, bool, Vec<u8>)>, hole: u32, ptb: bool,
    ptbs: VecDeque<(u64, u32, u32)>, outage: bool, written: Vec<u8>, received: Vec<u8>,
    steps: Vec<Step>, sent: Vec<Sent>,
}

impl Trace {
    fn new(ipv4: bool, sack: bool, iss: u32, pmtud: PmtudConfig) -> Self { Self::with_rack(ipv4, sack, false, iss, pmtud) }

    fn with_rack(ipv4: bool, sack: bool, rack: bool, iss: u32, pmtud: PmtudConfig) -> Self {
        let t = if ipv4 { tuple() } else { super::pmtud_policy::v6_tuple() };
        let cfg = ConnectionConfig {
            pmtud: Some(pmtud), rack, initial_window: InitialWindow::Iw10,
            nagle: false, timestamps: true, sack, delayed_ack_us: 0, ..config(65_536, 1460)
        };
        let a = Connection::active(t, cfg.clone(), iss, 0).unwrap();
        let mut b = Endpoint::new(
            EndpointConfig { max_connections: 1, max_listeners: 1, connection: ConnectionConfig { pmtud: None, ..cfg }, ..Default::default() },
            [2; 32], 0, |_| true,
        ).unwrap();
        let listener = b.listen(t.remote, 1).unwrap();
        let mut tr = Trace {
            a, b, listener, child: None, now: 0, queue: VecDeque::new(), hole: u32::MAX, ptb: false,
            ptbs: VecDeque::new(), outage: false, written: Vec::new(), received: Vec::new(), steps: Vec::new(), sent: Vec::new(),
        };
        tr.run_until(|t| t.child.is_some() && t.a.state() == State::Established);
        tr
    }

    fn header(&self) -> u32 { if self.a.tuple.local.is_ipv4() { 20 } else { 40 } }
    fn info(&self) -> crate::PathMtuInfo { self.a.path_mtu_info().unwrap() }
    fn mss_at(&self, mtu: u32) -> u32 { mtu - self.header() - 32 }

    fn write(&mut self, len: usize) {
        let start = self.written.len();
        let bytes: Vec<u8> = (start..start + len).map(|i| (i % 251) as u8).collect();
        assert_eq!(self.a.write(&bytes).unwrap(), len);
        self.written.extend_from_slice(&bytes);
    }

    fn drained(&self) -> bool { self.a.flight() == 0 && self.a.send.len() == 0 && self.received.len() == self.written.len() }

    fn output(&mut self) {
        let mut out = vec![0; 65_575];
        let cooldown = self.a.pmtud.as_ref().unwrap().deadline;
        while let Some(n) = self.a.transmit(self.now, &mut out).unwrap() {
            let (size, seg, current) = (n as u32 + self.header(), wire::parse(ip(self.a.tuple), &out[..n]).unwrap(), self.info().current_mtu);
            assert!(size <= current || cooldown.is_none_or(|d| self.now >= d));
            assert!(self.a.tuple.local.is_ipv4() || current >= 1280);
            let dropped = self.outage || size > self.hole;
            if !self.outage && size > self.hole && self.ptb {
                self.ptbs.push_back((self.now + DELAY / 2, seg.header.sequence, size));
            }
            self.sent.push(Sent { at: self.now, payload: seg.payload.len(), dropped });
            if !dropped { self.queue.push_back((self.now + DELAY, true, out[..n].to_vec())); }
        }
        while let Some(p) = self.b.poll_transmit(self.now, &mut out, 16).unwrap().packet {
            if !self.outage { self.queue.push_back((self.now + DELAY, false, out[..p.len].to_vec())); }
        }
        if self.child.is_none() { self.child = self.b.accept(self.listener).ok(); }
        if let Some(child) = self.child {
            let mut read = vec![0; 65_536];
            while let Ok(n) = self.b.read(child, &mut read) {
                if n == 0 { break; }
                self.received.extend_from_slice(&read[..n]);
            }
        }
    }

    fn next_event(&self) -> Option<u64> {
        [self.queue.front().map(|q| q.0), self.ptbs.front().map(|q| q.0), self.a.next_deadline(), self.b.next_deadline()]
            .into_iter().flatten().min()
    }

    fn advance(&mut self) {
        self.now = self.now.max(self.next_event().expect("pending event"));
        while self.ptbs.front().is_some_and(|q| q.0 <= self.now) {
            let (_, seq, size) = self.ptbs.pop_front().unwrap();
            let h = self.header() as u16;
            self.a.pmtu_feedback(self.now, seq, size, h, self.hole).unwrap();
        }
        while self.queue.front().is_some_and(|q| q.0 <= self.now) {
            let (_, toward, bytes) = self.queue.pop_front().unwrap();
            if toward {
                self.b.input(self.now, ip(self.a.tuple), &bytes).unwrap();
            } else {
                self.a.input(self.now, &wire::parse(ip(reverse(self.a.tuple)), &bytes).unwrap()).unwrap();
            }
        }
        if self.a.next_deadline().is_some_and(|d| d <= self.now) {
            let (count, flight, window) = (self.a.consecutive_timeouts, self.a.data_flight(), self.a.congestion.cwnd());
            self.a.timeout(self.now).unwrap();
            if self.a.consecutive_timeouts > count {
                let info = self.info();
                self.steps.push(Step {
                    count: self.a.consecutive_timeouts, mtu: info.current_mtu, low: info.search_low,
                    mss: self.a.mss as u32, cwnd: self.a.congestion.cwnd(), ssthresh: self.a.congestion.ssthresh(),
                    at: self.now, flight, window, deadline: self.a.pmtud.as_ref().unwrap().deadline, rto: self.a.rto(),
                });
            }
        }
        if self.b.next_deadline().is_some_and(|d| d <= self.now) {
            self.b.on_timeout(self.now, 16).unwrap();
        }
    }

    fn idle_until(&mut self, until: u64) {
        loop {
            self.output();
            if self.next_event().is_none_or(|n| n > until) { break; }
            self.advance();
        }
        self.now = self.now.max(until);
    }

    fn run_until(&mut self, done: impl Fn(&Trace) -> bool) {
        for _ in 0..200_000 {
            self.output();
            if done(self) { return; }
            self.advance();
        }
        panic!("trace stalled");
    }

    fn timeouts(&mut self, count: usize) -> &[Step] {
        let start = self.steps.len();
        self.run_until(|t| t.steps.len() == start + count);
        &self.steps[start..]
    }

    fn recover(&mut self) {
        let steps = self.steps.len();
        self.run_until(|t| t.drained());
        assert_eq!((self.steps.len(), self.a.consecutive_timeouts), (steps, 0));
        assert_eq!(self.received, self.written);
    }

    fn check_congestion(&self, run: &[Step]) {
        for (i, s) in run.iter().enumerate() {
            assert_eq!(s.mss, self.mss_at(s.mtu));
            if i == 0 {
                assert_eq!((s.count, s.ssthresh), (1, (s.flight / 2).max(2 * s.mss)));
            } else {
                assert_eq!((s.count, s.ssthresh), (run[i - 1].count + 1, run[i - 1].ssthresh));
            }
            if i > 0 && s.mss > run[i - 1].mss {
                assert!(s.cwnd == s.window && s.cwnd < s.mss);
            } else {
                assert_eq!(s.cwnd, s.mss);
            }
            if s.count >= 3 {
                assert!(s.deadline.is_some_and(|d| d >= s.at + 5 * (s.rto + 1)));
            }
            if i + 1 < run.len() {
                let next = self.steps.iter().find(|x| x.at > s.at).map_or(u64::MAX, |x| x.at);
                let pkts = self.sent.iter().filter(|x| x.at >= s.at && x.at < next && x.payload > 0);
                let deliv: usize = pkts.clone().filter(|x| !x.dropped).map(|x| x.payload).sum();
                assert_eq!((pkts.count(), deliv), (1, 0));
            }
        }
    }
}

fn first_stop(t: &mut Trace, hole: u32, len: usize) -> Vec<Step> {
    t.hole = hole; t.write(len);
    let run = t.timeouts(4).to_vec();
    t.check_congestion(&run);
    run
}

fn shape(run: &[Step]) -> Vec<(u32, u32, u32)> { run.iter().map(|s| (s.count, s.mtu, s.low)).collect() }

fn renewed_stop(t: &mut Trace, len: usize) -> Vec<Step> {
    t.outage = true; t.write(len);
    let mut run = t.timeouts(3).to_vec();
    t.outage = false;
    run.extend_from_slice(t.timeouts(1));
    t.check_congestion(&run);
    run
}

fn family(ipv4: bool) -> (PmtudConfig, u32, u32, u32) {
    let pmtud = PmtudConfig { initial_search_low: (!ipv4).then_some(1400), ..PmtudConfig::new(1500) };
    if ipv4 { (pmtud, 1024, 512, 600) } else { (pmtud, 1400, 1280, 1300) }
}

fn halve(ipv4: bool, mtu: u32) -> u32 { (mtu / 2).max(if ipv4 { 68 } else { 1280 }) }

#[test]
// D4 traces, both families, SACK and go-back-N, a stream crossing sequence
// wrap. IPv4 (initial search_low 1024): 1500 -> 1024 (RTO 3) -> 512 (RTO 4)
// -> delivered recovery -> new full stop -> reset to 1024 at RTO 3 (above
// the loss-inferred 512) -> 512 at RTO 4. IPv6 with initial search_low 1400:
// 1500 -> 1400 -> 1280 (the halving floor) -> recovery -> reset 1400 ->
// 1280. Complete stream bytes through the receiver.
//= https://www.rfc-editor.org/rfc/rfc4821#section-7.7
//= type=test
//= reason=User disposition (decision A, 2026-11-06, recorded): the reset is read as bounded by independently validated path ceilings, and the MAY of even lower bounds is not selected. Pmtud::timeout takes the black-hole action at R1, the third successive data RTO without cumulative progress or an explaining ICMP message since progress, with discovery enabled: if eff_pmtu is larger than search_low it sets eff_pmtu to search_low; otherwise it sets both eff_pmtu and search_low to the initial search_low, which may raise packet size above a loss-inferred estimate, bounded by reset_ceiling (first-hop, transport and configured search maximum, route policy and initial_search_high, administrative value, negative search evidence, accepted Packet Too Big authority and the managed shared estimate), never by the connection's current eff_pmtu. Each further successive timeout halves both, with a lower bound of 68 bytes for IPv4 and 1280 bytes for IPv6 (also bounded by the reset ceiling), clears probe and verification state and applies the fivefold cooldown. Accepted Packet Too Big authority outlives its hold and is released only by authorized path replacement or a larger acknowledged probe. A timeout whose reset raises the MSS keeps the byte cwnd held before the raise and its ssthresh (RFC 4821 section 4, RFC 5681 section 3.1); its retransmission and go-back-N repair leave within that window and the stream completes without another RTO; a later decrease takes the one-SMSS response. A loss-only fallback never publishes to or lowers the shared estimate. Real receiver traces in both families, SACK and non-SACK, across sequence wrap: IPv4 1500 to 1024 at RTO 3 and 512 at RTO 4, delivered recovery, then a renewed full stop resets to 1024 and halves to 512; IPv6 with initial search_low 1400: 1500 to 1400 to 1280, recovery, reset to 1400 then 1280. Route policy, first-hop, administrative, Packet Too Big and shared-estimate bounds clip the reset; with discovery disabled no fallback is taken, and re-enabling it during a run takes the run's first action (ntcp pmtud_reset_trace_tests.rs and pmtud_tests.rs, ntcp-host tests/black_hole_reset.rs).
//# The response to a detected black hole depends on the current values for search_low
//# and eff_pmtu. If eff_pmtu is larger than search_low, set eff_pmtu to search_low.
//# Otherwise, set both eff_pmtu and search_low to the initial value for search_low.
//# Upon additional successive timeouts, search_low and eff_pmtu SHOULD be halved, with
//# a lower bound of 68 bytes for IPv4 and 1280 bytes for IPv6. Even lower lower bounds
//# MAY be permitted to support limited operation over links with MTUs that are smaller
//# than permitted by the IP specifications.
fn renewed_full_stop_resets_to_the_initial_low_through_a_real_receiver() {
    for (ipv4, sack, iss) in [
        (true, true, 0x1000), (true, false, u32::MAX - 20_000),
        (false, true, u32::MAX - 20_000), (false, false, 0x1000),
    ] {
        let (pmtud, initial, halved, hole) = family(ipv4);
        let mut t = Trace::new(ipv4, sack, iss, pmtud);
        let run = first_stop(&mut t, hole, 12_000);
        assert_eq!(shape(&run), [(1, 1500, initial), (2, 1500, initial), (3, initial, initial), (4, halved, halved)]);
        t.recover();
        assert_eq!((t.info().current_mtu, t.info().search_low), (halved, halved));
        let run = renewed_stop(&mut t, 24_000);
        assert_eq!(shape(&run), [(1, halved, halved), (2, halved, halved), (3, initial, initial), (4, halved, halved)]);
        let retry = t.sent.iter().find(|s| s.at == run[2].at && s.payload > 0).unwrap();
        assert!(retry.payload as u32 <= run[2].cwnd);
        t.recover();
        if iss != 0x1000 { assert!(t.a.snd_una.0 < iss); }
    }
}

#[test]
// A route policy MTU or first-hop MTU between the loss-inferred estimate and
// the initial search_low clips the renewed reset; the next timeout halves
// from the clipped value.
//= https://www.rfc-editor.org/rfc/rfc4821#section-7.7
//= type=test
//= reason=User disposition (decision A, 2026-11-06, recorded): the reset is read as bounded by independently validated path ceilings, and the MAY of even lower bounds is not selected. Pmtud::timeout takes the black-hole action at R1, the third successive data RTO without cumulative progress or an explaining ICMP message since progress, with discovery enabled: if eff_pmtu is larger than search_low it sets eff_pmtu to search_low; otherwise it sets both eff_pmtu and search_low to the initial search_low, which may raise packet size above a loss-inferred estimate, bounded by reset_ceiling (first-hop, transport and configured search maximum, route policy and initial_search_high, administrative value, negative search evidence, accepted Packet Too Big authority and the managed shared estimate), never by the connection's current eff_pmtu. Each further successive timeout halves both, with a lower bound of 68 bytes for IPv4 and 1280 bytes for IPv6 (also bounded by the reset ceiling), clears probe and verification state and applies the fivefold cooldown. Accepted Packet Too Big authority outlives its hold and is released only by authorized path replacement or a larger acknowledged probe. A timeout whose reset raises the MSS keeps the byte cwnd held before the raise and its ssthresh (RFC 4821 section 4, RFC 5681 section 3.1); its retransmission and go-back-N repair leave within that window and the stream completes without another RTO; a later decrease takes the one-SMSS response. A loss-only fallback never publishes to or lowers the shared estimate. Real receiver traces in both families, SACK and non-SACK, across sequence wrap: IPv4 1500 to 1024 at RTO 3 and 512 at RTO 4, delivered recovery, then a renewed full stop resets to 1024 and halves to 512; IPv6 with initial search_low 1400: 1500 to 1400 to 1280, recovery, reset to 1400 then 1280. Route policy, first-hop, administrative, Packet Too Big and shared-estimate bounds clip the reset; with discovery disabled no fallback is taken, and re-enabling it during a run takes the run's first action (ntcp pmtud_reset_trace_tests.rs and pmtud_tests.rs, ntcp-host tests/black_hole_reset.rs).
//# The response to a detected black hole depends on the current values for search_low
//# and eff_pmtu. If eff_pmtu is larger than search_low, set eff_pmtu to search_low.
//# Otherwise, set both eff_pmtu and search_low to the initial value for search_low.
//# Upon additional successive timeouts, search_low and eff_pmtu SHOULD be halved, with
//# a lower bound of 68 bytes for IPv4 and 1280 bytes for IPv6. Even lower lower bounds
//# MAY be permitted to support limited operation over links with MTUs that are smaller
//# than permitted by the IP specifications.
fn renewed_reset_is_clipped_by_route_and_first_hop_mtu() {
    for (ipv4, first_hop) in [(true, false), (true, true), (false, false), (false, true)] {
        let (pmtud, initial, halved, hole) = family(ipv4);
        let bound = if ipv4 { 900 } else { 1350 };
        let mut t = Trace::new(ipv4, true, u32::MAX - 30_000, pmtud);
        first_stop(&mut t, hole, 12_000);
        t.recover();
        if first_hop { t.a.set_first_hop_mtu(t.now, bound).unwrap(); } else { t.a.set_route_mtu(t.now, Some(bound)).unwrap(); }
        assert!(bound < initial);
        let (run, next) = (renewed_stop(&mut t, 24_000), halve(ipv4, bound));
        assert_eq!(shape(&run), [(1, halved, halved), (2, halved, halved), (3, bound, bound), (4, next, next)]);
        t.recover();
    }
}

fn grow(t: &mut Trace, above: u32) {
    t.hole = u32::MAX;
    for _ in 0..64 {
        if t.info().current_mtu > above { return; }
        if let Some(dl) = t.a.pmtud.as_ref().unwrap().next_deadline() { t.idle_until(dl); }
        t.write(20_000);
        t.recover();
    }
    panic!("no probe grew past {above}");
}

#[test]
// An accepted Packet Too Big below the initial search_low bounds the reset:
// the first stop's fallback stays at it, and a renewed stop after its
// 600-second hold expired (the search may grow again) still resets to it,
// not to the initial search_low. A probe acknowledged at a larger size
// releases that authority: the next renewed stop resets to the initial low.
//= https://www.rfc-editor.org/rfc/rfc4821#section-7.7
//= type=test
//= reason=User disposition (decision A, 2026-11-06, recorded): the reset is read as bounded by independently validated path ceilings, and the MAY of even lower bounds is not selected. Pmtud::timeout takes the black-hole action at R1, the third successive data RTO without cumulative progress or an explaining ICMP message since progress, with discovery enabled: if eff_pmtu is larger than search_low it sets eff_pmtu to search_low; otherwise it sets both eff_pmtu and search_low to the initial search_low, which may raise packet size above a loss-inferred estimate, bounded by reset_ceiling (first-hop, transport and configured search maximum, route policy and initial_search_high, administrative value, negative search evidence, accepted Packet Too Big authority and the managed shared estimate), never by the connection's current eff_pmtu. Each further successive timeout halves both, with a lower bound of 68 bytes for IPv4 and 1280 bytes for IPv6 (also bounded by the reset ceiling), clears probe and verification state and applies the fivefold cooldown. Accepted Packet Too Big authority outlives its hold and is released only by authorized path replacement or a larger acknowledged probe. A timeout whose reset raises the MSS keeps the byte cwnd held before the raise and its ssthresh (RFC 4821 section 4, RFC 5681 section 3.1); its retransmission and go-back-N repair leave within that window and the stream completes without another RTO; a later decrease takes the one-SMSS response. A loss-only fallback never publishes to or lowers the shared estimate. Real receiver traces in both families, SACK and non-SACK, across sequence wrap: IPv4 1500 to 1024 at RTO 3 and 512 at RTO 4, delivered recovery, then a renewed full stop resets to 1024 and halves to 512; IPv6 with initial search_low 1400: 1500 to 1400 to 1280, recovery, reset to 1400 then 1280. Route policy, first-hop, administrative, Packet Too Big and shared-estimate bounds clip the reset; with discovery disabled no fallback is taken, and re-enabling it during a run takes the run's first action (ntcp pmtud_reset_trace_tests.rs and pmtud_tests.rs, ntcp-host tests/black_hole_reset.rs).
//# The response to a detected black hole depends on the current values for search_low
//# and eff_pmtu. If eff_pmtu is larger than search_low, set eff_pmtu to search_low.
//# Otherwise, set both eff_pmtu and search_low to the initial value for search_low.
//# Upon additional successive timeouts, search_low and eff_pmtu SHOULD be halved, with
//# a lower bound of 68 bytes for IPv4 and 1280 bytes for IPv6. Even lower lower bounds
//# MAY be permitted to support limited operation over links with MTUs that are smaller
//# than permitted by the IP specifications.
fn renewed_reset_keeps_ptb_authority_past_its_hold_until_a_larger_probe() {
    for ipv4 in [true, false] {
        let (pmtud, initial, halved, hole) = family(ipv4);
        let reported = if ipv4 { 900 } else { 1350 };
        let mut t = Trace::new(ipv4, true, 0x2000, pmtud);
        t.hole = reported; t.ptb = true;
        t.write(12_000);
        t.recover();
        assert_eq!((t.info().current_mtu, t.info().search_low), (reported, reported));
        t.ptb = false;
        let ptb_at = t.now;
        let (run, next) = (first_stop(&mut t, hole, 12_000), halve(ipv4, reported));
        assert_eq!(shape(&run), [(1, reported, reported), (2, reported, reported), (3, reported, reported), (4, next, next)]);
        t.recover();
        t.idle_until(ptb_at + 600_000_001);
        assert!(t.info().search_high > reported);
        let run = renewed_stop(&mut t, 24_000);
        assert_eq!(shape(&run), [(1, next, next), (2, next, next), (3, reported, reported), (4, next, next)]);
        t.recover();
        grow(&mut t, reported);
        let grown = t.info().current_mtu;
        let run = renewed_stop(&mut t, 24_000);
        assert_eq!(shape(&run), [(1, grown, grown), (2, grown, grown), (3, initial, initial), (4, halved, halved)]);
        t.recover();
    }
}

#[test]
fn renewed_reset_below_smss_repair_and_network_error_suppression() {
    for (ipv4, sack, rack, nagle, iss) in [
        (true,  true,  false, false, 0x1000),
        (false, true,  false, true,  u32::MAX - 20_000),
        (true,  true,  true,  true,  u32::MAX - 20_000),
        (false, true,  true,  false, 0x1000),
        (true,  false, false, false, u32::MAX - 20_000),
        (false, false, false, true,  0x1000),
    ] {
        let (pmtud, initial, halved, hole) = family(ipv4);
        let mut t = Trace::with_rack(ipv4, sack, rack, iss, pmtud);
        t.a.set_nagle(nagle);
        if rack {
            t.hole = hole; t.write(12_000);
            assert_eq!(shape(t.timeouts(4))[3], (4, halved, halved));
        } else {
            first_stop(&mut t, hole, 12_000);
        }
        t.recover();
        t.hole = u32::MAX; t.outage = true; t.write(24_000);
        let mut run = t.timeouts(2).to_vec();
        t.outage = false;
        run.extend_from_slice(t.timeouts(1));
        assert_eq!(shape(&run), [(1, halved, halved), (2, halved, halved), (3, initial, initial)]);
        if !rack { t.check_congestion(&run); }
        let r = run[2];
        assert!(r.cwnd == r.window && r.cwnd < r.mss && r.ssthresh == run[1].ssthresh);
        assert_eq!((r.mss, r.window), (t.mss_at(initial), t.mss_at(halved)));
        let retry = t.sent.iter().find(|s| s.at == r.at && s.payload > 0).unwrap();
        assert!(!retry.dropped && retry.payload as u32 <= r.cwnd.min(r.mss));
        t.recover();
        if iss != 0x1000 { assert!(t.a.snd_una.0 < iss); }
    }
    // ICMP error since progress suppresses renewed reset until subsequent progress clears it.
    for (ipv4, sack) in [(true, true), (true, false), (false, true), (false, false)] {
        let (pmtud, initial, halved, hole) = family(ipv4);
        let mut t = Trace::new(ipv4, sack, u32::MAX - 30_000, pmtud);
        first_stop(&mut t, hole, 12_000);
        t.recover();
        t.outage = true; t.write(24_000);
        let mut run = t.timeouts(1).to_vec();
        let una = t.a.snd_una.0;
        assert!(t.a.network_error(t.now, una, NetworkError::SoftUnreachable).unwrap());
        run.extend_from_slice(t.timeouts(2));
        t.outage = false;
        run.extend_from_slice(t.timeouts(1));
        assert_eq!(shape(&run), [(1, halved, halved), (2, halved, halved), (3, halved, halved), (4, halved, halved)]);
        t.recover();
        let reset = initial.min(t.info().search_high);
        assert!(reset > halved);
        let (run, next) = (renewed_stop(&mut t, 24_000), halve(ipv4, reset));
        assert_eq!(shape(&run), [(1, halved, halved), (2, halved, halved), (3, reset, reset), (4, next, next)]);
        t.recover();
    }
}
