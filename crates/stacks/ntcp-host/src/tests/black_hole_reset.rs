use super::common::{Side, admin_set_path, apol, learned_of, pair_with, path_of, ptb_in, read_all};
use super::*;
use std::collections::VecDeque;

const DELAY: u64 = 10_000;
#[derive(Clone, Copy, Debug)]
struct Step { c: u32, mtu: u32, low: u32, mss: u32, cwnd: u32, ss: u32, win: u32, pmss: u32, sh: Option<u32>, bud: u32 }
struct Net {
    a: Side, b: Side, tcp: ConnectionId, child: ConnectionId, now: u64,
    q: VecDeque<(u64, bool, Vec<u8>)>, hole: u32, ptb: bool, outage: bool,
    written: Vec<u8>, received: Vec<u8>, steps: Vec<Step>,
}
fn family(v6: bool) -> (u32, u32, u32) { if v6 { (1400, 1280, 1300) } else { (1024, 512, 600) } }
fn shape(run: &[Step]) -> Vec<(u32, u32, u32)> { run.iter().map(|s| (s.c, s.mtu, s.low)).collect() }
fn halve(v6: bool, mtu: u32) -> u32 { (mtu / 2).max(if v6 { 1280 } else { 68 }) }

impl Net {
    fn new(v6: bool, id: u64) -> Self {
        let mut cfg = config(2);
        cfg.connection.pmtud = Some(PmtudConfig { initial_search_low: v6.then_some(1400), ..PmtudConfig::new(1500) });
        let (local, remote) = addresses(v6);
        let (a, b, tcp, child, now) = pair_with(managed_identified(local, id, cfg.clone()), managed(remote, id + 1, cfg.clone()), &cfg, 0, local, remote);
        Self { a, b, tcp, child, now: now + 10, q: VecDeque::new(), hole: u32::MAX, ptb: false, outage: false, written: Vec::new(), received: Vec::new(), steps: Vec::new() }
    }
    fn v6(&self) -> bool { self.a.1.tuple(self.tcp).unwrap().local.is_ipv6() }
    fn info(&self) -> ntcp::PathMtuInfo { self.a.1.path_mtu_info(self.tcp).unwrap().unwrap() }
    fn shared(&self) -> Option<u32> { learned_of(&self.a, path_of(&self.a, self.tcp)) }
    fn write(&mut self, len: usize) {
        let s = self.written.len();
        let bs: Vec<u8> = (s..s + len).map(|i| (i % 251) as u8).collect();
        assert_eq!(self.a.1.write(self.tcp, &bs).unwrap(), len); self.written.extend_from_slice(&bs);
    }
    fn output(&mut self) {
        while let Some(f) = emit(&mut self.a.0, &mut self.a.1, self.now) {
            let sz = f.len() as u32;
            if !self.outage && sz > self.hole && self.ptb {
                assert!(!self.v6() || self.hole >= 1280); self.ptb = false;
                assert_eq!(ptb_in(&mut self.a, self.now, &f, self.hole).1, Some(path::EstimateChange::Decreased));
            } else if !self.outage && sz <= self.hole { self.q.push_back((self.now + DELAY, true, f)); }
        }
        while let Some(f) = emit(&mut self.b.0, &mut self.b.1, self.now) { if !self.outage { self.q.push_back((self.now + DELAY, false, f)); } }
        self.received.extend(read_all(&mut self.b, self.child));
    }
    fn next(&self) -> Option<u64> { [self.q.front().map(|q| q.0), self.a.1.next_deadline(), self.b.1.next_deadline()].into_iter().flatten().min() }
    fn advance(&mut self) {
        self.now = self.now.max(self.next().expect("pending event"));
        while self.q.front().is_some_and(|q| q.0 <= self.now) {
            let (_, to_b, f) = self.q.pop_front().unwrap();
            let d = if to_b { &mut self.b } else { &mut self.a }; input(&mut d.0, &mut d.1, d.2, self.now, &f, 0);
        }
        if self.a.1.next_deadline().is_some_and(|d| d <= self.now) {
            let bef = self.a.1.transport_info(self.tcp).unwrap(); self.a.1.on_timeout(self.now, 32).unwrap();
            let aft = self.a.1.transport_info(self.tcp).unwrap();
            if aft.rto_backoff > bef.rto_backoff {
                let (info, bud) = (self.info(), self.a.0.binding(self.tcp).unwrap().snapshot.ip_packet_budget().unwrap());
                self.steps.push(Step { c: aft.rto_backoff, mtu: info.current_mtu, low: info.search_low, mss: aft.mss, cwnd: aft.cwnd, ss: aft.ssthresh, win: bef.cwnd, pmss: bef.mss, sh: self.shared(), bud });
            }
        }
        if self.b.1.next_deadline().is_some_and(|d| d <= self.now) { self.b.1.on_timeout(self.now, 32).unwrap(); }
    }
    fn run_until(&mut self, done: impl Fn(&Net) -> bool) { for _ in 0..200_000 { self.output(); if done(self) { return; } self.advance(); } panic!("trace stuck"); }
    fn idle_until(&mut self, until: u64) { loop { self.output(); if self.next().is_none_or(|n| n > until) { break; } self.advance(); } self.now = self.now.max(until); }
    fn timeouts(&mut self, n: usize) -> Vec<Step> { let s = self.steps.len(); self.run_until(|t| t.steps.len() == s + n); self.steps[s..].to_vec() }
    fn recover(&mut self) {
        let (steps, tcp) = (self.steps.len(), self.tcp);
        self.run_until(|t| { let p = t.a.1.send_progress(tcp).unwrap(); p.acknowledged == p.queued_end && t.received.len() == t.written.len() });
        assert_eq!((self.steps.len(), self.a.1.transport_info(self.tcp).unwrap().rto_backoff, &self.received), (steps, 0, &self.written));
    }
    fn check(&self, run: &[Step], shared: Option<u32>) {
        let oh = if self.v6() { 72 } else { 52 };
        for (i, s) in run.iter().enumerate() {
            assert_eq!((s.mss, s.sh), (s.mtu.min(s.bud) - oh, shared), "{s:?}");
            if i > 0 { assert_eq!((s.c, s.ss), (run[i - 1].c + 1, run[i - 1].ss), "{s:?}"); }
            if s.mss > s.pmss { assert!(s.cwnd == s.win && s.cwnd < s.mss, "{s:?}"); } else { assert_eq!(s.cwnd, s.mss, "{s:?}"); }
        }
    }
    fn stop(&mut self, hole: u32, len: usize) -> Vec<Step> { self.hole = hole; self.write(len); let r = self.timeouts(4); assert_eq!(r[0].c, 1); r }
    fn renewed(&mut self, len: usize) -> Vec<Step> { self.outage = true; self.write(len); let mut r = self.timeouts(3); self.outage = false; r.extend(self.timeouts(1)); assert_eq!(r[0].c, 1); r }
    fn set_policy(&mut self, dis: bool, est: Option<u32>) { let p = path_of(&self.a, self.tcp); admin_set_path(&mut self.a, self.now, p, apol(dis, est)).unwrap(); }
}

#[test]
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
fn managed_reset_is_bounded_by_the_shared_estimate_which_loss_never_changes() {
    for v6 in [false, true] {
        for dec in [false, true] {
            let ((initial, halved, hole), bound) = (family(v6), if v6 { 1350 } else { 900 });
            let (mut t, shared) = (Net::new(v6, 7700 + u64::from(v6) * 2 + u64::from(dec)), dec.then_some(bound));
            if dec { let p = path_of(&t.a, t.tcp); t.a.0.trusted_decrease(t.now, p, bound).unwrap(); t.a.0.refresh(&mut t.a.1, t.tcp).unwrap(); }
            let reset = if dec { bound } else { initial };
            let next = halve(v6, reset);
            let r1 = t.stop(hole, 12_000); t.check(&r1, shared);
            assert_eq!(shape(&r1), [(1, 1500, initial), (2, 1500, initial), (3, reset, reset), (4, next, next)]); t.recover();
            let r2 = t.renewed(24_000); t.check(&r2, shared);
            assert_eq!(shape(&r2), [(1, next, next), (2, next, next), (3, reset, reset), (4, next, next)]); t.recover();
            assert!(t.shared() == shared && (dec || next == halved));
        }
    }
}

#[test]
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
fn managed_reset_is_bounded_by_an_administrative_estimate() {
    for v6 in [false, true] {
        let ((initial, halved, hole), bound) = (family(v6), if v6 { 1350 } else { 900 });
        let mut t = Net::new(v6, 7720 + u64::from(v6));
        let r1 = t.stop(hole, 12_000); t.check(&r1, None);
        assert_eq!(shape(&r1)[2..], [(3, initial, initial), (4, halved, halved)]); t.recover();
        t.set_policy(false, Some(bound));
        let (sh, next) = (t.shared(), halve(v6, bound));
        assert!(sh.is_none_or(|s| s >= bound));
        let r2 = t.renewed(24_000); t.check(&r2, sh);
        assert_eq!(shape(&r2), [(1, halved, halved), (2, halved, halved), (3, bound, bound), (4, next, next)]); t.recover();
    }
}

#[test]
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
fn managed_disabled_discovery_takes_no_fallback_until_re_enabled_in_the_run() {
    for v6 in [false, true] {
        let (initial, halved, _) = family(v6);
        let mut t = Net::new(v6, 7730 + u64::from(v6));
        t.hole = if v6 { 1200 } else { 500 }; t.write(12_000);
        let mut run = t.timeouts(2);
        t.set_policy(true, None); run.extend(t.timeouts(1));
        t.set_policy(false, None); run.extend(t.timeouts(1));
        t.hole = u32::MAX; run.extend(t.timeouts(1));
        t.check(&run, None);
        assert_eq!(shape(&run), [(1, 1500, initial), (2, 1500, initial), (3, 1500, initial), (4, initial, initial), (5, halved, halved)]); t.recover();
    }
}

#[test]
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
fn managed_ptb_authority_outlives_its_hold_and_path_replacement_releases_it() {
    for v6 in [false, true] {
        let ((initial, halved, hole), rep) = (family(v6), if v6 { 1350 } else { 900 });
        let mut t = Net::new(v6, 7740 + u64::from(v6));
        (t.hole, t.ptb) = (rep, true); t.write(12_000); t.recover();
        let (sh, ptb_at, next) = (Some(rep), t.now, halve(v6, rep));
        assert_eq!((t.ptb, t.info().current_mtu, t.info().search_low, t.shared()), (false, rep, rep, sh));
        let r1 = t.stop(hole, 12_000); t.check(&r1, sh);
        assert_eq!(shape(&r1), [(1, rep, rep), (2, rep, rep), (3, rep, rep), (4, next, next)]); t.recover();
        t.idle_until(ptb_at + 600 * t.a.1.caller_timebase().units_per_second + 1);
        let r2 = t.renewed(12_000); t.check(&r2, sh); assert_eq!(shape(&r2)[2..], [(3, rep, rep), (4, next, next)]); t.recover();
        let old = path_of(&t.a, t.tcp); t.a.0.rebind_dscp(&mut t.a.1, t.tcp, 8).unwrap();
        assert!(path_of(&t.a, t.tcp) != old && t.shared().is_none());
        let r3 = t.renewed(12_000); t.check(&r3, None);
        assert_eq!(shape(&r3), [(1, initial, initial), (2, initial, initial), (3, initial, initial), (4, halved, halved)]); t.recover();
    }
}
