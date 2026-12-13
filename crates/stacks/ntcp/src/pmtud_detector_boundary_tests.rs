use super::*;
use crate::test_support::Rng;
use crate::{Endpoint, EndpointConfig, PmtudConfig};
use alloc::format;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode { NewReno, Sack, Rack }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class { Undetected, Pending, Committed }

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Final { Isolated, Other, Timeout }

#[derive(Clone, Copy, Debug)]
enum Step { Deliver(usize, bool), Batch(&'static [usize]), AtDeadline(i64), NextDeadline, Timer, Expect(Class) }

const L: usize = 0;
const T0: usize = 2;
const T1: usize = 3;
const T2: usize = 4;
const T3: usize = 5;
const T4: usize = 6;
const T5: usize = 7;

struct Case<'a> {
    name: &'static str,
    mode: Mode,
    reordered_history: bool,
    extra: usize,
    small: usize,
    steps: &'a [Step],
    lost: &'a [usize],
    lose_repair: bool,
    result: Final,
}

const RTT: u64 = 1000;
const FLIGHT: u64 = 5000;

struct Net {
    a: Connection,
    b: Endpoint,
    child: Option<crate::ConnectionId>,
    now: u64,
    written: Vec<u8>,
    received: Vec<u8>,
}

impl Net {
    fn new(ipv4: bool, mode: Mode, prr: bool, iss: u32, low: u32) -> Self {
        let t = if ipv4 { tuple() } else { super::pmtud_policy::v6_tuple() };
        let cfg = ConnectionConfig {
            pmtud: Some(PmtudConfig { initial_mtu: Some(low), ..PmtudConfig::new(1500) }),
            initial_window: InitialWindow::Iw10,
            sack: mode != Mode::NewReno,
            rack: mode == Mode::Rack,
            prr, nagle: false, timestamps: false, delayed_ack_us: 0,
            ..config(65_536, 1460)
        };
        let a = Connection::active(t, cfg.clone(), iss, 0).unwrap();
        let mut b = Endpoint::new(
            EndpointConfig { max_connections: 1, max_listeners: 1, connection: ConnectionConfig { pmtud: None, ..cfg }, ..Default::default() },
            [2; 32], 0, |_| true,
        ).unwrap();
        let listener = b.listen(t.remote, 1).unwrap();
        let mut net = Net { a, b, child: None, now: 0, written: Vec::new(), received: Vec::new() };
        let syn = net.send();
        net.now = RTT / 2;
        let synack = net.deliver_forward(&syn[0]);
        net.now = RTT;
        net.deliver_reverse(&synack);
        let ack = net.send();
        net.now = 3 * RTT / 2;
        for bytes in &ack { net.deliver_forward(bytes); }
        net.child = Some(net.b.accept(listener).unwrap());
        assert_eq!(net.a.state(), State::Established);
        net
    }

    fn header(&self) -> u32 { if self.a.tuple.local.is_ipv4() { 20 } else { 40 } }

    fn write(&mut self, len: usize) {
        let start = self.written.len();
        let bytes: Vec<u8> = (start..start + len).map(|i| (i % 251) as u8).collect();
        assert_eq!(self.a.write(&bytes).unwrap(), len);
        self.written.extend_from_slice(&bytes);
    }

    fn transmit(&mut self) -> Option<Vec<u8>> {
        let mut out = vec![0; 2000];
        let n = self.a.transmit(self.now, &mut out).unwrap()?;
        out.truncate(n);
        Some(out)
    }

    fn send(&mut self) -> Vec<Vec<u8>> { core::iter::from_fn(|| self.transmit()).collect() }

    fn deliver_forward(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
        self.b.input(self.now, ip(self.a.tuple), bytes).unwrap();
        let (mut acks, mut out) = (Vec::new(), vec![0; 2000]);
        while let Some(p) = self.b.poll_transmit(self.now, &mut out, 16).unwrap().packet {
            acks.push(out[..p.len].to_vec());
        }
        acks
    }

    fn read(&mut self) {
        if let Some(child) = self.child {
            let mut read = vec![0; 65_536];
            while let Ok(n) = self.b.read(child, &mut read) {
                if n == 0 { break; }
                self.received.extend_from_slice(&read[..n]);
            }
        }
    }

    fn deliver_reverse(&mut self, acks: &[Vec<u8>]) {
        for ack in acks {
            self.a.input(self.now, &wire::parse(ip(reverse(self.a.tuple)), ack).unwrap()).unwrap();
        }
    }

    fn seq(&self, bytes: &[u8]) -> (Seq, usize) {
        let s = wire::parse(ip(self.a.tuple), bytes).unwrap();
        (Seq(s.header.sequence), s.payload.len())
    }
}

fn run(case: &Case<'_>, ipv4: bool, iss: u32, prr: bool) -> (Final, bool) {
    let label = format!("{} ipv4={ipv4} iss={iss:#x} prr={prr}", case.name);
    let low = if ipv4 { 1024 } else { 1280 };
    let mut net = Net::new(ipv4, case.mode, prr, iss, low);
    let mss = net.a.mss;
    assert_eq!(mss as u32, low - net.header() - 20);
    net.write(mss);
    let warm = net.send();
    net.now += RTT / 2;
    let acks: Vec<_> = warm.iter().flat_map(|w| net.deliver_forward(w)).collect();
    net.now += RTT / 2;
    net.deliver_reverse(&acks);
    if case.reordered_history {
        net.now += 1;
        net.write(100); let first = net.transmit().unwrap();
        net.write(100); let second = net.transmit().unwrap();
        net.now += RTT;
        let a2 = net.deliver_forward(&second); net.deliver_reverse(&a2);
        let a1 = net.deliver_forward(&first); net.deliver_reverse(&a1);
        assert_eq!(net.a.snd_una, net.a.snd_nxt);
    }
    net.now = FLIGHT;
    net.write(800);
    let mut packets = vec![net.transmit().unwrap()];
    let size = net.a.pmtud.as_ref().unwrap().target().expect("probe due");
    net.write((size - net.header() - 20) as usize + (3 + case.extra) * mss);
    packets.push(net.transmit().expect("probe admitted"));
    let probe = net.a.pmtud.as_ref().unwrap().probe.expect("original probe");
    assert_eq!((probe.start, probe.size), (net.seq(&packets[1]).0, size));
    for _ in 0..3 + case.extra { packets.push(net.transmit().unwrap()); }
    for _ in 0..case.small { net.write(1); packets.push(net.transmit().unwrap()); }
    assert!(net.transmit().is_none());
    let tail_end = net.a.snd_nxt;
    assert!(tail_end.at_or_after(probe.trailing_end) && (iss <= u32::MAX / 2 || tail_end.0 < probe.start.0));
    let (before, window, threshold) = (net.a.path_mtu_info().unwrap(), net.a.congestion.cwnd(), net.a.congestion.ssthresh());
    let (mut delivered, mut deadline, mut timed_out, mut pinned) = (vec![false; packets.len()], None, false, false);

    net.now = FLIGHT + RTT - 1;
    for (i, step) in case.steps.iter().enumerate() {
        let at = format!("{label} step {i} {step:?}");
        match *step {
            Step::Deliver(n, ack) => {
                net.now += u64::from(!core::mem::take(&mut pinned));
                delivered[n] = true;
                let acks = net.deliver_forward(&packets[n]);
                assert!(!acks.is_empty(), "{at}");
                if ack { net.deliver_reverse(&acks); }
            }
            Step::Batch(list) => {
                net.now += u64::from(!core::mem::take(&mut pinned));
                let mut acks = Vec::new();
                for &n in list { delivered[n] = true; acks.extend(net.deliver_forward(&packets[n])); }
                net.deliver_reverse(&acks);
            }
            Step::AtDeadline(off) => {
                let d = *deadline.get_or_insert_with(|| net.a.rack.deadline.expect("RACK deadline"));
                net.now = d.checked_add_signed(off).unwrap();
                pinned = true;
            }
            Step::NextDeadline => { net.now = net.a.rack.deadline.expect("RACK deadline"); pinned = true; }
            Step::Timer => { net.a.timeout(net.now).unwrap(); timed_out |= net.a.consecutive_timeouts > 0; }
            Step::Expect(class) => {
                let c = &net.a.congestion;
                let obs = match (c.in_recovery(), c.pending_probe_response()) {
                    (false, None) => Class::Undetected,
                    (true, Some(s)) => { assert_eq!(s, probe.start, "{at}"); Class::Pending }
                    (true, None) => Class::Committed,
                    (false, Some(_)) => panic!("{at}"),
                };
                assert_eq!((obs, net.a.path_mtu_info().unwrap(), net.a.pmtud.as_ref().unwrap().probe.map(|p| p.start)), (class, before, Some(probe.start)), "{at}");
                if class == Class::Committed { assert!(c.ssthresh() < threshold, "{at}"); } else { assert_eq!(c.ssthresh(), threshold, "{at}"); }
            }
        }
    }
    let (mut resolved, mut bounded, mut repair_lost) = (None, true, !case.lose_repair);
    let check = |net: &Net, res: &mut Option<_>, to: bool| {
        if res.is_none() && net.a.pmtud.as_ref().unwrap().probe.map(|p| p.start) != Some(probe.start) {
            *res = Some((net.a.path_mtu_info().unwrap(), net.a.congestion.ssthresh(), net.a.congestion.cwnd(), to, net.now));
        }
    };
    net.now += 1;
    for n in 0..packets.len() {
        if n != 1 && !delivered[n] && !case.lost.contains(&n) {
            let acks = net.deliver_forward(&packets[n]);
            net.deliver_reverse(&acks);
            check(&net, &mut resolved, timed_out);
        }
    }
    for _ in 0..400 {
        if resolved.is_some() && net.a.acknowledged() == net.written.len() as u64 { break; }
        net.now += 1;
        let out = net.send();
        if out.is_empty() {
            net.now = net.now.max(net.a.next_deadline().expect("timer"));
            net.a.timeout(net.now).unwrap();
            if resolved.is_none() { timed_out |= net.a.consecutive_timeouts > 0; }
            check(&net, &mut resolved, timed_out);
            continue;
        }
        for bytes in out {
            let (seq, len) = net.seq(&bytes);
            let fresh = net.a.pmtud.as_ref().unwrap().probe.is_some_and(|p| p.start == seq) && seq != probe.start;
            if bytes.len() as u32 + net.header() > low && !fresh { bounded = false; }
            if !repair_lost && seq.in_window(probe.start, probe.end.distance_from(probe.start)) == Some(true) && len > 0 {
                repair_lost = true;
                continue;
            }
            let acks = net.deliver_forward(&bytes);
            net.deliver_reverse(&acks);
            check(&net, &mut resolved, timed_out);
        }
    }
    net.read();
    let (info, ssthresh, cwnd, timed_out, at) = resolved.unwrap_or_else(|| panic!("{label}: unresolved"));
    assert!(net.received == net.written && repair_lost, "{label}");
    let result = if timed_out { Final::Timeout } else if info.search_high == probe.size - 1 { Final::Isolated } else { Final::Other };
    match result {
        Final::Isolated => {
            assert_eq!((info.current_mtu, info.search_low, ssthresh), (before.current_mtu, before.search_low, threshold), "{label}");
            assert!(cwnd >= window && net.a.pmtud.as_ref().unwrap().deadline.is_some_and(|d| d > at), "{label}");
        }
        Final::Other | Final::Timeout => {
            assert!(info == before && ssthresh < threshold && cwnd < window, "{label}");
        }
    }
    (result, bounded)
}

fn run_all(cases: &[Case<'_>]) {
    for case in cases {
        for (ipv4, iss, prr) in [
            (true, 0x1000, false), (true, u32::MAX - 3000, true),
            (false, 0x1000, true), (false, u32::MAX - 3000, false),
        ] {
            let (result, bounded) = run(case, ipv4, iss, prr);
            assert!(bounded, "{} ipv4={ipv4} prr={prr}", case.name);
            if prr { assert!(result >= case.result, "{} prr {result:?}", case.name); } else { assert_eq!(result, case.result, "{}", case.name); }
        }
    }
}

use Class::*;
use Step::*;

const fn d(n: usize) -> Step { Deliver(n, true) }
const fn drop_ack(n: usize) -> Step { Deliver(n, false) }

const fn case<'a>(name: &'static str, mode: Mode, steps: &'a [Step], result: Final) -> Case<'a> {
    Case { name, mode, reordered_history: false, extra: 0, small: 0, steps, lost: &[], lose_repair: false, result }
}

#[test]
// NewReno (no SACK): two versus three eligible duplicate ACKs (RFC 5681
// DupThresh). Cumulative ACKs make a lost leading-progress ACK harmless when
// later ACKs cover it; a lost decisive ACK with no later segment leaves the
// probe to the retransmission timer, which is inconclusive and commits the
// response.
//= https://www.rfc-editor.org/rfc/rfc4821#section-6.1
//= type=test
//= reason=Real receiver NewReno/SACK/RACK traces in both families across serial wrap contrast leading-original delivery before DupThresh/RACK settling, actual leading-plus-probe loss, late leading delivery after detection, and reorder without probe loss. Table-driven detector-boundary schedules through real receiver Endpoints (pmtud_detector_boundary_tests.rs; both families, serial wrap, PRR off and on, reproducible seeds) add NewReno two versus three eligible duplicate ACKs, RFC 6675 IsLost two versus three discontiguous SACKed ranges and exactly 2*SMSS versus one byte more above the candidate, and RACK at the settling deadline - 1, = and + 1 with ACK-before-timer and timer-before-ACK orderings at equality, observed reordering and the three-SACK transition. At each boundary they lose the decisive or leading-progress ACK, batch genuine receiver ACKs at one tick, reorder leading and trailing originals and lose a repair copy, asserting the provisional classification before finite tail proof, the final isolated, other-loss or timeout outcome, MTU bounds, congestion commitment, packets within the MTU bound and complete delivery, including controls where ACK loss leaves insufficient evidence and recovery waits for a timer; seeded schedules never report an isolated probe loss when another original or a repair copy was lost. Finite tail/recovery proof gates isolation; other detected loss commits congestion response with unchanged MTU bounds and eventual stream progress. Existing trailing-hole, repair-copy, ECN, matching-PTB and inconclusive-RTO controls remain complementary. With PRR, byte-granular repair can end a NewReno isolated probe loss at the RTO, or leave the probe's tail as the RFC 6675 rescue retransmission, which commits the response: more conservative outcomes, with packet-aware recovery left to T22. Full timing/reordering robustness beyond these detector conditions remains unestablished: a finite-time ambiguity, not a missing detector function; sufficiently late leading originals are conservatively treated as other loss, not magically identified as reorder. Counterexample, for the T23 disposition: Drop the probe and withhold its leading original until after the selected loss detector fires. Through that decision, the sender's observations are identical to a run in which both packets were lost. Later delivery of the leading original cannot make the earlier decision distinguish those runs. Losing its progress ACK extends the ambiguity. Retain the whole timely/robust loss-reporting advice as TODO for that evidence/interpretation boundary.
//# It is important that the Packetization Layer has a timely and robust mechanism for detecting and reporting losses. PLPMTUD makes MTU adjustments on the basis of detected losses. Any delays or inaccuracy in loss notification is likely to result in incorrect MTU decisions or slow convergence. It is important that the mechanism can robustly distinguish between the isolated loss of just a probe and other losses in the probe's leading and trailing windows.
fn newreno_duplicate_ack_threshold_boundaries() {
    run_all(&[
        case("two dupacks, decisive ACK lost", Mode::NewReno, &[d(L), d(T0), d(T1), drop_ack(T2), Expect(Undetected)], Final::Timeout),
        case("three dupacks", Mode::NewReno, &[d(L), d(T0), d(T1), Expect(Undetected), d(T2), Expect(Pending)], Final::Isolated),
        Case { extra: 1, ..case("decisive ACK lost, T3 supplies", Mode::NewReno, &[d(L), d(T0), d(T1), drop_ack(T2), Expect(Undetected), d(T3), Expect(Pending)], Final::Isolated) },
        case("ACKs batched", Mode::NewReno, &[d(L), Batch(&[T0, T1, T2]), Expect(Pending)], Final::Isolated),
        Case { extra: 1, ..case("trailing reordered", Mode::NewReno, &[d(L), d(T3), d(T1), Expect(Undetected), d(T0), Expect(Pending)], Final::Isolated) },
        Case { extra: 2, ..case("leading before 3rd dupack", Mode::NewReno, &[d(T0), d(T1), Expect(Undetected), d(L), d(T2), d(T3), Expect(Undetected), d(T4), Expect(Pending)], Final::Isolated) },
        case("leading after 3rd dupack", Mode::NewReno, &[d(T0), d(T1), d(T2), Expect(Committed), d(L), Expect(Committed)], Final::Other),
        Case { extra: 1, ..case("leading ACK lost, covered", Mode::NewReno, &[drop_ack(L), d(T0), d(T1), d(T2), Expect(Undetected), d(T3), Expect(Pending)], Final::Isolated) },
        case("leading ACK lost, timer", Mode::NewReno, &[drop_ack(L), d(T0), d(T1), d(T2), Expect(Undetected)], Final::Timeout),
        Case { lose_repair: true, ..case("repair lost", Mode::NewReno, &[d(L), d(T0), d(T1), d(T2), Expect(Pending)], Final::Timeout) },
        Case { lost: &[L], ..case("leading lost", Mode::NewReno, &[d(T0), d(T1), d(T2), Expect(Committed)], Final::Other) },
    ]);
}

#[test]
// RFC 6675 IsLost (sack.rs is_lost) at its two boundaries, with ACK loss
// keeping DupAcks below three: two versus three discontiguous SACKed ranges
// above the candidate (one-byte segments keep the bytes below 2*SMSS), and
// exactly 2*SMSS versus one byte more SACKed above it.
//= https://www.rfc-editor.org/rfc/rfc4821#section-6.1
//= type=test
//= reason=Real receiver NewReno/SACK/RACK traces in both families across serial wrap contrast leading-original delivery before DupThresh/RACK settling, actual leading-plus-probe loss, late leading delivery after detection, and reorder without probe loss. Table-driven detector-boundary schedules through real receiver Endpoints (pmtud_detector_boundary_tests.rs; both families, serial wrap, PRR off and on, reproducible seeds) add NewReno two versus three eligible duplicate ACKs, RFC 6675 IsLost two versus three discontiguous SACKed ranges and exactly 2*SMSS versus one byte more above the candidate, and RACK at the settling deadline - 1, = and + 1 with ACK-before-timer and timer-before-ACK orderings at equality, observed reordering and the three-SACK transition. At each boundary they lose the decisive or leading-progress ACK, batch genuine receiver ACKs at one tick, reorder leading and trailing originals and lose a repair copy, asserting the provisional classification before finite tail proof, the final isolated, other-loss or timeout outcome, MTU bounds, congestion commitment, packets within the MTU bound and complete delivery, including controls where ACK loss leaves insufficient evidence and recovery waits for a timer; seeded schedules never report an isolated probe loss when another original or a repair copy was lost. Finite tail/recovery proof gates isolation; other detected loss commits congestion response with unchanged MTU bounds and eventual stream progress. Existing trailing-hole, repair-copy, ECN, matching-PTB and inconclusive-RTO controls remain complementary. With PRR, byte-granular repair can end a NewReno isolated probe loss at the RTO, or leave the probe's tail as the RFC 6675 rescue retransmission, which commits the response: more conservative outcomes, with packet-aware recovery left to T22. Full timing/reordering robustness beyond these detector conditions remains unestablished: a finite-time ambiguity, not a missing detector function; sufficiently late leading originals are conservatively treated as other loss, not magically identified as reorder. Counterexample, for the T23 disposition: Drop the probe and withhold its leading original until after the selected loss detector fires. Through that decision, the sender's observations are identical to a run in which both packets were lost. Later delivery of the leading original cannot make the earlier decision distinguish those runs. Losing its progress ACK extends the ambiguity. Retain the whole timely/robust loss-reporting advice as TODO for that evidence/interpretation boundary.
//# It is important that the Packetization Layer has a timely and robust mechanism for detecting and reporting losses. PLPMTUD makes MTU adjustments on the basis of detected losses. Any delays or inaccuracy in loss notification is likely to result in incorrect MTU decisions or slow convergence. It is important that the mechanism can robustly distinguish between the isolated loss of just a probe and other losses in the probe's leading and trailing windows.
fn sack_islost_range_and_byte_boundaries() {
    run_all(&[
        case("2*SMSS, decisive ACK lost", Mode::Sack, &[d(L), drop_ack(T0), d(T1), drop_ack(T2), Expect(Undetected)], Final::Timeout),
        Case { small: 1, ..case("2*SMSS + 1 byte", Mode::Sack, &[d(L), drop_ack(T0), d(T1), Expect(Undetected), d(T3), Expect(Pending)], Final::Isolated) },
        Case { small: 3, ..case("2 vs 3 discontiguous ranges", Mode::Sack, &[d(L), drop_ack(T0), d(T3), Expect(Undetected), d(T5), Expect(Pending)], Final::Isolated) },
        case("three SACK ACKs", Mode::Sack, &[d(L), d(T0), d(T1), Expect(Undetected), d(T2), Expect(Pending)], Final::Isolated),
        case("ACKs batched", Mode::Sack, &[d(L), Batch(&[T0, T1, T2]), Expect(Pending)], Final::Isolated),
        case("leading before IsLost", Mode::Sack, &[d(T0), d(L), d(T1), Expect(Undetected), d(T2), Expect(Pending)], Final::Isolated),
        case("leading after IsLost", Mode::Sack, &[d(T0), d(T1), d(T2), Expect(Committed), d(L), Expect(Committed)], Final::Other),
        Case { small: 1, ..case("trailing reordered", Mode::Sack, &[d(L), d(T3), d(T1), Expect(Undetected), d(T0), Expect(Pending)], Final::Isolated) },
        Case { lose_repair: true, ..case("repair lost", Mode::Sack, &[d(L), d(T0), d(T1), d(T2), Expect(Pending)], Final::Timeout) },
    ]);
}

#[test]
// RACK (RFC 8985): the settling deadline - 1, = and + 1, with the leading
// original arriving at each and both ACK-before-timer and timer-before-ACK
// orderings at equality; the three-SACK transition to a zero window and its
// suppression by observed reordering. A leading original delivered in time
// whose ACK is lost is, through the timer's decision, indistinguishable from
// its loss: other loss.
//= https://www.rfc-editor.org/rfc/rfc4821#section-6.1
//= type=test
//= reason=Real receiver NewReno/SACK/RACK traces in both families across serial wrap contrast leading-original delivery before DupThresh/RACK settling, actual leading-plus-probe loss, late leading delivery after detection, and reorder without probe loss. Table-driven detector-boundary schedules through real receiver Endpoints (pmtud_detector_boundary_tests.rs; both families, serial wrap, PRR off and on, reproducible seeds) add NewReno two versus three eligible duplicate ACKs, RFC 6675 IsLost two versus three discontiguous SACKed ranges and exactly 2*SMSS versus one byte more above the candidate, and RACK at the settling deadline - 1, = and + 1 with ACK-before-timer and timer-before-ACK orderings at equality, observed reordering and the three-SACK transition. At each boundary they lose the decisive or leading-progress ACK, batch genuine receiver ACKs at one tick, reorder leading and trailing originals and lose a repair copy, asserting the provisional classification before finite tail proof, the final isolated, other-loss or timeout outcome, MTU bounds, congestion commitment, packets within the MTU bound and complete delivery, including controls where ACK loss leaves insufficient evidence and recovery waits for a timer; seeded schedules never report an isolated probe loss when another original or a repair copy was lost. Finite tail/recovery proof gates isolation; other detected loss commits congestion response with unchanged MTU bounds and eventual stream progress. Existing trailing-hole, repair-copy, ECN, matching-PTB and inconclusive-RTO controls remain complementary. With PRR, byte-granular repair can end a NewReno isolated probe loss at the RTO, or leave the probe's tail as the RFC 6675 rescue retransmission, which commits the response: more conservative outcomes, with packet-aware recovery left to T22. Full timing/reordering robustness beyond these detector conditions remains unestablished: a finite-time ambiguity, not a missing detector function; sufficiently late leading originals are conservatively treated as other loss, not magically identified as reorder. Counterexample, for the T23 disposition: Drop the probe and withhold its leading original until after the selected loss detector fires. Through that decision, the sender's observations are identical to a run in which both packets were lost. Later delivery of the leading original cannot make the earlier decision distinguish those runs. Losing its progress ACK extends the ambiguity. Retain the whole timely/robust loss-reporting advice as TODO for that evidence/interpretation boundary.
//# It is important that the Packetization Layer has a timely and robust mechanism for detecting and reporting losses. PLPMTUD makes MTU adjustments on the basis of detected losses. Any delays or inaccuracy in loss notification is likely to result in incorrect MTU decisions or slow convergence. It is important that the mechanism can robustly distinguish between the isolated loss of just a probe and other losses in the probe's leading and trailing windows.
fn rack_deadline_and_three_sack_boundaries() {
    run_all(&[
        case("two SACKs: deadline - 1 then =", Mode::Rack, &[d(L), d(T0), d(T1), Expect(Undetected), AtDeadline(-1), Timer, Expect(Undetected), AtDeadline(0), Timer, Expect(Pending)], Final::Isolated),
        case("three-SACK transition", Mode::Rack, &[d(L), d(T0), d(T1), Expect(Undetected), d(T2), Expect(Pending)], Final::Isolated),
        Case { reordered_history: true, ..case("3 SACKs after reorder", Mode::Rack, &[d(L), d(T0), d(T1), d(T2), Expect(Undetected), AtDeadline(-1), Timer, Expect(Undetected), AtDeadline(0), Timer, Expect(Pending)], Final::Isolated) },
        case("leading at deadline - 1", Mode::Rack, &[d(T0), d(T1), AtDeadline(-1), d(L), AtDeadline(0), Timer, Expect(Undetected), NextDeadline, Timer, Expect(Pending)], Final::Isolated),
        case("leading at deadline, ACK first", Mode::Rack, &[d(T0), d(T1), AtDeadline(0), d(L), Timer, Expect(Undetected), NextDeadline, Timer, Expect(Pending)], Final::Isolated),
        case("leading at deadline, timer first", Mode::Rack, &[d(T0), d(T1), AtDeadline(0), Timer, Expect(Committed), d(L), Expect(Committed)], Final::Other),
        case("leading at deadline + 1", Mode::Rack, &[d(T0), d(T1), AtDeadline(0), Timer, AtDeadline(1), d(L), Expect(Committed)], Final::Other),
        case("leading at deadline - 1, ACK lost", Mode::Rack, &[d(T0), d(T1), AtDeadline(-1), drop_ack(L), AtDeadline(0), Timer, Expect(Committed)], Final::Other),
        case("ACKs batched", Mode::Rack, &[d(L), Batch(&[T0, T1, T2]), Expect(Pending)], Final::Isolated),
        case("trailing reordered", Mode::Rack, &[d(L), d(T2), d(T0), d(T1), Expect(Undetected), AtDeadline(0), Timer, Expect(Pending)], Final::Isolated),
        case("all trailing ACKs lost", Mode::Rack, &[d(L), drop_ack(T0), drop_ack(T1), drop_ack(T2), Expect(Undetected)], Final::Timeout),
        Case { lose_repair: true, ..case("repair lost", Mode::Rack, &[d(L), d(T0), d(T1), d(T2), Expect(Pending)], Final::Timeout) },
    ]);
}

#[test]
// Seeded expansion around the same boundaries, every detector: the leading
// and five trailing originals arrive in a random order, some in one-tick
// batches; receiver ACKs are lost at random; some originals are lost for
// good; sometimes the probe's first repair copy too. Whatever the detector
// decides, the schedule never reports an isolated probe loss when another
// original was lost, a non-isolated outcome supplies no MTU bound and
// commits the congestion response, packets stay within the MTU bound and
// the receiver gets the complete stream (asserted by `run`).
//= https://www.rfc-editor.org/rfc/rfc4821#section-6.1
//= type=test
//= reason=Real receiver NewReno/SACK/RACK traces in both families across serial wrap contrast leading-original delivery before DupThresh/RACK settling, actual leading-plus-probe loss, late leading delivery after detection, and reorder without probe loss. Table-driven detector-boundary schedules through real receiver Endpoints (pmtud_detector_boundary_tests.rs; both families, serial wrap, PRR off and on, reproducible seeds) add NewReno two versus three eligible duplicate ACKs, RFC 6675 IsLost two versus three discontiguous SACKed ranges and exactly 2*SMSS versus one byte more above the candidate, and RACK at the settling deadline - 1, = and + 1 with ACK-before-timer and timer-before-ACK orderings at equality, observed reordering and the three-SACK transition. At each boundary they lose the decisive or leading-progress ACK, batch genuine receiver ACKs at one tick, reorder leading and trailing originals and lose a repair copy, asserting the provisional classification before finite tail proof, the final isolated, other-loss or timeout outcome, MTU bounds, congestion commitment, packets within the MTU bound and complete delivery, including controls where ACK loss leaves insufficient evidence and recovery waits for a timer; seeded schedules never report an isolated probe loss when another original or a repair copy was lost. Finite tail/recovery proof gates isolation; other detected loss commits congestion response with unchanged MTU bounds and eventual stream progress. Existing trailing-hole, repair-copy, ECN, matching-PTB and inconclusive-RTO controls remain complementary. With PRR, byte-granular repair can end a NewReno isolated probe loss at the RTO, or leave the probe's tail as the RFC 6675 rescue retransmission, which commits the response: more conservative outcomes, with packet-aware recovery left to T22. Full timing/reordering robustness beyond these detector conditions remains unestablished: a finite-time ambiguity, not a missing detector function; sufficiently late leading originals are conservatively treated as other loss, not magically identified as reorder. Counterexample, for the T23 disposition: Drop the probe and withhold its leading original until after the selected loss detector fires. Through that decision, the sender's observations are identical to a run in which both packets were lost. Later delivery of the leading original cannot make the earlier decision distinguish those runs. Losing its progress ACK extends the ambiguity. Retain the whole timely/robust loss-reporting advice as TODO for that evidence/interpretation boundary.
//# It is important that the Packetization Layer has a timely and robust mechanism for detecting and reporting losses. PLPMTUD makes MTU adjustments on the basis of detected losses. Any delays or inaccuracy in loss notification is likely to result in incorrect MTU decisions or slow convergence. It is important that the mechanism can robustly distinguish between the isolated loss of just a probe and other losses in the probe's leading and trailing windows.
fn seeded_detector_schedules_never_isolate_other_loss() {
    for mode in [Mode::NewReno, Mode::Sack, Mode::Rack] {
        let mut seen = [false; 3];
        for seed in 1..=24u64 {
            let mut rng = Rng::new(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
            let mut order = vec![L, T0, T1, T2, T3, T4];
            for i in (1..order.len()).rev() {
                order.swap(i, rng.usize(i + 1));
            }
            let lost: Vec<usize> = order.iter().copied().filter(|_| rng.usize(6) == 0).collect();
            let mut arriving: Vec<usize> = order.into_iter().filter(|n| !lost.contains(n)).collect();
            let mut steps = Vec::new();
            while !arriving.is_empty() {
                let take = if rng.usize(4) == 0 { arriving.len().min(3) } else { 1 };
                let group: Vec<usize> = arriving.drain(..take).collect();
                if group.len() > 1 { steps.push(Step::Batch(group.leak())); } else { steps.push(Step::Deliver(group[0], rng.usize(4) != 0)); }
            }
            let c = Case {
                name: "seeded", mode, reordered_history: rng.usize(3) == 0,
                extra: 2, small: 0, steps: &steps, lost: &lost, lose_repair: rng.usize(5) == 0, result: Final::Isolated,
            };
            for (ipv4, iss, prr) in [(true, 0x1000, false), (false, u32::MAX - 3000, true)] {
                let (result, bounded) = run(&c, ipv4, iss, prr);
                assert!(bounded);
                seen[result as usize] = true;
                if !lost.is_empty() || c.lose_repair {
                    assert_ne!(result, Final::Isolated, "{mode:?} seed={seed}");
                }
            }
        }
        assert_eq!(seen, [true; 3], "{mode:?}");
    }
}
