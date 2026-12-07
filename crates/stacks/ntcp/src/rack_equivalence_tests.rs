// Randomized operation sequences over Rack and the walk-based reference
// ledger (rack_reference.rs, which holds an interval per entry as master
// did): every result, every interval and every scalar must stay identical
// while the ledger is not constrained. Rack gets SPARE more entries than
// the reference, so it refuses a SACK split exactly where the reference
// would overflow; a seed is compared until the reference abandons its
// ledger. Operations follow the connection's use: fresh data only at the
// high edge, repairs inside the flight, selections resolved (or abandoned
// with an unsubmitted suffix) before input.
use super::reference::Reference;
use super::*;
use crate::connection::TimestampGranularity;
use alloc::{format, string::String, vec::Vec};
extern crate std;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next() % n }
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

struct Pending {
    selection: DepartureSelection,
    start: Seq,
    end: Seq,
    offset: u32,
    retransmit: bool,
    undo: Option<(RetryUndo, RetryUndo)>,
}

struct Model {
    rack: Rack,
    reference: Reference,
    scoreboard: Scoreboard,
    rng: Rng,
    una: Seq,
    nxt: Seq,
    now: u64,
    mss: u32,
    timestamps: Option<TimestampGranularity>,
    pending: Option<Pending>,
    // Receiver-like ACKs: in order, SACK blocks reaching the high edge.
    orderly: bool,
    // SACK negotiated: otherwise the scoreboard stays empty.
    sack: bool,
    // Request/response: one selection at a time, committed whole and
    // mostly acknowledged whole, so the ledger holds an entry or two.
    exchange: bool,
    // The reference overflowed its ledger and abandoned it, where Rack,
    // with SPARE more entries, refuses a split instead.
    constrained: bool,
    trace: Vec<String>,
}

// A copy holding the single interval in the ledger, as the walking
// implementations do.
fn settled(r: &Rack) -> Rack {
    let mut r = r.clone();
    r.settle();
    r
}

// Expands any super-segment intervals into their virtual scalar wire segments
// for exact structural comparison against the per-segment walking Reference.
fn materialize(r: &Rack) -> Vec<Interval> {
    let settled = settled(r);
    let mut out = Vec::new();
    for &iv in settled.intervals.iter() {
        if !iv.is_super() {
            out.push(iv);
        } else {
            let size = u32::from(iv.gso_size);
            for k in 0..u32::from(iv.gso_segs) {
                let s = iv.start.wrapping_add(k * size);
                let e = if k + 1 == u32::from(iv.gso_segs) {
                    iv.end
                } else {
                    s.wrapping_add(size)
                };
                out.push(iv.slice_super(s, e, 1));
            }
        }
    }
    out
}

fn snapshot_rack(r: &Rack) -> String {
    format!(
        "{:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?}",
        r.capacity - SPARE,
        r.departure.generation,
        r.departure.selection(),
        r.sample_floor,
        r.fallback,
        r.latest,
        r.fack,
        r.min_rtt,
        r.min_rtt_buckets,
        r.rtt,
        r.reordering_seen,
        r.reordering,
        r.reordering_events,
        r.multiplier,
        r.persist,
        r.reo_grew,
        r.dsack_round,
        r.deadline,
        r.ack_sample,
        r.delivered_segments,
        r.delivered_segments_valid,
    )
}

fn snapshot_reference(r: &Reference) -> String {
    format!(
        "{:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?}",
        r.capacity,
        r.selection_generation,
        r.departure_selection,
        r.sample_floor,
        r.fallback,
        r.latest,
        r.fack,
        r.min_rtt,
        r.min_rtt_buckets,
        r.rtt,
        r.reordering_seen,
        r.reordering,
        r.reordering_events,
        r.multiplier,
        r.persist,
        r.reo_grew,
        r.dsack_round,
        r.deadline,
        r.ack_sample,
        r.delivered_segments,
        r.delivered_segments_valid,
    )
}

impl Model {
    fn exchanging(seed: u64) -> Self {
        Self {
            exchange: true,
            ..Self::new(seed)
        }
    }

    fn new(seed: u64) -> Self {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let capacity = match rng.below(4) {
            0 => 8 + rng.below(24) as usize,
            1 => 64 + rng.below(64) as usize,
            _ => 4096,
        };
        let base = match rng.below(3) {
            0 => Seq(u32::MAX - rng.below(3000) as u32),
            1 => Seq(rng.next() as u32),
            _ => Seq(1000),
        };
        let mss = [1, 7, 100, 536][rng.below(4) as usize];
        let timestamps = match rng.below(3) {
            0 => None,
            1 => Some(TimestampGranularity::Milliseconds),
            _ => Some(TimestampGranularity::Microseconds),
        };
        let now = 1 + rng.below(1000);
        let orderly = rng.chance(50);
        let sack = rng.chance(85);
        let mut scoreboard = Scoreboard::with_capacity(capacity).unwrap();
        scoreboard.update(base, base, &[None; 4]);
        Self {
            rack: Rack::with_capacity(capacity + SPARE).unwrap(),
            reference: Reference::with_capacity(capacity).unwrap(),
            scoreboard,
            rng,
            una: base,
            nxt: base,
            now,
            mss,
            timestamps,
            pending: None,
            orderly,
            sack,
            exchange: false,
            constrained: false,
            trace: Vec::new(),
        }
    }

    fn note(&mut self, op: String) {
        self.trace.push(op);
    }

    fn context(&self) -> String {
        format!("{:?}", &self.trace[self.trace.len().saturating_sub(40)..])
    }

    fn check(&mut self) {
        assert_eq!(self.rack.split_refusals, 0, "{}", self.context());
        let a: Vec<Interval> = materialize(&self.rack);
        let b: Vec<Interval> = self.reference.intervals.iter().copied().collect();
        if a != b || snapshot_rack(&self.rack) != snapshot_reference(&self.reference) {
            panic!(
                "diverged after {}\nrack {a:?}\n{}\nreference {b:?}\n{}",
                self.context(),
                snapshot_rack(&self.rack),
                snapshot_reference(&self.reference)
            );
        }
        let mss = self.mss;
        let trace = self.context();
        let context = || trace.clone();
        let r = &mut self.rack;
        let o = &self.reference;
        assert_eq!(r.pipe(), o.pipe(), "{}", context());
        assert_eq!(
            format!("{:?}", r.packet_counts()),
            format!("{:?}", o.packet_counts()),
            "{}",
            context()
        );
        assert_eq!(
            format!("{:?}", r.diagnostic_packet_counts()),
            format!("{:?}", o.diagnostic_packet_counts()),
            "{}",
            context()
        );
        assert_eq!(
            format!("{:?}", r.counts()),
            format!("{:?}", o.counts()),
            "{}",
            context()
        );
        for m in [mss, mss + 1, 1, 536] {
            assert_eq!(
                r.has_short_transmission(m),
                o.has_short_transmission(m),
                "{}",
                context()
            );
            assert_eq!(r.lowest_lost(m), o.lowest_lost(m), "{}", context());
            assert_eq!(r.tail_segment(m), o.tail_segment(m), "{}", context());
        }
        assert_eq!(r.latest_delivered(), o.latest_delivered());
        assert_eq!(r.min_rtt(), o.min_rtt());
        assert_eq!(r.adaptation(), o.adaptation());
        assert_eq!(r.valid(), o.valid());
        assert_eq!(r.empty_valid(), o.empty_valid());
        assert_eq!(r.departure_selection(), o.departure_selection());
        let span = self.nxt.distance_from(self.una);
        for _ in 0..4 {
            let seq = self
                .una
                .wrapping_add(self.rng.below(u64::from(span) + 2) as u32)
                .wrapping_add(0u32.wrapping_sub(1));
            let end = seq.wrapping_add(1 + self.rng.below(2 * u64::from(mss)) as u32);
            let r = &mut self.rack;
            let o = &self.reference;
            assert_eq!(r.head_transmission(seq), o.head_transmission(seq));
            assert_eq!(
                r.original_retry_span(seq, end),
                o.original_retry_span(seq, end)
            );
            assert_eq!(
                format!("{:?}", r.retry_undo(seq, end)),
                format!("{:?}", o.retry_undo(seq, end))
            );
            let coalesce = |iter: alloc::vec::Vec<(Seq, Seq)>| {
                let mut merged: Vec<(Seq, Seq)> = Vec::new();
                for (l, r) in iter {
                    if let Some(last) = merged.last_mut()
                        && last.1 == l
                    {
                        last.1 = r;
                    } else {
                        merged.push((l, r));
                    }
                }
                merged
            };
            assert_eq!(
                coalesce(r.lost_ranges(seq, end).collect()),
                coalesce(o.lost_ranges(seq, end).collect())
            );
        }
    }

    fn advance(&mut self) {
        if self.orderly {
            self.now += self.rng.below(300);
            return;
        }
        self.now += match self.rng.below(4) {
            0 => 0,
            1 => 1 + self.rng.below(10),
            2 => 1 + self.rng.below(2_000),
            _ => 1 + self.rng.below(200_000),
        };
    }

    // One interval edge of the flight, or any byte inside it.
    fn edge(&mut self) -> Seq {
        let span = self.nxt.distance_from(self.una);
        if span == 0 {
            return self.una;
        }
        let edges: Vec<Seq> = self.reference.intervals.iter().map(|r| r.end).collect();
        if !edges.is_empty() && self.rng.chance(75) {
            edges[self.rng.below(edges.len() as u64) as usize]
        } else {
            self.una
                .wrapping_add(self.rng.below(u64::from(span) + 1) as u32)
        }
    }

    fn fresh(&mut self) {
        let len = match self.rng.below(4) {
            0 => 1 + self.rng.below(u64::from(self.mss)) as u32,
            1 => self.mss,
            _ => 1 + self.rng.below(4 * u64::from(self.mss)) as u32,
        };
        let (start, end) = (self.nxt, self.nxt.wrapping_add(len));
        let now = self.now;
        self.note(format!("fresh {start:?}..{end:?} @{now}"));
        let valid = self.reference.valid();
        self.rack.transmit(start, end, now, false);
        self.reference.transmit(start, end, now, false);
        if valid && !self.reference.valid() {
            self.constrained = true;
            return;
        }
        let in_window = self.rng.chance(50);
        self.rack.commit_original_window(start, end, in_window);
        self.reference.commit_original_window(start, end, in_window);
        self.nxt = end;
        self.select(start, end, false, None);
    }

    fn select(
        &mut self,
        start: Seq,
        end: Seq,
        retransmit: bool,
        undo: Option<(RetryUndo, RetryUndo)>,
    ) {
        let selection = self.rack.departure_selection();
        assert_eq!(selection, self.reference.departure_selection());
        let Some(selection) = selection else {
            return;
        };
        if self.exchange || self.rng.chance(40) {
            // Scalar output: committed whole at once.
            if self.rng.chance(30) {
                self.advance();
            }
            let now = self.now;
            self.note(format!("commit whole @{now}"));
            assert_eq!(
                self.rack.commit_departure(selection, start, end, now),
                self.reference.commit_departure(selection, start, end, now)
            );
        } else {
            self.pending = Some(Pending {
                selection,
                start,
                end,
                offset: 0,
                retransmit,
                undo,
            });
        }
    }

    fn repair(&mut self) {
        if self.una == self.nxt {
            return;
        }
        let mss = self.mss;
        let (start, end) = match self.rng.below(4) {
            0 | 1 => match self.reference.lowest_lost(mss) {
                Some(range) => range,
                None => return,
            },
            2 => match self.reference.tail_segment(mss) {
                Some(range) => range,
                None => return,
            },
            _ => {
                let a = self.edge();
                let b = self.edge();
                let (a, b) = if b.after(a) { (a, b) } else { (b, a) };
                if a == b {
                    return;
                }
                (a, b)
            }
        };
        let undo = match (
            self.rack.retry_undo(start, end),
            self.reference.retry_undo(start, end),
        ) {
            (Some(a), Some(b)) => Some((a, b)),
            (None, None) => None,
            (a, b) => panic!("retry_undo {a:?} {b:?}"),
        };
        let probe = self.rng.chance(20);
        let now = self.now;
        self.note(format!("repair {start:?}..{end:?} probe={probe} @{now}"));
        let valid = self.reference.valid();
        self.rack.transmit(start, end, now, true);
        self.reference.transmit(start, end, now, true);
        if !probe {
            self.rack.commit_retry_span(start, end);
            self.reference.commit_retry_span(start, end);
        }
        if valid && !self.reference.valid() {
            self.constrained = true;
            return;
        }
        self.select(start, end, true, undo);
    }

    fn continue_pending(&mut self) {
        let Some(mut p) = self.pending.take() else {
            return;
        };
        let total = p.end.distance_from(p.start);
        let rest = total - p.offset;
        if self.rng.chance(20) {
            self.advance();
        }
        let now = self.now;
        let size = 1 + self.rng.below(u64::from(self.mss.min(rest).max(1))) as u32;
        let piece = rest.min(if self.rng.chance(50) { self.mss } else { size });
        let start = p.start.wrapping_add(p.offset);
        if self.rng.chance(25) {
            // A GSO group of whole segments from here.
            let segments = 1 + self.rng.below(4) as u32;
            let bytes = rest.min(segments * self.mss) as usize;
            let segment = self.mss;
            self.note(format!("group {start:?} +{bytes} by {segment} @{now}"));
            let valid = self
                .rack
                .validate_departure_group(p.selection, start, segment, bytes, now);
            let expected =
                self.reference
                    .validate_departure_group(p.selection, start, segment, bytes, now);
            if valid != expected && self.short_of_entries() {
                self.constrained = true;
                return;
            }
            assert_eq!(valid, expected);
            if valid && self.rng.chance(50) {
                // Accepted whole: what committing each segment in turn leaves,
                // dirty ranges and storage layout included.
                self.note(format!("commit group @{now}"));
                let mut whole = self.rack.grown(self.rack.capacity).unwrap();
                let mut each = self.rack.grown(self.rack.capacity).unwrap();
                for k in 0..bytes.div_ceil(segment as usize) {
                    let a = start.wrapping_add(k as u32 * segment);
                    let b = start.wrapping_add(((k + 1) * segment as usize).min(bytes) as u32);
                    each.commit_validated_departure(p.selection, a, b, now);
                    self.reference
                        .commit_validated_departure(p.selection, a, b, now);
                }
                whole.commit_validated_group(p.selection, start, segment, bytes, now);
                self.rack
                    .commit_validated_group(p.selection, start, segment, bytes, now);
                assert_eq!(
                    materialize(&whole),
                    materialize(&each),
                    "{}",
                    self.context()
                );
                assert_eq!(
                    snapshot_rack(&whole),
                    snapshot_rack(&each),
                    "{}",
                    self.context()
                );
                assert_eq!(whole.pipe(), each.pipe(), "{}", self.context());
                assert_eq!(
                    whole.packet_counts(),
                    each.packet_counts(),
                    "{}",
                    self.context()
                );
                assert_eq!(
                    whole.diagnostic_packet_counts(),
                    each.diagnostic_packet_counts(),
                    "{}",
                    self.context()
                );
                p.offset += bytes as u32;
                if p.offset < total {
                    self.pending = Some(p);
                }
                return;
            }
        }
        let end = start.wrapping_add(piece);
        self.note(format!("depart {start:?}..{end:?} @{now}"));
        let valid = self.rack.validate_departure(p.selection, start, end, now);
        let expected = self
            .reference
            .validate_departure(p.selection, start, end, now);
        if valid != expected && self.short_of_entries() {
            self.constrained = true;
            return;
        }
        assert_eq!(valid, expected);
        if valid {
            self.rack
                .commit_validated_departure(p.selection, start, end, now);
            self.reference
                .commit_validated_departure(p.selection, start, end, now);
            p.offset += piece;
        }
        if valid && p.offset < total && !self.rng.chance(10) {
            self.pending = Some(p);
        }
    }

    // Whether a departure's splits may need the entries Rack holds beyond
    // the reference's: a group splits at most at each of its edges.
    fn short_of_entries(&self) -> bool {
        self.reference.intervals.len() + 5 > self.reference.capacity
    }

    fn cancel(&mut self) {
        let Some(p) = self.pending.take() else {
            return;
        };
        if p.retransmit {
            if let Some((a, b)) = p.undo {
                self.note(format!("cancel retry {:?}", p.selection));
                assert_eq!(
                    self.rack.cancel_retry(p.selection, a),
                    self.reference.cancel_retry(p.selection, b)
                );
            }
        } else {
            self.note(format!("cancel fresh {:?}", p.selection));
            let cancelled = self.rack.cancel_unsubmitted_fresh(p.selection);
            assert_eq!(
                cancelled,
                self.reference.cancel_unsubmitted_fresh(p.selection)
            );
            if cancelled {
                self.nxt = p.start;
            }
        }
    }

    fn ack(&mut self) {
        let span = self.nxt.distance_from(self.una);
        let ack = if self.exchange && self.rng.chance(70) {
            // Everything sent, as a response acknowledges its request.
            self.nxt
        } else if self.rng.chance(40) || span == 0 {
            self.una
        } else {
            let edge = self.edge();
            if edge.after(self.una) { edge } else { self.una }
        };
        let mut blocks = [None; 4];
        let count = self.rng.below(5) as usize;
        if self.orderly {
            let a = self.edge();
            if a.after(ack) && self.nxt.after(a) {
                blocks[0] = Some((a.0, self.nxt.0));
            }
        }
        for slot in blocks
            .iter_mut()
            .take(count)
            .skip(usize::from(self.orderly))
        {
            let a = self.edge();
            let b = self.edge();
            let (a, b) = if b.after(a) { (a, b) } else { (b, a) };
            if a != b {
                *slot = Some((a.0, b.0));
            }
        }
        if self.rng.chance(5) && span != 0 {
            // A DSACK of the acknowledged prefix, or below it.
            let left = self
                .una
                .wrapping_add(0u32.wrapping_sub(1 + self.rng.below(50) as u32));
            blocks[0] = Some((left.0, ack.0));
        }
        let high = self.nxt;
        let now = self.now;
        let echo = match (self.timestamps, self.rng.below(3)) {
            (None, _) => None,
            (Some(_), 0) => None,
            (Some(g), _) => {
                // Echo some transmission's tick, often the latest one.
                let sent: Vec<u64> = self.reference.intervals.iter().map(|r| r.sent).collect();
                let pick = if sent.is_empty() {
                    now
                } else {
                    sent[self.rng.below(sent.len() as u64) as usize]
                };
                Some(g.tick_in(pick, CallerTimebase::default()) as u32)
            }
        };
        let sack = self.sack;
        self.note(format!(
            "ack {ack:?} sack={sack} {blocks:?} echo={echo:?} @{now}"
        ));
        let valid = self.reference.valid();
        if sack {
            let update = self.scoreboard.update(ack, high, &blocks);
            let mss = self.mss;
            let expected = self.reference.acknowledge(
                ack,
                high,
                &self.scoreboard,
                now,
                echo,
                self.timestamps,
                mss,
                update.dsack,
            );
            let got = self.rack.acknowledge(
                ack,
                high,
                &mut self.scoreboard,
                now,
                echo,
                self.timestamps,
                mss,
                update.dsack,
            );
            if valid && !self.reference.valid() {
                self.constrained = true;
                return;
            }
            assert_eq!(got, expected, "{}", self.context());
        } else {
            let mss = self.mss;
            let expected = self.reference.acknowledge(
                ack,
                high,
                &self.scoreboard,
                now,
                echo,
                self.timestamps,
                mss,
                false,
            );
            let got = self.rack.acknowledge(
                ack,
                high,
                &mut self.scoreboard,
                now,
                echo,
                self.timestamps,
                mss,
                false,
            );
            assert_eq!(got, expected, "{}", self.context());
        }
        self.rack.trim_cumulative(ack);
        self.reference.trim_cumulative(ack);
        self.una = ack;
    }

    fn step(&mut self) {
        if self.exchange && self.pending.is_none() && self.rng.chance(70) {
            if self.una == self.nxt || self.rng.chance(20) {
                self.fresh();
            } else {
                self.ack();
            }
            return;
        }
        let op = self.rng.below(100);
        let busy = self.pending.is_some();
        match op {
            0..=24 if !busy => self.fresh(),
            25..=34 if !busy => self.repair(),
            0..=44 if busy => self.continue_pending(),
            45..=47 => self.cancel(),
            48..=49 if busy => {
                // A partially accepted reservation leaves its suffix unsubmitted.
                self.note("drop pending".into());
                self.pending = None;
            }
            50..=69 if !busy => self.ack(),
            70..=77 if !busy => {
                let recovery = self.rng.chance(50);
                let srtt = (!self.rng.chance(10)).then(|| self.rng.below(100_000));
                let now = self.now;
                self.note(format!("detect @{now} recovery={recovery} srtt={srtt:?}"));
                assert_eq!(
                    self.rack.detect(now, recovery, srtt),
                    self.reference.detect(now, recovery, srtt)
                );
            }
            78 if !busy => {
                let srtt = (!self.rng.chance(10)).then(|| self.rng.below(100_000));
                let (now, una) = (self.now, self.una);
                self.note(format!("rto @{now}"));
                self.rack.rto(now, una, srtt);
                self.reference.rto(now, una, srtt);
                self.scoreboard.clear();
            }
            79..=80 if !busy => {
                self.note("mark head".into());
                self.rack.mark_head_lost();
                self.reference.mark_head_lost();
            }
            81..=82 if !busy => {
                let mss = self.mss;
                self.note("mark scoreboard".into());
                assert_eq!(
                    self.rack.mark_scoreboard_losses(&self.scoreboard, mss),
                    self.reference.mark_scoreboard_losses(&self.scoreboard, mss)
                );
            }
            83..=84 => {
                let rtt = self.rng.below(50_000);
                let now = self.now;
                self.note(format!("sample {rtt} @{now}"));
                self.rack.sample(rtt, now);
                self.reference.sample(rtt, now);
            }
            85 => {
                let grew = self.rng.chance(50);
                self.rack.recovery_exit(grew);
                self.reference.recovery_exit(grew);
            }
            86 if !busy => {
                let now = self.now;
                self.rack.discard_samples_before(now);
                self.reference.discard_samples_before(now);
            }
            87..=88 => {
                let a = self.edge();
                let b = self.edge();
                let (a, b) = if b.after(a) { (a, b) } else { (b, a) };
                if self.rng.chance(50) {
                    self.note(format!("fin payload {a:?}..{b:?}"));
                    assert_eq!(
                        self.rack.record_fin_payload(a, b),
                        self.reference.record_fin_payload(a, b)
                    );
                } else {
                    self.note(format!("syn payload {a:?}..{b:?}"));
                    self.rack.record_syn_payload(a, b);
                    self.reference.record_syn_payload(a, b);
                }
            }
            _ => self.advance(),
        }
    }
}

// Steps compared and seeds whose reference never overflowed, of 400
// seeds of 500 steps.
fn compare(model: impl Fn(u64) -> Model) -> (usize, usize) {
    let (mut compared, mut unconstrained) = (0, 0);
    for seed in 1..=400u64 {
        let mut model = model(seed);
        let mut whole = true;
        for _ in 0..500 {
            let outcome = std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| {
                model.step();
                if model.constrained {
                    return false;
                }
                model.check();
                true
            }));
            match outcome {
                Ok(true) => compared += 1,
                Ok(false) => {
                    whole = false;
                    break;
                }
                Err(panic) => {
                    std::eprintln!("seed {seed}: {}", model.context());
                    std::panic::resume_unwind(panic);
                }
            }
        }
        unconstrained += usize::from(whole);
    }
    (compared, unconstrained)
}

#[test]
fn randomized_operations_match_the_walking_ledger() {
    let (compared, unconstrained) = compare(Model::new);
    // Most seeds (every 4096-entry one) never constrain the ledger: 342 of
    // 400 seeds and 181,351 of 200,000 steps when written.
    assert!(compared > 400 * 500 * 85 / 100, "{compared}");
    assert!(unconstrained > 300, "{unconstrained}");
}

#[test]
fn randomized_exchanges_match_the_walking_ledger() {
    let (compared, unconstrained) = compare(Model::exchanging);
    assert!(compared > 400 * 500 * 85 / 100, "{compared}");
    assert!(unconstrained > 300, "{unconstrained}");
}

#[test]
fn submitting_an_original_directly_matches_record_then_commit() {
    for generation in [0, u64::MAX - 2] {
        let mut recorded = Rack::with_timebase(16, CallerTimebase::default()).unwrap();
        let mut submitted = Rack::with_timebase(16, CallerTimebase::default()).unwrap();
        recorded.departure.generation = generation;
        submitted.departure.generation = generation;
        let mut start = Seq(u32::MAX - 1100);
        for i in 0..20 {
            if i == 3 {
                start = start.wrapping_add(1);
            }
            let end = start.wrapping_add(if i % 3 == 0 { 1200 } else { i + 1 });
            let now = u64::from(i.saturating_sub(u32::from(i == 6)));
            let in_window = i % 7 != 0;
            recorded.record_transmission(start, end, now, false, in_window);
            let whole = recorded.departure_selection().is_none_or(|selection| {
                recorded.commit_validated_departure(selection, start, end, now)
            });
            assert_eq!(
                submitted.record_submitted_original(start, end, now, in_window),
                whole
            );
            assert_eq!(
                format!("{:?}", settled(&submitted)),
                format!("{recorded:?}")
            );
            start = end;
        }
    }
}

#[test]
fn fast_commit_record_and_remove_prefix_match_slow_path() {
    let mut fast_record_hits = 0usize;
    let mut fast_commit_hits = 0usize;
    let mut fast_remove_prefix_single = 0usize;
    let mut fast_remove_prefix_multi = 0usize;
    let mut fallback_hits = 0usize;
    let mut retransmit_hits = 0usize;
    let mut same_packet_boundary_hits = 0usize;

    for seed in 1..=100u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let cap = [6, 12, 32][rng.below(3) as usize];
        let mut fast = Rack::with_capacity(cap + SPARE).unwrap();
        let mut slow = Rack::with_capacity(cap + SPARE).unwrap();
        let mut reference = Reference::with_capacity(cap).unwrap();
        let mut sb_fast = Scoreboard::with_capacity(cap).unwrap();
        let mut sb_slow = Scoreboard::with_capacity(cap).unwrap();
        let mut sb_ref = Scoreboard::with_capacity(cap).unwrap();
        let base = if rng.chance(40) {
            Seq(u32::MAX - 2000)
        } else {
            Seq(1000)
        };
        sb_fast.update(base, base, &[None; 4]);
        sb_slow.update(base, base, &[None; 4]);
        sb_ref.update(base, base, &[None; 4]);
        let mss = [100, 536, 1200][rng.below(3) as usize];
        let mut una = base;
        let mut nxt = base;
        let mut now = 10u64;
        let mut ref_valid = true;

        for _ in 0..90 {
            if rng.chance(60) {
                now += rng.below(20);
            }
            match rng.below(100) {
                // Fresh original via record_submitted_original or record_transmission + commit_new_packet.
                0..=49 => {
                    let len = match rng.below(3) {
                        0 => 1 + rng.below(u64::from(mss)) as u32,
                        1 => mss,
                        _ => mss + 1 + rng.below(u64::from(mss)) as u32,
                    };
                    let (start, end) = (nxt, nxt.wrapping_add(len));
                    let in_window = rng.chance(50);
                    let use_direct = rng.chance(50);
                    if fast.fallback.is_some() {
                        fallback_hits += 1;
                    }
                    if use_direct {
                        if fast.fallback.is_none()
                            && settled(&fast).intervals.len() < settled(&fast).intervals.capacity()
                            && settled(&fast).intervals.originals == settled(&fast).intervals.len()
                        {
                            fast_record_hits += 1;
                        }
                        let got = fast.record_submitted_original(start, end, now, in_window);
                        slow.record_transmission(start, end, now, false, in_window);
                        let expected = slow.departure_selection().is_none_or(|sel| {
                            slow.commit_validated_departure(sel, start, end, now)
                        });
                        assert_eq!(got, expected, "seed {seed}: record_submitted_original bool");
                    } else {
                        fast.record_transmission(start, end, now, false, in_window);
                        slow.record_transmission(start, end, now, false, in_window);
                        if let Some(sel) = fast.departure_selection() {
                            if settled(&fast).intervals.originals + 1
                                == settled(&fast).intervals.len()
                            {
                                fast_commit_hits += 1;
                            }
                            let got = fast.commit_new_packet(sel);
                            let expected = slow.commit_validated_departure(sel, start, end, now);
                            assert_eq!(got, expected, "seed {seed}: commit_new_packet bool");
                        }
                    }
                    if ref_valid {
                        reference.transmit(start, end, now, false);
                        reference.commit_original_window(start, end, in_window);
                        if !reference.valid() {
                            ref_valid = false;
                        } else if let Some(sel) = reference.departure_selection()
                            && !reference.commit_departure(sel, start, end, now)
                        {
                            ref_valid = false;
                        }
                    }
                    nxt = end;
                }
                // Partial departure of a fresh packet to create split intervals sharing the same packet.
                50..=59 => {
                    let len = 40 + rng.below(200) as u32;
                    let (start, end) = (nxt, nxt.wrapping_add(len));
                    let mid = start.wrapping_add(len / 2);
                    fast.record_transmission(start, end, now, false, true);
                    slow.record_transmission(start, end, now, false, true);
                    if let Some(sel) = fast.departure_selection() {
                        fast.commit_validated_departure(sel, start, mid, now);
                        slow.commit_validated_departure(sel, start, mid, now);
                        fast.commit_validated_departure(sel, mid, end, now + 1);
                        slow.commit_validated_departure(sel, mid, end, now + 1);
                    }
                    if ref_valid {
                        reference.transmit(start, end, now, false);
                        reference.commit_original_window(start, end, true);
                        if !reference.valid() {
                            ref_valid = false;
                        } else if let Some(sel) = reference.departure_selection()
                            && (!reference.commit_departure(sel, start, mid, now)
                                || !reference.commit_departure(sel, mid, end, now + 1))
                        {
                            ref_valid = false;
                        }
                    }
                    nxt = end;
                    now += 1;
                }
                // Retransmit an in-flight interval.
                60..=71 if nxt.after(una) => {
                    let span = nxt.distance_from(una);
                    let off = rng.below(u64::from(span)) as u32;
                    let len = 1 + rng.below(u64::from((span - off).min(mss))) as u32;
                    let start = una.wrapping_add(off);
                    let end = start.wrapping_add(len);
                    retransmit_hits += 1;
                    fast.transmit(start, end, now, true);
                    slow.transmit(start, end, now, true);
                    if let Some(sel) = fast.departure_selection() {
                        fast.commit_departure(sel, start, end, now);
                        slow.commit_departure(sel, start, end, now);
                    }
                    if ref_valid {
                        reference.transmit(start, end, now, true);
                        if !reference.valid() {
                            ref_valid = false;
                        } else if let Some(sel) = reference.departure_selection()
                            && !reference.commit_departure(sel, start, end, now)
                        {
                            ref_valid = false;
                        }
                    }
                }
                // Cumulative ACK (optionally with SACK blocks) driving remove_prefix.
                _ if nxt.after(una) => {
                    let edges: Vec<Seq> = settled(&fast).intervals.iter().map(|r| r.end).collect();
                    let ack = if !edges.is_empty() && rng.chance(70) {
                        edges[rng.below(edges.len() as u64) as usize]
                    } else if rng.chance(50) {
                        nxt
                    } else {
                        let span = nxt.distance_from(una);
                        una.wrapping_add(1 + rng.below(u64::from(span)) as u32)
                    };
                    let mut blocks = [None; 4];
                    if rng.chance(30) && nxt.after(ack) {
                        let rem = nxt.distance_from(ack);
                        let a = ack.wrapping_add(1 + rng.below(u64::from(rem)) as u32);
                        if nxt.after(a) {
                            let b = a.wrapping_add(
                                1 + rng.below(u64::from(nxt.distance_from(a))) as u32,
                            );
                            blocks[0] = Some((a.0, b.0));
                        }
                    }
                    // Track remove_prefix fast-path and same_packet(count - 1, count) boundary hits.
                    let view = settled(&fast);
                    if view.valid() && !view.intervals.is_empty() {
                        let count = view.locate(ack);
                        let len = view.intervals.len();
                        if count > 0 && count < len {
                            if view.same_packet(count - 1, count) {
                                same_packet_boundary_hits += 1;
                            } else if view.intervals.originals >= count {
                                if count == 1 {
                                    fast_remove_prefix_single += 1;
                                } else {
                                    fast_remove_prefix_multi += 1;
                                }
                            }
                        }
                    }
                    let u_fast = sb_fast.update(ack, nxt, &blocks);
                    let u_slow = sb_slow.update(ack, nxt, &blocks);
                    let d_fast = fast.acknowledge(
                        ack,
                        nxt,
                        &mut sb_fast,
                        now,
                        None,
                        None,
                        mss,
                        u_fast.dsack,
                    );
                    let d_slow = slow.acknowledge(
                        ack,
                        nxt,
                        &mut sb_slow,
                        now,
                        None,
                        None,
                        mss,
                        u_slow.dsack,
                    );
                    assert_eq!(d_fast, d_slow, "seed {seed}: delivered mismatch");
                    fast.trim_cumulative(ack);
                    slow.trim_cumulative(ack);
                    if ref_valid {
                        let u_ref = sb_ref.update(ack, nxt, &blocks);
                        let d_ref = reference.acknowledge(
                            ack,
                            nxt,
                            &sb_ref,
                            now,
                            None,
                            None,
                            mss,
                            u_ref.dsack,
                        );
                        if !reference.valid() {
                            ref_valid = false;
                        } else {
                            assert_eq!(d_fast, d_ref, "seed {seed}: ref delivered mismatch");
                            reference.trim_cumulative(ack);
                        }
                    }
                    una = ack;
                }
                _ => {}
            }

            assert_eq!(
                format!("{:?}", settled(&fast)),
                format!("{slow:?}"),
                "seed {seed}: fast vs slow Rack Debug mismatch"
            );
            assert_eq!(fast.pipe(), slow.pipe());
            assert_eq!(
                format!("{:?}", fast.packet_counts()),
                format!("{:?}", slow.packet_counts())
            );
            assert_eq!(
                format!("{:?}", fast.diagnostic_packet_counts()),
                format!("{:?}", slow.diagnostic_packet_counts())
            );
            if ref_valid && fast.split_refusals == 0 {
                let a: Vec<Interval> = settled(&fast).intervals.iter().copied().collect();
                let b: Vec<Interval> = reference.intervals.iter().copied().collect();
                assert_eq!(a, b, "seed {seed}: fast vs reference intervals mismatch");
                assert_eq!(
                    snapshot_rack(&fast),
                    snapshot_reference(&reference),
                    "seed {seed}: fast vs reference snapshot mismatch"
                );
                assert_eq!(fast.pipe(), reference.pipe());
                assert_eq!(
                    format!("{:?}", fast.packet_counts()),
                    format!("{:?}", reference.packet_counts())
                );
                assert_eq!(
                    format!("{:?}", fast.diagnostic_packet_counts()),
                    format!("{:?}", reference.diagnostic_packet_counts())
                );
            }
        }
    }

    // Explicit capacity-exhaustion test for record_submitted_original -> fallback.
    {
        let mut fast = Rack::with_capacity(4).unwrap();
        let mut slow = Rack::with_capacity(4).unwrap();
        for i in 0..6u32 {
            let start = Seq(100 + i * 100);
            let end = Seq(200 + i * 100);
            let got = fast.record_submitted_original(start, end, u64::from(i + 1), true);
            slow.record_transmission(start, end, u64::from(i + 1), false, true);
            let expected = slow.departure_selection().is_none_or(|sel| {
                slow.commit_validated_departure(sel, start, end, u64::from(i + 1))
            });
            assert_eq!(got, expected);
            assert_eq!(format!("{:?}", settled(&fast)), format!("{slow:?}"));
        }
        assert!(!fast.valid());
        assert_eq!(fast.fallback, Some(Seq(700)));
    }

    assert!(fast_record_hits > 100, "{fast_record_hits}");
    assert!(fast_commit_hits > 100, "{fast_commit_hits}");
    assert!(
        fast_remove_prefix_single > 20,
        "{fast_remove_prefix_single}"
    );
    assert!(fast_remove_prefix_multi > 20, "{fast_remove_prefix_multi}");
    assert!(fallback_hits > 10, "{fallback_hits}");
    assert!(retransmit_hits > 100, "{retransmit_hits}");
    assert!(
        same_packet_boundary_hits > 10,
        "{same_packet_boundary_hits}"
    );
}

#[test]
fn in_order_ack_matches_general_acknowledge_across_loss_free_and_sack_mixed_runs() {
    let mut drained_fast_hits = 0usize;
    let mut partial_fast_hits = 0usize;
    let mut unchanged_hits = 0usize;
    let mut prefix_originals_fast_hits = 0usize;
    let mut drained_non_originals_hits = 0usize;
    let mut sack_then_in_order_hits = 0usize;

    for seed in 1..=160u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let sack_mixed = seed % 2 == 0;
        let cap = 64;
        let mut fast = Rack::with_capacity(cap + SPARE).unwrap();
        let mut general = Rack::with_capacity(cap + SPARE).unwrap();
        let mut reference = Reference::with_capacity(cap).unwrap();
        let mut sb_fast = Scoreboard::with_capacity(cap).unwrap();
        let mut sb_general = Scoreboard::with_capacity(cap).unwrap();
        let mut sb_ref = Scoreboard::with_capacity(cap).unwrap();

        let base = if rng.chance(40) {
            Seq(u32::MAX - 3000)
        } else {
            Seq(5000)
        };
        sb_fast.update(base, base, &[None; 4]);
        sb_general.update(base, base, &[None; 4]);
        sb_ref.update(base, base, &[None; 4]);

        let mss = [100, 536, 1200][rng.below(3) as usize];
        let mut una = base;
        let mut nxt = base;
        let mut now = 100u64;
        let mut saw_sack_this_seed = false;

        for _ in 0..120 {
            if rng.chance(70) {
                now += rng.below(50);
            }
            let op = rng.below(100);
            if op < 48 || (una == nxt && op < 80) {
                // Send a fresh original packet.
                if settled(&fast).intervals.len() + 8 < cap {
                    let len = 1 + rng.below(u64::from(mss)) as u32;
                    let (start, end) = (nxt, nxt.wrapping_add(len));
                    let in_window = rng.chance(50);
                    fast.record_submitted_original(start, end, now, in_window);
                    general.record_transmission(start, end, now, false, in_window);
                    if let Some(sel) = general.departure_selection() {
                        general.commit_validated_departure(sel, start, end, now);
                    }
                    reference.transmit(start, end, now, false);
                    reference.commit_original_window(start, end, in_window);
                    if let Some(sel) = reference.departure_selection() {
                        reference.commit_validated_departure(sel, start, end, now);
                    }
                    nxt = end;
                }
            } else if sack_mixed
                && op < 62
                && nxt.after(una)
                && settled(&fast).intervals.len() + 8 < cap
            {
                // Retransmit an existing interval to mix non-originals with originals.
                let idx = rng.below(settled(&fast).intervals.len() as u64) as usize;
                let (start, end) = (
                    settled(&fast).intervals[idx].start,
                    settled(&fast).intervals[idx].end,
                );
                fast.transmit(start, end, now, true);
                general.transmit(start, end, now, true);
                reference.transmit(start, end, now, true);
                if let Some(sel) = fast.departure_selection() {
                    fast.commit_departure(sel, start, end, now);
                    general.commit_departure(sel, start, end, now);
                    reference.commit_departure(sel, start, end, now);
                }
            } else {
                // Incoming ACK (either pure in-order or with SACK blocks in sack_mixed runs).
                let edges: Vec<Seq> = settled(&fast).intervals.iter().map(|r| r.end).collect();
                let ack = if edges.is_empty() || rng.chance(20) {
                    una
                } else if rng.chance(40) {
                    nxt
                } else {
                    edges[rng.below(edges.len() as u64) as usize]
                };
                let advancing = ack.after(una);
                let carries_data = rng.chance(50);
                let mut blocks = [None; 4];
                if sack_mixed
                    && rng.chance(30)
                    && nxt.after(ack)
                    && settled(&fast).intervals.len() + 8 < cap
                {
                    let rem = nxt.distance_from(ack);
                    let a = ack.wrapping_add(1 + rng.below(u64::from(rem)) as u32);
                    if nxt.after(a) {
                        let b =
                            a.wrapping_add(1 + rng.below(u64::from(nxt.distance_from(a))) as u32);
                        blocks[0] = Some((a.0, b.0));
                        saw_sack_this_seed = true;
                    }
                }
                let has_sack_blocks = blocks.iter().any(Option::is_some);

                let u_gen = sb_general.update(ack, nxt, &blocks);
                let d_gen = general.acknowledge(
                    ack,
                    nxt,
                    &mut sb_general,
                    now,
                    None,
                    None,
                    mss,
                    u_gen.dsack,
                );
                general.trim_cumulative(ack);

                let u_ref = sb_ref.update(ack, nxt, &blocks);
                let d_ref =
                    reference.acknowledge(ack, nxt, &sb_ref, now, None, None, mss, u_ref.dsack);
                reference.trim_cumulative(ack);

                if sb_fast.is_empty() && !has_sack_blocks {
                    if let Some(admitted) =
                        fast.in_order_ack(una, ack, nxt, advancing, carries_data)
                    {
                        let count = admitted.count();
                        if saw_sack_this_seed {
                            sack_then_in_order_hits += 1;
                        }
                        sb_fast.acknowledge_empty(ack);
                        let d_fast = if advancing {
                            if ack == nxt {
                                drained_fast_hits += 1;
                                if count > settled(&fast).intervals.originals {
                                    drained_non_originals_hits += 1;
                                }
                            } else {
                                partial_fast_hits += 1;
                            }
                            if count > 0 && count <= settled(&fast).intervals.originals {
                                prefix_originals_fast_hits += 1;
                            }
                            fast.acknowledge_in_order(
                                admitted,
                                ack,
                                nxt,
                                &mut sb_fast,
                                now,
                                None,
                                None,
                                mss,
                                false,
                            )
                        } else {
                            assert_eq!(count, 0);
                            unchanged_hits += 1;
                            fast.acknowledge_unchanged(ack, &mut sb_fast);
                            0
                        };
                        assert_eq!(d_fast, d_gen, "seed {seed}: in_order vs general delivered");
                        assert_eq!(d_fast, d_ref, "seed {seed}: in_order vs ref delivered");

                        // Invariant I5: in_order_ack implies no RACK loss candidate and no deadline.
                        for recovery in [false, true] {
                            let mut probe = fast.grown(fast.capacity).unwrap();
                            let before = format!("{probe:?}");
                            let retx_lost = probe.detect(now + 1_000_000, recovery, Some(100));
                            assert!(
                                !retx_lost,
                                "seed {seed}: unexpected retx loss after in_order_ack"
                            );
                            assert_eq!(probe.deadline, None, "seed {seed}: unexpected deadline");
                            assert_eq!(
                                format!("{probe:?}"),
                                before,
                                "seed {seed}: detect mutated intervals"
                            );
                        }
                    } else {
                        let u_fast = sb_fast.update(ack, nxt, &blocks);
                        let d_fast = fast.acknowledge(
                            ack,
                            nxt,
                            &mut sb_fast,
                            now,
                            None,
                            None,
                            mss,
                            u_fast.dsack,
                        );
                        fast.trim_cumulative(ack);
                        assert_eq!(d_fast, d_gen);
                        assert_eq!(d_fast, d_ref);
                    }
                } else {
                    let u_fast = sb_fast.update(ack, nxt, &blocks);
                    let d_fast = fast.acknowledge(
                        ack,
                        nxt,
                        &mut sb_fast,
                        now,
                        None,
                        None,
                        mss,
                        u_fast.dsack,
                    );
                    fast.trim_cumulative(ack);
                    assert_eq!(d_fast, d_gen);
                    assert_eq!(d_fast, d_ref);
                }

                una = ack;
            }

            assert_eq!(
                format!("{:?}", settled(&fast)),
                format!("{general:?}"),
                "seed {seed}: fast vs general Rack mismatch"
            );
            assert_eq!(sb_fast.ranges(), sb_general.ranges());
            let a: Vec<Interval> = settled(&fast).intervals.iter().copied().collect();
            let b: Vec<Interval> = reference.intervals.iter().copied().collect();
            assert_eq!(a, b, "seed {seed}: fast vs reference intervals");
            assert_eq!(
                snapshot_rack(&fast),
                snapshot_reference(&reference),
                "seed {seed}: fast vs reference snapshot"
            );
        }
    }

    assert!(drained_fast_hits > 200, "{drained_fast_hits}");
    assert!(partial_fast_hits > 200, "{partial_fast_hits}");
    assert!(unchanged_hits > 100, "{unchanged_hits}");
    assert!(
        prefix_originals_fast_hits > 200,
        "{prefix_originals_fast_hits}"
    );
    assert!(
        drained_non_originals_hits > 20,
        "{drained_non_originals_hits}"
    );
    assert!(sack_then_in_order_hits > 100, "{sack_then_in_order_hits}");
}

#[test]
fn drained_singleton_below_fack_uses_the_reordering_walk() {
    let mut rack = Rack::with_capacity(16).unwrap();
    let start = Seq(u32::MAX - 49);
    let end = start.wrapping_add(100);
    let fack = end.wrapping_add(100);
    assert!(rack.record_submitted_original(start, end, 10, true));
    rack.fack = Some(fack);
    rack.dsack_round = Some(end);
    let short = start.wrapping_add(99);
    assert!(
        rack.in_order_ack(start, short, short, true, false)
            .is_none()
    );

    let admitted = rack.in_order_ack(start, end, end, true, false).unwrap();
    let mut scoreboard = Scoreboard::new();
    scoreboard.acknowledge_empty(end);
    assert_eq!(
        rack.acknowledge_in_order(
            admitted,
            end,
            end,
            &mut scoreboard,
            30,
            None,
            None,
            100,
            false
        ),
        100
    );
    assert!(rack.empty_valid());
    assert_eq!(rack.fack, Some(fack));
    assert_eq!(rack.reordering_events, 1);
    assert_eq!(rack.latest, Some((10, end)));
    assert_eq!(rack.ack_sample, Some(20));
    assert_eq!(rack.dsack_round, None);
}

#[test]
fn in_order_prefix_latest_boundary_conditions() {
    for base in [Seq(1000), Seq(u32::MAX - 250)] {
        let p0 = (base, base.wrapping_add(100));
        let p1 = (p0.1, p0.1.wrapping_add(100));
        let p2 = (p1.1, p1.1.wrapping_add(100));
        let mut r = Rack::with_capacity(16).unwrap();
        assert!(r.record_submitted_original(p0.0, p0.1, 10, true));
        assert!(r.record_submitted_original(p1.0, p1.1, 20, true));
        assert!(r.record_submitted_original(p2.0, p2.1, 20, true));

        let prefix = |r: &Rack, ack, advancing, carries_data| {
            r.in_order_ack(p0.0, ack, p2.1, advancing, carries_data)
                .map(|admitted| admitted.count())
        };

        // Partial ACK retiring p0, leaving next = p1 (sent=20, end=p1.1), tail = p2 (sent=20, end=p2.1).
        r.latest = None;
        assert_eq!(prefix(&r, p1.0, true, false), Some(1));

        // latest.sent < next.sent: always safe regardless of latest.end.
        r.latest = Some((19, p2.1.wrapping_add(500)));
        assert_eq!(prefix(&r, p1.0, true, false), Some(1));

        // latest.sent > next.sent: p1 would be a RACK loss candidate -> must reject.
        r.latest = Some((21, p0.1));
        assert_eq!(prefix(&r, p1.0, true, false), None);

        // Equal sent (20), edge < next.end: safe.
        r.latest = Some((20, p0.1));
        assert_eq!(prefix(&r, p1.0, true, false), Some(1));

        // Equal sent (20), equal ends (edge == next.end): safe (sent_after is strict).
        r.latest = Some((20, p1.1));
        assert_eq!(prefix(&r, p1.0, true, false), Some(1));
        let mut probe = r.grown(r.capacity).unwrap();
        let mut sb = Scoreboard::new();
        sb.acknowledge_empty(p1.0);
        let admitted = InOrderAck::Prefix(1);
        probe.acknowledge_in_order(admitted, p1.0, p2.1, &mut sb, 30, None, None, 100, false);
        assert!(!probe.detect(1_000_000, false, Some(10)));
        assert_eq!(probe.deadline, None);

        // Equal sent (20), edge > next.end (e.g. edge == p2.1): sent_after((20, p2.1), (20, p1.1)) is true -> must reject!
        r.latest = Some((20, p2.1));
        assert_eq!(prefix(&r, p1.0, true, false), None);

        // Non-advancing ACK at low: accepted only when carrying data (and respecting latest).
        r.latest = Some((10, p0.1));
        assert_eq!(prefix(&r, p0.0, false, false), None);
        assert_eq!(prefix(&r, p0.0, false, true), Some(0));
        r.latest = Some((10, p1.1));
        assert_eq!(prefix(&r, p0.0, false, true), None);

        // Unaligned ACK inside p1 rejects in_order_prefix.
        r.latest = None;
        assert_eq!(prefix(&r, p1.0.wrapping_add(1), true, false), None);
    }
}

#[test]
fn sample_rtt_bucket_early_return_matches_window_min_with_epoch_rollover() {
    let mut early_returns = 0usize;
    let mut epoch_rollovers = 0usize;

    for latest_present in [false, true] {
        let mut fast = Rack::with_capacity(16).unwrap();
        let mut reference = Reference::with_capacity(16).unwrap();
        if latest_present {
            fast.latest = Some((10, Seq(100)));
            reference.latest = Some((10, Seq(100)));
            fast.rtt = 777;
            reference.rtt = 777;
        }
        let mut rng = Rng(if latest_present {
            0xCAFE_BABE
        } else {
            0xDEAD_BEEF
        });
        let mut now = 0u64;
        let mut last_epoch = 0u64;

        for step in 0..500 {
            // Mix same-epoch samples, 1..6 epoch jumps (rollover past 4 buckets),
            // and occasional backward/stale-epoch timestamps.
            match step % 15 {
                0 => {
                    let jump = 1 + rng.below(6);
                    now = now.saturating_add(jump * MIN_RTT_BUCKET);
                }
                7 if now >= 2 * MIN_RTT_BUCKET => {
                    // Temporarily sample an older epoch without advancing `now` permanently.
                    let stale_now = now - MIN_RTT_BUCKET;
                    let rtt = 100 + rng.below(50_000);
                    fast.sample(rtt, stale_now);
                    reference.sample(rtt, stale_now);
                    assert_eq!(fast.min_rtt, reference.min_rtt, "step {step} stale");
                    assert_eq!(
                        fast.min_rtt_buckets, reference.min_rtt_buckets,
                        "step {step} stale"
                    );
                    assert_eq!(fast.rtt, reference.rtt, "step {step} stale rtt");
                    continue;
                }
                _ => {
                    now = now.saturating_add(rng.below(MIN_RTT_BUCKET / 4));
                }
            }
            let epoch = fast.timebase.us_from_ticks(now) / MIN_RTT_BUCKET;
            if epoch > last_epoch {
                epoch_rollovers += 1;
                last_epoch = epoch;
            }
            // Bias toward slower RTTs in the same epoch to hit the early return often.
            let rtt = match rng.below(4) {
                0 => 50 + rng.below(500),
                1 => 500 + rng.below(5_000),
                _ => 5_000 + rng.below(50_000),
            };
            let bucket = fast.min_rtt_buckets[(epoch % 4) as usize];
            if let Some((time, best)) = bucket
                && time == epoch
                && rtt >= best
                && epoch == fast.min_rtt_epoch
            {
                early_returns += 1;
            }

            fast.sample(rtt, now);
            reference.sample(rtt, now);

            assert_eq!(fast.min_rtt, reference.min_rtt, "step {step}");
            assert_eq!(
                fast.min_rtt_buckets, reference.min_rtt_buckets,
                "step {step}"
            );
            assert_eq!(
                fast.rtt, reference.rtt,
                "step {step} latest={latest_present}"
            );
        }
    }

    // Also verify trim_cumulative is a clean no-op when ack <= first.start.
    {
        let mut r = Rack::with_capacity(16).unwrap();
        r.record_submitted_original(Seq(200), Seq(300), 10, true);
        let before = format!("{r:?}");
        r.trim_cumulative(Seq(150));
        r.trim_cumulative(Seq(200));
        assert_eq!(format!("{r:?}"), before);
    }

    assert!(
        early_returns > 200,
        "early return rarely hit: {early_returns}"
    );
    assert!(
        epoch_rollovers > 40,
        "epoch rollovers rarely hit: {epoch_rollovers}"
    );
}

#[test]
fn submitting_a_group_directly_matches_record_then_commit_group() {
    for generation in [0, u64::MAX - 2] {
        let mut recorded = Rack::with_timebase(32, CallerTimebase::default()).unwrap();
        let mut submitted = Rack::with_timebase(32, CallerTimebase::default()).unwrap();
        recorded.departure.generation = generation;
        submitted.departure.generation = generation;
        let mss: u32 = 1000;
        let mut start = Seq(u32::MAX - 3500);
        for i in 0..12u32 {
            if i == 3 {
                start = start.wrapping_add(1); // non-contiguous gap
            }
            let len = match i % 4 {
                0 => 4 * mss,
                1 => 3 * mss + 250, // short last segment
                2 => mss,           // single segment delegation
                _ => 2 * mss + 1,
            };
            let end = start.wrapping_add(len);
            let now = u64::from(i.saturating_sub(u32::from(i == 5)));
            let in_window = i % 3 != 0;
            recorded.record_transmission(start, end, now, false, in_window);
            if let Some(sel) = recorded.departure_selection() {
                if len <= mss {
                    recorded.commit_validated_departure(sel, start, end, now);
                } else if recorded.validate_departure_group(sel, start, mss, len as usize, now) {
                    recorded.commit_validated_group(sel, start, mss, len as usize, now);
                } else {
                    recorded.abandon(end);
                }
            }
            submitted.record_submitted_group(start, end, mss, now, in_window);
            assert_eq!(
                materialize(&submitted),
                materialize(&recorded),
                "step {i} gen {generation}"
            );
            assert_eq!(
                snapshot_rack(&submitted),
                snapshot_rack(&recorded),
                "step {i} gen {generation}"
            );
            assert_eq!(submitted.pipe(), recorded.pipe());
            assert_eq!(submitted.packet_counts(), recorded.packet_counts());
            assert_eq!(
                submitted.diagnostic_packet_counts(),
                recorded.diagnostic_packet_counts()
            );
            assert_eq!(
                submitted.departure_selection(),
                recorded.departure_selection()
            );
            start = end;
        }
    }
}

#[test]
fn randomized_super_segment_groups_match_reference() {
    let mss: u32 = 1000;
    for seed in 1..=64u64 {
        let mut rng = Rng(seed ^ 0x51a7_9b3c_1d0e_4f21);
        let base = if seed % 2 == 0 {
            Seq(u32::MAX - 8_000)
        } else {
            Seq(10_000)
        };
        let mut rack = Rack::with_capacity(512).unwrap();
        let mut reference = Reference::with_capacity(512).unwrap();
        let mut sb_r = Scoreboard::new();
        let mut sb_o = Scoreboard::new();
        let mut una = base;
        let mut nxt = base;
        let mut now: u64 = 100;
        let mut group_commits = 0usize;

        for step in 0..250usize {
            match rng.below(10) {
                // 0..3: submit a fresh GSO super-segment group of 2..8 segments
                0..=3
                    if nxt.distance_from(una) < 60_000
                        && reference.intervals.len() + 10 + SPARE <= reference.capacity =>
                {
                    let segs = 2 + rng.below(7) as u32;
                    let tail = if rng.chance(35) {
                        1 + rng.below(u64::from(mss - 1)) as u32
                    } else {
                        mss
                    };
                    let bytes = (segs - 1) * mss + tail;
                    let start = nxt;
                    let end = start.wrapping_add(bytes);
                    let in_window = rng.chance(50);
                    rack.record_submitted_group(start, end, mss, now, in_window);
                    reference.transmit(start, end, now, false);
                    reference.commit_original_window(start, end, in_window);
                    let sel = reference.departure_selection().unwrap();
                    for k in 0..segs {
                        let a = start.wrapping_add(k * mss);
                        let b = if k + 1 == segs {
                            end
                        } else {
                            a.wrapping_add(mss)
                        };
                        assert!(reference.commit_departure(sel, a, b, now));
                    }
                    nxt = end;
                    group_commits += 1;
                }
                // 4..5: partial or full ACK with optional mid-group SACK blocks
                4..=5 if nxt.after(una) => {
                    now += 1 + rng.below(50);
                    let span = nxt.distance_from(una);
                    let ack = match rng.below(4) {
                        0 => una, // dup/SACK-only ACK
                        1 => {
                            // Segment-aligned partial ACK
                            let max_segs = (span / mss).max(1);
                            let advance = (1 + rng.below(u64::from(max_segs)) as u32) * mss;
                            una.wrapping_add(advance.min(span))
                        }
                        2 => una.wrapping_add(1 + rng.below(u64::from(span)) as u32), // unaligned
                        _ => nxt,                                                     // full ACK
                    };
                    let mut blocks = [None; 4];
                    let mut has_sack = false;
                    if nxt.after(ack) && rng.chance(60) {
                        let rem = nxt.distance_from(ack);
                        if rem > 2 {
                            let s_off = if rng.chance(60) {
                                let k = 1 + rng.below(u64::from((rem / mss).max(1))) as u32;
                                (k * mss).min(rem - 1)
                            } else {
                                1 + rng.below(u64::from(rem - 1)) as u32
                            };
                            let e_off = s_off + 1 + rng.below(u64::from(rem - s_off)) as u32;
                            blocks[0] =
                                Some((ack.wrapping_add(s_off).0, ack.wrapping_add(e_off).0));
                            has_sack = true;
                        }
                    }
                    let advancing = ack.after(una);
                    let dr = if !has_sack && sb_r.is_empty() {
                        if let Some(fast) = rack.in_order_ack(una, ack, nxt, advancing, false) {
                            rack.acknowledge_in_order(
                                fast, ack, nxt, &mut sb_r, now, None, None, mss, false,
                            )
                        } else {
                            sb_r.update(ack, nxt, &blocks);
                            rack.acknowledge(ack, nxt, &mut sb_r, now, None, None, mss, false)
                        }
                    } else {
                        sb_r.update(ack, nxt, &blocks);
                        rack.acknowledge(ack, nxt, &mut sb_r, now, None, None, mss, false)
                    };
                    sb_o.update(ack, nxt, &blocks);
                    let do_ =
                        reference.acknowledge(ack, nxt, &mut sb_o, now, None, None, mss, false);
                    assert_eq!(dr, do_, "seed {seed} step {step} ack delivered");
                    una = ack;
                }
                // 6: RACK detect or scoreboard loss marking
                6 if nxt.after(una) => {
                    now += 10 + rng.below(100);
                    if rng.chance(50) {
                        let recovery = rng.chance(50);
                        let srtt = rng.chance(70).then_some(20 + rng.below(100));
                        assert_eq!(
                            rack.detect(now, recovery, srtt),
                            reference.detect(now, recovery, srtt),
                            "seed {seed} step {step} detect"
                        );
                    } else {
                        assert_eq!(
                            rack.mark_scoreboard_losses(&sb_r, 3),
                            reference.mark_scoreboard_losses(&sb_o, 3),
                            "seed {seed} step {step} scoreboard losses"
                        );
                    }
                }
                // 7: RTO or mark_head_lost
                7 if nxt.after(una) => {
                    now += 500;
                    if rng.chance(50) {
                        let srtt = rng.chance(70).then_some(50);
                        rack.rto(now, una, srtt);
                        reference.rto(now, una, srtt);
                        sb_r.clear();
                        sb_o.clear();
                    } else {
                        rack.mark_head_lost();
                        reference.mark_head_lost();
                    }
                }
                // 8: Retransmit lowest_lost (or random slice), optionally cancel_retry
                8 if nxt.after(una) => {
                    now += 5;
                    let range = if let Some(lost) = reference.lowest_lost(mss) {
                        lost
                    } else {
                        let span = nxt.distance_from(una);
                        let off = rng.below(u64::from(span)) as u32;
                        let len = (1 + rng.below(u64::from(mss * 2)) as u32).min(span - off);
                        (una.wrapping_add(off), una.wrapping_add(off + len))
                    };
                    let (s, e) = range;
                    let undo_r = rack.retry_undo(s, e);
                    let undo_o = reference.retry_undo(s, e);
                    assert_eq!(
                        format!("{undo_r:?}"),
                        format!("{undo_o:?}"),
                        "seed {seed} step {step} retry_undo"
                    );
                    rack.transmit(s, e, now, true);
                    reference.transmit(s, e, now, true);
                    if let (Some(ur), Some(uo), Some(sr), Some(so)) = (
                        undo_r,
                        undo_o,
                        rack.departure_selection(),
                        reference.departure_selection(),
                    ) && rng.chance(30)
                    {
                        assert_eq!(rack.cancel_retry(sr, ur), reference.cancel_retry(so, uo));
                    } else if let (Some(sr), Some(so)) =
                        (rack.departure_selection(), reference.departure_selection())
                    {
                        assert_eq!(
                            rack.commit_departure(sr, s, e, now),
                            reference.commit_departure(so, s, e, now)
                        );
                    }
                }
                _ => {
                    now += 1 + rng.below(30);
                }
            }
            let expected: Vec<Interval> = reference.intervals.iter().copied().collect();
            assert_eq!(
                materialize(&rack),
                expected,
                "seed {seed} step {step} intervals"
            );
            assert_eq!(
                rack.pipe(),
                reference.pipe(),
                "seed {seed} step {step} pipe"
            );
            assert_eq!(
                format!("{:?}", rack.packet_counts()),
                format!("{:?}", reference.packet_counts()),
                "seed {seed} step {step} packet_counts"
            );
            assert_eq!(
                format!("{:?}", rack.diagnostic_packet_counts()),
                format!("{:?}", reference.diagnostic_packet_counts()),
                "seed {seed} step {step} diagnostic_packet_counts"
            );
            assert_eq!(
                rack.delivered_segments, reference.delivered_segments,
                "seed {seed} step {step} delivered_segments"
            );
            assert_eq!(
                rack.lowest_lost(mss),
                reference.lowest_lost(mss),
                "seed {seed} step {step} lowest_lost"
            );
            assert_eq!(
                rack.tail_segment(mss),
                reference.tail_segment(mss),
                "seed {seed} step {step} tail_segment"
            );
            assert_eq!(
                rack.has_short_transmission(mss),
                reference.has_short_transmission(mss),
                "seed {seed} step {step} short"
            );
        }
        assert!(group_commits > 10, "seed {seed} too few groups");
    }
}

// Merge-gate §6.1: fill Rack to 100% capacity with a multi-segment GSO
// super-segment group, drop ONE interior GSO segment, deliver SACKs for the
// segments before and after it packet-by-packet while Rack stays at 100%
// capacity, and verify bit-for-bit against scalar Reference that ONLY that
// single dropped interior MSS segment is marked lost and retransmitted.
#[test]
fn full_capacity_interior_gso_segment_drop_recovers_single_mss_packet_by_packet() {
    let mss: u32 = 1448;
    let base = Seq(u32::MAX - 5 * mss); // cross 32-bit sequence wraparound
    let seg = |k: u32| base.wrapping_add(k * mss);

    let check_parity = |rack: &Rack, reference: &Reference, label: &str| {
        let expected: Vec<Interval> = reference.intervals.iter().copied().collect();
        assert_eq!(materialize(rack), expected, "{label}: intervals");
        assert_eq!(rack.pipe(), reference.pipe(), "{label}: pipe");
        assert_eq!(
            format!("{:?}", rack.packet_counts()),
            format!("{:?}", reference.packet_counts()),
            "{label}: packet_counts"
        );
        assert_eq!(
            format!("{:?}", rack.diagnostic_packet_counts()),
            format!("{:?}", reference.diagnostic_packet_counts()),
            "{label}: diagnostic_packet_counts"
        );
        assert_eq!(
            rack.delivered_segments, reference.delivered_segments,
            "{label}: delivered_segments"
        );
        assert_eq!(
            rack.lowest_lost(mss),
            reference.lowest_lost(mss),
            "{label}: lowest_lost"
        );
        assert_eq!(rack.deadline, reference.deadline, "{label}: deadline");
        assert_eq!(rack.split_refusals, 0, "{label}: split_refusals");
    };

    let commit_ref_group = |reference: &mut Reference, start_k: u32, count: u32, now: u64| {
        let start = seg(start_k);
        let end = seg(start_k + count);
        reference.transmit(start, end, now, false);
        reference.commit_original_window(start, end, true);
        let sel = reference.departure_selection().unwrap();
        for k in 0..count {
            assert!(reference.commit_departure(sel, seg(start_k + k), seg(start_k + k + 1), now));
        }
    };

    // Scenario A: Single 8-segment GSO group [seg0..seg8) fills capacity=8 to 100%.
    // Drop ONLY interior segment 4 ([seg4, seg5)). Seg 0 is delayed while segs
    // before seg 4 (segs 1, 2, 3) AND segs after seg 4 (segs 5, 6, 7) are SACKed
    // packet-by-packet at 100% full capacity (rack.len() == 8 == capacity throughout).
    // Then seg 0 arrives (advancing cumACK to seg 4), a 4-seg Group 2 refills Rack
    // back to 100% capacity (8 == 8), and RACK detect() marks ONLY interior seg 4 lost.
    {
        let mut rack = Rack::with_capacity(8).unwrap();
        let mut reference = Reference::with_capacity(8).unwrap();
        let mut sb_r = Scoreboard::new();
        let mut sb_o = Scoreboard::new();

        // Transmit 8-seg GSO super-segment at t=1000 -> 100% full (8/8), 1 physical entry.
        assert!(rack.record_submitted_group(seg(0), seg(8), mss, 1_000, true));
        commit_ref_group(&mut reference, 0, 8, 1_000);
        assert_eq!(rack.len(), 8);
        assert_eq!(rack.len(), rack.capacity());
        assert_eq!(rack.physical_len(), 1);
        check_parity(&rack, &reference, "A:tx_group1");

        // Packet-by-packet SACKs BEFORE dropped interior seg 4: seg 1, seg 2, seg 3.
        for k in 1..=3u32 {
            let now = 1_020 + u64::from(k);
            let blocks = [Some((seg(1).0, seg(k + 1).0)), None, None, None];
            sb_r.update(seg(0), seg(8), &blocks);
            sb_o.update(seg(0), seg(8), &blocks);
            let dr = rack.acknowledge(seg(0), seg(8), &mut sb_r, now, None, None, mss, false);
            let do_ = reference.acknowledge(seg(0), seg(8), &mut sb_o, now, None, None, mss, false);
            assert_eq!(dr, do_);
            assert_eq!(dr, mss);
            assert_eq!(rack.len(), rack.capacity()); // stays 100% full (8/8)
            check_parity(&rack, &reference, "A:sack_before_drop");
        }
        // Packet-by-packet SACKs split only the arrived segments (segs 1, 2, 3), leaving
        // the untouched tail [seg4..seg8) compressed as a single 4-segment super-segment.
        assert_eq!(rack.physical_len(), 5);

        // Packet-by-packet SACKs AFTER dropped interior seg 4: seg 5, seg 6, seg 7.
        for k in 5..=7u32 {
            let now = 1_025 + u64::from(k);
            let blocks = [
                Some((seg(1).0, seg(4).0)),
                Some((seg(5).0, seg(k + 1).0)),
                None,
                None,
            ];
            sb_r.update(seg(0), seg(8), &blocks);
            sb_o.update(seg(0), seg(8), &blocks);
            let dr = rack.acknowledge(seg(0), seg(8), &mut sb_r, now, None, None, mss, false);
            let do_ = reference.acknowledge(seg(0), seg(8), &mut sb_o, now, None, None, mss, false);
            assert_eq!(dr, do_);
            assert_eq!(dr, mss);
            assert_eq!(rack.len(), rack.capacity()); // STILL 100% full (8/8)!
            check_parity(&rack, &reference, "A:sack_after_drop");
        }
        // All 8 segments fit cleanly in capacity=8 with zero split refusals.
        assert_eq!(rack.physical_len(), 8);
        assert_eq!(rack.packet_counts().sacked, 6);
        assert_eq!(rack.pipe(), 2 * mss);

        // Delayed seg 0 arrives at t=1040 -> cumACK advances to seg 4 (retiring segs 0..4).
        let blocks = [Some((seg(5).0, seg(8).0)), None, None, None];
        sb_r.update(seg(4), seg(8), &blocks);
        sb_o.update(seg(4), seg(8), &blocks);
        assert_eq!(
            rack.acknowledge(seg(4), seg(8), &mut sb_r, 1_040, None, None, mss, false),
            reference.acknowledge(seg(4), seg(8), &mut sb_o, 1_040, None, None, mss, false),
        );
        check_parity(&rack, &reference, "A:seg0_arrives");

        // Refill Rack back to 100% capacity (8/8) with a 4-seg GSO Group 2 [seg8..seg12) at t=1045.
        // Because segs 5..7 are already SACKed, intervals.originals != intervals.len(), so
        // record_submitted_group commits Group 2 via the general O(1) super-segment path and
        // returns false (meaning non-pure-originals path) while keeping Rack valid.
        assert!(!rack.record_submitted_group(seg(8), seg(12), mss, 1_045, true));
        assert!(rack.valid());
        commit_ref_group(&mut reference, 8, 4, 1_045);
        assert_eq!(rack.len(), 8);
        assert_eq!(rack.len(), rack.capacity()); // 100% full!
        assert_eq!(rack.physical_len(), 5); // seg4, seg5, seg6, seg7, [seg8..12) 4-seg super
        check_parity(&rack, &reference, "A:refill_group2");

        // Run RACK loss detection at t=1055 (after seg 4 expires rtt+reo_wnd; Group 2 at t=1045
        // was sent after rack.xmit_ts=1000 so it remains in flight).
        // ONLY the single dropped interior segment [seg4, seg5) is marked lost!
        assert_eq!(
            rack.detect(1_055, false, Some(40)),
            reference.detect(1_055, false, Some(40))
        );
        assert_eq!(rack.packet_counts().lost, 1);
        assert_eq!(rack.tally.lost, 1);
        assert_eq!(rack.lowest_lost(mss), Some((seg(4), seg(5))));
        assert_eq!(
            rack.lost_ranges(seg(4), seg(12)).collect::<Vec<_>>(),
            alloc::vec![(seg(4), seg(5))]
        );
        assert_eq!(rack.pipe(), 4 * mss); // Group 2 stays wholly in flight!
        check_parity(&rack, &reference, "A:detect_single_interior_loss");

        // Retransmit ONLY the single dropped interior segment [seg4, seg5) at 100% full capacity!
        rack.transmit(seg(4), seg(5), 1_065, true);
        reference.transmit(seg(4), seg(5), 1_065, true);
        let sr = rack.departure_selection().unwrap();
        let so = reference.departure_selection().unwrap();
        assert!(rack.commit_departure(sr, seg(4), seg(5), 1_065));
        assert!(reference.commit_departure(so, seg(4), seg(5), 1_065));
        assert_eq!(rack.len(), rack.capacity()); // STILL 100% full (8/8)!
        assert_eq!(rack.packet_counts().retransmitted, 1);
        assert_eq!(rack.tally.lost, 0);
        assert_eq!(rack.pipe(), 5 * mss);
        check_parity(&rack, &reference, "A:retransmit_single_interior");

        // Retransmitted seg 4 arrives -> cumACK jumps across sacked [seg5..8) to seg 8!
        sb_r.update(seg(8), seg(12), &[None; 4]);
        sb_o.update(seg(8), seg(12), &[None; 4]);
        assert_eq!(
            rack.acknowledge(seg(8), seg(12), &mut sb_r, 1_100, None, None, mss, false),
            reference.acknowledge(seg(8), seg(12), &mut sb_o, 1_100, None, None, mss, false),
        );
        assert_eq!(rack.physical_len(), 1); // Group 2 [seg8..12) still compressed!
        assert_eq!(rack.len(), 4);
        assert_eq!(rack.pipe(), 4 * mss);
        check_parity(&rack, &reference, "A:recover_group1");

        // Group 2 acknowledged -> ledger drains cleanly.
        sb_r.update(seg(12), seg(12), &[None; 4]);
        sb_o.update(seg(12), seg(12), &[None; 4]);
        assert_eq!(
            rack.acknowledge(seg(12), seg(12), &mut sb_r, 1_120, None, None, mss, false),
            reference.acknowledge(seg(12), seg(12), &mut sb_o, 1_120, None, None, mss, false),
        );
        assert_eq!(rack.len(), 0);
        assert_eq!(rack.pipe(), 0);
        check_parity(&rack, &reference, "A:drained");
    }

    // Scenario C: Coalesced SACK blocks around dropped interior seg 4 at 100% full capacity
    // keep the surrounding [seg1..4) and [seg5..8) runs compressed as super-segments while
    // isolating ONLY single MSS seg 4 for RACK loss detection and retransmission.
    {
        let mut rack = Rack::with_capacity(8).unwrap();
        let mut reference = Reference::with_capacity(8).unwrap();
        let mut sb_r = Scoreboard::new();
        let mut sb_o = Scoreboard::new();

        assert!(rack.record_submitted_group(seg(0), seg(8), mss, 3_000, true));
        commit_ref_group(&mut reference, 0, 8, 3_000);
        assert_eq!(rack.len(), rack.capacity());
        assert_eq!(rack.physical_len(), 1);

        // One ACK carries coalesced SACK blocks [seg1..4) and [seg5..8) around dropped seg 4.
        let blocks = [
            Some((seg(1).0, seg(4).0)),
            Some((seg(5).0, seg(8).0)),
            None,
            None,
        ];
        sb_r.update(seg(0), seg(8), &blocks);
        sb_o.update(seg(0), seg(8), &blocks);
        assert_eq!(
            rack.acknowledge(seg(0), seg(8), &mut sb_r, 3_025, None, None, mss, false),
            reference.acknowledge(seg(0), seg(8), &mut sb_o, 3_025, None, None, mss, false),
        );
        assert_eq!(rack.len(), rack.capacity()); // 100% full (8/8)
        assert_eq!(rack.physical_len(), 4); // seg0, [seg1..4) super, seg4, [seg5..8) super
        check_parity(&rack, &reference, "C:coalesced_sacks_around_drop");

        // Delayed seg 0 arrives -> cumACK advances to seg 4; [seg5..8) stays compressed!
        let blocks = [Some((seg(5).0, seg(8).0)), None, None, None];
        sb_r.update(seg(4), seg(8), &blocks);
        sb_o.update(seg(4), seg(8), &blocks);
        assert_eq!(
            rack.acknowledge(seg(4), seg(8), &mut sb_r, 3_040, None, None, mss, false),
            reference.acknowledge(seg(4), seg(8), &mut sb_o, 3_040, None, None, mss, false),
        );
        assert_eq!(rack.physical_len(), 2); // seg4 + [seg5..8) 3-seg super
        // Refill to 8/8 with a 4-seg Group 2 [seg8..12).
        assert!(!rack.record_submitted_group(seg(8), seg(12), mss, 3_045, true));
        assert!(rack.valid());
        commit_ref_group(&mut reference, 8, 4, 3_045);
        assert_eq!(rack.len(), rack.capacity()); // 8/8 full
        assert_eq!(rack.physical_len(), 3); // seg4 + [seg5..8) super + [seg8..12) super

        // RACK detect() marks ONLY interior seg 4 lost; both super-segments stay compressed.
        assert_eq!(
            rack.detect(3_055, false, Some(40)),
            reference.detect(3_055, false, Some(40))
        );
        assert_eq!(rack.physical_len(), 3);
        assert_eq!(rack.packet_counts().lost, 1);
        assert_eq!(rack.lowest_lost(mss), Some((seg(4), seg(5))));
        assert_eq!(
            rack.lost_ranges(seg(4), seg(12)).collect::<Vec<_>>(),
            alloc::vec![(seg(4), seg(5))]
        );
        check_parity(&rack, &reference, "C:detect_compressed");

        // Retransmit ONLY seg 4 at 100% capacity, then recover Group 1 cleanly.
        rack.transmit(seg(4), seg(5), 3_065, true);
        reference.transmit(seg(4), seg(5), 3_065, true);
        let sr = rack.departure_selection().unwrap();
        let so = reference.departure_selection().unwrap();
        assert!(rack.commit_departure(sr, seg(4), seg(5), 3_065));
        assert!(reference.commit_departure(so, seg(4), seg(5), 3_065));
        assert_eq!(rack.len(), rack.capacity());
        assert_eq!(rack.physical_len(), 3);
        check_parity(&rack, &reference, "C:retransmit_compressed");
    }

    // Scenario B: Cumulative ACKs for segments BEFORE dropped interior seg 3 (segs 0..3),
    // refill to 100% capacity with Group 2, then SACKs AFTER dropped seg 3 (segs 4..8)
    // trigger RFC 6675 mark_scoreboard_losses() at 100% full capacity: ONLY seg 3 is lost.
    {
        let mut rack = Rack::with_capacity(8).unwrap();
        let mut reference = Reference::with_capacity(8).unwrap();
        let mut sb_r = Scoreboard::new();
        let mut sb_o = Scoreboard::new();

        assert!(rack.record_submitted_group(seg(0), seg(8), mss, 2_000, true));
        commit_ref_group(&mut reference, 0, 8, 2_000);
        assert_eq!(rack.len(), rack.capacity()); // 8/8 full

        // Segs 0, 1, 2 arrive in order -> cumACK advances to seg 3.
        for k in 1..=3u32 {
            let now = 2_020 + u64::from(k);
            let fast = rack
                .in_order_ack(seg(k - 1), seg(k), seg(8), true, false)
                .expect("segment-aligned partial ACK takes in-order fast path");
            let dr = rack.acknowledge_in_order(
                fast,
                seg(k),
                seg(8),
                &mut sb_r,
                now,
                None,
                None,
                mss,
                false,
            );
            sb_o.update(seg(k), seg(8), &[None; 4]);
            let do_ = reference.acknowledge(seg(k), seg(8), &mut sb_o, now, None, None, mss, false);
            assert_eq!(dr, do_);
            assert_eq!(rack.physical_len(), 1);
            check_parity(&rack, &reference, "B:cumack_before_drop");
        }

        // Refill back to 100% capacity (8/8) with a 3-seg GSO Group 2 [seg8..seg11).
        assert!(rack.record_submitted_group(seg(8), seg(11), mss, 2_030, true));
        commit_ref_group(&mut reference, 8, 3, 2_030);
        assert_eq!(rack.len(), 8);
        assert_eq!(rack.len(), rack.capacity()); // 100% full!
        assert_eq!(rack.physical_len(), 2);

        // Deliver SACKs AFTER dropped interior seg 3: seg 4, seg 5, seg 6, seg 7 one-by-one.
        for k in 4..=7u32 {
            let now = 2_040 + u64::from(k);
            let blocks = [Some((seg(4).0, seg(k + 1).0)), None, None, None];
            sb_r.update(seg(3), seg(11), &blocks);
            sb_o.update(seg(3), seg(11), &blocks);
            let dr = rack.acknowledge(seg(3), seg(11), &mut sb_r, now, None, None, mss, false);
            let do_ =
                reference.acknowledge(seg(3), seg(11), &mut sb_o, now, None, None, mss, false);
            assert_eq!(dr, do_);
            assert_eq!(rack.len(), rack.capacity()); // STILL 100% full (8/8)!
            check_parity(&rack, &reference, "B:sack_after_drop");
        }

        // RFC 6675 scoreboard loss marking at 100% capacity marks ONLY interior seg 3!
        assert!(rack.mark_scoreboard_losses(&sb_r, mss));
        assert!(reference.mark_scoreboard_losses(&sb_o, mss));
        assert_eq!(rack.packet_counts().lost, 1);
        assert_eq!(rack.tally.lost, 1);
        assert_eq!(rack.lowest_lost(mss), Some((seg(3), seg(4))));
        assert_eq!(
            rack.lost_ranges(seg(3), seg(11)).collect::<Vec<_>>(),
            alloc::vec![(seg(3), seg(4))]
        );
        check_parity(&rack, &reference, "B:scoreboard_single_interior_loss");

        // Retransmit ONLY seg 3, confirm recovery completes cleanly.
        rack.transmit(seg(3), seg(4), 2_060, true);
        reference.transmit(seg(3), seg(4), 2_060, true);
        let sr = rack.departure_selection().unwrap();
        let so = reference.departure_selection().unwrap();
        assert!(rack.commit_departure(sr, seg(3), seg(4), 2_060));
        assert!(reference.commit_departure(so, seg(3), seg(4), 2_060));
        assert_eq!(rack.packet_counts().retransmitted, 1);
        assert_eq!(rack.tally.lost, 0);
        check_parity(&rack, &reference, "B:retransmit_single_interior");

        sb_r.update(seg(11), seg(11), &[None; 4]);
        sb_o.update(seg(11), seg(11), &[None; 4]);
        assert_eq!(
            rack.acknowledge(seg(11), seg(11), &mut sb_r, 2_100, None, None, mss, false),
            reference.acknowledge(seg(11), seg(11), &mut sb_o, 2_100, None, None, mss, false),
        );
        assert_eq!(rack.len(), 0);
        assert_eq!(rack.pipe(), 0);
        check_parity(&rack, &reference, "B:drained");
    }
}

/// Real end-to-end RACK full-capacity interior GSO segment drop test (§3.1):
/// drives a real `Endpoint` / `Connection` normal transmitter (`offer_fresh_transmit_group`
/// for GSO super-segments + `poll_transmit` / `plan_output` -> `commit_output` ->
/// `MockBackend` recorder for scalar TX & recovery) with `Rack` filled to 100% capacity
/// (`rack.len() == rack.capacity() == 32`, zero free slots, zero `SPARE`), drops ONLY a
/// single interior segment (`seg 10`) from a 15-segment GSO super-segment (`segs 2..17`),
/// feeds real wire TCP SACKs from a peer `Endpoint`, and asserts that the normal
/// transmitter itself selects and submits ONLY that single missing interior MSS segment
/// (zero redundant retransmits of adjacent already-sent segments).
#[test]
fn e2e_normal_sender_full_capacity_interior_gso_drop_retransmits_only_single_mss() {
    use crate::{
        ConnectionConfig, ConnectionId, Endpoint, EndpointConfig, FreshGroupPoll, InitialWindow,
        IpMetadata, PhysicalReceipt, State, TransmitGroupLimits, wire,
    };
    use core::net::{IpAddr, Ipv4Addr, SocketAddr};

    struct RecordedTx {
        ip: IpMetadata,
        seq: Seq,
        payload: Vec<u8>,
        raw: Vec<u8>,
    }

    struct MockBackend {
        submitted: Vec<RecordedTx>,
    }

    impl MockBackend {
        fn new() -> Self {
            Self {
                submitted: Vec::new(),
            }
        }

        fn split_gso_to_wire(
            ip: IpMetadata,
            header: wire::Header,
            options: &[u8],
            payload: &[u8],
            seg_size: usize,
        ) -> Vec<RecordedTx> {
            let mut out = Vec::new();
            let total = payload.len();
            let segs = total.div_ceil(seg_size);
            for i in 0..segs {
                let start = i * seg_size;
                let end = (start + seg_size).min(total);
                let mut h = header;
                h.sequence = h.sequence.wrapping_add(start as u32);
                if i + 1 != segs {
                    h.flags &= !(wire::PSH | wire::FIN);
                }
                if i != 0 {
                    h.flags &= !wire::CWR;
                }
                let mut pkt = alloc::vec![0u8; 60 + (end - start)];
                let len = wire::encode(ip, h, options, &payload[start..end], &mut pkt).unwrap();
                pkt.truncate(len);
                out.push(RecordedTx {
                    ip,
                    seq: Seq(h.sequence),
                    payload: payload[start..end].to_vec(),
                    raw: pkt,
                });
            }
            out
        }

        fn submit_gso_group(
            &mut self,
            ep: &mut Endpoint,
            cid: ConnectionId,
            now: u64,
            max_segments: usize,
        ) -> Vec<RecordedTx> {
            let limits = TransmitGroupLimits {
                max_bytes: 65_535,
                max_segments,
                allow_psh: true,
                allow_cwr: true,
                allow_options: true,
            };
            let headroom = 34;
            let mut hdr_buf = [0u8; 128];
            let mut captured_payload = Vec::new();
            let mut captured_hdr = None;
            let mut captured_opts = Vec::new();
            let mut captured_ip = None;
            let mut captured_seg_len = 0usize;
            let polled = ep
                .offer_fresh_transmit_group(
                    now,
                    cid,
                    limits,
                    &mut hdr_buf,
                    headroom,
                    true,
                    |group| {
                        let view = group.view();
                        captured_hdr = Some(view.header);
                        captured_opts = view.options.to_vec();
                        captured_ip = Some(view.packet.ip);
                        captured_seg_len = view.segment_payload_len;
                        group.with_tx_parts(|parts| {
                            for p in parts {
                                captured_payload.extend_from_slice(p.bytes());
                            }
                        });
                        Some(PhysicalReceipt {
                            ip_packet_len: (20 + group.header_len() + group.segment_payload_len())
                                as u32,
                            dont_fragment: true,
                        })
                    },
                )
                .unwrap();
            assert!(
                matches!(polled, FreshGroupPoll::Submitted { segments, .. } if segments >= 2),
                "expected multi-segment GSO submission"
            );
            let wire_pkts = Self::split_gso_to_wire(
                captured_ip.unwrap(),
                captured_hdr.unwrap(),
                &captured_opts,
                &captured_payload,
                captured_seg_len,
            );
            for pkt in &wire_pkts {
                self.submitted.push(RecordedTx {
                    ip: pkt.ip,
                    seq: pkt.seq,
                    payload: pkt.payload.clone(),
                    raw: pkt.raw.clone(),
                });
            }
            wire_pkts
        }

        fn drain_tx(&mut self, ep: &mut Endpoint, now: u64) -> Vec<RecordedTx> {
            let mut out = Vec::new();
            let mut buf = [0u8; 2048];
            for _ in 0..64 {
                let polled = ep.poll_transmit(now, &mut buf, 16).unwrap();
                let Some(pkt) = polled.packet else {
                    break;
                };
                let raw = buf[..pkt.len].to_vec();
                let seg = wire::parse(pkt.ip, &raw).unwrap();
                let rec = RecordedTx {
                    ip: pkt.ip,
                    seq: Seq(seg.header.sequence),
                    payload: seg.payload.to_vec(),
                    raw,
                };
                self.submitted.push(RecordedTx {
                    ip: rec.ip,
                    seq: rec.seq,
                    payload: rec.payload.clone(),
                    raw: rec.raw.clone(),
                });
                out.push(rec);
                if !polled.more_work {
                    break;
                }
            }
            out
        }
    }

    let addr =
        |host: u8, port: u16| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, host)), port);
    let deliver = |dst: &mut Endpoint, now: u64, pkts: &[RecordedTx]| {
        for pkt in pkts {
            let _ = dst.input(now, pkt.ip, &pkt.raw).unwrap();
        }
    };

    // Exact ledger allocation bytes when Rack capacity == 32 (and Rack capacity == 64).
    let cap_32_ledger_bytes = Rack::with_capacity(32).unwrap().allocation_bytes()
        + Scoreboard::allocation_bytes(32).unwrap();
    let cap_64_ledger_bytes = Rack::with_capacity(64).unwrap().allocation_bytes()
        + Scoreboard::allocation_bytes(64).unwrap();
    assert!(cap_64_ledger_bytes > cap_32_ledger_bytes);

    let make_cfg = |max_buffer_bytes: usize| -> EndpointConfig {
        let mut cfg = EndpointConfig {
            max_connections: 4,
            max_listeners: 2,
            max_buffer_bytes,
            connection: ConnectionConfig {
                mss: 1460,
                send_capacity: 256 * 1024,
                receive_capacity: 256 * 1024,
                timestamps: true,
                sack: true,
                rack: true,
                tlp: true,
                nagle: false,
                prr: true,
                prr_pacing: false,
                pacing: None,
                initial_window: InitialWindow::Iw10,
                ..ConnectionConfig::default()
            },
            ..EndpointConfig::default()
        };
        cfg.connection.delayed_ack_us = 40_000;
        cfg
    };

    // Size sender's `max_buffer_bytes` for zero-copy `write_shared` (`chunk_cost == 0`):
    // Rack(32) + Scoreboard(32) (2,208 B) + send/rx entry rings fit cleanly, while
    // doubling Rack from 32 -> 64 (+4,384 B staged) is refused (pinning cap = 32).
    let sender_budget = cap_32_ledger_bytes + 3_072;
    let mut now = 1_000_000u64;
    let mut sender = Endpoint::new(make_cfg(sender_budget), [0x41; 32], now, |_| true).unwrap();
    let mut receiver =
        Endpoint::new(make_cfg(16 * 1024 * 1024), [0x42; 32], now, |_| true).unwrap();
    let mut backend = MockBackend::new();

    let listener = receiver.listen(addr(2, 80), 4).unwrap();
    let cid = sender.connect(now, addr(1, 40000), addr(2, 80)).unwrap();
    let syn = backend.drain_tx(&mut sender, now);
    now += 5_000;
    deliver(&mut receiver, now, &syn);
    let synack = backend.drain_tx(&mut receiver, now);
    now += 5_000;
    deliver(&mut sender, now, &synack);
    let ack = backend.drain_tx(&mut sender, now);
    now += 5_000;
    deliver(&mut receiver, now, &ack);
    let sid = receiver.accept(listener).unwrap();
    assert_eq!(sender.state(cid).unwrap(), State::Established);
    assert_eq!(receiver.state(sid).unwrap(), State::Established);

    let mss = sender.transport_info(cid).unwrap().mss as usize;
    assert_eq!(mss, 1448);

    let write_shared = |ep: &mut Endpoint, id: ConnectionId, bytes: &[u8]| {
        ep.write_shared(
            id,
            crate::Payload::from_vec(bytes.to_vec()),
            false,
            false,
            None,
        )
    };

    // Prime RTT (10 ms), cwnd (>= 40 * mss), and Rack(32) via normal 10-MSS GSO
    // bursts delivered in 2-MSS ACKed pairs (10*2+2 <= 32 -> cap stays 32).
    while (sender.transport_info(cid).unwrap().cwnd as usize) < 40 * mss {
        let segs = 10usize;
        let prime = alloc::vec![0x11u8; segs * mss];
        assert_eq!(write_shared(&mut sender, cid, &prime).unwrap(), prime.len());
        let gso = backend.submit_gso_group(&mut sender, cid, now, segs);
        assert_eq!(gso.len(), segs);
        let mut sink = alloc::vec![0u8; 2 * mss];
        let mut all_acks = Vec::new();
        for pair in gso.chunks(2) {
            deliver(&mut receiver, now + 5_000, pair);
            let _ = receiver.read(sid, &mut sink);
            all_acks.extend(backend.drain_tx(&mut receiver, now + 5_000));
        }
        now += 10_000;
        deliver(&mut sender, now, &all_acks);
    }
    // Also prime receiver -> sender RX ring with 2 bytes so its 4 KiB page is allocated.
    assert_eq!(receiver.write(sid, b"XY").unwrap(), 2);
    let rx_prime = backend.drain_tx(&mut receiver, now);
    now += 5_000;
    deliver(&mut sender, now, &rx_prime);
    let mut rx_sink = [0u8; 2];
    assert_eq!(sender.read(cid, &mut rx_sink).unwrap(), 2);
    let rx_ack = backend.drain_tx(&mut sender, now);
    now += 5_000;
    deliver(&mut receiver, now, &rx_ack);

    let info_before = sender.transport_info(cid).unwrap();
    assert!(
        info_before.cwnd as usize >= 36 * mss,
        "cwnd={}",
        info_before.cwnd
    );
    assert_eq!(info_before.unacked, 0);
    assert_eq!(
        sender.slots[cid.index()]
            .as_ref()
            .unwrap()
            .connection
            .ledger_bytes(),
        cap_32_ledger_bytes,
        "Rack must start pinned at capacity=32"
    );

    // Build 30 distinct MSS segments (each tagged by segment index for exact byte checks).
    let total_segs = 30usize;
    let mut all_payload = Vec::with_capacity(total_segs * mss);
    for seg_idx in 0..total_segs {
        let byte = (seg_idx as u8).wrapping_mul(7).wrapping_add(1);
        all_payload.extend(core::iter::repeat_n(byte, mss));
    }

    // Step 1: Transmit 30 full MSS segments filling Rack to 30/32 (fresh_room() == 0):
    //   - seg 0, seg 1 (2 scalar segments at t = t0; held back to be split on recovery)
    //   - Group 1: segs 2..17 (15-segment GSO super-segment at t = t0 + 1ms)
    //   - Group 2: segs 17..30 (13-segment GSO super-segment at t = t0 + 5ms)
    let t0 = now;
    assert_eq!(
        write_shared(&mut sender, cid, &all_payload[0..mss]).unwrap(),
        mss
    );
    let seg0_tx = backend.drain_tx(&mut sender, t0);
    assert_eq!(seg0_tx.len(), 1);

    assert_eq!(
        write_shared(&mut sender, cid, &all_payload[mss..2 * mss]).unwrap(),
        mss
    );
    let seg1_tx = backend.drain_tx(&mut sender, t0);
    assert_eq!(seg1_tx.len(), 1);

    // Group 1 (15-seg GSO super-segment [seg 2..seg 17)): drop ONLY interior seg 10!
    let t_group1 = t0 + 1_000;
    assert_eq!(
        write_shared(&mut sender, cid, &all_payload[2 * mss..17 * mss]).unwrap(),
        15 * mss
    );
    let group1_tx = backend.submit_gso_group(&mut sender, cid, t_group1, 15);
    assert_eq!(group1_tx.len(), 15);
    let dropped_interior_seq = group1_tx[8].seq; // seg 10 = index 8 inside [seg 2..17)
    let dropped_interior_payload = group1_tx[8].payload.clone();
    assert_eq!(dropped_interior_payload, &all_payload[10 * mss..11 * mss]);

    // Group 2 (13-seg GSO super-segment [seg 17..seg 30)): stays in flight (sent at t0+5ms).
    let t_group2 = t0 + 5_000;
    assert_eq!(
        write_shared(&mut sender, cid, &all_payload[17 * mss..30 * mss]).unwrap(),
        13 * mss
    );
    let group2_tx = backend.submit_gso_group(&mut sender, cid, t_group2, 13);
    assert_eq!(group2_tx.len(), 13);

    // Verify Rack is pinned at capacity=32 with 30/32 reserved (fresh_room() == 0).
    let info_s1 = sender.transport_info(cid).unwrap();
    assert!(info_s1.ledger_valid);
    assert_eq!(info_s1.unacked, 30);
    assert_eq!(
        sender.slots[cid.index()]
            .as_ref()
            .unwrap()
            .connection
            .ledger_bytes(),
        cap_32_ledger_bytes,
        "Rack capacity must stay 32 (no growth to 64)"
    );
    // Confirm fresh_room() == 0: attempting another write cannot fit any new ledger entry.
    assert!(
        matches!(
            write_shared(&mut sender, cid, &[0xFF; 64]),
            Err(crate::EndpointError::Connection(crate::Error::WouldBlock))
        ),
        "Rack must be at fresh-output limit (30/32, fresh_room == 0)"
    );

    // Step 2: Consume the final SPARE = 2 entries so Rack reaches TRUE 100% capacity
    // (`rack.len() == rack.capacity() == 32`, zero free slots):
    //   1) Receiver sends 2 single-byte packets [b'A', b'B']; we hold b'A' and deliver
    //      ONLY b'B' to sender so sender emits a 12-byte SACK option on outgoing packets
    //      (temporarily reducing repair_packet_mss from 1448 -> 1436).
    //   2) Deliver Group 1 segs BEFORE dropped interior seg 10 (segs 2..10 = 8 segs)
    //      packet-by-packet to receiver and feed receiver's SACKs to sender at t0 + 15ms ->
    //      RACK marks seg 0 and seg 1 lost (sent at t0, expired at t0 + 15ms).
    //   3) Sender retransmits seg 0 (1436 + 12 -> +1 split = 31/32) and seg 1
    //      (1436 + 12 -> +1 split = 32/32 == 100% FULL CAPACITY!), all stamped at t0 + 15ms.
    assert_eq!(receiver.write(sid, b"A").unwrap(), 1);
    let pkt_a = backend.drain_tx(&mut receiver, t0 + 6_000);
    assert_eq!(pkt_a.len(), 1);
    assert_eq!(receiver.write(sid, b"B").unwrap(), 1);
    let pkt_b = backend.drain_tx(&mut receiver, t0 + 6_000);
    assert_eq!(pkt_b.len(), 1);
    deliver(&mut sender, t0 + 12_000, &pkt_b);
    let _ = backend.drain_tx(&mut sender, t0 + 12_000); // drain duplex SACK ACK

    // Deliver segs 2..10 (indices 0..8 of group1_tx) packet-by-packet so receiver emits
    // one real wire SACK ACK per segment, granting PRR credit for all 4 split pieces of
    // seg 0 (1436 + 12 -> +1 split = 31/32) and seg 1 (1436 + 12 -> +1 split = 32/32).
    let t_retx01 = t0 + 15_000;
    let mut seg01_retx = Vec::new();
    for (idx, pkt) in group1_tx[0..8].iter().enumerate() {
        let t_rx = t0 + 10_000 + (idx as u64) * 100;
        let t_tx = t_retx01 + (idx as u64) * 100;
        deliver(&mut receiver, t_rx, core::slice::from_ref(pkt));
        let acks = backend.drain_tx(&mut receiver, t_rx);
        assert!(!acks.is_empty());
        deliver(&mut sender, t_tx, &acks);
        seg01_retx.extend(backend.drain_tx(&mut sender, t_tx));
    }
    // Seg 0 splits into 1436 + 12 (+1 Rack entry -> 31/32), seg 1 splits into 1436 + 12 (+1 -> 32/32)!
    let seg01_payload_lens: Vec<usize> = seg01_retx
        .iter()
        .filter(|p| !p.payload.is_empty())
        .map(|p| p.payload.len())
        .collect();
    assert_eq!(
        seg01_payload_lens,
        alloc::vec![1436, 12, 1436, 12],
        "expected seg 0 and seg 1 to split 1436+12 each, consuming both SPARE slots to reach 32/32"
    );

    // Fill receiver->sender duplex hole (deliver pkt_a) so outgoing SACK option clears
    // and full 1448-byte MSS resumes before interior seg 10 recovery; drain the pure ACK.
    deliver(&mut sender, t_retx01 + 1_000, &pkt_a);
    let mut ab = [0u8; 2];
    assert_eq!(sender.read(cid, &mut ab).unwrap(), 2);
    assert_eq!(&ab, b"AB");
    let pure_ack = backend.drain_tx(&mut sender, t_retx01 + 1_000);
    assert!(pure_ack.iter().all(|p| p.payload.is_empty()));

    // Confirm TRUE 100% capacity (`30` original segs + `2` verified sub-MSS splits == 32 == cap)
    // with ledger still valid and all 4 split pieces of seg 0/1 freshly retransmitted.
    let info_full = sender.transport_info(cid).unwrap();
    assert!(
        info_full.ledger_valid,
        "Rack must remain valid at 32/32 full capacity"
    );
    assert_eq!(info_full.unacked, 32);
    assert_eq!(info_full.retransmitted, 4);
    let lost_before_interior_drop = info_full.lost;
    assert_eq!(
        sender.slots[cid.index()]
            .as_ref()
            .unwrap()
            .connection
            .ledger_bytes(),
        cap_32_ledger_bytes
    );
    assert_eq!(
        sender.slots[cid.index()]
            .as_ref()
            .unwrap()
            .connection
            .split_refusals(),
        0
    );

    // Step 3: Deliver Group 1 segs AFTER dropped interior seg 10 (segs 11..17 = indices 9..15)
    // to receiver, and feed receiver's real wire SACKs ([seg 11, seg 17) + [seg 2, seg 10))
    // to sender at t0 + 20ms (still well before seg 0/1's t0 + 15ms retransmits expire,
    // while interior seg 10 sent at t0 + 1ms expires RACK!).
    deliver(&mut receiver, t0 + 17_000, &group1_tx[9..15]);
    let sack_after_drop = backend.drain_tx(&mut receiver, t0 + 17_000);
    assert!(!sack_after_drop.is_empty());

    let t_detect = t0 + 20_000;
    deliver(&mut sender, t_detect, &sack_after_drop);

    // Verify BEFORE driving normal transmitter: Rack stayed valid at 100% capacity (32/32)
    // with ZERO split refusals, and marked ONLY the single dropped interior seg 10 lost!
    let info_detected = sender.transport_info(cid).unwrap();
    assert!(
        info_detected.ledger_valid,
        "segment-aligned interior GSO SACK split must never abandon a 100% full Rack"
    );
    assert_eq!(
        sender.slots[cid.index()]
            .as_ref()
            .unwrap()
            .connection
            .split_refusals(),
        0
    );
    assert_eq!(
        sender.slots[cid.index()]
            .as_ref()
            .unwrap()
            .connection
            .ledger_bytes(),
        cap_32_ledger_bytes
    );
    assert_eq!(
        info_detected.unacked, 32,
        "Rack must hold all 32 entries at 100% capacity with zero entry growth"
    );
    assert_eq!(
        info_detected.lost,
        lost_before_interior_drop + 1,
        "ONLY the single dropped interior GSO segment may be newly marked lost"
    );

    // Step 4: Drive the REAL Endpoint normal transmitter (`poll_transmit` -> `plan_output`
    // -> `commit_output` -> `MockBackend`) and assert it selects and submits ONLY that
    // single missing interior MSS segment (zero redundant retransmits!).
    let submitted_before = backend.submitted.len();
    let recovery_tx = backend.drain_tx(&mut sender, t_detect);
    let new_submissions = &backend.submitted[submitted_before..];
    assert_eq!(
        new_submissions.len(),
        1,
        "normal transmitter must submit ONLY 1 segment for the single dropped interior GSO segment, got {} packets",
        new_submissions.len()
    );
    assert_eq!(recovery_tx.len(), 1);
    assert_eq!(
        new_submissions[0].seq, dropped_interior_seq,
        "normal transmitter selected wrong sequence number"
    );
    assert_eq!(
        new_submissions[0].payload.len(),
        mss,
        "normal transmitter must retransmit exactly 1 MSS"
    );
    assert_eq!(
        new_submissions[0].payload, dropped_interior_payload,
        "retransmitted interior segment payload mismatch"
    );

    let info_after_retx = sender.transport_info(cid).unwrap();
    assert!(info_after_retx.ledger_valid);
    assert_eq!(info_after_retx.unacked, 32);
    assert_eq!(info_after_retx.retransmitted, 5);
    assert_eq!(
        info_after_retx.total_retrans,
        info_detected.total_retrans + 1
    );
    assert!(
        backend.drain_tx(&mut sender, t_detect).is_empty(),
        "normal transmitter must emit zero additional packets after the single interior MSS retry"
    );
    assert_eq!(
        sender.slots[cid.index()]
            .as_ref()
            .unwrap()
            .connection
            .split_refusals(),
        0
    );

    // Step 5: Deliver the remaining in-flight segments in TSval order so RFC 7323 PAWS
    // accepts every segment: Group 2 (t0+5ms), seg 0/1 pieces (t0+15ms), and the single
    // retransmitted interior seg 10 (t0+20ms) -> verify 100% lossless ordered stream
    // delivery and clean flight drain on sender.
    let t_deliver = t_detect + 5_000;
    deliver(&mut receiver, t_deliver, &group2_tx);
    deliver(&mut receiver, t_deliver, &seg01_retx);
    deliver(&mut receiver, t_deliver, &recovery_tx);

    let mut received = Vec::with_capacity(all_payload.len());
    let mut chunk = [0u8; 4096];
    loop {
        match receiver.read(sid, &mut chunk) {
            Ok(0) => break,
            Ok(n) => received.extend_from_slice(&chunk[..n]),
            Err(crate::EndpointError::Connection(crate::Error::WouldBlock)) => break,
            Err(e) => panic!("unexpected read error: {e:?}"),
        }
    }
    assert_eq!(received.len(), all_payload.len());
    assert_eq!(received, all_payload);

    let final_acks = backend.drain_tx(&mut receiver, t_deliver);
    deliver(&mut sender, t_deliver + 5_000, &final_acks);
    let info_done = sender.transport_info(cid).unwrap();
    assert_eq!(info_done.unacked, 0);
    assert_eq!(info_done.lost, 0);
    assert!(info_done.ledger_valid);
}
