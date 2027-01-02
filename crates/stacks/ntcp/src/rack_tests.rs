use super::*;
use crate::test_support::{Rng, addr4, drain_endpoint, gso_limits, make_endpoint, receipt_for};
use alloc::vec;

pub(crate) fn original_packet(rack: &Rack, start: Seq) -> Option<(Seq, Seq, u64, bool)> {
    rack.intervals
        .iter()
        .find(|r| !r.start.after(start) && r.end.after(start))
        .map(|r| {
            let (ws, we) = if r.is_super() {
                r.seg_bounds_at(start)
            } else {
                (r.original_wire_start, r.original_wire_end)
            };
            (ws, we, r.original_sent, r.original_retransmitted())
        })
}

fn commit(rack: &mut Rack, start: Seq, end: Seq, now: u64, retry: bool) {
    rack.transmit(start, end, now, retry);
    let tok = rack.departure_selection().unwrap();
    assert!(rack.commit_departure(tok, start, end, now));
}

fn sack(rack: &mut Rack, sb: &mut Scoreboard, ack: u32, high: u32, now: u64, blocks: &[(u32, u32)]) -> u32 {
    let mut wire = [None; 4];
    for (slot, &b) in wire.iter_mut().zip(blocks) { *slot = Some(b); }
    let upd = sb.update(Seq(ack), Seq(high), &wire);
    rack.acknowledge(Seq(ack), Seq(high), sb, now, None, None, 1000, upd.dsack)
}

fn sack_within(rack: &mut Rack, sb: &mut Scoreboard, ack: u32, high: u32, blocks: &[(u32, u32)], bound: SplitBound) {
    let mut wire = [None; 4];
    for (slot, &b) in wire.iter_mut().zip(blocks) { *slot = Some(b); }
    let upd = sb.update(Seq(ack), Seq(high), &wire);
    rack.acknowledge_within(Seq(ack), Seq(high), sb, 100, None, None, 1000, upd.dsack, bound, None);
}

fn segments(rack: &mut Rack, count: u32) {
    for i in 0..count { commit(rack, Seq(i * 1000), Seq((i + 1) * 1000), 0, false); }
}

fn pair64() -> (Rack, Scoreboard) { (Rack::with_capacity(64).unwrap(), Scoreboard::with_capacity(64).unwrap()) }

#[test]
fn blocked_storage_capacity_backing_and_local_repair_cancel() {
    let mut rack = Rack::with_capacity(2048).unwrap();
    let (base, end) = (Seq(u32::MAX - 1000), Seq(u32::MAX - 1000).wrapping_add(2048));
    commit(&mut rack, base, end, 10, false);
    crate::allocation_tests::fail_after(0, || {
        for b in 0..2048 { rack.transmit(base.wrapping_add(b), base.wrapping_add(b + 1), 20, true); }
        assert!(rack.valid() && rack.intervals.len() == 2048 && (rack.counts().unacked, rack.counts().retransmitted) == (1, 1));
        assert_eq!(rack.head_transmission(base), Some((base.wrapping_add(1), 20)));
    });
    let first = rack.intervals.as_ptr();
    let grown = rack.prepare_growth(4094).unwrap();
    rack.commit_growth(grown, 4094);
    assert_eq!(rack.intervals.as_ptr(), first);
    crate::allocation_tests::fail_after(0, || rack.trim_cumulative(base.wrapping_add(1500)));
    assert_eq!((rack.intervals.len(), rack.intervals[0].start, rack.intervals.last().unwrap().end, rack.counts().unacked), (548, base.wrapping_add(1500), end, 1));

    let mut rack = Rack::with_capacity(514).unwrap();
    let storage = (rack.intervals.as_ptr(), rack.intervals.capacity());
    rack.transmit(Seq(0), Seq(512), 0, false);
    for b in 0..512 { rack.transmit(Seq(b), Seq(b + 1), u64::from(b) + 1, true); }
    assert!(rack.valid() && (rack.intervals.as_ptr(), rack.intervals.capacity()) == storage && rack.intervals.len() == 512);
    assert_eq!(original_packet(&rack, Seq(255)), Some((Seq(0), Seq(512), 0, true)));
    for b in 0..512 { assert_eq!(rack.head_transmission(Seq(b)), Some((Seq(b + 1), u64::from(b) + 1))); }
    rack.acknowledge(Seq(511), Seq(512), &mut Scoreboard::new(), 1000, None, None, 512, false);
    assert!((rack.intervals.as_ptr(), rack.intervals.capacity()) == storage && Rack::storage_bytes(usize::MAX).is_none() && Rack::with_capacity(usize::MAX).is_err());

    for base in [Seq(1), Seq(u32::MAX - 499)] {
        let (mut rack, end) = (Rack::with_capacity(2048).unwrap(), base.wrapping_add(1000));
        commit(&mut rack, base, end, 10, false);
        (rack.intervals[0].needs_retransmit, rack.intervals[0].original_lost) = (true, true);
        rack.recount(); rack.split(base.wrapping_add(333));
        let (undo, prior) = (rack.retry_undo(base, end).unwrap(), rack.intervals.iter().copied().collect::<Vec<_>>());
        rack.transmit(base, end, 30, true); rack.commit_retry_span(base, end);
        let sel = rack.departure_selection().unwrap();
        assert!(rack.cancel_retry(sel, undo) && (rack.intervals.iter().copied().collect::<Vec<_>>(), rack.pipe(), rack.counts().retransmitted) == (prior, 0, 0));
        assert!(!rack.commit_departure(sel, base, end, 40) && !rack.cancel_retry(sel, undo));
        rack.transmit(base, end, 50, true); assert_ne!(rack.departure_selection(), Some(sel));
    }
    let mut rack = Rack::with_capacity(2048).unwrap();
    commit(&mut rack, Seq(1), Seq(1001), 10, false); rack.split(Seq(501));
    (rack.intervals[0].needs_retransmit, rack.intervals[1].needs_retransmit, rack.intervals[1].sent) = (true, true, 11);
    rack.recount(); assert!(rack.retry_undo(Seq(1), Seq(1001)).is_none());
}

#[test]
fn departure_timestamp_evidence_eligibility_and_caller_units() {
    for scale in [1, 1000] {
        let tb = CallerTimebase { units_per_second: 1_000_000 * scale, ..Default::default() };
        let mut rack = Rack::with_timebase(4, tb).unwrap();
        rack.sample(50 * scale, 0); rack.sample(400 * scale, MIN_RTT_WINDOW * scale);
        assert_eq!(rack.min_rtt, Some(50 * scale));
        rack.sample(400 * scale, (MIN_RTT_WINDOW + MIN_RTT_BUCKET) * scale);
        assert_eq!(rack.min_rtt, Some(400 * scale));
        let mut b = Rack::with_timebase(1, tb).unwrap();
        b.transmit(Seq(0), Seq(2), 0, false); b.transmit(Seq(1), Seq(2), scale, true);
        assert!(!b.valid());

        for gran in [TimestampGranularity::Milliseconds, TimestampGranularity::Microseconds] {
            let (tick, sel) = (tb.ticks_from_us(gran.tick_us()), 300_000 * scale);
            for delay in [0, 1, tick] {
                let acc = sel + delay;
                for echo in [sel, acc] {
                    for retx in [false, true] {
                        for ts in [None, Some(gran)] {
                            let mut r = Rack::with_timebase(4, tb).unwrap();
                            r.sample(100_000 * scale, 0);
                            if retx { r.transmit(Seq(0), Seq(8), 100_000 * scale, false); }
                            r.transmit(Seq(0), Seq(8), sel, retx);
                            let tok = r.departure_selection().unwrap();
                            assert!(r.commit_departure(tok, Seq(0), Seq(8), acc) && r.intervals[0].timestamp_eligible() == (delay == 0));
                            assert_eq!(r.acknowledge(Seq(8), Seq(8), &mut Scoreboard::new(), acc + 100_000 * scale, Some(gran.tick_in(echo, tb) as u32), ts, 1000, false), 8);
                            let ok = !retx || ts.is_none() || delay == 0;
                            assert_eq!((r.latest, r.ack_sample, r.min_rtt), (ok.then_some((acc, Seq(8))), (!retx).then_some(100_000 * scale), Some(100_000 * scale)));
                        }
                    }
                }
            }
        }
    }
    let mut r = Rack::with_capacity(24).unwrap();
    r.sample(100_000, 0); r.transmit(Seq(0), Seq(24), 100_000, false); r.transmit(Seq(0), Seq(24), 300_000, true);
    let tok = r.departure_selection().unwrap();
    assert!(r.commit_departure(tok, Seq(8), Seq(16), 300_001) && r.commit_departure(tok, Seq(0), Seq(8), 300_000) && r.commit_departure(tok, Seq(16), Seq(24), 301_000));
    assert_eq!(r.intervals.iter().map(|i| i.timestamp_eligible()).collect::<Vec<_>>(), [true, false, false]);
    let mut sb = Scoreboard::new(); sb.update(Seq(0), Seq(24), &[Some((10, 14)), None, None, None]);
    assert_eq!(r.acknowledge(Seq(0), Seq(24), &mut sb, 401_000, Some(300), Some(TimestampGranularity::Milliseconds), 1000, false), 4);
    assert!(r.latest.is_none() && r.intervals.iter().filter(|i| i.start != Seq(0)).all(|i| !i.timestamp_eligible()));
    assert_eq!(r.acknowledge(Seq(8), Seq(24), &mut sb, 401_000, Some(300), Some(TimestampGranularity::Milliseconds), 1000, false), 8);
    assert_eq!(r.latest, Some((300_000, Seq(8))));
    commit(&mut r, Seq(8), Seq(16), 500_000, true);
    assert!(r.intervals.iter().all(|i| i.timestamp_eligible() == (i.end.0 <= 16)));
    assert_eq!(r.acknowledge(Seq(24), Seq(24), &mut Scoreboard::new(), 600_000, Some(500), Some(TimestampGranularity::Milliseconds), 1000, false), 12);
    assert_eq!((r.latest, r.ack_sample), (Some((500_000, Seq(16))), None));
}

#[test]
fn a_resend_finds_its_interval_from_any_place() {
    for at in [None, Some(0), Some(1), Some(2), Some(3), Some(usize::MAX)] {
        let (mut r, _) = pair64();
        segments(&mut r, 3);
        r.record_resend(at, Seq(1000), Seq(2000), 5, true);
        let resent: Vec<_> = r.intervals.iter().map(|i| (i.sent, i.retransmitted, i.successful_retries)).collect();
        assert_eq!(resent, [(0, false, 0), (5, true, 1), (0, false, 0)]);
        // An ACK moves the interval before the resend departs.
        let selection = r.departure_selection().unwrap();
        r.trim_cumulative(Seq(1000));
        assert!(r.commit_departure(selection, Seq(1000), Seq(2000), 6));
        let departed: Vec<_> = r.intervals.iter().map(|i| (i.sent, i.retransmitted)).collect();
        assert_eq!(departed, [(6, true), (0, false)]);
    }
}

#[test]
fn departure_fragments_retry_history_group_preflight_and_token_validation() {
    for base in [Seq(100), Seq(u32::MAX - 9)] {
        let seq = |n| base.wrapping_add(n);
        let mut r = Rack::with_capacity(24).unwrap();
        r.transmit(base, seq(24), 10, false); r.commit_original_window(base, seq(24), true);
        let (tok, span, cnt) = (r.departure_selection().unwrap(), r.original_retry_span(base, seq(24)).unwrap(), r.counts());
        assert!(r.commit_departure(tok, seq(4), seq(12), 100) && r.commit_departure(tok, base, seq(4), 200));
        assert_eq!((r.head_transmission(base), r.head_transmission(seq(4)), r.head_transmission(seq(12))), (Some((seq(4), 200)), Some((seq(12), 100)), Some((seq(24), 10))));
        assert_eq!((original_packet(&r, base), original_packet(&r, seq(4)), r.original_retry_span(base, seq(24))), (Some((base, seq(4), 200, false)), Some((seq(4), seq(12), 100, false)), Some(span)));
        assert!(r.commit_departure(tok, seq(12), seq(24), 300));
        assert_eq!((original_packet(&r, seq(12)), r.counts().unacked, r.counts().lost, r.counts().retransmitted, r.pipe(), r.tail_segment(100)), (Some((seq(12), seq(24), 300, false)), cnt.unacked, 0, 0, 24, Some((seq(12), seq(24)))));
        assert!(r.intervals.iter().all(|i| !i.delivered && !i.sacked && !i.retransmitted && !i.loss_response_pending() && i.successful_retries == 0));
        r.mark_head_lost();
        assert!(r.lowest_lost(100) == Some((base, seq(4))) && !r.intervals.iter().find(|i| i.start == seq(4)).unwrap().needs_retransmit);
        r.transmit(base, seq(2), 400, true); r.commit_retry_span(base, seq(2));
        assert!(original_packet(&r, seq(3)).unwrap().3 && !original_packet(&r, seq(4)).unwrap().3 && r.original_retry_span(seq(4), seq(24)).unwrap().successful_retries == 0);

        let mut r = Rack::with_capacity(24).unwrap();
        r.transmit(base, seq(24), 10, false); r.commit_original_window(base, seq(24), true); r.mark_head_lost();
        r.transmit(base, seq(24), 20, true); r.commit_retry_span(base, seq(24));
        r.transmit(seq(4), seq(20), 30, true); r.commit_retry_span(seq(4), seq(20));
        let tok = r.departure_selection().unwrap();
        let i = &mut r.intervals[1]; (i.delivered, i.sacked, i.needs_retransmit) = (true, true, true); i.set_stats_flag(DIAGNOSTIC_LOST, true);
        let before = *i; r.recount();
        let (cnt, pipe, orig) = (r.counts(), r.pipe(), original_packet(&r, seq(4)));
        assert!(r.commit_departure(tok, seq(8), seq(16), 100));
        let mut exp = Interval { start: seq(8), end: seq(16), sent: 100, transmission_start: seq(8), transmission_end: seq(16), stats_flags: (before.stats_flags | DELIVERY_END | DIAGNOSTIC_RETRY) & !DIAGNOSTIC_LOST, ..before };
        exp.set_timestamp_eligible(false); exp.set_departure_committed(true);
        assert_eq!(*r.intervals.iter().find(|i| i.start == seq(8)).unwrap(), exp);
        assert_eq!((r.head_transmission(seq(4)), r.head_transmission(seq(16)), original_packet(&r, seq(8))), (Some((seq(8), 30)), Some((seq(20), 30)), orig));
        assert_eq!((r.counts().unacked, r.counts().sacked, r.counts().lost, r.counts().retransmitted, r.pipe()), (cnt.unacked, cnt.sacked, cnt.lost, cnt.retransmitted, pipe));
        assert!(r.commit_departure(tok, seq(4), seq(8), 110) && r.commit_departure(tok, seq(16), seq(20), 120));
        let mut sb = Scoreboard::new();
        assert_eq!((sack(&mut r, &mut sb, seq(24).0, seq(24).0, 500, &[]), r.ack_sample, sack(&mut r, &mut sb, seq(24).0, seq(24).0, 600, &[])), (8, None, 0));
    }

    let mut r = Rack::with_capacity(24).unwrap();
    r.transmit(Seq(0), Seq(24), 10, false);
    let fresh = r.departure_selection().unwrap();
    assert!(r.commit_departure(fresh, Seq(0), Seq(8), 20) && r.commit_departure(fresh, Seq(8), Seq(24), 30));
    r.transmit(Seq(4), Seq(20), 40, true); r.commit_retry_span(Seq(4), Seq(20));
    let retry = r.departure_selection().unwrap();
    assert!(r.commit_departure(retry, Seq(6), Seq(16), 50));
    assert_eq!((original_packet(&r, Seq(6)), original_packet(&r, Seq(8)), r.head_transmission(Seq(6))), (Some((Seq(0), Seq(8), 20, true)), Some((Seq(8), Seq(24), 30, true)), Some((Seq(16), 50))));
    assert!(r.intervals.iter().filter(|i| !Seq(4).after(i.start) && !i.end.after(Seq(20))).all(|i| i.successful_retries == 1 && i.retransmitted && i.loss_response_pending()));
    r.abandon(Seq(24));
    let snap = alloc::format!("{r:?}");
    assert!(!r.commit_departure(retry, Seq(4), Seq(6), 60) && alloc::format!("{r:?}") == snap && r.departure_selection().is_none());

    for base in [Seq(100), Seq(u32::MAX - 15)] {
        for cap in [3, 4] {
            let mut r = Rack::with_capacity(cap).unwrap();
            r.transmit(base, base.wrapping_add(32), 10, false);
            let (tok, snap) = (r.departure_selection().unwrap(), alloc::format!("{r:?}"));
            for (sz, bytes, now) in [(0, 24, 20), (8, 0, 20), (8, usize::MAX, 20), (8, 24, 9), (u32::MAX, 3 * u32::MAX as usize, 20)] {
                assert!(!r.validate_departure_group(tok, base, sz, bytes, now));
            }
            assert!(r.validate_departure_group(tok, base, 8, 24, 20) == (cap == 4) && r.validate_departure_group(tok, base, 8, 20, 20) == (cap == 4) && r.validate_departure_group(tok, base, 16, 20, 20) && alloc::format!("{r:?}") == snap);
            if cap == 3 { assert!(r.commit_departure(tok, base, base.wrapping_add(8), 20)); continue; }
            let mut r = r.grown(cap + SPARE).unwrap();
            crate::allocation_tests::fail_after(0, || for n in 0..3 { assert!(r.commit_departure(tok, base.wrapping_add(n * 8), base.wrapping_add((n + 1) * 8), 20)); });
            for n in 0..3 { let (s, e) = (base.wrapping_add(n * 8), base.wrapping_add((n + 1) * 8)); assert_eq!((r.head_transmission(s), original_packet(&r, s)), (Some((e, 20)), Some((s, e, 20, false)))); }
            assert!(!r.intervals.last().unwrap().departure_committed() && !r.validate_departure_group(tok, base, 8, 24, 20) && r.commit_departure(tok, base.wrapping_add(24), base.wrapping_add(32), 30));
        }
    }

    let mut r = Rack::with_capacity(256 + SPARE).unwrap(); r.transmit(Seq(0), Seq(256), 10, false);
    let (tok, bytes, ptr) = (r.departure_selection().unwrap(), r.allocation_bytes(), r.intervals.as_ptr());
    crate::allocation_tests::fail_after(0, || {
        for n in 0..256 { assert!(r.commit_departure(tok, Seq(n), Seq(n + 1), 100 + u64::from(n))); }
        assert_eq!((r.intervals.len(), r.intervals.as_ptr(), r.allocation_bytes()), (r.capacity - SPARE, ptr, bytes));
    });
    let mut r = Rack::with_capacity(1 + SPARE).unwrap(); r.transmit(Seq(0), Seq(8), 10, false);
    let tok = r.departure_selection().unwrap();
    crate::allocation_tests::fail_after(0, || assert!(r.commit_departure(tok, Seq(0), Seq(2), 20) && r.commit_departure(tok, Seq(2), Seq(6), 25)));
    assert!(r.intervals.len() == 1 && !r.intervals[0].departure_committed() && r.intervals[0].sent == 10);
    crate::allocation_tests::fail_after(0, || assert!(r.commit_departure(tok, Seq(6), Seq(8), 30)));
    assert_eq!((r.head_transmission(Seq(0)), original_packet(&r, Seq(0)), r.intervals[0].departure_committed()), (Some((Seq(8), 30)), Some((Seq(0), Seq(8), 30, false)), true));

    let mut r = Rack::with_capacity(24).unwrap();
    r.transmit(Seq(0), Seq(24), 10, false); let old = r.departure_selection().unwrap();
    r.transmit(Seq(0), Seq(24), 10, true); let older = r.departure_selection().unwrap();
    r.transmit(Seq(0), Seq(24), 10, true); let tok = r.departure_selection().unwrap();
    for (t, s, e, now) in [(old, 0, 24, 20), (older, 0, 24, 20), (tok, 0, 24, 9), (tok, 0, 25, 20), (tok, u32::MAX, 10, 20), (tok, 4, 4, 20), (tok, 10, 4, 20)] {
        let snap = alloc::format!("{r:?}"); assert!(!r.commit_departure(t, Seq(s), Seq(e), now) && alloc::format!("{r:?}") == snap);
    }
    assert!(r.commit_departure(tok, Seq(0), Seq(8), 10));
    let snap = alloc::format!("{r:?}");
    assert!(!r.commit_departure(tok, Seq(0), Seq(8), 10) && !r.commit_departure(tok, Seq(4), Seq(12), 20) && alloc::format!("{r:?}") == snap);
    r.intervals[1].start = Seq(9); r.recount();
    let snap = alloc::format!("{r:?}"); assert!(!r.commit_departure(tok, Seq(8), Seq(24), 20) && alloc::format!("{r:?}") == snap);
    r.departure.generation = u64::MAX; r.transmit(Seq(0), Seq(24), 10, true);
    assert!(r.departure_selection().is_none() && !r.commit_departure(tok, Seq(8), Seq(24), 20));

    let (mut r, mut sb) = (Rack::with_capacity(24).unwrap(), Scoreboard::new());
    r.transmit(Seq(0), Seq(24), 10, false); let tok = r.departure_selection().unwrap();
    assert!(r.commit_departure(tok, Seq(0), Seq(8), 100) && r.commit_departure(tok, Seq(8), Seq(24), 200));
    assert_eq!((sack(&mut r, &mut sb, 8, 24, 210, &[]), r.latest, r.ack_sample, r.head_transmission(Seq(8))), (8, Some((100, Seq(8))), Some(110), Some((Seq(24), 200))));
    assert_eq!((sack(&mut r, &mut sb, 24, 24, 220, &[]), r.ack_sample), (16, Some(20)));

    let (mut r, mut sb) = (Rack::with_capacity(24).unwrap(), Scoreboard::new());
    r.transmit(Seq(0), Seq(8), 100, false); r.discard_samples_before(1_000); r.transmit(Seq(8), Seq(16), 1_000, false);
    assert_eq!((sack(&mut r, &mut sb, 8, 8, 1_500, &[]), r.ack_sample, r.min_rtt(), r.latest), (8, None, None, None));
    assert_eq!((sack(&mut r, &mut sb, 16, 16, 1_500, &[]), r.ack_sample, r.min_rtt(), r.latest), (8, Some(500), Some(500), Some((1_000, Seq(16)))));
}

#[test]
fn retry_identity_overflow_reclamation_and_capacity_fallback() {
    for base in [Seq(100), Seq(u32::MAX - 9)] {
        let (end, mut r, mut sb) = (base.wrapping_add(24), Rack::with_capacity(26).unwrap(), Scoreboard::new());
        r.transmit(base, end, 10, false); r.commit_original_window(base, end, true);
        r.transmit(base, base.wrapping_add(8), 20, true); r.commit_retry_span(base, base.wrapping_add(8));
        r.transmit(base.wrapping_add(4), base.wrapping_add(6), 30, true); r.commit_retry_span(base.wrapping_add(4), base.wrapping_add(6));
        sack(&mut r, &mut sb, base.wrapping_add(2).0, end.0, 40, &[(base.wrapping_add(5).0, base.wrapping_add(10).0)]);
        for (o, ret, re) in [(2, 1, 4), (4, 2, 6), (6, 1, 8), (8, 0, 24)] {
            let sp = r.original_retry_span(base.wrapping_add(o), end).unwrap();
            assert_eq!((sp.original_start, sp.original_end, sp.originally_in_window, sp.successful_retries, sp.retry_end, original_packet(&r, base.wrapping_add(o))), (base, end, true, ret, base.wrapping_add(re), Some((base, end, 10, true))));
        }
        let suf = r.original_retry_span(base.wrapping_add(10), end).unwrap();
        sack(&mut r, &mut sb, base.wrapping_add(3).0, end.0, 50, &[]);
        assert!(r.original_retry_span(base, end).is_none() && r.original_retry_span(base.wrapping_add(10), end) == Some(suf));

        let mut r = Rack::with_capacity(3).unwrap();
        for i in 0..3 { r.transmit(base.wrapping_add(4 * i), base.wrapping_add(4 * i + 4), 100 + u64::from(i), false); }
        r.trim_cumulative(base.wrapping_add(2));
        assert!(r.valid() && (r.intervals.len(), r.intervals[0].start, original_packet(&r, base.wrapping_add(2)), r.latest, r.ack_sample) == (3, base.wrapping_add(2), Some((base, base.wrapping_add(4), 100, false)), None, None));
        r.trim_cumulative(base.wrapping_add(4)); r.transmit(base.wrapping_add(12), base.wrapping_add(13), 200, false);
        assert!(r.valid() && r.intervals.len() == 3 && r.head_transmission(base.wrapping_add(12)) == Some((base.wrapping_add(13), 200)));
    }
    let mut r = Rack::with_capacity(1).unwrap();
    r.transmit(Seq(100), Seq(108), 10, false); r.commit_original_window(Seq(100), Seq(108), true);
    r.commit_retry_span(Seq(100), Seq(104));
    assert!(!r.valid() && r.original_retry_span(Seq(104), Seq(108)).is_none() && r.head_transmission(Seq(100)).is_none());
    r.transmit(Seq(104), Seq(108), 20, true); assert_eq!(r.fallback, Some(Seq(108)));

    let (base, mut r) = (Seq(u32::MAX - 3), Rack::with_capacity(1).unwrap());
    r.transmit(base, base.wrapping_add(2), 100, false); r.transmit(base.wrapping_add(2), base.wrapping_add(4), 200, false);
    assert!(!r.valid()); r.trim_cumulative(base.wrapping_add(2)); assert!(!r.valid());
    r.transmit(base.wrapping_add(4), base.wrapping_add(5), 300, false); r.trim_cumulative(base.wrapping_add(4)); assert!(!r.valid());
    r.trim_cumulative(base.wrapping_add(5)); r.transmit(base.wrapping_add(5), base.wrapping_add(6), 400, false);
    assert!(r.valid() && r.head_transmission(base.wrapping_add(5)) == Some((base.wrapping_add(6), 400)) && r.latest.is_none());

    for split_ovf in [false, true] {
        let (mut r, mut sb) = (Rack::new().unwrap(), Scoreboard::new());
        for i in 0..CAPACITY as u32 { r.transmit(Seq(i * 1000), Seq((i + 1) * 1000), 0, false); }
        let mut high = CAPACITY as u32 * 1000;
        if split_ovf { r.transmit(Seq(1111), Seq(1555), 1, true); } else { r.transmit(Seq(high), Seq(high + 1000), 1, false); high += 1000; }
        assert!(!r.valid() && r.intervals.len() <= CAPACITY && r.lowest_lost(1000).is_none());
        r.transmit(Seq(high), Seq(high + 1000), 2, false);
        sack(&mut r, &mut sb, high, high + 1000, 101, &[]); assert!(!r.valid());
        sack(&mut r, &mut sb, high + 1000, high + 1000, 102, &[]); assert!(r.valid());
        r.transmit(Seq(high + 1000), Seq(high + 2000), 103, false); assert_eq!(r.counts().unacked, 1);
    }
    let (base, mut r, mut sb) = (u32::MAX - 1999, Rack::new().unwrap(), Scoreboard::new());
    for i in 0..3 { r.transmit(Seq(base.wrapping_add(i * 1000)), Seq(base.wrapping_add((i + 1) * 1000)), 0, false); }
    let (high, blk) = (base.wrapping_add(3000), [(base.wrapping_add(1111), base.wrapping_add(1555))]);
    assert_eq!((sack(&mut r, &mut sb, base, high, 100, &blk), r.counts().unacked, r.counts().sacked, sack(&mut r, &mut sb, base, high, 101, &blk)), (444, 3, 0, 0));
    assert_eq!((sack(&mut r, &mut sb, base.wrapping_add(1700), high, 102, &[]), r.counts().unacked, r.latest, sack(&mut r, &mut sb, high, high, 103, &[]), r.counts().unacked), (1256, 2, Some((0, Seq(base.wrapping_add(1000)))), 1300, 0));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//= reason=Checks partial SACK and tail probe credit, repeated SACK no credit, and RTO reneging reset.
//# Given the information provided in an ACK, each segment
//# cumulatively ACKed or SACKed is marked as delivered in the
//# scoreboard.
fn partial_sack_delivery_is_one_shot_across_tail_probe_and_resets_at_rto() {
    for base in [Seq(0), Seq(u32::MAX - 1999)] {
        let (seq, mut r, mut sb) = (|n: u32| base.wrapping_add(n), Rack::new().unwrap(), Scoreboard::new());
        r.sample(100_000, 0);
        for n in 0..4 { r.transmit(seq(n * 1000), seq((n + 1) * 1000), 100_000, false); }
        assert_eq!(sack(&mut r, &mut sb, base.0, seq(4000).0, 200_000, &[(seq(3500).0, seq(4000).0)]), 500);
        r.transmit(seq(3000), seq(4000), 300_000, true);
        assert_eq!(sack(&mut r, &mut sb, base.0, seq(4000).0, 400_000, &[(seq(3000).0, seq(4000).0)]), 500);
        assert_eq!(sack(&mut r, &mut sb, base.0, seq(4000).0, 400_001, &[(seq(3000).0, seq(4000).0)]), 0);
        r.rto(500_000, base, Some(100_000)); sb.clear();
        assert_eq!(sack(&mut r, &mut sb, base.0, seq(4000).0, 600_000, &[(seq(3000).0, seq(4000).0)]), 1000);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//= reason=Longer-path samples replace expired minima; bucket boundaries never discard in-window minima, idle time alone retains the guard, and equal/shorter samples update immediately.
//# The sender SHOULD
//# track a windowed min-filtered estimate of recent RTT measurements
//# that can adapt when migrating to significantly longer paths rather
//# than tracking a simple global minimum of all RTT measurements.
fn windowed_minimum_path_migration_and_boundaries() {
    for start in [0, MIN_RTT_BUCKET - 1, MIN_RTT_BUCKET] {
        let mut r = Rack::new().unwrap();
        r.sample(100, start); r.sample(400, start + MIN_RTT_WINDOW); assert_eq!(r.min_rtt, Some(100));
        r.sample(400, start + MIN_RTT_WINDOW + MIN_RTT_BUCKET); assert_eq!((r.min_rtt, r.reo_window(false, Some(400))), (Some(400), 100));
        r.sample(50, start + MIN_RTT_WINDOW + MIN_RTT_BUCKET); assert_eq!(r.min_rtt, Some(50));
    }
    let mut b = Rack::new().unwrap();
    b.sample(100, 0); b.sample(400, 4 * MIN_RTT_BUCKET - 1); assert_eq!(b.min_rtt, Some(100));
    b.sample(400, 4 * MIN_RTT_BUCKET); assert_eq!(b.min_rtt, Some(400));

    let (mut r, mut sb, sent) = (Rack::new().unwrap(), Scoreboard::new(), 10 * MIN_RTT_WINDOW);
    r.sample(100, 0); r.detect(sent, false, Some(400)); assert_eq!(r.min_rtt, Some(100));
    r.transmit(Seq(0), Seq(1000), sent, false);
    sack(&mut r, &mut sb, 1000, 1000, sent + 400, &[]); assert_eq!((r.min_rtt, r.ack_sample), (Some(400), Some(400)));
    r.transmit(Seq(1000), Seq(2000), sent + 500, false); r.transmit(Seq(1000), Seq(2000), sent + 600, true);
    let latest = r.latest;
    sack(&mut r, &mut sb, 2000, 2000, sent + 999, &[]); assert_eq!((r.latest, r.ack_sample, r.min_rtt), (latest, None, Some(400)));
    r.sample(800, u64::MAX - 1); assert_eq!(r.min_rtt, Some(800));
    r.sample(700, u64::MAX); assert_eq!(r.min_rtt, Some(700));
    r.sample(0, u64::MAX); assert_eq!((r.min_rtt, r.reo_window(false, Some(u64::MAX))), (Some(0), 0));

    for units in [1_000_000_u64, 1_000_000_000] {
        let tb = CallerTimebase { units_per_second: units, ..Default::default() };
        let (mut r, bt, mut rng, mut now) = (Rack::with_timebase(16, tb).unwrap(), tb.ticks_from_us(MIN_RTT_BUCKET), Rng::new(0x243f_6a88_85a3_08d3 ^ units), 0u64);
        for _ in 0..400 {
            let d = match rng.next_u64() % 8 {
                0 => 0, 1 => bt / 4, 2 => bt, 3 => bt * 2, 4 => bt * 4, 5 => bt * 9 + rng.next_u64() % 10_000,
                6 => { now = now.saturating_sub(bt * (1 + rng.next_u64() % 3)); 0 }
                _ => rng.next_u64() % (bt / 2 + 1),
            };
            now = now.saturating_add(d); r.sample(1 + rng.next_u64() % 50_000, now);
            let ep = tb.us_from_ticks(now) / MIN_RTT_BUCKET;
            assert_eq!(r.min_rtt(), r.min_rtt_buckets.iter().flatten().filter(|&&(t, _)| t <= ep && ep - t < 4).map(|&(_, v)| v).min());
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//= reason=Four hundred distinct DSACK rounds grow beyond 255 to SRTT, duplicate same-round ACKs do not grow, and widened arithmetic reaches even u64::MAX caps without overflow.
//# If RACK.dsack_round is None AND
//# any DSACK option is present on latest received ACK:
//# RACK.dsack_round = SND.NXT
//# RACK.reo_wnd_mult += 1
//# RACK.reo_wnd_persist = 16

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//= reason=Checks multiplication before division, absent/zero SRTT, and overflow-safe SRTT bounds for all representative u64 minima.
//# Return min(RACK.reo_wnd_mult * RACK.min_RTT / 4, SRTT)

//= https://www.rfc-editor.org/rfc/rfc8985#section-3.3.2
//= type=test
//= reason=Effective window never exceeds SRTT, including maximum representable inputs.
//# The RACK reordering window MUST be bounded, and this bound SHOULD
//# be SRTT.

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//# The RACK.reo_wnd
//# increases linearly for every round trip in which the sender receives
//# some DSACK option so that after N round trips in which a DSACK is
//# received, the RACK.reo_wnd becomes (N+1) * min_RTT / 4, with an
//# upper-bound of SRTT.
#[test]
fn dsack_more_than_255_rounds_and_full_width_window_cap() {
    let (mut r, mut sb) = (Rack::new().unwrap(), Scoreboard::new());
    r.sample(4, 0);
    for round in 1..=400 {
        let (ack, high) = (Seq(round * 1000), Seq(round * 1000).wrapping_add(1000));
        r.acknowledge(ack, high, &mut sb, 0, None, None, 1000, true);
        assert_eq!((r.multiplier, r.reo_window(false, Some(400))), (u128::from(round) + 1, u64::from(round + 1).min(400)));
        r.acknowledge(ack, high, &mut sb, 0, None, None, 1000, true);
        assert_eq!(r.multiplier, u128::from(round) + 1);
    }
    for min in [1, 2, 3, 4, u64::MAX] {
        (r.min_rtt, r.multiplier) = (Some(min), MAX_MULTIPLIER);
        assert_eq!((r.reo_window(false, Some(u64::MAX)), r.reo_window(true, Some(123)), r.reo_window(false, None), r.reo_window(false, Some(0))), (u64::MAX, 123, 0, 0));
    }
    (r.min_rtt, r.multiplier) = (Some(3), 2); assert_eq!(r.reo_window(false, Some(100)), 1);
    r.multiplier = MAX_MULTIPLIER; r.acknowledge(Seq(500_000), Seq(501_000), &mut sb, 0, None, None, 1000, true);
    assert_eq!(r.multiplier, MAX_MULTIPLIER);
    for _ in 0..16 { r.recovery_exit(false); }
    assert_eq!(r.multiplier, 1);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//= reason=Retransmitting suffix marks untouched prefix ambiguous; immediate full SACK cannot create RTT/latest evidence.
//# To avoid spurious inferences, ignore a segment as invalid if any of
//# its sequence range has been retransmitted before and if either of two
//# conditions is true:
//#
//# 1.  The Timestamp Echo Reply field (TSecr) of the ACK's timestamp
//# option [RFC7323], if available, indicates the ACK was not
//# acknowledging the last retransmission of the segment.
//#
//# 2.  The segment was last retransmitted less than RACK.min_rtt ago.
fn clipped_retransmit_makes_untouched_original_prefix_rtt_ambiguous() {
    for base in [Seq(0), Seq(u32::MAX - 499)] {
        let (end, mut r, mut sb) = (base.wrapping_add(1000), Rack::new().unwrap(), Scoreboard::new());
        r.sample(100_000, 0); r.transmit(base, end, 100_000, false); r.transmit(base.wrapping_add(12), end, 300_000, true);
        assert!(!r.intervals[0].retransmitted && r.intervals[0].original_retransmitted() && r.intervals[1].retransmitted);
        assert_eq!(sack(&mut r, &mut sb, base.0, end.0, 300_001, &[(base.0, end.0)]), 1000);
        assert_eq!((r.ack_sample, r.latest, r.min_rtt, r.detect(300_001, false, Some(100_000)), r.deadline), (None, None, Some(100_000), false, None));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
//= type=test
//= reason=Checks SACK split, partial cumulative ACK, MSS-clipped tail and sequence wrap.
//# If such an unsent segment is not available, then the sender SHOULD
//# retransmit the highest-sequence segment sent so far and set
//# TLP.is_retrans to true.
fn tail_segment_retains_original_sack_boundaries_partial_ack_and_wrap() {
    for base in [Seq(1), Seq(u32::MAX - 499)] {
        let seq = |n: u32| base.wrapping_add(n);
        let (mut r, mut sb, end) = (Rack::new().unwrap(), Scoreboard::new(), seq(2000));
        r.transmit(base, seq(1000), 0, false); r.transmit(seq(1000), end, 0, false);
        sack(&mut r, &mut sb, base.0, end.0, 10, &[(seq(1999).0, end.0)]);
        assert_eq!(r.tail_segment(1000), Some((seq(1000), end)));
        sack(&mut r, &mut sb, seq(1500).0, end.0, 20, &[]);
        assert_eq!((r.tail_segment(1000), r.tail_segment(300)), (Some((seq(1500), end)), Some((seq(1700), end))));
        r.abandon(end); assert_eq!(r.tail_segment(1000), None);

        for prefix in [0, 123] {
            let (mut r, mut sb) = (Rack::new().unwrap(), Scoreboard::new());
            r.sample(100, 0); r.transmit(base, seq(1000), 0, false); r.transmit(seq(1000), seq(2000), 0, false);
            r.rto(200, base, Some(100));
            let all = [(seq(999).0, seq(2000).0), (base.0, seq(prefix).0)];
            let blks = &all[..if prefix == 0 { 1 } else { 2 }];
            assert_eq!((sack(&mut r, &mut sb, base.0, seq(2000).0, 300, blks), r.pipe(), r.counts().sacked), (1001 + prefix, 0, 1));
            let advice = sb.ranges().to_vec();
            assert_eq!((r.lowest_lost(2000), r.lowest_lost(300)), (Some((seq(prefix), seq(1000))), Some((seq(prefix), seq(prefix + 300)))));
            let (s, e) = r.lowest_lost(1000).unwrap(); r.transmit(s, e, 400, true);
            assert_eq!((r.pipe(), r.lowest_lost(1000), sb.ranges()), (1000 - prefix, None, advice.as_slice()));
            assert_eq!((sack(&mut r, &mut sb, base.0, seq(2000).0, 500, blks), r.pipe()), (0, 999 - prefix));
            assert_eq!((sack(&mut r, &mut sb, seq(2000).0, seq(2000).0, 600, &[]), r.pipe(), r.lowest_lost(1000)), (999 - prefix, 0, None));
        }
        let (end, mut r, mut sb) = (seq(777), Rack::new().unwrap(), Scoreboard::new());
        r.transmit(base, end, 0, false); r.rto(200, base, None);
        sack(&mut r, &mut sb, base.0, end.0, 300, &[(seq(776).0, end.0)]);
        assert_eq!(r.lowest_lost(1000), Some((base, end)));
    }
}

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//= reason=Partial bytes cannot update minimum RTT; completing the transmission can.
//# Use the RTT measurements obtained via [RFC6298] or [RFC7323] to
//# update the estimated minimum RTT in RACK.min_RTT.

//= https://www.rfc-editor.org/rfc/rfc8985#section-5.1
//= type=test
//= reason=One-byte tail SACK does not advance RACK; completing the full original or retransmitted range does.
//# Denotes the time when the full sequence range of RACK.segment was
//# selectively or cumulatively acknowledged.

//= https://www.rfc-editor.org/rfc/rfc8985#section-5.1
//= type=test
//# RACK.segment
//# Among all the segments that have been either selectively or
//# cumulatively acknowledged, the term "RACK.segment" denotes the
//# segment that was sent most recently (including retransmissions).

//= https://www.rfc-editor.org/rfc/rfc8985#section-10
//= type=test
//# Additionally, RACK-TLP has a lower risk profile than the loss
//# recovery algorithm [RFC6675] because it is not vulnerable to ACK-
//# splitting attacks [SCWA99]: for an MSS-sized segment sent, the
//# receiver or the attacker might send MSS ACKs that selectively or
//# cumulatively acknowledge one additional byte per ACK.  This would not
//# fool RACK.  In such a scenario, RACK.xmit_ts would not advance
//# because all the sequence ranges within the segment were transmitted
//# at the same time and thus carry the same transmission timestamp.  In
//# other words, SACKing only one byte of a segment or SACKing the
//# segment in entirety have the same effect with RACK.
#[test]
fn partial_delivery_waits_for_complete_transmission_across_wrap() {
    for base in [0u32, u32::MAX - 1357] {
        let (seq, mut r, mut sb) = (|o| base.wrapping_add(o), Rack::new().unwrap(), Scoreboard::new());
        for i in 0..3 { r.transmit(Seq(seq(i * 1000)), Seq(seq((i + 1) * 1000)), 10, false); }
        assert_eq!((sack(&mut r, &mut sb, seq(0), seq(3000), 110, &[(seq(2999), seq(3000))]), r.latest, r.min_rtt, r.counts().sacked), (1, None, None, 0));
        r.detect(200, false, Some(100)); assert!(r.lowest_lost(1000).is_none());
        assert_eq!((sack(&mut r, &mut sb, seq(0), seq(3000), 210, &[(seq(2000), seq(3000))]), r.latest, r.min_rtt, r.counts().sacked), (999, Some((10, Seq(seq(3000)))), Some(200), 1));
        r.transmit(Seq(seq(500)), Seq(seq(1500)), 220, true);
        let latest = r.latest;
        sack(&mut r, &mut sb, seq(0), seq(3000), 420, &[(seq(1000), seq(1500))]); assert_eq!(r.latest, latest);
        sack(&mut r, &mut sb, seq(0), seq(3000), 421, &[(seq(500), seq(1500))]); assert_eq!((r.latest, r.counts().sacked), (Some((220, Seq(seq(1500)))), 1));
    }
}

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//= reason=Asserts maximum deadline and timeout marking, then lost retransmission detection.
//# For timely loss detection, it is RECOMMENDED that the
//# sender install a reordering timer.

//= https://www.rfc-editor.org/rfc/rfc8985#section-9.2
//= type=test
//= reason=Detects loss of a retransmission and makes it selectable again.
//# Therefore, the algorithm [RFC6675]
//# MUST NOT be used with RACK-TLP; instead, a modified recovery
//# algorithm that carefully addresses such a case is needed.

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//= reason=Retransmitted eligible packet advances reference used for lost-retransmission detection.
//# Among all the segments newly ACKed or SACKed by this ACK that pass
//# the checks above, update the RACK.rtt to be the RTT sample calculated
//# using this ACK.  Furthermore, record the most recent Segment.xmit_ts
//# in RACK.xmit_ts if it is ahead of RACK.xmit_ts.  If Segment.xmit_ts
//# equals RACK.xmit_ts (e.g., due to clock granularity limits), then
//# compare Segment.end_seq and RACK.end_seq to break the tie when
//# deciding whether to update the RACK.segment's associated state.

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//= reason=Checks maximum remaining timer, original loss, retransmit reset and one-shot lost retransmission detection.
//# RACK_detect_loss():
//# timeout = 0
//# RACK.reo_wnd = RACK_update_reo_wnd()
//# For each segment, Segment, not acknowledged yet:
//# If RACK_sent_after(RACK.xmit_ts, RACK.end_seq,
//# Segment.xmit_ts, Segment.end_seq):
//# remaining = Segment.xmit_ts + RACK.rtt +
//# RACK.reo_wnd - Now()
//# If remaining <= 0:
//# Segment.lost = TRUE
//# Segment.xmit_ts = INFINITE_TS
//# Else:
//# timeout = max(remaining, timeout)
//# Return timeout

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//# This timer expires at the
//# earliest moment when RACK would conclude that all the unacknowledged
//# segments within the reordering window were lost.
#[test]
fn maximum_timer_remaining_and_lost_retransmission() {
    // >=2 simultaneously non-expired unacknowledged segments with distinct xmit_ts
    // (both ascending and descending sequence order): timer MUST arm at max(remaining),
    // not min(remaining), so it expires at the earliest moment all segments in the
    // reordering window are concluded lost.
    {
        let (mut r, mut sb) = (Rack::new().unwrap(), Scoreboard::new());
        r.sample(100, 0);
        for (i, t) in [10u64, 15, 20].into_iter().enumerate() {
            r.transmit(Seq(i as u32 * 1000), Seq((i as u32 + 1) * 1000), t, false);
        }
        sack(&mut r, &mut sb, 0, 3000, 100, &[(2000, 3000)]);
        assert!(!r.detect(100, false, Some(100)));
        assert_eq!((r.counts().lost, r.deadline), (0, Some(115)));
        assert!(!r.detect(114, false, Some(100)));
        assert_eq!((r.counts().lost, r.deadline), (1, Some(115)));
        assert!(!r.detect(115, false, Some(100)));
        assert_eq!((r.counts().lost, r.deadline), (2, None));
    }
    {
        let (mut r, mut sb) = (Rack::new().unwrap(), Scoreboard::new());
        r.sample(100, 0);
        r.transmit(Seq(0), Seq(1000), 5, false);
        r.transmit(Seq(1000), Seq(2000), 10, false);
        r.transmit(Seq(0), Seq(1000), 15, true);
        r.transmit(Seq(2000), Seq(3000), 20, false);
        sack(&mut r, &mut sb, 0, 3000, 100, &[(2000, 3000)]);
        assert!(!r.detect(100, false, Some(100)));
        assert_eq!((r.counts().lost, r.deadline), (0, Some(115)));
        assert!(r.detect(115, false, Some(100)));
        assert_eq!((r.counts().lost, r.deadline), (2, None));
    }

    let (mut r, mut sb) = (Rack::new().unwrap(), Scoreboard::new());
    r.sample(100, 0);
    for (i, t) in [0, 10, 20].into_iter().enumerate() { r.transmit(Seq(i as u32 * 1000), Seq((i as u32 + 1) * 1000), t, false); }
    sack(&mut r, &mut sb, 0, 3000, 100, &[(2000, 3000)]);
    assert!(!r.detect(100, false, Some(100)) && r.deadline == Some(110));
    r.detect(110, false, Some(100)); assert_eq!(r.counts().lost, 2);
    r.transmit(Seq(0), Seq(1000), 125, true); r.transmit(Seq(1000), Seq(2000), 126, true);
    assert_eq!((r.counts().lost, r.counts().retransmitted), (2, 2));
    sack(&mut r, &mut sb, 0, 3000, 226, &[(1000, 3000)]);
    assert!(r.detect(226, true, Some(100)) && (r.lowest_lost(1000), r.counts().lost, r.counts().retransmitted) == (Some((Seq(0), Seq(1000))), 1, 0));
    r.transmit(Seq(0), Seq(1000), 227, true); assert_eq!((r.counts().lost, r.counts().retransmitted), (1, 1));

    for base in [0, u32::MAX - 1999] {
        let (seq, mut r, mut sb) = (|o| Seq(base).wrapping_add(o), Rack::new().unwrap(), Scoreboard::new());
        r.sample(100, 0);
        for i in 0..4 { r.transmit(seq(i * 1000), seq((i + 1) * 1000), 0, false); r.transmit(seq(i * 1000), seq((i + 1) * 1000), 100 + u64::from(i), true); }
        sack(&mut r, &mut sb, base, seq(4000).0, 201, &[(seq(1000).0, seq(2000).0)]);
        assert!(r.detect(201, true, Some(100)) && r.intervals.iter().all(|i| !i.loss_response_pending()) && r.split(seq(2500)));
        sack(&mut r, &mut sb, base, seq(4000).0, 203, &[(seq(1000).0, seq(2000).0), (seq(3000).0, seq(4000).0)]);
        assert!(!r.detect(203, true, Some(100)) && r.intervals.iter().filter(|i| i.start == seq(2000) || i.start == seq(2500)).all(|i| i.needs_retransmit && !i.loss_response_pending()));
        r.transmit(seq(0), seq(1000), 203, true);
        assert!(r.split(seq(500)) && r.intervals.iter().filter(|i| i.start == seq(0) || i.start == seq(500)).all(|i| i.loss_response_pending()));
        r.transmit(seq(2000), seq(3000), 203, true);
        sack(&mut r, &mut sb, base, seq(4000).0, 303, &[(seq(1000).0, seq(4000).0)]);
        assert!(r.detect(303, true, Some(100)) && !r.detect(303, true, Some(100)));
        r.transmit(seq(0), seq(500), 303, true);
        assert!(r.intervals[0].loss_response_pending() && !r.intervals[1].loss_response_pending());
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-6.3
//= type=test
//= reason=Asserts only first loss when another segment is recent and rejects early ACK of retransmission.
//# Upon RTO timer expiration, RACK marks the first outstanding segment
//# as lost (since it was sent an RTO ago); for all the other segments,
//# RACK only marks the segment as lost if the time elapsed since the
//# segment was transmitted is at least the sum of the recent RTT and the
//# reordering window.
fn rto_marks_first_and_age_eligible_only_and_karn_rejects_early_retx_ack() {
    let (mut r, mut sb) = (Rack::new().unwrap(), Scoreboard::new());
    r.sample(100, 0); r.transmit(Seq(0), Seq(1000), 0, false); r.transmit(Seq(1000), Seq(2000), 999, false);
    r.rto(1000, Seq(0), Some(100)); assert_eq!(r.counts().lost, 1);
    r.transmit(Seq(0), Seq(1000), 1000, true); sack(&mut r, &mut sb, 1000, 2000, 1001, &[]);
    assert_eq!((r.latest, r.ack_sample, r.counts().lost, r.lowest_lost(1000)), (None, None, 0, None));
}

//= https://www.rfc-editor.org/rfc/rfc8985#section-4
//= type=test
//= reason=Checks original/retransmission timestamp storage and retransmitted state, not physical clock granularity.
//# For each data segment sent, the sender MUST store its most recent
//# transmission time with a timestamp whose granularity is finer
//# than 1/4 of the minimum RTT of the connection.

//= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
//= type=test
//= reason=Checks timestamp/lost flag reset for the shared transmit procedure.
//# The sender MUST follow the RACK transmission procedures in the "Upon
//# Transmitting a Data Segment" section upon sending either a
//# retransmission or a new data loss probe.

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.1
//= type=test
//= reason=Asserts committed timestamps, retransmitted flag, pending-loss reset and pipe restoration.
//# Upon transmitting a new segment or retransmitting an old segment,
//# record the time in Segment.xmit_ts and set Segment.lost to FALSE.
//# Upon retransmitting a segment, set Segment.retransmitted to TRUE.

//= https://www.rfc-editor.org/rfc/rfc8985#section-5.2
//= type=test
//# Segment.lost
//# True if the most recent (re)transmission of the segment has been
//# marked as lost and needs to be retransmitted.  False otherwise.
//#
//# Segment.retransmitted
//# True if the segment has ever been retransmitted.  False otherwise.
//#
//# Segment.xmit_ts
//# The time of the last transmission of a data segment, including
//# retransmissions, if any, with a clock granularity specified in the
//# "Requirements" section.  A maximum value INFINITE_TS indicates an
//# invalid timestamp that represents that the segment is not
//# currently in flight.
//#
//# Segment.end_seq
//# The next sequence number after the last sequence number of the
//# data segment.

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.1
//= type=test
//# RACK_transmit_new_data(Segment):
//# Segment.xmit_ts = Now()
//# Segment.lost = FALSE
//#
//# RACK_retransmit_data(Segment):
//# Segment.retransmitted = TRUE
//# Segment.xmit_ts = Now()
//# Segment.lost = FALSE
#[test]
fn transmission_commit_updates_timestamp_and_clears_pending_loss() {
    let mut r = Rack::new().unwrap();
    r.transmit(Seq(0), Seq(1000), 10, false);
    assert_eq!((r.intervals[0].sent, r.intervals[0].retransmitted, r.intervals[0].needs_retransmit), (10, false, false));
    r.rto(20, Seq(0), None); assert!(r.intervals[0].needs_retransmit && r.pipe() == 0);
    r.transmit(Seq(0), Seq(1000), 30, true);
    assert_eq!((r.intervals[0].sent, r.intervals[0].retransmitted, r.intervals[0].needs_retransmit, r.pipe()), (30, true, false, 1000));
}

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//= reason=Separately rejects too-fast retransmission ACK and nonmatching old echo, accepts matching echo at min RTT without feeding ordinary estimator.
//# To avoid spurious inferences, ignore a segment as invalid if any of
//# its sequence range has been retransmitted before and if either of two
//# conditions is true:
//#
//# 1.  The Timestamp Echo Reply field (TSecr) of the ACK's timestamp
//# option [RFC7323], if available, indicates the ACK was not
//# acknowledging the last retransmission of the segment.
//#
//# 2.  The segment was last retransmitted less than RACK.min_rtt ago.

//= https://www.rfc-editor.org/rfc/rfc6298#section-3
//= type=test
//= reason=RACK retransmission feedback versus ordinary RTO sample.
//# TCP MUST use Karn's algorithm [KP87] for taking RTT samples.

//= https://www.rfc-editor.org/rfc/rfc6298#section-3
//= type=test
//= reason=RACK retransmission feedback versus ordinary RTO sample.
//# That is, RTT samples MUST NOT be made using segments that were retransmitted (and thus
//# for which it is ambiguous whether the reply was for the first instance of the packet
//# or a later instance).

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//# RACK_update():
//# For each Segment newly acknowledged, cumulatively or selectively,
//# in ascending order of Segment.xmit_ts:
//# rtt = Now() - Segment.xmit_ts
//# If Segment.retransmitted is TRUE:
//# If ACK.ts_option.echo_reply < Segment.xmit_ts:
//# Continue
//# If rtt < RACK.min_rtt:
//# Continue
//#
//# RACK.rtt = rtt
//# If RACK_sent_after(Segment.xmit_ts, Segment.end_seq
//# RACK.xmit_ts, RACK.end_seq):
//# RACK.xmit_ts = Segment.xmit_ts
//# RACK.end_seq = Segment.end_seq
#[test]
fn retransmitted_ack_requires_min_rtt_and_matching_timestamp() {
    for (now, echo, valid) in [(399_999, 300, false), (400_000, 100, false), (400_000, 300, true)] {
        let mut r = Rack::new().unwrap();
        r.sample(100_000, 0); r.transmit(Seq(0), Seq(1000), 100_000, false); r.transmit(Seq(0), Seq(1000), 300_000, true);
        assert_eq!(r.acknowledge(Seq(1000), Seq(1000), &mut Scoreboard::new(), now, Some(echo), Some(TimestampGranularity::Milliseconds), 1000, false), 1000);
        assert_eq!((r.latest, r.ack_sample, r.min_rtt), (valid.then_some((300_000, Seq(1000))), None, Some(100_000)));
    }
}

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//= reason=A SACKed tail loss probe needs only the minimum RTT, since its ACK echoes an older segment; any other resend, a part outside the probe, a probe back too soon and a cumulative ACK with an old echo stay ignored.
//# To avoid spurious inferences, ignore a segment as invalid if any of
//# its sequence range has been retransmitted before and if either of two
//# conditions is true:
//#
//# 1.  The Timestamp Echo Reply field (TSecr) of the ACK's timestamp
//# option [RFC7323], if available, indicates the ACK was not
//# acknowledging the last retransmission of the segment.
//#
//# 2.  The segment was last retransmitted less than RACK.min_rtt ago.
#[test]
fn a_sacked_tail_probe_counts_without_its_echo() {
    let probe = Some((Seq(2000), Seq(3000)));
    for (range, now, cumulative, valid) in [
        (probe, 400_000, false, true),
        (None, 400_000, false, false),
        (Some((Seq(2001), Seq(3000))), 400_000, false, false),
        (Some((Seq(2000), Seq(2999))), 400_000, false, false),
        (probe, 399_999, false, false),
        (probe, 400_000, true, false),
    ] {
        let mut r = Rack::new().unwrap();
        r.sample(100_000, 0);
        for i in 0..4 { r.transmit(Seq(i * 1000), Seq((i + 1) * 1000), 100_000, false); }
        r.transmit(Seq(2000), Seq(3000), 300_000, true);
        let mut sb = Scoreboard::new();
        let (ack, sacked) = if cumulative { (Seq(3000), (3000, 4000)) } else { (Seq(0), (2000, 3000)) };
        sb.update(ack, Seq(4000), &[Some(sacked), None, None, None]);
        r.acknowledge_within(ack, Seq(4000), &mut sb, now, Some(100), Some(TimestampGranularity::Milliseconds), 1000, false, SplitBound::NONE, range);
        assert_eq!(r.latest == Some((300_000, Seq(3000))), valid, "{range:?} at {now}, cumulative {cumulative}");
        if !cumulative { r.detect(now, true, Some(100_000)); assert_eq!(r.lowest_lost(1000).is_some(), valid); }
    }
}

//= https://www.rfc-editor.org/rfc/rfc8985#section-3.3.2
//= type=test
//= reason=Checks unknown RTT, fractional window, three-SACK threshold and recovery zeroing; observed original reordering disables zeroing.
//# The reordering window SHOULD be set to zero if no reordering has
//# been observed on the connection so far, and either (a) three
//# segments have been SACKed since the last recovery or (b) the
//# sender is already in fast or RTO recovery.

//= https://www.rfc-editor.org/rfc/rfc8985#section-3.3.2
//= type=test
//= reason=Checks initial fractional and unavailable RTT windows.
//# Otherwise, the
//# reordering window SHOULD start from a small fraction of the
//# round-trip time or zero if no round-trip time estimate is
//# available.

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//= reason=Checks original reordered delivery versus retransmitted lower segment and its effect on window zeroing.
//# If a never-retransmitted segment
//# that's below RACK.fack is (selectively or cumulatively) acknowledged,
//# it has been delivered out of order.  The sender sets
//# RACK.reordering_seen to TRUE if such a segment is identified.

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//= reason=Checks a positive settling window remains after original reordering.
//# Otherwise, if some reordering has been observed, then RACK does not
//# trigger fast recovery based on DupThresh.

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//= reason=Checks initial and unknown windows, three-SACK zeroing, original reordering and recovery zeroing.
//# If RACK.reordering_seen is FALSE:
//# If in Fast or RTO recovery:
//# Return 0
//# Else if RACK.segs_sacked >= DupThresh:
//# Return 0
//# Return min(RACK.reo_wnd_mult * RACK.min_RTT / 4, SRTT)

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//# RACK_detect_reordering():
//# For each Segment newly acknowledged, cumulatively or selectively,
//# in ascending order of Segment.end_seq:
//# If Segment.end_seq > RACK.fack:
//# RACK.fack = Segment.end_seq
//# Else if Segment.end_seq < RACK.fack AND
//# Segment.retransmitted is FALSE:
//# RACK.reordering_seen = TRUE

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//# If no reordering has been observed based on the previous step, then
//# one way the sender can enter fast recovery is when the number of
//# SACKed segments matches or exceeds DupThresh (similar to [RFC6675]).
//# Furthermore, when no reordering has been observed, the RACK.reo_wnd
//# is set to 0 both upon entering and during fast recovery or RTO
//# recovery.

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//# When the reordering window is not set to 0, it starts with a
//# conservative RACK.reo_wnd of RACK.min_RTT/4.
#[test]
fn original_reordering_and_zero_window_rules() {
    let mut u = Rack::new().unwrap();
    assert_eq!(u.reo_window(false, None), 0); u.sample(100, 0);
    assert_eq!((u.reo_window(false, Some(100)), u.reo_window(true, Some(100))), (25, 0));
    for retx in [false, true] {
        let (mut r, mut sb) = (Rack::new().unwrap(), Scoreboard::new());
        r.sample(100, 0); for i in 0..4 { r.transmit(Seq(i * 1000), Seq((i + 1) * 1000), 0, false); }
        sack(&mut r, &mut sb, 0, 4000, 100, &[(1000, 4000)]);
        assert_eq!((r.counts().sacked, r.reo_window(false, Some(100))), (3, 0));
        if retx { r.transmit(Seq(0), Seq(1000), 110, true); }
        sack(&mut r, &mut sb, 1000, 4000, 210, &[]);
        let exp = if retx { 0 } else { 25 };
        assert_eq!((r.reordering_seen, r.reo_window(false, Some(100)), r.reo_window(true, Some(100))), (!retx, exp, exp));
    }
}

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//= reason=Checks equal-timestamp tie ordering and wrap, preserving latest while later ACK of older transmission updates RTT.
//# Among all the segments newly ACKed or SACKed by this ACK that pass
//# the checks above, update the RACK.rtt to be the RTT sample calculated
//# using this ACK.  Furthermore, record the most recent Segment.xmit_ts
//# in RACK.xmit_ts if it is ahead of RACK.xmit_ts.  If Segment.xmit_ts
//# equals RACK.xmit_ts (e.g., due to clock granularity limits), then
//# compare Segment.end_seq and RACK.end_seq to break the tie when
//# deciding whether to update the RACK.segment's associated state.

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//= reason=Checks equal timestamp end-sequence ordering across wrap.
//# RACK_detect_loss():
//# timeout = 0
//# RACK.reo_wnd = RACK_update_reo_wnd()
//# For each segment, Segment, not acknowledged yet:
//# If RACK_sent_after(RACK.xmit_ts, RACK.end_seq,
//# Segment.xmit_ts, Segment.end_seq):
//# remaining = Segment.xmit_ts + RACK.rtt +
//# RACK.reo_wnd - Now()
//# If remaining <= 0:
//# Segment.lost = TRUE
//# Segment.xmit_ts = INFINITE_TS
//# Else:
//# timeout = max(remaining, timeout)
//# Return timeout

//= https://www.rfc-editor.org/rfc/rfc8985#section-3.3.1
//= type=test
//# Specifically, RACK-TLP introduces a new dynamic reordering window
//# parameter in time units, and the sender considers a data segment S
//# lost if both of these conditions are met:
//#
//# 1.  Another data segment sent later than S has been delivered.
//#
//# 2.  S has not been delivered after the estimated round-trip time plus
//# the reordering window.
//#
//# Note that condition (1) implies at least one round trip of time has
//# elapsed since S has been sent.

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//# RACK_sent_after(t1, seq1, t2, seq2):
//# If t1 > t2:
//# Return true
//# Else if t1 == t2 AND seq1 > seq2:
//# Return true
//# Else:
//# Return false

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//# More precisely, RACK marks a segment as lost if:
//#
//# RACK.xmit_ts >= Segment.xmit_ts
//# AND
//# RACK.xmit_ts - Segment.xmit_ts + (now - RACK.ack_ts) >= RACK.reo_wnd
//#
//# Solving this second condition for "now", the moment at which a
//# segment is marked as lost, yields:
//#
//# now >= Segment.xmit_ts + RACK.reo_wnd + (RACK.ack_ts - RACK.xmit_ts)
//#
//# Then (RACK.ack_ts - RACK.xmit_ts) is the round-trip time of the most
//# recently (re)transmitted segment that's been delivered.  When
//# segments are delivered in order, the most recently (re)transmitted
//# segment that's been delivered is also the most recently delivered;
//# hence, RACK.rtt == RACK.ack_ts - RACK.xmit_ts.  But if segments were
//# reordered, then the segment delivered most recently was sent before
//# the most recently (re)transmitted segment.  Hence, RACK.rtt >
//# (RACK.ack_ts - RACK.xmit_ts).
//#
//# Since RACK.RTT >= (RACK.ack_ts - RACK.xmit_ts), the previous equation
//# reduces to saying that the sender can declare a segment lost when:
//#
//# now >= Segment.xmit_ts + RACK.reo_wnd + RACK.rtt
//#
//# In turn, that is equivalent to stating that a RACK sender should
//# declare a segment lost when:
//#
//# Segment.xmit_ts + RACK.rtt + RACK.reo_wnd - now <= 0
#[test]
fn equal_timestamp_tie_breaks_in_serial_sequence_space() {
    for base in [0u32, u32::MAX - 499] {
        let (seq, mut r, mut sb) = (|n| Seq(base.wrapping_add(n)), Rack::new().unwrap(), Scoreboard::new());
        r.transmit(seq(0), seq(1000), 10, false); r.transmit(seq(1000), seq(2000), 10, false);
        sack(&mut r, &mut sb, base, seq(2000).0, 110, &[(seq(1000).0, seq(2000).0)]);
        assert_eq!(r.latest, Some((10, seq(2000))));
        r.detect(134, false, Some(100)); assert_eq!((r.lowest_lost(1000), r.deadline), (None, Some(135)));
        r.detect(135, false, Some(100)); assert_eq!(r.lowest_lost(1000), Some((seq(0), seq(1000))));
        sack(&mut r, &mut sb, seq(2000).0, seq(2000).0, 210, &[]);
        assert_eq!((r.latest, r.rtt), (Some((10, seq(2000))), 200));
    }
}

//= https://www.rfc-editor.org/rfc/rfc8985#section-3.3.2
//= type=test
//= reason=Checks repeated DSACK in a round, advancement into a new round, SRTT cap and sixteen exits.
//# The RACK reordering window SHOULD adaptively increase (using the
//# algorithm in "Step 4: Update RACK reordering window" below) if
//# the sender receives a Duplicate Selective Acknowledgment (DSACK)
//# option [RFC2883].

//= https://www.rfc-editor.org/rfc/rfc8985#section-3.3.2
//= type=test
//= reason=Exercises multiplier growth past the SRTT bound.
//# The RACK reordering window MUST be bounded, and this bound SHOULD
//# be SRTT.

//= https://www.rfc-editor.org/rfc/rfc8985#section-4
//= type=test
//= reason=Checks round-bounded growth, cap and persistence.
//# RACK DSACK-based reordering window adaptation is RECOMMENDED but
//# is not required.

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//= reason=Covers repeated same-round DSACK, boundary advancement and SRTT cap.
//# If RACK.dsack_round is not None AND
//# SND.UNA >= RACK.dsack_round:
//# RACK.dsack_round = None
//# /* Grow the reordering window per round that sees DSACK.
//# Reset the window after 16 DSACK-free recoveries */
//# If RACK.dsack_round is None AND
//# any DSACK option is present on latest received ACK:
//# RACK.dsack_round = SND.NXT
//# RACK.reo_wnd_mult += 1
//# RACK.reo_wnd_persist = 16

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//= reason=Checks helper persistence through 15 exits and reset at 16; does not cover RTO integration.
//# Else if exiting Fast or RTO recovery:
//# RACK.reo_wnd_persist -= 1
//# If RACK.reo_wnd_persist <= 0:
//# RACK.reo_wnd_mult = 1

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//= reason=Checks DSACK growth, SRTT cap and persistence reset.
//# If RACK.reordering_seen is FALSE:
//# If in Fast or RTO recovery:
//# Return 0
//# Else if RACK.segs_sacked >= DupThresh:
//# Return 0
//# Return min(RACK.reo_wnd_mult * RACK.min_RTT / 4, SRTT)

//= https://www.rfc-editor.org/rfc/rfc8985#section-5.3
//= type=test
//# RACK.xmit_ts
//# The latest transmission timestamp of RACK.segment.
//#
//# RACK.end_seq
//# The Segment.end_seq of RACK.segment.
//#
//# RACK.segs_sacked
//# Returns the total number of segments selectively acknowledged in
//# the SACK scoreboard.
//#
//# RACK.fack
//# The highest selectively or cumulatively acknowledged sequence
//# (i.e., forward acknowledgment).
//#
//# RACK.min_RTT
//# The estimated minimum round-trip time (RTT) of the connection.
//#
//# RACK.rtt
//# The RTT of the most recently delivered segment on the connection
//# (either cumulatively acknowledged or selectively acknowledged)
//# that was not marked as invalid as a possible spurious
//# retransmission.
//#
//# RACK.reordering_seen
//# Indicates whether the sender has detected data segment reordering
//# event(s).
//#
//# RACK.reo_wnd
//# A reordering window computed in the unit of time used for
//# recording segment transmission times.  It is used to defer the
//# moment at which RACK marks a segment as lost.
//#
//# RACK.dsack_round
//# Indicates if a DSACK option has been received in the latest round
//# trip.
//#
//# RACK.reo_wnd_mult
//# The multiplier applied to adjust RACK.reo_wnd.
//#
//# RACK.reo_wnd_persist
//# The number of loss recoveries before resetting RACK.reo_wnd.

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//= type=test
//# To track the linear scaling factor for the adaptive reordering
//# window, RACK uses the variable RACK.reo_wnd_mult, which is
//# initialized to 1 and adapts with the observed reordering.
#[test]
fn dsack_new_round_cap_and_sixteen_recovery_decay() {
    let (mut r, mut sb) = (Rack::new().unwrap(), Scoreboard::new());
    r.sample(100, 0); r.transmit(Seq(1000), Seq(2000), 0, false);
    assert_eq!((sack(&mut r, &mut sb, 1000, 2000, 100, &[(0, 1000)]), r.multiplier, r.reo_window(false, Some(100))), (0, 2, 50));
    sack(&mut r, &mut sb, 1000, 2000, 101, &[(0, 1000)]);
    assert_eq!((r.multiplier, r.reo_window(false, Some(100))), (2, 50));
    for high in [3000, 4000, 5000] {
        let ack = high - 1000; r.transmit(Seq(ack), Seq(high), 102, false);
        sack(&mut r, &mut sb, ack, high, 202, &[(ack - 1000, ack)]);
    }
    assert_eq!((r.multiplier, r.reo_window(false, Some(100))), (5, 100));
    for _ in 0..15 { r.recovery_exit(false); assert_eq!(r.multiplier, 5); }
    r.recovery_exit(false); assert_eq!((r.multiplier, r.reo_window(false, Some(100))), (1, 25));
}

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.3
//= type=test
//= reason=Checks nonzero reordering window before/at age deadline and the first-outstanding exception.
//# Upon RTO timer expiration, RACK marks the first outstanding segment
//# as lost (since it was sent an RTO ago); for all the other segments,
//# RACK only marks the segment as lost if the time elapsed since the
//# segment was transmitted is at least the sum of the recent RTT and the
//# reordering window.

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.3
//= type=test
//# RACK_mark_losses_on_RTO():
//# For each segment, Segment, not acknowledged yet:
//# If SEG.SEQ == SND.UNA OR
//# Segment.xmit_ts + RACK.rtt + RACK.reo_wnd - Now() <= 0:
//# Segment.lost = TRUE
#[test]
fn rto_nonzero_window_age_boundary_and_first_exception() {
    for now in [124, 125] {
        let mut r = Rack::new().unwrap();
        r.sample(100, 0); r.reordering_seen = true;
        r.transmit(Seq(0), Seq(1000), 124, false); r.transmit(Seq(1000), Seq(2000), 0, false); r.transmit(Seq(2000), Seq(3000), 100, false);
        assert_eq!(r.reo_window(true, Some(100)), 25);
        r.rto(now, Seq(0), Some(100));
        assert_eq!((r.intervals[0].needs_retransmit, r.intervals[1].needs_retransmit, r.intervals[2].needs_retransmit, r.deadline), (true, now == 125, false, None));
    }
}

#[test]
fn split_refusals_at_capacity_leave_the_entry_whole_until_covered() {
    let (mut r, mut sb) = (Rack::with_capacity(8).unwrap(), Scoreboard::with_capacity(8).unwrap());
    segments(&mut r, 6);
    sack_within(&mut r, &mut sb, 0, 6000, &[(2500, 4000)], SplitBound::NONE);
    assert!(r.valid() && (r.split_refusals, r.intervals.len(), r.intervals[2].sacked, r.intervals[3].sacked, r.pipe()) == (1, 6, false, true, 5000));
    sack_within(&mut r, &mut sb, 0, 6000, &[(2000, 4000)], SplitBound::NONE);
    assert_eq!((r.split_refusals, r.intervals[2].sacked, r.pipe()), (1, true, 4000));
}

#[test]
fn split_refusals_past_the_bound_spare_the_first_and_last_entries() {
    let (mut r, mut sb) = pair64();
    segments(&mut r, 6);
    let bound = SplitBound { queued: 1 << 20, limit: 0 };
    assert!(bound.refuses(r.len()));
    sack_within(&mut r, &mut sb, 0, 6000, &[(500, 1000), (2500, 3000), (5000, 5500)], bound);
    let sacked: Vec<_> = r.intervals.iter().filter(|i| i.sacked).map(|i| (i.start.0, i.end.0)).collect();
    assert!(r.valid() && (r.split_refusals, r.intervals.len()) == (1, 8) && sacked == [(500, 1000), (5000, 5500)]);
    let below = SplitBound { queued: 0, limit: 1 << 20 };
    sack_within(&mut r, &mut sb, 0, 6000, &[(2500, 3000)], below);
    assert!(!r.intervals.iter().any(|i| i.sacked && i.start == Seq(2500)));
    sack_within(&mut r, &mut sb, 0, 6000, &[(3500, 4000)], below);
    assert!(r.split_refusals == 1 && r.intervals.iter().any(|i| i.sacked && i.start == Seq(3500)));
    for limit in [0, 1, 65536, 4 << 20] {
        let (b, e) = (SplitBound { queued: 0, limit }, SplitBound::entries(limit));
        assert!(b.refuses(e) && !b.refuses(e - 1));
    }
}

#[test]
fn locate_single_interval_fast_path_and_in_order_ack_boundaries() {
    let ref_loc = |r: &Rack, seq: Seq| -> usize {
        let Some(base) = r.intervals.first().map(|i| i.start) else { return 0; };
        let t = seq.distance_from(base);
        if t >= 1 << 31 { return 0; }
        let (mut lo, mut hi) = (0, r.intervals.len());
        while lo < hi { let m = (lo + hi) / 2; if r.intervals[m].end.distance_from(base) <= t { lo = m + 1; } else { hi = m; } }
        lo
    };
    let mut r = Rack::with_capacity(16).unwrap();
    for p in [Seq(0), Seq(1), Seq(u32::MAX)] { assert_eq!(r.locate(p), 0); }
    let (base, spans) = (Seq(u32::MAX - 250), [(0_u32, 100_u32), (100, 200), (200, 350), (400, 520)]);
    for count in [1, 2, 4] {
        r = Rack::with_capacity(16).unwrap();
        for (i, &(s, e)) in spans[..count].iter().enumerate() { r.transmit(base.wrapping_add(s), base.wrapping_add(e), 10 + i as u64, false); }
        let mut probes = vec![Seq(base.0.wrapping_sub(100)), Seq(base.0.wrapping_sub(1)), base.wrapping_add(spans[count - 1].1 + 1), base.wrapping_add(spans[count - 1].1 + 500)];
        for &(s, e) in &spans[..count] { for v in [s.saturating_sub(1), s, (s + e) / 2, e - 1, e] { probes.push(base.wrapping_add(v)); } }
        for seq in probes { assert_eq!(r.locate(seq), ref_loc(&r, seq)); }
    }

    let (mut r, mut sb) = (Rack::with_capacity(16).unwrap(), Scoreboard::new());
    assert_eq!(r.acknowledge(Seq(100), Seq(100), &mut sb, 5, None, None, 1000, false), 0);
    r.transmit(Seq(100), Seq(600), 10, false); let sel = r.departure_selection().unwrap();
    assert!(r.validate_departure(sel, Seq(100), Seq(600), 10) && r.validate_departure(sel, Seq(200), Seq(500), 12));
    assert!(!r.validate_departure(sel, Seq(99), Seq(600), 10) && !r.validate_departure(sel, Seq(100), Seq(601), 10) && !r.validate_departure(sel, Seq(100), Seq(600), 9));
    assert!(r.commit_departure(sel, Seq(100), Seq(600), 11) && !r.validate_departure(sel, Seq(100), Seq(600), 11));
    commit(&mut r, Seq(600), Seq(1600), 20, false);
    assert_eq!(r.diagnostic_packet_counts().unacked, 2);
    r.mark_head_lost();
    commit(&mut r, Seq(100), Seq(600), 30, true);
    assert_eq!(r.diagnostic_packet_counts().retransmitted, 1);
    r.transmit(Seq(100), Seq(1600), 40, true);
    let rb = r.departure_selection().unwrap();
    assert!(r.commit_departure(rb, Seq(100), Seq(600), 41) && r.commit_departure(rb, Seq(600), Seq(1600), 42));
    assert_eq!((r.diagnostic_packet_counts().unacked, r.diagnostic_packet_counts().retransmitted), (2, 2));

    let (mut r, mut sb) = (Rack::with_capacity(16).unwrap(), Scoreboard::new());
    let (start, end, fack) = (Seq(u32::MAX - 49), Seq(u32::MAX - 49).wrapping_add(100), Seq(u32::MAX - 49).wrapping_add(200));
    assert!(r.record_submitted_original(start, end, 10, true));
    (r.fack, r.dsack_round) = (Some(fack), Some(end));
    assert!(r.in_order_ack(start, start.wrapping_add(99), start.wrapping_add(99), true, false).is_none());
    let adm = r.in_order_ack(start, end, end, true, false).unwrap(); sb.acknowledge_empty(end);
    assert_eq!(r.acknowledge_in_order(adm, end, end, &mut sb, 30, None, None, 100, false), 100);
    assert!(r.empty_valid() && (r.fack, r.reordering_events, r.latest, r.ack_sample, r.dsack_round) == (Some(fack), 1, Some((10, end)), Some(20), None));

    for base in [Seq(1000), Seq(u32::MAX - 250)] {
        let (p0, p1, p2) = ((base, base.wrapping_add(100)), (base.wrapping_add(100), base.wrapping_add(200)), (base.wrapping_add(200), base.wrapping_add(300)));
        let mut r = Rack::with_capacity(16).unwrap();
        assert!(r.record_submitted_original(p0.0, p0.1, 10, true) && r.record_submitted_original(p1.0, p1.1, 20, true) && r.record_submitted_original(p2.0, p2.1, 20, true));
        let pref = |r: &Rack, ack, adv, data| r.in_order_ack(p0.0, ack, p2.1, adv, data).map(|a| a.count());
        for (latest, exp) in [(None, Some(1)), (Some((19, p2.1.wrapping_add(500))), Some(1)), (Some((21, p0.1)), None), (Some((20, p0.1)), Some(1)), (Some((20, p1.1)), Some(1)), (Some((20, p2.1)), None)] {
            r.latest = latest; assert_eq!(pref(&r, p1.0, true, false), exp);
        }
        r.latest = Some((20, p1.1));
        let (mut probe, mut sb) = (r.grown(r.capacity).unwrap(), Scoreboard::new()); sb.acknowledge_empty(p1.0);
        probe.acknowledge_in_order(InOrderAck::Prefix(1), p1.0, p2.1, &mut sb, 30, None, None, 100, false);
        assert!(!probe.detect(1_000_000, false, Some(10)) && probe.deadline.is_none());
        r.latest = Some((10, p0.1)); assert_eq!((pref(&r, p0.0, false, false), pref(&r, p0.0, false, true)), (None, Some(0)));
        r.latest = Some((10, p1.1)); assert_eq!(pref(&r, p0.0, false, true), None);
        r.latest = None; assert_eq!(pref(&r, p1.0.wrapping_add(1), true, false), None);
    }
}

#[test]
fn super_segment_gso_commit_partial_ack_sack_retransmit_and_full_capacity_loss() {
    let (mss, base) = (1000u32, Seq(u32::MAX - 4096));
    let mut r = Rack::with_capacity(32).unwrap();
    assert_eq!((r.fresh_room(), r.fresh_group_segments(mss, 64), r.fresh_group_segments(mss, 10), r.fresh_group_segments(u32::from(u16::MAX) + 1, 64)), (32 - SPARE, 32 - SPARE, 10, 32 - SPARE));
    let g1 = base.wrapping_add(8 * mss + 400);
    assert!(r.record_submitted_group(base, g1, mss, 100, true));
    assert_eq!((r.physical_len(), r.len(), r.pipe(), r.packet_counts().unacked, r.diagnostic_packet_counts().unacked, r.head_transmission(base), r.tail_segment(mss)), (1, 9, 8400, 9, 9, Some((base.wrapping_add(mss), 100)), Some((base.wrapping_add(8 * mss), g1))));
    let g2 = g1.wrapping_add(6 * mss);
    assert!(r.record_submitted_group(g1, g2, mss, 110, false));
    assert_eq!((r.physical_len(), r.len(), r.intervals.originals, r.pipe(), r.packet_counts().unacked, r.diagnostic_packet_counts().unacked), (2, 15, 2, 14_400, 15, 15));
    let (g3m, g3e) = (g2.wrapping_add(4 * mss), g2.wrapping_add(10 * mss));
    r.transmit(g2, g3e, 120, false); let sel = r.departure_selection().unwrap();
    assert!(r.validate_departure_group(sel, g2, mss, 4 * mss as usize, 125));
    r.commit_validated_group(sel, g2, mss, 4 * mss as usize, 125);
    assert_eq!((r.physical_len(), r.len(), r.intervals.originals), (4, 20, 3));
    assert!(r.validate_departure_group(sel, g3m, mss, 6 * mss as usize, 126));
    r.commit_validated_group(sel, g3m, mss, 6 * mss as usize, 126);
    assert_eq!((r.physical_len(), r.len(), r.intervals.originals, r.packet_counts().unacked, r.pipe()), (4, 25, 4, 25, 24_400));
    let mut full = Rack::with_capacity(4 + SPARE).unwrap();
    assert!(full.record_submitted_group(Seq(0), Seq(4000), 1000, 10, true) && (full.physical_len(), full.len(), full.fresh_room(), full.fresh_group_segments(1000, 16)) == (1, 4, 0, 0));

    let (base, mut r, mut sb) = (Seq(10_000), Rack::with_capacity(16).unwrap(), Scoreboard::new());
    let g1 = base.wrapping_add(8 * mss); assert!(r.record_submitted_group(base, g1, mss, 100, true));
    let (sel_before, a1) = (r.departure_selection().unwrap(), base.wrapping_add(3 * mss));
    let f1 = r.in_order_ack(base, a1, g1, true, false).unwrap();
    assert_eq!(r.acknowledge_in_order(f1, a1, g1, &mut sb, 200, None, None, mss, false), 3 * mss);
    assert_eq!((r.physical_len(), r.len(), r.intervals.originals, r.delivered_segments, r.pipe(), r.departure_selection()), (1, 5, 1, 3, 5 * mss, Some(sel_before)));
    let (g2, a2) = (g1.wrapping_add(6 * mss), g1.wrapping_add(2 * mss));
    assert!(r.record_submitted_group(g1, g2, mss, 210, true));
    let f2 = r.in_order_ack(a1, a2, g2, true, false).unwrap();
    assert_eq!(r.acknowledge_in_order(f2, a2, g2, &mut sb, 300, None, None, mss, false), 7 * mss);
    assert_eq!((r.physical_len(), r.len(), r.intervals.originals, r.delivered_segments, r.pipe()), (1, 4, 1, 10, 4 * mss));
    let a3 = a2.wrapping_add(450); assert!(r.in_order_ack(a2, a3, g2, true, false).is_none());
    assert_eq!((r.acknowledge(a3, g2, &mut sb, 350, None, None, mss, false), r.physical_len(), r.len(), r.delivered_segments, r.pipe()), (450, 2, 4, 10, 4 * mss - 450));
    assert_eq!((r.acknowledge(a2.wrapping_add(2 * mss), g2, &mut sb, 360, None, None, mss, false), r.physical_len(), r.len(), r.delivered_segments, r.pipe()), (2 * mss - 450, 1, 2, 12, 2 * mss));

    let (base, end, mut r, mut sb) = (Seq(50_000), Seq(50_000).wrapping_add(8 * mss), Rack::with_capacity(16).unwrap(), Scoreboard::new());
    assert!(r.record_submitted_group(base, end, mss, 100, true));
    let (s1, s2) = (base.wrapping_add(2 * mss), base.wrapping_add(5 * mss));
    assert_eq!((sack(&mut r, &mut sb, base.0, end.0, 200, &[(s1.0, s2.0)]), r.physical_len(), r.len(), r.delivered_segments, r.packet_counts().sacked, r.pipe(), r.reordering_seen), (3 * mss, 3, 8, 3, 3, 5 * mss, false));
    assert!(r.mark_scoreboard_losses(&sb, 3) && (r.packet_counts().lost, r.tally.lost, r.lowest_lost(mss)) == (2, 2, Some((base, base.wrapping_add(mss)))));
    assert_eq!(sack(&mut r, &mut sb, base.wrapping_add(mss).0, end.0, 210, &[(s1.0, s2.0)]), mss); assert!(r.reordering_seen);

    let (mut r2, mut sb2) = (Rack::with_capacity(16).unwrap(), Scoreboard::new());
    assert!(r2.record_submitted_group(base, end, mss, 100, true));
    assert_eq!((sack(&mut r2, &mut sb2, base.0, end.0, 200, &[(base.wrapping_add(3 * mss + 400).0, base.wrapping_add(4 * mss).0)]), r2.physical_len(), r2.len(), r2.packet_counts().unacked, r2.packet_counts().sacked, r2.pipe()), (600, 4, 9, 8, 0, 8 * mss - 600));

    let (mut tight, mut sb3) = (Rack::with_capacity(20).unwrap(), Scoreboard::new());
    let (ms, ts, te) = (base.wrapping_add(4 * mss), base.wrapping_add(8 * mss), base.wrapping_add(12 * mss));
    assert!(tight.record_submitted_group(base, ms, mss, 100, true) && tight.record_submitted_group(ms, ts, mss, 105, true) && tight.record_submitted_group(ts, te, mss, 110, true));
    let bound = SplitBound { queued: 1 << 20, limit: 0 }; assert!(bound.refuses(tight.len()));
    sack_within(&mut tight, &mut sb3, base.0, te.0, &[(ms.wrapping_add(mss + 300).0, ms.wrapping_add(mss + 800).0)], bound);
    assert!(tight.physical_len() == 3 && tight.split_refusals > 0);
    let rb = tight.split_refusals;
    sack_within(&mut tight, &mut sb3, base.0, te.0, &[(ms.wrapping_add(mss).0, ms.wrapping_add(3 * mss).0)], bound);
    assert_eq!((tight.split_refusals, tight.packet_counts().sacked), (rb, 2));

    let (base, end, mut r) = (Seq(80_000), Seq(80_000).wrapping_add(6 * mss), Rack::with_capacity(16).unwrap());
    assert!(r.record_submitted_group(base, end, mss, 100, true));
    r.rto(200, base, Some(100));
    assert_eq!((r.physical_len(), r.len(), r.tally.lost, r.pipe(), r.lowest_lost(mss)), (1, 6, 6, 0, Some((base, base.wrapping_add(mss)))));
    let (s0e, undo) = (base.wrapping_add(mss), r.retry_undo(base, base.wrapping_add(mss)).unwrap());
    r.transmit(base, s0e, 200, true); let sel = r.departure_selection().unwrap();
    assert_eq!((r.physical_len(), r.len(), r.tally.lost, r.packet_counts().retransmitted, original_packet(&r, base), original_packet(&r, s0e)), (2, 6, 5, 1, Some((base, s0e, 100, true)), Some((s0e, s0e.wrapping_add(mss), 100, false))));
    assert!(r.cancel_retry(sel, undo) && (r.tally.lost, r.packet_counts().retransmitted, original_packet(&r, base)) == (6, 0, Some((base, s0e, 100, false))));
    commit(&mut r, base.wrapping_add(2 * mss), base.wrapping_add(3 * mss), 255, true);
    assert_eq!((r.physical_len(), r.tally.lost, r.packet_counts().retransmitted, r.pipe()), (4, 5, 1, mss));
    let (s3, s5) = (base.wrapping_add(3 * mss), base.wrapping_add(5 * mss));
    commit(&mut r, s3, s5, 305, true);
    assert_eq!((r.tally.lost, r.packet_counts().retransmitted, r.pipe(), original_packet(&r, s3), original_packet(&r, s3.wrapping_add(mss))), (3, 3, 3 * mss, Some((s3, s3.wrapping_add(mss), 100, true)), Some((s3.wrapping_add(mss), s5, 100, true))));

    // Full-capacity (len == cap == 8) per-MSS loss granularity + over-capacity GSO decline.
    let (base, end) = (Seq(100_000), Seq(100_000).wrapping_add(8 * mss));
    let mut r = Rack::with_capacity(8).unwrap(); assert!(r.record_submitted_group(base, end, mss, 100, true) && r.len() == r.capacity());
    r.mark_head_lost(); assert_eq!((r.physical_len(), r.len(), r.packet_counts().lost, r.pipe(), r.lowest_lost(mss)), (2, 8, 1, 7 * mss, Some((base, base.wrapping_add(mss)))));
    let (mut r, mut sb) = (Rack::with_capacity(8).unwrap(), Scoreboard::new()); assert!(r.record_submitted_group(base, end, mss, 100, true));
    assert_eq!(sack(&mut r, &mut sb, base.0, end.0, 600, &[(base.wrapping_add(7 * mss).0, end.0)]), mss);
    r.rto(400, base, Some(500)); assert_eq!((r.packet_counts().lost, r.pipe(), r.lowest_lost(mss)), (1, 7 * mss, Some((base, base.wrapping_add(mss)))));
    let (mut rd, mut sbd) = (Rack::with_capacity(8).unwrap(), Scoreboard::new()); assert!(rd.record_submitted_group(base, end, mss, 100, true));
    assert_eq!(sack(&mut rd, &mut sbd, base.0, end.0, 150, &[(base.wrapping_add(4 * mss).0, base.wrapping_add(7 * mss).0)]), 3 * mss);
    assert!(!rd.detect(150, false, Some(50)) && (rd.packet_counts().lost, rd.pipe()) == (4, mss));
    let mut rmid = Rack::with_capacity(8).unwrap(); assert!(rmid.record_submitted_group(base, end, mss, 100, true));
    (rmid.latest, rmid.rtt) = (Some((100, base.wrapping_add(3 * mss))), 50);
    assert!(!rmid.detect(200, true, Some(50)) && (rmid.physical_len(), rmid.packet_counts().lost, rmid.pipe()) == (2, 2, 6 * mss));
    let (mut rsb, mut sbm) = (Rack::with_capacity(8).unwrap(), Scoreboard::new()); assert!(rsb.record_submitted_group(base, end, mss, 100, true));
    sbm.update(base, end, &[Some((base.wrapping_add(2 * mss).0, base.wrapping_add(3 * mss).0)), Some((base.wrapping_add(4 * mss).0, base.wrapping_add(5 * mss).0)), Some((base.wrapping_add(6 * mss).0, base.wrapping_add(7 * mss).0)), None]);
    assert!(rsb.mark_scoreboard_losses(&sbm, mss) && (rsb.physical_len(), rsb.packet_counts().lost, rsb.pipe()) == (2, 3, 5 * mss));
    let mut ro = Rack::with_capacity(6).unwrap(); ro.transmit(base, end, 100, false); let sel = ro.departure_selection().unwrap();
    assert!(!ro.validate_departure_group(sel, base, mss, 8 * mss as usize, 100) && ro.commit_departure(sel, base, base.wrapping_add(mss), 100) && ro.packet_counts().unacked == 2);
    let mut ro2 = Rack::with_capacity(6).unwrap(); ro2.record_submitted_group(base, end, mss, 100, true); assert!(!ro2.valid());
}

#[test]
fn statistics_delivery_resegmentation_fin_syn_flags_and_reordering() {
    for base in [Seq(0), Seq(u32::MAX - 15)] {
        let seq = |n| base.wrapping_add(n);
        let (mut r, mut sb) = pair64();
        r.transmit(base, seq(30), 0, false); let tok = r.departure_selection().unwrap();
        for (s, e) in [(0, 7), (7, 19), (19, 30)] { assert!(r.commit_departure(tok, seq(s), seq(e), 10)); }
        assert_eq!((r.counts().unacked, r.delivered_segments), (1, 0));
        for (ack, blks, exp) in [(3, vec![], 0), (7, vec![(25, 30)], 1), (7, vec![(19, 25)], 2), (7, vec![(19, 30)], 2), (8, vec![], 2), (30, vec![], 3), (30, vec![(19, 30)], 3)] {
            let w: Vec<_> = blks.into_iter().map(|(l, u)| (seq(l).0, seq(u).0)).collect();
            sack(&mut r, &mut sb, seq(ack).0, seq(30).0, 100, &w);
            assert!(r.delivered_segments == exp && r.delivered_segments_valid);
        }

        let (mut r, mut sb) = pair64();
        commit(&mut r, base, seq(20), 0, false); sack(&mut r, &mut sb, seq(9).0, seq(20).0, 100, &[]);
        assert_eq!(r.delivered_segments, 0);
        commit(&mut r, seq(9), seq(20), 1000, true); sack(&mut r, &mut sb, seq(20).0, seq(20).0, 2000, &[]);
        assert!(r.delivered_segments == 1 && r.delivered_segments_valid);

        let (mut r, mut sb) = pair64();
        commit(&mut r, base, seq(12), 0, false); commit(&mut r, base, seq(8), 10, true); commit(&mut r, seq(4), seq(12), 20, true);
        sack(&mut r, &mut sb, base.0, seq(12).0, 30, &[(seq(4).0, seq(10).0)]); assert_eq!(r.delivered_segments, 0);
        sack(&mut r, &mut sb, base.0, seq(12).0, 40, &[(seq(4).0, seq(12).0)]); assert_eq!(r.delivered_segments, 1);
        sack(&mut r, &mut sb, seq(2).0, seq(12).0, 50, &[]); assert_eq!(r.delivered_segments, 1);
        for (a, t) in [(4, 60), (12, 70), (12, 80)] { sack(&mut r, &mut sb, seq(a).0, seq(12).0, t, &[]); }
        assert!(r.delivered_segments == 2 && r.delivered_segments_valid && r.valid());
    }

    let (mut r, mut sb) = pair64();
    commit(&mut r, Seq(0), Seq(10), 0, false); commit(&mut r, Seq(10), Seq(20), 0, false);
    assert_eq!((sack(&mut r, &mut sb, 0, 20, 100, &[(10, 20)]), r.delivered_segments), (10, 1));
    r.rto(1000, Seq(0), Some(100)); sb.clear();
    commit(&mut r, Seq(0), Seq(10), 1100, true); commit(&mut r, Seq(10), Seq(20), 1100, true);
    assert_eq!((sack(&mut r, &mut sb, 20, 20, 1200, &[]), r.delivered_segments, r.delivered_segments_valid), (20, 2, true));

    let (mut r, mut sb) = pair64();
    commit(&mut r, Seq(0), Seq(30), 0, false); r.rto(1000, Seq(0), Some(100)); r.transmit(Seq(0), Seq(30), 1100, true);
    let tok = r.departure_selection().unwrap();
    assert!(r.commit_departure(tok, Seq(0), Seq(7), 1200) && !r.commit_departure(tok, Seq(0), Seq(7), 1300) && r.commit_departure(tok, Seq(7), Seq(19), 1300) && r.commit_departure(tok, Seq(19), Seq(30), 1400));
    sack(&mut r, &mut sb, 30, 30, 2000, &[]); assert!(r.delivered_segments == 3 && r.delivered_segments_valid);

    let (mut r, mut sb) = pair64();
    r.transmit(Seq(0), Seq(30), 0, false); let tok = r.departure_selection().unwrap();
    assert!(!r.commit_departure(tok, Seq(0), Seq(31), 10) && r.commit_departure(tok, Seq(0), Seq(7), 10));
    sack(&mut r, &mut sb, 7, 30, 100, &[]); sack(&mut r, &mut sb, 30, 30, 200, &[]); assert_eq!(r.delivered_segments, 1);

    let (mut r, mut sb) = pair64();
    r.delivered_segments = u64::MAX; commit(&mut r, Seq(0), Seq(10), 0, false); sack(&mut r, &mut sb, 10, 10, 100, &[]);
    assert_eq!(r.delivered_segments, u64::MAX);
    commit(&mut r, Seq(10), Seq(20), 200, false); r.trim_cumulative(Seq(20)); assert!(r.delivered_segments_valid && r.valid());
    r.abandon(Seq(20)); r.trim_cumulative(Seq(20)); assert!(r.valid() && !r.delivered_segments_valid);

    for retry in [(0, 9), (9, 20), (5, 15)] {
        let (mut r, mut sb) = pair64();
        commit(&mut r, Seq(0), Seq(20), 0, false); r.transmit(Seq(retry.0), Seq(retry.1), 1000, true);
        let (tok, cnt, pipe) = (r.departure_selection().unwrap(), r.counts(), r.pipe());
        assert!(!r.commit_departure(tok, Seq(retry.0), Seq(21), 1000) && r.commit_departure(tok, Seq(retry.0), Seq(retry.1), 1000));
        assert!(r.delivered_segments_valid && r.valid() && r.pipe() == pipe && r.counts().unacked == cnt.unacked);
        let u = if retry == (5, 15) { 3 } else { 2 };
        assert_eq!((sack(&mut r, &mut sb, 20, 20, 2000, &[]), r.delivered_segments), (20, u));
        sack(&mut r, &mut sb, 20, 20, 2001, &[]); commit(&mut r, Seq(20), Seq(30), 3000, false);
        sack(&mut r, &mut sb, 30, 30, 4000, &[]); assert_eq!(r.delivered_segments, u + 1);
    }
    for ends in [&[10, 20][..], &[4, 10, 20][..], &[20][..]] {
        let (mut r, mut sb) = pair64();
        commit(&mut r, Seq(0), Seq(10), 0, false); commit(&mut r, Seq(10), Seq(20), 0, false);
        sack(&mut r, &mut sb, 0, 20, 100, &[(10, 20)]); r.rto(1000, Seq(0), Some(100)); sb.clear();
        r.transmit(Seq(0), Seq(20), 1100, true); let tok = r.departure_selection().unwrap();
        assert!(!r.commit_departure(tok, Seq(0), Seq(21), 1200));
        let mut s = Seq(0); for &e in ends { assert!(r.commit_departure(tok, s, Seq(e), 1200)); s = Seq(e); }
        assert_eq!((sack(&mut r, &mut sb, 20, 20, 2000, &[]), r.delivered_segments), (20, if ends.len() == 1 { 2 } else { ends.len() as u64 }));
    }
    for credited in [false, true] {
        let (mut r, mut sb) = pair64();
        commit(&mut r, Seq(0), Seq(10), 0, false); r.record_fin_payload(Seq(0), Seq(10));
        if credited { sack(&mut r, &mut sb, 0, 10, 100, &[(0, 10)]); }
        r.rto(1000, Seq(0), Some(100)); sb.clear(); r.transmit(Seq(0), Seq(10), 1100, true);
        let tok = r.departure_selection().unwrap();
        assert!(r.intervals[0].stats_flag(PACKET_INCLUDES_FIN) && !r.commit_departure(tok, Seq(0), Seq(11), 1200) && r.commit_departure(tok, Seq(0), Seq(10), 1200));
        sack(&mut r, &mut sb, 0, 10, 1300, &[(0, 10)]);
        assert_eq!((r.delivered_segments, r.intervals[0].stats_flag(PACKET_INCLUDES_FIN)), (1, credited));
        r.rto(2000, Seq(0), Some(100)); sb.clear(); commit(&mut r, Seq(0), Seq(10), 2100, true); r.record_fin_payload(Seq(0), Seq(10));
        sack(&mut r, &mut sb, 10, 10, 2200, &[]); assert!(r.delivered_segments == 1 && r.delivered_segments_valid);
    }

    assert!(core::mem::size_of::<Interval>() <= 64 && super::ENTRY_BYTES == 68 && Rack::storage_bytes(400_000).unwrap() <= 26_000_000);
    for base in [Seq(1), Seq(u32::MAX - 500)] {
        let seq = |n| base.wrapping_add(n);
        for first_len in [760, 800] {
            let (mut r, mut sb) = (Rack::with_capacity(32).unwrap(), Scoreboard::with_capacity(32).unwrap());
            commit(&mut r, base, seq(1000), 0, false); r.record_syn_payload(base, seq(1000));
            commit(&mut r, base, seq(first_len), 20, true); commit(&mut r, seq(first_len), seq(1000), 20, true);
            assert_eq!((sack(&mut r, &mut sb, seq(1000).0, seq(1000).0, 40, &[]), r.delivered_segments, r.counts().unacked, r.valid()), (1000, 2, 0, true));
        }
        for flags in 0..8 {
            let mut r = Rack::with_capacity(2).unwrap();
            commit(&mut r, base, seq(10), 10, false); r.intervals[0].stats_flags = flags;
            let orig = r.intervals[0]; assert!(r.split(seq(5)));
            assert_eq!((r.intervals[0], r.intervals[1]), (Interval { end: seq(5), ..orig }, Interval { start: seq(5), ..orig }));
            for bit in [PACKET_DELIVERED, PACKET_INCLUDES_FIN, SYN_PAYLOAD] {
                assert_eq!(orig.stats_flag(bit), flags & bit != 0);
                for idx in 0..2 {
                    let (before, sib) = (r.intervals[idx], r.intervals[1 - idx]);
                    for v in [true, false] { r.intervals[idx].set_stats_flag(bit, v); assert_eq!((r.intervals[idx].stats_flag(bit), r.intervals[1 - idx]), (v, sib)); }
                    r.intervals[idx] = before;
                }
            }
        }
    }

    // Subrange retries, physical packet counts, and reordering event counters.
    for base in [Seq(10), Seq(u32::MAX - 9)] {
        let seq = |n| base.wrapping_add(n);
        for s in 0..20 {
            for e in s + 1..=20 {
                let (mut r, mut sb) = pair64();
                commit(&mut r, base, seq(20), 0, false); commit(&mut r, seq(s), seq(e), 100, true);
                let units = 1 + u64::from(s != 0) + u64::from(e != 20);
                for ack in 1..=20 {
                    sack(&mut r, &mut sb, seq(ack).0, seq(20).0, 200, &[]);
                    assert_eq!(r.delivered_segments, u64::from(s != 0 && ack >= s) + u64::from(ack >= e) + u64::from(e != 20 && ack == 20));
                }
                sack(&mut r, &mut sb, seq(20).0, seq(20).0, 300, &[]);
                assert!(r.delivered_segments == units && r.delivered_segments_valid);
            }
        }
    }
    for base in [Seq(0), Seq(u32::MAX - 12)] {
        let (seq, (mut r, mut sb)) = (|n| base.wrapping_add(n), pair64());
        r.transmit(base, seq(40), 0, false); let tok = r.departure_selection().unwrap();
        for o in (0..40).step_by(10) { assert!(r.commit_departure(tok, seq(o), seq(o + 10), 1)); }
        assert_eq!((r.counts().unacked, r.packet_counts().unacked), (1, 4));
        sack(&mut r, &mut sb, base.0, seq(40).0, 10, &[(seq(10).0, seq(35).0)]);
        assert!(r.counts().sacked == 0 && r.packet_counts().sacked == 2 && r.reo_window(false, Some(100)) > 0);
        sack(&mut r, &mut sb, base.0, seq(40).0, 11, &[(seq(35).0, seq(40).0)]);
        assert_eq!((r.packet_counts().sacked, r.reo_window(false, Some(100))), (3, 0));
        r.mark_head_lost(); commit(&mut r, seq(0), seq(4), 20, true); commit(&mut r, seq(4), seq(10), 20, true);
        let pc = r.packet_counts(); assert_eq!((pc.retransmitted, pc.lost, pc.sacked, pc.unacked), (1, 1, 3, 4));
        sack(&mut r, &mut sb, seq(4).0, seq(40).0, 30, &[]); assert_eq!(r.packet_counts().unacked, 4);
        sack(&mut r, &mut sb, seq(10).0, seq(40).0, 31, &[]); assert_eq!((r.packet_counts().unacked, r.counts().unacked), (3, 1));
        sack(&mut r, &mut sb, seq(40).0, seq(40).0, 40, &[]); assert_eq!(r.packet_counts().unacked, 0);
    }
    for base in [Seq(0), Seq(u32::MAX - 4999)] {
        let seq = |n| base.wrapping_add(n);
        for split in [false, true] {
            let (mut r, mut sb) = pair64(); r.sample(20_000, 20_000);
            for o in (0..10_000).step_by(1000) { commit(&mut r, seq(o), seq(o + 1000), 20_000, false); }
            if split { for o in [125, 375, 3500] { assert!(r.split(seq(o))); } }
            for (ack, blks, exp) in [(0, vec![(9000, 10_000)], 0), (0, vec![(3000, 4000), (9000, 10_000)], 1), (0, vec![(3000, 4000), (9000, 10_000)], 1), (10_000, vec![], 2), (10_000, vec![(3000, 4000)], 2)] {
                let w: Vec<_> = blks.into_iter().map(|(l, u)| (seq(l).0, seq(u).0)).collect();
                sack(&mut r, &mut sb, seq(ack).0, seq(10_000).0, 40_000, &w);
                assert_eq!((r.reordering_events, r.reordering_seen, r.min_rtt), (exp, exp != 0, Some(20_000)));
            }
            assert_eq!(r.reordering, 10);
            for init in [0, u64::MAX - 1] {
                let (mut r, mut sb) = pair64();
                for o in (0..10_000).step_by(1000) { commit(&mut r, seq(o), seq(o + 1000), 0, false); }
                if split { for e in [125, 375, 3500] { assert!(r.split(seq(e))); } }
                sack(&mut r, &mut sb, base.0, seq(10_000).0, 100, &[(seq(9000).0, seq(10_000).0)]);
                r.reordering_events = init;
                for _ in 0..3 { sack(&mut r, &mut sb, seq(2000).0, seq(10_000).0, 110, &[(seq(3000).0, seq(4000).0), (seq(9000).0, seq(10_000).0)]); assert_eq!(r.reordering_events, init.saturating_add(2)); }
                let (cnt, min) = (r.reordering_events, r.min_rtt());
                let mut r = r.grown(128).unwrap(); assert_eq!((r.reordering_events, r.min_rtt()), (cnt, min));
                r.rto(1000, seq(2000), Some(100)); assert_eq!((r.reordering_events, r.min_rtt()), (cnt, min));
                r.abandon(seq(10_000)); assert_eq!((r.reordering_events, r.min_rtt()), (cnt, min));
            }
        }
    }
    for prefix in [250, 1000] {
        let (mut r, mut sb) = (Rack::with_capacity(32).unwrap(), Scoreboard::with_capacity(32).unwrap());
        commit(&mut r, Seq(0), Seq(1000), 0, false); commit(&mut r, Seq(1000), Seq(2000), 0, false);
        sack(&mut r, &mut sb, 0, 2000, 100, &[(1000, 2000)]); commit(&mut r, Seq(0), Seq(prefix), 110, true);
        sack(&mut r, &mut sb, 0, 2000, 210, &[(0, 2000)]); sack(&mut r, &mut sb, 2000, 2000, 220, &[]);
        sack(&mut r, &mut sb, 2000, 2000, 230, &[(0, 1000)]);
        assert!(r.reordering_seen && r.reordering_events == 0);
    }
}

#[test]
fn e2e_normal_sender_full_capacity_interior_gso_drop_retransmits_only_single_mss() {
    use crate::{ConnectionConfig, ConnectionId, Endpoint, EndpointConfig, FreshGroupPoll, InitialWindow, IpMetadata, State, wire};
    struct Tx { ip: IpMetadata, seq: Seq, payload: Vec<u8>, raw: Vec<u8> }
    let deliver = |dst: &mut Endpoint, now, pkts: &[Tx]| for p in pkts { dst.input(now, p.ip, &p.raw).unwrap(); };
    let drain = |ep: &mut Endpoint, now| -> Vec<Tx> {
        drain_endpoint(ep, now).into_iter().map(|(tx, raw)| { let s = wire::parse(tx.ip, &raw).unwrap(); Tx { ip: tx.ip, seq: Seq(s.header.sequence), payload: s.payload.to_vec(), raw } }).collect()
    };
    let submit_gso = |ep: &mut Endpoint, cid: ConnectionId, now, max_segs| -> Vec<Tx> {
        let (mut lim, mut hbuf, mut pay, mut hdr, mut opts, mut ip, mut slen) = (gso_limits(), [0u8; 128], Vec::new(), None, Vec::new(), None, 0usize);
        lim.max_segments = max_segs;
        let polled = ep.offer_fresh_transmit_group(now, cid, lim, &mut hbuf, 34, true, |g| {
            let v = g.view(); (hdr, opts, ip, slen) = (Some(v.header), v.options.to_vec(), Some(v.packet.ip), v.segment_payload_len);
            g.with_tx_parts(|ps| for p in ps { pay.extend_from_slice(p.bytes()); });
            Some(receipt_for(20, g.header_len() + g.segment_payload_len(), true))
        }).unwrap();
        assert!(matches!(polled, FreshGroupPoll::Submitted { segments, .. } if segments >= 2));
        let (ip, bh, total) = (ip.unwrap(), hdr.unwrap(), pay.len());
        let segs = total.div_ceil(slen);
        (0..segs).map(|i| {
            let (s, e, mut h) = (i * slen, ((i + 1) * slen).min(total), bh);
            h.sequence = h.sequence.wrapping_add(s as u32);
            if i + 1 != segs { h.flags &= !(wire::PSH | wire::FIN); }
            if i != 0 { h.flags &= !wire::CWR; }
            let mut raw = vec![0u8; 60 + (e - s)]; let n = wire::encode(ip, h, &opts, &pay[s..e], &mut raw).unwrap(); raw.truncate(n);
            Tx { ip, seq: Seq(h.sequence), payload: pay[s..e].to_vec(), raw }
        }).collect()
    };

    let cap32 = Rack::with_capacity(32).unwrap().allocation_bytes() + Scoreboard::allocation_bytes(32).unwrap();
    let make_cfg = |max_buffer_bytes| EndpointConfig {
        max_connections: 4, max_listeners: 2, max_buffer_bytes,
        connection: ConnectionConfig {
            mss: 1460, send_capacity: 256 * 1024, receive_capacity: 256 * 1024, timestamps: true, sack: true,
            rack: true, tlp: true, nagle: false, prr: true, prr_pacing: false, pacing: None,
            initial_window: InitialWindow::Iw10, delayed_ack_us: 40_000, ..Default::default()
        }, ..Default::default()
    };
    // Keep the sender at 32 entries. Even before the send list, a replacement with 33 must not fit.
    let reserve = EndpointConfig::network_reserve() + make_cfg(0).connection_reserve(0);
    let (mut now, mut s, mut r) = (1_000_000u64, make_endpoint(make_cfg(2 * cap32 + reserve), 0x41, 1_000_000), make_endpoint(make_cfg(16 << 20), 0x42, 1_000_000));
    let l = r.listen(addr4(2, 80), 4).unwrap();
    let cid = s.connect(now, addr4(1, 40000), addr4(2, 80)).unwrap();
    for step in 0..3 { let p = if step == 1 { drain(&mut r, now) } else { drain(&mut s, now) }; now += 5_000; deliver(if step == 1 { &mut s } else { &mut r }, now, &p); }
    let (sid, mss) = (r.accept(l).unwrap(), s.transport_info(cid).unwrap().mss as usize);
    assert_eq!((s.state(cid).unwrap(), r.state(sid).unwrap(), mss), (State::Established, State::Established, 1448));

    let write_sh = |ep: &mut Endpoint, id, b: &[u8]| ep.write_shared(id, crate::Payload::from_vec(b.to_vec()), false, false, None);
    while (s.transport_info(cid).unwrap().cwnd as usize) < 40 * mss {
        write_sh(&mut s, cid, &vec![0x11u8; 10 * mss]).unwrap();
        let (gso, mut sink, mut acks) = (submit_gso(&mut s, cid, now, 10), vec![0u8; 2 * mss], Vec::new());
        for pair in gso.chunks(2) { deliver(&mut r, now + 5_000, pair); let _ = r.read(sid, &mut sink); acks.extend(drain(&mut r, now + 5_000)); }
        now += 10_000; deliver(&mut s, now, &acks);
    }
    r.write(sid, b"XY").unwrap(); let p = drain(&mut r, now); now += 5_000; deliver(&mut s, now, &p);
    assert_eq!(s.read(cid, &mut [0; 2]).unwrap(), 2); let p = drain(&mut s, now); now += 5_000; deliver(&mut r, now, &p);

    let ledger = |ep: &Endpoint| { let c = &ep.slots[cid.index()].as_ref().unwrap().connection; (c.ledger_bytes(), c.split_refusals()) };
    assert!(s.transport_info(cid).unwrap().cwnd as usize >= 36 * mss && s.transport_info(cid).unwrap().unacked == 0 && ledger(&s).0 == cap32);
    let all: Vec<u8> = (0..30usize).flat_map(|i| core::iter::repeat_n((i as u8).wrapping_mul(7).wrapping_add(1), mss)).collect();
    let t0 = now;
    write_sh(&mut s, cid, &all[0..mss]).unwrap(); let _ = drain(&mut s, t0);
    write_sh(&mut s, cid, &all[mss..2 * mss]).unwrap(); let _ = drain(&mut s, t0);
    write_sh(&mut s, cid, &all[2 * mss..17 * mss]).unwrap();
    let group1 = submit_gso(&mut s, cid, t0 + 1_000, 15);
    let (drop_seq, drop_pay) = (group1[8].seq, group1[8].payload.clone());
    write_sh(&mut s, cid, &all[17 * mss..30 * mss]).unwrap();
    let group2 = submit_gso(&mut s, cid, t0 + 5_000, 13);
    assert!(s.transport_info(cid).unwrap().ledger_valid && s.transport_info(cid).unwrap().unacked == 30 && ledger(&s).0 == cap32);
    assert!(matches!(write_sh(&mut s, cid, &[0xFF; 64]), Err(crate::EndpointError::Connection(crate::Error::WouldBlock))));

    r.write(sid, b"A").unwrap(); let pkt_a = drain(&mut r, t0 + 6_000);
    r.write(sid, b"B").unwrap(); let pkt_b = drain(&mut r, t0 + 6_000);
    deliver(&mut s, t0 + 12_000, &pkt_b); let _ = drain(&mut s, t0 + 12_000);
    let (t_retx, mut seg01_retx) = (t0 + 15_000, Vec::new());
    for (i, pkt) in group1[0..8].iter().enumerate() {
        let (tr, tt) = (t0 + 10_000 + i as u64 * 100, t_retx + i as u64 * 100);
        deliver(&mut r, tr, core::slice::from_ref(pkt)); let acks = drain(&mut r, tr);
        deliver(&mut s, tt, &acks); seg01_retx.extend(drain(&mut s, tt));
    }
    assert_eq!(seg01_retx.iter().filter(|p| !p.payload.is_empty()).map(|p| p.payload.len()).collect::<Vec<_>>(), vec![1436, 12, 1436, 12]);
    deliver(&mut s, t_retx + 1_000, &pkt_a);
    let mut ab = [0u8; 2]; assert_eq!((s.read(cid, &mut ab).unwrap(), &ab), (2, b"AB"));
    assert!(drain(&mut s, t_retx + 1_000).iter().all(|p| p.payload.is_empty()));
    let info_full = s.transport_info(cid).unwrap();
    assert!(info_full.ledger_valid && (info_full.unacked, info_full.retransmitted, ledger(&s)) == (32, 4, (cap32, 0)));

    deliver(&mut r, t0 + 17_000, &group1[9..15]);
    let (sack_after, t_det) = (drain(&mut r, t0 + 17_000), t0 + 20_000);
    deliver(&mut s, t_det, &sack_after);
    let info_det = s.transport_info(cid).unwrap();
    assert!(info_det.ledger_valid && (info_det.unacked, info_det.lost, ledger(&s)) == (32, info_full.lost + 1, (cap32, 0)));

    let retx = drain(&mut s, t_det);
    assert_eq!((retx.len(), retx[0].seq, retx[0].payload.len(), &retx[0].payload), (1, drop_seq, mss, &drop_pay));
    let info_after = s.transport_info(cid).unwrap();
    assert!(info_after.ledger_valid && (info_after.unacked, info_after.retransmitted, info_after.total_retrans, ledger(&s).1) == (32, 5, info_det.total_retrans + 1, 0) && drain(&mut s, t_det).is_empty());

    let t_del = t_det + 5_000;
    for pkts in [&group2, &seg01_retx, &retx] { deliver(&mut r, t_del, pkts); }
    let (mut rx, mut buf) = (Vec::with_capacity(all.len()), [0u8; 4096]);
    while let Ok(n) = r.read(sid, &mut buf) { if n == 0 { break; } rx.extend_from_slice(&buf[..n]); }
    assert_eq!(rx, all);
    let final_acks = drain(&mut r, t_del); deliver(&mut s, t_del + 5_000, &final_acks);
    let done = s.transport_info(cid).unwrap();
    assert!(done.ledger_valid && (done.unacked, done.lost) == (0, 0));
}
