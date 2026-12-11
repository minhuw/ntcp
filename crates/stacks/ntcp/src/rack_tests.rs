use super::*;

#[path = "rack_statistics_tests.rs"]
mod statistics;

// Original physical wire span/time plus whether any of that original
// packet has been retransmitted.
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

#[test]
fn blocked_storage_preserves_cross_block_packet_identity_and_byte_splits() {
    let mut rack = Rack::with_capacity(2048).unwrap();
    let base = Seq(u32::MAX - 1000);
    let end = base.wrapping_add(2048);
    rack.transmit(base, end, 10, false);
    let token = rack.departure_selection().unwrap();
    assert!(rack.commit_departure(token, base, end, 10));
    crate::allocation_tests::fail_after(0, || {
        for byte in 0..2048 {
            rack.transmit(
                base.wrapping_add(byte),
                base.wrapping_add(byte + 1),
                20,
                true,
            );
        }
        assert!(rack.valid());
        assert_eq!(rack.intervals.len(), 2048);
        assert_eq!(rack.counts().unacked, 1);
        assert_eq!(rack.counts().retransmitted, 1);
        assert_eq!(
            rack.head_transmission(base),
            Some((base.wrapping_add(1), 20))
        );
    });
    let first = rack.intervals.as_ptr();
    let grown = rack.prepare_growth(4094).unwrap();
    rack.commit_growth(grown, 4094);
    assert_eq!(rack.intervals.as_ptr(), first); // Full blocks never move.
    crate::allocation_tests::fail_after(0, || rack.trim_cumulative(base.wrapping_add(1500)));
    assert_eq!(rack.intervals.len(), 548);
    assert_eq!(rack.intervals[0].start, base.wrapping_add(1500));
    assert_eq!(rack.intervals.last().unwrap().end, end);
    assert_eq!(rack.counts().unacked, 1);
}

#[path = "rack_local_repair_tests.rs"]
mod local_repair;

fn sack(
    rack: &mut Rack,
    scoreboard: &mut Scoreboard,
    ack: u32,
    high: u32,
    now: u64,
    blocks: &[(u32, u32)],
) -> u32 {
    let mut wire = [None; 4];
    for (slot, &block) in wire.iter_mut().zip(blocks) {
        *slot = Some(block);
    }
    let update = scoreboard.update(Seq(ack), Seq(high), &wire);
    rack.acknowledge(
        Seq(ack),
        Seq(high),
        scoreboard,
        now,
        None,
        None,
        1000,
        update.dsack,
    )
}

#[test]
fn departure_timestamp_evidence_requires_unchanged_encoding_time() {
    for scale in [1, 1000] {
        let timebase = CallerTimebase {
            units_per_second: 1_000_000 * scale,
            ..CallerTimebase::default()
        };
        for granularity in [
            TimestampGranularity::Milliseconds,
            TimestampGranularity::Microseconds,
        ] {
            let tick = timebase.ticks_from_us(granularity.tick_us());
            let selected = 300_000 * scale;
            // One caller tick includes sub-wire-tick delays where supported.
            for delay in [0, 1, tick] {
                let accepted = selected + delay;
                for echo_time in [selected, accepted] {
                    for retransmit in [false, true] {
                        for timestamps in [None, Some(granularity)] {
                            let mut rack = Rack::with_timebase(4, timebase).unwrap();
                            rack.sample(100_000 * scale, 0);
                            if retransmit {
                                rack.transmit(Seq(0), Seq(8), 100_000 * scale, false);
                            }
                            rack.transmit(Seq(0), Seq(8), selected, retransmit);
                            let token = rack.departure_selection().unwrap();
                            assert!(rack.commit_departure(token, Seq(0), Seq(8), accepted));
                            assert_eq!(rack.intervals[0].timestamp_eligible(), delay == 0);
                            assert_eq!(
                                rack.acknowledge(
                                    Seq(8),
                                    Seq(8),
                                    &mut Scoreboard::new(),
                                    accepted + 100_000 * scale,
                                    Some(granularity.tick_in(echo_time, timebase) as u32),
                                    timestamps,
                                    1000,
                                    false,
                                ),
                                8
                            );
                            let eligible = !retransmit || timestamps.is_none() || delay == 0;
                            assert_eq!(rack.latest, eligible.then_some((accepted, Seq(8))));
                            assert_eq!(rack.ack_sample, (!retransmit).then_some(100_000 * scale));
                            assert_eq!(rack.min_rtt, Some(100_000 * scale));
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn departure_timestamp_eligibility_survives_splits_and_renews_only_on_transmit() {
    let mut rack = Rack::with_capacity(24).unwrap();
    rack.sample(100_000, 0);
    rack.transmit(Seq(0), Seq(24), 100_000, false);
    rack.transmit(Seq(0), Seq(24), 300_000, true);
    let token = rack.departure_selection().unwrap();
    // Accept a delayed middle first, then independently accept its siblings.
    assert!(rack.commit_departure(token, Seq(8), Seq(16), 300_001));
    assert!(rack.commit_departure(token, Seq(0), Seq(8), 300_000));
    assert!(rack.commit_departure(token, Seq(16), Seq(24), 301_000));
    assert_eq!(
        rack.intervals
            .iter()
            .map(|r| r.timestamp_eligible())
            .collect::<Vec<_>>(),
        [true, false, false]
    );
    let mut scoreboard = Scoreboard::new();
    scoreboard.update(Seq(0), Seq(24), &[Some((10, 14)), None, None, None]);
    assert_eq!(
        rack.acknowledge(
            Seq(0),
            Seq(24),
            &mut scoreboard,
            401_000,
            Some(300),
            Some(TimestampGranularity::Milliseconds),
            1000,
            false,
        ),
        4
    );
    assert_eq!(rack.latest, None);
    assert!(
        rack.intervals
            .iter()
            .filter(|r| r.start != Seq(0))
            .all(|r| !r.timestamp_eligible())
    );
    // The on-time sibling qualifies despite both delayed siblings.
    assert_eq!(
        rack.acknowledge(
            Seq(8),
            Seq(24),
            &mut scoreboard,
            401_000,
            Some(300),
            Some(TimestampGranularity::Milliseconds),
            1000,
            false,
        ),
        8
    );
    assert_eq!(rack.latest, Some((300_000, Seq(8))));
    // Newly encoded network retransmission renews only its exact byte span,
    // including pieces created by the earlier SACK split.
    rack.transmit(Seq(8), Seq(16), 500_000, true);
    let token = rack.departure_selection().unwrap();
    assert!(rack.commit_departure(token, Seq(8), Seq(16), 500_000));
    assert!(
        rack.intervals
            .iter()
            .all(|r| r.timestamp_eligible() == (r.end.0 <= 16))
    );
    assert_eq!(
        rack.acknowledge(
            Seq(24),
            Seq(24),
            &mut Scoreboard::new(),
            600_000,
            Some(500),
            Some(TimestampGranularity::Milliseconds),
            1000,
            false,
        ),
        12
    );
    assert_eq!(rack.latest, Some((500_000, Seq(16))));
    assert_eq!(rack.ack_sample, None);
}

#[test]
fn departure_fresh_fragments_preserve_logical_coverage_and_wrap() {
    for base in [Seq(100), Seq(u32::MAX - 9)] {
        let seq = |n| base.wrapping_add(n);
        let mut rack = Rack::with_capacity(24).unwrap();
        rack.transmit(base, seq(24), 10, false);
        rack.commit_original_window(base, seq(24), true);
        let token = rack.departure_selection().unwrap();
        let span = rack.original_retry_span(base, seq(24)).unwrap();
        let counts = rack.counts();
        assert!(rack.commit_departure(token, seq(4), seq(12), 100));
        assert!(rack.commit_departure(token, base, seq(4), 200));
        assert_eq!(rack.head_transmission(base), Some((seq(4), 200)));
        assert_eq!(rack.head_transmission(seq(4)), Some((seq(12), 100)));
        assert_eq!(rack.head_transmission(seq(12)), Some((seq(24), 10)));
        assert_eq!(
            original_packet(&rack, base),
            Some((base, seq(4), 200, false))
        );
        assert_eq!(
            original_packet(&rack, seq(4)),
            Some((seq(4), seq(12), 100, false))
        );
        assert_eq!(rack.original_retry_span(base, seq(24)), Some(span));
        assert!(rack.commit_departure(token, seq(12), seq(24), 300));
        assert_eq!(rack.head_transmission(base), Some((seq(4), 200)));
        assert_eq!(
            original_packet(&rack, seq(12)),
            Some((seq(12), seq(24), 300, false))
        );
        assert_eq!(rack.counts().unacked, counts.unacked);
        assert_eq!(rack.counts().lost, 0);
        assert_eq!(rack.counts().retransmitted, 0);
        assert_eq!(rack.pipe(), 24);
        assert!(rack.intervals.iter().all(|r| !r.delivered
            && !r.sacked
            && !r.retransmitted
            && !r.loss_response_pending()
            && r.successful_retries == 0));

        assert_eq!(rack.tail_segment(100), Some((seq(12), seq(24))));
        rack.mark_head_lost();
        assert_eq!(rack.lowest_lost(100), Some((base, seq(4))));
        assert!(
            !rack
                .intervals
                .iter()
                .find(|r| r.start == seq(4))
                .unwrap()
                .needs_retransmit
        );

        // A real retry now makes only its physical original ambiguous,
        // without splitting the original window/first-retry permission.
        rack.transmit(base, seq(2), 400, true);
        rack.commit_retry_span(base, seq(2));
        assert!(original_packet(&rack, seq(3)).unwrap().3);
        assert!(!original_packet(&rack, seq(4)).unwrap().3);
        assert_eq!(
            rack.original_retry_span(seq(4), seq(24))
                .unwrap()
                .successful_retries,
            0
        );
    }
}

#[test]
fn departure_retry_preserves_history_and_one_shot_delivery() {
    for base in [Seq(100), Seq(u32::MAX - 9)] {
        let seq = |n| base.wrapping_add(n);
        let mut rack = Rack::with_capacity(24).unwrap();
        rack.transmit(base, seq(24), 10, false);
        rack.commit_original_window(base, seq(24), true);
        rack.mark_head_lost();
        rack.transmit(base, seq(24), 20, true);
        rack.commit_retry_span(base, seq(24));
        rack.transmit(seq(4), seq(20), 30, true);
        rack.commit_retry_span(seq(4), seq(20));
        let token = rack.departure_selection().unwrap();
        // Existing delivery, SACK and loss state is not reset by departure.
        let r = &mut rack.intervals[1];
        r.delivered = true;
        r.sacked = true;
        r.needs_retransmit = true;
        r.set_stats_flag(DIAGNOSTIC_LOST, true);
        let before = *r;
        rack.recount();
        let counts = rack.counts();
        let pipe = rack.pipe();
        let original = original_packet(&rack, seq(4));
        assert!(rack.commit_departure(token, seq(8), seq(16), 100));
        let accepted = rack.intervals.iter().find(|r| r.start == seq(8)).unwrap();
        let mut expected = Interval {
            start: seq(8),
            end: seq(16),
            sent: 100,
            transmission_start: seq(8),
            transmission_end: seq(16),
            stats_flags: (before.stats_flags | DELIVERY_END | DIAGNOSTIC_RETRY) & !DIAGNOSTIC_LOST,
            ..before
        };
        expected.set_timestamp_eligible(false);
        expected.set_departure_committed(true);
        assert_eq!(*accepted, expected);
        assert_eq!(rack.head_transmission(seq(4)), Some((seq(8), 30)));
        assert_eq!(rack.head_transmission(seq(16)), Some((seq(20), 30)));
        assert_eq!(original_packet(&rack, seq(8)), original);
        assert_eq!(rack.counts().unacked, counts.unacked);
        assert_eq!(rack.counts().sacked, counts.sacked);
        assert_eq!(rack.counts().lost, counts.lost);
        assert_eq!(rack.counts().retransmitted, counts.retransmitted);
        assert_eq!(rack.pipe(), pipe);
        assert!(rack.commit_departure(token, seq(4), seq(8), 110));
        assert!(rack.commit_departure(token, seq(16), seq(20), 120));
        assert_eq!(rack.head_transmission(seq(8)), Some((seq(16), 100)));
        let mut scoreboard = Scoreboard::new();
        assert_eq!(
            sack(&mut rack, &mut scoreboard, seq(24).0, seq(24).0, 500, &[]),
            8
        );
        assert_eq!(rack.ack_sample, None); // Karn still applies.
        assert_eq!(
            sack(&mut rack, &mut scoreboard, seq(24).0, seq(24).0, 600, &[]),
            0
        );
    }
}

#[test]
fn departure_retry_crosses_physical_originals_without_rewriting_history() {
    let mut rack = Rack::with_capacity(24).unwrap();
    rack.transmit(Seq(0), Seq(24), 10, false);
    let fresh = rack.departure_selection().unwrap();
    assert!(rack.commit_departure(fresh, Seq(0), Seq(8), 20));
    assert!(rack.commit_departure(fresh, Seq(8), Seq(24), 30));
    rack.transmit(Seq(4), Seq(20), 40, true);
    rack.commit_retry_span(Seq(4), Seq(20));
    let retry = rack.departure_selection().unwrap();
    assert!(rack.commit_departure(retry, Seq(6), Seq(16), 50));
    assert_eq!(
        original_packet(&rack, Seq(6)),
        Some((Seq(0), Seq(8), 20, true))
    );
    assert_eq!(
        original_packet(&rack, Seq(8)),
        Some((Seq(8), Seq(24), 30, true))
    );
    assert_eq!(rack.head_transmission(Seq(6)), Some((Seq(16), 50)));
    assert!(
        rack.intervals
            .iter()
            .filter(|r| !Seq(4).after(r.start) && !r.end.after(Seq(20)))
            .all(|r| r.successful_retries == 1 && r.retransmitted && r.loss_response_pending())
    );
    rack.abandon(Seq(24));
    let before = alloc::format!("{rack:?}");
    assert!(!rack.commit_departure(retry, Seq(4), Seq(6), 60));
    assert_eq!(alloc::format!("{rack:?}"), before);
    assert_eq!(rack.departure_selection(), None);
}

#[test]
fn group_departure_preflight_capacity_wrap_and_distinct_physical_identity() {
    for base in [Seq(100), Seq(u32::MAX - 15)] {
        for capacity in [3, 4] {
            let mut rack = Rack::with_capacity(capacity).unwrap();
            rack.transmit(base, base.wrapping_add(32), 10, false);
            let token = rack.departure_selection().unwrap();
            let before = alloc::format!("{rack:?}");
            for (size, bytes, now) in [
                (0, 24, 20),
                (8, 0, 20),
                (8, usize::MAX, 20),
                (8, 24, 9),
                (u32::MAX, 3 * u32::MAX as usize, 20),
            ] {
                assert!(!rack.validate_departure_group(token, base, size, bytes, now));
            }
            // Super-segment commit pre-reserves 1 slot per wire segment so it
            // matches scalar capacity accounting exactly (3 segs + uncommitted
            // suffix need 4 reserved slots; 2 segs + suffix need 3).
            assert_eq!(
                rack.validate_departure_group(token, base, 8, 24, 20),
                capacity == 4
            );
            assert_eq!(
                rack.validate_departure_group(token, base, 8, 20, 20),
                capacity == 4
            );
            assert!(rack.validate_departure_group(token, base, 16, 20, 20));
            assert_eq!(alloc::format!("{rack:?}"), before);
            if capacity == 3 {
                // Scalar fallback still works when the whole prefix cannot.
                assert!(rack.commit_departure(token, base, base.wrapping_add(8), 20));
                continue;
            }
            // Scalar departures keep SPARE entries free.
            let mut rack = rack.grown(capacity + SPARE).unwrap();
            crate::allocation_tests::fail_after(0, || {
                for n in 0..3 {
                    assert!(rack.commit_departure(
                        token,
                        base.wrapping_add(n * 8),
                        base.wrapping_add((n + 1) * 8),
                        20
                    ));
                }
            });
            for n in 0..3 {
                let start = base.wrapping_add(n * 8);
                let end = base.wrapping_add((n + 1) * 8);
                assert_eq!(rack.head_transmission(start), Some((end, 20)));
                assert_eq!(original_packet(&rack, start), Some((start, end, 20, false)));
            }
            assert!(!rack.intervals.last().unwrap().departure_committed());
            assert!(!rack.validate_departure_group(token, base, 8, 24, 20));
            assert!(rack.commit_departure(token, base.wrapping_add(24), base.wrapping_add(32), 30));
            assert_eq!(
                rack.head_transmission(base.wrapping_add(24)),
                Some((base.wrapping_add(32), 30))
            );
        }
    }
}

#[test]
fn departure_capacity_no_allocation_and_failure_atomicity() {
    // Every part of a selection departing alone becomes its own entry while
    // a split leaves the SPARE entries free.
    let mut rack = Rack::with_capacity(256 + SPARE).unwrap();
    rack.transmit(Seq(0), Seq(256), 10, false);
    let token = rack.departure_selection().unwrap();
    let bytes = rack.allocation_bytes();
    let ptr = rack.intervals.as_ptr();
    crate::allocation_tests::fail_after(0, || {
        for n in 0..256 {
            assert!(rack.commit_departure(token, Seq(n), Seq(n + 1), 100 + u64::from(n)));
        }
        assert_eq!(rack.intervals.len(), rack.capacity - SPARE);
        assert_eq!(rack.intervals.as_ptr(), ptr);
        assert_eq!(rack.allocation_bytes(), bytes);
    });
    for (n, r) in rack.intervals.iter().enumerate() {
        assert_eq!(r.sent, 100 + n as u64);
        assert_eq!(r.original_sent, r.sent);
        assert_eq!(r.successful_retries, 0);
    }
    // Without a free entry the parts coalesce: the entry stays whole and
    // uncommitted until the part reaching its end departs, then records
    // that part's time and one transmission over the whole entry.
    let mut rack = Rack::with_capacity(1 + SPARE).unwrap();
    rack.transmit(Seq(0), Seq(8), 10, false);
    let token = rack.departure_selection().unwrap();
    crate::allocation_tests::fail_after(0, || {
        assert!(rack.commit_departure(token, Seq(0), Seq(2), 20));
        assert!(rack.commit_departure(token, Seq(2), Seq(6), 25));
    });
    assert_eq!(rack.intervals.len(), 1);
    assert!(!rack.intervals[0].departure_committed());
    assert_eq!(rack.intervals[0].sent, 10);
    crate::allocation_tests::fail_after(0, || {
        assert!(rack.commit_departure(token, Seq(6), Seq(8), 30));
    });
    assert_eq!(rack.head_transmission(Seq(0)), Some((Seq(8), 30)));
    assert_eq!(
        original_packet(&rack, Seq(0)),
        Some((Seq(0), Seq(8), 30, false))
    );
    assert!(rack.intervals[0].departure_committed());
}

#[test]
fn departure_rejects_stale_duplicate_invalid_and_exhausted_tokens() {
    let mut rack = Rack::with_capacity(24).unwrap();
    rack.transmit(Seq(0), Seq(24), 10, false);
    let old = rack.departure_selection().unwrap();
    rack.transmit(Seq(0), Seq(24), 10, true);
    let older_retry = rack.departure_selection().unwrap();
    rack.transmit(Seq(0), Seq(24), 10, true);
    let token = rack.departure_selection().unwrap();
    for (t, start, end, now) in [
        (old, 0, 24, 20),
        (older_retry, 0, 24, 20),
        (token, 0, 24, 9),
        (token, 0, 25, 20),
        (token, u32::MAX, 10, 20),
        (token, 4, 4, 20),
        (token, 10, 4, 20),
    ] {
        let before = alloc::format!("{rack:?}");
        assert!(!rack.commit_departure(t, Seq(start), Seq(end), now));
        assert_eq!(alloc::format!("{rack:?}"), before);
    }
    assert!(rack.commit_departure(token, Seq(0), Seq(8), 10));
    let before = alloc::format!("{rack:?}");
    assert!(!rack.commit_departure(token, Seq(0), Seq(8), 10));
    assert!(!rack.commit_departure(token, Seq(4), Seq(12), 20));
    assert_eq!(alloc::format!("{rack:?}"), before);
    // A removed byte cannot be silently covered by a departure commit.
    rack.intervals[1].start = Seq(9);
    rack.recount();
    let before = alloc::format!("{rack:?}");
    assert!(!rack.commit_departure(token, Seq(8), Seq(24), 20));
    assert_eq!(alloc::format!("{rack:?}"), before);
    rack.departure.generation = u64::MAX;
    rack.transmit(Seq(0), Seq(24), 10, true);
    assert_eq!(rack.departure_selection(), None);
    assert!(!rack.commit_departure(token, Seq(8), Seq(24), 20));
    rack.transmit(Seq(0), Seq(24), 10, true);
    assert_eq!(rack.departure_selection(), None);
}

#[test]
fn departure_fresh_ack_uses_physical_packet_boundary_and_age() {
    let mut rack = Rack::with_capacity(24).unwrap();
    rack.transmit(Seq(0), Seq(24), 10, false);
    let token = rack.departure_selection().unwrap();
    assert!(rack.commit_departure(token, Seq(0), Seq(8), 100));
    assert!(rack.commit_departure(token, Seq(8), Seq(24), 200));
    let mut scoreboard = Scoreboard::new();
    assert_eq!(sack(&mut rack, &mut scoreboard, 8, 24, 210, &[]), 8);
    assert_eq!(rack.latest, Some((100, Seq(8))));
    assert_eq!(rack.ack_sample, Some(110));
    assert_eq!(rack.head_transmission(Seq(8)), Some((Seq(24), 200)));
    assert_eq!(sack(&mut rack, &mut scoreboard, 24, 24, 220, &[]), 16);
    assert_eq!(rack.ack_sample, Some(20));
}

#[test]
fn transmissions_before_a_suspend_give_no_rtt_sample() {
    let mut rack = Rack::with_capacity(24).unwrap();
    rack.transmit(Seq(0), Seq(8), 100, false);
    rack.discard_samples_before(1_000);
    rack.transmit(Seq(8), Seq(16), 1_000, false);
    let mut scoreboard = Scoreboard::new();
    assert_eq!(sack(&mut rack, &mut scoreboard, 8, 8, 1_500, &[]), 8);
    assert_eq!(rack.ack_sample, None);
    assert_eq!(rack.min_rtt(), None);
    assert_eq!(rack.latest, None);
    assert_eq!(sack(&mut rack, &mut scoreboard, 16, 16, 1_500, &[]), 8);
    assert_eq!(rack.ack_sample, Some(500));
    assert_eq!(rack.min_rtt(), Some(500));
    assert_eq!(rack.latest, Some((1_000, Seq(16))));
}

#[test]
fn original_retry_identity_and_coverage_survive_sack_ack_and_replacement() {
    for base in [Seq(100), Seq(u32::MAX - 9)] {
        let end = base.wrapping_add(24);
        let mut rack = Rack::with_capacity(26).unwrap();
        let mut scoreboard = Scoreboard::new();
        rack.transmit(base, end, 10, false);
        rack.commit_original_window(base, end, true);
        rack.transmit(base, base.wrapping_add(8), 20, true);
        rack.commit_retry_span(base, base.wrapping_add(8));
        // A replacement changes RACK's copy/time, not original identity.
        rack.transmit(base.wrapping_add(4), base.wrapping_add(6), 30, true);
        rack.commit_retry_span(base.wrapping_add(4), base.wrapping_add(6));
        sack(
            &mut rack,
            &mut scoreboard,
            base.wrapping_add(2).0,
            end.0,
            40,
            &[(base.wrapping_add(5).0, base.wrapping_add(10).0)],
        );
        for (offset, retries, retry_end) in [(2, 1, 4), (4, 2, 6), (6, 1, 8), (8, 0, 24)] {
            let span = rack
                .original_retry_span(base.wrapping_add(offset), end)
                .unwrap();
            assert_eq!(span.original_start, base);
            assert_eq!(span.original_end, end);
            assert!(span.originally_in_window);
            assert_eq!(span.successful_retries, retries);
            assert_eq!(span.retry_end, base.wrapping_add(retry_end));
            assert_eq!(
                original_packet(&rack, base.wrapping_add(offset)),
                Some((base, end, 10, true))
            );
        }
        assert_eq!(rack.original_retry_span(base, end), None);
        // Pure queries, unrelated ACKs and splits never spend suffix credit.
        let suffix = rack
            .original_retry_span(base.wrapping_add(10), end)
            .unwrap();
        sack(
            &mut rack,
            &mut scoreboard,
            base.wrapping_add(3).0,
            end.0,
            50,
            &[],
        );
        assert_eq!(
            rack.original_retry_span(base.wrapping_add(10), end)
                .unwrap(),
            suffix
        );
    }
}

#[test]
fn retry_coverage_overflow_discards_permission_not_payload_or_inferred_time() {
    let mut rack = Rack::with_capacity(1).unwrap();
    rack.transmit(Seq(100), Seq(108), 10, false);
    rack.commit_original_window(Seq(100), Seq(108), true);
    assert!(
        rack.original_retry_span(Seq(100), Seq(108))
            .unwrap()
            .originally_in_window
    );
    rack.commit_retry_span(Seq(100), Seq(104));
    assert!(!rack.valid());
    assert_eq!(rack.original_retry_span(Seq(104), Seq(108)), None);
    assert_eq!(rack.head_transmission(Seq(100)), None);
    rack.transmit(Seq(104), Seq(108), 20, true);
    assert_eq!(rack.original_retry_span(Seq(104), Seq(108)), None);
    assert_eq!(rack.fallback, Some(Seq(108)));
}
#[test]
fn caller_units_scale_minimum_aging_and_retransmission_echoes() {
    for scale in [1, 1000] {
        let timebase = CallerTimebase {
            units_per_second: 1_000_000 * scale,
            ..CallerTimebase::default()
        };
        let mut rack = Rack::with_timebase(4, timebase).unwrap();
        rack.sample(50 * scale, 0);
        rack.sample(400 * scale, MIN_RTT_WINDOW * scale);
        assert_eq!(rack.min_rtt, Some(50 * scale));
        rack.sample(400 * scale, (MIN_RTT_WINDOW + MIN_RTT_BUCKET) * scale);
        assert_eq!(rack.min_rtt, Some(400 * scale));
        let mut bounded = Rack::with_timebase(1, timebase).unwrap();
        bounded.transmit(Seq(0), Seq(2), 0, false);
        bounded.transmit(Seq(1), Seq(2), scale, true);
        assert!(!bounded.valid()); // Capacity fallback is unit-independent.
        for granularity in [
            TimestampGranularity::Milliseconds,
            TimestampGranularity::Microseconds,
        ] {
            let mut rack = Rack::with_timebase(4, timebase).unwrap();
            rack.sample(100_000 * scale, 0);
            rack.transmit(Seq(0), Seq(1000), 100_000 * scale, false);
            rack.transmit(Seq(0), Seq(1000), 300_000 * scale, true);
            rack.acknowledge(
                Seq(1000),
                Seq(1000),
                &mut Scoreboard::new(),
                400_000 * scale,
                Some(granularity.tick(300_000) as u32),
                Some(granularity),
                1000,
                false,
            );
            assert_eq!(rack.latest, Some((300_000 * scale, Seq(1000))));
            assert_eq!(rack.rtt, 100_000 * scale);
            assert_eq!(rack.ack_sample, None); // Karn exclusion unchanged.
        }
    }
}

#[test]
fn capacity_backing_keeps_every_byte_timestamp_after_splits() {
    let mut rack = Rack::with_capacity(514).unwrap();
    let storage = (rack.intervals.as_ptr(), rack.intervals.capacity());
    rack.transmit(Seq(0), Seq(512), 0, false);
    for byte in 0..512 {
        rack.transmit(Seq(byte), Seq(byte + 1), byte as u64 + 1, true);
    }
    assert!(rack.valid());
    assert_eq!(
        (rack.intervals.as_ptr(), rack.intervals.capacity()),
        storage
    );
    assert_eq!(rack.intervals.len(), 512);
    assert_eq!(
        original_packet(&rack, Seq(255)),
        Some((Seq(0), Seq(512), 0, true))
    );
    for byte in 0..512 {
        assert_eq!(
            rack.head_transmission(Seq(byte)),
            Some((Seq(byte + 1), byte as u64 + 1))
        );
    }
    rack.acknowledge(
        Seq(511),
        Seq(512),
        &mut Scoreboard::new(),
        1000,
        None,
        None,
        512,
        false,
    );
    assert_eq!(
        (rack.intervals.as_ptr(), rack.intervals.capacity()),
        storage
    );
    assert_eq!(Rack::storage_bytes(usize::MAX), None);
    assert!(Rack::with_capacity(usize::MAX).is_err());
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
        let seq = |n: u32| base.wrapping_add(n);
        let mut rack = Rack::new().unwrap();
        let mut scoreboard = Scoreboard::new();
        rack.sample(100_000, 0);
        for n in 0..4 {
            rack.transmit(seq(n * 1000), seq((n + 1) * 1000), 100_000, false);
        }
        assert_eq!(
            sack(
                &mut rack,
                &mut scoreboard,
                base.0,
                seq(4000).0,
                200_000,
                &[(seq(3500).0, seq(4000).0)]
            ),
            500
        );
        rack.transmit(seq(3000), seq(4000), 300_000, true);
        assert_eq!(
            sack(
                &mut rack,
                &mut scoreboard,
                base.0,
                seq(4000).0,
                400_000,
                &[(seq(3000).0, seq(4000).0)]
            ),
            500
        );
        assert_eq!(
            sack(
                &mut rack,
                &mut scoreboard,
                base.0,
                seq(4000).0,
                400_001,
                &[(seq(3000).0, seq(4000).0)]
            ),
            0
        );
        rack.rto(500_000, base, Some(100_000));
        scoreboard.clear(); // Possible receiver reneging starts fresh attribution.
        assert_eq!(
            sack(
                &mut rack,
                &mut scoreboard,
                base.0,
                seq(4000).0,
                600_000,
                &[(seq(3000).0, seq(4000).0)]
            ),
            1000
        );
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
        let mut rack = Rack::new().unwrap();
        rack.sample(100, start);
        rack.sample(400, start + MIN_RTT_WINDOW);
        assert_eq!(rack.min_rtt, Some(100)); // Inclusive window boundary.
        rack.sample(400, start + MIN_RTT_WINDOW + MIN_RTT_BUCKET);
        assert_eq!(rack.min_rtt, Some(400));
        assert_eq!(rack.reo_window(false, Some(400)), 100);
        rack.sample(50, start + MIN_RTT_WINDOW + MIN_RTT_BUCKET);
        assert_eq!(rack.min_rtt, Some(50));
    }
    let mut boundary = Rack::new().unwrap();
    boundary.sample(100, 0);
    boundary.sample(400, 4 * MIN_RTT_BUCKET - 1);
    assert_eq!(boundary.min_rtt, Some(100));
    boundary.sample(400, 4 * MIN_RTT_BUCKET);
    assert_eq!(boundary.min_rtt, Some(400)); // Old ring slot reused exactly here.

    let mut rack = Rack::new().unwrap();
    let mut scoreboard = Scoreboard::new();
    rack.sample(100, 0);
    rack.detect(10 * MIN_RTT_WINDOW, false, Some(400));
    assert_eq!(rack.min_rtt, Some(100)); // No accepted sample, no aging.
    let sent = 10 * MIN_RTT_WINDOW;
    rack.transmit(Seq(0), Seq(1000), sent, false);
    sack(&mut rack, &mut scoreboard, 1000, 1000, sent + 400, &[]);
    assert_eq!(rack.min_rtt, Some(400));
    assert_eq!(rack.ack_sample, Some(400));
    // The new path minimum is also the retransmission ambiguity threshold.
    rack.transmit(Seq(1000), Seq(2000), sent + 500, false);
    rack.transmit(Seq(1000), Seq(2000), sent + 600, true);
    let latest = rack.latest;
    sack(&mut rack, &mut scoreboard, 2000, 2000, sent + 999, &[]);
    assert_eq!(rack.latest, latest);
    assert_eq!(rack.ack_sample, None);
    assert_eq!(rack.min_rtt, Some(400));

    // Epoch arithmetic does not overflow at the clock's representable end.
    rack.sample(800, u64::MAX - 1);
    assert_eq!(rack.min_rtt, Some(800));
    rack.sample(700, u64::MAX);
    assert_eq!(rack.min_rtt, Some(700));
    rack.sample(0, u64::MAX);
    assert_eq!(rack.min_rtt, Some(0));
    assert_eq!(rack.reo_window(false, Some(u64::MAX)), 0);
}

#[test]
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
fn dsack_more_than_255_rounds_and_full_width_window_cap() {
    let mut rack = Rack::new().unwrap();
    let mut scoreboard = Scoreboard::new();
    rack.sample(4, 0);
    for round in 1..=400 {
        let ack = Seq(round * 1000);
        let high = ack.wrapping_add(1000);
        rack.acknowledge(ack, high, &mut scoreboard, 0, None, None, 1000, true);
        assert_eq!(rack.multiplier, u128::from(round) + 1);
        assert_eq!(
            rack.reo_window(false, Some(400)),
            u64::from(round + 1).min(400)
        );
        rack.acknowledge(ack, high, &mut scoreboard, 0, None, None, 1000, true);
        assert_eq!(rack.multiplier, u128::from(round) + 1);
    }
    for minimum in [1, 2, 3, 4, u64::MAX] {
        rack.min_rtt = Some(minimum);
        rack.multiplier = MAX_MULTIPLIER;
        assert_eq!(rack.reo_window(false, Some(u64::MAX)), u64::MAX);
        assert_eq!(rack.reo_window(true, Some(123)), 123);
        assert_eq!(rack.reo_window(false, None), 0);
        assert_eq!(rack.reo_window(false, Some(0)), 0);
    }
    rack.min_rtt = Some(3);
    rack.multiplier = 2;
    assert_eq!(rack.reo_window(false, Some(100)), 1);
    rack.multiplier = MAX_MULTIPLIER;
    rack.acknowledge(
        Seq(500_000),
        Seq(501_000),
        &mut scoreboard,
        0,
        None,
        None,
        1000,
        true,
    );
    assert_eq!(rack.multiplier, MAX_MULTIPLIER);
    for _ in 0..16 {
        rack.recovery_exit(false);
    }
    assert_eq!(rack.multiplier, 1);
}

#[test]
fn lost_selection_keeps_packet_boundary_and_charges_redundant_suffix() {
    for base in [Seq(1), Seq(u32::MAX - 499)] {
        for prefix in [0, 123] {
            let seq = |n: u32| base.wrapping_add(n);
            let mut rack = Rack::new().unwrap();
            let mut scoreboard = Scoreboard::new();
            rack.sample(100, 0);
            rack.transmit(base, seq(1000), 0, false);
            rack.transmit(seq(1000), seq(2000), 0, false);
            rack.rto(200, base, Some(100));
            let blocks = [(seq(999).0, seq(2000).0), (base.0, seq(prefix).0)];
            let blocks = &blocks[..if prefix == 0 { 1 } else { 2 }];
            assert_eq!(
                sack(&mut rack, &mut scoreboard, base.0, seq(2000).0, 300, blocks),
                1001 + prefix
            );
            assert_eq!(rack.pipe(), 0);
            assert_eq!(rack.counts().sacked, 1);
            let advice = scoreboard.ranges().to_vec();
            // Large credit must not reach the wholly SACKed next packet.
            assert_eq!(rack.lowest_lost(2000), Some((seq(prefix), seq(1000))));
            // MSS or congestion credit clips even the redundant suffix.
            assert_eq!(
                rack.lowest_lost(300),
                Some((seq(prefix), seq(prefix + 300)))
            );
            let (start, end) = rack.lowest_lost(1000).unwrap();
            rack.transmit(start, end, 400, true);
            assert_eq!(rack.pipe(), 1000 - prefix);
            assert_eq!(rack.lowest_lost(1000), None);
            assert_eq!(scoreboard.ranges(), advice);
            assert_eq!(
                sack(&mut rack, &mut scoreboard, base.0, seq(2000).0, 500, blocks),
                0
            );
            assert_eq!(rack.pipe(), 999 - prefix);
            assert_eq!(
                sack(
                    &mut rack,
                    &mut scoreboard,
                    seq(2000).0,
                    seq(2000).0,
                    600,
                    &[]
                ),
                999 - prefix
            );
            assert_eq!(rack.pipe(), 0);
            assert_eq!(rack.lowest_lost(1000), None);
        }
    }
}

#[test]
fn lost_selection_never_extends_past_transmitted_high() {
    for base in [Seq(1), Seq(u32::MAX - 499)] {
        let end = base.wrapping_add(777);
        let mut rack = Rack::new().unwrap();
        let mut scoreboard = Scoreboard::new();
        rack.transmit(base, end, 0, false);
        rack.rto(200, base, None);
        sack(
            &mut rack,
            &mut scoreboard,
            base.0,
            end.0,
            300,
            &[(base.wrapping_add(776).0, end.0)],
        );
        assert_eq!(rack.lowest_lost(1000), Some((base, end)));
    }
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
        let end = base.wrapping_add(1000);
        let mut rack = Rack::new().unwrap();
        let mut scoreboard = Scoreboard::new();
        rack.sample(100_000, 0);
        rack.transmit(base, end, 100_000, false);
        rack.transmit(base.wrapping_add(12), end, 300_000, true);
        assert!(!rack.intervals[0].retransmitted);
        assert!(rack.intervals[0].original_retransmitted());
        assert!(rack.intervals[1].retransmitted);
        assert_eq!(
            sack(
                &mut rack,
                &mut scoreboard,
                base.0,
                end.0,
                300_001,
                &[(base.0, end.0)]
            ),
            1000
        );
        assert_eq!(rack.ack_sample, None);
        assert_eq!(rack.latest, None);
        assert_eq!(rack.min_rtt, Some(100_000));
        assert!(!rack.detect(300_001, false, Some(100_000)));
        assert_eq!(rack.deadline, None);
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
        let mut rack = Rack::new().unwrap();
        let mut scoreboard = Scoreboard::new();
        let end = base.wrapping_add(2000);
        rack.transmit(base, base.wrapping_add(1000), 0, false);
        rack.transmit(base.wrapping_add(1000), end, 0, false);
        sack(
            &mut rack,
            &mut scoreboard,
            base.0,
            end.0,
            10,
            &[(base.wrapping_add(1999).0, end.0)],
        );
        assert_eq!(
            rack.tail_segment(1000),
            Some((base.wrapping_add(1000), end))
        );
        sack(
            &mut rack,
            &mut scoreboard,
            base.wrapping_add(1500).0,
            end.0,
            20,
            &[],
        );
        assert_eq!(
            rack.tail_segment(1000),
            Some((base.wrapping_add(1500), end))
        );
        assert_eq!(rack.tail_segment(300), Some((base.wrapping_add(1700), end)));
        rack.abandon(end);
        assert_eq!(rack.tail_segment(1000), None);
    }
}

#[test]
fn cumulative_reclamation_needs_no_split_capacity_or_advice() {
    for base in [Seq(10), Seq(u32::MAX - 5)] {
        let mut rack = Rack::with_capacity(3).unwrap();
        for i in 0..3 {
            rack.transmit(
                base.wrapping_add(4 * i),
                base.wrapping_add(4 * i + 4),
                100 + u64::from(i),
                false,
            );
        }
        rack.trim_cumulative(base.wrapping_add(2));
        assert!(rack.valid());
        assert_eq!(rack.intervals.len(), 3);
        assert_eq!(rack.intervals[0].start, base.wrapping_add(2));
        assert_eq!(
            original_packet(&rack, base.wrapping_add(2)),
            Some((base, base.wrapping_add(4), 100, false))
        );
        assert_eq!(rack.latest, None);
        assert_eq!(rack.ack_sample, None);
        rack.trim_cumulative(base.wrapping_add(4));
        rack.transmit(base.wrapping_add(12), base.wrapping_add(13), 200, false);
        assert!(rack.valid());
        assert_eq!(rack.intervals.len(), 3);
        assert_eq!(
            rack.head_transmission(base.wrapping_add(12)),
            Some((base.wrapping_add(13), 200))
        );
    }
}

#[test]
fn abandoned_ledger_cumulative_reclamation_waits_for_extended_boundary() {
    let base = Seq(u32::MAX - 3);
    let mut rack = Rack::with_capacity(1).unwrap();
    rack.transmit(base, base.wrapping_add(2), 100, false);
    rack.transmit(base.wrapping_add(2), base.wrapping_add(4), 200, false);
    assert!(!rack.valid()); // Explicit defensive capacity exhaustion.
    rack.trim_cumulative(base.wrapping_add(2));
    assert!(!rack.valid());
    rack.transmit(base.wrapping_add(4), base.wrapping_add(5), 300, false);
    rack.trim_cumulative(base.wrapping_add(4));
    assert!(!rack.valid());
    rack.trim_cumulative(base.wrapping_add(5));
    assert!(rack.valid());
    rack.transmit(base.wrapping_add(5), base.wrapping_add(6), 400, false);
    assert_eq!(
        rack.head_transmission(base.wrapping_add(5)),
        Some((base.wrapping_add(6), 400))
    );
    assert_eq!(rack.latest, None);
}

#[test]
fn interval_splits_wrap_unique_delivery_and_identity() {
    let base = u32::MAX - 1999;
    let mut rack = Rack::new().unwrap();
    let mut scoreboard = Scoreboard::new();
    for i in 0..3 {
        rack.transmit(
            Seq(base.wrapping_add(i * 1000)),
            Seq(base.wrapping_add((i + 1) * 1000)),
            0,
            false,
        );
    }
    let high = base.wrapping_add(3000);
    let block = [(base.wrapping_add(1111), base.wrapping_add(1555))];
    assert_eq!(
        sack(&mut rack, &mut scoreboard, base, high, 100, &block),
        444
    );
    assert_eq!(rack.counts().unacked, 3);
    assert_eq!(rack.counts().sacked, 0);
    assert_eq!(sack(&mut rack, &mut scoreboard, base, high, 101, &block), 0);
    assert_eq!(
        sack(
            &mut rack,
            &mut scoreboard,
            base.wrapping_add(1700),
            high,
            102,
            &[]
        ),
        1256
    );
    assert_eq!(rack.counts().unacked, 2);
    assert_eq!(rack.latest, Some((0, Seq(base.wrapping_add(1000)))));
    assert_eq!(rack.counts().sacked, 0);
    assert_eq!(sack(&mut rack, &mut scoreboard, high, high, 103, &[]), 1300);
    assert_eq!(rack.counts().unacked, 0);
}

#[test]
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
fn partial_delivery_waits_for_complete_transmission_across_wrap() {
    for base in [0u32, u32::MAX - 1357] {
        let seq = |offset| base.wrapping_add(offset);
        let mut rack = Rack::new().unwrap();
        let mut scoreboard = Scoreboard::new();
        for i in 0..3 {
            rack.transmit(Seq(seq(i * 1000)), Seq(seq((i + 1) * 1000)), 10, false);
        }
        assert_eq!(
            sack(
                &mut rack,
                &mut scoreboard,
                seq(0),
                seq(3000),
                110,
                &[(seq(2999), seq(3000))]
            ),
            1
        );
        assert_eq!(rack.latest, None);
        assert_eq!(rack.min_rtt, None);
        assert_eq!(rack.counts().sacked, 0);
        rack.detect(200, false, Some(100));
        assert_eq!(rack.lowest_lost(1000), None);
        assert_eq!(
            sack(
                &mut rack,
                &mut scoreboard,
                seq(0),
                seq(3000),
                210,
                &[(seq(2000), seq(3000))]
            ),
            999
        );
        assert_eq!(rack.latest, Some((10, Seq(seq(3000)))));
        assert_eq!(rack.min_rtt, Some(200));
        assert_eq!(rack.counts().sacked, 1);
        // Retransmission boundaries can cross original logical identities.
        rack.transmit(Seq(seq(500)), Seq(seq(1500)), 220, true);
        let latest = rack.latest;
        sack(
            &mut rack,
            &mut scoreboard,
            seq(0),
            seq(3000),
            420,
            &[(seq(1000), seq(1500))],
        );
        assert_eq!(rack.latest, latest);
        sack(
            &mut rack,
            &mut scoreboard,
            seq(0),
            seq(3000),
            421,
            &[(seq(500), seq(1500))],
        );
        assert_eq!(rack.latest, Some((220, Seq(seq(1500)))));
        assert_eq!(rack.counts().sacked, 1);
    }
}

#[test]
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
fn maximum_timer_remaining_and_lost_retransmission() {
    let mut rack = Rack::new().unwrap();
    let mut scoreboard = Scoreboard::new();
    rack.sample(100, 0);
    for (i, time) in [0, 10, 20].into_iter().enumerate() {
        rack.transmit(
            Seq(i as u32 * 1000),
            Seq((i as u32 + 1) * 1000),
            time,
            false,
        );
    }
    sack(&mut rack, &mut scoreboard, 0, 3000, 100, &[(2000, 3000)]);
    assert!(!rack.detect(100, false, Some(100)));
    assert_eq!(rack.deadline, Some(110));
    rack.detect(110, false, Some(100));
    assert_eq!(rack.counts().lost, 2);
    rack.transmit(Seq(0), Seq(1000), 125, true);
    rack.transmit(Seq(1000), Seq(2000), 126, true);
    assert_eq!((rack.counts().lost, rack.counts().retransmitted), (2, 2));
    sack(&mut rack, &mut scoreboard, 0, 3000, 226, &[(1000, 3000)]);
    assert!(rack.detect(226, true, Some(100)));
    assert_eq!(rack.lowest_lost(1000), Some((Seq(0), Seq(1000))));
    assert_eq!((rack.counts().lost, rack.counts().retransmitted), (1, 0));
    rack.transmit(Seq(0), Seq(1000), 227, true);
    assert_eq!((rack.counts().lost, rack.counts().retransmitted), (1, 1));
}

#[test]
fn retransmission_copy_windows_survive_splits_and_renew_on_commit() {
    for base in [0, u32::MAX - 1999] {
        let seq = |offset| Seq(base).wrapping_add(offset);
        let mut rack = Rack::new().unwrap();
        let mut scoreboard = Scoreboard::new();
        rack.sample(100, 0);
        for i in 0..4 {
            rack.transmit(seq(i * 1000), seq((i + 1) * 1000), 0, false);
            rack.transmit(seq(i * 1000), seq((i + 1) * 1000), 100 + u64::from(i), true);
        }
        sack(
            &mut rack,
            &mut scoreboard,
            base,
            seq(4000).0,
            201,
            &[(seq(1000).0, seq(2000).0)],
        );
        assert!(rack.detect(201, true, Some(100)));
        assert!(rack.intervals.iter().all(|r| !r.loss_response_pending()));
        // A split of an accounted, still outstanding copy stays accounted.
        assert!(rack.split(seq(2500)));
        sack(
            &mut rack,
            &mut scoreboard,
            base,
            seq(4000).0,
            203,
            &[(seq(1000).0, seq(2000).0), (seq(3000).0, seq(4000).0)],
        );
        assert!(!rack.detect(203, true, Some(100))); // Older third copy, later ACK.
        assert!(
            rack.intervals
                .iter()
                .filter(|r| r.start == seq(2000) || r.start == seq(2500))
                .all(|r| r.needs_retransmit && !r.loss_response_pending())
        );
        // Two successful replacements share the timestamp of the prior
        // detect call, but constitute new, unaccounted committed copies.
        rack.transmit(seq(0), seq(1000), 203, true);
        assert!(rack.split(seq(500)));
        assert!(
            rack.intervals
                .iter()
                .filter(|r| r.start == seq(0) || r.start == seq(500))
                .all(|r| r.loss_response_pending())
        );
        rack.transmit(seq(2000), seq(3000), 203, true);
        sack(
            &mut rack,
            &mut scoreboard,
            base,
            seq(4000).0,
            303,
            &[(seq(1000).0, seq(4000).0)],
        );
        assert!(rack.detect(303, true, Some(100)));
        assert!(!rack.detect(303, true, Some(100))); // Response is one-shot.
        // Partial retransmission renews just its successfully sent range.
        rack.transmit(seq(0), seq(500), 303, true);
        assert!(rack.intervals[0].loss_response_pending());
        assert!(!rack.intervals[1].loss_response_pending());
    }
}

#[test]
fn capacity_overflow_disables_inference_until_flight_is_acked() {
    for split_overflow in [false, true] {
        let mut rack = Rack::new().unwrap();
        let mut scoreboard = Scoreboard::new();
        for i in 0..CAPACITY as u32 {
            rack.transmit(Seq(i * 1000), Seq((i + 1) * 1000), 0, false);
        }
        let mut high = CAPACITY as u32 * 1000;
        if split_overflow {
            // A retransmission split past the allocated entries.
            rack.transmit(Seq(1111), Seq(1555), 1, true);
        } else {
            rack.transmit(Seq(high), Seq(high + 1000), 1, false);
            high += 1000;
        }
        assert!(!rack.valid());
        assert!(rack.intervals.len() <= CAPACITY);
        assert_eq!(rack.lowest_lost(1000), None);
        rack.transmit(Seq(high), Seq(high + 1000), 2, false);
        sack(&mut rack, &mut scoreboard, high, high + 1000, 101, &[]);
        assert!(!rack.valid());
        sack(
            &mut rack,
            &mut scoreboard,
            high + 1000,
            high + 1000,
            102,
            &[],
        );
        assert!(rack.valid());
        rack.transmit(Seq(high + 1000), Seq(high + 2000), 103, false);
        assert_eq!(rack.counts().unacked, 1);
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
    let mut rack = Rack::new().unwrap();
    let mut scoreboard = Scoreboard::new();
    rack.sample(100, 0);
    rack.transmit(Seq(0), Seq(1000), 0, false);
    rack.transmit(Seq(1000), Seq(2000), 999, false);
    rack.rto(1000, Seq(0), Some(100));
    assert_eq!(rack.counts().lost, 1);
    rack.transmit(Seq(0), Seq(1000), 1000, true);
    sack(&mut rack, &mut scoreboard, 1000, 2000, 1001, &[]);
    assert_eq!(rack.latest, None);
    assert_eq!(rack.ack_sample, None);
    assert_eq!(rack.counts().lost, 0);
    assert_eq!(rack.lowest_lost(1000), None);
}

#[test]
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
fn transmission_commit_updates_timestamp_and_clears_pending_loss() {
    let mut rack = Rack::new().unwrap();
    rack.transmit(Seq(0), Seq(1000), 10, false);
    assert_eq!(rack.intervals[0].sent, 10);
    assert!(!rack.intervals[0].retransmitted);
    assert!(!rack.intervals[0].needs_retransmit);
    rack.rto(20, Seq(0), None);
    assert!(rack.intervals[0].needs_retransmit);
    assert_eq!(rack.pipe(), 0);
    rack.transmit(Seq(0), Seq(1000), 30, true);
    assert_eq!(rack.intervals[0].sent, 30);
    assert!(rack.intervals[0].retransmitted);
    assert!(!rack.intervals[0].needs_retransmit);
    assert_eq!(rack.pipe(), 1000);
}

#[test]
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
fn retransmitted_ack_requires_min_rtt_and_matching_timestamp() {
    for (now, echo, valid) in [
        (399_999, 300, false), // Matching echo, but below minimum RTT.
        (400_000, 100, false), // Old original transmission echo.
        (400_000, 300, true),
    ] {
        let mut rack = Rack::new().unwrap();
        let mut scoreboard = Scoreboard::new();
        rack.sample(100_000, 0);
        rack.transmit(Seq(0), Seq(1000), 100_000, false);
        rack.transmit(Seq(0), Seq(1000), 300_000, true);
        assert_eq!(
            rack.acknowledge(
                Seq(1000),
                Seq(1000),
                &mut scoreboard,
                now,
                Some(echo),
                Some(TimestampGranularity::Milliseconds),
                1000,
                false,
            ),
            1000
        );
        assert_eq!(rack.latest, valid.then_some((300_000, Seq(1000))));
        assert_eq!(rack.ack_sample, None); // Karn exclusion, even when RACK qualifies.
        assert_eq!(rack.min_rtt, Some(100_000));
    }
}

#[test]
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
fn original_reordering_and_zero_window_rules() {
    let mut unknown = Rack::new().unwrap();
    assert_eq!(unknown.reo_window(false, None), 0);
    unknown.sample(100, 0);
    assert_eq!(unknown.reo_window(false, Some(100)), 25);
    assert_eq!(unknown.reo_window(true, Some(100)), 0);
    for retransmit in [false, true] {
        let mut rack = Rack::new().unwrap();
        let mut scoreboard = Scoreboard::new();
        rack.sample(100, 0);
        for i in 0..4 {
            rack.transmit(Seq(i * 1000), Seq((i + 1) * 1000), 0, false);
        }
        sack(&mut rack, &mut scoreboard, 0, 4000, 100, &[(1000, 4000)]);
        assert_eq!(rack.counts().sacked, 3);
        assert_eq!(rack.reo_window(false, Some(100)), 0);
        if retransmit {
            rack.transmit(Seq(0), Seq(1000), 110, true);
        }
        sack(&mut rack, &mut scoreboard, 1000, 4000, 210, &[]);
        assert_eq!(rack.reordering_seen, !retransmit);
        assert_eq!(
            rack.reo_window(false, Some(100)),
            if retransmit { 0 } else { 25 }
        );
        assert_eq!(
            rack.reo_window(true, Some(100)),
            if retransmit { 0 } else { 25 }
        );
    }
}

#[test]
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
fn equal_timestamp_tie_breaks_in_serial_sequence_space() {
    for base in [0u32, u32::MAX - 499] {
        let seq = |n| Seq(base.wrapping_add(n));
        let mut rack = Rack::new().unwrap();
        let mut scoreboard = Scoreboard::new();
        rack.transmit(seq(0), seq(1000), 10, false);
        rack.transmit(seq(1000), seq(2000), 10, false);
        sack(
            &mut rack,
            &mut scoreboard,
            base,
            seq(2000).0,
            110,
            &[(seq(1000).0, seq(2000).0)],
        );
        assert_eq!(rack.latest, Some((10, seq(2000))));
        rack.detect(134, false, Some(100));
        assert_eq!(rack.lowest_lost(1000), None);
        assert_eq!(rack.deadline, Some(135));
        rack.detect(135, false, Some(100));
        assert_eq!(rack.lowest_lost(1000), Some((seq(0), seq(1000))));
        // The older original can update the RTT but cannot regress the reference.
        sack(
            &mut rack,
            &mut scoreboard,
            seq(2000).0,
            seq(2000).0,
            210,
            &[],
        );
        assert_eq!(rack.latest, Some((10, seq(2000))));
        assert_eq!(rack.rtt, 200);
    }
}

#[test]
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
fn dsack_new_round_cap_and_sixteen_recovery_decay() {
    let mut rack = Rack::new().unwrap();
    let mut scoreboard = Scoreboard::new();
    rack.sample(100, 0);
    rack.transmit(Seq(1000), Seq(2000), 0, false);
    sack(&mut rack, &mut scoreboard, 1000, 2000, 100, &[(0, 1000)]);
    assert_eq!(rack.multiplier, 2);
    sack(&mut rack, &mut scoreboard, 1000, 2000, 101, &[(0, 1000)]);
    assert_eq!(rack.multiplier, 2);
    for high in [3000, 4000, 5000] {
        let ack = high - 1000;
        rack.transmit(Seq(ack), Seq(high), 102, false);
        sack(
            &mut rack,
            &mut scoreboard,
            ack,
            high,
            202,
            &[(ack - 1000, ack)],
        );
    }
    assert_eq!(rack.multiplier, 5);
    assert_eq!(rack.reo_window(false, Some(100)), 100); // Uncapped value is 125.
    for _ in 0..15 {
        rack.recovery_exit(false);
        assert_eq!(rack.multiplier, 5);
    }
    rack.recovery_exit(false);
    assert_eq!(rack.multiplier, 1);
    assert_eq!(rack.reo_window(false, Some(100)), 25);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-6.3
//= type=test
//= reason=Checks nonzero reordering window before/at age deadline and the first-outstanding exception.
//# Upon RTO timer expiration, RACK marks the first outstanding segment
//# as lost (since it was sent an RTO ago); for all the other segments,
//# RACK only marks the segment as lost if the time elapsed since the
//# segment was transmitted is at least the sum of the recent RTT and the
//# reordering window.
fn rto_nonzero_window_age_boundary_and_first_exception() {
    for now in [124, 125] {
        let mut rack = Rack::new().unwrap();
        rack.sample(100, 0);
        rack.reordering_seen = true;
        rack.transmit(Seq(0), Seq(1000), 124, false);
        rack.transmit(Seq(1000), Seq(2000), 0, false);
        rack.transmit(Seq(2000), Seq(3000), 100, false);
        assert_eq!(rack.reo_window(true, Some(100)), 25);
        rack.rto(now, Seq(0), Some(100));
        assert!(rack.intervals[0].needs_retransmit); // First: no age requirement.
        assert_eq!(rack.intervals[1].needs_retransmit, now == 125);
        assert!(!rack.intervals[2].needs_retransmit);
        assert_eq!(rack.deadline, None);
    }
}

#[test]
fn dsack_is_not_delivery_and_growth_is_bounded_per_round() {
    let mut rack = Rack::new().unwrap();
    let mut scoreboard = Scoreboard::new();
    rack.sample(100, 0);
    rack.transmit(Seq(1000), Seq(2000), 0, false);
    assert_eq!(
        sack(&mut rack, &mut scoreboard, 1000, 2000, 100, &[(0, 1000)]),
        0
    );
    assert_eq!(rack.reo_window(false, Some(100)), 50);
    sack(&mut rack, &mut scoreboard, 1000, 2000, 101, &[(0, 1000)]);
    assert_eq!(rack.reo_window(false, Some(100)), 50);
    for _ in 0..16 {
        rack.recovery_exit(false);
    }
    assert_eq!(rack.reo_window(false, Some(100)), 25);
}

fn sack_within(
    rack: &mut Rack,
    scoreboard: &mut Scoreboard,
    ack: u32,
    high: u32,
    blocks: &[(u32, u32)],
    bound: SplitBound,
) {
    let mut wire = [None; 4];
    for (slot, &block) in wire.iter_mut().zip(blocks) {
        *slot = Some(block);
    }
    let update = scoreboard.update(Seq(ack), Seq(high), &wire);
    rack.acknowledge_within(
        Seq(ack),
        Seq(high),
        scoreboard,
        100,
        None,
        None,
        1000,
        update.dsack,
        bound,
    );
}

fn segments(rack: &mut Rack, count: u32) {
    for i in 0..count {
        rack.transmit(Seq(i * 1000), Seq((i + 1) * 1000), 0, false);
        let selection = rack.departure_selection().unwrap();
        assert!(rack.commit_departure(selection, Seq(i * 1000), Seq((i + 1) * 1000), 0));
    }
}

// A SACK edge inside an entry splits it only while a split leaves the
// SPARE entries free: otherwise the entry stays whole and unmarked, the
// ledger stays valid, and the entry is marked once blocks cover all of it.
#[test]
fn split_refusals_at_capacity_leave_the_entry_whole_until_covered() {
    let mut rack = Rack::with_capacity(8).unwrap();
    let mut scoreboard = Scoreboard::with_capacity(8).unwrap();
    segments(&mut rack, 6);
    let bound = SplitBound::NONE;
    sack_within(&mut rack, &mut scoreboard, 0, 6000, &[(2500, 4000)], bound);
    assert!(rack.valid());
    assert_eq!(rack.split_refusals, 1);
    assert_eq!(rack.intervals.len(), 6);
    assert!(!rack.intervals[2].sacked);
    assert!(rack.intervals[3].sacked);
    // The refused entry still counts in flight whole.
    assert_eq!(rack.pipe(), 5000);
    sack_within(&mut rack, &mut scoreboard, 0, 6000, &[(2000, 4000)], bound);
    assert_eq!(rack.split_refusals, 1);
    assert!(rack.intervals[2].sacked);
    assert_eq!(rack.pipe(), 4000);
}

// Past the bound, as Linux's tcp_fragment, only the first outstanding and
// the last entry are split.
#[test]
fn split_refusals_past_the_bound_spare_the_first_and_last_entries() {
    let mut rack = Rack::with_capacity(64).unwrap();
    let mut scoreboard = Scoreboard::with_capacity(64).unwrap();
    segments(&mut rack, 6);
    let bound = SplitBound {
        queued: 1 << 20,
        limit: 0,
    };
    assert!(bound.refuses(rack.len()));
    sack_within(
        &mut rack,
        &mut scoreboard,
        0,
        6000,
        &[(500, 1000), (2500, 3000), (5000, 5500)],
        bound,
    );
    assert!(rack.valid());
    assert_eq!(rack.split_refusals, 1);
    assert_eq!(rack.intervals.len(), 8);
    let sacked: Vec<(u32, u32)> = rack
        .intervals
        .iter()
        .filter(|r| r.sacked)
        .map(|r| (r.start.0, r.end.0))
        .collect();
    assert_eq!(sacked, [(500, 1000), (5000, 5500)]);
    // A repeated block brings nothing fresh: the refused edge is not tried
    // again. Below the bound a new block's edges split.
    let below = SplitBound {
        queued: 0,
        limit: 1 << 20,
    };
    sack_within(&mut rack, &mut scoreboard, 0, 6000, &[(2500, 3000)], below);
    assert!(
        !rack
            .intervals
            .iter()
            .any(|r| r.sacked && r.start == Seq(2500))
    );
    sack_within(&mut rack, &mut scoreboard, 0, 6000, &[(3500, 4000)], below);
    assert_eq!(rack.split_refusals, 1);
    assert!(
        rack.intervals
            .iter()
            .any(|r| r.sacked && r.start == Seq(3500))
    );
}

// The entries at which, with nothing queued, the bound starts refusing:
// usage / 2 > limit + 128 KiB.
#[test]
fn split_bound_entries_are_where_refusal_begins() {
    for limit in [0, 1, 65536, 4 << 20] {
        let bound = SplitBound { queued: 0, limit };
        let entries = SplitBound::entries(limit);
        assert!(bound.refuses(entries));
        assert!(!bound.refuses(entries - 1));
    }
}

#[test]
fn min_rtt_incremental_matches_full_recompute() {
    for units_per_second in [1_000_000_u64, 1_000_000_000_u64] {
        let timebase = CallerTimebase {
            units_per_second,
            ..CallerTimebase::default()
        };
        let mut rack = Rack::with_timebase(16, timebase).unwrap();
        let bucket_ticks = timebase.ticks_from_us(MIN_RTT_BUCKET);
        let mut state = 0x243f_6a88_85a3_08d3_u64 ^ units_per_second;
        let mut next = || {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            state.wrapping_mul(0x2545_f491_4f6c_dd1d)
        };
        let mut now = 0_u64;
        for step in 0..400 {
            let delta = match next() % 8 {
                0 => 0,                                  // identical timestamp
                1 => bucket_ticks / 4,                   // within same epoch
                2 => bucket_ticks,                       // +1 epoch
                3 => bucket_ticks * 2,                   // +2 epochs
                4 => bucket_ticks * 4,                   // +4 epochs (window expires)
                5 => bucket_ticks * 9 + next() % 10_000, // large jump
                6 => {
                    // backwards timestamp (earlier epoch or same epoch)
                    now = now.saturating_sub(bucket_ticks * (1 + next() % 3));
                    0
                }
                _ => next() % (bucket_ticks / 2 + 1),
            };
            now = now.saturating_add(delta);
            let rtt = 1 + next() % 50_000;
            rack.sample(rtt, now);
            let epoch = timebase.us_from_ticks(now) / MIN_RTT_BUCKET;
            let expected = rack
                .min_rtt_buckets
                .iter()
                .flatten()
                .filter(|&&(time, _)| time <= epoch && epoch - time < 4)
                .map(|&(_, value)| value)
                .min();
            assert_eq!(
                rack.min_rtt(),
                expected,
                "units={units_per_second} step={step} now={now} epoch={epoch}"
            );
        }
    }
}

#[test]
fn locate_tail_shortcut_matches_binary_search() {
    let reference_locate = |rack: &Rack, seq: Seq| -> usize {
        let Some(base) = rack.intervals.first().map(|r| r.start) else {
            return 0;
        };
        let target = seq.distance_from(base);
        if target >= 1 << 31 {
            return 0;
        }
        let (mut low, mut high) = (0, rack.intervals.len());
        while low < high {
            let mid = (low + high) / 2;
            if rack.intervals[mid].end.distance_from(base) <= target {
                low = mid + 1;
            } else {
                high = mid;
            }
        }
        low
    };

    // Empty ledger.
    let mut rack = Rack::with_capacity(16).unwrap();
    for probe in [Seq(0), Seq(1), Seq(u32::MAX)] {
        assert_eq!(rack.locate(probe), 0);
    }

    // 1-element and multi-element ledgers across u32 wraparound.
    let base = Seq(u32::MAX - 250);
    let spans = [(0_u32, 100_u32), (100, 200), (200, 350), (400, 520)];
    for count in [1, 2, 4] {
        rack = Rack::with_capacity(16).unwrap();
        for (idx, &(s, e)) in spans[..count].iter().enumerate() {
            rack.transmit(
                base.wrapping_add(s),
                base.wrapping_add(e),
                10 + idx as u64,
                false,
            );
        }
        let mut probes = alloc::vec![
            Seq(base.0.wrapping_sub(100)),
            Seq(base.0.wrapping_sub(1)),
            base.wrapping_add(spans[count - 1].1 + 1),
            base.wrapping_add(spans[count - 1].1 + 500),
        ];
        for &(s, e) in &spans[..count] {
            probes.push(base.wrapping_add(s.saturating_sub(1)));
            probes.push(base.wrapping_add(s));
            probes.push(base.wrapping_add((s + e) / 2));
            probes.push(base.wrapping_add(e - 1));
            probes.push(base.wrapping_add(e));
        }
        for seq in probes {
            assert_eq!(
                rack.locate(seq),
                reference_locate(&rack, seq),
                "count={count} seq={seq:?}"
            );
        }
    }
}

#[test]
fn single_interval_departure_fast_path_and_empty_clean_ack() {
    let mut rack = Rack::with_capacity(16).unwrap();
    let mut scoreboard = Scoreboard::new();

    // Empty valid ledger takes the clean-on-ACK fast path cleanly.
    let empty_ack = rack.acknowledge(
        Seq(100),
        Seq(100),
        &mut scoreboard,
        5,
        None,
        None,
        1000,
        false,
    );
    assert_eq!(empty_ack, 0);

    // Seed short_mss = 1000 so a 500-byte transmission is short and 1000-byte is not.
    assert!(!rack.has_short_transmission(1000));
    rack.transmit(Seq(100), Seq(600), 10, false);
    let sel1 = rack.departure_selection().unwrap();
    // Single-interval validate_departure covered shortcut: boundaries and mismatches.
    assert!(rack.validate_departure(sel1, Seq(100), Seq(600), 10));
    assert!(rack.validate_departure(sel1, Seq(200), Seq(500), 12));
    assert!(!rack.validate_departure(sel1, Seq(99), Seq(600), 10));
    assert!(!rack.validate_departure(sel1, Seq(100), Seq(601), 10));
    assert!(!rack.validate_departure(sel1, Seq(100), Seq(600), 9));
    // Commit single short interval via fast path.
    assert!(rack.commit_departure(sel1, Seq(100), Seq(600), 11));
    assert!(!rack.validate_departure(sel1, Seq(100), Seq(600), 11));
    assert!(rack.has_short_transmission(1000));
    assert_eq!(rack.diagnostic_packet_counts().unacked, 1);

    // Add a full-sized second interval; commit via fast path (non-short).
    rack.transmit(Seq(600), Seq(1600), 20, false);
    let sel2 = rack.departure_selection().unwrap();
    assert!(rack.commit_departure(sel2, Seq(600), Seq(1600), 20));
    assert_eq!(rack.tally.short, 1);
    assert_eq!(rack.diagnostic_packet_counts().unacked, 2);

    // Retransmit the first interval as a whole interval (DELIVERY_END stays true,
    // DIAGNOSTIC_LOST flips true -> false, DIAGNOSTIC_RETRY flips false -> true).
    rack.mark_head_lost();
    assert!(!rack.has_short_transmission(400));
    assert!(rack.has_short_transmission(600)); // 500 < 600 so 1 short
    rack.transmit(Seq(100), Seq(600), 30, true);
    let retry1 = rack.departure_selection().unwrap();
    assert!(rack.commit_departure(retry1, Seq(100), Seq(600), 31));
    assert_eq!(rack.tally.short, 1);
    assert_eq!(rack.diagnostic_packet_counts().retransmitted, 1);
    assert_eq!(rack.diagnostic_packet_counts().unacked, 2);

    // Retransmit both intervals as one larger selection [100, 1600) (transmission_len = 1500,
    // not short under short_mss = 1000), then commit only the first interval [100, 600)
    // (len = 500 < 1000): takes the fast path and flips tally.short 0 -> 1.
    assert!(rack.has_short_transmission(1000));
    rack.transmit(Seq(100), Seq(1600), 40, true);
    assert_eq!(rack.tally.short, 0);
    let retry_both = rack.departure_selection().unwrap();
    assert!(rack.commit_departure(retry_both, Seq(100), Seq(600), 41));
    assert_eq!(rack.tally.short, 1);
    assert!(rack.commit_departure(retry_both, Seq(600), Seq(1600), 42));
    assert_eq!(rack.tally.short, 1);
    assert_eq!(rack.diagnostic_packet_counts().unacked, 2);
    assert_eq!(rack.diagnostic_packet_counts().retransmitted, 2);
}

#[test]
fn super_segment_gso_commit_originals_and_fresh_group_segments() {
    let mut rack = Rack::with_capacity(32).unwrap();
    let base = Seq(u32::MAX - 4096);
    let mss: u32 = 1000;

    // fresh_group_segments bounds the group by fresh_room() (so every segment
    // pre-reserves a split slot in capacity) and by u16::MAX when gso_size <= u16::MAX.
    assert_eq!(rack.fresh_room(), 32 - SPARE);
    assert_eq!(rack.fresh_group_segments(mss, 64), 32 - SPARE);
    assert_eq!(rack.fresh_group_segments(mss, 10), 10);
    assert_eq!(
        rack.fresh_group_segments(u32::from(u16::MAX) + 1, 64),
        rack.fresh_room().min(64)
    );

    // 1) record_submitted_group on empty ledger: O(1) Single super-segment (8 full segs + 1 short tail).
    let g1_end = base.wrapping_add(8 * mss + 400);
    assert!(rack.record_submitted_group(base, g1_end, mss, 100, true));
    assert_eq!(rack.physical_len(), 1);
    assert_eq!(rack.len(), 9);
    assert_eq!(rack.pipe(), 8400);
    assert_eq!(rack.packet_counts().unacked, 9);
    assert_eq!(rack.diagnostic_packet_counts().unacked, 9);
    assert!(rack.has_short_transmission(mss));
    assert_eq!(
        rack.head_transmission(base),
        Some((base.wrapping_add(mss), 100))
    );
    assert_eq!(
        rack.tail_segment(mss),
        Some((base.wrapping_add(8 * mss), g1_end))
    );

    // 2) Second contiguous record_submitted_group settles the first and stays in originals.
    let g2_end = g1_end.wrapping_add(6 * mss);
    assert!(rack.record_submitted_group(g1_end, g2_end, mss, 110, false));
    assert_eq!(rack.physical_len(), 2);
    assert_eq!(rack.len(), 15);
    assert_eq!(rack.intervals.originals, 2);
    assert_eq!(rack.pipe(), 14_400);
    assert_eq!(rack.packet_counts().unacked, 15);
    assert_eq!(rack.diagnostic_packet_counts().unacked, 15);
    assert!(rack.has_short_transmission(mss));
    assert_eq!(rack.tally.short, 1);

    // 3) commit_validated_group on a fresh reserved selection commits O(1) and extends originals.
    let g3_end = g2_end.wrapping_add(10 * mss);
    rack.transmit(g2_end, g3_end, 120, false);
    let sel = rack.departure_selection().unwrap();
    // Commit first 4 segments out of the 10-segment selection -> 1 split, originals advances to 3.
    let g3_mid = g2_end.wrapping_add(4 * mss);
    assert!(rack.validate_departure_group(sel, g2_end, mss, 4 * mss as usize, 125));
    rack.commit_validated_group(sel, g2_end, mss, 4 * mss as usize, 125);
    assert_eq!(rack.physical_len(), 4); // g1, g2, g3_prefix (4 segs), g3_suffix (uncommitted)
    assert_eq!(rack.len(), 20); // 9 + 6 + 4 + 1 uncommitted suffix
    assert_eq!(rack.intervals.originals, 3);
    // Commit the remaining 6 segments -> whole tail fast path, originals advances to 4.
    assert!(rack.validate_departure_group(sel, g3_mid, mss, 6 * mss as usize, 126));
    rack.commit_validated_group(sel, g3_mid, mss, 6 * mss as usize, 126);
    assert_eq!(rack.physical_len(), 4);
    assert_eq!(rack.len(), 25);
    assert_eq!(rack.intervals.originals, 4);
    assert_eq!(rack.packet_counts().unacked, 25);
    assert_eq!(rack.diagnostic_packet_counts().unacked, 25);
    assert_eq!(rack.pipe(), 24_400);

    // When fresh_room() == 0, fresh_group_segments returns 0.
    let mut full = Rack::with_capacity(4 + SPARE).unwrap();
    assert!(full.record_submitted_group(Seq(0), Seq(4000), 1000, 10, true));
    assert_eq!(full.physical_len(), 1);
    assert_eq!(full.len(), 4);
    assert_eq!(full.fresh_room(), 0);
    assert_eq!(full.fresh_group_segments(1000, 16), 0);
}

#[test]
fn super_segment_partial_ack_aligned_in_place_and_mid_segment_split() {
    let mss: u32 = 1000;
    let base = Seq(10_000);
    let mut scoreboard = Scoreboard::new();

    // 1) Segment-aligned partial ACK on Single super-segment: settles and trims in place,
    // keeping physical_len() == 1 and originals == 1 while preserving departure_selection().
    let mut rack = Rack::with_capacity(16).unwrap();
    let g1_end = base.wrapping_add(8 * mss);
    assert!(rack.record_submitted_group(base, g1_end, mss, 100, true));
    let sel_before = rack.departure_selection().unwrap();
    let ack1 = base.wrapping_add(3 * mss);
    let fast1 = rack
        .in_order_ack(base, ack1, g1_end, true, false)
        .expect("segment-aligned partial ACK on Single super-segment takes SinglePartial");
    let delivered = rack.acknowledge_in_order(
        fast1,
        ack1,
        g1_end,
        &mut scoreboard,
        200,
        None,
        None,
        mss,
        false,
    );
    assert_eq!(delivered, 3 * mss);
    assert_eq!(rack.physical_len(), 1);
    assert_eq!(rack.len(), 5);
    assert_eq!(rack.intervals.originals, 1);
    assert_eq!(rack.delivered_segments, 3);
    assert_eq!(rack.packet_counts().unacked, 5);
    assert_eq!(rack.pipe(), 5 * mss);
    assert_eq!(rack.departure_selection(), Some(sel_before));

    // 2) Add a second super-segment; segment-aligned ACK crossing into the second super-segment
    // uses PrefixTrim (drops group 1, trims group 2 in place, keeps originals == 1).
    let g2_end = g1_end.wrapping_add(6 * mss);
    assert!(rack.record_submitted_group(g1_end, g2_end, mss, 210, true));
    assert_eq!(rack.physical_len(), 2);
    assert_eq!(rack.len(), 11);
    assert_eq!(rack.intervals.originals, 2);
    let ack2 = g1_end.wrapping_add(2 * mss);
    let fast2 = rack
        .in_order_ack(ack1, ack2, g2_end, true, false)
        .expect("segment-aligned partial ACK across super-segments takes PrefixTrim");
    let delivered = rack.acknowledge_in_order(
        fast2,
        ack2,
        g2_end,
        &mut scoreboard,
        300,
        None,
        None,
        mss,
        false,
    );
    assert_eq!(delivered, 7 * mss);
    assert_eq!(rack.physical_len(), 1);
    assert_eq!(rack.len(), 4);
    assert_eq!(rack.intervals.originals, 1);
    assert_eq!(rack.delivered_segments, 10);
    assert_eq!(rack.packet_counts().unacked, 4);
    assert_eq!(rack.pipe(), 4 * mss);

    // 3) Mid-segment unaligned partial ACK inside the remaining 4-segment super-segment:
    // lazy-splits only the straddling segment, keeping the 3 untouched tail segments as 1 super-segment.
    let ack3 = ack2.wrapping_add(450);
    assert!(rack.in_order_ack(ack2, ack3, g2_end, true, false).is_none());
    let delivered = rack.acknowledge(ack3, g2_end, &mut scoreboard, 350, None, None, mss, false);
    assert_eq!(delivered, 450);
    assert_eq!(rack.physical_len(), 2); // [ack2+450..ack2+1000) partial + [ack2+1000..g2_end) 3-seg super
    assert_eq!(rack.len(), 4);
    assert_eq!(rack.delivered_segments, 10); // partial segment not completed yet
    assert_eq!(rack.packet_counts().unacked, 4);
    assert_eq!(rack.pipe(), 4 * mss - 450);

    // Finish the partial segment + 1 full segment -> remaining 2 segments still 1 super-segment.
    let ack4 = ack2.wrapping_add(2 * mss);
    let delivered = rack.acknowledge(ack4, g2_end, &mut scoreboard, 360, None, None, mss, false);
    assert_eq!(delivered, 2 * mss - 450);
    assert_eq!(rack.physical_len(), 1);
    assert_eq!(rack.len(), 2);
    assert_eq!(rack.delivered_segments, 12);
    assert_eq!(rack.packet_counts().unacked, 2);
    assert_eq!(rack.pipe(), 2 * mss);
}

#[test]
fn super_segment_sack_mid_group_lazy_split_and_bound() {
    let mss: u32 = 1000;
    let base = Seq(50_000);
    let end = base.wrapping_add(8 * mss);

    // 1) Segment-aligned SACK hole in the middle of an 8-segment super-segment:
    // splits into 3 physical intervals (prefix 2-seg, sacked 3-seg, suffix 3-seg), NOT 8!
    let mut rack = Rack::with_capacity(16).unwrap();
    let mut scoreboard = Scoreboard::new();
    assert!(rack.record_submitted_group(base, end, mss, 100, true));
    let s1 = base.wrapping_add(2 * mss);
    let s2 = base.wrapping_add(5 * mss);
    scoreboard.update(base, end, &[Some((s1.0, s2.0)), None, None, None]);
    let delivered = rack.acknowledge(base, end, &mut scoreboard, 200, None, None, mss, false);
    assert_eq!(delivered, 3 * mss);
    assert_eq!(rack.physical_len(), 3);
    assert_eq!(rack.len(), 8);
    assert_eq!(rack.delivered_segments, 3);
    assert_eq!(rack.packet_counts().unacked, 8);
    assert_eq!(rack.packet_counts().sacked, 3);
    assert_eq!(rack.pipe(), 5 * mss);
    assert!(!rack.reordering_seen); // first SACK sets fack; reordering needs delivery below fack

    // Mark losses with 3-dup-ACK threshold: prefix [0, 2) becomes lost (2 segments in 1 entry).
    let lost = rack.mark_scoreboard_losses(&scoreboard, 3);
    assert!(lost);
    assert_eq!(rack.packet_counts().lost, 2);
    assert_eq!(rack.tally.lost, 2);
    assert_eq!(rack.lowest_lost(mss), Some((base, base.wrapping_add(mss))));

    // Delivering segment 0 below RACK.fack sets reordering_seen (RFC 8985 §6.2).
    let ack_seg0 = base.wrapping_add(mss);
    scoreboard.update(ack_seg0, end, &[Some((s1.0, s2.0)), None, None, None]);
    let d_reo = rack.acknowledge(ack_seg0, end, &mut scoreboard, 210, None, None, mss, false);
    assert_eq!(d_reo, mss);
    assert!(rack.reordering_seen);

    // 2) Mid-segment SACK edge inside segment 3 of an 8-segment super-segment:
    // splits only segment 3 while keeping prefix [0, 3) and suffix [4, 8) as super-segments.
    let mut rack2 = Rack::with_capacity(16).unwrap();
    let mut sb2 = Scoreboard::new();
    assert!(rack2.record_submitted_group(base, end, mss, 100, true));
    let mid_left = base.wrapping_add(3 * mss + 400);
    let mid_right = base.wrapping_add(4 * mss);
    sb2.update(
        base,
        end,
        &[Some((mid_left.0, mid_right.0)), None, None, None],
    );
    let delivered2 = rack2.acknowledge(base, end, &mut sb2, 200, None, None, mss, false);
    assert_eq!(delivered2, 600);
    // [0..3000) 3-seg super, [3000..3400) unsacked, [3400..4000) sacked, [4000..8000) 4-seg super
    assert_eq!(rack2.physical_len(), 4);
    assert_eq!(rack2.len(), 9);
    assert_eq!(rack2.packet_counts().unacked, 8);
    assert_eq!(rack2.packet_counts().sacked, 0); // segment 3 only partially sacked
    assert_eq!(rack2.pipe(), 8 * mss - 600);

    // 3) SplitBound refusal: segment-aligned SACK edges on interior super-segments
    // are pre-reserved wire boundaries (0 refusals), while mid-segment SACK edges
    // inside interior segments are refused by SplitBound just like scalar Rack.
    let mut tight = Rack::with_capacity(20).unwrap();
    let mut sb3 = Scoreboard::new();
    let mid_start = base.wrapping_add(4 * mss);
    let tail_start = base.wrapping_add(8 * mss);
    let total_end = base.wrapping_add(12 * mss);
    assert!(tight.record_submitted_group(base, mid_start, mss, 100, true));
    assert!(tight.record_submitted_group(mid_start, tail_start, mss, 105, true));
    assert!(tight.record_submitted_group(tail_start, total_end, mss, 110, true));
    let bound = SplitBound {
        queued: 1 << 20,
        limit: 0,
    };
    assert!(bound.refuses(tight.len()));
    // Mid-segment interior SACK inside segment 5 ([mid_start + 1300, mid_start + 1800)): refused!
    let sub_l = mid_start.wrapping_add(mss + 300);
    let sub_r = mid_start.wrapping_add(mss + 800);
    sb3.update(
        base,
        total_end,
        &[Some((sub_l.0, sub_r.0)), None, None, None],
    );
    let delivered3 = tight.acknowledge_within(
        base, total_end, &mut sb3, 200, None, None, mss, false, bound,
    );
    assert_eq!(delivered3, 0);
    assert_eq!(tight.physical_len(), 3);
    assert!(tight.split_refusals > 0);
    // Segment-aligned SACK [mid_start + mss, mid_start + 3*mss) still succeeds cleanly!
    let refusals_before = tight.split_refusals;
    let hole_l = mid_start.wrapping_add(mss);
    let hole_r = mid_start.wrapping_add(3 * mss);
    sb3.update(
        base,
        total_end,
        &[Some((hole_l.0, hole_r.0)), None, None, None],
    );
    let delivered4 = tight.acknowledge_within(
        base, total_end, &mut sb3, 205, None, None, mss, false, bound,
    );
    assert_eq!(delivered4, 2 * mss);
    assert_eq!(tight.split_refusals, refusals_before);
    assert_eq!(tight.packet_counts().sacked, 2);
}

#[test]
fn super_segment_retransmit_split_and_retry_undo() {
    let mss: u32 = 1000;
    let base = Seq(80_000);
    let end = base.wrapping_add(6 * mss);

    let mut rack = Rack::with_capacity(16).unwrap();
    assert!(rack.record_submitted_group(base, end, mss, 100, true));
    assert_eq!(rack.physical_len(), 1);
    assert_eq!(rack.len(), 6);

    // RTO marks all 6 segments of the super-segment lost without splitting it.
    rack.rto(200, base, Some(100));
    assert_eq!(rack.physical_len(), 1);
    assert_eq!(rack.len(), 6);
    assert_eq!(rack.tally.lost, 6);
    assert_eq!(rack.packet_counts().lost, 6);
    assert_eq!(rack.pipe(), 0);
    assert_eq!(rack.lowest_lost(mss), Some((base, base.wrapping_add(mss))));

    // Retransmit segment 0 only: retry_undo succeeds directly on the super-segment,
    // and transmitting [seg0] splits only segment 0 off the 6-segment super-segment.
    let seg0_end = base.wrapping_add(mss);
    let undo = rack.retry_undo(base, seg0_end).unwrap();
    rack.transmit(base, seg0_end, 200, true);
    let sel = rack.departure_selection().unwrap();
    assert_eq!(rack.physical_len(), 2); // seg0 (scalar) + seg1..5 (5-seg super-segment)
    assert_eq!(rack.len(), 6);
    assert_eq!(rack.tally.lost, 5);
    assert_eq!(rack.packet_counts().retransmitted, 1);
    assert_eq!(
        original_packet(&rack, base),
        Some((base, seg0_end, 100, true))
    );
    assert_eq!(
        original_packet(&rack, seg0_end),
        Some((seg0_end, seg0_end.wrapping_add(mss), 100, false))
    );

    // cancel_retry restores segment 0 cleanly before commit.
    assert!(rack.cancel_retry(sel, undo));
    assert_eq!(rack.tally.lost, 6);
    assert_eq!(rack.packet_counts().retransmitted, 0);
    assert_eq!(
        original_packet(&rack, base),
        Some((base, seg0_end, 100, false))
    );

    // Retransmit interior segment 2 [base+2000, base+3000): splits only segment 2
    // while keeping [1000..2000) and [3000..6000) compressed.
    let seg2_start = base.wrapping_add(2 * mss);
    let seg2_end = base.wrapping_add(3 * mss);
    rack.transmit(seg2_start, seg2_end, 250, true);
    let sel2 = rack.departure_selection().unwrap();
    assert!(rack.commit_departure(sel2, seg2_start, seg2_end, 255));
    assert_eq!(rack.physical_len(), 4); // seg0, seg1, seg2 (retrans), seg3..5 (3-seg super)
    assert_eq!(rack.len(), 6);
    assert_eq!(rack.tally.lost, 5);
    assert_eq!(rack.packet_counts().retransmitted, 1);
    assert_eq!(rack.pipe(), mss);

    // Multi-segment retransmit spanning segments 3..5 expands cleanly and keeps
    // per-segment original wire identities intact.
    let seg3_start = base.wrapping_add(3 * mss);
    let seg5_end = base.wrapping_add(5 * mss);
    rack.transmit(seg3_start, seg5_end, 300, true);
    let sel3 = rack.departure_selection().unwrap();
    assert!(rack.commit_departure(sel3, seg3_start, seg5_end, 305));
    assert_eq!(rack.tally.lost, 3);
    assert_eq!(rack.packet_counts().retransmitted, 3);
    assert_eq!(rack.pipe(), 3 * mss);
    assert_eq!(
        original_packet(&rack, seg3_start),
        Some((seg3_start, seg3_start.wrapping_add(mss), 100, true))
    );
    assert_eq!(
        original_packet(&rack, seg3_start.wrapping_add(mss)),
        Some((seg3_start.wrapping_add(mss), seg5_end, 100, true))
    );
}

#[test]
fn full_capacity_rack_super_segment_loss_preserves_per_mss_granularity() {
    let mss: u32 = 1000;
    let base = Seq(100_000);

    // 1) mark_head_lost() at 100% full capacity (len == capacity): must mark ONLY segment 0 lost!
    {
        let mut rack = Rack::with_capacity(8).unwrap();
        let end = base.wrapping_add(8 * mss);
        assert!(rack.record_submitted_group(base, end, mss, 100, true));
        assert_eq!(rack.len(), rack.capacity()); // 100% full logical capacity
        assert_eq!(rack.physical_len(), 1);
        rack.mark_head_lost();
        assert_eq!(rack.physical_len(), 2); // seg 0 split off; segs 1..8 remain super-segment
        assert_eq!(rack.len(), 8);
        assert_eq!(rack.packet_counts().lost, 1);
        assert_eq!(rack.tally.lost, 1);
        assert_eq!(rack.pipe(), 7 * mss);
        assert_eq!(rack.lowest_lost(mss), Some((base, base.wrapping_add(mss))));
    }

    // 2) rto() at 100% full capacity when now < sent + rtt + reo_window:
    // RFC 8985 §6.3 marks ONLY segment 0 (at ack) lost, never the remaining 7 segments!
    {
        let mut rack = Rack::with_capacity(8).unwrap();
        let mut sb = Scoreboard::new();
        let end = base.wrapping_add(8 * mss);
        assert!(rack.record_submitted_group(base, end, mss, 100, true));
        // Seed RTT sample = 500 via SACK of segment 7, then refill so rack is 100% full.
        let s7 = base.wrapping_add(7 * mss);
        sb.update(base, end, &[Some((s7.0, end.0)), None, None, None]);
        assert_eq!(
            rack.acknowledge(base, end, &mut sb, 600, None, None, mss, false),
            mss
        );
        assert_eq!(rack.len(), rack.capacity()); // 8 == 8 (full!)
        assert_eq!(rack.physical_len(), 2); // [0..7000) 7-seg super + [7000..8000) sacked
        // RTO at t = 400 (< sent 100 + rtt 500): ONLY seg 0 at `base` is lost!
        rack.rto(400, base, Some(500));
        assert_eq!(rack.packet_counts().lost, 1);
        assert_eq!(rack.tally.lost, 1);
        assert_eq!(rack.pipe(), 7 * mss);
        assert_eq!(rack.lowest_lost(mss), Some((base, base.wrapping_add(mss))));
    }

    // 3) detect() at 100% full capacity when latest.1 sits mid-super-segment:
    // must split and mark ONLY segments strictly below latest.1 lost!
    {
        let mut rack = Rack::with_capacity(8).unwrap();
        let mut sb = Scoreboard::new();
        let end = base.wrapping_add(8 * mss);
        assert!(rack.record_submitted_group(base, end, mss, 100, true));
        assert_eq!(rack.len(), rack.capacity()); // 8 == 8 (full!)
        // SACK segments [3, 6) so latest = (100, base + 6000) and RTT = 50.
        let s3 = base.wrapping_add(3 * mss);
        let s6 = base.wrapping_add(6 * mss);
        sb.update(base, end, &[Some((s3.0, s6.0)), None, None, None]);
        assert_eq!(
            rack.acknowledge(base, end, &mut sb, 150, None, None, mss, false),
            3 * mss
        );
        assert_eq!(rack.len(), rack.capacity()); // still 8 == 8 (full!)
        // Reset SACK via RTO at t=110 (only seg 0 lost, latest stays (100, base+6000)),
        // then create a fresh 7-seg unsacked super-segment scenario where latest.1 = base+4000:
        let mut rack_d = Rack::with_capacity(8).unwrap();
        let mut sb_d = Scoreboard::new();
        let end_d = base.wrapping_add(8 * mss);
        assert!(rack_d.record_submitted_group(base, end_d, mss, 100, true));
        // SACK segments [4, 7) (3 segs) -> reo_window = 0, latest = (100, base + 7000), rtt = 50.
        let s4 = base.wrapping_add(4 * mss);
        let s7 = base.wrapping_add(7 * mss);
        sb_d.update(base, end_d, &[Some((s4.0, s7.0)), None, None, None]);
        assert_eq!(
            rack_d.acknowledge(base, end_d, &mut sb_d, 150, None, None, mss, false),
            3 * mss
        );
        // Now clear SACKs with RTO at t=110? Better: SACK [3, 4) of an 8-seg group, then
        // re-mark via detect on a super-segment whose end > latest.1:
        // Put latest = (100, base + 4000) via SACK of [3, 4), then renege with rto(110)
        // followed by a fresh 1-seg-unsacked check, OR test directly with 2 groups:
        // Group A [0..4000) at t=100, SACK [3000..4000) at t=150 -> latest=(100, 4000), rtt=50.
        // Instead, test detect() directly on an 8-seg super-segment after RTO clears SACK:
        // rack_d has [0..4000) unsacked, [4000..7000) sacked, [7000..8000) unsacked.
        // At t=150 (now == sent 100 + rtt 50 + reo_wnd 0): detect() marks ONLY [0..4000) lost
        // (4 segs), NOT [7000..8000)!
        assert_eq!(rack_d.len(), rack_d.capacity()); // 8 == 8 (full!)
        assert!(!rack_d.detect(150, false, Some(50)));
        assert_eq!(rack_d.packet_counts().lost, 4);
        assert_eq!(rack_d.tally.lost, 4);
        assert_eq!(rack_d.pipe(), mss); // seg 7 [7000..8000) stays in flight, NOT lost!
        // Now test detect() splitting a single super-segment mid-group at full capacity:
        // Start with 8-seg super-segment [0..8000) at t=100, SACK [3000..4000) at t=150
        // (sets latest=(100, 4000), rtt=50), then RTO at t=110 (clears SACK, marks seg 0 lost,
        // keeps segs [1..8) as 7-seg super-segment? No, rto clears SACK on already-split [0..3), [3..4), [4..8)).
        // Construct a single 8-seg super-segment with latest = (100, base + 3000) directly at full capacity:
        let mut rack_mid = Rack::with_capacity(8).unwrap();
        assert!(rack_mid.record_submitted_group(base, end_d, mss, 100, true));
        rack_mid.latest = Some((100, base.wrapping_add(3 * mss)));
        rack_mid.rtt = 50;
        assert_eq!(rack_mid.len(), rack_mid.capacity()); // 8 == 8 (full!)
        assert_eq!(rack_mid.physical_len(), 1);
        assert!(!rack_mid.detect(200, true, Some(50)));
        // Only segments 0 and 1 (end <= 2000 < 3000) have sent_after((100, 3000), (100, seg_end))!
        assert_eq!(rack_mid.physical_len(), 2); // [0..2000) lost + [2000..8000) in-flight!
        assert_eq!(rack_mid.packet_counts().lost, 2);
        assert_eq!(rack_mid.tally.lost, 2);
        assert_eq!(rack_mid.pipe(), 6 * mss);
    }

    // 4) mark_scoreboard_losses() at 100% full capacity when only a prefix of a super-segment
    // is below 3 SACKed segments: splits ONLY the lost prefix, NEVER the whole super-segment!
    {
        let mut rack = Rack::with_capacity(8).unwrap();
        let mut sb = Scoreboard::new();
        let end = base.wrapping_add(8 * mss);
        assert!(rack.record_submitted_group(base, end, mss, 100, true));
        // Put 3 discontiguous SACKed blocks above a 4-seg super-segment prefix by SACKing
        // [4..5), [5..6)? Wait: 3 segments SACKed at [5..8) means segments 0..5 are below
        // 3 SACKed segments, while with mss=1000 and 1-seg SACK blocks:
        // SACK [4000..7000) (3 full segments) on an 8-seg group splits into [0..4000), [4000..7000), [7000..8000).
        // Better: SACK [3000..4000), [5000..6000), [7000..8000) (3 discontiguous blocks) —
        // segments [0..3000) have 3 blocks above them (lost), while [4000..5000) has 2 (not lost).
        // And to force a mid-super-segment split inside mark_scoreboard_losses at full capacity,
        // use 6-seg super-segment [0..6000) + 2-seg SACK [6000..8000)? No, with mss=1000,
        // scoreboard.is_lost(seq, 2000) or 3 bytes: put 3 SACKed segments at [4000..7000) while
        // rack holds [0..8000) (before ack splits it, or directly via scoreboard with 3 blocks above [0..2000)).
        let s2 = base.wrapping_add(2 * mss);
        let s3 = base.wrapping_add(3 * mss);
        let s4 = base.wrapping_add(4 * mss);
        let s5 = base.wrapping_add(5 * mss);
        let s6 = base.wrapping_add(6 * mss);
        let s7 = base.wrapping_add(7 * mss);
        sb.update(
            base,
            end,
            &[
                Some((s2.0, s3.0)),
                Some((s4.0, s5.0)),
                Some((s6.0, s7.0)),
                None,
            ],
        );
        // Without running acknowledge() yet, rack still holds 1 8-seg super-segment at 100% capacity!
        assert_eq!(rack.len(), rack.capacity()); // 8 == 8 (full!)
        assert_eq!(rack.physical_len(), 1);
        assert!(rack.mark_scoreboard_losses(&sb, mss));
        // Only segments [0..3000) have `scoreboard.is_lost(seg_start, mss) == true` (3 ranges above
        // `seg_start + 1`); segments [3000..8000) must stay in-flight, NEVER marked lost!
        assert_eq!(rack.physical_len(), 2);
        assert_eq!(rack.packet_counts().lost, 3);
        assert_eq!(rack.tally.lost, 3);
        assert_eq!(rack.pipe(), 5 * mss);
    }

    // 5) Over-capacity GSO group declines cleanly instead of creating an unsplittable super-segment:
    // validate_departure_group returns false (caller falls back to scalar per-segment commit_departure),
    // and record_submitted_group abandons cleanly when capacity < len + segs.
    {
        let mut rack = Rack::with_capacity(6).unwrap();
        let end = base.wrapping_add(8 * mss);
        rack.transmit(base, end, 100, false);
        let sel = rack.departure_selection().unwrap();
        assert!(!rack.validate_departure_group(sel, base, mss, 8 * mss as usize, 100));
        // Scalar fallback commits up to available capacity cleanly.
        assert!(rack.commit_departure(sel, base, base.wrapping_add(mss), 100));
        assert_eq!(rack.packet_counts().unacked, 2);

        let mut rack2 = Rack::with_capacity(6).unwrap();
        rack2.record_submitted_group(base, end, mss, 100, true);
        assert!(!rack2.valid()); // abandoned rather than storing an unsplittable 8-seg super-segment
    }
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
