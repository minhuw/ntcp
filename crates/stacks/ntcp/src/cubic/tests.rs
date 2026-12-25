use super::*;
use crate::test_support::Rng;

fn state(cwnd: u32, mss: u32) -> Cubic {
    let mut c = Cubic::new(CallerTimebase::default());
    c.congestion(cwnd * 10 / 7); c.start_epoch(cwnd, mss); c
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.1.1
//= type=test
//= reason=Independent cube-root floor bounds, signed curve origin and +/-one second +/-400 byte vectors establish C=0.4 at MSS1000.
//# *  _C_: Constant that determines the aggressiveness of CUBIC in
//# competing with other congestion control algorithms in high-BDP
//# networks.  Please see Section 5 for more explanation on how it is
//# set.  The unit for _C_ is
//#
//# segment
//# ───────
//# 3
//# second
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.1.2
//= type=test
//= reason=Independent cube-root floor bounds, signed curve origin and +/-one second +/-400 byte vectors establish C=0.4 at MSS1000.
//# *  _K_: The time period in seconds it takes to increase the
//# congestion window size at the beginning of the current congestion
//# avoidance stage to _W_max_.
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.1.2
//= type=test
//= reason=Independent cube-root floor bounds, signed curve origin and +/-one second +/-400 byte vectors establish C=0.4 at MSS1000.
//# *  W_cubic(_t_): The congestion window in segments at time _t_ in
//# seconds based on the cubic increase function, as described in
//# Section 4.2.
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.2
//= type=test
//= reason=Independent cube-root floor bounds, signed curve origin and +/-one second +/-400 byte vectors establish C=0.4 at MSS1000.
//# CUBIC uses the following window increase function:
//#
//# 3
//# W     (t) = C * (t - K)  + W
//# cubic                      max
//#
//# Figure 1
//#
//# where _t_ is the elapsed time in seconds from the beginning of the
//# current congestion avoidance stage -- that is,
//#
//# t = t        - t
//# current    epoch
//#
//# and where _t_epoch_ is the time at which the current congestion
//# avoidance stage starts.  _K_ is the time period that the above
//# function takes to increase the congestion window size at the
//# beginning of the current congestion avoidance stage to _W_max_ if
//# there are no further congestion events.  _K_ is calculated using the
//# following equation:
//#
//# ┌────────────────┐
//# 3  │W    - cwnd
//# ╲  │ max       epoch
//# K =  ╲ │────────────────
//# ╲│       C
//#
//# Figure 2
//#
//# where _cwnd_epoch_ is the congestion window at the beginning of the
//# current congestion avoidance stage.
//= https://www.rfc-editor.org/rfc/rfc9438#section-5.1
//= type=test
//= reason=Independent cube-root floor bounds, signed curve origin and +/-one second +/-400 byte vectors establish C=0.4 at MSS1000.
//# However, it is NOT
//# RECOMMENDED to set _C_ to a very low value like 0.04, since CUBIC
//# with a low _C_ cannot efficiently use the bandwidth in fast and long-
//# distance networks.
//= https://www.rfc-editor.org/rfc/rfc9438#section-5.1
//= type=test
//= reason=Independent cube-root floor bounds, signed curve origin and +/-one second +/-400 byte vectors establish C=0.4 at MSS1000.
//# Therefore, _C_ SHOULD be set to 0.4.
fn cube_root_and_curve_reference_vectors() {
    let mut rng = Rng::new(0x1234_5678_9abc_def1);
    for v in (0u64..=10_000).chain([(1u64 << 48) - 1, 1u64 << 48, u64::MAX - 1, u64::MAX]).chain((0..4_000).map(|_| rng.next_u64())) {
        let r = u128::from(cube_root64(v));
        assert!(r.pow(3) <= u128::from(v) && (r + 1).pow(3) > u128::from(v));
    }
    assert_eq!((time_reciprocal(1_000_000), time_reciprocal(1_000_000_000)), (RECIP_US, RECIP_NS));
    for units in [1_000u64, 1_000_000, 1_000_000_000, 3_579_545] {
        let c = Cubic::new(CallerTimebase { units_per_second: units, ..Default::default() });
        for ticks in [0u64, 1, 10, units / 5, units, 10 * units, 1000 * units] {
            assert!(c.seconds(ticks).abs_diff(((u128::from(ticks) * u128::from(TIME_SCALE)) / u128::from(units)) as u64) <= 1);
        }
    }
    let c = state(7000, 1000);
    assert!((1_957_001..1_958_000).contains(&(c.k as u128 * 1_000_000 / u128::from(TIME_SCALE))));
    assert_eq!((c.window(c.k as u64, 1000), c.window(c.k as u64 + TIME_SCALE, 1000), c.window(c.k as u64 - TIME_SCALE, 1000)), (10_000 * WINDOW_SCALE, 10_400 * WINDOW_SCALE, 9600 * WINDOW_SCALE));
    assert!(c.window(0, 1000).abs_diff(7000 * WINDOW_SCALE) < WINDOW_SCALE / 100);
}

//= https://www.rfc-editor.org/rfc/rfc9438#section-4.1
//= type=test
//= reason=Exact byte-scaled Figure4 at alpha9/17, switch to one at prior cwnd, delayed versus one-byte ACKs and fractional accumulation.
//# The unit of all window sizes in this document is segments of the
//# SMSS, and the unit of all times is seconds.  Implementations can use
//# bytes to express window sizes, which would require factoring in the
//# SMSS wherever necessary and replacing _segments_acked_ (Figure 4)
//# with the number of acknowledged bytes.
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.1.2
//= type=test
//= reason=Exact byte-scaled Figure4 at alpha9/17, switch to one at prior cwnd, delayed versus one-byte ACKs and fractional accumulation.
//# *  _W_est_: An estimate for the congestion window in segments in the
//# Reno-friendly region -- that is, an estimate for the congestion
//# window of Reno.
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.1.2
//= type=test
//= reason=Exact byte-scaled Figure4 at alpha9/17, switch to one at prior cwnd, delayed versus one-byte ACKs and fractional accumulation.
//# *  _segments_acked_: Number of SMSS-sized segments acked when a "new
//# ACK" is received, i.e., an ACK that cumulatively acknowledges the
//# delivery of previously unacknowledged data.  This number will be a
//# decimal value when a new ACK acknowledges an amount of data that
//# is not SMSS-sized.  Specifically, it can be less than 1 when a new
//# ACK acknowledges a segment smaller than the SMSS.
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.2
//= type=test
//= reason=Exact byte-scaled Figure4 at alpha9/17, switch to one at prior cwnd, delayed versus one-byte ACKs and fractional accumulation.
//# To summarize, CUBIC computes both W_cubic(_t_) and _W_est_ (see
//# Section 4.3) on receiving a new ACK in congestion avoidance and
//# chooses the larger of the two values.
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.3
//= type=test
//= reason=Exact byte-scaled Figure4 at alpha9/17, switch to one at prior cwnd, delayed versus one-byte ACKs and fractional accumulation.
//# Thus, CUBIC uses Figure 4 to estimate the window size _W_est_ in the
//# Reno-friendly region with
//#
//# 1 - β
//# cubic
//# α      = 3 * ──────────
//# cubic       1 + β
//# cubic
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.3
//= type=test
//= reason=Exact byte-scaled Figure4 at alpha9/17, switch to one at prior cwnd, delayed versus one-byte ACKs and fractional accumulation.
//# _W_est_ is set equal to _cwnd_epoch_ at the start of the congestion
//# avoidance stage.  After that, on every new ACK, _W_est_ is updated
//# using Figure 4.  Note that this equation uses _segments_acked_ and
//# _cwnd_ is measured in segments.  An implementation that measures
//# _cwnd_ in bytes should adjust the equation accordingly using the
//# number of acknowledged bytes and the SMSS.  Also note that this
//# equation works for connections with enabled or disabled delayed ACKs
//# [RFC5681], as _segments_acked_ will be different based on the
//# segments actually acknowledged by a new ACK.
//#
//# segments_acked
//# W    = W    + α      * ──────────────
//# est    est    cubic        cwnd
//#
//# Figure 4
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.3
//= type=test
//= reason=Exact byte-scaled Figure4 at alpha9/17, switch to one at prior cwnd, delayed versus one-byte ACKs and fractional accumulation.
//# If so, CUBIC is in the
//# Reno-friendly region and _cwnd_ SHOULD be set to _W_est_ at each
//# reception of a new ACK.
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.3
//= type=test
//= reason=Exact byte-scaled Figure4 at alpha9/17, switch to one at prior cwnd, delayed versus one-byte ACKs and fractional accumulation.
//# Once _W_est_ has grown to reach the _cwnd_ at the time of most
//# recently setting _ssthresh_ -- that is, _W_est_ >= _cwnd_prior_ --
//# the sender SHOULD set α__cubic_ to 1 to ensure that it can achieve
//# the same congestion window increment rate as Reno, which uses AIMD(1,
//# 0.5).

//= https://www.rfc-editor.org/rfc/rfc9438#section-4.3
//= type=test
//= reason=Tests W_cubic(t) < W_est comparison on CA ACKs for both cwnd < W_max and cwnd >= W_max.
//# When receiving a new ACK in congestion avoidance (where
//# _cwnd_ could be greater than or less than _W_max_), CUBIC checks
//# whether W_cubic(_t_) is less than _W_est_.
#[test]
fn reno_friendly_byte_counting_alpha_switch_and_fractional_growth() {
    let mut c = state(7000, 1000); c.acked = 1000;
    let exp = (7000 * u128::from(WINDOW_SCALE) + 1_000_000 * u128::from(WINDOW_SCALE) * 9 / (7000 * 17)) as u64;
    assert_eq!((c.grow(7000, 1000), c.w_est), ((exp / WINDOW_SCALE) as u32, exp));
    (c.w_est, c.acked) = (u64::from(c.cwnd_prior) * WINDOW_SCALE, 1000);
    assert_eq!(c.grow(c.cwnd_prior, 1000), c.cwnd_prior + 1_000_000 / c.cwnd_prior);
    let (mut whole, mut div) = (Cubic::new(CallerTimebase::default()), Cubic::new(CallerTimebase::default()));
    (whole.acked, div.acked) = (2000, 1);
    assert!(whole.grow(10_000, 1000) == 10_200 && (10_190..=10_200).contains(&(0..2000).fold(10_000, |w, _| div.grow(w, 1000))));
    let mut c = Cubic::new(CallerTimebase::default());
    c.start_epoch(1_000_000, 1000); (c.acked, c.elapsed, c.rtt) = (1, 1_000_000, 1_000_000);
    assert!((0..1000).fold(1_000_000, |w, _| c.grow(w, 1000)) > 1_000_000);
    let mut s = state(7000, 1000); (s.elapsed, s.rtt, s.acked) = (3_000_000, 100_000, 1000);
    let (mut d, mut sm) = (s.clone(), s.clone()); (d.acked, sm.acked) = (2000, 1);
    assert_eq!((s.grow(7000, 1000), d.grow(7000, 1000), sm.grow(7000, 1000)), (7500, 7500, 7500));
    assert!((d.w_est - 7000 * WINDOW_SCALE).abs_diff(2 * (s.w_est - 7000 * WINDOW_SCALE)) <= 1 && s.grow(7500, 1000) > 7500);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.1.2
//= type=test
//= reason=Asserts pre-event cwnd, enabled 17/20 history and signed K; timeout origin is tested independently.
//# *  _cwnd_prior_: Size of _cwnd_ in segments at the time of setting
//# _ssthresh_ most recently, either upon exiting the first slow start
//# or just before _cwnd_ was reduced in the last congestion event.
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.1.2
//= type=test
//= reason=Asserts pre-event cwnd, enabled 17/20 history and signed K; timeout origin is tested independently.
//# *  _W_max_: Size of _cwnd_ in segments just before _cwnd_ was reduced
//# in the last congestion event when fast convergence is disabled
//# (same as _cwnd_prior_ on a congestion event).  However, if fast
//# convergence is enabled, _W_max_ may be further reduced based on
//# the current saturation point.
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.7
//= type=test
//= reason=Asserts pre-event cwnd, enabled 17/20 history and signed K; timeout origin is tested independently.
//# With fast convergence, when a congestion event occurs, _W_max_ is
//# updated as follows, before the window reduction described in
//# Section 4.6.
//#
//# ⎧       1 + β
//# ⎪            cubic
//# ⎪cwnd * ────────── if  cwnd < W     and fast convergence enabled,
//# W    = ⎨           2                  max
//# max   ⎪                  further reduce  W
//# ⎪                                   max
//# ⎩cwnd             otherwise, remember cwnd before reduction
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.7
//= type=test
//= reason=Asserts pre-event cwnd, enabled 17/20 history and signed K; timeout origin is tested independently.
//# To speed up this
//# bandwidth release by existing flows, the following fast convergence
//# mechanism SHOULD be implemented.
fn fast_convergence_and_timeout_epoch() {
    let mut c = Cubic::new(CallerTimebase::default()); c.congestion(10_000);
    let mut no_fc = c.clone(); no_fc.fast_convergence = false;
    c.congestion(9000); no_fc.congestion(9000);
    assert_eq!((c.w_max, c.cwnd_prior, no_fc.w_max, no_fc.cwnd_prior), (7650, 9000, 9000, 9000));
    c.start_epoch(6300, 1000); assert!(c.k > 0);
    c.start_epoch(8000, 1000);
    assert!(c.k < 0 && c.w_max == 7650 && c.window(0, 1000).abs_diff(8000 * WINDOW_SCALE) < WINDOW_SCALE / 100);
    c.timeout(); c.start_epoch(8000, 1000);
    assert_eq!((c.k, c.w_max, c.w_est), (0, 8000, 8000 * WINDOW_SCALE));
    c.congestion(12_000); assert_eq!(c.w_max, 12_000);
    c.startup_exit(12_345, 500);
    assert!(c.flag(FLAG_EPOCH) && (c.cwnd_prior, c.w_max, c.k, c.w_est) == (12_345, 12_345, 0, 12_345 * WINDOW_SCALE));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9438#section-5.8
//= type=test
//= reason=Post-ACK underfill freezes clock immediately in us/ns, with no output or a delayed short suffix before RTO; historical full-flight ACKs retain credit, suffix receives none.
//# A flow is application limited if it is currently sending less than
//# what is allowed by the congestion window.  This can happen if the
//# flow is limited by either the sender application or the receiver
//# application (via the receiver's advertised window) and thus sends
//# less data than what is allowed by the sender's congestion window.
//= https://www.rfc-editor.org/rfc/rfc9438#section-5.8
//= type=test
//= reason=Post-ACK underfill freezes clock immediately in us/ns, with no output or a delayed short suffix before RTO; historical full-flight ACKs retain credit, suffix receives none.
//# CUBIC does not increase its congestion window if a flow is
//# application limited.  Per Section 4.2, it is required that _t_ in
//# Figure 1 not include application-limited periods, such as idle
//# periods; otherwise, W_cubic(_t_) might be very high after restarting
//# from these periods.
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.2
//= type=test
//= reason=Post-ACK underfill freezes clock immediately in us/ns, with no output or a delayed short suffix before RTO; historical full-flight ACKs retain credit, suffix receives none.
//# The elapsed time _t_ in Figure 1 MUST NOT include periods during
//# which _cwnd_ has not been updated due to application-limited behavior
//# (see Section 5.8).
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.6
//= type=test
//= reason=Post-ACK underfill freezes clock immediately in us/ns, with no output or a delayed short suffix before RTO; historical full-flight ACKs retain credit, suffix receives none.
//# Implementations
//# that use _cwnd_ MUST use other measures to prevent _cwnd_ from
//# growing when the volume of bytes in flight is smaller than
//# _cwnd_.
fn short_application_suffix_pauses_clock_not_historical_ack_credit() {
    for scale in [1, 1000] {
        for suffix in [0, 500] {
            let mut c = Cubic::new(CallerTimebase { units_per_second: 1_000_000 * scale, ..Default::default() });
            c.congestion(10_000); c.sent(0, 7000, 7000, Seq(7000), false, false);
            c.prepare_ack(100_000 * scale, Some(100_000 * scale), Seq(1000), 1000, true);
            let cwnd = c.grow(7000, 1000); c.ack_flight(6000, cwnd);
            assert!(cwnd == 7075 && !c.flag(FLAG_ACTIVE) && c.limited_end == Some(Seq(7000)));
            if suffix != 0 { c.sent(600_000 * scale, 6000 + suffix, cwnd, Seq(7000 + suffix), false, false); }
            c.prepare_ack(700_000 * scale, Some(100_000 * scale), Seq(2000), 1000, true);
            let next = c.grow(cwnd, 1000); c.ack_flight(5000 + suffix, next);
            assert_eq!((c.slow_start_acked(), c.elapsed, next), (1000, 0, 7150));
            c.prepare_ack(800_000 * scale, Some(100_000 * scale), Seq(7000 + suffix), 5000 + suffix, true);
            assert_eq!((c.slow_start_acked(), c.elapsed, c.grow(next, 1000)), (5000, 0, 7520));
        }
    }
}

/// The clock of congestion avoidance stands from a send that leaves the flight below cwnd until
/// one that fills cwnd again, although no ACK comes in between.
#[test]
fn a_send_that_ends_below_cwnd_stops_the_clock() {
    let mut c = Cubic::new(CallerTimebase::default());
    c.congestion(10_000); c.sent(0, 7000, 7000, Seq(7000), false, false);
    c.prepare_ack(100_000, Some(100_000), Seq(1000), 1000, true); c.grow(7000, 1000);
    assert!(c.flag(FLAG_EPOCH) && c.elapsed == 0);
    c.sent(200_000, 7000, 7000, Seq(8000), false, false);
    let start = c.elapsed;
    c.sent(300_000, 7100, 8000, Seq(8100), false, false);
    assert_eq!(c.elapsed, start + 100_000);
    c.sent(900_000, 8000, 8000, Seq(9000), false, false);
    assert_eq!(c.elapsed, start + 100_000);
    c.sent(950_000, 8000, 8000, Seq(9000), false, false);
    assert_eq!(c.elapsed, start + 150_000);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.1.2
//= type=test
//= reason=CA epoch begins at exiting ACK with W_est=cwnd_epoch and K=0; next CA ACK must not reset elapsed time.
//# *  _t_current_: Current time of the system in seconds.
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.1.2
//= type=test
//= reason=CA epoch begins at exiting ACK with W_est=cwnd_epoch and K=0; next CA ACK must not reset elapsed time.
//# *  _t_epoch_: The time in seconds at which the current congestion
//# avoidance stage started.
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.1.2
//= type=test
//= reason=CA epoch begins at exiting ACK with W_est=cwnd_epoch and K=0; next CA ACK must not reset elapsed time.
//# *  _cwnd_epoch_: The _cwnd_ at the beginning of the current
//# congestion avoidance stage, i.e., at time _t_epoch_.
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.10
//= type=test
//= reason=CA epoch begins at exiting ACK with W_est=cwnd_epoch and K=0; next CA ACK must not reset elapsed time.
//# When CUBIC uses HyStart++ [RFC9406], it may exit the first slow start
//# without incurring any packet loss and thus _W_max_ is undefined.  In
//# this special case, CUBIC sets _cwnd_prior = cwnd_ and switches to
//# congestion avoidance.  It then increases its congestion window size
//# using Figure 1, where _t_ is the elapsed time since the beginning of
//# the current congestion avoidance stage, _K_ is set to 0, and _W_max_
//# is set to the congestion window size at the beginning of the current
//# congestion avoidance stage.
fn lossless_epoch_starts_at_exit_ack_not_first_ca_ack() {
    let mut c = Cubic::new(CallerTimebase::default());
    c.clock(100_000); c.startup_exit(20_000, 1000);
    assert_eq!((c.w_est, c.k, c.elapsed), (20_000 * WINDOW_SCALE, 0, 0));
    c.sent(110_000, 20_000, 20_000, Seq(20_000), false, false);
    c.prepare_ack(210_000, Some(100_000), Seq(1000), 1000, true);
    c.grow(20_000, 1000); assert_eq!(c.elapsed, 100_000);
}

//= https://www.rfc-editor.org/rfc/rfc9438#section-4.1.2
//= type=test
//= reason=Concave, equality/convex and larger-cwnd convex vectors assert per-new-ACK increment and retained fraction; upper/interior/lower targets explicit. Lower clamp uses an isolated arithmetic state, not a reachable-state claim.
//# *  _target_: Target value of the congestion window in segments after
//# the next RTT -- that is, W_cubic(_t_ + _RTT_), as described in
//# Section 4.2.
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.2
//= type=test
//= reason=Concave, equality/convex and larger-cwnd convex vectors assert per-new-ACK increment and retained fraction; upper/interior/lower targets explicit. Lower clamp uses an isolated arithmetic state, not a reachable-state claim.
//# Upon receiving a new ACK during congestion avoidance, CUBIC computes
//# the _target_ congestion window size after the next _RTT_ using
//# Figure 1 as follows, where _RTT_ is the smoothed round-trip time.
//# The lower and upper bounds below ensure that CUBIC's congestion
//# window increase rate is non-decreasing and is less than the increase
//# rate of slow start [SXEZ19].
//#
//# ⎧
//# ⎪cwnd            if  W     (t + RTT) < cwnd
//# ⎪                     cubic
//# ⎨1.5 * cwnd      if  W     (t + RTT) > 1.5 * cwnd
//# target = ⎪                     cubic
//# ⎪W     (t + RTT) otherwise
//# ⎩ cubic
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.4
//= type=test
//= reason=Concave, equality/convex and larger-cwnd convex vectors assert per-new-ACK increment and retained fraction; upper/interior/lower targets explicit. Lower clamp uses an isolated arithmetic state, not a reachable-state claim.
//# When receiving a new ACK in congestion avoidance, if CUBIC is not in
//# the Reno-friendly region and _cwnd_ is less than _W_max_, then CUBIC
//# is in the concave region.  In this region, _cwnd_ MUST be incremented
//# by
//#
//# target - cwnd
//# ─────────────
//# cwnd
//#
//# for each received new ACK, where _target_ is calculated as described
//# in Section 4.2.
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.5
//= type=test
//= reason=Concave, equality/convex and larger-cwnd convex vectors assert per-new-ACK increment and retained fraction; upper/interior/lower targets explicit. Lower clamp uses an isolated arithmetic state, not a reachable-state claim.
//# In this region, _cwnd_ MUST be
//# incremented by
//#
//# target - cwnd
//# ─────────────
//# cwnd
//#
//# for each received new ACK, where _target_ is calculated as described
//# in Section 4.2.

//= https://www.rfc-editor.org/rfc/rfc9438#section-4.4
//= type=test
//= reason=Verifies exact concave per-new-ACK (target - cwnd)/cwnd increment and retained fractional accumulator at cwnd < W_max.
//# In this region, _cwnd_ MUST be incremented
//# by

//= https://www.rfc-editor.org/rfc/rfc9438#section-4.5
//= type=test
//= reason=Verifies convex region entry and increment at both cwnd == W_max and cwnd > W_max outside the Reno-friendly region.
//# When receiving a new ACK in congestion avoidance, if CUBIC is not in
//# the Reno-friendly region and _cwnd_ is larger than or equal to
//# _W_max_, then CUBIC is in the convex region.

//= https://www.rfc-editor.org/rfc/rfc9438#section-4.5
//= type=test
//= reason=Verifies exact convex per-new-ACK (target - cwnd)/cwnd increment and retained fractional accumulator at cwnd >= W_max.
//# In this region, _cwnd_ MUST be
//# incremented by
#[test]
fn concave_convex_equality_and_target_bounds() {
    for (cwnd, elapsed, bound) in [(7000, 3_000_000, 1), (10_000, 3_000_000, 0), (12_000, 4_000_000, 0), (12_000, 5_000_000, 1), (12_000, 0, -1)] {
        let mut c = state(7000, 1000); (c.elapsed, c.rtt, c.w_est, c.acked) = (elapsed, 100_000, 0, 1);
        let (cur, raw) = (u64::from(cwnd) * WINDOW_SCALE, c.window(c.seconds(elapsed + c.rtt), 1000));
        assert!(match bound { -1 => raw < cur, 1 => raw > cur + cur / 2, _ => raw > cur && raw < cur + cur / 2 });
        let inc = ((u128::from(raw.clamp(cur, cur + cur / 2) - cur) * 1000) / u128::from(cwnd)) as u64;
        let exp = cwnd + (inc / WINDOW_SCALE) as u32;
        assert_eq!((c.grow(cwnd, 1000), u64::from(c.fraction)), (exp, inc % WINDOW_SCALE));
        if bound != 0 { assert_eq!(exp, if bound == 1 { cwnd + 500 } else { cwnd }); }
        for acked in [1000, 2000] {
            let mut d = state(7000, 1000); (d.elapsed, d.rtt, d.w_est, d.acked) = (elapsed, 100_000, 0, acked);
            assert_eq!(d.grow(cwnd, 1000), exp);
        }
    }
}

#[test]
fn idle_mss_rebase_overflow_srtt_and_target_cache() {
    let mut c = state(7000, 1000); c.mss_changed(1000, 500);
    assert!((c.w_max, c.cwnd_prior) == (5000, 5000) && !c.flag(FLAG_EPOCH) && !c.can_grow());
    c.start_epoch(3500, 500);
    assert!((1_957_001..1_958_000).contains(&(c.k as u128 * 1_000_000 / u128::from(TIME_SCALE))));
    c.mss_changed(500, 1000); assert_eq!(c.w_max, 5000);
    for mss in [1, 1000, MAX_WINDOW] {
        let mut c = Cubic::new(CallerTimebase::default());
        c.congestion(MAX_WINDOW); c.start_epoch(2, mss);
        assert!(c.window(0, mss) <= (3 + u64::from(mss) / 10000) * WINDOW_SCALE && c.window(u64::MAX, mss) == u64::from(MAX_WINDOW) * WINDOW_SCALE);
        (c.elapsed, c.rtt, c.acked) = (u64::MAX, u64::MAX, u32::MAX);
        assert!(c.grow(2, mss) <= MAX_WINDOW);
        c.acked = 1; assert_eq!(c.grow(MAX_WINDOW, mss), MAX_WINDOW);
    }
    let mut c = Cubic::new(CallerTimebase::default());
    c.start_epoch(MAX_WINDOW - 1, 1); (c.cwnd_prior, c.acked) = (MAX_WINDOW, 1);
    let before = c.w_est; c.grow(MAX_WINDOW - 1, 1); assert!(c.w_est > before);
    for (srtt, exp) in [(Some(100_000), 10_370), (None, 10_320)] {
        let mut c = Cubic::new(CallerTimebase::default());
        c.sent(0, 10_000, 10_000, Seq(10_000), false, false);
        c.prepare_ack(0, Some(3_000_000), Seq(10_000), 10_000, true); c.startup_exit(10_000, 1000);
        c.sent(0, 1000, 10_000, Seq(11_000), false, false);
        c.prepare_ack(0, Some(2_000_000), Seq(11_000), 1000, true); assert_eq!(c.grow(10_000, 1000), 10_000);
        c.sent(0, 10_000, 10_000, Seq(21_000), false, false);
        c.prepare_ack(2_000_000, srtt, Seq(21_000), 10_000, true);
        assert_eq!((c.slow_start_acked(), c.limited_end, c.grow(10_000, 1000)), (10_000, None, exp));
    }
    let mut c = state(7000, 1000);
    c.sent(0, 7000, 7000, Seq(7000), false, false); c.prepare_ack(100_000, Some(100_000), Seq(0), 0, false);
    c.prepare_ack(100_000_000, Some(100_000), Seq(1000), 1000, false); assert!(!c.can_grow() && c.elapsed == 100_000);
    c.sent(100_100_000, 7000, 7000, Seq(8000), false, false);
    c.prepare_ack(100_200_000, Some(100_000), Seq(2000), 1000, true); assert!(c.can_grow() && c.elapsed == 200_000);

    let mut c = state(700_000, 1000); (c.w_est, c.elapsed, c.rtt, c.acked) = (0, 1_500_000, 100_000, 1000);
    let (cwnd, cached_inc) = (c.grow(700_000, 1000), c.cached_target_inc);
    assert!(c.flag(FLAG_CACHE_VALID) && (c.last_cwnd, c.last_elapsed) == (700_000, 1_500_000));
    c.elapsed = 1_500_500;
    if c.grow(cwnd, 1000) == cwnd { assert_eq!((c.last_elapsed, c.cached_target_inc), (1_500_000, cached_inc)); }
    c.elapsed = 1_503_000; let _ = c.grow(cwnd, 1000); assert_eq!(c.last_elapsed, 1_503_000);
    let _ = c.grow(cwnd + 1000, 1000); assert_eq!(c.last_cwnd, cwnd + 1000);
    for edge in 0..8 {
        c.acked = 1000; let _ = c.grow(500_000, 1000); assert!(c.flag(FLAG_CACHE_VALID));
        match edge {
            0 => { c.limited_end = Some(Seq(100_000)); c.prepare_ack(2_000_000, Some(100_001), Seq(1000), 1000, true); }
            1 => c.prepare_ack(2_000_100, Some(100_001), Seq(1000), 0, false),
            2 => { c.limited_end = Some(Seq(100_000)); c.prepare_ack(2_000_200, Some(100_001), Seq(2000), 1000, false); }
            3 => c.congestion(500_000), 4 => c.timeout(), 5 => c.mss_changed(1000, 500), 6 => c.restart(),
            _ => c.startup_exit(500_000, 1000),
        }
        assert!(!c.flag(FLAG_CACHE_VALID), "edge {edge}");
    }
    c.acked = 1448; let _ = c.grow(400_000, 1448); assert_eq!(c.last_mss, 1448);
    let _ = c.grow(400_000, 1200); assert_eq!(c.last_mss, 1200);
    c.invalidate_cache(); let _ = c.grow(400_000, u32::from(u16::MAX) + 1); assert!(!c.flag(FLAG_CACHE_VALID));

    let (mss, mut cached, mut uncached) = (1448u32, Cubic::new(CallerTimebase::default()), Cubic::new(CallerTimebase::default()));
    cached.congestion(2_000_000); uncached.congestion(2_000_000);
    let (mut cwnd_c, mut cwnd_u, mut now, mut rtt, mut seq, mut hits) = (1_400_000u32, 1_400_000u32, 1_000_000u64, 25_000u64, Seq(10_000), 0usize);
    for step in 0..600u32 {
        if step > 0 && step % 150 == 0 { rtt = [40_000, 12_000, 30_000][(step / 150 - 1) as usize]; }
        if step == 250 { cached.prepare_ack(now, Some(rtt), seq, 0, false); uncached.prepare_ack(now, Some(rtt), seq, 0, false); assert!(!cached.flag(FLAG_CACHE_VALID)); now += 200_000; }
        now += if step % 20 == 0 { 5_000 } else { 200 };
        let end = seq.wrapping_add(mss);
        cached.sent(now, cwnd_c, cwnd_c, end, false, true); uncached.sent(now, cwnd_u, cwnd_u, end, false, true);
        cached.prepare_ack(now, Some(rtt), end, mss, true); uncached.prepare_ack(now, Some(rtt), end, mss, true);
        let (pe, wv, pc) = (cached.last_elapsed, cached.flag(FLAG_CACHE_VALID), cwnd_c);
        cwnd_c = cached.grow(cwnd_c, mss);
        if wv && cached.flag(FLAG_CACHE_VALID) && cached.last_elapsed == pe && cwnd_c == pc { hits += 1; }
        uncached.invalidate_cache(); cwnd_u = uncached.grow(cwnd_u, mss);
        assert!(cwnd_c <= cwnd_u && cwnd_u - cwnd_c <= mss);
        seq = end;
    }
    assert!(hits > 100 && cwnd_c > 1_400_000);
}
