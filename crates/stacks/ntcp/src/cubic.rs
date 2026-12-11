//! Private CUBIC arithmetic/state (RFC 9438 sections 4.2-4.8, 5.8).
//! Recovery, ECN epochs and PRR remain owned by Congestion/Connection.
//! Source: https://www.rfc-editor.org/rfc/rfc9438 (published text).

use crate::{connection::CallerTimebase, seq::Seq};

const WINDOW_SHIFT: u32 = 32;
const WINDOW_SCALE: u64 = 1 << WINDOW_SHIFT;
const WINDOW_MASK: u64 = WINDOW_SCALE - 1;
const TIME_SHIFT: u32 = 27;
const TIME_SCALE: u64 = 1 << TIME_SHIFT;
const MAX_WINDOW: u32 = 0x7fff_ffff;
const MAX_WINDOW_Q32: u64 = (MAX_WINDOW as u64) << WINDOW_SHIFT;
// Linux tcp_cubic.c-style curve target cache horizon (~2 ms).
const CACHE_WINDOW_US: u64 = 2_048;

// Precomputed reciprocals ceil(2^(bits + 62) / units_per_second) and shifts
// for the two standard caller timebases (microseconds and nanoseconds).
const RECIP_US: (u64, u8) = (4_835_703_278_458_516_699, 55);
const RECIP_NS: (u64, u8) = (4_951_760_157_141_521_100, 65);

const FLAG_EPOCH: u8 = 1 << 0;
const FLAG_ACTIVE: u8 = 1 << 1;
const FLAG_CACHE_VALID: u8 = 1 << 2;

// Lookup table of round(cbrt(i) * 32) for i in 0..64, indexed by top 4..6 bits
// aligned to 3-bit groups. Provides ~6 bits of initial precision so two 64-bit
// Newton-Raphson iterations converge to within +/-1 of floor(cbrt(u64)).
const CBRT_TABLE: [u8; 64] = [
    0, 32, 40, 46, 51, 55, 58, 61, 64, 67, 69, 71, 73, 75, 77, 79, 81, 82, 84, 85, 87, 88, 90, 91,
    92, 94, 95, 96, 97, 98, 99, 100, 102, 103, 104, 105, 106, 107, 108, 109, 110, 110, 111, 112,
    113, 114, 115, 116, 116, 117, 118, 119, 120, 120, 121, 122, 123, 123, 124, 125, 126, 126, 127,
    127,
];

#[derive(Clone)]
#[repr(C, align(16))]
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.1
//= reason=State is byte-scaled Q32 in 64-bit fixed point; per-ACK segment arithmetic factors SMSS, caller ticks convert to Q27 seconds.
//# The unit of all window sizes in this document is segments of the
//# SMSS, and the unit of all times is seconds.  Implementations can use
//# bytes to express window sizes, which would require factoring in the
//# SMSS wherever necessary and replacing _segments_acked_ (Figure 4)
//# with the number of acknowledged bytes.
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.1.2
//= reason=State is byte-scaled Q32 in 64-bit fixed point; per-ACK segment arithmetic factors SMSS, caller ticks convert to Q27 seconds.
//# *  _cwnd_: Current congestion window in segments.
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.1.2
//= reason=State is byte-scaled Q32 in 64-bit fixed point; per-ACK segment arithmetic factors SMSS, caller ticks convert to Q27 seconds.
//# *  _W_est_: An estimate for the congestion window in segments in the
//# Reno-friendly region -- that is, an estimate for the congestion
//# window of Reno.
pub(crate) struct Cubic {
    // Windows are bytes; estimates and fractional growth use Q32 bytes in u64
    // (MAX_WINDOW < 2^31, so Q32 windows and 1.5*cwnd fit without overflow).
    w_est: u64,
    k: i64,          // signed Q27 seconds (fast convergence can put W_max below cwnd_epoch)
    elapsed: u64,    // caller ticks, excluding application-limited intervals
    last_clock: u64, // sent records a tick before it can set active.
    rtt: u64,
    timebase: CallerTimebase,
    // ~2 ms curve target cache (invalidated on cwnd/mss/rtt/loss/epoch change).
    last_elapsed: u64,
    cached_w_cubic: u64,
    cached_target_inc: u64,
    // Successful output that filled cwnd validates ACKs for that flight, even
    // as the flight drains (including caller-validated sender SWS slack).
    // Neither queued data alone nor failed output validates it.
    limited_end: Option<Seq>,
    w_max: u32,
    cwnd_prior: u32,
    acked: u32,
    fraction: u32, // always in 0..WINDOW_SCALE
    last_cwnd: u32,
    last_mss: u16,
    pub(crate) fast_convergence: bool,
    flags: u8,
}

impl core::fmt::Debug for Cubic {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Cubic")
            .field("w_max", &self.w_max)
            .field("fast_convergence", &self.fast_convergence)
            .field("cwnd_prior", &self.cwnd_prior)
            .field("w_est", &self.w_est)
            .field("fraction", &self.fraction)
            .field("k", &self.k)
            .field("epoch", &self.flag(FLAG_EPOCH))
            .field("elapsed", &self.elapsed)
            .field("last_clock", &self.last_clock)
            .field("active", &self.flag(FLAG_ACTIVE))
            .field("limited_end", &self.limited_end)
            .field("acked", &self.acked)
            .field("rtt", &self.rtt)
            .field("timebase", &self.timebase)
            .field("cache_valid", &self.flag(FLAG_CACHE_VALID))
            .finish()
    }
}

const _: () = {
    use core::mem::{align_of, size_of};
    assert!(size_of::<Cubic>() == 112);
    assert!(align_of::<Cubic>() == 16);
    assert!(size_of::<Option<Cubic>>() == 112);
};

impl Cubic {
    pub(crate) fn new(timebase: CallerTimebase) -> Self {
        Self {
            w_est: 0,
            k: 0,
            elapsed: 0,
            last_clock: 0,
            rtt: 0,
            timebase,
            last_elapsed: 0,
            cached_w_cubic: 0,
            cached_target_inc: 0,
            limited_end: None,
            w_max: 0,
            cwnd_prior: 0,
            acked: 0,
            fraction: 0,
            last_cwnd: 0,
            last_mss: 0,
            fast_convergence: true,
            flags: 0,
        }
    }

    #[inline(always)]
    fn flag(&self, bit: u8) -> bool {
        self.flags & bit != 0
    }

    #[inline(always)]
    fn set_flag(&mut self, bit: u8, value: bool) {
        if value {
            self.flags |= bit;
        } else {
            self.flags &= !bit;
        }
    }

    #[inline(always)]
    fn invalidate_cache(&mut self) {
        self.flags &= !FLAG_CACHE_VALID;
    }

    #[inline(always)]
    fn cache_window(&self) -> u64 {
        match self.timebase.units_per_second {
            1_000_000 => CACHE_WINDOW_US,
            1_000_000_000 => CACHE_WINDOW_US * 1_000,
            _ => self.timebase.ticks_from_us(CACHE_WINDOW_US),
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc9438#section-4.1.2
    //= reason=Caller clock accumulates only active CA intervals; idle/application-limited intervals are excluded.
    //# *  _t_current_: Current time of the system in seconds.
    fn clock(&mut self, now: u64) {
        if self.flag(FLAG_ACTIVE) && self.flag(FLAG_EPOCH) {
            self.elapsed = self
                .elapsed
                .saturating_add(now.saturating_sub(self.last_clock));
        }
        self.last_clock = now;
    }

    //= https://www.rfc-editor.org/rfc/rfc9438#section-5.8
    //= reason=Committed underfilled output or ACK-drained flight pauses curve time while historical full-flight ACK credit survives; receiver limitation revokes credit through prepare_ack/receiver_limited.
    //# A flow is application limited if it is currently sending less than
    //# what is allowed by the congestion window.  This can happen if the
    //# flow is limited by either the sender application or the receiver
    //# application (via the receiver's advertised window) and thus sends
    //# less data than what is allowed by the sender's congestion window.
    //= https://www.rfc-editor.org/rfc/rfc9438#section-5.8
    //= reason=Committed underfilled output or ACK-drained flight pauses curve time while historical full-flight ACK credit survives; receiver limitation revokes credit through prepare_ack/receiver_limited.
    //# CUBIC does not increase its congestion window if a flow is
    //# application limited.  Per Section 4.2, it is required that _t_ in
    //# Figure 1 not include application-limited periods, such as idle
    //# periods; otherwise, W_cubic(_t_) might be very high after restarting
    //# from these periods.
    //= https://www.rfc-editor.org/rfc/rfc9438#section-4.6
    //= reason=Committed underfilled output or ACK-drained flight pauses curve time while historical full-flight ACK credit survives; receiver limitation revokes credit through prepare_ack/receiver_limited.
    //# Implementations
    //# that use _cwnd_ MUST use other measures to prevent _cwnd_ from
    //# growing when the volume of bytes in flight is smaller than
    //# _cwnd_.
    pub(crate) fn sent(
        &mut self,
        now: u64,
        flight: u32,
        cwnd: u32,
        end: Seq,
        recovery: bool,
        cwnd_limited: bool,
    ) {
        self.clock(now);
        let active = !recovery && (flight >= cwnd || cwnd_limited) && cwnd != 0;
        self.set_flag(FLAG_ACTIVE, active);
        if active {
            self.limited_end = Some(end);
        }
        // A short application suffix stops the curve clock, but does not
        // discard historical full-flight ACK eligibility.
    }

    pub(crate) fn prepare_ack(
        &mut self,
        now: u64,
        rtt: Option<u64>,
        ack: Seq,
        acked: u32,
        growth_allowed: bool,
    ) {
        self.clock(now);
        if self.limited_end.is_some() {
            let new_rtt = rtt.unwrap_or(0);
            if new_rtt != self.rtt {
                self.invalidate_cache();
                self.rtt = new_rtt;
            }
        }
        let start = ack.wrapping_add(0u32.wrapping_sub(acked));
        self.acked = self.growth_prefix(start, acked);
        if self.limited_end.is_some_and(|end| ack.at_or_after(end)) {
            self.limited_end = None;
            self.set_flag(FLAG_ACTIVE, false);
        }
        if !growth_allowed {
            // Receiver-limited periods must not inflate cwnd or age the curve.
            self.pause();
        }
    }

    pub(crate) fn retire_limited_fast(&mut self, ack: Seq, crossed_half_space: bool) {
        if self
            .limited_end
            .is_some_and(|end| crossed_half_space || ack.at_or_after(end))
        {
            self.limited_end = None;
            self.set_flag(FLAG_ACTIVE, false);
        }
    }

    // Preserve the actual cumulative interval when discounting earlier delivery.
    // The committed full-flight boundary can lie inside that interval.
    pub(crate) fn growth_prefix(&self, start: Seq, bytes: u32) -> u32 {
        self.limited_end.map_or(0, |end| {
            if end.after(start) {
                bytes.min(end.distance_from(start))
            } else {
                0
            }
        })
    }

    pub(crate) fn discount_ack_growth(&mut self, bytes: u32) {
        self.acked = self.acked.saturating_sub(bytes);
    }

    //= https://www.rfc-editor.org/rfc/rfc9438#section-4.2
    //= reason=Post-growth ACK flight below current cwnd freezes clock immediately, without discarding historical committed-flight ACK eligibility. Committed full-window refill reactivates it; receiver limitation independently revokes growth credit.
    //# The elapsed time _t_ in Figure 1 MUST NOT include periods during
    //# which _cwnd_ has not been updated due to application-limited behavior
    //# (see Section 5.8).
    pub(crate) fn ack_flight(&mut self, flight: u32, cwnd: u32) {
        // Current underfill pauses time, not historical full-flight ACK credit.
        if !(cwnd != 0 && flight >= cwnd) {
            self.set_flag(FLAG_ACTIVE, false);
        }
    }

    fn pause(&mut self) {
        self.limited_end = None;
        self.set_flag(FLAG_ACTIVE, false);
        self.acked = 0;
        self.invalidate_cache();
    }

    pub(crate) fn receiver_limited(&mut self, now: u64) {
        self.clock(now);
        self.pause();
    }

    pub(crate) fn can_grow(&self) -> bool {
        self.acked != 0
    }

    pub(crate) fn slow_start_acked(&self) -> u32 {
        self.acked
    }

    pub(crate) fn timebase(&self) -> CallerTimebase {
        self.timebase
    }

    //= https://www.rfc-editor.org/rfc/rfc9438#section-4.10
    //= reason=Lossless exit saves cwnd_prior=W_max=current cwnd, K=0 and W_est=cwnd_epoch; epoch starts at exiting ACK.
    //# When CUBIC uses HyStart++ [RFC9406], it may exit the first slow start
    //# without incurring any packet loss and thus _W_max_ is undefined.  In
    //# this special case, CUBIC sets _cwnd_prior = cwnd_ and switches to
    //# congestion avoidance.  It then increases its congestion window size
    //# using Figure 1, where _t_ is the elapsed time since the beginning of
    //# the current congestion avoidance stage, _K_ is set to 0, and _W_max_
    //# is set to the congestion window size at the beginning of the current
    //# congestion avoidance stage.
    pub(crate) fn startup_exit(&mut self, cwnd: u32, mss: u32) {
        // RFC 9438 section 4.10: no loss, no fast convergence.
        self.cwnd_prior = cwnd;
        self.w_max = cwnd;
        self.start_epoch(cwnd, mss);
    }

    fn reset_epoch(&mut self) {
        self.set_flag(FLAG_EPOCH, false);
        self.elapsed = 0;
        self.fraction = 0;
        self.invalidate_cache();
    }

    //= https://www.rfc-editor.org/rfc/rfc9438#section-4.1.2
    //= reason=Save actual pre-reduction cwnd; enabled fast convergence applies 17/20 only below old W_max, before beta reduction. Rejected erratum7806 is not applied.
    //# *  _cwnd_prior_: Size of _cwnd_ in segments at the time of setting
    //# _ssthresh_ most recently, either upon exiting the first slow start
    //# or just before _cwnd_ was reduced in the last congestion event.
    //= https://www.rfc-editor.org/rfc/rfc9438#section-4.1.2
    //= reason=Save actual pre-reduction cwnd; enabled fast convergence applies 17/20 only below old W_max, before beta reduction. Rejected erratum7806 is not applied.
    //# *  _W_max_: Size of _cwnd_ in segments just before _cwnd_ was reduced
    //# in the last congestion event when fast convergence is disabled
    //# (same as _cwnd_prior_ on a congestion event).  However, if fast
    //# convergence is enabled, _W_max_ may be further reduced based on
    //# the current saturation point.
    //= https://www.rfc-editor.org/rfc/rfc9438#section-4.7
    //= reason=Save actual pre-reduction cwnd; enabled fast convergence applies 17/20 only below old W_max, before beta reduction. Rejected erratum7806 is not applied.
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
    //= reason=Save actual pre-reduction cwnd; enabled fast convergence applies 17/20 only below old W_max, before beta reduction. Rejected erratum7806 is not applied.
    //# To speed up this
    //# bandwidth release by existing flows, the following fast convergence
    //# mechanism SHOULD be implemented.
    pub(crate) fn congestion(&mut self, cwnd: u32) {
        // RFC 9438 section 4.7: fast convergence, beta=0.7.
        self.w_max = if self.fast_convergence && cwnd < self.w_max {
            (u64::from(cwnd) * 17 / 20) as u32
        } else {
            cwnd
        };
        // Keep the published cwnd_prior definition; rejected erratum 7806
        // does not replace it with FlightSize.
        self.cwnd_prior = cwnd;
        self.reset_epoch();
        self.pause();
    }

    //= https://www.rfc-editor.org/rfc/rfc9438#section-4.8
    //= reason=Reset origin sentinel forces next CA epoch W_max=cwnd_epoch and K=0; standard post-RTO SS is controller-owned.
    //# During the first congestion avoidance stage after a timeout, CUBIC
    //# increases its congestion window size using Figure 1, where _t_ is the
    //# elapsed time since the beginning of the current congestion avoidance
    //# stage, _K_ is set to 0, and _W_max_ is set to the congestion window
    //# size at the beginning of the current congestion avoidance stage.
    pub(crate) fn timeout(&mut self) {
        // Section 4.8: first CA epoch after RTO uses K=0, W_max=cwnd_epoch.
        self.w_max = 0;
        self.reset_epoch();
        self.pause();
    }

    pub(crate) fn mss_changed(&mut self, old: u32, new: u32) {
        if new < old {
            self.w_max = (u64::from(self.w_max) * u64::from(new) / u64::from(old)) as u32;
            self.cwnd_prior = (u64::from(self.cwnd_prior) * u64::from(new) / u64::from(old)) as u32;
        }
        // Recompute K with the new segment unit on the next eligible CA ACK.
        self.reset_epoch();
        self.pause();
    }

    pub(crate) fn restart(&mut self) {
        self.reset_epoch();
        self.pause();
    }

    #[inline]
    fn seconds(&self, ticks: u64) -> u64 {
        let (recip, shift) = match self.timebase.units_per_second {
            1_000_000 => RECIP_US,
            1_000_000_000 => RECIP_NS,
            u => time_reciprocal(u),
        };
        let scaled = (u128::from(ticks) * u128::from(recip)) >> shift;
        scaled.min(u128::from(u64::MAX)) as u64
    }

    //= https://www.rfc-editor.org/rfc/rfc9438#section-4.1.2
    //= reason=Start stores W_est=cwnd_epoch and zero elapsed time; signed cube root uses byte-scaled C=0.4, including W_max below epoch origin.
    //# *  _K_: The time period in seconds it takes to increase the
    //# congestion window size at the beginning of the current congestion
    //# avoidance stage to _W_max_.
    //= https://www.rfc-editor.org/rfc/rfc9438#section-4.1.2
    //= reason=Start stores W_est=cwnd_epoch and zero elapsed time; signed cube root uses byte-scaled C=0.4, including W_max below epoch origin.
    //# *  _t_epoch_: The time in seconds at which the current congestion
    //# avoidance stage started.
    //= https://www.rfc-editor.org/rfc/rfc9438#section-4.1.2
    //= reason=Start stores W_est=cwnd_epoch and zero elapsed time; signed cube root uses byte-scaled C=0.4, including W_max below epoch origin.
    //# *  _cwnd_epoch_: The _cwnd_ at the beginning of the current
    //# congestion avoidance stage, i.e., at time _t_epoch_.
    //= https://www.rfc-editor.org/rfc/rfc9438#section-4.8
    //= reason=Start stores W_est=cwnd_epoch and zero elapsed time; signed cube root uses byte-scaled C=0.4, including W_max below epoch origin.
    //# In
    //# addition, for the Reno-friendly region, _W_est_ SHOULD be set to the
    //# congestion window size at the beginning of the current congestion
    //# avoidance stage.
    fn start_epoch(&mut self, cwnd: u32, mss: u32) {
        if self.w_max == 0 {
            self.w_max = cwnd;
            self.k = 0;
        } else {
            let diff = self.w_max.abs_diff(cwnd);
            let root = compute_k_q27(diff, mss) as i64;
            self.k = if self.w_max < cwnd { -root } else { root };
        }
        self.w_est = u64::from(cwnd.min(MAX_WINDOW)) << WINDOW_SHIFT;
        self.fraction = 0;
        self.elapsed = 0;
        self.set_flag(FLAG_EPOCH, true);
        self.invalidate_cache();
    }

    // C=0.4 segments/s^3. Evaluated in pure 64-bit fixed point (Q27 seconds -> Q32 bytes)
    // using hardware 64x64->128 multiplies and magic-constant divide by 5 (zero __udivti3).
    //= https://www.rfc-editor.org/rfc/rfc9438#section-4.1.1
    //= reason=Q27 seconds/Q32 bytes implement C=2/5 segments/s^3 and signed cubic offset; no low-C profile.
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
    //= reason=Q27 seconds/Q32 bytes implement C=2/5 segments/s^3 and signed cubic offset; no low-C profile.
    //# *  W_cubic(_t_): The congestion window in segments at time _t_ in
    //# seconds based on the cubic increase function, as described in
    //# Section 4.2.
    //= https://www.rfc-editor.org/rfc/rfc9438#section-4.2
    //= reason=Q27 seconds/Q32 bytes implement C=2/5 segments/s^3 and signed cubic offset; no low-C profile.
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
    //# avoidance stage started.  _K_ is the time period that the above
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
    //= reason=Q27 seconds/Q32 bytes implement C=2/5 segments/s^3 and signed cubic offset; no low-C profile.
    //# However, it is NOT
    //# RECOMMENDED to set _C_ to a very low value like 0.04, since CUBIC
    //# with a low _C_ cannot efficiently use the bandwidth in fast and long-
    //# distance networks.
    //= https://www.rfc-editor.org/rfc/rfc9438#section-5.1
    //= reason=Q27 seconds/Q32 bytes implement C=2/5 segments/s^3 and signed cubic offset; no low-C profile.
    //# Therefore, _C_ SHOULD be set to 0.4.
    fn window(&self, time: u64, mss: u32) -> u64 {
        let (negative, delta) = if self.k < 0 {
            (false, time.saturating_add(self.k.unsigned_abs()))
        } else {
            let k = self.k as u64;
            if time < k {
                (true, k - time)
            } else {
                (false, time - k)
            }
        };
        // Even at mss == 1, 0.4 * 1752^3 > MAX_WINDOW (2^31 - 1).
        const MAX_DELTA_Q27: u64 = 1752 * TIME_SCALE;
        let origin = u64::from(self.w_max.min(MAX_WINDOW)) << WINDOW_SHIFT;
        if delta >= MAX_DELTA_Q27 {
            return if negative { 0 } else { MAX_WINDOW_Q32 };
        }
        // delta < 1752 * 2^27 < 2^38.
        // sq = (delta^2) >> 22 (Q32 s^2, < 2^54).
        // cb = (sq * delta) >> 28 (Q31 s^3, < 1.16e19, fits in u64).
        // Q32 bytes = (2/5) * mss * (cb * 2) = (4 * mss * cb) / 5.
        let sq = (u128::from(delta) * u128::from(delta)) >> 22;
        let cb = ((sq * u128::from(delta)) >> 28) as u64;
        let q = cb / 5;
        let r = cb % 5;
        let m4 = 4 * u64::from(mss);
        let mag128 = u128::from(q) * u128::from(m4) + u128::from((r * m4) / 5);
        let magnitude = mag128.min(u128::from(MAX_WINDOW_Q32)) as u64;
        if negative {
            origin.saturating_sub(magnitude)
        } else {
            origin.saturating_add(magnitude).min(MAX_WINDOW_Q32)
        }
    }

    pub(crate) fn grow(&mut self, cwnd: u32, mss: u32) -> u32 {
        if !self.can_grow() || cwnd == 0 {
            return cwnd;
        }
        if !self.flag(FLAG_EPOCH) {
            self.start_epoch(cwnd, mss);
        }
        let cwnd_clamped = cwnd.min(MAX_WINDOW);
        let current = u64::from(cwnd_clamped) << WINDOW_SHIFT;
        let cwnd_prior_q32 = u64::from(self.cwnd_prior.min(MAX_WINDOW)) << WINDOW_SHIFT;
        let (alpha, denominator) = if self.w_est >= cwnd_prior_q32 {
            (1u64, 1u64)
        } else {
            (9u64, 17u64)
        };

        // RFC 9438 section 4.3, Figure 4: alpha=9/17, then 1 after
        // W_est reaches cwnd_prior. Unlike the cubic branch, byte-counted.
        //= https://www.rfc-editor.org/rfc/rfc9438#section-4.3
        //= reason=Beta=0.7 yields alpha=9/17; switches to one at W_est >= saved cwnd_prior.
        //# Thus, CUBIC uses Figure 4 to estimate the window size _W_est_ in the
        //# Reno-friendly region with
        //#
        //# 1 - β
        //# cubic
        //# α      = 3 * ──────────
        //# cubic       1 + β
        //# cubic
        //= https://www.rfc-editor.org/rfc/rfc9438#section-4.3
        //= reason=Beta=0.7 yields alpha=9/17; switches to one at W_est >= saved cwnd_prior.
        //# Once _W_est_ has grown to reach the _cwnd_ at the time of most
        //# recently setting _ssthresh_ -- that is, _W_est_ >= _cwnd_prior_ --
        //# the sender SHOULD set α__cubic_ to 1 to ensure that it can achieve
        //# the same congestion window increment rate as Reno, which uses AIMD(1,
        //# 0.5).
        //= https://www.rfc-editor.org/rfc/rfc9438#section-4.3
        //= reason=W_est begins at epoch cwnd; Figure4 is byte-counted with acknowledged bytes times SMSS divided by byte cwnd.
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
        //= https://www.rfc-editor.org/rfc/rfc9438#section-4.1.2
        //= reason=W_est begins at epoch cwnd; Figure4 is byte-counted with acknowledged bytes times SMSS divided by byte cwnd.
        //# *  _segments_acked_: Number of SMSS-sized segments acked when a "new
        //# ACK" is received, i.e., an ACK that cumulatively acknowledges the
        //# delivery of previously unacknowledged data.  This number will be a
        //# decimal value when a new ACK acknowledges an amount of data that
        //# is not SMSS-sized.  Specifically, it can be less than 1 when a new
        //# ACK acknowledges a segment smaller than the SMSS.
        let w_est_inc = w_est_increment_q32(self.acked, mss, cwnd_clamped, alpha, denominator);
        self.w_est = self.w_est.saturating_add(w_est_inc).min(MAX_WINDOW_Q32);

        let cache_hit = self.flag(FLAG_CACHE_VALID)
            && self.last_cwnd == cwnd_clamped
            && u32::from(self.last_mss) == mss
            && self.elapsed >= self.last_elapsed
            && self.elapsed - self.last_elapsed <= self.cache_window();

        let (w_cubic, target_inc) = if cache_hit {
            (self.cached_w_cubic, self.cached_target_inc)
        } else {
            let time = self.seconds(self.elapsed);
            let w_cubic = self.window(time, mss);
            //= https://www.rfc-editor.org/rfc/rfc9438#section-4.1.2
            //= reason=Target is next-SRTT curve value clamped between current cwnd and 1.5*cwnd, in Q32 bytes.
            //# *  _target_: Target value of the congestion window in segments after
            //# the next RTT -- that is, W_cubic(_t_ + _RTT_), as described in
            //# Section 4.2.
            //= https://www.rfc-editor.org/rfc/rfc9438#section-4.2
            //= reason=Target is next-SRTT curve value clamped between current cwnd and 1.5*cwnd, in Q32 bytes.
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
            let target = self
                .window(self.seconds(self.elapsed.saturating_add(self.rtt)), mss)
                .clamp(current, current + (current >> 1));
            let target_inc = cubic_increment_q32(target - current, mss, cwnd_clamped);
            if let Ok(mss16) = u16::try_from(mss) {
                self.set_flag(FLAG_CACHE_VALID, true);
                self.last_cwnd = cwnd_clamped;
                self.last_mss = mss16;
                self.last_elapsed = self.elapsed;
                self.cached_w_cubic = w_cubic;
                self.cached_target_inc = target_inc;
            }
            (w_cubic, target_inc)
        };

        //= https://www.rfc-editor.org/rfc/rfc9438#section-4.2
        //= reason=Compare the cubic curve to the independently updated Reno estimate; Reno-friendly ACK selects W_est without lowering cwnd.
        //# To summarize, CUBIC computes both W_cubic(_t_) and _W_est_ (see
        //# Section 4.3) on receiving a new ACK in congestion avoidance and
        //# chooses the larger of the two values.
        //= https://www.rfc-editor.org/rfc/rfc9438#section-4.3
        //= reason=Compare the cubic curve to the independently updated Reno estimate; Reno-friendly ACK selects W_est without lowering cwnd.
        //# If so, CUBIC is in the
        //# Reno-friendly region and _cwnd_ SHOULD be set to _W_est_ at each
        //# reception of a new ACK.
        if w_cubic < self.w_est {
            let next = self.w_est.max(current);
            self.fraction = 0;
            return ((next >> WINDOW_SHIFT) as u32).min(MAX_WINDOW);
        }

        // Published RFC 9438 sections 4.4/4.5 specify one increment per new
        // ACK, not per segment acknowledged. Reported erratum 9186 is not
        // normative (https://www.rfc-editor.org/eid9186/) and is NOT applied.
        // W_est above still uses
        // segments_acked. Sub-MSS ACKs also use this published per-ACK rule.
        //= https://www.rfc-editor.org/rfc/rfc9438#section-4.4
        //= reason=Same published per-new-ACK increment in concave and convex/equality regions, with fractional bytes retained; reported erratum9186 is not adopted.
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
        //= reason=Same published per-new-ACK increment in concave and convex/equality regions, with fractional bytes retained; reported erratum9186 is not adopted.
        //# In this region, _cwnd_ MUST be
        //# incremented by
        //#
        //# target - cwnd
        //# ─────────────
        //# cwnd
        //#
        //# for each received new ACK, where _target_ is calculated as described
        //# in Section 4.2.
        let total = u64::from(self.fraction).saturating_add(target_inc);
        let increase = (total >> WINDOW_SHIFT) as u32;
        self.fraction = (total & WINDOW_MASK) as u32;
        cwnd_clamped.saturating_add(increase).min(MAX_WINDOW)
    }
}

// Computes ceil(2^(bits + 62) / d) and shift = bits + 62 - TIME_SHIFT so that
// (ticks * recip) >> shift == floor(ticks * 2^TIME_SHIFT / d) with zero __udivti3.
fn time_reciprocal(units_per_second: u64) -> (u64, u8) {
    let d = units_per_second.max(1);
    let lz = d.leading_zeros();
    let bits = 64 - lz;
    let shift = (bits + 62 - TIME_SHIFT) as u8;
    let dn = d << lz;
    if dn == 1u64 << 63 {
        return (1u64 << 63, shift);
    }
    let d_hi = (dn >> 32) + 1;
    let q0 = if d_hi == 1u64 << 32 {
        1u64 << 30
    } else {
        (1u64 << 62) / d_hi
    };
    let mut q = q0 << 32;
    let err = (1u128 << 126) - u128::from(dn) * u128::from(q);
    q += ((u128::from(q) * (err >> 63)) >> 63) as u64;
    let mut rem = (1u128 << 126) - u128::from(dn) * u128::from(q);
    while rem >= u128::from(dn) {
        rem -= u128::from(dn);
        q += 1;
    }
    if rem != 0 {
        q += 1;
    }
    (q, shift)
}

// Computes floor((acked * mss * alpha * 2^32) / (cwnd * denominator)) in pure
// 64-bit arithmetic (zero __udivti3), saturated to MAX_WINDOW_Q32.
#[inline]
fn w_est_increment_q32(acked: u32, mss: u32, cwnd: u32, alpha: u64, denominator: u64) -> u64 {
    let d = u64::from(cwnd) * denominator; // <= 17 * (2^31 - 1) < 2^36
    let am = u64::from(acked) * u64::from(mss);
    let Some(num) = am.checked_mul(alpha) else {
        // Synthetic u32::MAX * MAX_WINDOW * 9 saturates MAX_WINDOW_Q32 anyway.
        return MAX_WINDOW_Q32;
    };
    let q_hi = num / d;
    if q_hi >= u64::from(MAX_WINDOW) {
        return MAX_WINDOW_Q32;
    }
    let r = num % d; // r < d < 2^36
    let q_lo = if r <= u64::from(u32::MAX) {
        (r << 32) / d
    } else {
        // r < 2^36 < 2^48: two 16-bit steps fit strictly inside u64.
        let t1 = r << 16;
        let q1 = t1 / d;
        let r1 = t1 % d;
        let q2 = (r1 << 16) / d;
        (q1 << 16) + q2
    };
    ((q_hi << 32) + q_lo).min(MAX_WINDOW_Q32)
}

// Computes floor((diff_q32 * mss) / cwnd) in pure 64-bit arithmetic (zero __udivti3).
// Precondition: diff_q32 <= 0.5 * cwnd * 2^32 < 2^62, cwnd <= MAX_WINDOW < 2^31, mss <= MAX_WINDOW.
#[inline]
fn cubic_increment_q32(diff_q32: u64, mss: u32, cwnd: u32) -> u64 {
    if diff_q32 == 0 {
        return 0;
    }
    let cwnd64 = u64::from(cwnd);
    let mss64 = u64::from(mss);
    let q = diff_q32 / cwnd64; // <= 2^31
    let r = diff_q32 % cwnd64; // < cwnd < 2^31
    // q * mss64 <= 2^62 and r * mss64 < 2^62: both fit strictly in u64.
    q.saturating_mul(mss64).saturating_add((r * mss64) / cwnd64)
}

// Computes floor((r << shift) / d) where 0 <= r < d < 2^31 and shift <= 78,
// using only native 64-bit divisions (zero __udivti3).
#[inline]
fn frac_div_u128(mut r: u64, d: u64, mut shift: u32) -> u128 {
    let mut out = 0u128;
    while shift > 0 {
        let step = shift.min(32);
        let t = r << step;
        let q = t / d;
        r = t % d;
        out = (out << step) + u128::from(q);
        shift -= step;
    }
    out
}

// Computes exact floor(cbrt(2.5 * diff / mss) * 2^TIME_SHIFT) in Q27 seconds
// using table-seeded 64-bit cube_root64 + one 64-bit Newton refinement (zero __udivti3).
fn compute_k_q27(diff: u32, mss: u32) -> u64 {
    if diff == 0 {
        return 0;
    }
    // 5 * diff * 2^(3 * 27) / (2 * mss) = (20 * diff / mss) * (2^26)^3.
    let num = 20 * u64::from(diff);
    let d = u64::from(mss.max(1));
    let q0 = num / d;
    let r0 = num % d;

    // Seed with 64-bit cube_root64 (21 bits precision -> shifts to within < 2^17 of K_q27).
    let (v, shift_out) = if q0 > 0 {
        let q_bits = 64 - q0.leading_zeros();
        let p = ((64 - q_bits) / 3).min(26);
        let sh = 3 * p;
        let v = (q0 << sh) + frac_div_u128(r0, d, sh) as u64;
        (v, 26 - p)
    } else {
        // 20 * diff < mss -> scale into top 63 bits of u64 (p = 21, shift_out = 5).
        let v = frac_div_u128(r0, d, 63) as u64;
        (v, 5)
    };

    let mut root = u64::from(cube_root64(v)) << shift_out;
    // Exact N = floor((20 * diff * 2^78) / d) < 2^114 via 3 native u64 divs.
    let n = (u128::from(q0) << 78) + frac_div_u128(r0, d, 78);
    if root == 0 {
        root = 1;
    }
    // One 64-bit Newton step expands ~21 bits to ~42 bits (>38 bits max K_q27).
    let cube = u128::from(root) * u128::from(root) * u128::from(root);
    if cube < n {
        let rem = n - cube;
        let denom = 3 * u128::from(root) * u128::from(root);
        let d_sh = (128 - denom.leading_zeros().min(rem.leading_zeros())).saturating_sub(64);
        let step = ((rem >> d_sh) as u64) / ((denom >> d_sh) as u64).max(1);
        root += step;
    }
    while (u128::from(root) + 1).pow(3) <= n {
        root += 1;
    }
    while u128::from(root).pow(3) > n {
        root -= 1;
    }
    root
}

/// Fast table-seeded 64-bit integer cube root: exact `floor(cbrt(value))`
/// in 2 native 64-bit divisions (zero `__udivti3`).
pub(crate) fn cube_root64(value: u64) -> u32 {
    const MAX_CBRT64: u64 = 2_642_245;
    if value == 0 {
        return 0;
    }
    let b = 64 - value.leading_zeros();
    if b <= 3 {
        return 1;
    }
    let s = (b - 1) / 3; // 1..=21
    let idx = (value >> (3 * (s - 1))) as usize; // 8..=63
    let seed = u64::from(CBRT_TABLE[idx]);
    let mut x = if s >= 6 {
        seed << (s - 6)
    } else {
        (seed >> (6 - s)).max(1)
    };
    // Two Newton-Raphson iterations expand ~6 bits to ~24 bits (>22 bits needed).
    x = (2 * x + value / (x * x)) / 3;
    x = (2 * x + value / (x * x)) / 3;
    if x > MAX_CBRT64 {
        x = MAX_CBRT64;
    }
    while x * x * x > value {
        x -= 1;
    }
    while x < MAX_CBRT64 && (x + 1) * (x + 1) * (x + 1) <= value {
        x += 1;
    }
    x as u32
}

#[cfg(test)]
mod tests;
