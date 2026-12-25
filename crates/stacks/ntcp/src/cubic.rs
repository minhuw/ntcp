use crate::{connection::CallerTimebase, seq::Seq};

const WINDOW_SHIFT: u32 = 32;
const WINDOW_SCALE: u64 = 1 << WINDOW_SHIFT;
const WINDOW_MASK: u64 = WINDOW_SCALE - 1;
const TIME_SHIFT: u32 = 27;
const TIME_SCALE: u64 = 1 << TIME_SHIFT;
const MAX_WINDOW: u32 = 0x7fff_ffff;
const MAX_WINDOW_Q32: u64 = (MAX_WINDOW as u64) << WINDOW_SHIFT;
const CACHE_WINDOW_US: u64 = 2_048;

const RECIP_US: (u64, u8) = (4_835_703_278_458_516_699, 55);
const RECIP_NS: (u64, u8) = (4_951_760_157_141_521_100, 65);

const FLAG_EPOCH: u8 = 1 << 0;
const FLAG_ACTIVE: u8 = 1 << 1;
const FLAG_CACHE_VALID: u8 = 1 << 2;
const FLAG_LAST_ECN_ABE: u8 = 1 << 3;

const CBRT_TABLE: [u8; 64] = [
    0, 32, 40, 46, 51, 55, 58, 61, 64, 67, 69, 71, 73, 75, 77, 79, 81, 82, 84, 85, 87, 88, 90, 91,
    92, 94, 95, 96, 97, 98, 99, 100, 102, 103, 104, 105, 106, 107, 108, 109, 110, 110, 111, 112,
    113, 114, 115, 116, 116, 117, 118, 119, 120, 120, 121, 122, 123, 123, 124, 125, 126, 126, 127, 127,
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
    w_est: u64,
    k: i64,
    elapsed: u64,
    last_clock: u64,
    rtt: u64,
    timebase: CallerTimebase,
    last_elapsed: u64,
    cached_w_cubic: u64,
    cached_target_inc: u64,
    limited_end: Option<Seq>,
    w_max: u32,
    cwnd_prior: u32,
    acked: u32,
    fraction: u32,
    last_cwnd: u32,
    last_mss: u16,
    pub(crate) fast_convergence: bool,
    flags: u8,
}

impl core::fmt::Debug for Cubic {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Cubic")
            .field("w_max", &self.w_max).field("fast_convergence", &self.fast_convergence)
            .field("cwnd_prior", &self.cwnd_prior).field("w_est", &self.w_est)
            .field("fraction", &self.fraction).field("k", &self.k)
            .field("epoch", &self.flag(FLAG_EPOCH)).field("elapsed", &self.elapsed)
            .field("last_clock", &self.last_clock).field("active", &self.flag(FLAG_ACTIVE))
            .field("limited_end", &self.limited_end).field("acked", &self.acked)
            .field("rtt", &self.rtt).field("timebase", &self.timebase)
            .field("cache_valid", &self.flag(FLAG_CACHE_VALID))
            .finish()
    }
}

const _: () = {
    use core::mem::{align_of, size_of};
    assert!(size_of::<Cubic>() == 112 && align_of::<Cubic>() == 16 && size_of::<Option<Cubic>>() == 112);
};

impl Cubic {
    pub(crate) fn new(timebase: CallerTimebase) -> Self {
        Self {
            w_est: 0, k: 0, elapsed: 0, last_clock: 0, rtt: 0, timebase,
            last_elapsed: 0, cached_w_cubic: 0, cached_target_inc: 0, limited_end: None,
            w_max: 0, cwnd_prior: 0, acked: 0, fraction: 0, last_cwnd: 0, last_mss: 0,
            fast_convergence: true, flags: 0,
        }
    }

    #[inline(always)] fn flag(&self, bit: u8) -> bool { self.flags & bit != 0 }
    #[inline(always)] fn set_flag(&mut self, bit: u8, value: bool) { if value { self.flags |= bit; } else { self.flags &= !bit; } }
    #[inline(always)] fn invalidate_cache(&mut self) { self.flags &= !FLAG_CACHE_VALID; }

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
    #[inline(always)]
    fn clock(&mut self, now: u64) {
        const ACTIVE_EPOCH: u8 = FLAG_ACTIVE | FLAG_EPOCH;
        if (self.flags & ACTIVE_EPOCH) == ACTIVE_EPOCH {
            self.elapsed = self.elapsed.saturating_add(now.saturating_sub(self.last_clock));
        }
        self.last_clock = now;
    }

    //= https://www.rfc-editor.org/rfc/rfc9438#section-5.8
    //= reason=Committed underfilled output or ACK-drained flight pauses curve time while historical full-flight ACK credit survives. A flight the receiver window ends below cwnd is underfilled output like any other; the window an ACK announces takes no credit.
    //# A flow is application limited if it is currently sending less than
    //# what is allowed by the congestion window.  This can happen if the
    //# flow is limited by either the sender application or the receiver
    //# application (via the receiver's advertised window) and thus sends
    //# less data than what is allowed by the sender's congestion window.
    //= https://www.rfc-editor.org/rfc/rfc9438#section-5.8
    //= reason=Committed underfilled output or ACK-drained flight pauses curve time while historical full-flight ACK credit survives. A flight the receiver window ends below cwnd is underfilled output like any other; the window an ACK announces takes no credit.
    //# CUBIC does not increase its congestion window if a flow is
    //# application limited.  Per Section 4.2, it is required that _t_ in
    //# Figure 1 not include application-limited periods, such as idle
    //# periods; otherwise, W_cubic(_t_) might be very high after restarting
    //# from these periods.
    //= https://www.rfc-editor.org/rfc/rfc9438#section-4.6
    //= reason=Committed underfilled output or ACK-drained flight pauses curve time while historical full-flight ACK credit survives. A flight the receiver window ends below cwnd is underfilled output like any other; the window an ACK announces takes no credit.
    //# Implementations
    //# that use _cwnd_ MUST use other measures to prevent _cwnd_ from
    //# growing when the volume of bytes in flight is smaller than
    //# _cwnd_.
    #[cfg_attr(not(test), allow(dead_code))]
    #[inline(always)]
    pub(crate) fn sent(&mut self, now: u64, flight: u32, cwnd: u32, end: Seq, recovery: bool, cwnd_limited: bool) {
        let active = !recovery && (flight >= cwnd || cwnd_limited) && cwnd != 0;
        self.sent_active(now, end, active);
    }

    #[inline(always)]
    pub(crate) fn sent_active(&mut self, now: u64, end: Seq, active: bool) {
        let flags = self.flags;
        if flags & FLAG_ACTIVE != 0 {
            if flags & FLAG_EPOCH != 0 {
                self.elapsed = self.elapsed.saturating_add(now.saturating_sub(self.last_clock));
            }
            if !active {
                self.flags = flags & !FLAG_ACTIVE;
            }
        }
        self.last_clock = now;
        if active {
            self.flags = flags | FLAG_ACTIVE;
            self.limited_end = Some(end);
        }
    }

    #[inline(always)]
    pub(crate) fn has_limited_end(&self) -> bool { self.limited_end.is_some() }

    #[inline(always)]
    pub(crate) fn prepare_ack_idle(&mut self, now: u64) {
        debug_assert!(self.limited_end.is_none() && !self.flag(FLAG_ACTIVE));
        self.last_clock = now;
        self.acked = 0;
    }

    #[inline(always)]
    pub(crate) fn clear_active(&mut self) {
        if self.flags & FLAG_ACTIVE != 0 {
            self.flags &= !FLAG_ACTIVE;
        }
    }

    #[inline]
    pub(crate) fn prepare_ack(&mut self, now: u64, rtt: Option<u64>, ack: Seq, acked: u32, growth_allowed: bool) {
        self.clock(now);
        if let Some(end) = self.limited_end {
            let new_rtt = rtt.unwrap_or(0);
            if new_rtt != self.rtt { self.invalidate_cache(); self.rtt = new_rtt; }
            if !growth_allowed {
                self.pause();
            } else {
                let start = ack.wrapping_add(0u32.wrapping_sub(acked));
                self.acked = if end.after(start) { acked.min(end.distance_from(start)) } else { 0 };
                if ack.at_or_after(end) {
                    self.limited_end = None;
                    self.flags &= !FLAG_ACTIVE;
                }
            }
        } else {
            self.acked = 0;
            if !growth_allowed {
                self.flags &= !FLAG_ACTIVE;
                self.invalidate_cache();
            }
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
    pub(crate) fn growth_prefix(&self, start: Seq, bytes: u32) -> u32 {
        self.limited_end.map_or(0, |end| if end.after(start) { bytes.min(end.distance_from(start)) } else { 0 })
    }

    pub(crate) fn discount_ack_growth(&mut self, bytes: u32) { self.acked = self.acked.saturating_sub(bytes); }

    //= https://www.rfc-editor.org/rfc/rfc9438#section-4.2
    //= reason=Post-growth ACK flight below current cwnd freezes clock immediately, without discarding historical committed-flight ACK eligibility. Committed full-window refill reactivates it; receiver limitation independently revokes growth credit.
    //# The elapsed time _t_ in Figure 1 MUST NOT include periods during
    //# which _cwnd_ has not been updated due to application-limited behavior
    //# (see Section 5.8).
    pub(crate) fn ack_flight(&mut self, flight: u32, cwnd: u32) {
        if !(cwnd != 0 && flight >= cwnd) { self.set_flag(FLAG_ACTIVE, false); }
    }

    fn pause(&mut self) {
        self.limited_end = None;
        self.set_flag(FLAG_ACTIVE, false);
        self.acked = 0;
        self.invalidate_cache();
    }

    pub(crate) fn can_grow(&self) -> bool { self.acked != 0 }
    pub(crate) fn slow_start_acked(&self) -> u32 { self.acked }
    pub(crate) fn limited_end(&self) -> Option<Seq> { self.limited_end }
    pub(crate) fn timebase(&self) -> CallerTimebase { self.timebase }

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
        self.set_flag(FLAG_LAST_ECN_ABE, false);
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
        self.congestion_with_abe(cwnd, false);
    }

    //= https://www.rfc-editor.org/rfc/rfc8511#section-3.1
    //# The results of these tests indicate that CUBIC connections benefit from beta_{ecn} of 0.85 (cf. beta_{loss} = 0.7), and NewReno connections see improvements with beta_{ecn} in the range 0.7 to 0.85 (cf. beta_{loss} = 0.5).
    pub(crate) fn congestion_with_abe(&mut self, cwnd: u32, abe_ecn: bool) {
        self.w_max = if self.fast_convergence && cwnd < self.w_max {
            // Fast convergence: (1 + beta) / 2.
            // beta_loss = 0.7 -> 17/20; RFC 8511 ABE beta_ecn = 0.85 -> 37/40.
            let (num, den) = if abe_ecn { (37u64, 40u64) } else { (17u64, 20u64) };
            (u64::from(cwnd) * num / den) as u32
        } else {
            cwnd
        };
        self.cwnd_prior = cwnd;
        self.set_flag(FLAG_LAST_ECN_ABE, abe_ecn);
        self.restart();
    }

    pub(crate) fn w_max(&self) -> u32 { self.w_max }
    pub(crate) fn set_w_max(&mut self, w_max: u32) { self.w_max = w_max; }
    #[cfg(test)]
    pub(crate) fn test_undo_fields(&self) -> (u32, u32, i64, u64, u64, bool) {
        (self.cwnd_prior, self.w_max, self.k, self.elapsed, self.w_est, self.flag(FLAG_EPOCH))
    }

    pub(crate) fn sync_clock_after_undo(&mut self, now: u64, restored_cwnd: u32) {
        self.last_clock = now;
        self.set_flag(FLAG_ACTIVE, false);
        self.limited_end = None;
        self.acked = 0;
        let cwnd_q32 = u64::from(restored_cwnd.min(MAX_WINDOW)) << WINDOW_SHIFT;
        if self.w_est > cwnd_q32 {
            self.w_est = cwnd_q32;
            self.fraction = 0;
        }
        self.invalidate_cache();
    }

    //= https://www.rfc-editor.org/rfc/rfc9438#section-4.8
    //= reason=Reset origin sentinel forces next CA epoch W_max=cwnd_epoch and K=0; standard post-RTO SS is controller-owned.
    //# During the first congestion avoidance stage after a timeout, CUBIC
    //# increases its congestion window size using Figure 1, where _t_ is the
    //# elapsed time since the beginning of the current congestion avoidance
    //# stage, _K_ is set to 0, and _W_max_ is set to the congestion window
    //# size at the beginning of the current congestion avoidance stage.
    pub(crate) fn timeout(&mut self) {
        self.w_max = 0;
        self.set_flag(FLAG_LAST_ECN_ABE, false);
        self.restart();
    }

    pub(crate) fn mss_changed(&mut self, old: u32, new: u32) {
        if new < old {
            self.w_max = (u64::from(self.w_max) * u64::from(new) / u64::from(old)) as u32;
            self.cwnd_prior = (u64::from(self.cwnd_prior) * u64::from(new) / u64::from(old)) as u32;
        }
        self.restart();
    }

    pub(crate) fn restart(&mut self) { self.reset_epoch(); self.pause(); }

    #[inline]
    fn seconds(&self, ticks: u64) -> u64 {
        let (recip, shift) = match self.timebase.units_per_second {
            1_000_000 => RECIP_US,
            1_000_000_000 => RECIP_NS,
            u => time_reciprocal(u),
        };
        ((u128::from(ticks) * u128::from(recip)) >> shift).min(u128::from(u64::MAX)) as u64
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
            let root = compute_k_q27(self.w_max.abs_diff(cwnd), mss) as i64;
            self.k = if self.w_max < cwnd { -root } else { root };
        }
        self.w_est = u64::from(cwnd.min(MAX_WINDOW)) << WINDOW_SHIFT;
        self.fraction = 0;
        self.elapsed = 0;
        self.set_flag(FLAG_EPOCH, true);
        self.invalidate_cache();
    }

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
            if time < k { (true, k - time) } else { (false, time - k) }
        };
        const MAX_DELTA_Q27: u64 = 1752 * TIME_SCALE;
        let origin = u64::from(self.w_max.min(MAX_WINDOW)) << WINDOW_SHIFT;
        if delta >= MAX_DELTA_Q27 { return if negative { 0 } else { MAX_WINDOW_Q32 }; }
        let sq = (u128::from(delta) * u128::from(delta)) >> 22;
        let cb = ((sq * u128::from(delta)) >> 28) as u64;
        let m4 = 4 * u64::from(mss);
        let mag = (u128::from(cb / 5) * u128::from(m4) + u128::from(((cb % 5) * m4) / 5)).min(u128::from(MAX_WINDOW_Q32)) as u64;
        if negative { origin.saturating_sub(mag) } else { origin.saturating_add(mag).min(MAX_WINDOW_Q32) }
    }

    pub(crate) fn grow(&mut self, cwnd: u32, mss: u32) -> u32 {
        if !self.can_grow() || cwnd == 0 { return cwnd; }
        if !self.flag(FLAG_EPOCH) { self.start_epoch(cwnd, mss); }
        let cwnd_clamped = cwnd.min(MAX_WINDOW);
        let current = u64::from(cwnd_clamped) << WINDOW_SHIFT;
        let cwnd_prior_q32 = u64::from(self.cwnd_prior.min(MAX_WINDOW)) << WINDOW_SHIFT;
        // RFC 9438 §4.3: alpha_cubic = 3 * (1 - beta) / (1 + beta).
        // beta_loss = 0.7 -> 9/17; RFC 8511 ABE beta_ecn = 0.85 -> 9/37.
        let (alpha, denominator) = if self.w_est >= cwnd_prior_q32 {
            (1u64, 1u64)
        } else if self.flag(FLAG_LAST_ECN_ABE) {
            (9u64, 37u64)
        } else {
            (9u64, 17u64)
        };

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
            && self.last_cwnd == cwnd_clamped && u32::from(self.last_mss) == mss
            && self.elapsed >= self.last_elapsed && self.elapsed - self.last_elapsed <= self.cache_window();
        let (w_cubic, target_inc) = if cache_hit {
            (self.cached_w_cubic, self.cached_target_inc)
        } else {
            let w_cubic = self.window(self.seconds(self.elapsed), mss);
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
            let target = self.window(self.seconds(self.elapsed.saturating_add(self.rtt)), mss).clamp(current, current + (current >> 1));
            let target_inc = cubic_increment_q32(target - current, mss, cwnd_clamped);
            if let Ok(mss16) = u16::try_from(mss) {
                self.set_flag(FLAG_CACHE_VALID, true);
                (self.last_cwnd, self.last_mss, self.last_elapsed, self.cached_w_cubic, self.cached_target_inc) =
                    (cwnd_clamped, mss16, self.elapsed, w_cubic, target_inc);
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

        //= https://www.rfc-editor.org/rfc/rfc9438#section-4.3
        //= reason=Unconditionally compares W_cubic(t) < W_est on every CA ACK regardless of whether cwnd is below or at/above W_max.
        //# When receiving a new ACK in congestion avoidance (where
        //# _cwnd_ could be greater than or less than _W_max_), CUBIC checks
        //# whether W_cubic(_t_) is less than _W_est_.
        if w_cubic < self.w_est {
            self.fraction = 0;
            return ((self.w_est.max(current) >> WINDOW_SHIFT) as u32).min(MAX_WINDOW);
        }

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

        //= https://www.rfc-editor.org/rfc/rfc9438#section-4.4
        //= reason=Concave per-new-ACK (target - cwnd)/cwnd increment with retained Q32 fractional bytes.
        //# In this region, _cwnd_ MUST be incremented
        //# by

        //= https://www.rfc-editor.org/rfc/rfc9438#section-4.5
        //= reason=Outside the Reno-friendly region, cwnd >= W_max enters the convex probing path using the same per-new-ACK cubic increment.
        //# When receiving a new ACK in congestion avoidance, if CUBIC is not in
        //# the Reno-friendly region and _cwnd_ is larger than or equal to
        //# _W_max_, then CUBIC is in the convex region.

        //= https://www.rfc-editor.org/rfc/rfc9438#section-4.5
        //= reason=Convex per-new-ACK (target - cwnd)/cwnd increment with retained Q32 fractional bytes.
        //# In this region, _cwnd_ MUST be
        //# incremented by
        let total = u64::from(self.fraction).saturating_add(target_inc);
        self.fraction = (total & WINDOW_MASK) as u32;
        cwnd_clamped.saturating_add((total >> WINDOW_SHIFT) as u32).min(MAX_WINDOW)
    }
}

fn time_reciprocal(units_per_second: u64) -> (u64, u8) {
    let d = units_per_second.max(1);
    let lz = d.leading_zeros();
    let shift = (64 - lz + 62 - TIME_SHIFT) as u8;
    let dn = d << lz;
    if dn == 1u64 << 63 { return (1u64 << 63, shift); }
    let d_hi = (dn >> 32) + 1;
    let q0 = if d_hi == 1u64 << 32 { 1u64 << 30 } else { (1u64 << 62) / d_hi };
    let mut q = q0 << 32;
    let err = (1u128 << 126) - u128::from(dn) * u128::from(q);
    q += ((u128::from(q) * (err >> 63)) >> 63) as u64;
    let mut rem = (1u128 << 126) - u128::from(dn) * u128::from(q);
    while rem >= u128::from(dn) { rem -= u128::from(dn); q += 1; }
    (q + u64::from(rem != 0), shift)
}

#[inline]
fn w_est_increment_q32(acked: u32, mss: u32, cwnd: u32, alpha: u64, denominator: u64) -> u64 {
    let d = u64::from(cwnd) * denominator;
    let Some(num) = (u64::from(acked) * u64::from(mss)).checked_mul(alpha) else { return MAX_WINDOW_Q32 };
    let q_hi = num / d;
    if q_hi >= u64::from(MAX_WINDOW) { return MAX_WINDOW_Q32; }
    let r = num % d;
    let q_lo = if r <= u64::from(u32::MAX) {
        (r << 32) / d
    } else {
        let t1 = r << 16;
        ((t1 / d) << 16) + (((t1 % d) << 16) / d)
    };
    ((q_hi << 32) + q_lo).min(MAX_WINDOW_Q32)
}

#[inline]
fn cubic_increment_q32(diff_q32: u64, mss: u32, cwnd: u32) -> u64 {
    if diff_q32 == 0 { return 0; }
    let (cwnd64, mss64) = (u64::from(cwnd), u64::from(mss));
    (diff_q32 / cwnd64).saturating_mul(mss64).saturating_add(((diff_q32 % cwnd64) * mss64) / cwnd64)
}

#[inline]
fn frac_div_u128(mut r: u64, d: u64, mut shift: u32) -> u128 {
    let mut out = 0u128;
    while shift > 0 {
        let step = shift.min(32);
        let t = r << step;
        out = (out << step) + u128::from(t / d);
        r = t % d;
        shift -= step;
    }
    out
}

fn compute_k_q27(diff: u32, mss: u32) -> u64 {
    if diff == 0 { return 0; }
    let (num, d) = (20 * u64::from(diff), u64::from(mss.max(1)));
    let (q0, r0) = (num / d, num % d);
    let (v, shift_out) = if q0 > 0 {
        let p = (q0.leading_zeros() / 3).min(26);
        let sh = 3 * p;
        ((q0 << sh) + frac_div_u128(r0, d, sh) as u64, 26 - p)
    } else {
        (frac_div_u128(r0, d, 63) as u64, 5)
    };
    let mut root = (u64::from(cube_root64(v)) << shift_out).max(1);
    let n = (u128::from(q0) << 78) + frac_div_u128(r0, d, 78);
    let cube = u128::from(root).pow(3);
    if cube < n {
        let (rem, denom) = (n - cube, 3 * u128::from(root) * u128::from(root));
        let d_sh = (128 - denom.leading_zeros().min(rem.leading_zeros())).saturating_sub(64);
        root += ((rem >> d_sh) as u64) / ((denom >> d_sh) as u64).max(1);
    }
    while (u128::from(root) + 1).pow(3) <= n { root += 1; }
    while u128::from(root).pow(3) > n { root -= 1; }
    root
}

pub(crate) fn cube_root64(value: u64) -> u32 {
    const MAX_CBRT64: u64 = 2_642_245;
    if value == 0 { return 0; }
    let b = 64 - value.leading_zeros();
    if b <= 3 { return 1; }
    let s = (b - 1) / 3;
    let seed = u64::from(CBRT_TABLE[(value >> (3 * (s - 1))) as usize]);
    let mut x = if s >= 6 { seed << (s - 6) } else { (seed >> (6 - s)).max(1) };
    x = (2 * x + value / (x * x)) / 3;
    x = ((2 * x + value / (x * x)) / 3).min(MAX_CBRT64);
    while x * x * x > value { x -= 1; }
    while x < MAX_CBRT64 && (x + 1) * (x + 1) * (x + 1) <= value { x += 1; }
    x as u32
}

#[cfg(test)]
mod tests;
