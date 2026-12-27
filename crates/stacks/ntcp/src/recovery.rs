use alloc::{boxed::Box, vec::Vec};
use core::cmp::Ordering;
use crate::{connection::CallerTimebase, cubic::Cubic, hystart::{HyStart, StartupAck}, rack::Counts, seq::Seq};

const MIN_RTO: u64 = 1_000_000;
pub(crate) const MAX_RTO: u64 = 60_000_000;
const MAX_WINDOW: u32 = 0x7fff_ffff;

#[derive(Clone, Debug)]
pub(crate) struct RttEstimator {
    srtt: Option<u64>,
    variance: u64,
    rto: u64,
    margin: u64,
    maximum: u64,
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.1
//# The RTO MUST be computed according to the algorithm in [10], including Karn's algorithm
//# for taking RTT samples (MUST-18).
#[inline]
fn smooth<const SHIFT: u32>(old: u64, sample: u64) -> u64 {
    (i128::from(old) + ((i128::from(sample) - i128::from(old)) >> SHIFT)) as u64
}

impl RttEstimator {
    #[cfg(test)]
    pub(crate) fn new(minimum: u64) -> Self { Self::with_timebase(minimum, CallerTimebase::default()) }

    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= reason=Initial estimator RTO is MIN_RTO (1 second in caller ticks) regardless of configured sampled minimum.
    //# (2.1) Until a round-trip time (RTT) measurement has been made for a
    //# segment sent between the sender and receiver, the sender SHOULD
    //# set RTO <- 1 second, though the "backing off" on repeated
    //# retransmission discussed in (5.5) still applies.

    //= https://www.rfc-editor.org/rfc/rfc8961#section-4
    //# In the absence of any knowledge about the latency of a path, the initial RTO MUST be conservatively set to no less than 1 second.
    pub(crate) fn with_timebase(minimum: u64, timebase: CallerTimebase) -> Self {
        assert!((1..=MAX_RTO).contains(&minimum));
        Self {
            margin: timebase.ticks_from_us(minimum.max(1_000)),
            maximum: timebase.ticks_from_us(MAX_RTO),
            srtt: None, variance: 0, rto: timebase.ticks_from_us(MIN_RTO),
        }
    }

    pub(crate) fn srtt(&self) -> Option<u64> { self.srtt }
    pub(crate) fn variance(&self) -> u64 { self.variance }
    pub(crate) fn rto(&self) -> u64 { self.rto }

    #[inline]
    fn update_rto(&mut self, srtt: u64) {
        self.srtt = Some(srtt);
        self.rto = srtt.saturating_add(self.variance.saturating_mul(4).max(self.margin)).min(self.maximum);
    }
    //= https://www.rfc-editor.org/rfc/rfc6298#section-1
    //= reason=Estimator evidence for default/configured >=1s minimums; K=4, alpha=1/8, beta=1/4 and the larger of 1000us and rto_min_us in place of G, which section 1 allows. Explicit subsecond Linux compatibility is a scoped SHOULD departure, not universal MUST conformance; connection sampling/timer evidence is separate.
    //# However, a TCP MUST NOT be more aggressive than the following algorithms allow.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= reason=RTT estimator only; integer caller ticks with K=4, alpha=1/8, beta=1/4 and the larger of 1000us and rto_min_us in place of G, which section 1 allows; caller sampling and timer lifecycle audited separately.
    //# (2.2) When the first RTT measurement R is made, the host MUST set
    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= reason=RTT estimator only; integer caller ticks with K=4, alpha=1/8, beta=1/4 and the larger of 1000us and rto_min_us in place of G, which section 1 allows; caller sampling and timer lifecycle audited separately.
    //# (2.3) When a subsequent RTT measurement R' is made, a host MUST set
    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= reason=RTT estimator only; integer caller ticks with K=4, alpha=1/8, beta=1/4 and the larger of 1000us and rto_min_us in place of G, which section 1 allows; caller sampling and timer lifecycle audited separately.
    //# That is, updating RTTVAR and SRTT MUST be computed in the above order.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= reason=RTT estimator only; integer caller ticks with K=4, alpha=1/8, beta=1/4 and the larger of 1000us and rto_min_us in place of G, which section 1 allows; caller sampling and timer lifecycle audited separately.
    //# The above SHOULD be computed using alpha=1/8 and beta=1/4 (as suggested in [JK88]).
    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= reason=RTT estimator only; integer caller ticks with K=4, alpha=1/8, beta=1/4 and the larger of 1000us and rto_min_us in place of G, which section 1 allows; caller sampling and timer lifecycle audited separately.
    //# After the computation, a host MUST update RTO <- SRTT + max (G, K*RTTVAR)
    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= reason=Estimator evidence for default/configured >=1s minimums; K=4, alpha=1/8, beta=1/4 and the larger of 1000us and rto_min_us in place of G, which section 1 allows. Explicit subsecond Linux compatibility is a scoped SHOULD departure, not universal MUST conformance; connection sampling/timer evidence is separate.
    //# (2.4) Whenever RTO is computed, if it is less than 1 second, then the RTO SHOULD be
    //# rounded up to 1 second.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= reason=RTT estimator only; integer caller ticks with K=4, alpha=1/8, beta=1/4 and the larger of 1000us and rto_min_us in place of G, which section 1 allows; caller sampling and timer lifecycle audited separately.
    //# (2.5) A maximum value MAY be placed on RTO provided it is at least 60 seconds.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-4
    //= reason=RTT estimator only; integer caller ticks with K=4, alpha=1/8, beta=1/4 and the larger of 1000us and rto_min_us in place of G, which section 1 allows; caller sampling and timer lifecycle audited separately.
    //# However, if the K*RTTVAR term in the RTO calculation equals zero, the variance term
    //# MUST be rounded to G seconds (i.e., use the equation given in step 2.3).
    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= reason=RTT estimator only; integer caller ticks with K=4, alpha=1/8, beta=1/4 and the larger of 1000us and rto_min_us in place of G, which section 1 allows; caller sampling and timer lifecycle audited separately.
    //# To compute the current RTO, a TCP sender maintains two state variables, SRTT (smoothed
    //# round-trip time) and RTTVAR (round-trip time variation). In addition, we assume a
    //# clock granularity of G seconds.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= reason=RTT estimator only; integer caller ticks with K=4, alpha=1/8, beta=1/4 and the larger of 1000us and rto_min_us in place of G, which section 1 allows; caller sampling and timer lifecycle audited separately.
    //# SRTT <- R RTTVAR <- R/2 RTO <- SRTT + max (G, K*RTTVAR) where K = 4.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= reason=RTT estimator only; integer caller ticks with K=4, alpha=1/8, beta=1/4 and the larger of 1000us and rto_min_us in place of G, which section 1 allows; caller sampling and timer lifecycle audited separately.
    //# RTTVAR <- (1 - beta) * RTTVAR + beta * |SRTT - R'| SRTT <- (1 - alpha) * SRTT + alpha
    //# * R'
    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= reason=RTT estimator only; integer caller ticks with K=4, alpha=1/8, beta=1/4 and the larger of 1000us and rto_min_us in place of G, which section 1 allows; caller sampling and timer lifecycle audited separately.
    //# The value of SRTT used in the update to RTTVAR is its value before updating SRTT
    //# itself using the second assignment.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-5
    //= reason=RTT estimator only; integer caller ticks with K=4, alpha=1/8, beta=1/4 and the larger of 1000us and rto_min_us in place of G, which section 1 allows; caller sampling and timer lifecycle audited separately.
    //# Note that after retransmitting, once a new RTT measurement is obtained (which can only
    //# happen when new data has been sent and acknowledged), the computations outlined in
    //# Section 2 are performed, including the computation of RTO, which may result in
    //# "collapsing" RTO back down after it has been subject to exponential back off (rule
    //# 5.5).
    //= https://www.rfc-editor.org/rfc/rfc8961#section-4
    //# (a)  The RTO SHOULD be set based on multiple observations of the
    //# FT when available.
    //= https://www.rfc-editor.org/rfc/rfc8961#section-4
    //# (b)  FT observations SHOULD be taken and incorporated into the
    //# RTO at least once per RTT or as frequently as data is
    //# exchanged in cases where that happens less frequently than
    //# once per RTT.
    //= https://www.rfc-editor.org/rfc/rfc8961#section-4
    //# The backoff SHOULD be removed after
    //# either (a) the subsequent successful transmission of non-
    //# retransmitted data, or (b) an RTO passes without detecting
    //# additional losses.

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.1
    //# Because of the variability of the networks that compose an
    //# internetwork system and the wide range of uses of TCP connections,
    //# the retransmission timeout (RTO) must be dynamically determined.

    //= https://www.rfc-editor.org/rfc/rfc6298#section-4
    //= reason=RttEstimator::update_rto adds max(G, configured minimum, 4*RTTVAR) to SRTT. Section 1 permits this larger margin when the minimum exceeds G (1 ms).
    //# RTO <- SRTT + max (G, K*RTTVAR)
    pub(crate) fn sample(&mut self, rtt_ticks: u64) {
        let srtt = match self.srtt {
            None => { self.variance = rtt_ticks / 2; rtt_ticks }
            Some(old) => { self.variance = smooth::<2>(self.variance, old.abs_diff(rtt_ticks)); smooth::<3>(old, rtt_ticks) }
        };
        self.update_rto(srtt);
    }
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.2
    //# A TCP endpoint MUST implement the basic congestion control algorithms slow start,
    //# congestion avoidance, and exponential backoff of RTO to avoid creating congestion
    //# collapse conditions (MUST-19).
    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= reason=Estimator exponential doubling capped at 60 seconds; timeout caller invokes this before successful output commits the timer.
    //# (2.1) Until a round-trip time (RTT) measurement has been made for a segment sent
    //# between the sender and receiver, the sender SHOULD set RTO <- 1 second, though the
    //# "backing off" on repeated retransmission discussed in (5.5) still applies.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= reason=Estimator exponential doubling capped at 60 seconds; timeout caller invokes this before successful output commits the timer.
    //# (2.5) A maximum value MAY be placed on RTO provided it is at least 60 seconds.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-5
    //= reason=Estimator exponential doubling capped at 60 seconds; timeout caller invokes this before successful output commits the timer.
    //# (5.5) The host MUST set RTO <- RTO * 2 ("back off the timer").
    //= https://www.rfc-editor.org/rfc/rfc8961#section-4
    //# (4)  Each time the RTO is used to detect a loss, the value of the RTO
    //# MUST be exponentially backed off such that the next firing
    //# requires a longer interval.
    //= https://www.rfc-editor.org/rfc/rfc8961#section-4
    //# A maximum value MAY be placed on the RTO.
    //= https://www.rfc-editor.org/rfc/rfc8961#section-4
    //# The maximum RTO MUST
    //# NOT be less than 60 seconds (as specified in [RFC6298]).

    //= https://www.rfc-editor.org/rfc/rfc6298#section-5
    //= reason=RttEstimator::backoff caps doubled RTO at self.maximum (60s in caller ticks).
    //# The
    //# maximum value discussed in (2.5) above may be used to provide
    //# an upper bound to this doubling operation.
    pub(crate) fn backoff(&mut self) { self.rto = self.rto.saturating_mul(2).min(self.maximum); }

    //= https://www.rfc-editor.org/rfc/rfc6298#section-5
    //= reason=Re-initializes internal estimator RTO to max(current, 3s) on handshake completion after SYN timeout so subsequent backoff doubles from 3s rather than stale 2s and pacing/GSO observe >=3s.
    //# (5.7) If the timer expires awaiting the ACK of a SYN segment and the
    //# TCP implementation is using an RTO less than 3 seconds, the RTO
    //# MUST be re-initialized to 3 seconds when data transmission
    //# begins (i.e., after the three-way handshake completes).
    pub(crate) fn reinit_min_rto(&mut self, floor: u64) {
        self.rto = self.rto.max(floor).min(self.maximum);
    }

    pub(crate) fn sync_from_fast(&mut self, srtt_ticks: u64, variance_ticks: u64) {
        self.variance = variance_ticks;
        self.update_rto(srtt_ticks);
    }
}
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.2
//= reason=Selectable RFC 5681 Reno-style and RFC 6582 NewReno recovery with shared conservative congestion and ECN guards; not a whole external-RFC compliance claim.
//# An endpoint MAY implement such alternative
//# algorithms provided that the algorithms are conformant with the TCP
//# specifications from the IETF Standards Track as described in RFC
//# 2914, RFC 5033 [7], and RFC 8961 [15] (MAY-18).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum RecoveryAlgorithm { Reno, #[default] NewReno }

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum CongestionAlgorithm { #[default] Reno, Cubic }

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum InitialWindow { #[default] Rfc5681, Iw10 }

impl InitialWindow {
    //= https://www.rfc-editor.org/rfc/rfc6928#section-12
    //= reason=No monitoring-backed default deployment is claimed: InitialWindow default and ConnectionConfig default select Rfc5681, and test explicitly asserts this. Iw10 is only explicit opt-in; deployment monitoring remains owed by the enabling actor outside this implementation audit; bounded cache/fallback is implemented.
    //# An increased initial window MUST NOT be turned on by default on systems without such
    //# monitoring capabilities.
    //= https://www.rfc-editor.org/rfc/rfc6928#section-2
    //= reason=IW10 is optional and InitialWindow::default is Rfc5681; config default assertion confirms opt-in. This permission does not discharge IW10 fallback/monitoring obligations. Default RFC5681 arithmetic is covered by default_initial_window_piecewise_boundaries and initial_window_uses_negotiated_effective_mss.
    //# This increase is optional: a TCP MAY start with an initial window that is smaller than
    //# 10 segments.
    //= https://www.rfc-editor.org/rfc/rfc6928#section-2
    //= reason=Explicit InitialWindow::Iw10 computes min(10*MSS,max(2*MSS,14600)) with conservative integer cap. Tests assert representative small/normal/jumbo/overflow vectors, negotiated MSS/path/options and initial handshake value. Default RFC5681 arithmetic is covered separately by default_initial_window_piecewise_boundaries and initial_window_uses_negotiated_effective_mss.
    //# min (10*MSS, max (2*MSS, 14600)) (1)
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //# IW, the initial value of cwnd, MUST be set using the following guidelines as an upper bound.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //# If SMSS > 2190 bytes: IW = 2 * SMSS bytes and MUST NOT be more than 2 segments
    //# If (SMSS > 1095 bytes) and (SMSS <= 2190 bytes): IW = 3 * SMSS bytes and MUST NOT be more than 3 segments
    //# if SMSS <= 1095 bytes: IW = 4 * SMSS bytes and MUST NOT be more than 4 segments
    pub(crate) fn bytes(self, mss: u32) -> u32 {
        match self {
            Self::Rfc5681 => mss.saturating_mul(if mss > 2_190 { 2 } else if mss > 1_095 { 3 } else { 4 }),
            Self::Iw10 => mss.saturating_mul(10).min(mss.saturating_mul(2).max(14_600)),
        }
        .min(MAX_WINDOW)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ProbeResponse { start: Seq, window: u32, target: u32, abe_override: bool }

impl core::hash::Hash for ProbeResponse {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.start.0.hash(state);
        self.window.hash(state);
        self.target.hash(state);
        self.abe_override.hash(state);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct AbePending { pre_cwnd: u32, pre_basis: u32, pre_w_max: u32 }

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub(crate) enum DsackCheck {
    Matched,
    AlreadyMatched,
    RetransmittedMultiple,
    NeverRetransmitted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RetransmittedRange {
    pub(crate) start: Seq,
    pub(crate) end: Seq,
    pub(crate) count: u8,
    pub(crate) dsacked: bool,
}

impl core::hash::Hash for RetransmittedRange {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.start.0.hash(state);
        self.end.0.hash(state);
        self.count.hash(state);
        self.dsacked.hash(state);
    }
}

const EMPTY_RETRANS_RANGE: RetransmittedRange = RetransmittedRange {
    start: Seq(0),
    end: Seq(0),
    count: 0,
    dsacked: false,
};

/// Cold snapshot of pre-congestion state for RFC 5682 F-RTO, RFC 3708 D-SACK undo,
/// and RFC 4015 §3 Step 9 congestion control undo. Heap-boxed (`Option<Box<CongestionUndo>>`)
/// inside `ConnectionCold` so healthy connections pay 8 bytes with zero steady-state
/// memory overhead and `HotFastPathConn` remains 64 bytes.
#[derive(Debug)]
pub(crate) struct CongestionUndo {
    pub(crate) prior_cwnd: u32,
    pub(crate) prior_ssthresh: u32,
    pub(crate) prior_ca: bool,
    pub(crate) prior_max_flight_size: u32,
    pub(crate) pipe_prev: u32,
    pub(crate) cubic: Option<Cubic>,
    pub(crate) undo_start: Seq,
    pub(crate) undo_marker: Seq,
    pub(crate) undo_expire: Seq,
    pub(crate) undo_retrans: u32,
    pub(crate) undo_eligible: bool,
    pub(crate) ecn_seen_in_recovery: bool,
    pub(crate) dsack_aborted: bool,
    pub(crate) ranges_truncated: bool,
    pub(crate) from_rto: bool,
    pub(crate) has_episode_retrans: bool,
    retransmitted_ranges: Vec<RetransmittedRange>,
    pre_rto_sacked: Vec<(Seq, Seq)>,
}

impl Clone for CongestionUndo {
    fn clone(&self) -> Self {
        let mut retransmitted_ranges = Vec::new();
        let cap = self.retransmitted_ranges.capacity().min(MAX_UNDO_RANGES);
        if cap != 0 && retransmitted_ranges.try_reserve_exact(cap).is_ok() {
            retransmitted_ranges.extend_from_slice(&self.retransmitted_ranges);
        } else {
            retransmitted_ranges = self.retransmitted_ranges.clone();
        }
        Self {
            prior_cwnd: self.prior_cwnd,
            prior_ssthresh: self.prior_ssthresh,
            prior_ca: self.prior_ca,
            prior_max_flight_size: self.prior_max_flight_size,
            pipe_prev: self.pipe_prev,
            cubic: self.cubic.clone(),
            undo_start: self.undo_start,
            undo_marker: self.undo_marker,
            undo_expire: self.undo_expire,
            undo_retrans: self.undo_retrans,
            undo_eligible: self.undo_eligible,
            ecn_seen_in_recovery: self.ecn_seen_in_recovery,
            dsack_aborted: self.dsack_aborted,
            ranges_truncated: self.ranges_truncated,
            from_rto: self.from_rto,
            has_episode_retrans: self.has_episode_retrans,
            retransmitted_ranges,
            pre_rto_sacked: self.pre_rto_sacked.clone(),
        }
    }
}

impl PartialEq for CongestionUndo {
    fn eq(&self, other: &Self) -> bool {
        self.prior_cwnd == other.prior_cwnd
            && self.prior_ssthresh == other.prior_ssthresh
            && self.prior_ca == other.prior_ca
            && self.prior_max_flight_size == other.prior_max_flight_size
            && self.pipe_prev == other.pipe_prev
            && self.cubic.as_ref().map(Cubic::w_max) == other.cubic.as_ref().map(Cubic::w_max)
            && self.undo_start == other.undo_start
            && self.undo_marker == other.undo_marker
            && self.undo_expire == other.undo_expire
            && self.undo_retrans == other.undo_retrans
            && self.undo_eligible == other.undo_eligible
            && self.ecn_seen_in_recovery == other.ecn_seen_in_recovery
            && self.dsack_aborted == other.dsack_aborted
            && self.ranges_truncated == other.ranges_truncated
            && self.from_rto == other.from_rto
            && self.has_episode_retrans == other.has_episode_retrans
            && self.retransmitted_ranges == other.retransmitted_ranges
            && self.pre_rto_sacked == other.pre_rto_sacked
    }
}

impl Eq for CongestionUndo {}

impl core::hash::Hash for CongestionUndo {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.prior_cwnd.hash(state);
        self.prior_ssthresh.hash(state);
        self.prior_ca.hash(state);
        self.prior_max_flight_size.hash(state);
        self.pipe_prev.hash(state);
        self.cubic.as_ref().map(Cubic::w_max).hash(state);
        self.undo_start.0.hash(state);
        self.undo_marker.0.hash(state);
        self.undo_expire.0.hash(state);
        self.undo_retrans.hash(state);
        self.undo_eligible.hash(state);
        self.ecn_seen_in_recovery.hash(state);
        self.dsack_aborted.hash(state);
        self.ranges_truncated.hash(state);
        self.from_rto.hash(state);
        self.has_episode_retrans.hash(state);
        self.retransmitted_ranges.hash(state);
        self.pre_rto_sacked.len().hash(state);
        for &(l, r) in &self.pre_rto_sacked {
            l.0.hash(state);
            r.0.hash(state);
        }
    }
}

const MAX_UNDO_RANGES: usize = 64;
const MAX_TLP_UNDO_RANGES: usize = 4;
const MAX_PRIOR_RETRANS_RANGES: usize = 8;

#[inline]
fn push_merged_range(
    buf: &mut [RetransmittedRange],
    len: &mut usize,
    cap: usize,
    item: RetransmittedRange,
) -> bool {
    if !item.end.after(item.start) {
        return true;
    }
    if *len > 0 {
        let last = &mut buf[*len - 1];
        if last.end == item.start && last.count == item.count && last.dsacked == item.dsacked {
            last.end = item.end;
            return true;
        }
    }
    if *len >= cap {
        return false;
    }
    buf[*len] = item;
    *len += 1;
    true
}

/// Shared RFC 3708 exact byte-interval D-SACK matcher for both active recovery
/// windows (`CongestionUndo`) and out-of-recovery TLP retransmits (`TlpUndoRange`).
fn apply_dsack_to_ranges(
    ranges: &[RetransmittedRange],
    left: Seq,
    right: Seq,
    next: &mut [RetransmittedRange],
    cap: usize,
    prior: Option<(&PriorRetransHistory, Seq)>,
) -> (DsackCheck, usize, bool) {
    if !right.after(left) {
        return (DsackCheck::NeverRetransmitted, 0, false);
    }
    let mut next_len = 0usize;
    let mut matched_any = false;
    let mut multi = false;
    let mut newly_confirmed = false;
    let mut already_dsacked = false;
    let mut covered_bytes = 0u32;
    let mut overflowed = false;

    for &r in ranges {
        if r.end.after(left) && right.after(r.start) {
            matched_any = true;
            let ov_start = if left.after(r.start) { left } else { r.start };
            let ov_end = if r.end.after(right) { right } else { r.end };
            covered_bytes = covered_bytes.saturating_add(ov_end.distance_from(ov_start));
            if r.count > 1 {
                multi = true;
                overflowed |= !push_merged_range(next, &mut next_len, cap, r);
            } else if r.dsacked {
                already_dsacked = true;
                overflowed |= !push_merged_range(next, &mut next_len, cap, r);
            } else {
                newly_confirmed = true;
                if ov_start.after(r.start) {
                    overflowed |= !push_merged_range(
                        next,
                        &mut next_len,
                        cap,
                        RetransmittedRange {
                            start: r.start,
                            end: ov_start,
                            count: 1,
                            dsacked: false,
                        },
                    );
                }
                overflowed |= !push_merged_range(
                    next,
                    &mut next_len,
                    cap,
                    RetransmittedRange {
                        start: ov_start,
                        end: ov_end,
                        count: 1,
                        dsacked: true,
                    },
                );
                if r.end.after(ov_end) {
                    overflowed |= !push_merged_range(
                        next,
                        &mut next_len,
                        cap,
                        RetransmittedRange {
                            start: ov_end,
                            end: r.end,
                            count: 1,
                            dsacked: false,
                        },
                    );
                }
            }
        } else {
            overflowed |= !push_merged_range(next, &mut next_len, cap, r);
        }
    }
    if !matched_any {
        return (DsackCheck::NeverRetransmitted, 0, false);
    }
    if covered_bytes < right.distance_from(left)
        && !prior.is_some_and(|(p, snd_una)| p.covers_with_ranges(left, right, snd_una, None, ranges))
    {
        return (DsackCheck::NeverRetransmitted, 0, false);
    }
    if multi {
        return (DsackCheck::RetransmittedMultiple, 0, false);
    }
    if !newly_confirmed {
        return (DsackCheck::AlreadyMatched, 0, false);
    }
    let _ = already_dsacked;
    (DsackCheck::Matched, next_len, overflowed)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CompactTlpSubRange {
    start: Seq,
    len_and_dsacked: u32,
}

impl core::hash::Hash for CompactTlpSubRange {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.start.0.hash(state);
        self.len_and_dsacked.hash(state);
    }
}

impl CompactTlpSubRange {
    const EMPTY: Self = Self { start: Seq(0), len_and_dsacked: 0 };
    const DSACKED_BIT: u32 = 1u32 << 31;
    const LEN_MASK: u32 = !Self::DSACKED_BIT;

    #[inline]
    fn from_range(r: RetransmittedRange) -> Self {
        let len = r.end.distance_from(r.start) & Self::LEN_MASK;
        Self {
            start: r.start,
            len_and_dsacked: len | if r.dsacked { Self::DSACKED_BIT } else { 0 },
        }
    }

    #[inline]
    fn to_range(self) -> RetransmittedRange {
        let len = self.len_and_dsacked & Self::LEN_MASK;
        RetransmittedRange {
            start: self.start,
            end: self.start.wrapping_add(len),
            count: 1,
            dsacked: (self.len_and_dsacked & Self::DSACKED_BIT) != 0,
        }
    }

    #[inline]
    fn end(self) -> Seq {
        self.start.wrapping_add(self.len_and_dsacked & Self::LEN_MASK)
    }

    #[inline]
    fn dsacked(self) -> bool {
        (self.len_and_dsacked & Self::DSACKED_BIT) != 0
    }
}

/// Exact byte-interval tracker for an out-of-recovery TLP retransmission so
/// partial D-SACK overlap splits the interval instead of marking the full
/// segment confirmed duplicate before recovery begins.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub(crate) struct TlpUndoRange {
    ranges: [CompactTlpSubRange; MAX_TLP_UNDO_RANGES],
    len: core::num::NonZeroU8,
    pub(crate) truncated: bool,
    pub(crate) seeded: bool,
}

impl TlpUndoRange {
    pub(crate) fn new(start: Seq, end: Seq) -> Self {
        let mut ranges = [CompactTlpSubRange::EMPTY; MAX_TLP_UNDO_RANGES];
        ranges[0] = CompactTlpSubRange::from_range(RetransmittedRange {
            start,
            end,
            count: 1,
            dsacked: false,
        });
        Self {
            ranges,
            len: core::num::NonZeroU8::new(1).unwrap(),
            truncated: false,
            seeded: false,
        }
    }

    #[inline]
    pub(crate) fn start(&self) -> Seq {
        self.ranges[0].start
    }

    #[inline]
    pub(crate) fn end(&self) -> Seq {
        self.ranges[usize::from(self.len.get()) - 1].end()
    }

    pub(crate) fn extend_contiguous(&mut self, seq: Seq, end: Seq) -> bool {
        if self.end() == seq
            && !self.truncated
            && !self.seeded
            && self.len.get() == 1
            && !self.ranges[0].dsacked()
        {
            self.ranges[0] = CompactTlpSubRange::from_range(RetransmittedRange {
                start: self.ranges[0].start,
                end,
                count: 1,
                dsacked: false,
            });
            true
        } else {
            false
        }
    }

    #[inline]
    pub(crate) fn ranges(&self) -> ([RetransmittedRange; MAX_TLP_UNDO_RANGES], usize) {
        let len = usize::from(self.len.get());
        let mut out = [EMPTY_RETRANS_RANGE; MAX_TLP_UNDO_RANGES];
        for (dst, &src) in out[..len].iter_mut().zip(&self.ranges[..len]) {
            *dst = src.to_range();
        }
        (out, len)
    }

    #[inline]
    pub(crate) fn overlaps(&self, left: Seq, right: Seq) -> bool {
        self.end().after(left) && right.after(self.start())
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn fully_dsacked(&self) -> bool {
        !self.truncated
            && self.ranges[..usize::from(self.len.get())]
                .iter()
                .all(|r| r.dsacked())
    }

    pub(crate) fn process_dsack_with_prior(
        &mut self,
        left: Seq,
        right: Seq,
        snd_una: Seq,
        prior: &PriorRetransHistory,
    ) -> DsackCheck {
        if !right.after(left) {
            return DsackCheck::NeverRetransmitted;
        }
        if self.truncated {
            return if prior.covers_with_ranges(left, right, snd_una, Some((self.start(), self.end())), &[]) {
                DsackCheck::Matched
            } else {
                DsackCheck::NeverRetransmitted
            };
        }
        let (cur, cur_len) = self.ranges();
        let mut next = [EMPTY_RETRANS_RANGE; MAX_TLP_UNDO_RANGES];
        let (res, next_len, overflowed) = apply_dsack_to_ranges(
            &cur[..cur_len],
            left,
            right,
            &mut next,
            MAX_TLP_UNDO_RANGES,
            Some((prior, snd_una)),
        );
        if res == DsackCheck::Matched {
            if overflowed || next_len == 0 {
                self.truncated = true;
            } else {
                for (dst, &src) in self.ranges[..next_len].iter_mut().zip(&next[..next_len]) {
                    *dst = CompactTlpSubRange::from_range(src);
                }
                self.len = core::num::NonZeroU8::new(next_len as u8).unwrap();
            }
        }
        res
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PriorPiece {
    start: Seq,
    end: Seq,
    count: u8,
}

impl PriorPiece {
    const EMPTY: Self = Self { start: Seq(0), end: Seq(0), count: 0 };
}

/// Exact non-bridging archive of retransmitted sequence intervals with per-byte
/// retransmit counts. Packs a 2-bit saturating count (`1..=4`, exact for RFC 3708
/// Rule A.2 `count == 1` vs Rule A.3 `count > 1`) into the unused top 2 bits of
/// each niche-optimized `(Seq, NonZeroU32)` entry (8 bytes each, zero struct growth).
/// Splits cleanly on partial overlaps so no count is ever downgraded, and coalesces
/// ONLY directly contiguous intervals with identical counts so un-retransmitted
/// gap bytes never falsely match.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct PriorRetransHistory {
    ranges: [Option<(Seq, core::num::NonZeroU32)>; MAX_PRIOR_RETRANS_RANGES],
    truncated_span: Option<(Seq, core::num::NonZeroU32)>,
    next_evict: u8,
    truncated: bool,
}

impl core::hash::Hash for PriorRetransHistory {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        for slot in self.ranges {
            slot.map(|(s, len)| (s.0, len)).hash(state);
        }
        self.truncated_span.map(|(s, len)| (s.0, len)).hash(state);
        self.next_evict.hash(state);
        self.truncated.hash(state);
    }
}

impl PriorRetransHistory {
    const LEN_MASK: u32 = (1u32 << 30) - 1;
    const COUNT_SHIFT: u32 = 30;
    const MAX_STORED_COUNT: u8 = 4;

    #[inline]
    fn encode(start: Seq, end: Seq) -> Option<(Seq, core::num::NonZeroU32)> {
        if !end.after(start) {
            return None;
        }
        let len = end.distance_from(start);
        (len < (1u32 << 30))
            .then(|| core::num::NonZeroU32::new(len).map(|nz| (start, nz)))
            .flatten()
    }

    #[inline]
    fn decode((start, len): (Seq, core::num::NonZeroU32)) -> (Seq, Seq) {
        (start, start.wrapping_add(len.get()))
    }

    #[inline]
    fn encode_entry(start: Seq, end: Seq, count: u8) -> Option<(Seq, core::num::NonZeroU32)> {
        if !end.after(start) || count == 0 {
            return None;
        }
        let len = end.distance_from(start);
        if len == 0 || len > Self::LEN_MASK {
            return None;
        }
        let tag = u32::from(count.min(Self::MAX_STORED_COUNT) - 1);
        core::num::NonZeroU32::new(len | (tag << Self::COUNT_SHIFT)).map(|nz| (start, nz))
    }

    #[inline]
    fn decode_entry((start, packed): (Seq, core::num::NonZeroU32)) -> (Seq, Seq, u8) {
        let raw = packed.get();
        let len = raw & Self::LEN_MASK;
        let count = ((raw >> Self::COUNT_SHIFT) as u8) + 1;
        (start, start.wrapping_add(len), count)
    }

    pub(crate) fn record_range(&mut self, start: Seq, end: Seq) {
        self.record_range_with_count(start, end, 1);
    }

    pub(crate) fn record_range_with_count(&mut self, start: Seq, end: Seq, add_count: u8) {
        if !end.after(start) || end.distance_from(start) >= (1u32 << 30) || add_count == 0 {
            return;
        }
        let add_count = add_count.min(Self::MAX_STORED_COUNT);
        // Extract all existing entries that strictly overlap `[start, end)` within 1 GiB.
        let mut ov = [PriorPiece::EMPTY; MAX_PRIOR_RETRANS_RANGES];
        let mut ov_len = 0usize;
        for slot in &mut self.ranges {
            if let Some(entry) = *slot {
                let (os, oe, cnt) = Self::decode_entry(entry);
                let near = start.distance_from(os) < (1u32 << 30)
                    || os.distance_from(start) < (1u32 << 30);
                if near && oe.after(start) && end.after(os) {
                    ov[ov_len] = PriorPiece { start: os, end: oe, count: cnt };
                    ov_len += 1;
                    *slot = None;
                }
            }
        }
        // Because stored entries are pairwise disjoint, at most one overlapping entry
        // starts strictly before `start`; all others satisfy `start <= os < end`.
        let key = |e: PriorPiece| -> u32 {
            if start.after(e.start) {
                0
            } else {
                e.start.distance_from(start).wrapping_add(1)
            }
        };
        for i in 1..ov_len {
            let item = ov[i];
            let k = key(item);
            let mut j = i;
            while j > 0 && key(ov[j - 1]) > k {
                ov[j] = ov[j - 1];
                j -= 1;
            }
            ov[j] = item;
        }
        let mut pieces = [PriorPiece::EMPTY; 2 * MAX_PRIOR_RETRANS_RANGES + 4];
        let mut pieces_len = 0usize;
        let mut push_piece = |ps: Seq, pe: Seq, cnt: u8| {
            let cnt = cnt.min(Self::MAX_STORED_COUNT);
            if !pe.after(ps) || cnt == 0 {
                return;
            }
            if pieces_len > 0 {
                let last = &mut pieces[pieces_len - 1];
                if last.end == ps
                    && last.count == cnt
                    && pe.distance_from(last.start) < (1u32 << 30)
                {
                    last.end = pe;
                    return;
                }
            }
            pieces[pieces_len] = PriorPiece { start: ps, end: pe, count: cnt };
            pieces_len += 1;
        };
        let mut cur = start;
        for &e in &ov[..ov_len] {
            if cur.after(e.start) {
                push_piece(e.start, cur, e.count);
            }
            if e.start.after(cur) {
                push_piece(cur, e.start, add_count);
            }
            let ov_s = if cur.after(e.start) { cur } else { e.start };
            let ov_e = if e.end.after(end) { end } else { e.end };
            push_piece(ov_s, ov_e, e.count.saturating_add(add_count));
            if e.end.after(end) {
                push_piece(end, e.end, e.count);
            }
            cur = ov_e;
        }
        if end.after(cur) {
            push_piece(cur, end, add_count);
        }
        for &piece in &pieces[..pieces_len] {
            let (mut ps, mut pe, cnt) = (piece.start, piece.end, piece.count);
            // Coalesce ONLY directly contiguous intervals with identical counts.
            loop {
                let mut merged = false;
                for slot in &mut self.ranges {
                    if let Some(existing) = *slot {
                        let (os, oe, ocnt) = Self::decode_entry(existing);
                        if ocnt == cnt && (oe == ps || pe == os) {
                            let ns = if oe == ps { os } else { ps };
                            let ne = if pe == os { oe } else { pe };
                            if ne.after(ns) && ne.distance_from(ns) < (1u32 << 30) {
                                ps = ns;
                                pe = ne;
                                *slot = None;
                                merged = true;
                            }
                        }
                    }
                }
                if !merged {
                    break;
                }
            }
            let Some(encoded) = Self::encode_entry(ps, pe, cnt) else {
                continue;
            };
            if let Some(slot) = self.ranges.iter_mut().find(|s| s.is_none()) {
                *slot = Some(encoded);
            } else {
                let idx = usize::from(self.next_evict) % MAX_PRIOR_RETRANS_RANGES;
                if let Some(evicted) = self.ranges[idx] {
                    let (ev_s, ev_e, _) = Self::decode_entry(evicted);
                    self.record_truncated_span(ev_s, ev_e);
                }
                self.ranges[idx] = Some(encoded);
                self.next_evict = self.next_evict.wrapping_add(1);
            }
        }
    }

    pub(crate) fn record_truncated_span(&mut self, start: Seq, end: Seq) {
        if !end.after(start) {
            return;
        }
        self.truncated = true;
        let next = match self.truncated_span.map(Self::decode) {
            Some((old_s, old_e)) => {
                let ns = if old_s.after(start) { start } else { old_s };
                let ne = if end.after(old_e) { end } else { old_e };
                Self::encode(ns, ne).or_else(|| Self::encode(start, end))
            }
            None => Self::encode(start, end),
        };
        if next.is_some() {
            self.truncated_span = next;
        }
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn is_truncated(&self) -> bool {
        self.truncated
    }

    pub(crate) fn record_undo(&mut self, undo: &CongestionUndo) {
        if undo.ranges_truncated {
            self.record_truncated_span(undo.undo_start, undo.undo_expire);
        } else {
            for r in undo.retransmitted_ranges() {
                self.record_range_with_count(r.start, r.end, r.count);
            }
        }
    }

    #[inline]
    fn near_una(s: Seq, snd_una: Seq) -> bool {
        snd_una.distance_from(s) < (1u32 << 30) || s.distance_from(snd_una) < (1u32 << 30)
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        !self.truncated && self.ranges.iter().all(Option::is_none)
    }

    /// Prune archived intervals that have aged out of the +/- 1 GiB neighborhood
    /// of `snd_una` so they cannot survive a 32-bit sequence wraparound and
    /// falsely match brand-new sequence space.
    pub(crate) fn prune(&mut self, snd_una: Seq, crossed: bool) {
        if crossed {
            *self = Self::default();
            return;
        }
        for slot in &mut self.ranges {
            if let Some(entry) = *slot {
                let (s, e, _) = Self::decode_entry(entry);
                if !e.after(s)
                    || e.distance_from(s) >= (1u32 << 30)
                    || !Self::near_una(s, snd_una)
                    || !Self::near_una(e, snd_una)
                {
                    *slot = None;
                }
            }
        }
        if self.truncated {
            match self.truncated_span.map(Self::decode) {
                Some((s, e))
                    if e.after(s)
                        && e.distance_from(s) < (1u32 << 30)
                        && Self::near_una(e, snd_una) =>
                {
                    if !Self::near_una(s, snd_una) {
                        let floor = Seq(snd_una.0.wrapping_sub((1u32 << 30) - 1));
                        self.truncated_span = Self::encode(floor, e);
                        if self.truncated_span.is_none() {
                            self.truncated = false;
                        }
                    }
                }
                _ => {
                    self.truncated_span = None;
                    self.truncated = false;
                }
            }
        }
    }

    /// Move any still-unacked archived retransmit ranges overlapping
    /// `[snd_una, snd_nxt)` (such as prior persist probes or unacked retransmits
    /// committed outside an active undo tracker) into `undo` with their exact
    /// retransmit counts while retaining any already-acknowledged prefix
    /// (`< snd_una`) in `self` for delayed D-SACKs.
    pub(crate) fn seed_unacked_into(
        &mut self,
        undo: &mut CongestionUndo,
        snd_una: Seq,
        snd_nxt: Seq,
    ) {
        if !snd_nxt.after(snd_una) {
            return;
        }
        if self.is_incomplete_for(snd_una, snd_nxt, snd_una) {
            undo.dsack_aborted = true;
            undo.ranges_truncated = true;
        }
        for slot in &mut self.ranges {
            let Some(entry) = *slot else { continue };
            let (s, e, count) = Self::decode_entry(entry);
            if !e.after(s)
                || e.distance_from(s) >= (1u32 << 30)
                || !Self::near_una(s, snd_una)
                || !Self::near_una(e, snd_una)
            {
                continue;
            }
            if !e.after(snd_una) || !snd_nxt.after(s) {
                continue;
            }
            let ov_start = if snd_una.after(s) { snd_una } else { s };
            let ov_end = if e.after(snd_nxt) { snd_nxt } else { e };
            *slot = if ov_start.after(s) {
                Self::encode_entry(s, ov_start, count)
            } else {
                None
            };
            undo.seed_prior_retransmit(ov_start, ov_end, count, snd_nxt);
        }
    }

    /// Returns `true` only if EVERY byte in `[left, right)` is covered by actual
    /// retained prior/recent/TLP retransmitted intervals without bridging discontiguous gaps.
    pub(crate) fn covers_with_extra(
        &self,
        left: Seq,
        right: Seq,
        snd_una: Seq,
        extra: Option<(Seq, Seq)>,
    ) -> bool {
        self.covers_with_ranges(left, right, snd_una, extra, &[])
    }

    /// Returns `true` only if EVERY byte in `[left, right)` is covered by the
    /// union of retained prior/recent/TLP intervals and `live` undo ranges
    /// without bridging discontiguous gaps.
    pub(crate) fn covers_with_ranges(
        &self,
        left: Seq,
        right: Seq,
        snd_una: Seq,
        extra: Option<(Seq, Seq)>,
        live: &[RetransmittedRange],
    ) -> bool {
        if !right.after(left) {
            return false;
        }
        let mut cur = left;
        while right.after(cur) {
            let mut best: Option<Seq> = None;
            let mut consider = |s: Seq, e: Seq| {
                if e.after(s)
                    && e.distance_from(s) < (1u32 << 30)
                    && Self::near_una(s, snd_una)
                    && Self::near_una(e, snd_una)
                    && cur.at_or_after(s)
                    && e.after(cur)
                    && best.is_none_or(|b| e.after(b))
                {
                    best = Some(e);
                }
            };
            for &entry in self.ranges.iter().flatten() {
                let (s, e, _) = Self::decode_entry(entry);
                consider(s, e);
            }
            if let Some((s, e)) = extra {
                consider(s, e);
            }
            for &r in live {
                consider(r.start, r.end);
            }
            let Some(next_cur) = best else {
                return false;
            };
            cur = next_cur;
        }
        true
    }

    /// Returns `true` when archive history is incomplete (due to >64 active-window
    /// truncation or 8-slot archive eviction) across a span overlapping `[left, right)`.
    /// Callers must conservatively skip undo rather than permanently disabling RFC 3708
    /// via Rule A.4 when an unmatched D-SACK falls in an incomplete archive span.
    pub(crate) fn is_incomplete_for(&self, left: Seq, right: Seq, snd_una: Seq) -> bool {
        if !self.truncated || !right.after(left) {
            return false;
        }
        match self.truncated_span.map(Self::decode) {
            Some((s, e)) => {
                e.after(s)
                    && e.distance_from(s) < (1u32 << 30)
                    && Self::near_una(s, snd_una)
                    && Self::near_una(e, snd_una)
                    && e.after(left)
                    && right.after(s)
            }
            None => true,
        }
    }
}

impl CongestionUndo {
    #[inline]
    pub(crate) fn retransmitted_ranges(&self) -> &[RetransmittedRange] {
        &self.retransmitted_ranges
    }

    #[inline]
    pub(crate) fn has_retransmitted_ranges(&self) -> bool {
        !self.retransmitted_ranges.is_empty()
    }

    #[inline]
    pub(crate) fn has_unacked_retrans(&self, snd_una: Seq) -> bool {
        if self.ranges_truncated {
            self.undo_expire.after(snd_una)
        } else {
            self.retransmitted_ranges.iter().any(|r| r.end.after(snd_una))
        }
    }

    /// End undo eligibility for the current recovery window while retaining exact
    /// per-range retransmit counts for any bytes still unacknowledged past `snd_una`.
    /// Returns `true` if still-unacked retransmitted ranges remain and should stay
    /// tracked until `snd_una` acknowledges them; returns `false` once all ranges
    /// have been archived into `prior` and the heap snapshot can be dropped.
    pub(crate) fn retire_to_unacked_tracking(
        &mut self,
        snd_una: Seq,
        prior: &mut PriorRetransHistory,
    ) -> bool {
        self.undo_eligible = false;
        self.has_episode_retrans = false;
        self.dsack_aborted = true;
        self.cubic = None;
        self.pre_rto_sacked = Vec::new();
        if self.ranges_truncated {
            if self.undo_expire.after(snd_una) {
                if snd_una.after(self.undo_start) {
                    prior.record_truncated_span(self.undo_start, snd_una);
                    self.undo_start = snd_una;
                }
                self.undo_marker = snd_una;
                return true;
            }
            prior.record_truncated_span(self.undo_start, self.undo_expire);
            self.retransmitted_ranges.clear();
            self.undo_retrans = 0;
            return false;
        }

        let mut write = 0usize;
        for read in 0..self.retransmitted_ranges.len() {
            let mut r = self.retransmitted_ranges[read];
            if !r.end.after(snd_una) {
                prior.record_range_with_count(r.start, r.end, r.count);
                continue;
            }
            if snd_una.after(r.start) {
                prior.record_range_with_count(r.start, snd_una, r.count);
                r.start = snd_una;
            }
            self.retransmitted_ranges[write] = r;
            write += 1;
        }
        self.retransmitted_ranges.truncate(write);
        if self.retransmitted_ranges.is_empty() {
            self.undo_retrans = 0;
            return false;
        }
        self.undo_start = self.retransmitted_ranges[0].start;
        self.undo_marker = snd_una;
        self.undo_expire = self.retransmitted_ranges[write - 1].end;
        self.undo_retrans = self
            .retransmitted_ranges
            .iter()
            .filter(|r| !r.dsacked)
            .count() as u32;
        true
    }

    /// Pre-RTO SACK scoreboard snapshot retained for SACK-enhanced F-RTO (RFC 5682 §3.1).
    pub(crate) fn pre_rto_sacked(&self) -> &[(Seq, Seq)] {
        &self.pre_rto_sacked
    }

    /// Returns `true` if `[start, end)` contains at least one byte that was NOT
    /// already covered by the pre-RTO SACK scoreboard snapshot (RFC 5682 §3.1).
    pub(crate) fn has_uncovered_by_pre_rto(&self, start: Seq, end: Seq) -> bool {
        if !end.after(start) {
            return false;
        }
        let mut cur = start;
        for &(sl, sr) in &self.pre_rto_sacked {
            if !sr.after(cur) {
                continue;
            }
            if sl.after(cur) {
                return true;
            }
            cur = sr;
            if !end.after(cur) {
                return false;
            }
        }
        end.after(cur)
    }

    /// Inherit retransmitted-range history from a prior `CongestionUndo` across
    /// recovery boundaries:
    /// - If `prev.undo_marker > snd_una` (same recovery window escalated, e.g.,
    ///   fast recovery -> RTO), inherit the full active window and its flags.
    /// - Otherwise (`snd_una >= prev.undo_marker`), archive acknowledged ranges
    ///   strictly below `snd_una` into `prior`, and inherit every unacked range
    ///   extending past `snd_una` (including data newly sent and retransmitted
    ///   beyond `prev.undo_marker`) so RFC 3708 Rule A.3 never loses repeat counts.
    pub(crate) fn inherit_from_previous(
        &mut self,
        prev: &Self,
        snd_una: Seq,
        prior: &mut PriorRetransHistory,
    ) {
        if prev.undo_eligible && prev.undo_marker.after(snd_una) {
            // Same recovery window escalated (e.g., fast recovery -> RTO):
            // preserve the original pre-fast-recovery congestion snapshot so a
            // subsequent undo restores pre-recovery state instead of the
            // already-halved post-fast-recovery state.
            self.prior_cwnd = prev.prior_cwnd;
            self.prior_ssthresh = prev.prior_ssthresh;
            self.prior_ca = prev.prior_ca;
            self.prior_max_flight_size = prev.prior_max_flight_size;
            self.pipe_prev = prev.pipe_prev;
            self.cubic = prev.cubic.clone();
            if self.undo_start.after(prev.undo_start) {
                self.undo_start = prev.undo_start;
            }
            if prev.undo_marker.after(self.undo_marker) {
                self.undo_marker = prev.undo_marker;
            }
            if prev.undo_expire.after(self.undo_expire) {
                self.undo_expire = prev.undo_expire;
            }
            self.ecn_seen_in_recovery |= prev.ecn_seen_in_recovery;
            self.dsack_aborted |= prev.dsack_aborted;
            self.ranges_truncated |= prev.ranges_truncated;
            if prev.retransmitted_ranges.len() > self.retransmitted_ranges.capacity() {
                self.dsack_aborted = true;
                self.ranges_truncated = true;
                return;
            }
            self.retransmitted_ranges.clear();
            self.retransmitted_ranges
                .extend_from_slice(&prev.retransmitted_ranges);
            self.undo_retrans = self
                .retransmitted_ranges
                .iter()
                .filter(|r| !r.dsacked)
                .count() as u32;
            return;
        }

        if prev.ranges_truncated {
            if prev.undo_expire.after(snd_una) {
                if snd_una.after(prev.undo_start) {
                    prior.record_truncated_span(prev.undo_start, snd_una);
                }
                if prev.undo_expire.after(self.undo_expire) {
                    self.undo_expire = prev.undo_expire;
                }
                self.dsack_aborted = true;
                self.ranges_truncated = true;
            } else {
                prior.record_truncated_span(prev.undo_start, prev.undo_expire);
            }
            return;
        }

        let cap = self.retransmitted_ranges.capacity().min(MAX_UNDO_RANGES);
        for &r in &prev.retransmitted_ranges {
            if !r.end.after(snd_una) {
                prior.record_range_with_count(r.start, r.end, r.count);
                continue;
            }
            let start = if snd_una.after(r.start) {
                prior.record_range_with_count(r.start, snd_una, r.count);
                snd_una
            } else {
                r.start
            };
            if self.retransmitted_ranges.len() >= cap {
                self.dsack_aborted = true;
                self.ranges_truncated = true;
                prior.record_range_with_count(start, r.end, r.count);
                continue;
            }
            if r.end.after(self.undo_expire) {
                self.undo_expire = r.end;
            }
            self.retransmitted_ranges.push(RetransmittedRange {
                start,
                end: r.end,
                count: r.count,
                dsacked: r.dsacked,
            });
        }
        self.undo_retrans = self
            .retransmitted_ranges
            .iter()
            .filter(|r| !r.dsacked)
            .count() as u32;
    }

    fn insert_range(&mut self, start: Seq, end: Seq, add_count: u8, init_dsacked: bool) {
        let cap = self.retransmitted_ranges.capacity().min(MAX_UNDO_RANGES);
        if cap == 0 || add_count == 0 {
            self.dsack_aborted = true;
            self.ranges_truncated = true;
            return;
        }
        let mut next = [EMPTY_RETRANS_RANGE; MAX_UNDO_RANGES];
        let mut next_len = 0usize;
        let mut cur = start;
        for &r in &self.retransmitted_ranges {
            if !r.end.after(cur) {
                if !push_merged_range(&mut next, &mut next_len, cap, r) {
                    self.dsack_aborted = true;
                    self.ranges_truncated = true;
                    return;
                }
            } else if !end.after(r.start) {
                if end.after(cur) {
                    if !push_merged_range(
                        &mut next,
                        &mut next_len,
                        cap,
                        RetransmittedRange {
                            start: cur,
                            end,
                            count: add_count,
                            dsacked: init_dsacked,
                        },
                    ) {
                        self.dsack_aborted = true;
                        self.ranges_truncated = true;
                        return;
                    }
                    cur = end;
                }
                if !push_merged_range(&mut next, &mut next_len, cap, r) {
                    self.dsack_aborted = true;
                    self.ranges_truncated = true;
                    return;
                }
            } else {
                if r.start.after(cur)
                    && !push_merged_range(
                        &mut next,
                        &mut next_len,
                        cap,
                        RetransmittedRange {
                            start: cur,
                            end: r.start,
                            count: add_count,
                            dsacked: init_dsacked,
                        },
                    )
                {
                    self.dsack_aborted = true;
                    self.ranges_truncated = true;
                    return;
                }
                if cur.after(r.start)
                    && !push_merged_range(
                        &mut next,
                        &mut next_len,
                        cap,
                        RetransmittedRange {
                            start: r.start,
                            end: cur,
                            count: r.count,
                            dsacked: r.dsacked,
                        },
                    )
                {
                    self.dsack_aborted = true;
                    self.ranges_truncated = true;
                    return;
                }
                let ov_start = if cur.after(r.start) { cur } else { r.start };
                let ov_end = if r.end.after(end) { end } else { r.end };
                if !push_merged_range(
                    &mut next,
                    &mut next_len,
                    cap,
                    RetransmittedRange {
                        start: ov_start,
                        end: ov_end,
                        count: r.count.saturating_add(add_count),
                        dsacked: false,
                    },
                ) {
                    self.dsack_aborted = true;
                    self.ranges_truncated = true;
                    return;
                }
                if r.end.after(end)
                    && !push_merged_range(
                        &mut next,
                        &mut next_len,
                        cap,
                        RetransmittedRange {
                            start: end,
                            end: r.end,
                            count: r.count,
                            dsacked: r.dsacked,
                        },
                    )
                {
                    self.dsack_aborted = true;
                    self.ranges_truncated = true;
                    return;
                }
                cur = ov_end;
            }
        }
        if end.after(cur)
            && !push_merged_range(
                &mut next,
                &mut next_len,
                cap,
                RetransmittedRange {
                    start: cur,
                    end,
                    count: add_count,
                    dsacked: init_dsacked,
                },
            )
        {
            self.dsack_aborted = true;
            self.ranges_truncated = true;
            return;
        }
        self.retransmitted_ranges.clear();
        self.retransmitted_ranges.extend_from_slice(&next[..next_len]);
        self.undo_retrans = self
            .retransmitted_ranges
            .iter()
            .filter(|r| !r.dsacked)
            .count() as u32;
    }

    pub(crate) fn seed_tlp_retransmit(&mut self, start: Seq, end: Seq, dsacked: bool, snd_nxt: Seq) {
        if !end.after(start) {
            return;
        }
        if self.undo_start.after(start) {
            self.undo_start = start;
        }
        if snd_nxt.after(self.undo_expire) {
            self.undo_expire = snd_nxt;
        }
        self.insert_range(start, end, 1, dsacked);
    }

    pub(crate) fn seed_prior_retransmit(
        &mut self,
        start: Seq,
        end: Seq,
        count: u8,
        snd_nxt: Seq,
    ) {
        if !end.after(start) || count == 0 {
            return;
        }
        if self.undo_start.after(start) {
            self.undo_start = start;
        }
        if snd_nxt.after(self.undo_expire) {
            self.undo_expire = snd_nxt;
        }
        self.insert_range(start, end, count, false);
    }

    pub(crate) fn record_non_episode_retransmit(&mut self, start: Seq, end: Seq, snd_nxt: Seq) {
        self.seed_prior_retransmit(start, end, 1, snd_nxt);
    }

    pub(crate) fn record_retransmit(&mut self, start: Seq, end: Seq, snd_nxt: Seq) {
        self.record_retransmit_with_count(start, end, 1, snd_nxt);
    }

    pub(crate) fn record_retransmit_with_count(
        &mut self,
        start: Seq,
        end: Seq,
        count: u8,
        snd_nxt: Seq,
    ) {
        if !end.after(start) || count == 0 {
            return;
        }
        self.has_episode_retrans = true;
        self.seed_prior_retransmit(start, end, count, snd_nxt);
    }

    #[cfg(test)]
    pub(crate) fn process_dsack(&mut self, left: Seq, right: Seq) -> DsackCheck {
        self.process_dsack_inner(left, right, None)
    }

    pub(crate) fn process_dsack_with_prior(
        &mut self,
        left: Seq,
        right: Seq,
        snd_una: Seq,
        prior: &PriorRetransHistory,
    ) -> DsackCheck {
        self.process_dsack_inner(left, right, Some((prior, snd_una)))
    }

    //= https://www.rfc-editor.org/rfc/rfc3708#section-3
    //# (A.2) If the segment was retransmitted exactly one time, mark it
    //# as a duplicate.

    //= https://www.rfc-editor.org/rfc/rfc3708#section-3
    //# (A.3) If the segment was retransmitted more than once processing
    //# of this DSACK MUST be terminated and the congestion control
    //# state MUST NOT be reverted to its previous state during the
    //# current window of data.

    //= https://www.rfc-editor.org/rfc/rfc3708#section-3
    //= reason=RetransmittedRange.dsacked tracks exact per-byte duplicate confirmations across splits until all retransmitted bytes are confirmed duplicate or the window expires (SCTP TSN state does not apply).
    //# In addition to keeping the state mentioned in [RFC3517] (for TCP) and
    //# [RFC2960] (for SCTP), an implementation of this algorithm must track
    //# all sequence numbers or TSNs that have been acknowledged as
    //# duplicates.
    /// Evaluate a received D-SACK range against RFC 3708 §3 Rules A.2, A.3, and A.4.
    /// Tracks exact uncovered/covered byte sub-intervals so partial D-SACK overlap
    /// splits ranges instead of marking the entire retransmitted range duplicate.
    fn process_dsack_inner(
        &mut self,
        left: Seq,
        right: Seq,
        prior: Option<(&PriorRetransHistory, Seq)>,
    ) -> DsackCheck {
        let cap = self.retransmitted_ranges.capacity().min(MAX_UNDO_RANGES);
        let mut next = [EMPTY_RETRANS_RANGE; MAX_UNDO_RANGES];
        let (res, next_len, overflowed) =
            apply_dsack_to_ranges(&self.retransmitted_ranges, left, right, &mut next, cap, prior);
        match res {
            DsackCheck::NeverRetransmitted => DsackCheck::NeverRetransmitted,
            DsackCheck::AlreadyMatched => DsackCheck::AlreadyMatched,
            DsackCheck::RetransmittedMultiple => {
                self.dsack_aborted = true;
                DsackCheck::RetransmittedMultiple
            }
            DsackCheck::Matched => {
                if overflowed {
                    self.dsack_aborted = true;
                    self.ranges_truncated = true;
                    return DsackCheck::Matched;
                }
                self.retransmitted_ranges.clear();
                self.retransmitted_ranges.extend_from_slice(&next[..next_len]);
                self.undo_retrans = self
                    .retransmitted_ranges
                    .iter()
                    .filter(|r| !r.dsacked)
                    .count() as u32;
                DsackCheck::Matched
            }
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc3708#section-3
    //# (B.1) If all segments or chunks marked as retransmitted have also
    //# been marked as acknowledged and duplicated, we conclude
    //# that all retransmissions in the previous window of data
    //# were spurious and no loss occurred.

    //= https://www.rfc-editor.org/rfc/rfc3708#section-3
    //= reason=Returns false without concluding or aborting whenever any retransmitted byte sub-range remains unmarked as duplicate (SCTP chunks/TSN do not apply).
    //# (B.2) If any segment or chunk is still marked as retransmitted
    //# but not marked as duplicate, there are outstanding
    //# retransmissions that could indicate loss within this window
    //# of data.  We can make no conclusions based on this
    //# particular DSACK/duplicate TSN notification.

    //= https://www.rfc-editor.org/rfc/rfc4015#section-3.4
    //# This is unless the acceptable ACK signals congestion through the ECN-Echo flag [RFC3168]. In that case, the TCP sender MUST refrain from reversing congestion control state.
    /// RFC 3708 §3 Rule B: undo only when every retransmission byte in the window
    /// is confirmed duplicate and neither ECN nor an abort rule fired.
    pub(crate) fn can_undo_dsack(&self) -> bool {
        self.undo_eligible
            && self.has_episode_retrans
            && !self.dsack_aborted
            && !self.ecn_seen_in_recovery
            && !self.retransmitted_ranges.is_empty()
            && self.undo_retrans == 0
            && self
                .retransmitted_ranges
                .iter()
                .all(|r| r.count == 1 && r.dsacked)
    }

    /// Rescale the saved pre-recovery undo snapshot when SMSS changes while
    /// recovery is active, mirroring `Congestion::set_mss` / `set_path_mss`
    /// so a later F-RTO or D-SACK undo restores `ssthresh`, `cwnd`, and CUBIC
    /// `W_max`/`W_est` at the current MSS scale rather than the stale old scale.
    pub(crate) fn on_mss_changed(&mut self, old: u32, new: u32, path_mss: bool) {
        let new = new.min(MAX_WINDOW);
        if new == old {
            return;
        }
        if new < old {
            let scale = |v: u32| (u64::from(v) * u64::from(new) / u64::from(old)) as u32;
            self.prior_cwnd = scale(self.prior_cwnd).max(new).min(MAX_WINDOW);
            self.prior_max_flight_size = scale(self.prior_max_flight_size);
            if self.cubic.is_some() {
                if self.prior_ssthresh != MAX_WINDOW {
                    self.prior_ssthresh = scale(self.prior_ssthresh)
                        .max(new.saturating_mul(2))
                        .min(MAX_WINDOW);
                }
                if self.pipe_prev != MAX_WINDOW {
                    self.pipe_prev = scale(self.pipe_prev)
                        .max(new.saturating_mul(2))
                        .min(MAX_WINDOW);
                }
            }
        } else if !path_mss {
            self.prior_cwnd = self.prior_cwnd.max(new).min(MAX_WINDOW);
            self.prior_ssthresh = self.prior_ssthresh.max(new.saturating_mul(2)).min(MAX_WINDOW);
            self.pipe_prev = self.pipe_prev.max(new.saturating_mul(2)).min(MAX_WINDOW);
        }
        if let Some(cubic) = &mut self.cubic {
            cubic.mss_changed(old, new);
        }
    }
}

/// Fallibly heap-allocated `CongestionUndo` (exact pointer size, niche-optimized in `Option`).
#[derive(Clone, Debug)]
pub(crate) struct BoxedUndo(Box<[CongestionUndo; 1]>);

const _: () = {
    assert!(core::mem::size_of::<Option<BoxedUndo>>() == core::mem::size_of::<usize>());
};

impl core::ops::Deref for BoxedUndo {
    type Target = CongestionUndo;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0[0]
    }
}

impl core::ops::DerefMut for BoxedUndo {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0[0]
    }
}

// Hot congestion state first so established ACK/output checks avoid cold fields.
#[derive(Clone, Debug)]
pub(crate) struct Congestion {
    cwnd: u32,
    ssthresh: u32,
    mss: u32,
    acknowledged: u64,
    max_flight_size: u32,
    ack_growth_bytes: u32,
    algorithm: RecoveryAlgorithm,
    initial_window: InitialWindow,
    initial_ack_heuristic: bool,
    congestion_avoidance: bool,
    fast_recovery: bool,
    sack_recovery: bool,
    timeout_retransmitted: bool,
    abe: bool,
    ratelimited_increase: bool,
    duplicate_acks: u8,
    limited_end: Option<Seq>,
    recover: Option<Seq>,
    initial_recover: Option<Seq>,
    ecn_end: Option<Seq>,
    tlp_reduction_end: Option<Seq>,
    retransmitted_end: Option<Seq>,
    ack_history: Option<(Seq, Seq)>,
    ecn_prr: Option<(Seq, u32)>,
    probe_response: Option<ProbeResponse>,
    abe_ecn_pending: Option<AbePending>,
    cubic: Option<Cubic>,
    hystart: Option<HyStart>,
}

impl PartialEq for Congestion {
    fn eq(&self, other: &Self) -> bool {
        self.cwnd == other.cwnd
            && self.ssthresh == other.ssthresh
            && self.mss == other.mss
            && self.acknowledged == other.acknowledged
            && self.max_flight_size == other.max_flight_size
            && self.ack_growth_bytes == other.ack_growth_bytes
            && self.algorithm == other.algorithm
            && self.initial_window == other.initial_window
            && self.initial_ack_heuristic == other.initial_ack_heuristic
            && self.congestion_avoidance == other.congestion_avoidance
            && self.fast_recovery == other.fast_recovery
            && self.sack_recovery == other.sack_recovery
            && self.timeout_retransmitted == other.timeout_retransmitted
            && self.abe == other.abe
            && self.ratelimited_increase == other.ratelimited_increase
            && self.duplicate_acks == other.duplicate_acks
            && self.limited_end == other.limited_end
            && self.recover == other.recover
            && self.initial_recover == other.initial_recover
            && self.ecn_end == other.ecn_end
            && self.tlp_reduction_end == other.tlp_reduction_end
            && self.retransmitted_end == other.retransmitted_end
            && self.ack_history == other.ack_history
            && self.ecn_prr == other.ecn_prr
            && self.probe_response == other.probe_response
            && self.abe_ecn_pending == other.abe_ecn_pending
            && self.cubic.as_ref().map(|c| (c.w_max(), c.limited_end(), c.slow_start_acked()))
                == other.cubic.as_ref().map(|c| (c.w_max(), c.limited_end(), c.slow_start_acked()))
            && self.hystart.is_some() == other.hystart.is_some()
    }
}

impl Eq for Congestion {}

impl core::hash::Hash for Congestion {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.cwnd.hash(state);
        self.ssthresh.hash(state);
        self.mss.hash(state);
        self.acknowledged.hash(state);
        self.max_flight_size.hash(state);
        self.ack_growth_bytes.hash(state);
        self.algorithm.hash(state);
        self.initial_window.hash(state);
        self.initial_ack_heuristic.hash(state);
        self.congestion_avoidance.hash(state);
        self.fast_recovery.hash(state);
        self.sack_recovery.hash(state);
        self.timeout_retransmitted.hash(state);
        self.abe.hash(state);
        self.ratelimited_increase.hash(state);
        self.duplicate_acks.hash(state);
        self.limited_end.map(|s| s.0).hash(state);
        self.recover.map(|s| s.0).hash(state);
        self.initial_recover.map(|s| s.0).hash(state);
        self.ecn_end.map(|s| s.0).hash(state);
        self.tlp_reduction_end.map(|s| s.0).hash(state);
        self.retransmitted_end.map(|s| s.0).hash(state);
        self.ack_history.map(|(a, b)| (a.0, b.0)).hash(state);
        self.ecn_prr.map(|(a, b)| (a.0, b)).hash(state);
        self.probe_response.hash(state);
        self.abe_ecn_pending.hash(state);
        self.cubic.as_ref().map(|c| (c.w_max(), c.limited_end().map(|s| s.0), c.slow_start_acked())).hash(state);
        self.hystart.is_some().hash(state);
    }
}

impl Congestion {
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= reason=Initial ssthresh is the maximum serial-safe window; real initial-guard and first-loss traces assert it and its reduction.
    //# The initial value of ssthresh SHOULD be set arbitrarily high (e.g., to the size of the largest
    //# possible advertised window), but ssthresh MUST be reduced in response to congestion.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= reason=Inclusive initial ISS is stored separately as exclusive ISS+1. NewReno retains the basic strict guard when ACK history is unknown; validated initial ACK history can enable the optional section4.1 heuristic. Reno/SACK behavior and loss-epoch guards are retained.
    //# When the TCP protocol control block is initialized, recover is set to the initial send sequence
    //# number.
    pub(crate) fn new(mss: u32, algorithm: RecoveryAlgorithm, initial_window: InitialWindow, iss: Seq) -> Self {
        assert!(mss > 0);
        let mss = mss.min(MAX_WINDOW);
        let cwnd = initial_window.bytes(mss);
        Self {
            algorithm, cubic: None, hystart: None, initial_window, mss, cwnd,
            ssthresh: MAX_WINDOW, acknowledged: 0, max_flight_size: cwnd, ack_growth_bytes: 0,
            duplicate_acks: 0, limited_end: None, recover: None,
            initial_recover: Some(iss.wrapping_add(1)), ack_history: None, initial_ack_heuristic: true,
            congestion_avoidance: false, fast_recovery: false, sack_recovery: false, ecn_end: None,
            ecn_prr: None, tlp_reduction_end: None, timeout_retransmitted: false, abe: false,
            ratelimited_increase: false, retransmitted_end: None, probe_response: None, abe_ecn_pending: None,
        }
    }

    #[inline] pub(crate) fn hystart_active(&self) -> bool { self.hystart.is_some() && !self.congestion_avoidance && self.cwnd <= self.ssthresh }
    #[inline] pub(crate) fn in_congestion_avoidance(&self) -> bool { self.congestion_avoidance || self.cwnd > self.ssthresh }

    #[cfg(test)]
    pub(crate) fn on_loss_test_enter_ca_for_batch(&mut self) {
        self.ssthresh = self.cwnd.saturating_sub(self.mss).max(self.mss);
        self.congestion_avoidance = true;
        self.hystart = None;
    }

    //= https://www.rfc-editor.org/rfc/rfc9438#section-4.10
    //= reason=CUBIC selects initial HyStart by default, independent of recovery; explicit opt-out selects standard SS. Global Reno default and peer/router wire protocol unchanged.
    //# In general, CUBIC SHOULD use the HyStart++ slow
    //# start algorithm [RFC9406] or MAY use the Reno TCP slow start
    //# algorithm [RFC5681] in the rare cases when HyStart++ is not suitable.
    //= https://www.rfc-editor.org/rfc/rfc9438#section-5.10
    //= reason=CUBIC selects initial HyStart by default, independent of recovery; explicit opt-out selects standard SS. Global Reno default and peer/router wire protocol unchanged.
    //# CUBIC requires only changes to congestion control at the sender, and
    //# it does not require any changes at receivers.  That is, a CUBIC
    //# sender works correctly with Reno receivers.  In addition, CUBIC does
    //# not require any changes to routers and does not require any
    //# assistance from routers.
    pub(crate) fn with_congestion(mut self, algorithm: CongestionAlgorithm, timebase: CallerTimebase) -> Self {
        self.cubic = match algorithm { CongestionAlgorithm::Reno => None, CongestionAlgorithm::Cubic => Some(Cubic::new(timebase)) };
        self.hystart = self.cubic.as_ref().map(|_| HyStart::default());
        self
    }
    pub(crate) fn with_cubic_hystart(mut self, enabled: bool) -> Self { if !enabled { self.hystart = None; } self }
    pub(crate) fn with_cubic_fast_convergence(mut self, enabled: bool) -> Self { if let Some(c) = &mut self.cubic { c.fast_convergence = enabled; } self }
    pub(crate) fn with_abe(mut self, enabled: bool) -> Self { self.abe = enabled; self }
    pub(crate) fn with_ratelimited_increase(mut self, enabled: bool) -> Self { self.ratelimited_increase = enabled; self }
    #[cfg(test)]
    pub(crate) fn save_undo(&self, flight: u32, undo_marker: Seq, from_rto: bool) -> CongestionUndo {
        self.build_undo(flight, undo_marker.wrapping_add(0u32.wrapping_sub(flight)), undo_marker, from_rto, true, Vec::new())
    }

    //= https://www.rfc-editor.org/rfc/rfc9438#section-4.9.2
    //= reason=Saves all seven pre-reduction CUBIC and congestion variables (cwnd, ssthresh, and full Cubic snapshot containing cwnd_prior, W_max, K, t_epoch/elapsed, W_est) before ACK-detected fast-retransmit reduction.
    //# When packet loss is detected via acknowledgments, a CUBIC
    //# implementation MAY save the current value of the following variables
    //# before the congestion window is reduced.

    //= https://www.rfc-editor.org/rfc/rfc9438#section-4.9.2
    //= reason=CongestionUndo captures prior_cwnd, prior_ssthresh, and cloned Cubic (cwnd_prior, w_max, k, elapsed/last_clock for t_epoch, w_est) before reduction.
    //# undo_cwnd =      cwnd
    //# undo_cwnd      = cwnd
    //# prior       prior
    //# undo_ssthresh =  ssthresh
    //# undo_W    =      W
    //# max         max
    //# undo_K =         K
    //# undo_t      =    t
    //# epoch       epoch
    //# undo_W    =      W
    //# est         est
    fn build_undo(
        &self,
        flight: u32,
        undo_start: Seq,
        undo_marker: Seq,
        from_rto: bool,
        reserve_dsack: bool,
        pre_rto_sacked: Vec<(Seq, Seq)>,
    ) -> CongestionUndo {
        let prior_cwnd = self.unsuppressed_cwnd();
        let mut retransmitted_ranges = Vec::new();
        let mut dsack_aborted = false;
        let mut ranges_truncated = false;
        if reserve_dsack && retransmitted_ranges.try_reserve_exact(MAX_UNDO_RANGES).is_err() {
            dsack_aborted = true;
            ranges_truncated = true;
        }
        CongestionUndo {
            prior_cwnd,
            prior_ssthresh: self.ssthresh,
            prior_ca: self.congestion_avoidance,
            prior_max_flight_size: self.max_flight_size,
            pipe_prev: flight.max(self.ssthresh),
            cubic: self.cubic.clone(),
            undo_start,
            undo_marker,
            undo_expire: undo_marker,
            undo_retrans: 0,
            undo_eligible: true,
            ecn_seen_in_recovery: false,
            dsack_aborted,
            ranges_truncated,
            from_rto,
            has_episode_retrans: false,
            retransmitted_ranges,
            pre_rto_sacked,
        }
    }

    pub(crate) fn save_undo_boxed(
        &self,
        flight: u32,
        undo_start: Seq,
        undo_marker: Seq,
        from_rto: bool,
        reserve_dsack: bool,
        pre_rto_sacked: Vec<(Seq, Seq)>,
    ) -> Option<BoxedUndo> {
        let mut slot = Vec::new();
        slot.try_reserve_exact(1).ok()?;
        slot.push(self.build_undo(
            flight,
            undo_start,
            undo_marker,
            from_rto,
            reserve_dsack,
            pre_rto_sacked,
        ));
        let arr: Box<[CongestionUndo; 1]> = slot.into_boxed_slice().try_into().ok().unwrap();
        Some(BoxedUndo(arr))
    }

    /// RFC 4015 §3 Step 9 congestion control undo (used by F-RTO §2/§3 and RFC 3708 D-SACK undo).
    //= https://www.rfc-editor.org/rfc/rfc4015#section-3.1
    //# (9) Reverse the congestion control state: If the acceptable ACK has the ECN-Echo flag [RFC3168] set, then proceed to step (DONE); else set cwnd <- FlightSize + min (bytes_acked, IW) ssthresh <- pipe_prev Proceed to step (DONE).
    #[cfg(test)]
    pub(crate) fn undo_congestion(
        &mut self,
        mut undo: CongestionUndo,
        flight_after: u32,
        bytes_acked: u32,
        snd_una: Seq,
        now: u64,
        allow_zero_floor_keep: bool,
    ) {
        self.undo_congestion_in_place(
            &mut undo,
            flight_after,
            bytes_acked,
            snd_una,
            now,
            allow_zero_floor_keep,
        );
    }

    //= https://www.rfc-editor.org/rfc/rfc9438#section-4.9.2
    //= reason=When post-recovery CUBIC CA growth has already raised cwnd >= undo.prior_cwnd (cwnd_prior) before late spurious fast-retransmit undo arrives, preserve current cwnd, ssthresh, and CUBIC state instead of regressing to stale pre-recovery values.
    //# In rare cases, when the detection happens long after a spurious fast
    //# retransmit event and the current _cwnd_ is already higher than
    //# _cwnd_prior_, CUBIC SHOULD continue to use the current and the most
    //# recent values of these variables.
    pub(crate) fn undo_congestion_in_place(
        &mut self,
        undo: &mut CongestionUndo,
        flight_after: u32,
        bytes_acked: u32,
        _snd_una: Seq,
        now: u64,
        allow_zero_floor_keep: bool,
    ) {
        if self.cubic.is_some()
            && !self.in_recovery()
            && !undo.from_rto
            && self.cwnd >= undo.prior_cwnd
        {
            self.ecn_prr = None;
            self.clear_spurious_rto_recovery();
            undo.cubic = None;
            return;
        }
        let iw = self.initial_window();
        let mut new_cwnd = flight_after
            .saturating_add(bytes_acked.min(iw))
            .max(self.mss)
            .min(MAX_WINDOW);
        if allow_zero_floor_keep && flight_after == 0 && bytes_acked == 0 {
            new_cwnd = self.cwnd.max(undo.prior_cwnd.min(iw)).min(MAX_WINDOW);
        }
        self.cwnd = new_cwnd;
        self.ssthresh = undo
            .pipe_prev
            .max(undo.prior_ssthresh)
            .max(self.mss.saturating_mul(2))
            .min(MAX_WINDOW);
        self.congestion_avoidance = undo.prior_ca && self.cwnd > self.ssthresh;
        self.max_flight_size = undo.prior_max_flight_size;
        self.ecn_prr = None;
        self.abe_ecn_pending = None;
        self.acknowledged = 0;
        self.limited_end = None;
        self.ack_growth_bytes = 0;
        self.clear_spurious_rto_recovery();
        if let Some(mut cubic) = undo.cubic.take() {
            cubic.sync_clock_after_undo(now, self.cwnd);
            self.cubic = Some(cubic);
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc5682#section-3.1
    //# If the algorithm
    //# exits with SpuriousRecovery set to SPUR_TO, "RecoveryPoint" is set to
    //# SND.UNA, thus allowing fast recovery on incoming duplicate
    //# acknowledgments.
    /// RFC 5682 §2.1/§3.1 Step 3b: exit RTO recovery and clear the exclusive
    /// `recover` boundary so subsequent real losses right at `SND.UNA` can
    /// immediately trigger fast/SACK recovery, even when RFC 4015 §3.4 skips
    /// `cwnd`/`ssthresh` restoration due to ECN.
    pub(crate) fn clear_spurious_rto_recovery(&mut self) {
        self.timeout_retransmitted = false;
        self.fast_recovery = false;
        self.sack_recovery = false;
        self.recover = None;
        self.reset_duplicate_acks();
    }
    #[cfg(test)] pub(crate) fn startup_state(&self) -> Option<(u8, Option<u64>, u8, Option<Seq>)> { self.hystart.as_ref().map(HyStart::test_state) }
    pub(crate) fn on_startup_sent(&mut self, end: Seq, paced: bool) { if let Some(h) = &mut self.hystart { h.sent(end, paced); } }
    pub(crate) fn has_hystart(&self) -> bool { self.hystart.is_some() }
    #[inline] pub(crate) fn is_cubic(&self) -> bool { self.cubic.is_some() }
    #[cfg(test)]
    #[inline] pub(crate) fn cubic_w_max(&self) -> Option<u32> { self.cubic.as_ref().map(Cubic::w_max) }
    #[cfg(test)]
    #[inline] pub(crate) fn cubic_test_fields(&self) -> Option<(u32, u32, i64, u64, u64, bool)> { self.cubic.as_ref().map(Cubic::test_undo_fields) }
    #[inline] pub(crate) fn hystart_in_round_or_css(&self) -> bool { self.hystart.as_ref().is_some_and(HyStart::in_round_or_css) }

    pub(crate) fn fast_path_sync_hystart_single_round(&mut self, now: u64, srtt: Option<u64>, ack: Seq, rtt_ticks: u64) {
        if let Some(cubic) = &mut self.cubic {
            cubic.prepare_ack(now, srtt, ack, 0, false);
            if !self.congestion_avoidance && self.cwnd <= self.ssthresh && let Some(h) = &mut self.hystart {
                let ok = h.finish_single_ack_round(ack, Some(rtt_ticks));
                debug_assert!(ok);
            }
            cubic.ack_flight(0, self.cwnd);
        }
    }

    #[cfg(test)]
    #[allow(clippy::type_complexity)]
    pub(crate) fn test_hystart_full(&self) -> Option<(Option<Seq>, Option<Seq>, Option<u64>, Option<u64>, u8, Option<u64>, u8, u8)> {
        self.hystart.as_ref().map(HyStart::test_full_state)
    }

    #[inline]
    pub(crate) fn on_data_sent(&mut self, now: u64, flight: u32, end: Seq, cwnd_limited: bool) {
        let recovery = (self.sack_recovery | self.fast_recovery) || self.ecn_prr.is_some();
        let active = if !recovery {
            if flight > self.max_flight_size {
                self.max_flight_size = flight;
            }
            (flight >= self.cwnd || cwnd_limited) && self.cwnd != 0
        } else {
            false
        };
        if let Some(cubic) = &mut self.cubic {
            cubic.sent_active(now, end, active);
        } else if active {
            self.limited_end = Some(end);
        }
    }

    #[inline]
    pub(crate) fn prepare_ack(&mut self, now: u64, rtt: Option<u64>, ack: Seq, acked: u32) {
        if let Some(cubic) = &mut self.cubic {
            if !cubic.has_limited_end() {
                cubic.prepare_ack_idle(now);
                return;
            }
            cubic.prepare_ack(now, rtt, ack, acked, true);
            return;
        }
        if let Some(end) = self.limited_end {
            let start = ack.wrapping_add(0u32.wrapping_sub(acked));
            self.ack_growth_bytes = if end.after(start) { acked.min(end.distance_from(start)) } else { 0 };
            if ack.at_or_after(end) {
                self.limited_end = None;
            }
        } else {
            self.ack_growth_bytes = 0;
        }
    }

    fn shared_growth_prefix(&self, start: Seq, bytes: u32) -> u32 {
        self.limited_end.map_or(0, |end| if end.after(start) { bytes.min(end.distance_from(start)) } else { 0 })
    }

    pub(crate) fn growth_prefix(&self, start: Seq, bytes: u32) -> u32 {
        self.cubic.as_ref().map_or_else(|| self.shared_growth_prefix(start, bytes), |c| c.growth_prefix(start, bytes))
    }
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3
    //= reason=Limited Transmit reordering controls preserve cwnd on duplicate ACKs and reduce only subsequent CUBIC growth credit; ordinary delayed ACKs retain their full byte credit. No retransmission/admission allowance is increased.
    //# In some situations, it may be
    //# beneficial for a TCP sender to be more conservative than the
    //# algorithms allow;
    pub(crate) fn discount_ack_growth(&mut self, bytes: u32) {
        self.ack_growth_bytes = self.ack_growth_bytes.saturating_sub(bytes);
        if let Some(c) = &mut self.cubic { c.discount_ack_growth(bytes); }
    }

    pub(crate) fn observe_startup_ack(&mut self, ack: Seq, context: StartupAck) {
        if !self.congestion_avoidance && self.cwnd <= self.ssthresh && let (Some(h), Some(c)) = (&mut self.hystart, &self.cubic) {
            h.ack(ack, context, 0, self.mss, c.timebase());
        }
    }

    pub(crate) fn initial_window(&self) -> u32 { self.initial_window.bytes(self.mss) }
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= reason=Default RFC5681 SYN timeout selects one effective MSS; opt-in IW10 reduction is triggered by more than one committed retry, not merely the first timeout.
    //# Further, if the SYN or SYN/ACK is lost, the initial window used by a sender after a
    //# correctly transmitted SYN MUST be one segment consisting of at most SMSS bytes.
    pub(crate) fn set_initial_mss(&mut self, mss: u32, syn_timed_out: bool) {
        self.set_mss(mss);
        self.cwnd = if syn_timed_out { self.mss } else { self.initial_window() };
        self.max_flight_size = self.cwnd;
    }

    pub(crate) fn prr_window(&mut self, window: u32) {
        let w = window.min(MAX_WINDOW);
        if let Some(r) = &mut self.probe_response { r.window = w; }
        else if let Some((_, adm)) = &mut self.ecn_prr { *adm = w; }
        else { self.cwnd = w; }
    }

    pub(crate) fn recovery_target(&self) -> u32 { self.probe_response.map_or(self.ssthresh, |p| p.target) }
    pub(crate) fn unsuppressed_cwnd(&self) -> u32 { self.cwnd }
    pub(crate) fn pending_probe_response(&self) -> Option<Seq> { self.probe_response.map(|p| p.start) }

    fn begin_probe_response(&mut self, start: Seq, flight: u32) {
        self.probe_response = Some(ProbeResponse {
            start,
            window: self.cwnd,
            target: self.loss_target(flight, false),
            abe_override: false,
        });
    }

    fn begin_abe_probe_response(&mut self, start: Seq, eligible_flight: u32) {
        if let Some(pending) = self.abe_ecn_pending {
            let basis = pending.pre_basis.min(eligible_flight);
            let target = self.ssthresh.min(self.loss_target(basis, false));
            self.probe_response = Some(ProbeResponse {
                start,
                window: self.cwnd,
                target,
                abe_override: true,
            });
        }
    }

    pub(crate) fn commit_probe_response(&mut self) {
        if let Some(r) = self.probe_response.take() {
            self.hystart = None;
            self.max_flight_size = 0;
            self.limited_end = None;
            self.ack_growth_bytes = 0;
            if r.abe_override {
                if let Some(pending) = self.abe_ecn_pending.take()
                    && let Some(cubic) = &mut self.cubic
                {
                    cubic.set_w_max(pending.pre_w_max);
                    cubic.congestion_with_abe(pending.pre_cwnd, false);
                }
                self.congestion_avoidance = true;
                self.ssthresh = self.ssthresh.min(r.target);
                self.cwnd = r.window;
                self.acknowledged = 0;
            } else {
                self.abe_ecn_pending = None;
                if let Some(c) = &mut self.cubic { c.congestion(self.cwnd); }
                (self.congestion_avoidance, self.ssthresh, self.cwnd, self.acknowledged) = (true, r.target, r.window, 0);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn suppress_probe_response(&mut self, start: Seq) {
        if self.pending_probe_response() == Some(start) { self.probe_response = None; }
    }

    pub(crate) fn suppress_probe_response_at(&mut self, start: Seq, ack: Seq) {
        if self.pending_probe_response() == Some(start) {
            self.probe_response = None;
            if self.ecn_end.is_some_and(|end| ack.after(end)) {
                self.ecn_end = None;
                self.abe_ecn_pending = None;
            }
        }
    }

    pub(crate) fn start_ecn_prr(&mut self, end: Seq, flight: u32, target: u32, target_mss: u32) -> bool {
        debug_assert!(self.cubic.is_some() && !self.in_recovery());
        self.cwnd = if self.mss < target_mss {
            ((u64::from(target) * u64::from(self.mss) / u64::from(target_mss)) as u32).max(self.mss)
        } else { target };
        if self.cwnd != self.ssthresh {
            if self.cwnd < self.ssthresh && self.probe_response.is_none() {
                self.congestion_avoidance = false;
            }
            return false;
        }
        self.ecn_prr = Some((end, flight));
        true
    }

    pub(crate) fn ecn_prr_end(&self) -> Option<Seq> { self.ecn_prr.map(|(end, _)| end) }
    pub(crate) fn end_ecn_prr(&mut self) { self.ecn_prr = None; }

    //= https://www.rfc-editor.org/rfc/rfc9937#section-6.4
    //= reason=Loss and eligible ECN PRR restore ssthresh literally. Optional ECN PRR is omitted/cancelled when the logical ECN window differs from ssthresh; direct CUBIC preserves its independent one-SMSS floor.
    //# On the completion of a PRR episode, PRR executes the following:
    //#
    //#    cwnd = ssthresh
    pub(crate) fn complete_prr(&mut self) {
        self.end_ecn_prr();
        self.prr_window(self.recovery_target());
        if self.probe_response.is_none() { self.congestion_avoidance = true; }
        self.acknowledged = 0;
        self.max_flight_size = 0;
        self.limited_end = None;
    }

    pub(crate) fn cwnd(&self) -> u32 {
        self.probe_response.map_or_else(|| self.ecn_prr.map_or(self.cwnd, |(_, w)| w), |p| p.window)
    }
    pub(crate) fn ssthresh(&self) -> u32 { self.ssthresh }

    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= reason=set_mss scales cwnd by new/old MSS on a decrease; negotiated/path/timestamp vectors assert exact byte ratio. No claim that discovery itself is supplied by TCP.
    //# When initial congestion windows of more than one segment are implemented along with Path
    //# MTU Discovery [RFC1191], and the MSS being used is found to be too large, the congestion
    //# window cwnd SHOULD be reduced to prevent large bursts of smaller segments.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= reason=set_mss scales cwnd by new/old MSS on a decrease; negotiated/path/timestamp vectors assert exact byte ratio. No claim that discovery itself is supplied by TCP.
    //# Specifically, cwnd SHOULD be reduced by the ratio of the old segment size to the new
    //# segment size.
    //= https://www.rfc-editor.org/rfc/rfc4821#section-4
    //= reason=PMTU decrease rescales cwnd by new/old MSS for Reno and CUBIC without changing allocation or existing pacing debt; tested with PRR enabled.
    //# Whenever the MTU is reduced (e.g., when processing ICMP PTB messages), the
    //# congestion state variable SHOULD be rescaled so as not to raise the window size in
    //# packets.

    //= https://www.rfc-editor.org/rfc/rfc4821#section-4
    //= reason=Enabled PMTUD uses Congestion::set_path_mss: generic MSS unit bookkeeping is retained, but upward changes restore byte cwnd/ssthresh without changing pacing. Tests from 742e320 assert exact no-ACK header-budget growth after real data RTO for Reno and CUBIC, plus a real RTO/recovery/ordinary-ACK/upward-probe trace separating allowed ACK growth from MTU-only threshold inflation. This is not full CUBIC trajectory evidence or closure of unrelated ACK/MSS obligations.
    //# Whenever the MTU is raised, the congestion state variables MUST be rescaled so
    //# as not to raise the window size in bytes (or data rate in bytes per seconds).

    pub(crate) fn set_path_mss(&mut self, mss: u32) {
        let (inc, saved) = (mss > self.mss, (self.cwnd, self.ssthresh, self.probe_response, self.ecn_prr, self.max_flight_size));
        self.set_mss(mss);
        if inc { (self.cwnd, self.ssthresh, self.probe_response, self.ecn_prr, self.max_flight_size) = saved; }
    }

    pub(crate) fn set_mss(&mut self, mss: u32) {
        assert!(mss > 0);
        let (mss, old) = (mss.min(MAX_WINDOW), self.mss);
        let scale = |v: u32| (u64::from(v) * u64::from(mss) / u64::from(old)) as u32;
        if let Some(r) = &mut self.probe_response {
            if mss < old { r.window = scale(r.window); if self.cubic.is_some() { r.target = scale(r.target); } }
            r.window = r.window.max(mss);
            r.target = r.target.max(mss.saturating_mul(2));
        }
        if let Some((_, w)) = &mut self.ecn_prr && mss < old { *w = scale(*w); }
        if let Some(pending) = &mut self.abe_ecn_pending && mss < old {
            pending.pre_cwnd = scale(pending.pre_cwnd).max(mss);
            pending.pre_w_max = scale(pending.pre_w_max);
            pending.pre_basis = scale(pending.pre_basis);
        }
        if mss < old {
            self.cwnd = scale(self.cwnd);
            self.max_flight_size = scale(self.max_flight_size);
        }
        if mss != old && let Some(cubic) = &mut self.cubic {
            if mss < old && self.ssthresh != MAX_WINDOW { self.ssthresh = scale(self.ssthresh); }
            cubic.mss_changed(old, mss);
        }
        self.mss = mss;
        self.cwnd = self.cwnd.max(mss).min(MAX_WINDOW);
        self.ssthresh = self.ssthresh.max(mss.saturating_mul(2)).min(MAX_WINDOW);
        self.acknowledged = 0;
    }

    #[cfg(test)]
    pub(crate) fn on_ack(&mut self, ack: Seq, acked: u32, flight_after_ack: u32) -> bool {
        self.on_ack_with_ecn(ack, acked, flight_after_ack, false, None)
    }
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.2
    //# A TCP endpoint MUST implement the basic congestion control algorithms slow start,
    //# congestion avoidance, and exponential backoff of RTO to avoid creating congestion
    //# collapse conditions (MUST-19).
    //= https://www.rfc-editor.org/rfc/rfc6582#section-1
    //= reason=No-SACK NewReno only; initial guard, literal partial deflation, wire repair and RTO have dedicated assertions, not a global enhanced-recovery claim. recover is an exclusive end; equal ACK fully covers the prior flight, greater ACK clears the reentry guard. Separate fast_recovery flag survives duplicate-counter resets.
    //# This document applies to TCP connections that are unable to use the TCP Selective
    //# Acknowledgment (SACK) option, either because the option is not locally supported or
    //# because the TCP peer did not indicate a willingness to use SACK.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-2
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. recover is an exclusive end; equal ACK fully covers the prior flight, greater ACK clears the reentry guard. Separate fast_recovery flag survives duplicate-counter resets.
    //# When in fast recovery, this variable records the send sequence number that must be
    //# acknowledged before the fast recovery procedure is declared to be over.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.1
    //= reason=No-SACK NewReno wire entry, partial-ACK continuation, full-ACK exit and active-recovery RTO exit are asserted by newreno_partial_ack_wire_timer_and_exit_boundaries. timeout_marker_boundaries_and_wrap asserts timeout marker replacement; initial guard and strict admission are asserted by newreno_initial_boundary_and_loss_epoch_are_distinct.
    //# The NewReno modification applies to the fast recovery procedure that begins when three
    //# duplicate ACKs are received and ends when either a retransmission timeout occurs or an
    //# ACK arrives that acknowledges all of the data up to and including the data that was
    //# outstanding when the fast recovery procedure began.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= reason=No-SACK NewReno only; initial guard, literal partial deflation, wire repair and RTO have dedicated assertions, not a global enhanced-recovery claim. recover is an exclusive end; equal ACK fully covers the prior flight, greater ACK clears the reentry guard. Separate fast_recovery flag survives duplicate-counter resets.
    //# The procedures specified in Section 3.2 of [RFC5681] are followed, with the
    //# modifications listed below.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= reason=No-SACK NewReno only; initial guard, literal partial deflation, wire repair and RTO have dedicated assertions, not a global enhanced-recovery claim. recover is an exclusive end; equal ACK fully covers the prior flight, greater ACK clears the reentry guard. Separate fast_recovery flag survives duplicate-counter resets.
    //# When the third duplicate ACK is received, the TCP sender first checks the value of
    //# recover to see if the Cumulative Acknowledgment field covers more than recover. If so,
    //# the value of recover is incremented to the value of the highest sequence number
    //# transmitted by the TCP so far. The TCP then enters fast retransmit (step 2 of Section
    //# 3.2 of [RFC5681]). If not, the TCP does not enter fast retransmit and does not reset
    //# ssthresh.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. recover is an exclusive end; equal ACK fully covers the prior flight, greater ACK clears the reentry guard. Separate fast_recovery flag survives duplicate-counter resets.
    //# If this ACK acknowledges all of the data up to and including recover, then the ACK
    //# acknowledges all the intermediate segments sent between the original transmission of
    //# the lost segment and the receipt of the third duplicate ACK. Set cwnd to either (1)
    //# min (ssthresh, max(FlightSize, SMSS) + SMSS) or (2) ssthresh, where ssthresh is the
    //# value set when fast retransmit was entered, and where FlightSize in (1) is the amount
    //# of data presently outstanding.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. recover is an exclusive end; equal ACK fully covers the prior flight, greater ACK clears the reentry guard. Separate fast_recovery flag survives duplicate-counter resets.
    //# Exit the fast recovery procedure.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. recover is an exclusive end; equal ACK fully covers the prior flight, greater ACK clears the reentry guard. Separate fast_recovery flag survives duplicate-counter resets.
    //# If this ACK does *not* acknowledge all of the data up to and including recover, then
    //# this is a partial ACK.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= reason=NewReno partial ACK schedules retx_pending; committed output starts at snd_una. newreno_partial_ack_wire_timer_and_exit_boundaries asserts each missing sequence/payload, continued recovery and failed-output rollback, including wrap.
    //# In this case, retransmit the first unacknowledged segment.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= reason=No-SACK NewReno only; initial guard, literal partial deflation, wire repair and RTO have dedicated assertions, not a global enhanced-recovery claim. recover is an exclusive end; equal ACK fully covers the prior flight, greater ACK clears the reentry guard. Separate fast_recovery flag survives duplicate-counter resets.
    //# Deflate the congestion window by the amount of new data acknowledged by the Cumulative
    //# Acknowledgment field. If the partial ACK acknowledges at least one SMSS of new data,
    //# then add back SMSS bytes to the congestion window.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= reason=newreno_partial_ack_wire_timer_and_exit_boundaries asserts no fresh output with flight>=cwnd, one fresh MSS with credit, rwnd/SWS suppression then permission, MSS payload bounds and failed-output rollback.
    //# Send a new segment if permitted by the new value of cwnd.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. recover is an exclusive end; equal ACK fully covers the prior flight, greater ACK clears the reentry guard. Separate fast_recovery flag survives duplicate-counter resets.
    //# Do not exit the fast recovery procedure (i.e., if any duplicate ACKs subsequently
    //# arrive, execute step 4 of Section 3.2 of [RFC5681]).
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= reason=No-SACK NewReno only; initial guard, literal partial deflation, wire repair and RTO have dedicated assertions, not a global enhanced-recovery claim. recover is an exclusive end; equal ACK fully covers the prior flight, greater ACK clears the reentry guard. Separate fast_recovery flag survives duplicate-counter resets.
    //# Because the acknowledgment field contains the sequence number that the sender next
    //# expects to receive, the acknowledgment "ack_number" covers more than recover when
    //# ack_number - 1 > recover; i.e., at least one byte more of data is acknowledged beyond
    //# the highest byte that was outstanding when fast retransmit was last entered.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-6
    //= reason=Selected full-ACK option1 cwnd=min(ssthresh,max(FlightSize,SMSS)+SMSS). Lost-duplicate-ACK wire trace newreno_partial_ack_wire_timer_and_exit_boundaries polls to exhaustion: two fresh MSS at zero flight, one at residual one-MSS flight.
    //# In Section 3.2, step 3 above, it is noted that implementations should take measures to
    //# avoid a possible burst of data when leaving fast recovery, in case the amount of new
    //# data that the sender is eligible to send due to the new value of the congestion window
    //# is large.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-6
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. recover is an exclusive end; equal ACK fully covers the prior flight, greater ACK clears the reentry guard. Separate fast_recovery flag survives duplicate-counter resets.
    //# An implementation may want to use a separate flag to record whether or not it is
    //# presently in the fast recovery procedure.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-6
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. recover is an exclusive end; equal ACK fully covers the prior flight, greater ACK clears the reentry guard. Separate fast_recovery flag survives duplicate-counter resets.
    //# The use of the value of the duplicate acknowledgment counter for this purpose is not
    //# reliable, because it can be reset upon window updates and out-of- order
    //# acknowledgments.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-6
    //= reason=No-SACK NewReno only; initial guard, literal partial deflation, wire repair and RTO have dedicated assertions, not a global enhanced-recovery claim. recover is an exclusive end; equal ACK fully covers the prior flight, greater ACK clears the reentry guard. Separate fast_recovery flag survives duplicate-counter resets.
    //# Entry into fast recovery is only possible when the Cumulative Acknowledgment field
    //# covers more than the state variable recover.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-6
    //= reason=No-SACK NewReno only; initial guard, literal partial deflation, wire repair and RTO have dedicated assertions, not a global enhanced-recovery claim. recover is an exclusive end; equal ACK fully covers the prior flight, greater ACK clears the reentry guard. Separate fast_recovery flag survives duplicate-counter resets.
    //# When updating the Cumulative Acknowledgment field outside of fast recovery, the state
    //# variable recover may also need to be updated in order to continue to permit possible
    //# entry into fast recovery (Section 3.2, step 2). This issue arises when an update of
    //# the Cumulative Acknowledgment field results in a sequence wraparound that affects the
    //# ordering between the Cumulative Acknowledgment field and the state variable recover.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-6
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. recover is an exclusive end; equal ACK fully covers the prior flight, greater ACK clears the reentry guard. Separate fast_recovery flag survives duplicate-counter resets.
    //# Note that after cwnd is set based on the procedure for exiting fast recovery (Section
    //# 3.2, step 3), cwnd should not be updated until a further event occurs (e.g., arrival
    //# of an ack, or timeout) after this adjustment.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= reason=Traditional CongestionAlgorithm::Reno startup/avoidance shared by RecoveryAlgorithm::Reno/NewReno; applies outside fast/SACK recovery. Excludes selected-Cubic HyStart++ (RFC9406 byte-counted L=8 or paced infinity) and Cubic avoidance (RFC9438); global Reno default is unchanged. Helper vectors assert min(acked,SMSS), zero-ACK no growth, threshold equality chooses avoidance, and 4000 one-byte ACKs produce exactly one MSS increase; not a wall-clock RTT/output proof.
    //# * MAY increment cwnd by SMSS bytes
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= reason=Traditional CongestionAlgorithm::Reno startup/avoidance shared by RecoveryAlgorithm::Reno/NewReno; applies outside fast/SACK recovery. Excludes selected-Cubic HyStart++ (RFC9406 byte-counted L=8 or paced infinity) and Cubic avoidance (RFC9438); global Reno default is unchanged. Helper vectors assert min(acked,SMSS), zero-ACK no growth, threshold equality chooses avoidance, and 4000 one-byte ACKs produce exactly one MSS increase; not a wall-clock RTT/output proof.
    //# The RECOMMENDED way to increase cwnd during congestion avoidance is to count the number
    //# of bytes that have been acknowledged by ACKs for new data.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
    //= reason=RecoveryAlgorithm::Reno only, without negotiated SACK: on first advancing ACK sets cwnd=ssthresh; reno_and_newreno_recovery_exit explicitly asserts 4000 for partial and full Reno ACKs. NewReno/SACK/RACK/PRR use enhanced section4.3 recovery, not immediate Reno deflation.
    //# When the next ACK arrives that acknowledges previously unacknowledged data, a TCP MUST
    //# set cwnd to ssthresh (the value set in step 2).
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= reason=Traditional CongestionAlgorithm::Reno startup/avoidance shared by RecoveryAlgorithm::Reno/NewReno; applies outside fast/SACK recovery. Excludes selected-Cubic HyStart++ (RFC9406 byte-counted L=8 or paced infinity) and Cubic avoidance (RFC9438); global Reno default is unchanged. Helper vectors assert min(acked,SMSS), zero-ACK no growth, threshold equality chooses avoidance, and 4000 one-byte ACKs produce exactly one MSS increase; not a wall-clock RTT/output proof.
    //# The slow start algorithm is used when cwnd < ssthresh, while the congestion avoidance
    //# algorithm is used when cwnd > ssthresh. When cwnd and ssthresh are equal, the sender may
    //# use either slow start or congestion avoidance.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= reason=Traditional CongestionAlgorithm::Reno startup/avoidance shared by RecoveryAlgorithm::Reno/NewReno; applies outside fast/SACK recovery. Excludes selected-Cubic HyStart++ (RFC9406 byte-counted L=8 or paced infinity) and Cubic avoidance (RFC9438); global Reno default is unchanged. Helper vectors assert min(acked,SMSS), zero-ACK no growth, threshold equality chooses avoidance, and 4000 one-byte ACKs produce exactly one MSS increase; not a wall-clock RTT/output proof.
    //# During slow start, a TCP increments cwnd by at most SMSS bytes for each ACK received
    //# that cumulatively acknowledges new data. Slow start ends when cwnd exceeds ssthresh (or,
    //# optionally, when it reaches it, as noted above) or when congestion is observed. While
    //# traditionally TCP implementations have increased cwnd by precisely SMSS bytes upon
    //# receipt of an ACK covering new data, we RECOMMEND that TCP implementations increase
    //# cwnd, per:
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= reason=Traditional CongestionAlgorithm::Reno startup/avoidance shared by RecoveryAlgorithm::Reno/NewReno; applies outside fast/SACK recovery. Excludes selected-Cubic HyStart++ (RFC9406 byte-counted L=8 or paced infinity) and Cubic avoidance (RFC9438); global Reno default is unchanged. Helper vectors assert min(acked,SMSS), zero-ACK no growth, threshold equality chooses avoidance, and 4000 one-byte ACKs produce exactly one MSS increase; not a wall-clock RTT/output proof.
    //# cwnd += min (N, SMSS) (2)
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= reason=Traditional CongestionAlgorithm::Reno startup/avoidance shared by RecoveryAlgorithm::Reno/NewReno; applies outside fast/SACK recovery. Excludes selected-Cubic HyStart++ (RFC9406 byte-counted L=8 or paced infinity) and Cubic avoidance (RFC9438); global Reno default is unchanged. Helper vectors assert min(acked,SMSS), zero-ACK no growth, threshold equality chooses avoidance, and 4000 one-byte ACKs produce exactly one MSS increase; not a wall-clock RTT/output proof.
    //# We note that [RFC3465] allows for cwnd increases of more than SMSS bytes for incoming
    //# acknowledgments during slow start on an experimental basis; however, such behavior is
    //# not allowed as part of the standard.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-4.3
    //= reason=Recommendation to employ multi-loss recovery: default NewReno handles partial ACKs; opt-in negotiated SACK repairs multiple holes. These tests evidence algorithm selection and multi-loss repair only, not every section4.3 general bound (TODOs remain).
    //# We RECOMMEND that TCP implementors employ some form of advanced loss recovery that can
    //# cope with multiple losses in a window of data. The algorithms detailed in [RFC3782] and
    //# [RFC3517] conform to the general principles outlined above. We note that while these are
    //# not the only two algorithms that conform to the above general principles these two
    //# algorithms have been vetted by the community and are currently on the Standards Track.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-5
    //= reason=Traditional CongestionAlgorithm::Reno startup/avoidance shared by RecoveryAlgorithm::Reno/NewReno; applies outside fast/SACK recovery. Excludes selected-Cubic HyStart++ (RFC9406 byte-counted L=8 or paced infinity) and Cubic avoidance (RFC9438); global Reno default is unchanged. Helper vectors assert min(acked,SMSS), zero-ACK no growth, threshold equality chooses avoidance, and 4000 one-byte ACKs produce exactly one MSS increase; not a wall-clock RTT/output proof.
    //# In response to the ACK division attack outlined in [SCWA99], this document RECOMMENDS
    //# increasing the congestion window based on the number of bytes newly acknowledged in each
    //# arriving ACK rather than by a particular constant on each arriving ACK (as outlined in
    //# section 3.1).
    //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
    //= reason=Connection-boundary otherwise-identical ACK traces contrast ordinary MSS growth with advancing ECE suppression and non-ECE duplicate recovery inflation, for Reno/NewReno and ECN on/off.
    //# TCP also follows the normal procedures for increasing the congestion window when it receives ACK packets without the ECN-Echo bit set [RFC2581].
    //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
    //= reason=Positive-window Reno/NewReno ECE recovery exits cap at pre-ACK cwnd. Narrow zero-cwnd/zero-flight NewReno SHOULD departure restores RFC6582 option1 with RTO-length ECN pause; newreno_partial_zero_full_ece_restarts_after_ecn_pause proves liveness without waiving ordinary no-growth. ecn_duplicate_entry_below_threshold_and_covering_ack_exit traces real reductions to cwnd=64<ssthresh=128, duplicate-ECE entry and covering-ECE exit without growth, with non-ECE exit restoring 128; SACK exit already caps at cwnd. Ordinary advancing and duplicate growth contrasts are separately tested.
    //# The sending
    //# TCP SHOULD NOT increase the congestion window in response to the
    //# receipt of an ECN-Echo ACK packet.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= reason=Actual bounded flight output followed one RTT later by delayed or one-byte divided ACKs: exact cumulative byte ledger and at most one SMSS increase for each of three flights, including wrap.
    //# * SHOULD increment cwnd per equation (2) once per RTT
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= reason=Actual bounded flight output followed one RTT later by delayed or one-byte divided ACKs: exact cumulative byte ledger and at most one SMSS increase for each of three flights, including wrap.
    //# * MUST NOT increment cwnd by more than SMSS bytes
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= reason=Actual bounded flight output followed one RTT later by delayed or one-byte divided ACKs: exact cumulative byte ledger and at most one SMSS increase for each of three flights, including wrap.
    //# Note that during congestion avoidance, cwnd MUST NOT be
    //= https://www.rfc-editor.org/rfc/rfc5681#section-4.3
    //= reason=NewReno/SACK/RACK entries without PRR and covering ACK exits give cwnd2000 below ssthresh4000; first next MSS ACK leaves cwnd unchanged, second grows by one MSS; RTO restores slow start. No global PRR/half-flight claim.
    //# has been successfully retransmitted, cwnd MUST be set to no more than ssthresh and congestion
    //# avoidance MUST be used to further increase cwnd.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= reason=Actual bounded flight output followed one RTT later by delayed or one-byte divided ACKs: exact cumulative byte ledger and at most one SMSS increase for each of three flights, including wrap.
    //# The RECOMMENDED way to increase cwnd during congestion avoidance is to count the number of
    //# bytes that have been acknowledged by ACKs for new data. (A drawback of this implementation is
    //# that it requires maintaining an additional state variable.) When the number of bytes
    //# acknowledged reaches cwnd, then cwnd can be incremented by up to SMSS bytes. Note that during
    //# congestion avoidance, cwnd MUST NOT be increased by more than SMSS bytes per RTT. This method
    //# both allows TCPs to increase cwnd by one segment per RTT in the face of delayed ACKs and
    //# provides robustness against ACK Division attacks.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-4.3
    //= reason=NewReno/SACK/RACK entries without PRR and covering ACK exits give cwnd2000 below ssthresh4000; first next MSS ACK leaves cwnd unchanged, second grows by one MSS; RTO restores slow start. No global PRR/half-flight claim.
    //# Finally, after all loss in the given window of segments has been successfully retransmitted,
    //# cwnd MUST be set to no more than ssthresh and congestion avoidance MUST be used to further
    //# increase cwnd.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= reason=Actual ten-segment loss trace with lost duplicate ACKs yields literal32-36+4=0, not an MSS floor. Partial hole repair ignores fresh-data credit; lost repair RTO restores one-MSS progress. Controller signed-expression vectors cover positive remainder and negative saturation. newreno_partial_zero_full_ece_restarts_after_ecn_pause covers zero/full-ECE liveness with an explicitly scoped RFC3168 SHOULD departure.
    //# Deflate the congestion window by the amount of new data acknowledged by the Cumulative
    //# Acknowledgment field. If the partial ACK acknowledges at least one SMSS of new data, then add
    //# back SMSS bytes to the congestion window.
    //= https://www.rfc-editor.org/rfc/rfc9438#section-4.2
    //= reason=Growth consumes newly acknowledged bytes after existing fast/SACK recovery handling; no CUBIC-only fast retransmit/recovery override.
    //# CUBIC maintains the ACK clocking of Reno by increasing the congestion
    //# window only at the reception of a new ACK.  It does not make any
    //# changes to the TCP Fast Recovery and Fast Retransmit algorithms
    //# [RFC6582] [RFC6675].

    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= reason=Congestion::on_delivery_ack accumulates newly acknowledged bytes in acknowledged and increments cwnd by 1*SMSS once acknowledged >= cwnd across RTTs until congestion; congestion_avoidance_rtt_flights_resist_delayed_and_divided_acks verifies +1 SMSS per RTT across 3 RTT flights.
    //# During congestion avoidance, cwnd is incremented by roughly 1 full-
    //# sized segment per round-trip time (RTT).  Congestion avoidance
    //# continues until congestion is detected.
    pub(crate) fn on_ack_with_ecn(&mut self, ack: Seq, acked: u32, flight_after_ack: u32, ece: bool, startup_ack: Option<StartupAck>) -> bool {
        self.on_delivery_ack::<false>(ack, acked, flight_after_ack, ece, startup_ack)
    }

    pub(crate) fn on_drained_ack(&mut self, ack: Seq, acked: u32, startup_ack: Option<StartupAck>) -> bool {
        debug_assert!(acked != 0 && !self.in_recovery() && self.ecn_prr.is_none());
        debug_assert!(startup_ack.is_none_or(|c| c.snd_nxt == ack));
        self.on_delivery_ack::<true>(ack, acked, 0, false, startup_ack)
    }

    #[inline]
    fn exit_recovery(&mut self, window: u32) {
        self.prr_window(window);
        self.sack_recovery = false;
        self.fast_recovery = false;
        if self.probe_response.is_none() { self.congestion_avoidance = true; }
        self.acknowledged = 0;
        self.max_flight_size = 0;
        self.limited_end = None;
    }

    #[inline]
    fn burst_cap(&self, flight: u32) -> u32 {
        flight.max(self.mss).saturating_add(self.mss).min(MAX_WINDOW)
    }

    fn on_delivery_ack<const DRAINED: bool>(
        &mut self, ack: Seq, acked: u32, flight_after_ack: u32, ece: bool, startup_ack: Option<StartupAck>,
    ) -> bool {
        if self.retransmitted_end.is_some_and(|end| ack.at_or_after(end)) { self.retransmitted_end = None; }
        if !DRAINED {
            self.observe_ack(ack);
            // The ACK of a FIN can complete recovery without acknowledging any payload.
            if acked == 0 && !(self.in_recovery() && self.recover == Some(ack)) { return false; }
        }
        self.reset_duplicate_acks();
        self.timeout_retransmitted = false;
        if self.tlp_reduction_end.is_some_and(|end| ack.after(end)) { self.tlp_reduction_end = None; }
        let relation = if DRAINED {
            if self.recover.is_some_and(|recover| ack.after(recover)) {
                self.recover = None;
            }
            None
        } else {
            let relation = self.recover.and_then(|recover| ack.serial_cmp(recover));
            if relation == Some(Ordering::Greater) { self.recover = None; }
            relation
        };
        if !DRAINED && self.sack_recovery {
            if matches!(relation, Some(Ordering::Equal | Ordering::Greater)) {
                self.exit_recovery(self.cwnd().min(self.recovery_target()).min(self.burst_cap(flight_after_ack)));
            }
            return false;
        }
        if !DRAINED && self.fast_recovery {
            let exit_cap = if ece { self.cwnd() } else { MAX_WINDOW };
            if self.algorithm == RecoveryAlgorithm::Reno && relation.is_some() {
                //= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
                //# When the next ACK arrives that acknowledges previously
                //# unacknowledged data, a TCP MUST set cwnd to ssthresh (the value
                //# set in step 2).
                self.exit_recovery(self.recovery_target().min(exit_cap));
                return false;
            }
            if matches!(relation, Some(Ordering::Equal | Ordering::Greater)) {
                let exit_cap = if self.cwnd() == 0 && flight_after_ack == 0 { MAX_WINDOW } else { exit_cap };
                self.exit_recovery(self.recovery_target().min(exit_cap).min(self.burst_cap(flight_after_ack)));
                return false;
            }
            if relation == Some(Ordering::Less) {
                let add = if acked >= self.mss { i64::from(self.mss) } else { 0 };
                self.prr_window((i64::from(self.cwnd()) - i64::from(acked) + add).clamp(0, i64::from(MAX_WINDOW)) as u32);
                return true;
            }
            return false;
        }
        if self.probe_response.is_some() { return false; }
        if self.ecn_end.is_some_and(|end| ack.after(end)) {
            self.ecn_end = None;
            self.abe_ecn_pending = None;
        }
        if !DRAINED && (ece || self.ecn_prr.is_some()) {
            self.ack_growth_bytes = 0;
            if let Some(cubic) = &mut self.cubic { cubic.ack_flight(flight_after_ack, self.cwnd); }
            return false;
        }
        let flight_before = flight_after_ack.saturating_add(acked);
        if flight_before > self.max_flight_size {
            self.max_flight_size = flight_before;
        }
        if let Some(cubic) = &mut self.cubic {
            //= https://www.rfc-editor.org/rfc/rfc9438#section-4.10
            //= reason=Slow start includes equality until explicit CSS exit/congestion/recovery makes CA authoritative; this authority prevents restarting startup at exit equality.
            //# When _cwnd_ is no more than _ssthresh_, CUBIC MUST employ a slow
            //# start algorithm.
            if !self.congestion_avoidance && self.cwnd <= self.ssthresh {
                if let (Some(hystart), Some(context)) = (&mut self.hystart, startup_ack) {
                    if DRAINED && !cubic.can_grow() && hystart.finish_single_ack_round(ack, context.rtt) {
                        cubic.clear_active();
                        return false;
                    }
                    let (increase, exit) = hystart.ack(ack, context, cubic.slow_start_acked(), self.mss, cubic.timebase());
                    self.cwnd = self.cwnd.saturating_add(increase).min(MAX_WINDOW);
                    if exit {
                        //= https://www.rfc-editor.org/rfc/rfc9406#section-4.2
                        //= reason=CSS completion sets threshold to grown cwnd and makes CA authoritative at equality.
                        //# If CSS_ROUNDS rounds are complete, enter congestion avoidance by
                        //# setting the ssthresh to the current cwnd.
                        //#
                        //# ssthresh = cwnd
                        self.ssthresh = self.cwnd;
                        self.congestion_avoidance = true;
                        self.hystart = None;
                        cubic.startup_exit(self.cwnd, self.mss);
                    }
                } else if cubic.can_grow() {
                    let increase = cubic.slow_start_acked().min(self.mss);
                    self.cwnd = self.cwnd.saturating_add(increase).min(MAX_WINDOW);
                }
            } else {
                let rate_limited = flight_before < self.cwnd && !cubic.can_grow();
                self.hystart = None;
                let cwnd_new = cubic.grow(self.cwnd, self.mss);
                let cap = self.max_flight_size.saturating_add(self.mss).min(MAX_WINDOW);
                self.cwnd = if rate_limited { self.cwnd.max(cwnd_new.min(cap)) } else { cwnd_new };
            }
            cubic.ack_flight(flight_after_ack, self.cwnd);
            return false;
        }
        let ack_growth_bytes = self.ack_growth_bytes;
        self.ack_growth_bytes = 0;
        let cwnd_limited_bytes = ack_growth_bytes.min(acked);
        let (unbounded_bytes, limited_bytes) = if flight_before >= self.cwnd {
            (acked, 0)
        } else {
            (cwnd_limited_bytes, acked - cwnd_limited_bytes)
        };
        // draft-ietf-ccwg-ratelimited-increase (-11): cap Reno cwnd growth when
        // ratelimited_increase is enabled and FlightSize < cwnd (app-limited or rwnd-limited):
        //   Slow Start: min(cwnd + min(N, SMSS), 2 * maxFS)
        //   Congestion Avoidance: min(cwnd_new, maxFS + SMSS)
        // Apply uncapped cwnd-limited growth strictly to the cwnd-limited prefix and
        // enforce the rate-limited cap on any remaining bytes of the ACK.
        let apply_limit = self.ratelimited_increase && limited_bytes != 0;
        //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
        //= reason=Per-connection ssthresh selects slow start when !congestion_avoidance && cwnd < ssthresh and congestion avoidance otherwise; initial_slow_start_and_byte_counting verifies both regimes.
        //# Another state variable, the slow start threshold (ssthresh), is used
        //# to determine whether the slow start or congestion avoidance algorithm
        //# is used to control data transmission, as discussed below.
        if !self.congestion_avoidance && self.cwnd < self.ssthresh {
            let budget = acked.min(self.mss);
            if apply_limit {
                let cap = self.max_flight_size.saturating_mul(2).min(MAX_WINDOW);
                let uncapped = unbounded_bytes.min(budget);
                let after_uncapped = self.cwnd.saturating_add(uncapped).min(MAX_WINDOW);
                let rem = budget.saturating_sub(uncapped);
                self.cwnd = after_uncapped.max(after_uncapped.saturating_add(rem).min(MAX_WINDOW).min(cap));
            } else {
                self.cwnd = self.cwnd.saturating_add(budget).min(MAX_WINDOW);
            }
        } else if apply_limit {
            let mut grew = false;
            if unbounded_bytes != 0 {
                self.acknowledged += u64::from(unbounded_bytes);
                if self.acknowledged >= u64::from(self.cwnd) {
                    self.acknowledged = 0;
                    self.cwnd = self.cwnd.saturating_add(self.mss).min(MAX_WINDOW);
                    grew = true;
                }
            }
            let cap = self.max_flight_size.saturating_add(self.mss).min(MAX_WINDOW);
            if !grew && self.cwnd < cap {
                self.acknowledged += u64::from(limited_bytes);
                if self.acknowledged >= u64::from(self.cwnd) {
                    self.acknowledged = 0;
                    self.cwnd = self.cwnd.saturating_add(self.mss).min(cap);
                }
            }
        } else {
            self.acknowledged += u64::from(acked);
            if self.acknowledged >= u64::from(self.cwnd) {
                self.acknowledged = 0;
                self.cwnd = self.cwnd.saturating_add(self.mss).min(MAX_WINDOW);
            }
        }
        false
    }

    //= https://www.rfc-editor.org/rfc/rfc8985#section-7.4.2
    //= reason=Loss/ECN/recovery epochs guard the congestion reduction for a repaired tail loss.
    //# If the TLP
    //# sender does not receive such an indication, then it MUST assume that
    //# the original data segment, the TLP retransmission, or a corresponding
    //# ACK was lost for congestion control purposes.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-7.4.2
    //= reason=Reduces cwnd/threshold as a recovery event without retransmitting repaired bytes; shares prior ECN/loss reduction epoch.
    //# The sender then
    //# SHOULD invoke a congestion control response equivalent to a fast
    //# recovery.
    pub(crate) fn on_tlp_repair(&mut self, ack: Seq, flight: u32, highest_sent: Seq) -> bool {
        self.commit_probe_response();
        if self.in_recovery() || self.recover.is_some_and(|e| !ack.after(e)) || self.tlp_reduction_end.is_some_and(|e| !ack.after(e)) {
            return false;
        }
        if self.ecn_end.is_some_and(|end| ack.after(end)) {
            self.ecn_end = None;
            self.abe_ecn_pending = None;
        }
        if self.ecn_end.is_none() {
            self.reduce_threshold(flight);
        } else if self.abe_ecn_pending.is_some() {
            self.override_abe_to_loss(flight);
        }
        self.end_ecn_prr();
        self.tlp_reduction_end = Some(highest_sent);
        self.cwnd = self.cwnd.min(self.ssthresh);
        self.acknowledged = 0;
        self.reset_duplicate_acks();
        true
    }

    //= https://www.rfc-editor.org/rfc/rfc8985#section-9.3
    //= reason=Recovery/ECN/TLP epochs prevent repeated original-flight reductions; retransmission losses use a separate additional response.
    //# If multiple original transmissions or retransmissions were lost in a
    //# window, the congestion control specified in [RFC5681] only reacts
    //# once per window.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-4.3
    //= reason=Enhanced SACK recovery target halves eligible flight with two-MSS floor; sack_entry_partial_and_full_ack asserts 8000 -> 4000 and minimum case. Negotiated SACK/non-RACK and RACK lost-retransmission responses separately tested; ECN shared epoch is distinct policy.
    //# That is, when the first loss in a window of data is detected, ssthresh MUST be set to no
    //# more than the value given by equation (4).
    //= https://www.rfc-editor.org/rfc/rfc9438#section-4.6
    //= reason=Loss entry invokes shared beta threshold immediately; Reno/NewReno fast recovery and optional PRR retain their existing inflation/credit rules.
    //# In the case of packet loss, the
    //# sender MUST reduce _cwnd_ and _ssthresh_ immediately upon entering
    //# loss recovery, similar to [RFC5681] (and [RFC6675]).

    //= https://www.rfc-editor.org/rfc/rfc2018#section-5.1
    //= reason=Congestion::on_sack_recovery_with_probe invokes shared reduce_threshold to cut ssthresh and cwnd immediately upon SACK recovery entry.
    //# Other aspects of congestion control, such as reducing
    //# the congestion window in response to congestion, must similarly be
    //# preserved.
    #[cfg(test)]
    pub(crate) fn on_sack_recovery(&mut self, ack: Seq, flight: u32, highest_sent: Seq) -> bool {
        self.on_sack_recovery_with_probe(ack, flight, highest_sent, None)
    }

    pub(crate) fn can_enter_sack_recovery(&self, ack: Seq) -> bool {
        !self.in_recovery() && self.recover.is_none_or(|end| ack.at_or_after(end))
    }

    pub(crate) fn on_sack_recovery_with_probe(&mut self, ack: Seq, flight: u32, highest_sent: Seq, probe: Option<Seq>) -> bool {
        if self.in_recovery() || self.recover.is_some_and(|end| !ack.at_or_after(end)) { return false; }
        self.end_ecn_prr();
        if self.ecn_end.is_some_and(|end| ack.after(end)) {
            self.ecn_end = None;
            self.abe_ecn_pending = None;
        }
        if self.ecn_end.is_none() && self.tlp_reduction_end.is_none_or(|end| ack.after(end)) {
            if let Some(start) = probe { self.begin_probe_response(start, flight); } else { self.reduce_threshold(flight); }
        } else if self.ecn_end.is_some() && self.abe_ecn_pending.is_some() {
            if let Some(start) = probe {
                self.begin_abe_probe_response(start, flight);
            } else {
                self.override_abe_to_loss(flight);
            }
        }
        (self.recover, self.sack_recovery, self.fast_recovery, self.acknowledged) = (Some(highest_sent), true, false, 0);
        self.prr_window(self.recovery_target());
        self.reset_duplicate_acks();
        true
    }

    pub(crate) fn in_fast_recovery(&self) -> bool { self.fast_recovery }
    pub(crate) fn in_ecn_response(&self, snd_una: Seq) -> bool { self.ecn_end.is_some_and(|end| !snd_una.after(end)) }
    pub(crate) fn in_recovery(&self) -> bool { self.sack_recovery || self.fast_recovery }

    //= https://www.rfc-editor.org/rfc/rfc8985#section-9.3
    //= reason=Additional loss response reduces threshold from bounded current cwnd/threshold rather than unchanged cumulative flight.
    //# In the absence of PRR [RFC6937], when RACK-TLP detects a lost
    //# retransmission, the congestion control MUST trigger an additional
    //# congestion response per the aforementioned principle in [RFC5681].
    pub(crate) fn retransmission_lost(&mut self, flight: u32) {
        self.commit_probe_response();
        self.reduce_threshold(flight.min(self.cwnd).min(self.ssthresh));
        self.cwnd = self.cwnd.min(self.ssthresh);
        (self.ecn_end, self.tlp_reduction_end, self.abe_ecn_pending) = (None, None, None);
    }

    pub(crate) fn cancel_prr_recovery(&mut self) { self.fast_recovery = false; self.cancel_sack_recovery(); }
    pub(crate) fn cancel_sack_recovery(&mut self) { self.sack_recovery = false; self.acknowledged = 0; }

    //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
    //= reason=Negotiated non-SACK Reno/NewReno: ecn_duplicate_and_advancing_ack_growth_boundaries asserts entry/later duplicate-ECE suppression and advancing/non-ECE contrasts; ecn_duplicate_entry_below_threshold_and_covering_ack_exit traces successive reductions to cwnd<ssthresh, capped ECE entry and covering-ECE exit, normal non-ECE exit and preserved wire retransmission. No general inherited recovery-compliance claim.
    //# The sending
    //# TCP SHOULD NOT increase the congestion window in response to the
    //# receipt of an ECN-Echo ACK packet.

    //= https://www.rfc-editor.org/rfc/rfc6582#section-6
    //= reason=Initial guard clears on first validated progress beyond ISS+1; loss guard clears on first bounded cumulative advancement beyond recorded end. Ten bounded sub-half-space controller advancements span more than a full sequence cycle without stale initial state; existing timeout_marker_boundaries_and_wrap and integrated epoch tests assert loss-guard equality and wrapping entry.
    //# When updating the Cumulative Acknowledgment field outside of fast recovery, the state variable
    //# recover may also need to be updated in order to continue to permit possible entry into fast
    //# recovery (Section 3.2, step 2). This issue arises when an update of the Cumulative
    //# Acknowledgment field results in a sequence wraparound that affects the ordering between the
    //# Cumulative Acknowledgment field and the state variable recover.
    pub(crate) fn observe_ack(&mut self, ack: Seq) {
        if self.initial_recover.is_some_and(|end| ack.after(end)) { self.initial_recover = None; }
    }

    pub(crate) fn observe_ack_advance(&mut self, previous: Seq, ack: Seq) {
        if ack.after(previous) { self.ack_history = Some((previous, ack)); self.observe_ack(ack); }
    }

    pub(crate) fn observe_fast_ack_advance(
        &mut self,
        ack: Seq,
        tx_acked_delta: u64,
        step: u32,
    ) {
        if tx_acked_delta == 0 {
            return;
        }
        let crossed = tx_acked_delta >= (1u64 << 30);
        if step != 0 {
            self.ack_history = Some((Seq(ack.0.wrapping_sub(step)), ack));
        }
        if self
            .initial_recover
            .is_some_and(|end| crossed || ack.after(end))
        {
            self.initial_recover = None;
        }
        if self.recover.is_some_and(|end| crossed || ack.after(end)) {
            self.recover = None;
        }
        if self
            .tlp_reduction_end
            .is_some_and(|end| crossed || ack.after(end))
        {
            self.tlp_reduction_end = None;
        }
        if self.ecn_end.is_some_and(|end| crossed || ack.after(end)) {
            self.ecn_end = None;
            self.abe_ecn_pending = None;
        }
        if self
            .limited_end
            .is_some_and(|end| crossed || ack.at_or_after(end))
        {
            self.limited_end = None;
        }
        if self
            .retransmitted_end
            .is_some_and(|end| crossed || ack.at_or_after(end))
        {
            self.retransmitted_end = None;
        }
        if let Some(cubic) = &mut self.cubic {
            cubic.retire_limited_fast(ack, crossed);
        }
        if let Some(hystart) = &mut self.hystart {
            hystart.retire_unpaced_fast(ack, crossed);
        }
    }

    #[cfg(test)] pub(crate) fn ack_history(&self) -> Option<(Seq, Seq)> { self.ack_history }
    pub(crate) fn disarm_initial_ack_heuristic(&mut self) { self.initial_ack_heuristic = false; }

    fn initial_ack_heuristic_allows(&self, ack: Seq) -> bool {
        self.initial_ack_heuristic && self.cwnd() > self.mss
            && self.ack_history.is_some_and(|(p, h)| ack == h && h.distance_from(p) <= self.mss.saturating_mul(4))
    }

    #[cfg(test)]
    pub(crate) fn on_duplicate_ack(&mut self, ack: Seq, flight: u32, highest_sent: Seq, ece: bool) -> bool {
        self.on_duplicate_ack_with_probe(ack, flight, highest_sent, ece, None)
    }

    pub(crate) fn will_enter_fast_recovery(&self, ack: Seq) -> bool {
        if self.sack_recovery || self.fast_recovery || self.duplicate_acks != 2 || self.recover.is_some() {
            return false;
        }
        !(self.algorithm == RecoveryAlgorithm::NewReno
            && self.initial_recover.is_some_and(|end| !ack.after(end))
            && !self.initial_ack_heuristic_allows(ack))
    }

    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= reason=No-SACK NewReno RFC5681 section3.2 layer: duplicate_ack_eligibility_and_intervening_advancement_reset, limited_transmit_is_one_packet_per_duplicate_and_excluded_from_threshold, fourth_duplicate_grants_fresh_mss_only_with_both_windows, fast_recovery_post_reset_dupacks_never_rearm_limited_transmit_or_overshoot_cwnd, and wire partial/exit traces assert eligibility, exclusions, inflation and bounded output.
    //# The procedures specified in Section 3.2 of [RFC5681] are followed,
    //# with the modifications listed below.

    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= reason=Unknown-history initial and retained loss-epoch third-duplicate suppression leaves threshold unchanged; the optional section4.1 exception requires validated history at the initial boundary only. Active-recovery RTO and ECN shared epochs remain guarded.
    //# When the third duplicate ACK is received, the TCP sender first checks
    //# the value of recover to see if the Cumulative Acknowledgment field
    //# covers more than recover.  If so, the value of recover is incremented
    //# to the value of the highest sequence number transmitted by the TCP so
    //# far.  The TCP then enters fast retransmit (step 2 of Section 3.2 of
    //# [RFC5681]).  If not, the TCP does not enter fast retransmit and does
    //# not reset ssthresh.

    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= reason=Basic NewReno uses exclusive boundaries requiring strictly greater cumulative ACK. The optional section4.1 heuristic applies only to the initial boundary with validated ACK history; retained loss boundaries remain strict, including after RTO and wrap.
    //# Because the acknowledgment field contains the sequence number that
    //# the sender next expects to receive, the acknowledgment "ack_number"
    //# covers more than recover when ack_number - 1 > recover; i.e., at
    //# least one byte more of data is acknowledged beyond the highest byte
    //# that was outstanding when fast retransmit was last entered.

    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= reason=Enforces the RFC 5681 threshold of exactly 3 duplicate ACKs (self.duplicate_acks != 3) before entering NewReno fast retransmit; newreno_partial_and_full_ack and fast_retransmit_uses_three_duplicate_acks_and_fin_shutdown_is_idempotent verify 1st/2nd duplicates do not enter and the 3rd enters.
    //# This document also does not
    //# address issues of adjusting the duplicate acknowledgment threshold,
    //# but assumes the threshold specified in the IETF standards; the
    //# current standard is [RFC5681], which specifies a threshold of three
    //# duplicate acknowledgments.

    //= https://www.rfc-editor.org/rfc/rfc6582#section-6
    //= reason=Basic NewReno uses exclusive boundaries requiring strictly greater cumulative ACK. The optional section4.1 heuristic applies only to the initial boundary with validated ACK history; retained loss boundaries remain strict, including after RTO and wrap.
    //# Entry into fast recovery is only possible when the Cumulative
    //# Acknowledgment field covers more than the state variable recover.

    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
    //= reason=Non-SACK Reno/NewReno fast retransmit detects and repairs loss on the third eligible duplicate ACK without RTO backoff; fast_retransmit_uses_three_duplicate_acks_and_fin_shutdown_is_idempotent asserts SND.UNA retransmission.
    //# The TCP sender SHOULD use the "fast retransmit" algorithm to detect
    //# and repair loss, based on incoming duplicate ACKs.

    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
    //= reason=Non-ECE non-SACK Reno/NewReno fast entry sets cwnd = ssthresh + 3*SMSS and triggers SND.UNA retransmission; newreno_partial_and_full_ack asserts cwnd = 4000 + 3000 = 7000 and fast_retransmit_uses_three_duplicate_acks_and_fin_shutdown_is_idempotent asserts wire repair.
    //# The lost segment starting at SND.UNA MUST be retransmitted and
    //# cwnd set to ssthresh plus 3*SMSS.

    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
    //= reason=While fast_recovery is active, each additional non-ECE duplicate ACK increments cwnd by 1*SMSS; newreno_partial_and_full_ack and fourth_duplicate_grants_fresh_mss_only_with_both_windows assert +SMSS inflation.
    //# For each additional duplicate ACK received (after the third),
    //# cwnd MUST be incremented by SMSS.
    pub(crate) fn on_duplicate_ack_with_probe(&mut self, ack: Seq, flight: u32, highest_sent: Seq, ece: bool, probe: Option<Seq>) -> bool {
        self.observe_ack(ack);
        if self.sack_recovery { return false; }
        if self.fast_recovery {
            if !ece { self.prr_window(self.cwnd().saturating_add(self.mss).min(MAX_WINDOW)); }
            return false;
        }
        self.duplicate_acks = self.duplicate_acks.saturating_add(1);
        if self.duplicate_acks != 3 || self.recover.is_some()
            || (self.algorithm == RecoveryAlgorithm::NewReno && self.initial_recover.is_some() && !self.initial_ack_heuristic_allows(ack))
        {
            return false;
        }
        self.end_ecn_prr();
        if self.ecn_end.is_some_and(|end| ack.after(end)) {
            self.ecn_end = None;
            self.abe_ecn_pending = None;
        }
        if self.ecn_end.is_none() && self.tlp_reduction_end.is_none() {
            //= https://www.rfc-editor.org/rfc/rfc9438#section-4.6
            //= reason=CUBIC grows cwnd only for octets in flight when a send last filled the window, also when the flight is below cwnd at their ACK. Even in slow start the rate-limited part of a mixed ACK adds nothing, as cubic_startup_mixed_ack_credits_only_the_full_window verifies. cubic_no_sack_cwnd_basis_keeps_app_and_receiver_growth_guards checks both application and receiver limits before this reduction. Normal/deferred PMTU paths share this basis and MSS-scaled commit invariants.
            //# Implementations
            //# that use _cwnd_ MUST use other measures to prevent _cwnd_ from
            //# growing when the volume of bytes in flight is smaller than
            //# _cwnd_.
            let basis = if self.cubic.is_some() { self.cwnd } else { flight };
            if let Some(start) = probe.filter(|_| !ece) { self.begin_probe_response(start, basis); }
            else { self.reduce_threshold(basis); }
        } else if self.ecn_end.is_some() && self.abe_ecn_pending.is_some() {
            let eligible_flight = if self.cubic.is_some() { u32::MAX } else { flight };
            if let Some(start) = probe {
                self.begin_abe_probe_response(start, eligible_flight);
            } else {
                self.override_abe_to_loss(eligible_flight);
            }
        }
        let inflated = self.recovery_target().saturating_add(self.mss.saturating_mul(3)).min(MAX_WINDOW);
        self.prr_window(if ece { self.cwnd().min(inflated) } else { inflated });
        (self.initial_ack_heuristic, self.recover, self.fast_recovery, self.acknowledged) = (false, Some(highest_sent), true, 0);
        true
    }
    //= https://www.rfc-editor.org/rfc/rfc3168#section-5
    //= reason=TCP sender reduction only: helper asserts cwnd/threshold reduction, mixed loss/ECN epoch and no duplicate response; connection asserts repeated ECE and no ECN-driven retransmission. Generic non-TCP transports are not provided.
    //# Upon the receipt by an ECN-Capable transport of a single CE packet,
    //# the congestion control algorithms followed at the end-systems MUST be
    //# essentially the same as the congestion control response to a *single*
    //# dropped packet.
    //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
    //= reason=Negotiated non-SACK Reno/NewReno: ecn_duplicate_and_advancing_ack_growth_boundaries asserts entry/later duplicate-ECE suppression and advancing/non-ECE contrasts; ecn_duplicate_entry_below_threshold_and_covering_ack_exit traces successive reductions to cwnd<ssthresh, capped ECE entry and covering-ECE exit, normal non-ECE exit and preserved wire retransmission. No general inherited recovery-compliance claim.
    //# The sending
    //# TCP SHOULD NOT increase the congestion window in response to the
    //# receipt of an ECN-Echo ACK packet.
    //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
    //= reason=Reno/NewReno helper epoch/threshold assertions plus connection emitted-retransmission-versus-pending-loss RTO assertions. No router congestion-detection claim.
    //# TCP should not react to congestion indications more than once every window of data (or more loosely, more than once every round-trip time). That is, the TCP sender's congestion window should be reduced only once in response to a series of dropped and/or CE packets from a single window of data. In addition, the TCP source should not decrease the slow-start threshold, ssthresh, if it has been decreased within the last round trip time. However, if any retransmitted packets are dropped, then this is interpreted by the source TCP as a new instance of congestion.
    //= https://www.rfc-editor.org/rfc/rfc3168#section-5
    //= reason=Original-flight reduction epoch assertions combine ECN and actual loss; retransmission loss remains a new event, as refined in section 6.1.2.
    //# An additional goal is that the end-systems should react to congestion at most once per window of data (i.e., at most once per round-trip time), to avoid reacting multiple times to multiple indications of congestion within a round-trip time.
    //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
    //= reason=Congestion helper asserts cwnd/threshold values after eligible ECN and mixed-loss epochs; one-MSS timer rate reduction is separately audited.
    //# That is, the TCP source halves the congestion window "cwnd" and reduces the slow start threshold "ssthresh".
    //= https://www.rfc-editor.org/rfc/rfc9438#section-4.6
    //= reason=Distinct eligible ECE events reduce cwnd down to one SMSS independently of two-SMSS ssthresh; shared epoch suppresses repeat flight reductions.
    //# Note that CUBIC MUST continue to reduce _cwnd_ in response to
    //# congestion events detected by ECN-Echo ACKs until it reaches a value
    //# of 1 SMSS.
    //= https://www.rfc-editor.org/rfc/rfc8511#section-3
    //# As permitted by RFC 8311, this document specifies a sender-side change to TCP where receipt of a packet with the ECN-Echo flag SHOULD trigger the TCP source to set the slow start threshold (ssthresh) to 0.8 times the FlightSize, with a lower bound of 2 * SMSS applied to the result (where SMSS stands for Sender Maximum Segment Size)). As in [RFC5681], the TCP sender also reduces the cwnd value to no more than the new ssthresh value.

    //= https://www.rfc-editor.org/rfc/rfc9438#section-4.10
    //= reason=When pure ECN drops cwnd strictly below the 2*SMSS ssthresh floor outside loss recovery, clear congestion_avoidance so subsequent clean ACKs employ standard slow start up to ssthresh.
    //# When _cwnd_ is no more than _ssthresh_, CUBIC MUST employ a slow
    //# start algorithm.

    //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
    //# The indication of congestion should be treated just as a congestion loss in non-ECN-Capable TCP.

    //= https://www.rfc-editor.org/rfc/rfc9768#section-4
    //# * The whole of Section 6.1.3 (The TCP Receiver) of [RFC3168] is updated by Section 3.2 of the present specification, with the exception of the last paragraph (about congestion response to drop and ECN in the same round trip), which still stands.
    pub(crate) fn on_ecn(&mut self, ack: Seq, flight: u32, highest_sent: Seq) -> bool {
        if self.probe_response.is_some_and(|r| !r.abe_override) {
            self.commit_probe_response();
        }
        if self.tlp_reduction_end.is_some_and(|e| !ack.after(e)) || self.ecn_end.is_some_and(|e| !ack.after(e)) || self.recover.is_some_and(|e| !ack.after(e)) {
            return false;
        }
        self.commit_probe_response();
        if self.cubic.is_some() && self.in_recovery() { self.cwnd = self.recovery_target(); }
        let pre_cwnd = self.cwnd;
        let pre_w_max = self.cubic.as_ref().map_or(0, Cubic::w_max);
        let basis = if self.cubic.is_some() { self.cwnd } else { flight };
        self.reduce_threshold_with_ecn(basis, true);
        let reduced = if self.abe {
            // RFC 8511 ABE: beta_ecn = 0.85 for CUBIC, 0.8 for Reno.
            if self.cubic.is_some() { (u64::from(basis) * 17 / 20) as u32 } else { (u64::from(self.cwnd) * 4 / 5) as u32 }
        } else if self.cubic.is_some() {
            (u64::from(basis) * 7 / 10) as u32
        } else {
            self.cwnd / 2
        };
        (self.cwnd, self.acknowledged, self.ecn_end) = (reduced.max(self.mss).min(self.ssthresh), 0, Some(highest_sent));
        if !self.in_recovery() && self.cwnd < self.ssthresh {
            self.congestion_avoidance = false;
        }
        self.abe_ecn_pending = self.abe.then_some(AbePending { pre_cwnd, pre_basis: basis, pre_w_max });
        true
    }

    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= reason=Default CongestionAlgorithm::Reno only; optional CUBIC follows RFC9438 sections 4.6/4.8. Threshold helper uses actual eligible flight /2 with two-MSS minimum; timeout vectors assert 10000->5000 and SACK boundary vectors assert floor. Limited Transmit exclusion is caller-owned and separately evidenced.
    //# ssthresh = max (FlightSize / 2, 2*SMSS) (4)
    //= https://www.rfc-editor.org/rfc/rfc9406#section-4.2
    //= reason=Loss/ECE permanently end initial HyStart. Selected CUBIC composes RFC9438 beta reduction and existing recovery/PRR, not an upward overwrite with the pre-event startup cwnd; RTO uses standard SS.
    //# If loss or Explicit Congestion Notification (ECN) marking is observed
    //# at any time during standard slow start or CSS, enter congestion
    //# avoidance by setting the ssthresh to the current cwnd.
    //#
    //# ssthresh = cwnd
    //= https://www.rfc-editor.org/rfc/rfc9438#section-3.1
    //= reason=Selected CUBIC saves pre-event logical cwnd; beta=0.7 uses guarded cwnd for initial no-SACK recovery and ECN, eligible flight for SACK/RACK and bounded additional loss. Two-SMSS threshold/loss floor and independent one-SMSS ECE floor remain. Recovery/PRR owns temporary admission; QUIC is not implemented.
    //# After a window reduction in response to a congestion event detected
    //# by duplicate acknowledgments (ACKs), Explicit Congestion
    //# Notification-Echo (ECN-Echo (ECE)) ACKs [RFC3168], RACK-TLP for TCP
    //# [RFC8985], or QUIC loss detection [RFC9002], CUBIC remembers the
    //# congestion window size at which it received the congestion event and
    //# performs a multiplicative decrease of the congestion window.
    //= https://www.rfc-editor.org/rfc/rfc9438#section-4.6
    //= reason=Selected CUBIC saves pre-event logical cwnd; beta=0.7 uses guarded cwnd for initial no-SACK recovery and ECN, eligible flight for SACK/RACK and bounded additional loss. Two-SMSS threshold/loss floor and independent one-SMSS ECE floor remain. Recovery/PRR owns temporary admission; QUIC is not implemented.
    //# ssthresh =  flight_size * β      new  ssthresh
    //# cubic
    //# cwnd      = cwnd                 save  cwnd
    //# prior
    //# ⎧max(ssthresh, 2)    reduction on loss, cwnd >= 2 SMSS
    //# cwnd =      ⎨max(ssthresh, 1)    reduction on ECE, cwnd >= 1 SMSS
    //# ⎩
    //# ssthresh =  max(ssthresh, 2)     ssthresh >= 2 SMSS
    //#
    //# Figure 5
    //= https://www.rfc-editor.org/rfc/rfc9438#section-4.6
    //= reason=Selected CUBIC saves pre-event logical cwnd; beta=0.7 uses guarded cwnd for initial no-SACK recovery and ECN, eligible flight for SACK/RACK and bounded additional loss. Two-SMSS threshold/loss floor and independent one-SMSS ECE floor remain. Recovery/PRR owns temporary admission; QUIC is not implemented.
    //# The parameter β__cubic_ SHOULD be set to 0.7, which is different from
    //# the multiplicative decrease factor used in [RFC5681] (and [RFC6675])
    //# during fast recovery.

    //= https://www.rfc-editor.org/rfc/rfc9438#section-4.6
    //= reason=Congestion::reduce_threshold / reduce_threshold_with_ecn immediately updates Cubic W_max/cwnd_prior and lowers ssthresh and cwnd upon dupACK, SACK/RACK loss, TLP repair, and ECN congestion events.
    //# When a congestion event is detected by the mechanisms described in
    //# Section 3.1, CUBIC updates _W_max_ and reduces _cwnd_ and _ssthresh_
    //# immediately, as described below.
    fn reduce_threshold(&mut self, flight: u32) {
        self.reduce_threshold_with_ecn(flight, false);
    }

    fn reduce_threshold_with_ecn(&mut self, flight: u32, is_ecn: bool) {
        self.hystart = None;
        self.max_flight_size = 0;
        self.limited_end = None;
        self.ack_growth_bytes = 0;
        let abe_ecn = is_ecn && self.abe;
        if !abe_ecn {
            self.abe_ecn_pending = None;
        }
        if let Some(cubic) = &mut self.cubic {
            self.congestion_avoidance = true;
            cubic.congestion_with_abe(self.cwnd, abe_ecn);
        }
        //= https://www.rfc-editor.org/rfc/rfc9438#section-4.1.2
        //= reason=Threshold is in bytes with two-SMSS floor; selector changes beta, not the segment unit.
        //# *  _ssthresh_: Current slow start threshold in segments.
        self.ssthresh = self.loss_target(flight, is_ecn);
    }

    /// RFC 8511 §3: if packet loss occurs within the same recovery window after
    /// an ABE ECN reduction, override the gentler `beta_ecn` cut with `beta_loss`.
    //= https://www.rfc-editor.org/rfc/rfc8511#section-3.1
    //# ABE does not change the value of beta_{loss} used by current TCP implementations.
    fn override_abe_to_loss(&mut self, eligible_flight: u32) {
        if let Some(pending) = self.abe_ecn_pending.take() {
            self.hystart = None;
            self.max_flight_size = 0;
            self.limited_end = None;
            self.ack_growth_bytes = 0;
            let basis = pending.pre_basis.min(eligible_flight);
            if let Some(cubic) = &mut self.cubic {
                cubic.set_w_max(pending.pre_w_max);
                self.congestion_avoidance = true;
                cubic.congestion_with_abe(pending.pre_cwnd, false);
            }
            self.ssthresh = self.ssthresh.min(self.loss_target(basis, false));
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc8511#section-3.1
    //# The results of these tests indicate that CUBIC connections benefit from beta_{ecn} of 0.85 (cf. beta_{loss} = 0.7), and NewReno connections see improvements with beta_{ecn} in the range 0.7 to 0.85 (cf. beta_{loss} = 0.5).
    fn loss_target(&self, flight: u32, is_ecn: bool) -> u32 {
        let reduced = if is_ecn && self.abe {
            if self.cubic.is_some() { (u64::from(flight) * 17 / 20) as u32 } else { (u64::from(flight) * 4 / 5) as u32 }
        } else if self.cubic.is_some() {
            (u64::from(flight) * 7 / 10) as u32
        } else {
            flight / 2
        };
        reduced.max(self.mss.saturating_mul(2)).min(MAX_WINDOW)
    }

    // Called only after successful recovery/timeout retransmission output (not
    // when scheduled, and not for Open/CWR TLP probes: matching Linux
    // `tcp_enter_loss` at `tcp_input.c:2201-2206`).
    pub(crate) fn on_retransmit(&mut self, end: Seq) {
        if self.retransmitted_end.is_none_or(|old| end.after(old)) { self.retransmitted_end = Some(end); }
    }

    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.1
    //= reason=No-SACK NewReno wire entry, partial-ACK continuation, full-ACK exit and active-recovery RTO exit are asserted by newreno_partial_ack_wire_timer_and_exit_boundaries. timeout_marker_boundaries_and_wrap asserts timeout marker replacement; initial guard and strict admission are asserted by newreno_initial_boundary_and_loss_epoch_are_distinct.
    //# The NewReno modification applies to the fast recovery procedure that begins when three
    //# duplicate ACKs are received and ends when either a retransmission timeout occurs or an
    //# ACK arrives that acknowledges all of the data up to and including the data that was
    //# outstanding when the fast recovery procedure began.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= reason=on_timeout stores exclusive highest_sent and clears recovery; timeout_marker_boundaries_and_wrap directly asserts active flag clear and marker replacement. newreno_partial_ack_wire_timer_and_exit_boundaries asserts active wire RTO at exact expiry.
    //# After a retransmit timeout, record the highest sequence number transmitted in the
    //# variable recover, and exit the fast recovery procedure if applicable.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-4
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Stores exclusive highest_sent, exits both recovery flags, sets cwnd=MSS, resets duplicate count.
    //# After each retransmit timeout, the highest sequence number transmitted so far is
    //# recorded in the variable recover.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-4
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Stores exclusive highest_sent, exits both recovery flags, sets cwnd=MSS, resets duplicate count.
    //# For a TCP sender that implements the algorithm specified in Section 3.2 of this
    //# document, the sender does not infer a packet drop from duplicate acknowledgments in
    //# this scenario. As always, the retransmit timer is the backup mechanism for inferring
    //# packet loss in this case.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-6
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Stores exclusive highest_sent, exits both recovery flags, sets cwnd=MSS, resets duplicate count.
    //# When three or more duplicate acknowledgments are received, the Cumulative
    //# Acknowledgment field doesn't cover more than recover, and a new fast recovery is not
    //# invoked, the sender should follow the guidance in Section 4.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= reason=on_timeout halves supplied FlightSize with two-MSS floor on first timeout; repeated same-segment timeout keeps threshold. Helper asserts 10000 flight -> 5000 threshold, repeat at flight=2000 -> unchanged 5000; minimum floor separately asserted by sack_timeout_boundary_and_cancel_preserve_epoch. ECN sharing is a separate RFC3168 policy.
    //# When a TCP sender detects segment loss using the retransmission timer and the given
    //# segment has not yet been resent by way of the retransmission timer, the value of
    //# ssthresh MUST be set to no more than the value given in equation (4):
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= reason=Both Reno/NewReno and default/IW10 retain a one-effective-MSS loss window. Helper verifies cwnd reset and ACK-driven transition; IW10 wire test asserts exactly one retransmission and no second output.
    //# Furthermore, upon a timeout (as specified in [RFC2988]) cwnd MUST be set to no more than
    //# the loss window, LW, which equals 1 full-sized segment (regardless of the value of IW).
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= reason=Repeated RTO for the same outstanding head retains ssthresh; timeout_marker_boundaries_and_wrap asserts threshold remains5000 after smaller-flight second timeout and resets for a new acknowledged flight. Caller timer/encode atomicity is separate.
    //# On the other hand, when a TCP sender detects segment loss using the retransmission timer
    //# and the given segment has already been retransmitted by way of the retransmission timer
    //# at least once, the value of ssthresh is held constant.
    //= https://www.rfc-editor.org/rfc/rfc6928#section-2
    //= reason=IW10 loss window remains one effective MSS; helper and wire trace assert timeout reduction, one retransmit and denied next output.
    //# These changes do NOT change the loss window, which must remain 1 segment of MSS bytes
    //# (to permit the lowest possible window size in the case of severe congestion).
    //= https://www.rfc-editor.org/rfc/rfc3168#section-5.2
    //= reason=Endpoint corrupts the checksum of actual ECT data and submits it with CE; receiver drops without feedback or bytes. Sender timeout reduces cwnd and retransmits that same sequence/payload Not-ECT without CWR.
    //# Similarly, if a CE packet is dropped later in the network due to corruption (bit errors), the end nodes should still invoke congestion control, just as TCP would today in response to a dropped data packet.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-4.3
    //= reason=Ordinary Reno/NewReno wire retransmissions, successive flights and wrap assert both window/threshold reductions; lost-fast-retransmission RTO uses bounded prior threshold rather than unchanged flight. Repeat RTO retains threshold. RACK lost-retransmission response is separately asserted in rack_replacement_loss_renews_response_without_cumulative_progress.
    //# Loss in two successive windows of data, or the loss of a retransmission, should be taken as two
    //# indications of congestion and, therefore, cwnd (and ssthresh) MUST be lowered twice in this
    //# case.
    //= https://www.rfc-editor.org/rfc/rfc9406#section-4.3
    //= reason=Initial HyStart is removed on congestion/RTO and never re-enabled; subsequent RTO startup is standard SS.
    //# An implementation SHOULD use HyStart++ only for the initial slow
    //# start (when the ssthresh is at its initial value of arbitrarily high
    //# per [RFC5681]) and fall back to using standard slow start for the
    //# remainder of the connection lifetime.
    //= https://www.rfc-editor.org/rfc/rfc9438#section-4.8
    //= reason=First timeout selects beta threshold and one-MSS loss window; repeated head timeout retains threshold; clears CUBIC origin for next CA epoch.
    //# In the case of a timeout, CUBIC follows Reno to reduce _cwnd_
    //# [RFC5681] but sets _ssthresh_ using β__cubic_ (same as in
    //# Section 4.6) in a way that is different from Reno TCP [RFC5681].
    //= https://www.rfc-editor.org/rfc/rfc8961#section-4
    //# (3)  Loss detected by the RTO mechanism MUST be taken as an
    //# indication of network congestion and the sending rate adapted
    //# using a standard mechanism (e.g., TCP collapses the congestion
    //# window to one packet [RFC5681]).

    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= reason=Congestion::new starts transfers in slow start and Congestion::on_timeout resets cwnd = SMSS and congestion_avoidance = false to resume slow start after RTO; initial_slow_start_and_byte_counting verifies both startup and post-RTO slow start.
    //# The slow start algorithm is
    //# used for this purpose at the beginning of a transfer, or after
    //# repairing loss detected by the retransmission timer.

    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= reason=Congestion::on_timeout sets cwnd = SMSS and clears congestion_avoidance so on_delivery_ack grows cwnd via slow start up to ssthresh and transitions to congestion avoidance; congestion_avoidance_rtt_flights_resist_delayed_and_divided_acks verifies the exact wire transition.
    //# Therefore, after
    //# retransmitting the dropped segment the TCP sender uses the slow start
    //# algorithm to increase the window from 1 full-sized segment to the new
    //# value of ssthresh, at which point congestion avoidance again takes
    //# over.
    pub(crate) fn on_timeout(&mut self, flight: u32, highest_sent: Seq) {
        self.disarm_initial_ack_heuristic();
        self.end_ecn_prr();
        self.commit_probe_response();
        self.hystart = None;
        if !self.timeout_retransmitted {
            if (self.ecn_end.is_none() && self.tlp_reduction_end.is_none()) || self.retransmitted_end.is_some() {
                let basis = if self.retransmitted_end.is_some() { flight.min(self.cwnd).min(self.ssthresh) } else { flight };
                self.reduce_threshold(basis);
            } else if self.ecn_end.is_some() && self.abe_ecn_pending.is_some() {
                self.override_abe_to_loss(flight);
            }
        }
        self.max_flight_size = 0;
        self.limited_end = None;
        self.ack_growth_bytes = 0;
        if let Some(cubic) = &mut self.cubic { cubic.timeout(); }
        (self.ecn_end, self.tlp_reduction_end, self.abe_ecn_pending, self.timeout_retransmitted, self.recover) = (None, None, None, true, Some(highest_sent));
        (self.fast_recovery, self.sack_recovery, self.cwnd, self.congestion_avoidance, self.acknowledged) = (false, false, self.mss, false, 0);
        self.reset_duplicate_acks();
    }

    //= https://www.rfc-editor.org/rfc/rfc9438#section-4.10
    //= reason=When SYN-CE or loss-window clamping lowers cwnd strictly below ssthresh outside recovery/PRR/probe, clear congestion_avoidance so subsequent clean ACKs run standard slow start up to ssthresh.
    //# When _cwnd_ is no more than _ssthresh_, CUBIC MUST employ a slow
    //# start algorithm.
    pub(crate) fn limit_loss_window(&mut self, window: u32) {
        self.cwnd = self.cwnd.min(window.max(1));
        if !self.in_recovery()
            && self.ecn_prr.is_none()
            && self.probe_response.is_none()
            && self.cwnd < self.ssthresh
        {
            self.congestion_avoidance = false;
        }
    }
    pub(crate) fn reset_duplicate_acks(&mut self) { self.duplicate_acks = 0; }

    //= https://www.rfc-editor.org/rfc/rfc6928#section-2
    //= reason=Selected IW10 restart choice uses min(current cwnd, IW10); helper covers grown and reduced cwnd and changing MSS, and wire idle trace asserts burst limited to ten MSS. iw10_transmit_idle_restart_and_data_rto covers the last-data idle trigger despite received requests and emitted pure ACKs; this evidence is the optional window value only.
    //# Optionally, a TCP MAY set the restart window to the minimum of the value used for the
    //# initial window and the current value of cwnd (in other words, using a larger value for
    //# the restart window should never increase the size of cwnd).
    pub(crate) fn limit_restart(&mut self, window: u32) { self.cwnd = self.cwnd.min(window); }

    //= https://www.rfc-editor.org/rfc/rfc9438#section-4.10
    //= reason=Final selected idle window, including a stricter restart fallback, re-enters startup only after an actual decrease to or below ssthresh. Active loss/ECN PRR, isolated probe response and unchanged CSS-exit equality preserve their phase.
    //# When _cwnd_ is no more than _ssthresh_, CUBIC MUST employ a slow
    //# start algorithm.

    //= https://www.rfc-editor.org/rfc/rfc9406#section-4.3
    //= reason=Idle resumption after completed initial startup uses standard slow start. No HyStart state is recreated; timeout fallback and active initial CSS retain their independent lifetime rules.
    //# An implementation SHOULD use HyStart++ only for the initial slow
    //# start (when the ssthresh is at its initial value of arbitrarily high
    //# per [RFC5681]) and fall back to using standard slow start for the
    //# remainder of the connection lifetime.

    //= https://www.rfc-editor.org/rfc/rfc5681#section-4.1
    //= reason=restart_after_idle reduces cwnd to min(cwnd, IW, window) and clears congestion_avoidance when cwnd drops to <= ssthresh so slow start restarts the ACK clock; idle_final_window_selects_ss_below_and_at_threshold_only_after_actual_drop verifies both Reno and CUBIC.
    //# [Jac88] recommends that a TCP use slow start to restart transmission
    //# after a relatively long idle period.

    //= https://www.rfc-editor.org/rfc/rfc5681#section-4.1
    //= reason=restart_after_idle computes min(cwnd, IW, window) and never increases a cwnd smaller than IW; mss_idle_reset_and_saturation and iw10_bounds_mss_changes_timeout_and_idle_restart assert both cwnd > IW and cwnd < IW.
    //# For the purposes of this standard, we define RW = min(IW,cwnd).
    pub(crate) fn restart_after_idle(&mut self, window: u32) {
        let before = self.cwnd;
        if let Some(cubic) = &mut self.cubic { cubic.restart(); }
        self.cwnd = self.cwnd.min(self.initial_window()).min(window);
        if self.cwnd < before {
            self.max_flight_size = 0;
            self.limited_end = None;
            self.ack_growth_bytes = 0;
            if self.cwnd <= self.ssthresh && !self.in_recovery() && self.ecn_prr.is_none() && self.probe_response.is_none() {
                self.congestion_avoidance = false;
            }
        }
        self.acknowledged = 0;
        self.reset_duplicate_acks();
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Prr { recover_fs: u32, dupacks: u32, delivered: u64, out: u64, credit: u32, pub(crate) partial_ack_pending: bool }

impl Prr {
    //= https://www.rfc-editor.org/rfc/rfc9937#section-6.1
    //# At the beginning of a congestion control response episode initiated
    //# by the congestion control algorithm, a data sender using PRR MUST
    //# initialize the PRR state.
    pub(crate) fn new(flight: u32) -> Self { Self { recover_fs: flight, dupacks: 0, delivered: 0, out: 0, credit: 0, partial_ack_pending: false } }

    //= https://www.rfc-editor.org/rfc/rfc9937#section-6.1
    //= reason=include_entry_delivery is called only for ACK-driven new episodes; later ACKs leave the denominator fixed. A new congestion response completes and replaces the old episode, not a mutation of its denominator.
    //# Upon entering fast
    //# recovery, PRR initializes RecoverFS, and RecoverFS remains constant
    //# during a given fast recovery episode.
    pub(crate) fn include_entry_delivery(&mut self, delivered: u32) { self.recover_fs = self.recover_fs.saturating_add(delivered); }
    pub(crate) fn include_prior_duplicates(&mut self, count: u32, ledger: Counts) { self.count_duplicates(self.dupacks.saturating_add(count), ledger); }

    // Linux's tcp_limit_reno_sacked: each duplicate ACK stands for a packet that arrived, so no more count
    // than packets are out less the holes, of which there is at least one.
    fn count_duplicates(&mut self, count: u32, ledger: Counts) { self.dupacks = count.min(ledger.unacked.saturating_sub(ledger.lost.max(1))); }

    // Packets that an ACK without SACK shows as delivered, as in Linux's tcp_remove_reno_sacks and
    // tcp_add_reno_sack. RFC 9937 section 6.2 would stop at RecoverFS, here and in the pipe below, but then new
    // data sent during recovery uses that up and the next hole waits for the RTO (see duvet/rfc9937-todos.toml).
    // `ledger` is as this ACK left it, before the next hole is marked lost.
    pub(crate) fn non_sack_delivery(&mut self, cumulative: u32, duplicate: bool, ledger: Counts) -> u32 {
        let before = self.dupacks;
        if cumulative != 0 {
            // One packet filled the hole, the others had their duplicate ACKs.
            self.count_duplicates(before.saturating_sub(cumulative - 1), ledger);
            cumulative.saturating_sub(before).max(1)
        } else if duplicate {
            self.count_duplicates(before.saturating_add(1), ledger);
            self.dupacks.saturating_sub(before)
        } else { 0 }
    }

    // Linux's tcp_packets_in_flight without SACK: what the duplicate ACKs stand for isn't in flight.
    pub(crate) fn non_sack_pipe(&self, pipe_without_delivery_estimates: u32) -> u32 {
        pipe_without_delivery_estimates.saturating_sub(self.dupacks)
    }

    //= https://www.rfc-editor.org/rfc/rfc8985#section-9.3
    //= reason=Rfc9937 accounts current delivery, inflight and SafeACK against a fixed episode target.
    //# The Proportional Rate
    //# Reduction (PRR) algorithm [RFC6937] is RECOMMENDED for the specific
    //# congestion control actions taken upon the losses detected by RACK-
    //# TLP.
    //= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
    //= reason=Zero delivery preserves the episode counters and credit, as Linux's tcp_cwnd_reduction returns on newly_acked_sacked <= 0.
    //# if (DeliveredData is 0)
    //#    Return
    //= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
    //= reason=Packet counters accumulate the current ACK's newly delivered packets only (Linux prr_delivered += newly_acked_sacked); independent per-ACK oracle and wire traces cover signed SACK trimming and delivery without SACK.
    //# prr_delivered += DeliveredData
    //= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
    //= reason=Widened packet multiplication with ceil division (Linux div_u64(ssthresh * prr_delivered + d - 1, d)); threshold equality selects reduction branch. Large integer overflow vector in rfc9937_safe_unsafe_zero_delivery_and_forced_first_transmit and independent wire oracle supplement the vectors.
    //# if (inflight > ssthresh) {
    //#    // Proportional Rate Reduction
    //#    // This uses integer division, rounding up:
    //#    #define DIV_ROUND_UP(n, d) (((n) + (d) - 1) / (d))
    //#    out = DIV_ROUND_UP(prr_delivered * ssthresh, RecoverFS)
    //#    SndCnt = out - prr_out
    //= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
    //= reason=Current-delivery MAX, optional SafeACK packet and target headroom are directly asserted after prior forced output; unsafe/safe values differ by one packet (Linux sndcnt++), the packet form of SMSS. Connection SafeACK input evidence gap is tracked separately, not waived here.
    //# } else {
    //#    // PRR-CRB by default
    //#    SndCnt = MAX(prr_delivered - prr_out, DeliveredData)
    //#    if (SafeACK) {
    //#       // PRR-SSRB when recovery is making good progress
    //#       SndCnt += SMSS
    //#    }
    //#    // Attempt to catch up, as permitted
    //#    SndCnt = MIN(ssthresh - inflight, SndCnt)
    //# }
    //= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
    //= reason=Nonzero delivery only; failure consumes nothing, successful output prevents another floor. One packet, the packet form of SMSS (Linux max(sndcnt, prr_out ? 0 : 1)). This test injects the equation state then exercises real transactional output; timer entry has a separate bounded first-repair contract.
    //# if (prr_out is 0 AND SndCnt is 0) {
    //#    // Force a fast retransmit upon entering recovery
    //#    SndCnt = SMSS
    //# }
    //= https://www.rfc-editor.org/rfc/rfc9937#section-13
    //= reason=PRR counts packets, as Linux: a packet counts as delivered only once all of it is cumulatively acknowledged or SACKed (RACK's packet tally), so ACKs that split a segment deliver nothing until its last byte is covered. Without SACK, duplicate ACKs count up to the packets out less the holes.
    //# Implementers that change PRR from counting bytes to segments have to
    //# be cautious about the effects of ACK splitting attacks [Savage99],
    //# where the receiver acknowledges partial segments for the purpose of
    //# confusing the sender's congestion accounting.
    pub(crate) fn acknowledge(&mut self, delivered: u32, pipe: u32, threshold: u32, safe_ack: bool) {
        if delivered == 0 { return; }
        self.delivered = self.delivered.saturating_add(u64::from(delivered));
        let credit = if pipe > threshold {
            let allowed = (u128::from(self.delivered) * u128::from(threshold))
                .div_ceil(u128::from(self.recover_fs.max(1))).min(u128::from(u64::MAX));
            (allowed as u64).saturating_sub(self.out)
        } else {
            self.delivered.saturating_sub(self.out).max(u64::from(delivered))
                .saturating_add(u64::from(safe_ack)).min(u64::from(threshold - pipe))
        };
        self.credit = credit.min(u64::from(u32::MAX)) as u32;
        if self.out == 0 && self.credit == 0 { self.credit = 1; }
    }

    // RFC 6582 section 3.2 step 3 calls for retransmitting the next hole on a partial ACK without SACK.
    // Unlike Linux and RFC 9937 section 6.2, ntcp guarantees a packet for the first resend at SND.UNA
    // even if PRR gives no credit. The resend counts against subsequent credit.
    pub(crate) fn admit_resend(&mut self) { self.credit = self.credit.max(1); }

    pub(crate) fn admit_timer_repair(&mut self) { if self.delivered == 0 && self.out == 0 { self.credit = 1; } }
    pub(crate) fn timer_repair(&self) -> bool { self.delivered == 0 && self.credit != 0 }
    pub(crate) fn finish_timer_repair(&mut self) { if self.timer_repair() { self.credit = 0; } }
    #[cfg(test)] pub(crate) fn counters(&self) -> (u32, u64, u64) { (self.recover_fs, self.delivered, self.out) }
    pub(crate) fn credit(&self) -> u32 { self.credit }

    //= https://www.rfc-editor.org/rfc/rfc9937#section-6.3
    //= reason=prr_out counts the packets sent (Linux prr_out += tcp_skb_pcount / sent_pkts in tcp_xmit_retransmit_queue and tcp_write_xmit), fresh and retransmitted, whatever their size.
    //# On any data transmission or retransmission, PRR executes the
    //# following:
    //#
    //#    prr_out += (data sent)
    pub(crate) fn sent(&mut self, packets: u32) {
        self.partial_ack_pending = false;
        self.out = self.out.saturating_add(u64::from(packets));
        self.credit = self.credit.saturating_sub(packets);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::Rng;

    fn cg(mss: u32, alg: RecoveryAlgorithm) -> Congestion {
        Congestion::new(mss, alg, InitialWindow::default(), Seq(u32::MAX))
    }
    fn cg_iw(mss: u32, alg: RecoveryAlgorithm, iw: InitialWindow, iss: Seq) -> Congestion {
        Congestion::new(mss, alg, iw, iss)
    }
    fn three_duplicates(c: &mut Congestion, flight: u32, end: Seq) -> bool {
        assert!(!c.on_duplicate_ack(Seq(1), flight, end, false) && !c.on_duplicate_ack(Seq(1), flight, end, false));
        c.on_duplicate_ack(Seq(1), flight, end, false)
    }

    #[test]
    fn timer_first_repair_is_one_packet_and_separate_from_ack_floor() {
        for (pipe, cwnd) in [(5, 5), (6, 5), (4, 5), (2, 5)] {
            let mut p = Prr::new(9);
            p.acknowledge(0, pipe, cwnd, false); assert_eq!(p.credit(), 0);
            p.admit_timer_repair(); assert_eq!((p.credit(), p.counters()), (1, (9, 0, 0)));
            p.acknowledge(0, 0, cwnd, true); assert_eq!(p.credit(), 1);
            p.sent(1); p.finish_timer_repair(); assert_eq!((p.counters(), p.credit()), ((9, 0, 1), 0));
            p.admit_timer_repair(); assert_eq!(p.credit(), 0);
        }
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
    //= type=test
    //= reason=Rfc9937 only: zero delivery retains prior counters and credit despite changed pipe; Connection retains PRR cwnd on ordinary zero-delivery ACKs. No first-transmit override before this return.
    //# if (DeliveredData is 0)
    //#    Return
    //= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
    //= type=test
    //= reason=Current-delivery MAX, optional safe SMSS and target headroom are directly asserted after prior forced output; unsafe/safe values differ by one MSS. Connection SafeACK input evidence gap is tracked separately, not waived here.
    //# } else {
    //#    // PRR-CRB by default
    //#    SndCnt = MAX(prr_delivered - prr_out, DeliveredData)
    //#    if (SafeACK) {
    //#       // PRR-SSRB when recovery is making good progress
    //#       SndCnt += SMSS
    //#    }
    //#    // Attempt to catch up, as permitted
    //#    SndCnt = MIN(ssthresh - inflight, SndCnt)
    //# }
    fn rfc9937_safe_unsafe_zero_delivery_and_forced_first_transmit() {
        let mut e = Prr::new(0); e.include_entry_delivery(1); assert_eq!(e.counters(), (1, 0, 0));
        for safe in [false, true] {
            let mut p = Prr::new(10);
            p.acknowledge(1, 5, 5, safe); assert_eq!(p.credit(), 1);
            let before = p.counters();
            p.acknowledge(0, 0, 5, true); assert_eq!((p.counters(), p.credit()), (before, 1));
            p.sent(1); p.acknowledge(1, 1, 5, safe); assert_eq!(p.credit(), if safe { 2 } else { 1 });
            p.sent(p.credit()); p.acknowledge(1, 5, 5, safe); assert_eq!(p.credit(), 0);
        }
        let mut p = Prr::new(u32::MAX);
        p.acknowledge(u32::MAX, u32::MAX, u32::MAX - 1, false);
        assert_eq!(p.credit(), u32::MAX - 1);
    }

    #[test]
    fn rfc9937_non_sack_estimates_cap_delivery_and_deduct_prior_duplicates() {
        let ledger = |unacked, lost| Counts { unacked, lost, ..Counts::default() };
        let mut p = Prr::new(5);
        for i in 1..=2 {
            let (d, pipe) = (p.non_sack_delivery(0, true, ledger(5, 1)), p.non_sack_pipe(4));
            assert_eq!((d, pipe), (1, 5 - i - 1));
            p.acknowledge(d, pipe, 2, false);
        }
        for (cum, pipe, out) in [(1, 1, 4), (2, 2, 2)] {
            assert_eq!((p.non_sack_delivery(cum, false, ledger(out, 0)), p.non_sack_pipe(3)), (1, pipe));
            p.acknowledge(1, pipe, 2, false);
        }
        // Two are out, one of them the hole and one counted already: no further duplicate delivers.
        for _ in 0..20 { let d = p.non_sack_delivery(0, true, ledger(2, 1)); p.acknowledge(d, p.non_sack_pipe(2), 2, false); }
        assert_eq!((p.counters().1, p.non_sack_delivery(2, false, ledger(0, 0))), (4, 1));
        let mut p = Prr::new(5);
        p.include_prior_duplicates(2, ledger(5, 0)); assert_eq!((p.non_sack_pipe(4), p.counters()), (2, (5, 0, 0)));
        p.include_prior_duplicates(10, ledger(5, 0)); assert_eq!((p.non_sack_pipe(9), p.non_sack_pipe(0)), (5, 0));
        p.include_prior_duplicates(0, ledger(5, 3)); assert_eq!(p.non_sack_pipe(9), 7);
    }

    #[test]
    fn reno_count_is_cut_after_a_partial_ack_and_may_pass_recover_fs() {
        let ledger = |unacked, lost| Counts { unacked, lost, ..Counts::default() };
        let mut p = Prr::new(5);
        p.include_prior_duplicates(4, ledger(5, 1));
        // The hole is filled and four are out, at least one of them a hole: three can have arrived.
        assert_eq!((p.non_sack_delivery(1, false, ledger(4, 0)), p.non_sack_pipe(4)), (1, 1));
        // New data sent in the recovery draws duplicates as well.
        let mut p = Prr::new(5);
        p.include_prior_duplicates(8, ledger(9, 1));
        assert_eq!(p.non_sack_pipe(9), 1);
    }

    #[test]
    fn caller_units_estimator_policy_bounds_and_tick_precision() {
        for scale in [1, 1000] {
            let tb = CallerTimebase { units_per_second: 1_000_000 * scale, ..Default::default() };
            let mut rtt = RttEstimator::with_timebase(200_000, tb);
            assert_eq!(rtt.rto(), 1_000_000 * scale);
            rtt.sample(100_000 * scale); assert_eq!(rtt.rto(), 300_000 * scale);
            for _ in 0..32 { rtt.backoff(); }
            assert_eq!(rtt.rto(), 60_000_000 * scale);
            rtt.sample(u64::MAX); assert_eq!(rtt.rto(), 60_000_000 * scale);
            let mut tiny = RttEstimator::with_timebase(1, tb);
            tiny.sample(1); assert_eq!((tiny.srtt(), tiny.rto()), (Some(1), 1 + 1000 * scale));
        }
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc6582#section-6
    //= type=test
    //= reason=Initial guard clears on first validated progress beyond ISS+1; loss guard clears on first bounded cumulative advancement beyond recorded end. Ten bounded sub-half-space controller advancements span more than a full sequence cycle without stale initial state; existing timeout_marker_boundaries_and_wrap and integrated epoch tests assert loss-guard equality and wrapping entry.
    //# When updating the Cumulative Acknowledgment field outside of fast recovery, the state variable
    //# recover may also need to be updated in order to continue to permit possible entry into fast
    //# recovery (Section 3.2, step 2). This issue arises when an update of the Cumulative
    //# Acknowledgment field results in a sequence wraparound that affects the ordering between the
    //# Cumulative Acknowledgment field and the state variable recover.
    fn initial_recover_boundaries_and_long_bounded_progress() {
        for iss in [Seq(100), Seq(u32::MAX - 1), Seq(u32::MAX)] {
            for ack in [iss, iss.wrapping_add(1), iss.wrapping_add(2)] {
                let mut c = cg_iw(4, RecoveryAlgorithm::NewReno, InitialWindow::default(), iss);
                assert_eq!((c.initial_recover, c.recover), (Some(iss.wrapping_add(1)), None));
                for i in 1..=3 { assert_eq!(c.on_duplicate_ack(ack, 16, iss.wrapping_add(17), false), i == 3 && ack == iss.wrapping_add(2)); }
                if ack != iss.wrapping_add(2) { assert_eq!(c.ssthresh(), MAX_WINDOW); }
            }
            let (mut c, mut ack) = (cg_iw(4, RecoveryAlgorithm::NewReno, InitialWindow::default(), iss), iss.wrapping_add(2));
            c.on_ack(ack, 1, 0); assert_eq!(c.initial_recover, None);
            for _ in 0..10 { ack = ack.wrapping_add(1 << 29); c.on_ack(ack, 1 << 29, 0); assert_eq!(c.initial_recover, None); }
            for i in 1..=3 { assert_eq!(c.on_duplicate_ack(ack, 16, ack.wrapping_add(16), false), i == 3); }
        }
    }

    #[test]
    fn initial_ack_heuristic_requires_known_small_progress_and_preserves_loss_guards() {
        for iss in [Seq(100), Seq(u32::MAX)] {
            let (end, make) = (iss.wrapping_add(1), || cg_iw(1000, RecoveryAlgorithm::NewReno, InitialWindow::Iw10, iss));
            for history in [None, Some(1), Some(4000), Some(4001)] {
                for cwnd in [1000, 1001] {
                    let mut c = make();
                    if let Some(adv) = history { c.observe_ack_advance(end.wrapping_add(0u32.wrapping_sub(adv)), end); }
                    c.cwnd = cwnd;
                    let ok = history.is_some_and(|n| n <= 4000) && cwnd > 1000;
                    for i in 1..=3 { assert_eq!(c.on_duplicate_ack(end, 4000, end.wrapping_add(4000), false), ok && i == 3); }
                    assert_eq!(c.in_fast_recovery(), ok);
                }
            }
            let mut c = make(); c.observe_ack_advance(iss, end); let h = c.ack_history;
            for stale in [iss, end, end.wrapping_add(1 << 31)] { c.observe_ack_advance(end, stale); c.observe_ack(stale); assert_eq!(c.ack_history, h); }
            assert!(!c.initial_ack_heuristic_allows(iss));
            let mut c = make(); c.observe_ack_advance(iss, end); c.on_timeout(4000, end.wrapping_add(4000)); c.cwnd = 10000;
            assert!(!c.initial_ack_heuristic_allows(end));
            for _ in 0..3 { assert!(!c.on_duplicate_ack(end, 4000, end.wrapping_add(4000), false)); }
            let b = end.wrapping_add(4000); c.observe_ack_advance(end, b); c.on_ack(b, 4000, 4000); c.cwnd = 10000;
            for _ in 0..3 { assert!(!c.on_duplicate_ack(b, 4000, b.wrapping_add(4000), false)); }
            assert_eq!(c.recover, Some(b));
        }
    }

    #[test]
    fn partial_deflation_saturates_the_whole_signed_expression() {
        for (cwnd, acked, exp) in [(32, 36, 0), (31, 36, 0), (35, 36, 3), (2, 3, 0), (8, 4, 8)] {
            let mut c = cg_iw(4, RecoveryAlgorithm::NewReno, InitialWindow::default(), Seq(0));
            (c.fast_recovery, c.recover, c.cwnd) = (true, Some(Seq(100)), cwnd);
            assert!(c.on_ack(Seq(50), acked, 4) && c.cwnd() == exp && c.in_recovery());
        }
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
    //= type=test
    //= reason=Packet counters accumulate current ACK only; independent per-ACK oracle and wire traces cover signed SACK trimming and delivery without SACK.
    //# prr_delivered += DeliveredData
    //= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
    //= type=test
    //= reason=Widened packet multiplication with ceil division; threshold equality selects reduction branch. Large integer overflow vector in rfc9937_safe_unsafe_zero_delivery_and_forced_first_transmit and independent wire oracle supplement the vectors; independent modern equation tests are used.
    //# if (inflight > ssthresh) {
    //#    // Proportional Rate Reduction
    //#    // This uses integer division, rounding up:
    //#    #define DIV_ROUND_UP(n, d) (((n) + (d) - 1) / (d))
    //#    out = DIV_ROUND_UP(prr_delivered * ssthresh, RecoverFS)
    //#    SndCnt = out - prr_out
    //= https://www.rfc-editor.org/rfc/rfc9937#section-13
    //= type=test
    //= reason=PRR counts packets, as Linux: one- and two-packet ACKs, per-packet committed output, ceil rounding and zero duplicates are asserted here; prr_active_delivery_matches_signed_scoreboard_delta and tlp_partial_sack_then_full_tail_delivery_cannot_inflate_prr_credit assert that ACKs splitting a segment deliver nothing until it is whole. No assertion of universal malicious-receiver security; no-SACK artificial delivery is independently capped.
    //# Implementers that change PRR from counting bytes to segments have to
    //# be cautious about the effects of ACK splitting attacks [Savage99],
    //# where the receiver acknowledges partial segments for the purpose of
    //# confusing the sender's congestion accounting.
    fn rfc9937_zero_entry_and_credit_across_pipe_branches() {
        for threshold in [1, 5, 7, 10] {
            let mut p = Prr::new(10);
            assert_eq!((p.counters(), p.credit()), ((10, 0, 0), 0));
            for i in 0..100 {
                let (del, pipe, old) = (if i % 3 == 0 { 0 } else { 1 + i as u32 % 2 }, [0, threshold - 1, threshold, threshold + 1][i % 4], p.credit());
                p.acknowledge(del, pipe, threshold, false);
                let mut allowed = if pipe > threshold { (p.delivered * u64::from(threshold)).div_ceil(10).saturating_sub(p.out) }
                    else { p.delivered.saturating_sub(p.out).max(u64::from(del)).min(u64::from(threshold - pipe)) };
                if del == 0 { allowed = u64::from(old); } else if p.out == 0 && allowed == 0 { allowed = 1; }
                assert_eq!(u64::from(p.credit()), allowed);
                let pkts = p.credit().min(1); p.sent(pkts);
                assert_eq!(u64::from(p.credit()), allowed - u64::from(pkts));
            }
        }
    }

    #[test]
    fn prr_crb_banked_credit_and_linux_model() {
        let mut prr = Prr::new(10);
        prr.acknowledge(3, 7, 5, false); assert_eq!(prr.credit(), 2);
        prr.sent(1); assert_eq!(prr.credit(), 1);
        prr.acknowledge(1, 3, 5, false); assert_eq!(prr.credit(), 2);
        prr.sent(2); prr.acknowledge(0, 5, 5, false); assert_eq!(prr.credit(), 0);
        prr.acknowledge(1, 1, 5, false); assert_eq!(prr.credit(), 2);

        for (pipe, exp) in [(7, 2), (3, 2)] {
            let mut p = Prr::new(10); p.acknowledge(3, pipe, 5, false); assert_eq!(p.credit(), exp);
            for _ in 0..4 { p.acknowledge(0, pipe, 5, false); assert_eq!((p.credit(), p.delivered, p.out), (exp, 3, 0)); }
            p.sent(1); p.acknowledge(0, pipe + 1, 5, false); assert_eq!((p.credit(), p.delivered, p.out), (1, 3, 1));
        }

        let mut rng = Rng::new(0x9e37_79b9_7f4a_7c15);
        for _ in 0..2000 {
            let rfs = 1 + rng.u32(64);
            let ss = 1 + rng.u32(rfs);
            let (mut p, mut del, mut out) = (Prr::new(rfs), 0i64, 0i64);
            for _ in 0..32 {
                let (newly, inflight, safe, before) = (rng.u32(4), rng.u32(2 * rfs), rng.bool(), p.credit());
                p.acknowledge(newly, inflight, ss, safe);
                let exp = if newly == 0 { before } else {
                    del += i64::from(newly);
                    let delta = i64::from(ss) - i64::from(inflight);
                    let s = if delta < 0 { (i64::from(ss) * del + i64::from(rfs) - 1) / i64::from(rfs) - out }
                        else { ((del - out).max(i64::from(newly)) + i64::from(safe)).min(delta) };
                    s.max(if out != 0 { 0 } else { 1 }).max(0) as u32
                };
                assert_eq!((p.credit(), p.counters().1), (exp, del as u64));
                let sent = rng.u32(p.credit() + 1); p.sent(sent); out += i64::from(sent);
                assert_eq!(p.counters().2, out as u64);
            }
        }
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc8985#section-9.3
    //= type=test
    //= reason=Checks additional reductions at fixed cumulative flight, including prior ECN.
    //# In the absence of PRR [RFC6937], when RACK-TLP detects a lost
    //# retransmission, the congestion control MUST trigger an additional
    //# congestion response per the aforementioned principle in [RFC5681].
    fn rack_retransmission_loss_reduces_again_at_fixed_cumulative_flight() {
        for ecn in [false, true] {
            let mut c = cg_iw(1000, RecoveryAlgorithm::NewReno, InitialWindow::Iw10, Seq(u32::MAX));
            if ecn { assert!(c.on_ecn(Seq(1), 16_000, Seq(16_001))); }
            assert!(c.on_sack_recovery(Seq(1), 16_000, Seq(16_001)) && c.ssthresh() == 8000);
            c.retransmission_lost(16_000); assert_eq!((c.cwnd(), c.ssthresh()), (4000, 4000));
            c.retransmission_lost(16_000); assert_eq!((c.cwnd(), c.ssthresh(), c.recover, c.ecn_end), (2000, 2000, Some(Seq(16_001)), None));
        }
        let mut c = cg_iw(1000, RecoveryAlgorithm::NewReno, InitialWindow::Iw10, Seq(u32::MAX));
        assert!(c.on_ecn(Seq(1), 16_000, Seq(16_001)) && (c.cwnd(), c.ssthresh()) == (5000, 8000));
        c.retransmission_lost(16_000); assert_eq!((c.cwnd(), c.ssthresh()), (2500, 2500));
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.1
    //= type=test
    //# The RTO MUST be computed according to the algorithm in [10], including Karn's
    //# algorithm for taking RTT samples (MUST-18).

    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= type=test
    //= reason=Estimator vectors, not connection sampling or timers.
    //# (2.1) Until a round-trip time (RTT) measurement has been made for a segment sent
    //# between the sender and receiver, the sender SHOULD set RTO <- 1 second, though the
    //# "backing off" on repeated retransmission discussed in (5.5) still applies.

    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= type=test
    //= reason=Estimator vectors, not connection sampling or timers.
    //# (2.2) When the first RTT measurement R is made, the host MUST set

    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= type=test
    //= reason=Estimator vectors, not connection sampling or timers.
    //# (2.3) When a subsequent RTT measurement R' is made, a host MUST set

    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= type=test
    //= reason=Estimator vectors, not connection sampling or timers.
    //# That is, updating RTTVAR and SRTT MUST be computed in the above order.

    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= type=test
    //= reason=Estimator vectors, not connection sampling or timers.
    //# The above SHOULD be computed using alpha=1/8 and beta=1/4 (as suggested in [JK88]).

    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= type=test
    //= reason=Estimator vectors, not connection sampling or timers.
    //# After the computation, a host MUST update RTO <- SRTT + max (G, K*RTTVAR)

    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= type=test
    //= reason=Estimator vectors, not connection sampling or timers.
    //# (2.5) A maximum value MAY be placed on RTO provided it is at least 60 seconds.

    //= https://www.rfc-editor.org/rfc/rfc6298#section-5
    //= type=test
    //= reason=Estimator vectors, not connection sampling or timers.
    //# (5.5) The host MUST set RTO <- RTO * 2 ("back off the timer").

    //= https://www.rfc-editor.org/rfc/rfc6298#section-5
    //= type=test
    //= reason=Repeated backoff doubling caps at MAX_RTO (60 seconds).
    //# The
    //# maximum value discussed in (2.5) above may be used to provide
    //# an upper bound to this doubling operation.

    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= type=test
    //= reason=Estimator vectors, not connection sampling or timers.
    //# To compute the current RTO, a TCP sender maintains two state variables, SRTT (smoothed
    //# round-trip time) and RTTVAR (round-trip time variation). In addition, we assume a
    //# clock granularity of G seconds.

    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= type=test
    //= reason=Estimator vectors, not connection sampling or timers.
    //# SRTT <- R RTTVAR <- R/2 RTO <- SRTT + max (G, K*RTTVAR) where K = 4.

    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= type=test
    //= reason=Estimator vectors, not connection sampling or timers.
    //# RTTVAR <- (1 - beta) * RTTVAR + beta * |SRTT - R'| SRTT <- (1 - alpha) * SRTT + alpha
    //# * R'

    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= type=test
    //= reason=Estimator vectors, not connection sampling or timers.
    //# The value of SRTT used in the update to RTTVAR is its value before updating SRTT
    //# itself using the second assignment.

    //= https://www.rfc-editor.org/rfc/rfc6298#section-5
    //= type=test
    //= reason=Estimator vectors, not connection sampling or timers.
    //# Note that after retransmitting, once a new RTT measurement is obtained (which can only
    //# happen when new data has been sent and acknowledged), the computations outlined in
    //# Section 2 are performed, including the computation of RTO, which may result in
    //# "collapsing" RTO back down after it has been subject to exponential back off (rule
    //# 5.5).
    #[test]
    fn rtt_vectors_and_backoff() {
        let mut rtt = RttEstimator::new(MIN_RTO);
        assert_eq!(rtt.rto(), 1_000_000);
        for (s, exp) in [(1_000_000, (Some(1_000_000), 500_000, 3_000_000)), (2_000_000, (Some(1_125_000), 625_000, 3_625_000)), (1_000_000, (Some(1_109_375), 500_000, 3_109_375))] {
            rtt.sample(s); assert_eq!((rtt.srtt, rtt.variance, rtt.rto()), exp);
        }
        rtt.backoff();
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.2
        //= type=test
        //# A TCP endpoint MUST implement the basic congestion control algorithms slow
        //# start, congestion avoidance, and exponential backoff of RTO to avoid creating
        //# congestion collapse conditions (MUST-19).
        assert_eq!(rtt.rto(), 6_218_750);
        for _ in 0..100 { rtt.backoff(); }
        assert_eq!(rtt.rto(), MAX_RTO);
        rtt.sample(1_000_000); assert!(rtt.rto() < MAX_RTO);
    }

    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= type=test
    //= reason=Default one-second minimum and estimator granularity.
    //# After the computation, a host MUST update RTO <- SRTT + max (G, K*RTTVAR)

    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= type=test
    //= reason=Default one-second minimum and estimator granularity are implemented; explicit subsecond compatibility is separately scoped, not universal floor compliance.
    //# (2.4) Whenever RTO is computed, if it is less than 1 second, then the RTO SHOULD be
    //# rounded up to 1 second.

    //= https://www.rfc-editor.org/rfc/rfc6298#section-4
    //= type=test
    //= reason=Default one-second minimum and estimator granularity.
    //# However, if the K*RTTVAR term in the RTO calculation equals zero, the variance term
    //# MUST be rounded to G seconds (i.e., use the equation given in step 2.3).

    //= https://www.rfc-editor.org/rfc/rfc6298#section-4
    //= type=test
    //= reason=When RTTVAR converges to zero the default one-second margin exceeds G, so a two-second SRTT gives a three-second timeout.
    //# RTO <- SRTT + max (G, K*RTTVAR)

    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= type=test
    //= reason=Default one-second minimum and estimator granularity.
    //# To compute the current RTO, a TCP sender maintains two state variables, SRTT (smoothed
    //# round-trip time) and RTTVAR (round-trip time variation). In addition, we assume a
    //# clock granularity of G seconds.
    #[test]
    fn rtt_floor_granularity_and_extremes() {
        let mut rtt = RttEstimator::new(MIN_RTO);
        for s in [0, 1] { rtt.sample(s); assert_eq!(rtt.rto(), MIN_RTO); }
        let mut rtt = RttEstimator::new(MIN_RTO);
        for _ in 0..100 { rtt.sample(2_000_000); }
        assert_eq!(rtt.rto(), 3_000_000);
        let mut rtt = RttEstimator::new(MIN_RTO);
        rtt.sample(u64::MAX); rtt.sample(u64::MAX); assert_eq!((rtt.srtt, rtt.rto()), (Some(u64::MAX), MAX_RTO));
        rtt.sample(0); assert_eq!((rtt.srtt, rtt.rto()), (Some((7 * u64::MAX as u128 / 8) as u64), MAX_RTO));
        let bases = [0, 1 << 32, 1 << 63, u64::MAX - 7];
        for ob in bases { for sb in bases { for o in ob..=ob + 7 { for s in sb..=sb + 7 {
            let (a, b) = (u128::from(o), u128::from(s));
            assert_eq!((smooth::<2>(o, s), smooth::<3>(o, s)), (((3 * a + b) / 4) as u64, ((7 * a + b) / 8) as u64));
        } } } }
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= type=test
    //= reason=Explicit configurable floor includes subsecond deviation, not universal RFC floor compliance.
    //# (2.1) Until a round-trip time (RTT) measurement has been made for a segment sent
    //# between the sender and receiver, the sender SHOULD set RTO <- 1 second, though the
    //# "backing off" on repeated retransmission discussed in (5.5) still applies.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= type=test
    //= reason=Approved user-selected Linux-compatible subsecond SHOULD departure; assertions preserve initial1s, sampled floor, exact doubling and60s cap, not universal RFC floor compliance.
    //# (2.4) Whenever RTO is computed, if it is less than 1 second, then the RTO SHOULD be
    //# rounded up to 1 second.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= type=test
    //= reason=Explicit configurable floor includes subsecond deviation, not universal RFC floor compliance.
    //# (2.5) A maximum value MAY be placed on RTO provided it is at least 60 seconds.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-4
    //= type=test
    //= reason=Explicit configurable floor includes subsecond deviation, not universal RFC floor compliance.
    //# However, if the K*RTTVAR term in the RTO calculation equals zero, the variance term
    //# MUST be rounded to G seconds (i.e., use the equation given in step 2.3).
    fn configurable_rto_floor_keeps_initial_and_backoff_bounds() {
        for (min, first, steady) in [
            (1, 300_000, 1_001), (200_000, 300_000, 200_001),
            (1_000_000, 1_100_000, 1_000_001), (MAX_RTO, MAX_RTO, MAX_RTO),
        ] {
            let mut rtt = RttEstimator::new(min);
            assert_eq!(rtt.rto(), 1_000_000);
            rtt.backoff(); assert_eq!(rtt.rto(), 2_000_000);
            rtt.sample(100_000); assert_eq!(rtt.rto(), first);
            rtt.backoff(); assert_eq!(rtt.rto(), (first * 2).min(MAX_RTO));
            for _ in 0..100 { rtt.backoff(); } assert_eq!(rtt.rto(), MAX_RTO);
            for _ in 0..100 { rtt.sample(1); } assert_eq!(rtt.rto(), steady);
        }
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc8985#section-7.4.2
    //= type=test
    //= reason=Asserts sharing original-flight reduction and a separate reduction for a later flight.
    //# The sender then
    //# SHOULD invoke a congestion control response equivalent to a fast
    //# recovery.
    fn tlp_reduction_epoch_shares_reduction_but_does_not_guard_recovery_entry() {
        for ecn in [false, true] {
            let mut c = cg_iw(1000, RecoveryAlgorithm::NewReno, InitialWindow::Iw10, Seq(u32::MAX));
            if ecn { assert!(c.on_ecn(Seq(1), 10_000, Seq(10_001))); }
            assert!(c.on_tlp_repair(Seq(5001), 10_000, Seq(10_001)) && (c.ssthresh(), c.recover, c.tlp_reduction_end, c.in_recovery()) == (5000, None, Some(Seq(10_001)), false));
            assert!(!c.on_tlp_repair(Seq(5001), 5000, Seq(10_001)) && !c.on_ecn(Seq(5001), 5000, Seq(10_001)));
            assert!(c.on_sack_recovery(Seq(5001), 5000, Seq(10_001)) && c.ssthresh() == 5000 && c.in_recovery());
            assert!(!c.on_ack(Seq(10_001), 5000, 0) && !c.in_recovery() && !c.on_ack(Seq(10_002), 1, 0) && c.tlp_reduction_end.is_none());
            assert!(c.on_sack_recovery(Seq(10_002), 4000, Seq(14_002)) && c.ssthresh() == 2000);
        }
        let mut c = cg_iw(1000, RecoveryAlgorithm::NewReno, InitialWindow::Iw10, Seq(u32::MAX));
        assert!(c.on_ecn(Seq(1), 8000, Seq(8001)) && c.ssthresh() == 4000);
        assert!(c.on_sack_recovery(Seq(7001), 2000, Seq(8001)) && c.ssthresh() == 4000 && !c.on_sack_recovery(Seq(7001), 2000, Seq(8001)));
        c.cancel_sack_recovery(); assert!(!c.on_sack_recovery(Seq(7001), 2000, Seq(8001)));
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= type=test
    //# IW, the initial value of cwnd, MUST be set using the following guidelines as an upper bound.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= type=test
    //# If SMSS > 2190 bytes: IW = 2 * SMSS bytes and MUST NOT be more than 2 segments
    //# If (SMSS > 1095 bytes) and (SMSS <= 2190 bytes): IW = 3 * SMSS bytes and MUST NOT be more than 3 segments
    //# if SMSS <= 1095 bytes: IW = 4 * SMSS bytes and MUST NOT be more than 4 segments
    fn default_initial_window_piecewise_boundaries() {
        for (mss, exp) in [(1, 4), (1_095, 4_380), (1_096, 3_288), (1_448, 4_344), (2_190, 6_570), (2_191, 4_382), (u32::MAX, MAX_WINDOW)] {
            for alg in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
                let c = cg_iw(mss, alg, InitialWindow::Rfc5681, Seq(u32::MAX));
                assert_eq!((c.cwnd(), c.initial_window()), (exp, exp));
            }
        }
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc6928#section-2
    //= type=test
    //= reason=Selected IW10 restart choice uses min(current cwnd, IW10); helper covers grown and reduced cwnd and changing MSS, and wire idle trace asserts burst limited to ten MSS. iw10_transmit_idle_restart_and_data_rto covers the last-data idle trigger despite received requests and emitted pure ACKs; this evidence is the optional window value only.
    //# Optionally, a TCP MAY set the restart window to the minimum of the value used for the
    //# initial window and the current value of cwnd (in other words, using a larger value for
    //# the restart window should never increase the size of cwnd).
    //= https://www.rfc-editor.org/rfc/rfc5681#section-4.1
    //= type=test
    //= reason=restart_after_idle sets min(cwnd,selected IW), never increases a reduced cwnd; both algorithm choices assert reduced and grown values. iw10_transmit_idle_restart_and_data_rto covers the last-data idle trigger; default_initial_window_piecewise_boundaries and initial_window_uses_negotiated_effective_mss cover default IW calculation.
    //# For the purposes of this standard, we define RW = min(IW,cwnd).
    //= https://www.rfc-editor.org/rfc/rfc6928#section-2
    //= type=test
    //= reason=Explicit InitialWindow::Iw10 computes min(10*MSS,max(2*MSS,14600)) with conservative integer cap. Tests assert representative small/normal/jumbo/overflow vectors, negotiated MSS/path/options and initial handshake value. Default RFC5681 arithmetic is covered separately by default_initial_window_piecewise_boundaries and initial_window_uses_negotiated_effective_mss.
    //# min (10*MSS, max (2*MSS, 14600)) (1)
    //= https://www.rfc-editor.org/rfc/rfc6928#section-2
    //= type=test
    //= reason=IW10 loss window remains one effective MSS; helper and wire trace assert timeout reduction, one retransmit and denied next output.
    //# These changes do NOT change the loss window, which must remain 1 segment of MSS bytes
    //# (to permit the lowest possible window size in the case of severe congestion).
    fn iw10_bounds_mss_changes_timeout_and_idle_restart() {
        for (mss, win) in [(1_000, 10_000), (1_460, 14_600), (3_000, 14_600), (8_000, 16_000), (u32::MAX, MAX_WINDOW)] {
            for alg in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
                let mut c = cg_iw(mss, alg, InitialWindow::Iw10, Seq(u32::MAX));
                assert_eq!(c.cwnd(), win);
                c.on_ack(Seq(1), 1, 0); c.restart_after_idle(c.initial_window()); assert_eq!(c.cwnd(), win);
                c.on_timeout(win, Seq(2)); assert_eq!(c.cwnd(), mss.min(MAX_WINDOW));
                c.restart_after_idle(c.initial_window()); assert_eq!(c.cwnd(), mss.min(MAX_WINDOW));
            }
        }
        let mut c = cg_iw(3_000, RecoveryAlgorithm::default(), InitialWindow::Iw10, Seq(u32::MAX));
        c.set_initial_mss(1_000, false); assert_eq!(c.cwnd(), 10_000);
        c.set_mss(500); assert_eq!(c.cwnd(), 5_000);
        c.set_mss(1_000); assert_eq!(c.cwnd(), 5_000);
        c.restart_after_idle(c.initial_window()); assert_eq!(c.cwnd(), 5_000);
        c.on_timeout(5_000, Seq(100)); c.set_initial_mss(500, true); assert_eq!(c.cwnd(), 500);
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.2
    //= type=test
    //# A TCP endpoint MUST implement the basic congestion control algorithms slow start,
    //# congestion avoidance, and exponential backoff of RTO to avoid creating congestion
    //# collapse conditions (MUST-19).

    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= type=test
    //= reason=Traditional CongestionAlgorithm::Reno startup/avoidance shared by RecoveryAlgorithm::Reno/NewReno; applies outside fast/SACK recovery. Excludes selected-Cubic HyStart++ (RFC9406 byte-counted L=8 or paced infinity) and Cubic avoidance (RFC9438); global Reno default is unchanged. Helper vectors assert min(acked,SMSS), zero-ACK no growth, threshold equality chooses avoidance, and 4000 one-byte ACKs produce exactly one MSS increase; not a wall-clock RTT/output proof.
    //# * MAY increment cwnd by SMSS bytes

    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= type=test
    //= reason=Traditional CongestionAlgorithm::Reno startup/avoidance shared by RecoveryAlgorithm::Reno/NewReno; applies outside fast/SACK recovery. Excludes selected-Cubic HyStart++ (RFC9406 byte-counted L=8 or paced infinity) and Cubic avoidance (RFC9438); global Reno default is unchanged. Helper vectors assert min(acked,SMSS), zero-ACK no growth, threshold equality chooses avoidance, and 4000 one-byte ACKs produce exactly one MSS increase; not a wall-clock RTT/output proof.
    //# The RECOMMENDED way to increase cwnd during congestion avoidance is to count the number
    //# of bytes that have been acknowledged by ACKs for new data.

    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= type=test
    //= reason=Both Reno/NewReno and default/IW10 retain a one-effective-MSS loss window. Helper verifies cwnd reset and ACK-driven transition; IW10 wire test asserts exactly one retransmission and no second output.
    //# Furthermore, upon a timeout (as specified in [RFC2988]) cwnd MUST be set to no more than
    //# the loss window, LW, which equals 1 full-sized segment (regardless of the value of IW).

    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= type=test
    //= reason=Traditional CongestionAlgorithm::Reno startup/avoidance shared by RecoveryAlgorithm::Reno/NewReno; applies outside fast/SACK recovery. Excludes selected-Cubic HyStart++ (RFC9406 byte-counted L=8 or paced infinity) and Cubic avoidance (RFC9438); global Reno default is unchanged. Helper vectors assert min(acked,SMSS), zero-ACK no growth, threshold equality chooses avoidance, and 4000 one-byte ACKs produce exactly one MSS increase; not a wall-clock RTT/output proof.
    //# The slow start algorithm is used when cwnd < ssthresh, while the congestion avoidance
    //# algorithm is used when cwnd > ssthresh. When cwnd and ssthresh are equal, the sender may
    //# use either slow start or congestion avoidance.

    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= type=test
    //= reason=Traditional CongestionAlgorithm::Reno startup/avoidance shared by RecoveryAlgorithm::Reno/NewReno; applies outside fast/SACK recovery. Excludes selected-Cubic HyStart++ (RFC9406 byte-counted L=8 or paced infinity) and Cubic avoidance (RFC9438); global Reno default is unchanged. Helper vectors assert min(acked,SMSS), zero-ACK no growth, threshold equality chooses avoidance, and 4000 one-byte ACKs produce exactly one MSS increase; not a wall-clock RTT/output proof.
    //# During slow start, a TCP increments cwnd by at most SMSS bytes for each ACK received
    //# that cumulatively acknowledges new data. Slow start ends when cwnd exceeds ssthresh (or,
    //# optionally, when it reaches it, as noted above) or when congestion is observed. While
    //# traditionally TCP implementations have increased cwnd by precisely SMSS bytes upon
    //# receipt of an ACK covering new data, we RECOMMEND that TCP implementations increase
    //# cwnd, per:

    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= type=test
    //= reason=Traditional CongestionAlgorithm::Reno startup/avoidance shared by RecoveryAlgorithm::Reno/NewReno; applies outside fast/SACK recovery. Excludes selected-Cubic HyStart++ (RFC9406 byte-counted L=8 or paced infinity) and Cubic avoidance (RFC9438); global Reno default is unchanged. Helper vectors assert min(acked,SMSS), zero-ACK no growth, threshold equality chooses avoidance, and 4000 one-byte ACKs produce exactly one MSS increase; not a wall-clock RTT/output proof.
    //# cwnd += min (N, SMSS) (2)

    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= type=test
    //= reason=Traditional CongestionAlgorithm::Reno startup/avoidance shared by RecoveryAlgorithm::Reno/NewReno; applies outside fast/SACK recovery. Excludes selected-Cubic HyStart++ (RFC9406 byte-counted L=8 or paced infinity) and Cubic avoidance (RFC9438); global Reno default is unchanged. Helper vectors assert min(acked,SMSS), zero-ACK no growth, threshold equality chooses avoidance, and 4000 one-byte ACKs produce exactly one MSS increase; not a wall-clock RTT/output proof.
    //# We note that [RFC3465] allows for cwnd increases of more than SMSS bytes for incoming
    //# acknowledgments during slow start on an experimental basis; however, such behavior is
    //# not allowed as part of the standard.

    //= https://www.rfc-editor.org/rfc/rfc5681#section-5
    //= type=test
    //= reason=Traditional CongestionAlgorithm::Reno startup/avoidance shared by RecoveryAlgorithm::Reno/NewReno; applies outside fast/SACK recovery. Excludes selected-Cubic HyStart++ (RFC9406 byte-counted L=8 or paced infinity) and Cubic avoidance (RFC9438); global Reno default is unchanged. Helper vectors assert min(acked,SMSS), zero-ACK no growth, threshold equality chooses avoidance, and 4000 one-byte ACKs produce exactly one MSS increase; not a wall-clock RTT/output proof.
    //# In response to the ACK division attack outlined in [SCWA99], this document RECOMMENDS
    //# increasing the congestion window based on the number of bytes newly acknowledged in each
    //# arriving ACK rather than by a particular constant on each arriving ACK (as outlined in
    //# section 3.1).

    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= type=test
    //= reason=Verifies ssthresh governs slow start below ssthresh and byte-counting congestion avoidance at and above ssthresh.
    //# Another state variable, the slow start threshold (ssthresh), is used
    //# to determine whether the slow start or congestion avoidance algorithm
    //# is used to control data transmission, as discussed below.

    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= type=test
    //= reason=Verifies slow start is used at transfer startup and again after RTO from 1*SMSS up to ssthresh.
    //# The slow start algorithm is
    //# used for this purpose at the beginning of a transfer, or after
    //# repairing loss detected by the retransmission timer.
    #[test]
    fn initial_slow_start_and_byte_counting() {
        for (mss, win) in [(500, 2_000), (1_000, 4_000), (1_460, 4_380), (3_000, 6_000)] {
            assert_eq!(cg(mss, RecoveryAlgorithm::default()).cwnd(), win);
        }
        let mut c = cg(1_000, RecoveryAlgorithm::default());
        c.on_ack(Seq(100), 100, 0); assert_eq!(c.cwnd(), 4_100);
        c.on_ack(Seq(2_100), 2_000, 0); assert_eq!(c.cwnd(), 5_100);
        c.on_timeout(8_000, Seq(10_000)); assert_eq!(c.ssthresh(), 4_000);
        for i in 1..=3 { c.on_ack(Seq(i * 1_000), 1_000, 5_000); } assert_eq!(c.cwnd(), 4_000);
        for i in 1..4_000 { c.on_ack(Seq(3_000 + i), 1, 5_000); } assert_eq!(c.cwnd(), 4_000);
        c.on_ack(Seq(7_000), 1, 5_000); assert_eq!(c.cwnd(), 5_000);
        c.on_ack(Seq(7_000), 0, 5_000); assert_eq!(c.cwnd(), 5_000);
    }

    //= https://www.rfc-editor.org/rfc/rfc5681#section-4.3
    //= type=test
    //= reason=Enhanced SACK recovery target halves eligible flight with two-MSS floor; sack_entry_partial_and_full_ack asserts 8000 -> 4000 and minimum case. Negotiated SACK/non-RACK and RACK lost-retransmission responses separately tested; ECN shared epoch is distinct policy.
    //# That is, when the first loss in a window of data is detected, ssthresh MUST be set to no
    //# more than the value given by equation (4).

    //= https://www.rfc-editor.org/rfc/rfc2018#section-5.1
    //= type=test
    //= reason=Verifies SACK recovery halves cwnd/ssthresh on congestion (8000 -> 4000), enforces the 2*MSS floor, and avoids duplicate reductions per window.
    //# Other aspects of congestion control, such as reducing
    //# the congestion window in response to congestion, must similarly be
    //# preserved.
    #[test]
    fn sack_entry_partial_and_full_ack() {
        for alg in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
            for base in [Seq(0), Seq(u32::MAX - 3_999)] {
                for extra in [0, 1] {
                    let (end, mut c) = (base.wrapping_add(8_000), cg(1_000, alg));
                    c.acknowledged = 3_000;
                    assert!(c.on_sack_recovery(base, 8_000, end));
                    assert_eq!((c.cwnd(), c.ssthresh(), c.sack_recovery, c.fast_recovery, c.acknowledged), (4_000, 4_000, true, false, 0));
                    assert!(!c.on_sack_recovery(end, 2_000, end.wrapping_add(4_000)) && !three_duplicates(&mut c, 8_000, end));
                    assert!(!c.on_ack(base, 0, 8_000) && !c.on_ack(end.wrapping_add(1 << 31), 1, 8_000) && c.sack_recovery);
                    assert!(!c.on_ack(base.wrapping_add(2_000), 2_000, 6_000) && !c.on_ack_with_ecn(base.wrapping_add(3_000), 1_000, 5_000, true, None));
                    assert_eq!((c.cwnd(), c.acknowledged, c.sack_recovery), (4_000, 0, true));
                    assert!(!c.on_ack_with_ecn(end.wrapping_add(extra), 5_000 + extra, 0, true, None));
                    assert_eq!((c.sack_recovery, c.cwnd(), c.recover), (false, 2_000, (extra == 0).then_some(end)));
                    assert!(c.on_sack_recovery(end.wrapping_add(extra), 1_000, end.wrapping_add(4_000)) && (c.cwnd(), c.ssthresh()) == (2_000, 2_000));
                }
            }
        }
        let mut c = cg(1_000, RecoveryAlgorithm::default());
        assert!(three_duplicates(&mut c, 8_000, Seq(8_000)) && !c.on_sack_recovery(Seq(8_000), 2_000, Seq(12_000)));
        assert_eq!((c.fast_recovery, c.sack_recovery, c.cwnd()), (true, false, 7_000));
    }

    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= type=test
    //= reason=on_timeout halves supplied FlightSize with two-MSS floor on first timeout; repeated same-segment timeout keeps threshold. Helper asserts 10000 flight -> 5000 threshold, repeat at flight=2000 -> unchanged 5000; minimum floor separately asserted by sack_timeout_boundary_and_cancel_preserve_epoch. ECN sharing is a separate RFC3168 policy.
    //# When a TCP sender detects segment loss using the retransmission timer and the given
    //# segment has not yet been resent by way of the retransmission timer, the value of
    //# ssthresh MUST be set to no more than the value given in equation (4):

    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= type=test
    //= reason=Threshold helper uses actual eligible flight /2 with two-MSS minimum; timeout vectors assert 10000->5000 and SACK boundary vectors assert floor. Limited Transmit exclusion is caller-owned and separately evidenced.
    //# ssthresh = max (FlightSize / 2, 2*SMSS) (4)

    //= https://www.rfc-editor.org/rfc/rfc9768#section-4
    //= type=test
    //# * The whole of Section 6.1.3 (The TCP Receiver) of [RFC3168] is updated by Section 3.2 of the present specification, with the exception of the last paragraph (about congestion response to drop and ECN in the same round trip), which still stands.
    #[test]
    fn sack_timeout_boundary_and_cancel_preserve_epoch() {
        for end in [Seq(10_000), Seq(0), Seq(u32::MAX)] {
            let mut c = cg(1_000, RecoveryAlgorithm::default());
            assert!(c.on_sack_recovery(end.wrapping_add(u32::MAX - 7_999), 8_000, end));
            c.on_timeout(8_000, end);
            assert_eq!((c.sack_recovery, c.fast_recovery, c.cwnd(), c.ssthresh()), (false, false, 1_000, 4_000));
            for ack in [end.wrapping_add(u32::MAX), end.wrapping_add(1 << 31)] {
                assert!(!c.on_sack_recovery(ack, 4_000, end.wrapping_add(4_000)) && (c.cwnd(), c.recover) == (1_000, Some(end)));
            }
            assert!(c.on_sack_recovery(end, 4_000, end.wrapping_add(4_000)) && c.cwnd() == 2_000);
            c.on_retransmit(end.wrapping_add(1_000));
            let saved = (c.recover, c.retransmitted_end, c.timeout_retransmitted);
            c.cancel_sack_recovery(); c.cancel_sack_recovery();
            assert_eq!((c.sack_recovery, c.fast_recovery, c.cwnd(), c.ssthresh(), (c.recover, c.retransmitted_end, c.timeout_retransmitted)), (false, false, 2_000, 2_000, saved));
            assert!(!three_duplicates(&mut c, 4_000, end.wrapping_add(4_000)) && c.cwnd() == 2_000 && !c.on_ecn(end, 4_000, end.wrapping_add(4_000)));
        }
        for base in [Seq(0), Seq(u32::MAX - 3_999)] {
            let end = base.wrapping_add(16_000);
            for extra in [0, 1] {
                let mut c = cg(1_000, RecoveryAlgorithm::default());
                assert!(c.on_ecn(base, 16_000, end) && c.on_sack_recovery(end.wrapping_add(extra), 4_000, end.wrapping_add(4_000)));
                let t = if extra == 0 { 8_000 } else { 2_000 };
                assert_eq!((c.cwnd(), c.ssthresh()), (t, t));
            }
            let mut c = cg(1_000, RecoveryAlgorithm::default());
            assert!(c.on_ecn(base, 16_000, end) && c.on_sack_recovery(base, 4_000, end) && (c.cwnd(), c.ssthresh()) == (8_000, 8_000) && !c.on_ecn(base, 4_000, end));
            c.cancel_sack_recovery(); assert!(c.ecn_end == Some(end) && !c.on_ecn(end, 4_000, end));
            for acked in [2_000, 3_000] {
                let mut c = cg(1_000, RecoveryAlgorithm::default());
                assert!(c.on_ecn(base, 16_000, end) && c.on_sack_recovery(base, 16_000, end));
                c.on_retransmit(base.wrapping_add(3_000)); c.on_retransmit(base.wrapping_add(1_000));
                assert_eq!(c.retransmitted_end, Some(base.wrapping_add(3_000)));
                c.timeout_retransmitted = true;
                assert!(!c.on_ack_with_ecn(base.wrapping_add(acked), acked, 16_000 - acked, true, None));
                assert_eq!((c.timeout_retransmitted, c.retransmitted_end.is_some(), c.cwnd()), (false, acked < 3_000, 8_000));
                c.on_timeout(16_000 - acked, end);
                assert_eq!((c.ssthresh(), c.sack_recovery, c.cwnd()), (if acked < 3_000 { 4_000 } else { 8_000 }, false, 1_000));
            }
        }
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc6582#section-2
    //= type=test
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Controller assertions only, not wire retransmission or timer management.
    //# When in fast recovery, this variable records the send sequence number that must be
    //# acknowledged before the fast recovery procedure is declared to be over.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.1
    //= type=test
    //= reason=No-SACK NewReno wire entry, partial-ACK continuation, full-ACK exit and active-recovery RTO exit are asserted by newreno_partial_ack_wire_timer_and_exit_boundaries. timeout_marker_boundaries_and_wrap asserts timeout marker replacement; initial guard and strict admission are asserted by newreno_initial_boundary_and_loss_epoch_are_distinct.
    //# The NewReno modification applies to the fast recovery procedure that begins when three
    //# duplicate ACKs are received and ends when either a retransmission timeout occurs or an
    //# ACK arrives that acknowledges all of the data up to and including the data that was
    //# outstanding when the fast recovery procedure began.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= type=test
    //= reason=No-SACK NewReno only; initial guard, literal partial deflation, wire repair and RTO have dedicated assertions, not a global enhanced-recovery claim. Controller assertions only, not wire retransmission or timer management.
    //# The procedures specified in Section 3.2 of [RFC5681] are followed, with the
    //# modifications listed below.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= type=test
    //= reason=No-SACK NewReno only; initial guard, literal partial deflation, wire repair and RTO have dedicated assertions, not a global enhanced-recovery claim. Controller assertions only, not wire retransmission or timer management.
    //# When the third duplicate ACK is received, the TCP sender first checks the value of
    //# recover to see if the Cumulative Acknowledgment field covers more than recover. If so,
    //# the value of recover is incremented to the value of the highest sequence number
    //# transmitted by the TCP so far. The TCP then enters fast retransmit (step 2 of Section
    //# 3.2 of [RFC5681]). If not, the TCP does not enter fast retransmit and does not reset
    //# ssthresh.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= type=test
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Controller assertions only, not wire retransmission or timer management.
    //# If this ACK acknowledges all of the data up to and including recover, then the ACK
    //# acknowledges all the intermediate segments sent between the original transmission of
    //# the lost segment and the receipt of the third duplicate ACK. Set cwnd to either (1)
    //# min (ssthresh, max(FlightSize, SMSS) + SMSS) or (2) ssthresh, where ssthresh is the
    //# value set when fast retransmit was entered, and where FlightSize in (1) is the amount
    //# of data presently outstanding.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= type=test
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Controller assertions only, not wire retransmission or timer management.
    //# Exit the fast recovery procedure.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= type=test
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Controller assertions only, not wire retransmission or timer management.
    //# If this ACK does *not* acknowledge all of the data up to and including recover, then
    //# this is a partial ACK.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= type=test
    //= reason=NewReno partial ACK schedules retx_pending; committed output starts at snd_una. newreno_partial_ack_wire_timer_and_exit_boundaries asserts each missing sequence/payload, continued recovery and failed-output rollback, including wrap.
    //# In this case, retransmit the first unacknowledged segment.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= type=test
    //= reason=No-SACK NewReno only; initial guard, literal partial deflation, wire repair and RTO have dedicated assertions, not a global enhanced-recovery claim. Controller assertions only, not wire retransmission or timer management.
    //# Deflate the congestion window by the amount of new data acknowledged by the Cumulative
    //# Acknowledgment field. If the partial ACK acknowledges at least one SMSS of new data,
    //# then add back SMSS bytes to the congestion window.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= type=test
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Controller assertions only, not wire retransmission or timer management.
    //# Do not exit the fast recovery procedure (i.e., if any duplicate ACKs subsequently
    //# arrive, execute step 4 of Section 3.2 of [RFC5681]).
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= type=test
    //= reason=No-SACK NewReno only; initial guard, literal partial deflation, wire repair and RTO have dedicated assertions, not a global enhanced-recovery claim. Controller assertions only, not wire retransmission or timer management.
    //# Because the acknowledgment field contains the sequence number that the sender next
    //# expects to receive, the acknowledgment "ack_number" covers more than recover when
    //# ack_number - 1 > recover; i.e., at least one byte more of data is acknowledged beyond
    //# the highest byte that was outstanding when fast retransmit was last entered.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= type=test
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Controller assertions only, not wire retransmission or timer management.
    //# This document also does not address issues of adjusting the duplicate acknowledgment
    //# threshold, but assumes the threshold specified in the IETF standards; the current
    //# standard is [RFC5681], which specifies a threshold of three duplicate acknowledgments.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-6
    //= type=test
    //= reason=Selected full-ACK option1 cwnd=min(ssthresh,max(FlightSize,SMSS)+SMSS). Lost-duplicate-ACK wire trace newreno_partial_ack_wire_timer_and_exit_boundaries polls to exhaustion: two fresh MSS at zero flight, one at residual one-MSS flight.
    //# In Section 3.2, step 3 above, it is noted that implementations should take measures to
    //# avoid a possible burst of data when leaving fast recovery, in case the amount of new
    //# data that the sender is eligible to send due to the new value of the congestion window
    //# is large.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-6
    //= type=test
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Controller assertions only, not wire retransmission or timer management.
    //# An implementation may want to use a separate flag to record whether or not it is
    //# presently in the fast recovery procedure.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-6
    //= type=test
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Controller assertions only, not wire retransmission or timer management.
    //# The use of the value of the duplicate acknowledgment counter for this purpose is not
    //# reliable, because it can be reset upon window updates and out-of- order
    //# acknowledgments.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-6
    //= type=test
    //= reason=No-SACK NewReno only; initial guard, literal partial deflation, wire repair and RTO have dedicated assertions, not a global enhanced-recovery claim. Controller assertions only, not wire retransmission or timer management.
    //# Entry into fast recovery is only possible when the Cumulative Acknowledgment field
    //# covers more than the state variable recover.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-6
    //= type=test
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Controller assertions only, not wire retransmission or timer management.
    //# Note that after cwnd is set based on the procedure for exiting fast recovery (Section
    //# 3.2, step 3), cwnd should not be updated until a further event occurs (e.g., arrival
    //# of an ack, or timeout) after this adjustment.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
    //= type=test
    //= reason=Non-ECE non-SACK Reno/NewReno fast entry: helper asserts cwnd=ssthresh+3SMSS (7000=4000+3000); wire test asserts SND.UNA retransmission. Negotiated SACK/RACK/PRR instead follow section4.3 modified recovery and do not use Reno inflation.
    //# The lost segment starting at SND.UNA MUST be retransmitted and cwnd set to ssthresh plus
    //# 3*SMSS.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
    //= type=test
    //= reason=Non-ECE non-SACK fast recovery only: helper fourth DupACK raises 7000 to 8000 at MSS1000; accepted ECE instead follows RFC3168 no-growth policy. Negotiated SACK/RACK/PRR do not artificially inflate cwnd; see section4.3 obligations.
    //# For each additional duplicate ACK received (after the third), cwnd MUST be incremented
    //# by SMSS.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-4.3
    //= type=test
    //= reason=Recommendation to employ multi-loss recovery: default NewReno handles partial ACKs; opt-in negotiated SACK repairs multiple holes. These tests evidence algorithm selection and multi-loss repair only, not every section4.3 general bound (TODOs remain).
    //# We RECOMMEND that TCP implementors employ some form of advanced loss recovery that can
    //# cope with multiple losses in a window of data. The algorithms detailed in [RFC3782] and
    //# [RFC3517] conform to the general principles outlined above. We note that while these are
    //# not the only two algorithms that conform to the above general principles these two
    //# algorithms have been vetted by the community and are currently on the Standards Track.
    fn newreno_partial_and_full_ack() {
        let mut c = cg(1_000, RecoveryAlgorithm::default());
        assert!(three_duplicates(&mut c, 8_000, Seq(8_000)) && (c.ssthresh(), c.cwnd()) == (4_000, 7_000));
        assert!(!c.on_duplicate_ack(Seq(1), 8_000, Seq(8_000), false) && c.cwnd() == 8_000);
        assert!(c.on_ack(Seq(2_000), 2_000, 6_000) && c.cwnd() == 7_000);
        assert!(c.on_ack(Seq(2_500), 500, 5_500) && c.cwnd() == 6_500);
        assert!(!c.on_duplicate_ack(Seq(1), 5_500, Seq(8_000), false) && c.cwnd() == 7_500);
        assert!(!c.on_ack(Seq(8_000), 5_500, 0) && (c.cwnd(), c.fast_recovery) == (2_000, false));
        assert!(!three_duplicates(&mut c, 4_000, Seq(12_000)));
        c.on_ack(Seq(8_001), 1, 3_999); assert!(three_duplicates(&mut c, 3_999, Seq(12_000)));
    }

    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= type=test
    //= reason=Exercises NewReno full-ACK Option (1) min(ssthresh, max(FlightSize, SMSS) + SMSS) across all regimes: FlightSize == 0 (2*SMSS), FlightSize == SMSS (2*SMSS), SMSS < FlightSize < ssthresh - SMSS (FlightSize + SMSS), and FlightSize + SMSS >= ssthresh (ssthresh), across normal and wrapping sequence numbers.
    //# If this ACK acknowledges all of the data up to and including
    //# recover, then the ACK acknowledges all the intermediate segments
    //# sent between the original transmission of the lost segment and
    //# the receipt of the third duplicate ACK.  Set cwnd to either (1)
    //# min (ssthresh, max(FlightSize, SMSS) + SMSS) or (2) ssthresh,
    //# where ssthresh is the value set when fast retransmit was entered,
    //# and where FlightSize in (1) is the amount of data presently
    //# outstanding.
    #[test]
    fn newreno_full_ack_option1_flight_regimes() {
        for base in [Seq(100), Seq(u32::MAX - 5_000)] {
            for (flight_after, expected_cwnd) in [
                (0u32, 2_000u32),
                (1_000, 2_000),
                (4_000, 5_000),
                (5_500, 6_500),
                (7_000, 8_000),
                (7_500, 8_000),
                (10_000, 8_000),
            ] {
                let mut c = Congestion::new(
                    1_000,
                    RecoveryAlgorithm::NewReno,
                    InitialWindow::Rfc5681,
                    base.wrapping_add(u32::MAX - 1),
                );
                let recover = base.wrapping_add(16_000);
                c.observe_ack(base);
                assert!(
                    (0..3).fold(false, |_, _| c.on_duplicate_ack(base, 16_000, recover, false))
                );
                assert_eq!((c.ssthresh(), c.cwnd(), c.in_fast_recovery()), (8_000, 11_000, true));
                assert!(!c.on_ack(recover, 16_000, flight_after));
                assert_eq!(
                    (c.cwnd(), c.ssthresh(), c.in_fast_recovery(), c.congestion_avoidance),
                    (expected_cwnd, 8_000, false, true)
                );
            }
        }
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
    //= type=test
    //# When the next ACK arrives that acknowledges previously
    //# unacknowledged data, a TCP MUST set cwnd to ssthresh (the value
    //# set in step 2).
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.2
    //= type=test
    //= reason=Checks selectable recovery exit and partial-ACK behavior, wraparound and conservative epoch guards; not comprehensive external-RFC verification.
    //# An endpoint MAY implement such alternative
    //# algorithms provided that the algorithms are conformant with the TCP
    //# specifications from the IETF Standards Track as described in RFC
    //# 2914, RFC 5033 [7], and RFC 8961 [15] (MAY-18).
    //= https://www.rfc-editor.org/rfc/rfc6582#section-1
    //= type=test
    //= reason=No-SACK NewReno only; initial guard, literal partial deflation, wire repair and RTO have dedicated assertions, not a global enhanced-recovery claim. Both algorithms and sequence wrap tested separately.
    //# This document applies to TCP connections that are unable to use the TCP Selective
    //# Acknowledgment (SACK) option, either because the option is not locally supported or
    //# because the TCP peer did not indicate a willingness to use SACK.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-2
    //= type=test
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Both algorithms and sequence wrap tested separately.
    //# When in fast recovery, this variable records the send sequence number that must be
    //# acknowledged before the fast recovery procedure is declared to be over.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= type=test
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Both algorithms and sequence wrap tested separately.
    //# If this ACK acknowledges all of the data up to and including recover, then the ACK
    //# acknowledges all the intermediate segments sent between the original transmission of
    //# the lost segment and the receipt of the third duplicate ACK. Set cwnd to either (1)
    //# min (ssthresh, max(FlightSize, SMSS) + SMSS) or (2) ssthresh, where ssthresh is the
    //# value set when fast retransmit was entered, and where FlightSize in (1) is the amount
    //# of data presently outstanding.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= type=test
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Both algorithms and sequence wrap tested separately.
    //# Exit the fast recovery procedure.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= type=test
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Both algorithms and sequence wrap tested separately.
    //# If this ACK does *not* acknowledge all of the data up to and including recover, then
    //# this is a partial ACK.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= type=test
    //= reason=NewReno partial ACK schedules retx_pending; committed output starts at snd_una. newreno_partial_ack_wire_timer_and_exit_boundaries asserts each missing sequence/payload, continued recovery and failed-output rollback, including wrap.
    //# In this case, retransmit the first unacknowledged segment.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= type=test
    //= reason=No-SACK NewReno only; initial guard, literal partial deflation, wire repair and RTO have dedicated assertions, not a global enhanced-recovery claim. Both algorithms and sequence wrap tested separately.
    //# Deflate the congestion window by the amount of new data acknowledged by the Cumulative
    //# Acknowledgment field. If the partial ACK acknowledges at least one SMSS of new data,
    //# then add back SMSS bytes to the congestion window.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= type=test
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Both algorithms and sequence wrap tested separately.
    //# Do not exit the fast recovery procedure (i.e., if any duplicate ACKs subsequently
    //# arrive, execute step 4 of Section 3.2 of [RFC5681]).
    //= https://www.rfc-editor.org/rfc/rfc6582#section-6
    //= type=test
    //= reason=Selected full-ACK option1 cwnd=min(ssthresh,max(FlightSize,SMSS)+SMSS). Lost-duplicate-ACK wire trace newreno_partial_ack_wire_timer_and_exit_boundaries polls to exhaustion: two fresh MSS at zero flight, one at residual one-MSS flight.
    //# In Section 3.2, step 3 above, it is noted that implementations should take measures to
    //# avoid a possible burst of data when leaving fast recovery, in case the amount of new
    //# data that the sender is eligible to send due to the new value of the congestion window
    //# is large.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-6
    //= type=test
    //= reason=No-SACK NewReno only; initial guard, literal partial deflation, wire repair and RTO have dedicated assertions, not a global enhanced-recovery claim. Both algorithms and sequence wrap tested separately.
    //# When updating the Cumulative Acknowledgment field outside of fast recovery, the state
    //# variable recover may also need to be updated in order to continue to permit possible
    //# entry into fast recovery (Section 3.2, step 2). This issue arises when an update of
    //# the Cumulative Acknowledgment field results in a sequence wraparound that affects the
    //# ordering between the Cumulative Acknowledgment field and the state variable recover.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-6
    //= type=test
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Both algorithms and sequence wrap tested separately.
    //# Note that after cwnd is set based on the procedure for exiting fast recovery (Section
    //# 3.2, step 3), cwnd should not be updated until a further event occurs (e.g., arrival
    //# of an ack, or timeout) after this adjustment.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
    //= type=test
    //= reason=RecoveryAlgorithm::Reno only, without negotiated SACK: on first advancing ACK sets cwnd=ssthresh; reno_and_newreno_recovery_exit explicitly asserts 4000 for partial and full Reno ACKs. NewReno/SACK/RACK/PRR use enhanced section4.3 recovery, not immediate Reno deflation.
    //# When the next ACK arrives that acknowledges previously unacknowledged data, a TCP MUST
    //# set cwnd to ssthresh (the value set in step 2).
    fn reno_and_newreno_recovery_exit() {
        assert_eq!(RecoveryAlgorithm::default(), RecoveryAlgorithm::NewReno);
        for alg in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
            for base in [Seq(0), Seq(u32::MAX - 3_999)] {
                for acked in [500, 2_000, 8_000, 9_000] {
                    let (end, mut c) = (base.wrapping_add(8_000), cg(1_000, alg));
                    assert!(three_duplicates(&mut c, 8_000, end) && !c.on_ack(base, 0, 8_000) && !c.on_ack(end.wrapping_add(1 << 31), 1, 8_000) && c.fast_recovery);
                    let (partial, stays) = (acked < 8_000, acked < 8_000 && alg == RecoveryAlgorithm::NewReno);
                    assert_eq!((c.on_ack(base.wrapping_add(acked), acked, 8_000u32.saturating_sub(acked)), c.fast_recovery), (stays, stays));
                    let exp = if alg == RecoveryAlgorithm::Reno { 4_000 } else if partial { 7_000 - acked + if acked >= 1_000 { 1_000 } else { 0 } } else { 2_000 };
                    assert_eq!((c.cwnd(), c.recover), (exp, (acked <= 8_000).then_some(end)));
                    if alg == RecoveryAlgorithm::Reno && partial {
                        assert!(!three_duplicates(&mut c, 6_000, end) && c.cwnd() == 4_000 && !c.on_ecn(end, 6_000, end));
                    }
                }
            }
        }
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.1
    //= type=test
    //= reason=No-SACK NewReno wire entry, partial-ACK continuation, full-ACK exit and active-recovery RTO exit are asserted by newreno_partial_ack_wire_timer_and_exit_boundaries. timeout_marker_boundaries_and_wrap asserts timeout marker replacement; initial guard and strict admission are asserted by newreno_initial_boundary_and_loss_epoch_are_distinct.
    //# The NewReno modification applies to the fast recovery procedure that begins when three
    //# duplicate ACKs are received and ends when either a retransmission timeout occurs or an
    //# ACK arrives that acknowledges all of the data up to and including the data that was
    //# outstanding when the fast recovery procedure began.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= type=test
    //= reason=No-SACK NewReno only; initial guard, literal partial deflation, wire repair and RTO have dedicated assertions, not a global enhanced-recovery claim. Timeout guard tested at ordinary and wrapping sequence boundaries.
    //# When the third duplicate ACK is received, the TCP sender first checks the value of
    //# recover to see if the Cumulative Acknowledgment field covers more than recover. If so,
    //# the value of recover is incremented to the value of the highest sequence number
    //# transmitted by the TCP so far. The TCP then enters fast retransmit (step 2 of Section
    //# 3.2 of [RFC5681]). If not, the TCP does not enter fast retransmit and does not reset
    //# ssthresh.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= type=test
    //= reason=on_timeout stores exclusive highest_sent and clears recovery; timeout_marker_boundaries_and_wrap directly asserts active flag clear and marker replacement. newreno_partial_ack_wire_timer_and_exit_boundaries asserts active wire RTO at exact expiry.
    //# After a retransmit timeout, record the highest sequence number transmitted in the
    //# variable recover, and exit the fast recovery procedure if applicable.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= type=test
    //= reason=No-SACK NewReno only; initial guard, literal partial deflation, wire repair and RTO have dedicated assertions, not a global enhanced-recovery claim. Timeout guard tested at ordinary and wrapping sequence boundaries.
    //# Because the acknowledgment field contains the sequence number that the sender next
    //# expects to receive, the acknowledgment "ack_number" covers more than recover when
    //# ack_number - 1 > recover; i.e., at least one byte more of data is acknowledged beyond
    //# the highest byte that was outstanding when fast retransmit was last entered.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-4
    //= type=test
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Timeout guard tested at ordinary and wrapping sequence boundaries.
    //# After each retransmit timeout, the highest sequence number transmitted so far is
    //# recorded in the variable recover.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-4
    //= type=test
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Timeout guard tested at ordinary and wrapping sequence boundaries.
    //# For a TCP sender that implements the algorithm specified in Section 3.2 of this
    //# document, the sender does not infer a packet drop from duplicate acknowledgments in
    //# this scenario. As always, the retransmit timer is the backup mechanism for inferring
    //# packet loss in this case.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-6
    //= type=test
    //= reason=No-SACK NewReno only; initial guard, literal partial deflation, wire repair and RTO have dedicated assertions, not a global enhanced-recovery claim. Timeout guard tested at ordinary and wrapping sequence boundaries.
    //# Entry into fast recovery is only possible when the Cumulative Acknowledgment field
    //# covers more than the state variable recover.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-6
    //= type=test
    //= reason=No-SACK NewReno only; initial guard, literal partial deflation, wire repair and RTO have dedicated assertions, not a global enhanced-recovery claim. Timeout guard tested at ordinary and wrapping sequence boundaries.
    //# When updating the Cumulative Acknowledgment field outside of fast recovery, the state
    //# variable recover may also need to be updated in order to continue to permit possible
    //# entry into fast recovery (Section 3.2, step 2). This issue arises when an update of
    //# the Cumulative Acknowledgment field results in a sequence wraparound that affects the
    //# ordering between the Cumulative Acknowledgment field and the state variable recover.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-6
    //= type=test
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Timeout guard tested at ordinary and wrapping sequence boundaries.
    //# When three or more duplicate acknowledgments are received, the Cumulative
    //# Acknowledgment field doesn't cover more than recover, and a new fast recovery is not
    //# invoked, the sender should follow the guidance in Section 4.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= type=test
    //= reason=on_timeout halves supplied FlightSize with two-MSS floor on first timeout; repeated same-segment timeout keeps threshold. Helper asserts 10000 flight -> 5000 threshold, repeat at flight=2000 -> unchanged 5000; minimum floor separately asserted by sack_timeout_boundary_and_cancel_preserve_epoch. ECN sharing is a separate RFC3168 policy.
    //# When a TCP sender detects segment loss using the retransmission timer and the given
    //# segment has not yet been resent by way of the retransmission timer, the value of
    //# ssthresh MUST be set to no more than the value given in equation (4):
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= type=test
    //= reason=Threshold helper uses actual eligible flight /2 with two-MSS minimum; timeout vectors assert 10000->5000 and SACK boundary vectors assert floor. Limited Transmit exclusion is caller-owned and separately evidenced.
    //# ssthresh = max (FlightSize / 2, 2*SMSS) (4)
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= type=test
    //= reason=Repeated RTO for the same outstanding head retains ssthresh; timeout_marker_boundaries_and_wrap asserts threshold remains5000 after smaller-flight second timeout and resets for a new acknowledged flight. Caller timer/encode atomicity is separate.
    //# On the other hand, when a TCP sender detects segment loss using the retransmission timer
    //# and the given segment has already been retransmitted by way of the retransmission timer
    //# at least once, the value of ssthresh is held constant.
    fn timeout_marker_boundaries_and_wrap() {
        for alg in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
            for end in [Seq(10_000), Seq(0), Seq(u32::MAX)] {
                let mut c = cg(1_000, alg);
                c.on_timeout(10_000, end); assert_eq!((c.cwnd(), c.ssthresh()), (1_000, 5_000));
                c.on_timeout(2_000, end); assert!(c.ssthresh() == 5_000 && !three_duplicates(&mut c, 10_000, end));
                for (ack, fl) in [(end.wrapping_add(u32::MAX), 1), (end, 4_000)] {
                    c.on_ack(ack, 1, fl); assert!(!three_duplicates(&mut c, 4_000, end.wrapping_add(4_000)));
                }
                c.on_ack(end.wrapping_add(1), 1, 3_999); assert!(three_duplicates(&mut c, 3_999, end.wrapping_add(4_000)));
                assert_eq!((c.on_ack(end.wrapping_add(1_001), 1_000, 2_999), c.on_ack(end.wrapping_add(4_000), 2_999, 0)), (alg == RecoveryAlgorithm::NewReno, false));
                c.on_timeout(8_000, end.wrapping_add(8_000)); assert_eq!(c.ssthresh(), 4_000);
                c.on_ack(end.wrapping_add(8_001), 1, 7_999); assert!(three_duplicates(&mut c, 7_999, end.wrapping_add(16_000)) && c.fast_recovery);
                let new_end = end.wrapping_add(20_000);
                c.on_timeout(11_999, new_end); assert_eq!((c.fast_recovery, c.recover, c.cwnd()), (false, Some(new_end), 1_000));
            }
        }
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc5681#section-4.1
    //= type=test
    //= reason=restart_after_idle sets min(cwnd,selected IW), never increases a reduced cwnd; both algorithm choices assert reduced and grown values. iw10_transmit_idle_restart_and_data_rto covers the last-data idle trigger; default_initial_window_piecewise_boundaries and initial_window_uses_negotiated_effective_mss cover default IW calculation.
    //# For the purposes of this standard, we define RW = min(IW,cwnd).
    fn mss_idle_reset_and_saturation() {
        for alg in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
            let mut c = cg(1_000, alg);
            c.on_ack(Seq(1_000), 1_000, 0); c.set_mss(500); assert_eq!(c.cwnd(), 2_500);
            c.restart_after_idle(c.initial_window()); assert_eq!(c.cwnd(), 2_000);
            c.on_timeout(10_000, Seq(10_000)); c.restart_after_idle(c.initial_window()); assert_eq!(c.cwnd(), 500);
            c.set_mss(1_000); assert_eq!(c.cwnd(), 1_000);
            let mut c = cg(u32::MAX, alg);
            assert_eq!(c.cwnd(), MAX_WINDOW);
            c.on_ack(Seq(1), u32::MAX, u32::MAX); assert!(c.cwnd() == MAX_WINDOW && three_duplicates(&mut c, u32::MAX, Seq(10)));
            c.on_duplicate_ack(Seq(1), u32::MAX, Seq(10), false); assert_eq!((c.cwnd(), c.ssthresh()), (MAX_WINDOW, MAX_WINDOW));
            c.set_mss(u32::MAX); c.on_timeout(u32::MAX, Seq(10)); assert_eq!((c.cwnd(), c.ssthresh()), (MAX_WINDOW, MAX_WINDOW));
            let mut c = cg(1_000, alg);
            for _ in 0..2 { c.on_duplicate_ack(Seq(1), 4_000, Seq(4_000), false); }
            c.reset_duplicate_acks(); assert!(three_duplicates(&mut c, 4_000, Seq(4_000)));
        }
    }

    #[test] #[should_panic] fn zero_mss_rejected() { cg(0, RecoveryAlgorithm::default()); }
    #[test] #[should_panic] fn zero_mss_update_rejected() { cg(1_000, RecoveryAlgorithm::default()).set_mss(0); }

    #[test]
    fn ecn_retransmission_loss_and_ack_boundaries_wrap() {
        for alg in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
            for base in [Seq(100), Seq(u32::MAX - 12_499)] {
                for acked_retx in [0, 500, 1000] {
                    let (end, mut c) = (base.wrapping_add(16_000), cg(1000, alg));
                    assert!(c.on_ecn(base, 16_000, end) && c.ssthresh() == 8000 && three_duplicates(&mut c, 16_000, end));
                    c.on_retransmit(base.wrapping_add(1000));
                    assert_eq!(c.on_ack(base.wrapping_add(12_000), 12_000, 4000), alg == RecoveryAlgorithm::NewReno);
                    c.on_retransmit(base.wrapping_add(13_000)); c.on_retransmit(base.wrapping_add(12_500));
                    if acked_retx != 0 {
                        assert_eq!(c.on_ack(base.wrapping_add(12_000 + acked_retx), acked_retx, 4000 - acked_retx), alg == RecoveryAlgorithm::NewReno);
                    }
                    let t = if acked_retx == 1000 { 8000 } else { 2000 };
                    c.on_timeout(4000 - acked_retx, end); assert_eq!(c.ssthresh(), t);
                    c.on_timeout(4000 - acked_retx, end); assert_eq!(c.ssthresh(), t);
                }
            }
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc3168#section-5
    //= type=test
    //= reason=TCP sender reduction only: helper asserts cwnd/threshold reduction, mixed loss/ECN epoch and no duplicate response; connection asserts repeated ECE and no ECN-driven retransmission. Generic non-TCP transports are not provided.
    //# Upon the receipt by an ECN-Capable transport of a single CE packet,
    //# the congestion control algorithms followed at the end-systems MUST be
    //# essentially the same as the congestion control response to a *single*
    //# dropped packet.

    //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
    //= type=test
    //= reason=Negotiated non-SACK Reno/NewReno: ecn_duplicate_and_advancing_ack_growth_boundaries asserts entry/later duplicate-ECE suppression and advancing/non-ECE contrasts; ecn_duplicate_entry_below_threshold_and_covering_ack_exit traces successive reductions to cwnd<ssthresh, capped ECE entry and covering-ECE exit, normal non-ECE exit and preserved wire retransmission. No general inherited recovery-compliance claim.
    //# The sending
    //# TCP SHOULD NOT increase the congestion window in response to the
    //# receipt of an ECN-Echo ACK packet.

    //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
    //= type=test
    //= reason=Reno/NewReno helper epoch/threshold assertions plus connection emitted-retransmission-versus-pending-loss RTO assertions. No router congestion-detection claim.
    //# TCP should not react to congestion indications more than once every window of data (or more loosely, more than once every round-trip time). That is, the TCP sender's congestion window should be reduced only once in response to a series of dropped and/or CE packets from a single window of data. In addition, the TCP source should not decrease the slow-start threshold, ssthresh, if it has been decreased within the last round trip time. However, if any retransmitted packets are dropped, then this is interpreted by the source TCP as a new instance of congestion.

    //= https://www.rfc-editor.org/rfc/rfc3168#section-5
    //= type=test
    //= reason=Original-flight reduction epoch assertions combine ECN and actual loss; retransmission loss remains a new event, as refined in section 6.1.2.
    //# An additional goal is that the end-systems should react to congestion at most once per window of data (i.e., at most once per round-trip time), to avoid reacting multiple times to multiple indications of congestion within a round-trip time.

    //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
    //= type=test
    //= reason=Congestion helper asserts cwnd/threshold values after eligible ECN and mixed-loss epochs; one-MSS timer rate reduction is separately audited.
    //# That is, the TCP source halves the congestion window "cwnd" and reduces the slow start threshold "ssthresh".

    //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
    //= type=test
    //# The indication of congestion should be treated just as a congestion loss in non-ECN-Capable TCP.
    #[test]
    fn ecn_loss_recovery_shares_reduction_but_not_retransmission() {
        for alg in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
            for base in [Seq(0), Seq(u32::MAX - 3_999)] {
                let (end, mut c) = (base.wrapping_add(4_000), cg(1_000, alg));
                assert!(c.on_ecn(base, 4_000, end) && (c.cwnd(), c.ssthresh()) == (2_000, 2_000) && !c.on_ecn(end, 4_000, end));
                assert!(three_duplicates(&mut c, 2_000, end) && c.ssthresh() == 2_000 && !c.on_ecn(base, 2_000, end));
                assert_eq!((c.on_ack_with_ecn(base.wrapping_add(1_000), 1_000, 1_000, true, None), c.on_ack_with_ecn(end, 1_000, 0, true, None), c.fast_recovery), (alg == RecoveryAlgorithm::NewReno, false, false));
                assert!(!c.on_ecn(end, 2_000, end) && c.on_ecn(end.wrapping_add(1), 2_000, end.wrapping_add(2_000)));
                for ecn_first in [false, true] {
                    let mut c = cg(1_000, alg);
                    assert!(if ecn_first { c.on_ecn(base, 8_000, end) } else { three_duplicates(&mut c, 8_000, end) });
                    let t = c.ssthresh();
                    if !ecn_first { assert!(!c.on_ecn(end, 8_000, end) && c.ssthresh() == t); }
                    c.on_timeout(2_000, end);
                    assert_eq!(c.cwnd(), 1_000);
                    if ecn_first { assert_eq!(c.ssthresh(), t); } else { assert!(!c.on_ecn(end, 2_000, end)); }
                }
            }
        }
    }

    #[test]
    fn hystart_suppressed_ack_does_not_supply_the_next_acks_sample() {
        let mut c = cg_iw(1000, RecoveryAlgorithm::NewReno, InitialWindow::Iw10, Seq(0)).with_congestion(CongestionAlgorithm::Cubic, CallerTimebase::default());
        let (end, sampled) = (Seq(8001), StartupAck { rtt: Some(100), snd_nxt: Seq(8001), paced: false });
        c.on_ack_with_ecn(Seq(1001), 1000, 7000, true, Some(sampled)); assert_eq!(c.startup_state(), Some((0, None, 0, None)));
        c.on_ack_with_ecn(Seq(2001), 1000, 6000, false, Some(StartupAck { rtt: None, ..sampled })); assert_eq!(c.startup_state(), Some((0, None, 0, Some(end))));
        c.on_ack_with_ecn(Seq(3001), 1000, 5000, false, Some(sampled)); assert_eq!(c.startup_state(), Some((1, None, 0, Some(end))));
    }

    #[test]
    fn fast_path_sync_hystart_single_round_sets_css_baseline() {
        let mut c = cg_iw(1000, RecoveryAlgorithm::NewReno, InitialWindow::Iw10, Seq(0))
            .with_congestion(CongestionAlgorithm::Cubic, CallerTimebase::default());
        c.on_startup_sent(Seq(1001), false);
        c.fast_path_sync_hystart_single_round(10_000, Some(10_000), Seq(1001), 10_000);
        let full = c.test_hystart_full().unwrap();
        assert_eq!((full.1, full.2), (None, Some(10_000)));
        let end = Seq(10_001);
        for i in 1..=8u32 {
            let ack = Seq(1001 + i * 1000);
            let ctx = StartupAck { rtt: Some(20_000), snd_nxt: end, paced: false };
            c.on_ack_with_ecn(ack, 1000, 9000 - i * 1000, false, Some(ctx));
        }
        assert_eq!(c.startup_state().unwrap().1, Some(20_000));
    }
}

#[cfg(test)]
mod cubic_tests;
