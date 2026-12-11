use core::cmp::Ordering;

use crate::{
    connection::CallerTimebase,
    cubic::Cubic,
    hystart::{HyStart, StartupAck},
    seq::Seq,
};

const MIN_RTO: u64 = 1_000_000;
pub(crate) const MAX_RTO: u64 = 60_000_000;
const MAX_WINDOW: u32 = 0x7fff_ffff;

#[derive(Clone, Debug)]
pub(crate) struct RttEstimator {
    srtt: Option<u64>,
    variance: u64,
    rto: u64,
    minimum: u64,
    resolution: u64,
    maximum: u64,
}

// Partial evidence: estimator arithmetic and bounded backoff only. The connection selects
// unambiguous samples (Karn), manages timers, and retransmits; this helper alone does not
// establish RFC 6298 conformance.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.1
//# The RTO MUST be computed according to the algorithm in [10], including Karn's algorithm
//# for taking RTT samples (MUST-18).
// floor((old * (2^SHIFT - 1) + sample) / 2^SHIFT) with full clock
// range. The signed difference needs 65 bits. Its arithmetic shift rounds
// toward minus infinity, including for a sample just below the old value.
#[inline]
fn smooth<const SHIFT: u32>(old: u64, sample: u64) -> u64 {
    let delta = i128::from(sample) - i128::from(old);
    (i128::from(old) + (delta >> SHIFT)) as u64
}

impl RttEstimator {
    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= reason=Initial estimator RTO is MIN_RTO regardless of configured sampled minimum.
    //# (2.1) Until a round-trip time (RTT) measurement has been made for a segment sent
    //# between the sender and receiver, the sender SHOULD set RTO <- 1 second, though the
    //# "backing off" on repeated retransmission discussed in (5.5) still applies.
    #[cfg(test)]
    pub(crate) fn new(minimum: u64) -> Self {
        Self::with_timebase(minimum, CallerTimebase::default())
    }

    pub(crate) fn with_timebase(minimum: u64, timebase: CallerTimebase) -> Self {
        assert!((1..=MAX_RTO).contains(&minimum));
        Self {
            minimum: timebase.ticks_from_us(minimum),
            resolution: timebase.ticks_from_us(1_000),
            maximum: timebase.ticks_from_us(MAX_RTO),
            srtt: None,
            variance: 0,
            rto: timebase.ticks_from_us(MIN_RTO),
        }
    }

    pub(crate) fn srtt(&self) -> Option<u64> {
        self.srtt
    }

    pub(crate) fn variance(&self) -> u64 {
        self.variance
    }

    pub(crate) fn rto(&self) -> u64 {
        self.rto
    }

    // The caller excludes ambiguous retransmission samples (Karn's algorithm).
    // G=1000us is conservative RTO policy padding, not a declaration or measurement
    // of the physical clock resolution. Samples/averages retain caller ticks.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-1
    //= reason=Estimator evidence for default/configured >=1s floors; G=1000us, K=4, alpha=1/8, beta=1/4. Explicit subsecond Linux compatibility is a scoped SHOULD departure, not universal MUST conformance; connection sampling/timer evidence is separate.
    //# However, a TCP MUST NOT be more aggressive than the following algorithms allow.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= reason=RTT estimator only; integer caller ticks with G=1000us, K=4, alpha=1/8, beta=1/4; caller sampling and timer lifecycle audited separately.
    //# (2.2) When the first RTT measurement R is made, the host MUST set
    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= reason=RTT estimator only; integer caller ticks with G=1000us, K=4, alpha=1/8, beta=1/4; caller sampling and timer lifecycle audited separately.
    //# (2.3) When a subsequent RTT measurement R' is made, a host MUST set
    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= reason=RTT estimator only; integer caller ticks with G=1000us, K=4, alpha=1/8, beta=1/4; caller sampling and timer lifecycle audited separately.
    //# That is, updating RTTVAR and SRTT MUST be computed in the above order.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= reason=RTT estimator only; integer caller ticks with G=1000us, K=4, alpha=1/8, beta=1/4; caller sampling and timer lifecycle audited separately.
    //# The above SHOULD be computed using alpha=1/8 and beta=1/4 (as suggested in [JK88]).
    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= reason=RTT estimator only; integer caller ticks with G=1000us, K=4, alpha=1/8, beta=1/4; caller sampling and timer lifecycle audited separately.
    //# After the computation, a host MUST update RTO <- SRTT + max (G, K*RTTVAR)
    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= reason=Estimator evidence for default/configured >=1s floors; G=1000us, K=4, alpha=1/8, beta=1/4. Explicit subsecond Linux compatibility is a scoped SHOULD departure, not universal MUST conformance; connection sampling/timer evidence is separate.
    //# (2.4) Whenever RTO is computed, if it is less than 1 second, then the RTO SHOULD be
    //# rounded up to 1 second.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= reason=RTT estimator only; integer caller ticks with G=1000us, K=4, alpha=1/8, beta=1/4; caller sampling and timer lifecycle audited separately.
    //# (2.5) A maximum value MAY be placed on RTO provided it is at least 60 seconds.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-4
    //= reason=RTT estimator only; integer caller ticks with G=1000us, K=4, alpha=1/8, beta=1/4; caller sampling and timer lifecycle audited separately.
    //# However, if the K*RTTVAR term in the RTO calculation equals zero, the variance term
    //# MUST be rounded to G seconds (i.e., use the equation given in step 2.3).
    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= reason=RTT estimator only; integer caller ticks with G=1000us, K=4, alpha=1/8, beta=1/4; caller sampling and timer lifecycle audited separately.
    //# To compute the current RTO, a TCP sender maintains two state variables, SRTT (smoothed
    //# round-trip time) and RTTVAR (round-trip time variation). In addition, we assume a
    //# clock granularity of G seconds.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= reason=RTT estimator only; integer caller ticks with G=1000us, K=4, alpha=1/8, beta=1/4; caller sampling and timer lifecycle audited separately.
    //# SRTT <- R RTTVAR <- R/2 RTO <- SRTT + max (G, K*RTTVAR) where K = 4.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= reason=RTT estimator only; integer caller ticks with G=1000us, K=4, alpha=1/8, beta=1/4; caller sampling and timer lifecycle audited separately.
    //# RTTVAR <- (1 - beta) * RTTVAR + beta * |SRTT - R'| SRTT <- (1 - alpha) * SRTT + alpha
    //# * R'
    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= reason=RTT estimator only; integer caller ticks with G=1000us, K=4, alpha=1/8, beta=1/4; caller sampling and timer lifecycle audited separately.
    //# The value of SRTT used in the update to RTTVAR is its value before updating SRTT
    //# itself using the second assignment.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-5
    //= reason=RTT estimator only; integer caller ticks with G=1000us, K=4, alpha=1/8, beta=1/4; caller sampling and timer lifecycle audited separately.
    //# Note that after retransmitting, once a new RTT measurement is obtained (which can only
    //# happen when new data has been sent and acknowledged), the computations outlined in
    //# Section 2 are performed, including the computation of RTO, which may result in
    //# "collapsing" RTO back down after it has been subject to exponential back off (rule
    //# 5.5).
    pub(crate) fn sample(&mut self, rtt_ticks: u64) {
        let srtt = match self.srtt {
            None => {
                self.variance = rtt_ticks / 2;
                rtt_ticks
            }
            Some(old) => {
                self.variance = smooth::<2>(self.variance, old.abs_diff(rtt_ticks));
                smooth::<3>(old, rtt_ticks)
            }
        };
        self.srtt = Some(srtt);
        self.rto = srtt
            .saturating_add(self.variance.saturating_mul(4).max(self.resolution))
            .clamp(self.minimum, self.maximum);
    }

    // Partial evidence: exponential RTO backoff only; congestion-window algorithms are in
    // Congestion and timer orchestration is in the connection.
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
    pub(crate) fn backoff(&mut self) {
        self.rto = self.rto.saturating_mul(2).min(self.maximum);
    }

    /// Synchronize RFC 6298 estimator state computed on the 1-CL RPC fast path
    /// back into the general `RttEstimator` on fast-path exit, recomputing
    /// exact RTO directly from `srtt_ticks` and `variance_ticks` (zero 16 us
    /// quantization error).
    pub(crate) fn sync_from_fast(&mut self, srtt_ticks: u64, variance_ticks: u64) {
        self.srtt = Some(srtt_ticks);
        self.variance = variance_ticks;
        self.rto = srtt_ticks
            .saturating_add(variance_ticks.saturating_mul(4).max(self.resolution))
            .clamp(self.minimum, self.maximum);
    }
}

// Fast recovery behavior; both choices share slow start and congestion avoidance.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.2
//= reason=Selectable RFC 5681 Reno-style and RFC 6582 NewReno recovery with shared conservative congestion and ECN guards; not a whole external-RFC compliance claim.
//# An endpoint MAY implement such alternative
//# algorithms provided that the algorithms are conformant with the TCP
//# specifications from the IETF Standards Track as described in RFC
//# 2914, RFC 5033 [7], and RFC 8961 [15] (MAY-18).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum RecoveryAlgorithm {
    // RFC 5681 recovery, retaining conservative recovery/ECN epoch guards.
    Reno,
    // RFC 6582 partial-ACK recovery (the default).
    #[default]
    NewReno,
}

// Congestion growth/backoff selection is independent of fast recovery.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum CongestionAlgorithm {
    // Existing RFC 5681-compatible byte-counted growth and half-flight backoff.
    #[default]
    Reno,
    // RFC 9438 CUBIC, C=0.4, beta=0.7, with fast convergence.
    Cubic,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum InitialWindow {
    #[default]
    Rfc5681,
    // Experimental RFC 6928 initial/restart window; loss windows stay one MSS.
    Iw10,
}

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
            Self::Rfc5681 => {
                let segments = if mss > 2_190 {
                    2
                } else if mss > 1_095 {
                    3
                } else {
                    4
                };
                mss.saturating_mul(segments)
            }
            Self::Iw10 => mss
                .saturating_mul(10)
                .min(mss.saturating_mul(2).max(14_600)),
        }
        .min(MAX_WINDOW)
    }
}

// Repair admission is provisional; logical congestion state is never rolled back.
#[derive(Clone, Copy, Debug)]
struct ProbeResponse {
    start: Seq,
    window: u32,
    target: u32,
}

// Hot congestion state first so established ACK and output checks touch the
// leading line without loading cold recovery or HyStart history.
#[derive(Clone, Debug)]
pub(crate) struct Congestion {
    cwnd: u32,
    ssthresh: u32,
    mss: u32,
    acknowledged: u64,
    algorithm: RecoveryAlgorithm,
    initial_window: InitialWindow,
    initial_ack_heuristic: bool,
    congestion_avoidance: bool,
    fast_recovery: bool,
    sack_recovery: bool,
    timeout_retransmitted: bool,
    duplicate_acks: u8,
    // Exclusive SND.NXT, not the inclusive highest byte used in RFC 6582.
    recover: Option<Seq>,
    initial_recover: Option<Seq>,
    ecn_end: Option<Seq>,
    // TLP repair reduces congestion without starting recovery. This epoch
    // shares that reduction with later original losses, never bars recovery.
    tlp_reduction_end: Option<Seq>,
    // Exclusive end of successfully emitted, still-unacknowledged retransmissions.
    retransmitted_end: Option<Seq>,
    // RFC 6582 section 4.1: actual consecutive cumulative ACK edges, not
    // duplicate ACKs or an invented zero-based history.
    ack_history: Option<(Seq, Seq)>,
    // ECN PRR keeps logical cwnd separate from temporary admission.
    ecn_prr: Option<(Seq, u32)>,
    probe_response: Option<ProbeResponse>,
    cubic: Option<Cubic>,
    hystart: Option<HyStart>,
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
    pub(crate) fn new(
        mss: u32,
        algorithm: RecoveryAlgorithm,
        initial_window: InitialWindow,
        iss: Seq,
    ) -> Self {
        assert!(mss > 0);
        let mss = mss.min(MAX_WINDOW);
        Self {
            algorithm,
            cubic: None,
            hystart: None,
            initial_window,
            mss,
            cwnd: initial_window.bytes(mss),
            ssthresh: MAX_WINDOW,
            acknowledged: 0,
            duplicate_acks: 0,
            recover: None,
            // RFC6582 inclusive ISS is represented by exclusive ISS+1.
            // Unlike a loss epoch, this guard applies only to NewReno.
            initial_recover: Some(iss.wrapping_add(1)),
            ack_history: None,
            initial_ack_heuristic: true,
            congestion_avoidance: false,
            fast_recovery: false,
            sack_recovery: false,
            ecn_end: None,
            ecn_prr: None,
            tlp_reduction_end: None,
            timeout_retransmitted: false,
            retransmitted_end: None,
            probe_response: None,
        }
    }

    #[inline]
    pub(crate) fn hystart_active(&self) -> bool {
        self.hystart.is_some() && !self.congestion_avoidance && self.cwnd <= self.ssthresh
    }

    #[inline]
    pub(crate) fn in_congestion_avoidance(&self) -> bool {
        self.congestion_avoidance || self.cwnd > self.ssthresh
    }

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
    pub(crate) fn with_congestion(
        mut self,
        algorithm: CongestionAlgorithm,
        timebase: CallerTimebase,
    ) -> Self {
        self.cubic = match algorithm {
            CongestionAlgorithm::Reno => None,
            CongestionAlgorithm::Cubic => Some(Cubic::new(timebase)),
        };
        self.hystart = self.cubic.as_ref().map(|_| HyStart::default());
        self
    }

    pub(crate) fn with_cubic_hystart(mut self, enabled: bool) -> Self {
        if !enabled {
            self.hystart = None;
        }
        self
    }

    pub(crate) fn with_cubic_fast_convergence(mut self, enabled: bool) -> Self {
        if let Some(cubic) = &mut self.cubic {
            cubic.fast_convergence = enabled;
        }
        self
    }

    #[cfg(test)]
    pub(crate) fn startup_state(&self) -> Option<(u8, Option<u64>, u8, Option<Seq>)> {
        self.hystart.as_ref().map(HyStart::test_state)
    }

    pub(crate) fn on_startup_sent(&mut self, end: Seq, paced: bool) {
        if let Some(hystart) = &mut self.hystart {
            hystart.sent(end, paced);
        }
    }

    pub(crate) fn has_hystart(&self) -> bool {
        self.hystart.is_some()
    }

    #[inline]
    pub(crate) fn is_cubic(&self) -> bool {
        self.cubic.is_some()
    }

    #[inline]
    pub(crate) fn hystart_in_round_or_css(&self) -> bool {
        self.hystart.as_ref().is_some_and(HyStart::in_round_or_css)
    }

    /// Synchronize a single-flight fast-path RPC round (`ack == snd_nxt`,
    /// non-cwnd-limited) into HyStart++ and CUBIC so fast-path exit preserves
    /// exact normal-path `HyStart` state (`last_min`, `unpaced_end`) and
    /// CUBIC's app-limited epoch pause.
    pub(crate) fn fast_path_sync_hystart_single_round(
        &mut self,
        now: u64,
        srtt: Option<u64>,
        ack: Seq,
        rtt_ticks: u64,
    ) {
        if let Some(cubic) = &mut self.cubic {
            cubic.prepare_ack(now, srtt, ack, 0, false);
            if !self.congestion_avoidance
                && self.cwnd <= self.ssthresh
                && let Some(hystart) = &mut self.hystart
            {
                let finished = hystart.finish_single_ack_round(ack, Some(rtt_ticks));
                debug_assert!(finished);
            }
            cubic.ack_flight(0, self.cwnd);
        }
    }

    #[cfg(test)]
    #[allow(clippy::type_complexity)]
    pub(crate) fn test_hystart_full(
        &self,
    ) -> Option<(
        Option<Seq>,
        Option<Seq>,
        Option<u64>,
        Option<u64>,
        u8,
        Option<u64>,
        u8,
        u8,
    )> {
        self.hystart.as_ref().map(HyStart::test_full_state)
    }

    // Caller invokes only after committed data output and SND.NXT accounting.
    pub(crate) fn on_data_sent(&mut self, now: u64, flight: u32, end: Seq, cwnd_limited: bool) {
        let recovery = self.in_recovery() || self.ecn_prr.is_some();
        if let Some(cubic) = &mut self.cubic {
            cubic.sent(now, flight, self.cwnd, end, recovery, cwnd_limited);
        }
    }

    // Validated cumulative ACK, with the freshly updated smoothed RTT in
    // caller ticks. Reno deliberately does not consume the timing context.
    pub(crate) fn prepare_ack(
        &mut self,
        now: u64,
        rtt: Option<u64>,
        ack: Seq,
        acked: u32,
        send_window: u32,
    ) {
        if let Some(cubic) = &mut self.cubic {
            cubic.prepare_ack(now, rtt, ack, acked, send_window >= self.cwnd);
        }
    }

    pub(crate) fn growth_prefix(&self, start: Seq, bytes: u32) -> u32 {
        self.cubic
            .as_ref()
            .map_or(0, |c| c.growth_prefix(start, bytes))
    }

    // Conservative CUBIC growth policy: earlier out-of-order delivery does not
    // earn deferred growth on its later cumulative ACK. Recovery still consumes
    // the complete cumulative advance and keeps its own delivery accounting.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3
    //= reason=Limited Transmit reordering controls preserve cwnd on duplicate ACKs and reduce only subsequent CUBIC growth credit; ordinary delayed ACKs retain their full byte credit. No retransmission/admission allowance is increased.
    //# In some situations, it may be
    //# beneficial for a TCP sender to be more conservative than the
    //# algorithms allow;
    pub(crate) fn discount_ack_growth(&mut self, bytes: u32) {
        if let Some(cubic) = &mut self.cubic {
            cubic.discount_ack_growth(bytes);
        }
    }

    pub(crate) fn observe_startup_ack(&mut self, ack: Seq, context: StartupAck) {
        if !self.congestion_avoidance
            && self.cwnd <= self.ssthresh
            && let (Some(hystart), Some(cubic)) = (&mut self.hystart, &self.cubic)
        {
            // SACK-only delivery has fresh timing but no cumulative growth.
            hystart.ack(ack, context, 0, self.mss, cubic.timebase());
        }
    }

    pub(crate) fn on_window_update(&mut self, now: u64, window: u32) {
        if window < self.cwnd
            && let Some(cubic) = &mut self.cubic
        {
            cubic.receiver_limited(now);
        }
    }

    pub(crate) fn initial_window(&self) -> u32 {
        self.initial_window.bytes(self.mss)
    }

    // SYN negotiation selects the byte bound anew; path changes preserve segment counts.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.1
    //= reason=Default RFC5681 SYN timeout selects one effective MSS; opt-in IW10 reduction is triggered by more than one committed retry, not merely the first timeout.
    //# Further, if the SYN or SYN/ACK is lost, the initial window used by a sender after a
    //# correctly transmitted SYN MUST be one segment consisting of at most SMSS bytes.
    pub(crate) fn set_initial_mss(&mut self, mss: u32, syn_timed_out: bool) {
        self.set_mss(mss);
        self.cwnd = if syn_timed_out {
            self.mss
        } else {
            self.initial_window()
        };
    }

    pub(crate) fn prr_window(&mut self, window: u32) {
        if let Some(response) = &mut self.probe_response {
            response.window = window.min(MAX_WINDOW);
        } else if let Some((_, admission)) = &mut self.ecn_prr {
            *admission = window.min(MAX_WINDOW);
        } else {
            self.cwnd = window.min(MAX_WINDOW);
        }
    }

    // ECN uses optional PRR only when its logical target equals ssthresh.
    pub(crate) fn recovery_target(&self) -> u32 {
        self.probe_response.map_or(self.ssthresh, |p| p.target)
    }

    pub(crate) fn unsuppressed_cwnd(&self) -> u32 {
        self.cwnd
    }

    pub(crate) fn pending_probe_response(&self) -> Option<Seq> {
        self.probe_response.map(|p| p.start)
    }

    // Same repair admission/PRR target as normal loss, but no congestion event
    // is delivered to Reno/CUBIC unless isolation is disproved. This also avoids
    // revoking banked PRR credit or replaying delivery when committing the event.
    fn begin_probe_response(&mut self, start: Seq, flight: u32) {
        self.probe_response = Some(ProbeResponse {
            start,
            window: self.cwnd,
            target: self.loss_target(flight),
        });
    }

    pub(crate) fn commit_probe_response(&mut self) {
        if let Some(response) = self.probe_response.take() {
            self.hystart = None;
            if let Some(cubic) = &mut self.cubic {
                cubic.congestion(self.cwnd);
            }
            self.congestion_avoidance = true;
            self.ssthresh = response.target;
            self.cwnd = response.window;
            self.acknowledged = 0;
        }
    }

    pub(crate) fn suppress_probe_response(&mut self, start: Seq) {
        if self.pending_probe_response() == Some(start) {
            // Drop only the repair admission constraint. The logical window
            // has independently followed MSS decreases throughout recovery.
            self.probe_response = None;
        }
    }

    pub(crate) fn start_ecn_prr(
        &mut self,
        end: Seq,
        flight: u32,
        target: u32,
        target_mss: u32,
    ) -> bool {
        debug_assert!(self.cubic.is_some() && !self.in_recovery());
        // accept_ack may roll back PMTU verification before loss recovery exits.
        // Carry the reduced target in its original MSS units, not a stale byte
        // window or the loss-exit admission. Match set_mss's decrease and floor;
        // an upward path-MSS change must not inflate the saved byte target.
        self.cwnd = if self.mss < target_mss {
            ((u64::from(target) * u64::from(self.mss) / u64::from(target_mss)) as u32).max(self.mss)
        } else {
            target
        };
        // RFC9937 requires ssthresh as its target and completion window. Keep
        // CUBIC's sub-two-MSS ECN response direct rather than changing PRR.
        if self.cwnd != self.ssthresh {
            return false;
        }
        self.ecn_prr = Some((end, flight));
        true
    }

    pub(crate) fn ecn_prr_end(&self) -> Option<Seq> {
        self.ecn_prr.map(|(end, _)| end)
    }

    pub(crate) fn end_ecn_prr(&mut self) {
        self.ecn_prr = None;
    }

    //= https://www.rfc-editor.org/rfc/rfc9937#section-6.4
    //= reason=Loss and eligible ECN PRR restore ssthresh literally. Optional ECN PRR is omitted/cancelled when the logical ECN window differs from ssthresh; direct CUBIC preserves its independent one-SMSS floor.
    //# On the completion of a PRR episode, PRR executes the following:
    //#
    //#    cwnd = ssthresh
    pub(crate) fn complete_prr(&mut self) {
        self.end_ecn_prr();
        self.prr_window(self.recovery_target());
        if self.probe_response.is_none() {
            self.congestion_avoidance = true;
        }
        self.acknowledged = 0;
    }

    pub(crate) fn cwnd(&self) -> u32 {
        self.probe_response.map_or_else(
            || self.ecn_prr.map_or(self.cwnd, |(_, window)| window),
            |p| p.window,
        )
    }

    pub(crate) fn ssthresh(&self) -> u32 {
        self.ssthresh
    }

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
        let increasing = mss > self.mss;
        let (cwnd, ssthresh) = (self.cwnd, self.ssthresh);
        let response = self.probe_response;
        let ecn_prr = self.ecn_prr;
        self.set_mss(mss);
        // RFC4821: raising the path MTU alone cannot raise byte windows.
        // Keep negotiation/decrease rules in set_mss unchanged.
        if increasing {
            self.cwnd = cwnd;
            self.ssthresh = ssthresh;
            self.probe_response = response;
            self.ecn_prr = ecn_prr;
        }
    }

    pub(crate) fn set_mss(&mut self, mss: u32) {
        assert!(mss > 0);
        let mss = mss.min(MAX_WINDOW);
        if let Some(response) = &mut self.probe_response {
            if mss < self.mss {
                response.window =
                    (u64::from(response.window) * u64::from(mss) / u64::from(self.mss)) as u32;
                if self.cubic.is_some() {
                    response.target =
                        (u64::from(response.target) * u64::from(mss) / u64::from(self.mss)) as u32;
                }
            }
            response.window = response.window.max(mss);
            response.target = response.target.max(mss.saturating_mul(2));
        }
        if let Some((_, window)) = &mut self.ecn_prr
            && mss < self.mss
        {
            *window = (u64::from(*window) * u64::from(mss) / u64::from(self.mss)) as u32;
        }
        if mss < self.mss {
            // RFC 5681: preserve the segment count when the path MSS falls.
            self.cwnd = ((self.cwnd as u64 * mss as u64) / self.mss as u64) as u32;
        }
        if mss != self.mss
            && let Some(cubic) = &mut self.cubic
        {
            if mss < self.mss && self.ssthresh != MAX_WINDOW {
                self.ssthresh =
                    (u64::from(self.ssthresh) * u64::from(mss) / u64::from(self.mss)) as u32;
            }
            cubic.mss_changed(self.mss, mss);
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

    // Call only for advancing cumulative ACKs; acked counts new data bytes.
    // True requests retransmission of the first unacknowledged segment.
    // Partial evidence: slow start and congestion avoidance on validated new ACKs. Flight
    // accounting, send-window enforcement, and RTO orchestration are caller
    // responsibilities; not a complete external-RFC audit.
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
    // Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. recover is an exclusive end; equal ACK fully covers the prior flight, greater ACK clears the reentry guard. Separate fast_recovery flag survives duplicate-counter resets.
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
    pub(crate) fn on_ack_with_ecn(
        &mut self,
        ack: Seq,
        acked: u32,
        flight_after_ack: u32,
        ece: bool,
        startup_ack: Option<StartupAck>,
    ) -> bool {
        self.on_delivery_ack::<false>(ack, acked, flight_after_ack, ece, startup_ack)
    }

    /// A cumulative data ACK that covers the whole flight, already
    /// validated for ordinary non-ECN congestion processing at SND.NXT.
    pub(crate) fn on_drained_ack(
        &mut self,
        ack: Seq,
        acked: u32,
        startup_ack: Option<StartupAck>,
    ) -> bool {
        debug_assert!(acked != 0 && !self.in_recovery() && self.ecn_prr.is_none());
        debug_assert!(startup_ack.is_none_or(|context| context.snd_nxt == ack));
        self.on_delivery_ack::<true>(ack, acked, 0, false, startup_ack)
    }

    fn on_delivery_ack<const DRAINED: bool>(
        &mut self,
        ack: Seq,
        acked: u32,
        flight_after_ack: u32,
        ece: bool,
        startup_ack: Option<StartupAck>,
    ) -> bool {
        if self
            .retransmitted_end
            .is_some_and(|end| ack.at_or_after(end))
        {
            self.retransmitted_end = None;
        }
        if !DRAINED {
            self.observe_ack(ack);
        }
        if !DRAINED && acked == 0 {
            return false;
        }
        self.reset_duplicate_acks();
        self.timeout_retransmitted = false;
        if self.tlp_reduction_end.is_some_and(|end| ack.after(end)) {
            self.tlp_reduction_end = None;
        }
        let relation = self.recover.and_then(|recover| ack.serial_cmp(recover));
        if relation == Some(Ordering::Greater) {
            // Reno/NewReno retain the epoch at equality; SACK entry checks coverage.
            self.recover = None;
        }
        if !DRAINED && self.sack_recovery {
            if matches!(relation, Some(Ordering::Equal | Ordering::Greater)) {
                self.prr_window(
                    self.cwnd().min(self.recovery_target()).min(
                        flight_after_ack
                            .max(self.mss)
                            .saturating_add(self.mss)
                            .min(MAX_WINDOW),
                    ),
                );
                self.sack_recovery = false;
                if self.probe_response.is_none() {
                    self.congestion_avoidance = true;
                }
                self.acknowledged = 0;
            }
            return false;
        }
        if !DRAINED && self.fast_recovery {
            let exit_cap = if ece { self.cwnd() } else { MAX_WINDOW };
            if self.algorithm == RecoveryAlgorithm::Reno && relation.is_some() {
                // Retain recover and the independent ECN epoch: exiting fast recovery
                // must not allow a second reduction for the same flight.
                //= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
                //# When the next ACK arrives that acknowledges previously
                //# unacknowledged data, a TCP MUST set cwnd to ssthresh (the value
                //# set in step 2).
                self.prr_window(self.recovery_target().min(exit_cap));
                self.fast_recovery = false;
                if self.probe_response.is_none() {
                    self.congestion_avoidance = true;
                }
                self.acknowledged = 0;
                return false;
            }
            if matches!(relation, Some(Ordering::Equal | Ordering::Greater)) {
                // Narrow departure from RFC3168 section6.1.2 no-growth SHOULD:
                // a zero window with no flight has neither ACK clock nor RTO
                // to restart it. Restore RFC6582 option (1) only here. The
                // Connection retains its one-window ECN RTO-length send pause.
                let exit_cap = if self.cwnd() == 0 && flight_after_ack == 0 {
                    MAX_WINDOW
                } else {
                    exit_cap
                };
                // RFC 6582 option (1) limits the burst after a full ACK.
                self.prr_window(
                    self.recovery_target().min(exit_cap).min(
                        flight_after_ack
                            .max(self.mss)
                            .saturating_add(self.mss)
                            .min(MAX_WINDOW),
                    ),
                );
                self.fast_recovery = false;
                if self.probe_response.is_none() {
                    self.congestion_avoidance = true;
                }
                self.acknowledged = 0;
                return false;
            }
            if relation == Some(Ordering::Less) {
                // Saturate the complete signed expression, not its subtraction:
                // an ACK may cover almost the entire inflated window.
                self.prr_window(
                    (i64::from(self.cwnd()) - i64::from(acked)
                        + if acked >= self.mss {
                            i64::from(self.mss)
                        } else {
                            0
                        })
                    .clamp(0, i64::from(MAX_WINDOW)) as u32,
                );
                return true;
            }
            return false; // Half-space comparisons are not valid TCP ACKs.
        }
        if self.probe_response.is_some() {
            return false; // Repair completed, but trailing flight still needs proof.
        }
        if self.ecn_end.is_some_and(|end| ack.after(end)) {
            self.ecn_end = None;
        }
        if !DRAINED && (ece || self.ecn_prr.is_some()) {
            if let Some(cubic) = &mut self.cubic {
                cubic.ack_flight(flight_after_ack, self.cwnd);
            }
            return false;
        }
        if let Some(cubic) = &mut self.cubic {
            // Published section 4.10 uses slow start at equality. Recovery's
            // explicit congestion-avoidance state remains authoritative until
            // a real idle decrease reselects startup with its final window.
            //= https://www.rfc-editor.org/rfc/rfc9438#section-4.10
            //= reason=Slow start includes equality until explicit CSS exit/congestion/recovery makes CA authoritative; this authority prevents restarting startup at exit equality.
            //# When _cwnd_ is no more than _ssthresh_, CUBIC MUST employ a slow
            //# start algorithm.
            if !self.congestion_avoidance && self.cwnd <= self.ssthresh {
                if let (Some(hystart), Some(context)) = (&mut self.hystart, startup_ack) {
                    if DRAINED
                        && !cubic.can_grow()
                        && hystart.finish_single_ack_round(ack, context.rtt)
                    {
                        // Zero eligible bytes and no CSS. The startup window is already bounded.
                        cubic.ack_flight(0, self.cwnd);
                        return false;
                    }
                    let (increase, exit) = hystart.ack(
                        ack,
                        context,
                        cubic.slow_start_acked(),
                        self.mss,
                        cubic.timebase(),
                    );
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
                    self.cwnd = self
                        .cwnd
                        .saturating_add(acked.min(self.mss))
                        .min(MAX_WINDOW);
                }
            } else {
                self.hystart = None;
                self.cwnd = cubic.grow(self.cwnd, self.mss);
            }
            cubic.ack_flight(flight_after_ack, self.cwnd);
            return false;
        }
        if !self.congestion_avoidance && self.cwnd < self.ssthresh {
            self.cwnd = self
                .cwnd
                .saturating_add(acked.min(self.mss))
                .min(MAX_WINDOW);
        } else {
            self.acknowledged += acked as u64;
            if self.acknowledged >= self.cwnd as u64 {
                // At most one MSS per window of newly acknowledged bytes.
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
        if self.in_recovery()
            || self.recover.is_some_and(|end| !ack.after(end))
            || self.tlp_reduction_end.is_some_and(|end| !ack.after(end))
        {
            return false;
        }
        if self.ecn_end.is_some_and(|end| ack.after(end)) {
            self.ecn_end = None;
        }
        if self.ecn_end.is_none() {
            self.reduce_threshold(flight);
        }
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
    #[cfg(test)]
    pub(crate) fn on_sack_recovery(&mut self, ack: Seq, flight: u32, highest_sent: Seq) -> bool {
        self.on_sack_recovery_with_probe(ack, flight, highest_sent, None)
    }

    pub(crate) fn on_sack_recovery_with_probe(
        &mut self,
        ack: Seq,
        flight: u32,
        highest_sent: Seq,
        probe: Option<Seq>,
    ) -> bool {
        if self.sack_recovery
            || self.fast_recovery
            || self.recover.is_some_and(|end| !ack.at_or_after(end))
        {
            return false;
        }
        self.end_ecn_prr();
        if self.ecn_end.is_some_and(|end| ack.after(end)) {
            self.ecn_end = None;
        }
        if self.ecn_end.is_none() && self.tlp_reduction_end.is_none_or(|end| ack.after(end)) {
            if let Some(start) = probe {
                self.begin_probe_response(start, flight);
            } else {
                self.reduce_threshold(flight);
            }
        }
        self.recover = Some(highest_sent);
        self.sack_recovery = true;
        self.fast_recovery = false;
        self.prr_window(self.recovery_target());
        self.acknowledged = 0;
        self.reset_duplicate_acks();
        true
    }

    pub(crate) fn in_fast_recovery(&self) -> bool {
        self.fast_recovery
    }

    // The deduplication marker can outlive the active epoch after recovery/FIN ACKs.
    // Equality remains active, independently of the next fresh packet's CWR signal.
    pub(crate) fn in_ecn_response(&self, snd_una: Seq) -> bool {
        self.ecn_end.is_some_and(|end| !snd_una.after(end))
    }

    pub(crate) fn in_recovery(&self) -> bool {
        self.sack_recovery || self.fast_recovery
    }

    //= https://www.rfc-editor.org/rfc/rfc8985#section-9.3
    //= reason=Additional loss response reduces threshold from bounded current cwnd/threshold rather than unchanged cumulative flight.
    //# In the absence of PRR [RFC6937], when RACK-TLP detects a lost
    //# retransmission, the congestion control MUST trigger an additional
    //# congestion response per the aforementioned principle in [RFC5681].
    pub(crate) fn retransmission_lost(&mut self, flight: u32) {
        self.commit_probe_response();
        // A new loss of a retransmission is additional congestion, not another
        // reduction of the unchanged original cumulative flight. Exclude Reno
        // inflation and respect any previous loss/ECN window reduction.
        self.reduce_threshold(flight.min(self.cwnd).min(self.ssthresh));
        self.cwnd = self.cwnd.min(self.ssthresh);
        self.ecn_end = None;
        self.tlp_reduction_end = None;
    }

    pub(crate) fn cancel_prr_recovery(&mut self) {
        self.fast_recovery = false;
        self.cancel_sack_recovery();
    }

    pub(crate) fn cancel_sack_recovery(&mut self) {
        self.sack_recovery = false;
        self.acknowledged = 0;
    }

    // The caller checks RFC 5681's duplicate-ACK eligibility conditions.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-2
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Three eligible duplicate ACKs enter only after initial NewReno and retained loss guards permit; stores exclusive highest_sent. Existing ECN/loss epochs may conservatively retain ssthresh.
    //# When in fast recovery, this variable records the send sequence number that must be
    //# acknowledged before the fast recovery procedure is declared to be over.
    // Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Three eligible duplicate ACKs enter only after initial NewReno and retained loss guards permit; stores exclusive highest_sent. Existing ECN/loss epochs may conservatively retain ssthresh.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.1
    //= reason=No-SACK NewReno wire entry, partial-ACK continuation, full-ACK exit and active-recovery RTO exit are asserted by newreno_partial_ack_wire_timer_and_exit_boundaries. timeout_marker_boundaries_and_wrap asserts timeout marker replacement; initial guard and strict admission are asserted by newreno_initial_boundary_and_loss_epoch_are_distinct.
    //# The NewReno modification applies to the fast recovery procedure that begins when three
    //# duplicate ACKs are received and ends when either a retransmission timeout occurs or an
    //# ACK arrives that acknowledges all of the data up to and including the data that was
    //# outstanding when the fast recovery procedure began.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= reason=No-SACK NewReno only; initial guard, literal partial deflation, wire repair and RTO have dedicated assertions, not a global enhanced-recovery claim. Three eligible duplicate ACKs enter only after initial NewReno and retained loss guards permit; stores exclusive highest_sent. Existing ECN/loss epochs may conservatively retain ssthresh.
    //# The procedures specified in Section 3.2 of [RFC5681] are followed, with the
    //# modifications listed below.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= reason=No-SACK NewReno only; initial guard, literal partial deflation, wire repair and RTO have dedicated assertions, not a global enhanced-recovery claim. Three eligible duplicate ACKs enter only after initial NewReno and retained loss guards permit; stores exclusive highest_sent. Existing ECN/loss epochs may conservatively retain ssthresh.
    //# When the third duplicate ACK is received, the TCP sender first checks the value of
    //# recover to see if the Cumulative Acknowledgment field covers more than recover. If so,
    //# the value of recover is incremented to the value of the highest sequence number
    //# transmitted by the TCP so far. The TCP then enters fast retransmit (step 2 of Section
    //# 3.2 of [RFC5681]). If not, the TCP does not enter fast retransmit and does not reset
    //# ssthresh.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Three eligible duplicate ACKs enter only after initial NewReno and retained loss guards permit; stores exclusive highest_sent. Existing ECN/loss epochs may conservatively retain ssthresh.
    //# Do not exit the fast recovery procedure (i.e., if any duplicate ACKs subsequently
    //# arrive, execute step 4 of Section 3.2 of [RFC5681]).
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= reason=No-SACK NewReno only; initial guard, literal partial deflation, wire repair and RTO have dedicated assertions, not a global enhanced-recovery claim. Three eligible duplicate ACKs enter only after initial NewReno and retained loss guards permit; stores exclusive highest_sent. Existing ECN/loss epochs may conservatively retain ssthresh.
    //# Because the acknowledgment field contains the sequence number that the sender next
    //# expects to receive, the acknowledgment "ack_number" covers more than recover when
    //# ack_number - 1 > recover; i.e., at least one byte more of data is acknowledged beyond
    //# the highest byte that was outstanding when fast retransmit was last entered.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Three eligible duplicate ACKs enter only after initial NewReno and retained loss guards permit; stores exclusive highest_sent. Existing ECN/loss epochs may conservatively retain ssthresh.
    //# This document also does not address issues of adjusting the duplicate acknowledgment
    //# threshold, but assumes the threshold specified in the IETF standards; the current
    //# standard is [RFC5681], which specifies a threshold of three duplicate acknowledgments.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-4
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Three eligible duplicate ACKs enter only after initial NewReno and retained loss guards permit; stores exclusive highest_sent. Existing ECN/loss epochs may conservatively retain ssthresh.
    //# For a TCP sender that implements the algorithm specified in Section 3.2 of this
    //# document, the sender does not infer a packet drop from duplicate acknowledgments in
    //# this scenario. As always, the retransmit timer is the backup mechanism for inferring
    //# packet loss in this case.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-6
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Three eligible duplicate ACKs enter only after initial NewReno and retained loss guards permit; stores exclusive highest_sent. Existing ECN/loss epochs may conservatively retain ssthresh.
    //# An implementation may want to use a separate flag to record whether or not it is
    //# presently in the fast recovery procedure.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-6
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Three eligible duplicate ACKs enter only after initial NewReno and retained loss guards permit; stores exclusive highest_sent. Existing ECN/loss epochs may conservatively retain ssthresh.
    //# The use of the value of the duplicate acknowledgment counter for this purpose is not
    //# reliable, because it can be reset upon window updates and out-of- order
    //# acknowledgments.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-6
    //= reason=No-SACK NewReno only; initial guard, literal partial deflation, wire repair and RTO have dedicated assertions, not a global enhanced-recovery claim. Three eligible duplicate ACKs enter only after initial NewReno and retained loss guards permit; stores exclusive highest_sent. Existing ECN/loss epochs may conservatively retain ssthresh.
    //# Entry into fast recovery is only possible when the Cumulative Acknowledgment field
    //# covers more than the state variable recover.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-6
    //= reason=No-SACK NewReno only; initial guard, literal partial deflation, wire repair and RTO have dedicated assertions, not a global enhanced-recovery claim. Three eligible duplicate ACKs enter only after initial NewReno and retained loss guards permit; stores exclusive highest_sent. Existing ECN/loss epochs may conservatively retain ssthresh.
    //# When updating the Cumulative Acknowledgment field outside of fast recovery, the state
    //# variable recover may also need to be updated in order to continue to permit possible
    //# entry into fast recovery (Section 3.2, step 2). This issue arises when an update of
    //# the Cumulative Acknowledgment field results in a sequence wraparound that affects the
    //# ordering between the Cumulative Acknowledgment field and the state variable recover.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-6
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Three eligible duplicate ACKs enter only after initial NewReno and retained loss guards permit; stores exclusive highest_sent. Existing ECN/loss epochs may conservatively retain ssthresh.
    //# When three or more duplicate acknowledgments are received, the Cumulative
    //# Acknowledgment field doesn't cover more than recover, and a new fast recovery is not
    //# invoked, the sender should follow the guidance in Section 4.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
    //= reason=Non-SACK Reno/NewReno fallback uses three eligible duplicate ACKs without RTO backoff; wire trace asserts retransmission of SND.UNA payload. Negotiated SACK/RACK loss inference is separately RFC6675/8985, not this fallback test.
    //# The TCP sender SHOULD use the "fast retransmit" algorithm to detect and repair loss,
    //# based on incoming duplicate ACKs.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
    //= reason=Non-ECE non-SACK Reno/NewReno fast entry: helper asserts cwnd=ssthresh+3SMSS (7000=4000+3000); wire test asserts SND.UNA retransmission. Negotiated SACK/RACK/PRR instead follow section4.3 modified recovery and do not use Reno inflation.
    //# The lost segment starting at SND.UNA MUST be retransmitted and cwnd set to ssthresh plus
    //# 3*SMSS.
    //= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
    //= reason=Non-ECE non-SACK fast recovery only: helper fourth DupACK raises 7000 to 8000 at MSS1000; accepted ECE instead follows RFC3168 no-growth policy. Negotiated SACK/RACK/PRR do not artificially inflate cwnd; see section4.3 obligations.
    //# For each additional duplicate ACK received (after the third), cwnd MUST be incremented
    //# by SMSS.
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
        if self.initial_recover.is_some_and(|end| ack.after(end)) {
            // Clear on the first bounded advancement; never retain a stale ISS
            // across half-space or subsequent sequence wraps.
            self.initial_recover = None;
        }
    }

    // Called only for validated, advancing wire ACKs. The connection supplies
    // the previous SND.UNA, including ISS before the SYN is acknowledged.
    // Internal split processing of a TFO ACK must call this only once.
    pub(crate) fn observe_ack_advance(&mut self, previous: Seq, ack: Seq) {
        if ack.after(previous) {
            self.ack_history = Some((previous, ack));
            self.observe_ack(ack);
        }
    }

    /// Wrap-safe counterpart of `observe_ack_advance` for cumulative fast-path
    /// TX progress (`tx_acked_delta > 0`), which may exceed `2^31` or `2^32`
    /// bytes between cold transitions. Retires all pre-graduation sequence-
    /// anchored epochs without modular sign inversion and updates `ack_history`
    /// with a bounded step `<= mss`.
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

    #[cfg(test)]
    pub(crate) fn ack_history(&self) -> Option<(Seq, Seq)> {
        self.ack_history
    }

    // Also called for the first SYN RTO, where the IW10 policy can retain
    // its window without invoking the congestion-loss response.
    pub(crate) fn disarm_initial_ack_heuristic(&mut self) {
        self.initial_ack_heuristic = false;
    }

    // RFC 6582 section 4.1 is optional. Use it only for the initial recover
    // boundary; retain the basic section 3.2 guard for every loss epoch.
    // A timeout permanently disarms this initial exception, even if cwnd grows.
    fn initial_ack_heuristic_allows(&self, ack: Seq) -> bool {
        self.initial_ack_heuristic
            && self.cwnd() > self.mss
            && self.ack_history.is_some_and(|(previous, highest)| {
                ack == highest && highest.distance_from(previous) <= self.mss.saturating_mul(4)
            })
    }

    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= reason=No-SACK NewReno RFC5681 section3.2 layer: duplicate_ack_eligibility_and_intervening_advancement_reset, limited_transmit_is_one_packet_per_duplicate_and_excluded_from_threshold, fourth_duplicate_grants_fresh_mss_only_with_both_windows and wire partial/exit traces assert eligibility, exclusions, inflation and bounded output. Initial guard and zero partial deflation have dedicated tests; this is not a global enhanced-PRR/half-flight assertion.
    //# The procedures specified in Section 3.2 of [RFC5681] are followed, with the modifications
    //# listed below.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= reason=Unknown-history initial and retained loss-epoch third-duplicate suppression leaves threshold unchanged; the optional section4.1 exception requires validated history at the initial boundary only. Active-recovery RTO and ECN shared epochs remain guarded.
    //# When the third duplicate ACK is received, the TCP sender first checks the value of recover to
    //# see if the Cumulative Acknowledgment field covers more than recover. If so, the value of
    //# recover is incremented to the value of the highest sequence number transmitted by the TCP so
    //# far. The TCP then enters fast retransmit (step 2 of Section 3.2 of [RFC5681]). If not, the TCP
    //# does not enter fast retransmit and does not reset ssthresh.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.2
    //= reason=Basic NewReno uses exclusive boundaries requiring strictly greater cumulative ACK. The optional section4.1 heuristic applies only to the initial boundary with validated ACK history; retained loss boundaries remain strict, including after RTO and wrap.
    //# Because the acknowledgment field contains the sequence number that the sender next expects to
    //# receive, the acknowledgment "ack_number" covers more than recover when ack_number - 1 >
    //# recover; i.e., at least one byte more of data is acknowledged beyond the highest byte that was
    //# outstanding when fast retransmit was last entered.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-6
    //= reason=Basic NewReno uses exclusive boundaries requiring strictly greater cumulative ACK. The optional section4.1 heuristic applies only to the initial boundary with validated ACK history; retained loss boundaries remain strict, including after RTO and wrap.
    //# Entry into fast recovery is only possible when the Cumulative Acknowledgment field covers more
    //# than the state variable recover.
    #[cfg(test)]
    pub(crate) fn on_duplicate_ack(
        &mut self,
        ack: Seq,
        flight: u32,
        highest_sent: Seq,
        ece: bool,
    ) -> bool {
        self.on_duplicate_ack_with_probe(ack, flight, highest_sent, ece, None)
    }

    pub(crate) fn on_duplicate_ack_with_probe(
        &mut self,
        ack: Seq,
        flight: u32,
        highest_sent: Seq,
        ece: bool,
        probe: Option<Seq>,
    ) -> bool {
        self.observe_ack(ack);
        if self.sack_recovery {
            return false;
        }
        if self.fast_recovery {
            if !ece {
                self.prr_window(self.cwnd().saturating_add(self.mss).min(MAX_WINDOW));
            }
            return false;
        }
        self.duplicate_acks = self.duplicate_acks.saturating_add(1);
        if self.duplicate_acks != 3
            || self.recover.is_some()
            || self.algorithm == RecoveryAlgorithm::NewReno
                && self.initial_recover.is_some()
                && !self.initial_ack_heuristic_allows(ack)
        {
            return false;
        }
        self.end_ecn_prr();
        if self.ecn_end.is_none() && self.tlp_reduction_end.is_none() {
            // Initial no-SACK CUBIC recovery uses the logical window. Keep the
            // same target when PMTU isolation defers the congestion response.
            // Cubic::sent/prepare_ack enforce full-flight and receiver eligibility.
            // Reno congestion control retains FlightSize/Limited Transmit exclusions.
            //= https://www.rfc-editor.org/rfc/rfc9438#section-4.6
            //= reason=CUBIC startup/avoidance retain their committed-flight and receiver-window growth guards; cubic_no_sack_cwnd_basis_keeps_app_and_receiver_growth_guards tests both gates before this reduction. Normal/deferred PMTU paths share this basis and MSS-scaled commit invariants.
            //# Implementations
            //# that use _cwnd_ MUST use other measures to prevent _cwnd_ from
            //# growing when the volume of bytes in flight is smaller than
            //# _cwnd_.
            let basis = if self.cubic.is_some() {
                self.cwnd
            } else {
                flight
            };
            if let Some(start) = probe.filter(|_| !ece) {
                self.begin_probe_response(start, basis);
            } else {
                self.reduce_threshold(basis);
            }
        }
        let inflated = self
            .recovery_target()
            .saturating_add(self.mss.saturating_mul(3))
            .min(MAX_WINDOW);
        self.prr_window(if ece {
            self.cwnd().min(inflated)
        } else {
            inflated
        });
        self.initial_ack_heuristic = false;
        self.recover = Some(highest_sent);
        self.fast_recovery = true;
        self.acknowledged = 0;
        true
    }

    // A separate ECN epoch must not suppress fast retransmission of real losses.
    // Loss recovery and ECN share the threshold reduction, not retransmit state.
    //= https://www.rfc-editor.org/rfc/rfc3168#section-5
    //= reason=TCP sender reduction only: helper asserts cwnd/threshold reduction, mixed loss/ECN epoch and no duplicate response; connection asserts repeated ECE and no ECN-driven retransmission. Generic non-TCP transports are not provided.
    //# Upon the receipt by an ECN-Capable transport of a single CE packet,
    //# the congestion control algorithms followed at the end-systems MUST be
    //# essentially the same as the congestion control response to a *single*
    //# dropped packet.
    // Actor/condition: TCP sender/congestion controller; single CE indication in eligible original-flight epoch.
    //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
    //= reason=Negotiated non-SACK Reno/NewReno: ecn_duplicate_and_advancing_ack_growth_boundaries asserts entry/later duplicate-ECE suppression and advancing/non-ECE contrasts; ecn_duplicate_entry_below_threshold_and_covering_ack_exit traces successive reductions to cwnd<ssthresh, capped ECE entry and covering-ECE exit, normal non-ECE exit and preserved wire retransmission. No general inherited recovery-compliance claim.
    //# The sending
    //# TCP SHOULD NOT increase the congestion window in response to the
    //# receipt of an ECN-Echo ACK packet.
    // Actor/condition: TCP sender/congestion controller; accepted ECE ACK.
    //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
    //= reason=Reno/NewReno helper epoch/threshold assertions plus connection emitted-retransmission-versus-pending-loss RTO assertions. No router congestion-detection claim.
    //# TCP should not react to congestion indications more than once every window of data (or more loosely, more than once every round-trip time). That is, the TCP sender's congestion window should be reduced only once in response to a series of dropped and/or CE packets from a single window of data. In addition, the TCP source should not decrease the slow-start threshold, ssthresh, if it has been decreased within the last round trip time. However, if any retransmitted packets are dropped, then this is interpreted by the source TCP as a new instance of congestion.
    // Actor/condition: TCP endpoint; mixed ECN/loss epoch and lost retransmission.
    //= https://www.rfc-editor.org/rfc/rfc3168#section-5
    //= reason=Original-flight reduction epoch assertions combine ECN and actual loss; retransmission loss remains a new event, as refined in section 6.1.2.
    //# An additional goal is that the end-systems should react to congestion at most once per window of data (i.e., at most once per round-trip time), to avoid reacting multiple times to multiple indications of congestion within a round-trip time.
    // Actor/condition: TCP endpoint; multiple indications within original-flight epoch.
    //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
    //= reason=Congestion helper asserts cwnd/threshold values after eligible ECN and mixed-loss epochs; one-MSS timer rate reduction is separately audited.
    //# That is, the TCP source halves the congestion window "cwnd" and reduces the slow start threshold "ssthresh".
    // Actor/condition: TCP endpoint; eligible ECE ACK.
    //= https://www.rfc-editor.org/rfc/rfc9438#section-4.6
    //= reason=Distinct eligible ECE events reduce cwnd down to one SMSS independently of two-SMSS ssthresh; shared epoch suppresses repeat flight reductions.
    //# Note that CUBIC MUST continue to reduce _cwnd_ in response to
    //# congestion events detected by ECN-Echo ACKs until it reaches a value
    //# of 1 SMSS.
    pub(crate) fn on_ecn(&mut self, ack: Seq, flight: u32, highest_sent: Seq) -> bool {
        self.commit_probe_response();
        if self.tlp_reduction_end.is_some_and(|end| !ack.after(end))
            || self.ecn_end.is_some_and(|end| !ack.after(end))
            || self.recover.is_some_and(|end| !ack.after(end))
        {
            return false;
        }
        // RFC9438 section 4.6 permits a cwnd basis when growth is limited to
        // validated full-flight ACKs. Cubic::prepare_ack/sent enforce that
        // eligibility (including receiver limits); idle restart is unchanged.
        if self.cubic.is_some() && self.in_recovery() {
            // An ECE ACK beyond the old recovery boundary starts a new event.
            // Loss PRR admission/inflation is not the logical congestion window.
            self.cwnd = self.recovery_target();
        }
        let basis = if self.cubic.is_some() {
            self.cwnd
        } else {
            flight
        };
        self.reduce_threshold(basis);
        // RFC 9438 section 4.6 permits CUBIC's beta=0.7 instead of the
        // RFC 5681/RFC 3168 default Reno half reduction. ECN still reaches one MSS independently
        // of the two-MSS ssthresh floor and shares the existing epoch guards.
        let reduced = if self.cubic.is_some() {
            (u64::from(basis) * 7 / 10) as u32
        } else {
            self.cwnd / 2
        };
        self.cwnd = reduced.max(self.mss).min(self.ssthresh);
        self.acknowledged = 0;
        self.ecn_end = Some(highest_sent);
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
    fn reduce_threshold(&mut self, flight: u32) {
        self.hystart = None;
        // Optional RFC 9438 sections 4.6/4.8 are the scoped exception to
        // RFC 5681's half-flight threshold, not a recovery-algorithm change.
        if let Some(cubic) = &mut self.cubic {
            self.congestion_avoidance = true;
            cubic.congestion(self.cwnd);
        }
        //= https://www.rfc-editor.org/rfc/rfc9438#section-4.1.2
        //= reason=Threshold is in bytes with two-SMSS floor; selector changes beta, not the segment unit.
        //# *  _ssthresh_: Current slow start threshold in segments.
        self.ssthresh = self.loss_target(flight);
    }

    fn loss_target(&self, flight: u32) -> u32 {
        let reduced = if self.cubic.is_some() {
            (u64::from(flight) * 7 / 10) as u32
        } else {
            flight / 2
        };
        reduced.max(self.mss.saturating_mul(2)).min(MAX_WINDOW)
    }

    // Called only after successful recovery/timeout retransmission output (not
    // when scheduled, and not for Open/CWR TLP probes: matching Linux
    // `tcp_enter_loss` at `tcp_input.c:2201-2206`). Retain the furthest end,
    // including arbitrary SACK ranges: a cumulative ACK covering it covers all
    // retransmissions (live spans must remain below 2^31). This conservatively
    // tracks unacknowledged recovery retransmissions, not SACK delivery.
    pub(crate) fn on_retransmit(&mut self, end: Seq) {
        if self.retransmitted_end.is_none_or(|old| end.after(old)) {
            self.retransmitted_end = Some(end);
        }
    }

    // Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Stores exclusive highest_sent, exits both recovery flags, sets cwnd=MSS, resets duplicate count.
    //= https://www.rfc-editor.org/rfc/rfc6582#section-3.1
    //= reason=No-SACK NewReno wire entry, partial-ACK continuation, full-ACK exit and active-recovery RTO exit are asserted by newreno_partial_ack_wire_timer_and_exit_boundaries. timeout_marker_boundaries_and_wrap asserts timeout marker replacement; initial guard and strict admission are asserted by newreno_initial_boundary_and_loss_epoch_are_distinct.
    //# The NewReno modification applies to the fast recovery procedure that begins when three
    //# duplicate ACKs are received and ends when either a retransmission timeout occurs or an
    //# ACK arrives that acknowledges all of the data up to and including the data that was
    //# outstanding when the fast recovery procedure began.
    // Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Stores exclusive highest_sent, exits both recovery flags, sets cwnd=MSS, resets duplicate count.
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
    pub(crate) fn on_timeout(&mut self, flight: u32, highest_sent: Seq) {
        self.disarm_initial_ack_heuristic();
        self.end_ecn_prr();
        self.commit_probe_response();
        self.hystart = None;
        // Repeated RTOs for the same unacknowledged segment retain ssthresh.
        // RFC 3168 section 6.1.2: loss of a retransmission is new congestion,
        // even inside the ECN epoch. An original-flight loss shares its reduction.
        if !self.timeout_retransmitted
            && ((self.ecn_end.is_none() && self.tlp_reduction_end.is_none())
                || self.retransmitted_end.is_some())
        {
            let flight = if self.retransmitted_end.is_some() {
                // Loss of a fast/SACK recovery retransmission is a second
                // congestion event; unchanged cumulative flight must not undo
                // the first. Open/CWR TLP probes do not set `retransmitted_end`.
                flight.min(self.cwnd).min(self.ssthresh)
            } else {
                flight
            };
            self.reduce_threshold(flight);
        }
        if let Some(cubic) = &mut self.cubic {
            cubic.timeout();
        }
        self.ecn_end = None;
        self.tlp_reduction_end = None;
        self.timeout_retransmitted = true;
        self.recover = Some(highest_sent);
        self.fast_recovery = false;
        self.sack_recovery = false;
        self.cwnd = self.mss;
        self.congestion_avoidance = false;
        self.acknowledged = 0;
        self.reset_duplicate_acks();
    }

    // RFC 5681 section 3.1 sets cwnd to no more than LW = one SMSS on a
    // timeout; when that timeout's MTU step raised the SMSS, RFC 4821
    // section 4 forbids raising the byte window, so the loss window is also
    // no more than `window`, the byte cwnd preserved across the raise.
    pub(crate) fn limit_loss_window(&mut self, window: u32) {
        self.cwnd = self.cwnd.min(window.max(1));
    }

    pub(crate) fn reset_duplicate_acks(&mut self) {
        self.duplicate_acks = 0;
    }

    //= https://www.rfc-editor.org/rfc/rfc6928#section-2
    //= reason=Selected IW10 restart choice uses min(current cwnd, IW10); helper covers grown and reduced cwnd and changing MSS, and wire idle trace asserts burst limited to ten MSS. iw10_transmit_idle_restart_and_data_rto covers the last-data idle trigger despite received requests and emitted pure ACKs; this evidence is the optional window value only.
    //# Optionally, a TCP MAY set the restart window to the minimum of the value used for the
    //# initial window and the current value of cwnd (in other words, using a larger value for
    //# the restart window should never increase the size of cwnd).
    //= https://www.rfc-editor.org/rfc/rfc5681#section-4.1
    //= reason=restart_after_idle sets min(cwnd,selected IW), never increases a reduced cwnd; both algorithm choices assert reduced and grown values. iw10_transmit_idle_restart_and_data_rto covers the last-data idle trigger; default_initial_window_piecewise_boundaries and initial_window_uses_negotiated_effective_mss cover default IW calculation.
    //# For the purposes of this standard, we define RW = min(IW,cwnd).
    pub(crate) fn limit_restart(&mut self, window: u32) {
        self.cwnd = self.cwnd.min(window);
    }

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
    pub(crate) fn restart_after_idle(&mut self, window: u32) {
        let before = self.cwnd;
        if let Some(cubic) = &mut self.cubic {
            cubic.restart();
        }
        self.cwnd = self.cwnd.min(self.initial_window()).min(window);
        // Only an actual idle-window decrease can change this phase. PRR,
        // recovery admission and CSS exit retain their existing authority.
        if self.cwnd < before
            && self.cwnd <= self.ssthresh
            && !self.in_recovery()
            && self.ecn_prr.is_none()
            && self.probe_response.is_none()
        {
            self.congestion_avoidance = false;
        }
        self.acknowledged = 0;
        self.reset_duplicate_acks();
    }
}

// RFC 9937 section 6 counted in packets, as Linux's tcp_cwnd_reduction
// (tcp_input.c): prr_delivered, prr_out, RecoverFS, inflight and ssthresh are
// packets (original wire packets, Linux's tcp_skb_pcount units), and SndCnt
// admits whole packets of up to SMSS each, so a lost segment is resent whole
// as tcp_xmit_retransmit_queue resends a whole skb. Selection is composed by
// Connection.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Prr {
    recover_fs: u32,
    dupacks: u32,
    delivered: u64,
    out: u64,
    credit: u32,
}

impl Prr {
    //= https://www.rfc-editor.org/rfc/rfc9937#section-6.1
    //# At the beginning of a congestion control response episode initiated
    //# by the congestion control algorithm, a data sender using PRR MUST
    //# initialize the PRR state.
    pub(crate) fn new(flight: u32) -> Self {
        Self {
            recover_fs: flight,
            dupacks: 0,
            delivered: 0,
            out: 0,
            credit: 0,
        }
    }

    // RFC 9937 §6.1: ACK-driven initialization includes this ACK's delivery.
    //= https://www.rfc-editor.org/rfc/rfc9937#section-6.1
    //= reason=include_entry_delivery is called only for ACK-driven new episodes; later ACKs leave the denominator fixed. A new congestion response completes and replaces the old episode, not a mutation of its denominator.
    //# Upon entering fast
    //# recovery, PRR initializes RecoverFS, and RecoverFS remains constant
    //# during a given fast recovery episode.
    pub(crate) fn include_entry_delivery(&mut self, delivered: u32) {
        self.recover_fs = self.recover_fs.saturating_add(delivered);
    }

    // Linux's reno sacked_out counts every duplicate ACK, those before
    // recovery too (tcp_add_reno_sack): their packets left the network, as
    // RFC 5681 section 3.2 step 4 inflates cwnd by them. They lower
    // inflight, not this episode's DeliveredData.
    pub(crate) fn include_prior_duplicates(&mut self, count: u32) {
        self.dupacks = self.dupacks.saturating_add(count).min(self.recover_fs);
    }

    // One duplicate ACK estimates one delivered packet (Linux
    // tcp_add_reno_sack). A cumulative ACK delivers the hole it fills and
    // what its packets exceed the estimates by; the rest consume estimates
    // (Linux tcp_remove_reno_sacks: "One ACK acked hole. The rest eat
    // duplicate ACKs."). Delivery stays bounded by the fixed episode flight,
    // even for extraneous duplicate ACKs (RFC 9937 section 6.2).
    //= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
    //= reason=Repeated extraneous duplicates cannot increase delivered above the 10-packet episode RecoverFS; capped ACK preserves counters, credit and cwnd, through wrap.
    //# As a mitigation, if not using SACK, then PRR
    //# disallows incrementing DeliveredData when the total bytes delivered
    //# in a PRR episode would exceed the estimated data outstanding upon
    //# entering recovery (RecoverFS).
    pub(crate) fn non_sack_delivery(&mut self, cumulative: u32, duplicate: bool) -> u32 {
        let delivered = if cumulative != 0 {
            let delivered = cumulative.saturating_sub(self.dupacks).max(1);
            self.dupacks = self.dupacks.saturating_sub(cumulative - 1);
            delivered
        } else if duplicate {
            self.dupacks = self.dupacks.saturating_add(1).min(self.recover_fs);
            1
        } else {
            0
        };
        delivered.min(
            self.recover_fs
                .saturating_sub(self.delivered.min(u64::from(u32::MAX)) as u32),
        )
    }

    //= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
    // The capped duplicate estimate (packets) leaves the packets in flight,
    // as Linux's reno sacked_out enters tcp_packets_in_flight.
    pub(crate) fn non_sack_pipe(&self, pipe_without_delivery_estimates: u32) -> u32 {
        pipe_without_delivery_estimates.saturating_sub(self.dupacks.min(self.recover_fs))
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
    //= reason=Packet counters accumulate the current ACK's newly delivered packets only (Linux prr_delivered += newly_acked_sacked); independent per-ACK oracle and wire traces cover signed SACK trimming and no-SACK capped delivery.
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
    //= reason=PRR counts packets, as Linux: a packet counts as delivered only once all of it is cumulatively acknowledged or SACKed (RACK's packet tally), so ACKs that split a segment deliver nothing until its last byte is covered. no-SACK artificial delivery is independently capped.
    //# Implementers that change PRR from counting bytes to segments have to
    //# be cautious about the effects of ACK splitting attacks [Savage99],
    //# where the receiver acknowledges partial segments for the purpose of
    //# confusing the sender's congestion accounting.
    pub(crate) fn acknowledge(
        &mut self,
        delivered: u32,
        pipe: u32,
        threshold: u32,
        safe_ack: bool,
    ) {
        if delivered == 0 {
            return;
        }
        self.delivered = self.delivered.saturating_add(u64::from(delivered));
        let credit = if pipe > threshold {
            let allowed = (u128::from(self.delivered) * u128::from(threshold))
                .div_ceil(u128::from(self.recover_fs.max(1)))
                .min(u128::from(u64::MAX));
            (allowed as u64).saturating_sub(self.out)
        } else {
            self.delivered
                .saturating_sub(self.out)
                .max(u64::from(delivered))
                .saturating_add(u64::from(safe_ack))
                .min(u64::from(threshold - pipe))
        };
        self.credit = credit.min(u64::from(u32::MAX)) as u32;
        if self.out == 0 && self.credit == 0 {
            self.credit = 1;
        }
    }

    // RFC 6675 section 5 (4.3) first repair, composed with RFC 8985 timer
    // entry: one packet, whatever pipe holds, as Linux's tcp_rack_reo_timeout
    // gets from tcp_cwnd_reduction(sk, 1, ...) (prr_out is 0, so sndcnt >= 1).
    // Not DeliveredData: no delivery is invented. Caller owns fresh entry.
    pub(crate) fn admit_timer_repair(&mut self) {
        if self.delivered == 0 && self.out == 0 {
            self.credit = 1;
        }
    }

    // Only timer entry grants strict credit without delivery; reserved output
    // holds the owner against ingress until its admitted fragments finish.
    pub(crate) fn timer_repair(&self) -> bool {
        self.delivered == 0 && self.credit != 0
    }

    pub(crate) fn finish_timer_repair(&mut self) {
        if self.timer_repair() {
            self.credit = 0;
        }
    }

    #[cfg(test)]
    pub(crate) fn counters(&self) -> (u32, u64, u64) {
        (self.recover_fs, self.delivered, self.out)
    }

    // Packets SndCnt still admits.
    pub(crate) fn credit(&self) -> u32 {
        self.credit
    }

    // A repair admitted as one packet and split by a racing MSS decrease
    // sends each piece, which counts, as Linux charges each fragment's pcount.
    //= https://www.rfc-editor.org/rfc/rfc9937#section-6.3
    //= reason=prr_out counts the packets sent (Linux prr_out += tcp_skb_pcount / sent_pkts in tcp_xmit_retransmit_queue and tcp_write_xmit), fresh and retransmitted, whatever their size.
    //# On any data transmission or retransmission, PRR executes the
    //# following:
    //#
    //#    prr_out += (data sent)
    pub(crate) fn sent(&mut self, packets: u32) {
        self.out = self.out.saturating_add(u64::from(packets));
        self.credit = self.credit.saturating_sub(packets);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timer_first_repair_is_one_packet_and_separate_from_ack_floor() {
        // Linux's tcp_rack_reo_timeout calls tcp_cwnd_reduction(sk, 1, ..):
        // with prr_out 0, sndcnt >= 1 whatever inflight holds against cwnd.
        for (pipe, cwnd) in [(5, 5), (6, 5), (4, 5), (2, 5)] {
            let mut p = Prr::new(9);
            p.acknowledge(0, pipe, cwnd, false);
            assert_eq!(p.credit(), 0);
            p.admit_timer_repair();
            assert_eq!(p.credit(), 1);
            assert_eq!(p.counters(), (9, 0, 0));
            p.acknowledge(0, 0, cwnd, true);
            assert_eq!(p.credit(), 1);
            p.sent(1);
            p.finish_timer_repair();
            assert_eq!(p.counters(), (9, 0, 1));
            assert_eq!(p.credit(), 0);
            p.admit_timer_repair(); // Even mistaken re-entry cannot mint after output.
            assert_eq!(p.credit(), 0);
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
        let mut empty_after_ack = Prr::new(0);
        empty_after_ack.include_entry_delivery(1);
        assert_eq!(empty_after_ack.counters(), (1, 0, 0));
        for safe in [false, true] {
            let mut p = Prr::new(10);
            p.acknowledge(1, 5, 5, safe);
            assert_eq!(p.credit(), 1); // Force only when the computed count is zero.
            let before = p.counters();
            p.acknowledge(0, 0, 5, true);
            assert_eq!(p.counters(), before);
            assert_eq!(p.credit(), 1); // Failed output / changed estimator cannot revoke it.
            p.sent(1);
            p.acknowledge(1, 1, 5, safe);
            assert_eq!(p.credit(), if safe { 2 } else { 1 }); // MAX includes current delivery.
            p.sent(p.credit());
            p.acknowledge(1, 5, 5, safe);
            assert_eq!(p.credit(), 0); // No forced packet after any committed output.
        }
        let mut p = Prr::new(u32::MAX);
        p.acknowledge(u32::MAX, u32::MAX, u32::MAX - 1, false);
        assert_eq!(p.credit(), u32::MAX - 1); // Widen before multiplication / rounding.
    }

    #[test]
    fn rfc9937_non_sack_estimates_cap_delivery_and_deduct_prior_duplicates() {
        // One packet per duplicate ACK, the packet form of 1 SMSS.
        let mut p = Prr::new(5);
        for i in 1..=2 {
            let d = p.non_sack_delivery(0, true);
            assert_eq!(d, 1);
            let pipe = p.non_sack_pipe(4);
            assert_eq!(pipe, 5 - i - 1);
            p.acknowledge(d, pipe, 2, false);
        }
        // One ACK acked the hole; the rest eat duplicate estimates (Linux
        // tcp_remove_reno_sacks).
        assert_eq!(p.non_sack_delivery(1, false), 1);
        assert_eq!(p.non_sack_pipe(3), 1);
        p.acknowledge(1, 1, 2, false);
        assert_eq!(p.non_sack_delivery(2, false), 1);
        assert_eq!(p.non_sack_pipe(3), 2);
        p.acknowledge(1, 2, 2, false);
        for _ in 0..20 {
            let d = p.non_sack_delivery(0, true);
            p.acknowledge(d, p.non_sack_pipe(2), 2, false);
        }
        assert_eq!(p.counters().1, 5);
        assert_eq!(p.non_sack_delivery(5, false), 0);
        // Duplicates before recovery lower inflight, not delivery, capped
        // by RecoverFS.
        let mut p = Prr::new(5);
        p.include_prior_duplicates(2);
        assert_eq!(p.non_sack_pipe(4), 2);
        assert_eq!(p.counters(), (5, 0, 0));
        p.include_prior_duplicates(10);
        assert_eq!(p.non_sack_pipe(9), 4);
        assert_eq!(p.non_sack_pipe(0), 0);
    }

    #[test]
    fn caller_units_estimator_policy_bounds_and_tick_precision() {
        for scale in [1, 1000] {
            let timebase = crate::connection::CallerTimebase {
                units_per_second: 1_000_000 * scale,
                ..crate::connection::CallerTimebase::default()
            };
            let mut rtt = RttEstimator::with_timebase(200_000, timebase);
            assert_eq!(rtt.rto(), 1_000_000 * scale);
            rtt.sample(100_000 * scale);
            assert_eq!(rtt.rto(), 300_000 * scale);
            for _ in 0..32 {
                rtt.backoff();
            }
            assert_eq!(rtt.rto(), 60_000_000 * scale);
            rtt.sample(u64::MAX);
            assert_eq!(rtt.rto(), 60_000_000 * scale);
            let mut tiny = RttEstimator::with_timebase(1, timebase);
            tiny.sample(1);
            assert_eq!(tiny.srtt(), Some(1));
            assert_eq!(tiny.rto(), 1 + 1000 * scale);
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
                let mut c =
                    Congestion::new(4, RecoveryAlgorithm::NewReno, InitialWindow::default(), iss);
                assert_eq!(c.initial_recover, Some(iss.wrapping_add(1)));
                assert_eq!(c.recover, None);
                for i in 1..=3 {
                    let entered = c.on_duplicate_ack(ack, 16, iss.wrapping_add(17), false);
                    assert_eq!(entered, i == 3 && ack == iss.wrapping_add(2));
                }
                if ack != iss.wrapping_add(2) {
                    assert_eq!(c.ssthresh(), MAX_WINDOW);
                }
            }
            let mut c =
                Congestion::new(4, RecoveryAlgorithm::NewReno, InitialWindow::default(), iss);
            let mut ack = iss.wrapping_add(2);
            c.on_ack(ack, 1, 0);
            assert_eq!(c.initial_recover, None);
            // Each advancement is bounded below half-space. Progress spans more
            // than a full sequence cycle without resurrecting the stale ISS.
            for _ in 0..10 {
                ack = ack.wrapping_add(1 << 29);
                c.on_ack(ack, 1 << 29, 0);
                assert_eq!(c.initial_recover, None);
            }
            for i in 1..=3 {
                assert_eq!(
                    c.on_duplicate_ack(ack, 16, ack.wrapping_add(16), false),
                    i == 3
                );
            }
        }
    }

    #[test]
    fn initial_ack_heuristic_requires_known_small_progress_and_preserves_loss_guards() {
        for iss in [Seq(100), Seq(u32::MAX)] {
            let end = iss.wrapping_add(1);
            let make =
                || Congestion::new(1000, RecoveryAlgorithm::NewReno, InitialWindow::Iw10, iss);
            for history in [None, Some(1), Some(4000), Some(4001)] {
                for cwnd in [1000, 1001] {
                    let mut c = make();
                    if let Some(advance) = history {
                        c.observe_ack_advance(end.wrapping_add(0u32.wrapping_sub(advance)), end);
                    }
                    c.cwnd = cwnd;
                    let allowed = history.is_some_and(|n| n <= 4000) && cwnd > 1000;
                    for i in 1..=3 {
                        assert_eq!(
                            c.on_duplicate_ack(end, 4000, end.wrapping_add(4000), false),
                            allowed && i == 3
                        );
                    }
                    assert_eq!(c.in_fast_recovery(), allowed);
                }
            }
            let mut c = make();
            c.observe_ack_advance(iss, end);
            let history = c.ack_history;
            for stale in [iss, end, end.wrapping_add(1 << 31)] {
                c.observe_ack_advance(end, stale);
                c.observe_ack(stale);
                assert_eq!(c.ack_history, history);
            }
            // A different duplicate edge cannot borrow a stored ACK's history.
            assert!(!c.initial_ack_heuristic_allows(iss));
            let mut c = make();
            c.observe_ack_advance(iss, end);
            c.on_timeout(4000, end.wrapping_add(4000));
            c.cwnd = 10000; // Even subsequent growth cannot revive the exception.
            assert!(!c.initial_ack_heuristic_allows(end));
            for _ in 0..3 {
                assert!(!c.on_duplicate_ack(end, 4000, end.wrapping_add(4000), false));
            }
            let boundary = end.wrapping_add(4000);
            c.observe_ack_advance(end, boundary);
            c.on_ack(boundary, 4000, 4000);
            c.cwnd = 10000;
            for _ in 0..3 {
                assert!(!c.on_duplicate_ack(boundary, 4000, boundary.wrapping_add(4000), false));
            }
            assert_eq!(c.recover, Some(boundary));
        }
    }

    #[test]
    fn partial_deflation_saturates_the_whole_signed_expression() {
        for (cwnd, acked, expected) in [(32, 36, 0), (31, 36, 0), (35, 36, 3), (2, 3, 0), (8, 4, 8)]
        {
            let mut c = Congestion::new(
                4,
                RecoveryAlgorithm::NewReno,
                InitialWindow::default(),
                Seq(0),
            );
            c.fast_recovery = true;
            c.recover = Some(Seq(100));
            c.cwnd = cwnd;
            assert!(c.on_ack(Seq(50), acked, 4));
            assert_eq!(c.cwnd(), expected);
            assert!(c.in_recovery());
        }
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc9937#section-6.2
    //= type=test
    //= reason=Packet counters accumulate current ACK only; independent per-ACK oracle and wire traces cover signed SACK trimming and no-SACK capped delivery.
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
            assert_eq!(p.counters(), (10, 0, 0));
            assert_eq!(p.credit(), 0);
            for i in 0..100 {
                // Exercise headroom discontinuities, one- and two-packet ACKs,
                // duplicate ACKs, banked credit and per-packet output without
                // changing epochs.
                let delivered = if i % 3 == 0 { 0 } else { 1 + i as u32 % 2 };
                let pipe = [0, threshold - 1, threshold, threshold + 1][i % 4];
                let old_credit = p.credit();
                p.acknowledge(delivered, pipe, threshold, false);
                let mut allowed = if pipe > threshold {
                    (p.delivered * u64::from(threshold))
                        .div_ceil(10)
                        .saturating_sub(p.out)
                } else {
                    p.delivered
                        .saturating_sub(p.out)
                        .max(u64::from(delivered))
                        .min(u64::from(threshold - pipe))
                };
                if delivered == 0 {
                    allowed = u64::from(old_credit);
                } else if p.out == 0 && allowed == 0 {
                    allowed = 1;
                }
                assert_eq!(u64::from(p.credit()), allowed);
                let packets = p.credit().min(1);
                p.sent(packets);
                assert_eq!(u64::from(p.credit()), allowed - u64::from(packets));
            }
        }
    }

    #[test]
    fn prr_crb_proportional_conservative_bound_and_no_duplicate_credit() {
        let mut prr = Prr::new(10);
        // ceil(3 * 5 / 10) packets: the proportional share rounds up to whole
        // packets, as Linux's div_u64(ssthresh * prr_delivered + d - 1, d).
        prr.acknowledge(3, 7, 5, false);
        assert_eq!(prr.credit(), 2);
        prr.sent(1);
        assert_eq!(prr.credit(), 1);
        prr.acknowledge(1, 3, 5, false);
        assert_eq!(prr.credit(), 2);
        prr.sent(2);
        // The two emitted packets raise pipe from 3 to 5. An unchanged
        // duplicate ACK supplies no further credit at the threshold.
        prr.acknowledge(0, 5, 5, false);
        assert_eq!(prr.credit(), 0);
        prr.acknowledge(1, 1, 5, false);
        assert_eq!(prr.credit(), 2);
    }

    // Linux 6.12 tcp_cwnd_reduction, transcribed in its signed packet
    // arithmetic, with RecoverFS as the divisor where Linux has prior_cwnd.
    // Returns the cwnd headroom: cwnd - inflight = sndcnt.
    fn linux_sndcnt(
        prr_delivered: &mut i64,
        prr_out: i64,
        newly_acked_sacked: i64,
        inflight: i64,
        ssthresh: i64,
        recover_fs: i64,
        safe: bool,
    ) -> Option<i64> {
        let delta = ssthresh - inflight;
        if newly_acked_sacked <= 0 {
            return None;
        }
        *prr_delivered += newly_acked_sacked;
        let mut sndcnt = if delta < 0 {
            (ssthresh * *prr_delivered + recover_fs - 1) / recover_fs - prr_out
        } else {
            let mut sndcnt = (*prr_delivered - prr_out).max(newly_acked_sacked);
            if safe {
                sndcnt += 1;
            }
            sndcnt.min(delta)
        };
        sndcnt = sndcnt.max(if prr_out != 0 { 0 } else { 1 });
        Some(sndcnt)
    }

    #[test]
    fn credit_matches_linux_tcp_cwnd_reduction_packet_model() {
        // Deterministic LCG over episodes of ACKs and whole-packet sends.
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = |bound: u64| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) % bound
        };
        for _ in 0..2000 {
            let recover_fs = 1 + next(64) as u32;
            let ssthresh = 1 + next(u64::from(recover_fs)) as u32;
            let mut p = Prr::new(recover_fs);
            let (mut delivered, mut out) = (0i64, 0i64);
            for _ in 0..32 {
                let newly = next(4) as u32;
                let inflight = next(2 * u64::from(recover_fs)) as u32;
                let safe = next(2) == 1;
                let before = p.credit();
                p.acknowledge(newly, inflight, ssthresh, safe);
                match linux_sndcnt(
                    &mut delivered,
                    out,
                    i64::from(newly),
                    i64::from(inflight),
                    i64::from(ssthresh),
                    i64::from(recover_fs),
                    safe,
                ) {
                    // A negative sndcnt sets cwnd below inflight: no packet.
                    Some(sndcnt) => assert_eq!(i64::from(p.credit()), sndcnt.max(0)),
                    None => assert_eq!(p.credit(), before),
                }
                assert_eq!(p.counters().1, delivered as u64);
                let sent = next(u64::from(p.credit()) + 1) as u32;
                p.sent(sent);
                out += i64::from(sent);
                assert_eq!(p.counters().2, out as u64);
            }
        }
    }

    #[test]
    fn prr_duplicate_ack_preserves_banked_credit_without_minting_delivery() {
        for (pipe, expected) in [(7, 2), (3, 2)] {
            let mut prr = Prr::new(10);
            prr.acknowledge(3, pipe, 5, false);
            assert_eq!(prr.credit(), expected);
            for _ in 0..4 {
                // also the state after repeated failed output
                prr.acknowledge(0, pipe, 5, false);
                assert_eq!(prr.credit(), expected);
                assert_eq!(prr.delivered, 3);
                assert_eq!(prr.out, 0);
            }
            prr.sent(1);
            // Reflect the successful retransmission in pipe. The proportional
            // bound is retained on zero delivery in either RFC9937 branch.
            prr.acknowledge(0, pipe + 1, 5, false);
            assert_eq!(prr.credit(), 1);
            assert_eq!(prr.delivered, 3);
            assert_eq!(prr.out, 1);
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
            let mut c = Congestion::new(
                1000,
                RecoveryAlgorithm::NewReno,
                InitialWindow::Iw10,
                Seq(u32::MAX),
            );
            if ecn {
                assert!(c.on_ecn(Seq(1), 16_000, Seq(16_001)));
            }
            assert!(c.on_sack_recovery(Seq(1), 16_000, Seq(16_001)));
            assert_eq!(c.ssthresh(), 8000);
            c.retransmission_lost(16_000);
            assert_eq!((c.cwnd(), c.ssthresh()), (4000, 4000));
            c.retransmission_lost(16_000);
            assert_eq!((c.cwnd(), c.ssthresh()), (2000, 2000));
            assert_eq!(c.recover, Some(Seq(16_001)));
            assert_eq!(c.ecn_end, None);
        }
        let mut c = Congestion::new(
            1000,
            RecoveryAlgorithm::NewReno,
            InitialWindow::Iw10,
            Seq(u32::MAX),
        );
        assert!(c.on_ecn(Seq(1), 16_000, Seq(16_001)));
        assert_eq!((c.cwnd(), c.ssthresh()), (5000, 8000));
        c.retransmission_lost(16_000);
        assert_eq!((c.cwnd(), c.ssthresh()), (2500, 2500));
    }

    #[test]
    // Partial test: estimator vectors and capped backoff; does not test Karn sample
    // exclusion or timer lifecycle.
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
    fn rtt_vectors_and_backoff() {
        let mut rtt = RttEstimator::new(MIN_RTO);
        assert_eq!(rtt.rto(), 1_000_000);
        rtt.sample(1_000_000);
        assert_eq!(
            (rtt.srtt, rtt.variance, rtt.rto()),
            (Some(1_000_000), 500_000, 3_000_000)
        );
        rtt.sample(2_000_000);
        assert_eq!(
            (rtt.srtt, rtt.variance, rtt.rto()),
            (Some(1_125_000), 625_000, 3_625_000)
        );
        rtt.sample(1_000_000);
        assert_eq!(
            (rtt.srtt, rtt.variance, rtt.rto()),
            (Some(1_109_375), 500_000, 3_109_375)
        );
        rtt.backoff();
        // Partial test: doubling the RTO; slow start and congestion avoidance are tested
        // separately.
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.2
        //= type=test
        //# A TCP endpoint MUST implement the basic congestion control algorithms slow
        //# start, congestion avoidance, and exponential backoff of RTO to avoid creating
        //# congestion collapse conditions (MUST-19).
        assert_eq!(rtt.rto(), 6_218_750);
        for _ in 0..100 {
            rtt.backoff();
        }
        assert_eq!(rtt.rto(), MAX_RTO);
        rtt.sample(1_000_000);
        assert!(rtt.rto() < MAX_RTO);
    }

    #[test]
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
    //= https://www.rfc-editor.org/rfc/rfc6298#section-2
    //= type=test
    //= reason=Default one-second minimum and estimator granularity.
    //# To compute the current RTO, a TCP sender maintains two state variables, SRTT (smoothed
    //# round-trip time) and RTTVAR (round-trip time variation). In addition, we assume a
    //# clock granularity of G seconds.
    fn rtt_floor_granularity_and_extremes() {
        let mut rtt = RttEstimator::new(MIN_RTO);
        rtt.sample(0);
        assert_eq!(rtt.rto(), MIN_RTO);
        rtt.sample(1);
        assert_eq!(rtt.rto(), MIN_RTO);
        let mut rtt = RttEstimator::new(MIN_RTO);
        for _ in 0..100 {
            rtt.sample(2_000_000);
        }
        assert_eq!(rtt.rto(), 2_001_000);
        let mut rtt = RttEstimator::new(MIN_RTO);
        rtt.sample(u64::MAX);
        rtt.sample(u64::MAX);
        assert_eq!(rtt.srtt, Some(u64::MAX));
        assert_eq!(rtt.rto(), MAX_RTO);
        rtt.sample(0);
        assert_eq!(rtt.srtt, Some((7 * u64::MAX as u128 / 8) as u64));
        assert_eq!(rtt.rto(), MAX_RTO);
    }

    #[test]
    fn smoothing_rounds_down_across_word_boundaries() {
        let bases = [0, 1 << 32, 1 << 63, u64::MAX - 7];
        for old_base in bases {
            for sample_base in bases {
                for old in old_base..=old_base + 7 {
                    for sample in sample_base..=sample_base + 7 {
                        let a = u128::from(old);
                        let b = u128::from(sample);
                        assert_eq!(smooth::<2>(old, sample), ((3 * a + b) / 4) as u64);
                        assert_eq!(smooth::<3>(old, sample), ((7 * a + b) / 8) as u64);
                    }
                }
            }
        }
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
        for minimum in [1, 200_000, 1_000_000, MAX_RTO] {
            let mut rtt = RttEstimator::new(minimum);
            assert_eq!(rtt.rto(), 1_000_000);
            rtt.backoff();
            assert_eq!(rtt.rto(), 2_000_000);
            rtt.sample(100_000);
            assert_eq!(rtt.rto(), 300_000u64.max(minimum));
            rtt.backoff();
            assert_eq!(rtt.rto(), (300_000u64.max(minimum) * 2).min(MAX_RTO));
            for _ in 0..100 {
                rtt.backoff();
            }
            assert_eq!(rtt.rto(), MAX_RTO);
            for _ in 0..100 {
                rtt.sample(1);
            }
            assert_eq!(rtt.rto(), minimum.max(1001));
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
            let mut c = Congestion::new(
                1000,
                RecoveryAlgorithm::NewReno,
                InitialWindow::Iw10,
                Seq(u32::MAX),
            );
            if ecn {
                assert!(c.on_ecn(Seq(1), 10_000, Seq(10_001)));
            }
            assert!(c.on_tlp_repair(Seq(5001), 10_000, Seq(10_001)));
            assert_eq!(c.ssthresh(), 5000);
            assert_eq!(c.recover, None);
            assert_eq!(c.tlp_reduction_end, Some(Seq(10_001)));
            assert!(!c.in_recovery());
            assert!(!c.on_tlp_repair(Seq(5001), 5000, Seq(10_001)));
            assert!(!c.on_ecn(Seq(5001), 5000, Seq(10_001)));
            assert!(c.on_sack_recovery(Seq(5001), 5000, Seq(10_001)));
            assert_eq!(c.ssthresh(), 5000);
            assert!(c.in_recovery());
            assert!(!c.on_ack(Seq(10_001), 5000, 0));
            assert!(!c.in_recovery());
            assert!(!c.on_ack(Seq(10_002), 1, 0));
            assert_eq!(c.tlp_reduction_end, None);
            assert!(c.on_sack_recovery(Seq(10_002), 4000, Seq(14_002)));
            assert_eq!(c.ssthresh(), 2000); // A genuinely later flight reduces again.
        }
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
        for (mss, expected) in [
            (1, 4),
            (1_095, 4_380),
            (1_096, 3_288),
            (1_448, 4_344),
            (2_190, 6_570),
            (2_191, 4_382),
            (u32::MAX, MAX_WINDOW),
        ] {
            for algorithm in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
                let c = Congestion::new(mss, algorithm, InitialWindow::Rfc5681, Seq(u32::MAX));
                assert_eq!(c.cwnd(), expected);
                assert_eq!(c.initial_window(), expected);
            }
        }
    }

    #[test]
    fn tlp_loss_response_shares_ecn_and_recovery_epoch_guards() {
        let mut c = Congestion::new(
            1000,
            RecoveryAlgorithm::NewReno,
            InitialWindow::Iw10,
            Seq(u32::MAX),
        );
        assert!(c.on_ecn(Seq(1), 8000, Seq(8001)));
        assert_eq!(c.ssthresh(), 4000);
        assert!(c.on_sack_recovery(Seq(7001), 2000, Seq(8001)));
        assert_eq!(c.ssthresh(), 4000); // do not halve again inside ECN epoch
        assert!(!c.on_sack_recovery(Seq(7001), 2000, Seq(8001)));
        c.cancel_sack_recovery();
        assert!(!c.on_sack_recovery(Seq(7001), 2000, Seq(8001)));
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
        for (mss, window) in [
            (1_000, 10_000),
            (1_460, 14_600),
            (3_000, 14_600),
            (8_000, 16_000),
            (u32::MAX, MAX_WINDOW),
        ] {
            for algorithm in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
                let mut c = Congestion::new(mss, algorithm, InitialWindow::Iw10, Seq(u32::MAX));
                assert_eq!(c.cwnd(), window);
                c.on_ack(Seq(1), 1, 0);
                c.restart_after_idle(c.initial_window());
                assert_eq!(c.cwnd(), window);
                c.on_timeout(window, Seq(2));
                assert_eq!(c.cwnd(), mss.min(MAX_WINDOW));
                c.restart_after_idle(c.initial_window());
                assert_eq!(c.cwnd(), mss.min(MAX_WINDOW));
            }
        }
        let mut c = Congestion::new(
            3_000,
            RecoveryAlgorithm::default(),
            InitialWindow::Iw10,
            Seq(u32::MAX),
        );
        c.set_initial_mss(1_000, false);
        assert_eq!(c.cwnd(), 10_000);
        c.set_mss(500);
        assert_eq!(c.cwnd(), 5_000);
        c.set_mss(1_000);
        assert_eq!(c.cwnd(), 5_000);
        c.restart_after_idle(c.initial_window());
        assert_eq!(c.cwnd(), 5_000);
        c.on_timeout(5_000, Seq(100));
        c.set_initial_mss(500, true);
        assert_eq!(c.cwnd(), 500);
    }

    #[test]
    // Partial test: initial window, ACK-driven growth, timeout reduction, and congestion-
    // avoidance byte counting; not end-to-end congestion-control conformance.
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
    fn initial_slow_start_and_byte_counting() {
        for (mss, window) in [(500, 2_000), (1_000, 4_000), (1_460, 4_380), (3_000, 6_000)] {
            assert_eq!(
                Congestion::new(
                    mss,
                    RecoveryAlgorithm::default(),
                    InitialWindow::default(),
                    Seq(u32::MAX)
                )
                .cwnd(),
                window
            );
        }
        let mut c = Congestion::new(
            1_000,
            RecoveryAlgorithm::default(),
            InitialWindow::default(),
            Seq(u32::MAX),
        );
        c.on_ack(Seq(100), 100, 0);
        assert_eq!(c.cwnd(), 4_100);
        c.on_ack(Seq(2_100), 2_000, 0);
        assert_eq!(c.cwnd(), 5_100);
        c.on_timeout(8_000, Seq(10_000));
        assert_eq!(c.ssthresh(), 4_000);
        for i in 1..=3 {
            c.on_ack(Seq(i * 1_000), 1_000, 5_000);
        }
        assert_eq!(c.cwnd(), 4_000);
        for i in 1..4_000 {
            c.on_ack(Seq(3_000 + i), 1, 5_000);
        }
        assert_eq!(c.cwnd(), 4_000);
        c.on_ack(Seq(7_000), 1, 5_000);
        assert_eq!(c.cwnd(), 5_000);
        c.on_ack(Seq(7_000), 0, 5_000);
        assert_eq!(c.cwnd(), 5_000);
    }

    fn three_duplicates(c: &mut Congestion, flight: u32, end: Seq) -> bool {
        assert!(!c.on_duplicate_ack(Seq(1), flight, end, false));
        assert!(!c.on_duplicate_ack(Seq(1), flight, end, false));
        c.on_duplicate_ack(Seq(1), flight, end, false)
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc5681#section-4.3
    //= type=test
    //= reason=Enhanced SACK recovery target halves eligible flight with two-MSS floor; sack_entry_partial_and_full_ack asserts 8000 -> 4000 and minimum case. Negotiated SACK/non-RACK and RACK lost-retransmission responses separately tested; ECN shared epoch is distinct policy.
    //# That is, when the first loss in a window of data is detected, ssthresh MUST be set to no
    //# more than the value given by equation (4).
    fn sack_entry_partial_and_full_ack() {
        for algorithm in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
            for base in [Seq(0), Seq(u32::MAX - 3_999)] {
                for extra in [0, 1] {
                    let end = base.wrapping_add(8_000);
                    let mut c =
                        Congestion::new(1_000, algorithm, InitialWindow::default(), Seq(u32::MAX));
                    c.acknowledged = 3_000;
                    assert!(c.on_sack_recovery(base, 8_000, end));
                    assert_eq!((c.cwnd(), c.ssthresh()), (4_000, 4_000));
                    assert!(c.sack_recovery);
                    assert!(!c.fast_recovery);
                    assert_eq!(c.acknowledged, 0);
                    assert!(!c.on_sack_recovery(end, 2_000, end.wrapping_add(4_000)));
                    assert!(!three_duplicates(&mut c, 8_000, end));
                    assert!(!c.on_ack(base, 0, 8_000));
                    assert!(!c.on_ack(end.wrapping_add(1 << 31), 1, 8_000));
                    assert!(c.sack_recovery);
                    assert!(!c.on_ack(base.wrapping_add(2_000), 2_000, 6_000));
                    assert!(!c.on_ack_with_ecn(base.wrapping_add(3_000), 1_000, 5_000, true, None));
                    assert_eq!(c.cwnd(), 4_000);
                    assert_eq!(c.acknowledged, 0);
                    assert!(c.sack_recovery);
                    assert!(!c.on_ack_with_ecn(
                        end.wrapping_add(extra),
                        5_000 + extra,
                        0,
                        true,
                        None
                    ));
                    assert!(!c.sack_recovery);
                    assert_eq!(c.cwnd(), 2_000);
                    assert_eq!(c.recover, if extra == 0 { Some(end) } else { None });
                    assert!(c.on_sack_recovery(
                        end.wrapping_add(extra),
                        1_000,
                        end.wrapping_add(4_000)
                    ));
                    assert_eq!((c.cwnd(), c.ssthresh()), (2_000, 2_000));
                }
            }
        }
        let mut c = Congestion::new(
            1_000,
            RecoveryAlgorithm::default(),
            InitialWindow::default(),
            Seq(u32::MAX),
        );
        assert!(three_duplicates(&mut c, 8_000, Seq(8_000)));
        assert!(!c.on_sack_recovery(Seq(8_000), 2_000, Seq(12_000)));
        assert!(c.fast_recovery);
        assert!(!c.sack_recovery);
        assert_eq!(c.cwnd(), 7_000);
    }

    #[test]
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
    fn sack_timeout_boundary_and_cancel_preserve_epoch() {
        for end in [Seq(10_000), Seq(0), Seq(u32::MAX)] {
            let mut c = Congestion::new(
                1_000,
                RecoveryAlgorithm::default(),
                InitialWindow::default(),
                Seq(u32::MAX),
            );
            assert!(c.on_sack_recovery(end.wrapping_add(u32::MAX - 7_999), 8_000, end));
            c.on_timeout(8_000, end);
            assert!(!c.sack_recovery);
            assert!(!c.fast_recovery);
            assert_eq!((c.cwnd(), c.ssthresh()), (1_000, 4_000));
            for ack in [end.wrapping_add(u32::MAX), end.wrapping_add(1 << 31)] {
                assert!(!c.on_sack_recovery(ack, 4_000, end.wrapping_add(4_000)));
                assert_eq!(c.cwnd(), 1_000);
                assert_eq!(c.recover, Some(end));
            }
            assert!(c.on_sack_recovery(end, 4_000, end.wrapping_add(4_000)));
            assert_eq!(c.cwnd(), 2_000);
            c.on_retransmit(end.wrapping_add(1_000));
            let retransmitted_end = c.retransmitted_end;
            let recover = c.recover;
            let timeout_retransmitted = c.timeout_retransmitted;
            c.cancel_sack_recovery();
            c.cancel_sack_recovery();
            assert!(!c.sack_recovery);
            assert!(!c.fast_recovery);
            assert_eq!((c.cwnd(), c.ssthresh()), (2_000, 2_000));
            assert_eq!(c.recover, recover);
            assert_eq!(c.retransmitted_end, retransmitted_end);
            assert_eq!(c.timeout_retransmitted, timeout_retransmitted);
            assert!(!three_duplicates(&mut c, 4_000, end.wrapping_add(4_000)));
            assert_eq!(c.cwnd(), 2_000);
            assert!(!c.on_ecn(end, 4_000, end.wrapping_add(4_000)));
        }
    }

    #[test]
    fn sack_ecn_epoch_shares_only_current_reduction() {
        for base in [Seq(0), Seq(u32::MAX - 3_999)] {
            let end = base.wrapping_add(16_000);
            for extra in [0, 1] {
                let mut c = Congestion::new(
                    1_000,
                    RecoveryAlgorithm::default(),
                    InitialWindow::default(),
                    Seq(u32::MAX),
                );
                assert!(c.on_ecn(base, 16_000, end));
                assert!(c.on_sack_recovery(
                    end.wrapping_add(extra),
                    4_000,
                    end.wrapping_add(4_000)
                ));
                let threshold = if extra == 0 { 8_000 } else { 2_000 };
                assert_eq!((c.cwnd(), c.ssthresh()), (threshold, threshold));
            }
            let mut c = Congestion::new(
                1_000,
                RecoveryAlgorithm::default(),
                InitialWindow::default(),
                Seq(u32::MAX),
            );
            assert!(c.on_ecn(base, 16_000, end));
            assert!(c.on_sack_recovery(base, 4_000, end));
            assert_eq!((c.cwnd(), c.ssthresh()), (8_000, 8_000));
            assert!(!c.on_ecn(base, 4_000, end));
            c.cancel_sack_recovery();
            assert_eq!(c.ecn_end, Some(end));
            assert!(!c.on_ecn(end, 4_000, end));
        }
    }

    #[test]
    fn sack_arbitrary_retransmissions_keep_rto_accounting() {
        for base in [Seq(0), Seq(u32::MAX - 3_999)] {
            for acked in [2_000, 3_000] {
                let end = base.wrapping_add(16_000);
                let mut c = Congestion::new(
                    1_000,
                    RecoveryAlgorithm::default(),
                    InitialWindow::default(),
                    Seq(u32::MAX),
                );
                assert!(c.on_ecn(base, 16_000, end));
                assert!(c.on_sack_recovery(base, 16_000, end));
                c.on_retransmit(base.wrapping_add(3_000));
                c.on_retransmit(base.wrapping_add(1_000));
                assert_eq!(c.retransmitted_end, Some(base.wrapping_add(3_000)));
                c.timeout_retransmitted = true;
                assert!(!c.on_ack_with_ecn(
                    base.wrapping_add(acked),
                    acked,
                    16_000 - acked,
                    true,
                    None
                ));
                assert!(!c.timeout_retransmitted);
                assert_eq!(c.retransmitted_end.is_some(), acked < 3_000);
                assert_eq!(c.cwnd(), 8_000);
                c.on_timeout(16_000 - acked, end);
                assert_eq!(c.ssthresh(), if acked < 3_000 { 4_000 } else { 8_000 });
                assert!(!c.sack_recovery);
                assert_eq!(c.cwnd(), 1_000);
            }
        }
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc6582#section-2
    //= type=test
    //= reason=Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Controller assertions only, not wire retransmission or timer management.
    //# When in fast recovery, this variable records the send sequence number that must be
    //# acknowledged before the fast recovery procedure is declared to be over.
    // Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Controller assertions only, not wire retransmission or timer management.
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
        let mut c = Congestion::new(
            1_000,
            RecoveryAlgorithm::default(),
            InitialWindow::default(),
            Seq(u32::MAX),
        );
        assert!(three_duplicates(&mut c, 8_000, Seq(8_000)));
        assert_eq!((c.ssthresh(), c.cwnd()), (4_000, 7_000));
        assert!(!c.on_duplicate_ack(Seq(1), 8_000, Seq(8_000), false));
        assert_eq!(c.cwnd(), 8_000);
        assert!(c.on_ack(Seq(2_000), 2_000, 6_000));
        assert_eq!(c.cwnd(), 7_000);
        assert!(c.on_ack(Seq(2_500), 500, 5_500));
        assert_eq!(c.cwnd(), 6_500);
        assert!(!c.on_duplicate_ack(Seq(1), 5_500, Seq(8_000), false));
        assert_eq!(c.cwnd(), 7_500);
        assert!(!c.on_ack(Seq(8_000), 5_500, 0));
        assert_eq!(c.cwnd(), 2_000);
        assert!(!c.fast_recovery);
        assert!(!three_duplicates(&mut c, 4_000, Seq(12_000)));
        c.on_ack(Seq(8_001), 1, 3_999);
        assert!(three_duplicates(&mut c, 3_999, Seq(12_000)));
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
        for algorithm in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
            for base in [Seq(0), Seq(u32::MAX - 3_999)] {
                for acked in [500, 2_000, 8_000, 9_000] {
                    let end = base.wrapping_add(8_000);
                    let mut c =
                        Congestion::new(1_000, algorithm, InitialWindow::default(), Seq(u32::MAX));
                    assert!(three_duplicates(&mut c, 8_000, end));
                    // Control-only and ambiguous ACKs cannot exit recovery.
                    assert!(!c.on_ack(base, 0, 8_000));
                    assert!(!c.on_ack(end.wrapping_add(1 << 31), 1, 8_000));
                    assert!(c.fast_recovery);
                    let partial = acked < 8_000;
                    let stays = partial && algorithm == RecoveryAlgorithm::NewReno;
                    assert_eq!(
                        c.on_ack(
                            base.wrapping_add(acked),
                            acked,
                            8_000u32.saturating_sub(acked)
                        ),
                        stays
                    );
                    assert_eq!(c.fast_recovery, stays);
                    let expected = if algorithm == RecoveryAlgorithm::Reno {
                        4_000
                    } else if partial {
                        7_000 - acked + if acked >= 1_000 { 1_000 } else { 0 }
                    } else {
                        2_000
                    };
                    assert_eq!(c.cwnd(), expected);
                    assert_eq!(c.recover, if acked > 8_000 { None } else { Some(end) });
                    if algorithm == RecoveryAlgorithm::Reno && partial {
                        assert!(!three_duplicates(&mut c, 6_000, end));
                        assert_eq!(c.cwnd(), 4_000);
                        assert!(!c.on_ecn(end, 6_000, end));
                    }
                }
            }
        }
    }

    #[test]
    // Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Timeout guard tested at ordinary and wrapping sequence boundaries.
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
    // Ordinary no-SACK NewReno (default) only; not selectable Reno or negotiated-SACK RACK/PRR recovery. Timeout guard tested at ordinary and wrapping sequence boundaries.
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
        for algorithm in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
            for end in [Seq(10_000), Seq(0), Seq(u32::MAX)] {
                let mut c =
                    Congestion::new(1_000, algorithm, InitialWindow::default(), Seq(u32::MAX));
                c.on_timeout(10_000, end);
                assert_eq!((c.cwnd(), c.ssthresh()), (1_000, 5_000));
                c.on_timeout(2_000, end);
                assert_eq!(c.ssthresh(), 5_000);
                assert!(!three_duplicates(&mut c, 10_000, end));
                c.on_ack(end.wrapping_add(u32::MAX), 1, 1);
                assert!(!three_duplicates(&mut c, 4_000, end.wrapping_add(4_000)));
                c.on_ack(end, 1, 4_000);
                assert!(!three_duplicates(&mut c, 4_000, end.wrapping_add(4_000)));
                c.on_ack(end.wrapping_add(1), 1, 3_999);
                assert!(three_duplicates(&mut c, 3_999, end.wrapping_add(4_000)));
                assert_eq!(
                    c.on_ack(end.wrapping_add(1_001), 1_000, 2_999),
                    algorithm == RecoveryAlgorithm::NewReno
                );
                assert!(!c.on_ack(end.wrapping_add(4_000), 2_999, 0));
                c.on_timeout(8_000, end.wrapping_add(8_000));
                assert_eq!(c.ssthresh(), 4_000);
                c.on_ack(end.wrapping_add(8_001), 1, 7_999);
                assert!(three_duplicates(&mut c, 7_999, end.wrapping_add(16_000)));
                assert!(c.fast_recovery);
                let new_end = end.wrapping_add(20_000);
                c.on_timeout(11_999, new_end);
                assert!(!c.fast_recovery);
                assert_eq!(c.recover, Some(new_end));
                assert_eq!(c.cwnd(), 1_000);
            }
        }
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc5681#section-4.1
    //= type=test
    //= reason=restart_after_idle sets min(cwnd,selected IW), never increases a reduced cwnd; both algorithm choices assert reduced and grown values. iw10_transmit_idle_restart_and_data_rto covers the last-data idle trigger; default_initial_window_piecewise_boundaries and initial_window_uses_negotiated_effective_mss cover default IW calculation.
    //# For the purposes of this standard, we define RW = min(IW,cwnd).
    fn mss_idle_reset_and_saturation() {
        for algorithm in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
            let mut c = Congestion::new(1_000, algorithm, InitialWindow::default(), Seq(u32::MAX));
            c.on_ack(Seq(1_000), 1_000, 0);
            c.set_mss(500);
            assert_eq!(c.cwnd(), 2_500);
            c.restart_after_idle(c.initial_window());
            assert_eq!(c.cwnd(), 2_000);
            c.on_timeout(10_000, Seq(10_000));
            c.restart_after_idle(c.initial_window());
            assert_eq!(c.cwnd(), 500);
            c.set_mss(1_000);
            assert_eq!(c.cwnd(), 1_000);
            let mut c =
                Congestion::new(u32::MAX, algorithm, InitialWindow::default(), Seq(u32::MAX));
            assert_eq!(c.cwnd(), MAX_WINDOW);
            c.on_ack(Seq(1), u32::MAX, u32::MAX);
            assert_eq!(c.cwnd(), MAX_WINDOW);
            assert!(three_duplicates(&mut c, u32::MAX, Seq(10)));
            c.on_duplicate_ack(Seq(1), u32::MAX, Seq(10), false);
            assert_eq!((c.cwnd(), c.ssthresh()), (MAX_WINDOW, MAX_WINDOW));
            c.set_mss(u32::MAX);
            c.on_timeout(u32::MAX, Seq(10));
            assert_eq!((c.cwnd(), c.ssthresh()), (MAX_WINDOW, MAX_WINDOW));
            let mut c = Congestion::new(1_000, algorithm, InitialWindow::default(), Seq(u32::MAX));
            c.on_duplicate_ack(Seq(1), 4_000, Seq(4_000), false);
            c.on_duplicate_ack(Seq(1), 4_000, Seq(4_000), false);
            c.reset_duplicate_acks();
            assert!(three_duplicates(&mut c, 4_000, Seq(4_000)));
        }
    }

    #[test]
    #[should_panic]
    fn zero_mss_rejected() {
        Congestion::new(
            0,
            RecoveryAlgorithm::default(),
            InitialWindow::default(),
            Seq(u32::MAX),
        );
    }

    #[test]
    #[should_panic]
    fn zero_mss_update_rejected() {
        Congestion::new(
            1_000,
            RecoveryAlgorithm::default(),
            InitialWindow::default(),
            Seq(u32::MAX),
        )
        .set_mss(0);
    }
    #[test]
    fn ecn_retransmission_loss_and_ack_boundaries_wrap() {
        for algorithm in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
            for base in [Seq(100), Seq(u32::MAX - 12_499)] {
                for acked_retransmission in [0, 500, 1000] {
                    let end = base.wrapping_add(16_000);
                    let mut c =
                        Congestion::new(1000, algorithm, InitialWindow::default(), Seq(u32::MAX));
                    assert!(c.on_ecn(base, 16_000, end));
                    assert_eq!(c.ssthresh(), 8000);
                    assert!(three_duplicates(&mut c, 16_000, end));
                    c.on_retransmit(base.wrapping_add(1000));
                    assert_eq!(
                        c.on_ack(base.wrapping_add(12_000), 12_000, 4000),
                        algorithm == RecoveryAlgorithm::NewReno
                    );
                    c.on_retransmit(base.wrapping_add(13_000));
                    // A shorter retransmission must not forget still-outstanding bytes.
                    c.on_retransmit(base.wrapping_add(12_500));
                    if acked_retransmission != 0 {
                        assert_eq!(
                            c.on_ack(
                                base.wrapping_add(12_000 + acked_retransmission),
                                acked_retransmission,
                                4000 - acked_retransmission
                            ),
                            algorithm == RecoveryAlgorithm::NewReno
                        );
                    }
                    c.on_timeout(4000 - acked_retransmission, end);
                    let threshold = if acked_retransmission == 1000 {
                        8000
                    } else {
                        2000
                    };
                    assert_eq!(c.ssthresh(), threshold);
                    c.on_timeout(4000 - acked_retransmission, end);
                    assert_eq!(c.ssthresh(), threshold);
                }
            }
        }
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc3168#section-5
    //= type=test
    //= reason=TCP sender reduction only: helper asserts cwnd/threshold reduction, mixed loss/ECN epoch and no duplicate response; connection asserts repeated ECE and no ECN-driven retransmission. Generic non-TCP transports are not provided.
    //# Upon the receipt by an ECN-Capable transport of a single CE packet,
    //# the congestion control algorithms followed at the end-systems MUST be
    //# essentially the same as the congestion control response to a *single*
    //# dropped packet.
    // Actor/condition: TCP sender/congestion controller; single CE indication in eligible original-flight epoch.
    //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
    //= type=test
    //= reason=Negotiated non-SACK Reno/NewReno: ecn_duplicate_and_advancing_ack_growth_boundaries asserts entry/later duplicate-ECE suppression and advancing/non-ECE contrasts; ecn_duplicate_entry_below_threshold_and_covering_ack_exit traces successive reductions to cwnd<ssthresh, capped ECE entry and covering-ECE exit, normal non-ECE exit and preserved wire retransmission. No general inherited recovery-compliance claim.
    //# The sending
    //# TCP SHOULD NOT increase the congestion window in response to the
    //# receipt of an ECN-Echo ACK packet.
    // Actor/condition: TCP sender/congestion controller; accepted ECE ACK.
    //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
    //= type=test
    //= reason=Reno/NewReno helper epoch/threshold assertions plus connection emitted-retransmission-versus-pending-loss RTO assertions. No router congestion-detection claim.
    //# TCP should not react to congestion indications more than once every window of data (or more loosely, more than once every round-trip time). That is, the TCP sender's congestion window should be reduced only once in response to a series of dropped and/or CE packets from a single window of data. In addition, the TCP source should not decrease the slow-start threshold, ssthresh, if it has been decreased within the last round trip time. However, if any retransmitted packets are dropped, then this is interpreted by the source TCP as a new instance of congestion.
    // Actor/condition: TCP endpoint; mixed ECN/loss epoch and lost retransmission.
    //= https://www.rfc-editor.org/rfc/rfc3168#section-5
    //= type=test
    //= reason=Original-flight reduction epoch assertions combine ECN and actual loss; retransmission loss remains a new event, as refined in section 6.1.2.
    //# An additional goal is that the end-systems should react to congestion at most once per window of data (i.e., at most once per round-trip time), to avoid reacting multiple times to multiple indications of congestion within a round-trip time.
    // Actor/condition: TCP endpoint; multiple indications within original-flight epoch.
    //= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
    //= type=test
    //= reason=Congestion helper asserts cwnd/threshold values after eligible ECN and mixed-loss epochs; one-MSS timer rate reduction is separately audited.
    //# That is, the TCP source halves the congestion window "cwnd" and reduces the slow start threshold "ssthresh".
    // Actor/condition: TCP endpoint; eligible ECE ACK.
    fn ecn_loss_recovery_shares_reduction_but_not_retransmission() {
        for algorithm in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
            for base in [Seq(0), Seq(u32::MAX - 3_999)] {
                let end = base.wrapping_add(4_000);
                let mut c =
                    Congestion::new(1_000, algorithm, InitialWindow::default(), Seq(u32::MAX));
                assert!(c.on_ecn(base, 4_000, end));
                assert_eq!((c.cwnd(), c.ssthresh()), (2_000, 2_000));
                assert!(!c.on_ecn(end, 4_000, end));
                // A real loss in the ECN window still fast retransmits, without
                // a second threshold reduction (flight is intentionally smaller).
                assert!(three_duplicates(&mut c, 2_000, end));
                assert_eq!(c.ssthresh(), 2_000);
                assert!(!c.on_ecn(base, 2_000, end));
                assert_eq!(
                    c.on_ack_with_ecn(base.wrapping_add(1_000), 1_000, 1_000, true, None),
                    algorithm == RecoveryAlgorithm::NewReno
                );
                assert!(!c.on_ack_with_ecn(end, 1_000, 0, true, None));
                assert!(!c.fast_recovery);
                assert!(!c.on_ecn(end, 2_000, end));
                assert!(c.on_ecn(end.wrapping_add(1), 2_000, end.wrapping_add(2_000)));

                let mut c =
                    Congestion::new(1_000, algorithm, InitialWindow::default(), Seq(u32::MAX));
                assert!(three_duplicates(&mut c, 8_000, end));
                let threshold = c.ssthresh();
                assert!(!c.on_ecn(end, 8_000, end));
                assert_eq!(c.ssthresh(), threshold);
                c.on_timeout(2_000, end);
                assert_eq!(c.cwnd(), 1_000);
                assert!(!c.on_ecn(end, 2_000, end));

                let mut c =
                    Congestion::new(1_000, algorithm, InitialWindow::default(), Seq(u32::MAX));
                assert!(c.on_ecn(base, 8_000, end));
                let threshold = c.ssthresh();
                c.on_timeout(2_000, end);
                assert_eq!(c.ssthresh(), threshold);
                assert_eq!(c.cwnd(), 1_000);
            }
        }
    }

    #[test]
    fn hystart_suppressed_ack_does_not_supply_the_next_acks_sample() {
        let mut c = Congestion::new(
            1000,
            RecoveryAlgorithm::NewReno,
            InitialWindow::Iw10,
            Seq(0),
        )
        .with_congestion(CongestionAlgorithm::Cubic, CallerTimebase::default());
        let end = Seq(8001);
        let sampled = StartupAck {
            rtt: Some(100),
            snd_nxt: end,
            paced: false,
        };
        c.on_ack_with_ecn(Seq(1001), 1000, 7000, true, Some(sampled));
        assert_eq!(c.startup_state(), Some((0, None, 0, None)));
        let unsampled = StartupAck {
            rtt: None,
            ..sampled
        };
        c.on_ack_with_ecn(Seq(2001), 1000, 6000, false, Some(unsampled));
        assert_eq!(c.startup_state(), Some((0, None, 0, Some(end))));
        c.on_ack_with_ecn(Seq(3001), 1000, 5000, false, Some(sampled));
        assert_eq!(c.startup_state(), Some((1, None, 0, Some(end))));
    }

    #[test]
    fn on_drained_ack_matches_general_ack_across_states() {
        use alloc::format;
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
            fn chance(&mut self, p: u64) -> bool {
                self.below(100) < p
            }
        }

        let mut compared = 0usize;
        let mut saw_initial_recover_retained = 0usize;
        let mut saw_initial_recover_cleared = 0usize;
        let mut saw_probe_response = 0usize;
        let mut saw_cubic_ca = 0usize;
        let mut saw_hystart_exit = 0usize;

        for seed in 1..=120u64 {
            let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
            let recovery_alg =
                [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno][rng.below(2) as usize];
            let cc_alg = if rng.chance(65) {
                CongestionAlgorithm::Cubic
            } else {
                CongestionAlgorithm::Reno
            };
            let hystart_on = rng.chance(70);
            let mss = [536, 1000, 1460][rng.below(3) as usize];
            let iss = match rng.below(3) {
                0 => Seq(u32::MAX - 2500),
                1 => Seq(rng.next() as u32),
                _ => Seq(1000),
            };
            let timebase = CallerTimebase::default();
            let mut a = Congestion::new(mss, recovery_alg, InitialWindow::Iw10, iss)
                .with_congestion(cc_alg, timebase)
                .with_cubic_hystart(hystart_on);
            let mut una = iss.wrapping_add(1);
            let mut now = 10_000u64;
            let mut rtt = 10_000u64;

            for step in 0..80 {
                // Occasionally set optional epochs or probe_response before testing a drained ACK.
                if step == 0 && rng.chance(50) {
                    // Keep initial_recover active (ack == iss + 1 vs advancing past it).
                    assert_eq!(a.initial_recover, Some(iss.wrapping_add(1)));
                }
                if rng.chance(15) {
                    a.duplicate_acks = (1 + rng.below(2)) as u8;
                }
                if rng.chance(10) {
                    a.timeout_retransmitted = true;
                }
                if rng.chance(12) {
                    let edge = una.wrapping_add(rng.below(4 * u64::from(mss)) as u32);
                    a.retransmitted_end = Some(edge);
                }
                if rng.chance(12) {
                    let edge = una.wrapping_add(rng.below(4 * u64::from(mss)) as u32);
                    a.tlp_reduction_end = Some(edge);
                }
                if rng.chance(12) {
                    let edge = una.wrapping_add(rng.below(4 * u64::from(mss)) as u32);
                    a.recover = Some(edge);
                }
                if rng.chance(12) {
                    let edge = una.wrapping_add(rng.below(4 * u64::from(mss)) as u32);
                    a.ecn_end = Some(edge);
                }
                if rng.chance(12) && a.probe_response.is_none() {
                    a.begin_probe_response(una, (2 * mss).max(1));
                } else if a.probe_response.is_some() && rng.chance(50) {
                    a.commit_probe_response();
                }

                // Occasionally drive a loss + recovery exit so CUBIC enters CA or updates ssthresh.
                if rng.chance(8) && a.probe_response.is_none() {
                    let flight = a.cwnd().max(mss);
                    let end = una.wrapping_add(flight);
                    a.on_timeout(flight, end);
                }

                // Simulate a flight drained by one cumulative ACK.
                let acked = 1 + rng.below(u64::from(mss) * 6) as u32;
                let ack = una.wrapping_add(acked);
                now = now.saturating_add(1_000 + rng.below(30_000));
                if rng.chance(15) {
                    rtt = [10_000, 45_000, 8_000, 70_000][rng.below(4) as usize];
                }
                let paced = rng.chance(50);
                a.on_startup_sent(ack, paced);
                a.on_data_sent(now, acked, ack, rng.chance(70));
                let sample = (!rng.chance(10)).then_some(rtt);
                a.prepare_ack(now, sample, ack, acked, a.cwnd().saturating_add(mss));
                let startup_ack = Some(StartupAck {
                    rtt: sample,
                    snd_nxt: ack,
                    paced,
                });

                // Only compare under on_drained_ack's preconditions.
                if a.in_recovery() || a.ecn_prr.is_some() {
                    a.observe_ack_advance(una, ack);
                    a.on_ack_with_ecn(ack, acked, 0, false, startup_ack);
                    una = ack;
                    continue;
                }

                let mut b = a.clone();

                // Both paths run observe_ack_advance first, matching Connection::accept_ack_inner.
                let had_initial_recover = a.initial_recover.is_some();
                let retain_initial = step == 0 && rng.chance(30);
                let (test_ack, test_acked) = if retain_initial {
                    // Check when initial_recover is still active at equality (ack == iss + 1).
                    a.initial_recover = Some(ack);
                    b.initial_recover = Some(ack);
                    (ack, acked)
                } else {
                    (ack, acked)
                };

                a.observe_ack_advance(una, test_ack);
                b.observe_ack_advance(una, test_ack);
                if had_initial_recover && a.initial_recover.is_none() {
                    saw_initial_recover_cleared += 1;
                }
                if a.initial_recover.is_some() {
                    saw_initial_recover_retained += 1;
                }
                if a.probe_response.is_some() {
                    saw_probe_response += 1;
                }
                let had_hystart = a.hystart.is_some();

                let ret_drained = a.on_drained_ack(test_ack, test_acked, startup_ack);
                let ret_general = b.on_ack_with_ecn(test_ack, test_acked, 0, false, startup_ack);

                assert_eq!(
                    ret_drained, ret_general,
                    "seed {seed} step {step}: return mismatch"
                );
                assert_eq!(
                    format!("{a:?}"),
                    format!("{b:?}"),
                    "seed {seed} step {step}: state mismatch"
                );
                compared += 1;

                if a.cubic.is_some() && a.congestion_avoidance {
                    saw_cubic_ca += 1;
                }
                if had_hystart && a.hystart.is_none() {
                    saw_hystart_exit += 1;
                }
                una = test_ack;
            }
        }

        // Also explicitly drive HyStart through 5 CSS rounds to exit via on_drained_ack.
        {
            let iss = Seq(500);
            let mut a = Congestion::new(1000, RecoveryAlgorithm::NewReno, InitialWindow::Iw10, iss)
                .with_congestion(CongestionAlgorithm::Cubic, CallerTimebase::default());
            let mut una = iss.wrapping_add(1);
            let mut now = 100_000u64;
            // Round 0: establish last_min = 10ms with 8 partial ACKs, then drain.
            for r in 0..8 {
                let flight_end = una.wrapping_add(8_000);
                let rtt = if r == 0 { 10_000 } else { 40_000 };
                for k in 0..8 {
                    let ack = una.wrapping_add(1000);
                    let remaining = 7_000 - k * 1000;
                    now += 1_000;
                    a.on_data_sent(now, 8_000 - k * 1000, flight_end, true);
                    a.prepare_ack(now, Some(rtt), ack, 1000, a.cwnd());
                    let startup_ack = Some(StartupAck {
                        rtt: Some(rtt),
                        snd_nxt: flight_end,
                        paced: false,
                    });
                    if remaining == 0 {
                        let mut b = a.clone();
                        a.observe_ack_advance(una, ack);
                        b.observe_ack_advance(una, ack);
                        assert_eq!(
                            a.on_drained_ack(ack, 1000, startup_ack),
                            b.on_ack_with_ecn(ack, 1000, 0, false, startup_ack)
                        );
                        assert_eq!(format!("{a:?}"), format!("{b:?}"));
                        if a.hystart.is_none() {
                            saw_hystart_exit += 1;
                        }
                    } else {
                        a.observe_ack_advance(una, ack);
                        a.on_ack_with_ecn(ack, 1000, remaining, false, startup_ack);
                    }
                    una = ack;
                }
                if a.hystart.is_none() {
                    break;
                }
            }
        }

        assert!(compared > 5000, "too few comparisons: {compared}");
        assert!(
            saw_initial_recover_cleared > 20,
            "{saw_initial_recover_cleared}"
        );
        assert!(
            saw_initial_recover_retained > 10,
            "{saw_initial_recover_retained}"
        );
        assert!(saw_probe_response > 50, "{saw_probe_response}");
        assert!(saw_cubic_ca > 100, "{saw_cubic_ca}");
        assert!(saw_hystart_exit > 0, "HyStart CSS exit never exercised");
    }
}

#[cfg(test)]
mod cubic_tests;
