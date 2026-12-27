use alloc::{boxed::Box, vec::Vec};
use core::ops::{Deref, DerefMut};
use crate::{Error, Instant, Ipv4Plateaus, PmtudConfig, PmtudPolicy, pmtud_config::{default_search_low, min_mtu}, seq::Seq};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PathMtuInfo { pub first_hop_mtu: u32, pub route_mtu: Option<u32>, pub current_mtu: u32, pub search_low: u32, pub search_high: u32 }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PmtuFeedback { Rejected, Unchanged, Deferred, Decreased { mtu: u32 } }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PmtuReport { pub feedback: PmtuFeedback, pub derived_mtu: Option<u32> }
impl PmtuReport { const REJECTED: Self = Self { feedback: PmtuFeedback::Rejected, derived_mtu: None }; }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdministrativeDeferral { Hold, Cooldown, LossRecovery, DataOrWindow, DiscoveryDisabled }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdministrativeClip { SearchHigh, Transport, SearchLow }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdministrativeSearch {
    Pending { target: u32, deferred: Option<AdministrativeDeferral> },
    Attempted { target: u32, size: u32, clipped: Option<AdministrativeClip> },
}

#[derive(Clone, Copy, Debug)]
struct Sent { start: Seq, end: Seq, size: u32, header: u16, retry: bool, ambiguous: bool, proven: bool, policy: u64 }

#[derive(Clone, Copy, Debug)]
pub(crate) struct Probe {
    pub start: Seq, pub end: Seq, pub trailing_end: Seq, pub size: u32,
    size_result_valid: bool, retried: bool, loss_reported: bool, other_loss: bool,
    timeout: bool, repair_end: Seq, proven: bool, policy: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Pending { seq: Seq, live: Seq, end: Seq, mtu: u32, id: u64 }
#[derive(Clone, Copy, Debug)]
pub(crate) struct ProbeOutcome { pub start: Seq, end: Seq, pub isolated: bool }

#[derive(Debug)]
pub(crate) struct Pmtud(Box<[DiscoveryState; 1]>);
impl Deref for Pmtud { type Target = DiscoveryState; fn deref(&self) -> &DiscoveryState { &self.0[0] } }
impl DerefMut for Pmtud { fn deref_mut(&mut self) -> &mut DiscoveryState { &mut self.0[0] } }

#[derive(Debug)]
pub(crate) struct DiscoveryState {
    pub info: PathMtuInfo, pub bound: u32, pub deadline: Option<Instant>, pub probe: Option<Probe>,
    ipv4: bool, initial_low: u32, hold: u64, aging: Option<u64>, periodic_deadline: Option<Instant>,
    high_limit: Option<u32>, discovered_high: Option<u32>, ptb_ceiling: Option<u32>,
    shared_estimate: Option<u32>, low_limit: Option<u32>, plateaus: Ipv4Plateaus, reset_search: bool,
    outcome: Option<ProbeOutcome>, repair_range: Option<(Seq, Seq)>, pending: Option<Pending>,
    pending_ids: u64, applied_pending: Option<(u64, u32)>, success: Option<(Seq, Seq, u32)>,
    icmp_since_progress: bool, fallback_taken: bool, max_sent: u32, max_acked: u32,
    sent: [Option<Sent>; 64], next: usize, verification: Option<(u32, Instant, u64, u64)>,
    admin_cap: Option<u32>, admin_target: Option<u32>, admin_search: Option<AdministrativeSearch>,
    policy: u64, disabled: bool,
}

fn overlaps(a: Seq, b: Seq, c: Seq, d: Seq) -> bool {
    a.in_window(c, d.distance_from(c)) == Some(true) || c.in_window(a, b.distance_from(a)) == Some(true)
}

impl Pmtud {
    //= https://www.rfc-editor.org/rfc/rfc1191#section-2
    //= reason=Core starts at the caller's actual first-hop bound, further constrained by peer and allocation ceilings. DF encoding belongs to the IP layer.
    //# The basic idea is that a source host initially assumes that the PMTU
    //# of a path is the (known) MTU of its first hop, and sends all
    //# datagrams on that path with the DF bit set.
    //= https://www.rfc-editor.org/rfc/rfc4821#section-7.1
    //= reason=By default Pmtud::new initializes search_low to min(bound,1024) for IPv4 or min(bound,1280) for IPv6. The full-stop test checks both family starting lows through the first fallback; independent creation-time configurability is covered at 113.
    //# For initial conditions when there is no information about the path, eff_pmtu may
    //# be greater than search_low. The initial value of search_low SHOULD be
    //# conservatively low, but performance may be better if eff_pmtu starts at a higher,
    //# less conservative, value. See Section 7.2.

    //= https://www.rfc-editor.org/rfc/rfc1191#section-2
    //= reason=Enabled PMTUD initializes from the supplied first-hop MTU, capped by independent peer/allocation ceilings; native startup/jumbo tests establish those bounds. This does not assert a router implementation.
    //# The basic idea is that a source host initially assumes that the PMTU of a path
    //# is the (known) MTU of its first hop,

    //= https://www.rfc-editor.org/rfc/rfc8201#section-1
    //= reason=Enabled IPv6 core implements PTB decrease, full packet budgets and ACK-confirmed upward discovery; the dual-family test performs a real probe after PTB holdoff. Optional minimal implementations are not required to omit discovery. No native IPv6 socket claim.
    //# IPv6 nodes should implement Path MTU Discovery in order to discover and take
    //# advantage of paths with PMTU greater than the IPv6 minimum link MTU [RFC8200]. A
    //# minimal IPv6 implementation (e.g., in a boot ROM) may choose to omit
    //# implementation of Path MTU Discovery.

    //= https://www.rfc-editor.org/rfc/rfc8201#section-3
    //= reason=Enabled IPv6 state starts at the caller first-hop bound (subject to peer/allocation caps); family-floor test asserts the initial 1500-byte estimate before rejecting subminimum feedback.
    //# The basic idea is that a source node initially assumes that the PMTU of a path
    //# is the (known) MTU of the first hop in the path.

    //= https://www.rfc-editor.org/rfc/rfc8201#section-5.2
    //= reason=Enabled IPv6 PMTU starts at the supplied first-hop bound, with separate allocation/peer ceilings. The dual-family floor test asserts 1500 initially; the small-allocation test covers independent limiting.
    //# Initially, the PMTU value for a path is assumed to be the (known) MTU of the
    //# first-hop link.

    pub fn new(config: PmtudConfig, bound: u32, ipv4: bool, hold: u64) -> Result<Self, Error> {
        let (mtu, low, high) = config.initial_values(bound, ipv4)?;
        let mut state = Vec::new();
        state.try_reserve_exact(1).map_err(|_| Error::NoMemory)?;
        state.push(DiscoveryState {
            info: PathMtuInfo { first_hop_mtu: config.first_hop_mtu, route_mtu: config.route_mtu, current_mtu: mtu, search_low: low, search_high: high },
            bound, ipv4, initial_low: low, hold,
            aging: config.policy.search_aging.ticks(hold / 600)?,
            periodic_deadline: None, high_limit: config.initial_search_high, discovered_high: None,
            ptb_ceiling: None, shared_estimate: None, low_limit: config.initial_search_low,
            plateaus: config.policy.ipv4_plateaus, deadline: None, reset_search: false,
            probe: None, outcome: None, repair_range: None, pending: None, pending_ids: 0,
            applied_pending: None, success: None, icmp_since_progress: false, fallback_taken: false,
            max_sent: 0, max_acked: 0, sent: [None; 64], next: 0, verification: None,
            admin_cap: None, admin_target: None, admin_search: None, policy: 0, disabled: false,
        });
        Ok(Self(state.into_boxed_slice().try_into().unwrap()))
    }
}

impl DiscoveryState {
    pub fn constrain(&mut self, bound: u32) { self.constrain_inner(bound, false); }
    pub(crate) fn constrain_network(&mut self, bound: u32) { self.constrain_inner(bound, true); }

    fn constrain_inner(&mut self, bound: u32, preserve_probe_loss: bool) {
        self.bound = bound;
        let bound = self.route_bound();
        self.initial_low = bound.min(self.low_limit.unwrap_or(default_search_low(self.ipv4)));
        if self.info.current_mtu > bound { self.verification = None; }
        self.info.current_mtu = self.info.current_mtu.min(bound);
        self.info.search_low = self.info.search_low.min(bound);
        self.info.search_high = self.info.search_high.min(self.search_ceiling());
        if self.probe.is_some_and(|p| p.size > bound) {
            if preserve_probe_loss { self.invalidate_probe_size_result(); } else { self.probe = None; }
        }
    }

    pub fn link(&mut self, mtu: u32, bound: u32, now: Instant) {
        self.info.first_hop_mtu = mtu;
        self.constrain(bound);
        if self.info.search_high < self.search_ceiling() { self.schedule_aging(now); }
    }

    fn reopen_ceiling(&mut self, old: u32) {
        let ceiling = self.search_ceiling();
        if ceiling > old {
            let high = ceiling.min(self.discovered_high.unwrap_or(u32::MAX));
            if high > self.info.search_high {
                self.info.search_high = high;
                if self.info.search_low < high { self.periodic_deadline = None; }
            }
        }
    }

    pub fn set_route_mtu(&mut self, mtu: Option<u32>) {
        if mtu == self.info.route_mtu { return; }
        let old = self.search_ceiling();
        self.info.route_mtu = mtu;
        self.constrain(self.bound);
        self.reopen_ceiling(old);
    }

    //= https://www.rfc-editor.org/rfc/rfc4821#section-7.3
    //= reason=One-byte convergence schedules600s reset; link growth cannot increase eff without an ACK; before/at-deadline targets and bounded reset asserted.
    //# Each Packetization Layer MUST determine when probing has converged, that is, when
    //# the probe size range is small enough that further probing is no longer worth its
    //# cost. When probing has converged, a timer SHOULD be set. When the timer expires,
    //# search_high should be reset to its initial value (described above) so that probing
    //# can resume. Thus, if the path changes, increasing the Path MTU, then the flow will
    //# eventually take advantage of it. The value for this timer MUST NOT be less than 5
    //# minutes and is recommended to be 10 minutes, per RFC 1981.

    //= https://www.rfc-editor.org/rfc/rfc8201#section-5.3
    //= reason=Enabled IPv6 core holds PTB for 600 seconds and defaults converged-search aging to 600 seconds, reopens the upper search bound on expiry, and emits an ACK-confirmed larger probe. The dual-family real-probe test exercises periodic retry; configurable periodic aging is separately covered at 8201-069.
    //# If the stale PMTU value is too large, this will be discovered almost immediately
    //# once a large enough packet is sent on the path. No such mechanism exists for
    //# realizing that a stale PMTU value is too small, so an implementation should
    //# "age" cached values. When a PMTU value has not been decreased for a while (on
    //# the order of 10 minutes), it should probe to find if a larger PMTU is supported.

    pub fn tick(&mut self, now: Instant) {
        if self.deadline.is_some_and(|d| d <= now) {
            self.deadline = None;
            if core::mem::take(&mut self.reset_search) {
                self.discovered_high = None;
                self.info.search_high = self.search_ceiling();
            }
            if self.info.search_low >= self.info.search_high { self.schedule_aging(now); }
        }
        if self.periodic_deadline.is_some_and(|d| d <= now) {
            self.periodic_deadline = None;
            self.discovered_high = None;
            self.info.search_high = self.search_ceiling();
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc4821#section-7.1
    //= reason=Binary target is strictly above search_low and <=search_high; actual IP probe size checked for IPv4/IPv6 and constrained by peer/allocation ceilings.
    //# When transmitting probes, the Packetization Layer MUST select a probe size that is
    //# larger than search_low and smaller than or equal to search_high.

    //= https://www.rfc-editor.org/rfc/rfc4821#section-7.4
    //# o If the last probe failed or was inconclusive, then the probe timeout has expired (see Section 7.6.2).
    pub fn target(&self) -> Option<u32> {
        if !self.can_probe() || self.info.search_low >= self.info.search_high { return None; }
        if let Some(t) = self.admin_target && t.min(self.info.search_high) > self.info.search_low {
            return Some(t.min(self.info.search_high));
        }
        Some(self.info.search_low + (self.info.search_high - self.info.search_low).div_ceil(2))
    }

    fn can_probe(&self) -> bool {
        !self.disabled && self.deadline.is_none() && self.periodic_deadline.is_none()
            && self.probe.is_none() && self.repair_range.is_none()
    }

    pub(crate) fn set_administrative(&mut self, estimate: Option<u32>) {
        if estimate == self.admin_cap { return; }
        let old = self.search_ceiling();
        self.admin_cap = estimate;
        self.info.search_high = self.info.search_high.min(self.search_ceiling());
        self.reopen_ceiling(old);
        if self.probe.is_some_and(|p| estimate.is_some_and(|e| p.size > e)) {
            self.invalidate_probe_size_result();
        }
        self.admin_target = estimate;
        self.admin_search = estimate.map(|target| {
            if target.min(self.info.search_high) > self.info.search_low {
                AdministrativeSearch::Pending { target, deferred: None }
            } else {
                self.admin_target = None;
                let low = self.info.search_low;
                AdministrativeSearch::Attempted {
                    target, size: low,
                    clipped: if target <= low { Some(AdministrativeClip::SearchLow) } else { self.administrative_clip(target, low) },
                }
            }
        });
    }

    pub(crate) fn administrative_target(&self) -> Option<u32> { self.admin_target }

    pub(crate) fn defer_administrative(&mut self, reason: AdministrativeDeferral) {
        if self.admin_target.is_some()
            && let Some(AdministrativeSearch::Pending { deferred, .. }) = &mut self.admin_search
        {
            *deferred = Some(reason);
        }
    }

    pub(crate) fn administrative_search(&self) -> Option<AdministrativeSearch> { self.admin_search }

    pub(crate) fn set_policy_revision(&mut self, revision: u64) {
        if revision != self.policy {
            self.policy = revision;
            self.invalidate_probe_size_result();
        }
    }

    pub(crate) fn set_discovery_disabled(&mut self, disabled: bool) {
        if disabled != self.disabled {
            self.disabled = disabled;
            self.invalidate_probe_size_result();
            self.verification = None;
        }
    }

    pub(crate) fn discovery_disabled(&self) -> bool { self.disabled }

    pub(crate) fn lower_baseline(&mut self, budget: u32) {
        let Some(admin) = self.admin_cap else { return; };
        let budget = if budget >= admin {
            admin
        } else if self.info.search_low < admin && self.info.current_mtu < admin {
            return;
        } else {
            budget
        };
        if self.info.current_mtu > budget { self.verification = None; }
        self.info.current_mtu = self.info.current_mtu.min(budget);
        self.info.search_low = self.info.search_low.min(budget);
    }

    pub(crate) fn invalidate_probe_size_result(&mut self) {
        if let Some(p) = &mut self.probe { p.size_result_valid = false; }
    }

    pub(crate) fn set_plateaus(&mut self, plateaus: Ipv4Plateaus) { self.plateaus = plateaus; }

    pub(crate) fn network_link_bound(&mut self, mtu: u32, bound: u32) {
        if self.info.first_hop_mtu == mtu && self.bound == bound { return; }
        self.info.first_hop_mtu = mtu;
        self.bound = bound;
        self.info.search_high = self.search_ceiling().min(self.discovered_high.unwrap_or(u32::MAX));
        if self.probe.is_some_and(|p| p.size > self.route_bound()) { self.invalidate_probe_size_result(); }
    }

    pub(crate) fn replace_network_authority(&mut self) {
        self.invalidate_probe_size_result();
        self.verification = None;
        self.sent.fill(None);
        self.max_acked = 0;
        (self.pending, self.applied_pending, self.success) = (None, None, None);
        (self.discovered_high, self.ptb_ceiling) = (None, None);
        self.info.search_low = self.initial_low.min(self.route_bound());
        self.info.search_high = self.search_ceiling();
        self.info.current_mtu = self.info.search_low;
    }

    pub(crate) fn set_shared_estimate(&mut self, estimate: Option<u32>) {
        if let (Some(new), Some(ceiling)) = (estimate, self.ptb_ceiling)
            && self.shared_estimate.is_some_and(|old| new > old) && new > ceiling
        {
            self.ptb_ceiling = None;
        }
        self.shared_estimate = estimate;
    }

    pub(crate) fn target_for_network(&self, ordinary: u32) -> Option<u32> {
        self.target().or_else(|| {
            (self.can_probe() && self.info.current_mtu > ordinary
                && self.admin_cap.is_none_or(|admin| self.info.current_mtu <= admin))
                .then_some(self.info.current_mtu)
        })
    }

    pub(crate) fn pending_id(&self) -> Option<u64> { self.pending.map(|p| p.id) }
    pub(crate) fn take_applied_pending(&mut self) -> Option<(u64, u32)> { self.applied_pending.take() }
    pub(crate) fn take_probe_success(&mut self) -> Option<(Seq, Seq, u32)> { self.success.take() }

    pub(crate) fn provable_probe(&self) -> Option<(Seq, Seq, u32)> {
        self.probe.filter(|p| p.size_result_valid && !p.retried && !p.timeout).map(|p| (p.start, p.end, p.size))
    }

    #[cfg(test)]
    pub(crate) fn test_max_acked(&self) -> u32 { self.max_acked }
    #[cfg(test)]
    pub(crate) fn test_pending_end(&self) -> Option<Seq> { self.pending.map(|p| p.end) }
    #[cfg(test)]
    pub(crate) fn test_probe_size_valid(&self) -> Option<bool> { self.probe.map(|p| p.size_result_valid) }

    pub fn start_probe(&mut self, start: Seq, payload: u32, trailing: u32, size: u32) {
        let end = start.wrapping_add(payload);
        self.repair_range = Some((start, end));
        self.outcome = None;
        self.probe = Some(Probe {
            start, end, trailing_end: start.wrapping_add(payload + trailing), size,
            size_result_valid: true, retried: false, loss_reported: false, other_loss: false,
            timeout: false, repair_end: start, proven: true, policy: self.policy,
        });
        if let Some(target) = self.admin_target.take() {
            self.admin_search = Some(AdministrativeSearch::Attempted {
                target, size, clipped: self.administrative_clip(target, size),
            });
        }
    }

    fn administrative_clip(&self, target: u32, size: u32) -> Option<AdministrativeClip> {
        let net = self.info.first_hop_mtu
            .min(self.high_limit.unwrap_or(u32::MAX))
            .min(self.discovered_high.unwrap_or(u32::MAX));
        if size >= target { None } else if size >= net { Some(AdministrativeClip::SearchHigh) } else { Some(AdministrativeClip::Transport) }
    }

    fn latest_idx(&self, back: usize) -> usize { (self.next + self.sent.len() - back) % self.sent.len() }

    pub(crate) fn defer_proof_latest(&mut self) {
        let i = self.latest_idx(1);
        if let Some(pkt) = &mut self.sent[i] {
            pkt.proven = false;
            if let Some(p) = &mut self.probe && p.start == pkt.start { p.proven = false; }
        }
    }

    pub(crate) fn certify(&mut self, start: Seq, end: Seq, size: u32, unfragmented: bool) {
        for k in 1..=self.sent.len() {
            let i = self.latest_idx(k);
            if let Some(pkt) = &mut self.sent[i]
                && pkt.start == start && pkt.end == end && pkt.size == size && !pkt.proven
            {
                pkt.proven = unfragmented && pkt.policy == self.policy;
                break;
            }
        }
        if let Some(p) = &mut self.probe && p.start == start && p.size == size && !p.proven {
            p.proven = unfragmented && p.policy == self.policy;
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc4821#section-6.1
    //= reason=Real receiver NewReno/SACK/RACK traces in both families across serial wrap contrast leading-original delivery before DupThresh/RACK settling, actual leading-plus-probe loss, late leading delivery after detection, and reorder without probe loss. Table-driven detector-boundary schedules through real receiver Endpoints (pmtud_detector_boundary_tests.rs; both families, serial wrap, PRR off and on, reproducible seeds) add NewReno two versus three eligible duplicate ACKs, RFC 6675 IsLost two versus three discontiguous SACKed ranges and exactly 2*SMSS versus one byte more above the candidate, and RACK at the settling deadline - 1, = and + 1 with ACK-before-timer and timer-before-ACK orderings at equality, observed reordering and the three-SACK transition. At each boundary they lose the decisive or leading-progress ACK, batch genuine receiver ACKs at one tick, reorder leading and trailing originals and lose a repair copy, asserting the provisional classification before finite tail proof, the final isolated, other-loss or timeout outcome, MTU bounds, congestion commitment, packets within the MTU bound and complete delivery, including controls where ACK loss leaves insufficient evidence and recovery waits for a timer; seeded schedules never report an isolated probe loss when another original or a repair copy was lost. Finite tail/recovery proof gates isolation; other detected loss commits congestion response with unchanged MTU bounds and eventual stream progress. Existing trailing-hole, repair-copy, ECN, matching-PTB and inconclusive-RTO controls remain complementary. With PRR, byte-granular repair can end a NewReno isolated probe loss at the RTO, or leave the probe's tail as the RFC 6675 rescue retransmission, which commits the response: more conservative outcomes, with packet-aware recovery left to T22. Full timing/reordering robustness beyond these detector conditions remains unestablished: a finite-time ambiguity, not a missing detector function; sufficiently late leading originals are conservatively treated as other loss, not magically identified as reorder. Counterexample, for the T23 disposition: Drop the probe and withhold its leading original until after the selected loss detector fires. Through that decision, the sender's observations are identical to a run in which both packets were lost. Later delivery of the leading original cannot make the earlier decision distinguish those runs. Losing its progress ACK extends the ambiguity. Retain the whole timely/robust loss-reporting advice as TODO for that evidence/interpretation boundary.
    //# It is important that the Packetization Layer has a timely and robust mechanism for detecting and reporting losses. PLPMTUD makes MTU adjustments on the basis of detected losses. Any delays or inaccuracy in loss notification is likely to result in incorrect MTU decisions or slow convergence. It is important that the mechanism can robustly distinguish between the isolated loss of just a probe and other losses in the probe's leading and trailing windows.

    //= https://www.rfc-editor.org/rfc/rfc4821#section-4
    //= reason=TCP duplicate-ACK recovery reports probe loss; real receiver ACKs distinguish an isolated loss from a second hole beyond the minimum trailing window. This covers a loss-reporting mechanism, not suppression of congestion control.
    //# To use PLPMTUD, a Packetization Layer MUST have a loss reporting mechanism that
    //# provides the sender with timely and accurate indications of which packets were
    //# lost in the network.

    //= https://www.rfc-editor.org/rfc/rfc4821#section-6.1
    //= reason=The allowed implicit TCP duplicate-ACK mechanism is used in this non-SACK fixture: actual receiver ACKs trigger repairs and distinguish the second hole. SACK is not mandatory in this paragraph.
    //# It is best if Packetization Protocols use an explicit loss detection mechanism
    //# such as a Selective Acknowledgment (SACK) scoreboard [RFC3517] or ACK Vector
    //# [RFC4340] to distinguish real losses from reordered data, although implicit
    //# mechanisms such as TCP Reno style duplicate acknowledgments counting are
    //# sufficient.

    //= https://www.rfc-editor.org/rfc/rfc4821#section-6.1
    //= reason=Timeout is not the primary loss detector: real receiver duplicate ACKs trigger probe repair before any timeout in the non-SACK lifecycle test.
    //# PLPMTUD can also be implemented in protocols that rely on timeouts as their
    //# primary mechanism for loss recovery; however, timeouts SHOULD NOT be used as the
    //# primary mechanism for loss indication unless there are no other alternatives.

    pub fn eligible_probe_loss(&self) -> Option<Seq> {
        self.probe.filter(|p| !p.other_loss && !p.timeout).map(|p| p.start)
            .or_else(|| self.outcome.filter(|o| o.isolated).map(|o| o.start))
    }

    pub fn take_probe_outcome(&mut self, ack: Seq) -> Option<ProbeOutcome> {
        self.outcome.is_some_and(|o| ack.at_or_after(o.end)).then(|| self.outcome.take()).flatten()
    }

    pub fn loss(&mut self, start: Seq, multiple: bool) {
        if let Some(o) = &mut self.outcome { o.isolated = false; }
        if let Some(p) = &mut self.probe {
            p.loss_reported = true;
            if multiple || start.in_window(p.start, p.end.distance_from(p.start)) != Some(true) {
                p.other_loss = true;
            }
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc5927#section-7.4
    //= reason=Selected max-sent update is implemented exactly as max_sent.max(size) in sent(). Exact-evidence tests send real sizes and exercise acceptance/rejection against their recorded upper bound; initialization/reset choices are separate clauses.
    //# if (packet_size > maxsizesent) maxsizesent = packet_size;

    pub fn sent(&mut self, start: Seq, end: Seq, size: u32, header: u16, retry: bool) {
        self.max_sent = self.max_sent.max(size);
        if let Some(p) = &mut self.probe
            && !retry && !p.loss_reported && !p.retried && !p.timeout && end.at_or_after(p.trailing_end)
        {
            p.trailing_end = end;
        }
        if retry {
            for pkt in self.sent.iter_mut().flatten() {
                if overlaps(start, end, pkt.start, pkt.end) { pkt.ambiguous = true; }
            }
            if let Some(p) = &mut self.probe {
                if overlaps(start, end, p.start, p.end) {
                    p.retried = true;
                    if start != p.repair_end && p.repair_end.at_or_after(start) { p.other_loss = true; }
                    if end.at_or_after(p.repair_end) { p.repair_end = end; }
                }
                if start.in_window(p.start, p.end.distance_from(p.start)) != Some(true) { p.other_loss = true; }
            }
        }
        if let Some((_, _, sent, lost)) = &mut self.verification {
            let c = if retry { lost } else { sent };
            *c = c.saturating_add(1);
        }
        self.sent[self.next] = Some(Sent { start, end, size, header, retry, ambiguous: retry, proven: true, policy: self.policy });
        self.next = (self.next + 1) % self.sent.len();
    }

    pub fn reject_latest(&mut self, start: Seq, end: Seq) -> bool {
        let i = self.latest_idx(1);
        let Some(pkt) = self.sent[i].filter(|p| p.start == start && p.end == end) else { return false; };
        self.sent[i] = None;
        self.next = i;
        self.probe = None;
        if let Some((_, _, sent, lost)) = &mut self.verification {
            let c = if pkt.ambiguous { lost } else { sent };
            *c = c.saturating_sub(1);
        }
        true
    }

    #[cfg(test)]
    pub fn feedback(&mut self, now: Instant, seq: Seq, size: u32, header: u16, candidate: u32) -> bool {
        self.legacy_report(now, seq, size, header, candidate).derived_mtu.is_some()
    }

    pub(crate) fn legacy_report(&mut self, now: Instant, seq: Seq, size: u32, header: u16, candidate: u32) -> PmtuReport {
        match self.known(seq, size, header, candidate) {
            Some(known) => {
                let reference = self.info.current_mtu;
                self.report(now, known, size, header, candidate, None, reference)
            }
            None => PmtuReport::REJECTED,
        }
    }

    pub(crate) fn quoted_span(&self, seq: Seq, size: u32, header: u16, candidate: u32) -> Option<(Seq, Seq)> {
        self.known(seq, size, header, candidate).map(|p| (p.start, p.end))
    }

    pub(crate) fn known_exact(&self, seq: Seq, size: u32, header: u16) -> Option<(Seq, Seq, u32)> {
        if !self.plausible_quote(size, header) { return None; }
        if let Some(p) = self.known(seq, size, header, u32::MAX) {
            return Some((p.start, p.end, p.size));
        }
        if let Some(p) = self.probe && p.start == seq && p.size == size {
            return Some((p.start, p.end, p.size));
        }
        None
    }

    pub(crate) fn quoted_span_original(&self, seq: Seq, size: u32, header: u16, candidate: u32) -> Option<(Seq, Seq)> {
        self.known_matching(seq, size, header, candidate, true).map(|p| (p.start, p.end))
    }

    #[cfg(test)]
    pub(crate) fn sent_records(&self) -> Vec<(u32, u32, u32, u16)> {
        self.sent
            .iter()
            .flatten()
            .map(|p| (p.start.0, p.end.0, p.size, p.header))
            .collect()
    }

    fn known(&self, seq: Seq, size: u32, header: u16, candidate: u32) -> Option<Sent> {
        self.known_matching(seq, size, header, candidate, false)
    }

    fn known_matching(&self, seq: Seq, size: u32, header: u16, candidate: u32, original_only: bool) -> Option<Sent> {
        if !self.plausible_quote(size, header) { return None; }
        let exact = |retry_filter: bool| {
            self.sent
                .iter()
                .flatten()
                .copied()
                .find(|p| p.retry == retry_filter && p.start == seq && p.header == header && p.size == size)
        };
        let legacy = |retry_filter: bool| {
            (self.ipv4 && candidate == 0)
                .then(|| {
                    self.sent.iter().flatten().copied().find(|p| {
                        p.retry == retry_filter
                            && p.start == seq
                            && p.header == header
                            && p.size.checked_add(u32::from(header)) == Some(size)
                    })
                })
                .flatten()
        };
        if original_only {
            exact(false).or_else(|| legacy(false))
        } else {
            exact(false)
                .or_else(|| exact(true))
                .or_else(|| legacy(false))
                .or_else(|| legacy(true))
        }
    }

    fn plausible_quote(&self, size: u32, header: u16) -> bool {
        !((self.ipv4 && (!(20..=60).contains(&header) || !header.is_multiple_of(4)))
            || (!self.ipv4 && (header < 40 || !(header - 40).is_multiple_of(8)))
            || size < u32::from(header) + 20)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn correlated_feedback(
        &mut self, now: Instant, start: Seq, end: Seq, sent_size: u32, header: u16,
        quoted_size: u32, candidate: u32, current_path: bool, path_estimate: Option<u32>,
    ) -> PmtuReport {
        if !self.plausible_quote(quoted_size, header) { return PmtuReport::REJECTED; }
        let known = Sent { start, end, size: sent_size, header, retry: false, ambiguous: false, proven: true, policy: self.policy };
        let reference = path_estimate.filter(|_| current_path).unwrap_or(sent_size);
        self.report(now, known, quoted_size, header, candidate, Some(current_path), reference)
    }

//= https://www.rfc-editor.org/rfc/rfc1191#section-3
    //= reason=Enabled IPv4 PMTUD: exact sent evidence and legal floor; only a candidate below the current estimate reduces it, and repeated/nondecreasing accepted reports are drop notifications that neither raise the estimate nor rearm the hold. Security-selected deferred updates are tested separately from immediate initial discovery.
    //# When a host receives a Datagram Too Big message, it MUST reduce its estimate of the
    //# PMTU for the relevant path, based on the value of the Next-Hop MTU field in the
    //# message (see section 4). We do not specify the precise behavior of a host in this
    //# circumstance, since different applications may have different requirements, and
    //# since different implementation architectures may favor different strategies.

    //= https://www.rfc-editor.org/rfc/rfc1191#section-3
    //= reason=Enabled IPv4 PMTUD: exact sent evidence and legal floor; only a candidate below the current estimate reduces it, and repeated/nondecreasing accepted reports are drop notifications that neither raise the estimate nor rearm the hold. Security-selected deferred updates are tested separately from immediate initial discovery.
    //# We do require that after receiving a Datagram Too Big message, a host MUST attempt
    //# to avoid eliciting more such messages in the near future. The host may either reduce
    //# the size of the datagrams it is sending along the path, or cease setting the Don't
    //# Fragment bit in the headers of those datagrams. Clearly, the former strategy may
    //# continue to elicit Datagram Too Big messages for a while, but since each of these
    //# messages (and the dropped datagrams they respond to) consume Internet resources, the
    //# host MUST force the PMTU Discovery process to converge.

    //= https://www.rfc-editor.org/rfc/rfc1191#section-3
    //= reason=Enabled IPv4 PMTUD: exact sent evidence and legal floor; only a candidate below the current estimate reduces it, and repeated/nondecreasing accepted reports are drop notifications that neither raise the estimate nor rearm the hold. Security-selected deferred updates are tested separately from immediate initial discovery.
    //# A host MUST never reduce its estimate of the Path MTU below 68 octets.

    //= https://www.rfc-editor.org/rfc/rfc1191#section-3
    //= reason=Enabled IPv4 PMTUD: exact sent evidence and legal floor; only a candidate below the current estimate reduces it, and repeated/nondecreasing accepted reports are drop notifications that neither raise the estimate nor rearm the hold. Security-selected deferred updates are tested separately from immediate initial discovery.
    //# A host MUST not increase its estimate of the Path MTU in response to the contents of
    //# a Datagram Too Big message. A message purporting to announce an increase in the Path
    //# MTU might be a stale datagram that has been floating around in the Internet, a false
    //# packet injected as part of a denial-of-service attack, or the result of having
    //# multiple paths to the destination.

    //= https://www.rfc-editor.org/rfc/rfc1191#section-5
    //= reason=Zero next-hop MTU uses quoted total length, legacy IHL correction and next lower plateau; exact packet evidence bounds the input and floor68 is retained.
    //# Any search strategy must have some "memory" of previous estimates in order to chose
    //# the next one. One approach is to use the currently-cached estimate of the Path MTU,
    //# but in fact there is better information available in the Datagram Too Big message
    //# itself. All ICMP Destination Unreachable messages, including this one, contain the
    //# IP header of the original datagram, which contains the Total Length of the datagram
    //# that was too big to be forwarded without fragmentation. Since this Total Length may
    //# be less than the current PMTU estimate, but is nonetheless larger than the actual
    //# PMTU, it may be a good input to the method for choosing the next PMTU estimate.

    //= https://www.rfc-editor.org/rfc/rfc1191#section-5
    //= reason=Zero next-hop MTU uses quoted total length, legacy IHL correction and next lower plateau; exact packet evidence bounds the input and floor68 is retained.
    //# Note: routers based on implementations derived from 4.2BSD Unix send an incorrect
    //# value for the Total Length of the original IP datagram. The value sent by these
    //# routers is the sum of the original Total Length and the original Header Length
    //# (expressed in octets). Since it is impossible for the host receiving such a Datagram
    //# Too Big message to know if it sent by one of these routers, the host must be
    //# conservative and assume that it is. If the Total Length field returned is not less
    //# than the current PMTU estimate, it must be reduced by 4 times the value of the
    //# returned Header Length field.

    //= https://www.rfc-editor.org/rfc/rfc1191#section-5
    //= reason=Zero next-hop MTU uses quoted total length, legacy IHL correction and next lower plateau; exact packet evidence bounds the input and floor68 is retained.
    //# The strategy we recommend, then, is to use as the next PMTU estimate the greatest
    //# plateau value that is less than the returned Total Length field (corrected, if
    //# necessary, according to the Note above).

    //= https://www.rfc-editor.org/rfc/rfc1191#section-6.4
    //= reason=Only a report that decreases the connection's estimate reaches packetization refresh; a nondecreasing report changes no estimate or segment size (it is only a drop notification of the quoted bytes), and stale and impossible exact-size quotes are rejected.
    //# This means that the TCP layer must be able to recognize when a Datagram Too Big
    //# notification actually decreases the PMTU that it has already used to send a datagram
    //# on the given connection, and should ignore any other notifications.

    //= https://www.rfc-editor.org/rfc/rfc8201#section-4
    //= reason=IPv6 core rejects1279 without changing1500 estimate and accepts1280; native IPv6 socket transport is not claimed.
    //# If a node receives a Packet Too Big message reporting a next-hop MTU that is less
    //# than the IPv6 minimum link MTU, it must discard it. A node must not reduce its
    //# estimate of the Path MTU below the IPv6 minimum link MTU on receipt of a Packet Too
    //# Big message.

    //= https://www.rfc-editor.org/rfc/rfc5927#section-7.2
    //= reason=Selected plausibility gate in Pmtud::report rejects any candidate >= max_sent (and >= sent_size) on both legacy and correlated Host PTB paths while preserving max_sent across replace_network_authority so legitimate pre-rebind PTBs still work; this does not authenticate ICMP.
    //# Upon receipt of an ICMP "Packet Too Big" error message, the Next-Hop MTU claimed by
    //# the ICMP message (henceforth "claimedmtu") is compared with maxsizesent. If
    //# claimedmtu is larger than maxsizesent, then the ICMP error message is silently
    //# discarded. The rationale for this is that the ICMP error message cannot be
    //# legitimate if it claims to have been triggered by a packet larger than the largest
    //# packet we have so far sent for this connection.

    //= https://www.rfc-editor.org/rfc/rfc5927#section-7.2
    //= reason=Selected below-proven-size update policy records a pending report without lowering PMTU; the wire test asserts PMTU remains 1500 until matching-head timeout.
    //# On the other hand, if claimedmtu is smaller than maxsizeacked, TCP is supposed to be
    //# in the Path-MTU Update stage. At this stage, these implementations are more cautious
    //# with the errors being reported by the network, and therefore just record the
    //# received error message, and delay the update of the assumed Path-MTU.

    //= https://www.rfc-editor.org/rfc/rfc5927#section-7.2
    //= reason=Selected cautious-update behavior defers a candidate below proven delivery; existing wire test contrasts progress clearing with quoted-head timeout. Historical variable resets are not claimed.
    //# The Path-MTU Update stage is when TCP tries to send segments that are equal to or
    //# smaller than the ones that have already been sent and acknowledged for this
    //# connection. During the Path-MTU Update stage, TCP already has knowledge of the
    //# estimated Path-MTU for the given connection. Thus, in this case, these
    //# implementations are more cautious with the errors being reported by the network.

    //= https://www.rfc-editor.org/rfc/rfc5927#section-7.4
    //= reason=Selected gate in Pmtud::report rejects candidates >= sent_size or >= max_sent on both legacy and correlated Host PTB paths; a valid candidate >= current_mtu updates nothing but is kept as a drop notification of the quoted bytes. Dual-family tests reject forged oversized/idle quotes and verify nondecreasing reports never raise the estimate.
    //# else { if (claimedmtu > maxsizesent || claimedmtu >= current_mtu) drop_message();

    //= https://www.rfc-editor.org/rfc/rfc1191#section-2
    //= reason=Enabled core applies validated initial PTB decreases and repacketizes to the new budget; feedback below previously proven delivery is deliberately deferred until the quoted head times out. Immediate and deferred cases are separate from upward probing.
    //# Upon receipt of such a message (henceforth called a "Datagram Too Big" message),
    //# the source host reduces its assumed PMTU for the path.

    //= https://www.rfc-editor.org/rfc/rfc1191#section-2
    //= reason=Enabled IPv4 PMTUD retains DF in the codec and reacts to validated lower-MTU feedback; zero-MTU and family-floor tests exercise decrease and bounded repair. This is not a claim about arbitrary external embeddings.
    //# Normally, the host continues to set DF in all datagrams, so that if the route
    //# changes and the new PMTU is lower, it will be discovered.

    //= https://www.rfc-editor.org/rfc/rfc1191#section-2
    //= reason=Enabled core applies validated initial PTB decreases and repacketizes to the new budget; feedback below previously proven delivery is deliberately deferred until the quoted head times out. Immediate and deferred cases are separate from upward probing.
    //# Reductions of the PMTU are detected by Datagram Too Big messages, except on
    //# paths for which the host has stopped setting the DF bit.

    //= https://www.rfc-editor.org/rfc/rfc1191#section-3
    //= reason=Enabled core applies validated initial PTB decreases and repacketizes to the new budget; feedback below previously proven delivery is deliberately deferred until the quoted head times out. Immediate and deferred cases are separate from upward probing.
    //# Hosts using PMTU Discovery MUST detect decreases in Path MTU as fast as
    //# possible.

    //= https://www.rfc-editor.org/rfc/rfc1191#section-3
    //= reason=Accepted PTB inhibits upward probing for 600 seconds, including after ACK progress and local link growth. The core test checks the deadline and subsequent real probe for both IP families.
    //# An attempt to detect an increase (by sending a datagram larger than the current
    //# estimate) MUST NOT be done less than 5 minutes after a Datagram Too Big message
    //# has been received for the given destination,

    //= https://www.rfc-editor.org/rfc/rfc1191#section-3
    //= reason=IPv4 zero Next-Hop MTU selects the next lower plateau using exact sent length and legacy header correction. Connection, direct-state and native socket tests cover zero-MTU processing; the following section5 cross-reference is context, not a missing feature.
    //# Hosts MUST be able to deal with Datagram Too Big messages that do not include
    //# the next-hop MTU, since it is not feasible to upgrade all the routers in the
    //# Internet in any finite time. A Datagram Too Big message from an unmodified
    //# router can be recognized by the presence of a zero in the (newly-defined)
    //# Next-Hop MTU field.

    //= https://www.rfc-editor.org/rfc/rfc1191#section-8
    //= reason=The IPv4 estimate retains the legal 68-byte floor; the core wire test demonstrates bounded payload repair at that floor. This repeats the floor invariant, not a guarantee against an on-path ICMP blocker.
    //# In the first attack, the false message indicates a PMTU much smaller than
    //# reality. This should not entirely stop data flow, since the victim host should
    //# never set its PMTU estimate below the absolute minimum, but at 8 octets of IP
    //# data per datagram, progress could be slow.

    //= https://www.rfc-editor.org/rfc/rfc1191#section-8
    //= reason=IPv4 feedback rejects candidates no smaller than the quoted packet and impossible ones, and an accepted nondecreasing report is only a drop notification; exact-quote tests show none of these raise the estimate. The hypothetical attack narrative is not a separate router round-trip or on-path-blocker obligation.
    //# In the other attack, the false message indicates a PMTU greater than reality. If
    //# believed, this could cause temporary blockage as the victim sends datagrams that
    //# will be dropped by some router. Within one round-trip time, the host would
    //# discover its mistake (receiving Datagram Too Big messages from that router), but
    //# frequent repetition of this attack could cause lots of datagrams to be dropped.
    //# A host, however, should never raise its estimate of the PMTU based on a Datagram
    //# Too Big message, so should not be vulnerable to this attack.

    //= https://www.rfc-editor.org/rfc/rfc8201#section-3
    //= reason=Enabled IPv6 core reduces its estimate from validated PTB; the dual-family floor test checks the new estimate and bounded retry.
    //# Reductions of the PMTU are detected by Packet Too Big messages.

    //= https://www.rfc-editor.org/rfc/rfc8201#section-4
    //= reason=Enabled IPv6 core applies a validated initial PTB decrease; the floor test checks 1500 to 1280 and repacketized retry. Later reports below proven delivery follow the selected deferred security policy, not unconditional trust of every ICMP packet.
    //# When a node receives a Packet Too Big message, it must reduce its estimate of
    //# the PMTU for the relevant path, based on the value of the MTU field in the
    //# message. The precise behavior of a node in this circumstance is not specified,
    //# since different applications may have different requirements, and since
    //# different implementation architectures may favor different strategies.

    //= https://www.rfc-editor.org/rfc/rfc8201#section-6
    //= reason=Same enabled-core floor invariant as 8201-034: sub1280 feedback is discarded and a legal 1280 report is accepted. The dual-family wire test asserts both outcomes; no native IPv6 socket or complete threat-model claim.
    //# In the first attack, the false message indicates a PMTU much smaller than
    //# reality. In response, the victim node should never set its PMTU estimate below
    //# the IPv6 minimum link MTU. A sender that falsely reduces to this MTU would
    //# observe suboptimal performance.

    //= https://www.rfc-editor.org/rfc/rfc1191#section-3
    //= reason=Exact PTB half of the two-timer recommendation in parent 1191-013: accepted PTB holds upward probing for the recommended 600 seconds. The separate 2-minute post-success half is unselected, not covered by this evidence.
    //# 10 minutes

    //= https://www.rfc-editor.org/rfc/rfc8201#section-4
    //= reason=IPv6 wire and correlated PTB tests cover decode_icmp checksum, truncation, impossible quoted payload length, outer-destination rejection, sent-ledger sequence/size validation, correlated mtu >= max_sent enforcement against small/idle flows, and stale quotes after real receiver ACKs including wrap. Plausibility validation is not authentication against a knowledgeable attacker.
    //# Nodes should appropriately validate the payload of ICMPv6 PTB messages to ensure
    //# these are received in response to transmitted traffic (i.e., a reported error
    //# condition that corresponds to an IPv6 packet actually sent by the application)
    //# per [ICMPv6].

    //= https://www.rfc-editor.org/rfc/rfc8201#section-4
    //= reason=Enabled IPv6 core applies validated initial decreases and deliberately defers below-proven-delivery reports under the selected security policy. Test from 819b8f2 establishes proof with a real 1500-byte packet/receiver ACK, contrasts progress clearing with quoted-head RTO applying 1280, and verifies bounded wire repair and receiver ACK progress through wrap. No unconditional trust of PTB or native IPv6 socket claim.
    //# the dropped packets they respond to) consume network resources, nodes using Path
    //# MTU Discovery must detect decreases in PMTU as fast as possible.

    //= https://www.rfc-editor.org/rfc/rfc8201#section-4
    //= reason=Pmtud::feedback never raises the estimate: candidates no smaller than the quoted packet are rejected, and an accepted nondecreasing report is only a drop notification. IPv6 base-header wire test from 819b8f2 supplies exact emitted-packet quotes with equal/larger MTUs (1500, 2000, UINT32_MAX), then repeats 1400/1500/2000 after an accepted 1400 decrease; estimates never increase, including wrapped sequence ranges. No native IPv6 socket or extension-header claim.
    //# A node must not increase its estimate of the Path MTU in response to the
    //# contents of a Packet Too Big message. A message purporting to announce an
    //# increase in the Path MTU might be a stale packet that has been floating around
    //# in the network, a false packet injected as part of a denial-of-service (DoS)
    //# attack, or the result of having multiple paths to the destination, each with a
    //# different PMTU.

    //= https://www.rfc-editor.org/rfc/rfc8201#section-6
    //= reason=Feedback never raises the estimate, which prevents the described increase attack. IPv6 base-header wire test from 819b8f2 shows equal/larger MTUs before and after a valid decrease leave the estimate unchanged, including wrap. The hypothetical router round-trip is not claimed as a separate implemented behavior; no native IPv6 socket or extension-header claim.
    //# In the second attack, the false message indicates a PMTU larger than reality. If
    //# believed, this could cause temporary blockage as the victim sends packets that
    //# will be dropped by some router. Within one round-trip time, the node would
    //# discover its mistake (receiving Packet Too Big messages from that router), but
    //# frequent repetition of this attack could cause lots of packets to be dropped. A
    //# node, however, must not raise its estimate of the PMTU based on a Packet Too Big
    //# message, so it should not be vulnerable to this attack.

    #[allow(clippy::too_many_arguments)]
    fn report(
        &mut self, now: Instant, known: Sent, size: u32, header: u16,
        candidate: u32, advice: Option<bool>, reference: u32,
    ) -> PmtuReport {
        let (seq, sent_size) = (known.start, known.size);
        let original_probe = self.probe.is_some_and(|p| known.start == p.start && known.end == p.end && known.size == p.size);
        //= https://www.rfc-editor.org/rfc/rfc8201#section-4
        //# If a node receives a Packet Too Big message reporting a next-hop MTU
        //# that is less than the IPv6 minimum link MTU, it must discard it.
        if !self.ipv4 && candidate < 1280 { return PmtuReport::REJECTED; }
        let mtu = if self.ipv4 && candidate == 0 {
            //= https://www.rfc-editor.org/rfc/rfc1191#section-5
            //# If the Total Length field returned is
            //# not less than the current PMTU estimate, it must be reduced by
            //# 4 times the value of the returned Header Length field.
            let corrected = if size >= reference { size.saturating_sub(u32::from(header)) } else { size };
            self.plateaus.as_slice().iter().copied().find(|&p| p < corrected.min(sent_size)).unwrap_or(68)
        } else {
            //= https://www.rfc-editor.org/rfc/rfc1191#section-3
            //# A host MUST never reduce its estimate of the Path MTU below 68
            //# octets.
            candidate.max(min_mtu(self.ipv4))
        };
        //= https://www.rfc-editor.org/rfc/rfc1191#section-3
        //# A host MUST not increase its estimate of the Path MTU in response to
        //# the contents of a Datagram Too Big message.
        //= https://www.rfc-editor.org/rfc/rfc8201#section-4
        //# A node must not increase its estimate of the Path MTU in response to
        //# the contents of a Packet Too Big message.
        if mtu >= sent_size || mtu >= self.max_sent {
            return PmtuReport::REJECTED;
        }
        if original_probe { self.invalidate_probe_size_result(); } else { (self.probe, self.outcome) = (None, None); }
        self.icmp_since_progress = true;
        let accepted = |feedback| PmtuReport { feedback, derived_mtu: Some(mtu) };
        let unchanged = match advice {
            None => mtu >= self.info.current_mtu,
            Some(cur) => !cur || (mtu >= self.info.current_mtu && mtu >= self.max_acked),
        };
        if unchanged {
            if advice != Some(false) && mtu >= self.max_acked { self.record_ptb_ceiling(mtu); }
            return accepted(PmtuFeedback::Unchanged);
        }
        if !known.end.after(seq) { return PmtuReport::REJECTED; }
        //= https://www.rfc-editor.org/rfc/rfc5927#section-7.2
        //= reason=Informational mitigation selected as policy, not a TCP MUST. Exact bounded packet evidence strengthens the live-sequence gate; cumulative progress past the quoted data clears a pending report, while a partial ACK into it does not.
        //# A
        //# MAXSEGRTO of 1 provides enough protection for most cases.
        if mtu < self.max_acked {
            self.delay(now, self.hold);
            self.periodic_deadline = None;
            self.reset_search = true;
            if self.pending.is_none_or(|old| mtu < old.mtu || old.live.after(seq)) {
                self.pending_ids += 1;
                self.pending = Some(Pending { seq, live: seq, end: known.end, mtu, id: self.pending_ids });
            }
            accepted(PmtuFeedback::Deferred)
        } else {
            self.apply_ptb(mtu, now, original_probe);
            accepted(PmtuFeedback::Decreased { mtu: self.info.current_mtu })
        }
    }

    pub fn network_error(&mut self) { self.icmp_since_progress = true; }

    //= https://www.rfc-editor.org/rfc/rfc8201#section-4
    //= reason=Both families retain ten-minute PTB hold through ACK progress and local link growth; only subsequent ACK-confirmed PLPMTUD can raise effective PMTU.
    //# Nodes may detect increases in PMTU, but because doing so requires sending packets
    //# larger than the current estimated PMTU, and because the likelihood is that the PMTU
    //# will not have increased, this must be done at infrequent intervals. An attempt to
    //# detect an increase (by sending a packet larger than the current estimate) must not
    //# be done less than 5 minutes after a Packet Too Big message has been received for the
    //# given path. The recommended setting for this timer is twice its minimum value (10
    //# minutes).

    //= https://www.rfc-editor.org/rfc/rfc4821#section-2
    //= reason=Isolated original-probe loss with or without exact matching PTB suppresses only the logical congestion response after finite cumulative delivery and recovery/PRR exit. Dual-family receiver traces assert conservative split repairs, unchanged threshold, independently MSS-scaled window and mandatory headway; all other loss and timeout responses remain active. Literal unchanged-cwnd conflicts are explicitly excepted at 1191-082 and 8201-076.
    //# The isolated loss of a probe packet (with or without an ICMP Packet Too Big message) is treated as an indication of an MTU limit, and not as a congestion indicator. In this case alone, the Packetization Protocol is permitted to retransmit any missing data without adjusting the congestion window.
    fn apply_ptb(&mut self, mtu: u32, now: Instant, original_probe: bool) {
        self.icmp_since_progress = true;
        self.info.current_mtu = mtu.min(self.info.current_mtu);
        self.record_upper_limit(mtu);
        self.record_ptb_ceiling(mtu);
        self.info.search_low = self.info.search_low.min(mtu);
        if original_probe {
            self.invalidate_probe_size_result();
        } else {
            (self.probe, self.outcome) = (None, None);
        }
        self.verification = None;
        self.delay(now, self.hold);
        self.periodic_deadline = None;
        self.reset_search = true;
    }

    //= https://www.rfc-editor.org/rfc/rfc4821#section-7.6.1
    //= reason=Unambiguous explicit-probe cumulative ACK raises low and effective MTU; failed encoding cannot create a probe or advance flight.
    //# When the probe is delivered, it is an indication that the Path MTU is at least as
    //# large as the probe size. Set search_low to the probe size. If the probe size is
    //# larger than the eff_pmtu, raise eff_pmtu to the probe size. The probe size might be
    //# smaller than the eff_pmtu if the flow has not been using the full MTU of the path
    //# because it is subject to some other limitation, such as available data in an
    //# interactive session.

    //= https://www.rfc-editor.org/rfc/rfc4821#section-7.6.2
    //= reason=Real receiver ACKs resolve full trailing flight before isolated classification; upper bound becomes probe-1 and invalid eff falls to low; second hole preserves bounds. No congestion-suppression claim.
    //# In the absence of other indications, set search_high to the probe size minus one.
    //# The eff_pmtu might be larger than the probe size if the flow has not been using the
    //# full MTU of the path because it is subject to some other limitation, such as
    //# available data in an interactive session. If eff_pmtu is larger than the probe size,
    //# eff_pmtu MUST be reduced to no larger than search_high, and SHOULD be reduced to
    //# search_low, as the eff_pmtu has been determined to be invalid, similar to after a
    //# full-stop timeout (see Section 7.7).

    //= https://www.rfc-editor.org/rfc/rfc4821#section-7.8
    //= reason=Selected verification heuristic tracks retry/original ratio >10% across two RTO intervals, preserves prior verified baseline and restores it after repeated increases. Not empirical multipath validation.
    //# Striping in this manner is often operationally undesirable for other reasons (e.g.,
    //# due to packet reordering) and is usually avoided by hashing each flow to a single
    //# path. However, to increase robustness, an implementation SHOULD implement some form
    //# of MTU verification, such that if increasing eff_pmtu results in a sharp increase in
    //# loss rate, it will fall back to using a lower MTU.

    //= https://www.rfc-editor.org/rfc/rfc4821#section-7.8
    //= reason=Selected verification heuristic tracks retry/original ratio >10% across two RTO intervals, preserves prior verified baseline and restores it after repeated increases. Not empirical multipath validation.
    //# A RECOMMENDED strategy would be to save the value of eff_pmtu before raising it.
    //# Then, if loss rate rises above a threshold for a period of time (e.g., loss rate is
    //# higher than 10% over multiple retransmission timeout (RTO) intervals), then the new
    //# MTU is

    //= https://www.rfc-editor.org/rfc/rfc4821#section-7.8
    //= reason=Selected verification heuristic tracks retry/original ratio >10% across two RTO intervals, preserves prior verified baseline and restores it after repeated increases. Not empirical multipath validation.
    //# considered incorrect. The saved value of eff_pmtu SHOULD be restored, and
    //# search_high reduced in the same manner as in a probe failure. PLPMTUD
    //# implementations SHOULD implement MTU verification.

    //= https://www.rfc-editor.org/rfc/rfc4821#section-2
    //= reason=Explicit probe ACK raises effective PMTU and search_low; the wire test checks both families and the next larger probe.
    //# The general strategy is for the Packetization Layer to find an appropriate Path
    //# MTU by probing the path with progressively larger packets. If a probe packet is
    //# successfully delivered, then the effective Path MTU is raised to the probe size.

    //= https://www.rfc-editor.org/rfc/rfc4821#section-2
    //= reason=Selected MTU verification observes retry/original loss ratio and restores the prior baseline after repeated increases; no physical multipath experiment is claimed.
    //# An optional verification process can be used to detect situations where raising
    //# the MTU raises the packet loss rate. For example, if a link is striped across
    //# multiple physical channels with inconsistent MTUs, it is possible that a probe
    //# will be delivered even if it is too large for some of the physical channels. In
    //# such cases, raising the Path MTU to the probe size can cause severe packet loss
    //# and abysmal performance. After raising the MTU, the new MTU size can be verified
    //# by monitoring the loss rate.

    //= https://www.rfc-editor.org/rfc/rfc4821#section-7.6.1
    //= reason=MTU verification is implemented and the multi-increase lifecycle test restores the original verified baseline after sustained loss; the same evidence supports 150-152. No size-below-eff test is needed for this verification recommendation.
    //# Note that if a flow's packets are routed via multiple paths, or over a path with a
    //# non-deterministic MTU, delivery of a single probe packet does not indicate that
    //# all packets of that size will be delivered. To be robust in such a case, the
    //# Packetization Layer SHOULD conduct MTU verification as described in Section 7.8.

    //= https://www.rfc-editor.org/rfc/rfc4821#section-2
    //= reason=Bound updates are implemented in ack(): explicit success raises low, isolated failure lowers high, and low>=high stops search and schedules reset. The convergence test exercises stop/reset; failure-side executable evidence is separately linked at 140. No single combined trace is required by this overview.
    //# PLPMTUD uses a searching technique to find the Path MTU. Each conclusive probe
    //# narrows the MTU search range, either by raising the lower limit on a successful
    //# probe or lowering the upper limit on a failed probe, converging toward the true
    //# Path MTU. For most transport layers, the search should be stopped once the range
    //# is narrow enough that the benefit of a larger effective Path MTU is smaller than
    //# the search overhead of finding it.

    //= https://www.rfc-editor.org/rfc/rfc4821#section-7.1
    //= reason=State relationship is retained as operative: upward probe success sets low and effective PMTU together; the wire test checks both values and the next upward probe. Initial eff>low is permitted and does not imply an implicit-ACK update here; that distinct SHOULD is separately covered at 4821-111.
    //# When probing upward, eff_pmtu always equals search_low. In other states, such as
    //# initial conditions, after ICMP PTB message processing or following PLPMTUD on
    //# another flow sharing the same path representation, eff_pmtu may be different from
    //# search_low. Normally, eff_pmtu will be greater than or equal to search_low and
    //# less than search_high. It is generally expected but not required that probe size
    //# will be greater than eff_pmtu.

    //= https://www.rfc-editor.org/rfc/rfc4821#section-7.1
    //= reason=Pmtud::ack raises search_low only from fully cumulatively acknowledged, unambiguous ordinary sent packets within effective MTU, search_high and path bounds; explicit-probe overlap retains separate timeout/verification rules. Tests from 742e320 cover real ordinary ACKs in both families/wrap, retry ambiguity, partial ACK, local rejection, PTB/link ceilings, stale quotes, holdoff and probe timeout. Ordinary loss does not enter explicit probe-failure handling; mixed ordinary/explicit success preserves larger ordinary proof.
    //# If eff_pmtu is larger than search_low, it is explicitly permitted to send
    //# non-probe packets larger than search_low. When such a packet is acknowledged, it
    //# is effectively an "implicit probe" and search_low SHOULD be raised to the size
    //# of the acknowledged packet. However, if an "implicit probe" is lost, it MUST NOT
    //# be treated as a probe failure as a true probe would be. If eff_pmtu is too
    //# large, this condition will only be detected with ICMP PTB messages or black hole
    //# discovery (see Section 7.7).

    //= https://www.rfc-editor.org/rfc/rfc4821#section-7.6.2
    //= reason=Only actual probe repair followed by finite extended-tail cumulative delivery and recovery/PRR exit can suppress the logical congestion response. Dual-family real receiver matrices cover exact matching PTB before/after loss, decreasing ceilings, wrap, PRR, Reno/CUBIC and pacing; other loss, ECE, repair-copy loss and RTO retain normal response. Without PTB the isolated result narrows search_high to probe-1; with matching PTB its invalidated size result cannot undo the accepted ceiling, even on an unexpected original ACK. Independent MSS scaling remains active.
    //# When only the probe is lost, it is treated as an indication that the Path MTU is
    //# smaller than the probe size. In this case alone, the loss SHOULD NOT be
    //# interpreted as congestion signal.

    //= https://www.rfc-editor.org/rfc/rfc4821#section-2
    //# The most likely (and least serious) probe failure is due to the link experiencing congestion-related losses while probing. In this case, it is appropriate to retry a probe of the same size as soon as the Packetization Layer has fully adapted to the congestion and recovered from the losses. In other cases, additional losses or timeouts indicate problems with the link or Packetization Layer. In these situations, it is desirable to use longer delays depending on the severity of the error.
    //= https://www.rfc-editor.org/rfc/rfc4821#section-7.6.4
    //# The presence of other losses near the loss of the probe may indicate that the probe was lost due to congestion rather than due to an MTU limitation. In this case, the state variables eff_pmtu, search_low, and search_high SHOULD NOT be updated, and the same-sized probe SHOULD be attempted again as soon as the probing preconditions are met (i.e., once the packetization layer has no outstanding unrecovered losses). At this point, it is particularly appropriate to re-probe since the flow's congestion window will be at its lowest point, minimizing the probability of congestive losses.
    //= https://www.rfc-editor.org/rfc/rfc4821#section-2
    //= reason=Timeout/additional-loss completion supplies no failed-size ceiling and marks the outcome non-isolated, retaining normal congestion recovery. Receiver-driven IPv4/IPv6 NewReno/SACK/RACK with PRR on/off assert reduced window/threshold, one-MSS RTO response, unchanged bounds, repair-only output, cooldown exclusion and same-sized re-probing with available credit. Exact deadline tests retain the fivefold timeout hold and longer PTB holds; independent delivery, PTB, verification and black-hole evidence remain operative.
    //# If there is a timeout or additional packets are lost during the probing process,
    //# the probe is considered to be inconclusive (e.g., the lost probe does not
    //# necessarily indicate that the probe exceeded the Path MTU). Furthermore, the
    //# losses are treated like any other congestion indication: window or rate
    //# adjustments are mandatory per the relevant congestion control standards
    //# [RFC2914]. Probing can resume after a delay that is determined by the nature
    //# of the detected failure.
    //= https://www.rfc-editor.org/rfc/rfc5927#section-7.2
    //= reason=Selected policy clamps correlated quoted end to snd_nxt, refuses empty spans, and clears pending once cumulative ACK passes the quoted packet's data; a partial ACK into the quoted packet deliberately does not clear it and that data's own timeout applies it.
    //# If, while there is a pending ICMP "Packet Too Big" error message, the TCP SEQ
    //# claimed by the pending message is acknowledged (i.e., an ACK that acknowledges that
    //# sequence number is received), then the "pending error" condition is cleared.

    //= https://www.rfc-editor.org/rfc/rfc4821#section-7.6
    //= reason=Categorized processing retains success/verification evidence at137/138, isolated loss with or without matching PTB at139/142, timeout congestion response and fivefold cooldown at143, and multiple-loss unchanged bounds plus same-sized re-probing at144. The real-probe success/failed-encode test, verification lifecycle, recovery/disqualifier matrices and probe_admission_real_loss_recovery_and_cooldown_output execute these outcomes. Independent PTB ceilings survive original or repair ACKs; timeout alone supplies no failed-size bound.
    //# When a probe has completed, the result SHOULD be processed as follows, categorized by the probe's result type.
    pub fn ack(&mut self, ack: Seq, now: Instant, cooldown: u64, rto: u64) {
        if self.repair_range.is_some_and(|(_, end)| ack.at_or_after(end)) { self.repair_range = None; }
        if let Some(pending) = &mut self.pending {
            if ack.at_or_after(pending.end) { self.pending = None; }
            else if ack.after(pending.live) { pending.live = ack; }
        }
        (self.icmp_since_progress, self.fallback_taken) = (false, false);
        let cap = self.info.current_mtu.min(self.info.search_high).min(self.bound);
        for entry in &mut self.sent {
            if let Some(pkt) = entry && ack.at_or_after(pkt.end) {
                if !pkt.ambiguous && pkt.proven && pkt.policy == self.policy {
                    self.max_acked = self.max_acked.max(pkt.size);
                    if !self.disabled && pkt.size <= cap
                        && self.probe.is_none_or(|p| !overlaps(pkt.start, pkt.end, p.start, p.end))
                    {
                        self.info.search_low = self.info.search_low.max(pkt.size);
                    }
                }
                *entry = None;
            }
        }
        if let Some((previous, since, sent, lost)) = self.verification
            && now.saturating_sub(since) >= rto.saturating_mul(2)
            && sent != 0
            && lost.saturating_mul(10) > sent
        {
            self.record_upper_limit(self.info.current_mtu - 1);
            self.info.current_mtu = previous.min(self.route_bound());
            self.info.search_low = self.info.search_low.min(self.info.current_mtu);
            self.probe = None;
            self.success = None;
            self.delay(now, cooldown);
            self.verification = None;
        }
        if let Some(p) = self.probe {
            if !p.retried && !p.timeout && ack.at_or_after(p.end) {
                //= https://www.rfc-editor.org/rfc/rfc4821#section-7.6.1
                //# Set search_low to the probe
                //# size.  If the probe size is larger than the eff_pmtu, raise eff_pmtu
                //# to the probe size.
                if p.size_result_valid && p.proven && p.policy == self.policy && !self.disabled {
                    self.success = Some((p.start, p.end, p.size));
                    self.info.search_low = self.info.search_low.max(p.size);
                    if self.ptb_ceiling.is_some_and(|c| p.size > c) { self.ptb_ceiling = None; }
                    if p.size > self.info.current_mtu {
                        self.verification.get_or_insert((self.info.current_mtu, now, 0, 0)).1 = now;
                        self.info.current_mtu = p.size;
                    }
                }
                self.probe = None;
            } else if ack.at_or_after(p.trailing_end) {
                let isolated = p.retried && !p.other_loss && !p.timeout;
                self.outcome = Some(ProbeOutcome { start: p.start, end: p.trailing_end, isolated });
                if p.size_result_valid && !self.disabled && isolated {
                    //= https://www.rfc-editor.org/rfc/rfc4821#section-7.6.2
                    //= reason=Wait for cumulative delivery of the trailing window and exclude timeout or nearby loss. Only conclusive size evidence narrows this bound; congestion outcome consumption is separate.
                    //# In the absence of other indications, set search_high to the probe
                    //# size minus one.
                    self.record_upper_limit(p.size - 1);
                    self.info.search_low = self.info.search_low.min(self.info.search_high);
                    if self.info.current_mtu >= p.size { self.info.current_mtu = self.info.search_low; }
                }
                if p.retried && !p.other_loss {
                    self.delay(now, cooldown.saturating_mul(if p.timeout { 5 } else { 1 }));
                } else if p.other_loss && !p.timeout && !self.reset_search {
                    self.deadline = None;
                }
                self.probe = None;
            }
        }
        //= https://www.rfc-editor.org/rfc/rfc4821#section-7.8
        //# PLPMTUD implementations SHOULD implement MTU verification.
        if let Some((_, since, sent, _)) = self.verification
            && now.saturating_sub(since) >= rto.saturating_mul(2)
            && sent != 0
        {
            self.verification = None;
        }
        //= https://www.rfc-editor.org/rfc/rfc4821#section-7.3
        //= reason=One-byte search convergence; caller-timebase ten-minute reset, not a two-minute hold between active successful search steps.
        //# The value for this timer
        //# MUST NOT be less than 5 minutes and is recommended to be 10 minutes,
        //# per RFC 1981.
        if self.info.search_low >= self.info.search_high { self.schedule_aging(now); }
    }

    fn record_ptb_ceiling(&mut self, mtu: u32) {
        self.ptb_ceiling = Some(self.ptb_ceiling.map_or(mtu, |old| old.min(mtu)));
    }

    fn reset_ceiling(&self) -> u32 {
        self.search_ceiling()
            .min(self.discovered_high.unwrap_or(u32::MAX))
            .min(self.ptb_ceiling.unwrap_or(u32::MAX))
            .min(self.shared_estimate.unwrap_or(u32::MAX))
    }

    fn record_upper_limit(&mut self, mtu: u32) {
        self.discovered_high = Some(self.discovered_high.map_or(mtu, |old| old.min(mtu)));
        self.info.search_high = self.info.search_high.min(mtu);
    }

    fn route_bound(&self) -> u32 { self.bound.min(self.info.route_mtu.unwrap_or(self.bound)) }

    fn search_ceiling(&self) -> u32 {
        self.route_bound().min(self.high_limit.unwrap_or(self.bound)).min(self.admin_cap.unwrap_or(u32::MAX))
    }

    fn schedule_aging(&mut self, now: Instant) {
        if self.deadline.is_none() && self.periodic_deadline.is_none() {
            self.periodic_deadline = self.aging.map(|iv| now.saturating_add(iv)).filter(|&d| d > now);
        }
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        self.deadline.into_iter().chain(self.periodic_deadline).min()
    }

    #[inline]
    pub(crate) fn blocks_fast_path(&self) -> bool {
        self.probe.is_some() || self.pending.is_some() || self.repair_range.is_some()
            || self.outcome.is_some() || self.verification.is_some() || self.admin_target.is_some()
            || self.deadline.is_some() || self.periodic_deadline.is_some() || self.success.is_some()
            || self.applied_pending.is_some() || self.icmp_since_progress || self.fallback_taken
            || self.reset_search
            || (!self.disabled
                && ((self.info.current_mtu < self.info.search_high
                    && self.info.search_low < self.info.search_high)
                    || self.shared_estimate.is_some_and(|shared| {
                        shared < self.info.current_mtu
                            && self.admin_cap.is_none_or(|admin| self.info.current_mtu <= admin)
                    })))
    }

    pub(crate) fn observe_fast_progress(
        &mut self,
        ack: Seq,
        tx_acked_delta: u64,
        max_sent_ip_len: u32,
        max_acked_ip_len: u32,
        now: Instant,
    ) {
        if max_sent_ip_len != 0 { self.max_sent = self.max_sent.max(max_sent_ip_len); }
        let mut acked = max_acked_ip_len;
        let crossed = tx_acked_delta >= (1u64 << 30);
        for entry in &mut self.sent {
            if let Some(pkt) = entry && (crossed || ack.at_or_after(pkt.end)) {
                if !pkt.ambiguous && pkt.proven && pkt.policy == self.policy { acked = acked.max(pkt.size); }
                *entry = None;
            }
        }
        if acked != 0 {
            self.max_acked = self.max_acked.max(acked);
            (self.icmp_since_progress, self.fallback_taken) = (false, false);
            if !self.disabled && acked <= self.info.current_mtu.min(self.info.search_high).min(self.bound) && self.probe.is_none() {
                self.info.search_low = self.info.search_low.max(acked);
                if self.info.search_low >= self.info.search_high { self.schedule_aging(now); }
            }
        }
    }

    pub(crate) fn record_fast_flight_if_absent(&mut self, start: Seq, end: Seq, size: u32, header: u16) {
        if !self.sent.iter().flatten().any(|p| p.start == start && p.end == end && p.size == size && p.header == header && !p.ambiguous) {
            self.sent(start, end, size, header, false);
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc1191#section-6.3
    //= reason=Reviewed 0030a96: PmtudPolicy exposes SearchAging::Seconds (validated >=300 with checked caller-timebase conversion) and Infinity through creation and live Endpoint::set_pmtud_policy. Tests exercise finite rearming, disabled periodic aging and both families retaining independent mandatory 600-second PTB hold and failure cooldown. The Host owner applies the same SearchAging to existing TCP connections at once and to future ones through Host::admin_set_search_aging (Host::admin_search_aging reads it) with the Host-instance-bound Administration capability, without shortening the mandatory holds, and the ntcp-pathctl utility's aging command reaches it through the opt-in local control socket of the native runtime and tun_echo (ntcp-host test plateau_and_search_aging_operations_reach_existing_and_future_users, ntcp-path-control tests/control.rs). No native configuration key sets it.
    //# Note: an implementation should provide a means for changing the timeout
    //# duration, including setting it to "infinity". For example, hosts attached to an
    //# FDDI network which is then attached to the rest of the Internet via a slow
    //# serial line are never going to discover a new non-local PMTU, so they should not
    //# have to put up with dropped datagrams every 10 minutes.

    //= https://www.rfc-editor.org/rfc/rfc1191#section-6.6
    //= reason=Reviewed 0030a96: PmtudPolicy exposes SearchAging::Seconds (validated >=300 with checked caller-timebase conversion) and Infinity through creation and live Endpoint::set_pmtud_policy. Tests exercise finite rearming, disabled periodic aging and both families retaining independent mandatory 600-second PTB hold and failure cooldown. The Host owner applies the same SearchAging to existing TCP connections at once and to future ones through Host::admin_set_search_aging (Host::admin_search_aging reads it) with the Host-instance-bound Administration capability, without shortening the mandatory holds, and the ntcp-pathctl utility's aging command reaches it through the opt-in local control socket of the native runtime and tun_echo (ntcp-host test plateau_and_search_aging_operations_reach_existing_and_future_users, ntcp-path-control tests/control.rs). No native configuration key sets it.
    //# The implementation should also provide a way to change the timeout period for
    //# aging stale PMTU information.

    //= https://www.rfc-editor.org/rfc/rfc8201#section-5.3
    //= reason=Reviewed 0030a96: PmtudPolicy exposes SearchAging::Seconds (validated >=300 with checked caller-timebase conversion) and Infinity through creation and live Endpoint::set_pmtud_policy. Tests exercise finite rearming, disabled periodic aging and both families retaining independent mandatory 600-second PTB hold and failure cooldown. The Host owner applies the same SearchAging to existing TCP connections at once and to future ones through Host::admin_set_search_aging (Host::admin_search_aging reads it) with the Host-instance-bound Administration capability, without shortening the mandatory holds, and the ntcp-pathctl utility's aging command reaches it through the opt-in local control socket of the native runtime and tun_echo (ntcp-host test plateau_and_search_aging_operations_reach_existing_and_future_users, ntcp-path-control tests/control.rs). No native configuration key sets it.
    //# Note: an implementation should provide a means for changing the timeout
    //# duration, including setting it to "infinity". For example, nodes attached to a
    //# link with a large MTU that is then attached to the rest of the Internet via a
    //# link with a small MTU are never going to discover a new non-local PMTU, so they
    //# should not have to put up with dropped packets every 10 minutes.

    //= https://www.rfc-editor.org/rfc/rfc8201#section-5.6
    //= reason=Reviewed 0030a96: PmtudPolicy exposes SearchAging::Seconds (validated >=300 with checked caller-timebase conversion) and Infinity through creation and live Endpoint::set_pmtud_policy. Tests exercise finite rearming, disabled periodic aging and both families retaining independent mandatory 600-second PTB hold and failure cooldown. The Host owner applies the same SearchAging to existing TCP connections at once and to future ones through Host::admin_set_search_aging (Host::admin_search_aging reads it) with the Host-instance-bound Administration capability, without shortening the mandatory holds, and the ntcp-pathctl utility's aging command reaches it through the opt-in local control socket of the native runtime and tun_echo (ntcp-host test plateau_and_search_aging_operations_reach_existing_and_future_users, ntcp-path-control tests/control.rs). No native configuration key sets it.
    //# The implementation should also provide a way to change the timeout period for
    //# aging stale PMTU information.

    pub fn set_policy(&mut self, now: Instant, policy: PmtudPolicy, aging: Option<u64>) {
        self.plateaus = policy.ipv4_plateaus;
        if self.aging != aging {
            self.aging = aging;
            self.periodic_deadline = None;
            if self.info.search_low >= self.info.search_high || self.info.search_high < self.search_ceiling() {
                self.schedule_aging(now);
            }
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc8201#section-5.4
    //= reason=IPv6 lost_probe_repairs uses real receiver ACKs and ntcp-ip6 parsing to assert repairs split within the original probe gap and conservative packet budget, including two decreasing exact original PTBs down to1280 and wrapping sequences. Normal repair admission remains active; finite full-tail proof suppresses only the logical loss response, preserving MSS scaling and the PTB hold. Other-loss, ECN, repair-copy-loss and timeout matrices retain normal retransmission congestion control. Literal unchanged-cwnd and shared-path fanout obligations remain separate.
    //# Note: A packetization layer that determines a probe packet is lost needs to
    //# adapt the segment size of the retransmission. Using the reported size in the
    //# last Packet Too Big message, however, can lead to further losses as there might
    //# be smaller PMTU limits at the routers further along the path. This would lead to
    //# loss of all retransmitted segments and therefore cause unnecessary congestion as
    //# well as additional packets to be sent each time a new router announces a smaller
    //# MTU. Any packetization layer that uses retransmission is therefore also
    //# responsible for congestion control of its retransmissions [RFC8085].

    pub fn repair_limit(&self, seq: Seq, proposed: u32) -> u32 {
        match self.repair_range {
            Some((s, e)) if seq.in_window(s, e.distance_from(s)) == Some(true) => proposed.min(e.distance_from(seq)),
            _ => proposed,
        }
    }

    pub fn terminal(&mut self) { (self.probe, self.outcome, self.repair_range) = (None, None, None); }

    fn delay(&mut self, now: Instant, interval: u64) {
        self.deadline = Some(self.deadline.unwrap_or(0).max(now.saturating_add(interval)));
    }

    //= https://www.rfc-editor.org/rfc/rfc4821#section-7.7
    //= reason=R1 uses third consecutive data RTO; earlier RTOs preserve PMTU, later ones halve to family floor while cwnd follows normal timeout response. User decision 2026-12-27: After the peer announces a window of 0, only the timeouts since then count for the black hole. This deviates from the RECOMMENDED action in this one case: a window of 0 shows that the peer is there and answers. A black hole is found at the third timeout in a row without another window of 0.
    //# Under all conditions, a full-stop timeout (also known as a "persistent timeout" in
    //# other documents) SHOULD be taken as an indication of some significantly disruptive
    //# event in the network, such as a router failure or a routing change to a path with a
    //# smaller MTU. For TCP, this occurs when the R1 timeout threshold described by
    //# [RFC1122] expires.

    //= https://www.rfc-editor.org/rfc/rfc4821#section-7.6.3
    //= reason=Reviewed 76800de: real receiver disqualifier matrix drops a probe repair and fires actual TCP RTO, asserting one-MSS cwnd, reduced threshold and committed response throughout cumulative repair. Non-SACK NewReno as well as SACK/RACK, PRR and Reno/CUBIC are exercised. Pmtud::timeout applies five times cooldown; exact deadline unit test and integrated timeout trace prove later inconclusive retry loss cannot erase it. The repair after the timeout is T19's non-SACK go-back-N after RTO: the timed-out flight is resent in order from SND.UNA under slow start, each cumulative ACK releasing the next segments below the timeout's data boundary instead of one segment per backed-off RTO; a SACK connection whose receiver reported no SACKed range after the RTO uses the same in-order selection.
    //# If the loss was detected with a timeout and repaired with go-back-n
    //# retransmission, then congestion window reduction will be necessary. The
    //# relatively high price of a failed probe in this case may merit a longer time
    //# interval until the next probe. A time interval that is five times the
    //# non-timeout failure case (Section 7.6.2) is RECOMMENDED.

    //= https://www.rfc-editor.org/rfc/rfc4821#section-7.7
    //= reason=User disposition (decision A, 2026-11-06, recorded): the reset is read as bounded by independently validated path ceilings, and the MAY of even lower bounds is not selected. Pmtud::timeout takes the black-hole action at R1, the third successive data RTO without cumulative progress or an explaining ICMP message since progress, with discovery enabled: if eff_pmtu is larger than search_low it sets eff_pmtu to search_low; otherwise it sets both eff_pmtu and search_low to the initial search_low, which may raise packet size above a loss-inferred estimate, bounded by reset_ceiling (first-hop, transport and configured search maximum, route policy and initial_search_high, administrative value, negative search evidence, accepted Packet Too Big authority and the managed shared estimate), never by the connection's current eff_pmtu. Each further successive timeout halves both, with a lower bound of 68 bytes for IPv4 and 1280 bytes for IPv6 (also bounded by the reset ceiling), clears probe and verification state and applies the fivefold cooldown. Accepted Packet Too Big authority outlives its hold and is released only by authorized path replacement or a larger acknowledged probe. A timeout whose reset raises the MSS keeps the byte cwnd held before the raise and its ssthresh (RFC 4821 section 4, RFC 5681 section 3.1); its retransmission and go-back-N repair leave within that window and the stream completes without another RTO; a later decrease takes the one-SMSS response. A loss-only fallback never publishes to or lowers the shared estimate. Real receiver traces in both families, SACK and non-SACK, across sequence wrap: IPv4 1500 to 1024 at RTO 3 and 512 at RTO 4, delivered recovery, then a renewed full stop resets to 1024 and halves to 512; IPv6 with initial search_low 1400: 1500 to 1400 to 1280, recovery, reset to 1400 then 1280. Route policy, first-hop, administrative, Packet Too Big and shared-estimate bounds clip the reset; with discovery disabled no fallback is taken, and re-enabling it during a run takes the run's first action (ntcp pmtud_reset_trace_tests.rs and pmtud_tests.rs, ntcp-host tests/black_hole_reset.rs).
    //# The response to a detected black hole depends on the current values for
    //# search_low and eff_pmtu. If eff_pmtu is larger than search_low, set eff_pmtu to
    //# search_low. Otherwise, set both eff_pmtu and search_low to the initial value for
    //# search_low. Upon additional successive timeouts, search_low and eff_pmtu SHOULD
    //# be halved, with a lower bound of 68 bytes for IPv4 and 1280 bytes for IPv6. Even
    //# lower lower bounds MAY be permitted to support limited operation over links with
    //# MTUs that are smaller than permitted by the IP specifications.

    //= https://www.rfc-editor.org/rfc/rfc4821#section-7.7
    //# If there is a full-stop timeout and there was not an ICMP message indicating a reason (PTB, Net unreachable, etc., or the ICMP message was ignored for some reason), the RECOMMENDED first recovery action is to treat this as a detected ICMP black hole as defined in [RFC2923].
    pub fn timeout(&mut self, now: Instant, head: Seq, consecutive: u32, cooldown: u64) {
        if let Some(pending) = self.pending.take() {
            if head.in_window(pending.live, pending.end.distance_from(pending.live)) == Some(true) {
                self.apply_ptb(pending.mtu, now, false);
                self.applied_pending = Some((pending.id, pending.mtu));
            } else {
                self.pending = Some(pending);
            }
        }
        if let Some(p) = &mut self.probe {
            p.timeout = true;
            if head != p.start { p.other_loss = true; }
            //= https://www.rfc-editor.org/rfc/rfc4821#section-7.6.3
            //# A time interval that is
            //# five times the non-timeout failure case (Section 7.6.2) is
            //# RECOMMENDED.
            self.delay(now, cooldown.saturating_mul(5));
        }
        //= https://www.rfc-editor.org/rfc/rfc4821#section-7.7
        //# For TCP, this occurs when the R1 timeout threshold described by
        //# [RFC1122] expires.
        if consecutive >= 3 && !self.icmp_since_progress && !self.disabled {
            let ceiling = self.reset_ceiling();
            let floor = min_mtu(self.ipv4).min(self.initial_low).min(ceiling);
            if !self.fallback_taken {
                self.fallback_taken = true;
                if self.info.current_mtu > self.info.search_low {
                    self.info.current_mtu = self.info.search_low.max(floor).min(ceiling);
                } else {
                    self.info.current_mtu = self.initial_low.min(ceiling);
                    self.info.search_low = self.info.current_mtu;
                }
            } else {
                self.info.current_mtu = (self.info.current_mtu / 2).max(floor).min(ceiling);
            }
            self.info.search_low = self.info.search_low.min(self.info.current_mtu);
            (self.probe, self.verification) = (None, None);
            self.delay(now, cooldown.saturating_mul(5));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(ipv4: bool) -> Pmtud { Pmtud::new(PmtudConfig::new(1500), 1500, ipv4, 600_000_000).unwrap() }
    fn hdr(ipv4: bool) -> u16 { if ipv4 { 20 } else { 40 } }
    fn ack(p: &mut Pmtud, seq: Seq, now: Instant) { p.ack(seq, now, 1000, 1000); }
    fn send(p: &mut Pmtud, s: Seq, e: Seq, sz: u32, h: u16) { p.sent(s, e, sz, h, false); }
    fn retry(p: &mut Pmtud, s: Seq, e: Seq, sz: u32, h: u16) { p.sent(s, e, sz, h, true); }
    fn cfb(p: &mut Pmtud, now: u64, s: Seq, e: Seq, sz: u32, h: u16, c: u32, cur: bool) -> PmtuReport {
        p.correlated_feedback(now, s, e, sz, h, sz, c, cur, None)
    }
    fn info3(p: &Pmtud) -> (u32, u32, u32) { (p.info.current_mtu, p.info.search_low, p.info.search_high) }
    fn deliver(p: &mut Pmtud, seq: Seq, size: u32, now: Instant) -> Seq {
        let end = seq.wrapping_add(size - 40);
        send(p, seq, end, size, 20); ack(p, end, now);
        end
    }
    fn full_stop(p: &mut Pmtud, head: Seq, counts: core::ops::RangeInclusive<u32>, now: Instant) -> Vec<(u32, u32)> {
        counts.map(|c| { p.timeout(now + u64::from(c), head, c, 1000); (p.info.current_mtu, p.info.search_low) }).collect()
    }

    #[test]
    fn administrative_value_caps_search_and_targets_the_first_probe_once() {
        for ipv4 in [true, false] {
            let (h, mut p) = (u32::from(hdr(ipv4)), state(ipv4));
            let (low, before) = (p.info.search_low, (p.info.search_low, p.info.current_mtu, p.max_acked));
            assert_eq!(p.target(), Some(low + (1500 - low).div_ceil(2)));
            p.set_administrative(Some(1400));
            assert_eq!(((p.info.search_low, p.info.current_mtu, p.max_acked), p.info.search_high, p.target(), p.administrative_search()),
                (before, 1400, Some(1400), Some(AdministrativeSearch::Pending { target: 1400, deferred: None })));
            p.defer_administrative(AdministrativeDeferral::LossRecovery);
            assert_eq!(p.administrative_search(), Some(AdministrativeSearch::Pending { target: 1400, deferred: Some(AdministrativeDeferral::LossRecovery) }));
            let (payload, end) = (1400 - h - 20, Seq(1).wrapping_add(1400 - h - 20));
            p.start_probe(Seq(1), payload, 3000, 1400); send(&mut p, Seq(1), end, 1400, h as u16);
            assert_eq!(p.administrative_search(), Some(AdministrativeSearch::Attempted { target: 1400, size: 1400, clipped: None }));
            send(&mut p, end, end.wrapping_add(3000), 1100, h as u16); p.loss(Seq(1), false);
            retry(&mut p, Seq(1), end, 1100, h as u16); ack(&mut p, end.wrapping_add(3000), 10);
            assert!(p.info.search_high == 1399 && p.deadline.is_some());
            p.set_administrative(Some(1400));
            assert_eq!((p.info.search_high, p.administrative_target()), (1399, None));
            p.tick(1010);
            let low = p.info.search_low;
            assert_eq!(p.target(), Some(low + (1399 - low).div_ceil(2)));
            p.set_administrative(Some(1450));
            assert_eq!((p.info.search_high, p.target()), (1399, Some(1399)));
            p.start_probe(Seq(9000), 1399 - h - 20, 3000, 1399);
            assert_eq!(p.administrative_search(), Some(AdministrativeSearch::Attempted { target: 1450, size: 1399, clipped: Some(AdministrativeClip::SearchHigh) }));
            let mut q = state(ipv4);
            let low = q.info.search_low;
            q.set_administrative(Some(low));
            assert_eq!((q.administrative_target(), q.target(), q.administrative_search()), (None, None, Some(AdministrativeSearch::Attempted { target: low, size: low, clipped: Some(AdministrativeClip::SearchLow) })));
        }
    }

    #[test]
    fn stale_discovery_policy_revision_loses_size_eligibility() {
        for ipv4 in [true, false] {
            let (h, mut p) = (hdr(ipv4), state(ipv4));
            let low = p.info.search_low;
            send(&mut p, Seq(1), Seq(1001), low + 10, h);
            send(&mut p, Seq(1001), Seq(2001), low + 20, h); p.defer_proof_latest();
            p.start_probe(Seq(2001), 1000, 3000, low + 100); send(&mut p, Seq(2001), Seq(3001), low + 100, h);
            p.set_policy_revision(3); p.set_policy_revision(4);
            p.certify(Seq(1001), Seq(2001), low + 20, true); ack(&mut p, Seq(3001), 5);
            assert_eq!((p.max_acked, p.info.search_low, p.take_probe_success()), (0, low, None));
            send(&mut p, Seq(3001), Seq(4001), low + 30, h); ack(&mut p, Seq(4001), 6);
            assert_eq!(p.max_acked, low + 30);
        }
    }

    #[test]
    fn discovery_disabled_stops_probing_and_size_search_changes() {
        for ipv4 in [true, false] {
            let (h, mut p) = (hdr(ipv4), state(ipv4));
            let (low, mtu) = (p.info.search_low, p.info.current_mtu);
            assert!(p.target().is_some());
            p.start_probe(Seq(1), 1000, 3000, low + 100); send(&mut p, Seq(1), Seq(1001), low + 100, h);
            p.set_discovery_disabled(true); assert_eq!(p.target(), None);
            send(&mut p, Seq(1001), Seq(2001), low + 10, h); ack(&mut p, Seq(2001), 5);
            assert!(p.take_probe_success().is_none() && p.probe.is_none() && p.info.search_low == low);
            for c in 1..=4 { p.timeout(10, Seq(2001), c, 1000); }
            assert_eq!((p.info.current_mtu, p.target()), (mtu, None));
            p.set_discovery_disabled(false); p.tick(u64::MAX / 2);
            assert!(p.target().is_some_and(|t| t > low));
        }
    }

    #[test]
    fn baseline_lowered_below_administrative_value_keeps_max_acked() {
        for ipv4 in [true, false] {
            let make = || { let mut p = state(ipv4); send(&mut p, Seq(1), Seq(1001), 1450, hdr(ipv4)); ack(&mut p, Seq(1001), 1); p };
            let (mut p, mut q, mut r) = (make(), make(), make());
            assert_eq!((p.info.search_low, p.max_acked), (1450, 1450));
            p.set_administrative(Some(1450)); p.lower_baseline(1450); assert_eq!(p.info.search_low, 1450);
            p.lower_baseline(1300); assert_eq!((p.info.search_low, p.info.current_mtu, p.max_acked), (1300, 1300, 1450));
            q.lower_baseline(1300); assert_eq!(q.info.search_low, 1450);
            r.tick(u64::MAX / 2); assert!(r.target_for_network(1300).is_some_and(|t| t > 1300));
            r.set_administrative(Some(1300)); assert_eq!(r.target_for_network(1300), None);
            r.lower_baseline(1300); r.tick(u64::MAX / 2);
            assert_eq!((r.info.search_low, r.info.current_mtu, r.max_acked, r.target_for_network(1300)), (1300, 1300, 1450, None));
        }
    }

    #[test]
    fn correlated_unchanged_report_is_consumed_as_drop_advice_only() {
        for ipv4 in [true, false] {
            let h = hdr(ipv4);
            let rep = |p: &mut Pmtud, now, mtu, cur| cfb(p, now, Seq(1), Seq(1449), 1500, h, mtu, cur).feedback;
            let (mut advised, mut control) = (state(ipv4), state(ipv4));
            for p in [&mut advised, &mut control] {
                assert!(!p.feedback(1, Seq(1), 1500, h, 1400) && rep(p, 2, 1500, true) == PmtuFeedback::Rejected);
                send(p, Seq(1), Seq(1449), 1500, h);
                if !ipv4 { assert_eq!(rep(p, 2, 1279, true), PmtuFeedback::Rejected); }
                assert!(rep(p, 3, 1400, true) == PmtuFeedback::Decreased { mtu: 1400 } && p.info.current_mtu == 1400);
                ack(p, Seq(1), 4);
            }
            let (info, dl) = (advised.info, advised.deadline);
            for (t, m, cur) in [(5, 1400, true), (6, 1450, true), (7, 1300, false)] { assert_eq!(rep(&mut advised, t, m, cur), PmtuFeedback::Unchanged); }
            assert_eq!((advised.info, advised.deadline, advised.pending, advised.icmp_since_progress), (info, dl, None, true));
            advised.timeout(8, Seq(1), 3, 1000); control.timeout(8, Seq(1), 3, 1000);
            assert!(advised.info.current_mtu == 1400 && control.info.current_mtu < 1400);
        }
    }

    #[test]
    fn correlated_ipv6_quote_is_judged_with_its_complete_header() {
        let rep = |h: u16, q: u32| {
            let mut p = state(false);
            send(&mut p, Seq(1), Seq(1001), 1500, 40);
            (p.correlated_feedback(1, Seq(1), Seq(1001), 1500, h, q, 1400, true, Some(1500)), p.info.current_mtu)
        };
        let dec = PmtuReport { feedback: PmtuFeedback::Decreased { mtu: 1400 }, derived_mtu: Some(1400) };
        for h in [48, 96] {
            assert_eq!((rep(h, 1500), rep(h, u32::from(h) + 20).0.derived_mtu, rep(h, u32::from(h) + 19)), ((dec, 1400), Some(1400), (PmtuReport::REJECTED, 1500)));
        }
        for h in [39, 41, 44] { assert_eq!(rep(h, 1500), (PmtuReport::REJECTED, 1500), "{h}"); }
        let mut p = state(false);
        send(&mut p, Seq(1), Seq(1001), 1500, 96);
        assert!(!p.feedback(2, Seq(1), 1500, 40, 1400) && p.feedback(2, Seq(1), 1500, 96, 1400) && p.info.current_mtu == 1400);
    }

    #[test]
    fn below_proven_delivery_report_defers_regardless_of_loss_inferred_estimate() {
        for ipv4 in [true, false] {
            let ((h, size, reported), (first, second, end), mut outcomes) = (if ipv4 { (20, 1440, 1100) } else { (40, 1460, 1350) }, (Seq(1), Seq(1401), Seq(2801)), [None; 2]);
            for (idx, inferred) in [false, true].into_iter().enumerate() {
                for progress in [true, false] {
                    let mut p = state(ipv4);
                    send(&mut p, first, second, size, h); ack(&mut p, second, 1); send(&mut p, second, end, size, h);
                    let mut c = 0;
                    while inferred && p.info.current_mtu >= reported { c += 1; p.timeout(2, second, c, 1000); }
                    let (local, dl) = (p.info.current_mtu, p.deadline);
                    assert!(p.max_acked == size && inferred == (local < reported));
                    assert_eq!(cfb(&mut p, 3, second, end, size, h, reported, true), PmtuReport { feedback: PmtuFeedback::Deferred, derived_mtu: Some(reported) });
                    let id = p.pending_id().unwrap();
                    assert!(p.info.current_mtu == local && p.deadline != dl);
                    if progress {
                        ack(&mut p, end, 4); p.timeout(5, end, 1, 1000);
                        assert_eq!((p.pending_id(), p.take_applied_pending()), (None, None));
                    } else {
                        p.timeout(4, second, c + 1, 1000);
                        assert_eq!((p.info.current_mtu, p.take_applied_pending()), (local.min(reported), Some((id, reported))));
                        outcomes[idx] = Some(p.info.current_mtu);
                    }
                }
            }
            assert!(outcomes[0] == Some(reported) && outcomes[1].unwrap() < reported);
        }
    }

    #[test]
    fn later_deferred_report_keeps_the_earliest_quote() {
        for ipv4 in [true, false] {
            let ((h, size, reported), heads) = (if ipv4 { (20, 1440, 1100) } else { (40, 1460, 1350) }, [Seq(1401), Seq(2801), Seq(4201), Seq(5601)]);
            let setup = || {
                let mut p = state(ipv4);
                send(&mut p, Seq(1), Seq(1401), size, h); ack(&mut p, Seq(1401), 1);
                for s in heads { send(&mut p, s, s.wrapping_add(1400), size, h); }
                p
            };
            let mut p = setup();
            let ids: [_; 4] = core::array::from_fn(|i| { assert_eq!(cfb(&mut p, 2, heads[i], heads[i].wrapping_add(1400), size, h, reported, true).feedback, PmtuFeedback::Deferred); p.pending_id() });
            p.timeout(3, heads[0], 1, 1000);
            assert!(ids.iter().all(|&id| id == ids[0]) && (p.info.current_mtu, p.take_applied_pending()) == (reported, Some((ids[0].unwrap(), reported))));
            let mut p = setup();
            cfb(&mut p, 2, heads[0], heads[1], size, h, reported, true);
            let first = p.pending_id();
            cfb(&mut p, 2, heads[1], heads[2], size, h, reported - 50, true);
            assert_ne!(p.pending_id(), first);
            p.timeout(3, heads[0], 1, 1000);
            assert_eq!((p.info.current_mtu, p.take_applied_pending()), (1500, None));
        }
    }

    #[test]
    fn probe_attribution_is_independent_of_the_accepted_class() {
        for (cand, cur, delivered, class) in [(1100, true, false, PmtuFeedback::Decreased { mtu: 1100 }), (1220, true, false, PmtuFeedback::Unchanged), (1100, false, false, PmtuFeedback::Unchanged), (1100, true, true, PmtuFeedback::Deferred)] {
            for target in 0..3 {
                let mut p = state(true);
                if delivered { send(&mut p, Seq(0), Seq(1160), 1200, 20); ack(&mut p, Seq(1160), 1); assert_eq!(p.max_acked, 1200); }
                p.info.current_mtu = 1200;
                let (start, end) = (Seq(1160), Seq(2360));
                p.start_probe(start, 1200, 3000, 1240); send(&mut p, start, end, 1240, 20); send(&mut p, end, end.wrapping_add(1200), 1240, 20);
                let (s, e, size) = match target {
                    0 => (start, end, 1240),
                    1 => { retry(&mut p, start, start.wrapping_add(1160), 1200, 20); (start, start.wrapping_add(1160), 1200) }
                    _ => (end, end.wrapping_add(1200), 1240),
                };
                if cand >= size { continue; }
                let rep = cfb(&mut p, 2, s, e, size, 20, cand, cur);
                assert_eq!((rep.feedback, rep.derived_mtu, p.provable_probe()), (class, Some(cand), None));
                assert!(if target == 0 { p.probe.is_some_and(|q| !q.size_result_valid) } else { p.probe.is_none() });
            }
        }
        let mut p = state(true);
        p.info.current_mtu = 1200; p.start_probe(Seq(1), 1200, 3000, 1240); send(&mut p, Seq(1), Seq(1201), 1240, 20);
        assert!(p.feedback(2, Seq(1), 1240, 20, 1220) && p.info.current_mtu == 1200 && p.probe.is_some_and(|q| !q.size_result_valid));
    }

    #[test]
    fn deferred_report_is_authorized_by_its_own_surviving_data_timeout() {
        for ipv4 in [true, false] {
            let (h, reported) = if ipv4 { (20, 1100) } else { (40, 1350) };
            let payload = 1500 - u32::from(h) - 20;
            for clear in [false, true] {
                let (mut p, first) = (state(ipv4), Seq(u32::MAX - 700));
                let (second, third, end) = (first.wrapping_add(payload), first.wrapping_add(2 * payload), first.wrapping_add(3 * payload));
                send(&mut p, first, second, 1500, h); ack(&mut p, second, 1);
                send(&mut p, second, third, 1500, h); send(&mut p, third, end, 1500, h);
                assert_eq!(cfb(&mut p, 2, third, end, 1500, h, reported, true).feedback, PmtuFeedback::Deferred);
                let id = p.pending_id().unwrap();
                p.timeout(3, second, 1, 1000);
                assert_eq!((p.info.current_mtu, p.pending_id()), (1500, Some(id)));
                let partial = third.wrapping_add(100);
                ack(&mut p, partial, 4); assert_eq!(p.pending_id(), Some(id));
                if clear {
                    ack(&mut p, end, 5); p.timeout(6, end, 1, 1000);
                    assert_eq!((p.pending_id(), p.take_applied_pending(), p.info.current_mtu), (None, None, 1500));
                } else {
                    p.timeout(5, partial, 2, 1000);
                    assert_eq!((p.info.current_mtu, p.take_applied_pending()), (reported, Some((id, reported))));
                }
            }
        }
    }

    #[test]
    fn correlated_legacy_correction_is_independent_of_the_local_estimate() {
        let below = |p: &Pmtud, v: u32| p.plateaus.as_slice().iter().copied().find(|&x| x < v).unwrap();
        for (table, est, sent, exact, inflated) in [
            (Ipv4Plateaus::RFC1191, 1500, 1010, 1006, 1006), (Ipv4Plateaus::RFC1191, 1500, 1452, 1006, 1006),
            (Ipv4Plateaus::RFC1191, 1500, 1500, 1006, 1492), (Ipv4Plateaus::RFC1191, 1000, 1010, 508, 1006),
            (Ipv4Plateaus::CONTEMPORARY, 1500, 1010, 576, 576), (Ipv4Plateaus::CONTEMPORARY, 1500, 1495, 1492, 1492),
            (Ipv4Plateaus::CONTEMPORARY, 1500, 1500, 1460, 1492), (Ipv4Plateaus::CONTEMPORARY, 1000, 1010, 576, 576),
        ] {
            for inferred in [None, Some(1006), Some(576)] {
                let derive = |quoted, cur, shared| {
                    let mut p = state(true); p.set_plateaus(table);
                    send(&mut p, Seq(1), Seq(sent - 39), sent, 20);
                    if let Some(m) = inferred { p.info.current_mtu = m; }
                    let r = p.correlated_feedback(1, Seq(1), Seq(sent - 39), sent, 20, quoted, 0, cur, shared);
                    let rule = if quoted >= shared.filter(|_| cur).unwrap_or(sent) { quoted - 20 } else { quoted };
                    assert!(r.feedback != PmtuFeedback::Rejected && r.derived_mtu == Some(below(&p, rule.min(sent))));
                    r.derived_mtu.unwrap()
                };
                assert_eq!((derive(sent, true, Some(est)), derive(sent + 20, true, Some(est))), (exact, inflated));
                if sent < est { assert_eq!(exact, inflated); }
                derive(sent, false, Some(est)); derive(sent + 20, false, None);
            }
        }
        for (cur, corr) in [(1500, false), (1006, true)] {
            let mut p = state(true); send(&mut p, Seq(1), Seq(971), 1010, 20); p.info.current_mtu = cur;
            assert_eq!(p.legacy_report(1, Seq(1), 1010, 20, 0).derived_mtu, Some(below(&p, if corr { 990 } else { 1010 })));
        }
    }

    #[test]
    fn matching_ptb_retains_finite_classification_and_repair_boundary() {
        for start in [Seq(1), Seq(u32::MAX - 499)] {
            let (mut p, end, partial) = (state(false), start.wrapping_add(1330), start.wrapping_add(1220));
            p.start_probe(start, 1330, 3660, 1390); send(&mut p, start, end, 1390, 40);
            assert!(p.feedback(10, start, 1390, 40, 1389));
            retry(&mut p, start, partial, 1280, 40);
            assert!(p.feedback(11, start, 1390, 40, 1280));
            let (info, dl) = (p.info, p.deadline);
            assert!(p.probe.is_some_and(|q| !q.size_result_valid) && p.feedback(12, start, 1390, 40, 1280) && p.feedback(13, start, 1390, 40, 1389));
            assert_eq!((p.info, p.deadline, p.repair_limit(start, 1220)), (info, dl, 1220));
            ack(&mut p, partial, 20); ack(&mut p, partial, 21);
            assert_eq!((p.repair_limit(partial, 1220), p.repair_limit(end, 1220), p.info, p.deadline), (110, 1220, info, dl));
            p.tick(dl.unwrap()); assert!(p.target().is_none());
            retry(&mut p, partial, end, 170, 40); ack(&mut p, end, dl.unwrap() + 1);
            assert!(p.repair_range.is_none() && p.probe.is_some());
            let tail = end.wrapping_add(3660); ack(&mut p, tail, dl.unwrap() + 2);
            assert!(p.take_probe_outcome(tail).unwrap().isolated && p.take_probe_outcome(tail).is_none() && p.probe.is_none() && p.verification.is_none() && info3(&p) == (1280, 1280, 1500));
            let ready = p.deadline.unwrap(); p.tick(ready);
            let next_size = p.target().unwrap();
            let next_end = end.wrapping_add(next_size - 60);
            p.start_probe(end, next_size - 60, 3660, next_size);
            assert_eq!(p.repair_limit(end, 2000), next_size - 60);
            send(&mut p, end, next_end, next_size, 40); ack(&mut p, next_end, ready + 1);
            assert!(p.info.current_mtu == next_size && p.repair_range.is_none() && !p.feedback(ready + 2, start, 1390, 40, 1280));
            p.start_probe(next_end, 1330, 3660, 1390); p.apply_ptb(1280, ready + 2, false); p.terminal();
            assert!(p.repair_range.is_none() && p.probe.is_none() && p.repair_limit(next_end, 2000) == 2000);
        }
    }

    #[test]
    fn probe_repair_overlap_is_not_another_loss() {
        for start in [Seq(1), Seq(u32::MAX - 499)] {
            let (mut p, end) = (state(false), start.wrapping_add(1330));
            p.start_probe(start, 1330, 3660, 1390);
            retry(&mut p, start.wrapping_add(1220), end.wrapping_add(1110), 1280, 40);
            assert!(p.probe.unwrap().retried && !p.probe.unwrap().other_loss);
            retry(&mut p, end, end.wrapping_add(1220), 1280, 40);
            assert!(p.probe.unwrap().other_loss);
        }
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc1191#section-5
    //= type=test
    //= reason=Zero next-hop MTU uses quoted total length, legacy IHL correction and next lower plateau; exact packet evidence bounds the input and floor68 is retained.
    //# Any search strategy must have some "memory" of previous estimates in order to chose
    //# the next one. One approach is to use the currently-cached estimate of the Path MTU,
    //# but in fact there is better information available in the Datagram Too Big message
    //# itself. All ICMP Destination Unreachable messages, including this one, contain the
    //# IP header of the original datagram, which contains the Total Length of the datagram
    //# that was too big to be forwarded without fragmentation. Since this Total Length may
    //# be less than the current PMTU estimate, but is nonetheless larger than the actual
    //# PMTU, it may be a good input to the method for choosing the next PMTU estimate.

    //= https://www.rfc-editor.org/rfc/rfc1191#section-5
    //= type=test
    //= reason=Zero next-hop MTU uses quoted total length, legacy IHL correction and next lower plateau; exact packet evidence bounds the input and floor68 is retained.
    //# Note: routers based on implementations derived from 4.2BSD Unix send an incorrect
    //# value for the Total Length of the original IP datagram. The value sent by these
    //# routers is the sum of the original Total Length and the original Header Length
    //# (expressed in octets). Since it is impossible for the host receiving such a Datagram
    //# Too Big message to know if it sent by one of these routers, the host must be
    //# conservative and assume that it is. If the Total Length field returned is not less
    //# than the current PMTU estimate, it must be reduced by 4 times the value of the
    //# returned Header Length field.

    //= https://www.rfc-editor.org/rfc/rfc1191#section-5
    //= type=test
    //= reason=Zero next-hop MTU uses quoted total length, legacy IHL correction and next lower plateau; exact packet evidence bounds the input and floor68 is retained.
    //# The strategy we recommend, then, is to use as the next PMTU estimate the greatest
    //# plateau value that is less than the returned Total Length field (corrected, if
    //# necessary, according to the Note above).

    //= https://www.rfc-editor.org/rfc/rfc5927#section-7.4
    //= type=test
    //= reason=Selected max-sent update is implemented exactly as max_sent.max(size) in sent(). Exact-evidence tests send real sizes and exercise acceptance/rejection against their recorded upper bound; initialization/reset choices are separate clauses.
    //# if (packet_size > maxsizesent) maxsizesent = packet_size;

    //= https://www.rfc-editor.org/rfc/rfc1191#section-3
    //= type=test
    //= reason=IPv4 zero Next-Hop MTU selects the next lower plateau using exact sent length and legacy header correction. Connection, direct-state and native socket tests cover zero-MTU processing; the following section5 cross-reference is context, not a missing feature.
    //# Hosts MUST be able to deal with Datagram Too Big messages that do not include
    //# the next-hop MTU, since it is not feasible to upgrade all the routers in the
    //# Internet in any finite time. A Datagram Too Big message from an unmodified
    //# router can be recognized by the presence of a zero in the (newly-defined)
    //# Next-Hop MTU field.

    fn pmtud_exact_evidence_eviction_legacy_header_correction_and_floor() {
        for (reported, expected) in [(1500, 1006), (1520, 1492)] {
            let mut p = state(true);
            assert_eq!(p.max_sent, 0);
            p.sent(Seq(10), Seq(1470), 1500, 20, false);
            assert_eq!(p.max_sent, 1500);
            p.sent(Seq(1470), Seq(2330), 900, 20, false);
            assert_eq!(p.max_sent, 1500, "max_sent must remain monotonic across larger->smaller sends");
            assert!(p.feedback(1, Seq(10), reported, 20, 0) && p.info.current_mtu == expected);
            assert!(p.feedback(2, Seq(10), 1500, 20, 1499) && p.info.current_mtu == expected);
        }
        let mut p = state(true);
        p.sent(Seq(10), Seq(60), 90, 20, false);
        assert_eq!(p.max_sent, 90);
        // Forged oversized correlated PTB (>= max_sent) is rejected even when sent_size claims 1500.
        assert_eq!(p.correlated_feedback(1, Seq(10), Seq(60), 1500, 20, 1500, 500, true, Some(1500)).feedback, PmtuFeedback::Rejected);
        assert_eq!(p.info.current_mtu, 1500);
        // Preserving max_sent across replace_network_authority keeps pre-rebind in-flight PTBs valid.
        p.replace_network_authority();
        assert_eq!(p.max_sent, 90);
        assert_eq!(p.correlated_feedback(2, Seq(10), Seq(60), 90, 20, 90, 68, false, None).feedback, PmtuFeedback::Unchanged);
        // Sub-68 non-zero IPv4 Next-Hop MTU clamps to 68 (and rejects when sent_size == 68).
        for sub in [1, 40, 67] {
            let mut q = state(true);
            q.sent(Seq(10), Seq(1470), 1500, 20, false);
            assert!(q.feedback(1, Seq(10), 1500, 20, sub) && q.info.current_mtu == 68);
            q.sent(Seq(1470), Seq(1498), 68, 20, false);
            assert!(!q.feedback(2, Seq(1470), 68, 20, sub));
        }
        let mut p = state(true);
        p.sent(Seq(10), Seq(60), 90, 20, false);
        assert!(p.feedback(1, Seq(10), 90, 20, 0) && p.info.current_mtu == 68);
        let mut p = state(true);
        for n in 0..65 { p.sent(Seq(n * 1460), Seq((n + 1) * 1460), 1500, 20, false); }
        assert!(!p.feedback(1, Seq(0), 1500, 20, 1000) && p.feedback(1, Seq(64 * 1460), 1500, 20, 1000));
    }

    #[test]
    fn pmtud_blocks_fast_path_on_lowered_shared_estimate_only_when_probeable() {
        let mut p = state(true);
        p.info.search_low = 1500;
        p.info.search_high = 1500;
        p.info.current_mtu = 1500;
        p.shared_estimate = Some(1500);
        assert!(!p.blocks_fast_path(), "steady state with shared_estimate >= current_mtu must graduate");
        p.shared_estimate = Some(1280);
        assert!(p.blocks_fast_path(), "lowered shared_estimate < current_mtu must block fast path for post-hold target_for_network probing");
        assert_eq!(p.target_for_network(1280), Some(1500));
        p.admin_cap = Some(1280);
        assert!(!p.blocks_fast_path(), "admin_cap < current_mtu prevents probing so fast path need not block");
        p.admin_cap = None;
        p.set_discovery_disabled(true);
        assert!(!p.blocks_fast_path(), "disabled discovery must not block fast path");
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc4821#section-7.6.3
    //= type=test
    //= reason=Reviewed 76800de: real receiver disqualifier matrix drops a probe repair and fires actual TCP RTO, asserting one-MSS cwnd, reduced threshold and committed response throughout cumulative repair. Non-SACK NewReno as well as SACK/RACK, PRR and Reno/CUBIC are exercised. Pmtud::timeout applies five times cooldown; exact deadline unit test and integrated timeout trace prove later inconclusive retry loss cannot erase it. The repair after the timeout is T19's non-SACK go-back-N after RTO: the timed-out flight is resent in order from SND.UNA under slow start, each cumulative ACK releasing the next segments below the timeout's data boundary instead of one segment per backed-off RTO; a SACK connection whose receiver reported no SACKed range after the RTO uses the same in-order selection.
    //# If the loss was detected with a timeout and repaired with go-back-n
    //# retransmission, then congestion window reduction will be necessary. The
    //# relatively high price of a failed probe in this case may merit a longer time
    //# interval until the next probe. A time interval that is five times the
    //# non-timeout failure case (Section 7.6.2) is RECOMMENDED.

    fn pmtud_probe_timeout_cooldown_inconclusive_and_unambiguous_ack() {
        for multiple in [false, true] {
            let (mut p, start) = (state(true), Seq(u32::MAX - 499));
            let (end, tail) = (start.wrapping_add(1200), start.wrapping_add(4200));
            p.start_probe(start, 1200, 3000, 1240); send(&mut p, start, end, 1240, 20);
            p.timeout(100, start, 1, 1000); assert_eq!(p.deadline, Some(5100));
            retry(&mut p, start, start.wrapping_add(984), 1024, 20);
            if multiple { retry(&mut p, end, tail, 3040, 20); }
            let before = p.info;
            ack(&mut p, end, 110); assert_eq!(p.info, before);
            ack(&mut p, tail, 120);
            let dl = if multiple { 5100 } else { 5120 };
            assert!(p.info == before && !p.take_probe_outcome(tail).unwrap().isolated && p.deadline == Some(dl));
            p.tick(dl - 1); assert!(p.target().is_none());
            p.tick(dl); assert_eq!((p.info, p.target()), (before, Some(1262)));
            let delivered = tail.wrapping_add(1360);
            send(&mut p, tail, delivered, 1400, 20); ack(&mut p, delivered, dl + 1);
            assert_eq!(info3(&p), (before.current_mtu, 1400, before.search_high));
        }
    }

    #[test]
    fn pmtud_mtu_verification_reverts_lossy_upward_change() {
        let mut p = state(true);
        p.info.current_mtu = 1024; p.start_probe(Seq(0), 1200, 3000, 1240);
        send(&mut p, Seq(0), Seq(1200), 1240, 20); ack(&mut p, Seq(1200), 100);
        assert_eq!(p.info.current_mtu, 1240);
        for n in 1..=10 { let (s, e) = (Seq(n * 1200), Seq((n + 1) * 1200)); send(&mut p, s, e, 1240, 20); if n <= 2 { retry(&mut p, s, e, 1240, 20); } }
        ack(&mut p, Seq(13_200), 2100);
        assert_eq!(info3(&p), (1024, 1024, 1239));
    }

    #[test]
    fn pmtud_deferred_ptb_hold_survives_probe_loss_and_progress() {
        for multiple in [false, true] {
            let mut p = state(true);
            send(&mut p, Seq(0), Seq(1460), 1500, 20); ack(&mut p, Seq(1460), 10);
            p.start_probe(Seq(1460), 1200, 3000, 1240); send(&mut p, Seq(1460), Seq(2660), 1240, 20); send(&mut p, Seq(2660), Seq(3644), 1024, 20);
            assert!(p.feedback(20, Seq(2660), 1024, 20, 508));
            p.timeout(30, Seq(1460), 1, 1000); retry(&mut p, Seq(1460), Seq(2444), 1024, 20);
            if multiple { retry(&mut p, Seq(2660), Seq(3644), 1024, 20); }
            ack(&mut p, Seq(5660), 40);
            assert_eq!((p.deadline, p.pending), (Some(600_000_020), None));
        }
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc4821#section-7.3
    //= type=test
    //= reason=One-byte convergence schedules600s reset; link growth cannot increase eff without an ACK; before/at-deadline targets and bounded reset asserted.
    //# Each Packetization Layer MUST determine when probing has converged, that is, when
    //# the probe size range is small enough that further probing is no longer worth its
    //# cost. When probing has converged, a timer SHOULD be set. When the timer expires,
    //# search_high should be reset to its initial value (described above) so that probing
    //# can resume. Thus, if the path changes, increasing the Path MTU, then the flow will
    //# eventually take advantage of it. The value for this timer MUST NOT be less than 5
    //# minutes and is recommended to be 10 minutes, per RFC 1981.

    //= https://www.rfc-editor.org/rfc/rfc4821#section-2
    //= type=test
    //= reason=Bound updates are implemented in ack(): explicit success raises low, isolated failure lowers high, and low>=high stops search and schedules reset. The convergence test exercises stop/reset; failure-side executable evidence is separately linked at 140. No single combined trace is required by this overview.
    //# PLPMTUD uses a searching technique to find the Path MTU. Each conclusive probe
    //# narrows the MTU search range, either by raising the lower limit on a successful
    //# probe or lowering the upper limit on a failed probe, converging toward the true
    //# Path MTU. For most transport layers, the search should be stopped once the range
    //# is narrow enough that the benefit of a larger effective Path MTU is smaller than
    //# the search overhead of finding it.

    fn pmtud_convergence_hold_and_link_growth_require_ack_proof() {
        let mut p = state(true);
        p.info.search_low = 1500; ack(&mut p, Seq(1), 100);
        assert_eq!(p.next_deadline(), Some(600_000_100));
        p.link(9000, 2000, 101); p.tick(600_000_099);
        assert_eq!((p.info.current_mtu, p.target()), (1500, None));
        p.tick(600_000_100);
        assert_eq!((p.target(), p.info.current_mtu), (Some(1750), 1500));
        p.start_probe(Seq(1), 1710, 3000, 1750); send(&mut p, Seq(1), Seq(1711), 1750, 20); ack(&mut p, Seq(1711), 600_000_200);
        assert_eq!(p.info.current_mtu, 1750);
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc4821#section-7.7
    //= type=test
    //= reason=User disposition (decision A, 2026-11-06, recorded): the reset is read as bounded by independently validated path ceilings, and the MAY of even lower bounds is not selected. Pmtud::timeout takes the black-hole action at R1, the third successive data RTO without cumulative progress or an explaining ICMP message since progress, with discovery enabled: if eff_pmtu is larger than search_low it sets eff_pmtu to search_low; otherwise it sets both eff_pmtu and search_low to the initial search_low, which may raise packet size above a loss-inferred estimate, bounded by reset_ceiling (first-hop, transport and configured search maximum, route policy and initial_search_high, administrative value, negative search evidence, accepted Packet Too Big authority and the managed shared estimate), never by the connection's current eff_pmtu. Each further successive timeout halves both, with a lower bound of 68 bytes for IPv4 and 1280 bytes for IPv6 (also bounded by the reset ceiling), clears probe and verification state and applies the fivefold cooldown. Accepted Packet Too Big authority outlives its hold and is released only by authorized path replacement or a larger acknowledged probe. A timeout whose reset raises the MSS keeps the byte cwnd held before the raise and its ssthresh (RFC 4821 section 4, RFC 5681 section 3.1); its retransmission and go-back-N repair leave within that window and the stream completes without another RTO; a later decrease takes the one-SMSS response. A loss-only fallback never publishes to or lowers the shared estimate. Real receiver traces in both families, SACK and non-SACK, across sequence wrap: IPv4 1500 to 1024 at RTO 3 and 512 at RTO 4, delivered recovery, then a renewed full stop resets to 1024 and halves to 512; IPv6 with initial search_low 1400: 1500 to 1400 to 1280, recovery, reset to 1400 then 1280. Route policy, first-hop, administrative, Packet Too Big and shared-estimate bounds clip the reset; with discovery disabled no fallback is taken, and re-enabling it during a run takes the run's first action (ntcp pmtud_reset_trace_tests.rs and pmtud_tests.rs, ntcp-host tests/black_hole_reset.rs).
    //# The response to a detected black hole depends on the current values for
    //# search_low and eff_pmtu. If eff_pmtu is larger than search_low, set eff_pmtu to
    //# search_low. Otherwise, set both eff_pmtu and search_low to the initial value for
    //# search_low. Upon additional successive timeouts, search_low and eff_pmtu SHOULD
    //# be halved, with a lower bound of 68 bytes for IPv4 and 1280 bytes for IPv6. Even
    //# lower lower bounds MAY be permitted to support limited operation over links with
    //# MTUs that are smaller than permitted by the IP specifications.
    fn renewed_full_stop_resets_to_the_initial_low_then_halves() {
        for ipv4 in [true, false] {
            let mut p = Pmtud::new(PmtudConfig { initial_search_low: (!ipv4).then_some(1400), ..PmtudConfig::new(1500) }, 1500, ipv4, 600_000_000).unwrap();
            let (initial, halved, next) = if ipv4 { (1024, 512, 256) } else { (1400, 1280, 1280) };
            let head = Seq(u32::MAX - 600);
            assert_eq!(full_stop(&mut p, head, 1..=4, 100), [(1500, initial), (1500, initial), (initial, initial), (halved, halved)]);
            let head = deliver(&mut p, head, halved, 200);
            assert_eq!((p.info.current_mtu, p.info.search_low), (halved, halved));
            assert_eq!(full_stop(&mut p, head, 1..=5, 300), [(halved, halved), (halved, halved), (initial, initial), (halved, halved), (next, next)]);
            assert!(p.deadline == Some(5305) && p.probe.is_none() && p.verification.is_none());
        }
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc4821#section-7.7
    //= type=test
    //= reason=User disposition (decision A, 2026-11-06, recorded): the reset is read as bounded by independently validated path ceilings, and the MAY of even lower bounds is not selected. Pmtud::timeout takes the black-hole action at R1, the third successive data RTO without cumulative progress or an explaining ICMP message since progress, with discovery enabled: if eff_pmtu is larger than search_low it sets eff_pmtu to search_low; otherwise it sets both eff_pmtu and search_low to the initial search_low, which may raise packet size above a loss-inferred estimate, bounded by reset_ceiling (first-hop, transport and configured search maximum, route policy and initial_search_high, administrative value, negative search evidence, accepted Packet Too Big authority and the managed shared estimate), never by the connection's current eff_pmtu. Each further successive timeout halves both, with a lower bound of 68 bytes for IPv4 and 1280 bytes for IPv6 (also bounded by the reset ceiling), clears probe and verification state and applies the fivefold cooldown. Accepted Packet Too Big authority outlives its hold and is released only by authorized path replacement or a larger acknowledged probe. A timeout whose reset raises the MSS keeps the byte cwnd held before the raise and its ssthresh (RFC 4821 section 4, RFC 5681 section 3.1); its retransmission and go-back-N repair leave within that window and the stream completes without another RTO; a later decrease takes the one-SMSS response. A loss-only fallback never publishes to or lowers the shared estimate. Real receiver traces in both families, SACK and non-SACK, across sequence wrap: IPv4 1500 to 1024 at RTO 3 and 512 at RTO 4, delivered recovery, then a renewed full stop resets to 1024 and halves to 512; IPv6 with initial search_low 1400: 1500 to 1400 to 1280, recovery, reset to 1400 then 1280. Route policy, first-hop, administrative, Packet Too Big and shared-estimate bounds clip the reset; with discovery disabled no fallback is taken, and re-enabling it during a run takes the run's first action (ntcp pmtud_reset_trace_tests.rs and pmtud_tests.rs, ntcp-host tests/black_hole_reset.rs).
    //# The response to a detected black hole depends on the current values for
    //# search_low and eff_pmtu. If eff_pmtu is larger than search_low, set eff_pmtu to
    //# search_low. Otherwise, set both eff_pmtu and search_low to the initial value for
    //# search_low. Upon additional successive timeouts, search_low and eff_pmtu SHOULD
    //# be halved, with a lower bound of 68 bytes for IPv4 and 1280 bytes for IPv6. Even
    //# lower lower bounds MAY be permitted to support limited operation over links with
    //# MTUs that are smaller than permitted by the IP specifications.
    fn first_fallback_and_family_floor_are_unchanged() {
        let mut p = state(true);
        assert_eq!(full_stop(&mut p, Seq(0), 1..=8, 100), [(1500, 1024), (1500, 1024), (1024, 1024), (512, 512), (256, 256), (128, 128), (68, 68), (68, 68)]);
        let mut p = state(false);
        assert_eq!(full_stop(&mut p, Seq(0), 1..=5, 100), [(1500, 1280), (1500, 1280), (1280, 1280), (1280, 1280), (1280, 1280)]);
        let mut p = state(true);
        p.set_discovery_disabled(true);
        assert_eq!(full_stop(&mut p, Seq(0), 1..=3, 100), [(1500, 1024); 3]);
        p.set_discovery_disabled(false);
        assert_eq!(full_stop(&mut p, Seq(0), 4..=5, 100), [(1024, 1024), (512, 512)]);
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc4821#section-7.7
    //= type=test
    //= reason=User disposition (decision A, 2026-11-06, recorded): the reset is read as bounded by independently validated path ceilings, and the MAY of even lower bounds is not selected. Pmtud::timeout takes the black-hole action at R1, the third successive data RTO without cumulative progress or an explaining ICMP message since progress, with discovery enabled: if eff_pmtu is larger than search_low it sets eff_pmtu to search_low; otherwise it sets both eff_pmtu and search_low to the initial search_low, which may raise packet size above a loss-inferred estimate, bounded by reset_ceiling (first-hop, transport and configured search maximum, route policy and initial_search_high, administrative value, negative search evidence, accepted Packet Too Big authority and the managed shared estimate), never by the connection's current eff_pmtu. Each further successive timeout halves both, with a lower bound of 68 bytes for IPv4 and 1280 bytes for IPv6 (also bounded by the reset ceiling), clears probe and verification state and applies the fivefold cooldown. Accepted Packet Too Big authority outlives its hold and is released only by authorized path replacement or a larger acknowledged probe. A timeout whose reset raises the MSS keeps the byte cwnd held before the raise and its ssthresh (RFC 4821 section 4, RFC 5681 section 3.1); its retransmission and go-back-N repair leave within that window and the stream completes without another RTO; a later decrease takes the one-SMSS response. A loss-only fallback never publishes to or lowers the shared estimate. Real receiver traces in both families, SACK and non-SACK, across sequence wrap: IPv4 1500 to 1024 at RTO 3 and 512 at RTO 4, delivered recovery, then a renewed full stop resets to 1024 and halves to 512; IPv6 with initial search_low 1400: 1500 to 1400 to 1280, recovery, reset to 1400 then 1280. Route policy, first-hop, administrative, Packet Too Big and shared-estimate bounds clip the reset; with discovery disabled no fallback is taken, and re-enabling it during a run takes the run's first action (ntcp pmtud_reset_trace_tests.rs and pmtud_tests.rs, ntcp-host tests/black_hole_reset.rs).
    //# The response to a detected black hole depends on the current values for
    //# search_low and eff_pmtu. If eff_pmtu is larger than search_low, set eff_pmtu to
    //# search_low. Otherwise, set both eff_pmtu and search_low to the initial value for
    //# search_low. Upon additional successive timeouts, search_low and eff_pmtu SHOULD
    //# be halved, with a lower bound of 68 bytes for IPv4 and 1280 bytes for IPv6. Even
    //# lower lower bounds MAY be permitted to support limited operation over links with
    //# MTUs that are smaller than permitted by the IP specifications.
    fn reset_is_clipped_by_accepted_ptb_authority_past_its_hold() {
        let mut p = state(true);
        send(&mut p, Seq(0), Seq(1460), 1500, 20);
        assert_eq!(p.legacy_report(10, Seq(0), 1500, 20, 768).feedback, PmtuFeedback::Decreased { mtu: 768 });
        p.tick(600_000_010); assert_eq!(p.info.search_high, 1500);
        let head = deliver(&mut p, Seq(1460), 768, 600_000_020);
        assert_eq!(full_stop(&mut p, head, 1..=4, 600_000_100), [(768, 768), (768, 768), (768, 768), (384, 384)]);
        let head = deliver(&mut p, head, 384, 600_010_000);
        p.start_probe(head, 1160, 3000, 1200); send(&mut p, head, head.wrapping_add(1160), 1200, 20); ack(&mut p, head.wrapping_add(1160), 600_010_100);
        assert_eq!(((p.info.current_mtu, p.info.search_low), full_stop(&mut p, head.wrapping_add(1160), 3..=3, 600_020_000)), ((1200, 1200), alloc::vec![(1024, 1024)]));

        let mut p = state(true);
        send(&mut p, Seq(0), Seq(1460), 1500, 20);
        assert!(full_stop(&mut p, Seq(0), 1..=4, 100)[3] == (512, 512) && p.legacy_report(110, Seq(0), 1500, 20, 1006).feedback == PmtuFeedback::Unchanged);
        let head = deliver(&mut p, Seq(0), 512, 200);
        assert_eq!(full_stop(&mut p, head, 1..=4, 300)[2..], [(1006, 1006), (503, 503)]);
        p.replace_network_authority();
        let head = deliver(&mut p, head, 512, 350);
        assert_eq!(full_stop(&mut p, head, 1..=4, 400)[2..], [(1024, 1024), (512, 512)]);
        let head = deliver(&mut p, head, 512, 500);
        assert_eq!(full_stop(&mut p, head, 3..=3, 600), [(1024, 1024)]);
    }

    #[test]
    fn reset_is_clipped_by_the_shared_estimate() {
        let mut p = state(true);
        p.set_shared_estimate(Some(1500));
        assert_eq!(full_stop(&mut p, Seq(0), 1..=4, 100)[3], (512, 512));
        let head = deliver(&mut p, Seq(0), 512, 200);
        p.set_shared_estimate(Some(900));
        assert_eq!(full_stop(&mut p, head, 1..=3, 300)[2], (900, 900));
        send(&mut p, head, head.wrapping_add(860), 900, 20);
        assert_eq!(p.legacy_report(400, head, 900, 20, 768).feedback, PmtuFeedback::Decreased { mtu: 768 });
        p.tick(600_000_400); p.set_shared_estimate(Some(768)); p.set_shared_estimate(Some(1500));
        let head = deliver(&mut p, head, 768, 600_000_500);
        assert_eq!(full_stop(&mut p, head, 1..=3, 600_000_600)[2], (1024, 1024));
    }

    #[test]
    fn option_pmtud_is_pointer_sized_and_new_handles_allocation_failure() {
        assert_eq!(core::mem::size_of::<Option<Pmtud>>(), core::mem::size_of::<usize>());
        assert!(core::mem::size_of::<DiscoveryState>() > 1024);
        assert_eq!(crate::allocation_tests::fail_after(0, || Pmtud::new(PmtudConfig::new(1500), 1500, true, 600_000_000)).unwrap_err(), Error::NoMemory);
    }
}

#[cfg(test)]
#[path = "pmtud_route_tests.rs"]
mod route_tests;
