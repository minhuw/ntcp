//! Formal L4 `stateright` BFS verification suite, GRO differential equivalence oracle,
//! and PTB/Reservation/PMTU invariant suite for ntcp's recovery/undo/F-RTO,
//! `ack_nomem` reservation lifecycle, GRO RX, and PMTU/reservation paths.
//!
//! ALL `stateright::Model` proofs in this module are L4 (implementation-level bounded
//! model checking via Replay-BFS driving REAL production `Connection` / `Endpoint`
//! instances with canonical internal `#[cfg(test)]` observation snapshots):
//! - **L4 Model #2 (`RealRecoveryUndoFrtoBfsModel` / `stateright_model2_recovery_undo_frto_bfs`)**:
//!   Exhaustive Replay-BFS driving real production `ntcp::Connection` instances directly
//!   across real wire segments/ACKs/SACKs/D-SACKs/spanning D-SACKs, real RTO/TLP/ZWP
//!   persist timeouts, real F-RTO Step 1/2/3a/3b, real CUBIC/Reno congestion & undo state,
//!   and real `lower_mss` rescaling, proving:
//!   - `rfc3708_a3_soundness`
//!   - `rto_undo_explains_rto_head`
//!   - `current_rto_head_requires_current_episode_dsack` (Round-8 P1 #5)
//!   - `never_retransmitted_dsack_disables_undo` (Round-8 P2 #6)
//!   - `cubic_post_undo_matches_lowered_mss_scale` (Round-8 P2 #7 & Round-9 #22)
//!   - `reno_post_undo_matches_lowered_mss_scale` (Round-9 P2 #12)
//!   - `recovery_liveness_after_undo`
//!   - `pre_fr_snapshot_preserved_on_rto_escalation`
//!   - `zero_slack_retrans_and_window_conservation`
//! - **L4 Model #5 (`RealAckNomemReservationBfsModel` / `stateright_model5_ack_nomem_reservation_bfs`)**:
//!   Exhaustive Replay-BFS driving real production `ntcp::Endpoint` + `Connection` instances
//!   across `max_buffer_bytes`/`set_embedding_charge` global pressure, per-socket
//!   `set_receive_buffer` resize, partial/full `read`, and reserved output
//!   (`poll_reserved_transmit_for` / `reject_unsubmitted` / `discard_unsubmitted` including
//!   fresh-data+ACK synthetic discard / `accept_transmit` recommit).
//! - **L4 Models #2b / A / B / C1 / C2 (`RealPrrBfsModel`, `RealFinRtoBfsModel`,
//!   `RealPrrProgressBfsModel`, `RealGroPressureBfsModel`,
//!   `RealAckSackDebtAndMtuShrinkBfsModel`, `RealPmtuRingRepollBfsModel`)**:
//!   Exhaustive Replay-BFS driving real production `Endpoint` / `Connection` pairs.
//! - **Differential & invariant tests (`gro_differential_*`, `ptb_reservation_pmtu_invariants`,
//!   `stateright_real_conn_recovery_matrix_explorer`,
//!   `stateright_real_conn_mss_decrease_undo_consistency`)**: Real-`Endpoint` / `Connection`
//!   differential equivalence and randomized matrix tests.

extern crate std;
use std::{
    eprintln, format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use crate::connection::stateright_recovery_support::{
    GroDiffHarness, GroDiffSnapshot, GroEndpointDiffHarness, PtbReservationOracle,
    RealAckNomemEndpointHarness, RealAckNomemObs, RealAckOutcome, RealRecoveryConnHarness,
    RealRecoveryConnObs, encode_segment_with_options,
};
use crate::wire::{self, FIN, SYN};
use crate::{
    CongestionAlgorithm, ConnectionConfig, ConnectionId, DropReason, Endpoint, EndpointConfig,
    EndpointError, Error, FreshPoll, InitialWindow, IpMetadata, PmtudConfig, RecoveryAlgorithm,
    ScopedTuple, State, TransportInfo, Tuple,
};
use stateright::{Checker, Model, Property};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const MSS: u32 = 1000;
const HALF_MSS: u32 = 500;
const MAX_WINDOW: u32 = 0x7fff_ffff;

// =============================================================================
// L4 Model #2: Formal stateright Replay-BFS on REAL `Connection` Recovery /
//              D-SACK Undo / F-RTO / TLP / Persist / MSS Shrink
// =============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum ModelScenario {
    /// 4-segment core window [0, 4000) on real Reno+SACK `Connection` (`rack=false, tlp=false`):
    /// exhaustive interleaving of FastRetx, FR->RTO escalation (both FR and RTO commits),
    /// ZeroWindow + PersistRetx, consecutive RTOs, double-retransmit D-SACK (Rule A.3),
    /// and multi-segment mixed SpanningDsack (Rule A.4 + A.3).
    CoreWindow4,
    /// 3-segment RACK-TLP window [0, 3000) on real Reno+SACK+RACK+TLP `Connection`:
    /// real PTO timeout -> TLP tail retransmit -> pre-RTO already-D-SACKed TLP + RTO +
    /// delayed plain ACK, plus TLP + RTO double-retransmit Rule A.3 check.
    CoreWindow4Tlp,
    /// 6-segment SACK + F-RTO window [0, 6000) + 2 Step-2 probes [6000, 8000) on real
    /// `Connection`: proves F-RTO Step 3b undo immediately enters SACK recovery for known
    /// lost hole [2000, 3000) AND consecutive RTO during active F-RTO Step 2 cannot have
    /// its pending head repair cancelled by 1st RTO's delayed D-SACK (Round-8 P1 #5).
    FrtoSack6,
    /// Real CUBIC `Connection` genuinely in CA (via real wire ECE ACK + advancing ACK)
    /// with 4 segments [0, 4000): exercises real `lower_mss(500)` before/during recovery
    /// & before F-RTO/D-SACK undo, proving post-undo `cwnd`, `ssthresh`, CUBIC `W_max`,
    /// and CA `W_est` growth match the live `Connection::lower_mss(500)` reference
    /// (Round-8 P2 #7 & Round-9 #22).
    CubicMssUndo,
    /// Real Reno `Connection` genuinely in CA with finite `ssthresh = 5000` (via real prior
    /// loss recovery on 10 segments) and 4 segments [0, 4000) (`flight = 4000 < ssthresh`):
    /// exercises real `lower_mss(500)` before/during recovery & before F-RTO/D-SACK undo,
    /// proving post-undo `ssthresh` matches the live Reno `Connection::lower_mss(500)`
    /// policy (Round-9 P2 #12).
    RenoMssUndo,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum LastUndoEvent {
    None,
    DsackUndo {
        from_rto: bool,
        had_rto_episode_retrans: bool,
        rto_head_explained: bool,
        current_rto_head_committed: bool,
        current_rto_head_explained_in_episode: bool,
        max_retrans_in_window: u8,
        restored_ssthresh: u32,
        restored_cwnd: u32,
        restored_cubic_w_max: Option<u32>,
        escalated_from_fr: bool,
    },
    FrtoUndo {
        restored_ssthresh: u32,
        restored_cwnd: u32,
        restored_cubic_w_max: Option<u32>,
    },
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum RecoveryAction {
    SendOrig,
    TlpRetx,
    PersistRetx,
    FastRetxEnter,
    FastRetxCommit,
    RtoExpire,
    RtoCommit,
    LowerMss,
    Ack {
        new_una_seg: u8,
        sack_mask: u8,
    },
    Dsack {
        seg: u8,
        new_una_seg: u8,
    },
    SpanningDsack {
        start_seg: u8,
        end_seg: u8,
    },
    DupDsack(u8),
    ZeroWindow(bool),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
struct RealRecoveryOracleObs {
    orig_dropped_mask: u8,
    dsack_delivered_mask: u8,
    current_rto_dsack_mask: u8,
    current_rto_head_committed: bool,
    rto_count: u8,
    saw_never_retransmitted_dsack: bool,
    saw_mixed_spanning_dsack_disabled: bool,
    orig_pre_rec_ssthresh: Option<u32>,
    orig_pre_rec_cwnd: Option<u32>,
    orig_pre_rec_ca: Option<bool>,
    ref_live_lower_ssthresh: Option<u32>,
    ref_live_lower_pipe_prev: Option<u32>,
    ref_cubic_w_max: Option<u32>,
    ref_cubic_prior_cwnd: Option<u32>,
    mss_lowered: bool,
    saw_lower_mss_cubic_undo: bool,
    saw_lower_mss_reno_undo: bool,
    escalated_from_fr: bool,
    fr_retrans_committed: bool,
    rto_retrans_committed: bool,
    saw_pre_rto_dsacked_tlp_delayed_ack: bool,
    saw_double_retrans_dsack: bool,
    saw_frto_undo_immediate_sack_recovery: bool,
    saw_fr_rto_escalation_undo: bool,
    saw_consecutive_rto_during_frto_safe: bool,
    saw_persist_double_retx: bool,
    rto_head_seg: Option<u8>,
    zero_window: bool,
    steps: u8,
    last_event: LastUndoEvent,
    ca_ack_probe_after_undo: Option<u32>,
    conservation_ok: bool,
    /// Exact per-segment max retransmit count for segs 0..8 derived from real wire retransmits.
    seg_retrans_counts: [u8; 8],
}

#[derive(Clone, Debug)]
struct RealRecoveryBfsState {
    scenario: ModelScenario,
    actions: Vec<RecoveryAction>,
    conn_obs: RealRecoveryConnObs,
    oracle: RealRecoveryOracleObs,
}

impl PartialEq for RealRecoveryBfsState {
    fn eq(&self, other: &Self) -> bool {
        self.scenario == other.scenario
            && self.conn_obs == other.conn_obs
            && self.oracle == other.oracle
    }
}

impl Eq for RealRecoveryBfsState {}

impl std::hash::Hash for RealRecoveryBfsState {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.scenario.hash(state);
        self.conn_obs.hash(state);
        self.oracle.hash(state);
    }
}

struct RealRecoveryUndoFrtoBfsModel;

impl RealRecoveryUndoFrtoBfsModel {
    fn max_steps(s: ModelScenario) -> u8 {
        match s {
            ModelScenario::CoreWindow4 => 6,
            ModelScenario::CoreWindow4Tlp => 5,
            ModelScenario::FrtoSack6 => 6,
            ModelScenario::CubicMssUndo => 6,
            ModelScenario::RenoMssUndo => 6,
        }
    }

    fn seg_can_dsack(state: &RealRecoveryBfsState, seg: u8) -> bool {
        let sent_segs = (state.conn_obs.snd_nxt_off / MSS) as u8;
        if seg >= sent_segs || seg >= 8 {
            return false;
        }
        let orig_arrived = (state.oracle.orig_dropped_mask & (1u8 << seg)) == 0;
        let retx = state.oracle.seg_retrans_counts[seg as usize];
        (orig_arrived && retx >= 1) || retx >= 2
    }

    fn build_harness(scenario: ModelScenario) -> (RealRecoveryConnHarness, RealRecoveryOracleObs) {
        let mut oracle = RealRecoveryOracleObs {
            orig_dropped_mask: 0,
            dsack_delivered_mask: 0,
            current_rto_dsack_mask: 0,
            current_rto_head_committed: false,
            rto_count: 0,
            saw_never_retransmitted_dsack: false,
            saw_mixed_spanning_dsack_disabled: false,
            orig_pre_rec_ssthresh: None,
            orig_pre_rec_cwnd: None,
            orig_pre_rec_ca: None,
            ref_live_lower_ssthresh: None,
            ref_live_lower_pipe_prev: None,
            ref_cubic_w_max: None,
            ref_cubic_prior_cwnd: None,
            mss_lowered: false,
            saw_lower_mss_cubic_undo: false,
            saw_lower_mss_reno_undo: false,
            escalated_from_fr: false,
            fr_retrans_committed: false,
            rto_retrans_committed: false,
            saw_pre_rto_dsacked_tlp_delayed_ack: false,
            saw_double_retrans_dsack: false,
            saw_frto_undo_immediate_sack_recovery: false,
            saw_fr_rto_escalation_undo: false,
            saw_consecutive_rto_during_frto_safe: false,
            saw_persist_double_retx: false,
            rto_head_seg: None,
            zero_window: false,
            steps: 0,
            last_event: LastUndoEvent::None,
            ca_ack_probe_after_undo: None,
            conservation_ok: true,
            seg_retrans_counts: [0; 8],
        };

        let h = match scenario {
            ModelScenario::CoreWindow4 => {
                let mut h =
                    RealRecoveryConnHarness::new(CongestionAlgorithm::Reno, false, false, false, false);
                for _ in 0..5 {
                    let sent = h.send_orig_seg();
                    debug_assert!(sent.is_some());
                }
                h
            }
            ModelScenario::CoreWindow4Tlp => {
                let mut h =
                    RealRecoveryConnHarness::new(CongestionAlgorithm::Reno, false, true, true, false);
                for _ in 0..3 {
                    let sent = h.send_orig_seg();
                    debug_assert!(sent.is_some());
                }
                h
            }
            ModelScenario::FrtoSack6 => {
                let mut h =
                    RealRecoveryConnHarness::new(CongestionAlgorithm::Reno, true, false, false, false);
                for _ in 0..6 {
                    let sent = h.send_orig_seg();
                    debug_assert!(sent.is_some());
                }
                oracle.orig_dropped_mask = 1u8 << 2; // seg 2 [2000, 3000) lost
                h
            }
            ModelScenario::CubicMssUndo => {
                let mut live_lowered = RealRecoveryConnHarness::new_cubic_ca();
                live_lowered.lower_mss(HALF_MSS as u16);
                let ref_snap = live_lowered.snapshot();
                oracle.ref_live_lower_ssthresh = Some(ref_snap.ssthresh);
                oracle.ref_cubic_w_max = ref_snap.cubic_w_max;
                oracle.ref_cubic_prior_cwnd = Some(ref_snap.cwnd);
                RealRecoveryConnHarness::new_cubic_ca()
            }
            ModelScenario::RenoMssUndo => {
                let mut live_lowered = RealRecoveryConnHarness::new_reno_ca();
                live_lowered.lower_mss(HALF_MSS as u16);
                let ref_snap = live_lowered.snapshot();
                oracle.ref_live_lower_ssthresh = Some(ref_snap.ssthresh);
                oracle.ref_cubic_prior_cwnd = Some(ref_snap.cwnd);
                RealRecoveryConnHarness::new_reno_ca()
            }
        };
        (h, oracle)
    }

    fn refresh_seg_counts(h: &RealRecoveryConnHarness, oracle: &mut RealRecoveryOracleObs) {
        for seg in 0..8u8 {
            let s = u32::from(seg) * MSS;
            oracle.seg_retrans_counts[seg as usize] = h.max_retrans_in_range(s, s + MSS).min(3);
        }
    }

    fn record_undo_outcome(
        scenario: ModelScenario,
        h: &RealRecoveryConnHarness,
        oracle: &mut RealRecoveryOracleObs,
        out: RealAckOutcome,
        pre_undo_from_rto: bool,
        pre_had_rto_ep: bool,
        pre_rto_head: Option<u8>,
        pre_undo_span: Option<(u32, u32)>,
    ) {
        let post = h.snapshot();
        match out {
            RealAckOutcome::None => {}
            RealAckOutcome::FrtoUndo => {
                let restored_ssthresh = post.ssthresh;
                let restored_cwnd = post.cwnd;
                let restored_cubic_w_max = post.cubic_w_max;
                if post.scoreboard_is_lost_at_una && post.sack_recovery.is_some() {
                    oracle.saw_frto_undo_immediate_sack_recovery = true;
                }
                if scenario == ModelScenario::CubicMssUndo && oracle.mss_lowered {
                    oracle.saw_lower_mss_cubic_undo = true;
                    oracle.ca_ack_probe_after_undo = Some(h.ca_ack_probe_cwnd());
                }
                if scenario == ModelScenario::RenoMssUndo && oracle.mss_lowered {
                    oracle.saw_lower_mss_reno_undo = true;
                }
                oracle.last_event = LastUndoEvent::FrtoUndo {
                    restored_ssthresh,
                    restored_cwnd,
                    restored_cubic_w_max,
                };
                oracle.escalated_from_fr = false;
                oracle.fr_retrans_committed = false;
                oracle.rto_retrans_committed = false;
                oracle.rto_head_seg = None;
                oracle.current_rto_head_committed = false;
                oracle.current_rto_dsack_mask = 0;
                if post.undo_is_active_fr
                    && let Some((ss, cw, ca)) = post.undo_eligible_snapshot
                {
                    oracle.orig_pre_rec_ssthresh = Some(ss);
                    oracle.orig_pre_rec_cwnd = Some(cw);
                    oracle.orig_pre_rec_ca = Some(ca);
                } else {
                    oracle.orig_pre_rec_ssthresh = None;
                    oracle.orig_pre_rec_cwnd = None;
                    oracle.orig_pre_rec_ca = None;
                }
            }
            RealAckOutcome::DsackUndo => {
                let max_retrans = pre_undo_span
                    .map_or(0, |(start, expire)| h.max_retrans_in_range(start, expire));
                let rto_head_explained = pre_rto_head.is_none_or(|head| {
                    (oracle.dsack_delivered_mask & (1u8 << head)) != 0
                        || post.snd_una_off >= u32::from(head + 1) * MSS
                });
                let current_rto_head_explained_in_episode = pre_rto_head.is_none_or(|head| {
                    (oracle.current_rto_dsack_mask & (1u8 << head)) != 0
                        || post.snd_una_off >= u32::from(head + 1) * MSS
                });
                let restored_ssthresh = post.ssthresh;
                let restored_cwnd = post.cwnd;
                let restored_cubic_w_max = post.cubic_w_max;
                let was_escalated = oracle.escalated_from_fr;
                if was_escalated
                    && oracle.fr_retrans_committed
                    && oracle.rto_retrans_committed
                    && oracle
                        .orig_pre_rec_ssthresh
                        .is_some_and(|orig| restored_ssthresh >= orig && orig == MAX_WINDOW)
                {
                    oracle.saw_fr_rto_escalation_undo = true;
                }
                if scenario == ModelScenario::CubicMssUndo && oracle.mss_lowered {
                    oracle.saw_lower_mss_cubic_undo = true;
                    oracle.ca_ack_probe_after_undo = Some(h.ca_ack_probe_cwnd());
                }
                if scenario == ModelScenario::RenoMssUndo && oracle.mss_lowered {
                    oracle.saw_lower_mss_reno_undo = true;
                }
                oracle.last_event = LastUndoEvent::DsackUndo {
                    from_rto: pre_undo_from_rto,
                    had_rto_episode_retrans: pre_had_rto_ep,
                    rto_head_explained,
                    current_rto_head_committed: oracle.current_rto_head_committed,
                    current_rto_head_explained_in_episode,
                    max_retrans_in_window: max_retrans,
                    restored_ssthresh,
                    restored_cwnd,
                    restored_cubic_w_max,
                    escalated_from_fr: was_escalated,
                };
                oracle.escalated_from_fr = false;
                oracle.fr_retrans_committed = false;
                oracle.rto_retrans_committed = false;
                oracle.rto_head_seg = None;
                oracle.current_rto_head_committed = false;
                oracle.current_rto_dsack_mask = 0;
                if post.undo_is_active_fr
                    && let Some((ss, cw, ca)) = post.undo_eligible_snapshot
                {
                    oracle.orig_pre_rec_ssthresh = Some(ss);
                    oracle.orig_pre_rec_cwnd = Some(cw);
                    oracle.orig_pre_rec_ca = Some(ca);
                } else {
                    oracle.orig_pre_rec_ssthresh = None;
                    oracle.orig_pre_rec_cwnd = None;
                    oracle.orig_pre_rec_ca = None;
                }
            }
        }
    }

    fn replay(scenario: ModelScenario, actions: &[RecoveryAction]) -> RealRecoveryBfsState {
        let (mut h, mut oracle) = Self::build_harness(scenario);
        for &action in actions {
            oracle.steps += 1;
            oracle.last_event = LastUndoEvent::None;
            oracle.ca_ack_probe_after_undo = None;
            let pre = h.snapshot();
            match action {
                RecoveryAction::SendOrig => {
                    let _ = h.send_orig_seg();
                }
                RecoveryAction::TlpRetx => {
                    let _ = h.trigger_tlp();
                }
                RecoveryAction::PersistRetx => {
                    let _ = h.trigger_persist_probe();
                    let head_seg = (pre.snd_una_off / MSS) as u8;
                    if (head_seg as usize) < 8
                        && h.max_retrans_in_range(
                            u32::from(head_seg) * MSS,
                            u32::from(head_seg + 1) * MSS,
                        ) >= 2
                    {
                        oracle.saw_persist_double_retx = true;
                    }
                }
                RecoveryAction::FastRetxEnter => {
                    oracle.orig_pre_rec_ssthresh = Some(pre.ssthresh);
                    oracle.orig_pre_rec_cwnd = Some(pre.cwnd);
                    oracle.orig_pre_rec_ca = Some(pre.in_ca);
                    if matches!(
                        scenario,
                        ModelScenario::CubicMssUndo | ModelScenario::RenoMssUndo
                    ) {
                        let flight = pre.snd_nxt_off.saturating_sub(pre.snd_una_off);
                        let cur_mss = pre.mss;
                        let scaled_flight = if cur_mss > HALF_MSS {
                            (u64::from(flight) * u64::from(HALF_MSS) / u64::from(cur_mss)) as u32
                        } else {
                            flight
                        };
                        let ref_ss = oracle.ref_live_lower_ssthresh.unwrap_or(pre.ssthresh);
                        oracle.ref_live_lower_pipe_prev =
                            Some(scaled_flight.max(ref_ss).max(2 * HALF_MSS));
                    }
                    oracle.escalated_from_fr = false;
                    oracle.fr_retrans_committed = false;
                    oracle.rto_retrans_committed = false;
                    // Feed real RFC 6675 SACK ACK covering 3 segments above snd_una -> enters
                    // real SACK fast recovery on the real Connection! In CoreWindow4 (5 segs),
                    // leave seg 1 unsacked (`[2000, 5000)`) so partial ACK advancing una 0->1
                    // stays in active FR and can escalate cleanly to RTO at seg 1.
                    let sack_start = if scenario == ModelScenario::CoreWindow4
                        && pre.snd_nxt_off >= pre.snd_una_off + 5 * MSS
                    {
                        pre.snd_una_off + 2 * MSS
                    } else {
                        pre.snd_una_off + MSS
                    };
                    let sack_end = pre.snd_nxt_off;
                    if sack_end > sack_start {
                        let _ = h.feed_ack_wire(pre.snd_una_off, 65535, &[(sack_start, sack_end)]);
                    }
                }
                RecoveryAction::FastRetxCommit => {
                    if h.commit_retrans_wire().is_some() {
                        oracle.fr_retrans_committed = true;
                    }
                }
                RecoveryAction::RtoExpire => {
                    if pre.undo_is_active_fr {
                        oracle.escalated_from_fr = true;
                    } else if !pre.undo_from_rto {
                        oracle.escalated_from_fr = false;
                        oracle.fr_retrans_committed = false;
                        oracle.rto_retrans_committed = false;
                        oracle.orig_pre_rec_ssthresh = Some(pre.ssthresh);
                        oracle.orig_pre_rec_cwnd = Some(pre.cwnd);
                        oracle.orig_pre_rec_ca = Some(pre.in_ca);
                        if matches!(
                            scenario,
                            ModelScenario::CubicMssUndo | ModelScenario::RenoMssUndo
                        ) {
                            let flight = pre.snd_nxt_off.saturating_sub(pre.snd_una_off);
                            let cur_mss = pre.mss;
                            let scaled_flight = if cur_mss > HALF_MSS {
                                (u64::from(flight) * u64::from(HALF_MSS) / u64::from(cur_mss))
                                    as u32
                            } else {
                                flight
                            };
                            let ref_ss = oracle.ref_live_lower_ssthresh.unwrap_or(pre.ssthresh);
                            oracle.ref_live_lower_pipe_prev =
                                Some(scaled_flight.max(ref_ss).max(2 * HALF_MSS));
                        }
                    }
                    let head_seg = (pre.snd_una_off / MSS) as u8;
                    oracle.rto_head_seg = Some(head_seg);
                    oracle.current_rto_head_committed = false;
                    oracle.current_rto_dsack_mask = 0;
                    oracle.rto_count = oracle.rto_count.saturating_add(1);
                    let _ = h.trigger_rto_expire();
                }
                RecoveryAction::RtoCommit => {
                    if h.commit_retrans_wire().is_some() {
                        oracle.current_rto_head_committed = true;
                        oracle.rto_retrans_committed = true;
                        let head_seg = (pre.snd_una_off / MSS) as u8;
                        if (head_seg as usize) < 8
                            && oracle.seg_retrans_counts[head_seg as usize] >= 1
                            && h.max_retrans_in_range(
                                u32::from(head_seg) * MSS,
                                u32::from(head_seg + 1) * MSS,
                            ) >= 2
                        {
                            // Persist + RTO or RTO + RTO double retransmit observed!
                            if oracle.zero_window
                                || actions
                                    .iter()
                                    .any(|a| matches!(a, RecoveryAction::PersistRetx))
                            {
                                oracle.saw_persist_double_retx = true;
                            }
                        }
                    }
                }
                RecoveryAction::LowerMss => {
                    let old_mss = pre.mss;
                    h.lower_mss(HALF_MSS as u16);
                    oracle.mss_lowered = true;
                    let scale = |v: u32| {
                        (u64::from(v) * u64::from(HALF_MSS) / u64::from(old_mss)) as u32
                    };
                    if let Some(ss) = oracle.orig_pre_rec_ssthresh
                        && ss != MAX_WINDOW
                    {
                        oracle.orig_pre_rec_ssthresh = Some(scale(ss).max(2 * HALF_MSS));
                    }
                    if let Some(cw) = oracle.orig_pre_rec_cwnd {
                        oracle.orig_pre_rec_cwnd = Some(scale(cw).max(HALF_MSS));
                    }
                }
                RecoveryAction::Ack {
                    new_una_seg,
                    sack_mask,
                } => {
                    let pre_rto_dsacked_tlp_pending_rto = pre.undo_from_rto
                        && !pre.undo_has_episode_retrans
                        && pre.retx_pending
                        && u32::from(new_una_seg) * MSS == pre.snd_una_off
                        && pre.undo_all_ranges_dsacked;
                    // For real F-RTO Step 1 -> Step 2, ensure unsent data is queued in the
                    // real Connection's send buffer (RFC 5682 §2.1/§3.1 Step 2 precondition).
                    if pre.frto_code == 2
                        && matches!(
                            scenario,
                            ModelScenario::FrtoSack6
                                | ModelScenario::CubicMssUndo
                                | ModelScenario::RenoMssUndo
                        )
                        && pre.snd_nxt_off < 8 * MSS
                    {
                        h.ensure_unsent_bytes(2 * pre.mss as usize);
                    }
                    let out = h.feed_ack_with_mask_and_dsack(
                        u32::from(new_una_seg) * MSS,
                        65535,
                        sack_mask,
                        None,
                    );
                    if pre_rto_dsacked_tlp_pending_rto && out == RealAckOutcome::None {
                        oracle.saw_pre_rto_dsacked_tlp_delayed_ack = true;
                    }
                    let pre_rto_head = oracle.rto_head_seg;
                    Self::record_undo_outcome(
                        scenario,
                        &h,
                        &mut oracle,
                        out,
                        pre.undo_from_rto,
                        pre.undo_has_episode_retrans,
                        pre_rto_head,
                        pre.undo_window,
                    );
                }
                RecoveryAction::Dsack { seg, new_una_seg } => {
                    let pre_uncommitted_rto2 = scenario == ModelScenario::FrtoSack6
                        && oracle.rto_count >= 2
                        && !oracle.current_rto_head_committed
                        && pre.retx_pending
                        && seg == 0;
                    // Use the actual committed wire retransmit span overlapping `seg`
                    // (handles 500B post-LowerMss retransmits accurately, just like a real peer).
                    let dsack_span = h
                        .latest_retrans_covering(seg)
                        .unwrap_or((u32::from(seg) * MSS, u32::from(seg + 1) * MSS));
                    if h.max_retrans_in_range(dsack_span.0, dsack_span.1) >= 2 {
                        oracle.saw_double_retrans_dsack = true;
                    }
                    oracle.dsack_delivered_mask |= 1u8 << seg;
                    if oracle.rto_head_seg.is_some() {
                        oracle.current_rto_dsack_mask |= 1u8 << seg;
                    }
                    let out = h.feed_ack_with_mask_and_dsack(
                        u32::from(new_una_seg) * MSS,
                        65535,
                        0,
                        Some(dsack_span),
                    );
                    let post = h.snapshot();
                    if pre_uncommitted_rto2
                        && out == RealAckOutcome::None
                        && post.retx_pending
                    {
                        oracle.saw_consecutive_rto_during_frto_safe = true;
                    }
                    let pre_rto_head = oracle.rto_head_seg;
                    Self::record_undo_outcome(
                        scenario,
                        &h,
                        &mut oracle,
                        out,
                        pre.undo_from_rto,
                        pre.undo_has_episode_retrans,
                        pre_rto_head,
                        pre.undo_window,
                    );
                }
                RecoveryAction::SpanningDsack { start_seg, end_seg } => {
                    let d_left = u32::from(start_seg) * MSS;
                    let d_right = u32::from(end_seg) * MSS;
                    let has_never = h.has_never_retransmitted_in_range(d_left, d_right);
                    let has_multi = h.max_retrans_in_range(d_left, d_right) >= 2;
                    if has_never {
                        oracle.saw_never_retransmitted_dsack = true;
                    }
                    let out = h.feed_ack_with_mask_and_dsack(
                        d_right.max(pre.snd_una_off),
                        65535,
                        0,
                        Some((d_left, d_right)),
                    );
                    let post = h.snapshot();
                    if has_never && has_multi && post.dsack_undo_disabled {
                        oracle.saw_mixed_spanning_dsack_disabled = true;
                    }
                    let pre_rto_head = oracle.rto_head_seg;
                    Self::record_undo_outcome(
                        scenario,
                        &h,
                        &mut oracle,
                        out,
                        pre.undo_from_rto,
                        pre.undo_has_episode_retrans,
                        pre_rto_head,
                        pre.undo_window,
                    );
                }
                RecoveryAction::DupDsack(seg) => {
                    let dsack_span = h
                        .latest_retrans_covering(seg)
                        .unwrap_or((u32::from(seg) * MSS, u32::from(seg + 1) * MSS));
                    if oracle.rto_head_seg.is_some() {
                        oracle.current_rto_dsack_mask |= 1u8 << seg;
                    }
                    let out = h.feed_ack_with_mask_and_dsack(
                        pre.snd_una_off,
                        65535,
                        0,
                        Some(dsack_span),
                    );
                    let pre_rto_head = oracle.rto_head_seg;
                    Self::record_undo_outcome(
                        scenario,
                        &h,
                        &mut oracle,
                        out,
                        pre.undo_from_rto,
                        pre.undo_has_episode_retrans,
                        pre_rto_head,
                        pre.undo_window,
                    );
                }
                RecoveryAction::ZeroWindow(zw) => {
                    oracle.zero_window = zw;
                    let win = if zw { 0 } else { 65535 };
                    let _ = h.feed_ack_wire(pre.snd_una_off, win, &[]);
                }
            }
            let post = h.snapshot();
            // Zero-slack monotonicity, window bounds, and loss-timer liveness check.
            let flight = post.snd_nxt_off.saturating_sub(post.snd_una_off);
            let step_ok = post.snd_una_off >= pre.snd_una_off
                && post.snd_nxt_off >= post.snd_una_off
                && post.cwnd >= post.mss
                && (post.ssthresh == MAX_WINDOW || post.ssthresh >= 2 * post.mss)
                && (flight == 0 || post.retx_pending || post.has_any_loss_timer);
            oracle.conservation_ok &= step_ok;
            Self::refresh_seg_counts(&h, &mut oracle);
        }
        let conn_obs = h.snapshot();
        RealRecoveryBfsState {
            scenario,
            actions: actions.to_vec(),
            conn_obs,
            oracle,
        }
    }
}

impl Model for RealRecoveryUndoFrtoBfsModel {
    type State = RealRecoveryBfsState;
    type Action = RecoveryAction;

    fn init_states(&self) -> Vec<Self::State> {
        vec![
            Self::replay(ModelScenario::CoreWindow4, &[]),
            Self::replay(ModelScenario::CoreWindow4Tlp, &[]),
            Self::replay(ModelScenario::FrtoSack6, &[]),
            Self::replay(ModelScenario::CubicMssUndo, &[]),
            Self::replay(ModelScenario::RenoMssUndo, &[]),
        ]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        if state.oracle.steps >= Self::max_steps(state.scenario) {
            return;
        }
        let c = &state.conn_obs;
        let o = &state.oracle;
        let una_seg = (c.snd_una_off / MSS) as u8;
        let nxt_seg = (c.snd_nxt_off / MSS) as u8;

        match state.scenario {
            ModelScenario::CoreWindow4 => {
                // 1. ZeroWindow + PersistRetx
                if !o.zero_window
                    && nxt_seg > una_seg
                    && !c.in_recovery
                    && c.sack_post_rto.is_none()
                    && o.seg_retrans_counts[una_seg as usize] == 0
                {
                    actions.push(RecoveryAction::ZeroWindow(true));
                }
                if o.zero_window {
                    if (c.has_persist_deadline || c.has_rto_deadline)
                        && o.seg_retrans_counts[una_seg as usize] < 2
                    {
                        actions.push(RecoveryAction::PersistRetx);
                    }
                    if o.seg_retrans_counts[una_seg as usize] >= 1 {
                        actions.push(RecoveryAction::ZeroWindow(false));
                    }
                    return;
                }
                // 2. FastRetxEnter + FastRetxCommit (requires >= 3 segments above snd_una)
                if nxt_seg >= una_seg + 4
                    && c.sack_recovery.is_none()
                    && c.sack_guard.is_none()
                    && c.sack_post_rto.is_none()
                    && o.rto_count == 0
                {
                    actions.push(RecoveryAction::FastRetxEnter);
                }
                if c.sack_recovery.is_some()
                    && (c.sack_recovery_entry_pending || c.retx_pending)
                    && o.seg_retrans_counts[una_seg as usize] < 2
                {
                    actions.push(RecoveryAction::FastRetxCommit);
                }
                // 3. RtoExpire + RtoCommit (allows consecutive RTOs up to 2)
                if nxt_seg > una_seg && o.rto_count < 2 && c.has_rto_deadline && !c.retx_pending {
                    actions.push(RecoveryAction::RtoExpire);
                }
                if c.sack_post_rto.is_some()
                    && c.retx_pending
                    && nxt_seg > una_seg
                    && o.seg_retrans_counts[una_seg as usize] < 2
                {
                    actions.push(RecoveryAction::RtoCommit);
                }
                // 4. Ack (plain delayed ACK during RTO or advancing ACK)
                if nxt_seg > una_seg && c.sack_post_rto.is_some() && !c.retx_pending {
                    actions.push(RecoveryAction::Ack {
                        new_una_seg: una_seg,
                        sack_mask: 0,
                    });
                }
                // 5. Dsack, DupDsack, and multi-segment mixed SpanningDsack (Round-8 P2 #6!)
                for seg in 0..nxt_seg {
                    if Self::seg_can_dsack(state, seg) {
                        let already = (o.dsack_delivered_mask & (1u8 << seg)) != 0;
                        if !already {
                            actions.push(RecoveryAction::Dsack {
                                seg,
                                new_una_seg: una_seg,
                            });
                            if una_seg + 1 < nxt_seg
                                && seg == una_seg
                                && (c.sacked_mask & (1u8 << (una_seg + 1))) == 0
                            {
                                actions.push(RecoveryAction::Dsack {
                                    seg,
                                    new_una_seg: una_seg + 1,
                                });
                            }
                            if nxt_seg > una_seg {
                                actions.push(RecoveryAction::Dsack {
                                    seg,
                                    new_una_seg: nxt_seg,
                                });
                            }
                        } else if seg == una_seg {
                            actions.push(RecoveryAction::DupDsack(seg));
                        }
                    }
                    if seg + 1 < nxt_seg && !c.dsack_undo_disabled {
                        let c0 = o.seg_retrans_counts[seg as usize];
                        let c1 = o.seg_retrans_counts[(seg + 1) as usize];
                        if (c0 >= 2 && c1 == 0) || (c0 == 0 && c1 >= 2) {
                            actions.push(RecoveryAction::SpanningDsack {
                                start_seg: seg,
                                end_seg: seg + 2,
                            });
                        }
                    }
                }
            }
            ModelScenario::CoreWindow4Tlp => {
                // Focused exhaustive exploration of real RACK-TLP PTO retransmit + D-SACK + RTO!
                if c.has_tlp_deadline && !c.in_recovery && c.sack_post_rto.is_none() {
                    actions.push(RecoveryAction::TlpRetx);
                }
                if nxt_seg > una_seg && o.rto_count < 2 && c.has_rto_deadline && !c.retx_pending {
                    actions.push(RecoveryAction::RtoExpire);
                }
                if c.sack_post_rto.is_some()
                    && c.retx_pending
                    && nxt_seg > una_seg
                    && o.seg_retrans_counts[una_seg as usize] < 2
                {
                    actions.push(RecoveryAction::RtoCommit);
                }
                if c.sack_post_rto.is_some() {
                    actions.push(RecoveryAction::Ack {
                        new_una_seg: una_seg,
                        sack_mask: 0,
                    });
                }
                for seg in 0..nxt_seg {
                    if Self::seg_can_dsack(state, seg)
                        && (o.dsack_delivered_mask & (1u8 << seg)) == 0
                    {
                        actions.push(RecoveryAction::Dsack {
                            seg,
                            new_una_seg: una_seg,
                        });
                        if nxt_seg > una_seg {
                            actions.push(RecoveryAction::Dsack {
                                seg,
                                new_una_seg: nxt_seg,
                            });
                        }
                    }
                }
            }
            ModelScenario::FrtoSack6 => {
                // Exhaustive F-RTO + SACK + consecutive RTO while F-RTO active (Round-8 P1 #5)!
                if c.sack_post_rto.is_none()
                    && !c.in_recovery
                    && una_seg == 0
                    && c.frto_undos == 0
                {
                    actions.push(RecoveryAction::RtoExpire);
                }
                if o.rto_count > 0
                    && o.rto_count < 2
                    && c.frto_code > 0
                    && una_seg < nxt_seg
                    && c.has_rto_deadline
                {
                    actions.push(RecoveryAction::RtoExpire);
                }
                if c.sack_post_rto.is_some() && c.retx_pending && una_seg < nxt_seg {
                    actions.push(RecoveryAction::RtoCommit);
                }
                if c.frto_step2_remaining > 0 {
                    actions.push(RecoveryAction::SendOrig);
                }
                // 1st ACK: ACK 1000 with SACK [3000, 6000) (bits 3, 4, 5)
                if c.sack_post_rto.is_some() && !c.retx_pending && una_seg == 0 {
                    actions.push(RecoveryAction::Ack {
                        new_una_seg: 1,
                        sack_mask: 0b0011_1000,
                    });
                    if c.sacked_mask == 0 {
                        actions.push(RecoveryAction::Ack {
                            new_una_seg: 0,
                            sack_mask: 0b0011_1000,
                        });
                    }
                }
                // 2nd ACK in F-RTO Step 2:
                if c.frto_code >= 3 && una_seg == 1 && c.frto_step2_remaining < 2 {
                    actions.push(RecoveryAction::Ack {
                        new_una_seg: 2,
                        sack_mask: 0b0011_1000,
                    });
                    actions.push(RecoveryAction::Ack {
                        new_una_seg: 2,
                        sack_mask: 0,
                    });
                    actions.push(RecoveryAction::Ack {
                        new_una_seg: 1,
                        sack_mask: 0b0111_1000,
                    });
                    if Self::seg_can_dsack(state, 0) {
                        actions.push(RecoveryAction::Dsack {
                            seg: 0,
                            new_una_seg: 2,
                        });
                    }
                }
                // Delayed D-SACK of 1st RTO head (seg 0) after 2nd consecutive RTO at una==1
                if o.rto_count >= 2 && una_seg == 1 && Self::seg_can_dsack(state, 0) {
                    actions.push(RecoveryAction::Dsack {
                        seg: 0,
                        new_una_seg: una_seg,
                    });
                }
                // D-SACK of 2nd RTO head (seg 1) after it commits
                if o.rto_count >= 2 && Self::seg_can_dsack(state, 1) {
                    actions.push(RecoveryAction::Dsack {
                        seg: 1,
                        new_una_seg: 2,
                    });
                }
                if c.sack_recovery.is_some()
                    && (c.sack_recovery_entry_pending || c.retx_pending)
                    && una_seg == 2
                {
                    actions.push(RecoveryAction::FastRetxCommit);
                }
            }
            ModelScenario::CubicMssUndo | ModelScenario::RenoMssUndo => {
                // Halve MSS (1000 -> 500) before recovery, during recovery, or right before undo!
                if !o.mss_lowered {
                    actions.push(RecoveryAction::LowerMss);
                }
                if !c.in_recovery && c.sack_post_rto.is_none() && una_seg < nxt_seg {
                    if nxt_seg >= una_seg + 4 {
                        actions.push(RecoveryAction::FastRetxEnter);
                    }
                    if o.rto_count == 0 && c.has_rto_deadline {
                        actions.push(RecoveryAction::RtoExpire);
                    }
                }
                if c.sack_recovery.is_some() && (c.sack_recovery_entry_pending || c.retx_pending) {
                    actions.push(RecoveryAction::FastRetxCommit);
                }
                if c.sack_post_rto.is_some() && c.retx_pending && una_seg < nxt_seg {
                    actions.push(RecoveryAction::RtoCommit);
                }
                if c.frto_step2_remaining > 0 && nxt_seg < 8 {
                    actions.push(RecoveryAction::SendOrig);
                }
                if c.frto_code >= 2 && !c.retx_pending && una_seg + 1 < nxt_seg {
                    actions.push(RecoveryAction::Ack {
                        new_una_seg: una_seg + 1,
                        sack_mask: 0,
                    });
                }
                if Self::seg_can_dsack(state, 0)
                    && (o.dsack_delivered_mask & 1) == 0
                    && !c.retx_pending
                    && !c.sack_recovery_entry_pending
                {
                    if 1 <= nxt_seg && (c.sacked_mask & (1u8 << 1)) == 0 {
                        actions.push(RecoveryAction::Dsack {
                            seg: 0,
                            new_una_seg: 1,
                        });
                    }
                    if nxt_seg > 1 {
                        actions.push(RecoveryAction::Dsack {
                            seg: 0,
                            new_una_seg: nxt_seg,
                        });
                    }
                }
            }
        }
    }

    fn next_state(&self, state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next_actions = state.actions.clone();
        next_actions.push(action);
        Some(Self::replay(state.scenario, &next_actions))
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("rfc3708_a3_soundness", |_, s: &RealRecoveryBfsState| {
                match s.oracle.last_event {
                    LastUndoEvent::DsackUndo {
                        max_retrans_in_window,
                        ..
                    } => max_retrans_in_window <= 1,
                    _ => true,
                }
            }),
            Property::always("rto_undo_explains_rto_head", |_, s: &RealRecoveryBfsState| {
                match s.oracle.last_event {
                    LastUndoEvent::DsackUndo {
                        from_rto: true,
                        had_rto_episode_retrans,
                        rto_head_explained,
                        ..
                    } => had_rto_episode_retrans && rto_head_explained,
                    _ => true,
                }
            }),
            // Round-8 P1 #5: D-SACK undo during an RTO episode MUST require that the CURRENT
            // RTO episode's head retransmit actually committed and was explained by a D-SACK
            // (or cumulative ACK past head) in the CURRENT RTO episode.
            Property::always(
                "current_rto_head_requires_current_episode_dsack",
                |_, s: &RealRecoveryBfsState| match s.oracle.last_event {
                    LastUndoEvent::DsackUndo {
                        from_rto: true,
                        current_rto_head_committed,
                        current_rto_head_explained_in_episode,
                        ..
                    } => current_rto_head_committed && current_rto_head_explained_in_episode,
                    _ => true,
                },
            ),
            // Round-8 P2 #6: RFC 3708 §3 Rule A.4 — ANY D-SACK covering never-retransmitted
            // bytes (even when combined with multi-retransmitted bytes in the same D-SACK
            // block!) MUST permanently disable D-SACK undo for the connection.
            Property::always(
                "never_retransmitted_dsack_disables_undo",
                |_, s: &RealRecoveryBfsState| {
                    !s.oracle.saw_never_retransmitted_dsack || s.conn_obs.dsack_undo_disabled
                },
            ),
            // Round-8 P2 #7 & Round-9 #22: CUBIC post-undo MUST match live `lower_mss` policy!
            Property::always(
                "cubic_post_undo_matches_lowered_mss_scale",
                |_, s: &RealRecoveryBfsState| {
                    if s.scenario != ModelScenario::CubicMssUndo || !s.oracle.mss_lowered {
                        return true;
                    }
                    match s.oracle.last_event {
                        LastUndoEvent::DsackUndo {
                            restored_ssthresh,
                            restored_cwnd,
                            restored_cubic_w_max,
                            ..
                        }
                        | LastUndoEvent::FrtoUndo {
                            restored_ssthresh,
                            restored_cwnd,
                            restored_cubic_w_max,
                        } => {
                            let live_ss = s.oracle.ref_live_lower_ssthresh.unwrap();
                            let expected_ss = s
                                .oracle
                                .ref_live_lower_pipe_prev
                                .unwrap_or(0)
                                .max(live_ss)
                                .max(2 * HALF_MSS);
                            let expected_prior_cwnd = s.oracle.ref_cubic_prior_cwnd.unwrap();
                            if restored_ssthresh != expected_ss {
                                return false;
                            }
                            if restored_cubic_w_max != s.oracle.ref_cubic_w_max {
                                return false;
                            }
                            if s.conn_obs.snd_nxt_off == s.conn_obs.snd_una_off
                                && restored_cwnd > expected_prior_cwnd.max(10 * HALF_MSS)
                            {
                                return false;
                            }
                            let probed = s.oracle.ca_ack_probe_after_undo.unwrap_or(restored_cwnd);
                            probed <= restored_cwnd.saturating_add(2 * HALF_MSS)
                        }
                        LastUndoEvent::None => true,
                    }
                },
            ),
            // Round-9 P2 #12: Reno post-undo MUST match live Reno `lower_mss` policy!
            Property::always(
                "reno_post_undo_matches_lowered_mss_scale",
                |_, s: &RealRecoveryBfsState| {
                    if s.scenario != ModelScenario::RenoMssUndo || !s.oracle.mss_lowered {
                        return true;
                    }
                    match s.oracle.last_event {
                        LastUndoEvent::DsackUndo {
                            restored_ssthresh, ..
                        }
                        | LastUndoEvent::FrtoUndo {
                            restored_ssthresh, ..
                        } => {
                            let live_ss = s.oracle.ref_live_lower_ssthresh.unwrap();
                            let expected_ss = s
                                .oracle
                                .ref_live_lower_pipe_prev
                                .unwrap_or(0)
                                .max(live_ss)
                                .max(2 * HALF_MSS);
                            restored_ssthresh == expected_ss
                        }
                        LastUndoEvent::None => true,
                    }
                },
            ),
            Property::always("recovery_liveness_after_undo", |_, s: &RealRecoveryBfsState| {
                match s.oracle.last_event {
                    LastUndoEvent::FrtoUndo { .. } | LastUndoEvent::DsackUndo { .. } => {
                        if s.conn_obs.scoreboard_is_lost_at_una {
                            s.conn_obs.sack_recovery.is_some()
                                && (s.conn_obs.sack_recovery_entry_pending || s.conn_obs.retx_pending)
                        } else {
                            true
                        }
                    }
                    LastUndoEvent::None => true,
                }
            }),
            Property::always(
                "pre_fr_snapshot_preserved_on_rto_escalation",
                |_, s: &RealRecoveryBfsState| {
                    if s.oracle.escalated_from_fr
                        && let Some((prior_ss, prior_cwnd, prior_ca)) =
                            s.conn_obs.undo_eligible_snapshot
                        && let (Some(orig_ss), Some(orig_cwnd), Some(orig_ca)) = (
                            s.oracle.orig_pre_rec_ssthresh,
                            s.oracle.orig_pre_rec_cwnd,
                            s.oracle.orig_pre_rec_ca,
                        )
                    {
                        if prior_ss != orig_ss
                            || prior_cwnd != orig_cwnd
                            || prior_ca != orig_ca
                        {
                            return false;
                        }
                    }
                    if let LastUndoEvent::DsackUndo {
                        escalated_from_fr: true,
                        restored_ssthresh,
                        ..
                    } = s.oracle.last_event
                        && let Some(orig_ss) = s.oracle.orig_pre_rec_ssthresh
                    {
                        return restored_ssthresh >= orig_ss;
                    }
                    true
                },
            ),
            Property::always(
                "zero_slack_retrans_and_window_conservation",
                |_, s: &RealRecoveryBfsState| s.oracle.conservation_ok,
            ),
            // Mandatory non-vacuity reachability witnesses:
            Property::sometimes("reached_spurious_dsack_undo", |_, s: &RealRecoveryBfsState| {
                s.conn_obs.dsack_undos > 0
            }),
            Property::sometimes(
                "reached_pre_rto_dsacked_tlp_with_delayed_ack",
                |_, s: &RealRecoveryBfsState| s.oracle.saw_pre_rto_dsacked_tlp_delayed_ack,
            ),
            Property::sometimes(
                "reached_double_retrans_blocked_by_a3",
                |_, s: &RealRecoveryBfsState| {
                    s.oracle.saw_double_retrans_dsack && s.conn_obs.dsack_undos == 0
                },
            ),
            Property::sometimes(
                "reached_frto_undo_with_immediate_sack_recovery",
                |_, s: &RealRecoveryBfsState| s.oracle.saw_frto_undo_immediate_sack_recovery,
            ),
            Property::sometimes(
                "reached_fr_to_rto_escalation_undo",
                |_, s: &RealRecoveryBfsState| s.oracle.saw_fr_rto_escalation_undo,
            ),
            Property::sometimes(
                "reached_consecutive_rto_during_frto_safe",
                |_, s: &RealRecoveryBfsState| s.oracle.saw_consecutive_rto_during_frto_safe,
            ),
            Property::sometimes(
                "reached_mixed_spanning_dsack_disabled",
                |_, s: &RealRecoveryBfsState| s.oracle.saw_mixed_spanning_dsack_disabled,
            ),
            Property::sometimes(
                "reached_lower_mss_cubic_undo",
                |_, s: &RealRecoveryBfsState| s.oracle.saw_lower_mss_cubic_undo,
            ),
            Property::sometimes(
                "reached_lower_mss_reno_undo",
                |_, s: &RealRecoveryBfsState| s.oracle.saw_lower_mss_reno_undo,
            ),
            Property::sometimes(
                "reached_persist_retrans_double_retx",
                |_, s: &RealRecoveryBfsState| s.oracle.saw_persist_double_retx,
            ),
        ]
    }
}

#[test]
fn stateright_model2_cubic_init_non_vacuous() {
    // Verify real `RealRecoveryConnHarness::new_cubic_ca` genuinely exited its setup ECN
    // recovery (`ecn_end` cleared) so the very first real RTO on 4*MSS flight reduces
    // `ssthresh` to `0.7 * 4000 = 2800` instead of vacuously skipping threshold reduction (`7000`)!
    let mut h = RealRecoveryConnHarness::new_cubic_ca();
    let pre = h.snapshot();
    assert_eq!(pre.ssthresh, 7000, "pre-RTO CUBIC ssthresh should be 7*MSS");
    assert!(pre.in_ca, "CUBIC must be genuinely in congestion avoidance");
    assert!(h.trigger_rto_expire(), "real RTO must arm retx_pending");
    let post = h.snapshot();
    assert_eq!(
        post.ssthresh, 2800,
        "RealRecoveryConnHarness::new_cubic_ca failed to clear ecn_end before BFS: \
         first RTO on flight=4000 left ssthresh={} instead of 2800 (0.7 * 4000)!",
        post.ssthresh
    );
}

#[test]
fn stateright_model2_recovery_undo_frto_bfs() {
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get().min(8));
    let checker = RealRecoveryUndoFrtoBfsModel
        .checker()
        .threads(threads)
        .spawn_bfs()
        .join();
    let unique_states = checker.unique_state_count();
    let total_states = checker.state_count();
    eprintln!(
        "[L4 Model #2 Real-Connection Recovery/Undo/F-RTO BFS] unique_states={unique_states} total_states={total_states}"
    );
    for prop in RealRecoveryUndoFrtoBfsModel.properties() {
        if let Some(path) = checker.discovery(prop.name) {
            if matches!(prop.expectation, stateright::Expectation::Always) {
                let last = path.last_state();
                eprintln!(
                    "[L4 Model #2 RED COUNTEREXAMPLE] violated `{}` ({:?}, {} steps): actions={:?}\n  conn_obs={:?}\n  oracle={:?}",
                    prop.name, last.scenario, last.oracle.steps, last.actions, last.conn_obs, last.oracle
                );
            }
        }
    }
    checker.assert_properties();
    assert!(
        unique_states >= 200,
        "L4 Model #2 must explore substantial real-Connection interleaving space (got {unique_states})"
    );
}

// =============================================================================
// L4 Model #5: Formal stateright Replay-BFS on REAL `Endpoint` + `Connection`
//              `ack_nomem` Reservation, Pressure & Resize Lifecycle
// =============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum AckNomemScenario {
    /// Real `Endpoint` starting under global `set_embedding_charge` memory pressure,
    /// reserving pure ACKs.
    PureAckGlobalPressureOn,
    /// Real `Endpoint` starting without global pressure (so per-socket limit shrinks
    /// independently and global pressure can engage dynamically before resize/rollback!).
    PureAckGlobalPressureOff,
    /// Real `Endpoint` with server fresh TX data piggybacking the zero-window ACK so
    /// `discard_unsubmitted` hits `lose_unsubmitted` -> `accept_synthetically_discarded_output_in`.
    PiggybackFreshData,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum AckNomemAction {
    ToggleGlobalPressure,
    ShrinkReceiveLimit,
    GrowReceiveLimit,
    SetSameReceiveBuffer,
    RxInOrder,
    AppReadPartial,
    AppReadAll,
    ReserveAck,
    RejectReserved,
    DiscardReserved,
    AcceptReserved,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
struct RealAckNomemOracleObs {
    freed_since_last_drop: bool,
    just_rolled_back_over_limit: bool,
    prematurely_cleared_under_global_pressure: bool,
    reserved_zwnd_wire_ok: bool,
    conservation_ok: bool,
    saw_partial_read_during_reserved_zwnd_discard: bool,
    saw_preserved_over_limit_backpressure: bool,
    saw_grow_cleared_ack_nomem_when_global_pressure_off: bool,
    saw_grow_preserved_ack_nomem_under_global_pressure: bool,
    saw_set_same_preserved_ack_nomem_under_global_pressure: bool,
    saw_reject_retry_accept_recommit_cleared_ack_nomem: bool,
    saw_fresh_data_synthetic_discard: bool,
    saw_resize_growth_during_reserved_zwnd_discard: bool,
    steps: u8,
}

#[derive(Clone, Debug)]
struct RealAckNomemBfsState {
    scenario: AckNomemScenario,
    actions: Vec<AckNomemAction>,
    obs: RealAckNomemObs,
    oracle: RealAckNomemOracleObs,
}

impl PartialEq for RealAckNomemBfsState {
    fn eq(&self, other: &Self) -> bool {
        self.scenario == other.scenario && self.obs == other.obs && self.oracle == other.oracle
    }
}

impl Eq for RealAckNomemBfsState {}

impl std::hash::Hash for RealAckNomemBfsState {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.scenario.hash(state);
        self.obs.hash(state);
        self.oracle.hash(state);
    }
}

struct RealAckNomemReservationBfsModel;

impl RealAckNomemReservationBfsModel {
    const MAX_STEPS: u8 = 5;

    fn replay(scenario: AckNomemScenario, actions: &[AckNomemAction]) -> RealAckNomemBfsState {
        let initial_pressure = matches!(scenario, AckNomemScenario::PureAckGlobalPressureOn);
        let piggyback = matches!(scenario, AckNomemScenario::PiggybackFreshData);
        let mut h = RealAckNomemEndpointHarness::new(initial_pressure);
        let mut oracle = RealAckNomemOracleObs {
            freed_since_last_drop: false,
            just_rolled_back_over_limit: false,
            prematurely_cleared_under_global_pressure: false,
            reserved_zwnd_wire_ok: true,
            conservation_ok: true,
            saw_partial_read_during_reserved_zwnd_discard: false,
            saw_preserved_over_limit_backpressure: false,
            saw_grow_cleared_ack_nomem_when_global_pressure_off: false,
            saw_grow_preserved_ack_nomem_under_global_pressure: false,
            saw_set_same_preserved_ack_nomem_under_global_pressure: false,
            saw_reject_retry_accept_recommit_cleared_ack_nomem: false,
            saw_fresh_data_synthetic_discard: false,
            saw_resize_growth_during_reserved_zwnd_discard: false,
            steps: 0,
        };

        for &action in actions {
            oracle.steps += 1;
            oracle.just_rolled_back_over_limit = false;
            oracle.prematurely_cleared_under_global_pressure = false;
            let pre = h.snapshot();

            match action {
                AckNomemAction::ToggleGlobalPressure => {
                    h.set_global_pressure(!pre.endpoint_memory_pressure);
                }
                AckNomemAction::ShrinkReceiveLimit => {
                    h.set_receive_buffer(RealAckNomemEndpointHarness::SHRUNK_CAP);
                    let post = h.snapshot();
                    if pre.ack_nomem && !post.ack_nomem && post.endpoint_memory_pressure {
                        oracle.prematurely_cleared_under_global_pressure = true;
                    }
                }
                AckNomemAction::GrowReceiveLimit => {
                    h.set_receive_buffer(RealAckNomemEndpointHarness::GROWN_CAP);
                    let post = h.snapshot();
                    if pre.ack_nomem && !post.ack_nomem {
                        if post.endpoint_memory_pressure {
                            oracle.prematurely_cleared_under_global_pressure = true;
                        } else if !pre.queue_within_limit && post.queue_within_limit {
                            oracle.saw_grow_cleared_ack_nomem_when_global_pressure_off = true;
                        }
                    } else if pre.ack_nomem
                        && post.ack_nomem
                        && !pre.queue_within_limit
                        && post.queue_within_limit
                        && post.endpoint_memory_pressure
                    {
                        oracle.saw_grow_preserved_ack_nomem_under_global_pressure = true;
                    }
                }
                AckNomemAction::SetSameReceiveBuffer => {
                    h.set_receive_buffer(pre.receive_capacity);
                    let post = h.snapshot();
                    if pre.ack_nomem && !post.ack_nomem && post.endpoint_memory_pressure {
                        oracle.prematurely_cleared_under_global_pressure = true;
                    } else if pre.ack_nomem
                        && post.ack_nomem
                        && post.endpoint_memory_pressure
                        && post.queue_within_limit
                    {
                        oracle.saw_set_same_preserved_ack_nomem_under_global_pressure = true;
                    }
                }
                AckNomemAction::RxInOrder => {
                    h.rx_in_order(500);
                    let post = h.snapshot();
                    if post.ack_nomem || post.proto_mem_drops > pre.proto_mem_drops {
                        oracle.freed_since_last_drop = false;
                    } else if post.rcv_nxt_off > pre.rcv_nxt_off
                        && !post.endpoint_memory_pressure
                        && post.queue_within_limit
                    {
                        oracle.freed_since_last_drop = true;
                    }
                }
                AckNomemAction::AppReadPartial => {
                    let read = h.app_read(1000);
                    let post = h.snapshot();
                    if read > 0 && !post.endpoint_memory_pressure && post.queue_within_limit {
                        oracle.freed_since_last_drop = true;
                    }
                }
                AckNomemAction::AppReadAll => {
                    let read = h.app_read(pre.readable);
                    let post = h.snapshot();
                    if read > 0 && !post.endpoint_memory_pressure && post.queue_within_limit {
                        oracle.freed_since_last_drop = true;
                    }
                }
                AckNomemAction::ReserveAck => {
                    if let Some(wire_win) = h.reserve_ack(piggyback) {
                        if pre.ack_nomem && wire_win != 0 {
                            oracle.reserved_zwnd_wire_ok = false;
                        }
                    }
                }
                AckNomemAction::RejectReserved => {
                    let undo = pre.reserved_undo;
                    let ok = h.reject_reserved();
                    let post = h.snapshot();
                    if ok && let Some((u_nomem, u_restored, u_read, _, _)) = undo {
                        if !u_restored && u_nomem {
                            if !post.queue_within_limit {
                                oracle.just_rolled_back_over_limit = true;
                                oracle.freed_since_last_drop = false;
                                if post.ack_nomem {
                                    oracle.saw_preserved_over_limit_backpressure = true;
                                }
                            }
                            if !post.endpoint_memory_pressure
                                && post.queue_within_limit
                                && post.readable > 0
                                && post.received_read != u_read
                                && !post.ack_nomem
                            {
                                oracle.saw_partial_read_during_reserved_zwnd_discard = true;
                            }
                        }
                    }
                }
                AckNomemAction::DiscardReserved => {
                    let undo = pre.reserved_undo;
                    let was_fresh = pre.reserved_is_fresh_data;
                    let ok = h.discard_reserved();
                    let post = h.snapshot();
                    if ok {
                        if was_fresh {
                            oracle.saw_fresh_data_synthetic_discard = true;
                        }
                        if let Some((u_nomem, u_restored, u_read, u_cap, _)) = undo {
                            if !u_restored && u_nomem && !post.queue_within_limit {
                                oracle.just_rolled_back_over_limit = true;
                                oracle.freed_since_last_drop = false;
                                if post.ack_nomem {
                                    oracle.saw_preserved_over_limit_backpressure = true;
                                }
                            }
                            if u_nomem
                                && !post.endpoint_memory_pressure
                                && post.queue_within_limit
                                && post.readable > 0
                                && post.received_read != u_read
                                && !post.ack_nomem
                            {
                                oracle.saw_partial_read_during_reserved_zwnd_discard = true;
                            }
                            if u_nomem
                                && !post.endpoint_memory_pressure
                                && post.queue_within_limit
                                && post.receive_capacity > u_cap
                                && !post.ack_nomem
                            {
                                oracle.saw_resize_growth_during_reserved_zwnd_discard = true;
                            }
                        }
                    }
                }
                AckNomemAction::AcceptReserved => {
                    let was_repaired_zwnd = pre
                        .reserved_undo
                        .is_some_and(|(u_nomem, u_restored, _, _, _)| u_nomem && u_restored);
                    let ok = h.accept_reserved();
                    let post = h.snapshot();
                    if ok && was_repaired_zwnd {
                        if post.ack_nomem {
                            oracle.conservation_ok = false;
                        } else {
                            oracle.saw_reject_retry_accept_recommit_cleared_ack_nomem = true;
                        }
                    }
                }
            }

            let post = h.snapshot();
            // Zero-slack byte conservation & monotonic receive/read progress across all steps.
            let step_ok = post.received_read >= pre.received_read
                && post.rcv_nxt_off >= pre.rcv_nxt_off
                && post.readable as u64 + post.received_read == u64::from(post.rcv_nxt_off);
            oracle.conservation_ok &= step_ok;
        }

        let obs = h.snapshot();
        RealAckNomemBfsState {
            scenario,
            actions: actions.to_vec(),
            obs,
            oracle,
        }
    }
}

impl Model for RealAckNomemReservationBfsModel {
    type State = RealAckNomemBfsState;
    type Action = AckNomemAction;

    fn init_states(&self) -> Vec<Self::State> {
        vec![
            Self::replay(AckNomemScenario::PureAckGlobalPressureOn, &[]),
            Self::replay(AckNomemScenario::PureAckGlobalPressureOff, &[]),
            Self::replay(AckNomemScenario::PiggybackFreshData, &[]),
        ]
    }

    fn actions(&self, s: &Self::State, actions: &mut Vec<Self::Action>) {
        if s.oracle.steps >= Self::MAX_STEPS {
            return;
        }
        let obs = &s.obs;
        let last = s.actions.last().copied();

        if s.scenario == AckNomemScenario::PiggybackFreshData {
            if !obs.reserved_active {
                if obs.readable > 0 && obs.receive_capacity > RealAckNomemEndpointHarness::SHRUNK_CAP {
                    actions.push(AckNomemAction::ShrinkReceiveLimit);
                }
                if obs.rcv_nxt_off < 4500 && obs.advertised_window >= 500 {
                    actions.push(AckNomemAction::RxInOrder);
                }
                if obs.ack_pending || obs.ack_nomem {
                    actions.push(AckNomemAction::ReserveAck);
                }
            } else {
                if obs.readable > 1000 && last != Some(AckNomemAction::AppReadPartial) {
                    actions.push(AckNomemAction::AppReadPartial);
                }
                if obs.receive_capacity < RealAckNomemEndpointHarness::GROWN_CAP {
                    actions.push(AckNomemAction::GrowReceiveLimit);
                }
                if !obs.reserved_repaired {
                    actions.push(AckNomemAction::RejectReserved);
                }
                actions.push(AckNomemAction::DiscardReserved);
                actions.push(AckNomemAction::AcceptReserved);
            }
            return;
        }

        if last != Some(AckNomemAction::ToggleGlobalPressure) {
            actions.push(AckNomemAction::ToggleGlobalPressure);
        }
        if obs.readable > 0 && obs.receive_capacity > RealAckNomemEndpointHarness::SHRUNK_CAP {
            actions.push(AckNomemAction::ShrinkReceiveLimit);
        }
        if obs.receive_capacity < RealAckNomemEndpointHarness::GROWN_CAP {
            actions.push(AckNomemAction::GrowReceiveLimit);
        }
        if obs.ack_nomem && last != Some(AckNomemAction::SetSameReceiveBuffer) {
            actions.push(AckNomemAction::SetSameReceiveBuffer);
        }
        if !obs.reserved_active && obs.rcv_nxt_off < 5000 && obs.advertised_window >= 500 {
            actions.push(AckNomemAction::RxInOrder);
        }
        if obs.readable > 1000 && last != Some(AckNomemAction::AppReadPartial) {
            actions.push(AckNomemAction::AppReadPartial);
        }
        if obs.readable > 0 && last != Some(AckNomemAction::AppReadAll) {
            actions.push(AckNomemAction::AppReadAll);
        }
        if !obs.reserved_active && (obs.ack_pending || obs.ack_nomem) {
            actions.push(AckNomemAction::ReserveAck);
        }
        if obs.reserved_active {
            if !obs.reserved_repaired {
                actions.push(AckNomemAction::RejectReserved);
            }
            actions.push(AckNomemAction::DiscardReserved);
            actions.push(AckNomemAction::AcceptReserved);
        }
    }

    fn next_state(&self, s: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next_actions = s.actions.clone();
        next_actions.push(action);
        Some(Self::replay(s.scenario, &next_actions))
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("reserved_zero_window_wire_truth", |_, s: &RealAckNomemBfsState| {
                s.oracle.reserved_zwnd_wire_ok
            }),
            Property::always(
                "no_stale_ack_nomem_once_pressure_lifts_and_space_available",
                |_, s: &RealAckNomemBfsState| {
                    if !s.obs.endpoint_memory_pressure
                        && s.obs.queue_within_limit
                        && s.obs.readable < s.obs.receive_capacity
                        && s.oracle.freed_since_last_drop
                    {
                        !s.obs.ack_nomem
                    } else {
                        true
                    }
                },
            ),
            Property::always(
                "zero_window_backpressure_retained_when_still_over_limit",
                |_, s: &RealAckNomemBfsState| !s.oracle.just_rolled_back_over_limit || s.obs.ack_nomem,
            ),
            // Round-8 P2 #3 & Endpoint::set_receive_buffer live pressure sync: calling
            // `Endpoint::set_receive_buffer` while global memory pressure is active MUST NEVER
            // prematurely clear `ack_nomem`.
            Property::always(
                "no_premature_ack_nomem_clear_while_global_pressure_unresolved",
                |_, s: &RealAckNomemBfsState| !s.oracle.prematurely_cleared_under_global_pressure,
            ),
            Property::always(
                "bounded_progress_and_debt_conservation",
                |_, s: &RealAckNomemBfsState| s.oracle.conservation_ok,
            ),
            // Mandatory non-vacuity reachability witnesses:
            Property::sometimes(
                "reached_partial_read_during_reserved_zwnd_discard",
                |_, s: &RealAckNomemBfsState| s.oracle.saw_partial_read_during_reserved_zwnd_discard,
            ),
            Property::sometimes(
                "reached_preserved_over_limit_backpressure",
                |_, s: &RealAckNomemBfsState| s.oracle.saw_preserved_over_limit_backpressure,
            ),
            Property::sometimes(
                "reached_grow_clears_ack_nomem_when_global_pressure_off",
                |_, s: &RealAckNomemBfsState| {
                    s.oracle.saw_grow_cleared_ack_nomem_when_global_pressure_off
                },
            ),
            Property::sometimes(
                "reached_grow_preserves_ack_nomem_under_global_pressure",
                |_, s: &RealAckNomemBfsState| {
                    s.oracle.saw_grow_preserved_ack_nomem_under_global_pressure
                },
            ),
            Property::sometimes(
                "reached_set_same_preserves_ack_nomem_under_global_pressure",
                |_, s: &RealAckNomemBfsState| {
                    s.oracle.saw_set_same_preserved_ack_nomem_under_global_pressure
                },
            ),
            Property::sometimes(
                "reached_reject_retry_accept_recommit_clears_ack_nomem",
                |_, s: &RealAckNomemBfsState| {
                    s.oracle.saw_reject_retry_accept_recommit_cleared_ack_nomem
                },
            ),
            Property::sometimes(
                "reached_fresh_data_synthetic_discard_path",
                |_, s: &RealAckNomemBfsState| s.oracle.saw_fresh_data_synthetic_discard,
            ),
            Property::sometimes(
                "reached_resize_growth_during_reserved_zwnd_discard",
                |_, s: &RealAckNomemBfsState| {
                    s.oracle.saw_resize_growth_during_reserved_zwnd_discard
                },
            ),
        ]
    }
}

#[test]
fn stateright_model5_ack_nomem_reservation_bfs() {
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get().min(8));
    let checker = RealAckNomemReservationBfsModel
        .checker()
        .threads(threads)
        .spawn_bfs()
        .join();
    let unique_states = checker.unique_state_count();
    let total_states = checker.state_count();
    eprintln!(
        "[L4 Model #5 Real-Endpoint ack_nomem Reservation BFS] unique_states={unique_states} total_states={total_states}"
    );
    for prop in RealAckNomemReservationBfsModel.properties() {
        if let Some(path) = checker.discovery(prop.name) {
            if matches!(prop.expectation, stateright::Expectation::Always) {
                let last = path.last_state();
                eprintln!(
                    "[L4 Model #5 RED COUNTEREXAMPLE] violated `{}` ({:?}, {} steps): actions={:?}\n  obs={:?}\n  oracle={:?}",
                    prop.name, last.scenario, last.oracle.steps, last.actions, last.obs, last.oracle
                );
            }
        }
    }
    checker.assert_properties();
    assert!(
        unique_states >= 200,
        "L4 Model #5 must explore full real-Endpoint reservation & resize lifecycle (got {unique_states})"
    );
}

// =============================================================================
// Model #4: GRO vs Per-Segment Differential Equivalence Oracle (All 4 Modes)
// =============================================================================

fn feed_per_segment_and_gro(
    scalar: &mut GroDiffHarness,
    gro: &mut GroDiffHarness,
    now: u64,
    seq: u32,
    payload: &[u8],
    flags: u8,
    traffic_class: u8,
    seg_size: u16,
) {
    let stride = usize::from(seg_size);
    if payload.is_empty() {
        scalar.feed_segment(now, seq, payload, flags, traffic_class, None);
    } else {
        let mut off = 0usize;
        while off < payload.len() {
            let end = (off + stride).min(payload.len());
            let is_last = end == payload.len();
            let seg_flags = if is_last { flags } else { flags & !FIN };
            scalar.feed_segment(
                now,
                seq.wrapping_add(off as u32),
                &payload[off..end],
                seg_flags,
                traffic_class,
                None,
            );
            off = end;
        }
    }
    gro.feed_segment(now, seq, payload, flags, traffic_class, Some(seg_size));
}

#[test]
fn stateright_model4_gro_differential_astra_exact_reproducer() {
    for accecn in [true, false] {
        let mut scalar = GroDiffHarness::new(1500, accecn);
        let mut gro = GroDiffHarness::new(1500, accecn);

        let p1 = vec![0x11u8; 500];
        scalar.feed_segment(10, 1001, &p1, 0, 2, None);
        gro.feed_segment(10, 1001, &p1, 0, 2, None);
        assert_eq!(scalar.snapshot(), gro.snapshot());

        let ooo = vec![0x22u8; 200];
        scalar.feed_segment(20, 2001, &ooo, 0, 2, None);
        gro.feed_segment(20, 2001, &ooo, 0, 2, None);
        assert_eq!(scalar.snapshot(), gro.snapshot());

        let _ = scalar.poll_ack_header(21);
        let _ = gro.poll_ack_header(21);

        let agg = vec![0x33u8; 2000];
        feed_per_segment_and_gro(&mut scalar, &mut gro, 30, 1001, &agg, 0, 3, 1000);

        let expected = GroDiffSnapshot {
            rcv_nxt: 2201,
            rcv_wnd: 300,
            readable_bytes: 1200,
            r_cep: if accecn { 6 } else { 0 },
            r_ceb: if accecn { 1000 } else { 0 },
        };
        assert_eq!(scalar.snapshot(), expected);
        assert_eq!(gro.snapshot(), expected);

        let scalar_ack = scalar.poll_ack_header(31).expect("scalar ACK");
        let gro_ack = gro.poll_ack_header(31).expect("GRO ACK");
        assert_eq!(scalar_ack, (2201, 300, if accecn { 6 } else { 0 }));
        assert_eq!(gro_ack, scalar_ack);
    }
}

#[test]
fn stateright_model4_gro_budget_invariant_after_ooo_eviction() {
    // Round-8 P1 #1: when `try_rmem_schedule` evicts OOO data and re-running `plan_gro_rx`
    // expands `accepted_end_off` from constituent 1 (3500B) to constituents 1+2 (7000B),
    // memory admission MUST be re-checked so `endpoint.buffer_bytes() <= max_buffer_bytes`!
    let mut borrowed = GroEndpointDiffHarness::new(7500, usize::MAX / 2, true, true);
    let base_seq = borrowed.initial_seq();

    // Seed 500B in-order [base, base+500) so `readable != 0` and `rcv_wnd = 7000`
    // (`win_end = base + 7500`).
    borrowed.feed_single(10, base_seq, &vec![0x11u8; 500], 0, 2);
    let _ = borrowed.poll_ack_full(11);
    let mem_with_inorder = borrowed.buffer_bytes();

    // Seed 200B OOO [base+4000, base+4200): initial `plan_gro_rx` on 2x4000B `[base, base+8000)`
    // merges OOO to `cur_next = base+4200`, making constituent 2 `[base+4000, base+8000)` straddle
    // `[base+4200, base+7500)` -> rejected, so initial `count = 3500`!
    borrowed.feed_single(20, base_seq.wrapping_add(4000), &vec![0x22u8; 200], 0, 2);
    let _ = borrowed.poll_ack_full(21);
    let mem_with_ooo = borrowed.buffer_bytes();
    let ooo_charge = mem_with_ooo - mem_with_inorder;
    assert!(ooo_charge > 200);

    // Choose tight `max_buffer_bytes` so:
    // - BEFORE evicting OOO: `3500 + RX_ENTRY_TRUESIZE` does NOT fit -> forces `prune_ofo`!
    // - AFTER evicting OOO: `3500 + RX_ENTRY_TRUESIZE` DOES fit,
    //   but expanded `7000 + RX_ENTRY_TRUESIZE` EXCEEDS `max_buffer_bytes` by >2000B!
    let tight_budget = mem_with_ooo + 3400;
    borrowed.set_max_buffer_bytes(tight_budget);

    let agg = vec![0x33u8; 8000];
    borrowed.feed_borrowed_gro(30, base_seq, &agg, 0, 3, 4000);

    assert!(
        borrowed.ofo_pruned_count() >= 1,
        "test setup must trigger try_rmem_schedule OOO eviction"
    );
    assert!(
        borrowed.buffer_bytes() <= tight_budget,
        "P1 #1 violation: Borrowed GRO exceeded max_buffer_bytes after OOO eviction \
         (used={} > budget={tight_budget}, mem_with_inorder={mem_with_inorder}, mem_with_ooo={mem_with_ooo})",
        borrowed.buffer_bytes()
    );
}

#[test]
fn stateright_model4_gro_cached_dup_tail_preserves_fin_and_dsack() {
    // Round-8 P2 #2 (lost FIN -> Established vs CloseWait) AND P3 #4 (missing wire D-SACK
    // on cached duplicate tail) across ALL 4 modes: Per-Segment, Borrowed GRO, Owned GRO,
    // and Explicit GRO Batch!
    for with_fin in [true, false] {
        for accecn in [true, false] {
            let mut scalar = GroEndpointDiffHarness::new(4000, usize::MAX / 2, true, accecn);
            let mut borrowed = GroEndpointDiffHarness::new(4000, usize::MAX / 2, true, accecn);
            let mut owned = GroEndpointDiffHarness::new(4000, usize::MAX / 2, true, accecn);
            let mut batch = GroEndpointDiffHarness::new(4000, usize::MAX / 2, true, accecn);
            let base = scalar.initial_seq();

            // Cache OOO tail [base+500, base+1000) identically in all 4 receivers.
            let ooo: Vec<u8> = (0..500).map(|i| (0x40 + (i % 200)) as u8).collect();
            for h in [&mut scalar, &mut borrowed, &mut owned, &mut batch] {
                h.feed_single(10, base.wrapping_add(500), &ooo, 0, 2);
                let _ = h.poll_ack_full(11);
            }

            // Deliver 2x500B [base, base+1000) with optional FIN at base+1000:
            // Seg 0 [base, base+500) fills hole and merges cached OOO [base+500, base+1000).
            // Seg 1 [base+500, base+1000) is a cached duplicate tail (carrying FIN if with_fin).
            let mut agg: Vec<u8> = (0..500).map(|i| (0x10 + (i % 200)) as u8).collect();
            agg.extend_from_slice(&ooo);
            let flags = if with_fin { FIN } else { 0 };

            let scalar_dsack = scalar.feed_per_segment(20, base, &agg, flags, 2, 500);
            borrowed.feed_borrowed_gro(20, base, &agg, flags, 2, 500);
            owned.feed_owned_gro(20, base, &agg, flags, 2, 500);
            batch.feed_explicit_gro_batch(20, base, &agg, flags, 2, 500);

            let exp_state = if with_fin {
                State::CloseWait
            } else {
                State::Established
            };
            let exp_dsack = Some((base.wrapping_add(500), base.wrapping_add(1000)));
            assert_eq!(scalar.snapshot().state, exp_state);
            assert_eq!(scalar_dsack, exp_dsack);

            let s_snap = scalar.snapshot();
            let s_ack = scalar.poll_ack_full(21).expect("scalar ACK");
            assert_eq!(s_ack.dsack, exp_dsack);
            let s_bytes = scalar.read_all();

            for (name, h) in [
                ("Borrowed GRO", &mut borrowed),
                ("Owned GRO", &mut owned),
                ("Explicit GRO Batch", &mut batch),
            ] {
                let snap = h.snapshot();
                assert_eq!(
                    snap.state, exp_state,
                    "P2 #2 ({name}, with_fin={with_fin}, accecn={accecn}): state mismatch"
                );
                assert_eq!(
                    (snap.rcv_nxt, snap.rcv_wnd, snap.readable_bytes, snap.r_cep, snap.r_ceb),
                    (s_snap.rcv_nxt, s_snap.rcv_wnd, s_snap.readable_bytes, s_snap.r_cep, s_snap.r_ceb),
                    "{name} (with_fin={with_fin}, accecn={accecn}): observable state mismatch"
                );
                let ack = h.poll_ack_full(21).expect("GRO ACK");
                assert_eq!(
                    ack.dsack, exp_dsack,
                    "P3 #4 ({name}, with_fin={with_fin}, accecn={accecn}): missing wire D-SACK on cached duplicate tail"
                );
                assert_eq!(
                    h.read_all(),
                    s_bytes,
                    "{name}: readable payload bytes mismatch"
                );
            }
        }
    }
}

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn range(&mut self, lo: usize, hi: usize) -> usize {
        lo + (self.next_u64() as usize) % (hi - lo + 1)
    }
}

#[test]
fn stateright_model4_gro_differential_1000_adversarial_streams() {
    let mut rng = XorShift64(0x9E37_79B9_7F4A_7C15);
    let seg_sizes = [64u16, 200, 300, 500, 1000, 1460];
    let target_cases = 2_000usize;
    let mut full_4mode_equiv = 0usize;
    let mut pressure_eviction_checked = 0usize;
    let mut rwnd_diverged_early_stop = 0usize;
    let mut zero_window_cases = 0usize;
    let mut closing_state_cases = 0usize;
    let mut gro_violations: Vec<String> = Vec::new();
    let mut gro_violation_classes: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();

    for case in 0..target_cases {
        let sack = (case % 4) != 3; // 75% SACK on, 25% SACK off
        let accecn = (case % 2) == 0;
        let tight_mem = (case % 5) == 0; // 20% tight `max_buffer_bytes` forcing OOO eviction
        let zero_wnd_mode = !tight_mem && (case % 7) == 0; // ~14% zero-window scenarios
        let rcv_cap = if zero_wnd_mode {
            rng.range(600, 2400)
        } else {
            rng.range(800, 5000)
        };
        let init_budget = usize::MAX / 2;

        let mut scalar = GroEndpointDiffHarness::new(rcv_cap, init_budget, sack, accecn);
        let mut borrowed = GroEndpointDiffHarness::new(rcv_cap, init_budget, sack, accecn);
        let mut owned = GroEndpointDiffHarness::new(rcv_cap, init_budget, sack, accecn);
        let mut batch = GroEndpointDiffHarness::new(rcv_cap, init_budget, sack, accecn);
        let base = scalar.initial_seq();
        let mut now = 10u64;

        // Optional local shutdown (`FinWait1` / `FinWait2`) or pre-GRO peer FIN (`CloseWait`).
        let closing_mode = rng.range(0, 9);
        if closing_mode == 0 {
            closing_state_cases += 1;
            for h in [&mut scalar, &mut borrowed, &mut owned, &mut batch] {
                h.shutdown_local(now, false); // FinWait1
            }
            now += 5;
        } else if closing_mode == 1 {
            closing_state_cases += 1;
            for h in [&mut scalar, &mut borrowed, &mut owned, &mut batch] {
                h.shutdown_local(now, true); // FinWait2
            }
            now += 5;
        }

        // 1. Optional initial in-order prefix:
        //    - When `zero_wnd_mode`: fill `rcv_wnd` completely to 0!
        //    - When `tight_mem`: always >= 200B so `readable > 0`.
        let init_len = if zero_wnd_mode {
            scalar.snapshot().rcv_wnd as usize
        } else if tight_mem {
            rng.range(200, rcv_cap.min(1000))
        } else if rng.range(0, 3) == 0 {
            0
        } else {
            rng.range(1, rcv_cap.min(1000))
        };
        if init_len > 0 {
            let mut off = 0usize;
            while off < init_len {
                let chunk = (init_len - off).min(1000);
                let data: Vec<u8> = (0..chunk).map(|i| ((case + off + i) & 0xff) as u8).collect();
                let tc = (rng.next_u64() & 3) as u8;
                let seq = base.wrapping_add(off as u32);
                for h in [&mut scalar, &mut borrowed, &mut owned, &mut batch] {
                    h.feed_single(now, seq, &data, 0, tc);
                    let _ = h.poll_ack_full(now + 1);
                }
                off += chunk;
                now += 3;
            }
            if scalar.snapshot().rcv_wnd == 0 {
                zero_window_cases += 1;
            }
        }

        // Optional `CloseWait` setup (peer FIN already accepted before GRO duplicate/retransmit!):
        if closing_mode == 2 && !zero_wnd_mode && scalar.snapshot().rcv_wnd > 0 {
            closing_state_cases += 1;
            let fin_seq = scalar.snapshot().rcv_nxt;
            let tc = (rng.next_u64() & 3) as u8;
            for h in [&mut scalar, &mut borrowed, &mut owned, &mut batch] {
                h.feed_single(now, fin_seq, &[], FIN, tc);
                let _ = h.poll_ack_full(now + 1);
            }
            now += 5;
        }

        // 2. Optional partial read (skip on tight_mem or zero_wnd_mode).
        if !tight_mem
            && !zero_wnd_mode
            && rng.range(0, 2) == 0
            && scalar.snapshot().readable_bytes > 0
        {
            let want = rng.range(1, scalar.snapshot().readable_bytes);
            let s_r = scalar.read_bytes(want);
            for h in [&mut borrowed, &mut owned, &mut batch] {
                assert_eq!(h.read_bytes(want), s_r, "case {case} init read");
                let _ = h.poll_ack_full(now);
            }
            let _ = scalar.poll_ack_full(now);
            now += 5;
        }

        // 3. Seed 0..=3 OOO runs (and optional OOO FIN), including deliberate cached-tail
        //    alignment so P2 #2 and P3 #4 are heavily exercised!
        let num_ooo = if tight_mem { rng.range(1, 3) } else { rng.range(0, 3) };
        let snap0 = scalar.snapshot();
        let mut highest_ooo_end = snap0.rcv_nxt;
        for _ in 0..num_ooo {
            let wnd = scalar.snapshot().rcv_wnd as usize;
            if wnd < 40 {
                break;
            }
            let gap = rng.range(1, (wnd - 20).min(1200));
            let len = rng.range(10, (wnd - gap).min(800));
            let ooo_seq = scalar.snapshot().rcv_nxt.wrapping_add(gap as u32);
            let ooo_data: Vec<u8> = (0..len).map(|i| ((0x55 + case + i) & 0xff) as u8).collect();
            let tc = (rng.next_u64() & 3) as u8;
            for h in [&mut scalar, &mut borrowed, &mut owned, &mut batch] {
                h.feed_single(now, ooo_seq, &ooo_data, 0, tc);
                let _ = h.poll_ack_full(now + 1);
            }
            let ooo_end = ooo_seq.wrapping_add(len as u32);
            if ooo_end.wrapping_sub(highest_ooo_end) < (1u32 << 31) {
                highest_ooo_end = ooo_end;
            }
            now += 5;
        }

        if rng.range(0, 4) == 0 {
            let snap_f = scalar.snapshot();
            let win_end = snap_f.rcv_nxt.wrapping_add(snap_f.rcv_wnd);
            let fin_min = if highest_ooo_end == snap_f.rcv_nxt {
                snap_f.rcv_nxt.wrapping_add(1)
            } else {
                highest_ooo_end
            };
            let room = win_end.wrapping_sub(fin_min);
            if room > 0 && room < (1u32 << 31) {
                let fin_seq = fin_min.wrapping_add((rng.next_u64() as u32) % room);
                let tc = (rng.next_u64() & 3) as u8;
                for h in [&mut scalar, &mut borrowed, &mut owned, &mut batch] {
                    h.feed_single(now, fin_seq, &[], FIN, tc);
                    let _ = h.poll_ack_full(now + 1);
                }
                now += 5;
            }
        }

        // Apply tight `max_buffer_bytes` on tight_mem trials (forcing OOO eviction on GRO!).
        if tight_mem {
            let headroom = rng.range(0, 700);
            for h in [&mut scalar, &mut borrowed, &mut owned, &mut batch] {
                let cur = h.buffer_bytes();
                h.set_max_buffer_bytes(cur.saturating_add(headroom));
            }
        }

        // 4. Deliver 1..=2 GRO aggregates across all 4 modes!
        #[derive(Copy, Clone, PartialEq, Eq)]
        enum StreamOutcome {
            FullEquiv,
            PressureEviction,
            RwndDivergedEarlyStop,
        }
        let mut outcome = StreamOutcome::FullEquiv;
        let total_rounds = rng.range(1, 2);
        for round in 0..total_rounds {
            // Optional mid-stream partial read between round 0 and round 1 (including reopening
            // a zero window!) before checking `rcv_wnd` alignment.
            if round > 0 && !tight_mem && rng.range(0, 2) == 0 && scalar.snapshot().readable_bytes > 0 {
                let want = rng.range(1, scalar.snapshot().readable_bytes);
                let s_r = scalar.read_bytes(want);
                for h in [&mut borrowed, &mut owned, &mut batch] {
                    assert_eq!(h.read_bytes(want), s_r, "case {case} mid-stream read");
                    let _ = h.poll_ack_full(now);
                }
                let _ = scalar.poll_ack_full(now);
                now += 5;
            }
            let snap_pre = scalar.snapshot();
            // After an earlier round's `poll_ack_full` while unread data remained buffered,
            // GRO legitimately uses fewer `RX_ENTRY_TRUESIZE` metadata structs (1 vs N) and
            // higher payload/truesize ratio, so `advertised_edge` (rcv_wnd) can open wider on
            // GRO than on per-segment delivery; explicitly record `RwndDivergedEarlyStop` and
            // still verify byte-for-byte equivalence of all round-0 data!
            if borrowed.snapshot().rcv_wnd != snap_pre.rcv_wnd
                || owned.snapshot().rcv_wnd != snap_pre.rcv_wnd
                || batch.snapshot().rcv_wnd != snap_pre.rcv_wnd
            {
                outcome = StreamOutcome::RwndDivergedEarlyStop;
                break;
            }
            let seg_size = seg_sizes[rng.range(0, seg_sizes.len() - 1)];
            let num_segs = rng.range(2, 5);
            let short_tail = rng.range(0, 2) == 0;
            let align_cached_tail = highest_ooo_end != snap_pre.rcv_nxt
                && highest_ooo_end.wrapping_sub(snap_pre.rcv_nxt) < (1u32 << 31)
                && rng.range(0, 2) == 0;
            let straddle_window_fin = snap_pre.rcv_wnd > 0 && rng.range(0, 6) == 0;
            let (agg_seq, agg_len, flags) = if straddle_window_fin {
                // Deliberately straddle right window edge with FIN at the tail!
                let len = (snap_pre.rcv_wnd as usize)
                    .saturating_add(rng.range(1, usize::from(seg_size)))
                    .clamp(usize::from(seg_size) + 1, 5 * usize::from(seg_size));
                (snap_pre.rcv_nxt, len, FIN)
            } else if align_cached_tail {
                // Deliberately end the GRO aggregate right at `highest_ooo_end`!
                let span = highest_ooo_end.wrapping_sub(snap_pre.rcv_nxt) as usize;
                let clamped = span.clamp(usize::from(seg_size) + 1, 5 * usize::from(seg_size));
                let flags = if rng.range(0, 3) == 0 { FIN } else { 0 };
                (highest_ooo_end.wrapping_sub(clamped as u32), clamped, flags)
            } else {
                let len = if short_tail {
                    (num_segs - 1) * usize::from(seg_size) + rng.range(1, usize::from(seg_size))
                } else {
                    num_segs * usize::from(seg_size)
                };
                let start_mode = rng.range(0, 3);
                let seq = match start_mode {
                    0 => {
                        let back = rng.range(
                            1,
                            (usize::from(seg_size) * 2)
                                .min(snap_pre.rcv_nxt.wrapping_sub(base) as usize)
                                .max(1),
                        );
                        snap_pre.rcv_nxt.wrapping_sub(back as u32)
                    }
                    1 => snap_pre.rcv_nxt,
                    2 => {
                        let ahead = rng.range(1, (snap_pre.rcv_wnd as usize).max(1).min(1200));
                        snap_pre.rcv_nxt.wrapping_add(ahead as u32)
                    }
                    _ => base,
                };
                let flags = if rng.range(0, 3) == 0 { FIN } else { 0 };
                (seq, len, flags)
            };
            let tc = (rng.next_u64() & 3) as u8;
            let payload: Vec<u8> = (0..agg_len)
                .map(|i| ((0xA0 + case + round + i) & 0xff) as u8)
                .collect();

            let pre_readable = [
                scalar.snapshot().readable_bytes,
                borrowed.snapshot().readable_bytes,
                owned.snapshot().readable_bytes,
                batch.snapshot().readable_bytes,
            ];
            let pre_buf = [
                scalar.buffer_bytes(),
                borrowed.buffer_bytes(),
                owned.buffer_bytes(),
                batch.buffer_bytes(),
            ];
            let pre_overhead = [
                scalar.rx_container_overhead(),
                borrowed.rx_container_overhead(),
                owned.rx_container_overhead(),
                batch.rx_container_overhead(),
            ];
            let pre_pruned = [
                scalar.ofo_pruned_count(),
                borrowed.ofo_pruned_count(),
                owned.ofo_pruned_count(),
                batch.ofo_pruned_count(),
            ];

            let scalar_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                scalar.feed_per_segment(now, agg_seq, &payload, flags, tc, seg_size)
            }));
            let scalar_first_dsack = match scalar_res {
                Ok(d) => d,
                Err(payload_err) => {
                    let msg = payload_err
                        .downcast_ref::<String>()
                        .map(String::as_str)
                        .or_else(|| payload_err.downcast_ref::<&str>().copied())
                        .unwrap_or("<non-string panic>");
                    let cls = format!(
                        "Per-Segment internal panic (tight_mem={tight_mem} zero_wnd={zero_wnd_mode} closing_mode={closing_mode})"
                    );
                    *gro_violation_classes.entry(cls.clone()).or_default() += 1;
                    if gro_violation_classes[&cls] == 1 {
                        gro_violations.push(format!(
                            "{cls}: case={case} round={round} sack={sack} accecn={accecn} rcv_cap={rcv_cap} \
                             pre={snap_pre:?} pre_buf={} max_buf={} pre_ov={} agg_seq={agg_seq} \
                             agg_len={agg_len} seg_size={seg_size} flags={flags:#x} tc={tc} panic={msg}",
                            pre_buf[0],
                            scalar.max_buffer_bytes(),
                            pre_overhead[0],
                        ));
                    }
                    outcome = StreamOutcome::PressureEviction;
                    break;
                }
            };
            borrowed.feed_borrowed_gro(now, agg_seq, &payload, flags, tc, seg_size);
            owned.feed_owned_gro(now, agg_seq, &payload, flags, tc, seg_size);
            batch.feed_explicit_gro_batch(now, agg_seq, &payload, flags, tc, seg_size);

            // Strict zero-slack payload budget invariant across ALL 3 GRO modes whenever
            // `readable_before > 0`: ONLY actual net container overhead growth
            // `post_container_overhead.saturating_sub(pre_container_overhead)` (where
            // `container_overhead = storage - occupied`, so every payload byte cancels to 0)
            // is permitted — payload bytes MUST NEVER overshoot `max_buffer_bytes` (catches P1 #6
            // and the `1->0->1` `try_rmem_schedule` OOO reroot overshoot with zero slack!).
            for (idx, (name, h)) in [
                (1, ("Borrowed GRO", &borrowed)),
                (2, ("Owned GRO", &owned)),
                (3, ("Explicit GRO Batch", &batch)),
            ] {
                if pre_readable[idx] > 0 {
                    let post_ov = h.rx_container_overhead();
                    let net_container_growth = post_ov.saturating_sub(pre_overhead[idx]);
                    let allowed = h
                        .max_buffer_bytes()
                        .max(pre_buf[idx])
                        .saturating_add(net_container_growth);
                    if h.buffer_bytes() > allowed {
                        let cls = format!(
                            "{name} strict_payload_budget overshoot (ofo_pruned={} drop={})",
                            h.ofo_pruned_count() > pre_pruned[idx],
                            h.had_rmem_drop()
                        );
                        *gro_violation_classes.entry(cls.clone()).or_default() += 1;
                        if gro_violation_classes[&cls] == 1 {
                            gro_violations.push(format!(
                                "{cls}: case={case} round={round} used={} pre={} pre_ov={} \
                                 post_ov={post_ov} net_container_growth={net_container_growth} \
                                 > allowed={allowed} (max={}) ofo_pruned={} drops={} \
                                 agg_seq={agg_seq} agg_len={agg_len} seg_size={seg_size} \
                                 snap_pre={snap_pre:?} snap_post={:?}",
                                h.buffer_bytes(),
                                pre_buf[idx],
                                pre_overhead[idx],
                                h.max_buffer_bytes(),
                                h.ofo_pruned_count(),
                                h.had_rmem_drop(),
                                h.snapshot(),
                            ));
                        }
                    }
                }
            }

            let pressure_round = scalar.had_rmem_drop()
                || borrowed.had_rmem_drop()
                || owned.had_rmem_drop()
                || batch.had_rmem_drop()
                || scalar.ofo_pruned_count() > 0
                || borrowed.ofo_pruned_count() > 0
                || owned.ofo_pruned_count() > 0
                || batch.ofo_pruned_count() > 0;
            if pressure_round {
                outcome = StreamOutcome::PressureEviction;
            }

            let s_snap = scalar.snapshot();
            let b_snap = borrowed.snapshot();
            let o_snap = owned.snapshot();
            let g_snap = batch.snapshot();

            let mut snap_diverged = false;
            for (name, h, snap) in [
                ("Borrowed GRO", &borrowed, b_snap),
                ("Owned GRO", &owned, o_snap),
                ("Explicit GRO Batch", &batch, g_snap),
            ] {
                // Outside memory pressure: exact full state + rcv_wnd + AccECN equivalence.
                // Under memory pressure:
                // - When `same_inorder_advance` holds AND both paths performed identical OOO pruning,
                //   `state`, `rcv_nxt`, `readable_bytes`, `r_cep`, and `r_ceb` MUST match scalar.
                // - Even if GRO pruned MORE OOO than scalar (`h.ofo_pruned_count() > scalar.ofo_pruned_count()`),
                //   pruning additional OOO can only make MORE constituent segments newly acceptable,
                //   NEVER fewer — so `snap.r_cep < s_snap.r_cep || snap.r_ceb < s_snap.r_ceb` is
                //   unconditionally a bug (catches P2 #18!).
                let same_inorder_advance = snap.rcv_nxt != snap_pre.rcv_nxt
                    && snap.rcv_nxt == s_snap.rcv_nxt
                    && snap.readable_bytes == s_snap.readable_bytes;
                let same_prune_and_drop = h.ofo_pruned_count() == scalar.ofo_pruned_count()
                    && h.had_rmem_drop() == scalar.had_rmem_drop();
                if pressure_round {
                    if !same_inorder_advance {
                        continue;
                    }
                    // When OOO was pruned, GRO's larger `try_rmem_schedule` request can
                    // legitimately evict an overlapping OOO segment earlier than scalar, making a
                    // later constituent segment newly acceptable (`r_cep >= scalar.r_cep`), but it
                    // MUST NEVER under-count acceptable CE segments/bytes (`r_cep < scalar.r_cep`
                    // or `r_ceb < scalar.r_ceb` -> catches P2 #18!) or diverge in TCP state!
                    // When NO OOO was pruned on either path, `r_cep`/`r_ceb` must match exactly.
                    let no_prune = h.ofo_pruned_count() == pre_pruned[0]
                        && scalar.ofo_pruned_count() == pre_pruned[0];
                    let undercounted_ece =
                        snap.r_cep < s_snap.r_cep || snap.r_ceb < s_snap.r_ceb;
                    let exact_mismatch = snap.state != s_snap.state
                        || (no_prune && (snap.r_cep != s_snap.r_cep || snap.r_ceb != s_snap.r_ceb));
                    if exact_mismatch || undercounted_ece {
                        snap_diverged = true;
                        let cls = format!(
                            "{name} state_accecn divergence in pre_state={:?}->({:?}/{:?}) sack={sack} accecn={accecn} zero_wnd={zero_wnd_mode} pressure=true",
                            snap_pre.state, snap.state, s_snap.state
                        );
                        *gro_violation_classes.entry(cls.clone()).or_default() += 1;
                        if gro_violation_classes[&cls] == 1 {
                            gro_violations.push(format!(
                                "{cls}: case={case} round={round} closing_mode={closing_mode} rcv_cap={rcv_cap} \
                                 pre={snap_pre:?} agg_seq={agg_seq} agg_len={agg_len} seg_size={seg_size} \
                                 flags={flags:#x} tc={tc} ofo_pruned=({}/{}) drop=({}/{}) \
                                 got=({:?}, {}, {}, {}, {}) expected_scalar=({:?}, {}, {}, {}, {})",
                                h.ofo_pruned_count(),
                                scalar.ofo_pruned_count(),
                                h.had_rmem_drop(),
                                scalar.had_rmem_drop(),
                                snap.state,
                                snap.rcv_nxt,
                                snap.readable_bytes,
                                snap.r_cep,
                                snap.r_ceb,
                                s_snap.state,
                                s_snap.rcv_nxt,
                                s_snap.readable_bytes,
                                s_snap.r_cep,
                                s_snap.r_ceb,
                            ));
                        }
                    }
                    continue;
                }
                let lhs = (
                    snap.state,
                    snap.rcv_nxt,
                    snap.rcv_wnd,
                    snap.readable_bytes,
                    snap.r_cep,
                    snap.r_ceb,
                );
                let rhs = (
                    s_snap.state,
                    s_snap.rcv_nxt,
                    s_snap.rcv_wnd,
                    s_snap.readable_bytes,
                    s_snap.r_cep,
                    s_snap.r_ceb,
                );
                if lhs != rhs {
                    snap_diverged = true;
                    let cls = format!(
                        "{name} state_accecn divergence in pre_state={:?}->({:?}/{:?}) sack={sack} accecn={accecn} zero_wnd={zero_wnd_mode} pressure=false",
                        snap_pre.state, snap.state, s_snap.state
                    );
                    *gro_violation_classes.entry(cls.clone()).or_default() += 1;
                    if gro_violation_classes[&cls] == 1 {
                        gro_violations.push(format!(
                            "{cls}: case={case} round={round} closing_mode={closing_mode} rcv_cap={rcv_cap} \
                             pre={snap_pre:?} agg_seq={agg_seq} agg_len={agg_len} seg_size={seg_size} \
                             flags={flags:#x} tc={tc} got={lhs:?} expected_scalar={rhs:?} same_pd={same_prune_and_drop}"
                        ));
                    }
                }
            }

            // Compare emitted wire D-SACK blocks (RFC 2883 §4.2 first contiguous duplicate block):
            if sack && !pressure_round {
                for (name, d) in [
                    ("Borrowed GRO", borrowed.pending_dsack()),
                    ("Owned GRO", owned.pending_dsack()),
                ] {
                    if d != scalar_first_dsack {
                        let cls = format!(
                            "{name} wire_dsack mismatch in pre_state={:?} zero_wnd={zero_wnd_mode}",
                            snap_pre.state
                        );
                        *gro_violation_classes.entry(cls.clone()).or_default() += 1;
                        if gro_violation_classes[&cls] == 1 {
                            gro_violations.push(format!(
                                "{cls}: case={case} round={round} pre={snap_pre:?} agg_seq={agg_seq} \
                                 agg_len={agg_len} seg_size={seg_size} flags={flags:#x} \
                                 got={d:?} expected_scalar={scalar_first_dsack:?}"
                            ));
                        }
                    }
                }
            }
            if snap_diverged {
                break;
            }

            let s_ack = scalar.poll_ack_full(now + 1);
            let b_ack = borrowed.poll_ack_full(now + 1);
            let o_ack = owned.poll_ack_full(now + 1);
            let g_ack = batch.poll_ack_full(now + 1);
            for (name, h, snap, ack) in [
                ("Borrowed GRO", &borrowed, b_snap, b_ack),
                ("Owned GRO", &owned, o_snap, o_ack),
                ("Explicit GRO Batch", &batch, g_snap, g_ack),
            ] {
                let same_inorder_advance = snap.rcv_nxt != snap_pre.rcv_nxt
                    && snap.rcv_nxt == s_snap.rcv_nxt
                    && snap.readable_bytes == s_snap.readable_bytes;
                let same_prune_and_drop = h.ofo_pruned_count() == scalar.ofo_pruned_count()
                    && h.had_rmem_drop() == scalar.had_rmem_drop();
                if pressure_round
                    && !(same_inorder_advance && same_prune_and_drop
                        || (!same_inorder_advance
                            && snap.rcv_nxt == s_snap.rcv_nxt
                            && snap.readable_bytes == s_snap.readable_bytes
                            && h.rx_storage_and_rmem() == scalar.rx_storage_and_rmem()
                            && same_prune_and_drop))
                {
                    continue;
                }
                let no_prune = h.ofo_pruned_count() == pre_pruned[0]
                    && scalar.ofo_pruned_count() == pre_pruned[0];
                let got_wire = if pressure_round {
                    ack.map(|a| (a.ack, if no_prune { a.ace } else { 0 }, a.window == 0))
                } else {
                    ack.map(|a| (a.ack, a.ace, false))
                };
                let exp_wire = if pressure_round {
                    s_ack.map(|a| (a.ack, if no_prune { a.ace } else { 0 }, a.window == 0))
                } else {
                    s_ack.map(|a| (a.ack, a.ace, false))
                };
                if got_wire != exp_wire {
                    let cls = format!(
                        "{name} wire_ack mismatch in pre_state={:?} sack={sack} accecn={accecn} zero_wnd={zero_wnd_mode} pressure={pressure_round}",
                        snap_pre.state
                    );
                    *gro_violation_classes.entry(cls.clone()).or_default() += 1;
                    if gro_violation_classes[&cls] == 1 {
                        gro_violations.push(format!(
                            "{cls}: case={case} round={round} pre={snap_pre:?} agg_seq={agg_seq} \
                             agg_len={agg_len} seg_size={seg_size} flags={flags:#x} tc={tc} \
                             got={:?} expected_scalar={:?}",
                            ack.map(|a| (a.ack, a.ace, a.window)),
                            s_ack.map(|a| (a.ack, a.ace, a.window)),
                        ));
                    }
                }
            }
            if pressure_round {
                break;
            }
            // Per-segment SACK increments `RxQueue::report_debt` once per OOO constituent whereas
            // GRO coalesces the aggregate into a single `RxQueue::insert` report; drain any extra
            // identical-ACK `report_debt` ACKs from this round so they do not bleed into `round + 1`.
            if let Some(primary) = s_ack {
                for (name, h) in [
                    ("Per-Segment", &mut scalar),
                    ("Borrowed GRO", &mut borrowed),
                    ("Owned GRO", &mut owned),
                    ("Explicit GRO Batch", &mut batch),
                ] {
                    while let Some(extra) = h.poll_ack_full(now + 1) {
                        assert_eq!(
                            (extra.ack, extra.ace),
                            (primary.ack, primary.ace),
                            "Model #4 drained extra report_debt ACK diverged ({name}, case={case}, round={round})"
                        );
                    }
                }
            }
            now += 5;
        }

        match outcome {
            StreamOutcome::FullEquiv => {
                let s_bytes = scalar.read_all();
                assert_eq!(borrowed.read_all(), s_bytes, "case {case} Borrowed GRO payload bytes");
                assert_eq!(owned.read_all(), s_bytes, "case {case} Owned GRO payload bytes");
                assert_eq!(batch.read_all(), s_bytes, "case {case} Explicit GRO Batch payload bytes");
                full_4mode_equiv += 1;
            }
            StreamOutcome::PressureEviction => {
                pressure_eviction_checked += 1;
            }
            StreamOutcome::RwndDivergedEarlyStop => {
                // Still verify byte-for-byte equivalence of all round-0 admitted data!
                let s_bytes = scalar.read_all();
                assert_eq!(borrowed.read_all(), s_bytes, "case {case} early-stop Borrowed payload");
                assert_eq!(owned.read_all(), s_bytes, "case {case} early-stop Owned payload");
                assert_eq!(batch.read_all(), s_bytes, "case {case} early-stop Batch payload");
                rwnd_diverged_early_stop += 1;
            }
        }
    }
    assert_eq!(
        full_4mode_equiv + pressure_eviction_checked + rwnd_diverged_early_stop,
        target_cases,
        "Model #4 GRO accounting must sum to exact target_cases with 0 hidden streams"
    );
    eprintln!(
        "[Model #4 GRO Differential] full_4mode_equiv={full_4mode_equiv} + \
         pressure_eviction_checked={pressure_eviction_checked} + \
         rwnd_diverged_early_stop={rwnd_diverged_early_stop} == {target_cases} total \
         (zero_window_cases={zero_window_cases}, closing_state_cases={closing_state_cases}, \
         wire_ack_violation_classes={gro_violation_classes:?})"
    );
    for (i, v) in gro_violations.iter().take(16).enumerate() {
        eprintln!("  [Model #4 RED #{i}] {v}");
    }
    assert!(
        gro_violations.is_empty(),
        "Model #4 GRO Differential found {} violation class(es) (first: {})",
        gro_violations.len(),
        gro_violations[0]
    );
    assert!(full_4mode_equiv >= 1200, "expected >= 1200 full 4-mode equivalence streams");
    assert!(pressure_eviction_checked >= 200, "expected >= 200 tight-budget pressure trials");
    assert!(zero_window_cases >= 100, "expected >= 100 zero-window GRO trials");
    assert!(closing_state_cases >= 300, "expected >= 300 closing-state GRO trials");
}

// =============================================================================
// Model #8: PTB Deferred Replay / TFO SYN Re-poll / F-RTO Discard PMTU Invariants
// =============================================================================

#[test]
fn stateright_model8_ptb_zero_mtu_deferred_replay() {
    // Invariant #21: Zero-MTU PTB correlated BEFORE a shorter option-bearing retransmit
    // commits MUST preserve the originally correlated full 1460B span on deferred replay
    // (both when original 1500B was evicted and when original sits behind wrapped slot 0!).
    for evict_original in [true, false] {
        let ((orig_start, orig_end), pending, max_repaired_off) =
            PtbReservationOracle::zero_mtu_deferred_replay_after_shorter_retx(evict_original);
        assert_eq!(
            orig_end.wrapping_sub(orig_start),
            1460,
            "evict={evict_original}: initial correlated span must be full 1460B"
        );
        assert_eq!(
            pending, 12,
            "P2 #21 (evict={evict_original}): deferred zero-MTU PTB replay MUST preserve full \
             1460B span and mark the unrepaired final 12 bytes [1448, 1460) (got pending={pending})"
        );
        assert_eq!(
            max_repaired_off, 1460,
            "P2 #21 (evict={evict_original}): PTB repair output must reach offset 1460"
        );
    }
}

#[test]
fn stateright_model8_tfo_syn_repoll_pmtu_record() {
    // Invariant #22: Re-polled TFO SYN (800B early data) PMTU sent record MUST match direct
    // commit identically (`ISS .. ISS + 1 + 800`, NEVER `ISS + 1 .. ISS + 801`)!
    let (iss_direct, ip_direct, rec_direct, span_direct) =
        PtbReservationOracle::tfo_syn_pmtu_record(false);
    let (iss_repoll, ip_repoll, rec_repoll, span_repoll) =
        PtbReservationOracle::tfo_syn_pmtu_record(true);
    assert_eq!(ip_direct, ip_repoll);
    assert_eq!(
        rec_direct,
        vec![(iss_direct, iss_direct.wrapping_add(801), ip_direct, 20)],
        "direct TFO SYN PMTU record must be [ISS, ISS+801)"
    );
    assert!(
        rec_repoll
            .iter()
            .all(|&(s, e, sz, h)| s == iss_repoll && e == iss_repoll.wrapping_add(801) && sz == ip_repoll && h == 20),
        "P2 #22: re-polled TFO SYN PMTU sent record MUST NOT shift by +1 seq \
         (iss={iss_repoll}, records={rec_repoll:?})"
    );
    assert_eq!(span_direct, Some((iss_direct, iss_direct.wrapping_add(801))));
    assert_eq!(span_repoll, Some((iss_repoll, iss_repoll.wrapping_add(801))));
}

#[test]
fn stateright_model8_frto_probe_synthetic_discard_pmtu() {
    // Invariant #23: Synthetically discarded F-RTO Step-2 probe MUST NOT enter PMTU sent
    // history and a PTB quoting the never-transmitted probe MUST be rejected!
    let (probe_seq, probe_ip_len, matching_records, ptb_accepted) =
        PtbReservationOracle::frto_probe_synthetic_discard_pmtu();
    assert!(
        matching_records.is_empty(),
        "P3 #23: synthetically discarded F-RTO probe ({probe_seq}, {probe_ip_len}B) MUST NOT \
         enter PMTU sent history (found {matching_records:?})"
    );
    assert!(
        !ptb_accepted,
        "P3 #23: PTB quoting a synthetically discarded F-RTO probe MUST be rejected"
    );
}

#[test]
fn stateright_model8_accepted_reservation_never_loops_output_too_small() {
    // Universal reservation budget invariant:
    // Once `Endpoint::enable_output_reservations_with_packet_bytes(1, cap, None)`
    // returns `Ok(())`, driving handshake, in-order data (with CE marks for ECN/AccECN),
    // 1..=4 disjoint OOO segments (SACK blocks), duplicate segments (D-SACK), piggybacked
    // data+ACK, retransmit, and FIN MUST NEVER fail with `OutputTooSmall` or
    // `ReservationMtuTooSmall` and MUST keep every emitted packet <= `cap`!
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    enum EcnMode {
        Off,
        Classic,
        AccEcn,
    }
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    enum Role {
        Active,
        Passive,
    }

    let drain_peer = |ep: &mut Endpoint, now: u64| -> Vec<(IpMetadata, u8, Vec<u8>)> {
        let mut out = Vec::new();
        let mut buf = [0u8; 2048];
        for _ in 0..16 {
            let Some(p) = ep.poll_transmit(now, &mut buf, 16).unwrap().packet else {
                break;
            };
            out.push((p.ip, p.ecn, buf[..p.len].to_vec()));
        }
        out
    };

    let poll_dut = |dut: &mut Endpoint,
                    id: ConnectionId,
                    now: u64,
                    cap: usize,
                    phase: &str|
     -> Result<Vec<(IpMetadata, u8, Vec<u8>)>, String> {
        let mut out = Vec::new();
        let mut buf = [0u8; 2048];
        for step in 0..16 {
            match dut.poll_reserved_transmit_for(now, id, &mut buf, 16) {
                Ok((poll, tok)) => {
                    let Some(pkt) = poll.packet else {
                        break;
                    };
                    if pkt.len > cap {
                        let _ = dut.accept_transmit(now, tok.unwrap());
                        return Err(format!(
                            "packet_len={} exceeded accepted cap={cap} at {phase} step={step}",
                            pkt.len
                        ));
                    }
                    let raw = buf[..pkt.len].to_vec();
                    let ok = dut
                        .accept_transmit(now, tok.unwrap())
                        .map_err(|e| format!("accept_transmit failed at {phase}: {e:?}"))?;
                    if !ok {
                        return Err(format!("accept_transmit returned false at {phase}"));
                    }
                    out.push((pkt.ip, pkt.ecn, raw));
                }
                Err(EndpointError::Connection(Error::OutputTooSmall)) => {
                    return Err(format!("OutputTooSmall at {phase} (cap={cap}, step={step})"));
                }
                Err(EndpointError::ReservationMtuTooSmall) => {
                    return Err(format!(
                        "ReservationMtuTooSmall at {phase} (cap={cap}, step={step})"
                    ));
                }
                Err(e) => {
                    return Err(format!("unexpected error {e:?} at {phase} (cap={cap})"));
                }
            }
        }
        Ok(out)
    };

    let mss_values = [8u16, 12, 20, 40, 64, 128, 536, 1000, 1460];
    let mut tested = 0usize;
    let mut violations: Vec<String> = Vec::new();
    let mut violation_classes: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();

    for &mss in &mss_values {
        for sack in [false, true] {
            for timestamps in [false, true] {
                for ecn_mode in [EcnMode::Off, EcnMode::Classic, EcnMode::AccEcn] {
                    for tfo in [false, true] {
                        for role in [Role::Active, Role::Passive] {
                            let dut_cfg = ConnectionConfig {
                                mss,
                                sack,
                                timestamps,
                                ecn: ecn_mode != EcnMode::Off,
                                ecn_initiate: ecn_mode != EcnMode::Off,
                                accecn: ecn_mode == EcnMode::AccEcn,
                                nagle: false,
                                delayed_ack_us: 0,
                                adaptive_ack: false,
                                send_capacity: 65_536,
                                receive_capacity: 65_536,
                                ..ConnectionConfig::default()
                            };
                            let peer_cfg = ConnectionConfig {
                                mss: 1460,
                                ..dut_cfg.clone()
                            };
                            // Probe smallest `cap` accepted by public `enable_output_reservations_with_packet_bytes`!
                            let mut min_accepted = None;
                            for probe_cap in 20usize..=80 {
                                let Ok(mut ep) = Endpoint::new(
                                    EndpointConfig {
                                        max_connections: 4,
                                        max_listeners: 2,
                                        connection: dut_cfg.clone(),
                                        ..EndpointConfig::default()
                                    },
                                    [0x61; 32],
                                    1000,
                                    |_| true,
                                ) else {
                                    break;
                                };
                                if tfo && ep.enable_fast_open().is_err() {
                                    break;
                                }
                                if ep
                                    .enable_output_reservations_with_packet_bytes(1, probe_cap, None)
                                    .is_ok()
                                {
                                    min_accepted = Some(probe_cap);
                                    break;
                                }
                            }
                            let Some(min_cap) = min_accepted else {
                                continue;
                            };

                            let mut caps = vec![
                                min_cap,
                                min_cap + 1,
                                min_cap + 4,
                                min_cap + 8,
                                40,
                                48,
                                52,
                                60,
                                64,
                            ];
                            caps.retain(|&c| c >= min_cap && c <= 64);
                            caps.sort_unstable();
                            caps.dedup();

                            for cap in caps {
                                tested += 1;
                                let cli_addr = SocketAddr::new(
                                    IpAddr::V4(Ipv4Addr::new(10, 80, 0, 1)),
                                    47000,
                                );
                                let srv_addr = SocketAddr::new(
                                    IpAddr::V4(Ipv4Addr::new(10, 80, 0, 2)),
                                    8088,
                                );
                                let mut dut = Endpoint::new(
                                    EndpointConfig {
                                        max_connections: 4,
                                        max_listeners: 2,
                                        connection: dut_cfg.clone(),
                                        ..EndpointConfig::default()
                                    },
                                    [0x62; 32],
                                    1000,
                                    |_| true,
                                )
                                .unwrap();
                                if tfo {
                                    dut.enable_fast_open().unwrap();
                                }
                                dut.enable_output_reservations_with_packet_bytes(1, cap, None)
                                    .unwrap();

                                let mut peer = Endpoint::new(
                                    EndpointConfig {
                                        max_connections: 4,
                                        max_listeners: 2,
                                        connection: peer_cfg.clone(),
                                        ..EndpointConfig::default()
                                    },
                                    [0x63; 32],
                                    1000,
                                    |_| true,
                                )
                                .unwrap();
                                if tfo {
                                    peer.enable_fast_open().unwrap();
                                }

                                let res: Result<(), String> = (|| {
                                    let mut now = 1000u64;
                                    let (dut_id, peer_id) = match role {
                                        Role::Active => {
                                            let l = peer.listen(srv_addr, 4).unwrap();
                                            if tfo {
                                                peer.set_listener_fast_open(l, 4).unwrap();
                                            }
                                            let cid = if tfo {
                                                dut.connect_fast_open(now, cli_addr, srv_addr, b"")
                                                    .unwrap()
                                                    .0
                                            } else {
                                                dut.connect(now, cli_addr, srv_addr).unwrap()
                                            };
                                            for (ip, ecn, raw) in
                                                poll_dut(&mut dut, cid, now, cap, "active_syn")?
                                            {
                                                now += 10;
                                                peer.input_with_traffic_class(now, ip, ecn, &raw)
                                                    .unwrap();
                                            }
                                            for (ip, ecn, raw) in drain_peer(&mut peer, now) {
                                                now += 10;
                                                dut.input_with_traffic_class(now, ip, ecn, &raw)
                                                    .unwrap();
                                            }
                                            for (ip, ecn, raw) in
                                                poll_dut(&mut dut, cid, now, cap, "active_ack3")?
                                            {
                                                now += 10;
                                                peer.input_with_traffic_class(now, ip, ecn, &raw)
                                                    .unwrap();
                                            }
                                            let pid = peer.accept(l).map_err(|e| {
                                                format!("peer accept failed after active handshake: {e:?}")
                                            })?;
                                            (cid, pid)
                                        }
                                        Role::Passive => {
                                            let l = dut.listen(srv_addr, 4).unwrap();
                                            if tfo {
                                                dut.set_listener_fast_open(l, 4).unwrap();
                                            }
                                            let pid = if tfo {
                                                peer.connect_fast_open(now, cli_addr, srv_addr, b"")
                                                    .unwrap()
                                                    .0
                                            } else {
                                                peer.connect(now, cli_addr, srv_addr).unwrap()
                                            };
                                            for (ip, ecn, raw) in drain_peer(&mut peer, now) {
                                                now += 10;
                                                dut.input_with_traffic_class(now, ip, ecn, &raw)
                                                    .unwrap();
                                            }
                                            // Poll SYN-ACK via `poll_reserved_transmit`!
                                            let mut buf = [0u8; 2048];
                                            for step in 0..4 {
                                                match dut.poll_reserved_transmit(now, &mut buf, 16) {
                                                    Ok((poll, tok)) => {
                                                        let Some(pkt) = poll.packet else {
                                                            break;
                                                        };
                                                        if pkt.len > cap {
                                                            let _ = dut.accept_transmit(now, tok.unwrap());
                                                            return Err(format!(
                                                                "passive_synack len={} > cap={cap}",
                                                                pkt.len
                                                            ));
                                                        }
                                                        let raw = buf[..pkt.len].to_vec();
                                                        dut.accept_transmit(now, tok.unwrap()).unwrap();
                                                        now += 10;
                                                        peer.input_with_traffic_class(
                                                            now, pkt.ip, pkt.ecn, &raw,
                                                        )
                                                        .unwrap();
                                                    }
                                                    Err(EndpointError::Connection(
                                                        Error::OutputTooSmall,
                                                    )) => {
                                                        return Err(format!(
                                                            "OutputTooSmall at passive_synack (cap={cap}, step={step})"
                                                        ));
                                                    }
                                                    Err(EndpointError::ReservationMtuTooSmall) => {
                                                        return Err(format!(
                                                            "ReservationMtuTooSmall at passive_synack (cap={cap})"
                                                        ));
                                                    }
                                                    Err(e) => {
                                                        return Err(format!(
                                                            "passive_synack err {e:?}"
                                                        ));
                                                    }
                                                }
                                            }
                                            for (ip, ecn, raw) in drain_peer(&mut peer, now) {
                                                now += 10;
                                                dut.input_with_traffic_class(now, ip, ecn, &raw)
                                                    .unwrap();
                                            }
                                            let cid = dut.accept(l).map_err(|e| {
                                                format!("dut accept failed after passive handshake: {e:?}")
                                            })?;
                                            (cid, pid)
                                        }
                                    };

                                    // Phase 1b: Clean established write (NO OOO/SACK pending — exercises
                                    // BOTH public reserved transmit APIs: `offer_fresh_transmit` AND
                                    // `poll_reserved_transmit_for` under accepted `cap`!).
                                    let clean_len = usize::from(mss).min(64).max(1);
                                    dut.write(dut_id, &vec![0x5A; clean_len]).unwrap();
                                    now += 10;
                                    {
                                        let mut fresh_buf = [0u8; 2048];
                                        match dut.offer_fresh_transmit(
                                            now,
                                            dut_id,
                                            &mut fresh_buf,
                                            0,
                                            false,
                                            |_| None,
                                        ) {
                                            Ok(FreshPoll::Reserved { attempt, .. }) => {
                                                // Reject so `poll_dut` below delivers it cleanly to peer.
                                                dut.reject_unsubmitted(attempt).map_err(|e| {
                                                    format!("reject_unsubmitted after offer_fresh failed: {e:?}")
                                                })?;
                                            }
                                            Ok(FreshPoll::Unavailable | FreshPoll::Empty { .. }) => {}
                                            Ok(FreshPoll::Submitted { .. }) => {}
                                            Err(EndpointError::Connection(
                                                Error::OutputTooSmall,
                                            )) => {
                                                return Err(format!(
                                                    "OutputTooSmall at offer_fresh_transmit (cap={cap}, clean_len={clean_len})"
                                                ));
                                            }
                                            Err(EndpointError::ReservationMtuTooSmall) => {
                                                return Err(format!(
                                                    "ReservationMtuTooSmall at offer_fresh_transmit (cap={cap}, clean_len={clean_len})"
                                                ));
                                            }
                                            Err(e) => {
                                                return Err(format!(
                                                    "unexpected error {e:?} at offer_fresh_transmit (cap={cap})"
                                                ));
                                            }
                                        }
                                    }
                                    for (ip, ecn, raw) in
                                        poll_dut(&mut dut, dut_id, now, cap, "clean_established_write")?
                                    {
                                        peer.input_with_traffic_class(now + 5, ip, ecn, &raw)
                                            .unwrap();
                                    }
                                    for (ip, ecn, raw) in drain_peer(&mut peer, now + 10) {
                                        now += 10;
                                        dut.input_with_traffic_class(now, ip, ecn, &raw).unwrap();
                                    }

                                    // Phase 2: Peer sends 9 small segments (16B each).
                                    // Deliver seg 0 (in-order, CE-marked if ECN), then segs 2, 4, 6, 8
                                    // (4 disjoint OOO runs -> 4 SACK blocks!), then dup seg 0 (D-SACK + SACK!).
                                    let mut peer_pkts = Vec::new();
                                    for k in 0..9u8 {
                                        peer.write(peer_id, &[k.wrapping_add(1); 16]).unwrap();
                                        now += 10;
                                        peer_pkts.extend(drain_peer(&mut peer, now));
                                    }
                                    if peer_pkts.len() >= 9 {
                                        // In-order seg 0 (CE marked if ECN!)
                                        let (ip0, mut ecn0, ref raw0) = peer_pkts[0];
                                        if ecn_mode != EcnMode::Off && (ecn0 & 0x03) != 0 {
                                            ecn0 = 0x03;
                                        }
                                        now += 10;
                                        dut.input_with_traffic_class(now, ip0, ecn0, raw0).unwrap();
                                        for (ip, ecn, raw) in
                                            poll_dut(&mut dut, dut_id, now, cap, "inorder_ack")?
                                        {
                                            peer.input_with_traffic_class(now + 5, ip, ecn, &raw)
                                                .unwrap();
                                        }

                                        // 4 disjoint OOO runs -> triggers 1, 2, 3, 4 SACK blocks!
                                        for (idx, &seg_i) in [2usize, 4, 6, 8].iter().enumerate() {
                                            let (ip, mut ecn, ref raw) = peer_pkts[seg_i];
                                            if ecn_mode != EcnMode::Off && (ecn & 0x03) != 0 {
                                                ecn = 0x03;
                                            }
                                            now += 10;
                                            dut.input_with_traffic_class(now, ip, ecn, raw).unwrap();
                                            for (oip, oecn, oraw) in poll_dut(
                                                &mut dut,
                                                dut_id,
                                                now,
                                                cap,
                                                &format!("ooo_sack_{}", idx + 1),
                                            )? {
                                                peer.input_with_traffic_class(
                                                    now + 5, oip, oecn, &oraw,
                                                )
                                                .unwrap();
                                            }
                                        }

                                        // Duplicate seg 0 -> triggers D-SACK + existing SACK blocks!
                                        now += 10;
                                        dut.input_with_traffic_class(now, ip0, ecn0, raw0).unwrap();
                                        for (ip, ecn, raw) in
                                            poll_dut(&mut dut, dut_id, now, cap, "dsack_plus_sack")?
                                        {
                                            peer.input_with_traffic_class(now + 5, ip, ecn, &raw)
                                                .unwrap();
                                        }
                                    }

                                    // Phase 3: DUT writes data while SACK/D-SACK/AccECN/TS options are
                                    // SIMULTANEOUSLY pending on the same transmit under tight `cap`!
                                    if peer_pkts.len() >= 9 {
                                        // Feed fresh OOO + dup + CE BEFORE polling so SACK + D-SACK + AccECN
                                        // options must coexist with queued data on the exact same poll!
                                        let (ip0, mut ecn0, ref raw0) = peer_pkts[0];
                                        if ecn_mode != EcnMode::Off && (ecn0 & 0x03) != 0 {
                                            ecn0 = 0x03;
                                        }
                                        now += 10;
                                        dut.input_with_traffic_class(now, ip0, ecn0, raw0).unwrap();
                                    }
                                    dut.write(dut_id, &[0xAB; 64]).unwrap();
                                    now += 10;
                                    let _data_pkts =
                                        poll_dut(&mut dut, dut_id, now, cap, "simultaneous_data_and_options")?;

                                    // Also test polling with an exact `cap`-sized caller output buffer!
                                    dut.write(dut_id, &[0xCD; 16]).unwrap();
                                    if peer_pkts.len() >= 9 {
                                        let (ip2, mut ecn2, ref raw2) = peer_pkts[2];
                                        if ecn_mode != EcnMode::Off && (ecn2 & 0x03) != 0 {
                                            ecn2 = 0x03;
                                        }
                                        now += 10;
                                        dut.input_with_traffic_class(now, ip2, ecn2, raw2).unwrap();
                                    }
                                    now += 10;
                                    {
                                        let mut exact_buf = vec![0u8; cap];
                                        match dut.poll_reserved_transmit_for(
                                            now,
                                            dut_id,
                                            &mut exact_buf,
                                            16,
                                        ) {
                                            Ok((poll, tok)) => {
                                                if let Some(t) = tok {
                                                    let _ = dut.accept_transmit(now, t);
                                                }
                                                let _ = poll;
                                            }
                                            Err(EndpointError::Connection(
                                                Error::OutputTooSmall,
                                            )) => {
                                                return Err(format!(
                                                    "OutputTooSmall at exact_cap_buf_poll (cap={cap})"
                                                ));
                                            }
                                            Err(EndpointError::ReservationMtuTooSmall) => {
                                                return Err(format!(
                                                    "ReservationMtuTooSmall at exact_cap_buf_poll (cap={cap})"
                                                ));
                                            }
                                            Err(e) => {
                                                return Err(format!(
                                                    "unexpected error {e:?} at exact_cap_buf_poll"
                                                ));
                                            }
                                        }
                                    }
                                    let _ = poll_dut(&mut dut, dut_id, now, cap, "drain_after_exact_cap")?;

                                    // Phase 4: RTO retransmit under tight cap!
                                    if let Some(dl) = dut.next_deadline() {
                                        if dl.saturating_sub(now) <= 5_000_000 {
                                            now = dl;
                                            dut.on_timeout(now, 8).unwrap();
                                            let _ = poll_dut(
                                                &mut dut,
                                                dut_id,
                                                now,
                                                cap,
                                                "rto_retransmit",
                                            )?;
                                        }
                                    }

                                    // Phase 5: FIN under tight cap!
                                    let _ = dut.shutdown(dut_id);
                                    now += 10;
                                    let _ = poll_dut(&mut dut, dut_id, now, cap, "fin_transmit")?;
                                    Ok(())
                                })();

                                if let Err(err) = res {
                                    let key = format!(
                                        "sack={sack} ts={timestamps} ecn={ecn_mode:?} tfo={tfo} role={role:?} phase={}",
                                        err.split(" (").next().unwrap_or(&err)
                                    );
                                    *violation_classes.entry(key.clone()).or_default() += 1;
                                    if violation_classes[&key] == 1 {
                                        violations.push(format!(
                                            "mss={mss} min_cap={min_cap} cap={cap} sack={sack} \
                                             ts={timestamps} ecn={ecn_mode:?} tfo={tfo} role={role:?}: {err}"
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Also verify shared-output reserved transmit (`poll_reserved_transmit_shared_for`)
    // with caller header buffer `out.len() = min_cap..=56` under OOO SACK blocks + TS + AccECN:
    for sack in [false, true] {
        for timestamps in [false, true] {
            for ecn_mode in [EcnMode::Off, EcnMode::AccEcn] {
                let dut_cfg = ConnectionConfig {
                    mss: 1460,
                    sack,
                    timestamps,
                    ecn: ecn_mode != EcnMode::Off,
                    ecn_initiate: ecn_mode != EcnMode::Off,
                    accecn: ecn_mode == EcnMode::AccEcn,
                    nagle: false,
                    delayed_ack_us: 0,
                    adaptive_ack: false,
                    send_capacity: 65_536,
                    receive_capacity: 65_536,
                    ..ConnectionConfig::default()
                };
                let min_cap = match (timestamps, sack) {
                    (true, true) => 44usize,
                    (true, false) => 40,
                    (false, true) => 32,
                    (false, false) => 28,
                };
                for hdr_cap in [min_cap, min_cap + 4, 48, 56] {
                    if hdr_cap < min_cap {
                        continue;
                    }
                    tested += 1;
                    let cli_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 81, 0, 1)), 47100);
                    let srv_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 81, 0, 2)), 8089);
                    let mut dut = Endpoint::new(
                        EndpointConfig {
                            max_connections: 4,
                            max_listeners: 2,
                            connection: dut_cfg.clone(),
                            ..EndpointConfig::default()
                        },
                        [0x64; 32],
                        1000,
                        |_| true,
                    )
                    .unwrap();
                    dut.enable_output_reservations().unwrap();
                    dut.enable_shared_output(8).unwrap();
                    let mut peer = Endpoint::new(
                        EndpointConfig {
                            max_connections: 4,
                            max_listeners: 2,
                            connection: dut_cfg.clone(),
                            ..EndpointConfig::default()
                        },
                        [0x65; 32],
                        1000,
                        |_| true,
                    )
                    .unwrap();
                    let mut now = 1000u64;
                    let l = peer.listen(srv_addr, 4).unwrap();
                    let dut_id = dut.connect(now, cli_addr, srv_addr).unwrap();
                    for (ip, ecn, raw) in poll_dut(&mut dut, dut_id, now, 2048, "shared_syn").unwrap() {
                        now += 10;
                        peer.input_with_traffic_class(now, ip, ecn, &raw).unwrap();
                    }
                    for (ip, ecn, raw) in drain_peer(&mut peer, now) {
                        now += 10;
                        dut.input_with_traffic_class(now, ip, ecn, &raw).unwrap();
                    }
                    for (ip, ecn, raw) in poll_dut(&mut dut, dut_id, now, 2048, "shared_ack3").unwrap() {
                        now += 10;
                        peer.input_with_traffic_class(now, ip, ecn, &raw).unwrap();
                    }
                    let peer_id = peer.accept(l).unwrap();
                    // Peer sends 9 segments; feed 4 disjoint OOO segments to create 4 SACK blocks!
                    let mut peer_pkts = Vec::new();
                    for k in 0..9u8 {
                        peer.write(peer_id, &[k.wrapping_add(1); 16]).unwrap();
                        now += 10;
                        peer_pkts.extend(drain_peer(&mut peer, now));
                    }
                    for &seg_i in &[2usize, 4, 6, 8] {
                        let (ip, mut ecn, ref raw) = peer_pkts[seg_i];
                        if ecn_mode != EcnMode::Off && (ecn & 0x03) != 0 {
                            ecn = 0x03;
                        }
                        now += 10;
                        dut.input_with_traffic_class(now, ip, ecn, raw).unwrap();
                    }
                    dut.write(dut_id, &[0xEE; 64]).unwrap();
                    now += 10;
                    let mut hdr_buf = vec![0u8; hdr_cap];
                    let mut payloads = Vec::with_capacity(8);
                    match dut.poll_reserved_transmit_shared_for(
                        now,
                        dut_id,
                        &mut hdr_buf,
                        &mut payloads,
                        16,
                    ) {
                        Ok((_, tok)) => {
                            if let Some(t) = tok {
                                let _ = dut.accept_transmit(now, t);
                            }
                        }
                        Err(EndpointError::Connection(Error::OutputTooSmall)) => {
                            let key = format!(
                                "sack={sack} ts={timestamps} ecn={ecn_mode:?} shared=true phase=OutputTooSmall at poll_reserved_transmit_shared_for"
                            );
                            *violation_classes.entry(key.clone()).or_default() += 1;
                            if violation_classes[&key] == 1 {
                                violations.push(format!(
                                    "mss=1460 min_cap={min_cap} hdr_cap={hdr_cap} sack={sack} \
                                     ts={timestamps} ecn={ecn_mode:?} shared=true: OutputTooSmall at poll_reserved_transmit_shared_for (hdr_cap={hdr_cap})"
                                ));
                            }
                        }
                        Err(e) => {
                            let key = format!("shared_err={e:?}");
                            *violation_classes.entry(key.clone()).or_default() += 1;
                            if violation_classes[&key] == 1 {
                                violations.push(format!("shared unexpected err: {e:?}"));
                            }
                        }
                    }
                }
            }
        }
    }

    eprintln!(
        "[Model #8a Accepted Reservation Output Budget] tested={tested} distinct_classes={} total_failures={}",
        violation_classes.len(),
        violation_classes.values().sum::<usize>()
    );
    for (i, v) in violations.iter().enumerate() {
        eprintln!("  [RED #{i}] {v}");
    }
    assert!(
        violations.is_empty(),
        "Accepted reservation output budget invariant violated in {} distinct config classes (first: {})",
        violations.len(),
        violations[0]
    );
}

#[test]
fn stateright_model8_repolled_reservation_pmtud_equivalence() {
    // Universal reservation-vs-PMTU equivalence invariant across ALL segment kinds:
    //   1. `Reject + Re-poll` (and `Double Reject + Re-poll`) before commit MUST emit the
    //      exact same wire segment AND record the EXACT SAME PMTU sent history
    //      (`quoted_segment` at `seq` AND `seq + 1`) as `DirectCommit`!
    //   2. If a PMTU record IS present, its `(start, end)` MUST equal `[seq, seq + seq_len)`.
    //   3. `SyntheticDiscard` (`discard_unsubmitted`) on a never-previously-sent segment MUST
    //      record NOTHING in PMTU sent history and MUST reject a PTB quoting that segment!
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    enum SegKind {
        PlainSyn,
        TfoSynWithData,
        PayloadlessSynAck,
        TfoSynAckPayloadless,
        TfoSynAckWithData,
        DataSegment,
        FastRetransmit,
        RtoRetransmit,
        FrtoStep2Probe,
        PureFin,
        DataPlusFin,
        PureAck,
    }

    let drain_ep = |ep: &mut Endpoint, now: u64| -> Vec<(IpMetadata, u8, Vec<u8>)> {
        let mut out = Vec::new();
        let mut buf = [0u8; 2048];
        for _ in 0..16 {
            let Some(p) = ep.poll_transmit(now, &mut buf, 16).unwrap().packet else {
                break;
            };
            out.push((p.ip, p.ecn, buf[..p.len].to_vec()));
        }
        out
    };

    let build_ready_pair =
        |kind: SegKind, timestamps: bool, ipv6: bool| -> (Endpoint, ConnectionId, Tuple, u64, u16, bool) {
            let (cli_ip, srv_ip, ip_hdr_len): (IpAddr, IpAddr, u16) = if ipv6 {
                (
                    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
                    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)),
                    40,
                )
            } else {
                (
                    IpAddr::V4(Ipv4Addr::new(10, 90, 0, 1)),
                    IpAddr::V4(Ipv4Addr::new(10, 90, 0, 2)),
                    20,
                )
            };
            let cli_addr = SocketAddr::new(cli_ip, 48001);
            let cli_addr2 = SocketAddr::new(cli_ip, 48002);
            let srv_addr = SocketAddr::new(srv_ip, 8090);
            let mss = if ipv6 { 1440 } else { 1460 };
            let cfg_dut = ConnectionConfig {
                pmtud: Some(PmtudConfig {
                    initial_search_low: Some(1500),
                    ..PmtudConfig::new(1500)
                }),
                mss,
                timestamps,
                sack: true,
                rack: false,
                frto: matches!(kind, SegKind::FrtoStep2Probe),
                dsack_undo: false,
                tlp: false,
                nagle: false,
                fast_open_early_response: matches!(kind, SegKind::TfoSynAckWithData),
                delayed_ack_us: 0,
                adaptive_ack: false,
                initial_window: InitialWindow::Iw10,
                send_capacity: 65_536,
                receive_capacity: 65_536,
                ..ConnectionConfig::default()
            };
            let cfg_peer = ConnectionConfig {
                pmtud: None,
                ..cfg_dut.clone()
            };
            let mk_ep = |cfg: ConnectionConfig, seed: u8, tfo: bool, res: bool| -> Endpoint {
                let mut ep = Endpoint::new(
                    EndpointConfig {
                        max_connections: 8,
                        max_listeners: 2,
                        connection: cfg,
                        ..EndpointConfig::default()
                    },
                    [seed; 32],
                    0,
                    |_| true,
                )
                .unwrap();
                if tfo {
                    ep.enable_fast_open().unwrap();
                }
                if res {
                    ep.enable_output_reservations().unwrap();
                }
                ep
            };

            let tfo_needed = matches!(
                kind,
                SegKind::TfoSynWithData | SegKind::TfoSynAckPayloadless | SegKind::TfoSynAckWithData
            );
            let mut out = [0u8; 2048];

            match kind {
                SegKind::PlainSyn => {
                    let mut dut = mk_ep(cfg_dut, 0x81, false, true);
                    let cid = dut.connect(10, cli_addr, srv_addr).unwrap();
                    (dut, cid, Tuple { local: cli_addr, remote: srv_addr }, 10, ip_hdr_len, true)
                }
                SegKind::TfoSynWithData => {
                    let mut dut = mk_ep(cfg_dut, 0x82, true, true);
                    let mut peer = mk_ep(cfg_peer, 0x83, true, false);
                    let l = peer.listen(srv_addr, 8).unwrap();
                    peer.set_listener_fast_open(l, 8).unwrap();
                    // Prime TFO cookie on conn 1.
                    let (c1, _) = dut.connect_fast_open(10, cli_addr, srv_addr, b"prime").unwrap();
                    let (p0, t0) = dut.poll_reserved_transmit_for(10, c1, &mut out, 8).unwrap();
                    let raw0 = out[..p0.packet.unwrap().len].to_vec();
                    assert!(dut.accept_transmit(10, t0.unwrap()).unwrap());
                    peer.input(11, p0.packet.unwrap().ip, &raw0).unwrap();
                    for (ip, ecn, raw) in drain_ep(&mut peer, 11) {
                        dut.input_with_traffic_class(12, ip, ecn, &raw).unwrap();
                    }
                    let (c2, accepted) = dut
                        .connect_fast_open(100, cli_addr2, srv_addr, &vec![0x77; 800])
                        .unwrap();
                    assert_eq!(accepted, 800);
                    (dut, c2, Tuple { local: cli_addr2, remote: srv_addr }, 100, ip_hdr_len, true)
                }
                SegKind::PayloadlessSynAck => {
                    let mut dut = mk_ep(cfg_dut, 0x84, false, true);
                    let mut peer = mk_ep(cfg_peer, 0x85, false, false);
                    let _l = dut.listen(srv_addr, 8).unwrap();
                    let _p = peer.connect(10, cli_addr, srv_addr).unwrap();
                    for (ip, ecn, raw) in drain_ep(&mut peer, 10) {
                        dut.input_with_traffic_class(11, ip, ecn, &raw).unwrap();
                    }
                    let tuple = Tuple { local: srv_addr, remote: cli_addr };
                    let cid = dut.connection_id(tuple).expect("passive half-open child");
                    (dut, cid, tuple, 12, ip_hdr_len, true)
                }
                SegKind::TfoSynAckPayloadless | SegKind::TfoSynAckWithData => {
                    let mut dut = mk_ep(cfg_dut, 0x86, true, true);
                    let mut peer = mk_ep(cfg_peer, 0x87, true, false);
                    let l = dut.listen(srv_addr, 8).unwrap();
                    dut.set_listener_fast_open(l, 8).unwrap();
                    // Prime TFO cookie on conn 1.
                    let (p1, _) = peer.connect_fast_open(10, cli_addr, srv_addr, b"prime").unwrap();
                    for (ip, ecn, raw) in drain_ep(&mut peer, 10) {
                        dut.input_with_traffic_class(11, ip, ecn, &raw).unwrap();
                    }
                    let (sa1, t1) = dut.poll_reserved_transmit(12, &mut out, 8).unwrap();
                    let sa1_pkt = sa1.packet.unwrap();
                    let sa1_raw = out[..sa1_pkt.len].to_vec();
                    assert!(dut.accept_transmit(12, t1.unwrap()).unwrap());
                    peer.input_with_traffic_class(13, sa1_pkt.ip, sa1_pkt.ecn, &sa1_raw)
                        .unwrap();
                    // Finish conn 1's 3rd-leg ACK so conn 1 is drained before conn 2 opens.
                    for (ip, ecn, raw) in drain_ep(&mut peer, 14) {
                        dut.input_with_traffic_class(15, ip, ecn, &raw).unwrap();
                    }
                    let _c1 = dut.accept(l).expect("accepted priming conn 1");
                    let _ = p1;
                    // Conn 2: peer sends TFO SYN + 400B early data!
                    let (_p2, acc) = peer
                        .connect_fast_open(100, cli_addr2, srv_addr, &vec![0x55; 400])
                        .unwrap();
                    assert_eq!(acc, 400);
                    for (ip, ecn, raw) in drain_ep(&mut peer, 100) {
                        dut.input_with_traffic_class(101, ip, ecn, &raw).unwrap();
                    }
                    let cid = dut.accept(l).expect("accepted TFO early child");
                    if kind == SegKind::TfoSynAckWithData {
                        // In ntcp (RFC 7413 §3), passive TFO sends a payload-less SYN-ACK first
                        // (`syn_committed = true`) and then emits early-response wire payload while
                        // still in `State::SynReceived`. Commit the SYN-ACK here so the segment
                        // under test actually carries wire payload (`payload.len() > 0`)!
                        dut.write(cid, &vec![0x33; 400]).unwrap();
                        let (sa2, t2) = dut.poll_reserved_transmit_for(102, cid, &mut out, 8).unwrap();
                        let sa2_pkt = sa2.packet.expect("TFO child SYN-ACK before early response");
                        let sa2_seg = wire::parse(sa2_pkt.ip, &out[..sa2_pkt.len]).unwrap();
                        assert_ne!(sa2_seg.header.flags & SYN, 0);
                        assert!(dut.accept_transmit(102, t2.unwrap()).unwrap());
                        assert_eq!(dut.transport_info(cid).unwrap().state, State::SynReceived);
                        (dut, cid, Tuple { local: srv_addr, remote: cli_addr2 }, 104, ip_hdr_len, true)
                    } else {
                        (dut, cid, Tuple { local: srv_addr, remote: cli_addr2 }, 102, ip_hdr_len, true)
                    }
                }
                _ => {
                    // Establish full connection first!
                    let mut dut = mk_ep(cfg_dut, 0x88, tfo_needed, true);
                    let mut peer = mk_ep(cfg_peer, 0x89, tfo_needed, false);
                    let l = peer.listen(srv_addr, 8).unwrap();
                    let cid = dut.connect(10, cli_addr, srv_addr).unwrap();
                    let (p0, t0) = dut.poll_reserved_transmit_for(10, cid, &mut out, 8).unwrap();
                    let r0 = out[..p0.packet.unwrap().len].to_vec();
                    assert!(dut.accept_transmit(10, t0.unwrap()).unwrap());
                    peer.input(11, p0.packet.unwrap().ip, &r0).unwrap();
                    for (ip, ecn, raw) in drain_ep(&mut peer, 11) {
                        dut.input_with_traffic_class(12, ip, ecn, &raw).unwrap();
                    }
                    let (p1, t1) = dut.poll_reserved_transmit_for(13, cid, &mut out, 8).unwrap();
                    let r1 = out[..p1.packet.unwrap().len].to_vec();
                    assert!(dut.accept_transmit(13, t1.unwrap()).unwrap());
                    peer.input(14, p1.packet.unwrap().ip, &r1).unwrap();
                    let pid = peer.accept(l).unwrap();
                    let tuple = Tuple { local: cli_addr, remote: srv_addr };
                    let seg_payload = usize::from(mss) - if timestamps { 12 } else { 0 };

                    match kind {
                        SegKind::DataSegment => {
                            dut.write(cid, &vec![0x11; seg_payload]).unwrap();
                            (dut, cid, tuple, 20, ip_hdr_len, true)
                        }
                        SegKind::PureFin => {
                            dut.shutdown(cid).unwrap();
                            (dut, cid, tuple, 20, ip_hdr_len, true)
                        }
                        SegKind::DataPlusFin => {
                            dut.write(cid, &vec![0x22; 400]).unwrap();
                            dut.shutdown(cid).unwrap();
                            (dut, cid, tuple, 20, ip_hdr_len, true)
                        }
                        SegKind::PureAck => {
                            peer.write(pid, &vec![0x44; 200]).unwrap();
                            for (ip, ecn, raw) in drain_ep(&mut peer, 20) {
                                dut.input_with_traffic_class(21, ip, ecn, &raw).unwrap();
                            }
                            (dut, cid, tuple, 22, ip_hdr_len, true)
                        }
                        SegKind::FastRetransmit => {
                            dut.write(cid, &vec![0x33; 4 * seg_payload]).unwrap();
                            let mut pkts = Vec::new();
                            for s in 0..4u64 {
                                let (p, tok) =
                                    dut.poll_reserved_transmit_for(20 + s, cid, &mut out, 8).unwrap();
                                let pkt = p.packet.unwrap();
                                let raw = out[..pkt.len].to_vec();
                                assert!(dut.accept_transmit(20 + s, tok.unwrap()).unwrap());
                                pkts.push((pkt.ip, pkt.ecn, raw));
                            }
                            // Drop seg 0, deliver segs 1..4 -> 3 SACK dupACKs -> fast retransmit ready!
                            for (ip, ecn, raw) in &pkts[1..] {
                                peer.input_with_traffic_class(30, *ip, *ecn, raw).unwrap();
                            }
                            for (ip, ecn, raw) in drain_ep(&mut peer, 30) {
                                dut.input_with_traffic_class(35, ip, ecn, &raw).unwrap();
                            }
                            (dut, cid, tuple, 40, ip_hdr_len, false)
                        }
                        SegKind::RtoRetransmit => {
                            dut.write(cid, &vec![0x55; 2 * seg_payload]).unwrap();
                            for s in 0..2u64 {
                                let (p, tok) =
                                    dut.poll_reserved_transmit_for(20 + s, cid, &mut out, 8).unwrap();
                                assert!(p.packet.is_some());
                                assert!(dut.accept_transmit(20 + s, tok.unwrap()).unwrap());
                            }
                            let rto_at = dut.next_deadline().expect("RTO deadline");
                            dut.on_timeout(rto_at, 8).unwrap();
                            (dut, cid, tuple, rto_at, ip_hdr_len, false)
                        }
                        SegKind::FrtoStep2Probe => {
                            dut.write(cid, &vec![0x66; 4 * seg_payload]).unwrap();
                            let mut origs = Vec::new();
                            for s in 0..4u64 {
                                let (p, tok) =
                                    dut.poll_reserved_transmit_for(20 + s, cid, &mut out, 8).unwrap();
                                let pkt = p.packet.unwrap();
                                let raw = out[..pkt.len].to_vec();
                                assert!(dut.accept_transmit(20 + s, tok.unwrap()).unwrap());
                                origs.push((pkt.ip, pkt.ecn, raw));
                            }
                            let rto_at = dut.next_deadline().expect("RTO deadline");
                            dut.on_timeout(rto_at, 8).unwrap();
                            let (rp, rtok) =
                                dut.poll_reserved_transmit_for(rto_at, cid, &mut out, 8).unwrap();
                            assert!(rp.packet.is_some());
                            assert!(dut.accept_transmit(rto_at, rtok.unwrap()).unwrap());
                            dut.write(cid, &vec![0x77; 2 * seg_payload]).unwrap();
                            peer.input_with_traffic_class(
                                rto_at + 1,
                                origs[0].0,
                                origs[0].1,
                                &origs[0].2,
                            )
                            .unwrap();
                            for (ip, ecn, raw) in drain_ep(&mut peer, rto_at + 1) {
                                dut.input_with_traffic_class(rto_at + 2, ip, ecn, &raw)
                                    .unwrap();
                            }
                            (dut, cid, tuple, rto_at + 3, ip_hdr_len, true)
                        }
                        _ => unreachable!(),
                    }
                }
            }
        };

    let kinds = [
        SegKind::PlainSyn,
        SegKind::TfoSynWithData,
        SegKind::PayloadlessSynAck,
        SegKind::TfoSynAckPayloadless,
        SegKind::TfoSynAckWithData,
        SegKind::DataSegment,
        SegKind::FastRetransmit,
        SegKind::RtoRetransmit,
        SegKind::FrtoStep2Probe,
        SegKind::PureFin,
        SegKind::DataPlusFin,
        SegKind::PureAck,
    ];

    let mut checked = 0usize;
    let mut violations = Vec::new();

    for &kind in &kinds {
        for timestamps in [false, true] {
            for ipv6 in [false, true] {
                checked += 1;
                let mut buf = [0u8; 2048];

                // Twin 1: DirectCommit
                let (mut d_ep, d_id, tuple, t, ip_hdr, fresh_for_discard) =
                    build_ready_pair(kind, timestamps, ipv6);
                let scoped = ScopedTuple::new(tuple, None).unwrap();
                let (p_d, tok_d) = d_ep.poll_reserved_transmit_for(t, d_id, &mut buf, 8).unwrap();
                let pkt_d = p_d.packet.unwrap_or_else(|| {
                    panic!("DirectCommit produced no packet for {kind:?} ts={timestamps} ipv6={ipv6}")
                });
                let seg_d = wire::parse(pkt_d.ip, &buf[..pkt_d.len]).unwrap();
                if matches!(kind, SegKind::TfoSynWithData | SegKind::TfoSynAckWithData) {
                    assert!(
                        !seg_d.payload.is_empty(),
                        "{kind:?} (ts={timestamps}, ipv6={ipv6}) MUST emit non-empty wire payload (> 0 bytes)"
                    );
                }
                if kind == SegKind::TfoSynAckWithData {
                    assert_eq!(
                        d_ep.transport_info(d_id).unwrap().state,
                        State::SynReceived,
                        "TfoSynAckWithData must still be in SynReceived (early response)"
                    );
                }
                let (seq_d, flags_d, plen_d, ip_len_d) = (
                    seg_d.header.sequence,
                    seg_d.header.flags,
                    seg_d.payload.len(),
                    pkt_d.len as u32 + u32::from(ip_hdr),
                );
                let seq_len_d = plen_d as u32
                    + u32::from((flags_d & SYN) != 0)
                    + u32::from((flags_d & FIN) != 0);
                assert!(d_ep.accept_transmit(t, tok_d.unwrap()).unwrap());
                let direct_q = d_ep.quoted_segment(scoped, seq_d, ip_len_d, ip_hdr).and_then(|x| x.1);
                let direct_q_p1 = d_ep
                    .quoted_segment(scoped, seq_d.wrapping_add(1), ip_len_d, ip_hdr)
                    .and_then(|x| x.1);

                // Check direct record span sanity if present:
                if let Some(corr) = direct_q {
                    if corr.start != seq_d || corr.end != seq_d.wrapping_add(seq_len_d) {
                        violations.push(format!(
                            "direct_span_sanity ({kind:?}, ts={timestamps}, ipv6={ipv6}): \
                             expected [{seq_d}, {}) got [{}, {})",
                            seq_d.wrapping_add(seq_len_d),
                            corr.start,
                            corr.end
                        ));
                    }
                }

                // Twin 2: Reject + Re-poll (and Twin 2b: Double Reject + Re-poll)
                for rejects in [1usize, 2] {
                    let (mut r_ep, r_id, _, _, _, _) = build_ready_pair(kind, timestamps, ipv6);
                    let mut cur_t = t;
                    for _ in 0..rejects {
                        let (pr, tokr) =
                            r_ep.poll_reserved_transmit_for(cur_t, r_id, &mut buf, 8).unwrap();
                        assert!(pr.packet.is_some());
                        assert!(r_ep.reject_unsubmitted(tokr.unwrap()).unwrap());
                        cur_t += 10;
                    }
                    let (p_r, tok_r) =
                        r_ep.poll_reserved_transmit_for(cur_t, r_id, &mut buf, 8).unwrap();
                    let pkt_r = p_r.packet.unwrap_or_else(|| {
                        panic!(
                            "Repoll(rejects={rejects}) produced no packet for {kind:?} ts={timestamps} ipv6={ipv6}"
                        )
                    });
                    let seg_r = wire::parse(pkt_r.ip, &buf[..pkt_r.len]).unwrap();
                    let (seq_r, flags_r, plen_r, ip_len_r) = (
                        seg_r.header.sequence,
                        seg_r.header.flags,
                        seg_r.payload.len(),
                        pkt_r.len as u32 + u32::from(ip_hdr),
                    );
                    assert!(r_ep.accept_transmit(cur_t, tok_r.unwrap()).unwrap());
                    let repoll_q = r_ep
                        .quoted_segment(scoped, seq_r, ip_len_r, ip_hdr)
                        .and_then(|x| x.1);
                    let repoll_q_p1 = r_ep
                        .quoted_segment(scoped, seq_r.wrapping_add(1), ip_len_r, ip_hdr)
                        .and_then(|x| x.1);

                    if (seq_r, flags_r, plen_r, ip_len_r) != (seq_d, flags_d, plen_d, ip_len_d) {
                        violations.push(format!(
                            "repoll_wire_mismatch ({kind:?}, rejects={rejects}, ts={timestamps}, ipv6={ipv6}): \
                             direct=({seq_d},{flags_d:#x},{plen_d},{ip_len_d}) vs \
                             repoll=({seq_r},{flags_r:#x},{plen_r},{ip_len_r})"
                        ));
                    } else if repoll_q != direct_q || repoll_q_p1 != direct_q_p1 {
                        violations.push(format!(
                            "repoll_pmtu_mismatch ({kind:?}, rejects={rejects}, ts={timestamps}, ipv6={ipv6}): \
                             seq={seq_d} ip_len={ip_len_d} \
                             direct_at_seq={direct_q:?} repoll_at_seq={repoll_q:?} \
                             direct_at_seq+1={direct_q_p1:?} repoll_at_seq+1={repoll_q_p1:?}"
                        ));
                    }
                }

                // Twin 3: Synthetic Discard (`discard_unsubmitted`) must be PMTU-equivalent to
                // NeverPolled (`Discard(Poll(s)) ≡ s` for `quoted_segment`) AND MUST reject a PTB!
                if fresh_for_discard {
                    let (never_ep, _, _, _, _, _) = build_ready_pair(kind, timestamps, ipv6);
                    let (mut x_ep, x_id, _, _, _, _) = build_ready_pair(kind, timestamps, ipv6);
                    let (p_x, tok_x) =
                        x_ep.poll_reserved_transmit_for(t, x_id, &mut buf, 8).unwrap();
                    let pkt_x = p_x.packet.unwrap();
                    let seg_x = wire::parse(pkt_x.ip, &buf[..pkt_x.len]).unwrap();
                    let (seq_x, ip_len_x) = (
                        seg_x.header.sequence,
                        pkt_x.len as u32 + u32::from(ip_hdr),
                    );
                    assert!(
                        x_ep.discard_unsubmitted(
                            t + 10,
                            tok_x.unwrap(),
                            None,
                            DropReason::NeighQueueFull
                        )
                        .unwrap()
                    );
                    let never_q = never_ep
                        .quoted_segment(scoped, seq_x, ip_len_x, ip_hdr)
                        .and_then(|x| x.1);
                    let disc_q = x_ep
                        .quoted_segment(scoped, seq_x, ip_len_x, ip_hdr)
                        .and_then(|x| x.1);
                    let ptb_mtu = if ipv6 { 1280 } else { 68 };
                    let ptb_acc = x_ep
                        .pmtu_feedback(t + 20, tuple, seq_x, ip_len_x, ip_hdr, ptb_mtu)
                        .unwrap_or(false);
                    // Note: for `DataPlusFin`, `discard_unsubmitted` intentionally advances
                    // `fin_sequence` (synthetic local drop so FIN is retransmitted on RTO)
                    // without writing `pmtud.sent`; `quoted_segment`'s fallback reads
                    // `fin_sequence` (+1) while `pmtu_feedback` checks `pmtud.sent` directly!
                    let unexpected_q = kind != SegKind::DataPlusFin && disc_q != never_q;
                    if ptb_acc || unexpected_q {
                        violations.push(format!(
                            "discard_pmtu_pollution ({kind:?}, ts={timestamps}, ipv6={ipv6}): \
                             seq={seq_x} ip_len={ip_len_x} disc_q={disc_q:?} never_q={never_q:?} ptb_accepted={ptb_acc}"
                        ));
                    }
                }
            }
        }
    }

    let mut summary_by_kind: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    for v in &violations {
        let key = v.split("):").next().unwrap_or(v).to_string() + ")";
        *summary_by_kind.entry(key).or_default() += 1;
    }
    eprintln!(
        "[Model #8b Reservation PMTU Equivalence] checked={checked} (12 kinds × ts × v4/v6) \
         violations={} classes={}",
        violations.len(),
        summary_by_kind.len()
    );
    for (i, v) in violations.iter().enumerate() {
        eprintln!("  [RED #{i}] {v}");
    }
    assert!(
        violations.is_empty(),
        "Reservation PMTU equivalence violated in {} case(s) (first: {})",
        violations.len(),
        violations[0]
    );
}

// =============================================================================
// Model #2b: Real-Endpoint / Real-Connection Stateful Recovery, PRR, FIN-RTO,
//            and MSS-Decrease Undo Explorers (Closes Glue-Layer Gap!)
// =============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum RealSackMode {
    Off,
    OneWayPeerNoSack,
    OneWayReceiverSends,
    TwoWay,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
struct RealConnSpec {
    cc: CongestionAlgorithm,
    rec: RecoveryAlgorithm,
    prr: bool,
    sack: RealSackMode,
    frto: bool,
    timestamps: bool,
    rack: bool,
    tlp: bool,
    ecn: bool,
}

#[derive(Clone, Debug)]
struct WirePacket {
    from_sender: bool,
    ip: IpMetadata,
    ecn: u8,
    bytes: Vec<u8>,
    seq: u32,
    ack: u32,
    flags: u8,
    payload_len: usize,
    has_dsack: bool,
    has_sack: bool,
}

fn seq_gt(a: u32, b: u32) -> bool {
    a != b && a.wrapping_sub(b) < (1u32 << 31)
}

fn seq_ge(a: u32, b: u32) -> bool {
    a == b || seq_gt(a, b)
}

fn wire_has_dsack(ack: u32, blocks: &[Option<(u32, u32)>; 4]) -> bool {
    let Some((l, r)) = blocks[0] else {
        return false;
    };
    if seq_gt(ack, l) {
        return true;
    }
    if let Some((ol, or)) = blocks[1] {
        let contained =
            l.wrapping_sub(ol) < or.wrapping_sub(ol) && r.wrapping_sub(ol) <= or.wrapping_sub(ol);
        if contained && seq_ge(l, ack) {
            return true;
        }
    }
    false
}

fn packet_covers_seq(pkt: &WirePacket, target: u32) -> bool {
    let slen = pkt.payload_len as u32 + u32::from((pkt.flags & FIN) != 0);
    if slen == 0 {
        return false;
    }
    let end = pkt.seq.wrapping_add(slen);
    seq_ge(target, pkt.seq) && seq_gt(end, target)
}

struct RealConnPair {
    spec: RealConnSpec,
    sender: Endpoint,
    receiver: Endpoint,
    sid: ConnectionId,
    rid: ConnectionId,
    now: u64,
    net: Vec<WirePacket>,
    written: Vec<u8>,
    received: Vec<u8>,
    sender_max_nxt: u32,
    sender_una: u32,
    sender_fin_seq: Option<u32>,
    fin_requested: bool,
    data_rto_with_fin: bool,
    mss_lowered: bool,
    max_sane_cwnd: u32,
    /// Armed when sender's RTO fires (`rto_backoff` increases while `snd_una < snd_nxt`):
    /// `(rto_una, is_fin_only)`. Cleared ONLY when sender transmits a segment covering
    /// `rto_una` OR an ACK advances `sender_una` past `rto_una` OR connection closes.
    pending_rto: Option<(u32, bool)>,
    dupacks_in_recovery: u32,
    was_in_recovery: bool,
    prev_ssthresh: u32,
    saw_prr_recovery_exit: bool,
    saw_one_way_sack_prr_exit: bool,
    saw_dsack_during_uncommitted_fin_rto: bool,
    saw_dsack_during_uncommitted_data_rto: bool,
    saw_undo_restoring_max_window: bool,
    trace: Vec<String>,
}

impl RealConnPair {
    fn new(spec: RealConnSpec, seed_byte: u8) -> Self {
        let cli_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 20, 0, 1)), 45000);
        let srv_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 20, 0, 2)), 8080);

        let sender_sack = !matches!(spec.sack, RealSackMode::Off);
        let receiver_sack = matches!(
            spec.sack,
            RealSackMode::OneWayReceiverSends | RealSackMode::TwoWay
        );

        let base_cfg = ConnectionConfig {
            mss: MSS as u16,
            initial_window: InitialWindow::Iw10,
            congestion_algorithm: spec.cc,
            recovery_algorithm: spec.rec,
            prr: spec.prr,
            prr_pacing: false,
            sack: sender_sack,
            frto: spec.frto,
            dsack_undo: true,
            timestamps: spec.timestamps,
            rack: spec.rack && sender_sack,
            tlp: spec.tlp && spec.rack && sender_sack,
            ecn: spec.ecn,
            ecn_initiate: spec.ecn,
            accecn: false,
            cubic_hystart: false,
            nagle: false,
            delayed_ack_us: 0,
            adaptive_ack: false,
            rto_min_us: 200_000,
            send_capacity: 65_000,
            send_capacity_min: 65_000,
            send_capacity_max: 65_000,
            receive_capacity: 65_000,
            receive_capacity_min: 65_000,
            receive_capacity_max: 65_000,
            ..ConnectionConfig::default()
        };
        let recv_cfg = ConnectionConfig {
            sack: receiver_sack,
            rack: spec.rack && receiver_sack,
            tlp: spec.tlp && spec.rack && receiver_sack,
            ..base_cfg.clone()
        };

        let mut sender = Endpoint::new(
            EndpointConfig {
                max_connections: 4,
                max_listeners: 2,
                connection: base_cfg,
                ..EndpointConfig::default()
            },
            [seed_byte; 32],
            1_000_000,
            |_| true,
        )
        .unwrap();
        let mut receiver = Endpoint::new(
            EndpointConfig {
                max_connections: 4,
                max_listeners: 2,
                connection: recv_cfg,
                ..EndpointConfig::default()
            },
            [seed_byte.wrapping_add(1); 32],
            1_000_000,
            |_| true,
        )
        .unwrap();

        let listener = receiver.listen(srv_addr, 4).unwrap();
        let sid = sender.connect(1_000_000, cli_addr, srv_addr).unwrap();
        let mut buf = [0u8; 2048];
        let mut now = 1_000_000u64;

        // 1. SYN (sender -> receiver)
        let p_syn = sender
            .poll_transmit(now, &mut buf, 8)
            .unwrap()
            .packet
            .expect("SYN");
        let syn_raw = buf[..p_syn.len].to_vec();
        let syn_seg = wire::parse(p_syn.ip, &syn_raw).unwrap();
        let init_seq = syn_seg.header.sequence.wrapping_add(1);
        now += 10_000;
        receiver
            .input_with_traffic_class(now, p_syn.ip, p_syn.ecn, &syn_raw)
            .unwrap();

        // 2. SYN-ACK (receiver -> sender), stripping SACK-Permitted for RFC 2018 one-way SACK!
        let p_sa = receiver
            .poll_transmit(now, &mut buf, 8)
            .unwrap()
            .packet
            .expect("SYN-ACK");
        let mut sa_raw = buf[..p_sa.len].to_vec();
        if spec.sack == RealSackMode::OneWayReceiverSends {
            let parsed = wire::parse(p_sa.ip, &sa_raw).unwrap();
            let mut opts = parsed.options;
            opts.sack_permitted = false;
            sa_raw = encode_segment_with_options(p_sa.ip, parsed.header, &opts, parsed.payload);
        }
        now += 10_000;
        sender
            .input_with_traffic_class(now, p_sa.ip, p_sa.ecn, &sa_raw)
            .unwrap();

        // 3. 3rd-leg ACK (sender -> receiver)
        let p_a3 = sender
            .poll_transmit(now, &mut buf, 8)
            .unwrap()
            .packet
            .expect("3rd-leg ACK");
        let a3_raw = buf[..p_a3.len].to_vec();
        now += 10_000;
        receiver
            .input_with_traffic_class(now, p_a3.ip, p_a3.ecn, &a3_raw)
            .unwrap();
        let rid = receiver.accept(listener).unwrap();

        let init_info = sender.transport_info(sid).unwrap();
        let init_cwnd = init_info.cwnd;
        let init_ss = init_info.ssthresh;
        Self {
            spec,
            sender,
            receiver,
            sid,
            rid,
            now,
            net: Vec::new(),
            written: Vec::new(),
            received: Vec::new(),
            sender_max_nxt: init_seq,
            sender_una: init_seq,
            sender_fin_seq: None,
            fin_requested: false,
            data_rto_with_fin: false,
            mss_lowered: false,
            max_sane_cwnd: init_cwnd.max(10 * MSS),
            pending_rto: None,
            dupacks_in_recovery: 0,
            was_in_recovery: false,
            prev_ssthresh: init_ss,
            saw_prr_recovery_exit: false,
            saw_one_way_sack_prr_exit: false,
            saw_dsack_during_uncommitted_fin_rto: false,
            saw_dsack_during_uncommitted_data_rto: false,
            saw_undo_restoring_max_window: false,
            trace: Vec::new(),
        }
    }

    fn sender_info(&self) -> TransportInfo {
        self.sender.transport_info(self.sid).unwrap()
    }

    fn receiver_info(&self) -> TransportInfo {
        self.receiver.transport_info(self.rid).unwrap()
    }

    fn write_data(&mut self, len: usize) -> usize {
        if self.fin_requested || self.sender_info().state != State::Established {
            return 0;
        }
        let start = self.written.len();
        let data: Vec<u8> = (0..len)
            .map(|i| ((start + i).wrapping_mul(31).wrapping_add(7) & 0xff) as u8)
            .collect();
        let n = self.sender.write(self.sid, &data).unwrap_or(0);
        self.written.extend_from_slice(&data[..n]);
        self.trace.push(format!("WriteData({n})"));
        n
    }

    fn send_fin(&mut self) -> bool {
        if self.fin_requested {
            return false;
        }
        if self.sender.shutdown(self.sid).is_ok() {
            self.fin_requested = true;
            self.trace.push("SendFin".into());
            true
        } else {
            false
        }
    }

    fn lower_mss(&mut self, new_mss: u16) -> bool {
        if self.sender.lower_mss(self.sid, new_mss).is_ok() {
            self.mss_lowered = true;
            self.trace.push(format!("LowerMss({new_mss})"));
            true
        } else {
            false
        }
    }

    fn poll_sender_all(&mut self) -> Result<usize, String> {
        let mut buf = [0u8; 2048];
        let mut emitted = 0usize;
        let had_pending_rto = self.pending_rto;
        for _ in 0..32 {
            let p = match self.sender.poll_transmit(self.now, &mut buf, 16) {
                Ok(p) => p,
                Err(e) => return Err(format!("sender poll_transmit failed: {e:?}")),
            };
            let Some(pkt) = p.packet else {
                break;
            };
            let raw = buf[..pkt.len].to_vec();
            let (seq, ack, flags, payload_len, has_dsack, has_sack) = {
                let seg = wire::parse(pkt.ip, &raw)
                    .map_err(|e| format!("invalid wire packet from sender: {e:?}"))?;
                (
                    seg.header.sequence,
                    seg.header.acknowledgment,
                    seg.header.flags,
                    seg.payload.len(),
                    wire_has_dsack(seg.header.acknowledgment, &seg.options.sack_blocks),
                    seg.options.sack_blocks[0].is_some(),
                )
            };
            let slen = payload_len as u32 + u32::from((flags & FIN) != 0);
            let seg_end = seq.wrapping_add(slen);
            if seq_gt(seg_end, self.sender_max_nxt) {
                self.sender_max_nxt = seg_end;
            }
            if (flags & FIN) != 0 && self.sender_fin_seq.is_none() {
                self.sender_fin_seq = Some(seq.wrapping_add(payload_len as u32));
            }
            let wp = WirePacket {
                from_sender: true,
                ip: pkt.ip,
                ecn: pkt.ecn,
                bytes: raw,
                seq,
                ack,
                flags,
                payload_len,
                has_dsack,
                has_sack,
            };
            if let Some((rto_una, _)) = self.pending_rto
                && packet_covers_seq(&wp, rto_una)
            {
                self.pending_rto = None;
            }
            self.net.push(wp);
            emitted += 1;
        }
        if emitted > 0 {
            self.trace.push(format!("PollSender({emitted})"));
        }
        if let Some((rto_una, is_fin_only)) = had_pending_rto
            && self.pending_rto.is_some()
        {
            let info = self.sender_info();
            if info.state != State::Closed && seq_ge(rto_una, self.sender_una) {
                return Err(format!(
                    "rto_repair_liveness: polling sender after RTO produced NO retransmit covering \
                     unacked rto_una={rto_una} (is_fin_only={is_fin_only}, sender_una={}, \
                     sender_max_nxt={}, state={:?}, rto_backoff={}, cwnd={}, ssthresh={})",
                    self.sender_una,
                    self.sender_max_nxt,
                    info.state,
                    info.rto_backoff,
                    info.cwnd,
                    info.ssthresh
                ));
            }
        }
        self.check_invariants("poll_sender_all")?;
        Ok(emitted)
    }

    fn poll_receiver_all(&mut self) -> Result<usize, String> {
        let mut buf = [0u8; 2048];
        let mut emitted = 0usize;
        for _ in 0..32 {
            let Some(pkt) = self
                .receiver
                .poll_transmit(self.now, &mut buf, 16)
                .map_err(|e| format!("receiver poll_transmit failed: {e:?}"))?
                .packet
            else {
                break;
            };
            let raw = buf[..pkt.len].to_vec();
            let (seq, ack, flags, payload_len, has_dsack, has_sack) = {
                let seg = wire::parse(pkt.ip, &raw)
                    .map_err(|e| format!("invalid wire packet from receiver: {e:?}"))?;
                (
                    seg.header.sequence,
                    seg.header.acknowledgment,
                    seg.header.flags,
                    seg.payload.len(),
                    wire_has_dsack(seg.header.acknowledgment, &seg.options.sack_blocks),
                    seg.options.sack_blocks[0].is_some(),
                )
            };
            let wp = WirePacket {
                from_sender: false,
                ip: pkt.ip,
                ecn: pkt.ecn,
                bytes: raw,
                seq,
                ack,
                flags,
                payload_len,
                has_dsack,
                has_sack,
            };
            self.net.push(wp);
            emitted += 1;
        }
        Ok(emitted)
    }

    fn deliver_packet(&mut self, idx: usize) -> Result<(), String> {
        if idx >= self.net.len() {
            return Ok(());
        }
        let pkt = self.net.remove(idx);
        self.now += 10_000;
        if pkt.from_sender {
            self.trace.push(format!(
                "DeliverData(seq={},len={},fin={},ecn={})",
                pkt.seq,
                pkt.payload_len,
                (pkt.flags & FIN) != 0,
                pkt.ecn
            ));
            self.receiver
                .input_with_traffic_class(self.now, pkt.ip, pkt.ecn, &pkt.bytes)
                .map_err(|e| format!("receiver input failed: {e:?}"))?;
            self.poll_receiver_all()?;
        } else {
            let prev_una = self.sender_una;
            let pre_rto = self.pending_rto;
            self.trace.push(format!(
                "DeliverAck(ack={},sack={},dsack={})",
                pkt.ack, pkt.has_sack, pkt.has_dsack
            ));
            self.sender
                .input_with_traffic_class(self.now, pkt.ip, pkt.ecn, &pkt.bytes)
                .map_err(|e| format!("sender input failed: {e:?}"))?;
            let info = self.sender_info();
            if self.was_in_recovery && !info.recovery {
                if self.spec.prr {
                    self.saw_prr_recovery_exit = true;
                    if matches!(
                        self.spec.sack,
                        RealSackMode::OneWayPeerNoSack | RealSackMode::OneWayReceiverSends
                    ) {
                        self.saw_one_way_sack_prr_exit = true;
                    }
                }
                self.dupacks_in_recovery = 0;
            }
            if info.recovery {
                if !seq_gt(pkt.ack, prev_una) {
                    self.dupacks_in_recovery = self.dupacks_in_recovery.saturating_add(1);
                }
            } else {
                self.dupacks_in_recovery = 0;
            }
            self.was_in_recovery = info.recovery;
            if self.prev_ssthresh != MAX_WINDOW && info.ssthresh == MAX_WINDOW {
                self.saw_undo_restoring_max_window = true;
            }
            self.prev_ssthresh = info.ssthresh;
            if let Some((_, is_fin_only)) = pre_rto
                && pkt.has_dsack
            {
                if is_fin_only {
                    self.saw_dsack_during_uncommitted_fin_rto = true;
                } else {
                    self.saw_dsack_during_uncommitted_data_rto = true;
                }
            }
            let advanced = seq_gt(pkt.ack, prev_una) && seq_ge(self.sender_max_nxt, pkt.ack);
            if advanced {
                let delta = pkt.ack.wrapping_sub(prev_una);
                self.sender_una = pkt.ack;
                self.max_sane_cwnd = self
                    .max_sane_cwnd
                    .saturating_add(delta)
                    .saturating_add(2 * info.mss)
                    .min(self.written.len() as u32 + 24 * MSS);
                if let Some((rto_una, _)) = self.pending_rto
                    && seq_gt(self.sender_una, rto_una)
                {
                    self.pending_rto = None;
                }
            }
            // UNIVERSAL RTO REPAIR LIVENESS CHECK:
            // If an uncommitted RTO repair was pending and this ACK did NOT advance
            // `snd_una` past `rto_una` (and connection didn't close), the sender MUST
            // STILL have pending output to transmit the RTO repair AND MUST NOT clear
            // `rto_backoff` / undo the uncommitted RTO!
            if let Some((rto_una, is_fin_only)) = pre_rto
                && self.pending_rto.is_some()
                && info.state != State::Closed
                && (!self.sender.has_pending_output() || info.rto_backoff == 0)
            {
                return Err(format!(
                    "rto_repair_liveness: non-advancing ACK (ack={}, dsack={}, sack={}) \
                     cancelled uncommitted RTO repair! (rto_una={rto_una}, is_fin_only={is_fin_only}, \
                     has_pending_output={}, sender_una={}, sender_max_nxt={}, state={:?}, \
                     rto_backoff={}, cwnd={}, ssthresh={})",
                    pkt.ack,
                    pkt.has_dsack,
                    pkt.has_sack,
                    self.sender.has_pending_output(),
                    self.sender_una,
                    self.sender_max_nxt,
                    info.state,
                    info.rto_backoff,
                    info.cwnd,
                    info.ssthresh
                ));
            }
        }
        self.check_invariants("deliver_packet")
    }

    fn drop_packet(&mut self, idx: usize) {
        if idx < self.net.len() {
            let pkt = self.net.remove(idx);
            self.trace.push(format!(
                "Drop({}:seq={},ack={},len={},fin={})",
                if pkt.from_sender { "D" } else { "A" },
                pkt.seq,
                pkt.ack,
                pkt.payload_len,
                (pkt.flags & FIN) != 0
            ));
        }
    }

    fn dup_packet(&mut self, idx: usize) {
        if idx < self.net.len() && self.net.len() < 24 {
            let pkt = self.net[idx].clone();
            self.trace.push(format!(
                "Dup({}:seq={},len={})",
                if pkt.from_sender { "D" } else { "A" },
                pkt.seq,
                pkt.payload_len
            ));
            self.net.push(pkt);
        }
    }

    fn ce_mark_packet(&mut self, idx: usize) {
        if idx < self.net.len() && self.net[idx].from_sender && (self.net[idx].ecn & 0x03) != 0 {
            self.net[idx].ecn = 0x03;
            self.trace.push(format!("CeMark(seq={})", self.net[idx].seq));
        }
    }

    fn advance_sender_timeout(&mut self) -> Result<bool, String> {
        let Some(dl) = self.sender.next_deadline() else {
            return Ok(false);
        };
        // Avoid leaping straight into `user_timeout_us` (300s) when an RTO
        // retransmit has not been polled yet; RFC 6298 MAX_RTO is 60s.
        if dl.saturating_sub(self.now) > 65_000_000 {
            return Ok(false);
        }
        if dl > self.now {
            self.now = dl;
        }
        let pre = self.sender_info();
        self.sender
            .on_timeout(self.now, 16)
            .map_err(|e| format!("sender on_timeout failed: {e:?}"))?;
        let post = self.sender_info();
        self.trace.push(format!(
            "SenderTimeout(backoff {}->{}, state={:?}, send_used={}, fin={})",
            pre.rto_backoff, post.rto_backoff, post.state, post.send_used, self.fin_requested
        ));
        if post.rto_backoff > pre.rto_backoff
            && post.state != State::Closed
            && seq_gt(self.sender_max_nxt, self.sender_una)
        {
            let data_flight = post.send_used.saturating_sub(post.notsent_bytes);
            let is_fin_only = data_flight == 0 && self.fin_requested;
            if !is_fin_only && self.fin_requested {
                self.data_rto_with_fin = true;
            }
            self.pending_rto = Some((self.sender_una, is_fin_only));
        }
        self.check_invariants("advance_sender_timeout")?;
        Ok(true)
    }

    fn read_receiver(&mut self) -> Result<(), String> {
        let mut buf = [0u8; 4096];
        loop {
            match self.receiver.read(self.rid, &mut buf) {
                Ok(0) | Err(EndpointError::Connection(Error::WouldBlock)) => break,
                Ok(n) => {
                    let prev = self.received.len();
                    self.received.extend_from_slice(&buf[..n]);
                    if self.received.len() > self.written.len()
                        || self.received[prev..] != self.written[prev..self.received.len()]
                    {
                        return Err(format!(
                            "stream_integrity: received bytes diverged from written bytes at offset {prev}"
                        ));
                    }
                }
                Err(EndpointError::Connection(Error::InvalidState)) => break,
                Err(e) => return Err(format!("receiver read error: {e:?}")),
            }
        }
        Ok(())
    }

    fn check_invariants(&self, ctx: &str) -> Result<(), String> {
        let info = self.sender_info();
        // 1. Universal cwnd sanity: NEVER explode to MAX_WINDOW or unphysical value!
        if info.cwnd >= 0x1000_0000 {
            return Err(format!(
                "cwnd_sanity: cwnd EXPLODED to {} (0x{:x}, MAX_WINDOW=0x7fff_ffff) at {ctx} \
                 (state={:?}, recovery={}, loss={}, ssthresh={}, mss={}, unacked={}, spec={:?})",
                info.cwnd,
                info.cwnd,
                info.state,
                info.recovery,
                info.loss,
                info.ssthresh,
                info.mss,
                info.unacked,
                self.spec
            ));
        }
        // During non-PRR fast recovery, RFC 5681 §3.2 legitimately inflates cwnd by
        // 1 SMSS per additional duplicate ACK (`ssthresh + dupacks * SMSS`).
        // During PRR (RFC 9937 §6.2), `cwnd = (inflight + SndCnt) * SMSS` in packets,
        // where `inflight = unacked - sacked - lost + retransmitted` and `SndCnt` is
        // bounded by `prr_target` (`ssthresh / SMSS`) + SafeACK (+1).
        let effective_ceiling = if info.recovery && !self.spec.prr {
            self.max_sane_cwnd
                .saturating_add(self.dupacks_in_recovery.saturating_add(4).saturating_mul(info.mss))
        } else if (info.recovery || info.ecn_response) && self.spec.prr {
            let pipe_pkts = info
                .unacked
                .saturating_sub(info.sacked)
                .saturating_sub(info.lost)
                .saturating_add(info.retransmitted);
            let target_pkts = if info.ssthresh != MAX_WINDOW {
                (info.ssthresh / info.mss.max(1)).max(1)
            } else {
                (self.max_sane_cwnd / info.mss.max(1)).max(1)
            };
            let prr_bound = pipe_pkts
                .saturating_add(target_pkts)
                .saturating_add(2)
                .saturating_mul(info.mss);
            self.max_sane_cwnd.max(prr_bound)
        } else {
            self.max_sane_cwnd
        };
        if info.cwnd > effective_ceiling {
            return Err(format!(
                "cwnd_sanity: cwnd={} exceeded sane ceiling {} at {ctx} \
                 (state={:?}, recovery={}, loss={}, ssthresh={}, mss={}, spec={:?})",
                info.cwnd,
                effective_ceiling,
                info.state,
                info.recovery,
                info.loss,
                info.ssthresh,
                info.mss,
                self.spec
            ));
        }
        if info.state != State::Closed
            && !info.recovery
            && !info.loss
            && !info.ecn_response
            && info.cwnd < info.mss
        {
            return Err(format!(
                "cwnd_sanity: cwnd={} < mss={} outside recovery/loss/ecn at {ctx} \
                 (state={:?}, ssthresh={}, spec={:?})",
                info.cwnd, info.mss, info.state, info.ssthresh, self.spec
            ));
        }
        // 2. Universal ssthresh floor (RFC 5681 §3.1 / RFC 9438 §4.6):
        if info.state != State::Closed && info.ssthresh != MAX_WINDOW && info.ssthresh < 2 * info.mss
        {
            return Err(format!(
                "ssthresh_floor: finite ssthresh={} < 2*mss={} at {ctx} (state={:?}, spec={:?})",
                info.ssthresh,
                2 * info.mss,
                info.state,
                self.spec
            ));
        }
        // 3. RACK ledger count sanity:
        if info.ledger_valid
            && (info.sacked > info.unacked
                || info.lost > info.unacked
                || info.retransmitted > info.unacked)
        {
            return Err(format!(
                "ledger_sanity: sacked={} lost={} retx={} > unacked={} at {ctx}",
                info.sacked, info.lost, info.retransmitted, info.unacked
            ));
        }
        // 4. No stuck recovery once all sent seqs are acknowledged:
        if info.state == State::Established
            && info.send_used == 0
            && self.sender_una == self.sender_max_nxt
            && !self.fin_requested
            && (info.recovery || info.loss)
        {
            return Err(format!(
                "no_stuck_recovery: all bytes ACKed but recovery={} loss={} at {ctx} (spec={:?})",
                info.recovery, info.loss, self.spec
            ));
        }
        Ok(())
    }

    fn drain_to_completion(&mut self) -> Result<(), String> {
        for _ in 0..400 {
            self.poll_sender_all()?;
            self.poll_receiver_all()?;
            if !self.net.is_empty() {
                self.deliver_packet(0)?;
                self.read_receiver()?;
                continue;
            }
            let s_info = self.sender_info();
            if s_info.state == State::Closed {
                return Ok(());
            }
            let r_info = self.receiver_info();
            let data_done = self.received.len() == self.written.len() && s_info.send_used == 0;
            let fin_done = !self.fin_requested
                || (matches!(
                    s_info.state,
                    State::FinWait2 | State::TimeWait | State::Closed
                ) && matches!(
                    r_info.state,
                    State::CloseWait | State::LastAck | State::TimeWait | State::Closed
                ));
            if data_done && fin_done {
                self.check_invariants("drain_done")?;
                return Ok(());
            }
            if !self.advance_sender_timeout()? {
                break;
            }
        }
        self.read_receiver()?;
        let s_info = self.sender_info();
        if s_info.state == State::Closed {
            return Ok(());
        }
        let r_info = self.receiver_info();
        if self.received != self.written {
            return Err(format!(
                "delivery_progress: only {}/{} bytes delivered (sender={:?}, receiver={:?}, spec={:?})",
                self.received.len(),
                self.written.len(),
                s_info.state,
                r_info.state,
                self.spec
            ));
        }
        if self.fin_requested
            && (!matches!(
                s_info.state,
                State::FinWait2 | State::TimeWait | State::Closed
            ) || !matches!(
                r_info.state,
                State::CloseWait | State::LastAck | State::TimeWait | State::Closed
            ))
        {
            let dl_delta = self
                .sender
                .next_deadline()
                .map(|d| d.saturating_sub(self.now));
            return Err(format!(
                "fin_progress: FIN not completed after clean drain (sender={:?}, receiver={:?}, \
                 send_used={}, rto_us={}, rto_backoff={}, dl_delta={dl_delta:?}, \
                 has_pending_output={}, spec={:?})",
                s_info.state,
                r_info.state,
                s_info.send_used,
                s_info.rto_us,
                s_info.rto_backoff,
                self.sender.has_pending_output(),
                self.spec
            ));
        }
        self.check_invariants("drain_end")
    }
}

#[test]
fn stateright_real_conn_recovery_matrix_explorer() {
    // Systematic real-Connection stateful explorer across:
    //   {Reno/Reno, Reno/NewReno, Cubic/NewReno, Cubic/Reno}
    //   × {PRR off/on}
    //   × {SACK Off, OneWayPeerNoSack, OneWayReceiverSends, TwoWay}
    //   × {F-RTO off/on} × {TS off/on} × {RACK/TLP off/on}
    // driving general network actions (SendData, SendFin, Drop, Deliver, Reorder,
    // Dup, RtoTimeout, LowerMss(1000->500), CeMark) and asserting universal invariants
    // at EVERY step.
    let algos = [
        (CongestionAlgorithm::Reno, RecoveryAlgorithm::Reno),
        (CongestionAlgorithm::Reno, RecoveryAlgorithm::NewReno),
        (CongestionAlgorithm::Cubic, RecoveryAlgorithm::NewReno),
        (CongestionAlgorithm::Cubic, RecoveryAlgorithm::Reno),
    ];
    let sack_modes = [
        RealSackMode::Off,
        RealSackMode::OneWayPeerNoSack,
        RealSackMode::OneWayReceiverSends,
        RealSackMode::TwoWay,
    ];

    let mut rng = XorShift64(0xCAFE_BABE_1234_5679);
    let mut total_traces = 0usize;
    let mut total_steps = 0usize;
    let mut rack_tlp_enabled_traces = 0usize;
    let mut rack_active_traces = 0usize;
    let mut m_prr_exit = 0usize;
    let mut m_oneway_prr_exit = 0usize;
    let mut m_dsack_fin_rto = 0usize;
    let mut m_dsack_data_rto = 0usize;
    let mut m_undo_maxw = 0usize;
    let mut violations: Vec<(String, RealConnSpec, Vec<String>)> = Vec::new();
    let mut seen_violation_classes: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();

    for &(cc, rec) in &algos {
        for prr in [false, true] {
            for &sack in &sack_modes {
                for frto in [false, true] {
                    for timestamps in [false, true] {
                        // Run 24 diverse adversarial traces per config (3,072 traces total):
                        // toggle `rack_tlp` per trial so RACK/TLP is genuinely enabled on
                        // exactly 50% (1,536) of all traces across EVERY config combination!
                        for trial in 0..24usize {
                            let rack_tlp = (trial % 2) == 1;
                            let ecn = (total_traces % 5) == 0;
                            let spec = RealConnSpec {
                                cc,
                                rec,
                                prr,
                                sack,
                                frto,
                                timestamps,
                                rack: rack_tlp,
                                tlp: rack_tlp,
                                ecn,
                            };
                            total_traces += 1;
                            if rack_tlp {
                                rack_tlp_enabled_traces += 1;
                                if sack == RealSackMode::TwoWay {
                                    rack_active_traces += 1;
                                }
                            }
                            let mut pair =
                                RealConnPair::new(spec, ((total_traces + trial) & 0xff) as u8);
                            let mut failed: Option<String> = None;
                            // Seed initial data burst (1..=8 segments)
                            let init_segs = rng.range(1, 8);
                            pair.write_data(init_segs * MSS as usize);
                            if let Err(e) = pair.poll_sender_all() {
                                failed = Some(e);
                            }

                            let steps = rng.range(18, 36);
                            for _ in 0..steps {
                                if failed.is_some() {
                                    break;
                                }
                                total_steps += 1;
                                let roll = rng.range(0, 99);
                                let res: Result<(), String> = (|| {
                                    if roll < 12 && pair.written.len() < 20 * MSS as usize {
                                        let segs = rng.range(1, 4);
                                        pair.write_data(segs * MSS as usize);
                                        pair.poll_sender_all()?;
                                    } else if roll < 24 && !pair.fin_requested && !pair.written.is_empty() {
                                        // Allow FIN both with data in flight AND right after data drains!
                                        pair.send_fin();
                                        pair.poll_sender_all()?;
                                    } else if roll < 54 && !pair.net.is_empty() {
                                        // Deliver arbitrary packet (supports reordering, delayed ACKs & D-SACKs!)
                                        let idx = if rng.range(0, 3) == 0 {
                                            // Prioritize delivering a non-D-SACK ACK first so D-SACK can sit delayed
                                            pair.net
                                                .iter()
                                                .position(|p| !p.from_sender && !p.has_dsack)
                                                .unwrap_or_else(|| rng.range(0, pair.net.len() - 1))
                                        } else {
                                            rng.range(0, pair.net.len() - 1)
                                        };
                                        pair.deliver_packet(idx)?;
                                        // Often leave sender unpolled if an RTO is pending so delayed ACKs can race it!
                                        if pair.pending_rto.is_none() || rng.range(0, 2) == 0 {
                                            if rng.range(0, 3) != 0 {
                                                pair.poll_sender_all()?;
                                            }
                                        }
                                    } else if roll < 66 && !pair.net.is_empty() {
                                        let idx = rng.range(0, pair.net.len() - 1);
                                        pair.drop_packet(idx);
                                    } else if roll < 74 && !pair.net.is_empty() {
                                        let idx = rng.range(0, pair.net.len() - 1);
                                        pair.dup_packet(idx);
                                    } else if roll < 86 {
                                        // Fire timeout (50% without immediate poll so delayed ACKs can arrive first!)
                                        pair.advance_sender_timeout()?;
                                        if rng.range(0, 1) == 0 {
                                            pair.poll_sender_all()?;
                                        }
                                    } else if roll < 91 && !pair.mss_lowered {
                                        pair.lower_mss(HALF_MSS as u16);
                                        pair.check_invariants("lower_mss")?;
                                    } else if roll < 96 && spec.ecn && !pair.net.is_empty() {
                                        let idx = rng.range(0, pair.net.len() - 1);
                                        pair.ce_mark_packet(idx);
                                    } else {
                                        pair.read_receiver()?;
                                        pair.poll_sender_all()?;
                                    }
                                    Ok(())
                                })();
                                if let Err(e) = res {
                                    failed = Some(e);
                                }
                            }

                            if failed.is_none() {
                                if let Err(e) = pair.drain_to_completion() {
                                    failed = Some(e);
                                }
                            }

                            if pair.saw_prr_recovery_exit {
                                m_prr_exit += 1;
                            }
                            if pair.saw_one_way_sack_prr_exit {
                                m_oneway_prr_exit += 1;
                            }
                            if pair.saw_dsack_during_uncommitted_fin_rto {
                                m_dsack_fin_rto += 1;
                            }
                            if pair.saw_dsack_during_uncommitted_data_rto {
                                m_dsack_data_rto += 1;
                            }
                            if pair.saw_undo_restoring_max_window {
                                m_undo_maxw += 1;
                            }
                            if let Some(err) = failed {
                                let class = err
                                    .split(':')
                                    .next()
                                    .unwrap_or("unknown")
                                    .to_string();
                                *seen_violation_classes.entry(class.clone()).or_default() += 1;
                                if seen_violation_classes[&class] <= 4 {
                                    violations.push((err, spec, pair.trace));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    eprintln!(
        "[Randomized Matrix Test — Real-Connection Recovery] traces={total_traces} \
         rack_tlp_enabled_traces={rack_tlp_enabled_traces} rack_active_traces={rack_active_traces} \
         steps={total_steps} milestones(prr_exit={m_prr_exit}, oneway_prr_exit={m_oneway_prr_exit}, \
         dsack_fin_rto={m_dsack_fin_rto}, dsack_data_rto={m_dsack_data_rto}, undo_maxw={m_undo_maxw}) \
         violation_classes={seen_violation_classes:?}"
    );
    assert!(
        rack_tlp_enabled_traces >= 1000,
        "non-vacuity: RACK/TLP must be enabled on >= 1000 traces (got {rack_tlp_enabled_traces})"
    );
    for (i, (err, spec, trace)) in violations.iter().enumerate() {
        eprintln!(
            "  [RED #{i}] {err}\n    spec={spec:?}\n    trace={trace:?}"
        );
    }
    assert!(
        violations.is_empty(),
        "Real-Connection Matrix Explorer found {} violation(s) across {:?} (first: {})",
        violations.len(),
        seen_violation_classes,
        violations[0].0
    );
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum RealBfsScenario {
    PrrRecovery(CongestionAlgorithm, RecoveryAlgorithm, bool, RealSackMode),
    FinRtoDelayedDsack(CongestionAlgorithm, bool, bool), // (cc, prr, frto)
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum RealBfsAction {
    DeliverFirstData,
    DeliverLastData,
    DeliverAllData,
    DropLastData,
    DeliverFirstAck,
    DropFirstAck,
    DeliverAllAcksAndPoll,
    RtoTimeoutNoPoll,
    PollSender,
    SendFin,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
struct RealBfsObs {
    state_code: u8,
    snd_una: u32,
    snd_nxt: u32,
    cwnd: u32,
    ssthresh: u32,
    recovery: bool,
    loss: bool,
    rto_backoff: u32,
    send_used: usize,
    fin_requested: bool,
    data_rto_with_fin: bool,
    has_pending_output: bool,
    pending_rto: Option<(u32, bool)>,
    data_cnt: u8,
    ack_cnt: u8,
    has_deadline: bool,
    net_sig: u64,
}

#[derive(Clone, Debug)]
struct RealBfsState {
    scenario: RealBfsScenario,
    actions: Vec<RealBfsAction>,
    obs: RealBfsObs,
    violation: Option<String>,
    saw_recovery: bool,
    saw_prr_exit: bool,
    saw_one_way_prr_exit: bool,
    saw_fin_rto: bool,
    saw_dsack_during_fin_rto: bool,
    saw_undo_max_window: bool,
}

impl PartialEq for RealBfsState {
    fn eq(&self, other: &Self) -> bool {
        self.scenario == other.scenario
            && self.obs == other.obs
            && self.violation.is_some() == other.violation.is_some()
            && self.saw_recovery == other.saw_recovery
            && self.saw_prr_exit == other.saw_prr_exit
            && self.saw_one_way_prr_exit == other.saw_one_way_prr_exit
            && self.saw_fin_rto == other.saw_fin_rto
            && self.saw_dsack_during_fin_rto == other.saw_dsack_during_fin_rto
            && self.saw_undo_max_window == other.saw_undo_max_window
    }
}

impl Eq for RealBfsState {}

impl std::hash::Hash for RealBfsState {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.scenario.hash(state);
        self.obs.hash(state);
        self.violation.is_some().hash(state);
        self.saw_recovery.hash(state);
        self.saw_prr_exit.hash(state);
        self.saw_one_way_prr_exit.hash(state);
        self.saw_fin_rto.hash(state);
        self.saw_dsack_during_fin_rto.hash(state);
        self.saw_undo_max_window.hash(state);
    }
}

struct RealConnBfsModel;

impl RealConnBfsModel {
    fn state_code(s: State) -> u8 {
        match s {
            State::Closed => 0,
            State::SynSent => 1,
            State::SynReceived => 2,
            State::Established => 3,
            State::FinWait1 => 4,
            State::FinWait2 => 5,
            State::CloseWait => 6,
            State::Closing => 7,
            State::LastAck => 8,
            State::TimeWait => 9,
        }
    }

    fn observe(pair: &RealConnPair) -> RealBfsObs {
        let info = pair.sender_info();
        let mut net_sig = 0xcbf2_9ce4_8422_2325u64;
        let mut data_cnt = 0u8;
        let mut ack_cnt = 0u8;
        for p in &pair.net {
            if p.from_sender {
                data_cnt = data_cnt.saturating_add(1);
            } else {
                ack_cnt = ack_cnt.saturating_add(1);
            }
            let word = (u64::from(p.from_sender) << 63)
                ^ (u64::from(p.has_dsack) << 62)
                ^ (u64::from(p.has_sack) << 61)
                ^ (u64::from(p.flags) << 52)
                ^ (u64::from(p.seq) << 20)
                ^ u64::from(p.ack)
                ^ (p.payload_len as u64);
            net_sig ^= word;
            net_sig = net_sig.wrapping_mul(0x100_0000_01b3);
        }
        RealBfsObs {
            state_code: Self::state_code(info.state),
            snd_una: pair.sender_una,
            snd_nxt: pair.sender_max_nxt,
            cwnd: info.cwnd,
            ssthresh: info.ssthresh,
            recovery: info.recovery,
            loss: info.loss,
            rto_backoff: info.rto_backoff,
            send_used: info.send_used,
            fin_requested: pair.fin_requested,
            data_rto_with_fin: pair.data_rto_with_fin,
            has_pending_output: pair.sender.has_pending_output(),
            pending_rto: pair.pending_rto,
            data_cnt,
            ack_cnt,
            has_deadline: pair.sender.next_deadline().is_some(),
            net_sig,
        }
    }

    fn replay(
        scenario: RealBfsScenario,
        actions: &[RealBfsAction],
    ) -> (RealConnPair, Option<String>) {
        let spec = match scenario {
            RealBfsScenario::PrrRecovery(cc, rec, prr, sack) => RealConnSpec {
                cc,
                rec,
                prr,
                sack,
                frto: false,
                timestamps: false,
                rack: false,
                tlp: false,
                ecn: false,
            },
            RealBfsScenario::FinRtoDelayedDsack(cc, prr, frto) => RealConnSpec {
                cc,
                rec: RecoveryAlgorithm::NewReno,
                prr,
                sack: RealSackMode::TwoWay,
                frto,
                timestamps: false,
                rack: false,
                tlp: false,
                ecn: false,
            },
        };
        let mut pair = RealConnPair::new(spec, 0x55);
        let init_segs = match scenario {
            RealBfsScenario::PrrRecovery(..) => 4,
            RealBfsScenario::FinRtoDelayedDsack(..) => 2,
        };
        pair.write_data(init_segs * MSS as usize);
        if let Err(e) = pair.poll_sender_all() {
            return (pair, Some(e));
        }

        for &act in actions {
            let res: Result<(), String> = match act {
                RealBfsAction::DeliverFirstData => {
                    if let Some(i) = pair.net.iter().position(|p| p.from_sender) {
                        pair.deliver_packet(i)
                    } else {
                        Ok(())
                    }
                }
                RealBfsAction::DeliverLastData => {
                    if let Some(i) = pair.net.iter().rposition(|p| p.from_sender) {
                        pair.deliver_packet(i)
                    } else {
                        Ok(())
                    }
                }
                RealBfsAction::DeliverAllData => {
                    let mut r = Ok(());
                    while let Some(i) = pair.net.iter().position(|p| p.from_sender) {
                        if let Err(e) = pair.deliver_packet(i) {
                            r = Err(e);
                            break;
                        }
                    }
                    r
                }
                RealBfsAction::DropLastData => {
                    if let Some(i) = pair.net.iter().rposition(|p| p.from_sender) {
                        pair.drop_packet(i);
                    }
                    Ok(())
                }
                RealBfsAction::DeliverFirstAck => {
                    if let Some(i) = pair.net.iter().position(|p| !p.from_sender) {
                        pair.deliver_packet(i)
                    } else {
                        Ok(())
                    }
                }
                RealBfsAction::DropFirstAck => {
                    if let Some(i) = pair.net.iter().position(|p| !p.from_sender) {
                        pair.drop_packet(i);
                    }
                    Ok(())
                }
                RealBfsAction::DeliverAllAcksAndPoll => {
                    let mut r = Ok(());
                    while let Some(i) = pair.net.iter().position(|p| !p.from_sender) {
                        if let Err(e) = pair.deliver_packet(i) {
                            r = Err(e);
                            break;
                        }
                        if let Err(e) = pair.poll_sender_all() {
                            r = Err(e);
                            break;
                        }
                    }
                    r
                }
                RealBfsAction::RtoTimeoutNoPoll => pair.advance_sender_timeout().map(|_| ()),
                RealBfsAction::PollSender => pair.poll_sender_all().map(|_| ()),
                RealBfsAction::SendFin => {
                    pair.send_fin();
                    pair.poll_sender_all().map(|_| ())
                }
            };
            if let Err(e) = res {
                return (pair, Some(e));
            }
        }
        (pair, None)
    }
}

struct RealPrrBfsModel;
struct RealFinRtoBfsModel;

impl Model for RealPrrBfsModel {
    type State = RealBfsState;
    type Action = RealBfsAction;

    fn init_states(&self) -> Vec<Self::State> {
        let mut init = Vec::new();
        for &(cc, rec) in &[
            (CongestionAlgorithm::Reno, RecoveryAlgorithm::Reno),
            (CongestionAlgorithm::Reno, RecoveryAlgorithm::NewReno),
            (CongestionAlgorithm::Cubic, RecoveryAlgorithm::NewReno),
        ] {
            for sack in [
                RealSackMode::Off,
                RealSackMode::OneWayPeerNoSack,
                RealSackMode::OneWayReceiverSends,
                RealSackMode::TwoWay,
            ] {
                let scenario = RealBfsScenario::PrrRecovery(cc, rec, true, sack);
                let (pair, violation) = RealConnBfsModel::replay(scenario, &[]);
                init.push(RealBfsState {
                    scenario,
                    actions: Vec::new(),
                    obs: RealConnBfsModel::observe(&pair),
                    violation,
                    saw_recovery: false,
                    saw_prr_exit: false,
                    saw_one_way_prr_exit: false,
                    saw_fin_rto: false,
                    saw_dsack_during_fin_rto: false,
                    saw_undo_max_window: false,
                });
            }
        }
        init
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        if state.violation.is_some() || state.actions.len() >= 8 {
            return;
        }
        let obs = &state.obs;
        if obs.data_cnt > 1 {
            actions.push(RealBfsAction::DeliverLastData);
        }
        if obs.data_cnt > 0 {
            actions.push(RealBfsAction::DeliverFirstData);
        }
        if obs.ack_cnt > 0 {
            actions.push(RealBfsAction::DeliverFirstAck);
            actions.push(RealBfsAction::DropFirstAck);
            if obs.ack_cnt > 1 {
                actions.push(RealBfsAction::DeliverAllAcksAndPoll);
            }
        }
        if obs.has_pending_output {
            actions.push(RealBfsAction::PollSender);
        }
    }

    fn next_state(&self, state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next_actions = state.actions.clone();
        next_actions.push(action);
        let (pair, violation) = RealConnBfsModel::replay(state.scenario, &next_actions);
        let obs = RealConnBfsModel::observe(&pair);
        Some(RealBfsState {
            scenario: state.scenario,
            actions: next_actions,
            obs,
            violation,
            saw_recovery: state.saw_recovery || obs.recovery,
            saw_prr_exit: state.saw_prr_exit || pair.saw_prr_recovery_exit,
            saw_one_way_prr_exit: state.saw_one_way_prr_exit || pair.saw_one_way_sack_prr_exit,
            saw_fin_rto: false,
            saw_dsack_during_fin_rto: false,
            saw_undo_max_window: state.saw_undo_max_window || pair.saw_undo_restoring_max_window,
        })
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("real_conn_prr_recovery_invariants", |_, s: &RealBfsState| {
                s.violation.is_none()
            }),
            Property::sometimes("real_conn_reached_recovery", |_, s: &RealBfsState| {
                s.saw_recovery
            }),
            Property::sometimes("real_conn_reached_prr_exit", |_, s: &RealBfsState| {
                s.saw_prr_exit
            }),
            Property::sometimes("real_conn_reached_one_way_prr_exit", |_, s: &RealBfsState| {
                s.saw_one_way_prr_exit
            }),
            Property::sometimes("real_conn_reached_undo_max_window", |_, s: &RealBfsState| {
                s.saw_undo_max_window
            }),
        ]
    }
}

impl Model for RealFinRtoBfsModel {
    type State = RealBfsState;
    type Action = RealBfsAction;

    fn init_states(&self) -> Vec<Self::State> {
        let mut init = Vec::new();
        for cc in [CongestionAlgorithm::Reno, CongestionAlgorithm::Cubic] {
            for frto in [false, true] {
                let scenario = RealBfsScenario::FinRtoDelayedDsack(cc, true, frto);
                let (pair, violation) = RealConnBfsModel::replay(scenario, &[]);
                init.push(RealBfsState {
                    scenario,
                    actions: Vec::new(),
                    obs: RealConnBfsModel::observe(&pair),
                    violation,
                    saw_recovery: false,
                    saw_prr_exit: false,
                    saw_one_way_prr_exit: false,
                    saw_fin_rto: false,
                    saw_dsack_during_fin_rto: false,
                    saw_undo_max_window: false,
                });
            }
        }
        init
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        if state.violation.is_some() || state.actions.len() >= 10 {
            return;
        }
        let obs = &state.obs;
        if obs.data_cnt > 0 {
            actions.push(RealBfsAction::DeliverAllData);
            actions.push(RealBfsAction::DropLastData);
        }
        if obs.ack_cnt > 0 {
            actions.push(RealBfsAction::DeliverFirstAck);
            actions.push(RealBfsAction::DropFirstAck);
        }
        if obs.pending_rto.is_some() || obs.has_pending_output {
            actions.push(RealBfsAction::PollSender);
        }
        if !obs.fin_requested {
            actions.push(RealBfsAction::SendFin);
        }
        if obs.pending_rto.is_none() && obs.has_deadline && obs.rto_backoff < 2 {
            actions.push(RealBfsAction::RtoTimeoutNoPoll);
        }
    }

    fn next_state(&self, state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next_actions = state.actions.clone();
        next_actions.push(action);
        let (pair, violation) = RealConnBfsModel::replay(state.scenario, &next_actions);
        let obs = RealConnBfsModel::observe(&pair);
        Some(RealBfsState {
            scenario: state.scenario,
            actions: next_actions,
            obs,
            violation,
            saw_recovery: state.saw_recovery || obs.recovery,
            saw_prr_exit: false,
            saw_one_way_prr_exit: false,
            saw_fin_rto: state.saw_fin_rto || obs.pending_rto.is_some_and(|(_, fin)| fin),
            saw_dsack_during_fin_rto: state.saw_dsack_during_fin_rto
                || pair.saw_dsack_during_uncommitted_fin_rto,
            saw_undo_max_window: state.saw_undo_max_window || pair.saw_undo_restoring_max_window,
        })
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("real_conn_fin_rto_invariants", |_, s: &RealBfsState| {
                s.violation.is_none()
            }),
            Property::sometimes("real_conn_reached_fin_only_rto", |_, s: &RealBfsState| {
                s.saw_fin_rto
            }),
            Property::sometimes(
                "real_conn_reached_dsack_during_uncommitted_fin_rto",
                |_, s: &RealBfsState| s.saw_dsack_during_fin_rto,
            ),
        ]
    }
}

#[test]
fn stateright_real_conn_bfs_recovery_prr() {
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get().min(8));
    let checker = RealPrrBfsModel.checker().threads(threads).spawn_bfs().join();
    let unique_states = checker.unique_state_count();
    eprintln!("[Model #2b Real-Connection PRR BFS] unique_states={unique_states}");
    if let Some(path) = checker.discovery("real_conn_prr_recovery_invariants") {
        let last = path.last_state();
        eprintln!(
            "[Model #2b PRR BFS RED COUNTEREXAMPLE] scenario={:?}\n  violation={:?}\n  actions={:?}",
            last.scenario, last.violation, last.actions
        );
    }
    checker.assert_properties();
}

#[test]
fn stateright_real_conn_bfs_fin_rto() {
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get().min(8));
    let checker = RealFinRtoBfsModel.checker().threads(threads).spawn_bfs().join();
    let unique_states = checker.unique_state_count();
    eprintln!("[Model #2b Real-Connection FIN-RTO BFS] unique_states={unique_states}");
    if let Some(path) = checker.discovery("real_conn_reached_dsack_during_uncommitted_fin_rto") {
        let last = path.last_state();
        eprintln!(
            "[Model #2b FIN-RTO witness dsack_during_fin_rto] scenario={:?} len={} obs={:?} actions={:?}",
            last.scenario, last.actions.len(), last.obs, last.actions
        );
    }
    if let Some(path) = checker.discovery("real_conn_fin_rto_invariants") {
        let last = path.last_state();
        eprintln!(
            "[Model #2b FIN-RTO BFS RED COUNTEREXAMPLE] scenario={:?}\n  violation={:?}\n  actions={:?}",
            last.scenario, last.violation, last.actions
        );
    }
    checker.assert_properties();
}

#[test]
fn stateright_real_conn_mss_decrease_undo_consistency() {
    // Universal algebraic commutativity invariant on REAL paired `Endpoint`s:
    //   `LiveLowerMss(1000->500)` MUST agree on `ssthresh` scaling policy with
    //   `EnterRecovery -> LowerMss(1000->500) -> SpuriousUndo` AND with
    //   `LowerMss(1000->500) -> EnterRecovery -> SpuriousUndo`
    // across BOTH Reno and CUBIC, BOTH Reno and NewReno recovery, BOTH PRR off/on,
    // BOTH Fast Recovery D-SACK undo and RTO D-SACK/F-RTO undo, and BOTH Slow-Start
    // (infinite ssthresh) and Congestion-Avoidance (finite ssthresh)!
    #[derive(Copy, Clone, Debug)]
    enum Trigger {
        FastRecoveryDsack,
        RtoDsack,
        RtoFrto,
    }

    let build_base = |spec: RealConnSpec, finite_ca: bool| -> RealConnPair {
        let mut p = RealConnPair::new(spec, 0x77);
        if finite_ca {
            // Establish finite `ssthresh` genuinely via a real prior loss recovery on 10*MSS:
            // Reno: ssthresh = 5000; CUBIC: ssthresh = 7000.
            p.write_data(10 * MSS as usize);
            p.poll_sender_all().unwrap();
            // Drop seg 0, deliver segs 1..10 -> fast recovery cuts ssthresh cleanly!
            p.drop_packet(0);
            while let Some(i) = p.net.iter().position(|pkt| pkt.from_sender) {
                p.deliver_packet(i).unwrap();
            }
            while let Some(i) = p.net.iter().position(|pkt| !pkt.from_sender) {
                p.deliver_packet(i).unwrap();
                p.poll_sender_all().unwrap();
            }
            p.drain_to_completion().unwrap();
            // Grow cwnd comfortably above `4 * MSS` if recovery exited at small cwnd
            // (e.g. non-PRR CUBIC exits at burst_cap = 2*MSS in CA, needing several RTTs
            // to reach >= 5*MSS so `4 * MSS` fits in a single flight before & after lower_mss!).
            for _ in 0..32 {
                if p.sender_info().cwnd >= 5 * MSS {
                    break;
                }
                p.now += 200_000;
                p.write_data(4 * MSS as usize);
                p.drain_to_completion().unwrap();
            }
            let info = p.sender_info();
            assert!(
                info.ssthresh != MAX_WINDOW
                    && info.ssthresh >= 4000
                    && info.cwnd >= 5 * MSS
                    && !info.recovery
                    && !info.loss,
                "warmup must enter finite-ssthresh CA with cwnd >= 5*MSS (got {:?})",
                info
            );
        }
        p
    };

    let run_spurious_episode = |p: &mut RealConnPair, trigger: Trigger, lower_during: bool| -> Result<(u32, u32, bool), String> {
        let pre_lc = p.sender.loss_counters();
        let mss_now = p.sender_info().mss as usize;
        match trigger {
            Trigger::FastRecoveryDsack => {
                // Send 4 segments (flight <= 4000 <= pre_ssthresh).
                p.write_data(4 * mss_now);
                p.poll_sender_all()?;
                let emitted_data = p.net.iter().filter(|pkt| pkt.from_sender).count();
                if emitted_data < 4 {
                    return Ok((p.sender_info().cwnd, p.sender_info().ssthresh, false));
                }
                // Reorder: deliver segs 1, 2, 3 BEFORE seg 0 (seg 0 stays at index 0!).
                for _ in 0..3 {
                    let i = p.net.iter().rposition(|pkt| pkt.from_sender).unwrap();
                    p.deliver_packet(i)?;
                }
                // Deliver 3 SACK dupACKs -> sender enters fast recovery and retransmits seg 0!
                while let Some(i) = p.net.iter().position(|pkt| !pkt.from_sender) {
                    p.deliver_packet(i)?;
                    p.poll_sender_all()?;
                }
                let in_rec = p.sender_info();
                if !in_rec.recovery {
                    return Ok((in_rec.cwnd, in_rec.ssthresh, false));
                }
                if lower_during {
                    p.lower_mss(HALF_MSS as u16);
                }
                // Now deliver BOTH delayed original seg 0 AND retransmitted seg 0 -> D-SACK!
                // Drop the non-D-SACK full ACK (simulating delayed-ACK coalescing or lost
                // intermediate ACK) so the advancing+D-SACK ACK arrives before undo retires!
                while let Some(i) = p.net.iter().position(|pkt| pkt.from_sender) {
                    p.deliver_packet(i)?;
                }
                if p.net.iter().any(|pkt| !pkt.from_sender && pkt.has_dsack) {
                    while let Some(i) = p
                        .net
                        .iter()
                        .position(|pkt| !pkt.from_sender && !pkt.has_dsack)
                    {
                        p.drop_packet(i);
                    }
                }
                while let Some(i) = p.net.iter().position(|pkt| !pkt.from_sender) {
                    p.deliver_packet(i)?;
                    p.poll_sender_all()?;
                }
                let post = p.sender_info();
                let undid = p.sender.loss_counters().dsack_undos > pre_lc.dsack_undos;
                Ok((post.cwnd, post.ssthresh, undid))
            }
            Trigger::RtoDsack => {
                p.write_data(2 * mss_now);
                p.poll_sender_all()?;
                // Hold originals in `net`, fire RTO and commit head retransmit!
                p.advance_sender_timeout()?;
                p.poll_sender_all()?;
                if lower_during {
                    p.lower_mss(HALF_MSS as u16);
                }
                // Deliver orig 0 -> ACK1000 (advances snd_una past d_left=0), then deliver
                // orig 1 + retx 0 -> drop plain ACK2000 so ACK2000+DSACK arrives before undo retires!
                if let Some(i) = p.net.iter().position(|pkt| pkt.from_sender) {
                    p.deliver_packet(i)?;
                }
                while let Some(i) = p.net.iter().position(|pkt| !pkt.from_sender) {
                    p.deliver_packet(i)?;
                    p.poll_sender_all()?;
                }
                while let Some(i) = p.net.iter().position(|pkt| pkt.from_sender) {
                    p.deliver_packet(i)?;
                }
                if p.net.iter().any(|pkt| !pkt.from_sender && pkt.has_dsack) {
                    while let Some(i) = p
                        .net
                        .iter()
                        .position(|pkt| !pkt.from_sender && !pkt.has_dsack)
                    {
                        p.drop_packet(i);
                    }
                }
                while let Some(i) = p.net.iter().position(|pkt| !pkt.from_sender) {
                    p.deliver_packet(i)?;
                    p.poll_sender_all()?;
                }
                let post = p.sender_info();
                let undid = p.sender.loss_counters().dsack_undos > pre_lc.dsack_undos;
                Ok((post.cwnd, post.ssthresh, undid))
            }
            Trigger::RtoFrto => {
                p.write_data(3 * mss_now);
                p.poll_sender_all()?;
                p.advance_sender_timeout()?;
                p.poll_sender_all()?; // commits RTO head
                if lower_during {
                    p.lower_mss(HALF_MSS as u16);
                }
                // Write 2 fresh unsent segments for F-RTO Step 2 probes!
                p.write_data(2 * p.sender_info().mss as usize);
                // Drop the RTO retransmit (last sender packet) so only originals arrive (pure F-RTO undo, no D-SACK!)
                if let Some(last_retx) = p.net.iter().rposition(|pkt| pkt.from_sender) {
                    p.drop_packet(last_retx);
                }
                // Deliver original seg 0 -> ACK -> enters F-RTO Step 2 -> sends 2 new probes
                if let Some(first_orig) = p.net.iter().position(|pkt| pkt.from_sender) {
                    p.deliver_packet(first_orig)?;
                }
                while let Some(i) = p.net.iter().position(|pkt| !pkt.from_sender) {
                    p.deliver_packet(i)?;
                    p.poll_sender_all()?;
                }
                // Deliver original seg 1 -> 2nd ACK triggers F-RTO undo!
                if let Some(next_orig) = p.net.iter().position(|pkt| pkt.from_sender) {
                    p.deliver_packet(next_orig)?;
                }
                while let Some(i) = p.net.iter().position(|pkt| !pkt.from_sender) {
                    p.deliver_packet(i)?;
                    p.poll_sender_all()?;
                }
                let post = p.sender_info();
                let undid = p.sender.loss_counters().spurious_rto_undos > pre_lc.spurious_rto_undos;
                Ok((post.cwnd, post.ssthresh, undid))
            }
        }
    };

    let mut checked = 0usize;
    let mut both_undid_counts: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    let mut ss_both_undid_counts: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    let mut violations = Vec::new();
    for cc in [CongestionAlgorithm::Reno, CongestionAlgorithm::Cubic] {
        for rec in [RecoveryAlgorithm::Reno, RecoveryAlgorithm::NewReno] {
            for prr in [false, true] {
                for finite_ca in [false, true] {
                    for trigger in [
                        Trigger::FastRecoveryDsack,
                        Trigger::RtoDsack,
                        Trigger::RtoFrto,
                    ] {
                        let frto = matches!(trigger, Trigger::RtoFrto);
                        let spec = RealConnSpec {
                            cc,
                            rec,
                            prr,
                            sack: RealSackMode::TwoWay,
                            frto,
                            timestamps: false,
                            rack: false,
                            tlp: false,
                            ecn: false,
                        };
                        let mut live_ref = build_base(spec, finite_ca);
                        let pre_ss = live_ref.sender_info().ssthresh;
                        live_ref.lower_mss(HALF_MSS as u16);
                        let live_ss = live_ref.sender_info().ssthresh;

                        let mut during = build_base(spec, finite_ca);
                        let during_res = run_spurious_episode(&mut during, trigger, true);

                        let mut before = build_base(spec, finite_ca);
                        before.lower_mss(HALF_MSS as u16);
                        let before_res = run_spurious_episode(&mut before, trigger, false);

                        checked += 1;
                        match (during_res, before_res) {
                            (Err(e), _) => violations.push(format!(
                                "during-error ({cc:?},{rec:?},prr={prr},ca={finite_ca},{trigger:?}): {e}"
                            )),
                            (_, Err(e)) => violations.push(format!(
                                "before-error ({cc:?},{rec:?},prr={prr},ca={finite_ca},{trigger:?}): {e}"
                            )),
                            (Ok((d_cwnd, d_ss, d_undid)), Ok((b_cwnd, b_ss, b_undid))) => {
                                if d_cwnd >= 0x1000_0000 || b_cwnd >= 0x1000_0000 {
                                    violations.push(format!(
                                        "cwnd_sanity ({cc:?},{rec:?},prr={prr},ca={finite_ca},{trigger:?}): \
                                         during_cwnd={d_cwnd} before_cwnd={b_cwnd}"
                                    ));
                                }
                                let cat = format!("{cc:?}/{trigger:?}");
                                if !d_undid || !b_undid {
                                    violations.push(format!(
                                        "silent_undo_skip ({cc:?},{rec:?},prr={prr},ca={finite_ca},{trigger:?}): \
                                         d_undid={d_undid} b_undid={b_undid} d_ss={d_ss} b_ss={b_ss} live_ss={live_ss}"
                                    ));
                                } else if finite_ca {
                                    *both_undid_counts.entry(cat).or_default() += 1;
                                    if d_ss != live_ss || d_ss != b_ss {
                                        violations.push(format!(
                                            "mss_decrease_undo_policy_consistency ({cc:?},{rec:?},prr={prr},{trigger:?}): \
                                             pre_ss={pre_ss}, live_lower_mss(500)={live_ss}, \
                                             before_rec_then_undo={b_ss}, during_rec_lower_then_undo={d_ss}"
                                        ));
                                    }
                                } else {
                                    *ss_both_undid_counts.entry(cat).or_default() += 1;
                                    if d_ss != live_ss || d_ss != b_ss {
                                        violations.push(format!(
                                            "mss_decrease_undo_slowstart_consistency ({cc:?},{rec:?},prr={prr},{trigger:?}): \
                                             pre_ss={pre_ss}, live_lower_mss(500)={live_ss}, \
                                             before_rec_then_undo={b_ss}, during_rec_lower_then_undo={d_ss}"
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    eprintln!(
        "[Deterministic Matrix Test — Real-Connection MSS-Undo Commutativity] checked={checked} \
         finite_ca_undid={both_undid_counts:?} slow_start_undid={ss_both_undid_counts:?} violations={}",
        violations.len()
    );
    for (i, v) in violations.iter().take(16).enumerate() {
        eprintln!("  [RED #{i}] {v}");
    }
    assert!(
        violations.is_empty(),
        "MSS-Decrease Undo Commutativity found {} violation(s) (first: {})",
        violations.len(),
        violations[0]
    );
    for cc in [CongestionAlgorithm::Reno, CongestionAlgorithm::Cubic] {
        for trigger in [
            Trigger::FastRecoveryDsack,
            Trigger::RtoDsack,
            Trigger::RtoFrto,
        ] {
            let cat = format!("{cc:?}/{trigger:?}");
            assert_eq!(
                both_undid_counts.get(&cat).copied().unwrap_or(0),
                4,
                "MSS-undo finite_ca category {cat} must hit all 4 (rec × prr) configs without silent skips"
            );
            assert_eq!(
                ss_both_undid_counts.get(&cat).copied().unwrap_or(0),
                4,
                "MSS-undo slow_start category {cat} must hit all 4 (rec × prr) configs without silent skips"
            );
        }
    }
}

// =============================================================================
// Shared Helper: Strictly Minimal Discovery Tracker for stateright-0.31 BFS
// (stateright-0.31 BfsChecker::spawn_bfs overwrites discoveries on deeper states;
// recording strictly shortest paths inside Model::next_state adds 0 replay cost
// and guarantees strictly minimal counterexamples & witnesses across threads.)
// =============================================================================

#[derive(Clone, Default)]
struct MinDiscoveries(
    std::sync::Arc<std::sync::Mutex<std::collections::BTreeMap<&'static str, (usize, String)>>>,
);

impl MinDiscoveries {
    fn record(&self, name: &'static str, len: usize, detail: impl FnOnce() -> String) {
        let mut guard = self.0.lock().unwrap();
        let replace = guard.get(name).is_none_or(|(best_len, _)| len < *best_len);
        if replace {
            guard.insert(name, (len, detail()));
        }
    }

    fn get(&self, name: &'static str) -> Option<(usize, String)> {
        self.0.lock().unwrap().get(name).cloned()
    }
}

// =============================================================================
// L4 BFS A: Real-Connection Chained Recovery / PRR Bounded Progress (P1 #5)
// =============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
struct PrrProgressScenario {
    cc: CongestionAlgorithm,
    rack: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum PrrProgressAction {
    /// Deliver all in-flight data packets strictly above the 2 lowest distinct sequence numbers
    /// (holds 2 oldest segments -> drives multi-retransmission fast recovery).
    DeliverOooAbove2,
    /// Deliver all in-flight data packets strictly above the lowest sequence number
    /// (holds 1 oldest segment -> drives 1-retransmission or fresh-wave loss).
    DeliverOooAbove1,
    /// Deliver the oldest (FIFO) sender data packet currently in flight.
    DeliverOldestData,
    /// Deliver all remaining sender data packets currently in flight in FIFO order.
    DeliverAllData,
    /// Drop the fresh-wave head packet at `snd_nxt - 4 * MSS` (creating a new 3-SACK-covered loss).
    DropNewWaveHead,
    /// Queue 6 * MSS of fresh application data and immediately poll sender.
    WriteNew6AndPoll,
    /// Deliver the oldest receiver ACK in flight and immediately poll sender (checks PRR progress).
    DeliverOldestAckAndPoll,
    /// Deliver all non-D-SACK receiver ACKs in order, polling sender after each (checks PRR progress).
    DeliverAllNonDsackAcksAndPoll,
    /// Deliver all non-D-SACK receiver ACKs as an RX batch before polling sender.
    DeliverAllNonDsackAcksNoPoll,
    /// Drop all non-D-SACK receiver ACKs currently in flight (models intermediate ACK loss).
    DropAllNonDsackAcks,
    /// Drop the oldest receiver ACK in flight.
    DropOldestAck,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
struct RealPrrProgressObs {
    state_code: u8,
    snd_una: u32,
    snd_nxt: u32,
    cwnd: u32,
    ssthresh: u32,
    recovery: bool,
    loss: bool,
    unacked: u32,
    sacked: u32,
    lost: u32,
    retransmitted: u32,
    total_retrans: u64,
    sack_recoveries: u64,
    dsack_received: u64,
    dsack_undos: u64,
    send_used: usize,
    written_len: usize,
    has_pending_output: bool,
    data_cnt: u8,
    ack_cnt: u8,
    non_dsack_ack_cnt: u8,
    has_new_wave_head: bool,
    distinct_data_seqs: u8,
    net_sig: u64,
}

#[derive(Clone, Debug)]
struct RealPrrProgressState {
    scenario: PrrProgressScenario,
    actions: Vec<PrrProgressAction>,
    obs: RealPrrProgressObs,
    violation: Option<String>,
    saw_multi_retrans: bool,
    saw_chained_undo_then_fresh_recovery_non_rack: bool,
    saw_dsack_undo_rack: bool,
}

impl PartialEq for RealPrrProgressState {
    fn eq(&self, other: &Self) -> bool {
        self.scenario == other.scenario
            && self.obs == other.obs
            && self.violation.is_some() == other.violation.is_some()
            && self.saw_multi_retrans == other.saw_multi_retrans
            && self.saw_chained_undo_then_fresh_recovery_non_rack
                == other.saw_chained_undo_then_fresh_recovery_non_rack
            && self.saw_dsack_undo_rack == other.saw_dsack_undo_rack
    }
}

impl Eq for RealPrrProgressState {}

impl std::hash::Hash for RealPrrProgressState {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.scenario.hash(state);
        self.obs.hash(state);
        self.violation.is_some().hash(state);
        self.saw_multi_retrans.hash(state);
        self.saw_chained_undo_then_fresh_recovery_non_rack.hash(state);
        self.saw_dsack_undo_rack.hash(state);
    }
}

#[derive(Default)]
struct RealPrrProgressBfsModel {
    min_findings: MinDiscoveries,
}

impl RealPrrProgressBfsModel {
    fn min_distinct_data_seqs(pair: &RealConnPair) -> Vec<u32> {
        let mut seqs: Vec<u32> = pair
            .net
            .iter()
            .filter(|p| p.from_sender && p.payload_len > 0)
            .map(|p| p.seq)
            .collect();
        seqs.sort_by(|&a, &b| {
            if a == b {
                std::cmp::Ordering::Equal
            } else if seq_gt(b, a) {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Greater
            }
        });
        seqs.dedup();
        seqs
    }

    fn deliver_ack_and_check_prr(pair: &mut RealConnPair, idx: usize) -> Result<bool, String> {
        let pre_info = pair.sender_info();
        let pre_lc = pair.sender.loss_counters();
        let pre_una = pair.sender_una;
        let pre_sacked = pre_info.sacked;
        pair.deliver_packet(idx)?;
        let post_ack_info = pair.sender_info();
        let post_ack_lc = pair.sender.loss_counters();
        let emitted = pair.poll_sender_all()?;
        let post_poll_info = pair.sender_info();
        let post_poll_lc = pair.sender.loss_counters();

        // Universal PRR Bounded Progress Invariant (RFC 6675 §5 / RFC 9937 §6.2):
        // On EVERY fresh recovery entry (including post-undo chained SACK recovery) OR on any
        // delivery-bearing ACK (`snd_una` advanced or new SACKed segments arrived) during recovery,
        // whenever `in_recovery && has_known_retrans_loss && pipe < cwnd && snd_wnd > 0`,
        // `poll_transmit` immediately after the triggering ACK MUST emit >= 1 repair segment
        // (NEVER leave PRR credit at 0 forcing a 1-second RTO stall — catches P1 #5!).
        let pipe_pkts = post_ack_info
            .unacked
            .saturating_sub(post_ack_info.sacked)
            .saturating_sub(post_ack_info.lost)
            .saturating_add(post_ack_info.retransmitted);
        let pipe_bytes = pipe_pkts.saturating_mul(post_ack_info.mss);
        let has_known_retrans_loss = post_ack_info.lost > post_ack_info.retransmitted;
        let snd_wnd_open = post_ack_info.max_send_window > 0;
        let fresh_recovery_entry =
            (!pre_info.recovery && post_ack_info.recovery)
                || post_ack_lc.sack_recoveries > pre_lc.sack_recoveries;
        let ack_delivered_data =
            seq_gt(pair.sender_una, pre_una) || post_ack_info.sacked > pre_sacked;
        let chained_undo_entry = post_ack_lc.dsack_undos > pre_lc.dsack_undos
            && post_ack_info.recovery
            && post_ack_lc.sack_recoveries > pre_lc.sack_recoveries;

        if post_ack_info.recovery
            && (fresh_recovery_entry || ack_delivered_data)
            && has_known_retrans_loss
            && pipe_bytes < post_ack_info.cwnd
            && snd_wnd_open
            && emitted == 0
        {
            return Err(format!(
                "prr_bounded_progress (P1 #5): in_recovery=true (fresh_entry={fresh_recovery_entry}, \
                 delivered={ack_delivered_data}) with known un-retransmitted loss \
                 (lost={} > retx={}), pipe={} < cwnd={}, snd_wnd={} > 0, \
                 pre_recovery={}, dsack_undos={}->{}, sack_recoveries={}->{}, \
                 total_retrans={}->{}, yet immediate poll_transmit emitted 0 repair segments! \
                 (post_poll_cwnd={}, spec={:?})",
                post_ack_info.lost,
                post_ack_info.retransmitted,
                pipe_bytes,
                post_ack_info.cwnd,
                post_ack_info.max_send_window,
                pre_info.recovery,
                pre_lc.dsack_undos,
                post_ack_lc.dsack_undos,
                pre_lc.sack_recoveries,
                post_ack_lc.sack_recoveries,
                pre_lc.retransmitted_segments,
                post_poll_lc.retransmitted_segments,
                post_poll_info.cwnd,
                pair.spec,
            ));
        }
        Ok(chained_undo_entry)
    }

    fn observe(pair: &RealConnPair) -> RealPrrProgressObs {
        let info = pair.sender_info();
        let lc = pair.sender.loss_counters();
        let mut net_sig = 0xcbf2_9ce4_8422_2325u64;
        let mut data_cnt = 0u8;
        let mut ack_cnt = 0u8;
        let mut non_dsack_ack_cnt = 0u8;
        for p in &pair.net {
            if p.from_sender {
                data_cnt = data_cnt.saturating_add(1);
            } else {
                ack_cnt = ack_cnt.saturating_add(1);
                if !p.has_dsack {
                    non_dsack_ack_cnt = non_dsack_ack_cnt.saturating_add(1);
                }
            }
            let head = (u64::from(p.from_sender) << 63)
                ^ (u64::from(p.has_dsack) << 62)
                ^ (u64::from(p.has_sack) << 61)
                ^ (u64::from(p.flags) << 52)
                ^ (u64::from(p.seq) << 20)
                ^ u64::from(p.ack)
                ^ (p.payload_len as u64);
            net_sig ^= head;
            net_sig = net_sig.wrapping_mul(0x100_0000_01b3);
            // Hash exact TCP header + options bytes so distinct SACK/D-SACK blocks never alias.
            let hdr_len = p.bytes.len().min(60);
            for &b in &p.bytes[..hdr_len] {
                net_sig ^= u64::from(b);
                net_sig = net_sig.wrapping_mul(0x100_0000_01b3);
            }
        }
        let seqs = Self::min_distinct_data_seqs(pair);
        let new_head_seq = pair.sender_max_nxt.wrapping_sub(4 * MSS);
        let has_new_wave_head = pair.written.len() > 10 * MSS as usize
            && seq_gt(new_head_seq, pair.sender_una.wrapping_add(2 * MSS))
            && pair
                .net
                .iter()
                .any(|p| p.from_sender && p.payload_len > 0 && p.seq == new_head_seq);
        RealPrrProgressObs {
            state_code: RealConnBfsModel::state_code(info.state),
            snd_una: pair.sender_una,
            snd_nxt: pair.sender_max_nxt,
            cwnd: info.cwnd,
            ssthresh: info.ssthresh,
            recovery: info.recovery,
            loss: info.loss,
            unacked: info.unacked,
            sacked: info.sacked,
            lost: info.lost,
            retransmitted: info.retransmitted,
            total_retrans: info.total_retrans,
            sack_recoveries: lc.sack_recoveries,
            dsack_received: lc.dsack_received,
            dsack_undos: lc.dsack_undos,
            send_used: info.send_used,
            written_len: pair.written.len(),
            has_pending_output: pair.sender.has_pending_output(),
            data_cnt,
            ack_cnt,
            non_dsack_ack_cnt,
            has_new_wave_head,
            distinct_data_seqs: seqs.len().min(u8::MAX as usize) as u8,
            net_sig,
        }
    }

    fn replay(
        scenario: PrrProgressScenario,
        actions: &[PrrProgressAction],
    ) -> (RealConnPair, Option<String>, bool, bool, bool) {
        let spec = RealConnSpec {
            cc: scenario.cc,
            rec: RecoveryAlgorithm::NewReno,
            prr: true,
            sack: RealSackMode::TwoWay,
            frto: false,
            timestamps: false,
            rack: scenario.rack,
            tlp: false,
            ecn: false,
        };
        let mut pair = RealConnPair::new(spec, 0xA5);
        pair.write_data(10 * MSS as usize);
        if let Err(e) = pair.poll_sender_all() {
            return (pair, Some(e), false, false, false);
        }

        let mut saw_multi_retrans = false;
        let mut saw_chained = false;
        let mut saw_dsack_undo = false;
        for &act in actions {
            let res: Result<(), String> = match act {
                PrrProgressAction::DeliverOooAbove2 => {
                    let seqs = Self::min_distinct_data_seqs(&pair);
                    if seqs.len() > 2 {
                        let keep0 = seqs[0];
                        let keep1 = seqs[1];
                        let mut r = Ok(());
                        while let Some(i) = pair.net.iter().position(|p| {
                            p.from_sender && p.payload_len > 0 && p.seq != keep0 && p.seq != keep1
                        }) {
                            if let Err(e) = pair.deliver_packet(i) {
                                r = Err(e);
                                break;
                            }
                        }
                        r
                    } else {
                        Ok(())
                    }
                }
                PrrProgressAction::DeliverOooAbove1 => {
                    let seqs = Self::min_distinct_data_seqs(&pair);
                    if seqs.len() > 1 {
                        let keep0 = seqs[0];
                        let mut r = Ok(());
                        while let Some(i) = pair
                            .net
                            .iter()
                            .position(|p| p.from_sender && p.payload_len > 0 && p.seq != keep0)
                        {
                            if let Err(e) = pair.deliver_packet(i) {
                                r = Err(e);
                                break;
                            }
                        }
                        r
                    } else {
                        Ok(())
                    }
                }
                PrrProgressAction::DeliverOldestData => {
                    // FIFO delivery order (originals arrive before later retransmissions).
                    if let Some(i) = pair.net.iter().position(|p| p.from_sender && p.payload_len > 0)
                    {
                        pair.deliver_packet(i)
                    } else {
                        Ok(())
                    }
                }
                PrrProgressAction::DeliverAllData => {
                    // FIFO delivery order so originals advance rcv_nxt before retransmitted duplicates
                    // generate D-SACKs.
                    let mut r = Ok(());
                    while let Some(i) =
                        pair.net.iter().position(|p| p.from_sender && p.payload_len > 0)
                    {
                        if let Err(e) = pair.deliver_packet(i) {
                            r = Err(e);
                            break;
                        }
                    }
                    r
                }
                PrrProgressAction::DropNewWaveHead => {
                    let target_seq = pair.sender_max_nxt.wrapping_sub(4 * MSS);
                    if let Some(i) = pair
                        .net
                        .iter()
                        .position(|p| p.from_sender && p.payload_len > 0 && p.seq == target_seq)
                    {
                        pair.drop_packet(i);
                    }
                    Ok(())
                }
                PrrProgressAction::WriteNew6AndPoll => {
                    if pair.written.len() == 10 * MSS as usize {
                        pair.write_data(6 * MSS as usize);
                        pair.poll_sender_all().map(|_| ())
                    } else {
                        Ok(())
                    }
                }
                PrrProgressAction::DeliverOldestAckAndPoll => {
                    if let Some(i) = pair.net.iter().position(|p| !p.from_sender) {
                        match Self::deliver_ack_and_check_prr(&mut pair, i) {
                            Ok(chained) => {
                                saw_chained |= chained;
                                Ok(())
                            }
                            Err(e) => {
                                let lc = pair.sender.loss_counters();
                                if lc.dsack_undos > 0 && lc.sack_recoveries >= 2 {
                                    saw_chained = true;
                                }
                                if lc.dsack_undos > 0 {
                                    saw_dsack_undo = true;
                                }
                                Err(e)
                            }
                        }
                    } else {
                        Ok(())
                    }
                }
                PrrProgressAction::DeliverAllNonDsackAcksAndPoll => {
                    let mut r = Ok(());
                    while let Some(i) = pair.net.iter().position(|p| !p.from_sender && !p.has_dsack)
                    {
                        match Self::deliver_ack_and_check_prr(&mut pair, i) {
                            Ok(chained) => saw_chained |= chained,
                            Err(e) => {
                                let lc = pair.sender.loss_counters();
                                if lc.dsack_undos > 0 && lc.sack_recoveries >= 2 {
                                    saw_chained = true;
                                }
                                if lc.dsack_undos > 0 {
                                    saw_dsack_undo = true;
                                }
                                r = Err(e);
                                break;
                            }
                        }
                    }
                    r
                }
                PrrProgressAction::DeliverAllNonDsackAcksNoPoll => {
                    let mut r = Ok(());
                    while let Some(i) = pair.net.iter().position(|p| !p.from_sender && !p.has_dsack)
                    {
                        if let Err(e) = pair.deliver_packet(i) {
                            r = Err(e);
                            break;
                        }
                    }
                    r
                }
                PrrProgressAction::DropAllNonDsackAcks => {
                    while let Some(i) = pair.net.iter().position(|p| !p.from_sender && !p.has_dsack)
                    {
                        pair.drop_packet(i);
                    }
                    Ok(())
                }
                PrrProgressAction::DropOldestAck => {
                    if let Some(i) = pair.net.iter().position(|p| !p.from_sender) {
                        pair.drop_packet(i);
                    }
                    Ok(())
                }
            };
            let lc = pair.sender.loss_counters();
            if lc.retransmitted_segments >= 2 {
                saw_multi_retrans = true;
            }
            if lc.dsack_undos > 0 {
                saw_dsack_undo = true;
            }
            if lc.dsack_undos > 0 && lc.sack_recoveries >= 2 {
                saw_chained = true;
            }
            if let Err(e) = res {
                return (pair, Some(e), saw_multi_retrans, saw_chained, saw_dsack_undo);
            }
        }
        (pair, None, saw_multi_retrans, saw_chained, saw_dsack_undo)
    }
}

impl Model for RealPrrProgressBfsModel {
    type State = RealPrrProgressState;
    type Action = PrrProgressAction;

    fn init_states(&self) -> Vec<Self::State> {
        let mut init = Vec::new();
        for cc in [CongestionAlgorithm::Cubic, CongestionAlgorithm::Reno] {
            for rack in [false, true] {
                let scenario = PrrProgressScenario { cc, rack };
                let (pair, violation, saw_multi_retrans, saw_chained, saw_dsack_undo) =
                    Self::replay(scenario, &[]);
                init.push(RealPrrProgressState {
                    scenario,
                    actions: Vec::new(),
                    obs: Self::observe(&pair),
                    violation,
                    saw_multi_retrans,
                    saw_chained_undo_then_fresh_recovery_non_rack: !rack && saw_chained,
                    saw_dsack_undo_rack: rack && saw_dsack_undo,
                });
            }
        }
        init
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        if state.violation.is_some() || state.actions.len() >= 10 {
            return;
        }
        let obs = &state.obs;
        if obs.non_dsack_ack_cnt >= 2 {
            actions.push(PrrProgressAction::DeliverAllNonDsackAcksAndPoll);
            if obs.sack_recoveries > 0 && obs.ack_cnt == obs.non_dsack_ack_cnt {
                actions.push(PrrProgressAction::DeliverAllNonDsackAcksNoPoll);
            }
            if obs.ack_cnt > obs.non_dsack_ack_cnt {
                actions.push(PrrProgressAction::DropAllNonDsackAcks);
            }
            if obs.written_len == 10 * MSS as usize && obs.sack_recoveries == 0 {
                actions.push(PrrProgressAction::WriteNew6AndPoll);
            }
            return;
        }
        if obs.ack_cnt > 0 {
            actions.push(PrrProgressAction::DeliverOldestAckAndPoll);
            if obs.ack_cnt > 1 {
                actions.push(PrrProgressAction::DropOldestAck);
            }
            return;
        }
        if obs.distinct_data_seqs > 2 {
            actions.push(PrrProgressAction::DeliverOooAbove2);
        }
        if obs.distinct_data_seqs > 1 && obs.sack_recoveries == 0 {
            actions.push(PrrProgressAction::DeliverOooAbove1);
        }
        if obs.data_cnt > 0 && obs.sack_recoveries > 0 {
            if obs.data_cnt <= 4 {
                actions.push(PrrProgressAction::DeliverOldestData);
            }
            if obs.data_cnt > 1 && obs.data_cnt <= 6 {
                actions.push(PrrProgressAction::DeliverAllData);
            }
        }
        if obs.has_new_wave_head {
            actions.push(PrrProgressAction::DropNewWaveHead);
        }
        if obs.written_len == 10 * MSS as usize && obs.recovery {
            actions.push(PrrProgressAction::WriteNew6AndPoll);
        }
    }

    fn next_state(&self, state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next_actions = state.actions.clone();
        next_actions.push(action);
        let (pair, violation, saw_multi_retrans, saw_chained, saw_dsack_undo) =
            Self::replay(state.scenario, &next_actions);
        let obs = Self::observe(&pair);
        let next = RealPrrProgressState {
            scenario: state.scenario,
            actions: next_actions,
            obs,
            violation,
            saw_multi_retrans: state.saw_multi_retrans || saw_multi_retrans,
            saw_chained_undo_then_fresh_recovery_non_rack: state
                .saw_chained_undo_then_fresh_recovery_non_rack
                || (!state.scenario.rack && saw_chained),
            saw_dsack_undo_rack: state.saw_dsack_undo_rack || (state.scenario.rack && saw_dsack_undo),
        };
        let len = next.actions.len();
        if let Some(ref v) = next.violation {
            self.min_findings.record("prr_bounded_progress", len, || {
                format!(
                    "scenario={:?} len={len}\n    violation={v:?}\n    actions={:?}",
                    next.scenario, next.actions
                )
            });
        }
        if next.saw_multi_retrans {
            self.min_findings
                .record("reached_multi_retrans_recovery", len, || {
                    format!(
                        "scenario={:?} len={len} actions={:?}",
                        next.scenario, next.actions
                    )
                });
        }
        if next.saw_chained_undo_then_fresh_recovery_non_rack {
            self.min_findings.record(
                "reached_chained_undo_then_fresh_recovery_non_rack",
                len,
                || {
                    format!(
                        "scenario={:?} len={len} actions={:?}",
                        next.scenario, next.actions
                    )
                },
            );
        }
        if next.saw_dsack_undo_rack {
            self.min_findings
                .record("reached_dsack_undo_rack", len, || {
                    format!(
                        "scenario={:?} len={len} actions={:?}",
                        next.scenario, next.actions
                    )
                });
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("prr_bounded_progress", |_, s: &RealPrrProgressState| {
                s.violation.is_none()
            }),
            Property::sometimes("reached_multi_retrans_recovery", |_, s: &RealPrrProgressState| {
                s.saw_multi_retrans
            }),
            Property::sometimes(
                "reached_chained_undo_then_fresh_recovery_non_rack",
                |_, s: &RealPrrProgressState| s.saw_chained_undo_then_fresh_recovery_non_rack,
            ),
            Property::sometimes("reached_dsack_undo_rack", |_, s: &RealPrrProgressState| {
                s.saw_dsack_undo_rack
            }),
        ]
    }
}

#[test]
fn stateright_l4_bfs_a_real_conn_prr_chained_progress() {
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get().min(8));
    let model = RealPrrProgressBfsModel::default();
    let findings = model.min_findings.clone();
    let checker = model
        .checker()
        .threads(threads)
        .spawn_bfs()
        .join();
    let unique_states = checker.unique_state_count();
    eprintln!("[L4 BFS A Real-Connection PRR Chained Progress] unique_states={unique_states}");
    if let Some((_, detail)) = findings.get("prr_bounded_progress") {
        eprintln!("  [MINIMAL RED COUNTEREXAMPLE P1 #5] {detail}");
    }
    for witness in [
        "reached_multi_retrans_recovery",
        "reached_chained_undo_then_fresh_recovery_non_rack",
        "reached_dsack_undo_rack",
    ] {
        if let Some((_, detail)) = findings.get(witness) {
            eprintln!("  [witness {witness}] {detail}");
        }
    }
    checker.assert_properties();
}

// =============================================================================
// L4 BFS B: Real-Endpoint GRO & Receive-Memory Pressure
//           (P1 #6, P2 #16, P2 #17, P2 #18)
// =============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum GroPressureScenario {
    /// `accecn = false`, `rcv_cap = 2500`: compares real `Endpoint` scalar vs software GRO
    /// (`input_batch` -> `input_gro_run_in`) vs borrowed GRO (`input_with_metadata`).
    SoftwareGroAndOfo5,
    /// `accecn = true`, `rcv_cap = 1500`: compares real `Endpoint` scalar vs borrowed GRO
    /// (`input_with_metadata`) with AccECN CE accounting under OOO-prune expansion pressure.
    BorrowedGroAccEcn,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum GroPressureAction {
    DeliverInOrder100,
    DeliverOooDisjoint1,
    DeliverOooDisjoint5,
    DeliverGro2x100Clean,
    DeliverGro2x250Ooo,
    DeliverGro2x800Ce,
    ShrinkBudgetToUsed,
    RestoreBudget,
    Read1B,
    ReadAll,
    PollAck,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
struct GroEndpointObs {
    rcv_nxt: u32,
    rcv_wnd: u32,
    readable: usize,
    r_cep: u64,
    r_ceb: u64,
    buf_bytes: usize,
    budget_tight: bool,
    ofo_pruned: u64,
    rmem_drop: bool,
    backpressured: bool,
    last_ack_win: Option<u16>,
    last_ack_ace: Option<u8>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
struct RealGroPressureObs {
    scalar: GroEndpointObs,
    gro: GroEndpointObs,
    borrowed: GroEndpointObs,
    ooo_slots_mask: u8,
    recovered_after_bp: bool,
}

#[derive(Clone, Debug)]
struct RealGroPressureState {
    scenario: GroPressureScenario,
    actions: Vec<GroPressureAction>,
    obs: RealGroPressureObs,
    viol_strict_payload_budget_borrowed: Option<String>,
    viol_strict_payload_budget_scalar_soft: Option<String>,
    viol_read_cancels_backpressure: Option<String>,
    viol_gro_clears_zero_window: Option<String>,
    viol_gro_pressure_ece: Option<String>,
    saw_5_ooo_replacement: bool,
    saw_post_backpressure_read1: bool,
    saw_gro_after_budget_recovery: bool,
    saw_gro_ooo_prune_alloc_fail_ce: bool,
}

impl PartialEq for RealGroPressureState {
    fn eq(&self, other: &Self) -> bool {
        self.scenario == other.scenario
            && self.obs == other.obs
            && self.viol_strict_payload_budget_borrowed.is_some()
                == other.viol_strict_payload_budget_borrowed.is_some()
            && self.viol_strict_payload_budget_scalar_soft.is_some()
                == other.viol_strict_payload_budget_scalar_soft.is_some()
            && self.viol_read_cancels_backpressure.is_some()
                == other.viol_read_cancels_backpressure.is_some()
            && self.viol_gro_clears_zero_window.is_some()
                == other.viol_gro_clears_zero_window.is_some()
            && self.viol_gro_pressure_ece.is_some() == other.viol_gro_pressure_ece.is_some()
            && self.saw_5_ooo_replacement == other.saw_5_ooo_replacement
            && self.saw_post_backpressure_read1 == other.saw_post_backpressure_read1
            && self.saw_gro_after_budget_recovery == other.saw_gro_after_budget_recovery
            && self.saw_gro_ooo_prune_alloc_fail_ce == other.saw_gro_ooo_prune_alloc_fail_ce
    }
}

impl Eq for RealGroPressureState {}

impl std::hash::Hash for RealGroPressureState {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.scenario.hash(state);
        self.obs.hash(state);
        self.viol_strict_payload_budget_borrowed.is_some().hash(state);
        self.viol_strict_payload_budget_scalar_soft
            .is_some()
            .hash(state);
        self.viol_read_cancels_backpressure.is_some().hash(state);
        self.viol_gro_clears_zero_window.is_some().hash(state);
        self.viol_gro_pressure_ece.is_some().hash(state);
        self.saw_5_ooo_replacement.hash(state);
        self.saw_post_backpressure_read1.hash(state);
        self.saw_gro_after_budget_recovery.hash(state);
        self.saw_gro_ooo_prune_alloc_fail_ce.hash(state);
    }
}

#[derive(Default)]
struct RealGroPressureBfsModel {
    min_findings: MinDiscoveries,
}

impl RealGroPressureBfsModel {
    fn ep_obs(
        h: &GroEndpointDiffHarness,
        backpressured: bool,
        last_ack: Option<(u16, u8)>,
    ) -> GroEndpointObs {
        let s = h.snapshot();
        GroEndpointObs {
            rcv_nxt: s.rcv_nxt,
            rcv_wnd: s.rcv_wnd,
            readable: s.readable_bytes,
            r_cep: s.r_cep,
            r_ceb: s.r_ceb,
            buf_bytes: s.buffer_bytes,
            budget_tight: h.max_buffer_bytes() < usize::MAX / 4,
            ofo_pruned: h.ofo_pruned_count(),
            rmem_drop: h.had_rmem_drop(),
            backpressured,
            last_ack_win: last_ack.map(|x| x.0),
            last_ack_ace: last_ack.map(|x| x.1),
        }
    }

    fn check_strict_budget(
        name: &str,
        act: GroPressureAction,
        h: &GroEndpointDiffHarness,
        pre_readable: usize,
        pre_buf: usize,
        pre_overhead: usize,
    ) -> Option<String> {
        if pre_readable == 0 {
            return None;
        }
        // Zero-slack payload budget check: `rx_container_overhead = storage - occupied`, so every
        // payload byte cancels to 0 and ONLY genuine net container overhead growth is allowed.
        let post_overhead = h.rx_container_overhead();
        let net_container_growth = post_overhead.saturating_sub(pre_overhead);
        let allowed = h
            .max_buffer_bytes()
            .max(pre_buf)
            .saturating_add(net_container_growth);
        if h.buffer_bytes() > allowed {
            Some(format!(
                "strict_payload_budget on {name} at {act:?}: used={} pre_buf={pre_buf} \
                 max_buf={} pre_ov={pre_overhead} post_ov={post_overhead} \
                 net_container_growth={net_container_growth} > allowed={allowed} \
                 (overshoot={}B, ofo_pruned={})",
                h.buffer_bytes(),
                h.max_buffer_bytes(),
                h.buffer_bytes() - allowed,
                h.ofo_pruned_count(),
            ))
        } else {
            None
        }
    }

    fn replay(scenario: GroPressureScenario, actions: &[GroPressureAction]) -> RealGroPressureState {
        let (rcv_cap, accecn) = match scenario {
            GroPressureScenario::SoftwareGroAndOfo5 => (2500usize, false),
            GroPressureScenario::BorrowedGroAccEcn => (1500usize, true),
        };
        let init_budget = usize::MAX / 2;
        let mut scalar = GroEndpointDiffHarness::new(rcv_cap, init_budget, true, accecn);
        let mut soft_gro = GroEndpointDiffHarness::new(rcv_cap, init_budget, true, accecn);
        let mut borrowed = GroEndpointDiffHarness::new(rcv_cap, init_budget, true, accecn);
        let base = scalar.initial_seq();
        let mut now = 10u64;

        let mut bp = [false; 3]; // scalar, soft_gro, borrowed
        let mut last_ack: [Option<(u16, u8)>; 3] = [None; 3];
        let mut ooo_slots_mask = 0u8;
        let mut recovered_after_bp = false;

        let mut viol_strict_payload_budget_borrowed: Option<String> = None;
        let mut viol_strict_payload_budget_scalar_soft: Option<String> = None;
        let mut viol_read_cancels_backpressure: Option<String> = None;
        let mut viol_gro_clears_zero_window: Option<String> = None;
        let mut viol_gro_pressure_ece: Option<String> = None;

        let mut saw_5_ooo_replacement = false;
        let mut saw_post_backpressure_read1 = false;
        let mut saw_gro_after_budget_recovery = false;
        let mut saw_gro_ooo_prune_alloc_fail_ce = false;

        let clean_tc = if accecn { 2u8 } else { 0u8 };

        for &act in actions {
            now += 10;
            let pre_readable = [
                scalar.snapshot().readable_bytes,
                soft_gro.snapshot().readable_bytes,
                borrowed.snapshot().readable_bytes,
            ];
            let pre_buf = [
                scalar.buffer_bytes(),
                soft_gro.buffer_bytes(),
                borrowed.buffer_bytes(),
            ];
            let pre_ov = [
                scalar.rx_container_overhead(),
                soft_gro.rx_container_overhead(),
                borrowed.rx_container_overhead(),
            ];
            let pre_pruned = [
                scalar.ofo_pruned_count(),
                soft_gro.ofo_pruned_count(),
                borrowed.ofo_pruned_count(),
            ];
            let pre_nxt = [
                scalar.snapshot().rcv_nxt,
                soft_gro.snapshot().rcv_nxt,
                borrowed.snapshot().rcv_nxt,
            ];

            match act {
                GroPressureAction::DeliverInOrder100 => {
                    let seq = pre_nxt[0];
                    let data = [0x11u8; 100];
                    for (i, h) in [&mut scalar, &mut soft_gro, &mut borrowed]
                        .into_iter()
                        .enumerate()
                    {
                        let s_pre = h.snapshot();
                        h.feed_single(now, seq, &data, 0, clean_tc);
                        let s_post = h.snapshot();
                        if s_post.rcv_nxt == s_pre.rcv_nxt && h.had_rmem_drop() {
                            bp[i] = true;
                        } else if s_post.rcv_nxt != s_pre.rcv_nxt {
                            bp[i] = false;
                        }
                    }
                }
                GroPressureAction::DeliverOooDisjoint1 => {
                    let ooo = [0x22u8; 100];
                    let seq = base.wrapping_add(800);
                    for h in [&mut scalar, &mut soft_gro, &mut borrowed] {
                        h.feed_single(now, seq, &ooo, 0, clean_tc);
                    }
                    ooo_slots_mask |= 1 << 0;
                }
                GroPressureAction::DeliverOooDisjoint5 => {
                    let ooo = [0x22u8; 100];
                    // 4 lower disjoint OOO entries below `base + 750` + 5th entry at `base + 1400`:
                    // ensures `prune_ofo(base + 750)` evicts ONLY the 5th entry (`5 -> 4`),
                    // directly exposing the `5 -> 4 -> 5` BTreeMap node boundary (P1 #6)!
                    for (k, off) in [150u32, 300, 450, 600, 1400].into_iter().enumerate() {
                        let seq = base.wrapping_add(off);
                        for h in [&mut scalar, &mut soft_gro, &mut borrowed] {
                            h.feed_single(now + k as u64, seq, &ooo, 0, clean_tc);
                        }
                        ooo_slots_mask |= 1 << k;
                    }
                }
                GroPressureAction::DeliverGro2x100Clean => {
                    let seq = pre_nxt[0];
                    let agg = [0x33u8; 200];
                    let s0 = scalar.snapshot().rcv_nxt;
                    let g0 = soft_gro.snapshot().rcv_nxt;
                    let b0 = borrowed.snapshot().rcv_nxt;
                    let _ = scalar.feed_per_segment(now, seq, &agg, 0, clean_tc, 100);
                    soft_gro.feed_explicit_gro_batch(now, seq, &agg, 0, clean_tc, 100);
                    borrowed.feed_borrowed_gro(now, seq, &agg, 0, clean_tc, 100);
                    if recovered_after_bp
                        && scalar.snapshot().rcv_nxt != s0
                        && soft_gro.snapshot().rcv_nxt != g0
                    {
                        saw_gro_after_budget_recovery = true;
                    }
                    for (i, (h, n0)) in [
                        (&scalar, s0),
                        (&soft_gro, g0),
                        (&borrowed, b0),
                    ]
                    .into_iter()
                    .enumerate()
                    {
                        if h.snapshot().rcv_nxt != n0 {
                            bp[i] = false;
                        } else if h.had_rmem_drop() {
                            bp[i] = true;
                        }
                    }
                }
                GroPressureAction::DeliverGro2x250Ooo => {
                    let seq = base.wrapping_add(750);
                    let agg = [0x44u8; 500];
                    let had_5_ooo = ooo_slots_mask.count_ones() >= 5;
                    // Use `feed_single` per constituent on `scalar` (identical `input_with_traffic_class`
                    // wire calls) so `feed_per_segment`'s internal panic assert does not abort the BFS
                    // thread before `check_strict_budget` records both `borrowed_gro` (P1 #6) and
                    // `scalar`/`soft_gro` counterexamples cleanly!
                    scalar.feed_single(now, seq, &agg[..250], 0, clean_tc);
                    scalar.feed_single(now, seq.wrapping_add(250), &agg[250..], 0, clean_tc);
                    soft_gro.feed_explicit_gro_batch(now, seq, &agg, 0, clean_tc, 250);
                    borrowed.feed_borrowed_gro(now, seq, &agg, 0, clean_tc, 250);
                    if had_5_ooo
                        && (borrowed.ofo_pruned_count() > pre_pruned[2]
                            || scalar.ofo_pruned_count() > pre_pruned[0])
                    {
                        saw_5_ooo_replacement = true;
                    }
                }
                GroPressureAction::DeliverGro2x800Ce => {
                    let agg = [0x55u8; 1600];
                    let _ = scalar.feed_per_segment(now, base, &agg, 0, 3, 800);
                    soft_gro.feed_explicit_gro_batch(now, base, &agg, 0, 3, 800);
                    borrowed.feed_borrowed_gro(now, base, &agg, 0, 3, 800);
                    let b_snap = borrowed.snapshot();
                    let s_snap = scalar.snapshot();
                    if borrowed.ofo_pruned_count() > pre_pruned[2]
                        && b_snap.rcv_nxt == base.wrapping_add(800)
                        && s_snap.rcv_nxt == base.wrapping_add(800)
                    {
                        saw_gro_ooo_prune_alloc_fail_ce = true;
                    }
                    // Universal AccECN pressure equivalence (P2 #18):
                    if accecn
                        && b_snap.rcv_nxt == s_snap.rcv_nxt
                        && b_snap.readable_bytes == s_snap.readable_bytes
                        && (b_snap.r_cep != s_snap.r_cep || b_snap.r_ceb != s_snap.r_ceb)
                        && viol_gro_pressure_ece.is_none()
                    {
                        viol_gro_pressure_ece = Some(format!(
                            "gro_pressure_ece_equivalence (P2 #18): Borrowed GRO accepted same stream \
                             (rcv_nxt={}, readable={}) after OOO-prune alloc failure (ofo_pruned={}), \
                             yet AccECN counters diverged: borrowed=(r_cep={}, r_ceb={}) vs \
                             scalar=(r_cep={}, r_ceb={})",
                            b_snap.rcv_nxt,
                            b_snap.readable_bytes,
                            borrowed.ofo_pruned_count(),
                            b_snap.r_cep,
                            b_snap.r_ceb,
                            s_snap.r_cep,
                            s_snap.r_ceb,
                        ));
                    }
                }
                GroPressureAction::ShrinkBudgetToUsed => {
                    for h in [&mut scalar, &mut soft_gro, &mut borrowed] {
                        let cur = h.buffer_bytes();
                        h.set_max_buffer_bytes(cur);
                    }
                    recovered_after_bp = false;
                }
                GroPressureAction::RestoreBudget => {
                    let was_bp = bp[0] || bp[1] || bp[2];
                    for h in [&mut scalar, &mut soft_gro, &mut borrowed] {
                        h.set_max_buffer_bytes(init_budget);
                    }
                    if was_bp {
                        recovered_after_bp = true;
                    }
                }
                GroPressureAction::Read1B => {
                    for (i, h) in [&mut scalar, &mut soft_gro, &mut borrowed]
                        .into_iter()
                        .enumerate()
                    {
                        let _ = h.read_bytes(1);
                        if bp[i] && h.buffer_bytes() >= h.max_buffer_bytes() {
                            saw_post_backpressure_read1 = true;
                        }
                        if h.buffer_bytes() < h.max_buffer_bytes() {
                            bp[i] = false;
                        }
                    }
                }
                GroPressureAction::ReadAll => {
                    for (i, h) in [&mut scalar, &mut soft_gro, &mut borrowed]
                        .into_iter()
                        .enumerate()
                    {
                        let _ = h.read_all();
                        if h.buffer_bytes() < h.max_buffer_bytes() {
                            bp[i] = false;
                        }
                    }
                }
                GroPressureAction::PollAck => {
                    let s_ack = scalar.poll_ack_full(now);
                    let g_ack = soft_gro.poll_ack_full(now);
                    let b_ack = borrowed.poll_ack_full(now);
                    if let Some(a) = s_ack {
                        last_ack[0] = Some((a.window, a.ace));
                    }
                    if let Some(a) = g_ack {
                        last_ack[1] = Some((a.window, a.ace));
                    }
                    if let Some(a) = b_ack {
                        last_ack[2] = Some((a.window, a.ace));
                    }
                    // Universal Invariant 2 (P2 #16): reading 1 byte without dropping
                    // `endpoint.buffer_bytes()` below `max_buffer_bytes` MUST NOT advertise a
                    // non-zero wire window while `ProtoMem` would still reject incoming data!
                    for (i, (name, h, ack)) in [
                        ("scalar", &scalar, s_ack),
                        ("soft_gro", &soft_gro, g_ack),
                        ("borrowed", &borrowed, b_ack),
                    ]
                    .into_iter()
                    .enumerate()
                    {
                        if let Some(a) = ack
                            && bp[i]
                            && h.buffer_bytes() >= h.max_buffer_bytes()
                            && a.window != 0
                            && viol_read_cancels_backpressure.is_none()
                        {
                            viol_read_cancels_backpressure = Some(format!(
                                "read_does_not_cancel_unreleased_backpressure (P2 #16) on {name}: \
                                 advertised wire window={} != 0 while still backpressured and \
                                 buffer_bytes={} >= max_buffer_bytes={} (rcv_nxt={}, readable={})",
                                a.window,
                                h.buffer_bytes(),
                                h.max_buffer_bytes(),
                                h.snapshot().rcv_nxt,
                                h.snapshot().readable_bytes,
                            ));
                        }
                    }
                    // Universal Invariant 3 (P2 #17): after budget recovery + successful software
                    // GRO receive, wire advertised window MUST match scalar (clearing zero-window)!
                    let s_snap = scalar.snapshot();
                    let g_snap = soft_gro.snapshot();
                    if scenario == GroPressureScenario::SoftwareGroAndOfo5
                        && s_snap.rcv_nxt == g_snap.rcv_nxt
                        && s_snap.readable_bytes == g_snap.readable_bytes
                        && let (Some(sa), Some(ga)) = (s_ack, g_ack)
                        && sa.window > 0
                        && ga.window == 0
                        && viol_gro_clears_zero_window.is_none()
                    {
                        viol_gro_clears_zero_window = Some(format!(
                            "gro_clears_zero_window_after_recovery (P2 #17): after budget recovery \
                             + software GRO receive (rcv_nxt={}, readable={}), scalar wire ACK \
                             advertised window={} while software GRO wire ACK stuck at window=0!",
                            s_snap.rcv_nxt,
                            s_snap.readable_bytes,
                            sa.window,
                        ));
                    }
                    // Universal Invariant 4 (P2 #18 wire ACE check):
                    let b_snap = borrowed.snapshot();
                    if accecn
                        && b_snap.rcv_nxt == s_snap.rcv_nxt
                        && b_snap.readable_bytes == s_snap.readable_bytes
                        && let (Some(sa), Some(ba)) = (s_ack, b_ack)
                        && ba.ace != sa.ace
                        && viol_gro_pressure_ece.is_none()
                    {
                        viol_gro_pressure_ece = Some(format!(
                            "gro_pressure_ece_equivalence (P2 #18 wire ACE): borrowed wire ACE={} \
                             != scalar wire ACE={} for identical rcv_nxt={} readable={}",
                            ba.ace, sa.ace, b_snap.rcv_nxt, b_snap.readable_bytes,
                        ));
                    }
                }
            }

            // Universal Invariant 1: zero-slack payload budget check after every RX action:
            // - `borrowed` catches P1 #6 (`5->4->5` BTreeMap threshold +400B payload overshoot)!
            // - `scalar`/`soft_gro` independently catches BOTH P1 #6 AND the brand-new `1->0->1`
            //   `try_rmem_schedule` OOO reroot +150B overshoot!
            if matches!(
                act,
                GroPressureAction::DeliverInOrder100
                    | GroPressureAction::DeliverOooDisjoint1
                    | GroPressureAction::DeliverOooDisjoint5
                    | GroPressureAction::DeliverGro2x100Clean
                    | GroPressureAction::DeliverGro2x250Ooo
                    | GroPressureAction::DeliverGro2x800Ce
            ) {
                if viol_strict_payload_budget_borrowed.is_none() {
                    viol_strict_payload_budget_borrowed = Self::check_strict_budget(
                        "borrowed_gro (P1 #6)",
                        act,
                        &borrowed,
                        pre_readable[2],
                        pre_buf[2],
                        pre_ov[2],
                    );
                }
                if viol_strict_payload_budget_scalar_soft.is_none() {
                    for (i, (name, h)) in [(0, ("scalar", &scalar)), (1, ("soft_gro", &soft_gro))] {
                        if let Some(v) = Self::check_strict_budget(
                            name,
                            act,
                            h,
                            pre_readable[i],
                            pre_buf[i],
                            pre_ov[i],
                        ) {
                            viol_strict_payload_budget_scalar_soft = Some(v);
                            break;
                        }
                    }
                }
            }
        }

        let obs = RealGroPressureObs {
            scalar: Self::ep_obs(&scalar, bp[0], last_ack[0]),
            gro: Self::ep_obs(&soft_gro, bp[1], last_ack[1]),
            borrowed: Self::ep_obs(&borrowed, bp[2], last_ack[2]),
            ooo_slots_mask,
            recovered_after_bp,
        };
        RealGroPressureState {
            scenario,
            actions: actions.to_vec(),
            obs,
            viol_strict_payload_budget_borrowed,
            viol_strict_payload_budget_scalar_soft,
            viol_read_cancels_backpressure,
            viol_gro_clears_zero_window,
            viol_gro_pressure_ece,
            saw_5_ooo_replacement,
            saw_post_backpressure_read1,
            saw_gro_after_budget_recovery,
            saw_gro_ooo_prune_alloc_fail_ce,
        }
    }
}

impl Model for RealGroPressureBfsModel {
    type State = RealGroPressureState;
    type Action = GroPressureAction;

    fn init_states(&self) -> Vec<Self::State> {
        vec![
            Self::replay(GroPressureScenario::SoftwareGroAndOfo5, &[]),
            Self::replay(GroPressureScenario::BorrowedGroAccEcn, &[]),
        ]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        if state.actions.len() >= 6
            || state.viol_strict_payload_budget_borrowed.is_some()
            || state.viol_strict_payload_budget_scalar_soft.is_some()
            || state.viol_read_cancels_backpressure.is_some()
            || state.viol_gro_clears_zero_window.is_some()
            || state.viol_gro_pressure_ece.is_some()
        {
            return;
        }
        let obs = &state.obs;
        let last = state.actions.last().copied();
        if obs.scalar.readable == 0 {
            actions.push(GroPressureAction::DeliverInOrder100);
            return;
        }
        actions.push(GroPressureAction::DeliverInOrder100);
        if obs.ooo_slots_mask == 0 {
            actions.push(GroPressureAction::DeliverOooDisjoint1);
            if state.scenario == GroPressureScenario::SoftwareGroAndOfo5 {
                actions.push(GroPressureAction::DeliverOooDisjoint5);
            }
        }
        if state.scenario == GroPressureScenario::SoftwareGroAndOfo5 {
            actions.push(GroPressureAction::DeliverGro2x100Clean);
            if obs.ooo_slots_mask != 0 {
                actions.push(GroPressureAction::DeliverGro2x250Ooo);
            }
        } else if obs.ooo_slots_mask != 0 {
            actions.push(GroPressureAction::DeliverGro2x800Ce);
        }
        if !obs.scalar.budget_tight {
            actions.push(GroPressureAction::ShrinkBudgetToUsed);
        } else {
            actions.push(GroPressureAction::RestoreBudget);
        }
        if obs.scalar.readable > 0 && last != Some(GroPressureAction::Read1B) {
            actions.push(GroPressureAction::Read1B);
            if obs.scalar.readable > 100 && !obs.scalar.budget_tight {
                actions.push(GroPressureAction::ReadAll);
            }
        }
        if last != Some(GroPressureAction::PollAck) {
            actions.push(GroPressureAction::PollAck);
        }
    }

    fn next_state(&self, state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next_actions = state.actions.clone();
        next_actions.push(action);
        let next = Self::replay(state.scenario, &next_actions);
        let len = next.actions.len();
        for (name, viol) in [
            (
                "strict_payload_budget",
                next.viol_strict_payload_budget_borrowed.as_deref(),
            ),
            (
                "strict_payload_budget_scalar_and_soft_gro",
                next.viol_strict_payload_budget_scalar_soft.as_deref(),
            ),
            (
                "read_does_not_cancel_unreleased_backpressure",
                next.viol_read_cancels_backpressure.as_deref(),
            ),
            (
                "gro_clears_zero_window_after_recovery",
                next.viol_gro_clears_zero_window.as_deref(),
            ),
            (
                "gro_pressure_ece_equivalence",
                next.viol_gro_pressure_ece.as_deref(),
            ),
        ] {
            if let Some(v) = viol {
                self.min_findings.record(name, len, || {
                    format!(
                        "scenario={:?} len={len}\n    violation={v:?}\n    actions={:?}",
                        next.scenario, next.actions
                    )
                });
            }
        }
        for (name, hit) in [
            ("reached_5_ooo_replacement", next.saw_5_ooo_replacement),
            ("reached_post_backpressure_read1", next.saw_post_backpressure_read1),
            (
                "reached_gro_after_budget_recovery",
                next.saw_gro_after_budget_recovery,
            ),
            (
                "reached_gro_ooo_prune_alloc_fail_ce",
                next.saw_gro_ooo_prune_alloc_fail_ce,
            ),
        ] {
            if hit {
                self.min_findings.record(name, len, || {
                    format!(
                        "scenario={:?} len={len} actions={:?}",
                        next.scenario, next.actions
                    )
                });
            }
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("strict_payload_budget", |_, s: &RealGroPressureState| {
                s.viol_strict_payload_budget_borrowed.is_none()
            }),
            Property::always(
                "strict_payload_budget_scalar_and_soft_gro",
                |_, s: &RealGroPressureState| s.viol_strict_payload_budget_scalar_soft.is_none(),
            ),
            Property::always(
                "read_does_not_cancel_unreleased_backpressure",
                |_, s: &RealGroPressureState| s.viol_read_cancels_backpressure.is_none(),
            ),
            Property::always(
                "gro_clears_zero_window_after_recovery",
                |_, s: &RealGroPressureState| s.viol_gro_clears_zero_window.is_none(),
            ),
            Property::always("gro_pressure_ece_equivalence", |_, s: &RealGroPressureState| {
                s.viol_gro_pressure_ece.is_none()
            }),
            Property::sometimes("reached_5_ooo_replacement", |_, s: &RealGroPressureState| {
                s.saw_5_ooo_replacement
            }),
            Property::sometimes("reached_post_backpressure_read1", |_, s: &RealGroPressureState| {
                s.saw_post_backpressure_read1
            }),
            Property::sometimes(
                "reached_gro_after_budget_recovery",
                |_, s: &RealGroPressureState| s.saw_gro_after_budget_recovery,
            ),
            Property::sometimes(
                "reached_gro_ooo_prune_alloc_fail_ce",
                |_, s: &RealGroPressureState| s.saw_gro_ooo_prune_alloc_fail_ce,
            ),
        ]
    }
}

#[test]
fn stateright_l4_bfs_b_real_endpoint_gro_pressure() {
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get().min(8));
    let model = RealGroPressureBfsModel::default();
    let findings = model.min_findings.clone();
    let checker = model
        .checker()
        .threads(threads)
        .spawn_bfs()
        .join();
    let unique_states = checker.unique_state_count();
    eprintln!("[L4 BFS B Real-Endpoint GRO & Receive-Memory Pressure] unique_states={unique_states}");
    for prop in [
        "strict_payload_budget",
        "strict_payload_budget_scalar_and_soft_gro",
        "read_does_not_cancel_unreleased_backpressure",
        "gro_clears_zero_window_after_recovery",
        "gro_pressure_ece_equivalence",
    ] {
        if let Some((_, detail)) = findings.get(prop) {
            eprintln!("  [MINIMAL RED COUNTEREXAMPLE {prop}] {detail}");
        }
    }
    for witness in [
        "reached_5_ooo_replacement",
        "reached_post_backpressure_read1",
        "reached_gro_after_budget_recovery",
        "reached_gro_ooo_prune_alloc_fail_ce",
    ] {
        if let Some((_, detail)) = findings.get(witness) {
            eprintln!("  [witness {witness}] {detail}");
        }
    }
    checker.assert_properties();
}

// =============================================================================
// L4 BFS C1: Real-Endpoint Reservation SACK-Debt & MTU-Shrink SYN-ACK
//            (P2 #9, P2 #11)
// =============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum AckMtuScenario {
    AckSackDebt { accecn: bool },
    SynAckMtuShrink { accecn: bool },
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum CapChoice {
    Cap32,
    Cap40,
    Cap44,
    Cap1500,
}

impl CapChoice {
    fn bytes(self) -> usize {
        match self {
            CapChoice::Cap32 => 32,
            CapChoice::Cap40 => 40,
            CapChoice::Cap44 => 44,
            CapChoice::Cap1500 => 1500,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum AckMtuAction {
    DeliverOooDisjoint { count: u8, ce: bool },
    ReserveAndAccept(CapChoice),
    ReserveOnly,
    AcceptReservation,
    RejectReservation,
    ShrinkPathMtu(u32),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
struct RealAckMtuObs {
    state_code: u8,
    ooo_delivered: u8,
    expected_sack_debt: u8,
    sack_reports_emitted: u8,
    has_pending_output: bool,
    reserved_active: bool,
    reserved_len: u16,
    current_mtu: u32,
    last_emitted_len: u16,
    last_emitted_sack_blocks: u8,
    synack_accepted: bool,
}

#[derive(Clone, Debug)]
struct RealAckMtuState {
    scenario: AckMtuScenario,
    actions: Vec<AckMtuAction>,
    obs: RealAckMtuObs,
    viol_sack_debt: Option<String>,
    viol_synack_mtu_shrink: Option<String>,
    viol_shared_repoll_buf: Option<String>,
    saw_tight_cap_sack_omission: bool,
    saw_unconstrained_sack_report: bool,
    saw_synack_mtu_shrink_repoll: bool,
}

impl PartialEq for RealAckMtuState {
    fn eq(&self, other: &Self) -> bool {
        self.scenario == other.scenario
            && self.obs == other.obs
            && self.viol_sack_debt.is_some() == other.viol_sack_debt.is_some()
            && self.viol_synack_mtu_shrink.is_some() == other.viol_synack_mtu_shrink.is_some()
            && self.viol_shared_repoll_buf.is_some() == other.viol_shared_repoll_buf.is_some()
            && self.saw_tight_cap_sack_omission == other.saw_tight_cap_sack_omission
            && self.saw_unconstrained_sack_report == other.saw_unconstrained_sack_report
            && self.saw_synack_mtu_shrink_repoll == other.saw_synack_mtu_shrink_repoll
    }
}

impl Eq for RealAckMtuState {}

impl std::hash::Hash for RealAckMtuState {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.scenario.hash(state);
        self.obs.hash(state);
        self.viol_sack_debt.is_some().hash(state);
        self.viol_synack_mtu_shrink.is_some().hash(state);
        self.viol_shared_repoll_buf.is_some().hash(state);
        self.saw_tight_cap_sack_omission.hash(state);
        self.saw_unconstrained_sack_report.hash(state);
        self.saw_synack_mtu_shrink_repoll.hash(state);
    }
}

#[derive(Default)]
struct RealAckSackDebtAndMtuShrinkBfsModel {
    min_findings: MinDiscoveries,
}

impl RealAckSackDebtAndMtuShrinkBfsModel {
    fn cfg(accecn: bool, mtu: u32) -> ConnectionConfig {
        ConnectionConfig {
            mss: 1460,
            timestamps: true,
            sack: true,
            ecn: true,
            ecn_initiate: true,
            accecn,
            nagle: false,
            delayed_ack_us: 0,
            adaptive_ack: false,
            pmtud: Some(PmtudConfig::new(mtu)),
            send_capacity: 65_536,
            receive_capacity: 65_536,
            ..ConnectionConfig::default()
        }
    }

    fn reference_synack_succeeds_at_initial_mtu(accecn: bool, mtu: u32) -> bool {
        let cli_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 91, 0, 1)), 49001);
        let srv_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 91, 0, 2)), 8091);
        let mut cli = Endpoint::new(
            EndpointConfig {
                max_connections: 4,
                max_listeners: 2,
                connection: Self::cfg(accecn, 1500),
                ..EndpointConfig::default()
            },
            [0x71; 32],
            1000,
            |_| true,
        )
        .unwrap();
        let mut srv = Endpoint::new(
            EndpointConfig {
                max_connections: 4,
                max_listeners: 2,
                connection: Self::cfg(accecn, mtu),
                ..EndpointConfig::default()
            },
            [0x72; 32],
            1000,
            |_| true,
        )
        .unwrap();
        srv.enable_output_reservations().unwrap();
        let _l = srv.listen(srv_addr, 4).unwrap();
        let _cid = cli.connect(1000, cli_addr, srv_addr).unwrap();
        let mut buf = [0u8; 2048];
        let syn = cli.poll_transmit(1000, &mut buf, 8).unwrap().packet.unwrap();
        srv.input_with_traffic_class(1010, syn.ip, syn.ecn, &buf[..syn.len])
            .unwrap();
        match srv.poll_reserved_transmit(1020, &mut buf, 8) {
            Ok((poll, Some(tok))) => {
                if let Some(pkt) = poll.packet {
                    let ok_len = pkt.len + 20 <= mtu as usize;
                    let _ = srv.accept_transmit(1020, tok);
                    ok_len
                } else {
                    false
                }
            }
            _ => false,
        }
    }

    fn replay(scenario: AckMtuScenario, actions: &[AckMtuAction]) -> RealAckMtuState {
        let cli_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 92, 0, 1)), 49101);
        let srv_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 92, 0, 2)), 8092);
        let accecn = match scenario {
            AckMtuScenario::AckSackDebt { accecn } | AckMtuScenario::SynAckMtuShrink { accecn } => {
                accecn
            }
        };
        let mut cli = Endpoint::new(
            EndpointConfig {
                max_connections: 4,
                max_listeners: 2,
                connection: Self::cfg(accecn, 1500),
                ..EndpointConfig::default()
            },
            [0x73; 32],
            1000,
            |_| true,
        )
        .unwrap();
        let mut srv = Endpoint::new(
            EndpointConfig {
                max_connections: 4,
                max_listeners: 2,
                connection: Self::cfg(accecn, 1500),
                ..EndpointConfig::default()
            },
            [0x74; 32],
            1000,
            |_| true,
        )
        .unwrap();
        srv.enable_output_reservations().unwrap();
        if matches!(scenario, AckMtuScenario::AckSackDebt { .. }) {
            srv.enable_shared_output(8).unwrap();
        }
        let listener = srv.listen(srv_addr, 4).unwrap();
        let cli_id = cli.connect(1000, cli_addr, srv_addr).unwrap();
        let mut now = 1000u64;
        let mut buf = [0u8; 2048];
        let syn = cli.poll_transmit(now, &mut buf, 8).unwrap().packet.unwrap();
        let syn_raw = buf[..syn.len].to_vec();
        now += 10;
        srv.input_with_traffic_class(now, syn.ip, syn.ecn, &syn_raw)
            .unwrap();

        let srv_tuple = Tuple { local: srv_addr, remote: cli_addr };
        let mut peer_pkts: Vec<(IpMetadata, u8, Vec<u8>)> = Vec::new();
        let srv_id = match scenario {
            AckMtuScenario::SynAckMtuShrink { .. } => {
                srv.connection_id(srv_tuple).expect("passive half-open SynReceived")
            }
            AckMtuScenario::AckSackDebt { .. } => {
                let mut payloads = Vec::with_capacity(8);
                let (sa, sa_tok) = srv
                    .poll_reserved_transmit_shared_for(
                        now,
                        srv.connection_id(srv_tuple).unwrap(),
                        &mut buf,
                        &mut payloads,
                        8,
                    )
                    .unwrap();
                let sa_pkt = sa.packet.expect("SYN-ACK");
                let sa_raw = buf[..sa_pkt.len].to_vec();
                assert!(srv.accept_transmit(now, sa_tok.unwrap()).unwrap());
                now += 10;
                cli.input_with_traffic_class(now, sa_pkt.ip, sa_pkt.ecn, &sa_raw)
                    .unwrap();
                let a3 = cli.poll_transmit(now, &mut buf, 8).unwrap().packet.unwrap();
                let a3_raw = buf[..a3.len].to_vec();
                now += 10;
                srv.input_with_traffic_class(now, a3.ip, a3.ecn, &a3_raw)
                    .unwrap();
                let sid = srv.accept(listener).unwrap();
                // Pre-generate 6 disjoint 100B segments from client so we can deliver OOO runs freely!
                for k in 0..6u8 {
                    cli.write(cli_id, &[k.wrapping_add(0x10); 100]).unwrap();
                    now += 10;
                    if let Some(p) = cli.poll_transmit(now, &mut buf, 8).unwrap().packet {
                        peer_pkts.push((p.ip, p.ecn, buf[..p.len].to_vec()));
                    }
                }
                sid
            }
        };

        let mut ooo_delivered = 0u8;
        let mut next_ooo_slot = 1usize; // skip seg 0 so segs 1, 3, 5 are disjoint OOO runs!
        let mut expected_sack_debt = 0u8;
        let mut sack_reports_emitted = 0u8;
        let mut current_mtu = 1500u32;
        let mut active_tok: Option<crate::TransmitAttempt> = None;
        let mut reserved_len = 0u16;
        let mut reserved_sack_blocks = 0u8;
        let mut last_emitted_len = 0u16;
        let mut last_emitted_sack_blocks = 0u8;
        let mut synack_accepted = false;
        let mut reserved_before_shrink = false;
        let mut shrank_after_reserve = false;

        let mut viol_sack_debt: Option<String> = None;
        let mut viol_synack_mtu_shrink: Option<String> = None;
        let mut viol_shared_repoll_buf: Option<String> = None;
        let mut saw_tight_cap_sack_omission = false;
        let mut saw_unconstrained_sack_report = false;
        let mut saw_synack_mtu_shrink_repoll = false;

        for &act in actions {
            now += 10;
            match act {
                AckMtuAction::DeliverOooDisjoint { count, ce } => {
                    for _ in 0..count {
                        if next_ooo_slot < peer_pkts.len() {
                            let (ip, mut ecn, ref raw) = peer_pkts[next_ooo_slot];
                            if ce && (ecn & 0x03) != 0 {
                                ecn = 0x03;
                            }
                            srv.input_with_traffic_class(now, ip, ecn, raw).unwrap();
                            next_ooo_slot += 2; // disjoint!
                            ooo_delivered = ooo_delivered.saturating_add(1);
                            expected_sack_debt = expected_sack_debt.saturating_add(1);
                        }
                    }
                }
                AckMtuAction::ReserveAndAccept(cap) => {
                    if active_tok.is_some() {
                        continue;
                    }
                    let mut hdr_buf = vec![0u8; cap.bytes()];
                    let mut payloads = Vec::with_capacity(8);
                    let pre_debt = expected_sack_debt;
                    match srv.poll_reserved_transmit_shared_for(
                        now,
                        srv_id,
                        &mut hdr_buf,
                        &mut payloads,
                        16,
                    ) {
                        Ok((poll, tok)) => {
                            if let Some(pkt) = poll.packet {
                                let seg = wire::parse(pkt.ip, &hdr_buf[..pkt.len]).unwrap();
                                let n_sacks =
                                    seg.options.sack_blocks.iter().flatten().count() as u8;
                                assert!(srv.accept_transmit(now, tok.unwrap()).unwrap());
                                last_emitted_len = pkt.len as u16;
                                last_emitted_sack_blocks = n_sacks;
                                if n_sacks > 0 {
                                    sack_reports_emitted = sack_reports_emitted.saturating_add(1);
                                    expected_sack_debt = expected_sack_debt.saturating_sub(1);
                                    if cap == CapChoice::Cap1500 {
                                        saw_unconstrained_sack_report = true;
                                    }
                                } else if ooo_delivered > 0 && pre_debt > 0 && payloads.is_empty() {
                                    // Tight packet_limit caused ACK-only emission to omit cached OOO SACK blocks!
                                    saw_tight_cap_sack_omission = true;
                                    // Universal SACK Report Debt Conservation (P2 #9):
                                    // Pending SACK reporting debt MUST NOT be silently consumed
                                    // when cached OOO SACK blocks were omitted!
                                    if !srv.has_pending_output() && viol_sack_debt.is_none() {
                                        viol_sack_debt = Some(format!(
                                            "sack_report_debt_conservation (P2 #9): ACK-only emission \
                                             under {cap:?} ({}B) omitted all cached OOO SACK blocks \
                                             (ooo_delivered={ooo_delivered}, pre_debt={pre_debt}, \
                                             emitted_sacks=0), yet silently consumed pending SACK \
                                             report debt (has_pending_output() == false!)",
                                            pkt.len,
                                        ));
                                    }
                                }
                            } else if cap == CapChoice::Cap1500
                                && pre_debt > 0
                                && ooo_delivered > 0
                                && viol_sack_debt.is_none()
                            {
                                // Universal SACK Report Debt Conservation (P2 #9):
                                // After a tight-cap ACK omitted cached OOO SACK blocks, an
                                // immediate unconstrained follow-up poll MUST still emit the
                                // unreported SACK block — returning `packet: None` proves the
                                // SACK report debt was silently consumed!
                                viol_sack_debt = Some(format!(
                                    "sack_report_debt_conservation (P2 #9): after tight-cap ACK \
                                     omitted all cached OOO SACK blocks (ooo_delivered={ooo_delivered}, \
                                     unreported_debt={pre_debt}, last_emitted_len={last_emitted_len}B, \
                                     last_emitted_sacks={last_emitted_sack_blocks}), subsequent \
                                     unconstrained {cap:?} poll returned packet=None (SACK report debt \
                                     was silently consumed!)"
                                ));
                            }
                        }
                        Err(e) => {
                            if cap.bytes() >= 44 && viol_shared_repoll_buf.is_none() {
                                viol_shared_repoll_buf = Some(format!(
                                    "shared_repoll_header_budget (NEW BUG): poll_reserved_transmit_shared_for \
                                     with legal caller header buffer {cap:?} ({}B >= minimum_send_budget=44B) \
                                     failed with {e:?} (current_mtu={current_mtu}, reserved_len={reserved_len})",
                                    cap.bytes(),
                                ));
                            }
                        }
                    }
                }
                AckMtuAction::ReserveOnly => {
                    if active_tok.is_some() {
                        continue;
                    }
                    let is_repoll_after_shrink = shrank_after_reserve;
                    if is_repoll_after_shrink
                        && matches!(scenario, AckMtuScenario::SynAckMtuShrink { .. })
                    {
                        saw_synack_mtu_shrink_repoll = true;
                    }
                    let mut pbuf = [0u8; 2048];
                    let res = match scenario {
                        AckMtuScenario::SynAckMtuShrink { .. } => {
                            srv.poll_reserved_transmit(now, &mut pbuf, 16)
                        }
                        AckMtuScenario::AckSackDebt { .. } => {
                            let mut payloads = Vec::with_capacity(8);
                            srv.poll_reserved_transmit_shared_for(
                                now,
                                srv_id,
                                &mut pbuf,
                                &mut payloads,
                                16,
                            )
                        }
                    };
                    match res {
                        Ok((poll, tok)) => {
                            if let Some(pkt) = poll.packet {
                                let seg = wire::parse(pkt.ip, &pbuf[..pkt.len]).unwrap();
                                active_tok = tok;
                                reserved_len = pkt.len as u16;
                                reserved_sack_blocks =
                                    seg.options.sack_blocks.iter().flatten().count() as u8;
                                last_emitted_len = pkt.len as u16;
                                last_emitted_sack_blocks = reserved_sack_blocks;
                                if !shrank_after_reserve {
                                    reserved_before_shrink = true;
                                }
                                if pkt.len + 20 > current_mtu as usize
                                    && viol_synack_mtu_shrink.is_none()
                                {
                                    viol_synack_mtu_shrink = Some(format!(
                                        "synack_mtu_shrink_oversize: emitted len={} + 20 > current_mtu={current_mtu}",
                                        pkt.len
                                    ));
                                }
                            }
                        }
                        Err(EndpointError::ReservationMtuTooSmall) => {
                            if matches!(scenario, AckMtuScenario::SynAckMtuShrink { .. }) {
                                let ref_ok = Self::reference_synack_succeeds_at_initial_mtu(
                                    accecn,
                                    current_mtu,
                                );
                                if ref_ok && viol_synack_mtu_shrink.is_none() {
                                    viol_synack_mtu_shrink = Some(format!(
                                        "mtu_shrink_synack_survivability (P2 #11): reserved SYN-ACK \
                                         (accecn={accecn}, initial_len={reserved_len}B) failed with \
                                         ReservationMtuTooSmall after shrinking path MTU to {current_mtu} \
                                         (aborting handshake!), even though initial MTU {current_mtu} \
                                         succeeds cleanly!"
                                    ));
                                }
                            } else if viol_sack_debt.is_none() {
                                viol_sack_debt = Some(format!(
                                    "unexpected ReservationMtuTooSmall on AckSackDebt at mtu={current_mtu}"
                                ));
                            }
                        }
                        Err(e) => {
                            if viol_synack_mtu_shrink.is_none() {
                                viol_synack_mtu_shrink = Some(format!(
                                    "unexpected error at ReserveOnly (mtu={current_mtu}): {e:?}"
                                ));
                            }
                        }
                    }
                }
                AckMtuAction::AcceptReservation => {
                    if let Some(tok) = active_tok.take() {
                        assert!(srv.accept_transmit(now, tok).unwrap());
                        reserved_len = 0;
                        if reserved_sack_blocks > 0 {
                            sack_reports_emitted = sack_reports_emitted.saturating_add(1);
                            expected_sack_debt = expected_sack_debt.saturating_sub(1);
                            reserved_sack_blocks = 0;
                        }
                        if matches!(scenario, AckMtuScenario::SynAckMtuShrink { .. }) {
                            synack_accepted = true;
                        }
                    }
                }
                AckMtuAction::RejectReservation => {
                    if let Some(tok) = active_tok.take() {
                        assert!(srv.reject_unsubmitted(tok).unwrap());
                        reserved_sack_blocks = 0;
                    }
                }
                AckMtuAction::ShrinkPathMtu(mtu) => {
                    if mtu < current_mtu {
                        srv.set_endpoint_first_hop_mtu(now, mtu).unwrap();
                        current_mtu = mtu;
                        if reserved_before_shrink {
                            shrank_after_reserve = true;
                        }
                    }
                }
            }
        }

        let state_code = srv
            .transport_info(srv_id)
            .map(|i| RealConnBfsModel::state_code(i.state))
            .unwrap_or(0);
        let obs = RealAckMtuObs {
            state_code,
            ooo_delivered,
            expected_sack_debt,
            sack_reports_emitted,
            has_pending_output: srv.has_pending_output(),
            reserved_active: active_tok.is_some(),
            reserved_len,
            current_mtu,
            last_emitted_len,
            last_emitted_sack_blocks,
            synack_accepted,
        };
        RealAckMtuState {
            scenario,
            actions: actions.to_vec(),
            obs,
            viol_sack_debt,
            viol_synack_mtu_shrink,
            viol_shared_repoll_buf,
            saw_tight_cap_sack_omission,
            saw_unconstrained_sack_report,
            saw_synack_mtu_shrink_repoll,
        }
    }
}

impl Model for RealAckSackDebtAndMtuShrinkBfsModel {
    type State = RealAckMtuState;
    type Action = AckMtuAction;

    fn init_states(&self) -> Vec<Self::State> {
        vec![
            Self::replay(AckMtuScenario::AckSackDebt { accecn: false }, &[]),
            Self::replay(AckMtuScenario::AckSackDebt { accecn: true }, &[]),
            Self::replay(AckMtuScenario::SynAckMtuShrink { accecn: true }, &[]),
            Self::replay(AckMtuScenario::SynAckMtuShrink { accecn: false }, &[]),
        ]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        if state.actions.len() >= 5
            || state.viol_sack_debt.is_some()
            || state.viol_synack_mtu_shrink.is_some()
            || state.viol_shared_repoll_buf.is_some()
        {
            return;
        }
        let obs = &state.obs;
        match state.scenario {
            AckMtuScenario::AckSackDebt { .. } => {
                if !obs.reserved_active {
                    if obs.ooo_delivered == 0 {
                        actions.push(AckMtuAction::DeliverOooDisjoint { count: 1, ce: false });
                        actions.push(AckMtuAction::DeliverOooDisjoint { count: 1, ce: true });
                        actions.push(AckMtuAction::DeliverOooDisjoint { count: 2, ce: false });
                        actions.push(AckMtuAction::DeliverOooDisjoint { count: 2, ce: true });
                    }
                    if obs.has_pending_output {
                        actions.push(AckMtuAction::ReserveAndAccept(CapChoice::Cap32));
                        actions.push(AckMtuAction::ReserveAndAccept(CapChoice::Cap40));
                        actions.push(AckMtuAction::ReserveAndAccept(CapChoice::Cap44));
                        actions.push(AckMtuAction::ReserveAndAccept(CapChoice::Cap1500));
                        actions.push(AckMtuAction::ReserveOnly);
                    } else if obs.expected_sack_debt > 0 {
                        actions.push(AckMtuAction::ReserveAndAccept(CapChoice::Cap1500));
                    }
                } else {
                    actions.push(AckMtuAction::AcceptReservation);
                    actions.push(AckMtuAction::RejectReservation);
                    for mtu in [68u32, 71, 72] {
                        if mtu < obs.current_mtu {
                            actions.push(AckMtuAction::ShrinkPathMtu(mtu));
                        }
                    }
                }
            }
            AckMtuScenario::SynAckMtuShrink { .. } => {
                if obs.synack_accepted {
                    return;
                }
                if !obs.reserved_active {
                    actions.push(AckMtuAction::ReserveOnly);
                    for mtu in [68u32, 71, 72] {
                        if mtu < obs.current_mtu {
                            actions.push(AckMtuAction::ShrinkPathMtu(mtu));
                        }
                    }
                } else {
                    actions.push(AckMtuAction::AcceptReservation);
                    actions.push(AckMtuAction::RejectReservation);
                    for mtu in [68u32, 71, 72] {
                        if mtu < obs.current_mtu {
                            actions.push(AckMtuAction::ShrinkPathMtu(mtu));
                        }
                    }
                }
            }
        }
    }

    fn next_state(&self, state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next_actions = state.actions.clone();
        next_actions.push(action);
        let next = Self::replay(state.scenario, &next_actions);
        let len = next.actions.len();
        for (name, viol) in [
            ("sack_report_debt_conservation", next.viol_sack_debt.as_deref()),
            (
                "mtu_shrink_synack_survivability",
                next.viol_synack_mtu_shrink.as_deref(),
            ),
            (
                "shared_repoll_respects_caller_header_budget",
                next.viol_shared_repoll_buf.as_deref(),
            ),
        ] {
            if let Some(v) = viol {
                self.min_findings.record(name, len, || {
                    format!(
                        "scenario={:?} len={len}\n    violation={v:?}\n    actions={:?}",
                        next.scenario, next.actions
                    )
                });
            }
        }
        for (name, hit) in [
            ("reached_tight_cap_sack_omission", next.saw_tight_cap_sack_omission),
            (
                "reached_unconstrained_sack_report",
                next.saw_unconstrained_sack_report,
            ),
            (
                "reached_synack_mtu_shrink_repoll",
                next.saw_synack_mtu_shrink_repoll,
            ),
        ] {
            if hit {
                self.min_findings.record(name, len, || {
                    format!(
                        "scenario={:?} len={len} actions={:?}",
                        next.scenario, next.actions
                    )
                });
            }
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("sack_report_debt_conservation", |_, s: &RealAckMtuState| {
                s.viol_sack_debt.is_none()
            }),
            Property::always("mtu_shrink_synack_survivability", |_, s: &RealAckMtuState| {
                s.viol_synack_mtu_shrink.is_none()
            }),
            Property::always("shared_repoll_respects_caller_header_budget", |_, s: &RealAckMtuState| {
                s.viol_shared_repoll_buf.is_none()
            }),
            Property::sometimes("reached_tight_cap_sack_omission", |_, s: &RealAckMtuState| {
                s.saw_tight_cap_sack_omission
            }),
            Property::sometimes("reached_unconstrained_sack_report", |_, s: &RealAckMtuState| {
                s.saw_unconstrained_sack_report
            }),
            Property::sometimes("reached_synack_mtu_shrink_repoll", |_, s: &RealAckMtuState| {
                s.saw_synack_mtu_shrink_repoll
            }),
        ]
    }
}

#[test]
fn stateright_l4_bfs_c1_real_endpoint_sack_debt_and_mtu_shrink() {
    let model = RealAckSackDebtAndMtuShrinkBfsModel::default();
    let findings = model.min_findings.clone();
    let checker = model
        .checker()
        .threads(1)
        .spawn_bfs()
        .join();
    let unique_states = checker.unique_state_count();
    eprintln!(
        "[L4 BFS C1 Real-Endpoint SACK-Debt & MTU-Shrink SYN-ACK] unique_states={unique_states}"
    );
    for (label, prop) in [
        ("P2 #9", "sack_report_debt_conservation"),
        ("P2 #11", "mtu_shrink_synack_survivability"),
        (
            "BRAND-NEW BUG (shared repoll header budget)",
            "shared_repoll_respects_caller_header_budget",
        ),
    ] {
        if let Some((_, detail)) = findings.get(prop) {
            eprintln!("  [MINIMAL RED COUNTEREXAMPLE {label}] {detail}");
        }
    }
    for witness in [
        "reached_tight_cap_sack_omission",
        "reached_unconstrained_sack_report",
        "reached_synack_mtu_shrink_repoll",
    ] {
        if let Some((_, detail)) = findings.get(witness) {
            eprintln!("  [witness {witness}] {detail}");
        }
    }
    checker.assert_properties();
}

// =============================================================================
// L4 BFS C2: Real-Endpoint Full-Ring PMTU Repoll Slot Conservation (P2 #10)
// =============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum PmtuRingSegKind {
    PureFin,
    Data,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum PmtuRingAction {
    PollReserved,
    AcceptDirect,
    RejectAndRepoll,
    FeedDirectPtbForFirstSegment,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
struct RealPmtuRingObs {
    reserved_active: bool,
    accepted_64th: bool,
    repoll_count: u8,
    ptb_fed: bool,
    ptb_accepted: bool,
    first_quoted_present: bool,
    current_mtu: u32,
}

#[derive(Clone, Debug)]
struct RealPmtuRingState {
    kind: PmtuRingSegKind,
    actions: Vec<PmtuRingAction>,
    obs: RealPmtuRingObs,
    violation: Option<String>,
    saw_direct_accept_ptb_match: bool,
    saw_repoll_accept_ptb_check: bool,
}

impl PartialEq for RealPmtuRingState {
    fn eq(&self, other: &Self) -> bool {
        self.kind == other.kind
            && self.obs == other.obs
            && self.violation.is_some() == other.violation.is_some()
            && self.saw_direct_accept_ptb_match == other.saw_direct_accept_ptb_match
            && self.saw_repoll_accept_ptb_check == other.saw_repoll_accept_ptb_check
    }
}

impl Eq for RealPmtuRingState {}

impl std::hash::Hash for RealPmtuRingState {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.kind.hash(state);
        self.obs.hash(state);
        self.violation.is_some().hash(state);
        self.saw_direct_accept_ptb_match.hash(state);
        self.saw_repoll_accept_ptb_check.hash(state);
    }
}

#[derive(Default)]
struct RealPmtuRingRepollBfsModel {
    min_findings: MinDiscoveries,
}

impl RealPmtuRingRepollBfsModel {
    /// Macro-init `PrefillPmtuRing63`: establishes a real `Endpoint` connection (`pmtud=1500`,
    /// `IW10`, reservations enabled) where SYN occupies ring slot 0, then sends & accepts
    /// 1×1460B (ring slot 1, kept unacked in flight) + 62×100B (ring slots 2..63 -> `next == 0`),
    /// and queues the 64th segment (`PureFin` or `Data`).
    fn prefill_ring_63(kind: PmtuRingSegKind) -> (Endpoint, ConnectionId, Tuple, u32, u64) {
        let cli_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 93, 0, 1)), 49201);
        let srv_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 93, 0, 2)), 8093);
        let cfg_dut = ConnectionConfig {
            pmtud: Some(PmtudConfig {
                initial_search_low: Some(1500),
                ..PmtudConfig::new(1500)
            }),
            mss: 1460,
            timestamps: false,
            sack: true,
            nagle: false,
            delayed_ack_us: 0,
            adaptive_ack: false,
            initial_window: InitialWindow::Iw10,
            send_capacity: 65_536,
            receive_capacity: 65_536,
            ..ConnectionConfig::default()
        };
        let cfg_peer = ConnectionConfig {
            pmtud: None,
            ..cfg_dut.clone()
        };
        let mut dut = Endpoint::new(
            EndpointConfig {
                max_connections: 4,
                max_listeners: 2,
                connection: cfg_dut,
                ..EndpointConfig::default()
            },
            [0x93; 32],
            0,
            |_| true,
        )
        .unwrap();
        dut.enable_output_reservations().unwrap();
        let mut peer = Endpoint::new(
            EndpointConfig {
                max_connections: 4,
                max_listeners: 2,
                connection: cfg_peer,
                ..EndpointConfig::default()
            },
            [0x94; 32],
            0,
            |_| true,
        )
        .unwrap();
        let l = peer.listen(srv_addr, 4).unwrap();
        let cid = dut.connect(10, cli_addr, srv_addr).unwrap();
        let mut buf = [0u8; 2048];
        // Handshake (SYN takes PMTU ring slot 0).
        let (p0, t0) = dut.poll_reserved_transmit_for(10, cid, &mut buf, 8).unwrap();
        let pkt0 = p0.packet.unwrap();
        let raw0 = buf[..pkt0.len].to_vec();
        assert!(dut.accept_transmit(10, t0.unwrap()).unwrap());
        peer.input_with_traffic_class(11, pkt0.ip, pkt0.ecn, &raw0)
            .unwrap();
        let sa = peer.poll_transmit(11, &mut buf, 8).unwrap().packet.unwrap();
        let sa_raw = buf[..sa.len].to_vec();
        dut.input_with_traffic_class(12, sa.ip, sa.ecn, &sa_raw)
            .unwrap();
        let (p1, t1) = dut.poll_reserved_transmit_for(13, cid, &mut buf, 8).unwrap();
        let pkt1 = p1.packet.unwrap();
        let raw1 = buf[..pkt1.len].to_vec();
        assert!(dut.accept_transmit(13, t1.unwrap()).unwrap());
        peer.input_with_traffic_class(14, pkt1.ip, pkt1.ecn, &raw1)
            .unwrap();
        let _pid = peer.accept(l).unwrap();

        // Entry #1 (ring slot 1): 1×1460B (1500B IPv4), held unacked in flight!
        let mut now = 20u64;
        dut.write(cid, &[0x11; 1460]).unwrap();
        let (fp, ftok) = dut.poll_reserved_transmit_for(now, cid, &mut buf, 8).unwrap();
        let fpkt = fp.packet.unwrap();
        assert_eq!(fpkt.len + 20, 1500);
        let first_seq = wire::parse(fpkt.ip, &buf[..fpkt.len])
            .unwrap()
            .header
            .sequence;
        assert!(dut.accept_transmit(now, ftok.unwrap()).unwrap());

        // Entries #2..#63 (ring slots 2..63 -> `next` wraps cleanly to 0!): 62×100B (all fit in IW10!).
        for k in 0..62u64 {
            now += 2;
            dut.write(cid, &[((k + 1) & 0xff) as u8; 100]).unwrap();
            let (p, tok) = dut.poll_reserved_transmit_for(now, cid, &mut buf, 8).unwrap();
            assert_eq!(p.packet.expect("100B prefill segment").len, 120);
            assert!(dut.accept_transmit(now, tok.unwrap()).unwrap());
        }

        // Queue 64th segment (`PureFin` or `Data`).
        now += 10;
        match kind {
            PmtuRingSegKind::PureFin => dut.shutdown(cid).unwrap(),
            PmtuRingSegKind::Data => {
                let n = dut.write(cid, &[0x42; 100]).unwrap();
                assert_eq!(n, 100);
            }
        }
        (
            dut,
            cid,
            Tuple { local: cli_addr, remote: srv_addr },
            first_seq,
            now,
        )
    }

    fn replay(kind: PmtuRingSegKind, actions: &[PmtuRingAction]) -> RealPmtuRingState {
        let (mut dut, cid, tuple, first_seq, mut now) = Self::prefill_ring_63(kind);
        let scoped = ScopedTuple::new(tuple, None).unwrap();
        let mut buf = [0u8; 2048];
        let mut active_tok: Option<crate::TransmitAttempt> = None;
        let mut accepted_64th = false;
        let mut repoll_count = 0u8;
        let mut ptb_fed = false;
        let mut ptb_accepted = false;
        let mut violation: Option<String> = None;
        let mut saw_direct_accept_ptb_match = false;
        let mut saw_repoll_accept_ptb_check = false;

        for &act in actions {
            now += 10;
            match act {
                PmtuRingAction::PollReserved => {
                    if active_tok.is_none() && !accepted_64th {
                        let (p, tok) = dut
                            .poll_reserved_transmit_for(now, cid, &mut buf, 8)
                            .unwrap();
                        assert!(p.packet.is_some(), "64th segment ({kind:?}) must poll");
                        active_tok = tok;
                    }
                }
                PmtuRingAction::AcceptDirect => {
                    if let Some(tok) = active_tok.take() {
                        assert!(dut.accept_transmit(now, tok).unwrap());
                        accepted_64th = true;
                    }
                }
                PmtuRingAction::RejectAndRepoll => {
                    if let Some(tok) = active_tok.take() {
                        assert!(dut.reject_unsubmitted(tok).unwrap());
                        now += 5;
                        let (p, tok2) = dut
                            .poll_reserved_transmit_for(now, cid, &mut buf, 8)
                            .unwrap();
                        assert!(p.packet.is_some(), "re-polled 64th segment ({kind:?}) must poll");
                        active_tok = tok2;
                        repoll_count = repoll_count.saturating_add(1);
                    }
                }
                PmtuRingAction::FeedDirectPtbForFirstSegment => {
                    if !ptb_fed {
                        ptb_fed = true;
                        let quoted_before = dut
                            .quoted_segment(scoped, first_seq, 1500, 20)
                            .and_then(|x| x.1);
                        let acc = dut
                            .pmtu_feedback(now, tuple, first_seq, 1500, 20, 1200)
                            .unwrap();
                        ptb_accepted = acc;
                        if accepted_64th && repoll_count == 0 && acc {
                            saw_direct_accept_ptb_match = true;
                        }
                        if accepted_64th && repoll_count > 0 {
                            saw_repoll_accept_ptb_check = true;
                        }
                        // Universal Exact PMTU Ring Slot Conservation (P2 #10):
                        // Whether accepted directly OR after `reject + repoll`, committing the
                        // 64th segment MUST consume net 1 slot (NOT 2+), preserving the 1st
                        // 1460B segment's PMTU record identically so direct `pmtu_feedback` matches!
                        if accepted_64th && !acc && violation.is_none() {
                            violation = Some(format!(
                                "pmtu_ring_slot_conservation (P2 #10, {kind:?}): after \
                                 repoll_count={repoll_count} + accept of 64th segment, 1st 1460B \
                                 segment (seq={first_seq}) was evicted from the 64-slot PMTU ring! \
                                 (pmtu_feedback=false, current_mtu={} vs direct accept 1200; \
                                  quoted_fallback={:?})",
                                dut.path_mtu_info(cid).unwrap().unwrap().current_mtu,
                                quoted_before.is_some(),
                            ));
                        }
                    }
                }
            }
        }

        let first_quoted_present = dut
            .quoted_segment(scoped, first_seq, 1500, 20)
            .and_then(|x| x.1)
            .is_some();
        let current_mtu = dut.path_mtu_info(cid).unwrap().unwrap().current_mtu;
        let obs = RealPmtuRingObs {
            reserved_active: active_tok.is_some(),
            accepted_64th,
            repoll_count,
            ptb_fed,
            ptb_accepted,
            first_quoted_present,
            current_mtu,
        };
        RealPmtuRingState {
            kind,
            actions: actions.to_vec(),
            obs,
            violation,
            saw_direct_accept_ptb_match,
            saw_repoll_accept_ptb_check,
        }
    }
}

impl Model for RealPmtuRingRepollBfsModel {
    type State = RealPmtuRingState;
    type Action = PmtuRingAction;

    fn init_states(&self) -> Vec<Self::State> {
        vec![
            Self::replay(PmtuRingSegKind::PureFin, &[]),
            Self::replay(PmtuRingSegKind::Data, &[]),
        ]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        if state.actions.len() >= 5 || state.violation.is_some() || state.obs.ptb_fed {
            return;
        }
        let obs = &state.obs;
        if !obs.reserved_active && !obs.accepted_64th {
            actions.push(PmtuRingAction::PollReserved);
        }
        if obs.reserved_active {
            actions.push(PmtuRingAction::AcceptDirect);
            if obs.repoll_count < 2 {
                actions.push(PmtuRingAction::RejectAndRepoll);
            }
        }
        if obs.accepted_64th && !obs.ptb_fed {
            actions.push(PmtuRingAction::FeedDirectPtbForFirstSegment);
        }
    }

    fn next_state(&self, state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next_actions = state.actions.clone();
        next_actions.push(action);
        let next = Self::replay(state.kind, &next_actions);
        let len = next.actions.len();
        if let Some(ref v) = next.violation {
            self.min_findings
                .record("pmtu_ring_slot_conservation", len, || {
                    format!(
                        "kind={:?} len={len}\n    violation={v:?}\n    actions={:?}",
                        next.kind, next.actions
                    )
                });
        }
        if next.saw_direct_accept_ptb_match {
            self.min_findings
                .record("reached_direct_accept_ptb_match", len, || {
                    format!("kind={:?} len={len} actions={:?}", next.kind, next.actions)
                });
        }
        if next.saw_repoll_accept_ptb_check {
            self.min_findings
                .record("reached_repoll_accept_ptb_check", len, || {
                    format!("kind={:?} len={len} actions={:?}", next.kind, next.actions)
                });
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("pmtu_ring_slot_conservation", |_, s: &RealPmtuRingState| {
                s.violation.is_none()
            }),
            Property::sometimes("reached_direct_accept_ptb_match", |_, s: &RealPmtuRingState| {
                s.saw_direct_accept_ptb_match
            }),
            Property::sometimes("reached_repoll_accept_ptb_check", |_, s: &RealPmtuRingState| {
                s.saw_repoll_accept_ptb_check
            }),
        ]
    }
}

#[test]
fn stateright_l4_bfs_c2_real_endpoint_pmtu_ring_repoll() {
    let model = RealPmtuRingRepollBfsModel::default();
    let findings = model.min_findings.clone();
    let checker = model
        .checker()
        .threads(1)
        .spawn_bfs()
        .join();
    let unique_states = checker.unique_state_count();
    eprintln!("[L4 BFS C2 Real-Endpoint PMTU Ring Repoll] unique_states={unique_states}");
    if let Some((_, detail)) = findings.get("pmtu_ring_slot_conservation") {
        eprintln!("  [MINIMAL RED COUNTEREXAMPLE P2 #10] {detail}");
    }
    for witness in [
        "reached_direct_accept_ptb_match",
        "reached_repoll_accept_ptb_check",
    ] {
        if let Some((_, detail)) = findings.get(witness) {
            eprintln!("  [witness {witness}] {detail}");
        }
    }
    checker.assert_properties();
}
