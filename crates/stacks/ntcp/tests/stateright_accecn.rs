//! Formal `stateright` BFS verification suite for ntcp's lean Linux / RFC 9768
//! Accurate ECN (`ntcp::accecn::AccEcnState` and real `ntcp::Connection`) state machine.
//!
//! Contains BOTH:
//! - **Legacy L3 abstract/kernel checks** (`Model3a`, `Model3b`, `Model3c`), which drive
//!   `AccEcnState` directly through an abstract model network harness (distinct from full
//!   L4 real-`Connection` proofs); and
//! - **L4 real-production-code BFS proofs** (`L4 BFS A..D`), plus real-`Connection` /
//!   `Endpoint` differential stress oracles:
//! 1. **Legacy L3 kernel Model #3a (`stateright_model3a_established_reordering_clean_ooo_and_delayed_eceb`)**:
//!    Exhaustive BFS over mixed-size segments (`1000B`, `1000B`, `100B`), SACK on/off with
//!    real scoreboard + `newly_sacked` + `carries_sack`, ECT/Not-ECT retransmissions, MSS
//!    shrink (`1000 -> 800`), CE marking, OOO delivery, ACK loss, ACK reordering, duplicate
//!    ACKs with reverse-direction payload/FIN (`payload_empty = false` / `fin = true`),
//!    RTO scoreboard clear over 8 already-SACKed clean segments, idle microsecond `TSval`
//!    wrap (`> 2^31`), `> 2^23`-byte optionless gaps on advancing CE ACKs, and delayed
//!    full-option `ECEB` reconciliation.
//!    Proves:
//!    - `no_phantom_ce_on_clean_traffic` (catches Round-8 P1 #8!)
//!    - `reordered_dup_ack_never_inflates_s_cep` (catches Round-7 #8 & Round-8 P1 #9!)
//!    - `advancing_ack_ce_never_dropped` (catches Round-8 P1 #10!)
//!    - `delayed_eceb_never_double_counts_ce` (catches Round-7 #10!)
//!    - `s_cep_monotone_and_ge_s_cep_at_ceb`
//!    Plus non-vacuity `Property::sometimes` witnesses for every scenario.
//! 2. **Legacy L3 kernel Model #3b (`stateright_model3b_eight_ce_wrap_all_option_modes`)**:
//!    Exhaustive BFS over full-MSS 8x/9x CE wrap detection with `ECEB`, `EE0B`-only,
//!    stripped options, delayed `EE0B` after an initial optionless clean ACK + 8xMSS CE
//!    + 1xMSS clean (Round-8 P1 #11), multi-round conservative optionless +8 wrap refuted
//!    by clean `EE0B` followed by real 8xMSS CE with `ECEB=8000` (Round-8 P2 #12), clean
//!    8x/9x contrast, post-wrap clean follow-up, and Round-7 #9 Row 3 sub-MSS wrap.
//! 3. **Legacy L3 kernel Model #3c (`stateright_model3c_syn_rcvd_table4_handshake`)**:
//!    Exhaustive BFS over RFC 9768 §3.2.2.1 Table 4 pure 3rd-leg ACK decoding across all
//!    `synack_sent_ip_ecn` values, all 8 wire `ACE` values, TFO early CE response with
//!    lost 3rd-leg ACK (Round-8 P1 #13), handshake retries with in-flight data, optionless
//!    initial 3rd-leg ACK, and advancing `TSval` (Round-8 P2 #15 Rows 1 & 2), and two short
//!    100B CE TFO early responses (Round-8 P2 #15 Row 3).
//! 4. **L4 BFS A (`stateright_l4_a_asymmetric_sack_reordered_dsack_reverse_feedback`)**:
//!    Real-`Connection` Replay-BFS across all 4 asymmetric SACK regimes (`TwoWay`,
//!    `OneWayClientSackOnly`, `OneWayServerSackOnly`, `Off`) with free atomic delivery,
//!    OOO, duplicate (D-SACK), reverse-data, CE-control, hold/reorder/drop, and RTO actions.
//! 5. **L4 BFS B (`stateright_l4_b_mixed_sizes_mss_shrink_independent_8x_ce`)**:
//!    Direct L4 `AccEcnState` BFS over mixed segment sizes (`50B`, `500B`, `1000B`),
//!    optionless/`EE0B`-only/`ECEB` feedback, MSS shrink (`1000 -> 500`), and fresh
//!    independent 8x full-MSS CE rounds.
//! 6. **L4 BFS C (`stateright_l4_c_u24_half_and_full_space_optionless_resync`)**:
//!    Direct L4 `AccEcnState` BFS with macro-actions advancing right up to `2^23 - 8*MSS`,
//!    `2^23 + MSS`, and `2^24 - 8*MSS`, then freely exploring clean/CE/SACK/optionless/
//!    `EE0B`-only/`ECEB` transitions across the 24-bit counter boundaries.
//! 7. **L4 BFS D (`stateright_l4_d_tfo_early_response_handshake_and_reconciliation`)**:
//!    Real-`Connection` Replay-BFS over TFO early-response handshakes (`DupSynAck`,
//!    `LoseAck3`, early clean/CE/OOO/duplicate segments, `Natural`/`StripOpt`/`Budget29`
//!    ACK delivery, post-handshake clean/CE/Data+FIN/pure-FIN/lost-CE-ACK probes).
//! 8. **Differential / randomized real-`Connection` & `Endpoint` oracles**:
//!    `differential_real_connection_adversarial_oracle` and
//!    `differential_gso_batch_commit_equals_per_segment_commit` (honestly labeled as
//!    deterministic/randomized differential tests, not BFS models).
//! 9. **Negative verification (`stateright_model3_negative_catches_legacy_bug8_and_bug10`)**:
//!    Proves the BFS model produces concrete counterexamples when legacy Bug #8 or Bug #10
//!    is reintroduced.

use core::hash::{Hash, Hasher};
use core::net::{IpAddr, Ipv4Addr, SocketAddr};

use ntcp::accecn::{
    AccEcnFeedbackInput, AccEcnHandshakeMode, AccEcnPhase, AccEcnState, AccEcnTable4Input,
    u24_forward_delta,
};
use ntcp::stateright_support::{AccEcnConnSnapshot, AccEcnPairHarness};
use ntcp::wire::{self, ACK, AccEcnOption, AccEcnOrder, Header, Options};
use ntcp::{
    CongestionAlgorithm, ConnectionConfig, ConnectionId, Endpoint, EndpointConfig, GsoLimits,
    InitialWindow, IpMetadata, PhysicalReceipt, State, TimestampGranularity, TransmitGroupLimits,
    TransmitGroupView,
};
use stateright::{Checker, Model, Property};

const BASE_SEQ: u32 = 1001;
const INIT_MSS: u16 = 1000;
const SHRUNK_MSS: u16 = 800;

/// Hashable wire ACK representation carried in the network model.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct WireAck {
    ack: u32,
    ace: u8,
    opt: Option<AccEcnOption>,
    /// Ground-truth receiver `r_cep` at the instant this ACK was emitted.
    rx_r_cep_at_emit: u64,
    /// True iff this ACK carried an `EE0B`-only option (`ee0b.is_some() && eceb.is_none()`).
    is_ee0b_only: bool,
    /// Optional single SACK block `(left, right)` carried on the ACK (when `sack_receive`).
    sack_block: Option<(u32, u32)>,
    /// Optional peer `TSval` carried on the ACK.
    tsval: Option<u32>,
}

impl Hash for WireAck {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.ack.hash(state);
        self.ace.hash(state);
        self.rx_r_cep_at_emit.hash(state);
        self.is_ee0b_only.hash(state);
        self.sack_block.hash(state);
        self.tsval.hash(state);
        match self.opt {
            None => 0u8.hash(state),
            Some(opt) => {
                1u8.hash(state);
                (opt.order() as u8).hash(state);
                opt.fields().hash(state);
                opt.ee0b().hash(state);
                opt.eceb().hash(state);
                opt.ee1b().hash(state);
            }
        }
    }
}

#[inline]
fn seq_after(a: u32, b: u32) -> bool {
    a.wrapping_sub(b).wrapping_sub(1) < (1u32 << 31)
}

#[inline]
fn seq_at_or_after(a: u32, b: u32) -> bool {
    a.wrapping_sub(b) < (1u32 << 31)
}

fn init_established_pair() -> (AccEcnState, AccEcnState) {
    let mut tx = AccEcnState::init_counters();
    tx.phase = AccEcnPhase::Established;
    tx.hs_mode = AccEcnHandshakeMode::AccEcn;
    tx.set_peer_opt_seen(true);
    tx.set_opt_emitted(true);

    let mut rx = AccEcnState::init_counters();
    rx.phase = AccEcnPhase::Established;
    rx.hs_mode = AccEcnHandshakeMode::AccEcn;
    rx.set_peer_opt_seen(true);
    rx.set_opt_emitted(true);
    (tx, rx)
}

// =============================================================================
// Legacy L3 kernel Model #3a: Established Protocol — SACK/RTO (#8), Reverse Data (#9),
//            Idle TSval Wrap & >2^23 Optionless Gap (#10), Clean OOO, Bug #8/#10
// =============================================================================

const SEG_LENS_3A: [u16; 3] = [1000, 1000, 100];
const SEG_STARTS_3A: [u32; 3] = [BASE_SEQ, BASE_SEQ + 1000, BASE_SEQ + 2000];
const SEG_ENDS_3A: [u32; 3] = [BASE_SEQ + 1000, BASE_SEQ + 2000, BASE_SEQ + 2100];

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum Mode3a {
    /// Mixed 3-segment OOO / reorder / MSS shrink / reverse-data / FIN / SACK on-off BFS.
    MixedOoo { sack_receive: bool },
    /// Round-8 P1 #8: 9-segment flight (`S0` + 8 clean SACKed segments) -> RTO clears scoreboard
    /// -> post-RTO cumulative ACK of all 9 segments.
    SackRtoCleanEight,
    /// Round-8 P1 #10: idle microsecond `TSval` wrap (`> 2^31`) & `> 2^23` optionless gap
    /// followed by an advancing ACK carrying CE.
    IdleTsWrapAndU24Gap,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum AckRoute {
    DeliverNow,
    Queue,
    Drop,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum SegEcn {
    NotEct,
    Ect0,
    Ce,
}

impl SegEcn {
    const fn tc(self) -> u8 {
        match self {
            Self::NotEct => 0,
            Self::Ect0 => 2,
            Self::Ce => 3,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum Action3a {
    /// Retransmit unacked segment `idx` as Not-ECT (records in `tx_not_ect`).
    RetxNotEct(u8),
    /// Shrink sender MSS mid-flight (`1000 -> 800`).
    ShrinkMss,
    /// Deliver segment `idx` to peer receiver with IP-ECN `ecn` and route resulting ACK.
    DeliverSeg { idx: u8, ecn: SegEcn, route: AckRoute },
    /// Deliver the queued (potentially reordered) ACK to sender and remove it from queue.
    DeliverQueuedAck,
    /// Deliver a duplicate copy of the queued ACK without removing it.
    DupDeliverQueuedAck,
    /// Round-8 P1 #9: deliver queued ACK carrying 1B reverse-direction payload (`payload_empty=false`)
    /// or reverse `FIN` (`fin=true`).
    DeliverQueuedAckReverse { fin: bool },
    /// Deliver a 0-byte CE-marked control segment (e.g. CE pure ACK / FIN) at the receiver,
    /// advancing `r_cep` without changing byte counters so `select_option` naturally omits the
    /// already-committed option while an earlier queued ACK still carries the unseen `EE0B`.
    DeliverCeCtrl,
    /// Emit and deliver a fresh full 3-field ACK carrying current `(ACE, EE0B, ECEB, EE1B)`.
    DeliverDelayedFullAck,
    // --- Mode3a::SackRtoCleanEight actions (P1 #8 & post-RTO pre-RTO SACK re-arrival) ---
    /// Deliver S1..S8 SACK ACKs (`with_ce=false`: all clean optionless; `with_ce=true`: S1 clean
    /// queued + S2 CE + S3..S8 clean with real options) to populate the sender SACK scoreboard.
    SackDeliverEight { with_ce: bool },
    /// Trigger RTO: call `on_rto_clear_scoreboard_u32`, clear scoreboard, retx S0 as Not-ECT.
    RtoClearScoreboard,
    /// Re-deliver a queued pre-RTO SACK ACK AFTER RTO cleared the live SACK scoreboard.
    PostRtoReorderedSack,
    /// Deliver S0 (either Not-ECT clean or original ECT(0) CE) and deliver optionless cum ACK.
    PostRtoCumAck { s0_ce: bool },
    // --- Mode3a::IdleTsWrapAndU24Gap actions (P1 #10 & u24 clean resync) ---
    /// Establish baseline `last_feedback_tsval = Some(1000)` via a clean advancing ACK.
    InitTsBaseline,
    /// Deliver an older non-advancing dupACK (`tsval = 999`) -> must still be ignored!
    StaleDupTsAck,
    /// Advance `tsval` across `> 2^31` ticks (idle microsecond wrap, with or without PAWS reset)
    /// and deliver an advancing CE ACK (`ACE=6, ECEB=1000`).
    IdleTsWrapAdvancingCe { paws_reset: bool },
    /// Deliver `9_000_000` clean bytes optionless (`> 2^23` gap), then advancing CE ACK
    /// (`ACE=6, EE0B=wrapped, ECEB=1000`), then clean `EE0B` follow-up.
    U24OptionlessGapAdvancingCe,
    /// Deliver `gap_bytes` (`> 2^23` half-space or `> 2^24` full wrap) of 100% clean traffic
    /// optionless, then 8 clean full-MSS segments with a 1-field `EE0B`-only cumulative ACK.
    U24OptionlessGapCleanEightEe0b { gap_bytes: u32 },
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum LegacyBugMode {
    Fixed,
    LegacyBug8SkipUnchangedOptFilter,
    LegacyBug10BrittleCebPriorMax,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct State3a {
    mode: Mode3a,
    tx: AccEcnState,
    rx: AccEcnState,
    snd_una: u32,
    snd_nxt: u32,
    mss: u16,
    sack_receive: bool,
    /// Bitmask of segments delivered at receiver (`MixedOoo`).
    rx_rcvd_mask: u8,
    /// Bitmask of segments currently in sender's SACK scoreboard (`MixedOoo`).
    sb_mask: u8,
    /// For `SackRtoCleanEight`: `Some((l, r))` when S1..S8 are in sender's SACK scoreboard.
    rto_sb_range: Option<(u32, u32)>,
    /// Stage counter for structured sub-modes (`SackRtoCleanEight` / `IdleTsWrapAndU24Gap`).
    sub_stage: u8,
    /// Bitmask of segments retransmitted Not-ECT by sender.
    retx_not_ect_mask: u8,
    /// One reordered/delayed ACK slot in the network.
    queued_ack: Option<WireAck>,
    /// Ground-truth total CE marks delivered to receiver.
    total_ce_marks: u64,
    monotone_ok: bool,
    prev_s_cep: u64,
    /// Violation latches.
    bug8_violated: bool,
    bug10_violated: bool,
    advancing_ce_dropped: bool,
    /// Non-vacuity witness flags.
    saw_clean_ooo_gap_fill: bool,
    saw_clean_ooo_with_mss_shrink: bool,
    saw_reordered_dup_ack_ignored: bool,
    saw_reordered_reverse_payload_ignored: bool,
    saw_delayed_eceb_reconciled: bool,
    saw_round7_10_not_ect_retx_delayed_eceb: bool,
    saw_rto_8_sacked_clean_ok: bool,
    saw_idle_tsval_wrap_ce_ok: bool,
    saw_u24_gap_ce_ok: bool,
    /// Legacy Bug #10 simulated brittle `s_ceb_prior_max` (used ONLY in negative test!).
    legacy_has_prior_ce: bool,
    legacy_s_ceb_prior_max: u32,
    steps: u8,
}

struct Model3a {
    bug_mode: LegacyBugMode,
    max_steps: u8,
    include_r8_modes: bool,
}

impl Model3a {
    fn initial_for(mode: Mode3a) -> State3a {
        let (mut tx, rx) = init_established_pair();
        let (snd_nxt, sack_receive) = match mode {
            Mode3a::MixedOoo { sack_receive } => {
                for i in 0..3 {
                    tx.record_tx_segment_u32(
                        SEG_STARTS_3A[i],
                        SEG_ENDS_3A[i],
                        usize::from(SEG_LENS_3A[i]),
                        true,
                    );
                }
                (SEG_ENDS_3A[2], sack_receive)
            }
            Mode3a::SackRtoCleanEight => {
                for i in 0..9u32 {
                    let s = BASE_SEQ + i * 1000;
                    tx.record_tx_segment_u32(s, s + 1000, 1000, true);
                }
                (BASE_SEQ + 9000, true)
            }
            Mode3a::IdleTsWrapAndU24Gap => (BASE_SEQ, true),
        };
        State3a {
            mode,
            tx,
            rx,
            snd_una: BASE_SEQ,
            snd_nxt,
            mss: INIT_MSS,
            sack_receive,
            rx_rcvd_mask: 0,
            sb_mask: 0,
            rto_sb_range: None,
            sub_stage: 0,
            retx_not_ect_mask: 0,
            queued_ack: None,
            total_ce_marks: 0,
            monotone_ok: true,
            prev_s_cep: 5,
            bug8_violated: false,
            bug10_violated: false,
            advancing_ce_dropped: false,
            saw_clean_ooo_gap_fill: false,
            saw_clean_ooo_with_mss_shrink: false,
            saw_reordered_dup_ack_ignored: false,
            saw_reordered_reverse_payload_ignored: false,
            saw_delayed_eceb_reconciled: false,
            saw_round7_10_not_ect_retx_delayed_eceb: false,
            saw_rto_8_sacked_clean_ok: false,
            saw_idle_tsval_wrap_ce_ok: false,
            saw_u24_gap_ce_ok: false,
            legacy_has_prior_ce: false,
            legacy_s_ceb_prior_max: 0,
            steps: 0,
        }
    }

    fn rx_cum_ack(rx_rcvd_mask: u8) -> u32 {
        let mut ack = BASE_SEQ;
        for i in 0..3 {
            if (rx_rcvd_mask & (1u8 << i)) != 0 {
                ack = SEG_ENDS_3A[i];
            } else {
                break;
            }
        }
        ack
    }

    fn rx_ooo_sack_block(rx_rcvd_mask: u8) -> Option<(u32, u32)> {
        let cum = Self::rx_cum_ack(rx_rcvd_mask);
        let mut start = None;
        let mut end = 0u32;
        for i in 0..3 {
            if (rx_rcvd_mask & (1u8 << i)) != 0 && seq_at_or_after(SEG_STARTS_3A[i], cum) {
                match start {
                    None => {
                        start = Some(SEG_STARTS_3A[i]);
                        end = SEG_ENDS_3A[i];
                    }
                    Some(_) if SEG_STARTS_3A[i] == end => {
                        end = SEG_ENDS_3A[i];
                    }
                    _ => {}
                }
            }
        }
        start.map(|s| (s, end))
    }

    fn apply_sender_ack(
        &self,
        st: &mut State3a,
        wire_ack: WireAck,
        is_delayed_full: bool,
        payload_empty: bool,
        fin: bool,
    ) {
        let advancing = seq_after(wire_ack.ack, st.snd_una);
        let ack_ge_una = seq_at_or_after(wire_ack.ack, st.snd_una);
        let mut newly_acked_ect = 0u32;
        let mut newly_sacked = 0u32;
        let mut new_sb_mask = st.sb_mask;
        let scoreboard_empty = st.sb_mask == 0;

        if advancing {
            for i in 0..3 {
                if seq_at_or_after(SEG_STARTS_3A[i], st.snd_una)
                    && seq_at_or_after(wire_ack.ack, SEG_ENDS_3A[i])
                {
                    if (st.sb_mask & (1u8 << i)) == 0 {
                        newly_acked_ect = newly_acked_ect
                            .saturating_add(st.tx.newly_acked_ect_u32(SEG_STARTS_3A[i], SEG_ENDS_3A[i]));
                    }
                    new_sb_mask &= !(1u8 << i);
                }
            }
        }
        let carries_sack = st.sack_receive && wire_ack.sack_block.is_some();
        if let Some((sl, sr)) = wire_ack.sack_block
            && st.sack_receive
        {
            for i in 0..3 {
                if seq_at_or_after(SEG_STARTS_3A[i], sl)
                    && seq_at_or_after(sr, SEG_ENDS_3A[i])
                    && seq_at_or_after(SEG_STARTS_3A[i], wire_ack.ack.max(st.snd_una))
                    && (new_sb_mask & (1u8 << i)) == 0
                {
                    new_sb_mask |= 1u8 << i;
                    let len = SEG_ENDS_3A[i].wrapping_sub(SEG_STARTS_3A[i]);
                    newly_sacked = newly_sacked.saturating_add(len);
                    newly_acked_ect = newly_acked_ect
                        .saturating_add(st.tx.newly_acked_ect_u32(SEG_STARTS_3A[i], SEG_ENDS_3A[i]));
                }
            }
        }

        let live_ack = if advancing { wire_ack.ack } else { st.snd_una };
        let flight_before = st.snd_nxt.wrapping_sub(st.snd_una);
        let mut flight_after = 0u32;
        for i in 0..3 {
            if seq_at_or_after(SEG_STARTS_3A[i], live_ack) && (new_sb_mask & (1u8 << i)) == 0 {
                flight_after = flight_after.saturating_add(u32::from(SEG_LENS_3A[i]));
            }
        }

        let input = AccEcnFeedbackInput {
            wire_ace: wire_ack.ace,
            option: wire_ack.opt,
            mss: usize::from(st.mss),
            ack_at_or_after_snd_una: ack_ge_una,
            advancing_ack: advancing,
            newly_acked_ect_bytes: newly_acked_ect,
            newly_sacked,
            is_dsack: false,
            carries_sack,
            sack_receive: st.sack_receive,
            scoreboard_empty,
            window_grew: false,
            tsval: wire_ack.tsval,
            payload_empty,
            fin,
            flight_before,
            flight_after,
            ..AccEcnFeedbackInput::default()
        };

        let s_cep_before = st.tx.s_cep;
        let s_cep_at_ceb_before = st.tx.s_cep_at_ceb;
        let s_e0b_before = st.tx.s_e0b();
        let s_ceb_before = st.tx.s_ceb();
        let is_reordered_same_ack = !advancing
            && ack_ge_una
            && wire_ack.rx_r_cep_at_emit < s_cep_before;
        let is_delayed_eceb_reconcile = is_delayed_full
            && wire_ack.opt.and_then(|o| o.eceb()).is_some_and(|v| {
                u24_forward_delta(v, s_ceb_before).is_some_and(|d| d > 0)
            })
            && s_cep_before > s_cep_at_ceb_before;

        let out = match self.bug_mode {
            LegacyBugMode::Fixed => st.tx.on_established_ack(&input),
            LegacyBugMode::LegacyBug8SkipUnchangedOptFilter => {
                let old_ignore = st.tx.s_cep_disabled()
                    || !input.ack_at_or_after_snd_una
                    || input.option.is_some_and(|o| st.tx.option_is_stale(o));
                if old_ignore {
                    ntcp::accecn::AccEcnFeedbackOutcome {
                        ignored: true,
                        d_cep: 0,
                        d_ceb: 0,
                        ecn_signal: false,
                    }
                } else {
                    let (d_cep, d_ceb) = st.tx.decode_peer_feedback(&input);
                    ntcp::accecn::AccEcnFeedbackOutcome {
                        ignored: false,
                        d_cep,
                        d_ceb,
                        ecn_signal: d_cep > 0,
                    }
                }
            }
            LegacyBugMode::LegacyBug10BrittleCebPriorMax => {
                let out = st.tx.on_established_ack(&input);
                if !out.ignored {
                    let has_eceb = wire_ack.opt.and_then(|o| o.eceb()).is_some();
                    if has_eceb {
                        if st.legacy_has_prior_ce && out.d_ceb > st.legacy_s_ceb_prior_max {
                            st.tx.s_cep = st.tx.s_cep.wrapping_add(8);
                            st.tx.s_cep_at_ceb = st.tx.s_cep;
                        }
                        st.legacy_has_prior_ce = false;
                        st.legacy_s_ceb_prior_max = 0;
                    } else if out.d_cep > 0 {
                        let clean = wire_ack
                            .opt
                            .and_then(|o| o.ee0b())
                            .and_then(|v| u24_forward_delta(v, s_e0b_before))
                            .unwrap_or(0);
                        st.legacy_has_prior_ce = true;
                        st.legacy_s_ceb_prior_max = newly_acked_ect.saturating_sub(clean);
                    }
                }
                out
            }
        };

        st.sb_mask = new_sb_mask;
        if advancing {
            st.tx.prune_not_ect_u32(wire_ack.ack);
            st.snd_una = wire_ack.ack;
        }

        if st.tx.s_cep < st.prev_s_cep || st.tx.s_cep < st.tx.s_cep_at_ceb {
            st.monotone_ok = false;
        }
        st.prev_s_cep = st.tx.s_cep;

        // Bug #8 & Round-8 P1 #9: reordered same-ACK older feedback (even carrying 1B reverse
        // payload or FIN!) MUST NEVER inflate s_cep.
        if is_reordered_same_ack {
            if st.tx.s_cep > s_cep_before {
                st.bug8_violated = true;
            } else if out.ignored {
                if wire_ack.is_ee0b_only && payload_empty && !fin {
                    st.saw_reordered_dup_ack_ignored = true;
                }
                if !payload_empty || fin {
                    st.saw_reordered_reverse_payload_ignored = true;
                }
            }
        }

        // Bug #10: delayed ECEB reconciling already-counted CE marks MUST NOT double-count +8.
        if is_delayed_eceb_reconcile {
            if st.tx.s_cep > 5 + st.total_ce_marks {
                st.bug10_violated = true;
            } else if out.d_cep == 0 && st.tx.s_cep == 5 + st.total_ce_marks {
                st.saw_delayed_eceb_reconciled = true;
                if st.retx_not_ect_mask != 0 {
                    st.saw_round7_10_not_ect_retx_delayed_eceb = true;
                }
            }
        }

        // Witness: clean OOO gap-fill.
        if st.total_ce_marks == 0
            && advancing
            && wire_ack.opt.is_none()
            && st.snd_una == st.snd_nxt
            && st.retx_not_ect_mask != 0
            && st.tx.s_cep == 5
        {
            st.saw_clean_ooo_gap_fill = true;
            if st.mss == SHRUNK_MSS {
                st.saw_clean_ooo_with_mss_shrink = true;
            }
        }
    }
}

impl Model for Model3a {
    type State = State3a;
    type Action = Action3a;

    fn init_states(&self) -> Vec<Self::State> {
        let mut states = vec![Self::initial_for(Mode3a::MixedOoo { sack_receive: false })];
        if self.include_r8_modes {
            states.push(Self::initial_for(Mode3a::MixedOoo { sack_receive: true }));
            states.push(Self::initial_for(Mode3a::SackRtoCleanEight));
            states.push(Self::initial_for(Mode3a::IdleTsWrapAndU24Gap));
        }
        states
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        if state.steps >= self.max_steps {
            return;
        }
        match state.mode {
            Mode3a::MixedOoo { .. } => {
                if (state.retx_not_ect_mask & 1) == 0 && seq_after(SEG_ENDS_3A[0], state.snd_una) {
                    actions.push(Action3a::RetxNotEct(0));
                }
                if state.mss == INIT_MSS && state.snd_una != state.snd_nxt {
                    actions.push(Action3a::ShrinkMss);
                }
                for idx in 0..3u8 {
                    if (state.rx_rcvd_mask & (1u8 << idx)) != 0 {
                        continue;
                    }
                    let ecn_choices: &[SegEcn] = if (state.retx_not_ect_mask & (1u8 << idx)) != 0 {
                        &[SegEcn::NotEct, SegEcn::Ect0]
                    } else {
                        &[SegEcn::Ect0, SegEcn::Ce]
                    };
                    for &ecn in ecn_choices {
                        actions.push(Action3a::DeliverSeg {
                            idx,
                            ecn,
                            route: AckRoute::DeliverNow,
                        });
                        if state.queued_ack.is_none() {
                            actions.push(Action3a::DeliverSeg {
                                idx,
                                ecn,
                                route: AckRoute::Queue,
                            });
                        }
                        actions.push(Action3a::DeliverSeg {
                            idx,
                            ecn,
                            route: AckRoute::Drop,
                        });
                    }
                }
                if state.queued_ack.is_some() {
                    actions.push(Action3a::DeliverQueuedAck);
                    actions.push(Action3a::DupDeliverQueuedAck);
                    if self.include_r8_modes {
                        actions.push(Action3a::DeliverQueuedAckReverse { fin: false });
                        actions.push(Action3a::DeliverQueuedAckReverse { fin: true });
                        if state.rx_rcvd_mask != 0 && state.total_ce_marks == 0 {
                            actions.push(Action3a::DeliverCeCtrl);
                        }
                    }
                }
                if state.rx.r_ceb() != state.tx.s_ceb() && state.rx_rcvd_mask != 0 {
                    actions.push(Action3a::DeliverDelayedFullAck);
                }
            }
            Mode3a::SackRtoCleanEight => match state.sub_stage {
                0 => {
                    actions.push(Action3a::SackDeliverEight { with_ce: false });
                    actions.push(Action3a::SackDeliverEight { with_ce: true });
                }
                1 => actions.push(Action3a::RtoClearScoreboard),
                2 => {
                    if state.queued_ack.is_some() {
                        actions.push(Action3a::PostRtoReorderedSack);
                    }
                    actions.push(Action3a::PostRtoCumAck { s0_ce: false });
                    actions.push(Action3a::PostRtoCumAck { s0_ce: true });
                }
                _ => {}
            },
            Mode3a::IdleTsWrapAndU24Gap => match state.sub_stage {
                0 => actions.push(Action3a::InitTsBaseline),
                1 => {
                    actions.push(Action3a::StaleDupTsAck);
                    actions.push(Action3a::IdleTsWrapAdvancingCe { paws_reset: false });
                    actions.push(Action3a::IdleTsWrapAdvancingCe { paws_reset: true });
                    actions.push(Action3a::U24OptionlessGapAdvancingCe);
                    actions.push(Action3a::U24OptionlessGapCleanEightEe0b {
                        gap_bytes: 9_000_000,
                    });
                    actions.push(Action3a::U24OptionlessGapCleanEightEe0b {
                        gap_bytes: 16_800_000,
                    });
                }
                _ => {}
            },
        }
    }

    fn next_state(&self, state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next = state.clone();
        next.steps += 1;
        match action {
            Action3a::RetxNotEct(idx) => {
                let i = usize::from(idx);
                next.retx_not_ect_mask |= 1u8 << idx;
                next.tx.record_tx_segment_u32(
                    SEG_STARTS_3A[i],
                    SEG_ENDS_3A[i],
                    usize::from(SEG_LENS_3A[i]),
                    false,
                );
            }
            Action3a::ShrinkMss => {
                next.mss = SHRUNK_MSS;
            }
            Action3a::DeliverSeg { idx, ecn, route } => {
                let i = usize::from(idx);
                next.rx_rcvd_mask |= 1u8 << idx;
                let ce_pkts = next
                    .rx
                    .on_rx_acceptable(ecn.tc(), usize::from(SEG_LENS_3A[i]), 1);
                next.total_ce_marks += ce_pkts;
                let opt = next.rx.select_option(false, 12);
                if let Some(o) = opt {
                    next.rx.commit_option(o);
                }
                let wire_ack = WireAck {
                    ack: Self::rx_cum_ack(next.rx_rcvd_mask),
                    ace: (next.rx.r_cep & 7) as u8,
                    opt,
                    rx_r_cep_at_emit: next.rx.r_cep,
                    is_ee0b_only: opt.is_some_and(|o| o.ee0b().is_some() && o.eceb().is_none()),
                    sack_block: if next.sack_receive {
                        Self::rx_ooo_sack_block(next.rx_rcvd_mask)
                    } else {
                        None
                    },
                    tsval: None,
                };
                match route {
                    AckRoute::DeliverNow => self.apply_sender_ack(&mut next, wire_ack, false, true, false),
                    AckRoute::Queue => next.queued_ack = Some(wire_ack),
                    AckRoute::Drop => {}
                }
            }
            Action3a::DeliverQueuedAck => {
                let ack = next.queued_ack.take()?;
                self.apply_sender_ack(&mut next, ack, false, true, false);
            }
            Action3a::DupDeliverQueuedAck => {
                let ack = next.queued_ack?;
                self.apply_sender_ack(&mut next, ack, false, true, false);
            }
            Action3a::DeliverQueuedAckReverse { fin } => {
                let ack = next.queued_ack.take()?;
                self.apply_sender_ack(&mut next, ack, false, fin, fin);
            }
            Action3a::DeliverCeCtrl => {
                let ce_pkts = next.rx.on_rx_acceptable(3, 0, 1);
                next.total_ce_marks += ce_pkts;
                let opt = next.rx.select_option(false, 12);
                if let Some(o) = opt {
                    next.rx.commit_option(o);
                }
                let wire_ack = WireAck {
                    ack: Self::rx_cum_ack(next.rx_rcvd_mask),
                    ace: (next.rx.r_cep & 7) as u8,
                    opt,
                    rx_r_cep_at_emit: next.rx.r_cep,
                    is_ee0b_only: opt.is_some_and(|o| o.ee0b().is_some() && o.eceb().is_none()),
                    sack_block: if next.sack_receive {
                        Self::rx_ooo_sack_block(next.rx_rcvd_mask)
                    } else {
                        None
                    },
                    tsval: None,
                };
                self.apply_sender_ack(&mut next, wire_ack, false, true, false);
            }
            Action3a::DeliverDelayedFullAck => {
                let opt = AccEcnOption::new(
                    AccEcnOrder::Order0,
                    3,
                    next.rx.r_e0b(),
                    next.rx.r_ceb(),
                    next.rx.r_e1b(),
                );
                let wire_ack = WireAck {
                    ack: Self::rx_cum_ack(next.rx_rcvd_mask),
                    ace: (next.rx.r_cep & 7) as u8,
                    opt,
                    rx_r_cep_at_emit: next.rx.r_cep,
                    is_ee0b_only: false,
                    sack_block: if next.sack_receive {
                        Self::rx_ooo_sack_block(next.rx_rcvd_mask)
                    } else {
                        None
                    },
                    tsval: None,
                };
                self.apply_sender_ack(&mut next, wire_ack, true, true, false);
            }
            Action3a::SackDeliverEight { with_ce } => {
                // Deliver S1..S8 SACK ACKs to populate the sender SACK scoreboard.
                // When `with_ce`, S1..S7 are clean (saving S7's SACK ACK with `EE0B=7001, ACE=5`
                // as a delayed duplicate), and S8 is CE (`EE0B=7001, ECEB=1000, ACE=6`) with real
                // AccECN options.
                for i in 1..9u32 {
                    let s = BASE_SEQ + i * 1000;
                    let tc = if with_ce && i == 8 { 3 } else { 2 };
                    let ce = next.rx.on_rx_acceptable(tc, 1000, 1);
                    next.total_ce_marks += ce;
                    let opt = if with_ce {
                        let o = next.rx.select_option(false, 12);
                        if let Some(v) = o {
                            next.rx.commit_option(v);
                        }
                        o
                    } else {
                        None
                    };
                    let sack_block = Some((BASE_SEQ + 1000, s + 1000));
                    let wire_ack = WireAck {
                        ack: BASE_SEQ,
                        ace: (next.rx.r_cep & 7) as u8,
                        opt,
                        rx_r_cep_at_emit: next.rx.r_cep,
                        is_ee0b_only: opt.is_some_and(|o| o.ee0b().is_some() && o.eceb().is_none()),
                        sack_block,
                        tsval: None,
                    };
                    if with_ce && i == 7 {
                        next.queued_ack = Some(wire_ack);
                    }
                    let newly_ect = next.tx.newly_acked_ect_u32(s, s + 1000);
                    let input = AccEcnFeedbackInput {
                        wire_ace: wire_ack.ace,
                        option: wire_ack.opt,
                        mss: usize::from(next.mss),
                        ack_at_or_after_snd_una: true,
                        advancing_ack: false,
                        newly_acked_ect_bytes: newly_ect,
                        newly_sacked: 1000,
                        is_dsack: false,
                        carries_sack: true,
                        sack_receive: true,
                        scoreboard_empty: i == 1,
                        window_grew: false,
                        tsval: None,
                        payload_empty: true,
                        fin: false,
                        flight_before: 9000,
                        flight_after: 9000 - i * 1000,
                        ..AccEcnFeedbackInput::default()
                    };
                    let _ = next.tx.on_established_ack(&input);
                }
                next.rto_sb_range = Some((BASE_SEQ + 1000, BASE_SEQ + 9000));
                next.sub_stage = 1;
            }
            Action3a::RtoClearScoreboard => {
                let sb = next.rto_sb_range.take()?;
                next.tx.on_rto_clear_scoreboard_u32(&[sb]);
                // RTO retransmits S0 as Not-ECT.
                next.tx.record_tx_segment_u32(BASE_SEQ, BASE_SEQ + 1000, 1000, false);
                next.sub_stage = 2;
            }
            Action3a::PostRtoReorderedSack => {
                // Re-deliver an older pre-RTO SACK ACK AFTER RTO cleared the live scoreboard,
                // mirroring `Connection::accecn_feedback_input` excluding `rto_prior_sacked`
                // from BOTH `newly_sacked` and `newly_acked_ect_bytes`.
                let ack = next.queued_ack.take()?;
                let (sl, sr) = ack.sack_block?;
                let s_cep_before = next.tx.s_cep;
                let newly_ect = next.tx.newly_acked_ect_u32(sl, sr);
                let newly_sacked = next.tx.newly_sacked_excluding_rto_u32(sl, sr);
                let input = AccEcnFeedbackInput {
                    wire_ace: ack.ace,
                    option: ack.opt,
                    mss: usize::from(next.mss),
                    ack_at_or_after_snd_una: true,
                    advancing_ack: false,
                    newly_acked_ect_bytes: newly_ect,
                    newly_sacked,
                    is_dsack: false,
                    carries_sack: true,
                    sack_receive: true,
                    scoreboard_empty: true,
                    window_grew: false,
                    tsval: None,
                    payload_empty: true,
                    fin: false,
                    flight_before: 9000,
                    flight_after: 9000 - sr.wrapping_sub(sl),
                    ..AccEcnFeedbackInput::default()
                };
                let _ = next.tx.on_established_ack(&input);
                if ack.rx_r_cep_at_emit < s_cep_before && next.tx.s_cep > s_cep_before {
                    next.bug8_violated = true;
                }
            }
            Action3a::PostRtoCumAck { s0_ce } => {
                let tc = if s0_ce { 3 } else { 0 };
                let ce = next.rx.on_rx_acceptable(tc, 1000, 1);
                next.total_ce_marks += ce;
                let cum_ack = BASE_SEQ + 9000;
                let s_cep_before = next.tx.s_cep;
                // Scoreboard is empty post-RTO; compute newly_acked_ect via AccEcnState helper!
                let newly_ect = next.tx.newly_acked_ect_u32(next.snd_una, cum_ack);
                let input = AccEcnFeedbackInput {
                    wire_ace: (next.rx.r_cep & 7) as u8,
                    option: None,
                    mss: usize::from(next.mss),
                    ack_at_or_after_snd_una: true,
                    advancing_ack: true,
                    newly_acked_ect_bytes: newly_ect,
                    newly_sacked: 0,
                    is_dsack: false,
                    carries_sack: false,
                    sack_receive: true,
                    scoreboard_empty: true,
                    window_grew: false,
                    tsval: None,
                    payload_empty: true,
                    fin: false,
                    flight_before: 9000,
                    flight_after: 0,
                    ..AccEcnFeedbackInput::default()
                };
                let _ = next.tx.on_established_ack(&input);
                next.tx.prune_not_ect_u32(cum_ack);
                next.snd_una = cum_ack;
                if next.total_ce_marks == 0 && next.tx.s_cep == 5 {
                    next.saw_rto_8_sacked_clean_ok = true;
                }
                if s0_ce && next.tx.s_cep != s_cep_before + 1 {
                    // S0 CE must be counted once (NOT +8 phantom wrap!).
                    next.bug10_violated = true;
                }
                next.sub_stage = 3;
            }
            Action3a::InitTsBaseline => {
                let s = next.snd_nxt;
                next.snd_nxt = s.wrapping_add(1000);
                next.tx.record_tx_segment_u32(s, next.snd_nxt, 1000, true);
                let _ = next.rx.on_rx_acceptable(2, 1000, 1);
                let opt = next.rx.select_option(false, 12);
                if let Some(o) = opt {
                    next.rx.commit_option(o);
                }
                let input = AccEcnFeedbackInput {
                    wire_ace: (next.rx.r_cep & 7) as u8,
                    option: opt,
                    mss: 1000,
                    ack_at_or_after_snd_una: true,
                    advancing_ack: true,
                    newly_acked_ect_bytes: 1000,
                    newly_sacked: 0,
                    is_dsack: false,
                    carries_sack: false,
                    sack_receive: true,
                    scoreboard_empty: true,
                    window_grew: false,
                    tsval: Some(1000),
                    payload_empty: true,
                    fin: false,
                    flight_before: 1000,
                    flight_after: 0,
                    ..AccEcnFeedbackInput::default()
                };
                let _ = next.tx.on_established_ack(&input);
                next.snd_una = next.snd_nxt;
                next.sub_stage = 1;
            }
            Action3a::StaleDupTsAck => {
                // Non-advancing dupACK with older TSval=999 MUST still be ignored!
                let before = next.tx.s_cep;
                let input = AccEcnFeedbackInput {
                    wire_ace: 6,
                    option: None,
                    mss: 1000,
                    ack_at_or_after_snd_una: true,
                    advancing_ack: false,
                    newly_acked_ect_bytes: 0,
                    newly_sacked: 0,
                    is_dsack: false,
                    carries_sack: false,
                    sack_receive: true,
                    scoreboard_empty: true,
                    window_grew: false,
                    tsval: Some(999),
                    payload_empty: true,
                    fin: false,
                    flight_before: 1000,
                    flight_after: 1000,
                    ..AccEcnFeedbackInput::default()
                };
                let out = next.tx.on_established_ack(&input);
                if !out.ignored || next.tx.s_cep != before {
                    next.bug8_violated = true;
                }
                next.sub_stage = 2;
            }
            Action3a::IdleTsWrapAdvancingCe { paws_reset } => {
                if paws_reset {
                    next.tx.set_last_feedback_tsval(None);
                }
                let s = next.snd_nxt;
                next.snd_nxt = s.wrapping_add(1000);
                next.tx.record_tx_segment_u32(s, next.snd_nxt, 1000, true);
                next.total_ce_marks += next.rx.on_rx_acceptable(3, 1000, 1);
                let opt = next.rx.select_option(false, 12);
                if let Some(o) = opt {
                    next.rx.commit_option(o);
                }
                // Microsecond TSval advanced > 2^31 ticks during idle (> 2147s).
                let wrapped_ts = 1000u32.wrapping_add((1u32 << 31) + 5000);
                let input = AccEcnFeedbackInput {
                    wire_ace: (next.rx.r_cep & 7) as u8,
                    option: opt,
                    mss: 1000,
                    ack_at_or_after_snd_una: true,
                    advancing_ack: true,
                    newly_acked_ect_bytes: 1000,
                    newly_sacked: 0,
                    is_dsack: false,
                    carries_sack: false,
                    sack_receive: true,
                    scoreboard_empty: true,
                    window_grew: false,
                    tsval: Some(wrapped_ts),
                    payload_empty: true,
                    fin: false,
                    flight_before: 1000,
                    flight_after: 0,
                    ..AccEcnFeedbackInput::default()
                };
                let out = next.tx.on_established_ack(&input);
                next.snd_una = next.snd_nxt;
                if out.ignored || next.tx.s_cep != 6 {
                    next.advancing_ce_dropped = true;
                } else {
                    next.saw_idle_tsval_wrap_ce_ok = true;
                }
                next.sub_stage = 2;
            }
            Action3a::U24OptionlessGapAdvancingCe => {
                // 9_000_000 clean bytes (> 2^23 = 8_388_608) acknowledged in 1000B optionless steps.
                for _ in 0..9_000u32 {
                    let s = next.snd_nxt;
                    next.snd_nxt = s.wrapping_add(1000);
                    next.tx.record_tx_segment_u32(s, next.snd_nxt, 1000, true);
                    let _ = next.rx.on_rx_acceptable(2, 1000, 1);
                    let input = AccEcnFeedbackInput {
                        wire_ace: (next.rx.r_cep & 7) as u8,
                        option: None,
                        mss: 1000,
                        ack_at_or_after_snd_una: true,
                        advancing_ack: true,
                        newly_acked_ect_bytes: 1000,
                        newly_sacked: 0,
                        is_dsack: false,
                        carries_sack: false,
                        sack_receive: true,
                        scoreboard_empty: true,
                        window_grew: false,
                        tsval: None,
                        payload_empty: true,
                        fin: false,
                        flight_before: 1000,
                        flight_after: 0,
                        ..AccEcnFeedbackInput::default()
                    };
                    let _ = next.tx.on_established_ack(&input);
                    next.snd_una = next.snd_nxt;
                }
                // Now 1000B CE arrives and peer emits full option carrying wrapped EE0B + ECEB=1000!
                let s = next.snd_nxt;
                next.snd_nxt = s.wrapping_add(1000);
                next.tx.record_tx_segment_u32(s, next.snd_nxt, 1000, true);
                next.total_ce_marks += next.rx.on_rx_acceptable(3, 1000, 1);
                let opt = AccEcnOption::new(
                    AccEcnOrder::Order0,
                    3,
                    next.rx.r_e0b(),
                    next.rx.r_ceb(),
                    next.rx.r_e1b(),
                );
                let input = AccEcnFeedbackInput {
                    wire_ace: (next.rx.r_cep & 7) as u8,
                    option: opt,
                    mss: 1000,
                    ack_at_or_after_snd_una: true,
                    advancing_ack: true,
                    newly_acked_ect_bytes: 1000,
                    newly_sacked: 0,
                    is_dsack: false,
                    carries_sack: false,
                    sack_receive: true,
                    scoreboard_empty: true,
                    window_grew: false,
                    tsval: None,
                    payload_empty: true,
                    fin: false,
                    flight_before: 1000,
                    flight_after: 0,
                    ..AccEcnFeedbackInput::default()
                };
                let out = next.tx.on_established_ack(&input);
                next.snd_una = next.snd_nxt;
                if out.ignored || next.tx.s_cep != 6 {
                    next.advancing_ce_dropped = true;
                } else {
                    // Clean 1000B EE0B follow-up MUST NOT fabricate phantom wrap after EE0B resync!
                    let s2 = next.snd_nxt;
                    next.snd_nxt = s2.wrapping_add(1000);
                    next.tx.record_tx_segment_u32(s2, next.snd_nxt, 1000, true);
                    let _ = next.rx.on_rx_acceptable(2, 1000, 1);
                    let opt2 = AccEcnOption::new(AccEcnOrder::Order0, 1, next.rx.r_e0b(), 0, 0);
                    let input2 = AccEcnFeedbackInput {
                        wire_ace: (next.rx.r_cep & 7) as u8,
                        option: opt2,
                        mss: 1000,
                        ack_at_or_after_snd_una: true,
                        advancing_ack: true,
                        newly_acked_ect_bytes: 1000,
                        newly_sacked: 0,
                        is_dsack: false,
                        carries_sack: false,
                        sack_receive: true,
                        scoreboard_empty: true,
                        window_grew: false,
                        tsval: None,
                        payload_empty: true,
                        fin: false,
                        flight_before: 1000,
                        flight_after: 0,
                        ..AccEcnFeedbackInput::default()
                    };
                    let _ = next.tx.on_established_ack(&input2);
                    next.snd_una = next.snd_nxt;
                    if next.tx.s_cep != 6 {
                        next.bug10_violated = true;
                    } else {
                        next.saw_u24_gap_ce_ok = true;
                    }
                }
                next.sub_stage = 2;
            }
            Action3a::U24OptionlessGapCleanEightEe0b { gap_bytes } => {
                // `gap_bytes` (crossing > 2^23 or > 2^24) of 100% clean traffic optionless,
                // then 8 clean full-MSS segments ACKed with a 1-field `EE0B`-only option!
                let steps = gap_bytes / 1000;
                for _ in 0..steps {
                    let s = next.snd_nxt;
                    next.snd_nxt = s.wrapping_add(1000);
                    next.tx.record_tx_segment_u32(s, next.snd_nxt, 1000, true);
                    let _ = next.rx.on_rx_acceptable(2, 1000, 1);
                    let input = AccEcnFeedbackInput {
                        wire_ace: (next.rx.r_cep & 7) as u8,
                        option: None,
                        mss: 1000,
                        ack_at_or_after_snd_una: true,
                        advancing_ack: true,
                        newly_acked_ect_bytes: 1000,
                        newly_sacked: 0,
                        is_dsack: false,
                        carries_sack: false,
                        sack_receive: true,
                        scoreboard_empty: true,
                        window_grew: false,
                        tsval: None,
                        payload_empty: true,
                        fin: false,
                        flight_before: 1000,
                        flight_after: 0,
                        ..AccEcnFeedbackInput::default()
                    };
                    let _ = next.tx.on_established_ack(&input);
                    next.snd_una = next.snd_nxt;
                }
                // Now 8 clean full-MSS segments arrive and peer emits 1-field EE0B-only ACK.
                for _ in 0..8u32 {
                    let s = next.snd_nxt;
                    next.snd_nxt = s.wrapping_add(1000);
                    next.tx.record_tx_segment_u32(s, next.snd_nxt, 1000, true);
                    let _ = next.rx.on_rx_acceptable(2, 1000, 1);
                }
                let opt = AccEcnOption::new(AccEcnOrder::Order0, 1, next.rx.r_e0b(), 0, 0);
                let input = AccEcnFeedbackInput {
                    wire_ace: (next.rx.r_cep & 7) as u8,
                    option: opt,
                    mss: 1000,
                    ack_at_or_after_snd_una: true,
                    advancing_ack: true,
                    newly_acked_ect_bytes: 8000,
                    newly_sacked: 0,
                    is_dsack: false,
                    carries_sack: false,
                    sack_receive: true,
                    scoreboard_empty: true,
                    window_grew: false,
                    tsval: None,
                    payload_empty: true,
                    fin: false,
                    flight_before: 8000,
                    flight_after: 0,
                    ..AccEcnFeedbackInput::default()
                };
                let _ = next.tx.on_established_ack(&input);
                next.snd_una = next.snd_nxt;
                next.sub_stage = 2;
            }
        }
        if next.tx.s_cep < next.prev_s_cep || next.tx.s_cep < next.tx.s_cep_at_ceb {
            next.monotone_ok = false;
        }
        next.prev_s_cep = next.tx.s_cep;
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        let mut props = vec![
            Property::always("no_phantom_ce_on_clean_traffic", |_, st: &State3a| {
                let clean_only_ok = st.total_ce_marks != 0 || st.tx.s_cep == 5;
                clean_only_ok && st.tx.s_cep <= st.rx.r_cep
            }),
            Property::always("reordered_dup_ack_never_inflates_s_cep", |_, st: &State3a| {
                !st.bug8_violated
            }),
            Property::always("delayed_eceb_never_double_counts_ce", |_, st: &State3a| {
                !st.bug10_violated
            }),
            Property::always("advancing_ack_ce_never_dropped", |_, st: &State3a| {
                !st.advancing_ce_dropped
            }),
            Property::always("s_cep_monotone_and_ge_s_cep_at_ceb", |_, st: &State3a| {
                st.monotone_ok && st.tx.s_cep >= st.tx.s_cep_at_ceb
            }),
            Property::sometimes("witness_clean_ooo_gap_fill", |_, st: &State3a| {
                st.saw_clean_ooo_gap_fill
            }),
            Property::sometimes("witness_clean_ooo_with_mss_shrink", |_, st: &State3a| {
                st.saw_clean_ooo_with_mss_shrink
            }),
            Property::sometimes("witness_reordered_dup_ack_ignored", |_, st: &State3a| {
                st.saw_reordered_dup_ack_ignored
            }),
            Property::sometimes(
                "witness_delayed_eceb_reconciled_no_phantom_wrap",
                |_, st: &State3a| st.saw_delayed_eceb_reconciled,
            ),
            Property::sometimes(
                "witness_round7_10_not_ect_retx_delayed_eceb",
                |_, st: &State3a| st.saw_round7_10_not_ect_retx_delayed_eceb,
            ),
        ];
        if self.include_r8_modes {
            props.push(Property::sometimes(
                "witness_r8_8_rto_8_sacked_clean_no_phantom_wrap",
                |_, st: &State3a| st.saw_rto_8_sacked_clean_ok,
            ));
            props.push(Property::sometimes(
                "witness_r8_9_reordered_reverse_payload_ignored",
                |_, st: &State3a| st.saw_reordered_reverse_payload_ignored,
            ));
            props.push(Property::sometimes(
                "witness_r8_10_idle_tsval_wrap_ce_delivered",
                |_, st: &State3a| st.saw_idle_tsval_wrap_ce_ok,
            ));
            props.push(Property::sometimes(
                "witness_r8_10_u24_gap_ce_delivered_and_resynced",
                |_, st: &State3a| st.saw_u24_gap_ce_ok,
            ));
        }
        props
    }
}

// =============================================================================
// Legacy L3 kernel Model #3b: Full-MSS 8x/9x CE Wrap Detection Across All Option Modes + #11 + #12
// =============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum R1History {
    /// 1x1000B clean segment ACKed with 1-field `EE0B=1001` (`flight_after == 0`).
    CleanEe0b,
    /// 1x1000B clean (`EE0B=1001`) + 2x500B short CE segments ACKed without `ECEB` (`s_cep=7`).
    TwoShortCe500,
    /// 1x1000B clean (`EE0B=1001`) + 5x50B short CE segments ACKed optionless (`s_cep=10`).
    FiveTinyCe50,
    /// 1x1000B CE + 8x1000B clean ACKed optionless (conservative wrap `s_cep=14`),
    /// then 1x1000B clean with 1-field `EE0B` catch-up.
    PartialErrorConservativeWrap,
    /// Pipelined continuous flight (`flight_after > 0`): 1 clean 1000B `ECT(0)` packet
    /// duplicated in the network (`r_e0b += 2000`, `newly_acked_ect = 1000`) while another
    /// segment remains in flight (`cum_opt_bytes > cum_ect_acked`).
    DupCleanInFlight,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum R2FeedbackMode {
    Eceb,
    Ee0bOnly,
    Optionless,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum WrapScenario {
    /// 8 full-MSS CE segments -> ACK with full `ECEB` option.
    FullMss8WithEceb,
    /// 9 full-MSS CE segments -> ACK with full `ECEB` option.
    FullMss9WithEceb,
    /// 8 full-MSS CE segments (dropped ACKs) + 1 full-MSS clean -> 1-field `EE0B`-only ACK.
    FullMss8Plus1CleanEe0bOnly,
    /// Round-8 P1 #11: initial optionless 1xMSS clean ACK, then 8xMSS CE (dropped ACKs)
    /// + 1xMSS clean -> delayed 1-field `EE0B=2001` ACK MUST detect +8 wrap (`s_cep == 13`).
    DelayedEe0bAfterOptionlessCleanThen8Ce,
    /// Round-8 P2 #12: multi-round conservative optionless +8 wraps (2 rounds: 5 -> 13 -> 21),
    /// refuted by clean `EE0B` (`cum_ect_acked <= cum_opt_bytes`), then real 8xMSS CE with
    /// `ECEB=8000` MUST advance `21 -> 29` (never absorbed by the refuted conservative wraps!).
    MultiRoundRefutedOptionlessWrapThenReal8Ce,
    /// 8 full-MSS CE segments -> optionless ACK (options stripped).
    FullMss8Optionless,
    /// Clean contrast: 8 full-MSS clean ECT(0) segments -> 1-field `EE0B` ACK (must stay s_cep==5).
    FullMss8CleanContrast,
    /// Round-7 #9 Row 3: 100B CE with `ECEB=100`, then 8x100B CE with `ECEB=900` (must detect +8 -> 14).
    SubMssRow3PriorEceb,
    /// General multi-round BFS explorer: Round-1 history -> optional `lower_mss` -> fresh
    /// Round-2 8x full-MSS CE (all feedback modes) or 8x clean contrast!
    MultiRoundExplorer,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum Action3b {
    /// Deliver the main burst to receiver and route surviving ACK to sender.
    DeliverBurst,
    /// Follow up with 1 clean full-MSS segment (proves no phantom second wrap after wrap detection).
    SendAndAckCleanFollowup,
    /// Shrink MSS (`1000 -> 800`) before follow-up.
    ShrinkMss,
    /// Deliver a duplicate of the burst ACK (proves idempotence / no double-count).
    DupLastAck,
    // --- MultiRoundExplorer general BFS actions ---
    /// Execute a Round-1 prior history setup.
    MultiRoundSetup(R1History),
    /// Transition MSS between Round 1 and Round 2 (`1000`, `800`, or `500`).
    MultiRoundSetMss(u16),
    /// Deliver an independent fresh Round-2 burst of 8 full-MSS CE segments under `mode`.
    MultiRoundProbeEightCe(R2FeedbackMode),
    /// Clean contrast: deliver 8 full-MSS clean segments with 1-field `EE0B`-only ACK.
    MultiRoundProbeEightCleanEe0b,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct State3b {
    scenario: WrapScenario,
    tx: AccEcnState,
    rx: AccEcnState,
    snd_una: u32,
    snd_nxt: u32,
    mss: u16,
    burst_delivered: bool,
    followup_done: bool,
    total_ce_marks: u64,
    expected_s_cep: u64,
    last_ack: Option<WireAck>,
    prev_s_cep: u64,
    monotone_ok: bool,
    /// Multi-round explorer stage: 0 = setup, 1 = mss choice, 2 = round-2 probe, 3 = done.
    mr_stage: u8,
    mr_history: Option<R1History>,
    mr_round2_violated: bool,
    mr_clean_contrast_violated: bool,
    had_conservative_optionless_wrap: bool,
    clean_ack_inflated_s_cep: bool,
    steps: u8,
}

/// Legacy L3 abstract/kernel check over `AccEcnState` wrap-detection rules
/// (distinct from the L4 real-production-code BFS proofs `L4 BFS A..D`).
struct Model3b;

impl Model3b {
    fn init_for(scenario: WrapScenario) -> State3b {
        let (tx, rx) = init_established_pair();
        State3b {
            scenario,
            tx,
            rx,
            snd_una: BASE_SEQ,
            snd_nxt: BASE_SEQ,
            mss: INIT_MSS,
            burst_delivered: false,
            followup_done: false,
            total_ce_marks: 0,
            expected_s_cep: 5,
            last_ack: None,
            prev_s_cep: 5,
            monotone_ok: true,
            mr_stage: 0,
            mr_history: None,
            mr_round2_violated: false,
            mr_clean_contrast_violated: false,
            had_conservative_optionless_wrap: false,
            clean_ack_inflated_s_cep: false,
            steps: 0,
        }
    }

    fn feed_ack(st: &mut State3b, wire_ack: WireAck) -> ntcp::accecn::AccEcnFeedbackOutcome {
        let advancing = seq_after(wire_ack.ack, st.snd_una);
        let ack_ge_una = seq_at_or_after(wire_ack.ack, st.snd_una);
        let newly_acked_ect = if advancing {
            st.tx.newly_acked_ect_u32(st.snd_una, wire_ack.ack)
        } else {
            0
        };
        let live_ack = if advancing { wire_ack.ack } else { st.snd_una };
        let input = AccEcnFeedbackInput {
            wire_ace: wire_ack.ace,
            option: wire_ack.opt,
            mss: usize::from(st.mss),
            ack_at_or_after_snd_una: ack_ge_una,
            advancing_ack: advancing,
            newly_acked_ect_bytes: newly_acked_ect,
            newly_sacked: 0,
            is_dsack: false,
            carries_sack: false,
            sack_receive: false,
            scoreboard_empty: true,
            window_grew: false,
            tsval: wire_ack.tsval,
            payload_empty: true,
            fin: false,
            flight_before: st.snd_nxt.wrapping_sub(st.snd_una),
            flight_after: st.snd_nxt.wrapping_sub(live_ack),
            ..AccEcnFeedbackInput::default()
        };
        let out = st.tx.on_established_ack(&input);
        if advancing {
            st.tx.prune_not_ect_u32(wire_ack.ack);
            st.snd_una = wire_ack.ack;
        }
        if st.tx.s_cep < st.prev_s_cep || st.tx.s_cep < st.tx.s_cep_at_ceb {
            st.monotone_ok = false;
        }
        st.prev_s_cep = st.tx.s_cep;
        out
    }

    fn send_and_rx(st: &mut State3b, len: u16, tc: u8) -> Option<AccEcnOption> {
        let start = st.snd_nxt;
        let end = start.wrapping_add(u32::from(len));
        st.snd_nxt = end;
        st.tx.record_tx_segment_u32(start, end, usize::from(len), true);
        let ce = st.rx.on_rx_acceptable(tc, usize::from(len), 1);
        st.total_ce_marks += ce;
        let opt = st.rx.select_option(false, 12);
        if let Some(o) = opt {
            st.rx.commit_option(o);
        }
        opt
    }
}

impl Model for Model3b {
    type State = State3b;
    type Action = Action3b;

    fn init_states(&self) -> Vec<Self::State> {
        vec![
            Self::init_for(WrapScenario::FullMss8WithEceb),
            Self::init_for(WrapScenario::FullMss9WithEceb),
            Self::init_for(WrapScenario::FullMss8Plus1CleanEe0bOnly),
            Self::init_for(WrapScenario::DelayedEe0bAfterOptionlessCleanThen8Ce),
            Self::init_for(WrapScenario::MultiRoundRefutedOptionlessWrapThenReal8Ce),
            Self::init_for(WrapScenario::FullMss8Optionless),
            Self::init_for(WrapScenario::FullMss8CleanContrast),
            Self::init_for(WrapScenario::SubMssRow3PriorEceb),
            Self::init_for(WrapScenario::MultiRoundExplorer),
        ]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        if state.scenario == WrapScenario::MultiRoundExplorer {
            match state.mr_stage {
                0 => {
                    actions.push(Action3b::MultiRoundSetup(R1History::CleanEe0b));
                    actions.push(Action3b::MultiRoundSetup(R1History::TwoShortCe500));
                    actions.push(Action3b::MultiRoundSetup(R1History::FiveTinyCe50));
                    actions.push(Action3b::MultiRoundSetup(
                        R1History::PartialErrorConservativeWrap,
                    ));
                    actions.push(Action3b::MultiRoundSetup(R1History::DupCleanInFlight));
                }
                1 => {
                    actions.push(Action3b::MultiRoundSetMss(1000));
                    if state.mr_history != Some(R1History::DupCleanInFlight) {
                        actions.push(Action3b::MultiRoundSetMss(800));
                        actions.push(Action3b::MultiRoundSetMss(500));
                    }
                }
                2 => {
                    actions.push(Action3b::MultiRoundProbeEightCe(R2FeedbackMode::Eceb));
                    actions.push(Action3b::MultiRoundProbeEightCe(R2FeedbackMode::Ee0bOnly));
                    actions.push(Action3b::MultiRoundProbeEightCe(R2FeedbackMode::Optionless));
                    actions.push(Action3b::MultiRoundProbeEightCleanEe0b);
                }
                _ => {}
            }
            return;
        }
        if state.steps >= 4 {
            return;
        }
        if !state.burst_delivered {
            actions.push(Action3b::DeliverBurst);
            return;
        }
        if state.mss == INIT_MSS {
            actions.push(Action3b::ShrinkMss);
        }
        if !state.followup_done {
            actions.push(Action3b::SendAndAckCleanFollowup);
        }
        if state.last_ack.is_some() {
            actions.push(Action3b::DupLastAck);
        }
    }

    fn next_state(&self, state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next = state.clone();
        next.steps += 1;
        match action {
            Action3b::DeliverBurst => {
                next.burst_delivered = true;
                match next.scenario {
                    WrapScenario::FullMss8WithEceb => {
                        let mut last_opt = None;
                        for _ in 0..8 {
                            last_opt = Self::send_and_rx(&mut next, 1000, 3);
                        }
                        let ack = WireAck {
                            ack: next.snd_nxt,
                            ace: (next.rx.r_cep & 7) as u8,
                            opt: last_opt,
                            rx_r_cep_at_emit: next.rx.r_cep,
                            is_ee0b_only: false,
                            sack_block: None,
                            tsval: None,
                        };
                        Self::feed_ack(&mut next, ack);
                        next.expected_s_cep = 13;
                        next.last_ack = Some(ack);
                    }
                    WrapScenario::FullMss9WithEceb => {
                        let mut last_opt = None;
                        for _ in 0..9 {
                            last_opt = Self::send_and_rx(&mut next, 1000, 3);
                        }
                        let ack = WireAck {
                            ack: next.snd_nxt,
                            ace: (next.rx.r_cep & 7) as u8,
                            opt: last_opt,
                            rx_r_cep_at_emit: next.rx.r_cep,
                            is_ee0b_only: false,
                            sack_block: None,
                            tsval: None,
                        };
                        Self::feed_ack(&mut next, ack);
                        next.expected_s_cep = 14;
                        next.last_ack = Some(ack);
                    }
                    WrapScenario::FullMss8Plus1CleanEe0bOnly => {
                        for _ in 0..8 {
                            let _ = Self::send_and_rx(&mut next, 1000, 3);
                        }
                        let opt = Self::send_and_rx(&mut next, 1000, 2);
                        assert!(opt.is_some_and(|o| o.ee0b().is_some() && o.eceb().is_none()));
                        let ack = WireAck {
                            ack: next.snd_nxt,
                            ace: (next.rx.r_cep & 7) as u8,
                            opt,
                            rx_r_cep_at_emit: next.rx.r_cep,
                            is_ee0b_only: true,
                            sack_block: None,
                            tsval: None,
                        };
                        Self::feed_ack(&mut next, ack);
                        next.expected_s_cep = 13;
                        next.last_ack = Some(ack);
                    }
                    WrapScenario::DelayedEe0bAfterOptionlessCleanThen8Ce => {
                        // Round-8 P1 #11: initial 1x1000B clean ACK arrives optionless, then
                        // 8x1000B CE (intermediate ACKs lost) + 1x1000B clean arrives with
                        // delayed 1-field EE0B=2001 (covering both clean segments, no ECEB).
                        let _ = Self::send_and_rx(&mut next, 1000, 2);
                        let ack1 = WireAck {
                            ack: next.snd_nxt,
                            ace: (next.rx.r_cep & 7) as u8,
                            opt: None,
                            rx_r_cep_at_emit: next.rx.r_cep,
                            is_ee0b_only: false,
                            sack_block: None,
                            tsval: None,
                        };
                        Self::feed_ack(&mut next, ack1);
                        for _ in 0..8 {
                            let _ = Self::send_and_rx(&mut next, 1000, 3);
                        }
                        let opt2 = Self::send_and_rx(&mut next, 1000, 2);
                        assert!(opt2.is_some_and(|o| o.ee0b() == Some(2001) && o.eceb().is_none()));
                        let ack2 = WireAck {
                            ack: next.snd_nxt,
                            ace: (next.rx.r_cep & 7) as u8,
                            opt: opt2,
                            rx_r_cep_at_emit: next.rx.r_cep,
                            is_ee0b_only: true,
                            sack_block: None,
                            tsval: None,
                        };
                        Self::feed_ack(&mut next, ack2);
                        next.expected_s_cep = 13;
                        next.last_ack = Some(ack2);
                    }
                    WrapScenario::MultiRoundRefutedOptionlessWrapThenReal8Ce => {
                        next.had_conservative_optionless_wrap = true;
                        // Round-8 P2 #12: 2 rounds of conservative optionless +8 wraps on clean
                        // traffic (5 -> 13 -> 21), then refuted by 1-field EE0B covering all
                        // 17000 clean bytes (cum_ect_acked <= cum_opt_bytes), followed by a real
                        // 8x1000B CE burst with ECEB=8000 -> MUST advance 21 -> 29!
                        for _round in 0..2 {
                            for _ in 0..8 {
                                let _ = Self::send_and_rx(&mut next, 1000, 2);
                            }
                            let optless = WireAck {
                                ack: next.snd_nxt,
                                ace: (next.rx.r_cep & 7) as u8,
                                opt: None,
                                rx_r_cep_at_emit: next.rx.r_cep,
                                is_ee0b_only: false,
                                sack_block: None,
                                tsval: None,
                            };
                            Self::feed_ack(&mut next, optless);
                        }
                        assert_eq!(next.tx.s_cep, 21);
                        // Refute both conservative wraps via clean 1-field EE0B=17001.
                        let refute_opt = Self::send_and_rx(&mut next, 1000, 2);
                        assert!(refute_opt.is_some_and(|o| o.ee0b() == Some(17_001) && o.eceb().is_none()));
                        let refute_ack = WireAck {
                            ack: next.snd_nxt,
                            ace: (next.rx.r_cep & 7) as u8,
                            opt: refute_opt,
                            rx_r_cep_at_emit: next.rx.r_cep,
                            is_ee0b_only: true,
                            sack_block: None,
                            tsval: None,
                        };
                        Self::feed_ack(&mut next, refute_ack);
                        assert_eq!(next.tx.s_cep, 21);
                        // Now real 8x1000B CE burst arrives with ECEB=8000!
                        let mut ce_opt = None;
                        for _ in 0..8 {
                            ce_opt = Self::send_and_rx(&mut next, 1000, 3);
                        }
                        let ce_ack = WireAck {
                            ack: next.snd_nxt,
                            ace: (next.rx.r_cep & 7) as u8,
                            opt: ce_opt,
                            rx_r_cep_at_emit: next.rx.r_cep,
                            is_ee0b_only: false,
                            sack_block: None,
                            tsval: None,
                        };
                        Self::feed_ack(&mut next, ce_ack);
                        next.expected_s_cep = 29;
                        next.last_ack = Some(ce_ack);
                    }
                    WrapScenario::FullMss8Optionless => {
                        for _ in 0..8 {
                            let _ = Self::send_and_rx(&mut next, 1000, 3);
                        }
                        let ack = WireAck {
                            ack: next.snd_nxt,
                            ace: (next.rx.r_cep & 7) as u8,
                            opt: None,
                            rx_r_cep_at_emit: next.rx.r_cep,
                            is_ee0b_only: false,
                            sack_block: None,
                            tsval: None,
                        };
                        Self::feed_ack(&mut next, ack);
                        next.expected_s_cep = 13;
                        next.last_ack = Some(ack);
                    }
                    WrapScenario::FullMss8CleanContrast => {
                        let mut last_opt = None;
                        for _ in 0..8 {
                            last_opt = Self::send_and_rx(&mut next, 1000, 2);
                        }
                        let ack = WireAck {
                            ack: next.snd_nxt,
                            ace: (next.rx.r_cep & 7) as u8,
                            opt: last_opt,
                            rx_r_cep_at_emit: next.rx.r_cep,
                            is_ee0b_only: true,
                            sack_block: None,
                            tsval: None,
                        };
                        Self::feed_ack(&mut next, ack);
                        next.expected_s_cep = 5;
                        next.last_ack = Some(ack);
                    }
                    WrapScenario::SubMssRow3PriorEceb => {
                        let opt1 = Self::send_and_rx(&mut next, 100, 3);
                        let ack1 = WireAck {
                            ack: next.snd_nxt,
                            ace: (next.rx.r_cep & 7) as u8,
                            opt: opt1,
                            rx_r_cep_at_emit: next.rx.r_cep,
                            is_ee0b_only: false,
                            sack_block: None,
                            tsval: None,
                        };
                        Self::feed_ack(&mut next, ack1);
                        let mut opt2 = None;
                        for _ in 0..8 {
                            opt2 = Self::send_and_rx(&mut next, 100, 3);
                        }
                        let ack2 = WireAck {
                            ack: next.snd_nxt,
                            ace: (next.rx.r_cep & 7) as u8,
                            opt: opt2,
                            rx_r_cep_at_emit: next.rx.r_cep,
                            is_ee0b_only: false,
                            sack_block: None,
                            tsval: None,
                        };
                        Self::feed_ack(&mut next, ack2);
                        next.expected_s_cep = 14;
                        next.last_ack = Some(ack2);
                    }
                    WrapScenario::MultiRoundExplorer => unreachable!(),
                }
            }
            Action3b::ShrinkMss => {
                next.mss = SHRUNK_MSS;
            }
            Action3b::SendAndAckCleanFollowup => {
                next.followup_done = true;
                let s_cep_before = next.tx.s_cep;
                let mss = next.mss;
                let opt = Self::send_and_rx(&mut next, mss, 2);
                let ack = WireAck {
                    ack: next.snd_nxt,
                    ace: (next.rx.r_cep & 7) as u8,
                    opt,
                    rx_r_cep_at_emit: next.rx.r_cep,
                    is_ee0b_only: opt.is_some_and(|o| o.ee0b().is_some() && o.eceb().is_none()),
                    sack_block: None,
                    tsval: None,
                };
                Self::feed_ack(&mut next, ack);
                if next.tx.s_cep > s_cep_before {
                    next.clean_ack_inflated_s_cep = true;
                }
                next.last_ack = Some(ack);
            }
            Action3b::DupLastAck => {
                let ack = next.last_ack?;
                let s_cep_before = next.tx.s_cep;
                Self::feed_ack(&mut next, ack);
                if next.tx.s_cep > s_cep_before {
                    next.clean_ack_inflated_s_cep = true;
                }
            }
            Action3b::MultiRoundSetup(hist) => {
                next.mr_history = Some(hist);
                next.mr_stage = 1;
                match hist {
                    R1History::CleanEe0b => {
                        let opt = Self::send_and_rx(&mut next, 1000, 2);
                        let ack = WireAck {
                            ack: next.snd_nxt,
                            ace: (next.rx.r_cep & 7) as u8,
                            opt,
                            rx_r_cep_at_emit: next.rx.r_cep,
                            is_ee0b_only: true,
                            sack_block: None,
                            tsval: None,
                        };
                        Self::feed_ack(&mut next, ack);
                    }
                    R1History::TwoShortCe500 => {
                        // Clean 1000B settled with EE0B, then 2x500B CE + 1x1000B clean ACKed
                        // with 1-field EE0B (intermediate ECEB ACKs lost -> s_cep=7, s_cep_at_ceb=5).
                        let opt0 = Self::send_and_rx(&mut next, 1000, 2);
                        let ack0 = WireAck {
                            ack: next.snd_nxt,
                            ace: (next.rx.r_cep & 7) as u8,
                            opt: opt0,
                            rx_r_cep_at_emit: next.rx.r_cep,
                            is_ee0b_only: true,
                            sack_block: None,
                            tsval: None,
                        };
                        Self::feed_ack(&mut next, ack0);
                        let _ = Self::send_and_rx(&mut next, 500, 3);
                        let _ = Self::send_and_rx(&mut next, 500, 3);
                        let opt1 = Self::send_and_rx(&mut next, 1000, 2);
                        let ack1 = WireAck {
                            ack: next.snd_nxt,
                            ace: (next.rx.r_cep & 7) as u8,
                            opt: opt1,
                            rx_r_cep_at_emit: next.rx.r_cep,
                            is_ee0b_only: true,
                            sack_block: None,
                            tsval: None,
                        };
                        Self::feed_ack(&mut next, ack1);
                    }
                    R1History::FiveTinyCe50 => {
                        // Clean 1000B settled with EE0B (sets s_max_seg_since_ceb=1000),
                        // then 5x50B CE ACKed optionless (s_cep=10, s_cep_at_ceb=5).
                        let opt0 = Self::send_and_rx(&mut next, 1000, 2);
                        let ack0 = WireAck {
                            ack: next.snd_nxt,
                            ace: (next.rx.r_cep & 7) as u8,
                            opt: opt0,
                            rx_r_cep_at_emit: next.rx.r_cep,
                            is_ee0b_only: true,
                            sack_block: None,
                            tsval: None,
                        };
                        Self::feed_ack(&mut next, ack0);
                        for _ in 0..5 {
                            let _ = Self::send_and_rx(&mut next, 50, 3);
                        }
                        let ack1 = WireAck {
                            ack: next.snd_nxt,
                            ace: (next.rx.r_cep & 7) as u8,
                            opt: None,
                            rx_r_cep_at_emit: next.rx.r_cep,
                            is_ee0b_only: false,
                            sack_block: None,
                            tsval: None,
                        };
                        Self::feed_ack(&mut next, ack1);
                    }
                    R1History::PartialErrorConservativeWrap => {
                        next.had_conservative_optionless_wrap = true;
                        // 1 CE + 8 clean optionless -> conservative wrap (5 -> 14),
                        // then 1 clean 1000B with EE0B catch-up.
                        let _ = Self::send_and_rx(&mut next, 1000, 3);
                        for _ in 0..8 {
                            let _ = Self::send_and_rx(&mut next, 1000, 2);
                        }
                        let ack0 = WireAck {
                            ack: next.snd_nxt,
                            ace: (next.rx.r_cep & 7) as u8,
                            opt: None,
                            rx_r_cep_at_emit: next.rx.r_cep,
                            is_ee0b_only: false,
                            sack_block: None,
                            tsval: None,
                        };
                        Self::feed_ack(&mut next, ack0);
                        let catchup_opt = Self::send_and_rx(&mut next, 1000, 2);
                        let ack1 = WireAck {
                            ack: next.snd_nxt,
                            ace: (next.rx.r_cep & 7) as u8,
                            opt: catchup_opt,
                            rx_r_cep_at_emit: next.rx.r_cep,
                            is_ee0b_only: true,
                            sack_block: None,
                            tsval: None,
                        };
                        Self::feed_ack(&mut next, ack1);
                    }
                    R1History::DupCleanInFlight => {
                        // Pipelined continuous flight (`flight_after = 1000 > 0`): send S0 and S1;
                        // S0 arrives TWICE clean at receiver (`r_e0b = 2001`), ACK for S0 arrives
                        // while S1 remains in flight (`cum_opt_bytes = 2000 > cum_ect_acked = 1000`).
                        let s0 = next.snd_nxt;
                        next.tx.record_tx_segment_u32(s0, s0 + 1000, 1000, true);
                        let s1 = s0 + 1000;
                        next.tx.record_tx_segment_u32(s1, s1 + 1000, 1000, true);
                        next.snd_nxt = s1 + 1000;
                        let _ = next.rx.on_rx_acceptable(2, 1000, 1);
                        let _ = next.rx.on_rx_acceptable(2, 1000, 1); // network duplicate of S0!
                        let opt = next.rx.select_option(false, 12);
                        if let Some(o) = opt {
                            next.rx.commit_option(o);
                        }
                        let ack0 = WireAck {
                            ack: s0 + 1000,
                            ace: (next.rx.r_cep & 7) as u8,
                            opt,
                            rx_r_cep_at_emit: next.rx.r_cep,
                            is_ee0b_only: true,
                            sack_block: None,
                            tsval: None,
                        };
                        Self::feed_ack(&mut next, ack0);
                    }
                }
            }
            Action3b::MultiRoundSetMss(new_mss) => {
                next.mss = new_mss;
                next.mr_stage = 2;
            }
            Action3b::MultiRoundProbeEightCe(mode) => {
                next.mr_stage = 3;
                let s_cep_before = next.tx.s_cep;
                let mss = next.mss;
                let mut last_opt = None;
                let mut ce_sent = 0usize;
                if next.mr_history == Some(R1History::DupCleanInFlight) {
                    // Deliver already-in-flight S1 as CE (first of the 8 CE segments!).
                    let ce = next.rx.on_rx_acceptable(3, usize::from(mss), 1);
                    next.total_ce_marks += ce;
                    last_opt = next.rx.select_option(false, 12);
                    if let Some(o) = last_opt {
                        next.rx.commit_option(o);
                    }
                    ce_sent = 1;
                }
                while ce_sent < 8 {
                    last_opt = Self::send_and_rx(&mut next, mss, 3);
                    ce_sent += 1;
                }
                let (opt, is_ee0b_only) = match mode {
                    R2FeedbackMode::Eceb => (last_opt, false),
                    R2FeedbackMode::Ee0bOnly => {
                        let clean_opt = Self::send_and_rx(&mut next, mss, 2);
                        (clean_opt, true)
                    }
                    R2FeedbackMode::Optionless => (None, false),
                };
                let ack = WireAck {
                    ack: next.snd_nxt,
                    ace: (next.rx.r_cep & 7) as u8,
                    opt,
                    rx_r_cep_at_emit: next.rx.r_cep,
                    is_ee0b_only,
                    sack_block: None,
                    tsval: None,
                };
                let out = Self::feed_ack(&mut next, ack);
                if next.tx.s_cep < s_cep_before + 8 || !out.ecn_signal {
                    next.mr_round2_violated = true;
                }
            }
            Action3b::MultiRoundProbeEightCleanEe0b => {
                next.mr_stage = 3;
                let s_cep_before = next.tx.s_cep;
                let mss = next.mss;
                let mut last_opt = None;
                let mut clean_sent = 0usize;
                if next.mr_history == Some(R1History::DupCleanInFlight) {
                    let _ = next.rx.on_rx_acceptable(2, usize::from(mss), 1);
                    last_opt = next.rx.select_option(false, 12);
                    if let Some(o) = last_opt {
                        next.rx.commit_option(o);
                    }
                    clean_sent = 1;
                }
                while clean_sent < 8 {
                    last_opt = Self::send_and_rx(&mut next, mss, 2);
                    clean_sent += 1;
                }
                let ack = WireAck {
                    ack: next.snd_nxt,
                    ace: (next.rx.r_cep & 7) as u8,
                    opt: last_opt,
                    rx_r_cep_at_emit: next.rx.r_cep,
                    is_ee0b_only: true,
                    sack_block: None,
                    tsval: None,
                };
                let _ = Self::feed_ack(&mut next, ack);
                if next.tx.s_cep != s_cep_before {
                    next.mr_clean_contrast_violated = true;
                }
                if next.tx.s_cep > s_cep_before {
                    next.clean_ack_inflated_s_cep = true;
                }
            }
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("full_mss_eight_ce_wrap_always_detected", |_, st: &State3b| {
                !st.burst_delivered || st.tx.s_cep == st.expected_s_cep
            }),
            Property::always("every_independent_8x_full_mss_ce_round_detected", |_, st: &State3b| {
                !st.mr_round2_violated
            }),
            Property::always("clean_8x_ee0b_contrast_no_phantom_wrap", |_, st: &State3b| {
                !st.mr_clean_contrast_violated
            }),
            Property::always("no_phantom_ce_on_clean_traffic", |_, st: &State3b| {
                let clean_only_ok = st.total_ce_marks != 0 || st.tx.s_cep == 5;
                let no_ce_overcount =
                    st.had_conservative_optionless_wrap || st.tx.s_cep <= st.rx.r_cep;
                clean_only_ok && !st.clean_ack_inflated_s_cep && no_ce_overcount
            }),
            Property::always("s_cep_monotone_and_ge_s_cep_at_ceb", |_, st: &State3b| {
                st.monotone_ok && st.tx.s_cep >= st.tx.s_cep_at_ceb
            }),
            Property::sometimes("witness_8_ce_wrap_detected_with_eceb", |_, st: &State3b| {
                st.scenario == WrapScenario::FullMss8WithEceb
                    && st.followup_done
                    && st.tx.s_cep == 13
            }),
            Property::sometimes("witness_8_ce_wrap_detected_ee0b_only", |_, st: &State3b| {
                st.scenario == WrapScenario::FullMss8Plus1CleanEe0bOnly
                    && st.followup_done
                    && st.tx.s_cep == 13
            }),
            Property::sometimes(
                "witness_r8_11_delayed_ee0b_after_optionless_clean_detects_8_ce",
                |_, st: &State3b| {
                    st.scenario == WrapScenario::DelayedEe0bAfterOptionlessCleanThen8Ce
                        && st.followup_done
                        && st.tx.s_cep == 13
                },
            ),
            Property::sometimes(
                "witness_r8_12_multi_round_refuted_wrap_then_real_8_ce",
                |_, st: &State3b| {
                    st.scenario == WrapScenario::MultiRoundRefutedOptionlessWrapThenReal8Ce
                        && st.followup_done
                        && st.tx.s_cep == 29
                },
            ),
            Property::sometimes("witness_8_ce_wrap_detected_optionless", |_, st: &State3b| {
                st.scenario == WrapScenario::FullMss8Optionless
                    && st.followup_done
                    && st.tx.s_cep == 13
            }),
            Property::sometimes("witness_sub_mss_row3_prior_eceb_wrap", |_, st: &State3b| {
                st.scenario == WrapScenario::SubMssRow3PriorEceb
                    && st.followup_done
                    && st.tx.s_cep == 14
            }),
        ]
    }
}

// =============================================================================
// Legacy L3 kernel Model #3c: SYN-RCVD Table 4 Handshake, Lost TFO 3rd-Leg ACK (#13), & Retries (#15)
// =============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum Table4OptShape {
    None,
    Clean3Field,
    TfoCe1000,
    /// Established 2-field `Order0(EE0B=1, ECEB=1000)` emitted after 3rd-leg ACK loss (P1 #13).
    EstTfo2FieldCe1000,
    /// Genuine 3-field 3rd-leg ACK for 2x100B CE early TFO responses (`ECEB=200`, P2 #15 Row 3).
    TfoTwoShortCe200,
    /// Genuine 3-field 3rd-leg ACK for 1x1000B clean + 1x1000B CE early TFO (`EE0B=1001, ECEB=1000`).
    TfoClean1000PlusCe1000,
    /// Established 2-field `Order0(EE0B=1, ECEB=3000)` emitted after 3rd-leg ACK loss + 3x1000B CE.
    EstTfo2FieldCe3000,
    MiddleboxZeroed,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum TfoProfile3c {
    /// Standard exhaustive Table 4 matrix (0 or 1000B early data, all ACE x opt shapes).
    ExhaustiveMatrix,
    /// P2 #15 Row 3: 1000B clean + 2x100B CE early TFO segments -> normal 3-field 3rd-leg ACK.
    TwoShortCe200,
    /// 1000B clean + 1000B CE early TFO -> normal 3-field 3rd-leg ACK, followed by genuinely new
    /// post-handshake CE event (CE data or CE FIN) which MUST NOT be swallowed!
    Clean1000PlusCe1000,
    /// Dup SYN-ACK omitted option on lost 3rd-leg ACK -> established ACK #4 carries `ACE=0b110`
    /// AND 3-field `Order0(3, 1, 1000, 1)` (because `!opt_emitted()`): valid non-bleached transition!
    DupSynAckLostAck3Order03Field,
    /// Lost 3rd-leg ACK + 3x1000B CE early TFO -> established ACK #4 carries `ACE=0b000` (`r_cep=8`)
    /// AND 2-field `Order0(2, 1, 3000)`: MUST NOT kill `s_cep` / bleach!
    Three1000CeLostAck3,
    /// ECT(0) SYN-ACK marked CE + 1x1000B CE early TFO, 29B constrained 2-field 3rd-leg ACK
    /// (`ACE=0b110`, `Order0(2, 1, 1000)`): `peer.r_cep == 7`, clean follow-up must not double-cut!
    CeSynAck29BTwoFieldPlusEarlyCe,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum Action3c {
    /// Complete handshake with pure 3rd-leg ACK carrying `wire_ace`, `opt_shape`, and optional TSval.
    RecvThirdLegAck {
        wire_ace: u8,
        opt_shape: Table4OptShape,
        with_ts: bool,
    },
    /// After establishment: receive duplicate/retried 3rd-leg ACK with optional in-flight data,
    /// optional advancing `TSval`, and optional stripped option (P2 #15 Rows 1 & 2).
    RecvDupThirdLegAck {
        inflight_data: bool,
        advancing_ts: bool,
        optionless_retry: bool,
    },
    /// After establishment: send 1000B clean ECT segment and receive clean ACK carrying peer `r_cep & 7`
    /// (verifies P1 #13 single count & P2 #15 Row 3 single congestion cut).
    SendAndRecvPostHsCleanAck,
    /// After establishment: send 1000B segment and receive peer CE ACK.
    SendAndRecvPostHsCeAck,
    /// After establishment: send 1000B clean data + 0-byte CE-marked `FIN` (`r_cep += 1`, `r_ceb`
    /// unchanged -> `d_ceb == 0`, `EE0B` covers all data): genuinely new CE MUST NOT be swallowed!
    SendAndRecvPostHsCeFin,
    /// After establishment: receive an inbound CE data packet as Data Receiver.
    RecvInboundCeData,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct State3c {
    profile: TfoProfile3c,
    st: AccEcnState,
    synack_sent_ip_ecn: u8,
    tfo_early_bytes: u32,
    hs_done: bool,
    hs_wire_ace: Option<u8>,
    hs_opt_shape: Option<Table4OptShape>,
    hs_with_ts: bool,
    hs_synack_ce: bool,
    /// True once `snd_una` has advanced past `hs_ack` via a post-handshake advancing ACK.
    post_hs_acked: bool,
    /// Ground-truth peer `r_cep` for TFO follow-up checks.
    expected_peer_r_cep: u64,
    inbound_ce_count: u64,
    prev_s_cep: u64,
    monotone_ok: bool,
    p13_violated: bool,
    p15_retry_violated: bool,
    p15_two_short_violated: bool,
    tfo_valid_bleach_or_double_cut_violated: bool,
    tfo_new_ce_swallowed_violated: bool,
    saw_p13_lost_ack3_single_count: bool,
    saw_p15_retry_inflight_ts_ignored: bool,
    saw_p15_retry_optionless_ignored: bool,
    saw_p15_two_short_single_cut: bool,
    steps: u8,
}

struct Model3c;

impl Model3c {
    fn make_opt(shape: Table4OptShape) -> Option<AccEcnOption> {
        match shape {
            Table4OptShape::None => None,
            Table4OptShape::Clean3Field => AccEcnOption::new(AccEcnOrder::Order0, 3, 1, 0, 1),
            Table4OptShape::TfoCe1000 => AccEcnOption::new(AccEcnOrder::Order0, 3, 1, 1000, 1),
            Table4OptShape::EstTfo2FieldCe1000 => {
                AccEcnOption::new(AccEcnOrder::Order0, 2, 1, 1000, 0)
            }
            Table4OptShape::TfoTwoShortCe200 => {
                AccEcnOption::new(AccEcnOrder::Order0, 3, 1001, 200, 1)
            }
            Table4OptShape::TfoClean1000PlusCe1000 => {
                AccEcnOption::new(AccEcnOrder::Order0, 3, 1001, 1000, 1)
            }
            Table4OptShape::EstTfo2FieldCe3000 => {
                AccEcnOption::new(AccEcnOrder::Order0, 2, 1, 3000, 0)
            }
            Table4OptShape::MiddleboxZeroed => AccEcnOption::new(AccEcnOrder::Order0, 3, 0, 0, 0),
        }
    }

    fn base_state(
        profile: TfoProfile3c,
        synack_sent_ip_ecn: u8,
        tfo_early_bytes: u32,
        expected_peer_r_cep: u64,
        st: AccEcnState,
    ) -> State3c {
        State3c {
            profile,
            st,
            synack_sent_ip_ecn,
            tfo_early_bytes,
            hs_done: false,
            hs_wire_ace: None,
            hs_opt_shape: None,
            hs_with_ts: false,
            hs_synack_ce: false,
            post_hs_acked: false,
            expected_peer_r_cep,
            inbound_ce_count: 0,
            prev_s_cep: 5,
            monotone_ok: true,
            p13_violated: false,
            p15_retry_violated: false,
            p15_two_short_violated: false,
            tfo_valid_bleach_or_double_cut_violated: false,
            tfo_new_ce_swallowed_violated: false,
            saw_p13_lost_ack3_single_count: false,
            saw_p15_retry_inflight_ts_ignored: false,
            saw_p15_retry_optionless_ignored: false,
            saw_p15_two_short_single_cut: false,
            steps: 0,
        }
    }
}

impl Model for Model3c {
    type State = State3c;
    type Action = Action3c;

    fn init_states(&self) -> Vec<Self::State> {
        let mut out = Vec::new();
        for synack_sent_ip_ecn in [0u8, 1, 2] {
            for tfo_early_bytes in [0u32, 1000] {
                let mut st = AccEcnState::init_counters();
                st.phase = AccEcnPhase::ServerSynRcvd;
                st.hs_mode = AccEcnHandshakeMode::AccEcn;
                st.set_synack_sent(true);
                st.set_synack_sent_ip_ecn(synack_sent_ip_ecn);
                if tfo_early_bytes > 0 {
                    st.record_tx_segment_u32(
                        BASE_SEQ,
                        BASE_SEQ + tfo_early_bytes,
                        tfo_early_bytes as usize,
                        true,
                    );
                }
                out.push(Self::base_state(
                    TfoProfile3c::ExhaustiveMatrix,
                    synack_sent_ip_ecn,
                    tfo_early_bytes,
                    5,
                    st,
                ));
            }
        }
        // Dedicated P2 #15 Row 3: 1000B clean + 2x100B CE early TFO segments.
        {
            let mut st = AccEcnState::init_counters();
            st.phase = AccEcnPhase::ServerSynRcvd;
            st.hs_mode = AccEcnHandshakeMode::AccEcn;
            st.set_synack_sent(true);
            st.set_synack_sent_ip_ecn(0);
            st.record_tx_segment_u32(BASE_SEQ, BASE_SEQ + 1000, 1000, true);
            st.record_tx_segment_u32(BASE_SEQ + 1000, BASE_SEQ + 1100, 100, true);
            st.record_tx_segment_u32(BASE_SEQ + 1100, BASE_SEQ + 1200, 100, true);
            out.push(Self::base_state(TfoProfile3c::TwoShortCe200, 0, 1200, 7, st));
        }
        // General TFO profile: 1000B clean + 1000B CE early TFO segments -> normal 3-field ACK3.
        {
            let mut st = AccEcnState::init_counters();
            st.phase = AccEcnPhase::ServerSynRcvd;
            st.hs_mode = AccEcnHandshakeMode::AccEcn;
            st.set_synack_sent(true);
            st.set_synack_sent_ip_ecn(0);
            st.record_tx_segment_u32(BASE_SEQ, BASE_SEQ + 1000, 1000, true);
            st.record_tx_segment_u32(BASE_SEQ + 1000, BASE_SEQ + 2000, 1000, true);
            out.push(Self::base_state(TfoProfile3c::Clean1000PlusCe1000, 0, 2000, 6, st));
        }
        // General TFO profile: dup SYN-ACK omitted option on lost 3rd ACK -> established ACK #4
        // emits 3-field Order0(3, 1, 1000, 1) with ACE = 0b110 (valid non-bleached transition!).
        {
            let mut st = AccEcnState::init_counters();
            st.phase = AccEcnPhase::ServerSynRcvd;
            st.hs_mode = AccEcnHandshakeMode::AccEcn;
            st.set_synack_sent(true);
            st.set_synack_sent_ip_ecn(0);
            st.record_tx_segment_u32(BASE_SEQ, BASE_SEQ + 1000, 1000, true);
            out.push(Self::base_state(
                TfoProfile3c::DupSynAckLostAck3Order03Field,
                0,
                1000,
                6,
                st,
            ));
        }
        // General TFO profile: lost 3rd ACK + 3x1000B CE early TFO -> established ACK #4 carries
        // ACE = 0b000 (r_cep == 8!) with 2-field Order0(2, 1, 3000).
        {
            let mut st = AccEcnState::init_counters();
            st.phase = AccEcnPhase::ServerSynRcvd;
            st.hs_mode = AccEcnHandshakeMode::AccEcn;
            st.set_synack_sent(true);
            st.set_synack_sent_ip_ecn(0);
            for i in 0..3u32 {
                let s = BASE_SEQ + i * 1000;
                st.record_tx_segment_u32(s, s + 1000, 1000, true);
            }
            out.push(Self::base_state(
                TfoProfile3c::Three1000CeLostAck3,
                0,
                3000,
                8,
                st,
            ));
        }
        // General TFO profile: ECT(0) SYN-ACK marked CE + 1x1000B CE early TFO, 29B budget emits
        // genuine 2-field Order0(2, 1, 1000) Table 3 ACK with ACE = 0b110 (`peer.r_cep == 7`).
        {
            let mut st = AccEcnState::init_counters();
            st.phase = AccEcnPhase::ServerSynRcvd;
            st.hs_mode = AccEcnHandshakeMode::AccEcn;
            st.set_synack_sent(true);
            st.set_synack_sent_ip_ecn(2);
            st.record_tx_segment_u32(BASE_SEQ, BASE_SEQ + 1000, 1000, true);
            out.push(Self::base_state(
                TfoProfile3c::CeSynAck29BTwoFieldPlusEarlyCe,
                2,
                1000,
                7,
                st,
            ));
        }
        out
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        if state.steps >= 3 {
            return;
        }
        if !state.hs_done {
            match state.profile {
                TfoProfile3c::TwoShortCe200 => {
                    actions.push(Action3c::RecvThirdLegAck {
                        wire_ace: 0b010,
                        opt_shape: Table4OptShape::TfoTwoShortCe200,
                        with_ts: false,
                    });
                    return;
                }
                TfoProfile3c::Clean1000PlusCe1000 => {
                    actions.push(Action3c::RecvThirdLegAck {
                        wire_ace: 0b010,
                        opt_shape: Table4OptShape::TfoClean1000PlusCe1000,
                        with_ts: false,
                    });
                    return;
                }
                TfoProfile3c::DupSynAckLostAck3Order03Field => {
                    actions.push(Action3c::RecvThirdLegAck {
                        wire_ace: 0b110,
                        opt_shape: Table4OptShape::TfoCe1000,
                        with_ts: false,
                    });
                    return;
                }
                TfoProfile3c::Three1000CeLostAck3 => {
                    actions.push(Action3c::RecvThirdLegAck {
                        wire_ace: 0b000,
                        opt_shape: Table4OptShape::EstTfo2FieldCe3000,
                        with_ts: false,
                    });
                    return;
                }
                TfoProfile3c::CeSynAck29BTwoFieldPlusEarlyCe => {
                    actions.push(Action3c::RecvThirdLegAck {
                        wire_ace: 0b110,
                        opt_shape: Table4OptShape::EstTfo2FieldCe1000,
                        with_ts: false,
                    });
                    return;
                }
                TfoProfile3c::ExhaustiveMatrix => {}
            }
            for wire_ace in 0u8..8 {
                let shapes: &[Table4OptShape] = if state.tfo_early_bytes > 0 {
                    &[
                        Table4OptShape::None,
                        Table4OptShape::Clean3Field,
                        Table4OptShape::TfoCe1000,
                        Table4OptShape::EstTfo2FieldCe1000,
                        Table4OptShape::MiddleboxZeroed,
                    ]
                } else {
                    &[
                        Table4OptShape::None,
                        Table4OptShape::Clean3Field,
                        Table4OptShape::MiddleboxZeroed,
                    ]
                };
                for &opt_shape in shapes {
                    actions.push(Action3c::RecvThirdLegAck {
                        wire_ace,
                        opt_shape,
                        with_ts: false,
                    });
                    if wire_ace == 0b010
                        && matches!(opt_shape, Table4OptShape::None | Table4OptShape::Clean3Field)
                        && state.synack_sent_ip_ecn == 0
                    {
                        actions.push(Action3c::RecvThirdLegAck {
                            wire_ace,
                            opt_shape,
                            with_ts: true,
                        });
                    }
                }
            }
            return;
        }
        actions.push(Action3c::RecvDupThirdLegAck {
            inflight_data: false,
            advancing_ts: false,
            optionless_retry: false,
        });
        if state.hs_wire_ace == Some(0b010) && state.synack_sent_ip_ecn == 0 {
            actions.push(Action3c::RecvDupThirdLegAck {
                inflight_data: true,
                advancing_ts: state.hs_with_ts,
                optionless_retry: true,
            });
        }
        actions.push(Action3c::SendAndRecvPostHsCleanAck);
        actions.push(Action3c::SendAndRecvPostHsCeAck);
        if state.profile != TfoProfile3c::ExhaustiveMatrix {
            actions.push(Action3c::SendAndRecvPostHsCeFin);
        }
        actions.push(Action3c::RecvInboundCeData);
    }

    fn next_state(&self, state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next = state.clone();
        next.steps += 1;
        match action {
            Action3c::RecvThirdLegAck {
                wire_ace,
                opt_shape,
                with_ts,
            } => {
                let t4 = AccEcnTable4Input {
                    wire_ace,
                    option: Self::make_opt(opt_shape),
                    mss: usize::from(INIT_MSS),
                    newly_acked_ect_bytes: next.tfo_early_bytes,
                    flight_after: 0,
                    tsval: with_ts.then_some(100),
                };
                next.hs_synack_ce = next.st.decode_table4_ack(&t4);
                next.st.phase = AccEcnPhase::Established;
                next.hs_done = true;
                next.hs_wire_ace = Some(wire_ace);
                next.hs_opt_shape = Some(opt_shape);
                next.hs_with_ts = with_ts;

                match next.profile {
                    TfoProfile3c::ExhaustiveMatrix => {
                        let is_p13 = next.synack_sent_ip_ecn == 0
                            && next.tfo_early_bytes == 1000
                            && wire_ace == 0b110
                            && matches!(
                                opt_shape,
                                Table4OptShape::EstTfo2FieldCe1000 | Table4OptShape::None
                            );
                        if is_p13 {
                            next.expected_peer_r_cep = 6;
                            if next.st.s_cep != 6 || !next.st.send_ect() || !next.hs_synack_ce {
                                next.p13_violated = true;
                            }
                        } else {
                            next.expected_peer_r_cep = next.st.s_cep;
                        }
                    }
                    TfoProfile3c::TwoShortCe200 | TfoProfile3c::Clean1000PlusCe1000 => {
                        if next.st.bleached() || !next.st.send_ect() || !next.hs_synack_ce {
                            next.tfo_valid_bleach_or_double_cut_violated = true;
                        }
                    }
                    TfoProfile3c::DupSynAckLostAck3Order03Field => {
                        if next.st.bleached()
                            || !next.st.send_ect()
                            || next.st.s_cep != 6
                            || !next.hs_synack_ce
                        {
                            next.tfo_valid_bleach_or_double_cut_violated = true;
                        }
                    }
                    TfoProfile3c::Three1000CeLostAck3 => {
                        // RFC 9768 §3.2.2.1 Table 4 Note 1: pure ACK with `ACE == 0b000`
                        // completing the handshake MUST unconditionally disable `s_cep` and
                        // outgoing ECT while keeping receiver AccECN feedback active.
                        if !next.st.bleached()
                            || !next.st.s_cep_disabled()
                            || next.st.send_ect()
                            || next.st.s_cep != 5
                            || next.hs_synack_ce
                        {
                            next.tfo_valid_bleach_or_double_cut_violated = true;
                        }
                    }
                    TfoProfile3c::CeSynAck29BTwoFieldPlusEarlyCe => {
                        if next.st.bleached() || !next.st.send_ect() || !next.hs_synack_ce {
                            next.tfo_valid_bleach_or_double_cut_violated = true;
                        }
                    }
                }
            }
            Action3c::RecvDupThirdLegAck {
                inflight_data,
                advancing_ts,
                optionless_retry,
            } => {
                let wire_ace = next.hs_wire_ace?;
                let opt = if optionless_retry {
                    None
                } else {
                    Self::make_opt(next.hs_opt_shape?)
                };
                let before = next.st.s_cep;
                let input = AccEcnFeedbackInput {
                    wire_ace,
                    option: opt,
                    mss: usize::from(INIT_MSS),
                    ack_at_or_after_snd_una: !next.post_hs_acked,
                    advancing_ack: false,
                    newly_acked_ect_bytes: 0,
                    newly_sacked: 0,
                    is_dsack: false,
                    carries_sack: false,
                    sack_receive: false,
                    scoreboard_empty: true,
                    window_grew: false,
                    tsval: if advancing_ts {
                        Some(200)
                    } else if next.hs_with_ts {
                        Some(100)
                    } else {
                        None
                    },
                    payload_empty: true,
                    fin: false,
                    flight_before: if inflight_data { 1000 } else { 0 },
                    flight_after: if inflight_data { 1000 } else { 0 },
                    ..AccEcnFeedbackInput::default()
                };
                let out = next.st.on_established_ack(&input);
                if wire_ace == 0b010 && next.synack_sent_ip_ecn == 0 {
                    if !out.ignored || next.st.s_cep != before {
                        next.p15_retry_violated = true;
                    } else if inflight_data && advancing_ts {
                        next.saw_p15_retry_inflight_ts_ignored = true;
                    } else if inflight_data && next.hs_opt_shape == Some(Table4OptShape::None) {
                        next.saw_p15_retry_optionless_ignored = true;
                    }
                }
            }
            Action3c::SendAndRecvPostHsCleanAck => {
                let ect = next.st.send_ect();
                next.st
                    .record_tx_segment_u32(BASE_SEQ + 2000, BASE_SEQ + 3000, 1000, ect);
                let is_p13 = next.synack_sent_ip_ecn == 0
                    && next.tfo_early_bytes == 1000
                    && next.hs_wire_ace == Some(0b110)
                    && matches!(
                        next.hs_opt_shape,
                        Some(Table4OptShape::EstTfo2FieldCe1000 | Table4OptShape::None)
                    );
                let e0b = next.st.s_e0b() + if ect { 1000 } else { 0 };
                let opt = if is_p13 && next.hs_opt_shape == Some(Table4OptShape::None) {
                    // Optionless ACK #4 followed by full option on clean ACK #5 (`ECEB=1000`).
                    AccEcnOption::new(AccEcnOrder::Order0, 3, e0b, 1000, 1)
                } else if next.st.peer_opt_seen() && !next.st.rx_opt_disabled() {
                    AccEcnOption::new(AccEcnOrder::Order0, 1, e0b, 0, 0)
                } else {
                    None
                };
                let input = AccEcnFeedbackInput {
                    wire_ace: (next.expected_peer_r_cep & 7) as u8,
                    option: opt,
                    mss: usize::from(INIT_MSS),
                    ack_at_or_after_snd_una: true,
                    advancing_ack: true,
                    newly_acked_ect_bytes: if ect { 1000 } else { 0 },
                    newly_sacked: 0,
                    is_dsack: false,
                    carries_sack: false,
                    sack_receive: false,
                    scoreboard_empty: true,
                    window_grew: false,
                    tsval: None,
                    payload_empty: true,
                    fin: false,
                    flight_before: 1000,
                    flight_after: 0,
                    ..AccEcnFeedbackInput::default()
                };
                let out = next.st.on_established_ack(&input);
                next.post_hs_acked = true;
                if is_p13 {
                    if next.st.s_cep != next.expected_peer_r_cep || out.d_cep != 0 {
                        next.p13_violated = true;
                    } else if next.expected_peer_r_cep == 6 {
                        next.saw_p13_lost_ack3_single_count = true;
                    }
                }
                if next.profile == TfoProfile3c::TwoShortCe200 {
                    // Clean follow-up after 2x100B CE early TFO responses MUST reconcile
                    // `s_cep == expected_peer_r_cep` WITHOUT signalling a second congestion cut!
                    if next.st.s_cep != next.expected_peer_r_cep || out.ecn_signal {
                        next.p15_two_short_violated = true;
                    } else if next.expected_peer_r_cep == 7 {
                        next.saw_p15_two_short_single_cut = true;
                    }
                }
                if matches!(
                    next.profile,
                    TfoProfile3c::Clean1000PlusCe1000
                        | TfoProfile3c::DupSynAckLostAck3Order03Field
                        | TfoProfile3c::CeSynAck29BTwoFieldPlusEarlyCe
                ) && (next.st.s_cep != next.expected_peer_r_cep || out.ecn_signal)
                {
                    next.tfo_valid_bleach_or_double_cut_violated = true;
                }
                if next.profile == TfoProfile3c::Three1000CeLostAck3
                    && (next.st.s_cep != 5 || out.ecn_signal)
                {
                    next.tfo_valid_bleach_or_double_cut_violated = true;
                }
            }
            Action3c::SendAndRecvPostHsCeAck => {
                let ect = next.st.send_ect();
                next.st
                    .record_tx_segment_u32(BASE_SEQ + 1000, BASE_SEQ + 2000, 1000, ect);
                let opt = if next.st.peer_opt_seen() && !next.st.rx_opt_disabled() {
                    let ceb = next.st.s_ceb() + if ect { 1000 } else { 0 };
                    AccEcnOption::new(AccEcnOrder::Order0, 3, next.st.s_e0b(), ceb, next.st.s_e1b())
                } else {
                    None
                };
                next.expected_peer_r_cep += 1;
                let input = AccEcnFeedbackInput {
                    wire_ace: (next.expected_peer_r_cep & 7) as u8,
                    option: opt,
                    mss: usize::from(INIT_MSS),
                    ack_at_or_after_snd_una: true,
                    advancing_ack: true,
                    newly_acked_ect_bytes: if ect { 1000 } else { 0 },
                    newly_sacked: 0,
                    is_dsack: false,
                    carries_sack: false,
                    sack_receive: false,
                    scoreboard_empty: true,
                    window_grew: false,
                    tsval: None,
                    payload_empty: true,
                    fin: false,
                    flight_before: 1000,
                    flight_after: 0,
                    ..AccEcnFeedbackInput::default()
                };
                let out = next.st.on_established_ack(&input);
                next.post_hs_acked = true;
                if next.profile != TfoProfile3c::ExhaustiveMatrix
                    && !next.st.s_cep_disabled()
                    && !out.ecn_signal
                {
                    next.tfo_new_ce_swallowed_violated = true;
                }
            }
            Action3c::SendAndRecvPostHsCeFin => {
                // Send 1000B clean ECT data + 0-byte CE-marked FIN: `r_cep` increments by 1 while
                // `r_ceb` is unchanged (`d_ceb == 0`, `EE0B` covers all 1000B data). A genuinely
                // NEW post-handshake CE event MUST NOT be swallowed by TFO reconciliation!
                let ect = next.st.send_ect();
                next.st
                    .record_tx_segment_u32(BASE_SEQ + 3000, BASE_SEQ + 4000, 1000, ect);
                let e0b = next.st.s_e0b() + if ect { 1000 } else { 0 };
                let opt = if next.st.peer_opt_seen() && !next.st.rx_opt_disabled() {
                    AccEcnOption::new(AccEcnOrder::Order0, 1, e0b, 0, 0)
                } else {
                    None
                };
                next.expected_peer_r_cep += 1;
                let input = AccEcnFeedbackInput {
                    wire_ace: (next.expected_peer_r_cep & 7) as u8,
                    option: opt,
                    mss: usize::from(INIT_MSS),
                    ack_at_or_after_snd_una: true,
                    advancing_ack: true,
                    newly_acked_ect_bytes: if ect { 1000 } else { 0 },
                    newly_sacked: 0,
                    is_dsack: false,
                    carries_sack: false,
                    sack_receive: false,
                    scoreboard_empty: true,
                    window_grew: false,
                    tsval: None,
                    payload_empty: true,
                    fin: false,
                    acked_fin: true,
                    flight_before: 1001,
                    flight_after: 0,
                    ..AccEcnFeedbackInput::default()
                };
                let out = next.st.on_established_ack(&input);
                next.post_hs_acked = true;
                if !next.st.s_cep_disabled() && !out.ecn_signal {
                    next.tfo_new_ce_swallowed_violated = true;
                }
            }
            Action3c::RecvInboundCeData => {
                let ce = next.st.on_rx_acceptable(3, 500, 1);
                next.inbound_ce_count += ce;
            }
        }
        if next.st.s_cep < next.prev_s_cep || next.st.s_cep < next.st.s_cep_at_ceb {
            next.monotone_ok = false;
        }
        next.prev_s_cep = next.st.s_cep;
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("syn_rcvd_ace_zero_disables_send_ect", |_, st: &State3c| {
                if st.profile == TfoProfile3c::ExhaustiveMatrix && st.hs_wire_ace == Some(0b000) {
                    !st.st.send_ect()
                        && st.st.bleached()
                        && st.st.s_cep_disabled()
                        && st.st.s_cep == 5
                        && !st.hs_synack_ce
                        && st.st.r_cep == 5 + st.inbound_ce_count
                } else {
                    true
                }
            }),
            Property::always("invalid_transition_disables_send_ect", |_, st: &State3c| {
                if st.profile != TfoProfile3c::ExhaustiveMatrix {
                    return true;
                }
                let Some(ace) = st.hs_wire_ace else {
                    return true;
                };
                // Exclude established TFO early-data CE ACK arriving after 3rd-leg ACK loss (P1 #13 / P1 #4).
                let is_lost_ack3_tfo_ce = st.synack_sent_ip_ecn == 0
                    && st.tfo_early_bytes > 0
                    && ace == 0b110
                    && matches!(
                        st.hs_opt_shape,
                        Some(
                            Table4OptShape::None
                                | Table4OptShape::EstTfo2FieldCe1000
                                | Table4OptShape::TfoCe1000
                        )
                    );
                let invalid = !is_lost_ack3_tfo_ce
                    && ((st.synack_sent_ip_ecn == 0 && matches!(ace, 0b011 | 0b100 | 0b110))
                        || (matches!(st.synack_sent_ip_ecn, 1 | 2) && ace == 0b010));
                if invalid {
                    !st.st.send_ect()
                        && st.st.bleached()
                        && st.st.r_cep == 5 + st.inbound_ce_count
                } else {
                    true
                }
            }),
            Property::always("tfo_lost_third_ack_ce_counted_once", |_, st: &State3c| {
                !st.p13_violated
            }),
            Property::always("hs_retry_never_fabricates_ce", |_, st: &State3c| {
                !st.p15_retry_violated
            }),
            Property::always("tfo_two_short_ce_no_second_ecn_cut", |_, st: &State3c| {
                !st.p15_two_short_violated
            }),
            Property::always("valid_tfo_no_false_bleach_or_double_cut", |_, st: &State3c| {
                !st.tfo_valid_bleach_or_double_cut_violated
            }),
            Property::always("tfo_new_post_hs_ce_never_swallowed", |_, st: &State3c| {
                !st.tfo_new_ce_swallowed_violated
            }),
            Property::always("s_cep_monotone_and_ge_s_cep_at_ceb", |_, st: &State3c| {
                st.monotone_ok && st.st.s_cep >= st.st.s_cep_at_ceb
            }),
            Property::sometimes("witness_syn_rcvd_ace_zero_fallback", |_, st: &State3c| {
                st.hs_wire_ace == Some(0b000)
                    && st.hs_opt_shape == Some(Table4OptShape::TfoCe1000)
                    && st.inbound_ce_count >= 1
                    && !st.st.send_ect()
                    && st.st.s_cep == 5
                    && st.st.r_cep == 5 + st.inbound_ce_count
            }),
            Property::sometimes(
                "witness_r8_13_tfo_lost_ack3_counted_once",
                |_, st: &State3c| st.saw_p13_lost_ack3_single_count,
            ),
            Property::sometimes(
                "witness_r8_15_retry_inflight_ts_ignored",
                |_, st: &State3c| st.saw_p15_retry_inflight_ts_ignored,
            ),
            Property::sometimes(
                "witness_r8_15_retry_optionless_ignored",
                |_, st: &State3c| st.saw_p15_retry_optionless_ignored,
            ),
            Property::sometimes(
                "witness_r8_15_two_short_ce_single_cut",
                |_, st: &State3c| st.saw_p15_two_short_single_cut,
            ),
        ]
    }
}

// =============================================================================
// Model #3d: Real-Connection Adversarial Differential & Randomized Stress Oracle
// =============================================================================

fn accecn_base_cfg() -> ConnectionConfig {
    ConnectionConfig {
        mss: 1000,
        nagle: false,
        delayed_ack_us: 0,
        ecn: true,
        ecn_initiate: true,
        accecn: true,
        sack: true,
        timestamps: false,
        congestion_algorithm: CongestionAlgorithm::Reno,
        initial_window: InitialWindow::Iw10,
        ..ConnectionConfig::default()
    }
}

fn encode_raw(ip: ntcp::IpMetadata, h: Header, opts: &Options, payload: &[u8]) -> Vec<u8> {
    AccEcnPairHarness::encode_segment(ip, h, opts, payload)
}

fn strip_accecn_opt(ip: ntcp::IpMetadata, pkt: &[u8]) -> Vec<u8> {
    AccEcnPairHarness::strip_accecn_option(ip, pkt)
}

#[derive(Copy, Clone)]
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

    fn range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }
}

fn verify_real_conn_all_round8_scenarios() {
    // 1. P1 #8: SACK + RTO scoreboard clear over 8 clean SACKed segments -> NO phantom +8 CE!
    {
        let cfg = ConnectionConfig {
            frto: false,
            tlp: false,
            initial_window: InitialWindow::Iw10,
            ..accecn_base_cfg()
        };
        let mut pair = AccEcnPairHarness::new(cfg.clone(), cfg, 1000, 5000, 1, None);
        pair.complete_handshake(2);
        // Seg 0 carries RFC 9768 §3.2.3.2.1 first-data 12B AccECN option (988B payload);
        // segs 1..9 carry 1000B each -> 8988B = 9 segments total.
        pair.cli_write(&vec![0xaa; 8988]);
        let mut segs = Vec::new();
        while let Some((pkt, ecn)) = pair.cli_tx(10) {
            assert_eq!(ecn, 2);
            segs.push(pkt);
        }
        assert_eq!(segs.len(), 9);
        assert!(
            wire::parse(pair.cli_ip(), &segs[0]).unwrap().options.accecn.is_some(),
            "RFC 9768 §3.2.3.2.1: client first data segment must carry AccECN option"
        );
        // Drop seg[0]; deliver seg[1..9] clean and strip AccECN option on SACK ACKs.
        for (i, s) in segs.iter().enumerate().skip(1) {
            pair.srv_rx(20 + i as u64, 2, s);
            let (ack, _) = pair.srv_tx(20 + i as u64).unwrap();
            let optless_ack = strip_accecn_opt(pair.srv_ip(), &ack);
            pair.cli_rx(25 + i as u64, 0, &optless_ack);
        }
        assert_eq!(pair.cli_snapshot().s_cep, 5);
        // Fire RTO on client (clears scoreboard!), retransmit seg[0] Not-ECT.
        let rto = pair.cli_next_deadline().unwrap();
        pair.cli_timeout(rto);
        let (retx0, retx_ecn) = pair.cli_tx(rto).unwrap();
        assert_eq!(retx_ecn, 0);
        // Deliver Not-ECT retx0 -> server sends cumulative ACK covering all 9 segments (strip opt).
        pair.srv_rx(rto + 1, 0, &retx0);
        let (cum_ack, _) = pair.srv_tx(rto + 1).unwrap();
        let optless_cum = strip_accecn_opt(pair.srv_ip(), &cum_ack);
        pair.cli_rx(rto + 2, 0, &optless_cum);
        let snap = pair.cli_snapshot();
        assert_eq!(snap.s_cep, 5, "P1 #8: post-RTO cum ACK of 8 clean SACKed segs MUST keep s_cep=5");
        assert!(!snap.ecn_paused, "P1 #8: MUST NOT trigger 2s ECN pause");
        assert!(snap.cwnd >= 2000, "P1 #8: post-RTO clean cum ACK must preserve cwnd >= 2000 (got {})", snap.cwnd);
    }

    // 2. P1 #9: Reordered same-ACK carrying 1B reverse payload MUST be ignored for forward ACE
    //    while still delivering the 1B reverse payload!
    {
        let cfg = ConnectionConfig { sack: false, ..accecn_base_cfg() };
        let mut pair = AccEcnPairHarness::new(cfg.clone(), cfg, 1000, 5000, 1, None);
        pair.complete_handshake(2);
        pair.cli_write(&vec![0x11; 2000]);
        let (d0, _) = pair.cli_tx(10).unwrap();
        let (_d1, _) = pair.cli_tx(10).unwrap();
        // Server gets d0 clean, writes 1B reverse payload -> delayed pkt A (ack=2001, ACE=5, 1B data).
        pair.srv_rx(11, 2, &d0);
        pair.srv_write(b"X");
        let (pkt_a_delayed, _) = pair.srv_tx(11).unwrap();
        assert_eq!(wire::parse(pair.srv_ip(), &pkt_a_delayed).unwrap().payload, b"X");
        // Now server gets d1 CE-marked (or OOO CE) -> pkt B arrives FIRST with ACE=6.
        // Deliver pkt B at same cum ACK 2001 (e.g. CE pure ACK or OOO CE):
        let (cp, sp) = pair.srv_ports();
        let mut h_b = Header {
            source_port: cp,
            destination_port: sp,
            sequence: 5002,
            acknowledgment: 2001,
            flags: ACK,
            ae: false,
            window: 65_535,
            urgent_pointer: 0,
        };
        h_b.set_ace(6);
        let opt_b = AccEcnOption::new(AccEcnOrder::Order0, 2, 1001, 1000, 0);
        let pkt_b = encode_raw(pair.srv_ip(), h_b, &Options { accecn: opt_b, ..Options::default() }, &[]);
        pair.cli_rx(12, 0, &pkt_b);
        assert_eq!(pair.cli_snapshot().s_cep, 6);
        let cwnd_after_b = pair.cli_snapshot().cwnd;
        // Now reordered pkt A (ack=2001, ACE=5, 1B reverse payload "X") arrives SECOND!
        pair.cli_rx(13, 0, &pkt_a_delayed);
        assert_eq!(pair.cli_read_all(), b"X", "P1 #9: 1B reverse payload MUST still be delivered");
        assert_eq!(
            pair.cli_snapshot().s_cep,
            6,
            "P1 #9: reordered same-ACK with 1B reverse payload MUST NOT fabricate +7/+8 CE"
        );
        assert!(pair.cli_snapshot().cwnd >= cwnd_after_b);
    }

    // 3. P1 #10: Idle microsecond TSval wrap (> 2^31 after PAWS expiry) on advancing CE ACK!
    {
        // Client runs ms TSval (so local clock doesn't hit 2^31 half-range ambiguity at 2200s),
        // while server runs us TSval (wrapping > 2^31 ticks across the 2200s idle gap!).
        let cli_cfg = ConnectionConfig {
            timestamps: true,
            timestamp_granularity: TimestampGranularity::Milliseconds,
            ..accecn_base_cfg()
        };
        let srv_cfg = ConnectionConfig {
            timestamps: true,
            timestamp_granularity: TimestampGranularity::Microseconds,
            ..accecn_base_cfg()
        };
        let mut pair = AccEcnPairHarness::new(cli_cfg, srv_cfg, 1000, 5000, 1, None);
        pair.complete_handshake(2);
        pair.cli_write(&vec![0x22; 1000]);
        let (d0, _) = pair.cli_tx(10).unwrap();
        pair.srv_rx(11, 2, &d0);
        let (a0, _) = pair.srv_tx(11).unwrap();
        pair.cli_rx(12, 0, &a0);
        assert_eq!(pair.cli_snapshot().s_cep, 5);

        // Idle for 2,200 seconds (> 2147s PAWS expiry; server's microsecond TSval wraps > 2^31!).
        let after_idle = 12 + 2_200_000_000u64;
        pair.cli_write(&vec![0x33; 1000]);
        let (d1, ecn1) = pair.cli_tx(after_idle).unwrap();
        assert_eq!(ecn1, 2);
        pair.srv_rx(after_idle + 1, 3, &d1); // CE-marked!
        let (a1, _) = pair.srv_tx(after_idle + 1).unwrap();
        let cwnd_before = pair.cli_snapshot().cwnd;
        pair.cli_rx(after_idle + 2, 0, &a1);
        assert_eq!(
            pair.cli_snapshot().s_cep,
            6,
            "P1 #10: idle microsecond TSval wrap MUST NOT drop advancing ACK CE feedback"
        );
        assert!(pair.cli_snapshot().cwnd < cwnd_before);
    }

    // 4. P1 #11: Delayed EE0B after initial optionless clean ACK + 8xMSS CE + 1xMSS clean!
    {
        let cfg = ConnectionConfig {
            initial_window: InitialWindow::Iw10,
            ..accecn_base_cfg()
        };
        let mut pair = AccEcnPairHarness::new(cfg.clone(), cfg, 1000, 5000, 1, None);
        pair.complete_handshake(2);
        pair.cli_write(&vec![0x11; 988]);
        let (d0, _) = pair.cli_tx(10).unwrap();
        pair.srv_rx(11, 2, &d0);
        let (a0, _) = pair.srv_tx(11).unwrap();
        pair.cli_rx(12, 0, &strip_accecn_opt(pair.srv_ip(), &a0));
        assert_eq!(pair.cli_snapshot().s_cep, 5);

        // 8x1000B CE (intermediate ACKs dropped) + 1x1000B clean -> 1-field EE0B=1989!
        pair.cli_write(&vec![0xee; 9000]);
        let mut last_ack = Vec::new();
        for i in 0..9u64 {
            let (d, ecn) = pair.cli_tx(20 + i).unwrap();
            assert_eq!(ecn, 2);
            let tc = if i < 8 { 3 } else { 2 };
            pair.srv_rx(20 + i, tc, &d);
            if let Some((a, _)) = pair.srv_tx(20 + i) {
                last_ack = a;
            }
        }
        let seg = wire::parse(pair.srv_ip(), &last_ack).unwrap();
        assert_eq!(seg.options.accecn.and_then(|o| o.ee0b()), Some(1989));
        assert_eq!(seg.options.accecn.and_then(|o| o.eceb()), None);
        let cwnd_before = pair.cli_snapshot().cwnd;
        pair.cli_rx(40, 0, &last_ack);
        assert_eq!(pair.cli_snapshot().s_cep, 13, "P1 #11: delayed EE0B MUST detect 8xMSS CE wrap");
        assert!(pair.cli_snapshot().cwnd < cwnd_before);
    }

    // 5. P2 #12: Multi-round conservative optionless +8 wrap -> refuted by EE0B -> real 8xMSS CE!
    {
        let cfg = ConnectionConfig {
            initial_window: InitialWindow::Iw10,
            ..accecn_base_cfg()
        };
        let mut pair = AccEcnPairHarness::new(cfg.clone(), cfg, 1000, 5000, 1, None);
        pair.complete_handshake(2);
        // Drain client's 1st data segment (carrying §3.2.3.2.1 AccECN option) so the next 8 segments are full 1000B.
        pair.cli_write(b"init");
        let (init_d, _) = pair.cli_tx(5).unwrap();
        pair.srv_rx(6, 2, &init_d);
        let (init_a, _) = pair.srv_tx(6).unwrap();
        pair.cli_rx(7, 0, &init_a);
        // Send 8x1000B clean -> optionless ACK triggers conservative +8 wrap (s_cep: 5 -> 13).
        pair.cli_write(&vec![0xaa; 8000]);
        let mut last_ack = Vec::new();
        for i in 0..8u64 {
            let (d, _) = pair.cli_tx(10 + i).unwrap();
            pair.srv_rx(10 + i, 2, &d);
            if let Some((a, _)) = pair.srv_tx(10 + i) {
                last_ack = a;
            }
        }
        pair.cli_rx(20, 0, &strip_accecn_opt(pair.srv_ip(), &last_ack));
        assert_eq!(pair.cli_snapshot().s_cep, 13);
        // Grow cwnd back >= 9000 with clean EE0B-bearing ACKs (refuting the conservative wrap!).
        let mut ts = 30u64;
        while pair.cli_snapshot().cwnd < 9000 {
            pair.cli_write(&vec![0xbb; 1000]);
            let (d, _) = pair.cli_tx(ts).unwrap();
            pair.srv_rx(ts, 2, &d);
            let (a, _) = pair.srv_tx(ts).unwrap();
            pair.cli_rx(ts + 1, 0, &a);
            ts += 2;
        }
        assert_eq!(pair.cli_snapshot().s_cep, 13);
        let cwnd_before = pair.cli_snapshot().cwnd;
        // Now 8x1000B REAL CE with ECEB=8000!
        pair.cli_write(&vec![0xff; 8000]);
        for i in 0..8u64 {
            let (d, ecn) = pair.cli_tx(ts + i).unwrap();
            assert_eq!(ecn, 2);
            pair.srv_rx(ts + i, 3, &d);
            if let Some((a, _)) = pair.srv_tx(ts + i) {
                last_ack = a;
            }
        }
        pair.cli_rx(ts + 20, 0, &last_ack);
        assert_eq!(
            pair.cli_snapshot().s_cep,
            21,
            "P2 #12: refuted conservative wrap MUST NOT absorb subsequent real 8xCE"
        );
        assert!(pair.cli_snapshot().cwnd < cwnd_before);
    }

    // 6. P1 #13: TFO 3rd-leg ACK lost + CE early response -> s_cep=6, ecn_negotiated=true, 1 cut!
    {
        let cli_cfg = accecn_base_cfg();
        let srv_cfg = ConnectionConfig { fast_open_early_response: true, ..accecn_base_cfg() };
        let mut pair = AccEcnPairHarness::new(cli_cfg, srv_cfg, 1000, 5000, 1, Some(b"tfo-req"));
        let (synack, _) = pair.srv_tx(2).unwrap();
        pair.cli_rx(3, 0, &synack);
        let (_ack3_lost, _) = pair.cli_tx(3).unwrap();
        pair.srv_write(&vec![0xee; 1000]);
        let (early, _) = pair.srv_tx(4).unwrap();
        let cwnd_before = pair.srv_snapshot().cwnd;
        pair.cli_rx(5, 3, &early);
        let (ack4, _) = pair.cli_tx(5).unwrap();
        pair.srv_rx(6, 0, &ack4);
        assert_eq!(pair.srv_snapshot().s_cep, 6, "P1 #13: lost 3rd-leg ACK + CE early resp -> s_cep=6");
        assert!(pair.srv_snapshot().ecn_negotiated, "P1 #13: must keep ecn_negotiated=true");
        let cwnd_cut1 = pair.srv_snapshot().cwnd;
        assert!(cwnd_cut1 < cwnd_before);
        pair.srv_write(&vec![0xdd; 1000]);
        let (post_d, _) = pair.srv_tx(10).unwrap();
        pair.cli_rx(11, 2, &post_d);
        let (post_a, _) = pair.cli_tx(11).unwrap();
        pair.srv_rx(12, 0, &post_a);
        assert_eq!(pair.srv_snapshot().s_cep, 6);
        assert!(pair.srv_snapshot().cwnd >= cwnd_cut1, "P1 #13: clean follow-up must NOT cut cwnd twice");
    }

    // 7. P2 #14: Pure 3rd-leg handshake ACK suppressing SACK MUST NOT consume pending SACK report
    //    and MUST immediately transmit follow-up ACK with SACK `[6001, 7001)`!
    {
        let cli_cfg = accecn_base_cfg();
        let srv_cfg = ConnectionConfig { fast_open_early_response: true, ..accecn_base_cfg() };
        let mut pair = AccEcnPairHarness::new(cli_cfg, srv_cfg, 1000, 5000, 1, Some(b"tfo-req"));
        let (synack, _) = pair.srv_tx(2).unwrap();
        pair.srv_write(&vec![0xaa; 2000]);
        let (_early1_lost, _) = pair.srv_tx(3).unwrap();
        let (early2_ooo, _) = pair.srv_tx(3).unwrap();
        pair.cli_rx(4, 0, &synack);
        pair.cli_rx(5, 2, &early2_ooo); // OOO [6001, 7001) before 3rd-leg ACK!
        assert!(pair.cli_snapshot().has_pending_report);
        // 1st TX: pure 3rd-leg handshake ACK (no SACK per RFC 9768 §3.2.2.1).
        let (ack3, _) = pair.cli_tx(5).unwrap();
        let ack3_seg = wire::parse(pair.cli_ip(), &ack3).unwrap();
        assert_eq!(ack3_seg.header.ace(), 0b010);
        assert!(ack3_seg.options.sack_blocks.iter().all(Option::is_none));
        // 2nd TX IMMEDIATELY at same timestamp: follow-up ACK carrying SACK (6001, 7001)!
        let (sack_ack, _) = pair
            .cli_tx(5)
            .expect("P2 #14: client MUST immediately emit follow-up SACK ACK after pure 3rd-leg ACK");
        let sack_seg = wire::parse(pair.cli_ip(), &sack_ack).unwrap();
        assert_eq!(
            sack_seg.options.sack_blocks[0],
            Some((6001, 7001)),
            "P2 #14: follow-up ACK MUST report early OOO block (6001, 7001)"
        );
    }

    // 8. P2 #15 Rows 1 & 2: handshake retries with in-flight data + advancing TSval + optionless 3rd ACK!
    for (timestamps, strip_init_ack3) in [(true, false), (false, true), (true, true)] {
        let cfg = ConnectionConfig { timestamps, ..accecn_base_cfg() };
        let mut pair = AccEcnPairHarness::new(cfg.clone(), cfg, 1000, 5000, 1, None);
        let (synack, _) = pair.srv_tx(2).unwrap();
        pair.cli_rx(3, 0, &synack);
        let (ack3, _) = pair.cli_tx(3).unwrap();
        let ack3_wire = if strip_init_ack3 {
            strip_accecn_opt(pair.cli_ip(), &ack3)
        } else {
            ack3
        };
        pair.srv_rx(4, 0, &ack3_wire);
        assert_eq!(pair.srv_snapshot().state, State::Established);
        // Server puts data in flight (snd_una still == syn_end!).
        pair.srv_write(&vec![0xaa; 1000]);
        let _ = pair.srv_tx(10).unwrap();
        let cwnd_before = pair.srv_snapshot().cwnd;
        // Duplicate SYN-ACK arrives at client at later timestamp -> retried 3rd-leg ACK!
        pair.cli_rx(50_000, 0, &synack);
        let (retried_ack3, _) = pair.cli_tx(50_000).unwrap();
        pair.srv_rx(50_001, 0, &retried_ack3);
        assert_eq!(
            pair.srv_snapshot().s_cep,
            5,
            "P2 #15 (ts={timestamps}, strip_init={strip_init_ack3}): retried 3rd-leg ACK with flight>0 must not fabricate CE"
        );
        assert_eq!(pair.srv_snapshot().cwnd, cwnd_before);
    }

    // 9. P3 #16: 29-byte reservation budget on TFO 3rd-leg ACK emits 8B 2-field ECEB option!
    {
        let cli_cfg = accecn_base_cfg();
        let srv_cfg = ConnectionConfig { fast_open_early_response: true, ..accecn_base_cfg() };
        let mut pair = AccEcnPairHarness::new(cli_cfg, srv_cfg, 1000, 5000, 1, Some(b"tfo-req"));
        let (synack, _) = pair.srv_tx(2).unwrap();
        pair.srv_write(&vec![0xee; 1000]);
        let (early, _) = pair.srv_tx(3).unwrap();
        pair.cli_rx(4, 0, &synack);
        pair.cli_rx(5, 3, &early); // Early TFO response marked CE -> r_ceb = 1000!
        // Emit 3rd-leg ACK under 29-byte packet budget (20 TCP + 9B avail -> 8B 2-field fits!).
        let (ack3, _) = pair.cli_tx_cap(5, 29).unwrap();
        assert!(ack3.len() <= 29);
        let seg = wire::parse(pair.cli_ip(), &ack3).unwrap();
        let opt = seg
            .options
            .accecn
            .expect("P3 #16: 29B budget must emit 2-field AccECN option");
        assert_eq!(
            (opt.order(), opt.fields(), opt.ee0b(), opt.eceb()),
            (AccEcnOrder::Order0, 2, Some(1), Some(1000)),
            "P3 #16: 29B budget must emit 8B 2-field (EE0B, ECEB) instead of empty 4B option"
        );
    }
}

fn run_randomized_real_conn_differential_trace(
    seed: u64,
    allow_strip_opt: bool,
) -> Result<(), String> {
    let mut rng = XorShift64(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0xfeed_face_cafe_babe);
    let sack = (rng.next_u64() & 1) != 0;
    let timestamps = (rng.next_u64() & 1) != 0;
    let usec_ts = timestamps && (rng.next_u64() & 1) != 0;
    let tfo = (rng.next_u64() & 1) != 0;
    let clean_only = (rng.next_u64() & 3) == 0;
    let alg = if (rng.next_u64() & 1) == 0 {
        CongestionAlgorithm::Reno
    } else {
        CongestionAlgorithm::Cubic
    };

    let cli_cfg = ConnectionConfig {
        sack,
        timestamps,
        timestamp_granularity: TimestampGranularity::Milliseconds,
        congestion_algorithm: alg,
        ..accecn_base_cfg()
    };
    let srv_cfg = ConnectionConfig {
        fast_open_early_response: tfo,
        timestamp_granularity: if usec_ts {
            TimestampGranularity::Microseconds
        } else {
            TimestampGranularity::Milliseconds
        },
        ..cli_cfg.clone()
    };

    let mut pair = AccEcnPairHarness::new(
        cli_cfg,
        srv_cfg,
        10_000 + (seed as u32) * 17,
        50_000 + (seed as u32) * 31,
        100,
        tfo.then_some(b"req"),
    );

    let mut now = 102u64;
    let mut cli_sent_stream = Vec::<u8>::new();
    let mut srv_sent_stream = Vec::<u8>::new();
    let mut cli_rcvd_stream = Vec::<u8>::new();
    let mut srv_rcvd_stream = Vec::<u8>::new();
    if tfo {
        cli_sent_stream.extend_from_slice(b"req");
    }

    // Complete handshake (with optional TFO early server data & early OOO / CE / 29B budget).
    let (synack, _) = pair.srv_tx(now).expect("SYN-ACK");
    if tfo && (rng.next_u64() & 1) != 0 {
        let early = vec![0x42u8; 1000];
        let n = pair.srv_write(&early);
        srv_sent_stream.extend_from_slice(&early[..n]);
    }
    pair.cli_rx(now + 1, 0, &synack);
    if tfo {
        while let Some((epkt, ecn)) = pair.srv_tx(now + 1) {
            let tc = if !clean_only && ecn != 0 && rng.range(4) == 0 { 3 } else { ecn };
            pair.cli_rx(now + 2, tc, &epkt);
        }
    }
    let cap = if !timestamps && rng.range(4) == 0 { 29 } else { 1500 };
    let (ack3, _) = pair.cli_tx_cap(now + 2, cap).expect("3rd-leg ACK");
    assert!(ack3.len() <= cap);
    // Verify P3 #16 wire option invariant on constrained 29B TFO 3rd-leg ACK.
    if cap == 29 && pair.cli_snapshot().r_ceb > 0 {
        let seg = wire::parse(pair.cli_ip(), &ack3).unwrap();
        if seg.options.accecn.and_then(|o| o.eceb()).is_none() {
            return Err(format!(
                "seed={seed}: 29B TFO 3rd-leg ACK with CE early data MUST carry ECEB"
            ));
        }
    }
    pair.srv_rx(now + 3, 0, &ack3);
    now += 10;

    // Network queues: `(bytes, tc)` in flight in each direction.
    let mut c2s: Vec<(Vec<u8>, u8)> = Vec::new();
    let mut s2c: Vec<(Vec<u8>, u8)> = Vec::new();
    let mut prev_cli_s_cep = pair.cli_snapshot().s_cep;
    let mut prev_srv_s_cep = pair.srv_snapshot().s_cep;
    let mut ever_ce_c2s = pair.srv_snapshot().r_cep > 5;
    let mut ever_ce_s2c = pair.cli_snapshot().r_cep > 5;
    let mut stripped_any_opt = false;
    let mut unacked_ce_c2s = 0u64;
    let mut unacked_ce_s2c = 0u64;
    let mut max_unacked_ce_c2s = 0u64;
    let mut max_unacked_ce_s2c = 0u64;

    for step in 0..48u64 {
        now += 500 + (rng.next_u64() % 2_000);
        // Occasionally inject an idle PAWS jump (> 2147s) when microsecond timestamps are on
        // and BOTH connections are genuinely idle (zero unacked flight and no active timers).
        if usec_ts
            && step == 24
            && c2s.is_empty()
            && s2c.is_empty()
            && pair.cli_snapshot().snd_una == pair.cli_snapshot().snd_nxt
            && pair.srv_snapshot().snd_una == pair.srv_snapshot().snd_nxt
            && pair.cli_next_deadline().is_none()
            && pair.srv_next_deadline().is_none()
        {
            now += 2_147_400_000;
            pair.cli_timeout(now);
            pair.srv_timeout(now);
        }
        // Application writes on both directions.
        if rng.range(2) == 0 && cli_sent_stream.len() < 16_000 {
            let sz = [100usize, 500, 1000, 1000][rng.range(4)];
            let data = vec![(step as u8).wrapping_add(1); sz];
            let n = pair.cli_write(&data);
            cli_sent_stream.extend_from_slice(&data[..n]);
        }
        if rng.range(3) == 0 && srv_sent_stream.len() < 8_000 {
            let sz = [1usize, 100, 1000][rng.range(3)];
            let data = vec![(step as u8).wrapping_add(0x80); sz];
            let n = pair.srv_write(&data);
            srv_sent_stream.extend_from_slice(&data[..n]);
        }

        // Drain transmissions into network queues.
        while let Some((pkt, ecn)) = pair.cli_tx(now) {
            let seg = wire::parse(pair.cli_ip(), &pkt).unwrap();
            if let Some(opt) = seg.options.accecn {
                assert!(opt.kind() == wire::ACCECN0_KIND || opt.kind() == wire::ACCECN1_KIND);
                assert!(opt.fields() <= 3);
            }
            let tc = if !clean_only && ecn != 0 && rng.range(5) == 0 {
                ever_ce_c2s = true;
                3
            } else {
                ecn
            };
            c2s.push((pkt, tc));
        }
        while let Some((pkt, ecn)) = pair.srv_tx(now) {
            let seg = wire::parse(pair.srv_ip(), &pkt).unwrap();
            if let Some(opt) = seg.options.accecn {
                assert!(opt.kind() == wire::ACCECN0_KIND || opt.kind() == wire::ACCECN1_KIND);
                assert!(opt.fields() <= 3);
            }
            let tc = if !clean_only && ecn != 0 && rng.range(6) == 0 {
                ever_ce_s2c = true;
                3
            } else {
                ecn
            };
            s2c.push((pkt, tc));
        }

        // Adversarially deliver, reorder, duplicate, or occasionally drop packets.
        if !c2s.is_empty() {
            let idx = if c2s.len() > 1 && rng.range(3) == 0 {
                rng.range(c2s.len())
            } else {
                0
            };
            let (pkt, tc) = c2s.remove(idx);
            let act = rng.range(16);
            if act == 0 && c2s.len() < 8 {
                // Drop packet (forces SACK / RTO recovery).
            } else {
                if act == 1 && c2s.len() < 8 {
                    c2s.push((pkt.clone(), tc));
                }
                let r_before = pair.srv_snapshot().r_cep;
                pair.srv_rx(now + 1, tc, &pkt);
                let r_after = pair.srv_snapshot().r_cep;
                unacked_ce_c2s += r_after.saturating_sub(r_before);
                max_unacked_ce_c2s = max_unacked_ce_c2s.max(unacked_ce_c2s);
                if pair.srv_snapshot().s_cep > prev_srv_s_cep {
                    unacked_ce_s2c = 0;
                }
            }
        }
        if !s2c.is_empty() {
            let idx = if s2c.len() > 1 && rng.range(3) == 0 {
                rng.range(s2c.len())
            } else {
                0
            };
            let (mut pkt, tc) = s2c.remove(idx);
            let act = rng.range(16);
            if act == 0 && s2c.len() < 8 {
                // Drop ACK.
            } else {
                if act == 1 && s2c.len() < 8 {
                    s2c.push((pkt.clone(), tc));
                }
                if allow_strip_opt && !clean_only && act == 2 {
                    pkt = strip_accecn_opt(pair.srv_ip(), &pkt);
                    stripped_any_opt = true;
                }
                let r_before = pair.cli_snapshot().r_cep;
                pair.cli_rx(now + 1, tc, &pkt);
                let r_after = pair.cli_snapshot().r_cep;
                unacked_ce_s2c += r_after.saturating_sub(r_before);
                max_unacked_ce_s2c = max_unacked_ce_s2c.max(unacked_ce_s2c);
                if pair.cli_snapshot().s_cep > prev_cli_s_cep {
                    unacked_ce_c2s = 0;
                }
            }
        }

        // Fire due RTOs when network drops stalled flight.
        now += 2;
        if let Some(dl) = pair.cli_next_deadline()
            && dl <= now
        {
            pair.cli_timeout(now);
        }
        if let Some(dl) = pair.srv_next_deadline()
            && dl <= now
        {
            pair.srv_timeout(now);
        }

        cli_rcvd_stream.extend_from_slice(&pair.cli_read_all());
        srv_rcvd_stream.extend_from_slice(&pair.srv_read_all());

        let cs = pair.cli_snapshot();
        let ss = pair.srv_snapshot();
        if cs.s_cep < prev_cli_s_cep {
            return Err(format!(
                "seed={seed} step={step}: cli s_cep regressed {} -> {}",
                prev_cli_s_cep, cs.s_cep
            ));
        }
        if ss.s_cep < prev_srv_s_cep {
            return Err(format!(
                "seed={seed} step={step}: srv s_cep regressed {} -> {}",
                prev_srv_s_cep, ss.s_cep
            ));
        }
        if cs.s_cep < cs.s_cep_at_ceb || ss.s_cep < ss.s_cep_at_ceb {
            return Err(format!(
                "seed={seed} step={step}: s_cep < s_cep_at_ceb (cli {}/{}, srv {}/{})",
                cs.s_cep, cs.s_cep_at_ceb, ss.s_cep, ss.s_cep_at_ceb
            ));
        }
        if clean_only && !stripped_any_opt && (cs.s_cep != 5 || ss.s_cep != 5) {
            return Err(format!(
                "seed={seed} step={step}: clean trace fabricated s_cep (cli={}, srv={})",
                cs.s_cep, ss.s_cep
            ));
        }
        prev_cli_s_cep = cs.s_cep;
        prev_srv_s_cep = ss.s_cep;
    }

    // Drain remaining packets cleanly so both endpoints converge and deliver 100% of data!
    now += 1000;
    for _ in 0..128 {
        for (pkt, tc) in c2s.drain(..) {
            pair.srv_rx(now, tc, &pkt);
        }
        for (pkt, tc) in s2c.drain(..) {
            pair.cli_rx(now, tc, &pkt);
        }
        let mut moved = false;
        while let Some((pkt, ecn)) = pair.cli_tx(now) {
            c2s.push((pkt, ecn));
            moved = true;
        }
        while let Some((pkt, ecn)) = pair.srv_tx(now) {
            s2c.push((pkt, ecn));
            moved = true;
        }
        cli_rcvd_stream.extend_from_slice(&pair.cli_read_all());
        srv_rcvd_stream.extend_from_slice(&pair.srv_read_all());
        if !moved && c2s.is_empty() && s2c.is_empty() {
            if let Some(dl) = pair.cli_next_deadline().or_else(|| pair.srv_next_deadline()) {
                if dl <= now + 5_000_000 {
                    now = dl.max(now + 1);
                    pair.cli_timeout(now);
                    pair.srv_timeout(now);
                    continue;
                }
            }
            break;
        }
        now += 1000;
    }
    cli_rcvd_stream.extend_from_slice(&pair.cli_read_all());
    srv_rcvd_stream.extend_from_slice(&pair.srv_read_all());

    if srv_rcvd_stream != cli_sent_stream {
        return Err(format!(
            "seed={seed}: server received stream diverged from client sent stream"
        ));
    }
    if cli_rcvd_stream != srv_sent_stream {
        return Err(format!(
            "seed={seed}: client received stream diverged from server sent stream"
        ));
    }
    let cs = pair.cli_snapshot();
    let ss = pair.srv_snapshot();
    if !ever_ce_c2s && !stripped_any_opt && cs.s_cep != 5 {
        return Err(format!("seed={seed}: no CE c2s yet cli s_cep={}", cs.s_cep));
    }
    if !ever_ce_s2c && !stripped_any_opt && ss.s_cep != 5 {
        return Err(format!("seed={seed}: no CE s2c yet srv s_cep={}", ss.s_cep));
    }
    // EXACT ground-truth convergence check (eliminating the blind `& 7` weakness!):
    // Whenever options were never stripped and no >=8-packet unacked CE burst occurred,
    // converged `sender.s_cep` MUST equal `receiver.r_cep` EXACTLY in BOTH directions!
    if !stripped_any_opt && cs.ecn_negotiated && !cs.bleached && max_unacked_ce_c2s < 8 {
        if cs.s_cep != ss.r_cep {
            return Err(format!(
                "seed={seed} (sack={sack} ts={timestamps} tfo={tfo} alg={alg:?}): EXACT cli.s_cep ({}) != srv.r_cep ({})",
                cs.s_cep, ss.r_cep
            ));
        }
    } else if cs.ecn_negotiated && !cs.bleached && ss.r_cep > 5 && (cs.s_cep & 7) != (ss.r_cep & 7) {
        return Err(format!(
            "seed={seed}: converged cli s_cep ({}) mod 8 != srv r_cep ({}) mod 8",
            cs.s_cep, ss.r_cep
        ));
    }
    if !stripped_any_opt && ss.ecn_negotiated && !ss.bleached && max_unacked_ce_s2c < 8 {
        if ss.s_cep != cs.r_cep {
            return Err(format!(
                "seed={seed} (sack={sack} ts={timestamps} tfo={tfo} alg={alg:?}): EXACT srv.s_cep ({}) != cli.r_cep ({})",
                ss.s_cep, cs.r_cep
            ));
        }
    } else if ss.ecn_negotiated && !ss.bleached && cs.r_cep > 5 && (ss.s_cep & 7) != (cs.r_cep & 7) {
        return Err(format!(
            "seed={seed}: converged srv s_cep ({}) mod 8 != cli r_cep ({}) mod 8",
            ss.s_cep, cs.r_cep
        ));
    }
    Ok(())
}

// =============================================================================
// Universal Real-Connection & Real-Endpoint RFC 9768 Invariants (Invariants 1-5)
// =============================================================================

fn make_ep_pair(
    cli_cfg: ConnectionConfig,
    srv_cfg: ConnectionConfig,
) -> (Endpoint, Endpoint, ConnectionId, ConnectionId) {
    let cli_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 9, 0, 1)), 44000);
    let srv_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 9, 0, 2)), 8090);
    let mut cli = Endpoint::new(
        EndpointConfig {
            max_connections: 8,
            max_listeners: 2,
            connection: cli_cfg,
            ..EndpointConfig::default()
        },
        [0x11; 32],
        0,
        |_| true,
    )
    .unwrap();
    let mut srv = Endpoint::new(
        EndpointConfig {
            max_connections: 8,
            max_listeners: 2,
            connection: srv_cfg,
            ..EndpointConfig::default()
        },
        [0x22; 32],
        0,
        |_| true,
    )
    .unwrap();
    let lid = srv.listen(srv_addr, 8).unwrap();
    let cid = cli.connect(1, cli_addr, srv_addr).unwrap();
    let mut buf = [0u8; 2048];
    let p_syn = cli.poll_transmit(1, &mut buf, 8).unwrap().packet.unwrap();
    srv.input_with_traffic_class(2, p_syn.ip, p_syn.ecn, &buf[..p_syn.len])
        .unwrap();
    let p_synack = srv.poll_transmit(2, &mut buf, 8).unwrap().packet.unwrap();
    cli.input_with_traffic_class(3, p_synack.ip, p_synack.ecn, &buf[..p_synack.len])
        .unwrap();
    let p_ack3 = cli.poll_transmit(3, &mut buf, 8).unwrap().packet.unwrap();
    srv.input_with_traffic_class(4, p_ack3.ip, p_ack3.ecn, &buf[..p_ack3.len])
        .unwrap();
    let sid = srv.accept(lid).unwrap();
    (cli, srv, cid, sid)
}

fn ep_tx_one(ep: &mut Endpoint, now: u64) -> Option<(IpMetadata, u8, Vec<u8>)> {
    let mut buf = [0u8; 4096];
    let pkt = ep.poll_transmit(now, &mut buf, 8).unwrap().packet?;
    Some((pkt.ip, pkt.ecn, buf[..pkt.len].to_vec()))
}

fn segment_tso_wire_packets(view: &TransmitGroupView<'_>, payload: &[u8]) -> Vec<Vec<u8>> {
    assert_eq!(payload.len(), view.payload_len);
    let mut out = Vec::with_capacity(view.segment_count);
    let mut offset = 0usize;
    for seg_idx in 0..view.segment_count {
        let chunk_len = (view.payload_len - offset).min(view.segment_payload_len);
        let is_last = seg_idx + 1 == view.segment_count;
        let mut h = view.header;
        h.sequence = h.sequence.wrapping_add(offset as u32);
        if !is_last {
            h.flags &= !(wire::PSH | wire::FIN);
        }
        if seg_idx > 0 {
            h.flags &= !wire::CWR;
        }
        let mut pkt = vec![0u8; 20 + view.options.len() + chunk_len];
        let written = wire::encode(
            view.packet.ip,
            h,
            view.options,
            &payload[offset..offset + chunk_len],
            &mut pkt,
        )
        .unwrap();
        pkt.truncate(written);
        out.push(pkt);
        offset += chunk_len;
    }
    assert_eq!(offset, view.payload_len);
    out
}

fn make_ep_tfo_early_pair(
    cli_cfg: ConnectionConfig,
    srv_cfg: ConnectionConfig,
    srv_gso: bool,
) -> (Endpoint, Endpoint, ConnectionId, ConnectionId, (IpMetadata, Vec<u8>)) {
    let srv_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 9, 1, 2)), 8091);
    let prime_cli_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 9, 1, 1)), 44100);
    let tfo_cli_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 9, 1, 1)), 44101);
    let mut cli = Endpoint::new(
        EndpointConfig {
            max_connections: 8,
            max_listeners: 2,
            connection: cli_cfg,
            ..EndpointConfig::default()
        },
        [0x33; 32],
        0,
        |_| true,
    )
    .unwrap();
    let mut srv = Endpoint::new(
        EndpointConfig {
            max_connections: 8,
            max_listeners: 2,
            connection: srv_cfg,
            ..EndpointConfig::default()
        },
        [0x44; 32],
        0,
        |_| true,
    )
    .unwrap();
    cli.enable_fast_open().unwrap();
    srv.enable_fast_open().unwrap();
    let lid = srv.listen(srv_addr, 8).unwrap();
    srv.set_listener_fast_open(lid, 4).unwrap();

    // Prime TFO cookie cache.
    let (prime_cid, n0) = cli
        .connect_fast_open(1, prime_cli_addr, srv_addr, b"prime")
        .unwrap();
    assert_eq!(n0, 0);
    let (ip, ecn, pkt) = ep_tx_one(&mut cli, 1).unwrap();
    srv.input_with_traffic_class(2, ip, ecn, &pkt).unwrap();
    let (ip, ecn, pkt) = ep_tx_one(&mut srv, 2).unwrap();
    cli.input_with_traffic_class(3, ip, ecn, &pkt).unwrap();
    let (ip, ecn, pkt) = ep_tx_one(&mut cli, 3).unwrap();
    srv.input_with_traffic_class(4, ip, ecn, &pkt).unwrap();
    let prime_sid = srv.accept(lid).unwrap();
    cli.abort(prime_cid).unwrap();
    let (ip, ecn, pkt) = ep_tx_one(&mut cli, 5).unwrap();
    srv.input_with_traffic_class(6, ip, ecn, &pkt).unwrap();
    cli.release(prime_cid).unwrap();
    srv.release(prime_sid).unwrap();

    if srv_gso {
        srv.enable_output_reservations_with_gso(
            2,
            GsoLimits {
                max_bytes: 16_384,
                max_segments: 16,
            },
        )
        .unwrap();
    } else {
        srv.enable_output_reservations().unwrap();
    }

    // Open real TFO connection #2 using cached cookie.
    let (cid, n1) = cli
        .connect_fast_open(20, tfo_cli_addr, srv_addr, b"tfo-req")
        .unwrap();
    assert_eq!(n1, 7);
    let (ip, ecn, syn_pkt) = ep_tx_one(&mut cli, 20).unwrap();
    srv.input_with_traffic_class(21, ip, ecn, &syn_pkt).unwrap();
    let sid = srv.accept(lid).unwrap();

    // Emit and commit server SYN-ACK via reserved API.
    let mut buf = [0u8; 2048];
    let (sa_poll, sa_att) = srv.poll_reserved_transmit_for(22, sid, &mut buf, 8).unwrap();
    let sa_att = sa_att.unwrap();
    let sa_pkt = sa_poll.packet.unwrap();
    let sa_bytes = buf[..sa_pkt.len].to_vec();
    assert!(srv.accept_transmit(22, sa_att).unwrap());
    (cli, srv, cid, sid, (sa_pkt.ip, sa_bytes))
}

fn report_and_assert_checker<M>(checker: &impl Checker<M>, label: &str)
where
    M: Model,
    M::Action: Clone + PartialEq + core::fmt::Debug,
    M::State: Clone + PartialEq + core::fmt::Debug,
{
    let mut failed = Vec::new();
    for (name, path) in checker.discoveries() {
        let is_always_counterexample = checker
            .model()
            .properties()
            .iter()
            .find(|p| p.name == name)
            .is_some_and(|p| matches!(p.expectation, stateright::Expectation::Always));
        if is_always_counterexample {
            let acts = path.clone().into_actions();
            eprintln!(
                "[{label}] COUNTEREXAMPLE for `{name}` (depth={}): actions={acts:?}",
                acts.len()
            );
            failed.push(format!("{name} (depth={}, actions={acts:?})", acts.len()));
        }
    }
    assert!(
        failed.is_empty(),
        "[{label}] {} universal property violation(s):\n  {}",
        failed.len(),
        failed.join("\n  ")
    );
    checker.assert_properties();
}

fn report_and_assert_checker_with_summary<M>(
    checker: &impl Checker<M>,
    label: &str,
    summarize: impl Fn(&M::State) -> String,
) where
    M: Model,
    M::Action: Clone + PartialEq + core::fmt::Debug,
    M::State: Clone + PartialEq + core::fmt::Debug,
{
    let discoveries = checker.discoveries();
    let mut failed = Vec::new();
    let mut missing_witnesses = Vec::new();

    for prop in checker.model().properties() {
        match prop.expectation {
            stateright::Expectation::Always => {
                if let Some(path) = discoveries.get(prop.name) {
                    let acts = path.clone().into_actions();
                    let summary = summarize(path.last_state());
                    eprintln!(
                        "[{label}] COUNTEREXAMPLE for `{}` (depth={}): actions={acts:?} | {summary}",
                        prop.name,
                        acts.len()
                    );
                    failed.push(format!(
                        "{} (depth={}, actions={acts:?} | {summary})",
                        prop.name,
                        acts.len()
                    ));
                }
            }
            stateright::Expectation::Sometimes => {
                if let Some(path) = discoveries.get(prop.name) {
                    let acts = path.clone().into_actions();
                    eprintln!(
                        "[{label}] WITNESS `{}` REACHED (depth={})",
                        prop.name,
                        acts.len()
                    );
                } else {
                    eprintln!("[{label}] WITNESS `{}` MISSING (vacuous!)", prop.name);
                    missing_witnesses.push(prop.name);
                }
            }
            stateright::Expectation::Eventually => {}
        }
    }

    assert!(
        failed.is_empty() && missing_witnesses.is_empty(),
        "[{label}] {} universal violation(s), {} missing witness(es):\n  violations:\n    {}\n  missing witnesses: {:?}",
        failed.len(),
        missing_witnesses.len(),
        failed.join("\n    "),
        missing_witnesses
    );
    checker.assert_properties();
}

fn state_tag(state: State) -> u8 {
    match state {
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

/// Complete hashable observation of `AccEcnConnSnapshot` for real-`Connection` Replay-BFS.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
struct ConnObs {
    state_tag: u8,
    is_accecn: bool,
    r_cep: u64,
    s_cep: u64,
    s_cep_at_ceb: u64,
    r_e0b: u32,
    r_ceb: u32,
    r_e1b: u32,
    s_e0b: u32,
    s_ceb: u32,
    s_e1b: u32,
    cwnd: u32,
    ssthresh: u32,
    ecn_negotiated: bool,
    ecn_response: bool,
    ecn_paused: bool,
    snd_una: u32,
    snd_nxt: u32,
    rcv_nxt: u32,
    has_pending_report: bool,
    has_sack_blocks: bool,
    ack_pending: bool,
    third_ack_pending: bool,
    bleached: bool,
}

impl From<AccEcnConnSnapshot> for ConnObs {
    fn from(s: AccEcnConnSnapshot) -> Self {
        Self {
            state_tag: state_tag(s.state),
            is_accecn: s.is_accecn,
            r_cep: s.r_cep,
            s_cep: s.s_cep,
            s_cep_at_ceb: s.s_cep_at_ceb,
            r_e0b: s.r_e0b,
            r_ceb: s.r_ceb,
            r_e1b: s.r_e1b,
            s_e0b: s.s_e0b,
            s_ceb: s.s_ceb,
            s_e1b: s.s_e1b,
            cwnd: s.cwnd,
            ssthresh: s.ssthresh,
            ecn_negotiated: s.ecn_negotiated,
            ecn_response: s.ecn_response,
            ecn_paused: s.ecn_paused,
            snd_una: s.snd_una,
            snd_nxt: s.snd_nxt,
            rcv_nxt: s.rcv_nxt,
            has_pending_report: s.has_pending_report,
            has_sack_blocks: s.has_sack_blocks,
            ack_pending: s.ack_pending,
            third_ack_pending: s.third_ack_pending,
            bleached: s.bleached,
        }
    }
}

/// Complete hashable wire summary of a real TCP packet (header + AccECN option + SACK blocks).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
struct WirePktKey {
    seq: u32,
    ack: u32,
    flags: u8,
    ace: u8,
    payload_len: u16,
    opt: Option<(u8, u8, u32, u32, u32)>,
    sack_blocks: [Option<(u32, u32)>; 4],
    r_cep_at_emit: u64,
}

fn wire_pkt_key(ip: IpMetadata, bytes: &[u8], r_cep_at_emit: u64) -> WirePktKey {
    let seg = wire::parse(ip, bytes).unwrap();
    let opt = seg.options.accecn.map(|o| {
        (
            o.order() as u8,
            o.fields(),
            o.ee0b().unwrap_or(0),
            o.eceb().unwrap_or(0),
            o.ee1b().unwrap_or(0),
        )
    });
    WirePktKey {
        seq: seg.header.sequence,
        ack: seg.header.acknowledgment,
        flags: seg.header.flags,
        ace: seg.header.ace(),
        payload_len: seg.payload.len().min(usize::from(u16::MAX)) as u16,
        opt,
        sack_blocks: seg.options.sack_blocks,
        r_cep_at_emit,
    }
}

fn wire_segment_is_dsack(ip: IpMetadata, bytes: &[u8], cli_snd_una: u32) -> bool {
    let seg = wire::parse(ip, bytes).unwrap();
    let ack = seg.header.acknowledgment;
    let live_ack = if seq_after(ack, cli_snd_una) {
        ack
    } else {
        cli_snd_una
    };
    let blocks = seg.options.sack_blocks;
    if let Some((l0, r0)) = blocks[0]
        && seq_after(r0, l0)
    {
        if seq_after(live_ack, l0) {
            return true;
        }
        if let Some((l1, r1)) = blocks[1]
            && seq_after(r1, l1)
            && seq_at_or_after(l0, l1)
            && seq_at_or_after(r1, r0)
        {
            return true;
        }
    }
    false
}

// =============================================================================
// L4 BFS A: Asymmetric SACK & Reordered / Dup / D-SACK / Reverse-Data Feedback
//           (Real-Connection Replay-BFS)
// =============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum SackAsymA {
    TwoWay,
    OneWayClientSackOnly,
    OneWayServerSackOnly,
    Off,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum SegMarkA {
    Clean,
    Ce,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum HeldSlotA {
    First,
    Last,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum ActionL4A {
    /// Deliver the lowest undelivered segment (`in-order`) to the server with `Clean` or `Ce`.
    DeliverSegInOrder(SegMarkA),
    /// Deliver the first undelivered OOO segment after the lowest hole with `Clean` or `Ce`.
    DeliverSegOoo(SegMarkA),
    /// Deliver segments `S1..S8` cleanly behind a delayed `S0` hole and feed resulting ACKs to sender.
    DeliverOooCleanBurst,
    /// Re-deliver the first already-delivered OOO segment cleanly (produces genuine D-SACK!).
    DeliverDupSegClean,
    /// Queue 1B reverse-direction payload on server (piggybacked on next ACK, or emitted immediately).
    SendReverseData,
    /// Deliver 3 CE-marked 0-byte pure ACKs to server (RFC 9768 §3.2.2.5.1 increment-triggered ACK).
    DeliverCePureAckBurst,
    /// Deliver the just-emitted server ACK immediately to the client.
    DeliverPendingAck,
    /// Hold (delay) the just-emitted server ACK in the reorder queue (cap 2).
    HoldAck,
    /// Drop the just-emitted server ACK.
    DropAck,
    /// Deliver a previously held server ACK (`First` or `Last`) to the client.
    DeliverHeldAck(HeldSlotA),
    /// Fire RTO on the client (clears scoreboard, cwnd=1*MSS, retransmits `S0` Not-ECT).
    TriggerRto,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ObsL4A {
    sack_mode: SackAsymA,
    cli: ConnObs,
    srv: ConnObs,
    rx_mask: u16,
    ce_mask: u16,
    ce_ctrl_count: u8,
    dup_ooo_done: bool,
    rto_fired: bool,
    rto_prior_sacked_mask: u16,
    cli_s_cep_at_rto: u64,
    srv_r_cep_at_rto: u64,
    rev_piggyback: bool,
    rev_data_sent: u8,
    pending_ack: Option<WirePktKey>,
    held_acks: Vec<WirePktKey>,
    /// Tracks committed receiver option counters `(sent_e0b, sent_ceb, sent_e1b)` via wire packets.
    srv_sent_opt: (u32, u32, u32),
    cwnd_init: u32,
    /// 0 = none, 1 = D-SACK, 2 = non-D-SACK carrying SACK, 3 = non-SACK ACK.
    last_ack_kind: u8,
    saw_asym_sack_ooo: bool,
    saw_post_rto_dsack: bool,
    saw_reordered_first_seen_ee0b: bool,
    saw_reordered_first_seen_eceb: bool,
    saw_reordered_reverse_data: bool,
}

#[derive(Clone, Debug)]
struct StateL4A {
    obs: ObsL4A,
    trace: Vec<ActionL4A>,
}

impl PartialEq for StateL4A {
    fn eq(&self, other: &Self) -> bool {
        self.obs == other.obs
    }
}

impl Eq for StateL4A {}

impl Hash for StateL4A {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.obs.hash(state);
    }
}

struct ModelL4A {
    max_steps: usize,
}

impl ModelL4A {
    fn replay(sack_mode: SackAsymA, trace: &[ActionL4A]) -> Option<ObsL4A> {
        let cli_sack = matches!(sack_mode, SackAsymA::TwoWay | SackAsymA::OneWayClientSackOnly);
        let srv_sack = matches!(sack_mode, SackAsymA::TwoWay | SackAsymA::OneWayServerSackOnly);
        let cli_cfg = ConnectionConfig {
            sack: cli_sack,
            frto: false,
            tlp: false,
            timestamps: false,
            initial_window: InitialWindow::Iw10,
            congestion_algorithm: CongestionAlgorithm::Reno,
            ..accecn_base_cfg()
        };
        let srv_cfg = ConnectionConfig {
            sack: srv_sack,
            frto: false,
            tlp: false,
            timestamps: false,
            initial_window: InitialWindow::Iw10,
            congestion_algorithm: CongestionAlgorithm::Reno,
            ..accecn_base_cfg()
        };
        let mut pair = AccEcnPairHarness::new(cli_cfg, srv_cfg, 1000, 5000, 1, None);
        pair.complete_handshake(2);
        // Seg 0 carries RFC 9768 §3.2.3.2.1 first-data 12B AccECN option (988B payload);
        // segs 1..9 carry 1000B each -> 8988B = 9 segments total.
        let written = pair.cli_write(&[0xaa; 8988]);
        assert_eq!(written, 8988);
        let mut segs = Vec::with_capacity(9);
        while let Some((pkt, ecn)) = pair.cli_tx(10) {
            assert_eq!(ecn, 2);
            segs.push(pkt);
        }
        assert_eq!(segs.len(), 9);

        let cwnd_init = pair.cli_snapshot().cwnd;
        let mut now = 20u64;
        let mut rx_mask = 0u16;
        let mut ce_mask = 0u16;
        let mut ce_ctrl_count = 0u8;
        let mut dup_ooo_done = false;
        let mut rto_fired = false;
        let mut retx0: Option<Vec<u8>> = None;
        let mut rto_prior_sacked_mask = 0u16;
        let mut cli_s_cep_at_rto = 0u64;
        let mut srv_r_cep_at_rto = 0u64;
        let mut rev_piggyback = false;
        let mut rev_data_sent = 0u8;
        let mut pending_ack: Option<(Vec<u8>, u64)> = None;
        let mut held_acks: Vec<(Vec<u8>, u64)> = Vec::new();
        let mut srv_sent_opt = (1u32, 0u32, 1u32);
        let mut last_ack_kind = 0u8;
        let mut saw_asym_sack_ooo = false;
        let mut saw_post_rto_dsack = false;
        let mut saw_reordered_first_seen_ee0b = false;
        let mut saw_reordered_first_seen_eceb = false;
        let mut saw_reordered_reverse_data = false;

        let update_sent_opt = |srv_ip: IpMetadata, pkt: &[u8], sent: &mut (u32, u32, u32)| {
            if let Some(o) = wire::parse(srv_ip, pkt).unwrap().options.accecn {
                if let Some(v) = o.ee0b() {
                    sent.0 = v;
                }
                if let Some(v) = o.eceb() {
                    sent.1 = v;
                }
                if let Some(v) = o.ee1b() {
                    sent.2 = v;
                }
            }
        };

        for &act in trace {
            now += 2;
            match act {
                ActionL4A::DeliverSegInOrder(mark) => {
                    let idx = (0..9usize).find(|&i| (rx_mask & (1u16 << i)) == 0)?;
                    rx_mask |= 1u16 << idx;
                    let (pkt, tc): (&[u8], u8) =
                        if idx == 0 && rto_fired && mark == SegMarkA::Clean && retx0.is_some() {
                            (retx0.as_deref().unwrap(), 0)
                        } else {
                            (&segs[idx], if mark == SegMarkA::Ce { 3 } else { 2 })
                        };
                    if tc == 3 {
                        ce_mask |= 1u16 << idx;
                    }
                    pair.srv_rx(now, tc, pkt);
                    let _ = pair.srv_read_all();
                    if rev_piggyback {
                        let _ = pair.srv_write(b"R");
                        rev_piggyback = false;
                        rev_data_sent = rev_data_sent.saturating_add(1);
                    }
                    if let Some((a, _)) = pair.srv_tx(now) {
                        update_sent_opt(pair.srv_ip(), &a, &mut srv_sent_opt);
                        pending_ack = Some((a, pair.srv_snapshot().r_cep));
                    }
                }
                ActionL4A::DeliverSegOoo(mark) => {
                    let first_hole = (0..9usize).find(|&i| (rx_mask & (1u16 << i)) == 0)?;
                    let idx = ((first_hole + 1)..9usize).find(|&i| (rx_mask & (1u16 << i)) == 0)?;
                    rx_mask |= 1u16 << idx;
                    let tc = if mark == SegMarkA::Ce { 3 } else { 2 };
                    if tc == 3 {
                        ce_mask |= 1u16 << idx;
                    }
                    if sack_mode == SackAsymA::OneWayClientSackOnly && mark == SegMarkA::Clean {
                        saw_asym_sack_ooo = true;
                    }
                    pair.srv_rx(now, tc, &segs[idx]);
                    if rev_piggyback {
                        let _ = pair.srv_write(b"R");
                        rev_piggyback = false;
                        rev_data_sent = rev_data_sent.saturating_add(1);
                    }
                    if let Some((a, _)) = pair.srv_tx(now) {
                        update_sent_opt(pair.srv_ip(), &a, &mut srv_sent_opt);
                        pending_ack = Some((a, pair.srv_snapshot().r_cep));
                    }
                }
                ActionL4A::DeliverOooCleanBurst => {
                    if rx_mask != 0 {
                        return None;
                    }
                    for (i, seg) in segs.iter().enumerate().take(9).skip(1) {
                        rx_mask |= 1u16 << i;
                        pair.srv_rx(now, 2, seg);
                        if let Some((a, _)) = pair.srv_tx(now) {
                            update_sent_opt(pair.srv_ip(), &a, &mut srv_sent_opt);
                            pair.cli_rx(now + 1, 0, &a);
                        }
                        now += 2;
                    }
                    if sack_mode == SackAsymA::OneWayClientSackOnly {
                        saw_asym_sack_ooo = true;
                    }
                }
                ActionL4A::DeliverDupSegClean => {
                    let first_hole = (0..9usize).find(|&i| (rx_mask & (1u16 << i)) == 0)?;
                    let idx = ((first_hole + 1)..9usize).find(|&i| (rx_mask & (1u16 << i)) != 0)?;
                    dup_ooo_done = true;
                    pair.srv_rx(now, 2, &segs[idx]);
                    if rev_piggyback {
                        let _ = pair.srv_write(b"R");
                        rev_piggyback = false;
                        rev_data_sent = rev_data_sent.saturating_add(1);
                    }
                    if let Some((a, _)) = pair.srv_tx(now) {
                        update_sent_opt(pair.srv_ip(), &a, &mut srv_sent_opt);
                        pending_ack = Some((a, pair.srv_snapshot().r_cep));
                    }
                }
                ActionL4A::SendReverseData => {
                    if rx_mask == 0 {
                        rev_piggyback = true;
                    } else {
                        let _ = pair.srv_write(b"R");
                        rev_data_sent = rev_data_sent.saturating_add(1);
                        if let Some((a, _)) = pair.srv_tx(now) {
                            update_sent_opt(pair.srv_ip(), &a, &mut srv_sent_opt);
                            pending_ack = Some((a, pair.srv_snapshot().r_cep));
                        }
                    }
                }
                ActionL4A::DeliverCePureAckBurst => {
                    let (cp, sp) = pair.cli_ports();
                    let cs = pair.cli_snapshot();
                    let mut h = Header {
                        source_port: cp,
                        destination_port: sp,
                        sequence: cs.snd_nxt,
                        acknowledgment: cs.rcv_nxt,
                        flags: ACK,
                        ae: true,
                        window: 65_535,
                        urgent_pointer: 0,
                    };
                    h.set_ace((cs.r_cep & 7) as u8);
                    let pure_ack = encode_raw(pair.cli_ip(), h, &Options::default(), &[]);
                    for k in 0..3u64 {
                        pair.srv_rx(now + k, 3, &pure_ack);
                    }
                    now += 3;
                    ce_ctrl_count = ce_ctrl_count.saturating_add(3);
                    if let Some((a, _)) = pair.srv_tx(now) {
                        update_sent_opt(pair.srv_ip(), &a, &mut srv_sent_opt);
                        pending_ack = Some((a, pair.srv_snapshot().r_cep));
                    }
                }
                ActionL4A::DeliverPendingAck => {
                    let (pkt, _) = pending_ack.take()?;
                    let cs_before = pair.cli_snapshot();
                    let seg = wire::parse(pair.srv_ip(), &pkt).unwrap();
                    let is_dsack = wire_segment_is_dsack(pair.srv_ip(), &pkt, cs_before.snd_una);
                    let carries_sack = seg.options.sack_blocks.iter().any(Option::is_some);
                    last_ack_kind = if is_dsack {
                        1
                    } else if carries_sack {
                        2
                    } else {
                        3
                    };
                    pair.cli_rx(now, 0, &pkt);
                    let _ = pair.cli_read_all();
                }
                ActionL4A::HoldAck => {
                    let p = pending_ack.take()?;
                    held_acks.push(p);
                }
                ActionL4A::DropAck => {
                    let _ = pending_ack.take()?;
                }
                ActionL4A::DeliverHeldAck(slot) => {
                    if held_acks.is_empty() {
                        return None;
                    }
                    let (pkt, r_cep_at_emit) = match slot {
                        HeldSlotA::First => held_acks.remove(0),
                        HeldSlotA::Last => held_acks.pop().unwrap(),
                    };
                    let cs_before = pair.cli_snapshot();
                    let seg = wire::parse(pair.srv_ip(), &pkt).unwrap();
                    let is_dsack = wire_segment_is_dsack(pair.srv_ip(), &pkt, cs_before.snd_una);
                    let carries_sack = seg.options.sack_blocks.iter().any(Option::is_some);
                    last_ack_kind = if is_dsack {
                        1
                    } else if carries_sack {
                        2
                    } else {
                        3
                    };
                    if r_cep_at_emit < cs_before.s_cep {
                        if rto_fired && is_dsack {
                            saw_post_rto_dsack = true;
                        }
                        if !seg.payload.is_empty() {
                            saw_reordered_reverse_data = true;
                        }
                        if seg.options.accecn.and_then(|o| o.eceb()).is_some_and(|v| {
                            u24_forward_delta(v, cs_before.s_ceb).is_some_and(|d| d > 0)
                        }) {
                            saw_reordered_first_seen_eceb = true;
                        } else if seg.options.accecn.and_then(|o| o.ee0b()).is_some_and(|v| {
                            u24_forward_delta(v, cs_before.s_e0b).is_some_and(|d| d > 0)
                        }) {
                            saw_reordered_first_seen_ee0b = true;
                        }
                    }
                    pair.cli_rx(now, 0, &pkt);
                    let _ = pair.cli_read_all();
                }
                ActionL4A::TriggerRto => {
                    let rto = pair.cli_next_deadline()?;
                    now = rto.max(now + 1);
                    rto_prior_sacked_mask = if cli_sack && srv_sack {
                        rx_mask & !1
                    } else {
                        0
                    };
                    cli_s_cep_at_rto = pair.cli_snapshot().s_cep;
                    srv_r_cep_at_rto = pair.srv_snapshot().r_cep;
                    pair.cli_timeout(now);
                    retx0 = pair.cli_tx(now).map(|(p, _)| p);
                    rto_fired = true;
                }
            }
        }

        let srv_ip = pair.srv_ip();
        let pending_key = pending_ack
            .as_ref()
            .map(|(p, r)| wire_pkt_key(srv_ip, p, *r));
        let held_keys = held_acks
            .iter()
            .map(|(p, r)| wire_pkt_key(srv_ip, p, *r))
            .collect();

        Some(ObsL4A {
            sack_mode,
            cli: pair.cli_snapshot().into(),
            srv: pair.srv_snapshot().into(),
            rx_mask,
            ce_mask,
            ce_ctrl_count,
            dup_ooo_done,
            rto_fired,
            rto_prior_sacked_mask,
            cli_s_cep_at_rto,
            srv_r_cep_at_rto,
            rev_piggyback,
            rev_data_sent,
            pending_ack: pending_key,
            held_acks: held_keys,
            srv_sent_opt,
            cwnd_init,
            last_ack_kind,
            saw_asym_sack_ooo,
            saw_post_rto_dsack,
            saw_reordered_first_seen_ee0b,
            saw_reordered_first_seen_eceb,
            saw_reordered_reverse_data,
        })
    }
}

impl Model for ModelL4A {
    type State = StateL4A;
    type Action = ActionL4A;

    fn init_states(&self) -> Vec<Self::State> {
        [
            SackAsymA::TwoWay,
            SackAsymA::OneWayClientSackOnly,
            SackAsymA::OneWayServerSackOnly,
            SackAsymA::Off,
        ]
        .into_iter()
        .map(|mode| StateL4A {
            obs: Self::replay(mode, &[]).unwrap(),
            trace: Vec::new(),
        })
        .collect()
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        if state.trace.len() >= self.max_steps {
            return;
        }
        let obs = &state.obs;
        if obs.pending_ack.is_some() {
            actions.push(ActionL4A::DeliverPendingAck);
            if obs.held_acks.len() < 2 {
                actions.push(ActionL4A::HoldAck);
            }
            actions.push(ActionL4A::DropAck);
            return;
        }

        if obs.rx_mask == 0x01fe {
            actions.push(ActionL4A::DeliverSegInOrder(SegMarkA::Clean));
            return;
        }
        if obs.rx_mask == 0x01ff {
            return;
        }

        if obs.rx_mask == 0 && !obs.rev_piggyback {
            actions.push(ActionL4A::DeliverOooCleanBurst);
        }

        let first_hole = (0..9usize).find(|&i| (obs.rx_mask & (1u16 << i)) == 0);
        if let Some(hole) = first_hole {
            let received_count = obs.rx_mask.count_ones();
            // Allow delivering in-order segment (up to 1 in-order segment before gap).
            if received_count == 0 {
                actions.push(ActionL4A::DeliverSegInOrder(SegMarkA::Clean));
                actions.push(ActionL4A::DeliverSegInOrder(SegMarkA::Ce));
            }
            // Allow up to 2 individual OOO segments past the current hole.
            let ooo_above = (obs.rx_mask >> (hole + 1)).count_ones();
            if ooo_above < 2 && hole + 1 < 9 {
                let next_ooo = ((hole + 1)..9usize).find(|&i| (obs.rx_mask & (1u16 << i)) == 0);
                if next_ooo.is_some() {
                    actions.push(ActionL4A::DeliverSegOoo(SegMarkA::Clean));
                    actions.push(ActionL4A::DeliverSegOoo(SegMarkA::Ce));
                }
            }
            // Allow duplicating an already-delivered OOO segment cleanly (produces D-SACK!).
            if !obs.dup_ooo_done && ooo_above > 0 {
                actions.push(ActionL4A::DeliverDupSegClean);
            }
        }

        if obs.rev_data_sent == 0 && !obs.rev_piggyback && obs.rx_mask == 0 {
            actions.push(ActionL4A::SendReverseData);
        }
        if obs.ce_ctrl_count == 0 && obs.rx_mask != 0 && !obs.held_acks.is_empty() {
            actions.push(ActionL4A::DeliverCePureAckBurst);
        }
        if !obs.held_acks.is_empty() {
            actions.push(ActionL4A::DeliverHeldAck(HeldSlotA::First));
            if obs.held_acks.len() >= 2 {
                actions.push(ActionL4A::DeliverHeldAck(HeldSlotA::Last));
            }
        }
        if !obs.rto_fired
            && obs.rx_mask != 0
            && !obs.held_acks.is_empty()
            && obs.cli.snd_una != obs.cli.snd_nxt
        {
            actions.push(ActionL4A::TriggerRto);
        }
    }

    fn next_state(&self, state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut trace = state.trace.clone();
        trace.push(action);
        let obs = Self::replay(state.obs.sack_mode, &trace)?;
        Some(StateL4A { obs, trace })
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("no_phantom_ce_on_clean_traffic", |_, st: &StateL4A| {
                let total_ce = st.obs.ce_mask.count_ones() + u32::from(st.obs.ce_ctrl_count);
                let clean_only_ok =
                    total_ce != 0 || (st.obs.cli.s_cep == 5 && !st.obs.cli.ecn_response);
                clean_only_ok && st.obs.cli.s_cep <= st.obs.srv.r_cep
            }),
            Property::always(
                "no_spurious_ecn_pause_on_post_rto_dsack",
                |_, st: &StateL4A| {
                    !(st.obs.rto_fired
                        && st.obs.last_ack_kind == 1
                        && st.obs.cli_s_cep_at_rto == st.obs.srv_r_cep_at_rto
                        && st.obs.srv.r_cep == st.obs.srv_r_cep_at_rto
                        && st.obs.cli.ecn_paused)
                },
            ),
            Property::always(
                "no_spurious_ecn_pause_without_post_rto_ce",
                |_, st: &StateL4A| {
                    !(st.obs.rto_fired
                        && st.obs.cli_s_cep_at_rto == st.obs.srv_r_cep_at_rto
                        && st.obs.srv.r_cep == st.obs.srv_r_cep_at_rto
                        && st.obs.cli.ecn_paused)
                },
            ),
            Property::always("s_cep_never_exceeds_r_cep_on_dsack", |_, st: &StateL4A| {
                !(st.obs.last_ack_kind == 1 && st.obs.cli.s_cep > st.obs.srv.r_cep)
            }),
            Property::always(
                "s_cep_never_exceeds_r_cep_on_sack_ack",
                |_, st: &StateL4A| {
                    !(st.obs.last_ack_kind == 2 && st.obs.cli.s_cep > st.obs.srv.r_cep)
                },
            ),
            Property::always(
                "s_cep_never_exceeds_r_cep_on_non_sack_ack",
                |_, st: &StateL4A| {
                    !(st.obs.last_ack_kind == 3 && st.obs.cli.s_cep > st.obs.srv.r_cep)
                },
            ),
            Property::sometimes("reached_asymmetric_sack_ooo", |_, st: &StateL4A| {
                st.obs.saw_asym_sack_ooo
            }),
            Property::sometimes("reached_post_rto_delayed_dsack", |_, st: &StateL4A| {
                st.obs.saw_post_rto_dsack
            }),
            Property::sometimes("reached_reordered_first_seen_ee0b", |_, st: &StateL4A| {
                st.obs.saw_reordered_first_seen_ee0b
            }),
            Property::sometimes("reached_reordered_first_seen_eceb", |_, st: &StateL4A| {
                st.obs.saw_reordered_first_seen_eceb
            }),
            Property::sometimes("reached_reordered_reverse_data_ack", |_, st: &StateL4A| {
                st.obs.saw_reordered_reverse_data
            }),
        ]
    }
}

/// L4 BFS A (`stateright::Model` Replay-BFS over real `Connection`s):
/// Asymmetric SACK (`TwoWay`, `OneWayClientSackOnly`, `OneWayServerSackOnly`, `Off`),
/// clean/CE OOO delivery, duplicate clean (D-SACK), reverse data, ACK hold/reorder/drop,
/// and post-RTO delayed D-SACK / first-seen `EE0B` & `ECEB` feedback.
#[test]
fn stateright_l4_a_asymmetric_sack_reordered_dsack_reverse_feedback() {
    let checker = ModelL4A { max_steps: 8 }
        .checker()
        .threads(num_threads())
        .spawn_bfs()
        .join();
    eprintln!(
        "L4 BFS A (Asymmetric SACK / Reordered / D-SACK / Reverse-Data Real-Connection Replay-BFS): unique_states={} total_states={}",
        checker.unique_state_count(),
        checker.state_count()
    );
    report_and_assert_checker_with_summary(&checker, "L4 BFS A", |st| {
        format!(
            "sack={:?} cli.s_cep={} srv.r_cep={} cli.cwnd={}/{} ecn_paused={} rto={}",
            st.obs.sack_mode,
            st.obs.cli.s_cep,
            st.obs.srv.r_cep,
            st.obs.cli.cwnd,
            st.obs.cwnd_init,
            st.obs.cli.ecn_paused,
            st.obs.rto_fired
        )
    });
}

// =============================================================================
// L4 BFS B: Mixed Segment Sizes + MSS Shrink + Independent 8xCE Round
//           (Direct L4 Real `AccEcnState` BFS)
// =============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum BurstKindB {
    Small50B,
    FiveSmall50B,
    Half500B,
    FullMss,
    OneCe8Clean,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum MarkB {
    Clean,
    Ce,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum FeedbackB {
    Optionless,
    Ee0bOnly,
    Eceb,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum ActionL4B {
    SendBurst { kind: BurstKindB, mark: MarkB },
    DeliverFeedback(FeedbackB),
    LowerMss(u16),
    TriggerFresh8xFullMssCe(FeedbackB),
    TriggerFresh8xFullMssCleanEe0b,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct StateL4B {
    tx: AccEcnState,
    rx: AccEcnState,
    snd_una: u32,
    snd_nxt: u32,
    mss: u16,
    in_flight_bursts: u8,
    last_rx_opt: Option<(u8, u8, u32, u32, u32)>,
    has_unconfirmed_optless_wrap: bool,
    total_ce_marks: u64,
    prev_s_cep: u64,
    monotone_ok: bool,
    probe_done: bool,
    swallowed_eceb: bool,
    swallowed_ee0b: bool,
    swallowed_optionless: bool,
    clean_contrast_violated: bool,
    // Non-vacuity witness latches for the mixed-size + MSS-shrink regime.
    saw_5x50_ce: bool,
    saw_1000_clean_after_5x50: bool,
    saw_lower500_after_mix: bool,
    saw_target_regime_ee0b: bool,
    saw_target_regime_eceb: bool,
    saw_refuted_wrap_then_8x_ce: bool,
    ever_refuted_optless_wrap: bool,
    steps: u8,
}

struct ModelL4B {
    max_history_steps: u8,
}

impl ModelL4B {
    fn encode_opt(o: AccEcnOption) -> (u8, u8, u32, u32, u32) {
        (
            o.order() as u8,
            o.fields(),
            o.ee0b().unwrap_or(0),
            o.eceb().unwrap_or(0),
            o.ee1b().unwrap_or(0),
        )
    }

    fn decode_opt(t: (u8, u8, u32, u32, u32)) -> Option<AccEcnOption> {
        let order = if t.0 == 0 {
            AccEcnOrder::Order0
        } else {
            AccEcnOrder::Order1
        };
        AccEcnOption::new(order, t.1, t.2, t.3, t.4)
    }

    fn send_one(st: &mut StateL4B, len: u16, tc: u8) -> Option<AccEcnOption> {
        let start = st.snd_nxt;
        let end = start.wrapping_add(u32::from(len));
        st.snd_nxt = end;
        st.tx.record_tx_segment_u32(start, end, usize::from(len), true);
        let ce = st.rx.on_rx_acceptable(tc, usize::from(len), 1);
        st.total_ce_marks += ce;
        let opt = st.rx.select_option(false, 12);
        if let Some(o) = opt {
            st.rx.commit_option(o);
            st.last_rx_opt = Some(Self::encode_opt(o));
        }
        opt
    }

    fn deliver_cum_ack(
        st: &mut StateL4B,
        opt: Option<AccEcnOption>,
    ) -> ntcp::accecn::AccEcnFeedbackOutcome {
        let ack = st.snd_nxt;
        let advancing = seq_after(ack, st.snd_una);
        let newly_acked_ect = if advancing {
            st.tx.newly_acked_ect_u32(st.snd_una, ack)
        } else {
            0
        };
        let input = AccEcnFeedbackInput {
            wire_ace: (st.rx.r_cep & 7) as u8,
            option: opt,
            mss: usize::from(st.mss),
            ack_at_or_after_snd_una: true,
            advancing_ack: advancing,
            newly_acked_ect_bytes: newly_acked_ect,
            newly_sacked: 0,
            is_dsack: false,
            carries_sack: false,
            sack_receive: false,
            scoreboard_empty: true,
            window_grew: false,
            tsval: None,
            payload_empty: true,
            fin: false,
            flight_before: st.snd_nxt.wrapping_sub(st.snd_una),
            flight_after: 0,
            ..AccEcnFeedbackInput::default()
        };
        let raw_d_cep = (u64::from(input.wire_ace & 7) + 8 - (st.tx.s_cep & 7)) & 7;
        let out = st.tx.on_established_ack(&input);
        if advancing {
            st.tx.prune_not_ect_u32(ack);
            st.snd_una = ack;
        }
        st.in_flight_bursts = 0;
        if opt.is_none() {
            if out.d_cep > raw_d_cep {
                st.has_unconfirmed_optless_wrap = true;
            }
        } else if st.has_unconfirmed_optless_wrap {
            st.has_unconfirmed_optless_wrap = false;
            st.ever_refuted_optless_wrap = true;
        }
        if st.tx.s_cep < st.prev_s_cep || st.tx.s_cep < st.tx.s_cep_at_ceb {
            st.monotone_ok = false;
        }
        st.prev_s_cep = st.tx.s_cep;
        out
    }
}

impl Model for ModelL4B {
    type State = StateL4B;
    type Action = ActionL4B;

    fn init_states(&self) -> Vec<Self::State> {
        let (tx, rx) = init_established_pair();
        vec![StateL4B {
            tx,
            rx,
            snd_una: BASE_SEQ,
            snd_nxt: BASE_SEQ,
            mss: INIT_MSS,
            in_flight_bursts: 0,
            last_rx_opt: None,
            has_unconfirmed_optless_wrap: false,
            total_ce_marks: 0,
            prev_s_cep: 5,
            monotone_ok: true,
            probe_done: false,
            swallowed_eceb: false,
            swallowed_ee0b: false,
            swallowed_optionless: false,
            clean_contrast_violated: false,
            saw_5x50_ce: false,
            saw_1000_clean_after_5x50: false,
            saw_lower500_after_mix: false,
            saw_target_regime_ee0b: false,
            saw_target_regime_eceb: false,
            saw_refuted_wrap_then_8x_ce: false,
            ever_refuted_optless_wrap: false,
            steps: 0,
        }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        if state.probe_done {
            return;
        }
        if state.steps < self.max_history_steps {
            if state.in_flight_bursts < 2 {
                for mark in [MarkB::Clean, MarkB::Ce] {
                    actions.push(ActionL4B::SendBurst {
                        kind: BurstKindB::Small50B,
                        mark,
                    });
                    actions.push(ActionL4B::SendBurst {
                        kind: BurstKindB::FiveSmall50B,
                        mark,
                    });
                    if state.mss > 500 {
                        actions.push(ActionL4B::SendBurst {
                            kind: BurstKindB::Half500B,
                            mark,
                        });
                    }
                    actions.push(ActionL4B::SendBurst {
                        kind: BurstKindB::FullMss,
                        mark,
                    });
                }
                if state.snd_una == state.snd_nxt && state.mss == INIT_MSS && state.steps == 0 {
                    actions.push(ActionL4B::SendBurst {
                        kind: BurstKindB::OneCe8Clean,
                        mark: MarkB::Clean,
                    });
                }
            }
            if state.snd_una != state.snd_nxt {
                actions.push(ActionL4B::DeliverFeedback(FeedbackB::Optionless));
                if let Some(t) = state.last_rx_opt
                    && Self::decode_opt(t)
                        .is_some_and(|o| o.ee0b().is_some() && o.eceb().is_none())
                {
                    actions.push(ActionL4B::DeliverFeedback(FeedbackB::Ee0bOnly));
                }
                actions.push(ActionL4B::DeliverFeedback(FeedbackB::Eceb));
            }
            if state.mss == INIT_MSS && state.steps > 0 {
                actions.push(ActionL4B::LowerMss(500));
            }
        }
        if state.snd_una == state.snd_nxt
            && !state.has_unconfirmed_optless_wrap
            && state.steps > 0
        {
            actions.push(ActionL4B::TriggerFresh8xFullMssCe(FeedbackB::Optionless));
            actions.push(ActionL4B::TriggerFresh8xFullMssCe(FeedbackB::Ee0bOnly));
            actions.push(ActionL4B::TriggerFresh8xFullMssCe(FeedbackB::Eceb));
            actions.push(ActionL4B::TriggerFresh8xFullMssCleanEe0b);
        }
    }

    fn next_state(&self, state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next = state.clone();
        next.steps += 1;
        match action {
            ActionL4B::SendBurst { kind, mark } => {
                let tc = if mark == MarkB::Ce { 3 } else { 2 };
                match kind {
                    BurstKindB::Small50B => {
                        let _ = Self::send_one(&mut next, 50, tc);
                    }
                    BurstKindB::FiveSmall50B => {
                        for _ in 0..5 {
                            let _ = Self::send_one(&mut next, 50, tc);
                        }
                        if mark == MarkB::Ce {
                            next.saw_5x50_ce = true;
                        }
                    }
                    BurstKindB::Half500B => {
                        let _ = Self::send_one(&mut next, 500, tc);
                    }
                    BurstKindB::FullMss => {
                        let m = next.mss;
                        let _ = Self::send_one(&mut next, m, tc);
                        if next.saw_5x50_ce && m == INIT_MSS && mark == MarkB::Clean {
                            next.saw_1000_clean_after_5x50 = true;
                        }
                    }
                    BurstKindB::OneCe8Clean => {
                        let m = next.mss;
                        let _ = Self::send_one(&mut next, m, 3);
                        for _ in 0..8 {
                            let _ = Self::send_one(&mut next, m, 2);
                        }
                    }
                }
                next.in_flight_bursts += 1;
            }
            ActionL4B::DeliverFeedback(fb) => {
                let opt = match fb {
                    FeedbackB::Optionless => None,
                    FeedbackB::Ee0bOnly => Self::decode_opt(next.last_rx_opt?),
                    FeedbackB::Eceb => AccEcnOption::new(
                        AccEcnOrder::Order0,
                        3,
                        next.rx.r_e0b(),
                        next.rx.r_ceb(),
                        next.rx.r_e1b(),
                    ),
                };
                let _ = Self::deliver_cum_ack(&mut next, opt);
            }
            ActionL4B::LowerMss(new_mss) => {
                next.mss = new_mss;
                if next.saw_1000_clean_after_5x50 && new_mss == 500 {
                    next.saw_lower500_after_mix = true;
                }
            }
            ActionL4B::TriggerFresh8xFullMssCe(fb) => {
                next.probe_done = true;
                let s_cep_before = next.tx.s_cep;
                let m = next.mss;
                let mut last_opt = None;
                for _ in 0..8 {
                    last_opt = Self::send_one(&mut next, m, 3);
                }
                let opt = match fb {
                    FeedbackB::Optionless => None,
                    FeedbackB::Ee0bOnly => {
                        let clean_opt = Self::send_one(&mut next, m, 2);
                        assert!(
                            clean_opt.is_some_and(|o| o.ee0b().is_some() && o.eceb().is_none()),
                            "expected natural 1-field EE0B-only after 8xCE + 1xClean"
                        );
                        clean_opt
                    }
                    FeedbackB::Eceb => {
                        assert!(
                            last_opt.is_some_and(|o| o.eceb().is_some()),
                            "expected natural ECEB option after 8xCE"
                        );
                        last_opt
                    }
                };
                let out = Self::deliver_cum_ack(&mut next, opt);
                if next.saw_lower500_after_mix {
                    match fb {
                        FeedbackB::Ee0bOnly => next.saw_target_regime_ee0b = true,
                        FeedbackB::Eceb => next.saw_target_regime_eceb = true,
                        FeedbackB::Optionless => {}
                    }
                }
                if next.ever_refuted_optless_wrap {
                    next.saw_refuted_wrap_then_8x_ce = true;
                }
                if next.tx.s_cep < s_cep_before + 8 || !out.ecn_signal {
                    match fb {
                        FeedbackB::Optionless => next.swallowed_optionless = true,
                        FeedbackB::Ee0bOnly => next.swallowed_ee0b = true,
                        FeedbackB::Eceb => next.swallowed_eceb = true,
                    }
                }
            }
            ActionL4B::TriggerFresh8xFullMssCleanEe0b => {
                next.probe_done = true;
                let s_cep_before = next.tx.s_cep;
                let m = next.mss;
                let mut last_opt = None;
                for _ in 0..8 {
                    last_opt = Self::send_one(&mut next, m, 2);
                }
                let opt = if last_opt.is_some_and(|o| o.ee0b().is_some() && o.eceb().is_none()) {
                    last_opt
                } else {
                    AccEcnOption::new(AccEcnOrder::Order0, 1, next.rx.r_e0b(), 0, 0)
                };
                let out = Self::deliver_cum_ack(&mut next, opt);
                if next.tx.s_cep != s_cep_before || out.ecn_signal {
                    next.clean_contrast_violated = true;
                }
            }
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("fresh_8x_ce_never_swallowed_eceb", |_, st: &StateL4B| {
                !st.swallowed_eceb
            }),
            Property::always("fresh_8x_ce_never_swallowed_ee0b_only", |_, st: &StateL4B| {
                !st.swallowed_ee0b
            }),
            Property::always(
                "after_mss_shrink_fresh_8x_ce_never_swallowed_eceb",
                |_, st: &StateL4B| !(st.mss == 500 && st.swallowed_eceb),
            ),
            Property::always(
                "after_mss_shrink_fresh_8x_ce_never_swallowed_ee0b_only",
                |_, st: &StateL4B| !(st.mss == 500 && st.swallowed_ee0b),
            ),
            Property::always(
                "fresh_8x_ce_never_swallowed_optionless",
                |_, st: &StateL4B| !st.swallowed_optionless,
            ),
            Property::always("fresh_8x_clean_ee0b_no_phantom_wrap", |_, st: &StateL4B| {
                !st.clean_contrast_violated
            }),
            Property::always("s_cep_monotone_and_ge_s_cep_at_ceb", |_, st: &StateL4B| {
                st.monotone_ok && st.tx.s_cep >= st.tx.s_cep_at_ceb
            }),
            Property::sometimes(
                "reached_5x50_ce_plus_1000_clean_lower500_8x500_ee0b",
                |_, st: &StateL4B| st.saw_target_regime_ee0b,
            ),
            Property::sometimes(
                "reached_5x50_ce_plus_1000_clean_lower500_8x500_eceb",
                |_, st: &StateL4B| st.saw_target_regime_eceb,
            ),
            Property::sometimes(
                "reached_refuted_conservative_wrap_then_8x_ce",
                |_, st: &StateL4B| st.saw_refuted_wrap_then_8x_ce,
            ),
        ]
    }
}

/// L4 BFS B (`stateright::Model` direct BFS over real `AccEcnState`):
/// Mixed segment sizes (`50B`, `5x50B`, `500B`, `1000B`), optionless/`EE0B`-only/`ECEB`
/// feedback, MSS shrink (`1000 -> 500`), and fresh independent 8x full-MSS CE rounds.
#[test]
fn stateright_l4_b_mixed_sizes_mss_shrink_independent_8x_ce() {
    let checker = ModelL4B {
        max_history_steps: 4,
    }
    .checker()
    .threads(num_threads())
    .spawn_bfs()
    .join();
    eprintln!(
        "L4 BFS B (Mixed Sizes + MSS Shrink + Independent 8xCE Direct AccEcnState BFS): unique_states={} total_states={}",
        checker.unique_state_count(),
        checker.state_count()
    );
    report_and_assert_checker_with_summary(&checker, "L4 BFS B", |st| {
        format!(
            "mss={} s_cep={} s_cep_at_ceb={} r_cep={} s_max_seg_since_ceb={} cum_ect={} cum_opt={}",
            st.mss,
            st.tx.s_cep,
            st.tx.s_cep_at_ceb,
            st.rx.r_cep,
            st.tx.s_max_seg_since_ceb,
            st.tx.cum_ect_acked,
            st.tx.cum_opt_bytes
        )
    });
}

// =============================================================================
// L4 BFS C: Half-Space (2^23) & Full-Space (2^24) Optionless Resync
//           (Direct L4 Real `AccEcnState` BFS with Macro-Action)
// =============================================================================

const U24_TEST_MSS: u16 = 10_000;

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[allow(clippy::enum_variant_names)]
enum MacroTargetC {
    /// `8_310_000` clean optionless bytes (right below `2^23`): appending 8xCE + 1xClean yields
    /// net clean delta `8_320_000 < 2^23` while total ECT delta `8_400_000 >= 2^23` (P2 #7!).
    HalfSpaceMinus8Mss,
    /// `8_380_000` clean optionless bytes (1 segment below `2^23`).
    HalfSpaceMinus1Mss,
    /// `8_400_000` clean optionless bytes (just above `2^23`).
    HalfSpacePlus1Mss,
    /// `16_700_000` clean optionless bytes (right below `2^24 - 8*MSS`).
    FullSpaceMinus8Mss,
}

impl MacroTargetC {
    const fn bytes(self) -> u32 {
        match self {
            Self::HalfSpaceMinus8Mss => 8_310_000,
            Self::HalfSpaceMinus1Mss => 8_380_000,
            Self::HalfSpacePlus1Mss => 8_400_000,
            Self::FullSpaceMinus8Mss => 16_700_000,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum ActionL4C {
    /// Macro-action: advance 100% clean optionless traffic (10_000B/ACK) up to `target`.
    AdvanceCleanOptionlessTo(MacroTargetC),
    /// Append `count` (`1` or `8`) clean full-MSS (10_000B) segments to the active burst.
    AppendCleanSegs(u8),
    /// Append `1` CE-marked full-MSS (10_000B) segment to the active burst.
    Append1xCeSeg,
    /// Append `8` CE-marked full-MSS (10_000B) segments to the active burst.
    Append8xCeSegs,
    /// Deliver cumulative optionless ACK (`opt = None`) for the active burst.
    DeliverOptionlessAck,
    /// Deliver cumulative natural 1-field `EE0B`-only ACK (`ee0b.is_some() && eceb.is_none()`).
    DeliverEe0bAck,
    /// Deliver cumulative `ECEB`-bearing ACK (`Order0(3)` carrying `(r_e0b, r_ceb, r_e1b)`).
    DeliverEcebAck,
    /// Hold `S0` (10_000B), deliver `S1` (10_000B) OOO with CE, deliver non-advancing SACK ACK!
    DeliverOooCeSackAck,
    /// After resync ACK completes, send 1 clean segment + `EE0B` ACK to confirm stability.
    PostResyncCleanFollowup,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct StateL4C {
    tx: AccEcnState,
    rx: AccEcnState,
    snd_una: u32,
    snd_nxt: u32,
    macro_target: Option<MacroTargetC>,
    total_clean_bytes: u64,
    total_ect_bytes: u64,
    total_ce_marks: u64,
    burst_actions: u8,
    appended_8x_ce: bool,
    last_rx_opt: Option<(u8, u8, u32, u32, u32)>,
    ack_delivered: bool,
    followup_done: bool,
    used_optless_8seg_clean: bool,
    mixed_half_space_ce_swallowed: bool,
    full_space_ce_swallowed: bool,
    sacked_ce_after_gap_ignored: bool,
    saw_clean_cross_2_23_ee0b: bool,
    saw_clean_cross_2_24_ee0b: bool,
    saw_p2_7_mixed_half_space_ee0b: bool,
    saw_full_space_8x_ce_ee0b: bool,
    saw_ooo_ce_sack_after_gap: bool,
}

struct ModelL4C;

impl ModelL4C {
    fn send_one(st: &mut StateL4C, tc: u8) -> Option<AccEcnOption> {
        let m = u32::from(U24_TEST_MSS);
        let start = st.snd_nxt;
        let end = start.wrapping_add(m);
        st.snd_nxt = end;
        st.tx.record_tx_segment_u32(start, end, usize::from(U24_TEST_MSS), true);
        let ce = st.rx.on_rx_acceptable(tc, usize::from(U24_TEST_MSS), 1);
        st.total_ce_marks += ce;
        st.total_ect_bytes += u64::from(m);
        if tc == 2 {
            st.total_clean_bytes += u64::from(m);
        }
        let opt = st.rx.select_option(false, 12);
        if let Some(o) = opt {
            st.rx.commit_option(o);
            st.last_rx_opt = Some(ModelL4B::encode_opt(o));
        }
        opt
    }

    fn feed_advancing(st: &mut StateL4C, opt: Option<AccEcnOption>) -> ntcp::accecn::AccEcnFeedbackOutcome {
        let ack = st.snd_nxt;
        let newly_acked_ect = st.tx.newly_acked_ect_u32(st.snd_una, ack);
        let input = AccEcnFeedbackInput {
            wire_ace: (st.rx.r_cep & 7) as u8,
            option: opt,
            mss: usize::from(U24_TEST_MSS),
            ack_at_or_after_snd_una: true,
            advancing_ack: true,
            newly_acked_ect_bytes: newly_acked_ect,
            newly_sacked: 0,
            is_dsack: false,
            carries_sack: false,
            sack_receive: true,
            scoreboard_empty: true,
            window_grew: false,
            tsval: None,
            payload_empty: true,
            fin: false,
            flight_before: st.snd_nxt.wrapping_sub(st.snd_una),
            flight_after: 0,
            ..AccEcnFeedbackInput::default()
        };
        let out = st.tx.on_established_ack(&input);
        st.tx.prune_not_ect_u32(ack);
        st.snd_una = ack;
        out
    }
}

impl Model for ModelL4C {
    type State = StateL4C;
    type Action = ActionL4C;

    fn init_states(&self) -> Vec<Self::State> {
        let (tx, rx) = init_established_pair();
        vec![StateL4C {
            tx,
            rx,
            snd_una: BASE_SEQ,
            snd_nxt: BASE_SEQ,
            macro_target: None,
            total_clean_bytes: 0,
            total_ect_bytes: 0,
            total_ce_marks: 0,
            burst_actions: 0,
            appended_8x_ce: false,
            last_rx_opt: None,
            ack_delivered: false,
            followup_done: false,
            used_optless_8seg_clean: false,
            mixed_half_space_ce_swallowed: false,
            full_space_ce_swallowed: false,
            sacked_ce_after_gap_ignored: false,
            saw_clean_cross_2_23_ee0b: false,
            saw_clean_cross_2_24_ee0b: false,
            saw_p2_7_mixed_half_space_ee0b: false,
            saw_full_space_8x_ce_ee0b: false,
            saw_ooo_ce_sack_after_gap: false,
        }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        if state.followup_done {
            return;
        }
        if state.ack_delivered {
            if state.snd_una == state.snd_nxt {
                actions.push(ActionL4C::PostResyncCleanFollowup);
            }
            return;
        }
        if state.macro_target.is_none() {
            actions.push(ActionL4C::AdvanceCleanOptionlessTo(
                MacroTargetC::HalfSpaceMinus8Mss,
            ));
            actions.push(ActionL4C::AdvanceCleanOptionlessTo(
                MacroTargetC::HalfSpaceMinus1Mss,
            ));
            actions.push(ActionL4C::AdvanceCleanOptionlessTo(
                MacroTargetC::HalfSpacePlus1Mss,
            ));
            actions.push(ActionL4C::AdvanceCleanOptionlessTo(
                MacroTargetC::FullSpaceMinus8Mss,
            ));
            return;
        }
        if state.burst_actions < 2 {
            actions.push(ActionL4C::AppendCleanSegs(1));
            actions.push(ActionL4C::AppendCleanSegs(8));
            if !state.appended_8x_ce {
                actions.push(ActionL4C::Append1xCeSeg);
                actions.push(ActionL4C::Append8xCeSegs);
            }
        }
        if state.snd_una == state.snd_nxt {
            actions.push(ActionL4C::DeliverOooCeSackAck);
        } else {
            actions.push(ActionL4C::DeliverOptionlessAck);
            if let Some(t) = state.last_rx_opt
                && ModelL4B::decode_opt(t)
                    .is_some_and(|o| o.ee0b().is_some() && o.eceb().is_none())
            {
                actions.push(ActionL4C::DeliverEe0bAck);
            }
            actions.push(ActionL4C::DeliverEcebAck);
        }
    }

    fn next_state(&self, state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next = state.clone();
        match action {
            ActionL4C::AdvanceCleanOptionlessTo(target) => {
                next.macro_target = Some(target);
                let steps = target.bytes() / u32::from(U24_TEST_MSS);
                for _ in 0..steps {
                    let _ = Self::send_one(&mut next, 2);
                    let _ = Self::feed_advancing(&mut next, None);
                }
            }
            ActionL4C::AppendCleanSegs(count) => {
                for _ in 0..count {
                    let _ = Self::send_one(&mut next, 2);
                }
                next.burst_actions += 1;
            }
            ActionL4C::Append1xCeSeg => {
                let _ = Self::send_one(&mut next, 3);
                next.burst_actions += 1;
            }
            ActionL4C::Append8xCeSegs => {
                for _ in 0..8 {
                    let _ = Self::send_one(&mut next, 3);
                }
                next.appended_8x_ce = true;
                next.burst_actions += 1;
            }
            ActionL4C::DeliverOptionlessAck
            | ActionL4C::DeliverEe0bAck
            | ActionL4C::DeliverEcebAck => {
                next.ack_delivered = true;
                let s_cep_before = next.tx.s_cep;
                let opt = match action {
                    ActionL4C::DeliverOptionlessAck => {
                        if next.total_ce_marks == 0
                            && next.snd_nxt.wrapping_sub(next.snd_una) >= 8 * u32::from(U24_TEST_MSS)
                        {
                            next.used_optless_8seg_clean = true;
                        }
                        None
                    }
                    ActionL4C::DeliverEe0bAck => ModelL4B::decode_opt(next.last_rx_opt?),
                    ActionL4C::DeliverEcebAck => AccEcnOption::new(
                        AccEcnOrder::Order0,
                        3,
                        next.rx.r_e0b(),
                        next.rx.r_ceb(),
                        next.rx.r_e1b(),
                    ),
                    _ => unreachable!(),
                };
                let out = Self::feed_advancing(&mut next, opt);
                if action == ActionL4C::DeliverEe0bAck {
                    if next.total_ce_marks == 0 && next.total_clean_bytes >= (1 << 24) {
                        next.saw_clean_cross_2_24_ee0b = true;
                    } else if next.total_ce_marks == 0 && next.total_clean_bytes >= (1 << 23) {
                        next.saw_clean_cross_2_23_ee0b = true;
                    }
                    if next.appended_8x_ce
                        && next.total_clean_bytes < (1 << 23)
                        && next.total_ect_bytes >= (1 << 23)
                    {
                        next.saw_p2_7_mixed_half_space_ee0b = true;
                    }
                    if next.appended_8x_ce && next.total_ect_bytes >= (1 << 24) {
                        next.saw_full_space_8x_ce_ee0b = true;
                    }
                }
                if next.appended_8x_ce && (next.tx.s_cep < s_cep_before + 8 || !out.ecn_signal) {
                    if next.total_clean_bytes < (1 << 23) && next.total_ect_bytes >= (1 << 23) {
                        next.mixed_half_space_ce_swallowed = true;
                    }
                    if next.total_ect_bytes >= (1 << 24) {
                        next.full_space_ce_swallowed = true;
                    }
                }
            }
            ActionL4C::DeliverOooCeSackAck => {
                next.ack_delivered = true;
                next.saw_ooo_ce_sack_after_gap = true;
                let s_cep_before = next.tx.s_cep;
                let m = u32::from(U24_TEST_MSS);
                // Transmit S0 (held/missing hole) and S1 (delivered OOO with CE!).
                let s0 = next.snd_nxt;
                let s1 = s0.wrapping_add(m);
                let s2 = s1.wrapping_add(m);
                next.tx.record_tx_segment_u32(s0, s1, usize::from(U24_TEST_MSS), true);
                next.tx.record_tx_segment_u32(s1, s2, usize::from(U24_TEST_MSS), true);
                next.snd_nxt = s2;
                let ce = next.rx.on_rx_acceptable(3, usize::from(U24_TEST_MSS), 1);
                next.total_ce_marks += ce;
                let opt = next.rx.select_option(false, 12);
                if let Some(o) = opt {
                    next.rx.commit_option(o);
                }
                let newly_ect = next.tx.newly_acked_ect_u32(s1, s2);
                let input = AccEcnFeedbackInput {
                    wire_ace: (next.rx.r_cep & 7) as u8,
                    option: opt,
                    mss: usize::from(U24_TEST_MSS),
                    ack_at_or_after_snd_una: true,
                    advancing_ack: false,
                    newly_acked_ect_bytes: newly_ect,
                    newly_sacked: m,
                    is_dsack: false,
                    carries_sack: true,
                    sack_receive: true,
                    scoreboard_empty: true,
                    window_grew: false,
                    tsval: None,
                    payload_empty: true,
                    fin: false,
                    flight_before: 2 * m,
                    flight_after: m,
                    ..AccEcnFeedbackInput::default()
                };
                let out = next.tx.on_established_ack(&input);
                if out.ignored || next.tx.s_cep < s_cep_before + 1 || !out.ecn_signal {
                    next.sacked_ce_after_gap_ignored = true;
                }
            }
            ActionL4C::PostResyncCleanFollowup => {
                next.followup_done = true;
                let opt = Self::send_one(&mut next, 2);
                let _ = Self::feed_advancing(&mut next, opt);
            }
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always(
                "clean_stretch_across_u24_no_phantom_ce",
                |_, st: &StateL4C| {
                    st.total_ce_marks != 0 || st.used_optless_8seg_clean || st.tx.s_cep == 5
                },
            ),
            Property::always(
                "mixed_half_space_8x_ce_never_swallowed",
                |_, st: &StateL4C| !st.mixed_half_space_ce_swallowed,
            ),
            Property::always("full_space_8x_ce_never_swallowed", |_, st: &StateL4C| {
                !st.full_space_ce_swallowed
            }),
            Property::always(
                "sacked_ooo_ce_after_optionless_gap_never_ignored",
                |_, st: &StateL4C| !st.sacked_ce_after_gap_ignored,
            ),
            Property::sometimes("reached_clean_cross_2_23_ee0b", |_, st: &StateL4C| {
                st.saw_clean_cross_2_23_ee0b
            }),
            Property::sometimes("reached_clean_cross_2_24_ee0b", |_, st: &StateL4C| {
                st.saw_clean_cross_2_24_ee0b
            }),
            Property::sometimes(
                "reached_p2_7_mixed_half_space_8x_ce_ee0b",
                |_, st: &StateL4C| st.saw_p2_7_mixed_half_space_ee0b,
            ),
            Property::sometimes("reached_full_space_8x_ce_ee0b", |_, st: &StateL4C| {
                st.saw_full_space_8x_ce_ee0b
            }),
            Property::sometimes("reached_ooo_ce_sack_after_gap", |_, st: &StateL4C| {
                st.saw_ooo_ce_sack_after_gap
            }),
        ]
    }
}

/// L4 BFS C (`stateright::Model` direct BFS over real `AccEcnState` with macro-action):
/// Half-space (`2^23`) and full-space (`2^24`) optionless stretches followed by free BFS
/// exploration of clean/CE bursts, optionless/`EE0B`-only/`ECEB` ACKs, and SACK OOO CE ACKs.
#[test]
fn stateright_l4_c_u24_half_and_full_space_optionless_resync() {
    let checker = ModelL4C
        .checker()
        .threads(num_threads())
        .spawn_bfs()
        .join();
    eprintln!(
        "L4 BFS C (2^23 Half-Space & 2^24 Full-Space Optionless Resync Direct AccEcnState BFS): unique_states={} total_states={}",
        checker.unique_state_count(),
        checker.state_count()
    );
    report_and_assert_checker_with_summary(&checker, "L4 BFS C", |st| {
        format!(
            "target={:?} clean={} ect={} s_cep={} r_cep={} s_e0b={} r_e0b={} cum_ect={} cum_opt={}",
            st.macro_target,
            st.total_clean_bytes,
            st.total_ect_bytes,
            st.tx.s_cep,
            st.rx.r_cep,
            st.tx.s_e0b(),
            st.rx.r_e0b(),
            st.tx.cum_ect_acked,
            st.tx.cum_opt_bytes
        )
    });
}

// =============================================================================
// L4 BFS D: TFO Early-Response Handshake & Post-Handshake CE Reconciliation
//           (Real-Connection Replay-BFS covering Astra R10 Candidates a/b/c/d)
// =============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum EarlySegSpecD {
    Clean100,
    Clean1000,
    Ce100,
    Ce1000,
}

impl EarlySegSpecD {
    const fn len(self) -> usize {
        match self {
            Self::Clean100 | Self::Ce100 => 100,
            Self::Clean1000 | Self::Ce1000 => 1000,
        }
    }

    const fn tc(self) -> u8 {
        match self {
            Self::Clean100 | Self::Clean1000 => 2,
            Self::Ce100 | Self::Ce1000 => 3,
        }
    }

    const fn is_ce(self) -> bool {
        matches!(self, Self::Ce100 | Self::Ce1000)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum HsAckModeD {
    Natural,
    StripOpt,
    Budget29,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum PostHsActionD {
    CleanData,
    CleanDataPlusFin,
    NewCeData,
    NewCeDataPlusFin,
    NewCePureFin,
    SendFlightAndLoseOooCeAck,
    DeliverInOrderCleanAfterLostCeAck,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum ActionL4D {
    /// Transmit an early TFO server segment while in `ServerSynRcvd` (up to 3 segments).
    SendEarly(EarlySegSpecD),
    /// Re-deliver server SYN-ACK to client before client sends `ack3`.
    DupSynAck,
    /// Client emits 3rd-leg ACK and the network drops it (`lost_ack3 = true`).
    LoseAck3,
    /// Deliver the lowest undelivered early segment to the client.
    DeliverEarlyInOrder,
    /// Deliver the highest undelivered OOO early segment (`idx > first_hole`) to the client.
    DeliverEarlyOoo,
    /// Re-deliver an already-delivered OOO clean early segment cleanly (RFC 9293 acceptable dup).
    DeliverDupEarlyClean,
    /// Deliver the handshake-completing ACK (`Natural`, `StripOpt`, or `Budget29`) to the server.
    DeliverHsAck(HsAckModeD),
    /// Execute a post-handshake probe action once the handshake has completed.
    PostHs(PostHsActionD),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ObsL4D {
    sack: bool,
    early_specs: Vec<EarlySegSpecD>,
    delivered_mask: u8,
    dup_synack: bool,
    lost_ack3: bool,
    dup_early_done: bool,
    hs_completed: bool,
    hs_ack_mode: Option<HsAckModeD>,
    is_table4_note1_ace0: bool,
    early_settled_at_hs: bool,
    has_early_ce_delivered: bool,
    cli: ConnObs,
    srv: ConnObs,
    pending_cli_ack: Option<WirePktKey>,
    cwnd_init: u32,
    cwnd_at_hs: u32,
    ecn_cuts_at_hs: u8,
    ecn_cuts_total: u8,
    /// 0 = none, 1 = lost post-hs OOO CE ACK, 2 = post-hs probe finished.
    post_hs_stage: u8,
    post_hs_probe: Option<PostHsActionD>,
    // Violation latches for crisp per-property reporting.
    viol_table4_ace0: bool,
    viol_false_bleach_or_double_count: bool,
    viol_clean_data_double_cut_or_diverge: bool,
    viol_clean_data_plus_fin_double_cut: bool,
    viol_new_ce_swallowed: bool,
    // Non-vacuity witness latches.
    saw_table4_note1_ace0: bool,
    saw_lost_ack3_ooo_early_eceb: bool,
    saw_dup_early_clean_ooo: bool,
    saw_clean_post_hs_data_plus_fin: bool,
    saw_lost_post_hs_ce_ack_then_clean: bool,
    saw_new_post_hs_ce_pure_fin: bool,
    saw_dup_synack_and_budget29: bool,
}

#[derive(Clone, Debug)]
struct StateL4D {
    obs: ObsL4D,
    trace: Vec<ActionL4D>,
}

impl PartialEq for StateL4D {
    fn eq(&self, other: &Self) -> bool {
        self.obs == other.obs
    }
}

impl Eq for StateL4D {}

impl Hash for StateL4D {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.obs.hash(state);
    }
}

struct ModelL4D;

impl ModelL4D {
    fn replay(sack: bool, trace: &[ActionL4D]) -> Option<ObsL4D> {
        let cli_cfg = ConnectionConfig {
            sack,
            congestion_algorithm: CongestionAlgorithm::Cubic,
            ..accecn_base_cfg()
        };
        let srv_cfg = ConnectionConfig {
            fast_open_early_response: true,
            ..cli_cfg.clone()
        };
        let mut pair = AccEcnPairHarness::new(cli_cfg, srv_cfg, 1000, 5000, 1, Some(b"tfo-req"));
        let (synack, _) = pair.srv_tx(2).unwrap();
        pair.cli_rx(3, 0, &synack);

        let cwnd_init = pair.srv_snapshot().cwnd;
        let mut now = 4u64;
        let mut early_specs: Vec<EarlySegSpecD> = Vec::new();
        let mut early_pkts: Vec<Vec<u8>> = Vec::new();
        let mut delivered_mask = 0u8;
        let mut dup_synack = false;
        let mut lost_ack3 = false;
        let mut dup_early_done = false;
        let mut pending_cli_ack: Option<(Vec<u8>, u64)> = None;
        let mut hs_completed = false;
        let mut hs_ack_mode: Option<HsAckModeD> = None;
        let mut is_table4_note1_ace0 = false;
        let mut early_settled_at_hs = false;
        let mut has_early_ce_delivered = false;
        let mut cwnd_at_hs = cwnd_init;
        let mut ecn_cuts_at_hs = 0u8;
        let mut ecn_cuts_total = 0u8;
        let mut post_hs_stage = 0u8;
        let mut post_hs_probe: Option<PostHsActionD> = None;
        let mut post_hs_flight: Vec<Vec<u8>> = Vec::new();

        let mut viol_table4_ace0 = false;
        let mut viol_false_bleach_or_double_count = false;
        let mut viol_clean_data_double_cut_or_diverge = false;
        let mut viol_clean_data_plus_fin_double_cut = false;
        let mut viol_new_ce_swallowed = false;

        let mut saw_table4_note1_ace0 = false;
        let mut saw_lost_ack3_ooo_early_eceb = false;
        let mut saw_dup_early_clean_ooo = false;
        let mut saw_clean_post_hs_data_plus_fin = false;
        let mut saw_lost_post_hs_ce_ack_then_clean = false;
        let mut saw_new_post_hs_ce_pure_fin = false;
        let mut saw_dup_synack_and_budget29 = false;

        for &act in trace {
            now += 2;
            match act {
                ActionL4D::SendEarly(spec) => {
                    let payload = vec![0x42u8; spec.len()];
                    assert_eq!(pair.srv_write(&payload), payload.len());
                    let (pkt, ecn) = pair.srv_tx(now)?;
                    assert_eq!(ecn, 2);
                    early_specs.push(spec);
                    early_pkts.push(pkt);
                }
                ActionL4D::DupSynAck => {
                    dup_synack = true;
                    pair.cli_rx(now, 0, &synack);
                }
                ActionL4D::LoseAck3 => {
                    lost_ack3 = true;
                    let (_ack3_lost, _) = pair.cli_tx(now)?;
                }
                ActionL4D::DeliverEarlyInOrder => {
                    let idx = (0..early_pkts.len()).find(|&i| (delivered_mask & (1u8 << i)) == 0)?;
                    delivered_mask |= 1u8 << idx;
                    let spec = early_specs[idx];
                    if spec.is_ce() {
                        has_early_ce_delivered = true;
                    }
                    pair.cli_rx(now, spec.tc(), &early_pkts[idx]);
                    if lost_ack3
                        && let Some((a, _)) = pair.cli_tx(now)
                    {
                        pending_cli_ack = Some((a, pair.cli_snapshot().r_cep));
                    }
                }
                ActionL4D::DeliverEarlyOoo => {
                    let first_hole =
                        (0..early_pkts.len()).find(|&i| (delivered_mask & (1u8 << i)) == 0)?;
                    let idx = ((first_hole + 1)..early_pkts.len())
                        .rev()
                        .find(|&i| (delivered_mask & (1u8 << i)) == 0)?;
                    delivered_mask |= 1u8 << idx;
                    let spec = early_specs[idx];
                    if spec.is_ce() {
                        has_early_ce_delivered = true;
                    }
                    pair.cli_rx(now, spec.tc(), &early_pkts[idx]);
                    if lost_ack3
                        && let Some((a, _)) = pair.cli_tx(now)
                    {
                        pending_cli_ack = Some((a, pair.cli_snapshot().r_cep));
                    }
                }
                ActionL4D::DeliverDupEarlyClean => {
                    let first_hole =
                        (0..early_pkts.len()).find(|&i| (delivered_mask & (1u8 << i)) == 0)?;
                    let idx = ((first_hole + 1)..early_pkts.len()).find(|&i| {
                        (delivered_mask & (1u8 << i)) != 0 && !early_specs[i].is_ce()
                    })?;
                    dup_early_done = true;
                    saw_dup_early_clean_ooo = true;
                    pair.cli_rx(now, 2, &early_pkts[idx]);
                    if lost_ack3
                        && let Some((a, _)) = pair.cli_tx(now)
                    {
                        pending_cli_ack = Some((a, pair.cli_snapshot().r_cep));
                    }
                }
                ActionL4D::DeliverHsAck(mode) => {
                    let cap = if mode == HsAckModeD::Budget29 { 29 } else { 1500 };
                    let raw_ack = if lost_ack3 {
                        pending_cli_ack.take()?.0
                    } else {
                        pair.cli_tx_cap(now, cap)?.0
                    };
                    if dup_synack && mode == HsAckModeD::Budget29 {
                        saw_dup_synack_and_budget29 = true;
                    }
                    let wire_ack = if mode == HsAckModeD::StripOpt {
                        strip_accecn_opt(pair.cli_ip(), &raw_ack)
                    } else {
                        raw_ack
                    };
                    let seg = wire::parse(pair.cli_ip(), &wire_ack).unwrap();
                    let is_pure_no_sack =
                        seg.payload.is_empty() && seg.options.sack_blocks.iter().all(Option::is_none);
                    is_table4_note1_ace0 = is_pure_no_sack && seg.header.ace() == 0b000;
                    if lost_ack3
                        && is_pure_no_sack
                        && seg.options.accecn.and_then(|o| o.eceb()).is_some_and(|v| v > 0)
                        && seg.header.acknowledgment == pair.srv_snapshot().snd_una.wrapping_add(1)
                    {
                        saw_lost_ack3_ooo_early_eceb = true;
                    }
                    let prev_cwnd = pair.srv_snapshot().cwnd;
                    pair.srv_rx(now + 1, 0, &wire_ack);
                    hs_completed = true;
                    hs_ack_mode = Some(mode);
                    let ss = pair.srv_snapshot();
                    let cs = pair.cli_snapshot();
                    cwnd_at_hs = ss.cwnd;
                    if ss.cwnd < prev_cwnd {
                        ecn_cuts_at_hs = 1;
                        ecn_cuts_total = 1;
                    }
                    early_settled_at_hs = ss.snd_una == ss.snd_nxt;

                    if is_table4_note1_ace0 {
                        saw_table4_note1_ace0 = true;
                        if !ss.bleached || ss.ecn_negotiated || ss.s_cep != 5 || ecn_cuts_at_hs != 0 {
                            viol_table4_ace0 = true;
                        }
                    } else if ss.bleached || !ss.ecn_negotiated || ss.s_cep > cs.r_cep {
                        viol_false_bleach_or_double_count = true;
                    }
                }
                ActionL4D::PostHs(probe) => {
                    now += 10;
                    post_hs_probe = Some(probe);
                    match probe {
                        PostHsActionD::CleanData => {
                            post_hs_stage = 2;
                            pair.srv_write(&[0x77; 1000]);
                            let (d, _) = pair.srv_tx(now)?;
                            pair.cli_rx(now + 1, 2, &d);
                            let (a, _) = pair.cli_tx(now + 1)?;
                            pair.srv_rx(now + 2, 0, &a);
                            let ss = pair.srv_snapshot();
                            let cs = pair.cli_snapshot();
                            if ss.cwnd < cwnd_at_hs {
                                ecn_cuts_total = ecn_cuts_total.saturating_add(1);
                            }
                            if has_early_ce_delivered && ecn_cuts_at_hs >= 1 && ss.cwnd < cwnd_at_hs {
                                viol_clean_data_double_cut_or_diverge = true;
                            }
                            if hs_ack_mode == Some(HsAckModeD::Natural) && ss.s_cep != cs.r_cep {
                                viol_clean_data_double_cut_or_diverge = true;
                            }
                        }
                        PostHsActionD::CleanDataPlusFin => {
                            post_hs_stage = 2;
                            saw_clean_post_hs_data_plus_fin = true;
                            pair.srv_write(&[0x55; 500]);
                            pair.srv_shutdown();
                            let (df, _) = pair.srv_tx(now)?;
                            let parsed = wire::parse(pair.srv_ip(), &df).unwrap();
                            assert!(
                                parsed.header.flags & wire::FIN != 0 && parsed.payload.len() == 500,
                                "expected coalesced 500B Data+FIN segment"
                            );
                            pair.cli_rx(now + 1, 2, &df);
                            let (a, _) = pair.cli_tx(now + 1)?;
                            pair.srv_rx(now + 2, 0, &a);
                            let ss = pair.srv_snapshot();
                            if ss.cwnd < cwnd_at_hs {
                                ecn_cuts_total = ecn_cuts_total.saturating_add(1);
                            }
                            if has_early_ce_delivered && ecn_cuts_at_hs >= 1 && ss.cwnd < cwnd_at_hs {
                                viol_clean_data_plus_fin_double_cut = true;
                            }
                        }
                        PostHsActionD::NewCeData => {
                            post_hs_stage = 2;
                            pair.srv_write(&[0x88; 1000]);
                            let (d, _) = pair.srv_tx(now)?;
                            pair.cli_rx(now + 1, 3, &d);
                            let (a, _) = pair.cli_tx(now + 1)?;
                            pair.srv_rx(now + 2, 0, &a);
                            let ss = pair.srv_snapshot();
                            if ss.cwnd < cwnd_at_hs {
                                ecn_cuts_total = ecn_cuts_total.saturating_add(1);
                            } else {
                                viol_new_ce_swallowed = true;
                            }
                        }
                        PostHsActionD::NewCeDataPlusFin => {
                            post_hs_stage = 2;
                            pair.srv_write(&[0x89; 500]);
                            pair.srv_shutdown();
                            let (df, _) = pair.srv_tx(now)?;
                            let parsed = wire::parse(pair.srv_ip(), &df).unwrap();
                            assert!(
                                parsed.header.flags & wire::FIN != 0 && parsed.payload.len() == 500,
                                "expected coalesced 500B Data+FIN segment"
                            );
                            pair.cli_rx(now + 1, 3, &df);
                            let (a, _) = pair.cli_tx(now + 1)?;
                            pair.srv_rx(now + 2, 0, &a);
                            let ss = pair.srv_snapshot();
                            if ss.cwnd < cwnd_at_hs {
                                ecn_cuts_total = ecn_cuts_total.saturating_add(1);
                            } else {
                                viol_new_ce_swallowed = true;
                            }
                        }
                        PostHsActionD::NewCePureFin => {
                            post_hs_stage = 2;
                            saw_new_post_hs_ce_pure_fin = true;
                            pair.srv_write(&[0x99; 1000]);
                            let (d, _) = pair.srv_tx(now)?;
                            pair.srv_shutdown();
                            let (f, _) = pair.srv_tx(now)?;
                            pair.cli_rx(now + 1, 2, &d);
                            pair.cli_rx(now + 2, 3, &f);
                            let (a, _) = pair.cli_tx(now + 2)?;
                            pair.srv_rx(now + 3, 0, &a);
                            let ss = pair.srv_snapshot();
                            if ss.cwnd < cwnd_at_hs {
                                ecn_cuts_total = ecn_cuts_total.saturating_add(1);
                            } else {
                                viol_new_ce_swallowed = true;
                            }
                        }
                        PostHsActionD::SendFlightAndLoseOooCeAck => {
                            post_hs_stage = 1;
                            // Send 3x500B (= 1500B <= 2*MSS min cwnd after an early CE cut!)
                            // so the 3-segment flight transmits even right after an early cut.
                            post_hs_flight.clear();
                            for fill in [0x66u8, 0x67, 0x68] {
                                assert_eq!(pair.srv_write(&[fill; 500]), 500);
                                let (pkt, _) = pair.srv_tx(now)?;
                                post_hs_flight.push(pkt);
                            }
                            if post_hs_flight.len() != 3 {
                                return None;
                            }
                            // Deliver P2 OOO with genuinely NEW CE and LOSE its CE ACK!
                            pair.cli_rx(now + 1, 3, &post_hs_flight[2]);
                            let _lost_ce_ack = pair.cli_tx(now + 1);
                        }
                        PostHsActionD::DeliverInOrderCleanAfterLostCeAck => {
                            if post_hs_stage != 1 || post_hs_flight.len() != 3 {
                                return None;
                            }
                            post_hs_stage = 2;
                            if has_early_ce_delivered {
                                saw_lost_post_hs_ce_ack_then_clean = true;
                            }
                            let mut any_cut = false;
                            // Deliver P0 clean (advancing ACK with EE0B-only, P1 still a gap!).
                            pair.cli_rx(now + 1, 2, &post_hs_flight[0]);
                            if let Some((a0, _)) = pair.cli_tx(now + 1) {
                                pair.srv_rx(now + 2, 0, &a0);
                                if pair.srv_snapshot().cwnd < cwnd_at_hs {
                                    any_cut = true;
                                }
                            }
                            // Deliver P1 clean (fills gap over P0..P2).
                            pair.cli_rx(now + 3, 2, &post_hs_flight[1]);
                            if let Some((a1, _)) = pair.cli_tx(now + 3) {
                                pair.srv_rx(now + 4, 0, &a1);
                                if pair.srv_snapshot().cwnd < cwnd_at_hs {
                                    any_cut = true;
                                }
                            }
                            if any_cut {
                                ecn_cuts_total = ecn_cuts_total.saturating_add(1);
                            } else {
                                viol_new_ce_swallowed = true;
                            }
                        }
                    }
                }
            }
        }

        let cli_ip = pair.cli_ip();
        let pending_key = pending_cli_ack
            .as_ref()
            .map(|(p, r)| wire_pkt_key(cli_ip, p, *r));

        Some(ObsL4D {
            sack,
            early_specs,
            delivered_mask,
            dup_synack,
            lost_ack3,
            dup_early_done,
            hs_completed,
            hs_ack_mode,
            is_table4_note1_ace0,
            early_settled_at_hs,
            has_early_ce_delivered,
            cli: pair.cli_snapshot().into(),
            srv: pair.srv_snapshot().into(),
            pending_cli_ack: pending_key,
            cwnd_init,
            cwnd_at_hs,
            ecn_cuts_at_hs,
            ecn_cuts_total,
            post_hs_stage,
            post_hs_probe,
            viol_table4_ace0,
            viol_false_bleach_or_double_count,
            viol_clean_data_double_cut_or_diverge,
            viol_clean_data_plus_fin_double_cut,
            viol_new_ce_swallowed,
            saw_table4_note1_ace0,
            saw_lost_ack3_ooo_early_eceb,
            saw_dup_early_clean_ooo,
            saw_clean_post_hs_data_plus_fin,
            saw_lost_post_hs_ce_ack_then_clean,
            saw_new_post_hs_ce_pure_fin,
            saw_dup_synack_and_budget29,
        })
    }
}

impl Model for ModelL4D {
    type State = StateL4D;
    type Action = ActionL4D;

    fn init_states(&self) -> Vec<Self::State> {
        [false, true]
            .into_iter()
            .map(|sack| StateL4D {
                obs: Self::replay(sack, &[]).unwrap(),
                trace: Vec::new(),
            })
            .collect()
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        let obs = &state.obs;
        if !obs.hs_completed {
            let n = obs.early_specs.len();
            // Stage 0 (canonical POR): choose early TFO flight (0..=3 segments) before deliveries.
            if obs.delivered_mask == 0 && !obs.dup_synack && !obs.lost_ack3 && n < 3 {
                actions.push(ActionL4D::SendEarly(EarlySegSpecD::Clean100));
                actions.push(ActionL4D::SendEarly(EarlySegSpecD::Clean1000));
                actions.push(ActionL4D::SendEarly(EarlySegSpecD::Ce100));
                actions.push(ActionL4D::SendEarly(EarlySegSpecD::Ce1000));
            }
            if !obs.dup_synack && !obs.lost_ack3 && obs.delivered_mask == 0 && n <= 1 {
                actions.push(ActionL4D::DupSynAck);
            }
            if !obs.lost_ack3 && obs.delivered_mask == 0 && n >= 1 {
                actions.push(ActionL4D::LoseAck3);
            }

            // Deliver early segments in order, out-of-order, or duplicate OOO clean.
            if let Some(first_hole) = (0..n).find(|&i| (obs.delivered_mask & (1u8 << i)) == 0) {
                actions.push(ActionL4D::DeliverEarlyInOrder);
                let has_ooo_undelivered = ((first_hole + 1)..n)
                    .any(|i| (obs.delivered_mask & (1u8 << i)) == 0);
                if has_ooo_undelivered {
                    actions.push(ActionL4D::DeliverEarlyOoo);
                }
                let has_delivered_ooo_clean = ((first_hole + 1)..n)
                    .any(|i| (obs.delivered_mask & (1u8 << i)) != 0 && !obs.early_specs[i].is_ce());
                if !obs.dup_early_done && has_delivered_ooo_clean {
                    actions.push(ActionL4D::DeliverDupEarlyClean);
                }
            }

            // Complete handshake whenever an ACK is available (pure 3rd-leg ACK or post-loss ACK).
            let full_mask = (1u8 << n) - 1;
            let can_hs = !obs.lost_ack3 || obs.pending_cli_ack.is_some();
            if can_hs {
                actions.push(ActionL4D::DeliverHsAck(HsAckModeD::Natural));
                if !obs.dup_early_done && (obs.delivered_mask == full_mask || obs.delivered_mask == 0) {
                    actions.push(ActionL4D::DeliverHsAck(HsAckModeD::StripOpt));
                    if !obs.lost_ack3 {
                        actions.push(ActionL4D::DeliverHsAck(HsAckModeD::Budget29));
                    }
                }
            }
            return;
        }

        // Post-handshake probes (only when not bleached and early flight settled cleanly).
        if obs.srv.bleached || !obs.srv.ecn_negotiated || !obs.early_settled_at_hs {
            return;
        }
        match obs.post_hs_stage {
            0 => {
                actions.push(ActionL4D::PostHs(PostHsActionD::CleanData));
                actions.push(ActionL4D::PostHs(PostHsActionD::CleanDataPlusFin));
                actions.push(ActionL4D::PostHs(PostHsActionD::NewCeData));
                actions.push(ActionL4D::PostHs(PostHsActionD::NewCeDataPlusFin));
                actions.push(ActionL4D::PostHs(PostHsActionD::NewCePureFin));
                actions.push(ActionL4D::PostHs(PostHsActionD::SendFlightAndLoseOooCeAck));
            }
            1 => {
                actions.push(ActionL4D::PostHs(
                    PostHsActionD::DeliverInOrderCleanAfterLostCeAck,
                ));
            }
            _ => {}
        }
    }

    fn next_state(&self, state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut trace = state.trace.clone();
        trace.push(action);
        let obs = Self::replay(state.obs.sack, &trace)?;
        Some(StateL4D { obs, trace })
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("table4_note1_ace0_mandatory_fallback", |_, st: &StateL4D| {
                !st.obs.viol_table4_ace0
            }),
            Property::always(
                "valid_tfo_no_false_bleach_or_s_cep_double_count",
                |_, st: &StateL4D| !st.obs.viol_false_bleach_or_double_count,
            ),
            Property::always(
                "clean_post_hs_data_no_spurious_second_cut",
                |_, st: &StateL4D| !st.obs.viol_clean_data_double_cut_or_diverge,
            ),
            Property::always(
                "clean_post_hs_data_plus_fin_no_spurious_second_cut",
                |_, st: &StateL4D| {
                    !(!st.obs.dup_early_done && st.obs.viol_clean_data_plus_fin_double_cut)
                },
            ),
            Property::always("new_post_hs_ce_never_swallowed", |_, st: &StateL4D| {
                !st.obs.viol_new_ce_swallowed
            }),
            Property::sometimes("reached_table4_note1_ace0_fallback", |_, st: &StateL4D| {
                st.obs.saw_table4_note1_ace0
            }),
            Property::sometimes("reached_lost_ack3_ooo_early_eceb", |_, st: &StateL4D| {
                st.obs.saw_lost_ack3_ooo_early_eceb
            }),
            Property::sometimes("reached_dup_early_clean_ooo", |_, st: &StateL4D| {
                st.obs.saw_dup_early_clean_ooo
            }),
            Property::sometimes("reached_clean_post_hs_data_plus_fin", |_, st: &StateL4D| {
                st.obs.saw_clean_post_hs_data_plus_fin
            }),
            Property::sometimes(
                "reached_lost_post_hs_ce_ack_then_clean",
                |_, st: &StateL4D| st.obs.saw_lost_post_hs_ce_ack_then_clean,
            ),
            Property::sometimes("reached_new_post_hs_ce_pure_fin", |_, st: &StateL4D| {
                st.obs.saw_new_post_hs_ce_pure_fin
            }),
            Property::sometimes("reached_dup_synack_and_budget29", |_, st: &StateL4D| {
                st.obs.saw_dup_synack_and_budget29
            }),
        ]
    }
}

/// L4 BFS D (`stateright::Model` Replay-BFS over real `Connection` TFO handshakes):
/// Explores `DupSynAck`, `LoseAck3`, early clean/CE/OOO/duplicate segments, `Natural`/`StripOpt`/
/// `Budget29` handshake ACK delivery, RFC 9768 Table 4 Note 1 (`ACE == 0b000`), and post-handshake
/// clean, `Data+FIN`, pure-FIN, and lost-CE-ACK reconciliation.
#[test]
fn stateright_l4_d_tfo_early_response_handshake_and_reconciliation() {
    let checker = ModelL4D
        .checker()
        .threads(num_threads())
        .spawn_bfs()
        .join();
    eprintln!(
        "L4 BFS D (TFO Early-Response Handshake & Reconciliation Real-Connection Replay-BFS): unique_states={} total_states={}",
        checker.unique_state_count(),
        checker.state_count()
    );
    report_and_assert_checker_with_summary(&checker, "L4 BFS D", |st| {
        format!(
            "sack={} early={:?} lost_ack3={} dup_early={} mode={:?} srv.s_cep={} cli.r_cep={} bleached={} ecn_neg={} cwnd={}/{} cuts={}/{}",
            st.obs.sack,
            st.obs.early_specs,
            st.obs.lost_ack3,
            st.obs.dup_early_done,
            st.obs.hs_ack_mode,
            st.obs.srv.s_cep,
            st.obs.cli.r_cep,
            st.obs.srv.bleached,
            st.obs.srv.ecn_negotiated,
            st.obs.srv.cwnd,
            st.obs.cwnd_at_hs,
            st.obs.ecn_cuts_at_hs,
            st.obs.ecn_cuts_total
        )
    });
}

/// Deterministic differential test (`gso_batch_commit_equals_per_segment_commit`):
/// Delivering the EXACT SAME wire segments via public GSO batch commit
/// (`accept_transmit_group` / `offer_fresh_transmit_group`) vs per-segment commit
/// (`accept_transmit` / `poll_transmit`) MUST yield identical `(cwnd, ssthresh, ecn_reductions,
/// ecn_response, wire_ace)`!
#[test]
fn differential_gso_batch_commit_equals_per_segment_commit() {
    let mut violations = Vec::new();
    let limits = TransmitGroupLimits {
        max_bytes: 16_384,
        max_segments: 16,
        allow_psh: true,
        allow_cwr: false,
        allow_options: true,
    };

    // Helper: drain reserved output as ONE GSO batch (`accept_transmit_group`) vs per-segment (`accept_transmit`).
    let drain_reserved = |ep: &mut Endpoint,
                          id: ConnectionId,
                          now: u64,
                          use_group: bool|
     -> Vec<(IpMetadata, u8, Vec<u8>)> {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        let mut gso_used = false;
        while let (poll, Some(att)) = ep.poll_reserved_transmit_for(now, id, &mut buf, 8).unwrap() {
            if use_group
                && ep.transmit_segmentation(att).is_some()
                && let Some(grp) = ep.prepare_transmit_group(att, limits).unwrap()
            {
                let view = ep.transmit_group(grp).unwrap();
                let mut payload = Vec::with_capacity(view.payload_len);
                ep.with_transmit_group_parts(grp, |parts| {
                    for part in parts {
                        payload.extend_from_slice(part.bytes());
                    }
                })
                .unwrap();
                for pkt in segment_tso_wire_packets(&view, &payload) {
                    out.push((view.packet.ip, view.packet.ecn, pkt));
                }
                assert!(ep.accept_transmit_group(now, grp).unwrap());
                gso_used = true;
            } else {
                let pkt = poll.packet.unwrap();
                out.push((pkt.ip, pkt.ecn, buf[..pkt.len].to_vec()));
                assert!(ep.accept_transmit(now, att).unwrap());
            }
        }
        if use_group {
            assert!(gso_used, "expected public GSO batch commit path to fire");
        }
        out
    };

    // 5A. Established bulk GSO (`offer_fresh_transmit_group` vs `poll_transmit`) on 8x1000B CE.
    {
        let cfg = ConnectionConfig {
            mss: 1000,
            congestion_algorithm: CongestionAlgorithm::Cubic,
            initial_window: InitialWindow::Iw10,
            ..accecn_base_cfg()
        };
        let (mut cli_g, mut srv_g, cid_g, sid_g) = make_ep_pair(cfg.clone(), cfg.clone());
        let (mut cli_s, mut srv_s, cid_s, sid_s) = make_ep_pair(cfg.clone(), cfg);
        // Drain client's 1st data segment (carrying RFC 9768 §3.2.3.2.1 AccECN option) on both
        // pairs so subsequent writes exercise pure GSO vs scalar equality.
        for (cli, srv, cid, sid) in [
            (&mut cli_g, &mut srv_g, cid_g, sid_g),
            (&mut cli_s, &mut srv_s, cid_s, sid_s),
        ] {
            cli.write(cid, b"init").unwrap();
            let p0 = ep_tx_one(cli, 5).unwrap();
            assert!(wire::parse(p0.0, &p0.2).unwrap().options.accecn.is_some());
            srv.input_with_traffic_class(6, p0.0, p0.1, &p0.2).unwrap();
            let mut tmp = [0u8; 64];
            let _ = srv.read(sid, &mut tmp);
            if let Some(a0) = ep_tx_one(srv, 6) {
                cli.input_with_traffic_class(7, a0.0, a0.1, &a0.2).unwrap();
            }
        }
        cli_g.write(cid_g, &vec![0xaa; 8000]).unwrap();
        cli_s.write(cid_s, &vec![0xaa; 8000]).unwrap();

        let mut gbuf = [0u8; 256];
        let mut segs_g = Vec::new();
        let _ = cli_g
            .offer_fresh_transmit_group(10, cid_g, limits, &mut gbuf, 0, true, |g| {
                let view = g.view();
                let mut payload = Vec::with_capacity(view.payload_len);
                g.with_tx_parts(|parts| {
                    for p in parts {
                        payload.extend_from_slice(p.bytes());
                    }
                });
                for pkt in segment_tso_wire_packets(&view, &payload) {
                    segs_g.push((view.packet.ip, view.packet.ecn, pkt));
                }
                Some(PhysicalReceipt {
                    ip_packet_len: (20 + g.header_len() + g.payload_len()) as u32,
                    dont_fragment: true,
                })
            })
            .unwrap();
        let mut segs_s = Vec::new();
        while let Some(p) = ep_tx_one(&mut cli_s, 10) {
            segs_s.push(p);
        }
        assert_eq!(segs_g.len(), 8);
        assert_eq!(segs_g, segs_s, "5A: GSO and per-segment must produce identical wire packets");

        let mut ack_g = None;
        let mut ack_s = None;
        let mut sink = [0u8; 16_384];
        for i in 0..8 {
            srv_g.input_with_traffic_class(11 + i as u64, segs_g[i].0, 3, &segs_g[i].2).unwrap();
            let _ = srv_g.read(sid_g, &mut sink);
            ack_g = ep_tx_one(&mut srv_g, 11 + i as u64);

            srv_s.input_with_traffic_class(11 + i as u64, segs_s[i].0, 3, &segs_s[i].2).unwrap();
            let _ = srv_s.read(sid_s, &mut sink);
            ack_s = ep_tx_one(&mut srv_s, 11 + i as u64);
        }
        let ag = ack_g.unwrap();
        let as_ = ack_s.unwrap();
        cli_g.input_with_traffic_class(25, ag.0, ag.1, &ag.2).unwrap();
        cli_s.input_with_traffic_class(25, as_.0, as_.1, &as_.2).unwrap();
        let ig = cli_g.transport_info(cid_g).unwrap();
        let is = cli_s.transport_info(cid_s).unwrap();
        if (ig.cwnd, ig.ssthresh, ig.ecn_response) != (is.cwnd, is.ssthresh, is.ecn_response) {
            violations.push(format!(
                "5A-established-8xCE: GSO (cwnd={}, ssthresh={}, ecn_resp={}) != scalar (cwnd={}, ssthresh={}, ecn_resp={})",
                ig.cwnd, ig.ssthresh, ig.ecn_response, is.cwnd, is.ssthresh, is.ecn_response
            ));
        }
    }

    // 5B. TFO `ServerSynRcvd` early response: 2x1000B (1 clean + 1 CE) committed via public
    //     reserved GSO batch (`accept_transmit_group`) vs per-segment (`accept_transmit`),
    //     followed by `ack3` and a post-handshake clean 1000B + CE FIN!
    {
        let cli_cfg = ConnectionConfig {
            mss: 1000,
            congestion_algorithm: CongestionAlgorithm::Cubic,
            initial_window: InitialWindow::Iw10,
            ..accecn_base_cfg()
        };
        let srv_cfg = ConnectionConfig {
            fast_open_early_response: true,
            ..cli_cfg.clone()
        };
        let (mut cli_g, mut srv_g, _cid_g, sid_g, sa_g) =
            make_ep_tfo_early_pair(cli_cfg.clone(), srv_cfg.clone(), true);
        let (mut cli_s, mut srv_s, _cid_s, sid_s, sa_s) =
            make_ep_tfo_early_pair(cli_cfg, srv_cfg, false);

        cli_g.input_with_traffic_class(23, sa_g.0, 0, &sa_g.1).unwrap();
        cli_s.input_with_traffic_class(23, sa_s.0, 0, &sa_s.1).unwrap();

        srv_g.write(sid_g, &vec![0x44; 2000]).unwrap();
        srv_s.write(sid_s, &vec![0x44; 2000]).unwrap();
        let batch_g = drain_reserved(&mut srv_g, sid_g, 24, true);
        let batch_s = drain_reserved(&mut srv_s, sid_s, 24, false);
        assert_eq!(batch_g.len(), 2);
        assert_eq!(batch_s.len(), 2);
        for i in 0..2 {
            let pg = wire::parse(batch_g[i].0, &batch_g[i].2).unwrap();
            let ps = wire::parse(batch_s[i].0, &batch_s[i].2).unwrap();
            assert_eq!(pg.payload, ps.payload);
            assert_eq!(batch_g[i].1, batch_s[i].1);
        }
        cli_g.input_with_traffic_class(25, batch_g[0].0, 2, &batch_g[0].2).unwrap();
        cli_g.input_with_traffic_class(26, batch_g[1].0, 3, &batch_g[1].2).unwrap();
        cli_s.input_with_traffic_class(25, batch_s[0].0, 2, &batch_s[0].2).unwrap();
        cli_s.input_with_traffic_class(26, batch_s[1].0, 3, &batch_s[1].2).unwrap();

        let ack3_g = ep_tx_one(&mut cli_g, 27).unwrap();
        let ack3_s = ep_tx_one(&mut cli_s, 27).unwrap();
        let mut cuts_g = 0usize;
        let mut cuts_s = 0usize;
        let prev_g = srv_g.transport_info(sid_g).unwrap().cwnd;
        let prev_s = srv_s.transport_info(sid_s).unwrap().cwnd;
        srv_g.input_with_traffic_class(28, ack3_g.0, 0, &ack3_g.2).unwrap();
        srv_s.input_with_traffic_class(28, ack3_s.0, 0, &ack3_s.2).unwrap();
        let mid_g = srv_g.transport_info(sid_g).unwrap().cwnd;
        let mid_s = srv_s.transport_info(sid_s).unwrap().cwnd;
        if mid_g < prev_g {
            cuts_g += 1;
        }
        if mid_s < prev_s {
            cuts_s += 1;
        }

        // Post-handshake 1000B clean + separate 0B CE FIN delivered back-to-back.
        srv_g.write(sid_g, &vec![0x55; 1000]).unwrap();
        srv_s.write(sid_s, &vec![0x55; 1000]).unwrap();
        let p_g = drain_reserved(&mut srv_g, sid_g, 40, false);
        let p_s = drain_reserved(&mut srv_s, sid_s, 40, false);
        srv_g.shutdown(sid_g).unwrap();
        srv_s.shutdown(sid_s).unwrap();
        let f_g = drain_reserved(&mut srv_g, sid_g, 40, false);
        let f_s = drain_reserved(&mut srv_s, sid_s, 40, false);
        cli_g.input_with_traffic_class(41, p_g[0].0, 2, &p_g[0].2).unwrap();
        cli_g.input_with_traffic_class(42, f_g[0].0, 3, &f_g[0].2).unwrap();
        let ack4_g = ep_tx_one(&mut cli_g, 42).unwrap();
        cli_s.input_with_traffic_class(41, p_s[0].0, 2, &p_s[0].2).unwrap();
        cli_s.input_with_traffic_class(42, f_s[0].0, 3, &f_s[0].2).unwrap();
        let ack4_s = ep_tx_one(&mut cli_s, 42).unwrap();

        srv_g.input_with_traffic_class(43, ack4_g.0, 0, &ack4_g.2).unwrap();
        srv_s.input_with_traffic_class(43, ack4_s.0, 0, &ack4_s.2).unwrap();
        let end_g = srv_g.transport_info(sid_g).unwrap();
        let end_s = srv_s.transport_info(sid_s).unwrap();
        if end_g.cwnd < mid_g {
            cuts_g += 1;
        }
        if end_s.cwnd < mid_s {
            cuts_s += 1;
        }
        if (end_g.cwnd, end_g.ssthresh, cuts_g) != (end_s.cwnd, end_s.ssthresh, cuts_s) {
            violations.push(format!(
                "5B-tfo-early-2x1000-gso-vs-scalar: GSO (cwnd={}, ssthresh={}, cuts={}) != scalar (cwnd={}, ssthresh={}, cuts={})",
                end_g.cwnd, end_g.ssthresh, cuts_g, end_s.cwnd, end_s.ssthresh, cuts_s
            ));
        }
    }

    // 5C. Established reserved GSO (`accept_transmit_group`) vs per-segment (`accept_transmit`)
    //     after clean 1000B + `lower_mss(800)` + 8x800B CE (and 8x1000B clean contrast).
    {
        let cfg = ConnectionConfig {
            mss: 1000,
            congestion_algorithm: CongestionAlgorithm::Cubic,
            initial_window: InitialWindow::Iw10,
            ..accecn_base_cfg()
        };
        let (mut cli_g, mut srv_g, cid_g, sid_g) = make_ep_pair(cfg.clone(), cfg.clone());
        let (mut cli_s, mut srv_s, cid_s, sid_s) = make_ep_pair(cfg.clone(), cfg);
        for (cli, srv, cid, sid) in [
            (&mut cli_g, &mut srv_g, cid_g, sid_g),
            (&mut cli_s, &mut srv_s, cid_s, sid_s),
        ] {
            cli.write(cid, b"init").unwrap();
            let p0 = ep_tx_one(cli, 5).unwrap();
            srv.input_with_traffic_class(6, p0.0, p0.1, &p0.2).unwrap();
            let mut tmp = [0u8; 64];
            let _ = srv.read(sid, &mut tmp);
            if let Some(a0) = ep_tx_one(srv, 6) {
                cli.input_with_traffic_class(7, a0.0, a0.1, &a0.2).unwrap();
            }
        }
        cli_g
            .enable_output_reservations_with_gso(
                2,
                GsoLimits {
                    max_bytes: 16_384,
                    max_segments: 16,
                },
            )
            .unwrap();
        cli_s.enable_output_reservations().unwrap();

        cli_g.write(cid_g, &vec![0xab; 8000]).unwrap();
        cli_s.write(cid_s, &vec![0xab; 8000]).unwrap();
        let segs_g = drain_reserved(&mut cli_g, cid_g, 10, true);
        let segs_s = drain_reserved(&mut cli_s, cid_s, 10, false);
        assert_eq!(segs_g.len(), 8);
        assert_eq!(segs_g, segs_s);
        let mut ack_g = None;
        let mut ack_s = None;
        let mut sink = [0u8; 16_384];
        for i in 0..8 {
            srv_g.input_with_traffic_class(11 + i as u64, segs_g[i].0, 3, &segs_g[i].2).unwrap();
            let _ = srv_g.read(sid_g, &mut sink);
            ack_g = ep_tx_one(&mut srv_g, 11 + i as u64);

            srv_s.input_with_traffic_class(11 + i as u64, segs_s[i].0, 3, &segs_s[i].2).unwrap();
            let _ = srv_s.read(sid_s, &mut sink);
            ack_s = ep_tx_one(&mut srv_s, 11 + i as u64);
        }
        let ag = ack_g.unwrap();
        let as_ = ack_s.unwrap();
        cli_g.input_with_traffic_class(25, ag.0, ag.1, &ag.2).unwrap();
        cli_s.input_with_traffic_class(25, as_.0, as_.1, &as_.2).unwrap();
        let ig = cli_g.transport_info(cid_g).unwrap();
        let is = cli_s.transport_info(cid_s).unwrap();
        if (ig.cwnd, ig.ssthresh, ig.ecn_response) != (is.cwnd, is.ssthresh, is.ecn_response) {
            violations.push(format!(
                "5C-established-reserved-gso-vs-scalar: GSO (cwnd={}, ssthresh={}, ecn_resp={}) != scalar (cwnd={}, ssthresh={}, ecn_resp={})",
                ig.cwnd, ig.ssthresh, ig.ecn_response, is.cwnd, is.ssthresh, is.ecn_response
            ));
        }
    }

    assert!(
        violations.is_empty(),
        "Invariant 5 (`gso_batch_commit_equals_per_segment_commit`) found {} violation(s):\n  {}",
        violations.len(),
        violations.join("\n  ")
    );
}

#[test]
fn stateright_model3a_established_reordering_clean_ooo_and_delayed_eceb() {
    let checker = Model3a {
        bug_mode: LegacyBugMode::Fixed,
        max_steps: 6,
        include_r8_modes: true,
    }
    .checker()
    .threads(num_threads())
    .spawn_bfs()
    .join();
    eprintln!(
        "Legacy L3 kernel Model #3a (Established Reordering / SACK+RTO / Reverse Data / Idle TS+u24): unique_states={} total_states={}",
        checker.unique_state_count(),
        checker.state_count()
    );
    report_and_assert_checker(&checker, "Legacy L3 Model #3a");
}

#[test]
fn stateright_model3b_eight_ce_wrap_all_option_modes() {
    let checker = Model3b
        .checker()
        .threads(num_threads())
        .spawn_bfs()
        .join();
    eprintln!(
        "Legacy L3 kernel Model #3b (8x/9x CE Wrap All Option Modes + Multi-Round Explorer): unique_states={} total_states={}",
        checker.unique_state_count(),
        checker.state_count()
    );
    report_and_assert_checker(&checker, "Legacy L3 Model #3b");
}

#[test]
fn stateright_model3c_syn_rcvd_table4_handshake() {
    let checker = Model3c
        .checker()
        .threads(num_threads())
        .spawn_bfs()
        .join();
    eprintln!(
        "Legacy L3 kernel Model #3c (SYN-RCVD Table 4 + General TFO Handshake Explorer): unique_states={} total_states={}",
        checker.unique_state_count(),
        checker.state_count()
    );
    report_and_assert_checker(&checker, "Legacy L3 Model #3c");
}

/// Deterministic targeted + 256-seed randomized two-`Connection` differential oracle
/// (honestly labeled as a differential/randomized test, not a BFS model).
#[test]
fn differential_real_connection_adversarial_oracle() {
    verify_real_conn_all_round8_scenarios();
    let seeds = 256u64;
    let mut violations = Vec::new();
    for seed in 1..=seeds {
        // Odd seeds: zero option stripping (enforces EXACT s_cep == r_cep!);
        // Even seeds: adversarial option stripping permitted.
        let allow_strip = (seed & 1) == 0;
        if let Err(err) = run_randomized_real_conn_differential_trace(seed, allow_strip) {
            violations.push(err);
        }
    }
    assert!(
        violations.is_empty(),
        "Model #3d found {} violation(s) across {seeds} randomized traces:\n  {}",
        violations.len(),
        violations.join("\n  ")
    );
    eprintln!(
        "Model #3d (Real-Connection AccECN Adversarial Oracle): 9/9 targeted Round-8 checks + {seeds} randomized two-connection differential traces passed"
    );
}

#[test]
fn stateright_model3_negative_catches_legacy_bug8_and_bug10() {
    let bug8_checker = Model3a {
        bug_mode: LegacyBugMode::LegacyBug8SkipUnchangedOptFilter,
        max_steps: 4,
        include_r8_modes: false,
    }
    .checker()
    .threads(num_threads())
    .spawn_bfs()
    .join();
    let bug8_ce = bug8_checker.discovery("reordered_dup_ack_never_inflates_s_cep");
    assert!(
        bug8_ce.is_some(),
        "negative test MUST find a counterexample for legacy Bug #8"
    );
    eprintln!(
        "Negative Bug #8 counterexample depth={}",
        bug8_ce.unwrap().into_actions().len()
    );

    let bug10_checker = Model3a {
        bug_mode: LegacyBugMode::LegacyBug10BrittleCebPriorMax,
        max_steps: 5,
        include_r8_modes: false,
    }
    .checker()
    .threads(num_threads())
    .spawn_bfs()
    .join();
    let bug10_ce = bug10_checker.discovery("delayed_eceb_never_double_counts_ce");
    assert!(
        bug10_ce.is_some(),
        "negative test MUST find a counterexample for legacy Bug #10"
    );
    eprintln!(
        "Negative Bug #10 counterexample depth={}",
        bug10_ce.unwrap().into_actions().len()
    );
}

// =============================================================================
// L4 BFS E: RFC 9768 Handshake Retx Fallback, Conflict RST, CE SYN/ACK Cap,
//           SACK-Free ACK-of-ACKs, Client First-Data Option + Retx Fallback,
//           Non-Zero Initial Option Baseline, and ECEB-without-ACE Mangling
//           (Real-`Connection` Replay-BFS)
// =============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum ScenarioL4E {
    /// Client SYN timeout fallback (§3.1.4.1 #1-#3) + Server (0,0,0) SYN ECT disable (§3.1.5 #15).
    ClientSynFallback,
    /// Server SYN/ACK timeout fallback (§3.2.3.2.2 #1-#2) + Client repeated CE SYN/ACK cap (§3.2.2.2 #4).
    ServerSynAckFallbackAndCeCap,
    /// Handshake Classic vs AccECN conflict RST (§3.1.5 #5, #6).
    HandshakeConflictRst,
    /// Client first data segment AccECN option + lost first-data retx fallback + SACK-free ACK-of-ACKs
    /// (§3.2.3.2.1 #5, §3.2.3.2.2 #5, §3.2.2.5.1 #8).
    FirstDataOptAndAckOfAcks,
    /// Custom non-zero initial option baseline (§3.2.3.2.4 #4) + feedback mangling (§3.2.3.2.5 #2).
    InitBaselineAndFeedbackMangling,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum ActionL4E {
    Step1,
    Step2,
    Step3,
    AltBranch,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ObsL4E {
    scenario: ScenarioL4E,
    step: u8,
    alt: bool,
    cli: ConnObs,
    srv: ConnObs,
    syn_retx1_ace: u8,
    syn_retx2_ace: u8,
    syn_same_isn: bool,
    srv_ect_after_plain_syn: u8,
    synack_retx1_has_opt: bool,
    synack_retx1_ace: u8,
    synack_retx2_ace: u8,
    srv_ect_after_plain_synack: u8,
    cli_r_cep_after_2_ce_synacks: u64,
    conflict_rst_emitted: bool,
    first_data_has_opt: bool,
    first_data_retx_has_opt: bool,
    ack_of_acks_has_sack: bool,
    ack_of_acks_emitted: bool,
    custom_init_accepted: bool,
    zero_init_disabled: bool,
    mangled_disabled_ect: bool,
    mangled_next_ecn: u8,
    mangled_s_cep: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct StateL4E {
    obs: ObsL4E,
    trace: Vec<ActionL4E>,
}

struct ModelL4E;

impl ModelL4E {
    fn replay(scenario: ScenarioL4E, trace: &[ActionL4E]) -> Option<ObsL4E> {
        let cfg = ConnectionConfig {
            mss: 1000,
            nagle: false,
            delayed_ack_us: 0,
            ecn: true,
            ecn_initiate: true,
            accecn: true,
            sack: true,
            timestamps: false,
            initial_window: InitialWindow::Iw10,
            ..ConnectionConfig::default()
        };
        let mut obs = ObsL4E {
            scenario,
            step: trace.len() as u8,
            alt: false,
            cli: ConnObs {
                state_tag: state_tag(State::Closed),
                is_accecn: false,
                r_cep: 0,
                s_cep: 0,
                s_cep_at_ceb: 0,
                r_e0b: 0,
                r_ceb: 0,
                r_e1b: 0,
                s_e0b: 0,
                s_ceb: 0,
                s_e1b: 0,
                cwnd: 0,
                ssthresh: 0,
                ecn_negotiated: false,
                ecn_response: false,
                ecn_paused: false,
                snd_una: 0,
                snd_nxt: 0,
                rcv_nxt: 0,
                has_pending_report: false,
                has_sack_blocks: false,
                ack_pending: false,
                third_ack_pending: false,
                bleached: false,
            },
            srv: ConnObs {
                state_tag: state_tag(State::Closed),
                is_accecn: false,
                r_cep: 0,
                s_cep: 0,
                s_cep_at_ceb: 0,
                r_e0b: 0,
                r_ceb: 0,
                r_e1b: 0,
                s_e0b: 0,
                s_ceb: 0,
                s_e1b: 0,
                cwnd: 0,
                ssthresh: 0,
                ecn_negotiated: false,
                ecn_response: false,
                ecn_paused: false,
                snd_una: 0,
                snd_nxt: 0,
                rcv_nxt: 0,
                has_pending_report: false,
                has_sack_blocks: false,
                ack_pending: false,
                third_ack_pending: false,
                bleached: false,
            },
            syn_retx1_ace: 0xff,
            syn_retx2_ace: 0xff,
            syn_same_isn: true,
            srv_ect_after_plain_syn: 0xff,
            synack_retx1_has_opt: true,
            synack_retx1_ace: 0xff,
            synack_retx2_ace: 0xff,
            srv_ect_after_plain_synack: 0xff,
            cli_r_cep_after_2_ce_synacks: 0,
            conflict_rst_emitted: false,
            first_data_has_opt: false,
            first_data_retx_has_opt: true,
            ack_of_acks_has_sack: true,
            ack_of_acks_emitted: false,
            custom_init_accepted: false,
            zero_init_disabled: false,
            mangled_disabled_ect: false,
            mangled_next_ecn: 0xff,
            mangled_s_cep: 0,
        };

        match scenario {
            ScenarioL4E::ClientSynFallback => {
                let mut pair = AccEcnPairHarness::new(cfg.clone(), cfg, 1000, 5000, 1, None);
                let (sa1, _) = pair.srv_tx(2)?;
                let mut now = 2u64;
                let mut syn2 = Vec::new();
                for &act in trace {
                    match act {
                        ActionL4E::Step1 => {
                            let dl = pair.cli_next_deadline()?;
                            now = dl;
                            pair.cli_timeout(now);
                            let (s1, _) = pair.cli_tx(now)?;
                            let seg = wire::parse(pair.cli_ip(), &s1).unwrap();
                            obs.syn_retx1_ace = seg.header.ace();
                            obs.syn_same_isn &= seg.header.sequence == 1000;
                        }
                        ActionL4E::Step2 => {
                            let dl = pair.cli_next_deadline()?;
                            now = dl;
                            pair.cli_timeout(now);
                            let (s2, _) = pair.cli_tx(now)?;
                            let seg = wire::parse(pair.cli_ip(), &s2).unwrap();
                            obs.syn_retx2_ace = seg.header.ace();
                            obs.syn_same_isn &= seg.header.sequence == 1000;
                            syn2 = s2;
                        }
                        ActionL4E::Step3 => {
                            now += 1;
                            pair.srv_rx(now, 0, &syn2);
                            let _ = pair.srv_tx(now);
                            pair.cli_rx(now + 1, 0, &sa1);
                            let (a3, _) = pair.cli_tx(now + 1)?;
                            pair.srv_rx(now + 2, 0, &a3);
                            pair.srv_write(b"srv-data");
                            let (_, ecn) = pair.srv_tx(now + 3)?;
                            obs.srv_ect_after_plain_syn = ecn;
                        }
                        _ => return None,
                    }
                }
                obs.cli = pair.cli_snapshot().into();
                obs.srv = pair.srv_snapshot().into();
            }
            ScenarioL4E::ServerSynAckFallbackAndCeCap => {
                let mut pair = AccEcnPairHarness::new(cfg.clone(), cfg, 1000, 5000, 1, None);
                let (sa0, _) = pair.srv_tx(2)?;
                let mut now = 2u64;
                let mut sa1 = Vec::new();
                let mut sa2 = Vec::new();
                for &act in trace {
                    match act {
                        ActionL4E::Step1 => {
                            let dl = pair.srv_next_deadline()?;
                            now = dl;
                            pair.srv_timeout(now);
                            let (p, _) = pair.srv_tx(now)?;
                            let seg = wire::parse(pair.srv_ip(), &p).unwrap();
                            obs.synack_retx1_has_opt = seg.options.accecn.is_some();
                            obs.synack_retx1_ace = seg.header.ace();
                            sa1 = p;
                        }
                        ActionL4E::Step2 => {
                            let dl = pair.srv_next_deadline()?;
                            now = dl;
                            pair.srv_timeout(now);
                            let (p, _) = pair.srv_tx(now)?;
                            let seg = wire::parse(pair.srv_ip(), &p).unwrap();
                            obs.synack_retx2_ace = seg.header.ace();
                            sa2 = p;
                        }
                        ActionL4E::Step3 => {
                            // Deliver 2 CE-marked SYN/ACKs (sa0 then retransmitted sa1) to client:
                            // r_cep MUST increment from 5 to 6 AT MOST ONCE (§3.2.2.2 #4).
                            pair.cli_rx(now + 1, 3, &sa0);
                            let (a3, _) = pair.cli_tx(now + 1)?;
                            pair.cli_rx(now + 2, 3, &sa1);
                            let _ = pair.cli_tx(now + 2);
                            obs.cli_r_cep_after_2_ce_synacks = pair.cli_snapshot().r_cep;
                            // Complete server handshake and confirm server ECT disabled after (0,0,0) SYN/ACK.
                            pair.srv_rx(now + 3, 0, &a3);
                            pair.srv_write(b"srv");
                            let (_, ecn) = pair.srv_tx(now + 4)?;
                            obs.srv_ect_after_plain_synack = ecn;
                            let _ = &sa2;
                        }
                        _ => return None,
                    }
                }
                obs.cli = pair.cli_snapshot().into();
                obs.srv = pair.srv_snapshot().into();
            }
            ScenarioL4E::HandshakeConflictRst => {
                let mut pair = AccEcnPairHarness::new(cfg.clone(), cfg, 1000, 5000, 1, None);
                let _ = pair.srv_tx(2)?;
                let (cp, sp) = pair.cli_ports();
                for &act in trace {
                    match act {
                        ActionL4E::Step1 => {
                            // Server saw AccECN SYN (1,1,1); now receives Classic SYN (0,1,1) -> MUST RST (§3.1.5 #5).
                            let mut h = Header {
                                source_port: cp,
                                destination_port: sp,
                                sequence: 1000,
                                acknowledgment: 0,
                                flags: wire::SYN,
                                ae: false,
                                window: 32_768,
                                urgent_pointer: 0,
                            };
                            h.set_ace(0b011);
                            let pkt = encode_raw(pair.cli_ip(), h, &Options { mss: Some(1000), ..Options::default() }, &[]);
                            pair.srv_rx(5, 0, &pkt);
                            if let Some((rst, _)) = pair.srv_tx(5) {
                                let seg = wire::parse(pair.srv_ip(), &rst).unwrap();
                                obs.conflict_rst_emitted = (seg.header.flags & wire::RST) != 0;
                            }
                        }
                        ActionL4E::AltBranch => {
                            // Simultaneous open: client sent AccECN SYN, receives peer AccECN SYN (enters SynReceived),
                            // then receives Classic SYN/ACK (0,0,1) -> MUST RST (§3.1.5 #6).
                            obs.alt = true;
                            let mut syn_h = Header {
                                source_port: sp,
                                destination_port: cp,
                                sequence: 5000,
                                acknowledgment: 0,
                                flags: wire::SYN,
                                ae: false,
                                window: 32_768,
                                urgent_pointer: 0,
                            };
                            syn_h.set_ace(0b111);
                            let syn_pkt = encode_raw(pair.srv_ip(), syn_h, &Options { mss: Some(1000), ..Options::default() }, &[]);
                            pair.cli_rx(3, 0, &syn_pkt);
                            let _ = pair.cli_tx(3);
                            let mut sa_h = Header {
                                acknowledgment: 1001,
                                flags: wire::SYN | wire::ACK,
                                ..syn_h
                            };
                            sa_h.set_ace(0b001);
                            let sa_pkt = encode_raw(pair.srv_ip(), sa_h, &Options { mss: Some(1000), ..Options::default() }, &[]);
                            pair.cli_rx(4, 0, &sa_pkt);
                            if let Some((rst, _)) = pair.cli_tx(4) {
                                let seg = wire::parse(pair.cli_ip(), &rst).unwrap();
                                obs.conflict_rst_emitted = (seg.header.flags & wire::RST) != 0;
                            }
                        }
                        _ => return None,
                    }
                }
                obs.cli = pair.cli_snapshot().into();
                obs.srv = pair.srv_snapshot().into();
            }
            ScenarioL4E::FirstDataOptAndAckOfAcks => {
                let mut pair = AccEcnPairHarness::new(cfg.clone(), cfg, 1000, 5000, 1, None);
                let (sa, _) = pair.srv_tx(2)?;
                pair.cli_rx(3, 0, &sa);
                let (ack3, _) = pair.cli_tx(3)?;
                let mut now = 4u64;
                let mut d1 = Vec::new();
                for &act in trace {
                    match act {
                        ActionL4E::Step1 => {
                            // 3rd-leg ACK lost or delivered; client writes first data segment -> MUST carry AccECN option!
                            pair.cli_write(b"hello-accecn");
                            let (p, _) = pair.cli_tx(5)?;
                            let seg = wire::parse(pair.cli_ip(), &p).unwrap();
                            obs.first_data_has_opt = seg.options.accecn.is_some();
                            d1 = p;
                            now = 5;
                        }
                        ActionL4E::Step2 => {
                            // First data segment lost -> RTO retransmission MUST omit AccECN option (§3.2.3.2.2 #5)!
                            let dl = pair.cli_next_deadline()?;
                            now = dl;
                            pair.cli_timeout(now);
                            let (retx, _) = pair.cli_tx(now)?;
                            let seg = wire::parse(pair.cli_ip(), &retx).unwrap();
                            obs.first_data_retx_has_opt = seg.options.accecn.is_some();
                            // Deliver ack3 + retx to establish server cleanly.
                            pair.srv_rx(now + 1, 0, &ack3);
                            pair.srv_rx(now + 2, 0, &retx);
                            let _ = pair.srv_read_all();
                            if let Some((a, _)) = pair.srv_tx(now + 2) {
                                pair.cli_rx(now + 3, 0, &a);
                            }
                        }
                        ActionL4E::AltBranch => {
                            // 3rd-leg ACK was lost; deliver client's first data segment directly -> server receives AccECN option!
                            obs.alt = true;
                            pair.srv_rx(now + 1, 2, &d1);
                            let _ = pair.srv_read_all();
                            if let Some((a, _)) = pair.srv_tx(now + 1) {
                                pair.cli_rx(now + 2, 0, &a);
                            }
                        }
                        ActionL4E::Step3 => {
                            // Deliver 3 CE pure ACKs to server (no unacked/OOO data) -> ACK-of-ACKs MUST NOT carry SACK blocks!
                            let (cp, sp) = pair.cli_ports();
                            let cs = pair.cli_snapshot();
                            let mut h = Header {
                                source_port: cp,
                                destination_port: sp,
                                sequence: cs.snd_nxt,
                                acknowledgment: cs.rcv_nxt,
                                flags: ACK,
                                ae: false,
                                window: 65_535,
                                urgent_pointer: 0,
                            };
                            h.set_ace((cs.r_cep & 7) as u8);
                            let pure = encode_raw(pair.cli_ip(), h, &Options::default(), &[]);
                            for k in 0..3u64 {
                                pair.srv_rx(now + 10 + k, 3, &pure);
                            }
                            if let Some((aoa, _)) = pair.srv_tx(now + 15) {
                                let seg = wire::parse(pair.srv_ip(), &aoa).unwrap();
                                obs.ack_of_acks_emitted = true;
                                obs.ack_of_acks_has_sack = seg.options.sack_blocks.iter().any(Option::is_some);
                            }
                        }
                    }
                }
                obs.cli = pair.cli_snapshot().into();
                obs.srv = pair.srv_snapshot().into();
            }
            ScenarioL4E::InitBaselineAndFeedbackMangling => {
                let mut pair = AccEcnPairHarness::new(cfg.clone(), cfg, 1000, 5000, 1, None);
                let (cp, sp) = pair.cli_ports();
                for &act in trace {
                    match act {
                        ActionL4E::Step1 => {
                            // SYN/ACK with non-standard non-zero initial counters (EE0B=42, EE1B=99):
                            // MUST be accepted without phantom credit (§3.2.3.2.4 #4).
                            let mut sa_h = Header {
                                source_port: sp,
                                destination_port: cp,
                                sequence: 5000,
                                acknowledgment: 1001,
                                flags: wire::SYN | wire::ACK,
                                ae: false,
                                window: 32_768,
                                urgent_pointer: 0,
                            };
                            sa_h.set_ace(0b010);
                            let custom_opt = AccEcnOption::new(AccEcnOrder::Order0, 3, 42, 0, 99).unwrap();
                            let sa = encode_raw(
                                pair.srv_ip(),
                                sa_h,
                                &Options { mss: Some(1000), accecn: Some(custom_opt), ..Options::default() },
                                &[],
                            );
                            pair.cli_rx(2, 0, &sa);
                            let (a3, _) = pair.cli_tx(2)?;
                            let _ = wire::parse(pair.cli_ip(), &a3).unwrap();
                            let cs = pair.cli_snapshot();
                            obs.custom_init_accepted = cs.is_accecn && cs.s_e0b == 42 && cs.s_e1b == 99 && !cs.bleached;
                        }
                        ActionL4E::Step2 => {
                            // Send 1 ECT data segment, then receive feedback with ECEB += payload_len
                            // while ACE stays 5 (raw_d_cep == 0, < 8 ECT pkts sent) -> feedback mangling!
                            // MUST disable ECT for remainder of half-connection (§3.2.3.2.5 #2).
                            pair.cli_write(&[0x55; 500]);
                            let (d1, ecn1) = pair.cli_tx(10)?;
                            assert_eq!(ecn1, 2);
                            let d1_seg = wire::parse(pair.cli_ip(), &d1).unwrap();
                            let plen = d1_seg.payload.len() as u32;
                            let mut ack_h = Header {
                                source_port: sp,
                                destination_port: cp,
                                sequence: 5001,
                                acknowledgment: 1001 + plen,
                                flags: ACK,
                                ae: false,
                                window: 32_768,
                                urgent_pointer: 0,
                            };
                            ack_h.set_ace(5); // Mangled: ACE did NOT increment!
                            let mangled_opt = AccEcnOption::new(AccEcnOrder::Order0, 3, 42, plen, 99).unwrap();
                            let ack = encode_raw(
                                pair.srv_ip(),
                                ack_h,
                                &Options { accecn: Some(mangled_opt), ..Options::default() },
                                &[],
                            );
                            pair.cli_rx(15, 0, &ack);
                            let cs = pair.cli_snapshot();
                            obs.mangled_disabled_ect = cs.bleached;
                            obs.mangled_s_cep = cs.s_cep;
                            pair.cli_write(&[0x66; 500]);
                            let (_, ecn2) = pair.cli_tx(20)?;
                            obs.mangled_next_ecn = ecn2;
                        }
                        ActionL4E::AltBranch => {
                            // SYN/ACK with zeroed EE0B=0 -> disables AccECN options (§3.2.3.2.4 #2).
                            obs.alt = true;
                            let mut sa_h = Header {
                                source_port: sp,
                                destination_port: cp,
                                sequence: 5000,
                                acknowledgment: 1001,
                                flags: wire::SYN | wire::ACK,
                                ae: false,
                                window: 32_768,
                                urgent_pointer: 0,
                            };
                            sa_h.set_ace(0b010);
                            let zero_opt = AccEcnOption::new(AccEcnOrder::Order0, 3, 0, 0, 1).unwrap();
                            let sa = encode_raw(
                                pair.srv_ip(),
                                sa_h,
                                &Options { mss: Some(1000), accecn: Some(zero_opt), ..Options::default() },
                                &[],
                            );
                            pair.cli_rx(2, 0, &sa);
                            let (a3, _) = pair.cli_tx(2)?;
                            let a3_seg = wire::parse(pair.cli_ip(), &a3).unwrap();
                            obs.zero_init_disabled = a3_seg.options.accecn.is_none();
                        }
                        _ => return None,
                    }
                }
                obs.cli = pair.cli_snapshot().into();
                obs.srv = pair.srv_snapshot().into();
            }
        }
        Some(obs)
    }
}

impl Model for ModelL4E {
    type State = StateL4E;
    type Action = ActionL4E;

    fn init_states(&self) -> Vec<Self::State> {
        [
            ScenarioL4E::ClientSynFallback,
            ScenarioL4E::ServerSynAckFallbackAndCeCap,
            ScenarioL4E::HandshakeConflictRst,
            ScenarioL4E::FirstDataOptAndAckOfAcks,
            ScenarioL4E::InitBaselineAndFeedbackMangling,
        ]
        .into_iter()
        .map(|s| StateL4E {
            obs: Self::replay(s, &[]).unwrap(),
            trace: Vec::new(),
        })
        .collect()
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        let step = state.trace.len();
        match state.obs.scenario {
            ScenarioL4E::ClientSynFallback | ScenarioL4E::ServerSynAckFallbackAndCeCap => match step {
                0 => actions.push(ActionL4E::Step1),
                1 => actions.push(ActionL4E::Step2),
                2 => actions.push(ActionL4E::Step3),
                _ => {}
            },
            ScenarioL4E::HandshakeConflictRst => {
                if step == 0 {
                    actions.push(ActionL4E::Step1);
                    actions.push(ActionL4E::AltBranch);
                }
            }
            ScenarioL4E::FirstDataOptAndAckOfAcks => match step {
                0 => actions.push(ActionL4E::Step1),
                1 => {
                    actions.push(ActionL4E::Step2);
                    actions.push(ActionL4E::AltBranch);
                }
                2 => actions.push(ActionL4E::Step3),
                _ => {}
            },
            ScenarioL4E::InitBaselineAndFeedbackMangling => match step {
                0 => {
                    actions.push(ActionL4E::Step1);
                    actions.push(ActionL4E::AltBranch);
                }
                1 if !state.obs.alt => actions.push(ActionL4E::Step2),
                _ => {}
            },
        }
    }

    fn next_state(&self, state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut trace = state.trace.clone();
        trace.push(action);
        let obs = Self::replay(state.obs.scenario, &trace)?;
        Some(StateL4E { obs, trace })
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("syn_fallback_1st_111_2nd_000_same_isn_and_srv_no_ect", |_, st: &StateL4E| {
                let o = &st.obs;
                if o.scenario != ScenarioL4E::ClientSynFallback {
                    return true;
                }
                o.syn_same_isn
                    && (o.syn_retx1_ace == 0xff || o.syn_retx1_ace == 0b111)
                    && (o.syn_retx2_ace == 0xff || o.syn_retx2_ace == 0b000)
                    && (o.srv_ect_after_plain_syn == 0xff || (o.srv_ect_after_plain_syn == 0 && o.srv.is_accecn))
            }),
            Property::always("synack_fallback_and_ce_cap_once", |_, st: &StateL4E| {
                let o = &st.obs;
                if o.scenario != ScenarioL4E::ServerSynAckFallbackAndCeCap {
                    return true;
                }
                (o.step < 1 || (!o.synack_retx1_has_opt && o.synack_retx1_ace == 0b010))
                    && (o.step < 2 || o.synack_retx2_ace == 0b000)
                    && (o.step < 3
                        || (o.cli_r_cep_after_2_ce_synacks == 6
                            && o.srv_ect_after_plain_synack == 0
                            && o.srv.is_accecn))
            }),
            Property::always("handshake_conflict_always_rsts", |_, st: &StateL4E| {
                let o = &st.obs;
                o.scenario != ScenarioL4E::HandshakeConflictRst
                    || o.step == 0
                    || (o.conflict_rst_emitted
                        && if o.alt {
                            o.cli.state_tag == state_tag(State::Closed)
                        } else {
                            o.srv.state_tag == state_tag(State::Closed)
                        })
            }),
            Property::always("first_data_opt_retx_fallback_and_sack_free_aoa", |_, st: &StateL4E| {
                let o = &st.obs;
                if o.scenario != ScenarioL4E::FirstDataOptAndAckOfAcks {
                    return true;
                }
                (o.step < 1 || o.first_data_has_opt)
                    && (o.step < 2 || o.alt || !o.first_data_retx_has_opt)
                    && (o.step < 3 || (o.ack_of_acks_emitted && !o.ack_of_acks_has_sack))
            }),
            Property::always("init_baseline_and_feedback_mangling_disables_ect", |_, st: &StateL4E| {
                let o = &st.obs;
                if o.scenario != ScenarioL4E::InitBaselineAndFeedbackMangling {
                    return true;
                }
                if o.alt {
                    o.zero_init_disabled
                } else {
                    (o.step < 1 || o.custom_init_accepted)
                        && (o.step < 2
                            || (o.mangled_disabled_ect
                                && o.mangled_next_ecn == 0
                                && o.mangled_s_cep == 5))
                }
            }),
            Property::sometimes("reached_syn_fallback_and_srv_no_ect", |_, st: &StateL4E| {
                st.obs.scenario == ScenarioL4E::ClientSynFallback && st.obs.step == 3
            }),
            Property::sometimes("reached_synack_fallback_and_ce_cap", |_, st: &StateL4E| {
                st.obs.scenario == ScenarioL4E::ServerSynAckFallbackAndCeCap && st.obs.step == 3
            }),
            Property::sometimes("reached_syn_conflict_rst", |_, st: &StateL4E| {
                st.obs.scenario == ScenarioL4E::HandshakeConflictRst && st.obs.step == 1 && !st.obs.alt
            }),
            Property::sometimes("reached_synack_conflict_rst", |_, st: &StateL4E| {
                st.obs.scenario == ScenarioL4E::HandshakeConflictRst && st.obs.step == 1 && st.obs.alt
            }),
            Property::sometimes("reached_first_data_retx_and_aoa", |_, st: &StateL4E| {
                st.obs.scenario == ScenarioL4E::FirstDataOptAndAckOfAcks && st.obs.step == 3 && !st.obs.alt
            }),
            Property::sometimes("reached_lost_ack3_first_data_opt_delivery", |_, st: &StateL4E| {
                st.obs.scenario == ScenarioL4E::FirstDataOptAndAckOfAcks && st.obs.step == 3 && st.obs.alt
            }),
            Property::sometimes("reached_feedback_mangling_ect_disable", |_, st: &StateL4E| {
                st.obs.scenario == ScenarioL4E::InitBaselineAndFeedbackMangling && st.obs.step == 2
            }),
            Property::sometimes("reached_zeroed_init_option_disable", |_, st: &StateL4E| {
                st.obs.scenario == ScenarioL4E::InitBaselineAndFeedbackMangling && st.obs.alt && st.obs.step == 1
            }),
        ]
    }
}

#[test]
fn stateright_l4_e_handshake_fallback_first_data_opt_and_mangling() {
    let checker = ModelL4E
        .checker()
        .threads(num_threads())
        .spawn_bfs()
        .join();
    eprintln!(
        "L4 BFS E (Handshake Fallback / Conflict RST / First-Data Opt / Mangling Real-Connection Replay-BFS): unique_states={} total_states={}",
        checker.unique_state_count(),
        checker.state_count()
    );
    report_and_assert_checker_with_summary(&checker, "L4 BFS E", |st| {
        format!("scenario={:?} step={} alt={}", st.obs.scenario, st.obs.step, st.obs.alt)
    });
}

fn num_threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get().min(8))
        .unwrap_or(2)
}
