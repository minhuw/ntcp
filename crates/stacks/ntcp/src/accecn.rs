//! Lean RFC 9768 Accurate ECN (AccECN) protocol state machine.
//!
//! This module implements the Linux / RFC 9768 §3.1–§3.2.3 & Appendix A.2.1
//! AccECN receiver counters, option selection, Table 4 handshake decoding,
//! unified reordered/duplicate ACK filtering, and per-ACK / ECEB mod-8 ACE
//! wrap detection as a pure `Clone + PartialEq + Eq + Hash` state kernel.

use alloc::{boxed::Box, vec::Vec};
use core::hash::{Hash, Hasher};

use crate::{seq::Seq, wire};

/// Handshake/established phase of RFC 9768 Accurate ECN on a connection.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum AccEcnPhase {
    #[default]
    Off,
    /// Client sent AccECN SYN (ACE=0b111), awaiting SYN-ACK or simultaneous SYN.
    ClientSynSent,
    /// Server received AccECN SYN (ACE=0b111), replies Table 2 SYN-ACK and awaits Table 3 ACK.
    ServerSynRcvd,
    /// Client received AccECN SYN-ACK, must send pure Table 3 3rd-leg ACK first.
    ClientThirdAckPending,
    /// Established AccECN connection (normal 3-bit ACE counter & 24-bit byte counters).
    Established,
}

/// Locked handshake feedback mode per RFC 9768 §3.1.5 (once entered, MUST NOT switch).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum AccEcnHandshakeMode {
    #[default]
    Undecided,
    NotEcn,
    ClassicEcn,
    AccEcn,
}

/// Exact 24-bit unsigned wire byte counter (RFC 9768 §3.2.3.1), stored in 3 bytes.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct U24([u8; 3]);

impl U24 {
    #[inline]
    pub const fn new(v: u32) -> Self {
        Self([(v & 0xff) as u8, ((v >> 8) & 0xff) as u8, ((v >> 16) & 0xff) as u8])
    }

    #[inline]
    pub const fn get(self) -> u32 {
        (self.0[0] as u32) | ((self.0[1] as u32) << 8) | ((self.0[2] as u32) << 16)
    }

    #[inline]
    pub const fn wrapping_add(self, add: u32) -> Self {
        Self::new(self.get().wrapping_add(add))
    }
}

/// Compact sorted disjoint TCP sequence-range set for Not-ECT & SACK byte accounting.
#[derive(Copy, Clone, Debug)]
pub struct AccEcnSeqRanges<const N: usize> {
    len: u8,
    ranges: [(Seq, Seq); N],
}

impl<const N: usize> Default for AccEcnSeqRanges<N> {
    fn default() -> Self {
        Self {
            len: 0,
            ranges: [(Seq(0), Seq(0)); N],
        }
    }
}

impl<const N: usize> PartialEq for AccEcnSeqRanges<N> {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl<const N: usize> Eq for AccEcnSeqRanges<N> {}

impl<const N: usize> Hash for AccEcnSeqRanges<N> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.len.hash(state);
        for &(l, r) in self.as_slice() {
            l.0.hash(state);
            r.0.hash(state);
        }
    }
}

impl<const N: usize> AccEcnSeqRanges<N> {
    #[inline]
    pub(crate) fn as_slice(&self) -> &[(Seq, Seq)] {
        &self.ranges[..usize::from(self.len)]
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(crate) fn prune(&mut self, edge: Seq) {
        let len = usize::from(self.len);
        let mut out = 0usize;
        for i in 0..len {
            let (l, r) = self.ranges[i];
            if !r.after(edge) {
                continue;
            }
            let new_l = if edge.after(l) { edge } else { l };
            self.ranges[out] = (new_l, r);
            out += 1;
        }
        self.ranges[out..len].fill((Seq(0), Seq(0)));
        self.len = out as u8;
    }

    pub(crate) fn overlap(&self, start: Seq, end: Seq) -> u32 {
        if !end.after(start) {
            return 0;
        }
        let mut covered = 0u32;
        for &(l, r) in self.as_slice() {
            if !r.after(start) {
                continue;
            }
            if !end.after(l) {
                break;
            }
            let ov_l = if l.after(start) { l } else { start };
            let ov_r = if end.after(r) { r } else { end };
            if ov_r.after(ov_l) {
                covered = covered.saturating_add(ov_r.distance_from(ov_l));
            }
        }
        covered
    }

    pub(crate) fn insert(&mut self, start: Seq, end: Seq, bridge_on_full: bool) -> bool {
        if !end.after(start) {
            return true;
        }
        let len = usize::from(self.len);
        let mut first = 0usize;
        while first < len && start.after(self.ranges[first].1) {
            first += 1;
        }
        let mut last = first;
        while last < len && !self.ranges[last].0.after(end) {
            last += 1;
        }
        if first < last {
            let new_l = if start.after(self.ranges[first].0) {
                self.ranges[first].0
            } else {
                start
            };
            let new_r = if self.ranges[last - 1].1.after(end) {
                self.ranges[last - 1].1
            } else {
                end
            };
            self.ranges[first] = (new_l, new_r);
            let removed = last - first - 1;
            if removed != 0 {
                for i in (first + 1)..(len - removed) {
                    self.ranges[i] = self.ranges[i + removed];
                }
                self.ranges[(len - removed)..len].fill((Seq(0), Seq(0)));
                self.len = (len - removed) as u8;
            }
            return true;
        }
        if len < N {
            for i in (first..len).rev() {
                self.ranges[i + 1] = self.ranges[i];
            }
            self.ranges[first] = (start, end);
            self.len = (len + 1) as u8;
            return true;
        }
        if !bridge_on_full || N == 0 {
            return false;
        }
        // Full capacity: bridge across the smallest adjacent gap so `tx_not_ect` stays
        // a sound superset of transmitted Not-ECT sequence ranges.
        let merge_left = if first == 0 {
            false
        } else if first == len {
            true
        } else {
            start.distance_from(self.ranges[first - 1].1)
                <= self.ranges[first].0.distance_from(end)
        };
        if merge_left {
            self.ranges[first - 1].1 = end;
        } else {
            self.ranges[first].0 = start;
        }
        true
    }
}

/// Invoke `f(a, b)` for each maximal sub-interval of `[start, end)` not covered by sorted
/// disjoint `ranges`.
#[inline]
pub(crate) fn for_each_uncovered_seq(
    start: Seq,
    end: Seq,
    ranges: &[(Seq, Seq)],
    mut f: impl FnMut(Seq, Seq),
) {
    let mut cur = start;
    for &(rl, rr) in ranges {
        if !rr.after(cur) {
            continue;
        }
        if !end.after(rl) {
            break;
        }
        if rl.after(cur) {
            f(cur, rl);
        }
        if rr.after(cur) {
            cur = rr;
        }
        if !end.after(cur) {
            return;
        }
    }
    if end.after(cur) {
        f(cur, end);
    }
}

/// RFC 9768 Table 2 / Table 3 IP-ECN feedback encoding on SYN-ACK and 3rd-leg ACK.
//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.3
//# However, an AccECN Server implementation MUST NOT send a
//# SYN/ACK with this combination (AE,CWR,ECE) = (1,0,1).

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.1
//# +==================+================+=====================+ | IP-ECN Codepoint | ACE on Pure | r.cep of TCP Client | | on SYN/ACK | ACK of SYN/ACK | in AccECN Mode | +==================+================+=====================+ | Not-ECT | 0b010 | 5 | +------------------+----------------+---------------------+ | ECT(1) | 0b011 | 5 | +------------------+----------------+---------------------+ | ECT(0) | 0b100 | 5 | +------------------+----------------+---------------------+ | CE | 0b110 | 6 | +------------------+----------------+---------------------+ Table 3: The Encoding of the ACE Field in the ACK of the SYN-ACK to Reflect the SYN-ACK's IP-ECN Field
#[inline]
pub const fn ip_ecn_to_handshake_ace(ip_ecn: u8) -> u8 {
    match ip_ecn & 3 {
        0 => 0b010, // Not-ECT
        1 => 0b011, // ECT(1)
        2 => 0b100, // ECT(0)
        _ => 0b110, // CE
    }
}

/// Unsigned 24-bit modular forward delta (`None` when counter stepped backwards across half-space).
#[inline]
pub const fn u24_forward_delta(new: u32, old: u32) -> Option<u32> {
    let d = new.wrapping_sub(old) & 0x00ff_ffff;
    if d < (1 << 23) { Some(d) } else { None }
}

/// Input bundle for post-handshake AccECN feedback decoding (RFC 9768 §3.2.2.2 & §3.2.2.5.2).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct AccEcnFeedbackInput {
    /// Wire 3-bit ACE field `(AE, CWR, ECE)`.
    pub wire_ace: u8,
    /// Parsed AccECN TCP option if present on the arriving segment.
    pub option: Option<wire::AccEcnOption>,
    /// Effective send MSS (bytes).
    pub mss: usize,
    /// True iff `SEG.ACK >= SND.UNA`.
    pub ack_at_or_after_snd_una: bool,
    /// True iff `SEG.ACK > SND.UNA`.
    pub advancing_ack: bool,
    /// Newly acknowledged or newly SACKed ECT payload bytes on this ACK
    /// (excluding bytes recorded in `tx_not_ect`).
    pub newly_acked_ect_bytes: u32,
    /// Newly SACKed bytes on this ACK (0 when SACK is off or no new coverage).
    pub newly_sacked: u32,
    /// True if this ACK carries a D-SACK block.
    pub is_dsack: bool,
    /// True if this ACK carries any SACK blocks.
    pub carries_sack: bool,
    /// True if SACK reception is negotiated on this connection.
    pub sack_receive: bool,
    /// True if our SACK scoreboard is empty before processing this ACK.
    pub scoreboard_empty: bool,
    /// True if this ACK opened `SND.WND`.
    pub window_grew: bool,
    /// Peer TSval when TCP Timestamps are negotiated and present.
    pub tsval: Option<u32>,
    /// True if the arriving segment has 0 payload bytes.
    pub payload_empty: bool,
    /// True if the arriving segment carries `FIN`.
    pub fin: bool,
    /// True if `SEG.ACK` acknowledges our transmitted `FIN` (`ack > data_high`),
    /// which is a 0-byte packet whose CE mark increments `ACE` with `d_ceb == 0`.
    pub acked_fin: bool,
    /// Sequence flight (`SND.NXT - SND.UNA`) BEFORE processing this ACK.
    pub flight_before: u32,
    /// Remaining unacked/unsacked data flight AFTER processing this ACK.
    pub flight_after: u32,
    /// Pre-RTO SACK overflow ECT bytes credited against `newly_acked_ect_bytes` on this ACK.
    pub rto_overflow_consumed: u32,
}

/// Result of post-handshake AccECN feedback processing.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AccEcnFeedbackOutcome {
    /// True if the ACK was ignored as stale, superseded, or disabled.
    pub ignored: bool,
    /// Decoded CE-packet increment (`d_cep`).
    pub d_cep: u64,
    /// Decoded CE-byte increment (`d_ceb`) when `ECEB` was present.
    pub d_ceb: u32,
    /// True if this ACK signals new congestion requiring an ECN cwnd response
    /// (false when `d_cep` only reconciles already-reacted early TFO CE bytes).
    pub ecn_signal: bool,
}

/// Input bundle for RFC 9768 §3.2.2.1 Table 4 pure 3rd-leg handshake ACK decoding.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct AccEcnTable4Input {
    /// Wire 3-bit ACE field `(AE, CWR, ECE)`.
    pub wire_ace: u8,
    /// Parsed AccECN TCP option if present on the 3rd-leg ACK.
    pub option: Option<wire::AccEcnOption>,
    /// Effective send MSS (bytes).
    pub mss: usize,
    /// Newly acknowledged ECT payload bytes (non-zero for TFO early server responses).
    pub newly_acked_ect_bytes: u32,
    /// Remaining data flight after this ACK.
    pub flight_after: u32,
    /// Peer TSval when TCP Timestamps are negotiated and present.
    pub tsval: Option<u32>,
}

const FLAG_HS_SEEN_CLASSIC: u32 = 1 << 0;
const FLAG_HS_SEEN_ACCECN: u32 = 1 << 1;
const FLAG_SYN_CE_PENDING: u32 = 1 << 2;
const FLAG_SYN_CE_RESPONDED: u32 = 1 << 3;
const FLAG_SEND_ECT: u32 = 1 << 4;
const FLAG_BLEACHED: u32 = 1 << 5;
const FLAG_S_CEP_DISABLED: u32 = 1 << 6;
const FLAG_SYNACK_SENT: u32 = 1 << 7;
const FLAG_SIM_OPEN_SYNACK_ACK_PENDING: u32 = 1 << 8;
const FLAG_THIRD_ACK_PENDING: u32 = 1 << 9;
const FLAG_THIRD_ACK_SENT_WITH_OPT: u32 = 1 << 10;
const FLAG_THIRD_ACK_OMIT_OPT: u32 = 1 << 11;
const FLAG_SYNACK_SENT_WITH_OPT: u32 = 1 << 12;
const FLAG_SYNACK_OMIT_OPT: u32 = 1 << 13;
const FLAG_PEER_ESTABLISHED: u32 = 1 << 14;
const FLAG_SYNACK_CE_COUNTED: u32 = 1 << 15;
const FLAG_PEER_OPT_SEEN: u32 = 1 << 16;
const FLAG_RX_OPT_DISABLED: u32 = 1 << 17;
const FLAG_TX_OPT_DISABLED: u32 = 1 << 18;
const FLAG_OPT_EMITTED: u32 = 1 << 19;
const FLAG_LAST_CHANGED_ECT1: u32 = 1 << 20;
const FLAG_SUPPRESS_SACK_ONCE: u32 = 1 << 21;
const FLAG_HAS_FEEDBACK_TSVAL: u32 = 1 << 22;
const FLAG_UNCONFIRMED_CONSERVATIVE_WRAP: u32 = 1 << 23;
const SHIFT_SYN_SENT_IP_ECN: u32 = 24;
const SHIFT_SYNACK_SENT_IP_ECN: u32 = 26;
const SHIFT_PEER_HS_IP_ECN: u32 = 28;
const FLAG_HS_ACK_MATCH_ACTIVE: u32 = 1 << 30;
const FLAG_CLIENT_FIRST_DATA_OPT_PENDING: u32 = 1 << 31;
/// Packed fields in `hs_third_ack_ace` (zero size increase, `AccEcnState` stays 96 B):
/// - bits `0..=2`: 3-bit Table 3/4 handshake ACK ACE value (`0..=7`).
/// - bit `3`: `client_first_data_opt_sent` (client sent first post-handshake data segment with AccECN option).
/// - bits `4..=7`: `s_ect_pkts_since_ceb` (saturating `0..=8` ECT segments transmitted since `s_cep_at_ceb` with empty flight).
const HS_ACE_MASK: u8 = 0x07;
const EXTRA_CLIENT_FIRST_DATA_OPT_SENT: u8 = 0x08;
const EXTRA_ECT_PKTS_SHIFT: u8 = 4;
const EXTRA_ECT_PKTS_MASK: u8 = 0xf0;
/// Half of the 24-bit wire AccECN byte counter space (`2^23 = 8,388,608` bytes).
const U24_HALF_SPACE: u32 = 1 << 23;

/// Lazily allocated cold sequence-range sets for Not-ECT transmissions and
/// pre-RTO already-SACKed ranges (0 steady-state size/allocation cost).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
struct AccEcnColdRanges {
    tx_not_ect: AccEcnSeqRanges<8>,
    rto_prior_sacked: AccEcnSeqRanges<8>,
    /// Exact sorted disjoint overflow ranges when >8 disjoint pre-RTO SACKed ranges
    /// exist (zero secondary heap allocation in the common <=8 range case).
    rto_overflow_ranges: Vec<(u32, u32)>,
    /// OOM fallback ECT byte count if `rto_overflow_ranges` cannot allocate, gated on
    /// cumulative ACK advancing past `rto_overflow_min`.
    rto_overflow_ect: u32,
    rto_overflow_min: u32,
}

impl AccEcnColdRanges {
    #[inline]
    fn is_empty(&self) -> bool {
        self.tx_not_ect.is_empty()
            && self.rto_prior_sacked.is_empty()
            && self.rto_overflow_ranges.is_empty()
            && self.rto_overflow_ect == 0
    }

    fn insert_overflow_range(&mut self, start: Seq, end: Seq) -> bool {
        if !end.after(start) {
            return true;
        }
        let len = self.rto_overflow_ranges.len();
        let mut first = 0usize;
        while first < len && start.after(Seq(self.rto_overflow_ranges[first].1)) {
            first += 1;
        }
        let mut last = first;
        while last < len && !Seq(self.rto_overflow_ranges[last].0).after(end) {
            last += 1;
        }
        if first < last {
            let new_l = if start.after(Seq(self.rto_overflow_ranges[first].0)) {
                self.rto_overflow_ranges[first].0
            } else {
                start.0
            };
            let new_r = if Seq(self.rto_overflow_ranges[last - 1].1).after(end) {
                self.rto_overflow_ranges[last - 1].1
            } else {
                end.0
            };
            self.rto_overflow_ranges[first] = (new_l, new_r);
            if last - first > 1 {
                self.rto_overflow_ranges.drain((first + 1)..last);
            }
            return true;
        }
        if self.rto_overflow_ranges.try_reserve(1).is_err() {
            return false;
        }
        self.rto_overflow_ranges.insert(first, (start.0, end.0));
        true
    }

    fn prune_overflow_ranges(&mut self, edge: Seq) {
        if self.rto_overflow_ranges.is_empty() {
            return;
        }
        let mut out = 0usize;
        for i in 0..self.rto_overflow_ranges.len() {
            let (l, r) = (
                Seq(self.rto_overflow_ranges[i].0),
                Seq(self.rto_overflow_ranges[i].1),
            );
            if !r.after(edge) {
                continue;
            }
            let new_l = if edge.after(l) { edge.0 } else { l.0 };
            self.rto_overflow_ranges[out] = (new_l, r.0);
            out += 1;
        }
        self.rto_overflow_ranges.truncate(out);
        if self.rto_overflow_ranges.is_empty() {
            self.rto_overflow_ranges = Vec::new();
        }
    }

    fn for_each_uncovered_overflow(
        &self,
        start: Seq,
        end: Seq,
        mut f: impl FnMut(Seq, Seq),
    ) {
        let mut cur = start;
        for &(rl, rr) in &self.rto_overflow_ranges {
            let (rl, rr) = (Seq(rl), Seq(rr));
            if !rr.after(cur) {
                continue;
            }
            if !end.after(rl) {
                break;
            }
            if rl.after(cur) {
                f(cur, rl);
            }
            if rr.after(cur) {
                cur = rr;
            }
            if !end.after(cur) {
                return;
            }
        }
        if end.after(cur) {
            f(cur, end);
        }
    }
}

/// Cold per-connection RFC 9768 Accurate ECN state (96 B compact, `Clone + PartialEq + Eq + Hash`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AccEcnState {
    pub r_cep: u64,
    pub s_cep: u64,
    pub s_cep_at_ceb: u64,
    pub cum_ect_acked: u64,
    pub cum_opt_bytes: u64,
    /// Lazily allocated cold sequence ranges (`tx_not_ect` + `rto_prior_sacked`).
    /// Canonical: `None` whenever empty.
    cold_ranges: Option<Box<[AccEcnColdRanges; 1]>>,
    last_feedback_tsval: u32,
    flags: u32,
    pub s_flight_max_seg: u16,
    pub s_max_seg_since_ceb: u16,
    r_e0b: U24,
    r_e1b: U24,
    r_ceb: U24,
    s_e0b: U24,
    s_e1b: U24,
    s_ceb: U24,
    sent_e0b: U24,
    sent_e1b: U24,
    sent_ceb: U24,
    /// Saturating ECT bytes acknowledged without a valid `EE0B`/`EE1B` option update
    /// (capped at `2^23` so both half-space `[2^23, 2^24)` and full-space `>= 2^24`
    /// optionless stretches trigger clean resync on the next option-bearing advancing ACK).
    ect_since_opt: U24,
    pub phase: AccEcnPhase,
    pub hs_mode: AccEcnHandshakeMode,
    pub ce_since_ack: u8,
    hs_third_ack_ace: u8,
    tfo_early_tx_segs: u8,
    tfo_ce_unreconciled: u8,
}

const _: () = assert!(core::mem::size_of::<AccEcnState>() == 96);

macro_rules! flag_accessors {
    ($(($get:ident, $set:ident, $bit:ident)),* $(,)?) => {
        $(
            #[inline]
            pub const fn $get(&self) -> bool { self.flag($bit) }
            #[inline]
            pub fn $set(&mut self, v: bool) { self.set_flag($bit, v); }
        )*
    };
}

impl AccEcnState {
    flag_accessors!(
        (hs_seen_classic, set_hs_seen_classic, FLAG_HS_SEEN_CLASSIC),
        (hs_seen_accecn, set_hs_seen_accecn, FLAG_HS_SEEN_ACCECN),
        (syn_ce_pending, set_syn_ce_pending, FLAG_SYN_CE_PENDING),
        (syn_ce_responded, set_syn_ce_responded, FLAG_SYN_CE_RESPONDED),
        (send_ect, set_send_ect, FLAG_SEND_ECT),
        (bleached, set_bleached, FLAG_BLEACHED),
        (s_cep_disabled, set_s_cep_disabled, FLAG_S_CEP_DISABLED),
        (synack_sent, set_synack_sent, FLAG_SYNACK_SENT),
        (sim_open_synack_ack_pending, set_sim_open_synack_ack_pending, FLAG_SIM_OPEN_SYNACK_ACK_PENDING),
        (third_ack_pending, set_third_ack_pending, FLAG_THIRD_ACK_PENDING),
        (third_ack_sent_with_opt, set_third_ack_sent_with_opt, FLAG_THIRD_ACK_SENT_WITH_OPT),
        (third_ack_omit_opt, set_third_ack_omit_opt, FLAG_THIRD_ACK_OMIT_OPT),
        (synack_sent_with_opt, set_synack_sent_with_opt, FLAG_SYNACK_SENT_WITH_OPT),
        (synack_omit_opt, set_synack_omit_opt, FLAG_SYNACK_OMIT_OPT),
        (peer_established, set_peer_established, FLAG_PEER_ESTABLISHED),
        (synack_ce_counted, set_synack_ce_counted, FLAG_SYNACK_CE_COUNTED),
        (peer_opt_seen, set_peer_opt_seen, FLAG_PEER_OPT_SEEN),
        (rx_opt_disabled, set_rx_opt_disabled, FLAG_RX_OPT_DISABLED),
        (tx_opt_disabled, set_tx_opt_disabled, FLAG_TX_OPT_DISABLED),
        (opt_emitted, set_opt_emitted, FLAG_OPT_EMITTED),
        (last_changed_ect1, set_last_changed_ect1, FLAG_LAST_CHANGED_ECT1),
        (suppress_sack_once, set_suppress_sack_once, FLAG_SUPPRESS_SACK_ONCE),
        (client_first_data_opt_pending, set_client_first_data_opt_pending, FLAG_CLIENT_FIRST_DATA_OPT_PENDING),
    );

    #[inline]
    const fn hs_third_ack_ace(&self) -> u8 {
        self.hs_third_ack_ace & HS_ACE_MASK
    }

    #[inline]
    fn set_hs_third_ack_ace(&mut self, ace: u8) {
        self.hs_third_ack_ace = (self.hs_third_ack_ace & !HS_ACE_MASK) | (ace & HS_ACE_MASK);
    }

    #[inline]
    pub const fn client_first_data_opt_sent(&self) -> bool {
        (self.hs_third_ack_ace & EXTRA_CLIENT_FIRST_DATA_OPT_SENT) != 0
    }

    #[inline]
    pub fn set_client_first_data_opt_sent(&mut self, v: bool) {
        if v {
            self.hs_third_ack_ace |= EXTRA_CLIENT_FIRST_DATA_OPT_SENT;
        } else {
            self.hs_third_ack_ace &= !EXTRA_CLIENT_FIRST_DATA_OPT_SENT;
        }
    }

    #[inline]
    pub const fn s_ect_pkts_since_ceb(&self) -> u8 {
        (self.hs_third_ack_ace & EXTRA_ECT_PKTS_MASK) >> EXTRA_ECT_PKTS_SHIFT
    }

    #[inline]
    fn set_s_ect_pkts_since_ceb(&mut self, pkts: u8) {
        let clamped = pkts.min(8);
        self.hs_third_ack_ace =
            (self.hs_third_ack_ace & !EXTRA_ECT_PKTS_MASK) | (clamped << EXTRA_ECT_PKTS_SHIFT);
    }

    #[inline]
    fn add_s_ect_pkts_since_ceb(&mut self, segments: usize) {
        if segments != 0 {
            let cur = self.s_ect_pkts_since_ceb();
            let add = segments.min(8) as u8;
            self.set_s_ect_pkts_since_ceb(cur.saturating_add(add));
        }
    }

    #[inline]
    pub const fn tfo_early_tx_segs(&self) -> u8 {
        self.tfo_early_tx_segs
    }

    /// RFC 9768 §3.2.1 initial counters upon entering AccECN mode.
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.1
    //# When a host first enters AccECN mode, in its role as a Data Receiver, it initializes its counters to r.cep = 5, r.e0b = r.e1b = 1, and r.ceb = 0.

    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.1
    //# When a host enters AccECN mode, in its role as a Data Sender, it initializes its counters to s.cep = 5, s.e0b = s.e1b = 1, and s.ceb = 0.
    pub fn init_counters() -> Self {
        Self {
            r_cep: 5,
            s_cep: 5,
            s_cep_at_ceb: 5,
            cum_ect_acked: 0,
            cum_opt_bytes: 0,
            cold_ranges: None,
            last_feedback_tsval: 0,
            flags: FLAG_SEND_ECT,
            s_flight_max_seg: 0,
            s_max_seg_since_ceb: 0,
            r_e0b: U24::new(1),
            r_e1b: U24::new(1),
            r_ceb: U24::new(0),
            s_e0b: U24::new(1),
            s_e1b: U24::new(1),
            s_ceb: U24::new(0),
            sent_e0b: U24::new(1),
            sent_e1b: U24::new(1),
            sent_ceb: U24::new(0),
            ect_since_opt: U24::new(0),
            phase: AccEcnPhase::Off,
            hs_mode: AccEcnHandshakeMode::Undecided,
            ce_since_ack: 0,
            hs_third_ack_ace: 0,
            tfo_early_tx_segs: 0,
            tfo_ce_unreconciled: 0,
        }
    }

    /// Construct a non-AccECN state with locked handshake mode flags (RFC 9768 §3.1.5).
    pub fn locked_non_accecn(
        hs_mode: AccEcnHandshakeMode,
        hs_seen_classic: bool,
        hs_seen_accecn: bool,
    ) -> Self {
        let mut st = Self { hs_mode, ..Self::default() };
        st.set_hs_seen_classic(hs_seen_classic);
        st.set_hs_seen_accecn(hs_seen_accecn);
        st
    }

    /// Snapshot of receiver feedback state preserved across `TIME-WAIT` (RFC 9768 §3.2.2.2).
    pub fn time_wait_snapshot(&self) -> Self {
        let mut st = Self::init_counters();
        st.phase = AccEcnPhase::Established;
        st.set_send_ect(false);
        st.set_s_cep_disabled(true);
        st.set_rx_opt_disabled(true);
        st.r_cep = self.r_cep;
        st.r_e0b = self.r_e0b;
        st.r_e1b = self.r_e1b;
        st.r_ceb = self.r_ceb;
        st.sent_e0b = self.sent_e0b;
        st.sent_e1b = self.sent_e1b;
        st.sent_ceb = self.sent_ceb;
        st.set_opt_emitted(self.opt_emitted());
        st.set_tx_opt_disabled(self.tx_opt_disabled());
        st.set_last_changed_ect1(self.last_changed_ect1());
        st
    }

    #[inline]
    const fn flag(&self, bit: u32) -> bool {
        self.flags & bit != 0
    }

    #[inline]
    fn set_flag(&mut self, bit: u32, v: bool) {
        if v {
            self.flags |= bit;
        } else {
            self.flags &= !bit;
        }
    }

    #[inline]
    pub const fn syn_sent_ip_ecn(&self) -> u8 {
        ((self.flags >> SHIFT_SYN_SENT_IP_ECN) & 3) as u8
    }
    #[inline]
    pub fn set_syn_sent_ip_ecn(&mut self, v: u8) {
        self.flags = (self.flags & !(3 << SHIFT_SYN_SENT_IP_ECN))
            | (u32::from(v & 3) << SHIFT_SYN_SENT_IP_ECN);
    }

    #[inline]
    pub const fn synack_sent_ip_ecn(&self) -> u8 {
        ((self.flags >> SHIFT_SYNACK_SENT_IP_ECN) & 3) as u8
    }
    #[inline]
    pub fn set_synack_sent_ip_ecn(&mut self, v: u8) {
        self.flags = (self.flags & !(3 << SHIFT_SYNACK_SENT_IP_ECN))
            | (u32::from(v & 3) << SHIFT_SYNACK_SENT_IP_ECN);
    }

    #[inline]
    pub const fn peer_hs_ip_ecn(&self) -> u8 {
        ((self.flags >> SHIFT_PEER_HS_IP_ECN) & 3) as u8
    }
    #[inline]
    pub fn set_peer_hs_ip_ecn(&mut self, v: u8) {
        self.flags = (self.flags & !(3 << SHIFT_PEER_HS_IP_ECN))
            | (u32::from(v & 3) << SHIFT_PEER_HS_IP_ECN);
    }

    #[inline]
    pub const fn last_feedback_tsval(&self) -> Option<u32> {
        if self.flag(FLAG_HAS_FEEDBACK_TSVAL) {
            Some(self.last_feedback_tsval)
        } else {
            None
        }
    }

    #[inline]
    pub fn set_last_feedback_tsval(&mut self, v: Option<u32>) {
        match v {
            Some(ts) => {
                self.last_feedback_tsval = ts;
                self.set_flag(FLAG_HAS_FEEDBACK_TSVAL, true);
            }
            None => {
                self.last_feedback_tsval = 0;
                self.set_flag(FLAG_HAS_FEEDBACK_TSVAL, false);
            }
        }
    }

    #[inline] pub const fn r_e0b(&self) -> u32 { self.r_e0b.get() }
    #[inline] pub const fn r_e1b(&self) -> u32 { self.r_e1b.get() }
    #[inline] pub const fn r_ceb(&self) -> u32 { self.r_ceb.get() }
    #[inline] pub const fn s_e0b(&self) -> u32 { self.s_e0b.get() }
    #[inline] pub const fn s_e1b(&self) -> u32 { self.s_e1b.get() }
    #[inline] pub const fn s_ceb(&self) -> u32 { self.s_ceb.get() }
    #[inline] pub const fn sent_e0b(&self) -> u32 { self.sent_e0b.get() }
    #[inline] pub const fn sent_e1b(&self) -> u32 { self.sent_e1b.get() }
    #[inline] pub const fn sent_ceb(&self) -> u32 { self.sent_ceb.get() }

    fn try_boxed_cold_ranges() -> Option<Box<[AccEcnColdRanges; 1]>> {
        let mut v = Vec::new();
        v.try_reserve_exact(1).ok()?;
        v.push(AccEcnColdRanges::default());
        v.into_boxed_slice().try_into().ok()
    }

    #[inline]
    pub(crate) fn not_ect_overlap(&self, start: Seq, end: Seq) -> u32 {
        self.cold_ranges
            .as_deref()
            .map_or(0, |r| r[0].tx_not_ect.overlap(start, end))
    }

    #[inline]
    pub fn not_ect_overlap_u32(&self, start: u32, end: u32) -> u32 {
        self.not_ect_overlap(Seq(start), Seq(end))
    }

    /// Compute bytes in `[start, end)` excluding pre-RTO already-SACKed ranges
    /// (both inline `rto_prior_sacked` and `rto_overflow_ranges`), so a reordered
    /// pre-RTO SACK ACK arriving after RTO clears the scoreboard is not mistaken for
    /// freshly SACKed progress.
    #[inline]
    pub(crate) fn bytes_excluding_rto_sacked(&self, start: Seq, end: Seq) -> u32 {
        if !end.after(start) {
            return 0;
        }
        let Some(boxed) = self.cold_ranges.as_deref() else {
            return end.distance_from(start);
        };
        let cold = &boxed[0];
        let mut uncovered = 0u32;
        for_each_uncovered_seq(start, end, cold.rto_prior_sacked.as_slice(), |a, b| {
            if cold.rto_overflow_ranges.is_empty() {
                uncovered = uncovered.saturating_add(b.distance_from(a));
            } else {
                cold.for_each_uncovered_overflow(a, b, |c, d| {
                    uncovered = uncovered.saturating_add(d.distance_from(c));
                });
            }
        });
        uncovered
    }

    /// Raw `u32` wrapper around [`Self::bytes_excluding_rto_sacked`] for formal models.
    #[inline]
    pub fn newly_sacked_excluding_rto_u32(&self, start: u32, end: u32) -> u32 {
        self.bytes_excluding_rto_sacked(Seq(start), Seq(end))
    }

    /// Compute ECT bytes in `[start, end)` excluding both Not-ECT transmissions and
    /// pre-RTO already-SACKed ranges (so post-RTO re-SACK or cumulative ACK never
    /// double-counts already-SACKed clean segments as phantom +8 CE).
    #[inline]
    pub(crate) fn ect_bytes_excluding_rto_sacked(&self, start: Seq, end: Seq) -> u32 {
        if !end.after(start) {
            return 0;
        }
        let Some(boxed) = self.cold_ranges.as_deref() else {
            return end.distance_from(start);
        };
        let cold = &boxed[0];
        let mut ect = 0u32;
        for_each_uncovered_seq(start, end, cold.rto_prior_sacked.as_slice(), |a, b| {
            if cold.rto_overflow_ranges.is_empty() {
                let len = b.distance_from(a);
                let not_ect = cold.tx_not_ect.overlap(a, b);
                ect = ect.saturating_add(len.saturating_sub(not_ect));
            } else {
                cold.for_each_uncovered_overflow(a, b, |c, d| {
                    let len = d.distance_from(c);
                    let not_ect = cold.tx_not_ect.overlap(c, d);
                    ect = ect.saturating_add(len.saturating_sub(not_ect));
                });
            }
        });
        ect
    }

    /// Overflow fallback deduction when >8 disjoint pre-RTO SACKed ranges overflowed
    /// `rto_prior_sacked` and cumulative ACK has advanced past `rto_overflow_min`.
    #[inline]
    pub(crate) fn rto_overflow_deduction(&self, start: Seq, end: Seq, ect_bytes: u32) -> u32 {
        if let Some(boxed) = self.cold_ranges.as_deref()
            && boxed[0].rto_overflow_ect != 0
            && end.after(start)
            && end.after(Seq(boxed[0].rto_overflow_min))
        {
            ect_bytes.min(boxed[0].rto_overflow_ect)
        } else {
            0
        }
    }

    #[inline]
    pub(crate) fn record_not_ect(&mut self, start: Seq, end: Seq) {
        if !end.after(start) {
            return;
        }
        if self.cold_ranges.is_none() {
            self.cold_ranges = Self::try_boxed_cold_ranges();
        }
        if let Some(boxed) = self.cold_ranges.as_deref_mut() {
            boxed[0].tx_not_ect.insert(start, end, true);
        }
    }

    #[inline]
    pub fn record_not_ect_u32(&mut self, start: u32, end: u32) {
        self.record_not_ect(Seq(start), Seq(end));
    }

    #[inline]
    pub(crate) fn prune_acked_ranges(
        &mut self,
        edge: Seq,
        overflow_consumed: u32,
        flight_empty: bool,
    ) {
        if let Some(boxed) = self.cold_ranges.as_deref_mut() {
            let cold = &mut boxed[0];
            cold.tx_not_ect.prune(edge);
            cold.rto_prior_sacked.prune(edge);
            cold.prune_overflow_ranges(edge);
            if flight_empty {
                cold.rto_overflow_ect = 0;
            } else if overflow_consumed != 0 {
                cold.rto_overflow_ect = cold.rto_overflow_ect.saturating_sub(overflow_consumed);
            }
            if cold.is_empty() {
                self.cold_ranges = None;
            }
        }
    }

    #[inline]
    pub fn prune_not_ect_u32(&mut self, edge: u32) {
        self.prune_acked_ranges(Seq(edge), 0, false);
    }

    /// Record one or more outbound payload segments (ECT or Not-ECT; `segments` > 1 for GSO batches).
    #[inline]
    pub(crate) fn record_tx_segments(
        &mut self,
        start: Seq,
        end: Seq,
        seg_len: usize,
        ect: bool,
        segments: usize,
    ) {
        if ect {
            let len = seg_len.min(u16::MAX as usize) as u16;
            if len > self.s_flight_max_seg {
                self.s_flight_max_seg = len;
            }
            if len > self.s_max_seg_since_ceb {
                self.s_max_seg_since_ceb = len;
            }
            if seg_len != 0 && segments != 0 {
                self.add_s_ect_pkts_since_ceb(segments);
            }
            if self.phase == AccEcnPhase::ServerSynRcvd && seg_len != 0 && segments != 0 {
                self.tfo_early_tx_segs = self
                    .tfo_early_tx_segs
                    .saturating_add(segments.min(usize::from(u8::MAX)) as u8);
            }
        } else {
            self.record_not_ect(start, end);
        }
    }

    /// Record an outbound payload transmission (ECT or Not-ECT).
    #[inline]
    pub(crate) fn record_tx_segment(&mut self, start: Seq, end: Seq, seg_len: usize, ect: bool) {
        self.record_tx_segments(start, end, seg_len, ect, 1);
    }

    /// Record an outbound payload transmission using raw `u32` sequence numbers.
    #[inline]
    pub fn record_tx_segment_u32(&mut self, start: u32, end: u32, seg_len: usize, ect: bool) {
        self.record_tx_segment(Seq(start), Seq(end), seg_len, ect);
    }

    /// Preserve pre-RTO SACKed ranges when RTO clears the SACK scoreboard so bytes
    /// already counted on pre-RTO SACK blocks are NOT subtracted from `cum_ect_acked`
    /// and NOT double-counted as phantom CE when re-SACKed or cumulatively ACKed after RTO.
    pub(crate) fn on_rto_clear_scoreboard(&mut self, sb_ranges: &[(Seq, Seq)]) {
        if sb_ranges.is_empty() {
            return;
        }
        if self.cold_ranges.is_none() {
            self.cold_ranges = Self::try_boxed_cold_ranges();
        }
        let Some(boxed) = self.cold_ranges.as_deref_mut() else {
            return;
        };
        let cold = &mut boxed[0];
        for &(l, r) in sb_ranges {
            if !r.after(l) {
                continue;
            }
            if !cold.rto_prior_sacked.insert(l, r, false)
                && !cold.insert_overflow_range(l, r)
            {
                let mut overflow = 0u32;
                for_each_uncovered_seq(l, r, cold.rto_prior_sacked.as_slice(), |a, b| {
                    cold.for_each_uncovered_overflow(a, b, |c, d| {
                        let len = d.distance_from(c);
                        let not_ect = cold.tx_not_ect.overlap(c, d);
                        overflow = overflow.saturating_add(len.saturating_sub(not_ect));
                    });
                });
                if overflow != 0 {
                    if cold.rto_overflow_ect == 0 || Seq(cold.rto_overflow_min).after(l) {
                        cold.rto_overflow_min = l.0;
                    }
                    cold.rto_overflow_ect = cold.rto_overflow_ect.saturating_add(overflow);
                }
            }
        }
        if cold.is_empty() {
            self.cold_ranges = None;
        }
    }

    /// Raw `u32` wrapper around [`Self::on_rto_clear_scoreboard`] for formal verification models.
    pub fn on_rto_clear_scoreboard_u32(&mut self, sb_ranges: &[(u32, u32)]) {
        let mut buf = [(Seq(0), Seq(0)); 16];
        let mut n = 0usize;
        for &(l, r) in sb_ranges {
            if n < buf.len() {
                buf[n] = (Seq(l), Seq(r));
                n += 1;
            }
        }
        self.on_rto_clear_scoreboard(&buf[..n]);
    }

    /// Compute newly acknowledged ECT bytes across `[start, end)` excluding Not-ECT and
    /// pre-RTO already-SACKed ranges.
    #[inline]
    pub fn newly_acked_ect_u32(&self, start: u32, end: u32) -> u32 {
        let (s, e) = (Seq(start), Seq(end));
        let ect = self.ect_bytes_excluding_rto_sacked(s, e);
        ect.saturating_sub(self.rto_overflow_deduction(s, e, ect))
    }

    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2
    //# *  A Data Receiver that supports sending of AccECN TCP Options MUST
    //# increment the r.ceb, r.e0b, or r.e1b byte counters by the number
    //# of TCP payload octets in Acceptable packets marked with the CE,
    //# ECT(0), and ECT(1) codepoint in their IP-ECN field, including any
    //# payload octets on control packets and retransmissions, but not
    //# including any payload octets on SYN packets (SYN=1; ACK=0).
    #[inline]
    pub fn count_rx_bytes(&mut self, ip_ecn: u8, payload_len: usize) {
        let add = (payload_len as u32) & 0x00ff_ffff;
        match ip_ecn & 3 {
            1 => {
                self.r_e1b = self.r_e1b.wrapping_add(add);
                if payload_len != 0 {
                    self.set_last_changed_ect1(true);
                }
            }
            2 => {
                self.r_e0b = self.r_e0b.wrapping_add(add);
                if payload_len != 0 {
                    self.set_last_changed_ect1(false);
                }
            }
            3 => {
                self.r_ceb = self.r_ceb.wrapping_add(add);
            }
            _ => {}
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2
    //# *  The Data Receiver MUST increment the CE packet counter (r.cep),
    //# for every Acceptable packet that it receives with the CE code
    //# point in the IP-ECN field, including CE-marked control packets and
    //# retransmissions but excluding CE on SYN packets (SYN=1; ACK=0).
    #[inline]
    pub fn on_rx_acceptable(&mut self, ip_ecn: u8, payload_len: usize, segments: u64) -> u64 {
        let ce_pkts = if (ip_ecn & 3) == 3 { segments } else { 0 };
        if ce_pkts != 0 {
            self.r_cep = self.r_cep.wrapping_add(ce_pkts);
        }
        self.count_rx_bytes(ip_ecn, payload_len);
        ce_pkts
    }

    /// Process an AccECN option received during the 3-way handshake (SYN-ACK or 3rd-leg ACK).
    /// When `expect_data` is false (no ECT data sent yet), adopts any non-zero initial counter
    /// values without testing for specific values (RFC 9768 §3.2.3.2.4) and without adding
    /// phantom bytes to `cum_opt_bytes`. When `expect_data` is true (TFO early server response),
    /// returns the forward `ECEB` delta.
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.4
    //# *  the TCP Server MAY check that the initial value of the EE0B field
    //# or the EE1B field is non-zero in the first segment that
    //# acknowledges sequence space that at least covers the ISN plus 1.
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.4
    //# *  the TCP Client MAY check that the initial value of the EE0B field
    //# or the EE1B field is non-zero on the SYN/ACK.
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.4
    //# While a host is in the mode that ignores AccECN Options, it MUST
    //# adopt the conservative interpretation of the ACE field discussed in
    //# Section 3.2.2.5.
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.4
    //# |  Note that the Data Sender MUST NOT test whether the arriving
    //# |  byte counters in an initial AccECN Option have been initialized
    //# |  to specific valid values -- the above checks solely test
    //# |  whether these fields have been incorrectly zeroed.

    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.4
    //# If it runs a test and either initial value is zero, the Server will switch into a mode that ignores AccECN Options for this half-connection.

    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.4
    //# If it runs a test and either initial value is zero, the Client will switch into a mode that ignores AccECN Options for this half-connection.
    pub fn on_handshake_option(&mut self, opt: wire::AccEcnOption, expect_data: bool) -> u32 {
        self.set_peer_opt_seen(true);
        // RFC 9768 §3.2.3.2.4: test ONLY whether EE0B or EE1B has been zeroed (middlebox
        // corruption); MUST NOT test for specific valid initial byte counter values.
        if opt.ee0b() == Some(0) || opt.ee1b() == Some(0) {
            self.set_rx_opt_disabled(true);
            self.set_tx_opt_disabled(true);
            return 0;
        }
        let mut opt_delta = 0u64;
        if let Some(v) = opt.ee0b() {
            if expect_data && let Some(d) = u24_forward_delta(v, self.s_e0b.get()) {
                opt_delta = opt_delta.saturating_add(u64::from(d));
            }
            self.s_e0b = U24::new(v);
        }
        let mut d_ceb = 0u32;
        if let Some(v) = opt.eceb() {
            if expect_data {
                d_ceb = u24_forward_delta(v, self.s_ceb.get()).unwrap_or(0);
                opt_delta = opt_delta.saturating_add(u64::from(d_ceb));
            }
            self.s_ceb = U24::new(v);
            self.s_cep_at_ceb = self.s_cep;
        }
        if let Some(v) = opt.ee1b() {
            if expect_data && let Some(d) = u24_forward_delta(v, self.s_e1b.get()) {
                opt_delta = opt_delta.saturating_add(u64::from(d));
            }
            self.s_e1b = U24::new(v);
        }
        self.cum_opt_bytes = self.cum_opt_bytes.saturating_add(opt_delta);
        d_ceb
    }

    /// Decode a peer's pure 3rd-leg handshake ACK acknowledging our `SYN-ACK`
    /// using RFC 9768 §3.2.2.1 Table 4 encoding (passive server or simultaneous open).
    /// Returns `true` if CE was signaled on the SYN-ACK or on early TFO response data.
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.1
    //# When an AccECN Server in SYN-RCVD state receives a pure ACK with
    //# SYN=0 and no SACK blocks, it MUST infer the meaning of each possible
    //# value of the ACE field from Table 4 instead of treating the ACE field
    //# as a counter.
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.1
    //# As a result, an AccECN Server MUST set s.cep to the
    //# respective value, also shown in Table 4.
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.1
    //# Note 1:  If the Server is in AccECN mode and in SYN-RCVD state, and
    //# if it receives a value of zero on a pure ACK with SYN=0 and
    //# no SACK blocks, for the rest of the connection the Server
    //# MUST NOT set ECT on outgoing packets and MUST NOT respond to
    //# AccECN feedback.
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.1
    //# Nonetheless, as a Data Receiver, it MUST
    //# NOT disable AccECN feedback.
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.2
    //# *  If a TCP Server in AccECN mode and in SYN-RCVD state receives CE
    //# feedback in the TCP flags of a pure ACK with no SACK blocks, it
    //# MUST increment s.cep (from 5 to 6).
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.3
    //# However, the Server
    //# MUST remain in the AccECN feedback mode and it MUST continue to
    //# feed back any ECN markings on arriving packets (in its role as
    //# Data Receiver).
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.3
    //# However, it cannot make any
    //# assumption about support of outgoing AccECN Options on the other
    //# half-connection, so it SHOULD continue to send AccECN Options itself
    //# (unless it has established that sending AccECN Options is causing
    //# packets to be blocked as in Section 3.2.3.2.2).

    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.1
    //# +============+==========================+=====================+ | ACE on ACK | IP-ECN Codepoint on SYN/ | s.cep of TCP Server | | of SYN/ACK | ACK Inferred by Server | in AccECN Mode | +============+==========================+=====================+ | 0b000 | {Notes 1, 3} | Disable s.cep | +------------+--------------------------+---------------------+ | 0b001 | {Notes 2, 3} | 5 | +------------+--------------------------+---------------------+ | 0b010 | Not-ECT | 5 | +------------+--------------------------+---------------------+ | 0b011 | ECT(1) | 5 | +------------+--------------------------+---------------------+ | 0b100 | ECT(0) | 5 | +------------+--------------------------+---------------------+ | 0b101 | Currently Unused {Note | 5 | | | 2} | | +------------+--------------------------+---------------------+ | 0b110 | CE | 6 | +------------+--------------------------+---------------------+ | 0b111 | Currently Unused {Note | 5 | | | 2} | | +------------+--------------------------+---------------------+ Table 4: Meaning of the ACE Field on the ACK of the SYN/ACK

    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.3
    //# Similarly, if the TCP Server has successfully negotiated AccECN but does not receive an AccECN Option on the first segment that acknowledges sequence space at least covering the ISN, it switches into a mode that assumes that the AccECN Option is not available for this half-connection.
    pub fn decode_table4_ack(&mut self, input: &AccEcnTable4Input) -> bool {
        let wire_ace = input.wire_ace & 7;
        let synack_sent = self.synack_sent_ip_ecn();
        let seg_bound = if self.s_max_seg_since_ceb > 0 {
            u64::from(self.s_max_seg_since_ceb)
        } else {
            input.mss.max(1) as u64
        };
        let has_early_tx = input.newly_acked_ect_bytes > 0 || self.tfo_early_tx_segs > 0;
        let (peek_d_ceb, peek_d_clean) = if has_early_tx
            && let Some(opt) = input.option
            && opt.ee0b() != Some(0)
            && opt.ee1b() != Some(0)
        {
            let dc = opt
                .eceb()
                .and_then(|v| u24_forward_delta(v, self.s_ceb.get()))
                .unwrap_or(0);
            let d0 = opt
                .ee0b()
                .and_then(|v| u24_forward_delta(v, self.s_e0b.get()))
                .unwrap_or(0);
            let d1 = opt
                .ee1b()
                .and_then(|v| u24_forward_delta(v, self.s_e1b.get()))
                .unwrap_or(0);
            (dc, d0.saturating_add(d1))
        } else {
            (0, 0)
        };
        let peek_min_pkts = if peek_d_ceb > 0 {
            u64::from(peek_d_ceb).div_ceil(seg_bound)
        } else {
            0
        };
        let est_ce_pkts = (u64::from(wire_ace) + 8 - 5) & 7;
        let max_early_pkts = u64::from(self.tfo_early_tx_segs).max(peek_min_pkts);
        // After 3rd-leg ACK loss on a TFO connection with early server ECT data (whether
        // cumulatively acknowledged or received out-of-order with `ECEB > 0` or `EE0B`/`EE1B`
        // progress), the first surviving pure ACK arriving while still in `ServerSynRcvd` is an
        // established ACK carrying `r_cep & 7` (including a 3-field Order 0 option when
        // `opt_emitted` was still false, or a 1-field `EE0B`-only option when a lost earlier OOO
        // CE ACK already committed `ECEB`). Never double-count it as BOTH SYN-ACK CE and
        // early-data CE, and never falsely mark a Not-ECT SYN-ACK as bleached when early TFO
        // data CE explains `wire_ace`! If SYN-ACK was also CE-marked (`wire_ace == 0b110` with
        // 1xMSS CE early data is bit-for-bit identical on the wire), `possible_synack_ce` grants
        // +1 reconciliation budget so clean follow-up reconciles `s_cep` without a 2nd cwnd cut.
        // Note: `ACE == 0b000` STILL unconditionally enforces Table 4 Note 1 fallback.
        let est_tfo_ce_with_eceb = peek_d_ceb > 0
            && wire_ace != ip_ecn_to_handshake_ace(synack_sent)
            && est_ce_pkts >= peek_min_pkts
            && est_ce_pkts <= max_early_pkts;
        let est_tfo_ce_ack = wire_ace != 0b000
            && (est_tfo_ce_with_eceb
                || (peek_d_ceb == 0
                    && (input.newly_acked_ect_bytes > 0 || peek_d_clean > 0)
                    && input
                        .option
                        .is_none_or(|o| o.eceb().is_none() && o.fields() != 0)
                    && synack_sent == 0
                    && wire_ace == 0b110));

        let mut synack_ce = false;
        let mut possible_synack_ce = false;
        if est_tfo_ce_ack {
            if peek_d_ceb > 0 {
                self.s_cep = 5;
                self.s_cep_at_ceb = 5;
                possible_synack_ce = wire_ace == 0b110;
            } else {
                self.s_cep = 6;
                // Optionless established ACK: `ECEB` not yet received, so leave `s_cep_at_ceb = 5`
                // so a subsequent delayed `ECEB=1000` reconciles without fabricating +8!
                self.s_cep_at_ceb = 5;
                synack_ce = true;
            }
        } else {
            match wire_ace {
                0b000 => {
                    // RFC 9768 §3.2.2.1 Table 4 Note 1: `ACE == 0b000` unconditionally disables
                    // `s.cep` and ECT sending while keeping AccECN receiver feedback active.
                    self.set_s_cep_disabled(true);
                    self.set_send_ect(false);
                    self.set_bleached(true);
                }
                0b001 | 0b101 | 0b111 => {
                    // Table 4 Note 2: Currently Unused -> forward-compat `s.cep = 5`.
                    self.s_cep = 5;
                }
                0b010 | 0b011 | 0b100 | 0b110 => {
                    let mangled = (synack_sent == 0 && matches!(wire_ace, 0b011 | 0b100 | 0b110))
                        || (matches!(synack_sent, 1 | 2) && wire_ace == 0b010);
                    if mangled {
                        self.set_bleached(true);
                        self.set_send_ect(false);
                    }
                    if wire_ace == 0b110 {
                        self.s_cep = 6;
                        synack_ce = true;
                    } else {
                        self.s_cep = 5;
                    }
                }
                _ => unreachable!(),
            }
            self.s_cep_at_ceb = self.s_cep;
        }
        self.set_hs_third_ack_ace(if est_tfo_ce_ack {
            ip_ecn_to_handshake_ace(synack_sent)
        } else {
            wire_ace
        });
        self.set_flag(FLAG_HS_ACK_MATCH_ACTIVE, true);
        let early_tx_segs = core::mem::take(&mut self.tfo_early_tx_segs);

        if let Some(v) = input.tsval {
            self.set_last_feedback_tsval(Some(v));
        }
        if !self.s_cep_disabled() {
            self.cum_ect_acked = self
                .cum_ect_acked
                .saturating_add(u64::from(input.newly_acked_ect_bytes));
            if let Some(opt) = input.option {
                let old_e0b = self.s_e0b.get();
                let old_e1b = self.s_e1b.get();
                let d_ceb = self.on_handshake_option(opt, has_early_tx);
                let opt_ok = !self.rx_opt_disabled();
                let has_eceb = opt_ok && opt.eceb().is_some();
                let has_ee0b = opt_ok && opt.ee0b().is_some();
                let has_ee1b = opt_ok && opt.ee1b().is_some();
                if has_ee0b || has_ee1b {
                    self.ect_since_opt = U24::new(0);
                } else {
                    self.ect_since_opt = U24::new(
                        self.ect_since_opt
                            .get()
                            .saturating_add(input.newly_acked_ect_bytes)
                            .min(U24_HALF_SPACE),
                    );
                }
                let clean_early_bytes = if opt_ok {
                    let d0 = opt
                        .ee0b()
                        .and_then(|v| u24_forward_delta(v, old_e0b))
                        .unwrap_or(0);
                    let d1 = opt
                        .ee1b()
                        .and_then(|v| u24_forward_delta(v, old_e1b))
                        .unwrap_or(0);
                    u64::from(d0).saturating_add(u64::from(d1))
                } else {
                    0
                };
                if d_ceb > 0 {
                    synack_ce = true;
                    let min_pkts = u64::from(d_ceb).div_ceil(seg_bound);
                    let counted_pkts = if est_tfo_ce_with_eceb {
                        est_ce_pkts
                    } else {
                        min_pkts
                    };
                    self.s_cep = self.s_cep.wrapping_add(counted_pkts);
                    self.s_cep_at_ceb = self.s_cep;
                    // Exclude distinct clean early TFO segments already accounted for by
                    // `EE0B`/`EE1B` (clamped by distinct non-CE acked ECT bytes so acceptable
                    // duplicate clean deliveries cannot inflate `clean_min_pkts` and over-deduct
                    // `tfo_ce_unreconciled`).
                    let distinct_clean_bytes = clean_early_bytes.min(u64::from(
                        input.newly_acked_ect_bytes.saturating_sub(d_ceb),
                    ));
                    let clean_min_pkts = if distinct_clean_bytes > 0 {
                        distinct_clean_bytes.div_ceil(seg_bound)
                    } else {
                        0
                    };
                    let max_ce_early_segs = u64::from(early_tx_segs).saturating_sub(clean_min_pkts);
                    let extra_unreconciled = if est_tfo_ce_ack {
                        u64::from(possible_synack_ce)
                    } else {
                        max_ce_early_segs.saturating_sub(min_pkts)
                    };
                    self.tfo_ce_unreconciled = extra_unreconciled.min(u64::from(u8::MAX)) as u8;
                }
                if input.flight_after == 0 {
                    self.s_flight_max_seg = 0;
                    if has_eceb {
                        self.s_max_seg_since_ceb = 0;
                        self.set_s_ect_pkts_since_ceb(0);
                    }
                    if self.cum_opt_bytes > self.cum_ect_acked
                        || (has_eceb && (has_ee0b || has_ee1b))
                    {
                        self.cum_ect_acked = self.cum_opt_bytes;
                    }
                }
            } else {
                self.set_peer_opt_seen(false);
                self.ect_since_opt = U24::new(
                    self.ect_since_opt
                        .get()
                        .saturating_add(input.newly_acked_ect_bytes)
                        .min(U24_HALF_SPACE),
                );
                if input.flight_after == 0 {
                    self.s_flight_max_seg = 0;
                }
            }
        }
        synack_ce
    }

    #[inline]
    pub fn option_is_stale(&self, opt: wire::AccEcnOption) -> bool {
        opt.ee0b()
            .is_some_and(|v| u24_forward_delta(v, self.s_e0b.get()).is_none())
            || opt
                .eceb()
                .is_some_and(|v| u24_forward_delta(v, self.s_ceb.get()).is_none())
            || opt
                .ee1b()
                .is_some_and(|v| u24_forward_delta(v, self.s_e1b.get()).is_none())
    }

    #[inline]
    pub fn option_has_advance(&self, opt: wire::AccEcnOption) -> bool {
        opt.ee0b()
            .is_some_and(|v| u24_forward_delta(v, self.s_e0b.get()).is_some_and(|d| d > 0))
            || opt
                .eceb()
                .is_some_and(|v| u24_forward_delta(v, self.s_ceb.get()).is_some_and(|d| d > 0))
            || opt
                .ee1b()
                .is_some_and(|v| u24_forward_delta(v, self.s_e1b.get()).is_some_and(|d| d > 0))
    }

    /// Unified reordered / duplicate ACK filter (RFC 9768 §3.2.2.2 & Appendix A.2).
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.2
    //# A Server MAY implement a test for such a case, but it
    //# is not required.

    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.2
    //# Whenever the Data Sender receives an ACK with SYN=0 (with or without data), it first checks whether it has already been superseded (defined in Appendix A.1) by another ACK in which case it ignores the ECN feedback. If the ACK has not been superseded, and if the special handshake encoding in Section 3.2.2.1 does not apply, the Data Sender decodes the ACE field as follows (see Appendix A.2 for examples). * It takes the least significant 3 bits of its local s.cep counter and subtracts them from the incoming ACE counter to work out the minimum positive increment it could apply to s.cep (assuming the ACE field only wrapped once at most). * It then follows the safety procedures in Section 3.2.2.5.2 to calculate or estimate how many packets the ACK could have acknowledged under the prevailing conditions to determine whether the ACE field might have wrapped more than once.

    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.1
    //# Whenever the Data Sender receives an ACK carrying an AccECN Option, it first checks whether the ACK has already been superseded by another ACK in which case it ignores the ECN feedback. If the ACK has not been superseded, the Data Sender normally decodes the fields in the AccECN Option as follows. For each field, it takes the least significant 24 bits of its associated local counter (s.ceb, s.e0b, or s.e1b) and subtracts them from the counter in the associated field of the incoming AccECN Option (respectively ECEB, EE0B, EE1B), to work out the minimum positive increment it could apply to s.ceb, s.e0b, or s.e1b (assuming the field in the option only wrapped once at most).
    pub fn should_ignore_feedback(&self, input: &AccEcnFeedbackInput) -> bool {
        if self.s_cep_disabled() || !input.ack_at_or_after_snd_una {
            return true;
        }
        // An advancing cumulative ACK (`SEG.ACK > SND.UNA`) proves strictly newer forward-path
        // progress: NEVER drop it due to idle microsecond `TSval` wrap or a >2^23-byte 24-bit
        // AccECN option counter wrap across an optionless stretch!
        if input.advancing_ack {
            return false;
        }
        let ts_older = input.tsval.is_some_and(|v| {
            self.last_feedback_tsval()
                .is_some_and(|last| Seq(last).after(Seq(v)))
        });
        if ts_older {
            return true;
        }
        let effective_opt = if self.rx_opt_disabled() {
            None
        } else {
            input.option
        };
        let ts_newer = input.tsval.is_some_and(|v| {
            self.last_feedback_tsval()
                .is_none_or(|last| Seq(v).after(Seq(last)))
        });
        let opt_gap_wrapped = self
            .ect_since_opt
            .get()
            .saturating_add(input.newly_acked_ect_bytes)
            >= U24_HALF_SPACE;
        // After an optionless gap of >= 2^23 ECT bytes, 24-bit `EE0B`/`EE1B` counters wrap
        // past half-space; do not reject a genuinely progressing SACK/window/TS ACK as stale
        // before resyncing the 24-bit baseline.
        let allow_wrapped_opt_resync =
            opt_gap_wrapped && (input.newly_sacked != 0 || input.window_grew || ts_newer);
        if !allow_wrapped_opt_resync
            && effective_opt.is_some_and(|opt| self.option_is_stale(opt))
        {
            return true;
        }
        let raw_d_cep = (u64::from(input.wire_ace & 7) + 8 - (self.s_cep & 7)) & 7;
        let (clean_opt_delta, eceb_delta) = if let Some(opt) = effective_opt {
            let d0 = if opt_gap_wrapped {
                0
            } else {
                opt.ee0b()
                    .and_then(|v| u24_forward_delta(v, self.s_e0b.get()))
                    .unwrap_or(0)
            };
            let d1 = if opt_gap_wrapped {
                0
            } else {
                opt.ee1b()
                    .and_then(|v| u24_forward_delta(v, self.s_e1b.get()))
                    .unwrap_or(0)
            };
            let dc = opt
                .eceb()
                .and_then(|v| u24_forward_delta(v, self.s_ceb.get()))
                .unwrap_or(0);
            (u64::from(d0).saturating_add(u64::from(d1)), u64::from(dc))
        } else {
            (0, 0)
        };
        let opt_advanced = clean_opt_delta != 0 || eceb_delta != 0;
        let eceb_advanced = eceb_delta != 0;
        // D-SACK proves a duplicate segment arrived (for loss-recovery undo), NOT that this
        // non-advancing ACK is newer than already-processed AccECN feedback. Only treat D-SACK
        // as fresh AccECN progress when `raw_d_cep == 0` with advancing byte counters (clean
        // duplicate accounting) or when `ECEB` advances from a synchronized `s_cep == s_cep_at_ceb`
        // baseline (proving this packet was emitted strictly after `s_cep` last changed).
        let dsack_fresh = input.is_dsack
            && ((raw_d_cep == 0 && opt_advanced)
                || (eceb_advanced && self.s_cep == self.s_cep_at_ceb));
        // Recognize duplicate / retried Table 3/4 pure handshake ACKs at `ack == hs_ack`
        // (`!advancing_ack`) even while post-handshake data is in flight, with advancing
        // `TSval`, or after an optionless initial 3rd-leg ACK (RFC 9768 §3.2.2.1).
        if self.flag(FLAG_HS_ACK_MATCH_ACTIVE)
            && !input.carries_sack
            && input.newly_sacked == 0
            && !input.is_dsack
            && !input.window_grew
            && !opt_advanced
            && input.payload_empty
            && !input.fin
            && ((input.wire_ace & 7) == self.hs_third_ack_ace()
                || (self.synack_sent()
                    && (input.wire_ace & 7) == ip_ecn_to_handshake_ace(self.synack_sent_ip_ecn())))
        {
            return true;
        }
        // Reverse-direction TCP payload (`!payload_empty`) or `FIN` proves peer-to-us `SEG.SEQ`
        // progress, NEVER newer forward-direction congestion feedback!
        let sack_ordered = input.carries_sack || (input.sack_receive && !input.scoreboard_empty);
        if sack_ordered
            && input.newly_sacked == 0
            && !dsack_fresh
            && !input.window_grew
            && !ts_newer
        {
            return true;
        }
        // A non-advancing SACK ACK whose newly SACKed ECT bytes are already covered by prior
        // AccECN Option byte credit (`cum_opt_bytes - cum_ect_acked >= newly_sacked`) while its
        // own AccECN Option shows zero byte progress (`!opt_advanced`) was superseded by an
        // earlier-arriving ACK that already reported those bytes without SACK blocks (e.g., an
        // RFC 9768 §3.2.2.5.1 ACK-of-ACKs or a SACK-truncated ACK). Without window/TS progress,
        // do not decode its stale `ACE` as a forward wrap.
        if input.newly_sacked != 0
            && input.newly_acked_ect_bytes != 0
            && !input.window_grew
            && !ts_newer
            && effective_opt.is_some()
            && !opt_advanced
            && u64::from(input.newly_sacked)
                <= self.cum_opt_bytes.saturating_sub(self.cum_ect_acked)
        {
            return true;
        }
        // On a non-advancing ACK with no SACK/window/TS progress, clean byte counters
        // (`EE0B`/`EE1B`) advancing alone NEVER prove forward `ACE` progress (`raw_d_cep != 0`):
        // a delayed/reordered older ACK carrying a previously unseen `EE0B` (or a first-seen
        // `ECEB` behind a newer optionless ACK that already advanced `s_cep > s_cep_at_ceb`)
        // would otherwise decode its stale `ACE` as a phantom `+5`/`+7` wrap! Even when `ECEB`
        // advances from `s_cep == s_cep_at_ceb`, non-D-SACK `raw_d_cep != 0` cannot represent a
        // new OOO CE segment if flight is empty, if SACK is negotiated without `newly_sacked > 0`,
        // or if total reported option bytes do not exceed `cum_ect_acked`.
        if opt_advanced
            && raw_d_cep != 0
            && input.newly_sacked == 0
            && !input.window_grew
            && !ts_newer
            && (!eceb_advanced
                || self.s_cep > self.s_cep_at_ceb
                || (!input.is_dsack
                    && (input.flight_before == 0
                        || input.sack_receive
                        || self
                            .cum_opt_bytes
                            .saturating_add(clean_opt_delta)
                            .saturating_add(eceb_delta)
                            <= self.cum_ect_acked)))
        {
            return true;
        }
        if input.flight_before == 0
            && input.newly_sacked == 0
            && !dsack_fresh
            && !input.window_grew
            && !opt_advanced
        {
            return true;
        }
        let has_new_progress = input.newly_sacked != 0
            || dsack_fresh
            || input.window_grew
            || ts_newer
            || opt_advanced;
        if !has_new_progress
            && (effective_opt.is_some()
                || sack_ordered
                || (self.peer_opt_seen() && !self.rx_opt_disabled()))
        {
            return true;
        }
        false
    }

    /// Filter and decode peer post-handshake `ACE` and optional `AccECN` option.
    pub fn on_established_ack(&mut self, input: &AccEcnFeedbackInput) -> AccEcnFeedbackOutcome {
        if self.should_ignore_feedback(input) {
            if !self.s_cep_disabled()
                && input.newly_acked_ect_bytes != 0
                && self.cum_opt_bytes > self.cum_ect_acked
            {
                let credit = self.cum_opt_bytes - self.cum_ect_acked;
                let absorb = u64::from(input.newly_acked_ect_bytes).min(credit);
                self.cum_ect_acked = self.cum_ect_acked.saturating_add(absorb);
            }
            return AccEcnFeedbackOutcome {
                ignored: true,
                d_cep: 0,
                d_ceb: 0,
                ecn_signal: false,
            };
        }
        if let Some(v) = input.tsval
            && (input.advancing_ack
                || self
                    .last_feedback_tsval()
                    .is_none_or(|last| Seq(v).after(Seq(last))))
        {
            self.set_last_feedback_tsval(Some(v));
        }
        let (d_cep, d_ceb, ecn_signal) = self.decode_peer_feedback_full(input);
        AccEcnFeedbackOutcome {
            ignored: false,
            d_cep,
            d_ceb,
            ecn_signal,
        }
    }

    /// Decode peer's post-handshake `ACE` and optional `AccECN` option per Linux /
    /// RFC 9768 §3.2.2.5.2 & Appendix A.2.1. Returns `(d_cep, d_ceb)`.
    pub fn decode_peer_feedback(&mut self, input: &AccEcnFeedbackInput) -> (u64, u32) {
        let (d_cep, d_ceb, _) = self.decode_peer_feedback_full(input);
        (d_cep, d_ceb)
    }

    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2
    //# With one exception (Section 3.2.2.1), a host with both of its half-
    //# connections in AccECN mode MUST interpret the AE, CWR, and ECE flags
    //# as the 3-bit ACE counter on a segment with the SYN flag cleared
    //# (SYN=0).
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.4
    //# Therefore, it is NOT RECOMMENDED for either
    //# Data Sender to explicitly test for zeroing/bleaching of the ACE field
    //# after the three-way handshake.
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.4
    //# Further, the Data Sender MUST NOT test whether the arriving counter
    //# in the initial ACE field has been initialized to a specific valid
    //# value.
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.5.2
    //# If the Data Sender has not received AccECN TCP Options to give it
    //# more dependable information, and it detects that the ACE field could
    //# have cycled, it SHOULD deem whether it cycled by taking the safest
    //# likely case under the prevailing conditions.
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.5.2
    //# An implementation MAY use an
    //# alternative algorithm as long as it satisfies the requirements in
    //# this subsection.
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.2.5.2
    //# If the ACE counter on an ACK seems to imply that the
    //# minimum number of newly CE-marked packets is greater than the number
    //# of newly acknowledged packets, the Data Sender SHOULD consider the
    //# ACE counter to be correct (and its count of control packets to be
    //# incomplete), unless it can be sure that it is counting all control
    //# packets correctly.
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.3
    //# While a host is in this mode that assumes incoming AccECN Options are
    //# not available, it MUST adopt the conservative interpretation of the
    //# ACE field discussed in Section 3.2.2.5.
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.3
    //# If a host is in the mode that assumes incoming AccECN Options are not
    //# available, but it receives an AccECN Option at any later point during
    //# the connection, this clearly indicates that AccECN Options are no
    //# longer blocked on the respective path, and the AccECN endpoint MAY
    //# switch out of the mode that assumes AccECN Options are not available
    //# for this half-connection.
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.5
    //# An endpoint using AccECN feedback MUST always
    //# reconcile the information provided in the ACE field with that in any
    //# AccECN Option, so that the state of the ACE-related packet counter
    //# can be relied on if future feedback does not carry an AccECN Option.
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.5
    //# If either endpoint detects that the s.ceb counter has increased but
    //# the s.cep has not (and by testing ACK coverage it is certain how much
    //# the ACE field has wrapped), and if there is no explanation other than
    //# an invalid protocol transition due to some form of feedback mangling,
    //# the Data Sender MUST disable sending ECN-capable packets for the
    //# remainder of the half-connection by setting the IP-ECN field in all
    //# subsequent packets to Not-ECT.

    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.2
    //# If a host falls back to not sending AccECN Options, it will continue to process any incoming AccECN Options as normal.
    fn decode_peer_feedback_full(&mut self, input: &AccEcnFeedbackInput) -> (u64, u32, bool) {
        if self.s_cep_disabled() {
            return (0, 0, false);
        }
        if input.advancing_ack {
            self.set_flag(FLAG_HS_ACK_MATCH_ACTIVE, false);
        }
        let prev_unaccounted = self.cum_ect_acked.saturating_sub(self.cum_opt_bytes);
        let prev_credit = self.cum_opt_bytes.saturating_sub(self.cum_ect_acked);
        let old_s_e0b = self.s_e0b.get();
        let old_s_e1b = self.s_e1b.get();
        let raw_d_cep = (u64::from(input.wire_ace & 7) + 8 - (self.s_cep & 7)) & 7;
        let mut d_cep = raw_d_cep;
        let mut d_ceb = 0u32;
        let mut clean_opt = 0u64;
        let mut clean_e0b_delta = 0u32;
        let mut clean_e1b_delta = 0u32;
        let mut has_eceb = false;
        let mut has_ee0b = false;
        let mut has_ee1b = false;
        let mut any_opt_resync = false;
        let mut eceb_resynced = false;
        let mut resynced_e0b: Option<u32> = None;
        let mut resynced_e1b: Option<u32> = None;
        let opt_gap_wrapped = self
            .ect_since_opt
            .get()
            .saturating_add(input.newly_acked_ect_bytes)
            >= U24_HALF_SPACE;
        let can_resync_opt = input.advancing_ack || input.newly_sacked != 0 || input.window_grew;

        if let Some(opt) = input.option
            && !self.rx_opt_disabled()
        {
            self.set_peer_opt_seen(true);
            let mut saw_clean_counter = false;
            if let Some(new_e0b) = opt.ee0b() {
                saw_clean_counter = true;
                if !opt_gap_wrapped
                    && let Some(delta) = u24_forward_delta(new_e0b, self.s_e0b.get())
                {
                    has_ee0b = true;
                    self.s_e0b = U24::new(new_e0b);
                    clean_e0b_delta = delta;
                    clean_opt = clean_opt.saturating_add(u64::from(delta));
                } else if can_resync_opt {
                    // Counter crossed >= 2^23 (half-space or full 2^24 wrap) during an
                    // optionless stretch: re-sync `s_e0b` and keep `has_ee0b = true` so
                    // clean `EE0B`-only ACKs do not fall into optionless Case B2!
                    has_ee0b = true;
                    self.s_e0b = U24::new(new_e0b);
                    any_opt_resync = true;
                    resynced_e0b = Some(new_e0b);
                }
            }
            if let Some(new_e1b) = opt.ee1b() {
                saw_clean_counter = true;
                if !opt_gap_wrapped
                    && let Some(delta) = u24_forward_delta(new_e1b, self.s_e1b.get())
                {
                    has_ee1b = true;
                    self.s_e1b = U24::new(new_e1b);
                    clean_e1b_delta = delta;
                    clean_opt = clean_opt.saturating_add(u64::from(delta));
                } else if can_resync_opt {
                    has_ee1b = true;
                    self.s_e1b = U24::new(new_e1b);
                    any_opt_resync = true;
                    resynced_e1b = Some(new_e1b);
                }
            }
            if let Some(new_ceb) = opt.eceb() {
                if let Some(delta) = u24_forward_delta(new_ceb, self.s_ceb.get()) {
                    has_eceb = true;
                    d_ceb = delta;
                    self.s_ceb = U24::new(new_ceb);
                } else if can_resync_opt {
                    self.s_ceb = U24::new(new_ceb);
                    any_opt_resync = true;
                    eceb_resynced = true;
                }
            }
            if saw_clean_counter && (can_resync_opt || !opt_gap_wrapped) {
                self.ect_since_opt = U24::new(0);
            } else {
                self.ect_since_opt = U24::new(
                    self.ect_since_opt
                        .get()
                        .saturating_add(input.newly_acked_ect_bytes)
                        .min(U24_HALF_SPACE),
                );
            }
        } else {
            self.ect_since_opt = U24::new(
                self.ect_since_opt
                    .get()
                    .saturating_add(input.newly_acked_ect_bytes)
                    .min(U24_HALF_SPACE),
            );
        }

        let newly_acked_ect = u64::from(input.newly_acked_ect_bytes);
        self.cum_ect_acked = self.cum_ect_acked.saturating_add(newly_acked_ect);
        if any_opt_resync {
            // Re-align cumulative byte baselines across a >= 2^23 (or >= 2^24) optionless gap
            // using mod-2^24 conservation: `(expected_ect - reported_clean) mod 2^24` is 0 on
            // clean-only stretches (zero phantom `+8`) while preserving exact unaccounted CE
            // byte deficits when mixed traffic crossed 2^23 or 2^24 without `ECEB`.
            if !eceb_resynced && (resynced_e0b.is_some() || resynced_e1b.is_some()) {
                let total_unaccounted = prev_unaccounted.saturating_add(newly_acked_ect);
                let e0b_mod24 = resynced_e0b.map_or(clean_e0b_delta, |v| {
                    v.wrapping_sub(old_s_e0b) & 0x00ff_ffff
                });
                let e1b_mod24 = resynced_e1b.map_or(clean_e1b_delta, |v| {
                    v.wrapping_sub(old_s_e1b) & 0x00ff_ffff
                });
                let reported_clean_mod24 = e0b_mod24.wrapping_add(e1b_mod24) & 0x00ff_ffff;
                let expected_total_mod24 = (total_unaccounted & 0x00ff_ffff) as u32;
                let missing_mod24 =
                    expected_total_mod24.wrapping_sub(reported_clean_mod24) & 0x00ff_ffff;
                if missing_mod24 < U24_HALF_SPACE && u64::from(missing_mod24) <= total_unaccounted
                {
                    let inferred_clean = total_unaccounted - u64::from(missing_mod24);
                    self.cum_opt_bytes = self
                        .cum_opt_bytes
                        .saturating_add(inferred_clean)
                        .saturating_add(u64::from(d_ceb));
                } else {
                    self.cum_opt_bytes = self.cum_ect_acked;
                }
            } else {
                self.cum_opt_bytes = self.cum_ect_acked;
            }
        } else {
            self.cum_opt_bytes = self
                .cum_opt_bytes
                .saturating_add(clean_opt)
                .saturating_add(u64::from(d_ceb));
        }

        let mut feedback_mangled_ce = false;
        let mss_bound = input.mss.max(1) as u64;
        let fresh_ect = newly_acked_ect.saturating_sub(prev_credit);
        if has_eceb {
            // Case A (ECEB present, RFC 9768 §3.2.2.5.2 & §3.2.3.2.5): reconcile `d_ceb` against
            // both the cumulative CE-packet count since `s_ceb` (`interval_cep`) and this ACK's
            // own newly-acked CE lower bound (`d_ceb - prev_unaccounted` at current-flight
            // `ack_seg_bound`) so earlier tiny CE segments or larger-MSS rounds cannot absorb
            // a fresh independent 8x full-MSS CE round.
            if d_ceb > 0 {
                let interval_cep = self
                    .s_cep
                    .wrapping_add(raw_d_cep)
                    .wrapping_sub(self.s_cep_at_ceb);
                let ect_pkts_since_ceb = self.s_ect_pkts_since_ceb();
                // RFC 9768 §3.2.3.2.5: if `s.ceb` increased while `s.cep` did NOT increase
                // (`interval_cep == 0`), and ACK/TX coverage proves strictly fewer than 8 ECT
                // segments were transmitted since `s_cep_at_ceb` (excluding D-SACK duplication,
                // acknowledged FIN, and unreconciled early TFO CE), the ACE field could not
                // have wrapped -> feedback mangling detected; disable sending ECT for the
                // remainder of the half-connection.
                if interval_cep == 0
                    && ect_pkts_since_ceb > 0
                    && ect_pkts_since_ceb < 8
                    && !input.is_dsack
                    && !input.acked_fin
                    && self.tfo_ce_unreconciled == 0
                    && u64::from(d_ceb) <= newly_acked_ect.saturating_add(prev_unaccounted)
                {
                    self.set_bleached(true);
                    self.set_send_ect(false);
                    feedback_mangled_ce = true;
                } else {
                    let seg_bound = u64::from(self.s_max_seg_since_ceb).max(mss_bound);
                    let min_interval_pkts = u64::from(d_ceb).div_ceil(seg_bound);
                    if min_interval_pkts > interval_cep {
                        d_cep = raw_d_cep + (min_interval_pkts - interval_cep).div_ceil(8) * 8;
                    }
                    if !self.flag(FLAG_UNCONFIRMED_CONSERVATIVE_WRAP) {
                        let ack_seg_bound = u64::from(self.s_flight_max_seg).max(mss_bound);
                        let fresh_max_pkts = fresh_ect.div_ceil(ack_seg_bound);
                        if fresh_max_pkts >= raw_d_cep + 8 {
                            let this_ack_ce_cap = fresh_ect
                                .saturating_sub(clean_opt.saturating_sub(prev_unaccounted));
                            let this_ack_ce_min = u64::from(d_ceb)
                                .saturating_sub(prev_unaccounted)
                                .min(this_ack_ce_cap);
                            let min_new_pkts = this_ack_ce_min.div_ceil(ack_seg_bound);
                            if min_new_pkts > raw_d_cep {
                                let wraps = (min_new_pkts - raw_d_cep)
                                    .div_ceil(8)
                                    .min((fresh_max_pkts - raw_d_cep) / 8);
                                d_cep = d_cep.max(raw_d_cep + wraps * 8);
                            } else if u64::from(self.s_max_seg_since_ceb) > ack_seg_bound {
                                // MSS/flight segment size shrank while prior optionless CE marks
                                // remained unconfirmed by `ECEB`: resolve an 8x shrunk-MSS wrap
                                // ambiguity conservatively per RFC 9768 §3.2.2.5.2.
                                let min_wrap_bytes = (raw_d_cep + 8).saturating_mul(ack_seg_bound);
                                if u64::from(d_ceb) >= min_wrap_bytes
                                    && this_ack_ce_cap >= min_wrap_bytes
                                {
                                    let min_shrunk_pkts = u64::from(d_ceb).div_ceil(ack_seg_bound);
                                    if min_shrunk_pkts > interval_cep {
                                        let wraps = (min_shrunk_pkts - interval_cep)
                                            .div_ceil(8)
                                            .min((fresh_max_pkts - raw_d_cep) / 8);
                                        d_cep = d_cep.max(raw_d_cep + wraps * 8);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            self.s_cep = self.s_cep.wrapping_add(d_cep);
            self.s_cep_at_ceb = self.s_cep;
            self.set_flag(FLAG_UNCONFIRMED_CONSERVATIVE_WRAP, false);
            self.s_max_seg_since_ceb = if input.flight_after == 0 {
                self.set_s_ect_pkts_since_ceb(0);
                0
            } else {
                self.s_flight_max_seg
            };
        } else if has_ee0b || has_ee1b {
            // Case B1 (clean byte counter option present without ECEB): reconcile cumulative
            // unaccounted ECT bytes against `interval_cep` since `s_cep_at_ceb` AND this ACK's
            // own newly-unaccounted CE lower bound (`unaccounted_cum - prev_unaccounted` at
            // `ack_seg_bound`, bounded by this ACK's own `fresh_ect` packet budget) so delayed
            // `EE0B` detects 8xMSS wraps even after short prior CE marks or MSS shrink, without
            // re-triggering on earlier optionless bursts or double-counting CE marks!
            let unaccounted_cum = self.cum_ect_acked.saturating_sub(self.cum_opt_bytes);
            let interval_cep = self
                .s_cep
                .wrapping_add(raw_d_cep)
                .wrapping_sub(self.s_cep_at_ceb);
            let wrap_seg_bound = u64::from(self.s_max_seg_since_ceb)
                .max(u64::from(self.s_flight_max_seg))
                .max(mss_bound);
            let min_total_pkts = unaccounted_cum.div_ceil(wrap_seg_bound);
            let ack_seg_bound = u64::from(self.s_flight_max_seg).max(mss_bound);
            let fresh_max_pkts = fresh_ect.div_ceil(ack_seg_bound);
            if has_ee0b && min_total_pkts > interval_cep && fresh_max_pkts >= raw_d_cep + 8 {
                let wraps = (min_total_pkts - interval_cep)
                    .div_ceil(8)
                    .min((fresh_max_pkts - raw_d_cep) / 8);
                d_cep = raw_d_cep + wraps * 8;
            } else {
                let missing_pkts = min_total_pkts
                    .saturating_sub(interval_cep)
                    .min(fresh_max_pkts);
                if missing_pkts >= 8 {
                    d_cep = raw_d_cep + (missing_pkts & !7);
                }
            }
            if has_ee0b
                && !self.flag(FLAG_UNCONFIRMED_CONSERVATIVE_WRAP)
                && fresh_max_pkts >= raw_d_cep + 8
            {
                let this_ack_ce_cap =
                    fresh_ect.saturating_sub(clean_opt.saturating_sub(prev_unaccounted));
                let this_ack_ce_min = unaccounted_cum
                    .saturating_sub(prev_unaccounted)
                    .min(this_ack_ce_cap);
                let min_new_pkts = this_ack_ce_min.div_ceil(ack_seg_bound);
                if min_new_pkts > raw_d_cep {
                    let wraps = (min_new_pkts - raw_d_cep)
                        .div_ceil(8)
                        .min((fresh_max_pkts - raw_d_cep) / 8);
                    d_cep = d_cep.max(raw_d_cep + wraps * 8);
                } else if u64::from(self.s_max_seg_since_ceb) > ack_seg_bound {
                    let min_wrap_bytes = (raw_d_cep + 8).saturating_mul(ack_seg_bound);
                    if unaccounted_cum >= min_wrap_bytes && this_ack_ce_cap >= min_wrap_bytes {
                        let min_shrunk_pkts = unaccounted_cum.div_ceil(ack_seg_bound);
                        if min_shrunk_pkts > interval_cep {
                            let wraps = (min_shrunk_pkts - interval_cep)
                                .div_ceil(8)
                                .min((fresh_max_pkts - raw_d_cep) / 8);
                            d_cep = d_cep.max(raw_d_cep + wraps * 8);
                        }
                    }
                }
            }
            self.s_cep = self.s_cep.wrapping_add(d_cep);
            // If clean `EE0B` proves that earlier conservative optionless +8 wrap(s) exceed
            // the remaining unaccounted CE bytes by >= 8 wraps (including partial-error bursts
            // such as `1 CE + 8 clean` where `unaccounted_cum > 0`), advance `s_cep_at_ceb`
            // past the refuted conservative wrap(s) so they cannot absorb a subsequent real
            // congestion event!
            if has_ee0b
                && d_cep == raw_d_cep
                && self.flag(FLAG_UNCONFIRMED_CONSERVATIVE_WRAP)
                && self.s_cep > self.s_cep_at_ceb
            {
                let excess_cep = self
                    .s_cep
                    .wrapping_sub(self.s_cep_at_ceb)
                    .saturating_sub(min_total_pkts);
                let refuted_wraps = excess_cep & !7;
                if refuted_wraps != 0 {
                    self.s_cep_at_ceb = self.s_cep_at_ceb.wrapping_add(refuted_wraps);
                    self.set_flag(FLAG_UNCONFIRMED_CONSERVATIVE_WRAP, false);
                } else if self.cum_ect_acked <= self.cum_opt_bytes {
                    self.set_flag(FLAG_UNCONFIRMED_CONSERVATIVE_WRAP, false);
                }
            }
            // Whenever clean `EE0B`/`EE1B` confirms zero unaccounted CE bytes remain and no
            // unreconciled `s_cep` delta is pending since `s_cep_at_ceb`, settle
            // `s_max_seg_since_ceb` to the active flight bound so prior larger-MSS clean rounds
            // never leak stale segment sizes across `lower_mss` into future CE rounds!
            if self.cum_ect_acked <= self.cum_opt_bytes && self.s_cep == self.s_cep_at_ceb {
                self.s_max_seg_since_ceb = if input.flight_after == 0 {
                    self.set_s_ect_pkts_since_ceb(0);
                    0
                } else {
                    self.s_flight_max_seg
                };
            }
        } else {
            // Case B2 (optionless, RFC 9768 Appendix A.2.1): one-shot per-ACK mod-8 wrap
            // check bounded by both this ACK's newly acked ECT bytes and cumulative excess.
            let unaccounted_cum = self.cum_ect_acked.saturating_sub(self.cum_opt_bytes);
            let unaccounted_for_wrap = newly_acked_ect.min(unaccounted_cum);
            let wrap_seg_bound = u64::from(self.s_flight_max_seg).max(mss_bound);
            let d_pkts = unaccounted_for_wrap / wrap_seg_bound;
            if d_pkts >= d_cep {
                let new_d_cep = d_pkts - ((d_pkts - d_cep) & 7);
                if new_d_cep > raw_d_cep {
                    self.set_flag(FLAG_UNCONFIRMED_CONSERVATIVE_WRAP, true);
                }
                d_cep = new_d_cep;
            }
            self.s_cep = self.s_cep.wrapping_add(d_cep);
        }

        if eceb_resynced {
            self.s_cep_at_ceb = self.s_cep;
            self.set_flag(FLAG_UNCONFIRMED_CONSERVATIVE_WRAP, false);
        }

        // Reconcile early TFO CE packet counts that were already reacted to via `ECEB` on the
        // Table 3 3rd-leg ACK (where wire `ACE` did not expose `r_cep & 7`) without triggering
        // a second cwnd cut when byte counters confirm zero new CE bytes on this ACK.
        let has_real_feedback =
            raw_d_cep > 0 || newly_acked_ect > 0 || clean_opt > 0 || d_ceb > 0;
        let unreconciled = if has_real_feedback {
            core::mem::take(&mut self.tfo_ce_unreconciled)
        } else {
            0
        };
        let reconciled_tfo = unreconciled != 0
            && d_ceb == 0
            && !input.acked_fin
            && d_cep > 0
            && d_cep <= u64::from(unreconciled)
            && (has_eceb || (input.flight_after == 0 && self.cum_opt_bytes >= self.cum_ect_acked));
        if reconciled_tfo {
            self.s_cep_at_ceb = self.s_cep;
        }
        let ecn_signal = (d_cep > 0 && !reconciled_tfo) || feedback_mangled_ce;

        if self.cum_opt_bytes > self.cum_ect_acked {
            if input.flight_after == 0 || (input.sack_receive && input.is_dsack) {
                self.cum_ect_acked = self.cum_opt_bytes;
            } else if self.cum_opt_bytes - self.cum_ect_acked >= u64::from(input.flight_after) {
                // With `flight_after > 0`, at least one segment at `snd_una` has not yet arrived,
                // so excess credit `>= flight_after` proves duplicate bytes. Trim only the excess
                // above the maximum possible in-flight OOO bytes (`flight_after - mss`) instead of
                // wiping all credit, so un-SACKed OOO ECT bytes are not double-counted on gap fill.
                let max_ooo = u64::from(input.flight_after).saturating_sub(mss_bound);
                self.cum_ect_acked = self.cum_opt_bytes - max_ooo;
            }
        }
        if input.flight_after == 0 {
            self.s_flight_max_seg = 0;
            if has_eceb && (has_ee0b || has_ee1b) {
                self.cum_ect_acked = self.cum_opt_bytes;
            }
        }
        (d_cep, d_ceb, ecn_signal)
    }

    #[inline]
    pub fn opt_pending(&self) -> bool {
        !self.tx_opt_disabled()
            && (!self.opt_emitted()
                || self.client_first_data_opt_pending()
                || self.r_e0b != self.sent_e0b
                || self.r_ceb != self.sent_ceb
                || self.r_e1b != self.sent_e1b)
    }

    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3
    //# It is RECOMMENDED
    //# to implement both sending and receiving of AccECN Options.
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3
    //# Even if a developer does not implement
    //# logic to understand received AccECN Options, it is RECOMMENDED that
    //# they implement logic to send AccECN Options.
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3
    //# If a Data Receiver intends to send an AccECN Option at any time
    //# during the rest of the connection, it is RECOMMENDED to also test
    //# path traversal of the AccECN Option as specified in Section 3.2.3.2.
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.1
    //# Whenever the Data Receiver includes any of the counter fields (ECEB,
    //# EE0B, EE1B) in an AccECN Option, it MUST encode the 24 least
    //# significant bits of the current value of the associated counter into
    //# the field (respectively r.ceb, r.e0b, r.e1b).
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.2.1
    //# A host MAY omit an AccECN Option in any of the above three cases
    //# because of insufficient option space or because it has cached
    //# knowledge that the packet would be likely to be blocked on the path
    //# to the other host if it included an AccECN Option.
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.3
    //# Recommended Simple Scheme:  The Data Receiver SHOULD include an
    //# AccECN TCP Option on every scheduled ACK if any byte counter has
    //# incremented since the last ACK.
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.3
    //# Necessary Option Length:  When TCP Option space is limited, an AccECN
    //# TCP Option MAY be truncated to omit one or two fields from the end
    //# of the option, as indicated by the permitted variants listed in
    //# Table 5, provided that the counter(s) that have changed since the
    //# previous AccECN TCP Option are not omitted.
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.3
    //# If there is insufficient space to include an AccECN TCP Option
    //# containing the counter(s) that have changed since the previous
    //# AccECN TCP Option, then the entire AccECN TCP Option MUST be
    //# omitted.
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.3
    //# Change-Triggered AccECN TCP Options:  If an arriving packet
    //# increments a different byte counter to that incremented by the
    //# previous packet, the Data Receiver SHOULD feed it back in an
    //# AccECN Option on the next scheduled ACK.
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.3
    //# *  the Data Receiver SHOULD include a counter that has continued
    //# to increment on the next scheduled ACK following a change-
    //# triggered AccECN TCP Option;
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.3
    //# *  while the same counter continues to increment, it SHOULD
    //# include the counter every n ACKs as consistently as possible,
    //# where n can be chosen by the implementer;
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.3
    //# *  it SHOULD always include an AccECN Option if the r.ceb counter
    //# is incrementing and it MAY include an AccECN Option if r.e0b or
    //# r.e1b is incrementing;
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.2.3.3
    //# *  it SHOULD include each counter at least once for every 2^22
    //# bytes incremented to prevent overflow during continual
    //# repetition.
    pub fn select_option(&self, is_handshake: bool, avail: usize) -> Option<wire::AccEcnOption> {
        if self.tx_opt_disabled() {
            return None;
        }
        if is_handshake {
            if avail >= 12 {
                return wire::AccEcnOption::new(
                    wire::AccEcnOrder::Order0,
                    3,
                    self.r_e0b.get(),
                    self.r_ceb.get(),
                    self.r_e1b.get(),
                );
            }
            // RFC 9768 §3.2.3.3: when 3 fields (12B) do not fit on a handshake ACK (e.g. 29B
            // reservation on a TFO 3rd-leg ACK) but 8B fits and byte counter(s) changed from
            // early TFO data, emit the minimal 8B 1- or 2-field option covering the changed
            // counter(s) instead of falling straight to an empty 4B option.
            let d0 = self.r_e0b != self.sent_e0b;
            let dce = self.r_ceb != self.sent_ceb;
            let d1 = self.r_e1b != self.sent_e1b;
            if avail >= 8 && (d0 || dce || d1) {
                let fields0: u8 = if d1 {
                    3
                } else if dce {
                    2
                } else {
                    1
                };
                let fields1: u8 = if d0 {
                    3
                } else if dce {
                    2
                } else {
                    1
                };
                let (order, fields) =
                    if fields1 < fields0 || (fields1 == fields0 && self.last_changed_ect1()) {
                        (wire::AccEcnOrder::Order1, fields1)
                    } else {
                        (wire::AccEcnOrder::Order0, fields0)
                    };
                if fields <= 2 {
                    let cur = match order {
                        wire::AccEcnOrder::Order0 => {
                            [self.r_e0b.get(), self.r_ceb.get(), self.r_e1b.get()]
                        }
                        wire::AccEcnOrder::Order1 => {
                            [self.r_e1b.get(), self.r_ceb.get(), self.r_e0b.get()]
                        }
                    };
                    return wire::AccEcnOption::from_wire_fields(order, fields, cur);
                }
            }
            if self.opt_emitted() && (d0 || dce || d1) {
                return None;
            }
            return if avail >= 4 {
                Some(wire::AccEcnOption::empty(wire::AccEcnOrder::Order0))
            } else {
                None
            };
        }
        let d0 = self.r_e0b != self.sent_e0b;
        let dce = self.r_ceb != self.sent_ceb;
        let d1 = self.r_e1b != self.sent_e1b;
        if self.opt_emitted() && !d0 && !dce && !d1 {
            return None;
        }
        // RFC 9768 §3.2.3.3: pick Order 0 (e0b, ceb, e1b) vs Order 1 (e1b, ceb, e0b)
        // requiring the fewest fields to include ALL counters changed since the last
        // AccECN option; if all changed counters do not fit in `avail`, MUST omit.
        let fields0: u8 = if !self.opt_emitted() || d1 {
            3
        } else if dce {
            2
        } else {
            1
        };
        let fields1: u8 = if !self.opt_emitted() || d0 {
            3
        } else if dce {
            2
        } else {
            1
        };
        let (order, fields) =
            if fields1 < fields0 || (fields1 == fields0 && self.last_changed_ect1()) {
                (wire::AccEcnOrder::Order1, fields1)
            } else {
                (wire::AccEcnOrder::Order0, fields0)
            };
        let needed_bytes = if fields == 3 { 12 } else { 8 };
        if avail < needed_bytes {
            return None;
        }
        let cur = match order {
            wire::AccEcnOrder::Order0 => [self.r_e0b.get(), self.r_ceb.get(), self.r_e1b.get()],
            wire::AccEcnOrder::Order1 => [self.r_e1b.get(), self.r_ceb.get(), self.r_e0b.get()],
        };
        wire::AccEcnOption::from_wire_fields(order, fields, cur)
    }

    pub fn commit_option(&mut self, opt: wire::AccEcnOption) {
        self.set_opt_emitted(true);
        if let Some(v) = opt.ee0b() {
            self.sent_e0b = U24::new(v);
        }
        if let Some(v) = opt.eceb() {
            self.sent_ceb = U24::new(v);
        }
        if let Some(v) = opt.ee1b() {
            self.sent_e1b = U24::new(v);
        }
    }
}
