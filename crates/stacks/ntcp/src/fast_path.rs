//! 1-cache-line (64 B) single-small-packet RPC fast path for `ntcp`.
//!
//! All fields in [`HotFastPathConn`] are plain primitives (`neigh_id` and `tx_slot` are
//! opaque tokens owned by `ntcp-host` and `ntcp-native` respectively), preserving
//! `#![no_std]` and the strict crate DAG (`ntcp` -> `ntcp-host` -> `ntcp-native`).

use crate::{ConnectionId, Endpoint, Instant, wire};

/// Sentinel value for an absent 16-bit opaque index (`neigh_id`, `tx_slot`).
pub const FAST_PATH_NONE_U16: u16 = u16::MAX;

/// Maximum concurrent unacknowledged in-flight replies per connection on the
/// pipelined RPC fast path.
pub const FAST_PATH_MAX_PIPE_FLIGHT: u16 = 1024;

/// Default per-flight payload size (bytes) supported by the fixed-slot fast-path
/// retransmit ring (standard 1500 B Ethernet IPv4 MSS = 1500 - 20 - 20).
pub(crate) const FAST_PATH_RETX_SLOT_BYTES: u16 = 1460;

/// Whether a caller passing `max_payload_per_flight` accepts live GSO
/// super-segments (`gso_segs > 1`, total payload up to `max_payload_per_flight`).
///
/// Fixed 1460 B scalar retx-ring callers pass `FAST_PATH_RETX_SLOT_BYTES` (`1460`)
/// and only accept single scalar segments `<= min(eff_mss, 1460)`. Chunk-backed
/// callers pass a limit strictly exceeding both `1460` and `eff_mss` (typically
/// `u16::MAX`), admitting clean jumbo scalar segments `<= eff_mss` AND clean GSO
/// super-segments up to `max_payload_per_flight` with `seg_mss <= eff_mss`.
#[inline(always)]
pub(crate) const fn fast_path_allows_gso_flights(
    eff_mss: u16,
    max_payload_per_flight: u16,
) -> bool {
    max_payload_per_flight > FAST_PATH_RETX_SLOT_BYTES && max_payload_per_flight > eff_mss
}

/// Caller-driven maximum effective send window (`FAST_PATH_MAX_PIPE_FLIGHT * max_flight_bytes`)
/// shared identically by idle pre-checks, live-flight pre-checks, rejection diagnosis,
/// and formal graduation:
/// - Fixed-slot callers (`max_payload_per_flight <= FAST_PATH_RETX_SLOT_BYTES` or `<= eff_mss`):
///   `1024 * min(eff_mss, max_payload_per_flight)` (e.g. `~1.48 MiB` at 1460 B).
/// - Chunk-backed GSO callers (`max_payload_per_flight > 1460 && max_payload_per_flight > eff_mss`):
///   `1024 * max_payload_per_flight` (up to `~64 MiB` for `u16::MAX`).
#[inline(always)]
pub(crate) const fn fast_path_max_window(eff_mss: u16, max_payload_per_flight: u16) -> u32 {
    let max_flight_bytes = if fast_path_allows_gso_flights(eff_mss, max_payload_per_flight) {
        max_payload_per_flight
    } else if eff_mss < max_payload_per_flight {
        eff_mss
    } else {
        max_payload_per_flight
    };
    (FAST_PATH_MAX_PIPE_FLIGHT as u32).saturating_mul(max_flight_bytes as u32)
}

/// Internal `HotFastPathConn::tx_slot` packing for the pipelined fast path
/// (bit 14 is always 0 so `FAST_PATH_NONE_U16 = 0xFFFF` remains unambiguously unset).
const PIPE_SLOT_CC_ACTIVE: u16 = 1 << 15;
pub(crate) const PIPE_SLOT_WND_REM: u16 = 1 << 14;
const PIPE_SLOT_MULTI_RX: u16 = 1 << 13;
const PIPE_SLOT_COUNT_MASK: u16 = 0x0fff;

/// Sentinel value for `HotFastPathConn::min_rtt_us` when RTT exceeds 65.534 ms or
/// has not yet been sampled, deferring RACK min-RTT tracking to cold state.
pub const FAST_PATH_MIN_RTT_COLD: u16 = u16::MAX;

/// Master fast-path eligibility gate: connection is `Established`, has no
/// loss/SACK/OOO/FIN/URG/ECN/PMTUD/PTB/pacing/keepalive/cork/more/tx_ts/rx_ts/
/// queued-RX/multi-flight state, has valid `neigh_id`, and `snd_wnd`, `cwnd`,
/// `rcv_wnd` all cover at least one `mss`.
pub const FAST_PATH_OK: u32 = 1 << 0;
/// RFC 7323 Timestamps negotiated on this connection.
pub const FAST_PATH_FLAG_TIMESTAMPS: u32 = 1 << 1;
/// RFC 7323 Window Scaling negotiated on this connection.
pub const FAST_PATH_FLAG_SCALING: u32 = 1 << 2;
/// Single-flight reply span `[snd_una, snd_nxt)` is currently unacknowledged.
pub const FAST_PATH_FLAG_HAS_FLIGHT: u32 = 1 << 3;
/// An incoming fast-path request awaits a piggybacked or delayed ACK.
pub const FAST_PATH_FLAG_ACK_PENDING: u32 = 1 << 4;
/// Delayed ACK was armed (`last_ack_sent != rcv_nxt`, RFC 7323 §4.3).
pub const FAST_PATH_FLAG_ACK_DELAYED: u32 = 1 << 5;
/// Cold state exists and must be synchronized on fast-path exit.
pub const FAST_PATH_FLAG_HAS_COLD: u32 = 1 << 6;
/// Backend completes the TCP checksum (emit pseudo-header sum only).
pub const FAST_PATH_FLAG_TX_CSUM_OFFLOAD: u32 = 1 << 7;

/// Bit-field shifts and masks within `HotFastPathConn::hot_flags`.
pub const FAST_PATH_STATE_SHIFT: u32 = 8;
pub const FAST_PATH_STATE_MASK: u32 = 0xF << FAST_PATH_STATE_SHIFT;
pub const FAST_PATH_LOCAL_SCALE_SHIFT: u32 = 12;
pub const FAST_PATH_LOCAL_SCALE_MASK: u32 = 0xF << FAST_PATH_LOCAL_SCALE_SHIFT;
pub const FAST_PATH_PEER_SCALE_SHIFT: u32 = 16;
pub const FAST_PATH_PEER_SCALE_MASK: u32 = 0xF << FAST_PATH_PEER_SCALE_SHIFT;
pub const FAST_PATH_CFG_ID_SHIFT: u32 = 20;
pub const FAST_PATH_CFG_ID_MASK: u32 = 0xF << FAST_PATH_CFG_ID_SHIFT;

/// Internal `hot_flags` parity bits (bits 20..31).
pub(crate) const FAST_PATH_FLAG_HAS_SRTT: u32 = 1 << 20;
pub(crate) const FAST_PATH_FLAG_RTT_SAMPLED: u32 = 1 << 21;
pub(crate) const FAST_PATH_FLAG_ZERO_RTT_BLOCKED: u32 = 1 << 22;
pub(crate) const FAST_PATH_FLAG_LAST_RTT_IN_META: u32 = 1 << 23;
pub(crate) const FAST_PATH_FLAG_RCV_TUNED: u32 = 1 << 24;
pub(crate) const FAST_PATH_FLAG_ADAPTIVE_ACK: u32 = 1 << 25;
pub(crate) const FAST_PATH_FLAG_ATO_AT_FLOOR: u32 = 1 << 26;
pub(crate) const FAST_PATH_FLAG_NS_TIMEBASE: u32 = 1 << 27;
pub(crate) const FAST_PATH_FLAG_HYSTART_ACTIVE: u32 = 1 << 28;
pub(crate) const FAST_PATH_FLAG_WND_THRESH_IS_MSS: u32 = 1 << 29;
pub(crate) const FAST_PATH_FLAG_RX_TIME_IN_META: u32 = 1 << 30;
/// Set when `receive_tuned && (rcv_ssthresh as usize) < receive_capacity`.
/// Normal `input_connected` only calls `grow_window` for in-order segments with
/// `count >= 128`, so `< 128 B` RPCs stay on `FAST_PATH_OK` with bit-exact
/// `read_window_ceiling()`, while `>= 128 B` requests fall back to slow path.
pub(crate) const FAST_PATH_FLAG_RCV_GROW_NEEDED: u32 = 1 << 31;

/// Mask applied to TCP header word 3 (`(doff << 28) | (flags << 16) | window`)
/// to validate the top 16 bits (exact `doff`, reserved == 0, `ACK` set, no
/// `FIN/SYN/RST/URG/ECE/CWR`, ignoring `PSH`). The low 16-bit peer window is
/// checked separately against `>= mss` so normal peer window jitter (e.g.
/// `63 <-> 64` or DRS growth) stays on the 1-CL fast path.
const PRED_HDR_MASK: u32 = 0xfff7_0000;

/// Aligned RFC 7323 Timestamp option header `[NOP=1, NOP=1, Kind=8, Len=10]`.
const ALIGNED_TSOPT_WORD: u32 = 0x0101_080a;

/// Parse RFC 9293 §3.1 / RFC 7323 valid 12-byte TCP option blocks carrying ONLY
/// a single Timestamp option in non-Linux padding order (zero hot-path cost on
/// the common `[NOP, NOP, TS]` layout):
/// - `[TS(10), EOL(0), _]` (e.g., TAS, lwIP, mTCP — RFC 9293 §3.1: EOL ends options)
/// - `[TS(10), NOP(1), EOL(0) | NOP(1)]`
/// - `[NOP(1), TS(10), EOL(0) | NOP(1)]`
#[cold]
#[inline(never)]
fn parse_alt_12b_tsopt(opt: &[u8; 12]) -> Option<(u32, u32)> {
    if opt[0] == 0x08 && opt[1] == 0x0a {
        if opt[10] == 0x00 || (opt[10] == 0x01 && (opt[11] == 0x00 || opt[11] == 0x01)) {
            let ts_val = u32::from_be_bytes([opt[2], opt[3], opt[4], opt[5]]);
            let ts_ecr = u32::from_be_bytes([opt[6], opt[7], opt[8], opt[9]]);
            return Some((ts_val, ts_ecr));
        }
        return None;
    }
    if opt[0] == 0x01
        && opt[1] == 0x08
        && opt[2] == 0x0a
        && (opt[11] == 0x00 || opt[11] == 0x01)
    {
        let ts_val = u32::from_be_bytes([opt[3], opt[4], opt[5], opt[6]]);
        let ts_ecr = u32::from_be_bytes([opt[7], opt[8], opt[9], opt[10]]);
        return Some((ts_val, ts_ecr));
    }
    None
}

/// Maximum RTT sample accepted on the fast path in microsecond timebase (60 s).
const MAX_FAST_RTT_US: u32 = 60_000_000;
/// Maximum RTT sample accepted on the fast path in nanosecond timebase (2 s,
/// keeping `rtt_us * 1_000` safely within `u32` ticks without overflow).
const MAX_FAST_NS_RTT_US: u32 = 2_000_000;

/// Bit-exact RFC 6298 EWMA matching `recovery::smooth::<SHIFT>` (arithmetic
/// right shift rounding toward negative infinity).
#[inline(always)]
fn smooth_u32<const SHIFT: u32>(old: u32, sample: u32) -> u32 {
    let delta = i64::from(sample) - i64::from(old);
    (i64::from(old) + (delta >> SHIFT)) as u32
}

/// 1-cache-line (64 B) established single-flight small-packet RPC state.
///
/// 256 connections occupy 16 KiB (50% of Cascade Lake's 32 KiB L1D; 33% of
/// Ice Lake's 48 KiB L1D). Cold/general TCP state lives separately and is
/// never touched on fast-path hits.
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug)]
pub struct HotFastPathConn {
    /// Port pair `(local_port << 16) | remote_port` (matches `Connection::wire_ports`).
    pub wire_ports: u32,
    /// Peer IPv4 address in network byte order (`u32::from_ne_bytes(octets)`).
    pub ipv4_dst: u32,
    /// Latest in-order peer wire receive window (`>= mss` after peer scale).
    pub peer_wnd_wire: u16,
    /// Microseconds elapsed from `last_tx_us` to the latest fast-path RX /
    /// RTT sample (`u16::MAX` sentinel defers exact timestamps to `FastPathSlotMeta`).
    pub last_rx_delta_us: u16,
    /// Packed `FAST_PATH_*` fast-path gate, negotiation bits, state, window scales,
    /// and parity flags.
    pub hot_flags: u32,
    /// Cumulative ACK edge (`SND.UNA`).
    pub snd_una: u32,
    /// Next sequence number to send (`SND.NXT`). Single-flight payload span is
    /// implicitly `[snd_una, snd_nxt)` while `FAST_PATH_FLAG_HAS_FLIGHT` is set.
    pub snd_nxt: u32,
    /// Next expected receive sequence number (`RCV.NXT`).
    pub rcv_nxt: u32,
    /// Peer `TSval` to echo as `TSecr` (RFC 7323 §4.3).
    pub ts_recent: u32,
    /// Local RFC 7323 `TSval` offset.
    pub ts_offset: u32,
    /// 4-in-1 32-bit microsecond clock (71.5-minute wrap): single-flight RACK
    /// send time, RTT start, RFC 5681 §4.1 idle-restart check, and FIFO
    /// RTO/TLP timeout anchor.
    pub last_tx_us: u32,
    /// Unscaled smoothed RTT in caller ticks (bit-exact `RttEstimator::srtt`).
    pub srtt_ticks: u32,
    /// Unscaled RTT variance in caller ticks (bit-exact `RttEstimator::variance`).
    pub rttvar_ticks: u32,
    /// Conservative floor of RTO in 16 µs units (for RFC 5681 §4.1 idle check).
    pub rto_16us: u16,
    /// Minimum RTT in exact 1 µs units (`0..65.534 ms`; `FAST_PATH_MIN_RTT_COLD`
    /// defers to cold RACK buckets). Preserves sub-16 µs LAN RTT precision.
    pub min_rtt_us: u16,
    /// Effective TCP payload MSS (excluding TCP options).
    pub mss: u16,
    /// Pre-shifted candidate wire receive window (`(read_window_ceiling >> shift).min(u16::MAX)`).
    pub rcv_wnd_wire: u16,
    /// Precomputed IPv4 pseudo-header base sum (addresses + protocol 6).
    pub pseudo_sum: u16,
    /// Opaque index into `ntcp-host::FastPathEgressTable` (`FAST_PATH_NONE_U16` = unset).
    pub neigh_id: u16,
    /// Opaque index into `FastPathRetxRing` or direct TX SQ (`FAST_PATH_NONE_U16` = none).
    pub tx_slot: u16,
    /// Unopened receive-window deficit `candidate_bytes - receive_window` for
    /// exact RFC 9293 §3.8.6.2.2 receiver SWS & monotonic right-edge parity.
    pub rcv_wnd_deficit: u16,
}

impl Default for HotFastPathConn {
    fn default() -> Self {
        Self {
            wire_ports: 0,
            ipv4_dst: 0,
            peer_wnd_wire: 0,
            last_rx_delta_us: u16::MAX,
            hot_flags: 0,
            snd_una: 0,
            snd_nxt: 0,
            rcv_nxt: 0,
            ts_recent: 0,
            ts_offset: 0,
            last_tx_us: 0,
            srtt_ticks: 0,
            rttvar_ticks: 0,
            rto_16us: 0,
            min_rtt_us: FAST_PATH_MIN_RTT_COLD,
            mss: 0,
            rcv_wnd_wire: 0,
            pseudo_sum: 0,
            neigh_id: FAST_PATH_NONE_U16,
            tx_slot: FAST_PATH_NONE_U16,
            rcv_wnd_deficit: 0,
        }
    }
}

impl HotFastPathConn {
    #[inline(always)]
    pub const fn fast_ok(&self) -> bool {
        (self.hot_flags & FAST_PATH_OK) != 0
    }

    #[inline(always)]
    pub const fn has_flight(&self) -> bool {
        (self.hot_flags & FAST_PATH_FLAG_HAS_FLIGHT) != 0
    }

    #[inline(always)]
    pub const fn flight_bytes(&self) -> u32 {
        self.snd_nxt.wrapping_sub(self.snd_una)
    }
}

const _: () = {
    use core::mem::{align_of, offset_of, size_of};
    assert!(size_of::<HotFastPathConn>() == 64);
    assert!(align_of::<HotFastPathConn>() == 64);
    assert!(offset_of!(HotFastPathConn, wire_ports) == 0);
    assert!(offset_of!(HotFastPathConn, ipv4_dst) == 4);
    assert!(offset_of!(HotFastPathConn, peer_wnd_wire) == 8);
    assert!(offset_of!(HotFastPathConn, last_rx_delta_us) == 10);
    assert!(offset_of!(HotFastPathConn, hot_flags) == 12);
    assert!(offset_of!(HotFastPathConn, snd_una) == 16);
    assert!(offset_of!(HotFastPathConn, snd_nxt) == 20);
    assert!(offset_of!(HotFastPathConn, rcv_nxt) == 24);
    assert!(offset_of!(HotFastPathConn, ts_recent) == 28);
    assert!(offset_of!(HotFastPathConn, ts_offset) == 32);
    assert!(offset_of!(HotFastPathConn, last_tx_us) == 36);
    assert!(offset_of!(HotFastPathConn, srtt_ticks) == 40);
    assert!(offset_of!(HotFastPathConn, rttvar_ticks) == 44);
    assert!(offset_of!(HotFastPathConn, rto_16us) == 48);
    assert!(offset_of!(HotFastPathConn, min_rtt_us) == 50);
    assert!(offset_of!(HotFastPathConn, mss) == 52);
    assert!(offset_of!(HotFastPathConn, rcv_wnd_wire) == 54);
    assert!(offset_of!(HotFastPathConn, pseudo_sum) == 56);
    assert!(offset_of!(HotFastPathConn, neigh_id) == 58);
    assert!(offset_of!(HotFastPathConn, tx_slot) == 60);
    assert!(offset_of!(HotFastPathConn, rcv_wnd_deficit) == 62);
};

/// 8-byte IPv4/TCP demux key matching `HotFastPathConn::{ipv4_dst, wire_ports}`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub struct FastPathDemuxKey {
    /// Peer IPv4 address in network byte order.
    pub peer_ipv4_be: u32,
    /// `(local_port << 16) | remote_port` (matches `HotFastPathConn::wire_ports`).
    pub wire_ports: u32,
}

impl FastPathDemuxKey {
    #[inline(always)]
    pub const fn as_u64(self) -> u64 {
        (self.peer_ipv4_be as u64) | ((self.wire_ports as u64) << 32)
    }
}

/// Outcome of attempting `Endpoint::fast_path_rx_accept` on one incoming TCP segment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FastPathRxOutcome {
    /// In-order RPC request accepted on the 1-CL fast path.
    /// Payload resides at `tcp_bytes[payload_offset..payload_offset + payload_len]`.
    FastData {
        slot: u32,
        payload_offset: u16,
        payload_len: u16,
        /// Prior unacked `tx_slot` retired by this segment's ACK, or `FAST_PATH_NONE_U16`.
        retired_tx_slot: u16,
    },
    /// In-order pure ACK accepted on the 1-CL fast path.
    FastPureAck {
        slot: u32,
        /// Prior unacked `tx_slot` retired by this ACK, or `FAST_PATH_NONE_U16`.
        retired_tx_slot: u16,
    },
    /// Segment or connection requires the full general TCP state machine.
    SlowPath,
}

/// Outcome of attempting `Endpoint::fast_path_tx_reply` for one single-segment reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FastPathTxOutcome {
    /// TCP header written into `tcp_hdr_out[..tcp_header_len]`; caller emits
    /// the 34-byte L2+L3 header using `neigh_id` and `ipv4_dst_be`.
    Fast {
        tcp_header_len: u8,
        neigh_id: u16,
        ipv4_dst_be: u32,
        /// Previously occupied `tx_slot` if any (`FAST_PATH_NONE_U16` on single-flight).
        replaced_tx_slot: u16,
    },
    /// Reply requires the general write/offer/segmentation path.
    SlowPath,
}

/// Structured fallback reason for `Endpoint::fast_path_rx_accept_pipelined`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum FastPathRxFallbackReason {
    SlotNotFast = 0,
    TupleMismatch = 1,
    HeaderFlagsOrOptions = 2,
    SeqOutOfOrder = 3,
    AckOutOfRange = 4,
    DuplicateAck = 5,
    PawsFailed = 6,
    PeerWindowSmall = 7,
    PayloadTooLarge = 8,
    ReceiveWindowExhausted = 9,
    RxQueueDepthLimit = 10,
    DrsGrowNeeded = 11,
    AdaptiveAckImmediate = 12,
    RttRangeOrClock = 13,
    DelayedAckThreshold = 14,
}

impl FastPathRxFallbackReason {
    pub const COUNT: usize = 15;
    pub const ALL: [Self; Self::COUNT] = [
        Self::SlotNotFast,
        Self::TupleMismatch,
        Self::HeaderFlagsOrOptions,
        Self::SeqOutOfOrder,
        Self::AckOutOfRange,
        Self::DuplicateAck,
        Self::PawsFailed,
        Self::PeerWindowSmall,
        Self::PayloadTooLarge,
        Self::ReceiveWindowExhausted,
        Self::RxQueueDepthLimit,
        Self::DrsGrowNeeded,
        Self::AdaptiveAckImmediate,
        Self::RttRangeOrClock,
        Self::DelayedAckThreshold,
    ];

    #[inline(always)]
    pub const fn index(self) -> usize {
        self as usize
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::SlotNotFast => "slot_not_fast",
            Self::TupleMismatch => "tuple_mismatch",
            Self::HeaderFlagsOrOptions => "header_flags_or_options",
            Self::SeqOutOfOrder => "seq_out_of_order",
            Self::AckOutOfRange => "ack_out_of_range",
            Self::DuplicateAck => "duplicate_ack",
            Self::PawsFailed => "paws_failed",
            Self::PeerWindowSmall => "peer_window_small",
            Self::PayloadTooLarge => "payload_too_large",
            Self::ReceiveWindowExhausted => "receive_window_exhausted",
            Self::RxQueueDepthLimit => "rx_queue_depth_limit",
            Self::DrsGrowNeeded => "drs_grow_needed",
            Self::AdaptiveAckImmediate => "adaptive_ack_immediate",
            Self::RttRangeOrClock => "rtt_range_or_clock",
            Self::DelayedAckThreshold => "delayed_ack_threshold",
        }
    }
}

/// Structured fallback reason for `Endpoint::fast_path_tx_reply_pipelined` and
/// `Endpoint::fast_path_tx_pure_ack_pipelined`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum FastPathTxFallbackReason {
    SlotNotFast = 0,
    PayloadLenInvalid = 1,
    NoEgress = 2,
    IdleRestart = 3,
    CwndOrWindowLimited = 4,
    FlightQueueFull = 5,
    UnreadRxPending = 6,
    PacingBlocked = 7,
    RetxRingFull = 8,
}

impl FastPathTxFallbackReason {
    pub const COUNT: usize = 9;
    pub const ALL: [Self; Self::COUNT] = [
        Self::SlotNotFast,
        Self::PayloadLenInvalid,
        Self::NoEgress,
        Self::IdleRestart,
        Self::CwndOrWindowLimited,
        Self::FlightQueueFull,
        Self::UnreadRxPending,
        Self::PacingBlocked,
        Self::RetxRingFull,
    ];

    #[inline(always)]
    pub const fn index(self) -> usize {
        self as usize
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::SlotNotFast => "slot_not_fast",
            Self::PayloadLenInvalid => "payload_len_invalid",
            Self::NoEgress => "no_egress",
            Self::IdleRestart => "idle_restart",
            Self::CwndOrWindowLimited => "cwnd_or_window_limited",
            Self::FlightQueueFull => "flight_queue_full",
            Self::UnreadRxPending => "unread_rx_pending",
            Self::PacingBlocked => "pacing_blocked",
            Self::RetxRingFull => "retx_ring_full",
        }
    }
}

/// Structured reason why a connection exited `FAST_PATH_OK`.
///
/// Every decrement of `Endpoint::fast_path_active` records exactly one reason,
/// maintaining the exact accounting invariant `graduations == active_flows + sum(exits)`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum FastPathExitReason {
    RxFallback = 0,
    TxFallback = 1,
    RetxRingEviction = 2,
    PtoPromotion = 3,
    DelackPromotion = 4,
    IcmpPtb = 5,
    ApiControl = 6,
    MemoryPressure = 7,
    EgressInvalidated = 8,
    EndpointColdInput = 9,
    EndpointColdOutput = 10,
    EndpointColdTimer = 11,
    EndpointColdControl = 12,
    ConnectionClosed = 13,
}

impl FastPathExitReason {
    pub const COUNT: usize = 14;
    pub const ALL: [Self; Self::COUNT] = [
        Self::RxFallback,
        Self::TxFallback,
        Self::RetxRingEviction,
        Self::PtoPromotion,
        Self::DelackPromotion,
        Self::IcmpPtb,
        Self::ApiControl,
        Self::MemoryPressure,
        Self::EgressInvalidated,
        Self::EndpointColdInput,
        Self::EndpointColdOutput,
        Self::EndpointColdTimer,
        Self::EndpointColdControl,
        Self::ConnectionClosed,
    ];

    #[inline(always)]
    pub const fn index(self) -> usize {
        self as usize
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::RxFallback => "rx_fallback",
            Self::TxFallback => "tx_fallback",
            Self::RetxRingEviction => "retx_ring_eviction",
            Self::PtoPromotion => "pto_promotion",
            Self::DelackPromotion => "delack_promotion",
            Self::IcmpPtb => "icmp_ptb",
            Self::ApiControl => "api_control",
            Self::MemoryPressure => "memory_pressure",
            Self::EgressInvalidated => "egress_invalidated",
            Self::EndpointColdInput => "endpoint_cold_input",
            Self::EndpointColdOutput => "endpoint_cold_output",
            Self::EndpointColdTimer => "endpoint_cold_timer",
            Self::EndpointColdControl => "endpoint_cold_control",
            Self::ConnectionClosed => "connection_closed",
        }
    }
}

/// Structured reason why a fast-path graduation or re-graduation attempt was rejected.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum FastPathGraduateRejectReason {
    InactiveSlot = 0,
    WriteWaiting = 1,
    PendingFastState = 2,
    NotEstablishedOrClosing = 3,
    NotPlainIpv4 = 4,
    MemoryPressureOrResource = 5,
    OutputReserved = 6,
    SendOrFlightIneligible = 7,
    ReceiveQueueOrSack = 8,
    RecoveryOrEcn = 9,
    WindowExceedsFastCap = 10,
    WindowOrCwndSmall = 11,
    SocketOrFeatureIneligible = 12,
    TimebaseOrRttRange = 13,
    RetxRingFull = 14,
    EgressPrepareFailed = 15,
    DemuxTableFull = 16,
}

impl FastPathGraduateRejectReason {
    pub const COUNT: usize = 17;
    pub const ALL: [Self; Self::COUNT] = [
        Self::InactiveSlot,
        Self::WriteWaiting,
        Self::PendingFastState,
        Self::NotEstablishedOrClosing,
        Self::NotPlainIpv4,
        Self::MemoryPressureOrResource,
        Self::OutputReserved,
        Self::SendOrFlightIneligible,
        Self::ReceiveQueueOrSack,
        Self::RecoveryOrEcn,
        Self::WindowExceedsFastCap,
        Self::WindowOrCwndSmall,
        Self::SocketOrFeatureIneligible,
        Self::TimebaseOrRttRange,
        Self::RetxRingFull,
        Self::EgressPrepareFailed,
        Self::DemuxTableFull,
    ];

    #[inline(always)]
    pub const fn index(self) -> usize {
        self as usize
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::InactiveSlot => "inactive_slot",
            Self::WriteWaiting => "write_waiting",
            Self::PendingFastState => "pending_fast_state",
            Self::NotEstablishedOrClosing => "not_established_or_closing",
            Self::NotPlainIpv4 => "not_plain_ipv4",
            Self::MemoryPressureOrResource => "memory_pressure_or_resource",
            Self::OutputReserved => "output_reserved",
            Self::SendOrFlightIneligible => "send_or_flight_ineligible",
            Self::ReceiveQueueOrSack => "receive_queue_or_sack",
            Self::RecoveryOrEcn => "recovery_or_ecn",
            Self::WindowExceedsFastCap => "window_exceeds_fast_cap",
            Self::WindowOrCwndSmall => "window_or_cwnd_small",
            Self::SocketOrFeatureIneligible => "socket_or_feature_ineligible",
            Self::TimebaseOrRttRange => "timebase_or_rtt_range",
            Self::RetxRingFull => "retx_ring_full",
            Self::EgressPrepareFailed => "egress_prepare_failed",
            Self::DemuxTableFull => "demux_table_full",
        }
    }
}

/// Cold diagnostic snapshot of one connection slot's core fast-path state.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FastPathCoreConnState {
    pub fast_ok: bool,
    pub sync_pending: bool,
    pub has_flight: bool,
    pub pipe_mode: bool,
    pub egress_armed: bool,
    pub in_flight_segs: u16,
    pub flight_bytes: u32,
    pub graduations: u32,
    pub exits: u32,
    pub graduate_rejects: u32,
    pub last_exit_reason: Option<FastPathExitReason>,
    pub last_graduate_reject: Option<FastPathGraduateRejectReason>,
}

/// Cold endpoint-wide fast-path lifecycle counters (updated only on graduation,
/// exit, and graduation-rejection paths — zero cost on steady-state fast hits).
#[derive(Clone, Copy, Debug)]
pub(crate) struct FastPathEndpointDiag {
    pub(crate) graduations: u64,
    pub(crate) exits: [u64; FastPathExitReason::COUNT],
    pub(crate) graduate_rejects: [u64; FastPathGraduateRejectReason::COUNT],
}

impl Default for FastPathEndpointDiag {
    fn default() -> Self {
        Self {
            graduations: 0,
            exits: [0; FastPathExitReason::COUNT],
            graduate_rejects: [0; FastPathGraduateRejectReason::COUNT],
        }
    }
}

/// One unacknowledged pipelined fast-path TX flight slice passed to
/// `Endpoint::fast_path_inject_flights` on fallback or timeout promotion.
///
/// Represents either a single scalar segment (`seg_mss == 0` or
/// `usize::from(seg_mss) >= payload.len()`) or a GSO super-segment
/// (`0 < usize::from(seg_mss) < payload.len()`), imported 1:1 into `Rack`
/// without exploding into per-MSS intervals.
#[derive(Clone, Copy, Debug)]
pub struct FastPathFlightSlice<'a> {
    pub seq_start: u32,
    pub seq_end: u32,
    pub payload: &'a [u8],
    pub tx_instant: Instant,
    /// Wire segment payload size (`seg_mss`) for a GSO super-segment, or `0`
    /// (or `>= payload.len()`) for a single scalar segment.
    pub seg_mss: u16,
}

impl FastPathFlightSlice<'_> {
    /// Number of wire segments represented by this logical flight (`1` for
    /// scalar, `payload.len().div_ceil(seg_mss)` for a GSO super-segment).
    #[inline(always)]
    pub const fn wire_seg_count(&self) -> usize {
        if self.seg_mss != 0 && (self.seg_mss as usize) < self.payload.len() {
            self.payload.len().div_ceil(self.seg_mss as usize)
        } else {
            1
        }
    }

    /// Effective `Rack` `gso_size` (`0` for scalar, `seg_mss` for GSO).
    #[inline(always)]
    pub(crate) const fn gso_size(&self) -> u16 {
        if self.seg_mss != 0 && (self.seg_mss as usize) < self.payload.len() {
            self.seg_mss
        } else {
            0
        }
    }
}

/// One clean original in-flight reply (scalar segment or GSO super-segment)
/// extracted from cold `Connection` (`SendBuffer` + `Rack`) during live-flight
/// graduation ([`Endpoint::fast_path_graduate_with_cold_flights`]).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FastPathExtractedFlight {
    pub seq_start: u32,
    pub seq_end: u32,
    pub tx_instant: Instant,
    /// Byte offset into the caller-provided contiguous `payload_buf`.
    pub payload_offset: u32,
    pub payload_len: u16,
    /// Wire segment payload size (`< payload_len` for a GSO super-segment,
    /// `== payload_len` for a single scalar segment).
    pub seg_mss: u16,
}

/// Outcome of attempting `Endpoint::fast_path_rx_accept_pipelined` on one incoming
/// TCP segment (supports `1..=FAST_PATH_MAX_PIPE_FLIGHT` logical in-flight replies
/// — each either scalar or a GSO super-segment — and consecutive unacked RX segments).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FastPathPipeRxOutcome {
    FastData {
        slot: u32,
        payload_offset: u16,
        payload_len: u16,
        acked_to: u32,
        acked_bytes: u32,
        /// Exact wire segments newly completed by this ACK (`0` on non-advancing
        /// or mid-scalar partial ACKs; `>= 1` on completed scalar or GSO wire segments).
        acked_segs: u32,
        /// Number of complete logical flights retired from the front of the TX queue.
        retired_flights: u16,
        /// Leading bytes trimmed in-place from the surviving head logical flight on
        /// a partial ACK (`0` when `acked_to` lands on a flight boundary or `acked_bytes == 0`).
        partial_trimmed_bytes: u32,
        /// Remaining unacknowledged logical flights (`0..=FAST_PATH_MAX_PIPE_FLIGHT`).
        in_flight_segs: u16,
        need_immediate_ack: bool,
    },
    FastPureAck {
        slot: u32,
        acked_to: u32,
        acked_bytes: u32,
        /// Exact wire segments newly completed by this ACK.
        acked_segs: u32,
        /// Number of complete logical flights retired from the front of the TX queue.
        retired_flights: u16,
        /// Leading bytes trimmed in-place from the surviving head logical flight on
        /// a partial ACK (`0` when `acked_to` lands on a flight boundary or `acked_bytes == 0`).
        partial_trimmed_bytes: u32,
        /// Remaining unacknowledged logical flights (`0..=FAST_PATH_MAX_PIPE_FLIGHT`).
        in_flight_segs: u16,
    },
    SlowPath(FastPathRxFallbackReason),
}

/// Outcome of attempting `Endpoint::fast_path_tx_reply_pipelined` or
/// `Endpoint::fast_path_tx_pure_ack_pipelined`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FastPathPipeTxOutcome {
    Fast {
        tcp_header_len: u8,
        neigh_id: u16,
        ipv4_dst_be: u32,
        seq_start: u32,
        seq_end: u32,
        in_flight_segs: u16,
    },
    SlowPath(FastPathTxFallbackReason),
}

/// Read-only prepared fast-path pipelined TX reply header and commit token
/// returned by [`Endpoint::fast_path_tx_reply_prepare_pipelined`].
///
/// No `Endpoint`, `HotFastPathConn`, or cold `Connection` state is mutated until
/// [`Endpoint::fast_path_tx_reply_commit_pipelined`] is called after the backend
/// confirms `TxOutcome::Submitted`. Dropping this token without committing
/// leaves TCP state completely untouched (so local rejections / `WouldBlock`
/// never advance `snd_nxt` or arm RTO/TLP).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FastPathPipeTxPrepared {
    pub tcp_header_len: u8,
    pub neigh_id: u16,
    pub ipv4_dst_be: u32,
    pub seq_start: u32,
    pub seq_end: u32,
    pub in_flight_segs: u16,
    pub(crate) slot: u32,
    pub(crate) burst_now_us: u32,
    pub(crate) reply_len: u16,
    pub(crate) next_deficit_u32: u32,
}

/// Read-only prepared fast-path pure ACK header and commit token returned by
/// [`Endpoint::fast_path_tx_pure_ack_prepare_pipelined`].
///
/// No `Endpoint`, `HotFastPathConn`, or cold `Connection` state is mutated until
/// [`Endpoint::fast_path_tx_pure_ack_commit_pipelined`] is called after the backend
/// confirms `TxOutcome::Submitted`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FastPathPipeAckPrepared {
    pub tcp_header_len: u8,
    pub neigh_id: u16,
    pub ipv4_dst_be: u32,
    pub seq: u32,
    pub in_flight_segs: u16,
    pub(crate) slot: u32,
    pub(crate) burst_now_us: u32,
    pub(crate) ack: u32,
    pub(crate) next_deficit_u32: u32,
}

/// Read-only TCP transmission bounds snapshot for multi-segment / GSO / paced
/// fast-path TX planning (`Endpoint::fast_path_tx_limits`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FastPathTxLimits {
    pub mss: u16,
    pub tcp_header_len: u8,
    pub neigh_id: u16,
    pub ipv4_dst_be: u32,
    pub flight_bytes: u32,
    pub in_flight_segs: u16,
    pub snd_wnd: u32,
    pub cwnd: u32,
    pub send_capacity: u32,
    pub max_snd_wnd: u32,
    pub minshall_blocked: bool,
    pub pacing_enabled: bool,
    pub pacing_deadline: Option<Instant>,
    pub paced_gso_cap: usize,
    pub idle_restart_due: bool,
    pub output_group_flush: bool,
    pub startup_flush: bool,
    pub output_gso_max_segments: u16,
    pub output_group_flush_segs: u16,
}

/// Read-only prepared multi-segment or hardware-GSO fast-path TX header and
/// commit token returned by [`Endpoint::fast_path_tx_multi_prepare_pipelined`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FastPathMultiTxPrepared {
    pub tcp_header_len: u8,
    pub neigh_id: u16,
    pub ipv4_dst_be: u32,
    pub seq_start: u32,
    pub seq_end: u32,
    pub in_flight_segs: u16,
    pub seg_count: u16,
    pub seg_mss: u16,
    pub total_len: u32,
    pub(crate) slot: u32,
    pub(crate) burst_now_us: u32,
    pub(crate) now: Instant,
    pub(crate) next_deficit_u32: u32,
    pub(crate) cwnd_limited: bool,
    pub(crate) initial_burst: bool,
    pub(crate) pacing_interval: Option<u128>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct FastPathCandidateMeta {
    pub(crate) window_threshold: u32,
    pub(crate) init_last_rx_us: u32,
    pub(crate) cwnd: u32,
    pub(crate) ssthresh: u32,
    pub(crate) send_capacity: u32,
    pub(crate) rcv_mss: u16,
    pub(crate) unacked_rx_segs: u16,
    pub(crate) unacked_rx_bytes: u32,
    pub(crate) last_ack_sent: u32,
    pub(crate) rtt_sample_after: Instant,
    pub(crate) rcv_wnd_deficit_u32: u32,
    pub(crate) needs_cc_active: bool,
    pub(crate) snd_sml: u32,
    pub(crate) max_snd_wnd: u32,
    pub(crate) pacing: Option<crate::PacingConfig>,
    pub(crate) initial_pacing_open: bool,
    pub(crate) iss_plus_one: u32,
    pub(crate) initial_window: u32,
    pub(crate) pacer: crate::pacing::Pacer,
    pub(crate) pacing_deadline: Option<Instant>,
    pub(crate) adaptive_departure_needed: bool,
    pub(crate) snd_wnd_unscaled_rem: u16,
}

/// One logical in-flight transmission on the pipelined fast path (24 B):
/// either a single scalar segment (`seg_count == 1`, `seg_mss == 0`) or a GSO
/// super-segment (`seg_count >= 2`, `seg_mss > 0`, up to `65_535 B`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct FastPathPipeFlightMeta {
    pub(crate) seq_start: u32,
    pub(crate) seq_end: u32,
    pub(crate) tx_instant: Instant,
    /// Wire segment payload size for GSO (`seg_count >= 2`), or `0` for scalar (`seg_count == 1`).
    pub(crate) seg_mss: u16,
    /// Remaining unacknowledged wire segments in this logical flight (`>= 1`).
    pub(crate) seg_count: u16,
    /// Leading wire segment IPv4 length (`20 + tcp_hdr + first_seg_len`) for PMTUD.
    pub(crate) ip_len: u16,
    /// Trailing wire segment IPv4 length (`20 + tcp_hdr + last_seg_len`) for PMTUD.
    pub(crate) tail_ip_len: u16,
}

const _: () = {
    assert!(core::mem::size_of::<FastPathPipeFlightMeta>() == 24);
};

/// Lower bound (microseconds) for the O(1) FIFO oldest-slot timeout check.
/// Matches the default `tlp_timer_margin_us` (`2 ms`) so multi-segment
/// flights can promote at `2 * SRTT + margin` without waiting for a
/// single-packet delayed-ACK floor, while per-connection
/// `fast_path_effective_pto_us()` still applies `2 * SRTT + peer_max_ack_delay_us`
/// to single-segment flights.
pub const FAST_PATH_DEFAULT_MIN_PTO_US: u32 = 2_000;

/// Snapshot synchronized from `HotFastPathConn` back into cold `Connection` state
/// whenever a connection exits `FAST_PATH_OK`.
///
/// Invariant (RFC 9293 §3.10.7.4): `wl1 == rcv_nxt` and `wl2 == snd_una` so
/// stale segments (`seq < rcv_nxt`) cannot bypass slow-path window admission.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FastPathSlowSync {
    pub snd_una: u32,
    pub snd_nxt: u32,
    pub rcv_nxt: u32,
    pub wl1: u32,
    pub wl2: u32,
    pub ts_recent: u32,
    pub last_tx_us: u32,
    pub srtt_ticks: u32,
    pub rttvar_ticks: u32,
    pub rto_16us: u16,
    pub min_rtt_us: u16,
    pub has_flight: bool,
    pub ack_pending: bool,
    pub tx_slot: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FastPathSyncResult {
    NotFast,
    Synced(FastPathSlowSync),
    Aborted,
}

/// Cold per-slot metadata kept in a parallel slab on `Endpoint` and never
/// touched on 1-in-flight closed-loop fast-path hits (except once every 4 GiB
/// of stream wrap or on rare >65.5 ms idle/RTT transitions). Multi-in-flight
/// pipelined connections populate `pipe_flights` lazily on entering >=2 flights.
#[derive(Clone, Debug)]
pub(crate) struct FastPathSlotMeta {
    pub(crate) neigh_id: u16,
    pub(crate) path_mtu_payload: u16,
    pub(crate) demux_key: Option<FastPathDemuxKey>,
    pub(crate) enter_rcv_nxt: u32,
    pub(crate) enter_snd_una: u32,
    pub(crate) enter_last_tx_us: u32,
    pub(crate) enter_now_us64: u64,
    pub(crate) rx_wrap_hi: u64,
    pub(crate) tx_wrap_hi: u64,
    pub(crate) window_threshold: u32,
    pub(crate) last_rx_us: u32,
    pub(crate) last_rtt_us: u32,
    pub(crate) last_rtt_ack_us: u32,
    pub(crate) cwnd: u32,
    pub(crate) ssthresh: u32,
    pub(crate) send_capacity: u32,
    pub(crate) rcv_mss: u16,
    pub(crate) unacked_rx_segs: u16,
    pub(crate) unacked_rx_bytes: u32,
    pub(crate) last_ack_sent: u32,
    pub(crate) cc_synced_tx_delta: u64,
    pub(crate) rtt_sample_after: Instant,
    pub(crate) rcv_wnd_deficit_u32: u32,
    /// Latest advancing cumulative ACK instant while flights remain (RFC 6298
    /// §5.3 & RFC 8985 §7.2 anchor for RTO/TLP on demotion and fast PTO checks).
    pub(crate) last_ack_progress_instant: Instant,
    pub(crate) pipe_mode: bool,
    /// Set when `fast_path_inject_flights` / `fast_path_retire_evicted_slot` cleared
    /// `FAST_PATH_OK` after a storage/budget refusal while keeping cold
    /// `Connection` clean and `HotFastPathConn` intact for a subsequent retry.
    pub(crate) sync_pending: bool,
    /// Largest IPv4 packet length (`20 + tcp_hdr + payload`) transmitted while
    /// fast-armed on a PMTUD-enabled connection (RFC 5927 §7.4).
    pub(crate) max_sent_ip_len: u16,
    /// Largest IPv4 packet length cumulatively acknowledged while fast-armed
    /// on a PMTUD-enabled connection (RFC 4821 implicit probe evidence).
    pub(crate) max_acked_ip_len: u16,
    /// IPv4 packet length of the active single-flight reply (for PMTUD).
    pub(crate) last_single_flight_ip_len: u16,
    /// Sequence end of the most recent sub-MSS segment sent (Minshall Nagle).
    pub(crate) snd_sml: u32,
    /// Maximum peer send window observed (sender SWS avoidance).
    pub(crate) max_snd_wnd: u32,
    /// General RFC 9937 pacing configuration mirrored from `Connection::config.pacing`.
    pub(crate) pacing: Option<crate::PacingConfig>,
    pub(crate) initial_pacing_open: bool,
    pub(crate) iss_plus_one: u32,
    pub(crate) initial_window: u32,
    pub(crate) pacer: crate::pacing::Pacer,
    pub(crate) pacing_deadline: Option<Instant>,
    pub(crate) adaptive_departure_needed: bool,
    /// Exact low-bit remainder of an unscaled RFC 7323 SYN-ACK `snd_wnd`
    /// (`snd_wnd % (1 << peer_scale)`), cleared to 0 on the first scaled ACK.
    pub(crate) snd_wnd_unscaled_rem: u16,
    /// Per-connection lifecycle diagnostics (updated only on cold transitions).
    pub(crate) graduations: u32,
    pub(crate) exits: u32,
    pub(crate) graduate_rejects: u32,
    pub(crate) last_exit_reason: Option<FastPathExitReason>,
    pub(crate) last_graduate_reject: Option<FastPathGraduateRejectReason>,
    /// Optional adapter-supplied cause for the immediately following fast-to-cold exit.
    pub(crate) pending_exit_reason: Option<FastPathExitReason>,
    /// Total unacknowledged wire segments across all entries in `pipe_flights`
    /// (`sum(f.seg_count)`), kept O(1) for PTO single-vs-multi-packet decisions.
    pub(crate) in_flight_wire_segs: u32,
    pub(crate) pipe_flights: alloc::collections::VecDeque<FastPathPipeFlightMeta>,
}

impl Default for FastPathSlotMeta {
    fn default() -> Self {
        Self {
            neigh_id: FAST_PATH_NONE_U16,
            path_mtu_payload: 0,
            demux_key: None,
            enter_rcv_nxt: 0,
            enter_snd_una: 0,
            enter_last_tx_us: 0,
            enter_now_us64: 0,
            rx_wrap_hi: 0,
            tx_wrap_hi: 0,
            window_threshold: 0,
            last_rx_us: 0,
            last_rtt_us: 0,
            last_rtt_ack_us: 0,
            cwnd: 0,
            ssthresh: u32::MAX,
            send_capacity: 0,
            rcv_mss: 0,
            unacked_rx_segs: 0,
            unacked_rx_bytes: 0,
            last_ack_sent: 0,
            cc_synced_tx_delta: 0,
            rtt_sample_after: 0,
            rcv_wnd_deficit_u32: 0,
            last_ack_progress_instant: 0,
            pipe_mode: false,
            sync_pending: false,
            max_sent_ip_len: 0,
            max_acked_ip_len: 0,
            last_single_flight_ip_len: 0,
            snd_sml: 0,
            max_snd_wnd: 0,
            pacing: None,
            initial_pacing_open: false,
            iss_plus_one: 0,
            initial_window: 0,
            pacer: crate::pacing::Pacer::default(),
            pacing_deadline: None,
            adaptive_departure_needed: false,
            snd_wnd_unscaled_rem: 0,
            graduations: 0,
            exits: 0,
            graduate_rejects: 0,
            last_exit_reason: None,
            last_graduate_reject: None,
            pending_exit_reason: None,
            in_flight_wire_segs: 0,
            pipe_flights: alloc::collections::VecDeque::new(),
        }
    }
}

#[inline(always)]
fn pipe_slot_in_flight(hot: &HotFastPathConn) -> u16 {
    if !hot.has_flight() {
        0
    } else if hot.tx_slot == FAST_PATH_NONE_U16 {
        1
    } else {
        hot.tx_slot & PIPE_SLOT_COUNT_MASK
    }
}

#[inline(always)]
fn pipe_slot_cc_active(hot: &HotFastPathConn) -> bool {
    hot.tx_slot != FAST_PATH_NONE_U16 && (hot.tx_slot & PIPE_SLOT_CC_ACTIVE) != 0
}

#[inline(always)]
fn pipe_slot_wnd_rem(hot: &HotFastPathConn) -> bool {
    hot.tx_slot != FAST_PATH_NONE_U16 && (hot.tx_slot & PIPE_SLOT_WND_REM) != 0
}

#[inline(always)]
fn pipe_slot_multi_rx(hot: &HotFastPathConn) -> bool {
    hot.tx_slot != FAST_PATH_NONE_U16 && (hot.tx_slot & PIPE_SLOT_MULTI_RX) != 0
}

impl FastPathSlotMeta {
    /// Reconstruct a 64-bit microsecond timestamp from a 32-bit microsecond
    /// clock value anchored at `enter_now_us64`.
    #[inline]
    pub(crate) fn us64_from_us32(&self, us32: u32) -> u64 {
        let delta = us32.wrapping_sub(self.enter_now_us64 as u32);
        if delta < 0x8000_0000 {
            self.enter_now_us64.saturating_add(u64::from(delta))
        } else {
            self.enter_now_us64
                .saturating_sub(u64::from(0u32.wrapping_sub(delta)))
        }
    }

    /// Reconstruct a 64-bit caller `Instant` from a 32-bit microsecond clock
    /// value anchored at `enter_now_us64`.
    #[inline]
    pub(crate) fn instant_from_us32(&self, us32: u32, timebase: crate::CallerTimebase) -> Instant {
        timebase.ticks_from_us(self.us64_from_us32(us32))
    }

    #[inline]
    pub(crate) fn rx_bytes_delta(&self, rcv_nxt: u32) -> u64 {
        (self.rx_wrap_hi + u64::from(rcv_nxt)).saturating_sub(u64::from(self.enter_rcv_nxt))
    }

    #[inline]
    pub(crate) fn rx_bytes_delta_checked(&self, rcv_nxt: u32) -> Option<u64> {
        self.rx_wrap_hi
            .checked_add(u64::from(rcv_nxt))?
            .checked_sub(u64::from(self.enter_rcv_nxt))
    }

    #[inline]
    pub(crate) fn tx_acked_delta(&self, snd_una: u32) -> u64 {
        (self.tx_wrap_hi + u64::from(snd_una)).saturating_sub(u64::from(self.enter_snd_una))
    }
}

/// Fold a 16-bit IPv4 pseudo-header base sum with a TCP segment length
/// (`tcp_hdr_len + reply_len <= 65535`) to produce the HW TX checksum seed.
#[inline(always)]
fn fold_pseudo_with_len(pseudo_sum: u16, tcp_len: u16) -> u16 {
    let sum = u32::from(pseudo_sum) + u32::from(tcp_len);
    let sum = (sum & 0xffff) + (sum >> 16);
    ((sum & 0xffff) + (sum >> 16)) as u16
}

/// Cross-crate `Endpoint` hooks for the Tier A/B RPC fast path.
impl Endpoint {
    /// Prefetch the demux target for an upcoming RX packet into L1D (`T0`):
    /// prefetches `hot_fast_path[fdir_mark - 1]` directly when hardware `fdir_mark`
    /// is present, otherwise prefetches the `fast_path_demux` home bucket.
    #[inline(always)]
    pub fn fast_path_prefetch_demux(&self, key: FastPathDemuxKey, _rss_hash: u32, fdir_mark: u32) {
        if fdir_mark != 0 {
            self.fast_path_prefetch_hot(fdir_mark - 1);
        } else {
            self.fast_path_demux.prefetch_bucket(0, key);
        }
    }

    /// Prefetch one 1-CL `HotFastPathConn` record into L1D (`T0`).
    #[inline(always)]
    pub fn fast_path_prefetch_hot(&self, slot: u32) {
        if let Some(hot) = self.hot_fast_path.get(slot as usize) {
            crate::fast_path_demux::prefetch_read_t0((hot as *const HotFastPathConn).cast::<i8>());
        }
    }

    /// Look up an established RPC connection slot by NIC `fdir_mark` (1-based,
    /// `0` = unmarked) or `rss_hash` + `key`.
    #[inline(always)]
    pub fn fast_path_demux_lookup(&self, fdir_mark: u32, _rss_hash: u32, key: FastPathDemuxKey) -> Option<u32> {
        if fdir_mark != 0 {
            let slot = (fdir_mark - 1) as usize;
            if let Some(hot) = self.hot_fast_path.get(slot)
                && (((hot.hot_flags & FAST_PATH_OK) ^ FAST_PATH_OK)
                    | (hot.ipv4_dst ^ key.peer_ipv4_be)
                    | (hot.wire_ports ^ key.wire_ports))
                    == 0
            {
                return Some(slot as u32);
            }
        }
        // Endpoint inserts/removes entries with its keyed 3-cycle software hash
        // (`hash = 0`) because NIC Toeplitz RSS hashes are unavailable during
        // handshake/cold insert.
        self.fast_path_demux.lookup(0, key)
    }

    /// Attempt the 1-CL single-branch established RX fast path.
    #[inline(always)]
    pub fn fast_path_rx_accept(
        &mut self,
        slot: u32,
        burst_now_us: u32,
        key: FastPathDemuxKey,
        tcp_bytes: &[u8],
    ) -> FastPathRxOutcome {
        let idx = slot as usize;
        let Some(hot) = self.hot_fast_path.get_mut(idx) else {
            return FastPathRxOutcome::SlowPath;
        };
        let hot_flags = hot.hot_flags;
        let has_ts = (hot_flags & FAST_PATH_FLAG_TIMESTAMPS) != 0;
        let hdr_len = if has_ts { 32usize } else { 20usize };
        if (hot_flags & FAST_PATH_OK) == 0 || tcp_bytes.len() < hdr_len {
            return FastPathRxOutcome::SlowPath;
        }

        let req_len = tcp_bytes.len() - hdr_len;
        let pkt_ports =
            u32::from_be_bytes([tcp_bytes[0], tcp_bytes[1], tcp_bytes[2], tcp_bytes[3]])
                .rotate_left(16);
        let seq = u32::from_be_bytes([tcp_bytes[4], tcp_bytes[5], tcp_bytes[6], tcp_bytes[7]]);
        let ack = u32::from_be_bytes([tcp_bytes[8], tcp_bytes[9], tcp_bytes[10], tcp_bytes[11]]);
        let word3 =
            u32::from_be_bytes([tcp_bytes[12], tcp_bytes[13], tcp_bytes[14], tcp_bytes[15]]);

        // When `!HAS_FLIGHT`, `snd_una == snd_nxt`, so `ack ^ hot.snd_nxt`
        // validates both single-flight cumulative ACKs and idle exact ACKs.
        // Peer window updates >= mss stay on the 1-CL fast path (handling
        // normal `63 <-> 64` receive-buffer jitter and DRS growth), while
        // sub-MSS / zero-window reductions fall back to slow path.
        debug_assert!((hot_flags & FAST_PATH_FLAG_HAS_FLIGHT) != 0 || hot.snd_una == hot.snd_nxt);
        let expected_hdr = if has_ts { 0x8010_0000u32 } else { 0x5010_0000u32 };
        let pkt_wnd_wire = word3 & 0xffff;
        let peer_shift = (hot_flags >> FAST_PATH_PEER_SCALE_SHIFT) & 0xF;
        let pkt_snd_wnd = pkt_wnd_wire << peer_shift;
        let rx_delta = burst_now_us.wrapping_sub(hot.last_tx_us);
        let max_fast_rtt_us = if (hot_flags & FAST_PATH_FLAG_NS_TIMEBASE) != 0 {
            MAX_FAST_NS_RTT_US
        } else {
            MAX_FAST_RTT_US
        };
        let rtt_overflow =
            (hot_flags & FAST_PATH_FLAG_HAS_FLIGHT) != 0 && rx_delta > max_fast_rtt_us;
        let payload_too_large = req_len > usize::from(hot.mss)
            && {
                core::hint::cold_path();
                req_len > usize::from(self.fast_path_cold_meta[idx].rcv_mss)
            };
        let mut bad = (hot.ipv4_dst ^ key.peer_ipv4_be)
            | (hot.wire_ports ^ key.wire_ports)
            | (hot.wire_ports ^ pkt_ports)
            | ((word3 ^ expected_hdr) & PRED_HDR_MASK)
            | (seq ^ hot.rcv_nxt)
            | (ack ^ hot.snd_nxt)
            | u32::from(payload_too_large)
            | u32::from(pkt_snd_wnd < u32::from(hot.mss))
            | u32::from(rtt_overflow);

        let mut ts_val = 0u32;
        let mut ts_ecr = 0u32;
        let mut ts_hdr = ALIGNED_TSOPT_WORD;
        let bad_no_ts = bad;
        if has_ts {
            ts_hdr =
                u32::from_be_bytes([tcp_bytes[20], tcp_bytes[21], tcp_bytes[22], tcp_bytes[23]]);
            ts_val =
                u32::from_be_bytes([tcp_bytes[24], tcp_bytes[25], tcp_bytes[26], tcp_bytes[27]]);
            ts_ecr =
                u32::from_be_bytes([tcp_bytes[28], tcp_bytes[29], tcp_bytes[30], tcp_bytes[31]]);
            // RFC 7323 §5.2 PAWS: reject if TSval < TS.Recent (mod 2^32).
            let paws_fail = ts_val.wrapping_sub(hot.ts_recent) >> 31;
            bad |= (ts_hdr ^ ALIGNED_TSOPT_WORD) | paws_fail;
        }
        // Back-to-back unacked data without an intervening reply falls back so
        // the general path can emit an immediate ACK (RFC 5681 §4.2) and track
        // exact `last_ack_sent` (RFC 7323 §4.3). Also validate exact remaining
        // receive window (`req_len < remaining_wnd`, sending zero-window fills
        // to slow path for immediate ACK).
        let local_shift = (hot_flags >> FAST_PATH_LOCAL_SCALE_SHIFT) & 0xF;
        let candidate_bytes = u32::from(hot.rcv_wnd_wire) << local_shift;
        let new_deficit = u32::from(hot.rcv_wnd_deficit).wrapping_add(req_len as u32);
        let mut rx_wnd_bad = 0u32;
        if req_len != 0 {
            rx_wnd_bad = (hot_flags & FAST_PATH_FLAG_ACK_DELAYED)
                | u32::from(hot.rcv_wnd_deficit == u16::MAX)
                | u32::from(new_deficit >= candidate_bytes)
                | u32::from(new_deficit >= u32::from(u16::MAX))
                | u32::from((hot_flags & FAST_PATH_FLAG_RCV_GROW_NEEDED) != 0 && req_len >= 128);
            bad |= rx_wnd_bad;
        }
        if bad != 0 {
            if has_ts
                && ts_hdr != ALIGNED_TSOPT_WORD
                && (bad_no_ts | rx_wnd_bad) == 0
                && let Some(opt12) = tcp_bytes.get(20..32).and_then(|s| <[u8; 12]>::try_from(s).ok())
                && let Some((alt_val, alt_ecr)) = parse_alt_12b_tsopt(&opt12)
            {
                ts_val = alt_val;
                ts_ecr = alt_ecr;
                let paws_fail = ts_val.wrapping_sub(hot.ts_recent) >> 31;
                bad = paws_fail;
            }
            if bad != 0 {
                return FastPathRxOutcome::SlowPath;
            }
        }

        // Adaptive delayed-ACK spacing check before mutating `hot`: if `gap`
        // exceeds `rto`, normal `adaptive_receive` resets `ack_quick` and
        // demands an immediate ACK -> return `SlowPath` cleanly before mutating!
        let mut clear_ato_floor = false;
        let mut set_ato_floor = false;
        if req_len != 0 && (hot_flags & FAST_PATH_FLAG_ADAPTIVE_ACK) != 0 {
            let needs_slow_adaptive = (hot_flags & FAST_PATH_FLAG_ATO_AT_FLOOR) == 0
                || rx_delta > self.fast_path_ack_floor_quarter_us;
            if needs_slow_adaptive {
                let (immediate_ack, at_floor) = self.fast_path_adaptive_receive_slow(idx, burst_now_us);
                if immediate_ack {
                    return FastPathRxOutcome::SlowPath;
                }
                if at_floor {
                    set_ato_floor = true;
                } else {
                    clear_ato_floor = true;
                }
            }
        }

        // Re-borrow `hot` after optional cold adaptive check.
        let hot = &mut self.hot_fast_path[idx];
        let mut updated_flags = hot.hot_flags;
        if set_ato_floor {
            updated_flags |= FAST_PATH_FLAG_ATO_AT_FLOOR;
        } else if clear_ato_floor {
            updated_flags &= !FAST_PATH_FLAG_ATO_AT_FLOOR;
        }

        // RFC 9293 §3.10.7.4: segment is in-order (seq == rcv_nxt, ack == snd_nxt),
        // so track the latest >= MSS peer wire window directly in `peer_wnd_wire`.
        hot.peer_wnd_wire = pkt_wnd_wire as u16;
        let had_wnd_rem = pipe_slot_wnd_rem(hot);
        if had_wnd_rem {
            hot.tx_slot &= !PIPE_SLOT_WND_REM;
        }

        // RFC 7323 §4.3: update TS.Recent only when SEG.SEQ <= Last.ACK.sent
        // (i.e. `!FAST_PATH_FLAG_ACK_DELAYED`).
        if has_ts && (hot_flags & FAST_PATH_FLAG_ACK_DELAYED) == 0 {
            hot.ts_recent = ts_val;
        }

        // Retire single-flight reply [snd_una, snd_nxt) and update bit-exact
        // RFC 6298 SRTT/RTTVAR/RTO (matching `RttEstimator::sample` and causal
        // `rtt_sample_after` gate) + exact 1 us RACK min_rtt (RFC 8985 §6.2).
        let mut retired_tx_slot = FAST_PATH_NONE_U16;
        let mut tx_wrapped = false;
        let mut cold_rtt_us = 0u32;
        let mut spill_prev_rtt: Option<u16> = None;
        let mut store_cold_rx_rtt = false;
        let had_flight = (hot_flags & FAST_PATH_FLAG_HAS_FLIGHT) != 0;
        if had_flight {
            retired_tx_slot = hot.tx_slot;
            hot.tx_slot = FAST_PATH_NONE_U16;
            updated_flags &= !FAST_PATH_FLAG_HAS_FLIGHT;
            let old_snd_una = hot.snd_una;
            let new_snd_una = hot.snd_nxt;
            hot.snd_una = new_snd_una;
            tx_wrapped = new_snd_una < old_snd_una;

            let rtt_us = rx_delta;
            // Exact causal-round gate (`Connection::update_rtt`): a previous
            // 0-tick sample at this exact timestamp blocks a second 0-tick
            // update until TX advances past `rtt_sample_after`.
            let blocked_by_zero_gate = (hot_flags & FAST_PATH_FLAG_ZERO_RTT_BLOCKED) != 0;
            if !blocked_by_zero_gate {
                let ns_tb = (hot_flags & FAST_PATH_FLAG_NS_TIMEBASE) != 0;
                let rtt_ticks = if ns_tb {
                    rtt_us.wrapping_mul(1_000)
                } else {
                    rtt_us
                };
                let had_srtt = (hot_flags & FAST_PATH_FLAG_HAS_SRTT) != 0;
                let (next_srtt, next_var) = if had_srtt {
                    let old_srtt = hot.srtt_ticks;
                    let var = smooth_u32::<2>(hot.rttvar_ticks, old_srtt.abs_diff(rtt_ticks));
                    let srtt = smooth_u32::<3>(old_srtt, rtt_ticks);
                    (srtt, var)
                } else {
                    (rtt_ticks, rtt_ticks >> 1)
                };
                hot.srtt_ticks = next_srtt;
                hot.rttvar_ticks = next_var;
                updated_flags |= FAST_PATH_FLAG_HAS_SRTT | FAST_PATH_FLAG_RTT_SAMPLED;
                if rtt_ticks == 0 {
                    updated_flags |= FAST_PATH_FLAG_ZERO_RTT_BLOCKED;
                }

                // Conservative floor of RTO in 16 us units for RFC 5681 §4.1
                // idle-restart check; exact `rto_ticks` is recomputed directly
                // from `srtt_ticks`/`rttvar_ticks` on cold sync.
                let rto_16us = if ns_tb {
                    let rto_ticks = next_srtt.saturating_add(next_var.saturating_mul(4).max(1_000_000));
                    (rto_ticks / 16_000).max(u32::from(self.fast_path_rto_min_16us))
                } else {
                    let rto_ticks = next_srtt.saturating_add(next_var.saturating_mul(4).max(1_000));
                    (rto_ticks / 16).max(u32::from(self.fast_path_rto_min_16us))
                };
                hot.rto_16us = rto_16us.min(u32::from(u16::MAX)).max(1) as u16;
            }

            // RFC 8985 §6.2: exact 1 us min_rtt tracking (0..65.534 ms);
            // rare WAN RTTs >= 65.535 ms sample directly into Rack.
            if rtt_us < u32::from(hot.min_rtt_us) {
                hot.min_rtt_us = rtt_us as u16;
            } else if rtt_us >= u32::from(FAST_PATH_MIN_RTT_COLD) {
                cold_rtt_us = rtt_us;
            }

            if rx_delta < u32::from(u16::MAX) {
                hot.last_rx_delta_us = rx_delta as u16;
                updated_flags &= !(FAST_PATH_FLAG_LAST_RTT_IN_META | FAST_PATH_FLAG_RX_TIME_IN_META);
            } else {
                hot.last_rx_delta_us = u16::MAX;
                updated_flags |= FAST_PATH_FLAG_LAST_RTT_IN_META | FAST_PATH_FLAG_RX_TIME_IN_META;
                store_cold_rx_rtt = true;
            }
        } else if req_len != 0 {
            // Receiving data while `!HAS_FLIGHT`: preserve any prior fast RTT
            // sample in `meta.last_rtt_us` before reusing `last_rx_delta_us`
            // for this request's exact receive timestamp.
            if (hot_flags & (FAST_PATH_FLAG_RTT_SAMPLED | FAST_PATH_FLAG_LAST_RTT_IN_META))
                == FAST_PATH_FLAG_RTT_SAMPLED
            {
                spill_prev_rtt = Some(hot.last_rx_delta_us);
                updated_flags |= FAST_PATH_FLAG_LAST_RTT_IN_META;
            }
            if rx_delta < u32::from(u16::MAX) {
                hot.last_rx_delta_us = rx_delta as u16;
                updated_flags &= !FAST_PATH_FLAG_RX_TIME_IN_META;
            } else {
                hot.last_rx_delta_us = u16::MAX;
                updated_flags |= FAST_PATH_FLAG_RX_TIME_IN_META;
                store_cold_rx_rtt = true;
            }
        }

        let mut rx_wrapped = false;
        let mut rcv_autotune_check = false;
        let outcome = if req_len != 0 {
            let old_rcv_nxt = hot.rcv_nxt;
            let new_rcv_nxt = old_rcv_nxt.wrapping_add(req_len as u32);
            hot.rcv_nxt = new_rcv_nxt;
            hot.rcv_wnd_deficit = new_deficit as u16;
            updated_flags |= FAST_PATH_FLAG_ACK_PENDING | FAST_PATH_FLAG_ACK_DELAYED;
            rx_wrapped = new_rcv_nxt < old_rcv_nxt;
            if (hot_flags & FAST_PATH_FLAG_RCV_TUNED) != 0 {
                rcv_autotune_check =
                    ((old_rcv_nxt ^ new_rcv_nxt) >> 15) != 0 || (has_ts && req_len >= 536);
            }
            FastPathRxOutcome::FastData {
                slot,
                payload_offset: hdr_len as u16,
                payload_len: req_len as u16,
                retired_tx_slot,
            }
        } else {
            FastPathRxOutcome::FastPureAck {
                slot,
                retired_tx_slot,
            }
        };
        hot.hot_flags = updated_flags;
        if had_wnd_rem {
            core::hint::cold_path();
            self.fast_path_cold_meta[idx].snd_wnd_unscaled_rem = 0;
        }
        if had_flight && self.fast_path_has_pmtud {
            let meta = &mut self.fast_path_cold_meta[idx];
            meta.max_acked_ip_len = meta.max_acked_ip_len.max(meta.last_single_flight_ip_len);
        }
        if had_flight && self.fast_path_has_pacing {
            core::hint::cold_path();
            self.fast_path_cold_meta[idx].initial_pacing_open = false;
        }

        // Cold rare-event updates: 4 GiB wrap-hi guards, >=65.535 ms RTT/idle
        // metadata spill, or periodic DRS receive-autotune check.
        if tx_wrapped
            | rx_wrapped
            | (cold_rtt_us != 0)
            | store_cold_rx_rtt
            | spill_prev_rtt.is_some()
            | rcv_autotune_check
        {
            if tx_wrapped | rx_wrapped {
                self.fast_path_record_wrap_hi(idx, tx_wrapped, rx_wrapped);
            }
            if spill_prev_rtt.is_some() | store_cold_rx_rtt {
                self.fast_path_record_cold_rx_rtt_meta(
                    idx,
                    burst_now_us,
                    had_flight,
                    rx_delta,
                    spill_prev_rtt,
                );
            }
            if cold_rtt_us != 0 {
                self.fast_path_record_cold_min_rtt(idx, cold_rtt_us, burst_now_us);
            }
            if rcv_autotune_check {
                self.fast_path_rcv_autotune_tick(
                    idx,
                    burst_now_us,
                    req_len,
                    has_ts.then_some(ts_ecr),
                );
            }
        }

        outcome
    }

    /// Attempt the 1-CL single-segment TX reply fast path, writing 20 or 32
    /// bytes of TCP header into `tcp_hdr_out`.
    #[inline(always)]
    pub fn fast_path_tx_reply(
        &mut self,
        slot: u32,
        burst_now_us: u32,
        burst_ts_tick: u32,
        reply_len: u16,
        new_tx_slot: u16,
        tcp_hdr_out: &mut [u8; 32],
    ) -> FastPathTxOutcome {
        let idx = slot as usize;
        let Some(hot) = self.hot_fast_path.get_mut(idx) else {
            return FastPathTxOutcome::SlowPath;
        };
        let hot_flags = hot.hot_flags;
        // Require RPC_FAST_OK && !HAS_FLIGHT, non-empty reply <= mss, valid
        // egress prefix, and RFC 5681 §4.1 not idle >= RTO in one branch.
        let idle_16us = burst_now_us.wrapping_sub(hot.last_tx_us) >> 4;
        let bad = ((hot_flags & (FAST_PATH_OK | FAST_PATH_FLAG_HAS_FLIGHT)) ^ FAST_PATH_OK)
            | u32::from(reply_len.wrapping_sub(1) >= hot.mss)
            | u32::from(hot.neigh_id == FAST_PATH_NONE_U16)
            | u32::from(idle_16us >= u32::from(hot.rto_16us));
        if bad != 0 {
            return FastPathTxOutcome::SlowPath;
        }

        // Exact `Connection::select_receive_window` (RFC 9293 §3.8.6.2.2 SWS +
        // monotonic right edge + RFC 7323 window scaling).
        let local_shift = (hot_flags >> FAST_PATH_LOCAL_SCALE_SHIFT) & 0xF;
        let candidate = hot.rcv_wnd_wire;
        let deficit = if hot.rcv_wnd_deficit == u16::MAX {
            self.fast_path_cold_meta[idx].rcv_wnd_deficit_u32
        } else {
            u32::from(hot.rcv_wnd_deficit)
        };
        let wnd_thresh = if (hot_flags & FAST_PATH_FLAG_WND_THRESH_IS_MSS) != 0 {
            u32::from(hot.mss)
        } else {
            self.fast_path_cold_meta[idx].window_threshold
        };
        let (adv_wnd, next_deficit_u32) = if deficit >= wnd_thresh {
            (candidate, 0u32)
        } else {
            let unit_mask = (1u32 << local_shift) - 1;
            let shrunk = (deficit >> local_shift) as u16;
            (candidate.saturating_sub(shrunk), deficit & !unit_mask)
        };
        let next_deficit = if next_deficit_u32 >= u32::from(u16::MAX) {
            u16::MAX
        } else {
            next_deficit_u32 as u16
        };

        let has_ts = (hot_flags & FAST_PATH_FLAG_TIMESTAMPS) != 0;
        let tcp_header_len: u8 = if has_ts { 32 } else { 20 };
        let tcp_len = u16::from(tcp_header_len) + reply_len;
        let seq = hot.snd_nxt;
        let ack = hot.rcv_nxt;
        let csum = fold_pseudo_with_len(hot.pseudo_sum, tcp_len);
        let word3 = ((if has_ts { 0x80u32 } else { 0x50u32 }) << 24)
            | (u32::from(wire::ACK | wire::PSH) << 16)
            | u32::from(adv_wnd);
        let word4 = u32::from(csum) << 16;

        tcp_hdr_out[0..4].copy_from_slice(&hot.wire_ports.to_be_bytes());
        tcp_hdr_out[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp_hdr_out[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp_hdr_out[12..16].copy_from_slice(&word3.to_be_bytes());
        tcp_hdr_out[16..20].copy_from_slice(&word4.to_be_bytes());
        if has_ts {
            let ts_val = burst_ts_tick.wrapping_add(hot.ts_offset);
            tcp_hdr_out[20..24].copy_from_slice(&ALIGNED_TSOPT_WORD.to_be_bytes());
            tcp_hdr_out[24..28].copy_from_slice(&ts_val.to_be_bytes());
            tcp_hdr_out[28..32].copy_from_slice(&hot.ts_recent.to_be_bytes());
        }

        let prev_tx_us = hot.last_tx_us;
        let prev_rx_delta = hot.last_rx_delta_us;
        let replaced_tx_slot = hot.tx_slot;
        let neigh_id = hot.neigh_id;
        let ipv4_dst_be = hot.ipv4_dst;
        let mut next_flags =
            (hot_flags | FAST_PATH_FLAG_HAS_FLIGHT) & !(FAST_PATH_FLAG_ACK_PENDING | FAST_PATH_FLAG_ACK_DELAYED);
        // Once TX advances past a 0-tick RTT sample timestamp, reopen causal RTT gating.
        if (hot_flags & FAST_PATH_FLAG_ZERO_RTT_BLOCKED) != 0 && burst_now_us != prev_tx_us {
            next_flags &= !FAST_PATH_FLAG_ZERO_RTT_BLOCKED;
        }
        // Adaptive delayed-ACK tracking: when reply departs at a different
        // timestamp than the request arrived, record exact `last_rx_us` if
        // reply_delay > quarter_floor so `adaptive_receive` stays exact.
        let mut save_adaptive_rx = false;
        let mut adaptive_last_rx_us = burst_now_us;
        if (hot_flags & FAST_PATH_FLAG_ADAPTIVE_ACK) != 0 && (hot_flags & FAST_PATH_FLAG_ACK_PENDING) != 0 {
            if prev_rx_delta != u16::MAX {
                let rx_us = prev_tx_us.wrapping_add(u32::from(prev_rx_delta));
                if burst_now_us != rx_us {
                    let reply_delay = burst_now_us.wrapping_sub(rx_us);
                    if reply_delay > self.fast_path_ack_floor_quarter_us {
                        next_flags &= !FAST_PATH_FLAG_ATO_AT_FLOOR;
                        adaptive_last_rx_us = rx_us;
                        save_adaptive_rx = true;
                    }
                }
            } else {
                next_flags &= !FAST_PATH_FLAG_ATO_AT_FLOOR;
            }
        }
        hot.rcv_wnd_deficit = next_deficit;
        hot.snd_nxt = seq.wrapping_add(u32::from(reply_len));
        hot.last_tx_us = burst_now_us;
        hot.hot_flags = next_flags;
        hot.tx_slot = new_tx_slot;
        if next_deficit == u16::MAX {
            self.fast_path_cold_meta[idx].rcv_wnd_deficit_u32 = next_deficit_u32;
        }
        if self.fast_path_has_pmtud {
            let ip_len = 20u16
                .saturating_add(u16::from(tcp_header_len))
                .saturating_add(reply_len);
            let meta = &mut self.fast_path_cold_meta[idx];
            meta.max_sent_ip_len = meta.max_sent_ip_len.max(ip_len);
            meta.last_single_flight_ip_len = ip_len;
        }

        if save_adaptive_rx {
            self.fast_path_save_adaptive_rx_time(idx, adaptive_last_rx_us, burst_now_us);
        }

        // Every 2^23 us (~8.39 s), flush the current window's `min_rtt_us` into
        // `Rack`'s 300 s sliding window (RFC 8985 §6.2) and re-anchor
        // `enter_now_us64` so long-lived fast flows never age out or wrap.
        if ((burst_now_us ^ prev_tx_us) >> 23) != 0 {
            self.fast_path_roll_min_rtt_window(idx, burst_now_us);
        }

        FastPathTxOutcome::Fast {
            tcp_header_len,
            neigh_id,
            ipv4_dst_be,
            replaced_tx_slot,
        }
    }

    /// Attempt the multi-in-flight pipelined RPC RX fast path (supports
    /// `1..=FAST_PATH_MAX_PIPE_FLIGHT` unacked TX replies and consecutive unacked RX
    /// segments, while keeping 1-in-flight closed-loop hits strictly 1-CL).
    #[inline]
    pub fn fast_path_rx_accept_pipelined(
        &mut self,
        slot: u32,
        burst_now_us: u32,
        key: FastPathDemuxKey,
        tcp_bytes: &[u8],
    ) -> FastPathPipeRxOutcome {
        let idx = slot as usize;
        let Some(hot) = self.hot_fast_path.get_mut(idx) else {
            return FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::SlotNotFast);
        };
        let hot_flags = hot.hot_flags;
        if (hot_flags & FAST_PATH_OK) == 0 {
            return FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::SlotNotFast);
        }
        let has_ts = (hot_flags & FAST_PATH_FLAG_TIMESTAMPS) != 0;
        let hdr_len = if has_ts { 32usize } else { 20usize };
        if tcp_bytes.len() < hdr_len {
            return FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::HeaderFlagsOrOptions);
        }

        let req_len = tcp_bytes.len() - hdr_len;
        let pkt_ports =
            u32::from_be_bytes([tcp_bytes[0], tcp_bytes[1], tcp_bytes[2], tcp_bytes[3]])
                .rotate_left(16);
        let seq = u32::from_be_bytes([tcp_bytes[4], tcp_bytes[5], tcp_bytes[6], tcp_bytes[7]]);
        let ack = u32::from_be_bytes([tcp_bytes[8], tcp_bytes[9], tcp_bytes[10], tcp_bytes[11]]);
        let word3 =
            u32::from_be_bytes([tcp_bytes[12], tcp_bytes[13], tcp_bytes[14], tcp_bytes[15]]);

        let had_flight = (hot_flags & FAST_PATH_FLAG_HAS_FLIGHT) != 0;
        let flight_bytes = hot.snd_nxt.wrapping_sub(hot.snd_una);
        let acked_bytes = ack.wrapping_sub(hot.snd_una);
        let expected_hdr = if has_ts { 0x8010_0000u32 } else { 0x5010_0000u32 };
        let pkt_wnd_wire = (word3 & 0xffff) as u16;
        let peer_shift = (hot_flags >> FAST_PATH_PEER_SCALE_SHIFT) & 0xF;
        let pkt_snd_wnd = u32::from(pkt_wnd_wire) << peer_shift;
        let cc_active = pipe_slot_cc_active(hot);
        let rx_delta = burst_now_us.wrapping_sub(hot.last_tx_us);
        let max_fast_rtt_us = if (hot_flags & FAST_PATH_FLAG_NS_TIMEBASE) != 0 {
            MAX_FAST_NS_RTT_US
        } else {
            MAX_FAST_RTT_US
        };
        let had_wnd_rem = pipe_slot_wnd_rem(hot);
        let dup_ack = had_flight
            && acked_bytes == 0
            && req_len == 0
            && pkt_wnd_wire == hot.peer_wnd_wire
            && !had_wnd_rem;
        let single_rtt_overflow =
            had_flight && !cc_active && ack == hot.snd_nxt && rx_delta > max_fast_rtt_us;
        let payload_too_large = req_len > usize::from(hot.mss)
            && {
                core::hint::cold_path();
                req_len > usize::from(self.fast_path_cold_meta[idx].rcv_mss)
            };
        let mut bad = (hot.ipv4_dst ^ key.peer_ipv4_be)
            | (hot.wire_ports ^ key.wire_ports)
            | (hot.wire_ports ^ pkt_ports)
            | ((word3 ^ expected_hdr) & PRED_HDR_MASK)
            | (seq ^ hot.rcv_nxt)
            | u32::from(acked_bytes > flight_bytes)
            | u32::from(dup_ack)
            | u32::from(payload_too_large)
            | u32::from(pkt_snd_wnd < u32::from(hot.mss))
            | u32::from(single_rtt_overflow);

        let mut ts_val = 0u32;
        let mut ts_ecr = 0u32;
        let mut ts_hdr = ALIGNED_TSOPT_WORD;
        let mut paws_fail = 0u32;
        let bad_no_ts = bad;
        if has_ts {
            ts_hdr =
                u32::from_be_bytes([tcp_bytes[20], tcp_bytes[21], tcp_bytes[22], tcp_bytes[23]]);
            ts_val =
                u32::from_be_bytes([tcp_bytes[24], tcp_bytes[25], tcp_bytes[26], tcp_bytes[27]]);
            ts_ecr =
                u32::from_be_bytes([tcp_bytes[28], tcp_bytes[29], tcp_bytes[30], tcp_bytes[31]]);
            paws_fail = ts_val.wrapping_sub(hot.ts_recent) >> 31;
            bad |= (ts_hdr ^ ALIGNED_TSOPT_WORD) | paws_fail;
        }

        let local_shift = (hot_flags >> FAST_PATH_LOCAL_SCALE_SHIFT) & 0xF;
        let candidate_bytes = u32::from(hot.rcv_wnd_wire) << local_shift;
        let cur_deficit = if hot.rcv_wnd_deficit == u16::MAX {
            self.fast_path_cold_meta[idx].rcv_wnd_deficit_u32
        } else {
            u32::from(hot.rcv_wnd_deficit)
        };
        let new_deficit = cur_deficit.saturating_add(req_len as u32);
        let rcv_wnd_exhausted = req_len != 0 && new_deficit >= candidate_bytes;
        let drs_grow_needed =
            req_len >= 128 && (hot_flags & FAST_PATH_FLAG_RCV_GROW_NEEDED) != 0;
        bad |= u32::from(rcv_wnd_exhausted);

        if bad != 0 {
            if has_ts
                && ts_hdr != ALIGNED_TSOPT_WORD
                && let Some(opt12) = tcp_bytes.get(20..32).and_then(|s| <[u8; 12]>::try_from(s).ok())
                && let Some((alt_val, alt_ecr)) = parse_alt_12b_tsopt(&opt12)
            {
                ts_val = alt_val;
                ts_ecr = alt_ecr;
                ts_hdr = ALIGNED_TSOPT_WORD;
                paws_fail = ts_val.wrapping_sub(hot.ts_recent) >> 31;
                bad = bad_no_ts | paws_fail | u32::from(rcv_wnd_exhausted);
            }
            if bad != 0 {
                let reason = Self::fast_path_classify_rx_fallback(
                    hot,
                    self.fast_path_cold_meta[idx].rcv_mss,
                    key,
                    pkt_ports,
                    word3,
                    expected_hdr,
                    has_ts,
                    ts_hdr,
                    paws_fail,
                    seq,
                    acked_bytes,
                    flight_bytes,
                    dup_ack,
                    pkt_snd_wnd,
                    req_len,
                    rcv_wnd_exhausted,
                    false,
                    single_rtt_overflow,
                );
                return FastPathPipeRxOutcome::SlowPath(reason);
            }
        }

        // Pre-validate multi-flight RTT range (and segment alignment for partial
        // GSO ACKs) BEFORE mutating any state.
        let use_pipe_ack = acked_bytes != 0 && (cc_active || ack != hot.snd_nxt);
        if use_pipe_ack
            && let Err(reason) =
                self.fast_path_pipe_check_ack_rtt_range(idx, burst_now_us, ack, max_fast_rtt_us)
        {
            return FastPathPipeRxOutcome::SlowPath(reason);
        }

        // Adaptive delayed-ACK spacing check in-place (including `gap > rto`:
        // updates `ack_ato`/`ack_quick`/`ack_interactive` and requests an
        // immediate ACK without demoting `FAST_PATH_OK`).
        let mut clear_ato_floor = false;
        let mut set_ato_floor = false;
        let mut adaptive_immediate_ack = false;
        let mut adaptive_rx_in_meta = false;
        if req_len != 0 && (hot_flags & FAST_PATH_FLAG_ADAPTIVE_ACK) != 0 {
            let needs_slow_adaptive = (hot_flags & FAST_PATH_FLAG_ATO_AT_FLOOR) == 0
                || (hot_flags & FAST_PATH_FLAG_RX_TIME_IN_META) != 0
                || rx_delta > self.fast_path_ack_floor_quarter_us;
            if needs_slow_adaptive {
                let remaining_wnd = candidate_bytes.saturating_sub(new_deficit);
                let (immediate_ack, at_floor) = self.fast_path_adaptive_receive_pipelined_slow(
                    idx,
                    burst_now_us,
                    remaining_wnd,
                );
                if immediate_ack {
                    adaptive_immediate_ack = true;
                    clear_ato_floor = true;
                    adaptive_rx_in_meta = true;
                } else if at_floor {
                    set_ato_floor = true;
                } else {
                    clear_ato_floor = true;
                    adaptive_rx_in_meta = true;
                }
            }
        }

        // Re-borrow `hot` after optional cold adaptive check.
        let hot = &mut self.hot_fast_path[idx];
        let mut updated_flags = hot.hot_flags;
        if set_ato_floor {
            updated_flags |= FAST_PATH_FLAG_ATO_AT_FLOOR;
        } else if clear_ato_floor {
            updated_flags &= !FAST_PATH_FLAG_ATO_AT_FLOOR;
        }
        if adaptive_rx_in_meta {
            updated_flags |= FAST_PATH_FLAG_RX_TIME_IN_META;
        }

        let prev_in_flight = pipe_slot_in_flight(hot);
        let multi_rx_was_set = pipe_slot_multi_rx(hot);
        let prev_ack_delayed = (hot_flags & FAST_PATH_FLAG_ACK_DELAYED) != 0;

        // RFC 9293 §3.10.7.4: update peer send window on in-order segment.
        let prev_peer_wnd_wire = hot.peer_wnd_wire;
        hot.peer_wnd_wire = pkt_wnd_wire;

        // RFC 7323 §4.3: update TS.Recent only when SEG.SEQ <= Last.ACK.sent
        // (i.e. `!FAST_PATH_FLAG_ACK_DELAYED`).
        if has_ts && !prev_ack_delayed {
            hot.ts_recent = ts_val;
        }

        let mut tx_wrapped = false;
        let mut cold_rtt_us = 0u32;
        let mut spill_prev_rtt: Option<u16> = None;
        let mut store_cold_rx_rtt = false;
        let mut new_in_flight = prev_in_flight;
        let mut now_cc_active = cc_active;
        let mut notify_window_update = false;
        let mut acked_segs: u32 = 0;
        let mut retired_flights: u16 = 0;
        let mut partial_trimmed_bytes: u32 = 0;

        if acked_bytes != 0 && !use_pipe_ack {
            // Pure 1-CL closed-loop single-flight retirement (`ack == snd_nxt`,
            // `!cc_active`): ZERO `FastPathSlotMeta` or `Connection` touches!
            updated_flags &= !FAST_PATH_FLAG_HAS_FLIGHT;
            new_in_flight = 0;
            acked_segs = 1;
            retired_flights = 1;
            let old_snd_una = hot.snd_una;
            let new_snd_una = hot.snd_nxt;
            hot.snd_una = new_snd_una;
            tx_wrapped = new_snd_una < old_snd_una;

            let rtt_us = rx_delta;
            let blocked_by_zero_gate = (hot_flags & FAST_PATH_FLAG_ZERO_RTT_BLOCKED) != 0;
            if !blocked_by_zero_gate {
                let ns_tb = (hot_flags & FAST_PATH_FLAG_NS_TIMEBASE) != 0;
                let rtt_ticks = if ns_tb {
                    rtt_us.wrapping_mul(1_000)
                } else {
                    rtt_us
                };
                let had_srtt = (hot_flags & FAST_PATH_FLAG_HAS_SRTT) != 0;
                let (next_srtt, next_var) = if had_srtt {
                    let old_srtt = hot.srtt_ticks;
                    let var = smooth_u32::<2>(hot.rttvar_ticks, old_srtt.abs_diff(rtt_ticks));
                    let srtt = smooth_u32::<3>(old_srtt, rtt_ticks);
                    (srtt, var)
                } else {
                    (rtt_ticks, rtt_ticks >> 1)
                };
                hot.srtt_ticks = next_srtt;
                hot.rttvar_ticks = next_var;
                updated_flags |= FAST_PATH_FLAG_HAS_SRTT | FAST_PATH_FLAG_RTT_SAMPLED;
                if rtt_ticks == 0 {
                    updated_flags |= FAST_PATH_FLAG_ZERO_RTT_BLOCKED;
                }
                let rto_16us = if ns_tb {
                    let rto_ticks =
                        next_srtt.saturating_add(next_var.saturating_mul(4).max(1_000_000));
                    (rto_ticks / 16_000).max(u32::from(self.fast_path_rto_min_16us))
                } else {
                    let rto_ticks =
                        next_srtt.saturating_add(next_var.saturating_mul(4).max(1_000));
                    (rto_ticks / 16).max(u32::from(self.fast_path_rto_min_16us))
                };
                hot.rto_16us = rto_16us.min(u32::from(u16::MAX)).max(1) as u16;
            }
            if rtt_us < u32::from(hot.min_rtt_us) {
                hot.min_rtt_us = rtt_us as u16;
            } else if rtt_us >= u32::from(FAST_PATH_MIN_RTT_COLD) {
                cold_rtt_us = rtt_us;
            }
            if rx_delta < u32::from(u16::MAX) {
                hot.last_rx_delta_us = rx_delta as u16;
                updated_flags &= !(FAST_PATH_FLAG_LAST_RTT_IN_META | FAST_PATH_FLAG_RX_TIME_IN_META);
            } else {
                hot.last_rx_delta_us = u16::MAX;
                updated_flags |= FAST_PATH_FLAG_LAST_RTT_IN_META | FAST_PATH_FLAG_RX_TIME_IN_META;
                store_cold_rx_rtt = true;
            }
        } else if !use_pipe_ack && req_len != 0 {
            if !had_flight
                && (hot_flags & (FAST_PATH_FLAG_RTT_SAMPLED | FAST_PATH_FLAG_LAST_RTT_IN_META))
                    == FAST_PATH_FLAG_RTT_SAMPLED
            {
                spill_prev_rtt = Some(hot.last_rx_delta_us);
                updated_flags |= FAST_PATH_FLAG_LAST_RTT_IN_META;
            }
            if !cc_active && rx_delta < u32::from(u16::MAX) {
                hot.last_rx_delta_us = rx_delta as u16;
                updated_flags &= !FAST_PATH_FLAG_RX_TIME_IN_META;
            } else {
                hot.last_rx_delta_us = u16::MAX;
                updated_flags |= FAST_PATH_FLAG_RX_TIME_IN_META;
                store_cold_rx_rtt = true;
            }
            if cc_active {
                notify_window_update = true;
            }
        } else if !use_pipe_ack && cc_active {
            // Pure window update while in `cc_active`.
            notify_window_update = true;
        }

        let mut rx_wrapped = false;
        let mut rcv_autotune_check = false;
        let mut need_immediate_ack = false;
        let mut mark_multi_rx = multi_rx_was_set;
        let mut record_multi_rx = false;
        let mut deficit_spilled = false;
        if req_len != 0 {
            let old_rcv_nxt = hot.rcv_nxt;
            let new_rcv_nxt = old_rcv_nxt.wrapping_add(req_len as u32);
            hot.rcv_nxt = new_rcv_nxt;
            if new_deficit < u32::from(u16::MAX) {
                hot.rcv_wnd_deficit = new_deficit as u16;
            } else {
                hot.rcv_wnd_deficit = u16::MAX;
                deficit_spilled = true;
            }
            updated_flags |= FAST_PATH_FLAG_ACK_PENDING | FAST_PATH_FLAG_ACK_DELAYED;
            rx_wrapped = new_rcv_nxt < old_rcv_nxt;
            if prev_ack_delayed {
                // 2nd+ consecutive unacked data segment -> RFC 5681 §4.2
                // immediate ACK!
                need_immediate_ack = true;
                mark_multi_rx = true;
                record_multi_rx = true;
                updated_flags |= FAST_PATH_FLAG_RX_TIME_IN_META;
            } else if adaptive_immediate_ack || self.config.connection.delayed_ack_us == 0 {
                need_immediate_ack = true;
            }
            if adaptive_rx_in_meta {
                updated_flags |= FAST_PATH_FLAG_RX_TIME_IN_META;
            }
            if (hot_flags & FAST_PATH_FLAG_RCV_TUNED) != 0 {
                rcv_autotune_check =
                    ((old_rcv_nxt ^ new_rcv_nxt) >> 15) != 0 || (has_ts && req_len >= 536);
            }
        }

        hot.hot_flags = updated_flags;
        if !use_pipe_ack {
            if now_cc_active || mark_multi_rx || new_in_flight != 0 {
                hot.tx_slot = (if now_cc_active { PIPE_SLOT_CC_ACTIVE } else { 0 })
                    | (if mark_multi_rx { PIPE_SLOT_MULTI_RX } else { 0 })
                    | new_in_flight;
            } else if hot.tx_slot != FAST_PATH_NONE_U16 {
                hot.tx_slot = 0;
            }
        } else if had_wnd_rem {
            hot.tx_slot &= !PIPE_SLOT_WND_REM;
        }

        if had_wnd_rem {
            core::hint::cold_path();
            self.fast_path_cold_meta[idx].snd_wnd_unscaled_rem = 0;
        }

        if deficit_spilled {
            core::hint::cold_path();
            self.fast_path_cold_meta[idx].rcv_wnd_deficit_u32 = new_deficit;
        }
        if acked_bytes != 0 && !use_pipe_ack && self.fast_path_has_pmtud {
            core::hint::cold_path();
            let meta = &mut self.fast_path_cold_meta[idx];
            meta.max_acked_ip_len = meta.max_acked_ip_len.max(meta.last_single_flight_ip_len);
        }
        if acked_bytes != 0 && self.fast_path_has_pacing {
            core::hint::cold_path();
            self.fast_path_cold_meta[idx].initial_pacing_open = false;
        }
        if pkt_wnd_wire > prev_peer_wnd_wire {
            core::hint::cold_path();
            let meta = &mut self.fast_path_cold_meta[idx];
            if pkt_snd_wnd > meta.max_snd_wnd {
                meta.max_snd_wnd = pkt_snd_wnd;
            }
        } else if use_pipe_ack {
            let meta = &mut self.fast_path_cold_meta[idx];
            if pkt_snd_wnd > meta.max_snd_wnd {
                meta.max_snd_wnd = pkt_snd_wnd;
            }
        }
        if record_multi_rx {
            let meta = &mut self.fast_path_cold_meta[idx];
            meta.pipe_mode = true;
            meta.unacked_rx_segs = meta.unacked_rx_segs.max(1).saturating_add(1);
            meta.unacked_rx_bytes = meta.unacked_rx_bytes.saturating_add(req_len as u32);
            meta.last_rx_us = burst_now_us;
        }

        if use_pipe_ack {
            let (
                rem_flights,
                wrapped,
                pipe_cold_rtt_us,
                pipe_acked_segs,
                pipe_retired_flights,
                pipe_partial_trimmed,
            ) = self.fast_path_pipe_retire_ack(
                idx,
                cc_active,
                burst_now_us,
                ack,
                acked_bytes,
                pkt_snd_wnd,
                req_len != 0,
                mark_multi_rx,
            );
            new_in_flight = rem_flights;
            now_cc_active = true;
            tx_wrapped = wrapped;
            acked_segs = pipe_acked_segs;
            retired_flights = pipe_retired_flights;
            partial_trimmed_bytes = pipe_partial_trimmed;
            if pipe_cold_rtt_us != 0 {
                cold_rtt_us = pipe_cold_rtt_us;
            }
        } else if notify_window_update && pkt_snd_wnd < self.fast_path_cold_meta[idx].cwnd {
            self.fast_path_pipe_notify_window_update(idx, burst_now_us, pkt_snd_wnd);
        }

        // Cold rare-event updates: 4 GiB wrap-hi guards, >=65.535 ms RTT/idle
        // metadata spill, in-place DRS window growth, or periodic DRS autotune.
        if tx_wrapped
            | rx_wrapped
            | (cold_rtt_us != 0)
            | store_cold_rx_rtt
            | spill_prev_rtt.is_some()
            | drs_grow_needed
            | rcv_autotune_check
        {
            if tx_wrapped | rx_wrapped {
                self.fast_path_record_wrap_hi(idx, tx_wrapped, rx_wrapped);
            }
            if spill_prev_rtt.is_some() | store_cold_rx_rtt {
                self.fast_path_record_cold_rx_rtt_meta(
                    idx,
                    burst_now_us,
                    !use_pipe_ack && acked_bytes != 0,
                    rx_delta,
                    spill_prev_rtt,
                );
            }
            if cold_rtt_us != 0 {
                self.fast_path_record_cold_min_rtt(idx, cold_rtt_us, burst_now_us);
            }
            if drs_grow_needed {
                self.fast_path_grow_window_in_place(idx, req_len);
            }
            if rcv_autotune_check {
                self.fast_path_rcv_autotune_tick(
                    idx,
                    burst_now_us,
                    req_len,
                    has_ts.then_some(ts_ecr),
                );
            }
        }

        let _ = now_cc_active;
        if req_len != 0 {
            FastPathPipeRxOutcome::FastData {
                slot,
                payload_offset: hdr_len as u16,
                payload_len: req_len as u16,
                acked_to: ack,
                acked_bytes,
                acked_segs,
                retired_flights,
                partial_trimmed_bytes,
                in_flight_segs: new_in_flight,
                need_immediate_ack,
            }
        } else {
            FastPathPipeRxOutcome::FastPureAck {
                slot,
                acked_to: ack,
                acked_bytes,
                acked_segs,
                retired_flights,
                partial_trimmed_bytes,
                in_flight_segs: new_in_flight,
            }
        }
    }

    /// Read-only Phase 1 of pipelined fast-path TX: validate eligibility,
    /// compute the advertised receive window, and write the 20-byte or 32-byte
    /// TCP header into `tcp_hdr_out` without mutating any `Endpoint`,
    /// `HotFastPathConn`, or cold `Connection` state.
    ///
    /// Call [`Endpoint::fast_path_tx_reply_commit_pipelined`] only after the backend
    /// confirms `TxOutcome::Submitted`. Dropping the returned token on
    /// `TxOutcome::Rejected` or `WouldBlock` leaves TCP state untouched.
    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub fn fast_path_tx_reply_prepare_pipelined(
        &self,
        slot: u32,
        burst_now_us: u32,
        burst_ts_tick: u32,
        reply_len: u16,
        unread_rx_truesize: u32,
        unread_rx_segs: u16,
        tcp_hdr_out: &mut [u8; 32],
    ) -> Result<FastPathPipeTxPrepared, FastPathTxFallbackReason> {
        let idx = slot as usize;
        let Some(hot) = self.hot_fast_path.get(idx) else {
            return Err(FastPathTxFallbackReason::SlotNotFast);
        };
        let hot_flags = hot.hot_flags;
        if (hot_flags & FAST_PATH_OK) == 0 {
            return Err(FastPathTxFallbackReason::SlotNotFast);
        }
        if reply_len == 0 || reply_len > hot.mss {
            return Err(FastPathTxFallbackReason::PayloadLenInvalid);
        }
        if hot.neigh_id == FAST_PATH_NONE_U16 {
            return Err(FastPathTxFallbackReason::NoEgress);
        }
        let idle_16us = burst_now_us.wrapping_sub(hot.last_tx_us) >> 4;
        if idle_16us >= u32::from(hot.rto_16us) {
            return Err(FastPathTxFallbackReason::IdleRestart);
        }

        let in_flight = pipe_slot_in_flight(hot);
        let cc_active = pipe_slot_cc_active(hot);
        if in_flight != 0 || cc_active {
            if in_flight >= FAST_PATH_MAX_PIPE_FLIGHT {
                return Err(FastPathTxFallbackReason::FlightQueueFull);
            }
            let new_flight_bytes = hot.flight_bytes().wrapping_add(u32::from(reply_len));
            let peer_shift = (hot_flags >> FAST_PATH_PEER_SCALE_SHIFT) & 0xF;
            let meta = &self.fast_path_cold_meta[idx];
            let snd_wnd = (u32::from(hot.peer_wnd_wire) << peer_shift)
                .saturating_add(u32::from(meta.snd_wnd_unscaled_rem));
            if new_flight_bytes > snd_wnd
                || new_flight_bytes > meta.cwnd
                || new_flight_bytes > meta.send_capacity
            {
                return Err(FastPathTxFallbackReason::CwndOrWindowLimited);
            }
        }
        if self.fast_path_has_pacing {
            core::hint::cold_path();
            if self.fast_path_tx_pacing_blocked(idx, burst_now_us) {
                return Err(FastPathTxFallbackReason::PacingBlocked);
            }
        }

        let (adv_wnd, next_deficit_u32) =
            if unread_rx_segs == 0 && hot.rcv_wnd_deficit != u16::MAX {
                let local_shift = (hot_flags >> FAST_PATH_LOCAL_SCALE_SHIFT) & 0xF;
                let candidate = hot.rcv_wnd_wire;
                let deficit = u32::from(hot.rcv_wnd_deficit);
                let wnd_thresh = if (hot_flags & FAST_PATH_FLAG_WND_THRESH_IS_MSS) != 0 {
                    u32::from(hot.mss)
                } else {
                    self.fast_path_cold_meta[idx].window_threshold
                };
                if deficit >= wnd_thresh {
                    (candidate, 0u32)
                } else {
                    let unit_mask = (1u32 << local_shift) - 1;
                    let shrunk = (deficit >> local_shift) as u16;
                    (candidate - shrunk, deficit & !unit_mask)
                }
            } else {
                self.fast_path_compute_pipe_adv_window(idx, unread_rx_truesize, unread_rx_segs)
            };

        let has_ts = (hot_flags & FAST_PATH_FLAG_TIMESTAMPS) != 0;
        let tcp_header_len: u8 = if has_ts { 32 } else { 20 };
        let tcp_len = u16::from(tcp_header_len) + reply_len;
        let seq_start = hot.snd_nxt;
        let seq_end = seq_start.wrapping_add(u32::from(reply_len));
        let ack = hot.rcv_nxt;
        let csum = fold_pseudo_with_len(hot.pseudo_sum, tcp_len);
        let word3 = ((if has_ts { 0x80u32 } else { 0x50u32 }) << 24)
            | (u32::from(wire::ACK | wire::PSH) << 16)
            | u32::from(adv_wnd);
        let word4 = u32::from(csum) << 16;

        tcp_hdr_out[0..4].copy_from_slice(&hot.wire_ports.to_be_bytes());
        tcp_hdr_out[4..8].copy_from_slice(&seq_start.to_be_bytes());
        tcp_hdr_out[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp_hdr_out[12..16].copy_from_slice(&word3.to_be_bytes());
        tcp_hdr_out[16..20].copy_from_slice(&word4.to_be_bytes());
        if has_ts {
            let ts_val = burst_ts_tick.wrapping_add(hot.ts_offset);
            tcp_hdr_out[20..24].copy_from_slice(&ALIGNED_TSOPT_WORD.to_be_bytes());
            tcp_hdr_out[24..28].copy_from_slice(&ts_val.to_be_bytes());
            tcp_hdr_out[28..32].copy_from_slice(&hot.ts_recent.to_be_bytes());
        }

        Ok(FastPathPipeTxPrepared {
            tcp_header_len,
            neigh_id: hot.neigh_id,
            ipv4_dst_be: hot.ipv4_dst,
            seq_start,
            seq_end,
            in_flight_segs: in_flight + 1,
            slot,
            burst_now_us,
            reply_len,
            next_deficit_u32,
        })
    }

    /// Phase 2 of pipelined fast-path TX: commit a prepared token returned by
    /// [`Endpoint::fast_path_tx_reply_prepare_pipelined`] after the backend confirms
    /// wire submission (`TxOutcome::Submitted`).
    #[inline]
    pub fn fast_path_tx_reply_commit_pipelined(
        &mut self,
        prepared: FastPathPipeTxPrepared,
    ) -> FastPathPipeTxOutcome {
        let idx = prepared.slot as usize;
        let hot = &mut self.hot_fast_path[idx];
        debug_assert!(hot.fast_ok());
        debug_assert_eq!(hot.snd_nxt, prepared.seq_start);
        let hot_flags = hot.hot_flags;
        let cc_active = pipe_slot_cc_active(hot);
        let multi_rx_was_set = pipe_slot_multi_rx(hot);
        let ack = hot.rcv_nxt;
        let prev_tx_us = hot.last_tx_us;
        let prev_rx_delta = hot.last_rx_delta_us;
        let burst_now_us = prepared.burst_now_us;
        let mut next_flags =
            (hot_flags | FAST_PATH_FLAG_HAS_FLIGHT) & !(FAST_PATH_FLAG_ACK_PENDING | FAST_PATH_FLAG_ACK_DELAYED);
        if (hot_flags & FAST_PATH_FLAG_ZERO_RTT_BLOCKED) != 0 && burst_now_us != prev_tx_us {
            next_flags &= !FAST_PATH_FLAG_ZERO_RTT_BLOCKED;
        }
        let mut save_adaptive_rx = false;
        let mut adaptive_last_rx_us = burst_now_us;
        let mut update_adaptive_departure = false;
        if (hot_flags & FAST_PATH_FLAG_ADAPTIVE_ACK) != 0 {
            if (hot_flags & FAST_PATH_FLAG_ATO_AT_FLOOR) == 0 {
                // `ack_quick != 0` or `ack_ato > ack_floor`: mirror
                // `Connection::adaptive_departure` in-place when acknowledging
                // received data or completing a post-pure-ACK interactive check.
                if (hot_flags & FAST_PATH_FLAG_ACK_PENDING) != 0
                    || self.fast_path_cold_meta[idx].adaptive_departure_needed
                {
                    update_adaptive_departure = true;
                }
            } else if (hot_flags & FAST_PATH_FLAG_ACK_PENDING) != 0 {
                if prev_rx_delta != u16::MAX && (hot_flags & FAST_PATH_FLAG_RX_TIME_IN_META) == 0 {
                    let rx_us = prev_tx_us.wrapping_add(u32::from(prev_rx_delta));
                    if burst_now_us != rx_us {
                        let reply_delay = burst_now_us.wrapping_sub(rx_us);
                        if reply_delay > self.fast_path_ack_floor_quarter_us {
                            next_flags &= !FAST_PATH_FLAG_ATO_AT_FLOOR;
                            adaptive_last_rx_us = rx_us;
                            save_adaptive_rx = true;
                        }
                    }
                } else {
                    next_flags &= !FAST_PATH_FLAG_ATO_AT_FLOOR;
                }
            }
        }

        let new_in_flight = prepared.in_flight_segs;
        let entering_or_in_pipe = new_in_flight >= 2 || cc_active;
        let deficit_spilled = prepared.next_deficit_u32 >= u32::from(u16::MAX);
        hot.rcv_wnd_deficit = if deficit_spilled {
            u16::MAX
        } else {
            prepared.next_deficit_u32 as u16
        };
        hot.snd_nxt = prepared.seq_end;
        hot.last_tx_us = burst_now_us;
        hot.hot_flags = next_flags;
        let wnd_rem_bit = if pipe_slot_wnd_rem(hot) {
            PIPE_SLOT_WND_REM
        } else {
            0
        };
        hot.tx_slot = wnd_rem_bit
            | if entering_or_in_pipe {
                PIPE_SLOT_CC_ACTIVE | new_in_flight
            } else {
                1
            };

        let ip_len = 20u16
            .saturating_add(u16::from(prepared.tcp_header_len))
            .saturating_add(prepared.reply_len);
        if self.fast_path_has_pmtud {
            let meta = &mut self.fast_path_cold_meta[idx];
            meta.max_sent_ip_len = meta.max_sent_ip_len.max(ip_len);
            if !entering_or_in_pipe {
                meta.last_single_flight_ip_len = ip_len;
            }
        }
        if deficit_spilled {
            self.fast_path_cold_meta[idx].rcv_wnd_deficit_u32 = prepared.next_deficit_u32;
        } else if multi_rx_was_set || entering_or_in_pipe {
            self.fast_path_cold_meta[idx].rcv_wnd_deficit_u32 = 0;
        }
        if multi_rx_was_set || entering_or_in_pipe {
            let meta = &mut self.fast_path_cold_meta[idx];
            meta.unacked_rx_segs = 0;
            meta.unacked_rx_bytes = 0;
            meta.last_ack_sent = ack;
        }
        if entering_or_in_pipe {
            self.fast_path_pipe_record_tx(
                idx,
                cc_active,
                prev_tx_us,
                prepared.seq_start,
                prepared.seq_end,
                burst_now_us,
                ip_len,
            );
        }
        if self.fast_path_has_pacing {
            core::hint::cold_path();
            self.fast_path_tx_commit_pacing(
                idx,
                burst_now_us,
                prepared.seq_start,
                usize::from(prepared.reply_len),
            );
        }
        if update_adaptive_departure {
            self.fast_path_note_adaptive_departure_pipelined(
                idx,
                (hot_flags & FAST_PATH_FLAG_ACK_PENDING) != 0,
                true,
                prev_tx_us,
                prev_rx_delta,
                burst_now_us,
            );
        } else if save_adaptive_rx {
            self.fast_path_save_adaptive_rx_time(idx, adaptive_last_rx_us, burst_now_us);
        }
        if ((burst_now_us ^ prev_tx_us) >> 23) != 0 {
            self.fast_path_roll_min_rtt_window(idx, burst_now_us);
        }

        FastPathPipeTxOutcome::Fast {
            tcp_header_len: prepared.tcp_header_len,
            neigh_id: prepared.neigh_id,
            ipv4_dst_be: prepared.ipv4_dst_be,
            seq_start: prepared.seq_start,
            seq_end: prepared.seq_end,
            in_flight_segs: new_in_flight,
        }
    }

    /// Attempt the multi-in-flight pipelined RPC TX reply fast path (supports
    /// `1..=FAST_PATH_MAX_PIPE_FLIGHT` concurrent replies and queued unread fast-RX
    /// frames, while keeping 1-in-flight closed-loop hits strictly 1-CL).
    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub fn fast_path_tx_reply_pipelined(
        &mut self,
        slot: u32,
        burst_now_us: u32,
        burst_ts_tick: u32,
        reply_len: u16,
        unread_rx_truesize: u32,
        unread_rx_segs: u16,
        tcp_hdr_out: &mut [u8; 32],
    ) -> FastPathPipeTxOutcome {
        match self.fast_path_tx_reply_prepare_pipelined(
            slot,
            burst_now_us,
            burst_ts_tick,
            reply_len,
            unread_rx_truesize,
            unread_rx_segs,
            tcp_hdr_out,
        ) {
            Ok(prepared) => self.fast_path_tx_reply_commit_pipelined(prepared),
            Err(reason) => FastPathPipeTxOutcome::SlowPath(reason),
        }
    }

    /// Whether any connection on this endpoint has general pacing enabled on the
    /// fast path (allows non-paced RPC paths to skip pacing checks in O(1)).
    #[inline(always)]
    pub fn fast_path_has_pacing(&self) -> bool {
        self.fast_path_has_pacing
    }

    /// Effective send-buffer space `C` (`Connection::send_space()`, rounded down
    /// to the managed segment quantum when managed path is active) for `core`.
    #[inline]
    pub fn fast_path_send_space(&self, core: ConnectionId) -> Option<u32> {
        let s = self.slots.get(core.index())?.as_ref()?;
        if s.released {
            return None;
        }
        Some(s.connection.send_space().min(u32::MAX as usize) as u32)
    }

    /// Cold-only send-buffer autotuning hook matching Linux `tcp_new_space` /
    /// `Connection::expand_send`: invoked when a fast-path writer is backpressured
    /// and an ACK arrives (or before refusing a write) so bulk streams expand
    /// `SO_SNDBUF` up to `send_max` without leaving the fast path.
    #[cold]
    #[inline(never)]
    pub fn fast_path_maybe_expand_send(&mut self, slot: u32, unsent_bytes: usize) -> Option<u32> {
        let idx = slot as usize;
        let hot = self.hot_fast_path.get(idx)?;
        if !hot.fast_ok() {
            return None;
        }
        if !self.fast_path_send_expand_allowed() {
            return None;
        }
        let meta = self.fast_path_cold_meta.get(idx)?;
        let mss = u64::from(hot.mss).max(1);
        let cwnd = u64::from(meta.cwnd);
        let peer_shift = (hot.hot_flags >> FAST_PATH_PEER_SCALE_SHIFT) & 0xF;
        let snd_wnd = u64::from(
            (u32::from(hot.peer_wnd_wire) << peer_shift)
                .saturating_add(u32::from(meta.snd_wnd_unscaled_rem)),
        );
        let flight = u64::from(hot.flight_bytes());
        let room = cwnd.min(snd_wnd).saturating_sub(flight);
        let pushed = flight.saturating_add((unsent_bytes as u64).min(room));
        if pushed.div_ceil(mss) >= cwnd / mss {
            return None;
        }
        let cwnd_u32 = meta.cwnd;
        let s = self.slots.get_mut(idx)?.as_mut()?;
        if s.released {
            return None;
        }
        let new_space = s.connection.fast_path_expand_send_limit(cwnd_u32)?;
        self.fast_path_cold_meta[idx].send_capacity = new_space;
        Some(new_space)
    }

    #[inline]
    fn fast_path_initial_pacing_room_inner(&self, idx: usize, seq_start: u32) -> u32 {
        let meta = &self.fast_path_cold_meta[idx];
        let Some(p) = meta.pacing else {
            return 0;
        };
        if !meta.initial_pacing_open
            || !p.initial_window_burst
            || p.max_bytes_per_second.is_none()
        {
            return 0;
        }
        meta.initial_window
            .min(meta.cwnd)
            .saturating_sub(seq_start.wrapping_sub(meta.iss_plus_one))
    }

    #[cold]
    #[inline(never)]
    fn fast_path_tx_pacing_blocked(&self, idx: usize, burst_now_us: u32) -> bool {
        let meta = &self.fast_path_cold_meta[idx];
        if meta.pacing.is_none() {
            return false;
        }
        let now_inst = meta.instant_from_us32(burst_now_us, self.config.connection.timebase);
        self.fast_path_pacing_deadline_inner(idx, now_inst).is_some()
    }

    #[cold]
    #[inline(never)]
    fn fast_path_tx_commit_pacing(
        &mut self,
        idx: usize,
        burst_now_us: u32,
        seq_start: u32,
        bytes: usize,
    ) {
        if self.fast_path_cold_meta[idx].pacing.is_none() {
            return;
        }
        let now_inst = self.fast_path_cold_meta[idx]
            .instant_from_us32(burst_now_us, self.config.connection.timebase);
        self.fast_path_record_paced_sent_inner(idx, now_inst, seq_start, bytes);
    }

    #[inline]
    fn fast_path_pacing_deadline_inner(&self, idx: usize, now: Instant) -> Option<Instant> {
        let hot = self.hot_fast_path.get(idx)?;
        let meta = self.fast_path_cold_meta.get(idx)?;
        let p = meta.pacing?;
        if self.fast_path_initial_pacing_room_inner(idx, hot.snd_nxt) != 0 {
            return None;
        }
        meta.pacer
            .deadline(now, p.max_burst_segments * u32::from(hot.mss), usize::from(hot.mss))
    }

    #[inline]
    fn fast_path_pacing_interval_inner(&self, idx: usize) -> Option<u128> {
        let hot = self.hot_fast_path.get(idx)?;
        let meta = self.fast_path_cold_meta.get(idx)?;
        let p = meta.pacing?;
        let timebase = self.config.connection.timebase;
        let srtt_or_rto = if (hot.hot_flags & FAST_PATH_FLAG_HAS_SRTT) != 0 {
            u64::from(hot.srtt_ticks)
        } else {
            self.slots
                .get(idx)
                .and_then(Option::as_ref)
                .map_or_else(
                    || timebase.ticks_from_us(u64::from(hot.rto_16us) * 16),
                    |s| s.connection.fast_path_rto_ticks(),
                )
        };
        Some(crate::pacing::Pacer::interval(
            srtt_or_rto,
            meta.cwnd,
            p.rate_gain_percent,
            p.max_bytes_per_second,
            timebase.units_per_second,
        ))
    }

    #[cold]
    #[inline(never)]
    fn fast_path_record_paced_sent_inner(
        &mut self,
        idx: usize,
        now: Instant,
        seq_start: u32,
        bytes: usize,
    ) {
        let Some(p) = self.fast_path_cold_meta[idx].pacing else {
            return;
        };
        let Some(interval) = self.fast_path_pacing_interval_inner(idx) else {
            return;
        };
        let initial_burst = self.fast_path_initial_pacing_room_inner(idx, seq_start) != 0;
        let mss = self.hot_fast_path[idx].mss;
        let meta = &mut self.fast_path_cold_meta[idx];
        if initial_burst {
            let burst = p.max_burst_segments * u32::from(mss);
            meta.pacer.startup_sent(now, bytes, interval, burst);
        } else {
            meta.pacer.sent(now, bytes, interval);
        }
        let next_dl = self.fast_path_pacing_deadline_inner(idx, now);
        self.fast_path_cold_meta[idx].pacing_deadline = next_dl;
    }

    /// Return the next general-pacing release deadline for a fast-path slot, or
    /// `None` if unpaced or immediately permitted at `now`.
    #[inline]
    pub fn fast_path_pacing_deadline(&self, slot: u32, now: Instant) -> Option<Instant> {
        if !self.fast_path_has_pacing {
            return None;
        }
        let idx = slot as usize;
        let hot = self.hot_fast_path.get(idx)?;
        if !hot.fast_ok() {
            return None;
        }
        self.fast_path_pacing_deadline_inner(idx, now)
    }

    /// Snapshot read-only TCP transmission bounds (`cwnd`, `snd_wnd`,
    /// `send_capacity`, Minshall Nagle state, sender SWS `max_snd_wnd`, pacing
    /// deadline, paced GSO segment cap, and RFC 5681 idle-restart check) for
    /// multi-segment / GSO / bulk fast-path TX planning.
    #[inline]
    pub fn fast_path_tx_limits(&self, slot: u32, now: Instant) -> Option<FastPathTxLimits> {
        let idx = slot as usize;
        let hot = self.hot_fast_path.get(idx)?;
        let hot_flags = hot.hot_flags;
        if (hot_flags & FAST_PATH_OK) == 0 || hot.neigh_id == FAST_PATH_NONE_U16 {
            return None;
        }
        let meta = &self.fast_path_cold_meta[idx];
        let in_flight_segs = pipe_slot_in_flight(hot);
        let cc_active = pipe_slot_cc_active(hot);
        let flight_bytes = hot.flight_bytes();
        let peer_shift = (hot_flags >> FAST_PATH_PEER_SCALE_SHIFT) & 0xF;
        let snd_wnd = (u32::from(hot.peer_wnd_wire) << peer_shift)
            .saturating_add(u32::from(meta.snd_wnd_unscaled_rem));
        let minshall_blocked = if !hot.has_flight() {
            false
        } else if !cc_active {
            flight_bytes < u32::from(hot.mss)
        } else {
            let sml = crate::seq::Seq(meta.snd_sml);
            sml.after(crate::seq::Seq(hot.snd_una)) && !sml.after(crate::seq::Seq(hot.snd_nxt))
        };
        let timebase = self.config.connection.timebase;
        let now_us = timebase.us_from_ticks(now) as u32;
        let idle_16us = now_us.wrapping_sub(hot.last_tx_us) >> 4;
        let idle_restart_due = idle_16us >= u32::from(hot.rto_16us);
        let (pacing_enabled, pacing_deadline, paced_gso_cap) = if let Some(p) = meta.pacing {
            let dl = self.fast_path_pacing_deadline_inner(idx, now);
            let eff_mss = usize::from(hot.mss).max(1);
            let interval = self.fast_path_pacing_interval_inner(idx).unwrap_or(1);
            let ticks_per_ms = u128::from(timebase.ticks_from_us(1_000).max(1));
            let bytes_per_ms = (ticks_per_ms << 32) / interval.max(1);
            let quantum_segs = usize::try_from(bytes_per_ms / eff_mss as u128)
                .unwrap_or(usize::MAX)
                .max(1);
            let half_cwnd = (meta.cwnd as usize / (2 * eff_mss)).max(1);
            let cap = (p.max_burst_segments as usize)
                .min(half_cwnd)
                .min(quantum_segs);
            (true, dl, cap)
        } else {
            (false, None, usize::MAX)
        };
        let tcp_header_len: u8 = if (hot_flags & FAST_PATH_FLAG_TIMESTAMPS) != 0 {
            32
        } else {
            20
        };
        let output_group_flush = self.config.connection.output_group_flush;
        let startup_flush = meta.cwnd < meta.ssthresh;
        let output_gso_max_segments = self.output_gso_max_segments();
        let output_group_flush_segs = if output_group_flush && meta.pacing.is_none() {
            let srtt_ticks = if (hot_flags & FAST_PATH_FLAG_HAS_SRTT) != 0 {
                u64::from(hot.srtt_ticks)
            } else {
                timebase.ticks_from_us(u64::from(hot.rto_16us) * 16)
            };
            let rtt_us = timebase.us_from_ticks(srtt_ticks).max(1);
            let gain = if startup_flush { 200u128 } else { 120 };
            let bytes = u128::from(meta.cwnd.max(flight_bytes)) * gain * 1000
                / (u128::from(rtt_us) * 100);
            let eff_mss = usize::from(hot.mss).max(1);
            let target = usize::try_from(bytes / eff_mss as u128)
                .unwrap_or(usize::MAX)
                .max(2);
            let half_cwnd = (meta.cwnd as usize / eff_mss / 2).max(1);
            let limit = if output_gso_max_segments != 0 {
                usize::from(output_gso_max_segments)
            } else {
                usize::from(u16::MAX)
            };
            target.min(half_cwnd).min(limit).min(usize::from(u16::MAX)) as u16
        } else {
            0
        };
        Some(FastPathTxLimits {
            mss: hot.mss,
            tcp_header_len,
            neigh_id: hot.neigh_id,
            ipv4_dst_be: hot.ipv4_dst,
            flight_bytes,
            in_flight_segs,
            snd_wnd,
            cwnd: meta.cwnd,
            send_capacity: meta.send_capacity,
            max_snd_wnd: meta.max_snd_wnd.max(snd_wnd),
            minshall_blocked,
            pacing_enabled,
            pacing_deadline,
            paced_gso_cap,
            idle_restart_due,
            output_group_flush,
            startup_flush,
            output_gso_max_segments,
            output_group_flush_segs,
        })
    }

    /// Read-only Phase 1 of multi-segment / GSO fast-path TX: validate TCP
    /// bounds (`cwnd`, `snd_wnd`, `send_capacity`, `FAST_PATH_MAX_PIPE_FLIGHT`,
    /// idle restart, and general pacing) and build the TCP header for either a
    /// single scalar segment (`is_gso == false`, `seg_count == 1`) or a
    /// hardware-segmented TSO/GSO aggregate (`is_gso == true`, `seg_count >= 2`,
    /// TCP checksum zeroed per `TcpSegmentationRequest`).
    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub fn fast_path_tx_multi_prepare_pipelined(
        &self,
        slot: u32,
        now: Instant,
        burst_now_us: u32,
        burst_ts_tick: u32,
        total_len: u32,
        seg_mss: u16,
        push_at_end: bool,
        is_gso: bool,
        unsent_after: u32,
        unread_rx_truesize: u32,
        unread_rx_segs: u16,
        tcp_hdr_out: &mut [u8; 32],
    ) -> Result<FastPathMultiTxPrepared, FastPathTxFallbackReason> {
        let idx = slot as usize;
        let Some(hot) = self.hot_fast_path.get(idx) else {
            return Err(FastPathTxFallbackReason::SlotNotFast);
        };
        let hot_flags = hot.hot_flags;
        if (hot_flags & FAST_PATH_OK) == 0 {
            return Err(FastPathTxFallbackReason::SlotNotFast);
        }
        let has_ts = (hot_flags & FAST_PATH_FLAG_TIMESTAMPS) != 0;
        let tcp_header_len: u8 = if has_ts { 32 } else { 20 };
        // Both scalar IPv4 frames and IPv4 TSO/GSO super-packets carry a 16-bit
        // IPv4 total-length field (`20 + tcp_header_len + total_len <= u16::MAX`).
        if total_len == 0
            || 20u32
                .saturating_add(u32::from(tcp_header_len))
                .saturating_add(total_len)
                > u32::from(u16::MAX)
            || seg_mss == 0
            || seg_mss > hot.mss
        {
            return Err(FastPathTxFallbackReason::PayloadLenInvalid);
        }
        let seg_count_u32 = total_len.div_ceil(u32::from(seg_mss));
        if seg_count_u32 == 0
            || seg_count_u32 > u32::from(u16::MAX)
            || (!is_gso && seg_count_u32 != 1)
            || (is_gso && seg_count_u32 < 2)
        {
            return Err(FastPathTxFallbackReason::PayloadLenInvalid);
        }
        let seg_count = seg_count_u32 as u16;
        if hot.neigh_id == FAST_PATH_NONE_U16 {
            return Err(FastPathTxFallbackReason::NoEgress);
        }
        let idle_16us = burst_now_us.wrapping_sub(hot.last_tx_us) >> 4;
        if idle_16us >= u32::from(hot.rto_16us) {
            return Err(FastPathTxFallbackReason::IdleRestart);
        }

        // Charge 1 logical flight slot per scalar segment OR GSO super-segment
        // (up to 1024 x 64 KiB GSO flights = ~64 MiB in flight).
        let in_flight = pipe_slot_in_flight(hot);
        if in_flight >= FAST_PATH_MAX_PIPE_FLIGHT {
            return Err(FastPathTxFallbackReason::FlightQueueFull);
        }
        let new_flight_bytes = hot.flight_bytes().saturating_add(total_len);
        let peer_shift = (hot_flags >> FAST_PATH_PEER_SCALE_SHIFT) & 0xF;
        let meta = &self.fast_path_cold_meta[idx];
        let snd_wnd = (u32::from(hot.peer_wnd_wire) << peer_shift)
            .saturating_add(u32::from(meta.snd_wnd_unscaled_rem));
        if new_flight_bytes > snd_wnd
            || new_flight_bytes > meta.cwnd
            || new_flight_bytes > meta.send_capacity
        {
            return Err(FastPathTxFallbackReason::CwndOrWindowLimited);
        }
        // Mirror Connection::account_data_flight: sender SWS / full-MSS rounding
        // may leave <MSS credit in a fractional CUBIC window; validate that case
        // only when unsent data remains queued after this transmit and rwnd >= cwnd.
        let cwnd_limited = unsent_after != 0
            && snd_wnd >= meta.cwnd
            && new_flight_bytes.saturating_add(unsent_after.min(u32::from(hot.mss))) > meta.cwnd;

        let (initial_burst, pacing_interval) = if self.fast_path_has_pacing && meta.pacing.is_some()
        {
            if self.fast_path_pacing_deadline_inner(idx, now).is_some() {
                return Err(FastPathTxFallbackReason::PacingBlocked);
            }
            let init = self.fast_path_initial_pacing_room_inner(idx, hot.snd_nxt) != 0;
            (init, self.fast_path_pacing_interval_inner(idx))
        } else {
            (false, None)
        };

        let (adv_wnd, next_deficit_u32) =
            if unread_rx_segs == 0 && hot.rcv_wnd_deficit != u16::MAX {
                let local_shift = (hot_flags >> FAST_PATH_LOCAL_SCALE_SHIFT) & 0xF;
                let candidate = hot.rcv_wnd_wire;
                let deficit = u32::from(hot.rcv_wnd_deficit);
                let wnd_thresh = if (hot_flags & FAST_PATH_FLAG_WND_THRESH_IS_MSS) != 0 {
                    u32::from(hot.mss)
                } else {
                    self.fast_path_cold_meta[idx].window_threshold
                };
                if deficit >= wnd_thresh {
                    (candidate, 0u32)
                } else {
                    let unit_mask = (1u32 << local_shift) - 1;
                    let shrunk = (deficit >> local_shift) as u16;
                    (candidate - shrunk, deficit & !unit_mask)
                }
            } else {
                self.fast_path_compute_pipe_adv_window(idx, unread_rx_truesize, unread_rx_segs)
            };

        let seq_start = hot.snd_nxt;
        let seq_end = seq_start.wrapping_add(total_len);
        let ack = hot.rcv_nxt;
        let tcp_flags = wire::ACK | if push_at_end { wire::PSH } else { 0 };
        let csum = if is_gso {
            0u16
        } else {
            let tcp_len = u16::from(tcp_header_len) + total_len as u16;
            fold_pseudo_with_len(hot.pseudo_sum, tcp_len)
        };
        let word3 = ((if has_ts { 0x80u32 } else { 0x50u32 }) << 24)
            | (u32::from(tcp_flags) << 16)
            | u32::from(adv_wnd);
        let word4 = u32::from(csum) << 16;

        tcp_hdr_out[0..4].copy_from_slice(&hot.wire_ports.to_be_bytes());
        tcp_hdr_out[4..8].copy_from_slice(&seq_start.to_be_bytes());
        tcp_hdr_out[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp_hdr_out[12..16].copy_from_slice(&word3.to_be_bytes());
        tcp_hdr_out[16..20].copy_from_slice(&word4.to_be_bytes());
        if has_ts {
            let ts_val = burst_ts_tick.wrapping_add(hot.ts_offset);
            tcp_hdr_out[20..24].copy_from_slice(&ALIGNED_TSOPT_WORD.to_be_bytes());
            tcp_hdr_out[24..28].copy_from_slice(&ts_val.to_be_bytes());
            tcp_hdr_out[28..32].copy_from_slice(&hot.ts_recent.to_be_bytes());
        }

        Ok(FastPathMultiTxPrepared {
            tcp_header_len,
            neigh_id: hot.neigh_id,
            ipv4_dst_be: hot.ipv4_dst,
            seq_start,
            seq_end,
            in_flight_segs: in_flight + 1,
            seg_count,
            seg_mss,
            total_len,
            slot,
            burst_now_us,
            now,
            next_deficit_u32,
            cwnd_limited,
            initial_burst,
            pacing_interval,
        })
    }

    /// Phase 2 of multi-segment / GSO fast-path TX: commit all `seg_count`
    /// ordered segments after the backend confirms `TxOutcome::Submitted`,
    /// preserving every segment's exact sequence boundary, send instant, IP
    /// length, Minshall `snd_sml`, and general pacing state.
    #[inline]
    pub fn fast_path_tx_multi_commit_pipelined(
        &mut self,
        prepared: FastPathMultiTxPrepared,
    ) -> FastPathPipeTxOutcome {
        let idx = prepared.slot as usize;
        let hot = &mut self.hot_fast_path[idx];
        debug_assert!(hot.fast_ok());
        debug_assert_eq!(hot.snd_nxt, prepared.seq_start);
        let hot_flags = hot.hot_flags;
        let cc_active = pipe_slot_cc_active(hot);
        let multi_rx_was_set = pipe_slot_multi_rx(hot);
        let ack = hot.rcv_nxt;
        let prev_tx_us = hot.last_tx_us;
        let prev_rx_delta = hot.last_rx_delta_us;
        let burst_now_us = prepared.burst_now_us;
        let eff_mss = hot.mss;
        let mut next_flags = (hot_flags | FAST_PATH_FLAG_HAS_FLIGHT)
            & !(FAST_PATH_FLAG_ACK_PENDING | FAST_PATH_FLAG_ACK_DELAYED);
        if (hot_flags & FAST_PATH_FLAG_ZERO_RTT_BLOCKED) != 0 && burst_now_us != prev_tx_us {
            next_flags &= !FAST_PATH_FLAG_ZERO_RTT_BLOCKED;
        }
        let mut save_adaptive_rx = false;
        let mut adaptive_last_rx_us = burst_now_us;
        let mut update_adaptive_departure = false;
        if (hot_flags & FAST_PATH_FLAG_ADAPTIVE_ACK) != 0 {
            if (hot_flags & FAST_PATH_FLAG_ATO_AT_FLOOR) == 0 {
                if (hot_flags & FAST_PATH_FLAG_ACK_PENDING) != 0
                    || self.fast_path_cold_meta[idx].adaptive_departure_needed
                {
                    update_adaptive_departure = true;
                }
            } else if (hot_flags & FAST_PATH_FLAG_ACK_PENDING) != 0 {
                if prev_rx_delta != u16::MAX && (hot_flags & FAST_PATH_FLAG_RX_TIME_IN_META) == 0 {
                    let rx_us = prev_tx_us.wrapping_add(u32::from(prev_rx_delta));
                    if burst_now_us != rx_us {
                        let reply_delay = burst_now_us.wrapping_sub(rx_us);
                        if reply_delay > self.fast_path_ack_floor_quarter_us {
                            next_flags &= !FAST_PATH_FLAG_ATO_AT_FLOOR;
                            adaptive_last_rx_us = rx_us;
                            save_adaptive_rx = true;
                        }
                    }
                } else {
                    next_flags &= !FAST_PATH_FLAG_ATO_AT_FLOOR;
                }
            }
        }

        let new_in_flight = prepared.in_flight_segs;
        let entering_or_in_pipe = new_in_flight >= 2
            || cc_active
            || prepared.seg_count >= 2
            || prepared.cwnd_limited
            || prepared.pacing_interval.is_some();
        let deficit_spilled = prepared.next_deficit_u32 >= u32::from(u16::MAX);
        hot.rcv_wnd_deficit = if deficit_spilled {
            u16::MAX
        } else {
            prepared.next_deficit_u32 as u16
        };
        hot.snd_nxt = prepared.seq_end;
        hot.last_tx_us = burst_now_us;
        hot.hot_flags = next_flags;
        let wnd_rem_bit = if pipe_slot_wnd_rem(hot) {
            PIPE_SLOT_WND_REM
        } else {
            0
        };
        hot.tx_slot = wnd_rem_bit
            | if entering_or_in_pipe {
                PIPE_SLOT_CC_ACTIVE | new_in_flight
            } else {
                1
            };

        let first_seg_len = prepared.total_len.min(u32::from(prepared.seg_mss)) as u16;
        let max_seg_ip_len = 20u16
            .saturating_add(u16::from(prepared.tcp_header_len))
            .saturating_add(first_seg_len);
        if self.fast_path_has_pmtud {
            let meta = &mut self.fast_path_cold_meta[idx];
            meta.max_sent_ip_len = meta.max_sent_ip_len.max(max_seg_ip_len);
            if !entering_or_in_pipe {
                meta.last_single_flight_ip_len = max_seg_ip_len;
            }
        }
        if deficit_spilled {
            self.fast_path_cold_meta[idx].rcv_wnd_deficit_u32 = prepared.next_deficit_u32;
        } else if multi_rx_was_set || entering_or_in_pipe {
            self.fast_path_cold_meta[idx].rcv_wnd_deficit_u32 = 0;
        }
        if multi_rx_was_set || entering_or_in_pipe {
            let meta = &mut self.fast_path_cold_meta[idx];
            meta.unacked_rx_segs = 0;
            meta.unacked_rx_bytes = 0;
            meta.last_ack_sent = ack;
        }
        if entering_or_in_pipe {
            self.fast_path_pipe_record_multi_tx(
                idx,
                cc_active,
                prev_tx_us,
                &prepared,
                eff_mss,
            );
        }
        if let Some(interval) = prepared.pacing_interval {
            let p = self.fast_path_cold_meta[idx].pacing.unwrap();
            let meta = &mut self.fast_path_cold_meta[idx];
            if prepared.initial_burst {
                let burst = p.max_burst_segments * u32::from(eff_mss);
                meta.pacer
                    .startup_sent(prepared.now, prepared.total_len as usize, interval, burst);
            } else {
                meta.pacer
                    .sent(prepared.now, prepared.total_len as usize, interval);
            }
            let next_dl = self.fast_path_pacing_deadline_inner(idx, prepared.now);
            self.fast_path_cold_meta[idx].pacing_deadline = next_dl;
        }
        if update_adaptive_departure {
            self.fast_path_note_adaptive_departure_pipelined(
                idx,
                (hot_flags & FAST_PATH_FLAG_ACK_PENDING) != 0,
                true,
                prev_tx_us,
                prev_rx_delta,
                burst_now_us,
            );
        } else if save_adaptive_rx {
            self.fast_path_save_adaptive_rx_time(idx, adaptive_last_rx_us, burst_now_us);
        }
        if ((burst_now_us ^ prev_tx_us) >> 23) != 0 {
            self.fast_path_roll_min_rtt_window(idx, burst_now_us);
        }

        FastPathPipeTxOutcome::Fast {
            tcp_header_len: prepared.tcp_header_len,
            neigh_id: prepared.neigh_id,
            ipv4_dst_be: prepared.ipv4_dst_be,
            seq_start: prepared.seq_start,
            seq_end: prepared.seq_end,
            in_flight_segs: new_in_flight,
        }
    }

    /// Read-only Phase 1 of fast-path pure ACK emission: validate eligibility,
    /// compute the advertised receive window, and write the 20-byte or 32-byte
    /// TCP ACK header into `tcp_hdr_out` without mutating any state.
    #[inline]
    pub fn fast_path_tx_pure_ack_prepare_pipelined(
        &self,
        slot: u32,
        burst_now_us: u32,
        burst_ts_tick: u32,
        unread_rx_truesize: u32,
        unread_rx_segs: u16,
        tcp_hdr_out: &mut [u8; 32],
    ) -> Result<FastPathPipeAckPrepared, FastPathTxFallbackReason> {
        let idx = slot as usize;
        let Some(hot) = self.hot_fast_path.get(idx) else {
            return Err(FastPathTxFallbackReason::SlotNotFast);
        };
        let hot_flags = hot.hot_flags;
        if (hot_flags & FAST_PATH_OK) == 0 {
            return Err(FastPathTxFallbackReason::SlotNotFast);
        }
        if hot.neigh_id == FAST_PATH_NONE_U16 {
            return Err(FastPathTxFallbackReason::NoEgress);
        }

        let (adv_wnd, next_deficit_u32) =
            if unread_rx_segs == 0 && hot.rcv_wnd_deficit != u16::MAX {
                let local_shift = (hot_flags >> FAST_PATH_LOCAL_SCALE_SHIFT) & 0xF;
                let candidate = hot.rcv_wnd_wire;
                let deficit = u32::from(hot.rcv_wnd_deficit);
                let wnd_thresh = if (hot_flags & FAST_PATH_FLAG_WND_THRESH_IS_MSS) != 0 {
                    u32::from(hot.mss)
                } else {
                    self.fast_path_cold_meta[idx].window_threshold
                };
                if deficit >= wnd_thresh {
                    (candidate, 0u32)
                } else {
                    let unit_mask = (1u32 << local_shift) - 1;
                    let shrunk = (deficit >> local_shift) as u16;
                    (candidate - shrunk, deficit & !unit_mask)
                }
            } else {
                self.fast_path_compute_pipe_adv_window(idx, unread_rx_truesize, unread_rx_segs)
            };

        let has_ts = (hot_flags & FAST_PATH_FLAG_TIMESTAMPS) != 0;
        let tcp_header_len: u8 = if has_ts { 32 } else { 20 };
        let seq = hot.snd_nxt;
        let ack = hot.rcv_nxt;
        let csum = fold_pseudo_with_len(hot.pseudo_sum, u16::from(tcp_header_len));
        let word3 = ((if has_ts { 0x80u32 } else { 0x50u32 }) << 24)
            | (u32::from(wire::ACK) << 16)
            | u32::from(adv_wnd);
        let word4 = u32::from(csum) << 16;

        tcp_hdr_out[0..4].copy_from_slice(&hot.wire_ports.to_be_bytes());
        tcp_hdr_out[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp_hdr_out[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp_hdr_out[12..16].copy_from_slice(&word3.to_be_bytes());
        tcp_hdr_out[16..20].copy_from_slice(&word4.to_be_bytes());
        if has_ts {
            let ts_val = burst_ts_tick.wrapping_add(hot.ts_offset);
            tcp_hdr_out[20..24].copy_from_slice(&ALIGNED_TSOPT_WORD.to_be_bytes());
            tcp_hdr_out[24..28].copy_from_slice(&ts_val.to_be_bytes());
            tcp_hdr_out[28..32].copy_from_slice(&hot.ts_recent.to_be_bytes());
        }

        Ok(FastPathPipeAckPrepared {
            tcp_header_len,
            neigh_id: hot.neigh_id,
            ipv4_dst_be: hot.ipv4_dst,
            seq,
            in_flight_segs: pipe_slot_in_flight(hot),
            slot,
            burst_now_us,
            ack,
            next_deficit_u32,
        })
    }

    /// Phase 2 of fast-path pure ACK emission: commit a prepared token returned
    /// by [`Endpoint::fast_path_tx_pure_ack_prepare_pipelined`] after backend submission.
    #[inline]
    pub fn fast_path_tx_pure_ack_commit_pipelined(
        &mut self,
        prepared: FastPathPipeAckPrepared,
    ) -> FastPathPipeTxOutcome {
        let idx = prepared.slot as usize;
        let hot = &mut self.hot_fast_path[idx];
        debug_assert!(hot.fast_ok());
        debug_assert_eq!(hot.rcv_nxt, prepared.ack);
        let hot_flags = hot.hot_flags;
        let multi_rx_was_set = pipe_slot_multi_rx(hot);
        let deficit_spilled = prepared.next_deficit_u32 >= u32::from(u16::MAX);
        hot.rcv_wnd_deficit = if deficit_spilled {
            u16::MAX
        } else {
            prepared.next_deficit_u32 as u16
        };
        hot.hot_flags = hot_flags & !(FAST_PATH_FLAG_ACK_PENDING | FAST_PATH_FLAG_ACK_DELAYED);
        if hot.tx_slot != FAST_PATH_NONE_U16 {
            hot.tx_slot &= !PIPE_SLOT_MULTI_RX;
        }
        if deficit_spilled {
            self.fast_path_cold_meta[idx].rcv_wnd_deficit_u32 = prepared.next_deficit_u32;
        } else if multi_rx_was_set {
            self.fast_path_cold_meta[idx].rcv_wnd_deficit_u32 = 0;
        }
        if multi_rx_was_set {
            let meta = &mut self.fast_path_cold_meta[idx];
            meta.unacked_rx_segs = 0;
            meta.unacked_rx_bytes = 0;
            meta.last_ack_sent = prepared.ack;
        }
        if (hot_flags & FAST_PATH_FLAG_ADAPTIVE_ACK) != 0
            && (hot_flags & FAST_PATH_FLAG_ACK_PENDING) != 0
        {
            self.fast_path_cold_meta[idx].adaptive_departure_needed = true;
            if (hot_flags & FAST_PATH_FLAG_ATO_AT_FLOOR) == 0 {
                let prev_tx_us = self.hot_fast_path[idx].last_tx_us;
                let prev_rx_delta = self.hot_fast_path[idx].last_rx_delta_us;
                self.fast_path_note_adaptive_departure_pipelined(
                    idx,
                    true,
                    false,
                    prev_tx_us,
                    prev_rx_delta,
                    prepared.burst_now_us,
                );
            }
        }

        FastPathPipeTxOutcome::Fast {
            tcp_header_len: prepared.tcp_header_len,
            neigh_id: prepared.neigh_id,
            ipv4_dst_be: prepared.ipv4_dst_be,
            seq_start: prepared.seq,
            seq_end: prepared.seq,
            in_flight_segs: prepared.in_flight_segs,
        }
    }

    /// Emit a fast-path pure ACK (e.g. RFC 5681 §4.2 immediate ACK when
    /// `need_immediate_ack` fires on consecutive pipelined RX segments before a
    /// reply is written). Does not advance `snd_nxt` or modify `last_tx_us`.
    #[inline]
    pub fn fast_path_tx_pure_ack_pipelined(
        &mut self,
        slot: u32,
        burst_now_us: u32,
        burst_ts_tick: u32,
        unread_rx_truesize: u32,
        unread_rx_segs: u16,
        tcp_hdr_out: &mut [u8; 32],
    ) -> FastPathPipeTxOutcome {
        match self.fast_path_tx_pure_ack_prepare_pipelined(
            slot,
            burst_now_us,
            burst_ts_tick,
            unread_rx_truesize,
            unread_rx_segs,
            tcp_hdr_out,
        ) {
            Ok(prepared) => self.fast_path_tx_pure_ack_commit_pipelined(prepared),
            Err(reason) => FastPathPipeTxOutcome::SlowPath(reason),
        }
    }

    /// Configure the backend RX frame truesize (bytes) used by in-place DRS
    /// `grow_window` / `measure_receive_scaling` on the pipelined RPC fast path.
    /// Defaults to `0` (falls back to segment payload length `req_len`).
    #[inline]
    pub fn fast_path_set_rx_frame_truesize(&mut self, truesize: u32) {
        self.fast_path_rx_frame_truesize = truesize;
    }

    /// Configure the maximum payload size per logical fast-path flight for idle
    /// graduation (`fast_path_candidate_quick`, `fast_path_set_egress`, and
    /// automatic re-arming). Defaults to `1460` (fixed-slot retx ring, capping
    /// `max_fast_window` at `1024 * min(eff_mss, 1460)`). Chunk-backed adapters
    /// set `u16::MAX` to admit jumbo MTU and large-BDP windows (up to `~64 MiB`).
    #[inline]
    pub fn fast_path_set_max_flight_payload(&mut self, max_bytes: u16) {
        self.fast_path_max_flight_payload = if max_bytes == 0 {
            FAST_PATH_RETX_SLOT_BYTES
        } else {
            max_bytes
        };
    }

    /// Current endpoint-wide default per-flight payload limit for idle graduation.
    #[inline(always)]
    pub fn fast_path_max_flight_payload(&self) -> u16 {
        self.fast_path_max_flight_payload
    }

    /// Fast O(1) TCP eligibility pre-check for RPC fast-path graduation using
    /// the endpoint's configured `fast_path_max_flight_payload` (default `1460`).
    ///
    /// Returns `true` only when `id` is live, not yet `FAST_PATH_OK`, and meets
    /// TCP core fast-path preconditions so adapters can skip route/neighbor/
    /// egress preparation on ineligible or mid-flight cold connections.
    #[inline]
    pub fn fast_path_candidate_quick(&self, id: ConnectionId) -> bool {
        self.fast_path_candidate_bounded_quick(id, self.fast_path_max_flight_payload)
    }

    /// Fast O(1) idle TCP eligibility pre-check with an explicit caller-driven
    /// `max_payload_per_flight` bound (e.g. `1460` for fixed retx slots,
    /// `u16::MAX` for chunk-backed jumbo/GSO flights and large-BDP windows).
    #[inline]
    pub fn fast_path_candidate_bounded_quick(
        &self,
        id: ConnectionId,
        max_payload_per_flight: u16,
    ) -> bool {
        let idx = id.index();
        let Some(slot) = self.slots.get(idx).and_then(Option::as_ref) else {
            return false;
        };
        if slot.generation != id.generation()
            || slot.released
            || self.hot_fast_path[idx].fast_ok()
            || self.hot_fast_path[idx].has_flight()
            || self.fast_path_cold_meta[idx].sync_pending
        {
            return false;
        }
        slot.connection
            .fast_path_eligible_quick(max_payload_per_flight)
    }

    /// Fast O(1)-first TCP eligibility pre-check allowing `0..=max_flights` clean
    /// unacked single-segment original flights (each `<= min(eff_mss, 1460)`)
    /// totaling at most `max_payload_bytes` (gate before route/neighbor/egress
    /// prep and [`Endpoint::fast_path_graduate_with_cold_flights`]).
    #[inline]
    pub fn fast_path_candidate_with_flights_quick(
        &self,
        id: ConnectionId,
        max_flights: u16,
        max_payload_bytes: u32,
    ) -> bool {
        self.fast_path_candidate_with_flights_bounded_quick(
            id,
            max_flights,
            FAST_PATH_RETX_SLOT_BYTES,
            max_payload_bytes,
        )
    }

    /// Exact O(1)-first TCP eligibility pre-check allowing `0..=max_flights`
    /// clean unacked original flights — scalar segments `<= min(eff_mss, max_payload_per_flight)`
    /// and (when `max_payload_per_flight > 1460 && max_payload_per_flight > eff_mss`)
    /// GSO super-segments `<= max_payload_per_flight` with `seg_mss <= eff_mss` —
    /// totaling at most `max_payload_bytes`. Agrees identically with
    /// [`Endpoint::fast_path_graduate_with_cold_flights`].
    #[inline]
    pub fn fast_path_candidate_with_flights_bounded_quick(
        &self,
        id: ConnectionId,
        max_flights: u16,
        max_payload_per_flight: u16,
        max_payload_bytes: u32,
    ) -> bool {
        let idx = id.index();
        let Some(slot) = self.slots.get(idx).and_then(Option::as_ref) else {
            return false;
        };
        if slot.generation != id.generation()
            || !slot.mapped
            || slot.released
            || slot.listener.is_some()
            || !slot.ipv4_options.is_empty()
            || slot.memory_retry.is_some()
            || self.memory_pressure()
            || self.hot_fast_path[idx].fast_ok()
            || self.hot_fast_path[idx].has_flight()
            || self.fast_path_cold_meta[idx].sync_pending
            || self.slot_output_reserved(idx)
        {
            return false;
        }
        slot.connection.fast_path_eligible_with_flights_quick(
            self.now,
            max_flights,
            max_payload_per_flight,
            max_payload_bytes,
        )
    }

    /// Atomically graduate a live cold connection onto the pipelined RPC fast
    /// path even while `1..=out_flights.len()` clean original single-segment
    /// flights remain in flight (or `0` when idle).
    ///
    /// On success, writes the extracted flights into `out_flights[..k]` and
    /// their contiguous payload bytes into `payload_buf`, releases the cold
    /// `SendBuffer` chunks + `Rack` intervals (refunding endpoint memory budget),
    /// removes stale `output` membership, arms `FAST_PATH_OK` (with
    /// `FAST_PATH_FLAG_HAS_FLIGHT` and `PIPE_SLOT_CC_ACTIVE | k` when `k > 0`), and
    /// returns `Some(k)`. On any ineligibility, GSO/SACK/retransmission/unsent
    /// data, or insufficient output buffer capacity, returns `None` with **zero**
    /// state mutation.
    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn fast_path_graduate_with_cold_flights(
        &mut self,
        id: ConnectionId,
        neigh_id: u16,
        path_mtu_payload: u16,
        max_payload_per_flight: u16,
        out_flights: &mut [FastPathExtractedFlight],
        payload_buf: &mut [u8],
    ) -> Option<usize> {
        let idx = id.index();
        if neigh_id == FAST_PATH_NONE_U16 {
            self.record_fast_path_graduate_reject(idx, FastPathGraduateRejectReason::EgressPrepareFailed);
            return None;
        }
        if self.memory_pressure() {
            self.record_fast_path_graduate_reject(
                idx,
                FastPathGraduateRejectReason::MemoryPressureOrResource,
            );
            return None;
        }
        if self.hot_fast_path.get(idx).is_none() {
            return None;
        }
        if self.hot_fast_path[idx].fast_ok() {
            return None;
        }
        if self.hot_fast_path[idx].has_flight() || self.fast_path_cold_meta[idx].sync_pending {
            self.record_fast_path_graduate_reject(idx, FastPathGraduateRejectReason::PendingFastState);
            return None;
        }
        if self.slot_output_reserved(idx) {
            self.record_fast_path_graduate_reject(idx, FastPathGraduateRejectReason::OutputReserved);
            return None;
        }
        {
            let Some(s) = self.slots.get_mut(idx).and_then(Option::as_mut) else {
                self.record_fast_path_graduate_reject(idx, FastPathGraduateRejectReason::InactiveSlot);
                return None;
            };
            if s.generation != id.generation()
                || !s.mapped
                || s.released
                || s.listener.is_some()
                || !s.ipv4_options.is_empty()
                || s.memory_retry.is_some()
            {
                let reason = if s.memory_retry.is_some() {
                    FastPathGraduateRejectReason::MemoryPressureOrResource
                } else if !s.ipv4_options.is_empty() {
                    FastPathGraduateRejectReason::NotPlainIpv4
                } else {
                    FastPathGraduateRejectReason::InactiveSlot
                };
                self.record_fast_path_graduate_reject(idx, reason);
                return None;
            }
            // Pressure has cleared (`!self.memory_pressure()` above).
            s.connection.memory_pressure = false;
        }

        // Phase 1 (read-only): validate eligibility, extract clean original
        // flights from `Rack`, and copy exact contiguous payload bytes into
        // `payload_buf` before mutating ANY endpoint or connection state.
        let effective_now = self.now;
        let Some((mut hot, cand, count)) = self.slots[idx]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_prepare_graduate_with_cold_flights(
                &self.tx_pool,
                neigh_id,
                path_mtu_payload,
                effective_now,
                self.fast_path_rto_min_16us,
                self.fast_path_ack_floor_quarter_us,
                max_payload_per_flight,
                out_flights,
                payload_buf,
            )
        else {
            let reason = self.slots[idx]
                .as_ref()
                .unwrap()
                .connection
                .fast_path_diagnose_graduate_reject(
                    effective_now,
                    out_flights.len().min(usize::from(u16::MAX)) as u16,
                    max_payload_per_flight,
                    payload_buf.len().min(u32::MAX as usize) as u32,
                    true,
                    true,
                )
                .unwrap_or(FastPathGraduateRejectReason::SendOrFlightIneligible);
            self.record_fast_path_graduate_reject(idx, reason);
            return None;
        };

        // Pre-reserve `pipe_flights` and register demux entry before any
        // cold `SendBuffer`/`Rack` mutation so OOM or table-full leaves zero changes.
        if count != 0 {
            let need = count.saturating_sub(self.fast_path_cold_meta[idx].pipe_flights.len());
            if self.fast_path_cold_meta[idx]
                .pipe_flights
                .try_reserve(need)
                .is_err()
            {
                self.record_fast_path_graduate_reject(
                    idx,
                    FastPathGraduateRejectReason::MemoryPressureOrResource,
                );
                return None;
            }
        }
        let key = FastPathDemuxKey {
            peer_ipv4_be: hot.ipv4_dst,
            wire_ports: hot.wire_ports,
        };
        if self.fast_path_cold_meta[idx].demux_key != Some(key) {
            if let Some(old_key) = self.fast_path_cold_meta[idx].demux_key.take() {
                self.fast_path_demux.remove(0, old_key);
            }
            if !self.fast_path_demux.insert(0, key, idx as u32) {
                self.record_fast_path_graduate_reject(idx, FastPathGraduateRejectReason::DemuxTableFull);
                return None;
            }
            self.fast_path_cold_meta[idx].demux_key = Some(key);
        }

        // Phase 2 (infallible): commit extraction and arm `HotFastPathConn`.
        let timebase = self.config.connection.timebase;
        let mut init_ack_progress = 0u64;
        let wnd_rem_bit = if cand.snd_wnd_unscaled_rem != 0 {
            PIPE_SLOT_WND_REM
        } else {
            0
        };
        if count != 0 {
            let (old_charge, new_charge, ack_prog) = self.slots[idx]
                .as_mut()
                .unwrap()
                .connection
                .fast_path_commit_graduate_with_cold_flights(&mut self.tx_pool);
            init_ack_progress = ack_prog;
            self.recharge(old_charge, new_charge);
            self.settle_tx_pool_charge();
            let last_tx_instant = out_flights[count - 1].tx_instant;
            hot.last_tx_us = timebase.us_from_ticks(last_tx_instant) as u32;
            hot.hot_flags |= FAST_PATH_FLAG_HAS_FLIGHT;
            hot.tx_slot = PIPE_SLOT_CC_ACTIVE | wnd_rem_bit | (count as u16);
        } else if cand.needs_cc_active {
            hot.tx_slot = PIPE_SLOT_CC_ACTIVE | wnd_rem_bit;
        }

        if self.slots[idx]
            .as_ref()
            .is_some_and(|s| s.connection.pmtud_active())
        {
            self.fast_path_has_pmtud = true;
        }
        if cand.pacing.is_some() {
            self.fast_path_has_pacing = true;
        }
        let tcp_hdr_len: u16 = if (hot.hot_flags & FAST_PATH_FLAG_TIMESTAMPS) != 0 {
            32
        } else {
            20
        };
        self.fast_path_set_meta_egress(idx, neigh_id, path_mtu_payload);
        let now_us64 = timebase.us_from_ticks(effective_now);
        let meta = &mut self.fast_path_cold_meta[idx];
        meta.enter_rcv_nxt = hot.rcv_nxt;
        meta.enter_snd_una = hot.snd_una;
        meta.enter_last_tx_us = hot.last_tx_us;
        meta.enter_now_us64 = now_us64;
        meta.rx_wrap_hi = 0;
        meta.tx_wrap_hi = 0;
        meta.window_threshold = cand.window_threshold;
        meta.last_rx_us = cand.init_last_rx_us;
        meta.last_rtt_us = 0;
        meta.last_rtt_ack_us = 0;
        meta.cwnd = cand.cwnd;
        meta.ssthresh = cand.ssthresh;
        meta.send_capacity = cand.send_capacity;
        meta.rcv_mss = cand.rcv_mss;
        meta.unacked_rx_segs = cand.unacked_rx_segs;
        meta.unacked_rx_bytes = cand.unacked_rx_bytes;
        meta.last_ack_sent = cand.last_ack_sent;
        meta.cc_synced_tx_delta = 0;
        meta.rtt_sample_after = cand.rtt_sample_after;
        meta.rcv_wnd_deficit_u32 = cand.rcv_wnd_deficit_u32;
        meta.last_ack_progress_instant = init_ack_progress;
        meta.pipe_mode = count != 0 || cand.needs_cc_active;
        meta.sync_pending = false;
        meta.max_sent_ip_len = 0;
        meta.max_acked_ip_len = 0;
        meta.last_single_flight_ip_len = 0;
        meta.snd_sml = cand.snd_sml;
        meta.max_snd_wnd = cand.max_snd_wnd;
        meta.pacing = cand.pacing;
        meta.initial_pacing_open = cand.initial_pacing_open;
        meta.iss_plus_one = cand.iss_plus_one;
        meta.initial_window = cand.initial_window;
        meta.pacer = cand.pacer;
        meta.pacing_deadline = cand.pacing_deadline;
        meta.adaptive_departure_needed = cand.adaptive_departure_needed;
        meta.snd_wnd_unscaled_rem = cand.snd_wnd_unscaled_rem;
        meta.pipe_flights.clear();
        meta.in_flight_wire_segs = 0;
        let base_ip = 20u16.saturating_add(tcp_hdr_len);
        for f in &out_flights[..count] {
            let is_gso = f.seg_mss != 0 && f.seg_mss < f.payload_len;
            let (seg_mss, seg_count, first_len, tail_len) = if is_gso {
                let sc = f.payload_len.div_ceil(f.seg_mss);
                let rem = f.payload_len % f.seg_mss;
                let tail = if rem == 0 { f.seg_mss } else { rem };
                (f.seg_mss, sc, f.seg_mss, tail)
            } else {
                (0u16, 1u16, f.payload_len, f.payload_len)
            };
            let ip_len = base_ip.saturating_add(first_len);
            let tail_ip_len = base_ip.saturating_add(tail_len);
            meta.max_sent_ip_len = meta.max_sent_ip_len.max(ip_len);
            meta.in_flight_wire_segs = meta.in_flight_wire_segs.saturating_add(u32::from(seg_count));
            meta.pipe_flights.push_back(FastPathPipeFlightMeta {
                seq_start: f.seq_start,
                seq_end: f.seq_end,
                tx_instant: f.tx_instant,
                seg_mss,
                seg_count,
                ip_len,
                tail_ip_len,
            });
        }

        if (hot.hot_flags & FAST_PATH_FLAG_ACK_PENDING) != 0 {
            let slot = self.slots[idx].as_mut().unwrap();
            let _ = slot.connection.fast_path_defer_pending_ack_to_fast(effective_now);
        }
        let next_deadline = self.slots[idx].as_ref().unwrap().deadline();
        self.deadlines.set(idx, next_deadline);
        self.clear_timer_turn_if_owner(idx);
        self.output.remove(idx);

        self.hot_fast_path[idx] = hot;
        self.record_fast_path_graduation(idx);
        Some(count)
    }

    /// Live count of connections currently armed on `FAST_PATH_OK`.
    #[inline(always)]
    pub fn fast_path_active_count(&self) -> usize {
        self.fast_path_active
    }

    /// Live count of connections parked in OOM-blocked `sync_pending`.
    #[inline(always)]
    pub fn fast_path_sync_pending_count(&self) -> usize {
        self.fast_path_sync_pending
    }

    /// Whether `core_slot` is currently parked in `sync_pending` awaiting
    /// atomic fast-to-cold handoff.
    #[inline(always)]
    pub fn fast_path_slot_sync_pending(&self, core_slot: u32) -> bool {
        self.fast_path_sync_pending != 0
            && self
                .fast_path_cold_meta
                .get(core_slot as usize)
                .is_some_and(|m| m.sync_pending)
    }

    /// Whether `core_slot` is missing, released, or already in `State::Closed`
    /// (for terminal handoff cleanup after a fail-closed abort).
    #[inline]
    pub fn fast_path_slot_is_closed(&self, core_slot: u32) -> bool {
        self.slots
            .get(core_slot as usize)
            .and_then(Option::as_ref)
            .is_none_or(|s| s.released || s.connection.state() == crate::State::Closed)
    }

    /// Cumulative number of `FAST_PATH_OK` graduations on this `Endpoint`.
    #[inline]
    pub fn fast_path_graduations(&self) -> u64 {
        self.fast_path_diag.graduations
    }

    /// Cumulative per-reason exits from `FAST_PATH_OK` on this `Endpoint`.
    #[inline]
    pub fn fast_path_exits(&self) -> [u64; FastPathExitReason::COUNT] {
        self.fast_path_diag.exits
    }

    /// Cumulative per-reason graduation / re-graduation rejections on this `Endpoint`.
    #[inline]
    pub fn fast_path_graduate_rejects(&self) -> [u64; FastPathGraduateRejectReason::COUNT] {
        self.fast_path_diag.graduate_rejects
    }

    /// Tag the adapter-level reason for the immediately following fast-to-cold
    /// exit of `slot` (consumed on the next decrement of `fast_path_active`).
    #[inline]
    pub fn fast_path_note_next_exit_reason(&mut self, slot: u32, reason: FastPathExitReason) {
        if let Some(meta) = self.fast_path_cold_meta.get_mut(slot as usize) {
            meta.pending_exit_reason = Some(reason);
        }
    }

    /// Record an adapter-side graduation rejection for `id` (or slot-less if invalid).
    #[cold]
    #[inline(never)]
    pub fn fast_path_record_graduate_reject(
        &mut self,
        id: ConnectionId,
        reason: FastPathGraduateRejectReason,
    ) {
        let idx = id.index();
        if self
            .slots
            .get(idx)
            .and_then(Option::as_ref)
            .is_some_and(|s| s.generation == id.generation())
        {
            self.record_fast_path_graduate_reject(idx, reason);
        } else {
            self.fast_path_diag.graduate_rejects[reason.index()] += 1;
        }
    }

    /// Cold classifier returning why `id` is currently ineligible for fast-path
    /// graduation (used after quick pre-checks return `false`).
    #[cold]
    #[inline(never)]
    pub fn fast_path_diagnose_graduate_reject(
        &self,
        id: ConnectionId,
        max_flights: u16,
        max_payload_per_flight: u16,
        max_payload_bytes: u32,
        allow_live_flights: bool,
    ) -> FastPathGraduateRejectReason {
        let idx = id.index();
        if self.memory_pressure() {
            return FastPathGraduateRejectReason::MemoryPressureOrResource;
        }
        let Some(slot) = self.slots.get(idx).and_then(Option::as_ref) else {
            return FastPathGraduateRejectReason::InactiveSlot;
        };
        if slot.generation != id.generation()
            || !slot.mapped
            || slot.released
            || slot.listener.is_some()
        {
            return FastPathGraduateRejectReason::InactiveSlot;
        }
        if !slot.ipv4_options.is_empty() {
            return FastPathGraduateRejectReason::NotPlainIpv4;
        }
        if slot.memory_retry.is_some() {
            return FastPathGraduateRejectReason::MemoryPressureOrResource;
        }
        if self.hot_fast_path[idx].has_flight() || self.fast_path_cold_meta[idx].sync_pending {
            return FastPathGraduateRejectReason::PendingFastState;
        }
        if self.slot_output_reserved(idx) {
            return FastPathGraduateRejectReason::OutputReserved;
        }
        slot.connection
            .fast_path_diagnose_graduate_reject(
                self.now,
                max_flights,
                max_payload_per_flight,
                max_payload_bytes,
                allow_live_flights,
                true,
            )
            .unwrap_or(FastPathGraduateRejectReason::SendOrFlightIneligible)
    }

    /// Cold diagnostic snapshot of one live connection's core fast-path state.
    #[inline]
    pub fn fast_path_conn_state(&self, id: ConnectionId) -> Option<FastPathCoreConnState> {
        let idx = id.index();
        let s = self.slots.get(idx)?.as_ref()?;
        if s.generation != id.generation() || s.released {
            return None;
        }
        let hot = self.hot_fast_path.get(idx)?;
        let meta = self.fast_path_cold_meta.get(idx)?;
        Some(FastPathCoreConnState {
            fast_ok: hot.fast_ok(),
            sync_pending: meta.sync_pending,
            has_flight: hot.has_flight(),
            pipe_mode: meta.pipe_mode,
            egress_armed: meta.neigh_id != FAST_PATH_NONE_U16,
            in_flight_segs: pipe_slot_in_flight(hot),
            flight_bytes: if hot.has_flight() { hot.flight_bytes() } else { 0 },
            graduations: meta.graduations,
            exits: meta.exits,
            graduate_rejects: meta.graduate_rejects,
            last_exit_reason: meta.last_exit_reason,
            last_graduate_reject: meta.last_graduate_reject,
        })
    }

    #[inline(always)]
    fn record_fast_path_graduation(&mut self, index: usize) {
        self.fast_path_active += 1;
        self.fast_path_live = (self.fast_path_active + self.fast_path_sync_pending) as u32;
        self.fast_path_diag.graduations += 1;
        let meta = &mut self.fast_path_cold_meta[index];
        meta.graduations = meta.graduations.saturating_add(1);
        meta.pending_exit_reason = None;
    }

    #[inline(always)]
    fn record_fast_path_exit(&mut self, index: usize, default_reason: FastPathExitReason) {
        self.fast_path_active = self.fast_path_active.saturating_sub(1);
        self.fast_path_live = (self.fast_path_active + self.fast_path_sync_pending) as u32;
        let meta = &mut self.fast_path_cold_meta[index];
        let reason = meta.pending_exit_reason.take().unwrap_or(default_reason);
        meta.exits = meta.exits.saturating_add(1);
        meta.last_exit_reason = Some(reason);
        self.fast_path_diag.exits[reason.index()] += 1;
    }

    #[cold]
    #[inline(never)]
    fn record_fast_path_graduate_reject(
        &mut self,
        index: usize,
        reason: FastPathGraduateRejectReason,
    ) {
        self.fast_path_diag.graduate_rejects[reason.index()] += 1;
        if let Some(meta) = self.fast_path_cold_meta.get_mut(index) {
            meta.graduate_rejects = meta.graduate_rejects.saturating_add(1);
            meta.last_graduate_reject = Some(reason);
        }
    }

    /// Install a validated `ntcp-host` `EgressPrefix` index and path TCP budget
    /// on a live connection, allowing it to enter `FAST_PATH_OK`.
    #[inline]
    pub fn fast_path_set_egress(
        &mut self,
        id: ConnectionId,
        neigh_id: u16,
        path_mtu_payload: u16,
    ) {
        let idx = id.index();
        let Some(slot) = self.slots.get(idx).and_then(Option::as_ref) else {
            return;
        };
        if slot.generation != id.generation() || slot.released {
            return;
        }
        if neigh_id == FAST_PATH_NONE_U16 {
            let _ = self.fast_path_sync_to_cold_slot_with_reason(idx, FastPathExitReason::EgressInvalidated);
            self.fast_path_set_meta_egress(idx, FAST_PATH_NONE_U16, 0);
            self.hot_fast_path[idx].neigh_id = FAST_PATH_NONE_U16;
            return;
        }
        // Idempotent refresh when already armed with the exact same egress.
        if self.hot_fast_path[idx].fast_ok()
            && self.fast_path_cold_meta[idx].neigh_id == neigh_id
            && self.fast_path_cold_meta[idx].path_mtu_payload == path_mtu_payload
        {
            return;
        }
        // If already armed with a different egress, sync before re-arming.
        if self.hot_fast_path[idx].fast_ok() {
            let _ = self.fast_path_sync_to_cold_slot_with_reason(idx, FastPathExitReason::EgressInvalidated);
        }
        self.fast_path_set_meta_egress(idx, neigh_id, path_mtu_payload);
        self.fast_path_try_arm_slot_inner(idx, true, false);
    }

    /// Invalidate `FAST_PATH_OK` on every connection (called by `ntcp-host` on
    /// route, PMTU, or address-policy changes).
    #[inline]
    pub fn fast_path_invalidate_all(&mut self) {
        if self.fast_path_active == 0 && self.fast_path_egress_armed == 0 && self.fast_path_demux.is_empty() {
            return;
        }
        self.fast_path_invalidate_all_slow();
    }

    /// Synchronize one connection's `HotFastPathConn` state back to cold `Connection`
    /// and clear `FAST_PATH_OK`.
    #[inline]
    pub fn fast_path_invalidate_slot(&mut self, slot: u32) -> Option<FastPathSlowSync> {
        let idx = slot as usize;
        // Explicit invalidation keeps the slot off the fast path until
        // `fast_path_set_egress` re-validates its egress path (even if the slot
        // already cleared `FAST_PATH_OK` under OOM-blocked `sync_pending`).
        if idx < self.fast_path_cold_meta.len() {
            self.fast_path_set_meta_egress(idx, FAST_PATH_NONE_U16, 0);
            self.hot_fast_path[idx].neigh_id = FAST_PATH_NONE_U16;
        }
        self.fast_path_sync_to_cold_slot_with_reason(idx, FastPathExitReason::EgressInvalidated)
    }

    /// Map a fast-path slot index back to its live `ConnectionId`.
    #[inline]
    pub fn fast_path_connection_id(&self, slot: u32) -> Option<ConnectionId> {
        let idx = slot as usize;
        let s = self.slots.get(idx)?.as_ref()?;
        if s.released {
            return None;
        }
        Some(self.id(idx))
    }

    /// Read-only view of one connection's 1-CL fast-path record (e.g. for the
    /// O(1) FIFO oldest-slot timeout check).
    ///
    /// When `FAST_PATH_OK` is set, the slot is guaranteed live (`fast_path_clear_slot`
    /// always zeroes `hot_fast_path[idx]` before freeing `slots[idx]`), so fast-path
    /// callers never touch the cold 224 B `Endpoint::Slot` array.
    #[inline(always)]
    pub fn fast_path_slot_hot(&self, slot: u32) -> Option<&HotFastPathConn> {
        let idx = slot as usize;
        let hot = self.hot_fast_path.get(idx)?;
        if hot.fast_ok() {
            return Some(hot);
        }
        self.slots.get(idx)?.as_ref()?;
        Some(hot)
    }

    /// Exact live 64-bit transmit stream cursor (`acknowledged + in_flight`,
    /// matching `StreamState::queued_end()`) for a live connection slot,
    /// accounting for fast-path TX progress and 4 GiB sequence wraps without
    /// demoting `FAST_PATH_OK`.
    #[inline]
    pub fn fast_path_tx_stream_end(&self, core_slot: u32) -> Option<u64> {
        let idx = core_slot as usize;
        let s = self.slots.get(idx)?.as_ref()?;
        if s.released {
            return None;
        }
        let hot = self.hot_fast_path.get(idx)?;
        let meta = self.fast_path_cold_meta.get(idx)?;
        if hot.fast_ok() || meta.sync_pending {
            Some(
                s.connection
                    .acknowledged()
                    .saturating_add(meta.tx_acked_delta(hot.snd_una))
                    .saturating_add(u64::from(hot.flight_bytes())),
            )
        } else {
            Some(s.connection.queued_end())
        }
    }

    /// Effective PTO interval (microseconds) for `slot`, matching
    /// `Connection::single_tlp_interval` (1 packet: `2 * SRTT + peer_max_ack_delay_us`)
    /// and `Connection::tlp_fallback_interval` (`>1` packets:
    /// `2 * SRTT + tlp_timer_margin_us`, matching Linux `tcp_output.c:2864-2911`),
    /// capped by `RTO` (RFC 8985 §7.2).
    #[inline]
    pub fn fast_path_effective_pto_us(&self, slot: u32) -> u32 {
        let cfg = &self.config.connection;
        let peer_delay_us = cfg.peer_max_ack_delay_us;
        let fallback_rto_us = cfg.rto_min_us.max(1_000);
        let Some(hot) = self.hot_fast_path.get(slot as usize) else {
            return fallback_rto_us.min(u64::from(u32::MAX)) as u32;
        };
        let rto_us = if (hot.hot_flags & FAST_PATH_FLAG_HAS_SRTT) != 0 {
            let srtt_ticks = u64::from(hot.srtt_ticks);
            let var_ticks = u64::from(hot.rttvar_ticks);
            let res_ticks = cfg.timebase.ticks_from_us(1_000);
            let rto_ticks = srtt_ticks.saturating_add(var_ticks.saturating_mul(4).max(res_ticks));
            cfg.timebase
                .us_from_ticks(rto_ticks)
                .clamp(cfg.rto_min_us, 60_000_000)
        } else if hot.rto_16us != 0 {
            u64::from(hot.rto_16us) * 16
        } else {
            fallback_rto_us
        };
        let pto_us = if (hot.hot_flags & FAST_PATH_FLAG_HAS_SRTT) != 0 {
            let srtt_us = cfg.timebase.us_from_ticks(u64::from(hot.srtt_ticks));
            let meta = self.fast_path_cold_meta.get(slot as usize);
            let multi_flight = pipe_slot_cc_active(hot)
                && meta.map_or(pipe_slot_in_flight(hot) > 1, |m| m.in_flight_wire_segs > 1);
            if multi_flight {
                // Multi-segment flights use `2 * SRTT + tlp_timer_margin_us`
                // without a short-segment peer-delay floor (Linux
                // `tcp_output.c:2864-2911`, RFC 8985 §7.2).
                srtt_us
                    .saturating_mul(2)
                    .saturating_add(cfg.tlp_timer_margin_us)
            } else {
                srtt_us.saturating_mul(2).saturating_add(peer_delay_us)
            }
        } else {
            1_000_000
        };
        pto_us.min(rto_us).max(1).min(u64::from(u32::MAX)) as u32
    }

    /// Exact RFC 8985 §7.2 / RFC 6298 §5.3 flight PTO/RTO deadline for `slot`,
    /// anchored to `max(last_tx, last_ack_progress) + effective_pto` capped by
    /// `max(first_tx, last_ack_progress) + rto`. Returns `None` when `slot` has
    /// no fast-path flight.
    #[inline]
    pub fn fast_path_flight_pto_deadline(&self, slot: u32) -> Option<Instant> {
        let idx = slot as usize;
        let hot = self.hot_fast_path.get(idx)?;
        if !hot.has_flight() {
            return None;
        }
        let meta = self.fast_path_cold_meta.get(idx)?;
        let cfg = &self.config.connection;
        let timebase = cfg.timebase;
        let last_tx = meta.instant_from_us32(hot.last_tx_us, timebase);
        let first_tx = meta.pipe_flights.front().map_or(last_tx, |f| f.tx_instant);
        let last_ack = meta.last_ack_progress_instant;
        let rto_ticks = if (hot.hot_flags & FAST_PATH_FLAG_HAS_SRTT) != 0 {
            let srtt = u64::from(hot.srtt_ticks);
            let var = u64::from(hot.rttvar_ticks);
            let res = timebase.ticks_from_us(1_000);
            let min = timebase.ticks_from_us(cfg.rto_min_us);
            let max = timebase.ticks_from_us(60_000_000);
            srtt.saturating_add(var.saturating_mul(4).max(res))
                .clamp(min, max)
        } else if hot.rto_16us != 0 {
            timebase.ticks_from_us(u64::from(hot.rto_16us) * 16)
        } else {
            timebase.ticks_from_us(cfg.rto_min_us.max(1_000))
        };
        let pto_ticks = timebase.ticks_from_us(u64::from(self.fast_path_effective_pto_us(slot)));
        let rto_deadline = first_tx.max(last_ack).saturating_add(rto_ticks);
        let tlp_deadline = last_tx.max(last_ack).saturating_add(pto_ticks);
        Some(tlp_deadline.min(rto_deadline))
    }

    /// Endpoint-wide lower bound (microseconds) across all single-packet and
    /// multi-packet fast-path PTO timers (RFC 8985 §7.2):
    /// `min(tlp_timer_margin_us, peer_max_ack_delay_us, rto_min_us, 1_000_000).max(1)`.
    #[inline]
    pub fn fast_path_default_min_pto_us(&self) -> u32 {
        let cfg = &self.config.connection;
        let bound = cfg
            .tlp_timer_margin_us
            .min(cfg.peer_max_ack_delay_us)
            .min(cfg.rto_min_us)
            .min(1_000_000);
        bound.max(1).min(u64::from(u32::MAX)) as u32
    }

    /// Exact delayed-ACK interval (microseconds) for `slot`, matching normal
    /// `Connection` (`0` when delayed ACK is disabled, current adaptive
    /// `ack_ato` when `adaptive_ack` is enabled, else configured `delayed_ack_us`).
    #[inline]
    pub fn fast_path_delayed_ack_us(&self, slot: u32) -> u32 {
        let Some(s) = self.slots.get(slot as usize).and_then(Option::as_ref) else {
            return self.fast_path_default_delayed_ack_us();
        };
        let ticks = s.connection.fast_path_delayed_ack_delay_ticks();
        let us = self.config.connection.timebase.us_from_ticks(ticks);
        us.min(u64::from(u32::MAX)) as u32
    }

    /// Endpoint-wide lower bound (microseconds) on any connection's delayed-ACK
    /// timer (`0` when `delayed_ack_us == 0`, adaptive floor `min(delayed_ack_us, 40_000)`
    /// when `adaptive_ack` is enabled, else configured `delayed_ack_us`).
    #[inline]
    pub fn fast_path_default_delayed_ack_us(&self) -> u32 {
        let cfg = &self.config.connection;
        let us = if cfg.delayed_ack_us == 0 {
            0
        } else if cfg.adaptive_ack {
            cfg.delayed_ack_us.min(40_000)
        } else {
            cfg.delayed_ack_us
        };
        us.min(u64::from(u32::MAX)) as u32
    }

    /// Promote a lingering in-flight RPC connection from the O(1) FIFO ring
    /// into the general loss timer (`wheel.rs`) and cold recovery path.
    ///
    /// Safe both when called directly (e.g., delayed-ACK timeout or already-
    /// synced flight) and immediately after [`Endpoint::fast_path_retire_evicted_slot`]
    /// has injected the unacked payload and cleared `FAST_PATH_OK`.
    #[inline]
    pub fn fast_path_promote_timeout(&mut self, slot: u32, now: Instant) -> bool {
        let idx = slot as usize;
        if self.slots.get(idx).and_then(Option::as_ref).is_none() {
            return false;
        }
        // Do not advance cold recovery timers while unacked fast-path flights
        // are still live outside cold `SendBuffer`/`Rack`.
        if self.hot_fast_path[idx].has_flight() {
            return false;
        }
        if self.hot_fast_path[idx].fast_ok() || self.fast_path_cold_meta[idx].sync_pending {
            if matches!(
                self.fast_path_sync_to_cold_slot_inner(idx, FastPathExitReason::PtoPromotion),
                FastPathSyncResult::Aborted
            ) {
                self.refresh(idx);
                return true;
            }
        }
        let effective_now = now.max(self.now);
        let _ = self.clock(effective_now);
        if let Some(s) = self.slots[idx].as_mut() {
            s.connection.fast_path_arm_timeout_recovery(effective_now);
        }
        self.refresh(idx);
        true
    }

    /// Lazily evict an unacked single-flight reply out of a wrapping
    /// `FastPathRetxRing` / direct TX SQ into cold `SendBuffer` storage and clear
    /// `FAST_PATH_OK`. Strictly atomic on `BufferMemory` or allocator refusal:
    /// returns `false` leaving cold `Connection` clean and `HotFastPathConn` intact
    /// (with `FAST_PATH_OK` cleared) so a later retry succeeds verbatim.
    #[inline]
    pub fn fast_path_retire_evicted_slot(&mut self, slot: u32, unacked_payload: &[u8]) -> bool {
        let idx = slot as usize;
        if self.slots.get(idx).and_then(Option::as_ref).is_none() {
            return false;
        }
        let hot_snapshot = self.hot_fast_path[idx];
        if !hot_snapshot.has_flight() {
            if hot_snapshot.fast_ok() || self.fast_path_cold_meta[idx].sync_pending {
                match self
                    .fast_path_sync_to_cold_slot_inner(idx, FastPathExitReason::RetxRingEviction)
                {
                    FastPathSyncResult::Synced(_) => self.fast_path_publish_cold_slot(idx),
                    FastPathSyncResult::Aborted => self.refresh(idx),
                    FastPathSyncResult::NotFast => {}
                }
            }
            return false;
        }
        if unacked_payload.is_empty()
            || unacked_payload.len() != hot_snapshot.flight_bytes() as usize
        {
            return false;
        }
        let timebase = self.config.connection.timebase;
        let last_tx_instant =
            self.fast_path_cold_meta[idx].instant_from_us32(hot_snapshot.last_tx_us, timebase);
        let slice = [FastPathFlightSlice {
            seq_start: hot_snapshot.snd_una,
            seq_end: hot_snapshot.snd_nxt,
            payload: unacked_payload,
            tx_instant: last_tx_instant,
            seg_mss: 0,
        }];
        self.fast_path_inject_flights(slot, &slice)
    }

    /// Synchronize a fast-path slot to cold and inject an already-trimmed unread
    /// fast-RX [`crate::RxFrame`] zero-copy into `Connection::receive`
    /// (symmetric with [`Endpoint::fast_path_retire_evicted_slot`] for TX).
    ///
    /// Rewinds `receive` and `received_read` by `frame.len()`, appends the frame
    /// so cold `select_receive_window` deducts unread bytes identically to
    /// ordinary ingress (for both `< window_threshold` and `>= window_threshold`),
    /// updates receive-memory accounting and `Signal::Readable`, and refreshes
    /// the slot. On refusal or invalid state, leaves `*frame` intact and returns
    /// `false` so the caller can retain fallback buffering without data loss.
    #[cold]
    #[inline(never)]
    pub fn fast_path_inject_unread_rx(
        &mut self,
        slot: u32,
        frame: &mut Option<crate::RxFrame>,
        now: Instant,
    ) -> bool {
        let idx = slot as usize;
        let Some(s) = self.slots.get(idx).and_then(Option::as_ref) else {
            return false;
        };
        if s.released || frame.as_ref().is_none_or(crate::RxFrame::is_empty) {
            return false;
        }
        // Keep cold `Connection` clean until all unacked fast-path flights finish handoff.
        if self.hot_fast_path[idx].has_flight() {
            return false;
        }
        let effective_now = now.max(self.now);
        let _ = self.clock(effective_now);
        if self.hot_fast_path[idx].fast_ok() || self.fast_path_cold_meta[idx].sync_pending {
            if matches!(
                self.fast_path_sync_to_cold_slot_inner(idx, FastPathExitReason::ApiControl),
                FastPathSyncResult::Aborted
            ) {
                self.refresh(idx);
                return false;
            }
        }
        let injected = self.slots[idx]
            .as_mut()
            .expect("slot validated above")
            .connection
            .fast_path_inject_unread_rx(frame);
        let Ok(charge) = injected else {
            return false;
        };
        if let Some((old, new)) = charge {
            self.recharge(old, new);
        }
        self.refresh(idx);
        true
    }

    /// Synchronize a fast-path slot to cold and inject a contiguous batch of
    /// unacknowledged pipelined fast-TX reply slices (`1..=FAST_PATH_MAX_PIPE_FLIGHT`)
    /// into cold `SendBuffer` + `Rack` with exact per-flight departure
    /// timestamps so normal loss recovery takes over verbatim.
    ///
    /// Strictly atomic on `BufferMemory` / `SharedBufferMemory` or allocator
    /// refusal: pre-checks and stages ALL required storage (`TxPool` chunks,
    /// `SendBuffer` entries, `Rack` + `Scoreboard` sized for `flights.len()`)
    /// BEFORE mutating cold `Connection` TCP state. On failure, clears
    /// `FAST_PATH_OK` (blocking new fast TX/RX), preserves `HotFastPathConn` and
    /// `fast_path_cold_meta` intact (marking `sync_pending = true`), leaves cold
    /// `Connection` clean with zero leaked buffer charge, and returns `false`
    /// so a later retry succeeds verbatim with exact original bytes and
    /// departure timestamps.
    #[cold]
    #[inline(never)]
    pub fn fast_path_inject_flights(&mut self, slot: u32, flights: &[FastPathFlightSlice<'_>]) -> bool {
        let idx = slot as usize;
        if self.slots.get(idx).and_then(Option::as_ref).is_none() {
            return false;
        }
        let hot_snapshot = self.hot_fast_path[idx];
        let sync_needed = hot_snapshot.fast_ok() || self.fast_path_cold_meta[idx].sync_pending;
        if flights.is_empty() {
            if hot_snapshot.has_flight() {
                self.fast_path_park_slot_sync_pending(idx, FastPathExitReason::ApiControl);
                return false;
            }
            if sync_needed {
                match self.fast_path_sync_to_cold_slot_inner(idx, FastPathExitReason::ApiControl) {
                    FastPathSyncResult::Synced(_) => self.fast_path_publish_cold_slot(idx),
                    FastPathSyncResult::Aborted => self.refresh(idx),
                    FastPathSyncResult::NotFast => {}
                }
            }
            return true;
        }
        if !hot_snapshot.has_flight() {
            if sync_needed {
                match self.fast_path_sync_to_cold_slot_inner(idx, FastPathExitReason::ApiControl) {
                    FastPathSyncResult::Synced(_) => self.fast_path_publish_cold_slot(idx),
                    FastPathSyncResult::Aborted => {
                        self.refresh(idx);
                        return true;
                    }
                    FastPathSyncResult::NotFast => {}
                }
            }
            return self.slots[idx]
                .as_ref()
                .is_some_and(|s| s.connection.state() == crate::State::Closed);
        }
        // Validate exact continuity against `[snd_una, snd_nxt)` before staging.
        let mut expect_seq = hot_snapshot.snd_una;
        let mut total_bytes = 0usize;
        for f in flights {
            let flen = f.payload.len();
            if flen == 0
                || f.seq_start != expect_seq
                || flen
                    != crate::seq::Seq(f.seq_end).distance_from(crate::seq::Seq(f.seq_start))
                        as usize
                || (f.gso_size() != 0 && f.wire_seg_count() > usize::from(u16::MAX))
            {
                return false;
            }
            expect_seq = f.seq_end;
            let Some(next_total) = total_bytes.checked_add(flen) else {
                return false;
            };
            total_bytes = next_total;
        }
        if expect_seq != hot_snapshot.snd_nxt
            || total_bytes != hot_snapshot.flight_bytes() as usize
        {
            return false;
        }

        // Phase 1 (fallible, strictly atomic): enforce real `BufferMemory` room
        // and stage all chunks/entries/ledgers + payload bytes BEFORE mutating
        // cold TCP state or clearing fast-path tracking metadata.
        let room = self.buffer_room();
        let staged = {
            let s = self.slots[idx].as_mut().unwrap();
            s.connection.fast_path_stage_flights(
                &mut self.tx_pool,
                room,
                flights,
                !sync_needed,
            )
        };
        let (old_charge, new_charge) = match staged {
            Ok(charges) => charges,
            Err((old_c, cur_c)) => {
                if old_c != cur_c {
                    self.recharge(old_c, cur_c);
                }
                self.settle_tx_pool_charge();
                self.fast_path_park_slot_sync_pending(idx, FastPathExitReason::MemoryPressure);
                return false;
            }
        };

        // Phase 2 (infallible): all payload bytes and ledger slots are staged!
        let cc_already_recorded = !self.fast_path_cold_meta[idx].pipe_flights.is_empty();
        let last_ack_progress = self.fast_path_cold_meta[idx].last_ack_progress_instant;
        if sync_needed
            && matches!(
                self.fast_path_sync_to_cold_slot_inner(idx, FastPathExitReason::ApiControl),
                FastPathSyncResult::Aborted
            )
        {
            // Charge staged send storage before `refresh` purges it so buffer
            // accounting stays exact, and return `true` so the adapter detaches
            // its stale flights for the aborted connection.
            self.recharge(old_charge, new_charge);
            self.settle_tx_pool_charge();
            self.refresh(idx);
            return true;
        }
        {
            let s = self.slots[idx].as_mut().unwrap();
            s.connection.fast_path_commit_staged_fast_flights(
                flights,
                cc_already_recorded,
                last_ack_progress,
            );
        }
        self.hot_fast_path[idx].hot_flags &= !FAST_PATH_FLAG_HAS_FLIGHT;
        self.hot_fast_path[idx].tx_slot = FAST_PATH_NONE_U16;
        self.fast_path_cold_meta[idx].pipe_flights.clear();
        self.fast_path_cold_meta[idx].in_flight_wire_segs = 0;
        self.fast_path_cold_meta[idx].pipe_mode = false;
        self.fast_path_cold_meta[idx].last_ack_progress_instant = 0;
        self.fast_path_set_sync_pending(idx, false);

        self.recharge(old_charge, new_charge);
        self.settle_tx_pool_charge();
        self.refresh(idx);
        true
    }

    /// Synchronize a fast-path slot to cold and inject a contiguous batch of
    /// already-trimmed unread fast-RX [`crate::RxFrame`]s zero-copy in order
    /// into `Connection::receive`. Returns the number of frames injected (`0`
    /// on refusal or invalid state, leaving all `frames` untouched).
    #[cold]
    #[inline(never)]
    pub fn fast_path_inject_unread_rx_batch(
        &mut self,
        slot: u32,
        frames: &mut [Option<crate::RxFrame>],
        now: Instant,
    ) -> usize {
        let idx = slot as usize;
        let Some(s) = self.slots.get(idx).and_then(Option::as_ref) else {
            return 0;
        };
        if s.released || frames.is_empty() {
            return 0;
        }
        // Keep cold `Connection` clean until all unacked fast-path flights finish handoff.
        if self.hot_fast_path[idx].has_flight() {
            return 0;
        }
        let effective_now = now.max(self.now);
        let _ = self.clock(effective_now);
        if self.hot_fast_path[idx].fast_ok() || self.fast_path_cold_meta[idx].sync_pending {
            if matches!(
                self.fast_path_sync_to_cold_slot_inner(idx, FastPathExitReason::ApiControl),
                FastPathSyncResult::Aborted
            ) {
                self.refresh(idx);
                return 0;
            }
        }
        let injected = self.slots[idx]
            .as_mut()
            .expect("slot validated above")
            .connection
            .fast_path_inject_unread_rx_batch(frames);
        let Ok((count, charge)) = injected else {
            return 0;
        };
        if let Some((old, new)) = charge {
            self.recharge(old, new);
        }
        self.refresh(idx);
        count
    }

    // -------------------------------------------------------------------------
    // Cold helpers for pipelined fast path (never hit on 1-in-flight RPC)
    // -------------------------------------------------------------------------

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn fast_path_classify_rx_fallback(
        hot: &HotFastPathConn,
        rcv_mss: u16,
        key: FastPathDemuxKey,
        pkt_ports: u32,
        word3: u32,
        expected_hdr: u32,
        has_ts: bool,
        ts_hdr: u32,
        paws_fail: u32,
        seq: u32,
        acked_bytes: u32,
        flight_bytes: u32,
        dup_ack: bool,
        pkt_snd_wnd: u32,
        req_len: usize,
        rcv_wnd_exhausted: bool,
        drs_grow_needed: bool,
        single_rtt_overflow: bool,
    ) -> FastPathRxFallbackReason {
        if ((hot.ipv4_dst ^ key.peer_ipv4_be)
            | (hot.wire_ports ^ key.wire_ports)
            | (hot.wire_ports ^ pkt_ports))
            != 0
        {
            return FastPathRxFallbackReason::TupleMismatch;
        }
        if ((word3 ^ expected_hdr) & PRED_HDR_MASK) != 0
            || (has_ts && ts_hdr != ALIGNED_TSOPT_WORD)
        {
            return FastPathRxFallbackReason::HeaderFlagsOrOptions;
        }
        if has_ts && paws_fail != 0 {
            return FastPathRxFallbackReason::PawsFailed;
        }
        if seq != hot.rcv_nxt {
            return FastPathRxFallbackReason::SeqOutOfOrder;
        }
        if acked_bytes > flight_bytes {
            return FastPathRxFallbackReason::AckOutOfRange;
        }
        if dup_ack {
            return FastPathRxFallbackReason::DuplicateAck;
        }
        if pkt_snd_wnd < u32::from(hot.mss) {
            return FastPathRxFallbackReason::PeerWindowSmall;
        }
        if req_len > usize::from(hot.mss) && req_len > usize::from(rcv_mss) {
            return FastPathRxFallbackReason::PayloadTooLarge;
        }
        if rcv_wnd_exhausted {
            return FastPathRxFallbackReason::ReceiveWindowExhausted;
        }
        if drs_grow_needed {
            return FastPathRxFallbackReason::DrsGrowNeeded;
        }
        if single_rtt_overflow {
            return FastPathRxFallbackReason::RttRangeOrClock;
        }
        FastPathRxFallbackReason::HeaderFlagsOrOptions
    }

    #[cold]
    #[inline(never)]
    fn fast_path_compute_pipe_adv_window(
        &self,
        idx: usize,
        unread_rx_truesize: u32,
        unread_rx_segs: u16,
    ) -> (u16, u32) {
        let hot = &self.hot_fast_path[idx];
        let meta = &self.fast_path_cold_meta[idx];
        let local_shift = ((hot.hot_flags >> FAST_PATH_LOCAL_SCALE_SHIFT) & 0xF) as u8;
        let full_candidate = hot.rcv_wnd_wire;
        let full_candidate_bytes = u32::from(full_candidate) << local_shift;
        let deficit = if hot.rcv_wnd_deficit == u16::MAX {
            meta.rcv_wnd_deficit_u32
        } else {
            u32::from(hot.rcv_wnd_deficit)
        };
        let old = full_candidate_bytes.saturating_sub(deficit);
        if unread_rx_segs == 0 {
            let wnd_thresh = if (hot.hot_flags & FAST_PATH_FLAG_WND_THRESH_IS_MSS) != 0 {
                u32::from(hot.mss)
            } else {
                meta.window_threshold
            };
            if deficit >= wnd_thresh {
                (full_candidate, 0)
            } else {
                let unit_mask = (1u32 << local_shift) - 1;
                let shrunk = (deficit >> local_shift) as u16;
                (full_candidate.saturating_sub(shrunk), deficit & !unit_mask)
            }
        } else {
            let unread_rmem = (unread_rx_truesize as usize).saturating_add(
                usize::from(unread_rx_segs).saturating_mul(crate::rx_queue::RX_ENTRY_TRUESIZE),
            );
            let adv_wnd = self
                .slots
                .get(idx)
                .and_then(Option::as_ref)
                .map_or((old >> local_shift).min(u32::from(u16::MAX)) as u16, |s| {
                    s.connection
                        .fast_path_select_window_with_unread(old, local_shift, unread_rmem)
                });
            let offered = u32::from(adv_wnd) << local_shift;
            let new_old = old.max(offered);
            let next_deficit = full_candidate_bytes.saturating_sub(new_old);
            (adv_wnd, next_deficit)
        }
    }

    #[cold]
    #[inline(never)]
    fn fast_path_pipe_check_ack_rtt_range(
        &self,
        idx: usize,
        burst_now_us: u32,
        ack: u32,
        max_fast_rtt_us: u32,
    ) -> Result<(), FastPathRxFallbackReason> {
        let timebase = self.config.connection.timebase;
        let meta = &self.fast_path_cold_meta[idx];
        let now_instant = meta.instant_from_us32(burst_now_us, timebase);
        let ack_seq = crate::seq::Seq(ack);
        let mut newest: Option<Instant> = None;
        for f in &meta.pipe_flights {
            if ack_seq.at_or_after(crate::seq::Seq(f.seq_end)) {
                newest = Some(f.tx_instant);
            } else {
                if ack_seq.after(crate::seq::Seq(f.seq_start)) && f.seg_count > 1 {
                    let offset = ack_seq.distance_from(crate::seq::Seq(f.seq_start));
                    let seg_mss = u32::from(f.seg_mss);
                    if seg_mss == 0 || !offset.is_multiple_of(seg_mss) {
                        // Unaligned mid-segment partial ACK inside a GSO super-segment:
                        // hand off intact GSO flight to cold `Rack::split` before mutating.
                        return Err(FastPathRxFallbackReason::AckOutOfRange);
                    }
                    newest = Some(f.tx_instant);
                }
                break;
            }
        }
        if let Some(tx_inst) = newest {
            if now_instant < tx_inst {
                return Err(FastPathRxFallbackReason::RttRangeOrClock);
            }
            let rtt_us = timebase.us_from_ticks(now_instant - tx_inst);
            if rtt_us > u64::from(max_fast_rtt_us) {
                return Err(FastPathRxFallbackReason::RttRangeOrClock);
            }
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn fast_path_enter_pipe_cc_seed_flight1(
        &mut self,
        idx: usize,
        flight1_end: u32,
        flight1_tx_us: u32,
    ) {
        let timebase = self.config.connection.timebase;
        let hot = self.hot_fast_path[idx];
        let meta = &mut self.fast_path_cold_meta[idx];
        meta.pipe_mode = true;
        let flight1_tx_instant = meta.instant_from_us32(flight1_tx_us, timebase);

        // Flush any prior retired single-flight RTT / HyStart++ progress once.
        let rtt_sampled = (hot.hot_flags & FAST_PATH_FLAG_RTT_SAMPLED) != 0;
        let srtt_var = rtt_sampled.then_some((u64::from(hot.srtt_ticks), u64::from(hot.rttvar_ticks)));
        let rtt_sample_after = if rtt_sampled {
            let zero_gate = (hot.hot_flags & FAST_PATH_FLAG_ZERO_RTT_BLOCKED) != 0;
            let anchor = if (hot.hot_flags & FAST_PATH_FLAG_LAST_RTT_IN_META) != 0 {
                meta.instant_from_us32(meta.last_rtt_ack_us, timebase)
            } else {
                flight1_tx_instant
            };
            let after = anchor.saturating_add(u64::from(zero_gate));
            meta.rtt_sample_after = meta.rtt_sample_after.max(after);
            Some(meta.rtt_sample_after)
        } else {
            None
        };
        let cur_tx_delta = meta.tx_acked_delta(hot.snd_una);
        let unsynced_tx = cur_tx_delta.saturating_sub(meta.cc_synced_tx_delta);
        let last_rtt_ticks = if unsynced_tx != 0 {
            let rtt_us = if (hot.hot_flags & FAST_PATH_FLAG_LAST_RTT_IN_META) != 0 {
                meta.last_rtt_us
            } else if hot.last_rx_delta_us != u16::MAX {
                u32::from(hot.last_rx_delta_us)
            } else {
                meta.last_rtt_us
            };
            Some(timebase.ticks_from_us(u64::from(rtt_us)))
        } else {
            None
        };
        let ack_instant = if (hot.hot_flags & FAST_PATH_FLAG_LAST_RTT_IN_META) != 0 {
            meta.instant_from_us32(meta.last_rtt_ack_us, timebase)
        } else {
            flight1_tx_instant
        };
        if let Some(s) = self.slots.get_mut(idx).and_then(Option::as_mut) {
            if hot.min_rtt_us != FAST_PATH_MIN_RTT_COLD {
                s.connection.fast_path_sample_rack_min_rtt(
                    timebase.ticks_from_us(u64::from(hot.min_rtt_us)),
                    ack_instant,
                );
                self.hot_fast_path[idx].min_rtt_us = FAST_PATH_MIN_RTT_COLD;
            }
            meta.cwnd = s.connection.fast_path_flush_single_flight_cc(
                crate::seq::Seq(hot.snd_una),
                unsynced_tx,
                hot.mss,
                srtt_var,
                rtt_sample_after,
                last_rtt_ticks,
                ack_instant,
            );
            meta.cc_synced_tx_delta = cur_tx_delta;
            // All prior flights `< hot.snd_una` are acknowledged; reset
            // Minshall `snd_sml` before checking whether flight1 is sub-MSS
            // so a 4 GiB-old `snd_sml` can never alias into `[snd_una, snd_nxt]`.
            meta.snd_sml = hot.snd_una;
            let flight1_bytes = flight1_end.wrapping_sub(hot.snd_una);
            if flight1_bytes != 0 {
                if flight1_bytes < u32::from(hot.mss) {
                    meta.snd_sml = flight1_end;
                }
                let tcp_hdr_len: u16 = if (hot.hot_flags & FAST_PATH_FLAG_TIMESTAMPS) != 0 {
                    32
                } else {
                    20
                };
                let flight1_ip_len = if meta.last_single_flight_ip_len != 0 {
                    meta.last_single_flight_ip_len
                } else {
                    20u16
                        .saturating_add(tcp_hdr_len)
                        .saturating_add(flight1_bytes.min(u32::from(u16::MAX)) as u16)
                };
                debug_assert!(meta.pipe_flights.is_empty() && meta.in_flight_wire_segs == 0);
                debug_assert!(flight1_bytes <= u32::from(hot.mss));
                meta.pipe_flights.push_back(FastPathPipeFlightMeta {
                    seq_start: hot.snd_una,
                    seq_end: flight1_end,
                    tx_instant: flight1_tx_instant,
                    seg_mss: 0,
                    seg_count: 1,
                    ip_len: flight1_ip_len,
                    tail_ip_len: flight1_ip_len,
                });
                meta.in_flight_wire_segs = 1;
                meta.cwnd = s.connection.fast_path_on_pipelined_tx(
                    flight1_tx_instant,
                    flight1_bytes,
                    crate::seq::Seq(flight1_end),
                    false,
                    false,
                );
            }
        }
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn fast_path_pipe_record_tx(
        &mut self,
        idx: usize,
        was_cc_active: bool,
        prev_tx_us: u32,
        seq_start: u32,
        seq_end: u32,
        burst_now_us: u32,
        ip_len: u16,
    ) {
        if !was_cc_active {
            self.fast_path_enter_pipe_cc_seed_flight1(idx, seq_start, prev_tx_us);
        }
        let timebase = self.config.connection.timebase;
        let snd_una = self.hot_fast_path[idx].snd_una;
        let mss = self.hot_fast_path[idx].mss;
        let meta = &mut self.fast_path_cold_meta[idx];
        meta.pipe_mode = true;
        let now_instant = meta.instant_from_us32(burst_now_us, timebase);
        if seq_end.wrapping_sub(seq_start) < u32::from(mss) {
            meta.snd_sml = seq_end;
        }
        meta.pipe_flights.push_back(FastPathPipeFlightMeta {
            seq_start,
            seq_end,
            tx_instant: now_instant,
            seg_mss: 0,
            seg_count: 1,
            ip_len,
            tail_ip_len: ip_len,
        });
        meta.in_flight_wire_segs = meta.in_flight_wire_segs.saturating_add(1);
        let total_flight = seq_end.wrapping_sub(snd_una);
        if let Some(s) = self.slots.get_mut(idx).and_then(Option::as_mut) {
            meta.cwnd = s.connection.fast_path_on_pipelined_tx(
                now_instant,
                total_flight,
                crate::seq::Seq(seq_end),
                false,
                false,
            );
        }
    }

    #[inline]
    fn fast_path_pipe_record_multi_tx(
        &mut self,
        idx: usize,
        was_cc_active: bool,
        prev_tx_us: u32,
        prepared: &FastPathMultiTxPrepared,
        eff_mss: u16,
    ) {
        if !was_cc_active {
            self.fast_path_enter_pipe_cc_seed_flight1(idx, prepared.seq_start, prev_tx_us);
        }
        let snd_una = self.hot_fast_path[idx].snd_una;
        let meta = &mut self.fast_path_cold_meta[idx];
        meta.pipe_mode = true;
        let is_gso = prepared.seg_count >= 2;
        let seg_mss_u32 = u32::from(prepared.seg_mss);
        let first_len = prepared.total_len.min(seg_mss_u32) as u16;
        let last_len = if is_gso {
            let rem = prepared.total_len % seg_mss_u32;
            if rem == 0 { seg_mss_u32 } else { rem }
        } else {
            prepared.total_len
        };
        let base_ip = 20u16.saturating_add(u16::from(prepared.tcp_header_len));
        meta.pipe_flights.push_back(FastPathPipeFlightMeta {
            seq_start: prepared.seq_start,
            seq_end: prepared.seq_end,
            tx_instant: prepared.now,
            seg_mss: if is_gso { prepared.seg_mss } else { 0 },
            seg_count: prepared.seg_count,
            ip_len: base_ip.saturating_add(first_len),
            tail_ip_len: base_ip.saturating_add(last_len as u16),
        });
        meta.in_flight_wire_segs = meta
            .in_flight_wire_segs
            .saturating_add(u32::from(prepared.seg_count));
        if last_len < u32::from(eff_mss) {
            meta.snd_sml = prepared.seq_end;
        }
        let total_flight = prepared.seq_end.wrapping_sub(snd_una);
        let paced = prepared.pacing_interval.is_some() && !prepared.initial_burst;
        if let Some(s) = self.slots.get_mut(idx).and_then(Option::as_mut) {
            meta.cwnd = s.connection.fast_path_on_pipelined_tx(
                prepared.now,
                total_flight,
                crate::seq::Seq(prepared.seq_end),
                prepared.cwnd_limited,
                paced,
            );
        }
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn fast_path_pipe_retire_ack(
        &mut self,
        idx: usize,
        was_cc_active: bool,
        burst_now_us: u32,
        ack: u32,
        acked_bytes: u32,
        pkt_snd_wnd: u32,
        has_rx_data: bool,
        multi_rx: bool,
    ) -> (u16, bool, u32, u32, u16, u32) {
        if !was_cc_active {
            let flight1_end = self.hot_fast_path[idx].snd_nxt;
            let flight1_tx_us = self.hot_fast_path[idx].last_tx_us;
            self.fast_path_enter_pipe_cc_seed_flight1(idx, flight1_end, flight1_tx_us);
        }
        let timebase = self.config.connection.timebase;
        let old_snd_una = self.hot_fast_path[idx].snd_una;
        let snd_nxt = self.hot_fast_path[idx].snd_nxt;
        let meta = &mut self.fast_path_cold_meta[idx];
        meta.pipe_mode = true;
        let now_instant = meta.instant_from_us32(burst_now_us, timebase);
        meta.last_ack_progress_instant = meta.last_ack_progress_instant.max(now_instant);
        let ack_seq = crate::seq::Seq(ack);

        let mut newest_completed_tx: Option<Instant> = None;
        let mut acked_segs: u32 = 0;
        let mut retired_flights: u16 = 0;
        let mut partial_trimmed_bytes: u32 = 0;
        let track_pmtud = self.fast_path_has_pmtud;
        while let Some(front) = meta.pipe_flights.front() {
            if ack_seq.at_or_after(crate::seq::Seq(front.seq_end)) {
                let popped = meta.pipe_flights.pop_front().unwrap();
                meta.in_flight_wire_segs = meta
                    .in_flight_wire_segs
                    .saturating_sub(u32::from(popped.seg_count));
                acked_segs = acked_segs.saturating_add(u32::from(popped.seg_count));
                retired_flights = retired_flights.saturating_add(1);
                if track_pmtud {
                    meta.max_acked_ip_len = meta.max_acked_ip_len.max(popped.ip_len);
                }
                newest_completed_tx = Some(popped.tx_instant);
            } else {
                break;
            }
        }
        if let Some(front) = meta.pipe_flights.front_mut()
            && ack_seq.after(crate::seq::Seq(front.seq_start))
        {
            let partial = ack_seq.distance_from(crate::seq::Seq(front.seq_start));
            partial_trimmed_bytes = partial;
            if front.seg_count > 1 {
                let seg_mss = u32::from(front.seg_mss);
                debug_assert!(seg_mss != 0 && partial.is_multiple_of(seg_mss));
                let trim_segs = (partial / seg_mss) as u16;
                debug_assert!(trim_segs >= 1 && trim_segs < front.seg_count);
                let acked_ip_len = front.ip_len;
                front.seq_start = ack;
                front.seg_count -= trim_segs;
                if front.seg_count == 1 {
                    front.seg_mss = 0;
                    front.ip_len = front.tail_ip_len;
                }
                let tx_inst = front.tx_instant;
                meta.in_flight_wire_segs = meta
                    .in_flight_wire_segs
                    .saturating_sub(u32::from(trim_segs));
                acked_segs = acked_segs.saturating_add(u32::from(trim_segs));
                if track_pmtud {
                    meta.max_acked_ip_len = meta.max_acked_ip_len.max(acked_ip_len);
                }
                newest_completed_tx = Some(tx_inst);
            } else {
                // Mid-segment partial ACK of a single scalar segment: advance
                // `seq_start` without completing a wire segment or sampling RTT.
                front.seq_start = ack;
            }
        }
        debug_assert_eq!(
            meta.in_flight_wire_segs,
            meta.pipe_flights
                .iter()
                .map(|f| u32::from(f.seg_count))
                .sum::<u32>()
        );
        let rem_flights = meta.pipe_flights.len().min(usize::from(PIPE_SLOT_COUNT_MASK)) as u16;

        let hot = &mut self.hot_fast_path[idx];
        let mut updated_flags = hot.hot_flags;
        hot.snd_una = ack;
        let tx_wrapped = ack < old_snd_una;
        // Retire `meta.snd_sml` per-ACK (not lazily at sync time) so live
        // pipelined `minshall_blocked` checks cannot alias a 4 GiB-stale mark.
        if rem_flights == 0 || ack_seq.at_or_after(crate::seq::Seq(meta.snd_sml)) {
            meta.snd_sml = ack;
        }
        if rem_flights == 0 {
            updated_flags &= !FAST_PATH_FLAG_HAS_FLIGHT;
        } else {
            updated_flags |= FAST_PATH_FLAG_HAS_FLIGHT;
        }

        let prior_min_rtt_us = hot.min_rtt_us;
        hot.min_rtt_us = FAST_PATH_MIN_RTT_COLD;
        let cold_rtt_us = 0u32;
        let mut raw_rtt_ticks: Option<u64> = None;
        let mut rtt_updated = false;
        if let Some(retired_tx_instant) = newest_completed_tx {
            let rtt_ticks_u64 = now_instant.saturating_sub(retired_tx_instant);
            let rtt_us = timebase.us_from_ticks(rtt_ticks_u64) as u32;
            raw_rtt_ticks = Some(rtt_ticks_u64);
            if retired_tx_instant >= meta.rtt_sample_after {
                let rtt_ticks = rtt_ticks_u64.min(u64::from(u32::MAX)) as u32;
                let had_srtt = (updated_flags & FAST_PATH_FLAG_HAS_SRTT) != 0;
                let (next_srtt, next_var) = if had_srtt {
                    let old_srtt = hot.srtt_ticks;
                    let var = smooth_u32::<2>(hot.rttvar_ticks, old_srtt.abs_diff(rtt_ticks));
                    let srtt = smooth_u32::<3>(old_srtt, rtt_ticks);
                    (srtt, var)
                } else {
                    (rtt_ticks, rtt_ticks >> 1)
                };
                hot.srtt_ticks = next_srtt;
                hot.rttvar_ticks = next_var;
                updated_flags |= FAST_PATH_FLAG_HAS_SRTT | FAST_PATH_FLAG_RTT_SAMPLED;
                meta.rtt_sample_after =
                    now_instant.saturating_add(u64::from(rtt_ticks_u64 == 0));
                if rtt_ticks_u64 == 0 {
                    updated_flags |= FAST_PATH_FLAG_ZERO_RTT_BLOCKED;
                } else {
                    updated_flags &= !FAST_PATH_FLAG_ZERO_RTT_BLOCKED;
                }
                let ns_tb = (updated_flags & FAST_PATH_FLAG_NS_TIMEBASE) != 0;
                let rto_16us = if ns_tb {
                    let rto_ticks =
                        next_srtt.saturating_add(next_var.saturating_mul(4).max(1_000_000));
                    (rto_ticks / 16_000).max(u32::from(self.fast_path_rto_min_16us))
                } else {
                    let rto_ticks =
                        next_srtt.saturating_add(next_var.saturating_mul(4).max(1_000));
                    (rto_ticks / 16).max(u32::from(self.fast_path_rto_min_16us))
                };
                hot.rto_16us = rto_16us.min(u32::from(u16::MAX)).max(1) as u16;
                rtt_updated = true;
            }
            meta.last_rtt_us = rtt_us;
            meta.last_rtt_ack_us = burst_now_us;
            updated_flags |= FAST_PATH_FLAG_LAST_RTT_IN_META;
        }
        if has_rx_data {
            meta.last_rx_us = burst_now_us;
            updated_flags |= FAST_PATH_FLAG_RX_TIME_IN_META;
        }
        hot.last_rx_delta_us = u16::MAX;
        hot.hot_flags = updated_flags;
        hot.tx_slot =
            PIPE_SLOT_CC_ACTIVE | (if multi_rx { PIPE_SLOT_MULTI_RX } else { 0 }) | rem_flights;

        let srtt_var = ((updated_flags & FAST_PATH_FLAG_HAS_SRTT) != 0)
            .then_some((u64::from(hot.srtt_ticks), u64::from(hot.rttvar_ticks)));
        let rtt_sample_after = meta.rtt_sample_after;
        if let Some(s) = self.slots.get_mut(idx).and_then(Option::as_mut) {
            if prior_min_rtt_us != FAST_PATH_MIN_RTT_COLD {
                s.connection.fast_path_sample_rack_min_rtt(
                    timebase.ticks_from_us(u64::from(prior_min_rtt_us)),
                    now_instant,
                );
            }
            let (new_cwnd, new_ssthresh) = s.connection.fast_path_on_pipelined_ack(
                now_instant,
                crate::seq::Seq(old_snd_una),
                ack_seq,
                acked_bytes,
                crate::seq::Seq(snd_nxt),
                pkt_snd_wnd,
                raw_rtt_ticks,
                srtt_var,
                rtt_sample_after,
                rtt_updated,
            );
            meta.cwnd = new_cwnd;
            meta.ssthresh = new_ssthresh;
            // `fast_path_record_wrap_hi` runs after this helper returns, so
            // include `tx_wrapped` before subtracting `enter_snd_una`.
            let post_wrap_hi = meta.tx_wrap_hi + if tx_wrapped { 1u64 << 32 } else { 0 };
            meta.cc_synced_tx_delta =
                (post_wrap_hi + u64::from(ack)).saturating_sub(u64::from(meta.enter_snd_una));
            if rem_flights == 0
                && !multi_rx
                && meta.pacing.is_none()
                && (updated_flags & FAST_PATH_FLAG_ZERO_RTT_BLOCKED) == 0
                && !s.connection.fast_path_needs_cc_active_when_idle()
                && meta.cwnd >= s.connection.fast_path_min_single_flight_cwnd(hot.mss)
            {
                // The flight drained back to idle with no active HyStart++,
                // pacing, or multi-segment RX state: return to the 1-CL
                // single-flight fast path instead of leaving `PIPE_SLOT_CC_ACTIVE`
                // and `FAST_PATH_FLAG_RX_TIME_IN_META` sticky.
                hot.tx_slot = 0;
                let rx_delta = burst_now_us.wrapping_sub(hot.last_tx_us);
                if rx_delta < u32::from(u16::MAX)
                    && (has_rx_data || (updated_flags & FAST_PATH_FLAG_ACK_PENDING) == 0)
                    && ((updated_flags & FAST_PATH_FLAG_ADAPTIVE_ACK) == 0
                        || (updated_flags & FAST_PATH_FLAG_ATO_AT_FLOOR) != 0)
                {
                    hot.last_rx_delta_us = rx_delta as u16;
                    hot.hot_flags = updated_flags & !FAST_PATH_FLAG_RX_TIME_IN_META;
                }
            }
        }
        (
            rem_flights,
            tx_wrapped,
            cold_rtt_us,
            acked_segs,
            retired_flights,
            partial_trimmed_bytes,
        )
    }

    #[cold]
    #[inline(never)]
    fn fast_path_pipe_notify_window_update(&mut self, idx: usize, burst_now_us: u32, pkt_snd_wnd: u32) {
        let timebase = self.config.connection.timebase;
        let now_instant = self.fast_path_cold_meta[idx].instant_from_us32(burst_now_us, timebase);
        if let Some(s) = self.slots.get_mut(idx).and_then(Option::as_mut) {
            s.connection
                .fast_path_on_pipelined_window_update(now_instant, pkt_snd_wnd);
        }
    }

    // -------------------------------------------------------------------------
    // Internal lifecycle & cold-sync helpers (called by `endpoint.rs`)
    // -------------------------------------------------------------------------

    #[cold]
    #[inline(never)]
    fn fast_path_record_wrap_hi(&mut self, idx: usize, tx_wrapped: bool, rx_wrapped: bool) {
        let meta = &mut self.fast_path_cold_meta[idx];
        if tx_wrapped {
            meta.tx_wrap_hi += 1u64 << 32;
        }
        if rx_wrapped {
            meta.rx_wrap_hi += 1u64 << 32;
        }
    }

    #[cold]
    #[inline(never)]
    fn fast_path_roll_min_rtt_window(&mut self, idx: usize, burst_now_us: u32) {
        let timebase = self.config.connection.timebase;
        let now_us64 = self.fast_path_cold_meta[idx].us64_from_us32(burst_now_us);
        self.fast_path_cold_meta[idx].enter_now_us64 = now_us64;
        let min_rtt_us = self.hot_fast_path[idx].min_rtt_us;
        if min_rtt_us != FAST_PATH_MIN_RTT_COLD {
            self.hot_fast_path[idx].min_rtt_us = FAST_PATH_MIN_RTT_COLD;
            if let Some(s) = self.slots.get_mut(idx).and_then(Option::as_mut) {
                let min_ticks = timebase.ticks_from_us(u64::from(min_rtt_us));
                let now_instant = timebase.ticks_from_us(now_us64);
                s.connection.fast_path_sample_min_rtt(min_ticks, now_instant);
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn fast_path_record_cold_min_rtt(&mut self, idx: usize, rtt_us: u32, burst_now_us: u32) {
        let timebase = self.config.connection.timebase;
        let now_instant = self.fast_path_cold_meta[idx].instant_from_us32(burst_now_us, timebase);
        if let Some(s) = self.slots.get_mut(idx).and_then(Option::as_mut) {
            s.connection
                .fast_path_sample_min_rtt(timebase.ticks_from_us(u64::from(rtt_us)), now_instant);
        }
    }

    #[cold]
    #[inline(never)]
    fn fast_path_record_cold_rx_rtt_meta(
        &mut self,
        idx: usize,
        burst_now_us: u32,
        had_flight: bool,
        rx_delta: u32,
        spill_prev_rtt: Option<u16>,
    ) {
        let meta = &mut self.fast_path_cold_meta[idx];
        if let Some(prev) = spill_prev_rtt {
            meta.last_rtt_us = u32::from(prev);
            meta.last_rtt_ack_us = self.hot_fast_path[idx]
                .last_tx_us
                .wrapping_add(u32::from(prev));
        }
        if had_flight {
            meta.last_rtt_us = rx_delta;
            meta.last_rtt_ack_us = burst_now_us;
        }
        meta.last_rx_us = burst_now_us;
    }

    #[cold]
    #[inline(never)]
    fn fast_path_save_adaptive_rx_time(&mut self, idx: usize, rx_us: u32, tx_us: u32) {
        let timebase = self.config.connection.timebase;
        let rx_instant = self.fast_path_cold_meta[idx].instant_from_us32(rx_us, timebase);
        let tx_instant = self.fast_path_cold_meta[idx].instant_from_us32(tx_us, timebase);
        self.fast_path_cold_meta[idx].last_rx_us = rx_us;
        self.fast_path_cold_meta[idx].adaptive_departure_needed = false;
        self.hot_fast_path[idx].hot_flags |= FAST_PATH_FLAG_RX_TIME_IN_META;
        if let Some(s) = self.slots.get_mut(idx).and_then(Option::as_mut) {
            s.connection
                .fast_path_note_adaptive_reply(rx_instant, tx_instant);
        }
    }

    #[cold]
    #[inline(never)]
    fn fast_path_adaptive_receive_slow(&mut self, idx: usize, burst_now_us: u32) -> (bool, bool) {
        let timebase = self.config.connection.timebase;
        let hot = self.hot_fast_path[idx];
        let now_instant = self.fast_path_cold_meta[idx].instant_from_us32(burst_now_us, timebase);
        let prev_rx_us = if (hot.hot_flags & FAST_PATH_FLAG_RX_TIME_IN_META) != 0 {
            self.fast_path_cold_meta[idx].last_rx_us
        } else if (hot.hot_flags & FAST_PATH_FLAG_ACK_PENDING) != 0 && hot.last_rx_delta_us != u16::MAX {
            hot.last_tx_us.wrapping_add(u32::from(hot.last_rx_delta_us))
        } else {
            hot.last_tx_us
        };
        let prev_rx_instant = self.fast_path_cold_meta[idx].instant_from_us32(prev_rx_us, timebase);
        let rto_ticks = if (hot.hot_flags & FAST_PATH_FLAG_HAS_SRTT) != 0 {
            let srtt = u64::from(hot.srtt_ticks);
            let var = u64::from(hot.rttvar_ticks);
            let res = timebase.ticks_from_us(1_000);
            let min = timebase.ticks_from_us(self.config.connection.rto_min_us);
            let max = timebase.ticks_from_us(60_000_000);
            srtt.saturating_add(var.saturating_mul(4).max(res))
                .clamp(min, max)
        } else {
            timebase.ticks_from_us(u64::from(hot.rto_16us) * 16)
        };
        let Some(s) = self.slots.get_mut(idx).and_then(Option::as_mut) else {
            return (true, false);
        };
        let (immediate_ack, at_floor) = s
            .connection
            .fast_path_adaptive_receive_at(prev_rx_instant, now_instant, rto_ticks);
        if !immediate_ack {
            self.fast_path_cold_meta[idx].last_rx_us = burst_now_us;
        }
        (immediate_ack, at_floor)
    }

    #[cold]
    #[inline(never)]
    fn fast_path_adaptive_receive_pipelined_slow(
        &mut self,
        idx: usize,
        burst_now_us: u32,
        remaining_wnd: u32,
    ) -> (bool, bool) {
        let timebase = self.config.connection.timebase;
        let hot = self.hot_fast_path[idx];
        let now_instant = self.fast_path_cold_meta[idx].instant_from_us32(burst_now_us, timebase);
        let prev_rx_us = if (hot.hot_flags & FAST_PATH_FLAG_RX_TIME_IN_META) != 0 {
            self.fast_path_cold_meta[idx].last_rx_us
        } else if (hot.hot_flags & FAST_PATH_FLAG_ACK_PENDING) != 0 && hot.last_rx_delta_us != u16::MAX {
            hot.last_tx_us.wrapping_add(u32::from(hot.last_rx_delta_us))
        } else {
            hot.last_tx_us
        };
        let prev_rx_instant = self.fast_path_cold_meta[idx].instant_from_us32(prev_rx_us, timebase);
        let rto_ticks = if (hot.hot_flags & FAST_PATH_FLAG_HAS_SRTT) != 0 {
            let srtt = u64::from(hot.srtt_ticks);
            let var = u64::from(hot.rttvar_ticks);
            let res = timebase.ticks_from_us(1_000);
            let min = timebase.ticks_from_us(self.config.connection.rto_min_us);
            let max = timebase.ticks_from_us(60_000_000);
            srtt.saturating_add(var.saturating_mul(4).max(res))
                .clamp(min, max)
        } else {
            timebase.ticks_from_us(u64::from(hot.rto_16us) * 16)
        };
        let Some(s) = self.slots.get_mut(idx).and_then(Option::as_mut) else {
            return (true, false);
        };
        let (immediate_ack, at_floor) = s.connection.fast_path_adaptive_receive_pipelined_at(
            prev_rx_instant,
            now_instant,
            rto_ticks,
            remaining_wnd,
        );
        self.fast_path_cold_meta[idx].last_rx_us = burst_now_us;
        (immediate_ack, at_floor)
    }

    #[cold]
    #[inline(never)]
    fn fast_path_note_adaptive_departure_pipelined(
        &mut self,
        idx: usize,
        data_ack: bool,
        fresh_data: bool,
        prev_tx_us: u32,
        prev_rx_delta: u16,
        burst_now_us: u32,
    ) {
        let timebase = self.config.connection.timebase;
        let hot_flags = self.hot_fast_path[idx].hot_flags;
        let rx_us = if (hot_flags & FAST_PATH_FLAG_RX_TIME_IN_META) != 0 {
            self.fast_path_cold_meta[idx].last_rx_us
        } else if prev_rx_delta != u16::MAX {
            prev_tx_us.wrapping_add(u32::from(prev_rx_delta))
        } else {
            prev_tx_us
        };
        let rx_instant = self.fast_path_cold_meta[idx].instant_from_us32(rx_us, timebase);
        let tx_instant = self.fast_path_cold_meta[idx].instant_from_us32(burst_now_us, timebase);
        self.fast_path_cold_meta[idx].last_rx_us = rx_us;
        if fresh_data {
            self.fast_path_cold_meta[idx].adaptive_departure_needed = false;
        }
        self.hot_fast_path[idx].hot_flags |= FAST_PATH_FLAG_RX_TIME_IN_META;
        if let Some(s) = self.slots.get_mut(idx).and_then(Option::as_mut) {
            let at_floor_and_no_quick = s.connection.fast_path_adaptive_departure_pipelined_at(
                rx_instant, tx_instant, data_ack, fresh_data,
            );
            if at_floor_and_no_quick {
                self.hot_fast_path[idx].hot_flags |= FAST_PATH_FLAG_ATO_AT_FLOOR;
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn fast_path_grow_window_in_place(&mut self, idx: usize, req_len: usize) {
        let truesize = (self.fast_path_rx_frame_truesize as usize).max(req_len);
        let Some((new_candidate, new_threshold, still_needed)) = self
            .slots
            .get_mut(idx)
            .and_then(Option::as_mut)
            .map(|s| s.connection.fast_path_grow_window_in_place(req_len, truesize))
        else {
            return;
        };
        let hot = &mut self.hot_fast_path[idx];
        let meta = &mut self.fast_path_cold_meta[idx];
        let local_shift = (hot.hot_flags >> FAST_PATH_LOCAL_SCALE_SHIFT) & 0xF;
        let old_candidate = hot.rcv_wnd_wire;
        if new_candidate > old_candidate {
            let old_bytes = u32::from(old_candidate) << local_shift;
            let new_bytes = u32::from(new_candidate) << local_shift;
            let cur_deficit = if hot.rcv_wnd_deficit == u16::MAX {
                meta.rcv_wnd_deficit_u32
            } else {
                u32::from(hot.rcv_wnd_deficit)
            };
            let next_deficit = cur_deficit.saturating_add(new_bytes.saturating_sub(old_bytes));
            hot.rcv_wnd_wire = new_candidate;
            if next_deficit < u32::from(u16::MAX) {
                hot.rcv_wnd_deficit = next_deficit as u16;
                meta.rcv_wnd_deficit_u32 = 0;
            } else {
                hot.rcv_wnd_deficit = u16::MAX;
                meta.rcv_wnd_deficit_u32 = next_deficit;
            }
        }
        meta.window_threshold = new_threshold;
        if new_threshold == u32::from(hot.mss) {
            hot.hot_flags |= FAST_PATH_FLAG_WND_THRESH_IS_MSS;
        } else {
            hot.hot_flags &= !FAST_PATH_FLAG_WND_THRESH_IS_MSS;
        }
        if still_needed {
            hot.hot_flags |= FAST_PATH_FLAG_RCV_GROW_NEEDED;
        } else {
            hot.hot_flags &= !FAST_PATH_FLAG_RCV_GROW_NEEDED;
        }
    }

    #[cold]
    #[inline(never)]
    fn fast_path_rcv_autotune_tick(
        &mut self,
        idx: usize,
        burst_now_us: u32,
        req_len: usize,
        tsecr: Option<u32>,
    ) {
        let timebase = self.config.connection.timebase;
        let hot = self.hot_fast_path[idx];
        let now_instant = self.fast_path_cold_meta[idx].instant_from_us32(burst_now_us, timebase);
        let rx_bytes_delta = self.fast_path_cold_meta[idx].rx_bytes_delta(hot.rcv_nxt);
        let local_shift = (hot.hot_flags >> FAST_PATH_LOCAL_SCALE_SHIFT) & 0xF;
        let deficit = if hot.rcv_wnd_deficit == u16::MAX {
            self.fast_path_cold_meta[idx].rcv_wnd_deficit_u32
        } else {
            u32::from(hot.rcv_wnd_deficit)
        };
        let remaining_wnd = (u32::from(hot.rcv_wnd_wire) << local_shift).saturating_sub(deficit);
        let Some((rcv_grow_needed, window_threshold)) = self
            .slots
            .get_mut(idx)
            .and_then(Option::as_mut)
            .map(|s| {
                s.connection.fast_path_check_rcv_autotune(
                    now_instant,
                    crate::seq::Seq(hot.rcv_nxt),
                    rx_bytes_delta,
                    remaining_wnd,
                    req_len,
                    tsecr,
                )
            })
        else {
            return;
        };
        // Raising `receive_capacity` never alters `rcv_ssthresh` or
        // `read_window_ceiling()`, so keep `FAST_PATH_OK` armed! Small RPCs
        // (`req_len < 128`) never call `grow_window` on the normal path and
        // continue at full fast-path speed; any `req_len >= 128` sees
        // `FAST_PATH_FLAG_RCV_GROW_NEEDED` and falls back to grow `rcv_ssthresh`.
        self.fast_path_cold_meta[idx].window_threshold = window_threshold;
        if window_threshold == u32::from(hot.mss) {
            self.hot_fast_path[idx].hot_flags |= FAST_PATH_FLAG_WND_THRESH_IS_MSS;
        } else {
            self.hot_fast_path[idx].hot_flags &= !FAST_PATH_FLAG_WND_THRESH_IS_MSS;
        }
        if rcv_grow_needed {
            self.hot_fast_path[idx].hot_flags |= FAST_PATH_FLAG_RCV_GROW_NEEDED;
        } else {
            self.hot_fast_path[idx].hot_flags &= !FAST_PATH_FLAG_RCV_GROW_NEEDED;
        }
    }

    /// Evict active fast-path connections when the endpoint enters memory
    /// pressure so receive windows and pruning match the ordinary path exactly.
    /// Single predicted-not-taken branch when no connections are fast-active.
    #[inline(always)]
    pub(crate) fn fast_path_check_memory_pressure(&mut self) {
        if self.fast_path_active != 0 {
            self.fast_path_check_memory_pressure_slow();
        }
    }

    #[cold]
    #[inline(never)]
    fn fast_path_check_memory_pressure_slow(&mut self) {
        if self.memory_pressure() {
            self.fast_path_sync_for_pressure();
        }
    }

    #[cold]
    #[inline(never)]
    fn fast_path_sync_for_pressure(&mut self) {
        let len = self.hot_fast_path.len();
        for idx in 0..len {
            if self.hot_fast_path[idx].fast_ok() {
                let _ = self.fast_path_sync_to_cold_slot_with_reason(idx, FastPathExitReason::MemoryPressure);
                if let Some(s) = self.slots.get_mut(idx).and_then(Option::as_mut) {
                    s.connection.memory_pressure = true;
                }
            }
        }
    }

    /// Synchronize one slot from `HotFastPathConn` back to cold `Connection` before
    /// any slow-path inspection or mutation. Single predicted-not-taken check
    /// when no connections are active on the fast path.
    #[inline(always)]
    pub(crate) fn fast_path_ensure_cold_slot_with_reason(
        &mut self,
        index: usize,
        reason: FastPathExitReason,
    ) {
        if self.fast_path_active != 0 {
            self.fast_path_ensure_cold_slot_slow(index, reason);
        }
    }

    #[cold]
    #[inline(never)]
    fn fast_path_ensure_cold_slot_slow(&mut self, index: usize, reason: FastPathExitReason) {
        if self.hot_fast_path.get(index).is_some_and(HotFastPathConn::fast_ok) {
            self.fast_path_sync_to_cold_slot_cold(index, reason);
        }
    }

    /// Cold-ingress variant of [`Self::fast_path_ensure_cold_slot_with_reason`]:
    /// returns `true` when cold `Endpoint` owns `index`, or `false` when `index`
    /// is parked in `sync_pending` awaiting atomic fast-to-cold handoff. Single
    /// predicted-not-taken check when no connections are active or parked.
    #[inline(always)]
    pub(crate) fn fast_path_ensure_cold_input(&mut self, index: usize) -> bool {
        if self.fast_path_live != 0 {
            return self.fast_path_ensure_cold_input_slow(index);
        }
        debug_assert!(
            !self
                .hot_fast_path
                .get(index)
                .is_some_and(HotFastPathConn::fast_ok)
                && !self
                    .fast_path_cold_meta
                    .get(index)
                    .is_some_and(|m| m.sync_pending),
            "fast_path_live == 0 while slot {index} remained fast-armed or sync_pending"
        );
        true
    }

    #[cold]
    #[inline(never)]
    fn fast_path_ensure_cold_input_slow(&mut self, index: usize) -> bool {
        if self.hot_fast_path.get(index).is_some_and(HotFastPathConn::fast_ok) {
            self.fast_path_sync_to_cold_slot_cold(index, FastPathExitReason::EndpointColdInput);
        }
        let cold_owned = !self
            .fast_path_cold_meta
            .get(index)
            .is_some_and(|m| m.sync_pending);
        if cold_owned {
            // Enforce the cold-input sync invariant required for
            // `RxQueue::can_reset_start()` at graduation to guarantee no later
            // `reset_start` refusal on sync: after syncing to cold, the slot
            // must no longer be fast-armed.
            assert!(
                !self
                    .hot_fast_path
                    .get(index)
                    .is_some_and(HotFastPathConn::fast_ok),
                "cold input passed fast_path_ensure_cold_input while slot {index} remained fast-armed after sync"
            );
        }
        cold_owned
    }

    /// Cold helper keeping `fast_path_cold_meta`/`hot_fast_path` indexing and bounds checks
    /// off normal-path `ReadUpdate::finish`, `refresh_in_turn`, `refresh_unsteady`,
    /// and `retire_empty_output` when `fast_path_egress_armed == 0`.
    #[cold]
    #[inline(never)]
    pub(crate) fn fast_path_try_arm_slot_if_armed(&mut self, index: usize, from_read: bool) {
        if self.fast_path_cold_meta[index].neigh_id != FAST_PATH_NONE_U16 && !self.hot_fast_path[index].fast_ok() {
            self.fast_path_try_arm_slot_inner(index, from_read, true);
        }
    }

    #[inline(always)]
    fn fast_path_set_meta_egress(&mut self, idx: usize, neigh_id: u16, path_mtu_payload: u16) {
        let was_armed = self.fast_path_cold_meta[idx].neigh_id != FAST_PATH_NONE_U16;
        let now_armed = neigh_id != FAST_PATH_NONE_U16;
        self.fast_path_cold_meta[idx].neigh_id = neigh_id;
        self.fast_path_cold_meta[idx].path_mtu_payload = path_mtu_payload;
        if !was_armed && now_armed {
            self.fast_path_egress_armed += 1;
        } else if was_armed && !now_armed {
            self.fast_path_egress_armed = self.fast_path_egress_armed.saturating_sub(1);
        }
    }

    /// Drop a slot's cached egress prefix (e.g., DSCP/TTL/route/PMTU changed)
    /// and synchronize to cold if currently fast-armed.
    #[inline]
    pub(crate) fn fast_path_drop_slot_egress(&mut self, index: usize) {
        self.fast_path_drop_slot_egress_with_reason(index, FastPathExitReason::EgressInvalidated);
    }

    #[inline]
    pub(crate) fn fast_path_drop_slot_egress_with_reason(
        &mut self,
        index: usize,
        reason: FastPathExitReason,
    ) {
        if self.fast_path_egress_armed == 0 && self.fast_path_active == 0 {
            return;
        }
        if index < self.fast_path_cold_meta.len() {
            if self.hot_fast_path[index].fast_ok() {
                self.fast_path_sync_to_cold_slot_cold(index, reason);
            }
            self.fast_path_set_meta_egress(index, FAST_PATH_NONE_U16, 0);
            self.hot_fast_path[index].neigh_id = FAST_PATH_NONE_U16;
        }
    }

    #[inline(always)]
    fn fast_path_set_sync_pending(&mut self, index: usize, value: bool) {
        let flag = &mut self.fast_path_cold_meta[index].sync_pending;
        if *flag != value {
            *flag = value;
            if value {
                self.fast_path_sync_pending += 1;
            } else {
                self.fast_path_sync_pending = self.fast_path_sync_pending.saturating_sub(1);
            }
            self.fast_path_live = (self.fast_path_active + self.fast_path_sync_pending) as u32;
        }
    }

    /// Disarm `FAST_PATH_OK` on a slot that still holds live unacked fast-path
    /// TX flights outside cold `SendBuffer`/`Rack`, parking it in `sync_pending`
    /// without rewinding cold `snd_nxt` or mutating cold TCP state until
    /// `fast_path_inject_flights` (or `fast_path_sync_for_abort`) completes atomically.
    #[cold]
    #[inline(never)]
    fn fast_path_park_slot_sync_pending(&mut self, index: usize, reason: FastPathExitReason) {
        if self.hot_fast_path[index].fast_ok() {
            self.hot_fast_path[index].hot_flags &= !FAST_PATH_OK;
            self.record_fast_path_exit(index, reason);
        }
        self.fast_path_set_sync_pending(index, true);
        if let Some(slot) = self.slots.get_mut(index).and_then(Option::as_mut) {
            slot.connection.fast_path_clear_satisfied_ack_deadline();
            let next = slot.deadline();
            self.deadlines.set(index, next);
            self.clear_timer_turn_if_owner(index);
        }
    }

    #[cold]
    #[inline(never)]
    fn fast_path_sync_to_cold_slot_cold(&mut self, index: usize, reason: FastPathExitReason) {
        let _ = self.fast_path_sync_to_cold_slot_with_reason(index, reason);
    }

    /// Exact `HotFastPathConn` -> cold `Connection` synchronization.
    ///
    /// When `hot.has_flight()` is set (unacked fast-path replies still reside
    /// only in the adapter's retransmit ring), parks the slot in `sync_pending`
    /// with `FAST_PATH_OK` cleared instead of mutating cold `Connection` with a
    /// rewound `snd_nxt`, preserving atomic handoff via `fast_path_inject_flights`.
    /// Otherwise syncs `wl1 = rcv_nxt`, `wl2 = snd_una` (RFC 9293 §3.10.7.4),
    /// `snd_una`, `snd_nxt`, `rcv_nxt`, `ts_recent`, `srtt`/`rttvar`/`rto`/
    /// `min_rtt`, 64-bit `acknowledged`/`received_read`/`received_total`,
    /// delayed-ACK state, clears `FAST_PATH_OK`, and publishes cold deadlines
    /// and output readiness.
    /// Publish cold deadlines and output readiness for `index` after syncing
    /// from fast state without auto-rearming `FAST_PATH_OK`.
    #[inline]
    fn fast_path_publish_cold_slot(&mut self, index: usize) {
        let reserved = self.slot_output_reserved(index);
        if let Some(s) = self.slots.get_mut(index).and_then(Option::as_mut) {
            let next = if reserved { None } else { s.deadline() };
            self.deadlines.set(index, next);
            if !reserved {
                s.queue_output(&mut self.output, index);
            }
            self.clear_timer_turn_if_owner(index);
        }
    }

    #[cfg(test)]
    pub(crate) fn fast_path_sync_to_cold_slot(&mut self, index: usize) -> Option<FastPathSlowSync> {
        self.fast_path_sync_to_cold_slot_with_reason(index, FastPathExitReason::ApiControl)
    }

    pub(crate) fn fast_path_sync_to_cold_slot_with_reason(
        &mut self,
        index: usize,
        reason: FastPathExitReason,
    ) -> Option<FastPathSlowSync> {
        let hot = *self.hot_fast_path.get(index)?;
        if !hot.fast_ok() {
            return None;
        }
        if hot.has_flight() {
            self.fast_path_park_slot_sync_pending(index, reason);
            return None;
        }
        match self.fast_path_sync_to_cold_slot_inner(index, reason) {
            FastPathSyncResult::Synced(synced) => {
                self.fast_path_publish_cold_slot(index);
                Some(synced)
            }
            FastPathSyncResult::Aborted => {
                self.refresh(index);
                None
            }
            FastPathSyncResult::NotFast => None,
        }
    }

    fn fast_path_sync_to_cold_slot_inner(
        &mut self,
        index: usize,
        reason: FastPathExitReason,
    ) -> FastPathSyncResult {
        let Some(hot) = self.hot_fast_path.get(index).copied() else {
            return FastPathSyncResult::NotFast;
        };
        let was_fast_ok = hot.fast_ok();
        if !was_fast_ok && !self.fast_path_cold_meta[index].sync_pending {
            return FastPathSyncResult::NotFast;
        }
        let Some(s) = self.slots.get_mut(index).and_then(Option::as_mut) else {
            return FastPathSyncResult::NotFast;
        };
        let meta = &mut self.fast_path_cold_meta[index];
        let timebase = self.config.connection.timebase;
        let enter_rcv_nxt = meta.enter_rcv_nxt;
        let rx_bytes_delta = meta.rx_bytes_delta_checked(hot.rcv_nxt);
        let tx_acked_delta = meta.tx_acked_delta(hot.snd_una);
        let last_tx_instant = meta.instant_from_us32(hot.last_tx_us, timebase);
        let last_tx_updated = hot.last_tx_us != meta.enter_last_tx_us;
        let last_rx_us = if (hot.hot_flags & FAST_PATH_FLAG_RX_TIME_IN_META) != 0 {
            meta.last_rx_us
        } else if (hot.hot_flags & FAST_PATH_FLAG_ACK_PENDING) != 0 && hot.last_rx_delta_us != u16::MAX {
            hot.last_tx_us.wrapping_add(u32::from(hot.last_rx_delta_us))
        } else {
            hot.last_tx_us
        };
        let last_rx_instant = meta.instant_from_us32(last_rx_us, timebase);
        let rtt_sampled = (hot.hot_flags & FAST_PATH_FLAG_RTT_SAMPLED) != 0;
        let last_flight_rtt_us = if tx_acked_delta == 0 {
            None
        } else if (hot.hot_flags & FAST_PATH_FLAG_LAST_RTT_IN_META) != 0 {
            Some(meta.last_rtt_us)
        } else if hot.last_rx_delta_us != u16::MAX {
            Some(u32::from(hot.last_rx_delta_us))
        } else {
            Some(meta.last_rtt_us)
        };
        let last_rtt_ack_instant = if tx_acked_delta == 0 {
            self.now
        } else if (hot.hot_flags & FAST_PATH_FLAG_LAST_RTT_IN_META) != 0 {
            meta.instant_from_us32(meta.last_rtt_ack_us, timebase)
        } else if hot.has_flight() {
            // Flight was sent after the last RTT ACK; `last_tx_instant` is >= ack_instant.
            last_tx_instant
        } else {
            meta.instant_from_us32(
                hot.last_tx_us.wrapping_add(u32::from(hot.last_rx_delta_us)),
                timebase,
            )
        };

        let rcv_wnd_deficit = if hot.rcv_wnd_deficit == u16::MAX {
            meta.rcv_wnd_deficit_u32
        } else {
            u32::from(hot.rcv_wnd_deficit)
        };
        let unsynced_tx_delta = tx_acked_delta.saturating_sub(meta.cc_synced_tx_delta);
        let cc_already_synced = meta.pipe_mode && unsynced_tx_delta == 0;
        let exact_rtt_sample_after = cc_already_synced.then_some(meta.rtt_sample_after);
        let (unacked_rx_segs, unacked_rx_bytes, exact_last_ack_sent) =
            if meta.pipe_mode && (pipe_slot_multi_rx(&hot) || meta.unacked_rx_segs != 0) {
                let last_ack_dist = hot.rcv_nxt.wrapping_sub(meta.last_ack_sent);
                let exact_last_ack = (last_ack_dist != 0 && last_ack_dist < (1u32 << 30))
                    .then_some(meta.last_ack_sent);
                (meta.unacked_rx_segs, meta.unacked_rx_bytes, exact_last_ack)
            } else {
                (0, 0, None)
            };

        let max_sent_ip_len = meta.max_sent_ip_len;
        let max_acked_ip_len = meta.max_acked_ip_len;
        let meta_max_snd_wnd = meta.max_snd_wnd;
        let pacing_state = meta
            .pacing
            .map(|_| (meta.pacer, meta.pacing_deadline, meta.initial_pacing_open));
        let last_flight_rtt_ticks = if cc_already_synced {
            None
        } else {
            last_flight_rtt_us.map(|us| timebase.ticks_from_us(u64::from(us)))
        };
        let synced_ok = s.connection.fast_path_sync_from_hot(
            &hot,
            enter_rcv_nxt,
            rx_bytes_delta,
            tx_acked_delta,
            unsynced_tx_delta,
            last_tx_instant,
            last_tx_updated,
            last_rx_instant,
            rtt_sampled,
            last_flight_rtt_ticks,
            last_rtt_ack_instant,
            self.now,
            rcv_wnd_deficit,
            cc_already_synced,
            exact_rtt_sample_after,
            unacked_rx_segs,
            unacked_rx_bytes,
            exact_last_ack_sent,
            max_sent_ip_len,
            max_acked_ip_len,
            meta_max_snd_wnd,
            meta.snd_wnd_unscaled_rem,
            pacing_state,
        );
        if !synced_ok {
            let tuple = s.connection.scoped_tuple();
            let now = self.now;
            self.drops_mut().record(
                crate::DropReason::FastPathRxRewind,
                now,
                0,
                || crate::DropSubject::Transport {
                    protocol: 6,
                    source: tuple.tuple.remote,
                    destination: tuple.tuple.local,
                },
            );
            self.hot_fast_path[index].hot_flags &= !(FAST_PATH_OK | FAST_PATH_FLAG_HAS_FLIGHT);
            self.hot_fast_path[index].min_rtt_us = FAST_PATH_MIN_RTT_COLD;
            self.hot_fast_path[index].tx_slot = FAST_PATH_NONE_U16;
            self.hot_fast_path[index].neigh_id = FAST_PATH_NONE_U16;
            self.fast_path_set_meta_egress(index, FAST_PATH_NONE_U16, 0);
            let meta = &mut self.fast_path_cold_meta[index];
            meta.pipe_flights.clear();
            meta.in_flight_wire_segs = 0;
            meta.pipe_mode = false;
            meta.last_ack_progress_instant = 0;
            self.fast_path_set_sync_pending(index, false);
            if was_fast_ok {
                self.record_fast_path_exit(index, reason);
            } else {
                self.fast_path_cold_meta[index].pending_exit_reason = None;
            }
            return FastPathSyncResult::Aborted;
        }

        // Reset anchors so any follow-up call cannot double-count byte deltas.
        meta.enter_rcv_nxt = hot.rcv_nxt;
        meta.enter_snd_una = hot.snd_una;
        meta.enter_last_tx_us = hot.last_tx_us;
        meta.rx_wrap_hi = 0;
        meta.tx_wrap_hi = 0;
        meta.cc_synced_tx_delta = 0;
        meta.rcv_wnd_deficit_u32 = 0;
        meta.unacked_rx_segs = 0;
        meta.unacked_rx_bytes = 0;
        meta.max_sent_ip_len = 0;
        meta.max_acked_ip_len = 0;
        meta.last_single_flight_ip_len = 0;
        meta.snd_wnd_unscaled_rem = 0;
        if !hot.has_flight() {
            meta.pipe_flights.clear();
            meta.in_flight_wire_segs = 0;
            meta.pipe_mode = false;
            meta.last_ack_progress_instant = 0;
        }
        self.fast_path_set_sync_pending(index, false);

        self.hot_fast_path[index].hot_flags &= !FAST_PATH_OK;
        self.hot_fast_path[index].min_rtt_us = FAST_PATH_MIN_RTT_COLD;
        if was_fast_ok {
            self.record_fast_path_exit(index, reason);
        } else {
            self.fast_path_cold_meta[index].pending_exit_reason = None;
        }

        FastPathSyncResult::Synced(FastPathSlowSync {
            snd_una: hot.snd_una,
            snd_nxt: hot.snd_nxt,
            rcv_nxt: hot.rcv_nxt,
            wl1: hot.rcv_nxt,
            wl2: hot.snd_una,
            ts_recent: hot.ts_recent,
            last_tx_us: hot.last_tx_us,
            srtt_ticks: hot.srtt_ticks,
            rttvar_ticks: hot.rttvar_ticks,
            rto_16us: hot.rto_16us,
            min_rtt_us: hot.min_rtt_us,
            has_flight: hot.has_flight(),
            ack_pending: (hot.hot_flags & FAST_PATH_FLAG_ACK_PENDING) != 0,
            tx_slot: hot.tx_slot,
        })
    }

    /// Populate `HotFastPathConn` and register in `fast_path_demux` when slot `index` has
    /// a valid cached `neigh_id` and satisfies all fast-path eligibility gates.
    ///
    /// When `defer_pending_ack` is `true` (e.g. immediately after `read()` or
    /// `fast_path_set_egress`), a single-segment quick-ACK `ack_pending` is
    /// converted to a delayed-ACK safety timer so the upcoming `fast_path_tx_reply`
    /// can piggyback it on the fast path. Timer/refresh paths pass `false` so
    /// an expired delayed ACK is transmitted immediately instead of re-deferred.
    #[inline]
    fn fast_path_try_arm_slot_inner(
        &mut self,
        index: usize,
        defer_pending_ack: bool,
        record_reject: bool,
    ) -> bool {
        let Some(meta) = self.fast_path_cold_meta.get(index) else {
            return false;
        };
        let neigh_id = meta.neigh_id;
        let path_mtu_payload = meta.path_mtu_payload;
        if neigh_id == FAST_PATH_NONE_U16 {
            return false;
        }
        if self.memory_pressure() {
            if record_reject {
                self.record_fast_path_graduate_reject(
                    index,
                    FastPathGraduateRejectReason::MemoryPressureOrResource,
                );
            }
            return false;
        }
        if self.hot_fast_path[index].fast_ok() {
            return false;
        }
        if self.hot_fast_path[index].has_flight() || self.fast_path_cold_meta[index].sync_pending {
            if record_reject {
                self.record_fast_path_graduate_reject(
                    index,
                    FastPathGraduateRejectReason::PendingFastState,
                );
            }
            return false;
        }
        if self.slot_output_reserved(index) {
            if record_reject {
                self.record_fast_path_graduate_reject(
                    index,
                    FastPathGraduateRejectReason::OutputReserved,
                );
            }
            return false;
        }
        let Some(s) = self.slots.get_mut(index).and_then(Option::as_mut) else {
            return false;
        };
        if !s.mapped
            || s.released
            || s.listener.is_some()
            || !s.ipv4_options.is_empty()
            || s.memory_retry.is_some()
        {
            if record_reject {
                let reason = if s.memory_retry.is_some() {
                    FastPathGraduateRejectReason::MemoryPressureOrResource
                } else if !s.ipv4_options.is_empty() {
                    FastPathGraduateRejectReason::NotPlainIpv4
                } else {
                    FastPathGraduateRejectReason::InactiveSlot
                };
                self.record_fast_path_graduate_reject(index, reason);
            }
            return false;
        }
        // Pressure has cleared (`!self.budget.under_pressure()` above); refresh
        // the connection's cached pressure flag before checking eligibility.
        s.connection.memory_pressure = false;
        let has_pmtud = s.connection.pmtud_active();
        let Some((hot, cand)) = s.connection.fast_path_candidate(
            neigh_id,
            path_mtu_payload,
            self.now,
            self.fast_path_rto_min_16us,
            self.fast_path_ack_floor_quarter_us,
            defer_pending_ack,
            self.fast_path_max_flight_payload,
        ) else {
            if record_reject {
                let reason = self.slots[index]
                    .as_ref()
                    .unwrap()
                    .connection
                    .fast_path_diagnose_graduate_reject(
                        self.now,
                        0,
                        self.fast_path_max_flight_payload,
                        0,
                        false,
                        defer_pending_ack,
                    )
                    .unwrap_or(FastPathGraduateRejectReason::SendOrFlightIneligible);
                self.record_fast_path_graduate_reject(index, reason);
            }
            return false;
        };
        if has_pmtud {
            self.fast_path_has_pmtud = true;
        }
        if cand.pacing.is_some() {
            self.fast_path_has_pacing = true;
        }

        let key = FastPathDemuxKey {
            peer_ipv4_be: hot.ipv4_dst,
            wire_ports: hot.wire_ports,
        };
        if self.fast_path_cold_meta[index].demux_key != Some(key) {
            if let Some(old_key) = self.fast_path_cold_meta[index].demux_key.take() {
                self.fast_path_demux.remove(0, old_key);
            }
            if !self.fast_path_demux.insert(0, key, index as u32) {
                self.record_fast_path_graduate_reject(
                    index,
                    FastPathGraduateRejectReason::DemuxTableFull,
                );
                return false;
            }
            self.fast_path_cold_meta[index].demux_key = Some(key);
        }

        let now_us64 = self.config.connection.timebase.us_from_ticks(self.now);
        let meta = &mut self.fast_path_cold_meta[index];
        meta.enter_rcv_nxt = hot.rcv_nxt;
        meta.enter_snd_una = hot.snd_una;
        meta.enter_last_tx_us = hot.last_tx_us;
        meta.enter_now_us64 = now_us64;
        meta.rx_wrap_hi = 0;
        meta.tx_wrap_hi = 0;
        meta.window_threshold = cand.window_threshold;
        meta.last_rx_us = cand.init_last_rx_us;
        meta.last_rtt_us = 0;
        meta.last_rtt_ack_us = 0;
        meta.cwnd = cand.cwnd;
        meta.ssthresh = cand.ssthresh;
        meta.send_capacity = cand.send_capacity;
        meta.rcv_mss = cand.rcv_mss;
        meta.unacked_rx_segs = cand.unacked_rx_segs;
        meta.unacked_rx_bytes = cand.unacked_rx_bytes;
        meta.last_ack_sent = cand.last_ack_sent;
        meta.cc_synced_tx_delta = 0;
        meta.rtt_sample_after = cand.rtt_sample_after;
        meta.rcv_wnd_deficit_u32 = cand.rcv_wnd_deficit_u32;
        meta.last_ack_progress_instant = 0;
        meta.pipe_mode = false;
        meta.sync_pending = false;
        meta.max_sent_ip_len = 0;
        meta.max_acked_ip_len = 0;
        meta.last_single_flight_ip_len = 0;
        meta.snd_sml = cand.snd_sml;
        meta.max_snd_wnd = cand.max_snd_wnd;
        meta.pacing = cand.pacing;
        meta.initial_pacing_open = cand.initial_pacing_open;
        meta.iss_plus_one = cand.iss_plus_one;
        meta.initial_window = cand.initial_window;
        meta.pacer = cand.pacer;
        meta.pacing_deadline = cand.pacing_deadline;
        meta.adaptive_departure_needed = cand.adaptive_departure_needed;
        meta.snd_wnd_unscaled_rem = cand.snd_wnd_unscaled_rem;
        meta.in_flight_wire_segs = 0;
        meta.pipe_flights.clear();

        // If `HotFastPathConn` took ownership of a single-segment unacked request's
        // pending ACK (so the upcoming `fast_path_tx_reply` can piggyback it), arm a
        // delayed-ACK safety timer in `deadlines`. In all cases, every
        // `fast_path_candidate` precondition guarantees cold output is now idle,
        // so unconditionally clear any stale `self.output` membership (e.g. left
        // behind from prior SACK loss recovery) so `has_pending_output()` stays
        // false and the next `poll_transmit` never tears down `FAST_PATH_OK`.
        if (hot.hot_flags & FAST_PATH_FLAG_ACK_PENDING) != 0 {
            let now = self.now;
            let slot = self.slots[index].as_mut().unwrap();
            if slot.connection.fast_path_defer_pending_ack_to_fast(now) {
                self.deadlines.set(index, slot.deadline());
                self.clear_timer_turn_if_owner(index);
            }
        }
        self.output.remove(index);

        self.hot_fast_path[index] = hot;
        self.record_fast_path_graduation(index);
        true
    }

    /// Synchronize any active or OOM-blocked (`sync_pending`) fast-path slot
    /// immediately before `Endpoint::abort`, advancing cold `snd_nxt` up to
    /// `hot.snd_nxt` so the emitted RST carries the live sequence number
    /// (RFC 9293 §3.5.2) and clearing fast-path flight metadata cleanly.
    #[inline]
    pub(crate) fn fast_path_sync_for_abort(&mut self, index: usize) {
        if self.fast_path_active == 0
            && self.fast_path_egress_armed == 0
            && self.fast_path_sync_pending == 0
            && !self.hot_fast_path.get(index).is_some_and(HotFastPathConn::has_flight)
        {
            return;
        }
        self.fast_path_sync_for_abort_slow(index);
    }

    #[cold]
    #[inline(never)]
    fn fast_path_sync_for_abort_slow(&mut self, index: usize) {
        let Some(hot) = self.hot_fast_path.get(index).copied() else {
            return;
        };
        let sync_pending = self.fast_path_cold_meta[index].sync_pending;
        if !hot.fast_ok() && !sync_pending && !hot.has_flight() {
            return;
        }
        let final_snd_nxt = hot.snd_nxt;
        let tx_sent_delta = self.fast_path_cold_meta[index]
            .tx_acked_delta(hot.snd_una)
            .saturating_add(u64::from(hot.flight_bytes()));
        if hot.fast_ok() || sync_pending {
            let _ = self.fast_path_sync_to_cold_slot_inner(index, FastPathExitReason::ConnectionClosed);
        }
        if hot.has_flight()
            && let Some(s) = self.slots.get_mut(index).and_then(Option::as_mut)
        {
            s.connection
                .fast_path_advance_snd_nxt_for_abort(crate::seq::Seq(final_snd_nxt), tx_sent_delta);
        }
        self.hot_fast_path[index].hot_flags &= !FAST_PATH_FLAG_HAS_FLIGHT;
        self.hot_fast_path[index].tx_slot = FAST_PATH_NONE_U16;
        self.fast_path_set_meta_egress(index, FAST_PATH_NONE_U16, 0);
        self.hot_fast_path[index].neigh_id = FAST_PATH_NONE_U16;
        let meta = &mut self.fast_path_cold_meta[index];
        meta.pipe_flights.clear();
        meta.in_flight_wire_segs = 0;
        meta.pipe_mode = false;
        meta.last_ack_progress_instant = 0;
        self.fast_path_set_sync_pending(index, false);
    }

    /// Clear all fast-path and demux state when a slot is reclaimed or unmapped.
    #[inline]
    pub(crate) fn fast_path_clear_slot(&mut self, index: usize) {
        if (self.fast_path_active == 0
            && self.fast_path_egress_armed == 0
            && self.fast_path_sync_pending == 0
            && self.fast_path_demux.is_empty())
            || index >= self.hot_fast_path.len()
        {
            return;
        }
        if self.hot_fast_path[index].fast_ok() {
            self.record_fast_path_exit(index, FastPathExitReason::ConnectionClosed);
        }
        if self.fast_path_cold_meta[index].neigh_id != FAST_PATH_NONE_U16 {
            self.fast_path_egress_armed = self.fast_path_egress_armed.saturating_sub(1);
        }
        if self.fast_path_cold_meta[index].sync_pending {
            self.fast_path_sync_pending = self.fast_path_sync_pending.saturating_sub(1);
            self.fast_path_live = (self.fast_path_active + self.fast_path_sync_pending) as u32;
        }
        self.hot_fast_path[index] = HotFastPathConn::default();
        if let Some(old_key) = self.fast_path_cold_meta[index].demux_key.take() {
            self.fast_path_demux.remove(0, old_key);
        }
        self.fast_path_cold_meta[index] = FastPathSlotMeta::default();
    }

    #[cold]
    #[inline(never)]
    fn fast_path_invalidate_all_slow(&mut self) {
        let len = self.hot_fast_path.len();
        for idx in 0..len {
            if self.hot_fast_path[idx].fast_ok() {
                let _ = self.fast_path_sync_to_cold_slot_with_reason(
                    idx,
                    FastPathExitReason::EgressInvalidated,
                );
            }
            self.fast_path_cold_meta[idx].neigh_id = FAST_PATH_NONE_U16;
            self.fast_path_cold_meta[idx].path_mtu_payload = 0;
            self.hot_fast_path[idx].neigh_id = FAST_PATH_NONE_U16;
        }
        self.fast_path_egress_armed = 0;
    }

    /// Exact live 64-bit acknowledged byte count for a slot (accounting for
    /// fast-path progress not yet synced to cold).
    #[inline]
    pub(crate) fn fast_path_live_acknowledged(&self, index: usize, cold_acknowledged: u64) -> u64 {
        if (self.fast_path_active != 0 || self.fast_path_sync_pending != 0)
            && let Some(hot) = self.hot_fast_path.get(index)
            && (hot.fast_ok() || self.fast_path_cold_meta[index].sync_pending)
        {
            cold_acknowledged.saturating_add(self.fast_path_cold_meta[index].tx_acked_delta(hot.snd_una))
        } else {
            cold_acknowledged
        }
    }

    /// Exact live [`crate::SendProgress`] for a slot (accounting for fast-path
    /// TX progress, in-flight bytes, and 4 GiB sequence wraps not yet synced to
    /// cold).
    #[inline]
    pub(crate) fn fast_path_live_send_progress(
        &self,
        index: usize,
        cold: crate::SendProgress,
    ) -> crate::SendProgress {
        if (self.fast_path_active != 0 || self.fast_path_sync_pending != 0)
            && let Some(hot) = self.hot_fast_path.get(index)
            && (hot.fast_ok() || self.fast_path_cold_meta[index].sync_pending)
        {
            let acknowledged = cold
                .acknowledged
                .saturating_add(self.fast_path_cold_meta[index].tx_acked_delta(hot.snd_una));
            let flight_bytes = u64::from(hot.flight_bytes());
            crate::SendProgress {
                acknowledged,
                queued_end: acknowledged.saturating_add(flight_bytes),
                unacknowledged_sequence: hot.snd_una,
                next_write_sequence: hot.snd_nxt,
            }
        } else {
            cold
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{vec, vec::Vec};
    use core::net::{IpAddr, Ipv4Addr, SocketAddr};

    use crate::{
        ConnectionConfig, EndpointConfig, IpMetadata, State,
        connection::FastPathRewindAbortRoute,
        seq::Seq,
        wire::{self, ACK, FIN, Header, Options, PSH},
    };

    const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const SERVER_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
    const CLIENT_PORT: u16 = 40_000;
    const SERVER_PORT: u16 = 8_080;

    fn fast_path_endpoint_config(timestamps: bool, offload: bool) -> EndpointConfig {
        let mut cfg = EndpointConfig {
            max_connections: 16,
            max_listeners: 4,
            connection: ConnectionConfig {
                mss: 1460,
                send_capacity: 65_536,
                receive_capacity: 65_536,
                timestamps,
                sack: true,
                rack: true,
                tlp: true,
                ecn: true,
                ecn_initiate: false,
                rto_min_us: 200_000,
                tcp_checksum_offload: offload,
                nagle: false,
                ..ConnectionConfig::default()
            },
            ..EndpointConfig::default()
        };
        cfg.connection.delayed_ack_us = 40_000;
        cfg
    }

    fn drain_tx(ep: &mut Endpoint, now: Instant) -> Vec<(IpMetadata, Vec<u8>)> {
        let mut out = Vec::new();
        for _ in 0..64 {
            let mut buf = [0u8; 2048];
            let polled = ep.poll_transmit(now, &mut buf, 16).unwrap();
            if let Some(pkt) = polled.packet {
                out.push((pkt.ip, buf[..pkt.len].to_vec()));
            }
            if !polled.more_work {
                break;
            }
        }
        out
    }

    /// Establish a real IPv4 TCP connection between `client` and `server` and
    /// return `(client_ep, server_ep, client_id, server_id, now)`.
    fn establish_pair_with_cfg(
        client_cfg: EndpointConfig,
        server_cfg: EndpointConfig,
    ) -> (Endpoint, Endpoint, ConnectionId, ConnectionId, Instant) {
        let client_addr = SocketAddr::new(IpAddr::V4(CLIENT_IP), CLIENT_PORT);
        let server_addr = SocketAddr::new(IpAddr::V4(SERVER_IP), SERVER_PORT);
        let offload = server_cfg.connection.tcp_checksum_offload;

        let mut client =
            Endpoint::for_local_address(client_cfg, [1; 32], 1_000, IpAddr::V4(CLIENT_IP)).unwrap();
        let mut server =
            Endpoint::for_local_address(server_cfg, [2; 32], 1_000, IpAddr::V4(SERVER_IP)).unwrap();

        let listener = server.listen(server_addr, 8).unwrap();
        let cid = client.connect(1_000, client_addr, server_addr).unwrap();

        // SYN -> server at t = 1_000
        for (ip, seg) in drain_tx(&mut client, 1_000) {
            server.input(1_050, ip, &seg).unwrap();
        }
        // SYN-ACK -> client at t = 1_100 (complete offloaded partial checksum for client input)
        for (ip, mut seg) in drain_tx(&mut server, 1_050) {
            if offload {
                seg[16] = 0;
                seg[17] = 0;
                let csum = wire::checksum(ip, &seg).unwrap();
                seg[16..18].copy_from_slice(&csum.to_be_bytes());
            }
            client.input(1_100, ip, &seg).unwrap();
        }
        // ACK -> server at t = 1_150 (gives server a 100 us initial handshake RTT)
        for (ip, seg) in drain_tx(&mut client, 1_100) {
            server.input(1_150, ip, &seg).unwrap();
        }
        let sid = server.accept(listener).unwrap();
        assert_eq!(server.state(sid).unwrap(), State::Established);
        assert_eq!(client.state(cid).unwrap(), State::Established);
        (client, server, cid, sid, 1_150)
    }

    fn establish_pair(
        timestamps: bool,
        offload: bool,
    ) -> (Endpoint, Endpoint, ConnectionId, ConnectionId, Instant) {
        establish_pair_with_cfg(
            fast_path_endpoint_config(timestamps, false),
            fast_path_endpoint_config(timestamps, offload),
        )
    }

    fn server_key() -> FastPathDemuxKey {
        FastPathDemuxKey {
            peer_ipv4_be: u32::from_ne_bytes(CLIENT_IP.octets()),
            wire_ports: (u32::from(SERVER_PORT) << 16) | u32::from(CLIENT_PORT),
        }
    }

    fn client_to_server_ip() -> IpMetadata {
        IpMetadata {
            source: IpAddr::V4(CLIENT_IP),
            destination: IpAddr::V4(SERVER_IP),
        }
    }

    fn server_to_client_ip() -> IpMetadata {
        IpMetadata {
            source: IpAddr::V4(SERVER_IP),
            destination: IpAddr::V4(CLIENT_IP),
        }
    }

    /// Build a client -> server TCP segment with exact RFC checksum.
    #[allow(clippy::too_many_arguments)]
    fn build_client_segment(
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        ts: Option<(u32, u32)>,
        payload: &[u8],
    ) -> Vec<u8> {
        let header = Header {
            source_port: CLIENT_PORT,
            destination_port: SERVER_PORT,
            sequence: seq,
            acknowledgment: ack,
            flags,
            window,
            urgent_pointer: 0,
        };
        let mut opts_buf = [0u8; 40];
        let opt_len = wire::write_options(
            &Options {
                timestamps: ts,
                ..Options::default()
            },
            &mut opts_buf,
        );
        let mut out = vec![0u8; 20 + opt_len + payload.len()];
        let n = wire::encode(
            client_to_server_ip(),
            header,
            &opts_buf[..opt_len],
            payload,
            &mut out,
        )
        .unwrap();
        out.truncate(n);
        out
    }

    /// Complete a hardware-offloaded partial TCP checksum (where bytes 16..18
    /// hold the folded pseudo-header sum) so `wire::parse` can validate the
    /// complete wire segment emitted by `fast_path_tx_reply`.
    fn finalize_partial_tcp_checksum(hdr: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut seg = Vec::with_capacity(hdr.len() + payload.len());
        seg.extend_from_slice(hdr);
        seg.extend_from_slice(payload);
        // Replace the partial seed with the completed ones' complement checksum
        // by summing the entire segment with the seed in place (exact HW behavior).
        let seed = u16::from_be_bytes([seg[16], seg[17]]);
        seg[16] = 0;
        seg[17] = 0;
        let expected_seed = {
            let mut sum = u32::from(u32::from(SERVER_IP) >> 16)
                + u32::from(u32::from(SERVER_IP) & 0xffff)
                + u32::from(u32::from(CLIENT_IP) >> 16)
                + u32::from(u32::from(CLIENT_IP) & 0xffff)
                + 6u32
                + seg.len() as u32;
            sum = (sum & 0xffff) + (sum >> 16);
            ((sum & 0xffff) + (sum >> 16)) as u16
        };
        assert_eq!(seed, expected_seed, "partial pseudo-header checksum seed mismatch");
        let full = wire::checksum(server_to_client_ip(), &seg).unwrap();
        seg[16..18].copy_from_slice(&full.to_be_bytes());
        seg
    }

    #[test]
    fn fast_path_round_trip_with_timestamps_and_10us_min_rtt() {
        let (_client, mut server, _cid, sid, _now) = establish_pair(true, true);
        let slot = sid.index() as u32;
        let key = server_key();

        server.fast_path_set_egress(sid, 3, 1480);

        let hot0 = *server.fast_path_slot_hot(slot).unwrap();
        assert!(hot0.fast_ok());
        assert_eq!(hot0.neigh_id, 3);
        assert_eq!(hot0.mss, 1448); // 1480 - 20 TCP - 12 TS
        assert_eq!(hot0.hot_flags & FAST_PATH_FLAG_TIMESTAMPS, FAST_PATH_FLAG_TIMESTAMPS);
        assert_eq!(hot0.hot_flags & FAST_PATH_FLAG_TX_CSUM_OFFLOAD, FAST_PATH_FLAG_TX_CSUM_OFFLOAD);
        assert_eq!(server.fast_path_demux_lookup(0, 0, key), Some(slot));
        assert_eq!(server.fast_path_demux_lookup(slot + 1, 0, key), Some(slot));
        assert_eq!(server.fast_path_connection_id(slot), Some(sid));
        // Exercise prefetch helpers for unmarked, marked, and out-of-bounds slots.
        server.fast_path_prefetch_demux(key, 0, 0);
        server.fast_path_prefetch_demux(key, 0, slot + 1);
        server.fast_path_prefetch_demux(key, 0, 999);
        server.fast_path_prefetch_hot(slot);
        server.fast_path_prefetch_hot(999);
        // Unoccupied slots return None from `fast_path_slot_hot`.
        assert!(server.fast_path_slot_hot(slot + 1).is_none());

        let peer_wnd = hot0.peer_wnd_wire;
        let mut c_seq = hot0.rcv_nxt;
        let mut c_ack = hot0.snd_nxt;
        let mut c_ts = hot0.ts_recent.wrapping_add(1);

        // Turn 1: client sends 18-byte request; server replies with 24-byte reply at t = 10_000 us.
        let req1 = b"get key_0000000001";
        let pkt1 = build_client_segment(c_seq, c_ack, ACK | PSH, peer_wnd, Some((c_ts, 0)), req1);
        assert_eq!(
            server.fast_path_rx_accept(slot, 10_000, key, &pkt1),
            FastPathRxOutcome::FastData {
                slot,
                payload_offset: 32,
                payload_len: req1.len() as u16,
                retired_tx_slot: FAST_PATH_NONE_U16,
            }
        );
        c_seq = c_seq.wrapping_add(req1.len() as u32);
        let hot_after_rx1 = *server.fast_path_slot_hot(slot).unwrap();
        assert_eq!(hot_after_rx1.rcv_nxt, c_seq);
        assert_eq!(hot_after_rx1.ts_recent, c_ts);
        assert_ne!(hot_after_rx1.hot_flags & FAST_PATH_FLAG_ACK_PENDING, 0);

        let reply1 = b"val_00000000000000000001";
        let mut hdr_out = [0u8; 32];
        assert_eq!(
            server.fast_path_tx_reply(slot, 10_000, 10, reply1.len() as u16, 42, &mut hdr_out),
            FastPathTxOutcome::Fast {
                tcp_header_len: 32,
                neigh_id: 3,
                ipv4_dst_be: u32::from_ne_bytes(SERVER_IP.octets()) ^ u32::from_ne_bytes(SERVER_IP.octets()) ^ u32::from_ne_bytes(CLIENT_IP.octets()),
                replaced_tx_slot: FAST_PATH_NONE_U16,
            }
        );
        // Validate exact wire TCP header, options, and partial checksum seed.
        let wire_seg = finalize_partial_tcp_checksum(&hdr_out[..32], reply1);
        let parsed = wire::parse(server_to_client_ip(), &wire_seg).unwrap();
        assert_eq!(parsed.header.source_port, SERVER_PORT);
        assert_eq!(parsed.header.destination_port, CLIENT_PORT);
        assert_eq!(parsed.header.sequence, c_ack);
        assert_eq!(parsed.header.acknowledgment, c_seq);
        assert_eq!(parsed.header.flags, ACK | PSH);
        // RFC 9293 §3.8.6.2.2 SWS avoidance: req1 (18 B) < window_threshold (1448 B)
        // keeps the advertised right edge fixed (`(65536 - 18) >> 1 = 32759`).
        let local_shift = (hot0.hot_flags >> FAST_PATH_LOCAL_SCALE_SHIFT) & 0xF;
        let expected_wnd = hot0
            .rcv_wnd_wire
            .saturating_sub((req1.len() as u16) >> local_shift);
        assert_eq!(parsed.header.window, expected_wnd);
        let (ts_val, ts_ecr) = parsed.options.timestamps.unwrap();
        assert_eq!(ts_val, 10u32.wrapping_add(hot0.ts_offset));
        assert_eq!(ts_ecr, c_ts);
        assert_eq!(parsed.payload, reply1);

        c_ack = c_ack.wrapping_add(reply1.len() as u32);
        let hot_in_flight = *server.fast_path_slot_hot(slot).unwrap();
        assert!(hot_in_flight.has_flight());
        assert_eq!(hot_in_flight.tx_slot, 42);
        assert_eq!(hot_in_flight.hot_flags & FAST_PATH_FLAG_ACK_PENDING, 0);

        // Turn 2 arrives exactly 10 us later -> retires tx_slot 42 & records exact 10 us min_rtt_us!
        c_ts = c_ts.wrapping_add(1);
        let req2 = b"get key_0000000002";
        let pkt2 = build_client_segment(c_seq, c_ack, ACK | PSH, peer_wnd, Some((c_ts, ts_val)), req2);
        assert_eq!(
            server.fast_path_rx_accept(slot, 10_010, key, &pkt2),
            FastPathRxOutcome::FastData {
                slot,
                payload_offset: 32,
                payload_len: req2.len() as u16,
                retired_tx_slot: 42,
            }
        );
        c_seq = c_seq.wrapping_add(req2.len() as u32);

        let hot_after_rx2 = *server.fast_path_slot_hot(slot).unwrap();
        assert!(!hot_after_rx2.has_flight());
        assert_eq!(hot_after_rx2.tx_slot, FAST_PATH_NONE_U16);
        assert_eq!(hot_after_rx2.snd_una, c_ack);
        assert_eq!(hot_after_rx2.min_rtt_us, 10);
        assert_eq!(server.acknowledged(sid).unwrap(), reply1.len() as u64);

        // Sync to cold and verify exact wl1/wl2, 64-bit counters, and 10 us RACK min_rtt!
        let sync = server.fast_path_invalidate_slot(slot).unwrap();
        assert_eq!(sync.wl1, c_seq);
        assert_eq!(sync.wl2, c_ack);
        assert_eq!(sync.min_rtt_us, 10);
        assert!(sync.ack_pending);
        assert!(!server.fast_path_slot_hot(slot).unwrap().fast_ok());
        assert_eq!(server.acknowledged(sid).unwrap(), reply1.len() as u64);

        let info = server.transport_info(sid).unwrap();
        assert_eq!(info.min_rtt_us, Some(10));
        // Second invalidate is idempotent (already cold).
        assert_eq!(server.fast_path_invalidate_slot(slot), None);
    }

    #[test]
    fn fast_path_without_timestamps_emits_20b_header() {
        let (_client, mut server, _cid, sid, _now) = establish_pair(false, true);
        let slot = sid.index() as u32;
        let key = server_key();

        server.fast_path_set_egress(sid, 1, 1480);
        let hot0 = *server.fast_path_slot_hot(slot).unwrap();
        assert!(hot0.fast_ok());
        assert_eq!(hot0.hot_flags & FAST_PATH_FLAG_TIMESTAMPS, 0);
        assert_eq!(hot0.mss, 1460); // 1480 - 20 TCP

        let peer_wnd = hot0.peer_wnd_wire;
        let req = b"ping";
        let pkt = build_client_segment(hot0.rcv_nxt, hot0.snd_nxt, ACK | PSH, peer_wnd, None, req);
        assert_eq!(
            server.fast_path_rx_accept(slot, 5_000, key, &pkt),
            FastPathRxOutcome::FastData {
                slot,
                payload_offset: 20,
                payload_len: 4,
                retired_tx_slot: FAST_PATH_NONE_U16,
            }
        );

        let reply = b"pong!";
        let mut hdr_out = [0xAAu8; 32];
        assert_eq!(
            server.fast_path_tx_reply(slot, 5_005, 5, reply.len() as u16, 9, &mut hdr_out),
            FastPathTxOutcome::Fast {
                tcp_header_len: 20,
                neigh_id: 1,
                ipv4_dst_be: u32::from_ne_bytes(CLIENT_IP.octets()),
                replaced_tx_slot: FAST_PATH_NONE_U16,
            }
        );
        let wire_seg = finalize_partial_tcp_checksum(&hdr_out[..20], reply);
        let parsed = wire::parse(server_to_client_ip(), &wire_seg).unwrap();
        assert_eq!(parsed.options.timestamps, None);
        assert_eq!(parsed.header.flags, ACK | PSH);
        assert_eq!(parsed.payload, reply);
    }

    #[test]
    fn wl1_wl2_sync_rejects_stale_window_update_on_slow_path() {
        let (_client, mut server, _cid, sid, _now) = establish_pair(true, true);
        let slot = sid.index() as u32;
        let key = server_key();
        server.fast_path_set_egress(sid, 2, 1480);

        let hot0 = *server.fast_path_slot_hot(slot).unwrap();
        let peer_wnd = hot0.peer_wnd_wire;
        let req = b"advance-seq-16by";
        let ts = hot0.ts_recent.wrapping_add(1);
        let pkt = build_client_segment(hot0.rcv_nxt, hot0.snd_nxt, ACK | PSH, peer_wnd, Some((ts, 0)), req);
        assert!(matches!(
            server.fast_path_rx_accept(slot, 2_000, key, &pkt),
            FastPathRxOutcome::FastData { .. }
        ));

        let sync = server.fast_path_invalidate_slot(slot).unwrap();
        assert_eq!(sync.wl1, hot0.rcv_nxt.wrapping_add(req.len() as u32));
        assert_eq!(sync.wl2, hot0.snd_nxt);
        let orig_snd_wnd = server.slots[slot as usize]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_snd_wnd();

        // Feed a STALE segment (seq = old rcv_nxt < wl1) trying to shrink peer
        // window to 1: RFC 9293 §3.10.7.4 MUST ignore its window update!
        let stale = build_client_segment(
            hot0.rcv_nxt,
            sync.snd_una,
            ACK,
            1,
            Some((ts, 0)),
            &[],
        );
        server.input(2_100, client_to_server_ip(), &stale).unwrap();
        assert_eq!(
            server.slots[slot as usize]
                .as_ref()
                .unwrap()
                .connection
                .fast_path_test_snd_wnd(),
            orig_snd_wnd,
            "stale segment bypassed wl1/wl2 window admission"
        );

        // A fresh segment at seq == wl1, ack == wl2 updates snd_wnd cleanly.
        let fresh = build_client_segment(
            sync.rcv_nxt,
            sync.snd_una,
            ACK,
            1234,
            Some((ts.wrapping_add(1), 0)),
            &[],
        );
        server.input(2_200, client_to_server_ip(), &fresh).unwrap();
        let peer_scale = (hot0.hot_flags & FAST_PATH_PEER_SCALE_MASK) >> FAST_PATH_PEER_SCALE_SHIFT;
        let scaling = (hot0.hot_flags & FAST_PATH_FLAG_SCALING) != 0;
        let shift = if scaling { peer_scale } else { 0 };
        assert_eq!(
            server.slots[slot as usize]
                .as_ref()
                .unwrap()
                .connection
                .fast_path_test_snd_wnd(),
            1234u32 << shift
        );
    }

    #[test]
    fn four_gib_sequence_wrap_preserves_64bit_counters() {
        let (_client, mut server, _cid, sid, _now) = establish_pair(false, true);
        let slot = sid.index() as u32;
        let idx = slot as usize;
        let key = server_key();
        server.fast_path_set_egress(sid, 4, 1480);

        // Position both hot & cold frontiers right before the 4 GiB wrap boundary.
        let near_wrap = 0xFFFF_FFF0u32;
        {
            server.slots[idx]
                .as_mut()
                .unwrap()
                .connection
                .fast_path_test_reset_receive_start(Seq(near_wrap));
            let hot = &mut server.hot_fast_path[idx];
            hot.rcv_nxt = near_wrap;
            hot.snd_una = near_wrap;
            hot.snd_nxt = near_wrap;
            let meta = &mut server.fast_path_cold_meta[idx];
            meta.enter_rcv_nxt = near_wrap;
            meta.enter_snd_una = near_wrap;
        }
        let peer_wnd = server.hot_fast_path[idx].peer_wnd_wire;

        // RX 32 bytes: 0xFFFF_FFF0 -> 0x0000_0010 (wraps across 0!)
        let req1 = [b'R'; 32];
        let pkt1 = build_client_segment(near_wrap, near_wrap, ACK | PSH, peer_wnd, None, &req1);
        assert!(matches!(
            server.fast_path_rx_accept(slot, 3_000, key, &pkt1),
            FastPathRxOutcome::FastData { payload_len: 32, .. }
        ));
        assert_eq!(server.hot_fast_path[idx].rcv_nxt, 0x0000_0010);
        assert_eq!(server.fast_path_cold_meta[idx].rx_wrap_hi, 1u64 << 32);

        // TX 40 bytes: 0xFFFF_FFF0 -> 0x0000_0018 (wraps across 0!)
        let mut hdr = [0u8; 32];
        assert!(matches!(
            server.fast_path_tx_reply(slot, 3_005, 3, 40, 11, &mut hdr),
            FastPathTxOutcome::Fast { .. }
        ));
        assert_eq!(server.hot_fast_path[idx].snd_nxt, 0x0000_0018);

        // Pure ACK retires the wrapped 40-byte reply.
        let ack_pkt = build_client_segment(0x0000_0010, 0x0000_0018, ACK, peer_wnd, None, &[]);
        assert_eq!(
            server.fast_path_rx_accept(slot, 3_025, key, &ack_pkt),
            FastPathRxOutcome::FastPureAck {
                slot,
                retired_tx_slot: 11,
            }
        );
        assert_eq!(server.hot_fast_path[idx].snd_una, 0x0000_0018);
        assert_eq!(server.fast_path_cold_meta[idx].tx_wrap_hi, 1u64 << 32);
        assert_eq!(server.acknowledged(sid).unwrap(), 40);

        // Second turn post-wrap (16 B RX, 24 B TX + ACK).
        let req2 = [b'Q'; 16];
        let pkt2 = build_client_segment(0x0000_0010, 0x0000_0018, ACK | PSH, peer_wnd, None, &req2);
        assert!(matches!(
            server.fast_path_rx_accept(slot, 3_030, key, &pkt2),
            FastPathRxOutcome::FastData { payload_len: 16, .. }
        ));
        assert!(matches!(
            server.fast_path_tx_reply(slot, 3_035, 3, 24, 12, &mut hdr),
            FastPathTxOutcome::Fast { .. }
        ));
        let ack2 = build_client_segment(0x0000_0020, 0x0000_0030, ACK, peer_wnd, None, &[]);
        assert_eq!(
            server.fast_path_rx_accept(slot, 3_050, key, &ack2),
            FastPathRxOutcome::FastPureAck {
                slot,
                retired_tx_slot: 12,
            }
        );

        let sync = server.fast_path_invalidate_slot(slot).unwrap();
        assert_eq!(sync.rcv_nxt, 0x0000_0020);
        assert_eq!(sync.snd_una, 0x0000_0030);
        assert_eq!(server.acknowledged(sid).unwrap(), 64);
        let conn = &server.slots[idx].as_ref().unwrap().connection;
        assert_eq!(conn.acknowledged(), 64);
        assert_eq!(conn.fast_path_test_receive_next(), Seq(0x0000_0020));
        assert_eq!(conn.fast_path_test_received_counts(), (48, 48));
    }

    #[test]
    fn retire_evicted_slot_and_promote_timeout_retransmit_payload() {
        let (_client, mut server, _cid, sid, _now) = establish_pair(true, true);
        let slot = sid.index() as u32;
        let key = server_key();
        server.fast_path_set_egress(sid, 5, 1480);

        let hot0 = *server.fast_path_slot_hot(slot).unwrap();
        let peer_wnd = hot0.peer_wnd_wire;
        let ts = hot0.ts_recent.wrapping_add(1);

        // Complete Round 1 on the fast path first so `hot.snd_una` advances
        // past cold `Connection::snd_nxt` before Round 2 is evicted (tests B6!).
        let req0 = b"round-1-req";
        let pkt0 = build_client_segment(
            hot0.rcv_nxt,
            hot0.snd_nxt,
            ACK | PSH,
            peer_wnd,
            Some((ts, 0)),
            req0,
        );
        assert!(matches!(
            server.fast_path_rx_accept(slot, 9_000, key, &pkt0),
            FastPathRxOutcome::FastData { .. }
        ));
        let reply0 = b"round-1-reply";
        let mut hdr = [0u8; 32];
        assert!(matches!(
            server.fast_path_tx_reply(slot, 9_010, 9, reply0.len() as u16, 76, &mut hdr),
            FastPathTxOutcome::Fast { .. }
        ));

        // Round 2: retire Round 1 on fast path, then send Round 2 (64-byte payload)
        // and evict Round 2 while `HAS_FLIGHT` is set!
        let r2_rcv_start = hot0.rcv_nxt.wrapping_add(req0.len() as u32);
        let reply_seq = hot0.snd_nxt.wrapping_add(reply0.len() as u32);
        let req = b"req-payload";
        let pkt = build_client_segment(
            r2_rcv_start,
            reply_seq,
            ACK | PSH,
            peer_wnd,
            Some((ts.wrapping_add(1), 0)),
            req,
        );
        assert_eq!(
            server.fast_path_rx_accept(slot, 10_000, key, &pkt),
            FastPathRxOutcome::FastData {
                slot,
                payload_offset: 32,
                payload_len: req.len() as u16,
                retired_tx_slot: 76,
            }
        );

        let reply_payload = b"0123456789abcdef-fast-path-evicted-reply-payload-for-retransmit!";
        assert_eq!(reply_payload.len(), 64);
        assert!(matches!(
            server.fast_path_tx_reply(slot, 10_000, 10, reply_payload.len() as u16, 77, &mut hdr),
            FastPathTxOutcome::Fast { .. }
        ));
        assert!(server.fast_path_slot_hot(slot).unwrap().has_flight());

        // Evict Round 2 unacked reply from RpcRetxRing into cold SendBuffer, then promote timeout.
        assert!(server.fast_path_retire_evicted_slot(slot, reply_payload));
        let hot_evicted = *server.fast_path_slot_hot(slot).unwrap();
        assert!(!hot_evicted.fast_ok());
        assert!(!hot_evicted.has_flight());
        assert_eq!(hot_evicted.tx_slot, FAST_PATH_NONE_U16);

        assert!(server.fast_path_promote_timeout(slot, 15_000));
        let deadline = server.next_deadline().expect("loss/TLP timer must be armed");
        assert!(deadline >= 10_000);

        // Fire the timer past RTO (200 ms -> 300_000 us) and verify exact retransmission on wire!
        let fire_at = 300_000u64;
        server.on_timeout(fire_at, 16).unwrap();
        let retx_packets = drain_tx(&mut server, fire_at);
        assert!(
            !retx_packets.is_empty(),
            "expected retransmission/probe packet after promoted timeout"
        );
        let (_ip, raw) = &retx_packets[0];
        let seg = wire::parse_unchecked(server_to_client_ip(), raw).unwrap();
        assert_eq!(seg.header.sequence, reply_seq);
        assert_eq!(seg.payload, reply_payload);

        // Deliver peer cumulative ACK on the slow path -> retires the evicted flight.
        let rcv_next = r2_rcv_start.wrapping_add(req.len() as u32);
        let ack_end = reply_seq.wrapping_add(reply_payload.len() as u32);
        let total_acked_r2 = (reply0.len() + reply_payload.len()) as u64;
        let ack_pkt = build_client_segment(
            rcv_next,
            ack_end,
            ACK,
            peer_wnd,
            Some((ts.wrapping_add(10), 0)),
            &[],
        );
        server.input(fire_at + 100, client_to_server_ip(), &ack_pkt).unwrap();
        assert_eq!(server.acknowledged(sid).unwrap(), total_acked_r2);

        // If a TLP retransmitted probe fired (RFC 8985 §7.4.2), ntcp stays on
        // the slow path until an ACK past `tlp_end` resolves probe ambiguity.
        // One subsequent fresh slow-path turn clears it and re-arms RPC_FAST_OK.
        assert_eq!(server.write(sid, b"ok").unwrap(), 2);
        let post_tlp = drain_tx(&mut server, fire_at + 200);
        assert_eq!(post_tlp.len(), 1);
        let ack_post = build_client_segment(
            rcv_next,
            ack_end.wrapping_add(2),
            ACK,
            peer_wnd,
            Some((ts.wrapping_add(11), 0)),
            &[],
        );
        server.input(fire_at + 300, client_to_server_ip(), &ack_post).unwrap();
        assert_eq!(server.acknowledged(sid).unwrap(), total_acked_r2 + 2);
        assert!(
            server.fast_path_slot_hot(slot).unwrap().fast_ok(),
            "connection should cleanly re-enter RPC_FAST_OK once slow recovery completes"
        );

        // Round 3: send another fast reply, evict on incoming FIN+ACK -> must
        // cleanly retire Round 3 flight and transition to CloseWait!
        let r3_seq = ack_end.wrapping_add(2);
        let reply3 = b"round-3-final";
        assert!(matches!(
            server.fast_path_tx_reply(slot, (fire_at + 400) as u32, 300, reply3.len() as u16, 78, &mut hdr),
            FastPathTxOutcome::Fast { .. }
        ));
        assert!(server.fast_path_retire_evicted_slot(slot, reply3));
        let fin_ack = build_client_segment(
            rcv_next,
            r3_seq.wrapping_add(reply3.len() as u32),
            ACK | FIN,
            peer_wnd,
            Some((ts.wrapping_add(12), 0)),
            &[],
        );
        server.input(fire_at + 500, client_to_server_ip(), &fin_ack).unwrap();
        assert_eq!(server.state(sid).unwrap(), State::CloseWait);
        assert_eq!(
            server.acknowledged(sid).unwrap(),
            total_acked_r2 + 2 + reply3.len() as u64
        );
    }

    #[test]
    fn window_change_ooo_fin_paws_and_idle_restart_fallback_to_slow_path() {
        let (_client, mut server, _cid, sid, _now) = establish_pair(true, true);
        let slot = sid.index() as u32;
        let key = server_key();
        server.fast_path_set_egress(sid, 6, 1480);

        let hot0 = *server.fast_path_slot_hot(slot).unwrap();
        let peer_wnd = hot0.peer_wnd_wire;
        let ts = hot0.ts_recent.wrapping_add(5);

        // 1. PAWS failure (TSval < ts_recent) -> SlowPath.
        let paws_pkt = build_client_segment(
            hot0.rcv_nxt,
            hot0.snd_nxt,
            ACK | PSH,
            peer_wnd,
            Some((hot0.ts_recent.wrapping_sub(1), 0)),
            b"badts",
        );
        assert_eq!(server.fast_path_rx_accept(slot, 2_000, key, &paws_pkt), FastPathRxOutcome::SlowPath);

        // 2. Normal peer window jitter (>= mss, e.g. 64 -> 63 -> 128) MUST stay
        //    on the 1-CL fast path and update `pred_flags` + cold `snd_wnd` on sync.
        let peer_shift = (hot0.hot_flags >> FAST_PATH_PEER_SCALE_SHIFT) & 0xF;
        let min_fast_wnd = ((u32::from(hot0.mss) + (1u32 << peer_shift) - 1) >> peer_shift) as u16;
        let jitter_wnd = peer_wnd.saturating_sub(1).max(min_fast_wnd);
        let wnd_jitter_pkt = build_client_segment(
            hot0.rcv_nxt,
            hot0.snd_nxt,
            ACK,
            jitter_wnd,
            Some((ts, 0)),
            &[],
        );
        assert_eq!(
            server.fast_path_rx_accept(slot, 2_005, key, &wnd_jitter_pkt),
            FastPathRxOutcome::FastPureAck {
                slot,
                retired_tx_slot: FAST_PATH_NONE_U16,
            }
        );
        let grown_wnd = jitter_wnd.saturating_add(64);
        let wnd_grow_pkt = build_client_segment(
            hot0.rcv_nxt,
            hot0.snd_nxt,
            ACK,
            grown_wnd,
            Some((ts.wrapping_add(1), 0)),
            &[],
        );
        assert_eq!(
            server.fast_path_rx_accept(slot, 2_008, key, &wnd_grow_pkt),
            FastPathRxOutcome::FastPureAck {
                slot,
                retired_tx_slot: FAST_PATH_NONE_U16,
            }
        );
        let hot_after_grow = *server.fast_path_slot_hot(slot).unwrap();
        assert!(hot_after_grow.fast_ok());
        assert_eq!(hot_after_grow.peer_wnd_wire, grown_wnd);

        // 2b. Zero / sub-MSS window shrink -> SlowPath; cold input updates snd_wnd
        //     and leaves `fast_ok() == false` until window reopens >= mss.
        let zero_wnd_pkt = build_client_segment(
            hot0.rcv_nxt,
            hot0.snd_nxt,
            ACK,
            0,
            Some((ts.wrapping_add(2), 0)),
            &[],
        );
        assert_eq!(
            server.fast_path_rx_accept(slot, 2_010, key, &zero_wnd_pkt),
            FastPathRxOutcome::SlowPath
        );
        server.input(2_010, client_to_server_ip(), &zero_wnd_pkt).unwrap();
        assert!(!server.fast_path_slot_hot(slot).unwrap().fast_ok());
        // Reopen peer window >= mss -> cleanly re-arms RPC_FAST_OK!
        let new_wnd = grown_wnd;
        let reopen_pkt = build_client_segment(
            hot0.rcv_nxt,
            hot0.snd_nxt,
            ACK,
            new_wnd,
            Some((ts.wrapping_add(3), 0)),
            &[],
        );
        server.input(2_015, client_to_server_ip(), &reopen_pkt).unwrap();
        let hot_rearmed = *server.fast_path_slot_hot(slot).unwrap();
        assert!(hot_rearmed.fast_ok());
        assert_eq!(hot_rearmed.peer_wnd_wire, new_wnd);
        assert_eq!(
            server.slots[slot as usize]
                .as_ref()
                .unwrap()
                .connection
                .fast_path_test_snd_wnd(),
            u32::from(new_wnd) << peer_shift
        );

        // 3. RFC 5681 idle-restart: idle >= RTO -> rpc_tx_reply returns SlowPath.
        let mut hdr = [0u8; 32];
        let idle_now = hot_rearmed
            .last_tx_us
            .wrapping_add(u32::from(hot_rearmed.rto_16us) * 16 + 16);
        assert_eq!(
            server.fast_path_tx_reply(slot, idle_now, 500, 16, 1, &mut hdr),
            FastPathTxOutcome::SlowPath
        );
        // Zero-length or >MSS reply -> SlowPath.
        assert_eq!(
            server.fast_path_tx_reply(slot, 2_020, 2, 0, 1, &mut hdr),
            FastPathTxOutcome::SlowPath
        );
        assert_eq!(
            server.fast_path_tx_reply(slot, 2_020, 2, hot_rearmed.mss + 1, 1, &mut hdr),
            FastPathTxOutcome::SlowPath
        );

        // 4. Back-to-back unacked data (ACK_DELAYED) -> 2nd packet returns SlowPath.
        let d1 = build_client_segment(
            hot_rearmed.rcv_nxt,
            hot_rearmed.snd_nxt,
            ACK | PSH,
            new_wnd,
            Some((ts.wrapping_add(4), 0)),
            b"first",
        );
        assert!(matches!(
            server.fast_path_rx_accept(slot, 2_020, key, &d1),
            FastPathRxOutcome::FastData { payload_len: 5, .. }
        ));
        let d2 = build_client_segment(
            hot_rearmed.rcv_nxt.wrapping_add(5),
            hot_rearmed.snd_nxt,
            ACK | PSH,
            new_wnd,
            Some((ts.wrapping_add(5), 0)),
            b"second",
        );
        assert_eq!(server.fast_path_rx_accept(slot, 2_025, key, &d2), FastPathRxOutcome::SlowPath);

        // 5. Out-of-order segment -> SlowPath; cold input queues OOO cleanly.
        let cur_rcv = server.fast_path_slot_hot(slot).unwrap().rcv_nxt;
        let ooo = build_client_segment(
            cur_rcv.wrapping_add(100),
            hot_rearmed.snd_nxt,
            ACK | PSH,
            new_wnd,
            Some((ts.wrapping_add(6), 0)),
            b"ooo-data",
        );
        assert_eq!(server.fast_path_rx_accept(slot, 2_030, key, &ooo), FastPathRxOutcome::SlowPath);
        server.input(2_030, client_to_server_ip(), &ooo).unwrap();
        assert!(!server.fast_path_slot_hot(slot).unwrap().fast_ok());

        // 6. FIN segment on a clean fast connection -> SlowPath; cold input enters CloseWait.
        let (_c2, mut s2, _cid2, sid2, _now2) = establish_pair(true, true);
        let slot2 = sid2.index() as u32;
        s2.fast_path_set_egress(sid2, 7, 1480);
        let h2 = *s2.fast_path_slot_hot(slot2).unwrap();
        let w2 = h2.peer_wnd_wire;
        let fin_pkt = build_client_segment(
            h2.rcv_nxt,
            h2.snd_nxt,
            ACK | FIN,
            w2,
            Some((h2.ts_recent.wrapping_add(1), 0)),
            &[],
        );
        assert_eq!(s2.fast_path_rx_accept(slot2, 2_100, key, &fin_pkt), FastPathRxOutcome::SlowPath);
        s2.input(2_100, client_to_server_ip(), &fin_pkt).unwrap();
        assert_eq!(s2.state(sid2).unwrap(), State::CloseWait);
        assert!(!s2.fast_path_slot_hot(slot2).unwrap().fast_ok());
    }

    #[test]
    fn invalidate_fast_all_and_dscp_ttl_change_clear_egress() {
        let (_client, mut server, _cid, sid, _now) = establish_pair(true, true);
        let slot = sid.index() as u32;

        server.fast_path_set_egress(sid, 10, 1480);
        assert!(server.fast_path_slot_hot(slot).unwrap().fast_ok());

        server.fast_path_invalidate_all();
        assert!(!server.fast_path_slot_hot(slot).unwrap().fast_ok());
        assert_eq!(server.fast_path_slot_hot(slot).unwrap().neigh_id, FAST_PATH_NONE_U16);

        // Re-arm and verify DSCP change drops cached egress.
        server.fast_path_set_egress(sid, 11, 1480);
        assert!(server.fast_path_slot_hot(slot).unwrap().fast_ok());
        server.set_dscp(sid, 46).unwrap();
        assert!(!server.fast_path_slot_hot(slot).unwrap().fast_ok());
        assert_eq!(server.fast_path_slot_hot(slot).unwrap().neigh_id, FAST_PATH_NONE_U16);

        // Re-arm and verify hop_limit (TTL) change drops cached egress.
        server.fast_path_set_egress(sid, 12, 1480);
        assert!(server.fast_path_slot_hot(slot).unwrap().fast_ok());
        server.set_hop_limit(sid, 32).unwrap();
        assert!(!server.fast_path_slot_hot(slot).unwrap().fast_ok());
        assert_eq!(server.fast_path_slot_hot(slot).unwrap().neigh_id, FAST_PATH_NONE_U16);
    }

    #[test]
    fn ping_pong_regraduation_after_slow_fallback_and_set_nagle() {
        let (_client, mut server, _cid, sid, _now) = establish_pair(true, true);
        let slot = sid.index() as u32;
        let key = server_key();

        // 1. Arm egress, then call `set_nagle(sid, false)` (as `owner.rs` does
        //    right after `accept()`): connection must remain/re-arm `FAST_PATH_OK`.
        server.fast_path_set_egress(sid, 8, 1480);
        assert!(server.fast_path_slot_hot(slot).unwrap().fast_ok());
        server.set_nagle(sid, false).unwrap();
        assert!(
            server.fast_path_slot_hot(slot).unwrap().fast_ok(),
            "set_nagle must re-arm RPC_FAST_OK on a clean connection"
        );

        let hot0 = *server.fast_path_slot_hot(slot).unwrap();
        let peer_wnd = hot0.peer_wnd_wire;
        let mut c_seq = hot0.rcv_nxt;
        let mut c_ack = hot0.snd_nxt;
        let mut c_ts = hot0.ts_recent.wrapping_add(1);

        // 2. Simulate a slow-path ping-pong RPC request (e.g. arriving before
        //    `FAST_PATH_OK` is armed, or delivered via cold `input` + `read()`).
        let new_wnd = peer_wnd.saturating_sub(1).max(32);
        let req1 = b"slow-path-req-18by";
        let pkt1 = build_client_segment(c_seq, c_ack, ACK | PSH, new_wnd, Some((c_ts, 0)), req1);
        server.input(10_000, client_to_server_ip(), &pkt1).unwrap();
        c_seq = c_seq.wrapping_add(req1.len() as u32);
        // While unread request data sits in `receive`, connection stays cold.
        assert!(!server.fast_path_slot_hot(slot).unwrap().fast_ok());

        // App drains the request via slow `read()` -> MUST immediately re-arm
        // `FAST_PATH_OK` with `FAST_PATH_FLAG_ACK_PENDING | FAST_PATH_FLAG_ACK_DELAYED`
        // (and NOT leave a standalone pure ACK queued in `output`)!
        let mut read_buf = [0u8; 64];
        let n = server.read(sid, &mut read_buf).unwrap();
        assert_eq!(&read_buf[..n], req1);
        let hot_rearmed = *server.fast_path_slot_hot(slot).unwrap();
        assert!(
            hot_rearmed.fast_ok(),
            "ping-pong read() must immediately re-arm RPC_FAST_OK"
        );
        assert_ne!(hot_rearmed.hot_flags & FAST_PATH_FLAG_ACK_PENDING, 0);
        assert_ne!(hot_rearmed.hot_flags & FAST_PATH_FLAG_ACK_DELAYED, 0);
        assert_eq!(hot_rearmed.peer_wnd_wire, new_wnd);
        assert!(
            !server.has_pending_output(),
            "fast-armed delayed ACK must not trigger a slow pure-ACK poll before reply"
        );

        // App immediately replies on the 1-CL fast path -> piggybacks ACK and
        // clears `ACK_PENDING | ACK_DELAYED`!
        let reply1 = b"fast-reply-piggyback-ack";
        let mut hdr = [0u8; 32];
        assert_eq!(
            server.fast_path_tx_reply(slot, 10_010, 10, reply1.len() as u16, 55, &mut hdr),
            FastPathTxOutcome::Fast {
                tcp_header_len: 32,
                neigh_id: 8,
                ipv4_dst_be: u32::from_ne_bytes(CLIENT_IP.octets()),
                replaced_tx_slot: FAST_PATH_NONE_U16,
            }
        );
        let wire_seg = finalize_partial_tcp_checksum(&hdr[..32], reply1);
        let parsed = wire::parse(server_to_client_ip(), &wire_seg).unwrap();
        assert_eq!(parsed.header.acknowledgment, c_seq);
        assert_eq!(parsed.payload, reply1);
        c_ack = c_ack.wrapping_add(reply1.len() as u32);

        // Passing the old 40 ms delayed-ACK deadline via `on_timeout` must clear
        // the stale cold deadline WITHOUT kicking the slot off `FAST_PATH_OK` or
        // disturbing `HAS_FLIGHT`!
        server.on_timeout(60_000, 16).unwrap();
        let hot_after_timer = *server.fast_path_slot_hot(slot).unwrap();
        assert!(hot_after_timer.fast_ok());
        assert!(hot_after_timer.has_flight());
        assert_eq!(hot_after_timer.tx_slot, 55);

        // Next request with 1-unit peer window jitter (e.g. 64 <-> 63) still
        // hits the 1-CL fast path and retires `tx_slot = 55`!
        c_ts = c_ts.wrapping_add(1);
        let jitter_wnd2 = new_wnd.saturating_add(1);
        let req2 = b"fast-path-req-next";
        let pkt2 = build_client_segment(
            c_seq,
            c_ack,
            ACK | PSH,
            jitter_wnd2,
            Some((c_ts, 0)),
            req2,
        );
        assert_eq!(
            server.fast_path_rx_accept(slot, 60_020, key, &pkt2),
            FastPathRxOutcome::FastData {
                slot,
                payload_offset: 32,
                payload_len: req2.len() as u16,
                retired_tx_slot: 55,
            }
        );
        assert_eq!(
            server.fast_path_slot_hot(slot).unwrap().peer_wnd_wire,
            jitter_wnd2
        );
        c_seq = c_seq.wrapping_add(req2.len() as u32);

        // 3. Verify delayed-ACK safety timer: if a slow-re-armed request with
        //    `ACK_PENDING` is NOT replied to within `delayed_ack_us` (40 ms),
        //    `on_timeout` promotes to cold and emits the delayed pure ACK.
        let req3 = b"unreplied-req";
        let pkt3 = build_client_segment(
            c_seq,
            c_ack,
            ACK | PSH,
            new_wnd,
            Some((c_ts.wrapping_add(1), 0)),
            req3,
        );
        // Back-to-back unacked data goes to slow path, then drain via read():
        assert_eq!(server.fast_path_rx_accept(slot, 60_030, key, &pkt3), FastPathRxOutcome::SlowPath);
        server.input(60_030, client_to_server_ip(), &pkt3).unwrap();
        c_seq = c_seq.wrapping_add(req3.len() as u32);
        // That 2nd segment triggered an immediate ACK; drain it cleanly first.
        let ack_pkts = drain_tx(&mut server, 60_030);
        assert_eq!(ack_pkts.len(), 1);
        let n3 = server.read(sid, &mut read_buf).unwrap();
        assert_eq!(&read_buf[..n3], req3);

        // Now deliver ONE slow-path request (window bump) + read() -> re-armed
        // with delayed ACK timer, and do NOT reply before 40 ms elapses.
        let wnd4 = new_wnd.saturating_add(1);
        let req4 = b"delayed-ack-only";
        let pkt4 = build_client_segment(
            c_seq,
            c_ack,
            ACK | PSH,
            wnd4,
            Some((c_ts.wrapping_add(2), 0)),
            req4,
        );
        server.input(70_000, client_to_server_ip(), &pkt4).unwrap();
        c_seq = c_seq.wrapping_add(req4.len() as u32);
        let n4 = server.read(sid, &mut read_buf).unwrap();
        assert_eq!(&read_buf[..n4], req4);
        assert!(server.fast_path_slot_hot(slot).unwrap().fast_ok());
        assert_ne!(server.fast_path_slot_hot(slot).unwrap().hot_flags & FAST_PATH_FLAG_ACK_PENDING, 0);

        server.on_timeout(120_000, 16).unwrap();
        let delayed_ack_pkts = drain_tx(&mut server, 120_000);
        assert_eq!(delayed_ack_pkts.len(), 1, "unreplied fast-armed request must fire delayed ACK");
        let ack_seg = wire::parse_unchecked(server_to_client_ip(), &delayed_ack_pkts[0].1).unwrap();
        assert_eq!(ack_seg.header.acknowledgment, c_seq);
        assert!(ack_seg.payload.is_empty());
    }

    #[test]
    fn promoted_flight_matches_ordinary_tlp_and_rto_deadlines_after_long_fast_run() {
        // Use peer_max_ack_delay_us = 40 ms (< rto_min_us = 200 ms) so TLP PTO
        // (~40 ms) and RTO (200 ms) are distinct and both verified to the tick.
        let mut s_cfg = fast_path_endpoint_config(true, true);
        s_cfg.connection.peer_max_ack_delay_us = 40_000;
        let (_client, mut server, _cid, sid, _now) =
            establish_pair_with_cfg(fast_path_endpoint_config(true, false), s_cfg);
        let slot = sid.index() as u32;
        let key = server_key();
        server.fast_path_set_egress(sid, 1, 1480);
        assert_eq!(server.fast_path_default_min_pto_us(), 2_000);

        let hot0 = *server.fast_path_slot_hot(slot).unwrap();
        let peer_wnd = hot0.peer_wnd_wire;
        let mut c_seq = hot0.rcv_nxt;
        let mut c_ack = hot0.snd_nxt;
        let mut c_ts = hot0.ts_recent.wrapping_add(1);
        let mut hdr = [0u8; 32];

        // Advance wall clock by 20 seconds across fast-path rounds so cold
        // `Connection::now` would be 20s stale if `fast_path_sync_from_hot` failed to
        // advance it! (Step every 100ms < 200ms RTO, 200 us RTT.)
        let mut t = 2_000u64;
        for i in 0..200u32 {
            let req = b"ping";
            let pkt = build_client_segment(
                c_seq,
                c_ack,
                ACK | PSH,
                peer_wnd,
                Some((c_ts, 0)),
                req,
            );
            assert!(matches!(
                server.fast_path_rx_accept(slot, t as u32, key, &pkt),
                FastPathRxOutcome::FastData { .. }
            ));
            c_seq = c_seq.wrapping_add(req.len() as u32);
            c_ts = c_ts.wrapping_add(1);

            let reply = b"pong";
            assert!(matches!(
                server.fast_path_tx_reply(slot, t as u32, (t / 1000) as u32, reply.len() as u16, (i % 64) as u16, &mut hdr),
                FastPathTxOutcome::Fast { .. }
            ));
            c_ack = c_ack.wrapping_add(reply.len() as u32);

            // Ack reply 200 us later via pure ACK so RTT converges to 200 us.
            t += 200;
            let ack = build_client_segment(c_seq, c_ack, ACK, peer_wnd, Some((c_ts, 0)), &[]);
            assert!(matches!(
                server.fast_path_rx_accept(slot, t as u32, key, &ack),
                FastPathRxOutcome::FastPureAck { .. }
            ));
            c_ts = c_ts.wrapping_add(1);
            t += 99_800;
        }
        assert!(t > 20_000_000);

        // Send a reply at `t_tx` (~20 s), advance Endpoint clock to `t_tx + 1 ms`,
        // and evict the flight via `fast_path_retire_evicted_slot` WITHOUT calling
        // `fast_path_promote_timeout` (exact RpcRetxRing eviction scenario!).
        let t_tx = t;
        let reply = b"evicted-after-20s-fast-run";
        assert!(matches!(
            server.fast_path_tx_reply(slot, t_tx as u32, (t_tx / 1000) as u32, reply.len() as u16, 7, &mut hdr),
            FastPathTxOutcome::Fast { .. }
        ));
        let expected_pto = u64::from(server.fast_path_effective_pto_us(slot));
        assert!(
            expected_pto >= 40_000 && expected_pto <= 41_000,
            "expected single-flight PTO ~40.4ms, got {expected_pto} us"
        );

        server.on_timeout(t_tx + 1_000, 16).unwrap();
        assert!(server.fast_path_retire_evicted_slot(slot, reply));

        let (tlp_dl, rto_dl) = server.slots[slot as usize]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_loss_deadlines();
        assert_eq!(
            tlp_dl,
            Some(t_tx + expected_pto),
            "TLP deadline must anchor to last_tx_instant + PTO, not stale pre-graduation now"
        );
        assert_eq!(rto_dl, Some(t_tx + 200_000));

        // Advancing 5 ms later must emit ZERO spurious TLP probes or RTO timeouts!
        server.on_timeout(t_tx + 5_000, 16).unwrap();
        assert!(drain_tx(&mut server, t_tx + 5_000).is_empty());
        assert_eq!(server.loss_counters().loss_probes, 0);
        assert_eq!(server.loss_counters().timeouts, 0);

        // Calling `fast_path_promote_timeout` must NOT push the anchored TLP deadline forward.
        assert!(server.fast_path_promote_timeout(slot, t_tx + 5_000));
        let (tlp_after_promote, rto_after_promote) = server.slots[slot as usize]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_loss_deadlines();
        assert_eq!(tlp_after_promote, tlp_dl);
        assert_eq!(rto_after_promote, rto_dl);

        // At exact `t_tx + expected_pto`, real TLP fires once (retransmitting `reply`).
        let t_tlp = t_tx + expected_pto;
        server.on_timeout(t_tlp, 16).unwrap();
        let tlp_pkts = drain_tx(&mut server, t_tlp);
        assert_eq!(tlp_pkts.len(), 1);
        assert_eq!(server.loss_counters().loss_probes, 1);
        assert_eq!(server.loss_counters().timeouts, 0);

        // Deliver cumulative ACK + 2-byte post-TLP fresh turn -> cleanly re-graduates.
        c_ack = c_ack.wrapping_add(reply.len() as u32);
        let ack_pkt = build_client_segment(c_seq, c_ack, ACK, peer_wnd, Some((c_ts, 0)), &[]);
        server.input(t_tlp + 200, client_to_server_ip(), &ack_pkt).unwrap();
        server.write(sid, b"ok").unwrap();
        let post = drain_tx(&mut server, t_tlp + 300);
        assert_eq!(post.len(), 1);
        c_ack = c_ack.wrapping_add(2);
        let ack_post =
            build_client_segment(c_seq, c_ack, ACK, peer_wnd, Some((c_ts.wrapping_add(1), 0)), &[]);
        server.input(t_tlp + 500, client_to_server_ip(), &ack_post).unwrap();
        assert!(server.fast_path_slot_hot(slot).unwrap().fast_ok());
    }

    #[test]
    fn adaptive_ack_quick_budget_runs_in_place_on_pipelined_fast_path() {
        let mut s_cfg = fast_path_endpoint_config(true, true);
        s_cfg.connection.adaptive_ack = true;
        s_cfg.connection.delayed_ack_us = 40_000;
        let (mut client, mut server, cid, sid, mut now) =
            establish_pair_with_cfg(fast_path_endpoint_config(true, false), s_cfg);
        let slot = sid.index() as u32;

        // Fresh established connection with `adaptive_ack = true` graduates
        // immediately onto `FAST_PATH_OK` with `!ATO_AT_FLOOR` so unidirectional
        // TX streams do not wait for peer RX, while first fast RX initializes
        // `ack_quick` in-place.
        server.fast_path_set_egress(sid, 2, 1480);
        assert!(
            server.fast_path_slot_hot(slot).unwrap().fast_ok(),
            "established adaptive_ack connection must graduate immediately"
        );
        assert_eq!(
            server.fast_path_slot_hot(slot).unwrap().hot_flags & FAST_PATH_FLAG_ATO_AT_FLOOR,
            0
        );

        let peer_v4 = match server.tuple(sid).unwrap().remote.ip() {
            core::net::IpAddr::V4(v4) => u32::from_ne_bytes(v4.octets()),
            _ => unreachable!(),
        };
        let wire_ports = server.fast_path_slot_hot(slot).unwrap().wire_ports;
        let key = FastPathDemuxKey {
            peer_ipv4_be: peer_v4,
            wire_ports,
        };

        // Run interactive ping-pong turns on the pipelined fast path until `ack_quick == 0`
        // and `FAST_PATH_FLAG_ATO_AT_FLOOR` latches.
        let mut buf = [0u8; 64];
        let mut saw_quick_ack = false;
        for round in 0..24u32 {
            assert_eq!(client.write(cid, b"req").unwrap(), 3);
            now += 100;
            let pkts = drain_tx(&mut client, now);
            assert_eq!(pkts.len(), 1);
            let (_, pkt) = &pkts[0];
            if round == 0 {
                // Non-pipelined legacy `fast_path_rx_accept` still defers `!ack_engine_initialized`.
                assert!(matches!(
                    server.fast_path_rx_accept(slot, now as u32, key, pkt),
                    FastPathRxOutcome::SlowPath
                ));
            }
            let outcome = server.fast_path_rx_accept_pipelined(slot, now as u32, key, pkt);
            match outcome {
                FastPathPipeRxOutcome::FastData {
                    need_immediate_ack, ..
                } => {
                    let quick = server.slots[slot as usize]
                        .as_ref()
                        .unwrap()
                        .connection
                        .fast_path_test_ack_quick();
                    if round == 0 {
                        assert!(quick > 0, "first segment must initialize ack_quick budget");
                        assert!(need_immediate_ack, "first segment must request quick ACK");
                        saw_quick_ack = true;
                    }
                }
                other => panic!("round {round}: expected FastData, got {other:?}"),
            }

            // Reply immediately on the pipelined fast path (decrements `ack_quick` & sets interactive).
            now += 100;
            let mut tcp_hdr = [0u8; 32];
            let prepared = server
                .fast_path_tx_reply_prepare_pipelined(
                    slot,
                    now as u32,
                    (now / 1_000) as u32,
                    3,
                    0,
                    0,
                    &mut tcp_hdr,
                )
                .unwrap();
            let hdr_len = usize::from(prepared.tcp_header_len);
            let mut seg = alloc::vec::Vec::with_capacity(hdr_len + 3);
            seg.extend_from_slice(&tcp_hdr[..hdr_len]);
            seg.extend_from_slice(b"rsp");
            seg[16] = 0;
            seg[17] = 0;
            let ip = server_to_client_ip();
            let full = wire::checksum(ip, &seg).unwrap();
            seg[16..18].copy_from_slice(&full.to_be_bytes());
            let _ = server.fast_path_tx_reply_commit_pipelined(prepared);
            client.input(now, ip, &seg).unwrap();
            assert_eq!(client.read(cid, &mut buf).unwrap(), 3);

            if (server.fast_path_slot_hot(slot).unwrap().hot_flags & FAST_PATH_FLAG_ATO_AT_FLOOR) != 0
            {
                assert_eq!(
                    server.slots[slot as usize]
                        .as_ref()
                        .unwrap()
                        .connection
                        .fast_path_test_ack_quick(),
                    0
                );
                break;
            }
        }
        assert!(saw_quick_ack);
        assert!(
            server.fast_path_slot_hot(slot).unwrap().fast_ok(),
            "connection must stay FAST_PATH_OK across adaptive_ack quick phase"
        );
        assert_ne!(
            server.fast_path_slot_hot(slot).unwrap().hot_flags & FAST_PATH_FLAG_ATO_AT_FLOOR,
            0,
            "ATO_AT_FLOOR must latch once ack_quick drains to 0"
        );
    }

    #[test]
    fn min_rtt_sliding_window_ages_out_across_long_fast_path_run() {
        let mut s_cfg = fast_path_endpoint_config(true, true);
        s_cfg.connection.rto_min_us = 1_000_000;
        let (_client, mut server, _cid, sid, _now) =
            establish_pair_with_cfg(fast_path_endpoint_config(true, false), s_cfg);
        let slot = sid.index() as u32;
        let key = server_key();
        server.fast_path_set_egress(sid, 1, 1480);

        let hot0 = *server.fast_path_slot_hot(slot).unwrap();
        let peer_wnd = hot0.peer_wnd_wire;
        let mut c_seq = hot0.rcv_nxt;
        let mut c_ack = hot0.snd_nxt;
        let mut c_ts = hot0.ts_recent.wrapping_add(1);
        let mut hdr = [0u8; 32];

        // Phase 1 (t = 1s): observe a fast 20 us RTT on the fast path.
        let mut t = 1_000_000u64;
        let pkt = build_client_segment(c_seq, c_ack, ACK | PSH, peer_wnd, Some((c_ts, 0)), b"a");
        assert!(matches!(
            server.fast_path_rx_accept(slot, t as u32, key, &pkt),
            FastPathRxOutcome::FastData { .. }
        ));
        c_seq = c_seq.wrapping_add(1);
        c_ts = c_ts.wrapping_add(1);
        assert!(matches!(
            server.fast_path_tx_reply(slot, t as u32, (t / 1000) as u32, 1, 1, &mut hdr),
            FastPathTxOutcome::Fast { .. }
        ));
        c_ack = c_ack.wrapping_add(1);
        t += 20;
        let ack = build_client_segment(c_seq, c_ack, ACK, peer_wnd, Some((c_ts, 0)), &[]);
        assert!(matches!(
            server.fast_path_rx_accept(slot, t as u32, key, &ack),
            FastPathRxOutcome::FastPureAck { .. }
        ));
        c_ts = c_ts.wrapping_add(1);
        assert_eq!(server.fast_path_slot_hot(slot).unwrap().min_rtt_us, 20);

        // Phase 2: path migrates to 500 us RTT and stays on the fast path for
        // 450 seconds (> 300s..400s RACK sliding window). Step by 0.5s (< 1s RTO).
        for step in 0..900u32 {
            t += 500_000;
            let req = build_client_segment(
                c_seq,
                c_ack,
                ACK | PSH,
                peer_wnd,
                Some((c_ts, 0)),
                b"m",
            );
            assert!(matches!(
                server.fast_path_rx_accept(slot, t as u32, key, &req),
                FastPathRxOutcome::FastData { .. }
            ));
            c_seq = c_seq.wrapping_add(1);
            c_ts = c_ts.wrapping_add(1);
            assert!(matches!(
                server.fast_path_tx_reply(slot, t as u32, (t / 1000) as u32, 1, (step % 64) as u16, &mut hdr),
                FastPathTxOutcome::Fast { .. }
            ));
            c_ack = c_ack.wrapping_add(1);
            t += 500;
            let ack = build_client_segment(c_seq, c_ack, ACK, peer_wnd, Some((c_ts, 0)), &[]);
            assert!(matches!(
                server.fast_path_rx_accept(slot, t as u32, key, &ack),
                FastPathRxOutcome::FastPureAck { .. }
            ));
            c_ts = c_ts.wrapping_add(1);
        }

        // Sync to cold and verify the ancient 20 us minimum expired cleanly!
        server.on_timeout(t, 16).unwrap();
        server.fast_path_invalidate_slot(slot).unwrap();
        assert_eq!(
            server.transport_info(sid).unwrap().min_rtt_us,
            Some(500),
            "20 us min_rtt must expire from Rack's 300s sliding window across long fast runs"
        );
    }

    #[test]
    fn memory_pressure_invalidates_fast_path_and_blocks_rearm_until_cleared() {
        let mut s_cfg = fast_path_endpoint_config(true, true);
        s_cfg.max_buffer_bytes = 64 * 1024;
        s_cfg.buffer_pressure_bytes = Some(16 * 1024);
        s_cfg.buffer_low_bytes = Some(8 * 1024);
        let c_cfg = fast_path_endpoint_config(true, false);

        let mut server =
            Endpoint::for_local_address(s_cfg, [0x51; 32], 1_000, IpAddr::V4(SERVER_IP)).unwrap();
        let mut client =
            Endpoint::for_local_address(c_cfg, [0x52; 32], 1_000, IpAddr::V4(CLIENT_IP)).unwrap();
        let listener = server
            .listen(SocketAddr::new(IpAddr::V4(SERVER_IP), SERVER_PORT), 4)
            .unwrap();

        let mut now = 1_000u64;
        let establish_one = |client: &mut Endpoint, server: &mut Endpoint, cport: u16, now: &mut u64| {
            let cid = client
                .connect(
                    *now,
                    SocketAddr::new(IpAddr::V4(CLIENT_IP), cport),
                    SocketAddr::new(IpAddr::V4(SERVER_IP), SERVER_PORT),
                )
                .unwrap();
            let mut sid = None;
            for _ in 0..8 {
                for (ip, pkt) in drain_tx(client, *now) {
                    server.input(*now, ip, &pkt).unwrap();
                }
                if sid.is_none() {
                    sid = server.accept(listener).ok();
                }
                *now += 100;
                for (ip, mut seg) in drain_tx(server, *now) {
                    seg[16] = 0;
                    seg[17] = 0;
                    let full = wire::checksum(ip, &seg).unwrap();
                    seg[16..18].copy_from_slice(&full.to_be_bytes());
                    client.input(*now, ip, &seg).unwrap();
                }
                *now += 100;
                if sid.is_some()
                    && server.state(sid.unwrap()).unwrap() == State::Established
                    && client.state(cid).unwrap() == State::Established
                {
                    break;
                }
            }
            (cid, sid.unwrap())
        };

        let (_cid_a, sid_a) = establish_one(&mut client, &mut server, CLIENT_PORT, &mut now);
        let (cid_b, sid_b) = establish_one(&mut client, &mut server, CLIENT_PORT + 1, &mut now);
        let slot_a = sid_a.index() as u32;

        // Graduate connection A onto RPC_FAST_OK while outside memory pressure.
        server.fast_path_set_egress(sid_a, 1, 1480);
        assert!(server.fast_path_slot_hot(slot_a).unwrap().fast_ok());
        assert!(!server.memory_pressure());

        // Write 24 KiB on connection B to push the endpoint over its 16 KiB
        // memory-pressure threshold.
        let big = vec![0x5a; 24 * 1024];
        assert_eq!(server.write(sid_b, &big).unwrap(), big.len());
        assert!(server.memory_pressure());
        assert!(
            !server.fast_path_slot_hot(slot_a).unwrap().fast_ok(),
            "entering memory pressure must immediately evict active fast-path slots"
        );

        // Attempting to re-arm while still under memory pressure must be rejected.
        server.fast_path_set_egress(sid_a, 1, 1480);
        assert!(!server.fast_path_slot_hot(slot_a).unwrap().fast_ok());

        // Drain & acknowledge connection B so buffer usage drops below low watermark.
        now += 100;
        let mut read_buf = vec![0u8; 32 * 1024];
        for _ in 0..8 {
            for (ip, mut seg) in drain_tx(&mut server, now) {
                seg[16] = 0;
                seg[17] = 0;
                let full = wire::checksum(ip, &seg).unwrap();
                seg[16..18].copy_from_slice(&full.to_be_bytes());
                client.input(now, ip, &seg).unwrap();
            }
            let _ = client.read(cid_b, &mut read_buf);
            now += 100;
            for (ip, pkt) in drain_tx(&mut client, now) {
                server.input(now, ip, &pkt).unwrap();
            }
            if !server.memory_pressure() {
                break;
            }
        }
        assert!(!server.memory_pressure());
        server.fast_path_set_egress(sid_a, 1, 1480);
        assert!(
            server.fast_path_slot_hot(slot_a).unwrap().fast_ok(),
            "connection must cleanly re-graduate once memory pressure clears"
        );
    }

    #[test]
    fn fast_path_ooo_dsack_window_shrink_and_large_write_handoff() {
        let (_client, mut server, _cid, sid, _now) = establish_pair(true, true);
        let slot = sid.index() as u32;
        let key = server_key();
        server.fast_path_set_egress(sid, 4, 1480);

        let hot0 = *server.fast_path_slot_hot(slot).unwrap();
        let peer_wnd = hot0.peer_wnd_wire;
        let mut c_seq = hot0.rcv_nxt;
        let mut c_ack = hot0.snd_nxt;
        let mut c_ts = hot0.ts_recent.wrapping_add(1);
        let mut read_buf = [0u8; 64];

        // 1. Out-of-order segment (`seq = c_seq + 4`) -> SlowPath -> SACK -> gap fill -> re-arm.
        let ooo = build_client_segment(
            c_seq.wrapping_add(4),
            c_ack,
            ACK | PSH,
            peer_wnd,
            Some((c_ts, 0)),
            b"TAIL",
        );
        assert_eq!(server.fast_path_rx_accept(slot, 10_000, key, &ooo), FastPathRxOutcome::SlowPath);
        server.input(10_000, client_to_server_ip(), &ooo).unwrap();
        assert!(!server.fast_path_slot_hot(slot).unwrap().fast_ok());
        assert_eq!(drain_tx(&mut server, 10_000).len(), 1); // SACK dup-ACK

        let gap = build_client_segment(
            c_seq,
            c_ack,
            ACK | PSH,
            peer_wnd,
            Some((c_ts.wrapping_add(1), 0)),
            b"HEAD",
        );
        server.input(10_100, client_to_server_ip(), &gap).unwrap();
        let _ = drain_tx(&mut server, 10_100);
        assert_eq!(server.read(sid, &mut read_buf).unwrap(), 8);
        assert_eq!(&read_buf[..8], b"HEADTAIL");
        c_seq = c_seq.wrapping_add(8);
        c_ts = c_ts.wrapping_add(2);
        assert!(server.fast_path_slot_hot(slot).unwrap().fast_ok());

        // 2. Duplicate segment (old `seq = c_seq - 8`) -> SlowPath -> DSACK -> still re-arms.
        let dup = build_client_segment(
            c_seq.wrapping_sub(8),
            c_ack,
            ACK | PSH,
            peer_wnd,
            Some((c_ts, 0)),
            b"HEAD",
        );
        assert_eq!(server.fast_path_rx_accept(slot, 10_200, key, &dup), FastPathRxOutcome::SlowPath);
        server.input(10_200, client_to_server_ip(), &dup).unwrap();
        let dsack_pkts = drain_tx(&mut server, 10_200);
        assert_eq!(dsack_pkts.len(), 1);
        assert!(server.fast_path_slot_hot(slot).unwrap().fast_ok());

        // 3. Peer window shrink to 0 -> SlowPath -> reopen -> re-arms.
        c_ts = c_ts.wrapping_add(1);
        let zwin = build_client_segment(c_seq, c_ack, ACK, 0, Some((c_ts, 0)), &[]);
        assert_eq!(server.fast_path_rx_accept(slot, 10_300, key, &zwin), FastPathRxOutcome::SlowPath);
        server.input(10_300, client_to_server_ip(), &zwin).unwrap();
        assert!(!server.fast_path_slot_hot(slot).unwrap().fast_ok());
        c_ts = c_ts.wrapping_add(1);
        let open = build_client_segment(c_seq, c_ack, ACK, peer_wnd, Some((c_ts, 0)), &[]);
        server.input(10_400, client_to_server_ip(), &open).unwrap();
        assert!(server.fast_path_slot_hot(slot).unwrap().fast_ok());

        // 4. Large >MSS write (4096 B) -> `fast_path_tx_reply` rejects -> cold segmentation -> ACK -> re-arms!
        let mut hdr = [0u8; 32];
        assert_eq!(
            server.fast_path_tx_reply(slot, 10_500, 10, 4096, 1, &mut hdr),
            FastPathTxOutcome::SlowPath
        );
        let large = vec![0x42; 4096];
        assert_eq!(server.write(sid, &large).unwrap(), 4096);
        assert!(!server.fast_path_slot_hot(slot).unwrap().fast_ok());
        let segs = drain_tx(&mut server, 10_500);
        assert_eq!(segs.len(), 3, "4096 B with 1448 B MSS must emit 3 segments");
        c_ack = c_ack.wrapping_add(4096);
        c_ts = c_ts.wrapping_add(1);
        let ack_large = build_client_segment(c_seq, c_ack, ACK, peer_wnd, Some((c_ts, 0)), &[]);
        server.input(10_600, client_to_server_ip(), &ack_large).unwrap();
        assert!(
            server.fast_path_slot_hot(slot).unwrap().fast_ok(),
            "connection must re-graduate after >MSS slow write is acknowledged"
        );
    }

    #[test]
    fn parity_window_advertisement_matches_normal_sws_scaling_and_drs() {
        // Test both unscaled (receive_capacity = 32768 -> shift 0) and scaled
        // (receive_capacity = 65536 -> shift 7) across 64 B, 200 B, and 256 B
        // RPC payloads crossing multiple receiver-SWS window_threshold boundaries.
        for (recv_cap, req_len) in [(32_768usize, 64usize), (65_536, 200), (65_536, 256)] {
            let mut s_cfg_fast = fast_path_endpoint_config(true, true);
            s_cfg_fast.connection.receive_capacity = recv_cap;
            s_cfg_fast.connection.nagle = false;
            let mut s_cfg_norm = s_cfg_fast.clone();
            s_cfg_norm.connection.tcp_checksum_offload = false;

            let (_cf, mut fast_srv, _cid_f, sid_f, _now_f) =
                establish_pair_with_cfg(fast_path_endpoint_config(true, false), s_cfg_fast);
            let (_cn, mut norm_srv, _cid_n, sid_n, _now_n) =
                establish_pair_with_cfg(fast_path_endpoint_config(true, false), s_cfg_norm);

            let slot_f = sid_f.index() as u32;
            let key = server_key();
            fast_srv.fast_path_set_egress(sid_f, 1, 1480);
            let hot0 = *fast_srv.fast_path_slot_hot(slot_f).unwrap();
            assert!(hot0.fast_ok());

            let peer_wnd = hot0.peer_wnd_wire;
            let mut c_seq_f = hot0.rcv_nxt;
            let mut c_ack_f = hot0.snd_nxt;
            let mut c_ts_f = hot0.ts_recent.wrapping_add(1);

            let (_, n_snd_nxt, n_rcv_nxt, n_ts_recent, _, _) = norm_srv.slots[sid_n.index()]
                .as_ref()
                .unwrap()
                .connection
                .batch_test_snapshot(2_000);
            let mut c_seq_n = n_rcv_nxt;
            let mut c_ack_n = n_snd_nxt;
            let mut c_ts_n = n_ts_recent.wrapping_add(1);

            let req = vec![0x5Au8; req_len];
            let reply = b"resp-window-check";
            let mut read_buf = vec![0u8; req_len];
            let mut hdr_out = [0u8; 32];
            let mut t = 5_000u64;

            for round in 0..32u16 {
                // Fast path turn.
                let pkt_f = build_client_segment(
                    c_seq_f,
                    c_ack_f,
                    ACK | PSH,
                    peer_wnd,
                    Some((c_ts_f, 0)),
                    &req,
                );
                assert!(matches!(
                    fast_srv.fast_path_rx_accept(slot_f, t as u32, key, &pkt_f),
                    FastPathRxOutcome::FastData { .. }
                ));
                c_seq_f = c_seq_f.wrapping_add(req_len as u32);
                assert!(matches!(
                    fast_srv.fast_path_tx_reply(
                        slot_f,
                        t as u32,
                        (t / 1000) as u32,
                        reply.len() as u16,
                        round,
                        &mut hdr_out,
                    ),
                    FastPathTxOutcome::Fast { .. }
                ));
                let fast_wire = finalize_partial_tcp_checksum(&hdr_out[..32], reply);
                let fast_seg = wire::parse(server_to_client_ip(), &fast_wire).unwrap();
                c_ack_f = c_ack_f.wrapping_add(reply.len() as u32);
                c_ts_f = c_ts_f.wrapping_add(1);

                // Normal path turn.
                let pkt_n = build_client_segment(
                    c_seq_n,
                    c_ack_n,
                    ACK | PSH,
                    peer_wnd,
                    Some((c_ts_n, 0)),
                    &req,
                );
                norm_srv
                    .input(t, client_to_server_ip(), &pkt_n)
                    .unwrap();
                c_seq_n = c_seq_n.wrapping_add(req_len as u32);
                assert_eq!(norm_srv.read(sid_n, &mut read_buf).unwrap(), req_len);
                assert_eq!(norm_srv.write(sid_n, reply).unwrap(), reply.len());
                let norm_pkts = drain_tx(&mut norm_srv, t);
                assert_eq!(norm_pkts.len(), 1);
                let norm_seg = wire::parse(server_to_client_ip(), &norm_pkts[0].1).unwrap();
                c_ack_n = c_ack_n.wrapping_add(reply.len() as u32);
                c_ts_n = c_ts_n.wrapping_add(1);

                assert_eq!(
                    fast_seg.header.window, norm_seg.header.window,
                    "wire advertised window mismatch at cap={recv_cap} req_len={req_len} round={round}"
                );
                t += 100;
            }

            // Retire the final in-flight reply into cold state and verify exact
            // advertised_window & advertised_edge delta.
            fast_srv.on_timeout(t, 16).unwrap();
            assert!(fast_srv.fast_path_retire_evicted_slot(slot_f, reply));
            let (f_adv, f_edge, f_cap, f_ssthresh) = fast_srv.slots[sid_f.index()]
                .as_ref()
                .unwrap()
                .connection
                .fast_path_test_window_state();
            let (n_adv, n_edge, n_cap, n_ssthresh) = norm_srv.slots[sid_n.index()]
                .as_ref()
                .unwrap()
                .connection
                .fast_path_test_window_state();
            assert_eq!(f_adv, n_adv, "post-sync advertised_window mismatch");
            assert_eq!(
                f_edge.distance_from(Seq(c_seq_f)),
                n_edge.distance_from(Seq(c_seq_n)),
                "post-sync remaining advertised_edge mismatch"
            );
            assert_eq!(f_cap, n_cap);
            assert_eq!(f_ssthresh, n_ssthresh);
        }

        // DRS autotuning parity: when receive_capacity_max > receive_capacity
        // and sustained fast-path traffic exceeds one DRS window, fast path
        // promotes cleanly and grows receive_capacity!
        let mut drs_cfg = fast_path_endpoint_config(true, true);
        drs_cfg.connection.receive_capacity = 65_536;
        drs_cfg.connection.receive_capacity_max = 4 << 20;
        let (_c, mut srv, _cid, sid, _now) =
            establish_pair_with_cfg(fast_path_endpoint_config(true, false), drs_cfg);
        let slot = sid.index() as u32;
        let key = server_key();
        srv.fast_path_set_egress(sid, 1, 1480);
        assert!(srv.fast_path_slot_hot(slot).unwrap().fast_ok());

        let hot0 = *srv.fast_path_slot_hot(slot).unwrap();
        let peer_wnd = hot0.peer_wnd_wire;
        let mut c_seq = hot0.rcv_nxt;
        let mut c_ack = hot0.snd_nxt;
        let mut c_ts = hot0.ts_recent.wrapping_add(1);
        let mut hdr = [0u8; 32];
        let req = vec![0x77u8; 1024];
        let mut t = 10_000u64;
        let mut fallback_for_grow = false;
        // Send >128 KiB so `rcv_rtt_measure` and `receive_space_adjust` raise
        // `receive_capacity` and set `FAST_PATH_FLAG_RCV_GROW_NEEDED`, causing the
        // next `1024 B >= 128` request to fall back so `grow_window` can run.
        for i in 0..200u16 {
            let pkt = build_client_segment(c_seq, c_ack, ACK | PSH, peer_wnd, Some((c_ts, 0)), &req);
            match srv.fast_path_rx_accept(slot, t as u32, key, &pkt) {
                FastPathRxOutcome::FastData { .. } => {
                    c_seq = c_seq.wrapping_add(req.len() as u32);
                    c_ts = c_ts.wrapping_add(1);
                    assert!(matches!(
                        srv.fast_path_tx_reply(slot, t as u32, (t / 1000) as u32, 4, i, &mut hdr),
                        FastPathTxOutcome::Fast { .. }
                    ));
                    c_ack = c_ack.wrapping_add(4);
                }
                FastPathRxOutcome::SlowPath => {
                    fallback_for_grow = true;
                    break;
                }
                other => panic!("unexpected outcome: {other:?}"),
            }
            t += 20;
        }
        assert!(
            fallback_for_grow,
            "DRS fast-path connection must fall back on >=128 B request once receive_capacity grows above rcv_ssthresh"
        );
        let (_, _, grown_cap, _) = srv.slots[sid.index()]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_window_state();
        assert!(
            grown_cap > 65_536,
            "receive_capacity must grow above 65536 after DRS promotion, got {grown_cap}"
        );
    }

    #[test]
    fn parity_rtt_sampling_matches_normal_ewma_rounding_ns_timebase_and_zero_gate() {
        for units_per_second in [1_000_000u64, 1_000_000_000u64] {
            let scale = units_per_second / 1_000_000;
            let mut s_cfg_fast = fast_path_endpoint_config(true, true);
            s_cfg_fast.connection.timebase = crate::CallerTimebase {
                units_per_second,
                ..Default::default()
            };
            s_cfg_fast.connection.nagle = false;
            let mut s_cfg_norm = s_cfg_fast.clone();
            s_cfg_norm.connection.tcp_checksum_offload = false;
            let mut c_cfg = fast_path_endpoint_config(true, false);
            c_cfg.connection.timebase = crate::CallerTimebase {
                units_per_second,
                ..Default::default()
            };

            let (_cf, mut fast_srv, _cid_f, sid_f, now_f) =
                establish_pair_with_cfg(c_cfg.clone(), s_cfg_fast);
            let (_cn, mut norm_srv, _cid_n, sid_n, now_n) =
                establish_pair_with_cfg(c_cfg, s_cfg_norm);
            assert_eq!(now_f, now_n);

            let slot_f = sid_f.index() as u32;
            let key = server_key();
            fast_srv.fast_path_set_egress(sid_f, 1, 1480);
            let hot0 = *fast_srv.fast_path_slot_hot(slot_f).unwrap();
            assert!(hot0.fast_ok());

            let peer_wnd = hot0.peer_wnd_wire;
            let c_seq_f = hot0.rcv_nxt;
            let mut c_ack_f = hot0.snd_nxt;
            let mut c_ts_f = hot0.ts_recent.wrapping_add(1);

            let (_, n_snd_nxt, n_rcv_nxt, n_ts_recent, _, _) = norm_srv.slots[sid_n.index()]
                .as_ref()
                .unwrap()
                .connection
                .batch_test_snapshot(now_n);
            let c_seq_n = n_rcv_nxt;
            let mut c_ack_n = n_snd_nxt;
            let mut c_ts_n = n_ts_recent.wrapping_add(1);

            // Include two back-to-back 0 us samples at the same timestamp (testing
            // causal-round `rtt_sample_after = now + 1`), then varied sub-ms and
            // fractional-rounding RTTs where old `srtt_us8` diverged from `smooth::<3>`.
            let rtt_sequence_us: &[u64] = &[0, 0, 10, 25, 25, 25, 17, 500, 3, 120, 42, 42, 19];
            let mut t_us = (now_f / scale) + 10_000;
            let mut hdr_out = [0u8; 32];
            let reply = b"rtt-probe";

            for (idx_r, &rtt_us) in rtt_sequence_us.iter().enumerate() {
                // TX at `t_us`.
                assert!(matches!(
                    fast_srv.fast_path_tx_reply(
                        slot_f,
                        t_us as u32,
                        (t_us / 1000) as u32,
                        reply.len() as u16,
                        idx_r as u16,
                        &mut hdr_out,
                    ),
                    FastPathTxOutcome::Fast { .. }
                ));
                c_ack_f = c_ack_f.wrapping_add(reply.len() as u32);

                assert_eq!(norm_srv.write(sid_n, reply).unwrap(), reply.len());
                let norm_tx = drain_tx(&mut norm_srv, t_us * scale);
                assert_eq!(norm_tx.len(), 1);
                c_ack_n = c_ack_n.wrapping_add(reply.len() as u32);

                // ACK arrives `rtt_us` later.
                t_us += rtt_us;
                let ack_f = build_client_segment(
                    c_seq_f,
                    c_ack_f,
                    ACK,
                    peer_wnd,
                    Some((c_ts_f, 0)),
                    &[],
                );
                assert!(matches!(
                    fast_srv.fast_path_rx_accept(slot_f, t_us as u32, key, &ack_f),
                    FastPathRxOutcome::FastPureAck { .. }
                ));
                c_ts_f = c_ts_f.wrapping_add(1);

                let ack_n = build_client_segment(
                    c_seq_n,
                    c_ack_n,
                    ACK,
                    peer_wnd,
                    Some((c_ts_n, 0)),
                    &[],
                );
                norm_srv
                    .input(t_us * scale, client_to_server_ip(), &ack_n)
                    .unwrap();
                c_ts_n = c_ts_n.wrapping_add(1);

                // Keep both zero-RTT rounds on the exact same `t_us`; advance
                // between subsequent rounds.
                if idx_r >= 1 {
                    t_us += 100;
                }
            }

            fast_srv.on_timeout(t_us * scale, 16).unwrap();
            let _ = fast_srv.fast_path_invalidate_slot(slot_f).unwrap();
            let fast_rtt = fast_srv.slots[sid_f.index()]
                .as_ref()
                .unwrap()
                .connection
                .fast_path_test_rtt_state();
            let norm_rtt = norm_srv.slots[sid_n.index()]
                .as_ref()
                .unwrap()
                .connection
                .fast_path_test_rtt_state();
            assert_eq!(
                fast_rtt, norm_rtt,
                "RTT estimator / RACK state mismatch for units_per_second={units_per_second}"
            );
        }

        // Karn's rule check: graduating and exiting with 0 fast-path RTT samples
        // must NOT falsely clear `karn_pending` or alter `RttEstimator`.
        let (_c, mut srv, _cid, sid, now) = establish_pair(true, true);
        let slot = sid.index() as u32;
        srv.slots[sid.index()]
            .as_mut()
            .unwrap()
            .connection
            .fast_path_test_set_karn_pending(true);
        let before = srv.slots[sid.index()]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_rtt_state();
        srv.fast_path_set_egress(sid, 1, 1480);
        assert!(srv.fast_path_slot_hot(slot).unwrap().fast_ok());
        srv.on_timeout(now + 100, 16).unwrap();
        let _ = srv.fast_path_invalidate_slot(slot).unwrap();
        let after = srv.slots[sid.index()]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_rtt_state();
        assert_eq!(after, before, "0-sample fast exit must preserve karn_pending and RTT state");
    }

    #[test]
    fn parity_delayed_ack_uses_exact_ato_never_fixed_100ms() {
        // 1. Default / custom fixed delayed_ack_us: exact value, never 100 ms.
        for (delayed_us, adaptive, expected_default) in [
            (0u64, false, 0u32),
            (15_000, false, 15_000),
            (200_000, false, 200_000),
            (200_000, true, 40_000),
            (25_000, true, 25_000),
        ] {
            let mut cfg = fast_path_endpoint_config(true, true);
            cfg.connection.delayed_ack_us = delayed_us;
            cfg.connection.adaptive_ack = adaptive;
            let (_c, srv, _cid, sid, _now) =
                establish_pair_with_cfg(fast_path_endpoint_config(true, false), cfg);
            assert_eq!(srv.fast_path_default_delayed_ack_us(), expected_default);
            assert_eq!(srv.fast_path_delayed_ack_us(sid.index() as u32), expected_default);
        }

        // 2. Fixed 200 ms delayed_ack_us: early promotion at rx + 100 ms MUST NOT
        //    emit a premature ACK; it must arm `ack_deadline = rx + 200 ms` and
        //    fire at exact `rx + 200 ms`, matching normal path to the microsecond!
        let mut s_cfg_fast = fast_path_endpoint_config(true, true);
        s_cfg_fast.connection.delayed_ack_us = 200_000;
        s_cfg_fast.connection.adaptive_ack = false;
        let s_cfg_norm = s_cfg_fast.clone();
        let (_cf, mut fast_srv, _cid_f, sid_f, _nf) =
            establish_pair_with_cfg(fast_path_endpoint_config(true, false), s_cfg_fast);
        let (_cn, mut norm_srv, _cid_n, sid_n, _nn) =
            establish_pair_with_cfg(fast_path_endpoint_config(true, false), s_cfg_norm);
        let slot_f = sid_f.index() as u32;
        let key = server_key();
        fast_srv.fast_path_set_egress(sid_f, 1, 1480);
        let hot0 = *fast_srv.fast_path_slot_hot(slot_f).unwrap();
        assert!(hot0.fast_ok());

        let rx_at = 10_000u64;
        let pkt_f = build_client_segment(
            hot0.rcv_nxt,
            hot0.snd_nxt,
            ACK | PSH,
            hot0.peer_wnd_wire,
            Some((hot0.ts_recent.wrapping_add(1), 0)),
            b"no-reply-200ms",
        );
        assert!(matches!(
            fast_srv.fast_path_rx_accept(slot_f, rx_at as u32, key, &pkt_f),
            FastPathRxOutcome::FastData { .. }
        ));
        let (_, n_snd_nxt, n_rcv_nxt, n_ts_recent, _, _) = norm_srv.slots[sid_n.index()]
            .as_ref()
            .unwrap()
            .connection
            .batch_test_snapshot(rx_at);
        let pkt_n = build_client_segment(
            n_rcv_nxt,
            n_snd_nxt,
            ACK | PSH,
            hot0.peer_wnd_wire,
            Some((n_ts_recent.wrapping_add(1), 0)),
            b"no-reply-200ms",
        );
        norm_srv.input(rx_at, client_to_server_ip(), &pkt_n).unwrap();

        // Early promotion at rx + 100 ms (the old hardcoded half-delay): must NOT emit!
        assert!(fast_srv.fast_path_promote_timeout(slot_f, rx_at + 100_000));
        assert!(
            drain_tx(&mut fast_srv, rx_at + 100_000).is_empty(),
            "must NOT fire delayed ACK prematurely at 100 ms"
        );
        assert_eq!(
            fast_srv.slots[sid_f.index()]
                .as_ref()
                .unwrap()
                .connection
                .fast_path_test_ack_state(),
            norm_srv.slots[sid_n.index()]
                .as_ref()
                .unwrap()
                .connection
                .fast_path_test_ack_state(),
            "fast promoted delayed-ACK state must match normal path at rx + 100 ms"
        );
        assert_eq!(fast_srv.next_deadline(), Some(rx_at + 200_000));
        assert_eq!(norm_srv.next_deadline(), Some(rx_at + 200_000));

        // 1 us before deadline: still silent. At exact rx + 200_000: emits ACK!
        fast_srv.on_timeout(rx_at + 199_999, 16).unwrap();
        assert!(drain_tx(&mut fast_srv, rx_at + 199_999).is_empty());
        fast_srv.on_timeout(rx_at + 200_000, 16).unwrap();
        assert_eq!(drain_tx(&mut fast_srv, rx_at + 200_000).len(), 1);
        norm_srv.on_timeout(rx_at + 200_000, 16).unwrap();
        assert_eq!(drain_tx(&mut norm_srv, rx_at + 200_000).len(), 1);

        // 3. Adaptive ACK (`adaptive_ack = true`, floor 40 ms, max 200 ms):
        //    verify `gap = 25 ms` updates `ack_ato` to `45 ms` identically to
        //    normal path, and `gap > rto` falls back to `SlowPath` for quick ACK!
        let mut a_cfg_fast = fast_path_endpoint_config(true, true);
        a_cfg_fast.connection.delayed_ack_us = 200_000;
        a_cfg_fast.connection.adaptive_ack = true;
        let a_cfg_norm = a_cfg_fast.clone();
        let (_ca, mut af_srv, _cid_af, sid_af, _naf) =
            establish_pair_with_cfg(fast_path_endpoint_config(true, false), a_cfg_fast);
        let (_cb, mut an_srv, _cid_an, sid_an, _nan) =
            establish_pair_with_cfg(fast_path_endpoint_config(true, false), a_cfg_norm);
        // Drain initial quick-ACK budget on both servers so both enter interactive delayed-ACK.
        let mut t = 5_000u64;
        let mut read_buf = [0u8; 32];
        for _ in 0..20 {
            for (srv, sid) in [(&mut af_srv, sid_af), (&mut an_srv, sid_an)] {
                let (_, snd_nxt, rcv_nxt, ts_r, _, _) = srv.slots[sid.index()]
                    .as_ref()
                    .unwrap()
                    .connection
                    .batch_test_snapshot(t);
                let pkt = build_client_segment(
                    rcv_nxt,
                    snd_nxt,
                    ACK | PSH,
                    32_768,
                    Some((ts_r.wrapping_add(1), 0)),
                    b"warm",
                );
                srv.input(t, client_to_server_ip(), &pkt).unwrap();
                let _ = srv.read(sid, &mut read_buf);
                let _ = srv.write(sid, b"ok");
                let _ = drain_tx(srv, t);
                let (_, snd_nxt2, rcv_nxt2, ts_r2, _, _) = srv.slots[sid.index()]
                    .as_ref()
                    .unwrap()
                    .connection
                    .batch_test_snapshot(t + 20);
                let ack = build_client_segment(
                    rcv_nxt2,
                    snd_nxt2,
                    ACK,
                    32_768,
                    Some((ts_r2.wrapping_add(1), 0)),
                    &[],
                );
                srv.input(t + 20, client_to_server_ip(), &ack).unwrap();
            }
            t += 500;
        }
        let slot_af = sid_af.index() as u32;
        af_srv.fast_path_set_egress(sid_af, 1, 1480);
        let hot_af = *af_srv.fast_path_slot_hot(slot_af).unwrap();
        assert!(hot_af.fast_ok());
        assert_eq!(af_srv.fast_path_delayed_ack_us(slot_af), 40_000);

        // Request arriving 25 ms after previous data RX (`20 ms < gap < 40 ms`)
        // must update adaptive `ack_ato` from 40 ms -> 45 ms on BOTH paths!
        let last_rx_prev = t - 500;
        let t_gap = last_rx_prev + 25_000;
        let pkt_gap_f = build_client_segment(
            hot_af.rcv_nxt,
            hot_af.snd_nxt,
            ACK | PSH,
            hot_af.peer_wnd_wire,
            Some((hot_af.ts_recent.wrapping_add(1), 0)),
            b"gap25ms",
        );
        assert!(matches!(
            af_srv.fast_path_rx_accept(slot_af, t_gap as u32, key, &pkt_gap_f),
            FastPathRxOutcome::FastData { .. }
        ));
        let (_, n_snd, n_rcv, n_ts, _, _) = an_srv.slots[sid_an.index()]
            .as_ref()
            .unwrap()
            .connection
            .batch_test_snapshot(t_gap);
        let pkt_gap_n = build_client_segment(
            n_rcv,
            n_snd,
            ACK | PSH,
            hot_af.peer_wnd_wire,
            Some((n_ts.wrapping_add(1), 0)),
            b"gap25ms",
        );
        an_srv.input(t_gap, client_to_server_ip(), &pkt_gap_n).unwrap();

        assert_eq!(af_srv.fast_path_delayed_ack_us(slot_af), 45_000);
        assert!(af_srv.fast_path_promote_timeout(slot_af, t_gap + 10_000));
        assert_eq!(
            af_srv.slots[sid_af.index()]
                .as_ref()
                .unwrap()
                .connection
                .fast_path_test_ack_state(),
            an_srv.slots[sid_an.index()]
                .as_ref()
                .unwrap()
                .connection
                .fast_path_test_ack_state(),
            "adaptive_ack ato/deadline mismatch after 25 ms gap"
        );
        assert_eq!(af_srv.next_deadline(), Some(t_gap + 45_000));
        assert_eq!(an_srv.next_deadline(), Some(t_gap + 45_000));
    }

    #[test]
    fn parity_hystart_single_round_and_mid_round_css_matches_normal() {
        let mut s_cfg_fast = fast_path_endpoint_config(true, true);
        s_cfg_fast.connection.congestion_algorithm = crate::CongestionAlgorithm::Cubic;
        s_cfg_fast.connection.cubic_hystart = true;
        s_cfg_fast.connection.initial_window = crate::InitialWindow::Iw10;
        s_cfg_fast.connection.nagle = false;
        let mut s_cfg_norm = s_cfg_fast.clone();
        s_cfg_norm.connection.tcp_checksum_offload = false;

        let (_cf, mut fast_srv, _cid_f, sid_f, now_f) =
            establish_pair_with_cfg(fast_path_endpoint_config(true, false), s_cfg_fast);
        let (_cn, mut norm_srv, _cid_n, sid_n, now_n) =
            establish_pair_with_cfg(fast_path_endpoint_config(true, false), s_cfg_norm);
        assert_eq!(now_f, now_n);

        let slot_f = sid_f.index() as u32;
        let key = server_key();
        fast_srv.fast_path_set_egress(sid_f, 1, 1480);
        let hot0 = *fast_srv.fast_path_slot_hot(slot_f).unwrap();
        assert!(hot0.fast_ok());

        let peer_wnd = hot0.peer_wnd_wire;
        let c_seq_f = hot0.rcv_nxt;
        let mut c_ack_f = hot0.snd_nxt;
        let mut c_ts_f = hot0.ts_recent.wrapping_add(1);

        let (_, n_snd_nxt, n_rcv_nxt, n_ts_recent, _, _) = norm_srv.slots[sid_n.index()]
            .as_ref()
            .unwrap()
            .connection
            .batch_test_snapshot(now_n);
        let c_seq_n = n_rcv_nxt;
        let mut c_ack_n = n_snd_nxt;
        let mut c_ts_n = n_ts_recent.wrapping_add(1);

        let mut t = now_f + 10_000;
        let mut hdr_out = [0u8; 32];
        let reply = b"hystart-rpc-reply";
        for (i, &rtt_us) in [100u64, 250, 180, 90, 320].iter().enumerate() {
            assert!(matches!(
                fast_srv.fast_path_tx_reply(
                    slot_f,
                    t as u32,
                    (t / 1000) as u32,
                    reply.len() as u16,
                    i as u16,
                    &mut hdr_out,
                ),
                FastPathTxOutcome::Fast { .. }
            ));
            c_ack_f = c_ack_f.wrapping_add(reply.len() as u32);

            assert_eq!(norm_srv.write(sid_n, reply).unwrap(), reply.len());
            assert_eq!(drain_tx(&mut norm_srv, t).len(), 1);
            c_ack_n = c_ack_n.wrapping_add(reply.len() as u32);

            t += rtt_us;
            let ack_f =
                build_client_segment(c_seq_f, c_ack_f, ACK, peer_wnd, Some((c_ts_f, 0)), &[]);
            assert!(matches!(
                fast_srv.fast_path_rx_accept(slot_f, t as u32, key, &ack_f),
                FastPathRxOutcome::FastPureAck { .. }
            ));
            c_ts_f = c_ts_f.wrapping_add(1);

            let ack_n =
                build_client_segment(c_seq_n, c_ack_n, ACK, peer_wnd, Some((c_ts_n, 0)), &[]);
            norm_srv.input(t, client_to_server_ip(), &ack_n).unwrap();
            c_ts_n = c_ts_n.wrapping_add(1);
            t += 1_000;
        }

        // Sync fast connection to cold and verify EVERY SINGLE HyStart++ field matches!
        fast_srv.on_timeout(t, 16).unwrap();
        let _ = fast_srv.fast_path_invalidate_slot(slot_f).unwrap();
        let fast_hs = fast_srv.slots[sid_f.index()]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_hystart_full();
        let norm_hs = norm_srv.slots[sid_n.index()]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_hystart_full();
        assert_eq!(
            fast_hs, norm_hs,
            "HyStart++ state after fast-path RPC rounds must match normal path bit-for-bit"
        );
        // Specifically verify `last_min == Some(320)` was recorded (never skipped!).
        assert_eq!(fast_hs.unwrap().2, Some(320));

        // Now verify mid-round / CSS gating: send 10 MSS burst with 8 rising-RTT
        // partial ACKs -> enters CSS (`baseline.is_some()`), then drain flight to 0
        // while STILL in CSS and confirm `fast_path_set_egress` keeps it OFF fast path!
        let mss = fast_srv.transport_info(sid_f).unwrap().mss as usize;
        let burst = vec![0x33u8; mss * 10];
        assert_eq!(fast_srv.write(sid_f, &burst).unwrap(), burst.len());
        let tx_burst = drain_tx(&mut fast_srv, t);
        assert!(tx_burst.len() >= 8);
        let t_burst = t;
        for seg_idx in 0..8usize {
            let seg = wire::parse_unchecked(server_to_client_ip(), &tx_burst[seg_idx].1).unwrap();
            let ack_pos = seg.header.sequence.wrapping_add(seg.payload.len() as u32);
            // 10 ms > last_min (320 us) + MIN_RTT_THRESH (4 ms) -> triggers CSS on 8th sample!
            let ack_t = t_burst + 10_000 + (seg_idx as u64) * 100;
            let ack = build_client_segment(
                c_seq_f,
                ack_pos,
                ACK,
                peer_wnd,
                Some((c_ts_f, 0)),
                &[],
            );
            fast_srv.input(ack_t, client_to_server_ip(), &ack).unwrap();
            c_ts_f = c_ts_f.wrapping_add(1);
        }
        // Finish acknowledging the remaining burst bytes while in CSS.
        c_ack_f = c_ack_f.wrapping_add(burst.len() as u32);
        let ack_all = build_client_segment(
            c_seq_f,
            c_ack_f,
            ACK,
            peer_wnd,
            Some((c_ts_f, 0)),
            &[],
        );
        fast_srv
            .input(t_burst + 12_000, client_to_server_ip(), &ack_all)
            .unwrap();
        let hs_in_css = fast_srv.slots[sid_f.index()]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_hystart_full()
            .unwrap();
        assert!(
            hs_in_css.5.is_some(),
            "connection should have entered HyStart++ CSS (baseline.is_some())"
        );
        // Even with empty queues and zero flight, `fast_path_set_egress` MUST NOT
        // arm `FAST_PATH_OK` while HyStart++ CSS is active!
        fast_srv.fast_path_set_egress(sid_f, 2, 1480);
        assert!(
            !fast_srv.fast_path_slot_hot(slot_f).unwrap().fast_ok(),
            "must not enter RPC_FAST_OK while HyStart++ CSS is active"
        );
    }

    #[test]
    fn parity_fast_path_inject_unread_rx_matches_normal_select_receive_window() {
        // Test both `< window_threshold` (64 B) and `>= window_threshold` (1448 B)
        // with `local_scale = 7` (`receive_capacity = 262_144`, `receive_capacity_max = 8 MiB`,
        // initial wire window = `2048 << 7`), plus a partial-read remainder case.
        for &(req_len, pre_read, expected_wire_wnd) in &[
            (64usize, 0usize, 2047u16),
            (1448usize, 0usize, 2036u16),
            (1448usize, 1000usize, 2036u16),
        ] {
            let mut s_cfg_fast = fast_path_endpoint_config(true, true);
            s_cfg_fast.connection.receive_capacity = 262_144;
            s_cfg_fast.connection.receive_capacity_max = 4 << 20;
            let mut s_cfg_norm = s_cfg_fast.clone();
            s_cfg_norm.connection.tcp_checksum_offload = false;

            let (_cf, mut fast_srv, _cid_f, sid_f, now_f) =
                establish_pair_with_cfg(fast_path_endpoint_config(true, false), s_cfg_fast);
            let (_cn, mut norm_srv, _cid_n, sid_n, now_n) =
                establish_pair_with_cfg(fast_path_endpoint_config(true, false), s_cfg_norm);
            assert_eq!(now_f, now_n);

            let slot_f = sid_f.index() as u32;
            let key = server_key();
            let mut t = now_f + 10_000;

            // Complete one initial slow-path exchange on both servers so the
            // unscaled SYN-ACK window (65_535) opens to the scaled 262_144 B
            // window (`2048 << 7`) before arming `FAST_PATH_OK`.
            for (srv, sid) in [(&mut fast_srv, sid_f), (&mut norm_srv, sid_n)] {
                let (_, snd_nxt, rcv_nxt, ts_r, _, _) = srv.slots[sid.index()]
                    .as_ref()
                    .unwrap()
                    .connection
                    .batch_test_snapshot(t);
                let open_req = build_client_segment(
                    rcv_nxt,
                    snd_nxt,
                    ACK | PSH,
                    32_768,
                    Some((ts_r.wrapping_add(1), 0)),
                    b"open",
                );
                srv.input(t, client_to_server_ip(), &open_req).unwrap();
                let mut sink = [0u8; 32];
                assert_eq!(srv.read(sid, &mut sink).unwrap(), 4);
                assert_eq!(srv.write(sid, b"open").unwrap(), 4);
                assert_eq!(drain_tx(srv, t).len(), 1);
                let (_, snd_nxt2, rcv_nxt2, ts_r2, _, _) = srv.slots[sid.index()]
                    .as_ref()
                    .unwrap()
                    .connection
                    .batch_test_snapshot(t + 50);
                let open_ack = build_client_segment(
                    rcv_nxt2,
                    snd_nxt2,
                    ACK,
                    32_768,
                    Some((ts_r2.wrapping_add(1), 0)),
                    &[],
                );
                srv.input(t + 50, client_to_server_ip(), &open_ack).unwrap();
            }
            t += 200;

            fast_srv.fast_path_set_egress(sid_f, 1, 1480);
            let hot0 = *fast_srv.fast_path_slot_hot(slot_f).unwrap();
            assert!(hot0.fast_ok());
            assert_eq!((hot0.hot_flags >> FAST_PATH_LOCAL_SCALE_SHIFT) & 0xF, 7);
            assert_eq!(hot0.rcv_wnd_wire, 2048);

            let peer_wnd = hot0.peer_wnd_wire;
            let mut c_seq_f = hot0.rcv_nxt;
            let mut c_ack_f = hot0.snd_nxt;
            let mut c_ts_f = hot0.ts_recent.wrapping_add(1);

            let (_, n_snd_nxt, n_rcv_nxt, n_ts_recent, _, _) = norm_srv.slots[sid_n.index()]
                .as_ref()
                .unwrap()
                .connection
                .batch_test_snapshot(t);
            let mut c_seq_n = n_rcv_nxt;
            let mut c_ack_n = n_snd_nxt;
            let mut c_ts_n = n_ts_recent.wrapping_add(1);

            // Warm both pairs with one completed fast-path round so `rx_bytes_delta > 0`
            // before testing unread-RX injection + rewind.
            let warm_req = b"warmup-request";
            let warm_f = build_client_segment(
                c_seq_f,
                c_ack_f,
                ACK | PSH,
                peer_wnd,
                Some((c_ts_f, 0)),
                warm_req,
            );
            assert!(matches!(
                fast_srv.fast_path_rx_accept(slot_f, t as u32, key, &warm_f),
                FastPathRxOutcome::FastData { .. }
            ));
            c_seq_f = c_seq_f.wrapping_add(warm_req.len() as u32);
            c_ts_f = c_ts_f.wrapping_add(1);
            let mut hdr_out = [0u8; 32];
            assert!(matches!(
                fast_srv.fast_path_tx_reply(slot_f, t as u32, (t / 1000) as u32, 4, 1, &mut hdr_out),
                FastPathTxOutcome::Fast { .. }
            ));
            c_ack_f = c_ack_f.wrapping_add(4);

            let warm_n = build_client_segment(
                c_seq_n,
                c_ack_n,
                ACK | PSH,
                peer_wnd,
                Some((c_ts_n, 0)),
                warm_req,
            );
            norm_srv.input(t, client_to_server_ip(), &warm_n).unwrap();
            let mut sink = [0u8; 64];
            assert_eq!(norm_srv.read(sid_n, &mut sink).unwrap(), warm_req.len());
            assert_eq!(norm_srv.write(sid_n, b"pong").unwrap(), 4);
            assert_eq!(drain_tx(&mut norm_srv, t).len(), 1);
            c_seq_n = c_seq_n.wrapping_add(warm_req.len() as u32);
            c_ack_n = c_ack_n.wrapping_add(4);
            c_ts_n = c_ts_n.wrapping_add(1);

            // Now deliver a `req_len`-byte request on both servers (retiring the warmup flight),
            // leaving `req_len - pre_read` bytes UNREAD before writing the reply!
            t += 200;
            let req: Vec<u8> = (0..req_len).map(|i| (i as u8).wrapping_mul(37).wrapping_add(1)).collect();
            let pkt_f = build_client_segment(
                c_seq_f,
                c_ack_f,
                ACK | PSH,
                peer_wnd,
                Some((c_ts_f, 0)),
                &req,
            );
            assert!(matches!(
                fast_srv.fast_path_rx_accept(slot_f, t as u32, key, &pkt_f),
                FastPathRxOutcome::FastData {
                    payload_len,
                    retired_tx_slot: 1,
                    ..
                } if usize::from(payload_len) == req_len
            ));
            let pkt_n = build_client_segment(
                c_seq_n,
                c_ack_n,
                ACK | PSH,
                peer_wnd,
                Some((c_ts_n, 0)),
                &req,
            );
            norm_srv.input(t, client_to_server_ip(), &pkt_n).unwrap();

            if pre_read != 0 {
                let mut partial = vec![0u8; pre_read];
                assert_eq!(norm_srv.read(sid_n, &mut partial).unwrap(), pre_read);
                assert_eq!(partial, req[..pre_read]);
            }

            // Inject the unread (or partial-read remainder) fast-RX frame zero-copy
            // into `Connection::receive` before writing the cold reply (using
            // `advance(pre_read)` to match a real promoted frame's pinned truesize).
            let mut frame = crate::RxFrame::copy_from_slice(&req);
            if pre_read != 0 {
                frame.advance(pre_read);
            }
            let mut unread = Some(frame);
            assert!(fast_srv.fast_path_inject_unread_rx(slot_f, &mut unread, t));
            assert!(unread.is_none(), "successful injection must consume frame");
            assert!(
                !fast_srv.fast_path_slot_hot(slot_f).unwrap().fast_ok(),
                "slot must exit RPC_FAST_OK after unread RX injection"
            );

            // Second injection while queue is already non-empty must fail atomically
            // and preserve the caller's frame intact.
            let mut extra = Some(crate::RxFrame::copy_from_slice(b"extra"));
            assert!(!fast_srv.fast_path_inject_unread_rx(slot_f, &mut extra, t));
            assert_eq!(extra.as_deref(), Some(&b"extra"[..]));

            // Write reply BEFORE draining unread bytes -> wire window must match normal
            // `select_receive_window` bit-for-bit!
            assert_eq!(fast_srv.write(sid_f, b"reply").unwrap(), 5);
            assert_eq!(norm_srv.write(sid_n, b"reply").unwrap(), 5);
            let fast_tx = drain_tx(&mut fast_srv, t);
            let norm_tx = drain_tx(&mut norm_srv, t);
            assert_eq!(fast_tx.len(), 1);
            assert_eq!(norm_tx.len(), 1);
            let fast_seg = wire::parse_unchecked(fast_tx[0].0, &fast_tx[0].1).unwrap();
            let norm_seg = wire::parse_unchecked(norm_tx[0].0, &norm_tx[0].1).unwrap();
            assert_eq!(
                fast_seg.header.window, norm_seg.header.window,
                "write-before-read wire window mismatch for req_len={req_len} pre_read={pre_read}"
            );
            assert_eq!(
                fast_seg.header.window, expected_wire_wnd,
                "expected exact wire window {expected_wire_wnd} for req_len={req_len} pre_read={pre_read}"
            );

            // Now read the injected unread bytes via ordinary `Endpoint::read` and
            // verify exact stream bytes, `receive_used`, and post-read window state.
            let mut got_f = vec![0u8; req_len];
            let mut got_n = vec![0u8; req_len];
            let nf = fast_srv.read(sid_f, &mut got_f).unwrap();
            let nn = norm_srv.read(sid_n, &mut got_n).unwrap();
            assert_eq!(nf, req_len - pre_read);
            assert_eq!(nn, req_len - pre_read);
            assert_eq!(&got_f[..nf], &req[pre_read..]);
            assert_eq!(&got_n[..nn], &req[pre_read..]);
            assert_eq!(
                fast_srv.transport_info(sid_f).unwrap().receive_used,
                0
            );
            assert_eq!(
                fast_srv.slots[sid_f.index()]
                    .as_ref()
                    .unwrap()
                    .connection
                    .fast_path_test_window_state()
                    .0,
                norm_srv.slots[sid_n.index()]
                    .as_ref()
                    .unwrap()
                    .connection
                    .fast_path_test_window_state()
                    .0,
            );
        }
    }

    #[test]
    fn parity_drs_small_fast_path_stays_fast_past_64kib_and_large_fast_path_grows_ssthresh() {
        let make_mbuf = |wire_bytes: &[u8], truesize: usize| -> crate::RxFrame {
            let mut vec = Vec::with_capacity(truesize.max(wire_bytes.len()));
            vec.extend_from_slice(wire_bytes);
            crate::RxFrame::from_vec(vec)
        };

        // Part 1: 5,000 x 17 B RPCs (`truesize = 2560`, `receive_tuned = true`,
        // `receive_capacity = 64 KiB`, `receive_capacity_max = 32 MiB`).
        // Crosses 64 KiB (~3,856 reqs) and grows `receive_capacity` to 32 MiB
        // while `rcv_ssthresh` stays 64 KiB (`count < 128` never calls `grow_window`).
        // Fast path must stay active (>99% — 100% here!) and match normal path bit-for-bit!
        {
            let mut s_cfg_fast = fast_path_endpoint_config(true, true);
            s_cfg_fast.connection.receive_capacity = 65_536;
            s_cfg_fast.connection.receive_capacity_max = 32 << 20;
            let mut s_cfg_norm = s_cfg_fast.clone();
            s_cfg_norm.connection.tcp_checksum_offload = false;

            let (_cf, mut fast_srv, _cid_f, sid_f, now_f) =
                establish_pair_with_cfg(fast_path_endpoint_config(true, false), s_cfg_fast);
            let (_cn, mut norm_srv, _cid_n, sid_n, now_n) =
                establish_pair_with_cfg(fast_path_endpoint_config(true, false), s_cfg_norm);
            assert_eq!(now_f, now_n);

            let slot_f = sid_f.index() as u32;
            let key = server_key();
            let mut t = now_f + 10_000;

            // One initial slow-path 17 B warmup exchange (matching real RPC startup,
            // initializing `rcv_rtt_time` and scaled window identically on both servers).
            let req17 = b"get key_000000001";
            assert_eq!(req17.len(), 17);
            for (srv, sid) in [(&mut fast_srv, sid_f), (&mut norm_srv, sid_n)] {
                let (_, snd_nxt, rcv_nxt, ts_r, _, _) = srv.slots[sid.index()]
                    .as_ref()
                    .unwrap()
                    .connection
                    .batch_test_snapshot(t);
                let pkt = build_client_segment(
                    rcv_nxt,
                    snd_nxt,
                    ACK | PSH,
                    32_768,
                    Some((ts_r.wrapping_add(1), 0)),
                    req17,
                );
                let frame = make_mbuf(&pkt, 2560);
                srv.input_frame(
                    t,
                    client_to_server_ip(),
                    0,
                    crate::Ipv4Options::default(),
                    frame,
                    crate::RxPacketMetadata::default(),
                )
                .unwrap();
                let mut sink = [0u8; 32];
                assert_eq!(srv.read(sid, &mut sink).unwrap(), 17);
                assert_eq!(srv.write(sid, b"val_0001").unwrap(), 8);
                assert_eq!(drain_tx(srv, t).len(), 1);
                let (_, snd_nxt2, rcv_nxt2, ts_r2, _, _) = srv.slots[sid.index()]
                    .as_ref()
                    .unwrap()
                    .connection
                    .batch_test_snapshot(t + 20);
                let ack = build_client_segment(
                    rcv_nxt2,
                    snd_nxt2,
                    ACK,
                    32_768,
                    Some((ts_r2.wrapping_add(1), 0)),
                    &[],
                );
                srv.input(t + 20, client_to_server_ip(), &ack).unwrap();
            }
            t += 100;

            fast_srv.fast_path_set_egress(sid_f, 1, 1480);
            let hot0 = *fast_srv.fast_path_slot_hot(slot_f).unwrap();
            assert!(hot0.fast_ok());

            let peer_wnd = hot0.peer_wnd_wire;
            let mut c_seq_f = hot0.rcv_nxt;
            let mut c_ack_f = hot0.snd_nxt;
            let mut c_ts_f = hot0.ts_recent.wrapping_add(1);
            let (_, n_snd_nxt, n_rcv_nxt, n_ts_recent, _, _) = norm_srv.slots[sid_n.index()]
                .as_ref()
                .unwrap()
                .connection
                .batch_test_snapshot(t);
            let mut c_seq_n = n_rcv_nxt;
            let mut c_ack_n = n_snd_nxt;
            let mut c_ts_n = n_ts_recent.wrapping_add(1);

            let mut hdr_out = [0u8; 32];
            let mut sink = [0u8; 64];
            let mut fast_hits = 0usize;
            for i in 0..5_000usize {
                let pkt_f = build_client_segment(
                    c_seq_f,
                    c_ack_f,
                    ACK | PSH,
                    peer_wnd,
                    Some((c_ts_f, 0)),
                    req17,
                );
                match fast_srv.fast_path_rx_accept(slot_f, t as u32, key, &pkt_f) {
                    FastPathRxOutcome::FastData { payload_len, .. } => {
                        assert_eq!(usize::from(payload_len), 17);
                        fast_hits += 1;
                    }
                    other => panic!("17 B RPC #{i} unexpectedly exited fast path: {other:?}"),
                }
                c_seq_f = c_seq_f.wrapping_add(17);
                c_ts_f = c_ts_f.wrapping_add(1);

                assert!(matches!(
                    fast_srv.fast_path_tx_reply(
                        slot_f,
                        t as u32,
                        (t / 1000) as u32,
                        8,
                        (i & 0x3fff) as u16,
                        &mut hdr_out,
                    ),
                    FastPathTxOutcome::Fast { .. }
                ));
                c_ack_f = c_ack_f.wrapping_add(8);
                let fast_wire = finalize_partial_tcp_checksum(&hdr_out[..32], b"val_0001");
                let fast_seg = wire::parse(server_to_client_ip(), &fast_wire).unwrap();

                let pkt_n = build_client_segment(
                    c_seq_n,
                    c_ack_n,
                    ACK | PSH,
                    peer_wnd,
                    Some((c_ts_n, 0)),
                    req17,
                );
                let frame_n = make_mbuf(&pkt_n, 2560);
                norm_srv
                    .input_frame(
                        t,
                        client_to_server_ip(),
                        0,
                        crate::Ipv4Options::default(),
                        frame_n,
                        crate::RxPacketMetadata::default(),
                    )
                    .unwrap();
                assert_eq!(norm_srv.read(sid_n, &mut sink).unwrap(), 17);
                assert_eq!(norm_srv.write(sid_n, b"val_0001").unwrap(), 8);
                let norm_tx = drain_tx(&mut norm_srv, t);
                assert_eq!(norm_tx.len(), 1);
                let norm_seg = wire::parse_unchecked(norm_tx[0].0, &norm_tx[0].1).unwrap();
                c_seq_n = c_seq_n.wrapping_add(17);
                c_ack_n = c_ack_n.wrapping_add(8);
                c_ts_n = c_ts_n.wrapping_add(1);

                assert_eq!(
                    fast_seg.header.window, norm_seg.header.window,
                    "wire window mismatch on 17 B RPC #{i}"
                );
                t += 50;
            }
            assert_eq!(fast_hits, 5_000, "all 5,000 x 17 B RPCs must stay on fast path");
            let hot_end = *fast_srv.fast_path_slot_hot(slot_f).unwrap();
            assert!(hot_end.fast_ok(), "RPC_FAST_OK must remain active past 64 KiB");
            assert_ne!(
                hot_end.hot_flags & FAST_PATH_FLAG_RCV_GROW_NEEDED,
                0,
                "RPC_FLAG_RCV_GROW_NEEDED must be armed once receive_capacity > rcv_ssthresh"
            );

            // Acknowledge final reply on both, sync to cold, and verify bit-exact
            // `receive_capacity`, `rcv_ssthresh`, `advertised_window`, and re-graduation!
            let ack_f =
                build_client_segment(c_seq_f, c_ack_f, ACK, peer_wnd, Some((c_ts_f, 0)), &[]);
            assert!(matches!(
                fast_srv.fast_path_rx_accept(slot_f, t as u32, key, &ack_f),
                FastPathRxOutcome::FastPureAck { .. }
            ));
            let ack_n =
                build_client_segment(c_seq_n, c_ack_n, ACK, peer_wnd, Some((c_ts_n, 0)), &[]);
            norm_srv.input(t, client_to_server_ip(), &ack_n).unwrap();

            fast_srv.on_timeout(t, 16).unwrap();
            let _ = fast_srv.fast_path_invalidate_slot(slot_f).unwrap();
            let (f_adv, f_edge, f_cap, f_ssthresh) = fast_srv.slots[sid_f.index()]
                .as_ref()
                .unwrap()
                .connection
                .fast_path_test_window_state();
            let (n_adv, n_edge, n_cap, n_ssthresh) = norm_srv.slots[sid_n.index()]
                .as_ref()
                .unwrap()
                .connection
                .fast_path_test_window_state();
            assert!(f_cap > 65_536, "DRS must have raised receive_capacity > 64 KiB, got {f_cap}");
            assert!(n_cap > 65_536, "normal DRS must have raised receive_capacity > 64 KiB, got {n_cap}");
            // Fast path polls DRS at 32 KiB sequence crossings (1 cold call per
            // ~1,927 x 17 B RPCs), so `copied` at first crossing is within +32 KiB
            // of `norm_srv`, while `rcv_ssthresh` and every wire window are bit-exact.
            assert!(
                f_cap >= n_cap && f_cap <= n_cap.saturating_mul(2),
                "fast DRS receive_capacity ({f_cap}) should track normal ({n_cap}) within one 32 KiB DRS sample quantum"
            );
            assert_eq!(f_ssthresh, 65_536);
            assert_eq!(f_ssthresh, n_ssthresh, "rcv_ssthresh mismatch after 5,000 x 17 B RPCs");
            assert_eq!(f_adv, n_adv, "advertised_window mismatch after 5,000 x 17 B RPCs");
            assert_eq!(
                f_edge.distance_from(Seq(c_seq_f)),
                n_edge.distance_from(Seq(c_seq_n)),
                "advertised_edge mismatch after 5,000 x 17 B RPCs"
            );

            // Re-graduating while `rcv_ssthresh < receive_capacity` must SUCCEED
            // (never permanently banned from RPC_FAST_OK!).
            fast_srv.fast_path_set_egress(sid_f, 1, 1480);
            let hot_rearmed = *fast_srv.fast_path_slot_hot(slot_f).unwrap();
            assert!(
                hot_rearmed.fast_ok(),
                "must re-graduate to RPC_FAST_OK while rcv_ssthresh < receive_capacity"
            );
            assert_ne!(hot_rearmed.hot_flags & FAST_PATH_FLAG_RCV_GROW_NEEDED, 0);
        }

        // Part 2: Large 1448 B requests (`truesize = 2560`, `receive_tuned = true`,
        // `receive_capacity = 64 KiB`, `receive_capacity_max = 32 MiB`): once DRS
        // raises `receive_capacity`, `req_len >= 128` falls back cleanly so
        // `grow_window(1448, 2560)` raises `rcv_ssthresh` identically to normal path!
        {
            let mut s_cfg_fast = fast_path_endpoint_config(true, true);
            s_cfg_fast.connection.receive_capacity = 65_536;
            s_cfg_fast.connection.receive_capacity_max = 32 << 20;
            let mut s_cfg_norm = s_cfg_fast.clone();
            s_cfg_norm.connection.tcp_checksum_offload = false;

            let (_cf, mut fast_srv, _cid_f, sid_f, now_f) =
                establish_pair_with_cfg(fast_path_endpoint_config(true, false), s_cfg_fast);
            let (_cn, mut norm_srv, _cid_n, sid_n, now_n) =
                establish_pair_with_cfg(fast_path_endpoint_config(true, false), s_cfg_norm);
            assert_eq!(now_f, now_n);

            let slot_f = sid_f.index() as u32;
            let key = server_key();
            let mut t = now_f + 10_000;
            let req1448 = vec![0x5au8; 1448];
            let mut sink = vec![0u8; 2048];

            // Warmup 1448 B exchange on both so `rcv_rtt_time` and `rcv_scaling` start identically.
            for (srv, sid) in [(&mut fast_srv, sid_f), (&mut norm_srv, sid_n)] {
                let (_, snd_nxt, rcv_nxt, ts_r, _, _) = srv.slots[sid.index()]
                    .as_ref()
                    .unwrap()
                    .connection
                    .batch_test_snapshot(t);
                let pkt = build_client_segment(
                    rcv_nxt,
                    snd_nxt,
                    ACK | PSH,
                    32_768,
                    Some((ts_r.wrapping_add(1), 0)),
                    &req1448,
                );
                let frame = make_mbuf(&pkt, 2560);
                srv.input_frame(
                    t,
                    client_to_server_ip(),
                    0,
                    crate::Ipv4Options::default(),
                    frame,
                    crate::RxPacketMetadata::default(),
                )
                .unwrap();
                assert_eq!(srv.read(sid, &mut sink).unwrap(), 1448);
                assert_eq!(srv.write(sid, b"ok").unwrap(), 2);
                assert_eq!(drain_tx(srv, t).len(), 1);
                let (_, snd_nxt2, rcv_nxt2, ts_r2, _, _) = srv.slots[sid.index()]
                    .as_ref()
                    .unwrap()
                    .connection
                    .batch_test_snapshot(t + 20);
                let ack = build_client_segment(
                    rcv_nxt2,
                    snd_nxt2,
                    ACK,
                    32_768,
                    Some((ts_r2.wrapping_add(1), 0)),
                    &[],
                );
                srv.input(t + 20, client_to_server_ip(), &ack).unwrap();
            }
            t += 100;

            fast_srv.fast_path_set_egress(sid_f, 1, 1480);
            let hot0 = *fast_srv.fast_path_slot_hot(slot_f).unwrap();
            assert!(hot0.fast_ok());

            let peer_wnd = hot0.peer_wnd_wire;
            let mut c_seq_f = hot0.rcv_nxt;
            let mut c_ack_f = hot0.snd_nxt;
            let mut c_ts_f = hot0.ts_recent.wrapping_add(1);
            let (_, n_snd_nxt, n_rcv_nxt, n_ts_recent, _, _) = norm_srv.slots[sid_n.index()]
                .as_ref()
                .unwrap()
                .connection
                .batch_test_snapshot(t);
            let mut c_seq_n = n_rcv_nxt;
            let mut c_ack_n = n_snd_nxt;
            let mut c_ts_n = n_ts_recent.wrapping_add(1);

            let mut hdr_out = [0u8; 32];
            let mut fast_count = 0usize;
            let mut slow_grow_count = 0usize;
            for i in 0..70usize {
                let pkt_f = build_client_segment(
                    c_seq_f,
                    c_ack_f,
                    ACK | PSH,
                    peer_wnd,
                    Some((c_ts_f, 0)),
                    &req1448,
                );
                let fast_wnd = match fast_srv.fast_path_rx_accept(slot_f, t as u32, key, &pkt_f) {
                    FastPathRxOutcome::FastData { .. } => {
                        fast_count += 1;
                        assert!(matches!(
                            fast_srv.fast_path_tx_reply(
                                slot_f,
                                t as u32,
                                (t / 1000) as u32,
                                2,
                                (i & 0x3fff) as u16,
                                &mut hdr_out,
                            ),
                            FastPathTxOutcome::Fast { .. }
                        ));
                        let wire = finalize_partial_tcp_checksum(&hdr_out[..32], b"ok");
                        wire::parse(server_to_client_ip(), &wire).unwrap().header.window
                    }
                    FastPathRxOutcome::SlowPath => {
                        slow_grow_count += 1;
                        // Retire live fast-path flight before cold handoff, matching ntcp-native.
                        if fast_srv.fast_path_slot_hot(slot_f).unwrap().has_flight() {
                            assert!(fast_srv.fast_path_retire_evicted_slot(slot_f, b"ok"));
                        }
                        let frame_f = make_mbuf(&pkt_f, 2560);
                        fast_srv
                            .input_frame(
                                t,
                                client_to_server_ip(),
                                0,
                                crate::Ipv4Options::default(),
                                frame_f,
                                crate::RxPacketMetadata::default(),
                            )
                            .unwrap();
                        assert_eq!(fast_srv.read(sid_f, &mut sink).unwrap(), 1448);
                        assert_eq!(fast_srv.write(sid_f, b"ok").unwrap(), 2);
                        let tx_f = drain_tx(&mut fast_srv, t);
                        assert_eq!(tx_f.len(), 1);
                        wire::parse_unchecked(tx_f[0].0, &tx_f[0].1).unwrap().header.window
                    }
                    other => panic!("unexpected outcome: {other:?}"),
                };
                c_seq_f = c_seq_f.wrapping_add(1448);
                c_ack_f = c_ack_f.wrapping_add(2);
                c_ts_f = c_ts_f.wrapping_add(1);

                let pkt_n = build_client_segment(
                    c_seq_n,
                    c_ack_n,
                    ACK | PSH,
                    peer_wnd,
                    Some((c_ts_n, 0)),
                    &req1448,
                );
                let frame_n = make_mbuf(&pkt_n, 2560);
                norm_srv
                    .input_frame(
                        t,
                        client_to_server_ip(),
                        0,
                        crate::Ipv4Options::default(),
                        frame_n,
                        crate::RxPacketMetadata::default(),
                    )
                    .unwrap();
                assert_eq!(norm_srv.read(sid_n, &mut sink).unwrap(), 1448);
                assert_eq!(norm_srv.write(sid_n, b"ok").unwrap(), 2);
                let tx_n = drain_tx(&mut norm_srv, t);
                assert_eq!(tx_n.len(), 1);
                let norm_wnd = wire::parse_unchecked(tx_n[0].0, &tx_n[0].1).unwrap().header.window;
                c_seq_n = c_seq_n.wrapping_add(1448);
                c_ack_n = c_ack_n.wrapping_add(2);
                c_ts_n = c_ts_n.wrapping_add(1);

                assert_eq!(
                    fast_wnd, norm_wnd,
                    "wire window mismatch on 1448 B RPC #{i}"
                );
                t += 50;
            }
            assert!(fast_count >= 40, "initial 64 KiB of 1448 B RPCs should run on fast path");
            assert!(slow_grow_count > 0, "1448 B RPCs past DRS growth must fall back to grow rcv_ssthresh");

            let (f_adv, _, f_cap, f_ssthresh) = fast_srv.slots[sid_f.index()]
                .as_ref()
                .unwrap()
                .connection
                .fast_path_test_window_state();
            let (n_adv, _, n_cap, n_ssthresh) = norm_srv.slots[sid_n.index()]
                .as_ref()
                .unwrap()
                .connection
                .fast_path_test_window_state();
            assert!(f_ssthresh > 65_536, "rcv_ssthresh must grow above 64 KiB on 1448 B RPCs, got {f_ssthresh}");
            assert_eq!(f_ssthresh, n_ssthresh, "rcv_ssthresh must match normal path bit-for-bit");
            assert_eq!(f_cap, n_cap, "receive_capacity must match normal path bit-for-bit");
            assert_eq!(f_adv, n_adv, "advertised_window must match normal path bit-for-bit");
        }
    }

    #[test]
    fn fast_path_fast_candidate_quick_contract() {
        for (i, r) in FastPathRxFallbackReason::ALL.iter().enumerate() {
            assert_eq!(r.index(), i);
            assert!(!r.name().is_empty());
        }
        for (i, r) in FastPathTxFallbackReason::ALL.iter().enumerate() {
            assert_eq!(r.index(), i);
            assert!(!r.name().is_empty());
        }

        let (_c, mut srv, _cid, sid, now) =
            establish_pair_with_cfg(fast_path_endpoint_config(true, false), fast_path_endpoint_config(true, true));
        let t = now + 5_000;
        // Clean established IPv4 connection is immediately a quick candidate.
        assert!(srv.fast_path_candidate_quick(sid));

        // Once armed (`FAST_PATH_OK`), quick check returns `false` (already fast).
        srv.fast_path_set_egress(sid, 1, 1480);
        assert!(srv.fast_path_slot_hot(sid.index() as u32).unwrap().fast_ok());
        assert!(!srv.fast_path_candidate_quick(sid));

        // Invalidate slot -> quick candidate returns `true` again while idle.
        assert!(srv.fast_path_invalidate_slot(sid.index() as u32).is_some());
        assert!(srv.fast_path_candidate_quick(sid));

        // Mid-flight data -> NOT eligible (skip route/egress prep!).
        assert_eq!(srv.write(sid, b"mid-flight").unwrap(), 10);
        assert!(!srv.fast_path_candidate_quick(sid));
        let tx = drain_tx(&mut srv, t);
        assert_eq!(tx.len(), 1);
        assert!(!srv.fast_path_candidate_quick(sid));

        // Retire flight via ACK -> immediately eligible again!
        let (_, snd_nxt, rcv_nxt, ts_r, _, _) = srv.slots[sid.index()]
            .as_ref()
            .unwrap()
            .connection
            .batch_test_snapshot(t + 20);
        let ack = build_client_segment(
            rcv_nxt,
            snd_nxt,
            ACK,
            32_768,
            Some((ts_r.wrapping_add(1), 0)),
            &[],
        );
        srv.input(t + 20, client_to_server_ip(), &ack).unwrap();
        assert!(srv.fast_path_candidate_quick(sid));

        // Unread RX queued -> NOT eligible until read drains it!
        let req = build_client_segment(
            rcv_nxt,
            snd_nxt,
            ACK | PSH,
            32_768,
            Some((ts_r.wrapping_add(2), 0)),
            b"pending-rx",
        );
        srv.input(t + 30, client_to_server_ip(), &req).unwrap();
        assert!(!srv.fast_path_candidate_quick(sid));
        let mut buf = [0u8; 32];
        assert_eq!(srv.read(sid, &mut buf).unwrap(), 10);
        assert!(srv.fast_path_candidate_quick(sid));
    }

    fn cubic_hystart_server_cfg(offload: bool) -> EndpointConfig {
        let mut cfg = fast_path_endpoint_config(true, offload);
        cfg.connection.congestion_algorithm = crate::CongestionAlgorithm::Cubic;
        cfg.connection.cubic_hystart = true;
        cfg.connection.initial_window = crate::InitialWindow::Iw10;
        cfg.connection.sack = true;
        cfg.connection.rack = true;
        cfg.connection.tlp = true;
        cfg.connection.send_capacity = 524_288;
        cfg.connection.receive_capacity = 524_288;
        cfg.connection.rto_min_us = 200_000;
        cfg
    }

    #[test]
    fn merge_gate_hystart_multi_round_replay_matches_normal_every_round_and_css_entry() {
        let mut client_cfg = fast_path_endpoint_config(true, false);
        client_cfg.connection.sack = true;
        client_cfg.connection.receive_capacity = 524_288;
        client_cfg.connection.send_capacity = 524_288;

        let (_cf, mut fast_srv, _cid_f, sid_f, now_f) = establish_pair_with_cfg(
            client_cfg.clone(),
            cubic_hystart_server_cfg(true),
        );
        let (_cn, mut norm_srv, _cid_n, sid_n, now_n) = establish_pair_with_cfg(
            client_cfg,
            cubic_hystart_server_cfg(false),
        );
        assert_eq!(now_f, now_n);

        let slot_f = sid_f.index() as u32;
        let key = server_key();
        let mut t = now_f + 20_000;

        // Arm fast server on RPC_FAST_OK right after establishment.
        fast_srv.fast_path_set_egress(sid_f, 1, 1480);
        let hot0 = *fast_srv.fast_path_slot_hot(slot_f).unwrap();
        assert!(hot0.fast_ok());
        let mss = usize::from(hot0.mss);
        assert_eq!(mss, 1448);

        let peer_wnd = hot0.peer_wnd_wire;
        let c_seq_f = hot0.rcv_nxt;
        let mut c_ts_f = hot0.ts_recent.wrapping_add(1);
        let (_, _, n_rcv_nxt, n_ts_recent, _, _) = norm_srv.slots[sid_n.index()]
            .as_ref()
            .unwrap()
            .connection
            .batch_test_snapshot(t);
        let c_seq_n = n_rcv_nxt;
        let mut c_ts_n = n_ts_recent.wrapping_add(1);

        // Verify initial HyStart++ state matches before Round 0.
        assert_eq!(
            fast_srv.slots[sid_f.index()].as_ref().unwrap().connection.fast_path_test_hystart_full(),
            norm_srv.slots[sid_n.index()].as_ref().unwrap().connection.fast_path_test_hystart_full(),
        );

        let seg_payload = vec![0x7bu8; mss];
        let mut hdr_out = [0u8; 32];
        // Round RTT trace (us):
        //  Round 0: 2_000 us baseline (10 segs = IW10, >= 8 samples -> sets last_min = 2_000)
        //  Round 1: 8_000 us spike (8_000 - 2_000 = 6_000 >= MIN_RTT_THRESH 4_000 -> ENTERS CSS!)
        //  Rounds 2..=6: 9_000 us (5 CSS rounds -> EXITS CSS into CUBIC CA on Round 5/6!)
        //  Round 7: 9_000 us in CUBIC Congestion Avoidance!
        let round_rtts_us: [u64; 8] = [
            2_000, 8_000, 9_000, 9_000, 9_000, 9_000, 9_000, 9_000,
        ];
        let mut fast_css_entry_round: Option<usize> = None;
        let mut norm_css_entry_round: Option<usize> = None;
        let mut fast_ca_entry_round: Option<usize> = None;
        let mut norm_ca_entry_round: Option<usize> = None;

        for (round, &rtt_us) in round_rtts_us.iter().enumerate() {
            // Send exact full cwnd worth of full-MSS segments (all fit in cwnd & snd_wnd).
            let (cwnd_f, _, _, _, _, _, _, _, _) =
                fast_srv.slots[sid_f.index()].as_ref().unwrap().connection.fast_path_test_pipe_state();
            let (cwnd_n, _, _, _, _, _, _, _, _) =
                norm_srv.slots[sid_n.index()].as_ref().unwrap().connection.fast_path_test_pipe_state();
            assert_eq!(cwnd_f, cwnd_n, "pre-round {round} cwnd mismatch");
            let segs = (cwnd_f as usize / mss).clamp(8, 32);

            let tx_time = t;
            let mut fast_ends = Vec::with_capacity(segs);
            let mut norm_ends = Vec::with_capacity(segs);
            for s_idx in 0..segs {
                let out = fast_srv.fast_path_tx_reply_pipelined(
                    slot_f,
                    tx_time as u32,
                    (tx_time / 1000) as u32,
                    mss as u16,
                    0,
                    0,
                    &mut hdr_out,
                );
                let FastPathPipeTxOutcome::Fast { seq_end, in_flight_segs, .. } = out else {
                    panic!("round {round} seg {s_idx}: expected Fast TX, got {out:?}");
                };
                assert_eq!(in_flight_segs as usize, s_idx + 1);
                fast_ends.push(seq_end);

                // Mirror exact 1-segment write+tx on normal server at same timestamp.
                assert_eq!(norm_srv.write(sid_n, &seg_payload).unwrap(), mss);
                let tx_n = drain_tx(&mut norm_srv, tx_time);
                assert_eq!(tx_n.len(), 1);
                let parsed_n = wire::parse_unchecked(tx_n[0].0, &tx_n[0].1).unwrap();
                norm_ends.push(parsed_n.header.sequence.wrapping_add(mss as u32));
            }

            // Deliver 1 ACK per segment in the round (so HyStart++ gets >= 8 distinct samples!).
            let ack_base_t = tx_time + rtt_us;
            for s_idx in 0..segs {
                let ack_t = ack_base_t + (s_idx as u64) * 5;
                let c_ack_f = fast_ends[s_idx];
                let c_ack_n = norm_ends[s_idx];
                c_ts_f = c_ts_f.wrapping_add(1);
                c_ts_n = c_ts_n.wrapping_add(1);

                let pkt_f = build_client_segment(
                    c_seq_f,
                    c_ack_f,
                    ACK,
                    peer_wnd,
                    Some((c_ts_f, 0)),
                    &[],
                );
                let rx_f = fast_srv.fast_path_rx_accept_pipelined(slot_f, ack_t as u32, key, &pkt_f);
                assert!(
                    matches!(
                        rx_f,
                        FastPathPipeRxOutcome::FastPureAck {
                            acked_bytes,
                            in_flight_segs,
                            ..
                        } if acked_bytes == mss as u32 && in_flight_segs as usize == segs - 1 - s_idx
                    ),
                    "round {round} ack {s_idx}: unexpected {rx_f:?}"
                );

                let pkt_n = build_client_segment(
                    c_seq_n,
                    c_ack_n,
                    ACK,
                    peer_wnd,
                    Some((c_ts_n, 0)),
                    &[],
                );
                norm_srv.input(ack_t, client_to_server_ip(), &pkt_n).unwrap();

                let hs_f = fast_srv.slots[sid_f.index()]
                    .as_ref()
                    .unwrap()
                    .connection
                    .fast_path_test_hystart_full();
                let hs_n = norm_srv.slots[sid_n.index()]
                    .as_ref()
                    .unwrap()
                    .connection
                    .fast_path_test_hystart_full();
                if fast_css_entry_round.is_none()
                    && hs_f.is_some_and(|h| h.5.is_some())
                {
                    fast_css_entry_round = Some(round);
                }
                if norm_css_entry_round.is_none()
                    && hs_n.is_some_and(|h| h.5.is_some())
                {
                    norm_css_entry_round = Some(round);
                }
            }

            // Assert IDENTICAL HyStart++ full state + cwnd + ssthresh after EVERY round!
            let hs_f = fast_srv.slots[sid_f.index()]
                .as_ref()
                .unwrap()
                .connection
                .fast_path_test_hystart_full();
            let hs_n = norm_srv.slots[sid_n.index()]
                .as_ref()
                .unwrap()
                .connection
                .fast_path_test_hystart_full();
            // Compare all sequence-relative HyStart++ fields (window_end/unpaced_end
            // are None once drained; last_min, current_min, samples, baseline,
            // css_rounds, fraction must be bit-for-bit identical!).
            assert_eq!(
                hs_f.map(|h| (h.0.is_some(), h.1.is_some(), h.2, h.3, h.4, h.5, h.6, h.7)),
                hs_n.map(|h| (h.0.is_some(), h.1.is_some(), h.2, h.3, h.4, h.5, h.6, h.7)),
                "HyStart++ state diverged at end of round {round}: fast={hs_f:?} norm={hs_n:?}"
            );
            let (cwnd_f, ssthresh_f, _, _, _, _, _, _, _) =
                fast_srv.slots[sid_f.index()].as_ref().unwrap().connection.fast_path_test_pipe_state();
            let (cwnd_n, ssthresh_n, _, _, _, _, _, _, _) =
                norm_srv.slots[sid_n.index()].as_ref().unwrap().connection.fast_path_test_pipe_state();
            assert_eq!(cwnd_f, cwnd_n, "cwnd mismatch at end of round {round}");
            assert_eq!(ssthresh_f, ssthresh_n, "ssthresh mismatch at end of round {round}");
            assert!(
                fast_srv.fast_path_slot_hot(slot_f).unwrap().fast_ok(),
                "fast server stayed on RPC_FAST_OK through round {round}"
            );

            if fast_ca_entry_round.is_none() && hs_f.is_none() {
                fast_ca_entry_round = Some(round);
            }
            if norm_ca_entry_round.is_none() && hs_n.is_none() {
                norm_ca_entry_round = Some(round);
            }

            t = ack_base_t + (segs as u64) * 5 + 1_000;
        }

        assert_eq!(
            fast_css_entry_round,
            Some(1),
            "both paths must enter CSS on round 1"
        );
        assert_eq!(
            fast_css_entry_round, norm_css_entry_round,
            "fast and normal paths must enter CSS on the exact same round"
        );
        assert!(
            fast_ca_entry_round.is_some(),
            "both paths must exit CSS into CUBIC CA after 5 CSS rounds"
        );
        assert_eq!(
            fast_ca_entry_round, norm_ca_entry_round,
            "fast and normal paths must exit CSS into CUBIC CA on the exact same round"
        );

        // Final cold sync must preserve exact RTT/cwnd/ssthresh parity.
        let _ = fast_srv.fast_path_invalidate_slot(slot_f);
        assert_eq!(
            fast_srv.slots[sid_f.index()].as_ref().unwrap().connection.fast_path_test_rtt_state(),
            norm_srv.slots[sid_n.index()].as_ref().unwrap().connection.fast_path_test_rtt_state(),
        );
    }

    #[test]
    fn merge_gate_rtt_rto_matches_actual_packet_tx_timestamps_single_and_pipelined() {
        let mut client_cfg = fast_path_endpoint_config(true, false);
        client_cfg.connection.sack = true;
        client_cfg.connection.receive_capacity = 262_144;

        // Part A: Single-flight varied TX departure timestamps & RTTs.
        {
            let (_cf, mut fast_srv, _cid_f, sid_f, now_f) = establish_pair_with_cfg(
                client_cfg.clone(),
                cubic_hystart_server_cfg(true),
            );
            let (_cn, mut norm_srv, _cid_n, sid_n, now_n) = establish_pair_with_cfg(
                client_cfg.clone(),
                cubic_hystart_server_cfg(false),
            );
            assert_eq!(now_f, now_n);
            let slot_f = sid_f.index() as u32;
            let key = server_key();
            let mut t = now_f + 10_000;

            fast_srv.fast_path_set_egress(sid_f, 1, 1480);
            let hot0 = *fast_srv.fast_path_slot_hot(slot_f).unwrap();
            assert!(hot0.fast_ok());
            let peer_wnd = hot0.peer_wnd_wire;
            let c_seq_f = hot0.rcv_nxt;
            let mut c_ts_f = hot0.ts_recent.wrapping_add(1);
            let (_, _, c_seq_n, mut c_ts_n, _, _) = norm_srv.slots[sid_n.index()]
                .as_ref()
                .unwrap()
                .connection
                .batch_test_snapshot(t);
            c_ts_n = c_ts_n.wrapping_add(1);

            let mut hdr_out = [0u8; 32];
            let rtts_us: [u64; 6] = [13, 147, 5_200, 38, 890, 12];
            for (i, &rtt_us) in rtts_us.iter().enumerate() {
                let tx_t = t + 50 + (i as u64) * 17;
                let out = fast_srv.fast_path_tx_reply_pipelined(
                    slot_f,
                    tx_t as u32,
                    (tx_t / 1000) as u32,
                    64,
                    0,
                    0,
                    &mut hdr_out,
                );
                let FastPathPipeTxOutcome::Fast { seq_end, .. } = out else {
                    panic!("single-flight TX #{i} failed: {out:?}");
                };
                assert_eq!(norm_srv.write(sid_n, &[0x33u8; 64]).unwrap(), 64);
                let tx_n = drain_tx(&mut norm_srv, tx_t);
                assert_eq!(tx_n.len(), 1);
                let n_end = wire::parse_unchecked(tx_n[0].0, &tx_n[0].1)
                    .unwrap()
                    .header
                    .sequence
                    .wrapping_add(64);

                let ack_t = tx_t + rtt_us;
                let pkt_f = build_client_segment(c_seq_f, seq_end, ACK, peer_wnd, Some((c_ts_f, 0)), &[]);
                assert!(matches!(
                    fast_srv.fast_path_rx_accept_pipelined(slot_f, ack_t as u32, key, &pkt_f),
                    FastPathPipeRxOutcome::FastPureAck { acked_bytes: 64, in_flight_segs: 0, .. }
                ));
                let pkt_n = build_client_segment(c_seq_n, n_end, ACK, peer_wnd, Some((c_ts_n, 0)), &[]);
                norm_srv.input(ack_t, client_to_server_ip(), &pkt_n).unwrap();
                c_ts_f = c_ts_f.wrapping_add(1);
                c_ts_n = c_ts_n.wrapping_add(1);
                t = ack_t + 100;
            }
            let _ = fast_srv.fast_path_invalidate_slot(slot_f);
            let rtt_f = fast_srv.slots[sid_f.index()].as_ref().unwrap().connection.fast_path_test_rtt_state();
            let rtt_n = norm_srv.slots[sid_n.index()].as_ref().unwrap().connection.fast_path_test_rtt_state();
            assert_eq!(rtt_f, rtt_n, "single-flight RTT/RTO/min_rtt diverged from normal path");
            assert_eq!(rtt_f.4, Some(12), "exact 1 us LAN min_rtt must be 12 us");
        }

        // Part B: Multi-in-flight staggered TX timestamps, partial ACK (no RTT),
        // coalesced ACK (uses newest retired flight TX timestamp, NOT hot.last_tx_us!),
        // causal-round-gated ACK, and post-gate fresh ACK.
        {
            let (_cf, mut fast_srv, _cid_f, sid_f, now_f) = establish_pair_with_cfg(
                client_cfg.clone(),
                cubic_hystart_server_cfg(true),
            );
            let (_cn, mut norm_srv, _cid_n, sid_n, now_n) = establish_pair_with_cfg(
                client_cfg,
                cubic_hystart_server_cfg(false),
            );
            assert_eq!(now_f, now_n);
            let slot_f = sid_f.index() as u32;
            let key = server_key();
            let base_t = now_f + 10_000;

            fast_srv.fast_path_set_egress(sid_f, 1, 1480);
            let hot0 = *fast_srv.fast_path_slot_hot(slot_f).unwrap();
            assert!(hot0.fast_ok());
            let peer_wnd = hot0.peer_wnd_wire;
            let c_seq_f = hot0.rcv_nxt;
            let mut c_ts_f = hot0.ts_recent.wrapping_add(1);
            let (_, _, c_seq_n, mut c_ts_n, _, _) = norm_srv.slots[sid_n.index()]
                .as_ref()
                .unwrap()
                .connection
                .batch_test_snapshot(base_t);
            c_ts_n = c_ts_n.wrapping_add(1);

            let mut hdr_out = [0u8; 32];
            // Send 4 flights at staggered departure timestamps:
            // F0: +0 us (64 B), F1: +50 us (64 B), F2: +120 us (64 B), F3: +400 us (64 B).
            let tx_offsets: [u64; 4] = [0, 50, 120, 400];
            let mut f_ends = [0u32; 4];
            let mut n_ends = [0u32; 4];
            for (i, &off) in tx_offsets.iter().enumerate() {
                let tx_t = base_t + off;
                let FastPathPipeTxOutcome::Fast { seq_end, in_flight_segs, .. } = fast_srv
                    .fast_path_tx_reply_pipelined(slot_f, tx_t as u32, (tx_t / 1000) as u32, 64, 0, 0, &mut hdr_out)
                else {
                    panic!("staggered flight #{i} failed");
                };
                assert_eq!(in_flight_segs as usize, i + 1);
                f_ends[i] = seq_end;

                assert_eq!(norm_srv.write(sid_n, &[0x44u8; 64]).unwrap(), 64);
                let tx_n = drain_tx(&mut norm_srv, tx_t);
                assert_eq!(tx_n.len(), 1);
                n_ends[i] = wire::parse_unchecked(tx_n[0].0, &tx_n[0].1)
                    .unwrap()
                    .header
                    .sequence
                    .wrapping_add(64);
            }

            // 1. Partial ACK covering first 32 B of F0 at base_t + 450: MUST NOT sample RTT!
            let partial_t = base_t + 450;
            let partial_f = f_ends[0].wrapping_sub(32);
            let partial_n = n_ends[0].wrapping_sub(32);
            let pkt_f = build_client_segment(c_seq_f, partial_f, ACK, peer_wnd, Some((c_ts_f, 0)), &[]);
            assert!(matches!(
                fast_srv.fast_path_rx_accept_pipelined(slot_f, partial_t as u32, key, &pkt_f),
                FastPathPipeRxOutcome::FastPureAck { acked_bytes: 32, in_flight_segs: 4, .. }
            ));
            let pkt_n = build_client_segment(c_seq_n, partial_n, ACK, peer_wnd, Some((c_ts_n, 0)), &[]);
            norm_srv.input(partial_t, client_to_server_ip(), &pkt_n).unwrap();
            c_ts_f = c_ts_f.wrapping_add(1);
            c_ts_n = c_ts_n.wrapping_add(1);

            // 2. Coalesced ACK retiring F0 + F1 at base_t + 500:
            //    Must time F1's ACTUAL TX timestamp (base_t + 50) -> RTT = 450 us
            //    (NOT F3's hot.last_tx_us = base_t + 400 -> 100 us!).
            let ack1_t = base_t + 500;
            let pkt_f = build_client_segment(c_seq_f, f_ends[1], ACK, peer_wnd, Some((c_ts_f, 0)), &[]);
            assert!(matches!(
                fast_srv.fast_path_rx_accept_pipelined(slot_f, ack1_t as u32, key, &pkt_f),
                FastPathPipeRxOutcome::FastPureAck { acked_bytes: 96, in_flight_segs: 2, .. }
            ));
            let pkt_n = build_client_segment(c_seq_n, n_ends[1], ACK, peer_wnd, Some((c_ts_n, 0)), &[]);
            norm_srv.input(ack1_t, client_to_server_ip(), &pkt_n).unwrap();
            c_ts_f = c_ts_f.wrapping_add(1);
            c_ts_n = c_ts_n.wrapping_add(1);

            assert_eq!(
                fast_srv.slots[sid_f.index()].as_ref().unwrap().connection.fast_path_test_rtt_state().0,
                norm_srv.slots[sid_n.index()].as_ref().unwrap().connection.fast_path_test_rtt_state().0,
                "coalesced ACK SRTT must match F1's actual TX timestamp (450 us), not F3's last_tx_us"
            );

            // 3. ACK retiring F2 (sent at base_t + 120 < rtt_sample_after = base_t + 500) at base_t + 600:
            //    Causal-round gate MUST suppress SRTT/RTTVAR update (matching normal path!).
            let ack2_t = base_t + 600;
            let pkt_f = build_client_segment(c_seq_f, f_ends[2], ACK, peer_wnd, Some((c_ts_f, 0)), &[]);
            assert!(matches!(
                fast_srv.fast_path_rx_accept_pipelined(slot_f, ack2_t as u32, key, &pkt_f),
                FastPathPipeRxOutcome::FastPureAck { acked_bytes: 64, in_flight_segs: 1, .. }
            ));
            let pkt_n = build_client_segment(c_seq_n, n_ends[2], ACK, peer_wnd, Some((c_ts_n, 0)), &[]);
            norm_srv.input(ack2_t, client_to_server_ip(), &pkt_n).unwrap();
            c_ts_f = c_ts_f.wrapping_add(1);
            c_ts_n = c_ts_n.wrapping_add(1);

            // 4. Send F4 at base_t + 700 (>= rtt_sample_after = base_t + 500), then ACK F3+F4 at base_t + 735:
            //    Must sample F4's actual TX timestamp -> RTT = 35 us!
            let tx4_t = base_t + 700;
            let FastPathPipeTxOutcome::Fast { seq_end: f4_end, in_flight_segs, .. } = fast_srv
                .fast_path_tx_reply_pipelined(slot_f, tx4_t as u32, (tx4_t / 1000) as u32, 64, 0, 0, &mut hdr_out)
            else {
                panic!("flight F4 failed");
            };
            assert_eq!(in_flight_segs, 2);
            assert_eq!(norm_srv.write(sid_n, &[0x55u8; 64]).unwrap(), 64);
            let tx_n4 = drain_tx(&mut norm_srv, tx4_t);
            let n4_end = wire::parse_unchecked(tx_n4[0].0, &tx_n4[0].1)
                .unwrap()
                .header
                .sequence
                .wrapping_add(64);

            let ack4_t = base_t + 735;
            let pkt_f = build_client_segment(c_seq_f, f4_end, ACK, peer_wnd, Some((c_ts_f, 0)), &[]);
            assert!(matches!(
                fast_srv.fast_path_rx_accept_pipelined(slot_f, ack4_t as u32, key, &pkt_f),
                FastPathPipeRxOutcome::FastPureAck { acked_bytes: 128, in_flight_segs: 0, .. }
            ));
            let pkt_n = build_client_segment(c_seq_n, n4_end, ACK, peer_wnd, Some((c_ts_n, 0)), &[]);
            norm_srv.input(ack4_t, client_to_server_ip(), &pkt_n).unwrap();

            let _ = fast_srv.fast_path_invalidate_slot(slot_f);
            let rtt_f = fast_srv.slots[sid_f.index()].as_ref().unwrap().connection.fast_path_test_rtt_state();
            let rtt_n = norm_srv.slots[sid_n.index()].as_ref().unwrap().connection.fast_path_test_rtt_state();
            assert_eq!(
                rtt_f, rtt_n,
                "pipelined staggered RTT/RTO/causal-gate/min_rtt must match normal path bit-for-bit"
            );
            assert_eq!(rtt_f.4, Some(35), "exact 1 us min_rtt must record F4's 35 us RTT");
        }
    }

    #[test]
    fn merge_gate_pipelined_1024_in_flight_parity_and_loss_ooo_dupack_fallback() {
        let make_mbuf = |wire_bytes: &[u8], truesize: usize| -> crate::RxFrame {
            let mut vec = Vec::with_capacity(truesize.max(wire_bytes.len()));
            vec.extend_from_slice(wire_bytes);
            crate::RxFrame::from_vec(vec)
        };
        let mut client_cfg = fast_path_endpoint_config(true, false);
        client_cfg.connection.sack = true;
        client_cfg.connection.receive_capacity = 524_288;
        client_cfg.connection.send_capacity = 524_288;

        let (_cf, mut fast_srv, _cid_f, sid_f, now_f) = establish_pair_with_cfg(
            client_cfg.clone(),
            cubic_hystart_server_cfg(true),
        );
        let (_cn, mut norm_srv, _cid_n, sid_n, now_n) = establish_pair_with_cfg(
            client_cfg,
            cubic_hystart_server_cfg(false),
        );
        assert_eq!(now_f, now_n);

        let slot_f = sid_f.index() as u32;
        let key = server_key();
        let mut t = now_f + 20_000;

        // Warm up cwnd organically via 3 slow-start rounds on both servers so
        // cwnd >= 1024 * 64 (65_536 B) without any artificial test hooks.
        let mut hdr_out = [0u8; 32];
        fast_srv.fast_path_set_egress(sid_f, 1, 1480);
        let hot0 = *fast_srv.fast_path_slot_hot(slot_f).unwrap();
        assert!(hot0.fast_ok());
        let mss = usize::from(hot0.mss);
        let peer_wnd = hot0.peer_wnd_wire;
        let mut c_seq_f = hot0.rcv_nxt;
        let mut c_ack_f = hot0.snd_nxt;
        let mut c_ts_f = hot0.ts_recent.wrapping_add(1);
        let (_, mut c_ack_n, mut c_seq_n, mut c_ts_n, _, _) = norm_srv.slots[sid_n.index()]
            .as_ref()
            .unwrap()
            .connection
            .batch_test_snapshot(t);
        c_ts_n = c_ts_n.wrapping_add(1);

        let full_seg = vec![0x11u8; mss];
        for _round in 0..4 {
            let cwnd = fast_srv.slots[sid_f.index()].as_ref().unwrap().connection.fast_path_test_pipe_state().0;
            let segs = (cwnd as usize / mss).clamp(1, 64);
            for _ in 0..segs {
                let FastPathPipeTxOutcome::Fast { seq_end, .. } = fast_srv.fast_path_tx_reply_pipelined(
                    slot_f,
                    t as u32,
                    (t / 1000) as u32,
                    mss as u16,
                    0,
                    0,
                    &mut hdr_out,
                ) else {
                    panic!("warmup TX failed");
                };
                c_ack_f = seq_end;
                assert_eq!(norm_srv.write(sid_n, &full_seg).unwrap(), mss);
                let tx_n = drain_tx(&mut norm_srv, t);
                assert_eq!(tx_n.len(), 1);
                c_ack_n = wire::parse_unchecked(tx_n[0].0, &tx_n[0].1)
                    .unwrap()
                    .header
                    .sequence
                    .wrapping_add(mss as u32);
            }
            t += 500;
            let pkt_f = build_client_segment(c_seq_f, c_ack_f, ACK, peer_wnd, Some((c_ts_f, 0)), &[]);
            assert!(matches!(
                fast_srv.fast_path_rx_accept_pipelined(slot_f, t as u32, key, &pkt_f),
                FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }
            ));
            let pkt_n = build_client_segment(c_seq_n, c_ack_n, ACK, peer_wnd, Some((c_ts_n, 0)), &[]);
            norm_srv.input(t, client_to_server_ip(), &pkt_n).unwrap();
            c_ts_f = c_ts_f.wrapping_add(1);
            c_ts_n = c_ts_n.wrapping_add(1);
            t += 100;
        }
        let cwnd_after_warmup = fast_srv.slots[sid_f.index()].as_ref().unwrap().connection.fast_path_test_pipe_state().0;
        assert!(
            cwnd_after_warmup >= 1024 * 64,
            "expected natural slow-start cwnd >= 65536, got {cwnd_after_warmup}"
        );

        // Subtest A: 1024 concurrent 64-byte pipelined replies + queued unread RX
        // (including u16::MAX rcv_wnd_deficit spill at 65,536 bytes!).
        let req64 = [0x22u8; 64];
        let mut unread_truesize = 0u32;
        let mut unread_segs = 0u16;
        let mut pipe_ends_f = Vec::with_capacity(1024);
        let mut pipe_ends_n = Vec::with_capacity(1024);
        let mut norm_read_buf = [0u8; 64];

        for i in 0..1024usize {
            // Pipelined request carrying unchanged `c_ack` (NOT a duplicate ACK!).
            let pkt_f = build_client_segment(c_seq_f, c_ack_f, ACK | PSH, peer_wnd, Some((c_ts_f, 0)), &req64);
            let rx_out = fast_srv.fast_path_rx_accept_pipelined(slot_f, t as u32, key, &pkt_f);
            let FastPathPipeRxOutcome::FastData {
                payload_len: 64,
                acked_bytes: 0,
                in_flight_segs,
                need_immediate_ack,
                ..
            } = rx_out
            else {
                panic!("pipelined RX #{i} failed: {rx_out:?}");
            };
            assert_eq!(in_flight_segs as usize, i);
            c_seq_f = c_seq_f.wrapping_add(64);
            c_ts_f = c_ts_f.wrapping_add(1);

            // Mirror on normal server with matching frame truesize (256 B) and hold
            // unread frames for the first 4 requests to test queued unread window math.
            let pkt_n = build_client_segment(c_seq_n, c_ack_n, ACK | PSH, peer_wnd, Some((c_ts_n, 0)), &req64);
            let frame_n = make_mbuf(&pkt_n, 256);
            norm_srv
                .input_frame(
                    t,
                    client_to_server_ip(),
                    0,
                    crate::Ipv4Options::default(),
                    frame_n,
                    crate::RxPacketMetadata::default(),
                )
                .unwrap();
            c_seq_n = c_seq_n.wrapping_add(64);
            c_ts_n = c_ts_n.wrapping_add(1);

            if i < 4 {
                // Keep first 4 requests unread across pure-ACK / reply window checks.
                unread_truesize += 256;
                unread_segs += 1;
                if need_immediate_ack {
                    let FastPathPipeTxOutcome::Fast { tcp_header_len: 32, .. } = fast_srv
                        .fast_path_tx_pure_ack_pipelined(
                            slot_f,
                            t as u32,
                            (t / 1000) as u32,
                            unread_truesize,
                            unread_segs,
                            &mut hdr_out,
                        )
                    else {
                        panic!("pure ACK failed at #{i}");
                    };
                    let fast_ack_wnd =
                        u16::from_be_bytes([hdr_out[14], hdr_out[15]]);
                    let norm_ack_wnd = norm_srv.slots[sid_n.index()]
                        .as_ref()
                        .unwrap()
                        .connection
                        .fast_path_test_window_state()
                        .0;
                    assert_eq!(fast_ack_wnd, norm_ack_wnd, "pure-ACK window mismatch with unread RX at #{i}");
                }
            } else {
                // Drain earlier unread frames on #4 so normal & fast stay synced.
                if i == 4 {
                    for _ in 0..4 {
                        assert_eq!(norm_srv.read(sid_n, &mut norm_read_buf).unwrap(), 64);
                    }
                    unread_truesize = 0;
                    unread_segs = 0;
                }
                assert_eq!(norm_srv.read(sid_n, &mut norm_read_buf).unwrap(), 64);
            }

            // Send pipelined 64 B reply #{i} (`in_flight_segs = i + 1`).
            let tx_out = fast_srv.fast_path_tx_reply_pipelined(
                slot_f,
                t as u32,
                (t / 1000) as u32,
                64,
                unread_truesize,
                unread_segs,
                &mut hdr_out,
            );
            let FastPathPipeTxOutcome::Fast {
                seq_end,
                in_flight_segs,
                ..
            } = tx_out
            else {
                panic!("pipelined TX #{i} failed: {tx_out:?}");
            };
            assert_eq!(in_flight_segs as usize, i + 1);
            let fast_wnd = u16::from_be_bytes([hdr_out[14], hdr_out[15]]);
            pipe_ends_f.push(seq_end);

            assert_eq!(norm_srv.write(sid_n, &[i as u8; 64]).unwrap(), 64);
            let tx_n = drain_tx(&mut norm_srv, t);
            assert_eq!(tx_n.len(), 1);
            let parsed_n = wire::parse_unchecked(tx_n[0].0, &tx_n[0].1).unwrap();
            assert_eq!(
                fast_wnd, parsed_n.header.window,
                "wire advertised window diverged at pipelined reply #{i}"
            );
            pipe_ends_n.push(parsed_n.header.sequence.wrapping_add(64));
            t += 2;
        }

        // 1025th concurrent flight MUST cleanly return `FlightQueueFull`!
        assert_eq!(
            fast_srv.fast_path_tx_reply_pipelined(
                slot_f,
                t as u32,
                (t / 1000) as u32,
                64,
                0,
                0,
                &mut hdr_out,
            ),
            FastPathPipeTxOutcome::SlowPath(FastPathTxFallbackReason::FlightQueueFull)
        );

        // Retire first 992 flights via cumulative ACK -> 32 remain in flight!
        t += 100;
        c_ack_f = pipe_ends_f[991];
        c_ack_n = pipe_ends_n[991];
        let pkt_f = build_client_segment(c_seq_f, c_ack_f, ACK, peer_wnd, Some((c_ts_f, 0)), &[]);
        assert!(matches!(
            fast_srv.fast_path_rx_accept_pipelined(slot_f, t as u32, key, &pkt_f),
            FastPathPipeRxOutcome::FastPureAck {
                acked_bytes: 63_488,
                in_flight_segs: 32,
                ..
            }
        ));
        let pkt_n = build_client_segment(c_seq_n, c_ack_n, ACK, peer_wnd, Some((c_ts_n, 0)), &[]);
        norm_srv.input(t, client_to_server_ip(), &pkt_n).unwrap();
        c_ts_f = c_ts_f.wrapping_add(1);
        c_ts_n = c_ts_n.wrapping_add(1);

        // Subtest B: Structured per-reason RX fallback classification on live 32-flight conn!
        // 1. Duplicate ACK (same ack == snd_una, 0 payload, same window, flight > 0)
        let dup_pkt = build_client_segment(c_seq_f, c_ack_f, ACK, peer_wnd, Some((c_ts_f, 0)), &[]);
        assert_eq!(
            fast_srv.fast_path_rx_accept_pipelined(slot_f, t as u32, key, &dup_pkt),
            FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::DuplicateAck)
        );
        // 2. Out-of-order segment (`seq > rcv_nxt`)
        let ooo_pkt = build_client_segment(
            c_seq_f.wrapping_add(64),
            c_ack_f,
            ACK | PSH,
            peer_wnd,
            Some((c_ts_f, 0)),
            &req64,
        );
        assert_eq!(
            fast_srv.fast_path_rx_accept_pipelined(slot_f, t as u32, key, &ooo_pkt),
            FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::SeqOutOfOrder)
        );
        // 3. PAWS failure (`ts_val < ts_recent`)
        let paws_pkt = build_client_segment(
            c_seq_f,
            c_ack_f,
            ACK,
            peer_wnd,
            Some((c_ts_f.wrapping_sub(50), 0)),
            &[],
        );
        assert_eq!(
            fast_srv.fast_path_rx_accept_pipelined(slot_f, t as u32, key, &paws_pkt),
            FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::PawsFailed)
        );
        // 4. FIN flag (`HeaderFlagsOrOptions`)
        let fin_pkt = build_client_segment(c_seq_f, c_ack_f, ACK | FIN, peer_wnd, Some((c_ts_f, 0)), &[]);
        assert_eq!(
            fast_srv.fast_path_rx_accept_pipelined(slot_f, t as u32, key, &fin_pkt),
            FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::HeaderFlagsOrOptions)
        );
        // 5. ACK beyond `snd_nxt` (`AckOutOfRange`)
        let bad_ack_pkt = build_client_segment(
            c_seq_f,
            pipe_ends_f[1023].wrapping_add(1),
            ACK,
            peer_wnd,
            Some((c_ts_f, 0)),
            &[],
        );
        assert_eq!(
            fast_srv.fast_path_rx_accept_pipelined(slot_f, t as u32, key, &bad_ack_pkt),
            FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::AckOutOfRange)
        );
        // 6. Zero peer window (`PeerWindowSmall`)
        let zw_pkt = build_client_segment(c_seq_f, c_ack_f, ACK, 0, Some((c_ts_f, 0)), &[]);
        assert_eq!(
            fast_srv.fast_path_rx_accept_pipelined(slot_f, t as u32, key, &zw_pkt),
            FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::PeerWindowSmall)
        );

        // Queue 4 unread fast-RX requests before triggering fallback injection!
        let mut fast_unread_frames: Vec<Option<crate::RxFrame>> = Vec::new();
        for u in 0..4usize {
            let body = [0xa0u8 + u as u8; 64];
            let pkt_f = build_client_segment(c_seq_f, c_ack_f, ACK | PSH, peer_wnd, Some((c_ts_f, 0)), &body);
            assert!(matches!(
                fast_srv.fast_path_rx_accept_pipelined(slot_f, t as u32, key, &pkt_f),
                FastPathPipeRxOutcome::FastData { payload_len: 64, .. }
            ));
            let mut f = make_mbuf(&body, 256);
            f.truncate(64);
            fast_unread_frames.push(Some(f));
            c_seq_f = c_seq_f.wrapping_add(64);
            c_ts_f = c_ts_f.wrapping_add(1);

            let pkt_n = build_client_segment(c_seq_n, c_ack_n, ACK | PSH, peer_wnd, Some((c_ts_n, 0)), &body);
            let frame_n = make_mbuf(&pkt_n, 256);
            norm_srv
                .input_frame(
                    t,
                    client_to_server_ip(),
                    0,
                    crate::Ipv4Options::default(),
                    frame_n,
                    crate::RxPacketMetadata::default(),
                )
                .unwrap();
            c_seq_n = c_seq_n.wrapping_add(64);
            c_ts_n = c_ts_n.wrapping_add(1);
        }

        // Now perform full mid-flight fallback injection: 32 in-flight replies + 4 unread RX frames!
        let mut owned_payloads: Vec<[u8; 64]> = Vec::with_capacity(32);
        let mut live_slices: Vec<FastPathFlightSlice<'_>> = Vec::with_capacity(32);
        for k in 992..1024usize {
            owned_payloads.push([k as u8; 64]);
        }
        // Reconstruct exact departure instants of flights 992..1024 (from `pipe_flights`).
        let tx_instants: Vec<Instant> = fast_srv.fast_path_cold_meta[slot_f as usize]
            .pipe_flights
            .iter()
            .map(|m| m.tx_instant)
            .collect();
        assert_eq!(tx_instants.len(), 32);
        for idx_k in 0..32usize {
            let k = 992 + idx_k;
            let seq_end = pipe_ends_f[k];
            let seq_start = seq_end.wrapping_sub(64);
            live_slices.push(FastPathFlightSlice {
                seq_start,
                seq_end,
                payload: &owned_payloads[idx_k],
                tx_instant: tx_instants[idx_k],
                seg_mss: 0,
            });
        }
        assert!(fast_srv.fast_path_inject_flights(slot_f, &live_slices));
        assert!(!fast_srv.fast_path_slot_hot(slot_f).unwrap().fast_ok());
        assert!(!fast_srv.fast_path_slot_hot(slot_f).unwrap().has_flight());
        assert_eq!(
            fast_srv.fast_path_inject_unread_rx_batch(slot_f, &mut fast_unread_frames, t),
            4
        );
        assert!(fast_unread_frames.iter().all(Option::is_none));

        // Verify EXACT cold-state parity across SendBuffer, Rack, cwnd, ssthresh,
        // RTT/RTO, and advertised_window right after fallback injection!
        let (f_cwnd, f_ss, f_slen, f_rlen, f_min_rtt, _, _, _, f_adv_wnd) =
            fast_srv.slots[sid_f.index()].as_ref().unwrap().connection.fast_path_test_pipe_state();
        let (n_cwnd, n_ss, n_slen, n_rlen, n_min_rtt, _, _, _, n_adv_wnd) =
            norm_srv.slots[sid_n.index()].as_ref().unwrap().connection.fast_path_test_pipe_state();
        assert_eq!(f_slen, 32 * 64);
        assert_eq!(f_slen, n_slen, "SendBuffer len mismatch after multi-flight fallback");
        assert_eq!(f_rlen, 32);
        assert_eq!(f_rlen, n_rlen, "Rack interval count mismatch after multi-flight fallback");
        assert_eq!(f_cwnd, n_cwnd, "cwnd mismatch after multi-flight fallback");
        assert_eq!(f_ss, n_ss, "ssthresh mismatch after multi-flight fallback");
        assert_eq!(f_min_rtt, n_min_rtt, "RACK min_rtt mismatch after multi-flight fallback");
        assert_eq!(f_adv_wnd, n_adv_wnd, "advertised_window mismatch after unread RX batch injection");
        assert_eq!(
            fast_srv.slots[sid_f.index()].as_ref().unwrap().connection.fast_path_test_rtt_state(),
            norm_srv.slots[sid_n.index()].as_ref().unwrap().connection.fast_path_test_rtt_state(),
            "RTT/RTO state mismatch after multi-flight fallback"
        );

        // Verify all 4 injected unread RX frames read out verbatim in exact order!
        let mut got_f = [0u8; 256];
        let mut got_n = [0u8; 256];
        assert_eq!(fast_srv.read(sid_f, &mut got_f).unwrap(), 256);
        assert_eq!(norm_srv.read(sid_n, &mut got_n).unwrap(), 256);
        assert_eq!(got_f, got_n);
        for u in 0..4usize {
            assert_eq!(&got_f[u * 64..(u + 1) * 64], &[0xa0u8 + u as u8; 64]);
        }

        // Deliver 3 dup-ACKs with SACK for flights 993..1024 (flight 992 dropped!)
        // to BOTH servers and verify normal recovery retransmits flight 992 identically!
        t += 500;
        let mut dup_sack_hdr_f = Header {
            source_port: CLIENT_PORT,
            destination_port: SERVER_PORT,
            sequence: c_seq_f,
            acknowledgment: c_ack_f,
            flags: ACK,
            window: peer_wnd,
            urgent_pointer: 0,
        };
        let mut dup_sack_hdr_n = dup_sack_hdr_f;
        dup_sack_hdr_n.sequence = c_seq_n;
        dup_sack_hdr_n.acknowledgment = c_ack_n;
        for d in 0..3u32 {
            let sack_f = Options {
                timestamps: Some((c_ts_f.wrapping_add(d), 0)),
                sack_blocks: [Some((pipe_ends_f[992], pipe_ends_f[1023])), None, None, None],
                ..Options::default()
            };
            let mut opts_f = [0u8; 40];
            let opt_len_f = wire::write_options(&sack_f, &mut opts_f);
            let mut raw_f = vec![0u8; 20 + opt_len_f];
            let len_f = wire::encode(
                client_to_server_ip(),
                dup_sack_hdr_f,
                &opts_f[..opt_len_f],
                &[],
                &mut raw_f,
            )
            .unwrap();
            fast_srv.input(t + u64::from(d) * 50, client_to_server_ip(), &raw_f[..len_f]).unwrap();

            let sack_n = Options {
                timestamps: Some((c_ts_n.wrapping_add(d), 0)),
                sack_blocks: [Some((pipe_ends_n[992], pipe_ends_n[1023])), None, None, None],
                ..Options::default()
            };
            let mut opts_n = [0u8; 40];
            let opt_len_n = wire::write_options(&sack_n, &mut opts_n);
            let mut raw_n = vec![0u8; 20 + opt_len_n];
            let len_n = wire::encode(
                client_to_server_ip(),
                dup_sack_hdr_n,
                &opts_n[..opt_len_n],
                &[],
                &mut raw_n,
            )
            .unwrap();
            norm_srv.input(t + u64::from(d) * 50, client_to_server_ip(), &raw_n[..len_n]).unwrap();
        }
        let retx_f = drain_tx(&mut fast_srv, t + 200);
        let retx_n = drain_tx(&mut norm_srv, t + 200);
        let fast_retx_payload = retx_f
            .iter()
            .filter_map(|(ip, b)| wire::parse_unchecked(*ip, b).ok())
            .find(|p| !p.payload.is_empty())
            .expect("fast server must retransmit lost flight #992 after fallback");
        let norm_retx_payload = retx_n
            .iter()
            .filter_map(|(ip, b)| wire::parse_unchecked(*ip, b).ok())
            .find(|p| !p.payload.is_empty())
            .expect("normal server must retransmit lost flight #992");
        assert_eq!(fast_retx_payload.payload, norm_retx_payload.payload);
        assert_eq!(fast_retx_payload.payload, &[992u16 as u8; 64]);
        let _ = (&mut dup_sack_hdr_f, &mut dup_sack_hdr_n);

        // Regression test (#199): once the final cumulative pure ACK retires all
        // recovery flight, `fast_path_try_arm_slot` MUST clear any stale `self.output`
        // entry so `has_pending_output()` is false and a subsequent `poll_transmit`
        // never tears down `FAST_PATH_OK` via `retire_empty_output`.
        t += 500;
        let final_ack_f = build_client_segment(
            c_seq_f,
            pipe_ends_f[1023],
            ACK,
            peer_wnd,
            Some((c_ts_f.wrapping_add(10), 0)),
            &[],
        );
        fast_srv.input(t, client_to_server_ip(), &final_ack_f).unwrap();
        assert!(
            fast_srv.fast_path_slot_hot(slot_f).unwrap().fast_ok(),
            "connection must re-arm RPC_FAST_OK immediately after recovery drains"
        );
        assert!(
            !fast_srv.has_pending_output(),
            "re-armed RPC_FAST_OK slot must not leave stale membership in Endpoint::output"
        );
        assert!(drain_tx(&mut fast_srv, t + 10).is_empty());
        assert!(
            fast_srv.fast_path_slot_hot(slot_f).unwrap().fast_ok(),
            "poll_transmit after recovery drain must preserve RPC_FAST_OK"
        );

        // Also verify `retire_empty_output` directly re-arms `FAST_PATH_OK` if a
        // slot with cached fast egress ever retires empty out of `Endpoint::output`.
        assert!(fast_srv.fast_path_sync_to_cold_slot(slot_f as usize).is_some());
        assert!(!fast_srv.fast_path_slot_hot(slot_f).unwrap().fast_ok());
        fast_srv.output.push(slot_f as usize);
        assert!(fast_srv.has_pending_output());
        assert!(drain_tx(&mut fast_srv, t + 20).is_empty());
        assert!(!fast_srv.has_pending_output());
        assert!(
            fast_srv.fast_path_slot_hot(slot_f).unwrap().fast_ok(),
            "retire_empty_output must re-arm RPC_FAST_OK when cached egress is valid"
        );
    }

    #[test]
    fn p0_atomic_fast_flight_handoff_failure_and_retry_1_flight() {
        let mut client_cfg = fast_path_endpoint_config(true, false);
        client_cfg.connection.sack = true;
        client_cfg.connection.receive_capacity = 262_144;

        let (_c, mut srv, _cid, sid, now) =
            establish_pair_with_cfg(client_cfg, cubic_hystart_server_cfg(true));
        let slot = sid.index() as u32;
        let key = server_key();
        let mut t = now + 10_000;

        srv.fast_path_set_egress(sid, 1, 1480);
        let hot0 = *srv.fast_path_slot_hot(slot).unwrap();
        assert!(hot0.fast_ok());
        let peer_wnd = hot0.peer_wnd_wire;
        let mut c_seq = hot0.rcv_nxt;
        let mut c_ack = hot0.snd_nxt;
        let mut c_ts = hot0.ts_recent.wrapping_add(1);
        let mut hdr_out = [0u8; 32];

        // Complete 1 warmup fast-path exchange so `rx_bytes_delta`, `tx_acked_delta`,
        // and `srtt` are non-zero before triggering the failed handoff.
        let req1 = build_client_segment(c_seq, c_ack, ACK | PSH, peer_wnd, Some((c_ts, 0)), b"req1");
        assert!(matches!(
            srv.fast_path_rx_accept_pipelined(slot, t as u32, key, &req1),
            FastPathPipeRxOutcome::FastData { payload_len: 4, .. }
        ));
        c_seq = c_seq.wrapping_add(4);
        c_ts = c_ts.wrapping_add(1);
        let FastPathPipeTxOutcome::Fast { seq_end: end1, .. } =
            srv.fast_path_tx_reply_pipelined(slot, t as u32, (t / 1000) as u32, 8, 0, 0, &mut hdr_out)
        else {
            panic!("warmup fast TX failed");
        };
        t += 45;
        c_ack = end1;
        let ack1 = build_client_segment(c_seq, c_ack, ACK, peer_wnd, Some((c_ts, 0)), &[]);
        assert!(matches!(
            srv.fast_path_rx_accept_pipelined(slot, t as u32, key, &ack1),
            FastPathPipeRxOutcome::FastPureAck { acked_bytes: 8, in_flight_segs: 0, .. }
        ));

        // Send 1 unacked reply at exact departure timestamp `t_tx`.
        t += 120;
        let t_tx = t;
        let reply_payload = [0x5au8; 64];
        let FastPathPipeTxOutcome::Fast {
            seq_start,
            seq_end,
            in_flight_segs: 1,
            ..
        } = srv.fast_path_tx_reply_pipelined(
            slot,
            t_tx as u32,
            (t_tx / 1000) as u32,
            reply_payload.len() as u16,
            0,
            0,
            &mut hdr_out,
        )
        else {
            panic!("single-flight fast TX failed");
        };
        let slice = [FastPathFlightSlice {
            seq_start,
            seq_end,
            payload: &reply_payload,
            tx_instant: t_tx,
            seg_mss: 0,
        }];

        // Saturate real `SharedBufferMemory` so `server` cannot grow `TxPool`
        // chunks to hold the reply during cold handoff.
        let base_bytes = srv.buffer_bytes();
        let tight = crate::BufferMemory {
            low: base_bytes + 512,
            pressure: base_bytes + 1_024,
            high: base_bytes + 2_048,
        };
        let shared = crate::SharedBufferMemory::new(2, Some(tight), 1).unwrap();
        srv.share_buffer_memory(&shared, 0).unwrap();

        let pre_cold_snd_una = srv.slots[sid.index()].as_ref().unwrap().connection.fast_path_test_pipe_state().5;
        let pre_cold_rcv_nxt = srv.slots[sid.index()].as_ref().unwrap().connection.fast_path_test_pipe_state().7;
        let pre_buf_bytes = srv.buffer_bytes();

        // Attempt 1: MUST fail atomically without mutating cold `Connection` or losing flight state!
        assert!(!srv.fast_path_inject_flights(slot, &slice));
        // Legacy single-flight wrapper MUST also fail atomically!
        assert!(!srv.fast_path_retire_evicted_slot(slot, &reply_payload));

        let hot_after_fail = *srv.fast_path_slot_hot(slot).unwrap();
        assert!(!hot_after_fail.fast_ok(), "RPC_FAST_OK must be cleared on handoff refusal");
        assert!(hot_after_fail.has_flight(), "unacked flight must stay tracked for retry");
        assert_eq!(hot_after_fail.snd_una, seq_start);
        assert_eq!(hot_after_fail.snd_nxt, seq_end);
        assert!(!srv.fast_path_candidate_quick(sid));
        assert!(!srv.fast_path_promote_timeout(slot, t_tx + 500_000));
        assert_eq!(
            srv.fast_path_tx_reply_pipelined(slot, (t_tx + 10) as u32, ((t_tx + 10) / 1000) as u32, 64, 0, 0, &mut hdr_out),
            FastPathPipeTxOutcome::SlowPath(FastPathTxFallbackReason::SlotNotFast)
        );
        // Cold Connection remains completely clean and buffer charge unchanged.
        let (_, _, cold_slen, cold_rlen, _, cold_una, _, cold_rcv, _) =
            srv.slots[sid.index()].as_ref().unwrap().connection.fast_path_test_pipe_state();
        assert_eq!(cold_slen, 0);
        assert_eq!(cold_rlen, 0);
        assert_eq!(cold_una, pre_cold_snd_una);
        assert_eq!(cold_rcv, pre_cold_rcv_nxt);
        assert_eq!(srv.buffer_bytes(), pre_buf_bytes);

        // Lift memory pressure -> also verify allocator OOM fails atomically!
        srv.leave_buffer_memory();
        let oom_ok = crate::allocation_tests::fail_after(0, || {
            srv.fast_path_inject_flights(slot, &slice)
        });
        assert!(!oom_ok, "allocator OOM during cold handoff must fail atomically");
        assert!(srv.fast_path_slot_hot(slot).unwrap().has_flight());
        assert_eq!(
            srv.slots[sid.index()].as_ref().unwrap().connection.fast_path_test_pipe_state().2,
            0
        );

        // Attempt 2 with memory available: MUST succeed verbatim with exact original bytes & tx_instant!
        assert!(srv.fast_path_inject_flights(slot, &slice));
        let hot_after_ok = *srv.fast_path_slot_hot(slot).unwrap();
        assert!(!hot_after_ok.fast_ok());
        assert!(!hot_after_ok.has_flight());

        let (_, _, cold_slen, cold_rlen, cold_min_rtt, cold_una, cold_nxt, cold_rcv, _) =
            srv.slots[sid.index()].as_ref().unwrap().connection.fast_path_test_pipe_state();
        assert_eq!(cold_slen, 64);
        assert_eq!(cold_rlen, 1);
        assert_eq!(cold_una, Seq(seq_start));
        assert_eq!(cold_nxt, Seq(seq_end));
        assert_eq!(cold_rcv, Seq(c_seq));
        assert_eq!(cold_min_rtt, Some(45));

        // Verify RTO deadline is anchored to the exact original `t_tx`, and
        // firing RTO retransmits the exact original 64 payload bytes!
        let rto = srv.slots[sid.index()].as_ref().unwrap().connection.fast_path_test_rtt_state().2;
        let expected_rto_at = t_tx + rto;
        let (rto_dl, rack_head) = srv.slots[sid.index()]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_flight_timers();
        assert_eq!(
            rto_dl,
            Some(expected_rto_at),
            "RTO must be anchored to exact original departure instant t_tx"
        );
        assert_eq!(rack_head, Some((Seq(seq_end), t_tx)));
        srv.on_timeout(expected_rto_at, 16).unwrap();
        let retx = drain_tx(&mut srv, expected_rto_at);
        let retx_pkt = retx
            .iter()
            .filter_map(|(ip, b)| wire::parse_unchecked(*ip, b).ok())
            .find(|p| !p.payload.is_empty())
            .expect("RTO must retransmit the injected fast-path reply");
        assert_eq!(retx_pkt.header.sequence, seq_start);
        assert_eq!(retx_pkt.payload, &reply_payload);
    }

    #[test]
    fn p0_atomic_fast_flight_handoff_failure_and_retry_1024_flights() {
        exercise_large_handoff(false);
    }

    #[test]
    #[cfg(debug_assertions)]
    fn ordinary_scalar_tx_and_advancing_acks_after_1024_flight_handoff() {
        exercise_large_handoff(true);
    }

    fn exercise_large_handoff(steady: bool) {
        #[cfg(not(debug_assertions))]
        assert!(!steady);
        let mut client_cfg = fast_path_endpoint_config(true, false);
        client_cfg.connection.sack = true;
        client_cfg.connection.receive_capacity = 524_288;
        client_cfg.connection.send_capacity = 524_288;

        let (_c, mut srv, _cid, sid, now) =
            establish_pair_with_cfg(client_cfg, cubic_hystart_server_cfg(true));
        let slot = sid.index() as u32;
        let key = server_key();
        let mut t = now + 20_000;

        srv.fast_path_set_egress(sid, 1, 1480);
        let hot0 = *srv.fast_path_slot_hot(slot).unwrap();
        assert!(hot0.fast_ok());
        let mss = usize::from(hot0.mss);
        let peer_wnd = hot0.peer_wnd_wire;
        let c_seq = hot0.rcv_nxt;
        let mut c_ack = hot0.snd_nxt;
        let mut c_ts = hot0.ts_recent.wrapping_add(1);
        let mut hdr_out = [0u8; 32];

        // Grow cwnd naturally via 4 slow-start rounds so all 1,024 x 64 B replies fit in cwnd.
        for _ in 0..4 {
            let cwnd = srv.slots[sid.index()].as_ref().unwrap().connection.fast_path_test_pipe_state().0;
            let segs = (cwnd as usize / mss).clamp(1, 64);
            for _ in 0..segs {
                let FastPathPipeTxOutcome::Fast { seq_end, .. } = srv.fast_path_tx_reply_pipelined(
                    slot,
                    t as u32,
                    (t / 1000) as u32,
                    mss as u16,
                    0,
                    0,
                    &mut hdr_out,
                ) else {
                    panic!("warmup TX failed");
                };
                c_ack = seq_end;
            }
            t += 500;
            let ack = build_client_segment(c_seq, c_ack, ACK, peer_wnd, Some((c_ts, 0)), &[]);
            assert!(matches!(
                srv.fast_path_rx_accept_pipelined(slot, t as u32, key, &ack),
                FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }
            ));
            c_ts = c_ts.wrapping_add(1);
            t += 100;
        }

        // Transmit 1,024 concurrent 64-byte pipelined replies with distinct
        // payloads and staggered exact departure timestamps!
        let mut payloads: Vec<[u8; 64]> = Vec::with_capacity(1024);
        let mut starts = Vec::with_capacity(1024);
        let mut ends = Vec::with_capacity(1024);
        let mut tx_instants = Vec::with_capacity(1024);
        let first_tx = t;
        for i in 0..1024usize {
            let tx_t = first_tx + (i as u64) * 3;
            let FastPathPipeTxOutcome::Fast {
                seq_start,
                seq_end,
                in_flight_segs,
                ..
            } = srv.fast_path_tx_reply_pipelined(
                slot,
                tx_t as u32,
                (tx_t / 1000) as u32,
                64,
                0,
                0,
                &mut hdr_out,
            )
            else {
                panic!("pipelined TX #{i} failed");
            };
            assert_eq!(in_flight_segs as usize, i + 1);
            let mut body = [0u8; 64];
            body[0] = (i & 0xff) as u8;
            body[1] = (i >> 8) as u8;
            for b in &mut body[2..] {
                *b = ((i * 7 + 3) & 0xff) as u8;
            }
            payloads.push(body);
            starts.push(seq_start);
            ends.push(seq_end);
            tx_instants.push(tx_t);
        }
        let slices: Vec<FastPathFlightSlice<'_>> = (0..1024)
            .map(|i| FastPathFlightSlice {
                seq_start: starts[i],
                seq_end: ends[i],
                payload: &payloads[i],
                tx_instant: tx_instants[i],
                seg_mss: 0,
            })
            .collect();

        // Saturate real `SharedBufferMemory` so the combined 64 KiB payload +
        // 1,024-entry Rack + Scoreboard growth exceeds `buffer_room()`.
        let base_bytes = srv.buffer_bytes();
        let tight = crate::BufferMemory {
            low: base_bytes + 4_096,
            pressure: base_bytes + 8_192,
            high: base_bytes + 16_384,
        };
        let shared = crate::SharedBufferMemory::new(2, Some(tight), 1).unwrap();
        srv.share_buffer_memory(&shared, 0).unwrap();

        let pre_buf_bytes = srv.buffer_bytes();
        // Attempt 1: MUST fail atomically, keeping all 1,024 flights intact and cold clean!
        assert!(!srv.fast_path_inject_flights(slot, &slices));

        let hot_fail = *srv.fast_path_slot_hot(slot).unwrap();
        assert!(!hot_fail.fast_ok());
        assert!(hot_fail.has_flight());
        assert_eq!(hot_fail.flight_bytes(), 1024 * 64);
        assert_eq!(srv.fast_path_cold_meta[slot as usize].pipe_flights.len(), 1024);
        assert!(!srv.fast_path_candidate_quick(sid));
        assert_eq!(srv.buffer_bytes(), pre_buf_bytes);
        let (_, _, cold_slen, cold_rlen, _, _, _, _, _) =
            srv.slots[sid.index()].as_ref().unwrap().connection.fast_path_test_pipe_state();
        assert_eq!(cold_slen, 0);
        assert_eq!(cold_rlen, 0);

        // Unread RX batch injection must also refuse non-destructively while
        // flight handoff is still pending (leaving caller frames untouched!).
        let mut pending_rx = [Some(crate::RxFrame::from_vec(vec![0x99u8; 32]))];
        assert_eq!(srv.fast_path_inject_unread_rx_batch(slot, &mut pending_rx, first_tx + 4_000), 0);
        assert!(pending_rx[0].is_some());

        // Release memory pressure -> Attempt 2 retries ALL 1,024 flights -> MUST succeed!
        srv.leave_buffer_memory();
        let mut inject = || assert!(srv.fast_path_inject_flights(slot, &slices));
        #[cfg(debug_assertions)]
        let work = crate::rack::verify_work::measure(&mut inject);
        #[cfg(not(debug_assertions))]
        inject();
        assert!(!srv.fast_path_slot_hot(slot).unwrap().has_flight());

        let (_, _, cold_slen, cold_rlen, _, cold_una, cold_nxt, _, _) =
            srv.slots[sid.index()].as_ref().unwrap().connection.fast_path_test_pipe_state();
        assert_eq!(cold_slen, 1024 * 64);
        assert_eq!(cold_rlen, 1024);
        assert_eq!(cold_una, Seq(starts[0]));
        assert_eq!(cold_nxt, Seq(ends[1023]));

        // Verify exact original `tx_instant` of Flight 0 in BOTH Rack and RTO deadline!
        let conn = &srv.slots[sid.index()].as_ref().unwrap().connection;
        let rto = conn.fast_path_test_rtt_state().2;
        let (rto_dl, rack_head) = conn.fast_path_test_flight_timers();
        assert_eq!(rto_dl, Some(first_tx + rto));
        assert_eq!(
            rack_head,
            Some((Seq(ends[0]), tx_instants[0])),
            "Rack head must retain exact original tx_instant of flight #0"
        );

        #[cfg(debug_assertions)]
        if steady {
            use crate::rack::verify_work::measure;
            let mut flight: Vec<_> = slices
                .iter()
                .map(|f| (Seq(f.seq_start), Seq(f.seq_end), f.tx_instant))
                .collect();
            let mut next = cold_nxt;
            t = tx_instants[1023] + 10;
            srv.enable_output_reservations_with_capacity(1).unwrap();
            let tx = measure(|| {
                for i in 0..16u8 {
                    let payload = vec![0xa0 + i; mss];
                    srv.advance_clock(t).unwrap();
                    assert_eq!(srv.write(sid, &payload).unwrap(), mss);
                    let outcome = srv
                        .offer_fresh_transmit(t, sid, &mut [0u8; 128], 0, true, |frame| {
                            let ip = frame.packet().ip;
                            frame
                                .with_tx_packet(0, |parts| {
                                    let mut bytes = parts.header.to_vec();
                                    for part in parts.payload {
                                        bytes.extend_from_slice(part.bytes());
                                    }
                                    let packet = wire::parse_unchecked(ip, &bytes).unwrap();
                                    assert_eq!(packet.header.sequence, next.0);
                                    assert_eq!(packet.payload, payload);
                                })
                                .unwrap();
                            Some(crate::PhysicalReceipt {
                                ip_packet_len: frame.packet().len as u32 + 20,
                                dont_fragment: true,
                            })
                        })
                        .unwrap();
                    assert!(matches!(outcome, crate::FreshPoll::Submitted { .. }));
                    let end = next.wrapping_add(mss as u32);
                    flight.push((next, end, t));
                    next = end;
                    t += 3;
                }
            });
            let mut first = 0;
            let ack = measure(|| {
                // Include an ACK in the middle of slot 31 and its second half.
                for offset in [64, 3 * 64, 7 * 64, 17 * 64, 31 * 64 + 19, 32 * 64, 64 * 64] {
                    let edge = cold_una.wrapping_add(offset);
                    let pkt = build_client_segment(c_seq, edge.0, ACK, peer_wnd, Some((c_ts, 0)), &[]);
                    t += 50;
                    c_ts = c_ts.wrapping_add(1);
                    srv.input(t, client_to_server_ip(), &pkt).unwrap();
                    first = (offset / 64) as usize;
                    let conn = &srv.slots[sid.index()].as_ref().unwrap().connection;
                    let (_, _, buffered, entries, _, una, nxt, _, _) = conn.fast_path_test_pipe_state();
                    assert_eq!((una, nxt), (edge, next));
                    assert_eq!(buffered, next.distance_from(edge) as usize);
                    assert_eq!(entries, flight.len() - first);
                    assert_eq!(
                        conn.fast_path_test_flight_timers().1,
                        Some((flight[first].1, flight[first].2))
                    );
                }
            });
            let conn = &srv.slots[sid.index()].as_ref().unwrap().connection;
            let mut expected_payload = payloads[first..].concat();
            for i in 0..16u8 {
                expected_payload.extend(core::iter::repeat_n(0xa0 + i, mss));
            }
            let audit =
                measure(|| conn.audit_test_flight(&srv.tx_pool, &flight[first..], &expected_payload));
            assert_eq!((work.calls, work.intervals), (1, slices.len()));
            assert_eq!(tx.submitted, 16);
            assert_eq!((tx.calls, tx.intervals), (0, 0));
            assert_eq!(ack.trim, 7);
            assert!(ack.detect > 0);
            assert_eq!((ack.calls, ack.intervals), (1, 1009));
            assert_eq!((audit.calls, audit.intervals), (1, flight.len() - first));
            return;
        }

        // Trigger SACK loss recovery (Flight 0 dropped, Flights 1..1023 SACKed) and
        // verify normal TCP retransmits Flight 0's exact original 64 payload bytes!
        let loss_t = tx_instants[1023] + 500;
        let dup_hdr = Header {
            source_port: CLIENT_PORT,
            destination_port: SERVER_PORT,
            sequence: c_seq,
            acknowledgment: starts[0],
            flags: ACK,
            window: peer_wnd,
            urgent_pointer: 0,
        };
        for d in 0..3u32 {
            let sack = Options {
                timestamps: Some((c_ts.wrapping_add(d), 0)),
                sack_blocks: [Some((starts[1], ends[1023])), None, None, None],
                ..Options::default()
            };
            let mut opts = [0u8; 40];
            let opt_len = wire::write_options(&sack, &mut opts);
            let mut raw = vec![0u8; 20 + opt_len];
            let len = wire::encode(client_to_server_ip(), dup_hdr, &opts[..opt_len], &[], &mut raw).unwrap();
            srv.input(loss_t + u64::from(d) * 50, client_to_server_ip(), &raw[..len]).unwrap();
        }
        let retx = drain_tx(&mut srv, loss_t + 200);
        let retx_pkt = retx
            .iter()
            .filter_map(|(ip, b)| wire::parse_unchecked(*ip, b).ok())
            .find(|p| !p.payload.is_empty())
            .expect("SACK recovery must retransmit dropped flight #0 after retry injection");
        assert_eq!(retx_pkt.header.sequence, starts[0]);
        assert_eq!(retx_pkt.payload, &payloads[0]);

        #[cfg(debug_assertions)]
        {
            assert_eq!(work.last_width, slices.len());
            assert_eq!(work.calls, 1, "nontrivial full-ledger verifications");
            assert_eq!(work.intervals, slices.len());
        }
    }

    #[test]
    fn pipelined_drs_grow_window_in_place_stays_fast_and_matches_normal() {
        let mut srv_cfg = fast_path_endpoint_config(true, false);
        srv_cfg.connection.receive_capacity = 65_536;
        srv_cfg.connection.receive_capacity_max = 32 << 20;

        let cli_cfg = fast_path_endpoint_config(true, false);

        let (_c_f, mut fast_srv, _cid_f, sid_f, now_f) =
            establish_pair_with_cfg(cli_cfg.clone(), srv_cfg.clone());
        let (_c_n, mut norm_srv, _cid_n, sid_n, now_n) =
            establish_pair_with_cfg(cli_cfg, srv_cfg);
        assert_eq!(now_f, now_n);

        // Configure backend DPDK mbuf truesize (2560 B) matching `make_mbuf` on `norm_srv`.
        let make_mbuf = |wire_bytes: &[u8], truesize: usize| -> crate::RxFrame {
            let mut vec = Vec::with_capacity(truesize.max(wire_bytes.len()));
            vec.extend_from_slice(wire_bytes);
            crate::RxFrame::from_vec(vec)
        };
        fast_srv.fast_path_set_rx_frame_truesize(2560);
        let slot_f = sid_f.index() as u32;
        let key = server_key();
        let mut t = now_f + 10_000;
        let req1448 = [0x42u8; 1448];
        let mut norm_read_buf = [0u8; 2048];

        // One cold warmup exchange on both so `rcv_rtt_time` and `rcv_scaling` start identically.
        for (srv, sid) in [(&mut fast_srv, sid_f), (&mut norm_srv, sid_n)] {
            let (_, snd_nxt, rcv_nxt, ts_r, _, _) = srv.slots[sid.index()]
                .as_ref()
                .unwrap()
                .connection
                .batch_test_snapshot(t);
            let pkt = build_client_segment(
                rcv_nxt,
                snd_nxt,
                ACK | PSH,
                32_768,
                Some((ts_r.wrapping_add(1), 0)),
                &req1448,
            );
            let frame = make_mbuf(&pkt, 2560);
            srv.input_frame(
                t,
                client_to_server_ip(),
                0,
                crate::Ipv4Options::default(),
                frame,
                crate::RxPacketMetadata::default(),
            )
            .unwrap();
            assert_eq!(srv.read(sid, &mut norm_read_buf).unwrap(), 1448);
            assert_eq!(srv.write(sid, b"ok").unwrap(), 2);
            assert_eq!(drain_tx(srv, t).len(), 1);
            let (_, snd_nxt2, rcv_nxt2, ts_r2, _, _) = srv.slots[sid.index()]
                .as_ref()
                .unwrap()
                .connection
                .batch_test_snapshot(t + 20);
            let ack = build_client_segment(
                rcv_nxt2,
                snd_nxt2,
                ACK,
                32_768,
                Some((ts_r2.wrapping_add(1), 0)),
                &[],
            );
            srv.input(t + 20, client_to_server_ip(), &ack).unwrap();
        }
        t += 100;

        fast_srv.fast_path_set_egress(sid_f, 1, 1480);
        let hot0 = *fast_srv.fast_path_slot_hot(slot_f).unwrap();
        assert!(hot0.fast_ok());

        let peer_wnd = hot0.peer_wnd_wire;
        let mut c_seq = hot0.rcv_nxt;
        let mut c_ack = hot0.snd_nxt;
        let mut c_ts = hot0.ts_recent.wrapping_add(1);
        let mut last_srv_ts_val = 0u32;
        let mut hdr_out = [0u8; 32];
        let mut saw_grow_needed = false;
        let mut ssthresh_grew = false;
        let init_ssthresh = fast_srv.slots[sid_f.index()]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_window_state()
            .3;

        // Run 120 rounds of 1448 B requests (>= 128 B DRS grow_window threshold):
        // DRS raises `receive_capacity` mid-run (arming `FAST_PATH_FLAG_RCV_GROW_NEEDED`),
        // and `fast_path_rx_accept_pipelined` MUST grow `rcv_ssthresh` in-place with ZERO
        // `DrsGrowNeeded` fallbacks while matching normal `Connection`!
        for round in 0..120usize {
            let seg = build_client_segment(
                c_seq,
                c_ack,
                ACK | PSH,
                peer_wnd,
                Some((c_ts, last_srv_ts_val)),
                &req1448,
            );
            if (fast_srv.fast_path_slot_hot(slot_f).unwrap().hot_flags & FAST_PATH_FLAG_RCV_GROW_NEEDED) != 0 {
                saw_grow_needed = true;
            }
            let rx_out = fast_srv.fast_path_rx_accept_pipelined(slot_f, t as u32, key, &seg);
            assert!(
                matches!(rx_out, FastPathPipeRxOutcome::FastData { payload_len: 1448, .. }),
                "round {round}: expected in-place FastData without DrsGrowNeeded fallback, got {rx_out:?}"
            );
            assert!(fast_srv.fast_path_slot_hot(slot_f).unwrap().fast_ok());

            let norm_frame = make_mbuf(&seg, 2560);
            norm_srv
                .input_frame(
                    t,
                    client_to_server_ip(),
                    0,
                    crate::Ipv4Options::default(),
                    norm_frame,
                    crate::RxPacketMetadata::default(),
                )
                .unwrap();
            let n = norm_srv.read(sid_n, &mut norm_read_buf).unwrap();
            assert_eq!(n, 1448);

            let reply_len = 64u16;
            let ts_tick = (t / 1000) as u32;
            let FastPathPipeTxOutcome::Fast { seq_end, .. } = fast_srv.fast_path_tx_reply_pipelined(
                slot_f,
                t as u32,
                ts_tick,
                reply_len,
                0,
                0,
                &mut hdr_out,
            ) else {
                panic!("round {round}: fast TX failed");
            };
            let fast_wire_wnd = u16::from_be_bytes([hdr_out[14], hdr_out[15]]);
            last_srv_ts_val = u32::from_be_bytes([hdr_out[24], hdr_out[25], hdr_out[26], hdr_out[27]]);

            norm_srv.write(sid_n, &[0x77u8; 64]).unwrap();
            let norm_tx = drain_tx(&mut norm_srv, t);
            let norm_pkt = norm_tx
                .iter()
                .filter_map(|(ip, b)| wire::parse_unchecked(*ip, b).ok())
                .find(|p| p.payload.len() == 64)
                .expect("normal reply");
            assert_eq!(
                fast_wire_wnd, norm_pkt.header.window,
                "round {round}: wire window must match normal grow_window bit-for-bit"
            );

            let (_, _, fast_cap, fast_ssthresh) = fast_srv.slots[sid_f.index()]
                .as_ref()
                .unwrap()
                .connection
                .fast_path_test_window_state();
            let (_, _, norm_cap, norm_ssthresh) = norm_srv.slots[sid_n.index()]
                .as_ref()
                .unwrap()
                .connection
                .fast_path_test_window_state();
            assert_eq!(fast_ssthresh, norm_ssthresh, "round {round}: rcv_ssthresh parity");
            assert_eq!(fast_cap, norm_cap, "round {round}: receive_capacity parity");
            if fast_ssthresh > init_ssthresh {
                ssthresh_grew = true;
            }

            c_seq = c_seq.wrapping_add(1448);
            c_ack = seq_end;
            c_ts = c_ts.wrapping_add(1);
            t += 15;
        }

        assert!(saw_grow_needed, "DRS must have triggered RPC_FLAG_RCV_GROW_NEEDED");
        assert!(ssthresh_grew, "in-place grow_window must have raised rcv_ssthresh past initial 64 KiB");
        assert!(fast_srv.fast_path_slot_hot(slot_f).unwrap().fast_ok());
    }

    #[test]
    fn pipelined_adaptive_ack_gap_gt_rto_stays_fast_and_emits_immediate_ack() {
        let mut srv_cfg = fast_path_endpoint_config(true, false);
        srv_cfg.connection.adaptive_ack = true;
        srv_cfg.connection.delayed_ack_us = 40_000;
        srv_cfg.connection.rto_min_us = 200_000;

        let (_c, mut srv, _cid, sid, now) =
            establish_pair_with_cfg(fast_path_endpoint_config(true, false), srv_cfg);
        let slot = sid.index() as u32;
        let key = server_key();
        let mut t = now + 1_000;
        let mut hdr_out = [0u8; 32];

        // Seed adaptive_ack engine and drain initial quick-ACK budget, then
        // graduate onto fast path.
        let mut init_ts = 10u32;
        for _ in 0..20 {
            srv.fast_path_set_egress(sid, 1, 1480);
            if srv.fast_path_slot_hot(slot).unwrap().fast_ok() {
                break;
            }
            let c_seq0 = srv.slots[sid.index()].as_ref().unwrap().connection.fast_path_test_receive_next().0;
            let c_ack0 = srv.slots[sid.index()].as_ref().unwrap().connection.fast_path_test_pipe_state().6.0;
            let seg = build_client_segment(c_seq0, c_ack0, ACK | PSH, 1024, Some((init_ts, 0)), b"init");
            init_ts = init_ts.wrapping_add(1);
            srv.input(t, client_to_server_ip(), &seg).unwrap();
            let mut b = [0u8; 16];
            let _ = srv.read(sid, &mut b).unwrap();
            srv.write(sid, b"ok").unwrap();
            let tx = drain_tx(&mut srv, t);
            let pkt = wire::parse_unchecked(tx[0].0, &tx[0].1).unwrap();
            t += 100;
            let ack = build_client_segment(
                c_seq0.wrapping_add(4),
                pkt.header.sequence.wrapping_add(2),
                ACK,
                1024,
                Some((init_ts, 0)),
                &[],
            );
            init_ts = init_ts.wrapping_add(1);
            srv.input(t, client_to_server_ip(), &ack).unwrap();
            t += 100;
        }
        srv.fast_path_set_egress(sid, 1, 1480);
        let hot0 = *srv.fast_path_slot_hot(slot).unwrap();
        assert!(hot0.fast_ok());
        let peer_wnd = hot0.peer_wnd_wire;
        let mut c_seq = hot0.rcv_nxt;
        let mut c_ack = hot0.snd_nxt;
        let mut c_ts = hot0.ts_recent.wrapping_add(1);

        // Two tight warmup rounds so SRTT is sampled and ATO reaches floor.
        for _ in 0..2 {
            t += 100;
            let seg = build_client_segment(c_seq, c_ack, ACK | PSH, peer_wnd, Some((c_ts, 0)), b"ping");
            assert!(matches!(
                srv.fast_path_rx_accept_pipelined(slot, t as u32, key, &seg),
                FastPathPipeRxOutcome::FastData { payload_len: 4, .. }
            ));
            c_seq = c_seq.wrapping_add(4);
            c_ts = c_ts.wrapping_add(1);
            let FastPathPipeTxOutcome::Fast { seq_end, .. } =
                srv.fast_path_tx_reply_pipelined(slot, t as u32, (t / 1000) as u32, 4, 0, 0, &mut hdr_out)
            else {
                panic!("warmup reply failed");
            };
            t += 80;
            c_ack = seq_end;
            let ack = build_client_segment(c_seq, c_ack, ACK, peer_wnd, Some((c_ts, 0)), &[]);
            assert!(matches!(
                srv.fast_path_rx_accept_pipelined(slot, t as u32, key, &ack),
                FastPathPipeRxOutcome::FastPureAck { .. }
            ));
            c_ts = c_ts.wrapping_add(1);
        }

        // Now simulate a > RTO (350 ms > 200 ms) RX pause: MUST stay on
        // `FAST_PATH_OK` and return `FastData { need_immediate_ack: true, .. }`
        // instead of `SlowPath(AdaptiveAckImmediate)`!
        t += 350_000;
        let seg_pause = build_client_segment(c_seq, c_ack, ACK | PSH, peer_wnd, Some((c_ts, 0)), b"wake");
        let out_pause = srv.fast_path_rx_accept_pipelined(slot, t as u32, key, &seg_pause);
        assert!(
            matches!(
                out_pause,
                FastPathPipeRxOutcome::FastData {
                    payload_len: 4,
                    need_immediate_ack: true,
                    ..
                }
            ),
            "gap > RTO must stay fast and request immediate ACK, got {out_pause:?}"
        );
        assert!(srv.fast_path_slot_hot(slot).unwrap().fast_ok());
        c_seq = c_seq.wrapping_add(4);
        c_ts = c_ts.wrapping_add(1);

        let (_, _, _, quick_after_pause, interactive_after_pause) = srv.slots[sid.index()]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_ack_state();
        assert!(quick_after_pause >= 2, "ack_quick budget must be armed");
        assert!(!interactive_after_pause, "ack_interactive must clear on gap > RTO");

        // Emit a pure ACK (`fast_path_tx_pure_ack_pipelined`): MUST decrement `ack_quick`
        // by 1 while keeping `ack_interactive == false`.
        assert!(matches!(
            srv.fast_path_tx_pure_ack_pipelined(slot, t as u32, (t / 1000) as u32, 0, 0, &mut hdr_out),
            FastPathPipeTxOutcome::Fast { .. }
        ));
        let (_, _, _, quick_after_pure, interactive_after_pure) = srv.slots[sid.index()]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_ack_state();
        assert_eq!(quick_after_pure, quick_after_pause - 1);
        assert!(!interactive_after_pure);

        // Next request 100 us later STILL demands `need_immediate_ack: true`
        // while `!ack_interactive && ack_quick > 0` (matching Linux/ntcp).
        t += 100;
        let seg2 = build_client_segment(c_seq, c_ack, ACK | PSH, peer_wnd, Some((c_ts, 0)), b"next");
        let out2 = srv.fast_path_rx_accept_pipelined(slot, t as u32, key, &seg2);
        assert!(matches!(
            out2,
            FastPathPipeRxOutcome::FastData {
                payload_len: 4,
                need_immediate_ack: true,
                ..
            }
        ));
        c_seq = c_seq.wrapping_add(4);
        c_ts = c_ts.wrapping_add(1);

        // Sending a fast pure ACK then resetting `last_tx_us` via cold write is
        // unnecessary; test reply departure restoring `ack_interactive = true`
        // (advance by 50 us < ack_ato; first set last_tx_us recent via a short
        // cold->fast or note `fast_path_tx_reply_pipelined` would hit IdleRestart after
        // 350ms TX idle, so advance `last_tx_us` by emitting a reply at a recent
        // timestamp, i.e. test the `p1024` case where TX was active < RTO ago!).
        // Simulate active TX 10 ms earlier (just like p1024 pipelining!).
        srv.hot_fast_path[slot as usize].last_tx_us = (t - 10_000) as u32;
        let FastPathPipeTxOutcome::Fast { seq_end: rep_end, .. } =
            srv.fast_path_tx_reply_pipelined(slot, t as u32, (t / 1000) as u32, 4, 0, 0, &mut hdr_out)
        else {
            panic!("reply after active TX must stay fast");
        };
        c_ack = rep_end;
        let (_, _, _, quick_after_rep, interactive_after_rep) = srv.slots[sid.index()]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_ack_state();
        assert_eq!(quick_after_rep, quick_after_pure - 1);
        assert!(
            interactive_after_rep,
            "reply within < ack_ato must restore ack_interactive = true"
        );

        // Now the next request 100 us later has `need_immediate_ack: false`!
        t += 100;
        let seg3 = build_client_segment(c_seq, c_ack, ACK | PSH, peer_wnd, Some((c_ts, 0)), b"done");
        let out3 = srv.fast_path_rx_accept_pipelined(slot, t as u32, key, &seg3);
        assert!(matches!(
            out3,
            FastPathPipeRxOutcome::FastData {
                payload_len: 4,
                need_immediate_ack: false,
                ..
            }
        ));
    }

    #[test]
    fn pipelined_regraduate_with_clean_cold_flights_round_trip_and_refusals() {
        let mut client_cfg = fast_path_endpoint_config(true, false);
        client_cfg.connection.sack = true;
        client_cfg.connection.receive_capacity = 262_144;

        let (_c, mut srv, _cid, sid, now) =
            establish_pair_with_cfg(client_cfg, cubic_hystart_server_cfg(true));
        let slot = sid.index() as u32;
        let key = server_key();
        let mut t = now + 10_000;
        let mut hdr_out = [0u8; 32];

        srv.fast_path_set_egress(sid, 1, 1480);
        let hot0 = *srv.fast_path_slot_hot(slot).unwrap();
        assert!(hot0.fast_ok());
        let peer_wnd = hot0.peer_wnd_wire;
        let c_seq = hot0.rcv_nxt;
        let mut c_ts = hot0.ts_recent.wrapping_add(1);

        // Warm up 1 round so SRTT is sampled and connection is established.
        let FastPathPipeTxOutcome::Fast { seq_end: warm_end, .. } =
            srv.fast_path_tx_reply_pipelined(slot, t as u32, (t / 1000) as u32, 64, 0, 0, &mut hdr_out)
        else {
            panic!("warmup TX failed");
        };
        t += 200;
        let warm_ack = build_client_segment(c_seq, warm_end, ACK, peer_wnd, Some((c_ts, 0)), &[]);
        assert!(matches!(
            srv.fast_path_rx_accept_pipelined(slot, t as u32, key, &warm_ack),
            FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }
        ));
        c_ts = c_ts.wrapping_add(1);

        // Send 16 pipelined fast replies (`Flights 0..15`), then demote on loss
        // of Flight 0 via SACK recovery!
        let mut payloads = Vec::with_capacity(16);
        let mut starts = Vec::with_capacity(16);
        let mut ends = Vec::with_capacity(16);
        let mut instants = Vec::with_capacity(16);
        for i in 0..16usize {
            t += 25;
            let FastPathPipeTxOutcome::Fast { seq_start, seq_end, .. } =
                srv.fast_path_tx_reply_pipelined(slot, t as u32, (t / 1000) as u32, 64, 0, 0, &mut hdr_out)
            else {
                panic!("fast TX #{i} failed");
            };
            let mut body = [0u8; 64];
            body[0] = i as u8;
            for b in &mut body[1..] {
                *b = (0xa0u8).wrapping_add(i as u8);
            }
            payloads.push(body);
            starts.push(seq_start);
            ends.push(seq_end);
            instants.push(t);
        }
        let slices: Vec<FastPathFlightSlice<'_>> = (0..16)
            .map(|i| FastPathFlightSlice {
                seq_start: starts[i],
                seq_end: ends[i],
                payload: &payloads[i],
                tx_instant: instants[i],
                seg_mss: 0,
            })
            .collect();
        assert!(srv.fast_path_inject_flights(slot, &slices));
        assert!(!srv.fast_path_slot_hot(slot).unwrap().fast_ok());

        // Trigger SACK loss recovery on Flight 0 (`starts[0]..ends[0]` missing,
        // `starts[1]..ends[15]` SACKed) -> MUST refuse live-flight graduation!
        let dup_hdr = Header {
            source_port: CLIENT_PORT,
            destination_port: SERVER_PORT,
            sequence: c_seq,
            acknowledgment: starts[0],
            flags: ACK,
            window: peer_wnd,
            urgent_pointer: 0,
        };
        for d in 0..3u32 {
            t += 40;
            let sack = Options {
                timestamps: Some((c_ts.wrapping_add(d), 0)),
                sack_blocks: [Some((starts[1], ends[15])), None, None, None],
                ..Options::default()
            };
            let mut opts = [0u8; 40];
            let opt_len = wire::write_options(&sack, &mut opts);
            let mut raw = vec![0u8; 20 + opt_len];
            let len = wire::encode(client_to_server_ip(), dup_hdr, &opts[..opt_len], &[], &mut raw).unwrap();
            srv.input(t, client_to_server_ip(), &raw[..len]).unwrap();
        }
        c_ts = c_ts.wrapping_add(4);
        let _retx = drain_tx(&mut srv, t + 10);
        let mut extracted = [FastPathExtractedFlight::default(); 32];
        let mut pbuf = vec![0u8; 4096];
        assert!(
            !srv.fast_path_candidate_with_flights_quick(sid, 32, 4096),
            "must refuse graduation while in SACK recovery"
        );
        assert_eq!(
            srv.fast_path_graduate_with_cold_flights(sid, 1, 1480, 256, &mut extracted, &mut pbuf),
            None
        );

        // Peer cumulatively ACKs Flights 0..15 (recovery ends) while server
        // writes 8 fresh cold flights (`Flights 16..23`, 64 B each) — never
        // draining to `flight == 0`!
        t += 100;
        let rec_ack = build_client_segment(c_seq, ends[15], ACK, peer_wnd, Some((c_ts, 0)), &[]);
        srv.input(t, client_to_server_ip(), &rec_ack).unwrap();
        c_ts = c_ts.wrapping_add(1);
        // Disable auto-arm by clearing cached egress so connection stays cold with live flights.
        let _ = srv.fast_path_invalidate_slot(slot);
        assert!(!srv.fast_path_slot_hot(slot).unwrap().fast_ok());

        let mut cold_expected_payloads = Vec::new();
        let mut cold_expected_starts = Vec::new();
        let mut cold_expected_ends = Vec::new();
        let mut cold_expected_instants = Vec::new();
        for j in 0..8usize {
            t += 30;
            let mut body = [0u8; 64];
            body[0] = (0x50 + j) as u8;
            body[63] = (0x90 + j) as u8;
            srv.write(sid, &body).unwrap();
            let sent = drain_tx(&mut srv, t);
            let pkt = sent
                .iter()
                .filter_map(|(ip, b)| wire::parse_unchecked(*ip, b).ok())
                .find(|p| p.payload.len() == 64)
                .expect("cold flight");
            cold_expected_payloads.push(body);
            cold_expected_starts.push(pkt.header.sequence);
            cold_expected_ends.push(pkt.header.sequence.wrapping_add(64));
            cold_expected_instants.push(t);
        }

        // Refusal 1: `out_flights` too small (7 < 8) -> `None`, ZERO mutation!
        let pre_buf_bytes = srv.buffer_bytes();
        assert_eq!(
            srv.fast_path_graduate_with_cold_flights(sid, 1, 1480, 256, &mut extracted[..7], &mut pbuf),
            None
        );
        // Refusal 2: `payload_buf` 1 byte too small (511 < 512) -> `None`, ZERO mutation!
        assert_eq!(
            srv.fast_path_graduate_with_cold_flights(sid, 1, 1480, 256, &mut extracted, &mut pbuf[..511]),
            None
        );
        // Refusal 3: `max_payload_per_flight` too small (63 < 64) -> `None`, ZERO mutation!
        assert_eq!(
            srv.fast_path_graduate_with_cold_flights(sid, 1, 1480, 63, &mut extracted, &mut pbuf),
            None
        );
        assert_eq!(srv.buffer_bytes(), pre_buf_bytes);
        assert_eq!(
            srv.slots[sid.index()].as_ref().unwrap().connection.fast_path_test_pipe_state().2,
            8 * 64
        );
        assert_eq!(
            srv.slots[sid.index()].as_ref().unwrap().connection.fast_path_test_pipe_state().3,
            8
        );

        // Now graduate WITH all 8 live clean cold flights!
        assert!(srv.fast_path_candidate_with_flights_quick(sid, 32, 4096));
        let k = srv
            .fast_path_graduate_with_cold_flights(sid, 1, 1480, 256, &mut extracted, &mut pbuf)
            .expect("clean live cold flights must graduate onto pipelined fast path");
        assert_eq!(k, 8);
        assert!(!srv.has_pending_output());
        // Must clear `loss_timer` (`select_loss_timer` + `arm_work`) so no stale
        // pre-graduation RTO/TLP deadline lingers in `Endpoint::deadlines`!
        assert_eq!(
            srv.slots[sid.index()]
                .as_ref()
                .unwrap()
                .connection
                .next_deadline(),
            None,
            "live-flight graduation must clear stale cold loss_timer/next_deadline"
        );
        assert_eq!(
            srv.next_deadline(),
            None,
            "Endpoint::next_deadline must not retain stale cold loss_timer after graduation"
        );

        let hot_after = *srv.fast_path_slot_hot(slot).unwrap();
        assert!(hot_after.fast_ok());
        assert!(hot_after.has_flight());
        assert_eq!(pipe_slot_in_flight(&hot_after), 8);
        assert_eq!(hot_after.snd_una, cold_expected_starts[0]);
        assert_eq!(hot_after.snd_nxt, cold_expected_ends[7]);

        // Cold SendBuffer & Rack must be cleared and memory charge refunded!
        let (_, _, cold_slen, cold_rlen, _, cold_una, cold_nxt, _, _) =
            srv.slots[sid.index()].as_ref().unwrap().connection.fast_path_test_pipe_state();
        assert_eq!(cold_slen, 0);
        assert_eq!(cold_rlen, 0);
        assert_eq!(cold_una, Seq(cold_expected_starts[0]));
        assert_eq!(cold_nxt, Seq(cold_expected_starts[0]));

        // Verify every extracted flight matches exact seq, tx_instant, and payload bytes!
        for j in 0..8usize {
            let f = extracted[j];
            assert_eq!(f.seq_start, cold_expected_starts[j]);
            assert_eq!(f.seq_end, cold_expected_ends[j]);
            assert_eq!(f.tx_instant, cold_expected_instants[j]);
            assert_eq!(f.payload_len, 64);
            let off = f.payload_offset as usize;
            assert_eq!(&pbuf[off..off + 64], &cold_expected_payloads[j]);
        }

        // Send Flight 9 directly on fast path (`in_flight_segs == 9`) and retire all 9 via ACK!
        t += 50;
        let FastPathPipeTxOutcome::Fast {
            seq_start: f9_start,
            seq_end: f9_end,
            in_flight_segs: 9,
            ..
        } = srv.fast_path_tx_reply_pipelined(slot, t as u32, (t / 1000) as u32, 64, 0, 0, &mut hdr_out)
        else {
            panic!("post-graduation fast TX #9 failed");
        };
        assert_eq!(f9_start, cold_expected_ends[7]);

        t += 150;
        let ack_all = build_client_segment(c_seq, f9_end, ACK, peer_wnd, Some((c_ts, 0)), &[]);
        assert!(matches!(
            srv.fast_path_rx_accept_pipelined(slot, t as u32, key, &ack_all),
            FastPathPipeRxOutcome::FastPureAck {
                acked_bytes: 576,
                in_flight_segs: 0,
                ..
            }
        ));
        assert!(srv.fast_path_slot_hot(slot).unwrap().fast_ok());
        assert!(!srv.fast_path_slot_hot(slot).unwrap().has_flight());
    }

    #[test]
    fn pipelined_demotion_rto_tlp_anchored_to_last_ack_progress_and_pto_deadline() {
        let mut srv_cfg = cubic_hystart_server_cfg(true);
        srv_cfg.connection.rto_min_us = 200_000;
        srv_cfg.connection.peer_max_ack_delay_us = 40_000;
        srv_cfg.connection.tlp_timer_margin_us = 2_000;

        let mut cli_cfg = fast_path_endpoint_config(true, false);
        cli_cfg.connection.sack = true;
        cli_cfg.connection.receive_capacity = 262_144;

        let (_c, mut srv, _cid, sid, now) = establish_pair_with_cfg(cli_cfg, srv_cfg);
        let slot = sid.index() as u32;
        let key = server_key();
        let mut t = now + 10_000;
        let mut hdr_out = [0u8; 32];

        srv.fast_path_set_egress(sid, 1, 1480);
        let hot0 = *srv.fast_path_slot_hot(slot).unwrap();
        let peer_wnd = hot0.peer_wnd_wire;
        let c_seq = hot0.rcv_nxt;
        let mut c_ts = hot0.ts_recent.wrapping_add(1);

        // Warmup 1 round to establish SRTT = 200 us.
        let FastPathPipeTxOutcome::Fast { seq_end: w_end, .. } =
            srv.fast_path_tx_reply_pipelined(slot, t as u32, (t / 1000) as u32, 64, 0, 0, &mut hdr_out)
        else {
            panic!("warmup TX failed");
        };
        t += 200;
        let w_ack = build_client_segment(c_seq, w_end, ACK, peer_wnd, Some((c_ts, 0)), &[]);
        assert!(matches!(
            srv.fast_path_rx_accept_pipelined(slot, t as u32, key, &w_ack),
            FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }
        ));
        c_ts = c_ts.wrapping_add(1);

        // Send 20 staggered pipelined flights (`Flights 0..19`, 10ms apart: `t0 .. t0 + 190ms`).
        let t0 = t + 1_000;
        let mut payloads = Vec::with_capacity(20);
        let mut starts = Vec::with_capacity(20);
        let mut ends = Vec::with_capacity(20);
        let mut instants = Vec::with_capacity(20);
        for i in 0..20usize {
            let tx_t = t0 + (i as u64) * 10_000;
            let FastPathPipeTxOutcome::Fast { seq_start, seq_end, .. } =
                srv.fast_path_tx_reply_pipelined(slot, tx_t as u32, (tx_t / 1000) as u32, 64, 0, 0, &mut hdr_out)
            else {
                panic!("pipelined TX #{i} failed");
            };
            payloads.push([i as u8; 64]);
            starts.push(seq_start);
            ends.push(seq_end);
            instants.push(tx_t);
        }

        // At `t_ack = t0 + 195ms`, advancing cumulative ACK retires Flights 0..9!
        // Remaining flights are Flights 10..19 (`first_tx = t0 + 100ms`, `last_tx = t0 + 190ms`).
        let t_ack = t0 + 195_000;
        let ack_half = build_client_segment(c_seq, ends[9], ACK, peer_wnd, Some((c_ts, 0)), &[]);
        assert!(matches!(
            srv.fast_path_rx_accept_pipelined(slot, t_ack as u32, key, &ack_half),
            FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 10, .. }
        ));

        // Verify `fast_path_effective_pto_us` uses multi-packet formula (`2*srtt + 2ms`,
        // matching Linux `tcp_output.c:2864-2911` with no short-segment peer-delay floor).
        let srtt_us = u64::from(srv.fast_path_slot_hot(slot).unwrap().srtt_ticks);
        let expected_pto_us = (srtt_us * 2 + 2_000) as u32;
        assert_eq!(srv.fast_path_effective_pto_us(slot), expected_pto_us);

        // Verify `fast_path_flight_pto_deadline` anchors to `max(last_tx, t_ack) + pto = t_ack + pto`,
        // NOT to stale `first_tx + 40ms` (`t0 + 140ms`, which would already be expired!).
        let pto_dl = srv
            .fast_path_flight_pto_deadline(slot)
            .expect("active flights must report PTO deadline");
        assert_eq!(
            pto_dl,
            t_ack + u64::from(expected_pto_us),
            "PTO deadline must anchor to last_tx.max(last_ack_progress) + effective_pto"
        );
        assert!(pto_dl > t0 + 196_000, "live progressing p1024 flow must NOT spuriously time out");

        // Now demote at `t_demote = t0 + 305ms`: note `first_tx (t0 + 100ms) + rto (200ms) = t0 + 300ms`
        // is ALREADY IN THE PAST, while RFC 6298 §5.3 says RTO was restarted at `t_ack` -> `t_ack + rto`!
        let rem_slices: Vec<FastPathFlightSlice<'_>> = (10..20)
            .map(|i| FastPathFlightSlice {
                seq_start: starts[i],
                seq_end: ends[i],
                payload: &payloads[i],
                tx_instant: instants[i],
                seg_mss: 0,
            })
            .collect();
        assert!(srv.fast_path_inject_flights(slot, &rem_slices));

        let conn = &srv.slots[sid.index()].as_ref().unwrap().connection;
        let rto = conn.fast_path_test_rtt_state().2;
        let (tlp_dl, rto_dl) = conn.fast_path_test_loss_deadlines();
        assert_eq!(
            rto_dl,
            Some(t_ack + rto),
            "RFC 6298 §5.3: demoted RTO must anchor to first_tx.max(last_ack_progress) + rto, not stale first_tx + rto"
        );
        assert_eq!(
            tlp_dl,
            Some((t_ack + u64::from(expected_pto_us)).min(t_ack + rto)),
            "RFC 8985 §7.2: demoted TLP must anchor to last_tx.max(last_ack_progress) + pto"
        );

        // Also verify re-graduation (`fast_path_graduate_with_cold_flights`) preserves
        // that `t_ack` anchor across cold -> fast -> cold!
        let mut extracted = [FastPathExtractedFlight::default(); 16];
        let mut pbuf = vec![0u8; 2048];
        let k = srv
            .fast_path_graduate_with_cold_flights(sid, 1, 1480, 256, &mut extracted, &mut pbuf)
            .expect("re-graduation with 10 clean flights must succeed");
        assert_eq!(k, 10);
        assert_eq!(
            srv.fast_path_flight_pto_deadline(slot),
            Some((t_ack + u64::from(expected_pto_us)).min(t_ack + rto)),
            "re-graduated fast slot must preserve cold RFC 6298 §5.3 last_ack_progress anchor"
        );
    }

    #[test]
    fn p2_sync_pending_skips_stale_delack_and_abort_sends_current_seq_rst() {
        let mut srv_cfg = fast_path_endpoint_config(true, false);
        srv_cfg.connection.delayed_ack_us = 40_000;
        let (_c, mut srv, _cid, sid, now) =
            establish_pair_with_cfg(fast_path_endpoint_config(true, false), srv_cfg);
        let slot = sid.index() as u32;
        let t = now + 5_000;
        let mut hdr_out = [0u8; 32];

        // Receive 1 cold segment so cold `Connection` arms a pre-graduation `ack_deadline`,
        // then graduate via `fast_path_set_egress` (which defers that pending ACK to fast).
        let init_rcv = srv.slots[sid.index()].as_ref().unwrap().connection.fast_path_test_receive_next().0;
        let init_snd = srv.slots[sid.index()].as_ref().unwrap().connection.fast_path_test_pipe_state().6.0;
        let req0 = build_client_segment(init_rcv, init_snd, ACK | PSH, 1024, Some((10, 0)), b"cold");
        srv.input(t, client_to_server_ip(), &req0).unwrap();
        let mut rbuf = [0u8; 16];
        assert_eq!(srv.read(sid, &mut rbuf).unwrap(), 4);
        let stale_delack_due = srv.slots[sid.index()]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_ack_state()
            .1
            .expect("cold ack_deadline must be armed before graduation");

        srv.fast_path_set_egress(sid, 1, 1480);
        assert!(srv.fast_path_slot_hot(slot).unwrap().fast_ok());

        // Send a fast-path reply (piggybacking the ACK and advancing `hot.snd_nxt`
        // by 64 bytes ahead of cold `conn.snd_nxt`!).
        let t_tx = t + 100;
        let payload = [0x33u8; 64];
        let FastPathPipeTxOutcome::Fast { seq_start, seq_end, .. } =
            srv.fast_path_tx_reply_pipelined(slot, t_tx as u32, (t_tx / 1000) as u32, 64, 0, 0, &mut hdr_out)
        else {
            panic!("fast reply failed");
        };
        assert_eq!(seq_start, init_snd);
        assert_eq!(seq_end, init_snd.wrapping_add(64));

        // Force `fast_path_inject_flights` to fail atomically under tight
        // `SharedBufferMemory` so `sync_pending = true` while cold `ack_deadline`
        // is still armed!
        let base_bytes = srv.buffer_bytes();
        let tight = crate::BufferMemory {
            low: base_bytes + 128,
            pressure: base_bytes + 256,
            high: base_bytes + 512,
        };
        let shared = crate::SharedBufferMemory::new(2, Some(tight), 1).unwrap();
        srv.share_buffer_memory(&shared, 0).unwrap();
        let slice = [FastPathFlightSlice {
            seq_start,
            seq_end,
            payload: &payload,
            tx_instant: t_tx,
            seg_mss: 0,
        }];
        assert!(!srv.fast_path_inject_flights(slot, &slice));
        assert!(srv.fast_path_cold_meta[slot as usize].sync_pending);
        assert!(!srv.fast_path_slot_hot(slot).unwrap().fast_ok());

        // P2 #1: Advancing past `stale_delack_due` and running `on_timeout` MUST
        // suppress the stale cold `ack_deadline` (emit ZERO stale-SEQ ACKs and never spin!).
        srv.on_timeout(stale_delack_due + 1_000, 16).unwrap();
        let stale_tx = drain_tx(&mut srv, stale_delack_due + 1_000);
        assert!(
            stale_tx.is_empty(),
            "handle_timers must not emit stale-SEQ ACK while sync_pending is true"
        );
        assert!(srv.fast_path_cold_meta[slot as usize].sync_pending);

        // `fast_path_invalidate_slot` (e.g. path rebind) clears cached egress without
        // destroying `sync_pending` or `has_flight`.
        assert_eq!(srv.fast_path_invalidate_slot(slot), None);
        assert_eq!(srv.fast_path_slot_hot(slot).unwrap().neigh_id, FAST_PATH_NONE_U16);
        assert!(srv.fast_path_cold_meta[slot as usize].sync_pending);
        assert!(srv.fast_path_slot_hot(slot).unwrap().has_flight());

        // P2 #2: Calling `abort(sid)` while `sync_pending == true` MUST advance
        // cold `snd_nxt` to `seq_end` so the emitted RST carries the live sequence
        // number (RFC 9293 §3.5.2), not the stale pre-graduation `init_snd`!
        srv.abort(sid).unwrap();
        assert!(!srv.fast_path_cold_meta[slot as usize].sync_pending);
        assert!(!srv.fast_path_slot_hot(slot).unwrap().has_flight());
        let rst_frames = drain_tx(&mut srv, stale_delack_due + 2_000);
        let rst_pkt = rst_frames
            .iter()
            .filter_map(|(ip, b)| wire::parse_unchecked(*ip, b).ok())
            .find(|p| p.header.flags & wire::RST != 0)
            .expect("abort must emit RST");
        assert_eq!(
            rst_pkt.header.sequence, seq_end,
            "RST on sync_pending abort must carry live hot.snd_nxt ({seq_end}), not stale cold snd_nxt ({init_snd})"
        );
    }

    #[test]
    fn live_flight_quick_gate_rejects_oversized_gso_split_and_zero_false_positives() {
        let mut client_cfg = fast_path_endpoint_config(true, false);
        client_cfg.connection.sack = true;
        client_cfg.connection.receive_capacity = 262_144;

        let (_c, mut srv, _cid, sid, now) =
            establish_pair_with_cfg(client_cfg, cubic_hystart_server_cfg(true));
        let slot = sid.index() as u32;
        let mut t = now + 5_000;
        let peer_wnd = 4096u16;
        let c_seq = srv.slots[sid.index()]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_receive_next()
            .0;
        let mut c_ts = 10u32;

        // 1. Single oversized flight (512 B): bounded quick gate MUST reject
        //    `max_payload_per_flight = 256` and accept `1460`!
        srv.write(sid, &[0x11u8; 512]).unwrap();
        let sent1 = drain_tx(&mut srv, t);
        let pkt1 = wire::parse_unchecked(sent1[0].0, &sent1[0].1).unwrap();
        assert_eq!(pkt1.payload.len(), 512);
        assert!(
            !srv.fast_path_candidate_with_flights_bounded_quick(sid, 16, 256, 4096),
            "single 512 B flight must fail bounded quick gate at max_payload_per_flight=256"
        );
        assert!(srv.fast_path_candidate_with_flights_bounded_quick(sid, 16, 1460, 4096));
        assert!(srv.fast_path_candidate_with_flights_quick(sid, 16, 4096));

        // 2. Partial-ACK split (peer ACKs 32 B of the 512 B segment): MUST reject
        //    on BOTH quick gates (zero false positives vs `fast_path_graduate_with_cold_flights`)!
        t += 100;
        let partial_ack = build_client_segment(
            c_seq,
            pkt1.header.sequence.wrapping_add(32),
            ACK,
            peer_wnd,
            Some((c_ts, 0)),
            &[],
        );
        c_ts = c_ts.wrapping_add(1);
        srv.input(t, client_to_server_ip(), &partial_ack).unwrap();
        assert!(
            !srv.fast_path_candidate_with_flights_quick(sid, 16, 4096),
            "partial-ACK split segment must fail quick gate"
        );
        assert!(
            !srv.fast_path_candidate_with_flights_bounded_quick(sid, 16, 1460, 4096),
            "partial-ACK split segment must fail bounded quick gate"
        );
        let mut extracted = [FastPathExtractedFlight::default(); 16];
        let mut pbuf = vec![0u8; 4096];
        assert_eq!(
            srv.fast_path_graduate_with_cold_flights(sid, 1, 1480, 1460, &mut extracted, &mut pbuf),
            None
        );

        // Drain flight 1 completely.
        t += 100;
        let full_ack1 = build_client_segment(
            c_seq,
            pkt1.header.sequence.wrapping_add(512),
            ACK,
            peer_wnd,
            Some((c_ts, 0)),
            &[],
        );
        c_ts = c_ts.wrapping_add(1);
        srv.input(t, client_to_server_ip(), &full_ack1).unwrap();

        // 3. Mixed 5-flight batch `[64, 64, 512, 64, 64]` (head & tail both 64 B,
        //    total 768 B <= 5 * 256 = 1280 B, but middle flight #2 is 512 B > 256 B!):
        //    bounded quick gate at 256 MUST reject (zero false positives!), while
        //    bounded quick gate at 1460 accepts AND `fast_path_graduate_with_cold_flights`
        //    extracts all 5 flights cleanly!
        let mut last_end = pkt1.header.sequence.wrapping_add(512);
        for &len in &[64usize, 64, 512, 64, 64] {
            t += 20;
            srv.write(sid, &vec![0x22u8; len]).unwrap();
            let sent = drain_tx(&mut srv, t);
            let pkt = wire::parse_unchecked(sent[0].0, &sent[0].1).unwrap();
            assert_eq!(pkt.payload.len(), len);
            last_end = pkt.header.sequence.wrapping_add(len as u32);
        }
        assert!(
            !srv.fast_path_candidate_with_flights_bounded_quick(sid, 16, 256, 4096),
            "middle 512 B flight must fail bounded quick gate at max_payload_per_flight=256"
        );
        assert!(srv.fast_path_candidate_with_flights_bounded_quick(sid, 16, 1460, 4096));
        let k = srv
            .fast_path_graduate_with_cold_flights(sid, 1, 1480, 1460, &mut extracted, &mut pbuf)
            .expect("all 5 clean <=1460 B flights must graduate");
        assert_eq!(k, 5);
        assert_eq!(extracted[2].payload_len, 512);

        // Retire all 5 flights via fast ACK and drop egress to stay cold for test #4.
        t += 100;
        let ack5 = build_client_segment(c_seq, last_end, ACK, peer_wnd, Some((c_ts, 0)), &[]);
        assert!(matches!(
            srv.fast_path_rx_accept_pipelined(slot, t as u32, server_key(), &ack5),
            FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }
        ));
        let _ = srv.fast_path_invalidate_slot(slot);

        // 4. GSO super-segment (`gso_segs == 2` via `prepare_transmit_group`):
        //    BOTH quick gates MUST reject immediately (`super_extra != 0` / `gso_segs > 1`)!
        t += 100;
        let mss = usize::from(srv.fast_path_slot_hot(slot).unwrap().mss);
        srv.enable_output_reservations_with_gso(
            4,
            crate::GsoLimits {
                max_bytes: mss * 4,
                max_segments: 4,
            },
        )
        .unwrap();
        srv.write(sid, &vec![0x33u8; mss * 2]).unwrap();
        let limits = crate::TransmitGroupLimits {
            max_bytes: mss * 4,
            max_segments: 4,
            allow_psh: true,
            allow_cwr: true,
            allow_options: true,
        };
        let mut out = vec![0u8; 2048];
        let mut committed = false;
        let (_poll, attempt) = srv
            .poll_reserved_transmit_for(t, sid, &mut out, 16)
            .unwrap();
        if let Some(attempt) = attempt
            && let Some(group) = srv.prepare_transmit_group(attempt, limits).unwrap()
        {
            assert!(
                srv.transmit_group(group).unwrap().segment_count >= 2,
                "expected multi-segment GSO group"
            );
            assert!(srv.accept_transmit_group(t, group).unwrap());
            committed = true;
        }
        assert!(committed, "expected GSO super-segment transmission");
        assert!(
            !srv.fast_path_candidate_with_flights_quick(sid, 16, 16_384),
            "GSO super-segment must fail quick gate (`super_extra != 0`)"
        );
        assert!(
            !srv.fast_path_candidate_with_flights_bounded_quick(sid, 16, 1460, 16_384),
            "GSO super-segment must fail bounded quick gate (`super_extra != 0`)"
        );
        assert_eq!(
            srv.fast_path_graduate_with_cold_flights(sid, 1, 1480, 1460, &mut extracted, &mut pbuf),
            None
        );
    }

    #[test]
    fn stale_pregrad_delack_does_not_demote_or_emit_stale_seq_while_pipelined_has_flight() {
        let mut srv_cfg = fast_path_endpoint_config(true, false);
        srv_cfg.connection.delayed_ack_us = 40_000;
        let (_c, mut srv, _cid, sid, now) =
            establish_pair_with_cfg(fast_path_endpoint_config(true, false), srv_cfg);
        let slot = sid.index() as u32;
        let key = server_key();
        let t = now + 5_000;
        let mut hdr_out = [0u8; 32];

        // Cold request arms pre-graduation `ack_deadline`, then `read` + `fast_path_set_egress`
        // graduates with `FAST_PATH_FLAG_ACK_PENDING` deferred to fast.
        let init_rcv = srv.slots[sid.index()]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_receive_next()
            .0;
        let init_snd = srv.slots[sid.index()]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_pipe_state()
            .6
            .0;
        let req0 = build_client_segment(init_rcv, init_snd, ACK | PSH, 1024, Some((10, 0)), b"cold");
        srv.input(t, client_to_server_ip(), &req0).unwrap();
        let mut rbuf = [0u8; 16];
        assert_eq!(srv.read(sid, &mut rbuf).unwrap(), 4);
        let stale_delack_due = srv.slots[sid.index()]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_ack_state()
            .1
            .expect("cold ack_deadline must be armed before graduation");
        srv.fast_path_set_egress(sid, 1, 1480);
        assert!(srv.fast_path_slot_hot(slot).unwrap().fast_ok());

        // Fast reply #1 piggybacks the ACK for `req0` and puts 64 B in flight (`has_flight = true`).
        let t_tx = t + 100;
        let FastPathPipeTxOutcome::Fast { seq_start, seq_end, .. } =
            srv.fast_path_tx_reply_pipelined(slot, t_tx as u32, (t_tx / 1000) as u32, 64, 0, 0, &mut hdr_out)
        else {
            panic!("fast reply #1 failed");
        };
        assert_eq!(seq_start, init_snd);
        assert_eq!(seq_end, init_snd.wrapping_add(64));

        // Fresh pipelined requests #2 and #3 arrive right before the stale 40 ms pre-grad
        // `ack_deadline` expires, re-setting `FAST_PATH_FLAG_ACK_PENDING` while reply #1 is still in flight!
        let mut c_seq = init_rcv.wrapping_add(4);
        for k in 0..2u32 {
            let t_rx = stale_delack_due - 20 + u64::from(k) * 5;
            let req = build_client_segment(
                c_seq,
                init_snd,
                ACK | PSH,
                1024,
                Some((11 + k, 0)),
                b"pipe-req",
            );
            assert!(matches!(
                srv.fast_path_rx_accept_pipelined(slot, t_rx as u32, key, &req),
                FastPathPipeRxOutcome::FastData { .. }
            ));
            c_seq = c_seq.wrapping_add(8);
        }
        assert!(srv.fast_path_slot_hot(slot).unwrap().fast_ok());
        assert!(srv.fast_path_slot_hot(slot).unwrap().has_flight());
        assert_ne!(
            srv.fast_path_slot_hot(slot).unwrap().hot_flags & FAST_PATH_FLAG_ACK_PENDING,
            0
        );

        // Passing `stale_delack_due` via `on_timeout` MUST suppress & clear the stale
        // pre-graduation `ack_deadline`, keep `FAST_PATH_OK` + `has_flight` intact, and
        // emit ZERO stale-SEQ ACKs (`SEG.SEQ = init_snd < seq_end`)!
        srv.on_timeout(stale_delack_due + 1_000, 16).unwrap();
        let tx = drain_tx(&mut srv, stale_delack_due + 1_000);
        assert!(
            tx.is_empty(),
            "stale pre-graduation ack_deadline must never emit a stale-SEQ ACK while pipelined fast path is active"
        );
        let hot_after = *srv.fast_path_slot_hot(slot).unwrap();
        assert!(hot_after.fast_ok());
        assert!(hot_after.has_flight());
        assert_eq!(hot_after.snd_nxt, seq_end);
        assert_eq!(hot_after.rcv_nxt, c_seq);
    }

    #[test]
    fn memory_pressure_and_invalidate_park_live_flight_in_sync_pending_without_rewinding_cold_snd_nxt() {
        let mut s_cfg = fast_path_endpoint_config(true, true);
        s_cfg.max_buffer_bytes = 64 * 1024;
        s_cfg.buffer_pressure_bytes = Some(16 * 1024);
        s_cfg.buffer_low_bytes = Some(8 * 1024);
        s_cfg.connection.delayed_ack_us = 40_000;
        let c_cfg = fast_path_endpoint_config(true, false);

        let mut server =
            Endpoint::for_local_address(s_cfg, [0x61; 32], 1_000, IpAddr::V4(SERVER_IP)).unwrap();
        let mut client =
            Endpoint::for_local_address(c_cfg, [0x62; 32], 1_000, IpAddr::V4(CLIENT_IP)).unwrap();
        let listener = server
            .listen(SocketAddr::new(IpAddr::V4(SERVER_IP), SERVER_PORT), 4)
            .unwrap();

        let mut now = 1_000u64;
        let establish_one =
            |client: &mut Endpoint, server: &mut Endpoint, cport: u16, now: &mut u64| {
                let cid = client
                    .connect(
                        *now,
                        SocketAddr::new(IpAddr::V4(CLIENT_IP), cport),
                        SocketAddr::new(IpAddr::V4(SERVER_IP), SERVER_PORT),
                    )
                    .unwrap();
                let mut sid = None;
                for _ in 0..8 {
                    for (ip, pkt) in drain_tx(client, *now) {
                        server.input(*now, ip, &pkt).unwrap();
                    }
                    if sid.is_none() {
                        sid = server.accept(listener).ok();
                    }
                    *now += 100;
                    for (ip, mut seg) in drain_tx(server, *now) {
                        seg[16] = 0;
                        seg[17] = 0;
                        let full = wire::checksum(ip, &seg).unwrap();
                        seg[16..18].copy_from_slice(&full.to_be_bytes());
                        client.input(*now, ip, &seg).unwrap();
                    }
                    *now += 100;
                    if sid.is_some()
                        && server.state(sid.unwrap()).unwrap() == State::Established
                        && client.state(cid).unwrap() == State::Established
                    {
                        break;
                    }
                }
                (cid, sid.unwrap())
            };

        let (_cid_a, sid_a) = establish_one(&mut client, &mut server, CLIENT_PORT, &mut now);
        let (cid_b, sid_b) = establish_one(&mut client, &mut server, CLIENT_PORT + 1, &mut now);
        let slot_a = sid_a.index() as u32;
        let key_a = server_key();

        server.fast_path_set_egress(sid_a, 1, 1480);
        let hot0 = *server.fast_path_slot_hot(slot_a).unwrap();
        assert!(hot0.fast_ok());

        // Round 1 completes (so `tx_acked_delta = 32` is live in `HotFastPathConn`),
        // then Round 2 puts 64 B in flight (`has_flight = true`), followed by 2
        // unacked fast requests (`ACK_PENDING` + `unacked_rx_segs >= 2`).
        let mut c_seq = hot0.rcv_nxt;
        let mut c_ack = hot0.snd_nxt;
        let mut c_ts = hot0.ts_recent.wrapping_add(1);
        let mut hdr_out = [0u8; 32];

        now += 100;
        let req1 = build_client_segment(c_seq, c_ack, ACK | PSH, hot0.peer_wnd_wire, Some((c_ts, 0)), b"req1");
        assert!(matches!(
            server.fast_path_rx_accept_pipelined(slot_a, now as u32, key_a, &req1),
            FastPathPipeRxOutcome::FastData { .. }
        ));
        c_seq = c_seq.wrapping_add(4);
        c_ts = c_ts.wrapping_add(1);
        let FastPathPipeTxOutcome::Fast { seq_end: r1_end, .. } =
            server.fast_path_tx_reply_pipelined(slot_a, now as u32, (now / 1000) as u32, 32, 0, 0, &mut hdr_out)
        else {
            panic!("round 1 tx failed");
        };
        c_ack = r1_end;

        now += 50;
        let req2 = build_client_segment(c_seq, c_ack, ACK | PSH, hot0.peer_wnd_wire, Some((c_ts, 0)), b"req2");
        assert!(matches!(
            server.fast_path_rx_accept_pipelined(slot_a, now as u32, key_a, &req2),
            FastPathPipeRxOutcome::FastData { acked_bytes: 32, .. }
        ));
        c_seq = c_seq.wrapping_add(4);
        c_ts = c_ts.wrapping_add(1);

        let reply2 = [0x42u8; 64];
        let t_tx2 = now;
        let FastPathPipeTxOutcome::Fast {
            seq_start: r2_start,
            seq_end: r2_end,
            ..
        } = server.fast_path_tx_reply_pipelined(
            slot_a,
            t_tx2 as u32,
            (t_tx2 / 1000) as u32,
            reply2.len() as u16,
            0,
            0,
            &mut hdr_out,
        )
        else {
            panic!("round 2 tx failed");
        };

        // Two unacked pipelined requests arrive while `reply2` is in flight.
        for k in 0..2u32 {
            now += 10;
            let req = build_client_segment(
                c_seq,
                c_ack,
                ACK | PSH,
                hot0.peer_wnd_wire,
                Some((c_ts.wrapping_add(k), 0)),
                b"pipe",
            );
            assert!(matches!(
                server.fast_path_rx_accept_pipelined(slot_a, now as u32, key_a, &req),
                FastPathPipeRxOutcome::FastData { .. }
            ));
            c_seq = c_seq.wrapping_add(4);
        }

        // Connection B pushes the endpoint into memory pressure -> `fast_path_sync_for_pressure`!
        let big = vec![0x5au8; 24 * 1024];
        assert_eq!(server.write(sid_b, &big).unwrap(), big.len());
        assert!(server.memory_pressure());

        // Connection A MUST be parked in `sync_pending` with `FAST_PATH_OK` cleared and
        // `has_flight` intact — NEVER rewound to cold `snd_nxt = r2_start` with stale ACKs!
        let hot_parked = *server.fast_path_slot_hot(slot_a).unwrap();
        assert!(!hot_parked.fast_ok());
        assert!(hot_parked.has_flight());
        assert!(server.fast_path_cold_meta[slot_a as usize].sync_pending);
        assert_eq!(server.fast_path_sync_pending, 1);
        assert_eq!(server.acknowledged(sid_a).unwrap(), 32);
        assert!(!server.fast_path_promote_timeout(slot_a, now + 50_000));
        let mut unread = Some(crate::RxFrame::copy_from_slice(b"pipe"));
        assert!(!server.fast_path_inject_unread_rx(slot_a, &mut unread, now));
        assert!(unread.is_some());

        // Invalidating slot A's egress drops `fast_path_egress_armed` to 0, yet `fast_path_sync_pending`
        // MUST keep `sync_pending` protected and live `acknowledged` exact!
        assert_eq!(server.fast_path_invalidate_slot(slot_a), None);
        assert_eq!(server.fast_path_egress_armed, 0);
        assert_eq!(server.fast_path_sync_pending, 1);
        assert_eq!(server.acknowledged(sid_a).unwrap(), 32);

        // Drain connection B's traffic + run `on_timeout`: connection A must emit ZERO
        // stale-SEQ packets while `sync_pending == true`!
        now += 50_000;
        server.on_timeout(now, 16).unwrap();
        let mut read_buf = vec![0u8; 32 * 1024];
        for _ in 0..10 {
            for (ip, mut seg) in drain_tx(&mut server, now) {
                let parsed = wire::parse_unchecked(ip, &seg).unwrap();
                assert_ne!(
                    parsed.header.destination_port, CLIENT_PORT,
                    "connection A must emit ZERO packets while parked in sync_pending (got seq={})",
                    parsed.header.sequence
                );
                seg[16] = 0;
                seg[17] = 0;
                let full = wire::checksum(ip, &seg).unwrap();
                seg[16..18].copy_from_slice(&full.to_be_bytes());
                client.input(now, ip, &seg).unwrap();
            }
            let _ = client.read(cid_b, &mut read_buf);
            now += 100;
            for (ip, pkt) in drain_tx(&mut client, now) {
                server.input(now, ip, &pkt).unwrap();
            }
            if !server.memory_pressure() {
                break;
            }
        }
        assert!(!server.memory_pressure());
        assert!(server.fast_path_cold_meta[slot_a as usize].sync_pending);
        assert_eq!(server.fast_path_sync_pending, 1);

        // Now atomic flight handoff succeeds verbatim! Cold `snd_nxt` MUST equal live `r2_end`
        // and any cold immediate ACK MUST carry `SEG.SEQ == r2_end` (NEVER stale `r2_start`)!
        let slice = [FastPathFlightSlice {
            seq_start: r2_start,
            seq_end: r2_end,
            payload: &reply2,
            tx_instant: t_tx2,
            seg_mss: 0,
        }];
        assert!(server.fast_path_inject_flights(slot_a, &slice));
        assert!(!server.fast_path_slot_hot(slot_a).unwrap().has_flight());
        assert!(!server.fast_path_cold_meta[slot_a as usize].sync_pending);
        assert_eq!(server.fast_path_sync_pending, 0);
        let (_, _, cold_slen, _, _, cold_una, cold_nxt, cold_rcv, _) = server.slots[sid_a.index()]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_pipe_state();
        assert_eq!(cold_slen, 64);
        assert_eq!(cold_una, Seq(r2_start));
        assert_eq!(cold_nxt, Seq(r2_end));
        assert_eq!(cold_rcv, Seq(c_seq));

        let tx_a = drain_tx(&mut server, now);
        assert!(!tx_a.is_empty(), "expected cold immediate ACK after handoff");
        for (ip, seg) in tx_a {
            let parsed = wire::parse_unchecked(ip, &seg).unwrap();
            if parsed.header.destination_port == CLIENT_PORT {
                assert_eq!(
                    parsed.header.sequence, r2_end,
                    "post-handoff ACK must carry live snd_nxt ({r2_end}), not rewound {r2_start}"
                );
                assert_eq!(parsed.header.acknowledgment, c_seq);
            }
        }
    }

    #[test]
    fn pmtud_quiescent_graduation_tracks_evidence_and_replays_live_flights_for_ptb() {
        let mut srv_cfg = fast_path_endpoint_config(true, false);
        srv_cfg.connection.pmtud = Some(crate::PmtudConfig::new(1500));
        let (_c, mut srv, _cid, sid, now) =
            establish_pair_with_cfg(fast_path_endpoint_config(true, false), srv_cfg);
        let slot = sid.index() as u32;
        let key = server_key();
        let mut t = now + 5_000;
        let mut hdr_out = [0u8; 32];

        // 1. Healthy 1500 B PMTUD link (`current_mtu == search_high == 1500`) is quiescent
        //    and MUST pass both quick eligibility gates and graduate onto `FAST_PATH_OK`.
        assert!(srv.fast_path_candidate_quick(sid));
        assert!(srv.fast_path_candidate_with_flights_quick(sid, 16, 4096));
        srv.fast_path_set_egress(sid, 1, 1480);
        assert!(srv.fast_path_slot_hot(slot).unwrap().fast_ok());
        assert!(srv.fast_path_has_pmtud);

        let initial_pmtu = srv.path_mtu_info(sid).unwrap().unwrap();
        assert_eq!(initial_pmtu.current_mtu, 1500);
        assert_eq!(initial_pmtu.search_low, 1024);
        assert_eq!(initial_pmtu.search_high, 1500);

        // 2. Send a 1200 B fast reply (`ip_len = 20 + 32 + 1200 = 1252`) and ACK it on
        //    the fast path. Syncing to cold MUST advance `search_low` to 1252 (RFC 4821).
        let FastPathPipeTxOutcome::Fast { seq_end: r1_end, .. } =
            srv.fast_path_tx_reply_pipelined(slot, t as u32, (t / 1_000) as u32, 1200, 0, 0, &mut hdr_out)
        else {
            panic!("expected fast reply #1");
        };
        t += 100;
        let c_seq = srv.fast_path_slot_hot(slot).unwrap().rcv_nxt;
        let ack1 = build_client_segment(c_seq, r1_end, ACK, 1024, Some((10, 0)), &[]);
        assert!(matches!(
            srv.fast_path_rx_accept_pipelined(slot, t as u32, key, &ack1),
            FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }
        ));
        let _ = srv.fast_path_invalidate_slot(slot);
        let synced_pmtu = srv.path_mtu_info(sid).unwrap().unwrap();
        assert_eq!(synced_pmtu.search_low, 1252);
        assert_eq!(synced_pmtu.current_mtu, 1500);

        // 3. Re-graduate, send a 1400 B fast reply (`ip_len = 1452`), leave it unacked in
        //    flight, and hand it off via `fast_path_inject_flights`. The replayed `pmtud.sent`
        //    record MUST allow a matching ICMP PTB (candidate 1280) to drop `current_mtu`
        //    (deferred or immediate per RFC 5927) and block re-graduation while active!
        t += 100;
        srv.fast_path_set_egress(sid, 1, 1480);
        assert!(srv.fast_path_slot_hot(slot).unwrap().fast_ok());
        let reply2 = vec![0x7au8; 1400];
        let FastPathPipeTxOutcome::Fast {
            seq_start: r2_start,
            seq_end: r2_end,
            ..
        } = srv.fast_path_tx_reply_pipelined(
            slot,
            t as u32,
            (t / 1_000) as u32,
            1400,
            0,
            0,
            &mut hdr_out,
        )
        else {
            panic!("expected fast reply #2");
        };
        let slice = [FastPathFlightSlice {
            seq_start: r2_start,
            seq_end: r2_end,
            payload: &reply2,
            tx_instant: t,
            seg_mss: 0,
        }];
        assert!(srv.fast_path_inject_flights(slot, &slice));
        assert!(!srv.fast_path_slot_hot(slot).unwrap().fast_ok());

        // Deliver exact PTB quoting the handed-off 1452 B packet (1280 > proven 1252 ->
        // immediate decrease to 1280 + 600s hold timer!).
        t += 50;
        let report = srv.slots[sid.index()]
            .as_mut()
            .unwrap()
            .connection
            .cold
            .pmtud
            .as_mut()
            .unwrap()
            .legacy_report(t, Seq(r2_start), 1452, 20, 1280);
        assert_eq!(report.feedback, crate::PmtuFeedback::Decreased { mtu: 1280 });
        assert_eq!(srv.path_mtu_info(sid).unwrap().unwrap().current_mtu, 1280);

        // Drain flight #2 so only active PMTUD hold/search gap remains; graduation MUST stay blocked!
        t += 50;
        let ack2 = build_client_segment(c_seq, r2_end, ACK, 1024, Some((11, 0)), &[]);
        srv.input(t, client_to_server_ip(), &ack2).unwrap();
        assert!(
            !srv.fast_path_candidate_quick(sid),
            "active PTB hold / reduced current_mtu must block fast-path graduation"
        );
        assert!(!srv.fast_path_candidate_with_flights_quick(sid, 16, 4096));

        // 4. Verify `set_pmtud_policy` (when it arms a periodic aging deadline after
        //    convergence) keeps the slot demoted, and `set_first_hop_mtu` drops egress.
        let mut srv_cfg2 = fast_path_endpoint_config(true, false);
        let mut pmtud_inf = crate::PmtudConfig::new(1500);
        pmtud_inf.policy.search_aging = crate::SearchAging::Infinity;
        srv_cfg2.connection.pmtud = Some(pmtud_inf);
        let (_c2, mut srv2, _cid2, sid2, now2) =
            establish_pair_with_cfg(fast_path_endpoint_config(true, false), srv_cfg2);
        let slot2 = sid2.index() as u32;
        srv2.fast_path_set_egress(sid2, 1, 1480);
        assert!(srv2.fast_path_slot_hot(slot2).unwrap().fast_ok());
        // Send & ACK a full-MSS 1448 B reply (`ip_len = 1500 == search_high`) so
        // `search_low` converges to `search_high` upon cold sync.
        let mut hdr2 = [0u8; 32];
        let FastPathPipeTxOutcome::Fast { seq_end: full_end, .. } = srv2.fast_path_tx_reply_pipelined(
            slot2,
            (now2 + 50) as u32,
            ((now2 + 50) / 1_000) as u32,
            1448,
            0,
            0,
            &mut hdr2,
        ) else {
            panic!("expected full-MSS fast reply");
        };
        let c_seq2 = srv2.fast_path_slot_hot(slot2).unwrap().rcv_nxt;
        let full_ack = build_client_segment(c_seq2, full_end, ACK, 1024, Some((20, 0)), &[]);
        assert!(matches!(
            srv2.fast_path_rx_accept_pipelined(slot2, (now2 + 80) as u32, key, &full_ack),
            FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }
        ));
        // Switching search aging from Infinity -> 300s syncs `search_low == search_high`
        // and arms `periodic_deadline`, so `refresh()` MUST keep `FAST_PATH_OK` cleared!
        srv2.set_pmtud_policy(
            now2 + 100,
            sid2,
            crate::PmtudPolicy {
                search_aging: crate::SearchAging::Seconds(300),
                ..crate::PmtudPolicy::default()
            },
        )
        .unwrap();
        assert!(
            !srv2.fast_path_slot_hot(slot2).unwrap().fast_ok(),
            "arming periodic_deadline via set_pmtud_policy must keep slot off fast path"
        );
        assert_eq!(srv2.path_mtu_info(sid2).unwrap().unwrap().search_low, 1500);

        // Switching back to Infinity clears `periodic_deadline`, allowing re-graduation;
        // then `set_first_hop_mtu` MUST drop cached egress (`neigh_id == FAST_PATH_NONE_U16`).
        srv2.set_pmtud_policy(
            now2 + 150,
            sid2,
            crate::PmtudPolicy {
                search_aging: crate::SearchAging::Infinity,
                ..crate::PmtudPolicy::default()
            },
        )
        .unwrap();
        srv2.fast_path_set_egress(sid2, 1, 1480);
        assert!(srv2.fast_path_slot_hot(slot2).unwrap().fast_ok());
        srv2.set_first_hop_mtu(now2 + 200, sid2, 1400).unwrap();
        assert!(!srv2.fast_path_slot_hot(slot2).unwrap().fast_ok());
        assert_eq!(srv2.fast_path_slot_hot(slot2).unwrap().neigh_id, FAST_PATH_NONE_U16);
    }

    #[test]
    fn local_refusals_allows_graduation_and_prepare_drop_leaves_snd_nxt_untouched() {
        let (_c, mut srv, _cid, sid, now) =
            establish_pair_with_cfg(fast_path_endpoint_config(true, false), fast_path_endpoint_config(true, false));
        let slot = sid.index() as u32;
        let key = server_key();
        let mut t = now + 5_000;

        // 1. `set_local_transmit_refusals(true)` MUST NOT block graduation when
        //    `local_resource_active() == false`.
        srv.set_local_transmit_refusals(true);
        assert!(srv.fast_path_candidate_quick(sid));
        assert!(srv.fast_path_candidate_with_flights_quick(sid, 16, 4096));
        srv.fast_path_set_egress(sid, 1, 1480);
        assert!(srv.fast_path_slot_hot(slot).unwrap().fast_ok());

        // Receive one fast request so `FAST_PATH_FLAG_ACK_PENDING | FAST_PATH_FLAG_ACK_DELAYED` are set.
        let init_rcv = srv.fast_path_slot_hot(slot).unwrap().rcv_nxt;
        let init_snd = srv.fast_path_slot_hot(slot).unwrap().snd_nxt;
        let req = build_client_segment(init_rcv, init_snd, ACK | PSH, 1024, Some((10, 0)), b"ping");
        assert!(matches!(
            srv.fast_path_rx_accept_pipelined(slot, t as u32, key, &req),
            FastPathPipeRxOutcome::FastData { payload_len: 4, .. }
        ));
        let before_hot = *srv.fast_path_slot_hot(slot).unwrap();
        let before_end = srv.fast_path_tx_stream_end(slot).unwrap();
        assert!(!before_hot.has_flight());
        assert_ne!(before_hot.hot_flags & FAST_PATH_FLAG_ACK_PENDING, 0);
        assert_eq!(srv.fast_path_flight_pto_deadline(slot), None);

        // 2. Prepare pure ACK and DROP without committing (simulating `TxOutcome::Rejected`):
        //    `FAST_PATH_FLAG_ACK_PENDING | FAST_PATH_FLAG_ACK_DELAYED` and `rcv_wnd_deficit` MUST stay intact.
        t += 50;
        let mut ack_hdr_drop = [0u8; 32];
        let prepared_ack = srv
            .fast_path_tx_pure_ack_prepare_pipelined(slot, t as u32, (t / 1_000) as u32, 0, 0, &mut ack_hdr_drop)
            .expect("pure ack prepare must succeed");
        let _ = prepared_ack;
        let after_ack_drop = *srv.fast_path_slot_hot(slot).unwrap();
        assert_eq!(after_ack_drop.hot_flags, before_hot.hot_flags);
        assert_eq!(after_ack_drop.rcv_wnd_deficit, before_hot.rcv_wnd_deficit);

        // 3. Prepare data reply and DROP without committing (simulating `TxOutcome::Rejected` /
        //    `WouldBlock`): `snd_nxt`, `has_flight`, `last_tx_us`, `rcv_wnd_deficit`,
        //    `fast_path_tx_stream_end`, and `fast_path_flight_pto_deadline` MUST all stay untouched!
        let mut tx_hdr_drop = [0u8; 32];
        let prepared_drop = srv
            .fast_path_tx_reply_prepare_pipelined(slot, t as u32, (t / 1_000) as u32, 64, 0, 0, &mut tx_hdr_drop)
            .expect("reply prepare must succeed");
        assert_eq!(prepared_drop.seq_start, init_snd);
        assert_eq!(prepared_drop.seq_end, init_snd.wrapping_add(64));
        let _ = prepared_drop;

        let after_tx_drop = *srv.fast_path_slot_hot(slot).unwrap();
        assert_eq!(after_tx_drop.snd_nxt, before_hot.snd_nxt);
        assert_eq!(after_tx_drop.last_tx_us, before_hot.last_tx_us);
        assert_eq!(after_tx_drop.hot_flags, before_hot.hot_flags);
        assert_eq!(after_tx_drop.rcv_wnd_deficit, before_hot.rcv_wnd_deficit);
        assert!(!after_tx_drop.has_flight());
        assert_eq!(srv.fast_path_tx_stream_end(slot).unwrap(), before_end);
        assert_eq!(srv.fast_path_flight_pto_deadline(slot), None);

        // 4. Prepare again and COMMIT: header bytes MUST be identical and state MUST advance!
        let mut tx_hdr_commit = [0u8; 32];
        let prepared = srv
            .fast_path_tx_reply_prepare_pipelined(slot, t as u32, (t / 1_000) as u32, 64, 0, 0, &mut tx_hdr_commit)
            .expect("second reply prepare must succeed");
        assert_eq!(tx_hdr_commit, tx_hdr_drop);
        let committed = srv.fast_path_tx_reply_commit_pipelined(prepared);
        assert_eq!(
            committed,
            FastPathPipeTxOutcome::Fast {
                tcp_header_len: 32,
                neigh_id: 1,
                ipv4_dst_be: before_hot.ipv4_dst,
                seq_start: init_snd,
                seq_end: init_snd.wrapping_add(64),
                in_flight_segs: 1,
            }
        );
        let after_commit = *srv.fast_path_slot_hot(slot).unwrap();
        assert!(after_commit.has_flight());
        assert_eq!(after_commit.snd_nxt, init_snd.wrapping_add(64));
        assert_eq!(after_commit.hot_flags & FAST_PATH_FLAG_ACK_PENDING, 0);
        assert_eq!(srv.fast_path_tx_stream_end(slot).unwrap(), before_end + 64);
        assert!(srv.fast_path_flight_pto_deadline(slot).is_some());

        // 5. Commit pure ACK after a second request clears `ACK_PENDING` without moving `snd_nxt`.
        t += 50;
        let req2 = build_client_segment(
            after_commit.rcv_nxt,
            after_commit.snd_nxt,
            ACK | PSH,
            1024,
            Some((11, 0)),
            b"pong",
        );
        assert!(matches!(
            srv.fast_path_rx_accept_pipelined(slot, t as u32, key, &req2),
            FastPathPipeRxOutcome::FastData { payload_len: 4, .. }
        ));
        let mut ack_hdr_commit = [0u8; 32];
        let prepared_ack2 = srv
            .fast_path_tx_pure_ack_prepare_pipelined(
                slot,
                t as u32,
                (t / 1_000) as u32,
                0,
                0,
                &mut ack_hdr_commit,
            )
            .expect("pure ack prepare #2 must succeed");
        let ack_out = srv.fast_path_tx_pure_ack_commit_pipelined(prepared_ack2);
        assert!(matches!(
            ack_out,
            FastPathPipeTxOutcome::Fast {
                seq_start,
                seq_end,
                in_flight_segs: 0,
                ..
            } if seq_start == seq_end && seq_start == after_commit.snd_nxt
        ));
        assert_eq!(srv.fast_path_slot_hot(slot).unwrap().hot_flags & FAST_PATH_FLAG_ACK_PENDING, 0);
    }

    #[test]
    fn fast_path_tx_stream_end_matches_queued_end_across_cold_fast_pipelined_sync_pending_and_wrap() {
        let (_c, mut srv, _cid, sid, now) =
            establish_pair_with_cfg(fast_path_endpoint_config(true, false), fast_path_endpoint_config(true, false));
        let slot = sid.index() as u32;
        let key = server_key();
        let mut t = now + 5_000;
        let mut hdr_out = [0u8; 32];

        // 1. Cold state (with unsent/in-flight cold write): matches `stream_state().queued_end()`.
        assert_eq!(srv.fast_path_tx_stream_end(slot), Some(0));
        srv.write(sid, &[0x11u8; 40]).unwrap();
        assert_eq!(srv.fast_path_tx_stream_end(slot), Some(40));
        assert_eq!(
            srv.fast_path_tx_stream_end(slot).unwrap(),
            srv.stream_state(sid).unwrap().queued_end()
        );
        let sent_cold = drain_tx(&mut srv, t);
        let pkt_cold = wire::parse_unchecked(sent_cold[0].0, &sent_cold[0].1).unwrap();
        let c_seq = srv.slots[sid.index()]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_receive_next()
            .0;
        t += 100;
        let ack_cold = build_client_segment(
            c_seq,
            pkt_cold.header.sequence.wrapping_add(40),
            ACK,
            1024,
            Some((10, 0)),
            &[],
        );
        srv.input(t, client_to_server_ip(), &ack_cold).unwrap();
        assert_eq!(srv.fast_path_tx_stream_end(slot), Some(40));

        // 2. Graduate and send 3 pipelined fast replies (32 + 48 + 64 = 144 B -> stream end 184).
        srv.fast_path_set_egress(sid, 1, 1480);
        assert!(srv.fast_path_slot_hot(slot).unwrap().fast_ok());
        let mut flights = Vec::new();
        for &len in &[32u16, 48, 64] {
            t += 20;
            let FastPathPipeTxOutcome::Fast {
                seq_start, seq_end, ..
            } = srv.fast_path_tx_reply_pipelined(
                slot,
                t as u32,
                (t / 1_000) as u32,
                len,
                0,
                0,
                &mut hdr_out,
            )
            else {
                panic!("expected fast reply len={len}");
            };
            flights.push((seq_start, seq_end, t, vec![0x55u8; usize::from(len)]));
        }
        assert_eq!(srv.fast_path_tx_stream_end(slot), Some(40 + 32 + 48 + 64));

        // 3. ACK only flight #1 (32 B): `acknowledged` rises to 72, stream end stays 184.
        t += 50;
        let ack_f1 = build_client_segment(c_seq, flights[0].1, ACK, 1024, Some((11, 0)), &[]);
        assert!(matches!(
            srv.fast_path_rx_accept_pipelined(slot, t as u32, key, &ack_f1),
            FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 2, .. }
        ));
        assert_eq!(srv.acknowledged(sid).unwrap(), 72);
        assert_eq!(srv.fast_path_tx_stream_end(slot), Some(184));

        // 4. Park in `sync_pending` via `fast_path_invalidate_all` while flights #2 & #3 remain:
        //    `fast_path_tx_stream_end` MUST STILL report exact 184!
        srv.fast_path_invalidate_all();
        assert!(!srv.fast_path_slot_hot(slot).unwrap().fast_ok());
        assert!(srv.fast_path_cold_meta[slot as usize].sync_pending);
        assert_eq!(srv.fast_path_tx_stream_end(slot), Some(184));

        // 5. Simulate a 4 GiB sequence wrap in `tx_wrap_hi`: stream end reflects full 64-bit count.
        srv.fast_path_cold_meta[slot as usize].tx_wrap_hi += 1u64 << 32;
        assert_eq!(srv.fast_path_tx_stream_end(slot), Some(184 + (1u64 << 32)));
        srv.fast_path_cold_meta[slot as usize].tx_wrap_hi -= 1u64 << 32;

        // 6. Complete atomic flight handoff -> cold `queued_end()` MUST equal 184!
        let slices: Vec<FastPathFlightSlice<'_>> = flights[1..]
            .iter()
            .map(|(s, e, tx_t, buf)| FastPathFlightSlice {
                seq_start: *s,
                seq_end: *e,
                payload: buf,
                tx_instant: *tx_t,
                seg_mss: 0,
            })
            .collect();
        assert!(srv.fast_path_inject_flights(slot, &slices));
        assert_eq!(srv.fast_path_tx_stream_end(slot), Some(184));
        assert_eq!(srv.stream_state(sid).unwrap().queued_end(), 184);
    }

    #[test]
    fn send_progress_matches_cold_across_fast_pipelined_sync_pending_and_wrap() {
        let (_c, mut srv, _cid, sid, now) = establish_pair_with_cfg(
            fast_path_endpoint_config(true, false),
            fast_path_endpoint_config(true, false),
        );
        let slot = sid.index() as u32;
        let key = server_key();
        let mut t = now + 5_000;
        let mut hdr_out = [0u8; 32];

        // 1. Cold state: `Endpoint::send_progress` matches `stream_state().send_progress()`.
        let cold0 = srv.send_progress(sid).unwrap();
        assert_eq!(cold0, srv.stream_state(sid).unwrap().send_progress());
        let base_seq = cold0.unacknowledged_sequence;
        assert_eq!(cold0.acknowledged, 0);
        assert_eq!(cold0.queued_end, 0);
        assert_eq!(cold0.next_write_sequence, base_seq);

        // 2. Graduate and transmit 3 pipelined fast replies (32 + 48 + 64 = 144 B).
        srv.fast_path_set_egress(sid, 1, 1480);
        assert!(srv.fast_path_slot_hot(slot).unwrap().fast_ok());
        let mut flights = Vec::new();
        let mut expected_end = 0u64;
        for &len in &[32u16, 48, 64] {
            t += 20;
            let FastPathPipeTxOutcome::Fast {
                seq_start, seq_end, ..
            } = srv.fast_path_tx_reply_pipelined(
                slot,
                t as u32,
                (t / 1_000) as u32,
                len,
                0,
                0,
                &mut hdr_out,
            )
            else {
                panic!("expected fast reply len={len}");
            };
            expected_end += u64::from(len);
            flights.push((seq_start, seq_end, t, vec![0x42u8; usize::from(len)]));
            assert_eq!(
                srv.send_progress(sid).unwrap(),
                crate::SendProgress {
                    acknowledged: 0,
                    queued_end: expected_end,
                    unacknowledged_sequence: base_seq,
                    next_write_sequence: seq_end,
                }
            );
        }

        // 3. ACK flight #1 (32 B): `acknowledged` and `unacknowledged_sequence` advance live.
        t += 50;
        let c_seq = srv.fast_path_slot_hot(slot).unwrap().rcv_nxt;
        let ack1 = build_client_segment(c_seq, flights[0].1, ACK, 1024, Some((11, 0)), &[]);
        assert!(matches!(
            srv.fast_path_rx_accept_pipelined(slot, t as u32, key, &ack1),
            FastPathPipeRxOutcome::FastPureAck {
                in_flight_segs: 2,
                ..
            }
        ));
        let expected_after_ack1 = crate::SendProgress {
            acknowledged: 32,
            queued_end: 144,
            unacknowledged_sequence: flights[0].1,
            next_write_sequence: flights[2].1,
        };
        assert_eq!(srv.send_progress(sid).unwrap(), expected_after_ack1);

        // 4. Park in `sync_pending` while flights #2 & #3 remain: `send_progress` stays exact!
        srv.fast_path_invalidate_all();
        assert!(!srv.fast_path_slot_hot(slot).unwrap().fast_ok());
        assert!(srv.fast_path_cold_meta[slot as usize].sync_pending);
        assert_eq!(srv.send_progress(sid).unwrap(), expected_after_ack1);

        // 5. Simulate 4 GiB sequence wrap in `tx_wrap_hi`: 64-bit cursors stay exact!
        srv.fast_path_cold_meta[slot as usize].tx_wrap_hi += 1u64 << 32;
        assert_eq!(
            srv.send_progress(sid).unwrap(),
            crate::SendProgress {
                acknowledged: 32 + (1u64 << 32),
                queued_end: 144 + (1u64 << 32),
                unacknowledged_sequence: flights[0].1,
                next_write_sequence: flights[2].1,
            }
        );
        srv.fast_path_cold_meta[slot as usize].tx_wrap_hi -= 1u64 << 32;

        // 6. Complete atomic handoff -> cold `send_progress` matches pre-handoff bit-for-bit!
        let slices: Vec<FastPathFlightSlice<'_>> = flights[1..]
            .iter()
            .map(|(s, e, tx_t, buf)| FastPathFlightSlice {
                seq_start: *s,
                seq_end: *e,
                payload: buf,
                tx_instant: *tx_t,
                seg_mss: 0,
            })
            .collect();
        assert!(srv.fast_path_inject_flights(slot, &slices));
        assert_eq!(srv.send_progress(sid).unwrap(), expected_after_ack1);
        assert_eq!(
            srv.stream_state(sid).unwrap().send_progress(),
            expected_after_ack1
        );
    }

    #[test]
    fn unmanaged_network_error_and_pmtu_feedback_sync_and_drop_fast_egress() {
        // Part A: unmanaged `Endpoint::network_error` syncs fast-path `snd_una..snd_nxt`
        // and drops cached egress, while SourceQuench/ClockRegressed leave fast state intact.
        let (_c, mut srv, _cid, sid, now) = establish_pair_with_cfg(
            fast_path_endpoint_config(true, false),
            fast_path_endpoint_config(true, false),
        );
        let slot = sid.index() as u32;
        let tuple = srv.tuple(sid).unwrap();
        let key = server_key();
        let mut t = now + 5_000;
        let mut hdr_out = [0u8; 32];

        srv.fast_path_set_egress(sid, 1, 1480);
        assert!(srv.fast_path_slot_hot(slot).unwrap().fast_ok());

        // Complete 1 fast reply + ACK so live `snd_una`/`snd_nxt` move ahead of cold state.
        let FastPathPipeTxOutcome::Fast { seq_end: r1_end, .. } = srv.fast_path_tx_reply_pipelined(
            slot,
            t as u32,
            (t / 1_000) as u32,
            128,
            0,
            0,
            &mut hdr_out,
        ) else {
            panic!("expected fast reply");
        };
        t += 100;
        let c_seq = srv.fast_path_slot_hot(slot).unwrap().rcv_nxt;
        let ack1 = build_client_segment(c_seq, r1_end, ACK, 1024, Some((10, 0)), &[]);
        assert!(matches!(
            srv.fast_path_rx_accept_pipelined(slot, t as u32, key, &ack1),
            FastPathPipeRxOutcome::FastPureAck {
                in_flight_segs: 0,
                ..
            }
        ));

        // SourceQuench and ClockRegressed are no-ops/errors and MUST NOT disarm `FAST_PATH_OK`.
        assert_eq!(
            srv.network_error(t, tuple, r1_end, crate::NetworkError::SourceQuench),
            Ok(false)
        );
        assert!(srv.fast_path_slot_hot(slot).unwrap().fast_ok());
        assert_eq!(
            srv.network_error(now, tuple, r1_end, crate::NetworkError::SoftUnreachable),
            Err(crate::EndpointError::Connection(crate::Error::TimeWentBackwards))
        );
        assert!(srv.fast_path_slot_hot(slot).unwrap().fast_ok());

        // Real ICMP error quoting the NEW fast-path `r1_end` (which is out-of-window for
        // stale pre-graduation cold `snd_una..snd_nxt`) MUST sync cold, drop cached egress,
        // and be accepted cleanly (`Ok(true)`).
        assert_eq!(
            srv.network_error(t, tuple, r1_end, crate::NetworkError::SoftUnreachable),
            Ok(true)
        );
        assert!(!srv.fast_path_slot_hot(slot).unwrap().fast_ok());
        assert_eq!(srv.fast_path_slot_hot(slot).unwrap().neigh_id, FAST_PATH_NONE_U16);
        assert_eq!(srv.fast_path_cold_meta[slot as usize].neigh_id, FAST_PATH_NONE_U16);

        // Part B: unmanaged `Endpoint::pmtu_feedback` drops fast egress and shrinks PMTU
        // on a fast-armed quiescent-PMTUD flow (both in-flight graduated and idle-synced)!
        let mut pmtu_cfg = fast_path_endpoint_config(true, false);
        pmtu_cfg.connection.pmtud = Some(crate::PmtudConfig::new(1500));
        let (_c2, mut srv2, _cid2, sid2, now2) =
            establish_pair_with_cfg(fast_path_endpoint_config(true, false), pmtu_cfg);
        let slot2 = sid2.index() as u32;
        let tuple2 = srv2.tuple(sid2).unwrap();
        let mut t2 = now2 + 5_000;

        // First confirm an idle fast-armed quiescent-PMTUD flow syncs fast progress
        // (`search_low = 1252`) and drops cached egress when `pmtu_feedback` is called.
        srv2.fast_path_set_egress(sid2, 1, 1480);
        assert!(srv2.fast_path_slot_hot(slot2).unwrap().fast_ok());
        let FastPathPipeTxOutcome::Fast {
            seq_end: fast_end, ..
        } = srv2.fast_path_tx_reply_pipelined(
            slot2,
            t2 as u32,
            (t2 / 1_000) as u32,
            1200,
            0,
            0,
            &mut hdr_out,
        ) else {
            panic!("expected fast reply on srv2");
        };
        t2 += 100;
        let c2_seq = srv2.fast_path_slot_hot(slot2).unwrap().rcv_nxt;
        let ack_fast = build_client_segment(c2_seq, fast_end, ACK, 4096, Some((12, 0)), &[]);
        assert!(matches!(
            srv2.fast_path_rx_accept_pipelined(slot2, t2 as u32, key, &ack_fast),
            FastPathPipeRxOutcome::FastPureAck {
                in_flight_segs: 0,
                ..
            }
        ));
        assert_eq!(
            srv2.pmtu_feedback(now2 - 1, tuple2, fast_end, 1452, 20, 1280),
            Err(crate::EndpointError::Connection(
                crate::Error::TimeWentBackwards
            ))
        );
        assert!(srv2.fast_path_slot_hot(slot2).unwrap().fast_ok());
        // Calling unmanaged `pmtu_feedback` while idle fast-armed syncs `search_low` to 1252
        // and drops `FAST_PATH_OK` + `neigh_id`.
        assert_eq!(
            srv2.pmtu_feedback(t2, tuple2, fast_end, 1452, 20, 1280),
            Ok(false)
        );
        assert!(!srv2.fast_path_slot_hot(slot2).unwrap().fast_ok());
        assert_eq!(srv2.fast_path_slot_hot(slot2).unwrap().neigh_id, FAST_PATH_NONE_U16);
        assert_eq!(srv2.path_mtu_info(sid2).unwrap().unwrap().search_low, 1252);

        // Now send an unacked 1400 B cold segment (`ip_len = 1452`, recorded in `pmtud.sent`),
        // graduate with the live cold flight onto `FAST_PATH_OK`, and deliver a matching PTB:
        // `pmtu_feedback` MUST drop cached egress (`neigh_id = FAST_PATH_NONE_U16`, `sync_pending`),
        // accept the quote (`Ok(true)`), and decrease `current_mtu` to 1280!
        t2 += 100;
        srv2.write(sid2, &[0x99u8; 1400]).unwrap();
        let cold_pkts = drain_tx(&mut srv2, t2);
        let parsed = wire::parse_unchecked(cold_pkts[0].0, &cold_pkts[0].1).unwrap();
        let sent_seq = parsed.header.sequence;
        let mut extracted = [FastPathExtractedFlight::default(); 4];
        let mut payload_buf = vec![0u8; 4096];
        assert_eq!(
            srv2.fast_path_graduate_with_cold_flights(
                sid2,
                1,
                1480,
                1460,
                &mut extracted,
                &mut payload_buf
            ),
            Some(1)
        );
        assert!(srv2.fast_path_slot_hot(slot2).unwrap().fast_ok());
        assert_eq!(
            srv2.pmtu_feedback(t2, tuple2, sent_seq, 1452, 20, 1280),
            Ok(true)
        );
        assert!(!srv2.fast_path_slot_hot(slot2).unwrap().fast_ok());
        assert!(srv2.fast_path_cold_meta[slot2 as usize].sync_pending);
        assert_eq!(srv2.fast_path_slot_hot(slot2).unwrap().neigh_id, FAST_PATH_NONE_U16);
        assert_eq!(srv2.fast_path_cold_meta[slot2 as usize].neigh_id, FAST_PATH_NONE_U16);
        assert_eq!(srv2.path_mtu_info(sid2).unwrap().unwrap().current_mtu, 1280);
    }

    #[test]
    fn empty_flight_fast_path_inject_publishes_pending_delayed_and_immediate_ack() {
        let (_c, mut srv, _cid, sid, now) = establish_pair_with_cfg(
            fast_path_endpoint_config(true, false),
            fast_path_endpoint_config(true, false),
        );
        let slot = sid.index() as u32;
        let key = server_key();
        let mut t = now + 5_000;

        // Case 1: single unreplied fast-RX segment -> pending delayed ACK MUST appear in
        // `Endpoint::next_deadline()` immediately after empty-flight `fast_path_inject_flights`.
        srv.fast_path_set_egress(sid, 1, 1480);
        assert!(srv.fast_path_slot_hot(slot).unwrap().fast_ok());
        let hot0 = *srv.fast_path_slot_hot(slot).unwrap();
        let req1 = build_client_segment(
            hot0.rcv_nxt,
            hot0.snd_una,
            ACK | PSH,
            1024,
            Some((10, 0)),
            b"hello-1!",
        );
        assert!(matches!(
            srv.fast_path_rx_accept_pipelined(slot, t as u32, key, &req1),
            FastPathPipeRxOutcome::FastData { payload_len: 8, .. }
        ));
        assert_eq!(srv.next_deadline(), None);
        assert!(srv.fast_path_inject_flights(slot, &[]));
        assert!(!srv.fast_path_slot_hot(slot).unwrap().fast_ok());
        let delack_due = srv
            .next_deadline()
            .expect("empty-flight handoff with pending delayed ACK must publish deadline");
        assert!(delack_due >= t);
        srv.on_timeout(delack_due, 8).unwrap();
        let tx_delack = drain_tx(&mut srv, delack_due);
        assert_eq!(tx_delack.len(), 1);
        let parsed_delack = wire::parse_unchecked(tx_delack[0].0, &tx_delack[0].1).unwrap();
        assert_eq!(
            parsed_delack.header.acknowledgment,
            hot0.rcv_nxt.wrapping_add(8)
        );

        // Case 2: 2 back-to-back unreplied fast-RX segments -> immediate ACK MUST be queued
        // in `Endpoint::output` immediately after empty-flight `fast_path_inject_flights`!
        t = delack_due + 1_000;
        srv.fast_path_set_egress(sid, 1, 1480);
        assert!(srv.fast_path_slot_hot(slot).unwrap().fast_ok());
        let hot1 = *srv.fast_path_slot_hot(slot).unwrap();
        let req2a = build_client_segment(
            hot1.rcv_nxt,
            hot1.snd_una,
            ACK,
            1024,
            Some((11, 0)),
            b"seg-2a!!",
        );
        assert!(matches!(
            srv.fast_path_rx_accept_pipelined(slot, t as u32, key, &req2a),
            FastPathPipeRxOutcome::FastData { payload_len: 8, .. }
        ));
        t += 10;
        let req2b = build_client_segment(
            hot1.rcv_nxt.wrapping_add(8),
            hot1.snd_una,
            ACK,
            1024,
            Some((12, 0)),
            b"seg-2b!!",
        );
        assert!(matches!(
            srv.fast_path_rx_accept_pipelined(slot, t as u32, key, &req2b),
            FastPathPipeRxOutcome::FastData {
                payload_len: 8,
                need_immediate_ack: true,
                ..
            }
        ));
        assert!(srv.fast_path_inject_flights(slot, &[]));
        assert!(!srv.fast_path_slot_hot(slot).unwrap().fast_ok());
        let tx_imm = drain_tx(&mut srv, t);
        assert_eq!(
            tx_imm.len(),
            1,
            "empty-flight handoff with immediate ACK must queue output immediately"
        );
        let parsed_imm = wire::parse_unchecked(tx_imm[0].0, &tx_imm[0].1).unwrap();
        assert_eq!(
            parsed_imm.header.acknowledgment,
            hot1.rcv_nxt.wrapping_add(16)
        );
    }

    #[test]
    fn unified_graduation_limit_rejects_jumbo_flight_over_1460_identically() {
        let mut client_cfg = fast_path_endpoint_config(false, false);
        client_cfg.connection.mss = 4000;
        client_cfg.connection.receive_capacity = 262_144;
        client_cfg.connection.send_capacity = 262_144;
        let mut srv_cfg = fast_path_endpoint_config(false, true);
        srv_cfg.connection.mss = 4000;
        srv_cfg.connection.receive_capacity = 262_144;
        srv_cfg.connection.send_capacity = 262_144;

        let (_c, mut srv, _cid, sid, now) = establish_pair_with_cfg(client_cfg, srv_cfg);
        let mut t = now + 5_000;
        let c_seq = srv.slots[sid.index()]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_receive_next()
            .0;

        // 1. Jumbo 2000 B live flight (<= MSS 4000, > FAST_PATH_RETX_SLOT_BYTES 1460):
        //    fixed-1460 callers (`*_with_flights_quick` and bounded `1460`) MUST all
        //    reject identically, while `u16::MAX` caller limit accepts identically!
        srv.write(sid, &[0x41u8; 2000]).unwrap();
        let sent1 = drain_tx(&mut srv, t);
        assert_eq!(sent1.len(), 1);
        let pkt1 = wire::parse_unchecked(sent1[0].0, &sent1[0].1).unwrap();
        assert_eq!(pkt1.payload.len(), 2000);
        assert!(!srv.fast_path_candidate_with_flights_quick(sid, 16, 16_384));
        assert!(!srv.fast_path_candidate_with_flights_bounded_quick(sid, 16, 1460, 16_384));
        let mut extracted = [FastPathExtractedFlight::default(); 16];
        let mut pbuf = vec![0u8; 16_384];
        assert_eq!(
            srv.fast_path_graduate_with_cold_flights(sid, 1, 9000, 1460, &mut extracted, &mut pbuf),
            None
        );
        assert!(srv.fast_path_candidate_with_flights_bounded_quick(sid, 16, u16::MAX, 16_384));

        // Drain the 2000 B flight.
        t += 100;
        let ack1 = build_client_segment(
            c_seq,
            pkt1.header.sequence.wrapping_add(2000),
            ACK,
            4096,
            None,
            &[],
        );
        srv.input(t, client_to_server_ip(), &ack1).unwrap();

        // 2. Exact 1460 B live flight (== min(4000, 1460)): both 1460 and u16::MAX accept!
        t += 100;
        srv.write(sid, &[0x42u8; 1460]).unwrap();
        let sent2 = drain_tx(&mut srv, t);
        assert_eq!(sent2.len(), 1);
        let pkt2 = wire::parse_unchecked(sent2[0].0, &sent2[0].1).unwrap();
        assert_eq!(pkt2.payload.len(), 1460);
        assert!(srv.fast_path_candidate_with_flights_quick(sid, 16, 16_384));
        assert!(srv.fast_path_candidate_with_flights_bounded_quick(sid, 16, 1460, 16_384));
        assert!(srv.fast_path_candidate_with_flights_bounded_quick(sid, 16, u16::MAX, 16_384));
        let count = srv
            .fast_path_graduate_with_cold_flights(sid, 1, 9000, 1460, &mut extracted, &mut pbuf)
            .expect("1460 B flight must graduate on jumbo MSS");
        assert_eq!(count, 1);
        assert_eq!(extracted[0].payload_len, 1460);
        assert_eq!(extracted[0].seg_mss, 1460);
    }

    #[test]
    fn hystart_multi_flight_css_entry_and_both_exits_match_normal() {
        let mut client_cfg = fast_path_endpoint_config(true, false);
        client_cfg.connection.sack = true;
        client_cfg.connection.receive_capacity = 524_288;
        client_cfg.connection.send_capacity = 524_288;

        let (_cf, mut fast_srv, _cid_f, sid_f, now_f) =
            establish_pair_with_cfg(client_cfg.clone(), cubic_hystart_server_cfg(true));
        let (_cn, mut norm_srv, _cid_n, sid_n, now_n) =
            establish_pair_with_cfg(client_cfg, cubic_hystart_server_cfg(false));
        assert_eq!(now_f, now_n);

        let slot_f = sid_f.index() as u32;
        let key = server_key();
        let mut t = now_f + 20_000;

        fast_srv.fast_path_set_egress(sid_f, 1, 1480);
        let hot0 = *fast_srv.fast_path_slot_hot(slot_f).unwrap();
        assert!(hot0.fast_ok());
        let mss = usize::from(hot0.mss);
        assert_eq!(mss, 1448);

        let peer_wnd = hot0.peer_wnd_wire;
        let c_seq_f = hot0.rcv_nxt;
        let mut c_ts_f = hot0.ts_recent.wrapping_add(1);
        let (_, _, n_rcv_nxt, n_ts_recent, _, _) = norm_srv.slots[sid_n.index()]
            .as_ref()
            .unwrap()
            .connection
            .batch_test_snapshot(t);
        let c_seq_n = n_rcv_nxt;
        let mut c_ts_n = n_ts_recent.wrapping_add(1);

        let seg_payload = vec![0x6du8; mss];
        let mut hdr_out = [0u8; 32];
        // Round RTT trace (us):
        //  0: 2_000 us baseline -> last_min = 2_000
        //  1: 8_000 us spike -> ENTERS CSS (baseline = 8_000, css_rounds = 1)
        //  2: 9_000 us -> stays in CSS (css_rounds = 2)
        //  3: 3_000 us RTT drop (< 8_000) -> EXITS CSS BACK TO SLOW START!
        //  4: 3_000 us -> stays in full Slow Start (last_min = 3_000)
        //  5: 9_000 us spike (>= 3_000 + 4_000) -> RE-ENTERS CSS (css_rounds = 1)
        //  6..=9: 9_000 us -> 5 CSS rounds -> EXITS CSS INTO CUBIC CA on round 9!
        //  10: 9_000 us -> CUBIC Congestion Avoidance!
        let round_rtts_us: [u64; 11] = [
            2_000, 8_000, 9_000, 3_000, 3_000, 9_000, 9_000, 9_000, 9_000, 9_000, 9_000,
        ];
        let mut fast_css1_round = None;
        let mut norm_css1_round = None;
        let mut fast_css_to_ss_round = None;
        let mut norm_css_to_ss_round = None;
        let mut fast_css2_round = None;
        let mut norm_css2_round = None;
        let mut fast_ca_round = None;
        let mut norm_ca_round = None;

        for (round, &rtt_us) in round_rtts_us.iter().enumerate() {
            let (cwnd_f, ..) =
                fast_srv.slots[sid_f.index()].as_ref().unwrap().connection.fast_path_test_pipe_state();
            let (cwnd_n, ..) =
                norm_srv.slots[sid_n.index()].as_ref().unwrap().connection.fast_path_test_pipe_state();
            assert_eq!(cwnd_f, cwnd_n, "pre-round {round} cwnd mismatch");
            let segs = (cwnd_f as usize / mss).clamp(8, 32);

            let tx_time = t;
            let mut fast_ends = Vec::with_capacity(segs);
            let mut norm_ends = Vec::with_capacity(segs);
            for s_idx in 0..segs {
                let FastPathPipeTxOutcome::Fast { seq_end, .. } = fast_srv.fast_path_tx_reply_pipelined(
                    slot_f,
                    tx_time as u32,
                    (tx_time / 1000) as u32,
                    mss as u16,
                    0,
                    0,
                    &mut hdr_out,
                ) else {
                    panic!("round {round} seg {s_idx}: expected Fast TX");
                };
                fast_ends.push(seq_end);

                assert_eq!(norm_srv.write(sid_n, &seg_payload).unwrap(), mss);
                let tx_n = drain_tx(&mut norm_srv, tx_time);
                assert_eq!(tx_n.len(), 1);
                let parsed_n = wire::parse_unchecked(tx_n[0].0, &tx_n[0].1).unwrap();
                norm_ends.push(parsed_n.header.sequence.wrapping_add(mss as u32));
            }

            let ack_base_t = tx_time + rtt_us;
            for s_idx in 0..segs {
                let ack_t = ack_base_t + (s_idx as u64) * 5;
                c_ts_f = c_ts_f.wrapping_add(1);
                c_ts_n = c_ts_n.wrapping_add(1);

                let pkt_f = build_client_segment(
                    c_seq_f,
                    fast_ends[s_idx],
                    ACK,
                    peer_wnd,
                    Some((c_ts_f, 0)),
                    &[],
                );
                assert!(matches!(
                    fast_srv.fast_path_rx_accept_pipelined(slot_f, ack_t as u32, key, &pkt_f),
                    FastPathPipeRxOutcome::FastPureAck { .. }
                ));

                let pkt_n = build_client_segment(
                    c_seq_n,
                    norm_ends[s_idx],
                    ACK,
                    peer_wnd,
                    Some((c_ts_n, 0)),
                    &[],
                );
                norm_srv.input(ack_t, client_to_server_ip(), &pkt_n).unwrap();

                let hs_f = fast_srv.slots[sid_f.index()]
                    .as_ref()
                    .unwrap()
                    .connection
                    .fast_path_test_hystart_full();
                let hs_n = norm_srv.slots[sid_n.index()]
                    .as_ref()
                    .unwrap()
                    .connection
                    .fast_path_test_hystart_full();
                if fast_css1_round.is_none() && hs_f.is_some_and(|h| h.5.is_some()) {
                    fast_css1_round = Some(round);
                }
                if norm_css1_round.is_none() && hs_n.is_some_and(|h| h.5.is_some()) {
                    norm_css1_round = Some(round);
                }
                if fast_css1_round.is_some()
                    && fast_css_to_ss_round.is_none()
                    && hs_f.is_some_and(|h| h.5.is_none())
                {
                    fast_css_to_ss_round = Some(round);
                }
                if norm_css1_round.is_some()
                    && norm_css_to_ss_round.is_none()
                    && hs_n.is_some_and(|h| h.5.is_none())
                {
                    norm_css_to_ss_round = Some(round);
                }
                if fast_css_to_ss_round.is_some()
                    && fast_css2_round.is_none()
                    && hs_f.is_some_and(|h| h.5.is_some())
                {
                    fast_css2_round = Some(round);
                }
                if norm_css_to_ss_round.is_some()
                    && norm_css2_round.is_none()
                    && hs_n.is_some_and(|h| h.5.is_some())
                {
                    norm_css2_round = Some(round);
                }
            }

            let hs_f = fast_srv.slots[sid_f.index()]
                .as_ref()
                .unwrap()
                .connection
                .fast_path_test_hystart_full();
            let hs_n = norm_srv.slots[sid_n.index()]
                .as_ref()
                .unwrap()
                .connection
                .fast_path_test_hystart_full();
            assert_eq!(
                hs_f.map(|h| (h.0.is_some(), h.1.is_some(), h.2, h.3, h.4, h.5, h.6, h.7)),
                hs_n.map(|h| (h.0.is_some(), h.1.is_some(), h.2, h.3, h.4, h.5, h.6, h.7)),
                "HyStart++ diverged at end of round {round}"
            );
            let (cwnd_f, ssthresh_f, ..) =
                fast_srv.slots[sid_f.index()].as_ref().unwrap().connection.fast_path_test_pipe_state();
            let (cwnd_n, ssthresh_n, ..) =
                norm_srv.slots[sid_n.index()].as_ref().unwrap().connection.fast_path_test_pipe_state();
            assert_eq!(cwnd_f, cwnd_n, "cwnd mismatch at round {round}");
            assert_eq!(ssthresh_f, ssthresh_n, "ssthresh mismatch at round {round}");
            assert!(fast_srv.fast_path_slot_hot(slot_f).unwrap().fast_ok());

            if fast_ca_round.is_none() && hs_f.is_none() {
                fast_ca_round = Some(round);
            }
            if norm_ca_round.is_none() && hs_n.is_none() {
                norm_ca_round = Some(round);
            }
            t = ack_base_t + (segs as u64) * 5 + 1_000;
        }

        assert_eq!(fast_css1_round, Some(1));
        assert_eq!(fast_css1_round, norm_css1_round);
        assert_eq!(fast_css_to_ss_round, Some(3));
        assert_eq!(fast_css_to_ss_round, norm_css_to_ss_round);
        assert_eq!(fast_css2_round, Some(5));
        assert_eq!(fast_css2_round, norm_css2_round);
        assert_eq!(fast_ca_round, Some(9));
        assert_eq!(fast_ca_round, norm_ca_round);

        let _ = fast_srv.fast_path_invalidate_slot(slot_f);
        assert_eq!(
            fast_srv.slots[sid_f.index()].as_ref().unwrap().connection.fast_path_test_rtt_state(),
            norm_srv.slots[sid_n.index()].as_ref().unwrap().connection.fast_path_test_rtt_state(),
        );
    }

    #[test]
    fn coalesced_multi_reply_segment_parity_rtt_rack_and_partial_ack() {
        let mut client_cfg = fast_path_endpoint_config(true, false);
        client_cfg.connection.sack = true;
        client_cfg.connection.receive_capacity = 262_144;

        let (_cf, mut fast_srv, _cid_f, sid_f, now_f) =
            establish_pair_with_cfg(client_cfg.clone(), cubic_hystart_server_cfg(true));
        let (_cn, mut norm_srv, _cid_n, sid_n, now_n) =
            establish_pair_with_cfg(client_cfg, cubic_hystart_server_cfg(false));
        assert_eq!(now_f, now_n);

        let slot_f = sid_f.index() as u32;
        let key = server_key();
        fast_srv.fast_path_set_egress(sid_f, 1, 1480);
        let hot0 = *fast_srv.fast_path_slot_hot(slot_f).unwrap();
        assert!(hot0.fast_ok());

        let peer_wnd = hot0.peer_wnd_wire;
        let c_seq_f = hot0.rcv_nxt;
        let mut c_ts_f = hot0.ts_recent.wrapping_add(1);
        let (_, _, n_rcv_nxt, n_ts_recent, _, _) = norm_srv.slots[sid_n.index()]
            .as_ref()
            .unwrap()
            .connection
            .batch_test_snapshot(now_n);
        let c_seq_n = n_rcv_nxt;
        let mut c_ts_n = n_ts_recent.wrapping_add(1);

        let mut hdr_out = [0u8; 32];
        let mut t = now_f + 10_000;

        // Emit 3 coalesced multi-reply segments on both servers:
        //  seg 1: 4 x 68 B = 272 B at t1
        //  seg 2: 5 x 68 B = 340 B at t2 = t1 + 15 us
        //  seg 3: 6 x 68 B = 408 B at t3 = t1 + 30 us
        let make_payload = |tag: u8, replies: usize| -> Vec<u8> {
            let mut v = Vec::with_capacity(replies * 68);
            for r in 0..replies {
                v.extend(core::iter::repeat_n(tag.wrapping_add(r as u8), 68));
            }
            v
        };
        let p1 = make_payload(0x10, 4);
        let p2 = make_payload(0x30, 5);
        let p3 = make_payload(0x50, 6);

        let emit_coalesced = |fast_srv: &mut Endpoint,
                              norm_srv: &mut Endpoint,
                              at: u64,
                              payload: &[u8],
                              replies: usize,
                              hdr_out: &mut [u8; 32]|
         -> (u32, u32, u32) {
            let FastPathPipeTxOutcome::Fast {
                seq_start: f_start,
                seq_end: f_end,
                ..
            } = fast_srv.fast_path_tx_reply_pipelined(
                slot_f,
                at as u32,
                (at / 1_000) as u32,
                payload.len() as u16,
                0,
                0,
                hdr_out,
            )
            else {
                panic!("expected Fast TX for coalesced segment");
            };
            // On normal server, coalesce `replies` separate 68 B writes into one wire segment.
            for r in 0..replies {
                let slice = &payload[r * 68..(r + 1) * 68];
                let more = r + 1 < replies;
                assert_eq!(
                    norm_srv.write_with_options(sid_n, slice, more, false).unwrap(),
                    68
                );
            }
            let tx_n = drain_tx(norm_srv, at);
            assert_eq!(tx_n.len(), 1, "normal TCP must emit 1 coalesced segment");
            let parsed_n = wire::parse_unchecked(tx_n[0].0, &tx_n[0].1).unwrap();
            assert_eq!(parsed_n.payload, payload);
            (
                f_start,
                f_end,
                parsed_n.header.sequence.wrapping_add(payload.len() as u32),
            )
        };

        let t1 = t;
        let (_f1_s, f1_e, n1_e) = emit_coalesced(&mut fast_srv, &mut norm_srv, t1, &p1, 4, &mut hdr_out);
        let t2 = t1 + 15;
        let (f2_s, f2_e, n2_e) = emit_coalesced(&mut fast_srv, &mut norm_srv, t2, &p2, 5, &mut hdr_out);
        let t3 = t1 + 30;
        let (f3_s, f3_e, n3_e) = emit_coalesced(&mut fast_srv, &mut norm_srv, t3, &p3, 6, &mut hdr_out);

        // 1. ACK coalesced seg 1 (272 B) at t1 + 45 us on fast path -> verify RTT parity.
        t = t1 + 45;
        c_ts_f = c_ts_f.wrapping_add(1);
        c_ts_n = c_ts_n.wrapping_add(1);
        let ack1_f = build_client_segment(c_seq_f, f1_e, ACK, peer_wnd, Some((c_ts_f, 0)), &[]);
        assert!(matches!(
            fast_srv.fast_path_rx_accept_pipelined(slot_f, t as u32, key, &ack1_f),
            FastPathPipeRxOutcome::FastPureAck {
                acked_bytes: 272,
                in_flight_segs: 2,
                ..
            }
        ));
        let ack1_n = build_client_segment(c_seq_n, n1_e, ACK, peer_wnd, Some((c_ts_n, 0)), &[]);
        norm_srv.input(t, client_to_server_ip(), &ack1_n).unwrap();

        // 2. Hand off remaining coalesced flights (340 B + 408 B) to cold RACK ledger.
        let flights = [
            FastPathFlightSlice {
                seq_start: f2_s,
                seq_end: f2_e,
                tx_instant: t2,
                payload: &p2,
                seg_mss: 0,
            },
            FastPathFlightSlice {
                seq_start: f3_s,
                seq_end: f3_e,
                tx_instant: t3,
                payload: &p3,
                seg_mss: 0,
            },
        ];
        assert!(fast_srv.fast_path_inject_flights(slot_f, &flights));
        assert!(!fast_srv.fast_path_slot_hot(slot_f).unwrap().fast_ok());
        assert_eq!(
            fast_srv.slots[sid_f.index()].as_ref().unwrap().connection.fast_path_test_rtt_state(),
            norm_srv.slots[sid_n.index()].as_ref().unwrap().connection.fast_path_test_rtt_state(),
            "RTT/RACK state must match identically right after coalesced cold handoff"
        );
        assert_eq!(
            fast_srv.slots[sid_f.index()].as_ref().unwrap().connection.fast_path_test_pipe_state(),
            norm_srv.slots[sid_n.index()].as_ref().unwrap().connection.fast_path_test_pipe_state(),
            "cwnd/flight/RACK ledger count must match identically right after cold handoff"
        );

        // 3. Partial ACK trimming: ACK only 136 B (2 of 5 replies) of the 340 B coalesced seg!
        t += 35;
        c_ts_f = c_ts_f.wrapping_add(1);
        c_ts_n = c_ts_n.wrapping_add(1);
        let rtt_before_partial = fast_srv.slots[sid_f.index()]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_rtt_state();
        let part_f = build_client_segment(
            c_seq_f,
            f2_s.wrapping_add(136),
            ACK,
            peer_wnd,
            Some((c_ts_f, 0)),
            &[],
        );
        let part_n = build_client_segment(
            c_seq_n,
            n1_e.wrapping_add(136),
            ACK,
            peer_wnd,
            Some((c_ts_n, 0)),
            &[],
        );
        fast_srv.input(t, client_to_server_ip(), &part_f).unwrap();
        norm_srv.input(t, client_to_server_ip(), &part_n).unwrap();
        // Neither side may sample RTT from an incomplete trimmed segment, and both
        // must leave exact 204 + 408 = 612 B in flight across 2 RACK intervals.
        assert_eq!(
            fast_srv.slots[sid_f.index()].as_ref().unwrap().connection.fast_path_test_rtt_state(),
            rtt_before_partial
        );
        assert_eq!(
            fast_srv.slots[sid_f.index()].as_ref().unwrap().connection.fast_path_test_rtt_state(),
            norm_srv.slots[sid_n.index()].as_ref().unwrap().connection.fast_path_test_rtt_state(),
        );
        assert_eq!(
            fast_srv.slots[sid_f.index()].as_ref().unwrap().connection.fast_path_test_pipe_state(),
            norm_srv.slots[sid_n.index()].as_ref().unwrap().connection.fast_path_test_pipe_state(),
        );

        // 4. Complete the trimmed 204 B tail of seg 2, then seg 3 (408 B).
        t += 40;
        c_ts_f = c_ts_f.wrapping_add(1);
        c_ts_n = c_ts_n.wrapping_add(1);
        let tail_f = build_client_segment(c_seq_f, f2_e, ACK, peer_wnd, Some((c_ts_f, 0)), &[]);
        let tail_n = build_client_segment(c_seq_n, n2_e, ACK, peer_wnd, Some((c_ts_n, 0)), &[]);
        fast_srv.input(t, client_to_server_ip(), &tail_f).unwrap();
        norm_srv.input(t, client_to_server_ip(), &tail_n).unwrap();
        assert_eq!(
            fast_srv.slots[sid_f.index()].as_ref().unwrap().connection.fast_path_test_rtt_state(),
            norm_srv.slots[sid_n.index()].as_ref().unwrap().connection.fast_path_test_rtt_state(),
        );

        t += 50;
        c_ts_f = c_ts_f.wrapping_add(1);
        c_ts_n = c_ts_n.wrapping_add(1);
        let end_f = build_client_segment(c_seq_f, f3_e, ACK, peer_wnd, Some((c_ts_f, 0)), &[]);
        let end_n = build_client_segment(c_seq_n, n3_e, ACK, peer_wnd, Some((c_ts_n, 0)), &[]);
        fast_srv.input(t, client_to_server_ip(), &end_f).unwrap();
        norm_srv.input(t, client_to_server_ip(), &end_n).unwrap();
        assert_eq!(
            fast_srv.slots[sid_f.index()].as_ref().unwrap().connection.fast_path_test_rtt_state(),
            norm_srv.slots[sid_n.index()].as_ref().unwrap().connection.fast_path_test_rtt_state(),
        );
        assert_eq!(
            fast_srv.slots[sid_f.index()].as_ref().unwrap().connection.fast_path_test_pipe_state(),
            norm_srv.slots[sid_n.index()].as_ref().unwrap().connection.fast_path_test_pipe_state(),
        );
    }

    #[test]
    fn sub_microsecond_rtt_parity_matches_normal_bit_for_bit() {
        for rto_min_us in [1u64, 200_000u64] {
            let make_cfg = |offload: bool| {
                let mut cfg = fast_path_endpoint_config(true, offload);
                cfg.connection.timebase = crate::CallerTimebase {
                    units_per_second: 1_000_000_000,
                    ..Default::default()
                };
                cfg.connection.rto_min_us = rto_min_us;
                cfg.connection.nagle = false;
                cfg.connection.sack = true;
                cfg
            };
            let (_cf, mut fast_srv, _cid_f, sid_f, now_f) =
                establish_pair_with_cfg(make_cfg(false), make_cfg(true));
            let (_cn, mut norm_srv, _cid_n, sid_n, now_n) =
                establish_pair_with_cfg(make_cfg(false), make_cfg(false));
            assert_eq!(now_f, now_n);

            let slot_f = sid_f.index() as u32;
            let key = server_key();
            let c_seq_f = fast_srv.slots[sid_f.index()]
                .as_ref()
                .unwrap()
                .connection
                .fast_path_test_receive_next()
                .0;
            let c_seq_n = norm_srv.slots[sid_n.index()]
                .as_ref()
                .unwrap()
                .connection
                .fast_path_test_receive_next()
                .0;
            let mut c_ts_f = 100u32;
            let mut c_ts_n = 100u32;
            let peer_wnd = 4096u16;
            let mut extracted = [FastPathExtractedFlight::default(); 8];
            let mut pbuf = vec![0u8; 4096];

            // Part A: Live-graduated sub-us RTTs (900 ns, 500 ns, 200 ns) retired on
            // the pipelined fast path — `srtt`, `rttvar`, `min_rtt`, `rto`, and
            // `rtt_sample_after` MUST match normal TCP bit-for-bit!
            // Advance past the 400 s 4-bucket RACK min-RTT window so the 100-tick
            // handshake sample expires and `min_rtt` directly observes our 200 ns sample.
            let mut base_us = (now_f / 1_000) + 405_000_000;
            for &rtt_ns in &[900u64, 500, 200] {
                let ack_ns = (base_us + 1) * 1_000;
                let tx_ns = ack_ns - rtt_ns;
                let reply = b"sub-us-reply";
                assert_eq!(fast_srv.write(sid_f, reply).unwrap(), reply.len());
                let tx_f = drain_tx(&mut fast_srv, tx_ns);
                assert_eq!(tx_f.len(), 1);
                let pf = wire::parse_unchecked(tx_f[0].0, &tx_f[0].1).unwrap();
                let f_end = pf.header.sequence.wrapping_add(reply.len() as u32);

                assert_eq!(norm_srv.write(sid_n, reply).unwrap(), reply.len());
                let tx_n = drain_tx(&mut norm_srv, tx_ns);
                assert_eq!(tx_n.len(), 1);
                let pn = wire::parse_unchecked(tx_n[0].0, &tx_n[0].1).unwrap();
                let n_end = pn.header.sequence.wrapping_add(reply.len() as u32);

                let k = fast_srv
                    .fast_path_graduate_with_cold_flights(sid_f, 1, 1480, 1460, &mut extracted, &mut pbuf)
                    .expect("sub-us cold flight must graduate");
                assert_eq!(k, 1);
                assert_eq!(extracted[0].tx_instant, tx_ns);

                c_ts_f = c_ts_f.wrapping_add(1);
                c_ts_n = c_ts_n.wrapping_add(1);
                let ack_f =
                    build_client_segment(c_seq_f, f_end, ACK, peer_wnd, Some((c_ts_f, 0)), &[]);
                assert!(matches!(
                    fast_srv.fast_path_rx_accept_pipelined(slot_f, (ack_ns / 1_000) as u32, key, &ack_f),
                    FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }
                ));
                let ack_n =
                    build_client_segment(c_seq_n, n_end, ACK, peer_wnd, Some((c_ts_n, 0)), &[]);
                norm_srv.input(ack_ns, client_to_server_ip(), &ack_n).unwrap();

                let _ = fast_srv.fast_path_invalidate_slot(slot_f);
                assert_eq!(
                    fast_srv.slots[sid_f.index()].as_ref().unwrap().connection.fast_path_test_rtt_state(),
                    norm_srv.slots[sid_n.index()].as_ref().unwrap().connection.fast_path_test_rtt_state(),
                    "sub-us pipelined RTT mismatch for rtt_ns={rtt_ns}, rto_min_us={rto_min_us}"
                );
                base_us += 100;
            }
            // Verify `min_rtt` retained exact 200 ns (never truncated to 0 ns!).
            assert_eq!(
                fast_srv.slots[sid_f.index()].as_ref().unwrap().connection.fast_path_test_rtt_state().4,
                Some(200),
                "min_rtt must retain exact 200 ns ticks (rto_min_us={rto_min_us})"
            );

            // Part B: Same-microsecond sub-us ACK (`tx = base + 200 ns`, `ack = base + 700 ns`,
            // `burst_now_us` quantized to `base < tx`) MUST fall back cleanly with
            // `RttRangeOrClock` and cold handoff (`fast_path_inject_flights` preserving exact
            // `tx_instant`) MUST match normal TCP bit-for-bit on `500 ns`!
            let tx_ns = base_us * 1_000 + 200;
            let ack_ns = base_us * 1_000 + 700; // 500 ns RTT, same us!
            let payload = b"sub-us-handoff";
            assert_eq!(fast_srv.write(sid_f, payload).unwrap(), payload.len());
            let tx_f = drain_tx(&mut fast_srv, tx_ns);
            let pf = wire::parse_unchecked(tx_f[0].0, &tx_f[0].1).unwrap();
            let f_start = pf.header.sequence;
            let f_end = f_start.wrapping_add(payload.len() as u32);

            assert_eq!(norm_srv.write(sid_n, payload).unwrap(), payload.len());
            let tx_n = drain_tx(&mut norm_srv, tx_ns);
            let pn = wire::parse_unchecked(tx_n[0].0, &tx_n[0].1).unwrap();
            let n_end = pn.header.sequence.wrapping_add(payload.len() as u32);

            assert_eq!(
                fast_srv.fast_path_graduate_with_cold_flights(
                    sid_f,
                    1,
                    1480,
                    1460,
                    &mut extracted,
                    &mut pbuf
                ),
                Some(1)
            );
            c_ts_f = c_ts_f.wrapping_add(1);
            c_ts_n = c_ts_n.wrapping_add(1);
            let ack_f =
                build_client_segment(c_seq_f, f_end, ACK, peer_wnd, Some((c_ts_f, 0)), &[]);
            assert_eq!(
                fast_srv.fast_path_rx_accept_pipelined(slot_f, (ack_ns / 1_000) as u32, key, &ack_f),
                FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::RttRangeOrClock)
            );
            assert!(fast_srv.fast_path_inject_flights(
                slot_f,
                &[FastPathFlightSlice {
                    seq_start: f_start,
                    seq_end: f_end,
                    tx_instant: tx_ns,
                    payload,
                    seg_mss: 0,
                }],
            ));
            fast_srv.input(ack_ns, client_to_server_ip(), &ack_f).unwrap();
            let ack_n =
                build_client_segment(c_seq_n, n_end, ACK, peer_wnd, Some((c_ts_n, 0)), &[]);
            norm_srv.input(ack_ns, client_to_server_ip(), &ack_n).unwrap();
            assert_eq!(
                fast_srv.slots[sid_f.index()].as_ref().unwrap().connection.fast_path_test_rtt_state(),
                norm_srv.slots[sid_n.index()].as_ref().unwrap().connection.fast_path_test_rtt_state(),
                "sub-us cold handoff RTT mismatch for rto_min_us={rto_min_us}"
            );
        }
    }

    #[test]
    fn tas_eol_and_alt_12b_tsopt_stay_on_fast_path_and_malformed_falls_back() {
        let (_client, mut server, _cid, sid, now) = establish_pair(true, false);
        let slot = sid.index() as u32;
        let key = server_key();
        server.fast_path_set_egress(sid, 1, 1480);

        let hot0 = *server.fast_path_slot_hot(slot).unwrap();
        let peer_wnd = hot0.peer_wnd_wire;
        let mut c_seq = hot0.rcv_nxt;
        let mut c_ack = hot0.snd_nxt;
        let mut c_ts = hot0.ts_recent.wrapping_add(10);
        let mut t = now + 5_000;
        let mut hdr_out = [0u8; 32];

        let build_raw_12b_opt_seg = |seq: u32, ack: u32, opt12: [u8; 12], payload: &[u8]| {
            let mut pkt = vec![0u8; 32 + payload.len()];
            pkt[0..2].copy_from_slice(&CLIENT_PORT.to_be_bytes());
            pkt[2..4].copy_from_slice(&SERVER_PORT.to_be_bytes());
            pkt[4..8].copy_from_slice(&seq.to_be_bytes());
            pkt[8..12].copy_from_slice(&ack.to_be_bytes());
            pkt[12] = 0x80; // doff = 8 (32 bytes)
            pkt[13] = ACK | PSH;
            pkt[14..16].copy_from_slice(&peer_wnd.to_be_bytes());
            pkt[20..32].copy_from_slice(&opt12);
            pkt[32..].copy_from_slice(payload);
            pkt
        };

        // Test every RFC-valid 12-byte TS-only option layout:
        // 1. TAS/lwIP/mTCP: [TS(10), EOL(0), pad]
        // 2. [TS(10), NOP(1), EOL(0)]
        // 3. [TS(10), NOP(1), NOP(1)]
        // 4. [NOP(1), TS(10), EOL(0)]
        // 5. [NOP(1), TS(10), NOP(1)]
        let layouts: [fn(u32, u32) -> [u8; 12]; 5] = [
            |v, e| {
                let mut o = [0u8; 12];
                o[0] = 8;
                o[1] = 10;
                o[2..6].copy_from_slice(&v.to_be_bytes());
                o[6..10].copy_from_slice(&e.to_be_bytes());
                o[10] = 0;
                o[11] = 0x55; // arbitrary pad byte after EOL is ignored per RFC 9293 §3.1
                o
            },
            |v, e| {
                let mut o = [0u8; 12];
                o[0] = 8;
                o[1] = 10;
                o[2..6].copy_from_slice(&v.to_be_bytes());
                o[6..10].copy_from_slice(&e.to_be_bytes());
                o[10] = 1;
                o[11] = 0;
                o
            },
            |v, e| {
                let mut o = [0u8; 12];
                o[0] = 8;
                o[1] = 10;
                o[2..6].copy_from_slice(&v.to_be_bytes());
                o[6..10].copy_from_slice(&e.to_be_bytes());
                o[10] = 1;
                o[11] = 1;
                o
            },
            |v, e| {
                let mut o = [0u8; 12];
                o[0] = 1;
                o[1] = 8;
                o[2] = 10;
                o[3..7].copy_from_slice(&v.to_be_bytes());
                o[7..11].copy_from_slice(&e.to_be_bytes());
                o[11] = 0;
                o
            },
            |v, e| {
                let mut o = [0u8; 12];
                o[0] = 1;
                o[1] = 8;
                o[2] = 10;
                o[3..7].copy_from_slice(&v.to_be_bytes());
                o[7..11].copy_from_slice(&e.to_be_bytes());
                o[11] = 1;
                o
            },
        ];

        // Verify both `fast_path_rx_accept_pipelined` and `fast_path_rx_accept`.
        for (i, mk) in layouts.iter().enumerate() {
            let opt = mk(c_ts, 0);
            let req = b"tas-resp";
            let pkt = build_raw_12b_opt_seg(c_seq, c_ack, opt, req);
            let res = server.fast_path_rx_accept_pipelined(slot, t as u32, key, &pkt);
            assert!(
                matches!(res, FastPathPipeRxOutcome::FastData { payload_len: 8, .. }),
                "pipelined layout #{i} must stay on fast path, got {res:?}"
            );
            assert_eq!(server.fast_path_slot_hot(slot).unwrap().ts_recent, c_ts);
            c_seq = c_seq.wrapping_add(req.len() as u32);
            c_ts = c_ts.wrapping_add(1);
            // Reply so ack_delayed resets before single-flight test too.
            let FastPathPipeTxOutcome::Fast { seq_end, .. } = server
                .fast_path_tx_reply_pipelined(slot, t as u32, (t / 1000) as u32, 8, 0, 0, &mut hdr_out)
            else {
                panic!("reply #{i} failed");
            };
            c_ack = seq_end;
            t += 200;
            let ack_opt = mk(c_ts, 0);
            let ack_pkt = build_raw_12b_opt_seg(c_seq, c_ack, ack_opt, &[]);
            assert!(matches!(
                server.fast_path_rx_accept(slot, t as u32, key, &ack_pkt),
                FastPathRxOutcome::FastPureAck { .. }
            ));
            assert_eq!(server.fast_path_slot_hot(slot).unwrap().ts_recent, c_ts);
            c_ts = c_ts.wrapping_add(1);
            t += 200;
        }

        // PAWS failure on TAS layout must be classified as `PawsFailed`, NOT `HeaderFlagsOrOptions`.
        let stale_tas = layouts[0](c_ts.wrapping_sub(50), 0);
        let stale_pkt = build_raw_12b_opt_seg(c_seq, c_ack, stale_tas, b"old");
        assert_eq!(
            server.fast_path_rx_accept_pipelined(slot, t as u32, key, &stale_pkt),
            FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::PawsFailed)
        );
        assert_eq!(
            server.fast_path_rx_accept(slot, t as u32, key, &stale_pkt),
            FastPathRxOutcome::SlowPath
        );

        // Non-TS / malformed 12-byte options (e.g., SACK kind 5 or unknown trailing kind) must fall back.
        let mut bad_sack = [0u8; 12];
        bad_sack[0] = 1;
        bad_sack[1] = 1;
        bad_sack[2] = 5;
        bad_sack[3] = 10;
        let bad_pkt = build_raw_12b_opt_seg(c_seq, c_ack, bad_sack, b"bad");
        assert_eq!(
            server.fast_path_rx_accept_pipelined(slot, t as u32, key, &bad_pkt),
            FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::HeaderFlagsOrOptions)
        );
        let mut bad_tail = layouts[0](c_ts, 0);
        bad_tail[10] = 4; // SACK-Permitted after TS (not EOL/NOP)
        bad_tail[11] = 2;
        let bad_tail_pkt = build_raw_12b_opt_seg(c_seq, c_ack, bad_tail, b"bad");
        assert_eq!(
            server.fast_path_rx_accept_pipelined(slot, t as u32, key, &bad_tail_pkt),
            FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::HeaderFlagsOrOptions)
        );
    }

    #[test]
    fn full_mss_multi_flight_tlp_fires_within_two_srtt_on_fast_and_handoff() {
        for margin_us in [0u64, 2_000u64] {
            let mut srv_cfg = cubic_hystart_server_cfg(true);
            srv_cfg.connection.rto_min_us = 200_000;
            srv_cfg.connection.peer_max_ack_delay_us = 499_999;
            srv_cfg.connection.tlp_timer_margin_us = margin_us;

            let mut cli_cfg = fast_path_endpoint_config(true, false);
            cli_cfg.connection.sack = true;
            cli_cfg.connection.receive_capacity = 262_144;

            let (_c, mut srv, _cid, sid, now) = establish_pair_with_cfg(cli_cfg, srv_cfg);
            let slot = sid.index() as u32;
            let key = server_key();
            srv.fast_path_set_egress(sid, 1, 1480);

            let expected_min = if margin_us == 0 { 1 } else { margin_us as u32 };
            assert_eq!(srv.fast_path_default_min_pto_us(), expected_min);

            let hot0 = *srv.fast_path_slot_hot(slot).unwrap();
            let mss = hot0.mss;
            let peer_wnd = hot0.peer_wnd_wire;
            let c_seq = hot0.rcv_nxt;
            let mut c_ts = hot0.ts_recent.wrapping_add(1);
            let mut t = now + 5_000;
            let mut hdr_out = [0u8; 32];

            // Warmup RTT sample = 1_000 us (1 ms).
            let FastPathPipeTxOutcome::Fast { seq_end: w_end, .. } =
                srv.fast_path_tx_reply_pipelined(slot, t as u32, (t / 1000) as u32, mss, 0, 0, &mut hdr_out)
            else {
                panic!("warmup TX failed");
            };
            t += 1_000;
            let w_ack = build_client_segment(c_seq, w_end, ACK, peer_wnd, Some((c_ts, 0)), &[]);
            assert!(matches!(
                srv.fast_path_rx_accept_pipelined(slot, t as u32, key, &w_ack),
                FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }
            ));
            c_ts = c_ts.wrapping_add(1);

            // Send 4 full-MSS segments; ACK first 2, drop trailing 2!
            let t_tx = t + 1_000;
            let payload = vec![0xABu8; usize::from(mss)];
            let mut starts = Vec::new();
            let mut ends = Vec::new();
            for _ in 0..4 {
                let FastPathPipeTxOutcome::Fast { seq_start, seq_end, .. } = srv
                    .fast_path_tx_reply_pipelined(slot, t_tx as u32, (t_tx / 1000) as u32, mss, 0, 0, &mut hdr_out)
                else {
                    panic!("full-MSS TX failed");
                };
                starts.push(seq_start);
                ends.push(seq_end);
            }
            let t_ack = t_tx + 1_000;
            let ack2 = build_client_segment(c_seq, ends[1], ACK, peer_wnd, Some((c_ts, 0)), &[]);
            assert!(matches!(
                srv.fast_path_rx_accept_pipelined(slot, t_ack as u32, key, &ack2),
                FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 2, .. }
            ));

            let srtt_us = u64::from(srv.fast_path_slot_hot(slot).unwrap().srtt_ticks);
            let expected_pto = (srtt_us * 2 + margin_us) as u32;
            assert!(
                expected_pto < 10_000,
                "expected ~2*SRTT+margin PTO << 200ms RTO, got {expected_pto} us"
            );
            assert_eq!(srv.fast_path_effective_pto_us(slot), expected_pto);
            let pto_dl = srv.fast_path_flight_pto_deadline(slot).unwrap();
            assert_eq!(pto_dl, t_ack + u64::from(expected_pto));

            // Promote at exact `pto_dl` (<< 200 ms RTO) and verify TLP fires once with 0 timeouts!
            let rem_slices: Vec<FastPathFlightSlice<'_>> = (2..4)
                .map(|i| FastPathFlightSlice {
                    seq_start: starts[i],
                    seq_end: ends[i],
                    payload: &payload,
                    tx_instant: t_tx,
                    seg_mss: 0,
                })
                .collect();
            srv.fast_path_note_next_exit_reason(slot, FastPathExitReason::PtoPromotion);
            assert!(srv.fast_path_inject_flights(slot, &rem_slices));
            assert!(srv.fast_path_promote_timeout(slot, pto_dl));
            let _ = srv.on_timeout(pto_dl, 16).unwrap();

            // Must NOT re-arm an expired `LossTimer::Pto` while `tlp_pending == true`,
            // even if `fast_path_promote_timeout` is invoked again before draining TX.
            assert!(srv.fast_path_promote_timeout(slot, pto_dl));
            let (tlp_after, rto_after) = srv.slots[sid.index()]
                .as_ref()
                .unwrap()
                .connection
                .fast_path_test_loss_deadlines();
            assert_eq!(tlp_after, None, "expired PTO must not be re-armed while tlp_pending");
            assert!(rto_after.is_some_and(|d| d > pto_dl));

            let pkts = drain_tx(&mut srv, pto_dl);
            assert_eq!(pkts.len(), 1, "expected 1 TLP tail probe at ~2*SRTT");
            let probe = wire::parse_unchecked(server_to_client_ip(), &pkts[0].1).unwrap();
            assert_eq!(probe.header.sequence, starts[3]);
            assert_eq!(probe.payload.len(), usize::from(mss));
            assert_eq!(srv.loss_counters().loss_probes, 1);
            assert_eq!(srv.loss_counters().timeouts, 0);
            assert_eq!(srv.fast_path_exits()[FastPathExitReason::PtoPromotion.index()], 1);
        }
    }

    #[test]
    fn batch_inject_1024_flights_preserves_rack_invariants() {
        let mut srv_cfg = cubic_hystart_server_cfg(true);
        srv_cfg.connection.nagle = false;
        srv_cfg.connection.send_capacity = 1024 * 1024;
        srv_cfg.connection.send_capacity_max = 1024 * 1024;
        srv_cfg.max_buffer_bytes = 16 * 1024 * 1024;
        let mut cli_cfg = fast_path_endpoint_config(true, false);
        cli_cfg.connection.receive_capacity = 1024 * 1024;
        cli_cfg.connection.receive_capacity_max = 1024 * 1024;

        let (_c, mut srv, _cid, sid, now) = establish_pair_with_cfg(cli_cfg, srv_cfg);
        let slot = sid.index() as u32;
        srv.fast_path_set_egress(sid, 1, 1480);
        assert_eq!(srv.fast_path_active_count(), 1);

        // 1,024 * 12 = 12,288 bytes fits cleanly within IW10 (14,480 bytes) with Nagle disabled,
        // exercising a full 1,024-flight batch injection into cold `SendBuffer`/`Rack`.
        let mut t = now + 2_000;
        let mut hdr_out = [0u8; 32];
        let count = usize::from(FAST_PATH_MAX_PIPE_FLIGHT);
        let payload = [0x42u8; 12];
        let mut starts = Vec::with_capacity(count);
        let mut ends = Vec::with_capacity(count);
        let mut instants = Vec::with_capacity(count);
        for i in 0..count {
            t += 1;
            match srv.fast_path_tx_reply_pipelined(
                slot,
                t as u32,
                (t / 1000) as u32,
                payload.len() as u16,
                0,
                0,
                &mut hdr_out,
            ) {
                FastPathPipeTxOutcome::Fast { seq_start, seq_end, .. } => {
                    starts.push(seq_start);
                    ends.push(seq_end);
                    instants.push(t);
                }
                other => panic!("pipelined TX failed at flight {i}/{count}: {other:?}"),
            }
        }
        let slices: Vec<FastPathFlightSlice<'_>> = (0..count)
            .map(|i| FastPathFlightSlice {
                seq_start: starts[i],
                seq_end: ends[i],
                payload: &payload,
                tx_instant: instants[i],
                seg_mss: 0,
            })
            .collect();
        srv.fast_path_note_next_exit_reason(slot, FastPathExitReason::TxFallback);
        assert!(srv.fast_path_inject_flights(slot, &slices));
        assert_eq!(srv.fast_path_active_count(), 0);
        let st = srv.fast_path_conn_state(sid).unwrap();
        assert!(!st.fast_ok);
        assert_eq!(st.last_exit_reason, Some(FastPathExitReason::TxFallback));
        let ti = srv.transport_info(sid).unwrap();
        assert_eq!(ti.unacked, count as u32);
        assert!(ti.ledger_valid);
    }

    #[test]
    fn exit_and_graduate_reject_accounting_invariant() {
        let (_c, mut srv, _cid, sid, now) = establish_pair(true, false);

        // 1. Graduate -> active=1, graduations=1.
        srv.fast_path_set_egress(sid, 1, 1480);
        assert_eq!(srv.fast_path_active_count(), 1);
        assert_eq!(srv.fast_path_graduations(), 1);
        let st1 = srv.fast_path_conn_state(sid).unwrap();
        assert!(st1.fast_ok);
        assert_eq!(st1.graduations, 1);
        assert_eq!(st1.exits, 0);

        // 2. Egress invalidation exit -> active=0, exits[EgressInvalidated]=1.
        srv.fast_path_invalidate_all();
        assert_eq!(srv.fast_path_active_count(), 0);
        assert_eq!(srv.fast_path_exits()[FastPathExitReason::EgressInvalidated.index()], 1);
        let st2 = srv.fast_path_conn_state(sid).unwrap();
        assert!(!st2.fast_ok);
        assert_eq!(st2.exits, 1);
        assert_eq!(st2.last_exit_reason, Some(FastPathExitReason::EgressInvalidated));

        // 3. Re-graduate then exit via EndpointColdControl (write into cold Endpoint).
        srv.fast_path_set_egress(sid, 1, 1480);
        assert_eq!(srv.fast_path_active_count(), 1);
        srv.write(sid, b"cold-write").unwrap();
        assert_eq!(srv.fast_path_active_count(), 0);
        assert_eq!(srv.fast_path_exits()[FastPathExitReason::EndpointColdControl.index()], 1);

        // 4. Attempting idle graduation while unsent data is queued records SendOrFlightIneligible.
        let reject = srv.fast_path_diagnose_graduate_reject(sid, 16, 1460, 16 * 1460, true);
        assert_eq!(reject, FastPathGraduateRejectReason::SendOrFlightIneligible);
        srv.fast_path_record_graduate_reject(sid, reject);
        assert!(srv.fast_path_graduate_rejects()[FastPathGraduateRejectReason::SendOrFlightIneligible.index()] >= 1);
        assert_eq!(
            srv.fast_path_conn_state(sid).unwrap().last_graduate_reject,
            Some(FastPathGraduateRejectReason::SendOrFlightIneligible)
        );

        // 5. Re-graduate after draining & close -> ConnectionClosed exit.
        let _ = drain_tx(&mut srv, now + 5_000);
        srv.abort(sid).unwrap();
        assert_eq!(
            srv.fast_path_graduations(),
            srv.fast_path_active_count() as u64 + srv.fast_path_exits().iter().sum::<u64>()
        );
    }

    fn drain_tx_sized(ep: &mut Endpoint, now: Instant, buf_len: usize) -> Vec<(IpMetadata, Vec<u8>)> {
        let mut out = Vec::new();
        let mut buf = vec![0u8; buf_len];
        for _ in 0..128 {
            let polled = ep.poll_transmit(now, &mut buf, 16).unwrap();
            if let Some(pkt) = polled.packet {
                out.push((pkt.ip, buf[..pkt.len].to_vec()));
            }
            if !polled.more_work {
                break;
            }
        }
        out
    }

    /// Grow a graduated fast-path connection's `cwnd` organically via slow-start
    /// GSO rounds until `cwnd >= target_cwnd`, returning the updated `(t, c_ts)`.
    #[allow(clippy::too_many_arguments)]
    fn grow_fast_cwnd_to(
        srv: &mut Endpoint,
        slot: u32,
        key: FastPathDemuxKey,
        c_seq: u32,
        peer_wnd_wire: u16,
        has_ts: bool,
        mut c_ts: u32,
        mut t: Instant,
        target_cwnd: u32,
    ) -> (Instant, u32) {
        let mut hdr = [0u8; 32];
        for _ in 0..64 {
            let lim = srv.fast_path_tx_limits(slot, t).unwrap();
            if lim.cwnd >= target_cwnd {
                return (t, c_ts);
            }
            let mss = u32::from(lim.mss);
            let max_ip_payload = u32::from(u16::MAX) - 20 - if has_ts { 32 } else { 20 };
            let max_gso = (max_ip_payload / mss) * mss;
            let mut rem = lim.cwnd.min(lim.snd_wnd).min(lim.send_capacity);
            let mut sent_ranges = Vec::new();
            while rem >= mss {
                let len = if rem >= mss * 2 {
                    rem.min(max_gso)
                } else {
                    mss
                };
                let is_gso = len > mss;
                let prep = srv
                    .fast_path_tx_multi_prepare_pipelined(
                        slot,
                        t,
                        t as u32,
                        (t / 1000) as u32,
                        len,
                        lim.mss,
                        rem == len,
                        is_gso,
                        rem.saturating_sub(len).max(mss),
                        0,
                        0,
                        &mut hdr,
                    )
                    .unwrap();
                let FastPathPipeTxOutcome::Fast {
                    seq_start,
                    seq_end,
                    ..
                } = srv.fast_path_tx_multi_commit_pipelined(prep)
                else {
                    panic!("expected fast tx");
                };
                sent_ranges.push((seq_start, seq_end));
                rem -= len;
            }
            // Acknowledge per wire segment across each sent flight so ABC / NewReno /
            // CUBIC slow start doubles cwnd each RTT cleanly without tripping RTO.
            t += 100;
            c_ts = c_ts.wrapping_add(1);
            for (f_start, f_end) in sent_ranges {
                let mut pos = f_start;
                while pos != f_end {
                    let step = f_end.wrapping_sub(pos).min(mss);
                    pos = pos.wrapping_add(step);
                    let ack = build_client_segment(
                        c_seq,
                        pos,
                        ACK,
                        peer_wnd_wire,
                        has_ts.then_some((c_ts, 0)),
                        &[],
                    );
                    let out = srv.fast_path_rx_accept_pipelined(slot, t as u32, key, &ack);
                    assert!(
                        matches!(out, FastPathPipeRxOutcome::FastPureAck { .. }),
                        "expected fast pure ack during cwnd ramp, got {out:?}"
                    );
                }
            }
        }
        panic!("failed to ramp cwnd to {target_cwnd}");
    }

    #[test]
    fn gso_one_flight_per_super_segment_accounting_and_pto() {
        let mut client_cfg = fast_path_endpoint_config(true, false);
        client_cfg.connection.receive_capacity = 4 * 1024 * 1024;
        client_cfg.connection.send_capacity = 4 * 1024 * 1024;
        client_cfg.max_buffer_bytes = 32 * 1024 * 1024;

        let mut srv_cfg = fast_path_endpoint_config(true, true);
        srv_cfg.connection.congestion_algorithm = crate::CongestionAlgorithm::Cubic;
        srv_cfg.connection.cubic_hystart = false;
        srv_cfg.connection.initial_window = crate::InitialWindow::Iw10;
        srv_cfg.connection.receive_capacity = 4 * 1024 * 1024;
        srv_cfg.connection.send_capacity = 4 * 1024 * 1024;
        srv_cfg.max_buffer_bytes = 32 * 1024 * 1024;

        let (_c, mut srv, _cid, sid, now) = establish_pair_with_cfg(client_cfg, srv_cfg);
        let slot = sid.index() as u32;
        let key = server_key();
        srv.fast_path_set_max_flight_payload(u16::MAX);
        srv.fast_path_set_egress(sid, 1, 1480);
        assert!(srv.fast_path_slot_hot(slot).unwrap().fast_ok());

        let c_seq = srv.fast_path_slot_hot(slot).unwrap().rcv_nxt;
        let peer_wnd = srv.fast_path_slot_hot(slot).unwrap().peer_wnd_wire;
        let mss = srv.fast_path_slot_hot(slot).unwrap().mss;
        assert_eq!(mss, 1448);

        // Ramp cwnd above 3 MiB so we can place > 40 x 64 KiB GSO super-segments
        // (~2.5+ MiB, > 1,700 wire segments) in flight simultaneously.
        let (mut t, mut c_ts) = grow_fast_cwnd_to(
            &mut srv,
            slot,
            key,
            c_seq,
            peer_wnd,
            true,
            100,
            now + 5_000,
            3 * 1024 * 1024,
        );

        // 1. Single 44-segment GSO super-segment (63,712 B) from idle MUST take
        //    EXACTLY 1 logical flight slot (not 44!), enter PIPE_SLOT_CC_ACTIVE,
        //    track 44 wire segments, and compute multi-packet PTO (2*SRTT + margin).
        let gso_segs: u16 = 44;
        let gso_len = u32::from(gso_segs) * u32::from(mss);
        let mut hdr = [0u8; 32];
        let prep1 = srv
            .fast_path_tx_multi_prepare_pipelined(
                slot,
                t,
                t as u32,
                (t / 1000) as u32,
                gso_len,
                mss,
                false,
                true,
                0,
                0,
                0,
                &mut hdr,
            )
            .expect("64 KiB GSO prepare must succeed");
        assert_eq!(prep1.seg_count, gso_segs);
        assert_eq!(prep1.in_flight_segs, 1, "64 KiB GSO must charge 1 flight slot, not 44");
        // Hardware GSO header checksum field must be zeroed.
        assert_eq!(&hdr[16..18], &[0, 0]);
        let FastPathPipeTxOutcome::Fast {
            in_flight_segs,
            seq_end: f1_end,
            ..
        } = srv.fast_path_tx_multi_commit_pipelined(prep1)
        else {
            panic!("expected fast GSO commit");
        };
        assert_eq!(in_flight_segs, 1);
        assert_eq!(srv.fast_path_cold_meta[slot as usize].pipe_flights.len(), 1);
        assert_eq!(srv.fast_path_cold_meta[slot as usize].in_flight_wire_segs, 44);
        assert!(pipe_slot_cc_active(srv.fast_path_slot_hot(slot).unwrap()));

        // Multi-packet PTO: 1 logical GSO with 44 full-MSS wire segments uses
        // 2*SRTT + tlp_timer_margin_us (NOT single-packet 2*SRTT + peer_max_ack_delay_us!).
        let srtt_us = u64::from(srv.fast_path_slot_hot(slot).unwrap().srtt_ticks);
        let expected_multi_pto =
            (srtt_us * 2 + srv.config.connection.tlp_timer_margin_us) as u32;
        assert_eq!(srv.fast_path_effective_pto_us(slot), expected_multi_pto);

        // 2. Stack 39 more 44-segment GSO flights (40 logical flights = 1,760 wire segments > 1024!).
        let mut last_end = f1_end;
        for k in 2..=40u16 {
            let prep = srv
                .fast_path_tx_multi_prepare_pipelined(
                    slot,
                    t,
                    t as u32,
                    (t / 1000) as u32,
                    gso_len,
                    mss,
                    k == 40,
                    true,
                    0,
                    0,
                    0,
                    &mut hdr,
                )
                .expect("40th 64 KiB GSO must fit easily in 1024 logical flight slots");
            assert_eq!(prep.in_flight_segs, k);
            let FastPathPipeTxOutcome::Fast {
                in_flight_segs,
                seq_end,
                ..
            } = srv.fast_path_tx_multi_commit_pipelined(prep)
            else {
                panic!("expected fast GSO commit #{k}");
            };
            assert_eq!(in_flight_segs, k);
            last_end = seq_end;
        }
        assert_eq!(srv.fast_path_cold_meta[slot as usize].pipe_flights.len(), 40);
        assert_eq!(
            srv.fast_path_cold_meta[slot as usize].in_flight_wire_segs,
            40 * u32::from(gso_segs)
        );
        // IPv4 total-length boundary (`20 + 32 (TS) + total_len <= 65_535`):
        // `65_483` B prepares cleanly (tot_len = 65_535), while `65_484` B overflows
        // 16-bit IPv4 `tot_len` and MUST be rejected with `PayloadLenInvalid`.
        let max_ts_ok = srv
            .fast_path_tx_multi_prepare_pipelined(
                slot,
                t,
                t as u32,
                (t / 1000) as u32,
                65_483,
                mss,
                false,
                true,
                0,
                0,
                0,
                &mut hdr,
            )
            .expect("65_483 B GSO with 32 B TCP header fits exact 65_535 B IPv4 tot_len");
        assert_eq!(max_ts_ok.total_len, 65_483);
        assert_eq!(max_ts_ok.seg_count, 65_483u32.div_ceil(u32::from(mss)) as u16);
        assert_eq!(
            srv.fast_path_tx_multi_prepare_pipelined(
                slot,
                t,
                t as u32,
                (t / 1000) as u32,
                65_484,
                mss,
                false,
                true,
                0,
                0,
                0,
                &mut hdr,
            ),
            Err(FastPathTxFallbackReason::PayloadLenInvalid)
        );
        // Oversized GSO (> u16::MAX) must also be rejected cleanly with PayloadLenInvalid.
        assert_eq!(
            srv.fast_path_tx_multi_prepare_pipelined(
                slot,
                t,
                t as u32,
                (t / 1000) as u32,
                u32::from(u16::MAX) + 1,
                mss,
                false,
                true,
                0,
                0,
                0,
                &mut hdr,
            ),
            Err(FastPathTxFallbackReason::PayloadLenInvalid)
        );

        // 3. Cumulative ACK retires all 40 logical GSO flights (1,760 wire segments).
        t += 120;
        let ack_all = build_client_segment(
            c_seq,
            last_end,
            ACK,
            peer_wnd,
            Some((c_ts, 0)),
            &[],
        );
        c_ts = c_ts.wrapping_add(1);
        let _ = c_ts;
        assert_eq!(
            srv.fast_path_rx_accept_pipelined(slot, t as u32, key, &ack_all),
            FastPathPipeRxOutcome::FastPureAck {
                slot,
                acked_to: last_end,
                acked_bytes: 40 * gso_len,
                acked_segs: 40 * u32::from(gso_segs),
                retired_flights: 40,
                partial_trimmed_bytes: 0,
                in_flight_segs: 0,
            }
        );
        assert_eq!(srv.fast_path_cold_meta[slot as usize].in_flight_wire_segs, 0);
        // Drained back to idle -> PIPE_SLOT_CC_ACTIVE cleared for 1-CL single-flight small RPCs.
        assert!(!pipe_slot_cc_active(srv.fast_path_slot_hot(slot).unwrap()));
    }

    #[test]
    fn gso_partial_ack_splitting_parity_rtt_cubic_hystart_and_unaligned_fallback() {
        let mut client_cfg = fast_path_endpoint_config(true, false);
        client_cfg.connection.sack = true;
        client_cfg.connection.receive_capacity = 524_288;
        client_cfg.connection.send_capacity = 524_288;

        let (_cf, mut fast_srv, _cid_f, sid_f, now_f) =
            establish_pair_with_cfg(client_cfg.clone(), cubic_hystart_server_cfg(true));
        let (_cn, mut norm_srv, _cid_n, sid_n, now_n) =
            establish_pair_with_cfg(client_cfg, cubic_hystart_server_cfg(false));
        assert_eq!(now_f, now_n);

        let slot_f = sid_f.index() as u32;
        let key = server_key();
        fast_srv.fast_path_set_max_flight_payload(u16::MAX);
        fast_srv.fast_path_set_egress(sid_f, 1, 1480);
        assert!(fast_srv.fast_path_slot_hot(slot_f).unwrap().fast_ok());

        let mss = fast_srv.fast_path_slot_hot(slot_f).unwrap().mss;
        assert_eq!(mss, 1448);
        let c_seq_f = fast_srv.fast_path_slot_hot(slot_f).unwrap().rcv_nxt;
        let c_seq_n = norm_srv.slots[sid_n.index()]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_receive_next()
            .0;
        let peer_wnd = fast_srv.fast_path_slot_hot(slot_f).unwrap().peer_wnd_wire;

        // Enable reserved GSO on normal server so it emits identical super-segments into Rack.
        norm_srv
            .enable_output_reservations_with_gso(
                8,
                crate::GsoLimits {
                    max_bytes: usize::from(mss) * 8,
                    max_segments: 8,
                },
            )
            .unwrap();
        let gso_limits = crate::TransmitGroupLimits {
            max_bytes: usize::from(mss) * 8,
            max_segments: 8,
            allow_psh: true,
            allow_cwr: true,
            allow_options: true,
        };

        let t0 = now_f + 20_000;
        let mut c_ts = 500u32;
        let mut hdr = [0u8; 32];

        // Emit Flight 0 (6 x 1448 = 8,688 B) at t0 and Flight 1 (3 x 1448 + 500 = 4,844 B) at t1
        // on BOTH fast_srv and norm_srv (total 13,532 B <= IW10 = 14,480 B).
        let f0_len = u32::from(mss) * 6;
        let f1_len = u32::from(mss) * 3 + 500;
        let p0 = fast_srv
            .fast_path_tx_multi_prepare_pipelined(
                slot_f,
                t0,
                t0 as u32,
                (t0 / 1000) as u32,
                f0_len,
                mss,
                false,
                true,
                0,
                0,
                0,
                &mut hdr,
            )
            .unwrap();
        let FastPathPipeTxOutcome::Fast {
            seq_start: f0_start,
            in_flight_segs: infl0,
            ..
        } = fast_srv.fast_path_tx_multi_commit_pipelined(p0)
        else {
            panic!("expected fast GSO F0");
        };
        assert_eq!(infl0, 1);

        norm_srv.write(sid_n, &vec![0xAAu8; f0_len as usize]).unwrap();
        let mut scratch = vec![0u8; 2048];
        let (_polled, att0) = norm_srv
            .poll_reserved_transmit_for(t0, sid_n, &mut scratch, 16)
            .unwrap();
        let grp0 = norm_srv
            .prepare_transmit_group(att0.unwrap(), gso_limits)
            .unwrap()
            .unwrap();
        assert_eq!(norm_srv.transmit_group(grp0).unwrap().payload_len, f0_len as usize);
        assert_eq!(norm_srv.transmit_group(grp0).unwrap().segment_count, 6);
        assert!(norm_srv.accept_transmit_group(t0, grp0).unwrap());
        let n0_end = norm_srv.slots[sid_n.index()]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_pipe_state()
            .6
            .0;
        let n0_start = n0_end.wrapping_sub(f0_len);

        let t1 = t0 + 150;
        let p1 = fast_srv
            .fast_path_tx_multi_prepare_pipelined(
                slot_f,
                t1,
                t1 as u32,
                (t1 / 1000) as u32,
                f1_len,
                mss,
                true,
                true,
                0,
                0,
                0,
                &mut hdr,
            )
            .unwrap();
        let FastPathPipeTxOutcome::Fast {
            seq_end: f1_end,
            in_flight_segs: infl1,
            ..
        } = fast_srv.fast_path_tx_multi_commit_pipelined(p1)
        else {
            panic!("expected fast GSO F1");
        };
        assert_eq!(infl1, 2);
        assert_eq!(fast_srv.fast_path_cold_meta[slot_f as usize].in_flight_wire_segs, 10);
        // Short tail (500 B < mss) must set Minshall `snd_sml`!
        assert_eq!(fast_srv.fast_path_cold_meta[slot_f as usize].snd_sml, f1_end);

        norm_srv.write(sid_n, &vec![0xBBu8; f1_len as usize]).unwrap();
        let (_polled, att1) = norm_srv
            .poll_reserved_transmit_for(t1, sid_n, &mut scratch, 16)
            .unwrap();
        let grp1 = norm_srv
            .prepare_transmit_group(att1.unwrap(), gso_limits)
            .unwrap()
            .unwrap();
        assert_eq!(norm_srv.transmit_group(grp1).unwrap().payload_len, f1_len as usize);
        assert_eq!(norm_srv.transmit_group(grp1).unwrap().segment_count, 4);
        assert!(norm_srv.accept_transmit_group(t1, grp1).unwrap());
        let n1_end = norm_srv.slots[sid_n.index()]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_pipe_state()
            .6
            .0;

        // 1. Partial ACK covering first 2 segments of F0 at t0 + 500 -> RTT = 500 us!
        let ack1_t = t0 + 500;
        let step1 = u32::from(mss) * 2;
        let pkt_f1 = build_client_segment(
            c_seq_f,
            f0_start.wrapping_add(step1),
            ACK,
            peer_wnd,
            Some((c_ts, 0)),
            &[],
        );
        let pkt_n1 = build_client_segment(
            c_seq_n,
            n0_start.wrapping_add(step1),
            ACK,
            peer_wnd,
            Some((c_ts, 0)),
            &[],
        );
        c_ts = c_ts.wrapping_add(1);
        assert_eq!(
            fast_srv.fast_path_rx_accept_pipelined(slot_f, ack1_t as u32, key, &pkt_f1),
            FastPathPipeRxOutcome::FastPureAck {
                slot: slot_f,
                acked_to: f0_start.wrapping_add(step1),
                acked_bytes: step1,
                acked_segs: 2,
                retired_flights: 0,
                partial_trimmed_bytes: step1,
                in_flight_segs: 2,
            }
        );
        norm_srv.input(ack1_t, client_to_server_ip(), &pkt_n1).unwrap();
        assert_eq!(fast_srv.fast_path_cold_meta[slot_f as usize].in_flight_wire_segs, 8);
        assert_eq!(
            fast_srv.fast_path_cold_meta[slot_f as usize].pipe_flights[0].tx_instant,
            t0
        );
        assert_eq!(
            fast_srv.fast_path_cold_meta[slot_f as usize].pipe_flights[0].seg_mss,
            mss
        );
        assert_eq!(
            fast_srv.fast_path_cold_meta[slot_f as usize].pipe_flights[0].seg_count,
            4
        );
        // Bit-exact RTT, cwnd, and HyStart++ parity with normal TCP!
        assert_eq!(
            fast_srv.slots[sid_f.index()].as_ref().unwrap().connection.fast_path_test_rtt_state(),
            norm_srv.slots[sid_n.index()].as_ref().unwrap().connection.fast_path_test_rtt_state(),
            "partial GSO ACK #1 RTT mismatch vs normal TCP"
        );
        assert_eq!(
            fast_srv.slots[sid_f.index()].as_ref().unwrap().connection.fast_path_test_pipe_state().0,
            norm_srv.slots[sid_n.index()].as_ref().unwrap().connection.fast_path_test_pipe_state().0,
            "partial GSO ACK #1 cwnd mismatch vs normal TCP"
        );
        assert_eq!(
            fast_srv.slots[sid_f.index()].as_ref().unwrap().connection.fast_path_test_hystart_full().map(|h| (h.2, h.3, h.4, h.5, h.6)),
            norm_srv.slots[sid_n.index()].as_ref().unwrap().connection.fast_path_test_hystart_full().map(|h| (h.2, h.3, h.4, h.5, h.6)),
            "partial GSO ACK #1 HyStart++ state mismatch vs normal TCP"
        );

        // 2. Partial ACK retiring remaining 4 segs of F0 + first 3 full segs of F1,
        //    leaving ONLY the 500 B scalar tail of F1!
        let ack2_t = t1 + 600;
        let f_ack2 = f1_end.wrapping_sub(500);
        let n_ack2 = n1_end.wrapping_sub(500);
        let pkt_f2 = build_client_segment(c_seq_f, f_ack2, ACK, peer_wnd, Some((c_ts, 0)), &[]);
        let pkt_n2 = build_client_segment(c_seq_n, n_ack2, ACK, peer_wnd, Some((c_ts, 0)), &[]);
        c_ts = c_ts.wrapping_add(1);
        assert_eq!(
            fast_srv.fast_path_rx_accept_pipelined(slot_f, ack2_t as u32, key, &pkt_f2),
            FastPathPipeRxOutcome::FastPureAck {
                slot: slot_f,
                acked_to: f_ack2,
                acked_bytes: u32::from(mss) * 7,
                acked_segs: 7,
                retired_flights: 1,
                partial_trimmed_bytes: u32::from(mss) * 3,
                in_flight_segs: 1,
            }
        );
        norm_srv.input(ack2_t, client_to_server_ip(), &pkt_n2).unwrap();
        assert_eq!(fast_srv.fast_path_cold_meta[slot_f as usize].in_flight_wire_segs, 1);
        let tail_meta = fast_srv.fast_path_cold_meta[slot_f as usize].pipe_flights[0];
        assert_eq!(tail_meta.seg_count, 1);
        assert_eq!(tail_meta.seg_mss, 0, "1-seg remaining tail must demote cleanly to scalar");
        assert_eq!(tail_meta.tx_instant, t1);
        assert_eq!(
            fast_srv.slots[sid_f.index()].as_ref().unwrap().connection.fast_path_test_rtt_state(),
            norm_srv.slots[sid_n.index()].as_ref().unwrap().connection.fast_path_test_rtt_state(),
            "partial GSO ACK #2 RTT mismatch vs normal TCP"
        );
        assert_eq!(
            fast_srv.slots[sid_f.index()].as_ref().unwrap().connection.fast_path_test_pipe_state().0,
            norm_srv.slots[sid_n.index()].as_ref().unwrap().connection.fast_path_test_pipe_state().0,
            "partial GSO ACK #2 cwnd mismatch vs normal TCP"
        );

        // 3. Send another 3-segment GSO F2 and verify unaligned mid-segment partial ACK
        //    returns SlowPath(AckOutOfRange) with ZERO mutation, then cold handoff +
        //    cold input processes it cleanly!
        let t2 = ack2_t + 100;
        let f2_len = u32::from(mss) * 3;
        let p2 = fast_srv
            .fast_path_tx_multi_prepare_pipelined(
                slot_f,
                t2,
                t2 as u32,
                (t2 / 1000) as u32,
                f2_len,
                mss,
                true,
                true,
                0,
                0,
                0,
                &mut hdr,
            )
            .unwrap();
        let FastPathPipeTxOutcome::Fast {
            seq_start: f2_start,
            seq_end: f2_end,
            ..
        } = fast_srv.fast_path_tx_multi_commit_pipelined(p2)
        else {
            panic!("expected fast GSO F2");
        };
        // Unaligned ACK lands 300 B into F2's first segment (after retiring F1's 500 B tail).
        let unaligned_ack = f2_start.wrapping_add(300);
        let unaligned_pkt = build_client_segment(
            c_seq_f,
            unaligned_ack,
            ACK,
            peer_wnd,
            Some((c_ts, 0)),
            &[],
        );
        let una_before = fast_srv.fast_path_slot_hot(slot_f).unwrap().snd_una;
        assert_eq!(
            fast_srv.fast_path_rx_accept_pipelined(slot_f, (t2 + 200) as u32, key, &unaligned_pkt),
            FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::AckOutOfRange)
        );
        assert_eq!(
            fast_srv.fast_path_slot_hot(slot_f).unwrap().snd_una,
            una_before,
            "unaligned GSO partial ACK fallback must not mutate hot state"
        );
        // Hand off F1 tail (scalar) + F2 (3-seg GSO) to cold Rack and feed the unaligned ACK.
        let tail_payload = vec![0xBBu8; 500];
        let f2_payload = vec![0xCCu8; f2_len as usize];
        let slices = [
            FastPathFlightSlice {
                seq_start: f_ack2,
                seq_end: f1_end,
                payload: &tail_payload,
                tx_instant: t1,
                seg_mss: 0,
            },
            FastPathFlightSlice {
                seq_start: f2_start,
                seq_end: f2_end,
                payload: &f2_payload,
                tx_instant: t2,
                seg_mss: mss,
            },
        ];
        assert!(fast_srv.fast_path_inject_flights(slot_f, &slices));
        fast_srv
            .input(t2 + 200, client_to_server_ip(), &unaligned_pkt)
            .unwrap();
        #[cfg(debug_assertions)]
        fast_srv.slots[sid_f.index()]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_audit_rack();
        assert_eq!(
            fast_srv.slots[sid_f.index()]
                .as_ref()
                .unwrap()
                .connection
                .fast_path_test_pipe_state()
                .5
                .0,
            unaligned_ack
        );
    }

    #[test]
    fn jumbo_9000_mtu_scalar_and_gso_tx_ack_rack_handoff_and_regraduation() {
        let mut client_cfg = fast_path_endpoint_config(true, false);
        client_cfg.connection.mss = 8960;
        client_cfg.connection.receive_capacity = 2 * 1024 * 1024;
        client_cfg.connection.send_capacity = 2 * 1024 * 1024;
        client_cfg.max_buffer_bytes = 16 * 1024 * 1024;

        let mut srv_cfg = fast_path_endpoint_config(true, true);
        srv_cfg.connection.mss = 8960;
        srv_cfg.connection.initial_window = crate::InitialWindow::Iw10;
        srv_cfg.connection.receive_capacity = 2 * 1024 * 1024;
        srv_cfg.connection.send_capacity = 2 * 1024 * 1024;
        srv_cfg.max_buffer_bytes = 16 * 1024 * 1024;

        let (_c, mut srv, _cid, sid, now) = establish_pair_with_cfg(client_cfg, srv_cfg);
        let slot = sid.index() as u32;
        let key = server_key();
        let path_mtu_payload: u16 = 8980; // 9000 MTU - 20 B IPv4 header
        let mut t = now + 5_000;
        let mut c_ts = 200u32;

        // 1. Regression check: cold 2000 B jumbo scalar flight is rejected by 1460 limit
        //    and accepted by u16::MAX limit identically across pre-checks & graduation.
        srv.write(sid, &[0x55u8; 2000]).unwrap();
        let sent2k = drain_tx_sized(&mut srv, t, 16_384);
        assert_eq!(sent2k.len(), 1);
        let pkt2k = wire::parse_unchecked(sent2k[0].0, &sent2k[0].1).unwrap();
        assert_eq!(pkt2k.payload.len(), 2000);
        assert!(!srv.fast_path_candidate_with_flights_quick(sid, 16, 65_536));
        assert!(!srv.fast_path_candidate_with_flights_bounded_quick(sid, 16, 1460, 65_536));
        let mut extracted = [FastPathExtractedFlight::default(); 16];
        let mut pbuf = vec![0u8; 131_072];
        assert_eq!(
            srv.fast_path_graduate_with_cold_flights(
                sid,
                1,
                path_mtu_payload,
                1460,
                &mut extracted,
                &mut pbuf,
            ),
            None
        );
        assert!(srv.fast_path_candidate_with_flights_bounded_quick(sid, 16, u16::MAX, 65_536));

        // Drain the 2000 B flight, then graduate idle with u16::MAX limit.
        let c_seq = srv.slots[sid.index()]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_receive_next()
            .0;
        t += 100;
        let ack2k = build_client_segment(
            c_seq,
            pkt2k.header.sequence.wrapping_add(2000),
            ACK,
            32_768,
            Some((c_ts, 0)),
            &[],
        );
        c_ts = c_ts.wrapping_add(1);
        srv.input(t, client_to_server_ip(), &ack2k).unwrap();

        srv.fast_path_set_max_flight_payload(u16::MAX);
        assert!(srv.fast_path_candidate_quick(sid));
        srv.fast_path_set_egress(sid, 1, path_mtu_payload);
        let hot = *srv.fast_path_slot_hot(slot).unwrap();
        assert!(hot.fast_ok());
        assert_eq!(hot.mss, 8948, "9000 MTU with RFC 7323 TS must yield 8948 B eff_mss");

        let peer_wnd = hot.peer_wnd_wire;
        let mss = hot.mss;

        // 2. Jumbo 8948 B single-segment scalar TX via fast_path_tx_multi_prepare_pipelined
        //    (is_gso=false, seg_count=1) + exact wire checksum validation + full ACK retirement.
        t += 100;
        let mut hdr = [0u8; 32];
        let jumbo_payload = vec![0x7Au8; usize::from(mss)];
        let prep_scalar = srv
            .fast_path_tx_multi_prepare_pipelined(
                slot,
                t,
                t as u32,
                (t / 1000) as u32,
                u32::from(mss),
                mss,
                true,
                false,
                0,
                0,
                0,
                &mut hdr,
            )
            .expect("8948 B jumbo scalar TX must succeed");
        assert_eq!(prep_scalar.seg_count, 1);
        assert_eq!(prep_scalar.in_flight_segs, 1);
        let wire_seg = finalize_partial_tcp_checksum(&hdr[..32], &jumbo_payload);
        let parsed = wire::parse(server_to_client_ip(), &wire_seg).unwrap();
        assert_eq!(parsed.payload.len(), 8948);
        let FastPathPipeTxOutcome::Fast {
            seq_end: scalar_end,
            in_flight_segs,
            ..
        } = srv.fast_path_tx_multi_commit_pipelined(prep_scalar)
        else {
            panic!("expected fast jumbo scalar commit");
        };
        assert_eq!(in_flight_segs, 1);

        t += 100;
        let ack_scalar = build_client_segment(
            c_seq,
            scalar_end,
            ACK,
            peer_wnd,
            Some((c_ts, 0)),
            &[],
        );
        c_ts = c_ts.wrapping_add(1);
        assert_eq!(
            srv.fast_path_rx_accept_pipelined(slot, t as u32, key, &ack_scalar),
            FastPathPipeRxOutcome::FastPureAck {
                slot,
                acked_to: scalar_end,
                acked_bytes: u32::from(mss),
                acked_segs: 1,
                retired_flights: 1,
                partial_trimmed_bytes: 0,
                in_flight_segs: 0,
            }
        );

        // 3. Grow cwnd organically above 128 KiB (IW10 at 8948 B MSS starts at 2*MSS = 17,896 B),
        //    then exercise jumbo 9000 MTU GSO (7 x 8948 = 62,636 B) TX -> partial ACK (3 x 8948) ->
        //    cold handoff to Rack (1:1 super-segment!) -> cold->fast re-graduation with u16::MAX!
        (t, c_ts) = grow_fast_cwnd_to(
            &mut srv,
            slot,
            key,
            c_seq,
            peer_wnd,
            true,
            c_ts,
            t + 100,
            128 * 1024,
        );
        t += 100;
        let gso_tx_t = t;
        let gso_total = 7 * u32::from(mss); // 62,636 B <= 65,535 B
        let prep_gso = srv
            .fast_path_tx_multi_prepare_pipelined(
                slot,
                gso_tx_t,
                gso_tx_t as u32,
                (gso_tx_t / 1000) as u32,
                gso_total,
                mss,
                true,
                true,
                0,
                0,
                0,
                &mut hdr,
            )
            .expect("7 x 8948 B jumbo GSO must prepare");
        assert_eq!(prep_gso.seg_count, 7);
        assert_eq!(prep_gso.in_flight_segs, 1);
        let FastPathPipeTxOutcome::Fast {
            seq_start: gso_start,
            seq_end: gso_end,
            ..
        } = srv.fast_path_tx_multi_commit_pipelined(prep_gso)
        else {
            panic!("expected fast jumbo GSO commit");
        };
        assert_eq!(srv.fast_path_cold_meta[slot as usize].in_flight_wire_segs, 7);

        // Partial ACK first 3 jumbo segments (3 x 8948 = 26,844 B), leaving 4 x 8948 = 35,792 B.
        t += 250;
        let partial_end = gso_start.wrapping_add(3 * u32::from(mss));
        let ack_partial = build_client_segment(
            c_seq,
            partial_end,
            ACK,
            peer_wnd,
            Some((c_ts, 0)),
            &[],
        );
        c_ts = c_ts.wrapping_add(1);
        assert_eq!(
            srv.fast_path_rx_accept_pipelined(slot, t as u32, key, &ack_partial),
            FastPathPipeRxOutcome::FastPureAck {
                slot,
                acked_to: partial_end,
                acked_bytes: 3 * u32::from(mss),
                acked_segs: 3,
                retired_flights: 0,
                partial_trimmed_bytes: 3 * u32::from(mss),
                in_flight_segs: 1,
            }
        );

        // Cold handoff of surviving 4 x 8948 B GSO super-segment into Rack 1:1 (NOT exploded!).
        let rem_len = 4 * usize::from(mss);
        let rem_payload: Vec<u8> = (0..rem_len).map(|i| (i & 0xff) as u8).collect();
        let slice = [FastPathFlightSlice {
            seq_start: partial_end,
            seq_end: gso_end,
            payload: &rem_payload,
            tx_instant: gso_tx_t,
            seg_mss: mss,
        }];
        assert!(srv.fast_path_inject_flights(slot, &slice));
        assert!(!srv.fast_path_slot_hot(slot).unwrap().fast_ok());
        let (phys_len, logical_len, pipe_bytes, unacked_pkts) = srv.slots[sid.index()]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_rack_shape();
        assert_eq!(phys_len, 1, "4 x 8948 B GSO must import 1:1 into Rack without exploding");
        assert_eq!(logical_len, 4);
        assert_eq!(pipe_bytes, rem_len as u32);
        assert_eq!(unacked_pkts, 4);
        #[cfg(debug_assertions)]
        srv.slots[sid.index()]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_audit_rack();

        // Fixed-1460 caller MUST reject re-graduation of live 4 x 8948 B GSO flight,
        // while u16::MAX caller MUST accept identically and preserve exact seg_mss = 8948!
        assert!(!srv.fast_path_candidate_with_flights_quick(sid, 16, 131_072));
        assert!(!srv.fast_path_candidate_with_flights_bounded_quick(sid, 16, 1460, 131_072));
        assert_eq!(
            srv.fast_path_graduate_with_cold_flights(
                sid,
                1,
                path_mtu_payload,
                1460,
                &mut extracted,
                &mut pbuf,
            ),
            None
        );
        assert!(srv.fast_path_candidate_with_flights_bounded_quick(sid, 16, u16::MAX, 131_072));
        let count = srv
            .fast_path_graduate_with_cold_flights(
                sid,
                1,
                path_mtu_payload,
                u16::MAX,
                &mut extracted,
                &mut pbuf,
            )
            .expect("u16::MAX caller must re-graduate live 4 x 8948 B GSO flight");
        assert_eq!(count, 1);
        assert_eq!(extracted[0].seq_start, partial_end);
        assert_eq!(extracted[0].seq_end, gso_end);
        assert_eq!(extracted[0].tx_instant, gso_tx_t);
        assert_eq!(extracted[0].payload_len, rem_len as u16);
        assert_eq!(extracted[0].seg_mss, mss);
        assert_eq!(&pbuf[..rem_len], &rem_payload[..]);
        assert!(srv.fast_path_slot_hot(slot).unwrap().fast_ok());
        assert_eq!(srv.fast_path_cold_meta[slot as usize].pipe_flights.len(), 1);
        assert_eq!(srv.fast_path_cold_meta[slot as usize].in_flight_wire_segs, 4);

        // Final ACK on fast path drains all 4 remaining jumbo GSO segments cleanly.
        t += 200;
        let ack_done = build_client_segment(c_seq, gso_end, ACK, peer_wnd, Some((c_ts, 0)), &[]);
        assert_eq!(
            srv.fast_path_rx_accept_pipelined(slot, t as u32, key, &ack_done),
            FastPathPipeRxOutcome::FastPureAck {
                slot,
                acked_to: gso_end,
                acked_bytes: rem_len as u32,
                acked_segs: 4,
                retired_flights: 1,
                partial_trimmed_bytes: 0,
                in_flight_segs: 0,
            }
        );
    }

    #[test]
    fn large_bdp_4mib_and_16mib_graduation_and_sustained_fast_path() {
        let win_16m: usize = 16 * 1024 * 1024;
        let mut client_cfg = fast_path_endpoint_config(true, false);
        client_cfg.connection.mss = 8960;
        client_cfg.connection.receive_capacity = win_16m;
        client_cfg.connection.send_capacity = win_16m;
        client_cfg.max_buffer_bytes = 64 * 1024 * 1024;

        let mut srv_cfg = fast_path_endpoint_config(true, true);
        srv_cfg.connection.mss = 8960;
        srv_cfg.connection.congestion_algorithm = crate::CongestionAlgorithm::Cubic;
        srv_cfg.connection.cubic_hystart = false;
        srv_cfg.connection.initial_window = crate::InitialWindow::Iw10;
        srv_cfg.connection.receive_capacity = win_16m;
        srv_cfg.connection.send_capacity = win_16m;
        srv_cfg.max_buffer_bytes = 64 * 1024 * 1024;

        let (_c, mut srv, _cid, sid, now) = establish_pair_with_cfg(client_cfg, srv_cfg);
        let slot = sid.index() as u32;
        let key = server_key();
        let path_mtu_payload: u16 = 8980;

        // Start with u16::MAX idle limit and ramp cwnd organically past 4 MiB, then 16 MiB!
        srv.fast_path_set_max_flight_payload(u16::MAX);
        srv.fast_path_set_egress(sid, 1, path_mtu_payload);
        assert!(srv.fast_path_slot_hot(slot).unwrap().fast_ok());

        let c_seq = srv.fast_path_slot_hot(slot).unwrap().rcv_nxt;
        let peer_wnd = srv.fast_path_slot_hot(slot).unwrap().peer_wnd_wire;
        let mss = srv.fast_path_slot_hot(slot).unwrap().mss;
        assert_eq!(mss, 8948);

        // Ramp cwnd above 5 MiB (> 4 MiB BDP).
        let (mut t, mut c_ts) = grow_fast_cwnd_to(
            &mut srv,
            slot,
            key,
            c_seq,
            peer_wnd,
            true,
            10,
            now + 5_000,
            5 * 1024 * 1024,
        );

        // Sync to cold and verify graduation gates at > 4 MiB effective send window:
        // - 1460 limit MUST reject with WindowExceedsFastCap;
        // - u16::MAX limit MUST accept identically across idle quick, bounded quick, and graduation!
        assert!(srv.fast_path_invalidate_slot(slot).is_some());
        assert!(!srv.fast_path_candidate_bounded_quick(sid, 1460));
        assert!(!srv.fast_path_candidate_with_flights_quick(sid, 1024, 4 * 1024 * 1024));
        assert_eq!(
            srv.fast_path_diagnose_graduate_reject(sid, 1024, 1460, 4 * 1024 * 1024, true),
            FastPathGraduateRejectReason::WindowExceedsFastCap
        );
        assert!(srv.fast_path_candidate_bounded_quick(sid, u16::MAX));
        assert!(srv.fast_path_candidate_with_flights_bounded_quick(
            sid,
            1024,
            u16::MAX,
            16 * 1024 * 1024,
        ));
        let mut extracted = [FastPathExtractedFlight::default(); 8];
        let mut pbuf = vec![0u8; 4096];
        assert_eq!(
            srv.fast_path_graduate_with_cold_flights(
                sid,
                1,
                path_mtu_payload,
                1460,
                &mut extracted,
                &mut pbuf,
            ),
            None
        );
        assert_eq!(
            srv.fast_path_graduate_with_cold_flights(
                sid,
                1,
                path_mtu_payload,
                u16::MAX,
                &mut extracted,
                &mut pbuf,
            ),
            Some(0)
        );
        assert!(srv.fast_path_slot_hot(slot).unwrap().fast_ok());

        // Ramp cwnd all the way to >= 16 MiB effective window!
        (t, c_ts) = grow_fast_cwnd_to(
            &mut srv,
            slot,
            key,
            c_seq,
            peer_wnd,
            true,
            c_ts,
            t + 50,
            win_16m as u32,
        );
        // Re-verify cold->fast re-graduation at full 16 MiB effective window!
        assert!(srv.fast_path_invalidate_slot(slot).is_some());
        assert!(!srv.fast_path_candidate_bounded_quick(sid, 1460));
        assert!(srv.fast_path_candidate_bounded_quick(sid, u16::MAX));
        assert!(srv.fast_path_candidate_with_flights_bounded_quick(
            sid,
            1024,
            u16::MAX,
            win_16m as u32,
        ));
        srv.fast_path_set_egress(sid, 1, path_mtu_payload);
        assert!(srv.fast_path_slot_hot(slot).unwrap().fast_ok());

        // Sustained fast-path operation at > 10 MiB simultaneously in flight:
        // 180 x (7 x 8948 = 62,636 B) = 11,274,480 B (~10.75 MiB) in only 180 flight slots!
        let gso_len = 7 * u32::from(mss);
        let mut hdr = [0u8; 32];
        let mut flight_ends = Vec::new();
        for i in 0..180u16 {
            let prep = srv
                .fast_path_tx_multi_prepare_pipelined(
                    slot,
                    t,
                    t as u32,
                    (t / 1000) as u32,
                    gso_len,
                    mss,
                    i == 179,
                    true,
                    0,
                    0,
                    0,
                    &mut hdr,
                )
                .expect("sustained 10.75 MiB BDP GSO flight must prepare");
            assert_eq!(prep.in_flight_segs, i + 1);
            let FastPathPipeTxOutcome::Fast { seq_end, .. } =
                srv.fast_path_tx_multi_commit_pipelined(prep)
            else {
                panic!("expected fast tx");
            };
            flight_ends.push(seq_end);
        }
        assert_eq!(srv.fast_path_slot_hot(slot).unwrap().flight_bytes(), 180 * gso_len);
        assert_eq!(srv.fast_path_cold_meta[slot as usize].pipe_flights.len(), 180);
        assert_eq!(srv.fast_path_cold_meta[slot as usize].in_flight_wire_segs, 180 * 7);

        // Rolling ACKs across the 180 flights + refilling 20 more flights stays on FAST_PATH_OK.
        t += 150;
        let ack_half = build_client_segment(
            c_seq,
            flight_ends[89],
            ACK,
            peer_wnd,
            Some((c_ts, 0)),
            &[],
        );
        c_ts = c_ts.wrapping_add(1);
        assert_eq!(
            srv.fast_path_rx_accept_pipelined(slot, t as u32, key, &ack_half),
            FastPathPipeRxOutcome::FastPureAck {
                slot,
                acked_to: flight_ends[89],
                acked_bytes: 90 * gso_len,
                acked_segs: 90 * 7,
                retired_flights: 90,
                partial_trimmed_bytes: 0,
                in_flight_segs: 90,
            }
        );
        for _ in 0..20 {
            let prep = srv
                .fast_path_tx_multi_prepare_pipelined(
                    slot,
                    t,
                    t as u32,
                    (t / 1000) as u32,
                    gso_len,
                    mss,
                    false,
                    true,
                    0,
                    0,
                    0,
                    &mut hdr,
                )
                .unwrap();
            let FastPathPipeTxOutcome::Fast { seq_end, .. } =
                srv.fast_path_tx_multi_commit_pipelined(prep)
            else {
                panic!("expected refill fast tx");
            };
            flight_ends.push(seq_end);
        }
        assert_eq!(srv.fast_path_cold_meta[slot as usize].pipe_flights.len(), 110);
        t += 150;
        let final_end = *flight_ends.last().unwrap();
        let ack_end = build_client_segment(c_seq, final_end, ACK, peer_wnd, Some((c_ts, 0)), &[]);
        assert_eq!(
            srv.fast_path_rx_accept_pipelined(slot, t as u32, key, &ack_end),
            FastPathPipeRxOutcome::FastPureAck {
                slot,
                acked_to: final_end,
                acked_bytes: 110 * gso_len,
                acked_segs: 110 * 7,
                retired_flights: 110,
                partial_trimmed_bytes: 0,
                in_flight_segs: 0,
            }
        );
        assert!(srv.fast_path_slot_hot(slot).unwrap().fast_ok());
    }

    #[test]
    fn debug_rack_audit_mixed_scalar_gso_and_partial_acked_gso_handoff() {
        let mut client_cfg = fast_path_endpoint_config(true, false);
        client_cfg.connection.sack = true;
        client_cfg.connection.receive_capacity = 524_288;
        client_cfg.connection.send_capacity = 524_288;

        let mut srv_cfg = cubic_hystart_server_cfg(true);
        srv_cfg.connection.cubic_hystart = false;

        let (_c, mut srv, _cid, sid, now) = establish_pair_with_cfg(client_cfg, srv_cfg);
        let slot = sid.index() as u32;
        let key = server_key();
        srv.fast_path_set_max_flight_payload(u16::MAX);
        srv.fast_path_set_egress(sid, 1, 1480);
        assert!(srv.fast_path_slot_hot(slot).unwrap().fast_ok());

        let c_seq = srv.fast_path_slot_hot(slot).unwrap().rcv_nxt;
        let peer_wnd = srv.fast_path_slot_hot(slot).unwrap().peer_wnd_wire;
        let mss = srv.fast_path_slot_hot(slot).unwrap().mss;
        assert_eq!(mss, 1448);

        // Ramp cwnd above 64 KiB so all mixed flights fit comfortably in window.
        let (mut t, mut c_ts) = grow_fast_cwnd_to(
            &mut srv,
            slot,
            key,
            c_seq,
            peer_wnd,
            true,
            300,
            now + 5_000,
            65_536,
        );

        let mut hdr = [0u8; 32];
        // F0: GSO 6 x 1448 = 8,688 B at t0
        let t0 = t;
        let f0_len = 6 * u32::from(mss);
        let p0 = srv
            .fast_path_tx_multi_prepare_pipelined(
                slot, t0, t0 as u32, (t0 / 1000) as u32, f0_len, mss, false, true, 0, 0, 0, &mut hdr,
            )
            .unwrap();
        let FastPathPipeTxOutcome::Fast { seq_start: f0_s, seq_end: f0_e, .. } =
            srv.fast_path_tx_multi_commit_pipelined(p0)
        else {
            panic!("F0 commit failed");
        };

        // F1: short scalar 512 B at t1
        let t1 = t0 + 50;
        let f1_len = 512u32;
        let p1 = srv
            .fast_path_tx_multi_prepare_pipelined(
                slot, t1, t1 as u32, (t1 / 1000) as u32, f1_len, mss, false, false, 0, 0, 0, &mut hdr,
            )
            .unwrap();
        let FastPathPipeTxOutcome::Fast { seq_start: f1_s, seq_end: f1_e, .. } =
            srv.fast_path_tx_multi_commit_pipelined(p1)
        else {
            panic!("F1 commit failed");
        };

        // F2: GSO with short tail (3 x 1448 + 400 = 4,744 B) at t2
        let t2 = t1 + 50;
        let f2_len = 3 * u32::from(mss) + 400;
        let p2 = srv
            .fast_path_tx_multi_prepare_pipelined(
                slot, t2, t2 as u32, (t2 / 1000) as u32, f2_len, mss, false, true, 0, 0, 0, &mut hdr,
            )
            .unwrap();
        let FastPathPipeTxOutcome::Fast { seq_start: f2_s, seq_end: f2_e, .. } =
            srv.fast_path_tx_multi_commit_pipelined(p2)
        else {
            panic!("F2 commit failed");
        };

        // F3: full-MSS scalar 1448 B at t3
        let t3 = t2 + 50;
        let f3_len = u32::from(mss);
        let p3 = srv
            .fast_path_tx_multi_prepare_pipelined(
                slot, t3, t3 as u32, (t3 / 1000) as u32, f3_len, mss, true, false, 0, 0, 0, &mut hdr,
            )
            .unwrap();
        let FastPathPipeTxOutcome::Fast { seq_start: f3_s, seq_end: f3_e, .. } =
            srv.fast_path_tx_multi_commit_pipelined(p3)
        else {
            panic!("F3 commit failed");
        };

        // Partial ACK first 2 segments of F0 (leaving 4 x 1448 B of F0 + F1 + F2 + F3).
        t = t3 + 200;
        let f0_rem_s = f0_s.wrapping_add(2 * u32::from(mss));
        let ack_part = build_client_segment(c_seq, f0_rem_s, ACK, peer_wnd, Some((c_ts, 0)), &[]);
        c_ts = c_ts.wrapping_add(1);
        assert_eq!(
            srv.fast_path_rx_accept_pipelined(slot, t as u32, key, &ack_part),
            FastPathPipeRxOutcome::FastPureAck {
                slot,
                acked_to: f0_rem_s,
                acked_bytes: 2 * u32::from(mss),
                acked_segs: 2,
                retired_flights: 0,
                partial_trimmed_bytes: 2 * u32::from(mss),
                in_flight_segs: 4,
            }
        );

        // Hand off all 4 mixed flights (partial-ACKed GSO + scalar + short-tail GSO + scalar)
        // to cold Rack: triggers batch-boundary `Rack::verify()` under debug assertions!
        let buf0 = vec![0x10u8; 4 * usize::from(mss)];
        let buf1 = vec![0x20u8; f1_len as usize];
        let buf2 = vec![0x30u8; f2_len as usize];
        let buf3 = vec![0x40u8; f3_len as usize];
        let slices = [
            FastPathFlightSlice {
                seq_start: f0_rem_s,
                seq_end: f0_e,
                payload: &buf0,
                tx_instant: t0,
                seg_mss: mss,
            },
            FastPathFlightSlice {
                seq_start: f1_s,
                seq_end: f1_e,
                payload: &buf1,
                tx_instant: t1,
                seg_mss: 0,
            },
            FastPathFlightSlice {
                seq_start: f2_s,
                seq_end: f2_e,
                payload: &buf2,
                tx_instant: t2,
                seg_mss: mss,
            },
            FastPathFlightSlice {
                seq_start: f3_s,
                seq_end: f3_e,
                payload: &buf3,
                tx_instant: t3,
                seg_mss: 0,
            },
        ];
        assert!(srv.fast_path_inject_flights(slot, &slices));
        assert!(!srv.fast_path_slot_hot(slot).unwrap().fast_ok());

        let (phys_len, logical_len, pipe_bytes, unacked_pkts) = srv.slots[sid.index()]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_rack_shape();
        let expected_bytes = (buf0.len() + buf1.len() + buf2.len() + buf3.len()) as u32;
        assert_eq!(phys_len, 4, "mixed flights must import 1:1 into Rack without exploding");
        assert_eq!(logical_len, 4 + 1 + 4 + 1, "Rack must reserve exact 10 wire-segment slots");
        assert_eq!(pipe_bytes, expected_bytes);
        assert_eq!(unacked_pkts, 10);
        // Minshall `snd_sml` must point to F2's end (short 400 B tail of GSO!).
        assert_eq!(
            srv.slots[sid.index()]
                .as_ref()
                .unwrap()
                .connection
                .fast_path_test_snd_sml(),
            Seq(f2_e)
        );
        #[cfg(debug_assertions)]
        srv.slots[sid.index()]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_audit_rack();

        // Feed a SACK touching the middle of F2's GSO super-segment + final cumulative ACK
        // on cold TCP to prove super_extra splits and Rack audit stay clean post-handoff!
        t += 100;
        let sack_hdr = Header {
            source_port: CLIENT_PORT,
            destination_port: SERVER_PORT,
            sequence: c_seq,
            acknowledgment: f0_rem_s,
            flags: ACK,
            window: peer_wnd,
            urgent_pointer: 0,
        };
        let mut opts_buf = [0u8; 40];
        let opt_len = wire::write_options(
            &Options {
                timestamps: Some((c_ts, 0)),
                sack_blocks: [
                    Some((
                        f2_s.wrapping_add(u32::from(mss)),
                        f2_s.wrapping_add(2 * u32::from(mss)),
                    )),
                    None,
                    None,
                    None,
                ],
                ..Options::default()
            },
            &mut opts_buf,
        );
        c_ts = c_ts.wrapping_add(1);
        let mut sack_seg = vec![0u8; 20 + opt_len];
        let n = wire::encode(
            client_to_server_ip(),
            sack_hdr,
            &opts_buf[..opt_len],
            &[],
            &mut sack_seg,
        )
        .unwrap();
        sack_seg.truncate(n);
        srv.input(t, client_to_server_ip(), &sack_seg).unwrap();
        #[cfg(debug_assertions)]
        srv.slots[sid.index()]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_audit_rack();
        assert!(srv.transport_info(sid).unwrap().ledger_valid);

        // Final cumulative ACK clears the entire mixed flight cleanly.
        t += 100;
        let ack_all = build_client_segment(c_seq, f3_e, ACK, peer_wnd, Some((c_ts, 0)), &[]);
        srv.input(t, client_to_server_ip(), &ack_all).unwrap();
        #[cfg(debug_assertions)]
        srv.slots[sid.index()]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_audit_rack();
        assert_eq!(srv.transport_info(sid).unwrap().unacked, 0);
        assert!(srv.transport_info(sid).unwrap().ledger_valid);
    }

    #[test]
    fn cubic_ca_fractional_window_gso_and_single_flight_cwnd_limited_growth() {
        let mut client_cfg = fast_path_endpoint_config(true, false);
        client_cfg.connection.mss = 8960;
        client_cfg.connection.sack = true;
        client_cfg.connection.receive_capacity = 2 * 1024 * 1024;
        client_cfg.connection.send_capacity = 2 * 1024 * 1024;
        client_cfg.max_buffer_bytes = 16 * 1024 * 1024;

        let mut srv_cfg = fast_path_endpoint_config(true, true);
        srv_cfg.connection.mss = 8960;
        srv_cfg.connection.sack = true;
        srv_cfg.connection.congestion_algorithm = crate::CongestionAlgorithm::Cubic;
        srv_cfg.connection.cubic_hystart = false;
        srv_cfg.connection.initial_window = crate::InitialWindow::Iw10;
        srv_cfg.connection.receive_capacity = 2 * 1024 * 1024;
        srv_cfg.connection.send_capacity = 2 * 1024 * 1024;
        srv_cfg.max_buffer_bytes = 16 * 1024 * 1024;

        let (_c, mut srv, _cid, sid, now) = establish_pair_with_cfg(client_cfg, srv_cfg);
        let slot = sid.index() as u32;
        let key = server_key();
        let path_mtu_payload: u16 = 8980;
        srv.fast_path_set_max_flight_payload(u16::MAX);
        srv.fast_path_set_egress(sid, 1, path_mtu_payload);
        let hot = *srv.fast_path_slot_hot(slot).unwrap();
        assert!(hot.fast_ok());
        let mss = hot.mss;
        assert_eq!(mss, 8948);
        let c_seq = hot.rcv_nxt;
        let peer_wnd = hot.peer_wnd_wire;

        // Part A: Multi-segment GSO in CUBIC Congestion Avoidance with fractional cwnd
        // (`cwnd % 8948 != 0`). First ramp cwnd to >= 9 * 8948, then induce a real
        // 3-dupACK SACK loss on 9 full-MSS segments so beta = 0.7 produces fractional
        // `cwnd = ssthresh = 0.7 * 80_532 = 56_372` (`6 * 8948 < 56_372 < 7 * 8948`).
        let (mut t, mut c_ts) = grow_fast_cwnd_to(
            &mut srv,
            slot,
            key,
            c_seq,
            peer_wnd,
            true,
            100,
            now + 5_000,
            10 * u32::from(mss),
        );
        assert!(srv.fast_path_invalidate_slot(slot).is_some());

        t += 1_000;
        srv.on_timeout(t, 16).unwrap();
        let payload9 = vec![0x33u8; 9 * usize::from(mss)];
        srv.write(sid, &payload9).unwrap();
        let sent9 = drain_tx_sized(&mut srv, t, 16_384);
        assert_eq!(sent9.len(), 9);
        let seg_starts: Vec<u32> = sent9
            .iter()
            .map(|(ip, buf)| wire::parse_unchecked(*ip, buf).unwrap().header.sequence)
            .collect();
        let s0 = seg_starts[0];
        let s_end = s0.wrapping_add(payload9.len() as u32);

        // Deliver 3 dupACKs with SACK blocks for segments 1..=3 to enter CUBIC SACK recovery.
        for dup in 1..=3usize {
            t += 200;
            let sack_end = seg_starts[dup].wrapping_add(u32::from(mss));
            let hdr = Header {
                source_port: CLIENT_PORT,
                destination_port: SERVER_PORT,
                sequence: c_seq,
                acknowledgment: s0,
                flags: ACK,
                window: peer_wnd,
                urgent_pointer: 0,
            };
            let mut opts_buf = [0u8; 40];
            let opt_len = wire::write_options(
                &Options {
                    timestamps: Some((c_ts, 0)),
                    sack_blocks: [Some((seg_starts[1], sack_end)), None, None, None],
                    ..Options::default()
                },
                &mut opts_buf,
            );
            c_ts = c_ts.wrapping_add(1);
            let mut pkt = vec![0u8; 20 + opt_len];
            let n = wire::encode(client_to_server_ip(), hdr, &opts_buf[..opt_len], &[], &mut pkt)
                .unwrap();
            pkt.truncate(n);
            srv.input(t, client_to_server_ip(), &pkt).unwrap();
            let _ = drain_tx_sized(&mut srv, t, 16_384);
        }
        // Cumulative ACK exits recovery cleanly into CUBIC Congestion Avoidance.
        t += 5_000;
        let ack_recover =
            build_client_segment(c_seq, s_end, ACK, peer_wnd, Some((c_ts, 0)), &[]);
        c_ts = c_ts.wrapping_add(1);
        srv.input(t, client_to_server_ip(), &ack_recover).unwrap();

        let info_ca = srv.transport_info(sid).unwrap();
        assert_eq!(info_ca.unacked, 0);
        assert!(
            info_ca.ssthresh < 9 * u32::from(mss),
            "CUBIC beta reduction must lower ssthresh (got {})",
            info_ca.ssthresh
        );
        // Recovery exit sets `congestion_avoidance = true` cleanly; once the first
        // CA round increments `cwnd`, `cwnd % eff_mss != 0` and every subsequent
        // full-MSS bulk round fills `floor(cwnd / mss) * mss < cwnd`, requiring
        // `cwnd_limited = true` to avoid freezing CUBIC growth at 0 forever.
        srv.fast_path_set_egress(sid, 1, path_mtu_payload);
        assert!(srv.fast_path_slot_hot(slot).unwrap().fast_ok());
        let mut hdr = [0u8; 32];
        let mut first_fractional_cwnd: Option<u32> = None;
        let mut fractional_rounds = 0u32;
        for round in 0..25u32 {
            let lim = srv.fast_path_tx_limits(slot, t).unwrap();
            if lim.cwnd % u32::from(mss) != 0 {
                first_fractional_cwnd.get_or_insert(lim.cwnd);
                fractional_rounds += 1;
            }
            let full_segs = lim.cwnd / u32::from(mss);
            assert!(full_segs >= 2);
            let max_gso_segs = ((u32::from(u16::MAX) - 52) / u32::from(mss)).max(1);
            let mut rem_segs = full_segs;
            let mut sent_ranges = Vec::new();
            while rem_segs > 0 {
                let take = rem_segs.min(max_gso_segs);
                let len = take * u32::from(mss);
                let is_gso = take >= 2;
                let prep = srv
                    .fast_path_tx_multi_prepare_pipelined(
                        slot,
                        t,
                        t as u32,
                        (t / 1000) as u32,
                        len,
                        mss,
                        rem_segs == take,
                        is_gso,
                        65_536,
                        0,
                        0,
                        &mut hdr,
                    )
                    .unwrap();
                if rem_segs == take && lim.cwnd % u32::from(mss) != 0 {
                    assert!(
                        prep.cwnd_limited,
                        "fractional CA round {round} must flag cwnd_limited when unsent_after > 0"
                    );
                }
                let FastPathPipeTxOutcome::Fast {
                    seq_start,
                    seq_end,
                    ..
                } = srv.fast_path_tx_multi_commit_pipelined(prep)
                else {
                    panic!("expected fast CA bulk tx");
                };
                sent_ranges.push((seq_start, seq_end));
                rem_segs -= take;
            }
            t += 25_000;
            c_ts = c_ts.wrapping_add(25);
            for (f_start, f_end) in sent_ranges {
                let mut pos = f_start;
                while pos != f_end {
                    let step = f_end.wrapping_sub(pos).min(u32::from(mss));
                    pos = pos.wrapping_add(step);
                    let ack =
                        build_client_segment(c_seq, pos, ACK, peer_wnd, Some((c_ts, 0)), &[]);
                    assert!(matches!(
                        srv.fast_path_rx_accept_pipelined(slot, t as u32, key, &ack),
                        FastPathPipeRxOutcome::FastPureAck { .. }
                    ));
                }
            }
        }
        let first_frac = first_fractional_cwnd
            .expect("CUBIC CA must reach a fractional cwnd (cwnd % eff_mss != 0)");
        assert!(fractional_rounds >= 5);
        let ca_end_cwnd = srv.fast_path_tx_limits(slot, t).unwrap().cwnd;
        assert!(
            ca_end_cwnd > first_frac + u32::from(mss),
            "CUBIC CA fractional window must grow across sustained bulk GSO rounds (first_frac={first_frac}, end={ca_end_cwnd})"
        );

        // Part B: Single-flight fractional window (`eff_mss < cwnd < 2 * eff_mss`).
        // Trigger a real RTO (past TLP + RTO) -> cwnd = 1*MSS (8948 B), then send 1 full-MSS
        // segment, partially ACK 4000 B (-> cwnd = 12,948 B), close the remaining 4948 B while
        // temporarily rwnd-paused, and reopen rwnd so idle `cwnd = 12,948` (`8948 < cwnd < 2*8948`).
        assert!(srv.fast_path_invalidate_slot(slot).is_some());
        t += 1_000;
        srv.on_timeout(t, 16).unwrap();
        srv.write(sid, &[0x44u8; 4000]).unwrap();
        let sent_rto = drain_tx_sized(&mut srv, t, 16_384);
        assert_eq!(sent_rto.len(), 1);
        let rto_seg = wire::parse_unchecked(sent_rto[0].0, &sent_rto[0].1).unwrap();
        // First timeout fires TLP probe; second timeout past RTO drops cwnd to 1 * eff_mss.
        t += 200_000;
        srv.on_timeout(t, 16).unwrap();
        let _ = drain_tx_sized(&mut srv, t, 16_384);
        t += 2_000_000;
        srv.on_timeout(t, 16).unwrap();
        let retx = drain_tx_sized(&mut srv, t, 16_384);
        assert_eq!(retx.len(), 1);
        t += 10_000;
        c_ts = c_ts.wrapping_add(2210);
        let ack_rto = build_client_segment(
            c_seq,
            rto_seg.header.sequence.wrapping_add(4000),
            ACK,
            peer_wnd,
            Some((c_ts, 0)),
            &[],
        );
        srv.input(t, client_to_server_ip(), &ack_rto).unwrap();
        assert_eq!(srv.transport_info(sid).unwrap().cwnd, u32::from(mss));

        // Send 1 full-MSS segment (flight == cwnd == 8948), partial-ACK 4000 B -> cwnd = 12,948.
        t += 1_000;
        srv.on_timeout(t, 16).unwrap();
        srv.write(sid, &vec![0x55u8; usize::from(mss)]).unwrap();
        let sent1 = drain_tx_sized(&mut srv, t, 16_384);
        assert_eq!(sent1.len(), 1);
        let seg1 = wire::parse_unchecked(sent1[0].0, &sent1[0].1).unwrap();
        t += 10_000;
        c_ts = c_ts.wrapping_add(11);
        let ack_part4k = build_client_segment(
            c_seq,
            seg1.header.sequence.wrapping_add(4000),
            ACK,
            peer_wnd,
            Some((c_ts, 0)),
            &[],
        );
        srv.input(t, client_to_server_ip(), &ack_part4k).unwrap();
        // Finish the remaining 4948 B under a momentarily small advertised window (so CUBIC
        // pauses growth on that ACK), then restore peer_wnd so idle cwnd stays 12,948 B.
        t += 1_000;
        c_ts = c_ts.wrapping_add(1);
        let ack_rest = build_client_segment(
            c_seq,
            seg1.header.sequence.wrapping_add(u32::from(mss)),
            ACK,
            1,
            Some((c_ts, 0)),
            &[],
        );
        srv.input(t, client_to_server_ip(), &ack_rest).unwrap();
        t += 1_000;
        c_ts = c_ts.wrapping_add(1);
        let ack_reopen = build_client_segment(
            c_seq,
            seg1.header.sequence.wrapping_add(u32::from(mss)),
            ACK,
            peer_wnd,
            Some((c_ts, 0)),
            &[],
        );
        srv.input(t, client_to_server_ip(), &ack_reopen).unwrap();
        let info_sub2 = srv.transport_info(sid).unwrap();
        assert_eq!(info_sub2.unacked, 0);
        assert!(
            info_sub2.cwnd > u32::from(mss) && info_sub2.cwnd < 2 * u32::from(mss),
            "expected eff_mss < cwnd < 2*eff_mss after partial-MSS post-RTO ACK, got {}",
            info_sub2.cwnd
        );
        let sub2_start_cwnd = info_sub2.cwnd;

        srv.fast_path_set_egress(sid, 1, path_mtu_payload);
        assert!(srv.fast_path_slot_hot(slot).unwrap().fast_ok());

        // App-limited single scalar (`unsent_after = 0`) does NOT set cwnd_limited.
        let prep_app = srv
            .fast_path_tx_multi_prepare_pipelined(
                slot,
                t,
                t as u32,
                (t / 1000) as u32,
                u32::from(mss),
                mss,
                true,
                false,
                0,
                0,
                0,
                &mut hdr,
            )
            .unwrap();
        assert!(!prep_app.cwnd_limited);

        // Bulk single scalar (`unsent_after = 65_536`) in `eff_mss < cwnd < 2*eff_mss`
        // MUST set `cwnd_limited = true`, enter `PIPE_SLOT_CC_ACTIVE` on commit even
        // with `in_flight_segs == 1 && seg_count == 1`, and grow `cwnd` on ACK!
        let prep_bulk = srv
            .fast_path_tx_multi_prepare_pipelined(
                slot,
                t,
                t as u32,
                (t / 1000) as u32,
                u32::from(mss),
                mss,
                false,
                false,
                65_536,
                0,
                0,
                &mut hdr,
            )
            .unwrap();
        assert!(prep_bulk.cwnd_limited);
        assert_eq!(prep_bulk.seg_count, 1);
        assert_eq!(prep_bulk.in_flight_segs, 1);
        let FastPathPipeTxOutcome::Fast { seq_end, .. } =
            srv.fast_path_tx_multi_commit_pipelined(prep_bulk)
        else {
            panic!("expected fast single-flight jumbo commit");
        };
        assert!(
            pipe_slot_cc_active(srv.fast_path_slot_hot(slot).unwrap()),
            "cwnd_limited single-flight jumbo TX must activate PIPE_SLOT_CC_ACTIVE"
        );
        t += 10_000;
        c_ts = c_ts.wrapping_add(10);
        let ack_sub2 = build_client_segment(c_seq, seq_end, ACK, peer_wnd, Some((c_ts, 0)), &[]);
        assert!(matches!(
            srv.fast_path_rx_accept_pipelined(slot, t as u32, key, &ack_sub2),
            FastPathPipeRxOutcome::FastPureAck { .. }
        ));
        let sub2_end_cwnd = srv.fast_path_tx_limits(slot, t).unwrap().cwnd;
        assert!(
            sub2_end_cwnd > sub2_start_cwnd,
            "single-flight cwnd_limited jumbo TX must grow cwnd (start={sub2_start_cwnd}, end={sub2_end_cwnd})"
        );
    }

    #[test]
    fn parked_slot_cold_input_drops_segments_without_feeding_stale_connection() {
        let (_client, mut server, _cid, sid, mut now) = establish_pair(true, false);
        let slot = sid.index() as u32;
        let key = server_key();

        server.fast_path_set_egress(sid, 1, 1480);
        let hot0 = *server.fast_path_slot_hot(slot).unwrap();
        assert!(hot0.fast_ok());
        assert_eq!(server.fast_path_active_count(), 1);
        assert_eq!(server.fast_path_sync_pending_count(), 0);
        assert_eq!(server.fast_path_live, 1);

        let cold_rcv0 = server.slots[sid.index()]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_receive_next();
        assert_eq!(cold_rcv0, Seq(hot0.rcv_nxt));

        // Advance `hot.rcv_nxt` past `cold_rcv0` on the fast path, then arm a live
        // fast TX flight (`hot.has_flight() == true`) so any cold sync must park
        // the slot in `sync_pending`.
        let mut c_seq = hot0.rcv_nxt;
        let c_ack = hot0.snd_nxt;
        let mut c_ts = hot0.ts_recent.wrapping_add(1);
        let mut hdr_out = [0u8; 32];

        now += 100;
        let fast_req = build_client_segment(
            c_seq,
            c_ack,
            ACK | PSH,
            hot0.peer_wnd_wire,
            Some((c_ts, 0)),
            b"0123456789abcdef",
        );
        assert!(matches!(
            server.fast_path_rx_accept_pipelined(slot, now as u32, key, &fast_req),
            FastPathPipeRxOutcome::FastData { .. }
        ));
        c_seq = c_seq.wrapping_add(16);
        c_ts = c_ts.wrapping_add(1);

        let reply = [0x55u8; 64];
        let t_tx = now;
        let FastPathPipeTxOutcome::Fast {
            seq_start: r_start,
            seq_end: r_end,
            ..
        } = server.fast_path_tx_reply_pipelined(
            slot,
            t_tx as u32,
            (t_tx / 1000) as u32,
            reply.len() as u16,
            0,
            0,
            &mut hdr_out,
        )
        else {
            panic!("fast reply tx failed");
        };
        let hot_before = *server.fast_path_slot_hot(slot).unwrap();
        assert!(hot_before.fast_ok());
        assert!(hot_before.has_flight());
        assert_eq!(hot_before.rcv_nxt, cold_rcv0.0.wrapping_add(16));

        // (a) Feed a 3-segment back-to-back same-flow run starting at the STALE
        //     `cold_rcv0` via `Endpoint::input_batch` (segments 0 and 1 hit the
        //     `same_flow_next` batch fast path; segment 2 hits the per-segment
        //     `input_predicted` -> `input_connection` fallback).
        //     Segment 0 parks the slot in `sync_pending` and EVERY segment MUST be
        //     dropped with `DropReason::FastPathSyncPending` without advancing cold
        //     `receive.next()`.
        now += 50;
        let stale0 = build_client_segment(
            cold_rcv0.0,
            c_ack,
            ACK,
            hot0.peer_wnd_wire,
            Some((c_ts, 0)),
            b"stale-seg-000000",
        );
        let stale1 = build_client_segment(
            cold_rcv0.0.wrapping_add(16),
            c_ack,
            ACK,
            hot0.peer_wnd_wire,
            Some((c_ts.wrapping_add(1), 0)),
            b"stale-seg-111111",
        );
        let stale2 = build_client_segment(
            cold_rcv0.0.wrapping_add(32),
            c_ack,
            ACK | PSH,
            hot0.peer_wnd_wire,
            Some((c_ts.wrapping_add(2), 0)),
            b"stale-seg-222222",
        );
        let ip = client_to_server_ip();
        let mut batch = [
            crate::BatchSegment {
                ip,
                traffic_class: 0,
                tcp: &stale0,
                metadata: crate::RxPacketMetadata::default(),
                backing: Some(crate::RxFrame::copy_from_slice(&stale0)),
                rss_hash: 0,
            },
            crate::BatchSegment {
                ip,
                traffic_class: 0,
                tcp: &stale1,
                metadata: crate::RxPacketMetadata::default(),
                backing: Some(crate::RxFrame::copy_from_slice(&stale1)),
                rss_hash: 0,
            },
            crate::BatchSegment {
                ip,
                traffic_class: 0,
                tcp: &stale2,
                metadata: crate::RxPacketMetadata::default(),
                backing: Some(crate::RxFrame::copy_from_slice(&stale2)),
                rss_hash: 0,
            },
        ];
        let summary = server.input_batch(now, &mut batch).unwrap();
        assert_eq!(summary.processed, 0);
        assert_eq!(summary.gro_coalesced, 0);
        assert_eq!(summary.dropped, 3);
        assert_eq!(
            server.drop_counts()[crate::DropReason::FastPathSyncPending],
            3
        );
        assert!(!server.fast_path_slot_hot(slot).unwrap().fast_ok());
        assert!(server.fast_path_slot_sync_pending(slot));
        assert_eq!(server.fast_path_active_count(), 0);
        assert_eq!(server.fast_path_sync_pending_count(), 1);
        assert_eq!(server.fast_path_live, 1);
        assert_eq!(
            server.slots[sid.index()]
                .as_ref()
                .unwrap()
                .connection
                .fast_path_test_receive_next(),
            cold_rcv0
        );
        assert_eq!(server.readable_bytes(sid).unwrap(), 0);

        // (b) Feed a single segment at `cold_rcv0` via `input_ipv4_tcp_with_hash`
        //     (`input_predicted` -> `input_connection`) while already parked.
        now += 50;
        let single = build_client_segment(
            cold_rcv0.0,
            c_ack,
            ACK | PSH,
            hot0.peer_wnd_wire,
            Some((c_ts.wrapping_add(3), 0)),
            b"single-stale-pkt",
        );
        let mut backing = Some(crate::RxFrame::copy_from_slice(&single));
        let disp = server
            .input_ipv4_tcp_with_hash(
                now,
                CLIENT_IP,
                SERVER_IP,
                0,
                0,
                &single,
                Some(&mut backing),
                crate::RxPacketMetadata::default(),
            )
            .unwrap();
        assert_eq!(disp, crate::InputDisposition::Dropped);
        assert_eq!(
            server.drop_counts()[crate::DropReason::FastPathSyncPending],
            4
        );
        assert!(server.fast_path_slot_sync_pending(slot));
        assert_eq!(
            server.slots[sid.index()]
                .as_ref()
                .unwrap()
                .connection
                .fast_path_test_receive_next(),
            cold_rcv0
        );
        assert_eq!(server.readable_bytes(sid).unwrap(), 0);

        // (c) Completing atomic flight handoff unparks the slot cleanly and
        //     advances cold `receive.next()` straight to `hot.rcv_nxt` with zero
        //     `FastPathRxRewind` aborts.
        let slice = [FastPathFlightSlice {
            seq_start: r_start,
            seq_end: r_end,
            payload: &reply,
            tx_instant: t_tx,
            seg_mss: 0,
        }];
        assert!(server.fast_path_inject_flights(slot, &slice));
        assert!(!server.fast_path_slot_sync_pending(slot));
        assert_eq!(server.fast_path_sync_pending_count(), 0);
        assert_eq!(server.fast_path_live, 0);
        assert_eq!(
            server.slots[sid.index()]
                .as_ref()
                .unwrap()
                .connection
                .fast_path_test_receive_next(),
            Seq(c_seq)
        );
        assert_eq!(server.drop_counts()[crate::DropReason::FastPathRxRewind], 0);
    }

    #[test]
    fn fast_path_sync_from_hot_fails_closed_on_backward_or_refused_reset_start() {
        // --- Case 1 (Route 1 — DeltaUnderflow): Empty cold receive queue with
        //     `hot.rcv_nxt` behind `enter_rcv_nxt` (`rx_bytes_delta_checked == None`) ---
        {
            let (_client, mut server, _cid, sid, mut now) = establish_pair(true, false);
            let slot = sid.index() as u32;
            let key = server_key();

            server.fast_path_set_egress(sid, 1, 1480);
            let hot0 = *server.fast_path_slot_hot(slot).unwrap();
            assert!(hot0.fast_ok());

            // Advance fast RX by 64 B and sync cleanly to cold so `cold.receive` is
            // empty with `receive.next() == hot0.rcv_nxt + 64`.
            now += 100;
            let req = build_client_segment(
                hot0.rcv_nxt,
                hot0.snd_nxt,
                ACK | PSH,
                hot0.peer_wnd_wire,
                Some((hot0.ts_recent.wrapping_add(1), 0)),
                &[0x11u8; 64],
            );
            assert!(matches!(
                server.fast_path_rx_accept_pipelined(slot, now as u32, key, &req),
                FastPathPipeRxOutcome::FastData { .. }
            ));
            assert!(server.fast_path_sync_to_cold_slot(slot as usize).is_some());
            assert_eq!(
                server.slots[sid.index()]
                    .as_ref()
                    .unwrap()
                    .connection
                    .fast_path_test_last_rewind_abort_route(),
                None
            );

            // Re-graduate, then artificially rewind `hot.rcv_nxt` behind
            // `enter_rcv_nxt` (empty cold queue).
            server.fast_path_set_egress(sid, 1, 1480);
            assert!(server.fast_path_slot_hot(slot).unwrap().fast_ok());
            let (rcv_before, (read_before, total_before)) = {
                let conn = &server.slots[sid.index()].as_ref().unwrap().connection;
                (
                    conn.fast_path_test_receive_next(),
                    conn.fast_path_test_received_counts(),
                )
            };
            assert_eq!(server.readable_bytes(sid).unwrap(), 0);
            let rewind_before = server.drop_counts()[crate::DropReason::FastPathRxRewind];
            server.hot_fast_path[sid.index()].rcv_nxt = rcv_before.0.wrapping_sub(32);
            let expected_rst_seq = server.hot_fast_path[sid.index()].snd_nxt;
            assert_eq!(
                server.fast_path_cold_meta[sid.index()]
                    .rx_bytes_delta_checked(server.hot_fast_path[sid.index()].rcv_nxt),
                None
            );

            // Sync MUST fail closed via Route 1 (`DeltaUnderflow`): abort
            // connection, record `FastPathRxRewind`, emit live RST at
            // `hot.snd_nxt`, never rewind `receive.next()`, never mutate totals.
            let synced = server
                .fast_path_sync_to_cold_slot_with_reason(sid.index(), FastPathExitReason::ApiControl);
            assert!(synced.is_none());
            assert_eq!(
                server.drop_counts()[crate::DropReason::FastPathRxRewind] - rewind_before,
                1
            );
            assert!(!server.fast_path_slot_hot(slot).unwrap().fast_ok());
            assert!(!server.fast_path_slot_sync_pending(slot));
            assert!(server.fast_path_slot_is_closed(slot));
            assert_eq!(server.fast_path_active_count(), 0);
            assert_eq!(server.fast_path_sync_pending_count(), 0);
            assert_eq!(server.fast_path_live, 0);
            assert_eq!(server.state(sid).unwrap(), State::Closed);
            let conn = &server.slots[sid.index()].as_ref().unwrap().connection;
            assert_eq!(
                conn.fast_path_test_last_rewind_abort_route(),
                Some(FastPathRewindAbortRoute::DeltaUnderflow)
            );
            assert_eq!(conn.close_reason(), Some(crate::CloseReason::Aborted));
            assert_eq!(conn.fast_path_test_receive_next(), rcv_before);
            assert_eq!(conn.fast_path_test_received_counts(), (read_before, total_before));
            let tx = drain_tx(&mut server, now + 10);
            assert!(
                tx.iter().any(|(ip, seg)| {
                    wire::parse_unchecked(*ip, seg).is_ok_and(|p| {
                        (p.header.flags & wire::RST) != 0 && p.header.sequence == expected_rst_seq
                    })
                }),
                "expected abort RST at {expected_rst_seq:#x} on wire after Route 1 rewind"
            );
        }

        // --- Case 2a (Route 2 — ReceiveNextMismatch): Cold receive queue advanced
        //     `receive.next()` past stale `enter_rcv_nxt`, short-circuiting at
        //     `self.receive.next() != Seq(enter_rcv_nxt)` before `reset_start` ---
        {
            let (_client, mut server, _cid, sid, mut now) = establish_pair(true, false);
            let slot = sid.index() as u32;

            // Graduate first to grab valid `hot0` snapshot, then exit to cold.
            server.fast_path_set_egress(sid, 1, 1480);
            let hot0 = *server.fast_path_slot_hot(slot).unwrap();
            assert!(server.fast_path_sync_to_cold_slot(slot as usize).is_some());

            // Deliver 32 unread bytes onto the cold receive queue, advancing
            // cold `receive.next()` to `hot0.rcv_nxt + 32` while `meta.enter_rcv_nxt`
            // stays stale at `hot0.rcv_nxt`.
            now += 100;
            let cold_seg = build_client_segment(
                hot0.rcv_nxt,
                hot0.snd_nxt,
                ACK | PSH,
                hot0.peer_wnd_wire,
                Some((hot0.ts_recent.wrapping_add(1), 0)),
                &[0x22u8; 32],
            );
            server
                .input(now, client_to_server_ip(), &cold_seg)
                .unwrap();
            assert_eq!(server.readable_bytes(sid).unwrap(), 32);
            let _ = drain_tx(&mut server, now);

            let (rcv_before, (read_before, total_before)) = {
                let conn = &server.slots[sid.index()].as_ref().unwrap().connection;
                (
                    conn.fast_path_test_receive_next(),
                    conn.fast_path_test_received_counts(),
                )
            };
            assert_eq!(rcv_before, Seq(hot0.rcv_nxt.wrapping_add(32)));
            assert_eq!(server.fast_path_cold_meta[sid.index()].enter_rcv_nxt, hot0.rcv_nxt);

            // Simulate a stale `hot` slot parked/armed with `enter_rcv_nxt == hot0.rcv_nxt`
            // (32 B behind `self.receive.next()`), even with `hot.rcv_nxt` ahead of both.
            let rewind_before = server.drop_counts()[crate::DropReason::FastPathRxRewind];
            let mut corrupt_hot = hot0;
            let rx_abs = u64::from(hot0.rcv_nxt) + 48;
            corrupt_hot.rcv_nxt = rx_abs as u32;
            corrupt_hot.hot_flags |= FAST_PATH_OK;
            server.hot_fast_path[sid.index()] = corrupt_hot;
            server.fast_path_cold_meta[sid.index()].rx_wrap_hi = rx_abs & !u64::from(u32::MAX);
            assert_eq!(
                server.fast_path_cold_meta[sid.index()]
                    .rx_bytes_delta_checked(server.hot_fast_path[sid.index()].rcv_nxt),
                Some(48)
            );
            let expected_rst_seq = corrupt_hot.snd_nxt;
            server.record_fast_path_graduation(sid.index());

            let synced = server
                .fast_path_sync_to_cold_slot_with_reason(sid.index(), FastPathExitReason::ApiControl);
            assert!(synced.is_none());
            assert_eq!(
                server.drop_counts()[crate::DropReason::FastPathRxRewind] - rewind_before,
                1
            );
            assert!(!server.fast_path_slot_hot(slot).unwrap().fast_ok());
            assert!(!server.fast_path_slot_sync_pending(slot));
            assert!(server.fast_path_slot_is_closed(slot));
            assert_eq!(server.fast_path_active_count(), 0);
            assert_eq!(server.fast_path_sync_pending_count(), 0);
            assert_eq!(server.fast_path_live, 0);
            assert_eq!(server.state(sid).unwrap(), State::Closed);
            let conn = &server.slots[sid.index()].as_ref().unwrap().connection;
            assert_eq!(
                conn.fast_path_test_last_rewind_abort_route(),
                Some(FastPathRewindAbortRoute::ReceiveNextMismatch)
            );
            assert_eq!(conn.close_reason(), Some(crate::CloseReason::Aborted));
            assert_eq!(conn.fast_path_test_receive_next(), rcv_before);
            assert_eq!(conn.fast_path_test_received_counts(), (read_before, total_before));
            let tx = drain_tx(&mut server, now + 10);
            assert!(
                tx.iter().any(|(ip, seg)| {
                    wire::parse_unchecked(*ip, seg).is_ok_and(|p| {
                        (p.header.flags & wire::RST) != 0 && p.header.sequence == expected_rst_seq
                    })
                }),
                "expected abort RST at {expected_rst_seq:#x} on wire after Route 2 mismatch"
            );
        }

        // --- Case 2b (Route 3 — ResetStartRefused): Non-empty cold receive queue
        //     with `enter_rcv_nxt == self.receive.next().0` and forward `hot.rcv_nxt`,
        //     genuinely reaching `RxQueue::reset_start` refusal ---
        {
            let (_client, mut server, _cid, sid, mut now) = establish_pair(true, false);
            let idx = sid.index();
            let slot = idx as u32;

            server.fast_path_set_egress(sid, 1, 1480);
            let hot0 = *server.fast_path_slot_hot(slot).unwrap();
            assert!(server.fast_path_sync_to_cold_slot(idx).is_some());
            server.fast_path_drop_slot_egress(idx);

            now += 100;
            let cold_seg = build_client_segment(
                hot0.rcv_nxt,
                hot0.snd_nxt,
                ACK | PSH,
                hot0.peer_wnd_wire,
                Some((hot0.ts_recent.wrapping_add(1), 0)),
                &[0x22u8; 32],
            );
            server
                .input(now, client_to_server_ip(), &cold_seg)
                .unwrap();
            assert_eq!(server.readable_bytes(sid).unwrap(), 32);
            let _ = drain_tx(&mut server, now);

            assert_route3_reset_start_refused(
                "case2b_unread_in_order",
                &mut server,
                idx,
                now,
                hot0,
                (32, 0, false, false, true),
            );
            assert_eq!(server.state(sid).unwrap(), State::Closed);
        }

        // --- Case 3 (Route 1 — DeltaUnderflow during live-flight `fast_path_inject_flights`) ---
        {
            let (_client, mut server, _cid, sid, mut now) = establish_pair(true, false);
            let slot = sid.index() as u32;
            let key = server_key();

            server.fast_path_set_egress(sid, 1, 1480);
            let hot0 = *server.fast_path_slot_hot(slot).unwrap();
            now += 100;
            let req = build_client_segment(
                hot0.rcv_nxt,
                hot0.snd_nxt,
                ACK | PSH,
                hot0.peer_wnd_wire,
                Some((hot0.ts_recent.wrapping_add(1), 0)),
                &[0x33u8; 32],
            );
            assert!(matches!(
                server.fast_path_rx_accept_pipelined(slot, now as u32, key, &req),
                FastPathPipeRxOutcome::FastData { .. }
            ));
            let mut hdr_out = [0u8; 32];
            let reply = [0x77u8; 64];
            let t_tx = now;
            let FastPathPipeTxOutcome::Fast {
                seq_start: r_start,
                seq_end: r_end,
                ..
            } = server.fast_path_tx_reply_pipelined(
                slot,
                t_tx as u32,
                (t_tx / 1000) as u32,
                reply.len() as u16,
                0,
                0,
                &mut hdr_out,
            )
            else {
                panic!("tx failed");
            };

            // Park the slot, then artificially corrupt `hot.rcv_nxt` behind
            // `enter_rcv_nxt` so `fast_path_inject_flights` hits Route 1
            // fail-closed abort after staging Phase 1 send storage.
            assert!(server.fast_path_sync_to_cold_slot(sid.index()).is_none());
            assert!(server.fast_path_slot_sync_pending(slot));
            let cold_rcv = server.slots[sid.index()]
                .as_ref()
                .unwrap()
                .connection
                .fast_path_test_receive_next();
            let rewind_before = server.drop_counts()[crate::DropReason::FastPathRxRewind];
            server.hot_fast_path[sid.index()].rcv_nxt = cold_rcv.0.wrapping_sub(16);
            let expected_rst_seq = server.hot_fast_path[sid.index()].snd_nxt;
            assert_eq!(expected_rst_seq, r_end);
            assert_eq!(
                server.fast_path_cold_meta[sid.index()]
                    .rx_bytes_delta_checked(server.hot_fast_path[sid.index()].rcv_nxt),
                None
            );

            let slice = [FastPathFlightSlice {
                seq_start: r_start,
                seq_end: r_end,
                payload: &reply,
                tx_instant: t_tx,
                seg_mss: 0,
            }];
            // Must return `true` (terminal cleanup, NOT Blocked) and leave buffer
            // accounting consistent with zero leaked send storage.
            assert!(server.fast_path_inject_flights(slot, &slice));
            assert_eq!(
                server.drop_counts()[crate::DropReason::FastPathRxRewind] - rewind_before,
                1
            );
            assert!(server.fast_path_slot_is_closed(slot));
            assert!(!server.fast_path_slot_sync_pending(slot));
            assert_eq!(server.fast_path_live, 0);
            assert_eq!(server.state(sid).unwrap(), State::Closed);
            let conn = &server.slots[sid.index()].as_ref().unwrap().connection;
            assert_eq!(
                conn.fast_path_test_last_rewind_abort_route(),
                Some(FastPathRewindAbortRoute::DeltaUnderflow)
            );
            assert_eq!(conn.close_reason(), Some(crate::CloseReason::Aborted));
            assert_eq!(conn.fast_path_test_receive_next(), cold_rcv);
            let tx = drain_tx(&mut server, now + 10);
            assert!(
                tx.iter().any(|(ip, seg)| {
                    wire::parse_unchecked(*ip, seg).is_ok_and(|p| {
                        (p.header.flags & wire::RST) != 0 && p.header.sequence == expected_rst_seq
                    })
                }),
                "expected abort RST at live-flight hot.snd_nxt {expected_rst_seq:#x}"
            );
        }
    }

    /// Shared Route 3 (`ResetStartRefused`) harness: verifies the exact cold
    /// `RxQueue::reset_start` predicate tuple is isolated, sets
    /// `enter_rcv_nxt == self.receive.next().0` and forward `hot.rcv_nxt`
    /// (`rx_bytes_delta_checked == Some(16)`) + forward `hot.snd_nxt` (`+128`),
    /// then asserts all four fail-closed invariants:
    /// 1. `FastPathRewindAbortRoute::ResetStartRefused`,
    /// 2. `FastPathRxRewind` delta == 1,
    /// 3. `CloseReason::Aborted` (and no state mutation),
    /// 4. live wire RST carrying `hot.snd_nxt`.
    fn assert_route3_reset_start_refused(
        label: &str,
        server: &mut Endpoint,
        idx: usize,
        now: Instant,
        base_hot: HotFastPathConn,
        expected_predicates: (usize, usize, bool, bool, bool),
    ) {
        let slot = idx as u32;
        assert!(
            !server.hot_fast_path[idx].fast_ok(),
            "{label}: slot must be cold before corrupt hot injection"
        );
        let rewind_before = server.drop_counts()[crate::DropReason::FastPathRxRewind];
        let (rcv_before, (read_before, total_before), cold_snd_nxt) = {
            let conn = &server.slots[idx].as_ref().unwrap().connection;
            assert_eq!(
                conn.fast_path_test_reset_start_predicates(),
                expected_predicates,
                "{label}: unexpected RxQueue::reset_start predicate isolation tuple"
            );
            (
                conn.fast_path_test_receive_next(),
                conn.fast_path_test_received_counts(),
                conn.fast_path_test_seq_state().2,
            )
        };

        let rx_abs = u64::from(rcv_before.0) + 16;
        let tx_abs = u64::from(cold_snd_nxt.0) + 128;
        let mut corrupt_hot = base_hot;
        corrupt_hot.rcv_nxt = rx_abs as u32;
        corrupt_hot.snd_una = tx_abs as u32;
        corrupt_hot.snd_nxt = tx_abs as u32;
        corrupt_hot.last_tx_us = now as u32;
        corrupt_hot.hot_flags = (corrupt_hot.hot_flags & !FAST_PATH_FLAG_HAS_FLIGHT) | FAST_PATH_OK;
        server.hot_fast_path[idx] = corrupt_hot;
        {
            let meta = &mut server.fast_path_cold_meta[idx];
            meta.enter_rcv_nxt = rcv_before.0;
            meta.rx_wrap_hi = rx_abs & !u64::from(u32::MAX);
            meta.enter_snd_una = cold_snd_nxt.0;
            meta.tx_wrap_hi = tx_abs & !u64::from(u32::MAX);
            meta.enter_now_us64 = now;
            assert_eq!(
                meta.rx_bytes_delta_checked(corrupt_hot.rcv_nxt),
                Some(16),
                "{label}: Route 1 guard must pass"
            );
        }
        let expected_rst_seq = corrupt_hot.snd_nxt;
        assert_ne!(
            Seq(expected_rst_seq),
            cold_snd_nxt,
            "{label}: hot.snd_nxt should differ from cold snd_nxt to verify RST seq update"
        );
        server.record_fast_path_graduation(idx);

        let synced = server
            .fast_path_sync_to_cold_slot_with_reason(idx, FastPathExitReason::ApiControl);
        assert!(synced.is_none(), "{label}: Route 3 refusal must fail closed");
        assert_eq!(
            server.drop_counts()[crate::DropReason::FastPathRxRewind] - rewind_before,
            1,
            "{label}: expected FastPathRxRewind delta == 1"
        );
        assert!(!server.fast_path_slot_hot(slot).unwrap().fast_ok(), "{label}");
        assert!(!server.fast_path_slot_sync_pending(slot), "{label}");
        assert!(server.fast_path_slot_is_closed(slot), "{label}");
        assert_eq!(server.fast_path_active_count(), 0, "{label}");
        assert_eq!(server.fast_path_sync_pending_count(), 0, "{label}");
        assert_eq!(server.fast_path_live, 0, "{label}");
        {
            let conn = &server.slots[idx].as_ref().unwrap().connection;
            assert_eq!(conn.state(), State::Closed, "{label}");
            assert_eq!(
                conn.fast_path_test_last_rewind_abort_route(),
                Some(FastPathRewindAbortRoute::ResetStartRefused),
                "{label}: must attribute abort to Route 3 (ResetStartRefused)"
            );
            assert_eq!(
                conn.close_reason(),
                Some(crate::CloseReason::Aborted),
                "{label}: expected CloseReason::Aborted"
            );
            assert_eq!(conn.fast_path_test_receive_next(), rcv_before, "{label}");
            assert_eq!(
                conn.fast_path_test_received_counts(),
                (read_before, total_before),
                "{label}: received counters mutated on Route 3 abort"
            );
        }
        let tx = drain_tx(server, now + 10);
        assert!(
            tx.iter().any(|(ip, seg)| {
                wire::parse_unchecked(*ip, seg).is_ok_and(|p| {
                    (p.header.flags & wire::RST) != 0 && p.header.sequence == expected_rst_seq
                })
            }),
            "{label}: expected live RST with seq={expected_rst_seq:#x} (hot.snd_nxt)"
        );
    }

    #[test]
    fn fast_path_sync_route3a_reset_start_refused_unread_in_order_data() {
        let (_client, mut server, _cid, sid, mut now) = establish_pair(true, false);
        let idx = sid.index();
        let slot = idx as u32;

        server.fast_path_set_egress(sid, 1, 1480);
        let hot0 = *server.fast_path_slot_hot(slot).unwrap();
        assert!(server.fast_path_sync_to_cold_slot(idx).is_some());
        server.fast_path_drop_slot_egress(idx);

        // Deliver 32 unread in-order bytes onto cold `receive`:
        // `readable == 32`, `ofo_bytes == 0`, `fin_sequence == None`, `deferred_syn == None`.
        now += 100;
        let cold_seg = build_client_segment(
            hot0.rcv_nxt,
            hot0.snd_nxt,
            ACK | PSH,
            hot0.peer_wnd_wire,
            Some((hot0.ts_recent.wrapping_add(1), 0)),
            &[0x3Au8; 32],
        );
        server
            .input(now, client_to_server_ip(), &cold_seg)
            .unwrap();
        assert_eq!(server.readable_bytes(sid).unwrap(), 32);
        let _ = drain_tx(&mut server, now);

        assert_route3_reset_start_refused(
            "route3a_unread_in_order",
            &mut server,
            idx,
            now,
            hot0,
            (32, 0, false, false, true),
        );
        assert_eq!(server.state(sid).unwrap(), State::Closed);
    }

    #[test]
    fn fast_path_sync_route3b_reset_start_refused_out_of_order_bytes() {
        let (_client, mut server, _cid, sid, mut now) = establish_pair(true, false);
        let idx = sid.index();
        let slot = idx as u32;

        server.fast_path_set_egress(sid, 1, 1480);
        let hot0 = *server.fast_path_slot_hot(slot).unwrap();
        assert!(server.fast_path_sync_to_cold_slot(idx).is_some());
        server.fast_path_drop_slot_egress(idx);

        // Deliver 32 out-of-order bytes at `next + 100`:
        // `readable == 0`, `ofo_bytes == 32`, `fin_sequence == None`, `deferred_syn == None`.
        now += 100;
        let ooo_seg = build_client_segment(
            hot0.rcv_nxt.wrapping_add(100),
            hot0.snd_nxt,
            ACK | PSH,
            hot0.peer_wnd_wire,
            Some((hot0.ts_recent.wrapping_add(1), 0)),
            &[0x3Bu8; 32],
        );
        server
            .input(now, client_to_server_ip(), &ooo_seg)
            .unwrap();
        assert_eq!(server.readable_bytes(sid).unwrap(), 0);
        let _ = drain_tx(&mut server, now);

        assert_route3_reset_start_refused(
            "route3b_out_of_order_bytes",
            &mut server,
            idx,
            now,
            hot0,
            (0, 32, false, false, true),
        );
        assert_eq!(server.state(sid).unwrap(), State::Closed);
    }

    #[test]
    fn fast_path_sync_route3c_reset_start_refused_fin_recorded() {
        // Subcase 1: out-of-order FIN-only segment past `next` (`next + 100`)
        // -> `State::Established`, `eof == false`, `fin_sequence.is_some()`,
        //    `readable == 0`, `ofo_bytes == 0`, `has_data() == false`, `deferred_syn == None`.
        {
            let (_client, mut server, _cid, sid, mut now) = establish_pair(true, false);
            let idx = sid.index();
            let slot = idx as u32;

            server.fast_path_set_egress(sid, 1, 1480);
            let hot0 = *server.fast_path_slot_hot(slot).unwrap();
            assert!(server.fast_path_sync_to_cold_slot(idx).is_some());
            // Drop cached egress so cold `input`/`poll_transmit` does not
            // auto-re-graduate the slot before our explicit corrupt injection.
            server.fast_path_drop_slot_egress(idx);

            now += 100;
            let ooo_fin = build_client_segment(
                hot0.rcv_nxt.wrapping_add(100),
                hot0.snd_nxt,
                ACK | FIN,
                hot0.peer_wnd_wire,
                Some((hot0.ts_recent.wrapping_add(1), 0)),
                &[],
            );
            server
                .input(now, client_to_server_ip(), &ooo_fin)
                .unwrap();
            assert_eq!(server.state(sid).unwrap(), State::Established);
            let _ = drain_tx(&mut server, now);

            assert_route3_reset_start_refused(
                "route3c_ooo_fin_recorded",
                &mut server,
                idx,
                now,
                hot0,
                (0, 0, true, false, false),
            );
            assert_eq!(server.state(sid).unwrap(), State::Closed);
        }

        // Subcase 2: in-order FIN-only segment at `next`
        // -> `State::CloseWait`, `eof == true`, `fin_sequence.is_some()`,
        //    `readable == 0`, `ofo_bytes == 0`, `has_data() == false`, `deferred_syn == None`.
        {
            let (_client, mut server, _cid, sid, mut now) = establish_pair(true, false);
            let idx = sid.index();
            let slot = idx as u32;

            server.fast_path_set_egress(sid, 1, 1480);
            let hot0 = *server.fast_path_slot_hot(slot).unwrap();
            assert!(server.fast_path_sync_to_cold_slot(idx).is_some());
            server.fast_path_drop_slot_egress(idx);

            now += 100;
            let in_order_fin = build_client_segment(
                hot0.rcv_nxt,
                hot0.snd_nxt,
                ACK | FIN,
                hot0.peer_wnd_wire,
                Some((hot0.ts_recent.wrapping_add(1), 0)),
                &[],
            );
            server
                .input(now, client_to_server_ip(), &in_order_fin)
                .unwrap();
            assert_eq!(server.state(sid).unwrap(), State::CloseWait);
            let _ = drain_tx(&mut server, now);

            assert_route3_reset_start_refused(
                "route3c_in_order_fin_recorded",
                &mut server,
                idx,
                now,
                hot0,
                (0, 0, true, false, false),
            );
            assert_eq!(server.state(sid).unwrap(), State::Closed);
        }
    }

    #[test]
    fn fast_path_sync_route3d_reset_start_refused_deferred_syn() {
        let mut server = Endpoint::for_local_address(
            fast_path_endpoint_config(true, false),
            [2; 32],
            1_000,
            IpAddr::V4(SERVER_IP),
        )
        .unwrap();
        let server_addr = SocketAddr::new(IpAddr::V4(SERVER_IP), SERVER_PORT);
        let _listener = server.listen(server_addr, 8).unwrap();

        let client_iss = 0x1000_0000u32;
        let now = 1_050u64;
        // Passive SYN|FIN with empty payload stages `RxQueue::deferred_syn` with
        // `len == 0`: `fin_sequence == None`, `has_data() == false`, and ONLY
        // `self.deferred_syn.is_some() == true` refuses `RxQueue::reset_start`.
        let syn_fin = build_client_segment(
            client_iss,
            0,
            wire::SYN | FIN,
            65_535,
            Some((100, 0)),
            &[],
        );
        server
            .input(now, client_to_server_ip(), &syn_fin)
            .unwrap();
        // Drain the SYN-ACK so post-abort `drain_tx` observes only the abort RST.
        let syn_ack = drain_tx(&mut server, now);
        assert_eq!(syn_ack.len(), 1);

        let idx = server
            .slots
            .iter()
            .enumerate()
            .find_map(|(i, s)| s.as_ref().map(|_| i))
            .expect("passive SYN|FIN must create a SynReceived slot");
        assert_eq!(
            server.slots[idx].as_ref().unwrap().connection.state(),
            State::SynReceived
        );

        assert_route3_reset_start_refused(
            "route3d_deferred_syn",
            &mut server,
            idx,
            now,
            HotFastPathConn::default(),
            (0, 0, false, true, false),
        );
    }

    #[test]
    fn ooo_fin_only_blocks_fast_path_graduation_and_completes_cleanly() {
        let (_client, mut server, _cid, sid, mut now) = establish_pair(true, false);
        let idx = sid.index();
        let slot = idx as u32;
        let key = server_key();

        // 1. Establish and graduate server onto `FAST_PATH_OK`.
        server.fast_path_set_egress(sid, 1, 1480);
        let hot0 = *server.fast_path_slot_hot(slot).unwrap();
        assert!(hot0.fast_ok());
        assert_eq!(server.fast_path_graduations(), 1);

        let rcv0 = hot0.rcv_nxt;
        let snd0 = hot0.snd_nxt;
        let wnd = hot0.peer_wnd_wire;
        let mut ts = hot0.ts_recent.wrapping_add(1);
        let part1 = [0xA1u8; 32];
        let part2 = [0xB2u8; 32];
        let gap_len = (part1.len() + part2.len()) as u32;

        // 2. An out-of-order FIN-only segment (`ACK|FIN` at `rcv0 + gap_len`, 0 payload)
        //    must fall back from fast RX and exit `FAST_PATH_OK` via cold `input`.
        now += 100;
        let ooo_fin = build_client_segment(
            rcv0.wrapping_add(gap_len),
            snd0,
            ACK | FIN,
            wnd,
            Some((ts, 0)),
            &[],
        );
        assert!(matches!(
            server.fast_path_rx_accept(slot, now as u32, key, &ooo_fin),
            FastPathRxOutcome::SlowPath
        ));
        assert!(matches!(
            server.fast_path_rx_accept_pipelined(slot, now as u32, key, &ooo_fin),
            FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::HeaderFlagsOrOptions)
        ));
        assert!(server.fast_path_slot_hot(slot).unwrap().fast_ok());

        server
            .input(now, client_to_server_ip(), &ooo_fin)
            .unwrap();
        assert_eq!(server.state(sid).unwrap(), State::Established);
        assert_eq!(
            server.fast_path_exits()[FastPathExitReason::EndpointColdInput.index()],
            1
        );

        // Drain the dupACK (`retire_empty_output` invokes `fast_path_try_arm_slot_if_armed`).
        let dup_acks = drain_tx(&mut server, now);
        assert!(!dup_acks.is_empty(), "OOO FIN-only must elicit a dupACK");

        // 3. With `fin_sequence.is_some()` and `eof() == false`, EVERY graduation /
        //    eligibility / reject-reason entry point MUST reject re-graduation.
        let conn = &server.slots[idx].as_ref().unwrap().connection;
        assert_eq!(conn.fast_path_test_receive_fin_state(), (true, false));
        assert_eq!(
            conn.fast_path_test_reset_start_predicates(),
            (0, 0, true, false, false)
        );
        assert!(
            !server.fast_path_slot_hot(slot).unwrap().fast_ok(),
            "connection must NOT auto-re-graduate while RxQueue has pending fin_sequence"
        );
        assert_eq!(server.fast_path_graduations(), 1);
        assert!(!server.fast_path_candidate_quick(sid));
        assert!(!server.fast_path_candidate_bounded_quick(sid, 1460));
        assert!(!server.fast_path_candidate_with_flights_quick(sid, 16, 16 * 1460));
        assert!(!server.fast_path_candidate_with_flights_bounded_quick(sid, 16, 1460, 16 * 1460));
        assert_eq!(
            server.fast_path_diagnose_graduate_reject(sid, 0, 1460, 0, false),
            FastPathGraduateRejectReason::ReceiveQueueOrSack
        );
        assert_eq!(
            server.fast_path_diagnose_graduate_reject(sid, 16, 1460, 16 * 1460, true),
            FastPathGraduateRejectReason::ReceiveQueueOrSack
        );
        let mut extracted = [FastPathExtractedFlight::default(); 4];
        let mut payload_buf = [0u8; 4096];
        assert!(
            server
                .fast_path_graduate_with_cold_flights(
                    sid,
                    1,
                    1480,
                    1460,
                    &mut extracted,
                    &mut payload_buf,
                )
                .is_none()
        );
        assert_eq!(
            server.fast_path_conn_state(sid).unwrap().last_graduate_reject,
            Some(FastPathGraduateRejectReason::ReceiveQueueOrSack)
        );
        server.fast_path_set_egress(sid, 1, 1480);
        assert!(!server.fast_path_slot_hot(slot).unwrap().fast_ok());
        assert_eq!(server.drop_counts()[crate::DropReason::FastPathRxRewind], 0);

        // 4. Perform further cold RX, `read()`, cold TX, and peer ACK while the
        //    OOO FIN is still pending (gap only half-filled). Without the fix,
        //    auto-re-graduation followed by this cold input aborted the connection
        //    with `DropReason::FastPathRxRewind` via `RxQueue::reset_start` refusal.
        now += 100;
        ts = ts.wrapping_add(1);
        let seg1 = build_client_segment(rcv0, snd0, ACK | PSH, wnd, Some((ts, 0)), &part1);
        server.input(now, client_to_server_ip(), &seg1).unwrap();
        assert_eq!(server.state(sid).unwrap(), State::Established);
        assert_eq!(server.drop_counts()[crate::DropReason::FastPathRxRewind], 0);

        let mut read_buf = [0u8; 64];
        assert_eq!(server.read(sid, &mut read_buf).unwrap(), part1.len());
        assert_eq!(&read_buf[..part1.len()], &part1);

        let reply = b"cold-reply-while-ooo-fin";
        assert_eq!(server.write(sid, reply).unwrap(), reply.len());
        let tx_reply = drain_tx(&mut server, now);
        assert!(!tx_reply.is_empty());

        now += 100;
        ts = ts.wrapping_add(1);
        let snd1 = snd0.wrapping_add(reply.len() as u32);
        let ack_reply = build_client_segment(
            rcv0.wrapping_add(part1.len() as u32),
            snd1,
            ACK,
            wnd,
            Some((ts, 0)),
            &[],
        );
        server
            .input(now, client_to_server_ip(), &ack_reply)
            .unwrap();
        let _ = drain_tx(&mut server, now);

        let conn = &server.slots[idx].as_ref().unwrap().connection;
        assert_eq!(server.state(sid).unwrap(), State::Established);
        assert_eq!(conn.fast_path_test_receive_fin_state(), (true, false));
        assert_eq!(
            conn.fast_path_test_reset_start_predicates(),
            (0, 0, true, false, false)
        );
        assert!(!server.fast_path_slot_hot(slot).unwrap().fast_ok());
        assert!(!server.fast_path_candidate_quick(sid));
        assert!(!server.fast_path_candidate_with_flights_quick(sid, 16, 16 * 1460));
        assert_eq!(
            server.fast_path_diagnose_graduate_reject(sid, 0, 1460, 0, false),
            FastPathGraduateRejectReason::ReceiveQueueOrSack
        );
        assert_eq!(server.fast_path_graduations(), 1);
        assert_eq!(server.drop_counts()[crate::DropReason::FastPathRxRewind], 0);

        // 5. Deliver the remaining missing bytes in-order to close the gap up to
        //    the recorded FIN and verify clean transition to `CloseWait` / `eof() == true`.
        now += 100;
        ts = ts.wrapping_add(1);
        let seg2 = build_client_segment(
            rcv0.wrapping_add(part1.len() as u32),
            snd1,
            ACK | PSH,
            wnd,
            Some((ts, 0)),
            &part2,
        );
        server.input(now, client_to_server_ip(), &seg2).unwrap();
        assert_eq!(server.state(sid).unwrap(), State::CloseWait);

        now += 40_000;
        let _ = server.on_timeout(now, 16).unwrap();
        let fin_acks = drain_tx(&mut server, now);
        let expected_ack = rcv0.wrapping_add(gap_len + 1);
        assert!(
            fin_acks.iter().any(|(ip, seg)| {
                wire::parse_unchecked(*ip, seg)
                    .is_ok_and(|p| p.header.acknowledgment == expected_ack)
            }),
            "server must ACK past the recorded FIN ({expected_ack:#x})"
        );

        assert_eq!(server.read(sid, &mut read_buf).unwrap(), part2.len());
        assert_eq!(&read_buf[..part2.len()], &part2);
        assert_eq!(server.read(sid, &mut read_buf).unwrap(), 0);

        let conn = &server.slots[idx].as_ref().unwrap().connection;
        assert_eq!(server.state(sid).unwrap(), State::CloseWait);
        assert_eq!(conn.fast_path_test_receive_fin_state(), (true, true));
        assert!(!server.fast_path_slot_hot(slot).unwrap().fast_ok());
        assert!(!server.fast_path_candidate_quick(sid));
        assert_eq!(
            server.fast_path_diagnose_graduate_reject(sid, 0, 1460, 0, false),
            FastPathGraduateRejectReason::NotEstablishedOrClosing
        );
        assert_eq!(server.fast_path_graduations(), 1);
        assert_eq!(server.drop_counts()[crate::DropReason::FastPathRxRewind], 0);
        assert_eq!(conn.fast_path_test_last_rewind_abort_route(), None);
        assert_eq!(conn.close_reason(), None);
    }

    #[test]
    fn unread_cold_data_blocks_fast_path_graduation_and_rearms_after_read() {
        let (_client, mut server, _cid, sid, mut now) = establish_pair(true, false);
        let idx = sid.index();
        let slot = idx as u32;

        // 1. Establish and graduate server onto `FAST_PATH_OK`.
        server.fast_path_set_egress(sid, 1, 1480);
        let hot0 = *server.fast_path_slot_hot(slot).unwrap();
        assert!(hot0.fast_ok());
        assert_eq!(server.fast_path_graduations(), 1);

        let rcv0 = hot0.rcv_nxt;
        let snd0 = hot0.snd_nxt;
        let wnd = hot0.peer_wnd_wire;
        let ts = hot0.ts_recent.wrapping_add(1);
        let payload = [0x5Au8; 48];

        // 2. Deliver an in-order cold segment via `Endpoint::input`: it must sync
        //    to cold first (`EndpointColdInput`) and leave 48 unread in-order bytes
        //    in `receive` (`can_reset_start() == false`, Route 3a predicate isolated).
        now += 100;
        let seg = build_client_segment(rcv0, snd0, ACK | PSH, wnd, Some((ts, 0)), &payload);
        server.input(now, client_to_server_ip(), &seg).unwrap();
        assert_eq!(server.state(sid).unwrap(), State::Established);
        assert_eq!(
            server.fast_path_exits()[FastPathExitReason::EndpointColdInput.index()],
            1
        );
        // Drain any quick-ACK (`retire_empty_output` attempts re-graduation).
        let _ = drain_tx(&mut server, now);

        // 3. With unread in-order data in `receive`, EVERY graduation / eligibility /
        //    reject-reason entry point MUST reject re-graduation.
        let conn = &server.slots[idx].as_ref().unwrap().connection;
        assert_eq!(
            conn.fast_path_test_reset_start_predicates(),
            (48, 0, false, false, true)
        );
        assert!(
            !server.fast_path_slot_hot(slot).unwrap().fast_ok(),
            "connection must NOT re-graduate while RxQueue has unread in-order data"
        );
        assert_eq!(server.fast_path_graduations(), 1);
        assert!(!server.fast_path_candidate_quick(sid));
        assert!(!server.fast_path_candidate_bounded_quick(sid, 1460));
        assert!(!server.fast_path_candidate_with_flights_quick(sid, 16, 16 * 1460));
        assert!(!server.fast_path_candidate_with_flights_bounded_quick(sid, 16, 1460, 16 * 1460));
        assert_eq!(
            server.fast_path_diagnose_graduate_reject(sid, 0, 1460, 0, false),
            FastPathGraduateRejectReason::ReceiveQueueOrSack
        );
        assert_eq!(
            server.fast_path_diagnose_graduate_reject(sid, 16, 1460, 16 * 1460, true),
            FastPathGraduateRejectReason::ReceiveQueueOrSack
        );
        let mut extracted = [FastPathExtractedFlight::default(); 4];
        let mut payload_buf = [0u8; 4096];
        assert!(
            server
                .fast_path_graduate_with_cold_flights(
                    sid,
                    1,
                    1480,
                    1460,
                    &mut extracted,
                    &mut payload_buf,
                )
                .is_none()
        );
        assert_eq!(
            server.fast_path_conn_state(sid).unwrap().last_graduate_reject,
            Some(FastPathGraduateRejectReason::ReceiveQueueOrSack)
        );
        server.fast_path_set_egress(sid, 1, 1480);
        assert!(!server.fast_path_slot_hot(slot).unwrap().fast_ok());
        assert_eq!(server.drop_counts()[crate::DropReason::FastPathRxRewind], 0);

        // 4. Drain the unread cold data via `read()` and verify clean re-graduation.
        let mut read_buf = [0u8; 64];
        assert_eq!(server.read(sid, &mut read_buf).unwrap(), payload.len());
        assert_eq!(&read_buf[..payload.len()], &payload);

        let hot1 = *server.fast_path_slot_hot(slot).unwrap();
        assert!(
            hot1.fast_ok(),
            "connection must re-graduate cleanly after read() drains unread data"
        );
        assert_eq!(hot1.rcv_nxt, rcv0.wrapping_add(payload.len() as u32));
        assert_eq!(server.fast_path_graduations(), 2);
        assert_eq!(server.drop_counts()[crate::DropReason::FastPathRxRewind], 0);
        let conn = &server.slots[idx].as_ref().unwrap().connection;
        assert_eq!(
            conn.fast_path_test_reset_start_predicates(),
            (0, 0, false, false, false)
        );
        assert_eq!(conn.fast_path_test_last_rewind_abort_route(), None);
        assert_eq!(conn.close_reason(), None);
    }

    #[test]
    fn asymmetric_mss_rx_accepts_up_to_receive_mss_offer_and_rejects_oversize() {
        for timestamps in [true, false] {
            let expected_send_mss: u16 = if timestamps { 1448 } else { 1460 };
            let rcv_mss_offer: u16 = 8960;
            let jumbo_with_ts: usize = if timestamps { 8948 } else { 8960 };

            let make_asymmetric_pair = || {
                let mut client_cfg = fast_path_endpoint_config(timestamps, false);
                client_cfg.connection.mss = 1460;
                client_cfg.connection.receive_capacity = 262_144;
                client_cfg.connection.send_capacity = 262_144;

                let mut srv_cfg = fast_path_endpoint_config(timestamps, false);
                srv_cfg.connection.mss = rcv_mss_offer;
                srv_cfg.connection.receive_capacity = 65_536;
                srv_cfg.connection.receive_capacity_max = 65_536;
                srv_cfg.connection.send_capacity = 262_144;

                let (_c, mut srv, _cid, sid, now) = establish_pair_with_cfg(client_cfg, srv_cfg);
                let slot = sid.index() as u32;
                srv.fast_path_set_egress(sid, 1, 8980);
                let hot = *srv.fast_path_slot_hot(slot).unwrap();
                assert!(hot.fast_ok());
                assert_eq!(hot.mss, expected_send_mss);
                assert_eq!(srv.fast_path_cold_meta[slot as usize].rcv_mss, rcv_mss_offer);
                (srv, slot, now)
            };

            let key = server_key();

            // 1. Pipelined RX (`fast_path_rx_accept_pipelined`):
            //    admits `8948 B` (with TS) AND `8960 B` (full receive MSS offer),
            //    and rejects `8961 B` with `PayloadTooLarge`.
            {
                let (mut srv, slot, mut now) = make_asymmetric_pair();
                let hot0 = *srv.fast_path_slot_hot(slot).unwrap();
                let mut seq = hot0.rcv_nxt;
                let ack = hot0.snd_nxt;
                let wnd = hot0.peer_wnd_wire;
                let mut ts_val = hot0.ts_recent.wrapping_add(1);

                now += 100;
                let seg1 = build_client_segment(
                    seq,
                    ack,
                    ACK | PSH,
                    wnd,
                    timestamps.then_some((ts_val, 0)),
                    &vec![0x5Au8; jumbo_with_ts],
                );
                assert!(matches!(
                    srv.fast_path_rx_accept_pipelined(slot, now as u32, key, &seg1),
                    FastPathPipeRxOutcome::FastData { payload_len, .. }
                        if usize::from(payload_len) == jumbo_with_ts
                ));
                seq = seq.wrapping_add(jumbo_with_ts as u32);
                assert_eq!(srv.fast_path_slot_hot(slot).unwrap().rcv_nxt, seq);
                assert!(srv.fast_path_slot_hot(slot).unwrap().fast_ok());

                // Full raw receive MSS offer (`8960 B`, e.g. peer without TS or
                // non-TS-reduced sender) is also admitted on the fast path.
                now += 100;
                ts_val = ts_val.wrapping_add(1);
                let seg2 = build_client_segment(
                    seq,
                    ack,
                    ACK | PSH,
                    wnd,
                    timestamps.then_some((ts_val, 0)),
                    &vec![0xA5u8; usize::from(rcv_mss_offer)],
                );
                assert!(matches!(
                    srv.fast_path_rx_accept_pipelined(slot, now as u32, key, &seg2),
                    FastPathPipeRxOutcome::FastData { payload_len, .. }
                        if payload_len == rcv_mss_offer
                ));
                seq = seq.wrapping_add(u32::from(rcv_mss_offer));
                assert_eq!(srv.fast_path_slot_hot(slot).unwrap().rcv_nxt, seq);

                // Truly oversize (`8961 B > rcv_mss 8960`) MUST fall back with
                // `PayloadTooLarge` and leave `rcv_nxt` untouched.
                now += 100;
                ts_val = ts_val.wrapping_add(1);
                let seg_over = build_client_segment(
                    seq,
                    ack,
                    ACK | PSH,
                    wnd,
                    timestamps.then_some((ts_val, 0)),
                    &vec![0xCCu8; usize::from(rcv_mss_offer) + 1],
                );
                assert_eq!(
                    srv.fast_path_rx_accept_pipelined(slot, now as u32, key, &seg_over),
                    FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::PayloadTooLarge)
                );
                assert_eq!(srv.fast_path_slot_hot(slot).unwrap().rcv_nxt, seq);
            }

            // 2. Non-pipelined 1-CL RX (`fast_path_rx_accept`):
            //    admits up to `rcv_mss` (`8948 B` / `8960 B`) and rejects `8961 B`.
            {
                let (mut srv, slot, now) = make_asymmetric_pair();
                let hot0 = *srv.fast_path_slot_hot(slot).unwrap();
                let seg_ok = build_client_segment(
                    hot0.rcv_nxt,
                    hot0.snd_nxt,
                    ACK | PSH,
                    hot0.peer_wnd_wire,
                    timestamps.then_some((hot0.ts_recent.wrapping_add(1), 0)),
                    &vec![0x33u8; jumbo_with_ts],
                );
                assert!(matches!(
                    srv.fast_path_rx_accept(slot, (now + 100) as u32, key, &seg_ok),
                    FastPathRxOutcome::FastData { payload_len, .. }
                        if usize::from(payload_len) == jumbo_with_ts
                ));
                assert_eq!(
                    srv.fast_path_slot_hot(slot).unwrap().rcv_nxt,
                    hot0.rcv_nxt.wrapping_add(jumbo_with_ts as u32)
                );
            }
            {
                let (mut srv, slot, now) = make_asymmetric_pair();
                let hot0 = *srv.fast_path_slot_hot(slot).unwrap();
                let seg_over = build_client_segment(
                    hot0.rcv_nxt,
                    hot0.snd_nxt,
                    ACK | PSH,
                    hot0.peer_wnd_wire,
                    timestamps.then_some((hot0.ts_recent.wrapping_add(1), 0)),
                    &vec![0x44u8; usize::from(rcv_mss_offer) + 1],
                );
                assert_eq!(
                    srv.fast_path_rx_accept(slot, (now + 100) as u32, key, &seg_over),
                    FastPathRxOutcome::SlowPath
                );
                assert_eq!(srv.fast_path_slot_hot(slot).unwrap().rcv_nxt, hot0.rcv_nxt);
            }
        }
    }

    #[test]
    fn fast_path_sync_succeeds_after_2gib_and_4gib_continuous_rx_and_tx_wrap() {
        let build_client_sack = |seq: u32,
                                 ack: u32,
                                 wnd: u16,
                                 ts: Option<(u32, u32)>,
                                 sack_blocks: [Option<(u32, u32)>; 4]|
         -> Vec<u8> {
            let header = Header {
                source_port: CLIENT_PORT,
                destination_port: SERVER_PORT,
                sequence: seq,
                acknowledgment: ack,
                flags: ACK,
                window: wnd,
                urgent_pointer: 0,
            };
            let mut opts_buf = [0u8; 40];
            let opt_len = wire::write_options(
                &Options {
                    timestamps: ts,
                    sack_blocks,
                    ..Options::default()
                },
                &mut opts_buf,
            );
            let mut out = vec![0u8; 20 + opt_len];
            let n = wire::encode(
                client_to_server_ip(),
                header,
                &opts_buf[..opt_len],
                &[],
                &mut out,
            )
            .unwrap();
            out.truncate(n);
            out
        };

        // Helper: advance hot fast-path RX/TX sequence numbers and 64-bit
        // wrap counters by exact byte deltas (modeling continuous fast-path
        // progress across 2^31 and 2^32 boundaries while cold Connection
        // state remains anchored at graduation).
        let advance_fast_state = |ep: &mut Endpoint, idx: usize, rx_delta: u64, tx_delta: u64| {
            let enter_rcv = ep.fast_path_cold_meta[idx].enter_rcv_nxt;
            let enter_snd = ep.fast_path_cold_meta[idx].enter_snd_una;
            let rx_abs = u64::from(enter_rcv) + rx_delta;
            let tx_abs = u64::from(enter_snd) + tx_delta;
            ep.hot_fast_path[idx].rcv_nxt = rx_abs as u32;
            ep.hot_fast_path[idx].snd_una = tx_abs as u32;
            ep.hot_fast_path[idx].snd_nxt = tx_abs as u32;
            ep.fast_path_cold_meta[idx].rx_wrap_hi = rx_abs & !u64::from(u32::MAX);
            ep.fast_path_cold_meta[idx].tx_wrap_hi = tx_abs & !u64::from(u32::MAX);
            assert_eq!(
                ep.fast_path_cold_meta[idx].rx_bytes_delta(ep.hot_fast_path[idx].rcv_nxt),
                rx_delta
            );
            assert_eq!(
                ep.fast_path_cold_meta[idx].tx_acked_delta(ep.hot_fast_path[idx].snd_una),
                tx_delta
            );
        };

        // --- Cases A & B: Continuous 2.5 GiB (in [2^31, 2^32)) and 4.5 GiB
        //     (across 2^32 wrap) fast-path RX and TX sync cleanly, preserve
        //     exact 64-bit byte totals & sequence anchors, and support clean
        //     subsequent cold RX, cold TX, and SACK/RACK loss recovery. ---
        let cases: &[(&str, u64, u64)] = &[
            ("2.5GiB_rx_2.5GiB_tx", 0xA000_0000, 0xA000_0000),
            ("4.5GiB_rx_3.5GiB_tx", 0x1_2000_0000, 0xE000_0000),
            ("4.5GiB_rx_4.5GiB_tx", 0x1_2000_0000, 0x1_2000_0000),
        ];

        for &(label, rx_delta, tx_delta) in cases {
            let (_client, mut server, _cid, sid, mut now) = establish_pair(true, false);
            let idx = sid.index();
            let slot = idx as u32;

            // Perform one initial cold TX+ACK before graduation so cold
            // `Rack::fack`, `Rack::latest`, and `advertised_edge` are all
            // populated at pre-graduation sequence numbers.
            assert_eq!(server.write(sid, &[0x41u8; 1024]).unwrap(), 1024);
            now += 100;
            let pre_pkts = drain_tx(&mut server, now);
            assert_eq!(pre_pkts.len(), 1);
            let pre_hdr = wire::parse_unchecked(pre_pkts[0].0, &pre_pkts[0].1).unwrap();
            let pre_end = pre_hdr.header.sequence.wrapping_add(1024);
            now += 50;
            let pre_ack = build_client_segment(
                pre_hdr.header.acknowledgment,
                pre_end,
                ACK,
                pre_hdr.header.window,
                Some((
                    pre_hdr.options.timestamps.unwrap().1.wrapping_add(1),
                    pre_hdr.options.timestamps.unwrap().0,
                )),
                &[],
            );
            server
                .input(now, client_to_server_ip(), &pre_ack)
                .unwrap();

            // Graduate onto `FAST_PATH_OK`.
            server.fast_path_set_egress(sid, 1, 1480);
            let hot0 = *server.fast_path_slot_hot(slot).unwrap();
            assert!(hot0.fast_ok(), "{label}: failed to graduate");
            let enter_rcv = hot0.rcv_nxt;
            let enter_snd = hot0.snd_una;
            let ((read0, total0), (_, _, _, _, _, _, edge0, ack0)) = {
                let conn = &server.slots[idx].as_ref().unwrap().connection;
                (
                    conn.fast_path_test_received_counts(),
                    conn.fast_path_test_seq_state(),
                )
            };
            assert_eq!(server.fast_path_cold_meta[idx].enter_rcv_nxt, enter_rcv);
            assert_eq!(server.fast_path_cold_meta[idx].enter_snd_una, enter_snd);

            // Simulate continuous fast-path RX + TX across >= 2 GiB / >= 4 GiB.
            advance_fast_state(&mut server, idx, rx_delta, tx_delta);
            let expected_rcv = enter_rcv.wrapping_add(rx_delta as u32);
            let expected_snd = enter_snd.wrapping_add(tx_delta as u32);
            let local_shift = (hot0.hot_flags >> FAST_PATH_LOCAL_SCALE_SHIFT) & 0xF;
            let remaining_wnd =
                (u32::from(hot0.rcv_wnd_wire) << local_shift).saturating_sub(u32::from(hot0.rcv_wnd_deficit));
            let expected_adv_edge = Seq(expected_rcv).wrapping_add(remaining_wnd);

            now += 500;
            let _ = server.clock(now);
            let synced = server
                .fast_path_sync_to_cold_slot_with_reason(idx, FastPathExitReason::RxFallback);
            assert!(synced.is_some(), "{label}: sync unexpectedly failed");
            assert_eq!(
                server.drop_counts()[crate::DropReason::FastPathRxRewind],
                0,
                "{label}: false FastPathRxRewind abort"
            );
            assert_eq!(
                server.state(sid).unwrap(),
                State::Established,
                "{label}: connection must remain Established"
            );

            let (
                (read1, total1),
                (send_base, snd_una, snd_nxt, snd_sml, wl1, wl2, adv_edge, ack1),
                rcv_next,
                abort_route,
            ) = {
                let conn = &server.slots[idx].as_ref().unwrap().connection;
                (
                    conn.fast_path_test_received_counts(),
                    conn.fast_path_test_seq_state(),
                    conn.fast_path_test_receive_next(),
                    conn.fast_path_test_last_rewind_abort_route(),
                )
            };
            assert_eq!(abort_route, None, "{label}: unexpected abort route on clean sync");
            assert_eq!(rcv_next, Seq(expected_rcv), "{label}: receive.next mismatch");
            assert_eq!(read1, read0 + rx_delta, "{label}: received_read mismatch");
            assert_eq!(total1, total0 + rx_delta, "{label}: received_total mismatch");
            assert_eq!(ack1, ack0 + tx_delta, "{label}: acknowledged mismatch");
            assert_eq!(send_base, Seq(expected_snd), "{label}: send_base mismatch");
            assert_eq!(snd_una, Seq(expected_snd), "{label}: snd_una mismatch");
            assert_eq!(snd_nxt, Seq(expected_snd), "{label}: snd_nxt mismatch");
            assert_eq!(snd_sml, Seq(expected_snd), "{label}: snd_sml mismatch");
            assert_eq!(wl1, Seq(expected_rcv), "{label}: wl1 mismatch");
            assert_eq!(wl2, Seq(expected_snd), "{label}: wl2 mismatch");
            assert_eq!(
                adv_edge, expected_adv_edge,
                "{label}: advertised_edge stayed stale at {edge0:?}"
            );
            assert!(
                adv_edge.after(Seq(expected_rcv)),
                "{label}: advertised_edge must be strictly ahead of rcv_nxt"
            );

            // Subsequent cold RX at `expected_rcv` succeeds and delivers exact bytes.
            now += 100;
            let cold_rx = build_client_segment(
                expected_rcv,
                expected_snd,
                ACK | PSH,
                hot0.peer_wnd_wire,
                Some((hot0.ts_recent.wrapping_add(10), 0)),
                b"post-wrap-rx",
            );
            server
                .input(now, client_to_server_ip(), &cold_rx)
                .unwrap();
            assert_eq!(server.readable_bytes(sid).unwrap(), 12, "{label}: cold RX unreadable");
            let mut rx_buf = [0u8; 32];
            let n = server.read(sid, &mut rx_buf).unwrap();
            assert_eq!(&rx_buf[..n], b"post-wrap-rx", "{label}: cold RX payload mismatch");
            let cur_rcv = expected_rcv.wrapping_add(12);

            // Subsequent cold TX (6 MSS segments) + in-order ACK of segment 0 +
            // SACK/RACK loss recovery on dropped segment 1!
            let mss = usize::from(hot0.mss);
            let tx_payload = vec![0x55u8; mss * 6];
            assert_eq!(server.write(sid, &tx_payload).unwrap(), tx_payload.len());
            let collect_data_segs = |pkts: &[(IpMetadata, Vec<u8>)]| -> Vec<(u32, u32, u32)> {
                pkts.iter()
                    .filter_map(|(ip, seg)| {
                        let parsed = wire::parse_unchecked(*ip, seg).ok()?;
                        (!parsed.payload.is_empty()).then_some((
                            parsed.header.sequence,
                            parsed.header.sequence.wrapping_add(parsed.payload.len() as u32),
                            parsed.options.timestamps.unwrap().0,
                        ))
                    })
                    .collect()
            };
            now += 100;
            let mut data_segs = collect_data_segs(&drain_tx(&mut server, now));
            assert!(
                data_segs.len() >= 3,
                "{label}: expected >= 3 initial cold TX segments, got {}",
                data_segs.len()
            );
            assert_eq!(data_segs[0].0, expected_snd);

            // ACK segment 0 in-order: `Rack::fack` must NOT falsely trigger
            // reordering (which happens if `fack` stayed stale by 2.5 GiB!).
            now += 100;
            let ack0_pkt = build_client_segment(
                cur_rcv,
                data_segs[0].1,
                ACK,
                hot0.peer_wnd_wire,
                Some((hot0.ts_recent.wrapping_add(20), data_segs[0].2)),
                &[],
            );
            server
                .input(now, client_to_server_ip(), &ack0_pkt)
                .unwrap();
            {
                let conn = &server.slots[idx].as_ref().unwrap().connection;
                assert!(
                    !conn.fast_path_test_rack_reordering_seen(),
                    "{label}: stale Rack::fack caused false reordering on post-wrap in-order ACK"
                );
                assert_eq!(
                    conn.fast_path_test_seq_state().1,
                    Seq(data_segs[0].1),
                    "{label}: post-wrap cold ACK did not advance snd_una"
                );
            }
            // Drain the additional segments released by cwnd growth so
            // segments 1..=4 are all in flight.
            now += 20;
            data_segs.extend(collect_data_segs(&drain_tx(&mut server, now)));
            assert!(
                data_segs.len() >= 5,
                "{label}: expected >= 5 cold TX segments after ACK 0, got {}",
                data_segs.len()
            );

            // Simulate drop of segment 1: peer SACKs segments 2, 3, 4 -> verify
            // cold loss recovery retransmits segment 1 cleanly!
            let lost_seq = data_segs[1].0;
            for (k, &(_, s_end, ts_echo)) in data_segs[2..5].iter().enumerate() {
                now += 50;
                let sack_pkt = build_client_sack(
                    cur_rcv,
                    lost_seq,
                    hot0.peer_wnd_wire,
                    Some((hot0.ts_recent.wrapping_add(30 + k as u32), ts_echo)),
                    [Some((data_segs[2].0, s_end)), None, None, None],
                );
                server
                    .input(now, client_to_server_ip(), &sack_pkt)
                    .unwrap();
            }
            now += 50;
            let retx_pkts = drain_tx(&mut server, now);
            assert!(
                retx_pkts.iter().any(|(ip, seg)| {
                    wire::parse_unchecked(*ip, seg)
                        .is_ok_and(|p| !p.payload.is_empty() && p.header.sequence == lost_seq)
                }),
                "{label}: cold SACK/RACK recovery failed to retransmit dropped segment after wrap"
            );
        }

        // --- Case B2: Non-SACK NewReno with 0 prior cold ACKs (`initial_recover`
        //     still armed at graduation) -> 2.5 GiB fast TX -> exit to cold ->
        //     3 dupACKs MUST trigger NewReno fast retransmit immediately (proves
        //     `initial_recover` was retired across >= 2 GiB wrap!). ---
        {
            let mut c_cfg = fast_path_endpoint_config(true, false);
            c_cfg.connection.sack = false;
            c_cfg.connection.rack = false;
            c_cfg.connection.tlp = false;
            c_cfg.connection.initial_window = crate::InitialWindow::Iw10;
            let mut s_cfg = fast_path_endpoint_config(true, false);
            s_cfg.connection.sack = false;
            s_cfg.connection.rack = false;
            s_cfg.connection.tlp = false;
            s_cfg.connection.initial_window = crate::InitialWindow::Iw10;
            let (_client, mut server, _cid, sid, mut now) = establish_pair_with_cfg(c_cfg, s_cfg);
            let idx = sid.index();
            let slot = idx as u32;

            server.fast_path_set_egress(sid, 1, 1480);
            let hot0 = *server.fast_path_slot_hot(slot).unwrap();
            assert!(hot0.fast_ok());

            advance_fast_state(&mut server, idx, 0xA000_0000, 0xA000_0000);
            let expected_rcv = hot0.rcv_nxt.wrapping_add(0xA000_0000);
            let expected_snd = hot0.snd_una.wrapping_add(0xA000_0000);
            now += 500;
            let _ = server.clock(now);
            assert!(
                server
                    .fast_path_sync_to_cold_slot_with_reason(idx, FastPathExitReason::RxFallback)
                    .is_some()
            );
            assert_eq!(server.drop_counts()[crate::DropReason::FastPathRxRewind], 0);

            let mss = usize::from(hot0.mss);
            let payload = vec![0x66u8; mss * 4];
            assert_eq!(server.write(sid, &payload).unwrap(), payload.len());
            now += 100;
            let segs = drain_tx(&mut server, now);
            assert!(segs.len() >= 4);
            let first_ts = wire::parse_unchecked(segs[0].0, &segs[0].1)
                .unwrap()
                .options
                .timestamps
                .unwrap()
                .0;

            for dup in 0..3u32 {
                now += 50;
                let dup_ack = build_client_segment(
                    expected_rcv,
                    expected_snd,
                    ACK,
                    hot0.peer_wnd_wire,
                    Some((hot0.ts_recent.wrapping_add(40 + dup), first_ts)),
                    &[],
                );
                server
                    .input(now, client_to_server_ip(), &dup_ack)
                    .unwrap();
            }
            now += 50;
            let retx = drain_tx(&mut server, now);
            assert!(
                retx.iter().any(|(ip, seg)| {
                    wire::parse_unchecked(*ip, seg)
                        .is_ok_and(|p| !p.payload.is_empty() && p.header.sequence == expected_snd)
                }),
                "NewReno fast retransmit blocked by stale initial_recover after 2.5 GiB TX wrap"
            );
        }

        // --- Case C: Real rewind STILL caught fail-closed across behind,
        //     2.5 GiB, AND 4.5 GiB wraps (including 2.5 GiB TX abort RST seq!).
        //     Specifically tests 4.5 GiB where old `hot_rcv_nxt.at_or_after(cold_next)`
        //     wrapped back to `true` and silently missed the rewind! ---
        let rewind_cases: &[(&str, i64, u64, FastPathRewindAbortRoute)] = &[
            ("behind_16B", -16, 0, FastPathRewindAbortRoute::DeltaUnderflow),
            (
                "ahead_2.5GiB_rx_and_tx",
                0xA000_0000,
                0xA000_0000,
                FastPathRewindAbortRoute::ReceiveNextMismatch,
            ),
            (
                "ahead_4.5GiB_rx_and_tx",
                0x1_2000_0000,
                0x1_2000_0000,
                FastPathRewindAbortRoute::ReceiveNextMismatch,
            ),
        ];
        for &(label, rx_delta_signed, tx_delta, expected_route) in rewind_cases {
            let (_client, mut server, _cid, sid, mut now) = establish_pair(true, false);
            let idx = sid.index();
            let slot = idx as u32;

            // Graduate to capture `hot0`, then exit to cold so we can advance
            // cold `self.receive` by 100 B and read it empty.
            server.fast_path_set_egress(sid, 1, 1480);
            let hot0 = *server.fast_path_slot_hot(slot).unwrap();
            assert!(hot0.fast_ok());
            assert!(server.fast_path_sync_to_cold_slot(idx).is_some());

            // Deliver 100 B on cold path and read it so cold `receive` is EMPTY
            // again with `receive.next() == enter_rcv_nxt + 100`.
            now += 100;
            let cold_seg = build_client_segment(
                hot0.rcv_nxt,
                hot0.snd_nxt,
                ACK | PSH,
                hot0.peer_wnd_wire,
                Some((hot0.ts_recent.wrapping_add(1), 0)),
                &[0x99u8; 100],
            );
            server
                .input(now, client_to_server_ip(), &cold_seg)
                .unwrap();
            let mut tmp = [0u8; 128];
            assert_eq!(server.read(sid, &mut tmp).unwrap(), 100);
            assert_eq!(server.readable_bytes(sid).unwrap(), 0);

            let (rcv_before, (read_before, total_before)) = {
                let conn = &server.slots[idx].as_ref().unwrap().connection;
                (
                    conn.fast_path_test_receive_next(),
                    conn.fast_path_test_received_counts(),
                )
            };
            assert_eq!(rcv_before, Seq(hot0.rcv_nxt.wrapping_add(100)));

            // Re-arm corrupt fast state whose `enter_rcv_nxt` is still stale
            // `hot0.rcv_nxt` (100 B behind cold `receive.next()`), while
            // `hot.rcv_nxt` is behind (-16 B), +2.5 GiB, or +4.5 GiB ahead!
            let rewind_before = server.drop_counts()[crate::DropReason::FastPathRxRewind];
            let mut corrupt_hot = hot0;
            corrupt_hot.hot_flags |= FAST_PATH_OK;
            server.hot_fast_path[idx] = corrupt_hot;
            server.fast_path_cold_meta[idx].enter_rcv_nxt = hot0.rcv_nxt;
            server.fast_path_cold_meta[idx].enter_snd_una = hot0.snd_una;
            if rx_delta_signed < 0 {
                server.hot_fast_path[idx].rcv_nxt =
                    hot0.rcv_nxt.wrapping_sub((-rx_delta_signed) as u32);
                server.fast_path_cold_meta[idx].rx_wrap_hi = 0;
                server.fast_path_cold_meta[idx].tx_wrap_hi = 0;
            } else {
                advance_fast_state(&mut server, idx, rx_delta_signed as u64, tx_delta);
            }
            let expected_rst_seq = server.hot_fast_path[idx].snd_nxt;
            server.record_fast_path_graduation(idx);

            let synced = server
                .fast_path_sync_to_cold_slot_with_reason(idx, FastPathExitReason::RxFallback);
            assert!(synced.is_none(), "{label}: rewind must fail closed");
            assert_eq!(
                server.drop_counts()[crate::DropReason::FastPathRxRewind] - rewind_before,
                1,
                "{label}: expected exactly 1 FastPathRxRewind drop"
            );
            assert_eq!(server.state(sid).unwrap(), State::Closed, "{label}");
            let conn = &server.slots[idx].as_ref().unwrap().connection;
            assert_eq!(
                conn.fast_path_test_last_rewind_abort_route(),
                Some(expected_route),
                "{label}: wrong fail-closed abort route"
            );
            assert_eq!(conn.close_reason(), Some(crate::CloseReason::Aborted), "{label}");
            assert_eq!(conn.fast_path_test_receive_next(), rcv_before, "{label}");
            assert_eq!(
                conn.fast_path_test_received_counts(),
                (read_before, total_before),
                "{label}: received counters mutated on fail-closed abort"
            );
            let tx = drain_tx(&mut server, now + 10);
            assert!(
                tx.iter().any(|(ip, seg)| {
                    wire::parse_unchecked(*ip, seg).is_ok_and(|p| {
                        (p.header.flags & wire::RST) != 0 && p.header.sequence == expected_rst_seq
                    })
                }),
                "{label}: abort RST missing or carried stale snd_nxt instead of {expected_rst_seq:#x}"
            );
        }

        // --- Case D: Exact 4.0 GiB wrap edge cases (`cc_already_synced`,
        //     `meta.snd_sml`, and `endpoint.rs` cold delayed-ACK suppression). ---
        {
            let (_client, mut server, _cid, sid, mut now) = establish_pair(true, false);
            let idx = sid.index();
            let slot = idx as u32;

            server.fast_path_set_egress(sid, 1, 1480);
            let hot0 = *server.fast_path_slot_hot(slot).unwrap();
            assert!(hot0.fast_ok());

            // Simulate prior `pipe_mode = true` synced at `cc_synced_tx_delta = 0`,
            // followed by an exact 4.0 GiB (`1 << 32`) wrap so
            // `hot.snd_una == enter_snd_una` and `hot.rcv_nxt == enter_rcv_nxt`,
            // with `rx_wrap_hi == 1 << 32` and `tx_wrap_hi == 1 << 32`.
            server.fast_path_cold_meta[idx].pipe_mode = true;
            server.fast_path_cold_meta[idx].cc_synced_tx_delta = 0;
            advance_fast_state(&mut server, idx, 1u64 << 32, 1u64 << 32);
            assert_eq!(server.hot_fast_path[idx].rcv_nxt, hot0.rcv_nxt);
            assert_eq!(server.hot_fast_path[idx].snd_una, hot0.snd_una);

            now += 500;
            let _ = server.clock(now);
            let synced = server
                .fast_path_sync_to_cold_slot_with_reason(idx, FastPathExitReason::RxFallback);
            assert!(synced.is_some());
            assert_eq!(server.drop_counts()[crate::DropReason::FastPathRxRewind], 0);
            let conn = &server.slots[idx].as_ref().unwrap().connection;
            assert_eq!(conn.fast_path_test_last_rewind_abort_route(), None);
            assert_eq!(conn.fast_path_test_received_counts(), (1u64 << 32, 1u64 << 32));
            assert_eq!(conn.fast_path_test_seq_state().7, 1u64 << 32);
        }
    }

    #[test]
    fn short_tail_multi_flight_and_single_flight_pto_parity() {
        let mut srv_cfg = cubic_hystart_server_cfg(true);
        srv_cfg.connection.rto_min_us = 200_000;
        srv_cfg.connection.peer_max_ack_delay_us = 499_999;
        srv_cfg.connection.tlp_timer_margin_us = 2_000;

        let mut cli_cfg = fast_path_endpoint_config(true, false);
        cli_cfg.connection.sack = true;
        cli_cfg.connection.receive_capacity = 262_144;

        let (_c, mut srv, _cid, sid, now) = establish_pair_with_cfg(cli_cfg, srv_cfg);
        let slot = sid.index() as u32;
        let key = server_key();
        srv.fast_path_set_egress(sid, 1, 1480);

        let hot0 = *srv.fast_path_slot_hot(slot).unwrap();
        let mss = hot0.mss;
        let peer_wnd = hot0.peer_wnd_wire;
        let c_seq = hot0.rcv_nxt;
        let mut c_ts = hot0.ts_recent.wrapping_add(1);
        let mut t = now + 5_000;
        let mut hdr_out = [0u8; 32];

        // Warmup RTT sample = 100 us.
        let FastPathPipeTxOutcome::Fast { seq_end: w_end, .. } =
            srv.fast_path_tx_reply_pipelined(slot, t as u32, (t / 1000) as u32, mss, 0, 0, &mut hdr_out)
        else {
            panic!("warmup TX failed");
        };
        t += 100;
        let w_ack = build_client_segment(c_seq, w_end, ACK, peer_wnd, Some((c_ts, 0)), &[]);
        assert!(matches!(
            srv.fast_path_rx_accept_pipelined(slot, t as u32, key, &w_ack),
            FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }
        ));
        c_ts = c_ts.wrapping_add(1);

        // 1. Single short segment (472 B, FlightSize == 1): MUST keep
        // single-segment `2 * SRTT + peer_max_ack_delay_us`, capped at RTO (200 ms).
        t += 1_000;
        let FastPathPipeTxOutcome::Fast { seq_end: s1_end, .. } =
            srv.fast_path_tx_reply_pipelined(slot, t as u32, (t / 1000) as u32, 472, 0, 0, &mut hdr_out)
        else {
            panic!("single short TX failed");
        };
        assert_eq!(
            srv.fast_path_effective_pto_us(slot),
            200_000,
            "FlightSize == 1 short segment must stay capped at 200 ms RTO via peer_max_ack_delay"
        );
        // ACK single short segment to return to idle.
        t += 100;
        let s1_ack = build_client_segment(c_seq, s1_end, ACK, peer_wnd, Some((c_ts, 0)), &[]);
        assert!(matches!(
            srv.fast_path_rx_accept_pipelined(slot, t as u32, key, &s1_ack),
            FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }
        ));

        // 2. Multi-segment flight ending in a 472 B short tail (1448 + 472 B):
        // MUST compute `2 * SRTT + tlp_timer_margin_us` (~2.2 ms), NOT 200 ms!
        let t_tx = t + 1_000;
        let FastPathPipeTxOutcome::Fast { seq_start: f0_s, seq_end: f0_e, .. } =
            srv.fast_path_tx_reply_pipelined(slot, t_tx as u32, (t_tx / 1000) as u32, mss, 0, 0, &mut hdr_out)
        else {
            panic!("full MSS TX failed");
        };
        let FastPathPipeTxOutcome::Fast { seq_start: f1_s, seq_end: f1_e, .. } =
            srv.fast_path_tx_reply_pipelined(slot, t_tx as u32, (t_tx / 1000) as u32, 472, 0, 0, &mut hdr_out)
        else {
            panic!("short tail TX failed");
        };
        let srtt_us = u64::from(srv.fast_path_slot_hot(slot).unwrap().srtt_ticks);
        let expected_multi_pto = (srtt_us * 2 + 2_000) as u32;
        assert!(expected_multi_pto < 5_000);
        assert_eq!(
            srv.fast_path_effective_pto_us(slot),
            expected_multi_pto,
            "multi-segment short-tail fast-path PTO must be 2*SRTT + margin (no peer-delay floor)"
        );
        assert_eq!(
            srv.fast_path_flight_pto_deadline(slot),
            Some(t_tx + u64::from(expected_multi_pto))
        );

        // Demote to cold and verify cold `Connection` arms the exact same PTO deadline!
        let p0 = vec![0x41u8; usize::from(mss)];
        let p1 = vec![0x42u8; 472];
        let slices = [
            FastPathFlightSlice {
                seq_start: f0_s,
                seq_end: f0_e,
                payload: &p0,
                tx_instant: t_tx,
                seg_mss: 0,
            },
            FastPathFlightSlice {
                seq_start: f1_s,
                seq_end: f1_e,
                payload: &p1,
                tx_instant: t_tx,
                seg_mss: 0,
            },
        ];
        assert!(srv.fast_path_inject_flights(slot, &slices));
        let (cold_tlp, cold_rto) = srv.slots[sid.index()]
            .as_ref()
            .unwrap()
            .connection
            .fast_path_test_loss_deadlines();
        assert_eq!(cold_tlp, Some(t_tx + u64::from(expected_multi_pto)));
        assert_eq!(cold_rto, Some(t_tx + 200_000));
    }
}
